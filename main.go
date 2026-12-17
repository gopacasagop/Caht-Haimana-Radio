package main

import (
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	_ "modernc.org/sqlite"
)

type RoleCredential struct {
	Label  string `json:"label"`
	Secret string `json:"secret"`
}

type Config struct {
	Port         string
	AdminSecrets []RoleCredential
	ModSecrets   []RoleCredential
	SlowModeSec  int
}

type Client struct {
	id          string
	username    string
	role        string // "admin", "moderator", "user"
	ip          string
	roomID      int64
	joinedAt    int64
	lastMsgTime int64
	lastText    string
	conn        *websocket.Conn
	send        chan []byte
}

type Room struct {
	ID         int64  `json:"id"`
	Name       string `json:"name"`
	AccessType string `json:"access_type"` // "all", "staff", "admin"
	IsSystem   int    `json:"is_system"`
}

type ChatMessage struct {
	ID         int64  `json:"id"`
	RoomID     int64  `json:"room_id"`
	Username   string `json:"username"`
	Role       string `json:"role"`
	Text       string `json:"text"`
	ReplyToID  int64  `json:"reply_to_id,omitempty"`
	ReplyUser  string `json:"reply_user,omitempty"`
	ReplyText  string `json:"reply_text,omitempty"`
	HasBadWord int    `json:"has_bad_word"`
	BadWords   string `json:"bad_words,omitempty"`
	CreatedAt  int64  `json:"created_at"`
	Deleted    int    `json:"deleted"`
	DeletedBy  string `json:"deleted_by,omitempty"`
}

type LoginRecord struct {
	ID        int64  `json:"id"`
	Username  string `json:"username"`
	Role      string `json:"role"`
	IP        string `json:"ip"`
	DayName   string `json:"day_name"`
	DateStr   string `json:"date_str"`
	TimeStr   string `json:"time_str"`
	CreatedAt int64  `json:"created_at"`
}

type BanRecord struct {
	ID          int64  `json:"id"`
	TargetType  string `json:"target_type"`
	TargetValue string `json:"target_value"`
	DurationLbl string `json:"duration_label"`
	ExpiresAt   int64  `json:"expires_at"` // 0 = permanent
	Reason      string `json:"reason"`
	BannedBy    string `json:"banned_by"`
	CreatedAt   int64  `json:"created_at"`
}

type BadWordHit struct {
	ID        int64  `json:"id"`
	Username  string `json:"username"`
	Role      string `json:"role"`
	IP        string `json:"ip"`
	RoomID    int64  `json:"room_id"`
	Word      string `json:"word"`
	Message   string `json:"message"`
	SessionAt int64  `json:"session_at"`
	CreatedAt int64  `json:"created_at"`
}

type DedicationItem struct {
	ID        int64  `json:"id"`
	Sender    string `json:"sender"`
	Recipient string `json:"recipient"`
	Song      string `json:"song"`
	Note      string `json:"note"`
	CreatedAt int64  `json:"created_at"`
}

type PreferenceItem struct {
	ID         int64  `json:"id"`
	Username   string `json:"username"`
	Preference string `json:"preference"`
	CreatedAt  int64  `json:"created_at"`
}

type UserInfo struct {
	ID        string `json:"id"`
	Username  string `json:"username"`
	Role      string `json:"role"`
	RoomID    int64  `json:"room_id"`
	BadAlert  bool   `json:"bad_alert"`
	BadCount  int    `json:"bad_count"`
	SessionAt int64  `json:"session_at"`
}

type OutgoingEvent struct {
	Type string `json:"type"`
	Data any    `json:"data"`
}

type IncomingEvent struct {
	Type string          `json:"type"`
	Data json.RawMessage `json:"data"`
}

type Hub struct {
	mu           sync.RWMutex
	db           *sql.DB
	baseDir      string
	cfg          Config
	clients      map[*Client]bool
	mutedUntil   map[string]int64
	badWordAlert map[string]int64 // lowercase username -> alert timestamp ms
	badWords     []string
	songHistory  []string // max 100, newest first
	nowPlaying   string
	pinnedMsg    string
	upgrader     websocket.Upgrader
}

func main() {
	exePath, err := os.Executable()
	if err != nil {
		log.Fatal("Nu pot determina calea executabilului:", err)
	}
	baseDir := filepath.Dir(exePath)

	dbPath := filepath.Join(baseDir, "haimana_chat.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		log.Fatal("Eroare la deschiderea bazei de date SQLite:", err)
	}
	defer db.Close()

	cfg := loadConfig(baseDir)
	if err := initDB(db, cfg.SlowModeSec); err != nil {
		log.Fatal("Eroare la inițializarea tabelelor SQLite:", err)
	}

	hub := &Hub{
		db:           db,
		baseDir:      baseDir,
		cfg:          cfg,
		clients:      make(map[*Client]bool),
		mutedUntil:   make(map[string]int64),
		badWordAlert: make(map[string]int64),
		songHistory:  make([]string, 0, 100),
		upgrader: websocket.Upgrader{
			ReadBufferSize:  1024,
			WriteBufferSize: 1024,
			CheckOrigin:     func(r *http.Request) bool { return true },
		},
	}

	hub.loadRolesFromDBOrConfig()
	hub.loadBadWordsFromDBOrFile()
	hub.loadStateFromDB()
	hub.runRetentionCleanup()

	go hub.retentionWorker()

	mux := http.NewServeMux()
	mux.HandleFunc("/", hub.handleChatPage)
	mux.HandleFunc("/embed", hub.handleChatPage)
	mux.HandleFunc("/api/health", hub.handleHealth)
	mux.HandleFunc("/api/bg", hub.handleGetBg)
	mux.HandleFunc("/api/bg/upload", hub.handleUploadBg)
	mux.HandleFunc("/api/bg/remove", hub.handleRemoveBg)
	mux.HandleFunc("/api/tracks/import", hub.handleImportTracks)
	mux.HandleFunc("/ws", hub.handleWS)

	addr := ":" + hub.cfg.Port
	log.Printf("Haimana Radio Chat (.exe independent) pornit pe http://localhost%s", addr)
	log.Printf("Baza de date locala: %s", dbPath)

	srv := &http.Server{
		Addr:              addr,
		Handler:           withEmbedHeaders(mux),
		ReadHeaderTimeout: 10 * time.Second,
	}

	if err := srv.ListenAndServe(); err != nil {
		log.Fatal("Eroare server HTTP:", err)
	}
}

func parseRoleCreds(raw string, defaultPrefix string) []RoleCredential {
	var out []RoleCredential
	seen := make(map[string]bool)
	idx := 1
	for _, item := range strings.Split(raw, ",") {
		s := strings.TrimSpace(item)
		if s == "" {
			continue
		}
		label := fmt.Sprintf("%s #%d", defaultPrefix, idx)
		secret := s
		if colonIdx := strings.Index(s, ":"); colonIdx > 0 {
			maybeLabel := strings.TrimSpace(s[:colonIdx])
			maybeSecret := strings.TrimSpace(s[colonIdx+1:])
			if maybeLabel != "" && maybeSecret != "" {
				label = maybeLabel
				secret = maybeSecret
			}
		}
		if secret == "" || seen[secret] {
			continue
		}
		seen[secret] = true
		out = append(out, RoleCredential{Label: label, Secret: secret})
		idx++
	}
	return out
}

func loadConfig(baseDir string) Config {
	cfg := Config{
		Port:         "3080",
		AdminSecrets: []RoleCredential{{Label: "Admin Principal", Secret: "HaimanaAdmin2026"}},
		ModSecrets:   []RoleCredential{{Label: "Moderator #1", Secret: "HaimanaMod2026"}},
		SlowModeSec:  2,
	}

	cfgFile := filepath.Join(baseDir, "config.txt")
	raw, err := os.ReadFile(cfgFile)
	if err != nil {
		defaultContent := "PORT=3080\nADMIN_SECRETS=HaimanaAdmin2026\nMOD_SECRETS=HaimanaMod2026\nSLOW_MODE_SEC=2\n"
		_ = os.WriteFile(cfgFile, []byte(defaultContent), 0600)
		return cfg
	}

	var parsedAdmins []RoleCredential
	var parsedMods []RoleCredential

	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		k := strings.TrimSpace(parts[0])
		v := strings.TrimSpace(parts[1])
		switch k {
		case "PORT":
			if v != "" {
				cfg.Port = v
			}
		case "ADMIN_SECRETS", "ADMIN_SECRET":
			parsedAdmins = append(parsedAdmins, parseRoleCreds(v, "Admin")...)
		case "MOD_SECRETS", "MOD_SECRET":
			parsedMods = append(parsedMods, parseRoleCreds(v, "Moderator")...)
		case "SLOW_MODE_SEC":
			if n, err := strconv.Atoi(v); err == nil && n >= 0 && n <= 120 {
				cfg.SlowModeSec = n
			}
		}
	}

	if len(parsedAdmins) > 0 {
		cfg.AdminSecrets = parsedAdmins
	}
	if len(parsedMods) > 0 {
		cfg.ModSecrets = parsedMods
	}
	return cfg
}

func initDB(db *sql.DB, defaultSlow int) error {
	_, err := db.Exec(`
		PRAGMA journal_mode = WAL;
		CREATE TABLE IF NOT EXISTS rooms (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL,
			access_type TEXT NOT NULL DEFAULT 'all',
			is_system INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL
		);
		CREATE TABLE IF NOT EXISTS messages (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			room_id INTEGER NOT NULL DEFAULT 1,
			username TEXT NOT NULL,
			role TEXT NOT NULL DEFAULT 'user',
			text TEXT NOT NULL,
			ip_address TEXT,
			reply_to_id INTEGER DEFAULT 0,
			reply_user TEXT DEFAULT '',
			reply_text TEXT DEFAULT '',
			has_bad_word INTEGER NOT NULL DEFAULT 0,
			bad_words TEXT DEFAULT '',
			created_at INTEGER NOT NULL,
			deleted INTEGER NOT NULL DEFAULT 0,
			deleted_by TEXT DEFAULT ''
		);
		CREATE TABLE IF NOT EXISTS login_logs (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			username TEXT NOT NULL,
			role TEXT NOT NULL DEFAULT 'user',
			ip_address TEXT NOT NULL,
			day_name TEXT NOT NULL,
			date_str TEXT NOT NULL,
			time_str TEXT NOT NULL,
			created_at INTEGER NOT NULL
		);
		CREATE TABLE IF NOT EXISTS bans (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			target_type TEXT NOT NULL,
			target_value TEXT NOT NULL UNIQUE,
			duration_label TEXT NOT NULL DEFAULT 'Permanent',
			expires_at INTEGER NOT NULL DEFAULT 0,
			reason TEXT DEFAULT '',
			banned_by TEXT DEFAULT '',
			created_at INTEGER NOT NULL
		);
		CREATE TABLE IF NOT EXISTS bad_words (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			word TEXT NOT NULL UNIQUE,
			added_by TEXT DEFAULT '',
			created_at INTEGER NOT NULL
		);
		CREATE TABLE IF NOT EXISTS bad_word_hits (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			username TEXT NOT NULL,
			role TEXT NOT NULL DEFAULT 'user',
			ip_address TEXT DEFAULT '',
			room_id INTEGER NOT NULL DEFAULT 1,
			word TEXT NOT NULL,
			message TEXT NOT NULL,
			session_at INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL
		);
		CREATE TABLE IF NOT EXISTS dedications (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			sender TEXT NOT NULL,
			recipient TEXT DEFAULT '',
			song TEXT NOT NULL,
			note TEXT DEFAULT '',
			created_at INTEGER NOT NULL
		);
		CREATE TABLE IF NOT EXISTS preferences (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			username TEXT NOT NULL,
			preference TEXT NOT NULL,
			created_at INTEGER NOT NULL
		);
		CREATE TABLE IF NOT EXISTS song_history (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			title TEXT NOT NULL,
			created_at INTEGER NOT NULL
		);
		CREATE TABLE IF NOT EXISTS settings (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL
		);
		CREATE TABLE IF NOT EXISTS staff_keys (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			role TEXT NOT NULL,
			label TEXT NOT NULL,
			secret TEXT NOT NULL UNIQUE,
			created_at INTEGER NOT NULL
		);
	`)
	if err != nil {
		return err
	}

	// Migrări sigure dacă baza de date exista deja dintr-o versiune anterioară
	_, _ = db.Exec(`ALTER TABLE messages ADD COLUMN room_id INTEGER NOT NULL DEFAULT 1`)
	_, _ = db.Exec(`ALTER TABLE messages ADD COLUMN reply_to_id INTEGER DEFAULT 0`)
	_, _ = db.Exec(`ALTER TABLE messages ADD COLUMN reply_user TEXT DEFAULT ''`)
	_, _ = db.Exec(`ALTER TABLE messages ADD COLUMN reply_text TEXT DEFAULT ''`)
	_, _ = db.Exec(`ALTER TABLE messages ADD COLUMN has_bad_word INTEGER NOT NULL DEFAULT 0`)
	_, _ = db.Exec(`ALTER TABLE messages ADD COLUMN bad_words TEXT DEFAULT ''`)
	_, _ = db.Exec(`ALTER TABLE bans ADD COLUMN duration_label TEXT NOT NULL DEFAULT 'Permanent'`)
	_, _ = db.Exec(`ALTER TABLE bans ADD COLUMN expires_at INTEGER NOT NULL DEFAULT 0`)

	var roomCnt int
	_ = db.QueryRow(`SELECT COUNT(*) FROM rooms`).Scan(&roomCnt)
	if roomCnt == 0 {
		now := time.Now().UnixMilli()
		_, _ = db.Exec(`INSERT INTO rooms (name, access_type, is_system, created_at) VALUES
			('General Radio', 'all', 1, ?),
			('Camera Moderatorilor', 'staff', 1, ?),
			('Camera Adminilor', 'admin', 1, ?)`, now, now, now)
	}

	_, err = db.Exec(`
		INSERT INTO settings (key, value) VALUES ('slow_mode', ?)
		ON CONFLICT(key) DO NOTHING
	`, strconv.Itoa(defaultSlow))
	if err != nil {
		return err
	}

	_, err = db.Exec(`
		INSERT INTO settings (key, value) VALUES ('bg_enabled', '1')
		ON CONFLICT(key) DO NOTHING
	`)
	return err
}

func (h *Hub) loadRolesFromDBOrConfig() {
	var cnt int
	_ = h.db.QueryRow(`SELECT COUNT(*) FROM staff_keys`).Scan(&cnt)
	if cnt == 0 {
		now := time.Now().UnixMilli()
		for _, a := range h.cfg.AdminSecrets {
			_, _ = h.db.Exec(`INSERT OR IGNORE INTO staff_keys (role, label, secret, created_at) VALUES ('admin', ?, ?, ?)`, a.Label, a.Secret, now)
		}
		for _, m := range h.cfg.ModSecrets {
			_, _ = h.db.Exec(`INSERT OR IGNORE INTO staff_keys (role, label, secret, created_at) VALUES ('moderator', ?, ?, ?)`, m.Label, m.Secret, now)
		}
	}
	h.reloadRolesFromDB()
}

func (h *Hub) reloadRolesFromDB() {
	rows, err := h.db.Query(`SELECT role, label, secret FROM staff_keys ORDER BY id ASC`)
	if err != nil {
		return
	}
	defer rows.Close()

	var admins []RoleCredential
	var mods []RoleCredential
	for rows.Next() {
		var role, label, secret string
		if err := rows.Scan(&role, &label, &secret); err == nil {
			cred := RoleCredential{Label: label, Secret: secret}
			if role == "admin" {
				admins = append(admins, cred)
			} else if role == "moderator" {
				mods = append(mods, cred)
			}
		}
	}

	h.mu.Lock()
	if len(admins) > 0 {
		h.cfg.AdminSecrets = admins
	}
	h.cfg.ModSecrets = mods
	h.mu.Unlock()
}

func (h *Hub) syncConfigFile() {
	h.mu.RLock()
	port := h.cfg.Port
	slow := h.cfg.SlowModeSec
	var admList []string
	for _, a := range h.cfg.AdminSecrets {
		admList = append(admList, a.Secret)
	}
	var modList []string
	for _, m := range h.cfg.ModSecrets {
		modList = append(modList, m.Secret)
	}
	h.mu.RUnlock()

	content := fmt.Sprintf("PORT=%s\nADMIN_SECRETS=%s\nMOD_SECRETS=%s\nSLOW_MODE_SEC=%d\n",
		port, strings.Join(admList, ","), strings.Join(modList, ","), slow)
	_ = os.WriteFile(filepath.Join(h.baseDir, "config.txt"), []byte(content), 0600)
}

func (h *Hub) loadBadWordsFromDBOrFile() {
	var cnt int
	_ = h.db.QueryRow(`SELECT COUNT(*) FROM bad_words`).Scan(&cnt)
	if cnt == 0 {
		bwFile := filepath.Join(h.baseDir, "bad_words.txt")
		if raw, err := os.ReadFile(bwFile); err == nil {
			now := time.Now().UnixMilli()
			for _, line := range strings.Split(string(raw), "\n") {
				w := strings.ToLower(strings.TrimSpace(line))
				if w != "" && !strings.HasPrefix(w, "#") {
					_, _ = h.db.Exec(`INSERT OR IGNORE INTO bad_words (word, added_by, created_at) VALUES (?, 'Sistem', ?)`, w, now)
				}
			}
		}
	}
	h.reloadBadWords()
}

func (h *Hub) reloadBadWords() {
	rows, err := h.db.Query(`SELECT word FROM bad_words ORDER BY word ASC`)
	if err != nil {
		return
	}
	defer rows.Close()

	var words []string
	for rows.Next() {
		var w string
		if err := rows.Scan(&w); err == nil {
			w = strings.ToLower(strings.TrimSpace(w))
			if w != "" {
				words = append(words, w)
			}
		}
	}

	h.mu.Lock()
	h.badWords = words
	h.mu.Unlock()

	_ = os.WriteFile(filepath.Join(h.baseDir, "bad_words.txt"), []byte(strings.Join(words, "\n")), 0600)
}

func (h *Hub) loadStateFromDB() {
	var np, pin string
	_ = h.db.QueryRow(`SELECT value FROM settings WHERE key = 'now_playing'`).Scan(&np)
	_ = h.db.QueryRow(`SELECT value FROM settings WHERE key = 'pinned_msg'`).Scan(&pin)

	rows, err := h.db.Query(`SELECT title FROM song_history ORDER BY id DESC LIMIT 100`)
	var hist []string
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var t string
			if err := rows.Scan(&t); err == nil && strings.TrimSpace(t) != "" {
				hist = append(hist, strings.TrimSpace(t))
			}
		}
	}
	if hist == nil {
		hist = []string{}
	}

	h.mu.Lock()
	h.nowPlaying = np
	h.pinnedMsg = pin
	h.songHistory = hist
	h.mu.Unlock()
}

func (h *Hub) retentionWorker() {
	for {
		now := time.Now()
		nextMidnight := time.Date(now.Year(), now.Month(), now.Day()+1, 0, 0, 10, 0, now.Location())
		timer := time.NewTimer(time.Until(nextMidnight))
		<-timer.C
		h.runRetentionCleanup()
		h.broadcast("system_notice", map[string]string{
			"text": "Curățarea zilnică automată a conversațiilor fără abateri a fost efectuată.",
		})
	}
}

func (h *Hub) runRetentionCleanup() {
	now := time.Now()
	startOfTodayMs := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location()).UnixMilli()
	thirtyDaysAgoMs := now.Add(-30 * 24 * time.Hour).UnixMilli()

	// Conversațiile fără cuvinte interzise se șterg la încheierea zilei (tot ce e înainte de începutul zilei curente)
	_, _ = h.db.Exec(`DELETE FROM messages WHERE has_bad_word = 0 AND created_at < ?`, startOfTodayMs)
	// Conversațiile cu cuvinte interzise se păstrează 30 de zile
	_, _ = h.db.Exec(`DELETE FROM messages WHERE has_bad_word = 1 AND created_at < ?`, thirtyDaysAgoMs)
	_, _ = h.db.Exec(`DELETE FROM bad_word_hits WHERE created_at < ?`, thirtyDaysAgoMs)
	// Curățare ban-uri expirate
	_, _ = h.db.Exec(`DELETE FROM bans WHERE expires_at > 0 AND expires_at <= ?`, now.UnixMilli())
}

func (h *Hub) detectBadWords(text string) []string {
	h.mu.RLock()
	words := append([]string(nil), h.badWords...)
	h.mu.RUnlock()

	lower := strings.ToLower(text)
	var matched []string
	seen := make(map[string]bool)
	for _, w := range words {
		if w == "" || seen[w] {
			continue
		}
		if strings.Contains(lower, w) {
			seen[w] = true
			matched = append(matched, w)
		}
	}
	return matched
}

func (h *Hub) getRoomsForRole(role string) []Room {
	rows, err := h.db.Query(`SELECT id, name, access_type, is_system FROM rooms ORDER BY id ASC`)
	if err != nil {
		return []Room{{ID: 1, Name: "General Radio", AccessType: "all", IsSystem: 1}}
	}
	defer rows.Close()

	var out []Room
	for rows.Next() {
		var r Room
		if err := rows.Scan(&r.ID, &r.Name, &r.AccessType, &r.IsSystem); err == nil {
			if canAccessRoom(role, r.AccessType) {
				out = append(out, r)
			}
		}
	}
	if len(out) == 0 {
		out = append(out, Room{ID: 1, Name: "General Radio", AccessType: "all", IsSystem: 1})
	}
	return out
}

func canAccessRoom(role, accessType string) bool {
	switch accessType {
	case "admin":
		return role == "admin"
	case "staff":
		return role == "admin" || role == "moderator"
	default:
		return true
	}
}

func (h *Hub) getRoomByID(roomID int64) (Room, bool) {
	var r Room
	err := h.db.QueryRow(`SELECT id, name, access_type, is_system FROM rooms WHERE id = ?`, roomID).
		Scan(&r.ID, &r.Name, &r.AccessType, &r.IsSystem)
	if err != nil {
		return Room{}, false
	}
	return r, true
}

func (h *Hub) getStaffListSanitized() map[string][]map[string]string {
	rows, err := h.db.Query(`SELECT id, role, label, secret FROM staff_keys ORDER BY role ASC, id ASC`)
	if err != nil {
		return map[string][]map[string]string{"admins": {}, "moderators": {}}
	}
	defer rows.Close()

	admins := []map[string]string{}
	mods := []map[string]string{}
	for rows.Next() {
		var id int64
		var role, label, secret string
		if err := rows.Scan(&id, &role, &label, &secret); err == nil {
			item := map[string]string{
				"id":     strconv.FormatInt(id, 10),
				"role":   role,
				"label":  label,
				"secret": secret,
			}
			if role == "admin" {
				admins = append(admins, item)
			} else if role == "moderator" {
				mods = append(mods, item)
			}
		}
	}
	return map[string][]map[string]string{
		"admins":     admins,
		"moderators": mods,
	}
}

func (h *Hub) getLoginLogs(limit int) []LoginRecord {
	rows, err := h.db.Query(`
		SELECT id, username, role, ip_address, day_name, date_str, time_str, created_at
		FROM login_logs ORDER BY id DESC LIMIT ?
	`, limit)
	if err != nil {
		return []LoginRecord{}
	}
	defer rows.Close()

	var list []LoginRecord
	for rows.Next() {
		var rec LoginRecord
		if err := rows.Scan(&rec.ID, &rec.Username, &rec.Role, &rec.IP, &rec.DayName, &rec.DateStr, &rec.TimeStr, &rec.CreatedAt); err == nil {
			list = append(list, rec)
		}
	}
	if list == nil {
		return []LoginRecord{}
	}
	return list
}

func (h *Hub) getActiveBans() []BanRecord {
	nowMs := time.Now().UnixMilli()
	_, _ = h.db.Exec(`DELETE FROM bans WHERE expires_at > 0 AND expires_at <= ?`, nowMs)

	rows, err := h.db.Query(`
		SELECT id, target_type, target_value, duration_label, expires_at, COALESCE(reason,''), COALESCE(banned_by,''), created_at
		FROM bans ORDER BY id DESC
	`)
	if err != nil {
		return []BanRecord{}
	}
	defer rows.Close()

	var list []BanRecord
	for rows.Next() {
		var b BanRecord
		if err := rows.Scan(&b.ID, &b.TargetType, &b.TargetValue, &b.DurationLbl, &b.ExpiresAt, &b.Reason, &b.BannedBy, &b.CreatedAt); err == nil {
			list = append(list, b)
		}
	}
	if list == nil {
		return []BanRecord{}
	}
	return list
}

func (h *Hub) getBadWordsList() []map[string]any {
	rows, err := h.db.Query(`SELECT id, word, COALESCE(added_by,''), created_at FROM bad_words ORDER BY word ASC`)
	if err != nil {
		return []map[string]any{}
	}
	defer rows.Close()

	var list []map[string]any
	for rows.Next() {
		var id int64
		var word, addedBy string
		var createdAt int64
		if err := rows.Scan(&id, &word, &addedBy, &createdAt); err == nil {
			list = append(list, map[string]any{
				"id": id, "word": word, "added_by": addedBy, "created_at": createdAt,
			})
		}
	}
	if list == nil {
		return []map[string]any{}
	}
	return list
}

func (h *Hub) getBadWordHits(limit int) []BadWordHit {
	rows, err := h.db.Query(`
		SELECT id, username, role, COALESCE(ip_address,''), room_id, word, message, session_at, created_at
		FROM bad_word_hits ORDER BY id DESC LIMIT ?
	`, limit)
	if err != nil {
		return []BadWordHit{}
	}
	defer rows.Close()

	var list []BadWordHit
	for rows.Next() {
		var item BadWordHit
		if err := rows.Scan(&item.ID, &item.Username, &item.Role, &item.IP, &item.RoomID, &item.Word, &item.Message, &item.SessionAt, &item.CreatedAt); err == nil {
			list = append(list, item)
		}
	}
	if list == nil {
		return []BadWordHit{}
	}
	return list
}

func (h *Hub) getUserSessionConversation(username string, sinceMs int64, untilMs int64) []ChatMessage {
	if untilMs <= 0 {
		untilMs = time.Now().Add(24 * time.Hour).UnixMilli()
	}
	if sinceMs < 0 {
		sinceMs = 0
	}
	rows, err := h.db.Query(`
		SELECT id, room_id, username, role, text, COALESCE(reply_to_id,0), COALESCE(reply_user,''), COALESCE(reply_text,''),
		       has_bad_word, COALESCE(bad_words,''), created_at, deleted, COALESCE(deleted_by,'')
		FROM messages
		WHERE LOWER(username) = LOWER(?) AND created_at >= ? AND created_at <= ?
		ORDER BY id ASC LIMIT 300
	`, username, sinceMs, untilMs)
	if err != nil {
		return []ChatMessage{}
	}
	defer rows.Close()

	var list []ChatMessage
	for rows.Next() {
		var m ChatMessage
		if err := rows.Scan(&m.ID, &m.RoomID, &m.Username, &m.Role, &m.Text, &m.ReplyToID, &m.ReplyUser, &m.ReplyText,
			&m.HasBadWord, &m.BadWords, &m.CreatedAt, &m.Deleted, &m.DeletedBy); err == nil {
			list = append(list, m)
		}
	}
	if list == nil {
		return []ChatMessage{}
	}
	return list
}

func (h *Hub) getDedications(limit int) []DedicationItem {
	rows, err := h.db.Query(`
		SELECT id, sender, COALESCE(recipient,''), song, COALESCE(note,''), created_at
		FROM dedications ORDER BY id DESC LIMIT ?
	`, limit)
	if err != nil {
		return []DedicationItem{}
	}
	defer rows.Close()

	var list []DedicationItem
	for rows.Next() {
		var d DedicationItem
		if err := rows.Scan(&d.ID, &d.Sender, &d.Recipient, &d.Song, &d.Note, &d.CreatedAt); err == nil {
			list = append(list, d)
		}
	}
	if list == nil {
		return []DedicationItem{}
	}
	return list
}

func (h *Hub) getPreferences(limit int) []PreferenceItem {
	rows, err := h.db.Query(`
		SELECT id, username, preference, created_at
		FROM preferences ORDER BY id DESC LIMIT ?
	`, limit)
	if err != nil {
		return []PreferenceItem{}
	}
	defer rows.Close()

	var list []PreferenceItem
	for rows.Next() {
		var p PreferenceItem
		if err := rows.Scan(&p.ID, &p.Username, &p.Preference, &p.CreatedAt); err == nil {
			list = append(list, p)
		}
	}
	if list == nil {
		return []PreferenceItem{}
	}
	return list
}

func (h *Hub) addSongsToHistory(songs []string, setFirstAsNowPlaying bool) {
	now := time.Now().UnixMilli()
	var cleaned []string
	for _, s := range songs {
		t := strings.TrimSpace(s)
		if t != "" {
			cleaned = append(cleaned, t)
		}
	}
	if len(cleaned) == 0 {
		return
	}

	for _, t := range cleaned {
		_, _ = h.db.Exec(`INSERT INTO song_history (title, created_at) VALUES (?, ?)`, t, now)
	}
	_, _ = h.db.Exec(`
		DELETE FROM song_history WHERE id NOT IN (
			SELECT id FROM song_history ORDER BY id DESC LIMIT 100
		)
	`)

	h.mu.Lock()
	// Adăugăm la început (cele mai recente primele)
	combined := make([]string, 0, len(cleaned)+len(h.songHistory))
	for i := len(cleaned) - 1; i >= 0; i-- {
		combined = append(combined, cleaned[i])
	}
	combined = append(combined, h.songHistory...)
	if len(combined) > 100 {
		combined = combined[:100]
	}
	h.songHistory = combined
	if setFirstAsNowPlaying {
		h.nowPlaying = cleaned[0]
		_, _ = h.db.Exec(`INSERT INTO settings (key, value) VALUES ('now_playing', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, h.nowPlaying)
	}
	np := h.nowPlaying
	histCopy := append([]string(nil), h.songHistory...)
	h.mu.Unlock()

	h.broadcast("music_update", map[string]any{
		"nowPlaying":  np,
		"songHistory": histCopy,
	})
}

func (h *Hub) findCustomBgFile() string {
	candidates := []string{
		"bg_custom.jpg", "bg_custom.jpeg", "bg_custom.png", "bg_custom.webp",
		"background.jpg", "background.jpeg", "background.png", "background.webp",
		"1 new haimana.jpg", "1 new haimana_2.jpg",
	}
	for _, name := range candidates {
		p := filepath.Join(h.baseDir, name)
		if info, err := os.Stat(p); err == nil && !info.IsDir() && info.Size() > 0 {
			return p
		}
	}
	return ""
}

func (h *Hub) isBgEnabled() bool {
	var val string
	err := h.db.QueryRow(`SELECT value FROM settings WHERE key = 'bg_enabled'`).Scan(&val)
	if err != nil {
		return true
	}
	return val != "0"
}

func (h *Hub) setBgEnabled(enabled bool) {
	v := "0"
	if enabled {
		v = "1"
	}
	_, _ = h.db.Exec(`INSERT INTO settings (key, value) VALUES ('bg_enabled', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, v)
}

func (h *Hub) handleGetBg(w http.ResponseWriter, r *http.Request) {
	if !h.isBgEnabled() {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	bgPath := h.findCustomBgFile()
	if bgPath == "" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	ext := strings.ToLower(filepath.Ext(bgPath))
	switch ext {
	case ".png":
		w.Header().Set("Content-Type", "image/png")
	case ".webp":
		w.Header().Set("Content-Type", "image/webp")
	default:
		w.Header().Set("Content-Type", "image/jpeg")
	}
	w.Header().Set("Cache-Control", "no-store")
	http.ServeFile(w, r, bgPath)
}

func (h *Hub) handleUploadBg(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	secret := strings.TrimSpace(r.Header.Get("X-Admin-Secret"))
	if h.resolveRole(secret) != "admin" {
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Doar Adminul poate schimba poza de fundal."})
		return
	}
	if err := r.ParseMultipartForm(12 << 20); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Fișier prea mare sau invalid."})
		return
	}
	file, header, err := r.FormFile("image")
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Lipsă imagine."})
		return
	}
	defer file.Close()

	ext := strings.ToLower(filepath.Ext(header.Filename))
	if ext != ".jpg" && ext != ".jpeg" && ext != ".png" && ext != ".webp" {
		ext = ".jpg"
	}

	for _, oldExt := range []string{".jpg", ".jpeg", ".png", ".webp"} {
		_ = os.Remove(filepath.Join(h.baseDir, "bg_custom"+oldExt))
	}

	outPath := filepath.Join(h.baseDir, "bg_custom"+ext)
	out, err := os.Create(outPath)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Nu pot salva imaginea local."})
		return
	}
	defer out.Close()

	if _, err := io.Copy(out, io.LimitReader(file, 12<<20)); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	h.setBgEnabled(true)
	h.broadcast("bg_update", map[string]any{"hasCustomBg": true, "ts": time.Now().UnixMilli()})
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "hasCustomBg": true})
}

func (h *Hub) handleRemoveBg(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	secret := strings.TrimSpace(r.Header.Get("X-Admin-Secret"))
	if h.resolveRole(secret) != "admin" {
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Doar Adminul poate elimina poza de fundal."})
		return
	}
	for _, name := range []string{"bg_custom.jpg", "bg_custom.jpeg", "bg_custom.png", "bg_custom.webp", "background.jpg", "background.png", "1 new haimana.jpg", "1 new haimana_2.jpg"} {
		_ = os.Remove(filepath.Join(h.baseDir, name))
	}
	h.setBgEnabled(false)
	h.broadcast("bg_update", map[string]any{"hasCustomBg": false, "ts": time.Now().UnixMilli()})
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "hasCustomBg": false})
}

func (h *Hub) handleImportTracks(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	secret := strings.TrimSpace(r.Header.Get("X-Staff-Secret"))
	role := h.resolveRole(secret)
	if role != "admin" && role != "moderator" {
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Doar Adminii și Moderatorii pot încărca lista de piese."})
		return
	}

	var lines []string
	// Suportă fie fișier .txt încărcat prin multipart, fie cale locală pe disc în JSON
	if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		if err := r.ParseMultipartForm(4 << 20); err != nil {
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Fișier invalid."})
			return
		}
		f, _, err := r.FormFile("tracksFile")
		if err != nil {
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Selectează un fișier .txt."})
			return
		}
		defer f.Close()
		data, err := io.ReadAll(io.LimitReader(f, 2<<20))
		if err != nil {
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Eroare la citirea fișierului."})
			return
		}
		lines = strings.Split(string(data), "\n")
	} else {
		var req struct {
			FilePath string `json:"filePath"`
			RawText  string `json:"rawText"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if strings.TrimSpace(req.FilePath) != "" {
			p := strings.TrimSpace(req.FilePath)
			if !filepath.IsAbs(p) {
				p = filepath.Join(h.baseDir, p)
			}
			data, err := os.ReadFile(p)
			if err != nil {
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Nu pot citi fișierul de la calea specificată: " + err.Error()})
				return
			}
			lines = strings.Split(string(data), "\n")
		} else if strings.TrimSpace(req.RawText) != "" {
			lines = strings.Split(req.RawText, "\n")
		}
	}

	var tracks []string
	for _, ln := range lines {
		t := strings.TrimSpace(strings.TrimSuffix(ln, "\r"))
		if t != "" {
			tracks = append(tracks, t)
		}
	}
	if len(tracks) == 0 {
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Fișierul .txt nu conține piese."})
		return
	}

	h.addSongsToHistory(tracks, true)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "count": len(tracks)})
}

func withEmbedHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Del("X-Frame-Options")
		w.Header().Set("Content-Security-Policy", "frame-ancestors *")
		next.ServeHTTP(w, r)
	})
}

func (h *Hub) getSlowMode() int {
	var val string
	err := h.db.QueryRow(`SELECT value FROM settings WHERE key = 'slow_mode'`).Scan(&val)
	if err != nil {
		return h.cfg.SlowModeSec
	}
	n, err := strconv.Atoi(val)
	if err != nil || n < 0 {
		return h.cfg.SlowModeSec
	}
	return n
}

func (h *Hub) setSlowMode(sec int) {
	if sec < 0 {
		sec = 0
	}
	if sec > 120 {
		sec = 120
	}
	_, _ = h.db.Exec(`
		INSERT INTO settings (key, value) VALUES ('slow_mode', ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value
	`, strconv.Itoa(sec))
}

func matchesAnyRole(input string, list []RoleCredential) bool {
	inBytes := []byte(input)
	for _, item := range list {
		if item.Secret == "" {
			continue
		}
		if subtle.ConstantTimeCompare(inBytes, []byte(item.Secret)) == 1 {
			return true
		}
	}
	return false
}

func (h *Hub) resolveRole(secret string) string {
	s := strings.TrimSpace(secret)
	if s == "" {
		return "user"
	}
	h.mu.RLock()
	admins := h.cfg.AdminSecrets
	mods := h.cfg.ModSecrets
	h.mu.RUnlock()

	if matchesAnyRole(s, admins) {
		return "admin"
	}
	if matchesAnyRole(s, mods) {
		return "moderator"
	}
	return "user"
}

func cleanUsername(raw string) string {
	s := strings.TrimSpace(raw)
	replacer := strings.NewReplacer("<", "", ">", "", "&", "", "\"", "", "'", "", "`", "")
	s = replacer.Replace(s)
	runes := []rune(s)
	if len(runes) > 24 {
		runes = runes[:24]
	}
	return strings.TrimSpace(string(runes))
}

func cleanText(raw string) string {
	s := strings.TrimSpace(raw)
	runes := []rune(s)
	if len(runes) > 500 {
		runes = runes[:500]
	}
	return strings.TrimSpace(string(runes))
}

func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		if len(parts) > 0 && strings.TrimSpace(parts[0]) != "" {
			return strings.TrimSpace(parts[0])
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}

func romanDayName(t time.Time) string {
	switch t.Weekday() {
	case time.Monday:
		return "Luni"
	case time.Tuesday:
		return "Marți"
	case time.Wednesday:
		return "Miercuri"
	case time.Thursday:
		return "Joi"
	case time.Friday:
		return "Vineri"
	case time.Saturday:
		return "Sâmbătă"
	default:
		return "Duminică"
	}
}

func (h *Hub) recordLogin(username, role, ip string, ts time.Time) {
	_, _ = h.db.Exec(`
		INSERT INTO login_logs (username, role, ip_address, day_name, date_str, time_str, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`, username, role, ip, romanDayName(ts), ts.Format("02.01.2006"), ts.Format("15:04"), ts.UnixMilli())
}

func (h *Hub) isBanned(username, ip string) (bool, string) {
	nowMs := time.Now().UnixMilli()
	_, _ = h.db.Exec(`DELETE FROM bans WHERE expires_at > 0 AND expires_at <= ?`, nowMs)

	var reason, durLbl string
	var expAt int64
	err := h.db.QueryRow(`
		SELECT reason, duration_label, expires_at FROM bans
		WHERE ((target_type = 'username' AND LOWER(target_value) = LOWER(?))
		   OR (target_type = 'ip' AND target_value = ?))
		  AND (expires_at = 0 OR expires_at > ?)
		LIMIT 1
	`, username, ip, nowMs).Scan(&reason, &durLbl, &expAt)
	if err == sql.ErrNoRows {
		return false, ""
	}
	if err != nil {
		return false, ""
	}
	info := durLbl
	if expAt > 0 {
		remHrs := (expAt - nowMs) / (1000 * 3600)
		if remHrs < 1 {
			remHrs = 1
		}
		info = fmt.Sprintf("%s (~%dh rămase)", durLbl, remHrs)
	}
	if reason != "" {
		return true, info + " - " + reason
	}
	return true, info
}

func (h *Hub) addBanWithDuration(targetType, targetValue, durationKey, reason, bannedBy string) (string, int64) {
	now := time.Now()
	var durLbl string
	var expAt int64

	switch durationKey {
	case "24h":
		durLbl = "24 ore / 1 zi"
		expAt = now.Add(24 * time.Hour).UnixMilli()
	case "72h":
		durLbl = "72 ore / 3 zile"
		expAt = now.Add(72 * time.Hour).UnixMilli()
	case "336h":
		durLbl = "336 ore / 14 zile"
		expAt = now.Add(336 * time.Hour).UnixMilli()
	case "720h":
		durLbl = "720 ore / 30 zile"
		expAt = now.Add(720 * time.Hour).UnixMilli()
	default:
		durLbl = "Permanent"
		expAt = 0
	}

	_, _ = h.db.Exec(`
		INSERT OR REPLACE INTO bans (target_type, target_value, duration_label, expires_at, reason, banned_by, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`, targetType, targetValue, durLbl, expAt, reason, bannedBy, now.UnixMilli())

	return durLbl, expAt
}

func (h *Hub) removeBanByTarget(targetType, targetValue string) {
	if targetType == "ip" {
		_, _ = h.db.Exec(`DELETE FROM bans WHERE target_type = 'ip' AND target_value = ?`, targetValue)
		return
	}
	_, _ = h.db.Exec(`DELETE FROM bans WHERE target_type = 'username' AND LOWER(target_value) = LOWER(?)`, targetValue)
}

func (h *Hub) recentRoomMessages(roomID int64, beforeID int64, limit int) []ChatMessage {
	var rows *sql.Rows
	var err error
	if beforeID > 0 {
		rows, err = h.db.Query(`
			SELECT id, room_id, username, role, text, COALESCE(reply_to_id,0), COALESCE(reply_user,''), COALESCE(reply_text,''),
			       has_bad_word, COALESCE(bad_words,''), created_at, deleted, COALESCE(deleted_by,'')
			FROM messages
			WHERE room_id = ? AND id < ?
			ORDER BY id DESC LIMIT ?
		`, roomID, beforeID, limit)
	} else {
		rows, err = h.db.Query(`
			SELECT id, room_id, username, role, text, COALESCE(reply_to_id,0), COALESCE(reply_user,''), COALESCE(reply_text,''),
			       has_bad_word, COALESCE(bad_words,''), created_at, deleted, COALESCE(deleted_by,'')
			FROM messages
			WHERE room_id = ?
			ORDER BY id DESC LIMIT ?
		`, roomID, limit)
	}
	if err != nil {
		return []ChatMessage{}
	}
	defer rows.Close()

	var list []ChatMessage
	for rows.Next() {
		var m ChatMessage
		if err := rows.Scan(&m.ID, &m.RoomID, &m.Username, &m.Role, &m.Text, &m.ReplyToID, &m.ReplyUser, &m.ReplyText,
			&m.HasBadWord, &m.BadWords, &m.CreatedAt, &m.Deleted, &m.DeletedBy); err == nil {
			list = append(list, m)
		}
	}
	for i, j := 0, len(list)-1; i < j; i, j = i+1, j-1 {
		list[i], list[j] = list[j], list[i]
	}
	if list == nil {
		return []ChatMessage{}
	}
	return list
}

func (h *Hub) handleHealth(w http.ResponseWriter, r *http.Request) {
	h.mu.RLock()
	online := len(h.clients)
	np := h.nowPlaying
	h.mu.RUnlock()

	hasBg := h.isBgEnabled() && h.findCustomBgFile() != ""
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":            "ok",
		"service":           "Haimana Radio Chat",
		"online":            online,
		"nowPlaying":        np,
		"slow_mode_seconds": h.getSlowMode(),
		"hasCustomBg":       hasBg,
	})
}

func (h *Hub) handleChatPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = chatHTMLTemplate.Execute(w, nil)
}

func (c *Client) sendEvent(eventType string, data any) {
	payload, err := json.Marshal(OutgoingEvent{Type: eventType, Data: data})
	if err != nil {
		return
	}
	select {
	case c.send <- payload:
	default:
	}
}

func (h *Hub) broadcast(eventType string, data any) {
	payload, err := json.Marshal(OutgoingEvent{Type: eventType, Data: data})
	if err != nil {
		return
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	for c := range h.clients {
		if c.username == "" {
			continue
		}
		select {
		case c.send <- payload:
		default:
		}
	}
}

func (h *Hub) broadcastToRoom(roomID int64, eventType string, data any) {
	room, ok := h.getRoomByID(roomID)
	if !ok {
		return
	}
	payload, err := json.Marshal(OutgoingEvent{Type: eventType, Data: data})
	if err != nil {
		return
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	for c := range h.clients {
		if c.username == "" || c.roomID != roomID {
			continue
		}
		if !canAccessRoom(c.role, room.AccessType) {
			continue
		}
		select {
		case c.send <- payload:
		default:
		}
	}
}

func (h *Hub) broadcastToStaff(eventType string, data any) {
	payload, err := json.Marshal(OutgoingEvent{Type: eventType, Data: data})
	if err != nil {
		return
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	for c := range h.clients {
		if c.username == "" {
			continue
		}
		if c.role == "admin" || c.role == "moderator" {
			select {
			case c.send <- payload:
			default:
			}
		}
	}
}

func (h *Hub) getUserBadCount(username string) int {
	var cnt int
	_ = h.db.QueryRow(`SELECT COUNT(*) FROM bad_word_hits WHERE LOWER(username) = LOWER(?)`, username).Scan(&cnt)
	return cnt
}

func (h *Hub) broadcastUsers() {
	nowMs := time.Now().UnixMilli()
	h.mu.RLock()
	rawClients := make([]*Client, 0, len(h.clients))
	for c := range h.clients {
		if c.username != "" {
			rawClients = append(rawClients, c)
		}
	}
	h.mu.RUnlock()

	users := make([]UserInfo, 0, len(rawClients))
	for _, c := range rawClients {
		h.mu.RLock()
		alertExp := h.badWordAlert[strings.ToLower(c.username)]
		h.mu.RUnlock()
		users = append(users, UserInfo{
			ID:        c.id,
			Username:  c.username,
			Role:      c.role,
			RoomID:    c.roomID,
			BadAlert:  alertExp > nowMs,
			BadCount:  h.getUserBadCount(c.username),
			SessionAt: c.joinedAt,
		})
	}
	h.broadcast("users_update", users)
}

func (h *Hub) findClientByUsername(name string) *Client {
	h.mu.RLock()
	defer h.mu.RUnlock()
	for c := range h.clients {
		if c.username != "" && strings.EqualFold(c.username, name) {
			return c
		}
	}
	return nil
}

func (h *Hub) isNameTaken(name string, excludeID string) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	for c := range h.clients {
		if c.id != excludeID && c.username != "" && strings.EqualFold(c.username, name) {
			return true
		}
	}
	return false
}

func (h *Hub) handleWS(w http.ResponseWriter, r *http.Request) {
	conn, err := h.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}

	client := &Client{
		id:     fmt.Sprintf("u_%d", time.Now().UnixNano()),
		ip:     clientIP(r),
		roomID: 1,
		conn:   conn,
		send:   make(chan []byte, 128),
	}

	h.mu.Lock()
	h.clients[client] = true
	h.mu.Unlock()

	go h.writePump(client)
	h.readPump(client)
}

func (h *Hub) writePump(c *Client) {
	ticker := time.NewTicker(25 * time.Second)
	defer func() {
		ticker.Stop()
		_ = c.conn.Close()
	}()
	for {
		select {
		case msg, ok := <-c.send:
			_ = c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if !ok {
				_ = c.conn.WriteMessage(websocket.CloseMessage, []byte{})
				return
			}
			if err := c.conn.WriteMessage(websocket.TextMessage, msg); err != nil {
				return
			}
		case <-ticker.C:
			_ = c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := c.conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		}
	}
}

func (h *Hub) readPump(c *Client) {
	defer func() {
		h.mu.Lock()
		delete(h.clients, c)
		h.mu.Unlock()
		close(c.send)
		_ = c.conn.Close()
		if c.username != "" {
			h.broadcastUsers()
		}
	}()

	_ = c.conn.SetReadDeadline(time.Now().Add(60 * time.Second))
	c.conn.SetPongHandler(func(string) error {
		_ = c.conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		return nil
	})

	for {
		_, raw, err := c.conn.ReadMessage()
		if err != nil {
			break
		}
		_ = c.conn.SetReadDeadline(time.Now().Add(60 * time.Second))

		var ev IncomingEvent
		if err := json.Unmarshal(raw, &ev); err != nil {
			continue
		}

		switch ev.Type {
		case "join":
			var p struct {
				Username    string `json:"username"`
				StaffSecret string `json:"staffSecret"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			name := cleanUsername(p.Username)
			if len([]rune(name)) < 2 {
				c.sendEvent("auth_error", map[string]string{"message": "Numele trebuie să aibă cel puțin 2 caractere."})
				continue
			}
			if banned, info := h.isBanned(name, c.ip); banned {
				c.sendEvent("auth_error", map[string]string{"message": "Acces restricționat (BLOCAT): " + info})
				continue
			}
			if h.isNameTaken(name, c.id) {
				c.sendEvent("auth_error", map[string]string{"message": "Acest nume este deja activ în chat."})
				continue
			}

			now := time.Now()
			c.username = name
			c.role = h.resolveRole(p.StaffSecret)
			c.roomID = 1
			c.joinedAt = now.UnixMilli()

			h.recordLogin(c.username, c.role, c.ip, now)

			rooms := h.getRoomsForRole(c.role)
			if len(rooms) > 0 {
				c.roomID = rooms[0].ID
			}

			h.mu.RLock()
			np := h.nowPlaying
			pin := h.pinnedMsg
			hist := append([]string(nil), h.songHistory...)
			h.mu.RUnlock()

			payload := map[string]any{
				"rooms":           rooms,
				"currentRoomId":   c.roomID,
				"messages":        h.recentRoomMessages(c.roomID, 0, 80),
				"me":              UserInfo{ID: c.id, Username: c.username, Role: c.role, RoomID: c.roomID, SessionAt: c.joinedAt},
				"slowModeSeconds": h.getSlowMode(),
				"hasCustomBg":     h.isBgEnabled() && h.findCustomBgFile() != "",
				"nowPlaying":      np,
				"pinnedMsg":       pin,
				"songHistory":     hist,
				"dedications":     h.getDedications(60),
				"badWords":        h.getBadWordsList(),
				"badWordHits":     h.getBadWordHits(100),
			}
			if c.role == "admin" || c.role == "moderator" {
				payload["preferences"] = h.getPreferences(100)
				payload["bans"] = h.getActiveBans()
			}
			if c.role == "admin" {
				payload["staffKeys"] = h.getStaffListSanitized()
				payload["loginLogs"] = h.getLoginLogs(200)
			}

			c.sendEvent("history", payload)
			h.broadcastUsers()
			h.broadcastToRoom(c.roomID, "system_notice", map[string]any{
				"room_id": c.roomID,
				"text":    c.username + " a intrat în chatul Haimana Radio.",
			})

		case "switch_room":
			if c.username == "" {
				continue
			}
			var p struct {
				RoomID int64 `json:"roomId"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			rm, ok := h.getRoomByID(p.RoomID)
			if !ok || !canAccessRoom(c.role, rm.AccessType) {
				c.sendEvent("chat_error", map[string]string{"message": "Nu ai acces la această cameră."})
				continue
			}
			c.roomID = rm.ID
			c.sendEvent("room_messages", map[string]any{
				"roomId":   rm.ID,
				"messages": h.recentRoomMessages(rm.ID, 0, 80),
			})
			h.broadcastUsers()

		case "create_room":
			if c.role != "admin" {
				c.sendEvent("chat_error", map[string]string{"message": "Doar Adminul poate crea camere."})
				continue
			}
			var p struct {
				Name       string `json:"name"`
				AccessType string `json:"accessType"` // "all", "staff", "admin"
			}
			_ = json.Unmarshal(ev.Data, &p)
			name := cleanUsername(p.Name)
			if len([]rune(name)) < 2 {
				c.sendEvent("chat_error", map[string]string{"message": "Numele camerei trebuie să aibă cel puțin 2 caractere."})
				continue
			}
			acc := "all"
			if p.AccessType == "staff" || p.AccessType == "admin" {
				acc = p.AccessType
			}
			_, err := h.db.Exec(`INSERT INTO rooms (name, access_type, is_system, created_at) VALUES (?, ?, 0, ?)`,
				name, acc, time.Now().UnixMilli())
			if err != nil {
				c.sendEvent("chat_error", map[string]string{"message": "Nu am putut salva camera."})
				continue
			}
			h.pushRoomsToAll()

		case "delete_room":
			if c.role != "admin" {
				c.sendEvent("chat_error", map[string]string{"message": "Doar Adminul poate șterge camere."})
				continue
			}
			var p struct {
				RoomID int64 `json:"roomId"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			rm, ok := h.getRoomByID(p.RoomID)
			if !ok {
				continue
			}
			if rm.IsSystem == 1 {
				c.sendEvent("chat_error", map[string]string{"message": "Camerele de sistem nu pot fi șterse."})
				continue
			}
			_, _ = h.db.Exec(`DELETE FROM messages WHERE room_id = ?`, rm.ID)
			_, _ = h.db.Exec(`DELETE FROM rooms WHERE id = ?`, rm.ID)
			h.pushRoomsToAll()

		case "load_older":
			if c.username == "" {
				continue
			}
			var p struct {
				RoomID   int64 `json:"roomId"`
				BeforeID int64 `json:"beforeId"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			rm, ok := h.getRoomByID(p.RoomID)
			if !ok || !canAccessRoom(c.role, rm.AccessType) {
				continue
			}
			c.sendEvent("older_messages", map[string]any{
				"roomId":   rm.ID,
				"messages": h.recentRoomMessages(rm.ID, p.BeforeID, 50),
			})

		case "typing":
			if c.username == "" {
				continue
			}
			h.broadcastToRoom(c.roomID, "typing", map[string]any{
				"roomId":   c.roomID,
				"username": c.username,
				"role":     c.role,
			})

		case "set_now_playing":
			if c.role != "admin" && c.role != "moderator" {
				c.sendEvent("chat_error", map[string]string{"message": "Doar Adminii și Moderatorii pot actualiza piesa live."})
				continue
			}
			var p struct {
				Title string `json:"title"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			title := cleanText(p.Title)
			if title == "" {
				continue
			}
			h.addSongsToHistory([]string{title}, true)

		case "set_pin":
			if c.role != "admin" {
				c.sendEvent("chat_error", map[string]string{"message": "Doar Adminul poate seta mesajul fixat."})
				continue
			}
			var p struct {
				Text string `json:"text"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			pin := cleanText(p.Text)
			h.mu.Lock()
			h.pinnedMsg = pin
			h.mu.Unlock()
			_, _ = h.db.Exec(`INSERT INTO settings (key, value) VALUES ('pinned_msg', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, pin)
			h.broadcast("pin_update", map[string]string{"pinnedMsg": pin})

		case "add_dedication":
			if c.username == "" {
				continue
			}
			var p struct {
				Recipient string `json:"recipient"`
				Song      string `json:"song"`
				Note      string `json:"note"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			song := cleanText(p.Song)
			if song == "" {
				c.sendEvent("chat_error", map[string]string{"message": "Scrie numele piesei pentru dedicație."})
				continue
			}
			rec := cleanUsername(p.Recipient)
			note := cleanText(p.Note)
			now := time.Now().UnixMilli()
			_, _ = h.db.Exec(`INSERT INTO dedications (sender, recipient, song, note, created_at) VALUES (?, ?, ?, ?, ?)`,
				c.username, rec, song, note, now)
			h.broadcast("dedications_update", h.getDedications(60))

		case "add_preference":
			if c.username == "" {
				continue
			}
			var p struct {
				Preference string `json:"preference"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			pref := cleanText(p.Preference)
			if pref == "" {
				c.sendEvent("chat_error", map[string]string{"message": "Scrie preferința ta."})
				continue
			}
			now := time.Now().UnixMilli()
			_, _ = h.db.Exec(`INSERT INTO preferences (username, preference, created_at) VALUES (?, ?, ?)`,
				c.username, pref, now)
			h.broadcastToStaff("preferences_update", h.getPreferences(100))
			c.sendEvent("system_notice", map[string]any{
				"room_id": c.roomID,
				"text":    "Preferința ta a fost trimisă către Admini.",
			})

		case "add_bad_word":
			if c.role != "admin" && c.role != "moderator" {
				c.sendEvent("chat_error", map[string]string{"message": "Doar Adminii și Moderatorii pot adăuga cuvinte interzise."})
				continue
			}
			var p struct {
				Word string `json:"word"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			w := strings.ToLower(strings.TrimSpace(p.Word))
			if len([]rune(w)) < 2 {
				c.sendEvent("chat_error", map[string]string{"message": "Cuvântul trebuie să aibă cel puțin 2 caractere."})
				continue
			}
			_, _ = h.db.Exec(`INSERT OR IGNORE INTO bad_words (word, added_by, created_at) VALUES (?, ?, ?)`,
				w, c.username, time.Now().UnixMilli())
			h.reloadBadWords()
			h.broadcastToStaff("bad_words_update", h.getBadWordsList())

		case "remove_bad_word":
			if c.role != "admin" && c.role != "moderator" {
				c.sendEvent("chat_error", map[string]string{"message": "Doar Adminii și Moderatorii pot scoate cuvinte interzise."})
				continue
			}
			var p struct {
				Word string `json:"word"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			w := strings.ToLower(strings.TrimSpace(p.Word))
			_, _ = h.db.Exec(`DELETE FROM bad_words WHERE LOWER(word) = LOWER(?)`, w)
			h.reloadBadWords()
			h.broadcastToStaff("bad_words_update", h.getBadWordsList())

		case "get_user_conversation":
			if c.role != "admin" && c.role != "moderator" {
				c.sendEvent("chat_error", map[string]string{"message": "Doar Adminii și Moderatorii pot inspecta conversațiile."})
				continue
			}
			var p struct {
				Username string `json:"username"`
				SinceMs  int64  `json:"sinceMs"`
				UntilMs  int64  `json:"untilMs"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			target := cleanUsername(p.Username)
			if target == "" {
				continue
			}
			since := p.SinceMs
			if since <= 0 {
				if tc := h.findClientByUsername(target); tc != nil {
					since = tc.joinedAt
				}
			}
			conv := h.getUserSessionConversation(target, since, p.UntilMs)
			c.sendEvent("user_conversation", map[string]any{
				"username": target,
				"sinceMs":  since,
				"messages": conv,
			})

		case "refresh_admin_data":
			if c.role == "admin" {
				c.sendEvent("admin_data", map[string]any{
					"loginLogs":   h.getLoginLogs(200),
					"bans":        h.getActiveBans(),
					"preferences": h.getPreferences(100),
					"badWordHits": h.getBadWordHits(100),
					"badWords":    h.getBadWordsList(),
				})
			} else if c.role == "moderator" {
				c.sendEvent("mod_data", map[string]any{
					"bans":        h.getActiveBans(),
					"preferences": h.getPreferences(100),
					"badWordHits": h.getBadWordHits(100),
					"badWords":    h.getBadWordsList(),
				})
			}

		case "add_staff_key":
			if c.role != "admin" {
				c.sendEvent("chat_error", map[string]string{"message": "Doar Adminul poate adăuga moderatori sau admini."})
				continue
			}
			var p struct {
				Role   string `json:"role"`
				Label  string `json:"label"`
				Secret string `json:"secret"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			role := strings.ToLower(strings.TrimSpace(p.Role))
			secret := strings.TrimSpace(p.Secret)
			label := cleanUsername(p.Label)
			if role != "moderator" && role != "admin" {
				c.sendEvent("chat_error", map[string]string{"message": "Rol invalid."})
				continue
			}
			if len([]rune(secret)) < 4 {
				c.sendEvent("chat_error", map[string]string{"message": "Parola/cheia trebuie să aibă cel puțin 4 caractere."})
				continue
			}
			if label == "" {
				if role == "admin" {
					label = "Admin"
				} else {
					label = "Moderator"
				}
			}
			_, err := h.db.Exec(`
				INSERT INTO staff_keys (role, label, secret, created_at)
				VALUES (?, ?, ?, ?)
				ON CONFLICT(secret) DO UPDATE SET role = excluded.role, label = excluded.label
			`, role, label, secret, time.Now().UnixMilli())
			if err != nil {
				c.sendEvent("chat_error", map[string]string{"message": "Nu am putut salva cheia."})
				continue
			}
			h.reloadRolesFromDB()
			h.syncConfigFile()
			c.sendEvent("staff_keys_update", h.getStaffListSanitized())

		case "remove_staff_key":
			if c.role != "admin" {
				c.sendEvent("chat_error", map[string]string{"message": "Doar Adminul poate elimina moderatori sau admini."})
				continue
			}
			var p struct {
				ID string `json:"id"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			idNum, err := strconv.ParseInt(strings.TrimSpace(p.ID), 10, 64)
			if err != nil || idNum <= 0 {
				continue
			}
			var totalAdmins int
			_ = h.db.QueryRow(`SELECT COUNT(*) FROM staff_keys WHERE role = 'admin'`).Scan(&totalAdmins)
			var targetRole string
			_ = h.db.QueryRow(`SELECT role FROM staff_keys WHERE id = ?`, idNum).Scan(&targetRole)
			if targetRole == "admin" && totalAdmins <= 1 {
				c.sendEvent("chat_error", map[string]string{"message": "Trebuie să rămână cel puțin un Admin activ."})
				continue
			}
			_, _ = h.db.Exec(`DELETE FROM staff_keys WHERE id = ?`, idNum)
			h.reloadRolesFromDB()
			h.syncConfigFile()
			c.sendEvent("staff_keys_update", h.getStaffListSanitized())

		case "message":
			if c.username == "" {
				c.sendEvent("auth_error", map[string]string{"message": "Conectează-te mai întâi."})
				continue
			}
			rm, ok := h.getRoomByID(c.roomID)
			if !ok || !canAccessRoom(c.role, rm.AccessType) {
				c.sendEvent("chat_error", map[string]string{"message": "Nu ai acces la camera curentă."})
				continue
			}

			var p struct {
				Text      string `json:"text"`
				ReplyToID int64  `json:"replyToId"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			txt := cleanText(p.Text)
			if txt == "" {
				continue
			}

			if strings.HasPrefix(txt, "/") {
				h.handleCommand(c, txt)
				continue
			}

			nowMs := time.Now().UnixMilli()
			h.mu.RLock()
			muteExp := h.mutedUntil[strings.ToLower(c.username)]
			h.mu.RUnlock()
			if muteExp > nowMs {
				rem := (muteExp-nowMs)/1000 + 1
				c.sendEvent("chat_error", map[string]string{
					"message": fmt.Sprintf("Ai primit mute. Mai așteaptă %ds.", rem),
				})
				continue
			}

			// Anti-spam mesaje identice în mai puțin de 3 secunde
			if c.role == "user" && c.lastText == txt && (nowMs-c.lastMsgTime) < 3000 {
				c.sendEvent("chat_error", map[string]string{"message": "Nu trimite același mesaj de mai multe ori rapid."})
				continue
			}

			slow := int64(h.getSlowMode())
			if c.role == "user" && slow > 0 {
				elapsed := (nowMs - c.lastMsgTime) / 1000
				if c.lastMsgTime > 0 && elapsed < slow {
					c.sendEvent("chat_error", map[string]string{
						"message": fmt.Sprintf("Slow mode activ: așteaptă %ds între mesaje.", slow-elapsed),
					})
					continue
				}
			}

			c.lastMsgTime = nowMs
			c.lastText = txt

			var replyUser, replyText string
			if p.ReplyToID > 0 {
				_ = h.db.QueryRow(`SELECT username, text FROM messages WHERE id = ? AND deleted = 0`, p.ReplyToID).Scan(&replyUser, &replyText)
				if replyText != "" {
					runes := []rune(replyText)
					if len(runes) > 90 {
						replyText = string(runes[:90]) + "..."
					}
				}
			}

			matchedBad := h.detectBadWords(txt)
			hasBad := 0
			badJoined := ""
			if len(matchedBad) > 0 {
				hasBad = 1
				badJoined = strings.Join(matchedBad, ", ")
				for _, bw := range matchedBad {
					_, _ = h.db.Exec(`
						INSERT INTO bad_word_hits (username, role, ip_address, room_id, word, message, session_at, created_at)
						VALUES (?, ?, ?, ?, ?, ?, ?, ?)
					`, c.username, c.role, c.ip, c.roomID, bw, txt, c.joinedAt, nowMs)
				}
				h.mu.Lock()
				h.badWordAlert[strings.ToLower(c.username)] = nowMs + 120000 // semnal luminos 2 minute
				h.mu.Unlock()
			}

			res, err := h.db.Exec(`
				INSERT INTO messages (room_id, username, role, text, ip_address, reply_to_id, reply_user, reply_text, has_bad_word, bad_words, created_at, deleted, deleted_by)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, '')
			`, c.roomID, c.username, c.role, txt, c.ip, p.ReplyToID, replyUser, replyText, hasBad, badJoined, nowMs)
			if err != nil {
				continue
			}
			msgID, _ := res.LastInsertId()

			msgObj := ChatMessage{
				ID:         msgID,
				RoomID:     c.roomID,
				Username:   c.username,
				Role:       c.role,
				Text:       txt,
				ReplyToID:  p.ReplyToID,
				ReplyUser:  replyUser,
				ReplyText:  replyText,
				HasBadWord: hasBad,
				BadWords:   badJoined,
				CreatedAt:  nowMs,
				Deleted:    0,
			}

			h.broadcastToRoom(c.roomID, "message", msgObj)

			if hasBad == 1 {
				h.broadcastToStaff("bad_word_alert", map[string]any{
					"username":  c.username,
					"role":      c.role,
					"ip":        c.ip,
					"roomId":    c.roomID,
					"words":     badJoined,
					"message":   txt,
					"sessionAt": c.joinedAt,
					"atMs":      nowMs,
					"hits":      h.getBadWordHits(100),
				})
				h.broadcastUsers()
			}

		case "delete_message":
			if c.role != "admin" && c.role != "moderator" {
				c.sendEvent("chat_error", map[string]string{"message": "Nu ai permisiuni de moderare."})
				continue
			}
			var p struct {
				ID int64 `json:"id"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			if p.ID > 0 {
				var rmID int64
				_ = h.db.QueryRow(`SELECT room_id FROM messages WHERE id = ?`, p.ID).Scan(&rmID)
				_, _ = h.db.Exec(`UPDATE messages SET deleted = 1, deleted_by = ? WHERE id = ?`, c.username, p.ID)
				h.broadcastToRoom(rmID, "message_deleted", map[string]any{"id": p.ID, "roomId": rmID, "deletedBy": c.username})
			}

		case "mod_action":
			if c.role != "admin" && c.role != "moderator" {
				c.sendEvent("chat_error", map[string]string{"message": "Nu ai permisiuni de moderare."})
				continue
			}
			var p struct {
				Action     string `json:"action"`
				TargetType string `json:"targetType"`
				Username   string `json:"username"`
				Duration   string `json:"duration"`
				Minutes    int    `json:"minutes"`
				Reason     string `json:"reason"`
				Seconds    int    `json:"seconds"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			h.executeAction(c, p.Action, p.TargetType, p.Username, p.Duration, p.Minutes, p.Reason, p.Seconds)
		}
	}
}

func (h *Hub) pushRoomsToAll() {
	h.mu.RLock()
	list := make([]*Client, 0, len(h.clients))
	for c := range h.clients {
		if c.username != "" {
			list = append(list, c)
		}
	}
	h.mu.RUnlock()

	for _, c := range list {
		rms := h.getRoomsForRole(c.role)
		valid := false
		for _, r := range rms {
			if r.ID == c.roomID {
				valid = true
				break
			}
		}
		if !valid && len(rms) > 0 {
			c.roomID = rms[0].ID
		}
		c.sendEvent("rooms_update", map[string]any{
			"rooms":         rms,
			"currentRoomId": c.roomID,
			"messages":      h.recentRoomMessages(c.roomID, 0, 80),
		})
	}
	h.broadcastUsers()
}

func (h *Hub) handleCommand(c *Client, raw string) {
	if c.role != "admin" && c.role != "moderator" {
		c.sendEvent("chat_error", map[string]string{"message": "Comenzile sunt doar pentru Moderatori și Admini."})
		return
	}
	parts := strings.Fields(strings.TrimPrefix(raw, "/"))
	if len(parts) == 0 {
		return
	}
	cmd := strings.ToLower(parts[0])
	target := ""
	if len(parts) >= 2 {
		target = cleanUsername(parts[1])
	}

	switch cmd {
	case "mute":
		mins := 10
		if len(parts) >= 3 {
			if n, err := strconv.Atoi(parts[2]); err == nil {
				mins = n
			}
		}
		h.executeAction(c, "mute", "username", target, "", mins, "", 0)
	case "kick":
		reason := ""
		if len(parts) >= 3 {
			reason = strings.Join(parts[2:], " ")
		}
		h.executeAction(c, "kick", "username", target, "", 0, reason, 0)
	case "ban":
		dur := "24h"
		if c.role == "admin" {
			dur = "perm"
		}
		if len(parts) >= 3 {
			dur = parts[2]
		}
		h.executeAction(c, "ban", "username", target, dur, 0, "", 0)
	case "unban":
		h.executeAction(c, "unban", "username", target, "", 0, "", 0)
	case "slowmode":
		sec := 0
		if len(parts) >= 2 {
			if n, err := strconv.Atoi(parts[1]); err == nil {
				sec = n
			}
		}
		h.executeAction(c, "slowmode", "", "", "", 0, "", sec)
	case "clear":
		h.executeAction(c, "clear", "", "", "", 0, "", 0)
	default:
		c.sendEvent("chat_error", map[string]string{"message": "Comandă necunoscută: /" + cmd})
	}
}

func (h *Hub) executeAction(actor *Client, action, targetType, target, duration string, minutes int, reason string, seconds int) {
	switch action {
	case "mute":
		if target == "" {
			actor.sendEvent("chat_error", map[string]string{"message": "Specifică un nume de utilizator."})
			return
		}
		if minutes < 1 {
			minutes = 10
		}
		if minutes > 1440 {
			minutes = 1440
		}
		until := time.Now().Add(time.Duration(minutes) * time.Minute).UnixMilli()
		h.mu.Lock()
		h.mutedUntil[strings.ToLower(target)] = until
		h.mu.Unlock()
		h.broadcastToRoom(actor.roomID, "system_notice", map[string]any{
			"room_id": actor.roomID,
			"text":    fmt.Sprintf("%s a primit mute %d min de la %s.", target, minutes, actor.username),
		})

	case "kick":
		if target == "" {
			actor.sendEvent("chat_error", map[string]string{"message": "Specifică un nume de utilizator."})
			return
		}
		tc := h.findClientByUsername(target)
		if tc == nil {
			actor.sendEvent("chat_error", map[string]string{"message": "Utilizatorul nu este online."})
			return
		}
		if tc.role == "admin" && actor.role != "admin" {
			actor.sendEvent("chat_error", map[string]string{"message": "Nu poți da kick unui Admin."})
			return
		}
		msg := "Ai primit kick de la echipa de moderare."
		if reason != "" {
			msg = reason
		}
		tc.sendEvent("kicked", map[string]string{"reason": msg})
		_ = tc.conn.Close()
		h.broadcastToRoom(actor.roomID, "system_notice", map[string]any{
			"room_id": actor.roomID,
			"text":    fmt.Sprintf("%s a primit kick de la %s.", tc.username, actor.username),
		})

	case "ban":
		if actor.role != "admin" && actor.role != "moderator" {
			actor.sendEvent("chat_error", map[string]string{"message": "Nu ai permisiuni de blocare."})
			return
		}
		if target == "" {
			actor.sendEvent("chat_error", map[string]string{"message": "Specifică o țintă (nume sau IP)."})
			return
		}
		// Moderatorii au voie doar 24h sau 72h
		if actor.role != "admin" {
			if duration != "24h" && duration != "72h" {
				actor.sendEvent("chat_error", map[string]string{"message": "Moderatorii pot bloca doar pe 24 ore (1 zi) sau 72 ore (3 zile)."})
				return
			}
		}
		tc := h.findClientByUsername(target)
		if tc != nil && tc.role == "admin" && actor.role != "admin" {
			actor.sendEvent("chat_error", map[string]string{"message": "Nu poți bloca un Admin."})
			return
		}

		tType := "username"
		if targetType == "ip" {
			tType = "ip"
		}
		durLbl, _ := h.addBanWithDuration(tType, target, duration, reason, actor.username)

		if tc != nil {
			if tType == "username" && tc.ip != "" {
				h.addBanWithDuration("ip", tc.ip, duration, reason, actor.username)
			}
			tc.sendEvent("kicked", map[string]string{"reason": "Ai fost blocat (" + durLbl + ")."})
			_ = tc.conn.Close()
		}

		h.broadcastToRoom(actor.roomID, "system_notice", map[string]any{
			"room_id": actor.roomID,
			"text":    fmt.Sprintf("%s a fost blocat (%s) de %s.", target, durLbl, actor.username),
		})
		h.broadcastToStaff("bans_update", h.getActiveBans())

	case "unban":
		if actor.role != "admin" {
			actor.sendEvent("chat_error", map[string]string{"message": "Doar Adminii pot debloca utilizatori."})
			return
		}
		if target == "" {
			actor.sendEvent("chat_error", map[string]string{"message": "Specifică numele sau IP-ul pentru deblocare."})
			return
		}
		tType := "username"
		if targetType == "ip" {
			tType = "ip"
		}
		h.removeBanByTarget(tType, target)
		h.broadcastToStaff("bans_update", h.getActiveBans())
		actor.sendEvent("system_notice", map[string]any{
			"room_id": actor.roomID,
			"text":    fmt.Sprintf("Blocarea pentru %s a fost eliminată.", target),
		})

	case "slowmode":
		if actor.role != "admin" {
			actor.sendEvent("chat_error", map[string]string{"message": "Doar Adminii pot seta slow mode."})
			return
		}
		h.setSlowMode(seconds)
		cur := h.getSlowMode()
		h.broadcast("slowmode", map[string]int{"slowModeSeconds": cur})
		h.broadcast("system_notice", map[string]any{
			"room_id": actor.roomID,
			"text":    fmt.Sprintf("Slow mode setat la %ds de %s.", cur, actor.username),
		})

	case "clear":
		if actor.role != "admin" {
			actor.sendEvent("chat_error", map[string]string{"message": "Doar Adminii pot curăța camera."})
			return
		}
		_, _ = h.db.Exec(`UPDATE messages SET deleted = 1, deleted_by = ? WHERE room_id = ? AND deleted = 0`, actor.username, actor.roomID)
		h.broadcastToRoom(actor.roomID, "cleared", map[string]any{"roomId": actor.roomID, "clearedBy": actor.username})
	}
}

var chatHTMLTemplate = template.Must(template.New("chat").Parse(`<!DOCTYPE html>
<html lang="ro">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Haimana Radio Chat</title>
<style>
:root{
  --bg:#0b0e14;
  --p:rgba(19,24,34,0.9);
  --p2:rgba(31,38,52,0.94);
  --t:#f5f7fb;
  --m:#a5b0c2;
  --a:#ff5500;
  --b:rgba(255,255,255,0.12);
  --d:#e03131;
  --w:#f08c00;
  --ok:#2f9e44
}
*{box-sizing:border-box}
html,body{margin:0;padding:0;height:100%;background:var(--bg);color:var(--t);font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;position:relative;overflow:hidden}
.bg-layer{
  position:fixed;inset:0;z-index:0;pointer-events:none;
  background-position:center center;background-size:cover;background-repeat:no-repeat;
  background-image:
    radial-gradient(circle at 50% 35%, rgba(255,85,0,0.22), rgba(11,14,20,0.86) 65%),
    repeating-linear-gradient(90deg, rgba(255,255,255,0.025) 0 1px, transparent 1px 28px),
    repeating-linear-gradient(0deg, rgba(255,255,255,0.025) 0 1px, transparent 1px 28px);
}
.bg-overlay{
  position:fixed;inset:0;z-index:1;pointer-events:none;
  background:linear-gradient(180deg, rgba(9,12,18,0.68) 0%, rgba(9,12,18,0.84) 100%);
}
.hidden{display:none!important}
.wrap{position:relative;z-index:2;height:100%;display:flex;flex-direction:column}
.login{margin:auto;width:100%;max-width:410px;background:var(--p);backdrop-filter:blur(8px);border:1px solid var(--b);border-radius:16px;padding:22px;box-shadow:0 20px 50px rgba(0,0,0,0.65)}
.login-top{display:flex;align-items:center;justify-content:space-between;gap:8px}
.login h1{margin:10px 0 4px;font-size:1.35rem}.login p{margin:0 0 16px;color:var(--m);font-size:.88rem}
.live{background:var(--a);color:#fff;font-size:.7rem;font-weight:700;padding:3px 9px;border-radius:999px}
.admin-quick-btn{background:rgba(255,85,0,0.16);color:#ffb38a;border:1px solid rgba(255,85,0,0.45);padding:5px 10px;border-radius:8px;font-size:.76rem;font-weight:700;cursor:pointer}
label{display:flex;flex-direction:column;gap:5px;font-size:.82rem;margin-bottom:10px}
input,select,textarea{background:var(--p2);border:1px solid var(--b);color:var(--t);padding:7px 10px;border-radius:8px;font-size:.88rem;width:100%}
details{margin-bottom:12px;font-size:.83rem;color:var(--m)}details input{margin-top:8px}
button{cursor:pointer;border:none;border-radius:8px;font-weight:600;padding:7px 11px;font-size:.82rem}
.btn-p{background:var(--a);color:#fff}.btn-g{background:var(--p2);color:var(--t);border:1px solid var(--b)}
.btn-ok{background:var(--ok);color:#fff}.btn-w{background:var(--w);color:#111}.btn-d{background:var(--d);color:#fff}
.btn-xs{padding:4px 7px;font-size:.72rem}
.err{color:#ff7b7b;font-size:.84rem;min-height:18px;margin-top:8px}

.top{min-height:50px;background:var(--p);backdrop-filter:blur(8px);border-bottom:1px solid var(--b);padding:6px 12px;display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap}
.top-l,.top-r{display:flex;align-items:center;gap:6px;flex-wrap:wrap}
.dot{width:9px;height:9px;border-radius:50%;background:var(--ok)}
.badge{font-size:.68rem;padding:2px 7px;border-radius:999px;font-weight:700}
.r-user{background:#2b3140;color:#d0d7e2}.r-moderator{background:#1c7ed6;color:#fff}.r-admin{background:var(--a);color:#fff}

.nowbar{background:rgba(255,85,0,0.14);border-bottom:1px solid rgba(255,85,0,0.35);padding:5px 12px;display:flex;align-items:center;justify-content:space-between;gap:8px;font-size:.8rem;flex-wrap:wrap}
.pinbar{background:rgba(28,126,214,0.18);border-bottom:1px solid rgba(28,126,214,0.4);padding:5px 12px;font-size:.8rem;color:#cfe8ff}

.body{flex:1;min-height:0;display:flex}
.rooms-col{width:205px;background:var(--p);border-right:1px solid var(--b);padding:10px;display:flex;flex-direction:column;gap:6px;overflow-y:auto}
.rooms-col h4{margin:4px 0;font-size:.78rem;color:var(--m);text-transform:uppercase;letter-spacing:.04em}
.room-btn{width:100%;text-align:left;background:var(--p2);color:var(--t);border:1px solid var(--b);padding:7px 9px;border-radius:8px;display:flex;justify-content:space-between;align-items:center;gap:4px}
.room-btn.active{background:var(--a);color:#fff;border-color:var(--a)}
.room-tag{font-size:.65rem;padding:1px 5px;border-radius:5px;background:rgba(0,0,0,0.35)}

.main{flex:1;min-width:0;display:flex;flex-direction:column}
.alert{background:rgba(59,29,31,0.92);color:#ffa8a8;padding:7px 12px;font-size:.82rem;border-bottom:1px solid #6b2c2f}
.bad-banner{background:rgba(224,49,49,0.22);border-bottom:1px solid rgba(224,49,49,0.55);padding:6px 12px;display:flex;align-items:center;justify-content:space-between;gap:8px;font-size:.8rem;animation:pulseBad 1.1s infinite alternate}
@keyframes pulseBad{from{background:rgba(224,49,49,0.16)}to{background:rgba(224,49,49,0.38)}}

.msgs{flex:1;overflow-y:auto;padding:10px 12px;display:flex;flex-direction:column;gap:8px}
.msg{background:var(--p);backdrop-filter:blur(6px);border:1px solid var(--b);border-radius:10px;padding:8px 11px}
.msg.mention{border-color:rgba(255,85,0,0.75);box-shadow:0 0 0 1px rgba(255,85,0,0.3)}
.msg.badhit{border-color:rgba(255,65,65,0.85);background:rgba(55,15,20,0.85)}
.reply-box{font-size:.74rem;color:var(--m);background:rgba(255,255,255,0.05);border-left:2px solid var(--a);padding:3px 7px;margin-bottom:5px;border-radius:4px}
.m-head{display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:4px;font-size:.78rem}
.m-auth{font-weight:700;margin-right:6px}.m-time{color:var(--m);font-size:.72rem}
.m-txt{word-break:break-word;font-size:.9rem}.m-del{font-style:italic;color:var(--m);font-size:.82rem}
.del-btn{background:transparent;color:var(--m);padding:2px 6px;font-size:.72rem}.del-btn:hover{color:#ff6b6b}
.sys{text-align:center;color:#d6deeb;background:rgba(15,19,28,0.65);border-radius:8px;font-size:.76rem;padding:4px 8px;align-self:center}
.typing-bar{min-height:18px;padding:0 12px 4px;font-size:.75rem;color:#ffb38a}
.reply-preview{background:var(--p2);border-top:1px solid var(--b);padding:5px 12px;display:flex;justify-content:space-between;align-items:center;font-size:.78rem}
.emoji-bar{display:flex;gap:4px;padding:4px 12px 0;flex-wrap:wrap}
.emoji-btn{background:var(--p2);padding:3px 7px;font-size:.82rem;border-radius:6px}
.form{display:flex;gap:8px;padding:8px 12px 10px;background:var(--p);backdrop-filter:blur(8px);border-top:1px solid var(--b)}.form input{flex:1}

.side{width:300px;max-width:90vw;background:var(--p);backdrop-filter:blur(10px);border-left:1px solid var(--b);padding:12px;overflow-y:auto}
.side h3{margin:0 0 10px;font-size:.92rem}
.side h4{margin:12px 0 6px;font-size:.8rem;color:#ffd0b5;border-top:1px solid var(--b);padding-top:10px}
.ulist{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:6px}
.ulist li{display:flex;justify-content:space-between;align-items:center;gap:6px;background:var(--p2);padding:6px 8px;border-radius:7px;font-size:.82rem}
.led-signal{width:10px;height:10px;border-radius:50%;background:#ff2e2e;box-shadow:0 0 10px #ff2e2e,0 0 18px #ff2e2e;display:inline-block;animation:blinkLed .6s infinite alternate}
@keyframes blinkLed{from{opacity:.35;transform:scale(.85)}to{opacity:1;transform:scale(1.25)}}

.modal-backdrop{position:fixed;inset:0;z-index:50;background:rgba(5,7,11,0.78);backdrop-filter:blur(6px);display:flex;align-items:center;justify-content:center;padding:14px}
.modal-card{width:100%;max-width:960px;max-height:88vh;background:#121722;border:1px solid var(--b);border-radius:14px;display:flex;flex-direction:column;overflow:hidden;box-shadow:0 24px 60px rgba(0,0,0,0.8)}
.modal-head{padding:12px 16px;background:var(--p2);border-bottom:1px solid var(--b);display:flex;justify-content:space-between;align-items:center;gap:10px}
.modal-body{padding:14px 16px;overflow-y:auto;display:flex;flex-direction:column;gap:12px}
table{width:100%;border-collapse:collapse;font-size:.78rem}
th,td{border:1px solid var(--b);padding:6px 8px;text-align:left;vertical-align:top}
th{background:rgba(255,255,255,0.04)}
.song-slider-box{background:var(--p2);border:1px solid var(--b);border-radius:8px;padding:8px 10px;margin-bottom:8px}
.song-slider-box input[type="range"]{accent-color:var(--a);cursor:grab;margin-top:6px}
.card-item{background:var(--p2);border:1px solid var(--b);border-radius:8px;padding:8px 10px;font-size:.8rem}
.hint{font-size:.73rem;color:var(--m);line-height:1.35;margin:5px 0 0}
</style>
</head>
<body>
<div id="bgLayer" class="bg-layer"></div>
<div class="bg-overlay"></div>

<div class="wrap">
  <!-- LOGIN -->
  <section id="loginBox" class="login">
    <div class="login-top">
      <span class="live">HAIMANA RADIO • LIVE</span>
      <button id="adminLoginOpenBtn" class="admin-quick-btn" type="button">🔑 Login Admin</button>
    </div>
    <h1>Haimana Radio Chat</h1>
    <p>Sistem local & independent pentru radio, ascultători și echipă</p>
    <form id="loginForm">
      <label>Numele tău
        <input id="uInput" type="text" maxlength="24" placeholder="Ex: Ascultator sau DJ GOP Ovidiu" required />
      </label>
      <details id="staffDetails">
        <summary>Cheie Admin / Moderator (opțional)</summary>
        <input id="sInput" type="password" placeholder="Introdu cheia secretă..." />
      </details>
      <button class="btn-p" style="width:100%" type="submit">Intră în chat</button>
      <div id="lErr" class="err"></div>
    </form>
  </section>

  <!-- CHAT -->
  <section id="chatBox" class="wrap hidden">
    <div class="top">
      <div class="top-l">
        <span class="dot"></span>
        <strong>Haimana Radio</strong>
        <span id="myBadge" class="badge r-user">Ascultător</span>
        <span id="curRoomLabel" class="badge r-moderator">General Radio</span>
      </div>
      <div class="top-r">
        <span id="onCnt" style="font-size:.76rem;color:var(--m)">0 online</span>
        <button id="openDedicationsBtn" class="btn-g" type="button">🎵 Dedicații</button>
        <button id="openPrefsBtn" class="btn-g hidden" type="button">⭐ Preferințe</button>
        <button id="openSongsBtn" class="btn-g" type="button">📜 Istoric 100 Piese</button>
        <button id="openBadInvBtn" class="btn-g hidden" type="button">🚨 Inventar Limbaj</button>
        <button id="openAdminWinBtn" class="btn-p hidden" type="button">🛡️ Logări & Blocări Admin</button>
        <button id="bUsers" class="btn-g" type="button">Online</button>
        <button id="bStaff" class="btn-g hidden" type="button">Staff & Piese</button>
        <button id="logoutBtn" class="btn-g" type="button">Ieși</button>
      </div>
    </div>

    <div class="nowbar">
      <div>🎧 <strong>Acum în emisie:</strong> <span id="nowPlayingText">Neactualizat</span></div>
      <div id="staffNowPlayBox" class="hidden" style="display:flex;gap:6px;align-items:center">
        <input id="nowPlayInput" type="text" placeholder="Setează piesa live..." style="width:210px;padding:4px 8px;font-size:.76rem" />
        <button id="setNowPlayBtn" class="btn-ok btn-xs" type="button">Actualizează</button>
      </div>
    </div>

    <div id="pinBar" class="pinbar hidden">📌 <span id="pinText"></span></div>
    <div id="badAlertBanner" class="bad-banner hidden">
      <span id="badAlertText"></span>
      <button id="jumpBadUserBtn" class="btn-d btn-xs" type="button">Mergi la utilizator & conversație</button>
    </div>
    <div id="alertBox" class="alert hidden"></div>

    <div class="body">
      <!-- CAMERE -->
      <aside class="rooms-col">
        <h4>Camere Discuții</h4>
        <div id="roomsList" style="display:flex;flex-direction:column;gap:6px"></div>

        <div id="adminRoomCreator" class="hidden" style="margin-top:10px;border-top:1px solid var(--b);padding-top:10px">
          <h4>Cameră Nouă (Admin)</h4>
          <input id="newRoomName" type="text" maxlength="24" placeholder="Nume cameră..." style="margin-bottom:6px;font-size:.78rem" />
          <select id="newRoomAccess" style="margin-bottom:6px;font-size:.78rem">
            <option value="all">Toți utilizatorii</option>
            <option value="staff">Moderatori + Admini</option>
            <option value="admin">Doar Admini</option>
          </select>
          <button id="createRoomBtn" class="btn-ok btn-xs" style="width:100%" type="button">➕ Salvează Camera</button>
        </div>
      </aside>

      <!-- MESAJERIE -->
      <div class="main">
        <div style="padding:6px 12px 0">
          <button id="loadOlderBtn" class="btn-g btn-xs" type="button">⬆️ Încarcă mesaje mai vechi</button>
        </div>
        <div id="msgs" class="msgs"></div>
        <div id="typingBar" class="typing-bar"></div>
        <div id="replyBar" class="reply-preview hidden">
          <span>Răspunzi lui <strong id="replyToUser"></strong>: <span id="replyToSnippet"></span></span>
          <button id="cancelReplyBtn" class="btn-g btn-xs" type="button">✕</button>
        </div>
        <div class="emoji-bar">
          <button type="button" class="emoji-btn" data-emo="🔥">🔥</button>
          <button type="button" class="emoji-btn" data-emo="❤️">❤️</button>
          <button type="button" class="emoji-btn" data-emo="🎧">🎧</button>
          <button type="button" class="emoji-btn" data-emo="😂">😂</button>
          <button type="button" class="emoji-btn" data-emo="👏">👏</button>
          <button type="button" class="emoji-btn" data-emo="🍻">🍻</button>
          <label style="flex-direction:row;align-items:center;gap:4px;margin:0 0 0 8px;font-size:.74rem;color:var(--m)">
            <input id="soundToggle" type="checkbox" style="width:auto;margin:0" /> Sunet
          </label>
        </div>
        <form id="msgForm" class="form">
          <input id="mInput" type="text" maxlength="500" placeholder="Scrie un mesaj (@nume pentru mențiune)..." autocomplete="off" />
          <button class="btn-p" type="submit">Trimite</button>
        </form>
      </div>

      <!-- ONLINE -->
      <aside id="usersSide" class="side">
        <h3>Utilizatori online</h3>
        <ul id="uList" class="ulist"></ul>

        <h4>Trimite Preferință</h4>
        <div class="row">
          <input id="prefInput" type="text" maxlength="160" placeholder="Gen muzical / preferință..." style="font-size:.78rem" />
          <button id="sendPrefBtn" class="btn-ok btn-xs" type="button">Trimite</button>
        </div>
      </aside>

      <!-- STAFF & PIESE -->
      <aside id="staffSide" class="side hidden">
        <h3>Moderare & Piese (.txt)</h3>

        <label>Țintă (nume sau IP)
          <input id="tInput" type="text" placeholder="Nume utilizator" />
        </label>
        <div class="row">
          <button id="muteBtn" class="btn-w btn-xs" style="flex:1" type="button">Mute 10m</button>
          <button id="kickBtn" class="btn-w btn-xs" style="flex:1" type="button">Kick</button>
        </div>

        <h4>Blocare utilizator</h4>
        <div class="row" style="flex-wrap:wrap">
          <button class="btn-d btn-xs ban-dur-btn" data-dur="24h" type="button">24h / 1 zi</button>
          <button class="btn-d btn-xs ban-dur-btn" data-dur="72h" type="button">72h / 3 zile</button>
          <button class="btn-d btn-xs ban-dur-btn admin-only-dur" data-dur="336h" type="button">336h / 14 zile</button>
          <button class="btn-d btn-xs ban-dur-btn admin-only-dur" data-dur="720h" type="button">720h / 30 zile</button>
          <button class="btn-d btn-xs ban-dur-btn admin-only-dur" data-dur="perm" type="button">Permanent</button>
        </div>

        <h4>🚫 Filtru Cuvinte Interzise</h4>
        <div class="row">
          <input id="badWordInput" type="text" maxlength="40" placeholder="Adaugă cuvânt..." style="font-size:.78rem" />
          <button id="addBadWordBtn" class="btn-ok btn-xs" type="button">➕ Adaugă</button>
        </div>
        <div id="badWordsChips" style="display:flex;flex-wrap:wrap;gap:5px;margin-bottom:8px"></div>

        <h4>📄 Încarcă Piese din Fișier .TXT</h4>
        <input id="tracksFilePicker" type="file" accept=".txt,text/plain" style="margin-bottom:6px;font-size:.76rem" />
        <input id="tracksPathInput" type="text" placeholder="Sau cale locală .txt (ex: piese.txt)" style="margin-bottom:6px;font-size:.76rem" />
        <button id="importTracksBtn" class="btn-p btn-xs" style="width:100%" type="button">📂 Citește și Încarcă .TXT</button>

        <div id="admBox" class="hidden">
          <h4>⚙️ Setări Admin</h4>
          <label>Mesaj fixat (PIN)
            <div class="row">
              <input id="pinInput" type="text" maxlength="180" placeholder="Anunț fixat..." style="font-size:.78rem" />
              <button id="setPinBtn" class="btn-g btn-xs" type="button">Fixează</button>
            </div>
          </label>
          <label>Slow mode (sec)
            <div class="row">
              <input id="slowInput" type="number" min="0" max="120" value="2" style="width:76px" />
              <button id="slowBtn" class="btn-g btn-xs" type="button">Setează</button>
            </div>
          </label>
          <button id="clearBtn" class="btn-d btn-xs" style="width:100%" type="button">Curăță camera curentă</button>

          <h4>🖼️ Fundal Chat</h4>
          <div class="row">
            <input id="bgFileInput" type="file" accept="image/jpeg,image/png,image/webp" class="hidden" />
            <button id="bgAddBtn" class="btn-ok btn-xs" style="flex:1" type="button">➕ Poză</button>
            <button id="bgRemoveBtn" class="btn-d btn-xs" style="flex:1" type="button">🗑️ Scoate</button>
          </div>

          <h4>👥 Moderatori & Admini</h4>
          <div class="row">
            <select id="newStaffRole" style="width:100px;padding:5px;font-size:.76rem">
              <option value="moderator">Moderator</option>
              <option value="admin">Admin</option>
            </select>
            <input id="newStaffLabel" type="text" maxlength="24" placeholder="Etichetă" style="padding:5px;font-size:.76rem" />
          </div>
          <div class="row">
            <input id="newStaffSecret" type="text" maxlength="64" placeholder="Parolă / cheie" style="padding:5px;font-size:.76rem" />
            <button id="addStaffBtn" class="btn-ok btn-xs" type="button">Adaugă</button>
          </div>
          <div id="staffKeysList"></div>
        </div>
      </aside>
    </div>
  </section>
</div>

<!-- MODAL GENERAL PENTRU FERESTRE / PAGINI -->
<div id="modalBackdrop" class="modal-backdrop hidden">
  <div class="modal-card">
    <div class="modal-head">
      <strong id="modalTitle">Fereastră</strong>
      <button id="closeModalBtn" class="btn-d btn-xs" type="button">✕ Închide</button>
    </div>
    <div id="modalBody" class="modal-body"></div>
  </div>
</div>

<script>
const params = new URLSearchParams(location.search);
const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
let ws = null;
let me = null;
let lastSecretUsed = '';
let rooms = [];
let currentRoomId = 1;
let replyTo = null;
let songHistory = [];
let loginLogs = [];
let activeBans = [];
let badWords = [];
let badWordHits = [];
let dedications = [];
let preferences = [];
let usersList = [];
let reconnectTimer = null;

const bgLayer = document.getElementById('bgLayer');
const loginBox = document.getElementById('loginBox');
const chatBox = document.getElementById('chatBox');
const loginForm = document.getElementById('loginForm');
const uInput = document.getElementById('uInput');
const sInput = document.getElementById('sInput');
const staffDetails = document.getElementById('staffDetails');
const adminLoginOpenBtn = document.getElementById('adminLoginOpenBtn');
const lErr = document.getElementById('lErr');
const myBadge = document.getElementById('myBadge');
const curRoomLabel = document.getElementById('curRoomLabel');
const onCnt = document.getElementById('onCnt');
const msgs = document.getElementById('msgs');
const msgForm = document.getElementById('msgForm');
const mInput = document.getElementById('mInput');
const uList = document.getElementById('uList');
const usersSide = document.getElementById('usersSide');
const staffSide = document.getElementById('staffSide');
const bUsers = document.getElementById('bUsers');
const bStaff = document.getElementById('bStaff');
const admBox = document.getElementById('admBox');
const tInput = document.getElementById('tInput');
const alertBox = document.getElementById('alertBox');
const modalBackdrop = document.getElementById('modalBackdrop');
const modalTitle = document.getElementById('modalTitle');
const modalBody = document.getElementById('modalBody');

// Restaurare nume & preferințe locale
const savedName = localStorage.getItem('haimana_name');
if(savedName && !uInput.value) uInput.value = savedName;
const soundToggle = document.getElementById('soundToggle');
soundToggle.checked = localStorage.getItem('haimana_sound') === '1';
soundToggle.onchange = () => localStorage.setItem('haimana_sound', soundToggle.checked ? '1' : '0');

function playBeep(){
  if(!soundToggle.checked) return;
  try{
    const ctx = new (window.AudioContext || window.webkitAudioContext)();
    const osc = ctx.createOscillator();
    const g = ctx.createGain();
    osc.frequency.value = 740;
    g.gain.value = 0.04;
    osc.connect(g); g.connect(ctx.destination);
    osc.start(); osc.stop(ctx.currentTime + 0.08);
  } catch(_){}
}

function applyBackground(enabled){
  if(enabled){
    bgLayer.style.backgroundImage = "url('/api/bg?t=" + Date.now() + "'), radial-gradient(circle at 50% 35%, rgba(255,85,0,0.22), rgba(11,14,20,0.88) 65%)";
  } else {
    bgLayer.style.backgroundImage = "radial-gradient(circle at 50% 35%, rgba(255,85,0,0.16), rgba(11,14,20,0.92) 65%), repeating-linear-gradient(90deg, rgba(255,255,255,0.02) 0 1px, transparent 1px 28px), repeating-linear-gradient(0deg, rgba(255,255,255,0.02) 0 1px, transparent 1px 28px)";
  }
}

fetch('/api/health').then(r => r.json()).then(d => {
  applyBackground(!!d.hasCustomBg);
  if(d.nowPlaying) document.getElementById('nowPlayingText').textContent = d.nowPlaying;
}).catch(() => applyBackground(true));

adminLoginOpenBtn.onclick = () => {
  staffDetails.open = true;
  if(!uInput.value.trim()) uInput.value = 'Admin';
  sInput.focus();
};

function rLabel(r){return r==='admin'?'Admin':r==='moderator'?'Moderator':'Ascultător';}
function canMod(){return me && (me.role==='admin' || me.role==='moderator');}
function fTime(ts){return new Date(ts).toLocaleTimeString('ro-RO',{hour:'2-digit',minute:'2-digit'});}
function fDateTime(ts){return new Date(ts).toLocaleString('ro-RO');}
function showAlert(t){alertBox.textContent=t;alertBox.classList.remove('hidden');clearTimeout(showAlert._t);showAlert._t=setTimeout(()=>alertBox.classList.add('hidden'),5000);}
function addEl(el, prepend=false){
  if(prepend) msgs.prepend(el);
  else { msgs.appendChild(el); msgs.scrollTop = msgs.scrollHeight; }
}

function openModal(title, renderFn){
  modalTitle.textContent = title;
  modalBody.innerHTML = '';
  renderFn(modalBody);
  modalBackdrop.classList.remove('hidden');
}
document.getElementById('closeModalBtn').onclick = () => modalBackdrop.classList.add('hidden');
modalBackdrop.onclick = (e) => { if(e.target === modalBackdrop) modalBackdrop.classList.add('hidden'); };

function send(type, data){
  if(ws && ws.readyState === WebSocket.OPEN){
    ws.send(JSON.stringify({type, data}));
  }
}

function connectWS(autoJoin){
  if(ws) { try{ ws.close(); } catch(_){} }
  ws = new WebSocket(proto + '//' + location.host + '/ws');
  ws.onopen = () => {
    if(reconnectTimer){ clearTimeout(reconnectTimer); reconnectTimer = null; }
    if(autoJoin && uInput.value.trim()){
      send('join', {username: uInput.value.trim(), staffSecret: sInput.value});
    }
  };
  ws.onclose = () => {
    if(me){
      reconnectTimer = setTimeout(() => connectWS(true), 2500);
    }
  };
  ws.onmessage = handleWSMessage;
}

connectWS(!!params.get('username'));
if(params.get('username')){
  uInput.value = params.get('username');
  if(params.get('staffSecret')) sInput.value = params.get('staffSecret');
  lastSecretUsed = sInput.value.trim();
}

loginForm.onsubmit = (e) => {
  e.preventDefault();
  lErr.textContent = '';
  lastSecretUsed = sInput.value.trim();
  localStorage.setItem('haimana_name', uInput.value.trim());
  if(!ws || ws.readyState !== WebSocket.OPEN){
    connectWS(true);
  } else {
    send('join', {username: uInput.value.trim(), staffSecret: sInput.value});
  }
};

document.getElementById('logoutBtn').onclick = () => {
  me = null;
  chatBox.classList.add('hidden');
  loginBox.classList.remove('hidden');
};

function renderRooms(){
  const box = document.getElementById('roomsList');
  box.innerHTML = '';
  rooms.forEach(r => {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'room-btn' + (r.id === currentRoomId ? ' active' : '');
    const titleSpan = document.createElement('span');
    titleSpan.textContent = r.name;
    const rightSpan = document.createElement('span');
    rightSpan.style.display = 'flex';
    rightSpan.style.gap = '4px';
    rightSpan.style.alignItems = 'center';

    if(r.access_type === 'admin'){
      const t = document.createElement('span'); t.className = 'room-tag'; t.textContent = 'ADMIN'; rightSpan.appendChild(t);
    } else if(r.access_type === 'staff'){
      const t = document.createElement('span'); t.className = 'room-tag'; t.textContent = 'MOD+ADM'; rightSpan.appendChild(t);
    }
    if(me && me.role === 'admin' && !r.is_system){
      const del = document.createElement('span');
      del.className = 'room-tag';
      del.textContent = '✕';
      del.onclick = (ev) => { ev.stopPropagation(); send('delete_room', {roomId: r.id}); };
      rightSpan.appendChild(del);
    }
    btn.append(titleSpan, rightSpan);
    btn.onclick = () => {
      currentRoomId = r.id;
      send('switch_room', {roomId: r.id});
      renderRooms();
      updateRoomLabel();
    };
    box.appendChild(btn);
  });
  updateRoomLabel();
}

function updateRoomLabel(){
  const found = rooms.find(x => x.id === currentRoomId);
  curRoomLabel.textContent = found ? found.name : 'Cameră';
}

document.getElementById('createRoomBtn').onclick = () => {
  const name = document.getElementById('newRoomName').value.trim();
  const accessType = document.getElementById('newRoomAccess').value;
  if(!name) return;
  send('create_room', {name, accessType});
  document.getElementById('newRoomName').value = '';
};

function renderMsg(m){
  const d = document.createElement('div');
  const isMention = me && !m.deleted && m.text.toLowerCase().includes('@' + me.username.toLowerCase());
  d.className = 'msg' + (isMention ? ' mention' : '') + (canMod() && m.has_bad_word ? ' badhit' : '');
  d.dataset.id = m.id;

  if(m.reply_text){
    const rb = document.createElement('div');
    rb.className = 'reply-box';
    rb.textContent = '↩ ' + (m.reply_user || 'Mesaj') + ': ' + m.reply_text;
    d.appendChild(rb);
  }

  const h = document.createElement('div');
  h.className = 'm-head';
  const l = document.createElement('div');
  const a = document.createElement('span');
  a.className = 'm-auth';
  a.textContent = m.username;
  const b = document.createElement('span');
  b.className = 'badge r-' + m.role;
  b.textContent = rLabel(m.role);
  l.append(a, b);
  if(canMod() && m.has_bad_word){
    const bwTag = document.createElement('span');
    bwTag.className = 'badge r-admin';
    bwTag.style.marginLeft = '6px';
    bwTag.textContent = 'Cuvânt interzis: ' + (m.bad_words || '');
    l.appendChild(bwTag);
  }

  const r = document.createElement('div');
  const tm = document.createElement('span');
  tm.className = 'm-time';
  tm.textContent = fTime(m.created_at);
  r.appendChild(tm);

  if(!m.deleted){
    const repBtn = document.createElement('button');
    repBtn.type = 'button';
    repBtn.className = 'del-btn';
    repBtn.textContent = 'Reply';
    repBtn.onclick = () => {
      replyTo = {id: m.id, username: m.username, text: m.text};
      document.getElementById('replyToUser').textContent = m.username;
      document.getElementById('replyToSnippet').textContent = m.text;
      document.getElementById('replyBar').classList.remove('hidden');
      mInput.focus();
    };
    r.appendChild(repBtn);
  }
  if(canMod() && !m.deleted){
    const db = document.createElement('button');
    db.type = 'button';
    db.className = 'del-btn';
    db.textContent = 'Șterge';
    db.onclick = () => send('delete_message', {id: m.id});
    r.appendChild(db);
  }
  h.append(l, r);

  const body = document.createElement('div');
  if(m.deleted){
    body.className = 'm-del';
    body.textContent = 'Mesaj șters' + (m.deleted_by ? ' de ' + m.deleted_by : '') + '.';
  } else {
    body.className = 'm-txt';
    body.textContent = m.text;
  }
  d.append(h, body);
  return d;
}

document.getElementById('cancelReplyBtn').onclick = () => {
  replyTo = null;
  document.getElementById('replyBar').classList.add('hidden');
};

document.querySelectorAll('.emoji-btn').forEach(btn => {
  btn.onclick = () => {
    mInput.value += (mInput.value ? ' ' : '') + btn.dataset.emo;
    mInput.focus();
  };
});

let lastTypingSent = 0;
mInput.addEventListener('input', () => {
  const now = Date.now();
  if(now - lastTypingSent > 1800){
    lastTypingSent = now;
    send('typing', {});
  }
});

msgForm.onsubmit = (e) => {
  e.preventDefault();
  const v = mInput.value.trim();
  if(!v) return;
  send('message', {text: v, replyToId: replyTo ? replyTo.id : 0});
  mInput.value = '';
  replyTo = null;
  document.getElementById('replyBar').classList.add('hidden');
};

document.getElementById('loadOlderBtn').onclick = () => {
  const firstMsg = msgs.querySelector('.msg');
  if(!firstMsg) return;
  send('load_older', {roomId: currentRoomId, beforeId: Number(firstMsg.dataset.id)});
};

bUsers.onclick = () => { usersSide.classList.toggle('hidden'); if(!usersSide.classList.contains('hidden')) staffSide.classList.add('hidden'); };
bStaff.onclick = () => { staffSide.classList.toggle('hidden'); if(!staffSide.classList.contains('hidden')) usersSide.classList.add('hidden'); };

document.getElementById('muteBtn').onclick = () => send('mod_action', {action:'mute', username:tInput.value, minutes:10});
document.getElementById('kickBtn').onclick = () => send('mod_action', {action:'kick', username:tInput.value});
document.querySelectorAll('.ban-dur-btn').forEach(btn => {
  btn.onclick = () => send('mod_action', {
    action: 'ban',
    targetType: tInput.value.includes('.') && !tInput.value.includes(' ') ? 'ip' : 'username',
    username: tInput.value.trim(),
    duration: btn.dataset.dur
  });
});

document.getElementById('slowBtn').onclick = () => send('mod_action', {action:'slowmode', seconds:Number(document.getElementById('slowInput').value)});
document.getElementById('clearBtn').onclick = () => { if(confirm('Ștergi mesajele din camera curentă?')) send('mod_action', {action:'clear'}); };
document.getElementById('setNowPlayBtn').onclick = () => send('set_now_playing', {title: document.getElementById('nowPlayInput').value});
document.getElementById('setPinBtn').onclick = () => send('set_pin', {text: document.getElementById('pinInput').value});

document.getElementById('sendPrefBtn').onclick = () => {
  const inp = document.getElementById('prefInput');
  if(!inp.value.trim()) return;
  send('add_preference', {preference: inp.value.trim()});
  inp.value = '';
  showAlert('Preferința a fost trimisă!');
};

function renderBadWordsUI(){
  const box = document.getElementById('badWordsChips');
  box.innerHTML = '';
  (badWords || []).forEach(w => {
    const chip = document.createElement('span');
    chip.className = 'badge r-user';
    chip.style.display = 'inline-flex';
    chip.style.gap = '5px';
    chip.style.alignItems = 'center';
    chip.textContent = w.word;
    const x = document.createElement('button');
    x.type = 'button';
    x.className = 'btn-d btn-xs';
    x.style.padding = '1px 5px';
    x.textContent = '✕';
    x.onclick = () => send('remove_bad_word', {word: w.word});
    chip.appendChild(x);
    box.appendChild(chip);
  });
}

document.getElementById('addBadWordBtn').onclick = () => {
  const inp = document.getElementById('badWordInput');
  if(!inp.value.trim()) return;
  send('add_bad_word', {word: inp.value.trim()});
  inp.value = '';
};

document.getElementById('importTracksBtn').onclick = async () => {
  const picker = document.getElementById('tracksFilePicker');
  const pathInp = document.getElementById('tracksPathInput');
  try{
    let resp;
    if(picker.files && picker.files[0]){
      const fd = new FormData();
      fd.append('tracksFile', picker.files[0]);
      resp = await fetch('/api/tracks/import', {
        method: 'POST',
        headers: {'X-Staff-Secret': lastSecretUsed},
        body: fd
      });
    } else if(pathInp.value.trim()){
      resp = await fetch('/api/tracks/import', {
        method: 'POST',
        headers: {'Content-Type': 'application/json', 'X-Staff-Secret': lastSecretUsed},
        body: JSON.stringify({filePath: pathInp.value.trim()})
      });
    } else {
      showAlert('Selectează un fișier .txt sau introdu calea lui.');
      return;
    }
    const res = await resp.json();
    if(res.ok){
      showAlert('Au fost încărcate ' + res.count + ' piese din fișierul .txt.');
      picker.value = '';
    } else {
      showAlert(res.error || 'Eroare la încărcare.');
    }
  } catch(_){
    showAlert('Eroare de rețea la încărcarea pieselor.');
  }
};

// PAGINA / FEREASTRA ADMIN PENTRU LOGĂRI & BLOCĂRI
document.getElementById('openAdminWinBtn').onclick = () => {
  send('refresh_admin_data', {});
  openModal('🛡️ Panou Admin — Logări, Blocări & Deblocări', (container) => {
    const hLog = document.createElement('h4');
    hLog.textContent = 'Utilizatori conectați (Nume, IP, Zi, Data, Ora:Minut)';
    container.appendChild(hLog);

    const tbl = document.createElement('table');
    tbl.innerHTML = '<thead><tr><th>Nume</th><th>IP</th><th>Zi</th><th>Data</th><th>Ora:Min</th><th>Acțiuni Blocare</th></tr></thead><tbody></tbody>';
    const tb = tbl.querySelector('tbody');

    (loginLogs || []).forEach(rec => {
      const tr = document.createElement('tr');
      tr.innerHTML = '<td><strong>' + escapeHtml(rec.username) + '</strong> <span class="badge r-' + rec.role + '">' + rLabel(rec.role) + '</span></td>'
        + '<td>' + escapeHtml(rec.ip) + '</td>'
        + '<td>' + escapeHtml(rec.day_name) + '</td>'
        + '<td>' + escapeHtml(rec.date_str) + '</td>'
        + '<td>' + escapeHtml(rec.time_str) + '</td>';

      const actTd = document.createElement('td');
      actTd.style.display = 'flex';
      actTd.style.gap = '4px';
      actTd.style.flexWrap = 'wrap';

      [['24h','24h/1z'],['72h','72h/3z'],['336h','336h/14z'],['720h','720h/30z'],['perm','Perm']].forEach(([dKey, dLbl]) => {
        const b = document.createElement('button');
        b.type = 'button';
        b.className = 'btn-d btn-xs';
        b.textContent = dLbl;
        b.onclick = () => {
          send('mod_action', {action:'ban', targetType:'username', username: rec.username, duration: dKey});
          setTimeout(() => send('refresh_admin_data', {}), 300);
        };
        actTd.appendChild(b);
      });

      tr.appendChild(actTd);
      tb.appendChild(tr);
    });
    container.appendChild(tbl);

    const hBan = document.createElement('h4');
    hBan.textContent = 'Persoane / IP-uri blocate — Deblocare';
    hBan.style.marginTop = '14px';
    container.appendChild(hBan);

    const banTbl = document.createElement('table');
    banTbl.innerHTML = '<thead><tr><th>Tip</th><th>Țintă</th><th>Durată</th><th>De la</th><th>Deblocare</th></tr></thead><tbody></tbody>';
    const btb = banTbl.querySelector('tbody');

    (activeBans || []).forEach(bRec => {
      const tr = document.createElement('tr');
      tr.innerHTML = '<td>' + escapeHtml(bRec.target_type) + '</td>'
        + '<td><strong>' + escapeHtml(bRec.target_value) + '</strong></td>'
        + '<td>' + escapeHtml(bRec.duration_label) + '</td>'
        + '<td>' + escapeHtml(bRec.banned_by || 'Admin') + '</td>';
      const unbTd = document.createElement('td');
      const ub = document.createElement('button');
      ub.type = 'button';
      ub.className = 'btn-ok btn-xs';
      ub.textContent = '🔓 Deblochează';
      ub.onclick = () => {
        send('mod_action', {action:'unban', targetType: bRec.target_type, username: bRec.target_value});
        setTimeout(() => send('refresh_admin_data', {}), 300);
      };
      unbTd.appendChild(ub);
      tr.appendChild(unbTd);
      btb.appendChild(tr);
    });
    container.appendChild(banTbl);
  });
};

// INVENTAR LIMBAJ & CONVERSAȚIE COMPLETĂ
function openBadInventory(focusUser, sinceMs){
  send('refresh_admin_data', {});
  openModal('🚨 Inventar Cuvinte Interzise & Conversații', (container) => {
    const info = document.createElement('p');
    info.className = 'hint';
    info.textContent = 'Conversațiile fără cuvinte interzise se șterg la încheierea zilei, iar cele cu cuvinte interzise se păstrează 30 de zile. Apasă „Vezi conversația” pentru a vedea tot de la logare până la abatere.';
    container.appendChild(info);

    const tbl = document.createElement('table');
    tbl.innerHTML = '<thead><tr><th>Utilizator</th><th>Cuvânt</th><th>Mesaj</th><th>Data/Ora</th><th>Conversație</th></tr></thead><tbody></tbody>';
    const tb = tbl.querySelector('tbody');

    (badWordHits || []).forEach(h => {
      const tr = document.createElement('tr');
      if(focusUser && h.username.toLowerCase() === focusUser.toLowerCase()){
        tr.style.background = 'rgba(224,49,49,0.22)';
      }
      tr.innerHTML = '<td><strong>' + escapeHtml(h.username) + '</strong></td>'
        + '<td><span class="badge r-admin">' + escapeHtml(h.word) + '</span></td>'
        + '<td>' + escapeHtml(h.message) + '</td>'
        + '<td>' + escapeHtml(fDateTime(h.created_at)) + '</td>';
      const td = document.createElement('td');
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'btn-p btn-xs';
      btn.textContent = '🔍 Vezi conversația';
      btn.onclick = () => {
        tInput.value = h.username;
        send('get_user_conversation', {username: h.username, sinceMs: h.session_at || 0, untilMs: h.created_at + 5000});
      };
      td.appendChild(btn);
      tr.appendChild(td);
      tb.appendChild(tr);
    });
    container.appendChild(tbl);

    const convBox = document.createElement('div');
    convBox.id = 'userConvViewer';
    convBox.style.marginTop = '12px';
    container.appendChild(convBox);

    if(focusUser){
      send('get_user_conversation', {username: focusUser, sinceMs: sinceMs || 0, untilMs: Date.now() + 5000});
    }
  });
}

document.getElementById('openBadInvBtn').onclick = () => openBadInventory('', 0);
document.getElementById('jumpBadUserBtn').onclick = () => {
  const b = document.getElementById('badAlertBanner');
  openBadInventory(b.dataset.user || '', Number(b.dataset.since || 0));
};

// PAGINA DEDICAȚII
document.getElementById('openDedicationsBtn').onclick = () => {
  openModal('🎵 Dedicații Ascultători', (container) => {
    const form = document.createElement('div');
    form.style.display = 'grid';
    form.style.gridTemplateColumns = '1fr 1fr';
    form.style.gap = '8px';
    form.innerHTML = '<input id="dedRec" type="text" maxlength="40" placeholder="Pentru cine (opțional)..." />'
      + '<input id="dedSong" type="text" maxlength="80" placeholder="Numele piesei..." />'
      + '<input id="dedNote" type="text" maxlength="120" placeholder="Mesaj / dedicație..." style="grid-column:1/-1" />'
      + '<button id="dedSubmit" class="btn-p" style="grid-column:1/-1" type="button">Trimite Dedicația</button>';
    container.appendChild(form);

    form.querySelector('#dedSubmit').onclick = () => {
      const song = form.querySelector('#dedSong').value.trim();
      if(!song) return;
      send('add_dedication', {
        recipient: form.querySelector('#dedRec').value.trim(),
        song,
        note: form.querySelector('#dedNote').value.trim()
      });
      form.querySelector('#dedSong').value = '';
      form.querySelector('#dedNote').value = '';
    };

    const list = document.createElement('div');
    list.style.display = 'flex';
    list.style.flexDirection = 'column';
    list.style.gap = '6px';
    (dedications || []).forEach(d => {
      const item = document.createElement('div');
      item.className = 'card-item';
      item.innerHTML = '<strong>🎧 ' + escapeHtml(d.song) + '</strong>'
        + (d.recipient ? ' — pentru <strong>' + escapeHtml(d.recipient) + '</strong>' : '')
        + ' <span class="m-time">(' + escapeHtml(d.sender) + ' • ' + fTime(d.created_at) + ')</span>'
        + (d.note ? '<div class="hint">' + escapeHtml(d.note) + '</div>' : '');
      list.appendChild(item);
    });
    container.appendChild(list);
  });
};

// RUBRICĂ PREFERINȚE (ADMIN)
document.getElementById('openPrefsBtn').onclick = () => {
  send('refresh_admin_data', {});
  openModal('⭐ Preferințe Ascultători (Admin)', (container) => {
    if(!preferences || preferences.length === 0){
      container.innerHTML = '<p class="hint">Nu există preferințe înregistrate încă.</p>';
      return;
    }
    preferences.forEach(p => {
      const div = document.createElement('div');
      div.className = 'card-item';
      div.innerHTML = '<strong>' + escapeHtml(p.username) + '</strong> <span class="m-time">(' + fDateTime(p.created_at) + ')</span><div>' + escapeHtml(p.preference) + '</div>';
      container.appendChild(div);
    });
  });
};

// ISTORIC ULTIMELE 100 MELODII — PRIMELE 10 + CURSOR DE TRAGERE
document.getElementById('openSongsBtn').onclick = () => {
  openModal('📜 Istoric Ultimele 100 de Melodii (Primele 10 + Cursor Glisant)', (container) => {
    const total = Math.min(100, (songHistory || []).length);
    const maxOffset = Math.max(0, total - 10);

    const sliderBox = document.createElement('div');
    sliderBox.className = 'song-slider-box';
    sliderBox.innerHTML = '<div style="display:flex;justify-content:space-between;font-size:.78rem">'
      + '<span>Trage cursorul pentru a vedea restul pieselor (afișate 10 / fereastră)</span>'
      + '<strong id="songRangeLbl">1 – ' + Math.min(10, total) + ' din ' + total + '</strong></div>'
      + '<input id="songDragSlider" type="range" min="0" max="' + maxOffset + '" value="0" />';
    container.appendChild(sliderBox);

    const listBox = document.createElement('div');
    listBox.style.display = 'flex';
    listBox.style.flexDirection = 'column';
    listBox.style.gap = '6px';
    container.appendChild(listBox);

    const drawSlice = (offset) => {
      const end = Math.min(total, offset + 10);
      document.getElementById('songRangeLbl').textContent = (total === 0 ? 0 : offset + 1) + ' – ' + end + ' din ' + total;
      listBox.innerHTML = '';
      for(let i = offset; i < end; i++){
        const row = document.createElement('div');
        row.className = 'card-item';
        row.textContent = '#' + (i + 1) + ' — ' + songHistory[i];
        listBox.appendChild(row);
      }
    };

    drawSlice(0);
    const sl = sliderBox.querySelector('#songDragSlider');
    sl.oninput = () => drawSlice(Number(sl.value));
  });
};

function escapeHtml(s){
  return String(s || '').replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;');
}

function renderStaffKeys(data){
  const staffKeysList = document.getElementById('staffKeysList');
  if(!data || !staffKeysList) return;
  staffKeysList.innerHTML = '';
  const all = [
    ...(data.admins || []).map(x => ({...x, role:'admin'})),
    ...(data.moderators || []).map(x => ({...x, role:'moderator'}))
  ];
  all.forEach(item => {
    const row = document.createElement('div');
    row.className = 'card-item';
    row.style.display = 'flex';
    row.style.justifyContent = 'space-between';
    row.style.alignItems = 'center';
    row.style.marginBottom = '5px';
    row.innerHTML = '<div><strong>' + escapeHtml(item.label) + '</strong> (' + rLabel(item.role) + ')<div class="hint">Cheie: ' + escapeHtml(item.secret) + '</div></div>';
    const del = document.createElement('button');
    del.type = 'button';
    del.className = 'btn-d btn-xs';
    del.textContent = '✕';
    del.onclick = () => send('remove_staff_key', {id: item.id});
    row.appendChild(del);
    staffKeysList.appendChild(row);
  });
}

document.getElementById('addStaffBtn').onclick = () => {
  const role = document.getElementById('newStaffRole').value;
  const label = document.getElementById('newStaffLabel').value.trim();
  const secret = document.getElementById('newStaffSecret').value.trim();
  if(!secret){ showAlert('Scrie o parolă/cheie nouă.'); return; }
  send('add_staff_key', {role, label, secret});
  document.getElementById('newStaffLabel').value = '';
  document.getElementById('newStaffSecret').value = '';
};

const bgFileInput = document.getElementById('bgFileInput');
document.getElementById('bgAddBtn').onclick = () => bgFileInput.click();
bgFileInput.onchange = async () => {
  const f = bgFileInput.files && bgFileInput.files[0];
  if(!f) return;
  const fd = new FormData();
  fd.append('image', f);
  const resp = await fetch('/api/bg/upload', {method:'POST', headers:{'X-Admin-Secret': lastSecretUsed}, body:fd});
  const res = await resp.json();
  if(res.ok){ applyBackground(true); showAlert('Fundal actualizat.'); }
  bgFileInput.value = '';
};
document.getElementById('bgRemoveBtn').onclick = async () => {
  const resp = await fetch('/api/bg/remove', {method:'POST', headers:{'X-Admin-Secret': lastSecretUsed}});
  const res = await resp.json();
  if(res.ok){ applyBackground(false); showAlert('Fundal eliminat.'); }
};

function handleWSMessage(ev){
  const pkt = JSON.parse(ev.data);
  if(pkt.type === 'auth_error'){ lErr.textContent = pkt.data.message; showAlert(pkt.data.message); }
  if(pkt.type === 'kicked'){ alert('Deconectat: ' + pkt.data.reason); me = null; location.reload(); }

  if(pkt.type === 'history'){
    me = pkt.data.me;
    rooms = pkt.data.rooms || [];
    currentRoomId = pkt.data.currentRoomId || 1;
    songHistory = pkt.data.songHistory || [];
    dedications = pkt.data.dedications || [];
    badWords = pkt.data.badWords || [];
    badWordHits = pkt.data.badWordHits || [];
    if(pkt.data.preferences) preferences = pkt.data.preferences;
    if(pkt.data.bans) activeBans = pkt.data.bans;
    if(pkt.data.loginLogs) loginLogs = pkt.data.loginLogs;

    loginBox.classList.add('hidden');
    chatBox.classList.remove('hidden');
    myBadge.textContent = rLabel(me.role);
    myBadge.className = 'badge r-' + me.role;

    if(pkt.data.nowPlaying) document.getElementById('nowPlayingText').textContent = pkt.data.nowPlaying;
    const pinBar = document.getElementById('pinBar');
    if(pkt.data.pinnedMsg){
      document.getElementById('pinText').textContent = pkt.data.pinnedMsg;
      pinBar.classList.remove('hidden');
    } else {
      pinBar.classList.add('hidden');
    }

    if(typeof pkt.data.hasCustomBg === 'boolean') applyBackground(pkt.data.hasCustomBg);
    document.getElementById('slowInput').value = pkt.data.slowModeSeconds;

    if(canMod()){
      bStaff.classList.remove('hidden');
      document.getElementById('staffNowPlayBox').classList.remove('hidden');
      document.getElementById('openBadInvBtn').classList.remove('hidden');
      document.getElementById('openPrefsBtn').classList.remove('hidden');
      renderBadWordsUI();
    }
    if(me.role === 'admin'){
      admBox.classList.remove('hidden');
      document.getElementById('openAdminWinBtn').classList.remove('hidden');
      document.getElementById('adminRoomCreator').classList.remove('hidden');
      document.querySelectorAll('.admin-only-dur').forEach(el => el.classList.remove('hidden'));
      renderStaffKeys(pkt.data.staffKeys);
    } else {
      document.querySelectorAll('.admin-only-dur').forEach(el => el.classList.add('hidden'));
    }

    renderRooms();
    msgs.innerHTML = '';
    (pkt.data.messages || []).forEach(m => addEl(renderMsg(m)));
  }

  if(pkt.type === 'rooms_update'){
    rooms = pkt.data.rooms || [];
    currentRoomId = pkt.data.currentRoomId || 1;
    renderRooms();
    msgs.innerHTML = '';
    (pkt.data.messages || []).forEach(m => addEl(renderMsg(m)));
  }

  if(pkt.type === 'room_messages'){
    if(Number(pkt.data.roomId) === Number(currentRoomId)){
      msgs.innerHTML = '';
      (pkt.data.messages || []).forEach(m => addEl(renderMsg(m)));
    }
  }

  if(pkt.type === 'older_messages'){
    if(Number(pkt.data.roomId) === Number(currentRoomId)){
      const arr = pkt.data.messages || [];
      for(let i = arr.length - 1; i >= 0; i--){
        addEl(renderMsg(arr[i]), true);
      }
    }
  }

  if(pkt.type === 'message'){
    if(Number(pkt.data.room_id) === Number(currentRoomId)){
      addEl(renderMsg(pkt.data));
      playBeep();
    }
  }

  if(pkt.type === 'typing'){
    if(Number(pkt.data.roomId) === Number(currentRoomId) && me && pkt.data.username !== me.username){
      const tb = document.getElementById('typingBar');
      tb.textContent = (pkt.data.role === 'admin' || pkt.data.role === 'moderator' ? '🎙️ ' : '') + pkt.data.username + ' scrie...';
      clearTimeout(handleWSMessage._ty);
      handleWSMessage._ty = setTimeout(() => { tb.textContent = ''; }, 2000);
    }
  }

  if(pkt.type === 'music_update'){
    if(pkt.data.nowPlaying) document.getElementById('nowPlayingText').textContent = pkt.data.nowPlaying;
    if(Array.isArray(pkt.data.songHistory)) songHistory = pkt.data.songHistory;
  }

  if(pkt.type === 'pin_update'){
    const pinBar = document.getElementById('pinBar');
    if(pkt.data.pinnedMsg){
      document.getElementById('pinText').textContent = pkt.data.pinnedMsg;
      pinBar.classList.remove('hidden');
    } else {
      pinBar.classList.add('hidden');
    }
  }

  if(pkt.type === 'dedications_update') dedications = pkt.data || [];
  if(pkt.type === 'preferences_update') preferences = pkt.data || [];
  if(pkt.type === 'bans_update') activeBans = pkt.data || [];
  if(pkt.type === 'bad_words_update'){ badWords = pkt.data || []; renderBadWordsUI(); }

  if(pkt.type === 'bad_word_alert'){
    badWordHits = pkt.data.hits || badWordHits;
    const banner = document.getElementById('badAlertBanner');
    banner.dataset.user = pkt.data.username;
    banner.dataset.since = pkt.data.sessionAt;
    document.getElementById('badAlertText').textContent = '🚨 ATENȚIE: ' + pkt.data.username + ' a folosit cuvânt interzis (' + pkt.data.words + '): "' + pkt.data.message + '"';
    banner.classList.remove('hidden');
    playBeep();
  }

  if(pkt.type === 'user_conversation'){
    const viewer = document.getElementById('userConvViewer');
    if(viewer){
      viewer.innerHTML = '<h4>Conversație completă — ' + escapeHtml(pkt.data.username) + ' (de la logare până la incident)</h4>';
      (pkt.data.messages || []).forEach(m => {
        const line = document.createElement('div');
        line.className = 'card-item' + (m.has_bad_word ? ' badhit' : '');
        line.style.marginBottom = '5px';
        line.innerHTML = '<span class="m-time">[' + fDateTime(m.created_at) + ']</span> <strong>' + escapeHtml(m.username) + '</strong>: ' + escapeHtml(m.text);
        viewer.appendChild(line);
      });
    }
  }

  if(pkt.type === 'admin_data' || pkt.type === 'mod_data'){
    if(pkt.data.loginLogs) loginLogs = pkt.data.loginLogs;
    if(pkt.data.bans) activeBans = pkt.data.bans;
    if(pkt.data.preferences) preferences = pkt.data.preferences;
    if(pkt.data.badWordHits) badWordHits = pkt.data.badWordHits;
    if(pkt.data.badWords){ badWords = pkt.data.badWords; renderBadWordsUI(); }
  }

  if(pkt.type === 'staff_keys_update') renderStaffKeys(pkt.data);
  if(pkt.type === 'bg_update') applyBackground(!!pkt.data.hasCustomBg);

  if(pkt.type === 'message_deleted'){
    const el = msgs.querySelector('[data-id="'+pkt.data.id+'"]');
    if(el){
      const t = el.querySelector('.m-txt');
      if(t){ t.className='m-del'; t.textContent='Mesaj șters'+(pkt.data.deletedBy?' de '+pkt.data.deletedBy:'')+'.'; }
      const b = el.querySelector('.del-btn');
      if(b) b.remove();
    }
  }

  if(pkt.type === 'cleared'){
    if(Number(pkt.data.roomId) === Number(currentRoomId)){
      msgs.querySelectorAll('.msg').forEach(el => {
        const t = el.querySelector('.m-txt');
        if(t){ t.className='m-del'; t.textContent='Mesaj șters de '+pkt.data.clearedBy+'.'; }
        const b = el.querySelector('.del-btn');
        if(b) b.remove();
      });
    }
  }

  if(pkt.type === 'slowmode') document.getElementById('slowInput').value = pkt.data.slowModeSeconds;
  if(pkt.type === 'chat_error') showAlert(pkt.data.message);

  if(pkt.type === 'system_notice'){
    if(!pkt.data.room_id || Number(pkt.data.room_id) === Number(currentRoomId)){
      const s = document.createElement('div');
      s.className = 'sys';
      s.textContent = pkt.data.text;
      addEl(s);
    }
  }

  if(pkt.type === 'users_update'){
    usersList = pkt.data || [];
    onCnt.textContent = usersList.length + ' online';
    uList.innerHTML = '';
    usersList.forEach(u => {
      const li = document.createElement('li');
      const left = document.createElement('div');
      left.style.display = 'flex';
      left.style.alignItems = 'center';
      left.style.gap = '6px';

      if(canMod() && u.bad_alert){
        const led = document.createElement('span');
        led.className = 'led-signal';
        led.title = 'A folosit cuvânt interzis! Click pentru conversație.';
        led.onclick = (ev) => {
          ev.stopPropagation();
          openBadInventory(u.username, u.session_at);
        };
        left.appendChild(led);
      }

      const ns = document.createElement('span');
      ns.textContent = u.username + (u.bad_count > 0 && canMod() ? ' (' + u.bad_count + ')' : '');
      left.appendChild(ns);

      const bg = document.createElement('span');
      bg.className = 'badge r-' + u.role;
      bg.textContent = rLabel(u.role);

      li.append(left, bg);

      if(canMod()){
        li.style.cursor = 'pointer';
        li.onclick = () => {
          tInput.value = u.username;
          if(u.bad_alert){
            openBadInventory(u.username, u.session_at);
          } else {
            staffSide.classList.remove('hidden');
            usersSide.classList.add('hidden');
          }
        };
      }
      uList.appendChild(li);
    });
  }
}
</script>
</body>
</html>`))
