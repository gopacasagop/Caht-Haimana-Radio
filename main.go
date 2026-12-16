package main

import (
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"fmt"
	"html/template"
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

type Config struct {
	Port        string
	AdminSecret string
	ModSecret   string
	SlowModeSec int
}

type Client struct {
	id       string
	username string
	role     string // "admin", "moderator", "user"
	ip       string
	conn     *websocket.Conn
	send     chan []byte
}

type ChatMessage struct {
	ID        int64  `json:"id"`
	Username  string `json:"username"`
	Role      string `json:"role"`
	Text      string `json:"text"`
	CreatedAt int64  `json:"created_at"`
	Deleted   int    `json:"deleted"`
	DeletedBy string `json:"deleted_by,omitempty"`
}

type UserInfo struct {
	ID       string `json:"id"`
	Username string `json:"username"`
	Role     string `json:"role"`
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
	mu          sync.RWMutex
	db          *sql.DB
	cfg         Config
	clients     map[*Client]bool
	mutedUntil  map[string]int64 // lowercase username -> unix ms
	lastMsgTime map[string]int64 // client.id -> unix ms
	upgrader    websocket.Upgrader
}

func main() {
	exePath, err := os.Executable()
	if err != nil {
		log.Fatal("Nu pot determina calea executabilului:", err)
	}
	baseDir := filepath.Dir(exePath)

	cfg := loadConfig(baseDir)
	dbPath := filepath.Join(baseDir, "haimana_chat.db")

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		log.Fatal("Eroare la deschiderea bazei de date SQLite:", err)
	}
	defer db.Close()

	if err := initDB(db, cfg.SlowModeSec); err != nil {
		log.Fatal("Eroare la inițializarea tabelelor SQLite:", err)
	}

	hub := &Hub{
		db:          db,
		cfg:         cfg,
		clients:     make(map[*Client]bool),
		mutedUntil:  make(map[string]int64),
		lastMsgTime: make(map[string]int64),
		upgrader: websocket.Upgrader{
			ReadBufferSize:  1024,
			WriteBufferSize: 1024,
			CheckOrigin:     func(r *http.Request) bool { return true },
		},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", hub.handleChatPage)
	mux.HandleFunc("/embed", hub.handleChatPage)
	mux.HandleFunc("/api/health", hub.handleHealth)
	mux.HandleFunc("/ws", hub.handleWS)

	addr := ":" + cfg.Port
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

func loadConfig(baseDir string) Config {
	cfg := Config{
		Port:        "3080",
		AdminSecret: "HaimanaAdmin2026",
		ModSecret:   "HaimanaMod2026",
		SlowModeSec: 2,
	}

	cfgFile := filepath.Join(baseDir, "config.txt")
	raw, err := os.ReadFile(cfgFile)
	if err != nil {
		defaultContent := "PORT=3080\nADMIN_SECRET=HaimanaAdmin2026\nMOD_SECRET=HaimanaMod2026\nSLOW_MODE_SEC=2\n"
		_ = os.WriteFile(cfgFile, []byte(defaultContent), 0600)
		return cfg
	}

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
		case "ADMIN_SECRET":
			if v != "" {
				cfg.AdminSecret = v
			}
		case "MOD_SECRET":
			if v != "" {
				cfg.ModSecret = v
			}
		case "SLOW_MODE_SEC":
			if n, err := strconv.Atoi(v); err == nil && n >= 0 && n <= 120 {
				cfg.SlowModeSec = n
			}
		}
	}
	return cfg
}

func initDB(db *sql.DB, defaultSlow int) error {
	_, err := db.Exec(`
		PRAGMA journal_mode = WAL;
		CREATE TABLE IF NOT EXISTS messages (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			username TEXT NOT NULL,
			role TEXT NOT NULL DEFAULT 'user',
			text TEXT NOT NULL,
			ip_address TEXT,
			created_at INTEGER NOT NULL,
			deleted INTEGER NOT NULL DEFAULT 0,
			deleted_by TEXT DEFAULT ''
		);
		CREATE TABLE IF NOT EXISTS bans (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			target_type TEXT NOT NULL,
			target_value TEXT NOT NULL UNIQUE,
			reason TEXT DEFAULT '',
			banned_by TEXT DEFAULT '',
			created_at INTEGER NOT NULL
		);
		CREATE TABLE IF NOT EXISTS settings (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL
		);
	`)
	if err != nil {
		return err
	}

	_, err = db.Exec(`
		INSERT INTO settings (key, value) VALUES ('slow_mode', ?)
		ON CONFLICT(key) DO NOTHING
	`, strconv.Itoa(defaultSlow))
	return err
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

func (h *Hub) resolveRole(secret string) string {
	s := strings.TrimSpace(secret)
	if s == "" {
		return "user"
	}
	if subtle.ConstantTimeCompare([]byte(s), []byte(h.cfg.AdminSecret)) == 1 {
		return "admin"
	}
	if subtle.ConstantTimeCompare([]byte(s), []byte(h.cfg.ModSecret)) == 1 {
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

func (h *Hub) isBanned(username, ip string) (bool, string) {
	var reason string
	err := h.db.QueryRow(`
		SELECT reason FROM bans
		WHERE (target_type = 'username' AND LOWER(target_value) = LOWER(?))
		   OR (target_type = 'ip' AND target_value = ?)
		LIMIT 1
	`, username, ip).Scan(&reason)
	if err == sql.ErrNoRows {
		return false, ""
	}
	if err != nil {
		return false, ""
	}
	return true, reason
}

func (h *Hub) addBan(targetType, targetValue, reason, bannedBy string) {
	_, _ = h.db.Exec(`
		INSERT OR REPLACE INTO bans (target_type, target_value, reason, banned_by, created_at)
		VALUES (?, ?, ?, ?, ?)
	`, targetType, targetValue, reason, bannedBy, time.Now().UnixMilli())
}

func (h *Hub) removeBan(username string) {
	_, _ = h.db.Exec(`DELETE FROM bans WHERE target_type = 'username' AND LOWER(target_value) = LOWER(?)`, username)
}

func (h *Hub) recentMessages(limit int) []ChatMessage {
	rows, err := h.db.Query(`
		SELECT id, username, role, text, created_at, deleted, COALESCE(deleted_by, '')
		FROM messages
		ORDER BY id DESC
		LIMIT ?
	`, limit)
	if err != nil {
		return []ChatMessage{}
	}
	defer rows.Close()

	var list []ChatMessage
	for rows.Next() {
		var m ChatMessage
		if err := rows.Scan(&m.ID, &m.Username, &m.Role, &m.Text, &m.CreatedAt, &m.Deleted, &m.DeletedBy); err == nil {
			list = append(list, m)
		}
	}
	// Inversăm pentru ordine cronologică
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
	h.mu.RUnlock()

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":           "ok",
		"service":          "Haimana Radio Chat",
		"online":           online,
		"slow_mode_seconds": h.getSlowMode(),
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

func (h *Hub) broadcastUsers() {
	h.mu.RLock()
	users := make([]UserInfo, 0, len(h.clients))
	for c := range h.clients {
		if c.username != "" {
			users = append(users, UserInfo{
				ID:       c.id,
				Username: c.username,
				Role:     c.role,
			})
		}
	}
	h.mu.RUnlock()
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
		id:   fmt.Sprintf("u_%d", time.Now().UnixNano()),
		ip:   clientIP(r),
		conn: conn,
		send: make(chan []byte, 64),
	}

	h.mu.Lock()
	h.clients[client] = true
	h.mu.Unlock()

	go h.writePump(client)
	h.readPump(client)
}

func (h *Hub) writePump(c *Client) {
	defer func() {
		_ = c.conn.Close()
	}()
	for msg := range c.send {
		_ = c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if err := c.conn.WriteMessage(websocket.TextMessage, msg); err != nil {
			break
		}
	}
}

func (h *Hub) readPump(c *Client) {
	defer func() {
		h.mu.Lock()
		delete(h.clients, c)
		delete(h.lastMsgTime, c.id)
		h.mu.Unlock()
		close(c.send)
		_ = c.conn.Close()
		if c.username != "" {
			h.broadcastUsers()
		}
	}()

	for {
		_, raw, err := c.conn.ReadMessage()
		if err != nil {
			break
		}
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
			if banned, reason := h.isBanned(name, c.ip); banned {
				msg := "Acces restricționat (BAN)."
				if reason != "" {
					msg = "Acces restricționat (BAN): " + reason
				}
				c.sendEvent("auth_error", map[string]string{"message": msg})
				continue
			}
			if h.isNameTaken(name, c.id) {
				c.sendEvent("auth_error", map[string]string{"message": "Acest nume este deja activ în chat."})
				continue
			}

			c.username = name
			c.role = h.resolveRole(p.StaffSecret)

			c.sendEvent("history", map[string]any{
				"messages":        h.recentMessages(80),
				"me":              UserInfo{ID: c.id, Username: c.username, Role: c.role},
				"slowModeSeconds": h.getSlowMode(),
			})
			h.broadcastUsers()
			h.broadcast("system_notice", map[string]string{
				"text": c.username + " a intrat în chatul Haimana Radio.",
			})

		case "message":
			if c.username == "" {
				c.sendEvent("auth_error", map[string]string{"message": "Conectează-te mai întâi."})
				continue
			}
			var p struct {
				Text string `json:"text"`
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

			// Verificare mute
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

			// Verificare slow mode pentru ascultători
			slow := int64(h.getSlowMode())
			if c.role == "user" && slow > 0 {
				h.mu.RLock()
				last := h.lastMsgTime[c.id]
				h.mu.RUnlock()
				elapsed := (nowMs - last) / 1000
				if elapsed < slow {
					c.sendEvent("chat_error", map[string]string{
						"message": fmt.Sprintf("Slow mode activ: așteaptă %ds între mesaje.", slow-elapsed),
					})
					continue
				}
			}

			h.mu.Lock()
			h.lastMsgTime[c.id] = nowMs
			h.mu.Unlock()

			res, err := h.db.Exec(`
				INSERT INTO messages (username, role, text, ip_address, created_at, deleted, deleted_by)
				VALUES (?, ?, ?, ?, ?, 0, '')
			`, c.username, c.role, txt, c.ip, nowMs)
			if err != nil {
				continue
			}
			msgID, _ := res.LastInsertId()

			h.broadcast("message", ChatMessage{
				ID:        msgID,
				Username:  c.username,
				Role:      c.role,
				Text:      txt,
				CreatedAt: nowMs,
				Deleted:   0,
			})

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
				_, _ = h.db.Exec(`UPDATE messages SET deleted = 1, deleted_by = ? WHERE id = ?`, c.username, p.ID)
				h.broadcast("message_deleted", map[string]any{"id": p.ID, "deletedBy": c.username})
			}

		case "mod_action":
			if c.role != "admin" && c.role != "moderator" {
				c.sendEvent("chat_error", map[string]string{"message": "Nu ai permisiuni de moderare."})
				continue
			}
			var p struct {
				Action   string `json:"action"` // mute, kick, ban, unban, slowmode, clear
				Username string `json:"username"`
				Minutes  int    `json:"minutes"`
				Reason   string `json:"reason"`
				Seconds  int    `json:"seconds"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			h.executeAction(c, p.Action, p.Username, p.Minutes, p.Reason, p.Seconds)
		}
	}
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
		h.executeAction(c, "mute", target, mins, "", 0)
	case "kick":
		reason := ""
		if len(parts) >= 3 {
			reason = strings.Join(parts[2:], " ")
		}
		h.executeAction(c, "kick", target, 0, reason, 0)
	case "ban":
		reason := ""
		if len(parts) >= 3 {
			reason = strings.Join(parts[2:], " ")
		}
		h.executeAction(c, "ban", target, 0, reason, 0)
	case "unban":
		h.executeAction(c, "unban", target, 0, "", 0)
	case "slowmode":
		sec := 0
		if len(parts) >= 2 {
			if n, err := strconv.Atoi(parts[1]); err == nil {
				sec = n
			}
		}
		h.executeAction(c, "slowmode", "", 0, "", sec)
	case "clear":
		h.executeAction(c, "clear", "", 0, "", 0)
	default:
		c.sendEvent("chat_error", map[string]string{"message": "Comandă necunoscută: /" + cmd})
	}
}

func (h *Hub) executeAction(actor *Client, action, target string, minutes int, reason string, seconds int) {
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
		h.broadcast("system_notice", map[string]string{
			"text": fmt.Sprintf("%s a primit mute %d min de la %s.", target, minutes, actor.username),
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
		h.broadcast("system_notice", map[string]string{
			"text": fmt.Sprintf("%s a primit kick de la %s.", tc.username, actor.username),
		})

	case "ban":
		if actor.role != "admin" {
			actor.sendEvent("chat_error", map[string]string{"message": "Doar Adminii pot aplica BAN."})
			return
		}
		if target == "" {
			actor.sendEvent("chat_error", map[string]string{"message": "Specifică un nume de utilizator."})
			return
		}
		tc := h.findClientByUsername(target)
		h.addBan("username", target, reason, actor.username)
		if tc != nil && tc.ip != "" {
			h.addBan("ip", tc.ip, reason, actor.username)
			msg := "Ai primit BAN de pe chatul Haimana Radio."
			if reason != "" {
				msg = reason
			}
			tc.sendEvent("kicked", map[string]string{"reason": msg})
			_ = tc.conn.Close()
		}
		h.broadcast("system_notice", map[string]string{
			"text": fmt.Sprintf("%s a primit BAN de la %s.", target, actor.username),
		})

	case "unban":
		if actor.role != "admin" {
			actor.sendEvent("chat_error", map[string]string{"message": "Doar Adminii pot scoate BAN."})
			return
		}
		if target == "" {
			actor.sendEvent("chat_error", map[string]string{"message": "Specifică un nume de utilizator."})
			return
		}
		h.removeBan(target)
		h.broadcast("system_notice", map[string]string{
			"text": fmt.Sprintf("Banul pentru %s a fost scos de %s.", target, actor.username),
		})

	case "slowmode":
		if actor.role != "admin" {
			actor.sendEvent("chat_error", map[string]string{"message": "Doar Adminii pot seta slow mode."})
			return
		}
		h.setSlowMode(seconds)
		cur := h.getSlowMode()
		h.broadcast("slowmode", map[string]int{"slowModeSeconds": cur})
		h.broadcast("system_notice", map[string]string{
			"text": fmt.Sprintf("Slow mode setat la %ds de %s.", cur, actor.username),
		})

	case "clear":
		if actor.role != "admin" {
			actor.sendEvent("chat_error", map[string]string{"message": "Doar Adminii pot curăța chatul."})
			return
		}
		_, _ = h.db.Exec(`UPDATE messages SET deleted = 1, deleted_by = ? WHERE deleted = 0`, actor.username)
		h.broadcast("cleared", map[string]string{"clearedBy": actor.username})
		h.broadcast("system_notice", map[string]string{
			"text": fmt.Sprintf("Chatul a fost curățat de %s.", actor.username),
		})
	}
}

var chatHTMLTemplate = template.Must(template.New("chat").Parse(`<!DOCTYPE html>
<html lang="ro">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Haimana Radio Chat</title>
<style>
:root{--bg:#0f1115;--p:#171a21;--p2:#1f2430;--t:#f3f5f8;--m:#9aa3b2;--a:#ff5500;--b:#2a303d;--d:#e03131;--w:#f08c00;--ok:#2f9e44}
*{box-sizing:border-box}html,body{margin:0;padding:0;height:100%;background:var(--bg);color:var(--t);font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
.hidden{display:none!important}
.wrap{height:100%;display:flex;flex-direction:column}
.login{margin:auto;width:100%;max-width:390px;background:var(--p);border:1px solid var(--b);border-radius:14px;padding:22px}
.login h1{margin:8px 0 4px;font-size:1.3rem}.login p{margin:0 0 16px;color:var(--m);font-size:.88rem}
.live{background:var(--a);color:#fff;font-size:.7rem;font-weight:700;padding:3px 8px;border-radius:999px}
label{display:flex;flex-direction:column;gap:6px;font-size:.85rem;margin-bottom:12px}
input{background:var(--p2);border:1px solid var(--b);color:var(--t);padding:9px 11px;border-radius:8px;font-size:.92rem}
details{margin-bottom:14px;font-size:.83rem;color:var(--m)}details input{width:100%;margin-top:8px}
button{cursor:pointer;border:none;border-radius:8px;font-weight:600;padding:9px 13px;font-size:.88rem}
.btn-p{background:var(--a);color:#fff;width:100%}.btn-g{background:var(--p2);color:var(--t);border:1px solid var(--b);padding:6px 10px;font-size:.78rem}
.btn-w{background:var(--w);color:#111;flex:1}.btn-d{background:var(--d);color:#fff;flex:1}
.err{color:#ff6b6b;font-size:.84rem;min-height:18px;margin-top:8px}
.top{height:52px;background:var(--p);border-bottom:1px solid var(--b);padding:0 12px;display:flex;align-items:center;justify-content:space-between;gap:8px}
.top-l,.top-r{display:flex;align-items:center;gap:8px}
.dot{width:9px;height:9px;border-radius:50%;background:var(--ok)}
.badge{font-size:.7rem;padding:2px 8px;border-radius:999px;font-weight:700}
.r-user{background:#2b3140;color:#d0d7e2}.r-moderator{background:#1c7ed6;color:#fff}.r-admin{background:var(--a);color:#fff}
.body{flex:1;min-height:0;display:flex}
.main{flex:1;min-width:0;display:flex;flex-direction:column}
.alert{background:#3b1d1f;color:#ffa8a8;padding:8px 12px;font-size:.84rem;border-bottom:1px solid #6b2c2f}
.msgs{flex:1;overflow-y:auto;padding:12px;display:flex;flex-direction:column;gap:9px}
.msg{background:var(--p);border:1px solid var(--b);border-radius:10px;padding:8px 11px}
.m-head{display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:4px;font-size:.78rem}
.m-auth{font-weight:700;margin-right:6px}.m-time{color:var(--m);font-size:.72rem}
.m-txt{word-break:break-word;font-size:.92rem}.m-del{font-style:italic;color:var(--m);font-size:.83rem}
.del-btn{background:transparent;color:var(--m);padding:2px 6px;font-size:.72rem}.del-btn:hover{color:#ff6b6b}
.sys{text-align:center;color:var(--m);font-size:.78rem;padding:3px}
.form{display:flex;gap:8px;padding:10px 12px;background:var(--p);border-top:1px solid var(--b)}.form input{flex:1}.form .btn-p{width:auto}
.side{width:235px;background:var(--p);border-left:1px solid var(--b);padding:12px;overflow-y:auto}
.side h3{margin:0 0 10px;font-size:.92rem}
.ulist{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:6px}
.ulist li{display:flex;justify-content:space-between;align-items:center;background:var(--p2);padding:6px 8px;border-radius:7px;font-size:.84rem;cursor:pointer}
.row{display:flex;gap:8px;margin-bottom:10px}.hint{font-size:.74rem;color:var(--m);line-height:1.35}
</style>
</head>
<body>
<div class="wrap">
  <section id="loginBox" class="login">
    <span class="live">LIVE</span>
    <h1>Haimana Radio Chat</h1>
    <p>Chat independent și local pentru ascultători și echipă</p>
    <form id="loginForm">
      <label>Numele tău
        <input id="uInput" type="text" maxlength="24" placeholder="Ex: Ascultator" required />
      </label>
      <details>
        <summary>Cheie Admin / Moderator (opțional)</summary>
        <input id="sInput" type="password" placeholder="Cheie secretă" />
      </details>
      <button class="btn-p" type="submit">Intră în chat</button>
      <div id="lErr" class="err"></div>
    </form>
  </section>

  <section id="chatBox" class="wrap hidden">
    <div class="top">
      <div class="top-l">
        <span class="dot"></span>
        <strong>Haimana Radio</strong>
        <span id="myBadge" class="badge r-user">Ascultător</span>
      </div>
      <div class="top-r">
        <span id="onCnt" style="font-size:.78rem;color:var(--m)">0 online</span>
        <button id="bUsers" class="btn-g" type="button">Online</button>
        <button id="bStaff" class="btn-g hidden" type="button">Staff</button>
      </div>
    </div>
    <div class="body">
      <div class="main">
        <div id="alertBox" class="alert hidden"></div>
        <div id="msgs" class="msgs"></div>
        <form id="msgForm" class="form">
          <input id="mInput" type="text" maxlength="500" placeholder="Scrie un mesaj..." autocomplete="off" />
          <button class="btn-p" type="submit">Trimite</button>
        </form>
      </div>
      <aside id="usersSide" class="side">
        <h3>Utilizatori online</h3>
        <ul id="uList" class="ulist"></ul>
      </aside>
      <aside id="staffSide" class="side hidden">
        <h3>Moderare & Admin</h3>
        <label>Țintă (nume)
          <input id="tInput" type="text" placeholder="Nume utilizator" />
        </label>
        <div class="row">
          <button id="muteBtn" class="btn-w" type="button">Mute 10m</button>
          <button id="kickBtn" class="btn-w" type="button">Kick</button>
        </div>
        <div id="admBox" class="hidden">
          <div class="row">
            <button id="banBtn" class="btn-d" type="button">Ban</button>
            <button id="unbanBtn" class="btn-g" type="button">Unban</button>
          </div>
          <label>Slow mode (sec)
            <div class="row">
              <input id="slowInput" type="number" min="0" max="120" value="2" style="width:75px" />
              <button id="slowBtn" class="btn-g" type="button">Setează</button>
            </div>
          </label>
          <button id="clearBtn" class="btn-d" style="width:100%" type="button">Curăță chatul</button>
        </div>
        <p class="hint">Comenzi: /mute nume 10, /kick nume, /ban nume, /unban nume, /slowmode 3, /clear</p>
      </aside>
    </div>
  </section>
</div>
<script>
const params = new URLSearchParams(location.search);
const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
const ws = new WebSocket(proto + '//' + location.host + '/ws');
let me = null;

const loginBox = document.getElementById('loginBox');
const chatBox = document.getElementById('chatBox');
const loginForm = document.getElementById('loginForm');
const uInput = document.getElementById('uInput');
const sInput = document.getElementById('sInput');
const lErr = document.getElementById('lErr');
const myBadge = document.getElementById('myBadge');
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

function rLabel(r){return r==='admin'?'Admin':r==='moderator'?'Moderator':'Ascultător';}
function canMod(){return me && (me.role==='admin' || me.role==='moderator');}
function fTime(ts){return new Date(ts).toLocaleTimeString('ro-RO',{hour:'2-digit',minute:'2-digit'});}
function showAlert(t){alertBox.textContent=t;alertBox.classList.remove('hidden');clearTimeout(showAlert._t);showAlert._t=setTimeout(()=>alertBox.classList.add('hidden'),4500);}
function addEl(el){msgs.appendChild(el);msgs.scrollTop=msgs.scrollHeight;}

function renderMsg(m){
  const d = document.createElement('div');
  d.className = 'msg';
  d.dataset.id = m.id;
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
  const r = document.createElement('div');
  const tm = document.createElement('span');
  tm.className = 'm-time';
  tm.textContent = fTime(m.created_at);
  r.appendChild(tm);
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

function send(type, data){
  if(ws.readyState === WebSocket.OPEN){
    ws.send(JSON.stringify({type, data}));
  }
}

ws.onopen = () => {
  if(params.get('username')){
    uInput.value = params.get('username');
    if(params.get('staffSecret')) sInput.value = params.get('staffSecret');
    send('join', {username: uInput.value, staffSecret: sInput.value});
  }
};

loginForm.onsubmit = (e) => {
  e.preventDefault();
  lErr.textContent = '';
  send('join', {username: uInput.value, staffSecret: sInput.value});
};

msgForm.onsubmit = (e) => {
  e.preventDefault();
  const v = mInput.value.trim();
  if(!v) return;
  send('message', {text: v});
  mInput.value = '';
};

bUsers.onclick = () => { usersSide.classList.toggle('hidden'); if(!usersSide.classList.contains('hidden')) staffSide.classList.add('hidden'); };
bStaff.onclick = () => { staffSide.classList.toggle('hidden'); if(!staffSide.classList.contains('hidden')) usersSide.classList.add('hidden'); };
document.getElementById('muteBtn').onclick = () => send('mod_action', {action:'mute', username:tInput.value, minutes:10});
document.getElementById('kickBtn').onclick = () => send('mod_action', {action:'kick', username:tInput.value});
document.getElementById('banBtn').onclick = () => send('mod_action', {action:'ban', username:tInput.value});
document.getElementById('unbanBtn').onclick = () => send('mod_action', {action:'unban', username:tInput.value});
document.getElementById('slowBtn').onclick = () => send('mod_action', {action:'slowmode', seconds:Number(document.getElementById('slowInput').value)});
document.getElementById('clearBtn').onclick = () => { if(confirm('Ștergi tot istoricul din chat?')) send('mod_action', {action:'clear'}); };

ws.onmessage = (ev) => {
  const pkt = JSON.parse(ev.data);
  if(pkt.type === 'auth_error'){ lErr.textContent = pkt.data.message; showAlert(pkt.data.message); }
  if(pkt.type === 'kicked'){ alert('Deconectat: ' + pkt.data.reason); location.reload(); }
  if(pkt.type === 'history'){
    me = pkt.data.me;
    loginBox.classList.add('hidden');
    chatBox.classList.remove('hidden');
    myBadge.textContent = rLabel(me.role);
    myBadge.className = 'badge r-' + me.role;
    document.getElementById('slowInput').value = pkt.data.slowModeSeconds;
    if(canMod()) bStaff.classList.remove('hidden');
    if(me.role === 'admin') admBox.classList.remove('hidden');
    msgs.innerHTML = '';
    (pkt.data.messages || []).forEach(m => addEl(renderMsg(m)));
  }
  if(pkt.type === 'message') addEl(renderMsg(pkt.data));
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
    msgs.querySelectorAll('.msg').forEach(el => {
      const t = el.querySelector('.m-txt');
      if(t){ t.className='m-del'; t.textContent='Mesaj șters de '+pkt.data.clearedBy+'.'; }
      const b = el.querySelector('.del-btn');
      if(b) b.remove();
    });
  }
  if(pkt.type === 'slowmode') document.getElementById('slowInput').value = pkt.data.slowModeSeconds;
  if(pkt.type === 'chat_error') showAlert(pkt.data.message);
  if(pkt.type === 'system_notice'){
    const s = document.createElement('div');
    s.className = 'sys';
    s.textContent = pkt.data.text;
    addEl(s);
  }
  if(pkt.type === 'users_update'){
    const list = pkt.data || [];
    onCnt.textContent = list.length + ' online';
    uList.innerHTML = '';
    list.forEach(u => {
      const li = document.createElement('li');
      const ns = document.createElement('span');
      ns.textContent = u.username;
      const bg = document.createElement('span');
      bg.className = 'badge r-' + u.role;
      bg.textContent = rLabel(u.role);
      li.append(ns, bg);
      if(canMod()){
        li.onclick = () => { tInput.value = u.username; staffSide.classList.remove('hidden'); usersSide.classList.add('hidden'); };
      }
      uList.appendChild(li);
    });
  }
};
</script>
</body>
</html>`))