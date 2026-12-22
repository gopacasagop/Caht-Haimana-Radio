package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"log"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"regexp"
	"sync"
	"time"
	"unicode"

	"github.com/gorilla/websocket"
	_ "modernc.org/sqlite"
)

const (
	maxTransferBytes = 10 << 30 // 10 GB
	maxVaultBytes    = 10 << 30 // 10 GB
	maxAvatarBytes   = 10 << 20 // 10 MB
	maxBgBytes       = 20 << 20 // 20 MB
)

var safeImageExts = []string{".jpg", ".jpeg", ".jpe", ".jfif", ".png", ".apng", ".webp", ".gif", ".avif", ".bmp", ".dib", ".ico"}

func isSafeImageExt(ext string) bool {
	for _, e := range safeImageExts {
		if ext == e {
			return true
		}
	}
	return false
}

func imageContentType(ext string) string {
	switch strings.ToLower(ext) {
	case ".png":
		return "image/png"
	case ".apng":
		return "image/apng"
	case ".webp":
		return "image/webp"
	case ".gif":
		return "image/gif"
	case ".avif":
		return "image/avif"
	case ".bmp", ".dib":
		return "image/bmp"
	case ".ico":
		return "image/x-icon"
	default:
		return "image/jpeg"
	}
}

type RoleCredential struct {
	Label  string `json:"label"`
	Secret string `json:"secret"`
}

type Config struct {
	Port             string
	FounderSecrets   []RoleCredential
	AdminSecrets     []RoleCredential
	ModSecrets       []RoleCredential
	SlowModeSec      int
	SpecialCharUsers []string
}

type Client struct {
	id          string
	username    string
	role        string // "admin", "moderator", "user"
	ip          string
	roomID      int64
	joinedAt      int64
	lastTimeFlush int64
	lastMsgTime   int64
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
	TopRank         int            `json:"top_rank,omitempty"`
	TopLabel        string         `json:"top_label,omitempty"`
	CanManageAdmins bool           `json:"can_manage_admins,omitempty"`
	VoiceFile       string         `json:"voice_file,omitempty"`
	Reactions       map[string]int `json:"reactions,omitempty"`
	MemberTenure    string         `json:"member_tenure,omitempty"`
	ActivityBadge   string         `json:"activity_badge,omitempty"`
	IsBirthday      bool           `json:"is_birthday,omitempty"`
	Achievements    []string       `json:"achievements,omitempty"`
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
	TopRank   int    `json:"top_rank,omitempty"`
	TopLabel  string `json:"top_label,omitempty"`
	IsRead    bool   `json:"is_read,omitempty"`
	ReadBy    string `json:"read_by,omitempty"`
}

type PreferenceItem struct {
	ID         int64  `json:"id"`
	Username   string `json:"username"`
	Preference string `json:"preference"`
	CreatedAt  int64  `json:"created_at"`
}

type CustomLink struct {
	ID        int64  `json:"id"`
	Title     string `json:"title"`
	URL       string `json:"url"`
	CreatedAt int64  `json:"created_at"`
}

type SymbolItem struct {
	ID    int64  `json:"id"`
	Kind  string `json:"kind"` // "emoji" or "emoticon"
	Value string `json:"value"`
	Label string `json:"label"`
}

type TransferEntry struct {
	ID            int64  `json:"id"`
	Channel       string `json:"channel"` // "transfer_10gb" or "vault_10gb"
	Sender        string `json:"sender"`
	ItemName      string `json:"item_name"`
	StoredFile    string `json:"stored_file"`
	SizeBytes     int64  `json:"size_bytes"`
	DatetimeLabel string `json:"datetime_label"`
	CreatedAt     int64  `json:"created_at"`
}

type UserPermission struct {
	Username            string `json:"username"`
	CanUpload           bool   `json:"can_upload"`
	CanDownload         bool   `json:"can_download"`
	CanTransferUpload   bool   `json:"can_transfer_upload"`
	CanTransferDownload bool   `json:"can_transfer_download"`
}

type AccessRequest struct {
	ID        int64  `json:"id"`
	Username  string `json:"username"`
	ReqType   string `json:"req_type"` // "vault_10gb" or "transfer_10gb" or "help"
	Note      string `json:"note"`
	CreatedAt int64  `json:"created_at"`
}

type StaffDirectoryMember struct {
	Name            string `json:"name"`
	Role            string `json:"role"`
	Duties          string `json:"duties"`
	Online          bool   `json:"online"`
	CanManageAdmins bool   `json:"can_manage_admins,omitempty"`
}

type StaffContactMsg struct {
	ID          int64  `json:"id"`
	Sender      string `json:"sender"`
	TargetStaff string `json:"target_staff"`
	Message     string `json:"message"`
	CreatedAt   int64  `json:"created_at"`
}

type UserReport struct {
	ID           int64  `json:"id"`
	Reporter     string `json:"reporter"`
	ReportedUser string `json:"reported_user"`
	Reason       string `json:"reason"`
	Details      string `json:"details"`
	CreatedAt    int64  `json:"created_at"`
}

type ReviewItem struct {
	ID           int64  `json:"id"`
	Username     string `json:"username"`
	Kind         string `json:"kind"` // "recenzie" or "propunere"
	Rating       int    `json:"rating"`
	Text         string `json:"text"`
	FounderReply string `json:"founder_reply,omitempty"`
	CreatedAt    int64  `json:"created_at"`
}

type SongVoteSummary struct {
	Song     string `json:"song"`
	Likes    int    `json:"likes"`
	Dislikes int    `json:"dislikes"`
}

type SongVoteDetail struct {
	Username  string `json:"username"`
	Song      string `json:"song"`
	Vote      int    `json:"vote"`
	VoteLabel string `json:"vote_label"`
	CreatedAt int64  `json:"created_at"`
}

type PollOption struct {
	Index int    `json:"index"`
	Text  string `json:"text"`
	Votes int    `json:"votes"`
	Pct   int    `json:"pct"`
}

type ActivePoll struct {
	ID         int64        `json:"id"`
	Question   string       `json:"question"`
	CreatedBy  string       `json:"created_by"`
	TotalVotes int          `json:"total_votes"`
	Options    []PollOption `json:"options"`
	Active     bool         `json:"active"`
}

type ScheduleItem struct {
	ID        int64  `json:"id"`
	DayName   string `json:"day_name"`
	TimeRange string `json:"time_range"`
	ShowName  string `json:"show_name"`
	DJName    string `json:"dj_name"`
}

type RadioBot struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Message     string `json:"message"`
	IntervalMin int    `json:"interval_min"`
	Enabled     bool   `json:"enabled"`
	LastSentAt  int64  `json:"last_sent_at"`
}

type PrivateMsg struct {
	ID        int64  `json:"id"`
	Sender    string `json:"sender"`
	Recipient string `json:"recipient"`
	Text      string `json:"text"`
	CreatedAt int64  `json:"created_at"`
}

type ActiveTrivia struct {
	Active    bool   `json:"active"`
	Question  string `json:"question"`
	Answer    string `json:"-"`
	Points    int    `json:"points"`
	CreatedBy string `json:"created_by"`
	CreatedAt int64  `json:"created_at"`
}

type ActiveGiveaway struct {
	Active       bool     `json:"active"`
	Title        string   `json:"title"`
	CreatedBy    string   `json:"created_by"`
	Participants []string `json:"participants"`
	Winner       string   `json:"winner,omitempty"`
	CreatedAt    int64    `json:"created_at"`
}

type StaffMacro struct {
	ID        int64  `json:"id"`
	Command   string `json:"command"`
	Text      string `json:"text"`
	CreatedBy string `json:"created_by"`
}

type UserInfo struct {
	ID        string `json:"id"`
	Username  string `json:"username"`
	Role      string `json:"role"`
	RoomID    int64  `json:"room_id"`
	BadAlert  bool   `json:"bad_alert"`
	BadCount  int    `json:"bad_count"`
	SessionAt int64  `json:"session_at"`
	TopRank       int    `json:"top_rank,omitempty"`   // 1, 2, 3 (castigatori saptamanali)
	TopLabel      string `json:"top_label,omitempty"`
	HasPendingReq   bool   `json:"has_pending_req,omitempty"`
	CanManageAdmins bool   `json:"can_manage_admins,omitempty"`
	MemberTenure    string `json:"member_tenure,omitempty"`
	ActivityBadge   string `json:"activity_badge,omitempty"`
	ActivityScore   int64  `json:"activity_score,omitempty"`
	IsBirthday      bool     `json:"is_birthday,omitempty"`
	Achievements    []string `json:"achievements,omitempty"`
}

type LeaderboardEntry struct {
	Rank     int    `json:"rank"`
	Username string `json:"username"`
	Value    int64  `json:"value"`
	Display  string `json:"display"`
}

type StaffAuditRecord struct {
	ID            int64  `json:"id"`
	ActorUsername string `json:"actor_username"`
	ActorRole     string `json:"actor_role"`
	Action        string `json:"action"`
	Target        string `json:"target"`
	Details       string `json:"details"`
	CreatedAt     int64  `json:"created_at"`
	CanDelete     bool   `json:"can_delete"`
}

type MutedUserEntry struct {
	Username   string `json:"username"`
	ExpiresAt  int64  `json:"expires_at"`
	RemSeconds int64  `json:"rem_seconds"`
}

type HistoryWeekSummary struct {
	WeekKey   string             `json:"week_key"`
	WeekRange string             `json:"week_range"`
	AgeDays   int                `json:"age_days"`
	Entries   []LeaderboardEntry `json:"entries"`
}

type LeaderboardPayload struct {
	CurrentWeekKey   string               `json:"current_week_key"`
	PrevWeekKey      string               `json:"prev_week_key"`
	CurrentWeekRange string               `json:"current_week_range"`
	PrevWeekRange    string               `json:"prev_week_range"`
	IsStaff          bool                 `json:"is_staff"`
	CurrentTime      []LeaderboardEntry   `json:"current_time"`
	CurrentMessages  []LeaderboardEntry   `json:"current_messages"`
	CurrentRequests  []LeaderboardEntry   `json:"current_requests"`
	PrevTop3Time     []LeaderboardEntry   `json:"prev_top3_time"`
	PrevTop3Messages []LeaderboardEntry   `json:"prev_top3_messages"`
	PrevTop3Requests []LeaderboardEntry   `json:"prev_top3_requests"`
	PrevTop3Overall  []LeaderboardEntry   `json:"prev_top3_overall"`
	HistoryWeeks     []HistoryWeekSummary `json:"history_weeks"`
}

type OutgoingEvent struct {
	Type string `json:"type"`
	Data any    `json:"data"`
}

type IncomingEvent struct {
	Type string          `json:"type"`
	Data json.RawMessage `json:"data"`
}

type BgImageItem struct {
	ID        int64  `json:"id"`
	Filename  string `json:"filename"`
	Title     string `json:"title"`
	Ext       string `json:"ext"`
	CreatedAt int64  `json:"created_at"`
}

type BgStatePayload struct {
	HasCustomBg  bool          `json:"hasCustomBg"`
	CurrentID    int64         `json:"currentId"`
	CurrentURL   string        `json:"currentUrl"`
	Random       bool          `json:"random"`
	IntervalMin  int           `json:"intervalMin"`
	RemainingSec int           `json:"remainingSec"`
	OnTrack      bool          `json:"onTrack"`
	Fit          string        `json:"fit"`
	Fade         bool          `json:"fade"`
	Opacity      int           `json:"opacity"`
	Images       []BgImageItem `json:"images"`
	TS           int64         `json:"ts"`
}

type Hub struct {
	mu           sync.RWMutex
	db           *sql.DB
	baseDir      string
	transfersDir string
	vaultDir     string
	avatarsDir   string
	bgDir        string
	bgRemainingSec int
	exportsDir   string
	backupsDir   string
	voiceDir      string
	musicPrefsDir string
	cfg          Config
	clients      map[*Client]bool
	mutedUntil   map[string]int64
	badWordAlert map[string]int64
	badWords     []string
	songHistory  []string // max 100, newest first
	nowPlaying   string
	pinnedMsg    string
	autoTrackSec int
	autoTrackFP  string
	lastTrackSig  string
	djOnAir       string
	antiLink      bool
	antiCaps      bool
	lockdownRooms map[int64]bool
	activeTrivia   *ActiveTrivia
	voiceEnabled   bool
	antiRaidUntil  int64
	activeGiveaway *ActiveGiveaway
	upgrader       websocket.Upgrader
}

func main() {
	exePath, err := os.Executable()
	if err != nil {
		log.Fatal("Nu pot determina calea executabilului:", err)
	}
	baseDir := filepath.Dir(exePath)

	transfersDir := filepath.Join(baseDir, "transfers_10gb")
	oldVaultDir := filepath.Join(baseDir, "vault_5gb")
	vaultDir := filepath.Join(baseDir, "vault_10gb")
	if _, errOld := os.Stat(oldVaultDir); errOld == nil {
		if _, errNew := os.Stat(vaultDir); os.IsNotExist(errNew) {
			_ = os.Rename(oldVaultDir, vaultDir)
		}
	}
	avatarsDir := filepath.Join(baseDir, "avatars")
	bgDir := filepath.Join(baseDir, "backgrounds")
	exportsDir := filepath.Join(baseDir, "exports_ip_monitor")
	backupsDir := filepath.Join(baseDir, "backups")
	voiceDir := filepath.Join(baseDir, "voice_notes")
	musicPrefsDir := filepath.Join(baseDir, "melodii votate si preferinte")
	_ = os.MkdirAll(transfersDir, 0755)
	_ = os.MkdirAll(vaultDir, 0755)
	_ = os.MkdirAll(avatarsDir, 0755)
	_ = os.MkdirAll(bgDir, 0755)
	_ = os.MkdirAll(exportsDir, 0755)
	_ = os.MkdirAll(backupsDir, 0755)
	_ = os.MkdirAll(voiceDir, 0755)
	_ = os.MkdirAll(musicPrefsDir, 0755)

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
		transfersDir: transfersDir,
		vaultDir:     vaultDir,
		avatarsDir:   avatarsDir,
		bgDir:        bgDir,
		exportsDir:    exportsDir,
		backupsDir:    backupsDir,
		voiceDir:      voiceDir,
		musicPrefsDir: musicPrefsDir,
		voiceEnabled:  true,
		lockdownRooms: make(map[int64]bool),
		cfg:           cfg,
		clients:      make(map[*Client]bool),
		mutedUntil:   make(map[string]int64),
		badWordAlert: make(map[string]int64),
		songHistory:  make([]string, 0, 100),
		autoTrackSec: 1,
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
	hub.migrateLegacyBg()

	go hub.retentionWorker()
	go hub.autoTrackWorker()
	go hub.weeklyStatsWorker()
	go hub.muteExpiryWorker()
	go hub.autoExportWorker()
	go hub.radioBotsWorker()
	go hub.dailyBackupWorker()
	go hub.trafficStatsWorker()
	go hub.musicPrefsExportWorker()
	go hub.bgTimerWorker()

	mux := http.NewServeMux()
	mux.HandleFunc("/", hub.handleChatPage)
	mux.HandleFunc("/embed", hub.handleChatPage)
	mux.HandleFunc("/staff-audit", hub.handleAuditPage)
	mux.HandleFunc("/api/audit/data", hub.handleAuditData)
	mux.HandleFunc("/api/audit/delete", hub.handleAuditDelete)
	mux.HandleFunc("/admin-multi-ip", hub.handleMultiIPPage)
	mux.HandleFunc("/api/admin/multi-ip/data", hub.handleMultiIPData)
	mux.HandleFunc("/founder-ip-watch", hub.handleFounderIPWatchPage)
	mux.HandleFunc("/api/founder/ip-watch/data", hub.handleFounderIPWatchData)
	mux.HandleFunc("/api/founder/ip-watch/csv", hub.handleFounderIPWatchCSV)
	mux.HandleFunc("/api/founder/ip-watch/export-now", hub.handleFounderIPWatchExportNow)
	mux.HandleFunc("/api/health", hub.handleHealth)
	mux.HandleFunc("/api/bg", hub.handleGetBg)
	mux.HandleFunc("/api/bg/upload", hub.handleUploadBg)
	mux.HandleFunc("/api/bg/remove", hub.handleRemoveBg)
	mux.HandleFunc("/api/bg/state", hub.handleGetBgState)
	mux.HandleFunc("/api/bg/scan", hub.handleScanBgFolder)
	mux.HandleFunc("/api/bg/select", hub.handleSelectBg)
	mux.HandleFunc("/api/bg/delete", hub.handleDeleteBg)
	mux.HandleFunc("/api/bg/clear", hub.handleClearBg)
	mux.HandleFunc("/api/bg/next", hub.handleNextBg)
	mux.HandleFunc("/api/bg/settings", hub.handleUpdateBgSettings)
	mux.HandleFunc("/api/avatar", hub.handleGetAvatar)
	mux.HandleFunc("/api/avatar/upload", hub.handleUploadAvatar)
	mux.HandleFunc("/api/tracks/import", hub.handleImportTracks)
	mux.HandleFunc("/api/transfer/upload", hub.handleTransferUpload)
	mux.HandleFunc("/api/vault/upload", hub.handleVaultUpload)
	mux.HandleFunc("/api/files/download", hub.handleFileDownload)
	mux.HandleFunc("/api/voice/upload", hub.handleVoiceUpload)
	mux.HandleFunc("/api/voice/file", hub.handleVoiceFile)
	mux.HandleFunc("/traffic-stats", hub.handleTrafficPage)
	mux.HandleFunc("/api/traffic/data", hub.handleTrafficData)
	mux.HandleFunc("/voted-songs", hub.handleVotedSongsPage)
	mux.HandleFunc("/preferences-window", hub.handlePrefsWindowPage)
	mux.HandleFunc("/api/music-prefs/data", hub.handleMusicPrefsData)
	mux.HandleFunc("/api/music-prefs/csv", hub.handleMusicPrefsCSV)
	mux.HandleFunc("/api/music-prefs/export-now", hub.handleMusicPrefsExportNow)
	mux.HandleFunc("/privacy", hub.handlePrivacyPage)
	mux.HandleFunc("/politica-confidentialitate", hub.handlePrivacyPage)
	mux.HandleFunc("/terms", hub.handleTermsPage)
	mux.HandleFunc("/termeni-conditii", hub.handleTermsPage)
	mux.HandleFunc("/data-deletion", hub.handleDataDeletionPage)
	mux.HandleFunc("/stergere-date", hub.handleDataDeletionPage)
	mux.HandleFunc("/csae", hub.handleCSAEPage)
	mux.HandleFunc("/siguranta-copiilor", hub.handleCSAEPage)
	mux.HandleFunc("/ws", hub.handleWS)

	addr := ":" + hub.cfg.Port
	log.Printf("Haimana Radio Chat (.exe independent) pornit pe http://localhost%s", addr)
	log.Printf("Baza de date locala: %s", dbPath)

	srv := &http.Server{
		Addr:              addr,
		Handler:           withEmbedHeaders(mux),
		ReadHeaderTimeout: 15 * time.Second,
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
		Port:           "3080",
		FounderSecrets: []RoleCredential{{Label: "Fondator Principal", Secret: "HaimanaFondator2026"}},
		AdminSecrets:   []RoleCredential{{Label: "Admin Principal", Secret: "HaimanaAdmin2026"}},
		ModSecrets:     []RoleCredential{{Label: "Moderator #1", Secret: "HaimanaMod2026"}},
		SlowModeSec:    2,
	}

	cfgFile := filepath.Join(baseDir, "config.txt")
	raw, err := os.ReadFile(cfgFile)
	if err != nil {
		defaultContent := "PORT=3080\nFOUNDER_SECRETS=HaimanaFondator2026\nADMIN_SECRETS=HaimanaAdmin2026\nMOD_SECRETS=HaimanaMod2026\nSLOW_MODE_SEC=2\n"
		_ = os.WriteFile(cfgFile, []byte(defaultContent), 0600)
		return cfg
	}

	var parsedFounders []RoleCredential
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
		case "FOUNDER_SECRETS", "FOUNDER_SECRET":
			parsedFounders = append(parsedFounders, parseRoleCreds(v, "Fondator")...)
		case "ADMIN_SECRETS", "ADMIN_SECRET":
			parsedAdmins = append(parsedAdmins, parseRoleCreds(v, "Admin")...)
		case "MOD_SECRETS", "MOD_SECRET":
			parsedMods = append(parsedMods, parseRoleCreds(v, "Moderator")...)
		case "SLOW_MODE_SEC":
			if n, err := strconv.Atoi(v); err == nil && n >= 0 && n <= 120 {
				cfg.SlowModeSec = n
			}
		case "SPECIAL_CHAR_USERS":
			for _, u := range strings.Split(v, ",") {
				t := strings.ToLower(strings.TrimSpace(u))
				if t != "" {
					cfg.SpecialCharUsers = append(cfg.SpecialCharUsers, t)
				}
			}
		}
	}

	if len(parsedFounders) > 0 {
		cfg.FounderSecrets = parsedFounders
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
		CREATE TABLE IF NOT EXISTS custom_links (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			title TEXT NOT NULL,
			url TEXT NOT NULL,
			created_at INTEGER NOT NULL
		);
		CREATE TABLE IF NOT EXISTS symbols (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			kind TEXT NOT NULL,
			value TEXT NOT NULL UNIQUE,
			label TEXT NOT NULL DEFAULT ''
		);
		CREATE TABLE IF NOT EXISTS transfer_history (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			channel TEXT NOT NULL,
			sender TEXT NOT NULL,
			item_name TEXT NOT NULL,
			stored_file TEXT NOT NULL,
			size_bytes INTEGER NOT NULL DEFAULT 0,
			datetime_label TEXT NOT NULL,
			created_at INTEGER NOT NULL
		);
		CREATE TABLE IF NOT EXISTS user_permissions (
			username TEXT PRIMARY KEY,
			can_upload INTEGER NOT NULL DEFAULT 0,
			can_download INTEGER NOT NULL DEFAULT 0,
			can_transfer_upload INTEGER NOT NULL DEFAULT 1,
			can_transfer_download INTEGER NOT NULL DEFAULT 1
		);
		CREATE TABLE IF NOT EXISTS access_requests (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			username TEXT NOT NULL,
			req_type TEXT NOT NULL DEFAULT 'vault_10gb',
			note TEXT DEFAULT '',
			created_at INTEGER NOT NULL
		);
		CREATE TABLE IF NOT EXISTS weekly_stats (
			week_key TEXT NOT NULL,
			username TEXT NOT NULL,
			online_seconds INTEGER NOT NULL DEFAULT 0,
			messages_count INTEGER NOT NULL DEFAULT 0,
			requests_count INTEGER NOT NULL DEFAULT 0,
			updated_at INTEGER NOT NULL,
			PRIMARY KEY (week_key, username)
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
		CREATE TABLE IF NOT EXISTS staff_audit_logs (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			actor_username TEXT NOT NULL,
			actor_role TEXT NOT NULL,
			action TEXT NOT NULL,
			target TEXT DEFAULT '',
			details TEXT DEFAULT '',
			created_at INTEGER NOT NULL
		);
		CREATE TABLE IF NOT EXISTS manual_listeners (
			username TEXT PRIMARY KEY,
			granted_by TEXT DEFAULT '',
			created_at INTEGER NOT NULL
		);
		CREATE TABLE IF NOT EXISTS admin_managers (
			username TEXT PRIMARY KEY,
			granted_by TEXT DEFAULT '',
			created_at INTEGER NOT NULL
		);
		CREATE TABLE IF NOT EXISTS staff_contacts (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			sender TEXT NOT NULL,
			target_staff TEXT NOT NULL,
			message TEXT NOT NULL,
			created_at INTEGER NOT NULL
		);
		CREATE TABLE IF NOT EXISTS user_reports (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			reporter TEXT NOT NULL,
			reported_user TEXT NOT NULL,
			reason TEXT NOT NULL,
			details TEXT DEFAULT '',
			created_at INTEGER NOT NULL
		);
		CREATE TABLE IF NOT EXISTS reviews (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			username TEXT NOT NULL,
			kind TEXT NOT NULL DEFAULT 'recenzie',
			rating INTEGER NOT NULL DEFAULT 5,
			text TEXT NOT NULL,
			founder_reply TEXT DEFAULT '',
			created_at INTEGER NOT NULL
		);
		CREATE TABLE IF NOT EXISTS song_votes (
			week_key TEXT NOT NULL,
			song_title TEXT NOT NULL,
			username TEXT NOT NULL,
			vote INTEGER NOT NULL,
			created_at INTEGER NOT NULL,
			PRIMARY KEY (week_key, song_title, username)
		);
		CREATE TABLE IF NOT EXISTS polls (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			question TEXT NOT NULL,
			options_json TEXT NOT NULL,
			created_by TEXT NOT NULL,
			active INTEGER NOT NULL DEFAULT 1,
			created_at INTEGER NOT NULL
		);
		CREATE TABLE IF NOT EXISTS poll_votes (
			poll_id INTEGER NOT NULL,
			username TEXT NOT NULL,
			option_idx INTEGER NOT NULL,
			PRIMARY KEY (poll_id, username)
		);
		CREATE TABLE IF NOT EXISTS radio_schedule (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			day_name TEXT NOT NULL,
			time_range TEXT NOT NULL,
			show_name TEXT NOT NULL,
			dj_name TEXT NOT NULL,
			created_at INTEGER NOT NULL
		);
		CREATE TABLE IF NOT EXISTS radio_bots (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL,
			message TEXT NOT NULL,
			interval_min INTEGER NOT NULL DEFAULT 30,
			enabled INTEGER NOT NULL DEFAULT 1,
			last_sent_at INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL
		);
		CREATE TABLE IF NOT EXISTS private_messages (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			sender TEXT NOT NULL,
			recipient TEXT NOT NULL,
			text TEXT NOT NULL,
			created_at INTEGER NOT NULL
		);
		CREATE TABLE IF NOT EXISTS user_ignores (
			username TEXT NOT NULL,
			ignored_user TEXT NOT NULL,
			PRIMARY KEY (username, ignored_user)
		);
		CREATE TABLE IF NOT EXISTS user_profiles (
			username TEXT PRIMARY KEY,
			status_text TEXT DEFAULT '',
			updated_at INTEGER NOT NULL
		);
		CREATE TABLE IF NOT EXISTS member_lifetime (
			username TEXT PRIMARY KEY,
			first_seen_at INTEGER NOT NULL,
			total_online_seconds INTEGER NOT NULL DEFAULT 0,
			total_messages INTEGER NOT NULL DEFAULT 0,
			total_dedications INTEGER NOT NULL DEFAULT 0,
			trivia_wins INTEGER NOT NULL DEFAULT 0,
			last_birthday_wish TEXT DEFAULT ''
		);
		CREATE TABLE IF NOT EXISTS message_reactions (
			message_id INTEGER NOT NULL,
			username TEXT NOT NULL,
			emoji TEXT NOT NULL,
			PRIMARY KEY (message_id, username, emoji)
		);
		CREATE TABLE IF NOT EXISTS staff_macros (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			command TEXT NOT NULL UNIQUE,
			text TEXT NOT NULL,
			created_by TEXT DEFAULT '',
			created_at INTEGER NOT NULL
		);
		CREATE TABLE IF NOT EXISTS special_char_exceptions (
			username_norm TEXT PRIMARY KEY,
			username TEXT NOT NULL,
			added_by TEXT DEFAULT '',
			created_at INTEGER NOT NULL
		);
		CREATE TABLE IF NOT EXISTS traffic_samples (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			day_name TEXT NOT NULL,
			hour_num INTEGER NOT NULL,
			online_count INTEGER NOT NULL,
			created_at INTEGER NOT NULL
		);
	`)
	if err != nil {
		return err
	}

	// Migrări sigure pentru baze de date existente
	_, _ = db.Exec(`ALTER TABLE messages ADD COLUMN room_id INTEGER NOT NULL DEFAULT 1`)
	_, _ = db.Exec(`ALTER TABLE messages ADD COLUMN reply_to_id INTEGER DEFAULT 0`)
	_, _ = db.Exec(`ALTER TABLE messages ADD COLUMN reply_user TEXT DEFAULT ''`)
	_, _ = db.Exec(`ALTER TABLE messages ADD COLUMN reply_text TEXT DEFAULT ''`)
	_, _ = db.Exec(`ALTER TABLE messages ADD COLUMN has_bad_word INTEGER NOT NULL DEFAULT 0`)
	_, _ = db.Exec(`ALTER TABLE messages ADD COLUMN bad_words TEXT DEFAULT ''`)
	_, _ = db.Exec(`ALTER TABLE bans ADD COLUMN duration_label TEXT NOT NULL DEFAULT 'Permanent'`)
	_, _ = db.Exec(`ALTER TABLE bans ADD COLUMN expires_at INTEGER NOT NULL DEFAULT 0`)
	_, _ = db.Exec(`ALTER TABLE user_permissions ADD COLUMN can_transfer_upload INTEGER NOT NULL DEFAULT 1`)
	_, _ = db.Exec(`ALTER TABLE user_permissions ADD COLUMN can_transfer_download INTEGER NOT NULL DEFAULT 1`)
	_, _ = db.Exec(`ALTER TABLE messages ADD COLUMN voice_file TEXT DEFAULT ''`)
	_, _ = db.Exec(`ALTER TABLE dedications ADD COLUMN is_read INTEGER NOT NULL DEFAULT 0`)
	_, _ = db.Exec(`ALTER TABLE dedications ADD COLUMN read_by TEXT DEFAULT ''`)
	_, _ = db.Exec(`ALTER TABLE user_profiles ADD COLUMN birth_day INTEGER NOT NULL DEFAULT 0`)
	_, _ = db.Exec(`ALTER TABLE user_profiles ADD COLUMN birth_month INTEGER NOT NULL DEFAULT 0`)

	var macroCnt int
	_ = db.QueryRow(`SELECT COUNT(*) FROM staff_macros`).Scan(&macroCnt)
	if macroCnt == 0 {
		now := time.Now().UnixMilli()
		_, _ = db.Exec(`INSERT OR IGNORE INTO staff_macros (command, text, created_by, created_at) VALUES
			('reguli', '📜 Reguli Haimana Radio: Respectați toți ascultătorii, fără jigniri, fără spam și fără reclame externe!', 'Sistem', ?),
			('dedicatii', '🎵 Pentru a trimite o dedicație pe post, apasă butonul „🎵 Dedicații” din bara de sus!', 'Sistem', ?),
			('program', '📅 Vezi programul emisiunilor și DJ-ul On Air apăsând butonul „📅 Program & DJ”!', 'Sistem', ?)`, now, now, now)
	}

	var roomCnt int
	_ = db.QueryRow(`SELECT COUNT(*) FROM rooms`).Scan(&roomCnt)
	if roomCnt == 0 {
		now := time.Now().UnixMilli()
		_, _ = db.Exec(`INSERT INTO rooms (name, access_type, is_system, created_at) VALUES
			('General Radio', 'all', 1, ?),
			('Camera Moderatorilor', 'staff', 1, ?),
			('Camera Adminilor', 'admin', 1, ?)`, now, now, now)
	}

	var symCnt int
	_ = db.QueryRow(`SELECT COUNT(*) FROM symbols`).Scan(&symCnt)
	if symCnt == 0 {
		defaultEmojis := []string{
			"💃", "🕺", "👯‍♀️", "👯‍♂️", "🤸‍♀️", "🤸‍♂️",
			"🥂", "🍷", "🍺", "🍻", "🍾", "🥤",
			"🍌", "🍎", "🍏", "🍊",
			"☀️", "🌙", "☁️", "🌤️", "🌈",
			"😄", "😁", "😊", "😂", "😢", "😭", "🤔", "😍", "🥳", "😎",
			"🎵", "🎶", "🎧", "📻", "🎤", "🔥", "❤️", "👏", "🎉", "⭐",
		}
		for _, e := range defaultEmojis {
			_, _ = db.Exec(`INSERT OR IGNORE INTO symbols (kind, value, label) VALUES ('emoji', ?, ?)`, e, e)
		}
		defaultEmoticons := []string{
			"[LIVE]", "[ON AIR]", "[DJ]", "[HIT]", "[BASS]", "[MIX]", "[PLAY]", "[STOP]",
			"[NEXT]", "[VIP]", "[DEDICATIE]", "[SALUT]", "[HAIMANA]", "[RADIO]", "[PARTY]",
			"[TOP]", "[VOL++]", "[MICROFON]", "♪♫", "♫♪", "♬", `\m/`, "^_^", ":-D", ";-)", "<3", "o_O", ":P",
		}
		for _, em := range defaultEmoticons {
			_, _ = db.Exec(`INSERT OR IGNORE INTO symbols (kind, value, label) VALUES ('emoticon', ?, ?)`, em, em)
		}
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
	if err != nil {
		return err
	}

	_, _ = db.Exec(`CREATE TABLE IF NOT EXISTS bg_images (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		filename TEXT NOT NULL UNIQUE,
		title TEXT NOT NULL,
		ext TEXT NOT NULL,
		created_at INTEGER NOT NULL
	)`)
	_, _ = db.Exec(`INSERT INTO settings (key, value) VALUES ('auto_track_sec', '1') ON CONFLICT(key) DO NOTHING`)
	_, _ = db.Exec(`INSERT INTO settings (key, value) VALUES ('bg_random', '0') ON CONFLICT(key) DO NOTHING`)
	_, _ = db.Exec(`INSERT INTO settings (key, value) VALUES ('bg_interval_min', '0') ON CONFLICT(key) DO NOTHING`)
	_, _ = db.Exec(`INSERT INTO settings (key, value) VALUES ('bg_on_track', '0') ON CONFLICT(key) DO NOTHING`)
	_, _ = db.Exec(`INSERT INTO settings (key, value) VALUES ('bg_fit', 'cover') ON CONFLICT(key) DO NOTHING`)
	_, _ = db.Exec(`INSERT INTO settings (key, value) VALUES ('bg_fade', '1') ON CONFLICT(key) DO NOTHING`)
	_, _ = db.Exec(`INSERT INTO settings (key, value) VALUES ('bg_opacity', '75') ON CONFLICT(key) DO NOTHING`)
	_, _ = db.Exec(`INSERT INTO settings (key, value) VALUES ('bg_current_id', '0') ON CONFLICT(key) DO NOTHING`)
	_, _ = db.Exec(`UPDATE transfer_history SET channel = 'vault_10gb' WHERE channel = 'vault_5gb'`)
	return nil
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

	h.mu.RLock()
	var fList []string
	for _, f := range h.cfg.FounderSecrets {
		fList = append(fList, f.Secret)
	}
	h.mu.RUnlock()
	if len(fList) == 0 {
		fList = []string{"HaimanaFondator2026"}
	}
	content := fmt.Sprintf("PORT=%s\nFOUNDER_SECRETS=%s\nADMIN_SECRETS=%s\nMOD_SECRETS=%s\nSLOW_MODE_SEC=%d\n",
		port, strings.Join(fList, ","), strings.Join(admList, ","), strings.Join(modList, ","), slow)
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
	var np, pin, autoSecStr, autoFP string
	_ = h.db.QueryRow(`SELECT value FROM settings WHERE key = 'now_playing'`).Scan(&np)
	_ = h.db.QueryRow(`SELECT value FROM settings WHERE key = 'pinned_msg'`).Scan(&pin)
	_ = h.db.QueryRow(`SELECT value FROM settings WHERE key = 'auto_track_sec'`).Scan(&autoSecStr)
	_ = h.db.QueryRow(`SELECT value FROM settings WHERE key = 'auto_track_file'`).Scan(&autoFP)
	var djStr, alStr, acStr string
	_ = h.db.QueryRow(`SELECT value FROM settings WHERE key = 'dj_on_air'`).Scan(&djStr)
	_ = h.db.QueryRow(`SELECT value FROM settings WHERE key = 'anti_link'`).Scan(&alStr)
	_ = h.db.QueryRow(`SELECT value FROM settings WHERE key = 'anti_caps'`).Scan(&acStr)
	var vStr string
	_ = h.db.QueryRow(`SELECT value FROM settings WHERE key = 'voice_enabled'`).Scan(&vStr)

	autoSec := 1
	if n, err := strconv.Atoi(autoSecStr); err == nil && n >= 1 && n <= 30 {
		autoSec = n
	}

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
	h.autoTrackSec = autoSec
	h.autoTrackFP = autoFP
	h.songHistory = hist
	h.djOnAir = djStr
	h.antiLink = (alStr == "1")
	h.antiCaps = (acStr == "1")
	h.voiceEnabled = (vStr != "0")
	h.mu.Unlock()
}

func (h *Hub) autoTrackWorker() {
	for {
		h.mu.RLock()
		sec := h.autoTrackSec
		fp := h.autoTrackFP
		lastTrack := h.nowPlaying
		h.mu.RUnlock()

		if sec < 1 {
			sec = 1
		}
		if sec > 30 {
			sec = 30
		}
		time.Sleep(time.Duration(sec) * time.Second)

		p := strings.TrimSpace(fp)
		if p == "" {
			// Caută automat fișiere .txt standard în folderul aplicației dacă nu s-a introdus o cale
			for _, cand := range []string{"now_playing.txt", "nowplaying.txt", "melodie.txt", "current_song.txt", "track.txt", "tracks_imported.txt"} {
				cp := filepath.Join(h.baseDir, cand)
				if st, e := os.Stat(cp); e == nil && !st.IsDir() {
					p = cp
					break
				}
			}
		}
		if p == "" {
			continue
		}
		if !filepath.IsAbs(p) {
			p = filepath.Join(h.baseDir, p)
		}
		info, err := os.Stat(p)
		if err != nil || info.IsDir() {
			continue
		}
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		// Elimină eventualul UTF-8 BOM
		rawText := strings.TrimPrefix(string(data), "\xef\xbb\xbf")
		var currentSong string
		for _, ln := range strings.Split(rawText, "\n") {
			t := strings.TrimSpace(strings.TrimSuffix(ln, "\r"))
			if t != "" {
				currentSong = t
				break
			}
		}
		if currentSong != "" && currentSong != lastTrack {
			h.addSongsToHistory([]string{currentSong}, true)
		}
	}
}


func weekBounds(t time.Time) (string, string, time.Time, time.Time) {
	loc := t.Location()
	wd := int(t.Weekday())
	if wd == 0 {
		wd = 7 // Duminica = 7
	}
	monday := time.Date(t.Year(), t.Month(), t.Day()-(wd-1), 0, 0, 0, 0, loc)
	sunday := monday.AddDate(0, 0, 6)
	weekKey := monday.Format("2006-01-02")
	rangeLabel := fmt.Sprintf("Luni %s 00:00 – Duminică %s 23:59", monday.Format("02.01.2006"), sunday.Format("02.01.2006"))
	return weekKey, rangeLabel, monday, sunday
}

func currentAndPrevWeek() (string, string, string, string) {
	now := time.Now()
	curKey, curRange, curMon, _ := weekBounds(now)
	prevKey, prevRange, _, _ := weekBounds(curMon.AddDate(0, 0, -7))
	return curKey, curRange, prevKey, prevRange
}

func formatDurationShort(sec int64) string {
	if sec < 0 {
		sec = 0
	}
	h := sec / 3600
	m := (sec % 3600) / 60
	s := sec % 60
	if h > 0 {
		return fmt.Sprintf("%dh %02dm", h, m)
	}
	if m > 0 {
		return fmt.Sprintf("%dm %02ds", m, s)
	}
	return fmt.Sprintf("%ds", s)
}

func (h *Hub) addWeeklyStat(username string, addSec, addMsg, addReq int64) {
	u := cleanUsername(username)
	if u == "" {
		return
	}
	curKey, _, _, _ := currentAndPrevWeek()
	nowMs := time.Now().UnixMilli()
	_, _ = h.db.Exec(`
		INSERT INTO weekly_stats (week_key, username, online_seconds, messages_count, requests_count, updated_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(week_key, username) DO UPDATE SET
			online_seconds = online_seconds + excluded.online_seconds,
			messages_count = messages_count + excluded.messages_count,
			requests_count = requests_count + excluded.requests_count,
			updated_at = excluded.updated_at
	`, curKey, u, addSec, addMsg, addReq, nowMs)
	h.ensureMemberLifetime(u)
	_, _ = h.db.Exec(`
		UPDATE member_lifetime
		SET total_online_seconds = total_online_seconds + ?,
		    total_messages = total_messages + ?,
		    total_dedications = total_dedications + ?
		WHERE LOWER(username) = LOWER(?)
	`, addSec, addMsg, addReq, u)
}

func (h *Hub) flushClientOnlineTime(c *Client) {
	if c == nil || c.username == "" || c.lastTimeFlush <= 0 {
		return
	}
	nowMs := time.Now().UnixMilli()
	deltaSec := (nowMs - c.lastTimeFlush) / 1000
	if deltaSec > 0 {
		c.lastTimeFlush = nowMs
		h.addWeeklyStat(c.username, deltaSec, 0, 0)
	}
}

func (h *Hub) weeklyStatsWorker() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	lastWeekKey, _, _, _ := currentAndPrevWeek()
	tickCount := 0
	for range ticker.C {
		tickCount++
		h.mu.RLock()
		list := make([]*Client, 0, len(h.clients))
		for c := range h.clients {
			if c.username != "" {
				list = append(list, c)
			}
		}
		h.mu.RUnlock()
		for _, c := range list {
			h.flushClientOnlineTime(c)
		}
		curWeekKey, _, _, _ := currentAndPrevWeek()
		if curWeekKey != lastWeekKey {
			lastWeekKey = curWeekKey
			h.broadcastUsers()
			h.broadcastLeaderboard()
			h.broadcast("system_notice", map[string]string{
				"text": "🏅 Insignele săptămânale și clasamentele au fost actualizate automat pentru noua săptămână!",
			})
		} else if tickCount%4 == 0 && len(list) > 0 {
			// Actualizare live la fiecare 2 minute pentru vechime și insigne
			h.broadcastUsers()
		}
	}
}

func (h *Hub) queryWeekRanking(weekKey, column string, limit int) []LeaderboardEntry {
	q := fmt.Sprintf(`
		SELECT username, %s FROM weekly_stats
		WHERE week_key = ? AND %s > 0
		ORDER BY %s DESC, updated_at ASC
	`, column, column, column)
	if limit > 0 {
		q += fmt.Sprintf(" LIMIT %d", limit)
	}
	rows, err := h.db.Query(q, weekKey)
	if err != nil {
		return []LeaderboardEntry{}
	}
	defer rows.Close()

	var list []LeaderboardEntry
	rank := 1
	for rows.Next() {
		var u string
		var v int64
		if err := rows.Scan(&u, &v); err == nil {
			disp := strconv.FormatInt(v, 10)
			if column == "online_seconds" {
				disp = formatDurationShort(v)
			} else if column == "messages_count" {
				disp = fmt.Sprintf("%d mesaje", v)
			} else if column == "requests_count" {
				disp = fmt.Sprintf("%d cereri", v)
			}
			list = append(list, LeaderboardEntry{
				Rank:     rank,
				Username: u,
				Value:    v,
				Display:  disp,
			})
			rank++
		}
	}
	if list == nil {
		return []LeaderboardEntry{}
	}
	return list
}

func (h *Hub) queryWeekOverallTop3(weekKey string) []LeaderboardEntry {
	rows, err := h.db.Query(`
		SELECT username, (online_seconds / 60) + (messages_count * 3) + (requests_count * 10) AS score
		FROM weekly_stats
		WHERE week_key = ?
		ORDER BY score DESC, updated_at ASC
		LIMIT 3
	`, weekKey)
	if err != nil {
		return []LeaderboardEntry{}
	}
	defer rows.Close()

	var list []LeaderboardEntry
	rank := 1
	for rows.Next() {
		var u string
		var sc int64
		if err := rows.Scan(&u, &sc); err == nil && sc > 0 {
			list = append(list, LeaderboardEntry{
				Rank:     rank,
				Username: u,
				Value:    sc,
				Display:  fmt.Sprintf("%d pct", sc),
			})
			rank++
		}
	}
	if list == nil {
		return []LeaderboardEntry{}
	}
	return list
}

func (h *Hub) getPriorityWinnersMap() map[string]int {
	// Top 3 castigatori din saptamana trecuta (daca nu exista inca, folosim top 3 din saptamana curenta)
	curKey, _, prevKey, _ := currentAndPrevWeek()
	winners := h.queryWeekOverallTop3(prevKey)
	if len(winners) == 0 {
		winners = h.queryWeekOverallTop3(curKey)
	}
	out := make(map[string]int, len(winners))
	for _, w := range winners {
		out[strings.ToLower(w.Username)] = w.Rank
	}
	return out
}

func topRankBadgeLabel(rank int) string {
	switch rank {
	case 1:
		return "👑 TOP 1 SĂPTĂMÂNAL"
	case 2:
		return "🥈 TOP 2 SĂPTĂMÂNAL"
	case 3:
		return "🥉 TOP 3 SĂPTĂMÂNAL"
	default:
		return ""
	}
}

func weekAgeDays(weekKey string) int {
	t, err := time.ParseInLocation("2006-01-02", strings.TrimSpace(weekKey), time.Local)
	if err != nil {
		return 0
	}
	days := int(time.Since(t).Hours() / 24)
	if days < 0 {
		return 0
	}
	return days
}

func canRoleDeleteTopWeek(role, weekKey string) (bool, string) {
	if role == "founder" {
		return true, ""
	}
	age := weekAgeDays(weekKey)
	if role == "admin" {
		if age < 14 {
			return false, fmt.Sprintf("Adminii pot șterge din top doar intrări mai vechi de 2 săptămâni (14 zile). Săptămâna %s are doar %d zile.", weekKey, age)
		}
		return true, ""
	}
	if role == "moderator" {
		if age < 30 {
			return false, fmt.Sprintf("Moderatorii nu au acces la ștergerea din top în prima lună (30 zile). Săptămâna %s are doar %d zile.", weekKey, age)
		}
		return true, ""
	}
	return false, "Nu ai permisiune de ștergere din top."
}

func (h *Hub) queryHistoryWeeks(curKey, prevKey string) []HistoryWeekSummary {
	rows, err := h.db.Query(`SELECT DISTINCT week_key FROM weekly_stats ORDER BY week_key DESC LIMIT 16`)
	if err != nil {
		return []HistoryWeekSummary{}
	}
	defer rows.Close()

	var keys []string
	for rows.Next() {
		var wk string
		if err := rows.Scan(&wk); err == nil && wk != "" {
			keys = append(keys, wk)
		}
	}

	var out []HistoryWeekSummary
	for _, wk := range keys {
		if wk == curKey || wk == prevKey {
			continue
		}
		t, err := time.ParseInLocation("2006-01-02", wk, time.Local)
		wRange := wk
		if err == nil {
			_, wRange, _, _ = weekBounds(t)
		}
		entries := h.queryWeekOverallTop3(wk)
		if len(entries) == 0 {
			continue
		}
		out = append(out, HistoryWeekSummary{
			WeekKey:   wk,
			WeekRange: wRange,
			AgeDays:   weekAgeDays(wk),
			Entries:   entries,
		})
	}
	if out == nil {
		return []HistoryWeekSummary{}
	}
	return out
}

func (h *Hub) buildLeaderboard(isStaff bool) LeaderboardPayload {
	curKey, curRange, prevKey, prevRange := currentAndPrevWeek()
	lim := 5
	if isStaff {
		lim = 200
	}
	return LeaderboardPayload{
		CurrentWeekKey:   curKey,
		PrevWeekKey:      prevKey,
		CurrentWeekRange: curRange,
		PrevWeekRange:    prevRange,
		IsStaff:          isStaff,
		CurrentTime:      h.queryWeekRanking(curKey, "online_seconds", lim),
		CurrentMessages:  h.queryWeekRanking(curKey, "messages_count", lim),
		CurrentRequests:  h.queryWeekRanking(curKey, "requests_count", lim),
		PrevTop3Time:     h.queryWeekRanking(prevKey, "online_seconds", 3),
		PrevTop3Messages: h.queryWeekRanking(prevKey, "messages_count", 3),
		PrevTop3Requests: h.queryWeekRanking(prevKey, "requests_count", 3),
		PrevTop3Overall:  h.queryWeekOverallTop3(prevKey),
		HistoryWeeks:     h.queryHistoryWeeks(curKey, prevKey),
	}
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
	threeMonthsAgoMs := now.AddDate(0, -3, 0).UnixMilli()
	cutoffWeekKey := now.AddDate(0, -3, 0).Format("2006-01-02")

	// Conversațiile fără cuvinte interzise se șterg la încheierea zilei
	_, _ = h.db.Exec(`DELETE FROM messages WHERE has_bad_word = 0 AND created_at < ?`, startOfTodayMs)
	// Conversațiile cu cuvinte interzise se păstrează 30 de zile
	_, _ = h.db.Exec(`DELETE FROM messages WHERE has_bad_word = 1 AND created_at < ?`, thirtyDaysAgoMs)
	_, _ = h.db.Exec(`DELETE FROM bad_word_hits WHERE created_at < ?`, thirtyDaysAgoMs)
	// Topurile / statisticile săptămânale mai vechi de 3 luni se șterg automat
	_, _ = h.db.Exec(`DELETE FROM weekly_stats WHERE week_key < ? OR updated_at < ?`, cutoffWeekKey, threeMonthsAgoMs)
	// Jurnalul acțiunilor Staff (Moderatori & Admini) mai vechi de 6 luni se șterge automat
	sixMonthsAgoMs := now.AddDate(0, -6, 0).UnixMilli()
	_, _ = h.db.Exec(`DELETE FROM staff_audit_logs WHERE created_at < ?`, sixMonthsAgoMs)
	// Curățare ban-uri expirate (istoricul de transferuri NU se șterge automat)
	_, _ = h.db.Exec(`DELETE FROM bans WHERE expires_at > 0 AND expires_at <= ?`, now.UnixMilli())
	// Curățare mesaje vocale mai vechi de 24 ore și reacții orfane
	_, _ = h.db.Exec(`DELETE FROM message_reactions WHERE message_id NOT IN (SELECT id FROM messages)`)
	if entries, err := os.ReadDir(h.voiceDir); err == nil {
		cutoffT := now.Add(-24 * time.Hour)
		for _, e := range entries {
			if !e.IsDir() {
				if inf, err := e.Info(); err == nil && inf.ModTime().Before(cutoffT) {
					_ = os.Remove(filepath.Join(h.voiceDir, e.Name()))
				}
			}
		}
	}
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

func (h *Hub) isAdminUsername(name string) bool {
	if tc := h.findClientByUsername(name); tc != nil && isAdminOrAbove(tc.role) {
		return true
	}
	var cnt int
	_ = h.db.QueryRow(`SELECT COUNT(*) FROM login_logs WHERE LOWER(username) = LOWER(?) AND role IN ('admin','founder')`, name).Scan(&cnt)
	return cnt > 0
}

func (h *Hub) isAdminIP(ip string) bool {
	h.mu.RLock()
	for c := range h.clients {
		if isAdminOrAbove(c.role) && c.ip == ip {
			h.mu.RUnlock()
			return true
		}
	}
	h.mu.RUnlock()
	var cnt int
	_ = h.db.QueryRow(`SELECT COUNT(*) FROM login_logs WHERE ip_address = ? AND role IN ('admin','founder')`, ip).Scan(&cnt)
	return cnt > 0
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
		return isAdminOrAbove(role)
	case "staff":
		return isStaff(role)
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

func (h *Hub) getStaffListSanitized(showSecrets bool) map[string][]map[string]string {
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
			visSecret := ""
			if showSecrets {
				visSecret = secret
			}
			item := map[string]string{
				"id":     strconv.FormatInt(id, 10),
				"role":   role,
				"label":  label,
				"secret": visSecret,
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
	winners := h.getPriorityWinnersMap()
	for rows.Next() {
		var m ChatMessage
		if err := rows.Scan(&m.ID, &m.RoomID, &m.Username, &m.Role, &m.Text, &m.ReplyToID, &m.ReplyUser, &m.ReplyText,
			&m.HasBadWord, &m.BadWords, &m.CreatedAt, &m.Deleted, &m.DeletedBy); err == nil {
			if rk := winners[strings.ToLower(m.Username)]; rk > 0 {
				m.TopRank = rk
				m.TopLabel = topRankBadgeLabel(rk)
			}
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
		SELECT id, sender, COALESCE(recipient,''), song, COALESCE(note,''), created_at, COALESCE(is_read,0), COALESCE(read_by,'')
		FROM dedications ORDER BY id DESC LIMIT ?
	`, limit)
	if err != nil {
		return []DedicationItem{}
	}
	defer rows.Close()

	winners := h.getPriorityWinnersMap()
	var list []DedicationItem
	for rows.Next() {
		var d DedicationItem
		var ir int
		if err := rows.Scan(&d.ID, &d.Sender, &d.Recipient, &d.Song, &d.Note, &d.CreatedAt, &ir, &d.ReadBy); err == nil {
			d.IsRead = (ir != 0)
			if rk := winners[strings.ToLower(d.Sender)]; rk > 0 {
				d.TopRank = rk
				d.TopLabel = topRankBadgeLabel(rk)
			}
			list = append(list, d)
		}
	}
	if list == nil {
		return []DedicationItem{}
	}
	// Prioritate pentru Top 3 câștigători săptămânali în fața celorlalți
	sort.SliceStable(list, func(i, j int) bool {
		ri, rj := list[i].TopRank, list[j].TopRank
		if ri > 0 && rj == 0 {
			return true
		}
		if ri == 0 && rj > 0 {
			return false
		}
		if ri > 0 && rj > 0 && ri != rj {
			return ri < rj
		}
		return list[i].ID > list[j].ID
	})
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

func (h *Hub) getCustomLinks() []CustomLink {
	rows, err := h.db.Query(`SELECT id, title, url, created_at FROM custom_links ORDER BY id ASC`)
	if err != nil {
		return []CustomLink{}
	}
	defer rows.Close()

	var list []CustomLink
	for rows.Next() {
		var l CustomLink
		if err := rows.Scan(&l.ID, &l.Title, &l.URL, &l.CreatedAt); err == nil {
			list = append(list, l)
		}
	}
	if list == nil {
		return []CustomLink{}
	}
	return list
}

func (h *Hub) getSymbols() []SymbolItem {
	rows, err := h.db.Query(`SELECT id, kind, value, label FROM symbols ORDER BY kind ASC, id ASC`)
	if err != nil {
		return []SymbolItem{}
	}
	defer rows.Close()

	var list []SymbolItem
	for rows.Next() {
		var s SymbolItem
		if err := rows.Scan(&s.ID, &s.Kind, &s.Value, &s.Label); err == nil {
			list = append(list, s)
		}
	}
	if list == nil {
		return []SymbolItem{}
	}
	return list
}

func (h *Hub) getTransferHistory() []TransferEntry {
	rows, err := h.db.Query(`
		SELECT id, channel, sender, item_name, stored_file, size_bytes, datetime_label, created_at
		FROM transfer_history ORDER BY id DESC
	`)
	if err != nil {
		return []TransferEntry{}
	}
	defer rows.Close()

	var list []TransferEntry
	for rows.Next() {
		var t TransferEntry
		if err := rows.Scan(&t.ID, &t.Channel, &t.Sender, &t.ItemName, &t.StoredFile, &t.SizeBytes, &t.DatetimeLabel, &t.CreatedAt); err == nil {
			list = append(list, t)
		}
	}
	if list == nil {
		return []TransferEntry{}
	}
	return list
}

func (h *Hub) isModeratorUsername(name string) bool {
	if tc := h.findClientByUsername(name); tc != nil && tc.role == "moderator" {
		return true
	}
	var cnt int
	_ = h.db.QueryRow(`SELECT COUNT(*) FROM login_logs WHERE LOWER(username) = LOWER(?) AND role = 'moderator'`, name).Scan(&cnt)
	return cnt > 0
}

func (h *Hub) getAllUserPermissions() []UserPermission {
	rows, err := h.db.Query(`SELECT username, can_upload, can_download, COALESCE(can_transfer_upload,1), COALESCE(can_transfer_download,1) FROM user_permissions ORDER BY username ASC`)
	if err != nil {
		return []UserPermission{}
	}
	defer rows.Close()

	var list []UserPermission
	for rows.Next() {
		var u string
		var up, down, tup, tdown int
		if err := rows.Scan(&u, &up, &down, &tup, &tdown); err == nil {
			list = append(list, UserPermission{
				Username:            u,
				CanUpload:           up != 0,
				CanDownload:         down != 0,
				CanTransferUpload:   tup != 0,
				CanTransferDownload: tdown != 0,
			})
		}
	}
	if list == nil {
		return []UserPermission{}
	}
	return list
}

func (h *Hub) getUserVaultPerms(username, role string) (bool, bool) {
	if !isStaff(role) {
		return false, false
	}
	if isAdminOrAbove(role) {
		return true, true
	}
	var up, down int
	err := h.db.QueryRow(`SELECT can_upload, can_download FROM user_permissions WHERE LOWER(username) = LOWER(?)`, username).Scan(&up, &down)
	if err != nil {
		return true, true
	}
	return up != 0, down != 0
}

func (h *Hub) getUserTransferPerms(username, role string) (bool, bool) {
	if !isStaff(role) {
		return false, false
	}
	if isAdminOrAbove(role) {
		return true, true
	}
	var tup, tdown int
	err := h.db.QueryRow(`SELECT COALESCE(can_transfer_upload,1), COALESCE(can_transfer_download,1) FROM user_permissions WHERE LOWER(username) = LOWER(?)`, username).Scan(&tup, &tdown)
	if err != nil {
		return true, true
	}
	return tup != 0, tdown != 0
}

func (h *Hub) getAccessRequests() []AccessRequest {
	rows, err := h.db.Query(`SELECT id, username, req_type, COALESCE(note,''), created_at FROM access_requests ORDER BY id DESC LIMIT 100`)
	if err != nil {
		return []AccessRequest{}
	}
	defer rows.Close()
	var list []AccessRequest
	for rows.Next() {
		var r AccessRequest
		if err := rows.Scan(&r.ID, &r.Username, &r.ReqType, &r.Note, &r.CreatedAt); err == nil {
			list = append(list, r)
		}
	}
	if list == nil {
		return []AccessRequest{}
	}
	return list
}

func (h *Hub) getPendingReqUsersMap() map[string]bool {
	out := make(map[string]bool)
	for _, r := range h.getAccessRequests() {
		out[strings.ToLower(r.Username)] = true
	}
	return out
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

	var lastHist string
	_ = h.db.QueryRow(`SELECT title FROM song_history ORDER BY id DESC LIMIT 1`).Scan(&lastHist)
	var uniqueNew []string
	for _, t := range cleaned {
		if t != lastHist {
			_, _ = h.db.Exec(`INSERT INTO song_history (title, created_at) VALUES (?, ?)`, t, now)
			uniqueNew = append(uniqueNew, t)
			lastHist = t
		}
	}
	cleaned = uniqueNew
	if len(cleaned) == 0 {
		return
	}
	_, _ = h.db.Exec(`
		DELETE FROM song_history WHERE id NOT IN (
			SELECT id FROM song_history ORDER BY id DESC LIMIT 100
		)
	`)

	h.mu.Lock()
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
		"songVotes":   h.getCurrentSongVotes(),
	})
	if setFirstAsNowPlaying && h.getSettingStr("bg_on_track", "0") == "1" {
		go h.advanceBgImage()
	}
}

func (h *Hub) findCustomBgFile() string {
	candidates := make([]string, 0, len(safeImageExts)*2+2)
	for _, ext := range safeImageExts {
		candidates = append(candidates, "bg_custom"+ext)
	}
	for _, ext := range safeImageExts {
		candidates = append(candidates, "background"+ext)
	}
	candidates = append(candidates, "1 new haimana.jpg", "1 new haimana_2.jpg")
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

func (h *Hub) getSettingStr(key, def string) string {
	var val string
	if err := h.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, key).Scan(&val); err != nil {
		return def
	}
	return val
}

func (h *Hub) setSettingStr(key, val string) {
	_, _ = h.db.Exec(`INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, val)
}

func (h *Hub) migrateLegacyBg() {
	var cnt int
	_ = h.db.QueryRow(`SELECT COUNT(*) FROM bg_images`).Scan(&cnt)
	if cnt > 0 {
		return
	}
	legacy := h.findCustomBgFile()
	if legacy == "" {
		return
	}
	ext := strings.ToLower(filepath.Ext(legacy))
	if !isSafeImageExt(ext) {
		return
	}
	fname := fmt.Sprintf("bg_legacy_%d%s", time.Now().UnixNano(), ext)
	dst := filepath.Join(h.bgDir, fname)
	if in, err := os.Open(legacy); err == nil {
		defer in.Close()
		if out, err2 := os.Create(dst); err2 == nil {
			_, _ = io.Copy(out, in)
			_ = out.Close()
			title := strings.TrimSuffix(filepath.Base(legacy), filepath.Ext(legacy))
			res, _ := h.db.Exec(`INSERT OR IGNORE INTO bg_images (filename, title, ext, created_at) VALUES (?, ?, ?, ?)`,
				fname, title, strings.ToUpper(strings.TrimPrefix(ext, ".")), time.Now().UnixMilli())
			if id, err3 := res.LastInsertId(); err3 == nil && id > 0 {
				h.setSettingStr("bg_current_id", strconv.FormatInt(id, 10))
			}
		}
	}
}

func (h *Hub) getBgImages() []BgImageItem {
	rows, err := h.db.Query(`SELECT id, filename, title, ext, created_at FROM bg_images ORDER BY id ASC`)
	if err != nil {
		return []BgImageItem{}
	}
	defer rows.Close()
	out := []BgImageItem{}
	for rows.Next() {
		var it BgImageItem
		if err := rows.Scan(&it.ID, &it.Filename, &it.Title, &it.Ext, &it.CreatedAt); err == nil {
			if st, e := os.Stat(filepath.Join(h.bgDir, filepath.Base(it.Filename))); e == nil && !st.IsDir() {
				out = append(out, it)
			}
		}
	}
	return out
}

func (h *Hub) getBgState() BgStatePayload {
	imgs := h.getBgImages()
	curID, _ := strconv.ParseInt(h.getSettingStr("bg_current_id", "0"), 10, 64)
	enabled := h.isBgEnabled()
	rnd := h.getSettingStr("bg_random", "0") == "1"
	intMin, _ := strconv.Atoi(h.getSettingStr("bg_interval_min", "0"))
	onTrack := h.getSettingStr("bg_on_track", "0") == "1"
	fit := h.getSettingStr("bg_fit", "cover")
	if fit != "contain" {
		fit = "cover"
	}
	fade := h.getSettingStr("bg_fade", "1") != "0"
	op, err := strconv.Atoi(h.getSettingStr("bg_opacity", "75"))
	if err != nil {
		op = 75
	}
	if op < 0 {
		op = 0
	}
	if op > 100 {
		op = 100
	}

	var curURL string
	hasBg := false
	if enabled && len(imgs) > 0 && curID > 0 {
		found := false
		for _, it := range imgs {
			if it.ID == curID {
				found = true
				break
			}
		}
		if !found {
			curID = imgs[0].ID
			h.setSettingStr("bg_current_id", strconv.FormatInt(curID, 10))
		}
		hasBg = true
		curURL = fmt.Sprintf("/api/bg?id=%d", curID)
	}

	h.mu.RLock()
	rem := h.bgRemainingSec
	h.mu.RUnlock()

	return BgStatePayload{
		HasCustomBg:  hasBg,
		CurrentID:    curID,
		CurrentURL:   curURL,
		Random:       rnd,
		IntervalMin:  intMin,
		RemainingSec: rem,
		OnTrack:      onTrack,
		Fit:          fit,
		Fade:         fade,
		Opacity:      op,
		Images:       imgs,
		TS:           time.Now().UnixMilli(),
	}
}

func (h *Hub) broadcastBgState() {
	st := h.getBgState()
	h.broadcast("bg_state", st)
	h.broadcast("bg_update", map[string]any{"hasCustomBg": st.HasCustomBg, "ts": st.TS})
}

func (h *Hub) advanceBgImage() {
	imgs := h.getBgImages()
	if len(imgs) == 0 {
		return
	}
	curID, _ := strconv.ParseInt(h.getSettingStr("bg_current_id", "0"), 10, 64)
	curIdx := -1
	for i, it := range imgs {
		if it.ID == curID {
			curIdx = i
			break
		}
	}
	rnd := h.getSettingStr("bg_random", "0") == "1"
	var nextIdx int
	if len(imgs) == 1 {
		nextIdx = 0
	} else if rnd {
		nextIdx = rand.Intn(len(imgs))
		if nextIdx == curIdx {
			nextIdx = (nextIdx + 1) % len(imgs)
		}
	} else {
		nextIdx = (curIdx + 1) % len(imgs)
	}
	h.setSettingStr("bg_current_id", strconv.FormatInt(imgs[nextIdx].ID, 10))
	h.setBgEnabled(true)
	intMin, _ := strconv.Atoi(h.getSettingStr("bg_interval_min", "0"))
	h.mu.Lock()
	h.bgRemainingSec = intMin * 60
	h.mu.Unlock()
	h.broadcastBgState()
}

func (h *Hub) bgTimerWorker() {
	intMin, _ := strconv.Atoi(h.getSettingStr("bg_interval_min", "0"))
	if intMin > 0 {
		h.mu.Lock()
		h.bgRemainingSec = intMin * 60
		h.mu.Unlock()
	}
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		curMin, _ := strconv.Atoi(h.getSettingStr("bg_interval_min", "0"))
		if curMin <= 0 {
			continue
		}
		var cnt int
		_ = h.db.QueryRow(`SELECT COUNT(*) FROM bg_images`).Scan(&cnt)
		if cnt <= 1 {
			continue
		}
		h.mu.Lock()
		if h.bgRemainingSec <= 0 {
			h.bgRemainingSec = curMin * 60
		}
		h.bgRemainingSec--
		rem := h.bgRemainingSec
		h.mu.Unlock()
		if rem <= 0 {
			h.advanceBgImage()
		}
	}
}

func (h *Hub) handleGetBgState(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(h.getBgState())
}

func (h *Hub) handleGetBg(w http.ResponseWriter, r *http.Request) {
	idStr := strings.TrimSpace(r.URL.Query().Get("id"))
	var targetPath string
	if idStr != "" {
		if id, err := strconv.ParseInt(idStr, 10, 64); err == nil && id > 0 {
			var fname string
			if err := h.db.QueryRow(`SELECT filename FROM bg_images WHERE id = ?`, id).Scan(&fname); err == nil {
				targetPath = filepath.Join(h.bgDir, filepath.Base(fname))
			}
		}
	} else {
		if !h.isBgEnabled() {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		curID, _ := strconv.ParseInt(h.getSettingStr("bg_current_id", "0"), 10, 64)
		if curID > 0 {
			var fname string
			if err := h.db.QueryRow(`SELECT filename FROM bg_images WHERE id = ?`, curID).Scan(&fname); err == nil {
				targetPath = filepath.Join(h.bgDir, filepath.Base(fname))
			}
		}
		if targetPath == "" {
			targetPath = h.findCustomBgFile()
		}
	}
	if targetPath == "" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if st, err := os.Stat(targetPath); err != nil || st.IsDir() {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	ext := strings.ToLower(filepath.Ext(targetPath))
	w.Header().Set("Content-Type", imageContentType(ext))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	http.ServeFile(w, r, targetPath)
}

func (h *Hub) handleUploadBg(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	secret := strings.TrimSpace(r.Header.Get("X-Admin-Secret"))
	if !isAdminOrAbove(h.resolveRole(secret)) {
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Doar Adminul poate încărca poze de fundal."})
		return
	}
	mr, err := r.MultipartReader()
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Format upload invalid."})
		return
	}
	added := 0
	var firstNewID int64
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			break
		}
		origName := strings.TrimSpace(part.FileName())
		if origName == "" {
			_ = part.Close()
			continue
		}
		ext := strings.ToLower(filepath.Ext(origName))
		if !isSafeImageExt(ext) {
			_ = part.Close()
			continue
		}
		base := filepath.Base(strings.ReplaceAll(origName, "\\", "/"))
		title := strings.TrimSuffix(base, filepath.Ext(base))
		stored := fmt.Sprintf("bg_%d%s", time.Now().UnixNano(), ext)
		outPath := filepath.Join(h.bgDir, stored)
		out, err := os.Create(outPath)
		if err != nil {
			_ = part.Close()
			continue
		}
		n, cErr := io.Copy(out, io.LimitReader(part, maxBgBytes+1))
		_ = out.Close()
		_ = part.Close()
		if cErr != nil || n == 0 || n > maxBgBytes {
			_ = os.Remove(outPath)
			continue
		}
		res, err := h.db.Exec(`INSERT INTO bg_images (filename, title, ext, created_at) VALUES (?, ?, ?, ?)`,
			stored, title, strings.ToUpper(strings.TrimPrefix(ext, ".")), time.Now().UnixMilli())
		if err == nil {
			if id, e2 := res.LastInsertId(); e2 == nil && firstNewID == 0 {
				firstNewID = id
			}
			added++
		}
	}
	if added == 0 {
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Nu s-a încărcat nicio imagine validă (max 20 MB/fișier)."})
		return
	}
	curID, _ := strconv.ParseInt(h.getSettingStr("bg_current_id", "0"), 10, 64)
	if (curID <= 0 || added == 1) && firstNewID > 0 {
		h.setSettingStr("bg_current_id", strconv.FormatInt(firstNewID, 10))
	}
	h.setBgEnabled(true)
	h.broadcastBgState()
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "added": added, "state": h.getBgState()})
}

func (h *Hub) handleScanBgFolder(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !isAdminOrAbove(h.resolveRole(strings.TrimSpace(r.Header.Get("X-Admin-Secret")))) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	entries, err := os.ReadDir(h.bgDir)
	if err != nil {
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
		return
	}
	added := 0
	var firstID int64
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		ext := strings.ToLower(filepath.Ext(name))
		if !isSafeImageExt(ext) {
			continue
		}
		title := strings.TrimSuffix(name, filepath.Ext(name))
		res, err := h.db.Exec(`INSERT OR IGNORE INTO bg_images (filename, title, ext, created_at) VALUES (?, ?, ?, ?)`,
			name, title, strings.ToUpper(strings.TrimPrefix(ext, ".")), time.Now().UnixMilli())
		if err == nil {
			if aff, _ := res.RowsAffected(); aff > 0 {
				added++
				if id, e2 := res.LastInsertId(); e2 == nil && firstID == 0 {
					firstID = id
				}
			}
		}
	}
	curID, _ := strconv.ParseInt(h.getSettingStr("bg_current_id", "0"), 10, 64)
	if curID <= 0 && firstID > 0 {
		h.setSettingStr("bg_current_id", strconv.FormatInt(firstID, 10))
		h.setBgEnabled(true)
	}
	h.broadcastBgState()
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "added": added, "state": h.getBgState()})
}

func (h *Hub) handleSelectBg(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !isAdminOrAbove(h.resolveRole(strings.TrimSpace(r.Header.Get("X-Admin-Secret")))) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	var req struct {
		ID int64 `json:"id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	if req.ID <= 0 {
		h.setSettingStr("bg_current_id", "0")
		h.setBgEnabled(false)
	} else {
		h.setSettingStr("bg_current_id", strconv.FormatInt(req.ID, 10))
		h.setBgEnabled(true)
	}
	intMin, _ := strconv.Atoi(h.getSettingStr("bg_interval_min", "0"))
	h.mu.Lock()
	h.bgRemainingSec = intMin * 60
	h.mu.Unlock()
	h.broadcastBgState()
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "state": h.getBgState()})
}

func (h *Hub) handleDeleteBg(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !isAdminOrAbove(h.resolveRole(strings.TrimSpace(r.Header.Get("X-Admin-Secret")))) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	var req struct {
		ID int64 `json:"id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	if req.ID > 0 {
		var fname string
		if err := h.db.QueryRow(`SELECT filename FROM bg_images WHERE id = ?`, req.ID).Scan(&fname); err == nil {
			_ = os.Remove(filepath.Join(h.bgDir, filepath.Base(fname)))
		}
		_, _ = h.db.Exec(`DELETE FROM bg_images WHERE id = ?`, req.ID)
	}
	h.broadcastBgState()
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "state": h.getBgState()})
}

func (h *Hub) handleClearBg(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !isAdminOrAbove(h.resolveRole(strings.TrimSpace(r.Header.Get("X-Admin-Secret")))) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if entries, err := os.ReadDir(h.bgDir); err == nil {
		for _, e := range entries {
			_ = os.RemoveAll(filepath.Join(h.bgDir, e.Name()))
		}
	}
	_, _ = h.db.Exec(`DELETE FROM bg_images`)
	h.setSettingStr("bg_current_id", "0")
	h.setBgEnabled(false)
	h.mu.Lock()
	h.bgRemainingSec = 0
	h.mu.Unlock()
	h.broadcastBgState()
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "state": h.getBgState()})
}

func (h *Hub) handleNextBg(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !isAdminOrAbove(h.resolveRole(strings.TrimSpace(r.Header.Get("X-Admin-Secret")))) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	h.advanceBgImage()
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "state": h.getBgState()})
}

func (h *Hub) handleUpdateBgSettings(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !isAdminOrAbove(h.resolveRole(strings.TrimSpace(r.Header.Get("X-Admin-Secret")))) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	var req struct {
		Random      *bool   `json:"random"`
		IntervalMin *int    `json:"intervalMin"`
		OnTrack     *bool   `json:"onTrack"`
		Fit         *string `json:"fit"`
		Fade        *bool   `json:"fade"`
		Opacity     *int    `json:"opacity"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	b2s := func(b bool) string {
		if b {
			return "1"
		}
		return "0"
	}
	if req.Random != nil {
		h.setSettingStr("bg_random", b2s(*req.Random))
	}
	if req.IntervalMin != nil {
		m := *req.IntervalMin
		if m < 0 {
			m = 0
		}
		if m > 360 {
			m = 360
		}
		h.setSettingStr("bg_interval_min", strconv.Itoa(m))
		h.mu.Lock()
		h.bgRemainingSec = m * 60
		h.mu.Unlock()
	}
	if req.OnTrack != nil {
		h.setSettingStr("bg_on_track", b2s(*req.OnTrack))
	}
	if req.Fit != nil {
		f := "cover"
		if *req.Fit == "contain" {
			f = "contain"
		}
		h.setSettingStr("bg_fit", f)
	}
	if req.Fade != nil {
		h.setSettingStr("bg_fade", b2s(*req.Fade))
	}
	if req.Opacity != nil {
		op := *req.Opacity
		if op < 0 {
			op = 0
		}
		if op > 100 {
			op = 100
		}
		h.setSettingStr("bg_opacity", strconv.Itoa(op))
	}
	h.broadcastBgState()
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "state": h.getBgState()})
}

func (h *Hub) handleRemoveBg(w http.ResponseWriter, r *http.Request) {
	h.handleClearBg(w, r)
}

func (h *Hub) handleImportTracks(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	secret := strings.TrimSpace(r.Header.Get("X-Staff-Secret"))
	role := h.resolveRole(secret)
	if !isStaff(role) {
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Doar Adminii și Moderatorii pot încărca lista de piese."})
		return
	}

	var lines []string
	var savedPath string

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
		savedPath = filepath.Join(h.baseDir, "tracks_imported.txt")
		_ = os.WriteFile(savedPath, data, 0600)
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
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Nu pot citi fișierul: " + err.Error()})
				return
			}
			savedPath = p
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

	if savedPath != "" {
		h.mu.Lock()
		h.autoTrackFP = savedPath
		h.mu.Unlock()
		_, _ = h.db.Exec(`INSERT INTO settings (key, value) VALUES ('auto_track_file', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, savedPath)
	}

	h.addSongsToHistory(tracks, true)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "count": len(tracks), "filePath": savedPath})
}

func (h *Hub) handleTransferUpload(w http.ResponseWriter, r *http.Request) {
	h.saveStreamedUpload(w, r, "transfer_10gb", h.transfersDir, maxTransferBytes, false)
}

func (h *Hub) handleVaultUpload(w http.ResponseWriter, r *http.Request) {
	h.saveStreamedUpload(w, r, "vault_10gb", h.vaultDir, maxVaultBytes, true)
}

func (h *Hub) saveStreamedUpload(w http.ResponseWriter, r *http.Request, channel, destDir string, maxBytes int64, requireVaultPerm bool) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	sender := cleanUsername(r.Header.Get("X-Sender"))
	if sender == "" {
		sender = "Ascultător"
	}
	secret := strings.TrimSpace(r.Header.Get("X-Staff-Secret"))
	role := h.resolveRole(secret)

	if !isStaff(role) {
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Acces restricționat: doar echipa Staff poate încărca fișiere."})
		return
	}

	if requireVaultPerm {
		canUp, _ := h.getUserVaultPerms(sender, role)
		if !canUp {
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Nu ai permisiune de încărcare în Dosare/Fișiere 10GB. Cere aprobare unui Admin sau Moderator."})
			return
		}
	} else {
		canTrUp, _ := h.getUserTransferPerms(sender, role)
		if !canTrUp {
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Dreptul tău de a trimite transferuri a fost revocat."})
			return
		}
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	mr, err := r.MultipartReader()
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Format upload invalid."})
		return
	}

	var totalBytes int64
	var savedCount int
	var lastName string
	now := time.Now()
	dtLabel := fmt.Sprintf("%s, %s %s", romanDayName(now), now.Format("02.01.2006"), now.Format("15:04"))

	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Eroare la recepția fișierelor (limită depășită sau conexiune întreruptă)."})
			return
		}
		origName := strings.TrimSpace(part.FileName())
		if origName == "" {
			_ = part.Close()
			continue
		}

		safeBase := filepath.Base(strings.ReplaceAll(origName, "\\", "/"))
		storedName := fmt.Sprintf("%d_%s", time.Now().UnixNano(), safeBase)
		outPath := filepath.Join(destDir, storedName)

		out, err := os.Create(outPath)
		if err != nil {
			_ = part.Close()
			continue
		}
		n, copyErr := io.Copy(out, part)
		_ = out.Close()
		_ = part.Close()
		if copyErr != nil {
			_ = os.Remove(outPath)
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Eroare la scrierea fișierului pe disc."})
			return
		}

		totalBytes += n
		savedCount++
		lastName = origName

		storedRel := storedName
		if channel == "vault_10gb" {
			storedRel = "vault/" + storedName
		}

		_, _ = h.db.Exec(`
			INSERT INTO transfer_history (channel, sender, item_name, stored_file, size_bytes, datetime_label, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?)
		`, channel, sender, origName, storedRel, n, dtLabel, now.UnixMilli())
	}

	if savedCount == 0 {
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Nu a fost selectat niciun fișier."})
		return
	}

	hist := h.getTransferHistory()
	h.broadcastToStaff("transfer_history_update", hist)
	h.broadcastToStaff("disk_usage_update", h.getDiskUsage())

	// Notificare dedicată pentru Admini la orice transfer
	h.broadcastToAdmins("admin_transfer_notice", map[string]any{
		"channel":         channel,
		"sender":          sender,
		"itemName":        lastName,
		"count":           savedCount,
		"sizeBytes":       totalBytes,
		"datetimeLabel":   dtLabel,
		"transferHistory": hist,
	})

	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":        true,
		"count":     savedCount,
		"sizeBytes": totalBytes,
	})
}

func (h *Hub) handleFileDownload(w http.ResponseWriter, r *http.Request) {
	idStr := strings.TrimSpace(r.URL.Query().Get("id"))
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil || id <= 0 {
		http.NotFound(w, r)
		return
	}

	var channel, itemName, storedFile string
	err = h.db.QueryRow(`SELECT channel, item_name, stored_file FROM transfer_history WHERE id = ?`, id).
		Scan(&channel, &itemName, &storedFile)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	username := cleanUsername(r.URL.Query().Get("username"))
	secret := strings.TrimSpace(r.URL.Query().Get("secret"))
	role := h.resolveRole(secret)

	if !isStaff(role) {
		http.Error(w, "Acces restricționat: doar echipa Staff poate descărca fișiere.", http.StatusForbidden)
		return
	}

	if channel == "vault_10gb" {
		_, canDown := h.getUserVaultPerms(username, role)
		if !canDown {
			http.Error(w, "Nu ai permisiune de descărcare din Dosare/Fișiere 10GB.", http.StatusForbidden)
			return
		}
	} else {
		_, canTrDown := h.getUserTransferPerms(username, role)
		if !canTrDown {
			http.Error(w, "Dreptul tău de a descărca transferuri a fost revocat.", http.StatusForbidden)
			return
		}
	}

	var fullPath string
	if strings.HasPrefix(storedFile, "vault/") {
		fullPath = filepath.Join(h.vaultDir, filepath.Base(storedFile))
	} else {
		fullPath = filepath.Join(h.transfersDir, filepath.Base(storedFile))
	}

	if _, err := os.Stat(fullPath); err != nil {
		http.NotFound(w, r)
		return
	}

	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filepath.Base(itemName)))
	http.ServeFile(w, r, fullPath)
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

func isFounder(role string) bool {
	return role == "founder"
}

func isAdminOrAbove(role string) bool {
	return role == "founder" || role == "admin"
}

func isStaff(role string) bool {
	return role == "founder" || role == "admin" || role == "moderator"
}

func (h *Hub) resolveRole(secret string) string {
	s := strings.TrimSpace(secret)
	if s == "" {
		return "user"
	}
	h.mu.RLock()
	founders := h.cfg.FounderSecrets
	admins := h.cfg.AdminSecrets
	mods := h.cfg.ModSecrets
	h.mu.RUnlock()

	if matchesAnyRole(s, founders) {
		return "founder"
	}
	if matchesAnyRole(s, admins) {
		return "admin"
	}
	if matchesAnyRole(s, mods) {
		return "moderator"
	}
	return "user"
}

func (h *Hub) isManualListener(username string) bool {
	var cnt int
	_ = h.db.QueryRow(`SELECT COUNT(*) FROM manual_listeners WHERE LOWER(username) = LOWER(?)`, username).Scan(&cnt)
	return cnt > 0
}

func (h *Hub) isAdminManager(username string) bool {
	var cnt int
	_ = h.db.QueryRow(`SELECT COUNT(*) FROM admin_managers WHERE LOWER(username) = LOWER(?)`, username).Scan(&cnt)
	return cnt > 0
}

func (h *Hub) canUserManageAdmins(username, role string) bool {
	if role == "founder" {
		return true
	}
	if role == "admin" || role == "moderator" {
		return h.isAdminManager(username)
	}
	return false
}

func (h *Hub) getAdminManagersMap() map[string]bool {
	out := make(map[string]bool)
	rows, err := h.db.Query(`SELECT username FROM admin_managers`)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err == nil && u != "" {
			out[strings.ToLower(u)] = true
		}
	}
	return out
}

func (h *Hub) getAdminManagersList() []string {
	rows, err := h.db.Query(`SELECT username FROM admin_managers ORDER BY username ASC`)
	if err != nil {
		return []string{}
	}
	defer rows.Close()
	var list []string
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err == nil && u != "" {
			list = append(list, u)
		}
	}
	if list == nil {
		return []string{}
	}
	return list
}

func roleDutiesText(role string, canMgr bool) string {
	switch role {
	case "founder":
		return "Acces complet fără limite: administrare server, spațiu pe disc, chei Admini/Moderatori, delegare drepturi, moderare globală."
	case "admin":
		if canMgr {
			return "Administrare camere, logări/blocări, fișiere 10GB, moderare completă + Delegat Admini (poate adăuga/șterge Admini)."
		}
		return "Administrare camere, logări/blocări, fișiere 10GB, moderare completă și gestionare Moderatori."
	default:
		if canMgr {
			return "Moderare chat (mute/kick/ban 1–3 zile), aprobări 10GB, piese live + Delegat Admini."
		}
		return "Moderare chat (mute/kick/ban 1–3 zile), aprobări fișiere 10GB, filtru limbaj și actualizare piese live."
	}
}

func (h *Hub) getStaffDirectory() []StaffDirectoryMember {
	mgrMap := h.getAdminManagersMap()
	onlineByRole := make(map[string]bool)
	onlineNames := make(map[string]string) // lower -> role

	h.mu.RLock()
	for c := range h.clients {
		if c.username != "" && isStaff(c.role) {
			onlineNames[strings.ToLower(c.username)] = c.role
			onlineByRole[c.role] = true
		}
	}
	founders := append([]RoleCredential(nil), h.cfg.FounderSecrets...)
	admins := append([]RoleCredential(nil), h.cfg.AdminSecrets...)
	mods := append([]RoleCredential(nil), h.cfg.ModSecrets...)
	h.mu.RUnlock()

	seen := make(map[string]bool)
	var list []StaffDirectoryMember

	// 1. Online staff members first (exact usernames)
	h.mu.RLock()
	for c := range h.clients {
		if c.username != "" && isStaff(c.role) {
			k := strings.ToLower(c.username)
			if !seen[k] {
				seen[k] = true
				cm := c.role != "founder" && mgrMap[k]
				list = append(list, StaffDirectoryMember{
					Name:            c.username,
					Role:            c.role,
					Duties:          roleDutiesText(c.role, cm),
					Online:          true,
					CanManageAdmins: cm,
				})
			}
		}
	}
	h.mu.RUnlock()

	// 2. Known staff from login_logs (offline)
	rows, err := h.db.Query(`SELECT username, role FROM login_logs WHERE role IN ('founder','admin','moderator') GROUP BY LOWER(username) ORDER BY MAX(created_at) DESC LIMIT 40`)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var u, r string
			if err := rows.Scan(&u, &r); err == nil && u != "" {
				k := strings.ToLower(u)
				if !seen[k] {
					seen[k] = true
					cm := r != "founder" && mgrMap[k]
					list = append(list, StaffDirectoryMember{
						Name:            u,
						Role:            r,
						Duties:          roleDutiesText(r, cm),
						Online:          false,
						CanManageAdmins: cm,
					})
				}
			}
		}
	}

	// 3. Configured labels not yet logged in
	addConfigured := func(creds []RoleCredential, role string) {
		for _, cr := range creds {
			lbl := strings.TrimSpace(cr.Label)
			if lbl == "" {
				continue
			}
			k := strings.ToLower(lbl)
			if !seen[k] && !onlineByRole[role] {
				seen[k] = true
				list = append(list, StaffDirectoryMember{
					Name:   lbl,
					Role:   role,
					Duties: roleDutiesText(role, false),
					Online: false,
				})
			}
		}
	}
	addConfigured(founders, "founder")
	addConfigured(admins, "admin")
	addConfigured(mods, "moderator")

	roleOrd := func(r string) int {
		switch r {
		case "founder":
			return 1
		case "admin":
			return 2
		default:
			return 3
		}
	}
	sort.SliceStable(list, func(i, j int) bool {
		if roleOrd(list[i].Role) != roleOrd(list[j].Role) {
			return roleOrd(list[i].Role) < roleOrd(list[j].Role)
		}
		if list[i].Online != list[j].Online {
			return list[i].Online
		}
		return strings.ToLower(list[i].Name) < strings.ToLower(list[j].Name)
	})
	if list == nil {
		return []StaffDirectoryMember{}
	}
	return list
}

func (h *Hub) getStaffContacts() []StaffContactMsg {
	rows, err := h.db.Query(`SELECT id, sender, target_staff, message, created_at FROM staff_contacts ORDER BY id DESC LIMIT 100`)
	if err != nil {
		return []StaffContactMsg{}
	}
	defer rows.Close()
	var list []StaffContactMsg
	for rows.Next() {
		var m StaffContactMsg
		if err := rows.Scan(&m.ID, &m.Sender, &m.TargetStaff, &m.Message, &m.CreatedAt); err == nil {
			list = append(list, m)
		}
	}
	if list == nil {
		return []StaffContactMsg{}
	}
	return list
}

func (h *Hub) getUserReports() []UserReport {
	rows, err := h.db.Query(`SELECT id, reporter, reported_user, reason, COALESCE(details,''), created_at FROM user_reports ORDER BY id DESC LIMIT 100`)
	if err != nil {
		return []UserReport{}
	}
	defer rows.Close()
	var list []UserReport
	for rows.Next() {
		var r UserReport
		if err := rows.Scan(&r.ID, &r.Reporter, &r.ReportedUser, &r.Reason, &r.Details, &r.CreatedAt); err == nil {
			list = append(list, r)
		}
	}
	if list == nil {
		return []UserReport{}
	}
	return list
}

func (h *Hub) getReviews() []ReviewItem {
	rows, err := h.db.Query(`SELECT id, username, kind, rating, text, COALESCE(founder_reply,''), created_at FROM reviews ORDER BY id DESC LIMIT 100`)
	if err != nil {
		return []ReviewItem{}
	}
	defer rows.Close()
	var list []ReviewItem
	for rows.Next() {
		var rv ReviewItem
		if err := rows.Scan(&rv.ID, &rv.Username, &rv.Kind, &rv.Rating, &rv.Text, &rv.FounderReply, &rv.CreatedAt); err == nil {
			list = append(list, rv)
		}
	}
	if list == nil {
		return []ReviewItem{}
	}
	return list
}

func (h *Hub) effectiveUserRole(username, baseRole string) string {
	if baseRole != "user" {
		return baseRole
	}
	winners := h.getPriorityWinnersMap()
	if winners[strings.ToLower(username)] > 0 || h.isManualListener(username) {
		return "listener"
	}
	return "user"
}

func dirSizeBytes(dir string) int64 {
	var total int64
	_ = filepath.Walk(dir, func(_ string, info os.FileInfo, err error) error {
		if err == nil && info != nil && !info.IsDir() {
			total += info.Size()
		}
		return nil
	})
	return total
}

func (h *Hub) getDiskUsage() map[string]int64 {
	tr := dirSizeBytes(h.transfersDir)
	v := dirSizeBytes(h.vaultDir)
	return map[string]int64{
		"transferBytes": tr,
		"vaultBytes":    v,
		"totalBytes":    tr + v,
	}
}

func legacyAvatarKey(username string) string {
	u := strings.ToLower(strings.TrimSpace(username))
	var b strings.Builder
	for _, r := range u {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	res := b.String()
	if res == "" {
		return "user"
	}
	return res
}

func sanitizeAvatarKey(username string) string {
	u := strings.ToLower(strings.TrimSpace(username))
	if u == "" {
		return "user"
	}
	sum := sha256.Sum256([]byte(u))
	return "av_" + hex.EncodeToString(sum[:12])
}

func (h *Hub) findAvatarFile(username string) string {
	for _, key := range []string{sanitizeAvatarKey(username), legacyAvatarKey(username)} {
		for _, ext := range safeImageExts {
			p := filepath.Join(h.avatarsDir, key+ext)
			if info, err := os.Stat(p); err == nil && !info.IsDir() && info.Size() > 0 {
				return p
			}
		}
	}
	return ""
}

func (h *Hub) handleGetAvatar(w http.ResponseWriter, r *http.Request) {
	u := h.cleanUsernameForUser(r.URL.Query().Get("u"))
	if u == "" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	p := h.findAvatarFile(u)
	if p == "" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	ext := strings.ToLower(filepath.Ext(p))
	w.Header().Set("Content-Type", imageContentType(ext))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	http.ServeFile(w, r, p)
}

func (h *Hub) handleUploadAvatar(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxAvatarBytes+(1<<20))
	if err := r.ParseMultipartForm(maxAvatarBytes); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Poza este prea mare (maxim 10 MB)."})
		return
	}
	rawSender := strings.TrimSpace(r.FormValue("sender"))
	if rawSender == "" {
		hdr := strings.TrimSpace(r.Header.Get("X-Sender"))
		if decoded, err := url.QueryUnescape(hdr); err == nil && decoded != "" {
			rawSender = decoded
		} else {
			rawSender = hdr
		}
	}
	sender := h.cleanUsernameForUser(rawSender)
	if sender == "" {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Utilizator necunoscut."})
		return
	}
	file, header, err := r.FormFile("avatar")
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Lipsă imagine."})
		return
	}
	defer file.Close()

	if header.Size > maxAvatarBytes {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Poza de profil trebuie să aibă maxim 10 MB."})
		return
	}

	ext := strings.ToLower(filepath.Ext(header.Filename))
	if !isSafeImageExt(ext) {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Format neacceptat. Folosește JPG, JPEG, JFIF, PNG, WebP, GIF, AVIF, BMP sau ICO."})
		return
	}
	key := sanitizeAvatarKey(sender)
	legKey := legacyAvatarKey(sender)
	for _, oldExt := range safeImageExts {
		_ = os.Remove(filepath.Join(h.avatarsDir, key+oldExt))
		_ = os.Remove(filepath.Join(h.avatarsDir, legKey+oldExt))
	}
	outPath := filepath.Join(h.avatarsDir, key+ext)
	out, err := os.Create(outPath)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Nu pot salva avatarul."})
		return
	}
	defer out.Close()
	n, err := io.Copy(out, io.LimitReader(file, maxAvatarBytes+1))
	if err != nil {
		_ = out.Close()
		_ = os.Remove(outPath)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	if n > maxAvatarBytes {
		_ = out.Close()
		_ = os.Remove(outPath)
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Poza de profil depășește limita de 10 MB."})
		return
	}

	ts := time.Now().UnixMilli()
	h.broadcast("avatar_update", map[string]any{"username": sender, "ts": ts})
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "ts": ts})
}

func (h *Hub) isSpecialCharException(username string) bool {
	norm := strings.ToLower(strings.TrimSpace(username))
	if norm == "" {
		return false
	}
	var cnt int
	_ = h.db.QueryRow(`SELECT COUNT(*) FROM special_char_exceptions WHERE username_norm = ?`, norm).Scan(&cnt)
	if cnt > 0 {
		return true
	}
	h.mu.RLock()
	list := h.cfg.SpecialCharUsers
	h.mu.RUnlock()
	for _, u := range list {
		if strings.ToLower(strings.TrimSpace(u)) == norm {
			return true
		}
	}
	return false
}

func (h *Hub) getSpecialCharExceptions() []string {
	seen := make(map[string]bool)
	var out []string
	if rows, err := h.db.Query(`SELECT username FROM special_char_exceptions ORDER BY username ASC`); err == nil {
		defer rows.Close()
		for rows.Next() {
			var u string
			if err := rows.Scan(&u); err == nil && strings.TrimSpace(u) != "" {
				k := strings.ToLower(strings.TrimSpace(u))
				if !seen[k] {
					seen[k] = true
					out = append(out, strings.TrimSpace(u))
				}
			}
		}
	}
	h.mu.RLock()
	cfgUsers := append([]string(nil), h.cfg.SpecialCharUsers...)
	h.mu.RUnlock()
	for _, u := range cfgUsers {
		t := strings.TrimSpace(u)
		k := strings.ToLower(t)
		if t != "" && !seen[k] {
			seen[k] = true
			out = append(out, t)
		}
	}
	return out
}

func (h *Hub) cleanUsernameForUser(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.NewReplacer("\x00", "", "<", "", ">", "").Replace(s)
	runes := []rune(s)
	if len(runes) > 32 {
		runes = runes[:32]
	}
	return strings.TrimSpace(string(runes))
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
			       has_bad_word, COALESCE(bad_words,''), created_at, deleted, COALESCE(deleted_by,''), COALESCE(voice_file,'')
			FROM messages
			WHERE room_id = ? AND id < ?
			ORDER BY id DESC LIMIT ?
		`, roomID, beforeID, limit)
	} else {
		rows, err = h.db.Query(`
			SELECT id, room_id, username, role, text, COALESCE(reply_to_id,0), COALESCE(reply_user,''), COALESCE(reply_text,''),
			       has_bad_word, COALESCE(bad_words,''), created_at, deleted, COALESCE(deleted_by,''), COALESCE(voice_file,'')
			FROM messages
			WHERE room_id = ?
			ORDER BY id DESC LIMIT ?
		`, roomID, limit)
	}
	if err != nil {
		return []ChatMessage{}
	}
	defer rows.Close()

	mgrMap := h.getAdminManagersMap()
	var list []ChatMessage
	for rows.Next() {
		var m ChatMessage
		if err := rows.Scan(&m.ID, &m.RoomID, &m.Username, &m.Role, &m.Text, &m.ReplyToID, &m.ReplyUser, &m.ReplyText,
			&m.HasBadWord, &m.BadWords, &m.CreatedAt, &m.Deleted, &m.DeletedBy, &m.VoiceFile); err == nil {
			if (m.Role == "admin" || m.Role == "moderator") && mgrMap[strings.ToLower(m.Username)] {
				m.CanManageAdmins = true
			}
			m.Reactions = h.getMessageReactions(m.ID)
			tenure, badge, _, isBday := h.computeMemberBadge(m.Username)
			m.MemberTenure = tenure
			m.ActivityBadge = badge
			m.IsBirthday = isBday
			m.Achievements = h.computeMemberAchievements(m.Username)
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


func (h *Hub) recordStaffAction(actor, role, action, target, details string) {
	if !isStaff(role) {
		return
	}
	_, _ = h.db.Exec(`
		INSERT INTO staff_audit_logs (actor_username, actor_role, action, target, details, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
	`, cleanUsername(actor), role, action, target, details, time.Now().UnixMilli())
}

func (h *Hub) getStaffAuditLogs(limit int) []StaffAuditRecord {
	sixMonthsAgoMs := time.Now().AddDate(0, -6, 0).UnixMilli()
	rows, err := h.db.Query(`
		SELECT id, actor_username, actor_role, action, COALESCE(target,''), COALESCE(details,''), created_at
		FROM staff_audit_logs ORDER BY id DESC LIMIT ?
	`, limit)
	if err != nil {
		return []StaffAuditRecord{}
	}
	defer rows.Close()

	var list []StaffAuditRecord
	for rows.Next() {
		var rec StaffAuditRecord
		if err := rows.Scan(&rec.ID, &rec.ActorUsername, &rec.ActorRole, &rec.Action, &rec.Target, &rec.Details, &rec.CreatedAt); err == nil {
			rec.CanDelete = rec.CreatedAt <= sixMonthsAgoMs
			list = append(list, rec)
		}
	}
	if list == nil {
		return []StaffAuditRecord{}
	}
	return list
}

func (h *Hub) getActiveMutes() []MutedUserEntry {
	nowMs := time.Now().UnixMilli()
	h.mu.RLock()
	defer h.mu.RUnlock()
	var list []MutedUserEntry
	for uname, exp := range h.mutedUntil {
		if exp > nowMs {
			rem := (exp - nowMs) / 1000
			if rem < 1 {
				rem = 1
			}
			list = append(list, MutedUserEntry{
				Username:   uname,
				ExpiresAt:  exp,
				RemSeconds: rem,
			})
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ExpiresAt < list[j].ExpiresAt })
	if list == nil {
		return []MutedUserEntry{}
	}
	return list
}

func (h *Hub) muteExpiryWorker() {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		nowMs := time.Now().UnixMilli()
		var expired []string
		h.mu.Lock()
		for uname, exp := range h.mutedUntil {
			if exp <= nowMs {
				expired = append(expired, uname)
				delete(h.mutedUntil, uname)
			}
		}
		h.mu.Unlock()
		if len(expired) > 0 {
			for _, u := range expired {
				if tc := h.findClientByUsername(u); tc != nil {
					tc.sendEvent("mute_status", map[string]any{"muted": false, "expiresAt": 0})
					tc.sendEvent("system_notice", map[string]any{
						"room_id": tc.roomID,
						"text":    "🔊 Perioada de mute a expirat automat. Poți scrie din nou în chat.",
					})
				}
			}
			h.broadcastToStaff("mutes_update", h.getActiveMutes())
		}
	}
}

func (h *Hub) handleAuditPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = auditHTMLTemplate.Execute(w, nil)
}

func (h *Hub) handleAuditData(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	secret := strings.TrimSpace(r.Header.Get("X-Admin-Secret"))
	if secret == "" {
		secret = strings.TrimSpace(r.URL.Query().Get("secret"))
	}
	if !isAdminOrAbove(h.resolveRole(secret)) {
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Acces permis doar Adminilor."})
		return
	}
	logs := h.getStaffAuditLogs(1000)
	if h.resolveRole(secret) == "founder" {
		for i := range logs {
			logs[i].CanDelete = true
		}
	}

	// Agregare statistici per Moderator / Admin
	type staffSummary struct {
		Actor  string         `json:"actor"`
		Role   string         `json:"role"`
		Total  int            `json:"total"`
		Counts map[string]int `json:"counts"`
	}
	sumMap := make(map[string]*staffSummary)
	for _, rec := range logs {
		k := strings.ToLower(rec.ActorUsername) + "|" + rec.ActorRole
		s, ok := sumMap[k]
		if !ok {
			s = &staffSummary{
				Actor:  rec.ActorUsername,
				Role:   rec.ActorRole,
				Counts: make(map[string]int),
			}
			sumMap[k] = s
		}
		s.Total++
		s.Counts[rec.Action]++
	}
	summaries := make([]*staffSummary, 0, len(sumMap))
	for _, v := range sumMap {
		summaries = append(summaries, v)
	}
	sort.Slice(summaries, func(i, j int) bool { return summaries[i].Total > summaries[j].Total })

	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":        true,
		"summaries": summaries,
		"logs":      logs,
	})
}

func (h *Hub) handleAuditDelete(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	secret := strings.TrimSpace(r.Header.Get("X-Admin-Secret"))
	if !isAdminOrAbove(h.resolveRole(secret)) {
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Doar Adminii pot șterge intrări din jurnal."})
		return
	}
	var req struct {
		ID int64 `json:"id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	if req.ID <= 0 {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "ID invalid."})
		return
	}
	var createdAt int64
	err := h.db.QueryRow(`SELECT created_at FROM staff_audit_logs WHERE id = ?`, req.ID).Scan(&createdAt)
	if err != nil {
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Înregistrarea nu există."})
		return
	}
	sixMonthsAgoMs := time.Now().AddDate(0, -6, 0).UnixMilli()
	if h.resolveRole(secret) != "founder" && createdAt > sixMonthsAgoMs {
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Ștergerea manuală este blocată pentru înregistrările mai noi de 6 luni (doar Fondatorul poate șterge oricând)."})
		return
	}
	_, _ = h.db.Exec(`DELETE FROM staff_audit_logs WHERE id = ?`, req.ID)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
}


type IPChangeEvent struct {
	AtMs    int64  `json:"at_ms"`
	DateStr string `json:"date_str"`
	TimeStr string `json:"time_str"`
	FromIP  string `json:"from_ip"`
	ToIP    string `json:"to_ip"`
}

type IPUsageStat struct {
	IP    string `json:"ip"`
	Count int    `json:"count"`
}

type UserIPReport struct {
	Username        string          `json:"username"`
	Role            string          `json:"role"`
	UniqueIPCount   int             `json:"unique_ip_count"`
	ChangesCount    int             `json:"changes_count"`
	TotalLogins     int             `json:"total_logins"`
	MaxDailyChanges int             `json:"max_daily_changes"`
	HighAlert       bool            `json:"high_alert"`
	LastSeen        string          `json:"last_seen"`
	IPUsages        []IPUsageStat   `json:"ip_usages"`
	Timeline        []IPChangeEvent `json:"timeline"`
}

type IPCloneUser struct {
	Username string `json:"username"`
	Role     string `json:"role"`
	Count    int    `json:"count"`
}

type IPCloneGroup struct {
	IP        string        `json:"ip"`
	UserCount int           `json:"user_count"`
	LastSeen  string        `json:"last_seen"`
	Users     []IPCloneUser `json:"users"`
}

type IPAnalyticsPayload struct {
	PeriodType      string         `json:"period_type"`
	PeriodKey       string         `json:"period_key"`
	PeriodLabel     string         `json:"period_label"`
	AvailableWeeks  []string       `json:"available_weeks"`
	AvailableMonths []string       `json:"available_months"`
	Users           []UserIPReport `json:"users"`
	Clones          []IPCloneGroup `json:"clones"`
	ExportFolder    string         `json:"export_folder"`
}

func (h *Hub) computeIPAnalytics(periodType, periodKey string) IPAnalyticsPayload {
	now := time.Now()
	loc := now.Location()
	if periodType != "month" {
		periodType = "week"
	}

	curWeekKey, _, curMon, _ := weekBounds(now)
	curMonthKey := now.Format("2006-01")

	if strings.TrimSpace(periodKey) == "" {
		if periodType == "month" {
			periodKey = curMonthKey
		} else {
			periodKey = curWeekKey
		}
	}

	var startMs, endMs int64
	var periodLabel string
	if periodType == "month" {
		t, err := time.ParseInLocation("2006-01", periodKey, loc)
		if err != nil {
			t = time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, loc)
			periodKey = t.Format("2006-01")
		}
		startT := time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, loc)
		endT := startT.AddDate(0, 1, 0)
		startMs = startT.UnixMilli()
		endMs = endT.UnixMilli()
		periodLabel = fmt.Sprintf("Luna %s (%s – %s)", periodKey, startT.Format("02.01.2006"), endT.Add(-time.Second).Format("02.01.2006"))
	} else {
		t, err := time.ParseInLocation("2006-01-02", periodKey, loc)
		if err != nil {
			t = curMon
			periodKey = curWeekKey
		}
		wk, rng, mon, _ := weekBounds(t)
		periodKey = wk
		startMs = mon.UnixMilli()
		endMs = mon.AddDate(0, 0, 7).UnixMilli()
		periodLabel = rng
	}

	// Collect available weeks & months from login_logs
	weeksSet := map[string]bool{curWeekKey: true}
	monthsSet := map[string]bool{curMonthKey: true}
	if wRows, err := h.db.Query(`SELECT created_at FROM login_logs ORDER BY created_at DESC LIMIT 5000`); err == nil {
		defer wRows.Close()
		for wRows.Next() {
			var ts int64
			if err := wRows.Scan(&ts); err == nil && ts > 0 {
				tm := time.UnixMilli(ts).In(loc)
				wk, _, _, _ := weekBounds(tm)
				weeksSet[wk] = true
				monthsSet[tm.Format("2006-01")] = true
			}
		}
	}
	availWeeks := make([]string, 0, len(weeksSet))
	for k := range weeksSet {
		availWeeks = append(availWeeks, k)
	}
	sort.Sort(sort.Reverse(sort.StringSlice(availWeeks)))

	availMonths := make([]string, 0, len(monthsSet))
	for k := range monthsSet {
		availMonths = append(availMonths, k)
	}
	sort.Sort(sort.Reverse(sort.StringSlice(availMonths)))

	// Query logs in [startMs, endMs) chronologically
	rows, err := h.db.Query(`
		SELECT username, role, ip_address, date_str, time_str, created_at
		FROM login_logs
		WHERE created_at >= ? AND created_at < ?
		ORDER BY created_at ASC, id ASC
	`, startMs, endMs)

	type userAcc struct {
		username   string
		role       string
		lastIP     string
		lastSeen   string
		total      int
		changes    int
		ipCounts   map[string]int
		dayChanges map[string]int
		timeline   []IPChangeEvent
	}
	type ipAcc struct {
		ip       string
		lastSeen string
		users    map[string]*IPCloneUser
	}

	uMap := make(map[string]*userAcc)
	iMap := make(map[string]*ipAcc)

	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var uname, role, ip, dStr, tStr string
			var ts int64
			if err := rows.Scan(&uname, &role, &ip, &dStr, &tStr, &ts); err != nil {
				continue
			}
			ip = strings.TrimSpace(ip)
			uname = strings.TrimSpace(uname)
			if ip == "" || uname == "" {
				continue
			}
			uk := strings.ToLower(uname)
			ua, ok := uMap[uk]
			if !ok {
				ua = &userAcc{
					username:   uname,
					role:       role,
					ipCounts:   make(map[string]int),
					dayChanges: make(map[string]int),
				}
				uMap[uk] = ua
			}
			ua.role = role
			ua.total++
			ua.ipCounts[ip]++
			ua.lastSeen = dStr + " " + tStr
			if ua.lastIP != "" && ua.lastIP != ip {
				ua.changes++
				ua.dayChanges[dStr]++
				ua.timeline = append(ua.timeline, IPChangeEvent{
					AtMs:    ts,
					DateStr: dStr,
					TimeStr: tStr,
					FromIP:  ua.lastIP,
					ToIP:    ip,
				})
			}
			ua.lastIP = ip

			ia, ok := iMap[ip]
			if !ok {
				ia = &ipAcc{ip: ip, users: make(map[string]*IPCloneUser)}
				iMap[ip] = ia
			}
			ia.lastSeen = dStr + " " + tStr
			cu, ok := ia.users[uk]
			if !ok {
				cu = &IPCloneUser{Username: uname, Role: role}
				ia.users[uk] = cu
			}
			cu.Role = role
			cu.Count++
		}
	}

	usersOut := make([]UserIPReport, 0)
	for _, ua := range uMap {
		if len(ua.ipCounts) < 2 && ua.changes == 0 {
			continue
		}
		usages := make([]IPUsageStat, 0, len(ua.ipCounts))
		for ip, cnt := range ua.ipCounts {
			usages = append(usages, IPUsageStat{IP: ip, Count: cnt})
		}
		sort.Slice(usages, func(i, j int) bool {
			if usages[i].Count != usages[j].Count {
				return usages[i].Count > usages[j].Count
			}
			return usages[i].IP < usages[j].IP
		})
		maxDay := 0
		for _, dc := range ua.dayChanges {
			if dc > maxDay {
				maxDay = dc
			}
		}
		if ua.timeline == nil {
			ua.timeline = []IPChangeEvent{}
		}
		usersOut = append(usersOut, UserIPReport{
			Username:        ua.username,
			Role:            ua.role,
			UniqueIPCount:   len(ua.ipCounts),
			ChangesCount:    ua.changes,
			TotalLogins:     ua.total,
			MaxDailyChanges: maxDay,
			HighAlert:       maxDay > 3,
			LastSeen:        ua.lastSeen,
			IPUsages:        usages,
			Timeline:        ua.timeline,
		})
	}
	sort.Slice(usersOut, func(i, j int) bool {
		if usersOut[i].HighAlert != usersOut[j].HighAlert {
			return usersOut[i].HighAlert
		}
		if usersOut[i].ChangesCount != usersOut[j].ChangesCount {
			return usersOut[i].ChangesCount > usersOut[j].ChangesCount
		}
		if usersOut[i].UniqueIPCount != usersOut[j].UniqueIPCount {
			return usersOut[i].UniqueIPCount > usersOut[j].UniqueIPCount
		}
		return strings.ToLower(usersOut[i].Username) < strings.ToLower(usersOut[j].Username)
	})

	clonesOut := make([]IPCloneGroup, 0)
	for _, ia := range iMap {
		if len(ia.users) < 2 {
			continue
		}
		ulist := make([]IPCloneUser, 0, len(ia.users))
		for _, cu := range ia.users {
			ulist = append(ulist, *cu)
		}
		sort.Slice(ulist, func(i, j int) bool {
			if ulist[i].Count != ulist[j].Count {
				return ulist[i].Count > ulist[j].Count
			}
			return strings.ToLower(ulist[i].Username) < strings.ToLower(ulist[j].Username)
		})
		clonesOut = append(clonesOut, IPCloneGroup{
			IP:        ia.ip,
			UserCount: len(ulist),
			LastSeen:  ia.lastSeen,
			Users:     ulist,
		})
	}
	sort.Slice(clonesOut, func(i, j int) bool {
		if clonesOut[i].UserCount != clonesOut[j].UserCount {
			return clonesOut[i].UserCount > clonesOut[j].UserCount
		}
		return clonesOut[i].IP < clonesOut[j].IP
	})

	return IPAnalyticsPayload{
		PeriodType:      periodType,
		PeriodKey:       periodKey,
		PeriodLabel:     periodLabel,
		AvailableWeeks:  availWeeks,
		AvailableMonths: availMonths,
		Users:           usersOut,
		Clones:          clonesOut,
		ExportFolder:    filepath.Join("exports_ip_monitor", curMonthKey),
	}
}

func (h *Hub) writeIPCSVFiles(monthKey, weekKey string) (string, error) {
	if strings.TrimSpace(monthKey) == "" {
		monthKey = time.Now().Format("2006-01")
	}
	if strings.TrimSpace(weekKey) == "" {
		weekKey, _, _, _ = weekBounds(time.Now())
	}
	monthDir := filepath.Join(h.exportsDir, monthKey)
	if err := os.MkdirAll(monthDir, 0755); err != nil {
		return "", err
	}

	writeUsersCSV := func(path string, data IPAnalyticsPayload) error {
		f, err := os.Create(path)
		if err != nil {
			return err
		}
		defer f.Close()
		_, _ = f.Write([]byte{0xEF, 0xBB, 0xBF}) // UTF-8 BOM for Excel
		w := csv.NewWriter(f)
		_ = w.Write([]string{"Perioada", "Utilizator", "Grad", "Nr_IP_Distincte", "Schimbari_IP", "Max_Schimbari_Zi", "Alerta_Peste_3_Zi", "Total_Logari", "Utilizare_IP", "Ultima_Logare"})
		for _, u := range data.Users {
			parts := make([]string, 0, len(u.IPUsages))
			for _, st := range u.IPUsages {
				parts = append(parts, fmt.Sprintf("%s (%dx)", st.IP, st.Count))
			}
			al := "NU"
			if u.HighAlert {
				al = "DA (>3/zi)"
			}
			_ = w.Write([]string{
				data.PeriodLabel,
				u.Username,
				u.Role,
				strconv.Itoa(u.UniqueIPCount),
				strconv.Itoa(u.ChangesCount),
				strconv.Itoa(u.MaxDailyChanges),
				al,
				strconv.Itoa(u.TotalLogins),
				strings.Join(parts, "; "),
				u.LastSeen,
			})
		}
		w.Flush()
		return w.Error()
	}

	writeClonesCSV := func(path string, data IPAnalyticsPayload) error {
		f, err := os.Create(path)
		if err != nil {
			return err
		}
		defer f.Close()
		_, _ = f.Write([]byte{0xEF, 0xBB, 0xBF})
		w := csv.NewWriter(f)
		_ = w.Write([]string{"Perioada", "IP", "Nr_Conturi", "Utilizatori", "Ultima_Activitate"})
		for _, cl := range data.Clones {
			parts := make([]string, 0, len(cl.Users))
			for _, u := range cl.Users {
				parts = append(parts, fmt.Sprintf("%s [%s] (%dx)", u.Username, u.Role, u.Count))
			}
			_ = w.Write([]string{
				data.PeriodLabel,
				cl.IP,
				strconv.Itoa(cl.UserCount),
				strings.Join(parts, "; "),
				cl.LastSeen,
			})
		}
		w.Flush()
		return w.Error()
	}

	monthData := h.computeIPAnalytics("month", monthKey)
	weekData := h.computeIPAnalytics("week", weekKey)

	if err := writeUsersCSV(filepath.Join(monthDir, fmt.Sprintf("schimbari_ip_lunar_%s.csv", monthKey)), monthData); err != nil {
		return "", err
	}
	if err := writeUsersCSV(filepath.Join(monthDir, fmt.Sprintf("schimbari_ip_saptamanal_%s.csv", weekKey)), weekData); err != nil {
		return "", err
	}
	if err := writeClonesCSV(filepath.Join(monthDir, fmt.Sprintf("clone_ip_lunar_%s.csv", monthKey)), monthData); err != nil {
		return "", err
	}
	return monthDir, nil
}

func (h *Hub) autoExportWorker() {
	runOnce := func() {
		now := time.Now()
		mk := now.Format("2006-01")
		wk, _, _, _ := weekBounds(now)
		_, _ = h.writeIPCSVFiles(mk, wk)
	}
	runOnce()
	ticker := time.NewTicker(30 * time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		runOnce()
	}
}

func (h *Hub) handleMultiIPPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = multiIPHTMLTemplate.Execute(w, nil)
}

func (h *Hub) handleMultiIPData(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	secret := strings.TrimSpace(r.Header.Get("X-Admin-Secret"))
	if secret == "" {
		secret = strings.TrimSpace(r.URL.Query().Get("secret"))
	}
	if !isAdminOrAbove(h.resolveRole(secret)) {
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Acces permis doar Adminilor și Fondatorului."})
		return
	}
	pType := strings.TrimSpace(r.URL.Query().Get("period"))
	pKey := strings.TrimSpace(r.URL.Query().Get("key"))
	data := h.computeIPAnalytics(pType, pKey)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "data": data})
}

func (h *Hub) handleFounderIPWatchPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = founderIPWatchHTMLTemplate.Execute(w, nil)
}

func (h *Hub) handleFounderIPWatchData(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	secret := strings.TrimSpace(r.Header.Get("X-Founder-Secret"))
	if secret == "" {
		secret = strings.TrimSpace(r.URL.Query().Get("secret"))
	}
	if h.resolveRole(secret) != "founder" {
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Acces strict rezervat Fondatorului."})
		return
	}
	pType := strings.TrimSpace(r.URL.Query().Get("period"))
	pKey := strings.TrimSpace(r.URL.Query().Get("key"))
	data := h.computeIPAnalytics(pType, pKey)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "data": data})
}

func (h *Hub) handleFounderIPWatchExportNow(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	secret := strings.TrimSpace(r.Header.Get("X-Founder-Secret"))
	if h.resolveRole(secret) != "founder" {
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Acces strict rezervat Fondatorului."})
		return
	}
	now := time.Now()
	mk := now.Format("2006-01")
	wk, _, _, _ := weekBounds(now)
	dir, err := h.writeIPCSVFiles(mk, wk)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Eroare la scrierea fișierelor CSV: " + err.Error()})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "folder": dir})
}

func (h *Hub) handleFounderIPWatchCSV(w http.ResponseWriter, r *http.Request) {
	secret := strings.TrimSpace(r.Header.Get("X-Founder-Secret"))
	if secret == "" {
		secret = strings.TrimSpace(r.URL.Query().Get("secret"))
	}
	if h.resolveRole(secret) != "founder" {
		http.Error(w, "Acces strict rezervat Fondatorului.", http.StatusForbidden)
		return
	}
	pType := strings.TrimSpace(r.URL.Query().Get("period"))
	pKey := strings.TrimSpace(r.URL.Query().Get("key"))
	tab := strings.TrimSpace(r.URL.Query().Get("tab"))
	data := h.computeIPAnalytics(pType, pKey)

	fname := fmt.Sprintf("schimbari_ip_%s_%s.csv", data.PeriodType, data.PeriodKey)
	if tab == "clones" {
		fname = fmt.Sprintf("clone_ip_%s_%s.csv", data.PeriodType, data.PeriodKey)
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", fname))
	_, _ = w.Write([]byte{0xEF, 0xBB, 0xBF})
	cw := csv.NewWriter(w)
	if tab == "clones" {
		_ = cw.Write([]string{"Perioada", "IP", "Nr_Conturi", "Utilizatori", "Ultima_Activitate"})
		for _, cl := range data.Clones {
			parts := make([]string, 0, len(cl.Users))
			for _, u := range cl.Users {
				parts = append(parts, fmt.Sprintf("%s [%s] (%dx)", u.Username, u.Role, u.Count))
			}
			_ = cw.Write([]string{data.PeriodLabel, cl.IP, strconv.Itoa(cl.UserCount), strings.Join(parts, "; "), cl.LastSeen})
		}
	} else {
		_ = cw.Write([]string{"Perioada", "Utilizator", "Grad", "Nr_IP_Distincte", "Schimbari_IP", "Max_Schimbari_Zi", "Alerta_Peste_3_Zi", "Total_Logari", "Utilizare_IP", "Ultima_Logare"})
		for _, u := range data.Users {
			parts := make([]string, 0, len(u.IPUsages))
			for _, st := range u.IPUsages {
				parts = append(parts, fmt.Sprintf("%s (%dx)", st.IP, st.Count))
			}
			al := "NU"
			if u.HighAlert {
				al = "DA (>3/zi)"
			}
			_ = cw.Write([]string{
				data.PeriodLabel, u.Username, u.Role,
				strconv.Itoa(u.UniqueIPCount), strconv.Itoa(u.ChangesCount),
				strconv.Itoa(u.MaxDailyChanges), al, strconv.Itoa(u.TotalLogins),
				strings.Join(parts, "; "), u.LastSeen,
			})
		}
	}
	cw.Flush()
}


var linkDetectRe = regexp.MustCompile(`(?i)(https?://|www\.|[a-z0-9\-]+\.(ro|com|net|org|eu|info|tk|ml|ga|cf|gq|xyz|tv|me|gg|io|ly)(/|\b)|t\.me/|discord\.gg/)`)

func containsExternalLink(s string) bool {
	return linkDetectRe.MatchString(s)
}

func isExcessiveCaps(s string) bool {
	var letters, uppers int
	for _, r := range s {
		if unicode.IsLetter(r) {
			letters++
			if unicode.IsUpper(r) {
				uppers++
			}
		}
	}
	return letters >= 10 && float64(uppers)/float64(letters) >= 0.75
}

func (h *Hub) getCurrentSongVotes() SongVoteSummary {
	h.mu.RLock()
	song := strings.TrimSpace(h.nowPlaying)
	h.mu.RUnlock()
	if song == "" {
		return SongVoteSummary{}
	}
	curKey, _, _, _ := currentAndPrevWeek()
	var likes, dislikes int
	_ = h.db.QueryRow(`SELECT COUNT(*) FROM song_votes WHERE week_key = ? AND song_title = ? AND vote = 1`, curKey, song).Scan(&likes)
	_ = h.db.QueryRow(`SELECT COUNT(*) FROM song_votes WHERE week_key = ? AND song_title = ? AND vote = -1`, curKey, song).Scan(&dislikes)
	return SongVoteSummary{Song: song, Likes: likes, Dislikes: dislikes}
}

func (h *Hub) getWeeklyTopSongs() []SongVoteSummary {
	curKey, _, _, _ := currentAndPrevWeek()
	rows, err := h.db.Query(`
		SELECT song_title,
		       SUM(CASE WHEN vote = 1 THEN 1 ELSE 0 END) AS likes,
		       SUM(CASE WHEN vote = -1 THEN 1 ELSE 0 END) AS dislikes
		FROM song_votes
		WHERE week_key = ?
		GROUP BY song_title
		ORDER BY likes DESC, dislikes ASC
		LIMIT 20
	`, curKey)
	if err != nil {
		return []SongVoteSummary{}
	}
	defer rows.Close()
	var list []SongVoteSummary
	for rows.Next() {
		var s SongVoteSummary
		if err := rows.Scan(&s.Song, &s.Likes, &s.Dislikes); err == nil {
			list = append(list, s)
		}
	}
	if list == nil {
		return []SongVoteSummary{}
	}
	return list
}

func (h *Hub) getActivePoll() *ActivePoll {
	var id int64
	var q, optJSON, by string
	err := h.db.QueryRow(`SELECT id, question, options_json, created_by FROM polls WHERE active = 1 ORDER BY id DESC LIMIT 1`).Scan(&id, &q, &optJSON, &by)
	if err != nil {
		return nil
	}
	var rawOpts []string
	_ = json.Unmarshal([]byte(optJSON), &rawOpts)
	if len(rawOpts) == 0 {
		return nil
	}
	counts := make([]int, len(rawOpts))
	total := 0
	if rows, err := h.db.Query(`SELECT option_idx, COUNT(*) FROM poll_votes WHERE poll_id = ? GROUP BY option_idx`, id); err == nil {
		defer rows.Close()
		for rows.Next() {
			var idx, cnt int
			if err := rows.Scan(&idx, &cnt); err == nil && idx >= 0 && idx < len(counts) {
				counts[idx] = cnt
				total += cnt
			}
		}
	}
	opts := make([]PollOption, 0, len(rawOpts))
	for i, txt := range rawOpts {
		pct := 0
		if total > 0 {
			pct = (counts[i] * 100) / total
		}
		opts = append(opts, PollOption{Index: i, Text: txt, Votes: counts[i], Pct: pct})
	}
	return &ActivePoll{ID: id, Question: q, CreatedBy: by, TotalVotes: total, Options: opts, Active: true}
}

func (h *Hub) getRadioSchedule() []ScheduleItem {
	rows, err := h.db.Query(`SELECT id, day_name, time_range, show_name, dj_name FROM radio_schedule ORDER BY id ASC`)
	if err != nil {
		return []ScheduleItem{}
	}
	defer rows.Close()
	var list []ScheduleItem
	for rows.Next() {
		var it ScheduleItem
		if err := rows.Scan(&it.ID, &it.DayName, &it.TimeRange, &it.ShowName, &it.DJName); err == nil {
			list = append(list, it)
		}
	}
	if list == nil {
		return []ScheduleItem{}
	}
	return list
}

func (h *Hub) getRadioBots() []RadioBot {
	rows, err := h.db.Query(`SELECT id, name, message, interval_min, enabled, last_sent_at FROM radio_bots ORDER BY id ASC`)
	if err != nil {
		return []RadioBot{}
	}
	defer rows.Close()
	var list []RadioBot
	for rows.Next() {
		var b RadioBot
		var en int
		if err := rows.Scan(&b.ID, &b.Name, &b.Message, &b.IntervalMin, &en, &b.LastSentAt); err == nil {
			b.Enabled = en != 0
			list = append(list, b)
		}
	}
	if list == nil {
		return []RadioBot{}
	}
	return list
}

func (h *Hub) radioBotsWorker() {
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		bots := h.getRadioBots()
		nowMs := time.Now().UnixMilli()
		for _, b := range bots {
			if !b.Enabled || b.IntervalMin < 1 || strings.TrimSpace(b.Message) == "" {
				continue
			}
			intervalMs := int64(b.IntervalMin) * 60 * 1000
			if b.LastSentAt == 0 || (nowMs-b.LastSentAt) >= intervalMs {
				_, _ = h.db.Exec(`UPDATE radio_bots SET last_sent_at = ? WHERE id = ?`, nowMs, b.ID)
				h.broadcastToRoom(1, "system_notice", map[string]any{
					"room_id": 1,
					"text":    "🤖 [" + b.Name + "] " + b.Message,
				})
			}
		}
	}
}

func (h *Hub) runDailyBackup() (string, error) {
	today := time.Now().Format("2006-01-02")
	destDir := filepath.Join(h.backupsDir, today)
	if err := os.MkdirAll(destDir, 0755); err != nil {
		return "", err
	}
	copyFile := func(srcPath, dstPath string) error {
		in, err := os.Open(srcPath)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.Create(dstPath)
		if err != nil {
			return err
		}
		defer out.Close()
		_, err = io.Copy(out, in)
		return err
	}
	_ = copyFile(filepath.Join(h.baseDir, "haimana_chat.db"), filepath.Join(destDir, "haimana_chat.db"))
	_ = copyFile(filepath.Join(h.baseDir, "config.txt"), filepath.Join(destDir, "config.txt"))

	// Păstrăm doar ultimele 14 zile de backup
	cutoff := time.Now().AddDate(0, 0, -14).Format("2006-01-02")
	if entries, err := os.ReadDir(h.backupsDir); err == nil {
		for _, e := range entries {
			if e.IsDir() && len(e.Name()) == 10 && e.Name() < cutoff {
				_ = os.RemoveAll(filepath.Join(h.backupsDir, e.Name()))
			}
		}
	}
	return destDir, nil
}

func (h *Hub) dailyBackupWorker() {
	_, _ = h.runDailyBackup()
	ticker := time.NewTicker(6 * time.Hour)
	defer ticker.Stop()
	for range ticker.C {
		_, _ = h.runDailyBackup()
	}
}

func (h *Hub) getUserIgnoredList(username string) []string {
	rows, err := h.db.Query(`SELECT ignored_user FROM user_ignores WHERE LOWER(username) = LOWER(?) ORDER BY ignored_user ASC`, username)
	if err != nil {
		return []string{}
	}
	defer rows.Close()
	var list []string
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err == nil && u != "" {
			list = append(list, u)
		}
	}
	if list == nil {
		return []string{}
	}
	return list
}

func (h *Hub) isIgnoredBy(recipient, sender string) bool {
	var cnt int
	_ = h.db.QueryRow(`SELECT COUNT(*) FROM user_ignores WHERE LOWER(username) = LOWER(?) AND LOWER(ignored_user) = LOWER(?)`, recipient, sender).Scan(&cnt)
	return cnt > 0
}

func (h *Hub) getPrivateHistory(userA, userB string) []PrivateMsg {
	rows, err := h.db.Query(`
		SELECT id, sender, recipient, text, created_at
		FROM private_messages
		WHERE (LOWER(sender) = LOWER(?) AND LOWER(recipient) = LOWER(?))
		   OR (LOWER(sender) = LOWER(?) AND LOWER(recipient) = LOWER(?))
		ORDER BY id DESC LIMIT 60
	`, userA, userB, userB, userA)
	if err != nil {
		return []PrivateMsg{}
	}
	defer rows.Close()
	var list []PrivateMsg
	for rows.Next() {
		var m PrivateMsg
		if err := rows.Scan(&m.ID, &m.Sender, &m.Recipient, &m.Text, &m.CreatedAt); err == nil {
			list = append(list, m)
		}
	}
	for i, j := 0, len(list)-1; i < j; i, j = i+1, j-1 {
		list[i], list[j] = list[j], list[i]
	}
	if list == nil {
		return []PrivateMsg{}
	}
	return list
}

func (h *Hub) getUserStatus(username string) string {
	var st string
	_ = h.db.QueryRow(`SELECT COALESCE(status_text,'') FROM user_profiles WHERE LOWER(username) = LOWER(?)`, username).Scan(&st)
	return st
}


func (h *Hub) ensureMemberLifetime(username string) {
	u := cleanUsername(username)
	if u == "" {
		return
	}
	var exists int
	_ = h.db.QueryRow(`SELECT COUNT(*) FROM member_lifetime WHERE LOWER(username) = LOWER(?)`, u).Scan(&exists)
	if exists > 0 {
		return
	}
	var firstMs int64
	_ = h.db.QueryRow(`SELECT COALESCE(MIN(created_at), 0) FROM login_logs WHERE LOWER(username) = LOWER(?)`, u).Scan(&firstMs)
	if firstMs <= 0 {
		firstMs = time.Now().UnixMilli()
	}
	_, _ = h.db.Exec(`INSERT OR IGNORE INTO member_lifetime (username, first_seen_at) VALUES (?, ?)`, u, firstMs)
}

func formatMemberTenure(firstSeenMs int64) string {
	if firstSeenMs <= 0 {
		return "Nou"
	}
	elapsed := time.Since(time.UnixMilli(firstSeenMs))
	if elapsed < 0 {
		elapsed = 0
	}
	totalDays := int(elapsed.Hours() / 24)
	if totalDays == 0 {
		hrs := int(elapsed.Hours())
		if hrs < 1 {
			return "<1 zi"
		}
		return fmt.Sprintf("%d ore", hrs)
	}
	years := totalDays / 365
	rem := totalDays % 365
	months := rem / 30
	days := rem % 30
	var parts []string
	if years > 0 {
		if years == 1 {
			parts = append(parts, "1 an")
		} else {
			parts = append(parts, fmt.Sprintf("%d ani", years))
		}
	}
	if months > 0 {
		if months == 1 {
			parts = append(parts, "1 lună")
		} else {
			parts = append(parts, fmt.Sprintf("%d luni", months))
		}
	}
	if days > 0 || len(parts) == 0 {
		if days == 1 {
			parts = append(parts, "1 zi")
		} else {
			parts = append(parts, fmt.Sprintf("%d zile", days))
		}
	}
	return strings.Join(parts, " ")
}

func (h *Hub) computeMemberBadge(username string) (string, string, int64, bool) {
	u := cleanUsername(username)
	if u == "" {
		return "", "", 0, false
	}
	h.ensureMemberLifetime(u)
	var firstSeen int64
	_ = h.db.QueryRow(`SELECT first_seen_at FROM member_lifetime WHERE LOWER(username) = LOWER(?)`, u).Scan(&firstSeen)
	tenure := formatMemberTenure(firstSeen)

	curKey, _, prevKey, _ := currentAndPrevWeek()
	var curSec, curMsg, curReq int64
	_ = h.db.QueryRow(`SELECT COALESCE(online_seconds,0), COALESCE(messages_count,0), COALESCE(requests_count,0) FROM weekly_stats WHERE week_key = ? AND LOWER(username) = LOWER(?)`, curKey, u).Scan(&curSec, &curMsg, &curReq)
	var prevSec, prevMsg, prevReq int64
	_ = h.db.QueryRow(`SELECT COALESCE(online_seconds,0), COALESCE(messages_count,0), COALESCE(requests_count,0) FROM weekly_stats WHERE week_key = ? AND LOWER(username) = LOWER(?)`, prevKey, u).Scan(&prevSec, &prevMsg, &prevReq)

	// Activitatea reală în chat (mesaje & dedicații) are greutate mult mai mare decât simpla prezență (AFK / ascultare pasivă).
	// Se actualizează dinamic în fiecare săptămână.
	activePts := curMsg*10 + curReq*15 + prevMsg*4 + prevReq*6
	rawTimePts := (curSec / 600) + (prevSec / 1200)

	var timePts int64
	if activePts == 0 {
		timePts = rawTimePts
		if timePts > 15 {
			timePts = 15
		}
	} else {
		capTime := activePts/3 + 10
		timePts = rawTimePts
		if timePts > capTime {
			timePts = capTime
		}
	}

	score := activePts + timePts
	var badge string
	switch {
	case score >= 350:
		badge = "🌟 Sufletul Chatului"
	case score >= 180:
		badge = "🔥 Super Activ"
	case score >= 80:
		badge = "⚡ Activ"
	case score >= 30:
		badge = "💬 Sociabil"
	case curSec >= 3600 || prevSec >= 3600:
		badge = "🎧 Ascultător Pasiv"
	default:
		badge = "🌱 Nou"
	}

	var bDay, bMonth int
	_ = h.db.QueryRow(`SELECT COALESCE(birth_day,0), COALESCE(birth_month,0) FROM user_profiles WHERE LOWER(username) = LOWER(?)`, u).Scan(&bDay, &bMonth)
	now := time.Now()
	isBday := (bDay > 0 && bMonth > 0 && bDay == now.Day() && bMonth == int(now.Month()))

	return tenure, badge, score, isBday
}


func (h *Hub) computeMemberAchievements(username string) []string {
	u := cleanUsername(username)
	if u == "" {
		return nil
	}
	h.ensureMemberLifetime(u)
	var totSec, totMsg, totDed, totTriv int64
	_ = h.db.QueryRow(`
		SELECT COALESCE(total_online_seconds,0), COALESCE(total_messages,0), COALESCE(total_dedications,0), COALESCE(trivia_wins,0)
		FROM member_lifetime WHERE LOWER(username) = LOWER(?)
	`, u).Scan(&totSec, &totMsg, &totDed, &totTriv)

	var out []string
	// Mesaje cumulate
	switch {
	case totMsg >= 1000:
		out = append(out, "👑 1000+ Mesaje")
	case totMsg >= 500:
		out = append(out, "🔥 500+ Mesaje")
	case totMsg >= 100:
		out = append(out, "🔥 100 Mesaje")
	}
	// Ore online cumulate
	totHours := totSec / 3600
	switch {
	case totHours >= 200:
		out = append(out, "🎧 200+ Ore Online")
	case totHours >= 50:
		out = append(out, "🎧 50 Ore Online")
	case totHours >= 10:
		out = append(out, "🎧 10 Ore Online")
	}
	// Dedicații cumulate
	switch {
	case totDed >= 50:
		out = append(out, "🎵 50+ Dedicații")
	case totDed >= 10:
		out = append(out, "🎵 10 Dedicații")
	}
	// Trivia câștigate
	switch {
	case totTriv >= 10:
		out = append(out, "🏆 Legendă Trivia")
	case totTriv >= 3:
		out = append(out, "🎯 Campion Trivia")
	case totTriv >= 1:
		out = append(out, "🎯 Câștigător Trivia")
	}
	return out
}

func (h *Hub) getMessageReactions(msgID int64) map[string]int {
	rows, err := h.db.Query(`SELECT emoji, COUNT(*) FROM message_reactions WHERE message_id = ? GROUP BY emoji`, msgID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	out := make(map[string]int)
	for rows.Next() {
		var em string
		var cnt int
		if err := rows.Scan(&em, &cnt); err == nil && cnt > 0 {
			out[em] = cnt
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (h *Hub) getStaffMacros() []StaffMacro {
	rows, err := h.db.Query(`SELECT id, command, text, COALESCE(created_by,'') FROM staff_macros ORDER BY command ASC`)
	if err != nil {
		return []StaffMacro{}
	}
	defer rows.Close()
	var list []StaffMacro
	for rows.Next() {
		var m StaffMacro
		if err := rows.Scan(&m.ID, &m.Command, &m.Text, &m.CreatedBy); err == nil {
			list = append(list, m)
		}
	}
	if list == nil {
		return []StaffMacro{}
	}
	return list
}

func (h *Hub) handleVoiceUpload(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	h.mu.RLock()
	vOn := h.voiceEnabled
	h.mu.RUnlock()
	if !vOn {
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Mesajele vocale sunt dezactivate temporar de Staff."})
		return
	}
	sender := cleanUsername(r.Header.Get("X-Sender"))
	roomID, _ := strconv.ParseInt(strings.TrimSpace(r.Header.Get("X-Room-Id")), 10, 64)
	if roomID <= 0 {
		roomID = 1
	}
	c := h.findClientByUsername(sender)
	if c == nil {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Trebuie să fii conectat în chat."})
		return
	}
	h.mu.RLock()
	locked := h.lockdownRooms[roomID]
	muteExp := h.mutedUntil[strings.ToLower(c.username)]
	h.mu.RUnlock()
	if locked && !isStaff(c.role) {
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Camera este în mod Lockdown."})
		return
	}
	if muteExp > time.Now().UnixMilli() && !isAdminOrAbove(c.role) {
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Ești pe mute."})
		return
	}
	if err := r.ParseMultipartForm(3 << 20); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Fișier audio prea mare (max 2 MB / 15 sec)."})
		return
	}
	file, _, err := r.FormFile("voice")
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Lipsă înregistrare audio."})
		return
	}
	defer file.Close()

	fname := fmt.Sprintf("v_%d_%s.webm", time.Now().UnixNano(), sanitizeAvatarKey(c.username))
	outPath := filepath.Join(h.voiceDir, fname)
	out, err := os.Create(outPath)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Nu pot salva fișierul audio."})
		return
	}
	_, copyErr := io.Copy(out, io.LimitReader(file, 2<<20))
	_ = out.Close()
	if copyErr != nil {
		_ = os.Remove(outPath)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	nowMs := time.Now().UnixMilli()
	res, err := h.db.Exec(`
		INSERT INTO messages (room_id, username, role, text, ip_address, reply_to_id, reply_user, reply_text, has_bad_word, bad_words, created_at, deleted, deleted_by, voice_file)
		VALUES (?, ?, ?, '🎙️ Mesaj vocal', ?, 0, '', '', 0, '', ?, 0, '', ?)
	`, roomID, c.username, c.role, c.ip, nowMs, fname)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	msgID, _ := res.LastInsertId()
	h.addWeeklyStat(c.username, 0, 1, 0)
	winnersMap := h.getPriorityWinnersMap()
	rk := winnersMap[strings.ToLower(c.username)]
	tenure, badge, _, isBday := h.computeMemberBadge(c.username)

	msgObj := ChatMessage{
		ID:              msgID,
		RoomID:          roomID,
		Username:        c.username,
		Role:            c.role,
		Text:            "🎙️ Mesaj vocal",
		VoiceFile:       fname,
		CreatedAt:       nowMs,
		TopRank:         rk,
		TopLabel:        topRankBadgeLabel(rk),
		CanManageAdmins: h.canUserManageAdmins(c.username, c.role) && c.role != "founder",
		MemberTenure:    tenure,
		ActivityBadge:   badge,
		IsBirthday:      isBday,
		Achievements:    h.computeMemberAchievements(c.username),
	}
	h.broadcastToRoom(roomID, "message", msgObj)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "file": fname})
}

func (h *Hub) handleVoiceFile(w http.ResponseWriter, r *http.Request) {
	f := filepath.Base(strings.TrimSpace(r.URL.Query().Get("f")))
	if f == "" || f == "." || f == "/" {
		http.NotFound(w, r)
		return
	}
	p := filepath.Join(h.voiceDir, f)
	if _, err := os.Stat(p); err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "audio/webm")
	http.ServeFile(w, r, p)
}

func (h *Hub) trafficStatsWorker() {
	recordSample := func() {
		h.mu.RLock()
		cnt := 0
		for c := range h.clients {
			if c.username != "" {
				cnt++
			}
		}
		h.mu.RUnlock()
		now := time.Now()
		_, _ = h.db.Exec(`INSERT INTO traffic_samples (day_name, hour_num, online_count, created_at) VALUES (?, ?, ?, ?)`,
			romanDayName(now), now.Hour(), cnt, now.UnixMilli())
	}
	recordSample()
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		recordSample()
	}
}

func (h *Hub) handleTrafficPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = trafficHTMLTemplate.Execute(w, nil)
}

func (h *Hub) handleTrafficData(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	secret := strings.TrimSpace(r.Header.Get("X-Admin-Secret"))
	if secret == "" {
		secret = strings.TrimSpace(r.URL.Query().Get("secret"))
	}
	if !isAdminOrAbove(h.resolveRole(secret)) {
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Acces permis doar Fondatorului și Adminilor."})
		return
	}

	type hourRow struct {
		Hour    int     `json:"hour"`
		Avg     float64 `json:"avg"`
		Peak    int     `json:"peak"`
		Samples int     `json:"samples"`
	}
	hours := make([]hourRow, 24)
	for i := 0; i < 24; i++ {
		hours[i].Hour = i
	}
	if rows, err := h.db.Query(`SELECT hour_num, AVG(online_count), MAX(online_count), COUNT(*) FROM traffic_samples GROUP BY hour_num`); err == nil {
		defer rows.Close()
		for rows.Next() {
			var hr, pk, smp int
			var avg float64
			if err := rows.Scan(&hr, &avg, &pk, &smp); err == nil && hr >= 0 && hr < 24 {
				hours[hr] = hourRow{Hour: hr, Avg: avg, Peak: pk, Samples: smp}
			}
		}
	}

	type dayRow struct {
		Day     string  `json:"day"`
		Avg     float64 `json:"avg"`
		Peak    int     `json:"peak"`
		Samples int     `json:"samples"`
	}
	dayOrder := []string{"Luni", "Marți", "Miercuri", "Joi", "Vineri", "Sâmbătă", "Duminică"}
	dayMap := make(map[string]dayRow)
	for _, d := range dayOrder {
		dayMap[d] = dayRow{Day: d}
	}
	if rows, err := h.db.Query(`SELECT day_name, AVG(online_count), MAX(online_count), COUNT(*) FROM traffic_samples GROUP BY day_name`); err == nil {
		defer rows.Close()
		for rows.Next() {
			var dn string
			var avg float64
			var pk, smp int
			if err := rows.Scan(&dn, &avg, &pk, &smp); err == nil {
				dayMap[dn] = dayRow{Day: dn, Avg: avg, Peak: pk, Samples: smp}
			}
		}
	}
	days := make([]dayRow, 0, len(dayOrder))
	for _, d := range dayOrder {
		days = append(days, dayMap[d])
	}

	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":    true,
		"hours": hours,
		"days":  days,
	})
}


func (h *Hub) getSongVoteDetails(weekKey string) []SongVoteDetail {
	var rows *sql.Rows
	var err error
	if strings.TrimSpace(weekKey) != "" {
		rows, err = h.db.Query(`
			SELECT username, song_title, vote, created_at
			FROM song_votes
			WHERE week_key = ?
			ORDER BY created_at DESC LIMIT 500
		`, weekKey)
	} else {
		rows, err = h.db.Query(`
			SELECT username, song_title, vote, created_at
			FROM song_votes
			ORDER BY created_at DESC LIMIT 500
		`)
	}
	if err != nil {
		return []SongVoteDetail{}
	}
	defer rows.Close()
	var list []SongVoteDetail
	for rows.Next() {
		var d SongVoteDetail
		if err := rows.Scan(&d.Username, &d.Song, &d.Vote, &d.CreatedAt); err == nil {
			if d.Vote == 1 {
				d.VoteLabel = "👍 Îmi place"
			} else {
				d.VoteLabel = "👎 Nu-mi place"
			}
			list = append(list, d)
		}
	}
	if list == nil {
		return []SongVoteDetail{}
	}
	return list
}

func (h *Hub) writeMusicPrefsWeeklyCSVs(weekKey string) (string, error) {
	if strings.TrimSpace(weekKey) == "" {
		weekKey, _, _, _ = currentAndPrevWeek()
	}
	if err := os.MkdirAll(h.musicPrefsDir, 0755); err != nil {
		return "", err
	}

	// 1. CSV Top Piese Votate + Detalii per Ascultător
	votedPath := filepath.Join(h.musicPrefsDir, fmt.Sprintf("top_piese_votate_saptamana_%s.csv", weekKey))
	vf, err := os.Create(votedPath)
	if err != nil {
		return "", err
	}
	_, _ = vf.Write([]byte{0xEF, 0xBB, 0xBF})
	vw := csv.NewWriter(vf)
	_ = vw.Write([]string{"Sectiune", "Nume_Ascultator", "Piesa_Votata", "Vot_Sau_Likes", "Dislikes", "Data_Ora"})
	for _, s := range h.getWeeklyTopSongs() {
		_ = vw.Write([]string{"TOP PIESE", "TOTAL", s.Song, strconv.Itoa(s.Likes), strconv.Itoa(s.Dislikes), weekKey})
	}
	for _, d := range h.getSongVoteDetails(weekKey) {
		_ = vw.Write([]string{"VOT ASCULTATOR", d.Username, d.Song, d.VoteLabel, "", time.UnixMilli(d.CreatedAt).Format("02.01.2006 15:04")})
	}
	vw.Flush()
	_ = vf.Close()

	// 2. CSV Preferințe & Piese Cerute (Dedicații) per Ascultător
	prefsPath := filepath.Join(h.musicPrefsDir, fmt.Sprintf("preferinte_si_piese_cerute_saptamana_%s.csv", weekKey))
	pf, err := os.Create(prefsPath)
	if err != nil {
		return "", err
	}
	_, _ = pf.Write([]byte{0xEF, 0xBB, 0xBF})
	pw := csv.NewWriter(pf)
	_ = pw.Write([]string{"Tip", "Nume_Ascultator", "Piesa_Sau_Preferinta", "Destinatar_Detalii", "Data_Ora"})
	for _, p := range h.getPreferences(500) {
		_ = pw.Write([]string{"Preferinta", p.Username, p.Preference, "", time.UnixMilli(p.CreatedAt).Format("02.01.2006 15:04")})
	}
	for _, d := range h.getDedications(500) {
		det := d.Note
		if d.Recipient != "" {
			if det != "" {
				det = "Pentru: " + d.Recipient + " | " + det
			} else {
				det = "Pentru: " + d.Recipient
			}
		}
		_ = pw.Write([]string{"Piesa Ceruta / Dedicatie", d.Sender, d.Song, det, time.UnixMilli(d.CreatedAt).Format("02.01.2006 15:04")})
	}
	pw.Flush()
	_ = pf.Close()

	return h.musicPrefsDir, nil
}

func (h *Hub) musicPrefsExportWorker() {
	runOnce := func() {
		curKey, _, prevKey, _ := currentAndPrevWeek()
		_, _ = h.writeMusicPrefsWeeklyCSVs(curKey)
		_, _ = h.writeMusicPrefsWeeklyCSVs(prevKey)
	}
	runOnce()
	ticker := time.NewTicker(6 * time.Hour)
	defer ticker.Stop()
	for range ticker.C {
		runOnce()
	}
}

func (h *Hub) handleVotedSongsPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = votedSongsHTMLTemplate.Execute(w, nil)
}

func (h *Hub) handlePrefsWindowPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = prefsWindowHTMLTemplate.Execute(w, nil)
}

func (h *Hub) handleMusicPrefsData(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	curKey, curRange, _, _ := currentAndPrevWeek()
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":           true,
		"weekKey":      curKey,
		"weekRange":    curRange,
		"exportFolder": "melodii votate si preferinte",
		"topSongs":     h.getWeeklyTopSongs(),
		"voteDetails":  h.getSongVoteDetails(""),
		"preferences":  h.getPreferences(300),
		"dedications":  h.getDedications(300),
	})
}

func (h *Hub) handleMusicPrefsCSV(w http.ResponseWriter, r *http.Request) {
	kind := strings.TrimSpace(r.URL.Query().Get("kind"))
	curKey, _, _, _ := currentAndPrevWeek()
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	if kind == "prefs" {
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", fmt.Sprintf("preferinte_si_piese_cerute_%s.csv", curKey)))
		_, _ = w.Write([]byte{0xEF, 0xBB, 0xBF})
		cw := csv.NewWriter(w)
		_ = cw.Write([]string{"Tip", "Nume_Ascultator", "Piesa_Sau_Preferinta", "Destinatar_Detalii", "Data_Ora"})
		for _, p := range h.getPreferences(500) {
			_ = cw.Write([]string{"Preferinta", p.Username, p.Preference, "", time.UnixMilli(p.CreatedAt).Format("02.01.2006 15:04")})
		}
		for _, d := range h.getDedications(500) {
			det := d.Note
			if d.Recipient != "" {
				if det != "" {
					det = "Pentru: " + d.Recipient + " | " + det
				} else {
					det = "Pentru: " + d.Recipient
				}
			}
			_ = cw.Write([]string{"Piesa Ceruta / Dedicatie", d.Sender, d.Song, det, time.UnixMilli(d.CreatedAt).Format("02.01.2006 15:04")})
		}
		cw.Flush()
		return
	}
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", fmt.Sprintf("top_piese_votate_%s.csv", curKey)))
	_, _ = w.Write([]byte{0xEF, 0xBB, 0xBF})
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"Sectiune", "Nume_Ascultator", "Piesa_Votata", "Vot_Sau_Likes", "Dislikes", "Data_Ora"})
	for _, s := range h.getWeeklyTopSongs() {
		_ = cw.Write([]string{"TOP PIESE", "TOTAL", s.Song, strconv.Itoa(s.Likes), strconv.Itoa(s.Dislikes), curKey})
	}
	for _, d := range h.getSongVoteDetails("") {
		_ = cw.Write([]string{"VOT ASCULTATOR", d.Username, d.Song, d.VoteLabel, "", time.UnixMilli(d.CreatedAt).Format("02.01.2006 15:04")})
	}
	cw.Flush()
}

func (h *Hub) handleMusicPrefsExportNow(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	curKey, _, _, _ := currentAndPrevWeek()
	dir, err := h.writeMusicPrefsWeeklyCSVs(curKey)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "folder": dir})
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
		"bgState":           h.getBgState(),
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
		if isStaff(c.role) {
			select {
			case c.send <- payload:
			default:
			}
		}
	}
}

func (h *Hub) broadcastToAdmins(eventType string, data any) {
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
		if isAdminOrAbove(c.role) {
			select {
			case c.send <- payload:
			default:
			}
		}
	}
}

func (h *Hub) broadcastLeaderboard() {
	staffLB := h.buildLeaderboard(true)
	userLB := h.buildLeaderboard(false)
	h.mu.RLock()
	list := make([]*Client, 0, len(h.clients))
	for c := range h.clients {
		if c.username != "" {
			list = append(list, c)
		}
	}
	h.mu.RUnlock()
	for _, c := range list {
		if isStaff(c.role) {
			c.sendEvent("leaderboard_update", staffLB)
		} else {
			c.sendEvent("leaderboard_update", userLB)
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

	winners := h.getPriorityWinnersMap()
	pendingMap := h.getPendingReqUsersMap()
	users := make([]UserInfo, 0, len(rawClients))
	for _, c := range rawClients {
		h.mu.RLock()
		alertExp := h.badWordAlert[strings.ToLower(c.username)]
		h.mu.RUnlock()
		rk := winners[strings.ToLower(c.username)]
		tenure, actBadge, actScore, isBday := h.computeMemberBadge(c.username)
		users = append(users, UserInfo{
			ID:              c.id,
			Username:        c.username,
			Role:            c.role,
			RoomID:          c.roomID,
			BadAlert:        alertExp > nowMs,
			BadCount:        h.getUserBadCount(c.username),
			SessionAt:       c.joinedAt,
			TopRank:         rk,
			TopLabel:        topRankBadgeLabel(rk),
			HasPendingReq:   pendingMap[strings.ToLower(c.username)],
			CanManageAdmins: h.canUserManageAdmins(c.username, c.role) && c.role != "founder",
			MemberTenure:    tenure,
			ActivityBadge:   actBadge,
			ActivityScore:   actScore,
			IsBirthday:      isBday,
			Achievements:    h.computeMemberAchievements(c.username),
		})
	}
	sort.SliceStable(users, func(i, j int) bool {
		ri, rj := users[i].TopRank, users[j].TopRank
		if ri > 0 && rj == 0 {
			return true
		}
		if ri == 0 && rj > 0 {
			return false
		}
		if ri > 0 && rj > 0 && ri != rj {
			return ri < rj
		}
		return strings.ToLower(users[i].Username) < strings.ToLower(users[j].Username)
	})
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
		h.flushClientOnlineTime(c)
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
			name := h.cleanUsernameForUser(p.Username)
			if !h.isSpecialCharException(name) {
				name = cleanUsername(name)
			}
			if len([]rune(name)) < 2 {
				c.sendEvent("auth_error", map[string]string{"message": "Numele trebuie să aibă cel puțin 2 caractere."})
				continue
			}
			role := h.resolveRole(p.StaffSecret)
			// Adminii nu pot fi blocați
			if !isAdminOrAbove(role) {
				if banned, info := h.isBanned(name, c.ip); banned {
					c.sendEvent("auth_error", map[string]string{"message": "Acces restricționat (BLOCAT): " + info})
					continue
				}
			}
			h.mu.RLock()
			arUntil := h.antiRaidUntil
			h.mu.RUnlock()
			if arUntil > time.Now().UnixMilli() && !isStaff(role) {
				var knownIP int
				_ = h.db.QueryRow(`SELECT COUNT(*) FROM login_logs WHERE ip_address = ?`, c.ip).Scan(&knownIP)
				if knownIP == 0 {
					c.sendEvent("auth_error", map[string]string{"message": "🛡️ Modul Anti-Raid este activ: conexiunile noi de pe IP-uri necunoscute sunt blocate temporar."})
					continue
				}
			}
			if existing := h.findClientByUsername(name); existing != nil && existing.id != c.id {
				if existing.ip == c.ip {
					// Reconectare după refresh de pe același dispozitiv/IP
					_ = existing.conn.Close()
				} else {
					c.sendEvent("auth_error", map[string]string{"message": "Acest nume este deja activ în chat."})
					continue
				}
			}

			now := time.Now()
			c.username = name
			c.role = h.effectiveUserRole(name, role)
			c.roomID = 1
			c.joinedAt = now.UnixMilli()
			c.lastTimeFlush = c.joinedAt
			h.addWeeklyStat(c.username, 1, 0, 0)

			h.recordLogin(c.username, c.role, c.ip, now)

			rooms := h.getRoomsForRole(c.role)
			if len(rooms) > 0 {
				c.roomID = rooms[0].ID
			}

			h.mu.RLock()
			np := h.nowPlaying
			pin := h.pinnedMsg
			autoSec := h.autoTrackSec
			autoFP := h.autoTrackFP
			hist := append([]string(nil), h.songHistory...)
			h.mu.RUnlock()

			canUp, canDown := h.getUserVaultPerms(c.username, c.role)
			canTrUp, canTrDown := h.getUserTransferPerms(c.username, c.role)

			payload := map[string]any{
				"rooms":           rooms,
				"currentRoomId":   c.roomID,
				"messages":        h.recentRoomMessages(c.roomID, 0, 80),
				"me":              UserInfo{ID: c.id, Username: c.username, Role: c.role, RoomID: c.roomID, SessionAt: c.joinedAt, CanManageAdmins: h.canUserManageAdmins(c.username, c.role)},
				"slowModeSeconds": h.getSlowMode(),
				"hasCustomBg":     h.isBgEnabled() && h.findCustomBgFile() != "",
				"bgState":         h.getBgState(),
				"nowPlaying":      np,
				"pinnedMsg":       pin,
				"songHistory":     hist,
				"autoTrackSec":    autoSec,
				"autoTrackFile":   autoFP,
				"dedications":     h.getDedications(60),
				"customLinks":     h.getCustomLinks(),
				"symbols":         h.getSymbols(),
				"badWords":        h.getBadWordsList(),
				"badWordHits":     h.getBadWordHits(100),
				"transferHistory": []TransferEntry{},
				"diskUsage":       map[string]int64{},
				"myVaultPerms":    map[string]bool{"canUpload": canUp, "canDownload": canDown, "canTransferUpload": canTrUp, "canTransferDownload": canTrDown},
				"leaderboard":     h.buildLeaderboard(isStaff(c.role)),
				"staffDirectory":  h.getStaffDirectory(),
				"reviews":         h.getReviews(),
				"songVotes":       h.getCurrentSongVotes(),
				"topSongs":        h.getWeeklyTopSongs(),
				"activePoll":      h.getActivePoll(),
				"schedule":        h.getRadioSchedule(),
				"djOnAir":         h.djOnAir,
				"antiLink":        h.antiLink,
				"antiCaps":        h.antiCaps,
				"roomLocked":      h.lockdownRooms[c.roomID],
				"activeTrivia":    h.activeTrivia,
				"ignoredUsers":    h.getUserIgnoredList(c.username),
				"myStatus":        h.getUserStatus(c.username),
				"voiceEnabled":    h.voiceEnabled,
				"antiRaidUntil":   h.antiRaidUntil,
				"activeGiveaway":  h.activeGiveaway,
			}
			h.mu.RLock()
			myMuteExp := h.mutedUntil[strings.ToLower(c.username)]
			h.mu.RUnlock()
			if myMuteExp > now.UnixMilli() && !isAdminOrAbove(c.role) {
				payload["myMute"] = map[string]any{"muted": true, "expiresAt": myMuteExp}
			}
			if isStaff(c.role) {
				payload["transferHistory"] = h.getTransferHistory()
				payload["diskUsage"] = h.getDiskUsage()
				payload["preferences"] = h.getPreferences(100)
				payload["bans"] = h.getActiveBans()
				payload["mutes"] = h.getActiveMutes()
				payload["userPermissions"] = h.getAllUserPermissions()
				payload["accessRequests"] = h.getAccessRequests()
				payload["staffContacts"] = h.getStaffContacts()
				payload["userReports"] = h.getUserReports()
				payload["staffMacros"] = h.getStaffMacros()
			}
			if isAdminOrAbove(c.role) || h.canUserManageAdmins(c.username, c.role) {
				payload["staffKeys"] = h.getStaffListSanitized(c.role == "founder")
			}
			if isAdminOrAbove(c.role) {
				payload["loginLogs"] = h.getLoginLogs(1000)
			}
			if c.role == "founder" {
				payload["adminManagers"] = h.getAdminManagersList()
				payload["radioBots"] = h.getRadioBots()
			}

			c.sendEvent("history", payload)
			h.broadcastUsers()
			h.broadcastToRoom(c.roomID, "system_notice", map[string]any{
				"room_id": c.roomID,
				"text":    c.username + " a intrat în chatul Haimana Radio.",
			})
			_, _, _, isMyBday := h.computeMemberBadge(c.username)
			if isMyBday {
				todayKey := now.Format("2006-01-02")
				var lastWish string
				_ = h.db.QueryRow(`SELECT COALESCE(last_birthday_wish,'') FROM member_lifetime WHERE LOWER(username) = LOWER(?)`, c.username).Scan(&lastWish)
				if lastWish != todayKey {
					_, _ = h.db.Exec(`UPDATE member_lifetime SET last_birthday_wish = ? WHERE LOWER(username) = LOWER(?)`, todayKey, c.username)
					h.broadcastToRoom(1, "system_notice", map[string]any{
						"room_id": 1,
						"text":    "🎂 LA MULȚI ANI, " + c.username + "! Echipa Haimana Radio și toată comunitatea îți urează sănătate, bucurii și muzică bună! 🎉",
					})
				}
			}

		case "mark_dedication_read":
			if !isStaff(c.role) {
				continue
			}
			var p struct {
				ID int64 `json:"id"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			if p.ID <= 0 {
				continue
			}
			var sender, song string
			if err := h.db.QueryRow(`SELECT sender, song FROM dedications WHERE id = ?`, p.ID).Scan(&sender, &song); err == nil {
				_, _ = h.db.Exec(`UPDATE dedications SET is_read = 1, read_by = ? WHERE id = ?`, c.username, p.ID)
				h.broadcast("dedications_update", h.getDedications(60))
				if tc := h.findClientByUsername(sender); tc != nil {
					tc.sendEvent("dedication_read_alert", map[string]string{
						"song":   song,
						"readBy": c.username,
					})
				}
			}

		case "set_my_birthday":
			if c.username == "" {
				continue
			}
			var p struct {
				Day   int `json:"day"`
				Month int `json:"month"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			if p.Day < 0 || p.Day > 31 || p.Month < 0 || p.Month > 12 {
				continue
			}
			_, _ = h.db.Exec(`
				INSERT INTO user_profiles (username, status_text, updated_at, birth_day, birth_month)
				VALUES (?, '', ?, ?, ?)
				ON CONFLICT(username) DO UPDATE SET birth_day = excluded.birth_day, birth_month = excluded.birth_month, updated_at = excluded.updated_at
			`, c.username, time.Now().UnixMilli(), p.Day, p.Month)
			h.broadcastUsers()

		case "toggle_reaction":
			if c.username == "" {
				continue
			}
			var p struct {
				MessageID int64  `json:"messageId"`
				Emoji     string `json:"emoji"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			if p.MessageID <= 0 || (p.Emoji != "❤️" && p.Emoji != "😂" && p.Emoji != "🔥" && p.Emoji != "👏") {
				continue
			}
			var cnt int
			_ = h.db.QueryRow(`SELECT COUNT(*) FROM message_reactions WHERE message_id = ? AND LOWER(username) = LOWER(?) AND emoji = ?`, p.MessageID, c.username, p.Emoji).Scan(&cnt)
			if cnt > 0 {
				_, _ = h.db.Exec(`DELETE FROM message_reactions WHERE message_id = ? AND LOWER(username) = LOWER(?) AND emoji = ?`, p.MessageID, c.username, p.Emoji)
			} else {
				_, _ = h.db.Exec(`INSERT OR IGNORE INTO message_reactions (message_id, username, emoji) VALUES (?, ?, ?)`, p.MessageID, c.username, p.Emoji)
			}
			var rmID int64
			_ = h.db.QueryRow(`SELECT room_id FROM messages WHERE id = ?`, p.MessageID).Scan(&rmID)
			if rmID <= 0 {
				rmID = c.roomID
			}
			h.broadcastToRoom(rmID, "reactions_update", map[string]any{
				"messageId": p.MessageID,
				"reactions": h.getMessageReactions(p.MessageID),
			})

		case "start_giveaway":
			if !isStaff(c.role) {
				continue
			}
			var p struct {
				Title string `json:"title"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			title := cleanText(p.Title)
			if title == "" {
				title = "Premiu Surpriză Haimana Radio"
			}
			gw := &ActiveGiveaway{Active: true, Title: title, CreatedBy: c.username, Participants: []string{}, CreatedAt: time.Now().UnixMilli()}
			h.mu.Lock()
			h.activeGiveaway = gw
			h.mu.Unlock()
			h.recordStaffAction(c.username, c.role, "start_giveaway", title, "Tombolă Live")
			h.broadcast("giveaway_update", gw)
			h.broadcastToRoom(1, "system_notice", map[string]any{"room_id": 1, "text": "🎁 TOMBOLĂ LIVE pornită de " + c.username + ": " + title + " — Apasă „🎟️ Participă” din banner!"})

		case "join_giveaway":
			if c.username == "" {
				continue
			}
			h.mu.Lock()
			gw := h.activeGiveaway
			if gw != nil && gw.Active && gw.Winner == "" {
				found := false
				for _, u := range gw.Participants {
					if strings.EqualFold(u, c.username) {
						found = true
						break
					}
				}
				if !found {
					gw.Participants = append(gw.Participants, c.username)
				}
			}
			h.mu.Unlock()
			if gw != nil {
				h.broadcast("giveaway_update", gw)
			}

		case "draw_giveaway":
			if !isStaff(c.role) {
				continue
			}
			h.mu.Lock()
			gw := h.activeGiveaway
			var winner string
			if gw != nil && gw.Active && len(gw.Participants) > 0 {
				winner = gw.Participants[rand.Intn(len(gw.Participants))]
				gw.Winner = winner
			}
			h.mu.Unlock()
			if winner == "" {
				c.sendEvent("chat_error", map[string]string{"message": "Nu există participanți înscriși la tombolă."})
				continue
			}
			h.broadcast("giveaway_update", gw)
			h.broadcastToRoom(1, "system_notice", map[string]any{
				"room_id": 1,
				"text":    "🎉 CÂȘTIGĂTORUL TOMBOLEI („" + gw.Title + "”) este: 🏆 " + winner + "! Felicitări!",
			})

		case "close_giveaway":
			if !isStaff(c.role) {
				continue
			}
			h.mu.Lock()
			h.activeGiveaway = nil
			h.mu.Unlock()
			h.broadcast("giveaway_update", nil)

		case "add_special_exception":
			if !isStaff(c.role) {
				c.sendEvent("chat_error", map[string]string{"message": "Doar Staff-ul poate adăuga excepții de caractere speciale."})
				continue
			}
			var p struct {
				Username string `json:"username"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			u := h.cleanUsernameForUser(p.Username)
			if len([]rune(u)) < 2 {
				continue
			}
			_, _ = h.db.Exec(`INSERT OR REPLACE INTO special_char_exceptions (username_norm, username, added_by, created_at) VALUES (?, ?, ?, ?)`,
				strings.ToLower(u), u, c.username, time.Now().UnixMilli())
			h.recordStaffAction(c.username, c.role, "special_char_add", u, "Excepție caractere speciale")
			h.broadcastToStaff("special_exceptions_update", h.getSpecialCharExceptions())

		case "remove_special_exception":
			if !isStaff(c.role) {
				continue
			}
			var p struct {
				Username string `json:"username"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			norm := strings.ToLower(strings.TrimSpace(p.Username))
			if norm != "" {
				_, _ = h.db.Exec(`DELETE FROM special_char_exceptions WHERE username_norm = ?`, norm)
				h.recordStaffAction(c.username, c.role, "special_char_remove", p.Username, "Eliminat excepție caractere speciale")
				h.broadcastToStaff("special_exceptions_update", h.getSpecialCharExceptions())
			}

		case "add_macro":
			if c.role != "founder" {
				c.sendEvent("chat_error", map[string]string{"message": "Doar Fondatorul poate adăuga macro-uri Staff."})
				continue
			}
			var p struct {
				Command string `json:"command"`
				Text    string `json:"text"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			cmd := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(p.Command), "/"))
			txt := cleanText(p.Text)
			if cmd == "" || txt == "" {
				continue
			}
			_, _ = h.db.Exec(`INSERT OR REPLACE INTO staff_macros (command, text, created_by, created_at) VALUES (?, ?, ?, ?)`, cmd, txt, c.username, time.Now().UnixMilli())
			h.broadcastToStaff("macros_update", h.getStaffMacros())

		case "delete_macro":
			if c.role != "founder" {
				continue
			}
			var p struct {
				ID int64 `json:"id"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			_, _ = h.db.Exec(`DELETE FROM staff_macros WHERE id = ?`, p.ID)
			h.broadcastToStaff("macros_update", h.getStaffMacros())

		case "use_macro":
			if !isStaff(c.role) {
				continue
			}
			var p struct {
				Command string `json:"command"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			cmd := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(p.Command), "/"))
			var mTxt string
			if err := h.db.QueryRow(`SELECT text FROM staff_macros WHERE LOWER(command) = LOWER(?)`, cmd).Scan(&mTxt); err == nil && mTxt != "" {
				h.broadcastToRoom(c.roomID, "system_notice", map[string]any{"room_id": c.roomID, "text": "📢 [" + c.username + "] " + mTxt})
			}

		case "vote_song":
			if c.username == "" {
				continue
			}
			var p struct {
				Vote int `json:"vote"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			if p.Vote != 1 && p.Vote != -1 {
				continue
			}
			h.mu.RLock()
			song := strings.TrimSpace(h.nowPlaying)
			h.mu.RUnlock()
			if song == "" {
				c.sendEvent("chat_error", map[string]string{"message": "Nu există o piesă activă în emisie."})
				continue
			}
			curKey, _, _, _ := currentAndPrevWeek()
			_, _ = h.db.Exec(`INSERT OR REPLACE INTO song_votes (week_key, song_title, username, vote, created_at) VALUES (?, ?, ?, ?, ?)`,
				curKey, song, c.username, p.Vote, time.Now().UnixMilli())
			h.broadcast("song_votes_update", map[string]any{
				"songVotes": h.getCurrentSongVotes(),
				"topSongs":  h.getWeeklyTopSongs(),
			})

		case "create_poll":
			if !isStaff(c.role) {
				c.sendEvent("chat_error", map[string]string{"message": "Doar Staff-ul poate crea sondaje live."})
				continue
			}
			var p struct {
				Question string   `json:"question"`
				Options  []string `json:"options"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			q := cleanText(p.Question)
			var opts []string
			for _, o := range p.Options {
				t := cleanText(o)
				if t != "" {
					opts = append(opts, t)
				}
			}
			if q == "" || len(opts) < 2 {
				c.sendEvent("chat_error", map[string]string{"message": "Scrie întrebarea și cel puțin 2 opțiuni."})
				continue
			}
			_, _ = h.db.Exec(`UPDATE polls SET active = 0 WHERE active = 1`)
			optB, _ := json.Marshal(opts)
			_, _ = h.db.Exec(`INSERT INTO polls (question, options_json, created_by, active, created_at) VALUES (?, ?, ?, 1, ?)`,
				q, string(optB), c.username, time.Now().UnixMilli())
			h.recordStaffAction(c.username, c.role, "create_poll", q, fmt.Sprintf("%d opțiuni", len(opts)))
			h.broadcast("poll_update", h.getActivePoll())

		case "vote_poll":
			if c.username == "" {
				continue
			}
			var p struct {
				PollID    int64 `json:"pollId"`
				OptionIdx int   `json:"optionIdx"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			if p.PollID <= 0 {
				continue
			}
			_, _ = h.db.Exec(`INSERT OR REPLACE INTO poll_votes (poll_id, username, option_idx) VALUES (?, ?, ?)`, p.PollID, c.username, p.OptionIdx)
			h.broadcast("poll_update", h.getActivePoll())

		case "close_poll":
			if !isStaff(c.role) {
				continue
			}
			_, _ = h.db.Exec(`UPDATE polls SET active = 0 WHERE active = 1`)
			h.broadcast("poll_update", nil)

		case "set_dj_on_air":
			if !isStaff(c.role) {
				continue
			}
			var p struct {
				DJ string `json:"dj"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			dj := cleanUsername(p.DJ)
			h.mu.Lock()
			h.djOnAir = dj
			h.mu.Unlock()
			_, _ = h.db.Exec(`INSERT INTO settings (key, value) VALUES ('dj_on_air', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, dj)
			h.broadcast("dj_on_air_update", map[string]string{"djOnAir": dj})

		case "add_schedule_item":
			if !isAdminOrAbove(c.role) {
				c.sendEvent("chat_error", map[string]string{"message": "Doar Fondatorul și Adminii pot edita programul."})
				continue
			}
			var p struct {
				DayName   string `json:"dayName"`
				TimeRange string `json:"timeRange"`
				ShowName  string `json:"showName"`
				DJName    string `json:"djName"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			if cleanText(p.ShowName) == "" {
				continue
			}
			_, _ = h.db.Exec(`INSERT INTO radio_schedule (day_name, time_range, show_name, dj_name, created_at) VALUES (?, ?, ?, ?, ?)`,
				cleanUsername(p.DayName), cleanUsername(p.TimeRange), cleanText(p.ShowName), cleanUsername(p.DJName), time.Now().UnixMilli())
			h.broadcast("schedule_update", h.getRadioSchedule())

		case "delete_schedule_item":
			if !isAdminOrAbove(c.role) {
				continue
			}
			var p struct {
				ID int64 `json:"id"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			if p.ID > 0 {
				_, _ = h.db.Exec(`DELETE FROM radio_schedule WHERE id = ?`, p.ID)
				h.broadcast("schedule_update", h.getRadioSchedule())
			}

		case "add_radio_bot":
			if c.role != "founder" {
				c.sendEvent("chat_error", map[string]string{"message": "Doar Fondatorul poate gestiona Boții Radio."})
				continue
			}
			var p struct {
				Name        string `json:"name"`
				Message     string `json:"message"`
				IntervalMin int    `json:"intervalMin"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			msgTxt := cleanText(p.Message)
			if msgTxt == "" {
				continue
			}
			name := cleanUsername(p.Name)
			if name == "" {
				name = "Bot Radio"
			}
			im := p.IntervalMin
			if im < 1 {
				im = 30
			}
			if im > 1440 {
				im = 1440
			}
			_, _ = h.db.Exec(`INSERT INTO radio_bots (name, message, interval_min, enabled, last_sent_at, created_at) VALUES (?, ?, ?, 1, 0, ?)`,
				name, msgTxt, im, time.Now().UnixMilli())
			c.sendEvent("radio_bots_update", h.getRadioBots())

		case "toggle_radio_bot":
			if c.role != "founder" {
				continue
			}
			var p struct {
				ID      int64 `json:"id"`
				Enabled bool  `json:"enabled"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			en := 0
			if p.Enabled {
				en = 1
			}
			_, _ = h.db.Exec(`UPDATE radio_bots SET enabled = ? WHERE id = ?`, en, p.ID)
			c.sendEvent("radio_bots_update", h.getRadioBots())

		case "delete_radio_bot":
			if c.role != "founder" {
				continue
			}
			var p struct {
				ID int64 `json:"id"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			_, _ = h.db.Exec(`DELETE FROM radio_bots WHERE id = ?`, p.ID)
			c.sendEvent("radio_bots_update", h.getRadioBots())

		case "toggle_filter":
			if !isStaff(c.role) {
				c.sendEvent("chat_error", map[string]string{"message": "Doar Staff-ul poate activa/dezactiva filtrele."})
				continue
			}
			var p struct {
				Kind    string `json:"kind"` // "anti_link", "anti_caps", "lockdown"
				Enabled bool   `json:"enabled"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			v := "0"
			if p.Enabled {
				v = "1"
			}
			switch p.Kind {
			case "anti_link":
				h.mu.Lock()
				h.antiLink = p.Enabled
				h.mu.Unlock()
				_, _ = h.db.Exec(`INSERT INTO settings (key, value) VALUES ('anti_link', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, v)
				h.recordStaffAction(c.username, c.role, "toggle_anti_link", v, "Anti-Link")
				h.broadcast("filters_update", map[string]any{"antiLink": p.Enabled, "antiCaps": h.antiCaps})
			case "anti_caps":
				h.mu.Lock()
				h.antiCaps = p.Enabled
				h.mu.Unlock()
				_, _ = h.db.Exec(`INSERT INTO settings (key, value) VALUES ('anti_caps', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, v)
				h.recordStaffAction(c.username, c.role, "toggle_anti_caps", v, "Anti-CAPS")
				h.broadcast("filters_update", map[string]any{"antiLink": h.antiLink, "antiCaps": p.Enabled})
			case "lockdown":
				h.mu.Lock()
				h.lockdownRooms[c.roomID] = p.Enabled
				h.mu.Unlock()
				h.recordStaffAction(c.username, c.role, "toggle_lockdown", fmt.Sprintf("Room #%d", c.roomID), "Lockdown: "+v)
				h.broadcastToRoom(c.roomID, "lockdown_update", map[string]any{"roomId": c.roomID, "locked": p.Enabled})
				notice := "🔓 Modul Lockdown a fost dezactivat de " + c.username + "."
				if p.Enabled {
					notice = "🔒 Camera a fost pusă în mod Lockdown (doar Staff-ul poate scrie) de " + c.username + "."
				}
				h.broadcastToRoom(c.roomID, "system_notice", map[string]any{"room_id": c.roomID, "text": notice})
			case "voice":
				h.mu.Lock()
				h.voiceEnabled = p.Enabled
				h.mu.Unlock()
				_, _ = h.db.Exec(`INSERT INTO settings (key, value) VALUES ('voice_enabled', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, v)
				h.recordStaffAction(c.username, c.role, "toggle_voice", v, "Mesaje Vocale")
				h.broadcast("voice_enabled_update", map[string]bool{"voiceEnabled": p.Enabled})
			case "anti_raid":
				var until int64
				if p.Enabled {
					until = time.Now().Add(15 * time.Minute).UnixMilli()
				}
				h.mu.Lock()
				h.antiRaidUntil = until
				h.mu.Unlock()
				h.recordStaffAction(c.username, c.role, "toggle_anti_raid", v, "Anti-Raid 15 min")
				h.broadcast("anti_raid_update", map[string]int64{"antiRaidUntil": until})
				notice := "🛡️ Modul Anti-Raid a fost dezactivat de " + c.username + "."
				if p.Enabled {
					notice = "🛡️ Modul Anti-Raid a fost ACTIVAT (15 min) de " + c.username + " — IP-urile noi necunoscute sunt blocate temporar."
				}
				h.broadcastToRoom(c.roomID, "system_notice", map[string]any{"room_id": c.roomID, "text": notice})
			}

		case "start_trivia":
			if !isStaff(c.role) {
				c.sendEvent("chat_error", map[string]string{"message": "Doar Staff-ul poate porni jocul Trivia."})
				continue
			}
			var p struct {
				Question string `json:"question"`
				Answer   string `json:"answer"`
				Points   int    `json:"points"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			q := cleanText(p.Question)
			ans := cleanText(p.Answer)
			if q == "" || ans == "" {
				c.sendEvent("chat_error", map[string]string{"message": "Completează întrebarea și răspunsul corect."})
				continue
			}
			pts := p.Points
			if pts < 5 {
				pts = 15
			}
			if pts > 100 {
				pts = 100
			}
			tr := &ActiveTrivia{Active: true, Question: q, Answer: ans, Points: pts, CreatedBy: c.username, CreatedAt: time.Now().UnixMilli()}
			h.mu.Lock()
			h.activeTrivia = tr
			h.mu.Unlock()
			h.broadcast("trivia_update", tr)
			h.broadcastToRoom(c.roomID, "system_notice", map[string]any{
				"room_id": c.roomID,
				"text":    fmt.Sprintf("🎯 TRIVIA LIVE (+%d pct): %s (Primul care scrie răspunsul corect în chat câștigă!)", pts, q),
			})

		case "stop_trivia":
			if !isStaff(c.role) {
				continue
			}
			h.mu.Lock()
			h.activeTrivia = nil
			h.mu.Unlock()
			h.broadcast("trivia_update", nil)

		case "backup_now":
			if c.role != "founder" {
				continue
			}
			dir, err := h.runDailyBackup()
			if err != nil {
				c.sendEvent("chat_error", map[string]string{"message": "Eroare backup: " + err.Error()})
			} else {
				c.sendEvent("system_notice", map[string]any{"room_id": c.roomID, "text": "💾 Backup complet salvat în: " + dir})
			}

		case "set_my_status":
			if c.username == "" {
				continue
			}
			var p struct {
				Status string `json:"status"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			st := cleanText(p.Status)
			_, _ = h.db.Exec(`
				INSERT INTO user_profiles (username, status_text, updated_at)
				VALUES (?, ?, ?)
				ON CONFLICT(username) DO UPDATE SET status_text = excluded.status_text, updated_at = excluded.updated_at
			`, c.username, st, time.Now().UnixMilli())
			c.sendEvent("my_status_update", map[string]string{"status": st})

		case "get_user_profile":
			if c.username == "" {
				continue
			}
			var p struct {
				Username string `json:"username"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			target := cleanUsername(p.Username)
			if target == "" {
				continue
			}
			curKey, _, _, _ := currentAndPrevWeek()
			var sec, mCnt, rCnt int64
			_ = h.db.QueryRow(`SELECT COALESCE(online_seconds,0), COALESCE(messages_count,0), COALESCE(requests_count,0) FROM weekly_stats WHERE week_key = ? AND LOWER(username) = LOWER(?)`, curKey, target).Scan(&sec, &mCnt, &rCnt)
			role := "user"
			online := false
			if tc := h.findClientByUsername(target); tc != nil {
				role = tc.role
				online = true
			}
			winners := h.getPriorityWinnersMap()
			tenure, actBadge, actScore, isBday := h.computeMemberBadge(target)
			var bDay, bMonth int
			_ = h.db.QueryRow(`SELECT COALESCE(birth_day,0), COALESCE(birth_month,0) FROM user_profiles WHERE LOWER(username) = LOWER(?)`, target).Scan(&bDay, &bMonth)
			var totSec, totMsg, totDed, totTriv int64
			_ = h.db.QueryRow(`SELECT COALESCE(total_online_seconds,0), COALESCE(total_messages,0), COALESCE(total_dedications,0), COALESCE(trivia_wins,0) FROM member_lifetime WHERE LOWER(username) = LOWER(?)`, target).Scan(&totSec, &totMsg, &totDed, &totTriv)
			c.sendEvent("user_profile_data", map[string]any{
				"username":      target,
				"role":          role,
				"online":        online,
				"status":        h.getUserStatus(target),
				"timeStr":       formatDurationShort(sec),
				"messages":      mCnt,
				"requests":      rCnt,
				"topRank":       winners[strings.ToLower(target)],
				"ignored":       h.isIgnoredBy(c.username, target),
				"tenure":        tenure,
				"activityBadge": actBadge,
				"activityScore": actScore,
				"isBirthday":    isBday,
				"birthDay":      bDay,
				"birthMonth":    bMonth,
				"totalTimeStr":  formatDurationShort(totSec),
				"totalMessages": totMsg,
				"triviaWins":    totTriv,
				"achievements":  h.computeMemberAchievements(target),
			})

		case "toggle_ignore":
			if c.username == "" {
				continue
			}
			var p struct {
				Target string `json:"target"`
				Ignore bool   `json:"ignore"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			target := cleanUsername(p.Target)
			if target == "" || strings.EqualFold(target, c.username) {
				continue
			}
			if p.Ignore {
				_, _ = h.db.Exec(`INSERT OR IGNORE INTO user_ignores (username, ignored_user) VALUES (?, ?)`, c.username, target)
			} else {
				_, _ = h.db.Exec(`DELETE FROM user_ignores WHERE LOWER(username) = LOWER(?) AND LOWER(ignored_user) = LOWER(?)`, c.username, target)
			}
			c.sendEvent("ignored_users_update", h.getUserIgnoredList(c.username))

		case "get_pm_history":
			if c.username == "" {
				continue
			}
			var p struct {
				WithUser string `json:"withUser"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			wu := cleanUsername(p.WithUser)
			if wu == "" {
				continue
			}
			c.sendEvent("pm_history", map[string]any{
				"withUser": wu,
				"messages": h.getPrivateHistory(c.username, wu),
			})

		case "send_pm":
			if c.username == "" {
				continue
			}
			var p struct {
				To   string `json:"to"`
				Text string `json:"text"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			to := cleanUsername(p.To)
			txt := cleanText(p.Text)
			if to == "" || txt == "" || strings.EqualFold(to, c.username) {
				continue
			}
			if h.isIgnoredBy(to, c.username) {
				c.sendEvent("chat_error", map[string]string{"message": "Nu poți trimite mesaje private acestui utilizator (te-a pus pe Ignore)."})
				continue
			}
			nowMs := time.Now().UnixMilli()
			res, _ := h.db.Exec(`INSERT INTO private_messages (sender, recipient, text, created_at) VALUES (?, ?, ?, ?)`, c.username, to, txt, nowMs)
			id, _ := res.LastInsertId()
			pm := PrivateMsg{ID: id, Sender: c.username, Recipient: to, Text: txt, CreatedAt: nowMs}
			c.sendEvent("pm_message", pm)
			if tc := h.findClientByUsername(to); tc != nil {
				tc.sendEvent("pm_message", pm)
			}

		case "get_staff_directory":
			if c.username == "" {
				continue
			}
			c.sendEvent("staff_directory_update", h.getStaffDirectory())

		case "contact_staff":
			if c.username == "" {
				continue
			}
			var p struct {
				TargetStaff string `json:"targetStaff"`
				Message     string `json:"message"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			msgTxt := cleanText(p.Message)
			if msgTxt == "" {
				c.sendEvent("chat_error", map[string]string{"message": "Scrie un mesaj pentru echipa Staff."})
				continue
			}
			target := cleanUsername(p.TargetStaff)
			if target == "" {
				target = "Echipa Staff"
			}
			_, _ = h.db.Exec(`INSERT INTO staff_contacts (sender, target_staff, message, created_at) VALUES (?, ?, ?, ?)`,
				c.username, target, msgTxt, time.Now().UnixMilli())
			h.broadcastToStaff("staff_contacts_update", h.getStaffContacts())
			c.sendEvent("system_notice", map[string]any{
				"room_id": c.roomID,
				"text":    "📩 Mesajul tău către " + target + " a fost trimis și notificat tuturor membrilor Staff.",
			})

		case "resolve_staff_contact":
			if !isStaff(c.role) {
				continue
			}
			var p struct {
				ID int64 `json:"id"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			if p.ID > 0 {
				_, _ = h.db.Exec(`DELETE FROM staff_contacts WHERE id = ?`, p.ID)
				h.recordStaffAction(c.username, c.role, "resolve_contact", fmt.Sprintf("Contact #%d", p.ID), "Mesaj contact rezolvat")
				h.broadcastToStaff("staff_contacts_update", h.getStaffContacts())
			}

		case "submit_report":
			if c.username == "" {
				continue
			}
			var p struct {
				ReportedUser string `json:"reportedUser"`
				Reason       string `json:"reason"`
				Details      string `json:"details"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			repU := cleanUsername(p.ReportedUser)
			if repU == "" {
				c.sendEvent("chat_error", map[string]string{"message": "Specifică numele utilizatorului raportat."})
				continue
			}
			reason := cleanUsername(p.Reason)
			if reason == "" {
				reason = "Altul"
			}
			det := cleanText(p.Details)
			_, _ = h.db.Exec(`INSERT INTO user_reports (reporter, reported_user, reason, details, created_at) VALUES (?, ?, ?, ?, ?)`,
				c.username, repU, reason, det, time.Now().UnixMilli())
			h.broadcastToStaff("reports_update", h.getUserReports())
			c.sendEvent("system_notice", map[string]any{
				"room_id": c.roomID,
				"text":    "🚩 Raportul tău privind pe " + repU + " a fost trimis către toți membrii Staff.",
			})

		case "resolve_report":
			if !isStaff(c.role) {
				continue
			}
			var p struct {
				ID int64 `json:"id"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			if p.ID > 0 {
				_, _ = h.db.Exec(`DELETE FROM user_reports WHERE id = ?`, p.ID)
				h.recordStaffAction(c.username, c.role, "resolve_report", fmt.Sprintf("Raport #%d", p.ID), "Raport rezolvat")
				h.broadcastToStaff("reports_update", h.getUserReports())
			}

		case "add_review":
			if c.username == "" {
				continue
			}
			var p struct {
				Kind   string `json:"kind"`
				Rating int    `json:"rating"`
				Text   string `json:"text"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			txt := cleanText(p.Text)
			if txt == "" {
				c.sendEvent("chat_error", map[string]string{"message": "Scrie recenzia sau propunerea ta."})
				continue
			}
			kind := "recenzie"
			if p.Kind == "propunere" {
				kind = "propunere"
			}
			rating := p.Rating
			if rating < 1 {
				rating = 1
			}
			if rating > 5 {
				rating = 5
			}
			_, _ = h.db.Exec(`INSERT INTO reviews (username, kind, rating, text, founder_reply, created_at) VALUES (?, ?, ?, ?, '', ?)`,
				c.username, kind, rating, txt, time.Now().UnixMilli())
			h.broadcast("reviews_update", h.getReviews())

		case "founder_reply_review":
			if c.role != "founder" {
				c.sendEvent("chat_error", map[string]string{"message": "Doar Fondatorul poate interveni / răspunde la recenzii."})
				continue
			}
			var p struct {
				ID    int64  `json:"id"`
				Reply string `json:"reply"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			if p.ID > 0 {
				_, _ = h.db.Exec(`UPDATE reviews SET founder_reply = ? WHERE id = ?`, cleanText(p.Reply), p.ID)
				h.recordStaffAction(c.username, c.role, "founder_reply_review", fmt.Sprintf("Recenzie #%d", p.ID), "Răspuns Fondator")
				h.broadcast("reviews_update", h.getReviews())
			}

		case "delete_review":
			if c.role != "founder" {
				c.sendEvent("chat_error", map[string]string{"message": "Doar Fondatorul poate șterge recenzii sau propuneri."})
				continue
			}
			var p struct {
				ID int64 `json:"id"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			if p.ID > 0 {
				_, _ = h.db.Exec(`DELETE FROM reviews WHERE id = ?`, p.ID)
				h.recordStaffAction(c.username, c.role, "delete_review", fmt.Sprintf("Recenzie #%d", p.ID), "Șters de Fondator")
				h.broadcast("reviews_update", h.getReviews())
			}

		case "get_leaderboard":
			if c.username == "" {
				continue
			}
			h.flushClientOnlineTime(c)
			c.sendEvent("leaderboard_update", h.buildLeaderboard(isStaff(c.role)))

		case "set_auto_track":
			if !isStaff(c.role) {
				c.sendEvent("chat_error", map[string]string{"message": "Doar Adminii și Moderatorii pot seta fișierul automat .txt."})
				continue
			}
			var p struct {
				FilePath string `json:"filePath"`
				Interval int    `json:"interval"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			sec := p.Interval
			if sec < 1 {
				sec = 1
			}
			if sec > 30 {
				sec = 30
			}
			fp := strings.TrimSpace(p.FilePath)
			h.mu.Lock()
			h.autoTrackSec = sec
			if fp != "" {
				h.autoTrackFP = fp
				h.lastTrackSig = ""
			}
			curFP := h.autoTrackFP
			h.mu.Unlock()
			_, _ = h.db.Exec(`INSERT INTO settings (key, value) VALUES ('auto_track_sec', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, strconv.Itoa(sec))
			if fp != "" {
				_, _ = h.db.Exec(`INSERT INTO settings (key, value) VALUES ('auto_track_file', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, fp)
			}
			h.broadcast("auto_track_config", map[string]any{"interval": sec, "filePath": curFP})

		case "add_custom_link":
			if !isAdminOrAbove(c.role) {
				c.sendEvent("chat_error", map[string]string{"message": "Doar Adminul poate adăuga linkuri."})
				continue
			}
			var p struct {
				Title string `json:"title"`
				URL   string `json:"url"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			u := strings.TrimSpace(p.URL)
			if !(strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://")) {
				c.sendEvent("chat_error", map[string]string{"message": "Linkul trebuie să înceapă cu http:// sau https://"})
				continue
			}
			title := cleanUsername(p.Title)
			if title == "" {
				title = u
			}
			_, _ = h.db.Exec(`INSERT INTO custom_links (title, url, created_at) VALUES (?, ?, ?)`, title, u, time.Now().UnixMilli())
			h.broadcast("custom_links_update", h.getCustomLinks())

		case "remove_custom_link":
			if !isAdminOrAbove(c.role) {
				continue
			}
			var p struct {
				ID int64 `json:"id"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			if p.ID > 0 {
				_, _ = h.db.Exec(`DELETE FROM custom_links WHERE id = ?`, p.ID)
				h.broadcast("custom_links_update", h.getCustomLinks())
			}

		case "add_symbol":
			if !isStaff(c.role) {
				c.sendEvent("chat_error", map[string]string{"message": "Doar Adminii și Moderatorii pot adăuga/elimina emoji sau emoticoane."})
				continue
			}
			var p struct {
				Kind  string `json:"kind"`
				Value string `json:"value"`
				Label string `json:"label"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			val := strings.TrimSpace(p.Value)
			if val == "" || len([]rune(val)) > 24 {
				continue
			}
			kind := "emoji"
			if p.Kind == "emoticon" {
				kind = "emoticon"
			}
			lbl := cleanUsername(p.Label)
			if lbl == "" {
				lbl = val
			}
			_, _ = h.db.Exec(`INSERT OR IGNORE INTO symbols (kind, value, label) VALUES (?, ?, ?)`, kind, val, lbl)
			h.broadcast("symbols_update", h.getSymbols())

		case "remove_symbol":
			if !isStaff(c.role) {
				c.sendEvent("chat_error", map[string]string{"message": "Doar Adminii și Moderatorii pot elimina emoji sau emoticoane."})
				continue
			}
			var p struct {
				ID int64 `json:"id"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			if p.ID > 0 {
				_, _ = h.db.Exec(`DELETE FROM symbols WHERE id = ?`, p.ID)
				h.broadcast("symbols_update", h.getSymbols())
			}

		case "delete_top_entry":
			if !isStaff(c.role) {
				c.sendEvent("chat_error", map[string]string{"message": "Doar Adminii și Moderatorii pot șterge intrări din top."})
				continue
			}
			var p struct {
				WeekKey  string `json:"weekKey"`
				Username string `json:"username"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			uTarget := cleanUsername(p.Username)
			wKey := strings.TrimSpace(p.WeekKey)
			if uTarget == "" || wKey == "" {
				c.sendEvent("chat_error", map[string]string{"message": "Specifică săptămâna și utilizatorul."})
				continue
			}
			if okDel, reason := canRoleDeleteTopWeek(c.role, wKey); !okDel {
				c.sendEvent("chat_error", map[string]string{"message": reason})
				continue
			}
			_, _ = h.db.Exec(`DELETE FROM weekly_stats WHERE week_key = ? AND LOWER(username) = LOWER(?)`, wKey, uTarget)
			h.recordStaffAction(c.username, c.role, "delete_top_entry", uTarget, "Săptămâna: "+wKey)
			h.broadcastLeaderboard()
			h.broadcastUsers()

		case "clear_top_week":
			if !isStaff(c.role) {
				c.sendEvent("chat_error", map[string]string{"message": "Doar Adminii și Moderatorii pot șterge topurile."})
				continue
			}
			var p struct {
				WeekKey string `json:"weekKey"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			wKey := strings.TrimSpace(p.WeekKey)
			if wKey == "all" {
				minDays := 30
				if isAdminOrAbove(c.role) {
					minDays = 14
				}
				cutoff := time.Now().AddDate(0, 0, -minDays).Format("2006-01-02")
				res, _ := h.db.Exec(`DELETE FROM weekly_stats WHERE week_key <= ?`, cutoff)
				aff, _ := res.RowsAffected()
				if aff == 0 {
					c.sendEvent("chat_error", map[string]string{"message": fmt.Sprintf("Nu există topuri mai vechi de %d zile de șters.", minDays)})
					continue
				}
				h.recordStaffAction(c.username, c.role, "clear_top_week", "all_eligible", fmt.Sprintf("Șterse %d intrări mai vechi de %d zile", aff, minDays))
			} else if wKey != "" {
				if okDel, reason := canRoleDeleteTopWeek(c.role, wKey); !okDel {
					c.sendEvent("chat_error", map[string]string{"message": reason})
					continue
				}
				_, _ = h.db.Exec(`DELETE FROM weekly_stats WHERE week_key = ?`, wKey)
				h.recordStaffAction(c.username, c.role, "clear_top_week", wKey, "Top săptămânal șters manual")
			}
			h.broadcastLeaderboard()
			h.broadcastUsers()

		case "founder_purge_storage":
			if c.role != "founder" {
				c.sendEvent("chat_error", map[string]string{"message": "Doar Fondatorul poate curăța complet spațiul de stocare."})
				continue
			}
			var p struct {
				Channel string `json:"channel"` // "transfer_10gb", "vault_10gb", "all"
			}
			_ = json.Unmarshal(ev.Data, &p)
			purgeDir := func(dir string) {
				entries, _ := os.ReadDir(dir)
				for _, e := range entries {
					_ = os.RemoveAll(filepath.Join(dir, e.Name()))
				}
			}
			switch p.Channel {
			case "transfer_10gb":
				purgeDir(h.transfersDir)
				_, _ = h.db.Exec(`DELETE FROM transfer_history WHERE channel = 'transfer_10gb'`)
			case "vault_10gb":
				purgeDir(h.vaultDir)
				_, _ = h.db.Exec(`DELETE FROM transfer_history WHERE channel = 'vault_10gb'`)
			case "all":
				purgeDir(h.transfersDir)
				purgeDir(h.vaultDir)
				_, _ = h.db.Exec(`DELETE FROM transfer_history`)
			}
			h.recordStaffAction(c.username, c.role, "founder_purge_storage", p.Channel, "Curățare spațiu disc")
			h.broadcastToStaff("transfer_history_update", h.getTransferHistory())
			h.broadcastToStaff("disk_usage_update", h.getDiskUsage())

		case "set_listener_role":
			if !isStaff(c.role) {
				c.sendEvent("chat_error", map[string]string{"message": "Doar Staff-ul poate acorda sau scoate gradul de Ascultător."})
				continue
			}
			var p struct {
				Username string `json:"username"`
				Grant    bool   `json:"grant"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			target := cleanUsername(p.Username)
			if target == "" {
				continue
			}
			if p.Grant {
				_, _ = h.db.Exec(`INSERT OR REPLACE INTO manual_listeners (username, granted_by, created_at) VALUES (?, ?, ?)`, target, c.username, time.Now().UnixMilli())
				h.recordStaffAction(c.username, c.role, "grant_listener", target, "Acordat grad Ascultător")
			} else {
				_, _ = h.db.Exec(`DELETE FROM manual_listeners WHERE LOWER(username) = LOWER(?)`, target)
				h.recordStaffAction(c.username, c.role, "revoke_listener", target, "Scos grad Ascultător")
			}
			if tc := h.findClientByUsername(target); tc != nil && (tc.role == "user" || tc.role == "listener") {
				tc.role = h.effectiveUserRole(tc.username, "user")
				tc.sendEvent("role_update", map[string]string{"role": tc.role})
			}
			h.broadcastUsers()

		case "delete_transfer_entry":
			if !isAdminOrAbove(c.role) {
				c.sendEvent("chat_error", map[string]string{"message": "Doar Adminii pot elimina din istoricul de transferuri sau șterge conținutul."})
				continue
			}
			var p struct {
				ID int64 `json:"id"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			if p.ID > 0 {
				var storedFile string
				_ = h.db.QueryRow(`SELECT COALESCE(stored_file,'') FROM transfer_history WHERE id = ?`, p.ID).Scan(&storedFile)
				if storedFile != "" {
					if strings.HasPrefix(storedFile, "vault/") {
						_ = os.Remove(filepath.Join(h.vaultDir, filepath.Base(storedFile)))
					} else {
						_ = os.Remove(filepath.Join(h.transfersDir, filepath.Base(storedFile)))
					}
				}
				_, _ = h.db.Exec(`DELETE FROM transfer_history WHERE id = ?`, p.ID)
				h.broadcastToStaff("transfer_history_update", h.getTransferHistory())
				h.broadcastToStaff("disk_usage_update", h.getDiskUsage())
			}

		case "set_user_permission":
			if !isStaff(c.role) {
				c.sendEvent("chat_error", map[string]string{"message": "Doar Adminii și Moderatorii pot modifica permisiunile de fișiere/transfer."})
				continue
			}
			var p struct {
				Username            string `json:"username"`
				CanUpload           *bool  `json:"canUpload"`
				CanDownload         *bool  `json:"canDownload"`
				CanTransferUpload   *bool  `json:"canTransferUpload"`
				CanTransferDownload *bool  `json:"canTransferDownload"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			target := cleanUsername(p.Username)
			if target == "" {
				continue
			}
			if h.isAdminUsername(target) {
				c.sendEvent("chat_error", map[string]string{"message": "Drepturile Adminilor nu pot fi modificate sau revocate."})
				continue
			}
			if c.role == "moderator" && h.isModeratorUsername(target) {
				c.sendEvent("chat_error", map[string]string{"message": "Doar Adminii pot modifica sau revoca drepturile unui Moderator."})
				continue
			}

			tRole := "user"
			if h.isModeratorUsername(target) {
				tRole = "moderator"
			}
			curUp, curDown := h.getUserVaultPerms(target, tRole)
			curTrUp, curTrDown := h.getUserTransferPerms(target, tRole)
			if p.CanUpload != nil {
				curUp = *p.CanUpload
			}
			if p.CanDownload != nil {
				curDown = *p.CanDownload
			}
			if p.CanTransferUpload != nil {
				curTrUp = *p.CanTransferUpload
			}
			if p.CanTransferDownload != nil {
				curTrDown = *p.CanTransferDownload
			}
			b2i := func(b bool) int {
				if b {
					return 1
				}
				return 0
			}
			_, _ = h.db.Exec(`
				INSERT INTO user_permissions (username, can_upload, can_download, can_transfer_upload, can_transfer_download)
				VALUES (?, ?, ?, ?, ?)
				ON CONFLICT(username) DO UPDATE SET
					can_upload = excluded.can_upload,
					can_download = excluded.can_download,
					can_transfer_upload = excluded.can_transfer_upload,
					can_transfer_download = excluded.can_transfer_download
			`, target, b2i(curUp), b2i(curDown), b2i(curTrUp), b2i(curTrDown))

			h.recordStaffAction(c.username, c.role, "set_file_permission", target,
				fmt.Sprintf("Dosare(Up:%v,Down:%v) Transfer(Up:%v,Down:%v)", curUp, curDown, curTrUp, curTrDown))
			h.broadcastToStaff("permissions_update", h.getAllUserPermissions())
			if tc := h.findClientByUsername(target); tc != nil {
				tc.sendEvent("my_vault_perms", map[string]bool{
					"canUpload":           curUp || isAdminOrAbove(tc.role),
					"canDownload":         curDown || isAdminOrAbove(tc.role),
					"canTransferUpload":   curTrUp || isAdminOrAbove(tc.role),
					"canTransferDownload": curTrDown || isAdminOrAbove(tc.role),
				})
			}

		case "request_access":
			if c.username == "" {
				continue
			}
			var p struct {
				ReqType string `json:"reqType"`
				Note    string `json:"note"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			rType := strings.TrimSpace(p.ReqType)
			if rType != "vault_10gb" && rType != "transfer_10gb" && rType != "help" {
				rType = "help"
			}
			if (rType == "vault_10gb" || rType == "transfer_10gb") && !isStaff(c.role) {
				c.sendEvent("chat_error", map[string]string{"message": "Secțiunile Transfer 10GB și Dosare 10GB sunt rezervate exclusiv echipei Staff."})
				continue
			}
			note := cleanText(p.Note)
			// Evităm duplicatele pentru același user și același tip
			_, _ = h.db.Exec(`DELETE FROM access_requests WHERE LOWER(username) = LOWER(?) AND req_type = ?`, c.username, rType)
			_, _ = h.db.Exec(`INSERT INTO access_requests (username, req_type, note, created_at) VALUES (?, ?, ?, ?)`,
				c.username, rType, note, time.Now().UnixMilli())
			h.broadcastToStaff("access_requests_update", h.getAccessRequests())
			h.broadcastUsers()
			c.sendEvent("system_notice", map[string]any{
				"room_id": c.roomID,
				"text":    "🙋 Solicitarea ta a fost trimisă către Admini și Moderatori.",
			})

		case "resolve_access_request":
			if !isStaff(c.role) {
				c.sendEvent("chat_error", map[string]string{"message": "Doar Adminii și Moderatorii pot aproba sau respinge solicitările."})
				continue
			}
			var p struct {
				ID      int64 `json:"id"`
				Approve bool  `json:"approve"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			if p.ID <= 0 {
				continue
			}
			var targetUser, rType string
			err := h.db.QueryRow(`SELECT username, req_type FROM access_requests WHERE id = ?`, p.ID).Scan(&targetUser, &rType)
			if err != nil {
				continue
			}
			_, _ = h.db.Exec(`DELETE FROM access_requests WHERE id = ?`, p.ID)

			if p.Approve && targetUser != "" {
				tRole := "user"
				if h.isModeratorUsername(targetUser) {
					tRole = "moderator"
				}
				curUp, curDown := h.getUserVaultPerms(targetUser, tRole)
				curTrUp, curTrDown := h.getUserTransferPerms(targetUser, tRole)
				if rType == "transfer_10gb" {
					curTrUp, curTrDown = true, true
				} else if rType == "vault_10gb" {
					curUp, curDown = true, true
				}
				b2i := func(b bool) int {
					if b {
						return 1
					}
					return 0
				}
				_, _ = h.db.Exec(`
					INSERT INTO user_permissions (username, can_upload, can_download, can_transfer_upload, can_transfer_download)
					VALUES (?, ?, ?, ?, ?)
					ON CONFLICT(username) DO UPDATE SET
						can_upload = excluded.can_upload,
						can_download = excluded.can_download,
						can_transfer_upload = excluded.can_transfer_upload,
						can_transfer_download = excluded.can_transfer_download
				`, targetUser, b2i(curUp), b2i(curDown), b2i(curTrUp), b2i(curTrDown))
				h.recordStaffAction(c.username, c.role, "approve_access", targetUser, rType)
				h.broadcastToStaff("permissions_update", h.getAllUserPermissions())
				if tc := h.findClientByUsername(targetUser); tc != nil {
					tc.sendEvent("my_vault_perms", map[string]bool{
						"canUpload":           curUp || isAdminOrAbove(tc.role),
						"canDownload":         curDown || isAdminOrAbove(tc.role),
						"canTransferUpload":   curTrUp || isAdminOrAbove(tc.role),
						"canTransferDownload": curTrDown || isAdminOrAbove(tc.role),
					})
					tc.sendEvent("system_notice", map[string]any{
						"room_id": tc.roomID,
						"text":    "✅ " + c.username + " ți-a aprobat solicitarea (" + rType + ")!",
					})
				}
			} else {
				h.recordStaffAction(c.username, c.role, "reject_access", targetUser, rType)
				if tc := h.findClientByUsername(targetUser); tc != nil {
					tc.sendEvent("system_notice", map[string]any{
						"room_id": tc.roomID,
						"text":    "❌ Solicitarea ta (" + rType + ") a fost respinsă de " + c.username + ".",
					})
				}
			}
			h.broadcastToStaff("access_requests_update", h.getAccessRequests())
			h.broadcastUsers()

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
			h.mu.RLock()
			isLocked := h.lockdownRooms[rm.ID]
			h.mu.RUnlock()
			c.sendEvent("room_messages", map[string]any{
				"roomId":     rm.ID,
				"messages":   h.recentRoomMessages(rm.ID, 0, 80),
				"roomLocked": isLocked,
			})
			h.broadcastUsers()

		case "create_room":
			if !isAdminOrAbove(c.role) {
				c.sendEvent("chat_error", map[string]string{"message": "Doar Adminul poate crea camere."})
				continue
			}
			var p struct {
				Name       string `json:"name"`
				AccessType string `json:"accessType"`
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
			if !isAdminOrAbove(c.role) {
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
			if !isStaff(c.role) {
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
			if !isAdminOrAbove(c.role) {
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
			h.addWeeklyStat(c.username, 0, 0, 1)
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
			if !isStaff(c.role) {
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
			h.recordStaffAction(c.username, c.role, "bad_word_update", w, "Actualizare filtru cuvinte")
			h.broadcastToStaff("bad_words_update", h.getBadWordsList())

		case "remove_bad_word":
			if !isStaff(c.role) {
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
			h.recordStaffAction(c.username, c.role, "bad_word_update", w, "Actualizare filtru cuvinte")
			h.broadcastToStaff("bad_words_update", h.getBadWordsList())

		case "get_user_conversation":
			if !isStaff(c.role) {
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
			if isAdminOrAbove(c.role) {
				c.sendEvent("admin_data", map[string]any{
					"loginLogs":       h.getLoginLogs(1000),
					"bans":            h.getActiveBans(),
					"preferences":     h.getPreferences(100),
					"badWordHits":     h.getBadWordHits(100),
					"badWords":        h.getBadWordsList(),
					"transferHistory": h.getTransferHistory(),
					"userPermissions": h.getAllUserPermissions(),
					"accessRequests":  h.getAccessRequests(),
				})
			} else if c.role == "moderator" {
				c.sendEvent("mod_data", map[string]any{
					"bans":            h.getActiveBans(),
					"preferences":     h.getPreferences(100),
					"badWordHits":     h.getBadWordHits(100),
					"badWords":        h.getBadWordsList(),
					"transferHistory": h.getTransferHistory(),
					"userPermissions": h.getAllUserPermissions(),
					"accessRequests":  h.getAccessRequests(),
				})
			}

		case "set_admin_manager":
			if c.role != "founder" {
				c.sendEvent("chat_error", map[string]string{"message": "Doar Fondatorul poate acorda sau revoca dreptul de administrare Admini."})
				continue
			}
			var p struct {
				Username string `json:"username"`
				Grant    bool   `json:"grant"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			target := cleanUsername(p.Username)
			if target == "" {
				continue
			}
			if p.Grant {
				_, _ = h.db.Exec(`INSERT OR REPLACE INTO admin_managers (username, granted_by, created_at) VALUES (?, ?, ?)`, target, c.username, time.Now().UnixMilli())
				h.recordStaffAction(c.username, c.role, "grant_admin_manager", target, "Acordat drept special Administrare Admini")
			} else {
				_, _ = h.db.Exec(`DELETE FROM admin_managers WHERE LOWER(username) = LOWER(?)`, target)
				h.recordStaffAction(c.username, c.role, "revoke_admin_manager", target, "Revocat drept special Administrare Admini")
			}
			c.sendEvent("admin_managers_update", h.getAdminManagersList())
			if tc := h.findClientByUsername(target); tc != nil {
				canMgr := h.canUserManageAdmins(tc.username, tc.role)
				tc.sendEvent("admin_manager_status", map[string]any{
					"canManageAdmins": canMgr,
					"staffKeys":       h.getStaffListSanitized(tc.role == "founder"),
				})
				if p.Grant {
					tc.sendEvent("system_notice", map[string]any{
						"room_id": tc.roomID,
						"text":    "🔑 Fondatorul ți-a acordat dreptul special de Administrare Admini (Delegat Admini)!",
					})
				} else {
					tc.sendEvent("system_notice", map[string]any{
						"room_id": tc.roomID,
						"text":    "🚫 Fondatorul ți-a revocat dreptul special de Administrare Admini.",
					})
				}
			}
			h.broadcastUsers()

		case "add_staff_key":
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
			if role == "admin" && !h.canUserManageAdmins(c.username, c.role) {
				c.sendEvent("chat_error", map[string]string{"message": "Doar Fondatorul (sau un Admin/Moderator delegat de Fondator) poate adăuga Admini."})
				continue
			}
			if role == "moderator" && !isAdminOrAbove(c.role) && !h.canUserManageAdmins(c.username, c.role) {
				c.sendEvent("chat_error", map[string]string{"message": "Doar Fondatorul și Adminii pot adăuga Moderatori."})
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
			h.recordStaffAction(c.username, c.role, "staff_key_add", label, "Rol: "+role)
			c.sendEvent("staff_keys_update", h.getStaffListSanitized(c.role == "founder"))

		case "remove_staff_key":
			var p struct {
				ID string `json:"id"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			idNum, err := strconv.ParseInt(strings.TrimSpace(p.ID), 10, 64)
			if err != nil || idNum <= 0 {
				continue
			}
			var targetRole, targetLabel string
			_ = h.db.QueryRow(`SELECT role, label FROM staff_keys WHERE id = ?`, idNum).Scan(&targetRole, &targetLabel)
			if targetRole == "admin" && !h.canUserManageAdmins(c.username, c.role) {
				c.sendEvent("chat_error", map[string]string{"message": "Doar Fondatorul (sau un Admin/Moderator delegat de Fondator) poate șterge Admini."})
				continue
			}
			if targetRole == "moderator" && !isAdminOrAbove(c.role) && !h.canUserManageAdmins(c.username, c.role) {
				c.sendEvent("chat_error", map[string]string{"message": "Doar Fondatorul și Adminii pot șterge Moderatori."})
				continue
			}
			var totalAdmins int
			_ = h.db.QueryRow(`SELECT COUNT(*) FROM staff_keys WHERE role = 'admin'`).Scan(&totalAdmins)
			if targetRole == "admin" && totalAdmins <= 1 && c.role != "founder" {
				c.sendEvent("chat_error", map[string]string{"message": "Trebuie să rămână cel puțin un Admin activ."})
				continue
			}
			_, _ = h.db.Exec(`DELETE FROM staff_keys WHERE id = ?`, idNum)
			h.reloadRolesFromDB()
			h.syncConfigFile()
			h.recordStaffAction(c.username, c.role, "staff_key_remove", targetLabel, "Rol: "+targetRole)
			c.sendEvent("staff_keys_update", h.getStaffListSanitized(c.role == "founder"))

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

			h.mu.RLock()
			isRoomLocked := h.lockdownRooms[c.roomID]
			antiLinkOn := h.antiLink
			antiCapsOn := h.antiCaps
			h.mu.RUnlock()

			if isRoomLocked && !isStaff(c.role) {
				c.sendEvent("chat_error", map[string]string{"message": "🔒 Camera este în mod Lockdown (doar Staff-ul poate scrie temporar)."})
				continue
			}
			if antiLinkOn && c.role == "user" && containsExternalLink(txt) {
				c.sendEvent("chat_error", map[string]string{"message": "🔗 Filtrul Anti-Link este activ: linkurile sunt permise doar pentru Staff și Ascultători."})
				continue
			}
			if antiCapsOn && c.role == "user" && isExcessiveCaps(txt) {
				c.sendEvent("chat_error", map[string]string{"message": "🔠 Filtrul Anti-CAPS este activ: te rugăm să nu scrii abuziv cu MAJUSCULE."})
				continue
			}

			nowMs := time.Now().UnixMilli()
			h.mu.RLock()
			muteExp := h.mutedUntil[strings.ToLower(c.username)]
			h.mu.RUnlock()
			if muteExp > nowMs && !isAdminOrAbove(c.role) {
				rem := (muteExp-nowMs)/1000 + 1
				c.sendEvent("chat_error", map[string]string{
					"message": fmt.Sprintf("Ai primit mute. Mai așteaptă %ds.", rem),
				})
				continue
			}

			if (c.role == "user" || c.role == "listener") && c.lastText == txt && (nowMs-c.lastMsgTime) < 3000 {
				c.sendEvent("chat_error", map[string]string{"message": "Nu trimite același mesaj de mai multe ori rapid."})
				continue
			}

			winnersMap := h.getPriorityWinnersMap()
			myTopRank := winnersMap[strings.ToLower(c.username)]
			slow := int64(h.getSlowMode())
			// Top 3 câștigători săptămânali au prioritate (fără slow mode)
			if (c.role == "user" || c.role == "listener") && slow > 0 && myTopRank == 0 {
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
				h.badWordAlert[strings.ToLower(c.username)] = nowMs + 120000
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

			h.addWeeklyStat(c.username, 0, 1, 0)
			mTenure, mBadge, _, mBday := h.computeMemberBadge(c.username)
			msgObj := ChatMessage{
				ID:              msgID,
				RoomID:          c.roomID,
				Username:        c.username,
				Role:            c.role,
				Text:            txt,
				ReplyToID:       p.ReplyToID,
				ReplyUser:       replyUser,
				ReplyText:       replyText,
				HasBadWord:      hasBad,
				BadWords:        badJoined,
				CreatedAt:       nowMs,
				Deleted:         0,
				TopRank:         myTopRank,
				TopLabel:        topRankBadgeLabel(myTopRank),
				CanManageAdmins: h.canUserManageAdmins(c.username, c.role) && c.role != "founder",
				MemberTenure:    mTenure,
				ActivityBadge:   mBadge,
				IsBirthday:      mBday,
				Achievements:    h.computeMemberAchievements(c.username),
			}

			h.broadcastToRoom(c.roomID, "message", msgObj)

			// Verificare câștigător Mini-Joc Trivia
			h.mu.Lock()
			triv := h.activeTrivia
			var wonTrivia *ActiveTrivia
			if triv != nil && triv.Active && strings.EqualFold(strings.TrimSpace(txt), strings.TrimSpace(triv.Answer)) {
				wonTrivia = triv
				h.activeTrivia = nil
			}
			h.mu.Unlock()
			if wonTrivia != nil {
				bonusMsg := int64(wonTrivia.Points / 3)
				if bonusMsg < 1 {
					bonusMsg = 5
				}
				h.addWeeklyStat(c.username, 0, bonusMsg, 1)
				_, _ = h.db.Exec(`UPDATE member_lifetime SET trivia_wins = trivia_wins + 1 WHERE LOWER(username) = LOWER(?)`, c.username)
				h.broadcast("trivia_update", nil)
				h.broadcastToRoom(c.roomID, "system_notice", map[string]any{
					"room_id": c.roomID,
					"text":    fmt.Sprintf("🎯 FELICITĂRI %s! Ai răspuns corect la Trivia („%s”) și ai primit +%d puncte bonus în clasament!", c.username, wonTrivia.Answer, wonTrivia.Points),
				})
				h.broadcastLeaderboard()
			}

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
			if !isStaff(c.role) {
				c.sendEvent("chat_error", map[string]string{"message": "Nu ai permisiuni de moderare."})
				continue
			}
			var p struct {
				ID int64 `json:"id"`
			}
			_ = json.Unmarshal(ev.Data, &p)
			if p.ID > 0 {
				var rmID int64
				var msgRole string
				_ = h.db.QueryRow(`SELECT room_id, role FROM messages WHERE id = ?`, p.ID).Scan(&rmID, &msgRole)
				if isAdminOrAbove(msgRole) && !isAdminOrAbove(c.role) {
					c.sendEvent("chat_error", map[string]string{"message": "Moderatorii nu pot șterge mesajele Adminilor."})
					continue
				}
				_, _ = h.db.Exec(`UPDATE messages SET deleted = 1, deleted_by = ? WHERE id = ?`, c.username, p.ID)
				h.recordStaffAction(c.username, c.role, "delete_message", fmt.Sprintf("Msg #%d", p.ID), fmt.Sprintf("Room #%d", rmID))
				h.broadcastToRoom(rmID, "message_deleted", map[string]any{"id": p.ID, "roomId": rmID, "deletedBy": c.username})
			}

		case "mod_action":
			if !isStaff(c.role) {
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
	if !isStaff(c.role) {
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
	case "unmute":
		h.executeAction(c, "unmute", "username", target, "", 0, "", 0)
	case "kick":
		reason := ""
		if len(parts) >= 3 {
			reason = strings.Join(parts[2:], " ")
		}
		h.executeAction(c, "kick", "username", target, "", 0, reason, 0)
	case "ban":
		dur := "24h"
		if isAdminOrAbove(c.role) {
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
		var mTxt string
		if err := h.db.QueryRow(`SELECT text FROM staff_macros WHERE LOWER(command) = LOWER(?)`, cmd).Scan(&mTxt); err == nil && mTxt != "" {
			h.broadcastToRoom(c.roomID, "system_notice", map[string]any{"room_id": c.roomID, "text": "📢 [" + c.username + "] " + mTxt})
			return
		}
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
		if !isAdminOrAbove(actor.role) && h.isAdminUsername(target) {
			actor.sendEvent("chat_error", map[string]string{"message": "Adminii nu pot primi mute sau alte restricții de la moderatori."})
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
		h.recordStaffAction(actor.username, actor.role, "mute", target, fmt.Sprintf("%d min", minutes))
		if tc := h.findClientByUsername(target); tc != nil {
			tc.sendEvent("mute_status", map[string]any{"muted": true, "expiresAt": until})
		}
		h.broadcastToStaff("mutes_update", h.getActiveMutes())
		h.broadcastToRoom(actor.roomID, "system_notice", map[string]any{
			"room_id": actor.roomID,
			"text":    fmt.Sprintf("🔇 %s a primit mute %d min de la %s (poate asculta și citi, dar nu poate scrie).", target, minutes, actor.username),
		})

	case "unmute":
		if target == "" {
			actor.sendEvent("chat_error", map[string]string{"message": "Specifică un nume de utilizator."})
			return
		}
		h.mu.Lock()
		delete(h.mutedUntil, strings.ToLower(target))
		h.mu.Unlock()
		h.recordStaffAction(actor.username, actor.role, "unmute", target, "Mute scos manual")
		if tc := h.findClientByUsername(target); tc != nil {
			tc.sendEvent("mute_status", map[string]any{"muted": false, "expiresAt": 0})
		}
		h.broadcastToStaff("mutes_update", h.getActiveMutes())
		h.broadcastToRoom(actor.roomID, "system_notice", map[string]any{
			"room_id": actor.roomID,
			"text":    fmt.Sprintf("🔊 Mute-ul pentru %s a fost scos de %s.", target, actor.username),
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
		if isAdminOrAbove(tc.role) && !isAdminOrAbove(actor.role) {
			actor.sendEvent("chat_error", map[string]string{"message": "Adminii nu pot primi kick sau alte restricții de la moderatori."})
			return
		}
		msg := "Ai primit kick de la echipa de moderare."
		if reason != "" {
			msg = reason
		}
		h.recordStaffAction(actor.username, actor.role, "kick", tc.username, msg)
		tc.sendEvent("kicked", map[string]string{"reason": msg})
		_ = tc.conn.Close()
		h.broadcastToRoom(actor.roomID, "system_notice", map[string]any{
			"room_id": actor.roomID,
			"text":    fmt.Sprintf("%s a primit kick de la %s.", tc.username, actor.username),
		})

	case "ban":
		if !isStaff(actor.role) {
			actor.sendEvent("chat_error", map[string]string{"message": "Nu ai permisiuni de blocare."})
			return
		}
		if target == "" {
			actor.sendEvent("chat_error", map[string]string{"message": "Specifică o țintă (nume sau IP)."})
			return
		}
		if !isAdminOrAbove(actor.role) {
			if targetType == "ip" && h.isAdminIP(target) {
				actor.sendEvent("chat_error", map[string]string{"message": "Adminii nu pot primi ban sau alte restricții de la moderatori."})
				return
			}
			if h.isAdminUsername(target) {
				actor.sendEvent("chat_error", map[string]string{"message": "Adminii nu pot primi ban sau alte restricții de la moderatori."})
				return
			}
			if duration != "24h" && duration != "72h" {
				actor.sendEvent("chat_error", map[string]string{"message": "Moderatorii pot bloca doar pe 24 ore (1 zi) sau 72 ore (3 zile)."})
				return
			}
		}
		tc := h.findClientByUsername(target)
		if tc != nil && isAdminOrAbove(tc.role) && !isAdminOrAbove(actor.role) {
			actor.sendEvent("chat_error", map[string]string{"message": "Adminii nu pot primi ban sau alte restricții de la moderatori."})
			return
		}

		tType := "username"
		if targetType == "ip" {
			tType = "ip"
		}
		durLbl, _ := h.addBanWithDuration(tType, target, duration, reason, actor.username)
		h.recordStaffAction(actor.username, actor.role, "ban", target, durLbl+" ("+tType+")")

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
		if !isAdminOrAbove(actor.role) {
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
		h.recordStaffAction(actor.username, actor.role, "unban", target, tType)
		h.broadcastToStaff("bans_update", h.getActiveBans())
		actor.sendEvent("system_notice", map[string]any{
			"room_id": actor.roomID,
			"text":    fmt.Sprintf("Blocarea pentru %s a fost eliminată.", target),
		})

	case "slowmode":
		if !isAdminOrAbove(actor.role) {
			actor.sendEvent("chat_error", map[string]string{"message": "Doar Adminii pot seta slow mode."})
			return
		}
		h.setSlowMode(seconds)
		cur := h.getSlowMode()
		h.recordStaffAction(actor.username, actor.role, "slowmode", fmt.Sprintf("%ds", cur), "Setat slow mode")
		h.broadcast("slowmode", map[string]int{"slowModeSeconds": cur})
		h.broadcast("system_notice", map[string]any{
			"room_id": actor.roomID,
			"text":    fmt.Sprintf("Slow mode setat la %ds de %s.", cur, actor.username),
		})

	case "clear":
		if !isAdminOrAbove(actor.role) {
			actor.sendEvent("chat_error", map[string]string{"message": "Doar Adminii pot curăța camera."})
			return
		}
		_, _ = h.db.Exec(`UPDATE messages SET deleted = 1, deleted_by = ? WHERE room_id = ? AND deleted = 0`, actor.username, actor.roomID)
		h.recordStaffAction(actor.username, actor.role, "clear_room", fmt.Sprintf("Room #%d", actor.roomID), "Curățare cameră")
		h.broadcastToRoom(actor.roomID, "cleared", map[string]any{"roomId": actor.roomID, "clearedBy": actor.username})
	}
}

var chatHTMLTemplate = template.Must(template.New("chat").Parse(`<!DOCTYPE html>
<html lang="ro">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, viewport-fit=cover, interactive-widget=resizes-content" />
<title>Haimana Radio Chat</title>
<style>
:root{
  --bg:#06080f;
  --p:rgba(13,18,32,0.88);
  --p2:rgba(22,30,52,0.92);
  --t:#f8faff;
  --m:#9fb0cc;
  --a:#ff6b00;
  --b:rgba(255,255,255,0.14);
  --d:#ff2a5f;
  --w:#ffb703;
  --ok:#00e676;
  --neon-orange:#ff6b00;
  --neon-red:#ff2a5f;
  --neon-blue:#00c8ff;
  --neon-green:#00f59b;
  --neon-purple:#c84bff;
  --neon-gold:#ffd43b;
}
*{box-sizing:border-box}
html,body{margin:0;padding:0;height:100%;height:100dvh;width:100%;background:var(--bg);color:var(--t);font-family:'Segoe UI',system-ui,-apple-system,Roboto,sans-serif;position:relative;overflow:hidden;-webkit-text-size-adjust:100%}
::-webkit-scrollbar{width:7px;height:7px}
::-webkit-scrollbar-track{background:rgba(255,255,255,0.03);border-radius:999px}
::-webkit-scrollbar-thumb{background:linear-gradient(180deg,var(--neon-orange),var(--neon-red),var(--neon-blue));border-radius:999px}
.bg-layer{
  position:fixed;inset:0;z-index:0;pointer-events:none;
  background-position:center center;background-size:cover;background-repeat:no-repeat;
  background-image:
    radial-gradient(circle at 15% 20%, rgba(255,42,95,0.22), transparent 45%),
    radial-gradient(circle at 85% 25%, rgba(0,200,255,0.2), transparent 48%),
    radial-gradient(circle at 50% 85%, rgba(0,245,155,0.16), transparent 50%),
    radial-gradient(circle at 50% 45%, rgba(255,107,0,0.18), rgba(6,8,15,0.94) 70%);
}
.bg-overlay{
  position:fixed;inset:0;z-index:1;pointer-events:none;
  background:linear-gradient(180deg, rgba(6,9,18,0.62) 0%, rgba(6,9,18,0.82) 100%);
}
.hidden{display:none!important}
.wrap{position:relative;z-index:2;height:100%;height:100dvh;display:flex;flex-direction:column;min-height:0}

/* Login Neon Card */
.login{
  margin:auto;width:100%;max-width:430px;background:rgba(13,18,32,0.92);backdrop-filter:blur(14px);
  border:1.5px solid rgba(0,200,255,0.45);border-radius:24px;padding:24px;
  box-shadow:0 0 35px rgba(0,200,255,0.18), 0 0 60px rgba(255,42,95,0.15), 0 24px 60px rgba(0,0,0,0.75)
}
.login-top{display:flex;align-items:center;justify-content:space-between;gap:8px}
.login h1{margin:12px 0 4px;font-size:1.5rem;background:linear-gradient(90deg,#ff6b00,#ff2a5f,#00c8ff);-webkit-background-clip:text;-webkit-text-fill-color:transparent}
.login p{margin:0 0 16px;color:var(--m);font-size:.88rem}
.live{background:linear-gradient(90deg,#ff2a5f,#ff6b00);color:#fff;font-size:.7rem;font-weight:800;padding:4px 12px;border-radius:999px;box-shadow:0 0 14px rgba(255,42,95,0.55)}
.admin-quick-btn{background:rgba(255,107,0,0.18);color:#ffd0a8;border:1px solid rgba(255,107,0,0.6);padding:6px 12px;border-radius:999px;font-size:.76rem;font-weight:700;cursor:pointer;transition:all .18s}
.admin-quick-btn:hover{background:linear-gradient(90deg,#ff6b00,#ff2a5f);color:#fff;box-shadow:0 0 14px rgba(255,107,0,0.6)}

label{display:flex;flex-direction:column;gap:5px;font-size:.8rem;margin-bottom:8px}
input,select,textarea{background:rgba(18,26,46,0.95);border:1px solid rgba(0,200,255,0.26);color:var(--t);padding:8px 12px;border-radius:14px;font-size:.84rem;width:100%;transition:border-color .18s,box-shadow .18s}
input:focus,select:focus,textarea:focus{outline:none;border-color:var(--neon-blue);box-shadow:0 0 12px rgba(0,200,255,0.32)}
details{margin-bottom:12px;font-size:.83rem;color:var(--m)}details input{margin-top:8px}

/* Neon Pill Buttons */
button{
  cursor:pointer;border:none;border-radius:999px;font-weight:700;padding:6px 12px;font-size:.77rem;
  transition:transform .14s ease, box-shadow .18s ease, filter .18s ease;
  display:inline-flex;align-items:center;justify-content:center;gap:4px
}
button:hover{transform:translateY(-1px);filter:brightness(1.1)}
button:active{transform:translateY(0) scale(0.97)}
.btn-p{background:linear-gradient(135deg,#ff6b00,#ff2a5f);color:#fff;box-shadow:0 0 12px rgba(255,42,95,0.38)}
.btn-p:hover{box-shadow:0 0 18px rgba(255,107,0,0.65)}
.btn-g{background:rgba(24,34,60,0.92);color:#eaf2ff;border:1px solid rgba(0,200,255,0.3)}
.btn-g:hover{border-color:var(--neon-blue);box-shadow:0 0 12px rgba(0,200,255,0.35)}
.btn-ok{background:linear-gradient(135deg,#00c853,#00e5a0);color:#032214;box-shadow:0 0 12px rgba(0,245,155,0.35)}
.btn-w{background:linear-gradient(135deg,#ffd43b,#ff922b);color:#1a1000;box-shadow:0 0 12px rgba(255,183,3,0.4)}
.btn-d{background:linear-gradient(135deg,#ff2a5f,#d90429);color:#fff;box-shadow:0 0 12px rgba(255,42,95,0.42)}
.btn-b{background:linear-gradient(135deg,#0096ff,#00d2ff);color:#031829;box-shadow:0 0 12px rgba(0,200,255,0.4)}
.btn-v{background:linear-gradient(135deg,#9d4edd,#ff4d94);color:#fff;box-shadow:0 0 12px rgba(200,75,255,0.42)}
.btn-xs{padding:4px 9px;font-size:.71rem}
.err{color:#ff6b8b;font-size:.84rem;min-height:18px;margin-top:8px}

/* Top Bar & Category Groups */
.top{
  min-height:54px;background:rgba(10,15,28,0.92);backdrop-filter:blur(12px);
  border-bottom:1.5px solid rgba(0,200,255,0.28);padding:6px 10px;
  display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;
  box-shadow:0 4px 24px rgba(0,0,0,0.45)
}
.top-l,.top-r{display:flex;align-items:center;gap:6px;flex-wrap:wrap}
.cat-group{
  display:inline-flex;align-items:center;gap:4px;padding:3px 6px;border-radius:999px;
  background:rgba(255,255,255,0.04);border:1px solid rgba(255,255,255,0.12);flex-wrap:wrap
}
.cat-radio{border-color:rgba(255,107,0,0.55);background:rgba(255,107,0,0.1);box-shadow:0 0 12px rgba(255,107,0,0.15)}
.cat-comm{border-color:rgba(0,200,255,0.55);background:rgba(0,200,255,0.09);box-shadow:0 0 12px rgba(0,200,255,0.15)}
.cat-files{border-color:rgba(0,245,155,0.55);background:rgba(0,245,155,0.09);box-shadow:0 0 12px rgba(0,245,155,0.15)}
.cat-files:not(:has(button:not(.hidden))){display:none!important}
.cat-admin{border-color:rgba(255,42,95,0.55);background:rgba(200,75,255,0.12);box-shadow:0 0 12px rgba(255,42,95,0.16)}
.cat-admin:not(:has(button:not(.hidden))){display:none!important}
.cat-user{border-color:rgba(200,75,255,0.5);background:rgba(157,78,221,0.1)}
.dot{width:10px;height:10px;border-radius:50%;background:var(--neon-green);box-shadow:0 0 10px var(--neon-green)}
.badge{font-size:.67rem;padding:3px 9px;border-radius:999px;font-weight:800}
.r-founder{background:linear-gradient(90deg,#ffd43b,#ff6b00);color:#1a1000;border:1px solid #fff3bf;box-shadow:0 0 12px rgba(255,212,59,0.7)}
.r-admin{background:linear-gradient(90deg,#ff2a5f,#ff6b00);color:#fff;box-shadow:0 0 10px rgba(255,42,95,0.5)}
.r-moderator{background:linear-gradient(90deg,#0096ff,#00d2ff);color:#031829;box-shadow:0 0 10px rgba(0,200,255,0.45)}
.r-listener{background:linear-gradient(90deg,#00c853,#00f59b);color:#032214}
.r-user{background:#293450;color:#d6e2ff;border:1px solid rgba(255,255,255,0.15)}
.av-img{width:24px;height:24px;border-radius:50%;object-fit:cover;vertical-align:middle;margin-right:5px;border:1.5px solid var(--neon-blue);background:#1b2230;flex-shrink:0}
.disk-bar{background:rgba(255,212,59,0.12);border:1px solid rgba(255,212,59,0.5);border-radius:14px;padding:8px 12px;display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;font-size:.78rem}

/* Stream Bar */
.stream-bar{
  background:linear-gradient(90deg, rgba(255,42,95,0.16), rgba(255,107,0,0.16), rgba(0,200,255,0.14));
  border-bottom:1px solid rgba(255,107,0,0.42);padding:6px 12px;
  display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;font-size:.78rem
}
.stream-links{display:flex;align-items:center;gap:6px;flex-wrap:wrap}
.stream-links a{color:#ffd8a8;text-decoration:none;background:rgba(10,15,28,0.65);padding:3px 10px;border-radius:999px;border:1px solid rgba(255,107,0,0.45);font-weight:600;transition:all .16s}
.stream-links a:hover{background:linear-gradient(90deg,#ff6b00,#ff2a5f);color:#fff;box-shadow:0 0 12px rgba(255,107,0,0.55)}
.pinbar{background:rgba(0,200,255,0.15);border-bottom:1px solid rgba(0,200,255,0.45);padding:6px 12px;font-size:.78rem;color:#d6f5ff}
.bad-banner{background:rgba(255,42,95,0.22);border-bottom:1px solid rgba(255,42,95,0.6);padding:6px 12px;display:flex;align-items:center;justify-content:space-between;gap:8px;font-size:.78rem;animation:pulseBad 1.1s infinite alternate}
@keyframes pulseBad{from{background:rgba(255,42,95,0.16)}to{background:rgba(255,42,95,0.42)}}
.alert{background:linear-gradient(90deg,rgba(255,42,95,0.28),rgba(255,107,0,0.25));color:#ffe3ec;padding:7px 12px;font-size:.8rem;border-bottom:1px solid rgba(255,42,95,0.55);font-weight:600}

/* Main 3-Column Body */
.body{flex:1;min-height:0;display:flex}
.rooms-col{width:215px;background:rgba(10,15,28,0.88);backdrop-filter:blur(10px);border-right:1px solid rgba(0,200,255,0.22);padding:10px;display:flex;flex-direction:column;gap:7px;overflow-y:auto}
.rooms-col h4{margin:4px 0;font-size:.74rem;color:var(--neon-blue);text-transform:uppercase;letter-spacing:.06em}
.room-btn{width:100%;text-align:left;background:rgba(22,30,52,0.9);color:var(--t);border:1px solid rgba(0,200,255,0.22);padding:8px 12px;border-radius:14px;display:flex;justify-content:space-between;align-items:center;gap:4px}
.room-btn.active{background:linear-gradient(135deg,#ff6b00,#ff2a5f);color:#fff;border-color:transparent;box-shadow:0 0 16px rgba(255,42,95,0.45)}
.room-tag{font-size:.62rem;padding:2px 6px;border-radius:999px;background:rgba(0,0,0,0.4)}

.main{flex:1;min-width:0;display:flex;flex-direction:column}
.msgs{flex:1;overflow-y:auto;padding:10px 14px;display:flex;flex-direction:column;gap:8px}
.msg{background:rgba(15,21,38,0.86);backdrop-filter:blur(8px);border:1px solid rgba(0,200,255,0.18);border-radius:16px;padding:8px 12px;transition:border-color .15s}
.msg:hover{border-color:rgba(0,200,255,0.4)}
.msg.mention{border-color:var(--neon-orange);box-shadow:0 0 14px rgba(255,107,0,0.35)}
.msg.badhit{border-color:var(--neon-red);background:rgba(65,12,26,0.86)}
.reply-box{font-size:.73rem;color:#c9dcff;background:rgba(0,200,255,0.08);border-left:3px solid var(--neon-orange);padding:3px 9px;margin-bottom:5px;border-radius:8px}
.m-head{display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:4px;font-size:.76rem}
.m-auth{font-weight:800;margin-right:6px;color:#fff}.m-time{color:var(--m);font-size:.7rem}
.m-txt{word-break:break-word;font-size:.9rem;line-height:1.4}.m-del{font-style:italic;color:var(--m);font-size:.8rem}
.del-btn{background:transparent;color:var(--m);padding:2px 6px;font-size:.7rem}.del-btn:hover{color:var(--neon-red);background:rgba(255,42,95,0.12)}
.sys{text-align:center;color:#e3f2ff;background:linear-gradient(90deg,rgba(0,200,255,0.14),rgba(200,75,255,0.14));border:1px solid rgba(0,200,255,0.28);border-radius:999px;font-size:.74rem;padding:4px 14px;align-self:center}
.typing-bar{min-height:16px;padding:0 14px 2px;font-size:.73rem;color:var(--neon-green)}
.reply-preview{background:var(--p2);border-top:1px solid var(--b);padding:5px 12px;display:flex;justify-content:space-between;align-items:center;font-size:.76rem}
.sym-panel{background:rgba(10,15,28,0.9);border-top:1px solid rgba(0,200,255,0.22);padding:6px 12px;display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap}
.picker-pop{position:fixed;bottom:68px;left:225px;z-index:48;width:430px;max-width:94vw;background:#0f1629;border:1.5px solid var(--neon-orange);border-radius:18px;padding:12px;box-shadow:0 0 30px rgba(255,107,0,0.28),0 20px 50px rgba(0,0,0,0.88)}
.sym-row{display:flex;gap:5px;align-items:center;flex-wrap:wrap;max-height:220px;overflow-y:auto;padding:2px}
.sym-btn{background:var(--p2);color:var(--t);border:1px solid rgba(255,255,255,0.14);padding:5px 8px;font-size:.92rem;border-radius:12px;display:inline-flex;align-items:center;gap:4px}
.sym-btn:hover{border-color:var(--neon-orange);box-shadow:0 0 10px rgba(255,107,0,0.45)}
.sym-del{color:#ff6b8b;font-size:.66rem;margin-left:2px}
.drawn-em{width:26px;height:26px;vertical-align:middle;display:inline-block;margin:0 2px}
.drawn-em-pick{width:28px;height:28px;display:block}
.form{display:flex;gap:8px;padding:8px 12px 10px;background:rgba(10,15,28,0.94);backdrop-filter:blur(10px);border-top:1px solid rgba(0,200,255,0.25)}.form input{flex:1;border-radius:999px;padding:9px 15px}

/* Right Sidebars */
.side{width:320px;max-width:92vw;background:rgba(10,15,28,0.9);backdrop-filter:blur(12px);border-left:1px solid rgba(0,200,255,0.22);padding:12px;overflow-y:auto}
.side h3{margin:0 0 8px;font-size:.92rem;color:var(--neon-blue)}
.side h4{margin:11px 0 6px;font-size:.78rem;color:var(--neon-gold);border-top:1px solid rgba(255,255,255,0.1);padding-top:8px}
.ulist{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:6px}
.ulist li{display:flex;justify-content:space-between;align-items:center;gap:6px;background:rgba(20,28,50,0.88);border:1px solid rgba(0,200,255,0.16);padding:6px 10px;border-radius:14px;font-size:.8rem;transition:border-color .15s}
.ulist li:hover{border-color:rgba(0,245,155,0.5)}
.led-signal{width:10px;height:10px;border-radius:50%;background:#ff2a5f;box-shadow:0 0 12px #ff2a5f,0 0 20px #ff2a5f;display:inline-block;animation:blinkLed .6s infinite alternate}
@keyframes blinkLed{from{opacity:.35;transform:scale(.85)}to{opacity:1;transform:scale(1.25)}}

/* Modals */
.modal-backdrop{position:fixed;inset:0;z-index:50;background:rgba(4,6,12,0.82);backdrop-filter:blur(8px);display:flex;align-items:center;justify-content:center;padding:12px}
.modal-card{width:100%;max-width:1040px;max-height:90vh;background:#0e1526;border:1.5px solid rgba(0,200,255,0.4);border-radius:20px;display:flex;flex-direction:column;overflow:hidden;box-shadow:0 0 40px rgba(0,200,255,0.18),0 24px 60px rgba(0,0,0,0.88)}
.modal-head{padding:12px 18px;background:linear-gradient(90deg,rgba(255,107,0,0.18),rgba(0,200,255,0.16));border-bottom:1px solid rgba(0,200,255,0.25);display:flex;justify-content:space-between;align-items:center;gap:10px}
.modal-body{padding:14px 18px;overflow-y:auto;display:flex;flex-direction:column;gap:12px}
table{width:100%;border-collapse:collapse;font-size:.76rem}
th,td{border:1px solid rgba(255,255,255,0.12);padding:6px 8px;text-align:left;vertical-align:top}
th{background:rgba(0,200,255,0.1);color:#d6f5ff}
.song-slider-box{background:var(--p2);border:1px solid rgba(255,107,0,0.35);border-radius:14px;padding:10px 12px;margin-bottom:6px}
.song-slider-box input[type="range"]{accent-color:var(--neon-orange);cursor:grab;margin-top:6px}
.card-item{background:rgba(20,28,50,0.9);border:1px solid rgba(0,200,255,0.2);border-radius:14px;padding:8px 12px;font-size:.79rem}
.row{display:flex;gap:6px;margin-bottom:6px;align-items:center}

.top-pill{font-size:.66rem;padding:2px 8px;border-radius:999px;font-weight:800;margin-left:5px;letter-spacing:.02em;display:inline-flex;align-items:center;gap:3px}
.top-1{background:linear-gradient(90deg,#ffd43b,#ff6b00);color:#1a1000;box-shadow:0 0 12px rgba(255,212,59,0.6)}
.top-2{background:linear-gradient(90deg,#e9ecef,#adb5bd);color:#111;box-shadow:0 0 8px rgba(222,226,230,0.45)}
.top-3{background:linear-gradient(90deg,#ff922b,#c87533);color:#1a0d00;box-shadow:0 0 8px rgba(255,146,43,0.45)}
.msg.vip-top{border-color:rgba(255,212,59,0.65);background:linear-gradient(180deg, rgba(50,38,12,0.62), rgba(15,21,38,0.92))}
.lb-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:10px}
.lb-card{background:var(--p2);border:1px solid rgba(0,200,255,0.25);border-radius:16px;padding:12px}
.lb-card h4{margin:0 0 6px;font-size:.84rem;color:var(--neon-gold)}
.hint{font-size:.72rem;color:var(--m);line-height:1.35;margin:4px 0 0}

.msgs{-webkit-overflow-scrolling:touch}
.form{padding-bottom:calc(10px + env(safe-area-inset-bottom, 0px))}
.mob-only{display:none!important}
.drawer-backdrop{position:fixed;inset:0;z-index:38;background:rgba(0,0,0,0.68);backdrop-filter:blur(4px)}
.ws-pill{font-size:.66rem;padding:3px 9px;border-radius:999px;font-weight:800;background:rgba(0,245,155,0.18);color:var(--neon-green);border:1px solid rgba(0,245,155,0.5)}
.ws-pill.off{background:rgba(255,42,95,0.22);color:#ff8fa8;border-color:rgba(255,42,95,0.55)}
.mob-menu-pop{position:fixed;top:56px;right:8px;z-index:49;width:min(92vw,320px);max-height:80dvh;overflow-y:auto;background:#0e1526;border:1.5px solid var(--neon-blue);border-radius:18px;padding:12px;display:flex;flex-direction:column;gap:6px;box-shadow:0 0 30px rgba(0,200,255,0.25),0 18px 46px rgba(0,0,0,0.9)}
.mob-menu-pop button{width:100%;text-align:left;justify-content:flex-start;padding:9px 13px;font-size:.84rem;border-radius:999px}
.mob-cat-lbl{font-size:.68rem;font-weight:800;text-transform:uppercase;letter-spacing:.06em;margin:6px 4px 2px;color:var(--neon-blue)}

/* Tablete (961px - 1180px) */
@media (max-width: 1180px) and (min-width: 961px){
  .rooms-col{width:185px}
  .side{width:270px}
  .cat-group{padding:2px 4px;gap:3px}
  button{padding:5px 9px;font-size:.73rem}
}

/* Mod Mobil & Tablete Mici (<= 960px sau body.mobile-mode) */
@media (max-width: 960px){
  .mob-only{display:inline-flex!important;align-items:center;justify-content:center}
  .desk-menu-btn,.desk-cat{display:none!important}
  .top{padding:6px 8px;gap:5px}
  .top-l strong{font-size:.94rem}
  .stream-bar{padding:5px 8px;gap:5px;font-size:.73rem}
  .stream-bar audio{max-width:170px;height:26px}
  .stream-links{display:none}
  .body{position:relative}
  .rooms-col{
    position:fixed;top:0;bottom:0;left:0;z-index:42;width:min(82vw,285px);
    transform:translateX(-105%);transition:transform .22s ease;box-shadow:6px 0 32px rgba(0,0,0,0.8)
  }
  .rooms-col.drawer-open{transform:translateX(0)}
  .side{
    position:fixed;top:0;bottom:0;right:0;z-index:42;width:min(88vw,325px);max-width:90vw;
    box-shadow:-6px 0 32px rgba(0,0,0,0.8)
  }
  .picker-pop{
    left:50%!important;transform:translateX(-50%);bottom:calc(70px + env(safe-area-inset-bottom, 0px));
    width:min(95vw,420px);max-height:55dvh
  }
  .form{padding:6px 8px calc(8px + env(safe-area-inset-bottom, 0px));gap:6px}
  .form input{font-size:16px!important;min-height:42px;padding:8px 14px}
  .form button{min-height:42px;padding:0 15px;font-size:.88rem;flex-shrink:0}
  .sym-panel{padding:4px 8px}
  .sym-panel button{padding:6px 11px;font-size:.8rem}
  .msgs{padding:7px 8px;gap:7px}
  .msg{padding:8px 10px}
  .modal-card{max-height:92dvh;border-radius:16px}
  .modal-body{padding:10px 12px}
  .modal-body table{display:block;overflow-x:auto;white-space:nowrap}
  .login{max-width:94vw;padding:18px}
  .login input{font-size:16px}
}
body.mobile-mode .mob-only{display:inline-flex!important;align-items:center;justify-content:center}
body.mobile-mode .desk-menu-btn,body.mobile-mode .desk-cat{display:none!important}
body.mobile-mode .stream-links{display:none}
body.mobile-mode .rooms-col{
  position:fixed;top:0;bottom:0;left:0;z-index:42;width:min(82vw,285px);
  transform:translateX(-105%);transition:transform .22s ease;box-shadow:6px 0 32px rgba(0,0,0,0.8)
}
body.mobile-mode .rooms-col.drawer-open{transform:translateX(0)}
body.mobile-mode .side{
  position:fixed;top:0;bottom:0;right:0;z-index:42;width:min(88vw,325px);max-width:90vw;
  box-shadow:-6px 0 32px rgba(0,0,0,0.8)
}
body.mobile-mode .picker-pop{
  left:50%!important;transform:translateX(-50%);bottom:calc(70px + env(safe-area-inset-bottom, 0px));
  width:min(95vw,420px);max-height:55dvh
}
body.mobile-mode .form input{font-size:16px!important;min-height:42px}
body.mobile-mode .form button{min-height:42px;padding:0 15px;font-size:.88rem}

.delegated-pill{
  font-size:.64rem;padding:2px 8px;border-radius:999px;font-weight:800;margin-left:4px;
  background:linear-gradient(90deg,#9d4edd,#ff4d94);color:#fff;border:1px solid #f3d9fa;
  box-shadow:0 0 10px rgba(200,75,255,0.65);display:inline-flex;align-items:center;gap:3px
}
.req-pill{
  font-size:.7rem;padding:3px 10px;border-radius:999px;font-weight:800;cursor:pointer;
  background:linear-gradient(90deg,#ffd43b,#ff6b00);color:#1a1000;border:1px solid #fff3bf;
  animation:pulseReq .85s infinite alternate;display:inline-flex;align-items:center;gap:4px
}
@keyframes pulseReq{from{transform:scale(1);box-shadow:0 0 8px rgba(255,212,59,0.5)}to{transform:scale(1.06);box-shadow:0 0 18px rgba(255,107,0,0.95)}}
.msg.tag-flash{border:2px solid #00f59b!important;animation:tagFlashGreen .45s ease-in-out 7}
@keyframes tagFlashGreen{
  0%,100%{box-shadow:0 0 8px rgba(0,245,155,0.5);border-color:#00f59b}
  50%{box-shadow:0 0 24px rgba(0,245,155,1), inset 0 0 12px rgba(0,245,155,0.3);border-color:#a3ffdd}
}
.tag-quick-btn{background:rgba(0,245,155,0.16);color:#7bffcf;border:1px solid rgba(0,245,155,0.5);padding:2px 7px;border-radius:999px;font-size:.68rem;font-weight:800;margin-left:3px;cursor:pointer}
.tag-quick-btn:hover{background:#00f59b;color:#032214}
.long-press-target{user-select:none;-webkit-user-select:none;-webkit-touch-callout:none;cursor:pointer}
.long-press-target.pressing{outline:2px solid #00f59b;border-radius:8px;background:rgba(0,245,155,0.14)!important}


.tenure-pill{font-size:.63rem;padding:2px 7px;border-radius:999px;background:rgba(0,200,255,0.14);color:#b8eeff;border:1px solid rgba(0,200,255,0.35);margin-left:3px;white-space:nowrap}
.act-pill{font-size:.63rem;padding:2px 7px;border-radius:999px;background:rgba(255,107,0,0.2);color:#ffd8a8;border:1px solid rgba(255,107,0,0.5);margin-left:3px;font-weight:700;white-space:nowrap}
.ach-pill{font-size:.62rem;padding:2px 7px;border-radius:999px;background:rgba(200,75,255,0.2);color:#f3d9fa;border:1px solid rgba(200,75,255,0.5);margin-left:3px;font-weight:700;white-space:nowrap}
.react-bar{display:flex;gap:5px;margin-top:6px;flex-wrap:wrap}
.react-btn{background:rgba(255,255,255,0.06);color:var(--t);border:1px solid rgba(255,255,255,0.14);padding:2px 8px;border-radius:999px;font-size:.71rem;cursor:pointer}
.react-btn:hover{border-color:var(--neon-orange);box-shadow:0 0 8px rgba(255,107,0,0.4)}
.react-btn.has{background:rgba(255,42,95,0.22);border-color:rgba(255,42,95,0.65)}
.rec-active{background:#ff2a5f!important;color:#fff!important;animation:pulseBad .7s infinite alternate}
</style>
<script src="https://cdn.jsdelivr.net/npm/hls.js@latest"></script>
</head>
<body>
<div id="bgWrap" style="position:fixed;inset:0;z-index:0;pointer-events:none;transition:opacity .25s ease">
  <div id="bgLayerOut" class="bg-layer" style="opacity:0"></div>
  <div id="bgLayer" class="bg-layer" style="opacity:1"></div>
</div>
<div id="bgOverlay" class="bg-overlay"></div>

<div class="wrap">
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
      <label style="flex-direction:row;align-items:flex-start;gap:8px;font-size:.76rem;color:#c9dcff;margin:10px 0 12px;cursor:pointer">
        <input id="acceptTermsChk" type="checkbox" required style="width:auto;margin-top:2px;accent-color:#ff6b00" />
        <span>Sunt de acord cu <a href="/terms" target="_blank" style="color:#00c8ff">Termenii și Condițiile</a> (toleranță zero față de abuzuri), <a href="/privacy" target="_blank" style="color:#00c8ff">Politica de Confidențialitate</a> și procedura de <a href="/data-deletion" target="_blank" style="color:#00c8ff">Ștergere a Datelor</a>.</span>
      </label>
      <button class="btn-p" style="width:100%" type="submit">Intră în chat</button>
      <div id="lErr" class="err"></div>
      <div style="text-align:center;font-size:.7rem;color:var(--m);margin-top:10px;display:flex;justify-content:center;gap:8px;flex-wrap:wrap">
        <a href="/privacy" target="_blank" style="color:var(--m)">Confidențialitate</a> •
        <a href="/terms" target="_blank" style="color:var(--m)">Termeni</a> •
        <a href="/data-deletion" target="_blank" style="color:var(--m)">Ștergere date</a> •
        <a href="/csae" target="_blank" style="color:var(--m)">Siguranța copiilor</a>
      </div>
    </form>
  </section>

  <section id="chatBox" class="wrap hidden">
    <div class="top">
      <div class="top-l">
        <button id="mobRoomsBtn" class="btn-g btn-xs mob-only" type="button">☰ Camere</button>
        <span class="dot"></span>
        <strong>Haimana Radio</strong>
        <span id="myBadge" class="badge r-user">Ascultător</span>
        <span id="myDelegatedBadge" class="delegated-pill hidden">🔑 Delegat Admini</span>
        <button id="staffReqPill" class="req-pill hidden" type="button" title="Click pentru a merge direct la persoana care solicită aprobare"></button>
        <span id="curRoomLabel" class="badge r-moderator">General Radio</span>
        <span id="wsStatusPill" class="ws-pill">Conectat</span>
      </div>
      <div class="top-r">
        <span id="onCnt" class="badge r-listener" style="font-size:.72rem">0 online</span>
        <button id="openChatVideoBtn" class="btn-d btn-xs" type="button" style="background:linear-gradient(135deg,#dc2626,#9333ea);border:1px solid rgba(248,113,113,0.85)">🎬 Video <span id="chatVideoBadge" style="background:rgba(0,0,0,0.45);padding:1px 5px;border-radius:999px;font-size:.65rem;margin-left:3px">OFF</span></button>

        <div class="cat-group cat-radio desk-cat" title="Radio & Muzică">
          <button id="openLeaderboardBtn" class="btn-w desk-menu-btn" type="button">🏆 Clasamente</button>
          <button id="openDedicationsBtn" class="btn-p desk-menu-btn" type="button">🎵 Dedicații</button>
          <button id="openScheduleBtn" class="btn-g desk-menu-btn" type="button">📅 Program & DJ</button>
          <button id="openSongsBtn" class="btn-g desk-menu-btn" type="button">📜 100 Piese</button>
        </div>

        <div class="cat-group cat-comm desk-cat" title="Comunitate">
          <button id="openStaffDirBtn" class="btn-b desk-menu-btn" type="button">👥 Staff</button>
          <button id="openReviewsBtn" class="btn-g desk-menu-btn" type="button">⭐ Recenzii</button>
          <button id="openReportBtn" class="btn-d desk-menu-btn" type="button">🚩 Raportează</button>
        </div>

        <div class="cat-group cat-files desk-cat" title="Fișiere & Transfer (Staff)">
          <button id="openTransferBtn" class="btn-ok hidden desk-menu-btn" type="button">📦 Transfer 10GB</button>
          <button id="openVaultBtn" class="btn-g hidden desk-menu-btn" type="button">🗄️ Dosare 10GB</button>
        </div>

        <div class="cat-group cat-admin desk-cat" title="Administrare & Securitate">
          <button id="openPrefsBtn" class="btn-g hidden desk-menu-btn" type="button">⭐ Preferințe</button>
          <button id="openBadInvBtn" class="btn-d hidden desk-menu-btn" type="button">🚨 Limbaj</button>
          <button id="openAdminWinBtn" class="btn-v hidden desk-menu-btn" type="button">🛡️ Logări/Ban</button>
          <button id="openAuditPageBtn" class="btn-v hidden desk-menu-btn" type="button">📊 Jurnal</button>
          <button id="openMultiIPBtn" class="btn-b hidden desk-menu-btn" type="button">🌐 Multi-IP</button>
          <button id="openFounderIPBtn" class="btn-w hidden desk-menu-btn" type="button">👑 Monitor IP</button>
          <button id="openTrafficBtn" class="btn-ok hidden desk-menu-btn" type="button">📈 Trafic</button>
        </div>

        <div class="cat-group cat-user" title="Cont & Interfață">
          <button id="bUsers" class="btn-b" type="button">👥 Online</button>
          <button id="bStaff" class="btn-v hidden" type="button">⚙️ Staff</button>
          <input id="avatarFileInput" type="file" accept=".jpg,.jpeg,.jfif,.png,.webp,.gif,.avif,.bmp,.ico,image/jpeg,image/png,image/webp,image/gif,image/avif,image/bmp,image/x-icon" class="hidden" />
          <button id="openAvatarBtn" class="btn-g btn-xs desk-menu-btn" type="button" title="Schimbă poza de profil">🖼️ Avatar</button>
          <button id="mobMenuBtn" class="btn-p mob-only" type="button">☰ Meniu</button>
          <button id="toggleMobModeBtn" class="btn-g btn-xs" type="button" title="Comută între Mod Mobil și Desktop">📱 Mobil</button>
          <button id="logoutBtn" class="btn-d desk-menu-btn" type="button">Ieși</button>
        </div>
      </div>
    </div>

    <div id="drawerBackdrop" class="drawer-backdrop hidden"></div>
    <div id="mobMenuPop" class="mob-menu-pop hidden">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:2px">
        <strong style="font-size:.88rem;color:#ffd43b">⚡ Meniu Rapid Neon</strong>
        <button id="closeMobMenuBtn" class="btn-d btn-xs" style="width:auto" type="button">✕</button>
      </div>
      <div class="mob-cat-lbl" style="color:#ff922b">🎵 Radio & Muzică</div>
      <button id="mBtnLeaderboard" class="btn-w" type="button">🏆 Clasamente</button>
      <button id="mBtnDedications" class="btn-p" type="button">🎵 Dedicații</button>
      <button id="mBtnSchedule" class="btn-g" type="button">📅 Program & DJ</button>
      <button id="mBtnSongs" class="btn-g" type="button">📜 Istoric 100 Piese</button>

      <div class="mob-cat-lbl" style="color:#00c8ff">👥 Comunitate</div>
      <button id="mBtnStaffDir" class="btn-b" type="button">👥 Echipa Staff</button>
      <button id="mBtnReviews" class="btn-g" type="button">⭐ Recenzii & Propuneri</button>
      <button id="mBtnReport" class="btn-d" type="button">🚩 Raportează utilizator</button>

      <div id="mobCatFilesLbl" class="mob-cat-lbl hidden" style="color:#00f59b">📦 Fișiere & Transfer (Staff)</div>
      <button id="mBtnTransfer" class="btn-ok hidden" type="button">📦 Transfer 10GB & Istoric</button>
      <button id="mBtnVault" class="btn-g hidden" type="button">🗄️ Dosare/Fișiere 10GB</button>

      <div class="mob-cat-lbl" style="color:#c84bff">🛡️ Administrare & Staff</div>
      <button id="mBtnPrefs" class="btn-g hidden" type="button">⭐ Preferințe</button>
      <button id="mBtnBadInv" class="btn-d hidden" type="button">🚨 Inventar Limbaj</button>
      <button id="mBtnAdminWin" class="btn-v hidden" type="button">🛡️ Logări & Blocări Admin</button>
      <button id="mBtnAudit" class="btn-v hidden" type="button">📊 Jurnal Staff (6 luni)</button>
      <button id="mBtnMultiIP" class="btn-b hidden" type="button">🌐 Utilizatori Multi-IP</button>
      <button id="mBtnFounderIP" class="btn-w hidden" type="button">👑 Monitor Schimbări IP (Fondator)</button>
      <button id="mBtnTraffic" class="btn-ok hidden" type="button">📈 Statistici Trafic & Ore</button>

      <div class="mob-cat-lbl" style="color:#ffd43b">⚙️ Cont & Linkuri</div>
      <a href="https://haimanaradio.go.ro/" target="_blank" rel="noopener" class="btn-g" style="text-decoration:none;padding:9px 13px;border-radius:999px;font-size:.84rem;font-weight:700">🌐 Sait Haimana Radio</a>
      <button id="mBtnAvatar" class="btn-g" type="button">🖼️ Poză Profil (Avatar)</button>
      <button id="mBtnLogout" class="btn-d" type="button">🚪 Ieși din chat</button>
    </div>

    <div class="stream-bar">
      <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
        <span>🎧 <strong>Acum în emisie:</strong> <span id="nowPlayingText">Neactualizat</span></span>
        <button id="voteLikeBtn" class="btn-ok btn-xs" type="button" title="Îmi place piesa">👍 <span id="likeCnt">0</span></button>
        <button id="voteDislikeBtn" class="btn-d btn-xs" type="button" title="Nu-mi place piesa">👎 <span id="dislikeCnt">0</span></button>
        <button id="openTopSongsBtn" class="btn-w btn-xs" type="button">🔥 Top Piese</button>
        <span id="djOnAirBadge" class="badge r-founder hidden">🎙️ DJ On Air: <span id="djOnAirName"></span></span>
        <audio id="roomAudioPlayer" controls preload="none" style="height:28px;max-width:240px"></audio>
        <select id="chatChannelSel" style="width:auto;padding:3px 7px;font-size:.72rem;border-radius:999px;color:#67e8f9" title="Selectează canalul radio"><option value="/live" selected>📻 /live</option><option value="/live2">📻 /live2</option><option value="/live3">📻 /live3</option></select>
        <button id="switchStreamBtn" class="btn-g btn-xs" type="button">🔄 Schimbă sursă</button>
        <span id="streamSourceLbl" class="hint" style="margin:0"></span>
      </div>
      <div class="stream-links" id="siteLinksBar">
        <a id="primarySiteLink" href="https://haimanaradio.go.ro/" target="_blank" rel="noopener">🌐 Sait Haimana Radio</a>
        <a href="https://haimanaradio.home.ro/" target="_blank" rel="noopener">🌐 Backup home.ro</a>
      </div>
    </div>

    <div id="pinBar" class="pinbar hidden">📌 <span id="pinText"></span></div>
    <div id="badAlertBanner" class="bad-banner hidden">
      <span id="badAlertText"></span>
      <button id="jumpBadUserBtn" class="btn-d btn-xs" type="button">Mergi la utilizator & conversație</button>
    </div>
    <div id="alertBox" class="alert hidden"></div>
    <div id="muteBanner" class="pinbar hidden" style="background:rgba(240,140,0,0.22);border-color:rgba(240,140,0,0.55);color:#ffe8cc">🔇 Ești pe MUTE în chat — poți asculta muzica și citi mesajele, dar nu poți scrie. Expiră automat în <strong id="muteCountdown">--</strong>.</div>
    <div id="lockdownBanner" class="pinbar hidden" style="background:rgba(224,49,49,0.25);border-color:rgba(224,49,49,0.6);color:#ffc9c9">🔒 Camera este în mod <strong>LOCKDOWN</strong> (doar Staff-ul poate scrie temporar).</div>
    <div id="triviaBanner" class="pinbar hidden" style="background:rgba(151,117,250,0.22);border-color:rgba(151,117,250,0.6);color:#eebefa;display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
      <span id="triviaText"></span>
      <button id="stopTriviaBtn" class="btn-d btn-xs hidden" type="button">✕ Închide Trivia</button>
    </div>
    <div id="pollBanner" class="pinbar hidden" style="background:rgba(32,201,151,0.16);border-color:rgba(32,201,151,0.5);color:#c3fae8"></div>
    <div id="giveawayBanner" class="pinbar hidden" style="background:rgba(255,212,59,0.18);border-color:rgba(255,212,59,0.55);color:#fff3bf"></div>
    <div id="antiRaidBanner" class="pinbar hidden" style="background:rgba(224,49,49,0.28);border-color:rgba(224,49,49,0.65);color:#ffd8d8">🛡️ <strong>MOD ANTI-RAID ACTIV:</strong> IP-urile noi necunoscute sunt blocate temporar.</div>

    <div class="body">
      <aside id="roomsCol" class="rooms-col">
        <div style="display:flex;justify-content:space-between;align-items:center">
          <h4>Camere Discuții</h4>
          <button id="closeRoomsBtn" class="btn-d btn-xs mob-only" type="button">✕</button>
        </div>
        <div id="roomsList" style="display:flex;flex-direction:column;gap:6px"></div>

        <div id="adminRoomCreator" class="hidden" style="margin-top:8px;border-top:1px solid var(--b);padding-top:8px">
          <h4>Cameră Nouă (Admin)</h4>
          <input id="newRoomName" type="text" maxlength="24" placeholder="Nume cameră..." style="margin-bottom:5px;font-size:.76rem" />
          <select id="newRoomAccess" style="margin-bottom:5px;font-size:.76rem">
            <option value="all">Toți utilizatorii</option>
            <option value="staff">Moderatori + Admini</option>
            <option value="admin">Doar Admini</option>
          </select>
          <button id="createRoomBtn" class="btn-ok btn-xs" style="width:100%" type="button">➕ Salvează Camera</button>
        </div>
      </aside>

      <div class="main">
        <div style="padding:5px 12px 0;display:flex;justify-content:space-between;align-items:center">
          <button id="loadOlderBtn" class="btn-g btn-xs" type="button">⬆️ Încarcă mesaje mai vechi</button>
          <div id="staffNowPlayBox" class="hidden" style="display:flex;gap:5px;align-items:center">
            <input id="nowPlayInput" type="text" placeholder="Setează piesa live..." style="width:190px;padding:3px 7px;font-size:.74rem" />
            <button id="setNowPlayBtn" class="btn-ok btn-xs" type="button">Actualizează</button>
          </div>
        </div>

        <div id="msgs" class="msgs"></div>
        <div id="typingBar" class="typing-bar"></div>
        <div id="replyBar" class="reply-preview hidden">
          <span>Răspunzi lui <strong id="replyToUser"></strong>: <span id="replyToSnippet"></span></span>
          <button id="cancelReplyBtn" class="btn-g btn-xs" type="button">✕</button>
        </div>

        <div style="position:relative">
          <div id="emojiBoxPop" class="picker-pop hidden">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px">
              <strong style="font-size:.8rem;color:#ffb38a">😀 Emoji (Cele mai folosite primele)</strong>
              <button id="closeEmojiPopBtn" class="btn-d btn-xs" type="button">✕</button>
            </div>
            <div id="emojiBar" class="sym-row"></div>
            <div id="emojiStaffControls" class="hidden" style="display:flex;align-items:center;gap:4px;flex-wrap:wrap;border-top:1px solid var(--b);padding-top:6px;margin-top:6px">
              <input id="newEmojiVal" type="text" maxlength="20" placeholder="Emoji nou..." style="flex:1;min-width:90px;padding:3px 6px;font-size:.74rem" />
              <button id="addEmojiBtn" class="btn-ok btn-xs" type="button">➕ Adaugă</button>
              <button id="toggleEmojiDelBtn" class="btn-d btn-xs" type="button">🗑️ Elimină</button>
            </div>
          </div>

          <div id="emoticonBoxPop" class="picker-pop hidden">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px">
              <strong style="font-size:.8rem;color:#ffb38a">🎨 Emoticoane Desenate & Radio (Cele mai folosite primele)</strong>
              <button id="closeEmoticonPopBtn" class="btn-d btn-xs" type="button">✕</button>
            </div>
            <div id="emoticonBar" class="sym-row"></div>
            <div id="emoticonStaffControls" class="hidden" style="display:flex;align-items:center;gap:4px;flex-wrap:wrap;border-top:1px solid var(--b);padding-top:6px;margin-top:6px">
              <input id="newEmoticonVal" type="text" maxlength="20" placeholder="Emoticon nou..." style="flex:1;min-width:90px;padding:3px 6px;font-size:.74rem" />
              <button id="addEmoticonBtn" class="btn-ok btn-xs" type="button">➕ Adaugă</button>
              <button id="toggleEmoticonDelBtn" class="btn-d btn-xs" type="button">🗑️ Elimină</button>
            </div>
          </div>

          <div class="sym-panel">
            <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
              <button id="openEmojiBoxBtn" class="btn-g btn-xs" type="button">😀 Emoji</button>
              <button id="openEmoticonBoxBtn" class="btn-g btn-xs" type="button">🎨 Emoticoane Desenate</button>
            </div>
            <label style="flex-direction:row;align-items:center;gap:4px;margin:0;font-size:.72rem;color:var(--m)">
              <input id="soundToggle" type="checkbox" style="width:auto;margin:0" /> Sunet
            </label>
          </div>
        </div>

        <form id="msgForm" class="form" action="javascript:void(0)">
          <button id="voiceRecBtn" class="btn-g" type="button" title="Înregistrează mesaj vocal (max 15s)">🎙️</button>
          <input id="mInput" type="text" maxlength="500" enterkeyhint="send" placeholder="Scrie un mesaj (@nume)..." autocomplete="off" />
          <button id="sendMsgBtn" class="btn-p" type="submit">Trimite</button>
        </form>
      </div>

      <aside id="usersSide" class="side">
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px">
          <h3 style="margin:0">Utilizatori online</h3>
          <button id="closeUsersBtn" class="btn-d btn-xs mob-only" type="button">✕</button>
        </div>
        <ul id="uList" class="ulist"></ul>

        <h4>Trimite Preferință</h4>
        <div class="row">
          <input id="prefInput" type="text" maxlength="160" placeholder="Gen muzical / preferință..." style="font-size:.76rem" />
          <button id="sendPrefBtn" class="btn-ok btn-xs" type="button">Trimite</button>
        </div>
      </aside>

      <aside id="staffSide" class="side hidden">
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px">
          <h3 style="margin:0">Moderare & Piese (.txt)</h3>
          <button id="closeStaffBtn" class="btn-d btn-xs mob-only" type="button">✕</button>
        </div>

        <label>Țintă (nume sau IP)
          <input id="tInput" type="text" placeholder="Nume utilizator" />
        </label>
        <div class="row">
          <select id="muteDurSelect" style="width:78px;padding:4px;font-size:.74rem">
            <option value="5">5 min</option>
            <option value="10" selected>10 min</option>
            <option value="30">30 min</option>
            <option value="60">60 min</option>
            <option value="180">3 ore</option>
          </select>
          <button id="muteBtn" class="btn-w btn-xs" style="flex:1" type="button">🔇 Mute</button>
          <button id="unmuteBtn" class="btn-ok btn-xs" style="flex:1" type="button">🔊 Scoate Mute</button>
          <button id="kickBtn" class="btn-d btn-xs" type="button">Kick</button>
        </div>
        <div id="activeMutesBox" style="margin-bottom:6px"></div>
        <div class="row">
          <button id="grantListenerBtn" class="btn-ok btn-xs" style="flex:1" type="button">🎧 Acordă Ascultător</button>
          <button id="revokeListenerBtn" class="btn-g btn-xs" style="flex:1" type="button">👤 Scoate Ascultător</button>
        </div>

        <h4>Blocare utilizator</h4>
        <div class="row" style="flex-wrap:wrap">
          <button class="btn-d btn-xs ban-dur-btn" data-dur="24h" type="button">24h / 1 zi</button>
          <button class="btn-d btn-xs ban-dur-btn" data-dur="72h" type="button">72h / 3 zile</button>
          <button class="btn-d btn-xs ban-dur-btn admin-only-dur" data-dur="336h" type="button">336h / 14 zile</button>
          <button class="btn-d btn-xs ban-dur-btn admin-only-dur" data-dur="720h" type="button">720h / 30 zile</button>
          <button class="btn-d btn-xs ban-dur-btn admin-only-dur" data-dur="perm" type="button">Permanent</button>
        </div>

        <h4>🛡️ Filtre & Protecție Cameră (Staff)</h4>
        <div class="row" style="flex-wrap:wrap">
          <button id="toggleAntiLinkBtn" class="btn-g btn-xs" style="flex:1" type="button">🔗 Anti-Link: OFF</button>
          <button id="toggleAntiCapsBtn" class="btn-g btn-xs" style="flex:1" type="button">🔠 Anti-CAPS: OFF</button>
        </div>
        <div class="row" style="flex-wrap:wrap">
          <button id="toggleLockdownBtn" class="btn-g btn-xs" style="flex:1" type="button">🔒 Lockdown: OFF</button>
          <button id="openPollCreatorBtn" class="btn-ok btn-xs" style="flex:1" type="button">📊 Sondaj Live</button>
          <button id="openTriviaCreatorBtn" class="btn-p btn-xs" style="flex:1" type="button">🎯 Trivia</button>
        </div>
        <div class="row" style="flex-wrap:wrap">
          <button id="toggleVoiceBtn" class="btn-ok btn-xs" style="flex:1" type="button">🎙️ Voce: ON</button>
          <button id="toggleAntiRaidBtn" class="btn-g btn-xs" style="flex:1" type="button">🛡️ Anti-Raid: OFF</button>
        </div>
        <div class="row" style="flex-wrap:wrap">
          <button id="openGiveawayCreatorBtn" class="btn-w btn-xs" style="flex:1" type="button">🎁 Tombolă Live</button>
          <button id="openMacrosModalBtn" class="btn-g btn-xs" style="flex:1" type="button">📋 Macro-uri Staff</button>
        </div>
        <div id="founderToolsRow" class="row hidden" style="flex-wrap:wrap">
          <button id="openBotsModalBtn" class="btn-w btn-xs" style="flex:1" type="button">🤖 Boți Radio (Auto)</button>
          <button id="backupNowBtn" class="btn-ok btn-xs" style="flex:1" type="button">💾 Backup Acum</button>
        </div>

        <h4>🚫 Filtru Cuvinte Interzise</h4>
        <div class="row">
          <input id="badWordInput" type="text" maxlength="40" placeholder="Adaugă cuvânt..." style="font-size:.76rem" />
          <button id="addBadWordBtn" class="btn-ok btn-xs" type="button">➕ Adaugă</button>
        </div>
        <div id="badWordsChips" style="display:flex;flex-wrap:wrap;gap:4px;margin-bottom:6px"></div>

        <h4>📄 Piese din Fișier .TXT (Manual & Auto 1–30s)</h4>
        <input id="tracksFilePicker" type="file" accept=".txt,text/plain" style="margin-bottom:5px;font-size:.74rem" />
        <input id="tracksPathInput" type="text" placeholder="Cale exactă .txt din player (ex: C:\Radio\now_playing.txt)" style="margin-bottom:5px;font-size:.74rem" />
        <button id="importTracksBtn" class="btn-p btn-xs" style="width:100%;margin-bottom:6px" type="button">📂 Citește și Încarcă .TXT</button>

        <div id="autoTrackAdminBox" class="hidden card-item" style="margin-bottom:6px">
          <div style="font-weight:700;margin-bottom:4px">⏱️ Interval citire automată .TXT: <span id="autoSecVal">1</span>s</div>
          <div class="row">
            <button id="secMinusBtn" class="btn-g btn-xs" type="button">-1s</button>
            <button id="secPlusBtn" class="btn-g btn-xs" type="button">+1s</button>
            <button id="saveAutoTrackBtn" class="btn-ok btn-xs" style="flex:1" type="button">Salvează Auto</button>
          </div>
        </div>

        <div id="admBox" class="hidden">
          <h4>🔗 Adaugă Link (Admin)</h4>
          <input id="newLinkTitle" type="text" maxlength="40" placeholder="Titlu link..." style="margin-bottom:4px;font-size:.74rem" />
          <div class="row">
            <input id="newLinkURL" type="text" maxlength="200" placeholder="http://..." style="font-size:.74rem" />
            <button id="addLinkBtn" class="btn-ok btn-xs" type="button">➕</button>
          </div>

          <h4>⚙️ Setări Admin</h4>
          <label>Mesaj fixat (PIN)
            <div class="row">
              <input id="pinInput" type="text" maxlength="180" placeholder="Anunț fixat..." style="font-size:.76rem" />
              <button id="setPinBtn" class="btn-g btn-xs" type="button">Fixează</button>
            </div>
          </label>
          <label>Slow mode (sec)
            <div class="row">
              <input id="slowInput" type="number" min="0" max="120" value="2" style="width:74px" />
              <button id="slowBtn" class="btn-g btn-xs" type="button">Setează</button>
            </div>
          </label>
          <button id="clearBtn" class="btn-d btn-xs" style="width:100%" type="button">Curăță camera curentă</button>

          <h4>🖼️ Fundal Chat (Poze & GIF)</h4>
          <input id="bgFileInput" type="file" multiple accept=".jpg,.jpeg,.jpe,.jfif,.png,.apng,.webp,.gif,.avif,.bmp,.dib,.ico,image/*" class="hidden" />
          <input id="bgFolderInput" type="file" webkitdirectory directory multiple class="hidden" />
          <div class="row" style="flex-wrap:wrap">
            <button id="bgListBtn" class="btn-v btn-xs" style="flex:1" type="button">🖼️ Listă Poze (0)</button>
            <button id="bgNextBtn" class="btn-w btn-xs" type="button" title="Următoarea poză">⏭</button>
            <button id="bgOnTrackBtn" class="btn-g btn-xs" style="flex:1" type="button" title="Schimbă poza odată cu melodia">🎵 Cu piesa: OFF</button>
          </div>
          <div class="row" style="flex-wrap:wrap">
            <button id="bgFitBtn" class="btn-ok btn-xs" style="flex:1" type="button" title="Umple tot ecranul (cover) / Întreagă (contain)">⤢ Umple: ON</button>
            <button id="bgFadeBtn" class="btn-ok btn-xs" style="flex:1" type="button" title="Tranziție lină (fade) între poze">✨ Fade: ON</button>
          </div>
          <div class="row">
            <span style="font-size:.7rem;color:var(--m)">Opacitate:</span>
            <input id="bgOpacitySlider" type="range" min="0" max="100" value="75" style="flex:1;padding:0;accent-color:#c84bff" />
            <span id="bgOpacityVal" style="font-size:.7rem;width:30px;text-align:right">75%</span>
          </div>

        </div>

        <div id="staffKeysManagerBox" class="hidden">
          <h4>👥 Moderatori & Admini</h4>
          <div class="row">
            <select id="newStaffRole" style="width:96px;padding:5px;font-size:.74rem">
              <option value="moderator">Moderator</option>
              <option id="optRoleAdmin" value="admin">Admin</option>
            </select>
            <input id="newStaffLabel" type="text" maxlength="24" placeholder="Etichetă" style="padding:5px;font-size:.74rem" />
          </div>
          <div class="row">
            <input id="newStaffSecret" type="password" maxlength="64" placeholder="Parolă / cheie" style="padding:5px;font-size:.74rem" autocomplete="new-password" />
            <button id="addStaffBtn" class="btn-ok btn-xs" type="button">Adaugă</button>
          </div>
          <div id="staffKeysList"></div>
        </div>

        <div id="founderDelegateBox" class="hidden">
          <h4>👑 Delegare Drept Admini (Doar Fondator)</h4>
          <div class="hint" style="margin-bottom:5px">Alege cui (Admin sau Moderator) îi dai dreptul special de a adăuga/șterge Admini:</div>
          <div class="row">
            <button id="grantAdmMgrBtn" class="btn-ok btn-xs" style="flex:1" type="button">🔑 Acordă Drept Admini</button>
            <button id="revokeAdmMgrBtn" class="btn-d btn-xs" style="flex:1" type="button">🚫 Revocă Drept</button>
          </div>
          <div id="adminManagersList"></div>
        </div>
      </aside>
    </div>
  </section>
</div>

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
let leaderboardData = null;
let preferences = [];
let customLinks = [];
let symbols = [];
let transferHistory = [];
let userPermissions = [];
let myVaultPerms = {canUpload: false, canDownload: false, canTransferUpload: true, canTransferDownload: true};
let accessRequests = [];

let staffDirectory = [];
let staffContacts = [];
let userReports = [];
let reviewsList = [];
let songVotes = {song: '', likes: 0, dislikes: 0};
let topSongsList = [];
let activePoll = null;
let radioSchedule = [];
let djOnAir = '';
let radioBots = [];
let antiLinkOn = false;
let antiCapsOn = false;
let roomLocked = false;
let activeTrivia = null;
let ignoredUsers = [];
let myStatusText = '';
let activePMUser = '';
let pmMessagesMap = {};
let voiceEnabled = true;
let antiRaidUntil = 0;
let activeGiveaway = null;
let staffMacros = [];


function syncExtraStaffButtons(){
  const vb = document.getElementById('toggleVoiceBtn');
  const vRec = document.getElementById('voiceRecBtn');
  const ar = document.getElementById('toggleAntiRaidBtn');
  const arb = document.getElementById('antiRaidBanner');
  const isAR = antiRaidUntil > Date.now();
  if(vb){ vb.textContent = '🎙️ Voce: ' + (voiceEnabled ? 'ON' : 'OFF'); vb.className = (voiceEnabled ? 'btn-ok' : 'btn-g') + ' btn-xs'; }
  if(vRec){ vRec.classList.toggle('hidden', !voiceEnabled); }
  if(ar){ ar.textContent = '🛡️ Anti-Raid: ' + (isAR ? 'ON' : 'OFF'); ar.className = (isAR ? 'btn-d' : 'btn-g') + ' btn-xs'; }
  if(arb){ arb.classList.toggle('hidden', !isAR); }
}
setInterval(syncExtraStaffButtons, 5000);

function renderGiveawayBanner(){
  const b = document.getElementById('giveawayBanner');
  if(!b) return;
  if(!activeGiveaway || !activeGiveaway.active){
    b.classList.add('hidden');
    return;
  }
  b.classList.remove('hidden');
  b.innerHTML = '';
  const row = document.createElement('div');
  row.style.display = 'flex'; row.style.justifyContent = 'space-between'; row.style.alignItems = 'center'; row.style.gap = '8px'; row.style.flexWrap = 'wrap';
  const cnt = (activeGiveaway.participants || []).length;
  const info = document.createElement('span');
  if(activeGiveaway.winner){
    info.innerHTML = '🎉 <strong>TOMBOLĂ („' + escapeHtml(activeGiveaway.title) + '”) — CÂȘTIGĂTOR: 🏆 ' + escapeHtml(activeGiveaway.winner) + '</strong> (' + cnt + ' participanți)';
  } else {
    info.innerHTML = '🎁 <strong>TOMBOLĂ LIVE:</strong> ' + escapeHtml(activeGiveaway.title) + ' <span class="hint">(' + cnt + ' înscriși)</span>';
  }
  const btns = document.createElement('div'); btns.style.display='flex'; btns.style.gap='5px'; btns.style.flexWrap='wrap';
  if(!activeGiveaway.winner){
    const jb = document.createElement('button'); jb.type='button'; jb.className='btn-ok btn-xs'; jb.textContent='🎟️ Participă (' + cnt + ')';
    jb.onclick = () => send('join_giveaway', {});
    btns.appendChild(jb);
  }
  if(canMod()){
    if(!activeGiveaway.winner){
      const db = document.createElement('button'); db.type='button'; db.className='btn-p btn-xs'; db.textContent='🎲 Extrage Câștigător';
      db.onclick = () => send('draw_giveaway', {});
      btns.appendChild(db);
    }
    const cb = document.createElement('button'); cb.type='button'; cb.className='btn-d btn-xs'; cb.textContent='✕ Închide';
    cb.onclick = () => send('close_giveaway', {});
    btns.appendChild(cb);
  }
  row.append(info, btns);
  b.appendChild(row);
}

function openMacrosModal(){
  openModal('📋 Comenzi Rapide / Macro-uri Staff', (container) => {
    container.id = 'macrosModalBody';
    renderMacrosContent(container);
  });
}

function renderMacrosContent(container){
  container.innerHTML = '<div class="hint">Apasă „📢 Trimite” sau scrie comanda direct în chat (ex: <code>/reguli</code>).</div>';
  if(isFounder()){
    const form = document.createElement('div');
    form.className = 'card-item';
    form.innerHTML = '<div class="row" style="flex-wrap:wrap">'
      + '<input id="macCmdInp" type="text" maxlength="20" placeholder="Comandă (ex: reguli)" style="width:140px" />'
      + '<input id="macTxtInp" type="text" maxlength="300" placeholder="Textul trimis în chat..." style="flex:1;min-width:180px" />'
      + '<button id="macAddBtn" class="btn-ok btn-xs" type="button">➕ Salvează</button></div>';
    form.querySelector('#macAddBtn').onclick = () => {
      const cmd = form.querySelector('#macCmdInp').value.trim();
      const text = form.querySelector('#macTxtInp').value.trim();
      if(!cmd || !text) return;
      send('add_macro', {command: cmd, text});
      form.querySelector('#macCmdInp').value = '';
      form.querySelector('#macTxtInp').value = '';
    };
    container.appendChild(form);
  }
  (staffMacros || []).forEach(m => {
    const card = document.createElement('div');
    card.className = 'card-item';
    card.style.display='flex'; card.style.justifyContent='space-between'; card.style.alignItems='center'; card.style.gap='8px'; card.style.flexWrap='wrap';
    card.innerHTML = '<div><code>/' + escapeHtml(m.command) + '</code> — ' + escapeHtml(m.text) + '</div>';
    const act = document.createElement('div'); act.style.display='flex'; act.style.gap='4px';
    const ub = document.createElement('button'); ub.type='button'; ub.className='btn-p btn-xs'; ub.textContent='📢 Trimite';
    ub.onclick = () => { send('use_macro', {command: m.command}); modalBackdrop.classList.add('hidden'); };
    act.appendChild(ub);
    if(isFounder()){
      const db = document.createElement('button'); db.type='button'; db.className='btn-d btn-xs'; db.textContent='🗑️';
      db.onclick = () => send('delete_macro', {id: m.id});
      act.appendChild(db);
    }
    card.appendChild(act);
    container.appendChild(card);
  });
}

let mediaRec = null;
let recChunks = [];
let recTimer = null;
const voiceRecBtn = document.getElementById('voiceRecBtn');
if(voiceRecBtn){
  voiceRecBtn.onclick = async () => {
    if(!voiceEnabled){ showAlert('Mesajele vocale sunt dezactivate.'); return; }
    if(mediaRec && mediaRec.state === 'recording'){
      mediaRec.stop();
      return;
    }
    if(!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia){
      showAlert('Browserul tău nu suportă înregistrare vocală (necesită HTTPS sau localhost).');
      return;
    }
    try{
      const stream = await navigator.mediaDevices.getUserMedia({audio: true});
      recChunks = [];
      mediaRec = new MediaRecorder(stream);
      mediaRec.ondataavailable = (e) => { if(e.data && e.data.size > 0) recChunks.push(e.data); };
      mediaRec.onstop = async () => {
        clearTimeout(recTimer);
        voiceRecBtn.classList.remove('rec-active');
        voiceRecBtn.textContent = '🎙️';
        stream.getTracks().forEach(t => t.stop());
        const blob = new Blob(recChunks, {type: 'audio/webm'});
        if(blob.size < 200) return;
        const fd = new FormData();
        fd.append('voice', blob, 'voice.webm');
        const resp = await fetch('/api/voice/upload', {
          method: 'POST',
          headers: {'X-Sender': me ? me.username : '', 'X-Room-Id': String(currentRoomId)},
          body: fd
        });
        const res = await resp.json();
        if(!res.ok) showAlert(res.error || 'Nu s-a putut trimite mesajul vocal.');
      };
      mediaRec.start();
      voiceRecBtn.classList.add('rec-active');
      voiceRecBtn.textContent = '⏹️';
      showAlert('🎙️ Înregistrare pornită (max 15s). Apasă ⏹️ pentru a trimite.');
      recTimer = setTimeout(() => { if(mediaRec && mediaRec.state === 'recording') mediaRec.stop(); }, 15000);
    } catch(_){
      showAlert('Nu am putut accesa microfonul.');
    }
  };
}

function syncFilterButtons(){
  const al = document.getElementById('toggleAntiLinkBtn');
  const ac = document.getElementById('toggleAntiCapsBtn');
  const ld = document.getElementById('toggleLockdownBtn');
  const lb = document.getElementById('lockdownBanner');
  if(al){ al.textContent = '🔗 Anti-Link: ' + (antiLinkOn ? 'ON' : 'OFF'); al.className = (antiLinkOn ? 'btn-ok' : 'btn-g') + ' btn-xs'; }
  if(ac){ ac.textContent = '🔠 Anti-CAPS: ' + (antiCapsOn ? 'ON' : 'OFF'); ac.className = (antiCapsOn ? 'btn-ok' : 'btn-g') + ' btn-xs'; }
  if(ld){ ld.textContent = '🔒 Lockdown: ' + (roomLocked ? 'ON' : 'OFF'); ld.className = (roomLocked ? 'btn-d' : 'btn-g') + ' btn-xs'; }
  if(lb) lb.classList.toggle('hidden', !roomLocked);
}

function renderSongVotes(){
  const l = document.getElementById('likeCnt');
  const d = document.getElementById('dislikeCnt');
  if(l) l.textContent = songVotes.likes || 0;
  if(d) d.textContent = songVotes.dislikes || 0;
}

function renderDJOnAir(){
  const b = document.getElementById('djOnAirBadge');
  const n = document.getElementById('djOnAirName');
  if(!b || !n) return;
  if(djOnAir){ n.textContent = djOnAir; b.classList.remove('hidden'); }
  else { b.classList.add('hidden'); }
}

function renderTriviaBanner(){
  const b = document.getElementById('triviaBanner');
  const t = document.getElementById('triviaText');
  const sb = document.getElementById('stopTriviaBtn');
  if(!b || !t) return;
  if(activeTrivia && activeTrivia.active){
    t.textContent = '🎯 TRIVIA (+' + activeTrivia.points + ' pct): ' + activeTrivia.question + ' — Scrie răspunsul în chat!';
    b.classList.remove('hidden');
    if(sb) sb.classList.toggle('hidden', !canMod());
  } else {
    b.classList.add('hidden');
  }
}

function renderPollBanner(){
  const b = document.getElementById('pollBanner');
  if(!b) return;
  if(!activePoll || !activePoll.active){
    b.classList.add('hidden');
    return;
  }
  b.classList.remove('hidden');
  b.innerHTML = '';
  const head = document.createElement('div');
  head.style.display = 'flex'; head.style.justifyContent = 'space-between'; head.style.alignItems = 'center'; head.style.gap = '6px';
  head.innerHTML = '<span>📊 <strong>Sondaj Live:</strong> ' + escapeHtml(activePoll.question) + ' <span class="hint">(' + activePoll.total_votes + ' voturi)</span></span>';
  if(canMod()){
    const cb = document.createElement('button'); cb.type='button'; cb.className='btn-d btn-xs'; cb.textContent='✕ Închide';
    cb.onclick = () => send('close_poll', {});
    head.appendChild(cb);
  }
  b.appendChild(head);
  const optsRow = document.createElement('div');
  optsRow.style.display = 'flex'; optsRow.style.gap = '6px'; optsRow.style.flexWrap = 'wrap'; optsRow.style.marginTop = '5px';
  (activePoll.options || []).forEach(op => {
    const ob = document.createElement('button');
    ob.type = 'button';
    ob.className = 'btn-g btn-xs';
    ob.textContent = op.text + ' — ' + op.pct + '% (' + op.votes + ')';
    ob.onclick = () => send('vote_poll', {pollId: activePoll.id, optionIdx: op.index});
    optsRow.appendChild(ob);
  });
  b.appendChild(optsRow);
}

function openTopSongsModal(){
  openModal('🔥 Top Piese Votate de Ascultători — Săptămâna Curentă', (container) => {
    const bar = document.createElement('div');
    bar.className = 'row'; bar.style.flexWrap = 'wrap';
    bar.innerHTML = '<button id="tsOpenWinBtn" class="btn-p btn-xs" type="button">🪟 Deschide Fereastră Separată (Nume Ascultători)</button>'
      + '<a href="/api/music-prefs/csv?kind=voted" class="btn-ok btn-xs" style="text-decoration:none">📥 Export CSV</a>'
      + '<button id="tsSaveNowBtn" class="btn-w btn-xs" type="button">💾 Salvează acum în dosar</button>';
    bar.querySelector('#tsOpenWinBtn').onclick = () => window.open('/voted-songs', '_blank');
    bar.querySelector('#tsSaveNowBtn').onclick = async () => {
      const r = await fetch('/api/music-prefs/export-now', {method:'POST'});
      const j = await r.json();
      showAlert(j.ok ? ('💾 Salvat în dosarul „melodii votate si preferinte”!') : (j.error || 'Eroare'));
    };
    container.appendChild(bar);
    if(!topSongsList || topSongsList.length === 0){
      const p = document.createElement('div'); p.className='hint'; p.textContent='Încă nu sunt voturi pe piese în această săptămână. Folosește butoanele 👍 / 👎 din bara de sus!';
      container.appendChild(p);
      return;
    }
    const tbl = document.createElement('table');
    tbl.innerHTML = '<thead><tr><th>#</th><th>Piesă</th><th>👍 Îmi place</th><th>👎 Nu-mi place</th></tr></thead><tbody></tbody>';
    const tb = tbl.querySelector('tbody');
    topSongsList.forEach((s, idx) => {
      const tr = document.createElement('tr');
      tr.innerHTML = '<td><strong>#' + (idx+1) + '</strong></td><td><strong>' + escapeHtml(s.song) + '</strong></td><td style="color:#51cf66">' + s.likes + '</td><td style="color:#ff8787">' + s.dislikes + '</td>';
      tb.appendChild(tr);
    });
    container.appendChild(tbl);
  });
}

function openScheduleModal(){
  openModal('📅 Program Emisiuni & DJ On Air', (container) => {
    container.id = 'scheduleModalBody';
    renderScheduleContent(container);
  });
}

function renderScheduleContent(container){
  container.innerHTML = '<div class="card-item">🎙️ <strong>DJ On Air acum:</strong> ' + (djOnAir ? '<strong>' + escapeHtml(djOnAir) + '</strong>' : '<span class="hint">AutoDJ / Neactualizat</span>') + '</div>';
  if(canMod()){
    const djRow = document.createElement('div');
    djRow.className = 'row';
    djRow.innerHTML = '<input id="djSetInp" type="text" maxlength="24" value="' + escapeHtml(djOnAir || '') + '" placeholder="Nume DJ On Air (lasă gol pt AutoDJ)..." style="flex:1" />'
      + '<button id="djSetBtn" class="btn-ok btn-xs" type="button">🎙️ Setează DJ Live</button>';
    djRow.querySelector('#djSetBtn').onclick = () => send('set_dj_on_air', {dj: djRow.querySelector('#djSetInp').value.trim()});
    container.appendChild(djRow);
  }
  if(isAdmin()){
    const addBox = document.createElement('div');
    addBox.className = 'card-item';
    addBox.innerHTML = '<strong>Adaugă Emisiune în Program (Admin / Fondator)</strong>'
      + '<div class="row" style="margin-top:6px;flex-wrap:wrap">'
      + '<select id="schDay" style="width:110px"><option>Luni</option><option>Marți</option><option>Miercuri</option><option>Joi</option><option>Vineri</option><option>Sâmbătă</option><option>Duminică</option><option>Zilnic</option></select>'
      + '<input id="schTime" type="text" placeholder="Ex: 20:00 - 22:00" style="width:130px" />'
      + '<input id="schShow" type="text" placeholder="Nume emisiune..." style="flex:1;min-width:130px" />'
      + '<input id="schDJ" type="text" placeholder="DJ..." style="width:120px" />'
      + '<button id="schAddBtn" class="btn-p btn-xs" type="button">➕ Adaugă</button></div>';
    addBox.querySelector('#schAddBtn').onclick = () => {
      const showName = addBox.querySelector('#schShow').value.trim();
      if(!showName) return;
      send('add_schedule_item', {
        dayName: addBox.querySelector('#schDay').value,
        timeRange: addBox.querySelector('#schTime').value.trim(),
        showName,
        djName: addBox.querySelector('#schDJ').value.trim()
      });
    };
    container.appendChild(addBox);
  }
  const tbl = document.createElement('table');
  tbl.innerHTML = '<thead><tr><th>Ziua</th><th>Interval</th><th>Emisiune</th><th>DJ</th>' + (isAdmin() ? '<th>Șterge</th>' : '') + '</tr></thead><tbody></tbody>';
  const tb = tbl.querySelector('tbody');
  (radioSchedule || []).forEach(it => {
    const tr = document.createElement('tr');
    tr.innerHTML = '<td><strong>' + escapeHtml(it.day_name) + '</strong></td><td>' + escapeHtml(it.time_range) + '</td><td><strong>' + escapeHtml(it.show_name) + '</strong></td><td>' + escapeHtml(it.dj_name) + '</td>';
    if(isAdmin()){
      const td = document.createElement('td');
      const b = document.createElement('button'); b.type='button'; b.className='btn-d btn-xs'; b.textContent='✕';
      b.onclick = () => send('delete_schedule_item', {id: it.id});
      td.appendChild(b); tr.appendChild(td);
    }
    tb.appendChild(tr);
  });
  if((radioSchedule || []).length === 0){
    tb.innerHTML = '<tr><td colspan="' + (isAdmin()?5:4) + '" class="hint">Programul nu a fost completat încă.</td></tr>';
  }
  container.appendChild(tbl);
}

function openRadioBotsModal(){
  openModal('🤖 Mesaje Automate — Boți Radio (Doar Fondator)', (container) => {
    container.id = 'botsModalBody';
    renderRadioBotsContent(container);
  });
}

function renderRadioBotsContent(container){
  container.innerHTML = '<div class="hint">Poți adăuga oricâți boți/anunțuri diferite, fiecare cu propriul interval în minute și buton individual Activ/Pauză.</div>';
  const form = document.createElement('div');
  form.className = 'card-item';
  form.innerHTML = '<div class="row" style="flex-wrap:wrap">'
    + '<input id="botNameInp" type="text" maxlength="24" placeholder="Nume Bot (ex: Bot Reguli)" style="width:160px" />'
    + '<input id="botIntInp" type="number" min="1" max="1440" value="30" placeholder="Min" style="width:85px" />'
    + '<input id="botMsgInp" type="text" maxlength="300" placeholder="Textul mesajului automat..." style="flex:1;min-width:180px" />'
    + '<button id="botAddBtn" class="btn-ok btn-xs" type="button">➕ Adaugă Bot</button></div>';
  form.querySelector('#botAddBtn').onclick = () => {
    const msg = form.querySelector('#botMsgInp').value.trim();
    if(!msg) return;
    send('add_radio_bot', {
      name: form.querySelector('#botNameInp').value.trim(),
      intervalMin: Number(form.querySelector('#botIntInp').value) || 30,
      message: msg
    });
  };
  container.appendChild(form);

  (radioBots || []).forEach(b => {
    const card = document.createElement('div');
    card.className = 'card-item';
    card.style.display = 'flex'; card.style.justifyContent = 'space-between'; card.style.alignItems = 'center'; card.style.gap = '8px'; card.style.flexWrap = 'wrap';
    card.innerHTML = '<div><strong>🤖 ' + escapeHtml(b.name) + '</strong> <span class="badge r-moderator">la ' + b.interval_min + ' min</span><div class="hint">' + escapeHtml(b.message) + '</div></div>';
    const act = document.createElement('div'); act.style.display='flex'; act.style.gap='4px';
    const tBtn = document.createElement('button'); tBtn.type='button'; tBtn.className=(b.enabled?'btn-ok':'btn-g')+' btn-xs';
    tBtn.textContent = b.enabled ? '✅ Activ' : '⏸️ Pauză';
    tBtn.onclick = () => send('toggle_radio_bot', {id: b.id, enabled: !b.enabled});
    const dBtn = document.createElement('button'); dBtn.type='button'; dBtn.className='btn-d btn-xs'; dBtn.textContent='🗑️';
    dBtn.onclick = () => send('delete_radio_bot', {id: b.id});
    act.append(tBtn, dBtn);
    card.appendChild(act);
    container.appendChild(card);
  });
}

function openUserProfileModal(username){
  send('get_user_profile', {username});
  openModal('🪪 Mini-Profil — ' + username, (container) => {
    container.id = 'userProfileModalBody';
    container.innerHTML = '<div class="hint">Se încarcă profilul...</div>';
  });
}

function renderUserProfileContent(p){
  const c = document.getElementById('userProfileModalBody');
  if(!c) return;
  const isMe = me && me.username.toLowerCase() === (p.username || '').toLowerCase();
  c.innerHTML = '<div style="display:flex;align-items:center;gap:12px;flex-wrap:wrap">'
    + '<img src="' + avatarUrl(p.username) + '" onerror="this.style.display=\'none\'" style="width:64px;height:64px;border-radius:50%;object-fit:cover;border:2px solid var(--a)" />'
    + '<div><div style="font-size:1.1rem;font-weight:800">' + escapeHtml(p.username) + ' <span class="badge r-' + p.role + '">' + rLabel(p.role) + '</span> ' + (p.online ? '<span class="ws-pill">🟢 Online</span>' : '<span class="ws-pill off">⚫ Offline</span>') + '</div>'
    + (p.topRank ? '<div style="margin-top:4px">' + topBadgeHtml(p.topRank, '') + '</div>' : '')
    + '<div style="margin-top:4px">' + (p.tenure ? '<span class="tenure-pill">📅 Vechime: ' + escapeHtml(p.tenure) + '</span> ' : '') + (p.activityBadge ? '<span class="act-pill">' + escapeHtml(p.activityBadge) + ' (' + (p.activityScore || 0) + ' pct)</span> ' : '') + (p.isBirthday ? '<span class="badge r-founder">🎂 Azi e ziua mea!</span>' : '') + '</div>'
    + '<div class="hint" style="margin-top:4px">⏱️ Săptămâna asta: <strong>' + escapeHtml(p.timeStr) + '</strong> • 💬 Mesaje: <strong>' + p.messages + '</strong> • 🎵 Dedicații: <strong>' + p.requests + '</strong></div>'
    + '<div class="hint">🏆 Total pe chat: <strong>' + escapeHtml(p.totalTimeStr || '0s') + '</strong> • 💬 Total mesaje: <strong>' + (p.totalMessages || 0) + '</strong> • 🎯 Trivia câștigate: <strong>' + (p.triviaWins || 0) + '</strong></div>'
    + ((Array.isArray(p.achievements) && p.achievements.length > 0) ? ('<div style="margin-top:5px;display:flex;flex-wrap:wrap;gap:4px">' + p.achievements.map(ac => '<span class="ach-pill">' + escapeHtml(ac) + '</span>').join('') + '</div>') : '')
    + '</div></div>'
    + '<div class="card-item">💬 <strong>Status personal:</strong> ' + (p.status ? escapeHtml(p.status) : '<span class="hint">Nesetat</span>') + '</div>';

  if(isMe){
    const stRow = document.createElement('div');
    stRow.className = 'row';
    stRow.innerHTML = '<input id="myStInp" type="text" maxlength="100" value="' + escapeHtml(p.status || '') + '" placeholder="Scrie statusul tău (ex: Ascult din trafic 🚗)..." style="flex:1" />'
      + '<button id="myStBtn" class="btn-ok btn-xs" type="button">Salvează Status</button>';
    stRow.querySelector('#myStBtn').onclick = () => {
      send('set_my_status', {status: stRow.querySelector('#myStInp').value.trim()});
      showAlert('Statusul tău a fost actualizat!');
      setTimeout(() => send('get_user_profile', {username: p.username}), 200);
    };
    c.appendChild(stRow);
    const bdRow = document.createElement('div');
    bdRow.className = 'row';
    bdRow.innerHTML = '<span style="font-size:.78rem">🎂 Ziua ta (opțional):</span>'
      + '<input id="myBdDay" type="number" min="1" max="31" value="' + (p.birthDay || '') + '" placeholder="Zi" style="width:65px" />'
      + '<input id="myBdMon" type="number" min="1" max="12" value="' + (p.birthMonth || '') + '" placeholder="Lună" style="width:70px" />'
      + '<button id="myBdBtn" class="btn-p btn-xs" type="button">Salvează 🎂</button>';
    bdRow.querySelector('#myBdBtn').onclick = () => {
      send('set_my_birthday', {day: Number(bdRow.querySelector('#myBdDay').value) || 0, month: Number(bdRow.querySelector('#myBdMon').value) || 0});
      showAlert('🎂 Data zilei de naștere a fost salvată!');
      setTimeout(() => send('get_user_profile', {username: p.username}), 200);
    };
    c.appendChild(bdRow);
  } else {
    const actRow = document.createElement('div');
    actRow.className = 'row'; actRow.style.flexWrap = 'wrap';
    const pmB = document.createElement('button'); pmB.type='button'; pmB.className='btn-p btn-xs'; pmB.textContent='💬 Mesaj Privat (1-la-1)';
    pmB.onclick = () => openPMModal(p.username);
    const tagB = document.createElement('button'); tagB.type='button'; tagB.className='btn-ok btn-xs'; tagB.textContent='🏷️ @Tag în chat';
    tagB.onclick = () => { modalBackdrop.classList.add('hidden'); insertUserTag(p.username); };
    const igB = document.createElement('button'); igB.type='button'; igB.className=(p.ignored?'btn-ok':'btn-w')+' btn-xs';
    igB.textContent = p.ignored ? '🔊 Scoate Ignore' : '🚫 Ignore (Blochează PM)';
    igB.onclick = () => { send('toggle_ignore', {target: p.username, ignore: !p.ignored}); setTimeout(() => send('get_user_profile', {username: p.username}), 200); };
    const repB = document.createElement('button'); repB.type='button'; repB.className='btn-d btn-xs'; repB.textContent='🚩 Raportează';
    repB.onclick = () => openReportModal(p.username);
    actRow.append(pmB, tagB, igB, repB);
    c.appendChild(actRow);
  }
}

function openPMModal(withUser){
  activePMUser = withUser;
  send('get_pm_history', {withUser});
  openModal('💬 Mesaj Privat (1-la-1) cu ' + withUser, (container) => {
    container.id = 'pmModalBody';
    container.innerHTML = '<div id="pmMsgList" style="max-height:46vh;overflow-y:auto;display:flex;flex-direction:column;gap:6px"></div>'
      + '<div class="row" style="margin-top:6px"><input id="pmTextInp" type="text" maxlength="400" placeholder="Scrie un mesaj privat lui ' + escapeHtml(withUser) + '..." style="flex:1" />'
      + '<button id="pmSendBtn" class="btn-p btn-xs" type="button">Trimite</button></div>';
    const sendPM = () => {
      const inp = container.querySelector('#pmTextInp');
      if(!inp.value.trim()) return;
      send('send_pm', {to: withUser, text: inp.value.trim()});
      inp.value = '';
    };
    container.querySelector('#pmSendBtn').onclick = sendPM;
    container.querySelector('#pmTextInp').addEventListener('keydown', (e) => { if(e.key==='Enter'){ e.preventDefault(); sendPM(); } });
    renderPMList(withUser);
  });
}

function renderPMList(withUser){
  const listEl = document.getElementById('pmMsgList');
  if(!listEl) return;
  const arr = pmMessagesMap[(withUser || '').toLowerCase()] || [];
  listEl.innerHTML = '';
  if(arr.length === 0){
    listEl.innerHTML = '<div class="hint">Niciun mesaj privat încă. Începe conversația!</div>';
    return;
  }
  arr.forEach(m => {
    const d = document.createElement('div');
    d.className = 'card-item';
    d.innerHTML = '<strong>' + escapeHtml(m.sender) + '</strong> <span class="m-time">(' + fTime(m.created_at) + ')</span><div>' + formatMessageHtml(m.text) + '</div>';
    listEl.appendChild(d);
  });
  listEl.scrollTop = listEl.scrollHeight;
}

function renderStaffReqPill(){
  const pill = document.getElementById('staffReqPill');
  if(!pill) return;
  const total = (accessRequests ? accessRequests.length : 0) + (staffContacts ? staffContacts.length : 0) + (userReports ? userReports.length : 0);
  if(!canMod() || total === 0){
    pill.classList.add('hidden');
    return;
  }
  pill.textContent = '🔔 Notificări Staff (' + total + ')';
  pill.classList.remove('hidden');
  pill.onclick = openStaffInboxModal;
}

function openStaffInboxModal(){
  openModal('🔔 Centru Notificări Staff (Solicitări, Contact, Rapoarte)', (container) => {
    // 1. Access Requests
    const h1 = document.createElement('h4');
    h1.textContent = '🙋 Solicitări Acces 10GB (' + (accessRequests ? accessRequests.length : 0) + ')';
    container.appendChild(h1);
    if(!accessRequests || accessRequests.length === 0){
      container.innerHTML += '<div class="hint">Nicio solicitare în așteptare.</div>';
    } else {
      accessRequests.forEach(rq => {
        const div = document.createElement('div');
        div.className = 'card-item';
        div.style.display = 'flex'; div.style.justifyContent = 'space-between'; div.style.alignItems = 'center'; div.style.flexWrap = 'wrap'; div.style.gap = '6px';
        div.innerHTML = '<span><strong>' + escapeHtml(rq.username) + '</strong> — ' + escapeHtml(rq.req_type) + (rq.note ? ' (' + escapeHtml(rq.note) + ')' : '') + '</span>';
        const bWrap = document.createElement('div');
        const bOk = document.createElement('button'); bOk.type='button'; bOk.className='btn-ok btn-xs'; bOk.textContent='✅ Aprobă';
        bOk.onclick = () => { send('resolve_access_request', {id: rq.id, approve: true}); setTimeout(openStaffInboxModal, 250); };
        const bNo = document.createElement('button'); bNo.type='button'; bNo.className='btn-d btn-xs'; bNo.style.marginLeft='4px'; bNo.textContent='❌ Respinge';
        bNo.onclick = () => { send('resolve_access_request', {id: rq.id, approve: false}); setTimeout(openStaffInboxModal, 250); };
        bWrap.append(bOk, bNo);
        div.appendChild(bWrap);
        container.appendChild(div);
      });
    }

    // 2. Direct Staff Contacts
    const h2 = document.createElement('h4');
    h2.textContent = '📩 Mesaje Directe către Staff (' + (staffContacts ? staffContacts.length : 0) + ')';
    container.appendChild(h2);
    if(!staffContacts || staffContacts.length === 0){
      const p = document.createElement('div'); p.className='hint'; p.textContent='Niciun mesaj de contact.'; container.appendChild(p);
    } else {
      staffContacts.forEach(ct => {
        const div = document.createElement('div');
        div.className = 'card-item';
        div.style.display = 'flex'; div.style.justifyContent = 'space-between'; div.style.alignItems = 'center'; div.style.flexWrap = 'wrap'; div.style.gap = '6px';
        div.innerHTML = '<div><strong>' + escapeHtml(ct.sender) + '</strong> → <em>' + escapeHtml(ct.target_staff) + '</em> <span class="m-time">(' + fDateTime(ct.created_at) + ')</span><div>' + escapeHtml(ct.message) + '</div></div>';
        const bDone = document.createElement('button'); bDone.type='button'; bDone.className='btn-ok btn-xs'; bDone.textContent='✅ Rezolvat';
        bDone.onclick = () => { send('resolve_staff_contact', {id: ct.id}); setTimeout(openStaffInboxModal, 250); };
        div.appendChild(bDone);
        container.appendChild(div);
      });
    }

    // 3. User Reports
    const h3 = document.createElement('h4');
    h3.textContent = '🚩 Rapoarte Utilizatori (' + (userReports ? userReports.length : 0) + ')';
    container.appendChild(h3);
    if(!userReports || userReports.length === 0){
      const p = document.createElement('div'); p.className='hint'; p.textContent='Niciun raport în așteptare.'; container.appendChild(p);
    } else {
      userReports.forEach(rp => {
        const div = document.createElement('div');
        div.className = 'card-item';
        div.style.borderColor = 'rgba(224,49,49,0.55)';
        div.style.display = 'flex'; div.style.justifyContent = 'space-between'; div.style.alignItems = 'center'; div.style.flexWrap = 'wrap'; div.style.gap = '6px';
        div.innerHTML = '<div>🚩 <strong>' + escapeHtml(rp.reporter) + '</strong> a raportat pe <strong style="color:#ff8787">' + escapeHtml(rp.reported_user) + '</strong> [' + escapeHtml(rp.reason) + '] <span class="m-time">(' + fDateTime(rp.created_at) + ')</span>' + (rp.details ? '<div class="hint">' + escapeHtml(rp.details) + '</div>' : '') + '</div>';
        const bDone = document.createElement('button'); bDone.type='button'; bDone.className='btn-ok btn-xs'; bDone.textContent='✅ Rezolvat';
        bDone.onclick = () => { send('resolve_report', {id: rp.id}); setTimeout(openStaffInboxModal, 250); };
        div.appendChild(bDone);
        container.appendChild(div);
      });
    }
  });
}

function openStaffDirectoryModal(){
  send('get_staff_directory', {});
  openModal('👥 Echipa Staff Haimana Radio — Roluri, Status & Contact Direct', (container) => {
    container.id = 'staffDirModalBody';
    renderStaffDirContent(container);
  });
}

function renderStaffDirContent(container){
  container.innerHTML = '<div class="hint">Vezi toți membrii Staff, ce poate face fiecare rol și dacă sunt Online sau Offline. Mesajele de contact notifică instant toată echipa Staff.</div>';
  (staffDirectory || []).forEach(st => {
    const card = document.createElement('div');
    card.className = 'card-item';
    card.style.display = 'flex'; card.style.flexDirection = 'column'; card.style.gap = '6px';

    const top = document.createElement('div');
    top.style.display = 'flex'; top.style.justifyContent = 'space-between'; top.style.alignItems = 'center'; top.style.flexWrap = 'wrap'; top.style.gap = '6px';

    const left = document.createElement('div');
    left.style.display = 'flex'; left.style.alignItems = 'center'; left.style.gap = '6px'; left.style.flexWrap = 'wrap';
    left.appendChild(makeAvatarImg(st.name));
    left.innerHTML += '<strong>' + escapeHtml(st.name) + '</strong> <span class="badge r-' + st.role + '">' + rLabel(st.role) + '</span>'
      + (st.can_manage_admins ? '<span class="delegated-pill">🔑 Delegat Admini</span>' : '')
      + (st.online ? '<span class="ws-pill">🟢 Online</span>' : '<span class="ws-pill off">⚫ Offline</span>');

    const contactBtn = document.createElement('button');
    contactBtn.type = 'button';
    contactBtn.className = 'btn-p btn-xs';
    contactBtn.textContent = '📩 Contactează';
    top.append(left, contactBtn);

    const duties = document.createElement('div');
    duties.className = 'hint';
    duties.textContent = 'Atribuții: ' + st.duties;

    const cForm = document.createElement('div');
    cForm.className = 'row hidden';
    cForm.style.marginTop = '4px';
    cForm.innerHTML = '<input type="text" maxlength="250" placeholder="Scrie mesajul tău către ' + escapeHtml(st.name) + '..." style="flex:1" />'
      + '<button class="btn-ok btn-xs" type="button">Trimite</button>';
    contactBtn.onclick = () => { cForm.classList.toggle('hidden'); const inp = cForm.querySelector('input'); if(inp) inp.focus(); };
    cForm.querySelector('button').onclick = () => {
      const inp = cForm.querySelector('input');
      if(!inp.value.trim()) return;
      send('contact_staff', {targetStaff: st.name, message: inp.value.trim()});
      inp.value = '';
      cForm.classList.add('hidden');
      showAlert('📩 Mesaj trimis către ' + st.name + ' (notificat la tot Staff-ul).');
    };

    card.append(top, duties, cForm);
    container.appendChild(card);
  });
}

function openReportModal(prefillUser){
  openModal('🚩 Raportează un Utilizator', (container) => {
    container.innerHTML = '<div class="hint">Raportul tău va fi trimis instant către toți membrii Staff (Fondatori, Admini, Moderatori).</div>'
      + '<label>Numele utilizatorului raportat<input id="repUserInp" type="text" maxlength="24" value="' + escapeHtml(prefillUser || '') + '" placeholder="Ex: NumeUtilizator" /></label>'
      + '<label>Motivul raportării<select id="repReasonSel"><option value="Limbaj licențios">Limbaj licențios</option><option value="Spam / Reclamă">Spam / Reclamă</option><option value="Hărțuire / Jigniri">Hărțuire / Jigniri</option><option value="Altul">Altul</option></select></label>'
      + '<label>Detalii (opțional)<textarea id="repDetInp" rows="3" maxlength="300" placeholder="Descrie pe scurt ce s-a întâmplat..."></textarea></label>'
      + '<button id="repSendBtn" class="btn-d" type="button">🚩 Trimite Raportul către Staff</button>';
    container.querySelector('#repSendBtn').onclick = () => {
      const u = container.querySelector('#repUserInp').value.trim();
      if(!u){ showAlert('Scrie numele utilizatorului raportat.'); return; }
      send('submit_report', {
        reportedUser: u,
        reason: container.querySelector('#repReasonSel').value,
        details: container.querySelector('#repDetInp').value.trim()
      });
      modalBackdrop.classList.add('hidden');
    };
  });
}

function openReviewsModal(){
  openModal('⭐ Recenzii & Propuneri — Haimana Radio (Public)', (container) => {
    container.id = 'reviewsModalBody';
    renderReviewsContent(container);
  });
}

function renderReviewsContent(container){
  container.innerHTML = '';
  const form = document.createElement('div');
  form.className = 'card-item';
  form.innerHTML = '<strong>Lasă o recenzie sau o propunere (vizibilă tuturor)</strong>'
    + '<div class="row" style="margin-top:6px;flex-wrap:wrap">'
    + '<select id="revKindSel" style="width:130px"><option value="recenzie">⭐ Recenzie</option><option value="propunere">💡 Propunere</option></select>'
    + '<select id="revRatingSel" style="width:120px"><option value="5">⭐⭐⭐⭐⭐ (5)</option><option value="4">⭐⭐⭐⭐ (4)</option><option value="3">⭐⭐⭐ (3)</option><option value="2">⭐⭐ (2)</option><option value="1">⭐ (1)</option></select>'
    + '</div>'
    + '<div class="row"><input id="revTextInp" type="text" maxlength="300" placeholder="Scrie părerea sau propunerea ta..." style="flex:1" />'
    + '<button id="revSendBtn" class="btn-p btn-xs" type="button">Publică</button></div>';
  form.querySelector('#revSendBtn').onclick = () => {
    const txt = form.querySelector('#revTextInp').value.trim();
    if(!txt) return;
    send('add_review', {
      kind: form.querySelector('#revKindSel').value,
      rating: Number(form.querySelector('#revRatingSel').value) || 5,
      text: txt
    });
    form.querySelector('#revTextInp').value = '';
  };
  container.appendChild(form);

  if(!reviewsList || reviewsList.length === 0){
    const p = document.createElement('div'); p.className = 'hint'; p.textContent = 'Fii primul care lasă o recenzie sau propunere!'; container.appendChild(p);
    return;
  }
  reviewsList.forEach(rv => {
    const card = document.createElement('div');
    card.className = 'card-item';
    const stars = rv.kind === 'recenzie' ? ('⭐'.repeat(Math.max(1, Math.min(5, rv.rating || 5))) + ' ') : '💡 Propunere — ';
    card.innerHTML = '<div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:4px">'
      + '<span>' + stars + '<strong>' + escapeHtml(rv.username) + '</strong></span>'
      + '<span class="m-time">' + fDateTime(rv.created_at) + '</span></div>'
      + '<div style="margin-top:4px">' + escapeHtml(rv.text) + '</div>'
      + (rv.founder_reply ? '<div style="margin-top:6px;padding:5px 8px;border-left:3px solid #ffd43b;background:rgba(255,212,59,0.1);border-radius:4px;font-size:.76rem"><strong>👑 Răspuns Fondator:</strong> ' + escapeHtml(rv.founder_reply) + '</div>' : '');

    if(isFounder()){
      const fRow = document.createElement('div');
      fRow.className = 'row';
      fRow.style.marginTop = '6px';
      fRow.innerHTML = '<input type="text" maxlength="250" placeholder="Răspuns oficial Fondator..." value="' + escapeHtml(rv.founder_reply || '') + '" style="flex:1;font-size:.74rem" />'
        + '<button class="btn-ok btn-xs f-rep-btn" type="button">👑 Răspunde</button>'
        + '<button class="btn-d btn-xs f-del-btn" type="button">🗑️ Șterge</button>';
      fRow.querySelector('.f-rep-btn').onclick = () => {
        send('founder_reply_review', {id: rv.id, reply: fRow.querySelector('input').value.trim()});
      };
      fRow.querySelector('.f-del-btn').onclick = () => {
        if(confirm('Ștergi această recenzie/propunere?')) send('delete_review', {id: rv.id});
      };
      card.appendChild(fRow);
    }
    container.appendChild(card);
  });
}

function insertUserTag(username){
  if(!username) return;
  const tag = '@' + username;
  if(navigator.clipboard && navigator.clipboard.writeText){
    navigator.clipboard.writeText(tag).catch(() => {});
  }
  const cur = mInput.value.trim();
  if(!cur.toLowerCase().includes(tag.toLowerCase())){
    mInput.value = (cur ? cur + ' ' : '') + tag + ' ';
  }
  mInput.focus();
  showAlert('🏷️ Etichetat ' + tag + ' — scrie mesajul și apasă Trimite!');
  if(isMobileLayout()) closeAllDrawers();
}

function attachLongPressTag(el, username){
  if(!el || !username) return;
  el.classList.add('long-press-target');
  let timer = null;
  let fired = false;

  const start = () => {
    fired = false;
    el.classList.add('pressing');
    timer = setTimeout(() => {
      fired = true;
      el.classList.remove('pressing');
      insertUserTag(username);
    }, 650);
  };
  const cancel = () => {
    if(timer){ clearTimeout(timer); timer = null; }
    el.classList.remove('pressing');
  };

  el.addEventListener('mousedown', start);
  el.addEventListener('mouseup', cancel);
  el.addEventListener('mouseleave', cancel);
  el.addEventListener('touchstart', start, {passive: true});
  el.addEventListener('touchend', cancel);
  el.addEventListener('touchcancel', cancel);
  el.addEventListener('touchmove', cancel);
  el.addEventListener('contextmenu', (e) => { if(timer || fired) e.preventDefault(); });
  el.addEventListener('click', (e) => {
    if(fired){
      e.preventDefault();
      e.stopImmediatePropagation();
      fired = false;
    }
  }, true);
}
let autoTrackSec = 1;
let symDeleteMode = false;
let reconnectTimer = null;

let chatRadioChannel = '/live';
function getStreamCandidates(){
  const ch = chatRadioChannel || '/live';
  const isHttps = location.protocol === 'https:';
  if(isHttps){
    return [
      {url: location.origin + ch, label: 'HTTPS ' + ch},
      {url: 'https://haimanaradio.go.ro' + ch, label: 'HTTPS go.ro' + ch},
      {url: 'https://haimanaradio.home.ro' + ch, label: 'HTTPS home.ro' + ch}
    ];
  }
  return [
    {url: 'https://haimanaradio.go.ro' + ch, label: 'HTTPS go.ro' + ch},
    {url: 'http://haimanaradio.go.ro:8000' + ch, label: 'Server Radio go.ro:8000' + ch},
    {url: 'http://haimanaradio.home.ro:8000' + ch, label: 'Server Radio home.ro:8000' + ch},
    {url: 'http://127.0.0.1:8000' + ch, label: 'Local :8000' + ch}
  ];
}
let streamIdx = 0;

function initSiteLinkFailover(){
  const primary = document.getElementById('primarySiteLink');
  if(!primary) return;
  let useHome = false;
  const check = async () => {
    const candidate = useHome ? 'https://haimanaradio.home.ro/' : 'https://haimanaradio.go.ro/';
    try{
      const ctrl = new AbortController();
      const t = setTimeout(() => ctrl.abort(), 2200);
      await fetch(candidate, {mode: 'no-cors', signal: ctrl.signal});
      clearTimeout(t);
      primary.href = candidate;
      primary.textContent = '🌐 Sait (' + (useHome ? 'home.ro' : 'go.ro') + ')';
    } catch(_){
      useHome = !useHome;
      const fallback = useHome ? 'https://haimanaradio.home.ro/' : 'https://haimanaradio.go.ro/';
      primary.href = fallback;
      primary.textContent = '🌐 Sait (' + (useHome ? 'home.ro' : 'go.ro') + ')';
    }
  };
  check();
  setInterval(check, 15000);
}
initSiteLinkFailover();

const audioEl = document.getElementById('roomAudioPlayer');
const streamSourceLbl = document.getElementById('streamSourceLbl');

function loadStreamCandidate(idx, autoPlay){
  const list = getStreamCandidates();
  streamIdx = idx % list.length;
  const cand = list[streamIdx];
  streamSourceLbl.textContent = '[' + cand.label + ']';
  audioEl.src = cand.url;
  if(autoPlay){
    audioEl.play().catch(() => {
      const nextIdx = (streamIdx + 1) % list.length;
      if(nextIdx !== idx){
        setTimeout(() => loadStreamCandidate(nextIdx, true), 400);
      }
    });
  }
}
audioEl.addEventListener('error', () => {
  const list = getStreamCandidates();
  const nextIdx = (streamIdx + 1) % list.length;
  loadStreamCandidate(nextIdx, false);
});
document.getElementById('switchStreamBtn').onclick = () => {
  const list = getStreamCandidates();
  loadStreamCandidate((streamIdx + 1) % list.length, !audioEl.paused);
};
const chatChSel = document.getElementById('chatChannelSel');
if(chatChSel){
  chatChSel.onchange = () => {
    chatRadioChannel = chatChSel.value || '/live';
    loadStreamCandidate(0, !audioEl.paused);
  };
}
loadStreamCandidate(0, false);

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

const bgLayerOut = document.getElementById('bgLayerOut');
const bgWrap = document.getElementById('bgWrap');
const DEFAULT_BG_GRAD = "radial-gradient(circle at 50% 35%, rgba(255,85,0,0.16), rgba(11,14,20,0.92) 65%), repeating-linear-gradient(90deg, rgba(255,255,255,0.02) 0 1px, transparent 1px 28px), repeating-linear-gradient(0deg, rgba(255,255,255,0.02) 0 1px, transparent 1px 28px)";
let bgState = {hasCustomBg:false, currentId:0, currentUrl:'', random:false, intervalMin:0, remainingSec:0, onTrack:false, fit:'cover', fade:true, opacity:75, images:[]};
let activeBgUrlShown = '';
let bgHasRenderedOnce = false;
let bgFadeTimer = null;

function fmtBgTime(sec){
  sec = Math.max(0, Math.floor(sec || 0));
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  return h > 0 ? (h + ':' + String(m).padStart(2,'0') + ':' + String(s).padStart(2,'0')) : (String(m).padStart(2,'0') + ':' + String(s).padStart(2,'0'));
}

function applyBgState(st){
  if(!st) return;
  bgState = st;
  const fit = st.fit === 'contain' ? 'contain' : 'cover';
  const op = Math.max(0, Math.min(100, Number(st.opacity ?? 75)));
  const fade = st.fade !== false;
  const nextUrl = (st.hasCustomBg && st.currentUrl) ? st.currentUrl : '';
  const nextImgCss = nextUrl ? ("url('" + nextUrl + "')") : DEFAULT_BG_GRAD;

  if(bgLayer){ bgLayer.style.backgroundSize = fit; }
  if(bgLayerOut){ bgLayerOut.style.backgroundSize = fit; }
  if(bgWrap){ bgWrap.style.opacity = String(op / 100); }

  if(nextUrl !== activeBgUrlShown || !bgHasRenderedOnce){
    const prevCss = bgLayer ? bgLayer.style.backgroundImage : '';
    if(bgFadeTimer){ clearTimeout(bgFadeTimer); bgFadeTimer = null; }
    if(fade && bgHasRenderedOnce && bgLayer && bgLayerOut && prevCss){
      bgLayerOut.style.transition = 'none';
      bgLayerOut.style.backgroundImage = prevCss;
      bgLayerOut.style.opacity = '1';
      bgLayer.style.transition = 'none';
      bgLayer.style.backgroundImage = nextImgCss;
      bgLayer.style.opacity = '0';
      void bgLayer.offsetWidth;
      bgLayerOut.style.transition = 'opacity 650ms ease-in-out';
      bgLayer.style.transition = 'opacity 650ms ease-in-out';
      bgLayerOut.style.opacity = '0';
      bgLayer.style.opacity = '1';
      bgFadeTimer = setTimeout(() => { if(bgLayerOut) bgLayerOut.style.backgroundImage = ''; }, 700);
    } else if(bgLayer){
      bgLayer.style.transition = 'none';
      bgLayer.style.backgroundImage = nextImgCss;
      bgLayer.style.opacity = '1';
      if(bgLayerOut){ bgLayerOut.style.opacity = '0'; bgLayerOut.style.backgroundImage = ''; }
    }
    activeBgUrlShown = nextUrl;
    bgHasRenderedOnce = true;
  }

  const listBtn = document.getElementById('bgListBtn');
  if(listBtn) listBtn.textContent = '🖼️ Listă Poze (' + ((st.images || []).length) + ')';
  const otBtn = document.getElementById('bgOnTrackBtn');
  if(otBtn){
    otBtn.textContent = st.onTrack ? '🎵 Cu piesa: ON' : '🎵 Cu piesa: OFF';
    otBtn.className = (st.onTrack ? 'btn-ok' : 'btn-g') + ' btn-xs';
  }
  const fitBtn = document.getElementById('bgFitBtn');
  if(fitBtn){
    const isFill = fit === 'cover';
    fitBtn.textContent = isFill ? '⤢ Umple: ON' : '⤡ Umple: OFF';
    fitBtn.className = (isFill ? 'btn-ok' : 'btn-g') + ' btn-xs';
  }
  const fadeBtn = document.getElementById('bgFadeBtn');
  if(fadeBtn){
    fadeBtn.textContent = fade ? '✨ Fade: ON' : '✨ Fade: OFF';
    fadeBtn.className = (fade ? 'btn-ok' : 'btn-g') + ' btn-xs';
  }
  const sld = document.getElementById('bgOpacitySlider');
  const val = document.getElementById('bgOpacityVal');
  if(sld && document.activeElement !== sld) sld.value = String(op);
  if(val) val.textContent = op + '%';

  const modalBox = document.getElementById('bgListModalBody');
  if(modalBox && !modalBackdrop.classList.contains('hidden')) renderBgListModalContent(modalBox);
}

function applyBackground(enabled, forceReload){
  if(forceReload){
    fetch('/api/bg/state?t=' + Date.now(), {cache:'no-store'}).then(r => r.json()).then(applyBgState).catch(() => {});
  }
}

setInterval(() => {
  if(bgState && bgState.intervalMin > 0 && (bgState.images || []).length > 1 && bgState.remainingSec > 0){
    bgState.remainingSec--;
    const cd = document.getElementById('bgModalCountdown');
    if(cd) cd.textContent = '⏱️ ' + fmtBgTime(bgState.remainingSec);
  }
}, 1000);

function pollNowPlayingAuto(){
  fetch('/api/health?t=' + Date.now(), {cache: 'no-store'}).then(r => r.json()).then(d => {
    if(d.bgState) applyBgState(d.bgState);
    else if(typeof d.hasCustomBg === 'boolean') applyBackground(d.hasCustomBg);
    if(d.nowPlaying){
      const npEl = document.getElementById('nowPlayingText');
      if(npEl && npEl.textContent !== d.nowPlaying){
        npEl.textContent = d.nowPlaying;
        if(!songHistory.length || songHistory[0] !== d.nowPlaying){
          songHistory.unshift(d.nowPlaying);
          if(songHistory.length > 100) songHistory.length = 100;
        }
      }
    }
  }).catch(() => {});
}
pollNowPlayingAuto();
setInterval(pollNowPlayingAuto, 2000);

adminLoginOpenBtn.onclick = () => {
  staffDetails.open = true;
  if(!uInput.value.trim()) uInput.value = 'Admin';
  sInput.focus();
};

function topBadgeHtml(rank, label){
  if(!rank || rank < 1 || rank > 3) return '';
  const txt = label || (rank===1?'👑 TOP 1':rank===2?'🥈 TOP 2':'🥉 TOP 3');
  return '<span class="top-pill top-' + rank + '">' + escapeHtml(txt) + '</span>';
}
function isFounder(){return !!(me && me.role==='founder');}
function canManageAdmins(){return !!(me && (me.role==='founder' || me.can_manage_admins));}
let adminManagers = [];

function syncStaffKeysVisibility(){
  const box = document.getElementById('staffKeysManagerBox');
  const optAdm = document.getElementById('optRoleAdmin');
  const myDel = document.getElementById('myDelegatedBadge');
  const fBox = document.getElementById('founderDelegateBox');
  if(box) box.classList.toggle('hidden', !(isAdmin() || canManageAdmins()));
  if(optAdm) optAdm.disabled = !canManageAdmins();
  if(optAdm && !canManageAdmins()){
    const sel = document.getElementById('newStaffRole');
    if(sel && sel.value === 'admin') sel.value = 'moderator';
  }
  if(myDel) myDel.classList.toggle('hidden', !(me && me.can_manage_admins && !isFounder()));
  if(fBox) fBox.classList.toggle('hidden', !isFounder());
}

function renderAdminManagers(){
  const box = document.getElementById('adminManagersList');
  if(!box) return;
  box.innerHTML = '';
  if(!adminManagers || adminManagers.length === 0){
    box.innerHTML = '<div class="hint">Niciun Admin/Moderator delegat încă.</div>';
    return;
  }
  adminManagers.forEach(u => {
    const row = document.createElement('div');
    row.className = 'card-item';
    row.style.display = 'flex';
    row.style.justifyContent = 'space-between';
    row.style.alignItems = 'center';
    row.style.marginBottom = '4px';
    row.innerHTML = '<span>🔑 <strong>' + escapeHtml(u) + '</strong> <span class="delegated-pill">Delegat Admini</span></span>';
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'btn-d btn-xs';
    b.textContent = '✕';
    b.onclick = () => send('set_admin_manager', {username: u, grant: false});
    row.appendChild(b);
    box.appendChild(row);
  });
}
function isAdmin(){return !!(me && (me.role==='founder' || me.role==='admin'));}
function canMod(){return !!(me && (me.role==='founder' || me.role==='admin' || me.role==='moderator'));}
function rLabel(r){
  if(r==='founder') return '👑 Fondator';
  if(r==='admin') return '🛡️ Admin';
  if(r==='moderator') return '⚔️ Moderator';
  if(r==='listener') return '🎧 Ascultător';
  return '👤 User';
}
let avatarCacheBust = {};
let diskUsage = {transferBytes: 0, vaultBytes: 0, totalBytes: 0};
function avatarUrl(username){
  const k = String(username || '').toLowerCase();
  const ts = avatarCacheBust[k] || 1;
  return '/api/avatar?u=' + encodeURIComponent(username || '') + '&t=' + ts;
}
function makeAvatarImg(username){
  const img = document.createElement('img');
  img.className = 'av-img';
  img.alt = '';
  img.src = avatarUrl(username);
  img.onerror = function(){ this.style.display = 'none'; };
  return img;
}
function fTime(ts){return new Date(ts).toLocaleTimeString('ro-RO',{hour:'2-digit',minute:'2-digit'});}
function fDateTime(ts){return new Date(ts).toLocaleString('ro-RO');}
function fmtSize(b){
  if(!b || b <= 0) return '0 B';
  const units = ['B','KB','MB','GB','TB'];
  let i = 0, v = b;
  while(v >= 1024 && i < units.length-1){ v /= 1024; i++; }
  return v.toFixed(2) + ' ' + units[i];
}
function escapeHtml(s){
  return String(s || '').replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;');
}
function showAlert(t){alertBox.textContent=t;alertBox.classList.remove('hidden');clearTimeout(showAlert._t);showAlert._t=setTimeout(()=>alertBox.classList.add('hidden'),5500);}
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

let pendingQueue = [];
let wsConnected = false;

function setWsPill(online){
  wsConnected = online;
  const pill = document.getElementById('wsStatusPill');
  if(!pill) return;
  pill.textContent = online ? 'Conectat' : 'Reconectare...';
  pill.classList.toggle('off', !online);
}

function send(type, data){
  if(ws && ws.readyState === WebSocket.OPEN){
    try{
      ws.send(JSON.stringify({type, data}));
      return true;
    } catch(_){}
  }
  if(type === 'message'){
    pendingQueue.push({type, data});
    showAlert('Conexiunea se reface... mesajul tău se trimite automat imediat.');
    if(!ws || ws.readyState === WebSocket.CLOSED || ws.readyState === WebSocket.CLOSING){
      connectWS(true);
    }
  }
  return false;
}

function flushPendingQueue(){
  if(!ws || ws.readyState !== WebSocket.OPEN || !me) return;
  while(pendingQueue.length > 0){
    const item = pendingQueue.shift();
    try{ ws.send(JSON.stringify(item)); } catch(_){ pendingQueue.unshift(item); break; }
  }
}

function connectWS(autoJoin){
  if(ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)){
    try{ ws.close(); } catch(_){}
  }
  setWsPill(false);
  ws = new WebSocket(proto + '//' + location.host + '/ws');
  ws.onopen = () => {
    setWsPill(true);
    if(reconnectTimer){ clearTimeout(reconnectTimer); reconnectTimer = null; }
    if(autoJoin && uInput.value.trim()){
      ws.send(JSON.stringify({type: 'join', data: {username: uInput.value.trim(), staffSecret: sInput.value}}));
    }
  };
  ws.onerror = () => {
    setWsPill(false);
  };
  ws.onclose = () => {
    setWsPill(false);
    if(me){
      if(reconnectTimer) clearTimeout(reconnectTimer);
      reconnectTimer = setTimeout(() => connectWS(true), 1500);
    }
  };
  ws.onmessage = handleWSMessage;
}

// Pe telefon, când revii în browser sau revine semnalul, reconectăm imediat
document.addEventListener('visibilitychange', () => {
  if(document.visibilityState === 'visible' && me){
    if(!ws || ws.readyState !== WebSocket.OPEN){
      connectWS(true);
    }
  }
});
window.addEventListener('online', () => {
  if(me && (!ws || ws.readyState !== WebSocket.OPEN)){
    connectWS(true);
  }
});

let savedSession = null;
try { savedSession = JSON.parse(localStorage.getItem('haimana_session') || 'null'); } catch(_) { savedSession = null; }

if(params.get('username')){
  uInput.value = params.get('username');
  if(params.get('staffSecret')) sInput.value = params.get('staffSecret');
  lastSecretUsed = sInput.value.trim();
  connectWS(true);
} else if(savedSession && savedSession.active && savedSession.username){
  uInput.value = savedSession.username;
  sInput.value = savedSession.staffSecret || '';
  lastSecretUsed = sInput.value.trim();
  connectWS(true);
} else {
  connectWS(false);
}

const acceptTermsChk = document.getElementById('acceptTermsChk');
if(acceptTermsChk && localStorage.getItem('haimana_terms_ok') === '1') acceptTermsChk.checked = true;

loginForm.onsubmit = (e) => {
  e.preventDefault();
  lErr.textContent = '';
  if(acceptTermsChk && !acceptTermsChk.checked){
    lErr.textContent = 'Trebuie să accepți Termenii și Condițiile și Politica de Confidențialitate pentru a intra în chat.';
    return;
  }
  localStorage.setItem('haimana_terms_ok', '1');
  lastSecretUsed = sInput.value.trim();
  const uname = uInput.value.trim();
  localStorage.setItem('haimana_name', uname);
  localStorage.setItem('haimana_session', JSON.stringify({username: uname, staffSecret: lastSecretUsed, active: true}));
  if(!audioEl.src){
    loadStreamCandidate(streamIdx, false);
  }
  if(!ws || ws.readyState !== WebSocket.OPEN){
    connectWS(true);
  } else {
    send('join', {username: uname, staffSecret: sInput.value});
  }
};

document.getElementById('logoutBtn').onclick = () => {
  me = null;
  localStorage.removeItem('haimana_session');
  if(ws){ try{ ws.close(); } catch(_){} }
  chatBox.classList.add('hidden');
  loginBox.classList.remove('hidden');
};

function renderCustomLinks(){
  const bar = document.getElementById('siteLinksBar');
  bar.innerHTML = '<a id="primarySiteLink" href="https://haimanaradio.go.ro/" target="_blank" rel="noopener">🌐 Sait Haimana Radio</a>'
    + '<a href="https://haimanaradio.home.ro/" target="_blank" rel="noopener">🌐 Backup home.ro</a>';
  (customLinks || []).forEach(l => {
    const wrap = document.createElement('span');
    wrap.style.display = 'inline-flex';
    wrap.style.alignItems = 'center';
    wrap.style.gap = '2px';
    const a = document.createElement('a');
    a.href = l.url;
    a.target = '_blank';
    a.rel = 'noopener';
    a.textContent = '🔗 ' + l.title;
    wrap.appendChild(a);
    if(isAdmin()){
      const del = document.createElement('button');
      del.type = 'button';
      del.className = 'btn-d btn-xs';
      del.style.padding = '1px 4px';
      del.textContent = '✕';
      del.onclick = () => send('remove_custom_link', {id: l.id});
      wrap.appendChild(del);
    }
    bar.appendChild(wrap);
  });
  initSiteLinkFailover();
}

const DRAWN_EMOTICONS = [
  {code: ':pepsi:', label: 'Sticlă Pepsi', svg: '<svg viewBox="0 0 36 36" class="drawn-em"><rect x="13" y="2" width="10" height="4" rx="1.5" fill="#e03131"/><path d="M13 6h10l3 7v18a3 3 0 0 1-3 3H13a3 3 0 0 1-3-3V13l3-7z" fill="#1864ab"/><rect x="10" y="15" width="16" height="10" fill="#1971c2"/><circle cx="18" cy="20" r="4.5" fill="#fff"/><path d="M13.6 19.5a4.5 4.5 0 0 1 8.8 0c-2-1.5-6.8 1.5-8.8 0z" fill="#e03131"/><path d="M13.6 20.8a4.5 4.5 0 0 0 8.8 0c-2 1.2-6.8-1.2-8.8 0z" fill="#1864ab"/></svg>'},
  {code: ':fanta:', label: 'Sticlă Fanta', svg: '<svg viewBox="0 0 36 36" class="drawn-em"><rect x="13" y="2" width="10" height="4" rx="1.5" fill="#f76707"/><path d="M13 6h10l3 8v17a3 3 0 0 1-3 3H13a3 3 0 0 1-3-3V14l3-8z" fill="#ff922b"/><rect x="10" y="15" width="16" height="10" fill="#1971c2"/><circle cx="18" cy="20" r="4.2" fill="#fd7e14"/><path d="M18 14c2-2 5-1 5 1-2 1-4 1-5-1z" fill="#40c057"/></svg>'},
  {code: ':sampanie:', label: 'Sticlă Șampanie', svg: '<svg viewBox="0 0 36 36" class="drawn-em"><rect x="15" y="2" width="6" height="5" rx="1" fill="#ffd43b"/><path d="M15 7h6l1 6 4 6v13a2 2 0 0 1-2 2H12a2 2 0 0 1-2-2V19l4-6 1-6z" fill="#2b8a3e"/><rect x="11" y="20" width="14" height="8" rx="1" fill="#ffd43b"/><path d="M15 7h6v3h-6z" fill="#fab005"/></svg>'},
  {code: ':vin:', label: 'Sticlă Vin', svg: '<svg viewBox="0 0 36 36" class="drawn-em"><rect x="15" y="2" width="6" height="4" rx="1" fill="#a61e4d"/><path d="M15 6h6v6l4 4v16a2 2 0 0 1-2 2H13a2 2 0 0 1-2-2V16l4-4V6z" fill="#5c0b1e"/><rect x="12" y="19" width="12" height="9" rx="1" fill="#fff4e6"/><circle cx="18" cy="23.5" r="2.5" fill="#c92a2a"/></svg>'},
  {code: ':bere:', label: 'Halbă Bere', svg: '<svg viewBox="0 0 36 36" class="drawn-em"><path d="M25 14h4a3 3 0 0 1 3 3v7a3 3 0 0 1-3 3h-4" fill="none" stroke="#ffd43b" stroke-width="3"/><rect x="7" y="11" width="18" height="22" rx="3" fill="#f59f00"/><path d="M7 12c0-4 4-6 7-5 2-3 7-3 9 0 3 0 4 3 2 6H7z" fill="#fff9db"/><line x1="12" y1="16" x2="12" y2="29" stroke="#ffe066" stroke-width="2"/><line x1="20" y1="16" x2="20" y2="29" stroke="#ffe066" stroke-width="2"/></svg>'},
  {code: ':cocktail:', label: 'Cocktail', svg: '<svg viewBox="0 0 36 36" class="drawn-em"><polygon points="6,9 30,9 18,22" fill="#22d3ee"/><polygon points="9,11 27,11 18,20" fill="#ff6b6b"/><line x1="18" y1="21" x2="18" y2="32" stroke="#dee2e6" stroke-width="2.5"/><line x1="12" y1="32" x2="24" y2="32" stroke="#dee2e6" stroke-width="2.5"/><line x1="22" y1="12" x2="29" y2="4" stroke="#ffd43b" stroke-width="2"/><circle cx="29" cy="8" r="3" fill="#fcc419"/></svg>'},
  {code: ':cafea:', label: 'Cafea Fierbinte', svg: '<svg viewBox="0 0 36 36" class="drawn-em"><path d="M26 16h3a3 3 0 0 1 0 6h-3" fill="none" stroke="#dee2e6" stroke-width="2.5"/><path d="M7 14h19v11a7 7 0 0 1-7 7h-5a7 7 0 0 1-7-7V14z" fill="#fff"/><ellipse cx="16.5" cy="14" rx="9.5" ry="2.5" fill="#6f4e37"/><path d="M12 10c0-2 2-3 2-5M17 10c0-2 2-3 2-5M22 10c0-2 2-3 2-5" stroke="#ffd8a8" stroke-width="1.8" fill="none" stroke-linecap="round"/></svg>'},
  {code: ':dj:', label: 'Consolă DJ', svg: '<svg viewBox="0 0 36 36" class="drawn-em"><rect x="2" y="8" width="32" height="20" rx="4" fill="#212529" stroke="#22d3ee" stroke-width="1.8"/><circle cx="11" cy="18" r="6" fill="#343a40" stroke="#ff5500" stroke-width="1.8"/><circle cx="11" cy="18" r="2" fill="#ff5500"/><circle cx="25" cy="18" r="6" fill="#343a40" stroke="#22d3ee" stroke-width="1.8"/><circle cx="25" cy="18" r="2" fill="#22d3ee"/><rect x="16.5" y="13" width="3" height="10" rx="1" fill="#ffd43b"/></svg>'},
  {code: ':mic:', label: 'Microfon Studio', svg: '<svg viewBox="0 0 36 36" class="drawn-em"><rect x="13" y="4" width="10" height="16" rx="5" fill="#ced4da" stroke="#ff5500" stroke-width="1.8"/><line x1="13" y1="10" x2="23" y2="10" stroke="#495057" stroke-width="1.5"/><line x1="13" y1="14" x2="23" y2="14" stroke="#495057" stroke-width="1.5"/><path d="M9 15a9 9 0 0 0 18 0" fill="none" stroke="#ffd43b" stroke-width="2.2"/><line x1="18" y1="24" x2="18" y2="32" stroke="#ffd43b" stroke-width="2.5"/><line x1="12" y1="32" x2="24" y2="32" stroke="#ffd43b" stroke-width="2.5"/></svg>'},
  {code: ':casti:', label: 'Căști Neon', svg: '<svg viewBox="0 0 36 36" class="drawn-em"><path d="M6 21v-3a12 12 0 0 1 24 0v3" fill="none" stroke="#22d3ee" stroke-width="3"/><rect x="4" y="18" width="6" height="12" rx="3" fill="#ff5500"/><rect x="26" y="18" width="6" height="12" rx="3" fill="#ff5500"/></svg>'},
  {code: ':boxa:', label: 'Boxă Bass', svg: '<svg viewBox="0 0 36 36" class="drawn-em"><rect x="7" y="3" width="22" height="30" rx="3" fill="#2b303a" stroke="#adb5bd" stroke-width="1.5"/><circle cx="18" cy="11" r="3.5" fill="#22d3ee"/><circle cx="18" cy="23" r="6.5" fill="#111" stroke="#ff5500" stroke-width="2"/><circle cx="18" cy="23" r="2.5" fill="#ff5500"/></svg>'},
  {code: ':eq:', label: 'Egalizator Live', svg: '<svg viewBox="0 0 36 36" class="drawn-em"><rect x="4" y="18" width="5" height="14" rx="1.5" fill="#40c057"/><rect x="11" y="10" width="5" height="22" rx="1.5" fill="#ffd43b"/><rect x="18" y="4" width="5" height="28" rx="1.5" fill="#ff5500"/><rect x="25" y="13" width="5" height="19" rx="1.5" fill="#22d3ee"/></svg>'},
  {code: ':inima_foc:', label: 'Inimă în Flăcări', svg: '<svg viewBox="0 0 36 36" class="drawn-em"><path d="M18 32S5 23 5 13a7 7 0 0 1 13-3.5A7 7 0 0 1 31 13c0 10-13 19-13 19z" fill="#e03131"/><path d="M18 26c-4-3-6-6-5-10 2 2 3 1 4-2 2 2 4 4 4 7 1-1 2-2 2-3 2 3 0 6-5 8z" fill="#ffd43b"/></svg>'},
  {code: ':trandafir:', label: 'Trandafir Roșu', svg: '<svg viewBox="0 0 36 36" class="drawn-em"><line x1="18" y1="16" x2="18" y2="33" stroke="#2f9e44" stroke-width="2.6"/><path d="M18 25c4-3 7-2 8 1-3 2-6 1-8-1z" fill="#40c057"/><path d="M18 23c-4-3-7-2-8 1 3 2 6 1 8-1z" fill="#40c057"/><circle cx="18" cy="11" r="7" fill="#e03131"/><path d="M14 11a4 4 0 0 1 8 0c0 3-4 4-6 2" fill="none" stroke="#ff8787" stroke-width="1.8"/></svg>'},
  {code: ':coroana:', label: 'Coroană Regală', svg: '<svg viewBox="0 0 36 36" class="drawn-em"><polygon points="4,26 7,11 14,18 18,7 22,18 29,11 32,26" fill="#ffd43b" stroke="#f08c00" stroke-width="1.6"/><rect x="5" y="26" width="26" height="4" rx="1.5" fill="#f59f00"/><circle cx="18" cy="7" r="2.2" fill="#ff5500"/><circle cx="7" cy="11" r="1.8" fill="#22d3ee"/><circle cx="29" cy="11" r="1.8" fill="#22d3ee"/></svg>'},
  {code: ':trofeu:', label: 'Trofeu Aur', svg: '<svg viewBox="0 0 36 36" class="drawn-em"><path d="M10 6h16v8a8 8 0 0 1-16 0V6z" fill="#ffd43b"/><path d="M10 8H5a4 4 0 0 0 4 6M26 8h5a4 4 0 0 1-4 6" fill="none" stroke="#fab005" stroke-width="2.2"/><rect x="16" y="22" width="4" height="6" fill="#f59f00"/><rect x="11" y="28" width="14" height="4" rx="1" fill="#e67700"/></svg>'},
  {code: ':stea_vip:', label: 'Stea VIP', svg: '<svg viewBox="0 0 36 36" class="drawn-em"><polygon points="18,3 22.5,12.5 33,14 25.5,21.5 27.2,32 18,27 8.8,32 10.5,21.5 3,14 13.5,12.5" fill="#ffd43b" stroke="#f08c00" stroke-width="1.5"/></svg>'},
  {code: ':tort:', label: 'Tort Festiv', svg: '<svg viewBox="0 0 36 36" class="drawn-em"><rect x="6" y="18" width="24" height="13" rx="3" fill="#ff8787"/><path d="M6 21c3 2 6-2 9 0s6-2 9 0 6-2 6 0v-3H6v3z" fill="#fff"/><rect x="12" y="10" width="3" height="8" fill="#22d3ee"/><rect x="21" y="10" width="3" height="8" fill="#ffd43b"/><circle cx="13.5" cy="8" r="2" fill="#ff5500"/><circle cx="22.5" cy="8" r="2" fill="#ff5500"/></svg>'},
  {code: ':cadou:', label: 'Cadou Surpriză', svg: '<svg viewBox="0 0 36 36" class="drawn-em"><rect x="6" y="13" width="24" height="19" rx="2" fill="#e03131"/><rect x="4" y="10" width="28" height="5" rx="1.5" fill="#ff6b6b"/><rect x="16" y="10" width="4" height="22" fill="#ffd43b"/><path d="M18 10c-5-6-9-2-6 1h6zm0 0c5-6 9-2 6 1h-6z" fill="#ffd43b"/></svg>'},
  {code: ':racheta:', label: 'Rachetă', svg: '<svg viewBox="0 0 36 36" class="drawn-em"><path d="M18 3c6 5 8 12 7 20H11C10 15 12 8 18 3z" fill="#f1f3f5"/><circle cx="18" cy="14" r="3.5" fill="#22d3ee"/><polygon points="11,19 5,26 11,25" fill="#e03131"/><polygon points="25,19 31,26 25,25" fill="#e03131"/><polygon points="14,23 22,23 18,33" fill="#ff922b"/></svg>'},
  {code: ':cool:', label: 'Cool cu Ochelari', svg: '<svg viewBox="0 0 36 36" class="drawn-em"><circle cx="18" cy="18" r="15" fill="#ffd43b"/><rect x="6" y="12" width="10" height="6" rx="2" fill="#111"/><rect x="20" y="12" width="10" height="6" rx="2" fill="#111"/><line x1="16" y1="14" x2="20" y2="14" stroke="#111" stroke-width="2"/><path d="M12 24c2 3 10 3 12 0" fill="none" stroke="#111" stroke-width="2.2" stroke-linecap="round"/></svg>'},
  {code: ':pupic:', label: 'Pupic', svg: '<svg viewBox="0 0 36 36" class="drawn-em"><circle cx="18" cy="18" r="15" fill="#ffd43b"/><circle cx="12" cy="14" r="2.2" fill="#111"/><path d="M21 14c1.5-2 4-2 5 0" fill="none" stroke="#111" stroke-width="2.2" stroke-linecap="round"/><circle cx="18" cy="23" r="2.2" fill="#e03131"/><path d="M27 20c-1.5-2-4-1-4 1 0 2 4 4 4 4s4-2 4-4c0-2-2.5-3-4-1z" fill="#e03131"/></svg>'},
  {code: ':vesel:', label: 'Față Veselă', svg: '<svg viewBox="0 0 36 36" class="drawn-em"><circle cx="18" cy="18" r="15" fill="#ffd43b"/><circle cx="12.5" cy="14" r="2.2" fill="#111"/><circle cx="23.5" cy="14" r="2.2" fill="#111"/><path d="M10 20c1.5 7 14.5 7 16 0z" fill="#fff" stroke="#111" stroke-width="1.6"/></svg>'},
  {code: ':plange:', label: 'Față care Plânge', svg: '<svg viewBox="0 0 36 36" class="drawn-em"><circle cx="18" cy="18" r="15" fill="#ffd43b"/><circle cx="12.5" cy="14" r="2.2" fill="#111"/><circle cx="23.5" cy="14" r="2.2" fill="#111"/><path d="M12 26c2-3 10-3 12 0" fill="none" stroke="#111" stroke-width="2.2" stroke-linecap="round"/><path d="M11 17c-2 4-1 7 1 7s2-3-1-7zM25 17c2 4 1 7-1 7s-2-3 1-7z" fill="#339af0"/></svg>'},
  {code: ':ingandurat:', label: 'Om Îngândurat', svg: '<svg viewBox="0 0 36 36" class="drawn-em"><circle cx="18" cy="18" r="15" fill="#ffd43b"/><path d="M9 12l5 1M22 11l5-1" stroke="#111" stroke-width="2" stroke-linecap="round"/><circle cx="13" cy="15" r="2" fill="#111"/><circle cx="23" cy="15" r="2" fill="#111"/><line x1="14" y1="23" x2="22" y2="22" stroke="#111" stroke-width="2.2" stroke-linecap="round"/><path d="M12 28c2-3 5-3 6 0l1 4h-7z" fill="#f59f00" stroke="#111" stroke-width="1.2"/></svg>'},
  {code: ':soare:', label: 'Soare Zâmbitor', svg: '<svg viewBox="0 0 36 36" class="drawn-em"><circle cx="18" cy="18" r="8" fill="#ffd43b" stroke="#f08c00" stroke-width="1.5"/><g stroke="#fab005" stroke-width="2.2" stroke-linecap="round"><line x1="18" y1="2" x2="18" y2="6"/><line x1="18" y1="30" x2="18" y2="34"/><line x1="2" y1="18" x2="6" y2="18"/><line x1="30" y1="18" x2="34" y2="18"/><line x1="7" y1="7" x2="10" y2="10"/><line x1="26" y1="26" x2="29" y2="29"/><line x1="29" y1="7" x2="26" y2="10"/><line x1="10" y1="26" x2="7" y2="29"/></g><circle cx="15.5" cy="17" r="1.2" fill="#111"/><circle cx="20.5" cy="17" r="1.2" fill="#111"/><path d="M15 20.5c1.5 1.8 4.5 1.8 6 0" fill="none" stroke="#111" stroke-width="1.4" stroke-linecap="round"/></svg>'},
  {code: ':luna:', label: 'Lună & Stele', svg: '<svg viewBox="0 0 36 36" class="drawn-em"><path d="M23 5a13 13 0 1 0 8 23A10 10 0 0 1 23 5z" fill="#ffe066"/><circle cx="27" cy="10" r="1.8" fill="#fff"/><circle cx="31" cy="16" r="1.3" fill="#fff"/></svg>'},
  {code: ':bravo:', label: 'Bravo / Aplauze', svg: '<svg viewBox="0 0 36 36" class="drawn-em"><circle cx="18" cy="18" r="15" fill="#2f9e44"/><text x="18" y="22" text-anchor="middle" font-size="10" font-weight="900" fill="#fff" font-family="sans-serif">TOP!</text></svg>'}
];
const DRAWN_MAP = Object.fromEntries(DRAWN_EMOTICONS.map(x => [x.code, x]));

const EXTRA_EMOJIS = [
  "💃","🕺","👯‍♀️","👯‍♂️","🤸‍♀️","🤸‍♂️",
  "🥂","🍷","🍺","🍻","🍾","🥤",
  "🍌","🍎","🍏","🍊",
  "☀️","🌙","☁️","🌤️","🌈",
  "😄","😁","😊","😂","😢","😭","🤔","😍","🥳","😎",
  "🎵","🎶","🎧","📻","🎤","🔥","❤️","👏","🎉","⭐"
];
let symUsage = {};
try { symUsage = JSON.parse(localStorage.getItem('haimana_sym_usage') || '{}') || {}; } catch(_) { symUsage = {}; }

function bumpSymUsage(val){
  symUsage[val] = (symUsage[val] || 0) + 1;
  try { localStorage.setItem('haimana_sym_usage', JSON.stringify(symUsage)); } catch(_){}
}

function formatMessageHtml(text){
  let safe = escapeHtml(text || '');
  safe = safe.replace(/:[a-z0-9_]+:/g, (m) => DRAWN_MAP[m] ? DRAWN_MAP[m].svg : m);
  return safe;
}

const emojiBoxPop = document.getElementById('emojiBoxPop');
const emoticonBoxPop = document.getElementById('emoticonBoxPop');

document.getElementById('openEmojiBoxBtn').onclick = (e) => {
  e.stopPropagation();
  emoticonBoxPop.classList.add('hidden');
  emojiBoxPop.classList.toggle('hidden');
  renderSymbols();
};
document.getElementById('closeEmojiPopBtn').onclick = () => emojiBoxPop.classList.add('hidden');

document.getElementById('openEmoticonBoxBtn').onclick = (e) => {
  e.stopPropagation();
  emojiBoxPop.classList.add('hidden');
  emoticonBoxPop.classList.toggle('hidden');
  renderSymbols();
};
document.getElementById('closeEmoticonPopBtn').onclick = () => emoticonBoxPop.classList.add('hidden');

document.addEventListener('click', (e) => {
  if(!emojiBoxPop.classList.contains('hidden') && !emojiBoxPop.contains(e.target) && e.target.id !== 'openEmojiBoxBtn'){
    emojiBoxPop.classList.add('hidden');
  }
  if(!emoticonBoxPop.classList.contains('hidden') && !emoticonBoxPop.contains(e.target) && e.target.id !== 'openEmoticonBoxBtn'){
    emoticonBoxPop.classList.add('hidden');
  }
});

function renderSymbols(){
  const eBox = document.getElementById('emojiBar');
  const mBox = document.getElementById('emoticonBar');
  if(!eBox || !mBox) return;
  eBox.innerHTML = '';
  mBox.innerHTML = '';

  const eStaff = document.getElementById('emojiStaffControls');
  const mStaff = document.getElementById('emoticonStaffControls');
  if(eStaff) eStaff.classList.toggle('hidden', !canMod());
  if(mStaff) mStaff.classList.toggle('hidden', !canMod());

  // 1. Emoji list (merged DB + EXTRA_EMOJIS), sorted by most used first
  const emojiList = [];
  const seenEmoji = new Set();
  (symbols || []).filter(s => s.kind !== 'emoticon').forEach(s => {
    if(!seenEmoji.has(s.value)){ seenEmoji.add(s.value); emojiList.push(s); }
  });
  EXTRA_EMOJIS.forEach((em, idx) => {
    if(!seenEmoji.has(em)){ seenEmoji.add(em); emojiList.push({id: -100 - idx, kind: 'emoji', value: em, label: em}); }
  });
  emojiList.sort((a, b) => (symUsage[b.value] || 0) - (symUsage[a.value] || 0));

  emojiList.forEach(s => {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'sym-btn';
    btn.title = s.label || s.value;
    btn.textContent = s.value;
    if(symDeleteMode && canMod() && s.id > 0){
      const x = document.createElement('span');
      x.className = 'sym-del';
      x.textContent = '✕';
      x.onclick = (ev) => { ev.stopPropagation(); send('remove_symbol', {id: s.id}); };
      btn.appendChild(x);
    } else {
      btn.onclick = () => {
        bumpSymUsage(s.value);
        mInput.value += (mInput.value ? ' ' : '') + s.value;
        mInput.focus();
        renderSymbols();
      };
    }
    eBox.appendChild(btn);
  });

  // 2. Drawn SVG emoticons + DB text emoticons, sorted by most used first
  const emoList = [];
  const seenEmo = new Set();
  DRAWN_EMOTICONS.forEach((d, idx) => {
    seenEmo.add(d.code);
    emoList.push({id: -500 - idx, kind: 'emoticon', value: d.code, label: d.label, svg: d.svg});
  });
  (symbols || []).filter(s => s.kind === 'emoticon').forEach(s => {
    if(!seenEmo.has(s.value)){ seenEmo.add(s.value); emoList.push(s); }
  });
  emoList.sort((a, b) => (symUsage[b.value] || 0) - (symUsage[a.value] || 0));

  emoList.forEach(s => {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'sym-btn';
    btn.title = s.label || s.value;
    if(s.svg){
      btn.innerHTML = s.svg;
    } else {
      btn.textContent = s.value;
    }
    if(symDeleteMode && canMod() && s.id > 0){
      const x = document.createElement('span');
      x.className = 'sym-del';
      x.textContent = '✕';
      x.onclick = (ev) => { ev.stopPropagation(); send('remove_symbol', {id: s.id}); };
      btn.appendChild(x);
    } else {
      btn.onclick = () => {
        bumpSymUsage(s.value);
        mInput.value += (mInput.value ? ' ' : '') + s.value;
        mInput.focus();
        renderSymbols();
      };
    }
    mBox.appendChild(btn);
  });
}

document.getElementById('addEmojiBtn').onclick = () => {
  const val = document.getElementById('newEmojiVal').value.trim();
  if(!val) return;
  send('add_symbol', {kind: 'emoji', value: val, label: val});
  document.getElementById('newEmojiVal').value = '';
};
document.getElementById('toggleEmojiDelBtn').onclick = () => {
  symDeleteMode = !symDeleteMode;
  renderSymbols();
};
document.getElementById('addEmoticonBtn').onclick = () => {
  const val = document.getElementById('newEmoticonVal').value.trim();
  if(!val) return;
  send('add_symbol', {kind: 'emoticon', value: val, label: val});
  document.getElementById('newEmoticonVal').value = '';
};
document.getElementById('toggleEmoticonDelBtn').onclick = () => {
  symDeleteMode = !symDeleteMode;
  renderSymbols();
};

function renderRooms(){
  const box = document.getElementById('roomsList');
  box.innerHTML = '';
  rooms.forEach(r => {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'room-btn' + (r.id === currentRoomId ? ' active' : '');
    const titleSpan = document.createElement('span');
    titleSpan.textContent = '📻 ' + r.name;
    const rightSpan = document.createElement('span');
    rightSpan.style.display = 'flex';
    rightSpan.style.gap = '4px';
    rightSpan.style.alignItems = 'center';

    if(r.access_type === 'admin'){
      const t = document.createElement('span'); t.className = 'room-tag'; t.textContent = 'ADMIN'; rightSpan.appendChild(t);
    } else if(r.access_type === 'staff'){
      const t = document.createElement('span'); t.className = 'room-tag'; t.textContent = 'MOD+ADM'; rightSpan.appendChild(t);
    }
    if(isAdmin() && !r.is_system){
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
      if(isMobileLayout()) closeAllDrawers();
      if(!audioEl.src) loadStreamCandidate(0, false);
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

function renderMsg(m, isLive){
  const d = document.createElement('div');
  const hasAnyTag = !m.deleted && /@[a-zA-Z0-9_.\-]{2,24}/.test(m.text || '');
  const isMention = me && !m.deleted && m.text.toLowerCase().includes('@' + me.username.toLowerCase());
  d.className = 'msg' + (isMention ? ' mention' : '') + (m.top_rank ? ' vip-top' : '') + (canMod() && m.has_bad_word ? ' badhit' : '');
  d.dataset.id = m.id;
  if(isLive && hasAnyTag){
    d.classList.add('tag-flash');
    setTimeout(() => d.classList.remove('tag-flash'), 3100);
  }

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
  a.title = 'Ține apăsat 2 secunde pentru @tag';
  attachLongPressTag(a, m.username);
  const b = document.createElement('span');
  b.className = 'badge r-' + m.role;
  b.textContent = rLabel(m.role);
  l.style.display='flex'; l.style.alignItems='center'; l.style.flexWrap='wrap'; l.append(makeAvatarImg(m.username), a, b);
  if(m.can_manage_admins){
    const dp = document.createElement('span');
    dp.className = 'delegated-pill';
    dp.textContent = '🔑 Delegat Admini';
    l.appendChild(dp);
  }
  if(m.top_rank){
    const tp = document.createElement('span');
    tp.className = 'top-pill top-' + m.top_rank;
    tp.textContent = m.top_label || ('TOP ' + m.top_rank);
    l.appendChild(tp);
  }
  if(m.member_tenure){
    const ten = document.createElement('span');
    ten.className = 'tenure-pill';
    ten.textContent = '📅 ' + m.member_tenure;
    ten.title = 'Vechime pe chat';
    l.appendChild(ten);
  }
  if(m.activity_badge){
    const ab = document.createElement('span');
    ab.className = 'act-pill';
    ab.textContent = m.activity_badge;
    ab.title = 'Insignă actualizată săptămânal în funcție de activitate și prezență';
    l.appendChild(ab);
  }
  if(m.is_birthday){
    const bd = document.createElement('span');
    bd.className = 'badge r-founder';
    bd.style.marginLeft = '4px';
    bd.textContent = '🎂';
    bd.title = 'La Mulți Ani!';
    l.appendChild(bd);
  }
  if(Array.isArray(m.achievements) && m.achievements.length > 0){
    m.achievements.slice(0, 2).forEach(ac => {
      const sp = document.createElement('span');
      sp.className = 'ach-pill';
      sp.textContent = ac;
      sp.title = 'Insignă de fidelitate (Achievement)';
      l.appendChild(sp);
    });
  }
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
    const tagBtn = document.createElement('button');
    tagBtn.type = 'button';
    tagBtn.className = 'tag-quick-btn';
    tagBtn.textContent = '@';
    tagBtn.title = 'Etichetează pe ' + m.username + ' (1 click)';
    tagBtn.onclick = () => insertUserTag(m.username);
    r.appendChild(tagBtn);
    const flgBtn = document.createElement('button');
    flgBtn.type = 'button';
    flgBtn.className = 'del-btn';
    flgBtn.textContent = '🚩';
    flgBtn.title = 'Raportează pe ' + m.username;
    flgBtn.onclick = () => openReportModal(m.username);
    r.appendChild(flgBtn);
  }
  const canDeleteThis = !m.deleted && ((isAdmin()) || (me && me.role === 'moderator' && m.role !== 'admin'));
  if(canDeleteThis){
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
    body.innerHTML = formatMessageHtml(m.text);
  }
  d.append(h, body);
  if(!m.deleted && m.voice_file){
    const au = document.createElement('audio');
    au.controls = true;
    au.preload = 'none';
    au.src = '/api/voice/file?f=' + encodeURIComponent(m.voice_file);
    au.style.height = '30px'; au.style.maxWidth = '260px'; au.style.marginTop = '4px';
    d.appendChild(au);
  }
  if(!m.deleted){
    const rb = document.createElement('div');
    rb.className = 'react-bar';
    renderReactionsInto(rb, m.id, m.reactions || {});
    d.appendChild(rb);
  }
  return d;
}

function renderReactionsInto(barEl, msgId, reactionsObj){
  barEl.innerHTML = '';
  ['❤️','😂','🔥','👏'].forEach(em => {
    const cnt = (reactionsObj && reactionsObj[em]) ? reactionsObj[em] : 0;
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'react-btn' + (cnt > 0 ? ' has' : '');
    b.textContent = em + (cnt > 0 ? ' ' + cnt : '');
    b.onclick = () => send('toggle_reaction', {messageId: msgId, emoji: em});
    barEl.appendChild(b);
  });
}

document.getElementById('cancelReplyBtn').onclick = () => {
  replyTo = null;
  document.getElementById('replyBar').classList.add('hidden');
};

let lastTypingSent = 0;
mInput.addEventListener('input', () => {
  const now = Date.now();
  if(now - lastTypingSent > 1800){
    lastTypingSent = now;
    send('typing', {});
  }
});

function doSendMessage(){
  if(mInput.disabled) return;
  const v = mInput.value.trim();
  if(!v) return;
  send('message', {text: v, replyToId: replyTo ? replyTo.id : 0});
  mInput.value = '';
  replyTo = null;
  document.getElementById('replyBar').classList.add('hidden');
  setTimeout(() => { msgs.scrollTop = msgs.scrollHeight; }, 50);
}

msgForm.onsubmit = (e) => {
  e.preventDefault();
  doSendMessage();
};
mInput.addEventListener('keydown', (e) => {
  if(e.key === 'Enter' && !e.shiftKey){
    e.preventDefault();
    doSendMessage();
  }
});
mInput.addEventListener('focus', () => {
  setTimeout(() => { msgs.scrollTop = msgs.scrollHeight; }, 250);
});

document.getElementById('loadOlderBtn').onclick = () => {
  const firstMsg = msgs.querySelector('.msg');
  if(!firstMsg) return;
  send('load_older', {roomId: currentRoomId, beforeId: Number(firstMsg.dataset.id)});
};

const roomsCol = document.getElementById('roomsCol');
const drawerBackdrop = document.getElementById('drawerBackdrop');
const mobMenuPop = document.getElementById('mobMenuPop');
const toggleMobModeBtn = document.getElementById('toggleMobModeBtn');

function isMobileLayout(){
  return window.innerWidth <= 960 || document.body.classList.contains('mobile-mode');
}

function closeAllDrawers(){
  if(roomsCol) roomsCol.classList.remove('drawer-open');
  if(mobMenuPop) mobMenuPop.classList.add('hidden');
  if(isMobileLayout()){
    usersSide.classList.add('hidden');
    staffSide.classList.add('hidden');
  }
  if(drawerBackdrop) drawerBackdrop.classList.add('hidden');
}

function updateBackdrop(){
  if(!drawerBackdrop) return;
  const open = isMobileLayout() && (
    (roomsCol && roomsCol.classList.contains('drawer-open')) ||
    !usersSide.classList.contains('hidden') ||
    !staffSide.classList.contains('hidden')
  );
  drawerBackdrop.classList.toggle('hidden', !open);
}

function applySavedMobileMode(){
  const pref = localStorage.getItem('haimana_mobile_mode');
  if(pref === '1'){
    document.body.classList.add('mobile-mode');
  } else if(pref === '0'){
    document.body.classList.remove('mobile-mode');
  }
  if(toggleMobModeBtn){
    toggleMobModeBtn.textContent = document.body.classList.contains('mobile-mode') ? '🖥️ Desktop' : '📱 Mobil';
  }
  if(isMobileLayout()){
    usersSide.classList.add('hidden');
    staffSide.classList.add('hidden');
  }
}
applySavedMobileMode();
window.addEventListener('resize', () => {
  if(!isMobileLayout()){
    if(drawerBackdrop) drawerBackdrop.classList.add('hidden');
    if(roomsCol) roomsCol.classList.remove('drawer-open');
    if(mobMenuPop) mobMenuPop.classList.add('hidden');
  }
});

if(toggleMobModeBtn){
  toggleMobModeBtn.onclick = () => {
    const next = !document.body.classList.contains('mobile-mode');
    document.body.classList.toggle('mobile-mode', next);
    localStorage.setItem('haimana_mobile_mode', next ? '1' : '0');
    toggleMobModeBtn.textContent = next ? '🖥️ Desktop' : '📱 Mobil';
    if(next){
      closeAllDrawers();
    } else {
      if(drawerBackdrop) drawerBackdrop.classList.add('hidden');
      usersSide.classList.remove('hidden');
    }
  };
}

if(drawerBackdrop) drawerBackdrop.onclick = closeAllDrawers;
const mobRoomsBtn = document.getElementById('mobRoomsBtn');
if(mobRoomsBtn) mobRoomsBtn.onclick = () => {
  const willOpen = !roomsCol.classList.contains('drawer-open');
  closeAllDrawers();
  if(willOpen) roomsCol.classList.add('drawer-open');
  updateBackdrop();
};
document.getElementById('closeRoomsBtn').onclick = closeAllDrawers;
document.getElementById('closeUsersBtn').onclick = closeAllDrawers;
document.getElementById('closeStaffBtn').onclick = closeAllDrawers;

const mobMenuBtn = document.getElementById('mobMenuBtn');
if(mobMenuBtn) mobMenuBtn.onclick = (e) => {
  e.stopPropagation();
  mobMenuPop.classList.toggle('hidden');
};
document.getElementById('closeMobMenuBtn').onclick = () => mobMenuPop.classList.add('hidden');

function syncMobileMenuVisibility(){
  document.getElementById('mBtnTransfer').classList.toggle('hidden', !canMod());
  document.getElementById('mBtnVault').classList.toggle('hidden', !canMod());
  const mf = document.getElementById('mobCatFilesLbl'); if(mf) mf.classList.toggle('hidden', !canMod());
  document.getElementById('mBtnPrefs').classList.toggle('hidden', !canMod());
  document.getElementById('mBtnBadInv').classList.toggle('hidden', !canMod());
  document.getElementById('mBtnAdminWin').classList.toggle('hidden', !(isAdmin()));
  document.getElementById('mBtnAudit').classList.toggle('hidden', !(isAdmin()));
  document.getElementById('mBtnMultiIP').classList.toggle('hidden', !(isAdmin()));
  document.getElementById('mBtnFounderIP').classList.toggle('hidden', !(isFounder()));
  document.getElementById('mBtnTraffic').classList.toggle('hidden', !(isAdmin()));
}

document.getElementById('mBtnLeaderboard').onclick = () => { mobMenuPop.classList.add('hidden'); document.getElementById('openLeaderboardBtn').click(); };
document.getElementById('mBtnDedications').onclick = () => { mobMenuPop.classList.add('hidden'); document.getElementById('openDedicationsBtn').click(); };
document.getElementById('openScheduleBtn').onclick = openScheduleModal;
document.getElementById('mBtnSchedule').onclick = () => { mobMenuPop.classList.add('hidden'); openScheduleModal(); };
document.getElementById('voteLikeBtn').onclick = () => send('vote_song', {vote: 1});
document.getElementById('voteDislikeBtn').onclick = () => send('vote_song', {vote: -1});
document.getElementById('openTopSongsBtn').onclick = openTopSongsModal;
document.getElementById('stopTriviaBtn').onclick = () => send('stop_trivia', {});
document.getElementById('toggleAntiLinkBtn').onclick = () => send('toggle_filter', {kind: 'anti_link', enabled: !antiLinkOn});
document.getElementById('toggleAntiCapsBtn').onclick = () => send('toggle_filter', {kind: 'anti_caps', enabled: !antiCapsOn});
document.getElementById('toggleLockdownBtn').onclick = () => send('toggle_filter', {kind: 'lockdown', enabled: !roomLocked});
document.getElementById('openBotsModalBtn').onclick = openRadioBotsModal;
document.getElementById('backupNowBtn').onclick = () => send('backup_now', {});
document.getElementById('openPollCreatorBtn').onclick = () => {
  openModal('📊 Creează Sondaj Live (Staff)', (container) => {
    container.innerHTML = '<label>Întrebare sondaj<input id="pQInp" type="text" maxlength="160" placeholder="Ex: Ce ascultăm în ora următoare?" /></label>'
      + '<label>Opțiuni (câte una pe linie, minim 2)<textarea id="pOptsInp" rows="4" placeholder="Manele&#10;Populară&#10;Retro"></textarea></label>'
      + '<button id="pCreateBtn" class="btn-ok" type="button">🚀 Lansează Sondajul Live</button>';
    container.querySelector('#pCreateBtn').onclick = () => {
      const q = container.querySelector('#pQInp').value.trim();
      const opts = container.querySelector('#pOptsInp').value.split('\n').map(x => x.trim()).filter(Boolean);
      if(!q || opts.length < 2){ showAlert('Scrie întrebarea și minim 2 opțiuni.'); return; }
      send('create_poll', {question: q, options: opts});
      modalBackdrop.classList.add('hidden');
    };
  });
};
document.getElementById('openTriviaCreatorBtn').onclick = () => {
  openModal('🎯 Lansează Mini-Joc Trivia / Ghicește Piesa', (container) => {
    container.innerHTML = '<label>Întrebare / Indiciu<input id="trQInp" type="text" maxlength="180" placeholder="Ex: Cine cântă piesa X?" /></label>'
      + '<label>Răspuns corect exact<input id="trAInp" type="text" maxlength="80" placeholder="Ex: Artistul" /></label>'
      + '<label>Puncte bonus în clasament<input id="trPInp" type="number" min="5" max="100" value="15" /></label>'
      + '<button id="trStartBtn" class="btn-p" type="button">🎯 Pornește Trivia</button>';
    container.querySelector('#trStartBtn').onclick = () => {
      const q = container.querySelector('#trQInp').value.trim();
      const a = container.querySelector('#trAInp').value.trim();
      if(!q || !a){ showAlert('Completează întrebarea și răspunsul.'); return; }
      send('start_trivia', {question: q, answer: a, points: Number(container.querySelector('#trPInp').value) || 15});
      modalBackdrop.classList.add('hidden');
    };
  });
};
document.getElementById('openStaffDirBtn').onclick = openStaffDirectoryModal;
document.getElementById('openReviewsBtn').onclick = openReviewsModal;
document.getElementById('openReportBtn').onclick = () => openReportModal('');
document.getElementById('mBtnStaffDir').onclick = () => { mobMenuPop.classList.add('hidden'); openStaffDirectoryModal(); };
document.getElementById('mBtnReviews').onclick = () => { mobMenuPop.classList.add('hidden'); openReviewsModal(); };
document.getElementById('mBtnReport').onclick = () => { mobMenuPop.classList.add('hidden'); openReportModal(''); };
document.getElementById('mBtnSongs').onclick = () => { mobMenuPop.classList.add('hidden'); document.getElementById('openSongsBtn').click(); };
document.getElementById('mBtnTransfer').onclick = () => { mobMenuPop.classList.add('hidden'); document.getElementById('openTransferBtn').click(); };
document.getElementById('mBtnVault').onclick = () => { mobMenuPop.classList.add('hidden'); document.getElementById('openVaultBtn').click(); };
document.getElementById('mBtnPrefs').onclick = () => { mobMenuPop.classList.add('hidden'); document.getElementById('openPrefsBtn').click(); };
document.getElementById('mBtnBadInv').onclick = () => { mobMenuPop.classList.add('hidden'); document.getElementById('openBadInvBtn').click(); };
document.getElementById('mBtnAdminWin').onclick = () => { mobMenuPop.classList.add('hidden'); document.getElementById('openAdminWinBtn').click(); };
document.getElementById('mBtnAudit').onclick = () => { mobMenuPop.classList.add('hidden'); document.getElementById('openAuditPageBtn').click(); };
document.getElementById('openMultiIPBtn').onclick = () => {
  try { sessionStorage.setItem('haimana_audit_secret', lastSecretUsed || ''); } catch(_){}
  window.open('/admin-multi-ip', '_blank');
};
document.getElementById('openFounderIPBtn').onclick = () => {
  try { sessionStorage.setItem('haimana_audit_secret', lastSecretUsed || ''); } catch(_){}
  window.open('/founder-ip-watch', '_blank');
};
document.getElementById('mBtnMultiIP').onclick = () => { mobMenuPop.classList.add('hidden'); document.getElementById('openMultiIPBtn').click(); };
document.getElementById('mBtnFounderIP').onclick = () => { mobMenuPop.classList.add('hidden'); document.getElementById('openFounderIPBtn').click(); };
document.getElementById('openTrafficBtn').onclick = () => {
  try { sessionStorage.setItem('haimana_audit_secret', lastSecretUsed || ''); } catch(_){}
  window.open('/traffic-stats', '_blank');
};
document.getElementById('mBtnTraffic').onclick = () => { mobMenuPop.classList.add('hidden'); document.getElementById('openTrafficBtn').click(); };
document.getElementById('toggleVoiceBtn').onclick = () => send('toggle_filter', {kind: 'voice', enabled: !voiceEnabled});
document.getElementById('toggleAntiRaidBtn').onclick = () => send('toggle_filter', {kind: 'anti_raid', enabled: !(antiRaidUntil > Date.now())});
document.getElementById('openMacrosModalBtn').onclick = openMacrosModal;
document.getElementById('openGiveawayCreatorBtn').onclick = () => {
  openModal('🎁 Pornește Tombolă Live (Staff)', (container) => {
    container.innerHTML = '<label>Premiul / Titlul tombolei<input id="gwTitleInp" type="text" maxlength="140" placeholder="Ex: Dedicație VIP + 100 pct în clasament" /></label>'
      + '<button id="gwStartBtn" class="btn-w" type="button">🎁 Lansează Tombola Live</button>';
    container.querySelector('#gwStartBtn').onclick = () => {
      send('start_giveaway', {title: container.querySelector('#gwTitleInp').value.trim()});
      modalBackdrop.classList.add('hidden');
    };
  });
};
document.getElementById('mBtnLogout').onclick = () => { mobMenuPop.classList.add('hidden'); document.getElementById('logoutBtn').click(); };

bUsers.onclick = () => {
  const willShow = usersSide.classList.contains('hidden');
  if(isMobileLayout()) closeAllDrawers();
  usersSide.classList.toggle('hidden', !willShow);
  if(willShow) staffSide.classList.add('hidden');
  updateBackdrop();
};
bStaff.onclick = () => {
  const willShow = staffSide.classList.contains('hidden');
  if(isMobileLayout()) closeAllDrawers();
  staffSide.classList.toggle('hidden', !willShow);
  if(willShow) usersSide.classList.add('hidden');
  updateBackdrop();
};

let activeMutes = [];
let myMuteExpiresAt = 0;

function updateMuteBanner(){
  const ban = document.getElementById('muteBanner');
  const cd = document.getElementById('muteCountdown');
  if(!ban || !cd) return;
  const rem = Math.ceil((myMuteExpiresAt - Date.now()) / 1000);
  if(myMuteExpiresAt > 0 && rem > 0 && !isAdmin()){
    const m = Math.floor(rem / 60);
    const s = rem % 60;
    cd.textContent = (m > 0 ? m + 'm ' : '') + s + 's';
    ban.classList.remove('hidden');
    mInput.disabled = true;
    mInput.placeholder = 'Ești pe MUTE (poți asculta și citi)...';
  } else {
    myMuteExpiresAt = 0;
    ban.classList.add('hidden');
    mInput.disabled = false;
    mInput.placeholder = 'Scrie un mesaj (@nume pentru mențiune)...';
  }
}
setInterval(updateMuteBanner, 1000);

function renderActiveMutes(){
  const box = document.getElementById('activeMutesBox');
  if(!box) return;
  box.innerHTML = '';
  if(!activeMutes || activeMutes.length === 0) return;
  const h = document.createElement('div');
  h.className = 'hint';
  h.style.marginBottom = '4px';
  h.textContent = '🔇 Utilizatori pe Mute (expiră automat):';
  box.appendChild(h);
  activeMutes.forEach(m => {
    const row = document.createElement('div');
    row.className = 'card-item';
    row.style.display = 'flex';
    row.style.justifyContent = 'space-between';
    row.style.alignItems = 'center';
    row.style.marginBottom = '4px';
    row.style.padding = '4px 7px';
    row.innerHTML = '<span><strong>' + escapeHtml(m.username) + '</strong> (' + Math.ceil(m.rem_seconds/60) + 'm)</span>';
    const ub = document.createElement('button');
    ub.type = 'button';
    ub.className = 'btn-ok btn-xs';
    ub.textContent = '🔊 Scoate';
    ub.onclick = () => send('mod_action', {action:'unmute', username: m.username});
    row.appendChild(ub);
    box.appendChild(row);
  });
}

document.getElementById('muteBtn').onclick = () => send('mod_action', {
  action: 'mute',
  username: tInput.value.trim(),
  minutes: Number(document.getElementById('muteDurSelect').value) || 10
});
document.getElementById('unmuteBtn').onclick = () => send('mod_action', {
  action: 'unmute',
  username: tInput.value.trim()
});
document.getElementById('kickBtn').onclick = () => send('mod_action', {action:'kick', username:tInput.value});
document.getElementById('openAuditPageBtn').onclick = () => {
  try { sessionStorage.setItem('haimana_audit_secret', lastSecretUsed || ''); } catch(_){}
  window.open('/staff-audit', '_blank');
};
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

document.getElementById('addLinkBtn').onclick = () => {
  const title = document.getElementById('newLinkTitle').value.trim();
  const url = document.getElementById('newLinkURL').value.trim();
  if(!url) return;
  send('add_custom_link', {title, url});
  document.getElementById('newLinkTitle').value = '';
  document.getElementById('newLinkURL').value = '';
};

document.getElementById('secMinusBtn').onclick = () => {
  autoTrackSec = Math.max(1, autoTrackSec - 1);
  document.getElementById('autoSecVal').textContent = autoTrackSec;
};
document.getElementById('secPlusBtn').onclick = () => {
  autoTrackSec = Math.min(30, autoTrackSec + 1);
  document.getElementById('autoSecVal').textContent = autoTrackSec;
};
document.getElementById('saveAutoTrackBtn').onclick = () => {
  const fp = document.getElementById('tracksPathInput').value.trim();
  send('set_auto_track', {filePath: fp, interval: autoTrackSec});
  showAlert('Setat: citire automată la ' + autoTrackSec + 's.');
};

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
    chip.style.gap = '4px';
    chip.style.alignItems = 'center';
    chip.textContent = w.word;
    const x = document.createElement('button');
    x.type = 'button';
    x.className = 'btn-d btn-xs';
    x.style.padding = '0 4px';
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
      if(res.filePath && !pathInp.value.trim()) pathInp.value = res.filePath;
      showAlert('Au fost încărcate ' + res.count + ' piese din fișierul .txt.');
      picker.value = '';
    } else {
      showAlert(res.error || 'Eroare la încărcare.');
    }
  } catch(_){
    showAlert('Eroare de rețea la încărcarea pieselor.');
  }
};

document.getElementById('openTransferBtn').onclick = () => {
  if(!canMod()){ showAlert('Acces permis doar echipei Staff.'); return; }
  send('refresh_admin_data', {});
  openModal('📦 Transfer Fișiere / Dosare (până la 10 GB) & Istoric Utilizatori', (container) => {
    const dBar = document.createElement('div');
    dBar.className = 'disk-bar';
    dBar.innerHTML = '<span>💾 <strong>Spațiu ocupat pe disc (Transfer):</strong> ' + fmtSize(diskUsage.transferBytes) + ' &nbsp;|&nbsp; Total stocare: ' + fmtSize(diskUsage.totalBytes) + '</span>';
    if(isFounder()){
      const fb = document.createElement('button');
      fb.type = 'button';
      fb.className = 'btn-d btn-xs';
      fb.textContent = '🧹 Gestionează & Șterge Fișiere (Fondator)';
      fb.onclick = openFounderStorageModal;
      dBar.appendChild(fb);
    }
    container.appendChild(dBar);
    const canTrUp = (isAdmin()) || (myVaultPerms.canTransferUpload !== false);
    const upBox = document.createElement('div');
    upBox.className = 'card-item';
    upBox.innerHTML = '<strong>Trimite fișiere sau dosare (Max 10 GB)</strong> — '
      + (canTrUp ? '<span style="color:#51cf66">Acces liber activ</span>' : '<span style="color:#ff8787">Drept revocat</span> <button id="reqTrBtn" class="btn-w btn-xs" type="button">🙋 Cere redarea dreptului</button>')
      + '<div class="row" style="margin-top:6px;flex-wrap:wrap">'
      + '<input id="trFilesInput" type="file" multiple ' + (canTrUp ? '' : 'disabled') + ' style="flex:1;min-width:180px" />'
      + '<input id="trFolderInput" type="file" webkitdirectory directory multiple ' + (canTrUp ? '' : 'disabled') + ' style="flex:1;min-width:180px" />'
      + '<button id="trSendBtn" class="btn-p" ' + (canTrUp ? '' : 'disabled') + ' type="button">⬆️ Trimite Transfer</button>'
      + '</div><div id="trStatus" class="hint"></div>';
    container.appendChild(upBox);
    const reqTrBtn = upBox.querySelector('#reqTrBtn');
    if(reqTrBtn){
      reqTrBtn.onclick = () => send('request_access', {reqType: 'transfer_10gb', note: 'Solicit redarea dreptului de Transfer 10GB'});
    }

    upBox.querySelector('#trSendBtn').onclick = async () => {
      const f1 = Array.from(upBox.querySelector('#trFilesInput').files || []);
      const f2 = Array.from(upBox.querySelector('#trFolderInput').files || []);
      const all = [...f1, ...f2];
      if(all.length === 0){ showAlert('Alege fișiere sau un dosar.'); return; }
      const totalB = all.reduce((acc, x) => acc + x.size, 0);
      if(totalB > 10 * 1024 * 1024 * 1024){
        showAlert('Limita maximă este 10 GB.');
        return;
      }
      const fd = new FormData();
      all.forEach(file => fd.append('files', file, file.webkitRelativePath || file.name));
      upBox.querySelector('#trStatus').textContent = 'Se încarcă ' + fmtSize(totalB) + '...';
      const resp = await fetch('/api/transfer/upload', {
        method: 'POST',
        headers: {'X-Sender': me ? me.username : 'Ascultător', 'X-Staff-Secret': lastSecretUsed},
        body: fd
      });
      const res = await resp.json();
      if(res.ok){
        upBox.querySelector('#trStatus').textContent = 'Transfer finalizat (' + res.count + ' elemente, ' + fmtSize(res.sizeBytes) + ').';
      } else {
        upBox.querySelector('#trStatus').textContent = res.error || 'Eroare transfer.';
      }
    };

    const h4 = document.createElement('h4');
    h4.textContent = 'Istoric Transferuri per Utilizator (fără ștergere automată)';
    container.appendChild(h4);

    const tbl = document.createElement('table');
    tbl.innerHTML = '<thead><tr><th>Utilizator</th><th>Fișier / Dosar</th><th>Mărime</th><th>Data / Luna / Zi / Ora:Min</th><th>Acțiuni</th></tr></thead><tbody></tbody>';
    const tb = tbl.querySelector('tbody');

    (transferHistory || []).filter(x => x.channel === 'transfer_10gb').forEach(item => {
      const tr = document.createElement('tr');
      tr.innerHTML = '<td><strong>' + escapeHtml(item.sender) + '</strong></td>'
        + '<td>' + escapeHtml(item.item_name) + '</td>'
        + '<td>' + fmtSize(item.size_bytes) + '</td>'
        + '<td>' + escapeHtml(item.datetime_label) + '</td>';
      const td = document.createElement('td');
      td.style.display = 'flex';
      td.style.gap = '4px';

      const dl = document.createElement('a');
      dl.className = 'btn-ok btn-xs';
      dl.style.textDecoration = 'none';
      dl.href = '/api/files/download?id=' + item.id + '&username=' + encodeURIComponent(me ? me.username : '') + '&secret=' + encodeURIComponent(lastSecretUsed);
      dl.textContent = '⬇️';
      td.appendChild(dl);

      if(isAdmin()){
        const delX = document.createElement('button');
        delX.type = 'button';
        delX.className = 'btn-d btn-xs';
        delX.textContent = '✕';
        delX.onclick = () => send('delete_transfer_entry', {id: item.id});
        td.appendChild(delX);
      }
      tr.appendChild(td);
      tb.appendChild(tr);
    });
    container.appendChild(tbl);
  });
};

document.getElementById('openVaultBtn').onclick = () => {
  if(!canMod()){ showAlert('Acces permis doar echipei Staff.'); return; }
  send('refresh_admin_data', {});
  openModal('🗄️ Dosare & Fișiere (până la 10 GB) — Control Permisiuni Admin', (container) => {
    const dBar = document.createElement('div');
    dBar.className = 'disk-bar';
    dBar.innerHTML = '<span>💾 <strong>Spațiu ocupat pe disc (Dosare):</strong> ' + fmtSize(diskUsage.vaultBytes) + ' &nbsp;|&nbsp; Total stocare: ' + fmtSize(diskUsage.totalBytes) + '</span>';
    if(isFounder()){
      const fb = document.createElement('button');
      fb.type = 'button';
      fb.className = 'btn-d btn-xs';
      fb.textContent = '🧹 Gestionează & Șterge Fișiere (Fondator)';
      fb.onclick = openFounderStorageModal;
      dBar.appendChild(fb);
    }
    container.appendChild(dBar);
    const canUp = (isAdmin()) || myVaultPerms.canUpload;
    const canDown = (isAdmin()) || myVaultPerms.canDownload;

    if(canMod() && accessRequests && accessRequests.length > 0){
      const reqWrap = document.createElement('div');
      reqWrap.className = 'card-item';
      reqWrap.style.borderColor = 'rgba(255,212,59,0.65)';
      reqWrap.innerHTML = '<strong style="color:#ffd43b">🔔 Solicitări în așteptare (' + accessRequests.length + ')</strong>';
      accessRequests.forEach(rq => {
        const rr = document.createElement('div');
        rr.className = 'row';
        rr.style.justifyContent = 'space-between';
        rr.style.marginTop = '6px';
        rr.style.flexWrap = 'wrap';
        const lbl = rq.req_type === 'transfer_10gb' ? 'Transfer 10GB' : (rq.req_type === 'help' ? 'Ajutor' : 'Dosare/Fișiere 10GB');
        rr.innerHTML = '<span><strong>' + escapeHtml(rq.username) + '</strong> — ' + escapeHtml(lbl) + (rq.note ? ' (' + escapeHtml(rq.note) + ')' : '') + '</span>';
        const btns = document.createElement('div');
        btns.style.display = 'flex';
        btns.style.gap = '4px';
        const bOk = document.createElement('button');
        bOk.type = 'button';
        bOk.className = 'btn-ok btn-xs';
        bOk.textContent = '✅ Aprobă';
        bOk.onclick = () => { send('resolve_access_request', {id: rq.id, approve: true}); setTimeout(() => document.getElementById('openVaultBtn').click(), 250); };
        const bNo = document.createElement('button');
        bNo.type = 'button';
        bNo.className = 'btn-d btn-xs';
        bNo.textContent = '❌ Respinge';
        bNo.onclick = () => { send('resolve_access_request', {id: rq.id, approve: false}); setTimeout(() => document.getElementById('openVaultBtn').click(), 250); };
        btns.append(bOk, bNo);
        rr.appendChild(btns);
        reqWrap.appendChild(rr);
      });
      container.appendChild(reqWrap);
    }

    const upBox = document.createElement('div');
    upBox.className = 'card-item';
    upBox.innerHTML = '<strong>Încarcă Dosare / Fișiere (Max 10 GB)</strong> — '
      + (canUp ? '<span style="color:#51cf66">Ai drept de ÎNCĂRCARE</span>' : '<span style="color:#ff8787">Fără drept de încărcare</span> <button id="reqVaultBtn" class="btn-w btn-xs" type="button">🙋 Cere aprobare Admin / Moderator</button>')
      + '<div class="row" style="margin-top:6px;flex-wrap:wrap">'
      + '<input id="vFilesInput" type="file" multiple ' + (canUp ? '' : 'disabled') + ' style="flex:1;min-width:170px" />'
      + '<input id="vFolderInput" type="file" webkitdirectory directory multiple ' + (canUp ? '' : 'disabled') + ' style="flex:1;min-width:170px" />'
      + '<button id="vUploadBtn" class="btn-ok" ' + (canUp ? '' : 'disabled') + ' type="button">⬆️ Urcă (Max 10GB)</button>'
      + '</div><div id="vStatus" class="hint"></div>';
    container.appendChild(upBox);

    const reqVaultBtn = upBox.querySelector('#reqVaultBtn');
    if(reqVaultBtn){
      reqVaultBtn.onclick = () => send('request_access', {reqType: 'vault_10gb', note: 'Solicit aprobare Dosare/Fișiere 10GB'});
    }
    upBox.querySelector('#vUploadBtn').onclick = async () => {
      const f1 = Array.from(upBox.querySelector('#vFilesInput').files || []);
      const f2 = Array.from(upBox.querySelector('#vFolderInput').files || []);
      const all = [...f1, ...f2];
      if(all.length === 0) return;
      const totalB = all.reduce((a, b) => a + b.size, 0);
      if(totalB > 10 * 1024 * 1024 * 1024){ showAlert('Limita este 10 GB.'); return; }
      const fd = new FormData();
      all.forEach(f => fd.append('files', f, f.webkitRelativePath || f.name));
      const resp = await fetch('/api/vault/upload', {
        method: 'POST',
        headers: {'X-Sender': me ? me.username : '', 'X-Staff-Secret': lastSecretUsed},
        body: fd
      });
      const res = await resp.json();
      upBox.querySelector('#vStatus').textContent = res.ok ? ('Încărcat: ' + res.count + ' elemente (' + fmtSize(res.sizeBytes) + ')') : (res.error || 'Eroare');
    };

    const listTitle = document.createElement('h4');
    listTitle.textContent = 'Conținut Dosare / Fișiere (10 GB) — ' + (canDown ? 'Descărcare activă' : 'Descărcare restricționată');
    container.appendChild(listTitle);

    const ftbl = document.createElement('table');
    ftbl.innerHTML = '<thead><tr><th>Utilizator</th><th>Element</th><th>Mărime</th><th>Data / Luna / Zi / Ora:Min</th><th>Acțiuni</th></tr></thead><tbody></tbody>';
    const ftb = ftbl.querySelector('tbody');

    (transferHistory || []).filter(x => x.channel === 'vault_10gb').forEach(item => {
      const tr = document.createElement('tr');
      tr.innerHTML = '<td><strong>' + escapeHtml(item.sender) + '</strong></td>'
        + '<td>' + escapeHtml(item.item_name) + '</td>'
        + '<td>' + fmtSize(item.size_bytes) + '</td>'
        + '<td>' + escapeHtml(item.datetime_label) + '</td>';
      const td = document.createElement('td');
      td.style.display = 'flex';
      td.style.gap = '4px';

      if(canDown){
        const dl = document.createElement('a');
        dl.className = 'btn-ok btn-xs';
        dl.style.textDecoration = 'none';
        dl.href = '/api/files/download?id=' + item.id + '&username=' + encodeURIComponent(me ? me.username : '') + '&secret=' + encodeURIComponent(lastSecretUsed);
        dl.textContent = '⬇️ Descarcă';
        td.appendChild(dl);
      }
      if(isAdmin()){
        const delBtn = document.createElement('button');
        delBtn.type = 'button';
        delBtn.className = 'btn-d btn-xs';
        delBtn.textContent = '🗑️ Șterge (✕)';
        delBtn.onclick = () => send('delete_transfer_entry', {id: item.id});
        td.appendChild(delBtn);
      }
      tr.appendChild(td);
      ftb.appendChild(tr);
    });
    container.appendChild(ftbl);

    if(canMod()){
      const permTitle = document.createElement('h4');
      permTitle.textContent = '🔐 Permisiuni Fișiere 10GB & Transfer 10GB (Acordă / Revocă — tot ce e sub Admin)';
      container.appendChild(permTitle);

      const addPermRow = document.createElement('div');
      addPermRow.className = 'row';
      addPermRow.style.flexWrap = 'wrap';
      addPermRow.innerHTML = '<input id="permUserInp" type="text" placeholder="Nume utilizator / moderator..." value="' + escapeHtml(tInput.value || '') + '" style="max-width:200px" />'
        + '<button id="permGrantBoth" class="btn-ok btn-xs" type="button">✅ Acordă Dosare 10GB</button>'
        + '<button id="permRevokeVault" class="btn-d btn-xs" type="button">🚫 Revocă Dosare 10GB</button>'
        + '<button id="permRevokeTr" class="btn-d btn-xs" type="button">🚫 Revocă Transfer 10GB</button>'
        + '<button id="permGrantTr" class="btn-ok btn-xs" type="button">✅ Acordă Transfer 10GB</button>';
      container.appendChild(addPermRow);

      addPermRow.querySelector('#permGrantBoth').onclick = () => {
        const u = addPermRow.querySelector('#permUserInp').value.trim();
        if(!u) return;
        send('set_user_permission', {username: u, canUpload: true, canDownload: true});
      };
      addPermRow.querySelector('#permRevokeVault').onclick = () => {
        const u = addPermRow.querySelector('#permUserInp').value.trim();
        if(!u) return;
        send('set_user_permission', {username: u, canUpload: false, canDownload: false});
      };
      addPermRow.querySelector('#permRevokeTr').onclick = () => {
        const u = addPermRow.querySelector('#permUserInp').value.trim();
        if(!u) return;
        send('set_user_permission', {username: u, canTransferUpload: false, canTransferDownload: false});
      };
      addPermRow.querySelector('#permGrantTr').onclick = () => {
        const u = addPermRow.querySelector('#permUserInp').value.trim();
        if(!u) return;
        send('set_user_permission', {username: u, canTransferUpload: true, canTransferDownload: true});
      };

      const ptbl = document.createElement('table');
      ptbl.innerHTML = '<thead><tr><th>Utilizator</th><th>Dosare Upload</th><th>Dosare Download</th><th>Transfer Upload</th><th>Transfer Download</th></tr></thead><tbody></tbody>';
      const ptb = ptbl.querySelector('tbody');

      (userPermissions || []).forEach(p => {
        const tr = document.createElement('tr');
        tr.innerHTML = '<td><strong>' + escapeHtml(p.username) + '</strong></td>';

        const makeToggleTd = (val, lblYes, lblNo, fieldName) => {
          const td = document.createElement('td');
          const b = document.createElement('button');
          b.type = 'button';
          b.className = (val ? 'btn-ok' : 'btn-d') + ' btn-xs';
          b.textContent = val ? lblYes : lblNo;
          b.onclick = () => {
            const payload = {username: p.username};
            payload[fieldName] = !val;
            send('set_user_permission', payload);
          };
          td.appendChild(b);
          return td;
        };

        tr.append(
          makeToggleTd(p.can_upload, '✅ DA (Revocă)', '🚫 NU (Acordă)', 'canUpload'),
          makeToggleTd(p.can_download, '✅ DA (Revocă)', '🚫 NU (Acordă)', 'canDownload'),
          makeToggleTd(p.can_transfer_upload, '✅ DA (Revocă)', '🚫 NU (Acordă)', 'canTransferUpload'),
          makeToggleTd(p.can_transfer_download, '✅ DA (Revocă)', '🚫 NU (Acordă)', 'canTransferDownload')
        );
        ptb.appendChild(tr);
      });
      container.appendChild(ptbl);
    }
  });
};

document.getElementById('openAdminWinBtn').onclick = () => {
  send('refresh_admin_data', {});
  openModal('🛡️ Panou Admin — Logări, Blocări & Deblocări', (container) => {
    const hLog = document.createElement('h4');
    hLog.textContent = 'Utilizatori conectați — Căutare rapidă după toate criteriile';
    container.appendChild(hLog);

    const fBar = document.createElement('div');
    fBar.className = 'card-item';
    fBar.style.display = 'grid';
    fBar.style.gridTemplateColumns = 'repeat(auto-fit, minmax(125px, 1fr))';
    fBar.style.gap = '6px';
    fBar.innerHTML = '<input id="fLogName" type="text" placeholder="🔍 Nume..." />'
      + '<input id="fLogIP" type="text" placeholder="🌐 IP (ex: 86.120.)..." />'
      + '<select id="fLogDay"><option value="">📅 Zi: Toate</option><option value="Luni">Luni</option><option value="Marți">Marți</option><option value="Miercuri">Miercuri</option><option value="Joi">Joi</option><option value="Vineri">Vineri</option><option value="Sâmbătă">Sâmbătă</option><option value="Duminică">Duminică</option></select>'
      + '<input id="fLogDate" type="text" placeholder="📆 Data (ex: 18.12)" />'
      + '<input id="fLogTime" type="text" placeholder="⏰ Ora:Min (ex: 22:)" />'
      + '<select id="fLogBan"><option value="">🛡️ Blocare: Toți</option><option value="banned">Doar blocați</option><option value="unbanned">Doar neblocați</option><option value="24 ore">24h / 1 zi</option><option value="72 ore">72h / 3 zile</option><option value="336 ore">14 zile</option><option value="720 ore">30 zile</option><option value="Permanent">Permanent</option></select>'
      + '<button id="fLogReset" class="btn-g btn-xs" type="button">✕ Resetează filtre</button>';
    container.appendChild(fBar);

    const cntInfo = document.createElement('div');
    cntInfo.className = 'hint';
    container.appendChild(cntInfo);

    const tbl = document.createElement('table');
    tbl.innerHTML = '<thead><tr><th>Nume</th><th>IP</th><th>Zi</th><th>Data</th><th>Ora:Min</th><th>Blocare</th></tr></thead><tbody></tbody>';
    const tb = tbl.querySelector('tbody');
    container.appendChild(tbl);

    const getBanInfo = (rec) => {
      const uLow = (rec.username || '').toLowerCase();
      return (activeBans || []).find(b =>
        (b.target_type === 'username' && (b.target_value || '').toLowerCase() === uLow) ||
        (b.target_type === 'ip' && b.target_value === rec.ip)
      ) || null;
    };

    const drawLogs = () => {
      const qName = fBar.querySelector('#fLogName').value.trim().toLowerCase();
      const qIP = fBar.querySelector('#fLogIP').value.trim().toLowerCase();
      const qDay = fBar.querySelector('#fLogDay').value;
      const qDate = fBar.querySelector('#fLogDate').value.trim().toLowerCase();
      const qTime = fBar.querySelector('#fLogTime').value.trim().toLowerCase();
      const qBan = fBar.querySelector('#fLogBan').value;

      const all = loginLogs || [];
      const filtered = all.filter(rec => {
        if(qName && !(rec.username || '').toLowerCase().includes(qName)) return false;
        if(qIP && !(rec.ip || '').toLowerCase().includes(qIP)) return false;
        if(qDay && rec.day_name !== qDay) return false;
        if(qDate && !(rec.date_str || '').toLowerCase().includes(qDate)) return false;
        if(qTime && !(rec.time_str || '').toLowerCase().includes(qTime)) return false;
        if(qBan){
          const bi = getBanInfo(rec);
          if(qBan === 'banned' && !bi) return false;
          if(qBan === 'unbanned' && bi) return false;
          if(qBan !== 'banned' && qBan !== 'unbanned'){
            if(!bi || !(bi.duration_label || '').includes(qBan)) return false;
          }
        }
        return true;
      });

      cntInfo.textContent = 'Afișate ' + filtered.length + ' din ' + all.length + ' logări.';
      tb.innerHTML = '';
      filtered.slice(0, 250).forEach(rec => {
        const bi = getBanInfo(rec);
        const tr = document.createElement('tr');
        tr.innerHTML = '<td><strong>' + escapeHtml(rec.username) + '</strong> <span class="badge r-' + rec.role + '">' + rLabel(rec.role) + '</span>' + (bi ? ' <span class="badge r-admin">BLOCAT: ' + escapeHtml(bi.duration_label) + '</span>' : '') + '</td>'
          + '<td>' + escapeHtml(rec.ip) + '</td>'
          + '<td>' + escapeHtml(rec.day_name) + '</td>'
          + '<td>' + escapeHtml(rec.date_str) + '</td>'
          + '<td>' + escapeHtml(rec.time_str) + '</td>';

        const actTd = document.createElement('td');
        actTd.style.display = 'flex';
        actTd.style.gap = '3px';
        actTd.style.flexWrap = 'wrap';

        [['24h','24h/1z'],['72h','72h/3z'],['336h','336h/14z'],['720h','720h/30z'],['perm','Perm']].forEach(([dKey, dLbl]) => {
          const b = document.createElement('button');
          b.type = 'button';
          b.className = 'btn-d btn-xs';
          b.textContent = dLbl;
          b.onclick = () => {
            send('mod_action', {action:'ban', targetType:'username', username: rec.username, duration: dKey});
            setTimeout(() => { send('refresh_admin_data', {}); setTimeout(drawLogs, 250); }, 300);
          };
          actTd.appendChild(b);
        });

        tr.appendChild(actTd);
        tb.appendChild(tr);
      });
      if(filtered.length === 0){
        tb.innerHTML = '<tr><td colspan="6" class="hint">Nicio logare nu corespunde filtrelor selectate.</td></tr>';
      }
    };

    fBar.querySelectorAll('input,select').forEach(el => {
      el.addEventListener('input', drawLogs);
      el.addEventListener('change', drawLogs);
    });
    fBar.querySelector('#fLogReset').onclick = () => {
      fBar.querySelectorAll('input').forEach(i => i.value = '');
      fBar.querySelectorAll('select').forEach(s => s.value = '');
      drawLogs();
    };
    drawLogs();

    const hBan = document.createElement('h4');
    hBan.textContent = 'Persoane / IP-uri blocate — Deblocare';
    hBan.style.marginTop = '12px';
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

function openBadInventory(focusUser, sinceMs){
  send('refresh_admin_data', {});
  openModal('🚨 Inventar Cuvinte Interzise & Conversații', (container) => {
    const info = document.createElement('p');
    info.className = 'hint';
    info.textContent = 'Conversațiile fără cuvinte interzise se șterg la încheierea zilei, iar cele cu cuvinte interzise se păstrează 30 de zile.';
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
    convBox.style.marginTop = '10px';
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


function renderLeaderboardModalContent(container){
  if(!leaderboardData){
    container.innerHTML = '<p class="hint">Se încarcă clasamentele...</p>';
    return;
  }
  const d = leaderboardData;
  const canDelTop = !!(me && (isAdmin() || me.role === 'moderator'));

  const retNote = document.createElement('div');
  retNote.className = 'hint';
  retNote.style.marginBottom = '6px';
  retNote.textContent = 'ℹ️ Topurile mai vechi de 3 luni se șterg automat. Ștergere manuală: Adminii după 2 săptămâni (14 zile), Moderatorii după 1 lună (30 zile).';
  container.appendChild(retNote);

  if(canDelTop){
    const minDays = isAdmin() ? 14 : 30;
    const modBar = document.createElement('div');
    modBar.className = 'row';
    modBar.style.flexWrap = 'wrap';
    modBar.style.marginBottom = '10px';
    modBar.innerHTML = '<button id="delAllTopBtn" class="btn-d btn-xs" type="button">🧹 Șterge Topurile Eligibile (&gt;' + minDays + ' zile)</button>';
    modBar.querySelector('#delAllTopBtn').onclick = () => {
      if(confirm('Ștergi manual toate topurile mai vechi de ' + minDays + ' zile?')) send('clear_top_week', {weekKey: 'all'});
    };
    container.appendChild(modBar);
  }

  const makeListCard = (title, items, weekKey) => {
    const card = document.createElement('div');
    card.className = 'lb-card';
    card.innerHTML = '<h4>' + escapeHtml(title) + '</h4>';
    if(!items || items.length === 0){
      card.innerHTML += '<div class="hint">Încă nu sunt date înregistrate.</div>';
      return card;
    }
    const tbl = document.createElement('table');
    tbl.innerHTML = '<thead><tr><th>#</th><th>Utilizator</th><th>Scor</th>' + (canDelTop ? '<th>Șterge</th>' : '') + '</tr></thead><tbody></tbody>';
    const tb = tbl.querySelector('tbody');
    items.forEach(it => {
      const tr = document.createElement('tr');
      const medal = it.rank === 1 ? '👑 ' : it.rank === 2 ? '🥈 ' : it.rank === 3 ? '🥉 ' : '';
      tr.innerHTML = '<td><strong>' + medal + it.rank + '</strong></td>'
        + '<td><strong>' + escapeHtml(it.username) + '</strong></td>'
        + '<td>' + escapeHtml(it.display) + '</td>';
      if(canDelTop){
        const tdDel = document.createElement('td');
        const db = document.createElement('button');
        db.type = 'button';
        db.className = 'btn-d btn-xs';
        db.textContent = '🗑️';
        db.title = 'Șterge manual acest utilizator din top';
        db.onclick = () => send('delete_top_entry', {weekKey: weekKey || '', username: it.username});
        tdDel.appendChild(db);
        tr.appendChild(tdDel);
      }
      tb.appendChild(tr);
    });
    card.appendChild(tbl);
    return card;
  };

  // SECȚIUNEA 1: TOP 3 SĂPTĂMÂNA TRECUTĂ (menținut în paralel, cu prioritate)
  const prevSec = document.createElement('div');
  prevSec.innerHTML = '<h3 style="margin:0 0 4px;color:#ffd43b">🏆 Top 3 Săptămâna Trecută (Câștigători cu Prioritate & Distincție)</h3>'
    + '<div class="hint" style="margin-bottom:8px">Perioadă: ' + escapeHtml(d.prev_week_range || '') + '</div>';
  const prevGrid = document.createElement('div');
  prevGrid.className = 'lb-grid';
  prevGrid.append(
    makeListCard('👑 Top 3 General (Săptămâna trecută)', d.prev_top3_overall, d.prev_week_key),
    makeListCard('⏱️ Top 3 Timp pe Chat (Săptămâna trecută)', d.prev_top3_time, d.prev_week_key),
    makeListCard('💬 Top 3 Activitate Mesaje (Săptămâna trecută)', d.prev_top3_messages, d.prev_week_key),
    makeListCard('🎵 Top 3 Melodii & Dedicații (Săptămâna trecută)', d.prev_top3_requests, d.prev_week_key)
  );
  prevSec.appendChild(prevGrid);
  container.appendChild(prevSec);

  // SECȚIUNEA 2: TOP 5 SĂPTĂMÂNAL (Săptămâna în curs — restul vizibil doar pentru Admini și Moderatori)
  const curSec = document.createElement('div');
  curSec.style.marginTop = '14px';
  const scopeNote = d.is_staff
    ? 'Mod Staff (Admin/Moderator): vezi Top 5 + toți ceilalți utilizatori din clasament.'
    : 'Sunt afișați primii 5 utilizatori (restul clasamentului este vizibil doar pentru Admini și Moderatori).';
  curSec.innerHTML = '<h3 style="margin:0 0 4px;color:#ffb38a">📊 Top 5 Săptămânal — Săptămâna în Curs</h3>'
    + '<div class="hint" style="margin-bottom:8px">Perioadă: ' + escapeHtml(d.current_week_range || '') + ' • ' + scopeNote + '</div>';
  const curGrid = document.createElement('div');
  curGrid.className = 'lb-grid';
  curGrid.append(
    makeListCard('⏱️ Cel mai mult timp pe chat', d.current_time, d.current_week_key),
    makeListCard('💬 Cel mai activ pe chat', d.current_messages, d.current_week_key),
    makeListCard('🎵 Cele mai multe melodii & dedicații', d.current_requests, d.current_week_key)
  );
  curSec.appendChild(curGrid);
  container.appendChild(curSec);

  if(Array.isArray(d.history_weeks) && d.history_weeks.length > 0){
    const histSec = document.createElement('div');
    histSec.style.marginTop = '14px';
    histSec.innerHTML = '<h3 style="margin:0 0 4px;color:#a5b0c2">🗂️ Arhivă Topuri Anterioare (ultimele 3 luni)</h3>';
    const histGrid = document.createElement('div');
    histGrid.className = 'lb-grid';
    d.history_weeks.forEach(hw => {
      const card = makeListCard(hw.week_range + ' (' + hw.age_days + ' zile)', hw.entries, hw.week_key);
      if(canDelTop){
        const okDel = (isAdmin() && hw.age_days >= 14) || (me.role === 'moderator' && hw.age_days >= 30);
        const wBtn = document.createElement('button');
        wBtn.type = 'button';
        wBtn.className = (okDel ? 'btn-d' : 'btn-g') + ' btn-xs';
        wBtn.style.marginTop = '6px';
        wBtn.disabled = !okDel;
        wBtn.textContent = okDel ? '🗑️ Șterge această săptămână' : ('🔒 Blocat (' + (me.role==='admin'?'minim 14 zile':'minim 30 zile') + ')');
        wBtn.onclick = () => {
          if(confirm('Ștergi topul din săptămâna ' + hw.week_key + '?')) send('clear_top_week', {weekKey: hw.week_key});
        };
        card.appendChild(wBtn);
      }
      histGrid.appendChild(card);
    });
    histSec.appendChild(histGrid);
    container.appendChild(histSec);
  }
}

document.getElementById('openLeaderboardBtn').onclick = () => {
  send('get_leaderboard', {});
  openModal('🏆 Clasamente Săptămânale — Haimana Radio', (container) => {
    container.id = 'leaderboardModalContainer';
    renderLeaderboardModalContent(container);
  });
};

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
      item.innerHTML = (d.top_rank ? topBadgeHtml(d.top_rank, d.top_label) + ' ' : '')
        + '<strong>🎧 ' + escapeHtml(d.song) + '</strong>'
        + (d.recipient ? ' — pentru <strong>' + escapeHtml(d.recipient) + '</strong>' : '')
        + ' <span class="m-time">(' + escapeHtml(d.sender) + ' • ' + fTime(d.created_at) + ')</span>'
        + (d.is_read ? ' <span class="ws-pill">✅ Difuzată / Citită' + (d.read_by ? ' de ' + escapeHtml(d.read_by) : '') + '</span>' : '')
        + (d.note ? '<div class="hint">' + escapeHtml(d.note) + '</div>' : '');
      if(canMod() && !d.is_read){
        const rb = document.createElement('button');
        rb.type = 'button'; rb.className = 'btn-ok btn-xs'; rb.style.marginTop = '4px';
        rb.textContent = '✅ Marchează Citită / Difuzată';
        rb.onclick = () => { send('mark_dedication_read', {id: d.id}); setTimeout(() => document.getElementById('openDedicationsBtn').click(), 250); };
        item.appendChild(rb);
      }
      list.appendChild(item);
    });
    container.appendChild(list);
  });
};

document.getElementById('openPrefsBtn').onclick = () => {
  send('refresh_admin_data', {});
  openModal('⭐ Preferințe & Piese Cerute de Ascultători', (container) => {
    const bar = document.createElement('div');
    bar.className = 'row'; bar.style.flexWrap = 'wrap';
    bar.innerHTML = '<button id="prOpenWinBtn" class="btn-p btn-xs" type="button">🪟 Deschide Fereastră Separată (Preferințe & Cereri)</button>'
      + '<a href="/api/music-prefs/csv?kind=prefs" class="btn-ok btn-xs" style="text-decoration:none">📥 Export CSV</a>'
      + '<button id="prSaveNowBtn" class="btn-w btn-xs" type="button">💾 Salvează acum în dosar</button>';
    bar.querySelector('#prOpenWinBtn').onclick = () => window.open('/preferences-window', '_blank');
    bar.querySelector('#prSaveNowBtn').onclick = async () => {
      const r = await fetch('/api/music-prefs/export-now', {method:'POST'});
      const j = await r.json();
      showAlert(j.ok ? ('💾 Salvat în dosarul „melodii votate si preferinte”!') : (j.error || 'Eroare'));
    };
    container.appendChild(bar);
    if(!preferences || preferences.length === 0){
      const p = document.createElement('p'); p.className='hint'; p.textContent='Nu există preferințe înregistrate încă.';
      container.appendChild(p);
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
    const keyText = (isFounder() && item.secret) ? escapeHtml(item.secret) : '•••••••• (ascunsă)';
    row.innerHTML = '<div><strong>' + escapeHtml(item.label) + '</strong> (' + rLabel(item.role) + ')<div class="hint">Cheie: ' + keyText + '</div></div>';
    if(item.role !== 'admin' || canManageAdmins()){
      const del = document.createElement('button');
      del.type = 'button';
      del.className = 'btn-d btn-xs';
      del.textContent = '✕';
      del.onclick = () => send('remove_staff_key', {id: item.id});
      row.appendChild(del);
    }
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
const bgFolderInput = document.getElementById('bgFolderInput');

async function postBgJson(url, body){
  try{
    const resp = await fetch(url, {
      method: 'POST',
      headers: {'Content-Type': 'application/json', 'X-Admin-Secret': lastSecretUsed},
      body: JSON.stringify(body || {})
    });
    const res = await resp.json();
    if(res.state) applyBgState(res.state);
    return res;
  } catch(_){
    showAlert('Eroare de rețea la actualizarea fundalului.');
    return {ok:false};
  }
}

async function uploadBgFiles(fileList){
  const files = Array.from(fileList || []);
  if(files.length === 0) return;
  const fd = new FormData();
  let count = 0;
  for(const f of files){
    if(f.size > 20 * 1024 * 1024) continue;
    fd.append('images', f, f.name);
    count++;
  }
  if(count === 0){ showAlert('Fișierele depășesc limita de 20 MB.'); return; }
  showAlert('⏳ Se încarcă ' + count + ' imagini...');
  try{
    const resp = await fetch('/api/bg/upload', {method:'POST', headers:{'X-Admin-Secret': lastSecretUsed}, body:fd});
    const res = await resp.json();
    if(res.ok){
      if(res.state) applyBgState(res.state);
      showAlert('🖼️ Încărcate ' + res.added + ' imagini în lista de fundal.');
    } else {
      showAlert(res.error || 'Eroare la încărcare.');
    }
  } catch(_){ showAlert('Eroare de rețea la încărcarea imaginilor.'); }
}

bgFileInput.onchange = () => { uploadBgFiles(bgFileInput.files); bgFileInput.value = ''; };
bgFolderInput.onchange = () => { uploadBgFiles(bgFolderInput.files); bgFolderInput.value = ''; };

document.getElementById('bgNextBtn').onclick = () => postBgJson('/api/bg/next', {});
document.getElementById('bgOnTrackBtn').onclick = () => postBgJson('/api/bg/settings', {onTrack: !bgState.onTrack});
document.getElementById('bgFitBtn').onclick = () => postBgJson('/api/bg/settings', {fit: bgState.fit === 'contain' ? 'cover' : 'contain'});
document.getElementById('bgFadeBtn').onclick = () => postBgJson('/api/bg/settings', {fade: !bgState.fade});

let bgOpDebounce = null;
document.getElementById('bgOpacitySlider').oninput = (e) => {
  const v = Number(e.target.value) || 0;
  document.getElementById('bgOpacityVal').textContent = v + '%';
  if(bgWrap) bgWrap.style.opacity = String(v / 100);
  clearTimeout(bgOpDebounce);
  bgOpDebounce = setTimeout(() => postBgJson('/api/bg/settings', {opacity: v}), 180);
};

function renderBgListModalContent(container){
  container.innerHTML = '';
  const imgs = bgState.images || [];
  const bar = document.createElement('div');
  bar.className = 'card-item';
  bar.style.display = 'flex'; bar.style.flexWrap = 'wrap'; bar.style.gap = '6px'; bar.style.alignItems = 'center';

  const bAdd = document.createElement('button'); bAdd.type='button'; bAdd.className='btn-ok btn-xs'; bAdd.textContent='+Poze';
  bAdd.onclick = () => bgFileInput.click();
  const bDir = document.createElement('button'); bDir.type='button'; bDir.className='btn-v btn-xs'; bDir.textContent='+Dosar';
  bDir.onclick = () => bgFolderInput.click();
  const bScan = document.createElement('button'); bScan.type='button'; bScan.className='btn-b btn-xs'; bScan.textContent='🔄 Scanează backgrounds/';
  bScan.onclick = async () => {
    const r = await postBgJson('/api/bg/scan', {});
    if(r.ok) showAlert('🔄 Scanare gata: +' + (r.added || 0) + ' imagini din folderul backgrounds/.');
  };
  const bOrd = document.createElement('button'); bOrd.type='button'; bOrd.className=(bgState.random?'btn-w':'btn-ok')+' btn-xs';
  bOrd.textContent = bgState.random ? '🔀 Pe sărite' : '🔁 La rând';
  bOrd.onclick = () => postBgJson('/api/bg/settings', {random: !bgState.random});

  const sel = document.createElement('select');
  sel.style.width = '115px'; sel.style.padding = '4px 8px'; sel.style.fontSize = '.74rem';
  const opts = [[0,'Timer: OFF'],[15,'15 min'],[30,'30 min'],[45,'45 min'],[60,'1 oră'],[90,'1.5 ore'],[120,'2 ore'],[180,'3 ore'],[240,'4 ore'],[300,'5 ore'],[360,'6 ore']];
  opts.forEach(([val, lbl]) => {
    const o = document.createElement('option'); o.value = String(val); o.textContent = lbl;
    if(Number(bgState.intervalMin || 0) === val) o.selected = true;
    sel.appendChild(o);
  });
  sel.onchange = () => postBgJson('/api/bg/settings', {intervalMin: Number(sel.value) || 0});

  const cd = document.createElement('span');
  cd.id = 'bgModalCountdown';
  cd.className = 'hint';
  cd.style.margin = '0 4px';
  cd.style.color = '#ffd43b';
  cd.textContent = (bgState.intervalMin > 0 && imgs.length > 1) ? ('⏱️ ' + fmtBgTime(bgState.remainingSec)) : '';

  const bDef = document.createElement('button'); bDef.type='button'; bDef.className='btn-g btn-xs'; bDef.textContent='↺ Implicit';
  bDef.onclick = () => postBgJson('/api/bg/select', {id: 0});
  const bClr = document.createElement('button'); bClr.type='button'; bClr.className='btn-d btn-xs'; bClr.textContent='🗑️ Golește';
  bClr.onclick = () => { if(confirm('Ștergi toate pozele din lista de fundal?')) postBgJson('/api/bg/clear', {}); };

  bar.append(bAdd, bDir, bScan, bOrd, sel, cd, bDef, bClr);
  container.appendChild(bar);

  const info = document.createElement('div');
  info.className = 'hint';
  info.textContent = 'Formate suportate: JPG, JPEG, JPE, JFIF, PNG, BMP, DIB, ICO (fixe) • GIF, WebP animat, APNG, AVIF animat (animate). Pozele se salvează în folderul backgrounds/ lângă .exe.';
  container.appendChild(info);

  if(imgs.length === 0){
    const empty = document.createElement('div');
    empty.className = 'card-item hint';
    empty.textContent = 'Nu există poze încărcate. Apasă +Poze, +Dosar sau copiază imagini în folderul backgrounds/ și apasă Scanează.';
    container.appendChild(empty);
    return;
  }

  const tbl = document.createElement('table');
  tbl.innerHTML = '<thead><tr><th style="width:42px">#</th><th>Nume imagine</th><th style="width:65px">Tip</th><th style="width:110px">Acțiuni</th></tr></thead><tbody></tbody>';
  const tb = tbl.querySelector('tbody');
  imgs.forEach((it, idx) => {
    const isAct = bgState.hasCustomBg && it.id === bgState.currentId;
    const tr = document.createElement('tr');
    if(isAct) tr.style.background = 'rgba(0,200,255,0.18)';
    tr.innerHTML = '<td><strong>' + String(idx+1).padStart(2,'0') + '</strong></td>'
      + '<td>' + (isAct ? '🟢 ' : '') + '<strong>' + escapeHtml(it.title) + '</strong></td>'
      + '<td><span class="badge r-user">' + escapeHtml(it.ext) + '</span></td>';
    const td = document.createElement('td');
    td.style.display = 'flex'; td.style.gap = '4px';
    const bShow = document.createElement('button'); bShow.type='button'; bShow.className='btn-b btn-xs'; bShow.textContent='▶';
    bShow.title = 'Afișează acum';
    bShow.onclick = () => postBgJson('/api/bg/select', {id: it.id});
    const bDel = document.createElement('button'); bDel.type='button'; bDel.className='btn-d btn-xs'; bDel.textContent='✕';
    bDel.title = 'Șterge';
    bDel.onclick = () => postBgJson('/api/bg/delete', {id: it.id});
    td.append(bShow, bDel);
    tr.appendChild(td);
    tb.appendChild(tr);
  });
  container.appendChild(tbl);
}

document.getElementById('bgListBtn').onclick = () => {
  openModal('🖼️ Listă Poze & GIF-uri Fundal Chat', (container) => {
    container.id = 'bgListModalBody';
    renderBgListModalContent(container);
  });
};

const avatarFileInput = document.getElementById('avatarFileInput');
const triggerAvatarPick = () => { if(avatarFileInput) avatarFileInput.click(); };
document.getElementById('openAvatarBtn').onclick = triggerAvatarPick;
document.getElementById('mBtnAvatar').onclick = () => { mobMenuPop.classList.add('hidden'); triggerAvatarPick(); };
avatarFileInput.onchange = async () => {
  const f = avatarFileInput.files && avatarFileInput.files[0];
  if(!f || !me) return;
  if(f.size > 10 * 1024 * 1024){ showAlert('Poza de profil trebuie să aibă maxim 10 MB.'); avatarFileInput.value = ''; return; }
  const fd = new FormData();
  fd.append('avatar', f);
  fd.append('sender', me.username);
  try{
    const resp = await fetch('/api/avatar/upload', {method:'POST', headers:{'X-Sender': encodeURIComponent(me.username)}, body:fd});
    const res = await resp.json();
    if(res.ok){
      avatarCacheBust[me.username.toLowerCase()] = res.ts || Date.now();
      showAlert('🖼️ Poza de profil (avatar) a fost actualizată!');
    } else {
      showAlert(res.error || 'Eroare la încărcarea avatarului.');
    }
  } catch(_){ showAlert('Eroare de rețea la încărcarea avatarului.'); }
  avatarFileInput.value = '';
};

document.getElementById('grantListenerBtn').onclick = () => {
  const u = tInput.value.trim();
  if(!u) return;
  send('set_listener_role', {username: u, grant: true});
};
document.getElementById('revokeListenerBtn').onclick = () => {
  const u = tInput.value.trim();
  if(!u) return;
  send('set_listener_role', {username: u, grant: false});
};
document.getElementById('grantAdmMgrBtn').onclick = () => {
  const u = tInput.value.trim();
  if(!u){ showAlert('Scrie sau selectează numele Adminului/Moderatorului în câmpul Țintă.'); return; }
  send('set_admin_manager', {username: u, grant: true});
};
document.getElementById('revokeAdmMgrBtn').onclick = () => {
  const u = tInput.value.trim();
  if(!u){ showAlert('Scrie sau selectează numele în câmpul Țintă.'); return; }
  send('set_admin_manager', {username: u, grant: false});
};

function openFounderStorageModal(){
  openModal('👑 Administrare Spațiu pe Disc (Fondator)', (container) => {
    const info = document.createElement('div');
    info.className = 'disk-bar';
    info.innerHTML = '<span>💾 <strong>Transfer 10GB:</strong> ' + fmtSize(diskUsage.transferBytes) + ' • <strong>Dosare 10GB:</strong> ' + fmtSize(diskUsage.vaultBytes) + ' • <strong>TOTAL:</strong> ' + fmtSize(diskUsage.totalBytes) + '</span>';
    container.appendChild(info);

    const bulk = document.createElement('div');
    bulk.className = 'row';
    bulk.style.flexWrap = 'wrap';
    bulk.innerHTML = '<button id="fPurgeTr" class="btn-d btn-xs" type="button">🗑️ Șterge TOATE din Transfer 10GB</button>'
      + '<button id="fPurgeV" class="btn-d btn-xs" type="button">🗑️ Șterge TOATE din Dosare 10GB</button>'
      + '<button id="fPurgeAll" class="btn-d btn-xs" type="button">🧹 Șterge TOT Spațiul de Stocare</button>';
    bulk.querySelector('#fPurgeTr').onclick = () => { if(confirm('Ștergi toate fișierele din Transfer 10GB de pe disc?')){ send('founder_purge_storage', {channel:'transfer_10gb'}); setTimeout(openFounderStorageModal, 350); } };
    bulk.querySelector('#fPurgeV').onclick = () => { if(confirm('Ștergi toate fișierele din Dosare 10GB de pe disc?')){ send('founder_purge_storage', {channel:'vault_10gb'}); setTimeout(openFounderStorageModal, 350); } };
    bulk.querySelector('#fPurgeAll').onclick = () => { if(confirm('Ștergi TOATE fișierele încărcate (Transfer + Dosare) de pe disc?')){ send('founder_purge_storage', {channel:'all'}); setTimeout(openFounderStorageModal, 350); } };
    container.appendChild(bulk);

    const tbl = document.createElement('table');
    tbl.innerHTML = '<thead><tr><th>Canal</th><th>Utilizator</th><th>Fișier</th><th>Mărime</th><th>Data</th><th>Șterge</th></tr></thead><tbody></tbody>';
    const tb = tbl.querySelector('tbody');
    (transferHistory || []).forEach(item => {
      const tr = document.createElement('tr');
      const chLbl = item.channel === 'vault_10gb' ? 'Dosare 10GB' : 'Transfer 10GB';
      tr.innerHTML = '<td>' + chLbl + '</td><td><strong>' + escapeHtml(item.sender) + '</strong></td><td>' + escapeHtml(item.item_name) + '</td><td>' + fmtSize(item.size_bytes) + '</td><td>' + escapeHtml(item.datetime_label) + '</td>';
      const td = document.createElement('td');
      const db = document.createElement('button');
      db.type = 'button';
      db.className = 'btn-d btn-xs';
      db.textContent = '🗑️ Șterge';
      db.onclick = () => { send('delete_transfer_entry', {id: item.id}); setTimeout(openFounderStorageModal, 300); };
      td.appendChild(db);
      tr.appendChild(td);
      tb.appendChild(tr);
    });
    if((transferHistory || []).length === 0){
      tb.innerHTML = '<tr><td colspan="6" class="hint">Nu există fișiere pe disc.</td></tr>';
    }
    container.appendChild(tbl);
  });
}

function handleWSMessage(ev){
  const pkt = JSON.parse(ev.data);
  if(pkt.type === 'auth_error'){ lErr.textContent = pkt.data.message; showAlert(pkt.data.message); }
  if(pkt.type === 'kicked'){ localStorage.removeItem('haimana_session'); alert('Deconectat: ' + pkt.data.reason); me = null; location.reload(); }

  if(pkt.type === 'history'){
    me = pkt.data.me;
    rooms = pkt.data.rooms || [];
    currentRoomId = pkt.data.currentRoomId || 1;
    songHistory = pkt.data.songHistory || [];
    dedications = pkt.data.dedications || [];
    if(pkt.data.leaderboard) leaderboardData = pkt.data.leaderboard;
    if(pkt.data.staffDirectory) staffDirectory = pkt.data.staffDirectory;
    if(pkt.data.reviews) reviewsList = pkt.data.reviews;
    if(pkt.data.songVotes){ songVotes = pkt.data.songVotes; renderSongVotes(); }
    if(pkt.data.topSongs) topSongsList = pkt.data.topSongs;
    activePoll = pkt.data.activePoll || null; renderPollBanner();
    if(pkt.data.schedule) radioSchedule = pkt.data.schedule;
    djOnAir = pkt.data.djOnAir || ''; renderDJOnAir();
    antiLinkOn = !!pkt.data.antiLink;
    antiCapsOn = !!pkt.data.antiCaps;
    roomLocked = !!pkt.data.roomLocked;
    syncFilterButtons();
    activeTrivia = pkt.data.activeTrivia || null; renderTriviaBanner();
    if(pkt.data.ignoredUsers) ignoredUsers = pkt.data.ignoredUsers;
    if(pkt.data.myStatus) myStatusText = pkt.data.myStatus;
    if(pkt.data.radioBots) radioBots = pkt.data.radioBots;
    const fTools = document.getElementById('founderToolsRow');
    if(fTools) fTools.classList.toggle('hidden', !isFounder());
    if(typeof pkt.data.voiceEnabled === 'boolean') voiceEnabled = pkt.data.voiceEnabled;
    antiRaidUntil = pkt.data.antiRaidUntil || 0;
    syncExtraStaffButtons();
    activeGiveaway = pkt.data.activeGiveaway || null; renderGiveawayBanner();
    if(pkt.data.staffMacros) staffMacros = pkt.data.staffMacros;
    if(pkt.data.staffContacts) staffContacts = pkt.data.staffContacts;
    if(pkt.data.userReports) userReports = pkt.data.userReports;
    customLinks = pkt.data.customLinks || [];
    symbols = pkt.data.symbols || [];
    badWords = pkt.data.badWords || [];
    badWordHits = pkt.data.badWordHits || [];
    transferHistory = pkt.data.transferHistory || [];
    if(pkt.data.diskUsage) diskUsage = pkt.data.diskUsage;
    if(pkt.data.myVaultPerms) myVaultPerms = pkt.data.myVaultPerms;
    if(pkt.data.preferences) preferences = pkt.data.preferences;
    if(pkt.data.bans) activeBans = pkt.data.bans;
    if(pkt.data.mutes){ activeMutes = pkt.data.mutes; renderActiveMutes(); }
    if(pkt.data.myMute && pkt.data.myMute.muted){ myMuteExpiresAt = pkt.data.myMute.expiresAt || 0; updateMuteBanner(); }
    if(pkt.data.userPermissions) userPermissions = pkt.data.userPermissions;
    if(pkt.data.accessRequests){ accessRequests = pkt.data.accessRequests; renderStaffReqPill(); }
    if(pkt.data.accessRequests){ accessRequests = pkt.data.accessRequests; renderStaffReqPill(); }
    if(pkt.data.loginLogs) loginLogs = pkt.data.loginLogs;
    if(pkt.data.autoTrackSec) autoTrackSec = pkt.data.autoTrackSec;
    if(pkt.data.autoTrackFile && !document.getElementById('tracksPathInput').value){
      document.getElementById('tracksPathInput').value = pkt.data.autoTrackFile;
    }
    document.getElementById('autoSecVal').textContent = autoTrackSec;

    loginBox.classList.add('hidden');
    chatBox.classList.remove('hidden');
    if(!audioEl.src){
      loadStreamCandidate(streamIdx, false);
    }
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

    if(pkt.data.bgState) applyBgState(pkt.data.bgState);
    else if(typeof pkt.data.hasCustomBg === 'boolean') applyBackground(pkt.data.hasCustomBg);
    document.getElementById('slowInput').value = pkt.data.slowModeSeconds;

    if(canMod()){
      bStaff.classList.remove('hidden');
      document.getElementById('openTransferBtn').classList.remove('hidden');
      document.getElementById('openVaultBtn').classList.remove('hidden');
      document.getElementById('staffNowPlayBox').classList.remove('hidden');
      document.getElementById('openBadInvBtn').classList.remove('hidden');
      document.getElementById('openPrefsBtn').classList.remove('hidden');
      document.getElementById('autoTrackAdminBox').classList.remove('hidden');
      renderBadWordsUI();
    }
    if(isAdmin()){
      admBox.classList.remove('hidden');
      document.getElementById('autoTrackAdminBox').classList.remove('hidden');
      document.getElementById('openAdminWinBtn').classList.remove('hidden');
      document.getElementById('openAuditPageBtn').classList.remove('hidden');
      document.getElementById('openMultiIPBtn').classList.remove('hidden');
      if(isFounder()) document.getElementById('openFounderIPBtn').classList.remove('hidden');
      document.getElementById('openTrafficBtn').classList.remove('hidden');
      document.getElementById('adminRoomCreator').classList.remove('hidden');
      document.querySelectorAll('.admin-only-dur').forEach(el => el.classList.remove('hidden'));
      renderStaffKeys(pkt.data.staffKeys);
    } else {
      document.querySelectorAll('.admin-only-dur').forEach(el => el.classList.add('hidden'));
    }

    if(pkt.data.staffKeys) renderStaffKeys(pkt.data.staffKeys);
    if(pkt.data.adminManagers){ adminManagers = pkt.data.adminManagers; renderAdminManagers(); }
    syncStaffKeysVisibility();
    renderCustomLinks();
    renderSymbols();
    renderRooms();
    syncMobileMenuVisibility();
    if(isMobileLayout()){
      closeAllDrawers();
    }
    msgs.innerHTML = '';
    (pkt.data.messages || []).forEach(m => addEl(renderMsg(m)));
    flushPendingQueue();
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
      roomLocked = !!pkt.data.roomLocked;
      syncFilterButtons();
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
      addEl(renderMsg(pkt.data, true));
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
    if(pkt.data.songVotes){ songVotes = pkt.data.songVotes; renderSongVotes(); }
  }
  if(pkt.type === 'song_votes_update'){
    if(pkt.data.songVotes){ songVotes = pkt.data.songVotes; renderSongVotes(); }
    if(pkt.data.topSongs) topSongsList = pkt.data.topSongs;
  }
  if(pkt.type === 'poll_update'){ activePoll = pkt.data || null; renderPollBanner(); }
  if(pkt.type === 'dj_on_air_update'){ djOnAir = (pkt.data && pkt.data.djOnAir) || ''; renderDJOnAir(); const sc = document.getElementById('scheduleModalBody'); if(sc && !modalBackdrop.classList.contains('hidden')) renderScheduleContent(sc); }
  if(pkt.type === 'schedule_update'){ radioSchedule = pkt.data || []; const sc = document.getElementById('scheduleModalBody'); if(sc && !modalBackdrop.classList.contains('hidden')) renderScheduleContent(sc); }
  if(pkt.type === 'radio_bots_update'){ radioBots = pkt.data || []; const bc = document.getElementById('botsModalBody'); if(bc && !modalBackdrop.classList.contains('hidden')) renderRadioBotsContent(bc); }
  if(pkt.type === 'filters_update'){ antiLinkOn = !!pkt.data.antiLink; antiCapsOn = !!pkt.data.antiCaps; syncFilterButtons(); }
  if(pkt.type === 'lockdown_update'){ if(Number(pkt.data.roomId) === Number(currentRoomId)){ roomLocked = !!pkt.data.locked; syncFilterButtons(); } }
  if(pkt.type === 'trivia_update'){ activeTrivia = pkt.data || null; renderTriviaBanner(); }
  if(pkt.type === 'voice_enabled_update'){ voiceEnabled = !!(pkt.data && pkt.data.voiceEnabled); syncExtraStaffButtons(); }
  if(pkt.type === 'anti_raid_update'){ antiRaidUntil = (pkt.data && pkt.data.antiRaidUntil) || 0; syncExtraStaffButtons(); }
  if(pkt.type === 'giveaway_update'){ activeGiveaway = pkt.data || null; renderGiveawayBanner(); }
  if(pkt.type === 'macros_update'){ staffMacros = pkt.data || []; const mc = document.getElementById('macrosModalBody'); if(mc && !modalBackdrop.classList.contains('hidden')) renderMacrosContent(mc); }
  if(pkt.type === 'dedication_read_alert'){
    showAlert('🔔🎵 Dedicația ta („' + (pkt.data.song || '') + '”) tocmai a fost CITITĂ / DIFUZATĂ pe post de ' + (pkt.data.readBy || 'DJ') + '!');
    playBeep();
  }
  if(pkt.type === 'reactions_update'){
    const el = msgs.querySelector('[data-id="' + pkt.data.messageId + '"] .react-bar');
    if(el) renderReactionsInto(el, pkt.data.messageId, pkt.data.reactions || {});
  }
  if(pkt.type === 'user_profile_data'){ renderUserProfileContent(pkt.data); }
  if(pkt.type === 'ignored_users_update'){ ignoredUsers = pkt.data || []; }
  if(pkt.type === 'pm_history'){
    if(pkt.data && pkt.data.withUser){
      pmMessagesMap[pkt.data.withUser.toLowerCase()] = pkt.data.messages || [];
      if(activePMUser.toLowerCase() === pkt.data.withUser.toLowerCase()) renderPMList(pkt.data.withUser);
    }
  }
  if(pkt.type === 'pm_message'){
    const m = pkt.data;
    if(m && me){
      const other = (m.sender.toLowerCase() === me.username.toLowerCase()) ? m.recipient : m.sender;
      const k = other.toLowerCase();
      if(!pmMessagesMap[k]) pmMessagesMap[k] = [];
      pmMessagesMap[k].push(m);
      if(!modalBackdrop.classList.contains('hidden') && activePMUser.toLowerCase() === k){
        renderPMList(other);
      } else if(m.sender.toLowerCase() !== me.username.toLowerCase()){
        showAlert('💬 Mesaj privat de la ' + m.sender + ': ' + m.text + ' (deschide Mini-Profilul lui 🪪 pentru a răspunde)');
        playBeep();
      }
    }
  }

  if(pkt.type === 'auto_track_config'){
    if(pkt.data.interval){
      autoTrackSec = pkt.data.interval;
      document.getElementById('autoSecVal').textContent = autoTrackSec;
    }
    if(pkt.data.filePath && !document.getElementById('tracksPathInput').value){
      document.getElementById('tracksPathInput').value = pkt.data.filePath;
    }
  }

  if(pkt.type === 'symbols_update'){
    symbols = pkt.data || [];
    renderSymbols();
  }

  if(pkt.type === 'custom_links_update'){
    customLinks = pkt.data || [];
    renderCustomLinks();
  }

  if(pkt.type === 'admin_transfer_notice'){
    if(pkt.data.transferHistory) transferHistory = pkt.data.transferHistory;
    showAlert('📦 TRANSFER NOU: ' + pkt.data.sender + ' a trimis "' + pkt.data.itemName + '" (' + fmtSize(pkt.data.sizeBytes) + ') — ' + pkt.data.datetimeLabel);
    playBeep();
  }

  if(pkt.type === 'transfer_history_update'){
    transferHistory = pkt.data || [];
  }
  if(pkt.type === 'disk_usage_update'){
    if(pkt.data) diskUsage = pkt.data;
  }
  if(pkt.type === 'avatar_update'){
    if(pkt.data && pkt.data.username){
      avatarCacheBust[String(pkt.data.username).toLowerCase()] = pkt.data.ts || Date.now();
    }
  }
  if(pkt.type === 'role_update'){
    if(me && pkt.data && pkt.data.role){
      me.role = pkt.data.role;
      myBadge.textContent = rLabel(me.role);
      myBadge.className = 'badge r-' + me.role;
    }
  }
  if(pkt.type === 'admin_managers_update'){
    adminManagers = pkt.data || [];
    renderAdminManagers();
  }
  if(pkt.type === 'admin_manager_status'){
    if(me && pkt.data){
      me.can_manage_admins = !!pkt.data.canManageAdmins;
      if(pkt.data.staffKeys) renderStaffKeys(pkt.data.staffKeys);
      syncStaffKeysVisibility();
    }
  }

  if(pkt.type === 'permissions_update'){
    userPermissions = pkt.data || [];
  }
  if(pkt.type === 'access_requests_update'){
    accessRequests = pkt.data || [];
    renderStaffReqPill();
    if(canMod() && accessRequests.length > 0){
      playBeep();
    }
  }
  if(pkt.type === 'staff_directory_update'){
    staffDirectory = pkt.data || [];
    const c = document.getElementById('staffDirModalBody');
    if(c && !modalBackdrop.classList.contains('hidden')) renderStaffDirContent(c);
  }
  if(pkt.type === 'staff_contacts_update'){
    staffContacts = pkt.data || [];
    renderStaffReqPill();
    if(canMod() && staffContacts.length > 0){
      showAlert('📩 Mesaj nou de contact către Staff!');
      playBeep();
    }
  }
  if(pkt.type === 'reports_update'){
    userReports = pkt.data || [];
    renderStaffReqPill();
    if(canMod() && userReports.length > 0){
      showAlert('🚩 Raport nou de la un utilizator!');
      playBeep();
    }
  }
  if(pkt.type === 'reviews_update'){
    reviewsList = pkt.data || [];
    const c = document.getElementById('reviewsModalBody');
    if(c && !modalBackdrop.classList.contains('hidden')) renderReviewsContent(c);
  }

  if(pkt.type === 'my_vault_perms'){
    myVaultPerms = pkt.data || myVaultPerms;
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
  if(pkt.type === 'leaderboard_update'){ leaderboardData = pkt.data; const c = document.getElementById('leaderboardModalContainer'); if(c && !modalBackdrop.classList.contains('hidden')) renderLeaderboardModalContent(c); }
  if(pkt.type === 'preferences_update') preferences = pkt.data || [];
  if(pkt.type === 'bans_update') activeBans = pkt.data || [];
  if(pkt.type === 'mutes_update'){ activeMutes = pkt.data || []; renderActiveMutes(); }
  if(pkt.type === 'mute_status'){ myMuteExpiresAt = pkt.data && pkt.data.muted ? (pkt.data.expiresAt || 0) : 0; updateMuteBanner(); }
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
    if(pkt.data.transferHistory) transferHistory = pkt.data.transferHistory;
    if(pkt.data.userPermissions) userPermissions = pkt.data.userPermissions;
    if(pkt.data.badWords){ badWords = pkt.data.badWords; renderBadWordsUI(); }
  }

  if(pkt.type === 'staff_keys_update') renderStaffKeys(pkt.data);
  if(pkt.type === 'bg_state') applyBgState(pkt.data);
  if(pkt.type === 'bg_update') applyBackground(!!pkt.data.hasCustomBg, true);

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
    const list = pkt.data || [];
    onCnt.textContent = list.length + ' online';
    uList.innerHTML = '';
    list.forEach(u => {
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

      left.appendChild(makeAvatarImg(u.username));
      const ns = document.createElement('span');
      ns.textContent = u.username + (u.bad_count > 0 && canMod() ? ' (' + u.bad_count + ')' : '');
      ns.title = 'Ține apăsat 2 secunde pentru @tag';
      left.appendChild(ns);
      attachLongPressTag(li, u.username);
      if(canMod() && u.has_pending_req){
        const rqBadge = document.createElement('button');
        rqBadge.type = 'button';
        rqBadge.className = 'req-pill';
        rqBadge.style.fontSize = '.62rem';
        rqBadge.style.padding = '1px 6px';
        rqBadge.textContent = '🙋 Solicită';
        rqBadge.onclick = (ev) => {
          ev.stopPropagation();
          tInput.value = u.username;
          document.getElementById('openVaultBtn').click();
        };
        left.appendChild(rqBadge);
      }
      if(u.can_manage_admins){
        const dp = document.createElement('span');
        dp.className = 'delegated-pill';
        dp.textContent = '🔑 Delegat';
        dp.title = 'Delegat de Fondator să administreze Admini';
        left.appendChild(dp);
      }
      if(u.top_rank){
        const tp = document.createElement('span');
        tp.className = 'top-pill top-' + u.top_rank;
        tp.textContent = u.top_rank === 1 ? '👑 #1' : u.top_rank === 2 ? '🥈 #2' : '🥉 #3';
        tp.title = u.top_label || 'Câștigător săptămânal';
        left.appendChild(tp);
      }
      if(u.member_tenure){
        const ten = document.createElement('span');
        ten.className = 'tenure-pill';
        ten.textContent = '📅 ' + u.member_tenure;
        ten.title = 'Vechime pe chat';
        left.appendChild(ten);
      }
      if(u.activity_badge){
        const ab = document.createElement('span');
        ab.className = 'act-pill';
        ab.textContent = u.activity_badge;
        ab.title = 'Insignă săptămânală (' + (u.activity_score || 0) + ' pct activitate)';
        left.appendChild(ab);
      }
      if(u.is_birthday){
        const bd = document.createElement('span');
        bd.textContent = '🎂';
        bd.title = 'Azi este ziua de naștere!';
        left.appendChild(bd);
      }
      if(Array.isArray(u.achievements) && u.achievements.length > 0){
        const sp = document.createElement('span');
        sp.className = 'ach-pill';
        sp.textContent = u.achievements[0];
        sp.title = 'Insigne fidelitate: ' + u.achievements.join(' • ');
        left.appendChild(sp);
      }

      const bg = document.createElement('span');
      bg.className = 'badge r-' + u.role;
      bg.textContent = rLabel(u.role);

      const rightWrap = document.createElement('div');
      rightWrap.style.display = 'flex';
      rightWrap.style.alignItems = 'center';
      rightWrap.style.gap = '4px';
      const uProfBtn = document.createElement('button');
      uProfBtn.type = 'button';
      uProfBtn.className = 'btn-g btn-xs';
      uProfBtn.style.padding = '1px 5px';
      uProfBtn.textContent = '🪪';
      uProfBtn.title = 'Mini-Profil & Mesaj Privat';
      uProfBtn.onclick = (ev) => { ev.stopPropagation(); openUserProfileModal(u.username); };
      const uTagBtn = document.createElement('button');
      uTagBtn.type = 'button';
      uTagBtn.className = 'tag-quick-btn';
      uTagBtn.textContent = '@';
      uTagBtn.title = 'Etichetează pe ' + u.username;
      uTagBtn.onclick = (ev) => { ev.stopPropagation(); insertUserTag(u.username); };
      rightWrap.append(uProfBtn, uTagBtn, bg);
      li.append(left, rightWrap);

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

<!-- ======================== VIDEO LIVE FLOATING WIDGET (CAPITOLUL 5) ======================== -->
<style>
#cvf-box{
  position:fixed;right:14px;bottom:74px;width:400px;min-width:260px;max-width:95vw;
  height:320px;min-height:210px;max-height:88vh;z-index:46;
  background:#0b1120;border:1.5px solid rgba(0,200,255,0.6);border-radius:16px;
  box-shadow:0 18px 50px rgba(0,0,0,0.82);display:none;flex-direction:column;overflow:hidden;resize:both
}
#cvf-box.open{display:flex}
#cvf-head{
  display:flex;align-items:center;justify-content:space-between;gap:6px;padding:7px 11px;
  background:linear-gradient(90deg,#0f172a,#1e1b4b);border-bottom:1px solid rgba(148,163,184,0.25);
  cursor:move;user-select:none;touch-action:none
}
#cvf-dot{width:8px;height:8px;border-radius:50%;background:#64748b;display:inline-block}
#cvf-dot.live{background:#ff2a5f;box-shadow:0 0 8px #ff2a5f}
#cvf-wrap{flex:1 1 auto;min-height:0;background:#000;position:relative;display:flex;align-items:center;justify-content:center}
#cvf-video{width:100%;height:100%;object-fit:contain;background:#000}
#cvf-off{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:6px;background:rgba(2,6,23,0.86);color:#94a3b8;font-size:.78rem;text-align:center;padding:12px}
#cvf-off.hidden{display:none}
#cvf-ctrl{padding:7px 9px;background:#0f172a;border-top:1px solid rgba(148,163,184,0.2);display:flex;flex-direction:column;gap:5px}
.cvf-row{display:flex;flex-wrap:wrap;align-items:center;gap:5px}
.cvf-btn{padding:4px 8px;border-radius:999px;border:1px solid #334155;background:#1e293b;color:#e2e8f0;font-size:.7rem;font-weight:700;cursor:pointer}
.cvf-btn.active{background:linear-gradient(135deg,#0891b2,#2563eb);border-color:#22d3ee;color:#fff}
@media (max-width:600px){
  #cvf-box{left:8px;right:8px;bottom:76px;width:auto;height:290px}
}
</style>

<div id="cvf-box" role="dialog" aria-label="Video Live Haimana Radio">
  <div id="cvf-head">
    <div style="display:flex;align-items:center;gap:6px;font-size:.78rem;font-weight:800">
      <span id="cvf-dot"></span><span>🎬 VIDEO LIVE</span>
      <span id="cvf-st" style="font-size:.66rem;color:#94a3b8">...</span>
    </div>
    <div style="display:flex;gap:4px">
      <button type="button" class="cvf-btn" id="cvf-fs" title="Full Screen">⛶</button>
      <button type="button" class="cvf-btn" id="cvf-close" title="Închide">✕</button>
    </div>
  </div>
  <div id="cvf-wrap">
    <video id="cvf-video" playsinline autoplay muted></video>
    <div id="cvf-off">
      <div style="font-size:1.3rem">📡</div>
      <div id="cvf-off-txt">Nicio cameră activă momentan.</div>
      <button type="button" class="cvf-btn" id="cvf-retry">🔄 Reîncearcă</button>
    </div>
  </div>
  <div id="cvf-ctrl">
    <div class="cvf-row">
      <select id="cvf-slot" style="flex:1;min-width:100px;padding:3px 7px;font-size:.72rem;border-radius:999px"></select>
      <button type="button" class="cvf-btn" id="cvf-mute" title="Mut / Sunet video">🔇</button>
      <input type="range" id="cvf-vol" min="0" max="100" value="85" style="width:68px;padding:0;accent-color:#22d3ee" title="Volum video" />
    </div>
    <div class="cvf-row">
      <button type="button" class="cvf-btn" id="cvf-m-radio">🎵 Doar Radio</button>
      <button type="button" class="cvf-btn" id="cvf-m-cap">🎬 Video + Sunet</button>
      <button type="button" class="cvf-btn active" id="cvf-m-mix">🎬+🎵 Video + Radio</button>
    </div>
  </div>
</div>

<script>
(function(){
  const box = document.getElementById('cvf-box');
  const head = document.getElementById('cvf-head');
  const openBtn = document.getElementById('openChatVideoBtn');
  const closeBtn = document.getElementById('cvf-close');
  const fsBtn = document.getElementById('cvf-fs');
  const retryBtn = document.getElementById('cvf-retry');
  const slotSel = document.getElementById('cvf-slot');
  const vid = document.getElementById('cvf-video');
  const offBox = document.getElementById('cvf-off');
  const offTxt = document.getElementById('cvf-off-txt');
  const dot = document.getElementById('cvf-dot');
  const stTxt = document.getElementById('cvf-st');
  const badge = document.getElementById('chatVideoBadge');
  const muteBtn = document.getElementById('cvf-mute');
  const volSl = document.getElementById('cvf-vol');
  const bRad = document.getElementById('cvf-m-radio');
  const bCap = document.getElementById('cvf-m-cap');
  const bMix = document.getElementById('cvf-m-mix');
  if(!box || !openBtn || !vid) return;

  const VBASE = (location.protocol === 'https:') ? (location.origin + '/video') : 'https://haimanaradio.go.ro/video';
  let hls = null, isOpen = false, slots = [], curSlot = 'cam1', mode = 'mix';

  function updMute(){ muteBtn.textContent = (vid.muted || vid.volume === 0) ? '🔇' : '🔊'; }

  function stopV(){
    if(hls){ try{ hls.destroy(); }catch(_){} hls = null; }
    vid.pause(); vid.removeAttribute('src'); vid.load();
  }

  function playV(id){
    if(!id) return;
    curSlot = id;
    const s = slots.find(x => x.id === id);
    if(!s || !s.live){
      stopV();
      offTxt.textContent = s ? ('Sursa "' + (s.label || s.id) + '" este oprită.') : 'Nicio cameră activă.';
      offBox.classList.remove('hidden');
      return;
    }
    offBox.classList.add('hidden');
    const url = VBASE + '/hls/' + encodeURIComponent(id) + '/stream.m3u8?t=' + Date.now();
    stopV();
    if(window.Hls && Hls.isSupported()){
      hls = new Hls({liveSyncDurationCount: 2, lowLatencyMode: false});
      hls.loadSource(url);
      hls.attachMedia(vid);
      hls.on(Hls.Events.MANIFEST_PARSED, () => vid.play().catch(() => {}));
      hls.on(Hls.Events.ERROR, (_e, d) => {
        if(d && d.fatal){ offTxt.textContent = 'Stream offline sau se încarcă...'; offBox.classList.remove('hidden'); }
      });
    } else if(vid.canPlayType('application/vnd.apple.mpegurl')){
      vid.src = url; vid.play().catch(() => {});
    }
  }

  function setMode(m){
    mode = m;
    bRad.classList.toggle('active', m === 'radio');
    bCap.classList.toggle('active', m === 'cap');
    bMix.classList.toggle('active', m === 'mix');
    if(m === 'radio'){
      vid.muted = true; stopV(); box.classList.remove('open'); isOpen = false;
      if(audioEl){ audioEl.muted = false; }
    } else if(m === 'cap'){
      vid.muted = false; vid.volume = (Number(volSl.value) || 85) / 100;
      if(audioEl) audioEl.muted = true;
      if(isOpen) playV(curSlot);
    } else {
      vid.muted = true;
      if(audioEl){ audioEl.muted = false; }
      if(isOpen) playV(curSlot);
    }
    updMute();
  }

  async function pollV(){
    try{
      const r = await fetch(VBASE + '/api/status?t=' + Date.now(), {cache: 'no-store'});
      if(!r.ok) throw new Error();
      const d = await r.json();
      slots = Array.isArray(d.slots) ? d.slots : [];
      const lc = d.liveCount || slots.filter(s => s.live).length;
      dot.classList.toggle('live', lc > 0);
      stTxt.textContent = lc > 0 ? (lc + ' LIVE') : 'OFF';
      if(badge){ badge.textContent = lc > 0 ? (lc + ' LIVE') : 'OFF'; badge.style.background = lc > 0 ? '#ef4444' : 'rgba(0,0,0,0.45)'; }
      const pv = slotSel.value || curSlot;
      slotSel.innerHTML = '';
      slots.forEach(s => {
        const o = document.createElement('option');
        o.value = s.id; o.textContent = (s.live ? '🔴 ' : '⚫ ') + (s.label || s.id);
        slotSel.appendChild(o);
      });
      if(slots.some(s => s.id === pv)) slotSel.value = pv;
      else { const fl = slots.find(s => s.live) || slots[0]; if(fl){ slotSel.value = fl.id; curSlot = fl.id; } }
      if(isOpen && mode !== 'radio'){
        const cur = slots.find(s => s.id === curSlot);
        if(cur && cur.live && !hls && !vid.src) playV(curSlot);
      }
    }catch(_){
      dot.classList.remove('live'); stTxt.textContent = 'OFF';
      if(badge) badge.textContent = 'OFF';
    }
  }

  openBtn.onclick = () => {
    isOpen = !isOpen;
    box.classList.toggle('open', isOpen);
    if(isOpen){
      if(mode === 'radio') setMode('mix');
      pollV().then(() => playV(slotSel.value || curSlot));
    } else stopV();
  };
  closeBtn.onclick = () => { isOpen = false; box.classList.remove('open'); stopV(); };
  retryBtn.onclick = () => pollV().then(() => playV(slotSel.value || curSlot));
  slotSel.onchange = () => { curSlot = slotSel.value; if(isOpen && mode !== 'radio') playV(curSlot); };
  fsBtn.onclick = () => {
    const w = document.getElementById('cvf-wrap');
    if(!document.fullscreenElement) w.requestFullscreen().catch(() => {});
    else document.exitFullscreen().catch(() => {});
  };
  muteBtn.onclick = () => { vid.muted = !vid.muted; updMute(); };
  volSl.oninput = () => { vid.volume = (Number(volSl.value) || 0) / 100; if(vid.volume > 0 && vid.muted) vid.muted = false; updMute(); };
  bRad.onclick = () => setMode('radio');
  bCap.onclick = () => setMode('cap');
  bMix.onclick = () => setMode('mix');

  let drag = false, sx = 0, sy = 0, sl = 0, st = 0;
  head.addEventListener('pointerdown', (e) => {
    if(e.target.closest('button')) return;
    drag = true;
    const rc = box.getBoundingClientRect();
    sx = e.clientX; sy = e.clientY; sl = rc.left; st = rc.top;
    box.style.right = 'auto'; box.style.bottom = 'auto';
    box.style.left = sl + 'px'; box.style.top = st + 'px';
    head.setPointerCapture(e.pointerId);
  });
  head.addEventListener('pointermove', (e) => {
    if(!drag) return;
    box.style.left = Math.max(0, Math.min(window.innerWidth - 120, sl + (e.clientX - sx))) + 'px';
    box.style.top = Math.max(0, Math.min(window.innerHeight - 60, st + (e.clientY - sy))) + 'px';
  });
  ['pointerup','pointercancel'].forEach(ev => head.addEventListener(ev, () => { drag = false; }));

  updMute(); pollV(); setInterval(pollV, 5000);
})();
</script>

</body>
</html>`))

var auditHTMLTemplate = template.Must(template.New("audit").Parse(`<!DOCTYPE html>
<html lang="ro">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Jurnal & Statistici Staff — Haimana Radio</title>
<style>
:root{--bg:#0b0e14;--p:#141923;--p2:#1f2634;--t:#f5f7fb;--m:#a5b0c2;--a:#ff5500;--b:rgba(255,255,255,0.12);--d:#e03131;--ok:#2f9e44}
*{box-sizing:border-box}
body{margin:0;padding:18px;background:var(--bg);color:var(--t);font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
.wrap{max-width:1180px;margin:0 auto;display:flex;flex-direction:column;gap:16px}
.head{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;background:var(--p);border:1px solid var(--b);border-radius:12px;padding:14px 18px}
.card{background:var(--p);border:1px solid var(--b);border-radius:12px;padding:14px 18px}
h1,h2{margin:0 0 8px}
h1{font-size:1.25rem;color:#ffb38a}
h2{font-size:1rem;color:#ffd43b}
.hint{font-size:.82rem;color:var(--m)}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
input{background:var(--p2);border:1px solid var(--b);color:var(--t);padding:8px 10px;border-radius:8px;font-size:.9rem}
button{cursor:pointer;border:none;border-radius:8px;font-weight:600;padding:8px 12px;font-size:.82rem}
.btn-p{background:var(--a);color:#fff}.btn-d{background:var(--d);color:#fff}.btn-g{background:var(--p2);color:var(--t);border:1px solid var(--b)}
button:disabled{opacity:.45;cursor:not-allowed}
table{width:100%;border-collapse:collapse;font-size:.8rem;margin-top:8px;display:block;overflow-x:auto;white-space:nowrap}
th,td{border:1px solid var(--b);padding:6px 8px;text-align:left}
th{background:rgba(255,255,255,0.05)}
.badge{font-size:.7rem;padding:2px 7px;border-radius:999px;font-weight:700}
.r-founder{background:linear-gradient(90deg,#ffd43b,#ff922b);color:#1a1200}.r-admin{background:var(--a);color:#fff}.r-moderator{background:#1c7ed6;color:#fff}
.hidden{display:none!important}
.err{color:#ff7b7b;font-size:.85rem;margin-top:6px}
</style>
</head>
<body>
<div class="wrap">
  <div class="head">
    <div>
      <h1>🛡️ Jurnal & Statistici Acțiuni Staff (Doar Admini)</h1>
      <div class="hint">Fiecare acțiune specială a Moderatorilor și Adminilor este salvată automat. Ștergere automată după 6 luni; ștergerea manuală este blocată în primele 6 luni.</div>
    </div>
    <div class="row">
      <button id="refreshBtn" class="btn-p hidden" type="button">🔄 Actualizează</button>
      <a href="/" class="btn-g" style="text-decoration:none;padding:8px 12px;border-radius:8px;font-size:.82rem;font-weight:600">← Înapoi la Chat</a>
    </div>
  </div>

  <div id="authCard" class="card">
    <h2>Autentificare Admin</h2>
    <div class="row">
      <input id="secInput" type="password" placeholder="Introdu cheia de Admin..." style="min-width:260px" />
      <button id="authBtn" class="btn-p" type="button">🔑 Deschide Statisticile</button>
    </div>
    <div id="authErr" class="err"></div>
  </div>

  <div id="contentArea" class="hidden" style="display:flex;flex-direction:column;gap:16px">
    <div class="card">
      <h2>📊 Statistici per Moderator / Admin</h2>
      <div class="hint">Total acțiuni speciale efectuate în ultimele 6 luni.</div>
      <table>
        <thead><tr><th>Staff</th><th>Rol</th><th>Total Acțiuni</th><th>Detalii pe tip acțiune</th></tr></thead>
        <tbody id="sumBody"></tbody>
      </table>
    </div>

    <div class="card">
      <h2>📋 Jurnal Complet Acțiuni Speciale</h2>
      <div class="hint">Înregistrările mai noi de 6 luni nu pot fi șterse manual. După 6 luni se șterg automat sau pot fi șterse manual de Admini.</div>
      <table>
        <thead><tr><th>Data / Ora</th><th>Staff</th><th>Rol</th><th>Acțiune</th><th>Țintă</th><th>Detalii</th><th>Ștergere (&gt;6 luni)</th></tr></thead>
        <tbody id="logsBody"></tbody>
      </table>
    </div>
  </div>
</div>

<script>
const qParams = new URLSearchParams(location.search);
let adminSecret = qParams.get('secret') || '';
if(adminSecret){
  try { sessionStorage.setItem('haimana_audit_secret', adminSecret); } catch(_){}
  try { history.replaceState(null, '', '/staff-audit'); } catch(_){}
} else {
  try { adminSecret = sessionStorage.getItem('haimana_audit_secret') || ''; } catch(_){}
}

function esc(s){return String(s||'').replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;');}
function fDT(ts){return new Date(ts).toLocaleString('ro-RO');}

async function loadAudit(){
  const errEl = document.getElementById('authErr');
  errEl.textContent = '';
  try{
    const resp = await fetch('/api/audit/data', {headers: {'X-Admin-Secret': adminSecret}});
    const data = await resp.json();
    if(!resp.ok || !data.ok){
      errEl.textContent = data.error || 'Acces respins. Doar Adminii pot vedea această pagină.';
      document.getElementById('authCard').classList.remove('hidden');
      document.getElementById('contentArea').classList.add('hidden');
      document.getElementById('refreshBtn').classList.add('hidden');
      return;
    }
    document.getElementById('authCard').classList.add('hidden');
    document.getElementById('contentArea').classList.remove('hidden');
    document.getElementById('refreshBtn').classList.remove('hidden');

    const sb = document.getElementById('sumBody');
    sb.innerHTML = '';
    (data.summaries || []).forEach(s => {
      const tr = document.createElement('tr');
      const details = Object.entries(s.counts || {}).map(([k,v]) => k + ': ' + v).join(' | ');
      tr.innerHTML = '<td><strong>' + esc(s.actor) + '</strong></td>'
        + '<td><span class="badge r-' + esc(s.role) + '">' + esc(s.role) + '</span></td>'
        + '<td><strong>' + s.total + '</strong></td>'
        + '<td>' + esc(details) + '</td>';
      sb.appendChild(tr);
    });
    if((data.summaries || []).length === 0){
      sb.innerHTML = '<tr><td colspan="4" class="hint">Nu există încă acțiuni înregistrate.</td></tr>';
    }

    const lb = document.getElementById('logsBody');
    lb.innerHTML = '';
    (data.logs || []).forEach(rec => {
      const tr = document.createElement('tr');
      tr.innerHTML = '<td>' + esc(fDT(rec.created_at)) + '</td>'
        + '<td><strong>' + esc(rec.actor_username) + '</strong></td>'
        + '<td><span class="badge r-' + esc(rec.actor_role) + '">' + esc(rec.actor_role) + '</span></td>'
        + '<td><strong>' + esc(rec.action) + '</strong></td>'
        + '<td>' + esc(rec.target) + '</td>'
        + '<td>' + esc(rec.details) + '</td>';
      const td = document.createElement('td');
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = rec.can_delete ? 'btn-d' : 'btn-g';
      btn.style.padding = '3px 8px';
      btn.style.fontSize = '.72rem';
      btn.disabled = !rec.can_delete;
      btn.textContent = rec.can_delete ? '🗑️ Șterge' : '🔒 Protejat (<6 luni)';
      if(rec.can_delete){
        btn.onclick = async () => {
          const dr = await fetch('/api/audit/delete', {
            method: 'POST',
            headers: {'Content-Type': 'application/json', 'X-Admin-Secret': adminSecret},
            body: JSON.stringify({id: rec.id})
          });
          const dres = await dr.json();
          if(dres.ok) loadAudit();
          else alert(dres.error || 'Nu s-a putut șterge.');
        };
      }
      td.appendChild(btn);
      tr.appendChild(td);
      lb.appendChild(tr);
    });
    if((data.logs || []).length === 0){
      lb.innerHTML = '<tr><td colspan="7" class="hint">Jurnalul este gol.</td></tr>';
    }
  } catch(_){
    errEl.textContent = 'Eroare de conexiune la server.';
  }
}

document.getElementById('authBtn').onclick = () => {
  adminSecret = document.getElementById('secInput').value.trim();
  loadAudit();
};
document.getElementById('refreshBtn').onclick = loadAudit;
if(adminSecret){
  document.getElementById('secInput').value = adminSecret;
  loadAudit();
}
</script>
</body>
</html>`))


var multiIPHTMLTemplate = template.Must(template.New("multi_ip").Parse(`<!DOCTYPE html>
<html lang="ro">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Utilizatori Multi-IP — Haimana Radio</title>
<style>
:root{--bg:#0b0e14;--p:#141923;--p2:#1f2634;--t:#f5f7fb;--m:#a5b0c2;--a:#ff5500;--b:rgba(255,255,255,0.12);--d:#e03131;--ok:#2f9e44;--w:#f08c00}
*{box-sizing:border-box}
body{margin:0;padding:18px;background:var(--bg);color:var(--t);font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
.wrap{max-width:1200px;margin:0 auto;display:flex;flex-direction:column;gap:14px}
.head,.card{background:var(--p);border:1px solid var(--b);border-radius:12px;padding:14px 18px}
.head{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px}
h1{margin:0 0 4px;font-size:1.25rem;color:#ffb38a}
.hint{font-size:.82rem;color:var(--m)}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
input,select{background:var(--p2);border:1px solid var(--b);color:var(--t);padding:7px 10px;border-radius:8px;font-size:.86rem}
button{cursor:pointer;border:none;border-radius:8px;font-weight:600;padding:7px 12px;font-size:.82rem}
.btn-p{background:var(--a);color:#fff}.btn-g{background:var(--p2);color:var(--t);border:1px solid var(--b)}
table{width:100%;border-collapse:collapse;font-size:.8rem;margin-top:8px;display:block;overflow-x:auto;white-space:nowrap}
th,td{border:1px solid var(--b);padding:6px 8px;text-align:left}
th{background:rgba(255,255,255,0.05)}
.badge{font-size:.7rem;padding:2px 7px;border-radius:999px;font-weight:700}
.r-founder{background:linear-gradient(90deg,#ffd43b,#ff922b);color:#1a1200}.r-admin{background:var(--a);color:#fff}.r-moderator{background:#1c7ed6;color:#fff}.r-listener{background:#20c997;color:#052e22}.r-user{background:#343c4e;color:#d0d7e2}
.alert-row{background:rgba(224,49,49,0.18)}
.pill-alert{background:var(--d);color:#fff;font-size:.7rem;padding:2px 7px;border-radius:999px;font-weight:800}
.hidden{display:none!important}
.err{color:#ff7b7b;font-size:.85rem;margin-top:6px}
</style>
</head>
<body>
<div class="wrap">
  <div class="head">
    <div>
      <h1>🌐 Utilizatori cu Mai Multe IP-uri (Admini & Fondator)</h1>
      <div class="hint">Afișează toți utilizatorii care au folosit 2 sau mai multe IP-uri distincte, grupați pe săptămână sau pe lună.</div>
    </div>
    <div class="row">
      <button id="refreshBtn" class="btn-p hidden" type="button">🔄 Actualizează</button>
      <a href="/" class="btn-g" style="text-decoration:none;padding:7px 12px;border-radius:8px;font-size:.82rem;font-weight:600">← Înapoi la Chat</a>
    </div>
  </div>

  <div id="authCard" class="card">
    <div class="row">
      <input id="secInput" type="password" placeholder="Introdu cheia de Admin / Fondator..." style="min-width:260px" />
      <button id="authBtn" class="btn-p" type="button">🔑 Autentificare</button>
    </div>
    <div id="authErr" class="err"></div>
  </div>

  <div id="contentArea" class="card hidden">
    <div class="row" style="margin-bottom:10px">
      <button id="btnWeek" class="btn-p" type="button">📅 Săptămânal</button>
      <button id="btnMonth" class="btn-g" type="button">🗓️ Lunar</button>
      <select id="keySelect"></select>
      <input id="searchInp" type="text" placeholder="🔍 Caută după Nume sau IP..." style="flex:1;min-width:200px" />
    </div>
    <div id="periodLbl" class="hint" style="margin-bottom:6px"></div>
    <table>
      <thead><tr><th>Utilizator</th><th>Grad</th><th>Nr. IP-uri distincte</th><th>Lista IP-urilor folosite</th><th>Ultima logare</th><th>Alertă</th></tr></thead>
      <tbody id="tblBody"></tbody>
    </table>
  </div>
</div>

<script>
let adminSecret = '';
try { adminSecret = sessionStorage.getItem('haimana_audit_secret') || ''; } catch(_){}
let curPeriod = 'week';
let curKey = '';
let lastData = null;

function esc(s){return String(s||'').replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;');}

function drawTable(){
  if(!lastData) return;
  const q = document.getElementById('searchInp').value.trim().toLowerCase();
  const tb = document.getElementById('tblBody');
  tb.innerHTML = '';
  const list = (lastData.users || []).filter(u => {
    if(!q) return true;
    if((u.username || '').toLowerCase().includes(q)) return true;
    return (u.ip_usages || []).some(x => (x.ip || '').toLowerCase().includes(q));
  });
  list.forEach(u => {
    const tr = document.createElement('tr');
    if(u.high_alert) tr.className = 'alert-row';
    const ips = (u.ip_usages || []).map(x => esc(x.ip) + ' (' + x.count + 'x)').join(', ');
    tr.innerHTML = '<td><strong>' + esc(u.username) + '</strong></td>'
      + '<td><span class="badge r-' + esc(u.role) + '">' + esc(u.role) + '</span></td>'
      + '<td><strong>' + u.unique_ip_count + '</strong></td>'
      + '<td>' + ips + '</td>'
      + '<td>' + esc(u.last_seen) + '</td>'
      + '<td>' + (u.high_alert ? '<span class="pill-alert">🚨 >3 schimbări/zi (' + u.max_daily_changes + ')</span>' : '—') + '</td>';
    tb.appendChild(tr);
  });
  if(list.length === 0){
    tb.innerHTML = '<tr><td colspan="6" class="hint">Niciun utilizator cu mai multe IP-uri în această perioadă.</td></tr>';
  }
}

async function loadData(){
  const errEl = document.getElementById('authErr');
  errEl.textContent = '';
  try{
    const url = '/api/admin/multi-ip/data?period=' + encodeURIComponent(curPeriod) + '&key=' + encodeURIComponent(curKey);
    const resp = await fetch(url, {headers: {'X-Admin-Secret': adminSecret}});
    const res = await resp.json();
    if(!resp.ok || !res.ok){
      errEl.textContent = res.error || 'Acces respins.';
      document.getElementById('authCard').classList.remove('hidden');
      document.getElementById('contentArea').classList.add('hidden');
      document.getElementById('refreshBtn').classList.add('hidden');
      return;
    }
    document.getElementById('authCard').classList.add('hidden');
    document.getElementById('contentArea').classList.remove('hidden');
    document.getElementById('refreshBtn').classList.remove('hidden');
    lastData = res.data;
    curKey = lastData.period_key;
    document.getElementById('periodLbl').textContent = 'Perioadă selectată: ' + lastData.period_label;

    const sel = document.getElementById('keySelect');
    const opts = curPeriod === 'month' ? (lastData.available_months || []) : (lastData.available_weeks || []);
    sel.innerHTML = '';
    opts.forEach(k => {
      const o = document.createElement('option');
      o.value = k; o.textContent = k;
      if(k === curKey) o.selected = true;
      sel.appendChild(o);
    });
    drawTable();
  } catch(_){ errEl.textContent = 'Eroare de conexiune la server.'; }
}

document.getElementById('authBtn').onclick = () => {
  adminSecret = document.getElementById('secInput').value.trim();
  try { sessionStorage.setItem('haimana_audit_secret', adminSecret); } catch(_){}
  loadData();
};
document.getElementById('refreshBtn').onclick = loadData;
document.getElementById('btnWeek').onclick = () => { curPeriod='week'; curKey=''; document.getElementById('btnWeek').className='btn-p'; document.getElementById('btnMonth').className='btn-g'; loadData(); };
document.getElementById('btnMonth').onclick = () => { curPeriod='month'; curKey=''; document.getElementById('btnMonth').className='btn-p'; document.getElementById('btnWeek').className='btn-g'; loadData(); };
document.getElementById('keySelect').onchange = (e) => { curKey = e.target.value; loadData(); };
document.getElementById('searchInp').addEventListener('input', drawTable);
if(adminSecret){ document.getElementById('secInput').value = adminSecret; loadData(); }
</script>
</body>
</html>`))

var founderIPWatchHTMLTemplate = template.Must(template.New("founder_ip_watch").Parse(`<!DOCTYPE html>
<html lang="ro">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>👑 Monitorizare Schimbări IP (Doar Fondator) — Haimana Radio</title>
<style>
:root{--bg:#0b0e14;--p:#141923;--p2:#1f2634;--t:#f5f7fb;--m:#a5b0c2;--a:#ff5500;--b:rgba(255,255,255,0.12);--d:#e03131;--ok:#2f9e44;--w:#f08c00}
*{box-sizing:border-box}
body{margin:0;padding:18px;background:var(--bg);color:var(--t);font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
.wrap{max-width:1240px;margin:0 auto;display:flex;flex-direction:column;gap:14px}
.head,.card{background:var(--p);border:1px solid var(--b);border-radius:12px;padding:14px 18px}
.head{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px}
h1{margin:0 0 4px;font-size:1.25rem;color:#ffd43b}
.hint{font-size:.82rem;color:var(--m)}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
input,select{background:var(--p2);border:1px solid var(--b);color:var(--t);padding:7px 10px;border-radius:8px;font-size:.86rem}
button{cursor:pointer;border:none;border-radius:8px;font-weight:600;padding:7px 12px;font-size:.82rem}
.btn-p{background:var(--a);color:#fff}.btn-g{background:var(--p2);color:var(--t);border:1px solid var(--b)}.btn-ok{background:var(--ok);color:#fff}.btn-w{background:var(--w);color:#111}
table{width:100%;border-collapse:collapse;font-size:.8rem;margin-top:8px;display:block;overflow-x:auto;white-space:nowrap}
th,td{border:1px solid var(--b);padding:6px 8px;text-align:left;vertical-align:top}
th{background:rgba(255,255,255,0.05)}
.badge{font-size:.7rem;padding:2px 7px;border-radius:999px;font-weight:700}
.r-founder{background:linear-gradient(90deg,#ffd43b,#ff922b);color:#1a1200}.r-admin{background:var(--a);color:#fff}.r-moderator{background:#1c7ed6;color:#fff}.r-listener{background:#20c997;color:#052e22}.r-user{background:#343c4e;color:#d0d7e2}
.alert-row{background:rgba(224,49,49,0.2)}
.pill-alert{background:var(--d);color:#fff;font-size:.7rem;padding:2px 7px;border-radius:999px;font-weight:800}
.tl-box{background:rgba(0,0,0,0.3);border:1px solid var(--b);border-radius:8px;padding:6px 8px;margin-top:6px;white-space:normal;font-size:.75rem;max-width:460px}
.hidden{display:none!important}
.err{color:#ff7b7b;font-size:.85rem;margin-top:6px}
.ok-msg{color:#8ce99a;font-size:.82rem}
</style>
</head>
<body>
<div class="wrap">
  <div class="head">
    <div>
      <h1>👑 Monitorizare Schimbări IP & Clone (Strict Fondator)</h1>
      <div class="hint">Exportul CSV se salvează automat în folderul primar <strong>exports_ip_monitor</strong> cu subdosare lunare (<strong>AAAA-LL</strong>).</div>
    </div>
    <div class="row">
      <button id="exportNowBtn" class="btn-ok hidden" type="button">💾 Salvează Export Automat Acum</button>
      <button id="dlCsvBtn" class="btn-w hidden" type="button">⬇️ Descarcă CSV</button>
      <button id="refreshBtn" class="btn-p hidden" type="button">🔄 Actualizează</button>
      <a href="/" class="btn-g" style="text-decoration:none;padding:7px 12px;border-radius:8px;font-size:.82rem;font-weight:600">← Înapoi la Chat</a>
    </div>
  </div>

  <div id="authCard" class="card">
    <div class="row">
      <input id="secInput" type="password" placeholder="Introdu cheia de Fondator..." style="min-width:260px" />
      <button id="authBtn" class="btn-p" type="button">👑 Autentificare Fondator</button>
    </div>
    <div id="authErr" class="err"></div>
  </div>

  <div id="contentArea" class="card hidden">
    <div class="row" style="margin-bottom:10px">
      <button id="tabChanges" class="btn-p" type="button">🔄 Schimbări de IP</button>
      <button id="tabClones" class="btn-g" type="button">👥 Clone pe Același IP</button>
      <span style="width:12px"></span>
      <button id="btnWeek" class="btn-p" type="button">📅 Pe Săptămână</button>
      <button id="btnMonth" class="btn-g" type="button">🗓️ Pe Lună</button>
      <select id="keySelect"></select>
      <input id="searchInp" type="text" placeholder="🔍 Caută Nume sau IP..." style="flex:1;min-width:180px" />
    </div>
    <div id="statusMsg" class="ok-msg"></div>
    <div id="periodLbl" class="hint" style="margin-bottom:6px"></div>

    <div id="changesPanel">
      <table>
        <thead><tr><th>Utilizator</th><th>Grad</th><th>Nr. IP-uri</th><th>Schimbări IP</th><th>Total Logări</th><th>Utilizare per IP</th><th>Alertă (&gt;3/zi)</th><th>Istoric Schimbări</th></tr></thead>
        <tbody id="changesBody"></tbody>
      </table>
    </div>

    <div id="clonesPanel" class="hidden">
      <table>
        <thead><tr><th>IP Comun</th><th>Nr. Conturi</th><th>Utilizatori care au folosit acest IP</th><th>Ultima activitate</th></tr></thead>
        <tbody id="clonesBody"></tbody>
      </table>
    </div>
  </div>
</div>

<script>
let founderSecret = '';
try { founderSecret = sessionStorage.getItem('haimana_audit_secret') || ''; } catch(_){}
let curPeriod = 'week';
let curKey = '';
let curTab = 'changes';
let lastData = null;

function esc(s){return String(s||'').replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;');}

function drawView(){
  if(!lastData) return;
  const q = document.getElementById('searchInp').value.trim().toLowerCase();

  // Changes table
  const cb = document.getElementById('changesBody');
  cb.innerHTML = '';
  const uList = (lastData.users || []).filter(u => {
    if(!q) return true;
    if((u.username || '').toLowerCase().includes(q)) return true;
    return (u.ip_usages || []).some(x => (x.ip || '').toLowerCase().includes(q));
  });
  uList.forEach(u => {
    const tr = document.createElement('tr');
    if(u.high_alert) tr.className = 'alert-row';
    const ips = (u.ip_usages || []).map(x => esc(x.ip) + ' (<strong>' + x.count + 'x</strong>)').join('<br>');
    tr.innerHTML = '<td><strong>' + esc(u.username) + '</strong></td>'
      + '<td><span class="badge r-' + esc(u.role) + '">' + esc(u.role) + '</span></td>'
      + '<td><strong>' + u.unique_ip_count + '</strong></td>'
      + '<td><strong>' + u.changes_count + '</strong></td>'
      + '<td>' + u.total_logins + '</td>'
      + '<td>' + ips + '</td>'
      + '<td>' + (u.high_alert ? '<span class="pill-alert">🚨 >3/zi (max ' + u.max_daily_changes + ')</span>' : 'Normal (max ' + u.max_daily_changes + '/zi)') + '</td>';

    const tlTd = document.createElement('td');
    const tl = u.timeline || [];
    if(tl.length === 0){
      tlTd.textContent = '—';
    } else {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'btn-g';
      btn.style.padding = '3px 8px'; btn.style.fontSize = '.72rem';
      btn.textContent = '📜 Vezi (' + tl.length + ')';
      const box = document.createElement('div');
      box.className = 'tl-box hidden';
      box.innerHTML = tl.map(ev => esc(ev.date_str + ' ' + ev.time_str) + ': <code>' + esc(ev.from_ip) + '</code> → <code>' + esc(ev.to_ip) + '</code>').join('<br>');
      btn.onclick = () => box.classList.toggle('hidden');
      tlTd.append(btn, box);
    }
    tr.appendChild(tlTd);
    cb.appendChild(tr);
  });
  if(uList.length === 0){
    cb.innerHTML = '<tr><td colspan="8" class="hint">Nicio schimbare de IP înregistrată în această perioadă.</td></tr>';
  }

  // Clones table
  const clb = document.getElementById('clonesBody');
  clb.innerHTML = '';
  const clList = (lastData.clones || []).filter(cl => {
    if(!q) return true;
    if((cl.ip || '').toLowerCase().includes(q)) return true;
    return (cl.users || []).some(u => (u.username || '').toLowerCase().includes(q));
  });
  clList.forEach(cl => {
    const tr = document.createElement('tr');
    const us = (cl.users || []).map(u => '<strong>' + esc(u.username) + '</strong> <span class="badge r-' + esc(u.role) + '">' + esc(u.role) + '</span> (' + u.count + 'x)').join(', ');
    tr.innerHTML = '<td><strong>' + esc(cl.ip) + '</strong></td>'
      + '<td><strong>' + cl.user_count + '</strong></td>'
      + '<td>' + us + '</td>'
      + '<td>' + esc(cl.last_seen) + '</td>';
    clb.appendChild(tr);
  });
  if(clList.length === 0){
    clb.innerHTML = '<tr><td colspan="4" class="hint">Nu există conturi multiple (clone) pe același IP în această perioadă.</td></tr>';
  }
}

async function loadData(){
  const errEl = document.getElementById('authErr');
  errEl.textContent = '';
  try{
    const url = '/api/founder/ip-watch/data?period=' + encodeURIComponent(curPeriod) + '&key=' + encodeURIComponent(curKey);
    const resp = await fetch(url, {headers: {'X-Founder-Secret': founderSecret}});
    const res = await resp.json();
    if(!resp.ok || !res.ok){
      errEl.textContent = res.error || 'Acces strict rezervat Fondatorului.';
      document.getElementById('authCard').classList.remove('hidden');
      document.getElementById('contentArea').classList.add('hidden');
      document.getElementById('refreshBtn').classList.add('hidden');
      document.getElementById('dlCsvBtn').classList.add('hidden');
      document.getElementById('exportNowBtn').classList.add('hidden');
      return;
    }
    document.getElementById('authCard').classList.add('hidden');
    document.getElementById('contentArea').classList.remove('hidden');
    document.getElementById('refreshBtn').classList.remove('hidden');
    document.getElementById('dlCsvBtn').classList.remove('hidden');
    document.getElementById('exportNowBtn').classList.remove('hidden');
    lastData = res.data;
    curKey = lastData.period_key;
    document.getElementById('periodLbl').textContent = 'Perioadă: ' + lastData.period_label + ' • Dosar export automat: ' + lastData.export_folder;

    const sel = document.getElementById('keySelect');
    const opts = curPeriod === 'month' ? (lastData.available_months || []) : (lastData.available_weeks || []);
    sel.innerHTML = '';
    opts.forEach(k => {
      const o = document.createElement('option');
      o.value = k; o.textContent = k;
      if(k === curKey) o.selected = true;
      sel.appendChild(o);
    });
    drawView();
  } catch(_){ errEl.textContent = 'Eroare de conexiune la server.'; }
}

document.getElementById('authBtn').onclick = () => {
  founderSecret = document.getElementById('secInput').value.trim();
  try { sessionStorage.setItem('haimana_audit_secret', founderSecret); } catch(_){}
  loadData();
};
document.getElementById('refreshBtn').onclick = loadData;
document.getElementById('tabChanges').onclick = () => {
  curTab = 'changes';
  document.getElementById('tabChanges').className = 'btn-p';
  document.getElementById('tabClones').className = 'btn-g';
  document.getElementById('changesPanel').classList.remove('hidden');
  document.getElementById('clonesPanel').classList.add('hidden');
};
document.getElementById('tabClones').onclick = () => {
  curTab = 'clones';
  document.getElementById('tabClones').className = 'btn-p';
  document.getElementById('tabChanges').className = 'btn-g';
  document.getElementById('clonesPanel').classList.remove('hidden');
  document.getElementById('changesPanel').classList.add('hidden');
};
document.getElementById('btnWeek').onclick = () => { curPeriod='week'; curKey=''; document.getElementById('btnWeek').className='btn-p'; document.getElementById('btnMonth').className='btn-g'; loadData(); };
document.getElementById('btnMonth').onclick = () => { curPeriod='month'; curKey=''; document.getElementById('btnMonth').className='btn-p'; document.getElementById('btnWeek').className='btn-g'; loadData(); };
document.getElementById('keySelect').onchange = (e) => { curKey = e.target.value; loadData(); };
document.getElementById('searchInp').addEventListener('input', drawView);

document.getElementById('exportNowBtn').onclick = async () => {
  const st = document.getElementById('statusMsg');
  st.textContent = 'Se salvează fișierele CSV...';
  try{
    const resp = await fetch('/api/founder/ip-watch/export-now', {method:'POST', headers:{'X-Founder-Secret': founderSecret}});
    const res = await resp.json();
    st.textContent = res.ok ? ('✅ Export CSV salvat automat în: ' + res.folder) : (res.error || 'Eroare la salvare.');
  } catch(_){ st.textContent = 'Eroare de rețea.'; }
};

document.getElementById('dlCsvBtn').onclick = async () => {
  const url = '/api/founder/ip-watch/csv?period=' + encodeURIComponent(curPeriod) + '&key=' + encodeURIComponent(curKey) + '&tab=' + encodeURIComponent(curTab);
  try{
    const resp = await fetch(url, {headers: {'X-Founder-Secret': founderSecret}});
    if(!resp.ok){ alert('Nu s-a putut descărca CSV.'); return; }
    const blob = await resp.blob();
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = (curTab === 'clones' ? 'clone_ip_' : 'schimbari_ip_') + curPeriod + '_' + curKey + '.csv';
    a.click();
    URL.revokeObjectURL(a.href);
  } catch(_){}
};

if(founderSecret){ document.getElementById('secInput').value = founderSecret; loadData(); }
</script>
</body>
</html>`))

var trafficHTMLTemplate = template.Must(template.New("traffic").Parse(`<!DOCTYPE html>
<html lang="ro">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>📈 Statistici Trafic & Ore de Vârf — Haimana Radio</title>
<style>
:root{--bg:#0b0e14;--p:#141923;--p2:#1f2634;--t:#f5f7fb;--m:#a5b0c2;--a:#ff5500;--b:rgba(255,255,255,0.12);--ok:#2f9e44}
*{box-sizing:border-box}
body{margin:0;padding:18px;background:var(--bg);color:var(--t);font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
.wrap{max-width:1100px;margin:0 auto;display:flex;flex-direction:column;gap:14px}
.head,.card{background:var(--p);border:1px solid var(--b);border-radius:12px;padding:14px 18px}
.head{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px}
h1{margin:0 0 4px;font-size:1.25rem;color:#ffb38a}
h2{margin:0 0 10px;font-size:1rem;color:#ffd43b}
.hint{font-size:.82rem;color:var(--m)}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
input{background:var(--p2);border:1px solid var(--b);color:var(--t);padding:7px 10px;border-radius:8px;font-size:.88rem}
button{cursor:pointer;border:none;border-radius:8px;font-weight:600;padding:7px 12px;font-size:.82rem}
.btn-p{background:var(--a);color:#fff}.btn-g{background:var(--p2);color:var(--t);border:1px solid var(--b)}
.chart{display:flex;align-items:flex-end;gap:6px;height:210px;padding:12px 6px 4px;border-bottom:1px solid var(--b);overflow-x:auto}
.bar-col{flex:1;min-width:28px;display:flex;flex-direction:column;align-items:center;gap:4px;height:100%;justify-content:flex-end}
.bar{width:100%;max-width:34px;background:linear-gradient(180deg,#ff922b,#ff5500);border-radius:6px 6px 0 0;min-height:4px;transition:height .25s}
.bar-val{font-size:.7rem;color:#ffd43b;font-weight:700}
.bar-lbl{font-size:.7rem;color:var(--m)}
.hidden{display:none!important}
.err{color:#ff7b7b;font-size:.85rem;margin-top:6px}
</style>
</head>
<body>
<div class="wrap">
  <div class="head">
    <div>
      <h1>📈 Statistici Trafic — Ascultători Online pe Ore & Zile</h1>
      <div class="hint">Măsurat automat la fiecare 10 minute pentru a programa emisiunile live în intervalele cu cel mai mare public.</div>
    </div>
    <div class="row">
      <button id="refreshBtn" class="btn-p hidden" type="button">🔄 Actualizează</button>
      <a href="/" class="btn-g" style="text-decoration:none;padding:7px 12px;border-radius:8px;font-size:.82rem;font-weight:600">← Înapoi la Chat</a>
    </div>
  </div>

  <div id="authCard" class="card">
    <div class="row">
      <input id="secInput" type="password" placeholder="Introdu cheia de Admin / Fondator..." style="min-width:260px" />
      <button id="authBtn" class="btn-p" type="button">🔑 Autentificare</button>
    </div>
    <div id="authErr" class="err"></div>
  </div>

  <div id="contentArea" class="hidden" style="display:flex;flex-direction:column;gap:14px">
    <div class="card">
      <h2>⏰ Vârf Ascultători pe Ore (00:00 – 23:00)</h2>
      <div id="hoursChart" class="chart"></div>
    </div>
    <div class="card">
      <h2>📅 Vârf Ascultători pe Zilele Săptămânii</h2>
      <div id="daysChart" class="chart"></div>
    </div>
  </div>
</div>

<script>
let adminSecret = '';
try { adminSecret = sessionStorage.getItem('haimana_audit_secret') || ''; } catch(_){}

function renderBarChart(el, items, lblKey){
  el.innerHTML = '';
  const maxPeak = Math.max(1, ...items.map(x => x.peak || 0));
  items.forEach(it => {
    const col = document.createElement('div');
    col.className = 'bar-col';
    const pct = Math.max(3, Math.round(((it.peak || 0) / maxPeak) * 100));
    col.title = 'Vârf: ' + (it.peak || 0) + ' | Medie: ' + (it.avg || 0).toFixed(1) + ' (' + (it.samples || 0) + ' măsurători)';
    col.innerHTML = '<div class="bar-val">' + (it.peak || 0) + '</div>'
      + '<div class="bar" style="height:' + pct + '%"></div>'
      + '<div class="bar-lbl">' + it[lblKey] + '</div>';
    el.appendChild(col);
  });
}

async function loadData(){
  const errEl = document.getElementById('authErr');
  errEl.textContent = '';
  try{
    const resp = await fetch('/api/traffic/data', {headers: {'X-Admin-Secret': adminSecret}});
    const res = await resp.json();
    if(!resp.ok || !res.ok){
      errEl.textContent = res.error || 'Acces permis doar Adminilor și Fondatorului.';
      document.getElementById('authCard').classList.remove('hidden');
      document.getElementById('contentArea').classList.add('hidden');
      document.getElementById('refreshBtn').classList.add('hidden');
      return;
    }
    document.getElementById('authCard').classList.add('hidden');
    document.getElementById('contentArea').classList.remove('hidden');
    document.getElementById('refreshBtn').classList.remove('hidden');
    const hrs = (res.hours || []).map(h => ({...h, hLbl: String(h.hour).padStart(2,'0')}));
    renderBarChart(document.getElementById('hoursChart'), hrs, 'hLbl');
    renderBarChart(document.getElementById('daysChart'), res.days || [], 'day');
  } catch(_){ errEl.textContent = 'Eroare de conexiune.'; }
}

document.getElementById('authBtn').onclick = () => {
  adminSecret = document.getElementById('secInput').value.trim();
  try { sessionStorage.setItem('haimana_audit_secret', adminSecret); } catch(_){}
  loadData();
};
document.getElementById('refreshBtn').onclick = loadData;
if(adminSecret){ document.getElementById('secInput').value = adminSecret; loadData(); }
</script>
</body>
</html>`))

var votedSongsHTMLTemplate = template.Must(template.New("voted_songs").Parse(`<!DOCTYPE html>
<html lang="ro">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>🔥 Top Piese Votate de Ascultători — Haimana Radio</title>
<style>
:root{--bg:#0b0e14;--p:#141923;--p2:#1f2634;--t:#f5f7fb;--m:#a5b0c2;--a:#ff5500;--b:rgba(255,255,255,0.12);--ok:#2f9e44;--w:#f08c00}
*{box-sizing:border-box}
body{margin:0;padding:18px;background:var(--bg);color:var(--t);font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
.wrap{max-width:1120px;margin:0 auto;display:flex;flex-direction:column;gap:14px}
.head,.card{background:var(--p);border:1px solid var(--b);border-radius:12px;padding:14px 18px}
.head{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px}
h1{margin:0 0 4px;font-size:1.25rem;color:#ffd43b}
h2{margin:0 0 8px;font-size:1rem;color:#ffb38a}
.hint{font-size:.82rem;color:var(--m)}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
input{background:var(--p2);border:1px solid var(--b);color:var(--t);padding:7px 10px;border-radius:8px;font-size:.86rem}
button,a.btn{cursor:pointer;border:none;border-radius:8px;font-weight:600;padding:7px 12px;font-size:.82rem;text-decoration:none;display:inline-flex;align-items:center;gap:4px}
.btn-p{background:var(--a);color:#fff}.btn-ok{background:var(--ok);color:#fff}.btn-w{background:var(--w);color:#111}.btn-g{background:var(--p2);color:var(--t);border:1px solid var(--b)}
table{width:100%;border-collapse:collapse;font-size:.82rem;margin-top:8px}
th,td{border:1px solid var(--b);padding:6px 8px;text-align:left}
th{background:rgba(255,255,255,0.05)}
</style>
</head>
<body>
<div class="wrap">
  <div class="head">
    <div>
      <h1>🔥 Top Piese Votate de Ascultători</h1>
      <div id="infoLbl" class="hint">Salvare automată săptămânală în dosarul „melodii votate si preferinte”.</div>
    </div>
    <div class="row">
      <a href="/api/music-prefs/csv?kind=voted" class="btn btn-ok">📥 Export CSV</a>
      <button id="saveBtn" class="btn-w" type="button">💾 Salvează acum în dosar</button>
      <a href="/preferences-window" class="btn btn-p">⭐ Fereastră Preferințe</a>
      <a href="/" class="btn btn-g">← Chat</a>
    </div>
  </div>

  <div class="card">
    <h2>🏆 Clasament Top Piese (Săptămâna Curentă)</h2>
    <table>
      <thead><tr><th>#</th><th>Piesă</th><th>👍 Îmi place</th><th>👎 Nu-mi place</th></tr></thead>
      <tbody id="topBody"></tbody>
    </table>
  </div>

  <div class="card">
    <div class="row" style="justify-content:space-between">
      <h2>👥 Toate Voturile — Nume Ascultător & Piesa Votată</h2>
      <input id="qInp" type="text" placeholder="🔍 Caută ascultător sau piesă..." style="min-width:240px" />
    </div>
    <table>
      <thead><tr><th>Nume Ascultător</th><th>Piesa Votată</th><th>Vot</th><th>Data / Ora</th></tr></thead>
      <tbody id="detBody"></tbody>
    </table>
  </div>
</div>
<script>
let allDetails = [];
function esc(s){return String(s||'').replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;');}
function fDT(ts){return new Date(ts).toLocaleString('ro-RO');}
function drawDetails(){
  const q = document.getElementById('qInp').value.trim().toLowerCase();
  const tb = document.getElementById('detBody');
  tb.innerHTML = '';
  const list = allDetails.filter(d => !q || (d.username||'').toLowerCase().includes(q) || (d.song||'').toLowerCase().includes(q));
  list.forEach(d => {
    const tr = document.createElement('tr');
    tr.innerHTML = '<td><strong>' + esc(d.username) + '</strong></td><td>' + esc(d.song) + '</td><td>' + esc(d.vote_label) + '</td><td>' + esc(fDT(d.created_at)) + '</td>';
    tb.appendChild(tr);
  });
  if(list.length === 0) tb.innerHTML = '<tr><td colspan="4" class="hint">Nicio înregistrare.</td></tr>';
}
async function load(){
  const r = await fetch('/api/music-prefs/data');
  const d = await r.json();
  document.getElementById('infoLbl').textContent = 'Perioadă: ' + (d.weekRange || '') + ' • Dosar automat: „' + (d.exportFolder || '') + '”';
  const tb = document.getElementById('topBody');
  tb.innerHTML = '';
  (d.topSongs || []).forEach((s, i) => {
    const tr = document.createElement('tr');
    tr.innerHTML = '<td><strong>#' + (i+1) + '</strong></td><td><strong>' + esc(s.song) + '</strong></td><td style="color:#51cf66">' + s.likes + '</td><td style="color:#ff8787">' + s.dislikes + '</td>';
    tb.appendChild(tr);
  });
  if((d.topSongs || []).length === 0) tb.innerHTML = '<tr><td colspan="4" class="hint">Încă nu sunt piese votate.</td></tr>';
  allDetails = d.voteDetails || [];
  drawDetails();
}
document.getElementById('qInp').addEventListener('input', drawDetails);
document.getElementById('saveBtn').onclick = async () => {
  const r = await fetch('/api/music-prefs/export-now', {method:'POST'});
  const j = await r.json();
  alert(j.ok ? ('Salvat cu succes în: ' + j.folder) : (j.error || 'Eroare'));
};
load();
</script>
</body>
</html>`))

var prefsWindowHTMLTemplate = template.Must(template.New("prefs_window").Parse(`<!DOCTYPE html>
<html lang="ro">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>⭐ Preferințe & Piese Cerute de Ascultători — Haimana Radio</title>
<style>
:root{--bg:#0b0e14;--p:#141923;--p2:#1f2634;--t:#f5f7fb;--m:#a5b0c2;--a:#ff5500;--b:rgba(255,255,255,0.12);--ok:#2f9e44;--w:#f08c00}
*{box-sizing:border-box}
body{margin:0;padding:18px;background:var(--bg);color:var(--t);font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
.wrap{max-width:1120px;margin:0 auto;display:flex;flex-direction:column;gap:14px}
.head,.card{background:var(--p);border:1px solid var(--b);border-radius:12px;padding:14px 18px}
.head{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px}
h1{margin:0 0 4px;font-size:1.25rem;color:#ffd43b}
h2{margin:0 0 8px;font-size:1rem;color:#ffb38a}
.hint{font-size:.82rem;color:var(--m)}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
input{background:var(--p2);border:1px solid var(--b);color:var(--t);padding:7px 10px;border-radius:8px;font-size:.86rem}
button,a.btn{cursor:pointer;border:none;border-radius:8px;font-weight:600;padding:7px 12px;font-size:.82rem;text-decoration:none;display:inline-flex;align-items:center;gap:4px}
.btn-p{background:var(--a);color:#fff}.btn-ok{background:var(--ok);color:#fff}.btn-w{background:var(--w);color:#111}.btn-g{background:var(--p2);color:var(--t);border:1px solid var(--b)}
table{width:100%;border-collapse:collapse;font-size:.82rem;margin-top:8px}
th,td{border:1px solid var(--b);padding:6px 8px;text-align:left}
th{background:rgba(255,255,255,0.05)}
</style>
</head>
<body>
<div class="wrap">
  <div class="head">
    <div>
      <h1>⭐ Preferințe & Piese Cerute de Ascultători</h1>
      <div id="infoLbl" class="hint">Salvare automată săptămânală în dosarul „melodii votate si preferinte”.</div>
    </div>
    <div class="row">
      <a href="/api/music-prefs/csv?kind=prefs" class="btn btn-ok">📥 Export CSV</a>
      <button id="saveBtn" class="btn-w" type="button">💾 Salvează acum în dosar</button>
      <a href="/voted-songs" class="btn btn-p">🔥 Fereastră Piese Votate</a>
      <a href="/" class="btn btn-g">← Chat</a>
    </div>
  </div>

  <div class="card">
    <div class="row" style="justify-content:space-between">
      <h2>🎵 Piese Cerute / Dedicații & ⭐ Preferințe Muzicale</h2>
      <input id="qInp" type="text" placeholder="🔍 Caută ascultător sau piesă..." style="min-width:240px" />
    </div>
    <table>
      <thead><tr><th>Tip</th><th>Nume Ascultător</th><th>Piesa Cerută / Preferința</th><th>Detalii / Destinatar</th><th>Data / Ora</th></tr></thead>
      <tbody id="rowsBody"></tbody>
    </table>
  </div>
</div>
<script>
let allRows = [];
function esc(s){return String(s||'').replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;');}
function fDT(ts){return new Date(ts).toLocaleString('ro-RO');}
function draw(){
  const q = document.getElementById('qInp').value.trim().toLowerCase();
  const tb = document.getElementById('rowsBody');
  tb.innerHTML = '';
  const list = allRows.filter(r => !q || (r.user||'').toLowerCase().includes(q) || (r.item||'').toLowerCase().includes(q) || (r.details||'').toLowerCase().includes(q));
  list.forEach(r => {
    const tr = document.createElement('tr');
    tr.innerHTML = '<td>' + esc(r.kind) + '</td><td><strong>' + esc(r.user) + '</strong></td><td><strong>' + esc(r.item) + '</strong></td><td>' + esc(r.details) + '</td><td>' + esc(fDT(r.at)) + '</td>';
    tb.appendChild(tr);
  });
  if(list.length === 0) tb.innerHTML = '<tr><td colspan="5" class="hint">Nicio înregistrare.</td></tr>';
}
async function load(){
  const r = await fetch('/api/music-prefs/data');
  const d = await r.json();
  document.getElementById('infoLbl').textContent = 'Perioadă: ' + (d.weekRange || '') + ' • Dosar automat: „' + (d.exportFolder || '') + '”';
  allRows = [];
  (d.dedications || []).forEach(x => {
    const det = (x.recipient ? 'Pentru: ' + x.recipient : '') + (x.note ? (x.recipient ? ' | ' : '') + x.note : '');
    allRows.push({kind: '🎵 Piesă Cerută', user: x.sender, item: x.song, details: det, at: x.created_at});
  });
  (d.preferences || []).forEach(x => {
    allRows.push({kind: '⭐ Preferință', user: x.username, item: x.preference, details: '', at: x.created_at});
  });
  allRows.sort((a, b) => (b.at || 0) - (a.at || 0));
  draw();
}
document.getElementById('qInp').addEventListener('input', draw);
document.getElementById('saveBtn').onclick = async () => {
  const r = await fetch('/api/music-prefs/export-now', {method:'POST'});
  const j = await r.json();
  alert(j.ok ? ('Salvat cu succes în: ' + j.folder) : (j.error || 'Eroare'));
};
load();
</script>
</body>
</html>`))



func (h *Hub) handlePrivacyPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(legalPrivacyHTML))
}

func (h *Hub) handleTermsPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(legalTermsHTML))
}

func (h *Hub) handleDataDeletionPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(legalDataDeletionHTML))
}

func (h *Hub) handleCSAEPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(legalCSAEHTML))
}

const legalBaseCSS = `<style>body{font-family:'Segoe UI',system-ui,sans-serif;background:#06080f;color:#f8faff;margin:0;padding:24px;line-height:1.65}.card{max-width:860px;margin:0 auto;background:#0e1526;border:1px solid rgba(0,200,255,0.35);border-radius:18px;padding:28px}h1{color:#ff6b00;margin-top:0}h2{color:#00c8ff;margin-top:24px}a{color:#00f59b}ul{padding-left:20px}.meta{color:#9fb0cc;font-size:.9rem;margin-bottom:18px}</style>`

const legalPrivacyHTML = `<!DOCTYPE html><html lang="ro"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Politica de Confidențialitate — Haimana Radio Chat</title>` + legalBaseCSS + `</head><body><div class="card">
<h1>Politica de Confidențialitate — Haimana Radio Chat</h1>
<p class="meta">Ultima actualizare: Decembrie 2026 | Dezvoltator / Operator: GOP Ovidiu | Contact &amp; WhatsApp: +40 766 517 650</p>
<h2>1. Ce date colectăm</h2>
<ul>
<li><strong>Numele de utilizator (pseudonim):</strong> ales de tine la intrarea în chat pentru a te identifica în discuții.</li>
<li><strong>Adresa IP:</strong> colectată automat la conectare strict pentru securitate, prevenirea spam-ului, anti-raid și aplicarea blocărilor (ban).</li>
<li><strong>Mesajele din chat și dedicațiile/preferințele:</strong> conținutul trimis voluntar în camerele publice, mesajele private (1-la-1), voturile de melodii/sondaje și recenziile.</li>
<li><strong>Poza de profil (Avatar):</strong> imaginea încărcată opțional de utilizator.</li>
<li><strong>Mesajele vocale:</strong> înregistrările audio trimise opțional (doar la apăsarea butonului de microfon).</li>
<li><strong>Ziua și luna nașterii (opțional):</strong> dacă alegi să le completezi în mini-profil pentru urarea automată de „La Mulți Ani”.</li>
</ul>
<h2>2. Cât timp păstrăm datele</h2>
<ul>
<li><strong>Mesajele obișnuite (fără abateri):</strong> se șterg automat zilnic, la miezul nopții.</li>
<li><strong>Mesajele vocale:</strong> se șterg automat după 24 de ore.</li>
<li><strong>Mesajele care conțin cuvinte interzise / abateri:</strong> se păstrează maximum 30 de zile pentru moderare și securitate.</li>
<li><strong>Statisticile săptămânale (clasamente):</strong> se păstrează maximum 3 luni, apoi se șterg automat.</li>
<li><strong>Jurnalul de conectări (IP) și blocările:</strong> păstrate strict cât este necesar pentru securitatea platformei.</li>
</ul>
<h2>3. Cum folosim datele și securitatea</h2>
<p>Datele <strong>nu sunt vândute, închiriate sau partajate</strong> către terți în scop publicitar. Comunicarea cu serverul este criptată prin HTTPS/WSS. Datele sunt stocate pe serverul propriu Haimana Radio.</p>
<h2>4. Drepturile tale și ștergerea datelor</h2>
<p>Poți solicita oricând ștergerea profilului, a avatarului și a datelor asociate (mesaje, IP-uri) consultând pagina <a href="/data-deletion">Ștergerea Datelor</a> sau contactându-ne direct la <strong>+40 766 517 650</strong> (telefon / WhatsApp).</p>
</div></body></html>`

const legalTermsHTML = `<!DOCTYPE html><html lang="ro"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Termeni și Condiții — Haimana Radio Chat</title>` + legalBaseCSS + `</head><body><div class="card">
<h1>Termeni și Condiții (EULA) — Haimana Radio Chat</h1>
<p class="meta">Ultima actualizare: Decembrie 2026 | Operator: GOP Ovidiu</p>
<h2>1. Politica de toleranță zero</h2>
<p>Haimana Radio Chat aplică o politică de <strong>toleranță zero</strong> față de conținutul abuziv, hărțuire, discurs instigator la ură, limbaj licențios, amenințări, spam, reclame nesolicitate, conținut explicit sau ilegal.</p>
<h2>2. Raportare și blocare</h2>
<p>Utilizatorii pot raporta instant orice mesaj sau persoană folosind butonul <strong>🚩 Raportează</strong> și pot bloca utilizatorii nedoriți prin funcția <strong>🚫 Ignore</strong> (blochează mesajele private). Echipa Staff analizează și rezolvă rapoartele în cel mai scurt timp (maximum 24 de ore).</p>
<h2>3. Moderare și sancțiuni</h2>
<p>Echipa de moderare (Fondator, Admini, Moderatori) își rezervă dreptul de a șterge mesaje și de a aplica sancțiuni (mute, kick, ban temporar sau permanent) fără notificare prealabilă pentru încălcarea acestor reguli.</p>
<h2>4. Limitarea vârstei</h2>
<p>Serviciul de chat este destinat exclusiv persoanelor cu vârsta de cel puțin <strong>16 ani</strong> (recomandat 18+).</p>
<h2>5. Contact</h2>
<p>Pentru sesizări sau întrebări: GOP Ovidiu — Telefon / WhatsApp: <strong>+40 766 517 650</strong>.</p>
</div></body></html>`

const legalDataDeletionHTML = `<!DOCTYPE html><html lang="ro"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Ștergerea Datelor — Haimana Radio Chat</title>` + legalBaseCSS + `</head><body><div class="card">
<h1>Procedura de Ștergere a Datelor — Haimana Radio Chat</h1>
<p class="meta">Operator: GOP Ovidiu | Contact &amp; WhatsApp: +40 766 517 650</p>
<h2>Cum poți solicita ștergerea datelor tale</h2>
<p>Pentru a solicita ștergerea completă a profilului și a datelor asociate (avatar, mesaje, status, zi de naștere opțională, statistici și înregistrări IP din loguri), ne poți contacta direct prin:</p>
<ul>
<li><strong>WhatsApp / Telefon:</strong> <strong>+40 766 517 650</strong></li>
<li><strong>Contact direct în aplicație:</strong> din meniul <em>Echipa Staff → Contactează Fondatorul</em>.</li>
</ul>
<h2>Ce informații să incluzi în cerere</h2>
<ul>
<li>Numele exact de utilizator (pseudonimul) folosit în chat.</li>
<li>Mențiunea clară: <em>„Solicit ștergerea datelor asociate contului meu de pe Haimana Radio Chat”</em>.</li>
</ul>
<h2>Termen de procesare</h2>
<p>Cererile de ștergere sunt procesate în termen de maximum <strong>72 de ore</strong> (cel mult 7 zile în situații excepționale). După confirmare, datele sunt eliminate definitiv din baza de date și de pe disc (cu excepția cazurilor în care legea impune păstrarea pentru securitate/prevenirea abuzurilor).</p>
</div></body></html>`

const legalCSAEHTML = `<!DOCTYPE html><html lang="ro"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Standarde Siguranța Copiilor (CSAE) — Haimana Radio Chat</title>` + legalBaseCSS + `</head><body><div class="card">
<h1>Standarde privind Siguranța Copiilor (CSAE) — Haimana Radio Chat</h1>
<p class="meta">Operator: GOP Ovidiu | Contact de urgență / WhatsApp: +40 766 517 650</p>
<h2>1. Interzicere strictă</h2>
<p>Haimana Radio Chat interzice cu desăvârșire orice formă de exploatare sau abuz sexual asupra copiilor (CSAE / CSAM). Aplicația nu este destinată copiilor sub 16 ani.</p>
<h2>2. Mecanisme de prevenire și moderare</h2>
<ul>
<li>Filtru automat de cuvinte interzise cu alerte în timp real pentru echipa Staff.</li>
<li>Buton vizibil <strong>🚩 Raportează</strong> pe fiecare mesaj și profil pentru semnalarea imediată a oricărui comportament suspect.</li>
<li>Funcție de blocare (<strong>Ignore</strong>) și moderare activă cu sancțiuni de blocare permanentă (IP + nume).</li>
<li>Încărcarea de fișiere (Transfer 10GB / Dosare 10GB) este restricționată exclusiv echipei Staff.</li>
</ul>
<h2>3. Raportare către autorități</h2>
<p>Orice incident suspectat de CSAE este eliminat imediat, contul/IP-ul este blocat permanent, iar cazul este raportat autorităților competente naționale și internaționale conform legii.</p>
<h2>4. Punct de contact dedicat</h2>
<p>Pentru raportări urgente privind siguranța copiilor, contactați direct operatorul: <strong>GOP Ovidiu</strong> — Telefon / WhatsApp: <strong>+40 766 517 650</strong>.</p>
</div></body></html>`
