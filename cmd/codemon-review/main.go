package main

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/vvadithya/codemon-monitor/internal/format"
)

//go:embed web/admin.html
var adminFS embed.FS

const (
	sessionCookieName = "codemon_admin_session"
	idleTimeout       = 15 * time.Minute
	maxFailedAttempts = 5
	lockoutDuration   = 30 * time.Second
	maxRequestBody    = 1 << 20 // 1 MiB
)

type scannedFile struct {
	ID    int                 `json:"id"`
	Audit *format.AuditResult `json:"audit"`
}

type scanSummary struct {
	TotalFiles      int   `json:"total_files"`
	ChainValidCount int   `json:"chain_valid_count"`
	FlaggedCount    int   `json:"flagged_count"`
	LargePasteTotal int   `json:"large_paste_total"`
	IgnoredNonCDMN  int   `json:"ignored_non_cdmn"`
	TotalSizeBytes  int64 `json:"total_size_bytes"`
}

type viewerFrame struct {
	Index          int      `json:"index"`
	Seq            uint64   `json:"seq"`
	WallUTCMs      int64    `json:"wall_utc_ms"`
	JPEGIndex      int      `json:"jpeg_index"`
	Unchanged      bool     `json:"unchanged"`
	Blank          bool     `json:"blank"`
	DisplayCount   int      `json:"display_count"`
	ActiveWindow   string   `json:"active_window"`
	ActiveProcess  string   `json:"active_process"`
	Processes      []string `json:"processes,omitempty"`
	ClipboardLen   int      `json:"clipboard_len,omitempty"`
	ClipboardLines int      `json:"clipboard_lines,omitempty"`
	ClipboardHash  string   `json:"clipboard_hash,omitempty"`
	ClipboardText  string   `json:"clipboard_text,omitempty"`
}

type viewerEvent struct {
	Kind           string  `json:"kind"`
	WallUTCMs      int64   `json:"wall_utc_ms"`
	NearestFrame   int     `json:"nearest_frame"`
	Summary        string  `json:"summary"`
	Detail         string  `json:"detail,omitempty"`
	ActiveWindow   string  `json:"active_window,omitempty"`
	ClipboardLen   int     `json:"clipboard_len,omitempty"`
	ClipboardLines int     `json:"clipboard_lines,omitempty"`
	DowntimeSec    float64 `json:"downtime_sec,omitempty"`
}

type cachedInspection struct {
	Audit  *format.AuditResult `json:"audit"`
	Frames []viewerFrame       `json:"frames"`
	Events []viewerEvent       `json:"events"`
	jpegs  [][]byte
}

type adminState struct {
	mu                sync.Mutex
	folder            string
	files             []scannedFile
	summary           scanSummary
	cache             map[int]*cachedInspection
	unlocked          bool
	lastActivity      time.Time
	failedKeyAttempts int
	lockoutUntil      time.Time
}

func newAdminState() *adminState {
	return &adminState{
		cache:        make(map[int]*cachedInspection),
		lastActivity: time.Now(),
	}
}

func (s *adminState) touch() {
	s.mu.Lock()
	s.lastActivity = time.Now()
	s.mu.Unlock()
}

// LockAndWipe zeroes the in-memory contest key and drops all cached frames/JPEGs/audit rows.
func (s *adminState) LockAndWipe() {
	format.ClearRuntimeKey()
	s.mu.Lock()
	for _, ins := range s.cache {
		for _, jb := range ins.jpegs {
			for i := range jb {
				jb[i] = 0
			}
		}
		ins.jpegs = nil
		ins.Frames = nil
		ins.Events = nil
	}
	s.cache = make(map[int]*cachedInspection)
	s.files = nil
	s.summary = scanSummary{}
	s.folder = ""
	s.unlocked = false
	s.mu.Unlock()
}

func randTokenHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func constTimeEq(a, b string) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func main() {
	// Keep optional CLI shortcuts working for power users.
	if len(os.Args) >= 3 {
		switch strings.ToLower(os.Args[1]) {
		case "audit":
			if err := runCLIAudit(os.Args[2]); err != nil {
				log.Fatalf("Audit failed: %v", err)
			}
			return
		case "view":
			if err := runAdminServer(filepath.Dir(os.Args[2]), os.Args[2]); err != nil {
				log.Fatalf("Admin UI failed: %v", err)
			}
			return
		}
	}

	if err := runAdminServer("", ""); err != nil {
		log.Fatalf("Admin UI failed: %v", err)
	}
}

func setSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, private")
	w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
}

func runAdminServer(initialFolder, autoSelectFile string) error {
	htmlBytes, err := adminFS.ReadFile("web/admin.html")
	if err != nil {
		return err
	}

	bootstrapToken, err := randTokenHex(32)
	if err != nil {
		return err
	}
	sessionToken, err := randTokenHex(32)
	if err != nil {
		return err
	}
	csrfToken, err := randTokenHex(32)
	if err != nil {
		return err
	}

	var bootstrapMu sync.Mutex
	bootstrapUsed := false

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	expectedHost := ln.Addr().String()
	expectedOrigin := "http://" + expectedHost
	launchURL := expectedOrigin + "/?token=" + bootstrapToken

	state := newAdminState()

	// Idle auto-lock goroutine: wipes runtime key & cached student frames after 15m inactivity.
	stopIdle := make(chan struct{})
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-stopIdle:
				return
			case <-t.C:
				state.mu.Lock()
				shouldLock := state.unlocked && time.Since(state.lastActivity) > idleTimeout
				state.mu.Unlock()
				if shouldLock {
					fmt.Println("Idle timeout reached (15m) — locking Admin Console and wiping RAM.")
					state.LockAndWipe()
				}
			}
		}
	}()

	hasValidSession := func(r *http.Request) bool {
		c, err := r.Cookie(sessionCookieName)
		if err != nil {
			return false
		}
		return constTimeEq(c.Value, sessionToken)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if tok := r.URL.Query().Get("token"); tok != "" {
			bootstrapMu.Lock()
			ok := !bootstrapUsed && constTimeEq(tok, bootstrapToken)
			if ok {
				bootstrapUsed = true
			}
			bootstrapMu.Unlock()
			if !ok {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`<!doctype html><html><body style="font-family:system-ui;background:#0f172a;color:#e2e8f0;padding:40px"><h2>Unauthorized</h2><p>This one-time launch token is invalid or already used. Open the launch URL printed in the CodeMon Admin console.</p></body></html>`))
				return
			}
			http.SetCookie(w, &http.Cookie{
				Name:     sessionCookieName,
				Value:    sessionToken,
				Path:     "/",
				HttpOnly: true,
				SameSite: http.SameSiteStrictMode,
			})
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		if !hasValidSession(r) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`<!doctype html><html><body style="font-family:system-ui;background:#0f172a;color:#e2e8f0;padding:40px"><h2>Unauthorized</h2><p>Please launch CodeMon Admin using the one-time URL printed in the console window.</p></body></html>`))
			return
		}
		state.touch()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(htmlBytes)
	})

	requireAuthAPI := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !hasValidSession(r) {
				writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "Unauthorized session. Reopen the launch URL from the console."})
				return
			}
			if r.Method == http.MethodPost {
				if orig := r.Header.Get("Origin"); orig != "" && orig != expectedOrigin {
					writeJSON(w, http.StatusForbidden, map[string]any{"error": "Invalid Origin header."})
					return
				}
				if !constTimeEq(r.Header.Get("X-CSRF-Token"), csrfToken) {
					writeJSON(w, http.StatusForbidden, map[string]any{"error": "Invalid or missing CSRF token."})
					return
				}
				r.Body = http.MaxBytesReader(w, r.Body, maxRequestBody)
			}
			state.touch()
			next(w, r)
		}
	}

	mux.HandleFunc("/api/config", requireAuthAPI(func(w http.ResponseWriter, r *http.Request) {
		defDir := initialFolder
		if defDir == "" {
			if home, err := os.UserHomeDir(); err == nil && home != "" {
				dl := filepath.Join(home, "Downloads")
				if st, err := os.Stat(dl); err == nil && st.IsDir() {
					defDir = dl
				} else {
					defDir = home
				}
			}
		}
		state.mu.Lock()
		unlocked := state.unlocked
		state.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"has_embedded_key": format.HasEmbeddedKey(),
			"default_folder":   defDir,
			"auto_select_file": autoSelectFile,
			"os":               runtime.GOOS,
			"csrf_token":       csrfToken,
			"idle_timeout_min": int(idleTimeout.Minutes()),
			"unlocked":         unlocked,
		})
	}))

	mux.HandleFunc("/api/lock", requireAuthAPI(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "POST required"})
			return
		}
		state.LockAndWipe()
		writeJSON(w, http.StatusOK, map[string]any{"locked": true})
	}))

	mux.HandleFunc("/api/pick-folder", requireAuthAPI(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "POST required"})
			return
		}
		picked, err := pickFolderDialog()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"path": picked})
	}))

	mux.HandleFunc("/api/scan", requireAuthAPI(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "POST required"})
			return
		}

		// Brute-force lockout check.
		state.mu.Lock()
		if time.Now().Before(state.lockoutUntil) {
			wait := int(time.Until(state.lockoutUntil).Seconds()) + 1
			state.mu.Unlock()
			w.Header().Set("Retry-After", strconv.Itoa(wait))
			writeJSON(w, http.StatusTooManyRequests, map[string]any{
				"error": fmt.Sprintf("Too many wrong key attempts. Locked for %d second(s).", wait),
			})
			return
		}
		state.mu.Unlock()

		var req struct {
			Folder     string `json:"folder"`
			ContestKey string `json:"contest_key"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Invalid JSON request."})
			return
		}
		folder := strings.TrimSpace(req.Folder)
		if folder == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Please select or enter a submissions folder."})
			return
		}
		st, err := os.Stat(folder)
		if err != nil || !st.IsDir() {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("Folder not found: %s", folder)})
			return
		}
		if !format.HasEmbeddedKey() && strings.TrimSpace(req.ContestKey) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Contest Key is required. Paste the full '<64-hex AES>:<64-hex Ed25519 public key>' from your .contest-key file."})
			return
		}
		if err := format.SetRuntimeKey(req.ContestKey); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}

		files, summary, err := scanFolder(folder)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}

		// If every .cdmn file failed AES-GCM decryption or Ed25519 signature verification at seq 0,
		// count a failed key attempt and return 401 (or 429 after 5 consecutive failures).
		if summary.TotalFiles > 0 && summary.ChainValidCount == 0 {
			allDecryptFailed := true
			for _, sf := range files {
				ce := sf.Audit.ChainError
				sigFail := strings.Contains(ce, format.ErrBadSignature.Error()+" at seq 0") || strings.Contains(ce, "missing Ed25519 verify public key")
				decFail := strings.Contains(ce, format.ErrDecrypt.Error()+" at seq 0")
				if sf.Audit.ChainValid || (!sigFail && !decFail) {
					allDecryptFailed = false
					break
				}
			}
			if allDecryptFailed {
				format.ClearRuntimeKey()
				state.mu.Lock()
				state.failedKeyAttempts++
				attempts := state.failedKeyAttempts
				if attempts >= maxFailedAttempts {
					state.lockoutUntil = time.Now().Add(lockoutDuration)
					state.failedKeyAttempts = 0
					wait := int(lockoutDuration.Seconds())
					state.mu.Unlock()
					w.Header().Set("Retry-After", strconv.Itoa(wait))
					writeJSON(w, http.StatusUnauthorized, map[string]any{
						"error": fmt.Sprintf("Wrong Contest Key (%d/%d attempts). Console rate-limited for %d seconds.", attempts, maxFailedAttempts, wait),
					})
					return
				}
				rem := maxFailedAttempts - attempts
				state.mu.Unlock()
				writeJSON(w, http.StatusUnauthorized, map[string]any{
					"error": fmt.Sprintf("Wrong Contest Key — none of the %d .cdmn file(s) could be decrypted (%d attempt(s) left before 30s cooldown).", summary.TotalFiles, rem),
				})
				return
			}
		}

		state.mu.Lock()
		state.folder = folder
		state.files = files
		state.summary = summary
		state.cache = make(map[int]*cachedInspection)
		state.unlocked = true
		state.failedKeyAttempts = 0
		state.lockoutUntil = time.Time{}
		state.lastActivity = time.Now()
		state.mu.Unlock()

		writeJSON(w, http.StatusOK, map[string]any{
			"folder":  folder,
			"summary": summary,
			"files":   files,
		})
	}))

	mux.HandleFunc("/api/export.csv", requireAuthAPI(func(w http.ResponseWriter, r *http.Request) {
		state.mu.Lock()
		files := make([]scannedFile, len(state.files))
		copy(files, state.files)
		state.mu.Unlock()

		if len(files) == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "No scanned submissions to export."})
			return
		}
		var buf bytes.Buffer
		cw := csv.NewWriter(&buf)
		_ = cw.Write([]string{
			"filename", "roll_number", "name", "cf_handle", "filename_match",
			"chain_valid", "signed", "signature_valid", "sealed", "unclean_shutdown",
			"duration_min", "max_gap_sec", "clock_skew", "resume_count", "tamper_alerts",
			"screenshots", "blank_pct", "large_pastes", "total_clipboard_events",
			"file_size_mb", "file_sha256", "top_active_windows", "flags",
		})
		for _, sf := range files {
			res := sf.Audit
			_ = cw.Write([]string{
				sanitizeCSVCell(res.Filename),
				sanitizeCSVCell(res.RollNumber),
				sanitizeCSVCell(res.Name),
				sanitizeCSVCell(res.CFHandle),
				strconv.FormatBool(res.FilenameMatches),
				strconv.FormatBool(res.ChainValid),
				strconv.FormatBool(res.Signed),
				strconv.FormatBool(res.SignatureValid),
				strconv.FormatBool(res.Sealed),
				strconv.FormatBool(res.UncleanShutdown),
				fmt.Sprintf("%.2f", res.DurationSec/60.0),
				fmt.Sprintf("%.1f", res.MaxGapSec),
				strconv.FormatBool(res.ClockSkewDetected),
				strconv.Itoa(res.ResumeCount),
				strconv.Itoa(res.TamperAlertCount),
				strconv.Itoa(res.TotalScreenshots),
				fmt.Sprintf("%.1f", res.BlankPct),
				strconv.Itoa(res.LargeClipboardCount),
				strconv.Itoa(res.TotalClipboardEvents),
				fmt.Sprintf("%.2f", float64(res.FileSizeBytes)/(1024*1024)),
				sanitizeCSVCell(res.FileSHA256),
				sanitizeCSVCell(strings.Join(res.TopApps, " | ")),
				sanitizeCSVCell(strings.Join(res.Flags, "; ")),
			})
		}
		cw.Flush()
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="audit_report.csv"`)
		_, _ = w.Write(buf.Bytes())
	}))

	mux.HandleFunc("/api/export-log/", requireAuthAPI(func(w http.ResponseWriter, r *http.Request) {
		idStr := strings.TrimPrefix(r.URL.Path, "/api/export-log/")
		id, err := strconv.Atoi(idStr)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Invalid submission ID"})
			return
		}
		state.mu.Lock()
		if !state.unlocked {
			state.mu.Unlock()
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "Console is locked; re-enter Contest Key."})
			return
		}
		if id < 0 || id >= len(state.files) {
			state.mu.Unlock()
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "Submission not found"})
			return
		}
		path := state.files[id].Audit.Path
		state.mu.Unlock()

		logText, audit, err := format.BuildAILog(path)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		base := strings.TrimSuffix(audit.Filename, filepath.Ext(audit.Filename))
		outName := format.SanitizeToken(base) + ".log"
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, outName))
		_, _ = w.Write([]byte(logText))
	}))

	mux.HandleFunc("/api/export-logs.zip", requireAuthAPI(func(w http.ResponseWriter, r *http.Request) {
		state.mu.Lock()
		if !state.unlocked {
			state.mu.Unlock()
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "Console is locked; re-enter Contest Key."})
			return
		}
		folder := state.folder
		files := make([]scannedFile, len(state.files))
		copy(files, state.files)
		state.mu.Unlock()

		if len(files) == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "No scanned submissions to export."})
			return
		}

		type logBuildResult struct {
			logText string
			audit   *format.AuditResult
			err     error
		}
		built := make([]logBuildResult, len(files))
		workers := runtime.NumCPU()
		if workers > 8 {
			workers = 8
		}
		if workers < 1 {
			workers = 1
		}
		if workers > len(files) {
			workers = len(files)
		}
		jobs := make(chan int, len(files))
		for i := range files {
			jobs <- i
		}
		close(jobs)
		var wg sync.WaitGroup
		wg.Add(workers)
		for w := 0; w < workers; w++ {
			go func() {
				defer wg.Done()
				for i := range jobs {
					lt, au, err := format.BuildAILog(files[i].Audit.Path)
					built[i] = logBuildResult{logText: lt, audit: au, err: err}
				}
			}()
		}
		wg.Wait()

		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		results := make([]*format.AuditResult, 0, len(files))
		usedNames := make(map[string]int)

		for i, sf := range files {
			b := built[i]
			if b.err != nil {
				results = append(results, sf.Audit)
				continue
			}
			results = append(results, b.audit)
			base := format.SanitizeToken(strings.TrimSuffix(b.audit.Filename, filepath.Ext(b.audit.Filename)))
			name := base + ".log"
			if n := usedNames[name]; n > 0 {
				name = fmt.Sprintf("%s_%d.log", base, n+1)
			}
			usedNames[name]++
			zf, err := zw.Create(name)
			if err != nil {
				continue
			}
			_, _ = zf.Write([]byte(b.logText))
		}

		if ov, err := zw.Create("00_CONTEST_OVERVIEW.log"); err == nil {
			_, _ = ov.Write([]byte(format.BuildContestOverviewLog(folder, results)))
		}
		if err := zw.Close(); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}

		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", `attachment; filename="codemon_ai_logs.zip"`)
		_, _ = w.Write(buf.Bytes())
	}))

	mux.HandleFunc("/api/inspect/", requireAuthAPI(func(w http.ResponseWriter, r *http.Request) {
		idStr := strings.TrimPrefix(r.URL.Path, "/api/inspect/")
		id, err := strconv.Atoi(idStr)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Invalid submission ID"})
			return
		}
		ins, err := state.loadInspection(id)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"id":     id,
			"audit":  ins.Audit,
			"frames": ins.Frames,
			"events": ins.Events,
		})
	}))

	mux.HandleFunc("/api/frame/", requireAuthAPI(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/frame/"), "/")
		if len(parts) != 2 {
			http.NotFound(w, r)
			return
		}
		id, err1 := strconv.Atoi(parts[0])
		jIdx, err2 := strconv.Atoi(parts[1])
		if err1 != nil || err2 != nil {
			http.NotFound(w, r)
			return
		}
		ins, err := state.loadInspection(id)
		if err != nil || jIdx < 0 || jIdx >= len(ins.jpegs) {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "image/jpeg")
		// Keep decrypted screenshots out of disk caches.
		_, _ = w.Write(ins.jpegs[jIdx])
	}))

	// Outer middleware: strict Host check (anti-DNS-rebinding) + OWASP security headers.
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w)
		if r.Host != expectedHost {
			http.Error(w, "Forbidden: invalid Host header", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      5 * time.Minute,
		IdleTimeout:       60 * time.Second,
	}

	// Wipe RAM on Ctrl+C / SIGTERM.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		close(stopIdle)
		state.LockAndWipe()
		_ = srv.Close()
		os.Exit(0)
	}()

	fmt.Println("============================================================")
	fmt.Println("  CodeMon Admin Console (Hardened Local Session)")
	fmt.Printf("  Launch URL: %s\n", launchURL)
	fmt.Println("  Security: One-time token | HttpOnly+Strict | CSRF | CSP")
	fmt.Println("            5-attempt rate limit | 15m idle auto-lock")
	fmt.Println("  Press Ctrl+C (or close this window) to lock & wipe RAM.")
	fmt.Println("============================================================")

	if os.Getenv("CODEMON_NO_BROWSER") == "" {
		go func() {
			time.Sleep(250 * time.Millisecond)
			openBrowser(launchURL)
		}()
	}
	err = srv.Serve(ln)
	close(stopIdle)
	state.LockAndWipe()
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

func (s *adminState) loadInspection(id int) (*cachedInspection, error) {
	s.mu.Lock()
	if !s.unlocked {
		s.mu.Unlock()
		return nil, fmt.Errorf("console is locked; re-enter Contest Key")
	}
	if ins, ok := s.cache[id]; ok {
		s.mu.Unlock()
		return ins, nil
	}
	if id < 0 || id >= len(s.files) {
		s.mu.Unlock()
		return nil, fmt.Errorf("submission %d not found", id)
	}
	path := s.files[id].Audit.Path
	s.mu.Unlock()

	ins, err := buildInspection(path)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	if len(s.cache) >= 3 {
		for _, old := range s.cache {
			for _, jb := range old.jpegs {
				for i := range jb {
					jb[i] = 0
				}
			}
		}
		s.cache = make(map[int]*cachedInspection)
	}
	s.cache[id] = ins
	s.mu.Unlock()
	return ins, nil
}

// sanitizeCSVCell defends against CSV formula injection (Excel / Google Sheets).
func sanitizeCSVCell(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

func scanFolder(dir string) ([]scannedFile, scanSummary, error) {
	var paths []string
	var ignored int
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if strings.HasSuffix(strings.ToLower(d.Name()), ".cdmn") {
			paths = append(paths, path)
		} else {
			ignored++
		}
		return nil
	})
	if err != nil {
		return nil, scanSummary{}, err
	}
	sort.Strings(paths)

	files := make([]scannedFile, len(paths))
	if len(paths) > 0 {
		workers := runtime.NumCPU()
		if workers > 8 {
			workers = 8
		}
		if workers < 1 {
			workers = 1
		}
		if workers > len(paths) {
			workers = len(paths)
		}
		jobs := make(chan int, len(paths))
		for i := range paths {
			jobs <- i
		}
		close(jobs)
		var wg sync.WaitGroup
		wg.Add(workers)
		for w := 0; w < workers; w++ {
			go func() {
				defer wg.Done()
				for i := range jobs {
					p := paths[i]
					res, err := format.AuditFile(p)
					if err != nil {
						res = &format.AuditResult{
							Path:       p,
							Filename:   filepath.Base(p),
							ChainValid: false,
							ChainError: err.Error(),
							Flags:      []string{"READ_ERROR"},
						}
					}
					files[i] = scannedFile{ID: i, Audit: res}
				}
			}()
		}
		wg.Wait()
	}

	sum := scanSummary{IgnoredNonCDMN: ignored}
	for _, sf := range files {
		res := sf.Audit
		sum.TotalFiles++
		sum.TotalSizeBytes += res.FileSizeBytes
		if res.ChainValid {
			sum.ChainValidCount++
		}
		if len(res.Flags) > 0 || !res.ChainValid {
			sum.FlaggedCount++
		}
		sum.LargePasteTotal += res.LargeClipboardCount
	}
	return files, sum, nil
}

func buildInspection(path string) (*cachedInspection, error) {
	var frames []viewerFrame
	var jpegs [][]byte
	var events []viewerEvent
	var lastProcs []string
	var lastWindow, lastProcess string
	clipByHash := make(map[string]string)

	audit, err := format.ReadAll(path, func(rec format.Record) error {
		if rec.ActiveWindow != "" {
			lastWindow = rec.ActiveWindow
		}
		if rec.ActiveProcess != "" {
			lastProcess = rec.ActiveProcess
		}
		if len(rec.Processes) > 0 {
			lastProcs = rec.Processes
		}
		if rec.ClipboardHash != "" && rec.ClipboardText != "" {
			clipByHash[rec.ClipboardHash] = rec.ClipboardText
		}

		switch rec.Type {
		case format.TypeScreenshot:
			jpegIdx := len(jpegs) - 1
			if !rec.Unchanged && len(rec.JPEGBytes) > 0 {
				cp := make([]byte, len(rec.JPEGBytes))
				copy(cp, rec.JPEGBytes)
				jpegs = append(jpegs, cp)
				jpegIdx = len(jpegs) - 1
			}
			clipText := rec.ClipboardText
			if clipText == "" && rec.ClipboardHash != "" {
				clipText = clipByHash[rec.ClipboardHash]
			}
			frames = append(frames, viewerFrame{
				Index:          len(frames),
				Seq:            rec.Seq,
				WallUTCMs:      rec.WallUTCMs,
				JPEGIndex:      jpegIdx,
				Unchanged:      rec.Unchanged,
				Blank:          rec.Blank,
				DisplayCount:   rec.DisplayCount,
				ActiveWindow:   lastWindow,
				ActiveProcess:  lastProcess,
				Processes:      lastProcs,
				ClipboardLen:   rec.ClipboardLen,
				ClipboardLines: rec.ClipboardLines,
				ClipboardHash:  rec.ClipboardHash,
				ClipboardText:  clipText,
			})
		case format.TypeClipboard:
			kind := "CLIPBOARD"
			if rec.ClipboardLen > 200 || rec.ClipboardLines > 10 {
				kind = "LARGE_CLIPBOARD"
			}
			nf := len(frames) - 1
			if nf < 0 {
				nf = 0
			}
			detail := rec.ClipboardText
			if detail == "" {
				detail = fmt.Sprintf("(short single-line copy omitted for privacy; sha256=%s)", rec.ClipboardHash)
			}
			events = append(events, viewerEvent{
				Kind:           kind,
				WallUTCMs:      rec.WallUTCMs,
				NearestFrame:   nf,
				Summary:        fmt.Sprintf("%d chars, %d line(s)", rec.ClipboardLen, rec.ClipboardLines),
				Detail:         detail,
				ActiveWindow:   strings.TrimSpace(rec.ActiveProcess + " " + rec.ActiveWindow),
				ClipboardLen:   rec.ClipboardLen,
				ClipboardLines: rec.ClipboardLines,
			})
		case format.TypeTamperAlert:
			nf := len(frames) - 1
			if nf < 0 {
				nf = 0
			}
			events = append(events, viewerEvent{
				Kind:         "TAMPER_ALERT",
				WallUTCMs:    rec.WallUTCMs,
				NearestFrame: nf,
				Summary:      "Tamper Alert: " + rec.AlertReason,
			})
		case format.TypeSessionResumed:
			nf := len(frames) - 1
			if nf < 0 {
				nf = 0
			}
			events = append(events, viewerEvent{
				Kind:         "RESUMED",
				WallUTCMs:    rec.WallUTCMs,
				NearestFrame: nf,
				Summary:      fmt.Sprintf("Session resumed after %.1fs downtime (trimmed %d partial bytes)", rec.DowntimeSec, rec.TruncatedBytes),
				DowntimeSec:  rec.DowntimeSec,
			})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	for _, g := range audit.Gaps {
		if g.Resumed {
			continue
		}
		nf := 0
		for i, fr := range frames {
			if fr.WallUTCMs >= g.FromWallMs {
				nf = i
				break
			}
		}
		events = append(events, viewerEvent{
			Kind:         "GAP",
			WallUTCMs:    g.FromWallMs,
			NearestFrame: nf,
			Summary:      fmt.Sprintf("Recording gap: %.1fs", g.GapSec),
		})
	}
	return &cachedInspection{Audit: audit, Frames: frames, Events: events, jpegs: jpegs}, nil
}

func runCLIAudit(dir string) error {
	files, _, err := scanFolder(dir)
	if err != nil {
		return err
	}
	if len(files) == 0 {
		fmt.Printf("No .cdmn files found in %s\n", dir)
		return nil
	}
	csvPath := filepath.Join(dir, "audit_report.csv")
	f, err := os.Create(csvPath)
	if err != nil {
		return err
	}
	defer f.Close()
	cw := csv.NewWriter(f)
	defer cw.Flush()
	_ = cw.Write([]string{
		"filename", "roll_number", "name", "cf_handle", "filename_match",
		"chain_valid", "signed", "signature_valid", "sealed", "unclean_shutdown",
		"duration_min", "max_gap_sec", "clock_skew", "resume_count", "tamper_alerts",
		"screenshots", "blank_pct", "large_pastes", "total_clipboard_events",
		"file_size_mb", "file_sha256", "top_active_windows", "flags",
	})
	fmt.Printf("%-32s %-11s %-6s %-7s %-6s %-8s %s\n", "FILE", "ROLL", "CHAIN", "DUR(m)", "BLANK", "PASTES", "FLAGS")
	fmt.Println(strings.Repeat("-", 96))
	for _, sf := range files {
		res := sf.Audit
		chainStr := "OK"
		if !res.ChainValid {
			chainStr = "BROKEN"
		}
		shortFile := res.Filename
		if len(shortFile) > 30 {
			shortFile = shortFile[:27] + "..."
		}
		fmt.Printf("%-32s %-11s %-6s %7.1f %5.1f%% %-8d %s\n",
			shortFile, res.RollNumber, chainStr, res.DurationSec/60.0, res.BlankPct, res.LargeClipboardCount, strings.Join(res.Flags, "; "))
		_ = cw.Write([]string{
			sanitizeCSVCell(res.Filename),
			sanitizeCSVCell(res.RollNumber),
			sanitizeCSVCell(res.Name),
			sanitizeCSVCell(res.CFHandle),
			strconv.FormatBool(res.FilenameMatches), strconv.FormatBool(res.ChainValid),
			strconv.FormatBool(res.Signed), strconv.FormatBool(res.SignatureValid),
			strconv.FormatBool(res.Sealed), strconv.FormatBool(res.UncleanShutdown),
			fmt.Sprintf("%.2f", res.DurationSec/60.0), fmt.Sprintf("%.1f", res.MaxGapSec),
			strconv.FormatBool(res.ClockSkewDetected), strconv.Itoa(res.ResumeCount),
			strconv.Itoa(res.TamperAlertCount),
			strconv.Itoa(res.TotalScreenshots), fmt.Sprintf("%.1f", res.BlankPct),
			strconv.Itoa(res.LargeClipboardCount), strconv.Itoa(res.TotalClipboardEvents),
			fmt.Sprintf("%.2f", float64(res.FileSizeBytes)/(1024*1024)),
			sanitizeCSVCell(res.FileSHA256),
			sanitizeCSVCell(strings.Join(res.TopApps, " | ")),
			sanitizeCSVCell(strings.Join(res.Flags, "; ")),
		})
	}
	cw.Flush()
	fmt.Printf("\nAudited %d file(s). Report saved to: %s\n", len(files), csvPath)
	return nil
}

func pickFolderDialog() (string, error) {
	switch runtime.GOOS {
	case "windows":
		ps := `Add-Type -AssemblyName System.Windows.Forms; $d = New-Object System.Windows.Forms.FolderBrowserDialog; $d.Description = 'Select the folder containing .cdmn submission files'; $d.ShowNewFolderButton = $false; if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { Write-Output $d.SelectedPath }`
		out, err := exec.Command("powershell", "-NoProfile", "-STA", "-Command", ps).Output()
		if err != nil {
			return "", fmt.Errorf("folder picker failed: %w", err)
		}
		return strings.TrimSpace(string(out)), nil
	case "darwin":
		out, err := exec.Command("osascript", "-e", `POSIX path of (choose folder with prompt "Select folder containing .cdmn files")`).Output()
		if err != nil {
			return "", nil
		}
		return strings.TrimSpace(string(out)), nil
	default:
		out, err := exec.Command("zenity", "--file-selection", "--directory", "--title=Select .cdmn Folder").Output()
		if err != nil {
			return "", fmt.Errorf("folder picker unavailable; paste the folder path manually")
		}
		return strings.TrimSpace(string(out)), nil
	}
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func openBrowser(url string) {
	var c *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		c = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		c = exec.Command("open", url)
	default:
		c = exec.Command("xdg-open", url)
	}
	_ = c.Start()
}
