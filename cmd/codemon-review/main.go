package main

import (
	"bytes"
	"embed"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vvadithya/codemon-monitor/internal/format"
)

//go:embed web/admin.html
var adminFS embed.FS

type scannedFile struct {
	ID    int                 `json:"id"`
	Audit *format.AuditResult `json:"audit"`
}

type scanSummary struct {
	TotalFiles      int `json:"total_files"`
	ChainValidCount int `json:"chain_valid_count"`
	FlaggedCount    int `json:"flagged_count"`
	LargePasteTotal int `json:"large_paste_total"`
	IgnoredNonCDMN  int `json:"ignored_non_cdmn"`
	TotalSizeBytes  int64 `json:"total_size_bytes"`
}

type viewerFrame struct {
	Index         int      `json:"index"`
	Seq           uint64   `json:"seq"`
	WallUTCMs     int64    `json:"wall_utc_ms"`
	JPEGIndex     int      `json:"jpeg_index"`
	Unchanged     bool     `json:"unchanged"`
	Blank         bool     `json:"blank"`
	DisplayCount  int      `json:"display_count"`
	ActiveWindow  string   `json:"active_window"`
	ActiveProcess string   `json:"active_process"`
	Processes     []string `json:"processes,omitempty"`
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
	mu           sync.Mutex
	folder       string
	files        []scannedFile
	summary      scanSummary
	cache        map[int]*cachedInspection
	currentKeyID string
}

func newAdminState() *adminState {
	return &adminState{
		cache: make(map[int]*cachedInspection),
	}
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

func runAdminServer(initialFolder, autoSelectFile string) error {
	htmlBytes, err := adminFS.ReadFile("web/admin.html")
	if err != nil {
		return err
	}
	state := newAdminState()

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(htmlBytes)
	})

	mux.HandleFunc("/api/config", func(w http.ResponseWriter, r *http.Request) {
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
		writeJSON(w, http.StatusOK, map[string]any{
			"has_embedded_key": format.HasEmbeddedKey(),
			"default_folder":   defDir,
			"auto_select_file": autoSelectFile,
			"os":               runtime.GOOS,
		})
	})

	mux.HandleFunc("/api/pick-folder", func(w http.ResponseWriter, r *http.Request) {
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
	})

	mux.HandleFunc("/api/scan", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "POST required"})
			return
		}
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
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Contest Key is required. Paste the 64-character hex key from your .contest-key file."})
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

		// If every .cdmn file failed AES-GCM decryption on the very first frame (seq 0),
		// reject cleanly so the UI stays on the setup screen with a clear message.
		if summary.TotalFiles > 0 && summary.ChainValidCount == 0 {
			allDecryptFailed := true
			for _, sf := range files {
				if sf.Audit.ChainValid || !strings.Contains(sf.Audit.ChainError, "frame decryption/authentication failed at seq 0") {
					allDecryptFailed = false
					break
				}
			}
			if allDecryptFailed {
				writeJSON(w, http.StatusUnauthorized, map[string]any{
					"error": fmt.Sprintf("Wrong Contest Key — none of the %d .cdmn file(s) in this folder could be decrypted. Double-check your 64-character hex .contest-key.", summary.TotalFiles),
				})
				return
			}
		}

		state.mu.Lock()
		state.folder = folder
		state.files = files
		state.summary = summary
		state.cache = make(map[int]*cachedInspection)
		state.currentKeyID = req.ContestKey
		state.mu.Unlock()

		writeJSON(w, http.StatusOK, map[string]any{
			"folder":  folder,
			"summary": summary,
			"files":   files,
		})
	})

	mux.HandleFunc("/api/export.csv", func(w http.ResponseWriter, r *http.Request) {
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
			"chain_valid", "sealed", "unclean_shutdown", "duration_min", "max_gap_sec",
			"clock_skew", "resume_count", "screenshots", "blank_pct",
			"large_pastes", "total_clipboard_events", "file_size_mb",
			"top_active_windows", "flags",
		})
		for _, sf := range files {
			res := sf.Audit
			_ = cw.Write([]string{
				res.Filename,
				res.RollNumber,
				res.Name,
				res.CFHandle,
				strconv.FormatBool(res.FilenameMatches),
				strconv.FormatBool(res.ChainValid),
				strconv.FormatBool(res.Sealed),
				strconv.FormatBool(res.UncleanShutdown),
				fmt.Sprintf("%.2f", res.DurationSec/60.0),
				fmt.Sprintf("%.1f", res.MaxGapSec),
				strconv.FormatBool(res.ClockSkewDetected),
				strconv.Itoa(res.ResumeCount),
				strconv.Itoa(res.TotalScreenshots),
				fmt.Sprintf("%.1f", res.BlankPct),
				strconv.Itoa(res.LargeClipboardCount),
				strconv.Itoa(res.TotalClipboardEvents),
				fmt.Sprintf("%.2f", float64(res.FileSizeBytes)/(1024*1024)),
				strings.Join(res.TopApps, " | "),
				strings.Join(res.Flags, "; "),
			})
		}
		cw.Flush()
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="audit_report.csv"`)
		_, _ = w.Write(buf.Bytes())
	})

	mux.HandleFunc("/api/inspect/", func(w http.ResponseWriter, r *http.Request) {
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
	})

	mux.HandleFunc("/api/frame/", func(w http.ResponseWriter, r *http.Request) {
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
		w.Header().Set("Cache-Control", "public, max-age=3600")
		_, _ = w.Write(ins.jpegs[jIdx])
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	url := fmt.Sprintf("http://%s", ln.Addr().String())
	fmt.Println("==========================================")
	fmt.Println("  CodeMon Admin Console is running")
	fmt.Printf("  UI URL: %s\n", url)
	fmt.Println("  Press Ctrl+C (or close this window) to stop.")
	fmt.Println("==========================================")

	if os.Getenv("CODEMON_NO_BROWSER") == "" {
		go func() {
			time.Sleep(250 * time.Millisecond)
			openBrowser(url)
		}()
	}
	return http.Serve(ln, mux)
}

func (s *adminState) loadInspection(id int) (*cachedInspection, error) {
	s.mu.Lock()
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
	// Keep cache bounded (~6 recently viewed files) so RAM stays light.
	if len(s.cache) >= 6 {
		s.cache = make(map[int]*cachedInspection)
	}
	s.cache[id] = ins
	s.mu.Unlock()
	return ins, nil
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

	var files []scannedFile
	sum := scanSummary{IgnoredNonCDMN: ignored}
	for i, p := range paths {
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
		files = append(files, scannedFile{ID: i, Audit: res})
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

		switch rec.Type {
		case format.TypeScreenshot:
			jpegIdx := len(jpegs) - 1
			if !rec.Unchanged && len(rec.JPEGBytes) > 0 {
				cp := make([]byte, len(rec.JPEGBytes))
				copy(cp, rec.JPEGBytes)
				jpegs = append(jpegs, cp)
				jpegIdx = len(jpegs) - 1
			}
			frames = append(frames, viewerFrame{
				Index:         len(frames),
				Seq:           rec.Seq,
				WallUTCMs:     rec.WallUTCMs,
				JPEGIndex:     jpegIdx,
				Unchanged:     rec.Unchanged,
				Blank:         rec.Blank,
				DisplayCount:  rec.DisplayCount,
				ActiveWindow:  lastWindow,
				ActiveProcess: lastProcess,
				Processes:     lastProcs,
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
		"chain_valid", "sealed", "unclean_shutdown", "duration_min", "max_gap_sec",
		"clock_skew", "resume_count", "screenshots", "blank_pct",
		"large_pastes", "total_clipboard_events", "file_size_mb",
		"top_active_windows", "flags",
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
			res.Filename, res.RollNumber, res.Name, res.CFHandle,
			strconv.FormatBool(res.FilenameMatches), strconv.FormatBool(res.ChainValid),
			strconv.FormatBool(res.Sealed), strconv.FormatBool(res.UncleanShutdown),
			fmt.Sprintf("%.2f", res.DurationSec/60.0), fmt.Sprintf("%.1f", res.MaxGapSec),
			strconv.FormatBool(res.ClockSkewDetected), strconv.Itoa(res.ResumeCount),
			strconv.Itoa(res.TotalScreenshots), fmt.Sprintf("%.1f", res.BlankPct),
			strconv.Itoa(res.LargeClipboardCount), strconv.Itoa(res.TotalClipboardEvents),
			fmt.Sprintf("%.2f", float64(res.FileSizeBytes)/(1024*1024)),
			strings.Join(res.TopApps, " | "), strings.Join(res.Flags, "; "),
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
	w.Header().Set("Cache-Control", "no-store")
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
