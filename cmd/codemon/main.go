package main

import (
	"embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/vvadithya/codemon-monitor/internal/capture"
	"github.com/vvadithya/codemon-monitor/internal/lock"
	"github.com/vvadithya/codemon-monitor/internal/recorder"
)

//go:embed web/index.html
var webFS embed.FS

func main() {
	capture.InitPlatform()
	outDir := recorder.DefaultOutputDir()
	lockDir := os.TempDir()

	// Prevent accidental double-launching: open existing browser tab if already running.
	if existingURL, alive := lock.CheckExisting(lockDir); alive {
		fmt.Printf("CodeMon Monitor is already running at %s\n", existingURL)
		openBrowser(existingURL)
		return
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatalf("Failed to bind local UI server: %v", err)
	}
	url := fmt.Sprintf("http://%s", ln.Addr().String())

	lck, err := lock.Acquire(lockDir, url)
	if err != nil {
		log.Printf("Warning: could not write lock file: %v", err)
	}
	defer lck.Release()

	rec := recorder.New(outDir)
	indexHTML, err := webFS.ReadFile("web/index.html")
	if err != nil {
		log.Fatalf("Failed to load embedded UI: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(indexHTML)
	})

	mux.HandleFunc("/api/ping", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, rec.Status())
	})

	mux.HandleFunc("/api/selftest", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "POST required"})
			return
		}
		res := rec.SelfTest()
		resp := map[string]any{
			"ok":            res.OK,
			"is_blank":      res.IsBlank,
			"width":         res.Width,
			"height":        res.Height,
			"display_count": res.DisplayCount,
			"active_window": res.ActiveWindow,
			"free_disk_mb":  res.FreeDiskMB,
			"error":         res.Error,
			"hint":          res.Hint,
		}
		if len(res.JPEGBytes) > 0 {
			resp["preview_data_url"] = "data:image/jpeg;base64," + base64.StdEncoding.EncodeToString(res.JPEGBytes)
		}
		writeJSON(w, http.StatusOK, resp)
	})

	// Zero-dependency Linux screen capture endpoint (frames come from browser getDisplayMedia).
	mux.HandleFunc("/api/push-frame", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "POST required"})
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 8<<20) // 8 MiB max JPEG
		body, err := io.ReadAll(r.Body)
		if err != nil || len(body) == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Empty or oversized image frame."})
			return
		}
		res, err := rec.SubmitBrowserFrame(body)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		resp := map[string]any{
			"ok":            res.OK,
			"is_blank":      res.IsBlank,
			"width":         res.Width,
			"height":        res.Height,
			"display_count": res.DisplayCount,
			"active_window": res.ActiveWindow,
			"free_disk_mb":  res.FreeDiskMB,
			"hint":          res.Hint,
		}
		if len(res.JPEGBytes) > 0 {
			resp["preview_data_url"] = "data:image/jpeg;base64," + base64.StdEncoding.EncodeToString(res.JPEGBytes)
		}
		writeJSON(w, http.StatusOK, resp)
	})

	mux.HandleFunc("/api/push-clipboard", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "POST required"})
			return
		}
		var req struct {
			Text string `json:"text"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128<<10)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Invalid clipboard payload"})
			return
		}
		rec.SubmitBrowserClipboard(req.Text)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("/api/tamper-alert", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "POST required"})
			return
		}
		var req struct {
			Reason string `json:"reason"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Invalid payload"})
			return
		}
		rec.RecordTamperAlert(req.Reason)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("/api/start", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "POST required"})
			return
		}
		var req struct {
			Name              string `json:"name"`
			RollNumber        string `json:"roll_number"`
			ConfirmRollNumber string `json:"confirm_roll_number"`
			CFHandle          string `json:"cf_handle"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Invalid request payload"})
			return
		}
		req.Name = strings.TrimSpace(req.Name)
		req.RollNumber = strings.TrimSpace(req.RollNumber)
		req.ConfirmRollNumber = strings.TrimSpace(req.ConfirmRollNumber)
		req.CFHandle = strings.TrimSpace(req.CFHandle)

		if req.Name == "" || req.RollNumber == "" || req.CFHandle == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Name, Roll Number, and Codeforces Handle are all required."})
			return
		}
		if !strings.EqualFold(req.RollNumber, req.ConfirmRollNumber) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Roll Number and Confirm Roll Number do not match."})
			return
		}
		if err := rec.Start(req.Name, req.RollNumber, req.CFHandle); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, rec.Status())
	})

	mux.HandleFunc("/api/resume", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "POST required"})
			return
		}
		var req struct {
			Path string `json:"path"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Path == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Missing session path"})
			return
		}
		if err := rec.Resume(req.Path); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, rec.Status())
	})

	srv := &http.Server{Handler: mux}

	// Graceful OS signal handling: flush without sealing if still recording so next launch can Resume.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		if rec.Status().State == recorder.StateRecording {
			rec.FlushAndDetach()
		}
		lck.Release()
		_ = srv.Close()
		os.Exit(0)
	}()

	fmt.Println("==========================================")
	fmt.Println("  CodeMon Monitor is running")
	fmt.Printf("  UI URL: %s\n", url)
	fmt.Printf("  Output folder: %s\n", outDir)
	fmt.Printf("  If your browser did not open, visit: %s\n", url)
	fmt.Println("  Keep this window open during the contest.")
	fmt.Println("==========================================")

	if os.Getenv("CODEMON_NO_BROWSER") == "" {
		go func() {
			time.Sleep(250 * time.Millisecond)
			openBrowser(url)
		}()
	}

	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		log.Fatalf("Server error: %v", err)
	}
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		for _, bin := range []string{"xdg-open", "sensible-browser", "google-chrome", "chromium", "chromium-browser", "brave-browser", "firefox"} {
			if _, err := exec.LookPath(bin); err == nil {
				cmd = exec.Command(bin, url)
				break
			}
		}
	}
	if cmd != nil {
		_ = cmd.Start()
	}
}
