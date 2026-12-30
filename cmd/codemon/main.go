package main

import (
	"bufio"
	"embed"
	"encoding/base64"
	"encoding/json"
	"flag"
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
	cliMode := flag.Bool("cli", false, "Run in terminal-only mode without requiring a web browser")
	flag.Parse()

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

	go func() {
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Fatalf("Server error: %v", err)
		}
	}()

	useCLI := *cliMode
	if !useCLI && os.Getenv("CODEMON_NO_BROWSER") == "" {
		time.Sleep(250 * time.Millisecond)
		if !openBrowser(url) {
			fmt.Println("No web browser detected — switching automatically to Terminal Mode (--cli).")
			useCLI = true
		}
	}

	if useCLI {
		runInteractiveCLI(rec)
		lck.Release()
		_ = srv.Close()
		return
	}

	select {}
}

func runInteractiveCLI(rec *recorder.Recorder) {
	scanner := bufio.NewScanner(os.Stdin)
	promptLine := func(label string) string {
		for {
			fmt.Print(label)
			if !scanner.Scan() {
				os.Exit(1)
			}
			val := strings.TrimSpace(scanner.Text())
			if val != "" {
				return val
			}
			fmt.Println("  (This field is required.)")
		}
	}

	if unf := rec.FindUnfinishedSession(); unf != nil {
		fmt.Println("\n[!] Unfinished recording detected:")
		fmt.Printf("    File:      %s\n", unf.Filename)
		fmt.Printf("    Records:   %d\n", unf.FrameCount)
		fmt.Printf("    Remaining: %s\n", fmtDuration(unf.RemainingSec))
		fmt.Print("Press Enter to RESUME this exact session... ")
		scanner.Scan()
		if err := rec.Resume(unf.Path); err != nil {
			log.Fatalf("Failed to resume session: %v", err)
		}
	} else {
		fmt.Println("\n--- Terminal Mode Setup (No Browser Required) ---")
		name := promptLine("Full Name: ")
		roll := promptLine("Roll Number (e.g. 25CSAOA56): ")
		for {
			confirm := promptLine("Confirm Roll Number: ")
			if strings.EqualFold(roll, confirm) {
				break
			}
			fmt.Println("  Roll numbers do not match. Please try again.")
		}
		cf := promptLine("Codeforces Handle: ")

		fmt.Println("Running screen capture self-test...")
		st := rec.SelfTest()
		if st.OK {
			fmt.Printf("Screen check OK (%dx%d, %d display(s))\n", st.Width, st.Height, st.DisplayCount)
		} else {
			msg := st.Error
			if msg == "" {
				msg = "captured frame appeared blank"
			}
			fmt.Printf("WARNING: %s\n", msg)
			if st.Hint != "" {
				fmt.Printf("Hint: %s\n", st.Hint)
			}
			fmt.Print("Press Enter to start recording anyway (or Ctrl+C to abort and fix): ")
			scanner.Scan()
		}

		if err := rec.Start(name, roll, cf); err != nil {
			log.Fatalf("Failed to start recording: %v", err)
		}
	}

	fmt.Println("\nRecording started! Keep this terminal open until the timer completes.")
	for {
		st := rec.Status()
		if st.State == recorder.StateCompleted {
			fmt.Println("\n==========================================")
			fmt.Println("  RECORDING COMPLETE — READY TO UPLOAD")
			fmt.Printf("  File:    %s\n", st.OutputPath)
			fmt.Printf("  Records: %d\n", st.FrameCount)
			fmt.Printf("  Size:    %.2f MB\n", float64(st.FileSizeBytes)/(1024*1024))
			fmt.Println("==========================================")
			return
		}
		fmt.Printf("\r[RECORDING] %s left | %d records | %.2f MB | %s   ",
			fmtDuration(st.RemainingSec),
			st.FrameCount,
			float64(st.FileSizeBytes)/(1024*1024),
			st.Filename,
		)
		time.Sleep(2 * time.Second)
	}
}

func fmtDuration(sec int64) string {
	if sec < 0 {
		sec = 0
	}
	h := sec / 3600
	m := (sec % 3600) / 60
	s := sec % 60
	return fmt.Sprintf("%02d:%02d:%02d", h, m, s)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func openBrowser(url string) bool {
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
	if cmd == nil {
		return false
	}
	return cmd.Start() == nil
}
