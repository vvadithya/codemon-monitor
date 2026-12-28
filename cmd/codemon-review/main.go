package main

import (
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
	"strconv"
	"strings"
	"time"

	"github.com/vvadithya/codemon-monitor/internal/format"
)

//go:embed web/viewer.html
var viewerFS embed.FS

func main() {
	if len(os.Args) < 3 {
		fmt.Println("Usage:")
		fmt.Println("  codemon-review audit <folder>    Batch-audit all .cdmn files and write audit_report.csv")
		fmt.Println("  codemon-review view <file.cdmn>  Open interactive local HTML timeline viewer")
		os.Exit(1)
	}
	cmd := strings.ToLower(os.Args[1])
	target := os.Args[2]

	switch cmd {
	case "audit":
		if err := runAudit(target); err != nil {
			log.Fatalf("Audit failed: %v", err)
		}
	case "view":
		if err := runView(target); err != nil {
			log.Fatalf("Viewer failed: %v", err)
		}
	default:
		log.Fatalf("Unknown subcommand %q (expected 'audit' or 'view')", cmd)
	}
}

func runAudit(dir string) error {
	var files []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasSuffix(strings.ToLower(d.Name()), ".cdmn") {
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if len(files) == 0 {
		fmt.Printf("No .cdmn files found in %s\n", dir)
		return nil
	}

	csvPath := filepath.Join(dir, "audit_report.csv")
	csvFile, err := os.Create(csvPath)
	if err != nil {
		return err
	}
	defer csvFile.Close()

	cw := csv.NewWriter(csvFile)
	defer cw.Flush()

	header := []string{
		"filename", "roll_number", "name", "cf_handle", "filename_match",
		"chain_valid", "sealed", "unclean_shutdown", "duration_min", "max_gap_sec",
		"clock_skew", "resume_count", "screenshots", "blank_pct",
		"large_pastes", "total_clipboard_events", "file_size_mb",
		"top_active_windows", "flags",
	}
	if err := cw.Write(header); err != nil {
		return err
	}

	fmt.Printf("%-32s %-10s %-6s %-7s %-6s %-8s %s\n",
		"FILE", "ROLL", "CHAIN", "DUR(m)", "BLANK", "PASTES", "FLAGS")
	fmt.Println(strings.Repeat("-", 96))

	for _, f := range files {
		res, err := format.AuditFile(f)
		if err != nil {
			fmt.Printf("ERROR reading %s: %v\n", f, err)
			continue
		}
		chainStr := "OK"
		if !res.ChainValid {
			chainStr = "BROKEN"
		}
		flagsStr := strings.Join(res.Flags, "; ")
		topAppsStr := strings.Join(res.TopApps, " | ")
		sizeMB := float64(res.FileSizeBytes) / (1024 * 1024)
		durMin := res.DurationSec / 60.0

		shortFile := res.Filename
		if len(shortFile) > 30 {
			shortFile = shortFile[:27] + "..."
		}
		fmt.Printf("%-32s %-10s %-6s %7.1f %5.1f%% %-8d %s\n",
			shortFile, res.RollNumber, chainStr, durMin, res.BlankPct, res.LargeClipboardCount, flagsStr)

		row := []string{
			res.Filename,
			res.RollNumber,
			res.Name,
			res.CFHandle,
			strconv.FormatBool(res.FilenameMatches),
			strconv.FormatBool(res.ChainValid),
			strconv.FormatBool(res.Sealed),
			strconv.FormatBool(res.UncleanShutdown),
			fmt.Sprintf("%.2f", durMin),
			fmt.Sprintf("%.1f", res.MaxGapSec),
			strconv.FormatBool(res.ClockSkewDetected),
			strconv.Itoa(res.ResumeCount),
			strconv.Itoa(res.TotalScreenshots),
			fmt.Sprintf("%.1f", res.BlankPct),
			strconv.Itoa(res.LargeClipboardCount),
			strconv.Itoa(res.TotalClipboardEvents),
			fmt.Sprintf("%.2f", sizeMB),
			topAppsStr,
			flagsStr,
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}

	cw.Flush()
	fmt.Printf("\nAudited %d file(s). Report saved to: %s\n", len(files), csvPath)
	return nil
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

func runView(path string) error {
	fmt.Printf("Loading %s ...\n", path)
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
		return err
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

	htmlBytes, err := viewerFS.ReadFile("web/viewer.html")
	if err != nil {
		return err
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(htmlBytes)
	})
	mux.HandleFunc("/api/data", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"audit":  audit,
			"frames": frames,
			"events": events,
		})
	})
	mux.HandleFunc("/api/jpeg/", func(w http.ResponseWriter, r *http.Request) {
		idxStr := strings.TrimPrefix(r.URL.Path, "/api/jpeg/")
		idx, err := strconv.Atoi(idxStr)
		if err != nil || idx < 0 || idx >= len(jpegs) {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "image/jpeg")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		_, _ = w.Write(jpegs[idx])
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	url := fmt.Sprintf("http://%s", ln.Addr().String())
	fmt.Printf("Viewer ready at %s (Press Ctrl+C to close)\n", url)

	go func() {
		time.Sleep(250 * time.Millisecond)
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
	}()

	return http.Serve(ln, mux)
}
