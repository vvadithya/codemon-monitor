package recorder

import (
	"bytes"
	"context"
	"fmt"
	"image"
	"image/jpeg"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vvadithya/codemon-monitor/internal/capture"
	"github.com/vvadithya/codemon-monitor/internal/format"
)

const (
	StateIdle      = "idle"
	StateRecording = "recording"
	StateCompleted = "completed"

	maxScreenshotWidth   = 1280
	jpegQuality          = 55
	screenshotInterval   = 5 * time.Second
	forceKeyframeEvery   = 60 * time.Second
	clipboardPollEvery   = 1500 * time.Millisecond
	metadataPollEvery    = 20 * time.Second
	minFreeDiskBytes     = 300 * 1024 * 1024 // 300 MB
)

// UnfinishedSession describes an unsealed .cdmn file eligible for crash/power-loss resume.
type UnfinishedSession struct {
	Path         string `json:"path"`
	Filename     string `json:"filename"`
	Name         string `json:"name"`
	RollNumber   string `json:"roll_number"`
	CFHandle     string `json:"cf_handle"`
	StartedAtMs  int64  `json:"started_at_ms"`
	ElapsedSec   int64  `json:"elapsed_sec"`
	RemainingSec int64  `json:"remaining_sec"`
	FrameCount   uint64 `json:"frame_count"`
}

// Status is returned by GET /api/status.
type Status struct {
	State             string             `json:"state"`
	OS                string             `json:"os"`
	Arch              string             `json:"arch"`
	OutputDir         string             `json:"output_dir"`
	OutputPath        string             `json:"output_path,omitempty"`
	Filename          string             `json:"filename,omitempty"`
	Name              string             `json:"name,omitempty"`
	RollNumber        string             `json:"roll_number,omitempty"`
	CFHandle          string             `json:"cf_handle,omitempty"`
	TargetDurationSec int64              `json:"target_duration_sec"`
	RemainingSec      int64              `json:"remaining_sec"`
	ElapsedSec        int64              `json:"elapsed_sec"`
	FrameCount        uint64             `json:"frame_count"`
	FileSizeBytes     int64              `json:"file_size_bytes"`
	EndReason         string             `json:"end_reason,omitempty"`
	FreeDiskMB        uint64             `json:"free_disk_mb"`
	LowDiskWarning    bool               `json:"low_disk_warning"`
	LastError         string             `json:"last_error,omitempty"`
	Unfinished        *UnfinishedSession `json:"unfinished,omitempty"`
	DevKeyWarning     bool               `json:"dev_key_warning"`
}

// SelfTestResult is returned by POST /api/selftest.
type SelfTestResult struct {
	OK           bool   `json:"ok"`
	IsBlank      bool   `json:"is_blank"`
	JPEGBytes    []byte `json:"-"`
	Width        int    `json:"width"`
	Height       int    `json:"height"`
	DisplayCount int    `json:"display_count"`
	ActiveWindow string `json:"active_window"`
	FreeDiskMB   uint64 `json:"free_disk_mb"`
	Error        string `json:"error,omitempty"`
	Hint         string `json:"hint,omitempty"`
}

// Recorder manages the full capture lifecycle, crash resume, and strict 140m auto-stop.
type Recorder struct {
	mu                sync.Mutex
	state             string
	outputDir         string
	writer            *format.Writer
	cancel            context.CancelFunc
	wg                sync.WaitGroup
	targetDurationSec int64
	startWall         time.Time
	monoOrigin        time.Time
	deadline          time.Time
	name              string
	rollNumber        string
	cfHandle          string
	endReason         string
	finalPath         string
	finalFilename     string
	finalFrames       uint64
	finalSizeBytes    int64
	lastError         string
	prevThumb         *image.RGBA
	lastFullFrameAt    time.Time
	lastClipHash       string
	lastScreenClipHash string
	exePath            string
	exeMissingLogged   bool
	browserFrameImg    *image.RGBA
	browserFrameJPEG   []byte
	browserFrameW        int
	browserFrameH        int
	browserFrameAt       time.Time
	browserClipboardText string
	browserClipboardOK   bool
}

// New creates a new Recorder writing .cdmn files into outputDir.
func New(outputDir string) *Recorder {
	dur := int64(format.DefaultTargetDurationSec)
	if env := os.Getenv("CODEMON_DURATION_SEC"); env != "" {
		if v, err := strconv.ParseInt(env, 10, 64); err == nil && v >= 10 {
			dur = v
		}
	}
	exe, _ := os.Executable()
	return &Recorder{
		state:             StateIdle,
		outputDir:         outputDir,
		targetDurationSec: dur,
		exePath:           exe,
	}
}

// OutputDir returns the directory where .cdmn recordings are stored.
func (r *Recorder) OutputDir() string {
	return r.outputDir
}

// DefaultOutputDir selects the user's Downloads folder (falling back to home or cwd).
func DefaultOutputDir() string {
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		downloads := filepath.Join(home, "Downloads")
		if err := os.MkdirAll(downloads, 0o755); err == nil {
			testFile := filepath.Join(downloads, ".codemon_write_test")
			if err := os.WriteFile(testFile, []byte("ok"), 0o600); err == nil {
				_ = os.Remove(testFile)
				return downloads
			}
		}
		testFile := filepath.Join(home, ".codemon_write_test")
		if err := os.WriteFile(testFile, []byte("ok"), 0o600); err == nil {
			_ = os.Remove(testFile)
			return home
		}
	}
	cwd, err := os.Getwd()
	if err != nil {
		return "."
	}
	return cwd
}

// FindUnfinishedSession scans outputDir for the most recent unsealed .cdmn archive.
func (r *Recorder) FindUnfinishedSession() *UnfinishedSession {
	entries, err := os.ReadDir(r.outputDir)
	if err != nil {
		return nil
	}
	type candidate struct {
		path string
		mod  time.Time
	}
	var cands []candidate
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".cdmn") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		cands = append(cands, candidate{path: filepath.Join(r.outputDir, e.Name()), mod: info.ModTime()})
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i].mod.After(cands[j].mod) })

	now := time.Now().UTC()
	for _, c := range cands {
		ri, err := format.PeekSession(c.path)
		if err != nil || ri.AlreadySealed {
			continue
		}
		start := time.UnixMilli(ri.Header.WallUTCMs).UTC()
		target := ri.Header.TargetDurationSec
		if target <= 0 {
			target = r.targetDurationSec
		}
		elapsed := int64(now.Sub(start).Seconds())
		remaining := target - elapsed
		if remaining < 0 {
			remaining = 0
		}
		return &UnfinishedSession{
			Path:         c.path,
			Filename:     filepath.Base(c.path),
			Name:         ri.Header.Name,
			RollNumber:   ri.Header.RollNumber,
			CFHandle:     ri.Header.CFHandle,
			StartedAtMs:  ri.Header.WallUTCMs,
			ElapsedSec:   elapsed,
			RemainingSec: remaining,
			FrameCount:   ri.FrameCount,
		}
	}
	return nil
}

// SelfTest captures a single screen frame and checks permissions/blank screen/disk space.
func (r *Recorder) SelfTest() SelfTestResult {
	var res SelfTestResult
	if free, err := capture.GetFreeDiskBytes(r.outputDir); err == nil {
		res.FreeDiskMB = free / (1024 * 1024)
	}
	img, displays, err := capture.CaptureScreen()
	if err != nil {
		res.Error = err.Error()
		res.Hint = permissionHint()
		return res
	}
	down := capture.Downscale(img, 960)
	jpegBytes, err := capture.EncodeJPEG(down, 60)
	if err != nil {
		res.Error = fmt.Sprintf("JPEG encode failed: %v", err)
		return res
	}
	res.JPEGBytes = jpegBytes
	res.Width = img.Bounds().Dx()
	res.Height = img.Bounds().Dy()
	res.DisplayCount = len(displays)
	res.IsBlank = capture.IsBlank(down)
	win := capture.GetActiveWindow()
	if win.Process != "" || win.Title != "" {
		res.ActiveWindow = strings.TrimSpace(win.Process + " " + win.Title)
	}
	res.OK = !res.IsBlank
	if res.IsBlank {
		res.Hint = permissionHint()
	}
	return res
}

func permissionHint() string {
	switch runtime.GOOS {
	case "darwin":
		return "Open System Settings -> Privacy & Security -> Screen & System Audio Recording, enable Terminal (or this app), QUIT and REOPEN it, then click Test Screen Capture again."
	case "linux":
		return "In the browser UI, click 'Step 1: Share Entire Screen & Test' and choose Entire Screen (or run on an Xorg/wlroots session in --cli mode). No extra packages need to be installed."
	default:
		return "Make sure your display is unlocked and not asleep, then try again."
	}
}

// Status returns a snapshot of the recorder state for the web UI.
func (r *Recorder) Status() Status {
	r.mu.Lock()
	defer r.mu.Unlock()

	st := Status{
		State:             r.state,
		OS:                runtime.GOOS,
		Arch:              runtime.GOARCH,
		OutputDir:         r.outputDir,
		TargetDurationSec: r.targetDurationSec,
		Name:              r.name,
		RollNumber:        r.rollNumber,
		CFHandle:          r.cfHandle,
		EndReason:         r.endReason,
		LastError:         r.lastError,
		DevKeyWarning:     format.IsDevKey(),
	}
	if free, err := capture.GetFreeDiskBytes(r.outputDir); err == nil {
		st.FreeDiskMB = free / (1024 * 1024)
		st.LowDiskWarning = free < minFreeDiskBytes
	}

	switch r.state {
	case StateIdle:
		st.Unfinished = r.FindUnfinishedSession()
	case StateRecording:
		if r.writer != nil {
			st.OutputPath = r.writer.Path()
			st.Filename = filepath.Base(r.writer.Path())
			st.FrameCount = r.writer.FrameCount()
			st.FileSizeBytes = r.writer.FileSize()
		}
		now := time.Now().UTC()
		rem := int64(r.deadline.Sub(now).Seconds())
		if rem < 0 {
			rem = 0
		}
		elapsed := int64(now.Sub(r.startWall).Seconds())
		if elapsed < 0 {
			elapsed = 0
		}
		st.RemainingSec = rem
		st.ElapsedSec = elapsed
	case StateCompleted:
		st.OutputPath = r.finalPath
		st.Filename = r.finalFilename
		st.FrameCount = r.finalFrames
		st.FileSizeBytes = r.finalSizeBytes
		st.RemainingSec = 0
		st.ElapsedSec = r.targetDurationSec
	}
	return st
}

// Start begins a brand-new recording session.
func (r *Recorder) Start(name, rollNumber, cfHandle string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state == StateRecording {
		return fmt.Errorf("recording is already in progress")
	}
	if r.FindUnfinishedSession() != nil {
		return fmt.Errorf("an unfinished recording already exists; please resume it instead of starting a new file")
	}
	if err := os.MkdirAll(r.outputDir, 0o755); err != nil {
		return err
	}

	baseName := format.BuildOutputFilename(rollNumber, name, cfHandle)
	path := uniquePath(r.outputDir, baseName)

	now := time.Now().UTC()
	host, _ := os.Hostname()
	_, displays, _ := capture.CaptureScreen()
	if runtime.GOOS == "linux" && len(displays) == 0 && r.browserFrameW > 0 {
		displays = []capture.DisplayInfo{{Index: 1, X: 0, Y: 0, Width: r.browserFrameW, Height: r.browserFrameH}}
	}

	w, err := format.Create(path, format.Record{
		WallUTCMs:         now.UnixMilli(),
		MonoMs:            0,
		Name:              strings.TrimSpace(name),
		RollNumber:        strings.TrimSpace(rollNumber),
		CFHandle:          strings.TrimSpace(cfHandle),
		TargetDurationSec: r.targetDurationSec,
		OS:                runtime.GOOS,
		Arch:              runtime.GOARCH,
		Hostname:          host,
		InitialDisplays:   displays,
	})
	if err != nil {
		return err
	}

	r.writer = w
	r.state = StateRecording
	r.startWall = now
	r.monoOrigin = time.Now()
	r.deadline = now.Add(time.Duration(r.targetDurationSec) * time.Second)
	r.name = strings.TrimSpace(name)
	r.rollNumber = strings.TrimSpace(rollNumber)
	r.cfHandle = strings.TrimSpace(cfHandle)
	r.endReason = ""
	r.lastError = ""
	r.prevThumb = nil
	r.lastFullFrameAt = time.Time{}
	r.lastClipHash = ""
	r.lastScreenClipHash = ""
	r.exeMissingLogged = false

	r.launchLoopsLocked()
	return nil
}

// Resume recovers an unsealed .cdmn archive after a crash or power cut and continues
// recording inside the same file until the original 140-minute deadline.
func (r *Recorder) Resume(path string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state == StateRecording {
		return fmt.Errorf("recording is already in progress")
	}

	w, info, err := format.OpenForResume(path)
	if err != nil {
		return err
	}
	if info.AlreadySealed {
		return fmt.Errorf("session is already completed and sealed")
	}

	now := time.Now().UTC()
	downtime := float64(now.UnixMilli()-info.LastWallUTCMs) / 1000.0
	if downtime < 0 {
		downtime = 0
	}

	if err := w.Append(format.Record{
		Type:           format.TypeSessionResumed,
		WallUTCMs:      now.UnixMilli(),
		MonoMs:         0,
		DowntimeSec:    downtime,
		TruncatedBytes: info.TruncatedBytes,
	}); err != nil {
		_ = w.Close()
		return err
	}

	startWall := time.UnixMilli(info.Header.WallUTCMs).UTC()
	target := info.Header.TargetDurationSec
	if target <= 0 {
		target = r.targetDurationSec
	}
	deadline := startWall.Add(time.Duration(target) * time.Second)

	r.writer = w
	r.startWall = startWall
	r.monoOrigin = time.Now()
	r.targetDurationSec = target
	r.deadline = deadline
	r.name = info.Header.Name
	r.rollNumber = info.Header.RollNumber
	r.cfHandle = info.Header.CFHandle
	r.endReason = ""
	r.lastError = ""
	r.prevThumb = nil
	r.lastFullFrameAt = time.Time{}
	r.lastClipHash = ""
	r.lastScreenClipHash = ""
	r.exeMissingLogged = false

	// If the original 140-minute window already elapsed while powered off, seal immediately.
	if !now.Before(deadline) {
		r.sealLocked("auto_stop_140m")
		return nil
	}

	r.state = StateRecording
	r.launchLoopsLocked()
	return nil
}

// Stop seals the current recording session cleanly.
func (r *Recorder) Stop(reason string) error {
	r.mu.Lock()
	if r.state != StateRecording {
		r.mu.Unlock()
		return nil
	}
	cancel := r.cancel
	r.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	r.wg.Wait()

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state == StateRecording {
		r.sealLocked(reason)
	}
	return nil
}

// FlushAndDetach closes the file handle without writing SESSION_END (used on OS kill/signal
// when we want the participant to be able to Resume next launch).
func (r *Recorder) FlushAndDetach() {
	r.mu.Lock()
	cancel := r.cancel
	r.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	r.wg.Wait()

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.writer != nil {
		_ = r.writer.Close()
		r.writer = nil
	}
}

func (r *Recorder) sealLocked(reason string) {
	if r.writer == nil {
		return
	}
	now := time.Now().UTC()
	mono := time.Since(r.monoOrigin).Milliseconds()
	path := r.writer.Path()
	_ = r.writer.Seal(reason, now.UnixMilli(), mono)
	r.finalPath = path
	r.finalFilename = filepath.Base(path)
	r.finalFrames = r.writer.FrameCount()
	if st, err := os.Stat(path); err == nil {
		r.finalSizeBytes = st.Size()
	}
	r.endReason = reason
	r.writer = nil
	r.cancel = nil
	r.state = StateCompleted
}

func (r *Recorder) launchLoopsLocked() {
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel

	// Capture an immediate first screenshot + metadata snapshot.
	r.wg.Add(4)
	go r.screenshotLoop(ctx)
	go r.clipboardLoop(ctx)
	go r.metadataLoop(ctx)
	go r.deadlineLoop(ctx)
}

func (r *Recorder) screenshotLoop(ctx context.Context) {
	defer r.wg.Done()
	r.captureOneScreenshot()

	ticker := time.NewTicker(screenshotInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.captureOneScreenshot()
		}
	}
}

// SubmitBrowserFrame accepts a JPEG screenshot captured via the participant's browser
// (navigator.mediaDevices.getDisplayMedia) — used as the zero-dependency primary capture
// path on Linux across all kernels, Wayland compositors, and Xorg desktops.
func (r *Recorder) SubmitBrowserFrame(jpegBytes []byte) (SelfTestResult, error) {
	var res SelfTestResult
	if free, err := capture.GetFreeDiskBytes(r.outputDir); err == nil {
		res.FreeDiskMB = free / (1024 * 1024)
	}
	img, err := jpeg.Decode(bytes.NewReader(jpegBytes))
	if err != nil {
		return res, fmt.Errorf("invalid JPEG frame: %w", err)
	}
	down := capture.Downscale(img, maxScreenshotWidth)
	blank := capture.IsBlank(down)
	encoded := jpegBytes
	if img.Bounds().Dx() > maxScreenshotWidth {
		if re, err := capture.EncodeJPEG(down, jpegQuality); err == nil {
			encoded = re
		}
	}

	r.mu.Lock()
	r.browserFrameImg = down
	r.browserFrameJPEG = encoded
	r.browserFrameW = img.Bounds().Dx()
	r.browserFrameH = img.Bounds().Dy()
	r.browserFrameAt = time.Now()
	r.mu.Unlock()

	res.OK = !blank
	res.IsBlank = blank
	res.JPEGBytes = encoded
	res.Width = img.Bounds().Dx()
	res.Height = img.Bounds().Dy()
	res.DisplayCount = 1
	win := capture.GetActiveWindow()
	if win.Process != "" || win.Title != "" {
		res.ActiveWindow = strings.TrimSpace(win.Process + " " + win.Title)
	}
	if blank {
		res.Hint = "Frame appears blank — please choose 'Entire Screen' (not a blank window or tab) in your browser's Share dialog."
	}
	return res, nil
}

// RecordTamperAlert appends a signed TAMPER_ALERT record if recording is currently active.
func (r *Recorder) RecordTamperAlert(reason string) {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return
	}
	r.mu.Lock()
	w := r.writer
	mono := time.Since(r.monoOrigin).Milliseconds()
	if w != nil {
		r.lastError = "Alert: " + reason
	}
	r.mu.Unlock()
	if w == nil {
		return
	}
	_ = w.Append(format.Record{
		Type:        format.TypeTamperAlert,
		WallUTCMs:   time.Now().UTC().UnixMilli(),
		MonoMs:      mono,
		AlertReason: reason,
	})
}

// SubmitBrowserClipboard stores the latest clipboard text reported by the browser UI
// (used as a fallback on GNOME Wayland where the compositor restricts background reads).
func (r *Recorder) SubmitBrowserClipboard(text string) {
	if len(text) > format.MaxClipboardBytes {
		text = text[:format.MaxClipboardBytes]
	}
	r.mu.Lock()
	r.browserClipboardText = text
	r.browserClipboardOK = true
	r.mu.Unlock()
}

func (r *Recorder) readClipboard() (string, bool) {
	if txt, ok := capture.GetClipboardText(); ok {
		return txt, true
	}
	r.mu.Lock()
	txt, ok := r.browserClipboardText, r.browserClipboardOK
	r.mu.Unlock()
	return txt, ok
}

func (r *Recorder) captureOneScreenshot() {
	now := time.Now().UTC()
	r.mu.Lock()
	w := r.writer
	mono := time.Since(r.monoOrigin).Milliseconds()
	exePath := r.exePath
	exeMissingLogged := r.exeMissingLogged
	var browserImg *image.RGBA
	var browserFresh bool
	if runtime.GOOS == "linux" && r.browserFrameImg != nil && time.Since(r.browserFrameAt) <= 12*time.Second {
		browserImg = r.browserFrameImg
		browserFresh = true
	}
	r.mu.Unlock()
	if w == nil {
		return
	}

	// Watchdog: restore .cdmn if unlinked/moved mid-recording and log a signed TAMPER_ALERT.
	if recovered, recErr := w.EnsureFilePresent(); recErr != nil {
		r.mu.Lock()
		r.lastError = "File integrity warning: " + recErr.Error()
		r.mu.Unlock()
	} else if recovered {
		_ = w.Append(format.Record{
			Type:        format.TypeTamperAlert,
			WallUTCMs:   now.UnixMilli(),
			MonoMs:      mono,
			AlertReason: "OUTPUT_FILE_DELETED_AND_RESTORED",
		})
		r.mu.Lock()
		r.lastError = "Warning: recording file was removed/moved and has been automatically restored."
		r.mu.Unlock()
	}

	// Watchdog: detect if the running executable itself was deleted (possible on macOS/Linux).
	if exePath != "" && !exeMissingLogged {
		if _, statErr := os.Stat(exePath); os.IsNotExist(statErr) {
			r.mu.Lock()
			r.exeMissingLogged = true
			r.lastError = "Warning: program executable was removed mid-recording; recording continues in memory until finished."
			r.mu.Unlock()
			_ = w.Append(format.Record{
				Type:        format.TypeTamperAlert,
				WallUTCMs:   now.UnixMilli(),
				MonoMs:      mono,
				AlertReason: "EXECUTABLE_DELETED_MID_RECORDING",
			})
		}
	}

	var (
		down     *image.RGBA
		displays []capture.DisplayInfo
		blank    bool
		noShare  bool
	)

	if browserFresh {
		down = browserImg
		displays = []capture.DisplayInfo{{Index: 1, X: 0, Y: 0, Width: down.Bounds().Dx(), Height: down.Bounds().Dy()}}
		blank = capture.IsBlank(down)
	} else {
		img, ds, err := capture.CaptureScreen()
		if err != nil {
			if runtime.GOOS == "linux" {
				// No silent gaps on Linux when browser screen share stops or tab is closed:
				// record a blank screenshot tick with live clipboard + window metadata.
				blank = true
				noShare = true
				r.mu.Lock()
				r.lastError = "Screen share inactive — keep the CodeMon browser tab open and sharing Entire Screen."
				r.mu.Unlock()
			} else {
				r.mu.Lock()
				r.lastError = err.Error()
				r.mu.Unlock()
				return
			}
		} else {
			down = capture.Downscale(img, maxScreenshotWidth)
			displays = ds
			blank = capture.IsBlank(down)
		}
	}

	win := capture.GetActiveWindow()

	r.mu.Lock()
	forceFull := !noShare && (r.prevThumb == nil || time.Since(r.lastFullFrameAt) >= forceKeyframeEvery)
	similar := !noShare && !forceFull && capture.FramesSimilar(r.prevThumb, down)
	prevScreenClipHash := r.lastScreenClipHash
	r.mu.Unlock()

	rec := format.Record{
		Type:          format.TypeScreenshot,
		WallUTCMs:     now.UnixMilli(),
		MonoMs:        mono,
		Blank:         blank,
		DisplayCount:  len(displays),
		ActiveWindow:  win.Title,
		ActiveProcess: win.Process,
	}
	if down != nil {
		rec.Width = down.Bounds().Dx()
		rec.Height = down.Bounds().Dy()
	}

	// Capture live clipboard state on every 5-second frame (deduplicating text between 60s keyframes).
	if txt, ok := r.readClipboard(); ok && txt != "" {
		h := format.HashStringSHA256(txt)
		lines := strings.Count(txt, "\n") + 1
		rec.ClipboardLen = len(txt)
		rec.ClipboardLines = lines
		rec.ClipboardHash = h
		if h != prevScreenClipHash || forceFull || noShare {
			if len(txt) > format.MaxClipboardBytes {
				rec.ClipboardText = txt[:format.MaxClipboardBytes]
			} else {
				rec.ClipboardText = txt
			}
			r.mu.Lock()
			r.lastScreenClipHash = h
			r.mu.Unlock()
		}
	} else {
		r.mu.Lock()
		r.lastScreenClipHash = ""
		r.mu.Unlock()
	}

	if noShare {
		rec.Unchanged = true
	} else if similar {
		rec.Unchanged = true
	} else {
		jb, err := capture.EncodeJPEG(down, jpegQuality)
		if err != nil {
			r.mu.Lock()
			r.lastError = err.Error()
			r.mu.Unlock()
			return
		}
		rec.JPEGBytes = jb
		r.mu.Lock()
		r.prevThumb = down
		r.lastFullFrameAt = time.Now()
		r.mu.Unlock()
	}

	if err := w.Append(rec); err != nil {
		r.mu.Lock()
		r.lastError = err.Error()
		r.mu.Unlock()
	}
}

func (r *Recorder) clipboardLoop(ctx context.Context) {
	defer r.wg.Done()
	// Seed initial clipboard hash so pre-contest content isn't spammed twice.
	if txt, ok := capture.GetClipboardText(); ok {
		r.mu.Lock()
		r.lastClipHash = format.HashStringSHA256(txt)
		r.mu.Unlock()
	}

	ticker := time.NewTicker(clipboardPollEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.pollClipboard()
		}
	}
}

func (r *Recorder) pollClipboard() {
	txt, ok := r.readClipboard()
	if !ok || txt == "" {
		return
	}
	h := format.HashStringSHA256(txt)

	r.mu.Lock()
	if h == r.lastClipHash {
		r.mu.Unlock()
		return
	}
	r.lastClipHash = h
	w := r.writer
	mono := time.Since(r.monoOrigin).Milliseconds()
	r.mu.Unlock()
	if w == nil {
		return
	}

	lines := strings.Count(txt, "\n") + 1
	win := capture.GetActiveWindow()

	rec := format.Record{
		Type:           format.TypeClipboard,
		WallUTCMs:      time.Now().UTC().UnixMilli(),
		MonoMs:         mono,
		ClipboardLen:   len(txt),
		ClipboardLines: lines,
		ClipboardHash:  h,
		ActiveWindow:   win.Title,
		ActiveProcess:  win.Process,
	}
	if len(txt) > format.MaxClipboardBytes {
		rec.ClipboardText = txt[:format.MaxClipboardBytes]
	} else {
		rec.ClipboardText = txt
	}
	_ = w.Append(rec)
}

func (r *Recorder) metadataLoop(ctx context.Context) {
	defer r.wg.Done()
	r.captureMetadata()

	ticker := time.NewTicker(metadataPollEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.captureMetadata()
		}
	}
}

func (r *Recorder) captureMetadata() {
	r.mu.Lock()
	w := r.writer
	mono := time.Since(r.monoOrigin).Milliseconds()
	r.mu.Unlock()
	if w == nil {
		return
	}
	win := capture.GetActiveWindow()
	procs := capture.ListProcesses()
	var displays []capture.DisplayInfo
	if runtime.GOOS == "windows" {
		displays = capture.ListDisplays()
	}
	_ = w.Append(format.Record{
		Type:          format.TypeMetadata,
		WallUTCMs:     time.Now().UTC().UnixMilli(),
		MonoMs:        mono,
		ActiveWindow:  win.Title,
		ActiveProcess: win.Process,
		Processes:     procs,
		Displays:      displays,
	})
}

func (r *Recorder) deadlineLoop(ctx context.Context) {
	defer r.wg.Done()
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.mu.Lock()
			expired := r.state == StateRecording && !time.Now().UTC().Before(r.deadline)
			r.mu.Unlock()
			if expired {
				go func() {
					_ = r.Stop("auto_stop_140m")
				}()
				return
			}
		}
	}
}

func uniquePath(dir, filename string) string {
	p := filepath.Join(dir, filename)
	if _, err := os.Stat(p); os.IsNotExist(err) {
		return p
	}
	ext := filepath.Ext(filename)
	base := strings.TrimSuffix(filename, ext)
	for i := 2; i < 1000; i++ {
		cand := filepath.Join(dir, fmt.Sprintf("%s_%d%s", base, i, ext))
		if _, err := os.Stat(cand); os.IsNotExist(err) {
			return cand
		}
	}
	return filepath.Join(dir, fmt.Sprintf("%s_%d%s", base, time.Now().Unix(), ext))
}
