//go:build linux

package capture

import (
	"fmt"
	"image"
	"image/draw"
	_ "image/jpeg"
	_ "image/png"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

// InitPlatform is a no-op on Linux.
func InitPlatform() {}

func isWayland() bool {
	return os.Getenv("WAYLAND_DISPLAY") != ""
}

// CaptureScreen tries available Wayland/X11 screenshot tools and decodes the image.
func CaptureScreen() (*image.RGBA, []DisplayInfo, error) {
	tmpDir, err := os.MkdirTemp("", "codemon-cap-*")
	if err != nil {
		return nil, nil, err
	}
	defer os.RemoveAll(tmpDir)

	outPath := filepath.Join(tmpDir, "screen.png")

	type candidate struct {
		bin  string
		args []string
	}
	var candidates []candidate
	if isWayland() {
		candidates = []candidate{
			{"grim", []string{outPath}},
			{"gnome-screenshot", []string{"-f", outPath}},
			{"spectacle", []string{"-b", "-n", "-o", outPath}},
			{"xfce4-screenshooter", []string{"-f", "-s", outPath}},
			{"maim", []string{outPath}},
			{"scrot", []string{outPath}},
			{"import", []string{"-window", "root", outPath}},
		}
	} else {
		candidates = []candidate{
			{"scrot", []string{outPath}},
			{"maim", []string{outPath}},
			{"xfce4-screenshooter", []string{"-f", "-s", outPath}},
			{"import", []string{"-window", "root", outPath}},
			{"gnome-screenshot", []string{"-f", outPath}},
			{"spectacle", []string{"-b", "-n", "-o", outPath}},
			{"grim", []string{outPath}},
		}
	}

	var tried []string
	for _, c := range candidates {
		if _, err := exec.LookPath(c.bin); err != nil {
			continue
		}
		tried = append(tried, c.bin)
		_ = os.Remove(outPath)
		if err := exec.Command(c.bin, c.args...).Run(); err != nil {
			continue
		}
		st, err := os.Stat(outPath)
		if err != nil || st.Size() == 0 {
			continue
		}
		f, err := os.Open(outPath)
		if err != nil {
			continue
		}
		img, _, err := image.Decode(f)
		f.Close()
		if err != nil {
			continue
		}
		b := img.Bounds()
		rgba := image.NewRGBA(image.Rect(0, 0, b.Dx(), b.Dy()))
		draw.Draw(rgba, rgba.Bounds(), img, b.Min, draw.Src)
		displays := []DisplayInfo{{Index: 1, X: 0, Y: 0, Width: b.Dx(), Height: b.Dy()}}
		return rgba, displays, nil
	}

	if len(tried) == 0 {
		return nil, nil, fmt.Errorf("no screenshot tool found; install grim (Wayland), gnome-screenshot, spectacle, or scrot (X11)")
	}
	return nil, nil, fmt.Errorf("screenshot capture failed using %v (check Wayland/X11 session permissions)", tried)
}

// ListDisplays returns basic display info derived from a capture.
func ListDisplays() []DisplayInfo {
	_, displays, err := CaptureScreen()
	if err != nil {
		return nil
	}
	return displays
}

// GetActiveWindow uses xdotool on X11 and gracefully returns empty on Wayland.
func GetActiveWindow() WindowInfo {
	var info WindowInfo
	if os.Getenv("DISPLAY") == "" {
		return info
	}
	if _, err := exec.LookPath("xdotool"); err != nil {
		return info
	}
	out, err := exec.Command("xdotool", "getactivewindow", "getwindowname").Output()
	if err == nil {
		info.Title = strings.TrimSpace(string(out))
	}
	pidOut, err := exec.Command("xdotool", "getactivewindow", "getwindowpid").Output()
	if err == nil {
		pid := strings.TrimSpace(string(pidOut))
		if comm, err := os.ReadFile(filepath.Join("/proc", pid, "comm")); err == nil {
			info.Process = strings.TrimSpace(string(comm))
		}
	}
	return info
}

// ListProcesses reads /proc/[pid]/comm directly in pure Go.
func ListProcesses() []string {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	seen := make(map[string]struct{})
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		b, err := os.ReadFile(filepath.Join("/proc", e.Name(), "comm"))
		if err != nil {
			continue
		}
		name := strings.TrimSpace(string(b))
		if name != "" {
			seen[name] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// GetClipboardText reads the clipboard via wl-paste (Wayland) or xclip/xsel (X11).
func GetClipboardText() (string, bool) {
	if isWayland() {
		if _, err := exec.LookPath("wl-paste"); err == nil {
			out, err := exec.Command("wl-paste", "--no-newline").Output()
			if err == nil {
				return string(out), true
			}
		}
	}
	if _, err := exec.LookPath("xclip"); err == nil {
		out, err := exec.Command("xclip", "-o", "-selection", "clipboard").Output()
		if err == nil {
			return string(out), true
		}
	}
	if _, err := exec.LookPath("xsel"); err == nil {
		out, err := exec.Command("xsel", "-ob").Output()
		if err == nil {
			return string(out), true
		}
	}
	return "", false
}

// GetFreeDiskBytes returns available free bytes on the filesystem containing dir.
func GetFreeDiskBytes(dir string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return st.Bavail * uint64(st.Bsize), nil
}
