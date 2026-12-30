//go:build linux

package capture

import (
	"fmt"
	"image"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

// Pure-Go Linux capture layer — ZERO external CLI utilities (no xclip, xsel, wl-paste,
// xdotool, scrot, grim, gnome-screenshot, spectacle, maim, or import).

// InitPlatform is a no-op on Linux.
func InitPlatform() {}

func isWayland() bool {
	return os.Getenv("WAYLAND_DISPLAY") != ""
}

// CaptureScreen tries pure-Go browserless Linux capture backends in order (zero os/exec):
//  1. Wayland zwlr_screencopy_manager_v1 (Sway, Hyprland, wlroots)
//  2. X11/Xorg pure-Go xgb GetImage
//  3. Linux kernel framebuffer /dev/fb0
//
// On GNOME Wayland without a browser, returns a descriptive error (browser Entire Screen
// sharing remains primary whenever a browser is available).
func CaptureScreen() (*image.RGBA, []DisplayInfo, error) {
	if isWayland() {
		if img, d, err := wlCaptureScreen(); err == nil {
			return img, d, nil
		}
	}
	if os.Getenv("DISPLAY") != "" {
		if img, d, err := x11CaptureScreen(); err == nil {
			return img, d, nil
		}
	}
	if img, d, err := fbCaptureScreen(); err == nil {
		return img, d, nil
	}
	return nil, nil, fmt.Errorf("no browserless screen capture backend available (GNOME Wayland requires a browser for Entire Screen share, or switch to Xorg/wlroots)")
}

// ListDisplays returns basic display info derived from a capture.
func ListDisplays() []DisplayInfo {
	_, displays, err := CaptureScreen()
	if err != nil {
		return nil
	}
	return displays
}

// GetActiveWindow uses pure-Go X11 _NET_ACTIVE_WINDOW / _NET_WM_NAME / _NET_WM_PID.
func GetActiveWindow() WindowInfo {
	if os.Getenv("DISPLAY") == "" {
		return WindowInfo{}
	}
	return x11GetActiveWindow()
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

// GetClipboardText reads the clipboard natively in pure Go:
//   - Wayland: ext_data_control_manager_v1 / zwlr_data_control_manager_v1 over Unix socket
//   - X11/XWayland: X11 ConvertSelection / GetProperty via github.com/jezek/xgb
func GetClipboardText() (string, bool) {
	if isWayland() {
		if txt, ok := wlGetClipboardText(); ok {
			return txt, true
		}
	}
	if os.Getenv("DISPLAY") != "" {
		if txt, ok := x11GetClipboardText(); ok {
			return txt, true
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
