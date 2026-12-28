//go:build darwin

package capture

import (
	"fmt"
	"image"
	_ "image/jpeg"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
)

// InitPlatform is a no-op on macOS.
func InitPlatform() {}

// CaptureScreen captures all connected macOS displays (up to 4) using built-in
// screencapture and stitches them horizontally. Requires only Screen Recording permission.
func CaptureScreen() (*image.RGBA, []DisplayInfo, error) {
	tmpDir, err := os.MkdirTemp("", "codemon-cap-*")
	if err != nil {
		return nil, nil, err
	}
	defer os.RemoveAll(tmpDir)

	var imgs []image.Image
	var displays []DisplayInfo
	xOff := 0

	for d := 1; d <= 4; d++ {
		outPath := filepath.Join(tmpDir, fmt.Sprintf("disp_%d.jpg", d))
		cmd := exec.Command("screencapture", "-x", "-t", "jpg", "-D", fmt.Sprintf("%d", d), outPath)
		if err := cmd.Run(); err != nil {
			break
		}
		st, err := os.Stat(outPath)
		if err != nil || st.Size() == 0 {
			break
		}
		f, err := os.Open(outPath)
		if err != nil {
			break
		}
		img, _, err := image.Decode(f)
		f.Close()
		if err != nil {
			break
		}
		b := img.Bounds()
		imgs = append(imgs, img)
		displays = append(displays, DisplayInfo{
			Index:  d,
			X:      xOff,
			Y:      0,
			Width:  b.Dx(),
			Height: b.Dy(),
		})
		xOff += b.Dx()
	}

	if len(imgs) == 0 {
		return nil, nil, fmt.Errorf("screencapture failed (check System Settings -> Privacy & Security -> Screen Recording)")
	}
	return StitchHorizontal(imgs), displays, nil
}

// ListDisplays returns basic display info; CaptureScreen populates exact dimensions.
func ListDisplays() []DisplayInfo {
	_, displays, err := CaptureScreen()
	if err != nil {
		return nil
	}
	return displays
}

var asnPattern = regexp.MustCompile(`ASN:[^\s"]+"?`)
var appNamePattern = regexp.MustCompile(`"LSDisplayName"="([^"]+)"`)

// GetActiveWindow returns the frontmost application name using lsappinfo,
// which requires NO Accessibility or Automation permissions on macOS.
func GetActiveWindow() WindowInfo {
	var info WindowInfo
	frontOut, err := exec.Command("lsappinfo", "front").Output()
	if err != nil {
		return info
	}
	asn := strings.TrimSpace(string(frontOut))
	if asn == "" {
		return info
	}
	if m := asnPattern.FindString(asn); m != "" {
		asn = strings.Trim(m, `"`)
	}
	infoOut, err := exec.Command("lsappinfo", "info", "-only", "name", asn).Output()
	if err != nil {
		return info
	}
	if m := appNamePattern.FindStringSubmatch(string(infoOut)); len(m) == 2 {
		info.Process = m[1]
		info.Title = m[1]
	} else {
		trimmed := strings.TrimSpace(string(infoOut))
		if trimmed != "" {
			info.Process = trimmed
		}
	}
	return info
}

// ListProcesses returns a deduplicated, sorted list of running process basenames.
func ListProcesses() []string {
	out, err := exec.Command("ps", "-axo", "comm=").Output()
	if err != nil {
		return nil
	}
	seen := make(map[string]struct{})
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		seen[filepath.Base(line)] = struct{}{}
	}
	res := make([]string, 0, len(seen))
	for k := range seen {
		res = append(res, k)
	}
	sort.Strings(res)
	return res
}

// GetClipboardText reads the macOS clipboard via pbpaste.
func GetClipboardText() (string, bool) {
	out, err := exec.Command("pbpaste").Output()
	if err != nil {
		return "", false
	}
	return string(out), true
}

// GetFreeDiskBytes returns available free bytes on the filesystem containing dir.
func GetFreeDiskBytes(dir string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return st.Bavail * uint64(st.Bsize), nil
}
