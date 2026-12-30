//go:build windows

package capture

import (
	"fmt"
	"image"
	"path/filepath"
	"sort"
	"sync"
	"syscall"
	"unsafe"
)

var (
	user32   = syscall.NewLazyDLL("user32.dll")
	gdi32    = syscall.NewLazyDLL("gdi32.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")

	procSetProcessDpiAwarenessContext = user32.NewProc("SetProcessDpiAwarenessContext")
	procSetProcessDPIAware            = user32.NewProc("SetProcessDPIAware")
	procGetSystemMetrics              = user32.NewProc("GetSystemMetrics")
	procGetDC                         = user32.NewProc("GetDC")
	procReleaseDC                     = user32.NewProc("ReleaseDC")
	procEnumDisplayMonitors           = user32.NewProc("EnumDisplayMonitors")
	procGetForegroundWindow           = user32.NewProc("GetForegroundWindow")
	procGetWindowTextW                = user32.NewProc("GetWindowTextW")
	procGetWindowThreadProcessId      = user32.NewProc("GetWindowThreadProcessId")
	procOpenClipboard                 = user32.NewProc("OpenClipboard")
	procCloseClipboard                = user32.NewProc("CloseClipboard")
	procIsClipboardFormatAvailable    = user32.NewProc("IsClipboardFormatAvailable")
	procGetClipboardData              = user32.NewProc("GetClipboardData")

	procCreateCompatibleDC     = gdi32.NewProc("CreateCompatibleDC")
	procCreateCompatibleBitmap = gdi32.NewProc("CreateCompatibleBitmap")
	procSelectObject           = gdi32.NewProc("SelectObject")
	procBitBlt                 = gdi32.NewProc("BitBlt")
	procGetDIBits              = gdi32.NewProc("GetDIBits")
	procDeleteObject           = gdi32.NewProc("DeleteObject")
	procDeleteDC               = gdi32.NewProc("DeleteDC")

	procOpenProcess                = kernel32.NewProc("OpenProcess")
	procCloseHandle                = kernel32.NewProc("CloseHandle")
	procQueryFullProcessImageNameW = kernel32.NewProc("QueryFullProcessImageNameW")
	procCreateToolhelp32Snapshot   = kernel32.NewProc("CreateToolhelp32Snapshot")
	procProcess32FirstW            = kernel32.NewProc("Process32FirstW")
	procProcess32NextW             = kernel32.NewProc("Process32NextW")
	procGlobalLock                 = kernel32.NewProc("GlobalLock")
	procGlobalUnlock               = kernel32.NewProc("GlobalUnlock")
	procGetDiskFreeSpaceExW        = kernel32.NewProc("GetDiskFreeSpaceExW")
)

const (
	smXVirtualScreen  = 76
	smYVirtualScreen  = 77
	smCXVirtualScreen = 78
	smCYVirtualScreen = 79

	srcCopy        = 0x00CC0020
	captureBlt     = 0x40000000
	biRGB          = 0
	dibRGBColors   = 0
	cfUnicodeText  = 13
	th32csSnapProc = 0x00000002
	maxPath        = 260

	processQueryLimitedInfo = 0x1000
)

type rect struct {
	Left, Top, Right, Bottom int32
}

type bitmapInfoHeader struct {
	BiSize          uint32
	BiWidth         int32
	BiHeight        int32
	BiPlanes        uint16
	BiBitCount      uint16
	BiCompression   uint32
	BiSizeImage     uint32
	BiXPelsPerMeter int32
	BiYPelsPerMeter int32
	BiClrUsed       uint32
	BiClrImportant  uint32
}

type bitmapInfo struct {
	BmiHeader bitmapInfoHeader
	BmiColors [1]uint32
}

type processEntry32W struct {
	Size              uint32
	Usage             uint32
	ProcessID         uint32
	DefaultHeapID     uintptr
	ModuleID          uint32
	Threads           uint32
	ParentProcessID   uint32
	PriClassBase      int32
	Flags             uint32
	ExeFile           [maxPath]uint16
}

// InitPlatform enables Per-Monitor DPI awareness so 125%/150% scaled laptops capture
// the full screen instead of a cropped top-left corner.
func InitPlatform() {
	const perMonitorAwareV2 = ^uintptr(3) // (DPI_AWARENESS_CONTEXT)-4
	if procSetProcessDpiAwarenessContext.Find() == nil {
		r, _, _ := procSetProcessDpiAwarenessContext.Call(perMonitorAwareV2)
		if r != 0 {
			return
		}
	}
	if procSetProcessDPIAware.Find() == nil {
		_, _, _ = procSetProcessDPIAware.Call()
	}
}

// CaptureScreen captures the entire Windows virtual desktop across all connected monitors.
func CaptureScreen() (*image.RGBA, []DisplayInfo, error) {
	x, _, _ := procGetSystemMetrics.Call(smXVirtualScreen)
	y, _, _ := procGetSystemMetrics.Call(smYVirtualScreen)
	w, _, _ := procGetSystemMetrics.Call(smCXVirtualScreen)
	h, _, _ := procGetSystemMetrics.Call(smCYVirtualScreen)

	vx := int32(x)
	vy := int32(y)
	vw := int(int32(w))
	vh := int(int32(h))
	if vw <= 0 || vh <= 0 {
		return nil, nil, fmt.Errorf("invalid virtual screen size %dx%d", vw, vh)
	}

	hdcScreen, _, err := procGetDC.Call(0)
	if hdcScreen == 0 {
		return nil, nil, fmt.Errorf("GetDC failed: %w", err)
	}
	defer procReleaseDC.Call(0, hdcScreen)

	hdcMem, _, err := procCreateCompatibleDC.Call(hdcScreen)
	if hdcMem == 0 {
		return nil, nil, fmt.Errorf("CreateCompatibleDC failed: %w", err)
	}
	defer procDeleteDC.Call(hdcMem)

	hBitmap, _, err := procCreateCompatibleBitmap.Call(hdcScreen, uintptr(vw), uintptr(vh))
	if hBitmap == 0 {
		return nil, nil, fmt.Errorf("CreateCompatibleBitmap failed: %w", err)
	}
	defer procDeleteObject.Call(hBitmap)

	oldObj, _, _ := procSelectObject.Call(hdcMem, hBitmap)
	defer procSelectObject.Call(hdcMem, oldObj)

	// BitBlt full virtual screen (includes all monitors).
	ok, _, err := procBitBlt.Call(
		hdcMem, 0, 0, uintptr(vw), uintptr(vh),
		hdcScreen, uintptr(vx), uintptr(vy),
		srcCopy|captureBlt,
	)
	if ok == 0 {
		// Retry without CAPTUREBLT for environments where layered capture fails.
		ok, _, err = procBitBlt.Call(
			hdcMem, 0, 0, uintptr(vw), uintptr(vh),
			hdcScreen, uintptr(vx), uintptr(vy),
			srcCopy,
		)
		if ok == 0 {
			return nil, nil, fmt.Errorf("BitBlt failed: %w", err)
		}
	}

	var bi bitmapInfo
	bi.BmiHeader.BiSize = uint32(unsafe.Sizeof(bi.BmiHeader))
	bi.BmiHeader.BiWidth = int32(vw)
	bi.BmiHeader.BiHeight = -int32(vh) // negative = top-down DIB
	bi.BmiHeader.BiPlanes = 1
	bi.BmiHeader.BiBitCount = 32
	bi.BmiHeader.BiCompression = biRGB

	buf := make([]byte, vw*vh*4)
	lines, _, err := procGetDIBits.Call(
		hdcMem, hBitmap, 0, uintptr(vh),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&bi)),
		dibRGBColors,
	)
	if lines == 0 {
		return nil, nil, fmt.Errorf("GetDIBits failed: %w", err)
	}

	img := image.NewRGBA(image.Rect(0, 0, vw, vh))
	// Convert BGRA -> RGBA.
	for i := 0; i < len(buf); i += 4 {
		img.Pix[i] = buf[i+2]
		img.Pix[i+1] = buf[i+1]
		img.Pix[i+2] = buf[i]
		img.Pix[i+3] = 255
	}

	displays := ListDisplays()
	if len(displays) == 0 {
		displays = []DisplayInfo{{Index: 1, X: int(vx), Y: int(vy), Width: vw, Height: vh}}
	}
	return img, displays, nil
}

var (
	enumMonitorsMu       sync.Mutex
	enumMonitorsOut      []DisplayInfo
	enumMonitorsCallback = syscall.NewCallback(func(hMon uintptr, hdcMon uintptr, lprc uintptr, dwData uintptr) uintptr {
		r := (*rect)(unsafe.Pointer(lprc))
		enumMonitorsOut = append(enumMonitorsOut, DisplayInfo{
			Index:  len(enumMonitorsOut) + 1,
			X:      int(r.Left),
			Y:      int(r.Top),
			Width:  int(r.Right - r.Left),
			Height: int(r.Bottom - r.Top),
		})
		return 1
	})
)

// ListDisplays enumerates all connected Windows monitors.
// Uses a single package-level callback to avoid exhausting Go's fixed 2,000-slot
// Windows callback table over long recording sessions.
func ListDisplays() []DisplayInfo {
	enumMonitorsMu.Lock()
	defer enumMonitorsMu.Unlock()
	enumMonitorsOut = enumMonitorsOut[:0]
	_, _, _ = procEnumDisplayMonitors.Call(0, 0, enumMonitorsCallback, 0)
	displays := make([]DisplayInfo, len(enumMonitorsOut))
	copy(displays, enumMonitorsOut)
	return displays
}

// GetActiveWindow returns the foreground window title and owning process executable name.
func GetActiveWindow() WindowInfo {
	var info WindowInfo
	hwnd, _, _ := procGetForegroundWindow.Call()
	if hwnd == 0 {
		return info
	}

	titleBuf := make([]uint16, 512)
	n, _, _ := procGetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(&titleBuf[0])), uintptr(len(titleBuf)))
	if n > 0 {
		info.Title = syscall.UTF16ToString(titleBuf[:n])
	}

	var pid uint32
	_, _, _ = procGetWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
	if pid != 0 {
		hProc, _, _ := procOpenProcess.Call(processQueryLimitedInfo, 0, uintptr(pid))
		if hProc != 0 {
			defer procCloseHandle.Call(hProc)
			nameBuf := make([]uint16, 1024)
			size := uint32(len(nameBuf))
			ok, _, _ := procQueryFullProcessImageNameW.Call(hProc, 0, uintptr(unsafe.Pointer(&nameBuf[0])), uintptr(unsafe.Pointer(&size)))
			if ok != 0 && size > 0 {
				info.Process = filepath.Base(syscall.UTF16ToString(nameBuf[:size]))
			}
		}
	}
	return info
}

// ListProcesses returns a deduplicated, sorted list of running process names.
func ListProcesses() []string {
	snap, _, _ := procCreateToolhelp32Snapshot.Call(th32csSnapProc, 0)
	if snap == uintptr(^uintptr(0)) { // INVALID_HANDLE_VALUE
		return nil
	}
	defer procCloseHandle.Call(snap)

	var entry processEntry32W
	entry.Size = uint32(unsafe.Sizeof(entry))

	seen := make(map[string]struct{})
	r, _, _ := procProcess32FirstW.Call(snap, uintptr(unsafe.Pointer(&entry)))
	for r != 0 {
		name := syscall.UTF16ToString(entry.ExeFile[:])
		if name != "" {
			seen[name] = struct{}{}
		}
		entry.Size = uint32(unsafe.Sizeof(entry))
		r, _, _ = procProcess32NextW.Call(snap, uintptr(unsafe.Pointer(&entry)))
	}

	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// GetClipboardText reads Unicode text from the Windows clipboard safely.
// Returns ("", false) if unavailable, locked by another app, or non-text.
func GetClipboardText() (string, bool) {
	avail, _, _ := procIsClipboardFormatAvailable.Call(cfUnicodeText)
	if avail == 0 {
		return "", false
	}
	ok, _, _ := procOpenClipboard.Call(0)
	if ok == 0 {
		return "", false
	}
	defer procCloseClipboard.Call()

	hData, _, _ := procGetClipboardData.Call(cfUnicodeText)
	if hData == 0 {
		return "", false
	}
	ptr, _, _ := procGlobalLock.Call(hData)
	if ptr == 0 {
		return "", false
	}
	defer procGlobalUnlock.Call(hData)

	// Cap read at 128K UTF-16 code units to prevent runaway allocations.
	const maxChars = 131072
	u16 := make([]uint16, 0, 256)
	base := uintptr(ptr)
	for i := 0; i < maxChars; i++ {
		ch := *(*uint16)(unsafe.Pointer(base + uintptr(i*2)))
		if ch == 0 {
			break
		}
		u16 = append(u16, ch)
	}
	return syscall.UTF16ToString(u16), true
}

// GetFreeDiskBytes returns available free bytes on the filesystem containing dir.
func GetFreeDiskBytes(dir string) (uint64, error) {
	p, err := syscall.UTF16PtrFromString(dir)
	if err != nil {
		return 0, err
	}
	var freeAvail, totalBytes, totalFree uint64
	r, _, err := procGetDiskFreeSpaceExW.Call(
		uintptr(unsafe.Pointer(p)),
		uintptr(unsafe.Pointer(&freeAvail)),
		uintptr(unsafe.Pointer(&totalBytes)),
		uintptr(unsafe.Pointer(&totalFree)),
	)
	if r == 0 {
		return 0, err
	}
	return freeAvail, nil
}
