package capture

import "github.com/vvadithya/codemon-monitor/internal/format"

// DisplayInfo describes a connected monitor.
type DisplayInfo = format.DisplayMeta

// WindowInfo holds the currently focused window title and owning process name.
type WindowInfo struct {
	Title   string
	Process string
}

// ScreenCapture holds the result of a full multi-monitor screenshot capture.
type ScreenCapture struct {
	Displays []DisplayInfo
	Width    int
	Height   int
}
