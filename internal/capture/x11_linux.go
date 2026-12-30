//go:build linux

package capture

import (
	"fmt"
	"image"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jezek/xgb"
	"github.com/jezek/xgb/xproto"
)

// Pure-Go X11 client using github.com/jezek/xgb (zero xclip, xsel, xdotool, or scrot!).

var (
	x11Mu   sync.Mutex
	x11Conn *xgb.Conn
	x11Root xproto.Window
	x11Scr  *xproto.ScreenInfo
)

const x11MaxClipboardBytes = 65536

func x11ConnectLocked() (*xgb.Conn, *xproto.ScreenInfo, error) {
	if x11Conn != nil {
		return x11Conn, x11Scr, nil
	}
	if os.Getenv("DISPLAY") == "" {
		return nil, nil, fmt.Errorf("DISPLAY not set")
	}
	conn, err := xgb.NewConn()
	if err != nil {
		return nil, nil, err
	}
	setup := xproto.Setup(conn)
	scr := setup.DefaultScreen(conn)
	x11Conn = conn
	x11Root = scr.Root
	x11Scr = scr
	return conn, scr, nil
}

func x11ResetLocked() {
	if x11Conn != nil {
		x11Conn.Close()
		x11Conn = nil
		x11Scr = nil
		x11Root = 0
	}
}

func x11InternAtom(conn *xgb.Conn, name string) (xproto.Atom, error) {
	reply, err := xproto.InternAtom(conn, false, uint16(len(name)), name).Reply()
	if err != nil {
		return 0, err
	}
	return reply.Atom, nil
}

func x11GetClipboardText() (string, bool) {
	if os.Getenv("DISPLAY") == "" {
		return "", false
	}
	// Use a dedicated short-lived connection for event waiting so selection events
	// never contend with other X11 calls.
	conn, err := xgb.NewConn()
	if err != nil {
		return "", false
	}
	defer conn.Close()

	setup := xproto.Setup(conn)
	scr := setup.DefaultScreen(conn)

	clipAtom, err := x11InternAtom(conn, "CLIPBOARD")
	if err != nil {
		return "", false
	}
	utf8Atom, err := x11InternAtom(conn, "UTF8_STRING")
	if err != nil {
		return "", false
	}
	propAtom, err := x11InternAtom(conn, "CODEMON_CLIP")
	if err != nil {
		return "", false
	}
	incrAtom, err := x11InternAtom(conn, "INCR")
	if err != nil {
		return "", false
	}

	wid, err := xproto.NewWindowId(conn)
	if err != nil {
		return "", false
	}
	_ = xproto.CreateWindow(
		conn, scr.RootDepth, wid, scr.Root,
		0, 0, 1, 1, 0,
		xproto.WindowClassInputOutput, scr.RootVisual,
		xproto.CwEventMask, []uint32{xproto.EventMaskPropertyChange},
	)
	defer xproto.DestroyWindow(conn, wid)

	// Spawn a single event reader goroutine for the lifetime of this connection
	// so fallback attempts never compete on conn.WaitForEvent().
	evCh := make(chan xgb.Event, 16)
	stopCh := make(chan struct{})
	defer close(stopCh)
	go func() {
		defer close(evCh)
		for {
			ev, err := conn.WaitForEvent()
			if err != nil || ev == nil {
				return
			}
			select {
			case evCh <- ev:
			case <-stopCh:
				return
			}
		}
	}()

	// Try UTF8_STRING first, then fall back to STRING.
	for _, target := range []xproto.Atom{utf8Atom, xproto.AtomString} {
		if txt, ok := x11FetchSelection(conn, wid, clipAtom, target, propAtom, incrAtom, evCh); ok {
			return txt, true
		}
	}
	return "", false
}

func x11FetchSelection(conn *xgb.Conn, wid xproto.Window, selection, target, prop, incrAtom xproto.Atom, evCh <-chan xgb.Event) (string, bool) {
	if err := xproto.ConvertSelectionChecked(conn, wid, selection, target, prop, xproto.TimeCurrentTime).Check(); err != nil {
		return "", false
	}

	deadline := time.NewTimer(250 * time.Millisecond)
	defer deadline.Stop()

	notified := false
	for !notified {
		select {
		case ev, ok := <-evCh:
			if !ok {
				return "", false
			}
			if sn, ok := ev.(xproto.SelectionNotifyEvent); ok && sn.Requestor == wid && (sn.Target == target || sn.Target == 0) {
				if sn.Property == xproto.AtomNone {
					return "", false
				}
				notified = true
			}
		case <-deadline.C:
			return "", false
		}
	}

	propReply, err := xproto.GetProperty(conn, true, wid, prop, xproto.GetPropertyTypeAny, 0, x11MaxClipboardBytes/4).Reply()
	if err != nil || propReply == nil {
		return "", false
	}
	if propReply.Type != incrAtom {
		return string(propReply.Value), true
	}

	// INCR chunked transfer.
	var out []byte
	incrDeadline := time.NewTimer(600 * time.Millisecond)
	defer incrDeadline.Stop()
	for len(out) < x11MaxClipboardBytes {
		select {
		case ev, ok := <-evCh:
			if !ok {
				return string(out), len(out) > 0
			}
			pn, ok := ev.(xproto.PropertyNotifyEvent)
			if !ok || pn.Window != wid || pn.Atom != prop || pn.State != xproto.PropertyNewValue {
				continue
			}
			chunk, err := xproto.GetProperty(conn, true, wid, prop, xproto.GetPropertyTypeAny, 0, x11MaxClipboardBytes/4).Reply()
			if err != nil || chunk == nil {
				return string(out), len(out) > 0
			}
			if chunk.ValueLen == 0 {
				return string(out), true
			}
			rem := x11MaxClipboardBytes - len(out)
			if len(chunk.Value) > rem {
				out = append(out, chunk.Value[:rem]...)
				return string(out), true
			}
			out = append(out, chunk.Value...)
		case <-incrDeadline.C:
			return string(out), len(out) > 0
		}
	}
	return string(out), true
}

func x11GetActiveWindow() WindowInfo {
	var info WindowInfo
	x11Mu.Lock()
	defer x11Mu.Unlock()

	conn, _, err := x11ConnectLocked()
	if err != nil {
		return info
	}

	activeAtom, err := x11InternAtom(conn, "_NET_ACTIVE_WINDOW")
	if err != nil {
		x11ResetLocked()
		return info
	}
	reply, err := xproto.GetProperty(conn, false, x11Root, activeAtom, xproto.AtomWindow, 0, 1).Reply()
	if err != nil || reply == nil || len(reply.Value) < 4 {
		return info
	}
	win := xproto.Window(xgb.Get32(reply.Value))
	if win == 0 {
		return info
	}

	// Title: _NET_WM_NAME (UTF-8), fallback WM_NAME.
	if nameAtom, err := x11InternAtom(conn, "_NET_WM_NAME"); err == nil {
		if utf8Atom, err := x11InternAtom(conn, "UTF8_STRING"); err == nil {
			if tr, err := xproto.GetProperty(conn, false, win, nameAtom, utf8Atom, 0, 256).Reply(); err == nil && tr != nil && len(tr.Value) > 0 {
				info.Title = strings.TrimSpace(string(tr.Value))
			}
		}
	}
	if info.Title == "" {
		if tr, err := xproto.GetProperty(conn, false, win, xproto.AtomWmName, xproto.GetPropertyTypeAny, 0, 256).Reply(); err == nil && tr != nil && len(tr.Value) > 0 {
			info.Title = strings.TrimSpace(string(tr.Value))
		}
	}

	// Owning process via _NET_WM_PID -> /proc/<pid>/comm.
	if pidAtom, err := x11InternAtom(conn, "_NET_WM_PID"); err == nil {
		if pr, err := xproto.GetProperty(conn, false, win, pidAtom, xproto.AtomCardinal, 0, 1).Reply(); err == nil && pr != nil && len(pr.Value) >= 4 {
			pid := xgb.Get32(pr.Value)
			if pid > 0 {
				if comm, err := os.ReadFile(filepath.Join("/proc", strconv.FormatUint(uint64(pid), 10), "comm")); err == nil {
					info.Process = strings.TrimSpace(string(comm))
				}
			}
		}
	}
	return info
}

func x11CaptureScreen() (*image.RGBA, []DisplayInfo, error) {
	x11Mu.Lock()
	defer x11Mu.Unlock()

	conn, scr, err := x11ConnectLocked()
	if err != nil {
		return nil, nil, err
	}
	w := int(scr.WidthInPixels)
	h := int(scr.HeightInPixels)
	if w <= 0 || h <= 0 {
		return nil, nil, fmt.Errorf("invalid X11 screen size %dx%d", w, h)
	}

	imgReply, err := xproto.GetImage(conn, xproto.ImageFormatZPixmap, xproto.Drawable(scr.Root), 0, 0, uint16(w), uint16(h), 0xffffffff).Reply()
	if err != nil {
		x11ResetLocked()
		return nil, nil, fmt.Errorf("X11 GetImage failed: %w", err)
	}
	data := imgReply.Data
	if len(data) < w*h*4 {
		return nil, nil, fmt.Errorf("unexpected X11 image byte length %d (expected >= %d)", len(data), w*h*4)
	}

	out := image.NewRGBA(image.Rect(0, 0, w, h))
	// ZPixmap on little-endian Xorg is BGRX (byte 0=B, 1=G, 2=R, 3=pad).
	for i := 0; i < w*h*4; i += 4 {
		out.Pix[i] = data[i+2]
		out.Pix[i+1] = data[i+1]
		out.Pix[i+2] = data[i]
		out.Pix[i+3] = 255
	}
	displays := []DisplayInfo{{Index: 1, X: 0, Y: 0, Width: w, Height: h}}
	return out, displays, nil
}
