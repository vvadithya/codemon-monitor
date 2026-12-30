//go:build linux

package capture

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Pure-Go Wayland data-control clipboard client (zero wl-paste binary!).
// Supports both standardized ext_data_control_manager_v1 and zwlr_data_control_manager_v1
// (used by Sway, Hyprland, KDE Plasma/KWin, River, Wayfire, COSMIC, and other wlroots compositors).
// If the compositor (e.g., GNOME Mutter) does not advertise either protocol, we cache
// wlUnsupported = true so subsequent calls return immediately without reconnecting.

var (
	wlStateMu     sync.Mutex
	wlUnsupported bool
)

const (
	wlDisplayID = uint32(1)

	wlDisplayReqSync        = uint16(0)
	wlDisplayReqGetRegistry = uint16(1)
	wlDisplayEvError        = uint16(0)
	wlDisplayEvDeleteID     = uint16(1)

	wlRegistryReqBind = uint16(0)
	wlRegistryEvGlobal = uint16(0)

	wlCallbackEvDone = uint16(0)

	wlDCManagerReqGetDevice = uint16(1)
	wlDCDeviceEvDataOffer   = uint16(0)
	wlDCDeviceEvSelection   = uint16(1)
	wlDCOfferReqReceive     = uint16(0)
	wlDCOfferEvOffer        = uint16(0)

	wlMaxClipboardBytes = 65536
)

func wlGetClipboardText() (string, bool) {
	display := os.Getenv("WAYLAND_DISPLAY")
	if display == "" {
		return "", false
	}

	wlStateMu.Lock()
	if wlUnsupported {
		wlStateMu.Unlock()
		return "", false
	}
	wlStateMu.Unlock()

	sockPath := display
	if !filepath.IsAbs(sockPath) {
		runtimeDir := os.Getenv("XDG_RUNTIME_DIR")
		if runtimeDir == "" {
			return "", false
		}
		sockPath = filepath.Join(runtimeDir, display)
	}

	conn, err := net.DialTimeout("unix", sockPath, 350*time.Millisecond)
	if err != nil {
		return "", false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(700 * time.Millisecond))

	uconn, ok := conn.(*net.UnixConn)
	if !ok {
		return "", false
	}

	nextID := uint32(2)
	allocID := func() uint32 {
		id := nextID
		nextID++
		return id
	}

	// Step 1: get_registry + sync to discover wl_seat and data-control manager.
	regID := allocID()
	sync1ID := allocID()

	var buf []byte
	buf = wlAppendMsg(buf, wlDisplayID, wlDisplayReqGetRegistry, wlUint32(regID))
	buf = wlAppendMsg(buf, wlDisplayID, wlDisplayReqSync, wlUint32(sync1ID))
	if _, err := uconn.Write(buf); err != nil {
		return "", false
	}

	var (
		seatName, seatVer uint32
		mgrName, mgrVer   uint32
		mgrIface          string
		hasSeat, hasMgr   bool
	)

	var recvBuf []byte
	done := false
	for !done {
		msgs, rest, err := wlReadMessages(uconn, recvBuf)
		if err != nil {
			return "", false
		}
		recvBuf = rest
		for _, m := range msgs {
			switch {
			case m.obj == wlDisplayID && m.op == wlDisplayEvError:
				return "", false
			case m.obj == regID && m.op == wlRegistryEvGlobal:
				name, ok1 := wlReadUint32(m.payload, 0)
				iface, off, ok2 := wlReadString(m.payload, 4)
				ver, ok3 := wlReadUint32(m.payload, off)
				if !ok1 || !ok2 || !ok3 {
					continue
				}
				switch iface {
				case "wl_seat":
					if !hasSeat {
						seatName, seatVer, hasSeat = name, ver, true
					}
				case "ext_data_control_manager_v1":
					mgrName, mgrVer, mgrIface, hasMgr = name, ver, iface, true
				case "zwlr_data_control_manager_v1":
					if mgrIface != "ext_data_control_manager_v1" {
						mgrName, mgrVer, mgrIface, hasMgr = name, ver, iface, true
					}
				}
			case m.obj == sync1ID && m.op == wlCallbackEvDone:
				done = true
			}
		}
	}

	if !hasMgr {
		// Compositor doesn't support data-control (e.g., GNOME Mutter).
		wlStateMu.Lock()
		wlUnsupported = true
		wlStateMu.Unlock()
		return "", false
	}
	if !hasSeat {
		return "", false
	}

	// Step 2: bind seat + manager, get_data_device, sync to receive current selection offer.
	seatID := allocID()
	mgrID := allocID()
	devID := allocID()
	sync2ID := allocID()

	if seatVer > 1 {
		seatVer = 1
	}
	if mgrVer > 1 {
		mgrVer = 1
	}

	buf = buf[:0]
	buf = wlAppendBind(buf, regID, seatName, "wl_seat", seatVer, seatID)
	buf = wlAppendBind(buf, regID, mgrName, mgrIface, mgrVer, mgrID)
	var devArgs []byte
	devArgs = append(devArgs, wlUint32(devID)...)
	devArgs = append(devArgs, wlUint32(seatID)...)
	buf = wlAppendMsg(buf, mgrID, wlDCManagerReqGetDevice, devArgs)
	buf = wlAppendMsg(buf, wlDisplayID, wlDisplayReqSync, wlUint32(sync2ID))
	if _, err := uconn.Write(buf); err != nil {
		return "", false
	}

	offers := make(map[uint32][]string)
	var selOffer uint32
	done = false
	for !done {
		msgs, rest, err := wlReadMessages(uconn, recvBuf)
		if err != nil {
			return "", false
		}
		recvBuf = rest
		for _, m := range msgs {
			switch {
			case m.obj == wlDisplayID && m.op == wlDisplayEvError:
				return "", false
			case m.obj == devID && m.op == wlDCDeviceEvDataOffer:
				oid, ok := wlReadUint32(m.payload, 0)
				if ok {
					offers[oid] = nil
				}
			case m.obj == devID && m.op == wlDCDeviceEvSelection:
				oid, ok := wlReadUint32(m.payload, 0)
				if ok {
					selOffer = oid
				}
			case m.obj == sync2ID && m.op == wlCallbackEvDone:
				done = true
			case m.op == wlDCOfferEvOffer:
				if _, isOffer := offers[m.obj]; isOffer {
					if mime, _, ok := wlReadString(m.payload, 0); ok {
						offers[m.obj] = append(offers[m.obj], mime)
					}
				}
			}
		}
	}

	if selOffer == 0 {
		return "", true
	}

	chosenMime := pickTextMime(offers[selOffer])
	if chosenMime == "" {
		return "", false
	}

	// Step 3: pipe + SCM_RIGHTS receive(mime, writeFD).
	var fds [2]int
	if err := syscall.Pipe(fds[:]); err != nil {
		return "", false
	}
	rFD, wFD := fds[0], fds[1]
	rFile := os.NewFile(uintptr(rFD), "wl-clip-r")
	defer rFile.Close()

	var msg []byte
	msg = wlAppendMsg(msg, selOffer, wlDCOfferReqReceive, wlString(chosenMime))
	sync3ID := allocID()
	oob := syscall.UnixRights(wFD)
	if _, _, err := uconn.WriteMsgUnix(msg, oob, nil); err != nil {
		_ = syscall.Close(wFD)
		return "", false
	}
	// Close our copy of the write end so the reader sees EOF when the compositor finishes.
	_ = syscall.Close(wFD)

	// Flush the receive request so the compositor starts writing into the pipe.
	flushMsg := wlAppendMsg(nil, wlDisplayID, wlDisplayReqSync, wlUint32(sync3ID))
	_, _ = uconn.Write(flushMsg)

	_ = rFile.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
	data, err := io.ReadAll(io.LimitReader(rFile, wlMaxClipboardBytes))
	if err != nil && len(data) == 0 {
		return "", false
	}
	return string(data), true
}

func pickTextMime(mimes []string) string {
	preferred := []string{
		"text/plain;charset=utf-8",
		"text/plain; charset=utf-8",
		"UTF8_STRING",
		"text/plain",
		"STRING",
	}
	for _, p := range preferred {
		for _, m := range mimes {
			if strings.EqualFold(m, p) {
				return m
			}
		}
	}
	for _, m := range mimes {
		if strings.HasPrefix(strings.ToLower(m), "text/plain") {
			return m
		}
	}
	return ""
}

type wlMsg struct {
	obj     uint32
	op      uint16
	payload []byte
}

func wlUint32(v uint32) []byte {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, v)
	return b
}

func wlString(s string) []byte {
	raw := append([]byte(s), 0)
	pad := (4 - (len(raw) % 4)) % 4
	out := make([]byte, 4+len(raw)+pad)
	binary.LittleEndian.PutUint32(out[:4], uint32(len(raw)))
	copy(out[4:], raw)
	return out
}

func wlAppendMsg(dst []byte, obj uint32, op uint16, payload []byte) []byte {
	total := 8 + len(payload)
	var hdr [8]byte
	binary.LittleEndian.PutUint32(hdr[0:4], obj)
	binary.LittleEndian.PutUint16(hdr[4:6], op)
	binary.LittleEndian.PutUint16(hdr[6:8], uint16(total))
	dst = append(dst, hdr[:]...)
	dst = append(dst, payload...)
	return dst
}

func wlAppendBind(dst []byte, regID, name uint32, iface string, ver, newID uint32) []byte {
	var p []byte
	p = append(p, wlUint32(name)...)
	p = append(p, wlString(iface)...)
	p = append(p, wlUint32(ver)...)
	p = append(p, wlUint32(newID)...)
	return wlAppendMsg(dst, regID, wlRegistryReqBind, p)
}

func wlReadUint32(b []byte, off int) (uint32, bool) {
	if off < 0 || off+4 > len(b) {
		return 0, false
	}
	return binary.LittleEndian.Uint32(b[off : off+4]), true
}

func wlReadString(b []byte, off int) (string, int, bool) {
	l, ok := wlReadUint32(b, off)
	if !ok {
		return "", 0, false
	}
	off += 4
	padded := int(l) + (4-(int(l)%4))%4
	if off+padded > len(b) {
		return "", 0, false
	}
	s := b[off : off+int(l)]
	if len(s) > 0 && s[len(s)-1] == 0 {
		s = s[:len(s)-1]
	}
	return string(s), off + padded, true
}

func wlReadMessages(conn net.Conn, pending []byte) ([]wlMsg, []byte, error) {
	tmp := make([]byte, 4096)
	n, err := conn.Read(tmp)
	if err != nil {
		return nil, pending, err
	}
	pending = append(pending, tmp[:n]...)
	var out []wlMsg
	off := 0
	for len(pending)-off >= 8 {
		obj := binary.LittleEndian.Uint32(pending[off : off+4])
		op := binary.LittleEndian.Uint16(pending[off+4 : off+6])
		sz := int(binary.LittleEndian.Uint16(pending[off+6 : off+8]))
		if sz < 8 {
			return nil, nil, fmt.Errorf("corrupt wayland message size %d", sz)
		}
		if len(pending)-off < sz {
			break
		}
		payload := make([]byte, sz-8)
		copy(payload, pending[off+8:off+sz])
		out = append(out, wlMsg{obj: obj, op: op, payload: payload})
		off += sz
	}
	rem := append([]byte(nil), pending[off:]...)
	return out, rem, nil
}
