//go:build linux

package capture

import (
	"fmt"
	"image"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// Pure-Go Wayland screencopy client (zwlr_screencopy_manager_v1) — zero external CLI
// binaries and works completely without a browser on Sway, Hyprland, River, Wayfire,
// Labwc, and other wlroots-based compositors.

var (
	wlScreenMu              sync.Mutex
	wlScreencopyUnsupported bool
)

const (
	wlShmReqCreatePool       = uint16(0)
	wlShmPoolReqCreateBuffer = uint16(0)
	wlShmPoolReqDestroy      = uint16(1)
	wlBufferReqDestroy       = uint16(0)

	wlScreencopyReqCaptureOutput = uint16(0)
	wlScreencopyFrameReqCopy     = uint16(0)
	wlScreencopyFrameReqDestroy  = uint16(1)

	wlScreencopyEvBuffer = uint16(0)
	wlScreencopyEvFlags  = uint16(1)
	wlScreencopyEvReady  = uint16(2)
	wlScreencopyEvFailed = uint16(3)

	wlShmFmtARGB8888 = uint32(0)
	wlShmFmtXRGB8888 = uint32(1)
	wlShmFmtABGR8888 = uint32(0x34324241) // 'AB24'
	wlShmFmtXBGR8888 = uint32(0x34324258) // 'XB24'

	wlFlagYInvert = uint32(1)
)

func wlCaptureScreen() (*image.RGBA, []DisplayInfo, error) {
	display := os.Getenv("WAYLAND_DISPLAY")
	if display == "" {
		return nil, nil, fmt.Errorf("WAYLAND_DISPLAY not set")
	}

	wlScreenMu.Lock()
	if wlScreencopyUnsupported {
		wlScreenMu.Unlock()
		return nil, nil, fmt.Errorf("compositor does not advertise zwlr_screencopy_manager_v1")
	}
	wlScreenMu.Unlock()

	sockPath := display
	if !filepath.IsAbs(sockPath) {
		runtimeDir := os.Getenv("XDG_RUNTIME_DIR")
		if runtimeDir == "" {
			return nil, nil, fmt.Errorf("XDG_RUNTIME_DIR not set")
		}
		sockPath = filepath.Join(runtimeDir, display)
	}

	conn, err := net.DialTimeout("unix", sockPath, 500*time.Millisecond)
	if err != nil {
		return nil, nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	uconn, ok := conn.(*net.UnixConn)
	if !ok {
		return nil, nil, fmt.Errorf("not a unix socket")
	}

	nextID := uint32(2)
	allocID := func() uint32 {
		id := nextID
		nextID++
		return id
	}

	type globalRef struct {
		name uint32
		ver  uint32
	}

	regID := allocID()
	sync1ID := allocID()

	var buf []byte
	buf = wlAppendMsg(buf, wlDisplayID, wlDisplayReqGetRegistry, wlUint32(regID))
	buf = wlAppendMsg(buf, wlDisplayID, wlDisplayReqSync, wlUint32(sync1ID))
	if _, err := uconn.Write(buf); err != nil {
		return nil, nil, err
	}

	var (
		shmRef     globalRef
		hasShm     bool
		mgrRef     globalRef
		hasMgr     bool
		outputs    []globalRef
		recvBuf    []byte
	)

	done := false
	for !done {
		msgs, rest, err := wlReadMessages(uconn, recvBuf)
		if err != nil {
			return nil, nil, err
		}
		recvBuf = rest
		for _, m := range msgs {
			switch {
			case m.obj == wlDisplayID && m.op == wlDisplayEvError:
				return nil, nil, fmt.Errorf("wayland display error")
			case m.obj == regID && m.op == wlRegistryEvGlobal:
				name, ok1 := wlReadUint32(m.payload, 0)
				iface, off, ok2 := wlReadString(m.payload, 4)
				ver, ok3 := wlReadUint32(m.payload, off)
				if !ok1 || !ok2 || !ok3 {
					continue
				}
				switch iface {
				case "wl_shm":
					if !hasShm {
						shmRef, hasShm = globalRef{name, ver}, true
					}
				case "zwlr_screencopy_manager_v1":
					if !hasMgr {
						mgrRef, hasMgr = globalRef{name, ver}, true
					}
				case "wl_output":
					if len(outputs) < 4 {
						outputs = append(outputs, globalRef{name, ver})
					}
				}
			case m.obj == sync1ID && m.op == wlCallbackEvDone:
				done = true
			}
		}
	}

	if !hasMgr {
		wlScreenMu.Lock()
		wlScreencopyUnsupported = true
		wlScreenMu.Unlock()
		return nil, nil, fmt.Errorf("compositor does not advertise zwlr_screencopy_manager_v1")
	}
	if !hasShm || len(outputs) == 0 {
		return nil, nil, fmt.Errorf("wayland missing wl_shm or wl_output")
	}

	shmID := allocID()
	mgrID := allocID()
	if shmRef.ver > 1 {
		shmRef.ver = 1
	}
	if mgrRef.ver > 3 {
		mgrRef.ver = 3
	}

	buf = buf[:0]
	buf = wlAppendBind(buf, regID, shmRef.name, "wl_shm", shmRef.ver, shmID)
	buf = wlAppendBind(buf, regID, mgrRef.name, "zwlr_screencopy_manager_v1", mgrRef.ver, mgrID)
	var outIDs []uint32
	for _, out := range outputs {
		oid := allocID()
		ver := out.ver
		if ver > 3 {
			ver = 3
		}
		buf = wlAppendBind(buf, regID, out.name, "wl_output", ver, oid)
		outIDs = append(outIDs, oid)
	}
	if _, err := uconn.Write(buf); err != nil {
		return nil, nil, err
	}

	var imgs []image.Image
	var displays []DisplayInfo
	xOff := 0

	for i, oid := range outIDs {
		img, nextRest, err := wlCaptureOneOutput(uconn, recvBuf, allocID, mgrID, shmID, oid)
		recvBuf = nextRest
		if err != nil {
			continue
		}
		b := img.Bounds()
		imgs = append(imgs, img)
		displays = append(displays, DisplayInfo{
			Index:  i + 1,
			X:      xOff,
			Y:      0,
			Width:  b.Dx(),
			Height: b.Dy(),
		})
		xOff += b.Dx()
	}

	if len(imgs) == 0 {
		return nil, nil, fmt.Errorf("zwlr_screencopy capture returned no outputs")
	}
	return StitchHorizontal(imgs), displays, nil
}

func wlCaptureOneOutput(uconn *net.UnixConn, recvBuf []byte, allocID func() uint32, mgrID, shmID, outID uint32) (*image.RGBA, []byte, error) {
	frameID := allocID()
	var args []byte
	args = append(args, wlUint32(frameID)...)
	args = append(args, wlUint32(1)...) // overlay_cursor = 1
	args = append(args, wlUint32(outID)...)
	req := wlAppendMsg(nil, mgrID, wlScreencopyReqCaptureOutput, args)
	if _, err := uconn.Write(req); err != nil {
		return nil, recvBuf, err
	}

	var (
		fmtCode, w, h, stride uint32
		hasBuf                bool
		flags                 uint32
		failed                bool
	)
	for !hasBuf && !failed {
		msgs, rest, err := wlReadMessages(uconn, recvBuf)
		if err != nil {
			return nil, recvBuf, err
		}
		recvBuf = rest
		for _, m := range msgs {
			if m.obj != frameID {
				continue
			}
			switch m.op {
			case wlScreencopyEvBuffer:
				f, ok1 := wlReadUint32(m.payload, 0)
				ww, ok2 := wlReadUint32(m.payload, 4)
				hh, ok3 := wlReadUint32(m.payload, 8)
				st, ok4 := wlReadUint32(m.payload, 12)
				if ok1 && ok2 && ok3 && ok4 {
					fmtCode, w, h, stride, hasBuf = f, ww, hh, st, true
				}
			case wlScreencopyEvFailed:
				failed = true
			}
		}
	}
	if failed || w == 0 || h == 0 || stride == 0 {
		_, _ = uconn.Write(wlAppendMsg(nil, frameID, wlScreencopyFrameReqDestroy, nil))
		return nil, recvBuf, fmt.Errorf("screencopy frame failed or invalid geometry")
	}

	size := int64(stride) * int64(h)
	if size <= 0 || size > 128*1024*1024 {
		_, _ = uconn.Write(wlAppendMsg(nil, frameID, wlScreencopyFrameReqDestroy, nil))
		return nil, recvBuf, fmt.Errorf("invalid shm buffer size %d", size)
	}

	// Create temporary shm backing file (prefer /dev/shm, fallback /tmp) and unlink immediately.
	shmFile, err := os.CreateTemp("/dev/shm", "codemon-shm-*")
	if err != nil {
		shmFile, err = os.CreateTemp("", "codemon-shm-*")
		if err != nil {
			_, _ = uconn.Write(wlAppendMsg(nil, frameID, wlScreencopyFrameReqDestroy, nil))
			return nil, recvBuf, err
		}
	}
	shmPath := shmFile.Name()
	_ = os.Remove(shmPath)
	defer shmFile.Close()

	if err := shmFile.Truncate(size); err != nil {
		_, _ = uconn.Write(wlAppendMsg(nil, frameID, wlScreencopyFrameReqDestroy, nil))
		return nil, recvBuf, err
	}
	mapped, err := syscall.Mmap(int(shmFile.Fd()), 0, int(size), syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED)
	if err != nil {
		_, _ = uconn.Write(wlAppendMsg(nil, frameID, wlScreencopyFrameReqDestroy, nil))
		return nil, recvBuf, err
	}
	defer syscall.Munmap(mapped)

	poolID := allocID()
	var poolArgs []byte
	poolArgs = append(poolArgs, wlUint32(poolID)...)
	poolArgs = append(poolArgs, wlUint32(uint32(size))...)
	poolMsg := wlAppendMsg(nil, shmID, wlShmReqCreatePool, poolArgs)
	oob := syscall.UnixRights(int(shmFile.Fd()))
	if _, _, err := uconn.WriteMsgUnix(poolMsg, oob, nil); err != nil {
		_, _ = uconn.Write(wlAppendMsg(nil, frameID, wlScreencopyFrameReqDestroy, nil))
		return nil, recvBuf, err
	}

	bufID := allocID()
	var bufArgs []byte
	bufArgs = append(bufArgs, wlUint32(bufID)...)
	bufArgs = append(bufArgs, wlUint32(0)...) // offset
	bufArgs = append(bufArgs, wlUint32(w)...)
	bufArgs = append(bufArgs, wlUint32(h)...)
	bufArgs = append(bufArgs, wlUint32(stride)...)
	bufArgs = append(bufArgs, wlUint32(fmtCode)...)

	var copyBatch []byte
	copyBatch = wlAppendMsg(copyBatch, poolID, wlShmPoolReqCreateBuffer, bufArgs)
	copyBatch = wlAppendMsg(copyBatch, frameID, wlScreencopyFrameReqCopy, wlUint32(bufID))
	if _, err := uconn.Write(copyBatch); err != nil {
		return nil, recvBuf, err
	}

	ready := false
	for !ready && !failed {
		msgs, rest, err := wlReadMessages(uconn, recvBuf)
		if err != nil {
			return nil, recvBuf, err
		}
		recvBuf = rest
		for _, m := range msgs {
			if m.obj != frameID {
				continue
			}
			switch m.op {
			case wlScreencopyEvFlags:
				if fl, ok := wlReadUint32(m.payload, 0); ok {
					flags = fl
				}
			case wlScreencopyEvReady:
				ready = true
			case wlScreencopyEvFailed:
				failed = true
			}
		}
	}

	var cleanup []byte
	cleanup = wlAppendMsg(cleanup, bufID, wlBufferReqDestroy, nil)
	cleanup = wlAppendMsg(cleanup, poolID, wlShmPoolReqDestroy, nil)
	cleanup = wlAppendMsg(cleanup, frameID, wlScreencopyFrameReqDestroy, nil)
	_, _ = uconn.Write(cleanup)

	if !ready || failed {
		return nil, recvBuf, fmt.Errorf("screencopy copy failed")
	}

	out := image.NewRGBA(image.Rect(0, 0, int(w), int(h)))
	yInvert := (flags & wlFlagYInvert) != 0
	for y := 0; y < int(h); y++ {
		srcY := y
		if yInvert {
			srcY = int(h) - 1 - y
		}
		srcRow := srcY * int(stride)
		dstRow := y * out.Stride
		for x := 0; x < int(w); x++ {
			so := srcRow + x*4
			do := dstRow + x*4
			if so+4 > len(mapped) {
				break
			}
			switch fmtCode {
			case wlShmFmtXBGR8888, wlShmFmtABGR8888:
				out.Pix[do] = mapped[so]
				out.Pix[do+1] = mapped[so+1]
				out.Pix[do+2] = mapped[so+2]
			case wlShmFmtXRGB8888, wlShmFmtARGB8888:
				fallthrough
			default:
				// Little-endian XRGB/ARGB is B, G, R, X/A in memory.
				out.Pix[do] = mapped[so+2]
				out.Pix[do+1] = mapped[so+1]
				out.Pix[do+2] = mapped[so]
			}
			out.Pix[do+3] = 255
		}
	}
	return out, recvBuf, nil
}
