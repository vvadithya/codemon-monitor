//go:build linux

package capture

import (
	"encoding/binary"
	"fmt"
	"image"
	"os"
	"syscall"
	"unsafe"
)

// Pure-Go Linux kernel framebuffer (/dev/fb0) fallback capture — works on headless/console
// Linux kernels when neither Wayland screencopy nor X11 is active (if user has read permission).

const (
	fbioGetVScreenInfo = 0x4600
	fbioGetFScreenInfo = 0x4602
)

func fbCaptureScreen() (*image.RGBA, []DisplayInfo, error) {
	f, err := os.Open("/dev/fb0")
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()

	var vinfo [160]byte
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), fbioGetVScreenInfo, uintptr(unsafe.Pointer(&vinfo[0]))); errno != 0 {
		return nil, nil, fmt.Errorf("FBIOGET_VSCREENINFO failed: %v", errno)
	}
	var finfo [68]byte
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), fbioGetFScreenInfo, uintptr(unsafe.Pointer(&finfo[0]))); errno != 0 {
		return nil, nil, fmt.Errorf("FBIOGET_FSCREENINFO failed: %v", errno)
	}

	w := int(binary.LittleEndian.Uint32(vinfo[0:4]))
	h := int(binary.LittleEndian.Uint32(vinfo[4:8]))
	bpp := int(binary.LittleEndian.Uint32(vinfo[24:28]))
	redOff := int(binary.LittleEndian.Uint32(vinfo[32:36]))
	lineLen := int(binary.LittleEndian.Uint32(finfo[48:52]))
	smemLen := int(binary.LittleEndian.Uint32(finfo[24:28]))

	if w <= 0 || h <= 0 || lineLen <= 0 || (bpp != 32 && bpp != 16) {
		return nil, nil, fmt.Errorf("unsupported framebuffer geometry %dx%d %dbpp", w, h, bpp)
	}
	readLen := lineLen * h
	if smemLen > 0 && readLen > smemLen {
		readLen = smemLen
	}
	buf := make([]byte, readLen)
	n, err := f.ReadAt(buf, 0)
	if err != nil && n < lineLen*h {
		return nil, nil, err
	}

	out := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		srcRow := y * lineLen
		dstRow := y * out.Stride
		for x := 0; x < w; x++ {
			do := dstRow + x*4
			if bpp == 32 {
				so := srcRow + x*4
				if so+4 > len(buf) {
					break
				}
				if redOff == 16 {
					out.Pix[do] = buf[so+2]
					out.Pix[do+1] = buf[so+1]
					out.Pix[do+2] = buf[so]
				} else {
					out.Pix[do] = buf[so]
					out.Pix[do+1] = buf[so+1]
					out.Pix[do+2] = buf[so+2]
				}
			} else {
				// 16-bit RGB565
				so := srcRow + x*2
				if so+2 > len(buf) {
					break
				}
				px := binary.LittleEndian.Uint16(buf[so : so+2])
				out.Pix[do] = uint8(((px >> 11) & 0x1F) * 255 / 31)
				out.Pix[do+1] = uint8(((px >> 5) & 0x3F) * 255 / 63)
				out.Pix[do+2] = uint8((px & 0x1F) * 255 / 31)
			}
			out.Pix[do+3] = 255
		}
	}
	displays := []DisplayInfo{{Index: 1, X: 0, Y: 0, Width: w, Height: h}}
	return out, displays, nil
}
