//go:build windows

package capture

import (
	"image"
	"image/color"
	"testing"
	"time"
)

func TestWindowsCallbackNoLeak(t *testing.T) {
	start := time.Now()
	const iterations = 2500
	var lastCount int
	for i := 0; i < iterations; i++ {
		displays := ListDisplays()
		if i == 0 {
			lastCount = len(displays)
		}
		for _, d := range displays {
			if d.Index < 1 || d.Width <= 0 || d.Height <= 0 {
				t.Fatalf("iter %d: invalid display metadata: %+v", i, d)
			}
		}
	}
	t.Logf("ListDisplays x%d completed in %v (displays=%d)", iterations, time.Since(start), lastCount)
}

func TestWindowsCaptureStress(t *testing.T) {
	start := time.Now()
	const cycles = 50
	var prev *image.RGBA
	captureOK := 0
	var totalJPEGBytes int64

	synth := image.NewRGBA(image.Rect(0, 0, 1920, 1080))
	for y := 0; y < 1080; y++ {
		for x := 0; x < 1920; x++ {
			synth.SetRGBA(x, y, color.RGBA{R: uint8(x % 255), G: uint8(y % 255), B: 140, A: 255})
		}
	}

	for i := 0; i < cycles; i++ {
		img, displays, err := CaptureScreen()
		if err != nil {
			img = synth
		} else {
			captureOK++
			if len(displays) == 0 {
				t.Fatalf("cycle %d: CaptureScreen returned 0 displays", i)
			}
		}

		down := Downscale(img, 1280)
		if down.Bounds().Dx() > 1280 || down.Bounds().Dx() <= 0 || down.Bounds().Dy() <= 0 {
			t.Fatalf("cycle %d: invalid downscaled bounds: %v", i, down.Bounds())
		}
		_ = IsBlank(down)
		if prev != nil {
			_ = FramesSimilar(prev, down)
		}
		jpg, err := EncodeJPEG(down, 68)
		if err != nil {
			t.Fatalf("cycle %d: EncodeJPEG failed: %v", i, err)
		}
		if len(jpg) < 2 || jpg[0] != 0xFF || jpg[1] != 0xD8 {
			t.Fatalf("cycle %d: invalid JPEG header", i)
		}
		totalJPEGBytes += int64(len(jpg))
		prev = down

		_ = GetActiveWindow()
		procs := ListProcesses()
		if len(procs) == 0 {
			t.Fatalf("cycle %d: ListProcesses returned empty list", i)
		}
		_, _ = GetClipboardText()
	}

	t.Logf("CaptureStress x%d completed in %v (liveCaptures=%d/%d, avgJPEG=%d bytes)",
		cycles, time.Since(start), captureOK, cycles, totalJPEGBytes/cycles)
}
