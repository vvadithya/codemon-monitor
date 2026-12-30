package capture

import (
	"image"
	"image/color"
	"testing"
)

func TestImageUtils(t *testing.T) {
	img := image.NewRGBA(image.Rect(0, 0, 1920, 1080))
	for y := 0; y < 1080; y++ {
		for x := 0; x < 1920; x++ {
			img.SetRGBA(x, y, color.RGBA{R: uint8(x % 255), G: uint8(y % 255), B: 120, A: 255})
		}
	}
	down := Downscale(img, 1280)
	if down.Bounds().Dx() != 1280 {
		t.Fatalf("expected downscaled width 1280, got %d", down.Bounds().Dx())
	}
	if IsBlank(down) {
		t.Fatalf("expected gradient image not to be blank")
	}
	if !FramesSimilar(down, down) {
		t.Fatalf("expected identical frames to be similar")
	}
	black := image.NewRGBA(image.Rect(0, 0, 320, 180))
	if !IsBlank(black) {
		t.Fatalf("expected black image to be detected as blank")
	}
}
