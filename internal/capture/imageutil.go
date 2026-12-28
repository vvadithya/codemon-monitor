package capture

import (
	"bytes"
	"image"
	"image/draw"
	"image/jpeg"
	"math"
)

// Downscale resizes img proportionally so its width does not exceed maxWidth.
// If img is already narrower or equal, it is converted to *image.RGBA without scaling.
func Downscale(img image.Image, maxWidth int) *image.RGBA {
	b := img.Bounds()
	srcW := b.Dx()
	srcH := b.Dy()
	if srcW <= 0 || srcH <= 0 {
		return image.NewRGBA(image.Rect(0, 0, 1, 1))
	}
	if maxWidth <= 0 || srcW <= maxWidth {
		dst := image.NewRGBA(image.Rect(0, 0, srcW, srcH))
		draw.Draw(dst, dst.Bounds(), img, b.Min, draw.Src)
		return dst
	}

	dstW := maxWidth
	dstH := int(math.Round(float64(srcH) * float64(dstW) / float64(srcW)))
	if dstH < 1 {
		dstH = 1
	}

	srcRGBA, ok := img.(*image.RGBA)
	if !ok {
		srcRGBA = image.NewRGBA(image.Rect(0, 0, srcW, srcH))
		draw.Draw(srcRGBA, srcRGBA.Bounds(), img, b.Min, draw.Src)
	}

	dst := image.NewRGBA(image.Rect(0, 0, dstW, dstH))
	xRatio := float64(srcW) / float64(dstW)
	yRatio := float64(srcH) / float64(dstH)

	for y := 0; y < dstH; y++ {
		sy0 := int(float64(y) * yRatio)
		sy1 := int(float64(y+1) * yRatio)
		if sy1 <= sy0 {
			sy1 = sy0 + 1
		}
		if sy1 > srcH {
			sy1 = srcH
		}
		for x := 0; x < dstW; x++ {
			sx0 := int(float64(x) * xRatio)
			sx1 := int(float64(x+1) * xRatio)
			if sx1 <= sx0 {
				sx1 = sx0 + 1
			}
			if sx1 > srcW {
				sx1 = srcW
			}
			var rSum, gSum, bSum, count uint32
			for sy := sy0; sy < sy1; sy++ {
				rowOff := (sy + srcRGBA.Rect.Min.Y - srcRGBA.Rect.Min.Y) * srcRGBA.Stride
				for sx := sx0; sx < sx1; sx++ {
					off := rowOff + sx*4
					rSum += uint32(srcRGBA.Pix[off])
					gSum += uint32(srcRGBA.Pix[off+1])
					bSum += uint32(srcRGBA.Pix[off+2])
					count++
				}
			}
			if count == 0 {
				count = 1
			}
			doff := y*dst.Stride + x*4
			dst.Pix[doff] = uint8(rSum / count)
			dst.Pix[doff+1] = uint8(gSum / count)
			dst.Pix[doff+2] = uint8(bSum / count)
			dst.Pix[doff+3] = 255
		}
	}
	return dst
}

// EncodeJPEG compresses img into JPEG bytes at the given quality (1..100).
func EncodeJPEG(img image.Image, quality int) ([]byte, error) {
	var buf bytes.Buffer
	err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: quality})
	if err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// IsBlank detects near-solid/all-black screenshots (commonly caused by missing OS
// screen recording permissions or locked/blank displays).
func IsBlank(img image.Image) bool {
	if img == nil {
		return true
	}
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	if w <= 0 || h <= 0 {
		return true
	}

	const gridX, gridY = 32, 18
	var sum, sumSq float64
	var samples float64
	var minL, maxL = 255.0, 0.0

	for gy := 0; gy < gridY; gy++ {
		y := b.Min.Y + (gy*h)/gridY
		for gx := 0; gx < gridX; gx++ {
			x := b.Min.X + (gx*w)/gridX
			r, g, bl, _ := img.At(x, y).RGBA()
			lum := (0.299*float64(r>>8) + 0.587*float64(g>>8) + 0.114*float64(bl>>8))
			sum += lum
			sumSq += lum * lum
			if lum < minL {
				minL = lum
			}
			if lum > maxL {
				maxL = lum
			}
			samples++
		}
	}
	if samples == 0 {
		return true
	}
	mean := sum / samples
	variance := (sumSq / samples) - (mean * mean)
	if variance < 0 {
		variance = 0
	}
	stdDev := math.Sqrt(variance)

	// Pure black / near-black or completely flat single-color canvas.
	if mean < 4.0 && maxL < 12.0 {
		return true
	}
	if stdDev < 1.0 && (maxL-minL) < 4.0 {
		return true
	}
	return false
}

// FramesSimilar compares two downscaled frames on a 64x36 sample grid.
// Returns true if they are visually nearly identical so we can deduplicate idle frames.
func FramesSimilar(a, b *image.RGBA) bool {
	if a == nil || b == nil {
		return false
	}
	ab, bb := a.Bounds(), b.Bounds()
	if ab.Dx() != bb.Dx() || ab.Dy() != bb.Dy() || ab.Dx() == 0 || ab.Dy() == 0 {
		return false
	}
	w, h := ab.Dx(), ab.Dy()
	const gridX, gridY = 64, 36
	var totalDiff float64
	var maxDiff float64
	var count float64

	for gy := 0; gy < gridY; gy++ {
		y := (gy * h) / gridY
		aRow := y * a.Stride
		bRow := y * b.Stride
		for gx := 0; gx < gridX; gx++ {
			x := (gx * w) / gridX
			ao := aRow + x*4
			bo := bRow + x*4
			dr := math.Abs(float64(a.Pix[ao]) - float64(b.Pix[bo]))
			dg := math.Abs(float64(a.Pix[ao+1]) - float64(b.Pix[bo+1]))
			db := math.Abs(float64(a.Pix[ao+2]) - float64(b.Pix[bo+2]))
			diff := (dr + dg + db) / 3.0
			totalDiff += diff
			if diff > maxDiff {
				maxDiff = diff
			}
			count++
		}
	}
	if count == 0 {
		return false
	}
	meanDiff := totalDiff / count
	return meanDiff < 1.8 && maxDiff < 12.0
}

// StitchHorizontal combines one or more monitor images side-by-side into a single RGBA image.
func StitchHorizontal(imgs []image.Image) *image.RGBA {
	if len(imgs) == 0 {
		return image.NewRGBA(image.Rect(0, 0, 1, 1))
	}
	totalW := 0
	maxH := 0
	for _, im := range imgs {
		b := im.Bounds()
		totalW += b.Dx()
		if b.Dy() > maxH {
			maxH = b.Dy()
		}
	}
	out := image.NewRGBA(image.Rect(0, 0, totalW, maxH))
	xOff := 0
	for _, im := range imgs {
		b := im.Bounds()
		dstRect := image.Rect(xOff, 0, xOff+b.Dx(), b.Dy())
		draw.Draw(out, dstRect, im, b.Min, draw.Src)
		xOff += b.Dx()
	}
	return out
}
