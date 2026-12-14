package app

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
)

// TrayIcon draws the StatusNotifier icon: a clipboard in the app's accent
// color on a transparent background, at 32x32 for HiDPI panels.
func TrayIcon() []byte {
	img := image.NewNRGBA(image.Rect(0, 0, 32, 32))
	accent := color.NRGBA{R: 0x4F, G: 0x7C, B: 0xFF, A: 0xFF}
	deep := color.NRGBA{R: 0x3A, G: 0x5F, B: 0xD8, A: 0xFF}
	white := color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF}
	soft := color.NRGBA{R: 0xC9, G: 0xD7, B: 0xFF, A: 0xFF}

	// Paper behind the board.
	fillRoundRect(img, 9, 6, 25, 29, 3, soft)
	// Board.
	fillRoundRect(img, 7, 7, 24, 28, 3, accent)
	// Clip at the top.
	fillRoundRect(img, 12, 3, 20, 9, 2, deep)
	fillRoundRect(img, 14, 5, 18, 8, 1, white)
	// Lines of text.
	fillRoundRect(img, 11, 13, 21, 15, 1, white)
	fillRoundRect(img, 11, 18, 21, 20, 1, white)
	fillRoundRect(img, 11, 23, 18, 25, 1, white)

	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil
	}
	return buf.Bytes()
}

func fillRoundRect(img *image.NRGBA, x0, y0, x1, y1, r int, c color.NRGBA) {
	if x0 < 0 {
		x0 = 0
	}
	if y0 < 0 {
		y0 = 0
	}
	if x1 > img.Bounds().Dx() {
		x1 = img.Bounds().Dx()
	}
	if y1 > img.Bounds().Dy() {
		y1 = img.Bounds().Dy()
	}
	for y := y0; y < y1; y++ {
		for x := x0; x < x1; x++ {
			dx, dy := 0, 0
			if x < x0+r {
				dx = x0 + r - x
			} else if x >= x1-r {
				dx = x - (x1 - r - 1)
			}
			if y < y0+r {
				dy = y0 + r - y
			} else if y >= y1-r {
				dy = y - (y1 - r - 1)
			}
			if dx*dx+dy*dy <= r*r {
				img.SetNRGBA(x, y, c)
			}
		}
	}
}
