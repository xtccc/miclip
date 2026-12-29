package clip

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"testing"
)

func writeDIBHeader(buf *bytes.Buffer, width, height int32, bpp uint16, compression uint32) {
	var h [40]byte
	binary.LittleEndian.PutUint32(h[0:4], 40)
	binary.LittleEndian.PutUint32(h[4:8], uint32(width))
	binary.LittleEndian.PutUint32(h[8:12], uint32(height))
	binary.LittleEndian.PutUint16(h[12:14], 1)
	binary.LittleEndian.PutUint16(h[14:16], bpp)
	binary.LittleEndian.PutUint32(h[16:20], compression)
	buf.Write(h[:])
}

func TestDIB24BitBottomUp(t *testing.T) {
	// 2x1 bottom-up: pixel 0 = blue, pixel 1 = red; 24-bit rows pad to 4 bytes.
	var b bytes.Buffer
	writeDIBHeader(&b, 2, 1, 24, biRGB)
	b.Write([]byte{255, 0, 0, 0, 0, 255, 0, 0})
	pngData, err := dibToPNG(b.Bytes())
	if err != nil {
		t.Fatalf("dibToPNG: %v", err)
	}
	img, err := png.Decode(bytes.NewReader(pngData))
	if err != nil {
		t.Fatal(err)
	}
	if got := color.NRGBAModel.Convert(img.At(0, 0)).(color.NRGBA); got != (color.NRGBA{0, 0, 255, 255}) {
		t.Fatalf("pixel 0 = %+v, want blue", got)
	}
	if got := color.NRGBAModel.Convert(img.At(1, 0)).(color.NRGBA); got != (color.NRGBA{255, 0, 0, 255}) {
		t.Fatalf("pixel 1 = %+v, want red", got)
	}
}

func TestDIB32BitTopDownZeroAlphaOpaque(t *testing.T) {
	var b bytes.Buffer
	// Top-down 1x2: row 0 green, row 1 red; alpha channel all zero.
	writeDIBHeader(&b, 1, -2, 32, biRGB)
	b.Write([]byte{0, 255, 0, 0})
	b.Write([]byte{0, 0, 255, 0})
	pngData, err := dibToPNG(b.Bytes())
	if err != nil {
		t.Fatalf("dibToPNG: %v", err)
	}
	img, err := png.Decode(bytes.NewReader(pngData))
	if err != nil {
		t.Fatal(err)
	}
	if got := color.NRGBAModel.Convert(img.At(0, 0)).(color.NRGBA); got != (color.NRGBA{0, 255, 0, 255}) {
		t.Fatalf("top row = %+v, want opaque green", got)
	}
	if got := color.NRGBAModel.Convert(img.At(0, 1)).(color.NRGBA); got != (color.NRGBA{255, 0, 0, 255}) {
		t.Fatalf("bottom row = %+v, want opaque red", got)
	}
}

func TestDIB32BitAlphaPreserved(t *testing.T) {
	var b bytes.Buffer
	writeDIBHeader(&b, 1, 1, 32, biRGB)
	b.Write([]byte{1, 2, 3, 128}) // B,G,R,A
	pngData, err := dibToPNG(b.Bytes())
	if err != nil {
		t.Fatalf("dibToPNG: %v", err)
	}
	img, err := png.Decode(bytes.NewReader(pngData))
	if err != nil {
		t.Fatal(err)
	}
	if got := color.NRGBAModel.Convert(img.At(0, 0)).(color.NRGBA); got != (color.NRGBA{3, 2, 1, 128}) {
		t.Fatalf("pixel = %+v, want RGBA 3,2,1,128", got)
	}
}

func TestDIB16BitBitfields(t *testing.T) {
	var b bytes.Buffer
	writeDIBHeader(&b, 1, 1, 16, biBitfields)
	// 5-6-5 masks follow the 40-byte header.
	var masks [12]byte
	binary.LittleEndian.PutUint32(masks[0:4], 0xF800)
	binary.LittleEndian.PutUint32(masks[4:8], 0x07E0)
	binary.LittleEndian.PutUint32(masks[8:12], 0x001F)
	b.Write(masks[:])
	// red=31, green=32, blue=16 -> bright red-ish
	binary.Write(&b, binary.LittleEndian, uint16((31<<11)|(32<<5)|16))
	b.Write([]byte{0, 0})
	pngData, err := dibToPNG(b.Bytes())
	if err != nil {
		t.Fatalf("dibToPNG: %v", err)
	}
	img, err := png.Decode(bytes.NewReader(pngData))
	if err != nil {
		t.Fatal(err)
	}
	got := color.NRGBAModel.Convert(img.At(0, 0)).(color.NRGBA)
	if got.R < 245 || got.G < 120 || got.G > 140 || got.B < 120 || got.B > 140 || got.A != 255 {
		t.Fatalf("5-6-5 pixel = %+v", got)
	}
}

func TestPNGToClipboardDIBRoundTrip(t *testing.T) {
	src := image.NewNRGBA(image.Rect(0, 0, 2, 2))
	src.SetNRGBA(0, 0, color.NRGBA{255, 0, 0, 255})
	src.SetNRGBA(1, 0, color.NRGBA{0, 255, 0, 128})
	src.SetNRGBA(0, 1, color.NRGBA{0, 0, 255, 255})
	src.SetNRGBA(1, 1, color.NRGBA{10, 20, 30, 0})
	var buf bytes.Buffer
	if err := png.Encode(&buf, src); err != nil {
		t.Fatal(err)
	}
	dibV5, dib, err := pngToClipboardDIBs(buf.Bytes())
	if err != nil {
		t.Fatalf("pngToClipboardDIBs: %v", err)
	}
	if len(dibV5) != 124+2*2*4 {
		t.Fatalf("DIBV5 length = %d", len(dibV5))
	}
	if len(dib) != 40+2*2*4 {
		t.Fatalf("DIB length = %d", len(dib))
	}
	// V5 preserves alpha.
	backPNG, err := dibToPNG(dibV5)
	if err != nil {
		t.Fatalf("dibToPNG(V5): %v", err)
	}
	back, err := png.Decode(bytes.NewReader(backPNG))
	if err != nil {
		t.Fatal(err)
	}
	if got := color.NRGBAModel.Convert(back.At(1, 0)).(color.NRGBA); got != (color.NRGBA{0, 255, 0, 128}) {
		t.Fatalf("V5 roundtrip pixel = %+v", got)
	}
	if got := color.NRGBAModel.Convert(back.At(1, 1)).(color.NRGBA); got != (color.NRGBA{10, 20, 30, 0}) {
		t.Fatalf("V5 transparent pixel = %+v", got)
	}
	// Legacy DIB stays opaque but preserves colors and orientation.
	legacyPNG, err := dibToPNG(dib)
	if err != nil {
		t.Fatalf("dibToPNG(DIB): %v", err)
	}
	legacy, err := png.Decode(bytes.NewReader(legacyPNG))
	if err != nil {
		t.Fatal(err)
	}
	if got := color.NRGBAModel.Convert(legacy.At(0, 0)).(color.NRGBA); got != (color.NRGBA{255, 0, 0, 255}) {
		t.Fatalf("legacy top-left = %+v", got)
	}
	if got := color.NRGBAModel.Convert(legacy.At(0, 1)).(color.NRGBA); got != (color.NRGBA{0, 0, 255, 255}) {
		t.Fatalf("legacy bottom-left = %+v", got)
	}
}

func TestDIBRejectsInvalid(t *testing.T) {
	cases := [][]byte{
		nil,
		make([]byte, 39),
		func() []byte {
			var b bytes.Buffer
			writeDIBHeader(&b, 0, 1, 32, biRGB)
			b.Write(make([]byte, 4))
			return b.Bytes()
		}(),
		func() []byte {
			var b bytes.Buffer
			writeDIBHeader(&b, 10, 10, 32, biRGB)
			return b.Bytes()
		}(),
		func() []byte {
			var b bytes.Buffer
			writeDIBHeader(&b, 1, 1, 8, biRGB)
			b.Write(make([]byte, 10))
			return b.Bytes()
		}(),
	}
	for i, data := range cases {
		if _, err := dibToPNG(data); err == nil {
			t.Fatalf("case %d accepted invalid DIB", i)
		}
	}
}
