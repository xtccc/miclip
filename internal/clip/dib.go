package clip

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math/bits"
)

const (
	biRGB           = 0
	biBitfields     = 3
	biAlphaBitfield = 6

	maxDIBDimension = 20000
	maxDIBPixels    = 50 << 20
	maxDIBBytes     = 128 << 20

	cfDIBV5Size = 124
)

// dibToPNG converts a clipboard DIB (CF_DIB or CF_DIBV5 bytes) to PNG.
func dibToPNG(data []byte) ([]byte, error) {
	img, err := dibToImage(data)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := png.Encoder{CompressionLevel: png.DefaultCompression}
	if err := enc.Encode(&buf, img); err != nil {
		return nil, err
	}
	if buf.Len() > maxImageBytes {
		return nil, errors.New("clip: decoded image exceeds size limit")
	}
	return buf.Bytes(), nil
}

func le16(data []byte) uint16 { return binary.LittleEndian.Uint16(data) }
func le32(data []byte) uint32 { return binary.LittleEndian.Uint32(data) }

func dibToImage(data []byte) (image.Image, error) {
	if len(data) < 40 {
		return nil, errors.New("clip: DIB header too short")
	}
	headerSize := int(le32(data[0:4]))
	if headerSize < 40 || headerSize > len(data) {
		return nil, fmt.Errorf("clip: invalid DIB header size %d", headerSize)
	}
	width := int(int32(le32(data[4:8])))
	heightRaw := int32(le32(data[8:12]))
	topDown := heightRaw < 0
	height := int(heightRaw)
	if height < 0 {
		height = -height
	}
	if width <= 0 || height <= 0 {
		return nil, fmt.Errorf("clip: invalid DIB dimensions %dx%d", width, height)
	}
	if width > maxDIBDimension || height > maxDIBDimension || int64(width)*int64(height) > maxDIBPixels {
		return nil, fmt.Errorf("clip: DIB dimensions too large %dx%d", width, height)
	}
	bpp := int(le16(data[14:16]))
	if bpp != 1 && bpp != 4 && bpp != 8 && bpp != 16 && bpp != 24 && bpp != 32 {
		return nil, fmt.Errorf("clip: unsupported DIB bit depth %d", bpp)
	}
	compression := le32(data[16:20])
	clrUsed := int(le32(data[32:36]))

	pixelOffset := headerSize
	var rMask, gMask, bMask, aMask uint32
	switch compression {
	case biRGB:
		switch bpp {
		case 24, 8, 4, 1:
		case 32:
			rMask, gMask, bMask, aMask = 0x00FF0000, 0x0000FF00, 0x000000FF, 0xFF000000
		case 16:
			rMask, gMask, bMask = 0x7C00, 0x03E0, 0x001F
		default:
			return nil, fmt.Errorf("clip: unsupported BI_RGB depth %d", bpp)
		}
	case biBitfields, biAlphaBitfield:
		if bpp != 16 && bpp != 32 {
			return nil, fmt.Errorf("clip: bitfields unsupported for depth %d", bpp)
		}
		if headerSize == 40 {
			need := 52
			if compression == biAlphaBitfield {
				need = 56
			}
			if len(data) < need {
				return nil, errors.New("clip: DIB bitfields masks truncated")
			}
			rMask = le32(data[40:44])
			gMask = le32(data[44:48])
			bMask = le32(data[48:52])
			if compression == biAlphaBitfield {
				aMask = le32(data[52:56])
			}
			pixelOffset = need
		} else {
			if headerSize < 52 {
				return nil, errors.New("clip: DIB masks missing")
			}
			rMask = le32(data[40:44])
			gMask = le32(data[44:48])
			bMask = le32(data[48:52])
			if headerSize >= 56 {
				aMask = le32(data[52:56])
			}
		}
		if rMask == 0 || gMask == 0 || bMask == 0 {
			return nil, errors.New("clip: empty DIB color mask")
		}
	default:
		return nil, fmt.Errorf("clip: unsupported DIB compression %d", compression)
	}

	var palette []byte
	if bpp <= 8 {
		n := clrUsed
		if n == 0 {
			n = 1 << bpp
		}
		if n > 1<<bpp {
			return nil, errors.New("clip: invalid DIB palette size")
		}
		if pixelOffset+n*4 > len(data) {
			return nil, errors.New("clip: DIB palette truncated")
		}
		palette = data[pixelOffset : pixelOffset+n*4]
		pixelOffset += n * 4
	}

	stride := ((width*bpp + 31) / 32) * 4
	need := pixelOffset + stride*height
	if need < pixelOffset || need > len(data) {
		return nil, errors.New("clip: DIB pixel data truncated")
	}
	if stride*height > maxDIBBytes {
		return nil, errors.New("clip: DIB pixel data too large")
	}

	img := image.NewNRGBA(image.Rect(0, 0, width, height))
	hasAlphaMask := aMask != 0
	anyAlpha := false

	for row := 0; row < height; row++ {
		y := row
		if !topDown {
			y = height - 1 - row
		}
		src := data[pixelOffset+row*stride : pixelOffset+(row+1)*stride]
		dst := img.Pix[y*img.Stride : y*img.Stride+width*4]
		switch bpp {
		case 32:
			for x := 0; x < width; x++ {
				v := le32(src[x*4 : x*4+4])
				if compression == biRGB {
					// BI_RGB 32-bit is BGRA in memory.
					dst[x*4+0] = uint8(v >> 16)
					dst[x*4+1] = uint8(v >> 8)
					dst[x*4+2] = uint8(v)
					a := uint8(v >> 24)
					if a != 0 {
						anyAlpha = true
					}
					dst[x*4+3] = a
				} else {
					dst[x*4+0] = maskComponent(v, rMask)
					dst[x*4+1] = maskComponent(v, gMask)
					dst[x*4+2] = maskComponent(v, bMask)
					a := uint8(255)
					if aMask != 0 {
						a = maskComponent(v, aMask)
					}
					if a != 0 {
						anyAlpha = true
					}
					dst[x*4+3] = a
				}
			}
		case 24:
			for x := 0; x < width; x++ {
				s := x * 3
				dst[x*4+0] = src[s+2]
				dst[x*4+1] = src[s+1]
				dst[x*4+2] = src[s+0]
				dst[x*4+3] = 255
			}
		case 16:
			for x := 0; x < width; x++ {
				v := uint32(le16(src[x*2 : x*2+2]))
				dst[x*4+0] = maskComponent(v, rMask)
				dst[x*4+1] = maskComponent(v, gMask)
				dst[x*4+2] = maskComponent(v, bMask)
				a := uint8(255)
				if aMask != 0 {
					a = maskComponent(v, aMask)
				}
				if a != 0 {
					anyAlpha = true
				}
				dst[x*4+3] = a
			}
		case 8, 4, 1:
			for x := 0; x < width; x++ {
				idx := paletteIndex(src, x, bpp)
				if idx*4+2 >= len(palette) {
					dst[x*4+0], dst[x*4+1], dst[x*4+2], dst[x*4+3] = 0, 0, 0, 255
					continue
				}
				entry := palette[idx*4 : idx*4+4]
				dst[x*4+0] = entry[2]
				dst[x*4+1] = entry[1]
				dst[x*4+2] = entry[0]
				dst[x*4+3] = 255
			}
		}
	}

	// Many Windows apps store 32-bit BI_RGB/bitfields images with an all-zero
	// alpha channel meaning opaque, not transparent.
	if hasAlphaMask && !anyAlpha {
		for i := 3; i < len(img.Pix); i += 4 {
			img.Pix[i] = 255
		}
	}
	return img, nil
}

func maskComponent(value, mask uint32) uint8 {
	if mask == 0 {
		return 0
	}
	shift := bits.TrailingZeros32(mask)
	max := mask >> shift
	v := (value >> shift) & max
	if max == 0xFF {
		return uint8(v)
	}
	return uint8((uint64(v)*255 + uint64(max)/2) / uint64(max))
}

func paletteIndex(row []byte, x, bpp int) int {
	bitPos := x * bpp
	bytePos := bitPos / 8
	shift := 8 - bpp - bitPos%8
	if bytePos >= len(row) {
		return 0
	}
	mask := byte(1<<bpp) - 1
	return int((row[bytePos] >> shift) & mask)
}

// pngToClipboardDIBs decodes pngData and returns a CF_DIBV5 (with alpha)
// and a legacy CF_DIB (32-bit BI_RGB, opaque) representation.
func pngToClipboardDIBs(pngData []byte) (dibV5, dib []byte, err error) {
	img, err := png.Decode(bytes.NewReader(pngData))
	if err != nil {
		return nil, nil, fmt.Errorf("clip: decode PNG: %w", err)
	}
	bounds := img.Bounds()
	width, height := bounds.Dx(), bounds.Dy()
	if width <= 0 || height <= 0 || width > maxDIBDimension || height > maxDIBDimension ||
		int64(width)*int64(height) > maxDIBPixels {
		return nil, nil, fmt.Errorf("clip: image dimensions too large %dx%d", width, height)
	}
	nrgba := make([]byte, width*height*4)
	pixelSize := width * height * 4
	if pixelSize > maxDIBBytes {
		return nil, nil, errors.New("clip: image pixel data too large")
	}
	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			c := color.NRGBAModel.Convert(img.At(bounds.Min.X+x, bounds.Min.Y+y)).(color.NRGBA)
			// DIB rows are bottom-up.
			off := ((height-1-y)*width + x) * 4
			nrgba[off+0] = c.B
			nrgba[off+1] = c.G
			nrgba[off+2] = c.R
			nrgba[off+3] = c.A
		}
	}

	// CF_DIBV5: BITMAPV5HEADER + 32-bit BI_BITFIELDS BGRA pixels.
	dibV5 = make([]byte, cfDIBV5Size+pixelSize)
	copy(dibV5[cfDIBV5Size:], nrgba)
	put := func(off int, v uint32) { binary.LittleEndian.PutUint32(dibV5[off:off+4], v) }
	put(0, cfDIBV5Size)
	put(4, uint32(width))
	put(8, uint32(height))
	binary.LittleEndian.PutUint16(dibV5[12:14], 1)
	binary.LittleEndian.PutUint16(dibV5[14:16], 32)
	put(16, biBitfields)
	put(20, uint32(pixelSize))
	put(40, 0x00FF0000)
	put(44, 0x0000FF00)
	put(48, 0x000000FF)
	put(52, 0xFF000000)
	put(56, 0x73524742) // LCS_sRGB

	// CF_DIB: BITMAPINFOHEADER + 32-bit BI_RGB BGRA pixels, fully opaque.
	dib = make([]byte, 40+pixelSize)
	putDIB := func(off int, v uint32) { binary.LittleEndian.PutUint32(dib[off:off+4], v) }
	putDIB(0, 40)
	putDIB(4, uint32(width))
	putDIB(8, uint32(height))
	binary.LittleEndian.PutUint16(dib[12:14], 1)
	binary.LittleEndian.PutUint16(dib[14:16], 32)
	putDIB(16, biRGB)
	putDIB(20, uint32(pixelSize))
	copy(dib[40:], nrgba)
	for i := 43; i < len(dib); i += 4 {
		dib[i] = 0xFF
	}
	return dibV5, dib, nil
}
