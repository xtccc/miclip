//go:build windows

package clip

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"log"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows clipboard backend: text and images (CF_DIBV5/CF_DIB/CF_BITMAP/PNG),
// polled through the sequence number.
const (
	cfBitmap      = 2
	cfDIB         = 8
	cfUnicodeText = 13
	cfHDROP       = 15
	cfDIBV5       = 17
	gmemMoveable  = 0x0002

	maxClipboardReadBytes = 128 << 20
	maxClipboardFiles     = 128
)

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")
	gdi32    = windows.NewLazySystemDLL("gdi32.dll")
	shell32  = windows.NewLazySystemDLL("shell32.dll")

	procOpenClipboard           = user32.NewProc("OpenClipboard")
	procCloseClipboard          = user32.NewProc("CloseClipboard")
	procEmptyClipboard          = user32.NewProc("EmptyClipboard")
	procGetClipboardData        = user32.NewProc("GetClipboardData")
	procSetClipboardData        = user32.NewProc("SetClipboardData")
	procGetClipboardSequence    = user32.NewProc("GetClipboardSequenceNumber")
	procRegisterClipboardFormat = user32.NewProc("RegisterClipboardFormatW")
	procEnumClipboardFormats    = user32.NewProc("EnumClipboardFormats")
	procGetClipboardFormatName  = user32.NewProc("GetClipboardFormatNameW")
	procGetDC                   = user32.NewProc("GetDC")
	procReleaseDC               = user32.NewProc("ReleaseDC")
	procGlobalAlloc             = kernel32.NewProc("GlobalAlloc")
	procGlobalFree              = kernel32.NewProc("GlobalFree")
	procGlobalLock              = kernel32.NewProc("GlobalLock")
	procGlobalUnlock            = kernel32.NewProc("GlobalUnlock")
	procGlobalSize              = kernel32.NewProc("GlobalSize")
	procGetObject               = gdi32.NewProc("GetObjectW")
	procGetDIBits               = gdi32.NewProc("GetDIBits")
	procDragQueryFile           = shell32.NewProc("DragQueryFileW")
)

var (
	pngFormatOnce sync.Once
	pngFormatID   uintptr
)

func clipboardPNGFormat() uintptr {
	pngFormatOnce.Do(func() {
		name, _ := windows.UTF16PtrFromString("PNG")
		r, _, _ := procRegisterClipboardFormat.Call(uintptr(unsafe.Pointer(name)))
		pngFormatID = r
	})
	return pngFormatID
}

type windowsBackend struct {
	mu     sync.Mutex
	last   [32]byte
	own    [32]byte
	hasOwn bool
}

// New returns the Windows clipboard backend.
func New() Backend { return &windowsBackend{} }

func clipboardContentHash(c Content) ([32]byte, bool) {
	var h hash.Hash
	switch c.Kind {
	case KindText:
		if c.Text == "" {
			return [32]byte{}, false
		}
		h = sha256.New()
		h.Write([]byte("text\x00"))
		h.Write([]byte(c.Text))
	case KindImage:
		if len(c.PNG) == 0 {
			return [32]byte{}, false
		}
		h = sha256.New()
		h.Write([]byte("image\x00"))
		h.Write(c.PNG)
	case KindFiles:
		if len(c.Files) == 0 {
			return [32]byte{}, false
		}
		h = sha256.New()
		h.Write([]byte("files\x00"))
		for _, f := range c.Files {
			h.Write([]byte(f))
			h.Write([]byte{0})
		}
	default:
		return [32]byte{}, false
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum, true
}

func (w *windowsBackend) Start(ctx context.Context) (<-chan Content, error) {
	out := make(chan Content, 8)
	go func() {
		defer close(out)
		ticker := time.NewTicker(350 * time.Millisecond)
		defer ticker.Stop()
		var lastSeq uint32
		first := true
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				seq, _, _ := procGetClipboardSequence.Call()
				if first {
					first = false
					lastSeq = uint32(seq)
					if content, err := readClipboardContent(); err == nil {
						if sum, ok := clipboardContentHash(content); ok {
							w.mu.Lock()
							w.last = sum
							w.mu.Unlock()
							debugf("clipboard: baseline %s len=%d", content.Kind, len(content.Text)+len(content.PNG))
						}
					} else {
						debugf("clipboard: baseline read: %v", err)
					}
					continue
				}
				if uint32(seq) == lastSeq {
					continue
				}
				lastSeq = uint32(seq)
				debugf("clipboard: sequence changed to %d", seq)
				content, err := readClipboardContent()
				if err != nil {
					log.Printf("clipboard: read failed: %v", err)
					continue
				}
				sum, ok := clipboardContentHash(content)
				w.mu.Lock()
				if !ok {
					w.last = [32]byte{}
					w.hasOwn = false
					w.mu.Unlock()
					continue
				}
				if w.hasOwn && sum == w.own {
					w.hasOwn = false
					w.last = sum
					w.mu.Unlock()
					continue
				}
				if sum == w.last {
					debugf("clipboard: unchanged hash for %s", content.Kind)
					w.mu.Unlock()
					continue
				}
				w.last = sum
				w.mu.Unlock()
				log.Printf("clipboard: detected %s (%d text bytes, %d PNG bytes)", content.Kind, len(content.Text), len(content.PNG))
				select {
				case out <- content:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	return out, nil
}

func (w *windowsBackend) Write(ctx context.Context, c Content) error {
	switch c.Kind {
	case KindText:
		if c.Text == "" {
			return nil
		}
		if err := writeClipboardText(c.Text); err != nil {
			return err
		}
	case KindImage:
		if !IsPNG(c.PNG) {
			return errors.New("clip: invalid PNG image")
		}
		png := append([]byte(nil), c.PNG...)
		if err := writeClipboardImage(png); err != nil {
			log.Printf("clipboard: write image failed: %v", err)
			return err
		}
		debugf("clipboard: wrote image (%d PNG bytes)", len(png))
		c.PNG = png
	case KindFiles:
		files := append([]string(nil), c.Files...)
		if len(files) == 0 {
			return errors.New("clip: no files to write")
		}
		if len(files) > maxClipboardFiles {
			files = files[:maxClipboardFiles]
		}
		if err := writeClipboardFiles(files); err != nil {
			log.Printf("clipboard: write files failed: %v", err)
			return err
		}
		debugf("clipboard: wrote %d files", len(files))
		c.Files = files
	default:
		return nil
	}
	sum, ok := clipboardContentHash(c)
	if !ok {
		return nil
	}
	w.mu.Lock()
	w.last = sum
	w.own = sum
	w.hasOwn = true
	w.mu.Unlock()
	return nil
}

func openClipboard() bool {
	for i := 0; i < 5; i++ {
		if r, _, _ := procOpenClipboard.Call(0); r != 0 {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

// readClipboardContent reads the current clipboard image or text while the
// clipboard is open. Images win when both are advertised, since picture
// copies often carry fallback text/HTML alongside the pixels.
func clipboardFormatName(format uint32) string {
	if format >= 0xC000 {
		buf := make([]uint16, 256)
		n, _, _ := procGetClipboardFormatName.Call(uintptr(format), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		if n > 0 {
			return windows.UTF16ToString(buf[:n])
		}
		return "registered"
	}
	switch format {
	case cfBitmap:
		return "CF_BITMAP"
	case cfDIB:
		return "CF_DIB"
	case cfUnicodeText:
		return "CF_UNICODETEXT"
	case cfHDROP:
		return "CF_HDROP"
	case cfDIBV5:
		return "CF_DIBV5"
	default:
		return fmt.Sprintf("std-%d", format)
	}
}

// clipboardFormatSummary lists every format the clipboard currently offers,
// for diagnosing apps that publish images under unusual formats.
func clipboardFormatSummary() string {
	var parts []string
	var format uintptr
	for i := 0; i < 128; i++ {
		next, _, _ := procEnumClipboardFormats.Call(format)
		if next == 0 {
			break
		}
		format = next
		parts = append(parts, fmt.Sprintf("%d:%s", uint32(format), clipboardFormatName(uint32(format))))
	}
	return strings.Join(parts, ", ")
}

func readClipboardContent() (Content, error) {
	if !openClipboard() {
		return Content{}, windows.ERROR_ACCESS_DENIED
	}
	defer procCloseClipboard.Call()

	debugf("clipboard: offered formats: %s", clipboardFormatSummary())
	var pngData, dibV5Data, dibData []byte
	if id := clipboardPNGFormat(); id != 0 {
		pngData = readClipboardBytes(id)
		if IsPNG(pngData) {
			debugf("clipboard: PNG format image %d bytes", len(pngData))
			return Content{Kind: KindImage, PNG: pngData}, nil
		}
	}
	dibV5Data = readClipboardBytes(cfDIBV5)
	dibData = readClipboardBytes(cfDIB)
	for _, cand := range []struct {
		name string
		data []byte
	}{
		{"DIBV5", dibV5Data},
		{"DIB", dibData},
	} {
		if len(cand.data) == 0 {
			continue
		}
		pngImage, err := dibToPNG(cand.data)
		if err != nil {
			log.Printf("clipboard: %s (%d bytes) convert failed: %v", cand.name, len(cand.data), err)
			continue
		}
		if IsPNG(pngImage) {
			debugf("clipboard: %s image converted to PNG %d bytes", cand.name, len(pngImage))
			return Content{Kind: KindImage, PNG: pngImage}, nil
		}
	}
	if hBitmap, _, _ := procGetClipboardData.Call(cfBitmap); hBitmap != 0 {
		if pngImage, err := bitmapToPNG(hBitmap); err != nil {
			log.Printf("clipboard: CF_BITMAP convert failed: %v", err)
		} else if IsPNG(pngImage) {
			debugf("clipboard: CF_BITMAP image converted to PNG %d bytes", len(pngImage))
			return Content{Kind: KindImage, PNG: pngImage}, nil
		}
	}
	if files := readClipboardFilesLocked(); len(files) > 0 {
		debugf("clipboard: CF_HDROP files=%d", len(files))
		return Content{Kind: KindFiles, Files: files}, nil
	}
	text := readClipboardTextLocked()
	debugf("clipboard: formats PNG=%d DIBV5=%d DIB=%d text=%d", len(pngData), len(dibV5Data), len(dibData), len(text))
	if text != "" {
		return Content{Kind: KindText, Text: text}, nil
	}
	return Content{}, nil
}

type winBITMAP struct {
	bmType       int32
	bmWidth      int32
	bmHeight     int32
	bmWidthBytes int32
	bmPlanes     uint16
	bmBitsPixel  uint16
	bmBits       uintptr
}

// bitmapToPNG converts a clipboard CF_BITMAP (GDI HBITMAP) to PNG through
// GetDIBits. The clipboard must be open.
func bitmapToPNG(hBitmap uintptr) ([]byte, error) {
	var bm winBITMAP
	if r, _, _ := procGetObject.Call(hBitmap, unsafe.Sizeof(bm), uintptr(unsafe.Pointer(&bm))); r == 0 {
		return nil, errors.New("GetObject failed")
	}
	width, height := int(bm.bmWidth), int(bm.bmHeight)
	if width <= 0 || height <= 0 || width > maxDIBDimension || height > maxDIBDimension ||
		int64(width)*int64(height) > maxDIBPixels {
		return nil, fmt.Errorf("unsupported bitmap size %dx%d", width, height)
	}
	pixelSize := width * height * 4
	if pixelSize > maxDIBBytes {
		return nil, errors.New("bitmap too large")
	}
	hdc, _, _ := procGetDC.Call(0)
	if hdc == 0 {
		return nil, errors.New("GetDC failed")
	}
	defer procReleaseDC.Call(0, hdc)
	dib := make([]byte, 40+pixelSize)
	binary.LittleEndian.PutUint32(dib[0:4], 40)
	binary.LittleEndian.PutUint32(dib[4:8], uint32(width))
	binary.LittleEndian.PutUint32(dib[8:12], uint32(height))
	binary.LittleEndian.PutUint16(dib[12:14], 1)
	binary.LittleEndian.PutUint16(dib[14:16], 32)
	binary.LittleEndian.PutUint32(dib[16:20], biRGB)
	binary.LittleEndian.PutUint32(dib[20:24], uint32(pixelSize))
	if r, _, _ := procGetDIBits.Call(
		hdc, hBitmap, 0, uintptr(height),
		uintptr(unsafe.Pointer(&dib[40])),
		uintptr(unsafe.Pointer(&dib[0])),
		0,
	); r == 0 {
		return nil, errors.New("GetDIBits failed")
	}
	return dibToPNG(dib)
}

// readClipboardFilesLocked reads paths from a CF_HDROP file-list clipboard.
// The clipboard must be open.
func readClipboardFilesLocked() []string {
	hDrop, _, _ := procGetClipboardData.Call(cfHDROP)
	if hDrop == 0 {
		return nil
	}
	count, _, _ := procDragQueryFile.Call(hDrop, uintptr(0xFFFFFFFF), 0, 0)
	if count == 0 {
		return nil
	}
	if count > maxClipboardFiles {
		count = maxClipboardFiles
	}
	files := make([]string, 0, count)
	for i := uintptr(0); i < count; i++ {
		n, _, _ := procDragQueryFile.Call(hDrop, i, 0, 0)
		if n == 0 || n > 32768 {
			continue
		}
		buf := make([]uint16, n+1)
		r, _, _ := procDragQueryFile.Call(hDrop, i, uintptr(unsafe.Pointer(&buf[0])), n+1)
		if r == 0 {
			continue
		}
		if path := windows.UTF16ToString(buf[:r]); path != "" {
			files = append(files, path)
		}
	}
	return files
}

// readClipboardBytes copies a global-memory clipboard format. The clipboard
// must be open.
func readClipboardBytes(format uintptr) []byte {
	h, _, _ := procGetClipboardData.Call(format)
	if h == 0 {
		return nil
	}
	size, _, _ := procGlobalSize.Call(h)
	if size == 0 || size > maxClipboardReadBytes {
		return nil
	}
	p, _, _ := procGlobalLock.Call(h)
	if p == 0 {
		return nil
	}
	defer procGlobalUnlock.Call(h)
	data := make([]byte, int(size))
	copy(data, unsafe.Slice((*byte)(unsafe.Pointer(p)), int(size)))
	return data
}

func readClipboardTextLocked() string {
	h, _, _ := procGetClipboardData.Call(cfUnicodeText)
	if h == 0 {
		return ""
	}
	p, _, _ := procGlobalLock.Call(h)
	if p == 0 {
		return ""
	}
	defer procGlobalUnlock.Call(h)

	ptr := (*uint16)(unsafe.Pointer(p))
	n := 0
	for {
		if *(*uint16)(unsafe.Pointer(uintptr(unsafe.Pointer(ptr)) + uintptr(n*2))) == 0 {
			break
		}
		n++
		if n > 1<<20 {
			return ""
		}
	}
	return windows.UTF16ToString(unsafe.Slice(ptr, n))
}

func allocClipboardBytes(data []byte) (uintptr, error) {
	h, _, _ := procGlobalAlloc.Call(gmemMoveable, uintptr(len(data)))
	if h == 0 {
		return 0, windows.ERROR_NOT_ENOUGH_MEMORY
	}
	p, _, _ := procGlobalLock.Call(h)
	if p == 0 {
		procGlobalFree.Call(h)
		return 0, windows.ERROR_NOT_ENOUGH_MEMORY
	}
	copy(unsafe.Slice((*byte)(unsafe.Pointer(p)), len(data)), data)
	procGlobalUnlock.Call(h)
	return h, nil
}

// setClipboardBytes puts data on the clipboard in format. The clipboard must
// be open and empty; on success the clipboard owns the handle.
func setClipboardBytes(format uintptr, data []byte) error {
	h, err := allocClipboardBytes(data)
	if err != nil {
		return err
	}
	if r, _, _ := procSetClipboardData.Call(format, h); r == 0 {
		procGlobalFree.Call(h)
		return windows.ERROR_ACCESS_DENIED
	}
	return nil
}

func writeClipboardText(text string) error {
	utf16, err := windows.UTF16FromString(text)
	if err != nil {
		return err
	}
	data := make([]byte, len(utf16)*2)
	for i, v := range utf16 {
		data[i*2] = byte(v)
		data[i*2+1] = byte(v >> 8)
	}
	if !openClipboard() {
		return windows.ERROR_ACCESS_DENIED
	}
	defer procCloseClipboard.Call()
	if r, _, _ := procEmptyClipboard.Call(); r == 0 {
		return windows.ERROR_ACCESS_DENIED
	}
	return setClipboardBytes(cfUnicodeText, data)
}

// encodeHDROPFiles builds a DROPFILES structure followed by wide-character
// paths, each NUL-terminated, with an extra NUL ending the list.
func encodeHDROPFiles(paths []string) ([]byte, error) {
	var utf16 []uint16
	for _, p := range paths {
		u, err := windows.UTF16FromString(p)
		if err != nil {
			return nil, err
		}
		utf16 = append(utf16, u...)
	}
	utf16 = append(utf16, 0)
	const headerSize = 20
	data := make([]byte, headerSize+len(utf16)*2)
	binary.LittleEndian.PutUint32(data[0:4], headerSize)
	binary.LittleEndian.PutUint32(data[16:20], 1) // fWide = TRUE
	for i, v := range utf16 {
		binary.LittleEndian.PutUint16(data[headerSize+i*2:headerSize+i*2+2], v)
	}
	return data, nil
}

func writeClipboardFiles(paths []string) error {
	data, err := encodeHDROPFiles(paths)
	if err != nil {
		return err
	}
	if !openClipboard() {
		return windows.ERROR_ACCESS_DENIED
	}
	defer procCloseClipboard.Call()
	if r, _, _ := procEmptyClipboard.Call(); r == 0 {
		return windows.ERROR_ACCESS_DENIED
	}
	return setClipboardBytes(cfHDROP, data)
}

func writeClipboardImage(pngData []byte) error {
	dibV5, dib, err := pngToClipboardDIBs(pngData)
	if err != nil {
		return err
	}
	type formatData struct {
		format uintptr
		data   []byte
	}
	formats := []formatData{
		{cfDIBV5, dibV5},
		{cfDIB, dib},
	}
	if id := clipboardPNGFormat(); id != 0 {
		formats = append(formats, formatData{id, pngData})
	}
	if !openClipboard() {
		return windows.ERROR_ACCESS_DENIED
	}
	defer procCloseClipboard.Call()
	if r, _, _ := procEmptyClipboard.Call(); r == 0 {
		return windows.ERROR_ACCESS_DENIED
	}
	any := false
	for _, f := range formats {
		if err := setClipboardBytes(f.format, f.data); err == nil {
			any = true
		}
	}
	if !any {
		return windows.ERROR_ACCESS_DENIED
	}
	return nil
}
