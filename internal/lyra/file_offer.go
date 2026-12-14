package lyra

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"unicode"
	"unicode/utf8"
)

// A single live clipboard offer backed by pinned regular files or an image
// snapshot. The phone receives only a lazy announcement (display name and
// MIME codes); it must request item metadata and bytes by numeric item index.
// Remote paths are never accepted from the peer.
const (
	clipboardMaxFiles        = 128
	clipboardMaxNameBytes    = 240
	clipboardMaxTotalBytes   = int64(8) * 1024 * 1024 * 1024
	clipboardMaxImageBytes   = 32 * 1024 * 1024
	clipboardFileChunkBytes  = 16384
	clipboardMaxAnnounceMime = 7
)

var (
	errClipboardOffer       = errors.New("lyra: invalid clipboard offer")
	errClipboardSourceGone  = errors.New("lyra: clipboard source changed")
	errClipboardOfferStale  = errors.New("lyra: clipboard offer expired")
	errClipboardOffset      = errors.New("lyra: invalid clipboard offset")
	errClipboardUnknownItem = errors.New("lyra: unknown clipboard item")
)

type clipboardFileKind struct {
	code byte
	mime string
}

// clipboardFileType mirrors mi-clip clipboard_files.rs::file_type. Unlike
// universal text (236), text/plain (189) describes a file and stays lazy.
func clipboardFileType(name string) clipboardFileKind {
	ext := ""
	for i := len(name) - 1; i >= 0; i-- {
		if name[i] == '.' {
			ext = name[i+1:]
			break
		}
		if name[i] == '/' || name[i] == '\\' {
			break
		}
	}
	ext = lowerASCII(ext)
	switch ext {
	case "heic":
		return clipboardFileKind{241, "image/heic"}
	case "heif":
		return clipboardFileKind{242, "image/heif"}
	case "jpg", "jpeg":
		return clipboardFileKind{155, "image/jpeg"}
	case "png":
		return clipboardFileKind{157, "image/png"}
	case "gif":
		return clipboardFileKind{152, "image/gif"}
	case "bmp":
		return clipboardFileKind{151, "image/bmp"}
	case "tif", "tiff":
		return clipboardFileKind{159, "image/tiff"}
	case "svg":
		return clipboardFileKind{158, "image/svg+xml"}
	case "pdf":
		return clipboardFileKind{11, "application/pdf"}
	case "zip":
		return clipboardFileKind{18, "application/zip"}
	case "doc":
		return clipboardFileKind{35, "application/msword"}
	case "docx":
		return clipboardFileKind{36, "application/vnd.openxmlformats-officedocument.wordprocessingml.document"}
	case "xlsx":
		return clipboardFileKind{39, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"}
	case "pptx":
		return clipboardFileKind{42, "application/vnd.openxmlformats-officedocument.presentationml.presentation"}
	case "txt":
		return clipboardFileKind{189, "text/plain"}
	case "mp4":
		return clipboardFileKind{222, "video/mp4"}
	case "mp3":
		return clipboardFileKind{138, "audio/mpeg"}
	default:
		return clipboardFileKind{0, "application/octet-stream"}
	}
}

func lowerASCII(value string) string {
	out := []byte(value)
	for i, b := range out {
		if b >= 'A' && b <= 'Z' {
			out[i] = b + ('a' - 'A')
		}
	}
	return string(out)
}

// validClipboardName mirrors file_store.rs::valid_name: non-empty UTF-8 up to
// 240 bytes, never "." or "..", and no control characters or separators.
func validClipboardName(name string) bool {
	if name == "" || len(name) > clipboardMaxNameBytes || !utf8.ValidString(name) {
		return false
	}
	if name == "." || name == ".." {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) || r == '/' || r == '\\' || r == ':' {
			return false
		}
	}
	return true
}

type fileFingerprint struct {
	dev       uint64
	ino       uint64
	size      int64
	mtimeSec  int64
	mtimeNsec int64
}

func fingerprintRegularFile(file *os.File) (fileFingerprint, error) {
	m, err := file.Stat()
	if err != nil {
		return fileFingerprint{}, err
	}
	if !m.Mode().IsRegular() {
		return fileFingerprint{}, fmt.Errorf("%w: not a regular file", errClipboardOffer)
	}
	st, ok := m.Sys().(*syscall.Stat_t)
	if !ok {
		return fileFingerprint{}, fmt.Errorf("%w: unsupported file metadata", errClipboardOffer)
	}
	return fileFingerprint{
		dev:       uint64(st.Dev),
		ino:       uint64(st.Ino),
		size:      m.Size(),
		mtimeSec:  st.Mtim.Sec,
		mtimeNsec: st.Mtim.Nsec,
	}, nil
}

type clipboardOfferSource struct {
	name  string
	size  int64
	mime  string
	code  byte
	path  string
	file  *os.File
	fp    fileFingerprint
	image []byte
}

// check verifies that the pinned inode is still the same regular file and
// still has its original size/mtime. The path must also still resolve to that
// inode, so a deleted or replaced clipboard file fails before any bytes are
// sent (stricter than serving the pinned old inode after a rename).
func (s *clipboardOfferSource) check() error {
	if s.file == nil {
		if int64(len(s.image)) != s.size {
			return errClipboardSourceGone
		}
		return nil
	}
	current, err := fingerprintRegularFile(s.file)
	if err != nil {
		return fmt.Errorf("%w: %v", errClipboardSourceGone, err)
	}
	if current != s.fp {
		return fmt.Errorf("%w: file was modified", errClipboardSourceGone)
	}
	if s.path != "" {
		info, err := os.Lstat(s.path)
		if err != nil {
			return fmt.Errorf("%w: %v", errClipboardSourceGone, err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%w: path no longer names a regular file", errClipboardSourceGone)
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || uint64(st.Dev) != s.fp.dev || uint64(st.Ino) != s.fp.ino {
			return fmt.Errorf("%w: path was replaced", errClipboardSourceGone)
		}
	}
	return nil
}

func (s *clipboardOfferSource) close() {
	if s.file != nil {
		_ = s.file.Close()
		s.file = nil
	}
}

// clipboardOffer is a snapshot with reference counting. The client owns one
// reference while it is current; an active inbound file service retains a
// reference until it stops. Replacing the offer marks the old snapshot
// expired so active services fail requests instead of serving stale bytes.
type clipboardOffer struct {
	sequence uint8
	files    []*clipboardOfferSource

	mu      sync.Mutex
	refs    int
	expired bool
	closed  bool
}

func (o *clipboardOffer) retain() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.expired || o.refs <= 0 {
		return false
	}
	o.refs++
	return true
}

func (o *clipboardOffer) release() {
	if o == nil {
		return
	}
	o.mu.Lock()
	if o.refs > 0 {
		o.refs--
	}
	var toClose []*clipboardOfferSource
	if o.refs == 0 && !o.closed {
		o.closed = true
		toClose = o.files
	}
	o.mu.Unlock()
	for _, source := range toClose {
		source.close()
	}
}

func (o *clipboardOffer) markExpired() {
	if o == nil {
		return
	}
	o.mu.Lock()
	o.expired = true
	o.mu.Unlock()
}

func (o *clipboardOffer) isExpired() bool {
	if o == nil {
		return true
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.expired
}

func (o *clipboardOffer) totalBytes() int64 {
	var total int64
	for _, source := range o.files {
		total += source.size
	}
	return total
}

func (o *clipboardOffer) check(index int) (*clipboardOfferSource, error) {
	if o.isExpired() {
		return nil, errClipboardOfferStale
	}
	if index < 0 || index >= len(o.files) {
		return nil, errClipboardUnknownItem
	}
	source := o.files[index]
	if err := source.check(); err != nil {
		return nil, err
	}
	return source, nil
}

// read returns up to 16 KiB at offset from the checked source. An empty slice
// at offset == size is the native EOF marker; offsets beyond size fail.
func (o *clipboardOffer) read(index int, offset int64) ([]byte, error) {
	source, err := o.check(index)
	if err != nil {
		return nil, err
	}
	if offset < 0 || offset > source.size {
		return nil, errClipboardOffset
	}
	if offset == source.size {
		return []byte{}, nil
	}
	if source.image != nil {
		start := int(offset)
		end := start + clipboardFileChunkBytes
		if end > len(source.image) {
			end = len(source.image)
		}
		out := make([]byte, end-start)
		copy(out, source.image[start:end])
		return out, nil
	}
	want := source.size - offset
	if want > clipboardFileChunkBytes {
		want = clipboardFileChunkBytes
	}
	buffer := make([]byte, int(want))
	filled := 0
	for filled < len(buffer) {
		count, readErr := source.file.ReadAt(buffer[filled:], offset+int64(filled))
		if count > 0 {
			filled += count
		}
		if filled == len(buffer) {
			break
		}
		if readErr != nil {
			if readErr == io.EOF {
				return nil, fmt.Errorf("%w: copied file truncated", errClipboardSourceGone)
			}
			return nil, fmt.Errorf("lyra: reading clipboard file: %w", readErr)
		}
		if count == 0 {
			return nil, fmt.Errorf("%w: copied file truncated", errClipboardSourceGone)
		}
	}
	// Verify the file was not replaced or modified while being read.
	if _, err := o.check(index); err != nil {
		return nil, err
	}
	return buffer, nil
}

func newClipboardFilesOffer(paths []string, sequence uint8) (*clipboardOffer, error) {
	if len(paths) < 1 || len(paths) > clipboardMaxFiles {
		return nil, fmt.Errorf("%w: unsupported clipboard file count %d", errClipboardOffer, len(paths))
	}
	offer := &clipboardOffer{sequence: sequence & 127, refs: 1}
	fail := func(err error) (*clipboardOffer, error) {
		offer.release()
		return nil, err
	}
	var total int64
	for _, path := range paths {
		name := filepath.Base(path)
		if !validClipboardName(name) {
			return fail(fmt.Errorf("%w: unsupported clipboard filename", errClipboardOffer))
		}
		file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return fail(fmt.Errorf("%w: %v", errClipboardOffer, err))
		}
		stamp, err := fingerprintRegularFile(file)
		if err != nil {
			_ = file.Close()
			return fail(err)
		}
		if stamp.size < 0 || stamp.size > clipboardMaxTotalBytes-total {
			_ = file.Close()
			return fail(fmt.Errorf("%w: offered files exceed size limit", errClipboardOffer))
		}
		total += stamp.size
		kind := clipboardFileType(name)
		offer.files = append(offer.files, &clipboardOfferSource{
			name: name,
			size: stamp.size,
			mime: kind.mime,
			code: kind.code,
			path: path,
			file: file,
			fp:   stamp,
		})
	}
	return offer, nil
}

func newClipboardImageOffer(png []byte, sequence uint8) (*clipboardOffer, error) {
	if len(png) < 1 || len(png) > clipboardMaxImageBytes {
		return nil, fmt.Errorf("%w: clipboard image exceeds size limit", errClipboardOffer)
	}
	nonce, err := randomBytes(8)
	if err != nil {
		return nil, err
	}
	name := fmt.Sprintf("Clipboard-%x.png", nonce)
	kind := clipboardFileType(name)
	snapshot := append([]byte(nil), png...)
	return &clipboardOffer{
		sequence: sequence & 127,
		files: []*clipboardOfferSource{{
			name:  name,
			size:  int64(len(snapshot)),
			mime:  kind.mime,
			code:  kind.code,
			image: snapshot,
		}},
		refs: 1,
	}, nil
}

// encodeClipboardFilePayload builds the lazy announcement plaintext (before
// 0x29 encryption): a MessageCenter topic 2 record with advanced=1, up to
// seven MIME codes, and the first display name as extension.
func encodeClipboardFilePayload(name string, sequence uint8, mimes []byte) ([]byte, error) {
	if len(name) == 0 || len(name) > clipboardMaxNameBytes || len(mimes) < 1 || len(mimes) > clipboardMaxFiles {
		return nil, errClipboardOffer
	}
	if !utf8.ValidString(name) {
		return nil, errClipboardOffer
	}
	seq := sequence & 127
	base := []byte{byte(seq<<1) | 1}
	take := len(mimes)
	if take > clipboardMaxAnnounceMime {
		take = clipboardMaxAnnounceMime
	}
	base = append(base, mimes[:take]...)
	packet := []byte{0, clipboardTopic, byte(len(base)<<4) | (sequence & 15)}
	packet = append(packet, base...)
	if len(name) < 128 {
		packet = append(packet, byte(len(name)))
	} else {
		packet = append(packet, byte(len(name)&127)|0x80, byte(len(name)>>7))
	}
	packet = append(packet, name...)

	payload := []byte{1}
	payload = appendIntegerField(payload, 1, 4)
	payload = appendBytesField(payload, 8, appendBytesField(nil, 1, packet))
	return payload, nil
}

func (o *clipboardOffer) announcement() ([]byte, error) {
	if o == nil || len(o.files) == 0 {
		return nil, errClipboardOffer
	}
	mimes := make([]byte, 0, len(o.files))
	for _, source := range o.files {
		mimes = append(mimes, source.code)
	}
	return encodeClipboardFilePayload(o.files[0].name, o.sequence, mimes)
}
