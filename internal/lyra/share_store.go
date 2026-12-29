package lyra

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"math"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"
)

// File-share manifest protocol, bounded file storage and authenticated TCP
// file records. Mirrors file_protocol.rs, file_store.rs and file_stream.rs.

const (
	maxShareFileSize      = uint64(8) * 1024 * 1024 * 1024
	maxStreamRecord       = 2*1024*1024 + 4096
	maxStreamData         = 2 * 1024 * 1024
	maxShareFiles         = 128
	maxShareIdentifierLen = 128
	maxShareNameLen       = 240
	maxOutgoingShareSize  = uint64(math.MaxInt64)
	shareWireLimit        = 4 * 1024 * 1024
)

var errShareManifest = errors.New("lyra: invalid file-share manifest")

// validShareName mirrors file_store::valid_name: a single safe path component
// with no separators, controls, device prefixes or traversal names.
func validShareName(name string) bool {
	if len(name) == 0 || len(name) > maxShareNameLen || name == "." || name == ".." {
		return false
	}
	if !utf8.ValidString(name) {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) || r == '/' || r == '\\' || r == ':' {
			return false
		}
	}
	return true
}

// validShareIdentifier mirrors file_protocol::identifier.
func validShareIdentifier(value string) bool {
	if len(value) == 0 || len(value) > maxShareIdentifierLen {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

// --- protobuf-style helpers with duplicate rejection -----------------------

func shareUniqueInteger(input []byte, id uint32, limit int) (uint64, error) {
	fields, err := parseFieldsLimit(input, limit)
	if err != nil {
		return 0, errShareManifest
	}
	found := 0
	var value uint64
	for _, f := range fields {
		if f.id != id {
			continue
		}
		if f.wireType != 0 {
			return 0, errShareManifest
		}
		found++
		value = f.integer
	}
	if found != 1 {
		return 0, errShareManifest
	}
	return value, nil
}

func shareUniqueBytes(input []byte, id uint32, limit int) ([]byte, error) {
	fields, err := parseFieldsLimit(input, limit)
	if err != nil {
		return nil, errShareManifest
	}
	found := 0
	var value []byte
	for _, f := range fields {
		if f.id != id {
			continue
		}
		if f.wireType != 2 {
			return nil, errShareManifest
		}
		found++
		value = f.bytes
	}
	if found != 1 {
		return nil, errShareManifest
	}
	return value, nil
}

// --- manifest --------------------------------------------------------------

type shareFileInfo struct {
	name string
	id   string
	size uint64
}

type shareManifest struct {
	kind  uint32
	task  string
	files []shareFileInfo
}

// decodeShareRequest parses a FileSendRequest. maxTotal bounds the summed
// file sizes (8 GiB for received manifests, i64::MAX for outgoing echoes).
func decodeShareRequest(input []byte, maxTotal uint64) (shareManifest, error) {
	var out shareManifest
	root, err := parseFieldsLimit(input, shareWireLimit)
	if err != nil {
		return out, errShareManifest
	}
	kindFlag, err := shareUniqueIntegerIn(root, 1)
	if err != nil || kindFlag != 1 {
		return out, errShareManifest
	}
	requestBytes, err := shareUniqueBytesIn(root, 2)
	if err != nil {
		return out, errShareManifest
	}
	request, err := parseFieldsLimit(requestBytes, shareWireLimit)
	if err != nil {
		return out, errShareManifest
	}
	kind, err := shareUniqueIntegerIn(request, 1)
	if err != nil || kind > 0xffffffff {
		return out, errShareManifest
	}
	taskBytes, err := shareUniqueBytesIn(request, 3)
	if err != nil {
		return out, errShareManifest
	}
	task := string(taskBytes)
	if !validShareIdentifier(task) {
		return out, errShareManifest
	}
	out.kind = uint32(kind)
	out.task = task
	var total uint64
	seen := make(map[string]bool)
	for _, field := range request {
		if field.id != 5 || field.wireType != 2 {
			continue
		}
		if len(out.files) >= maxShareFiles {
			return out, errShareManifest
		}
		fileFields, err := parseFieldsLimit(field.bytes, shareWireLimit)
		if err != nil {
			return out, errShareManifest
		}
		nameBytes, err := shareUniqueBytesIn(fileFields, 1)
		if err != nil || !validShareName(string(nameBytes)) {
			return out, errShareManifest
		}
		size, err := shareUniqueIntegerIn(fileFields, 2)
		if err != nil {
			return out, errShareManifest
		}
		idBytes, err := shareUniqueBytesIn(fileFields, 3)
		if err != nil {
			return out, errShareManifest
		}
		id := string(idBytes)
		if !validShareIdentifier(id) || seen[id] {
			return out, errShareManifest
		}
		seen[id] = true
		if total > maxTotal-size || size > maxTotal {
			return out, errShareManifest
		}
		total += size
		out.files = append(out.files, shareFileInfo{name: string(nameBytes), id: id, size: size})
	}
	if len(out.files) == 0 {
		return out, errShareManifest
	}
	return out, nil
}

func shareUniqueIntegerIn(fields []wireField, id uint32) (uint64, error) {
	found := 0
	var value uint64
	for _, f := range fields {
		if f.id != id {
			continue
		}
		if f.wireType != 0 {
			return 0, errShareManifest
		}
		found++
		value = f.integer
	}
	if found != 1 {
		return 0, errShareManifest
	}
	return value, nil
}

func shareUniqueBytesIn(fields []wireField, id uint32) ([]byte, error) {
	found := 0
	var value []byte
	for _, f := range fields {
		if f.id != id {
			continue
		}
		if f.wireType != 2 {
			return nil, errShareManifest
		}
		found++
		value = f.bytes
	}
	if found != 1 {
		return nil, errShareManifest
	}
	return value, nil
}

// outgoingShareFile describes one local file offered for sending.
type outgoingShareFile struct {
	name string
	size uint64
	mime string
}

// encodeShareRequest builds a FileSendRequest exactly like share_sender.rs
// manifest(): device name, task id and one file entry per file.
func encodeShareRequest(deviceName, task string, files []outgoingShareFile) ([]byte, error) {
	// Native FileSendRequest kind is always 1 for a phone share task.
	body := appendIntegerField(nil, 1, 1)
	body = appendBytesField(body, 2, []byte(deviceName))
	body = appendBytesField(body, 3, []byte(task))
	for index, file := range files {
		entry := appendBytesField(nil, 1, []byte(file.name))
		entry = appendIntegerField(entry, 2, file.size)
		entry = appendBytesField(entry, 3, []byte(fmt.Sprintf("file_id_%d", index)))
		entry = appendBytesField(entry, 5, []byte(file.mime))
		body = appendBytesField(body, 5, entry)
	}
	root := appendIntegerField(nil, 1, 1)
	root = appendBytesField(root, 2, body)
	if _, err := decodeShareRequest(root, maxOutgoingShareSize); err != nil {
		return nil, err
	}
	return root, nil
}

// encodeShareAccept answers a manifest. Native field 3 is RejectReason where
// zero accepts.
func encodeShareAccept(manifest shareManifest) []byte {
	response := appendIntegerField(nil, 1, uint64(manifest.kind))
	response = appendBytesField(response, 2, []byte(manifest.task))
	response = appendIntegerField(response, 3, 0)
	root := appendIntegerField(nil, 1, 2)
	return appendBytesField(root, 2, response)
}

// encodeShareCompletion builds the receiver's command 8: all files were
// saved; its body carries the original request kind.
func encodeShareCompletion(manifest shareManifest) []byte {
	body := appendIntegerField(nil, 1, uint64(manifest.kind))
	root := appendIntegerField(nil, 1, 8)
	return appendBytesField(root, 2, body)
}

// encodeShareFinish builds the sender's command 7 after every stream was
// acknowledged; the receiver answers with command 8.
func encodeShareFinish() []byte {
	body := appendIntegerField(nil, 1, 1)
	root := appendIntegerField(nil, 1, 7)
	return appendBytesField(root, 2, body)
}

// decodeShareAccept checks the phone's acceptance of our manifest. The task
// echo is optional, but a different task or a non-zero reject reason fails.
func decodeShareAccept(response []byte, task string) error {
	fields, err := parseFieldsLimit(response, shareWireLimit)
	if err != nil {
		return errShareManifest
	}
	kind, err := shareUniqueIntegerIn(fields, 1)
	if err != nil || kind != 1 {
		return errors.New("lyra: wrong share acceptance kind")
	}
	echoes := 0
	for _, f := range fields {
		if f.id != 2 {
			continue
		}
		echoes++
		if f.wireType != 2 {
			return errors.New("lyra: invalid share task echo")
		}
		if len(f.bytes) != 0 && string(f.bytes) != task {
			return errors.New("lyra: phone acknowledged a different share task")
		}
	}
	if echoes > 1 {
		return errors.New("lyra: duplicate share task echo")
	}
	reason, err := shareUniqueIntegerIn(fields, 3)
	if err != nil {
		reason = 0
	}
	if reason != 0 {
		return fmt.Errorf("lyra: phone declined file sharing (%d)", reason)
	}
	return nil
}

// --- authenticated TCP file records ----------------------------------------

type shareChunk struct {
	stream uint32
	offset uint64
	data   []byte
}

func shareRecordSize(header []byte) (int, error) {
	if len(header) < 10 {
		return 0, errors.New("lyra: truncated file TCP header")
	}
	for _, b := range header[:6] {
		if b != 0 {
			return 0, errors.New("lyra: unsupported file TCP header")
		}
	}
	length := int(binary.BigEndian.Uint32(header[6:10]))
	if length < 28 || length > maxStreamRecord {
		return 0, errors.New("lyra: invalid file TCP record size")
	}
	return 10 + length, nil
}

// openShareRecord decrypts and validates one TCP file record:
//
//	00 00 00 00 00 00 | length_be32 | nonce(12) | tag(16) | ciphertext
//
// AES-128-GCM keyed by the 16-byte data key; the plaintext ends with the
// TLV footer carrying stream id, offset and data length.
func openShareRecord(key, record []byte) (shareChunk, error) {
	var out shareChunk
	if len(key) != 16 {
		return out, errors.New("lyra: invalid file record key")
	}
	size, err := shareRecordSize(record)
	if err != nil {
		return out, err
	}
	if size != len(record) {
		return out, errors.New("lyra: incomplete file TCP record")
	}
	encrypted := record[10:]
	if len(encrypted) < 28 {
		return out, errors.New("lyra: truncated file TCP record body")
	}
	nonce := encrypted[:12]
	tag := encrypted[12:28]
	ciphertext := encrypted[28:]
	block, err := aes.NewCipher(key)
	if err != nil {
		return out, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return out, err
	}
	sealed := make([]byte, 0, len(ciphertext)+len(tag))
	sealed = append(sealed, ciphertext...)
	sealed = append(sealed, tag...)
	plain, err := gcm.Open(nil, nonce, sealed, nil)
	if err != nil {
		return out, errors.New("lyra: file TCP authentication failed")
	}
	if len(plain) < 2 {
		return out, errors.New("lyra: missing file stream footer")
	}
	footerSize := int(binary.BigEndian.Uint16(plain[len(plain)-2:]))
	if footerSize < 8 || footerSize > 4096 || footerSize+2 > len(plain) {
		return out, errors.New("lyra: invalid file stream footer size")
	}
	dataSize := len(plain) - footerSize - 2
	footer, err := tlvFrame(plain[dataSize : len(plain)-2])
	if err != nil || footer.kind != 0x100 || footer.tag != 0x100 {
		return out, errors.New("lyra: unsupported file stream footer")
	}
	fields, err := parseTLVNodes(footer.value)
	if err != nil || len(fields) != 4 {
		return out, errors.New("lyra: invalid file stream footer fields")
	}
	get := func(tag, kind uint16) ([]byte, error) {
		return tlvUniqueNode(fields, tag, kind)
	}
	inline, err := get(0, 5)
	if err != nil || len(inline) != 0 {
		return out, errors.New("lyra: unexpected inline file stream bytes")
	}
	streamBytes, err := get(1, 3)
	if err != nil || len(streamBytes) != 4 {
		return out, errors.New("lyra: invalid file stream identity")
	}
	offsetBytes, err := get(2, 4)
	if err != nil || len(offsetBytes) != 8 {
		return out, errors.New("lyra: invalid file stream offset")
	}
	lengthBytes, err := get(3, 3)
	if err != nil || len(lengthBytes) != 4 {
		return out, errors.New("lyra: invalid file stream length")
	}
	stream := binary.BigEndian.Uint32(streamBytes)
	offset := binary.BigEndian.Uint64(offsetBytes)
	length := int(binary.BigEndian.Uint32(lengthBytes))
	if offset > maxShareFileSize || length != dataSize || length > maxStreamData {
		return out, errors.New("lyra: file stream length or offset mismatch")
	}
	out.stream = stream
	out.offset = offset
	out.data = append([]byte(nil), plain[:dataSize]...)
	return out, nil
}

// sealShareRecord builds one TCP file record; an empty data slice is the
// authenticated end record for a stream at its final offset.
func sealShareRecord(key []byte, stream uint32, offset uint64, data []byte) ([]byte, error) {
	if len(key) != 16 {
		return nil, errors.New("lyra: invalid file record key")
	}
	if len(data) > maxStreamData {
		return nil, errors.New("lyra: oversized outgoing file record")
	}
	fields := make([]byte, 0, 64)
	var err error
	if fields, err = appendTLV(fields, 5, 0, nil); err != nil {
		return nil, err
	}
	if fields, err = appendTLV(fields, 3, 1, binary.BigEndian.AppendUint32(nil, stream)); err != nil {
		return nil, err
	}
	if fields, err = appendTLV(fields, 4, 2, binary.BigEndian.AppendUint64(nil, offset)); err != nil {
		return nil, err
	}
	if fields, err = appendTLV(fields, 3, 3, binary.BigEndian.AppendUint32(nil, uint32(len(data)))); err != nil {
		return nil, err
	}
	footer, err := tlvUnion(256, 256, fields)
	if err != nil {
		return nil, err
	}
	plain := make([]byte, 0, len(data)+len(footer)+2)
	plain = append(plain, data...)
	plain = append(plain, footer...)
	plain = binary.BigEndian.AppendUint16(plain, uint16(len(footer)))
	nonce, err := randomBytes(12)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	sealed := gcm.Seal(nil, nonce, plain, nil)
	tagOffset := len(sealed) - 16
	record := make([]byte, 0, 10+12+len(sealed))
	record = append(record, 0, 0, 0, 0, 0, 0)
	record = binary.BigEndian.AppendUint32(record, uint32(len(sealed)+12))
	record = append(record, nonce...)
	record = append(record, sealed[tagOffset:]...)
	record = append(record, sealed[:tagOffset]...)
	return record, nil
}

// --- bounded streaming file storage ----------------------------------------

func shareDirectory(directory string) error {
	if directory == "" {
		return errors.New("lyra: empty receive directory")
	}
	if _, err := os.Lstat(directory); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(directory, 0o700); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	// XDG download folders are often symlinks (e.g. ~/Downloads -> ~/下载 ->
	// /mnt/hdd/Downloads). Resolve them and verify the final target is a real
	// directory rather than rejecting the symlink itself.
	resolved, err := filepath.EvalSymlinks(directory)
	if err != nil {
		return err
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errors.New("lyra: receive location must be a real directory")
	}
	return nil
}

type incomingShareFile struct {
	directory string
	name      string
	temporary string
	file      *os.File
	expected  uint64
	received  uint64
	hash      hash.Hash
	finished  bool
}

// createIncomingShareFile opens a private temporary file in directory. The
// final name is only published after the authenticated end record verifies
// the manifest length (and checksum when one is supplied).
func createIncomingShareFile(directory, name string, expected uint64) (*incomingShareFile, error) {
	if !validShareName(name) {
		return nil, errors.New("lyra: unsafe incoming filename")
	}
	if expected > maxShareFileSize {
		return nil, errors.New("lyra: incoming file exceeds size limit")
	}
	if err := shareDirectory(directory); err != nil {
		return nil, err
	}
	random := make([]byte, 8)
	if _, err := rand.Read(random); err != nil {
		return nil, err
	}
	temporary := directory + string(os.PathSeparator) + ".miclip-incoming-" + hex.EncodeToString(random)
	file, err := os.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	return &incomingShareFile{
		directory: directory,
		name:      name,
		temporary: temporary,
		file:      file,
		expected:  expected,
		hash:      sha256.New(),
	}, nil
}

func (f *incomingShareFile) write(data []byte) error {
	if f.finished {
		return errors.New("lyra: data after completed file")
	}
	if uint64(len(data)) > f.expected-f.received {
		return errors.New("lyra: incoming file exceeds advertised length")
	}
	if len(data) > 0 {
		if _, err := f.file.Write(data); err != nil {
			return err
		}
		f.hash.Write(data)
		f.received += uint64(len(data))
	}
	return nil
}

// abort closes and removes the temporary file; safe to call more than once.
func (f *incomingShareFile) abort() {
	if f == nil {
		return
	}
	if f.file != nil {
		_ = f.file.Close()
		f.file = nil
	}
	if !f.finished && f.temporary != "" {
		_ = os.Remove(f.temporary)
	}
	f.finished = true
}

// splitShareName mirrors Rust Path::file_stem / extension on a single
// validated file name.
func splitShareName(name string) (stem, ext string) {
	index := strings.LastIndex(name, ".")
	if index <= 0 || index == len(name)-1 {
		return name, ""
	}
	return name[:index], name[index:]
}

// commit verifies length (and optional SHA-256), flushes, then atomically
// publishes the file without overwriting existing entries.
func (f *incomingShareFile) commit(expectedSHA256 []byte) (string, error) {
	if f.finished {
		return "", errors.New("lyra: file already committed")
	}
	if f.received != f.expected {
		return "", errors.New("lyra: incoming file is incomplete")
	}
	digest := f.hash.Sum(nil)
	if expectedSHA256 != nil {
		if len(expectedSHA256) != 32 || string(digest) != string(expectedSHA256) {
			return "", errors.New("lyra: incoming file checksum mismatch")
		}
	}
	if err := f.file.Sync(); err != nil {
		return "", err
	}
	if err := f.file.Close(); err != nil {
		return "", err
	}
	f.file = nil
	stem, ext := splitShareName(f.name)
	for collision := 0; collision < 1000; collision++ {
		name := f.name
		if collision > 0 {
			name = fmt.Sprintf("%s (%d)%s", stem, collision, ext)
		}
		destination := f.directory + string(os.PathSeparator) + name
		err := os.Link(f.temporary, destination)
		if err == nil {
			_ = os.Remove(f.temporary)
			f.finished = true
			if dir, openErr := os.Open(f.directory); openErr == nil {
				_ = dir.Sync()
				_ = dir.Close()
			}
			return destination, nil
		}
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.ENOTSUP) || errors.Is(err, syscall.EOPNOTSUPP) {
			if _, statErr := os.Lstat(destination); statErr == nil {
				continue
			}
			if renameErr := os.Rename(f.temporary, destination); renameErr != nil {
				return "", renameErr
			}
			f.finished = true
			return destination, nil
		}
		return "", err
	}
	return "", errors.New("lyra: too many incoming filename collisions")
}

// shareStreamReceiver tracks one file data stream against its manifest entry.
type shareStreamReceiver struct {
	stream   uint32
	index    int
	file     *incomingShareFile
	received uint64
	done     bool
}

func newShareStreamReceiver(stream uint32, index int, directory, name string, size uint64) (*shareStreamReceiver, error) {
	file, err := createIncomingShareFile(directory, name, size)
	if err != nil {
		return nil, err
	}
	return &shareStreamReceiver{stream: stream, index: index, file: file}, nil
}

// push validates identity and offset, writes the data and commits the file
// when the authenticated end record (empty data) arrives.
func (r *shareStreamReceiver) push(chunk shareChunk) (ended bool, saved string, err error) {
	if r.done {
		return false, "", errors.New("lyra: data after completed file")
	}
	if chunk.stream != r.stream || chunk.offset != r.file.received {
		return false, "", errors.New("lyra: file stream identity or offset mismatch")
	}
	if err := r.file.write(chunk.data); err != nil {
		return false, "", err
	}
	r.received = r.file.received
	if len(chunk.data) == 0 {
		saved, err = r.file.commit(nil)
		if err != nil {
			return false, "", err
		}
		r.done = true
		return true, saved, nil
	}
	return false, "", nil
}

func (r *shareStreamReceiver) abort() {
	if r != nil && r.file != nil {
		r.file.abort()
	}
}
