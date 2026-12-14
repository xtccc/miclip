//go:build linux

// Package clip watches and writes the system clipboard for the Go client.
package clip

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	// pollInterval matches the Rust client: fast enough for a clipboard
	// history, cheap enough for one D-Bus round trip per tick.
	pollInterval = 400 * time.Millisecond

	maxFiles     = 128
	maxTextBytes = 1 << 20
	maxOutput    = 2 << 20

	commandTimeout = 2 * time.Second
)

// ErrUnsupported is returned by Write for kinds this backend cannot put on
// the clipboard (images in v1).
var ErrUnsupported = errors.New("clip: unsupported clipboard content")

type noop struct{}

func (noop) Start(ctx context.Context) (<-chan Content, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	ch := make(chan Content)
	go func() {
		<-ctx.Done()
		close(ch)
	}()
	return ch, nil
}

func (noop) Write(context.Context, Content) error { return nil }

// New returns the best backend for this session: Klipper over D-Bus for text
// (KDE Plasma, works in the background on Wayland), wl-paste for files, and
// xclip fallbacks elsewhere.
func New() Backend {
	if os.Getenv("WAYLAND_DISPLAY") != "" || os.Getenv("DISPLAY") != "" {
		return newPlatformBackend()
	}
	return noop{}
}

// platformBackend polls Klipper for text and wl-paste for file lists. Klipper
// always sees native Wayland text copies on Plasma, while file copies never
// reach Klipper; both sources are merged by the tracker below.
type platformBackend struct {
	klipper  *klipper
	track    tracker
	interval time.Duration

	startMu sync.Mutex
	started bool
}

func newPlatformBackend() *platformBackend {
	return &platformBackend{klipper: newKlipper(), interval: pollInterval}
}

func (b *platformBackend) Start(ctx context.Context) (<-chan Content, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	b.startMu.Lock()
	if b.started {
		b.startMu.Unlock()
		return nil, errors.New("clip: backend already started")
	}
	b.started = true
	b.startMu.Unlock()

	// Record what is already on the clipboard; the app populates history on
	// its own and must not receive the pre-launch value as a fresh copy.
	text, files := b.read(ctx)
	b.track.observe(text, files)

	interval := b.interval
	if interval <= 0 {
		interval = pollInterval
	}

	out := make(chan Content, 4)
	go func() {
		defer close(out)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			text, files := b.read(ctx)
			content, changed := b.track.observe(text, files)
			if !changed {
				continue
			}
			select {
			case out <- content:
			case <-ctx.Done():
				return
			}
		}
	}()
	return out, nil
}

func (b *platformBackend) Write(ctx context.Context, c Content) error {
	if ctx == nil {
		ctx = context.Background()
	}
	switch c.Kind {
	case KindText:
		// Klipper is authoritative on Plasma and also reaches Wayland clients.
		text := truncateText(c.Text, maxTextBytes)
		b.track.noteWrite(Content{Kind: KindText, Text: text})
		err := b.klipper.write(ctx, text)
		if err != nil {
			err = writeX11Text(ctx, text)
		}
		// Read the value back before ending suppression, so a normalising
		// clipboard manager cannot make us echo our own write.
		b.noteTextBaseline(ctx)
		b.track.finishWrite(err == nil)
		if err != nil {
			return fmt.Errorf("clip: write text: %w", err)
		}
		return nil

	case KindFiles:
		files := cleanFiles(c.Files)
		if len(files) == 0 {
			return errors.New("clip: no files to write")
		}
		b.track.noteWrite(Content{Kind: KindFiles, Files: files})
		err := writeWaylandFiles(ctx, files)
		if err != nil {
			err = writeX11Files(ctx, files)
		}
		b.noteTextBaseline(ctx)
		b.track.finishWrite(err == nil)
		if err != nil {
			return fmt.Errorf("clip: write files: %w", err)
		}
		return nil

	default:
		return ErrUnsupported
	}
}

// read returns the current text and file list. Errors are transient: a source
// that fails this tick simply keeps its previous tracked value.
func (b *platformBackend) read(ctx context.Context) (string, []string) {
	text, err := b.readText(ctx)
	if err != nil {
		text = ""
	}
	text = truncateText(text, maxTextBytes)

	files, err := readFiles(ctx)
	if err != nil {
		files = nil
	}
	if len(files) > maxFiles {
		files = files[:maxFiles]
	}
	return text, files
}

func (b *platformBackend) readText(ctx context.Context) (string, error) {
	if text, err := b.klipper.read(ctx); err == nil {
		return text, nil
	}
	return readX11Text(ctx)
}

// noteTextBaseline learns the text the clipboard actually reports after one
// of our writes. It runs before finishWrite clears the suppression flag.
func (b *platformBackend) noteTextBaseline(ctx context.Context) {
	if b.klipper == nil {
		return
	}
	text, err := b.klipper.read(ctx)
	if err != nil {
		return
	}
	b.track.noteText(truncateText(text, maxTextBytes))
}

// tracker merges the two polled sources. It keeps the last value seen from
// each source so a source that has not changed cannot resurrect stale content,
// and it records our own writes so their echo is never emitted.
type tracker struct {
	mu sync.Mutex

	started bool

	lastHash [32]byte
	hasLast  bool

	textHash [32]byte
	hasText  bool

	filesHash [32]byte
	hasFiles  bool

	pending *pendingWrite
	writing bool
	resync  bool
}

type pendingWrite struct {
	kind  Kind
	text  string
	files []string
}

// observe merges one poll and reports whether the app should see a new value.
// The first call after Start records a baseline and never emits.
func (t *tracker) observe(text string, files []string) (Content, bool) {
	if len(text) > maxTextBytes {
		text = truncateText(text, maxTextBytes)
	}
	if len(files) > maxFiles {
		files = files[:maxFiles]
	}
	textHash := hashText(text)
	filesHash := hashFiles(files)

	t.mu.Lock()
	defer t.mu.Unlock()

	// A write is in flight: the clipboard may momentarily still hold the old
	// value. Change nothing and let the next poll after finishWrite decide.
	if t.writing {
		return Content{}, false
	}

	if t.resync {
		t.resync = false
		t.pending = nil
		t.noteSourcesLocked(text, textHash, files, filesHash)
		t.started = true
		if content, ok := currentContent(text, files); ok {
			t.lastHash = contentHash(content)
			t.hasLast = true
		}
		return Content{}, false
	}

	if t.pending != nil {
		if t.echoLocked(text, textHash, files, filesHash) {
			t.pending = nil
			t.noteSourcesLocked(text, textHash, files, filesHash)
			t.started = true
			return Content{}, false
		}
		t.pending = nil
	}

	textChanged := text != "" && (!t.hasText || textHash != t.textHash)
	filesChanged := len(files) > 0 && (!t.hasFiles || filesHash != t.filesHash)

	var content Content
	switch {
	case len(files) > 0 && filesChanged:
		// A fresh file list is the current copy; the Klipper text is often
		// just a file name accompanying it.
		content = Content{Kind: KindFiles, Files: append([]string(nil), files...)}
	case textChanged:
		// wl-copy, browsers and some toolkits put file:// URIs on the text
		// clipboard; treat those as files so the phone gets a file offer.
		if uriFiles := filesFromText(text); len(uriFiles) > 0 {
			content = Content{Kind: KindFiles, Files: uriFiles}
		} else {
			content = Content{Kind: KindText, Text: text}
		}
	}

	t.noteSourcesLocked(text, textHash, files, filesHash)

	if !t.started {
		t.started = true
		if content.Kind != "" {
			t.lastHash = contentHash(content)
			t.hasLast = true
		}
		return Content{}, false
	}
	if content.Kind == "" {
		return Content{}, false
	}
	hash := contentHash(content)
	if t.hasLast && hash == t.lastHash {
		return Content{}, false
	}
	t.lastHash = hash
	t.hasLast = true
	return content, true
}

// noteWrite records a value we are about to put on the clipboard.
func (t *tracker) noteWrite(content Content) {
	hash := contentHash(content)
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pending = &pendingWrite{
		kind:  content.Kind,
		text:  content.Text,
		files: append([]string(nil), content.Files...),
	}
	t.writing = true
	t.lastHash = hash
	t.hasLast = true
	switch content.Kind {
	case KindText:
		t.hasText = true
		t.textHash = hashText(content.Text)
	case KindFiles:
		t.hasFiles = true
		t.filesHash = hashFiles(content.Files)
	}
}

// finishWrite ends write suppression. On failure the next observation
// re-baselines instead of reporting the pre-write clipboard as new.
func (t *tracker) finishWrite(ok bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.writing = false
	if !ok {
		t.pending = nil
		t.resync = true
	}
}

// noteText updates only the text baseline, used for the read-back after a
// write.
func (t *tracker) noteText(text string) {
	if text == "" {
		return
	}
	if len(text) > maxTextBytes {
		text = truncateText(text, maxTextBytes)
	}
	t.mu.Lock()
	t.hasText = true
	t.textHash = hashText(text)
	t.mu.Unlock()
}

func (t *tracker) noteSourcesLocked(text string, textHash [32]byte, files []string, filesHash [32]byte) {
	// An empty read is a missing/failed source, not a cleared clipboard, so
	// keep the last non-empty baseline.
	if text != "" {
		t.hasText = true
		t.textHash = textHash
	}
	if len(files) > 0 {
		t.hasFiles = true
		t.filesHash = filesHash
	}
}

func (t *tracker) echoLocked(text string, textHash [32]byte, files []string, filesHash [32]byte) bool {
	pending := t.pending
	if pending == nil {
		return false
	}
	switch pending.kind {
	case KindText:
		return text != "" && textHash == hashText(pending.text)
	case KindFiles:
		want := hashFiles(pending.files)
		if len(files) > 0 && filesHash == want {
			return true
		}
		if text != "" {
			if parsed := filesFromText(text); len(parsed) > 0 && hashFiles(parsed) == want {
				return true
			}
		}
	}
	return false
}

// currentContent picks the preferred value without change tracking, used when
// re-baselining after a failed write.
func currentContent(text string, files []string) (Content, bool) {
	if len(files) > 0 {
		return Content{Kind: KindFiles, Files: files}, true
	}
	if text == "" {
		return Content{}, false
	}
	if uriFiles := filesFromText(text); len(uriFiles) > 0 {
		return Content{Kind: KindFiles, Files: uriFiles}, true
	}
	return Content{Kind: KindText, Text: text}, true
}

func hashText(text string) [32]byte {
	return hashPayload("text", []byte(text))
}

// hashFiles is order-insensitive: pollers sort URI lists but callers of Write
// may not, and both must produce the same echo hash.
func hashFiles(files []string) [32]byte {
	if len(files) == 0 {
		return [32]byte{}
	}
	sorted := append([]string(nil), files...)
	sort.Strings(sorted)
	h := sha256.New()
	h.Write([]byte("files"))
	for _, file := range sorted {
		h.Write([]byte(file))
		h.Write([]byte{0})
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func hashPayload(prefix string, data []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(prefix))
	h.Write(data)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func contentHash(content Content) [32]byte {
	switch content.Kind {
	case KindText:
		return hashText(content.Text)
	case KindFiles:
		return hashFiles(content.Files)
	case KindImage:
		return hashPayload("image", content.PNG)
	default:
		return [32]byte{}
	}
}

// truncateText cuts s to at most max bytes on a rune boundary.
func truncateText(s string, max int) string {
	if max <= 0 {
		return ""
	}
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func readFiles(ctx context.Context) ([]string, error) {
	out, err := runCommand(ctx, "wl-paste", "-t", "text/uri-list")
	if err == nil {
		return parseURIList(out), nil
	}
	out, err = runCommand(ctx, "xclip", "-selection", "clipboard", "-t", "text/uri-list", "-o")
	if err != nil {
		return nil, err
	}
	return parseURIList(out), nil
}

func writeWaylandFiles(ctx context.Context, files []string) error {
	data := []byte(formatURIList(files))
	if len(data) == 0 {
		return errors.New("clip: no valid file URIs")
	}
	return runWrite(ctx, data, "wl-copy", "-t", "text/uri-list")
}

func writeX11Files(ctx context.Context, files []string) error {
	data := []byte(formatURIList(files))
	if len(data) == 0 {
		return errors.New("clip: no valid file URIs")
	}
	return runWrite(ctx, data, "xclip", "-selection", "clipboard", "-t", "text/uri-list", "-i")
}

// runWrite feeds stdin to a clipboard helper. wl-copy and xclip fork into the
// background to own the selection, so their stdio must be regular files: an
// inherited os.Pipe would make exec wait for EOF that never comes.
func runWrite(ctx context.Context, stdin []byte, name string, args ...string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, err := exec.LookPath(name); err != nil {
		return fmt.Errorf("clip: %s not found: %w", name, err)
	}
	runCtx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()

	input, err := os.CreateTemp("", "clip-stdin-*")
	if err != nil {
		return fmt.Errorf("clip: temp input: %w", err)
	}
	defer func() {
		_ = input.Close()
		_ = os.Remove(input.Name())
	}()
	if _, err := input.Write(stdin); err != nil {
		return fmt.Errorf("clip: temp input: %w", err)
	}
	if _, err := input.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("clip: temp input: %w", err)
	}

	stderr, err := os.CreateTemp("", "clip-stderr-*")
	if err != nil {
		return fmt.Errorf("clip: temp stderr: %w", err)
	}
	defer func() {
		_ = stderr.Close()
		_ = os.Remove(stderr.Name())
	}()

	cmd := exec.CommandContext(runCtx, name, args...)
	cmd.Stdin = input
	cmd.Stdout = nil
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		_, _ = stderr.Seek(0, io.SeekStart)
		message, _ := io.ReadAll(io.LimitReader(stderr, 4096))
		if text := strings.TrimSpace(string(message)); text != "" {
			return fmt.Errorf("clip: %s: %w: %s", name, err, text)
		}
		return fmt.Errorf("clip: %s: %w", name, err)
	}
	return nil
}

// runCommand executes one clipboard helper with a timeout and bounded output.
func runCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, err := exec.LookPath(name); err != nil {
		return nil, fmt.Errorf("clip: %s not found: %w", name, err)
	}
	runCtx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, name, args...)
	// A forked owner can inherit our pipes; do not wait on them longer than
	// the command itself.
	cmd.WaitDelay = 200 * time.Millisecond
	stdout := &cappedBuffer{max: maxOutput}
	stderr := &cappedBuffer{max: 4096}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	if err := cmd.Run(); err != nil {
		if message := strings.TrimSpace(stderr.String()); message != "" {
			return nil, fmt.Errorf("clip: %s: %w: %s", name, err, message)
		}
		return nil, fmt.Errorf("clip: %s: %w", name, err)
	}
	return stdout.Bytes(), nil
}

// cappedBuffer drains all output but keeps at most max bytes, so a hostile or
// huge clipboard cannot exhaust memory.
type cappedBuffer struct {
	buf bytes.Buffer
	max int
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if room := c.max - c.buf.Len(); room > 0 {
		if len(p) > room {
			_, _ = c.buf.Write(p[:room])
		} else {
			_, _ = c.buf.Write(p)
		}
	}
	return len(p), nil
}

func (c *cappedBuffer) Bytes() []byte { return c.buf.Bytes() }

func (c *cappedBuffer) String() string { return c.buf.String() }
