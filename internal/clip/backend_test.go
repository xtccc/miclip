//go:build linux

package clip

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func tempFile(t *testing.T, dir, name string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	return path
}

func mustURL(t *testing.T, path string) string {
	t.Helper()
	u := &url.URL{Scheme: "file", Path: path}
	return u.String()
}

func TestParseURIList(t *testing.T) {
	dir := t.TempDir()
	spaced := tempFile(t, dir, "a b.txt")
	unicode := tempFile(t, dir, "关于 文件.txt")
	dup := tempFile(t, dir, "dup.txt")
	hash := tempFile(t, dir, "hash#tag?.txt")
	missing := filepath.Join(dir, "missing.txt")
	subdir := filepath.Join(dir, "sub")
	if err := os.Mkdir(subdir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	list := strings.Join([]string{
		"# comment",
		"copy",
		"",
		mustURL(t, spaced),
		mustURL(t, unicode),
		mustURL(t, missing),
		mustURL(t, subdir),
		"https://example.com/file.txt",
		"not a uri",
		mustURL(t, dup),
		mustURL(t, dup),
		mustURL(t, hash),
	}, "\r\n") + "\r\n"

	got := parseURIList([]byte(list))
	want := append([]string(nil), spaced, unicode, dup, hash)
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parseURIList = %v, want %v", got, want)
	}
}

func TestParseURIListEmptyAndInvalid(t *testing.T) {
	if got := parseURIList(nil); got != nil {
		t.Fatalf("parseURIList(nil) = %v", got)
	}
	for _, input := range []string{"", "#comment\n", "copy\ncut\n", "file://remote-host/tmp/x\n", "file:///definitely/not/here\n"} {
		if got := parseURIList([]byte(input)); got != nil {
			t.Errorf("parseURIList(%q) = %v, want nil", input, got)
		}
	}
}

func TestFilesFromText(t *testing.T) {
	dir := t.TempDir()
	a := tempFile(t, dir, "a b.txt")
	b := tempFile(t, dir, "b.txt")
	missing := filepath.Join(dir, "missing.txt")

	uriText := "copy\n" + mustURL(t, b) + "\r\n" + mustURL(t, a) + "\r\n"
	if got, want := filesFromText(uriText), []string{a, b}; !reflect.DeepEqual(got, want) {
		t.Fatalf("filesFromText(uri list) = %v, want %v", got, want)
	}
	absText := b + "\n" + a
	if got, want := filesFromText(absText), []string{a, b}; !reflect.DeepEqual(got, want) {
		t.Fatalf("filesFromText(absolute paths) = %v, want %v", got, want)
	}
	for _, plain := range []string{
		"hello",
		"hello\nworld",
		"hello\n" + mustURL(t, a),
		mustURL(t, a) + "\n" + mustURL(t, missing),
		"# just a comment\n",
		"",
	} {
		if got := filesFromText(plain); got != nil {
			t.Errorf("filesFromText(%q) = %v, want nil", plain, got)
		}
	}
}

func TestFormatURIListRoundTrip(t *testing.T) {
	dir := t.TempDir()
	a := tempFile(t, dir, "a b.txt")
	unicode := tempFile(t, dir, "关于 文件.txt")
	hash := tempFile(t, dir, "hash#tag?.txt")

	formatted := formatURIList([]string{unicode, a, hash})
	if !strings.Contains(formatted, "\r\n") {
		t.Fatalf("formatURIList = %q, want CRLF separated", formatted)
	}
	for _, line := range strings.Split(strings.TrimSuffix(formatted, "\r\n"), "\r\n") {
		if strings.ContainsAny(line, " 关于") {
			t.Fatalf("URI line was not escaped: %q", line)
		}
		if !strings.HasPrefix(line, "file:///") {
			t.Fatalf("URI line = %q, want file:///...", line)
		}
	}
	got := parseURIList([]byte(formatted))
	want := []string{a, hash, unicode}
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("round trip = %v, want %v", got, want)
	}
}

func TestTrackerBaselineAndTextChanges(t *testing.T) {
	var tr tracker
	if _, ok := tr.observe("hello", nil); ok {
		t.Fatal("first observation must be treated as baseline")
	}
	if _, ok := tr.observe("hello", nil); ok {
		t.Fatal("unchanged text must not emit")
	}
	content, ok := tr.observe("world", nil)
	if !ok || content.Kind != KindText || content.Text != "world" {
		t.Fatalf("observe(world) = %+v, %v", content, ok)
	}
	if _, ok := tr.observe("world", nil); ok {
		t.Fatal("repeated text must not emit")
	}
	if _, ok := tr.observe("", nil); ok {
		t.Fatal("empty text must not emit")
	}
	if _, ok := tr.observe("world", nil); ok {
		t.Fatal("stale text must not be resurrected after an empty read")
	}
	content, ok = tr.observe("third", nil)
	if !ok || content.Text != "third" {
		t.Fatalf("observe(third) = %+v, %v", content, ok)
	}
}

func TestTrackerURITextBecomesFiles(t *testing.T) {
	dir := t.TempDir()
	file := tempFile(t, dir, "a b.txt")

	var tr tracker
	tr.observe("", nil)
	content, ok := tr.observe(mustURL(t, file), nil)
	if !ok || content.Kind != KindFiles || !reflect.DeepEqual(content.Files, []string{file}) {
		t.Fatalf("observe(uri text) = %+v, %v", content, ok)
	}
	if _, ok := tr.observe(mustURL(t, file), nil); ok {
		t.Fatal("same URI list must not emit twice")
	}
}

func TestTrackerPrefersFreshFilesAndIgnoresStaleFiles(t *testing.T) {
	dir := t.TempDir()
	file := tempFile(t, dir, "a b.txt")

	var tr tracker
	tr.observe("old text", nil)

	content, ok := tr.observe("a b.txt", []string{file})
	if !ok || content.Kind != KindFiles || !reflect.DeepEqual(content.Files, []string{file}) {
		t.Fatalf("fresh file list = %+v, %v", content, ok)
	}
	if _, ok := tr.observe("a b.txt", []string{file}); ok {
		t.Fatal("unchanged file list must not emit")
	}

	content, ok = tr.observe("fresh text", nil)
	if !ok || content.Kind != KindText || content.Text != "fresh text" {
		t.Fatalf("text after files = %+v, %v", content, ok)
	}
	// A stale X11 file mirror must not override the new text.
	if content, ok := tr.observe("fresh text", []string{file}); ok {
		t.Fatalf("stale file mirror emitted %+v", content)
	}

	other := tempFile(t, dir, "other.txt")
	content, ok = tr.observe("other.txt", []string{other})
	if !ok || content.Kind != KindFiles || !reflect.DeepEqual(content.Files, []string{other}) {
		t.Fatalf("new file list = %+v, %v", content, ok)
	}
}

func TestTrackerSuppressesOwnTextWrite(t *testing.T) {
	var tr tracker
	tr.observe("before", nil)

	tr.noteWrite(Content{Kind: KindText, Text: "written"})
	tr.finishWrite(true)
	if content, ok := tr.observe("written", nil); ok {
		t.Fatalf("own text write echoed as %+v", content)
	}
	content, ok := tr.observe("after", nil)
	if !ok || content.Text != "after" {
		t.Fatalf("text after write = %+v, %v", content, ok)
	}
}

func TestTrackerSuppressesOwnFilesWrite(t *testing.T) {
	dir := t.TempDir()
	file := tempFile(t, dir, "a b.txt")

	var tr tracker
	tr.observe("before", nil)

	tr.noteWrite(Content{Kind: KindFiles, Files: []string{file}})
	tr.finishWrite(true)
	// Klipper may report the file name as text while wl-paste reports the URI
	// list; that combination is the echo of our own write.
	if content, ok := tr.observe("a b.txt", []string{file}); ok {
		t.Fatalf("own file write echoed as %+v", content)
	}
	if content, ok := tr.observe("a b.txt", []string{file}); ok {
		t.Fatalf("repeated file echo = %+v", content)
	}
	content, ok := tr.observe("typed later", nil)
	if !ok || content.Kind != KindText || content.Text != "typed later" {
		t.Fatalf("text after file write = %+v, %v", content, ok)
	}
}

func TestTrackerSuppressesFilesEchoFromURIText(t *testing.T) {
	dir := t.TempDir()
	file := tempFile(t, dir, "x.txt")

	var tr tracker
	tr.observe("", nil)
	tr.noteWrite(Content{Kind: KindFiles, Files: []string{file}})
	tr.finishWrite(true)
	// wl-paste unavailable: the echo shows up as a URI list in the text source.
	if content, ok := tr.observe(mustURL(t, file), nil); ok {
		t.Fatalf("URI text echo = %+v", content)
	}
}

func TestTrackerSuppressesPollsDuringWriteAndResyncsAfterFailure(t *testing.T) {
	var tr tracker
	tr.observe("before", nil)

	tr.noteWrite(Content{Kind: KindText, Text: "in flight"})
	// Polls while the write runs must neither emit nor disturb the baseline.
	if content, ok := tr.observe("before", nil); ok {
		t.Fatalf("poll during write emitted %+v", content)
	}
	tr.finishWrite(false)

	if content, ok := tr.observe("before", nil); ok {
		t.Fatalf("failed write emitted old clipboard %+v", content)
	}
	if content, ok := tr.observe("before", nil); ok {
		t.Fatalf("re-baseline emitted %+v", content)
	}
	content, ok := tr.observe("new copy", nil)
	if !ok || content.Text != "new copy" {
		t.Fatalf("copy after failed write = %+v, %v", content, ok)
	}
}

func TestHashes(t *testing.T) {
	if hashText("x") == hashFiles([]string{"x"}) {
		t.Fatal("text and files hashes must use distinct domains")
	}
	if hashText("a") == hashText("b") {
		t.Fatal("distinct text must have distinct hashes")
	}
	a := hashFiles([]string{"/b", "/a"})
	b := hashFiles([]string{"/a", "/b"})
	if a != b {
		t.Fatal("hashFiles must be order-insensitive")
	}
	if hashFiles([]string{"/a"}) == hashFiles([]string{"/b"}) {
		t.Fatal("distinct files must have distinct hashes")
	}
}

func TestTruncateTextKeepsValidUTF8(t *testing.T) {
	s := strings.Repeat("中", 10)
	got := truncateText(s, 5)
	if len(got) > 5 || !utf8.ValidString(got) {
		t.Fatalf("truncateText = %q (len %d), want valid UTF-8 within 5 bytes", got, len(got))
	}
	if got != "中" {
		t.Fatalf("truncateText = %q, want one rune", got)
	}
	if got := truncateText("hello", 10); got != "hello" {
		t.Fatalf("short truncateText = %q", got)
	}
}

func TestNewSelectsBackendByDisplay(t *testing.T) {
	t.Setenv("WAYLAND_DISPLAY", "")
	t.Setenv("DISPLAY", "")
	if _, ok := New().(noop); !ok {
		t.Fatalf("New() without display = %T, want noop", New())
	}
	t.Setenv("DISPLAY", ":0")
	if _, ok := New().(*platformBackend); !ok {
		t.Fatalf("New() with DISPLAY = %T, want *platformBackend", New())
	}
	t.Setenv("WAYLAND_DISPLAY", "wayland-1")
	t.Setenv("DISPLAY", "")
	if _, ok := New().(*platformBackend); !ok {
		t.Fatalf("New() with WAYLAND_DISPLAY = %T, want *platformBackend", New())
	}
}

func TestNoopNeverEmits(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	ch, err := New().Start(ctx)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	select {
	case content, ok := <-ch:
		if ok {
			t.Fatalf("noop emitted %+v", content)
		}
	case <-time.After(50 * time.Millisecond):
	}
	cancel()
	select {
	case _, ok := <-ch:
		if ok {
			t.Fatal("noop channel stayed open after cancel")
		}
	case <-time.After(time.Second):
		t.Fatal("noop channel did not close after cancel")
	}
}

func TestRunCommandMissingBinary(t *testing.T) {
	if _, err := runCommand(context.Background(), "clip-no-such-command-xyz"); err == nil {
		t.Fatal("runCommand for a missing binary returned nil error")
	}
}

// TestKlipperAvailability reads the current clipboard through Klipper and is
// skipped unless a session bus with the Klipper service is present.
func TestKlipperAvailability(t *testing.T) {
	if os.Getenv("DBUS_SESSION_BUS_ADDRESS") == "" {
		t.Skip("no D-Bus session bus")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	k := newKlipper()
	if _, err := k.read(ctx); err != nil {
		t.Skipf("Klipper not available: %v", err)
	}
}
