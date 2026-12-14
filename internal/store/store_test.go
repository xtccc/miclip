package store

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

func openTestStore(t *testing.T) Store {
	t.Helper()
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return s
}

func addTestEntry(t *testing.T, s Store, e Entry) int64 {
	t.Helper()
	id, err := s.Add(e)
	if err != nil {
		t.Fatalf("Add(%+v): %v", e, err)
	}
	return id
}

func TestAddListNewestFirstAndPreview(t *testing.T) {
	s := openTestStore(t)

	first := addTestEntry(t, s, Entry{Kind: KindText, Text: "hello world", Source: "local"})
	second := addTestEntry(t, s, Entry{Kind: KindFiles, Files: []string{"/tmp/a.txt", "/tmp/b.txt"}, Source: "local"})
	created := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	long := strings.Repeat("长", 200)
	third := addTestEntry(t, s, Entry{Kind: KindText, Text: long, Created: created})

	if first != 1 || second != 2 || third != 3 {
		t.Fatalf("ids = %d, %d, %d; want 1, 2, 3", first, second, third)
	}

	entries, err := s.List("", 0)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("List returned %d entries, want 3", len(entries))
	}
	if got := []int64{entries[0].ID, entries[1].ID, entries[2].ID}; got[0] != 3 || got[1] != 2 || got[2] != 1 {
		t.Fatalf("order = %v, want newest first [3 2 1]", got)
	}
	if entries[0].Preview == "" || !strings.HasSuffix(entries[0].Preview, "…") {
		t.Fatalf("long text preview = %q, want truncated with ellipsis", entries[0].Preview)
	}
	if n := utf8.RuneCountInString(entries[0].Preview); n != previewRunes+1 {
		t.Fatalf("preview runes = %d, want %d", n, previewRunes+1)
	}
	if strings.ContainsAny(entries[0].Preview, "\n\r\t") {
		t.Fatalf("preview contains control characters: %q", entries[0].Preview)
	}
	if entries[1].Preview != "a.txt" {
		t.Fatalf("file preview = %q, want first base name", entries[1].Preview)
	}
	if entries[2].Preview != "hello world" {
		t.Fatalf("text preview = %q", entries[2].Preview)
	}

	longEntry, err := s.Get(third)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if !longEntry.Created.Equal(created) {
		t.Fatalf("Created = %v, want %v", longEntry.Created, created)
	}
	if firstEntry, err := s.Get(first); err != nil {
		t.Fatalf("Get first: %v", err)
	} else if firstEntry.Created.IsZero() {
		t.Fatal("Add did not fill Created")
	}
}

func TestListSearchLimitAndOrder(t *testing.T) {
	s := openTestStore(t)

	addTestEntry(t, s, Entry{Kind: KindText, Text: "Alpha Project"})
	addTestEntry(t, s, Entry{Kind: KindFiles, Files: []string{"/home/user/Report 2026.pdf"}})
	addTestEntry(t, s, Entry{Kind: KindText, Text: "中文剪贴板"})
	last := addTestEntry(t, s, Entry{Kind: KindText, Text: "beta"})

	cases := []struct {
		query string
		want  []int64
	}{
		{"ALPHA", []int64{1}},
		{"report 2026", []int64{2}},
		{"中文", []int64{3}},
		{"pdf", []int64{2}},
		{"beta", []int64{last}},
		{"  ", []int64{4, 3, 2, 1}},
		{"missing", nil},
	}
	for _, tc := range cases {
		entries, err := s.List(tc.query, 0)
		if err != nil {
			t.Fatalf("List(%q): %v", tc.query, err)
		}
		got := make([]int64, len(entries))
		for i, entry := range entries {
			got[i] = entry.ID
		}
		if len(got) != len(tc.want) {
			t.Errorf("List(%q) ids = %v, want %v", tc.query, got, tc.want)
			continue
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Errorf("List(%q) ids = %v, want %v", tc.query, got, tc.want)
				break
			}
		}
	}

	entries, err := s.List("", 2)
	if err != nil {
		t.Fatalf("List limit: %v", err)
	}
	if len(entries) != 2 || entries[0].ID != last || entries[1].ID != 3 {
		t.Fatalf("limit 2 returned %+v", entries)
	}
}

func TestListCapsAt500AndDefaultsTo200(t *testing.T) {
	s := openTestStore(t)
	for i := 0; i < 505; i++ {
		addTestEntry(t, s, Entry{Kind: KindText, Text: "line"})
	}
	all, err := s.List("", 1000)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(all) != maxListLimit {
		t.Fatalf("List with large limit = %d entries, want %d", len(all), maxListLimit)
	}
	defaulted, err := s.List("", 0)
	if err != nil {
		t.Fatalf("List default: %v", err)
	}
	if len(defaulted) != defaultListLimit {
		t.Fatalf("List default = %d entries, want %d", len(defaulted), defaultListLimit)
	}
}

func TestGetDeleteClear(t *testing.T) {
	s := openTestStore(t)

	id := addTestEntry(t, s, Entry{Kind: KindText, Text: "delete me", Source: "phone"})
	entry, err := s.Get(id)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if entry.Text != "delete me" || entry.Source != "phone" || entry.Kind != KindText {
		t.Fatalf("Get returned %+v", entry)
	}

	if _, err := s.Get(9999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get missing error = %v, want ErrNotFound", err)
	}
	if err := s.Delete(9999); err != nil {
		t.Fatalf("Delete missing = %v, want nil", err)
	}
	if err := s.Delete(id); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := s.Get(id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get deleted error = %v, want ErrNotFound", err)
	}

	addTestEntry(t, s, Entry{Kind: KindText, Text: "one"})
	addTestEntry(t, s, Entry{Kind: KindText, Text: "two"})
	if err := s.Clear(); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	entries, err := s.List("", 0)
	if err != nil {
		t.Fatalf("List after Clear: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("List after Clear = %+v, want empty", entries)
	}
	if id := addTestEntry(t, s, Entry{Kind: KindText, Text: "after"}); id != 1 {
		t.Fatalf("id after Clear = %d, want 1", id)
	}
}

func TestImageBlobPersists(t *testing.T) {
	s := openTestStore(t)
	blob := append([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, []byte("IHDR payload")...)
	id := addTestEntry(t, s, Entry{Kind: KindImage, Blob: blob, Source: "local"})

	entries, err := s.List("", 0)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(entries) != 1 || entries[0].ID != id {
		t.Fatalf("List = %+v", entries)
	}
	if entries[0].Kind != KindImage || !bytes.Equal(entries[0].Blob, blob) {
		t.Fatalf("image entry blob = %q, want %q", entries[0].Blob, blob)
	}
	if entries[0].Preview != "[image]" {
		t.Fatalf("image preview without explicit preview = %q, want [image]", entries[0].Preview)
	}
}

func TestReopenPersistsEntriesAndCounter(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	addTestEntry(t, s, Entry{Kind: KindText, Text: "first"})
	addTestEntry(t, s, Entry{Kind: KindFiles, Files: []string{"/tmp/x.txt"}})
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	info, err := os.Stat(filepath.Join(dir, databaseFile))
	if err != nil {
		t.Fatalf("Stat db: %v", err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("db mode = %o, want 600", mode)
	}

	reopened, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() {
		if err := reopened.Close(); err != nil {
			t.Fatalf("Close reopened: %v", err)
		}
	}()

	entries, err := reopened.List("", 0)
	if err != nil {
		t.Fatalf("List after reopen: %v", err)
	}
	if len(entries) != 2 || entries[0].ID != 2 || entries[1].ID != 1 {
		t.Fatalf("entries after reopen = %+v", entries)
	}
	if entries[0].Kind != KindFiles || entries[0].Preview != "x.txt" {
		t.Fatalf("file entry after reopen = %+v", entries[0])
	}
	if entries[1].Text != "first" {
		t.Fatalf("text entry after reopen = %+v", entries[1])
	}
	if id := addTestEntry(t, reopened, Entry{Kind: KindText, Text: "third"}); id != 3 {
		t.Fatalf("id after reopen = %d, want 3", id)
	}
}

func TestConcurrentAdds(t *testing.T) {
	s := openTestStore(t)
	const count = 32

	var wg sync.WaitGroup
	errs := make(chan error, count)
	ids := make(chan int64, count)
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			id, err := s.Add(Entry{Kind: KindText, Text: "concurrent"})
			if err != nil {
				errs <- err
				return
			}
			ids <- id
		}(i)
	}
	wg.Wait()
	close(errs)
	close(ids)
	for err := range errs {
		t.Fatalf("concurrent Add: %v", err)
	}

	seen := make(map[int64]bool, count)
	for id := range ids {
		if seen[id] {
			t.Fatalf("duplicate id %d", id)
		}
		seen[id] = true
	}
	entries, err := s.List("", 0)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(entries) != count {
		t.Fatalf("List = %d entries, want %d", len(entries), count)
	}
}

func TestPreviewText(t *testing.T) {
	if got := previewText("a\n\n\tb   c"); got != "a b c" {
		t.Fatalf("previewText whitespace = %q", got)
	}
	if got := previewText("  hello  "); got != "hello" {
		t.Fatalf("previewText trim = %q", got)
	}
	short := strings.Repeat("x", previewRunes)
	if got := previewText(short); got != short {
		t.Fatalf("previewText at limit = %q", got)
	}
	long := strings.Repeat("x", previewRunes+50)
	got := previewText(long)
	if n := utf8.RuneCountInString(got); n != previewRunes+1 || !strings.HasSuffix(got, "…") {
		t.Fatalf("previewText long = %d runes %q", n, got)
	}
	if got := previewFor(Entry{Kind: KindFiles, Files: []string{"/a/b/c.txt"}}); got != "c.txt" {
		t.Fatalf("file preview = %q", got)
	}
	if got := previewFor(Entry{Kind: KindImage}); got != "[image]" {
		t.Fatalf("image preview = %q", got)
	}
}
