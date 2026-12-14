package app

import (
	"testing"
	"time"

	"github.com/xtccc/miclip/internal/store"
)

func TestRelativeTime(t *testing.T) {
	now := time.Date(2026, 12, 14, 15, 30, 0, 0, time.Local) // Monday
	cases := []struct {
		name string
		at   time.Time
		want string
	}{
		{"just now", now.Add(-20 * time.Second), "刚刚"},
		{"minutes", now.Add(-3 * time.Minute), "3 分钟前"},
		{"today", time.Date(2026, 12, 14, 9, 15, 0, 0, time.Local), "今天 09:15"},
		{"yesterday", time.Date(2026, 12, 13, 14, 3, 0, 0, time.Local), "昨天 14:03"},
		{"weekday", time.Date(2026, 12, 11, 14, 3, 0, 0, time.Local), "周五 14:03"},
		{"this year", time.Date(2026, 2, 3, 14, 3, 0, 0, time.Local), "02-03 14:03"},
		{"older", time.Date(2025, 2, 3, 14, 3, 0, 0, time.Local), "2025-02-03"},
		{"zero", time.Time{}, "未知时间"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := RelativeTime(tc.at, now); got != tc.want {
				t.Errorf("RelativeTime(%v) = %q, want %q", tc.at, got, tc.want)
			}
		})
	}
}

func TestFilterEntries(t *testing.T) {
	now := time.Now()
	entries := []store.Entry{
		testEntry(1, "Hello World", now),
		{ID: 2, Kind: store.KindFiles, Files: []string{"/home/me/发票.pdf"}, Source: "phone", Created: now},
		{ID: 3, Kind: store.KindImage, Preview: "PNG 800 × 600", Source: "local", Created: now},
	}
	cases := map[string]int{
		"":         3,
		"hello":    1,
		"WORLD":    1,
		"发票":       1,
		"手机":       1,
		"文件":       1,
		"png":      1,
		"不存在":      0,
		"  hello ": 1,
	}
	for query, want := range cases {
		if got := len(FilterEntries(entries, query)); got != want {
			t.Errorf("FilterEntries(%q) = %d entries, want %d", query, got, want)
		}
	}
}

func TestEntryPreview(t *testing.T) {
	if got := EntryPreview(store.Entry{Kind: store.KindText, Text: "第一行\n  第二行"}); got != "第一行 第二行" {
		t.Errorf("text preview = %q", got)
	}
	if got := EntryPreview(store.Entry{Kind: store.KindText}); got != "（空文本）" {
		t.Errorf("empty text preview = %q", got)
	}
	files := store.Entry{Kind: store.KindFiles, Files: []string{"/a/one.pdf", "/b/two.txt", "/c/three.zip", "/d/four.png"}}
	if got := EntryPreview(files); got != "one.pdf、two.txt、three.zip 等 4 个文件" {
		t.Errorf("files preview = %q", got)
	}
	if got := sourceLabel("phone"); got != "手机" {
		t.Errorf("phone source = %q", got)
	}
}

func TestMemoryStore(t *testing.T) {
	m := NewMemoryStore()
	id, err := m.Add(store.Entry{Kind: store.KindText, Text: "one", Preview: "one", Created: time.Now()})
	if err != nil || id == 0 {
		t.Fatalf("Add = %d, %v", id, err)
	}
	if got, err := m.Get(id); err != nil || got.Text != "one" {
		t.Errorf("Get = %+v, %v", got, err)
	}
	list, err := m.List("ONE", 0)
	if err != nil || len(list) != 1 {
		t.Fatalf("List = %d entries, %v", len(list), err)
	}
	if err := m.Delete(id); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Get(id); err == nil {
		t.Error("Get after Delete succeeded")
	}
	if _, err := m.Add(store.Entry{Kind: store.KindText, Text: "two"}); err != nil {
		t.Fatal(err)
	}
	if err := m.Clear(); err != nil {
		t.Fatal(err)
	}
	if list, _ := m.List("", 0); len(list) != 0 {
		t.Errorf("List after Clear = %d entries", len(list))
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := m.List("", 0); err == nil {
		t.Error("List after Close succeeded")
	}
}
