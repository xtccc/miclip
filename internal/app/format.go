package app

import (
	"bytes"
	"fmt"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"

	"github.com/xtccc/miclip/internal/clip"
	"github.com/xtccc/miclip/internal/store"
)

// FilterEntries returns the entries whose text, files, preview, source or
// kind contain query, case-insensitively. An empty query returns entries.
func FilterEntries(entries []store.Entry, query string) []store.Entry {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return entries
	}
	out := make([]store.Entry, 0, len(entries))
	for _, e := range entries {
		if EntryMatches(e, q) {
			out = append(out, e)
		}
	}
	return out
}

// EntryMatches reports whether the lowercased query is in the entry.
func EntryMatches(e store.Entry, query string) bool {
	if query == "" {
		return true
	}
	if strings.Contains(strings.ToLower(e.Text), query) ||
		strings.Contains(strings.ToLower(e.Preview), query) ||
		strings.Contains(strings.ToLower(kindLabel(e.Kind)), query) ||
		strings.Contains(strings.ToLower(sourceLabel(e.Source)), query) {
		return true
	}
	for _, path := range e.Files {
		if strings.Contains(strings.ToLower(path), query) ||
			strings.Contains(strings.ToLower(filepath.Base(path)), query) {
			return true
		}
	}
	return false
}

func previewOf(c clip.Content) string {
	switch c.Kind {
	case clip.KindText:
		return truncateRunes(collapse(c.Text), 240)
	case clip.KindFiles:
		return filesPreview(c.Files)
	case clip.KindImage:
		if cfg, err := png.DecodeConfig(bytes.NewReader(c.PNG)); err == nil && cfg.Width > 0 {
			return fmt.Sprintf("PNG %d × %d · %s", cfg.Width, cfg.Height, byteSize(len(c.PNG)))
		}
		return "图片 · " + byteSize(len(c.PNG))
	}
	return "内容"
}

func filesPreview(files []string) string {
	names := make([]string, 0, 3)
	for _, path := range files {
		if len(names) == 3 {
			break
		}
		names = append(names, filepath.Base(path))
	}
	out := strings.Join(names, "、")
	if len(files) > len(names) {
		out += fmt.Sprintf(" 等 %d 个文件", len(files))
	}
	return out
}

// EntryPreview is the row's main line: the text itself, file names, or the
// stored image preview.
func EntryPreview(e store.Entry) string {
	switch e.Kind {
	case store.KindText:
		if text := collapse(e.Text); text != "" {
			return truncateRunes(text, 240)
		}
		if text := collapse(e.Preview); text != "" {
			return truncateRunes(text, 240)
		}
		return "（空文本）"
	case store.KindFiles:
		if len(e.Files) > 0 {
			return filesPreview(e.Files)
		}
		if e.Preview != "" {
			return e.Preview
		}
		return "（空文件列表）"
	case store.KindImage:
		if e.Preview != "" {
			return e.Preview
		}
		return "图片"
	}
	if e.Preview != "" {
		return e.Preview
	}
	return "（未知内容）"
}

func kindLabel(k store.Kind) string {
	switch k {
	case store.KindText:
		return "文本"
	case store.KindFiles:
		return "文件"
	case store.KindImage:
		return "图片"
	}
	return "内容"
}

func kindColor(k store.Kind) s.Color {
	switch k {
	case store.KindText:
		return s.Palette.Accent
	case store.KindFiles:
		return s.Palette.Warning
	case store.KindImage:
		return s.Palette.Success
	}
	return s.Palette.TextMuted
}

func sourceLabel(source string) string {
	switch source {
	case "local":
		return "本机"
	case "phone":
		return "手机"
	case "":
		return "未知来源"
	}
	return source
}

func deleteLabel(e store.Entry) string {
	return "删除记录：" + truncateRunes(EntryPreview(e), 30)
}

func rowLabel(e store.Entry) string {
	return kindLabel(e.Kind) + "：" + truncateRunes(EntryPreview(e), 60) + " · " + sourceLabel(e.Source)
}

// RelativeTime formats a time as a person reads it: 刚刚, 12 分钟前,
// 今天 14:03, 昨天 14:03, 周二 14:03, then the date.
func RelativeTime(t, now time.Time) string {
	if t.IsZero() {
		return "未知时间"
	}
	t = t.In(time.Local)
	now = now.In(time.Local)
	d := now.Sub(t)
	if d < 0 {
		d = 0
	}
	if d < time.Minute {
		return "刚刚"
	}
	if d < time.Hour {
		return fmt.Sprintf("%d 分钟前", int(d/time.Minute))
	}
	days := calendarDays(t, now)
	switch {
	case days == 0:
		return "今天 " + t.Format("15:04")
	case days == 1:
		return "昨天 " + t.Format("15:04")
	case days > 1 && days < 7:
		return weekdayLabel(t.Weekday()) + " " + t.Format("15:04")
	case t.Year() == now.Year():
		return t.Format("01-02 15:04")
	default:
		return t.Format("2006-01-02")
	}
}

func calendarDays(t, now time.Time) int {
	y1, m1, d1 := t.In(time.Local).Date()
	y2, m2, d2 := now.In(time.Local).Date()
	a := time.Date(y1, m1, d1, 0, 0, 0, 0, time.Local)
	b := time.Date(y2, m2, d2, 0, 0, 0, 0, time.Local)
	return int(b.Sub(a).Hours() / 24)
}

func weekdayLabel(w time.Weekday) string {
	return [...]string{"周日", "周一", "周二", "周三", "周四", "周五", "周六"}[int(w)]
}

func collapse(text string) string {
	text = strings.ReplaceAll(text, "\u00a0", " ")
	return strings.Join(strings.Fields(text), " ")
}

func truncateRunes(text string, limit int) string {
	r := []rune(text)
	if len(r) <= limit {
		return text
	}
	return string(r[:limit]) + "…"
}

func byteSize(n int) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.0f KB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%d B", n)
	}
}

func notifyBody(text string) string {
	text = truncateRunes(collapse(text), 120)
	if text == "" {
		return "收到新的剪贴板内容"
	}
	return text
}

// prettyPath replaces the home directory with ~ for messages.
func prettyPath(path string) string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return path
	}
	if path == home {
		return "~"
	}
	if strings.HasPrefix(path, home+string(os.PathSeparator)) {
		return "~" + strings.TrimPrefix(path, home)
	}
	return path
}
