package app

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"strings"
	"testing"
	"time"

	"github.com/xtccc/miclip/internal/clip"
	"github.com/xtccc/miclip/internal/store"
)

func testImagePNG(t *testing.T, c color.RGBA) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 2, 2))
	for y := 0; y < 2; y++ {
		for x := 0; x < 2; x++ {
			img.SetRGBA(x, y, c)
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode PNG: %v", err)
	}
	return buf.Bytes()
}

func TestControllerRecordsLocalImagesAndDeduplicates(t *testing.T) {
	cl := newTestClip()
	c, _ := startController(t, Options{Clip: cl})

	first := testImagePNG(t, color.RGBA{255, 0, 0, 255})
	second := testImagePNG(t, color.RGBA{0, 0, 255, 255})

	cl.ch <- clip.Content{Kind: clip.KindImage, PNG: first}
	waitFor(t, "first image entry", func() bool { return len(c.Entries("")) == 1 })
	entry := c.Entries("")[0]
	if entry.Kind != store.KindImage || entry.Source != "local" {
		t.Fatalf("image entry = %+v", entry)
	}
	if !bytes.Equal(entry.Blob, first) {
		t.Fatalf("stored blob = %d bytes, want %d", len(entry.Blob), len(first))
	}
	if !strings.HasPrefix(entry.Preview, "PNG 2 × 2") {
		t.Fatalf("image preview = %q, want dimensions", entry.Preview)
	}

	// A repeat of the newest image is a duplicate, not a new row.
	cl.ch <- clip.Content{Kind: clip.KindImage, PNG: first}
	cl.ch <- clip.Content{Kind: clip.KindImage, PNG: second}
	waitFor(t, "second image entry", func() bool { return len(c.Entries("")) == 2 })
	entries := c.Entries("")
	if !bytes.Equal(entries[0].Blob, second) || !bytes.Equal(entries[1].Blob, first) {
		t.Fatalf("image order/dedup wrong: newest %d bytes, oldest %d bytes", len(entries[0].Blob), len(entries[1].Blob))
	}

	// Garbage, empty and oversized image payloads never reach history.
	c.acceptLocal(clip.Content{Kind: clip.KindImage})
	c.acceptLocal(clip.Content{Kind: clip.KindImage, PNG: []byte("not an image")})
	if got := len(c.Entries("")); got != 2 {
		t.Fatalf("invalid images added rows: %d entries", got)
	}
}

func TestControllerCopyImageWritesClipboard(t *testing.T) {
	mem := NewMemoryStore()
	blob := testImagePNG(t, color.RGBA{0, 255, 0, 255})
	id, err := mem.Add(store.Entry{Kind: store.KindImage, Blob: blob, Preview: "PNG 2 × 2", Created: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	cl := newTestClip()
	c, _ := startController(t, Options{Store: mem, Clip: cl})

	if err := c.Copy(id); err != nil {
		t.Fatalf("Copy image: %v", err)
	}
	writes := cl.writes()
	if len(writes) != 1 || writes[0].Kind != clip.KindImage || !bytes.Equal(writes[0].PNG, blob) {
		t.Fatalf("image copy writes = %+v", writes)
	}
}
