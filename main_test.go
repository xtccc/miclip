package main

import (
	"bytes"
	"image/png"
	"testing"

	"github.com/xtccc/miclip/internal/app"
)

// The tray needs a real PNG icon; draw and decode it without a desktop.
func TestTrayIcon(t *testing.T) {
	data := app.TrayIcon()
	if len(data) == 0 {
		t.Fatal("TrayIcon returned no bytes")
	}
	img, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("TrayIcon is not a PNG: %v", err)
	}
	if b := img.Bounds(); b.Dx() != 32 || b.Dy() != 32 {
		t.Errorf("TrayIcon is %dx%d, want 32x32", b.Dx(), b.Dy())
	}
}
