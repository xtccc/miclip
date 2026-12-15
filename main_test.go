package main

import (
	"bytes"
	"image/png"
	"testing"

	"github.com/xtccc/miclip/internal/app"
)

// The tray needs a real PNG icon; draw and decode it without a desktop.
func TestSendFilesFromArgs(t *testing.T) {
	cases := []struct {
		args []string
		want []string
	}{
		{nil, nil},
		{[]string{"--show"}, nil},
		{[]string{"--send-files", "/tmp/a b.jpg", "/tmp/c.txt"}, []string{"/tmp/a b.jpg", "/tmp/c.txt"}},
		{[]string{"--send-files=/tmp/a.jpg", "--send-files=/tmp/b.jpg"}, []string{"/tmp/a.jpg", "/tmp/b.jpg"}},
	}
	for _, tc := range cases {
		got := sendFilesFromArgs(tc.args)
		if len(got) != len(tc.want) {
			t.Fatalf("sendFilesFromArgs(%q) = %q, want %q", tc.args, got, tc.want)
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Fatalf("sendFilesFromArgs(%q) = %q, want %q", tc.args, got, tc.want)
			}
		}
	}
}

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
