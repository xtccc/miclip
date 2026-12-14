//go:build linux

package clip

import (
	"reflect"
	"testing"
)

func TestParseTargets(t *testing.T) {
	input := "TIMESTAMP\nTARGETS\nimage/png\ntext/plain;charset=utf-8\r\nUTF8_STRING\n"
	want := []string{"TIMESTAMP", "TARGETS", "image/png", "text/plain;charset=utf-8", "UTF8_STRING"}
	if got := parseTargets([]byte(input)); !reflect.DeepEqual(got, want) {
		t.Fatalf("parseTargets = %q, want %q", got, want)
	}
	if got := parseTargets(nil); got != nil {
		t.Fatalf("parseTargets(nil) = %q, want nil", got)
	}
	if got := parseTargets([]byte("  \n\r\n\t\n")); got != nil {
		t.Fatalf("parseTargets(blank) = %q, want nil", got)
	}
}

func TestParseTargetsDropsMalformedTokens(t *testing.T) {
	// A binary atom list or corrupted output must never look like a target.
	data := append([]byte{0x00, 0x01, 0x89, 0xff}, []byte("x-kde-passwordManagerHint\x00garbage\n")...)
	if got := parseTargets(data); len(got) != 0 {
		t.Fatalf("parseTargets(binary) = %q, want no valid targets", got)
	}
	long := make([]byte, maxTargetName+1)
	for i := range long {
		long[i] = 'a'
	}
	if got := parseTargets(long); len(got) != 0 {
		t.Fatalf("parseTargets(overlong) = %d targets, want 0", len(got))
	}
}

func TestTargetsSensitive(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  bool
	}{
		{"kde atom hit", "TIMESTAMP\nTARGETS\nx-kde-passwordManagerHint\nUTF8_STRING\n", true},
		{"application atom hit", "TIMESTAMP\napplication/x-kde-passwordManagerHint\ntext/plain\n", true},
		{"ordinary text", "TIMESTAMP\nTARGETS\nMULTIPLE\nUTF8_STRING\ntext/plain;charset=utf-8\n", false},
		{"image only", "TIMESTAMP\nTARGETS\nimage/png\n", false},
		{"case mismatch", "x-kde-passwordmanagerhint\n", false},
		{"embedded nul", "x-kde-passwordManagerHint\x00\n", false},
		{"empty", "", false},
		{"binary", "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := targetsSensitive(parseTargets([]byte(tc.input))); got != tc.want {
				t.Fatalf("targetsSensitive(%q) = %v, want %v", tc.input, got, tc.want)
			}
		})
	}
}

func TestHasPNGTarget(t *testing.T) {
	if !hasPNGTarget(parseTargets([]byte("TIMESTAMP\nimage/png\ntext/plain\n"))) {
		t.Fatal("image/png target not detected")
	}
	if !hasPNGTarget([]string{"text/plain", "IMAGE/PNG"}) {
		t.Fatal("PNG target match should ignore MIME case")
	}
	if hasPNGTarget([]string{"image/jpeg", "text/plain", "x-kde-passwordManagerHint"}) {
		t.Fatal("non-PNG target list reported PNG")
	}
	if hasPNGTarget(nil) {
		t.Fatal("empty target list reported PNG")
	}
}

func TestTrackerSensitiveIsNotEmittedOrReplayed(t *testing.T) {
	var tr tracker
	tr.observe("public", nil)

	// Klipper already has the password text while the X11 selection carries
	// the hint; the merged poll must still be dropped and remembered.
	tr.observeSensitive("secret-password", nil)
	if content, ok := tr.observe("secret-password", nil); ok {
		t.Fatalf("sensitive content replayed on the next poll as %+v", content)
	}
	tr.observeSensitive("secret-password", nil)

	// Copying the previously public value again after the secret is new.
	content, ok := tr.observe("public", nil)
	if !ok || content.Kind != KindText || content.Text != "public" {
		t.Fatalf("copy after secret = %+v, %v", content, ok)
	}
}

func TestTrackerSensitiveSuppressesFilesToo(t *testing.T) {
	dir := t.TempDir()
	file := tempFile(t, dir, "secret.txt")

	var tr tracker
	tr.observe("public", nil)
	tr.observeSensitive("secret.txt", []string{file})
	if content, ok := tr.observe("secret.txt", []string{file}); ok {
		t.Fatalf("sensitive files replayed as %+v", content)
	}
	other := tempFile(t, dir, "next.txt")
	content, ok := tr.observe("next.txt", []string{other})
	if !ok || content.Kind != KindFiles || !reflect.DeepEqual(content.Files, []string{other}) {
		t.Fatalf("files after sensitive = %+v, %v", content, ok)
	}
}
