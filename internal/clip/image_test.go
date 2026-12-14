//go:build linux

package clip

import (
	"bytes"
	"context"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func makeTestPNG(t *testing.T, c color.RGBA) []byte {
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

func TestIsPNG(t *testing.T) {
	valid := makeTestPNG(t, color.RGBA{255, 0, 0, 255})
	if !IsPNG(valid) {
		t.Fatal("valid PNG rejected")
	}
	for _, bad := range [][]byte{
		nil,
		{},
		[]byte("not a png"),
		pngSignature,
		append([]byte("xxxx"), valid[4:]...),
	} {
		if IsPNG(bad) {
			t.Errorf("IsPNG(%q) = true, want false", bad)
		}
	}
	oversized := make([]byte, maxImageBytes+1)
	copy(oversized, pngSignature)
	if IsPNG(oversized) {
		t.Fatal("PNG over the 32 MiB limit accepted")
	}
}

func TestImageHelpersPreferWaylandThenX11(t *testing.T) {
	both := imageHelpers(true, true)
	if len(both) != 2 {
		t.Fatalf("imageHelpers(true, true) = %d helpers, want 2", len(both))
	}
	if both[0].source != imageSourceWayland || both[1].source != imageSourceX11 {
		t.Fatalf("helper order = %v, %v; want Wayland then X11", both[0].source, both[1].source)
	}
	wantWayland := imageHelper{
		source: imageSourceWayland,
		list:   imageCommand{"wl-paste", []string{"--list-types"}},
		read:   imageCommand{"wl-paste", []string{"--type", "image/png"}},
		write:  imageCommand{"wl-copy", []string{"--type", "image/png"}},
	}
	wantX11 := imageHelper{
		source: imageSourceX11,
		list:   imageCommand{"xclip", []string{"-selection", "clipboard", "-t", "TARGETS", "-o"}},
		read:   imageCommand{"xclip", []string{"-selection", "clipboard", "-t", "image/png", "-o"}},
		write:  imageCommand{"xclip", []string{"-selection", "clipboard", "-t", "image/png", "-i"}},
	}
	if !reflect.DeepEqual(both[0], wantWayland) {
		t.Fatalf("Wayland helper = %+v, want %+v", both[0], wantWayland)
	}
	if !reflect.DeepEqual(both[1], wantX11) {
		t.Fatalf("X11 helper = %+v, want %+v", both[1], wantX11)
	}

	if got := imageHelpers(false, true); len(got) != 1 || got[0].source != imageSourceX11 {
		t.Fatalf("imageHelpers(false, true) = %+v, want X11 only", got)
	}
	if got := imageHelpers(true, false); len(got) != 1 || got[0].source != imageSourceWayland {
		t.Fatalf("imageHelpers(true, false) = %+v, want Wayland only", got)
	}
	if got := imageHelpers(false, false); len(got) != 0 {
		t.Fatalf("imageHelpers(false, false) = %+v, want none", got)
	}
}

func TestRuntimeImageHelpersFollowDisplayEnvironment(t *testing.T) {
	t.Setenv("WAYLAND_DISPLAY", "")
	t.Setenv("DISPLAY", "")
	if got := runtimeImageHelpers(); len(got) != 0 {
		t.Fatalf("runtimeImageHelpers without display = %+v", got)
	}
	t.Setenv("WAYLAND_DISPLAY", "wayland-1")
	if got := runtimeImageHelpers(); len(got) != 1 || got[0].source != imageSourceWayland {
		t.Fatalf("runtimeImageHelpers Wayland only = %+v", got)
	}
	t.Setenv("DISPLAY", ":0")
	got := runtimeImageHelpers()
	if len(got) != 2 || got[0].source != imageSourceWayland || got[1].source != imageSourceX11 {
		t.Fatalf("runtimeImageHelpers both = %+v", got)
	}
	t.Setenv("WAYLAND_DISPLAY", "")
	got = runtimeImageHelpers()
	if len(got) != 1 || got[0].source != imageSourceX11 {
		t.Fatalf("runtimeImageHelpers X11 only = %+v", got)
	}
}

func TestReadAndWriteImageWithoutDisplay(t *testing.T) {
	t.Setenv("WAYLAND_DISPLAY", "")
	t.Setenv("DISPLAY", "")
	if got := readImage(context.Background(), nil, false); got != nil {
		t.Fatalf("readImage without display = %v, want nil", got)
	}
	if err := writeImage(context.Background(), makeTestPNG(t, color.RGBA{0, 255, 0, 255})); err == nil {
		t.Fatal("writeImage without display returned nil error")
	}
}

// writeFakeHelper creates an executable shell script with the given body.
func writeFakeHelper(t *testing.T, dir, name, body string) {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatalf("write fake %s: %v", name, err)
	}
}

func TestReadImageUsesWaylandPNG(t *testing.T) {
	bin := t.TempDir()
	fixture := makeTestPNG(t, color.RGBA{10, 20, 30, 255})
	fixturePath := filepath.Join(bin, "fixture.png")
	if err := os.WriteFile(fixturePath, fixture, 0o600); err != nil {
		t.Fatal(err)
	}
	writeFakeHelper(t, bin, "wl-paste", `
if [ "$1" = "--list-types" ]; then
  printf 'text/plain\nimage/png\n'
  exit 0
fi
if [ "$1" = "--type" ] && [ "$2" = "image/png" ]; then
  cat "$CLIP_TEST_PNG"
  exit 0
fi
exit 1
`)
	writeFakeHelper(t, bin, "xclip", `exit 1`)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("WAYLAND_DISPLAY", "wayland-1")
	t.Setenv("DISPLAY", "")
	t.Setenv("CLIP_TEST_PNG", fixturePath)

	got := readImage(context.Background(), nil, false)
	if !bytes.Equal(got, fixture) {
		t.Fatalf("readImage returned %d bytes, want the fixture PNG (%d bytes)", len(got), len(fixture))
	}
}

func TestReadImageFallsBackToX11AndRejectsInvalidPNG(t *testing.T) {
	bin := t.TempDir()
	fixture := makeTestPNG(t, color.RGBA{40, 50, 60, 255})
	fixturePath := filepath.Join(bin, "fixture.png")
	if err := os.WriteFile(fixturePath, fixture, 0o600); err != nil {
		t.Fatal(err)
	}
	// Wayland advertises PNG but fails to deliver valid bytes.
	writeFakeHelper(t, bin, "wl-paste", `
if [ "$1" = "--list-types" ]; then
  printf 'image/png\n'
  exit 0
fi
printf 'not-a-png'
exit 0
`)
	writeFakeHelper(t, bin, "xclip", `
case "$*" in
  *TARGETS*) printf 'TARGETS\nimage/png\n'; exit 0 ;;
  *image/png*) cat "$CLIP_TEST_PNG"; exit 0 ;;
esac
exit 1
`)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("WAYLAND_DISPLAY", "wayland-1")
	t.Setenv("DISPLAY", ":0")
	t.Setenv("CLIP_TEST_PNG", fixturePath)

	got := readImage(context.Background(), nil, false)
	if !bytes.Equal(got, fixture) {
		t.Fatalf("readImage fallback = %d bytes, want fixture PNG (%d bytes)", len(got), len(fixture))
	}
}

func TestTrackerEmitsNewImageAndDeduplicates(t *testing.T) {
	first := makeTestPNG(t, color.RGBA{255, 0, 0, 255})
	second := makeTestPNG(t, color.RGBA{0, 0, 255, 255})

	var tr tracker
	tr.observe("", nil)

	content, ok := tr.observeImage(first)
	if !ok || content.Kind != KindImage || !bytes.Equal(content.PNG, first) {
		t.Fatalf("first image = %+v, %v", content, ok)
	}
	if content, ok := tr.observeImage(first); ok {
		t.Fatalf("same image emitted twice: %+v", content)
	}
	content, ok = tr.observeImage(second)
	if !ok || content.Kind != KindImage || !bytes.Equal(content.PNG, second) {
		t.Fatalf("second image = %+v, %v", content, ok)
	}
}

func TestTrackerSuppressesOwnImageWrite(t *testing.T) {
	written := makeTestPNG(t, color.RGBA{1, 2, 3, 255})
	other := makeTestPNG(t, color.RGBA{9, 8, 7, 255})

	t.Run("pending echo", func(t *testing.T) {
		var tr tracker
		tr.observe("before", nil)
		tr.noteWrite(Content{Kind: KindImage, PNG: written})
		tr.finishWrite(true)
		if content, ok := tr.observeImage(written); ok {
			t.Fatalf("own image write echoed as %+v", content)
		}
		if content, ok := tr.observeImage(written); ok {
			t.Fatalf("repeated own image echo as %+v", content)
		}
		content, ok := tr.observeImage(other)
		if !ok || content.Kind != KindImage || !bytes.Equal(content.PNG, other) {
			t.Fatalf("new image after own write = %+v, %v", content, ok)
		}
	})

	t.Run("text/files poll before image poll", func(t *testing.T) {
		var tr tracker
		tr.observe("before", nil)
		tr.noteWrite(Content{Kind: KindImage, PNG: written})
		tr.finishWrite(true)
		// The poll loop always runs the text/files merge first, which drops
		// the pending record; the image baseline must still suppress the echo.
		if content, ok := tr.observe("", nil); ok {
			t.Fatalf("text/files poll emitted %+v", content)
		}
		if content, ok := tr.observeImage(written); ok {
			t.Fatalf("own image write echoed after text poll as %+v", content)
		}
		content, ok := tr.observeImage(other)
		if !ok || !bytes.Equal(content.PNG, other) {
			t.Fatalf("new image after own write = %+v, %v", content, ok)
		}
	})

	t.Run("failed write rebaselines", func(t *testing.T) {
		var tr tracker
		tr.observe("before", nil)
		tr.noteWrite(Content{Kind: KindImage, PNG: written})
		tr.finishWrite(false)
		result := tr.observePoll("", nil)
		if result.changed || !result.baselineOnly || !result.probeImage {
			t.Fatalf("poll after failed write = %+v, want baseline-only image probe", result)
		}
		tr.noteImage(written)
		if content, ok := tr.observeImage(written); ok {
			t.Fatalf("pre-existing image emitted after failed write: %+v", content)
		}
		content, ok := tr.observeImage(other)
		if !ok || !bytes.Equal(content.PNG, other) {
			t.Fatalf("new image after failed write = %+v, %v", content, ok)
		}
	})
}

func TestTrackerImageAfterTextIsReportedAgain(t *testing.T) {
	img := makeTestPNG(t, color.RGBA{4, 5, 6, 255})

	var tr tracker
	tr.observe("", nil)
	if content, ok := tr.observeImage(img); !ok || !bytes.Equal(content.PNG, img) {
		t.Fatalf("first image = %+v, %v", content, ok)
	}
	if content, ok := tr.observe("typed later", nil); !ok || content.Kind != KindText {
		t.Fatalf("text between images = %+v, %v", content, ok)
	}
	// Copying the same image again after text is a new copy, not a repeat.
	content, ok := tr.observeImage(img)
	if !ok || content.Kind != KindImage || !bytes.Equal(content.PNG, img) {
		t.Fatalf("image after text = %+v, %v", content, ok)
	}
}

func TestTrackerStaleTextDoesNotClearImageBaseline(t *testing.T) {
	img := makeTestPNG(t, color.RGBA{8, 9, 10, 255})

	var tr tracker
	tr.observe("old text", nil)
	if content, ok := tr.observeImage(img); !ok || !bytes.Equal(content.PNG, img) {
		t.Fatalf("first image = %+v, %v", content, ok)
	}
	// Klipper may keep reporting the previous text unchanged while the
	// clipboard holds the image; that must not make the same image new again.
	if content, ok := tr.observe("old text", nil); ok {
		t.Fatalf("stale text emitted %+v", content)
	}
	if content, ok := tr.observeImage(img); ok {
		t.Fatalf("same image emitted again alongside stale text: %+v", content)
	}
}

func TestTrackerIgnoresInvalidImages(t *testing.T) {
	valid := makeTestPNG(t, color.RGBA{7, 7, 7, 255})
	var tr tracker
	tr.observe("", nil)
	for _, bad := range [][]byte{nil, {}, []byte("not a png"), pngSignature} {
		if content, ok := tr.observeImage(bad); ok {
			t.Fatalf("invalid image emitted as %+v", content)
		}
	}
	content, ok := tr.observeImage(valid)
	if !ok || content.Kind != KindImage || !bytes.Equal(content.PNG, valid) {
		t.Fatalf("valid image after invalid ones = %+v, %v", content, ok)
	}
}

func TestObservePollPriorityAndImageProbe(t *testing.T) {
	dir := t.TempDir()
	file := tempFile(t, dir, "a.txt")

	var tr tracker
	baseline := tr.observePoll("", nil)
	if baseline.changed || !baseline.baselineOnly || !baseline.probeImage {
		t.Fatalf("baseline = %+v, want baseline-only image probe", baseline)
	}

	freshText := tr.observePoll("fresh text", nil)
	if !freshText.changed || freshText.content.Kind != KindText || freshText.probeImage {
		t.Fatalf("fresh text = %+v, want text win without image probe", freshText)
	}
	unchangedText := tr.observePoll("fresh text", nil)
	if unchangedText.changed || !unchangedText.probeImage {
		t.Fatalf("unchanged text = %+v, want image probe", unchangedText)
	}

	freshFiles := tr.observePoll("a.txt", []string{file})
	if !freshFiles.changed || freshFiles.content.Kind != KindFiles || freshFiles.probeImage {
		t.Fatalf("fresh files = %+v, want files win without image probe", freshFiles)
	}
	unchangedFiles := tr.observePoll("a.txt", []string{file})
	if unchangedFiles.changed || !unchangedFiles.probeImage {
		t.Fatalf("unchanged files = %+v, want image probe", unchangedFiles)
	}
}
