package main

import (
	"archive/zip"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestPrepareSharePathsZipsFolders(t *testing.T) {
	root := t.TempDir()
	folder := filepath.Join(root, "相册")
	if err := os.MkdirAll(filepath.Join(folder, "sub", "empty"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, "a.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, "sub", "b.bin"), []byte{1, 2, 3}, 0o644); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(root, "note.txt")
	if err := os.WriteFile(file, []byte("note"), 0o644); err != nil {
		t.Fatal(err)
	}

	prepared, cleanup, err := prepareSharePaths([]string{folder, file})
	if err != nil {
		t.Fatalf("prepareSharePaths: %v", err)
	}
	defer cleanup()
	if len(prepared) != 2 {
		t.Fatalf("got %d paths, want 2", len(prepared))
	}
	if prepared[1] != file {
		t.Fatalf("regular file changed to %q", prepared[1])
	}
	zipPath := prepared[0]
	if filepath.Base(zipPath) != "相册.zip" {
		t.Fatalf("zip name = %q, want 相册.zip", filepath.Base(zipPath))
	}
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		t.Fatalf("open zip: %v", err)
	}
	defer zr.Close()
	want := map[string]string{
		"相册/a.txt":     "hello",
		"相册/sub/b.bin": string([]byte{1, 2, 3}),
	}
	seenDir := false
	for _, f := range zr.File {
		if f.Name == "相册/sub/empty/" || f.Name == "相册/" || f.Name == "相册/sub/" {
			seenDir = true
			continue
		}
		wantBody, ok := want[f.Name]
		if !ok {
			t.Fatalf("unexpected zip entry %q", f.Name)
		}
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("open entry %s: %v", f.Name, err)
		}
		body, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatalf("read entry %s: %v", f.Name, err)
		}
		if string(body) != wantBody {
			t.Fatalf("entry %s = %q, want %q", f.Name, body, wantBody)
		}
		delete(want, f.Name)
	}
	if len(want) != 0 {
		t.Fatalf("missing entries: %v", want)
	}
	if !seenDir {
		t.Fatal("empty directories were not stored")
	}

	cleanup()
	if _, err := os.Stat(zipPath); !os.IsNotExist(err) {
		t.Fatalf("cleanup left zip behind: %v", err)
	}
	if _, err := os.Stat(folder); err != nil {
		t.Fatalf("source folder removed: %v", err)
	}

	// Why: the zip's base name is what the phone receives; nested folders
	// stay under their own folder in the archive.
	prepared2, cleanup2, err := prepareSharePaths([]string{folder})
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(prepared2[0]) != "相册.zip" {
		t.Fatalf("zip name = %q", filepath.Base(prepared2[0]))
	}
	cleanup2()
}

func TestPrepareSharePathsErrorsCleanup(t *testing.T) {
	root := t.TempDir()
	folder := filepath.Join(root, "dir")
	if err := os.MkdirAll(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, "a"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	prepared, cleanup, err := prepareSharePaths([]string{folder, filepath.Join(root, "missing")})
	if err == nil {
		cleanup()
		t.Fatalf("missing path accepted: %v", prepared)
	}
	if cleanup != nil {
		t.Fatal("cleanup returned with error")
	}
}
