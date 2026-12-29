package main

import (
	"archive/zip"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// prepareSharePaths turns directories among paths into temporary zip
// archives so Mi Share can send them as ordinary files. The returned cleanup
// removes the temporary archives and must be called once sending is done.
func prepareSharePaths(paths []string) ([]string, func(), error) {
	out := make([]string, 0, len(paths))
	var tempDirs []string
	cleanup := func() {
		for _, dir := range tempDirs {
			_ = os.RemoveAll(dir)
		}
	}
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			cleanup()
			return nil, nil, fmt.Errorf("无法读取 %s: %w", path, err)
		}
		if !info.IsDir() {
			out = append(out, path)
			continue
		}
		dir, zipPath, err := zipFolder(path)
		if err != nil {
			cleanup()
			return nil, nil, err
		}
		tempDirs = append(tempDirs, dir)
		out = append(out, zipPath)
	}
	return out, cleanup, nil
}

// zipFolder writes dir into a temporary directory as <name>.zip, preserving
// the folder itself as the archive's top-level directory.
func zipFolder(dir string) (tempDir, zipPath string, err error) {
	cleaned := filepath.Clean(dir)
	base := filepath.Base(cleaned)
	if base == "" || base == "." || base == string(filepath.Separator) ||
		strings.ContainsAny(base, `/\:`) {
		base = "folder"
	}
	tempDir, err = os.MkdirTemp("", "miclip-share-*")
	if err != nil {
		return "", "", fmt.Errorf("无法创建临时目录: %w", err)
	}
	defer func() {
		if err != nil {
			_ = os.RemoveAll(tempDir)
		}
	}()
	zipPath = filepath.Join(tempDir, base+".zip")
	f, err := os.Create(zipPath)
	if err != nil {
		return "", "", fmt.Errorf("无法创建压缩包: %w", err)
	}
	zw := zip.NewWriter(f)
	parent := filepath.Dir(cleaned)
	walkErr := filepath.WalkDir(cleaned, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		// Skip symlinks and other special files so zipping cannot recurse
		// outside the selected folder or block on devices.
		if !entry.Type().IsRegular() && !entry.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(parent, path)
		if err != nil {
			return err
		}
		name := filepath.ToSlash(rel)
		info, err := entry.Info()
		if err != nil {
			return err
		}
		header, err := zip.FileInfoHeader(info)
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if !strings.HasSuffix(name, "/") {
				name += "/"
			}
			header.Name = name
			header.Method = zip.Store
			_, err = zw.CreateHeader(header)
			return err
		}
		header.Name = name
		header.Method = zip.Deflate
		w, err := zw.CreateHeader(header)
		if err != nil {
			return err
		}
		src, err := os.Open(path)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(w, src)
		closeErr := src.Close()
		if copyErr != nil {
			return copyErr
		}
		return closeErr
	})
	if walkErr != nil {
		_ = zw.Close()
		_ = f.Close()
		return "", "", fmt.Errorf("打包文件夹 %s 失败: %w", base, walkErr)
	}
	if err := zw.Close(); err != nil {
		_ = f.Close()
		return "", "", fmt.Errorf("写入压缩包失败: %w", err)
	}
	if err := f.Close(); err != nil {
		return "", "", fmt.Errorf("写入压缩包失败: %w", err)
	}
	return tempDir, zipPath, nil
}
