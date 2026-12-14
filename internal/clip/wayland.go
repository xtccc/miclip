//go:build linux

package clip

import (
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// parseURIList converts the contents of a text/uri-list clipboard into local
// files. Per RFC 2483, comment lines and the GNOME "copy"/"cut" header are
// ignored; anything that is not an existing regular file is dropped.
func parseURIList(data []byte) []string {
	var files []string
	for _, raw := range strings.Split(string(data), "\n") {
		line := stripLine(raw)
		if line == "" || isURIListMetadata(line) {
			continue
		}
		if path, ok := localFileURI(line); ok {
			files = append(files, path)
		}
	}
	return cleanFiles(files)
}

// filesFromText treats a whole plain-text clipboard as a file list when every
// non-comment line is a local file:// URI (or an absolute path, as some file
// managers put on the clipboard). A single ordinary line makes it text.
func filesFromText(text string) []string {
	var files []string
	for _, raw := range strings.Split(text, "\n") {
		line := stripLine(raw)
		if line == "" || isURIListMetadata(line) {
			continue
		}
		switch {
		case strings.HasPrefix(strings.ToLower(line), "file://"):
			path, ok := localFileURI(line)
			if !ok {
				return nil
			}
			files = append(files, path)
		case filepath.IsAbs(line):
			if !existingFile(line) {
				return nil
			}
			files = append(files, filepath.Clean(line))
		default:
			return nil
		}
	}
	return cleanFiles(files)
}

func stripLine(line string) string {
	return strings.TrimSpace(strings.TrimSuffix(line, "\r"))
}

// isURIListMetadata reports comments and the GNOME copied/cut preamble line.
func isURIListMetadata(line string) bool {
	return strings.HasPrefix(line, "#") || line == "copy" || line == "cut"
}

// localFileURI decodes one file:// URI pointing at an existing local file.
func localFileURI(line string) (string, bool) {
	parsed, err := url.Parse(line)
	if err != nil || !strings.EqualFold(parsed.Scheme, "file") {
		return "", false
	}
	if parsed.Host != "" && !strings.EqualFold(parsed.Host, "localhost") {
		return "", false
	}
	path := parsed.Path
	if path == "" || !filepath.IsAbs(path) {
		return "", false
	}
	path = filepath.Clean(path)
	if !existingFile(path) {
		return "", false
	}
	return path, true
}

func existingFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

// cleanFiles sorts, deduplicates and bounds a file list.
func cleanFiles(files []string) []string {
	if len(files) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(files))
	out := make([]string, 0, len(files))
	for _, file := range files {
		if file == "" {
			continue
		}
		if _, ok := seen[file]; ok {
			continue
		}
		seen[file] = struct{}{}
		out = append(out, file)
	}
	sort.Strings(out)
	if len(out) > maxFiles {
		out = out[:maxFiles]
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// formatURIList renders paths as a CRLF-separated text/uri-list.
func formatURIList(files []string) string {
	var b strings.Builder
	for _, file := range files {
		if file == "" {
			continue
		}
		path := file
		if strings.HasPrefix(strings.ToLower(file), "file://") {
			decoded, ok := localFileURI(file)
			if !ok {
				continue
			}
			path = decoded
		}
		absolute, err := filepath.Abs(path)
		if err != nil {
			continue
		}
		b.WriteString(fileURI(absolute))
		b.WriteString("\r\n")
	}
	return b.String()
}

func fileURI(path string) string {
	return (&url.URL{Scheme: "file", Path: path}).String()
}
