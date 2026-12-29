// Package clip watches and writes the system clipboard for the Go client.
package clip

import (
	"bytes"
	"context"
	"log"
)

var debugLogging bool

// SetDebug enables verbose clipboard diagnostics via log.Printf.
func SetDebug(enabled bool) { debugLogging = enabled }

func debugf(format string, args ...any) {
	if debugLogging {
		log.Printf(format, args...)
	}
}

const maxImageBytes = 32 << 20

var pngSignature = []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}

// IsPNG reports whether data is a non-empty PNG within the clipboard image
// limit. The signature check is deliberately cheap: the app only stores bytes
// it did not decode itself, and a zero-length or truncated image must never
// become a history row.
func IsPNG(data []byte) bool {
	if len(data) <= len(pngSignature) || len(data) > maxImageBytes {
		return false
	}
	return bytes.Equal(data[:len(pngSignature)], pngSignature)
}

type Kind string

const (
	KindText  Kind = "text"
	KindFiles Kind = "files"
	KindImage Kind = "image"
)

// Content is one clipboard value.
type Content struct {
	Kind  Kind
	Text  string
	Files []string
	PNG   []byte
}

// Backend is the platform clipboard. Start reports changes until ctx ends.
// Implementations must deduplicate their own writes and must not emit the
// current clipboard as an initial event (the app records history on its own).
type Backend interface {
	Start(ctx context.Context) (<-chan Content, error)
	Write(ctx context.Context, c Content) error
}

// New, implemented in backend.go, returns the best backend for this session:
// Klipper over D-Bus for text (KDE Plasma, works in the background on
// Wayland), wl-paste for files, and xclip/arboard-style fallbacks elsewhere.
