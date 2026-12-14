// Package clip watches and writes the system clipboard for the Go client.
package clip

import "context"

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
