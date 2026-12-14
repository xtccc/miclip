// Package store keeps the local clipboard history.
package store

import "time"

type Kind string

const (
	KindText  Kind = "text"
	KindFiles Kind = "files"
	KindImage Kind = "image"
)

// Entry is one clipboard record.
type Entry struct {
	ID      int64
	Kind    Kind
	Text    string
	Files   []string
	Blob    []byte // PNG for KindImage
	Preview string
	Source  string // "local" or "phone"
	Hash    [32]byte
	Created time.Time
}

// Store is the persistence contract used by the app and covered by tests.
// Implementations must be safe for concurrent use.
type Store interface {
	Add(e Entry) (int64, error)
	// List returns newest first. An empty query returns everything.
	List(query string, limit int) ([]Entry, error)
	Get(id int64) (Entry, error)
	Delete(id int64) error
	Clear() error
	Close() error
}
