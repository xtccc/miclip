package app

import (
	"context"

	"github.com/xtccc/miclip/internal/lyra"
	"github.com/xtccc/miclip/internal/store"
)

// Event is a change the controller reports to the UI, on whatever goroutine
// made it. Apps post events to the main thread before touching signals.
type Event struct {
	Kind   EventKind
	Text   string
	Source string
}

type EventKind uint8

const (
	// EventRefresh means entries or status changed: reload the view.
	EventRefresh EventKind = iota
	// EventIncomingText means the phone copied text, which is now in the
	// local clipboard too. The UI may notify the user.
	EventIncomingText
	// EventIncomingFiles means native Mi Share received files from the
	// phone. They are saved on disk and recorded in history; Text holds a
	// short file-name summary. The UI may notify the user.
	EventIncomingFiles
)

// Service is what the views need from the controller. Tests replace it with
// a fake; Controller implements it.
type Service interface {
	Start(ctx context.Context) error
	Entries(query string) []store.Entry
	Copy(id int64) error
	Delete(id int64) error
	Clear() error
	TogglePause() bool
	Paused() bool
	CrossSubnetDiscovery() bool
	CrossSubnetCIDRs() string
	ApplyCrossSubnetConfig(enabled bool, cidrs string) error
	LoggedIn() bool
	Status() lyra.Status
	Login(ctx context.Context, onQR func(loginURL string, png []byte)) (*lyra.Credentials, error)
	ImportRust() (*lyra.Credentials, error)
	Subscribe(fn func(Event))
}

// Sync is the part of lyra.Client the controller uses, so tests can stand in
// for the protocol.
type Sync interface {
	Run(ctx context.Context) error
	SendText(ctx context.Context, text string) error
	Devices() []lyra.Device
}
