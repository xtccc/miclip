package app

import (
	"context"
	"sync"
	"time"

	"github.com/xtccc/miclip/internal/lyra"
	"github.com/xtccc/miclip/internal/store"
)

// fakeService is the controller the view tests drive. It keeps everything in
// memory and records the calls the UI makes.
type fakeService struct {
	mu          sync.Mutex
	entries     []store.Entry
	paused      bool
	crossSubnet bool
	crossCIDRs  []string
	crossErr    error
	logged      bool
	status      lyra.Status

	copied  []int64
	deleted []int64
	cleared int

	copyErr   error
	deleteErr error
	clearErr  error

	loginCreds *lyra.Credentials
	loginErr   error
	loginFn    func(ctx context.Context, onQR func(string, []byte)) (*lyra.Credentials, error)
	imported   *lyra.Credentials
	importErr  error
	imports    int

	listeners []func(Event)
}

func (f *fakeService) Start(context.Context) error { return nil }

func (f *fakeService) Entries(query string) []store.Entry {
	f.mu.Lock()
	entries := append([]store.Entry(nil), f.entries...)
	f.mu.Unlock()
	return FilterEntries(entries, query)
}

func (f *fakeService) Copy(id int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.copyErr != nil {
		return f.copyErr
	}
	f.copied = append(f.copied, id)
	return nil
}

func (f *fakeService) Delete(id int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.deleteErr != nil {
		return f.deleteErr
	}
	f.deleted = append(f.deleted, id)
	for i, e := range f.entries {
		if e.ID == id {
			f.entries = append(f.entries[:i], f.entries[i+1:]...)
			break
		}
	}
	return nil
}

func (f *fakeService) Clear() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.clearErr != nil {
		return f.clearErr
	}
	f.cleared++
	f.entries = nil
	return nil
}

func (f *fakeService) TogglePause() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.paused = !f.paused
	return f.paused
}

func (f *fakeService) Paused() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.paused
}

func (f *fakeService) CrossSubnetDiscovery() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.crossSubnet
}

func (f *fakeService) crossSubnetCIDRsList() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.crossCIDRs...)
}

func (f *fakeService) CrossSubnetCIDRs() string {
	return joinCIDRs(f.crossSubnetCIDRsList())
}

func (f *fakeService) ApplyCrossSubnetConfig(enabled bool, input string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.crossErr != nil {
		return f.crossErr
	}
	cidrs, err := lyra.ParseCrossSubnetCIDRs(input)
	if err != nil {
		return err
	}
	f.crossSubnet = enabled
	f.crossCIDRs = cidrs
	return nil
}

func (f *fakeService) LoggedIn() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.logged
}

func (f *fakeService) Status() lyra.Status {
	f.mu.Lock()
	defer f.mu.Unlock()
	st := f.status
	st.Devices = append([]lyra.Device(nil), f.status.Devices...)
	return st
}

func (f *fakeService) Login(ctx context.Context, onQR func(string, []byte)) (*lyra.Credentials, error) {
	f.mu.Lock()
	fn, creds, err := f.loginFn, f.loginCreds, f.loginErr
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, onQR)
	}
	return creds, err
}

func (f *fakeService) ImportRust() (*lyra.Credentials, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.imports++
	return f.imported, f.importErr
}

func (f *fakeService) Subscribe(fn func(Event)) {
	if fn == nil {
		return
	}
	f.mu.Lock()
	f.listeners = append(f.listeners, fn)
	f.mu.Unlock()
}

func (f *fakeService) emit(ev Event) {
	f.mu.Lock()
	listeners := append([]func(Event){}, f.listeners...)
	f.mu.Unlock()
	for _, fn := range listeners {
		fn(ev)
	}
}

func (f *fakeService) copiedIDs() []int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]int64(nil), f.copied...)
}

func (f *fakeService) deletedIDs() []int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]int64(nil), f.deleted...)
}

func testEntry(id int64, text string, created time.Time) store.Entry {
	return store.Entry{
		ID:      id,
		Kind:    store.KindText,
		Text:    text,
		Preview: text,
		Source:  "local",
		Created: created,
	}
}

func testCredentials() *lyra.Credentials {
	return &lyra.Credentials{
		UserID:       "user-1",
		CUserID:      "c-user-1",
		SSecurity:    "security",
		ServiceToken: "token",
		DID:          "did",
		PrivateKey:   "key",
	}
}

func lyraStatusWithError(message string) lyra.Status {
	return lyra.Status{LastError: message}
}
