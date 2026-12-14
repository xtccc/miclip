package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xtccc/miclip/internal/clip"
	"github.com/xtccc/miclip/internal/lyra"
	"github.com/xtccc/miclip/internal/store"
)

type testClip struct {
	mu       sync.Mutex
	ch       chan clip.Content
	written  []clip.Content
	startErr error
	writeErr error
}

func newTestClip() *testClip {
	return &testClip{ch: make(chan clip.Content, 16)}
}

func (c *testClip) Start(ctx context.Context) (<-chan clip.Content, error) {
	if c.startErr != nil {
		return nil, c.startErr
	}
	return c.ch, nil
}

func (c *testClip) Write(ctx context.Context, content clip.Content) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.writeErr != nil {
		return c.writeErr
	}
	c.written = append(c.written, content)
	return nil
}

func (c *testClip) writes() []clip.Content {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]clip.Content(nil), c.written...)
}

type testSync struct {
	opts     lyra.Options
	started  chan struct{}
	once     sync.Once
	mu       sync.Mutex
	sent     []string
	shares   []testShareCall
	shareErr error
}

func newTestSync(opts lyra.Options) *testSync {
	return &testSync{opts: opts, started: make(chan struct{})}
}

func (s *testSync) Run(ctx context.Context) error {
	s.once.Do(func() { close(s.started) })
	if s.opts.OnStatus != nil {
		s.opts.OnStatus(lyra.Status{Devices: []lyra.Device{
			{ID: "device-1", Name: "Redmi K80", Connected: true},
		}})
	}
	<-ctx.Done()
	return ctx.Err()
}

func (s *testSync) SendText(ctx context.Context, text string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sent = append(s.sent, text)
	return nil
}

func (s *testSync) Devices() []lyra.Device { return nil }

func (s *testSync) sentTexts() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.sent...)
}

func failImport(string) (*lyra.Credentials, error) {
	return nil, errors.New("no mi-clip data")
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func startController(t *testing.T, opts Options) (*Controller, context.CancelFunc) {
	t.Helper()
	if opts.Dir == "" {
		opts.Dir = t.TempDir()
	}
	if opts.Store == nil {
		opts.Store = NewMemoryStore()
	}
	if opts.Clip == nil {
		opts.Clip = newTestClip()
	}
	if opts.Import == nil {
		opts.Import = failImport
	}
	c := NewController(opts)
	ctx, cancel := context.WithCancel(context.Background())
	if err := c.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		if err := c.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return c, cancel
}

func TestControllerRecordsLocalClipboard(t *testing.T) {
	cl := newTestClip()
	c, _ := startController(t, Options{Clip: cl})

	cl.ch <- clip.Content{Kind: clip.KindText, Text: "从本机复制"}
	waitFor(t, "first entry", func() bool { return len(c.Entries("")) == 1 })
	entry := c.Entries("")[0]
	if entry.Text != "从本机复制" || entry.Source != "local" || entry.Kind != store.KindText {
		t.Fatalf("entry = %+v", entry)
	}
	if entry.Preview == "" {
		t.Error("preview is empty")
	}

	// Repeating the newest entry is a duplicate, not a new row.
	cl.ch <- clip.Content{Kind: clip.KindText, Text: "从本机复制"}
	cl.ch <- clip.Content{Kind: clip.KindText, Text: "第二条"}
	waitFor(t, "two entries", func() bool { return len(c.Entries("")) == 2 })
	duplicates := 0
	for _, e := range c.Entries("") {
		if e.Text == "从本机复制" {
			duplicates++
		}
	}
	if duplicates != 1 {
		t.Errorf("duplicate text recorded %d times", duplicates)
	}
}

func TestControllerCopyWritesClipboard(t *testing.T) {
	mem := NewMemoryStore()
	id, err := mem.Add(store.Entry{Kind: store.KindText, Text: "复制我", Preview: "复制我", Created: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	cl := newTestClip()
	c, _ := startController(t, Options{Store: mem, Clip: cl})

	if err := c.Copy(id); err != nil {
		t.Fatal(err)
	}
	writes := cl.writes()
	if len(writes) != 1 || writes[0].Text != "复制我" || writes[0].Kind != clip.KindText {
		t.Fatalf("writes = %+v", writes)
	}
	if err := c.Copy(9999); !errors.Is(err, ErrNotFound) {
		t.Errorf("Copy of a missing id = %v, want ErrNotFound", err)
	}
}

func TestControllerDeleteAndClear(t *testing.T) {
	mem := NewMemoryStore()
	first, _ := mem.Add(store.Entry{Kind: store.KindText, Text: "一", Created: time.Now().Add(-time.Minute)})
	second, _ := mem.Add(store.Entry{Kind: store.KindText, Text: "二", Created: time.Now()})
	c, _ := startController(t, Options{Store: mem})

	if len(c.Entries("")) != 2 {
		t.Fatalf("started with %d entries", len(c.Entries("")))
	}
	snapshot := c.Entries("")
	if err := c.Delete(first); err != nil {
		t.Fatal(err)
	}
	if len(snapshot) != 2 {
		t.Errorf("a snapshot changed under Delete: %d entries", len(snapshot))
	}
	if _, err := mem.Get(first); err == nil {
		t.Error("deleted entry still in the store")
	}
	if entries := c.Entries(""); len(entries) != 1 || entries[0].ID != second {
		t.Fatalf("after delete = %+v", entries)
	}
	if err := c.Clear(); err != nil {
		t.Fatal(err)
	}
	if entries, _ := mem.List("", 0); len(entries) != 0 {
		t.Errorf("store kept %d entries after Clear", len(entries))
	}
	if entries := c.Entries(""); len(entries) != 0 {
		t.Errorf("memory kept %d entries after Clear", len(entries))
	}
}

func TestControllerFallsBackToMemoryStore(t *testing.T) {
	cl := newTestClip()
	c := NewController(Options{
		Dir:    t.TempDir(),
		Clip:   cl,
		Import: failImport,
		OpenStore: func(string) (store.Store, error) {
			return nil, errors.New("bbolt unavailable")
		},
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer func() { cancel(); _ = c.Close() }()
	err := c.Start(ctx)
	if err == nil || !strings.Contains(err.Error(), "历史存储不可用") {
		t.Fatalf("Start = %v, want a store error", err)
	}
	cl.ch <- clip.Content{Kind: clip.KindText, Text: "内存里也要有"}
	waitFor(t, "entry in the fallback store", func() bool { return len(c.Entries("")) == 1 })
	if c.Status().LastError == "" {
		t.Error("Status.LastError is empty after the fallback")
	}
}

func TestControllerPersistsToStore(t *testing.T) {
	dir := t.TempDir()
	cl := newTestClip()
	c := NewController(Options{Dir: dir, Clip: cl, Import: failImport})
	ctx, cancel := context.WithCancel(context.Background())
	if err := c.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	cl.ch <- clip.Content{Kind: clip.KindText, Text: "重启后还在"}
	waitFor(t, "entry", func() bool { return len(c.Entries("")) == 1 })
	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	cancel()

	st, err := store.Open(dir)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer st.Close()
	entries, err := st.List("重启", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Text != "重启后还在" {
		t.Fatalf("stored entries = %+v", entries)
	}
}

func TestControllerLoginSavesCredentialsAndStartsSync(t *testing.T) {
	dir := t.TempDir()
	cl := newTestClip()
	var syncMu sync.Mutex
	var made *testSync
	c, _ := startController(t, Options{
		Dir:  dir,
		Clip: cl,
		Login: func(ctx context.Context, dir string, onQR func(string, []byte)) (*lyra.Credentials, error) {
			if onQR != nil {
				onQR("https://example.test/login", []byte{1, 2, 3})
			}
			return testCredentials(), nil
		},
		NewSync: func(opts lyra.Options) Sync {
			s := newTestSync(opts)
			syncMu.Lock()
			made = s
			syncMu.Unlock()
			return s
		},
	})

	creds, err := c.Login(context.Background(), func(string, []byte) {})
	if err != nil || creds == nil {
		t.Fatalf("Login = %+v, %v", creds, err)
	}
	if !c.LoggedIn() {
		t.Error("not logged in after Login")
	}
	if _, err := os.Stat(lyra.CredentialsPath(dir)); err != nil {
		t.Errorf("credentials not saved: %v", err)
	}
	waitFor(t, "sync client", func() bool {
		syncMu.Lock()
		defer syncMu.Unlock()
		return made != nil
	})
	syncMu.Lock()
	s := made
	syncMu.Unlock()
	select {
	case <-s.started:
	case <-time.After(3 * time.Second):
		t.Fatal("sync did not start")
	}
	waitFor(t, "connected device", func() bool { return len(c.Status().Devices) == 1 })

	cl.ch <- clip.Content{Kind: clip.KindText, Text: "发到手机"}
	waitFor(t, "SendText", func() bool {
		for _, text := range s.sentTexts() {
			if text == "发到手机" {
				return true
			}
		}
		return false
	})
}

func TestControllerImportRust(t *testing.T) {
	dir := t.TempDir()
	c := NewController(Options{
		Dir:  dir,
		Clip: newTestClip(),
		Import: func(string) (*lyra.Credentials, error) {
			return testCredentials(), nil
		},
		NewSync: func(opts lyra.Options) Sync { return newTestSync(opts) },
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer func() { cancel(); _ = c.Close() }()
	if err := c.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if !c.LoggedIn() {
		t.Fatal("Start did not import the existing mi-clip login")
	}
	if _, err := os.Stat(lyra.CredentialsPath(dir)); err != nil {
		t.Errorf("imported credentials not saved: %v", err)
	}
	creds, err := c.ImportRust()
	if err != nil || creds == nil {
		t.Fatalf("ImportRust = %+v, %v", creds, err)
	}
}

func TestControllerPassesEndpointCachePathToSync(t *testing.T) {
	dir := t.TempDir()
	got := make(chan lyra.Options, 1)
	c := NewController(Options{
		Dir:  dir,
		Clip: newTestClip(),
		Import: func(string) (*lyra.Credentials, error) {
			return testCredentials(), nil
		},
		NewSync: func(opts lyra.Options) Sync {
			select {
			case got <- opts:
			default:
			}
			return newTestSync(opts)
		},
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer func() { cancel(); _ = c.Close() }()
	if err := c.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	var opts lyra.Options
	select {
	case opts = <-got:
	case <-time.After(3 * time.Second):
		t.Fatal("sync was not started")
	}
	want := filepath.Join(dir, "last-endpoints.json")
	if opts.EndpointCachePath != want {
		t.Fatalf("EndpointCachePath = %q, want %q", opts.EndpointCachePath, want)
	}
	if opts.EndpointCachePath != lyra.EndpointCachePath(dir) {
		t.Fatalf("EndpointCachePath = %q, want lyra.EndpointCachePath(%q)", opts.EndpointCachePath, dir)
	}
}
