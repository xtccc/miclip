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
	opts         lyra.Options
	started      chan struct{}
	once         sync.Once
	mu           sync.Mutex
	sent         []string
	files        [][]string
	images       [][]byte
	offerErr     error
	shares       []testShareCall
	shareErr     error
	crossEnabled bool
	crossCIDRs   []string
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

func (s *testSync) SetCrossSubnetDiscovery(enabled bool, cidrs []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.crossEnabled = enabled
	s.crossCIDRs = append([]string(nil), cidrs...)
	return nil
}

func (s *testSync) crossSettings() (bool, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.crossEnabled, append([]string(nil), s.crossCIDRs...)
}

func (s *testSync) OfferClipboardFiles(ctx context.Context, paths []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.offerErr != nil {
		return s.offerErr
	}
	s.files = append(s.files, append([]string(nil), paths...))
	return nil
}

func (s *testSync) OfferClipboardImage(ctx context.Context, png []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.offerErr != nil {
		return s.offerErr
	}
	s.images = append(s.images, append([]byte(nil), png...))
	return nil
}

func (s *testSync) sentTexts() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.sent...)
}

func (s *testSync) offeredFiles() [][]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([][]string, len(s.files))
	for i := range s.files {
		out[i] = append([]string(nil), s.files[i]...)
	}
	return out
}

func (s *testSync) offeredImages() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([][]byte, len(s.images))
	for i := range s.images {
		out[i] = append([]byte(nil), s.images[i]...)
	}
	return out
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

func TestControllerOffersLocalFilesAndImages(t *testing.T) {
	var syncMu sync.Mutex
	var made *testSync
	cl := newTestClip()
	c, _ := startController(t, Options{
		Clip: cl,
		Login: func(ctx context.Context, dir string, onQR func(string, []byte)) (*lyra.Credentials, error) {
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
	if _, err := c.Login(context.Background(), func(string, []byte) {}); err != nil {
		t.Fatalf("Login: %v", err)
	}
	waitFor(t, "sync client", func() bool {
		syncMu.Lock()
		defer syncMu.Unlock()
		return made != nil
	})
	syncMu.Lock()
	s := made
	syncMu.Unlock()
	waitFor(t, "connected device", func() bool { return len(c.Status().Devices) == 1 })

	dir := t.TempDir()
	first := filepath.Join(dir, "a.pdf")
	second := filepath.Join(dir, "b.txt")
	if err := os.WriteFile(first, []byte("pdf"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(second, []byte("txt"), 0o600); err != nil {
		t.Fatal(err)
	}
	cl.ch <- clip.Content{Kind: clip.KindFiles, Files: []string{first, second}}
	waitFor(t, "file offer", func() bool { return len(s.offeredFiles()) == 1 })
	files := s.offeredFiles()[0]
	if len(files) != 2 || files[0] != first || files[1] != second {
		t.Fatalf("offered files = %v", files)
	}
	waitFor(t, "file history entry", func() bool { return len(c.Entries("")) == 1 })
	if entry := c.Entries("")[0]; entry.Kind != store.KindFiles || len(entry.Files) != 2 {
		t.Fatalf("file entry = %+v", entry)
	}

	png := append([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, []byte("image-body")...)
	cl.ch <- clip.Content{Kind: clip.KindImage, PNG: png}
	waitFor(t, "image offer", func() bool { return len(s.offeredImages()) == 1 })
	if got := s.offeredImages()[0]; string(got) != string(png) {
		t.Fatalf("offered image differs: %d bytes", len(got))
	}
	waitFor(t, "image history entry", func() bool { return len(c.Entries("")) == 2 })

	// Text still follows the old inline SendText path and never offers a file.
	cl.ch <- clip.Content{Kind: clip.KindText, Text: "仍然走文本"}
	waitFor(t, "SendText", func() bool { return len(s.sentTexts()) == 1 })
	if len(s.offeredFiles()) != 1 || len(s.offeredImages()) != 1 {
		t.Fatalf("text content published a file/image offer")
	}
}

func TestControllerDoesNotEchoPhoneContentBackAsOffer(t *testing.T) {
	var syncMu sync.Mutex
	var made *testSync
	cl := newTestClip()
	c, _ := startController(t, Options{
		Clip: cl,
		Login: func(ctx context.Context, dir string, onQR func(string, []byte)) (*lyra.Credentials, error) {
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
	if _, err := c.Login(context.Background(), func(string, []byte) {}); err != nil {
		t.Fatalf("Login: %v", err)
	}
	waitFor(t, "sync client", func() bool {
		syncMu.Lock()
		defer syncMu.Unlock()
		return made != nil
	})
	syncMu.Lock()
	s := made
	syncMu.Unlock()
	waitFor(t, "connected device", func() bool { return len(c.Status().Devices) == 1 })

	dir := t.TempDir()
	path := filepath.Join(dir, "from-phone.bin")
	if err := os.WriteFile(path, []byte("phone"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The phone sends a file clipboard; the controller writes it locally and
	// records it as a phone row.
	opts := s.opts
	if opts.OnFiles == nil {
		t.Fatal("OnFiles callback missing")
	}
	opts.OnFiles([]string{path})
	waitFor(t, "phone file entry", func() bool {
		entries := c.Entries("")
		return len(entries) == 1 && entries[0].Source == "phone"
	})
	waitFor(t, "clipboard write", func() bool { return len(cl.writes()) >= 1 })
	if len(s.offeredFiles()) != 0 {
		t.Fatalf("phone-origin file was offered back: %v", s.offeredFiles())
	}
	// Simulate the local watcher reporting the same phone-written content.
	cl.ch <- clip.Content{Kind: clip.KindFiles, Files: []string{path}}
	time.Sleep(100 * time.Millisecond)
	if len(s.offeredFiles()) != 0 {
		t.Fatalf("phone loopback emitted an offer: %v", s.offeredFiles())
	}
	if len(c.Entries("")) != 1 {
		t.Fatalf("phone loopback added a duplicate history row")
	}

	// A genuine local copy after that is offered again.
	other := filepath.Join(dir, "local.bin")
	if err := os.WriteFile(other, []byte("local"), 0o600); err != nil {
		t.Fatal(err)
	}
	cl.ch <- clip.Content{Kind: clip.KindFiles, Files: []string{other}}
	waitFor(t, "local file offer", func() bool { return len(s.offeredFiles()) == 1 })
	if got := s.offeredFiles()[0]; len(got) != 1 || got[0] != other {
		t.Fatalf("offered = %v", got)
	}
}

func TestControllerPausedSkipsOffers(t *testing.T) {
	var syncMu sync.Mutex
	var made *testSync
	cl := newTestClip()
	c, _ := startController(t, Options{
		Clip: cl,
		Login: func(ctx context.Context, dir string, onQR func(string, []byte)) (*lyra.Credentials, error) {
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
	if _, err := c.Login(context.Background(), func(string, []byte) {}); err != nil {
		t.Fatalf("Login: %v", err)
	}
	waitFor(t, "connected device", func() bool { return len(c.Status().Devices) == 1 })
	syncMu.Lock()
	s := made
	syncMu.Unlock()
	c.TogglePause()
	path := filepath.Join(t.TempDir(), "paused.bin")
	if err := os.WriteFile(path, []byte("paused"), 0o600); err != nil {
		t.Fatal(err)
	}
	cl.ch <- clip.Content{Kind: clip.KindFiles, Files: []string{path}}
	waitFor(t, "paused history entry", func() bool { return len(c.Entries("")) == 1 })
	time.Sleep(80 * time.Millisecond)
	if len(s.offeredFiles()) != 0 {
		t.Fatalf("paused controller offered files: %v", s.offeredFiles())
	}
}

func TestControllerCrossSubnetSettingsPersist(t *testing.T) {
	dir := t.TempDir()
	c, cancel := startController(t, Options{Dir: dir, Clip: newTestClip()})
	if c.CrossSubnetDiscovery() {
		t.Fatal("cross-subnet discovery is on by default")
	}
	if got := c.CrossSubnetCIDRs(); got != "" {
		t.Fatalf("default CIDRs = %q", got)
	}
	if err := c.ApplyCrossSubnetConfig(true, "192.168.1.5/23, 10.0.1.0/24"); err != nil {
		t.Fatalf("ApplyCrossSubnetConfig: %v", err)
	}
	if !c.CrossSubnetDiscovery() {
		t.Fatal("apply did not enable cross-subnet discovery")
	}
	if got := c.CrossSubnetCIDRs(); got != "192.168.0.0/23, 10.0.1.0/24" {
		t.Fatalf("CIDRs = %q", got)
	}
	if err := c.ApplyCrossSubnetConfig(false, "fe80::/64"); err == nil {
		t.Fatal("accepted IPv6 CIDR")
	}
	if !c.CrossSubnetDiscovery() || c.CrossSubnetCIDRs() != "192.168.0.0/23, 10.0.1.0/24" {
		t.Fatalf("invalid apply changed state: enabled=%v cidrs=%q", c.CrossSubnetDiscovery(), c.CrossSubnetCIDRs())
	}
	cancel()
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}

	c2, _ := startController(t, Options{Dir: dir, Clip: newTestClip()})
	if !c2.CrossSubnetDiscovery() {
		t.Fatal("cross-subnet setting did not persist")
	}
	if got := c2.CrossSubnetCIDRs(); got != "192.168.0.0/23, 10.0.1.0/24" {
		t.Fatalf("reloaded CIDRs = %q", got)
	}
}

func TestControllerCrossSubnetAppliesToLiveSync(t *testing.T) {
	var syncMu sync.Mutex
	var made *testSync
	cl := newTestClip()
	c, _ := startController(t, Options{
		Dir:  t.TempDir(),
		Clip: cl,
		Login: func(ctx context.Context, dir string, onQR func(string, []byte)) (*lyra.Credentials, error) {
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
	if err := c.ApplyCrossSubnetConfig(true, "192.168.1.0/23"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Login(context.Background(), func(string, []byte) {}); err != nil {
		t.Fatalf("Login: %v", err)
	}
	waitFor(t, "sync client", func() bool {
		syncMu.Lock()
		defer syncMu.Unlock()
		return made != nil
	})
	syncMu.Lock()
	s := made
	syncMu.Unlock()
	if !s.opts.CrossSubnetDiscovery || len(s.opts.CrossSubnetCIDRs) != 1 || s.opts.CrossSubnetCIDRs[0] != "192.168.0.0/23" {
		t.Fatalf("sync options = %+v / %v", s.opts.CrossSubnetDiscovery, s.opts.CrossSubnetCIDRs)
	}
	waitFor(t, "live cross-subnet state", func() bool {
		enabled, cidrs := s.crossSettings()
		return enabled && len(cidrs) == 1 && cidrs[0] == "192.168.0.0/23"
	})
	if err := c.ApplyCrossSubnetConfig(false, "192.168.0.0/23"); err != nil {
		t.Fatal(err)
	}
	enabled, _ := s.crossSettings()
	if enabled {
		t.Fatal("live sync still has cross-subnet discovery enabled")
	}
	if err := c.ApplyCrossSubnetConfig(true, "10.0.0.0/23"); err != nil {
		t.Fatal(err)
	}
	enabled, cidrs := s.crossSettings()
	if !enabled || len(cidrs) != 1 || cidrs[0] != "10.0.0.0/23" {
		t.Fatalf("live sync state = %v %v", enabled, cidrs)
	}
}
