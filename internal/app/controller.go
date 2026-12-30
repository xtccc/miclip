package app

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/xtccc/miclip/internal/clip"
	"github.com/xtccc/miclip/internal/lyra"
	"github.com/xtccc/miclip/internal/store"
)

// ErrNotFound is returned when a history entry has already gone.
var ErrNotFound = errors.New("记录不存在")

// Options configures a Controller. Zero values give the real implementations:
// the bbolt store, the platform clipboard and lyra.
type Options struct {
	// Dir holds credentials.json, the history database and the LAN endpoint
	// cache. Required.
	Dir string
	// RustDir is the mi-clip data directory ImportRust reads. Defaults to
	// $XDG_DATA_HOME/mi-clip, or ~/.local/share/mi-clip.
	RustDir string
	// Store, when set, is used instead of calling OpenStore.
	Store store.Store
	// Clip, when set, is used instead of calling NewClip.
	Clip clip.Backend

	OpenStore func(dir string) (store.Store, error)
	NewClip   func() clip.Backend
	NewSync   func(lyra.Options) Sync
	Login     func(ctx context.Context, dir string, onQR func(loginURL string, png []byte)) (*lyra.Credentials, error)
	Import    func(dir string) (*lyra.Credentials, error)

	// ReceiveDir is where files from the phone are downloaded.
	ReceiveDir string
	// HistoryLimit caps the entries kept in memory and shown in the UI.
	// Defaults to 5000.
	HistoryLimit int
	// Logf receives one line per connection event. Defaults to log.Printf.
	Logf func(format string, args ...any)
	// Now defaults to time.Now.
	Now func() time.Time
}

// Controller owns the history store, the local clipboard and the phone
// connection. It is safe for concurrent use: methods may be called from the
// UI thread and from protocol goroutines.
type Controller struct {
	opts Options

	addMu sync.Mutex // serializes recording and persistence

	mu               sync.Mutex
	entries          []store.Entry
	nextLocal        int64
	store            store.Store
	clip             clip.Backend
	creds            *lyra.Credentials
	status           lyra.Status
	paused           bool
	crossSubnet      bool
	crossSubnetCIDRs []string
	started          bool
	closed           bool
	ctx              context.Context
	cancel           context.CancelFunc
	syncClient       Sync
	syncCancel       context.CancelFunc
	syncGen          int
	phoneCh          chan phoneEvent
	listeners        []func(Event)
}

type phoneEvent struct {
	gen   int
	kind  int
	text  string
	files []string
}

const (
	phoneText = iota
	phoneFiles
	phoneShareReceived
)

// NewController returns a controller. Call Start before using it, after the
// app is ready and its data directory exists.
func NewController(opts Options) *Controller {
	if opts.OpenStore == nil {
		opts.OpenStore = store.Open
	}
	if opts.NewClip == nil {
		opts.NewClip = clip.New
	}
	if opts.NewSync == nil {
		opts.NewSync = func(o lyra.Options) Sync { return lyra.New(o) }
	}
	if opts.Login == nil {
		opts.Login = lyra.Login
	}
	if opts.Import == nil {
		opts.Import = lyra.ImportRust
	}
	if opts.RustDir == "" {
		opts.RustDir = DefaultRustDir()
	}
	if opts.Logf == nil {
		opts.Logf = log.Printf
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.HistoryLimit <= 0 {
		opts.HistoryLimit = 5000
	}
	c := &Controller{opts: opts, nextLocal: -1, store: opts.Store, clip: opts.Clip}
	return c
}

// DefaultRustDir is where the mi-clip Rust daemon keeps its session and
// device keys, which ImportRust converts.
func DefaultRustDir() string {
	if dir := os.Getenv("XDG_DATA_HOME"); dir != "" {
		return filepath.Join(dir, "mi-clip")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".local", "share", "mi-clip")
}

// Start loads history, starts watching the clipboard and connects to the
// phone when credentials exist. A failure to open the store falls back to an
// in-memory history; a failure to connect leaves the UI usable with the
// reason in Status. The errors are returned for logging, not for the UI.
func (c *Controller) Start(ctx context.Context) error {
	c.mu.Lock()
	if c.started || c.closed {
		c.mu.Unlock()
		return nil
	}
	c.started = true
	c.ctx, c.cancel = context.WithCancel(ctx)
	runCtx := c.ctx
	c.mu.Unlock()

	loadedSettings := loadSettings(c.opts.Dir, c.opts.Logf)
	c.mu.Lock()
	c.crossSubnet = loadedSettings.CrossSubnetDiscovery
	c.crossSubnetCIDRs = append([]string(nil), loadedSettings.CrossSubnetCIDRs...)
	c.mu.Unlock()

	var errs []error
	if err := c.ensureStore(); err != nil {
		errs = append(errs, fmt.Errorf("历史存储不可用，记录只保存在内存中：%w", err))
		c.setError(errs[len(errs)-1])
	}
	if err := c.loadHistory(); err != nil {
		errs = append(errs, err)
		c.setError(err)
	}

	c.mu.Lock()
	c.phoneCh = make(chan phoneEvent, 64)
	ch := c.phoneCh
	c.mu.Unlock()
	go c.pumpPhone(runCtx, ch)

	creds, importErr := c.loadOrImportCredentials()
	if importErr != nil {
		errs = append(errs, importErr)
		c.setError(importErr)
	}
	c.mu.Lock()
	c.creds = creds
	c.mu.Unlock()
	if creds != nil {
		c.startSync(creds)
	}

	// The platform clipboard may take a moment to reach Klipper or a
	// Wayland data-control; it runs on its own goroutine so the window and
	// login prompt appear at once. Failures land in Status.
	go func() {
		if err := c.startClipboard(runCtx); err != nil {
			log.Printf("MiClip: clipboard start: %v", err)
			c.setError(err)
		} else {
			log.Printf("MiClip: clipboard watcher started")
		}
	}()

	c.emit(Event{Kind: EventRefresh})
	return errors.Join(errs...)
}

func (c *Controller) ensureStore() error {
	c.mu.Lock()
	st := c.store
	c.mu.Unlock()
	if st != nil {
		return nil
	}
	st, err := c.opts.OpenStore(c.opts.Dir)
	if err != nil || st == nil {
		if err == nil {
			err = errors.New("存储实现返回空值")
		}
		st = NewMemoryStore()
		c.mu.Lock()
		c.store = st
		c.mu.Unlock()
		return err
	}
	c.mu.Lock()
	c.store = st
	c.mu.Unlock()
	return nil
}

func (c *Controller) loadHistory() error {
	c.mu.Lock()
	st := c.store
	c.mu.Unlock()
	if st == nil {
		return nil
	}
	entries, err := st.List("", c.opts.HistoryLimit)
	if err != nil {
		return fmt.Errorf("读取历史失败：%w", err)
	}
	sort.SliceStable(entries, func(i, j int) bool {
		return entries[i].Created.After(entries[j].Created)
	})
	c.mu.Lock()
	c.entries = entries
	c.mu.Unlock()
	return nil
}

func (c *Controller) loadOrImportCredentials() (*lyra.Credentials, error) {
	path := lyra.CredentialsPath(c.opts.Dir)
	creds, err := lyra.LoadCredentials(path)
	if err == nil {
		return creds, nil
	}
	imported, importErr := c.opts.Import(c.opts.RustDir)
	if importErr == nil && imported != nil {
		if saveErr := lyra.SaveCredentials(path, imported); saveErr != nil {
			return imported, fmt.Errorf("导入凭据成功，但保存失败：%w", saveErr)
		}
		if c.opts.Logf != nil {
			c.opts.Logf("imported mi-clip credentials from %s", c.opts.RustDir)
		}
		return imported, nil
	}
	// A missing credentials file is the normal first run, not an error.
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return nil, fmt.Errorf("读取凭据失败：%w", err)
}

func (c *Controller) startClipboard(ctx context.Context) error {
	c.mu.Lock()
	backend := c.clip
	c.mu.Unlock()
	if backend == nil {
		backend = c.opts.NewClip()
		c.mu.Lock()
		c.clip = backend
		c.mu.Unlock()
	}
	if backend == nil {
		return errors.New("剪贴板不可用：没有后端")
	}
	ch, err := backend.Start(ctx)
	if err != nil {
		return fmt.Errorf("剪贴板不可用：%w", err)
	}
	if ch == nil {
		return errors.New("剪贴板不可用：后端没有返回事件")
	}
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case content, ok := <-ch:
				if !ok {
					return
				}
				c.acceptLocal(content)
			}
		}
	}()
	return nil
}

func (c *Controller) acceptLocal(content clip.Content) {
	if isEmptyContent(content) {
		log.Printf("MiClip: ignoring invalid local clipboard content kind=%q len=%d", content.Kind, len(content.PNG))
		return
	}
	log.Printf("MiClip: local clipboard %s (text=%d bytes, png=%d bytes)", content.Kind, len(content.Text), len(content.PNG))
	if !c.addContent(content, "local") {
		log.Printf("MiClip: duplicate local clipboard %s ignored", content.Kind)
		return
	}
	c.emit(Event{Kind: EventRefresh})
	if c.Paused() {
		return
	}
	switch content.Kind {
	case clip.KindText:
		c.sendText(content.Text)
	case clip.KindFiles, clip.KindImage:
		// Phone feedback is never re-offered: addContent returns false for a
		// repeat of the newest row and the clipboard backend suppresses its
		// own writes.
		c.offerContent(content)
	}
}

// contentOfferer is the optional part of lyra.Client used to publish lazy
// clipboard file/image offers. Fakes that only send text need not implement it.
type contentOfferer interface {
	OfferClipboardFiles(ctx context.Context, paths []string) error
	OfferClipboardImage(ctx context.Context, png []byte) error
}

func (c *Controller) offerContent(content clip.Content) {
	c.mu.Lock()
	client, base := c.syncClient, c.ctx
	c.mu.Unlock()
	if client == nil || base == nil {
		return
	}
	offerer, ok := client.(contentOfferer)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(base, 5*time.Second)
	defer cancel()
	var err error
	switch content.Kind {
	case clip.KindFiles:
		err = offerer.OfferClipboardFiles(ctx, append([]string(nil), content.Files...))
	case clip.KindImage:
		err = offerer.OfferClipboardImage(ctx, append([]byte(nil), content.PNG...))
	}
	if err != nil {
		c.logf("lyra: offer clipboard content failed: %v", err)
	}
}

func (c *Controller) sendText(text string) {
	c.mu.Lock()
	client, base := c.syncClient, c.ctx
	c.mu.Unlock()
	if client == nil || base == nil || text == "" {
		return
	}
	ctx, cancel := context.WithTimeout(base, 5*time.Second)
	defer cancel()
	if err := client.SendText(ctx, text); err != nil {
		c.setError(fmt.Errorf("发送到手机失败：%w", err))
	}
}

func (c *Controller) pumpPhone(ctx context.Context, ch <-chan phoneEvent) {
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-ch:
			if !ok {
				return
			}
			c.acceptPhone(ev)
		}
	}
}

func (c *Controller) enqueuePhone(ev phoneEvent) {
	c.mu.Lock()
	ch := c.phoneCh
	c.mu.Unlock()
	if ch == nil {
		return
	}
	select {
	case ch <- ev:
	default:
		c.logf("phone queue full, dropping event")
	}
}

func (c *Controller) acceptPhone(ev phoneEvent) {
	c.mu.Lock()
	paused, base, gen := c.paused, c.ctx, c.syncGen
	c.mu.Unlock()
	if base == nil || ev.gen != gen {
		return
	}
	if ev.kind == phoneShareReceived {
		// Native Mi Share receipts are already saved by the protocol layer;
		// record them in history and notify without touching the clipboard.
		if paused {
			return
		}
		content := clip.Content{Kind: clip.KindFiles, Files: ev.files}
		if isEmptyContent(content) {
			return
		}
		c.addContent(content, "phone")
		c.emit(Event{Kind: EventIncomingFiles, Text: filesPreview(ev.files), Source: "phone"})
		return
	}
	if paused {
		return
	}
	var content clip.Content
	switch ev.kind {
	case phoneText:
		content = clip.Content{Kind: clip.KindText, Text: ev.text}
	case phoneFiles:
		content = clip.Content{Kind: clip.KindFiles, Files: ev.files}
	default:
		return
	}
	if isEmptyContent(content) {
		return
	}
	if err := c.writeClipboard(base, content); err != nil {
		c.setError(fmt.Errorf("写入剪贴板失败：%w", err))
	}
	if !c.addContent(content, "phone") {
		return
	}
	if ev.kind == phoneText {
		c.emit(Event{Kind: EventIncomingText, Text: ev.text, Source: "phone"})
		return
	}
	c.emit(Event{Kind: EventRefresh})
}

func (c *Controller) writeClipboard(base context.Context, content clip.Content) error {
	c.mu.Lock()
	backend := c.clip
	c.mu.Unlock()
	if backend == nil {
		return errors.New("没有剪贴板后端")
	}
	ctx, cancel := context.WithTimeout(base, 3*time.Second)
	defer cancel()
	return backend.Write(ctx, content)
}

// addContent records content in memory and the store, dropping a repeat of
// the newest entry. It reports whether a new row was added.
func (c *Controller) addContent(content clip.Content, source string) bool {
	hash := contentHash(content)
	now := c.opts.Now()
	entry := store.Entry{
		Kind:    store.Kind(content.Kind),
		Text:    content.Text,
		Files:   append([]string(nil), content.Files...),
		Blob:    append([]byte(nil), content.PNG...),
		Preview: previewOf(content),
		Source:  source,
		Hash:    hash,
		Created: now,
	}

	c.addMu.Lock()
	defer c.addMu.Unlock()

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return false
	}
	if len(c.entries) > 0 {
		last := c.entries[0]
		if last.Hash == hash && last.Kind == entry.Kind {
			c.mu.Unlock()
			return false
		}
	}
	st := c.store
	c.mu.Unlock()

	var addErr error
	if st != nil {
		id, err := st.Add(entry)
		if err != nil {
			addErr = err
		} else if id > 0 {
			entry.ID = id
		}
	}
	c.mu.Lock()
	if entry.ID == 0 {
		entry.ID = c.nextLocal
		c.nextLocal--
	}
	c.entries = append(c.entries, store.Entry{})
	copy(c.entries[1:], c.entries[:len(c.entries)-1])
	c.entries[0] = entry
	if len(c.entries) > c.opts.HistoryLimit {
		c.entries = c.entries[:c.opts.HistoryLimit]
	}
	c.mu.Unlock()

	if addErr != nil {
		c.setError(fmt.Errorf("保存历史失败：%w", addErr))
	}
	return true
}

// Entries returns the newest-first history matching query, filtered in
// memory so the UI can search without touching the database.
func (c *Controller) Entries(query string) []store.Entry {
	c.mu.Lock()
	entries := append([]store.Entry(nil), c.entries...)
	c.mu.Unlock()
	return FilterEntries(entries, query)
}

// Copy puts a history entry on the system clipboard.
func (c *Controller) Copy(id int64) error {
	c.mu.Lock()
	var found store.Entry
	ok := false
	for _, e := range c.entries {
		if e.ID == id {
			found, ok = e, true
			break
		}
	}
	base := c.ctx
	c.mu.Unlock()
	if !ok {
		return ErrNotFound
	}
	if base == nil {
		base = context.Background()
	}
	content, err := contentOf(found)
	if err != nil {
		return err
	}
	if err := c.writeClipboard(base, content); err != nil {
		c.setError(fmt.Errorf("复制失败：%w", err))
		return err
	}
	return nil
}

// Delete removes one entry from memory first and the store after, putting
// it back if saving fails.
func (c *Controller) Delete(id int64) error {
	c.addMu.Lock()
	defer c.addMu.Unlock()

	c.mu.Lock()
	idx := -1
	for i, e := range c.entries {
		if e.ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		c.mu.Unlock()
		return ErrNotFound
	}
	removed := c.entries[idx]
	c.entries = append(c.entries[:idx], c.entries[idx+1:]...)
	st := c.store
	c.mu.Unlock()

	if st != nil && removed.ID > 0 {
		if err := st.Delete(id); err != nil {
			c.mu.Lock()
			c.insertLocked(removed)
			c.mu.Unlock()
			err = fmt.Errorf("删除失败：%w", err)
			c.setError(err)
			return err
		}
	}
	c.emit(Event{Kind: EventRefresh})
	return nil
}

// Clear removes every entry, restoring them if the store cannot be cleared.
func (c *Controller) Clear() error {
	c.addMu.Lock()
	defer c.addMu.Unlock()

	c.mu.Lock()
	old := c.entries
	st := c.store
	c.entries = nil
	c.mu.Unlock()

	if st != nil {
		if err := st.Clear(); err != nil {
			c.mu.Lock()
			c.entries = old
			c.mu.Unlock()
			err = fmt.Errorf("清空失败：%w", err)
			c.setError(err)
			return err
		}
	}
	c.emit(Event{Kind: EventRefresh})
	return nil
}

func (c *Controller) insertLocked(e store.Entry) {
	for i := range c.entries {
		if c.entries[i].Created.Before(e.Created) {
			c.entries = append(c.entries, store.Entry{})
			copy(c.entries[i+1:], c.entries[i:])
			c.entries[i] = e
			return
		}
	}
	c.entries = append(c.entries, e)
}

// TogglePause pauses or resumes syncing and reports the new state. Local
// history keeps recording while paused; clipboard contents no longer travel.
func (c *Controller) TogglePause() bool {
	c.mu.Lock()
	c.paused = !c.paused
	paused := c.paused
	c.mu.Unlock()
	c.emit(Event{Kind: EventRefresh})
	return paused
}

func (c *Controller) Paused() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.paused
}

// CrossSubnetDiscovery reports whether opt-in cross-subnet mDNS probing is on.
func (c *Controller) CrossSubnetDiscovery() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.crossSubnet
}

// CrossSubnetCIDRs returns the configured CIDR list formatted for the input.
func (c *Controller) CrossSubnetCIDRs() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return joinCIDRs(c.crossSubnetCIDRs)
}

// ApplyCrossSubnetConfig validates the CIDR input and atomically saves both
// the enabled flag and the CIDR list, then updates the live client without
// restarting. On any validation/save/apply error the previous state stays.
func (c *Controller) ApplyCrossSubnetConfig(enabled bool, input string) error {
	normalized, err := lyra.ParseCrossSubnetCIDRs(input)
	if err != nil {
		return err
	}
	c.mu.Lock()
	prevEnabled := c.crossSubnet
	prevCIDRs := append([]string(nil), c.crossSubnetCIDRs...)
	client := c.syncClient
	c.mu.Unlock()

	next := settings{CrossSubnetDiscovery: enabled, CrossSubnetCIDRs: normalized}
	if err := saveSettings(c.opts.Dir, next, c.opts.Logf); err != nil {
		return err
	}
	c.mu.Lock()
	c.crossSubnet = enabled
	c.crossSubnetCIDRs = append([]string(nil), normalized...)
	c.mu.Unlock()
	if err := c.applyCrossSubnet(client, enabled, normalized); err != nil {
		c.mu.Lock()
		c.crossSubnet = prevEnabled
		c.crossSubnetCIDRs = prevCIDRs
		c.mu.Unlock()
		if saveErr := saveSettings(c.opts.Dir, settings{CrossSubnetDiscovery: prevEnabled, CrossSubnetCIDRs: prevCIDRs}, c.opts.Logf); saveErr != nil {
			c.logf("MiClip: restore settings: %v", saveErr)
		}
		return err
	}
	c.emit(Event{Kind: EventRefresh})
	return nil
}

func (c *Controller) applyCrossSubnet(client Sync, enabled bool, cidrs []string) error {
	if client == nil {
		return nil
	}
	setter, ok := client.(interface {
		SetCrossSubnetDiscovery(bool, []string) error
	})
	if !ok {
		return nil
	}
	if err := setter.SetCrossSubnetDiscovery(enabled, cidrs); err != nil {
		c.logf("lyra: apply cross-subnet discovery: %v", err)
		return err
	}
	return nil
}

func (c *Controller) LoggedIn() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.creds != nil
}

func (c *Controller) Status() lyra.Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	st := c.status
	st.Devices = append([]lyra.Device(nil), c.status.Devices...)
	return st
}

// Login runs the QR flow and, on success, saves the credentials and starts
// or restarts the phone connection.
func (c *Controller) Login(ctx context.Context, onQR func(loginURL string, png []byte)) (*lyra.Credentials, error) {
	creds, err := c.opts.Login(ctx, c.opts.Dir, onQR)
	if err != nil {
		return nil, err
	}
	if creds == nil {
		return nil, errors.New("登录没有返回凭据")
	}
	return creds, c.useCredentials(creds)
}

// ImportRust converts the existing mi-clip login and starts syncing with it.
func (c *Controller) ImportRust() (*lyra.Credentials, error) {
	creds, err := c.opts.Import(c.opts.RustDir)
	if err != nil {
		return nil, err
	}
	if creds == nil {
		return nil, errors.New("导入没有返回凭据")
	}
	return creds, c.useCredentials(creds)
}

func (c *Controller) useCredentials(creds *lyra.Credentials) error {
	c.mu.Lock()
	c.creds = creds
	c.mu.Unlock()

	var saveErr error
	if c.opts.Dir != "" {
		saveErr = lyra.SaveCredentials(lyra.CredentialsPath(c.opts.Dir), creds)
		if saveErr != nil {
			saveErr = fmt.Errorf("保存凭据失败：%w", saveErr)
			c.setError(saveErr)
		}
	}
	c.startSync(creds)
	c.emit(Event{Kind: EventRefresh})
	return saveErr
}

func (c *Controller) startSync(creds *lyra.Credentials) {
	if creds == nil {
		return
	}
	c.mu.Lock()
	if c.ctx == nil || c.closed {
		c.mu.Unlock()
		return
	}
	if c.syncCancel != nil {
		c.syncCancel()
	}
	c.syncGen++
	gen := c.syncGen
	c.syncClient = nil
	ctx, cancel := context.WithCancel(c.ctx)
	c.syncCancel = cancel
	c.mu.Unlock()
	go c.runSync(ctx, creds, gen)
}

func (c *Controller) runSync(ctx context.Context, creds *lyra.Credentials, gen int) {
	defer func() {
		c.mu.Lock()
		if c.syncGen == gen {
			c.syncCancel = nil
		}
		c.mu.Unlock()
	}()
	backoff := 2 * time.Second
	for {
		if ctx.Err() != nil {
			return
		}
		cachePath := ""
		if c.opts.Dir != "" {
			cachePath = lyra.EndpointCachePath(c.opts.Dir)
		}
		c.mu.Lock()
		crossEnabled := c.crossSubnet
		crossCIDRs := append([]string(nil), c.crossSubnetCIDRs...)
		c.mu.Unlock()
		client := c.opts.NewSync(lyra.Options{
			Credentials: creds,
			OnText: func(text string) {
				c.enqueuePhone(phoneEvent{gen: gen, kind: phoneText, text: text})
			},
			OnFiles: func(paths []string) {
				c.enqueuePhone(phoneEvent{gen: gen, kind: phoneFiles, files: append([]string(nil), paths...)})
			},
			OnShare:              func(ev lyra.ShareEvent) { c.onShareEvent(gen, ev) },
			OnStatus:             func(st lyra.Status) { c.onStatus(gen, st) },
			Logf:                 c.opts.Logf,
			DebugFrames:          os.Getenv("MICLIP_DEBUG_FRAMES") != "",
			ReceiveDir:           c.opts.ReceiveDir,
			EndpointCachePath:    cachePath,
			CrossSubnetDiscovery: crossEnabled,
			CrossSubnetCIDRs:     crossCIDRs,
		})
		c.mu.Lock()
		if c.syncGen != gen || ctx.Err() != nil {
			c.mu.Unlock()
			return
		}
		c.syncClient = client
		enabledNow := c.crossSubnet
		cidrsNow := append([]string(nil), c.crossSubnetCIDRs...)
		c.mu.Unlock()
		_ = c.applyCrossSubnet(client, enabledNow, cidrsNow)

		err := client.Run(ctx)
		if ctx.Err() != nil {
			return
		}
		c.mu.Lock()
		if c.syncGen == gen {
			c.syncClient = nil
			c.status.Devices = nil
		}
		c.mu.Unlock()
		if err == nil {
			err = errors.New("连接已结束")
		}
		c.setError(fmt.Errorf("同步不可用：%w", err))
		select {
		case <-time.After(backoff):
		case <-ctx.Done():
			return
		}
		if backoff < 30*time.Second {
			backoff *= 2
		}
	}
}

// onShareEvent routes native Mi Share progress to history/notifications and
// the log. It runs on protocol goroutines and never blocks.
func (c *Controller) onShareEvent(gen int, ev lyra.ShareEvent) {
	switch ev.Phase {
	case lyra.ShareCompleted:
		if ev.Direction == "in" {
			c.logf("native share: received %d file(s) from phone", len(ev.Files))
			c.enqueuePhone(phoneEvent{gen: gen, kind: phoneShareReceived, files: append([]string(nil), ev.Files...)})
			return
		}
		c.logf("native share: sent %d file(s) to %s", ev.FileCount, ev.TargetID)
	case lyra.ShareFailed:
		c.logf("native share %s failed: %v", ev.Direction, ev.Err)
	case lyra.ShareCancelled:
		c.logf("native share %s cancelled", ev.Direction)
	case lyra.ShareWaiting:
		c.logf("native share: waiting for phone confirmation")
	case lyra.ShareFileDone:
		c.logf("native share: phone saved %s", ev.File)
	}
}

// SendFiles sends local files to a connected phone using native Mi Share.
// targetID selects the phone ("" uses the only connected device). Progress
// and per-file events flow through the lyra options callbacks; the call
// returns when the phone confirms every file, the context is cancelled, or
// the transfer fails.
func (c *Controller) SendFiles(ctx context.Context, targetID string, paths []string) error {
	c.mu.Lock()
	client, base := c.syncClient, c.ctx
	c.mu.Unlock()
	if client == nil || base == nil {
		return errors.New("尚未连接手机")
	}
	sharer, ok := client.(interface {
		SendFiles(context.Context, string, []string) error
	})
	if !ok {
		return errors.New("当前同步实现不支持发送文件")
	}
	if ctx == nil {
		ctx = base
	} else {
		merged, cancel := context.WithCancel(ctx)
		stop := context.AfterFunc(base, cancel)
		defer func() {
			stop()
			cancel()
		}()
		ctx = merged
	}
	return sharer.SendFiles(ctx, targetID, paths)
}

func (c *Controller) onStatus(gen int, st lyra.Status) {
	c.mu.Lock()
	if c.syncGen == gen {
		c.status = st
	}
	c.mu.Unlock()
	c.emit(Event{Kind: EventRefresh})
}

// Subscribe adds a listener for controller changes. It is called on the
// goroutine that made the change, so the listener must not block; the UI
// posts to the main thread.
func (c *Controller) Subscribe(fn func(Event)) {
	if fn == nil {
		return
	}
	c.mu.Lock()
	c.listeners = append(c.listeners, fn)
	c.mu.Unlock()
}

func (c *Controller) emit(ev Event) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	listeners := append([]func(Event){}, c.listeners...)
	c.mu.Unlock()
	for _, fn := range listeners {
		fn(ev)
	}
}

func (c *Controller) setError(err error) {
	if err == nil {
		return
	}
	c.mu.Lock()
	c.status.LastError = err.Error()
	c.mu.Unlock()
	c.emit(Event{Kind: EventRefresh})
}

func (c *Controller) logf(format string, args ...any) {
	if c.opts.Logf != nil {
		c.opts.Logf(format, args...)
	}
}

// Close stops syncing and watching the clipboard and closes the store.
func (c *Controller) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	cancel := c.cancel
	syncCancel := c.syncCancel
	st := c.store
	c.mu.Unlock()

	if syncCancel != nil {
		syncCancel()
	}
	if cancel != nil {
		cancel()
	}
	c.addMu.Lock()
	defer c.addMu.Unlock()
	if st != nil {
		return st.Close()
	}
	return nil
}

func contentOf(e store.Entry) (clip.Content, error) {
	switch e.Kind {
	case store.KindText:
		return clip.Content{Kind: clip.KindText, Text: e.Text}, nil
	case store.KindFiles:
		return clip.Content{Kind: clip.KindFiles, Files: e.Files}, nil
	case store.KindImage:
		return clip.Content{Kind: clip.KindImage, PNG: e.Blob}, nil
	}
	return clip.Content{}, fmt.Errorf("未知的记录类型 %q", e.Kind)
}

func contentHash(c clip.Content) [32]byte {
	h := sha256.New()
	fmt.Fprintf(h, "%s\x00%s\x00%s\x00%s", c.Kind, c.Text, strings.Join(c.Files, "\x00"), c.PNG)
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum
}

func isEmptyContent(c clip.Content) bool {
	switch c.Kind {
	case clip.KindText:
		return c.Text == ""
	case clip.KindFiles:
		return len(c.Files) == 0
	case clip.KindImage:
		return !clip.IsPNG(c.PNG)
	}
	return true
}
