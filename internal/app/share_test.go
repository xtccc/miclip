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

// Native Mi Share send support on the test sync double.
type testShareCall struct {
	target string
	paths  []string
}

func (s *testSync) SendFiles(ctx context.Context, target string, paths []string) error {
	s.mu.Lock()
	s.shares = append(s.shares, testShareCall{target: target, paths: append([]string(nil), paths...)})
	fail := s.shareErr
	s.mu.Unlock()
	if fail != nil {
		return fail
	}
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= 0 {
		return context.DeadlineExceeded
	}
	return ctx.Err()
}

// syncBox safely hands the test sync double from the controller's runSync
// goroutine to the test goroutine.
type syncBox struct {
	mu  sync.Mutex
	syn *testSync
}

func (b *syncBox) set(s *testSync) {
	b.mu.Lock()
	b.syn = s
	b.mu.Unlock()
}

func (b *syncBox) get() *testSync {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.syn
}

func waitForCond(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestControllerRoutesNativeShareReceiveToHistoryAndUI(t *testing.T) {
	dir := t.TempDir()
	receiveDir := filepath.Join(dir, "Downloads")
	first := filepath.Join(receiveDir, "notes.txt")
	second := filepath.Join(receiveDir, "clip.bin")
	clipBackend := newTestClip()
	var box syncBox
	ctrl := NewController(Options{
		Dir:        dir,
		Clip:       clipBackend,
		ReceiveDir: receiveDir,
		RustDir:    filepath.Join(dir, "no-rust"),
		NewClip:    func() clip.Backend { return clipBackend },
		NewSync: func(opts lyra.Options) Sync {
			s := newTestSync(opts)
			box.set(s)
			return s
		},
		Login: func(context.Context, string, func(string, []byte)) (*lyra.Credentials, error) {
			return &lyra.Credentials{UserID: "u", DID: "AAAA", PrivateKey: "AA=="}, nil
		},
		Logf: func(string, ...any) {},
	})
	events := make(chan Event, 64)
	ctrl.Subscribe(func(ev Event) {
		select {
		case events <- ev:
		default:
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := ctrl.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer ctrl.Close()
	// Log in so a sync client with OnShare is running.
	if _, err := ctrl.Login(ctx, func(string, []byte) {}); err != nil {
		t.Fatalf("Login: %v", err)
	}
	waitForCond(t, "sync client", func() bool { return box.get() != nil })
	syncRef := box.get()
	onShare := syncRef.opts.OnShare
	if onShare == nil {
		t.Fatal("lyra options have no OnShare callback")
	}
	if _, err := os.Stat(receiveDir); !os.IsNotExist(err) {
		t.Fatalf("receive dir exists before transfer: %v", err)
	}
	// The protocol layer saves files first, then reports completion.
	if err := os.MkdirAll(receiveDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(first, []byte("notes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(second, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	onShare(lyra.ShareEvent{TargetID: "device-1", Direction: "in", Phase: lyra.ShareReceiving, Transferred: 3, Total: 9})
	onShare(lyra.ShareEvent{TargetID: "device-1", Direction: "in", Phase: lyra.ShareCompleted, Files: []string{first, second}, FileCount: 2, Transferred: 9, Total: 9})

	var incoming *Event
	waitForCond(t, "incoming files event", func() bool {
		for {
			select {
			case ev := <-events:
				if ev.Kind == EventIncomingFiles {
					copy := ev
					incoming = &copy
					return true
				}
			default:
				return false
			}
		}
	})
	if incoming.Source != "phone" || !strings.Contains(incoming.Text, "notes.txt") || !strings.Contains(incoming.Text, "clip.bin") {
		t.Fatalf("incoming event = %+v", *incoming)
	}
	entries := ctrl.Entries("")
	found := false
	for _, entry := range entries {
		if entry.Kind == store.KindFiles && entry.Source == "phone" && len(entry.Files) == 2 && entry.Files[0] == first {
			found = true
		}
	}
	if !found {
		t.Fatalf("native share receipt not recorded in history: %+v", entries)
	}
	if writes := clipBackend.writes(); len(writes) != 0 {
		t.Fatalf("native share receipt wrote clipboard: %+v", writes)
	}

	// A failed or outbound transfer must not surface as a receipt.
	onShare(lyra.ShareEvent{TargetID: "device-1", Direction: "in", Phase: lyra.ShareFailed, Err: errors.New("boom")})
	onShare(lyra.ShareEvent{TargetID: "device-1", Direction: "out", Phase: lyra.ShareCompleted, Files: []string{first}, FileCount: 1})
	time.Sleep(50 * time.Millisecond)
	if got := len(ctrl.Entries("")); got != 1 {
		t.Fatalf("history entries = %d after failed/outbound events", got)
	}
}

func TestControllerSendFilesDelegatesToSync(t *testing.T) {
	dir := t.TempDir()
	clipBackend := newTestClip()
	var box syncBox
	ctrl := NewController(Options{
		Dir:     dir,
		Clip:    clipBackend,
		RustDir: filepath.Join(dir, "no-rust"),
		NewSync: func(opts lyra.Options) Sync {
			s := newTestSync(opts)
			box.set(s)
			return s
		},
		Login: func(context.Context, string, func(string, []byte)) (*lyra.Credentials, error) {
			return &lyra.Credentials{UserID: "u", DID: "AAAA", PrivateKey: "AA=="}, nil
		},
		Logf: func(string, ...any) {},
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := ctrl.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer ctrl.Close()
	if err := ctrl.SendFiles(ctx, "device-1", []string{"/tmp/a.txt"}); err == nil || !strings.Contains(err.Error(), "尚未连接手机") {
		t.Fatalf("SendFiles before login error = %v", err)
	}
	if _, err := ctrl.Login(ctx, func(string, []byte) {}); err != nil {
		t.Fatalf("Login: %v", err)
	}
	waitForCond(t, "sync client", func() bool { return box.get() != nil })
	syncRef := box.get()
	waitForCond(t, "sync running", func() bool {
		select {
		case <-syncRef.started:
			return true
		default:
			return false
		}
	})
	if err := ctrl.SendFiles(ctx, "device-1", []string{"/tmp/a.txt", "/tmp/b.txt"}); err != nil {
		t.Fatalf("SendFiles: %v", err)
	}
	syncRef.mu.Lock()
	calls := append([]testShareCall(nil), syncRef.shares...)
	syncRef.mu.Unlock()
	if len(calls) != 1 || calls[0].target != "device-1" || len(calls[0].paths) != 2 {
		t.Fatalf("share calls = %+v", calls)
	}
	// A cancelled caller context cancels the delegated send.
	shareCtx, shareCancel := context.WithCancel(ctx)
	shareCancel()
	if err := ctrl.SendFiles(shareCtx, "", []string{"/tmp/a.txt"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled SendFiles error = %v", err)
	}
}

func TestAppNotifiesNativeShareReceipt(t *testing.T) {
	svc := &fakeService{}
	app := NewApp(svc)
	var titles, bodies []string
	notified := make(chan struct{}, 1)
	app.OnNotify = func(title, body string) {
		titles = append(titles, title)
		bodies = append(bodies, body)
		notified <- struct{}{}
	}
	app.Focused = func() bool { return false }
	app.handleEvent(Event{Kind: EventIncomingFiles, Text: "notes.txt、clip.bin"})
	select {
	case <-notified:
	case <-time.After(time.Second):
		t.Fatal("no notification for native share receipt")
	}
	if len(titles) != 1 || titles[0] != "已收到来自手机的文件" || !strings.Contains(bodies[0], "notes.txt") {
		t.Fatalf("notification = %q %q", titles, bodies)
	}
	// Focused window: no desktop notification.
	app.Focused = func() bool { return true }
	app.handleEvent(Event{Kind: EventIncomingFiles, Text: "notes.txt"})
	select {
	case <-notified:
		t.Fatal("unexpected notification while focused")
	case <-time.After(30 * time.Millisecond):
	}
}
