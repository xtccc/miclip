//go:build linux

package clip

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"
)

const (
	klipperService   = "org.kde.klipper"
	klipperPath      = dbus.ObjectPath("/klipper")
	klipperInterface = "org.kde.klipper.klipper"

	klipperTimeout = 1500 * time.Millisecond
	klipperRetry   = 10 * time.Second
)

var errKlipperUnavailable = errors.New("clip: Klipper D-Bus service unavailable")

// klipper talks to Plasma's clipboard manager. KWin hands every native Wayland
// text copy to Klipper, so unlike the XWayland selection it also works while no
// X11 window has focus, and it can write the clipboard from the background.
type klipper struct {
	mu      sync.Mutex
	obj     dbus.BusObject
	retryAt time.Time
}

func newKlipper() *klipper { return &klipper{} }

func (k *klipper) object() (dbus.BusObject, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.obj != nil {
		return k.obj, nil
	}
	if !k.retryAt.IsZero() && time.Now().Before(k.retryAt) {
		return nil, errKlipperUnavailable
	}
	conn, err := dbus.SessionBus()
	if err != nil {
		k.retryAt = time.Now().Add(klipperRetry)
		return nil, fmt.Errorf("clip: session bus: %w", err)
	}
	k.obj = conn.Object(klipperService, klipperPath)
	return k.obj, nil
}

// drop forgets the cached proxy and backs off so a desktop without Klipper
// costs one D-Bus round trip every retry window instead of every poll.
func (k *klipper) drop() {
	k.mu.Lock()
	k.obj = nil
	k.retryAt = time.Now().Add(klipperRetry)
	k.mu.Unlock()
}

func (k *klipper) read(ctx context.Context) (string, error) {
	obj, err := k.object()
	if err != nil {
		return "", err
	}
	callCtx, cancel := context.WithTimeout(ctx, klipperTimeout)
	defer cancel()

	call := obj.CallWithContext(callCtx, klipperInterface+".getClipboardContents", 0)
	if call.Err != nil {
		k.drop()
		return "", fmt.Errorf("clip: Klipper getClipboardContents: %w", call.Err)
	}
	var text string
	if err := call.Store(&text); err != nil {
		k.drop()
		return "", fmt.Errorf("clip: Klipper getClipboardContents reply: %w", err)
	}
	return text, nil
}

func (k *klipper) write(ctx context.Context, text string) error {
	obj, err := k.object()
	if err != nil {
		return err
	}
	callCtx, cancel := context.WithTimeout(ctx, klipperTimeout)
	defer cancel()

	call := obj.CallWithContext(callCtx, klipperInterface+".setClipboardContents", 0, text)
	if call.Err != nil {
		k.drop()
		return fmt.Errorf("clip: Klipper setClipboardContents: %w", call.Err)
	}
	return nil
}
