//go:build windows

package clip

import (
	"context"
	"crypto/sha256"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows clipboard backend: text only, polled through the sequence number.
// File lists and images are not implemented yet; the app still syncs text and
// keeps history.
const (
	cfUnicodeText = 13
	gmemMoveable  = 0x0002
)

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")

	procOpenClipboard        = user32.NewProc("OpenClipboard")
	procCloseClipboard       = user32.NewProc("CloseClipboard")
	procEmptyClipboard       = user32.NewProc("EmptyClipboard")
	procGetClipboardData     = user32.NewProc("GetClipboardData")
	procSetClipboardData     = user32.NewProc("SetClipboardData")
	procGetClipboardSequence = user32.NewProc("GetClipboardSequenceNumber")
	procGlobalAlloc          = kernel32.NewProc("GlobalAlloc")
	procGlobalLock           = kernel32.NewProc("GlobalLock")
	procGlobalUnlock         = kernel32.NewProc("GlobalUnlock")
)

type windowsBackend struct {
	mu     sync.Mutex
	last   [32]byte
	own    [32]byte
	hasOwn bool
}

// New returns the Windows text clipboard backend.
func New() Backend { return &windowsBackend{} }

func (w *windowsBackend) Start(ctx context.Context) (<-chan Content, error) {
	out := make(chan Content, 8)
	go func() {
		defer close(out)
		ticker := time.NewTicker(350 * time.Millisecond)
		defer ticker.Stop()
		var lastSeq uint32
		first := true
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				seq, _, _ := procGetClipboardSequence.Call()
				if first {
					first = false
					lastSeq = uint32(seq)
					if text, err := readClipboardText(); err == nil && text != "" {
						w.last = sha256.Sum256([]byte(text))
					}
					continue
				}
				if uint32(seq) == lastSeq {
					continue
				}
				lastSeq = uint32(seq)
				text, err := readClipboardText()
				if err != nil || text == "" {
					continue
				}
				sum := sha256.Sum256([]byte(text))
				w.mu.Lock()
				if sum == w.last || (w.hasOwn && sum == w.own) {
					w.mu.Unlock()
					continue
				}
				w.last = sum
				w.mu.Unlock()
				select {
				case out <- Content{Kind: KindText, Text: text}:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	return out, nil
}

func (w *windowsBackend) Write(ctx context.Context, c Content) error {
	if c.Kind != KindText || c.Text == "" {
		return nil
	}
	if err := writeClipboardText(c.Text); err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(c.Text))
	w.mu.Lock()
	w.last = sum
	w.own = sum
	w.hasOwn = true
	w.mu.Unlock()
	return nil
}

func readClipboardText() (string, error) {
	var opened bool
	for i := 0; i < 5; i++ {
		if r, _, _ := procOpenClipboard.Call(0); r != 0 {
			opened = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !opened {
		return "", windows.ERROR_ACCESS_DENIED
	}
	defer procCloseClipboard.Call()

	h, _, _ := procGetClipboardData.Call(cfUnicodeText)
	if h == 0 {
		return "", nil
	}
	p, _, _ := procGlobalLock.Call(h)
	if p == 0 {
		return "", nil
	}
	defer procGlobalUnlock.Call(h)

	ptr := (*uint16)(unsafe.Pointer(p))
	n := 0
	for {
		if *(*uint16)(unsafe.Pointer(uintptr(unsafe.Pointer(ptr)) + uintptr(n*2))) == 0 {
			break
		}
		n++
		if n > 1<<20 {
			return "", nil
		}
	}
	return windows.UTF16ToString(unsafe.Slice(ptr, n)), nil
}

func writeClipboardText(text string) error {
	utf16, err := windows.UTF16FromString(text)
	if err != nil {
		return err
	}
	size := uintptr(len(utf16) * 2)
	h, _, _ := procGlobalAlloc.Call(gmemMoveable, size)
	if h == 0 {
		return windows.ERROR_NOT_ENOUGH_MEMORY
	}
	p, _, _ := procGlobalLock.Call(h)
	if p == 0 {
		return windows.ERROR_NOT_ENOUGH_MEMORY
	}
	copy(unsafe.Slice((*uint16)(unsafe.Pointer(p)), len(utf16)), utf16)
	procGlobalUnlock.Call(h)

	if r, _, _ := procOpenClipboard.Call(0); r == 0 {
		return windows.ERROR_ACCESS_DENIED
	}
	defer procCloseClipboard.Call()
	if r, _, _ := procEmptyClipboard.Call(); r == 0 {
		return windows.ERROR_ACCESS_DENIED
	}
	if r, _, _ := procSetClipboardData.Call(cfUnicodeText, h); r == 0 {
		return windows.ERROR_ACCESS_DENIED
	}
	return nil
}
