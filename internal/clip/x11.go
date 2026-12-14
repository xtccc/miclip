//go:build linux

package clip

import (
	"context"
	"os"
	"time"
)

// x11.go is the fallback for desktops without Klipper (or when the session bus
// is not reachable). XWayland bridges the selection only while an X11 window
// has focus, which is why it is second choice on Plasma.

// targetTimeout matches the Rust reader's short TARGETS probe: it runs on
// every poll and must never hold the clipboard loop for long.
const targetTimeout = 250 * time.Millisecond

func x11Available() bool {
	return os.Getenv("DISPLAY") != ""
}

func readX11Text(ctx context.Context) (string, error) {
	out, err := runCommand(ctx, "xclip", "-selection", "clipboard", "-o")
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func writeX11Text(ctx context.Context, text string) error {
	return runWrite(ctx, []byte(text), "xclip", "-selection", "clipboard", "-i")
}

// readX11Targets lists the targets the current CLIPBOARD owner advertises.
// Password managers mark sensitive selections with a dedicated target, and
// image capabilities are advertised the same way.
func readX11Targets(ctx context.Context) ([]string, error) {
	probeCtx, cancel := context.WithTimeout(ctx, targetTimeout)
	defer cancel()
	out, err := runCommand(probeCtx, "xclip", "-selection", "clipboard", "-t", "TARGETS", "-o")
	if err != nil {
		return nil, err
	}
	return parseTargets(out), nil
}
