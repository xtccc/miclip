//go:build linux

package clip

import "context"

// x11.go is the fallback for desktops without Klipper (or when the session bus
// is not reachable). XWayland bridges the selection only while an X11 window
// has focus, which is why it is second choice on Plasma.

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
