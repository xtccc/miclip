//go:build linux

package clip

import (
	"context"
	"errors"
	"os"
)

type imageSourceKind uint8

const (
	imageSourceWayland imageSourceKind = iota
	imageSourceX11
)

// imageCommand is one external clipboard helper call. The command tables are
// plain data so the selection between Wayland and X11 can be unit tested
// without a desktop session.
type imageCommand struct {
	name string
	args []string
}

type imageHelper struct {
	source imageSourceKind
	list   imageCommand // lists MIME targets
	read   imageCommand // prints PNG bytes on stdout
	write  imageCommand // reads PNG bytes from stdin
}

// imageHelpers returns the ordered helper plan for the available display
// servers. Wayland is preferred when both are present; X11 remains the
// fallback (and the only path on XWayland-less X11 sessions).
func imageHelpers(wayland, x11 bool) []imageHelper {
	var helpers []imageHelper
	if wayland {
		helpers = append(helpers, imageHelper{
			source: imageSourceWayland,
			list:   imageCommand{"wl-paste", []string{"--list-types"}},
			read:   imageCommand{"wl-paste", []string{"--type", "image/png"}},
			write:  imageCommand{"wl-copy", []string{"--type", "image/png"}},
		})
	}
	if x11 {
		helpers = append(helpers, imageHelper{
			source: imageSourceX11,
			list:   imageCommand{"xclip", []string{"-selection", "clipboard", "-t", "TARGETS", "-o"}},
			read:   imageCommand{"xclip", []string{"-selection", "clipboard", "-t", "image/png", "-o"}},
			write:  imageCommand{"xclip", []string{"-selection", "clipboard", "-t", "image/png", "-i"}},
		})
	}
	return helpers
}

func runtimeImageHelpers() []imageHelper {
	return imageHelpers(os.Getenv("WAYLAND_DISPLAY") != "", x11Available())
}

// readImage returns the clipboard PNG, or nil when no source advertises or
// yields a valid image within the size limit. Every helper call is bounded by
// the existing command timeout; a failing source falls through to the next.
func readImage(ctx context.Context, x11Targets []string, x11Queried bool) []byte {
	for _, helper := range runtimeImageHelpers() {
		var targets []string
		if helper.source == imageSourceX11 && x11Queried {
			targets = x11Targets
		} else {
			probeCtx, cancel := context.WithTimeout(ctx, targetTimeout)
			out, err := runCommand(probeCtx, helper.list.name, helper.list.args...)
			cancel()
			if err != nil {
				continue
			}
			targets = parseTargets(out)
		}
		if !hasPNGTarget(targets) {
			continue
		}
		data, truncated, err := runCommandLimited(ctx, maxImageBytes+1, helper.read.name, helper.read.args...)
		if err != nil || truncated || len(data) > maxImageBytes || !IsPNG(data) {
			continue
		}
		return data
	}
	return nil
}

// writeImage puts a PNG on the clipboard, trying each available helper in
// order. The caller supplies only already validated bytes.
func writeImage(ctx context.Context, png []byte) error {
	helpers := runtimeImageHelpers()
	if len(helpers) == 0 {
		return errors.New("clip: no Wayland or X11 display for image write")
	}
	var lastErr error
	for _, helper := range helpers {
		if err := runWrite(ctx, png, helper.write.name, helper.write.args...); err != nil {
			lastErr = err
			continue
		}
		return nil
	}
	return lastErr
}
