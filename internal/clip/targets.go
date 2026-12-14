//go:build linux

package clip

import "strings"

const (
	sensitiveTarget    = "x-kde-passwordManagerHint"
	sensitiveAppTarget = "application/x-kde-passwordManagerHint"
	pngTarget          = "image/png"

	// maxTargetName is generous for MIME names and keeps malformed binary
	// output from producing huge tokens.
	maxTargetName = 256
)

// parseTargets converts the TARGETS atom list printed by xclip (or the MIME
// list printed by wl-paste --list-types) into target names. Valid names are
// printable ASCII tokens; malformed output is ignored instead of being
// treated as a target.
func parseTargets(data []byte) []string {
	if len(data) == 0 {
		return nil
	}
	var targets []string
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		for _, name := range strings.Fields(line) {
			if isTargetName(name) {
				targets = append(targets, name)
			}
		}
	}
	return targets
}

func isTargetName(name string) bool {
	if name == "" || len(name) > maxTargetName {
		return false
	}
	for i := 0; i < len(name); i++ {
		if name[i] < 0x21 || name[i] > 0x7e {
			return false
		}
	}
	return true
}

// targetsSensitive reports whether a TARGETS list marks the selection as
// owned by a password manager. Both the KDE atom name and its application/
// prefixed variant are used in the wild.
func targetsSensitive(targets []string) bool {
	for _, target := range targets {
		if target == sensitiveTarget || target == sensitiveAppTarget {
			return true
		}
	}
	return false
}

// hasPNGTarget reports whether a target list advertises a PNG image.
func hasPNGTarget(targets []string) bool {
	for _, target := range targets {
		if strings.EqualFold(target, pngTarget) {
			return true
		}
	}
	return false
}
