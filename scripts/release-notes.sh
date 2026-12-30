#!/usr/bin/env bash
# Emit the bilingual release notes for TAG. Every release must ship a
# docs/release-notes/vX.Y.Z.md file containing both English and 中文 sections.
# Usage: scripts/release-notes.sh TAG [REPO]
set -euo pipefail

tag="${1:?usage: release-notes.sh TAG [REPO]}"
repo="${2:-xtccc/miclip}"

notes="docs/release-notes/${tag}.md"
if [ -f "$notes" ]; then
	cat "$notes"
	# Keep the compare link beyond the required bilingual sections if the
	# notes file did not already include it.
	if ! grep -q "compare/" "$notes" 2>/dev/null; then
		prev="$(git describe --tags --abbrev=0 "$tag^" 2>/dev/null || true)"
		if [ -n "$prev" ]; then
			printf '\n**Full changelog / 完整变更**: https://github.com/%s/compare/%s...%s\n' "$repo" "$prev" "$tag"
		fi
	fi
	exit 0
fi

echo "missing bilingual release notes: $notes (must contain English and 中文 sections)" >&2
exit 1
