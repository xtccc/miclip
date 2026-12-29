#!/usr/bin/env bash
# Build human-readable release notes from the commits since the previous tag.
# Usage: scripts/release-notes.sh TAG [REPO]
set -euo pipefail

tag="${1:?usage: release-notes.sh TAG [REPO]}"
repo="${2:-xtccc/miclip}"

prev="$(git describe --tags --abbrev=0 "$tag^" 2>/dev/null || true)"
if [ -n "$prev" ]; then
	range="$prev..$tag"
else
	range="$tag"
fi

# Keep categories in a stable order; unmatched subjects go to "其他".
declare -A titles=(
	[feat]="新功能"
	[fix]="修复"
	[perf]="性能"
	[refactor]="重构"
	[docs]="文档"
	[test]="测试"
	[ci]="构建"
	[build]="构建"
)
order=(feat fix perf refactor docs test ci build)
declare -A bodies=()

while IFS= read -r subject; do
	# Release commits only bump versions/checksums and are noise in notes.
	case "$subject" in release:*|"release "*) continue ;; esac
	kind=""
	text="$subject"
	if [[ "$subject" =~ ^([a-zA-Z]+)(\([^\)]*\))?!?:[[:space:]]*(.+)$ ]]; then
		kind="${BASH_REMATCH[1],,}"
		text="${BASH_REMATCH[3]}"
	fi
	[ "$kind" = "build" ] && kind="ci"
	if [ -z "${titles[$kind]+x}" ]; then
		kind="other"
		text="$subject"
		[ -z "${titles[other]+x}" ] && titles[other]="其他"
	fi
	bodies[$kind]+="- $text"$'\n'
done < <(git log --reverse --no-merges --format='%s' "$range")

for kind in "${order[@]}" other; do
	[ -n "${bodies[$kind]:-}" ] || continue
	printf '## %s\n\n%s\n\n' "${titles[$kind]}" "${bodies[$kind]%-$'\n'}"
done

if [ -n "$prev" ]; then
	printf '**完整变更**：https://github.com/%s/compare/%s...%s\n' "$repo" "$prev" "$tag"
fi
