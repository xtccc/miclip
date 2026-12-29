#!/usr/bin/env bash
# Build the KDE Purpose (Dolphin Share menu) plugin for the host architecture.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
build_dir="$root/build/dolphin-plugin"
out_dir="$build_dir/linux-amd64"
cache="$build_dir/CMakeCache.txt"
if [ -f "$cache" ]; then
	stale=""
	while IFS= read -r path; do
		[ -n "$path" ] || continue
		if [ ! -e "$path" ]; then
			stale="$path"
			break
		fi
	done < <(sed -n 's/^[^#][^=]*:FILEPATH=\(\/.*\)$/\1/p' "$cache")
	if [ -n "$stale" ]; then
		echo "Removing stale CMake cache: '$stale' not found" >&2
		rm -rf "$build_dir/CMakeFiles" "$cache"
	fi
fi
cmake -S "$root/dolphin-plugin" -B "$build_dir" -DCMAKE_BUILD_TYPE=Release
cmake --build "$build_dir" -j"${JOBS:-$(nproc)}"
mkdir -p "$out_dir"
install -m 755 "$build_dir/miclip_purpose.so" "$out_dir/miclip_purpose.so"
echo "Built $out_dir/miclip_purpose.so"
