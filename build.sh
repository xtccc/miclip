#!/usr/bin/env bash
# MiClip build helper. The app itself has no CLI; this only packages it.
set -euo pipefail

package_linux() {
	./scripts/build-dolphin-plugin.sh
	python3 ./scripts/package-linux.py
}

case "${1:-build}" in
build)      go tool mygo build ;;
linux)      go tool mygo build -platform linux/amd64,linux/arm64 && package_linux ;;
windows)    go tool mygo build -platform windows/amd64,windows/arm64 ;;
all)        go tool mygo build -platform linux/amd64,linux/arm64,windows/amd64,windows/arm64 && package_linux ;;
plugin)     ./scripts/build-dolphin-plugin.sh ;;
test)       go test ./... ;;
vet)        go vet ./... ;;
run)        go tool mygo dev ;;
*)          echo "usage: $0 {build|linux|windows|all|plugin|test|vet|run}" >&2; exit 2 ;;
esac
