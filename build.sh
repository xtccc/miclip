#!/usr/bin/env bash
# MiClip build helper. The app itself has no CLI; this only packages it.
set -euo pipefail

case "${1:-build}" in
build)      go tool mygo build ;;
linux)      go tool mygo build -platform linux/amd64,linux/arm64 ;;
windows)    go tool mygo build -platform windows/amd64 ;;
all)        go tool mygo build -platform linux/amd64,linux/arm64,windows/amd64 ;;
test)       go test ./... ;;
vet)        go vet ./... ;;
run)        go tool mygo dev ;;
*)          echo "usage: $0 {build|linux|windows|all|test|vet|run}" >&2; exit 2 ;;
esac
