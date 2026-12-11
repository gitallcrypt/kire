#!/bin/sh
# Builds tests/fixtures/go: shapes (x86-64 ELF) and shapes.exe (x86-64 PE),
# stripped (-s -w), so names come only from Go's own function table.
set -e
cd "$(dirname "$0")"
out=../../go
rm -rf "$out"
mkdir -p "$out"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -buildvcs=false -trimpath -ldflags="-s -w" -o "$out/shapes" .
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -buildvcs=false -trimpath -ldflags="-s -w" -o "$out/shapes.exe" .
