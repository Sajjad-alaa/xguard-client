#!/usr/bin/env bash
# Writes the client integrity manifest: one `sha256sum` line per binary, named by file name.
#
# Usage: scripts/client-manifest.sh <output> <binary>...
# Release builds run it after the UI and CLI binaries are built (and signed, where they are),
# then build xguard-service with XGUARD_CLIENT_MANIFEST=<output> so the manifest is embedded in
# the service (daemon/build.rs). The service compares the installed binaries with it.
set -euo pipefail
if [ "$#" -lt 2 ]; then
  echo "usage: $0 <output> <binary>..." >&2
  exit 2
fi
out="$1"
shift
if command -v sha256sum > /dev/null; then
  hash() { sha256sum "$1" | cut -d' ' -f1; }
else
  hash() { shasum -a 256 "$1" | cut -d' ' -f1; }
fi
: > "$out"
for binary in "$@"; do
  if [ ! -f "$binary" ]; then
    echo "missing binary: $binary" >&2
    exit 1
  fi
  printf '%s  %s\n' "$(hash "$binary")" "$(basename "$binary")" >> "$out"
done
cat "$out"
