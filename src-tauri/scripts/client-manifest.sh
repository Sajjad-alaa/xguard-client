#!/usr/bin/env bash
# Writes the client integrity manifest: `sha256sum` lines for each binary, named by file name.
#
# Usage: [BUNDLE_TYPES="DEB RPM"] scripts/client-manifest.sh <output> <binary>...
# Release builds run it after the UI and CLI binaries are built (and signed, where they are),
# then build xguard-service with XGUARD_CLIENT_MANIFEST=<output> so the manifest is embedded in
# the service (daemon/build.rs). The service compares the installed binaries with it.
#
# BUNDLE_TYPES: the package formats that will be built (DEB, RPM, MSI). While bundling, Tauri
# writes the format into the UI binary (__TAURI_BUNDLE_TYPE_VAR_UNK -> ..._MSI), so the installed
# file differs from the one hashed here. For a binary with that marker, the manifest gets one line
# per format, with the hash the file has after that step. The release workflow checks the result
# with scripts/check-client-manifest.sh.
set -euo pipefail
if [ "$#" -lt 2 ]; then
  echo "usage: $0 <output> <binary>..." >&2
  exit 2
fi
out="$1"
shift
if command -v sha256sum > /dev/null; then
  hash() { sha256sum | cut -d' ' -f1; }
else
  hash() { shasum -a 256 | cut -d' ' -f1; }
fi
marker=__TAURI_BUNDLE_TYPE_VAR_
: > "$out"
for binary in "$@"; do
  if [ ! -f "$binary" ]; then
    echo "missing binary: $binary" >&2
    exit 1
  fi
  if [ -n "${BUNDLE_TYPES:-}" ] && grep -aq "${marker}UNK" "$binary"; then
    for type in $BUNDLE_TYPES; do
      if ! [[ "$type" =~ ^[A-Z]{3}$ ]]; then
        echo "bad bundle type: $type" >&2
        exit 2
      fi
      # Tauri replaces the first occurrence.
      sum="$(MARKER="$marker" TYPE="$type" perl -0777 -e '
        binmode STDIN; binmode STDOUT; $_ = <STDIN>; s/\Q$ENV{MARKER}\EUNK/$ENV{MARKER}$ENV{TYPE}/; print' \
        < "$binary" | hash)"
      printf '%s  %s\n' "$sum" "$(basename "$binary")" >> "$out"
    done
  else
    printf '%s  %s\n' "$(hash < "$binary")" "$(basename "$binary")" >> "$out"
  fi
done
cat "$out"
