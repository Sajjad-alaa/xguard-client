#!/usr/bin/env bash
# Checks that a packaged service accepts the client binaries packaged with it: the SHA-256 of each
# binary must be in the manifest embedded in the service. Without that the service refuses every
# request of a normal user ("does not match this release") and nobody can connect.
#
# Usage: scripts/check-client-manifest.sh <service binary> <client binary>...
# Run it on files taken out of the finished package, not on the build output.
set -euo pipefail
if [ "$#" -lt 2 ]; then
  echo "usage: $0 <service binary> <client binary>..." >&2
  exit 2
fi
service="$1"
shift
failed=0
for binary in "$@"; do
  sum="$(sha256sum < "$binary" | cut -d' ' -f1)"
  if grep -aqF "$sum  $(basename "$binary")" "$service"; then
    echo "ok: $binary ($sum)"
  else
    echo "error: the service does not know $binary ($sum)" >&2
    failed=1
  fi
done
exit "$failed"
