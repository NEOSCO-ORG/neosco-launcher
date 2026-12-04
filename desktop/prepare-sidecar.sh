#!/usr/bin/env bash
# Copy the launcher engine to the target-triple name Tauri expects.
set -euo pipefail
profile="${1:-release}"
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/.." && pwd)"
triple="$(rustc -vV | sed -n 's/^host: //p')"
ext=""
case "$triple" in
  *windows*) ext=".exe" ;;
esac
mkdir -p "$here/src-tauri/binaries"
cp "$root/target/$profile/sma-launcher$ext" "$here/src-tauri/binaries/sma-launcher-$triple$ext"
chmod +x "$here/src-tauri/binaries/sma-launcher-$triple$ext" 2>/dev/null || true
echo "sidecar: $here/src-tauri/binaries/sma-launcher-$triple$ext"
