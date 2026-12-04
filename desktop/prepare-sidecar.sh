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
engine="$root/target/$profile/neosco-launcher$ext"
expected="$(sed -n 's/^version = "\(.*\)"/\1/p' "$root/Cargo.toml" | head -1)"
actual="$("$engine" --version | awk '{print $2}')"
if [ "$actual" != "$expected" ]; then
  echo "engine version $actual does not match package version $expected" >&2
  echo "run: cargo build --profile $profile --locked" >&2
  exit 1
fi
mkdir -p "$here/src-tauri/binaries"
cp "$engine" "$here/src-tauri/binaries/neosco-launcher-$triple$ext"
chmod +x "$here/src-tauri/binaries/neosco-launcher-$triple$ext" 2>/dev/null || true
echo "sidecar: $here/src-tauri/binaries/neosco-launcher-$triple$ext"
