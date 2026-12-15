#!/usr/bin/env bash
set -euo pipefail
mountpoint="$(mktemp -d)"
hdiutil attach -readonly -nobrowse -mountpoint "$mountpoint" "${1:?DMG path}"
trap 'hdiutil detach "$mountpoint"; rmdir "$mountpoint"' EXIT
app="$mountpoint/Neosco Launcher.app"
test -d "$app"
cmp LICENSE "$app/Contents/Resources/LICENSE"
test "$(plutil -extract CFBundleIconFile raw "$app/Contents/Info.plist")" = "AppIcon"
cmp desktop/src-tauri/icons/icon.icns "$app/Contents/Resources/AppIcon.icns"
test -z "$(find "$mountpoint" -name '*.command' -print -quit)"
lipo "$app/Contents/MacOS/neosco-launcher-desktop" -verify_arch x86_64 arm64
lipo "$app/Contents/Resources/neosco-launcher" -verify_arch x86_64 arm64
codesign --verify --deep --strict "$app"
test "$("$app/Contents/Resources/neosco-launcher" version)" = "neosco-launcher $VERSION+${COMMIT:0:12}"
if [[ -n "${2:-}" ]]; then
  test ! -e "$2"
  ditto "$app" "$2"
  codesign --verify --deep --strict "$2"
fi
