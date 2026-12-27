#!/usr/bin/env bash
set -euo pipefail
out="${1:?output directory}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
app="$work/image/Neosco Launcher.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources" "$work/archive"
for arch in amd64 arm64; do
  bash packaging/engine.sh darwin "$arch" "$out"
  codesign --force --sign - "$out/neosco-launcher-darwin-$arch"
done
for target in x86_64-apple-darwin aarch64-apple-darwin; do
  if ! rustup target list --installed | grep -Fxq "$target"; then
    rustup target add "$target"
  fi
  cargo build --locked --release --target "$target" --manifest-path desktop/src-tauri/Cargo.toml
done
lipo -create "$out"/neosco-launcher-darwin-{amd64,arm64} -output "$work/archive/neosco-launcher"
cp "$work/archive/neosco-launcher" "$app/Contents/Resources/"
cp LICENSE "$app/Contents/Resources/"
cp desktop/src-tauri/icons/icon.icns "$app/Contents/Resources/AppIcon.icns"
cp LICENSE "$work/archive/"
tar -czf "$out/neosco-launcher-$VERSION-macos-universal.tar.gz" -C "$work/archive" neosco-launcher LICENSE
tar -xOzf "$out/neosco-launcher-$VERSION-macos-universal.tar.gz" LICENSE | cmp LICENSE -
lipo -create desktop/src-tauri/target/{x86_64,aarch64}-apple-darwin/release/neosco-launcher-desktop -output "$app/Contents/MacOS/neosco-launcher-desktop"
cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
<key>CFBundleDisplayName</key><string>Neosco Launcher</string>
<key>CFBundleName</key><string>Neosco Launcher</string>
<key>CFBundleIdentifier</key><string>com.neosco.launcher</string>
<key>CFBundleExecutable</key><string>neosco-launcher-desktop</string>
<key>CFBundleIconFile</key><string>AppIcon</string>
<key>CFBundleIconName</key><string>AppIcon</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>$VERSION</string>
<key>CFBundleVersion</key><string>$VERSION</string>
<key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST
plutil -lint "$app/Contents/Info.plist"
codesign --force --sign - "$app/Contents/Resources/neosco-launcher"
codesign --force --sign - "$app"
codesign --verify --strict --deep "$app"
ln -s /Applications "$work/image/Applications"
cp desktop/src-tauri/icons/icon.icns "$work/image/.VolumeIcon.icns"
if command -v SetFile >/dev/null 2>&1; then
  SetFile -a C "$work/image"
fi
size_mb=$(find "$work/image" -type f -exec stat -f %z {} + | awk '{ total += $1 } END { printf "%d", total / 1048576 + 128 }')
if [[ "$size_mb" -lt 256 ]]; then size_mb=256; fi
dmg="$out/neosco-launcher-$VERSION-macos-universal.dmg"
rm -f "$dmg"
sync
attempt=1
until hdiutil create -volname "Neosco Launcher" -srcfolder "$work/image" -size "${size_mb}m" -format UDZO -ov "$dmg"; do
  if [[ "$attempt" -ge 3 ]]; then exit 1; fi
  rm -f "$dmg"
  sync
  sleep $((attempt * 5))
  attempt=$((attempt + 1))
done
