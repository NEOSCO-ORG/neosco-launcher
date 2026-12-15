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
  rustup target add "$target"
  cargo build --locked --release --target "$target" --manifest-path desktop/src-tauri/Cargo.toml
done
lipo -create "$out"/neosco-launcher-darwin-{amd64,arm64} -output "$work/archive/neosco-launcher"
cp "$work/archive/neosco-launcher" "$app/Contents/Resources/"
cp LICENSE "$work/archive/"
tar -czf "$out/neosco-launcher-$VERSION-macos-universal.tar.gz" -C "$work/archive" neosco-launcher LICENSE
lipo -create desktop/src-tauri/target/{x86_64,aarch64}-apple-darwin/release/neosco-launcher-desktop -output "$app/Contents/MacOS/neosco-launcher-desktop"
cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleDisplayName</key><string>Neosco Launcher</string>
<key>CFBundleName</key><string>Neosco Launcher</string>
<key>CFBundleIdentifier</key><string>com.neosco.launcher</string>
<key>CFBundleExecutable</key><string>neosco-launcher-desktop</string>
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
hdiutil create -volname "Neosco Launcher" -srcfolder "$work/image" -format UDZO "$out/neosco-launcher-$VERSION-macos-universal.dmg"
