#!/bin/bash
# Install the launcher as a launchd service. Requires the administrator password.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
PLIST=/Library/LaunchDaemons/com.wiseneosco.sma.launcher.plist
KEY="$(openssl rand -hex 32)"
TMP="$(mktemp)"

sudo install -d /usr/local/bin /usr/local/var/sma/artifacts /usr/local/var/sma/logs
sudo install -m 0755 "$HERE/sma-launcher" /usr/local/bin/sma-launcher

# Bind to loopback for a local install, use plain HTTP, and generate the proxy key.
sed \
  -e 's|0\.0\.0\.0:8080|127.0.0.1:8080|' \
  -e "s|replace-with-a-generated-key|$KEY|" \
  -e 's|<string>https</string>|<string>http</string>|' \
  "$HERE/com.wiseneosco.sma.launcher.plist" > "$TMP"
sudo install -m 0644 "$TMP" "$PLIST"
rm -f "$TMP"

sudo launchctl bootout system "$PLIST" 2>/dev/null || true
sudo launchctl bootstrap system "$PLIST"

echo
echo "SMA Launcher installed."
echo "Open http://localhost:8080/neosco-launcher/"
