#!/bin/bash
# Start the launcher in the foreground and open the local UI.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
DATA="$HOME/Library/Application Support/Neosco Launcher"
mkdir -p "$DATA/artifacts" "$DATA/logs"

( sleep 2; open "http://127.0.0.1:8080/neosco-launcher/" >/dev/null 2>&1 || true ) &

exec "$HERE/neosco-launcher" \
  --auth password \
  --listen 127.0.0.1:8080 \
  --state "$DATA/launcher.db" \
  --artifacts "$DATA/artifacts" \
  --logs "$DATA/logs"
