#!/usr/bin/env bash
# Build one raw updater executable. Packages receive a separately owned engine.
set -euo pipefail
os="${1:?target OS}"
arch="${2:?target architecture}"
out="${3:?output directory}"
owner="${4:-}"
: "${VERSION:?release version}" "${COMMIT:?source revision}" "${UPDATE_PUBLIC_KEY:?update public key}"
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && "$COMMIT" =~ ^[0-9a-f]{40}$ ]]
[[ "$UPDATE_PUBLIC_KEY" =~ ^[A-Za-z0-9+/]{43}=$ ]]
case "$owner" in package|desktop|"") ;; *) exit 1 ;; esac
case "$os/$arch" in linux/amd64|linux/arm64|darwin/amd64|darwin/arm64|windows/amd64) ;; *) exit 1 ;; esac
mkdir -p "$out"
engine="neosco-launcher-$os-$arch"
if [[ "$os" == windows ]]; then engine+=".exe"; fi
flags="-s -w -X main.version=$VERSION+${COMMIT:0:12} -X main.updatePublicKey=$UPDATE_PUBLIC_KEY"
if [[ -n "$owner" ]]; then
  flags+=" -X github.com/NEOSCO-ORG/neosco-launcher/internal/update.installOwner=$owner"
fi
CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -buildvcs=false -trimpath -ldflags "$flags" -o "$out/$engine" ./cmd/neosco-launcher
