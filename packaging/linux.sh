#!/usr/bin/env bash
set -euo pipefail
export ARCH="${1:?target architecture}"
out="${2:?output directory}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
bash packaging/engine.sh linux "$ARCH" "$out"
install -m755 "$out/neosco-launcher-linux-$ARCH" "$work/neosco-launcher"
cp LICENSE "$work/"
tar -czf "$out/neosco-launcher-$VERSION-linux-$ARCH.tar.gz" -C "$work" neosco-launcher LICENSE
tar -xOzf "$out/neosco-launcher-$VERSION-linux-$ARCH.tar.gz" LICENSE | cmp LICENSE -
bash packaging/engine.sh linux "$ARCH" "$work" package
export ENGINE="$work/neosco-launcher-linux-$ARCH"
python3 -c 'import os, pathlib, string; print(string.Template(pathlib.Path("packaging/nfpm.yaml").read_text()).substitute(os.environ))' > "$work/package.yaml"
for format in deb rpm; do
  nfpm package --config "$work/package.yaml" --packager "$format" --target "$out/neosco-launcher-$VERSION-linux-$ARCH.$format"
done
