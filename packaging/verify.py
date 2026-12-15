"""Require the published file list, checksums and hosting digests to agree."""

import hashlib
import json
import os
import sys
from pathlib import Path


def verify(directory, release, version):
    base = "neosco-launcher-" + version
    expected = {"update.json", "SHA256SUMS", "neosco-launcher-windows-amd64.exe",
                base + "-windows-amd64.zip", base + "-windows-amd64-setup.exe",
                base + "-macos-universal.dmg", base + "-macos-universal.tar.gz"}
    for arch in ("arm64", "amd64"):
        expected.update({"neosco-launcher-linux-" + arch, "neosco-launcher-darwin-" + arch})
        for suffix in ("tar.gz", "deb", "rpm"):
            expected.add(f"{base}-linux-{arch}.{suffix}")
    assets = {asset["name"]: asset["digest"] for asset in release["assets"]}
    if len(assets) != len(release["assets"]):
        raise ValueError("duplicate asset name")
    files = {file.name for file in directory.iterdir()}
    if set(assets) != expected or files != expected or release["tag_name"] != "v" + version:
        raise ValueError("published artifact set or tag differs from the release plan")
    checks = {}
    for line in (directory / "SHA256SUMS").read_text().splitlines():
        digest, name = line.split("  ", 1)
        if name in checks:
            raise ValueError("duplicate checksum")
        checks[name] = digest
    if set(checks) != expected - {"SHA256SUMS"}:
        raise ValueError("incorrect checksum inventory")
    for name, remote in assets.items():
        with (directory / name).open("rb") as file:
            actual = hashlib.file_digest(file, "sha256").hexdigest()
        if remote != "sha256:" + actual or checks.get(name, actual) != actual:
            raise ValueError("digest mismatch for " + name)


if __name__ == "__main__":
    verify(Path(sys.argv[1]), json.loads(Path(sys.argv[2]).read_bytes()), os.environ["VERSION"])
