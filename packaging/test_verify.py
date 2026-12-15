import hashlib
import tempfile
import unittest
from pathlib import Path

from verify import verify


class ReleaseInventory(unittest.TestCase):
    def test_digests(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            names = ["update.json", "neosco-launcher-windows-amd64.exe"]
            names += ["neosco-launcher-1.0.0-" + suffix for suffix in
                      ("windows-amd64.zip", "windows-amd64-setup.exe",
                       "macos-universal.tar.gz", "macos-universal.dmg")]
            for arch in ("amd64", "arm64"):
                names += [f"neosco-launcher-{os}-{arch}" for os in ("linux", "darwin")]
                names += [f"neosco-launcher-1.0.0-linux-{arch}.{ext}" for ext in ("tar.gz", "deb", "rpm")]
            for name in names:
                (directory / name).write_text(name)

            def digest(name):
                return hashlib.sha256((directory / name).read_bytes()).hexdigest()

            (directory / "SHA256SUMS").write_text("".join(digest(n) + "  " + n + "\n" for n in names))
            assets = [{"name": n, "digest": "sha256:" + digest(n)} for n in names + ["SHA256SUMS"]]
            release = {"assets": assets, "tag_name": "v1.0.0"}
            verify(directory, release, "1.0.0")
            with self.assertRaises(ValueError):
                verify(directory, dict(release, assets=assets[:-1]), "1.0.0")
            (directory / names[0]).write_text("different content")
            with self.assertRaises(ValueError):
                verify(directory, release, "1.0.0")
