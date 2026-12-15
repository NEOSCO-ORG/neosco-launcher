"""Install two package revisions in private roots and check the real engine and state."""

import argparse
import http.client
import json
import os
import sqlite3
import subprocess
import tempfile
import time
import urllib.parse
from pathlib import Path

NAME = "neosco-launcher"


def verify_engine(executable, data, expected, seed):
    version = subprocess.check_output([executable, "version"], text=True).strip()
    if version != f"{NAME} {expected}":
        raise RuntimeError(f"unexpected installed engine version {version}")
    env = {k: v for k, v in os.environ.items() if not k.startswith("NEOSCO_")}
    if seed:
        env.update(NEOSCO_PORT_START="32100", NEOSCO_PORT_END="32227", NEOSCO_BLOCK_SIZE="16")
    # The second installation must recover the nondefault port plan from disk.
    process = subprocess.Popen([executable, "serve", "--data-dir", data], env=env,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise RuntimeError("installed launcher exited before readiness")
            try:
                runtime = json.loads((data / "runtime.json").read_bytes())
                if runtime.get("pid") == process.pid:
                    break
            except FileNotFoundError:
                pass
            time.sleep(0.1)
        else:
            raise RuntimeError("installed launcher did not publish its runtime")
        url = urllib.parse.urlsplit(runtime["url"])
        if (runtime.get("owner") != "package" or runtime["version"] != expected
                or url.hostname != "127.0.0.1" or not 32100 <= url.port < 32116):
            raise RuntimeError("incorrect package owner, identity or port plan")
        conn = http.client.HTTPConnection(url.hostname, url.port, timeout=10)
        try:
            conn.request("GET", url.path.rstrip("/") + "/readyz")
            response = conn.getresponse()
            body = json.load(response)
            if response.status != 200 or body["status"] != "ready" or body["version"] != expected:
                raise RuntimeError("installed engine was not ready")
        finally:
            conn.close()
    finally:
        process.terminate()
        try:
            process.wait(timeout=30)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            raise
    if process.returncode != 0:
        raise RuntimeError("installed engine did not stop cleanly")


def verify_state(data):
    db = sqlite3.connect((data / "state.db").as_uri() + "?mode=ro", uri=True)
    try:
        ports = db.execute("SELECT first_port,last_port,block_size FROM settings WHERE id=1").fetchone()
        if ports != (32100, 32227, 16) or db.execute("PRAGMA quick_check").fetchone() != ("ok",):
            raise RuntimeError("operator settings changed or database damaged")
    finally:
        db.close()


def exercise(root, fmt, revisions):
    repository = Path(__file__).resolve().parents[1]
    executable = root / "usr/bin" / NAME
    license_file = root / "usr/share/doc" / NAME / "LICENSE"
    icon_file = root / "usr/share/icons/hicolor/512x512/apps" / (NAME + ".png")
    desktop_file = root / "usr/share/applications" / (NAME + ".desktop")
    data = root / "var/lib" / NAME
    if fmt == "deb":
        (root / "var/lib/dpkg").mkdir(parents=True)
        (root / "var/lib/dpkg/status").touch()
        manager = ["dpkg", "--root=" + str(root)]
    else:
        manager = ["rpm", "--root", str(root), "--dbpath", "/var/lib/rpm"]
        subprocess.run(["rpmdb", *manager[1:], "--initdb"], check=True)

    for i, (directory, expected) in enumerate(revisions):
        package, = directory.glob(f"*.{fmt}")
        option = "--upgrade" if i and fmt == "rpm" else "--install"
        subprocess.run(manager + [option, package.resolve()], check=True)
        if license_file.read_bytes() != (repository / "LICENSE").read_bytes():
            raise RuntimeError("incorrect installed license")
        if icon_file.read_bytes() != (repository / "desktop/src-tauri/icons/icon.png").read_bytes():
            raise RuntimeError("incorrect installed icon")
        if "Icon=neosco-launcher" not in desktop_file.read_text():
            raise RuntimeError("desktop entry does not use the launcher icon")
        if i:
            verify_state(data)
        verify_engine(executable, data, expected, i == 0)
        verify_state(data)
    subprocess.run(manager + ["--purge" if fmt == "deb" else "--erase", NAME], check=True)
    if executable.exists() or license_file.exists() or icon_file.exists() or desktop_file.exists():
        raise RuntimeError("package files left behind")
    verify_state(data)
    print(f"{fmt} install, upgrade, removal and state preservation passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("before_version")
    parser.add_argument("after", type=Path)
    parser.add_argument("after_version")
    args = parser.parse_args()
    for kind in ("deb", "rpm"):
        with tempfile.TemporaryDirectory() as tmp:
            exercise(Path(tmp), kind, [(args.before, args.before_version), (args.after, args.after_version)])
