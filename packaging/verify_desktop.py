"""Install and exercise disposable desktop builds on hosted runners."""

import http.client
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse
import zipfile
from pathlib import Path

from verify_linux import verify_state


def wait(description, check, seconds=45):
    deadline = time.monotonic() + seconds
    while not check():
        if time.monotonic() >= deadline:
            raise RuntimeError(f"timed out waiting for {description}")
        time.sleep(0.2)


def verify_version(binary, expected):
    identity = subprocess.check_output([binary, "version"], text=True, timeout=20)
    if identity.strip() != f"neosco-launcher {expected}":
        raise RuntimeError("packaged executable has incorrect version")


def wait_process_exit(pid, seconds=15):
    if sys.platform == "win32":
        import ctypes

        synchronize = 0x00100000
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
        kernel.OpenProcess.restype = ctypes.c_void_p
        kernel.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        kernel.WaitForSingleObject.restype = ctypes.c_uint32
        kernel.CloseHandle.argtypes = [ctypes.c_void_p]
        handle = kernel.OpenProcess(synchronize, False, pid)
        if not handle:
            if ctypes.get_last_error() != 87:
                raise RuntimeError("cannot query the launcher process")
            return
        try:
            if kernel.WaitForSingleObject(handle, int(seconds * 1000)) != 0:
                raise RuntimeError("launcher did not exit after shutdown")
        finally:
            kernel.CloseHandle(handle)
        return
    deadline = time.monotonic() + seconds
    while True:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return
        if time.monotonic() >= deadline:
            raise RuntimeError("launcher did not exit after shutdown")
        time.sleep(0.1)


def run_desktop(shell, engine, data, expected):
    verify_version(engine, expected)
    env = {k: v for k, v in os.environ.items() if not k.startswith("NEOSCO_")}
    env.update(NEOSCO_DESKTOP_DATA_DIR=str(data), NEOSCO_PORT_START="32100",
               NEOSCO_PORT_END="32227", NEOSCO_BLOCK_SIZE="16")
    runtime = data / "runtime.json"
    log = data / "logs" / "desktop.log"
    pid = None
    for owned in (True, False):
        offset = log.stat().st_size if log.exists() else 0
        process = subprocess.Popen([shell], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        def prepared():
            if process.poll() is not None:
                raise RuntimeError(f"desktop exited before preparation with status {process.returncode}")
            if not log.exists():
                return False
            record = log.read_bytes()[offset:].decode(errors="replace")
            if "prepare phase=Failed" in record:
                raise RuntimeError("desktop reported engine preparation failure")
            return "prepare phase=Ready" in record and f"owned={str(owned).lower()}" in record

        try:
            wait("desktop preparation", prepared)
            rt = json.loads(runtime.read_bytes())
            url = urllib.parse.urlsplit(rt["url"])
            if (rt.get("owner") != "desktop" or rt["version"] != expected or
                    url.hostname != "127.0.0.1" or not 32100 <= url.port < 32116):
                raise RuntimeError("unexpected desktop engine owner, version or port plan")
            if pid is not None and rt["pid"] != pid:
                raise RuntimeError("reopened desktop replaced the running engine")
            pid = rt["pid"]
            conn = http.client.HTTPConnection(url.hostname, url.port, timeout=10)
            try:
                conn.request("GET", url.path.rstrip("/") + "/readyz")
                response = conn.getresponse()
                body = json.load(response)
                if response.status != 200 or body["status"] != "ready" or body["version"] != expected:
                    raise RuntimeError("desktop engine is not ready")
            finally:
                conn.close()
        finally:
            # Simulate shell loss without closing the separately managed engine.
            if process.poll() is None:
                process.terminate()
            process.wait(timeout=20)
    print("Desktop started its packaged engine and reattached to the same process")
    conn = http.client.HTTPConnection(url.hostname, url.port, timeout=10)
    try:
        conn.request("POST", url.path.rstrip("/") + "/api/v1/update-shutdown", b"{}", {
            "Content-Type": "application/json", "Origin": f"http://{url.netloc}",
            "X-Neosco-Local-Token": rt["localToken"],
        })
        if conn.getresponse().status != 202:
            raise RuntimeError("test engine rejected shutdown")
    finally:
        conn.close()
    wait("engine shutdown", lambda: not runtime.exists())
    wait_process_exit(pid)
    verify_state(data)


def windows(root, data, expected):
    import winreg

    install = Path(os.environ["LOCALAPPDATA"]) / "Programs" / "Neosco Launcher"
    shortcut = Path(os.environ["APPDATA"]) / "Microsoft/Windows/Start Menu/Programs/Neosco Launcher.lnk"
    key = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\NeoscoLauncher"

    def registered_version():
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key) as entry:
                return winreg.QueryValueEx(entry, "DisplayVersion")[0]
        except FileNotFoundError:
            return None

    if install.exists() or shortcut.exists() or registered_version() is not None:
        raise RuntimeError("refusing to change an existing desktop installation")
    archive, = Path("dist").glob("*.zip")
    with zipfile.ZipFile(archive) as package:
        raw = package.extract("neosco-launcher.exe", root)
        verify_version(raw, expected)
    installer, = Path("dist").glob("*-setup.exe")
    subprocess.run([installer.resolve(), "/S"], check=True, timeout=90)
    if not shortcut.is_file() or registered_version() != os.environ["VERSION"]:
        raise RuntimeError("missing shortcut or incorrect installation registration")
    run_desktop(install / "neosco-launcher-desktop.exe", install / "neosco-launcher.exe", data, expected)
    subprocess.run([install / "Uninstall.exe", "/S"], check=True, timeout=90)
    wait("uninstaller", lambda: not install.exists() and not shortcut.exists() and registered_version() is None)


def macos(root, data, expected):
    app = Path(os.environ["RUNNER_TEMP"]) / "Neosco Launcher.app"
    archive, = Path("dist").glob("*-universal.tar.gz")
    subprocess.run(["tar", "-xzf", archive, "-C", root, "neosco-launcher"], check=True)
    raw = root / "neosco-launcher"
    subprocess.run(["lipo", raw, "-verify_arch", "x86_64", "arm64"], check=True)
    verify_version(raw, expected)
    run_desktop(app / "Contents/MacOS/neosco-launcher-desktop",
                app / "Contents/Resources/neosco-launcher", data, expected)
    shutil.rmtree(app)


if __name__ == "__main__":
    if os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted" or sys.platform not in ("win32", "darwin"):
        raise SystemExit("Desktop installation checks require a disposable hosted desktop runner")
    expected = os.environ["VERSION"] + "+" + os.environ["COMMIT"][:12]
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        data = root / "operator settings"
        (windows if sys.platform == "win32" else macos)(root, data, expected)
        verify_state(data)
        print("Desktop removal preserved operator settings and a valid database")
