"""Install and exercise disposable desktop builds on hosted runners."""

import http.client
import json
import os
import secrets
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


def local_api(runtime, route, body=None, headers=None):
    url = urllib.parse.urlsplit(runtime["url"])
    if url.hostname != "127.0.0.1" or url.scheme != "http":
        raise RuntimeError("unexpected management listener")
    conn = http.client.HTTPConnection(url.hostname, url.port, timeout=45)
    try:
        request_headers = {"Content-Type": "application/json", "Origin": f"http://{url.netloc}"}
        request_headers.update(headers or {})
        conn.request("GET" if body is None else "POST", url.path + "api/v1/" + route,
                     None if body is None else json.dumps(body), request_headers)
        response = conn.getresponse()
        if response.status >= 300:
            raise RuntimeError(f"{route} returned {response.status}")
        return json.loads(response.read() or b"null"), response.getheader("Set-Cookie", "").split(";")[0]
    finally:
        conn.close()


def app_pid(runtime):
    host, port = runtime["publicAddress"].rsplit(":", 1)
    if host != "127.0.0.1":
        raise RuntimeError("unexpected application listener")
    conn = http.client.HTTPConnection(host, int(port), timeout=10)
    try:
        conn.request("GET", "/lab/site/")
        response = conn.getresponse()
        if response.status != 200:
            raise RuntimeError(f"application unavailable after engine restart ({response.status})")
        return int(response.read())
    finally:
        conn.close()


def start_fixture(rt):
    _, cookie = local_api(rt, "setup", {"username": "owner", "password": secrets.token_hex(18),
                                        "setupCode": rt["setupCode"]})
    headers = {"Cookie": cookie}
    session, _ = local_api(rt, "session", headers=headers)
    headers["X-CSRF-Token"] = session["csrf"]
    local_api(rt, "environments", {"key": "lab", "name": "Lab"}, headers)
    script = ("require('node:http').createServer((req,res)=>res.end(String(process.pid)))"
              ".listen(Number(process.env.PORT), process.env.HOST);"
              "setTimeout(()=>process.exit(),180000).unref()")
    config = {"kind": "process", "path": str(Path(shutil.which("node")).resolve()),
              "args": ["-e", script], "health": "/"}
    local_api(rt, "environments/lab/apps", {"key": "site", "create": True, "config": config}, headers)
    local_api(rt, "environments/lab/apps/site/start", {}, headers)
    return app_pid(rt)


def verify_upgrade(shell, engine, old_engine, data, previous, expected):
    """Run a real older engine, first with service ownership, then in user mode."""
    verify_version(old_engine, previous)
    runtime = data / "runtime.json"
    log = data / "logs" / "desktop.log"
    env = {k: v for k, v in os.environ.items() if not k.startswith("NEOSCO_")}
    env.update(NEOSCO_DESKTOP_DATA_DIR=str(data), NEOSCO_PUBLIC_PORT="0")
    manager = {"win32": "windows", "darwin": "launchd", "linux": "systemd"}[sys.platform]
    for service in (True, False):
        old_env = dict(env, NEOSCO_SERVICE_MANAGER=manager if service else "")
        old = subprocess.Popen([old_engine, "serve", "--data-dir", data], env=old_env,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            wait("previous engine", runtime.exists)
            rt = json.loads(runtime.read_bytes())
            if rt["pid"] != old.pid or rt["version"] != previous:
                raise RuntimeError("wrong previous engine")
            if not service:
                pid = start_fixture(rt)
                run_desktop(shell, engine, data, expected, adopted_pid=pid)
                old.wait(timeout=15)
                print("Desktop replaced the old user engine and adopted the running application")
                continue
            offset = log.stat().st_size
            desktop = subprocess.Popen([shell], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                wait("host service upgrade notice",
                     lambda: b"prepare phase=ServiceMismatch" in log.read_bytes()[offset:])
                if old.poll() is not None or json.loads(runtime.read_bytes())["pid"] != old.pid:
                    raise RuntimeError("desktop replaced a service-owned engine")
                local_api(rt, "session")
                print("Desktop reported a version mismatch and preserved the service-owned engine")
            finally:
                desktop.terminate()
                desktop.wait(timeout=20)
        finally:
            if old.poll() is None:
                if runtime.exists():
                    current = json.loads(runtime.read_bytes())
                    if current["pid"] == old.pid:
                        local_api(current, "update-shutdown", {}, {"X-Neosco-Local-Token": current["localToken"]})
                old.wait(timeout=20)


def run_desktop(shell, engine, data, expected, *, seed=False, check_busy=None, adopted_pid=None):
    verify_version(engine, expected)
    env = {k: v for k, v in os.environ.items() if not k.startswith("NEOSCO_")}
    env["NEOSCO_DESKTOP_DATA_DIR"] = str(data)
    if seed:
        env.update(NEOSCO_PORT_START="32100", NEOSCO_PORT_END="32227", NEOSCO_BLOCK_SIZE="16")
    else:
        verify_state(data)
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
            if adopted_pid is not None and app_pid(rt) != adopted_pid:
                raise RuntimeError("desktop lost or duplicated the running app")
            if check_busy and owned:
                check_busy()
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
    if check_busy:
        # A closed window does not imply that the engine has exited.
        check_busy()
    if adopted_pid is not None:
        result, _ = local_api(rt, "service/stop-all", {"confirm": True}, {"X-Neosco-Local-Token": rt["localToken"]})
        if result["stopped"] != 1 or result["failed"]:
            raise RuntimeError("new engine did not control the adopted application")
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


def windows(root, data, previous, expected):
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
    license_text = Path("LICENSE").read_bytes()
    archive, = Path("dist").glob("*.zip")
    with zipfile.ZipFile(archive) as package:
        if package.read("LICENSE") != license_text:
            raise RuntimeError("incorrect portable license")
        raw = package.extract("neosco-launcher.exe", root)
        verify_version(raw, expected)
    installer, = Path("dist").glob("*-setup.exe")
    old, = Path("bin/previous").glob("*-setup.exe")
    shell, engine = install / "neosco-launcher-desktop.exe", install / "neosco-launcher.exe"
    uninstall = install / "Uninstall.exe"

    def check_install(version):
        if (not all(file.is_file() for file in (shell, engine, shortcut, uninstall))
                or (install / "LICENSE").read_bytes() != license_text
                or registered_version() != version.split("+")[0]):
            raise RuntimeError("incomplete installation or incorrect registration")
        verify_version(engine, version)

    subprocess.run([old.resolve(), "/S"], check=True, timeout=90)
    check_install(previous)
    # Run a copy synchronously to observe the uninstaller's own exit status.
    copy = root / "remove.exe"
    shutil.copyfile(uninstall, copy)

    def check_busy():
        for command in ([installer.resolve(), "/S"], f'"{copy}" /S _?={install}'):
            if subprocess.run(command, timeout=90).returncode != 2:
                raise RuntimeError("expected a busy installation refusal")
            check_install(previous)

    run_desktop(shell, engine, data, previous, seed=True, check_busy=check_busy)
    subprocess.run([installer.resolve(), "/S"], check=True, timeout=90)
    check_install(expected)
    old_zip, = Path("bin/previous").glob("*.zip")
    with zipfile.ZipFile(old_zip) as package:
        old_engine = Path(package.extract("neosco-launcher.exe", root / "old"))
    verify_upgrade(shell, engine, old_engine, data, previous, expected)
    subprocess.run([install / "Uninstall.exe", "/S"], check=True, timeout=90)
    try:
        wait("uninstaller", lambda: not install.exists() and not shortcut.exists() and registered_version() is None)
    except RuntimeError as exc:
        remaining = sorted(p.name for p in install.iterdir()) if install.exists() else []
        raise RuntimeError(
            f"{exc} (install_exists={install.exists()}, remaining={remaining}, "
            f"shortcut_exists={shortcut.exists()}, registered_version={registered_version()!r})"
        ) from exc


def verify_mac_service(root, app, previous, expected):
    """Exercise the shipped service script on a disposable hosted Mac only."""
    plist = Path("/Library/LaunchDaemons/com.neosco.launcher.plist")
    if plist.exists() or subprocess.run(
        ["/bin/launchctl", "print", "system/com.neosco.launcher"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    ).returncode == 0:
        raise RuntimeError("refusing to change an existing Mac service")
    installed = root / "Service.app"
    data = root / "service settings"
    data.mkdir(mode=0o700)
    runtime = data / "runtime.json"
    log = data / "logs" / "desktop.log"
    engine = installed / "Contents/Resources/neosco-launcher"
    shell = installed / "Contents/MacOS/neosco-launcher-desktop"
    script = Path("desktop/src-tauri/src/launchd_control.sh").read_text()

    def control(verb, pid):
        # Run the same AppleScript shell payload with CI authorization.
        command = json.dumps(f"set -- {verb} {pid}\n{script}")
        subprocess.run(["sudo", "-n", "/usr/bin/osascript", "-e", f"do shell script {command}"],
                       check=True, timeout=35)

    def ready(version, last_pid=None):
        wait("Mac service runtime", lambda: runtime.exists() and json.loads(runtime.read_bytes())["pid"] != last_pid)
        rt = json.loads(runtime.read_bytes())
        if rt.get("owner") != "desktop" or rt.get("serviceManager") != "launchd" or rt["version"] != version:
            raise RuntimeError("unexpected Mac service discovery")
        local_api(rt, "session")
        return rt

    def check_window(phase):
        offset = log.stat().st_size if log.exists() else 0
        env = dict(os.environ, NEOSCO_DESKTOP_DATA_DIR=str(data))
        desktop = subprocess.Popen([shell], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            wait(phase, lambda: log.exists() and f"prepare phase={phase}".encode() in log.read_bytes()[offset:])
        finally:
            desktop.terminate()
            desktop.wait(timeout=20)

    subprocess.run(["ditto", app.parent / "Previous.app", installed], check=True)
    subprocess.run(["sudo", "-n", engine, "service", "install", "--data-dir", data], check=True, timeout=30)
    try:
        old = ready(previous)
        child = start_fixture(old)
        installed.rename(root / "Old.app")
        subprocess.run(["ditto", app, installed], check=True)
        check_window("ServiceMismatch")
        control("restart", old["pid"])
        upgraded = ready(expected, old["pid"])
        check_window("Ready")
        if app_pid(upgraded) != child:
            raise RuntimeError("service upgrade lost the application process")
        control("stop", upgraded["pid"])
        wait("service stop", lambda: not runtime.exists())
        check_window("ServiceStopped")
        control("start", 0)
        started = ready(expected, upgraded["pid"])
        check_window("Ready")
        if app_pid(started) != child:
            raise RuntimeError("service stop and start replaced the application process")
        result, _ = local_api(started, "service/stop-all", {"confirm": True},
                              {"X-Neosco-Local-Token": started["localToken"]})
        if result["failed"] or result["stopped"] != 1:
            raise RuntimeError("service could not stop the adopted application")
        control("stop", started["pid"])
        print("Verified Mac service upgrade, stop, start and application adoption")
    finally:
        subprocess.run(["sudo", "-n", engine, "service", "uninstall"], check=True, timeout=30)


def macos(root, data, previous, expected):
    app = Path(os.environ["RUNNER_TEMP"]) / "Neosco Launcher.app"
    archive, = Path("dist").glob("*-universal.tar.gz")
    subprocess.run(["tar", "-xzf", archive, "-C", root, "neosco-launcher"], check=True)
    raw = root / "neosco-launcher"
    subprocess.run(["lipo", raw, "-verify_arch", "x86_64", "arm64"], check=True)
    verify_version(raw, expected)
    installed = root / "Neosco Launcher.app"
    for bundle, version in ((app.parent / "Previous.app", previous), (app, expected)):
        subprocess.run(["ditto", bundle, installed], check=True)
        subprocess.run(["codesign", "--verify", "--deep", "--strict", installed], check=True)
        shell = installed / "Contents/MacOS/neosco-launcher-desktop"
        engine = installed / "Contents/Resources/neosco-launcher"
        if version == previous:
            run_desktop(shell, engine, data, version, seed=True)
        else:
            old_engine = app.parent / "Previous.app/Contents/Resources/neosco-launcher"
            verify_upgrade(shell, engine, old_engine, data, previous, expected)
        shutil.rmtree(installed)
    verify_mac_service(root, app, previous, expected)


if __name__ == "__main__":
    if os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted" or sys.platform not in ("win32", "darwin"):
        raise SystemExit("Desktop installation checks require a disposable hosted desktop runner")
    previous = os.environ["PREVIOUS_VERSION"] + "+" + os.environ["COMMIT"][:12]
    expected = os.environ["VERSION"] + "+" + os.environ["COMMIT"][:12]
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        data = root / "operator settings"
        (windows if sys.platform == "win32" else macos)(root, data, previous, expected)
        verify_state(data)
        print("Desktop removal preserved operator settings and a valid database")
