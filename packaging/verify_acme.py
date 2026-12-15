"""Exercise issuance, automatic renewal and offline cache reuse on loopback."""

import argparse
import contextlib
import http.client
import json
import os
import socket
import ssl
import subprocess
import tempfile
import time
from pathlib import Path

HOST = "127.0.0.1"
NAME = "site.example.test"


def ports(count):
    with contextlib.ExitStack() as stack:
        listeners = [stack.enter_context(socket.socket()) for _ in range(count)]
        for listener in listeners:
            listener.bind((HOST, 0))
        return [listener.getsockname()[1] for listener in listeners]


@contextlib.contextmanager
def process(command, env):
    with subprocess.Popen(command, env=env, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL) as child:
        try:
            yield child
        finally:
            child.terminate()
            try:
                child.wait(timeout=15)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
                raise


def until(child, check, description, timeout=30):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if child.poll() is not None:
            raise RuntimeError(f"{child.args[0]} exited before {description}")
        try:
            value = check()
            if value:
                return value
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(0.25)
    raise RuntimeError(f"timed out waiting for {description}")


def exercise(engine, root):
    directory, management, dns, public = ports(4)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("NEOSCO_", "PEBBLE_"))}
    cert = root / "authority.pem"
    key = root / "authority.key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                    "-nodes", "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:" + HOST,
                    "-keyout", key, "-out", cert, "-days", "1"], check=True, stderr=subprocess.DEVNULL)
    settings = root / "pebble.json"
    settings.write_text(json.dumps({"pebble": {
        "listenAddress": f"{HOST}:{directory}", "managementListenAddress": f"{HOST}:{management}",
        "certificate": str(cert), "privateKey": str(key), "tlsPort": public,
        "profiles": {"default": {"description": "renewal test", "validityPeriod": 36}},
    }}))
    env.update(PEBBLE_VA_NOSLEEP="1", PEBBLE_WFE_NONCEREJECT="0", PEBBLE_AUTHZREUSE="0")
    launcher_env = dict(env, SSL_CERT_FILE=str(cert), NO_PROXY=HOST,
                        NEOSCO_PUBLIC_TLS="acme", NEOSCO_PUBLIC_PORT=str(public),
                        NEOSCO_ACME_DIRECTORY=f"https://{HOST}:{directory}/dir",
                        NEOSCO_ACME_ACCEPT_TERMS="yes", NEOSCO_ACME_HOSTS=NAME)
    launcher = [engine, "serve", "--data-dir", root / "state"]
    dns_addr = f"{HOST}:{dns}"

    def authority_root():
        conn = http.client.HTTPSConnection(HOST, management, timeout=3,
                                           context=ssl.create_default_context(cafile=cert))
        try:
            conn.request("GET", "/roots/0")
            response = conn.getresponse()
            if response.status == 200:
                return response.read().decode()
        finally:
            conn.close()

    def handshake():
        with socket.create_connection((HOST, public), timeout=8) as conn:
            with trust.wrap_socket(conn, server_hostname=NAME) as tls:
                return tls.getpeercert()

    with process(["pebble-challtestsrv", "-dnsserver", dns_addr, "-defaultIPv6", "",
                  "-management", HOST + ":0", "-http01=", "-https01=", "-tlsalpn01=", "-doh="],
                 env) as resolver, process(["pebble", "-config", settings, "-dnsserver", dns_addr], env) as ca:
        pem = until(ca, authority_root, "local authority")
        trust = ssl.create_default_context(cadata=pem)
        if resolver.poll() is not None:
            raise RuntimeError("local DNS server failed")
        with process(launcher, launcher_env) as first:
            original = until(first, handshake, "initial issuance")
            expiry = ssl.cert_time_to_seconds(original["notAfter"])
            print("Issued a trusted certificate for the test hostname", flush=True)

            def renewal():
                leaf = handshake()
                if (leaf["serialNumber"] != original["serialNumber"]
                        and ssl.cert_time_to_seconds(leaf["notAfter"]) > expiry):
                    return leaf

            renewed = until(first, renewal, "renewal before expiry", expiry - time.time())
            if time.time() >= expiry:
                raise RuntimeError("the original certificate expired before replacement")
            print("Renewed before expiry without restarting the launcher", flush=True)

    # Both the DNS fixture and the authority are now offline.
    with process(launcher, launcher_env) as restarted:
        cached = until(restarted, handshake, "offline certificate reuse", 15)
        if cached["serialNumber"] != renewed["serialNumber"]:
            raise RuntimeError("renewed certificate was not reused")
    print("Reused the renewed certificate from disk with the authority offline")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("engine", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        exercise(args.engine.resolve(strict=True), Path(tmp))
