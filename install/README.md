# Launcher service installation

The launcher must survive logout and reboot. Install it as a service; do not run
it from a terminal in production.

All platforms share the same behavior: the launcher is restarted, the backend
children are not killed, and the new launcher adopts them.

## Linux (systemd)

```bash
sudo useradd --system --home /var/lib/sma --shell /usr/sbin/nologin sma
sudo install -d -o sma -g sma /var/lib/sma /var/lib/sma/artifacts /var/lib/sma/logs
sudo install -m 0755 sma-launcher /usr/local/bin/sma-launcher
sudo install -d /etc/sma
sudo install -m 0644 sma-launcher.service /etc/systemd/system/sma-launcher.service
sudo systemctl daemon-reload
sudo systemctl enable --now sma-launcher
```

Create `/etc/sma/launcher.env` for secrets:

```text
SMA_PROXY_KEY=<generated>
SMA_LAUNCHER_ADMIN_TOKEN=<generated>
# Optional: configure the private artifact source here, or enter it in the UI.
SMA_RELEASE_URL=<your-private-artifact-domain>
SMA_RELEASE_REPO=<client-repository>
SMA_RELEASE_TOKEN=<read-only-repository-token>
SMA_PUBLIC_SCHEME=https
SMA_TRUSTED_PROXIES=10.0.0.0/8,192.168.0.0/16
# Optional in-launcher TLS termination:
# SMA_TLS_CERT=/etc/sma/tls/fullchain.pem
# SMA_TLS_KEY=/etc/sma/tls/privkey.pem
# Match the PostgreSQL client major to the server:
# SMA_PG_DUMP=/usr/lib/postgresql/17/bin/pg_dump
# SMA_PG_RESTORE=/usr/lib/postgresql/17/bin/pg_restore
```

`KillMode=process` is deliberate. Only the launcher process is restarted; child
backends survive and are re-adopted.

## macOS (launchd)

```bash
sudo install -m 0755 sma-launcher /usr/local/bin/sma-launcher
sudo install -d /usr/local/var/sma
sudo install -m 0644 com.wiseneosco.sma.launcher.plist /Library/LaunchDaemons/
sudo launchctl bootstrap system /Library/LaunchDaemons/com.wiseneosco.sma.launcher.plist
```

`AbandonProcessGroup` is deliberate, for the same reason as systemd's
`KillMode=process`.

## Windows (NSSM)

Windows does not run a plain executable as a service. Use [NSSM](https://nssm.cc/):

```powershell
# Place sma-launcher.exe and install-windows.ps1 in the same directory.
# Run as Administrator. The script installs NSSM with Chocolatey if needed.
.\install-windows.ps1
```

Why NSSM instead of WinSW: WinSW terminates the whole process tree on service
restart. NSSM with `AppKillProcessTree 0` and `AppStopMethodSkip 7` terminates
only the launcher, so the backend survives and is re-adopted on the next start.
That exact behavior is exercised on a GitHub Windows runner.

Data stays under `%ProgramData%\SMA`. On an intentional full shutdown, stop the
environments first; NSSM does not kill the backend children.

## Docker

Container image updates replace the whole container and therefore stop the
backend. Run them as maintenance updates. The in-app launcher binary update is
for native service installations; inside a container, update the image tag instead.

## Verification

Use [VERIFY.md](VERIFY.md) on each real host. It records the cross-platform
acceptance checks for service restart and backend adoption.

## Notes

- The reserved launcher path is `/neosco-launcher/`.
- The launcher must be the only process listening on the public port.
- Backends bind loopback only.
- Keep `/var/lib/sma` or `%ProgramData%\SMA` on persistent storage.
