# Launcher service installation

The launcher must survive logout and reboot. Install it as a service; do not run
it from a terminal in production.

All platforms share the same behavior: the launcher is restarted, the app
children are not killed, and the new launcher adopts them.

## Linux (systemd)

```bash
sudo useradd --system --home /var/lib/neosco --shell /usr/sbin/nologin neosco
sudo install -d -o neosco -g neosco /var/lib/neosco /var/lib/neosco/artifacts /var/lib/neosco/logs
sudo install -m 0755 neosco-launcher /usr/local/bin/neosco-launcher
sudo install -d /etc/neosco
sudo install -m 0644 neosco-launcher.service /etc/systemd/system/neosco-launcher.service
sudo systemctl daemon-reload
sudo systemctl enable --now neosco-launcher
```

Create `/etc/neosco/launcher.env` for secrets:

```text
NEOSCO_PROXY_KEY=<generated>
NEOSCO_LAUNCHER_ADMIN_TOKEN=<generated>
# Optional: configure the private artifact source here, or enter it in the UI.
NEOSCO_RELEASE_URL=<your-private-artifact-domain>
NEOSCO_RELEASE_REPO=<client-repository>
NEOSCO_RELEASE_TOKEN=<read-only-repository-token>
NEOSCO_PUBLIC_SCHEME=https
NEOSCO_TRUSTED_PROXIES=10.0.0.0/8,192.168.0.0/16
# Optional in-launcher TLS termination:
# NEOSCO_TLS_CERT=/etc/neosco/tls/fullchain.pem
# NEOSCO_TLS_KEY=/etc/neosco/tls/privkey.pem
# Match the PostgreSQL client major to the server:
# NEOSCO_PG_DUMP=/usr/lib/postgresql/17/bin/pg_dump
# NEOSCO_PG_RESTORE=/usr/lib/postgresql/17/bin/pg_restore
```

`KillMode=process` is deliberate. Only the launcher process is restarted; child
apps survive and are re-adopted.

## macOS (launchd)

For normal desktop use, install the universal desktop `.dmg` from GitHub
Releases. The launchd section below is only for a headless service
installation.

```bash
sudo install -m 0755 neosco-launcher /usr/local/bin/neosco-launcher
sudo install -d /usr/local/var/neosco
sudo install -m 0644 com.neosco.launcher.plist /Library/LaunchDaemons/
sudo launchctl bootstrap system /Library/LaunchDaemons/com.neosco.launcher.plist
```

`AbandonProcessGroup` is deliberate, for the same reason as systemd's
`KillMode=process`.

## Windows (NSSM)

Windows does not run a plain executable as a service. Use [NSSM](https://nssm.cc/):

```powershell
# Place neosco-launcher.exe and install-windows.ps1 in the same directory.
# Run as Administrator. The script installs NSSM with Chocolatey if needed.
.\install-windows.ps1
```

Why NSSM instead of WinSW: WinSW terminates the whole process tree on service
restart. NSSM with `AppKillProcessTree 0` and `AppStopMethodSkip 7` terminates
only the launcher, so the app survives and is re-adopted on the next start.
That exact behavior is exercised on a GitHub Windows runner.

Data stays under `%ProgramData%\Neosco`. On an intentional full shutdown, stop the
environments first; NSSM does not kill the app children.

## Docker

Container image updates replace the whole container and therefore stop the
app. Run them as maintenance updates. The in-app launcher binary update is
for native service installations; inside a container, update the image tag instead.

## Verification

Use [VERIFY.md](VERIFY.md) on each real host. It records the cross-platform
acceptance checks for service restart and app adoption.

## Notes

- The reserved launcher path is `/neosco-launcher/`.
- The launcher must be the only process listening on the public port.
- Process components bind loopback only.
- Keep `/var/lib/neosco` or `%ProgramData%\Neosco` on persistent storage.
