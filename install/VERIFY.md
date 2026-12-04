# Service verification checklist

Run this on each real host before declaring the launcher production-ready. These
steps cannot be executed on a Linux CI host for Windows or macOS.

## Common checks

1. Install the service with the platform instructions in `README.md`.
2. Confirm one listener and the launcher UI:
   - `GET /neosco-launcher/` returns the UI or login page.
   - `GET /neosco-launcher/api/v1/status` succeeds with the configured admin token.
3. Create an environment and start it:
   - manager and backend routes return 200;
   - `GET /<slug>/sma-backend/actuator/health` is UP.
4. Record the backend PID from `GET /<slug>/status`.
5. Restart only the launcher service.
6. Confirm:
   - the backend PID is unchanged;
   - the launcher re-adopts it;
   - manager and backend routes still work.
7. Stop the service. Confirm the desired state is `STOPPED` and the backend is not
   restarted after a reboot.

## Windows

```powershell
Get-Service sma-launcher
Restart-Service sma-launcher
Start-Sleep -Seconds 3
Get-Service sma-launcher
```

Verify the backend PID before and after `Restart-Service`. The shipped NSSM setup
uses `AppKillProcessTree 0`; a PID change is a failure.

Self-update:

```powershell
sma-launcher.exe --check-launcher-update --update-repo NEOSCO-ORG/neosco-launcher
sma-launcher.exe --update-launcher --update-repo NEOSCO-ORG/neosco-launcher
Restart-Service sma-launcher
```

## macOS

```bash
sudo launchctl print system/com.wiseneosco.sma.launcher
sudo launchctl kickstart -k system/com.wiseneosco.sma.launcher
```

Verify the backend PID before and after `kickstart`. `AbandonProcessGroup` must be
honored; if the backend PID changes, report it.

Self-update:

```bash
sma-launcher --check-launcher-update --update-repo NEOSCO-ORG/neosco-launcher
sma-launcher --update-launcher --update-repo NEOSCO-ORG/neosco-launcher
sudo launchctl kickstart -k system/com.wiseneosco.sma.launcher
```

## Linux

```bash
systemctl status sma-launcher
systemd-analyze verify /etc/systemd/system/sma-launcher.service
sudo systemctl restart sma-launcher
```

`KillMode=process` must keep the backend PID unchanged across the restart.

## Evidence to attach

- service status output;
- backend PID before and after restart;
- manager and backend HTTP status codes;
- launcher update check/output;
- `systemctl`/`launchctl`/`Get-Service` output.
