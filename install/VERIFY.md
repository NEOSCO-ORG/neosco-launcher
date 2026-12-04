# Service verification checklist

Run this on each real host before declaring the launcher production-ready. These
steps cannot be executed on a Linux CI host for Windows or macOS.

## Common checks

1. Install the service with the platform instructions in `README.md`.
2. Confirm one listener and the launcher UI:
   - `GET /neosco-launcher/` returns the UI or login page.
   - `GET /neosco-launcher/api/v1/status` succeeds with the configured admin token.
3. Create an environment and start it:
   - console and app routes return 200;
   - `GET /<slug>/<component>/` responds.
4. Record the app PID from `GET /<slug>/status`.
5. Restart only the launcher service.
6. Confirm:
   - the app PID is unchanged;
   - the launcher re-adopts it;
   - console and app routes still work.
7. Stop the service. Confirm the desired state is `STOPPED` and the app is not
   restarted after a reboot.

## Windows

```powershell
Get-Service neosco-launcher
Restart-Service neosco-launcher
Start-Sleep -Seconds 3
Get-Service neosco-launcher
```

Verify the app PID before and after `Restart-Service`. The shipped NSSM setup
uses `AppKillProcessTree 0`; a PID change is a failure.

Self-update:

```powershell
neosco-launcher.exe --check-launcher-update --update-repo NEOSCO-ORG/neosco-launcher
neosco-launcher.exe --update-launcher --update-repo NEOSCO-ORG/neosco-launcher
neosco-launcher.exe --rollback-launcher
Restart-Service neosco-launcher
```

## macOS

```bash
sudo launchctl print system/com.neosco.launcher
sudo launchctl kickstart -k system/com.neosco.launcher
```

Verify the app PID before and after `kickstart`. `AbandonProcessGroup` must be
honored; if the app PID changes, report it.

Self-update:

```bash
neosco-launcher --check-launcher-update --update-repo NEOSCO-ORG/neosco-launcher
neosco-launcher --update-launcher --update-repo NEOSCO-ORG/neosco-launcher
neosco-launcher --check-launcher-update --update-channel preview
neosco-launcher --rollback-launcher
sudo launchctl kickstart -k system/com.neosco.launcher
```

## Linux

```bash
systemctl status neosco-launcher
systemd-analyze verify /etc/systemd/system/neosco-launcher.service
sudo systemctl restart neosco-launcher
```

`KillMode=process` must keep the app PID unchanged across the restart.

## Evidence to attach

- service status output;
- app PID before and after restart;
- console and app HTTP status codes;
- launcher update check/output;
- `systemctl`/`launchctl`/`Get-Service` output.
