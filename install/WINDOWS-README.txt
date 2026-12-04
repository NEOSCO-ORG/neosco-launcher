Neosco Launcher for Windows (64-bit)

Quick start
-----------
Open PowerShell in this folder and run:

  .\neosco-launcher.exe --listen 127.0.0.1:8080 --state .\data\launcher.db --artifacts .\data\artifacts --logs .\data\logs

Then open http://127.0.0.1:8080/neosco-launcher/

On first run, create the launcher admin password. The UI creates environments,
starts/stops them, and configures the release source connection (URL, repository,
read token). On first launch, enter your private artifact domain, client repository, and
client-specific read-only token in the launcher UI.

Install as a service
--------------------
Open an elevated PowerShell in this folder and run:

  .\install-windows.ps1

The script installs NSSM if needed, registers the launcher as an auto-start
service, and keeps app child processes alive when only the launcher
restarts. Data lives under %ProgramData%\Neosco.

Launcher binaries update themselves from the artifact console when
NEOSCO_RELEASE_URL, NEOSCO_RELEASE_REPO, and NEOSCO_RELEASE_TOKEN are set, or entered in
the launcher UI.
