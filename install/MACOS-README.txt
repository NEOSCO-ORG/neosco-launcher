Neosco Launcher for macOS (universal: Apple Silicon and Intel)

Quick start
-----------
1. Copy this folder out of the disk image if you want to keep it.
2. Right-click "Start Neosco Launcher.command" and choose Open.
   macOS may warn that the file is from an unidentified developer.
3. The launcher UI opens at http://127.0.0.1:8080/neosco-launcher/
4. On first run, create the launcher admin password. It is stored as an
   Argon2 hash on this machine.

The UI can create environments, start/stop/restart them, and configure the
artifact source (URL, repository, read token) without
environment variables. The private key is encrypted with the launcher master
key.

On first launch, enter your private artifact domain, client repository, and
client-specific read-only token in the launcher UI.

If macOS blocks the scripts, run this once in Terminal:

  xattr -dr com.apple.quarantine "/Volumes/Neosco Launcher"
  chmod +x "/Volumes/Neosco Launcher/"*.command

Service install (starts at boot, survives logout)
-------------------------------------------------
Right-click "Install as Service.command" and choose Open.
It installs the binary under /usr/local/bin and a LaunchDaemon under
/Library/LaunchDaemons, then starts the launcher on 127.0.0.1:8080.

  Open http://localhost:8080/neosco-launcher/

Data locations
--------------
Quick start: ~/Library/Application Support/Neosco Launcher
Service:     /usr/local/var/neosco

Notes
-----
This build is ad-hoc signed but not notarized by Apple. The universal binary
contains both arm64 and x86_64 slices.

Launcher binaries update themselves from the artifact console when
NEOSCO_RELEASE_URL, NEOSCO_RELEASE_REPO, and NEOSCO_RELEASE_TOKEN are set, or entered in
the launcher UI.
