# Private artifact source

The launcher does not ship with an artifact-registry URL or token. On first
launch, after creating the admin password, enter:

```text
Artifact domain URL      https://<your-private-artifact-domain>
Client repository        <your-client-repository>
Read-only token          <client-specific token>
```

The read token is encrypted with the launcher master key and stored in the
launcher SQLite database. It is never written to this repository, GitHub
Actions, logs, or release assets.

These credentials are not one-time. Open the Artifact manager panel at any time
to change the URL or repository, or paste a new read token; leaving the token
blank keeps the stored one. A changed token is encrypted and applied without a
restart.

The launcher uses this source for application artifacts (backend, manager,
mobile, kiosk). Launcher binary updates are separate and come from public GitHub
Releases configured by `SMA_LAUNCHER_UPDATE_REPO`. Launcher and application
updates are explicit user actions with a confirmation; nothing is installed in
the background.

The artifact store controls upload trust through its private repositories and
write tokens. The launcher verifies the SHA-256 from the repository's
index; there is no signing layer.
