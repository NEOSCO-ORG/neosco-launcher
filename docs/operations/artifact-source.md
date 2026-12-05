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

These credentials are not one-time. Open the release-source panel at any time
to change the URL or repository, or paste a new read token; leaving the token
blank keeps the stored one. A changed token is encrypted and applied without a
restart.

The default connection can be joined by named sources. Give each one a name
such as `team-store`, a URL, a repository, and a read token. Process and static
applications select a source in their settings. Named tokens use the same
master-key encryption as the default token. `DELETE` is refused while an app
still references a source.

The launcher uses the selected source for managed application artifacts. Launcher
binary updates are separate and come from public GitHub Releases configured by
`NEOSCO_LAUNCHER_UPDATE_REPO`. Launcher and application
updates are explicit user actions with a confirmation; nothing is installed in
the background.

The release source controls upload trust through its private repositories and
write tokens. The launcher verifies the SHA-256 from the repository's
index; there is no signing layer.
