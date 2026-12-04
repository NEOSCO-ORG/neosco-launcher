# Launcher contracts

These files define the launcher, environment, and artifact interfaces.

| File | Purpose |
|---|---|
| `artifact-manifest.schema.json` | One artifact produced by one pipeline run, including optional database compatibility metadata |
| `component-config.schema.json` | Typed configuration fields declared by an artifact |
| `environment.schema.json` | One environment definition in the launcher |
| `routes.md` | Path, base-path, cookie, and proxy-header contract |
| `launcher-api.md` | Launcher control API |
| `examples/` | Valid sample documents |

## Release selection

Artifacts are **not** selected by tags. The launcher reads an
`<channel>/index.json` from its Artifact Keeper client repository, selects the
entry matching component, channel, OS, and architecture, then verifies the
SHA-256 before installing.

Each client repository is private and has its own read-only service account.
The repository path is the client entitlement; there are no `client:*` tags.

## Validation

```bash
npx --yes ajv-cli@5 validate --spec=draft2019 --strict=false \
  -s contracts/artifact-manifest.schema.json \
  -r contracts/component-config.schema.json \
  -d "contracts/examples/artifact-*.json"

npx --yes ajv-cli@5 validate --spec=draft2019 --strict=false \
  -s contracts/environment.schema.json \
  -d "contracts/examples/environment-*.json"
```

## Rules

- These files are contracts, not runtime configuration.
- No secret values appear in examples or schemas.
- The environment's port block is launcher state, not part of the document.
- Uploads are trusted by the private repository's write token; downloaders
  verify the SHA-256 in the index. There is no signing layer.
