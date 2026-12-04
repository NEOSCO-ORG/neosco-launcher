# Neosco Launcher

Generic application launcher: one public listener, environment supervision,
static/process runtimes, private artifact updates, persisted port blocks,
and a first-run admin UI.

## Layout

```text
src/             supervisor, proxy, release client, UI, ports, store
tests/           integration, auth, backup, ports, live artifact source
install/         macOS/Windows/Linux service installers
contracts/       environment, artifact, component-config, launcher API
ci/              packaging and release assets
docs/            ports and private artifact source
```

## Quick start

```bash
cargo test
cargo build --release
./target/release/sma-launcher --listen 127.0.0.1:8080 --auth password
```

Open `http://127.0.0.1:8080/sma-neosco/`. On first run, create the launcher
admin password. Configure the private artifact source with a client repository
and read-only token.

Environment port blocks default to `41000-41999`, block size 8. See
[docs/operations/ports.md](docs/operations/ports.md).

## Releases

Public launcher installers are attached to
[GitHub Releases](https://github.com/hChauhan4862/neosco-launcher/releases/latest).

Private application artifacts come from the artifact domain and client-specific
read token entered manually on first launch. They are not stored in this
repository or in GitHub Actions.

## Docs

- [Ports](docs/operations/ports.md)
- [Private artifact source](docs/operations/artifact-source.md)
- [Launcher API](contracts/launcher-api.md)
- [Routes](contracts/routes.md)
