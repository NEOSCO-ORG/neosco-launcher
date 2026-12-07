# AGENTS.md

## Source of Truth
- Read [docs/SPEC.md](docs/SPEC.md) before designing or implementing any feature; it is the complete product specification.
- Follow **§14. Build order** step-by-step. Include tests covering each step's behavior before moving on.

## Non-Negotiable Invariants
- **Naming & routes:** `neosco-launcher` (binary/service/package), `/neosco-launcher/` (public route prefix), `NEOSCO_` (environment variable prefix).
- **Public repository boundary:** Never place private client names, private URLs, repository names, tokens, hosts, or operational details anywhere in source code, tests, fixtures, or assets.
- **Architecture & stack:**
  - Single headless Rust/Axum `neosco-launcher` binary serves as both the host service (systemd/launchd/Windows service) and the user-mode desktop engine; Tauri 2 is the desktop shell.
  - Dual listeners: configurable public listener (`:80`/`:443` service, `:8080` user-mode) + loopback admin listener (block 0 first port, default `127.0.0.1:41000`, published to `<data>/runtime.json` alongside mode-`0600` token).
  - Persistence: SQLite (`<data>/state.db`) in WAL mode; `NEOSCO_*` env vars seed unset defaults once, while SQLite/UI values are authoritative across restarts (`neosco-launcher config reset` recovers overrides).
  - Embedded UI: React + Vite + TypeScript + Mantine (`@mantine/core`, `@mantine/hooks`, `@mantine/spotlight`, `@mantine/notifications`, `@mantine/form`, `@mantine/dates`) + `lucide-react` icons with Ocean Dark/Light tokens, self-hosted `Inter` + `JetBrains Mono` (zero runtime CDN), fully responsive down to narrow viewports.
- **Cross-platform supervision & SecOps:**
  - Pure-Rust proxy and SecOps middleware with zero OS firewall (`iptables`/`nftables`/Windows Firewall) or C/C++ dependencies; behaves identically on Linux, macOS, and Windows.
  - Inherited per-app log files (`O_APPEND` on Unix, `FILE_APPEND_DATA` + share flags on Windows); child-surviving `SIGTERM`/`SIGINT` restarts with PID + start-time adoption (plus named Windows Job Objects without `KILL_ON_JOB_CLOSE`).
  - Fixed SecOps safety guards (loopback admin exempt, `requireTrustedProxy`, Global Always-Allow CIDRs, active-only Unified Blocklist DB, in-memory `2,000`-event ring buffer) followed by customizable stage order; narrowest scope wins (`App` > `Environment` > `Global`) behind explicit **"Override inherited settings"** toggles.
- **Updates, security & privacy:**
  - Managed client apps are never auto-deployed; blue/green zero-downtime is strict default (downtime swaps only with explicit `confirmDowntime: true` on `supportsParallelInstances: false` apps).
  - Launcher self-updates check hourly/manually via signed `latest.json` + `.sig` + SHA-256 and install only on explicit trigger, protected by `--self-check`, `<binary>.prev`, and the `20s` rollback watchdog.
  - Secrets, Artifact Keeper read tokens, exporter headers, CrowdSec keys, webhook URLs/keys, Relay Tokens, and TOTP secrets are write-only, encrypted at rest, and never logged or returned by any API.

## Build, Lint & Test Commands
- Update this section in **Step 1 (Repository/contracts)** once the Cargo, Vite/Mantine, and Tauri workspace manifests are scaffolded.
