# Project Memory & Implementation Handoff (`neosco-launcher`)

> **MANDATORY MAINTENANCE PROTOCOL (FOR EVERY AI AGENT & FRESH SESSION)**
> 1. **Read this file first** alongside [docs/SPEC.md](SPEC.md) and [AGENTS.md](../AGENTS.md) before making any changes.
> 2. **Update this file after every important step** — including completing a feature wave, fixing a non-trivial bug, changing a build/CI/release workflow, making a design decision, or cutting a release tag.
> 3. Keep the **Current State**, **Architecture Map**, **Active Backlog**, and **Milestone Log** accurate and concise. Never record private client names, URLs, tokens, or local machine paths here (public repository boundary).

---

## 1. Current State Snapshot

- **Latest Release:** `v0.1.1` (tag `v0.1.1` → `f4f2a63`; release workflow run `48041807366`). All 9 release jobs passed. It ships the Tools/Workspace/desktop fix waves and **no P0 security item** (P0 moves to `v0.1.2`).
  - **Published Assets (12 clean files):** headless `neosco-launcher-{linux-x86_64,linux-aarch64,macos-universal}.tar.gz` and `neosco-launcher-windows-x86_64.zip`; desktop `Neosco.Launcher_{0.1.1_amd64.deb,0.1.1_amd64.AppImage,0.1.1_universal.dmg,0.1.1_x64-setup.exe,0.1.1_x64_en-US.msi}` and `Neosco.Launcher-0.1.1-1.x86_64.rpm`; metadata `SHA256SUMS.txt`, `latest.json`.
  - **Verification:** downloaded Linux archive reports `neosco-launcher 0.1.1`; the DMG contains `x86_64` + `arm64` universal binaries for both the desktop app and bundled engine, with no `.command` file.
  - **Signing:** `MINISIGN_SECRET_KEY` is not configured, so `.sig` assets are skipped and `latest.json` has no `signatureUrl`.
  - **Checksum correction:** the workflow hashed space-containing Tauri names while GitHub stores dotted names. `SHA256SUMS.txt` was regenerated against the published names after release, and `.github/workflows/release.yml` now normalizes spaces to dots before hashing (post-tag fix on `main`).
- **Previous Published Release:** `v0.1.0` (tag `v0.1.0` → `d5069e9`, run `47985374202`; all 9 jobs passed).
- **Latest CI Status (`main`):** the `v0.1.1` release workflow passed all jobs. The regular CI Windows job failed on a POSIX-only test (`printf`/`touch`); it is now gated to Unix, with a follow-up CI run pending.
- **Verified Local Test Counts:**
  - Rust engine (`crates/launcher`): **160 passed** on Linux (`149` unit + `4` `api_integration` + `7` `server_integration`), Clippy `-D warnings` clean; the POSIX shell-metacharacter spawn test is Unix-only.
  - Embedded UI (`ui/`): **28 passed** (`theme.test.ts` 4, `App.test.tsx` 12, `Tools.test.tsx` 2, `ToolsSections.test.tsx` 6, `WorkspaceFlows.test.tsx` 4), `tsc`, `eslint`, Vite build, zero-CDN + circular-chunk + `jsdom` production bundle boot check all clean.
  - Desktop shell (`desktop/src-tauri`): **2 passed**, `cargo check` + `cargo clippy --all-targets -- -D warnings` clean.
  - Version parity (`scripts/check-version-parity.mjs`): `Cargo.toml` = `desktop/src-tauri/tauri.conf.json` = `ui/package.json` = `0.1.1`.

---

## 2. Implemented Architecture & Module Map

### Rust Engine (`crates/launcher/src/`)
- **`main.rs`**: CLI (`serve`, `stop-all`, `self-check`, `config reset`, `key rotate`, `system restore`, `service install|uninstall`), startup reconciliation, dual-listener boot, background 20s watchdog & hourly update check.
- **`config.rs`** & **`contracts/`**: Naming/route invariants (`neosco-launcher`, `/neosco-launcher/`, `NEOSCO_`), environment/app/manifest/release-index/maintenance/API error schemas.
- **`crypto/`**: Master key (`0600` key file + `NEOSCO_MASTER_KEY`), AES-256-GCM AEAD, Argon2id token hashing, passphrase-encrypted full recovery bundles.
- **`state/`**: WAL-mode SQLite (`<data>/state.db`), migrations, environments/apps/secrets/port-blocks/audit/settings, `runtime.json` writer, multi-table `rotate_master_key`.
- **`supervisor/`**:
  - `process.rs`: Manifest merging, placeholder expansion, `compute_config_fingerprint`, direct exec (no shell).
  - `adoption.rs`: Persisted PID + start-time adoption, named Windows Job Objects without `KILL_ON_JOB_CLOSE`.
  - `health.rs`: HTTP/TCP/Process startup + periodic health probes, crash-loop exponential backoff.
  - `logs.rs`: Inherited `O_APPEND` / Windows `FILE_APPEND_DATA` logs, `50 MB × 5` copy-truncate rotation, SSE follower.
  - `static_files.rs`: Static SPA serving, per-request `<base href>` rewriting, `runtime-config.json`.
  - `watchdog.rs`: RSS memory watchdog + runtime monitor loop.
- **`proxy/`** & **`server.rs`**: Dual listeners (public `:80`/`:443` or `:8080` + loopback admin `127.0.0.1:41000`), rustls PEM + ACME TLS, HTTP/SSE/WebSocket pass-through with blue/green close, public status page.
- **`observability/`**: Prometheus `/neosco-launcher/metrics`, hot-reloadable OpenTelemetry OTLP (traces/metrics/logs), live health snapshot, disk preflight, HMAC-signed Slack/Discord/Teams/JSON alert webhooks, IP hashing & log redaction.
- **`security/`**: Pure-Rust SecOps pipeline with fixed safety guards (`requireTrustedProxy`, loopback admin exemption, Global Always-Allow CIDRs, active-only Unified Blocklist DB, `2,000`-event in-memory ring buffer + SSE), customizable stage order, multi-target rules (`App > Environment > Global`), rate limiter, WAF (`off`/`detect`/`block`, 128 KB cap), auto-ban, CrowdSec bouncer, GeoIP `.mmdb`, custom error pages, RFC 6238 TOTP 2FA + recovery codes + CSRF.
- **`releases/`** & **`deploy/`**: Artifact Keeper v1.12.4+ sources, SemVer/sequence guard, SHA-256 verification, hardened `.tar.gz`/`.zip` extraction, blue/green zero-downtime deploys, schema-checked rollbacks, explicit `confirmDowntime: true` guard.
- **`db_tools/`**, **`backups/`**, **`maintenance.rs`**: SQL query console (Postgres/MySQL/SQLite/SQL Server/Oracle, 500-row cap, 30s timeout + cancel, schema browser, CSV/JSON export), on-demand Oracle Instant Client downloader, scheduled/manual encrypted backups + `/backup/unlock`, maintenance windows + per-app overrides.
- **`fleet/`**: Hub-and-Spoke Remote Relay (`relayEnabled`, hashed Relay Token, IP allowlist, depth-1 anti-chaining, server-side API/SSE proxy, live Fleet Overview, bulk launcher self-update).
- **`service_mgr.rs`** & **`self_update.rs`**: Host service descriptors (`systemd` `KillMode=process`, `launchd` `AbandonProcessGroup`, Windows `NeoscoLauncher`), minisign Ed25519 `.sig` + SHA-256 verification, `.tar.gz`/`.zip` archive extraction, `--self-check`, `<binary>.prev`, `20s` rollback watchdog.
- **`ui_assets.rs`**: Embeds `ui/dist` via `rust-embed` (built by `crates/launcher/build.rs`).
- **`api/`**: Full `/neosco-launcher/api/v1` REST/SSE router (`auth.rs`, `environments.rs`, `apps.rs`, `db_backup.rs`, `releases_ops.rs`, `security_obs.rs`, `fleet_system.rs`).

### Desktop Shell (`desktop/src-tauri/`)
- **`src/main.rs`**, **`src/engine.rs`**, **`src/tray.rs`**: Tauri 2 shell discovering `<data>/runtime.json`, connecting to running engine or spawning bundled `neosco-launcher` sidecar (`--public-addr 0.0.0.0:8080`), one-time-token login, close-to-tray (hide; Dock icon/tray click or "Show Window" restores), tray actions.
- **`tauri.conf.json`** & **`tauri.release.conf.json`**: Base config (keeps dev/CI `cargo check` working without prebuilt sidecars) + release overlay (`externalBin: ["binaries/neosco-launcher"]`).
- **`icons/*`** & **`static/`**: Custom brand logo icons (32, 128, 256, 512 PNG, multi-size ICO, valid macOS ICNS) and splash page (`static/index.html` + `static/logo.png`).

### Embedded Web UI (`ui/`)
- React 19 + Vite 7 + TypeScript + Mantine v8 + `lucide-react`, self-hosted `Inter` + `JetBrains Mono` (40 `.woff2` files, zero CDN).
- **`src/api/types.ts`**, **`src/api/client.ts`**: Typed client routing transparently between `local` and `/fleet/nodes/{id}/proxy/...`.
- **`src/App.tsx`** & **`src/components/`**: `TopBar.tsx` (brand logo, Launcher Switcher, remote context banner, `Ctrl+K` Spotlight, Light/Dark/System toggle), `AuthGate.tsx`, `EnvironmentPane.tsx`, `ApplicationPane.tsx`, `DetailPane.tsx` (7 tabs, Pending reload + Zero-downtime reload, `InheritedOverrideSection.tsx`, `QueryTab.tsx`, `BackupsTab.tsx`), `ToolsView.tsx` (all 14 admin sections).
- **`scripts/check-zero-cdn.mjs`**: Verifies zero external CDN/font URLs, **zero circular static ESM chunk imports**, and **mounts the actual built `dist/assets/index-*.js` inside `jsdom`** to catch production-only bundle crashes in CI.

### CI & Release Workflows (`.github/workflows/`)
- **`ci.yml`** & **`release.yml`**: 100% native Node 24 actions (`actions/checkout@v7`, `actions/setup-node@v7` on Node 24, `pnpm/action-setup@v6`, `actions/upload-artifact@v7`, `actions/download-artifact@v8`, `Swatinem/rust-cache@v2`, `softprops/action-gh-release@v3`).

---

## 3. Critical Lessons Learned (Do Not Regress)

1. **Never use catch-all `manualChunks` in `ui/vite.config.ts`:** Splitting `vendor-react` and `vendor-misc` caused a circular ESM import (`vendor-react -> vendor-misc -> vendor-react`), crashing browsers with `TypeError: Cannot read properties of undefined (reading 'useLayoutEffect')`. Keep Rollup's default acyclic chunking (`chunkSizeWarningLimit: 750`) and always run `pnpm check:zero-cdn` (which now tests both chunk cycles and live `jsdom` mounting of `dist/`).
2. **macOS universal Tauri sidecar trio:** Building `--target universal-apple-darwin` requires **all three** files in `desktop/src-tauri/binaries/`: `neosco-launcher-x86_64-apple-darwin` & `neosco-launcher-aarch64-apple-darwin` (for `build.rs` per-slice compilation) AND `lipo`-merged `neosco-launcher-universal-apple-darwin` (for the final `.app` bundle).
3. **Linux AppImage bundling on `ubuntu-latest` (24.04):** Keep `NO_STRIP: "true"` during `tauri build` and `-not -name 'linuxdeploy*'` when collecting `dist-desktop` artifacts so cached `linuxdeploy-*.AppImage` helpers are never uploaded to GitHub Releases.
4. **Cross-platform test determinism:** `deploy::tests` uses a raw-socket Python HTTP/1.1 mock (no `http.server` import, avoiding macOS `getfqdn` stalls and parallel Argon2 CPU starvation); `supervisor::logs::tests` uses pre-truncation content strictly larger than `"post-rotate\n"` so copy-truncate detection is independent of OS scheduler timing.

---

## 4. Active Next Backlog (`v0.1.2` — P0 gate; content carried from the planned `v0.1.1`)

> **Superseding priority (2026-12-08 audit):** Implement [docs/plans/gap-remediation.md](plans/gap-remediation.md) in phase order. Its P0 security fixes (public-listener routing, signed self-update, admin Host/Origin checks) remain required; by product-owner direction they are deferred to `v0.1.2` and do **not** ship in `v0.1.1` (functional fix waves only). Accepted risk AR-1 (default `auth=none` + public admin UI allows first-run takeover) is recorded there.

All design decisions for `v0.1.1` are finalized in [docs/SPEC.md](SPEC.md) (§7, §13, §16) and ready for implementation:

1. **Safe Launcher Self-Update Restart & Detached `20s` External Watchdog:**
   - **`crates/launcher/src/self_update.rs`**: On binary swap, rename `target_binary` → `<binary>.prev` *before* moving the staged binary into `target_binary` (works cleanly on locked running `.exe` files on Windows as well as Unix).
   - **`crates/launcher/src/main.rs` & `api/releases_ops.rs`**:
     - Add an internal detached handoff mode (e.g., hidden subcommand `update-handoff`) spawned by `POST /release/update/apply` after writing `update_watchdog.json`.
     - **User mode:** Handoff calls `POST /system/shutdown?stopApps=false` on the old engine (keeping managed child apps alive), waits for ports to free, launches the updated binary with the original `serve` flags, verifies `/readyz` + `20s` stability, and if the new binary crashes or fails readiness within `20s`, automatically restores `<binary>.prev` → `<binary>` and relaunches `<binary>.prev`.
     - **Host service mode:** Trigger clean `stopApps=false` shutdown so `systemd`/`launchd`/Windows Service restarts the updated binary automatically (children survive & are re-adopted).
   - **Tests:** Unit/integration tests covering Windows/Unix rename swap, detached handoff with child survival, and automatic `.prev` rollback on simulated early boot failure.

2. **Engine Identity (`version` + `buildFingerprint` + `serviceMode`) & Desktop Auto-Handoff:**
   - **`crates/launcher/build.rs` & `desktop/src-tauri/build.rs`**: Emit a deterministic compile-time `NEOSCO_BUILD_FINGERPRINT` env var shared across engine and desktop builds.
   - **`crates/launcher/src/state/models.rs`**, **`main.rs`**, **`server.rs`**: Publish `version`, `buildFingerprint`, and `serviceMode` (`"user"` | `"service"`) in `<data>/runtime.json` and `GET /neosco-launcher/readyz` JSON response (HTTP `200`).
   - **`crates/launcher/src/ui_assets.rs`**: Add `Cache-Control: no-store` header to `serve_index()` so browsers and WebViews never cache stale `index.html` after upgrades.
   - **`desktop/src-tauri/src/engine.rs` & `tray.rs`**: In `ensure_engine_running`, compare `/readyz` / `runtime.json` identity against the bundled sidecar:
     - If `serviceMode == "user"` and `version` or `buildFingerprint` mismatches: call `POST /system/shutdown?stopApps=false`, wait for exit, launch the new sidecar (re-adopting running apps), and wait for matching `/readyz`.
     - If `serviceMode == "service"` and mismatched: do **not** kill the privileged service; connect and surface an explicit UI/tray notice prompting host-service upgrade/restart.
   - **Tests:** Desktop unit tests verifying mismatch auto-restart on `"user"` mode and non-destructive notice on `"service"` mode; server integration test verifying `/readyz` JSON and `Cache-Control: no-store` on `index.html`.

3. **Launch-Contract Versioning & Manual Bulk Zero-Downtime Rollover:**
   - **`crates/launcher/src/supervisor/process.rs`**: Add `pub const LAUNCH_CONTRACT_VERSION: u32 = 1;` into `compute_config_fingerprint(...)` so unrelated launcher UI/bugfix updates keep adopted apps clean (`pendingReload: false`), while launch-method changes flag adopted apps `Pending reload` without interrupting traffic.
   - **`crates/launcher/src/api/`**: Add `POST /neosco-launcher/api/v1/apps/reload-drifted` which serially blue/green reloads drifted `supportsParallelInstances: true` apps across environments and returns a per-app summary (`reloaded`, `skippedDowntimeRequired`, `failed`), never causing silent downtime.
   - **`ui/src/api/client.ts`**, **`ui/src/components/TopBar.tsx` / `EnvironmentPane.tsx` / `ToolsView.tsx`**: Show a clear **"Zero-downtime reload all drifted"** button whenever one or more apps have `pendingReload: true`, plus a host-service version mismatch banner when signaled.
   - **Tests:** Rust unit/API integration tests for `LAUNCH_CONTRACT_VERSION` drift and `/apps/reload-drifted` (parallel reload + single-instance skip); Vitest UI test for the bulk reload button.

4. **Release `v0.1.2`:** Complete the P0 items first; bump `0.1.1` → `0.1.2` in `Cargo.toml`, `desktop/src-tauri/tauri.conf.json`, and `ui/package.json` (`node scripts/check-version-parity.mjs`), verify full local & CI suites, tag `v0.1.2`, and verify all 9 Release jobs + published assets.

---

## 5. Chronological Milestone Log

- **2026-12-08 — `v0.1.1` functional release (`6905d3c`):** Shipped the Tools, Workspace and desktop fix waves before P0 by product-owner direction. Added typed security-rule editing, safe rule loading/validation, two-step TOTP + QR, Observability/Backups fixes, environment settings/import, app delete, secret grants, portable Doctor view, workspace auto-refresh, log/event dedupe, Oracle driver checksum + symlink extraction fixes, OTel write-only retention, desktop download/external-link handling, and close-to-tray with Dock/tray reopen. Renamed the narrow viewport mode to `compact` and made the zero-CDN check exit after the jsdom mount. P0 remains the gate for `v0.1.2`; no P0 security item is in this release.

- **2026-12-07 — Steps 1–2 (`12dfea8`):** Workspace contracts, crypto, WAL SQLite state, Mantine Ocean UI scaffold, Tauri scaffold, CI.
- **2026-12-07 — Steps 3–6 (`ffc04a5`, `8b3fd45`, `49d1a9b`):** Supervisor, dual-listener proxy/TLS, observability/alerts, pure-Rust SecOps/WAF/TOTP.
- **2026-12-07 — Steps 7–12 (`730102a`):** Releases, blue/green deployment, DB query/Oracle drivers, encrypted backups, maintenance, Fleet/Relay, full `/api/v1` router.
- **2026-12-08 — Steps 14–15 (`20b7e8a`):** Host service manager, self-update verifier/watchdog, Tauri 2 desktop shell + tray, version parity script, `release.yml`.
- **2026-12-08 — Step 13 (`9a2ceb4`):** Full Ocean Mantine UI (3-pane workspace, 7 Detail tabs, 14 Tools sections, responsive layouts, Launcher Switcher) embedded into `neosco-launcher`.
- **2026-12-08 — Release Hardening & Node 24 (`02e1f17`, `258b498`, `cf2fa4f`, `7e396eb`, `378eea2`):** Added `.tar.gz`/`.zip` extraction to `self_update.rs`, `tauri.release.conf.json` sidecars (including macOS universal trio), upgraded all CI/Release actions to Node 24 (zero deprecation warnings), stabilized `deploy::tests` and `supervisor::logs::tests`.
- **2026-12-08 — Branding, Bundle Fix & `v0.1.0` Release (`d5069e9`):** Fixed Rollup circular `manualChunks` bug (`useLayoutEffect`), added cycle detector + live `jsdom` bundle boot check to `ui/scripts/check-zero-cdn.mjs`, replaced all desktop/web logos & icons with uploaded brand logo, excluded `linuxdeploy*` from desktop release collection, and published clean 12-asset `v0.1.0` on GitHub Releases (run `47985374202`).
- **2026-12-08 — `v0.1.1` Upgrade Handoff & Drift Rollover Spec:** Completed `/grill-me` design review, updated [docs/SPEC.md](SPEC.md), updated [AGENTS.md](../AGENTS.md), and initialized this `docs/PROJECT_MEMORY.md`.
- **2026-12-08 — Gap audit & remediation plan:** Runtime audit of engine, desktop, UI and release pipeline; findings and product-owner decisions recorded in [docs/plans/gap-remediation.md](plans/gap-remediation.md).
- **2026-12-08 — Tools functional fix wave (uncommitted):** Fixed defects found in runtime review of the Tools views:
  - Observability page crashed (UI expected `snapshot.activeInFlight`; engine returns a flat `LiveSnapshot`). UI types now mirror the engine; new `ui/src/ToolsSections.test.tsx` uses response bodies captured from a running engine.
  - Security rules: UI sent `{scope, environments|apps}` but engine expects `{scope, targets}` (env/app rules could never be saved); unknown kinds (`path_deny`) were silently stored and ignored; invalid configs were persisted **before** failing, and one bad row made `SecurityService::load` fail so the engine **refused to start**. Now `pipeline::validate_rule` rejects bad kinds/configs/targets with 400 before persisting, and `SecurityRuleStore::from_records` skips (and logs) invalid rows. Raw-JSON editor replaced by typed forms (`ui/src/components/SecurityRuleEditor.tsx`). Note: env/app rules only apply with `overrideInherited: true` (`resolve_narrowest_rule`); the editor always sends it.
  - 2FA: enrolling enabled 2FA immediately (no code), could silently rotate an active secret, disable needed no code, no QR. Now two-step: enroll stores a *pending* secret (migration `0004`), `POST /auth/2fa {code}` confirms, re-enroll while enabled is refused, `DELETE /auth/2fa` needs a TOTP/recovery code, enrollment returns a server-rendered `qrSvg` (`qrcode` crate). Master-key rotation re-encrypts the pending secret too. Installs enrolled by the old flow keep 2FA enabled; recover with `neosco-launcher auth reset-2fa` if the secret was never scanned.
  - Security events live stream duplicated rows (server replays the tail on every (re)connect); UI merges by event id.
  - Ports: block 0 is the launcher's own (admin listener) — check now says so; page shows real block/app tables and lets a stopped environment move block (`PUT /environments/{slug}/ports`).
  - Backups: `<a href target=_blank>` did nothing in the desktop webview and hid HTTP errors; downloads now go through `LauncherApiClient.download` (fetch + blob). Desktop window is built in code with `on_download` (saves to Downloads) and `on_new_window` (opens external links in the system browser).
  - Error pages: added `GET /security/error-pages/defaults` (built-in template, placeholders, status codes); UI loads the existing template per code, starts from the built-in one, previews in a sandboxed iframe, explains HTML-only customization vs fixed JSON/XML.
  - App/environment "desired state RUNNING/STOPPED" shown as Enabled/Disabled; CrowdSec explained as optional external LAPI; global `unhandledrejection` notification so failed actions are never silent.
  - Known remaining gaps: TOTP codes are not single-use within their 90 s window (no last-used step); path-rule regex/glob compiled per request; many other UI calls still lack explicit error handling (covered by the global handler only); see [docs/plans/gap-remediation.md](plans/gap-remediation.md).
- **2026-12-08 — Workspace functional fix wave (uncommitted):** Live end-to-end run of the main flows found and fixed:
  Add Application form sent fields the engine ignores (static `staticDir` instead of `localPath` with `releaseSource` `none`,
  so local sites never served; DB sqlite path), and new apps were created disabled so "Start environment" started nothing —
  form rewritten (local vs release source, args, working dir, port variable, health path; apps created `RUNNING`).
  Process apps with no `portEnv`/`portArg` now get `PORT` (engine `supervisor/process.rs`, test added).
  App Security tab used `PUT /apps/{app}/security`, which is upsert-only, so Remove/“override off” never deleted anything and
  turning env override on silently created a rate-limit rule — replaced with `SecurityRulesPanel` (`fixedTarget`) over
  `/security/rules` plus a read-only inherited list (`InheritedOverrideSection` is now unused).
  Backups tab got `{backups,…}` where it expected an array (crash) — client unwraps. Env maintenance windows sent `reason`
  (engine field is `message`) and took raw RFC3339 text — now datetime pickers, UTC conversion, validation, "active now".
  Log follow re-appended the replayed tail on every reconnect — buffer resets on open; params fixed to `follow`/`lines`.
  Missing UI features added: environment settings modal (display name, alias, group, domains, default app, export JSON,
  delete with slug confirmation), delete application, per-secret "Given to this app" switch (secrets reach a process only
  when listed in `settings.secrets`), Tools → Environments import (optional rename clears domains) and clone error handling,
  env Start/Stop result notification, readable Doctor table, app error page editor loads existing template per code.
  Note: `supervisor::tests::port_allocation_skips_bound_ports_and_stays_in_env_block` binds fixed port 41016 and fails if
  anything local uses it (environmental, not a code defect).
  Remaining: env-level error pages and release-config PUT still have no UI; `PUT /environments/{slug}` and
  `PUT /apps/{name}` replace the whole record (partial bodies reset fields) — UI sends full records.
- **2026-12-08 — Desktop close-to-tray reopen (`6905d3c`):** Closing the window hides it, but only the tray *menu*
  could restore it; on macOS a Dock-icon click did nothing and tray left-click opened the menu. Now:
  macOS `RunEvent::Reopen` restores the window (`app.show()` + unminimize/show/focus), tray left-click restores it
  while right-click keeps the menu, and `TRAY_AVAILABLE` gates hide-on-close on non-macOS so a failed tray setup
  cannot leave an invisible app running. Restores also clear Cmd+H.
- **2026-12-08 — v0.1.1 functional release (`6905d3c`, tag `v0.1.1`/`f4f2a63`, run `48041807366`):** Consolidates
  the Tools and Workspace fix waves plus the desktop shell fixes. Also fixes the release check itself:
  `ui/scripts/check-zero-cdn.mjs` now closes jsdom and exits after success (the new workspace auto-refresh interval
  kept the Node process alive), and the narrow viewport mode was renamed to `compact` to satisfy the
  public-repository check. All 9 release jobs passed.
- **2026-12-08 — v0.1.1 post-release fixes:** Regenerated `SHA256SUMS.txt` against the published dotted asset names
  and taught `release.yml` to normalize spaces before hashing. Gated the POSIX `printf`/`touch` direct-spawn test to
  Unix after the regular CI Windows job failed on it; no release binary changed.
