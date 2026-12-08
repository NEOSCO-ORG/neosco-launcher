# Gap remediation plan (2026-12-08)

Status: **approved for implementation** (product-owner interview, 2026-12-08).
Baseline: `main` at `83eb286`, release `v0.1.0`.

> **Release sequencing change (2026-12-08):** the product owner directed the
> functional fix waves to ship as `v0.1.1` before P0. No P0 item is included in
> `v0.1.1`; P0 remains required and is the release gate for `v0.1.2`.

This plan comes from an in-depth audit of the engine, the desktop shell, the UI
and the release pipeline. The audit ran a debug engine in a sandbox. Every
finding marked **[confirmed]** was reproduced at runtime, not only read in the
code.

Work in phase order. P0 must ship before any other release. Each item lists:

- **Where:** the files to change.
- **Do:** the change to make.
- **Done when:** the acceptance criteria.

After each item, update [PROJECT_MEMORY.md](../PROJECT_MEMORY.md) as required
by [AGENTS.md](../../AGENTS.md).

## Decisions recorded

| # | Decision | Choice |
|---|---|---|
| D1 | Default auth mode and first-run `/auth/setup` | **Keep current behaviour.** `auth=none` stays the default, and `/auth/setup` stays reachable on the public listener. Recorded as an **accepted risk**; see [Accepted risks](#accepted-risks). |
| D2 | Public listener serves the admin UI/API by default (`publicAdminUi=true`) | **Keep current behaviour.** |
| D3 | Update trust | **Strict.** Use a minisign public key compiled into the binary. Unsigned updates are refused. Verify before running anything. Remove `manifestUrl` and `targetBinaryPath` from the HTTP API. |
| D4 | Neutral renaming of release-source wording in code and docs | **No change.** Workspace rules are relaxed for this repo instead. That change happens outside this repo. |
| D5 | Host/Origin validation on the admin listener | **Strict.** |
| D6 | Desktop bind and port | Keep `0.0.0.0:8080` (LAN). Fall back to a free port when 8080 is busy. Persist engine logs. |
| D7 | Finishing an update | **Detached handoff watchdog** (the v0.1.1 backlog design). |
| D8 | Desktop updates | **Add the Tauri updater now** (signed), and stop engine self-update from overwriting the bundled sidecar. |
| D9 | Medium scope | Deploy lock on start/stop/restart, typed settings UI, and a deep-audit phase for the areas not yet covered. |

## Accepted risks

- **AR-1 (from D1/D2): anyone who can reach the public listener can take over a
  fresh install.** On a fresh install with default settings, an anonymous client
  on the public listener can call `POST /auth/setup`, set the admin password,
  log in and get full admin access. **[confirmed]**
  - While auth is `none`, the public listener also serves the admin API with no
    login at all.
  - The desktop app binds `0.0.0.0:8080`, so this applies to anyone on the
    same LAN.
  - Mitigation for now: document the risk clearly in README and SPEC (§ security),
    and tell operators to set a password on first launch or to set
    `publicAdminUi=false`.
  - Revisit before any deployment that is reachable from untrusted networks.
  - P0-2 removes the worst consequence: running code from an unsigned update.
    Admin access itself still allows arbitrary executables (apps with
    `releaseSource=none`), so it remains equivalent to local code execution.

---

## P0 — Security and broken core paths (ship first, as `v0.1.2`)

### P0-1. Public-listener API routing is broken for path-param routes **[confirmed]**

- **Symptom:** On the public listener, every `/neosco-launcher/api/v1/...`
  route with a `Path<..>` extractor fails with `Wrong number of path arguments.
  Expected 1 but got 2`. This breaks:
  - the admin UI when it is used over the public listener;
  - fleet relay (hub → spoke). The fleet tests use mocks, so they never
    exercised this path.
- **Cause:** `build_public_router` in `crates/launcher/src/server.rs` (around
  line 506) routes `/{*path}` to `public_dispatch`. The request then reaches
  `dispatch_into_router(&pub_state.api_router, ...)` (around lines 880, 961 and
  1124) with axum's matched-path params still in the request extensions. The
  nested router therefore sees the outer `path` param plus its own.
- **Do:** In `dispatch_into_router` (around line 1153), build a fresh request
  from the method, URI, headers and body only, so the outer router's
  extensions are dropped. Re-insert only the extensions that are needed, such
  as `ConnectInfo` and the auth context.
- **Done when:**
  - an integration test in `crates/launcher/tests/server_integration.rs` calls
    at least `GET /apps/{id}`, `POST /apps/{id}/start` and a relay-forwarded
    path-param route on the **public** listener and gets 2xx;
  - the existing tests still pass.

### P0-2. Update apply can run attacker code **[confirmed]**

- **Symptom:** `POST /release/update/apply` with a `manifestUrl` and
  `targetBinaryPath` chosen by the attacker:
  - downloaded an unsigned file;
  - executed it via `--self-check` (a marker file was created);
  - overwrote the chosen path;
  - reported `signatureVerified:false` and `restartScheduled:true`.
- **Where:**
  - `crates/launcher/src/self_update.rs` (around lines 575–700)
  - `crates/launcher/src/api/releases_ops.rs` (around lines 443–545)
  - `.github/workflows/release.yml` (around lines 300–325)
- **Do:**
  1. Embed the release minisign public key at compile time, for example
     `include_str!("../keys/release.pub")`. `NEOSCO_UPDATE_PUBLIC_KEY` may add
     extra trusted keys but can never disable verification. Remove the
     "no key → skip verify" branch.
  2. Order of operations: download → verify signature → verify SHA-256 against
     the signed manifest → extract → `--self-check` → install. Never execute
     anything that has not been verified.
  3. Remove `manifestUrl` and `targetBinaryPath` from
     `ApplyLauncherUpdateRequest`. The manifest URL comes from config or a CLI
     flag only. The target is always `current_exe()` (see P1-4 for desktop).
     Keep `stageOnly`.
  4. Add an overall timeout for the download that suits large archives.
     The current 60s total is too short for slow links. Use a connect timeout
     plus a read-idle timeout instead.
  5. CI: generate a minisign keypair. Store the secret as
     `MINISIGN_SECRET_KEY` and commit the public key. Make `release.yml`
     **fail** (instead of skipping) when signing is not configured. Make
     `latest.json` always include `signatureUrl`.
- **Done when:**
  - Unit tests cover: unsigned → rejected; bad signature → rejected; valid
    signature with wrong SHA → rejected; valid → installed.
  - A test asserts that `--self-check` is never invoked on an unverified file.
  - An API test asserts that `manifestUrl`/`targetBinaryPath` in the body are
    rejected (400) or ignored.
  - The release workflow fails when no key is configured.

### P0-3. Cross-site requests and DNS rebinding on the admin listener **[confirmed]**

- **Symptom:** With `auth=none`, a request carrying a foreign `Origin` and
  `Host` header to the loopback admin listener stopped an app. Any web page
  the operator visits can drive the API.
- **Where:** `crates/launcher/src/api/auth.rs` `resolve_request_auth` (around
  line 147); admin router middleware in `server.rs`.
- **Do:** Add middleware on the admin listener:
  - Reject (421/403) any `Host` that is not `127.0.0.1:<port>`,
    `localhost:<port>` or `[::1]:<port>`.
  - For non-GET/HEAD/OPTIONS requests, reject a present `Origin` that does not
    match those hosts or the Tauri webview origins (`tauri://localhost`,
    `http://tauri.localhost`, `https://tauri.localhost`).
  - Do not require `Origin`, so the CLI and `curl` keep working.
  - Apply the same `Origin` check to cookie-authenticated mutating requests on
    the public listener, in addition to the existing CSRF token.
- **Done when:**
  - Integration tests confirm that a foreign `Host` is rejected, a foreign
    `Origin` POST is rejected, and requests with no `Origin` or a loopback
    `Origin` are accepted.
  - The desktop webview still works (manual check recorded in
    PROJECT_MEMORY).

### P0-4. Document AR-1

- README "Security" section and SPEC: describe the defaults (`auth=none`,
  `publicAdminUi=true`, desktop on `0.0.0.0:8080`) and what they expose. Tell
  operators to set a password or turn off `publicAdminUi`.
- Desktop: on first run, show a non-blocking banner when no password is set,
  saying "Admin UI is reachable on your network without a password".

---

## P1 — Correctness of update, process control and desktop

### P1-1. Detached update-handoff watchdog (backlog item 1)

- **Problem:** The 20s watchdog runs inside the *new* binary (`main.rs`
  around line 456, `evaluate_update_watchdog`), so it cannot roll back a
  binary that crashes on boot. The apply API reports `restartScheduled: true`,
  but nothing restarts.
- **Do:** Implement PROJECT_MEMORY backlog item 1 exactly (hidden
  `update-handoff` subcommand, `stopApps=false` shutdown, relaunch with the
  original flags, `/readyz` identity check, `.prev` restore). Also:
  - Change `restartScheduled` to be true only when a handoff process was
    actually spawned.
  - On Windows, rename the running exe to `.prev` before moving the new file
    in (the current code copies and then renames).
- **Done when:** the backlog's tests pass, plus a test where the "new binary"
  exits non-zero immediately and the handoff restores `.prev` and relaunches.

### P1-2. Engine identity (backlog item 2)

- Add `version`, `buildFingerprint` and `serviceMode` to `runtime.json`
  (currently only `adminUrl`, `adminPort` and `pid`) and to `/readyz`
  (currently an empty 200).
- Add `Cache-Control: no-store` on `index.html`.
- The desktop compares identities as described in the backlog.

### P1-3. Deploy lock on manual start/stop/restart

- **Problem:** `api/apps.rs` `start_app`/`stop_app`/restart (around lines
  271–330) bypass the per-app and per-environment locks that
  `deploy/engine.rs` holds. A manual stop during a blue/green deploy can kill
  the new slot or leave the routing inconsistent.
- **Do:** Take the same per-app lock with `try_lock`. Return
  `409 { code: "deploy_in_progress" }` while a deploy holds it.
- **Done when:** a test holds a deploy lock and asserts that start, stop and
  restart return 409.

### P1-4. Desktop updates via the Tauri updater

- **Problem:** Engine self-update targets `current_exe()`, which on desktop is
  the sidecar inside the app bundle, `.deb` or `.msi` install. Overwriting it
  breaks package integrity and macOS code signing, and the next desktop update
  silently reverts it.
- **Do:**
  1. When the engine is launched as the desktop sidecar (pass
     `--managed-by desktop` or an env flag from `desktop/src-tauri/src/engine.rs`),
     `POST /release/update/apply` returns
     `409 { code: "managed_by_desktop" }` and the UI points to the desktop
     update.
  2. Add `tauri-plugin-updater`:
     - updater signing key in CI (Tauri's own key, separate from the engine's
       minisign key; or the same key if the formats allow it — decide in the
       PR);
     - publish a `latest.json` that the updater can read, for each platform's
       bundle (AppImage, MSI/NSIS, macOS `.app.tar.gz`);
     - `.deb`/`.rpm` cannot self-update: show "update available, download"
       instead.
  3. After a desktop update, the backlog item 2 identity check restarts a
     user-mode engine with the new sidecar.
- **Done when:**
  - the updater manifest is produced and signed by `release.yml`;
  - a manual update from a test tag to a newer tag works on at least one
    platform, recorded in PROJECT_MEMORY;
  - the engine refuses self-update when it is managed by the desktop.

### P1-5. Desktop engine startup: port fallback and logs

- **Where:** `desktop/src-tauri/src/engine.rs` (around lines 204–221 and 344).
- **Do:**
  - Keep `0.0.0.0:8080` as the default. If 8080 is busy, try 8081–8099. Then
    show the chosen public URL in the tray and UI, and persist it so the next
    launch prefers it.
  - Send the engine's stdout/stderr to `<data>/logs/engine.log` with size-based
    rotation (for example 10 MB × 5). Do not send them to `Stdio::null()`.
  - Add a tray item "Open engine log".
- **Done when:** a desktop unit test covers port selection. The log file
  exists after launch.

### P1-6. Fleet relay end to end

- After P0-1, check manually that the hub can list, start and stop an app on a
  spoke over the public listener, and record the result. The automated guard is
  the P0-1 regression test.

---

## P2 — v0.1.1 backlog remainder and UI

### P2-1. Launch-contract version and `/apps/reload-drifted` (backlog item 3)

Implement as specified in PROJECT_MEMORY backlog item 3.

### P2-2. Typed app settings UI

- **Problem:** `ui/src/components/DetailPane.tsx` edits app settings and
  security rules as raw JSON textareas. `executable` and `localPath` for
  `releaseSource=none` apps can only be set at create time
  (`ApplicationPane`), and only as "Static Directory".
- **Do:**
  - Add typed forms for each app type, driven by the existing settings schema:
    - `executable`, `args`, `workingDir`, `localPath`, port, health check
      path and interval, env vars (key/value table, secret toggle), restart
      policy, memory limit, `supportsParallelInstances`;
    - a security rules editor with a row-based UI.
  - Keep an "Advanced (JSON)" toggle that round-trips the same object.
  - Validate on the client and show server 4xx messages inline.
- **Done when:** Vitest tests cover editing `executable`/`localPath` on an
  existing app, the JSON round-trip, and display of a validation error.

### P2-3. Small fixes found in the audit

- The UI downloads `/system/backup` via `<a href>`. That works with the cookie
  but not with bearer/token auth, so switch to fetch + blob.
- `service_mgr`'s generated unit is `ExecStart={bin} serve` with no auth or
  env. Document how to set `NEOSCO_LAUNCHER_AUTH=password` and similar
  settings, or add a drop-in.
- The hourly update check only logs. Show "update available" in the UI and
  tray (do not install automatically).

### P2-4. Release `v0.1.1`

Follow backlog item 4. The release must ship with `.sig` files (P0-2), and the
desktop updater manifest (P1-4) must be present.

### P2-5. Tools functional fixes (done 2026-12-08, uncommitted)

Observability crash, security-rule target shape / validation / boot failure, typed rule editor,
two-step 2FA with QR, SSE duplicate events, ports explanation and block move, backup downloads
(UI + desktop webview), error-page defaults and preview. Details in PROJECT_MEMORY milestone log.

Follow-ups found while fixing:

- TOTP replay: a code stays valid for its whole ±30 s window and can be reused; store the last
  accepted time step.
- Path rules compile their regex/glob on every request; compile once when rules load.
- The old UI tests mocked hand-written response shapes that matched the UI's wrong types, which is
  why these defects passed CI. New UI tests should use bodies captured from a running engine.
- Many inline UI actions still have no explicit error handling (only the global
  `unhandledrejection` notification).

---

## P3 — Deep audit of areas not yet covered

Each audit produces findings in a follow-up plan. Do not fix them inline
without a recorded decision.

| Area | What to verify |
|---|---|
| SecOps / WAF | Do rules block real payloads through the proxy (path traversal, SQLi patterns, oversized bodies)? Do bans apply on both listeners and expire? Is CrowdSec sync safe when the endpoint is down? |
| ACME / TLS | Issuance against a staging CA; renewal timing; certificate hot reload with no listener restart; HTTP-01 route on the public listener (still routed correctly after P0-1?). |
| OTel | Exporter failure does not block requests; disabled by default; no secrets in attributes. |
| Backups | Encryption key handling and rotation; scheduler catch-up after downtime; restore of an encrypted backup; retention. |
| Database drivers | Oracle client download is pinned by URL and SHA-256; failure modes are clear. |
| Blue/green deploy | Full deploy from a real release source: download, verify, stage, health, switch, drain, rollback on failed health. |
| Fleet hub logic | Spoke registration, auth token rotation, stale spoke handling. |
| Tools view | Every Tools section works against a live engine (no mocks). |

---

## Verification for every PR

```bash
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test -p neosco-launcher
(cd ui && pnpm typecheck && pnpm lint && pnpm test && pnpm build && pnpm check:zero-cdn)
(cd desktop/src-tauri && cargo clippy --all-targets -- -D warnings && cargo test)
```

Security fixes (P0) also need a runtime reproduction of the original issue
against a debug engine, showing it now fails. Record that in the PR
description.
