# Neosco Launcher — product requirements

Implement the product described in this document. It is the complete brief.

---

## 1. Product

Neosco Launcher is a dual-listener application launcher and operations console
for multiple independent environments.

An environment contains applications of three kinds:

```text
database
process
static
```

The launcher owns environment supervision, routing, process/static deployment,
release installation, update/rollback, database tools, backups, maintenance,
ports, auth, audit, security/SecOps, observability, fleet management (linked
launchers), TLS, and public status.

It is not a business application and has no client-specific screens.

Baseline: Rust/Axum engine, SQLite state, embedded React + Vite + TypeScript +
Mantine static UI, Tauri 2 desktop, GitHub Actions release workflows.

Deferred: dependency graph, index-freshness policy, remote backup sync/upload,
outbound reverse-tunnel relay for NAT/firewalled nodes.

---

## 2. Fixed requirements

### Naming and public boundary

```text
binary / service / package   neosco-launcher
public route                 /neosco-launcher/
environment prefix           NEOSCO_
```

No private client names, private URLs, repository names, tokens, hosts, or
operational details in public source or assets.

### Updates

- Managed client applications are never deployed automatically. App update and
  rollback are explicit operator actions.
- The launcher updates itself from public GitHub Releases using signed
  `latest.json` manifests (Tauri updater format with minisign `.sig` files) plus
  release asset `sha256:` digest verification.
- Self-update checks run automatically hourly and via manual "Check for
  updates" UI/API actions; download and installation happen only on explicit
  operator trigger from the UI or API.
- Staged self-update safety: before swapping binaries, run
  `<new-binary> --self-check` (validating startup and read-only config/migration
  checks) and preserve `<binary>.prev` on disk before atomic replace and
  restart. A post-update watchdog checks that the new launcher binds its admin
  listener and reaches `/readyz` within `20s` (or exits non-zero immediately,
  in which case it automatically restores `<binary>.prev`, restarts, and reports
  update failure).
- The headless engine implements the same `latest.json`, `.sig`, `--self-check`,
  and `<binary>.prev` rollback watchdog for host service installs. After an
  update, the service restarts and adopts running app children without
  restarting them.

### Security model

- Artifact Keeper repository permissions and scoped tokens are the upload
  trust boundary.
- The launcher verifies SHA-256 from the release index or GitHub asset digest,
  plus minisign signatures on launcher self-update manifests.
- Secrets and release tokens are encrypted at rest and never returned by the API.

### Configuration precedence

- `NEOSCO_*` environment variables seed initial defaults once when a setting is
  unset in SQLite.
- Once customized via the UI or API, SQLite is authoritative across restarts.
- If a bad UI setting prevents startup or normal operation, run
  `neosco-launcher config reset <key>` (or `--all`) from the host CLI to clear
  the stored override.

---

## 3. Artifact Keeper integration

Artifact Keeper (open-source Rust artifact registry, v1.12.4+) is the
application-artifact store. It is operated separately from the launcher. The
launcher never creates repositories, users, or tokens; it only reads from a
configured repository with a read-only token.

```text
CI (write token)  -> client repository -> artifacts + index.json
Launcher (read)   -> client repository -> verify SHA -> deploy app
Launcher binary   -> public GitHub Releases, not Artifact Keeper
```

### Store model

- Artifact Keeper backend is targeted at `1.12.4+`.
- One private generic repository per client, for example:
  `client-a`, `client-b`, `client-c`.
- Repository versioning is enabled.
- One non-expiring read-only token per client repository.
- One global non-expiring CI write token.
- CI copies shared artifacts into every applicable client repository. One
  client per artifact.

### Who writes

CI publishes application artifacts (`PUT /api/v1/repositories/{repository}/artifacts/{path}`,
returning `201 Created`) and an index into every client repository using the
write token:

```text
backend/<version>/backend.tar.gz
manager/<version>/manager.tar.gz
api/<version>/api.tar.gz
stable/index.json
preview/index.json
```

CI writes index entries and increments `sequence`. CI owns fan-out and the
index. The launcher does not publish application artifacts.

### Who reads

Each launcher gets the URL, repository, and read-only token for its client:

```text
Artifact Keeper URL   https://<private-domain>
Repository            <client-repository>
Read token            <read-only token>
```

The token is encrypted with the launcher master key and stored in SQLite. It is
never written to the public repository, logs, activity details, or public status.

The launcher calls:

```text
GET /api/v1/repositories/{repository}/download/{channel}/index.json
GET /api/v1/repositories/{repository}/download/{artifact-path}
```

with `Authorization: Bearer <token>`. The client handles
`502 STORED_OBJECT_INTEGRITY` (Artifact Keeper server-side integrity errors)
cleanly alongside client-side SHA-256 verification.

### Release index

```json
{
  "schemaVersion": 1,
  "channel": "stable",
  "sequence": 42,
  "generatedAt": "2026-12-01T00:00:00Z",
  "artifacts": [
    {
      "component": "api",
      "version": "3.5.0",
      "os": "any",
      "arch": "any",
      "path": "api/3.5.0/api.tar.gz",
      "sha256": "<64 lowercase hex>",
      "size": 12345678
    }
  ]
}
```

Launcher selection:

1. fetch the index for the app's channel (inheriting the environment's `channel`
   when the app's own `channel` is unset);
2. filter by `settings.artifactComponent` when set, otherwise the app's internal
   `name` (allowing multiple apps in one environment to deploy the same Artifact
   Keeper component);
3. prefer exact OS/arch over `any`;
4. use the pinned version when set, otherwise the highest SemVer among matching
   entries (pre-releases allowed only on the `preview` channel, not list
   position). A pinned version no longer listed in the index may be redeployed
   from retained local artifacts, but never downloaded from an unlisted path;
5. reject an index whose `sequence` is lower than the last accepted sequence for
   that source/repository/channel; an equal `sequence` is accepted only if the
   index content hash matches the last accepted index;
6. download, verify SHA-256, extract, and deploy. Both `.tar.gz` and `.zip`
   artifact archives are supported (for Unix and Windows builds) with strict
   extraction hardening: reject path traversal (`..` or absolute paths), reject
   symlinks escaping the extract root, enforce configurable max extracted size
   and file-count caps (zip-bomb guard), and extract into a staging directory
   before atomic swap.

### How the launcher uses sources

A release source is:

```text
name
url
repository
read token
```

- `default` is the original connection.
- Named sources allow multiple repositories/clients.
- Tools manages default/named source credentials and provides a "Test
  connection" action per Artifact Keeper source.
- Process/static apps select `settings.releaseSource` in app Settings.
- Missing or `default` uses the default source.
- Process and static apps may set `releaseSource: none` to run a
  local/unmanaged native executable (such as OpenObserve) or serve a local
  static directory configured directly by path in Settings without Artifact
  Keeper.
- A source list returns metadata and `tokenSet`, never the token.
- Updating with a blank token keeps the stored token.
- Deleting a source used by an app returns `409`.
- Database apps do not use Artifact Keeper.

Launcher binary/update assets are separate: public GitHub Releases only.

---

## 4. Data model

### Environment

```json
{
  "schemaVersion": "1",
  "slug": "site-prod",
  "alias": "production",
  "displayName": "Site Production",
  "group": "production",
  "domains": ["prod.example.com"],
  "defaultApp": "portal",
  "channel": "stable"
}
```

- `slug` is the stable internal environment key.
- `alias` is the optional public route prefix. It may differ from `slug`; it
  defaults to `slug` when omitted. Environment aliases are globally unique.
- `displayName` is used in listings. The listing shows `displayName` first and
  the public alias/path second.
- `group` is an optional organizational label (such as `production`, `stage`,
  `development`, or a custom name) used strictly to group environments in UI
  listings; it has no effect on routing, ports, or runtime behavior.
- `domains` is an optional list of globally unique lowercase hostnames (without
  port) routed directly to this environment.
- `canonicalDomainOnly` (optional boolean, default `false`): when enabled on a
  domain-bound environment, path-alias requests (`/<env-alias>/...`) return a
  configured `404` or `301` redirect to the primary domain.
- `publicStatusVisible` (boolean, default `true`): opt-out toggle controlling
  whether this environment appears on unauthenticated `/neosco-launcher/status`.
- `defaultApp` is the optional internal app name used when an app alias does
  not match inside this environment.
- `channel` is the environment default release channel inherited by apps whose
  own `channel` is unset.
- One environment may be configured as the launcher-wide default environment;
  the launcher setting `defaultEnvironment` stores its internal slug.
- Slug/alias/app names: `^[a-z0-9][a-z0-9-]{0,31}$`.
- Apps are the single source of truth within an environment; a newly created
  environment starts empty (the UI may offer an optional "Add database app" step).
- Environments support one-click cloning (creating a new slug, alias, group,
  and fresh port block) and portable JSON export/import of environment, app,
  SecOps rule, and error-page configurations (exports emit secret key names and
  placeholders only, never secret values).
- Launcher state is persisted in SQLite (`<data>/state.db`) in WAL mode, with
  state DB export/backup available in Tools and `/system/backup` (defaults to
  raw `state.db` with a warning that the master key lives separately, plus an
  optional passphrase-encrypted **Full recovery bundle** — an AES-256-GCM
  archive containing `state.db` + master key with the passphrase never stored —
  for single-file disaster recovery on a new host via host CLI
  `neosco-launcher system restore <bundle>`, which prompts for the passphrase,
  validates integrity, stops any running engine, and restores both `state.db`
  and the mode-`0600` master key file).
- Environment runtime state is stored separately from the document.
- Port base is launcher state, not document content.
- Two-level desired state:
  - Environment `desiredState` (`RUNNING` | `STOPPED`) acts as a master gate.
  - Each process app persists its own `desiredState` (`RUNNING` | `STOPPED`),
    and runs iff `env.desiredState == RUNNING && app.desiredState == RUNNING`.
  - Calling `env stop` stops all running apps without erasing their individual
    `desiredState` (so `env start` restores only apps whose own `desiredState`
    is `RUNNING`, leaving manually stopped apps stopped).
  - Calling `app start` while `env.desiredState == STOPPED` returns `409` (UI
    offers to start the environment).

### App

```text
id
environment
name          stable internal app key
alias         optional public route segment; defaults to name
displayName   optional listing label
domains[]     optional hostnames routed directly to this app (process/static only)
kind          database | process | static
provider      optional
settings      JSON
createdAt
updatedAt
```

- `alias` may differ from `name`; app aliases are unique within an environment.
- `domains` are optional globally unique lowercase hostnames (without port)
  across all environments and apps; database apps cannot bind domains.
- `canonicalDomainOnly` (optional boolean, default `false`): when enabled on a
  domain-bound app, requests via its path alias return a configured `404` or
  `301` redirect to its primary domain.
- `publicStatusVisible` (boolean, default `true`): opt-out toggle controlling
  whether this app appears on unauthenticated `/neosco-launcher/status` (the
  status page title is also configurable; database apps are excluded from public
  status).
- The listing shows `displayName` first and alias/name second.
- A process/static app may be marked as the environment default app.
- Only static/process apps can be a default app. A database app cannot receive
  public traffic.

### Maintenance

Environment windows:

```text
id, startsAt, endsAt, message, allowedIps
```

Per-app maintenance:

```text
enabled, message, retryAfterSeconds,
startsAt?, endsAt?, allowedIps[]
```

Process/static only. Active maintenance blocks public requests before the
upstream is contacted and can answer while the app is stopped. Admin API/UI is
unaffected.

Response:

```text
503 Service Unavailable
Retry-After: <seconds>
Cache-Control: no-store
X-Neosco-Maintenance: 1
X-Neosco-Maintenance-Scope: application | environment
Vary: Accept, Content-Type
```

Format priority:

1. `?format=json|xml|html`
2. `.json` / `.xml` path suffix
3. `Accept` quality values, including `+json` / `+xml`
4. request `Content-Type`
5. `X-Requested-With: XMLHttpRequest`
6. HTML

JSON body:

```json
{
  "code": "maintenance",
  "message": "...",
  "environment": "site-prod",
  "app": "api",
  "retryAfter": 300,
  "statusUrl": "/neosco-launcher/status"
}
```

Include `startsAt`/`endsAt` when scheduled. XML/HTML carry the same data. `HEAD`
returns headers with no body.

---

## 5. Application types

### Database

Providers: SQLite, PostgreSQL, MySQL, SQL Server, Oracle. All database apps are
completely independent (settings, schedules, encryption keys, and backups).

Settings:

```text
provider, url or host/database/port, username, passwordRef,
readOnly, backup
```

- Compiled-in query drivers: `sqlx` for SQLite, PostgreSQL, and MySQL;
  `tiberius` for SQL Server.
- Oracle query driver: `oracle` crate (ODPI-C loads Instant Client via `dlopen`
  at runtime). Tools includes a DBeaver-style driver manager with a "Download
  Oracle driver" action that fetches the official Instant Client Basic Light
  zip for the host OS/arch into `<data>/drivers/oracle` and verifies a pinned
  SHA-256. Doctor reports driver status.
- Query console: read-only by default; explicit write mode; 500-row display
  limit; configurable execution timeout (default `30s`) with explicit Cancel
  support; read-only schema/table/column tree browser in the Query tab; and
  CSV/JSON result export.
- Manual + scheduled backups; retention count; disk-space preflight guard
  (configurable minimum free disk, default `500 MB` or `5%`) blocks new backups
  before disk exhaustion can corrupt SQLite.
- SHA-256 sidecar of the backup file (ciphertext file when encrypted); verify
  before restore.
- Restore is explicit and never automatic.
- Optional password encryption.

Backup runners (operator-installed CLIs detected by Doctor):

| Provider | Mechanism |
|---|---|
| SQLite | file snapshot |
| PostgreSQL | `pg_dump` / `pg_restore` |
| MySQL | `mysqldump` / `mysql` |
| SQL Server | `sqlcmd` discovery + `bcp` native export/import |
| Oracle | `exp` / `imp` |

SQL Server restore is data-only; target schema must exist, and target tables are
truncated before import. External tools can be overridden with `NEOSCO_PG_DUMP`,
`NEOSCO_PG_RESTORE`, `NEOSCO_MYSQLDUMP`, `NEOSCO_MYSQL`, `NEOSCO_SQLCMD`,
`NEOSCO_BCP`, `NEOSCO_EXP`, `NEOSCO_IMP`.

Encrypted backup:

- AES-256-GCM, password-derived key, random salt, authenticated chunks.
- Each database app manages its own backup password independently via
  `/environments/{slug}/apps/{name}/backup/unlock`.
- The derived key is persisted encrypted with the launcher master key and used
  ONLY to encrypt scheduled backups unattended. Rotating a DB app's password
  affects future scheduled backups only; older encrypted backups remain
  decryptable with their original password via per-file random salts.
- Restore always requires the operator to enter the password; the stored key is
  never used for decryption. Restore verifies the SHA-256 sidecar first, then
  the GCM authentication tags.
- Compromise of the launcher master key exposes the persisted encryption-only
  backup key; a lost backup password means backups are unrecoverable.

### Process / native runtime

A process app can run any native executable. It must not assume Java, Node, or a
language runtime. Examples: GraalVM native image, Go/Rust/C++ binary, packaged
application, OpenObserve executable.

Each archive includes an artifact manifest `neosco-app.json` at the archive
root:

```json
{
  "schemaVersion": 1,
  "kind": "process",
  "executable": {
    "linux-x86_64": "bin/app",
    "windows-x86_64": "bin/app.exe"
  },
  "args": ["--port", "{port}"],
  "workingDirectory": ".",
  "health": {
    "type": "http",
    "path": "/health",
    "timeoutSeconds": 30
  },
  "portEnv": "PORT",
  "portArg": null,
  "supportsParallelInstances": true,
  "dataSchemaVersion": 1,
  "minRollbackDataSchema": 1
}
```

`executable` may be a string or an `"os-arch"` map; `health.type` is `http`,
`tcp`, or `process` (`path` for `http`, `port` optional for `tcp`). When
`releaseSource` is `none`, the app runs a local/unmanaged native executable
configured directly in Settings (no Artifact Keeper archive or `neosco-app.json`
required). App settings can override manifest values:

```text
releaseSource, artifactComponent?, channel, version
retainArtifacts         default 3
executable
args[]
workingDirectory
dataDirectory?          optional writable app data
env{}                   arbitrary KEY=value
secrets[]               secret references
portEnv / portArg       how the app receives its allocated port
health                  http path | tcp port | process alive
healthTimeoutSeconds
healthIntervalSeconds   default 15
healthUnhealthyThreshold default 3
restartOnUnhealthy      default false
maxMemoryMb?            optional RSS watchdog limit
drainSeconds
stopSignal              default TERM / platform equivalent
stopTimeoutSeconds
restartPolicy           always | on-failure | never
restartBackoffSeconds
deployment              blue-green
```

Execution rules:

- Execute the binary directly; do not go through a shell by default.
- Pass arguments as an argument array, never a concatenated shell string.
- Inject all configured environment variables and resolved secrets.
- Support placeholders such as `{port}`, `{slug}`, `{app}`, `{dataDir}`, and
  `{basePath}` in arguments/environment where configured. At process startup,
  `{basePath}` resolves canonically to `/` if the app has its own `domains[]`
  or is the global default app, `/<app-alias>/` if its environment has
  `domains[]` or is the default environment, and `/<env-alias>/<app-alias>/`
  otherwise (while every proxied request still passes exact per-request
  `X-Forwarded-Prefix`).
- Redirect child stdout/stderr directly to per-app log files opened by the
  launcher and inherited by the child (no pipes). Open inherited log handles
  with `O_APPEND` on Unix and `FILE_APPEND_DATA` with `FILE_SHARE_READ |
  FILE_SHARE_WRITE | FILE_SHARE_DELETE` on Windows so copy-truncate never
  creates sparse null-byte holes (falling back cleanly to rotating on next
  reload or restart if Windows refuses live truncation). The launcher tails
  these files and performs size-based copy-truncate rotation (configurable
  defaults: max `50 MB` per file, `5` rotated files retained per app, optional
  gzip compression on rotated files).
- Create/use the configured working and data directories.
- Track PID, process start time, and process group (named Job Objects without
  `KILL_ON_JOB_CLOSE` on Windows); prevent duplicate instances.
- Adopt a surviving child after launcher restart only when both PID and
  process start time match (reopening the named Job Object on Windows).
- Use a graceful stop signal first; force-kill after the configured timeout.
- Never log secret values.

Runtime supervision, crash-loop, and memory watchdog:

- Periodic runtime health probes run every `healthIntervalSeconds` (default
  `15s`). After `healthUnhealthyThreshold` (default `3`) consecutive failures,
  the app is marked `UNHEALTHY` in status/UI/metrics and fires a webhook alert;
  if `restartOnUnhealthy: true` (default `false`), the supervisor restarts it.
- Restart backoff uses exponential doubling from `restartBackoffSeconds` capped
  at `60s`. If `5` rapid crashes occur within `5` minutes, the app enters
  `CRASH_LOOP` (firing a crash-loop webhook alert while continuing capped
  retries).
- Optional cross-platform `maxMemoryMb` RSS watchdog: if process RSS remains
  above `maxMemoryMb` for `30s`, fire a webhook alert and optionally trigger a
  graceful restart or zero-downtime reload.

Zero-downtime update:

- deploys within an environment are serialized (one blue/green switch at a time);
- disk-space preflight check (configurable minimum free disk, default `500 MB`
  or `5%`) verifies sufficient free space before downloading or extracting
  artifacts;
- fail immediately with a clear explanation if the artifact manifest sets
  `supportsParallelInstances: false` rather than silently restarting with
  downtime, unless the operator explicitly passes `confirmDowntime: true` (via
  the UI confirmation modal or API), which automatically enables per-app
  maintenance `503`, stops the old process, swaps the artifact/config, starts
  the new process, waits for health, and clears maintenance (auto-restarting the
  previous artifact if health fails);
- download the new artifact and prepare it while the old version still serves;
- start the candidate on another free port in the environment block;
- pass the candidate port through the configured placeholder or environment;
- wait for the configured health check;
- switch the proxy route atomically to the candidate;
- keep the old process serving normal in-flight HTTP requests until the
  configured drain interval passes;
- for long-lived streaming connections on the old process after the atomic
  proxy switch to the healthy candidate, cleanly close WebSockets (`1001 Going
  Away`) and SSE streams (with a brief configurable jitter/delay, default
  `0–2s`) so clients immediately reconnect to the new version;
- stop the old process gracefully;
- retain the last `retainArtifacts` (default `3`) artifacts per app for explicit
  rollback;
- if the candidate fails health, keep the old version live and report failure.

Zero-downtime is required. The app must accept an assigned port and tolerate a
second instance during the switch.

Zero-downtime config and secret reload:

- Track a config/secret fingerprint on each running process app. When `env{}`,
  `args[]`, `workingDirectory`, or a referenced secret changes while the app is
  running, show a **"Pending reload"** drift badge and offer a one-click
  **"Zero-downtime reload"** action (`/environments/{slug}/apps/{name}/reload`)
  that executes the same serialized blue/green switch with the current version
  (fresh candidate on a free port -> health check -> atomic route switch -> clean
  WS/SSE close -> drain and stop old). For `supportsParallelInstances: false`
  apps, `/reload` follows the same explicit `confirmDowntime: true`
  maintenance-wrapped opt-in rule.

Rollback:

- Explicit operator action targeting any retained artifact version.
- Allowed from current `C` to target `P` only when
  `P.dataSchemaVersion >= C.minRollbackDataSchema`; otherwise return `409`
  explaining that a database restore is required. Missing schema fields are
  treated as compatible with a warning.
- Database restore is separate from application rollback.

### Static

Archive manifest `neosco-app.json` at the archive root:

```json
{
  "schemaVersion": 1,
  "kind": "static",
  "root": "dist"
}
```

Settings:

```text
releaseSource, artifactComponent?, channel, version, retainArtifacts,
deployment=atomic, spa
```

- When `releaseSource` is `none`, the app serves a local static directory
  configured directly in Settings (no Artifact Keeper archive or
  `neosco-app.json` required).
- Download/verify artifact; retain the last `retainArtifacts` (default `3`).
- Serve from launcher.
- Atomic switch; keep previous retained artifacts for explicit rollback.
- `spa=true`: if the requested file exists, serve it; otherwise serve
  `index.html` for navigation/client-side routes and keep the browser URL
  unchanged. The client router handles the path.
- Rewrite/inject `<base href="<matched-prefix>">` in served `index.html` per
  request using the actual matched route prefix (`/<env>/<app>/`, `/<env>/`,
  `/<app>/`, or `/`), and expose `basePath` in `runtime-config.json` (no secrets).
  SPAs must be built with relative asset paths.
- Missing asset files with extensions return 404.
- No internal port.

---

## 6. Routing, proxy, ports

### Listeners and routes

```text
Public listener (service default :80 / :443 TLS, desktop fallback :8080; configurable)
  /<env-alias>/<app-alias>/     app
  /neosco-launcher/status       public status (always enabled)
  /neosco-launcher/healthz      liveness probe (always enabled, unauthenticated)
  /neosco-launcher/readyz       readiness probe (always enabled, unauthenticated)
  /neosco-launcher/             UI (when publicAdminUi is enabled; password-protected)
  /neosco-launcher/api/v1/      API (token/session when publicAdminUi is enabled, OR
                                authenticated Relay Token when relayEnabled is enabled)
  /neosco-launcher/tools        Tools (when publicAdminUi is enabled)

Admin listener (first port of launcher-reserved block 0, default 127.0.0.1:41000;
                persisted to <data>/runtime.json alongside mode-0600 token file)
  /neosco-launcher/             UI (auto-logged-in for desktop via local mode-0600 token file)
  /neosco-launcher/api/v1/      API
  /neosco-launcher/status       public status
  /neosco-launcher/healthz      liveness probe
  /neosco-launcher/readyz       readiness probe
  /neosco-launcher/metrics      Prometheus metrics (admin token by default)
  /neosco-launcher/tools        Tools
```

- `publicAdminUi` is a user toggle (default `true` for the host service)
  controlling whether `/neosco-launcher/` UI and management API are exposed on
  the public listener; `/neosco-launcher/status` is always available (showing
  non-database environments/apps by default with per-environment and per-app
  `publicStatusVisible` opt-out toggles and a configurable page title).
  `relayEnabled` is an independent toggle controlling whether authenticated
  Relay Token requests to `/neosco-launcher/api/v1/` are accepted over the
  public listener even when `publicAdminUi` is `false`.
- Internal environment `slug` and public `alias` may differ.
- Internal app `name` and public `alias` may differ.
- Environment aliases are globally unique; app aliases are unique within an
  environment.
- Changing an alias changes the public route without changing the internal key.
- The listing shows display name first, public alias/path second.

### Domain, alias, and fallback routing

Environments and process/static apps may define optional `domains[]` (globally
unique lowercase hostnames without port, aligning cleanly with multi-domain
`NEOSCO_ACME_DOMAINS`). One environment may be marked the launcher-wide default
environment, and one process/static app per environment may be marked the
environment default app. All are optional.

Resolution order:

1. Reserved `/neosco-launcher/...` routes never fall back.
2. Check the incoming `Host` header (lowercased, port stripped):
   - If `Host` matches an **app's** `domains[]`, route directly to that app and
     preserve the full path (`X-Forwarded-Prefix: /`).
   - Else if `Host` matches an **environment's** `domains[]`, match the first
     path segment against that environment's app aliases (`X-Forwarded-Prefix:
     /<app-alias>/`, app sees remainder); if unmatched and that environment has a
     default app, route to its default app and preserve the full path
     (`X-Forwarded-Prefix: /`); otherwise return 404.
3. If `Host` matches no configured domain, fall back to path-based alias
   routing:
   - Match the first path segment against environment aliases (environment
     aliases win over default-environment app aliases on collision; the UI
     warns about collisions).
   - If an environment matches, match the next segment against its app aliases;
     if unmatched and that environment has a default app, use the default app
     and preserve the remainder after the environment prefix; otherwise return
     404.
   - If no environment alias matches and a default environment exists, match the
     first path segment against the default environment's app aliases; if still
     unmatched and the default environment has a default app, use it and
     preserve the original path.
   - If no environment/default exists, return 404.
   - `/` (without a matching host domain) resolves to the default
     environment/default app when configured.

Examples:

```text
prod.example.com/api/users   env domain + app          -> prod/api sees /users
prod.example.com/            env domain + default app  -> prod default app sees /
/prod/api/users              explicit env + app        -> prod/api sees /users
/prod/dashboard              env + unknown app         -> prod default app sees /dashboard
/api/users                   default-env app match     -> default-env/api sees /users
/unknown/path                unknown env & app         -> default env/default app sees /unknown/path
/                            root                      -> default env/default app sees /
```

- A default app must be `static` or `process`; database apps cannot receive
  public traffic.
- When `canonicalDomainOnly: true` is set on a domain-bound environment or app,
  requests hitting its path alias instead of a configured domain return `404` or
  `301` redirect to the primary domain (configurable).
- Fallback forwarding preserves the unmatched path; it does not redirect to the
  default app's alias.
- `X-Forwarded-Prefix`:
  - app-domain match: `/`
  - environment-domain + app alias match: `/<app-alias>/`
  - environment-domain + default app fallback: `/`
  - explicit path env + app: `/<env-alias>/<app-alias>/`
  - known-environment default app fallback: `/<env-alias>/`
  - default-environment app alias match at root: `/<app-alias>/`
  - global default fallback: `/`
- If fallback is not configured, unknown paths return 404; they never fall
  through to the launcher or another environment.

### Ports, trusted proxies, and headers

Process apps bind loopback only.
- Port range `NEOSCO_PORT_RANGE` (default `41000-41999`), block size
  `NEOSCO_PORT_BLOCK_SIZE` (default `16`).
- Block 0 (`41000-41015`) is reserved for the launcher (the first port, default
  `41000`, is the loopback admin listener; `<data>/runtime.json` publishes the
  active admin bind address alongside the mode-0600 local token file).
- One persisted block per environment; block base is launcher state.
- Process app uses a free port in the block.
- Deploys are serialized per environment so at most one blue/green switch uses
  a second port at a time (max 15 process apps per environment with block size
  16; creating more returns a clear error).
- Static app uses no internal port.
- Manual block set requires stopped environment; delete releases block.

Trusted proxy CIDRs and header trust:

- `NEOSCO_TRUSTED_PROXIES` (CIDR list, also live-editable in Tools) defines
  upstream reverse proxies (such as Nginx, IIS, or a load balancer) whose
  forwarding headers are trusted.
- Optional `requireTrustedProxy` toggle (`NEOSCO_REQUIRE_TRUSTED_PROXY`,
  default `false`, live-editable in Tools): when enabled, any connection to the
  public listener whose peer socket IP is not in `trustedProxies` is rejected
  with `403`, except `/neosco-launcher/healthz`, `/neosco-launcher/readyz`, and
  `/.well-known/acme-challenge/` (the loopback admin listener is unaffected).
- Client IP extraction: when the peer is in `trustedProxies`, extract the true
  client IP from a configurable header (default `X-Forwarded-For`, taking the
  rightmost IP not in `trustedProxies` to prevent spoofing; or a configured
  single-IP header such as `X-Real-IP` or `CF-Connecting-IP`). When the peer is
  not trusted, strip all incoming forwarding headers (`Forwarded`,
  `X-Forwarded-For`, `X-Forwarded-Host`, `X-Forwarded-Proto`,
  `X-Forwarded-Prefix`, `X-Real-IP`) and use the direct peer socket IP.
- W3C trace context trust (`traceContextTrust`): `trusted-only` (default —
  accept incoming `traceparent`/`tracestate` only from peers in `trustedProxies`,
  starting a fresh root trace for untrusted callers so internet clients cannot
  spoof trace IDs) or `always`. Active trace context is always forwarded to
  upstream apps.

Proxy strips incoming forwarding headers from untrusted peers and injects:

```text
X-Neosco-Client-IP            resolved client IP
X-Forwarded-For               always written (resolved client IP, or preserved
                              trusted chain with proxy hop appended when enabled)
X-Forwarded-Proto
X-Forwarded-Host
X-Forwarded-Prefix
traceparent                   active W3C trace context (when tracing is enabled)
tracestate                    active W3C trace context (when tracing is enabled)
```

Loopback binding is the upstream trust boundary.

### Streaming and WebSockets

- Full WebSocket (`Upgrade: websocket`, preserving upgrade and subprotocol
  headers, with configurable idle timeout — disabled or long by default) and
  Server-Sent Events (`text/event-stream`, zero response buffering, immediate
  flush) pass-through for managed process apps.

### TLS

Optional `rustls` termination on the public listener:

- Manual PEM certificates via `NEOSCO_TLS_CERT` and `NEOSCO_TLS_KEY`,
  hot-reloaded on file change; OR
- Built-in ACME (Let's Encrypt) via `rustls-acme` configured with
  `NEOSCO_ACME_DOMAINS` and `NEOSCO_ACME_EMAIL`, with certificate cache stored
  in the launcher data directory.
- Optional HTTP-to-HTTPS redirect when TLS is active.
- Plain HTTP behind a reverse proxy remains supported with
  `NEOSCO_TRUSTED_PROXIES`.

---

## 7. API

Base: `/neosco-launcher/api/v1`

Core groups:

```text
/environments
/environments/{slug}
/environments/{slug}/start|stop|restart|status
/environments/{slug}/clone
/environments/{slug}/export
/environments/import
/environments/{slug}/ports
/environments/{slug}/secrets
/environments/{slug}/maintenance
/environments/{slug}/security
/environments/{slug}/error-pages
/environments/{slug}/apps
/environments/{slug}/apps/{name}
/environments/{slug}/apps/{name}/start|stop|restart|status
/environments/{slug}/apps/{name}/reload
/environments/{slug}/apps/{name}/logs
/environments/{slug}/apps/{name}/config
/environments/{slug}/apps/{name}/update
/environments/{slug}/apps/{name}/rollback
/environments/{slug}/apps/{name}/schema
/environments/{slug}/apps/{name}/query
/environments/{slug}/apps/{name}/query/cancel
/environments/{slug}/apps/{name}/backups|backup|restore
/environments/{slug}/apps/{name}/backup/unlock
/environments/{slug}/apps/{name}/backup-policy
/environments/{slug}/apps/{name}/maintenance
/environments/{slug}/apps/{name}/security
/environments/{slug}/apps/{name}/error-pages
/release
/release/config
/release/sources
/release/sources/{name}
/release/sources/{name}/test
/release/artifacts
/release/update/check
/release/update/apply
/drivers
/auth/setup
/auth/login
/auth/logout
/auth/session
/auth/one-time-exchange
/auth/2fa
/security
/security/rules
/security/bans
/security/events
/security/error-pages
/observability
/observability/live
/logging/level
/alerts/webhooks
/alerts/webhooks/{name}
/alerts/webhooks/{name}/test
/system/backup
/system/config/export
/system/config/import
/system/shutdown
/relay/config
/relay/token
/fleet/nodes
/fleet/nodes/{id}
/fleet/nodes/{id}/test
/fleet/overview
/fleet/nodes/{id}/proxy/{*path}
/fleet/updates/apply
/ports
/ports/check
/doctor
/activity
/events
/public/status
```

- Management API addresses environments/apps by internal `slug`/`name`, not by
  public alias.
- All JSON except maintenance/error-page formats, SSE streams, and log/status
  HTML.
- Error: `{code, message, details}`.
- Secrets, observability exporter header values, CrowdSec LAPI keys, webhook
  URLs/signing secrets, hub-stored remote Relay Tokens, and TOTP secrets are
  encrypted at rest and write-only (spoke Relay Tokens are stored hashed at rest,
  shown once on generation/rotation, and never returned to browsers).
- Live streams (`/events`, `/security/events`,
  `/environments/{slug}/apps/{name}/logs?follow=true`, and
  `/observability/live?stream=true`) use Server-Sent Events (SSE).
- `/environments/{slug}/apps/{name}/start` returns `409` when the parent
  environment's `desiredState` is `STOPPED`.
- `/environments/{slug}/apps/{name}/update` and `/reload` accept
  `confirmDowntime: true` exclusively for `supportsParallelInstances: false`
  apps (explicitly opted-in maintenance-wrapped replacement).
- `/environments/{slug}/apps/{name}/reload` triggers a zero-downtime
  config/secret reload for a running process app; `/apps/reload-drifted`
  serially blue/green reloads drifted `supportsParallelInstances: true` apps
  across environments (skipping `supportsParallelInstances: false` apps with a
  downtime-confirmation notice so silent downtime never occurs); `/schema`
  returns read-only DB schemas/tables/columns; `/query/cancel` cancels an active
  query.
- `/environments/{slug}/clone`, `/environments/{slug}/export`,
  `/environments/import`, `/system/config/export`, and `/system/config/import`
  handle cloning and portable JSON config snapshots (emitting secret key
  names/placeholders only, never secret values).
- `/alerts/webhooks` manages standalone webhook alerting targets and tests;
  `/system/backup` exports raw `state.db` by default (with separate master-key
  warning) or an optional passphrase-encrypted full recovery bundle (`state.db`
  + master key); `/system/shutdown?stopApps=true|false` shuts down the launcher
  with explicit child stop control.
- `/relay/config` handles GET/PUT `relayEnabled` and Relay IP allowlist;
  `/relay/token` generates/rotates (returning the token once), revokes, or
  checks metadata (`tokenSet`, never the token); `/fleet/nodes` and
  `/fleet/nodes/{id}` manage linked remote launchers (blank token on PUT keeps
  the stored token); `/fleet/nodes/{id}/test` verifies HTTPS reachability, relay
  token, and remote version; `/fleet/overview` returns live aggregated status
  across linked nodes; `/fleet/nodes/{id}/proxy/{*path}` proxies API and SSE
  traffic server-side (rejecting depth > 1 chaining when the caller is
  relay-authenticated); `/fleet/updates/apply` triggers explicit bulk launcher
  self-update across selected linked node IDs.
- `/release/sources/{name}/test` verifies Artifact Keeper connectivity and
  read-token access; `/system/backup` exports/backs up the launcher SQLite state
  database.
- `/auth/*` covers first-run setup, password login, logout, session info,
  one-time browser login exchange, and TOTP 2FA management.
- `/security` handles GET/PUT global SecOps settings (trusted proxies,
  `requireTrustedProxy`, client IP header, `traceContextTrust`, Global
  Always-Allow bypass CIDRs, customizable pipeline stage order, rate limits,
  DoS/connection limits, WAF defaults, auto-ban policy, CrowdSec LAPI config,
  GeoIP `.mmdb` path/status, security headers, admin IP allowlist);
  `/security/rules` manages reusable multi-target rules (targeting Global,
  Selected Environments, or Selected Env+App pairs for IP allow/deny, path
  rules, rate limits, WAF custom rules, and header profiles); `/security/bans`
  manages the Unified Blocklist DB (manual bans, auto-bans, and CrowdSec bans
  with source, reason, expiry, hit count, and unban/override actions);
  `/security/events` streams live/recent admin-only security events with real
  client IPs; `/security/error-pages` manages global 4xx/5xx templates;
  per-environment and per-app `/security` and `/error-pages` manage scoped
  overrides (including per-route rate limits and CORS policy per app).
- `/observability` handles GET/PUT settings (exporter, sampler, app OTEL env
  injection); `/observability/live` returns current live dashboard values;
  `/logging/level` handles GET/PUT runtime log level.
- `/neosco-launcher/metrics`, `/neosco-launcher/healthz`, and
  `/neosco-launcher/readyz` live outside the `/api/v1` base.
- Public status and `healthz`/`readyz` probes are unauthenticated and minimal
  (`/neosco-launcher/readyz` returns HTTP `200` with minimal JSON `{ "ok": true,
  "version", "buildFingerprint", "serviceMode" }` so the Desktop shell and
  update handoff watchdog can verify engine build identity).
- Embedded UI `index.html` is served with `Cache-Control: no-store` so browsers
  and Desktop WebViews never load stale HTML referencing removed hashed JS
  chunks after an engine upgrade.
- All other API routes require admin token/session (`/metrics` is admin-listener
  only and requires the admin token unless `NEOSCO_METRICS_PUBLIC=true`).
- Release source list never returns tokens.

---

## 8. UI

Use a three-pane workspace:

```text
environment pane -> application pane -> application detail
```

Top bar: identity, Launcher Switcher (`Local` or any linked remote node, also
searchable in `Cmd/Ctrl+K`), breadcrumb, search, theme, Tools, sign-out. When
managing a linked remote node, display a clear colored context banner
(`Managing: <Node Display Name> — <host>`) across the top of the workspace so
operators never confuse which client launcher they are acting on.

Environment pane: production/stage/development/custom groups; display name,
alias/path, active count; add environment.

Application pane: database/process/static groups; display name, alias/path,
kind/provider, version, state, maintenance marker; add application.

Listings favor readable display names and show the public alias/path second.
Internal slug/name remains stable when an alias changes.

Detail pane: header and actions (including a **"Pending reload"** drift badge
and one-click **"Zero-downtime reload"** button when config/secrets change on a
running process app; Query tab with read-only schema/table/column tree sidebar,
Cancel button, and CSV/JSON export), tabs:

```text
Overview, Settings, Security, Backups, Query, Maintenance, Logs
```

Tools at `/neosco-launcher/tools` (a section of the same SPA): environments
(with clone action), release sources (with connection test), artifact query,
drivers, ports, backups/encryption (including launcher state DB backup/export),
config export / import, security / SecOps (Unified Blocklist view across
manual/auto-ban/CrowdSec with instant unban, customizable pipeline order, Global
Always-Allow CIDRs, and reusable multi-target rule assignment), error pages,
alerts / webhooks, fleet overview & remote relay (live node cards/table,
Add/Edit/Test/Remove linked node, explicit "Update selected launchers" bulk
self-update, and local Relay Token / IP allowlist controls), doctor, activity,
launcher health / observability, launcher updates.

Visual direction, frontend stack, and Ocean design system (T3 Code–inspired,
self-hosted, zero CDN):

- **Frontend stack:** React + Vite + TypeScript + Mantine (`@mantine/core`,
  `@mantine/hooks`, `@mantine/spotlight` for `Cmd/Ctrl+K`,
  `@mantine/notifications`, `@mantine/form`, `@mantine/dates`) with `lucide-react`
  inline SVG icons, bundled statically into the Rust binary (zero runtime CDN).
- **Ocean theming:** Mantine `createTheme` + `CSSVariablesResolver`
  (`defaultColorScheme="auto"`) mapping semantic CSS variable tokens for paired
  **Dark Ocean** and **Light Ocean** themes plus a `System` auto-sync toggle in
  the top bar:
  - Dark Ocean: abyss navy canvas (`#09131d`), slate-teal surfaces
    (`#0f1e2e` / `#13263a`), ocean borders (`#1c354f`), ice-white text
    (`#e6f4fe`), cool slate muted text (`#89a8c4`), electric cyan/sky accent
    (`#38bdf8` / `#06b6d4`), deep ocean secondary (`#0284c7`), calm status tones
    (emerald `#10b981`, amber `#f59e0b`, coral-red `#ef4444`).
  - Light Ocean: cool mist canvas (`#f4f9fc`), frost surfaces
    (`#ffffff` / `#eaf3f8`), ocean-slate borders (`#cfe0ec`), deep navy text
    (`#0b1d2e`), muted slate text (`#4b6780`), vivid ocean-blue accent
    (`#0284c7` / `#0891b2`).
- Self-hosted typography (bundled `.woff2`, zero CDN): `Inter` (`--font-sans`)
  for UI chrome, forms, and tables; `JetBrains Mono` (`--font-mono`) for slugs,
  aliases, ports, CIDRs, logs, SQL, trace IDs, and JSON, with `tabular-nums` on
  metrics, counts, and latencies.
- Inherited-config override UX: at Environment and App levels (Security, Error
  Pages, and inheritable settings), each section displays inherited values (with
  a source badge showing Global or Environment) read-only behind an explicit
  **"Override inherited settings"** toggle; customization unlocks only when
  enabled, and turning the toggle off cleanly reverts the section to
  inheritance.
- Do not copy T3 Code source or depend on a font/icon CDN.

Responsive layout across viewports (adaptive, no fixed pixel column locks):

- Wide desktop (`>=1280px`): full three-pane workspace (`Environment rail` |
  `Application list` | `Detail workspace`).
- Laptop (`1024px–1279px`): collapsible environment rail + two-pane
  (`Applications` + `Detail`).
- Tablet (`768px–1023px`): slide-out navigation drawer + full-width `Detail`
  workspace with a horizontally scrollable tab bar.
- Narrow viewports (`<768px`): single-pane stack navigation (`Environments` ->
  `Apps` -> `Detail` with breadcrumb back navigation), responsive card-table
  fallback for dense tables (ports, security rules, logs, query results), and
  touch-friendly targets (`>=40px`).

---

## 9. Auth, secrets, audit

- `NEOSCO_LAUNCHER_AUTH=password` first-run setup/login.
- `NEOSCO_LAUNCHER_ADMIN_TOKEN` fixed bearer token.
- Default `none` only for loopback development.
- HttpOnly SameSite=Strict session, 12 hours, Secure on HTTPS.
- One launcher admin identity in the accepted baseline.
- Loopback admin listener (discovered via `<data>/runtime.json`, first port of
  block 0, default `127.0.0.1:41000`) authenticates desktop clients via a local
  mode-0600 token file; "Open Web UI in browser" uses a one-time login URL
  exchanged for a session cookie.
- Secret values write-only; AES-256-GCM at rest.
- Master key from `NEOSCO_LAUNCHER_MASTER_KEY` or a 32-byte mode-0600 file;
  rotate via host CLI `neosco-launcher key rotate` (generates or reads a new
  master key, atomically re-encrypts every encrypted row in `state.db` in one
  SQLite transaction, and writes the new mode-0600 key file; warns and refuses
  if `NEOSCO_LAUNCHER_MASTER_KEY` env var is currently set so the rotated
  database remains decryptable on restart).
- Optional Admin IP allowlist (CIDR list) restricting `/neosco-launcher/` UI and
  API access on the public listener independently of app IP rules.
- Optional TOTP 2FA (RFC 6238, pure Rust) for admin password login, with
  single-use hashed recovery codes generated at enrollment and host-level
  recovery via `neosco-launcher auth reset-2fa`.
- Admin login brute-force lockout (feeds into behavioral auto-ban) and
  `Origin`/`Sec-Fetch-Site` CSRF checks on cookie-authenticated mutating
  requests.
- Append-only audit log: auth, lifecycle, ports, sources, backups, maintenance,
  secret names, updates, mutating API calls, with configurable retention
  (default `90 days`, optional JSONL export before auto-prune) and periodic
  SQLite incremental vacuum so `state.db` stays bounded.
- No secrets in audit details or public status.

---

## 10. Security and SecOps

### Platform independence

- All built-in protections run in pure Rust inside the Axum proxy middleware
  with zero OS firewall (`iptables`, `nftables`, Windows Firewall) or C/C++
  library dependencies, behaving identically on Linux, macOS, and Windows.
- All SecOps settings and rules are live-editable in Tools and app Settings
  without restart.

### Pipeline evaluation order and targeting

Fixed non-overridable safety guards run first on every request:

1. **Loopback admin exemption & authenticated management bypass:** the loopback
   admin listener (`127.0.0.1:<admin-port>`) is always exempt from public
   SecOps bans, rate limits, GeoIP, and WAF so operators can never lock
   themselves out. Valid relay-authenticated requests (matching the Relay IP
   allowlist) and authenticated admin sessions on `/neosco-launcher/api/v1/`
   likewise bypass public app WAF, GeoIP, and app rate-limit rules (so remote
   DB Query Console SQL or custom WAF regex edits never trigger false blocks),
   while invalid relay tokens feed strict auth brute-force lockout and
   behavioral auto-ban.
2. **Trusted proxy & IP resolution:** `requireTrustedProxy` (bypassing
   `/neosco-launcher/healthz`, `/neosco-launcher/readyz`, and
   `/.well-known/acme-challenge/`) and client IP extraction.
3. **Global Always-Allow (Bypass) CIDRs:** matching clients skip all security
   rules (no WAF, rate limit, GeoIP, path deny, auto-ban, or CrowdSec).
4. **Unified Blocklist DB:** centralized store and UI/API view combining active
   manual bans, behavioral auto-bans, and CrowdSec decisions (tracking source,
   reason, expiry, and hit count, with instant unban/override in Tools and
   `/security/bans`). Stores active bans only and automatically prunes expired
   auto-bans periodically.

After the fixed safety guards, the remaining stages execute in an
operator-customizable order (default: `GeoIP` -> `IP allow/deny` ->
`Rate limit` -> `Maintenance` -> `Path deny` -> `Request hardening / WAF` ->
`Proxy / Static`).

Reusable multi-target rules and precedence:

- Any security rule (rate limit, path deny/allow, IP/GeoIP, WAF custom rule,
  or security header profile) can target `Global`, `Selected Environments`, or
  `Selected Env+App` pairs, with optional per-app overrides and exclusions.
- Precedence uses **narrowest scope wins**: `App override` >
  `Environment-targeted rule` > `Global rule`.
- Environment-level and app-level customizations require enabling an explicit
  **"Override inherited settings"** toggle before editing; turning the toggle
  off cleanly reverts that section to inheritance.

### Rate limiting

- Token-bucket / GCRA rate limiter keyed by resolved client IP across global,
  per-environment, per-app, per-route prefix overrides, and stricter auth/login
  buckets.
- Allowlist CIDRs bypass limits.
- Rejects over-limit traffic with `429 Too Many Requests`, `Retry-After`, and
  `X-RateLimit-*` headers.

### Public path deny/allow rules

- Per-environment and per-app rules matching path prefixes, globs, or regexes
  (plus optional HTTP methods) to block internal or sensitive paths from public
  access (for example `/actuator/**`, `/.env`, `/.git/**`, `/swagger*`).
- Configurable response: `403` or stealth `404`.

### IP allow/deny lists and GeoIP

- CIDR allowlists and denylists globally and per environment or app.
- Optional pure-Rust country allow/deny using a local MaxMind GeoLite2 `.mmdb`
  file (`maxminddb`, zero network lookups at request time; `.mmdb` path
  configured in Tools and status checked by Doctor).

### L4/L7 DoS and request hardening

- Per-IP max concurrent connections, per-IP max in-flight requests, and
  slow-header / slow-body (Slowloris) read timeouts. Slow-body timeout applies
  only to stalled request uploads and never terminates idle SSE streams.
- Configurable max request body, header, and URL sizes; HTTP method allowlist;
  rejection of malformed UTF-8, null bytes, and path-traversal sequences.

### Security response headers and CORS

- Configurable per-environment and per-app response headers
  (`Strict-Transport-Security` when TLS is active,
  `X-Content-Type-Options: nosniff`, `X-Frame-Options` /
  `Content-Security-Policy`, `Referrer-Policy`, `Permissions-Policy`), plus
  upstream `Server` and `X-Powered-By` header stripping.
- Per-app CORS policy management (allowed origins, methods, headers,
  credentials, and `max-age`).

### Lightweight pure-Rust WAF

- Curated rule packs covering SQL injection, XSS, path traversal, command
  injection, SSRF, dotfile/backup/scanner probes, and known bad scanner
  User-Agents, plus operator custom rules (path, query, header, and body
  regexes).
- Body inspection applies only to text/JSON/form request bodies up to
  `maxInspectBodyBytes` (default `128 KB`), skipping binary/multipart upload
  streams and WebSocket frames after the HTTP upgrade handshake.
- Mode configurable globally and per environment or app as `off` | `detect`
  (log and metric only) | `block`, with per-rule path exclusions to silence
  false positives without disabling the WAF.

### Behavioral auto-ban

- Tracks sliding-window violations per client IP (repeated admin login
  failures, WAF triggers, 403/404 scanner bursts, repeated 429 violations) and
  records temporary bans with escalating TTL in the Unified Blocklist DB.
- Global Always-Allow bypass CIDRs and permanent allowlists prevent
  self-lockout; all active bans are viewable and manually
  bannable/unbannable in Tools and via `/security/bans`.

### Native CrowdSec LAPI bouncer

- Pure-Rust HTTP bouncer polling a configured CrowdSec Local API
  (`/v1/decisions/stream`, API key stored encrypted at rest) into the Unified
  Blocklist DB (backed by an in-memory CIDR radix tree) to enforce CrowdSec
  ban decisions directly in the proxy across all OSes.
- Emits CrowdSec-parseable structured JSON security logs so an optional CrowdSec
  agent can ingest launcher events.

### Custom 4xx/5xx error pages

- Launcher-generated errors (`403`, `404`, `429`, `502`, `503`, `504`) support
  customizable hierarchical templates (`global` -> `environment` -> `app`) using
  safe static placeholders (`{{status}}`, `{{title}}`, `{{message}}`,
  `{{requestId}}`, `{{environment}}`, `{{app}}`, `{{retryAfter}}`) with strict
  CSP, no arbitrary code execution, and no upstream internal leaks.
- Upstream app error interception is opt-in per app (`false` by default) for
  explicitly selected status codes, and by default intercepts only browser/HTML
  requests so REST/JSON API error bodies are never corrupted; JSON/XML clients
  receive structured error payloads following the same content-negotiation
  rules as maintenance responses.

### SecOps telemetry and privacy boundary

- Every block or detection emits an OTel metric/span event and a structured
  security log.
- `/security/events` is backed by a bounded in-memory ring buffer (last `2,000`
  events for live triage) plus the size-rotated CrowdSec JSON log file — never
  writing per-request security hits to SQLite. Long-term security event history
  lives in the configured OpenTelemetry observability backend.
- Real client IPs are visible in the authenticated admin SecOps view/API for
  triage and banning, while external OTel telemetry continues to hash client IPs.

---

## 11. Observability

### Standard and export

- OpenTelemetry-native traces, metrics, and logs exported over OTLP (gRPC or
  HTTP/protobuf) to any configured collector/backend (for example OpenObserve
  or the Grafana stack). Off by default.
- Configuration: `NEOSCO_OTEL_ENABLED`, `NEOSCO_OTEL_EXPORTER_OTLP_ENDPOINT`,
  `NEOSCO_OTEL_EXPORTER_OTLP_PROTOCOL` (`grpc` | `http`),
  `NEOSCO_OTEL_EXPORTER_OTLP_HEADERS` (header values stored as encrypted
  secrets and never returned), TLS options, `NEOSCO_OTEL_SERVICE_NAME` (default
  `neosco-launcher`), and `NEOSCO_OTEL_RESOURCE_ATTRIBUTES`.
- Observability settings are also editable in Tools and applied live without
  restart.

### Prometheus endpoint

- `/neosco-launcher/metrics` exposes Prometheus text-format metrics on the
  loopback admin listener only.
- Requires the admin token by default; `NEOSCO_METRICS_PUBLIC=true` allows
  unauthenticated scraping on loopback.

### Instrumentation scope

Traces and metrics cover all launcher internals:

- every HTTP request on both listeners: route kind (`app` | `fallback` |
  `admin` | `status` | `static`), environment slug, app name, method, status
  class, latency, and request/response bytes;
- proxy upstream connect, TTFB, and total timing;
- deploy, rollback, backup, restore, health checks, and self-update check/apply
  as spans with step-level child spans (download, verify, extract, start
  candidate, health, switch, drain, stop);
- supervisor events: start, stop, crash, restart, adopt, backoff;
- Artifact Keeper index/artifact fetches, DB query console calls (provider,
  duration, row count; never SQL text or params), scheduler jobs, and SQLite
  operation timings;
- launcher process metrics: CPU, RSS, open FDs/handles, threads, and Tokio
  runtime metrics (workers, tasks, queue depth).

### Per-app supervision metrics and env injection

- For each managed process app, the launcher exports CPU, RSS, restarts,
  uptime, health-check latency, and state.
- The launcher does not collect or forward managed apps' own logs or traces.
- When configured per app or environment, the launcher injects
  `OTEL_EXPORTER_OTLP_ENDPOINT`, `OTEL_SERVICE_NAME` (default
  `<env-slug>-<app-name>`), and `OTEL_RESOURCE_ATTRIBUTES` into the app
  environment.

### Trace propagation and sampling

- Continue incoming W3C `traceparent`/`tracestate` headers according to the
  configurable `traceContextTrust` policy (`trusted-only` by default, or
  `always`; see Routing, proxy, ports), and always inject active
  `traceparent`/`tracestate` into proxied upstream app requests when tracing is
  enabled.
- Parent-based trace sampling with default ratio `1.0`, configurable via
  `NEOSCO_OTEL_TRACES_SAMPLER_ARG`. Errors and lifecycle operations (deploy,
  rollback, backup, restore, update) are always recorded.

### Launcher logs and health probes

- Structured JSON logs via `tracing` to stdout/journald/service log, and to OTLP
  when enabled. Log level is changeable at runtime from the UI/API without
  restart.
- `/neosco-launcher/healthz` (liveness) and `/neosco-launcher/readyz` (SQLite,
  listeners, and supervisor ready) are served on both listeners,
  unauthenticated, status code only with no details. Reserved paths, never fall
  back.

### Built-in live dashboard

- A "Launcher health" page in Tools shows only live current values (request
  rate, latency, errors per environment/app, in-flight operations, supervisor
  states, resources, disk free space, and exporter connection status).
- No local storage of telemetry history; long-term history is the external
  backend's job.

### Built-in webhook alerting

- Standalone alert webhooks (Slack, Discord, Microsoft Teams, or generic
  HMAC-SHA256 signed JSON webhook; URLs and signing secrets stored encrypted
  and write-only; test button in Tools and `/alerts/webhooks/{name}/test`).
- Fires on critical events with configurable per-event cooldown and
  deduplication: app crash-loop, health-check failure, backup failure, low disk
  space, TLS certificate expiring (`<14 days`), and SecOps auto-ban or WAF
  bursts — works even with no external OpenObserve or Grafana stack.

### Privacy and cardinality

- Telemetry follows audit redaction rules: never include secrets, tokens, SQL
  text or params, query strings, cookies, or auth headers; client IPs are
  hashed.
- Metric labels are low-cardinality only: environment slug, app name, route
  kind, method, and status class; never raw paths.

---

## 12. Fleet and linked launchers

### Topology

- The same single `neosco-launcher` binary acts as a standalone launcher, a
  DevOps management hub, a client spoke, or both (no separate hub edition).
- Connections use a direct HTTPS Hub -> Spoke API and SSE proxy; outbound
  reverse-tunnel relay for NAT/firewalled clients is deferred.

### Spoke remote relay

- Independent `relayEnabled` toggle (default `false`): accepts authenticated
  Relay Token requests on `/neosco-launcher/api/v1/` over the public listener
  even when `publicAdminUi` is `false`.
- A dedicated Relay Token is generated, rotated, or revoked in Tools -> Fleet /
  Remote Relay (`/relay/token`), stored hashed at rest on the spoke, and shown
  once upon generation.
- Optional Relay IP allowlist (CIDR list, for example the DevOps hub IP(s)).
- Every relayed API call is recorded in the spoke's audit log with
  `actor: relay:<hub-label>` and the hub IP.

### Security guardrails

- Full operator capabilities across all APIs; secrets, release tokens, and keys
  remain strictly write-only (never readable even via relay).
- **No chaining (depth = 1):** relay-authenticated calls cannot invoke `/fleet/*`
  proxy routes on the target launcher (preventing loops and lateral movement).
- **HTTPS required by default:** the hub refuses plain HTTP spoke URLs unless
  `allowInsecureHttp` is explicitly enabled for LAN, VPN, or dev use; an
  optional custom CA PEM is supported per linked node.
- Valid relay-authenticated calls (matching the Relay IP allowlist) bypass
  public app WAF, GeoIP, and app rate limits; invalid relay tokens trigger
  strict auth brute-force lockout and behavioral auto-ban.

### Hub proxy, UI, and bulk launcher self-update

- The hub stores each linked node's metadata (`id`, `displayName`, `group`,
  `tags`, `url`, optional CA PEM, `allowInsecureHttp`) and encrypted Relay Token
  in SQLite; browsers never receive remote Relay Tokens, and client spokes
  require no cross-origin CORS configuration.
- The hub proxies all API and SSE requests server-side via
  `/fleet/nodes/{id}/proxy/{*path}` (sending `Authorization: Bearer
  <relay-token>` and `X-Neosco-Relay-Hub: <hub-label>`).
- The top-bar **Launcher Switcher** (`Cmd/Ctrl+K` searchable) switches the
  three-pane workspace and Tools views seamlessly between `Local` and any
  linked remote node, showing a distinct colored context banner (`Managing:
  <Node Display Name> — <host>`) when viewing a remote node.
- **Tools -> Fleet Overview** polls live status across linked nodes (in-memory
  cached, never duplicating client SQLite DBs onto the hub): online/offline
  state, launcher version and available update, running/unhealthy/crash-loop
  app counts, disk free %, active maintenance, and active bans.
- Supports explicit **"Update selected launchers"** bulk launcher self-update
  from Fleet Overview (each spoke runs its own signature, SHA-256,
  `--self-check`, and `<binary>.prev` rollback watchdog flow); managed client
  application deployments remain strictly explicit per node, never bulk
  auto-deployed.

---

## 13. Desktop and host service

Desktop:

- Tauri 2 desktop shell connecting to the loopback admin listener
  (discovered from `<data>/runtime.json`, first port of block 0, default
  `127.0.0.1:41000`) using the local mode-0600 token file (auto-logged-in).
- If the host service is already running, the desktop connects to it rather
  than launching a second engine.
- Both `<data>/runtime.json` and `GET /neosco-launcher/readyz` publish
  `version`, compile-time `buildFingerprint`, and `serviceMode` (`"user"` |
  `"service"`). When the Desktop shell connects to an already-running engine
  whose `version` or `buildFingerprint` differs from the Desktop app's bundled
  sidecar:
  - If `serviceMode == "user"`: the Desktop shell automatically calls
    `POST /neosco-launcher/api/v1/system/shutdown?stopApps=false` (leaving all
    managed child apps alive), waits for the old engine to exit and free its
    ports, spawns the updated sidecar engine (which re-adopts running apps), and
    opens the UI once `/readyz` matches.
  - If `serviceMode == "service"`: the Desktop shell does **not** terminate the
    privileged host service; it connects and displays an explicit banner/tray
    notice prompting the operator to update or restart the host service.
- On `POST /neosco-launcher/api/v1/release/update/apply`, after SHA-256 + `.sig`
  verification and `--self-check`:
  - Binary replacement renames the running executable to `<binary>.prev` before
    moving the staged binary into place (ensuring Windows locked-`.exe` upgrades
    succeed cleanly alongside Unix).
  - A detached internal handoff watchdog (`stopApps=false`) shuts down the old
    engine leaving managed apps alive, launches the updated binary in user mode
    (or exits cleanly in host-service mode so `systemd`/`launchd`/Windows
    Service restarts it), monitors `/readyz` + `20s` stability, and
    automatically restores and relaunches `<binary>.prev` if the updated binary
    crashes or fails readiness within `20s`.
- App `configFingerprint` includes a semantic `LAUNCH_CONTRACT_VERSION` so
  unrelated UI/bugfix launcher upgrades leave adopted apps clean
  (`pendingReload: false`), while launcher releases that change how apps are
  launched automatically mark adopted apps `Pending reload` without interrupting
  running traffic; operators trigger zero-downtime rollover per app or via the
  one-click **"Zero-downtime reload all drifted"** action
  (`POST /neosco-launcher/api/v1/apps/reload-drifted`).
- If no host service is running, the desktop starts the same `neosco-launcher`
  engine as a user-level background process with the public listener defaulting
  to `:8080` (since `:80` requires privileges; the service uses
  `CAP_NET_BIND_SERVICE` / admin).
- Native window; closing hides to tray; Quit asks whether to stop all apps or
  leave the engine running detached (children are adopted on next start).
- Desktop offers an "Install as service" action.
- "Open Web UI in browser" off by default; opens a one-time login URL that
  exchanges for a session.
- State in the platform app-data directory.

Host service model:

- One `neosco-launcher` engine binary runs headless as the host service. Do not
  register a separate Windows service/NSSM instance for every application.
- `neosco-launcher service install|uninstall` subcommand manages service
  registration on Linux, macOS, and Windows.
- The launcher is the supervisor for all app processes.
- App-level controls must be equivalent to NSSM-level control: executable,
  arguments, working directory, arbitrary environment variables, stdout/stderr
  logs, graceful stop signal, timeout, restart policy, and startup state.
- Windows: the launcher runs as one service (NSSM or native wrapper). Child apps
  are managed via named Job Objects without `KILL_ON_JOB_CLOSE`, not separate
  services.
- Linux: one systemd unit. Use process-group behavior that keeps app children
  alive across launcher restart.
- macOS: one launchd job with `AbandonProcessGroup`.
- On `SIGTERM`/`SIGINT` (including `systemctl restart` and self-updates), the
  launcher exits leaving managed app children alive so restarts and upgrades
  remain zero-downtime, adopting surviving children cleanly on the next start.
- Explicitly stopping all managed apps uses `neosco-launcher stop-all` on the
  CLI, `POST /neosco-launcher/api/v1/system/shutdown?stopApps=true`, or the
  Desktop Quit prompt ("stop all apps" vs "leave engine running detached").
- On launcher restart, surviving children are detected by persisted PID and
  process start time and adopted (reopening named Job Objects on Windows); do
  not spawn duplicates.
- On explicit app stop/update, stop only that app's process group; clean up
  orphans and force-kill after the grace timeout.
- Startup state is owned by the launcher (environment desired state + app
  configuration), not by per-app service registration.

Release assets:

```text
.deb (desktop app + optional disabled-by-default systemd unit)
.AppImage
universal .dmg (contains Neosco Launcher.app; no .command)
Windows .exe
linux x64/arm64 headless engine .tar.gz
windows x64 headless engine .zip
macOS universal headless engine .tar.gz
latest.json
*.sig (minisign signatures)
```

---

## 14. Build order

1. **Repository/contracts.** Public repo, naming, routes, environment/artifact/API
   contracts, CI.
2. **State/domain.** SQLite WAL-mode migrations, state DB backup/export
   (raw `state.db` + passphrase-encrypted full recovery bundle +
   `neosco-launcher system restore`), two-level desired state, environment
   (`group`)/app/maintenance models, UI-authoritative settings seeded once from
   `NEOSCO_*` env vars + `config reset`, master key + `key rotate` CLI (with
   env-var override guard), secrets, audit retention (`90d` + incremental
   vacuum), port blocks.
3. **Supervisor.** Native executable launch, `neosco-app.json` manifest parsing
   (and unmanaged `releaseSource: none` local executables/static dirs), args/env
   (with canonical `{basePath}` resolution), working/data dirs, startup +
   periodic runtime health probes (`UNHEALTHY` + opt-in `restartOnUnhealthy`),
   inherited `O_APPEND` / Windows `FILE_APPEND_DATA` file-based logs +
   copy-truncate rotation (`50 MB × 5`, optional gzip, safe fallback rotation),
   config/secret drift fingerprinting, stop/restart, process-group / named Job
   Object cleanup, PID+start-time adoption, reconciliation, exponential crash
   backoff + `CRASH_LOOP` state, optional `maxMemoryMb` RSS watchdog, static
   serving with base-href rewrite, instrumented with spans/metrics.
4. **Routing/proxy.** Dual listeners (public + loopback admin published via
   `<data>/runtime.json`), `publicAdminUi` toggle, `publicStatusVisible` opt-out
   on `/neosco-launcher/status`, readable aliases, optional `domains[]`
   host-based routing (with `canonicalDomainOnly` `404`/`301`) before path
   fallback, default-env app-alias + default fallback, SPA fallback, WebSocket &
   SSE pass-through, trusted proxy CIDRs, `requireTrustedProxy` (with probe/ACME
   bypass), `X-Forwarded-For` + `X-Neosco-Client-IP`, `traceContextTrust`, custom
   4xx/5xx error pages, 404 isolation, TLS (manual PEM + ACME).
5. **Observability.** OTLP traces/metrics/logs, Prometheus endpoint, per-app
   supervision metrics, trace propagation, sampling, runtime log level, health
   probes, live dashboard (including disk free space), built-in webhook alerting
   with cooldown, redaction tests.
6. **Security/SecOps.** Fixed safety guards (admin exempt, Always-Allow bypass
   CIDRs, active-only Unified Blocklist DB with expired-ban pruning),
   in-memory `2,000`-event security ring buffer (no per-request SQLite writes),
   customizable pipeline stage order, reusable multi-target rules, rate limiting
   + per-route limits, public path deny rules, IP/GeoIP `.mmdb` rules,
   DoS/Slowloris & request hardening, security headers & CORS, pure-Rust WAF
   (`off`/`detect`/`block`, bounded text/JSON body inspection, exclusions),
   behavioral auto-ban, native CrowdSec LAPI bouncer, admin IP allowlist & TOTP
   2FA, security tests.
7. **Release client.** Artifact Keeper v1.12.4+ client, default/named sources
   + connection test, encrypted tokens, index fetch, `artifactComponent`
   matching, SemVer selection, SHA-256, `502 STORED_OBJECT_INTEGRITY` handling,
   sequence guard, hardened `.tar.gz` + `.zip` extraction (path traversal,
   symlink escape, zip-bomb caps, staging swap), artifact retention.
8. **Deployment.** Disk-space preflight guard, serialized blue/green native
   process (clean WS `1001 Going Away` and SSE close on switch for immediate
   client reconnect), explicit `confirmDowntime: true` maintenance-wrapped
   update/reload for `supportsParallelInstances: false` apps (with auto-recovery
   on failed health), one-click zero-downtime config/secret reload (`/reload`),
   atomic static, drain/switch, data-schema rollback compatibility, explicit
   rollback, instrumented with spans/metrics.
9. **App API.** Env/app CRUD, env clone and portable config export/import
   (secret names only), per-app `start|stop|restart|status`, per-app
   `backup/unlock`, explicit `/auth/*` routes, SSE live streams, database query
   clients (`sqlx`, `tiberius`, `oracle` ODPI-C + driver manager), read-only
   default, 500-row limit, `30s` query timeout + Cancel, schema tree browser,
   CSV/JSON export.
10. **Backups.** Policies, retention, sidecars, restore, encryption-only
    persisted scheduled key, password-required restore, scheduler, provider
    runners.
11. **Maintenance.** Environment windows, per-app mode, negotiation, allowed IPs,
    HEAD, UI.
12. **Fleet and remote relay.** Spoke `relayEnabled` toggle, hashed Relay Token,
    Relay IP allowlist, `actor: relay:<hub>` audit, hub encrypted node store +
    server-side API/SSE proxy with depth-1 anti-chaining, HTTPS enforcement +
    custom CA, live Fleet Overview polling, explicit bulk launcher self-update,
    relay WAF-bypass and brute-force tests.
13. **Ocean UI.** React + Vite + TypeScript + Mantine (`@mantine/core`,
    `@mantine/spotlight`, `lucide-react`) shell, Top-Bar Launcher Switcher +
    remote context banner, panes, tabs, modals, explicit "Override inherited
    settings" toggles, self-hosted Ocean Dark/Light tokens (`Inter` +
    `JetBrains Mono`), responsive breakpoints (`>=1280px` down to `<768px`),
    Tools views (including Security, Error Pages, and Fleet Overview / Remote
    Relay) at `/neosco-launcher/tools`.
14. **Desktop/host service.** Engine connection/launch, tray & Quit prompt,
    browser opt-in one-time login, `service install|uninstall`, one
    systemd/launchd/Windows service, NSSM-equivalent app controls,
    child-surviving `SIGTERM`/`SIGINT` + explicit `stop-all` /
    `/system/shutdown?stopApps=true`, child adoption, signed `latest.json`
    self-update with `--self-check`, `<binary>.prev`, and `20s` crash rollback
    watchdog.
15. **Release.** Bump the version in `Cargo.toml`, `tauri.conf.json` and
    `package.json`, build desktop + headless assets, verify assets/digests/DMG/
    signatures, publish.

Each step must include tests for its behavior before moving on.

---

## 15. Acceptance

- Public repo contains no private terms/URLs/tokens.
- `neosco-launcher`, `/neosco-launcher/`, `NEOSCO_` contract holds.
- Three-column Ocean UI with Tools at `/neosco-launcher/tools`; DB/process/static
  apps.
- Independent database apps with query (`sqlx`, `tiberius`, downloadable
  Oracle Instant Client), backups, provider runners, and per-app
  password-required encrypted restore.
- Named Artifact Keeper (v1.12.4+) sources with connection test;
  `artifactComponent` mapping; `releaseSource: none` local executables and
  static directories; default works.
- Index SemVer selection, SHA-256, `502 STORED_OBJECT_INTEGRITY` handling,
  sequence guard.
- Arbitrary native executable with `neosco-app.json` manifest (or unmanaged local
  settings), args, env, working/data dir, health, stop signal, restart policy,
  file-based logs, and per-app `start|stop|restart|status`.
- Serialized blue/green native process update with drain/switch, clean WS/SSE
  close for immediate client reconnect, atomic static update, schema-checked
  explicit rollback across retained versions, and no silent downtime.
- One host service manages all apps; no per-app Windows service/NSSM instance.
- Launcher checks hourly for self-updates via signed `latest.json` + `.sig` +
  SHA-256 digest on GitHub Releases and installs only on explicit operator
  action; client app deployments remain explicit.
- Per-app and environment maintenance; JSON/XML/HTML negotiation; HEAD.
- Port blocks (size 16, block 0 reserved for launcher), proxy headers, TLS (PEM
  + ACME), static SPA behavior with per-request `<base href>` rewriting.
- Environment/app aliases can differ from internal keys; listings show readable
  names first.
- Optional default environment and per-environment default app route unmatched
  traffic (trying default-env app aliases before default app); reserved launcher
  paths never fall back.
- Static SPA preserves the URL and serves `index.html` for client-side routes.
- Dual listeners (public + loopback admin discovered via `<data>/runtime.json`),
  explicit `/auth/*` routes, SSE live streams, encrypted secrets, audit,
  SQLite WAL state + backup, UI-authoritative settings over `NEOSCO_*` env
  defaults + `config reset`, and trusted proxies (with probe/ACME bypass on
  `requireTrustedProxy`).
- Full WebSocket and SSE pass-through for managed apps.
- Desktop build + headless engine archives; service child adoption via PID +
  start time.
- OTLP traces/metrics/logs export to a configured backend; Prometheus
  `/neosco-launcher/metrics` on the admin listener (token-protected by default).
- Per-app supervision metrics; W3C trace context propagated to apps; optional
  OTEL env injection.
- `healthz`/`readyz` probes; live Launcher health page; runtime log level;
  telemetry contains no secrets and only low-cardinality labels.
- Trusted proxy CIDRs, optional direct-traffic blocking (`requireTrustedProxy`),
  configurable client IP header extraction, forwarding both `X-Neosco-Client-IP`
  and `X-Forwarded-For`, and configurable `traceContextTrust`.
- Platform-independent pure-Rust SecOps: fixed safety guards (admin exempt,
  Always-Allow bypass CIDRs, Unified Blocklist DB), customizable pipeline stage
  order, reusable multi-target rules with narrowest-scope-wins precedence and
  explicit override toggles, rate limiter (including per-route), public path
  deny rules, IP and local `.mmdb` GeoIP rules, L4/L7 DoS/Slowloris and
  request hardening, security headers and CORS, pure-Rust WAF
  (`off`/`detect`/`block`, bounded text/JSON body inspection, exclusions),
  behavioral auto-ban, and native CrowdSec LAPI bouncer.
- Admin surface hardening: admin IP allowlist, optional TOTP 2FA with recovery
  codes and CLI reset, login lockout, and CSRF checks.
- Custom 4xx/5xx error pages for launcher-generated errors plus opt-in HTML-safe
  upstream error interception.
- Self-hosted React + Vite + TypeScript + Mantine Ocean Dark/Light UI (`Inter`
  + `JetBrains Mono`, zero CDN) with explicit override toggles, fully responsive
  across wide desktop, laptop, tablet, and narrow viewports.
- Optional `domains[]` host-based routing on environments and apps before
  path-based fallback.
- Zero-downtime config/secret reload with "Pending reload" drift badge and
  one-click `/reload` action.
- Child-surviving `SIGTERM`/`SIGINT` restarts plus explicit `stop-all` /
  `/system/shutdown?stopApps=true`, default `50 MB × 5` log rotation, and
  disk-space preflight guard (`500 MB` / `5%` default) before downloads/backups.
- Built-in webhook alerting (Slack, Discord, Teams, HMAC-signed JSON) with
  cooldown/deduplication for critical runtime, TLS, disk, backup, and SecOps
  events.
- DB Query Console `30s` timeout + Cancel, read-only schema/table/column
  browser, and CSV/JSON export; environment cloning and portable config
  export/import (secret names/placeholders only).
- Explicit `confirmDowntime: true` maintenance-wrapped update/reload opt-in for
  `supportsParallelInstances: false` apps with automatic previous-artifact
  recovery if health fails.
- Two-level desired state (`env.desiredState` master gate + persisted
  `app.desiredState`), passphrase-encrypted full recovery bundle in
  `/system/backup`, and transactional `neosco-launcher key rotate` CLI.
- Staged self-update safety (`--self-check`, `<binary>.prev`, and `20s`
  post-update rollback watchdog).
- Bounded storage under load (`2,000`-event in-memory security ring buffer with
  no per-request SQLite writes, active-only blocklist auto-pruning, and `90d`
  audit retention with incremental vacuum).
- Inherited `O_APPEND` / Windows `FILE_APPEND_DATA` log handles plus hardened
  `.tar.gz` and `.zip` extraction (path traversal, symlink escape, zip-bomb
  caps, staging swap).
- Periodic runtime health probes (`UNHEALTHY` + opt-in `restartOnUnhealthy`),
  exponential backoff (`CRASH_LOOP` after 5 rapid crashes in 5m), and optional
  `maxMemoryMb` RSS watchdog.
- Canonical startup `{basePath}` resolution, `canonicalDomainOnly` (`404`/`301`)
  enforcement, and `publicStatusVisible` opt-out on `/neosco-launcher/status`.
- `neosco-launcher system restore <bundle>` disaster-recovery CLI and
  `key rotate` env-var override guard.
- Fleet / linked launchers using the same binary: independent `relayEnabled`
  toggle, hashed/revocable Relay Token, optional Relay IP allowlist,
  HTTPS-by-default (with optional `allowInsecureHttp` and custom CA PEM),
  depth-1 anti-chaining, `actor: relay:<hub>` audit, and relay/admin WAF bypass
  with invalid-token lockout.
- Hub server-side API and SSE proxy (`/fleet/nodes/{id}/proxy/...`) keeping
  Relay Tokens hidden from browsers, Top-Bar Launcher Switcher with colored
  remote context banner, live Fleet Overview (no client DB duplication), and
  explicit bulk launcher self-update (no bulk app auto-deploy).
- Full test suite passes; release assets, signatures, and universal DMG
  verified.

---

## 16. Decisions (2026-12-07)

- Sanitized the spec in place with placeholder client repos, dropped private-term CI checks so private client names/URLs/tokens stay out of the repo, and explicitly supported Artifact Keeper (v1.12.4+) as the artifact registry.
- Made first-class apps the single source of truth; removed embedded component maps, environment-level database config, client labels, and tag filters, keeping environment `channel` as the app default.
- Moved logs, config, update, rollback, backups, and backup-policy endpoints to app scope; removed bulk environment update; added `/release/update/check`, `/release/update/apply`, and `/drivers`.
- Defined `neosco-app.json` as the archive manifest format and enforced `supportsParallelInstances` before blue/green switching.
- Retained the last `retainArtifacts` (default 3) versions per app and gated rollback on `P.dataSchemaVersion >= C.minRollbackDataSchema` (409 otherwise, warning when schema fields are absent).
- Increased default port block size to 16 (configurable via `NEOSCO_PORT_BLOCK_SIZE` and `NEOSCO_PORT_RANGE`), reserved block 0 (`41000-41015`) for the launcher, and serialized deploys per environment.
- Redirected child stdout/stderr directly to inherited per-app log files with size-based copy-truncate rotation, and adopted children using persisted PID + start time (plus named Windows Job Objects without `KILL_ON_JOB_CLOSE`).
- Adopted Tauri signed `latest.json` + minisign `.sig` plus SHA-256 verification for both desktop and headless service self-updates, checked hourly or manually and installed only on explicit operator action.
- Unified around one headless `neosco-launcher` engine binary plus a Tauri desktop shell, adding headless release archives, `.deb` optional systemd unit, and `neosco-launcher service install|uninstall`.
- Split traffic into a configurable public listener (default `:80`/`:443` service, `:8080` desktop user-mode, `publicAdminUi` toggle) and a fixed loopback admin listener (`127.0.0.1:41000`) with mode-0600 local token auto-login and tray/Quit lifecycle prompts.
- Compiled in `sqlx` and `tiberius` for SQLite/PostgreSQL/MySQL/SQL Server, added a Tools Oracle Instant Client driver manager for `oracle` ODPI-C, and kept operator-installed backup CLIs overridable via `NEOSCO_*`.
- Persisted the derived backup key encrypted with the master key solely for unattended scheduled encryption while still requiring the operator password on every restore.
- Added optional `rustls` TLS termination via hot-reloaded PEM files or built-in `rustls-acme` (Let's Encrypt) alongside reverse-proxy support.
- Removed the injected proxy key header and kept loopback binding as the upstream trust boundary.
- Updated root fallback routing to match default-environment app aliases before falling back to the default app, with environment aliases winning on collision.
- Configured static serving to rewrite `<base href>` per matched request prefix and expose `basePath` in `runtime-config.json`.
- Consolidated Tools at `/neosco-launcher/tools` inside the main SPA without a legacy route.
- Defined release selection as highest SemVer (pre-releases only on `preview`), rejected lower index sequences, allowed equal sequences only when the content hash matches, and allowed redeployment of unlisted pinned versions only from retained local artifacts.
- Added deep OpenTelemetry observability: OTLP traces/metrics/logs export (off by default, live-configurable), loopback `/neosco-launcher/metrics` (admin token by default), full launcher instrumentation, per-app supervision metrics and optional OTEL env injection, W3C trace propagation, parent-based sampling, runtime JSON log levels, unauthenticated `healthz`/`readyz` probes, live-only Tools Launcher health dashboard, and strict audit-aligned redaction with low-cardinality labels.
- Added trusted proxy CIDRs with `requireTrustedProxy` direct-traffic blocking, configurable client IP header extraction, dual `X-Neosco-Client-IP` + `X-Forwarded-For` forwarding, and `trusted-only` default W3C trace context trust.
- Added a pure-Rust cross-platform SecOps layer (global/env/app/route rate limiting, public path deny rules, IP & local `.mmdb` GeoIP rules, L4/L7 DoS/Slowloris and request hardening, security headers & CORS, curated WAF with `off`/`detect`/`block` + exclusions, behavioral auto-ban, and native CrowdSec LAPI bouncer) plus admin IP allowlist, optional TOTP 2FA, login lockout, and CSRF checks.
- Added hierarchical custom 4xx/5xx error pages for launcher-generated errors and opt-in HTML-safe upstream error interception.
- Specified a T3 Code–inspired Ocean Dark/Light semantic token palette with self-hosted `Inter` and `JetBrains Mono` fonts, `Cmd/Ctrl+K` command palette, and 4-tier responsive breakpoints down to narrow viewports.
- Clarified configuration precedence (SQLite/UI overrides `NEOSCO_*` env defaults after seeding, with `neosco-launcher config reset`), SQLite WAL mode with `/system/backup`, organizational-only environment `group`, independent per-DB-app `backup/unlock`, per-app lifecycle endpoints, explicit `/auth/*` routes, and SSE live streams.
- Specified Artifact Keeper v1.12.4+ endpoints (`PUT .../artifacts/{path}`, `GET .../download/...`, `502 STORED_OBJECT_INTEGRITY`), source connection testing, `artifactComponent` mapping, `releaseSource: none` local executables, and removed leftover internal route-override settings.
- Added WebSocket and SSE pass-through with clean blue/green reconnect closes (`1001 Going Away` / brief jittered stream close), `requireTrustedProxy` bypasses for probes/ACME, `<data>/runtime.json` admin port discovery, fixed SecOps safety guards with Global Always-Allow CIDRs and a Unified Blocklist DB, customizable pipeline stage order, reusable multi-target rules, and bounded text/JSON WAF body inspection.
- Locked frontend stack to React + Vite + TypeScript + Mantine (`@mantine/core`, `@mantine/spotlight`, `lucide-react`) themed with Ocean Dark/Light tokens, added narrowest-scope-wins precedence (`App` > `Environment` > `Global`) with explicit "Override inherited settings" toggles, extended `releaseSource: none` to local static directories, and aligned §9's admin listener reference with `<data>/runtime.json`.
- Added optional `domains[]` host-based routing on environments and apps before path fallback, child-surviving `SIGTERM`/`SIGINT` restarts with explicit `neosco-launcher stop-all` and `/system/shutdown?stopApps=true`, `50 MB × 5` default log rotation, and a `500 MB` / `5%` disk-space preflight guard before downloads/backups.
- Added zero-downtime config/secret reload with "Pending reload" drift detection, standalone webhook alerting (Slack/Discord/Teams/HMAC JSON with cooldown), DB Query Console `30s` timeout + Cancel + read-only schema browser + CSV/JSON export, and one-click environment clone plus portable config export/import (secret names only).
- Added explicit `confirmDowntime: true` maintenance-wrapped update/reload opt-in (with auto-recovery on failed health) for `supportsParallelInstances: false` apps, two-level desired state (`env` master gate + per-app `desiredState`), passphrase-encrypted full recovery bundles + `neosco-launcher key rotate` CLI, `--self-check` + `<binary>.prev` + `20s` crash rollback watchdog for self-updates, bounded storage under attack (`2,000`-event security ring buffer, active-only blocklist pruning, `90d` audit retention + incremental vacuum), and `O_APPEND`/Windows `FILE_APPEND_DATA` log handles alongside hardened `.tar.gz`/`.zip` extraction.
- Added periodic runtime health probes (`UNHEALTHY` + opt-in `restartOnUnhealthy`), exponential restart backoff (`CRASH_LOOP` state), optional `maxMemoryMb` RSS watchdog, canonical startup `{basePath}` + `canonicalDomainOnly` (`404`/`301`), `publicStatusVisible` opt-out on `/neosco-launcher/status`, `neosco-launcher system restore <bundle>`, and `key rotate` env-var override safety.
- Added Hub-and-Spoke Fleet / Linked Launchers on the single binary: spoke `relayEnabled` toggle (independent of `publicAdminUi`), hashed/revocable Relay Token, optional Relay IP allowlist, HTTPS-by-default (optional `allowInsecureHttp`/CA), depth-1 anti-chaining, `actor: relay:<hub>` audit, relay/admin WAF bypass with invalid-token lockout, server-side API/SSE proxy hiding Relay Tokens from browsers, Top-Bar Launcher Switcher with remote context banner, live Fleet Overview, and explicit bulk launcher self-update (client apps remain strictly per-node).

### Decisions (2026-12-08)

- Upgraded safe launcher restart & upgrade handoff: `POST /release/update/apply` performs a Windows/Unix-safe `<binary>.prev` rename swap and spawns a detached external `20s` handoff watchdog (`stopApps=false`) that shuts down the old engine leaving apps running, launches/verifies the new binary, and automatically restores/relaunches `.prev` on early crash; host-service mode exits cleanly for OS service manager restart.
- Added `version`, compile-time `buildFingerprint`, and `serviceMode` (`"user"` | `"service"`) to `runtime.json` and `/neosco-launcher/readyz`, plus `Cache-Control: no-store` on embedded UI `index.html`; Desktop startup auto-restarts stale `"user"` engines (`stopApps=false`) and prompts without killing `"service"` engines.
- Added semantic `LAUNCH_CONTRACT_VERSION` to `compute_config_fingerprint` so launch-method changes flag adopted apps as `Pending reload` without automatic restarts on boot, paired with a manual bulk **"Zero-downtime reload all drifted"** API/UI action (`POST /neosco-launcher/api/v1/apps/reload-drifted`) that serially blue/green reloads `supportsParallelInstances: true` apps while leaving `supportsParallelInstances: false` apps for explicit downtime confirmation.
