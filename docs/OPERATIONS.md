# Operations and access

## Authority

Global administrators manage launcher users, authentication resets, role
assignments, fleet connections and global grants. Assign roles per environment,
including no access. Each inbound relay credential carries an explicit maximum
role (administrator, operator or viewer) enforced on relayed requests. Enforce
the same decisions on the API, CLI, browser, bot and remote relay.

| Within the assigned scope | Viewer | Operator | Admin |
|---|:---:|:---:|:---:|
| Health, metrics, deployment status | Yes | Yes | Yes |
| Lifecycle, approved releases and rollback | — | Yes | Yes |
| Run approved commands, trigger backups and view backup history | — | Yes | Yes |
| Search and follow application logs, acknowledge alerts | — | Yes | Yes |
| Edit applications, sources, secrets and security policy | — | — | Yes |
| Download logs or backups, view audit, run SQL or restore data | — | — | Yes |

Use Argon2id for passwords, revocable tokens, optional TOTP with single-use
recovery codes and local account recovery. Protect sessions with HttpOnly,
SameSite, TLS where applicable, CSRF defenses and Host/Origin checks.
Default sessions to 12 hours and one-time browser exchanges to 60 seconds.

## Settings, secrets and recovery

Application settings override environment settings, which override global
defaults. Delegation of a global secret authorizes an environment admin to
grant it to a named application. Inheritance alone never grants secret access.
Provide process environment injection or protected files. Secret reads return
only configuration status. Revocation stops future injection and flags running
consumers for reload. Show the affected applications before saving. Let the
operator reload selected instances explicitly using the deployment safety checks.

Encrypt records with AES-256-GCM, unique nonces and associated data bound to
the record and field. Use a protected local master key or an explicit external
key. Rotate transactionally and disable UI rotation while an external key owns
the configuration. Distinguish three operations.

| Operation | Scope |
|---|---|
| Environment clone or portable JSON transfer | Definitions, routing, dependencies, runtime requirements, rules and secret placeholders. Validate conflicts and allocate fresh ports. New copies start stopped with no data, packages or credentials. |
| Engine disaster recovery | Consistent state backup and passphrase-protected recovery bundle with explicit restore checks. Never put recovery material in a portable configuration export. |
| Application database backup | Explicit or scheduled, configurable retention, digest verification, optional encryption and separate restore confirmation. Never restore as a side effect of code rollback. |

Support PostgreSQL, SQL Server, Oracle, MySQL/MariaDB and SQLite. Include
connection checks, schema browsing, query cancellation and CSV/JSON export.
Default to read-only queries, 500 rows and 30 seconds. Require explicit write
mode. Report missing backup tools with corrective steps. For encrypted scheduled
backups, use a public encryption key and require the corresponding passphrase
for recovery. Preserve access to older backups with their original passphrases.

## Process lifecycle

- Choose always start, restore previous state (default) or manual. On startup
  verify process identity before adoption. Never start a second copy merely
  because the engine restarted. Paused environments, maintenance holds,
  pending changes, pending stops and uncertain identities block automatic
  startup.
- Install the single native host service with `neosco-launcher service
  install`; uninstall preserves the data directory. A normal launcher or
  service stop leaves application children alive; an explicit stop-all stops
  them through the console, API or CLI.
- Applications start independently unless a dependency is declared. Reject
  cycles and wait for configured readiness. A stop request shows dependents
  and offers stop only, reverse-order stop or cancel.
- Use existing OS accounts, validate permissions and fail if the selected
  account is unavailable. Never silently escalate privileges.
- Configure crash recovery separately from unhealthy-process recovery.
  Default to alerting for an unhealthy process. Bound retries and backoff.
  Record crash loops and support memory thresholds.
- Administrators define maintenance commands with fixed executables, typed
  arguments, deadlines and audited results. Invoke directly without a shell.
  Do not expose an unrestricted terminal.

## Maintenance and visibility

Apply maintenance manually or on a schedule to one app, selected linked apps
or an environment. Show local time and store unambiguous instants. A scheduled
end reopens healthy apps. Keep unhealthy apps under maintenance, notify the
operator and support an audited admin override. Preserve independent holds.

Return 503 with Retry-After, no-store caching, a maintenance indicator and
HTML, JSON or XML according to the request. HEAD returns headers only. Scope
bypass by approved IP, authorized identity or expiring tester access. It
cannot remove application authentication or other access policies.

Allow escaped HTML error templates for 403, 404, 429, 502, 503 and 504 at
app, environment and global level. Preserve structured API errors. Intercept
upstream HTML only by explicit opt-in. Public status is opt-in and excludes
databases, internal paths, credentials and private diagnostics. The public
listener exposes `/neosco-launcher/livez`, `/neosco-launcher/readyz` and the
optional `/neosco-launcher/status` page without authentication.

## Diagnostics, incidents and fleet

Capture persistent stdout and stderr. Rotate at 50 MB with five compressed
files by default. Follow configured application logs without taking over
their rotation. Deduplicate stream replay. Provide readable diagnostics for
storage, permissions, listeners, certificates, sources, runtime tools and links.

Offer opt-in OTLP export and protected Prometheus metrics. Route incidents by
scope and severity to email, signed webhooks, Slack, Discord, Teams or Telegram.
Deduplicate alerts, allow acknowledgement and temporary reminder silence,
suppress expected maintenance alerts, send recovery notices and retain history.

Pair Telegram identities privately with temporary codes. Recheck roles on each
action. Limit interactions to status, dashboard links, acknowledgement and
reminder silence. Support long polling by default or webhooks, with one active
receiver per standalone or hub bot.

A hub displays live node status and relays requests and streams server-side
over HTTPS with revocable credentials and a one-hop limit. Show the selected
node prominently. Audit actor and origin at the destination. Keep local
operations and notifications working during hub loss. No central alert replay.

Only launcher updates support bulk rollout. An administrator selects targets
and a version. Update one node at a time by default, with optional bounded
concurrency. Verify readiness before each next batch. Pause on failure or
unknown state. Allow explicit resume or cancellation of remaining work.

## Fleet relay

Link nodes with an explicit one-time spoke credential, optional IP allowlist,
and per-hub HTTPS policy or custom CA. Relayed API and streaming traffic is
proxied server-side from the hub; credentials never reach browsers. Relay
requests are one-hop only: fleet/proxy routes and local-credential endpoints
are rejected, every action is audited on the spoke with a relay actor and hub
source, and invalid credentials feed brute-force protection. The dedicated
relay listener bypasses public application WAF, GeoIP and rate limits. Live
fleet overview fetches aggregate status without copying spoke state. Bulk
launcher updates are explicit, target-selected, sequential by default, wait
for readiness and pause on failure; applications are never bulk-deployed.
