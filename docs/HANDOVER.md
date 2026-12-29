# Rebuild handover

## Milestone 1 in progress

The first local setup workflow is implemented. The engine serves the embedded
React console over IPv4 loopback only. It creates the first global administrator,
persists environments and reserves port blocks in SQLite. By default the first
environment receives 20016–20031. Reservations are logical allocations. No
application listener or process starts when an environment is created.

The previous implementation remains on `archive` at `ab87038`. The new
history has its own state schema. Never point this version at old state or
import the previous implementation's source or build outputs.

## Build and verification

The UI must be built before compiling Go, including before Go tests. The
embed directive deliberately fails if the production bundle is missing.
The root Makefile runs these steps, including the locked npm install.

```sh
npm --prefix ui ci
npm --prefix ui run build
go build -o bin/neosco-launcher ./cmd/neosco-launcher
go vet ./...
go test -race ./...
CHROMIUM_PATH=/usr/bin/chromium npm --prefix ui test
```

The compiled binary needs no Node.js process or external web assets.
Use `neosco-launcher version` to inspect its build identity. The development
version includes a Git revision when Go can obtain one.

## Console and desktop layout

The console uses a 200 px navigation column on wide screens. Narrow
windows place the navigation in a horizontally scrollable row and move
environment actions below the port range. The offline browser scenario
checks row height and action visibility. The desktop startup, service and
quit views have their own stylesheet.

The console, desktop windows and tray, macOS app and DMG, Windows installer
and uninstaller, and Linux packages use the repository's existing Neosco WN
logo. The brand image assets were copied from the repository's archive
branch; no old implementation source code was imported. The browser favicon
is served at `/neosco-launcher/favicon.png`. Desktop icons include multi-size
PNG, ICO and ICNS assets, and Linux packages install hicolor icons and a
desktop entry referencing `neosco-launcher`.

## Local interface

| Entry point | Behavior |
|---|---|
| `cmd/neosco-launcher` | CLI, local port fallback, runtime discovery, signal handling and graceful shutdown |
| `internal/state` | Exclusive directory lock, schema identity and version, WAL, account, port allocation and initial audit records |
| `internal/admin` | Host and Origin checks, bounded JSON input, Argon2id authentication, expiring in-memory sessions, CSRF and protected API |
| `ui` | Offline first-run form, sign-in, environment creation and list, installation details and sign-out |

While running, `runtime.json` contains the local URL and, until claimed, the
setup code. The code changes on each unclaimed start. The engine clears it
on setup and removes discovery on graceful shutdown. Sessions last up to
12 hours and end on restart. After five failed attempts the affected account
pauses for one minute. Only run in a private user directory.
Both listeners are loopback only. There is no remote administration.

The management root is `/neosco-launcher/`. GET `openapi.json` beneath this
root returns the embedded [OpenAPI contract](../internal/admin/openapi.json).
The contract test compares every registered management method and path with
the published document in both directions. Its `readyz` endpoint checks
state access and identifies the running build. Under `api/v1/`, GET `session`
provides setup state and the signed-in user's CSRF token. POST `setup` and
`login` establish a session. GET `overview` requires authentication.
All authenticated changes require the session's `X-CSRF-Token`. Global admins
create environments and manage accounts with GET and POST `users`. Assign
viewer, operator or admin roles by environment. Account edits revoke sessions.
Environment admins may POST `environments/{key}/rename`. Only global admins
can read GET `audit` across the installation. This returns the latest 200 events.
Schema 32 replaces the old per-insert trigger with configurable retention.
All POST requests require a matching browser origin and JSON content type.

## Encryption

Schema 3 stores encrypted fields separately from account hashes. The engine
generates an owner-only master key in its private data directory. To supply
an external key instead, set `NEOSCO_MASTER_KEY_FILE` at initialization and
on every start. Use an owner-only regular file containing 32 random bytes in
standard Base64. A missing or incorrect key blocks startup.

Stop the engine and run `neosco-launcher rotate-key` to replace a local key.
The engine writes the next generation before switching all records in one
transaction and removing the previous key. External keys cannot be rotated
by this command. Keep the matching key protected with any offline state copy.
Losing it makes that copy unusable. A failed rotation may leave an unused key
file. Windows installations must restrict the data directory ACL separately.

## Two-step sign-in

Schema 4 adds optional TOTP. POST `totp/start` with the current password to
get a temporary setup key and locally generated QR image. POST `totp/confirm`
with a fresh six-digit code within five minutes. Save the ten returned codes.
Only their hashes persist. Supply `code` at login. POST `totp/disable` requires
the password and a fresh code. Both changes end other sessions. Accepted time
steps cannot be reused, including the enrollment step. The offline `recover`
command resets an enabled global administrator through an interactive prompt.

## Verification record

Linux x86_64 local checks exercised the Go tests with the race detector, the
embedded production console in Chromium, a narrow viewport, persistence on
restart, invalid setup attempts, occupied port fallback and rejection of an
unrelated database. Hosted checks at `2669080` passed on Linux, macOS and Windows, including
occupied port fallback. Native account permissions still need verification. No release was produced.

## Next change

Continue [Milestone 1](ROADMAP.md) with integration checks. Schema 2 migrates the original account and adds scoped roles.
Tests cover schema 1 upgrade, rollback on invalid grants, revocation, direct
authorization checks, authenticator setup, recovery sign-in and a viewer signing in after restart in Chromium.
See the native backup drill below for database coverage.

Keep the [architecture](ARCHITECTURE.md), [deployment](DEPLOYMENTS.md),
[operations](OPERATIONS.md) and [SecOps](SECOPS.md) plans aligned as behavior
lands. Use synthetic fixtures. Keep installation identities, infrastructure,
credentials and operational configuration out of this repository.

## Offline recovery

The [recovery workflow](../README.md#back-up-and-restore-launcher-state) uses
a consistent SQLite snapshot inside an age passphrase stream by default.
The explicit `backup --raw` option exports SQLite alone through a private
staging directory and a no-overwrite hard link. It retains ciphertext and
omits the key. The restore command accepts only a passphrase bundle. The state limit
is 4 GiB. Restore checks the entire stream, schema identity, database integrity
and key proof in a private staging directory before publishing the restored
directory. Use trusted bundles only. Tests restore TOTP after key rotation and
reject truncation, a wrong passphrase and an existing destination.
A recovered environment with an always-start process stays paused until
explicitly resumed. Previous pauses are retained. Failed rotations remove
the unused key only after confirming that the old generation remains selected.

## Local static hosting

Schema 5 adds desired and active settings and a maintenance hold per application.
The API uses GET and POST `environments/{key}/apps` and POST
`environments/{key}/apps/{app}/{action}` for start, stop, reload, hold and
resume. A global administrator chooses host directories. Environment operators
and admins can change lifecycle. Viewers see status without filesystem paths.
An ordinary restart preserves active routes. Disaster recovery clears them.

Tests exercise the embedded UI and actual loopback HTTP, directory containment,
SPA fallback, maintenance, revocation, permission checks and pending reload.
The application listener supports an operator-provided certificate, hot
reload, expiry status, optional redirects and port fallback. Tests perform TLS
handshakes before and after a failed and a successful reload. Scheduled maintenance remains pending.

## Local process hosting

Schema 6 stores process ID, creation time and executable. The engine starts
foreground HTTP processes directly, waits for readiness (eight seconds by default, configurable up to 120)
and preserves inherited log handles. It checks identity again on requests
and before stop. No automatic replacement is attempted if identity is unknown.
Only global administrators can configure local executables. Operators and
admins can control lifecycle and read GET `environments/{key}/apps/{app}/logs`.
The log view polls the last 64 KiB. A separate
reader inherits a private pipe, survives engine restarts and rotates output
at 50 MiB with five gzip archives. It replaces lines over 1 MiB with a notice. Linux and macOS use process groups.
Windows uses Job Objects for new processes. Policy
for crash recovery and longer stream draining are outstanding.

Linux tests verify that a live process survives state reopen and that a changed
creation time prevents termination. Chromium exercises creation, log inspection,
restart with the same upstream PID, viewer restrictions and explicit stop.

## Release discovery

Schema 7 adds named sources within each environment, with credential revisions
and independent index freshness records. Administrators can list and configure
sources at `environments/{key}/sources`. GET `{source}` beneath that path checks
paginated repository access and catalog readability. GET
`{source}/{repository}/{channel}` rechecks access and reads the channel index.
The launcher accepts HTTPS only, refuses redirects, limits each response to
2 MiB and stores tokens encrypted. A changed base URL needs a new source key.

Local tests use a synthetic TLS service. They exercise distinct grants,
direct access checks, a replaced token, stale and conflicting indexes and a
redirect to a separate server. Read-only live checks confirmed single-repository listing for scoped
readers. The repositories lacked the new catalog, so live channel discovery
and publication remain unverified. No source was modified.

To run metadata-only checks, supply `NEOSCO_LIVE_AK_URL` and
`NEOSCO_LIVE_AK_TOKEN` through private runtime configuration. For a single
repository reader set `NEOSCO_LIVE_AK_REPOSITORY` to the expected key.
Run `go test -count=1 -run '^TestLive' ./internal/releases`. The scope check
examines the repository listing. The discovery check independently requires
a valid catalog and readable channel indexes. Never use a write credential.
Inspecting a release leaves the running route unchanged.

## Process secrets

Schema 8 tracks assigned and applied secret revisions. Global administrators
can POST `environments/{key}/apps/{app}/secrets` with a variable name and a
value or explicit clear flag. Lists expose names only. Process-specific grants
are encrypted. The launcher prevents assignment to static sites and reserves
host and runtime controls. The separate log reader receives the exact values
on a private pipe before the application starts. It redacts literal matches
on each line. It cannot recognize transformed values. Tests cover isolation,
an empty replacement, revocation, pending restart and captured output.
Schema 14 adds encrypted shared values. Global administrators review
`shared-secrets` and submit a full set of environments. The revision changes
on edits and grant changes. Environment administrators can inspect local grants
and grant individual variables through `apps/{app}/shared-secrets`. Revoking
delegation removes grants in the same transaction. Affected processes show
pending changes. Tests cover collision handling, rotation, stale submissions,
API isolation, grant removal and browser setup. Schema 15 supports optional file delivery for either type. An explicit
`file` boolean changes delivery, even when a blank replacement keeps the
secret. The detached log reader still redacts the content. Tests check the
active file across engine restart, retirement on switch, removal on stop and
a shared credential read by the browser fixture.

## Package staging

The release client checks declared size and SHA-256 before extracting ZIP
or compressed tar files into a fresh private directory. The default limits
are 512 MiB downloaded, 2 GiB expanded and 20,000 entries. Tests use HTTPS
and both formats to check path traversal, links, duplicate paths, corruption
and limits. Staging alone does not authorize installation or switch a route.

## Static release workflow

Schema 9 records deployment history. Global administrators can POST
`environments/{key}/deploy` to create a site or switch an existing site.
The source, repository, component, variant and channel remain bound.
Assigned operators and environment administrators may reuse a retained
approval with unchanged installed settings and grants. Initial installation,
new versions and changed settings require a global administrator. Ordinary
Start reuses the installed package locally. Redeployment and rollback verify
the source again. Rollback checks a historical ID and the same release identity. Both paths
require a currently authorized index entry and a successful download.
The retained deployments are available (three by default, configurable per application). The launcher checks for index.html,
retains older versioned assets and stores the active reference transactionally.
Static packages must be standalone. Use the
[release contract](DEPLOYMENTS.md#release-index-contract) for metadata.

Chromium uses an isolated HTTPS fixture to install two releases, fetch their
content, roll back and restart. Go tests send traffic through cutover and
verify that digest failure or lost access leaves the active site intact.
No live publisher or production service participated.

Shared installations can bind an additional set of repositories during the
first site deployment. The server verifies grants, freshness, release identity,
compatibility, size and digest in every repository before staging and again
before cutover. The repository list stays fixed on subsequent versions and
rollback. Tests reject a dropped requirement, a missing grant and a divergent
digest with the original site still available.

Schema 10 adds an optional stable-only policy per environment. A global
administrator can enable it at creation or change it in settings. The server
checks channel eligibility before network access and again in the publication
transaction. The policy applies to release deploys and rollbacks. It does not
hide catalogs, interrupt an existing site or control unmanaged local programs.
Existing environments keep unrestricted channel selection.

## Parallel process reload

Schema 11 records pending process cleanup separately from the active identity.
Both desired and active settings must permit concurrent execution. The launcher
uses a free port in the same environment, waits for HTTP readiness, commits
the new identity and switches the route. Ordinary requests get three seconds
to drain. Retirement checks the old identity. Startup reconciles an interrupted
switch. A missing identity requires manual inspection. Captured logs follow
the active port. The launcher currently serializes lifecycle and deployment
changes across the installation.

Tests exercise refused overlap, a failed candidate, continued requests,
port reuse, cleanup after interruption, and a secret revocation applied by
reload. The browser verifies the replacement survives engine restart.

## Public aliases

Schema 12 separates stable keys from public aliases. A global administrator
can POST `environments/{key}/route` with an optional app key. Domain mappings
are unique across the installation. Application paths are unique within an
environment. One default is allowed per scope. Tests exercise changed URLs,
domain precedence, defaults, scoped fallback, collision handling, deep links,
reserved paths and persistence. Path changes require the operator to ensure
that static asset URLs still work at the new prefix.

## Windows process groups

Schema 13 records named Windows Job Objects across restart. Stop verifies
the process identity and membership in the recorded job. Existing processes
started by older versions only have a leader identity. Windows tests exercise
a descendant started after assignment. Assignment follows process creation,
so children spawned before assignment may need separate cleanup. The hosted
Windows checks passed at `dc70b03`.

## Managed process releases

The [release contract](DEPLOYMENTS.md#release-index-contract) now includes
process artifacts. A global administrator supplies the runtime and readiness
probe, checks database settings and approves each deployment. The data schema
check relies on operator input. No database connection is opened by this check.
After readiness the launcher rechecks all source grants and the release,
then commits process identity and history together. A maintenance swap first
holds the route. Failed startup attempts to restore the prior instance.
An interruption during the stopped interval can require manual recovery.

Local tests exercise real process launch from a synthetic HTTPS source,
parallel cutover, incompatible rollback, failure recovery, downtime approval
and a browser install with a local runtime. No live source or database was used.

## Dedicated application ports

Schema 16 adds a dedicated loopback port to an application route. Zero removes
the listener. Saving checks the proposed binding before committing. An occupied
port at startup leaves the configured assignment visible for manual retry and
records an audit event. The dedicated address accepts its exact Host only.
It always resolves to the same application, including through maintenance,
reload and rollback. Tests cover real listeners, assignment conflicts, restart,
unavailable ports, host isolation and the reserved management path.

## Administration shutdown

A preconnected browser socket without an HTTP request reproduced a five-second
shutdown timeout in the restart test. The admin server now closes those sockets
on shutdown while active requests drain. The revised restart test passed 15
consecutive runs with the race detector on Linux.

## Automatic certificates

[ACME configuration](../README.md#automatic-certificates) uses an exact list
of authorized hostnames and TLS-ALPN-01. The shared TLS listener checks that
the requested hostname matches SNI. In ACME mode a dedicated listener also
checks the application hostname. The status API reports observations since
startup, without exposing cache files, keys or the full list of names.
A local test completes a TLS handshake using a cached certificate, checks
redirects and unapproved names, and simulates an unavailable authority.
Actual issuance and renewal against a staging authority remain unverified.

## Environment transfer

Schema 17 stores unresolved credential names. Global administrators can export
a version 1 template through GET `environments/{key}/export`. POST the template
to `environments/import` with a new key. The body limit for import is 1 MiB.
The same endpoint handles clones. The server allocates ports and writes app
definitions, aliases, default selection and placeholders atomically. It rejects
unknown fields. Host paths, deployed versions, dedicated ports, domains,
source URLs, public API destinations, permissions and stored credentials do
not transfer. Arguments are ordinary configuration and must be reviewed.
Missing names are advisory. Paths require configuration before local startup.

The Chromium test exports, clones and imports an environment with four
applications. Go tests check access, conflicts, rollback of invalid imports,
secret omission, missing-name resolution and startup refusal before setup.

## Database console

Schema 18 keeps private database profiles outside application routing and
stores passwords in the vault. The administrator supplies a fresh password
for connection changes. Imports carry only database names. Global admins
configure profiles. Environment admins can check, query and browse schemas.
Audits omit SQL text, result rows, connection details and credentials.

Read-only queries run in database read-only transactions. SQLite also opens
the file read-only and disables attached databases. Restrict server accounts
to the intended database. This console is for trusted administrators.
It supports a single statement with no embedded semicolons and limits results
to 5,000 rows, 256 columns and a 2 MiB cell budget. An abort cancels the HTTP
request and passes cancellation to the driver. Database-specific operations
may commit before cancellation. Stored credentials are never injected into
processes through these profiles.

The local SQLite tests check read-only enforcement, cancellation, isolation,
schema inspection and limits. Chromium covers creation, an explicit write,
CSV export, schema browsing, cancellation and transfer placeholders.

The opt-in test also passed inside isolated, disposable PostgreSQL 17,
MySQL 8.4 and MariaDB 11.4 containers with temporary memory-backed storage.
Initial disk-backed runs did not reach TCP readiness within the test window.
The checks exercised a loopback connection, schema reads, read-only refusal,
explicit writes, row truncation and nulls. Remote TLS, network cancellation,
SQL Server, Oracle and database backups were not tested in this batch.

To repeat against a fresh disposable server, set `NEOSCO_TEST_DATABASE_ENGINE`,
`NEOSCO_TEST_DATABASE_PORT` and `NEOSCO_TEST_DATABASE_PASSWORD` privately.
Use a local `testdb` database and `tester` account. Run
`go test -count=1 -run TestDisposableDatabase ./internal/database`.
The test creates and drops an example table. Never point it at existing data.

## Manual SQLite backups

Schema 19 indexes successful snapshots by database. Each snapshot has a
SHA-256 sidecar and digest in state. Backups use the installation's configured free space reserve
in addition to estimated working space. The optional age passphrase is never
persisted. Restore authenticates the entire stream, checks both recorded
digests and runs SQLite integrity checks on a staged file before using the
SQLite backup API to replace live contents. Requests on one database are
serialized. The launcher cannot pause external writers.

Tests restore plaintext and encrypted copies and reject wrong passphrases,
broken ciphertext, mismatched sidecars and a wrong confirmation. Operators
can see database keys, engines and backup history. Only administrators can
query or restore. No retention policy or scheduler is active yet.

## Scheduled SQLite backups

Schema 20 records intervals, retention, due times and the latest outcome.
The engine checks at startup and once per minute. A busy database stays due.
A missed interval triggers one catch-up attempt. Shutdown cancels outstanding
work. A successful snapshot is indexed before pruning scheduled copies by
insertion order. Manual copies are exempt. The audit covers configuration,
success, failure and pruning.

For encrypted jobs the scheduler uses an age public recipient. The private
identity is sealed with the operator's passphrase. Each snapshot record keeps
its own sealed identity. Back up launcher state and keep the original passphrase
for each generation. The API excludes both keys and the passphrase.

## Native database backups

Schema 21 binds network snapshots to their source address and database.
Compatible native tools run directly with private temporary credential files.
The API omits tool output and lists missing executables and override names.
Manual and scheduled copies share disk checks, retention rules, encryption
and integrity verification. Network imports require empty targets.

Local Linux drills with PostgreSQL 17, MySQL 8.4 and MariaDB 11.4 in isolated
containers exercised real vendor tools, encryption, nonempty destination
rejection and a successful import of synthetic rows. The initial MySQL and
MariaDB clients rejected a timeout option. Removing it fixed both drills.
The parent job still bounds runtime. These checks used plaintext loopback.
Remote TLS, complex schemas and native client tests on other platforms remain
unverified. To repeat, set `NEOSCO_TEST_NATIVE_BACKUP=1` in the disposable
database test environment described above. This test drops its fixture table
and imports a dump. Use only a fresh, empty, isolated test database.

## Incident routing

Schema 22 adds encrypted destinations, persistent incidents and a delivery
queue. One worker sends Telegram, Slack, Teams, Discord or signed HTTPS
webhook messages. Redirects are refused. A failed delivery gets up to two
retries at one-minute intervals. An interrupted send can be repeated. The
latest attempt is visible to global admins. Replacement and removal discard
pending deliveries. A request already in flight can still arrive.

The launcher checks disk space (below 256 MiB free), certificate status and
active app health each minute. It skips stopped apps and maintenance holds.
Manual backup failures are warnings. Scheduled backup and retention failures
are critical. A successful run of the same type resolves the incident.
Scoped operators and administrators can acknowledge or silence reminders.
The console lists up to 200 incidents with open items first.

Tests exercise role isolation, deduplication, reminder timing, key rotation,
mock HTTP delivery, HMAC, provider rejection, redirects and recovery. No
external provider received a test. See the private Telegram commands section for
inbound bot commands.

## Public traffic policy

Schema 23 stores individual overrides under stable environment and application
keys. Global administrators control proxy trust. Scoped admins can configure
their own environment and applications. The engine checks revisions on save,
audits successful edits and caches compiled settings outside the database.
A corrupt layer pauses only affected public routes with HTTP 503. Inspect
and replace that layer through local administration to recover.

The public handler enforces address, path, method, request size and rate
rules before maintenance and proxy dispatch. Tests cover inheritance, stale
edits, malformed rules, admin recovery, forwarding chains, role isolation,
rate windows, aliases, host bindings, scoped defaults and dedicated ports.

## WAF and live traffic

Traffic policies now include off, detect and block modes, custom scored
expressions, exact path exclusions and thresholds. Read prefixes are replayed
before forwarding. WAF matching does not store request content. The engine
retains 2,000 admission events in memory across all applications. Restart
clears history. Server-sent events revalidate the session between batches,
honor Last-Event-ID and reset the view on a buffer gap or a new engine.
Viewers receive aggregate counts. Operators receive daily pseudonyms and
rule IDs. Administrators can see addresses within their grants.

Tests cover identical fixtures in detect and block modes, bounded inspection,
binary and multipart skips, replayed body bytes, redaction, cursor recovery,
role filtering and daily client reference rotation.

## Temporary bans and security incidents

Schema 24 keeps active address bans and their escalation level for 24 hours
after expiry. Each ban is scoped to one application. An environment admin
can inspect and remove bans for that environment. The immutable ban ID
protects a newer ban from stale removal. The audit records the scope and ID
without copying the client address.

Every minute the alert worker checks for active bans and for ten or more
threshold matches per application in the past minute of the 2,000-event
buffer. Bans are critical incidents and bursts are warnings. These summaries
can miss events evicted before the check. Neither sends client addresses.

## Browser and request bounds

Shared and dedicated listeners use a connection cap. In-flight slots are
per application across route variants and held through proxy completion.
Header and read limits are inherited. Opt-in browser headers and managed
CORS apply before dispatch. Managed CORS strips upstream access-control
headers, varies by Origin, and only echoes exact allowed origins. Tests
cover accepted and rejected preflights, conflicting upstream headers,
request concurrency, release of capacity and sibling isolation.

## Scheduled maintenance

Schema 25 persists environment and application windows separately from
manual and deployment holds. Group scheduling is atomic. At expiry, a single
transaction replaces the window with individual holds for unavailable apps.
A background check releases each when ready. Stopped apps support manual
holds and scheduled maintenance responses. A blocked end raises an incident
if still present at the next alert check.

Tests cover invalid ranges, atomic selection, operator permissions, restart,
overlap, independent manual holds, address exceptions, stopped applications,
readiness failure and recovery, and the explicit override. The browser checks
that an active window serves HTTP 503 and cancellation reopens the route.

## Installed runtime discovery

The global administrator can inventory Java and Node.js paths and select a
runtime per process. Discovery canonicalizes symlinks, deduplicates paths and
reads bounded version metadata from installation files. Installation returns
the same canonical executable path as a rescan, including when the data
directory uses a symlink or a Windows path alias. Missing metadata
does not hide a valid executable. Custom absolute paths remain supported.
Changing the desired executable of a packaged process preserves its current
deployment, pending arguments and release binding. Tests exercise permissions,
inventory parsing, selection in Chromium and separation of active and desired
settings. See the installation workflow below for managed downloads.

## Explicit runtime installation

Global administrators can inspect Node.js, Adoptium or Amazon Corretto metadata,
approve the displayed checksum and install side by side. The API takes a
version and approved digest. The engine constructs distribution URLs and
restricts redirects to the GitHub release asset host for Temurin. Archive
extraction shares the release bounds and path checks. Node.js selection
retains only the executable, license and version header where present.
Java retains its distribution files except redundant legal notice links.
Corretto inspection pins the versioned archive on the publisher's host and
requires a published SHA-256. The supported JDK lines are 17, 21 and 25.
A Node.js major resolves through its release line's checksum file. Approval
and installation use the exact release. The console compares numeric version
components and skips incomplete local metadata. No automatic switches occur.
The launcher never removes an existing runtime.

Tests reject changed approvals, tampered downloads, duplicate installs and
unauthorized requests. The opt-in Linux integration check downloads to a
temporary directory, discovers the installation and runs a version query.
Run it with `NEOSCO_TEST_RUNTIMES=1 go test -count=1 -run TestLiveInstall ./internal/runtimes`.

## Public error pages

Schema 26 adds scoped overrides for 403, 404, 429, 502, 503 and 504.
SecOps uses the same restricted renderer for preview and delivery. Inspect,
preview and save require administration rights at the selected scope.
Revision checks include inherited settings. Templates and request data stay
out of the audit log. Invalid stored markup falls back to the next level.
Upstream HTML substitution is disabled by default, never inherited and
applies per application and status. The management listener remains separate.

Tests cover fallback after restart, stale saves, markup validation, structured
responses, HEAD and selective upstream replacement. The embedded console test
previews a draft in a sandboxed frame and verifies persisted status selection.

## Email delivery

SMTP destinations reuse the encrypted alert record, routing, delivery queue
and retry policy. Each has a single recipient. Both implicit TLS and required
STARTTLS verify certificates. AUTH PLAIN is allowed only inside TLS. An
eight-second deadline bounds the exchange. SMTP acceptance of the message
body counts as success even if the server disconnects during QUIT.

Loopback tests cover both TLS modes, authentication, envelope and message
content, untrusted certificates, absent STARTTLS and rejection after DATA.
The API test checks write-only settings and key rotation. No external email
was sent.

## Private Telegram commands

Schema 27 stores one opt-in polling receiver, a cursor and account pairings.
It reuses a Telegram destination's encrypted credential. A five-minute
single-use code is stored as a digest and the sender ID as a keyed digest.
Account revisions revoke links. The receiver ignores forwarded, stale, group,
bot and mismatched sender messages. Each update advances the cursor in the
same transaction as its incident action and audit entry. A conflict or token
rejection pauses polling. Replacing the target and disaster recovery remove
the receiver. Default polling does not expose a listener.

Mock provider and SQLite tests cover pairing, replay, expiry, revocation,
private chat checks, permission and severity limits, acknowledgement, silence
and polling conflicts. No real bot was contacted. Webhook mode uses a separate loopback listener and the same command cursor.
The optional dashboard URL appears in authorized status replies only.
Tests cover the receiver modes, webhook delivery, retries and role changes.

## On-demand diagnostics

Global administrators can run local checks under Installation. Storage uses
a temporary file and a bounded SQLite quick check. The application listener
check connects to its loopback TCP address. Dedicated ports report current
server ownership. Database utilities use the same platform discovery and
overrides as backups. Certificate checks read the active TLS state without
requesting issuance. Delivery status is historical.

Separate audited probes run only for the selected profile or release source.
The API returns a verdict and corrective advice without provider response
bodies, URLs, connection details or credentials. Tests cover an unavailable
listener, a missing utility, redaction, access control, a local HTTPS source
with a missing catalog and a disposable SQLite database. Local diagnostics also
summarize linked-launcher reachability and the latest collector or alert
delivery result without exposing credentials or response bodies.

## Current metrics and protected scraping

Schema 28 stores a digest for the optional read-only scrape credential.
The live console refreshes every five seconds with environment filtering.
The Prometheus text endpoint requires a separate global bearer token.
Application labels are restricted to registered environment and application
keys. In-memory counters cover elapsed time, completed and in-flight requests,
4xx and 5xx responses. Streaming still uses the underlying response controller.
Process identity checks do not contact application health endpoints.

Tests cover role boundaries, redaction of request data, streaming flush,
rotation, revocation and recovery. OTLP export and broader operation timing
remain pending.

## Collector export

OTLP export defaults to off and uses an encrypted record in the existing
vault. A single background worker posts bounded batches every 15 seconds.
The queue holds at most 1,024 sampled events. Counters and gauges share
the Prometheus snapshot. A collector failure is visible in Diagnostics and
as a sanitized status message. The worker does not retry or persist batches.
The launcher cancels in-flight requests when configuration changes. Already
accepted data stays with the collector.

The administrator sees the collector host and authentication mode. The
test action sends one synthetic metric in a separate batch. Pause persists
the encrypted settings and cancels the current session. Resume starts a new
one. Disable removes the settings. Replacing or stopping a session discards
queued events. Already running processes keep their injected environment.

Collector settings support `bearer` (default) and `basic` authorization modes.
Bearer sends `Authorization: Bearer <token>`; Basic accepts a Base64
`email:token` value as-is or Base64-encodes a plain `user:password` value.
Both are encrypted and write-only. OTLP exports accept any 2xx response;
protobuf partial-success bodies are still checked when present. Traces cover
routed requests, health checks, process actions, deployment, rollback, release
discovery and index reads, SQL operations, backups and restores. Logs contain
fixed operation names, severity, identifiers and status.

Launcher browser RUM is an opt-in `rum` setting (default on for a newly
enabled collector) using the same collector endpoint and authorization.
Signed-in console sessions read `GET api/v1/rum` (enabled/version only) and
post bounded batches to `POST api/v1/rum` with the normal CSRF check; the
endpoint never publishes mutation SSE events. Browser events carry
page views, web vitals (TTFB, DCL, LCP, CLS, FID, long tasks), sanitized error
categories, and failed/slow launcher API request paths, methods, status and
duration. The queue is bounded at 512 events and exports under the
`neosco-launcher-browser` service resource as `rum.*` spans plus error logs.
No form values, request bodies, headers, query values, error messages or
credentials are collected, and collector credentials remain server-side.
Tests cover Basic/Bearer encoding, 2xx JSON/empty responses, sanitized failure
status, RUM validation/bounds, browser spans/logs, admin endpoint auth/config
and non-publication on the mutation stream. No external collector is contacted
by automated tests. Application-side exporter injection and instrumentation
for future update operations remain pending.

## Template size limits

The error page editor counts UTF-8 bytes. The API accepts a 64 KiB JSON
envelope so escaping cannot consume the 8 KiB decoded template allowance.
Boundary tests cover escaped characters and multibyte text.

## Scoped path quotas

Path quotas inherit as a single list. Up to 64 prefixes use a shared bounded
counter table with the existing per-address limit. Both quotas must accept a
request before either counter increments. Responses report the tightest
remaining budget. Authentication lockouts report the remaining retry delay
for sign-in, setup and authenticator operations independently of public policy.

Tests cover prefix specificity, isolation, combined quotas, reset, invalid
rules, inherited overrides and a console preview without consuming budget.

## Path admission and local country data

Path allow and deny lists support optional HTTP methods. Country filtering
uses local IPv4 and IPv6 CIDRs with longest-prefix matching. The launcher
automatically downloads the IPv4 and IPv6 IPDeny.com country block archives
into the private `geoip.csv` cache, validates them with bounded compressed,
expanded, zone-file and network limits, and refreshes at startup when missing
or stale and daily afterward. The generated cache keeps IPDeny.com attribution
and the console, diagnostics and documentation link back to the source.
`NEOSCO_COUNTRY_DATA_URLS` may supply HTTPS `.tar.gz` mirror URLs or `off` for
manual files. A global refresh downloads immediately, serializes with the
scheduled worker, publishes a validated snapshot atomically and preserves the
previous snapshot with an error status when a download fails. Diagnostics and
SecOps report network count, update time, errors and whether a previous
snapshot remains active. The cache is outside the SQLite recovery bundle.
Tests cover method and path combinations, trusted proxy resolution, unmapped
addresses, overlapping networks, corrupt reloads, startup without data, local
TLS fixture downloads, attribution, size limits, automatic startup refresh,
failure preservation and recovery.

## Policy stage order

The policy compiler requires a complete permutation of six stages. Existing
policies retain the default order. Samples and live traffic share evaluation,
including exclusions and WAF modes. Live decisions record the decisive stage
and policy scope. The global exception list is unavailable to scoped editors.
The in-flight cap now applies before the editable stages so WAF body inspection
remains bounded even when it runs first.

Tests compare preview to persisted order, verify invalid edits leave the last
policy active and confirm that resource checks still protect exempt addresses.

## Traffic analytics

The SecOps chart and tables share a role-filtered server aggregation of the
in-memory decision ring. Results include 15 minute buckets, application
counts, blocking reasons and rule names. Mixed grants are filtered per event.
No address, client reference or raw request content is returned. Tests cover
time boundaries, rollover, environment isolation and the console chart.

## Process recovery

Schema 29 stores an opt-in policy and retry status on each application.
The supervisor probes outside the lifecycle lock, compares the persisted
application again under lock and charges attempts before launch. It requires
both PID and process group or job exit before reusing the port. The process
switch preserves retry counts only for supervised replacements. User stops,
fresh starts and restored bundles clear outstanding attempts. Probe streaks
start over when the launcher restarts. Saving a policy resets its budget.

Tests exercise a real HTTP child, a temporary health failure, unhealthy
replacement, exit, adoption, delay and budget persistence, pending settings,
manual hold, stop and incident recovery. The browser checks the global
administrator form. A test caught the interval between executable loss and
OS process reaping. Recovery now waits up to two seconds for verified exit.

## Process health checks

Existing configurations use HTTP. TCP checks only the assigned loopback
port. Process-only workers require a verified live process after one second
and return 404 on the public listener. Choosing a probe affects future starts
and deployments. The active check remains unchanged while edits are pending.
Export and import preserve the check and reject conflicting paths.

Tests compare an HTTP failure to a live TCP listener, check port closure and
identity mismatch and ensure a worker cannot expose a service on its port.
The browser selects a TCP check for a real process and exercises reload.

## Memory watchdog

The schema 29 policy accepts optional memory settings. Observation state is
local to the current process identity and cleared on restart. Alerts apply
to the leader's resident set only. Process identity is verified before and
after collecting memory. An elevated reading must persist through the
configured window and a final check before it authorizes a restart.
Tests cover sampling gaps, boundary values, PID mismatch, real child RSS,
alert-only operation, bounded restart and incident resolution.

## Application log rotation

Per-process rotation settings live in the desired configuration and travel
with environment templates. Global administrators can edit them on local
and packaged processes. Existing running instances retain the previous
policy until a new process starts. The detached capture helper receives its
policy and redaction values over the private pipe. Tests exercise mixed
compressed and plain archives, smaller retention, oversized lines, access
control, redaction and a browser edit followed by reload.

## Process launch settings

Local and packaged processes support existing absolute working and data
directories. Neither is exported. The shared public path is resolved from
aliases at launch. Changes to those aliases increment the applied-settings
revision for processes with a base path argument. The active instance retains
its original arguments until explicitly replaced.

A package edit preserves release identity, the installed directory and the
publisher's overlap approval. The operator still reviews the artifact when
deploying. Tests check invalid directories, path arguments with spaces, alias
changes, stopped clones and package identity. The browser fixture checks its
actual current directory and received arguments.

## Graceful stop

The supervision policy now includes a Unix signal and timeout independent
of automatic restarts. The same stop logic is used for manual operations,
failed candidates, interrupted cleanup, maintenance swaps and recovery.
Termination checks for group exit before clearing protected files. The
console limits these controls to Unix hosts. Tests observe a real SIGINT
handler and a child that ignores SIGTERM until the timeout. Windows retains
direct Job Object termination.

## Interrupted stops

Schema 30 persists an operator stop request before sending any signal.
Pending stops block new traffic, recovery, deployment and other lifecycle
changes. Startup finalizes only a confirmed exit. A surviving process
requires an explicit retry. Tests reconstruct the launcher both before
the first signal and after exit, with crash recovery enabled.

## Operator restart

The restart action supports unchanged local and packaged processes. It
checks current grants and settings, verified process identity and overlap
approval. A serial restart requires explicit downtime confirmation. Tests
exercise real parallel and serial package restarts, rejected pending edits,
role checks and a browser restart that changes the responding PID.

## Environment lifecycle

Schema 31 persists an environment stop and the last active settings of
applications selected for resumption. The gate closes before the first
stop, survives interruption and blocks deployments, automatic restarts
and public traffic. Recovery bundle import clears resume requests. A
configuration edit remains pending when the prior version resumes. A
changed credential revision requires individual review. A running process
that survives interruption is never started a second time.

Tests cover per-environment authorization, downtime confirmation, individual
stops, partial failure, idempotent retry, interruption, retained holds, an
installed process package, a credential change and public HTTP responses
through a stop and start in the browser.

## Desired and observed state

The application API adds desiredState and observedState. The existing
running flag still means a saved active configuration exists. In-progress
starts, failed initial starts and probe streaks are transient. Scheduled
probes alone count toward the unhealthy threshold. An unverifiable process
is reported as failed immediately. Tests cover all observed states, repeated
reads during a transient failure and desired state across an environment stop.

## Audit retention

Schema 32 drops the old destructive insert trigger and adds a configurable
window, 90 days by default, with keep, archive and prune modes. Global
administrators read and update the policy at GET and POST `audit/retention`.
Archive and prune changes require explicit confirmation. The scheduler runs at
startup and every minute, removes only events older than the configured window
in batches of 1,000 and records `audit.prune`. Archive mode first writes a
private JSONL file under `audit-archives` and verifies the directory and file
permissions. Failed work leaves the original events intact and opens a
critical incident until a later run succeeds.

The user interface shows the effective policy and current mode. Recovery
bundle import resets automatic removal to keep while preserving the configured
window. Archives are separate from state backups. Tests cover schema 31
upgrade, boundary timestamps, keep mode, batched backlog clearing, archive
contents and permissions, failure rollback, incident recovery, authorization
and the browser form.

## Public status

Schema 33 adds a global public-status switch and title plus per-environment and
per-application visibility flags. Database profiles have no application rows
and cannot be selected. Global administrators read and save settings at GET and
POST `status`; visibility changes and the page configuration are audited. New
environments and applications start hidden, and the page starts disabled.
Schema 46 adds an optional public label stored on each application. The
visitor page falls back to the key. It never substitutes the internal display
name. Status updates accept a labels map keyed by environment/application.
An omitted entry keeps its label and an empty string clears it.

The public listener serves `/neosco-launcher/status` and its trailing-slash
form with a strict no-script policy and fixed safe status labels. It requires
an environment and application to both be visible, skips empty environments
and never exposes paths, hosts, diagnostics or credentials. The same listener
serves unauthenticated liveness and readiness probes at
`/neosco-launcher/livez` and `/neosco-launcher/readyz`, independent of the
status setting. Dedicated application ports keep returning 404 for reserved
paths. Tests cover schema 32 upgrade, default opt-in, title escaping, role
authorization, database exclusion, maintenance and lifecycle state, opt-out,
probes, headers and the browser workflow.

## Artifact retention

Schema 34 adds a per-application retained-version count, three by default and
configurable from 1 to 50. Global administrators update it at POST
`environments/{key}/apps/{app}/retention`. The change prunes deployment records
older than the retained count and removes their installed release directories
outside the active version. Publishing a deployment applies the same limit
transactionally to deployment records and afterwards to old package
directories. Rollback lists and accepts only retained deployments. Tests cover
default limits, invalid counts, audit records, raising and lowering the limit,
immediate directory cleanup, publishing with a larger limit, process and static
packages and the console form.

## Audit outcomes

Schema 35 adds a required success or failure outcome to every audit record,
defaulting older rows and successful changes to success. Rejected sign-in and
authenticator attempts, failed deployments, database operations, runtime
installs, recovery attempts and cleanup failures record failure through the
explicit outcome method. The audit API and console expose the outcome, and
retention archives preserve it. Tests cover schema 31 upgrade defaults, valid
and invalid outcomes, stored ordering, rejected login records and the console
display.

## Application deletion

POST `environments/{key}/apps/{app}/delete` requires an explicit confirmation
and an environment administrator or global administrator. The host stops an
active process through the normal verified stop and pending-cleanup checks.
Only after a confirmed stop does one transaction remove the application row,
routes, deployment history, process secret assignments, shared-secret grants,
app-scoped policies, error pages, windows, bans, placeholders and incidents.
Launcher-managed release packages, log files and process file slots are then
removed. Operator-owned site/executable/working/data paths, database data,
backups, audit rows and remote database data stay untouched.

Tests cover active-application refusal, confirmation, role rejection, cleanup
of every related table, process termination and log removal, route removal,
retained operator files, audit recording and the browser dialog.

## Database deletion

POST `environments/{key}/databases/{database}/delete` requires explicit
confirmation and an environment or global administrator, and takes the same
per-database operation slot as queries and backups. The transaction removes
the profile, encrypted credential, snapshots, schedule, queued deliveries and
incidents and matching placeholders. The launcher then removes the confined
`databases/<environment>/<key>` directory containing the SQLite file and
launcher-managed backups. External database data is never contacted or
removed. Tests cover confirmation, roles, busy-free cleanup of every related
table, credential removal, file containment and cleanup, audit records and the
console dialog.

## Environment deletion

POST `environments/{key}/delete` requires global administrator rights and
explicit confirmation. The host stops every managed application before
removing anything, then reuses application and database deletion for each
profile, removes remaining environment-scoped rows transactionally, deletes
confined database and log directories, refreshes routes and reloads traffic
policies, error pages and bans. Database operation locks are reserved before
the call so active queries, backups and restores block deletion with a
conflict. The environment row, roles, delegations, sources, freshness, routing,
alerts and incidents are removed. Operator files, external database data,
global shared secrets and audit rows remain. Tests cover authorization,
confirmation, busy databases, active route removal, retained site files,
database directory removal, state cleanup across every related table,
delegation and role cleanup, traffic reload support, audit records and the
console workflow.

## Canonical domain routing

Schema 36 adds per-route canonical modes off, redirect and not-found. Both
environment and application routes accept them at POST
`environments/{key}/route`; a non-off mode requires a DNS hostname. During
resolution, path-alias access checks an active application rule first and then
the environment rule. Redirects use 308, preserve query strings and the
app-relative path, and return the primary hostname with an explicit incoming
port when present. Not-found mode uses the scoped 404 error page. Requests on
the primary domain and dedicated ports are unaffected. Tests cover validation,
environment and application precedence, redirects with and without trailing
slashes, query preservation, default-application redirects, not-found mode,
primary-domain access, state round trips and the console route editor.

## Environment port-block moves

POST `environments/{key}/block` requires a global administrator and
accepts one free block after the management block. Schema 45 persists the
inclusive range and block size. Overview publishes `firstPort`, `lastPort` and
`blockSize`. Existing data directories keep the original 20000–29999 range,
16-port blocks and their configured administration port. New directories can
seed the range before setup as described in the README. The transaction rejects
invalid or already-assigned blocks, active or stopping applications, non-zero
process state and pending process cleanup. Existing application port
assignments are renumbered into the new block in order, the environment row is
updated and `environment.move` records the target. Public routes, dedicated
ports and settings are unchanged. Tests cover authorization, block validation,
conflict with assigned blocks, active-application refusal, moving existing and
newly created applications, idempotent same-block calls, audit records and the
console dialog.

## Structured launcher logs

Schema 37 adds a persisted `log_level` setting with debug, info, warn and
error values, defaulting to info. Global administrators read and update GET
and POST `logging`; changes are audited as `logging.level` and applied
atomically to the active slog level. The engine configures a JSON slog handler
at startup before opening state, writes to stderr and a private rotating file
at `logs/launcher.log` (5 MiB, three older files), and reloads the persisted
level after opening state. Startup, readiness, shutdown, public port fallback
and listener errors emit structured events without secrets or request data.
The Installation console shows the effective level, path and save control.
Tests cover JSON formatting, runtime level filtering, persistence, invalid
levels, file rotation boundaries, role authorization, audit records, startup
failure logging and the browser workflow.

## Environment group labels

Schema 38 adds an optional presentation-only group label to environments. It
is trimmed and limited to 40 characters with no control characters. Global
administrators set it at creation or rename; environment administrators may
rename without altering it, and non-global attempts to set a group are
rejected. Portable exports include the group and imports validate and restore
it. The console groups environment rows under headings and leaves ungrouped
environments last. Tests cover validation, storage, rename preservation,
permissions, audit, portable transfer round trips and the grouped console.

## Application display names

Schema 39 adds an optional presentation-only display name to applications,
trimmed and limited to 80 characters with no control characters. Global
administrators set or clear it at POST `environments/{key}/apps/{app}/label`;
changes are audited as `application.label`. The application listing includes
the name for authorized viewers, cards show it separately from the stable key
heading, and portable export/import validates and preserves it. Tests cover
validation, persistence, listing, audit, role checks, clearing, transfer round
trips and the browser form.

## Admin IP allowlist

Schema 40 adds a persisted admin allowlist defaulting to IPv4 and IPv6
loopback. GET and POST `access/allowlist` are global-administrator operations;
entries must be IP addresses or canonical CIDR prefixes, are normalized and
deduplicated, and are limited to 1–64 entries. The admin server checks the
connection peer address before Host and Origin checks on every request.
Invalid or empty lists are rejected, and changes are audited as
`access.configure`. Tests cover defaults, normalization, invalid entries,
authorization, enforcement for allowed and denied peers, lockout behavior and
the browser form.

The allowlist response includes the connection peer as `currentAddress`.
The console sends `keepAccess: true` on save. An HTTP 409 `lockout` leaves the
list unchanged and offers to add that address or explicitly disconnect.
API clients omitting the flag retain their existing behavior.

Allowlist lockout is recoverable without editing state. Loopback-only
`POST api/v1/access/allowlist/reset` requires the owner-only discovery
credential, restores `127.0.0.1/32 ::1/128`, and the CLI
`reset-admin-allowlist --data-dir DIR` uses that endpoint when the engine is
running or opens state offline after the engine stops.

The desktop recovery flow uses local-credential
`GET`/`POST api/v1/access/allowlist/recovery`. GET returns `current`, the
safe `proposed` merge of existing valid entries plus missing loopback entries,
and the loopback-only `reset` list. POST accepts `{"reset":false}` to apply
the merge or `{"reset":true}` to replace the list, returning `mode`,
`previous` and `addresses`. The desktop error, status and quit views preview
the exact entries before acting: adding loopback preserves existing addresses,
while a full reset requires an explicit confirmation checkbox. A successful
recovery reports what changed, refreshes the desktop state and opens a fresh
console session so the console does not retain a denied screen or stale
“Allowlist saved” state. The console clears its saved confirmation whenever
the allowlist query changes externally. Tests cover state merging, preview and
both recovery modes, local credential and input validation, the desktop
preview/confirmation flow and fresh-console navigation.

`GET /neosco-launcher/livez` and `/readyz` bypass the allowlist so health
checks and the desktop readiness probe cannot restart a locked-out engine.
Tests cover the reset API credential, offline and running-engine CLI paths,
allowlist-bypassed health checks and desktop discovery preservation.

## One-time local login exchange

The runtime discovery file now includes a random owner-only local credential
for the current engine run. The CLI `login-url` command reads only that file
and calls POST `api/v1/login-link` with the credential in a local header.
The server validates it with constant-time comparison, rate-limits failures,
writes `login-link.rejected` failure audits, and returns a 60-second link token
stored in memory. GET `/neosco-launcher/login?token=...` atomically consumes
the token, creates a normal HttpOnly SameSite session for the current global
administrator, and redirects to the management root without the token. Reuse,
expiry, setup-incomplete, disabled administrators and capacity limits are
covered by tests along with cookie attributes, runtime file permissions,
credential non-disclosure and the CLI exchange flow.

## Process telemetry injection

OpenTelemetry settings add an opt-in `injectApps` flag. When enabled, the
exporter supplies `OTEL_SERVICE_NAME`, `OTEL_EXPORTER_OTLP_ENDPOINT`,
`OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf`, `OTEL_RESOURCE_ATTRIBUTES` and an
encoded `OTEL_EXPORTER_OTLP_HEADERS` Authorization value matching the chosen
Bearer or Basic mode for newly launched process applications. Explicit process
secrets with matching names win, the credential is added to log redaction
values, and status responses never expose the endpoint or token. Tests cover
opt-in gating, key validation, generated variables, redaction of the credential
in captured process output and the browser form.

## Signed launcher updates

Schema 41 stores the HTTPS update metadata URL (defaulting to the public
GitHub Releases `update.json` feed) and check interval (0–720 hours, default
24; zero disables scheduled checks). Global administrators read GET `updates`,
configure POST `updates/configure`, check POST `updates/check` and apply POST
`updates/apply`. The console no longer asks for a URL and links to GitHub
Releases. The metadata envelope contains a Base64 payload and Ed25519
signature; verification happens before JSON parsing, rejects unsigned
metadata, and selects an exact or wildcard platform artifact. Artifacts are
resolved relative to the metadata URL. Only this repository's GitHub release
URLs permit bounded HTTPS redirects to `github.com`,
`objects.githubusercontent.com` and `release-assets.githubusercontent.com`;
custom metadata URLs keep the same-origin no-redirect rule. Downloads are
bounded to 256 MiB, streamed to the private `updates/staged` directory, checked
against signed size and SHA-256, and self-checked with `version` before
execution or replacement. Scheduled checks persist results
and next-check time and never install anything. A saved result is scoped
to the source URL, interval, verification key, current engine and platform.
Changing any of them invalidates the old availability and next-check time.
The console clears confirmation when the candidate version or digest
changes and directs package-owned engines to the system package manager.

Apply requires explicit version, digest and confirmation. The engine backs up
the current executable under `updates/previous/`, persists a private plan and
status, and starts a detached `update-helper` command from that backup.
This leaves the installed image free for replacement on Windows. The
replacement uses a rename without deleting the installed file first.
On Windows, a sharing violation or access denial during rename is retried
for up to five seconds. If the swap fails, the helper can restart the original
image without another write after verifying its size and SHA-256 against the
backup. A changed file still requires restoration before restart.
The helper verifies the staged file again, requests graceful shutdown through the private local
credential endpoint `POST update-shutdown`, waits for the old engine to exit,
replaces the executable atomically, starts it (or restarts through systemd,
launchd or the Windows service manager), and watches `/readyz` with the target
version for the configurable watchdog
window (default 20 seconds). Startup or readiness failure stops the candidate,
restores the previous binary, starts it, waits for old-version readiness, and
records rolled-back or failed status. Desktop-managed engines and `.app`
bundles are refused with the desktop update path. The console shows current
version, configuration, last check, notes, digest, explicit confirmation
dialog, update status and polling. Tests cover signature/tamper/unsigned
rejection, URL and path containment, digest/size failures, self-check,
backup, fake-process success and rollback, service-manager restart and
rollback, schedule gating, authorization, ownership refusal, helper plan
contents, shutdown credential, status persistence and browser configuration.

## Host service lifecycle and startup reconciliation

The single native service is named `neosco-launcher`; no per-application OS
service is registered. `service install` writes a Linux systemd unit
(`KillMode=process`, `NEOSCO_SERVICE_MANAGER=systemd`, `Restart=on-failure`),
a macOS LaunchDaemon plist (`com.neosco.launcher`,
`AbandonProcessGroup=true`, `NEOSCO_SERVICE_MANAGER=launchd`, with `UserName`
matching a non-root data-directory owner when present), or a Windows
Service Control Manager entry with automatic startup invoking `service run`
(`NEOSCO_SERVICE_MANAGER=windows`). Install/start/stop/restart/uninstall are
available through `neosco-launcher service ...`; uninstall removes only the
service registration and preserves the data directory. Windows service mode
implements a native SCM handler that cancels the serve context on Stop or
Shutdown.

Process supervision JSON now carries an optional `startup` mode (`restore`
default, `always`, or `manual`) shown as **Startup behavior** in Recovery
settings. Engine startup adopts a verified surviving child using its recorded
PID, start time and executable, never starting a duplicate. `restore` starts a
previously active process when its child is gone; `always` starts even a
previously stopped application; `manual` leaves it stopped. Reconciliation
skips paused environments, maintenance holds, pending configuration or
credential changes, pending stops and uncertain identities, and records
`process.startup-failed` on failures. Startup policy applies to processes. Static sites retain their active state.
Normal launcher shutdown never stops application children; the explicit
`Host.StopAll` operation stops every active managed application, records
`applications.stop-all`, and is exposed through global-admin `POST stop-all`,
local-credential `POST service/stop-all`, `Installation → Host service`, and
the `stop-all` / `service stop --stop-all` CLI commands. The Installation panel
also reports user versus service mode, the active manager, desktop ownership,
and startup-policy counts through GET `service`.

Verification: Go tests cover the systemd unit install/status/action/uninstall
lifecycle with a fake root and command runner, unit escaping and rollback,
preservation of the data directory on uninstall, real child adoption, restore,
always and manual startup, pending/paused startup refusal, stop-all and its
audit, local credential authorization, CLI parsing and local stop-all exchange,
service-manager plan validation for systemd, launchd and Windows, and the
browser Host service panel and startup selector. Linux cross-checks also
compile the Windows and macOS service files. The [hosted service tests](https://github.com/NEOSCO-ORG/neosco-launcher/actions/runs/49459054389)
also passed on real systemd, launchd and Windows SCM runners, including
a signed engine upgrade, failed readiness, rollback and child adoption.

## Fleet relay and linked launchers

Schema 42 adds `fleet_links` (inbound spoke credentials, role, optional IP
allowlist, timestamps), `fleet_spokes` (hub links with URL, scoped plain-HTTP
flag and optional custom CA PEM) and an audit `source` column. Relay
credentials and hub-stored spoke credentials are sealed in the vault under
`fleet-link/<id>/token` and `fleet-spoke/<key>/credential`; metadata APIs and
browser responses never return stored values. Creation and rotation return
the one-time `nsl.<id>.<secret>` token once; revocation invalidates it
immediately. Every vault key rotation re-encrypts these credentials.

The spoke relay listener is opt-in via `NEOSCO_RELAY_PORT` (optional
`NEOSCO_RELAY_ADDR`, default loopback) and uses the launcher certificate in
`<data>/tls` by default. Plain HTTP requires both `NEOSCO_RELAY_TLS=off` and
`NEOSCO_RELAY_ALLOW_HTTP=1`. `admin.Server.RelayHandler` authenticates the
`X-Neosco-Relay-Key` header, enforces the credential IP allowlist, limits
relayed requests to one hop, rejects all fleet management/proxy paths and
local-credential/auth routes, builds a relay actor identity
`relay:<hub-user>@<hub-ip>`, and dispatches the regular management API with
CSRF exempt only for the relay identity. Invalid credentials feed a per-IP
five-attempt lockout. Each relayed request appends a `fleet.relay` (or
failure/chain) audit record with actor and source; ordinary mutations use the
same relay actor. The dedicated listener bypasses public application WAF,
GeoIP and rate admission.

Hub APIs (`GET/POST fleet/spokes*`, `fleet/links*`, `fleet/overview`,
`fleet/updates/check`, `fleet/updates/apply`, `GET/POST
fleet/proxy/{key}/{path...}`) are global-administrator only. Transport
validation requires HTTPS unless the per-link explicit HTTP exception is set
and validates optional CA PEM into the system root pool; redirects are
disabled. The proxy forwards only JSON/event-stream requests and safe
response headers, streams with flushing, and translates spoke 401 into a
local 502 so the hub session is not logged out. Live overview concurrently
fetches `node-status` aggregate version, schema, health, environment/app
counts, running/unhealthy/maintenance and incident counts; the hub stores no
spoke state. Diagnostics adds a `Linked launcher · <name>` check. Bulk update
checks metadata per selected spoke, applies one target at a time with
explicit confirmation, polls target node status for readiness before the
next target, and pauses remaining targets after a failure; each spoke runs
its own signed update/self-check/rollback path. No bulk application
deployment exists.

The console adds a Fleet page for hub links, one-time inbound credentials
(create/rotate/revoke and optional allowlist), role summary (standalone, hub,
spoke, hub and spoke), live status and bulk updates. The top bar launcher
switcher routes non-fleet API calls and EventSource streams through the hub
proxy and shows a persistent high-contrast remote-context banner with a
return-to-local action. Tests cover vault encryption, rotation, revocation,
IP allowlist, role checks, HTTPS enforcement, explicit HTTP exception, custom
CA TLS, no-redirect handling, API and streaming proxy, remote-context banner
and one-time token UI, live overview without state copy, diagnostics,
relay actor/source auditing, spoke invalid-credential lockout, depth-1
chaining rejection, public traffic-policy bypass, bulk update ordering,
pause-on-failure, readiness timeout and independent failure reporting.
Real cross-host deployment over a platform TLS listener remains a manual
acceptance check; the automated relay tests use real loopback HTTP/TLS
listeners.

## Desktop shell and tray lifecycle

The desktop shell lives in `desktop/src-tauri` as a Tauri 2 Rust application
with an embedded local status/quit UI. Its Rust core (`discovery`, `http`,
`lifecycle`, `downloads`, `system_host`) is covered by automated tests without
a display. The engine runtime discovery contract now also publishes `version`,
`serviceManager`, `owner`, `pid` and `publicAddress`; `owner` uses the update
ownership classification (`desktop` or `package`). The admin `overview` API
and Installation panel expose the actual public listener address as well.

`prepare_engine` connects to a matching running engine through `runtime.json`
and the local credential without starting a second process. With no engine it
starts the bundled/local engine with `NEOSCO_DESKTOP_MANAGED=1`, loopback
public listener preference and persisted output logs. A user-mode build
mismatch requests graceful `/api/v1/update-shutdown` (no stop-all), waits for
the runtime and listener to clear, starts the matching engine and relies on
startup reconciliation to adopt surviving applications. Service-mode and
package-managed mismatches are non-destructive: the engine is left running and
the UI shows an upgrade notice. `publicAddress` and fallback detection show the
actual public listener address for the engine session. Startup failure exposes
the desktop log, launcher log and recent engine output; data-directory lock
contention and known configuration errors such as an out-of-range
`NEOSCO_ADMIN_PORT` (with the allowed range) or invalid port-range settings are
reported as actionable messages instead of a generic exit or timeout. When
local login is blocked by the admin IP allowlist, the desktop preserves the
healthy engine and offers reviewed **Restore loopback admin access** using the
local discovery credential.

Tauri window handlers implement close-to-tray when tray initialization
succeeds. Linux tray library panics are caught so a missing appindicator
library becomes the explicit no-tray path: closing opens the quit window rather
than hiding an unreachable process. Tray and macOS Reopen events restore the
window. Quit distinguishes leaving everything running from stopping applications
only. A desktop-owned engine and a registered desktop Mac service also support
explicit full shutdown. The latter checks the launchd job's executable and
data directory before stopping applications and requesting a clean local
shutdown. On reopen, a matching offline registration offers an administrator-
approved start of the fixed launchd job. The shell keeps the data directory
free for that service.

The desktop checks the registered Mac job independently of HTTP readiness.
It matches the executable and data directory, compares the native PID with
runtime discovery, and rechecks the reviewed builds and process before
service control. A newer installed release offers **Upgrade service**.
A matching build offers **Restart service**. These operations use one macOS
authorization, recheck the PID, request SIGTERM, wait for a clean stop and
start the fixed job without force. Readiness requires a new PID and the
exact bundled build. Service controls never send stop-all. Quit refreshes
service state, checks the local session before stop-all, and distinguishes
unconfirmed application shutdown from a later service shutdown failure.
The hosted Mac desktop drill uses a temporary installation to check the
service payload and process adoption. Authorization uses the runner's
noninteractive administrator access. The graphical prompt needs a manual
check on a Mac.

External HTTP(S)/mail links open in the system browser and new windows are
denied; downloads use sanitized collision-safe paths in the user Downloads
directory and failures raise the status window. The main window uses a
one-time login exchange from the local credential for the embedded console;
**Open in browser** is a separate explicit action. The Service status window
explains user versus service mode and invokes the host service installer after
a graceful user-engine handoff without stop-all, restoring the user engine if
installation fails. On macOS the installer uses the operating system's
`osascript ... with administrator privileges` authorization dialog, and the
LaunchDaemon records the data-directory owner as `UserName` so normal-user
data and `runtime.json` remain accessible; Linux retains the documented
administrator-terminal `sudo` path. Desktop updates remain explicit; the
bundled sidecar is desktop-owned and refuses engine self-overwrite, while
package-managed engines are not modified.

Verification record: `cargo test --manifest-path desktop/src-tauri/Cargo.toml`
passes 28 tests covering runtime discovery permissions/validation, local HTTP
and chunked parsing, expected-version and launch environment, existing-engine
connection without a duplicate start, service/package mismatch non-destructive
notices, user-mode mismatch restart and adoption without stop-all, startup
failure logging/cleanup, setup-code and one-time login/browser actions, quit
choices, service install success/failure recovery, collision-safe downloads,
external-link classification and relayed status/control endpoints. A headless
`xvfb-run` + `dbus-run-session` smoke run with the real built Go engine
successfully started the bundled engine, wrote `runtime.json` with `owner:
"desktop"`, `version` and `publicAddress`, and recorded `phase=Ready` in
`logs/desktop.log`. Native tray click restore, macOS Dock reopen, Windows tray
and real elevated service installation still require platform-specific manual
acceptance in a graphical desktop session; the no-tray fallback was exercised
because this container lacks an appindicator library.

## SQL Server and Oracle database support

Engine keys `sqlserver` and `oracle` extend database profiles, connection
checks, schema browsing, query execution and backup workflows. SQL Server uses
the pure-Go `go-mssqldb` driver and Oracle uses `go-ora`. Both verify server
certificates against system roots with TLS 1.2 or newer unless the profile
enables the explicit loopback plaintext option. Oracle profiles validate the
service name and user, and the UI selects ports 1433 and 1521 by default.

Both drivers reject database read-only transaction options. Read-only console
queries on these engines therefore reject write-capable SQL tokens outside
comments, strings and quoted identifiers and run inside a transaction that is
never committed and is always rolled back. Explicit write mode still requires
the console toggle. Schema queries use `INFORMATION_SCHEMA.COLUMNS` on SQL
Server and `USER_TAB_COLUMNS` on Oracle. Existing row, column, cell, timeout
and cancellation limits apply unchanged. SQL Server and Oracle backup
preflight estimates use `sys.database_files` and `user_segments`; restore
requires an empty database based on user objects in `sys.objects` and
`USER_OBJECTS` (excluding Oracle recycle-bin objects).

SQL Server backups invoke `mssql-scripter` to emit a schema-and-data script and
restores invoke `sqlcmd` with the script on standard input. Credentials stay in
child-only environments (`MSSQL_SCRIPTER_CONNECTION_STRING`, `SQLCMDPASSWORD`)
and never in command arguments. TLS uses `Encrypt=true` with certificate
validation and `sqlcmd -N m`; the loopback exception selects `Encrypt=false`
and `-N o`. Overrides are `NEOSCO_MSSQL_SCRIPTER` and `NEOSCO_SQLCMD`.
Compatible client versions supporting the mode form are required.

Oracle backups invoke the client-side `exp` utility and restores use `imp`.
Each invocation gets a private temporary TNS configuration, `TNS_ADMIN`,
`sqlnet.ora` and parameter file containing `userid`, dump path, log path and
schema selection (`owner`, `fromuser`, `touser`). Outside loopback the TNS
descriptor uses TCPS with `SSL_SERVER_DN_MATCH=TRUE`; the loopback exception
uses TCP. Overrides are `NEOSCO_EXP` and `NEOSCO_IMP`. Data Pump (`expdp` and
`impdp`) writes server-side files only and is not used for launcher-local
snapshots. Operators need compatible Oracle client tools with the configured
trust store or wallet; recent Oracle releases that omit legacy `exp`/`imp`
need an explicit compatible wrapper.

Manual and scheduled backups reuse staging, disk preflight, SHA-256 sidecars,
optional age encryption, restore destination checks and retention. Missing
tools appear in local diagnostics and the schedule response with install and
override instructions. No live SQL Server or Oracle server, native tool or
TLS connection was available in this container. Automated tests cover profile
and TLS/plaintext validation, driver DSN construction, read-only statement
screening, schema/empty/estimate queries by code inspection only, and
synthetic POSIX executables verifying isolated environments, secret-free
arguments, SQL Server TLS/plaintext flags, Oracle private TNS/parfile layout
and missing-tool diagnostics. Real vendor clients, remote TLS, restoration and
cancellation remain manual acceptance checks. To repeat connection/query
tests, provide a fresh disposable target and set
`NEOSCO_TEST_DATABASE_ENGINE=sqlserver` or `oracle`,
`NEOSCO_TEST_DATABASE_PORT`, `NEOSCO_TEST_DATABASE_PASSWORD` and optionally
`NEOSCO_TEST_DATABASE_NAME` (service name for Oracle) and
`NEOSCO_TEST_DATABASE_USER`, then run
`go test -count=1 -run TestDisposableDatabase ./internal/database`. Set
`NEOSCO_TEST_NATIVE_BACKUP=1` only for a fresh empty database when the
corresponding native tools are installed.

## Startup and environment recovery

Schema 43 frees process ports held by static sites and remembers the latest
log slot after a process stops. Allocation reuses free environment blocks.
Environment templates carry scoped traffic rules and error pages, bound to
the new environment on import. The launcher validates these before import.

At startup, a confirmed exit can reuse its old slot. An uncertain identity
requires operator review. Maintenance, manual startup, backoff and crash
limits remain in force when the engine restarts.

## Update recovery

After the original process exits, the helper takes a private SQLite snapshot
before changing the executable. A failed candidate must stop before the
helper restores the snapshot and restarts the previous executable. Rollback
is reported only after that launcher passes readiness. A failed rollback
keeps the snapshot for operator recovery. Normal startup still rejects a
database newer than the running launcher. An update that fails before
shutdown can be retried once the helper has removed its plan.

## Workspace controls

Search opens with Ctrl+K or Command+K. It lists visible sections, environments
and applications by name or key. The overview includes only the keys and display
names of applications in authorized environments, without fetching their
settings. Each environment has a collapsible list of application links.
The focused view at `/environments/{key}/apps/{app}` omits bulk actions.
A missing app shows an unavailable message and a link back to the environment.
The console now uses path-based deep links under `/neosco-launcher/` for
sections, `/environments/{key}` application views, nested `/databases` and
`/sources` views, and `/secops/{rules|pages|analytics|live|bans}` with
`?scope=environment/application`. Remote linked-launcher context is stored in
`?launcher={key}`. Browser back/forward, refresh and desktop/webview reloads
preserve the selected section, environment, nested application view, SecOps tab
and scope, and remote launcher. Malformed `scope` or `launcher` query values
are retained as unavailable destinations rather than cleaned into a broader
policy or the local launcher; the unavailable view explains the invalid link
and requires an explicit choice of Global policy, an environment policy, or
the local launcher. The admin server serves the SPA entry point for known
console routes and returns 404 for unknown API, asset, login, health and
metric paths; tests cover fallback, reserved paths, browser reloads and
malformed saved links.

Console accessibility uses visible label text in accessible names for workspace
search, environment breadcrumbs, app-directory toggles and app links. Environment
and user cards use level-two headings under the page heading, and unavailable
destinations have a level-one heading. An axe-core WCAG 2/2.1 A/AA and
best-practice scan of the console routes has no reported violations.

The policy editor groups overrides by purpose. The engine supplies selectable
country codes from the policy validator even before network data is available.
New choices omit historical aliases. Existing legacy codes remain visible
and retain their original values. Search ignores accents. The console shows
region names, conflicts, proposed changes and affected routes.
A changed policy revision requires reloading the editor before applying edits.
Links to removed scopes offer an explicit return to an available policy.

The Metrics screen uses `/monitoring` under the console base. The separate
`/metrics` route still accepts authenticated Prometheus requests. On narrow
screens, a grouped section selector exposes the complete permitted menu.
Section shortcuts move keyboard focus without discarding form values.

On the focused app page, downtime requests always specify that app and
send `all: false`. Only the environment page offers a whole-environment
window. Times are initialized when the dialog opens. Editors check keys,
hostnames, API paths, connection addresses and time ranges before submission.
Process variable names and values are entered separately. New encrypted
backups and new scheduled backup keys require a matching passphrase confirmation
that stays in the form. Fleet version choices come from checked metadata.
The review still requires a matching version and digest for every target.

The browser remembers the system, dark or light appearance. Reload pending
changes processes running local applications one at a time. The result for each
changed application explains whether it reloaded, failed or requires review.
This operation skips holds, scheduled maintenance, stops, release-managed
applications and processes that require an interruption.

Successful mutation requests publish a generic invalidation event on the
authenticated `GET /api/v1/events` SSE stream through a response-status wrapper;
remote/spoke mutations publish on the spoke and reach remote console tabs
through the fleet proxy. Events carry monotonic IDs but no resource paths or
payloads, keep a bounded replay history, replay or reset on `Last-Event-ID`, and
close before HTTP shutdown so engine stops stay clean and bounded. Read-only
traffic and error-page inspect/preview requests are excluded to avoid refetch
loops. The console SSE fetch stream aborts cleanly on unmount and logout,
reconnects for the active launcher with its last event ID, and invalidates
active queries with a short debounce; tests cover stream auth, mutation
delivery, replay ordering, non-publication of read-only inspections, clean
shutdown and browser-driven SSE sync without reload.

## Process configuration

A global administrator can set non-sensitive process variables in the process
editor. Use uppercase names and one assignment per line. Host-reserved names
are rejected. Explicit secret grants take precedence. Plain values stay out
of portable templates. Supervision accepts a request drain timeout of 1 to
120 seconds per process, defaulting to three seconds for existing settings.

## Release source selection

Schema 44 assigns one default per environment with sources. Existing
environments initially use their alphabetically first source. The default
is listed first and can be changed when saving a source. An existing
application keeps its approved source. Direct HTTPS catalogs have the same
index, archive, integrity and freshness checks as Artifact Keeper.

## Desktop replacement

Windows setup and removal check both installed executables before making
changes. A locked image stops the operation with exit code 2. Close the
shell and stop the engine first. The installer never kills a running app.
The desktop workflow tests two engine identities from one source revision
and reopens the saved port plan without seeding it again. This checks
package replacement at a constant schema. Cross-schema recovery is separate.

## Distribution license

All first-party launcher components use Apache-2.0. The console embeds the
root license alongside dependency notices, including in standalone engines.
Portable archives, Linux packages, the installed Windows application and
the macOS app bundle include a copy of the same license. The metadata test
and package checks guard against drift. Dependency licenses remain unchanged.

## Distribution verification

The [release procedure](RELEASING.md) uses an explicit workflow dispatch on a
version tag. Both draft and public downloads must match the expected asset
names and digests. Duplicate names fail verification. Use a new version
for a release because the development version already has a historical tag. Linux packaging, all five engine compilation targets, signing
fixtures, workflow lint and the digest inventory test were checked locally.
The [first desktop run](https://github.com/NEOSCO-ORG/neosco-launcher/actions/runs/49457938144)
at `87feca2` passed on Windows and failed during macOS disk image creation.
The [corrected run](https://github.com/NEOSCO-ORG/neosco-launcher/actions/runs/49459054356)
at `4f77b10` passed on both platforms. Windows extracted and ran the portable engine from the ZIP, installed
and launched the per-user installer, attached to the already-running packaged
engine on a second launch, uninstalled cleanly and preserved the operator state
database and port plan. macOS mounted the DMG, verified universal `x86_64` and
`arm64` desktop and engine binaries, the absence of terminal helper scripts and
the ad hoc signature, copied and launched the app, reattached to its engine,
removed the app and preserved the state database and port plan. The DMG build
uses an explicit size after the initial hosted run failed with `hdiutil: create
failed - No space left on device`. The acceptance workflow uses a disposable
update key and never publishes or uses release signing material.

The tag-driven release workflow has published `v0.7.0`, `v0.7.1`, `v0.7.2`,
`v0.7.3` and `v0.7.4` with a protected Ed25519 signing identity. Each run
verified the draft before publication, re-downloaded and checked the published
assets and digests, and built the release from the reviewed tag. The `v0.7.1`
release applies the existing archive-branch WN logo to the console and favicon,
desktop windows, tray and status views, macOS app and DMG, Windows installer
and uninstaller, and Linux packages and desktop entries. The `v0.7.2` release
at `4fd199f` fixes admin allowlist lockout recovery and desktop readiness,
defaults signed updates to the GitHub Releases feed with bounded release-asset
redirects, downloads IPDeny country blocks automatically with attribution, and
prompts for macOS administrator authorization from the desktop service
installer while running the LaunchDaemon as the data-directory owner. The
`v0.7.3` release at `6a6658f` adds path-based console deep links and
refresh/back navigation, SSE invalidation synchronization across open console
views with clean stream shutdown, Bearer/Basic OpenTelemetry collector
authorization and sanitized failure reasons, and launcher browser RUM through
the same OTLP collector. The `v0.7.4` release at `c7f1bb8` adds the nested
application directory, app search and focused app management; searchable
country and traffic policy editors with lockout and form validation guards;
responsive section navigation and the Metrics reload fix; retryable update
checks with desktop release links; installed-runtime update checks with
Amazon Corretto and Node.js support; canonical Windows/symlinked runtime
paths; and explicit desktop quit choices with Mac service restart. All
`v0.7.4` release checksums, its 17 published assets, the signed `update.json`
envelope and five artifact digests, and portable Linux identity
(`0.7.4+c7f1bb887e54`) were verified after publication, and the macOS build plus
post-publish verification job mounted and checked the universal x86-64/arm64
DMG with no terminal helpers. The release and check workflows use the standard
`macos-26-intel` hosted runner for macOS verification and universal packaging
after `macos-latest` ARM64 capacity cancelled jobs without assigning a runner.
Apple notarization and Windows Authenticode still require platform signing
credentials and separate verification.

## Offline recovery verification

The reset-override CLI repairs a single scoped traffic field while the launcher
is stopped. The regression test preserves a neighboring field and the parent
scope. A local helper drill using both revisions opened schema 41, migrated to
45 and simulated a readiness failure. The schema 41 reader reopened the
restored snapshot without changing its normal schema version guard.

## Process package review

Global administrators can inspect and explicitly select application defaults
through the existing deployment endpoint. Inspection shares grant, freshness,
digest and archive checks with deployment. It discards the download and leaves
the active route and deployment history unchanged. The optional file is scoped
to application packages. The launcher update format is unchanged.

The process fixture exercises inspection, missing requirements, permission
checks, explicit health settings, deployment and retained rollback. A separate
API test submits all 64 ordinary process variables with JSON escaping.

## Static application mount paths

Static bundles can opt into a request-specific HTML base using the
`<!-- neosco-base -->` marker. The routing test covers nested SPA entry
through a path, an environment domain and an application domain. Other
bundles continue to use the original file and its modification time.

## Local verification of the repaired workflows

A Linux run exercised the embedded console through setup, process controls,
saved startup and drain settings, application changes and restart. During
concurrent database initialization the previous 30-second scenario budget
expired during user creation. The full workflow now uses Playwright's slow
test budget with unchanged assertion timeouts. The rerun completed in 21.8
seconds. The test pins its own port plan to isolate it from shell settings.

The disposable database suite passed on PostgreSQL 17, MySQL 8.4 and
MariaDB 11.4 with native encrypted backups, refusal to overwrite a populated
destination and recovery of the original rows. The first MySQL and MariaDB
containers did not establish readiness before the test ran. Both passed on
fresh memory-backed storage after a successful connection check. These runs
used isolated loopback networking. They do not cover remote TLS.

The public download test installed and ran Node.js 24.11.1 and Java
21.0.13.1 in temporary directories. The systemd unit passed offline
verification locally. Native installs were subsequently exercised on
disposable hosted runners. Platform signing and release publication still
require separate verification. Live catalog
access and staging certificate issuance require separately configured targets.

## Versioned application links

Catalog API versions are now preserved with the installed configuration.
The console supports local process selection and explicit external version
confirmation. Local links resolve per request against the site's environment
and routing table. Deployment, resume and rollback check compatibility.
The [deployment guide](DEPLOYMENTS.md#linking-a-site-to-a-versioned-api)
describes upgrades from older approvals and dedicated host handling.

The deployment browser test switches a site from an external API to a local
process, checks the unavailable response after stopping that process, then
rolls the site back to its original API. A separate loopback test keeps a
WebSocket and an event stream open across a parallel process reload. It
checks the original socket during drain, the replacement socket, and
forwarding of Last-Event-ID on reconnect. This covers the launcher proxy.
Application-specific event replay still depends on the upstream service.

## Package and certificate acceptance

The Launcher acceptance workflow builds two synthetic package versions from
one revision. It installs, upgrades and purges DEB and RPM packages in
separate temporary roots. The installed engine must start, report package
ownership and its expected version, reopen its original port plan, and
leave a valid SQLite database after removal. Both checks passed locally on
Linux x86-64. This is a package lifecycle check with a constant schema.

The ACME drill uses isolated Pebble and DNS processes on loopback. The
actual launcher obtained a trusted certificate via TLS-ALPN-01, served a
renewed certificate before expiry, then reused it from its cache after a
restart with the authority offline. No public domain or account was used.

On Windows a detached log reader runs from a private executable copy in
`log-readers/`. Readers started by the same launcher share a copy. This
keeps the installed executable replaceable while an application continues
to run. The next launcher that starts a reader removes copies no longer in
use. Older installations with readers using the installed image still
need those readers to exit before the first replacement.

The native acceptance job uses disposable hosted runners. It registers the
service using its normal CLI and a separate state directory, then compares
the application PID and direct address across restarts, a normal stop and
start, a signed upgrade and an automatic rollback. The replacement that
fails readiness must first commit a change to the service database. After
rollback the original application must still respond and produce logs.
The final stop explicitly requests stop-all. After uninstall the stopped
application must remain in SQLite and the failed candidate's change must
be absent. The drill refuses an existing service registration. Ordinary Go
test runs skip the native drill and never register a service.

The Linux drill exposed a rollback failure after several rapid service
starts. If systemd refuses to restart the restored executable and reports
`start-limit-hit`, the update helper resets the failed state for this unit
alone and retries once. It still requires the previous build to answer the
readiness check. Ordinary starts and candidate launches retain their limits.

## Fleet update review

The console requires a successful check for the selected version on each
target. It displays the per-platform digests, resets the checkbox on reopen
and submits the reviewed map. The hub validates the complete map before
starting and compares each digest again before instructing that spoke to
update. A mismatch pauses the remaining rollout. Version-only clients keep
their existing API behavior.

A disposable Linux drill ran two engines and OpenTelemetry Collector
Contrib 0.166.0 in separate containers on an internal network. It checked
custom CA trust, an address allowlist, HTTP and relay chaining refusal,
remote mutation with independent state, spoke audit and revocation. The
collector received OTLP metrics, spans and logs without the synthetic
request marker or bearer value. After the hub and collector stopped, the
spoke reported the export failure and kept serving its site.

A separate loopback drill ran one hub and three portable engines with a
temporary HTTPS origin and signing key. A mismatched reviewed digest stopped
the first target. With matching digests the first spoke installed the
healthy build, the second committed a test database change and failed
readiness, then recovered its previous executable and database. The third
retained its original PID. All three reported ready afterwards. These were
isolated processes on one Linux machine, without a production rollout.

## Oracle recovery

The destination digest for new Oracle backups includes the unquoted owner
used by the native export and import tools. The earlier service-only digest
remains accepted for existing backups. It cannot identify the original
owner. Tests cover owner changes, password rotation and both destination
formats without contacting an Oracle server.

## Desktop exports and running-engine upgrades

The shell reserves the destination of each pending download in memory until
its webview completion event. When the platform omits the final path, the
shell matches the console's distinct blob URL. This keeps simultaneous
exports separate even before either file exists. Names are limited in UTF-8
bytes with room for collision suffixes. Short extensions are preserved and
Windows device names are escaped even with multiple extensions.

The desktop package drill now starts a previous engine with simulated
service ownership and verifies that the packaged shell reports a mismatch
without stopping it. It then starts the previous engine in user mode with
a real HTTP application. Replacement and reattachment must preserve the
application PID. The replacement engine must be able to stop that same
application. Actual system-service registration is exercised separately.

## Alert delivery verification

A disposable Linux engine sent notifications to an authenticated SMTP
receiver over TLS and to an HTTPS endpoint that verified each timestamp and
HMAC. Two rejected encrypted backups and one successful backup produced a
single incident and recovery. Both receivers observed the test, opening
and recovery in order. The synthetic passwords and signing secret were
absent from message bodies, target listings, incidents and audit responses.
These checks used loopback receivers with temporary certificates.

## Installation and update checks

Signed metadata reads retry a temporary network error or selected HTTP
failures once within the admin request budget. Errors expose the failure
category or status code while keeping transport details and redirect URLs
private. Verification failures do not trigger a retry. Desktop installs using
the default feed link to the checked version's release page. Engine hashes
and Apply are reserved for portable installs. System package installs direct
operators to their package manager. The existing ownership checks also apply
to API requests.

## Desktop connection and recovery

Status and quit checks inspect discovery, readiness and console access without starting
the engine. Start engine is explicit. A reconnected desktop-owned user engine has a
separate shutdown action that revalidates its discovery identity and uses authenticated
shutdown. External and service engines retain their own lifecycle. Desktop status
can reopen first-run setup or restore loopback administration after an address lockout.
The application workspace hides stale health and actions when the connection fails.

SQL text and unsubmitted policy overrides survive navigation in the same signed-in
window, scoped by launcher and target. Refreshing or signing out drops drafts.
Write authorization and policy previews always require a fresh decision. A preview
that denies every allowed country requires acknowledgment before applying.

## Application management and deployment review

The directory includes route and supervision status. Search links directly to
authorized settings, databases and release sources. Unknown and restricted
destinations share a recovery page. The desktop folder chooser returns its
selection only to the original local editor. Browsers and linked launchers
use paths on the target host.

Scheduling defaults to a future window. Immediate downtime and readiness
overrides require an explicit decision with the target visible. The catalog
separates completed installations from live releases by comparing the active
package, health and traffic holds. Installation leaves other runtime paths
and running applications unchanged.

## Administration safeguards

New inbound credentials default to viewer. Allowing administration from
any address requires an explicit choice in the console. Audit events list
the most recent activity first with text and outcome filters. The update
panel disables unsigned checks and links to the complete desktop package.

The Linux desktop was exercised in an isolated graphical session with a local
test site. Choosing a folder passed the selected directory to the editor.
Quitting just the desktop left both listeners responding. After reconnection,
Stop everything closed both ports. Desktop status restored loopback access
after an intentional address restriction. A read-only check left a stopped
engine offline, and the explicit start action brought it back.

## Reliability, Windows/macOS and UI hardening

An end-to-end audit addressed deadlock, hang, concurrency, platform-specific
and console UI defects across the Go engine, Rust desktop shell, packaging and
React console:

- **Process, logging and service lifecycle (Go)**: Closed the parent's pipe read
  handle before writing log-redaction setup JSON to prevent 4 KiB Windows/Unix
  pipe deadlocks while holding `Host.mu`, and reopened active logs on transient
  rotation failures instead of letting the logger exit. Switched `launcherlog`
  to write `launcher.log` before mirroring stderr best-effort so Windows Session
  0 services and detached daemons keep file logs. Wired shutdown context
  cancellation through startup reconciliation and supervision launch/retire
  paths, matched Windows job-object exit detection across supervision and
  hosting, and cleaned up orphaned process groups on early failure. Made macOS
  `launchd` stop idempotent and synchronous with a 15s timeout before `SIGKILL`
  (and graceful stop before `kickstart` on restart). Configured Windows SCM
  query permissions for non-admin status checks, recovery actions on install,
  and stop-before-delete on failed install; added `CREATE_NO_WINDOW` to Windows
  update and native database subprocesses and process-group cancellation on
  Unix. Refreshed maintenance windows and cleared `paused` state when deleting
  environments or applications.
- **Admin, traffic, fleet and database concurrency (Go)**: Swapped traffic ban
  maps atomically under lock during `Engine.Reload` and serialized GeoIP
  reloads/refreshes. Fixed nil-cookie dereference and mutex lock-up in `logout`
  and `factor`, released `Server.mu` around `onClaim` and `loginLink` I/O,
  fixed `RotateFleetLink` scanning the stale `rotated` column, rejected leading
  slashes in `RelayPath`, reused shared fleet transports, propagated hub
  shutdown into proxied SSE streams, bounded relay lockout tracking, cleaned up
  newly created SQLite files on failed `Check`, recognized MySQL/MariaDB
  backtick identifiers, and aligned `openapi.json` schemas.
- **Desktop shell and packaging (Rust / NSIS / macOS)**: Replaced blocking
  folder dialogs with parented `rfd::AsyncFileDialog` (fixing macOS AppKit
  main-thread crashes), released the state mutex before blocking I/O and
  subprocesses, converted blocking Tauri commands to `async` + `spawn_blocking`,
  and enforced `CmdOrCtrl+Q` / `ExitRequested` interception. Added bounded
  reader threads to `run_command` to prevent stdout/stderr pipe deadlocks,
  added Windows `CREATE_NO_WINDOW` and PowerShell `-Verb RunAs` service install
  elevation, fixed `http.rs` `Content-Length`/chunked completion without waiting
  for TCP EOF plus `checked_add` overflow protection, tightened
  `launchd_control.sh` first-match-wins parsing, and hardened NSIS uninstall
  ordering and macOS `Info.plist` metadata.
- **Console and desktop UI (React / JS / CSS)**: Added a top-level and
  route-level `ErrorBoundary`, synchronized launcher switching to prevent
  cross-launcher cache flashes, added exponential backoff and visibility
  pausing to event streams, stopped swallowing `ErrorPages` save feedback while
  resetting drafts on reload, fixed `Fleet` spoke editing and `Traffic` draft
  typing, guarded modal dialogs against dismissal while mutations are pending,
  hardened `Maintenance` local-time parsing and `AltGr+K` shortcut handling,
  avoided local loopback links in remote launcher context, and completed dark
  theme styles for `.warning`, `textarea`, `.remote-pill` and analytics charts.

Verified on Linux x86_64 with `npm --prefix ui run check`, `lint`, `build`,
Playwright (`CHROMIUM_PATH=/usr/bin/google-chrome npm --prefix ui test`, 11/11
passing), `gofmt`, `go vet ./...` across Linux, `GOOS=windows`,
`GOOS=darwin GOARCH=amd64`, and `GOOS=darwin GOARCH=arm64`, full Go
`go test -race` across all packages, and Rust `cargo clippy --all-targets -- -D warnings`
plus `cargo test` (44/44 passing). Physical Windows and macOS runtime behavior
remains to be exercised on native hosts.

## Hierarchical hosting locks and bounded parallel bulk operations

Replaced the global `Host.mu` mutex in `internal/hosting` with a three-level
hierarchical lock coordinator (`lifecycleLocks`: host-wide, environment-wide,
and per-application) plus dedicated short-lived state locks (`apiLinkMu`,
`portsMu` with an in-memory reserved port set until `StageProcess` persists the
port, `samplesMu`, `windowsMu`, `captureMu`, and existing `routesMu` for
`manualAtBoot`). `InspectDefaults`, `SaveShared`, remote catalog reads, package
staging (`client.Stage`), and maintenance window health probes (`CancelWindow`,
`finishDue`) run outside lifecycle locks, while conflicting mutations in the
same scope still return `ErrBusy` (HTTP 409). `ReconcileStartup`, `StopAll`,
and `ControlEnvironment` now execute per-application starts and stops using a
bounded worker pool (`maxBulkConcurrency = 8`) while preserving deterministic
result ordering and environment pause/unpause admission invariants.

## Stitch PR integration (#1–#34) and CI stabilization

Merged all 34 Stitch pull requests (`#1`–`#34`) onto `main` with `--no-ff`
merge commits while preserving the earlier deadlock, Windows/macOS lifecycle,
and UI hardening fixes. The `archive` and `stitch/pr-assets` branches were kept
untouched.

- **Backend, hosting, admin and SSE**: Oracle identifier quoting and read-only
  transactions (`#6`), WAF body inspection hardening (`#7`), release-source SSRF
  safe dialer (`#19`), concurrent release client reads (`#24`), split SQLite
  read/write pools with detached audit archival (`#21`), concurrent alert
  dispatch (`#22`), environment batch reads routed through `readDB` (`#20`),
  process exit tracking and liveness caching (`#15`), bounded parallel health
  probes (`#27`), hierarchical hosting locks with unlocked I/O (`#33`), split
  `Server.mu` with isolated Argon2id concurrency (`#18`), pooled custom-CA fleet
  transports (`#26`), and SSE rollover cursor sync (`#32`).
- **Desktop shell and shared design tokens**: High-contrast inline code (`#1`),
  scoped live region and DOM patching (`#2`), focus management and centered
  desktop windows (`#12`), WCAG AA control border and placeholder tokens (`#9`),
  pointer target sizing (`#23`), unified `:focus-visible` outline (`#13`),
  theme-aware analytics chart fills (`#11`), shared CSS tokens and desktop
  theme sync (`#28`), centralized document titles (`#5`), and desktop loading
  and offline status states (`#34`).
- **Console UI and accessibility**: CSP-safe fleet dialogs (`#3`), memoized port
  blocks and lazy `MoveBlock` options (`#4`), skip-to-main link (`#8`), aligned
  accessible names and `aria-describedby` (`#14`), guided input validation
  (`#17`), `StatusRegion` and log `aria-controls` (`#10`), `ConfirmDialog` and
  `ConfirmActionDialog` replacing native browser dialogs (`#16`, `#29`, with
  `oxlint -D no-alert`), `LiveUpdateControl` (`#25`), `LauncherContext` and
  target-aware dialogs (`#30`, with overview `version` in `internal/admin`),
  `React.lazy` route/section chunk splitting with `check-bundle.mjs` budgets
  (`#31`), and persistent SSE connection banner with shared `QueryState` (`#34`).
- **Integration and CI fixes**: Formatted desktop Rust sources with `cargo fmt`,
  switched `.github/workflows/acceptance.yml` from `macos-latest` to
  `macos-26-intel` to match other workflows, stabilized log-flush polling in
  `TestLogsRegression` and `TestProcessRestart`, reset SSE failure count on
  planned rollovers, preserved `setDesktopTitle` and `#quit-recheck` alert
  clearing in `desktop/src-tauri/ui/main.js`, aligned `HostService` and `Fleet`
  error/role/severity rendering, tightened `--border-control-hover` and desktop
  inline code contrast tokens, wrapped inner `Telegram` alert destinations in
  `QueryState`, and bubbled synthetic `visibilitychange` in `console.spec.ts`.

Verified on Linux x86_64: public-source and secret checks, `python3 -B -m unittest discover -s packaging` (2/2), `gofmt`, `go mod verify`, cross-OS `go vet` (Linux, Windows, Darwin `amd64`/`arm64`), Go `-race` tests across merged packages (`internal/database`, `internal/traffic`, `internal/releases`, `internal/alerts`, `internal/hosting`, `internal/admin`, `internal/fleet`, `internal/state`, `cmd/...`), `npm --prefix ui run check`, `lint` (0 warnings/errors across 59 files), `build` (entry 20.28 kB, all 15 lazy chunks), Playwright (`35/35` passing), and Rust `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, and `cargo test --locked` (47/47 passing).

## CI reliability and speed optimizations

Following a transient 45-minute timeout hang in `npm ci` on `macos-26-intel` during `Desktop package acceptance` on `cf623b2` (while the tagged `v0.7.5` release workflow passed 11/11), the workflows and macOS packaging script were updated:

- **Shared `ui-dist` artifact**: `acceptance.yml`, `desktop-acceptance.yml`, and `release.yml` build `ui/dist` once on `ubuntu-latest` (in parallel with `check` on releases) and pass it via `actions/upload-artifact@v4` / `download-artifact@v4` (`retention-days: 1`) instead of repeating `npm ci` and `npm run build` on macOS and Windows runners. `desktop-acceptance.yml` keeps `setup-node@v6` on `install` for `verify_desktop.py`'s local HTTP fixture without npm cache or install.
- **Bounded npm installs and timeouts**: Added `NPM_CONFIG_FETCH_TIMEOUT=30000`, `NPM_CONFIG_FETCH_RETRIES=3`, `NPM_CONFIG_FETCH_RETRY_MINTIMEOUT=5000`, `NPM_CONFIG_FETCH_RETRY_MAXTIMEOUT=20000`, a single retry on `npm ci`, and explicit job/step `timeout-minutes` across workflows.
- **Rust build caching and target guard**: Added `Swatinem/rust-cache@v2` (`cache-on-failure: false`) in `desktop-acceptance.yml`, `checks.yml` (`desktop`), and `release.yml` (macOS/Windows). `packaging/macos.sh` now checks `rustup target list --installed` before running `rustup target add`.
- **Deduplicated Linux Go tests and PR concurrency**: `checks.yml` skips redundant `go test ./...` on Linux (which already runs `go test -race ./...`) and cancels superseded `pull_request` runs without cancelling `main` pushes.
- **Windows uninstaller hardening and Node 24 artifact actions**: `packaging/windows.nsi` retries `CreateFileW` in `CheckImage` (up to 5x, 200 ms) and `Delete Uninstall.exe` / `RMDir $INSTDIR` (up to 25x, 200 ms) to tolerate brief parent-process or AV handle teardown races; `packaging/verify_desktop.py` reports remaining files, shortcut, and registry state on uninstall timeout; workflows use `actions/upload-artifact@v7` and `actions/download-artifact@v8`.

## Stitch PR integration (#35–#62)

Merged all 28 follow-up Stitch pull requests (`#35`–`#62`) onto `main` with `--no-ff` merge commits while preserving `archive`, `stitch/pr-assets`, the CI/packaging optimizations, and earlier hardening fixes.

- **Backend, hosting, fleet, traffic and desktop shell**: Added deliveries indexes and read-pool alert polling with migration `047.sql` (`#38`), tolerant WAF percent-decoding (`#39`), raised reverse-proxy idle connection pool limits (`#40`), read-pool incident state pre-checks (`#43`), deduplicated macOS service checks and adaptive subprocess wait backoff (`#44`), read-pool relay auth with throttled `last_used` updates (`#45`), cached admin allowlist prefixes (`#46`), batched fleet spoke queries and bounded fanout (`#53`), `livenessTracker` in `Host.Metrics` (`#56`), cached static roots and retained asset indexing (`#57`), steady-state supervision skip and keyed app lookup (`#58`), and scoped SSE change events (`#59`).
- **Desktop UI, tokens and console primitives**: Fixed desktop headings, alert roles, and decorative logo alt text (`#35`), search palette `aria-expanded`/listbox visibility (`#36`), adaptive desktop placeholder contrast (`#37`), remote banners and security scope cues (`#41`), shared `DataTable` (`#42`), centralized color tokens in `desktop/src-tauri/ui/tokens.css` with `ui/check-tokens.mjs` enforced in `npm --prefix ui run check` (`#47`), lazy-mounted application-card dialog bodies (`#48`), destructive-action safeguards across environment controls, retention lowering, SQL writes, shared-secret deletion, and desktop service install (`#49`), semantic shell and navigation primitives (`#50`), reusable `useSSEStream` and `FilteredEmptyState` (`#51`), stale-data banners preserving mounted views (`#52`), route focus on `#main-content` with polite announcements (`#54`), canonical `ConfirmDialog` (`#55`), shared `ModalDialog` primitive (`#60`), persistent `StatusRegion`/`Feedback`/`aria-describedby` form errors (`#61`), and `RowActionButton` with `sr-only` context (`#62`).
- **Integration reconciliations**:
  - Raised `TestProxyTransportIdleConnReuse` dial bound under `-race` (`concurrency * 2`) and waited for `id: 3` in `TestLauncherEventStreamReplayHeader`.
  - Combined `#51`'s `useSSEStream` with `#59`'s scoped change event invalidation in `ui/src/events.ts`.
  - Combined `#50`'s `<main id="main-content">`, `#41`'s unlinked remote banner, `#52`'s stale-data banner, and `#54`'s route focus/announcer in `ui/src/Workspace.tsx`.
  - Consolidated onto `#55`'s canonical `ConfirmDialog` (deleting `ui/src/ConfirmActionDialog.tsx` and removing the duplicate export from `LauncherContext.tsx`), backed by `#60`'s `ModalDialog` (with optional `labelledBy` so `ConfirmDialog` always sets `aria-labelledby`), preserved all 5 `#49` safeguards (adding optional `targetContext`), preserved `#48` lazy-mounting inside `ModalDialog`, restored all 5 `ConfirmDialog` warning messages, restored `Applications.tsx` initial-load (`!data && error`) `StateView` alongside `QueryState` stale banners, forwarded `ref` through `RowActionButton`, and aligned Playwright locators for `ModalDialog` headings, `RowActionButton` accessible names, and `SectionNav` link roles.
  - Verified `grep -rn "<dialog" ui/src/` matches only `ui/src/ModalDialog.tsx` and zero `ConfirmActionDialog` references remain.

Verified on Linux x86_64: public-source/secret checks, `gofmt`, `python3 -B -m unittest discover -s packaging` (2/2), `npm --prefix ui run check` (Prettier + `check-tokens.mjs`), `lint` (0 warnings/errors across 67 files / 97 rules), `build` (`tsc --noEmit`, Vite, licenses, `check-bundle.mjs`; entry `20.82 kB`), Playwright (`63/63` passing), `go mod verify`, cross-OS `go vet` (Linux, Windows, Darwin `amd64`/`arm64`), Go `-race` tests across all packages, and Rust `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, and `cargo test --locked` (50/50 passing).

## Release v0.7.6 stabilization and preparation

Following `6d2b199` CI verification, two follow-up fixes landed on `main`:

- **`c2f8368` (UI dialog/error races)**: Restricted `Applications.tsx`'s
  initial-load `StateView` to the environment list view (`!application && error && !data`)
  so focused-app views keep their back button and `QueryState` retry banner;
  guarded `ModalDialog.tsx` and `WorkspaceTools.tsx` `onClose` handlers with
  `event.currentTarget.open` to ignore stale async native `<dialog>` close
  events after rapid reopen; waited for the read-only query to settle before
  filling the write SQL statement in `ui/tests/confirm-action-dialog.spec.ts`.
  Verified with `npm --prefix ui run check`/`lint`/`build`, Go rebuild, and
  Playwright (`63/63` passing).
- **`5f59e70` (concurrent static root retry)**: Updated `Host.static` in
  `internal/hosting/hosting.go` to retry acquiring the active static root
  against the latest `h.routes` snapshot (up to 5 attempts, re-checking pause,
  stopping, maintenance, and linked API state) if a concurrent deploy and
  retention prune deleted the previously snapshotted release directory. Added
  unexpected-status diagnostics to `TestStaticCacheLifecycleInvalidationAndConcurrency`
  and the deterministic `TestStaticRetriesOnSupersededPrunedRelease` regression
  test. Verified with `gofmt`, `go vet ./internal/hosting/...`,
  `go test -race -count=20` on targeted tests, and full
  `go test -race ./internal/hosting/...`.

CI on `main` passed green: `Desktop package acceptance` (`52059713546`, 3/3 on
`6d2b199`), `Launcher acceptance` (`52063046865`, 5/5 on `5f59e70`), and
`Launcher checks` (`52063046858`, 4/4 on `5f59e70`). Version bumped from
`0.7.5` to `0.7.6` in `desktop/src-tauri/Cargo.toml`,
`desktop/src-tauri/tauri.conf.json`, and `desktop/src-tauri/Cargo.lock`, with
release notes at `docs/releases/v0.7.6.md`.

## Signed one-click desktop updates

Added explicit, operator-confirmed desktop updates on Windows and macOS (zero
new Rust crates; all Ed25519 signature, redirect-policy, and SHA-256
verification reuses the bundled Go engine):

- **Manifest & release signing**: `internal/update` adds
  `DesktopArtifactTarget`, `SelectDesktopArtifact`, `DesktopCheckResult`,
  `CheckDesktop`, and `DownloadDesktop` using `windowsdesktop`/`amd64` and
  `darwindesktop`/`universal` artifact entries (100% compatible with older
  `update.json` consumers using `DisallowUnknownFields`). `cmd/release` signs
  `neosco-launcher-<ver>-windows-amd64-setup.exe` and
  `neosco-launcher-<ver>-macos-universal.dmg` alongside the five engine
  binaries (7 total entries).
- **Offline-capable CLI & state**: `internal/state.ReadUpdateURL` reads the
  saved `update_url` in read-only mode without `engine.lock`.
  `cmd/neosco-launcher/desktop_update.go` adds `desktop-update check` and
  `desktop-update download --version --sha256`.
- **Windows NSIS**: `packaging/windows.nsi` accepts `/WAIT` (75×200 ms close
  wait) and `/RELAUNCH` while keeping default `/S` busy-refusal behavior
  unchanged (`5` attempts, exit code `2`).
- **Desktop shell**: `desktop/src-tauri` adds `macos_desktop_update.sh`,
  `check_desktop_update`/`apply_desktop_update` in `lifecycle.rs` and
  `system_host.rs` (handling `MacServiceRunning`, `MacServiceStopped`,
  `WindowsServiceRunning`, and `UserMode` safely with administrator prompts
  only when needed), `desktop_check_update`/`desktop_apply_update` Tauri
  commands, and the `/neosco-launcher/desktop/update` console navigation
  bridge. Downloads and verification always finish before stopping any running
  engine or service.
- **Console & desktop UI**: `ui/src/Updates.tsx` shows **Update desktop app**
  inside the desktop shell (`window.__NEOSCO_DESKTOP__`) alongside the existing
  release link. `desktop/src-tauri/ui/main.js` adds **Check for updates**,
  inline **Update to &lt;version&gt;** controls (and fallback release links
  when installer metadata is absent), and an accessible confirmation dialog
  on both **Desktop Status and Service** (`Updates and ownership`, supporting
  `?mode=status&checkUpdate=1` and `neosco-desktop-update-request`) and the
  service-stopped / notice screens.


## Merged passing Stitch PRs (#63–#87 wave)

Merged all 19 open pull requests with `4/4` passing GitHub Actions checks
(`MERGEABLE`/`CLEAN`) on top of local commit `1e8a516` (signed one-click desktop
updates):

- **Wave 1 — Backend, state, hosting & traffic performance**: `#75` (ACME cached
  leaf read-lock fast path), `#86` (`Store.Export` moved to `readDB` with
  prefix-range batch queries), `#72` (atomic session identity snapshot), `#78`
  (indexed open incident summary query), `#80` (batched incident checks with
  covering-index scan), `#82` (deferred IP formatting and HMAC tokenization to
  snapshot reads).
- **Wave 2 — Unified WAF, SecOps, rate limiting & telemetry**: `#64` (enriched
  traffic events, 15-minute bucket analytics, SecOps telemetry export), `#69`
  (token-bucket limiter with Count-Min Sketch overflow, local PoW challenge,
  upstream status penalties), `#70` (signed offline-updatable 28-rule OWASP RE2
  rule bundle with multi-pass decode and header/cookie inspection), `#63`
  (SQLite migration `048.sql` / `SchemaVersion = 48` for
  `traffic_acknowledgments`, rule-scoped WAF exclusions, curated rule metadata,
  triage API), `#66` (embedded Coraza SecLang engine compiled only when
  `secLangRules` is non-empty, avoiding duplicate rule evaluation and preserving
  `Match.Target` + `Match.Action` and rule exclusions).
- **Wave 3 — UI, accessibility, tokens & performance**: `#84` (expanded
  `ui/check-tokens.mjs` forbidding undefined CSS vars, raw colors, and inline
  TSX `style=` attributes), `#71` (audit retention `ConfirmDialog`), `#76`
  (remote-scope guards in Users, Updates, and header), `#83` (`ConfirmDialog`
  `checkboxLabel` migration and markup/state fixes), `#85` (closed command
  palette render gating and memoization), `#79` (split Workspace subviews and
  lazy-loaded `Deployment`, `Backups`, `Databases`, `Sources`), `#81`
  (lazy-mounted `DeploymentForm` and hoisted `LiveReleases` lookup), `#87`
  (`apps-polling.spec.ts` regression test; `Applications` already unmounts on
  `Databases`/`Sources` via `#79`).

Reconciliation fixes:

- `internal/traffic/events.go`: combines `#82`'s `historyEntry`/`snapshot()`
  with `#64`'s buckets/counters/`onEvent` callback, computing `redacted.Client`
  outside `history.mu` only when a telemetry callback is registered for
  `blocked`/`detected` events.
- `internal/traffic/waf.go` & `metrics.go`: unifies `curatedRuleMetadata` and
  `isCuratedRuleID` (and `isBuiltinRuleID`) against the active `wafBundle`,
  merges `DisabledRules` (`#63`) and `WAFDisabledRules` (`#70`), runs RE2 +
  optional Coraza without duplicating rules, and updates `waf_test.go` for the
  28-rule bundle (core rule score `5`).
- `ui/src/PolicyInputs.tsx` & `ui/src/style.css`: replaces 3 inline
  `style={{...}}` attributes from `#66`/`#70` with `.waf-category-grid`,
  `.nowrap`, and `.mono` classes to satisfy strict CSP and `check-tokens.mjs`.
- `ui/src/Updates.tsx`: gates the `1e8a516` **Update desktop app** button on
  `!launcher.isRemote`.
- `ui/src/LiveTraffic.tsx`, `ui/src/WafEditor.tsx`, `ui/src/Traffic.tsx`:
  removes duplicate `path` field on `Entry`, unifies `TrafficView` with optional
  `wafBundle`, `wafCategories`, `matches`, and `score`, and guards the local WAF
  signature card on `current.wafBundle`.
- `ui/src/Deployment.tsx`: combines `#79`'s `./appAddress`, `./deploymentAction`,
  `DeploymentProps`, `openRequest`, and `onPendingChange` with `#81`'s
  `AppsSnapshot`, `LiveReleases`, and lazy-mounted `DeploymentForm`.

Merged follow-up wave (2026-12-28):

- `#73` (`internal/hosting`): `sync.Pool` `BufferPool` for reverse proxy.
- `#74` (`ui`): aligned Logs `LiveUpdateControl`, `dataUpdatedAt` in `QueryState`,
  and Fleet spoke card states while preserving the `!application && error && !data`
  guard and `StateView` import in `ui/src/Applications.tsx`.
- `#77` (`desktop`): parallelized engine probes and deduped desktop status IPCs
  while preserving the signed one-click desktop updater (`1e8a516`).
- `#65` (`internal/traffic`, `internal/admin`, `ui`): dedicated
  `POST /traffic/simulate` endpoint with ordered stage trace and non-mutating
  `limiter.peek`.
- `#67` (`internal/traffic`, `ui`): PoW WAF challenge mode, structured
  `wafExceptions`, and per-rule `ruleOverrides`.
- `#68` (`internal/traffic`, `internal/admin`, `ui`): 7th L7 `bot` stage (with
  `normalizeStages` migrating legacy 6-stage orders), verified-bot CIDR feeds,
  and `POST /traffic/bots`.
- `#88` (`internal/state`, `internal/traffic`, `internal/admin`, `ui`): per-scope
  SecOps policy revision history, field-level diff view, and one-click rollback
  (`migration 049`).
- `#89` (`internal/traffic`, `internal/hosting`, `ui`): configurable WAF body
  inspection limits (`bodyInspectBytes`), detect-first overflow guardrails
  (`bodyOverflow`), and body inspection status reporting.
- `#90` (`internal/state`, `internal/traffic`, `internal/admin`, `ui`): attributed
  bans, WAF-aware enforcement (`checkBan`), scoped `banExempt`, manual bans, and
  per-app caps (renumbered to `migration 050`, `SchemaVersion = 50`).

Reconciliation fixes:

- `internal/traffic/bot.go`: renamed colliding bot challenge helpers to
  `botChallengeSecret`, `verifyBotChallengeSolution`, and `hasValidBotClearance`.
- `internal/traffic/stages.go`: unified `evalWAF` across `#65` simulate, `#67`
  challenge/exceptions/overrides, and `#89` `bodyInspectionResult`/overflow/
  `errBodyLimit`; preserved earlier `bot` stage `Matches`/`Score` when WAF has
  no matches; passed `wafBanAttribution` to `e.strike`.
- `internal/traffic/bans.go`: forwarded `banAttribution` in `recordStrike`,
  added `bot:block` attribution in `strikeBot` with `checkBan` enforcement when
  `botMode == "block"` and `botBanAfter > 0`, and updated `guard.go`,
  `simulate.go`, and `simulate_test.go` to use `checkBan` and `newBans()`.
- `internal/state/state.go` & `internal/state/traffic_test.go`: kept `#88`'s
  `049.sql`, moved `#90`'s ban attribution migration to `050.sql`, bumped
  `SchemaVersion = 50`, and updated the migration test to start at version `49`.
- `internal/admin/openapi.json`: merged paths and schemas for `/traffic/simulate`,
  `/traffic/revisions`, `/traffic/rollback`, and `#90` ban endpoints.
- `ui/src/Traffic.tsx`: reconciled simulation, revision history/rollback, bot
  stage controls, challenge options, `ruleOverrides`, `bodyInspectBytes`, and
  `bodyOverflow` in the unified editor.

## Release v0.9.0

See the [release notes](releases/v0.9.0.md) for installation and recovery.
The desktop crate, lockfile and Tauri configuration use 0.9.0. The signed
update envelope includes five engines and two desktop installers. State schema
remains 50 with no migration; only new databases seed the managed CRS
profile.

## Release v0.8.0

See the [release notes](releases/v0.8.0.md) for installation and recovery.
The Go engine takes its version and revision from the release workflow.
The desktop crate, lockfile and Tauri configuration use 0.8.0. The signed
update envelope includes five engines and two desktop installers. State
schema 50 includes migrations 48–50.

The first checks after the embedded WAF baseline advanced failed on all
three systems because valid test updates had older publication dates.
The refresh tests now derive their timestamps and revision numbers from
the embedded rules. They still exercise older dates and lower versions
independently, without changing the production freshness checks.

## Proxy metrics and policy compilation

The [proxy request lifecycle](ARCHITECTURE.md#proxy-request-lifecycle) keeps
the existing shared Go connection pool. The [Metrics view](../README.md#metrics-and-probes)
now reports upstream reuse and first-byte latency per application. The API,
Prometheus and OTLP use cumulative totals. Older remote engines without these
fields display a dash. No new configuration or state migration is required.

After a cache reset, requests for one scope share a lazy compiler. Unrelated
routes can proceed while it runs. The final validated layer supplies the
compiled policy, including when a child inherits all settings. A failed layer
still marks the affected policy invalid.

Run the focused checks with the production UI built first.

```sh
go test -race ./internal/traffic -run 'TestPolicyConcurrentFirstUse|TestPolicyCompilationDoesNotBlockOtherRoutesOrReload'
go test -race ./internal/hosting -run 'TestProxyUpstreamMetricsAcrossRoutes|TestStreamReconnectDuringProcessSwitch'
go test -race ./internal/admin -run 'TestProxyMetricsExport|TestMetricsScopeAndRedaction'
go test ./internal/traffic ./internal/hosting -run '^$' -bench '^(BenchmarkPolicyColdBurst|BenchmarkProxy)$' -benchmem
```

## SecOps investigation and policy testing

The default SecOps view now opens [Overview](SECOPS.md#operator-workflow).
Existing direct routes for live traffic, analytics and administration remain
available. The optional `review=1` query on `GET /traffic/analytics` adds
bounded groups from the request buffer. Only operator and administrator
grants contribute group details. The minute counters remain independent of
buffer retention. No schema migration or new event storage is required.

The simulator evaluates bot signals from the synthetic request. It reads
the local verified-bot feed and the existing throttle quota without issuing
a ban or triggering a DNS lookup. The rule editor preserves settings managed
elsewhere, including curated rule overrides and structured rate rules.

Focused checks cover retention, mixed grants, sample handling, acknowledgments,
exclusions and policy edits across categories.

```sh
go test -race ./internal/traffic ./internal/admin -run 'TestReview|TestSimulate|TestPolicyAuthorization'
CHROMIUM_PATH=/usr/bin/chromium npm --prefix ui test -- waf-triage.spec.ts traffic-simulate.spec.ts secops-confirm-guards.spec.ts
```

## Managed OWASP CRS profiles

See [managed WAF rules](SECOPS.md#managed-waf-rules) for rollout and tuning.
Only database creation seeds the global `wafProfile` override with `crs`.
An absent profile throughout the inheritance chain resolves to `curated`,
including on existing installations without a saved global policy. Restoring
a policy revision changes settings within the installed launcher version.

`internal/traffic/crs.go` shares one Coraza engine across scopes and allocates
one transaction per inspected request. Levels and exclusions are transaction
local. The editor reads static metadata from the embedded inbound rules.
Coraza owns execution and scoring. Rule IDs use the `crs-` namespace.
The engine checks the pinned Coraza transaction API at initialization.

To update the managed rules, review the upstream release, pin the desired
version with `go get github.com/corazawaf/coraza-coreruleset/crs/v4@vX.Y.Z`
and run `go mod tidy`. Review changes to IDs, levels, the editor catalogue
and existing exclusions. Update the documented version and test the release
in Detect mode before rollout. Run the full suite and these focused checks.

```sh
go test -race ./internal/traffic -run TestManaged
CHROMIUM_PATH=/usr/bin/chromium npm --prefix ui test -- waf-triage.spec.ts traffic-simulate.spec.ts seclang-waf.spec.ts
```

## Console review follow-up

The public request log separates policy decisions from HTTP results. The
measured response writer records the first final status, including for
long-lived responses. Direct admission checks and responses without a measured
status omit the HTTP code. Acknowledgment covers a recurring rule and path
within an application, including future matches across decisions. Clearing the
acknowledgment returns the group to review.

Live traffic exclusions carry the method and sanitized path into a sample.
The peer is synthetic and the query and body start empty. Compare the active
and proposed decisions before saving. This is a simulation. A rule that
depended on omitted input may require a representative sample. A path
exclusion applies across methods. Preview distinguishes inherited values
pinned locally from changes to effective settings. The rollback endpoint
rejects an identical set of overrides before writing a revision.

Process-only workers have no public route controls. The launcher rejects new
worker route assignments and skips legacy dedicated listeners at startup.
Existing route settings remain in storage. A TCP listener check establishes
connectivity only. For failed workers inspect the last run in Logs, stop the
failed worker and start it again. A suggested dedicated port is checked on
save and can become occupied between checks.

Alert destinations retain their existing sent or failed status. New failures
can include a bounded category. Older failures have no category. The category
comes from a fixed list and omits URLs, receiver responses and credentials.
The console also confirms publishing an empty public status page and
identifies the local hub when a remote launcher is selected on Fleet.

Regression coverage lives in the hosting, traffic, admin and alerts Go tests
and the Playwright scenarios for policy revisions, WAF triage, dialogs,
workspace search, role visibility and remote scope. Use a freshly built
embedded executable for the end-to-end scenarios.

Confirmation dialogs, including actions that do not submit a form, disable
their confirm action while a confirmed local outage is active. A response that
is flushed before an explicit status records the implicit HTTP 200, so
streaming responses do not lose their status in the request log. Network-list
validation clears when its containing form resets, including when a modal
closes before reopening. Live traffic and Blocklist remount when the SecOps
route scope changes so their environment and application filters reflect the
new scope. Country search, custom-method entry and WAF sample edits no longer
mark an untouched policy as having unsaved changes; changing a sample clears a
stale preview.
