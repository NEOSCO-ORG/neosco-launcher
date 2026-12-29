# Neosco Launcher

<img src="ui/src/assets/logo.png" alt="Neosco Launcher logo" width="96" height="96" align="right" />

Neosco Launcher is a self-hosted console for independent application environments.
The first development build supports local administrator setup, sign-in, creating
environments, assigning roles to users and reviewing the audit log. You can also serve
static applications and HTTP processes, inspect health and enable maintenance.
Verified sites and HTTP processes support explicit deployment and rollback.
Linked launchers can be managed through an explicit fleet relay. Desktop and
headless packaging workflows are available; platform signing remains in
progress.

The engine, desktop shell and web console use the [Apache License 2.0](LICENSE).
Bundled dependencies retain their own licenses. The console serves its
license and third-party notices at `/neosco-launcher/assets/licenses.txt`.

## Run locally

Use Go 1.27.5 or newer, Node.js 24 or newer, npm and Make. On Linux or macOS,
run these commands from the repository root.

```sh
make build
./bin/neosco-launcher serve
```

Open the printed loopback URL. On first run, get the single-use setup code in
a second terminal on the same machine. Keep it private.

```sh
./bin/neosco-launcher setup-code
```

Choose an administrator name and a password of at least 12 characters. Open
**Security** to enable two-step sign-in. Save the ten single-use recovery codes
offline. If locked out, stop the engine and run the following command from an
interactive terminal with the same private data directory. Replace `alex` with
an enabled global administrator. This resets the password and removes that
account's second factor. Set up the authenticator again after signing in.

```sh
./bin/neosco-launcher recover --username alex
```

The default state location is `neosco-launcher/v1` inside the OS user
configuration directory. To use a different location, supply the same
`--data-dir` after each command or set `NEOSCO_DATA_DIR` in both terminals.
Use a dedicated owner-only directory. Set `NEOSCO_ADMIN_PORT` to choose a
preferred port in the management block on first run (default 20000 through
20015). The launcher tries other ports in that block if needed. Use the address
it prints.

### Console paths and live updates

The console uses path-based links so browser refresh and back/forward preserve
the current view: `/neosco-launcher/environments`,
`/neosco-launcher/environments/{key}`,
`/neosco-launcher/environments/{key}/databases` or `/sources`, and section paths
such as `/neosco-launcher/secops/{rules|pages|analytics|live|bans}` with an
optional `?scope=environment/application`. Remote linked-launcher context is
kept in `?launcher={key}`. Malformed `scope` or `launcher` values are treated
as invalid links: the console explains the problem and offers explicit choices
instead of silently widening the policy scope or switching to the local
launcher. The engine serves the console entry point for these paths and
returns 404 for unknown API and asset paths.

Signed-in console tabs subscribe to the authenticated SSE stream at
`GET /neosco-launcher/api/v1/events`. Successful mutations from any tab, CLI,
API client or linked launcher publish an invalidation event with an event ID;
reconnects replay recent events or request a full refresh when the cursor is
too old. The UI refreshes affected data automatically without a manual reload.
Read-only inspection and preview requests do not publish events. Streams close
cleanly before shutdown to keep engine restarts bounded.

Before creating a data directory, set `NEOSCO_PORT_START` (default 20000),
`NEOSCO_PORT_END` (inclusive, default 29999) and `NEOSCO_BLOCK_SIZE` (default
16) to customize reservations. Choose a range within 1024–65535 with at least
two complete blocks. The first block belongs to management. Each environment
gets a complete block and any incomplete tail stays reserved. Avoid overlap
with other listeners and the system's temporary ports. The settings persist.
Changing the variables on restart or upgrade leaves existing assignments intact.

## Run the desktop shell

The desktop shell is a Tauri 2 tray and webview application that discovers or
starts the bundled local Go engine, connects only through its loopback admin
listener and owner-only local credential, and shows the existing console in
its window. Build the engine and desktop shell:

```sh
make build
cargo build --manifest-path desktop/src-tauri/Cargo.toml
NEOSCO_DESKTOP_ENGINE=./bin/neosco-launcher \
  ./desktop/src-tauri/target/debug/neosco-launcher-desktop
```

Linux requires GTK 3, WebKitGTK 4.1 and their development packages; macOS uses
the system webview; Windows uses WebView2. A packaged desktop application looks
for the bundled `neosco-launcher` sidecar next to the desktop executable,
under `Resources`, or on `PATH`. Set `NEOSCO_DESKTOP_ENGINE` to override the
engine path, `NEOSCO_DESKTOP_DATA_DIR` to select a private data directory, and
`NEOSCO_DESKTOP_PUBLIC_PORT` to choose the preferred public port (default
`8080`, always loopback). If the preferred port is occupied, the engine selects
a fallback port for the session; the desktop status window shows the actual
address and the console Installation panel reports it as the public listener.

The shell reads `runtime.json` from the data directory. When a running engine
is present it connects using the local credential and never starts a second
engine. When no engine is running it starts the bundled engine in user mode
with no privilege escalation, captures engine stdout/stderr in
`logs/desktop-engine.log`, and persists the engine and shell logs under the
private data directory. If startup fails, the window shows the error, the log
paths and the recent engine log output, with a button to open the log folder.
Known configuration failures such as an out-of-range `NEOSCO_ADMIN_PORT` are
translated into an actionable message with the allowed range near the retry
action. The shell marks the engine it starts as desktop managed so the engine's
own update action refuses to overwrite the desktop package sidecar.

The shell compares the running engine's `/readyz` build identity with the
bundled engine's `version` output. For a mismatched user-mode engine it asks
the old engine to shut down gracefully without stop-all, waits for it to exit,
starts the matching bundled engine and lets startup reconciliation re-adopt
surviving applications. A service or package mismatch leaves the engine
running until an operator acts.

On macOS, replacing the app in Applications can leave the previous service
process running. Choose **Upgrade service** on the version screen or in
**Desktop Status and Service**, review both builds and approve the macOS
prompt. The service uses the engine in the installed app. The console and
public listener briefly go offline while the engine restarts and reconnects
to surviving applications. The desktop checks the new process and exact build
before reconnecting. It does not download another package.

For the Mac service installed by this app, **Restart service** uses the same
build. **Stop service** leaves applications running and the service installed.
**Start service** brings it back. If the console is unreachable, open
**Desktop Status and Service** and check the service before retrying. The
desktop cannot confirm that applications stopped while the engine is offline.
Other installations remain under their own service or package manager.

Closing the main window hides it to the tray when a native tray is available;
clicking the tray icon or its **Open Neosco Launcher** item, or activating the
app again on macOS, restores it. If no tray can be initialized, closing opens
the quit prompt. **Quit desktop only** leaves the console and applications
online. **Stop applications and quit** leaves an independently running
engine or service online. **Stop everything and quit** closes both listeners
and stops applications when this desktop owns the engine or its registered
Mac service. The Mac service stays installed. Reopen the app and choose
**Start service** to start it with administrator approval, or let it start at
the next boot. The app menu and tray menu also provide
**Desktop Status and Service**, **Open in Browser**, and **Quit…**.

First-run setup does not require a terminal: the desktop window displays the
setup code with copy and continue actions. Opening the console inside the
desktop uses a one-time local sign-in exchange. **Open in browser** is an
explicit action that creates a fresh 60-second one-time login URL through the
local credential and opens the system browser; the credential is never placed
in the browser address. External links open in the system browser and new
windows are denied inside the shell. Downloads save to the user's Downloads
folder using collision-safe names such as `report (1).csv`; errors are shown
in the status window and desktop log.

**Desktop Status and Service** explains the difference between user mode and
service mode and offers **Install as service** (plus the exact command for an
administrator terminal). Installation stops the desktop-owned user engine
without stopping applications, invokes the native service installer, waits for
the service engine to re-adopt survivors and then reconnects. Privilege
elevation is left to the operating system; the shell never silently escalates.
On macOS the app invokes `/usr/bin/osascript` with `with administrator
privileges`, so macOS shows its normal administrator authorization dialog. On
Linux, run the displayed command with `sudo` in a terminal. The macOS
LaunchDaemon runs the engine as the owner of the data directory so a desktop
user's existing data and `runtime.json` remain accessible.
Desktop updates are explicit only: on Windows and macOS, you can check for and
apply signed desktop updates from **Installation → Launcher updates**, **Desktop
Status and Service**, or directly from the service-stopped screen after
reviewing the version and SHA-256 checksum. The shell verifies updates with the
bundled engine's Ed25519 key, has no background self-update, and never
overwrites package-managed engine binaries. Run the desktop tests with:

```sh
cargo test --manifest-path desktop/src-tauri/Cargo.toml
```

## Clone or transfer an environment

As a global administrator open **Environments → Clone or transfer**. Choose
an existing environment for **Create clone** or **Export JSON**. To import a
file, select **JSON file** and review the proposed name and key.

Copies start stopped under a new key with fresh ports. Application aliases,
the default application, channel policy, readiness paths, arguments, overlap
and deep-link settings transfer. The file includes the names of assigned
secrets and release sources. Review arguments before sharing or running a
template. Never put credentials in arguments.

In **Applications**, configure the local executable or site directory, API
address, credentials, domains and dedicated ports for the new target.
Recheck database settings and choose packages explicitly. No data, release
history, grants, credentials or installed packages transfer.

## Serve a local site

1. As a global administrator, create an environment and open **Applications**.
2. Choose **New application**, enter a lowercase key and supply the absolute
   path to a trusted directory of public files with an `index.html`. Keep this
   directory separate from launcher state. Anyone on this machine can access
   the published files. All applications on this listener share a browser origin.
3. Select **Start** and **Open site**. Build assets for the displayed path
   `/<environment>/<application>/`. The generated `runtime-config.json` there
   contains `basePath` and the optional public `api` URL. For a relocatable
   bundle with relative assets, add `<!-- neosco-base -->` at the beginning
   of the HTML head, before any URL references. The launcher replaces this
   marker with a `<base>` element for the current route, including nested SPA
   visits and custom domains. Place the marker in the first 4096 bytes of
   `index.html` and keep that file within 2 MiB when opting in.
4. Save settings and review the pending reload. Choose **Reload** to switch.
   Files are served directly, so changes inside a running directory appear
   immediately. Use a different directory to prepare changes in isolation.

The application listener defaults to `127.0.0.1:8080`. Set `NEOSCO_PUBLIC_PORT`
to override it or use `0` for an available port. Keep the reserved range free
for launcher use. When the application
port is occupied the launcher requests a free loopback port for the session.
Check **Applications** for the current address.

### Public routes

Global administrators can edit **Environment route** or an application's
**Route** without changing its internal key. Changes take effect immediately.
Both hostname and path routes are optional additions to the loopback listener.
Arrange local name resolution or a proxy that preserves the original Host header.

The application hostname serves that application at the root. An environment
hostname selects its environment first, then the first path segment identifies
the application. The shared address uses both public aliases. If configured,
a default handles an unmatched path within the selected environment.
Unrecognized hosts return 404. No default is assigned automatically.

To give an application a separate loopback address, enter a **Dedicated port**
in **Route**. Choose 1024–65535 outside the reserved range. This additional listener
serves only that application at `/` and follows its active version and maintenance
state. The shared address remains available. If the port is occupied at restart,
the console reports it as unavailable. Free it and save the route again, or
clear the field to remove it. All application listeners use the same TLS mode.

### HTTPS for applications

Place a PEM certificate chain in `tls/chain.pem` and its owner-only private
key in `tls/private.key` inside the launcher data directory. Use a certificate
valid for the address you open. Set `NEOSCO_PUBLIC_TLS=on` and restart.
Optionally set `NEOSCO_REDIRECT_PORT` to a different port for HTTP redirects.

Invalid credentials at startup keep the application listener closed. Replace
both files to renew. The launcher checks every 30 seconds and keeps the last
valid pair if reload fails. Check expiry and reload status under **Applications**.
The management listener stays on its separate local address.

### Automatic certificates

Use `NEOSCO_PUBLIC_TLS=acme` for automatic certificates. Configure a public
route hostname, then list approved DNS names in `NEOSCO_ACME_HOSTS`, separated
by commas. Wildcards and IP addresses are rejected. Use a separate application
hostname for each dedicated port. Route the authority's TLS traffic on port
443 through to the shared listener without terminating TLS. The listener
still binds only to loopback.

The default authority is Let's Encrypt. Set `NEOSCO_ACME_DIRECTORY` to an
HTTPS ACME directory to choose another authority. Supply an optional contact
in `NEOSCO_ACME_EMAIL`. Review the chosen authority's terms and set
`NEOSCO_ACME_ACCEPT_TERMS=yes` only if you accept them.

The first connection for each listed hostname requests a certificate using
TLS-ALPN-01. Expect a delay or retry during issuance. The manager renews
certificates in use and stores account and certificate keys under the private
`acme` directory, separately for each authority. Protect it like the master
key. A failed request never enables plaintext. **Applications** shows the
earliest observed expiry and the number of names awaiting a handshake.
Use the hostname to connect. Direct IP access is unavailable in ACME mode.

## Inspect a database

Open **Applications → Databases**. A global administrator can create a
private SQLite database or connect an existing PostgreSQL, SQL Server, Oracle,
MySQL or MariaDB database. Use a dedicated, least-privileged account. For
Oracle, enter the service name. Network connections use certificate
verification by default. Only an explicit loopback IP permits the plaintext
option. A connection test runs before saving. Reenter the password when
changing the destination.

SQLite data lives under `databases/<environment>/<key>/data.db` inside the
data directory. Database profiles have no public route. A launcher state
bundle does not include application data. Environment transfers include
only the database key. Configure the new target before using a copy.

Environment administrators can test the connection, browse columns and run
one statement at a time. Queries default to read-only, 500 rows and 30 seconds.
Use **Enable writes for one statement** to commit a change. Cancellation
requests can race with a commit. Verify the outcome before retrying a write.
Use **Export CSV** or **Export JSON** for the displayed results. CSV protects
formula-like cells with a leading apostrophe. Treat exports as sensitive data.

### Back up a managed SQLite database

In **Databases**, select the database and choose **Create backup**.
Operators can create and inspect backups. Administrators can restore them.
For encryption, supply a unique passphrase of at least 16 characters and
keep it separately. Losing it makes the encrypted copy unusable.

Administrators can open **Backup schedule** to set an hourly interval and a
retention count. The first run is due one interval after saving. After
downtime, a single catch-up run covers any missed intervals. Only successful
runs prune scheduled copies. Disabling the schedule keeps existing copies.
When rotating a schedule passphrase, retain earlier passphrases and back up
launcher state after each change. Scheduled copies need the sealed key saved
in that state as well as the original passphrase.

Backups are stored in `backups` next to the database file. Keep the payload
and SHA-256 sidecar together with a matching launcher state backup. A backup
on the same disk cannot protect you from disk loss. Private staging files
contain plaintext while copying, encrypting or restoring data.

For restore, pause external writers and take a fresh backup. Choose the saved
version, type the exact environment and database key, and supply the original
passphrase for an encrypted copy. The launcher checks the digest and database
integrity before replacing data. Deployments and rollbacks never trigger this
operation. Manual copies remain until removed by an administrator offline.

## Run a local process

Select **Process** when adding an application. Use an absolute executable
path and one argument per line. Choose the check used for startup,
maintenance, health reporting and recovery. In **Recovery settings**, set the
startup readiness timeout to 1–120 seconds for slower applications. It
defaults to eight seconds.

- **HTTP response** requires a 2xx response at the configured path.
- **TCP connection** checks the assigned port accepts connections. The
  public route still forwards HTTP. A successful connection does not verify
  the response or the availability of dependencies.
- **Process only** checks a background worker's identity after a one-second
  startup interval. This mode never forwards public requests to the worker.
  A running process can still be stuck or unable to perform its work.

For HTTP applications, use a trusted foreground application that listens on `HOST` and `PORT`.
The launcher supplies `127.0.0.1` and an allocated port. The placeholder
`{port}` also works inside arguments. The route strips the application prefix
and forwards it as `X-Forwarded-Prefix`.

Run the launcher under a dedicated unprivileged account. A global administrator
can execute programs with that account's permissions. This is not a sandbox.
The default working directory is the executable's parent for local processes
and the installed release directory for packages. Set **Working directory**
to override it. **Data directory** supplies an optional path for persistent
application files. Both must already exist outside launcher storage. Portable
templates omit these host-specific paths.

Each line is one argument. Substitution preserves spaces and does not run a
shell. Use `{environment}` and `{app}` for keys, `{port}` for the assigned port,
`{data}` for the data directory and `{basePath}` for the shared public path
including both aliases and a trailing slash. Changing either alias marks
processes using that path pending. A packaged process must keep an argument
starting with `{release}/`. Editing settings leaves the current package
running until an operator reviews and applies the deployment.

Keep credentials out of arguments and application output. Operators can read the last 64 KiB of
combined stdout and stderr. By default the launcher rotates the active
log at 50 MiB and keeps five compressed archives.

Open **View logs → Log rotation** as a global administrator to change the
file size (1–1024 MiB), archive count (1–50) or compression. Settings apply
to the next process start. On rotation the launcher retains the newest
archives across both formats and removes excess files for that log. Each
parallel instance has a separate log. Existing archives keep their format.

Use **Start** to run a process. A normal launcher restart leaves it running.
The launcher checks process identity before proxying or stopping. If both
the running version and its replacement can safely overlap, select **Safe to
run two instances at once** before starting. Use **Reload** for pending changes.
The launcher checks the candidate on a spare port before switching and lets
old requests drain for the configured interval (three seconds by default). A failed candidate keeps the old
route. For other applications use **Stop** and **Start**, which interrupts traffic.
Windows uses a named Job Object for new processes. Children started before
the launcher attaches the job can escape group cleanup. Use foreground
processes and avoid spawning workers until initialization has completed.

### Assign a process secret

Use **Secrets** on a process to grant a single-line environment variable.
Only global administrators can change these values. An empty replacement
keeps the existing value. Choose **Revoke secret** to remove the grant.
Reload or stop and start the process to apply changes. A running process retains its
previous environment until it exits. Literal values are redacted from captured
output. Avoid logging credentials, including encoded or transformed values.

### Delegate a shared secret

A global administrator can add a variable in **Shared secrets** and select
environments. In **Applications**, an administrator for a selected environment
opens **Shared grants** on each intended process and grants the variable.
Existing process-specific variables cannot be overwritten through delegation.

Review the consumer list before replacing or deleting a value. Removing an
environment revokes every grant there. Adding it back requires granting each
process access again. Reload or restart affected processes to apply the change.
Revoke compromised credentials at the issuing service as well.

### Pass a credential file

Select **Pass a protected file path in this variable** for a process secret
or shared secret. The variable then contains an absolute path. Each instance
gets a separate plaintext file under the private data directory with no added
newline. Restrict access to the launcher account, including the directory ACL
on Windows. Programs running under the same account share this trust boundary.

Files survive a launcher restart with the process. The launcher removes them
on observed exit, stop or retirement. If both programs exit unexpectedly,
files can remain until that port is reused. Exclude `process-files` from backups.

## Browse releases

In an environment, open **Applications → Release sources**. Administrators can
add an Artifact Keeper base URL and read token, or exchange a username and
password for an access token. Reconnect when a token expires. Only the encrypted
token persists. Use a different source key for a new URL.

**Browse releases** lists readable catalogs. Choose a channel to inspect versions,
platforms and checksums. Browsing leaves running applications unchanged.
Enable **Stable releases only** in environment settings to require stable
releases from the main branch for future deploys and rollbacks. Other channels
remain visible for inspection. Repositories need a [channel catalog](docs/DEPLOYMENTS.md#release-index-contract).

For a trusted standalone site, choose **Review deployment**, check the exact
commit and SHA-256, then select a new or existing static site. **Deploy site**
publishes the selected version after verification. This binds the target to
the selected source, repository, component, variant and channel. Use a separate
target for a different channel. On the first deployment you may require matching
releases in additional repositories. Every required copy must remain readable
and match the approved release, including its checksum. Global administrators approve new
versions. Assigned operators and administrators can use **Deployment history**
to redeploy the current release or roll back to a retained approval when
the installed configuration and grants are unchanged. **Start** reuses the
installed files without a download. A rollback rechecks access and
downloads the approved bytes again. It never restores a database.

### Deploy a process package

Create a stopped **Process** first. Choose a trusted local runtime such
as an absolute path to Node.js. Give it a package entry point as a separate
argument, for example `{release}/server.js`. Choose its health check and assign
the database connection or other secrets it needs. The runtime executes
package code as the launcher user. Only install releases from trusted publishers.

In **Review deployment**, select that process. For a database-dependent
release, confirm the connection and enter the current schema version. The
launcher compares your answer with the publisher's supported range. It does
not connect to the database or perform migrations. The application itself
may change data. Check your backup before proceeding.

A process archive can include an optional `neosco-application.json` (up to
64 KiB) at its root. For example, a standalone application can propose the following settings.

```json
{
  "schemaVersion": 1,
  "path": "/usr/bin/node",
  "args": ["{release}/server.js", "--port", "{port}"],
  "workingDir": "",
  "probe": "http",
  "health": "/ready",
  "port": "{port}",
  "compatibility": {"standalone": true, "parallel": true},
  "requiredVariables": ["APP_REGION"]
}
```

Choose **Inspect package defaults** as a global administrator. Inspection
verifies and removes a temporary download without installing or starting it.
Compare the proposed settings with the current ones and select only the fields
you want to replace. Deployment verifies the pinned package again. Unchecked
fields keep their current values. Rollback uses the saved launch settings.

Use absolute local paths for a proposed executable or working directory.
An empty working directory uses the release root. Keep the launcher-assigned
port via `PORT` or `{port}`. Any declared compatibility must match the index,
including the inclusive data schema range for a database-backed process.
Provide required variables through process settings or explicit secret grants.
The file cannot assign permissions or change the connection.

Overlapping instances require permission in the process settings and both
releases. Otherwise the launcher requires explicit downtime approval. A failed
maintenance swap attempts to restart the previous version with current secrets.
If recovery fails the route stays in maintenance. Use **Start** for an unchanged installation or
**Apply changes** to verify a managed package with edited settings.

## Development checks

```sh
CHROMIUM_PATH=/usr/bin/chromium make check
```

Adjust the browser path for your system. Browser integration tests require
OpenSSL and tar to create a disposable HTTPS source and package. The check builds the production UI,
embeds it in the binary, runs Go tests and race checks, verifies formatting,
types and lint, and exercises setup and restart in Chromium with external
requests blocked. Use the [handover](docs/HANDOVER.md) for individual commands
and current limitations.

## Start here

| If you want to understand… | Read |
|---|---|
| The engine, UI, state and trust boundaries | [Architecture](docs/ARCHITECTURE.md) |
| How an operator configures, deploys and rolls back an application | [Deployments](docs/DEPLOYMENTS.md) |
| Who can do what, and how day-to-day operations work | [Operations](docs/OPERATIONS.md) |
| Traffic protection, WAF policy and incident review | [SecOps](docs/SECOPS.md) |
| Build order and acceptance tests | [Roadmap](docs/ROADMAP.md) |
| Current state and the next engineering task | [Handover](docs/HANDOVER.md) |

The design documents describe the intended product. Published release tags
from the previous implementation belong to the `archive` branch.

## Back up and restore launcher state

Stop the engine first. The commands prompt in your terminal. Choose a unique
passphrase of at least 16 characters and keep it separately from the bundle.

```sh
./bin/neosco-launcher backup --file launcher.age
./bin/neosco-launcher restore --file launcher.age --data-dir ./restored
./bin/neosco-launcher serve --data-dir ./restored
```

Use a new restore directory with an existing parent. Check sign-in, permissions
and configuration before switching directories. Restored applications start stopped. Previously stopped environments and
environments with an **Always** process stay paused. After review, start
the environment, then start the applications you want. Their original
startup policies apply on later engine starts. Keep the original intact.
The bundle includes launcher state and its local key. External key users must
provide the original key file separately. Back up application files, databases
and logs independently.

For an offline SQLite snapshot without the master key, stop the engine and
choose a new file on a private filesystem that supports hard links.

```sh
./bin/neosco-launcher backup --raw --file launcher-state.db
```

The raw database exposes configuration, accounts and audit history. Stored
secrets remain encrypted. Keep the matching master key separately before
rotating it. The snapshot alone cannot unlock those records. Use the
passphrase bundle above for the restore command. Neither backup overwrites
an existing file.

### Back up a network database

Use the same manual or scheduled workflow with a compatible vendor client
installed on the launcher host. Open **Backup schedule** to check for missing
tools. An absolute executable path in the engine environment overrides PATH.

| Engine | Backup override | Restore override |
|---|---|---|
| PostgreSQL | `NEOSCO_PG_DUMP` | `NEOSCO_PG_RESTORE` |
| MySQL | `NEOSCO_MYSQLDUMP` | `NEOSCO_MYSQL` |
| MariaDB | `NEOSCO_MARIADB_DUMP` | `NEOSCO_MARIADB` |
| SQL Server | `NEOSCO_MSSQL_SCRIPTER` | `NEOSCO_SQLCMD` |
| Oracle | `NEOSCO_EXP` | `NEOSCO_IMP` |

These are logical copies of one application database. Use compatible client
and server versions, a dedicated account, and trusted server certificates.
PostgreSQL uses system roots with a compatible libpq. For MySQL and MariaDB,
use transactional tables and pause schema changes. Back up accounts, grants,
events, stored routines and server configuration separately.

SQL Server backups stream a schema-and-data T-SQL script from
`mssql-scripter`; restores replay it into the selected database with
`sqlcmd`. Put both tools on `PATH` or set the override variables to absolute
paths. Credentials are passed through child-only environments
(`MSSQL_SCRIPTER_CONNECTION_STRING` and `SQLCMDPASSWORD`), not command
arguments. TLS uses `Encrypt=true` and `-N m` with certificate validation;
the loopback plaintext option selects `Encrypt=false` and `-N o`. `sqlcmd`
must support the `-N m`/`-N o` mode form, such as ODBC `sqlcmd` 18 or
`go-sqlcmd`. Scripted objects and data are limited by the account permissions
and by supported object types; review the generated backup with a restore
drill.

Oracle backups use the client-side `exp` utility with a private parameter
file and `imp` for restore. The connected account's schema is exported
(`owner`, `fromuser` and `touser`). The launcher writes a temporary
`tnsnames.ora` selecting TCPS with server DN matching outside loopback and
TCP for the explicit loopback plaintext option, plus a private `sqlnet.ora`.
Configure the Oracle Net trust store or wallet for the server CA on the
launcher host. `exp` and `imp` must come from a compatible Oracle client
release and be on `PATH` or pointed to by the override variables. Oracle Data
Pump (`expdp`/`impdp`) writes only server-side directory files and is not used
for launcher-local snapshots. Recent Oracle releases may omit legacy
`exp`/`imp`; in that case supply compatible client tools or an operator
wrapper through the overrides.

Restore requires the original engine, host, port and database name.
New Oracle backups also check the schema owner. For older Oracle snapshots
that recorded only the service, verify the original owner manually before
restoring. Rotating a password does not change the restore destination. Stop
writers and have the database administrator provide a clean, empty target at
that address. The launcher checks for existing user objects before starting
the import. PostgreSQL restores in a transaction. MySQL, MariaDB, SQL Server
and Oracle imports may leave partial results on failure. Inspect and prepare
a fresh empty target before retrying. Test a recovery plan before relying on
any backup.

### Route incidents to email, a Telegram bot or a webhook

Sign in as a global administrator and open **Alerts → Add destination**.
Select a channel and choose the environment and severity. The all-environments
option includes launcher disk and certificate alerts. Telegram takes a bot
token and numeric chat ID. Slack, Discord and Teams take HTTPS webhook URLs.
Credentials and destinations are write-only. Use **Replace** to change them.
Saving a destination does not contact the provider. **Send test** queues a
real message. Review the last attempt in the destination list.

For email, choose **Email (SMTP)** and enter the submission host, username,
password, sender and one recipient. Enter addresses without display names.
Choose **Require STARTTLS** (default port 587) or **TLS from connect**
(default port 465). The launcher checks the server certificate against the
system trust store and requires AUTH PLAIN inside TLS. Use a dedicated
submission account. A successful attempt records SMTP acceptance. Check the
recipient inbox separately for final delivery.

Signed HTTPS webhooks take a random signing secret of at least 32 characters.
Verify the lowercase hexadecimal HMAC-SHA256 in `X-Neosco-Signature` after
the `sha256=` prefix. Sign the ASCII `X-Neosco-Timestamp` value in Unix
seconds, one period, then the exact JSON bytes. Reject stale timestamps and
deduplicate by incident number and event where appropriate.

Active incidents trigger hourly reminders. An operator can silence reminders
for one hour or acknowledge the incident until recovery. Neither action stops
a recovery notice. Outbound messages include the incident number, severity,
event, environment and application keys and a fixed reason. Use destination
scopes that match the recipients' access.

### Preview a public traffic policy

Open **SecOps → Security rules** as an administrator. Choose a scope and
find a setting by category or search. Check only the settings to override.
All categories contribute to the draft. Enter a sample peer, method and path.
Use **Simulate request** to see each stage with synthetic request data. **Preview rules**
shows the admission decision at that scope and the routes in scope. Check
child overrides separately. The preview does not send a request or consume
rate limits. **Apply policy** saves the overrides. Uncheck a setting and
apply again to resume inheritance. Local administration uses a separate
listener and remains reachable.

- Configure trusted proxy addresses globally. The launcher walks
  `X-Forwarded-For` from the trusted peer toward the first untrusted hop.
  Configure the edge to set or append the actual client address.
- Address lists take IPs or canonical network prefixes. A denial wins over
  an allow entry. Empty allow and method lists impose no restriction.
- A path rule sees the application-relative path after routing. Use one
  `prefix:`, `glob:` or `regex:` denial per line. Glob stars stop at slashes.
- Each client address shares one per-minute allowance across routes that
  inherited the same limit. A child override starts its own allowance.
  Zero disables the limit. A positive body limit rejects unknown lengths
  with HTTP 411. The default request URL limit is 8,192 bytes.

### Review a WAF detection

The WAF starts in **Detect** mode. Open **SecOps → Overview**. Select a
group in **Needs review** to see the matching events in **Live traffic**.
Check the application, path, rule IDs and scores. Detected requests were
allowed through. Administrators can choose **Test request** to copy the
method and path into the application simulator. Use synthetic values for
other inputs.

**Acknowledge** removes matching events from review, including future
matches for that rule and path in the same application. Enforcement stays
unchanged. Use **Saved acknowledgments** to reverse that decision. For a
false positive, **Exclude rule on path** stages a change in **WAF**. Preview
the scope before applying it. See the [operator workflow](docs/SECOPS.md#operator-workflow)
for retention limits, permission boundaries and rollback.

New installations use the [OWASP Core Rule Set](https://coreruleset.org/)
through Coraza in **Detect** mode at paranoia level 1 and threshold 5.
Existing installations keep their previous profile. To try the managed
rules, open **SecOps → WAF**, select one application, enable **Override rule
set** and choose **OWASP CRS**. Verify the mode is **Detect** before saving.
Search rules by ID or description and preview representative requests.
[Review the rollout and exclusion guidance](docs/SECOPS.md#managed-waf-rules)
before enabling enforcement.

Both profiles support up to 64 custom regular expressions per effective
policy. Each line uses `name:score:expression` with a unique lowercase key,
a score of 1–100 and a Go regular expression. Managed rule IDs use the
reserved `crs-` prefix.

The launcher inspects requests only. Body inspection defaults to the first
128 KiB of supported payloads. Binary data, multipart bodies and upgraded
connections have limited or no coverage. Keep application authentication
and validation in place.

### Respond to repeated WAF blocks

Automatic bans are disabled by default. For one application, set **WAF
mode** to Block and set **Automatic ban threshold** to the number of blocked
requests from one address in a calendar minute that should trigger a ban.
Check client address resolution first. A shared proxy address can represent
many users. Detect mode never triggers a ban.

Bans start at five minutes by default. Each repeat within 24 hours of expiry
doubles the duration up to level seven or one day, whichever comes first.
Bans persist across engine restarts. Changing the policy leaves active bans
in place. Use **SecOps → Blocklist** to remove one early and reset its level.

### Limit requests and configure browser access

Each public listener accepts up to 512 connections and gives clients five
seconds to send headers. **SecOps** can lower the header limit, bound active
requests per application and set a body read deadline. The default body
deadline is two minutes. Increase it for applications with large uploads.
These limits do not set a deadline for sending a streaming response.

Enable **Browser protection headers** to prevent framing and omit referrers.
Enable **Manage CORS** to take over browser access decisions from the app.
Enter exact origins such as `https://portal.example.test` without a path.
The launcher handles preflight checks locally. The method list defaults to
GET, HEAD and POST for preflight. Supported request headers are Accept,
Content-Type and Authorization. Credentialed browser requests are not
enabled. Keep application authentication and CSRF checks in place.

### Schedule downtime

Open an environment and choose **Schedule downtime**. Enter the start and
end in the displayed local time zone. Select the entire environment or
individual applications. Environment windows also cover apps added during
the window. The launcher stores absolute instants and checks the start on
each request, including for stopped applications.

At the scheduled end, each healthy application reopens unless another
hold still applies. An unavailable application stays in maintenance and
is checked again every five seconds. Administrators can use **Override
readiness** to remove just that hold. This action is audited and never starts
an application. Manual holds remain independent.

Administrators can configure **Scheduled maintenance exceptions** in SecOps
for approved addresses. Verify the trusted proxy settings first. These
exceptions do not bypass a manual hold, public access controls or application
authentication.

### Choose a runtime

Global administrators can open **Installation → Installed runtimes** to
rescan the launcher host. The inventory checks absolute PATH entries,
JAVA_HOME and common Java and Node.js locations. Set `NEOSCO_RUNTIME_DIRS`
to additional installation roots or executable directories, separated by
the operating system's path-list separator. Discovery reads local metadata
without executing discovered programs. Version labels are advisory.

When configuring an HTTP process, select an installed runtime to fill the
executable field or enter an absolute path directly. A packaged process has
a **Runtime** action for staging an executable change. Deploy the package
explicitly to apply it. A rollback uses the earlier deployment's executable.
Keep versions referenced by retained releases on disk.

### Install a private runtime

In **Installation → Installed runtimes**, choose **Check for update** beside a
known version. The launcher looks for a newer release in the same major
version and points to a matching installation if one is already available.
For Java 17, 21 and 25, choose Eclipse Temurin JRE or Amazon Corretto JDK.
Corretto supports Windows x64 and Linux and macOS on x64 and ARM64.
These builds have different contents. Keep a JDK if your application uses
development tools. For a new installation, choose **Install a runtime** and
enter a Java major version or an exact Node.js version. Inspect the
distribution first. Review the HTTPS source and SHA-256, then choose
**Approve and install**. Inspection contacts the publisher. Installation
checks the publisher metadata again and rejects a changed digest.

The launcher stages an archive under its data directory, verifies the entire
download and installs it in `runtimes/<sha256>`. Existing installations stay
in place. No system package or active process changes. Select the new runtime
in the process settings and apply it explicitly. The Node.js installation
provides the runtime without a package manager.

### Error pages

Open **SecOps → Error pages**. Choose a scope and HTTP status, edit the
template, then preview and save. The application overrides its environment,
which overrides the global page. **Restore inheritance** clears the draft and
turns interception off. Save to apply the reset.

Use `{{status}}`, `{{title}}` and `{{message}}` with the tags `h1`, `h2`, `p`,
`strong`, `em` and `br` without attributes. Templates are limited to 8 KiB.
The 503 title changes during maintenance. No request data or upstream error
details appear in the placeholders.

Only an application can opt into replacing an upstream HTML error for a
specific status. This discards the original body and headers except for
Retry-After. Leave it off when the application handles its own errors.
API responses in JSON and XML keep their structured content.

### Pair a private Telegram chat

An existing Telegram destination can also receive incident commands. Polling
is off by default. As a global administrator, open **Alerts → Telegram
commands**, choose a dedicated bot destination and enable polling. Keep a
single receiver for that bot. A conflict stops polling until you resolve it
and restart the receiver. See the [Telegram Bot API](https://core.telegram.org/bots/api#getupdates)
for the polling and webhook constraints.

Once connected, sign in to your own launcher account and choose **Create
pairing code**. Send the displayed command privately to the displayed bot
within five minutes. Never share the code. The receiver ignores group chats
and forwarded messages. Each command is limited by the account's current
operator or administrator permissions and by the destination scope and
severity.

- `/status` shows up to ten open incidents.
- `/ack 42` acknowledges incident 42.
- `/silence 42` silences its reminders for an hour.

Use **Unlink my account** to revoke the pairing. Replacing the selected
destination, disabling or restarting polling, or restoring a recovery bundle
clears all pairings. After a normal launcher restart, polling resumes at the
saved position. A reply can be lost after an action succeeds. Check incident
state in the console before retrying.

For webhook delivery, set `NEOSCO_TELEGRAM_WEBHOOK_PORT` to an unused port
outside the reserved range and `NEOSCO_TELEGRAM_WEBHOOK_SECRET_FILE` to a private file
containing a random Telegram webhook secret. Restart the launcher. This replaces
polling with a separate loopback listener. Forward only `POST /telegram` to this
listener through your HTTPS reverse proxy. Register the public URL using
[setWebhook](https://core.telegram.org/bots/api#setwebhook), with the matching
`secret_token`, `max_connections` set to 1 for ordered delivery and
`allowed_updates` set to messages. Enable the receiver in Alerts. Changing
the local mode does not register or delete a provider webhook. Remove the
provider webhook before returning to polling.

Set `NEOSCO_TELEGRAM_DASHBOARD_URL` to an HTTPS dashboard link without
credentials, query or fragment to append it to authorized `/status` replies.
The dashboard must enforce its own access controls.

### Diagnose an installation

As a global administrator, open **Installation → Diagnostics** and select
**Run local checks**. This checks SQLite integrity, directory access, disk
space, local listeners, certificate status and backup tool discovery. Alert
results use the latest delivery and polling state. No test alert is sent.

Choose **Test connection** beside a saved release source or database for a
separate read-only check using its stored credential. A source passes when
the launcher reads at least one valid catalog. A successful database check
confirms a read-only connection, without running a backup or restore.

### Metrics and probes

Open **Metrics** to see current request counts, in-flight requests, response
classes and mean elapsed time per authorized application. Counts start with
the launcher process and include traffic rejected by application policies.
Only resolved application routes are counted. Maintenance and process
identity appear separately from readiness. Global administrators also see
launcher uptime, Go heap size and goroutine count.

For proxied applications, **Upstream reuse** shows the percentage of
connection acquisitions that used an existing connection. **First byte**
shows mean time from dispatch to the first upstream response byte, including
connection setup and any interim response. Open streams contribute immediately.
A dash indicates no samples. Static responses, readiness probes and requests
handled entirely by the launcher contribute no upstream samples.

Prometheus and OpenTelemetry expose four cumulative counters with the
`neosco_application_` prefix. Compute reuse from `upstream_connections_reused_total`
divided by the sum of that counter and `upstream_connections_new_total`.
For mean first-byte time, divide `upstream_first_byte_seconds_total` by
`upstream_first_bytes_total`. Use rates over the same interval for a recent
window. A transport retry can acquire another connection for the same request.

Prometheus scraping starts disabled. As a global administrator, supply a
dedicated random token of 32 to 128 URL-safe letters, digits, underscores or
hyphens. Configure the scraper to use bearer authentication with that token
and the local admin listener's `/neosco-launcher/metrics` path. This credential
reads metrics across all environments. Rotating or disabling it revokes the
previous token. The launcher stores only its digest. A recovery bundle restore
disables scraping.

On the same listener, `GET /neosco-launcher/livez` returns 204 while the
server is responsive. `GET /neosco-launcher/readyz` also checks launcher
state access. Neither probe reports application readiness.

### Optional OpenTelemetry export

A global administrator can open **Metrics → OpenTelemetry** and enter an
HTTPS collector base URL and an optional token or credential. Choose **Bearer
token** for an `Authorization: Bearer` header, or **Basic credential** for an
`Authorization: Basic` header; a Base64 `email:token` value is sent as-is and a
plain `user:password` value is Base64-encoded. The launcher encrypts the saved settings.
Only the host and authentication method are shown after saving. The launcher adds `/v1/metrics`, `/v1/traces` and `/v1/logs` and
uses [OTLP/HTTP binary protobuf](https://opentelemetry.io/docs/specs/otlp/#otlphttp).
Use a collector that accepts all three signals, such as an OTLP/HTTP endpoint
that returns any 2xx response. A change takes effect without restarting
the launcher. **Test saved collector** sends one sample metric. It leaves
queued events and the last scheduled result intact. **Pause export** keeps
the encrypted settings for **Resume export**. **Disable export and erase
settings** removes them. Pausing, replacing or removing a collector cancels
delivery and discards queued events. Running applications retain the settings
they received at startup. Recovery restores leave export disabled.

The request percentage controls successful HTTP and health check spans.
Failures and lifecycle events bypass sampling. Choose **Errors** to export
only failure logs or **Info and errors** for logs about all recorded spans.
Logs contain operation names and selected attributes. Application output,
SQL, request URLs and credentials are excluded. Environment and application
keys leave the installation when you enable export.

Check **Collect launcher browser RUM** (enabled by default for a new collector)
to send launcher console page views, web vitals (TTFB, DOM content loaded, LCP,
CLS, FID and long tasks), JavaScript error categories, and failed or slow
launcher API request timings through this launcher to the same collector. The
browser posts bounded events to authenticated `GET/POST /api/v1/rum`; collector
credentials stay server-side. RUM data uses the `neosco-launcher-browser`
service resource and never includes form values, request bodies, headers, query
values, error messages or credentials.

While export is enabled the proxy starts new traces by default and strips
baggage and trace state. Enable incoming trace ID trust only behind a gateway
that controls the incoming headers. The previous batch result, sanitized
failure reason and queue overflow count appear on the Metrics page. Check
collector connectivity, URL path and signal support if the result is failed.
Delivery is best effort.

### Limit requests to a path

In **SecOps → Security rules**, enable **Path rate limits**. Enter one
request count and application-relative path per line. For example, the
following limits allow ten requests a minute to the sign-in area and three
a minute to its recovery area.

```text
10 /login
3 /login/reset
```

The longest matching path applies. A rule includes descendants on a path
segment boundary, so `/login` leaves `/login-help` alone. Each application
counts addresses separately. The overall requests-per-minute policy still
applies, including when shared across an environment. Preview a sample path
before applying a change. An explicit empty list disables inherited path
limits. Counters reset on minute boundaries and on engine restart.

### Restrict paths and countries

In **SecOps → Security rules**, enter one rule per line under **Allowed
paths** or **Denied paths**. Prefix, glob and regular expression rules accept
an optional uppercase method, for example `GET prefix:/reports/` or
`POST regex:^/submit$`. An empty allow list permits any path. With a nonempty
list, each request must match an entry, including its method when specified.
Denials take precedence. Preview with the method, path and peer address.

Country filtering is optional and local. On startup with no cached data, and
every 24 hours afterward, the launcher automatically downloads the public
IPv4 and IPv6 country block archives from
[IPDeny.com](https://www.ipdeny.com/) and atomically caches them as
`geoip.csv` in the private data directory. The console shows the loaded network
count, last update time and source attribution. A global administrator can
trigger an immediate download with **Refresh country data** in SecOps. Failed
downloads keep the previous snapshot active and report the error; country
checks are skipped only while no valid snapshot exists. The archive download
is bounded and validated; no client address is sent anywhere for lookups or
updates.

To use an internal mirror or disable automatic downloads, set
`NEOSCO_COUNTRY_DATA_URLS` to comma- or space-separated HTTPS `.tar.gz` archive
URLs, or to `off`. With downloads disabled you may supply your own unquoted
`geoip.csv` in the private data directory. The optional header and sample below
use documentation networks and illustrative assignments.

```csv
network,country
192.0.2.0/24,CA
2001:db8::/32,DE
```

Use canonical CIDRs and uppercase two-letter country codes. More specific
networks win. Limit the file to 64 MiB and one million unique networks.
Choose allowed or denied countries per policy. With data loaded, an allow
list rejects unmapped addresses. Denials take priority. Configure trusted
proxies before relying on geographic decisions.

### Order the public traffic checks

In **SecOps → Security rules**, select **Evaluation order** and move checks
up or down. Every order contains address, method, path, country, rate and WAF
exactly once. The first rejection decides the response. Earlier stages can
consume quota or record a WAF match before a later rejection. Preview uses
the same order without consuming quota or adding bans.

Proxy resolution, invalid-policy handling, size limits and the in-flight
limit stay fixed. A global administrator may set **Global address exceptions**
for explicitly trusted addresses. Those addresses bypass temporary bans and
all six editable checks on every application. Review proxy trust before
adding an exception. Never exempt a shared proxy address. Exceptions leave
CORS, maintenance, application authentication and local console security in
place. Other clients encounter the active blocklist before the editable
stages.

### Review traffic decisions

**SecOps → Analytics** charts the current minute and fourteen preceding
minutes from the most recent 2,000 launcher decisions. Select an environment
to narrow the chart and application table. Expand **Minute counts** for the
same data in a table. Detected requests reached the application admission
stage without a security rejection. An application can still return an
error or be in maintenance.

Viewers receive aggregate counts. Blocking reasons and matched WAF rule
names cover only environments where you are an operator or administrator.
A single request can match several rules. The window clears on restart.

### Process recovery

A global administrator can open **Recovery settings** on a process and
enable restarts after a confirmed exit, repeated health failures, or both.
Both options start off. Health recovery stops the verified process before
starting its replacement and can interrupt requests. Enable exit recovery
as well to retry a replacement that fails to start.

The supervisor checks every five seconds. The default delay starts at ten
seconds and doubles after each attempt up to five minutes. After three
attempts by default, another qualifying failure shows **Crash loop** and
opens a critical incident. Check the logs and fix the cause before saving
the policy to reset attempts. Five minutes of successful checks also reset
the count.

Recovery uses the active version and port. It skips stopped applications,
maintenance, pending configuration or credential changes, unresolved process
cleanup and uncertain identities. The executable and installed files must
remain available locally. It never downloads a release.

### Startup behavior

In **Recovery settings**, choose a process startup behavior. **Restore
previous state** is the default: a process that was running is adopted when
its verified child survived, or started again when the child exited while the
launcher was down. **Always start** starts the process on every launcher or
host-service start even when it was stopped before. **Manual** never starts a
process automatically. Surviving verified processes are always adopted without
creating duplicates. Automatic startup is skipped for a paused environment,
maintenance holds, pending configuration or credential changes, pending stops
and uncertain process identities. Static applications retain their serving
state across launcher restarts. Startup policies apply to processes.

### Host service and stop-all

Install the single `neosco-launcher` background service so it starts at boot
and re-adopts managed applications after restarts and launcher upgrades. Use
an administrator or root terminal:

```sh
sudo ./bin/neosco-launcher service install --data-dir /var/lib/neosco-launcher
./bin/neosco-launcher service status
sudo ./bin/neosco-launcher service stop --stop-all --data-dir /var/lib/neosco-launcher
sudo ./bin/neosco-launcher service start
sudo ./bin/neosco-launcher service uninstall
```

For `--stop-all`, pass the same data directory used at installation so the
command reaches the intended local launcher. An ordinary service stop leaves
the managed applications running.

Linux installs a systemd unit at `/etc/systemd/system/neosco-launcher.service`
with `NEOSCO_SERVICE_MANAGER=systemd` and `KillMode=process`; macOS installs
a LaunchDaemon plist at `/Library/LaunchDaemons/com.neosco.launcher.plist`
with `AbandonProcessGroup=true` and, when the data directory is owned by a
non-root user, `UserName` set to that owner; Windows creates the `neosco-launcher` service
through the Service Control Manager and runs `service run`. One service
manages every application; the launcher never registers per-application OS
services. `service uninstall` removes only the service registration and
preserves the data directory and its state. The service unit also sets the
manager expected by the launcher update helper for service-managed restart and
rollback.

A normal launcher exit or service stop leaves managed applications running.
The explicit **Stop all applications** action in **Installation → Host
service**, `POST /api/v1/stop-all`, and `neosco-launcher stop-all --data-dir
DIR` stop every managed application while leaving the launcher itself active.
`service stop --stop-all` invokes the same local-credential operation before
stopping the service. The local-credential route is `POST
/api/v1/service/stop-all`. The Installation panel also reports whether the
engine is in user mode or under systemd, launchd or the Windows service
manager, explains the mode difference, and summarizes process startup
policies. User mode and service mode expose the same application management
capabilities.

### Resident memory alerts

In **Recovery settings**, enable **Monitor resident memory** and choose a
threshold in MiB and a duration from 10 seconds to one hour. The launcher
samples the verified main process every five seconds. A missing sample, a
reading at or below the threshold, or a gap longer than 15 seconds restarts
the observation period. Child processes are excluded.

The default action opens a critical incident. Select **Restart on sustained
high memory** to also use the recovery delay and attempt limit. The
launcher rechecks memory before stopping a process. This is a sampled
watchdog and cannot enforce a hard allocation limit.

### Graceful stop on Linux and macOS

In **Recovery settings** select SIGTERM (default) or SIGINT and set a
timeout of 1–120 seconds (default 3). Changes take effect on the next stop,
including replacement and recovery. The launcher signals the verified
process group, then forces termination if its verified leader is still
running at the deadline. If descendants outlive a missing leader, inspect
the group before retrying. Protected files remain until exit is confirmed.
Windows stops the verified Job Object directly and has no Unix signal setting.

An explicit stop pauses routing and automatic recovery before the first
signal. If the launcher restarts during that operation, it finalizes a
confirmed exit. Otherwise the application shows **Stop pending**. Inspect
the process on the host and use **Retry stop** to finish. The launcher
will refuse to signal a process whose identity it cannot verify.

### Restart the current process

An operator can select **Restart** to run the same installed version again.
Parallel-capable processes keep the previous instance until the replacement
passes its checks. Otherwise confirm the interruption before stopping the
old instance. A failed serial restart leaves the application stopped under
maintenance. An existing hold stays in effect after a successful restart.

Restart is unavailable with pending settings or credential changes. Review
and apply those changes separately. Restart never fetches a package or
changes the release history.

### Stop and restore an environment

Operators can use **Stop environment** to close public routes before
stopping applications. Confirm the interruption first. The launcher
remembers each running configuration across restarts. Individually
stopped applications stay stopped. Use **Keep stopped** to remove another
application from the list to resume.

**Start environment** restores those saved configurations using installed
files. It preserves manual maintenance holds and leaves pending edits
unapplied. The launcher reports the outcome for each application. If a
credential changed, review and start or deploy that application separately.
**Retry environment start** retries outstanding starts without replacing
healthy processes. **Restart environment** combines stop and start and
requires confirmation. None of these actions download a release.

### Read application status

**Desired** shows whether the application should run when its environment
is active. **Observed** shows its current state. An application waiting for
the environment to start can show **Desired running · Observed stopped**.

A live process with a failed probe shows **Checking readiness** until it
reaches the configured number of consecutive scheduled failures. Refreshing
the console does not increase that count. Startup, switching traffic and
leaving maintenance still require an immediate successful check.

### Control audit retention

As a global administrator, open **Audit log → Audit retention**. Set the
window from 1 to 3,650 days. The default removes events older than 90 days.
Choose **Keep all events** to disable automatic removal. **Export to a
private JSONL archive, then remove** writes expired events before deleting
them. **Remove expired events** deletes them directly. Saving archive or prune
mode requires confirmation.

The launcher checks at startup and once per minute. It processes expired
events in batches of 1,000 and records each `audit.prune` result with the
batch count, window and archive name. Records are never removed before the
configured window. Archived JSONL files stay in the private
`audit-archives` directory inside the data directory and are not included in
a state recovery bundle. Copy them separately if needed. Failures keep the
original events and open a critical incident until a later run succeeds.
Restoring a state bundle resets automatic removal to **Keep all events** while
keeping the saved window. Each event includes an outcome of **success** or
**failure**. Failed sign-in attempts, rejected authenticator codes, failed
deployments, database operations, runtime installs and cleanup failures record
failure. The console displays the outcome beside each event.

### Publish public status

As a global administrator, open **Public status**. The page is disabled by
default. Set a title of up to 80 characters, select **Enable public status
page**, and choose each environment and application that should appear. Both
the environment and the application must be selected. Database applications
never appear. Each selected application can have a separate public name
of up to 80 characters. The preview shows the exact name visitors will see.
An empty public name uses the application key. Save to publish, then check
the visible application count and listener address.

The public listener serves the unauthenticated HTML page at
`/neosco-launcher/status` and `/neosco-launcher/status/`. It shares the
application TLS configuration. It shows escaped environment and public application
names and only **Operational**, **Maintenance**, **Degraded** or **Unavailable**.
Environment names are shown only when they have a visible application. A
stopped or failed application is unavailable, a maintenance hold or scheduled
window is maintenance, and a failed health check is degraded. No paths,
addresses, credentials, diagnostics or database names are included.

The same public listener exposes `GET /neosco-launcher/livez` and
`GET /neosco-launcher/readyz` without authentication. Liveness returns 204.
Readiness checks launcher state access and returns JSON status. These routes
stay available when the status page is disabled and are separate from local
administration. Dedicated application ports do not expose them. Management
changes are audited and require a global administrator.

### Retain installed versions

As a global administrator, open an application's **Version retention** section.
Choose 1–50 installed versions to retain. The default is 3. Saving updates the
deployment history and removes older installed release directories immediately.
The active version always remains, and older versions beyond the limit can no
longer be selected for rollback. Lowering the limit applies now, not only on
the next deployment.

### Delete an application

Environment administrators and global administrators can choose **Delete** on
an application. Confirm the effect in the dialog before the button becomes
active. Deleting stops a running process using the normal verified stop path.
It then removes the application configuration, public and dedicated routes,
deployment history, launcher-managed release packages, log files, process
secret assignments, shared-secret grants, app-scoped security policies, error
pages, maintenance windows, bans, placeholders and incidents for that
application.

Operator-owned site directories, executables, working and data directories,
database files, backups, audit records and external database data are
retained. Deleting an application cannot be undone. The deletion is audited as
`application.delete`. If process identity or pending cleanup cannot be verified,
deletion stops with an error and leaves the application records available for
inspection.

### Delete a database profile

Environment administrators and global administrators can choose **Delete
database** for a profile. Confirm the effect before saving. Deleting removes
the profile, its stored credential, backup schedule, backup history, queued
incident records and launcher-managed files under the database directory. For
SQLite this includes the database file and backups. For network databases the
external server and its data are retained; only local launcher-managed backup
files are removed. Audit records remain. This action cannot be undone.

### Delete an environment

A global administrator can choose **Delete environment** from the environment
list and confirm the effect. Deletion stops managed processes, then removes
the environment's applications, database profiles, stored credentials,
routes, schedules, backups, launcher-managed release packages, database files,
logs, shared-secret delegations, app-scoped policies and error pages, alerts,
incidents and scoped roles. Operator-owned site directories, executables,
working and data directories, external database data, global shared secrets
and audit records are retained. Public aliases and the reserved port block are
released. This action cannot be undone.

Processes are all stopped before deletion begins. Database operations reserve
their per-database locks first; an in-flight query, backup or restore blocks
the deletion with a conflict response. Deletion removes each application and
database profile with its own audit record and then records
`environment.delete`.

### Redirect path aliases to a primary domain

In **Environment route** or an application's **Route**, set a hostname and
choose how path-alias requests should behave. **Serve through path alias** is
the default. **Redirect to primary domain** returns 308 to the configured
hostname. **Return 404** rejects path-alias requests while the hostname keeps
serving normally. Enabling either canonical mode requires a hostname.

The rule applies only when a request arrived through a path alias,
environment alias or fallback address. Requests already using the primary
domain are unchanged. An application-level rule overrides an environment-level
rule for that application. Redirects preserve the application-relative path
and query string; environment redirects keep the application alias segment.
The primary hostname is also used with an explicit incoming port when present.

### Move an environment port block

A global administrator can choose **Move block** on an environment and select
a free block (by default 20016–29984 in steps of 16). The environment must
have no active, stopping or pending-process applications; otherwise the move
returns a conflict. Moving reassigns existing application ports into the new
block while preserving their relative order. Public aliases, dedicated ports,
application settings and stored state stay unchanged. Blocks assigned to other
environments are rejected. The move is audited as `environment.move`.

### Configure launcher logs

Open **Installation → Launcher logs** as a global administrator to see the
current log level and persisted log file location. Choose **Debug**, **Info**,
**Warn** or **Error** and save. The level changes immediately without
restarting the engine and is stored in launcher state so it survives restarts.

The engine writes structured JSON lines with timestamps, level, message and
allowlisted fields to stderr and to `logs/launcher.log` inside the private data
directory. The file rotates at 5 MiB and keeps three older files. Startup,
readiness, shutdown, public listener fallback and listener failures are
recorded; passwords, secrets, request bodies and query data are never logged.
Launcher log files are separate from state recovery bundles.

### Group environments

Global administrators can set an optional group label of up to 40 characters
when creating an environment or in **Environment settings**. The environment
list groups matching labels under their heading; ungrouped environments appear
last. The group is presentation-only and does not affect routing, ports,
permissions or runtime behavior. Cloned, exported and imported environments
keep the label. Environment administrators can rename an environment without
changing its group.

### Name an application for operators

A global administrator can set an optional display name of up to 80
characters in an application's **Display name** section. It appears on the
application card and in portable environment exports and imports. The name is
presentation-only: the internal key, public route, ports, permissions, secret
references and deployment history remain unchanged. Leave the field empty to
clear it.

### Restrict local administration by address

Global administrators can edit **Security → Admin IP allowlist**. Enter one IP
address or CIDR prefix per line, up to 64 entries. The default permits
`127.0.0.1/32` and `::1/128`. Every management request is checked against the
current list before Host and Origin validation; removing the address currently
in use locks that client out immediately. Changes are audited as
`access.configure`.

If you lock yourself out, restore access without editing the database:
use **Restore loopback admin access** in the desktop error view, status or
quit window. The desktop previews the current entries and offers two choices:
**Add loopback access** keeps existing valid entries and adds the missing
`127.0.0.1/32` and `::1/128` entries, while **Reset to loopback only** replaces
the whole allowlist and requires a confirmation checkbox. After restoring, the
desktop reports the added and removed entries and opens a fresh console
session. The local recovery API is `GET`/`POST
/neosco-launcher/api/v1/access/allowlist/recovery` with the discovery
credential; the POST body `{"reset":false}` preserves existing entries and
`{"reset":true}` performs the full reset. For an offline or terminal recovery,
run:

```sh
./bin/neosco-launcher reset-admin-allowlist --data-dir ./data
```

The CLI resets the allowlist to `127.0.0.1/32` and `::1/128` and records the
change. `GET /neosco-launcher/livez` and `/neosco-launcher/readyz` ignore the
allowlist so the desktop shell and health checks can still see a healthy
engine that is otherwise locked out.

### Open a local browser sign-in link

While the engine is running, `runtime.json` inside the private data directory
contains the local URL and an owner-only local credential generated for that
engine run. Run:

```sh
./bin/neosco-launcher login-url
```

The command exchanges the credential locally for a single-use sign-in URL
valid for 60 seconds. Opening it in the system browser creates a normal
browser session, removes the token from the address by redirecting to
`/neosco-launcher/`, and cannot be reused. The credential never appears in the
URL, logs or command output. The API endpoint `POST /api/v1/login-link` with
header `X-Neosco-Local-Token` returns the same link for a desktop shell. Invalid
credentials are rate-limited and audited as `login-link.rejected`.

### Inject telemetry into application processes

When OpenTelemetry export is enabled, check **Inject OpenTelemetry variables
into processes** to pass `OTEL_SERVICE_NAME`, `OTEL_EXPORTER_OTLP_ENDPOINT`,
`OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf`, `OTEL_RESOURCE_ATTRIBUTES` and,
when configured, an `OTEL_EXPORTER_OTLP_HEADERS` Authorization value matching
the chosen Bearer or Basic authentication mode to newly started managed
processes. Each process receives its own environment and application names.
Explicit process secrets with the same variable name take precedence. The
collector credential is added to the process log redaction values and is not
shown in status views. Changing telemetry settings affects the next process
start; running processes are not restarted automatically.

### Check and apply launcher updates

Build releases with an Ed25519 update public key via
`-ldflags "-X main.updatePublicKey=<base64>"`, or set
`NEOSCO_UPDATE_PUBLIC_KEY` to a trusted 32-byte Base64 key. Without a key,
update checks and installations are refused. As a global administrator, open
**Installation → Launcher updates** and choose a check interval from 0 to 720
hours. The signed update feed defaults to the public
[GitHub Releases](https://github.com/NEOSCO-ORG/neosco-launcher/releases) asset
`update.json`; no URL entry is required. Zero disables scheduled checks.
Scheduled checks never install anything, and **Check for updates** downloads
only the metadata envelope.

The metadata endpoint returns one self-contained JSON envelope:

```json
{"payload":"<base64 canonical payload JSON>","signature":"<base64 Ed25519 signature>"}
```

The payload schema is `{"schema":1,"version":"0.7.0","commit":"<40 or 64 lowercase hex>","publishedAt":"<RFC 3339 optional>","notes":"<release notes>","artifacts":[{"os":"linux","arch":"amd64","path":"launcher.bin","size":123,"sha256":"<64 lowercase hex>"}]}`.
Signature verification covers the exact decoded payload bytes and happens
before metadata is trusted. The artifact path resolves relative to the
metadata URL. The public GitHub release feed permits bounded HTTPS redirects
only to GitHub release asset hosts; explicitly configured custom metadata URLs
must stay on the same HTTPS origin without redirects. To verify outside the launcher, decode `payload` and `signature`
from Base64, then verify the Ed25519 signature with the pinned public key
(for example with `openssl pkeyutl -verify -pubin -inkey update-pub.pem -rawin
-in payload.json -sigfile signature.bin`). The artifact size and SHA-256 in
the signed payload authenticate the binary.

**Apply update** requires explicit confirmation. The engine re-fetches and
verifies the signed metadata, selects the exact OS/architecture artifact,
checks the size and SHA-256 while downloading into the private update
staging directory, and runs the staged binary's `version` self-check before
touching the running launcher. It preserves the current binary under
`updates/previous/`, writes a private plan and starts a detached helper. The
helper asks the running engine to shut down gracefully, atomically replaces
the executable, starts the new launcher, and waits up to the watchdog window
(default 20 seconds) for `/readyz` with the expected version. If startup,
readiness or service restart fails, the previous binary is restored and
started automatically, and the status records **rolled-back** with the
reason. Managed application processes remain running and are re-adopted.
**Restarting**, **succeeded**, **rolled-back** and **failed** are persisted in
the update status; a failure never claims that restart succeeded. Engine
ownership checks refuse desktop-managed or `.app` bundle engines and direct
the operator to the desktop release on GitHub when using the default feed.
Download the package for your platform and verify its own published checksum.
For an installed Mac service, quit the desktop app, stop the service, replace
the app in the same location, then restart the service and reopen the app.
The engine digest in signed metadata applies only to the engine. When
`NEOSCO_SERVICE_MANAGER` is `systemd`, `launchd` or `windows`, confirmed
updates restart through that native service manager instead of starting a
detached child, and the restarted engine re-adopts surviving applications.


### Link launchers over the fleet relay

Any launcher can be standalone, a hub, a spoke, or both; no separate hub
edition is required. The local admin listener remains loopback-only. Remote
linked-launcher traffic uses an explicit opt-in relay listener on the spoke.
Set it in the spoke's service unit or environment:

```sh
NEOSCO_RELAY_PORT=9443
NEOSCO_RELAY_ADDR=0.0.0.0
# HTTPS is the default and loads chain.pem and private.key from <data>/tls.
# For an explicit scoped plain-HTTP exception only:
# NEOSCO_RELAY_PORT=9443 NEOSCO_RELAY_ADDR=0.0.0.0
# NEOSCO_RELAY_TLS=off NEOSCO_RELAY_ALLOW_HTTP=1
```

On the spoke, open **Fleet and linked launchers → Inbound link credentials**
as a global administrator. Enter a name, maximum relay role (administrator,
operator or viewer), and an optional IP allowlist (up to 64 addresses or CIDR
prefixes). The `nsl.…` token is shown once and stored encrypted in the
launcher vault. Rotating immediately invalidates the old token; revoking
deletes it. Without an allowlist, any address presenting the token is
accepted.

On the hub, add a linked launcher under **Linked launchers** with its key,
display name, base URL, and the one-time credential from the spoke. The hub
encrypts the stored credential and never returns it to browsers. HTTPS is
required by default; **Allow plain HTTP for this linked launcher** is an
explicit per-link exception. Paste one or more PEM certificates under
**Custom CA certificates** when the spoke uses a private certificate
authority. Redirects are never followed so credentials cannot leak to
another origin.

The hub switcher in the top bar selects the local launcher or any configured
linked launcher. A persistent high-contrast remote-context banner identifies
the selected spoke, and all management API calls and live streams are proxied
server-side through the hub using its stored credential. Credentials are
never sent to the browser. **Return to local launcher** restores the local
context. The linked launcher's environments, applications, logs, metrics
and other console pages use the same management capabilities as the local
launcher according to the relay credential's role.

Relay requests are limited to one hop. A relayed request cannot invoke fleet
management, proxy routes, local-credential endpoints, authentication setup or
TOTP routes. The separate relay listener never passes through public
application WAF, GeoIP or application rate limits. Invalid relay credentials
are rate-limited and feed the same five-attempt lockout protection, and every
relay request is audited on the spoke as `fleet.relay` with an actor such as
`relay:alex@192.0.2.10` plus the hub address in the audit `source` field.
Mutations retain the same recognizable relay actor. The hub never copies the
spoke state database; **Refresh status** fetches live version, health,
environment/application counts, maintenance and incident totals from
`GET /api/v1/node-status`. Diagnostics include a live check per linked
launcher.

**Bulk launcher updates** on the Fleet page explicitly check signed update
metadata and apply one selected launcher version sequentially. The console
shows each target's SHA-256 and submits those values as `sha256ByKey` with
the selected keys. A change to a reviewed build pauses the rollout before
that target restarts. API clients that omit this optional map select by
version and use the signed build available at execution time. Each spoke
verifies, self-checks and rolls back independently through its own update
path; the hub waits for each target to report readiness before moving to the
next and marks remaining targets paused after a failure. There is no bulk
application deployment. The relay API endpoints are documented in the
embedded OpenAPI contract, including `GET/POST /api/v1/fleet/proxy/{key}/{path...}`,
`/api/v1/fleet/spokes*`, `/api/v1/fleet/links*`, `/api/v1/fleet/overview`,
`/api/v1/fleet/updates/check`, `/api/v1/fleet/updates/apply` and
`/api/v1/node-status`.

### Storage and archive limits

Set these installation environment variables before starting the engine.
The launcher rejects invalid limits on startup. Backups, release staging,
runtime installation and engine downloads check the larger of the two free
space reserves after accounting for estimated space needed.

| Variable | Default | Meaning |
|---|---:|---|
| `NEOSCO_MIN_FREE_MIB` | 500 | Minimum free MiB |
| `NEOSCO_MIN_FREE_PERCENT` | 5 | Minimum free percentage, 0–99 |
| `NEOSCO_RELEASE_DOWNLOAD_MIB` | 512 | Maximum application archive size |
| `NEOSCO_RELEASE_EXPANDED_MIB` | 2048 | Maximum extracted size |
| `NEOSCO_RELEASE_MAX_FILES` | 20000 | Maximum archive entries |

Set a reserve to zero to rely on the other reserve. These settings do not
change update signature verification or the runtime download limits.

### Repair one traffic override offline

Stop the launcher first. Choose the exact settings field and scope. The scope is
`*` for a global setting, an environment key or an environment/application pair.
For example, the following command restores the inherited request limit on one
application.

```sh
neosco-launcher reset-override --data-dir ./data --scope lab/site --field perMinute
```

The command checks the remaining policy, preserves unrelated overrides and
records the change in the audit log. Restart the launcher to use the repaired
settings. A missing field or a running engine leaves the setting unchanged.
