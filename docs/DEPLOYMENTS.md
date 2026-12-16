# Applications and deployments

## The smallest useful workflow

1. Create an environment and supply any required database connection.
2. Choose a local executable, a static directory or an authorized release.
3. Review the resolved configuration and deploy explicitly.
4. Check the active version, readiness and logs. Later changes require a new
   operator action unless a configured recovery policy restarts the same version.

A test environment uses this same workflow. An operator can test a single process
without a frontend, staging snapshot or database copy. Environment names carry
no special behavior. A channel restriction can limit an environment to approved
stable builds. Branch creation and deletion have no effect on a running application.

## Application sources

Support named Artifact Keeper and generic HTTP sources, an optional default,
and local unmanaged applications. Enter the base URL and credential at setup.
Keep all endpoints and repository names in operator configuration. Test connection,
authentication, authorization, repository availability and metadata validity
separately. Prevent credentials from following a redirect to another origin.

Discover only authorized repositories and releases. Bind each application to
its selected source and repository. For a shared process with several required
repositories, require the same release identity and SHA-256 in every one. A
missing copy blocks that shared update. Independent applications can advance
separately. Recheck permissions at deployment, including after credential changes.

### Release index contract

At the repository root, publish a `catalog.json` directory with the following
shape. Each channel must have its own `<channel>/index.json`.

```json
{"schemaVersion":1,"channels":["stable","staging","preview-abc"]}
```

Use a versioned channel index with a sequence, generation time and artifact
entries. Entries identify component, version, OS, architecture, relative path,
byte size, SHA-256, provenance and compatibility. A branch channel uses a stable
identifier derived from its full ref. Keep the human-readable ref for selection.

- Record freshness separately per source, repository and channel. Reject lower
  sequences and changed content at an equal sequence.
- Respect version pins, prefer exact platform matches and otherwise choose the
  highest compatible version. Only explicit prerelease channels admit prereleases.
- Show the resolved commit, version and digest. Approval pins the exact bytes.
  A refresh cannot silently replace the selected build. An unlisted version may
  be reused only from a retained, authorized local copy.
- Verify the archive against the trusted index. A digest alone cannot authenticate
  a compromised publisher. Inspect and extract ZIP or compressed tar archives
  in a staging directory with containment, link, expanded-size and file-count limits.

### Standalone site installation

Both `static` and `process` entries require `source.id`, `source.ref` and
`source.commit` on the entry. Use a full lowercase Git commit hash. Stable
releases require `refs/heads/main` and a non-prerelease version. Use `*` for
both `os` and `arch` when the package works everywhere. Package the contents
of a standalone site with `index.html` at the archive root. Do not include private files.
Static entries require `compatibility.standalone` set to true.

Process entries use the same standalone flag for programs without a database.
Otherwise publish positive inclusive `minimumSchema` and `maximumSchema`
integers inside `compatibility`. The operator supplies the data schema version
and confirms connection setup for each operation, including rollback.
Set `compatibility.parallel` to true only if concurrent instances are safe.
A process package must contain each file named by a `{release}/` argument.
The operator controls the executable, arguments and health check. Choose HTTP for response checks, TCP for listener readiness or process identity for a background worker.
See the [operator workflow](../README.md#deploy-a-process-package).

### Linking a site to a versioned API

Set `compatibility.api` to the same exact identifier, such as `v1`, on a
process and its compatible sites. A process can run alone. For a site that
declares an API, select a running HTTP process in this environment and enter
the path within that process. For example, `apiApp: "service"` and
`api: "/v1"` resolve to `/lab/service/v1` on the shared listener and
`/service/v1` on the environment's domain. The launcher stores the application
key and recalculates the URL when aliases change. The site must read
`runtime-config.json` at its mount and handle missing settings without
guessing another endpoint.

A dedicated site domain or port needs an explicit HTTPS URL. The administrator
must confirm the version using `externalApiVersion` when choosing an external
endpoint or changing its version. This confirmation is an operator assertion.
The launcher cannot verify an external service's contract.

An incompatible process change is blocked while a linked site runs. Stop
affected sites before a breaking change and install compatible versions
explicitly. Restart and rollback check the stored link again. A site with
a missing or incompatible local target returns 503. A package without
`compatibility.api` keeps the existing unversioned workflow. If an installed
release predates API version tracking, review and deploy it as a global
administrator before reusing a versioned approval.

## Configuration and runtimes

A process archive may include `neosco-application.json` at the root. The
administrator can compare the verified defaults with current settings and
select individual replacements. Unselected fields stay unchanged. Missing
variables or conflicting compatibility declarations block deployment. Secret
grants and database setup remain separate administrator actions.

Discover installed Java and Node.js runtimes. Support custom executable paths.
Offer explicit, integrity-verified downloads from official distributions.
Install versions side by side. Each process selects its runtime. Protect versions
referenced by active or retained deployments. Leave system installations alone.

Static applications receive public configuration through `runtime-config.json`.
Link a backend in the environment or supply an external URL. Resolve the API,
base path and public assets at deployment. Never inject a secret into browser
assets. Test deep links, refresh, asset loading and event streams under a prefix.

## Switch and recover

| Phase | Required behavior |
|---|---|
| Preflight | Serialize conflicting operations per application and environment. Check grants, platform, space, ports, dependencies, runtime and schema compatibility. Preserve the live route on failure. |
| Prepare | Verify and stage the package. If a backup was requested, require it to succeed. Applications own schema migrations. Approved pre-deployment commands can abort the operation. |
| Process switch | When compatible, start the candidate on a spare port, verify its identity and readiness, switch the route atomically, drain old traffic and stop the old instance. |
| Static switch | Validate the entry point and assets, switch directories atomically and preserve older hashed assets for open sessions. |
| Maintenance swap | If overlap is unsafe, require explicit downtime confirmation. Enter maintenance, stop, replace, start, verify and recover the previous compatible deployment on failure. |
| Finish | Report each step and any post-deployment command failure. Record the active version and previous deployment. Retain a configurable number of versions per application, three by default. |

Readiness can use HTTP status and JSON checks, TCP connectivity, process state or
static files. Timeouts, intervals and failure thresholds are configurable.
The operator can disable parallel deployment. A candidate must never assume
parallel safety from the mere availability of a second port.

Explicit rollback restores the previous artifact, runtime, arguments, probes
and deployment settings. Preserve current credentials, secret grants and data.
Reject an incompatible schema rollback and explain the recovery required.
Database restoration is a separate, explicitly confirmed operation.

## Launcher distribution

Keep launcher updates separate from application releases. Published update
metadata is a self-contained Ed25519-signed envelope over an exact payload
containing the version, commit, notes and platform artifact sizes and SHA-256
digests. The launcher pins the public key at build time or through trusted
configuration, refuses unsigned metadata, verifies artifact size and digest,
and runs the staged binary's `version` self-check before replacement. Require
an explicit installation action. No automatic installation or operator-maintained
launcher manifest. Respect package and desktop ownership, preserve the previous
binary under the private update directory, watch readiness for the configured
window (default 20 seconds), and restore and start the previous engine when the
candidate fails. A service-managed update restarts through the service manager.
Preserve managed processes during engine replacement.

## Host service lifecycle

The launcher installs one native background service named `neosco-launcher`
that manages all applications; applications never receive separate OS
services. Linux uses systemd with `KillMode=process`, macOS uses a LaunchDaemon
with `AbandonProcessGroup=true`, and Windows uses the Service Control Manager
with `service run`. Units set `NEOSCO_SERVICE_MANAGER` so confirmed launcher
updates restart through the owning service manager and the new engine
re-adopts surviving applications.

Application startup state is configured per process as restore previous state
(default), always start, or manual. Startup reconciliation verifies process
identity before adoption and never starts a duplicate. A normal service stop
or launcher shutdown leaves applied children running. An explicit stop-all
operation stops every managed application through the console, API or CLI;
service uninstall removes only the OS registration and preserves the data
directory. Service and user mode expose the same management API and console
capabilities, with the mode difference explained in the Installation panel.

## Fleet relay

Each launcher is an independent node and may act as a hub, a spoke or both.
The admin listener stays loopback-only; remote relay traffic uses an explicit
spoke listener configured with `NEOSCO_RELAY_PORT` and HTTPS by default.
A plain-HTTP exception requires both `NEOSCO_RELAY_TLS=off` and
`NEOSCO_RELAY_ALLOW_HTTP=1`. Hub-to-spoke connections require HTTPS unless a
per-link explicit exception is enabled, support optional custom CA
certificates, and never follow redirects.

Inbound spoke credentials are explicit, shown once, encrypted at rest, and
revocable or rotatable; an optional IP allowlist bounds hub addresses. The hub
stores its spoke credentials encrypted and proxies API and streaming traffic
server-side so credentials never reach browsers. Relayed requests are limited
to one hop: fleet/proxy and local-credential routes are rejected on the spoke
and by the hub. The spoke audits each relay action with a recognizable relay
actor and hub address source. The separate relay surface bypasses public
application WAF, GeoIP and rate limits, while invalid credentials feed the
brute-force limiter.

Hub overview queries a live aggregate status endpoint without copying spoke
state databases. The launcher switcher and persistent remote-context banner
identify linked operation. Bulk updates orchestrate only explicit launcher
self-update, one target at a time by default, waiting for readiness and pausing
remaining targets on failure; there is no bulk application deployment.

## Desktop shell ownership

The desktop shell is a Tauri 2 tray and webview application that connects to the
bundled or local engine through the private runtime discovery file and local
credential. User mode starts the bundled engine without privilege escalation;
closing hides to the tray when available and otherwise opens the explicit quit
prompt. A version mismatch leaves the service running. On macOS, after
replacing the app in place, choose **Upgrade service** to load its new engine.
This briefly interrupts the listeners and preserves running applications.
**Desktop Status and Service** also offers manual start, stop and restart for
the registered Mac service. Engine self-update never overwrites a package
or desktop installation. Applications survive quit
when the operator chooses to leave the engine detached. Desktop packages ship
the engine as a sidecar and retain their own explicit update path without
background self-installation.

### Direct HTTPS catalogs

Select **Direct HTTPS catalog** for an authenticated static file server.
Enter the URL of the directory containing `catalog.json`, an opaque repository
key and a read token. The launcher sends the bearer token to that HTTPS origin
and reads `<channel>/index.json` and the approved object path relative to the
directory. Each source is bound to that one repository. Use a separate named
source for a different origin or repository. The server must return files
directly without redirects.

The first configured source is the default. Select **Use as default source**
when adding a source or replacing a credential to change it. This controls
listing order and resolution of omitted source names on first deployment.
It never changes a stored binding.
