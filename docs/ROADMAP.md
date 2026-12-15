# Implementation roadmap

Milestone 1 is in progress. Each milestone concludes with a working operator
workflow and automated evidence. Mark platform-dependent checks as pending until
they run in the target environment.

## 1. Start, inspect and recover a local application

**Delivered.** The Go CLI and embedded console support local-only setup,
password sign-in, TOTP, encrypted storage, environment roles, audit, an authenticated management API, persistent SQLite state
and environment creation with port allocation. Local static sites support
manual start, stop, maintenance, runtime configuration and pending reload.
Local HTTP processes support readiness, proxying, log inspection, adoption
and delegated secret grants with optional file delivery.
Optional application ports serve individual apps at the root.
HTTPS supports a local key pair or opt-in ACME with an explicit hostname list.
Artifact Keeper discovery supports per-environment credentials and browsing.
Tests cover a fresh start, a restart, occupied port fallback, rejected setup
attempts and access boundaries for synthetic repositories.

**Remaining work**

1. Verify ACME issuance and renewal against a staging authority.
2. Verify live channel discovery once the publisher supplies a catalog.
   The live scoped repository listing check passed.

**Exit test.** In an offline browser, complete setup, start a local app, reach
it through the proxy, inspect a log, restart the engine and stop the app.
Prove a single-app environment works without a registry or staging snapshot.

## 2. Deploy a release and recover from failure

Sites and process packages support verified deployment and rollback. The suite
covers shared grants, conflicting digests, interrupted process reloads and
traffic through cutover. Environment templates support stopped clones and
JSON transfer with credential placeholders. Maintenance windows preserve independent holds and reopen healthy apps.
Java and Node.js support discovery and explicit verified installation. Application dependency graphs and multi-application orchestration are deferred. Managed SQLite and the five network engines
support manual and scheduled backups, optional encryption, retention and restore. The query console supports
SQLite, PostgreSQL, SQL Server, Oracle, MySQL and MariaDB. Use a disposable test database for restore tests.

**Exit tests**

- Reject conflicting shared digests, stale metadata, corrupted archives, missing
  grants and incompatible rollbacks before changing a live route.
- Demonstrate a healthy switch under traffic, a failed candidate, a confirmed
  maintenance swap and rollback with current credentials intact. Check SSE
  reconnects, old static assets and interrupted operation recovery.
- Exercise backup failure, safe restore, and an encrypted recovery drill.
  Verify database engines individually. Distinguish simulated tools from
  real database runs.
- Clone and import into a stopped environment with unique ports, no secrets
  and explicit connection setup. Verify permissions at the API boundary.

## 3. Protect traffic and investigate incidents

Incident routing includes email, Telegram, signed webhooks, Slack, Teams and
Discord. Telegram accepts paired private commands via polling or an opt-in
loopback webhook. A configured dashboard link accompanies status replies.

The live metrics dashboard, authenticated Prometheus endpoint and opt-in OTLP
export are available. Local diagnostics include explicit connection checks.
Scoped HTML error pages support preview and optional upstream replacement.
Inherited policies cover address, method, path, request size and rate controls.
WAF scoring, role-filtered live traffic, temporary bans, manual removal and
burst alerts are available. Complete the remaining [SecOps](SECOPS.md)
controls, optional integrations and application-side telemetry configuration.

**Exit test.** Demonstrate a scoped policy change, a false positive review,
a reversal and uninterrupted local administration. Run the SecOps acceptance
tests, verify alert deduplication and recovery, and inspect exported data for
sensitive values. Test the full UI with keyboard-only navigation.

## 4. Operate a fleet and distribute verified releases

Host-service lifecycle is delivered with systemd, launchd and Windows service
installation, startup policies, stop-all and update-manager restart. Fleet
relay is delivered with authenticated hub/spoke links, one-hop API and stream
proxy, live overview, remote-context UI, spoke auditing and explicit bulk
launcher updates. Desktop shell and tray lifecycle are delivered with bundled
engine discovery/startup, version mismatch handling, close/restore/quit
choices, downloads, service installation offer, persisted logs and explicit
one-time browser sign-in. SQL Server and Oracle database support is delivered
with native connection queries, schema browsing, backups, restores, retention
and tool diagnostics. The [release workflow](RELEASING.md) builds packages and verifies published
assets, and hosted desktop acceptance mounts the universal macOS app and exercises the Windows installer. Platform signing and a published production release remain pending. Maintain a single version identity across packages.

| Target | Deliverables |
|---|---|
| Linux x86_64 and arm64 | Headless archive, DEB and RPM, systemd integration |
| macOS x86_64 and arm64 | Universal archive and DMG with Neosco Launcher.app, launchd integration, no terminal helper |
| Windows x86_64 | ZIP, installer and Windows service integration |

**Exit test.** Exercise remote permissions, one-hop relay rejection, hub
disconnection, a paused rollout and an engine replacement with surviving
applications. Reject unsigned or mismatched downloads. Verify recovery when a
replacement fails readiness. Check package ownership and data preservation on
each platform. Verify the downloaded release assets and both macOS architectures.

## Engineering checks

Introduce formatting, lint, Go tests, UI type checks, UI tests, offline production
bundle boot and public-content checks with the first code. Add race checks,
platform jobs and release verification as their components land. Record actual
results and skipped integrations in the [handover](HANDOVER.md) at milestones.
