# Implementation roadmap

All milestones are planned. Each concludes with a working operator workflow
and automated evidence. Mark platform-dependent checks as pending until
they run in the target environment.

## 1. Start, inspect and recover a local application

**First pull request.** Bootstrap the Go module and CLI with version identity,
an isolated data directory, SQLite schema versioning and local-only setup.
Provide an authenticated management endpoint and a minimal embedded production
UI. Test fresh startup, a second startup with preserved settings, an occupied
port and rejection of an unauthenticated setup request. Run all tests against
temporary state. Never ship an embedded placeholder page.

Then add these capabilities in order.

1. Implement authentication, environment roles, encrypted secrets, audit,
   recovery bundles and versioned API contracts.
2. Create an environment, allocate ports and add one process and one static
   site. Expose health, logs, settings and pending reload in the UI.
3. Route public traffic, add TLS and support runtime configuration. Restart
   the engine with a process still running and prove there is no duplicate.
4. Exercise release discovery with synthetic private-source fixtures and
   distinct read permissions. Confirm a denied repository cannot be discovered
   or accessed by a direct reference. Present a release without installing it.

**Exit test.** In an offline browser, complete setup, start a local app, reach
it through the proxy, inspect a log, restart the engine and stop the app.
Prove a single-app environment works without a registry or staging snapshot.

## 2. Deploy a release and recover from failure

Implement [release selection and deployment](DEPLOYMENTS.md), managed runtimes,
maintenance, backups, the query console, dependency ordering and configuration
transfer. Use a disposable test database for restore tests.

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

Deliver [SecOps](SECOPS.md), error templates, diagnostics, metrics, opt-in
telemetry and notification routing. Implement policy resolution before the
traffic controls, then add WAF detection, response and optional integrations.

**Exit test.** Demonstrate a scoped policy change, a false positive review,
a reversal and uninterrupted local administration. Run the SecOps acceptance
tests, verify alert deduplication and recovery, and inspect exported data for
sensitive values. Test the full UI with keyboard-only navigation.

## 4. Operate a fleet and distribute verified releases

Add host-service lifecycle, tray integration, fleet management, signed updates
and release automation. Maintain a single version identity across packages.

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
