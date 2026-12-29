# Architecture

This is the design for a fresh implementation. The public contracts are the
`neosco-launcher` binary, service and package name, the `/neosco-launcher/`
route prefix and the `NEOSCO_` environment variable prefix.

## One engine per host

A Go engine runs in user mode or as an OS service. Each node owns its state,
supervises local processes and routes traffic independently. A hub can relay
authenticated operations to a node. Losing the hub leaves local operations intact.

```text
System browser or CLI ── local admin listener ── versioned API and event streams
                                                   │
                                             operations and audit
                                                   │
                                           SQLite and supervisor
                                                   │
Public listener or dedicated port ── policy ── active route ── process or static site
```

Database applications expose management operations only. They never receive a
public route. Engine management routes are reserved even when the UI is disabled.
The CLI, browser and remote relay use the same authorization and operation logic.

| Responsibility | Design |
|---|---|
| HTTP and TLS | Go standard HTTP server, reverse proxy and TLS support. Independent public and management listeners. |
| Durable state | SQLite in WAL mode through a pure Go driver, foreign keys enabled, transactional schema changes and recovery backups. |
| Processes | Linux and macOS process groups, Windows Job Objects, durable process identity and inherited log handles. |
| Admin UI | React 19, TypeScript, Vite, TanStack Router and Query, Tailwind CSS and shadcn/ui. Bundle assets, fonts and icons into the engine for offline use. |
| Desktop | A Tauri 2 tray and webview shell discovers or starts the bundled Go engine through the local discovery credential, renders the console in its window, and opens the system browser with a single-use login exchange. Closing hides to the tray when available and otherwise exits through the explicit quit prompt. |

## State and identity

An environment owns a configurable port block, applications, optional domains,
aliases, channel restrictions and defaults. A stable lowercase key identifies
each environment and each application within it. Display names and aliases can
change without breaking permissions or references. Avoid fixed application
names or assumptions about which applications must coexist.

Use separate records for desired configuration, resolved deployment settings
and observed process state. Editing settings can produce a pending reload while
the old process continues with its previous configuration. A deployment records
its selected artifact digest, runtime, slot, prior version, operator and outcome.
Persist enough state to reconcile an interrupted switch before accepting a new one.

Environment variables and an optional bootstrap file seed unset defaults once.
SQLite owns subsequent changes. Provide explicit reset and recovery commands.
Begin with a new versioned schema and portable JSON format. There is no automatic
import from the previous implementation. Never overwrite an unfamiliar state file.

## Local access and routing

- Reserve block zero in the default 20000–29999 range, with 16 ports per block.
  Prefer loopback port 20000 for administration and publish the actual address
  in an owner-only runtime file. Require a local credential for first-run setup.
- Default the application listener to loopback port 8080 in both user and
  service modes. Operators can explicitly select a different port and TLS.
  Installing a service preserves the existing network exposure. Remote
  management requires explicit enablement.
- Resolve hostnames before path aliases. Reject collisions and keep unmatched
  routes within the selected environment. Without a configured fallback, return
  404. Optionally redirect or reject path-alias requests in favor of a primary
  domain. Offer a preview of preserved, stripped and replaced upstream paths.
- Keep managed HTTP processes on internal ports. The launcher owns shared
  listeners and dedicated public ports so both can switch upstreams atomically.
- Support SNI, wildcard certificates, operator-provided certificates, ACME
  issuance and renewal, hot reload and trusted external TLS termination.
  Inherit HTTP-only, redirect-to-HTTPS, dual-protocol or external TLS settings.
- Support WebSocket upgrades and SSE without buffering. Drain ordinary requests
  and close old long-lived streams cleanly at cutover.

## Proxy request lifecycle

[Cloudflare’s Pingora design](https://blog.cloudflare.com/how-we-built-pingora-the-proxy-that-connects-cloudflare-to-the-internet/)
informs how the Go engine shares connections and separates request stages.

1. Resolve the route and register the request with its active process slot.
2. Select the current traffic policy. Concurrent requests share one compilation
   per scope and cache generation. Compile outside the engine lock. A policy
   change replaces the cache, so an older compilation cannot repopulate it.
3. Apply admission and maintenance before dispatch. Shared and dedicated
   listeners use one Go transport with idle connections keyed by upstream
   address. A parallel candidate listens on a different port. Health probes
   use separate, fresh connections.
4. Count connection acquisitions and time the first response byte at dispatch.
   Keep counters on the stable application route across slot changes. Stream
   the response and release the admission and drain slots on completion.

## Operator interface

Use a collapsible sidebar, full-width workspace, command palette, light and dark
themes, keyboard navigation and visible focus. Provide narrow-screen navigation
and an English first release with translation-ready strings. Target WCAG 2.1 AA.
Show remote context persistently. Use typed forms, explicit inheritance controls,
impact previews, actionable errors and progress for long-running work.

The management API lives under `/neosco-launcher/api/v1/`. Address resources by
stable keys. Preserve omitted fields on partial changes. Return machine-readable
error codes and human-readable remedies. Console state uses path-based links
under `/neosco-launcher/` so refresh and navigation preserve the selected
section, environment, nested view and remote launcher context. Use SSE event
identities for replay without duplicate rows; authenticated mutation events
invalidate open console views without leaking resource details or payloads.
Publish an OpenAPI description alongside implemented routes. Never return
stored credentials through read APIs.

See [Deployments](DEPLOYMENTS.md), [Operations](OPERATIONS.md) and
[SecOps](SECOPS.md) for the behavior that the engine must enforce.
