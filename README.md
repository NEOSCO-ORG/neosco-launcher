# Neosco Launcher

Neosco Launcher is a planned self-hosted service for running applications, routing
traffic and deploying releases across independent environments. Operators choose
what runs, where it runs and when it changes.

**Rebuild status** — This branch contains the design and delivery plan. There is
no runnable engine or installer here yet. The previous implementation is preserved
on the `archive` branch. Its release tags belong to that history.

## Start here

| If you want to understand… | Read |
|---|---|
| The engine, UI, state and trust boundaries | [Architecture](docs/ARCHITECTURE.md) |
| How an operator configures, deploys and rolls back an application | [Deployments](docs/DEPLOYMENTS.md) |
| Who can do what, and how day-to-day operations work | [Operations](docs/OPERATIONS.md) |
| Traffic protection, WAF policy and incident review | [SecOps](docs/SECOPS.md) |
| Build order and acceptance tests | [Roadmap](docs/ROADMAP.md) |
| Current state and the next engineering task | [Handover](docs/HANDOVER.md) |

A single process with a connection to an existing database is a complete
environment. A larger installation can add static sites, TLS, a private release
source and a fleet hub independently. Publishing a release never deploys it.
