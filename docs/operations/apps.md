# Applications

An environment contains applications. The launcher supports three app kinds.

## Database

Providers: SQLite, PostgreSQL, MySQL, Microsoft SQL Server, Oracle.

Settings include provider, JDBC URL (or SQLite path), username, password
reference, read-only query default, and backup policy.

- Query console: read-only by default, 500-row display limit, guarded writes.
- Backups: manual or scheduled, retention-limited, optional password encryption.
- Restore: verifies the backup SHA-256 sidecar first, then stops and restarts
  the environment's running components.
- SQLite and H2 use file snapshots. PostgreSQL uses `pg_dump`/`pg_restore`;
  MySQL uses `mysqldump`/`mysql`.
- SQL Server uses `sqlcmd` to list tables and `bcp` native-format export/import
  for each table. The archive holds a manifest plus one file per table.
  Requires `sqlcmd` and `bcp` (`NEOSCO_SQLCMD`, `NEOSCO_BCP`).
- Oracle uses `exp`/`imp` (`NEOSCO_EXP`, `NEOSCO_IMP`). A password is required.
  Oracle exit code 5 (completed with warnings) is accepted.
- SQL Server data restore truncates each target table before importing. The
  schema must already exist. Oracle `imp` runs with `ignore=y` and `commit=y`.
  For both providers, the database client tools must be installed on the
  launcher host; no server-side directory object is needed.

## Process

A long-running application: release source, channel, pinned version, context
path, deployment strategy, health path, environment variables, and secret
references. Each application selects a named release source. Apps without a
selection use the default connection. Updates use the selected source and the
previous version is kept for rollback.

## Static

A static bundle: release source, channel, context path, deployment strategy, and
SPA fallback. It selects a named release source like a process app. Deployments
switch atomically and keep the previous version.

## Maintenance mode

Process and static apps can be placed in maintenance mode without stopping the
environment. All public requests to the app return `503 Service Unavailable`
before the upstream is contacted, even when the app is stopped.

Every response includes `Retry-After`, `Cache-Control: no-store`, and
`X-Neosco-Maintenance: 1`. The response format follows the request:

1. `?format=json|xml|html`
2. a `.json` or `.xml` path suffix
3. `Accept` with quality values and `+json`/`+xml` suffixes
4. request `Content-Type`
5. `X-Requested-With: XMLHttpRequest`
6. HTML fallback

`HEAD` keeps the status and headers but sends no body. `allowedIps` entries
(CIDR or plain IP) bypass maintenance. Optional `startsAt`/`endsAt` schedule the
window; without them the mode is active while `enabled` is true. The same
negotiation is used for environment maintenance windows.

Endpoints:

```text
GET /api/v1/environments/{slug}/apps/{name}/maintenance
PUT /api/v1/environments/{slug}/apps/{name}/maintenance
```

## Release sources

Named sources hold a URL, repository, and encrypted read token. Applications
reference a source by name in `settings.releaseSource`; `default` uses the
global connection. Removing a source is rejected while any application uses it.
Source-list responses never include tokens.

## Scheduling

Database backup policies run from the launcher process. A scheduled encrypted
backup requires the password at run time and is skipped until an operator
unlocks it; the password is never persisted.

## API

```text
GET    /api/v1/environments/{slug}/apps
POST   /api/v1/environments/{slug}/apps
GET    /api/v1/environments/{slug}/apps/{name}
PUT    /api/v1/environments/{slug}/apps/{name}
DELETE /api/v1/environments/{slug}/apps/{name}

GET    /api/v1/environments/{slug}/apps/{name}/backups
POST   /api/v1/environments/{slug}/apps/{name}/backup
POST   /api/v1/environments/{slug}/apps/{name}/restore
POST   /api/v1/environments/{slug}/apps/{name}/query
GET    /api/v1/environments/{slug}/apps/{name}/maintenance
PUT    /api/v1/environments/{slug}/apps/{name}/maintenance

GET    /api/v1/release/sources
PUT    /api/v1/release/sources/{name}
DELETE /api/v1/release/sources/{name}
```
