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
- SQLite and PostgreSQL backups use local file/dump tooling. MySQL uses
  `mysqldump`. SQL Server and Oracle are query-capable when their client tools
  are installed; their backup runners are not enabled yet.

## Process

A long-running application: release source, channel, pinned version, context
path, deployment strategy, health path, environment variables, and secret
references. Updates use the release source and the previous version is kept for
rollback.

## Static

A static bundle: release source, channel, context path, deployment strategy, and
SPA fallback. Deployments switch atomically and keep the previous version.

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
```
