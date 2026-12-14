CREATE TABLE snapshots (
 id TEXT PRIMARY KEY,
 environment TEXT NOT NULL,
 app TEXT NOT NULL,
 actor TEXT NOT NULL,
 created TEXT NOT NULL,
 size INTEGER NOT NULL,
 digest TEXT NOT NULL,
 encrypted INTEGER NOT NULL,
 FOREIGN KEY(environment,app) REFERENCES databases(environment,key)
) STRICT;
CREATE INDEX snapshot_history ON snapshots(environment,app,created DESC);
