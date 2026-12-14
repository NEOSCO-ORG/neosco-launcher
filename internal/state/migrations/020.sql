ALTER TABLE snapshots ADD COLUMN scheduled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE snapshots ADD COLUMN wrapped TEXT NOT NULL DEFAULT '';
CREATE TABLE backup_schedules (
 environment TEXT NOT NULL,
 app TEXT NOT NULL,
 hours INTEGER NOT NULL CHECK(hours BETWEEN 1 AND 8760),
 keep INTEGER NOT NULL CHECK(keep BETWEEN 1 AND 365),
 next INTEGER NOT NULL,
 outcome TEXT NOT NULL DEFAULT '',
 recipient TEXT NOT NULL,
 wrapped TEXT NOT NULL,
 PRIMARY KEY(environment,app),
 FOREIGN KEY(environment,app) REFERENCES databases(environment,key)
) STRICT;
