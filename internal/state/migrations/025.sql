CREATE TABLE maintenance_windows (
 id TEXT PRIMARY KEY,
 environment TEXT NOT NULL REFERENCES environments(key),
 app TEXT NOT NULL,
 starts INTEGER NOT NULL,
 ends INTEGER NOT NULL CHECK(ends>starts),
 waiting INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE INDEX window_scope ON maintenance_windows(environment,app);
