CREATE TABLE alert_targets (
 name TEXT PRIMARY KEY,
 kind TEXT NOT NULL,
 environment TEXT REFERENCES environments(key),
 critical INTEGER NOT NULL,
 status TEXT NOT NULL DEFAULT '',
 updated INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE TABLE incidents (
 id INTEGER PRIMARY KEY,
 environment TEXT NOT NULL,
 app TEXT NOT NULL,
 reason TEXT NOT NULL,
 critical INTEGER NOT NULL,
 opened INTEGER NOT NULL,
 resolved INTEGER NOT NULL DEFAULT 0,
 acknowledged TEXT NOT NULL DEFAULT '',
 muted INTEGER NOT NULL DEFAULT 0,
 reminder INTEGER NOT NULL
) STRICT;
CREATE UNIQUE INDEX active_incident ON incidents(environment,app,reason) WHERE resolved=0;
CREATE TABLE deliveries (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 target TEXT NOT NULL REFERENCES alert_targets(name) ON DELETE CASCADE,
 event TEXT NOT NULL,
 incident INTEGER REFERENCES incidents(id),
 attempts INTEGER NOT NULL DEFAULT 0,
 due INTEGER NOT NULL DEFAULT 0
) STRICT;
