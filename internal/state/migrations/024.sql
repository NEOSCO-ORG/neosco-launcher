CREATE TABLE temporary_bans (
 id TEXT PRIMARY KEY,
 environment TEXT NOT NULL,
 app TEXT NOT NULL,
 address TEXT NOT NULL,
 expires INTEGER NOT NULL,
 level INTEGER NOT NULL CHECK(level BETWEEN 1 AND 7),
 UNIQUE(environment,app,address),
 FOREIGN KEY(environment,app) REFERENCES applications(environment,key)
) STRICT;
CREATE INDEX ban_expiry ON temporary_bans(expires);
