CREATE TABLE applications (
 environment TEXT NOT NULL REFERENCES environments(key),
 key TEXT NOT NULL,
 port INTEGER NOT NULL UNIQUE,
 desired TEXT NOT NULL,
 active TEXT,
 maintenance INTEGER NOT NULL DEFAULT 0,
 PRIMARY KEY(environment,key)
) STRICT;
