CREATE TABLE databases (
 environment TEXT NOT NULL REFERENCES environments(key),
 key TEXT NOT NULL,
 profile TEXT NOT NULL,
 PRIMARY KEY(environment,key)
) STRICT;
