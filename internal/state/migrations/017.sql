CREATE TABLE placeholders (
 environment TEXT NOT NULL REFERENCES environments(key),
 app TEXT NOT NULL,
 name TEXT NOT NULL,
 PRIMARY KEY(environment,app,name)
) STRICT;
