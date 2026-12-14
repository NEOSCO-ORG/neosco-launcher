CREATE TABLE sources(
 environment TEXT NOT NULL REFERENCES environments(key),
 name TEXT NOT NULL,
 url TEXT NOT NULL,
 revision INTEGER NOT NULL DEFAULT 1,
 PRIMARY KEY(environment,name)
) STRICT;
CREATE TABLE freshness(
 environment TEXT NOT NULL,
 source TEXT NOT NULL,
 repository TEXT NOT NULL,
 channel TEXT NOT NULL,
 sequence INTEGER NOT NULL,
 digest TEXT NOT NULL,
 PRIMARY KEY(environment,source,repository,channel),
 FOREIGN KEY(environment,source) REFERENCES sources(environment,name)
) STRICT;
