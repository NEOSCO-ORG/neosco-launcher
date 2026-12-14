CREATE TABLE shared_secrets (
 name TEXT PRIMARY KEY,
 revision TEXT NOT NULL
) STRICT;
CREATE TABLE delegations (
 name TEXT NOT NULL REFERENCES shared_secrets(name) ON DELETE CASCADE,
 environment TEXT NOT NULL REFERENCES environments(key),
 PRIMARY KEY(name,environment)
) STRICT;
CREATE TABLE secret_grants (
 name TEXT NOT NULL,
 environment TEXT NOT NULL,
 app TEXT NOT NULL,
 PRIMARY KEY(name,environment,app),
 FOREIGN KEY(name,environment) REFERENCES delegations(name,environment) ON DELETE CASCADE,
 FOREIGN KEY(environment,app) REFERENCES applications(environment,key)
) STRICT;
