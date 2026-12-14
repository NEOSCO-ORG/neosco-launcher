CREATE TABLE deployments (
 id INTEGER PRIMARY KEY,
 environment TEXT NOT NULL,
 app TEXT NOT NULL,
 actor TEXT NOT NULL,
 installed TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 config TEXT NOT NULL,
 FOREIGN KEY(environment,app) REFERENCES applications(environment,key)
) STRICT;
CREATE INDEX deployment_history ON deployments(environment,app,id DESC);
