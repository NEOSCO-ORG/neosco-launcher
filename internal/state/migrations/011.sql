ALTER TABLE applications ADD COLUMN active_port INTEGER NOT NULL DEFAULT 0;
UPDATE applications SET active_port=port WHERE pid>0;
CREATE TABLE process_cleanup(
 environment TEXT NOT NULL,
 app TEXT NOT NULL,
 port INTEGER NOT NULL,
 pid INTEGER NOT NULL,
 started INTEGER NOT NULL,
 executable TEXT NOT NULL,
 PRIMARY KEY(environment,app),
 FOREIGN KEY(environment,app) REFERENCES applications(environment,key)
) STRICT;
