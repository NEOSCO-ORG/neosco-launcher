ALTER TABLE routing ADD COLUMN dedicated_port INTEGER NOT NULL DEFAULT 0
 CHECK(dedicated_port=0 OR (app!='' AND dedicated_port BETWEEN 1024 AND 65535 AND dedicated_port NOT BETWEEN 20000 AND 29999));
CREATE UNIQUE INDEX dedicated_listener ON routing(dedicated_port) WHERE dedicated_port!=0;
