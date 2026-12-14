CREATE TABLE routing (
 environment TEXT NOT NULL REFERENCES environments(key) ON DELETE CASCADE,
 app TEXT NOT NULL,
 alias TEXT NOT NULL,
 domain TEXT NOT NULL DEFAULT '',
 fallback INTEGER NOT NULL DEFAULT 0,
 PRIMARY KEY(environment,app)
) STRICT;
CREATE UNIQUE INDEX domain_mapping ON routing(domain) WHERE domain!='';
CREATE UNIQUE INDEX environment_alias ON routing(alias) WHERE app='';
CREATE UNIQUE INDEX application_alias ON routing(environment,alias) WHERE app!='';
CREATE UNIQUE INDEX default_environment ON routing(fallback) WHERE app='' AND fallback=1;
CREATE UNIQUE INDEX default_application ON routing(environment) WHERE app!='' AND fallback=1;
INSERT INTO routing(environment,app,alias) SELECT key,'',key FROM environments;
INSERT INTO routing(environment,app,alias) SELECT environment,key,key FROM applications;
CREATE TRIGGER init_environment_route AFTER INSERT ON environments BEGIN
 INSERT INTO routing(environment,app,alias) VALUES(NEW.key,'',NEW.key);
END;
CREATE TRIGGER init_application_route AFTER INSERT ON applications BEGIN
 INSERT INTO routing(environment,app,alias) VALUES(NEW.environment,NEW.key,NEW.key);
END;
