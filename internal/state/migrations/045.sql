-- Keep existing assignments. A newly created store can seed a different plan.
DROP TRIGGER init_application_route;
DROP TRIGGER init_environment_route;
CREATE TABLE settings_v45(
 id INTEGER PRIMARY KEY CHECK(id=1),
 admin_port INTEGER NOT NULL CHECK(admin_port BETWEEN first_port AND first_port+block_size-1),
 audit_days INTEGER NOT NULL DEFAULT 90 CHECK(audit_days BETWEEN 1 AND 3650),
 audit_mode TEXT NOT NULL DEFAULT 'prune' CHECK(audit_mode IN ('keep','archive','prune')),
 status_enabled INTEGER NOT NULL DEFAULT 0 CHECK(status_enabled IN (0,1)),
 status_title TEXT NOT NULL DEFAULT 'Service status',
 log_level TEXT NOT NULL DEFAULT 'info' CHECK(log_level IN ('debug','info','warn','error')),
 admin_allow TEXT NOT NULL DEFAULT '127.0.0.1/32 ::1/128',
 update_url TEXT NOT NULL DEFAULT '',
 update_interval_hours INTEGER NOT NULL DEFAULT 24 CHECK(update_interval_hours BETWEEN 0 AND 720),
 first_port INTEGER NOT NULL CHECK(first_port>=1024),
 last_port INTEGER NOT NULL CHECK(last_port<=65535),
 block_size INTEGER NOT NULL CHECK(block_size BETWEEN 1 AND (last_port-first_port+1)/2)
) STRICT;
INSERT INTO settings_v45 SELECT *,20000,29999,16 FROM settings;
DROP TABLE settings;
ALTER TABLE settings_v45 RENAME TO settings;

CREATE TABLE environments_v45(
 key TEXT PRIMARY KEY,
 name TEXT NOT NULL,
 port INTEGER UNIQUE NOT NULL CHECK(port BETWEEN 1024 AND 65535),
 stable_only INTEGER NOT NULL DEFAULT 0 CHECK(stable_only IN (0,1)),
 paused INTEGER NOT NULL DEFAULT 0 CHECK(paused IN (0,1)),
 status_visible INTEGER NOT NULL DEFAULT 0 CHECK(status_visible IN (0,1)),
 group_label TEXT NOT NULL DEFAULT ''
) STRICT;
INSERT INTO environments_v45 SELECT * FROM environments;
DROP TABLE environments;
ALTER TABLE environments_v45 RENAME TO environments;

CREATE TABLE routing_v45(
 environment TEXT NOT NULL REFERENCES environments(key) ON DELETE CASCADE,
 app TEXT NOT NULL,
 alias TEXT NOT NULL,
 domain TEXT NOT NULL DEFAULT '',
 fallback INTEGER NOT NULL DEFAULT 0,
 dedicated_port INTEGER NOT NULL DEFAULT 0 CHECK(dedicated_port=0 OR (app!='' AND dedicated_port BETWEEN 1024 AND 65535)),
 canonical_mode TEXT NOT NULL DEFAULT 'off' CHECK(canonical_mode IN ('off','redirect','not-found')),
 PRIMARY KEY(environment,app)
) STRICT;
INSERT INTO routing_v45 SELECT * FROM routing;
DROP TABLE routing;
ALTER TABLE routing_v45 RENAME TO routing;
CREATE UNIQUE INDEX domain_mapping ON routing(domain) WHERE domain!='';
CREATE UNIQUE INDEX environment_alias ON routing(alias) WHERE app='';
CREATE UNIQUE INDEX application_alias ON routing(environment,alias) WHERE app!='';
CREATE UNIQUE INDEX default_environment ON routing(fallback) WHERE app='' AND fallback=1;
CREATE UNIQUE INDEX default_application ON routing(environment) WHERE app!='' AND fallback=1;
CREATE UNIQUE INDEX dedicated_listener ON routing(dedicated_port) WHERE dedicated_port!=0;
CREATE TRIGGER init_environment_route AFTER INSERT ON environments BEGIN
 INSERT INTO routing(environment,app,alias) VALUES(NEW.key,'',NEW.key);
END;
CREATE TRIGGER init_application_route AFTER INSERT ON applications BEGIN
 INSERT INTO routing(environment,app,alias) VALUES(NEW.environment,NEW.key,NEW.key);
END;
