-- Static sites do not reserve process ports. Keep the last log slot after a stop.
CREATE TABLE applications_v43 (
 environment TEXT NOT NULL REFERENCES environments(key),
 key TEXT NOT NULL,
 port INTEGER UNIQUE,
 desired TEXT NOT NULL,
 active TEXT,
 maintenance INTEGER NOT NULL DEFAULT 0,
 pid INTEGER NOT NULL DEFAULT 0,
 started INTEGER NOT NULL DEFAULT 0,
 executable TEXT NOT NULL DEFAULT '',
 secret_revision INTEGER NOT NULL DEFAULT 0,
 applied_revision INTEGER NOT NULL DEFAULT 0,
 active_port INTEGER NOT NULL DEFAULT 0,
 job TEXT NOT NULL DEFAULT '',
 supervision TEXT NOT NULL DEFAULT '{}',
 recovery TEXT NOT NULL DEFAULT '{}',
 stopping INTEGER NOT NULL DEFAULT 0 CHECK(stopping IN (0,1)),
 resume_config TEXT,
 status_visible INTEGER NOT NULL DEFAULT 0 CHECK(status_visible IN (0,1)),
 retain_artifacts INTEGER NOT NULL DEFAULT 3 CHECK(retain_artifacts BETWEEN 1 AND 50),
 display_name TEXT NOT NULL DEFAULT '',
 last_log_slot INTEGER NOT NULL DEFAULT 0,
 PRIMARY KEY(environment,key)
) STRICT;
INSERT INTO applications_v43
 SELECT environment,key,CASE WHEN json_extract(desired,'$.kind')='process' THEN port END,desired,active,maintenance,pid,started,executable,secret_revision,applied_revision,active_port,job,supervision,recovery,stopping,resume_config,status_visible,retain_artifacts,display_name,
 CASE WHEN active_port!=port THEN active_port ELSE 0 END FROM applications;
DROP TABLE applications;
ALTER TABLE applications_v43 RENAME TO applications;
CREATE TRIGGER init_application_route AFTER INSERT ON applications BEGIN
 INSERT INTO routing(environment,app,alias) VALUES(NEW.environment,NEW.key,NEW.key);
END;
