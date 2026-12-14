CREATE TABLE users (
 username TEXT PRIMARY KEY,
 salt BLOB NOT NULL,
 hash BLOB NOT NULL,
 global_admin INTEGER NOT NULL DEFAULT 0 CHECK(global_admin IN (0,1)),
 disabled INTEGER NOT NULL DEFAULT 0 CHECK(disabled IN (0,1)),
 revision INTEGER NOT NULL DEFAULT 1
) STRICT;
INSERT INTO users(username,salt,hash,global_admin) SELECT username,salt,hash,1 FROM administrator;
DROP TABLE administrator;

CREATE TABLE roles (
 username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
 environment TEXT NOT NULL REFERENCES environments(key) ON DELETE CASCADE,
 role TEXT NOT NULL CHECK(role IN ('viewer','operator','admin')),
 PRIMARY KEY(username,environment)
) STRICT;

CREATE TRIGGER bound_audit AFTER INSERT ON audit BEGIN
 DELETE FROM audit WHERE id <= NEW.id - 50000 OR occurred_at < datetime('now','-90 days');
END;
CREATE INDEX audit_time ON audit(occurred_at);
