CREATE TABLE telegram_receiver (
 id INTEGER PRIMARY KEY CHECK(id=1),
 target TEXT NOT NULL REFERENCES alert_targets(name) ON DELETE CASCADE,
 generation TEXT NOT NULL UNIQUE,
 started INTEGER NOT NULL,
 handle TEXT NOT NULL DEFAULT '',
 status TEXT NOT NULL DEFAULT 'starting',
 cursor INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE TABLE telegram_links (
 username TEXT PRIMARY KEY REFERENCES users(username) ON DELETE CASCADE,
 revision INTEGER NOT NULL,
 generation TEXT NOT NULL REFERENCES telegram_receiver(generation) ON DELETE CASCADE,
 code BLOB UNIQUE,
 expires INTEGER NOT NULL,
 sender BLOB UNIQUE,
 CHECK((code IS NULL) != (sender IS NULL))
) STRICT;
CREATE TRIGGER telegram_replace AFTER UPDATE OF kind,environment,critical ON alert_targets
BEGIN DELETE FROM telegram_receiver WHERE target=OLD.name; END;
CREATE TRIGGER telegram_invalidate AFTER UPDATE OF revision ON users
BEGIN DELETE FROM telegram_links WHERE username=OLD.username; END;
