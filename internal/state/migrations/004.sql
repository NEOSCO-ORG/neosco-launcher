ALTER TABLE users ADD COLUMN last_step INTEGER;
CREATE TABLE recovery_codes (
 username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
 digest BLOB NOT NULL,
 PRIMARY KEY(username,digest)
) STRICT;
