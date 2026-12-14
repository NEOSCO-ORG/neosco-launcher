CREATE TABLE key_info (
 id INTEGER PRIMARY KEY CHECK(id=1),
 source TEXT NOT NULL,
 proof BLOB NOT NULL
) STRICT;

CREATE TABLE secrets (
 scope TEXT NOT NULL,
 owner TEXT NOT NULL,
 field TEXT NOT NULL,
 ciphertext BLOB NOT NULL,
 PRIMARY KEY(scope,owner,field)
) STRICT;
