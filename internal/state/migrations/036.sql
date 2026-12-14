ALTER TABLE routing ADD COLUMN canonical_mode TEXT NOT NULL DEFAULT 'off' CHECK(canonical_mode IN ('off','redirect','not-found'));
