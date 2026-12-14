ALTER TABLE settings ADD COLUMN update_url TEXT NOT NULL DEFAULT '';
ALTER TABLE settings ADD COLUMN update_interval_hours INTEGER NOT NULL DEFAULT 24 CHECK(update_interval_hours BETWEEN 0 AND 720);
