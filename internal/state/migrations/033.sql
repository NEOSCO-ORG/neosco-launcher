ALTER TABLE settings ADD COLUMN status_enabled INTEGER NOT NULL DEFAULT 0 CHECK(status_enabled IN (0,1));
ALTER TABLE settings ADD COLUMN status_title TEXT NOT NULL DEFAULT 'Service status';
ALTER TABLE environments ADD COLUMN status_visible INTEGER NOT NULL DEFAULT 0 CHECK(status_visible IN (0,1));
ALTER TABLE applications ADD COLUMN status_visible INTEGER NOT NULL DEFAULT 0 CHECK(status_visible IN (0,1));
