ALTER TABLE applications ADD COLUMN retain_artifacts INTEGER NOT NULL DEFAULT 3 CHECK(retain_artifacts BETWEEN 1 AND 50);
