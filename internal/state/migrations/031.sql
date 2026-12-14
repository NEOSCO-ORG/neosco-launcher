ALTER TABLE environments ADD COLUMN paused INTEGER NOT NULL DEFAULT 0 CHECK(paused IN (0,1));
ALTER TABLE applications ADD COLUMN resume_config TEXT;
