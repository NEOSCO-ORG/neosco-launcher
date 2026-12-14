ALTER TABLE environments ADD COLUMN stable_only INTEGER NOT NULL DEFAULT 0 CHECK(stable_only IN (0,1));
