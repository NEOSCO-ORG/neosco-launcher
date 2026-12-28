ALTER TABLE temporary_bans ADD COLUMN source TEXT NOT NULL DEFAULT 'auto' CHECK(source IN ('auto', 'manual'));
ALTER TABLE temporary_bans ADD COLUMN rule_id TEXT NOT NULL DEFAULT '';
ALTER TABLE temporary_bans ADD COLUMN score INTEGER NOT NULL DEFAULT 0;
ALTER TABLE temporary_bans ADD COLUMN reason TEXT NOT NULL DEFAULT '';
ALTER TABLE temporary_bans ADD COLUMN actor TEXT NOT NULL DEFAULT '';
