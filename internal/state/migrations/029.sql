ALTER TABLE applications ADD COLUMN supervision TEXT NOT NULL DEFAULT '{}';
ALTER TABLE applications ADD COLUMN recovery TEXT NOT NULL DEFAULT '{}';
