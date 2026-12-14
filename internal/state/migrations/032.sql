DROP TRIGGER bound_audit;
DROP INDEX audit_time;
ALTER TABLE settings ADD COLUMN audit_days INTEGER NOT NULL DEFAULT 90 CHECK(audit_days BETWEEN 1 AND 3650);
ALTER TABLE settings ADD COLUMN audit_mode TEXT NOT NULL DEFAULT 'prune' CHECK(audit_mode IN ('keep','archive','prune'));
CREATE INDEX audit_retention ON audit(occurred_at,id);
