CREATE TABLE traffic_policy_revisions (
 id INTEGER PRIMARY KEY,
 scope TEXT NOT NULL,
 version INTEGER NOT NULL,
 actor TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 action TEXT NOT NULL CHECK (action IN ('save', 'rollback')),
 restored_from INTEGER,
 previous_settings TEXT NOT NULL,
 settings TEXT NOT NULL,
 UNIQUE(scope, version)
) STRICT;
CREATE INDEX traffic_policy_revisions_scope_version ON traffic_policy_revisions(scope, version DESC);
