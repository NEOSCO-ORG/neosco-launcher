-- Wave 2 release sources, artifacts, database backups, fleet nodes, and web auth sessions.

CREATE TABLE IF NOT EXISTS release_sources (
    name            TEXT PRIMARY KEY,
    url             TEXT NOT NULL,
    encrypted_token TEXT,
    is_default      INTEGER NOT NULL DEFAULT 0,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS release_sequence_state (
    source_name   TEXT NOT NULL,
    component     TEXT NOT NULL,
    last_sequence INTEGER NOT NULL,
    updated_at    TEXT NOT NULL,
    PRIMARY KEY (source_name, component)
);

CREATE TABLE IF NOT EXISTS installed_artifacts (
    id                  TEXT PRIMARY KEY,
    app_id              TEXT NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    version             TEXT NOT NULL,
    artifact_component  TEXT NOT NULL,
    sha256              TEXT NOT NULL,
    extracted_path      TEXT NOT NULL,
    data_schema_version TEXT,
    active              INTEGER NOT NULL DEFAULT 0,
    installed_at        TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_installed_artifacts_app_active
    ON installed_artifacts(app_id, active);

CREATE TABLE IF NOT EXISTS backup_policies (
    app_id          TEXT PRIMARY KEY REFERENCES apps(id) ON DELETE CASCADE,
    enabled         INTEGER NOT NULL DEFAULT 0,
    cron_expr       TEXT NOT NULL DEFAULT '0 2 * * *',
    retention_count INTEGER NOT NULL DEFAULT 7,
    encrypt         INTEGER NOT NULL DEFAULT 0,
    updated_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS backup_keys (
    app_id        TEXT PRIMARY KEY REFERENCES apps(id) ON DELETE CASCADE,
    encrypted_key TEXT NOT NULL,
    salt_b64      TEXT NOT NULL,
    updated_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS backup_records (
    id            TEXT PRIMARY KEY,
    app_id        TEXT NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    provider      TEXT NOT NULL,
    file_path     TEXT NOT NULL,
    sha256        TEXT NOT NULL,
    encrypted     INTEGER NOT NULL DEFAULT 0,
    size_bytes    INTEGER NOT NULL DEFAULT 0,
    status        TEXT NOT NULL CHECK (status IN ('completed','failed','restoring')),
    error_message TEXT,
    created_at    TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_backup_records_app_created
    ON backup_records(app_id, created_at DESC);

CREATE TABLE IF NOT EXISTS fleet_nodes (
    id                    TEXT PRIMARY KEY,
    display_name          TEXT NOT NULL,
    group_name            TEXT,
    tags_json             TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(tags_json)),
    url                   TEXT NOT NULL,
    ca_pem                TEXT,
    allow_insecure_http   INTEGER NOT NULL DEFAULT 0,
    encrypted_relay_token TEXT NOT NULL,
    created_at            TEXT NOT NULL,
    updated_at            TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_sessions (
    token_hash   TEXT PRIMARY KEY,
    created_at   TEXT NOT NULL,
    expires_at   TEXT NOT NULL,
    last_seen_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_auth_sessions_expires
    ON auth_sessions(expires_at);

CREATE TABLE IF NOT EXISTS auth_one_time_tokens (
    token_hash TEXT PRIMARY KEY,
    expires_at TEXT NOT NULL,
    used       INTEGER NOT NULL DEFAULT 0
);
