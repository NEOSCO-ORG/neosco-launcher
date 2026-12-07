-- Wave 1 runtime, observability alerting, and SecOps state tables.

CREATE TABLE IF NOT EXISTS process_runtime (
    app_id             TEXT PRIMARY KEY REFERENCES apps(id) ON DELETE CASCADE,
    pid                INTEGER NOT NULL,
    start_time_secs    INTEGER NOT NULL,
    port               INTEGER,
    config_fingerprint TEXT NOT NULL,
    job_name           TEXT,
    state              TEXT NOT NULL CHECK (state IN ('STARTING','RUNNING','UNHEALTHY','CRASH_LOOP','STOPPING','STOPPED')),
    started_at         TEXT NOT NULL,
    updated_at         TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alert_webhooks (
    name             TEXT PRIMARY KEY,
    kind             TEXT NOT NULL CHECK (kind IN ('slack','discord','teams','generic_json')),
    encrypted_url    TEXT NOT NULL,
    encrypted_secret TEXT,
    events_json      TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(events_json)),
    cooldown_seconds INTEGER NOT NULL DEFAULT 300,
    enabled          INTEGER NOT NULL DEFAULT 1,
    created_at       TEXT NOT NULL,
    updated_at       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS security_rules (
    id           TEXT PRIMARY KEY,
    kind         TEXT NOT NULL,
    target_scope TEXT NOT NULL CHECK (target_scope IN ('global','environments','apps')),
    target_json  TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(target_json)),
    config_json  TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(config_json)),
    enabled      INTEGER NOT NULL DEFAULT 1,
    created_at   TEXT NOT NULL,
    updated_at   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS security_bans (
    id         TEXT PRIMARY KEY,
    cidr       TEXT NOT NULL UNIQUE,
    source     TEXT NOT NULL CHECK (source IN ('manual','auto_ban','crowdsec')),
    reason     TEXT NOT NULL,
    expires_at TEXT,
    hits       INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_security_bans_expires ON security_bans(expires_at);

CREATE TABLE IF NOT EXISTS security_error_pages (
    id            TEXT PRIMARY KEY,
    scope         TEXT NOT NULL CHECK (scope IN ('global','environment','app')),
    target        TEXT NOT NULL,
    status_code   INTEGER NOT NULL,
    template_html TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    UNIQUE(scope, target, status_code)
);

CREATE TABLE IF NOT EXISTS admin_auth (
    id                    INTEGER PRIMARY KEY CHECK (id = 1),
    password_hash         TEXT,
    totp_secret_encrypted TEXT,
    totp_enabled          INTEGER NOT NULL DEFAULT 0,
    recovery_codes_json   TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(recovery_codes_json)),
    updated_at            TEXT NOT NULL
);
