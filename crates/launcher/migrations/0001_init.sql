-- Initial schema for neosco-launcher state database (Step 2).

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL CHECK(json_valid(value)),
    source TEXT NOT NULL CHECK(source IN ('env_seed', 'user')),
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS environments (
    slug TEXT PRIMARY KEY,
    alias TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    group_name TEXT,
    domains_json TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(domains_json)),
    default_app TEXT,
    channel TEXT NOT NULL DEFAULT 'stable',
    canonical_domain_only INTEGER NOT NULL DEFAULT 0,
    public_status_visible INTEGER NOT NULL DEFAULT 1,
    desired_state TEXT NOT NULL DEFAULT 'STOPPED' CHECK(desired_state IN ('RUNNING', 'STOPPED')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS apps (
    id TEXT PRIMARY KEY,
    environment TEXT NOT NULL REFERENCES environments(slug) ON DELETE CASCADE,
    name TEXT NOT NULL,
    alias TEXT NOT NULL,
    display_name TEXT,
    domains_json TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(domains_json)),
    kind TEXT NOT NULL CHECK(kind IN ('database', 'process', 'static')),
    provider TEXT,
    settings_json TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(settings_json)),
    desired_state TEXT NOT NULL DEFAULT 'STOPPED' CHECK(desired_state IN ('RUNNING', 'STOPPED')),
    public_status_visible INTEGER NOT NULL DEFAULT 1,
    canonical_domain_only INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(environment, name),
    UNIQUE(environment, alias)
);

CREATE TABLE IF NOT EXISTS maintenance_windows (
    id TEXT PRIMARY KEY,
    environment TEXT NOT NULL REFERENCES environments(slug) ON DELETE CASCADE,
    starts_at TEXT NOT NULL,
    ends_at TEXT NOT NULL,
    message TEXT NOT NULL,
    allowed_ips_json TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(allowed_ips_json)),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS app_maintenance (
    app_id TEXT PRIMARY KEY REFERENCES apps(id) ON DELETE CASCADE,
    enabled INTEGER NOT NULL DEFAULT 0,
    message TEXT NOT NULL DEFAULT '',
    retry_after_seconds INTEGER NOT NULL DEFAULT 300,
    starts_at TEXT,
    ends_at TEXT,
    allowed_ips_json TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(allowed_ips_json)),
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS secrets (
    environment TEXT NOT NULL REFERENCES environments(slug) ON DELETE CASCADE,
    name TEXT NOT NULL,
    encrypted_value TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY(environment, name)
);

CREATE TABLE IF NOT EXISTS port_blocks (
    environment TEXT PRIMARY KEY REFERENCES environments(slug) ON DELETE CASCADE,
    block_index INTEGER NOT NULL UNIQUE,
    base_port INTEGER NOT NULL UNIQUE,
    block_size INTEGER NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(details_json))
);

CREATE INDEX IF NOT EXISTS idx_audit_log_ts ON audit_log(ts);
CREATE INDEX IF NOT EXISTS idx_apps_environment ON apps(environment);
