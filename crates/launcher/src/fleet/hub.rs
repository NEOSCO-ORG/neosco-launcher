use std::collections::HashSet;
use std::fmt;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sqlx::Row;
use sqlx::sqlite::SqliteRow;
use uuid::Uuid;

use crate::crypto::{MasterKey, open_str, seal_str};
use crate::state::{StateStore, now_utc_rfc3339};

use super::FleetError;
use super::relay::sanitize_hub_label;

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_TEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Input payload to link a new remote spoke launcher on the hub (`POST /fleet/nodes`).
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateFleetNodeRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub display_name: String,
    #[serde(default, alias = "group")]
    pub group_name: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub url: String,
    #[serde(default)]
    pub ca_pem: Option<String>,
    #[serde(default)]
    pub allow_insecure_http: bool,
    pub relay_token: String,
}

impl fmt::Debug for CreateFleetNodeRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateFleetNodeRequest")
            .field("id", &self.id)
            .field("display_name", &self.display_name)
            .field("group_name", &self.group_name)
            .field("tags", &self.tags)
            .field("url", &self.url)
            .field(
                "has_custom_ca",
                &self.ca_pem.as_ref().is_some_and(|p| !p.trim().is_empty()),
            )
            .field("allow_insecure_http", &self.allow_insecure_http)
            .field("relay_token", &"[REDACTED]")
            .finish()
    }
}

/// Input payload to update a linked remote spoke launcher on the hub (`PUT /fleet/nodes/{id}`).
///
/// Leaving `relay_token` as `None` or blank preserves the existing encrypted token in SQLite.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateFleetNodeRequest {
    pub display_name: String,
    #[serde(default, alias = "group")]
    pub group_name: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub url: String,
    #[serde(default)]
    pub ca_pem: Option<String>,
    #[serde(default)]
    pub allow_insecure_http: bool,
    #[serde(default)]
    pub relay_token: Option<String>,
}

impl fmt::Debug for UpdateFleetNodeRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpdateFleetNodeRequest")
            .field("display_name", &self.display_name)
            .field("group_name", &self.group_name)
            .field("tags", &self.tags)
            .field("url", &self.url)
            .field(
                "has_custom_ca",
                &self.ca_pem.as_ref().is_some_and(|p| !p.trim().is_empty()),
            )
            .field("allow_insecure_http", &self.allow_insecure_http)
            .field(
                "relay_token_provided",
                &self
                    .relay_token
                    .as_deref()
                    .is_some_and(|t| !t.trim().is_empty()),
            )
            .finish()
    }
}

/// Public API-safe DTO for a linked remote launcher (NEVER contains plaintext or encrypted token).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FleetNodeSummary {
    pub id: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_name: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_pem: Option<String>,
    pub has_custom_ca: bool,
    pub allow_insecure_http: bool,
    pub token_set: bool,
    pub created_at: String,
    pub updated_at: String,
}

/// Result returned by [`test_fleet_node`] (`POST /fleet/nodes/{id}/test`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FleetNodeTestResult {
    pub node_id: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    pub latency_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_version: Option<String>,
    pub message: String,
}

/// Internal runtime-only representation of a linked node with its decrypted relay token.
#[derive(Clone)]
pub struct DecryptedFleetNode {
    pub id: String,
    pub display_name: String,
    pub group_name: Option<String>,
    pub tags: Vec<String>,
    pub url: String,
    pub ca_pem: Option<String>,
    pub allow_insecure_http: bool,
    pub relay_token: String,
}

impl fmt::Debug for DecryptedFleetNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecryptedFleetNode")
            .field("id", &self.id)
            .field("display_name", &self.display_name)
            .field("group_name", &self.group_name)
            .field("tags", &self.tags)
            .field("url", &self.url)
            .field("has_custom_ca", &self.ca_pem.is_some())
            .field("allow_insecure_http", &self.allow_insecure_http)
            .field("relay_token", &"[REDACTED]")
            .finish()
    }
}

/// Validates and normalizes a spoke URL, enforcing HTTPS unless `allow_insecure_http` is `true`.
pub fn validate_spoke_url(raw_url: &str, allow_insecure_http: bool) -> Result<String, FleetError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err(FleetError::Validation(
            "spoke URL must not be empty".to_owned(),
        ));
    }

    let parsed = url::Url::parse(trimmed)
        .map_err(|err| FleetError::Validation(format!("invalid spoke URL: {err}")))?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(FleetError::Validation(
            "spoke URL must not embed credentials".to_owned(),
        ));
    }

    match parsed.scheme() {
        "https" => {}
        "http" => {
            if !allow_insecure_http {
                return Err(FleetError::Validation(
                    "plain http:// spoke URLs are rejected unless allowInsecureHttp is enabled"
                        .to_owned(),
                ));
            }
        }
        other => {
            return Err(FleetError::Validation(format!(
                "unsupported spoke URL scheme '{other}'; expected https or http"
            )));
        }
    }

    if parsed.host_str().is_none() {
        return Err(FleetError::Validation(
            "spoke URL must include a host".to_owned(),
        ));
    }

    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(FleetError::Validation(
            "spoke base URL must not include a query string or fragment".to_owned(),
        ));
    }

    let normalized = parsed.as_str().trim_end_matches('/').to_owned();
    Ok(normalized)
}

/// Validates an optional custom CA PEM certificate using `rustls_pemfile` and
/// `reqwest::Certificate::from_pem`.
pub fn validate_ca_pem(ca_pem: Option<&str>) -> Result<Option<String>, FleetError> {
    let Some(raw) = ca_pem else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let mut reader = std::io::Cursor::new(trimmed.as_bytes());
    let mut cert_count = 0usize;
    for item in rustls_pemfile::certs(&mut reader) {
        item.map_err(|err| {
            FleetError::Validation(format!("invalid custom CA PEM certificate: {err}"))
        })?;
        cert_count += 1;
    }
    if cert_count == 0 {
        return Err(FleetError::Validation(
            "custom CA PEM must contain at least one CERTIFICATE block".to_owned(),
        ));
    }
    reqwest::Certificate::from_pem(trimmed.as_bytes()).map_err(|err| {
        FleetError::Validation(format!("invalid custom CA PEM certificate: {err}"))
    })?;
    Ok(Some(trimmed.to_owned()))
}

/// Builds a per-node `reqwest::Client`, attaching an optional custom CA certificate and
/// respecting `no_proxy` (always recommended for loopback tests).
pub fn build_node_http_client(
    ca_pem: Option<&str>,
    no_proxy: bool,
    timeout: Option<Duration>,
) -> Result<reqwest::Client, FleetError> {
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(DEFAULT_CONNECT_TIMEOUT);

    if no_proxy {
        builder = builder.no_proxy();
    }

    if let Some(t) = timeout {
        builder = builder.timeout(t);
    }

    if let Some(pem) = ca_pem.map(str::trim).filter(|s| !s.is_empty()) {
        let cert = reqwest::Certificate::from_pem(pem.as_bytes()).map_err(|err| {
            FleetError::Validation(format!("invalid custom CA PEM certificate: {err}"))
        })?;
        builder = builder.add_root_certificate(cert);
    }

    builder.build().map_err(FleetError::from)
}

/// Creates a linked spoke node in `fleet_nodes` with its relay token encrypted at rest.
pub async fn create_fleet_node(
    store: &StateStore,
    master_key: &MasterKey,
    req: CreateFleetNodeRequest,
) -> Result<FleetNodeSummary, FleetError> {
    let display_name = validate_display_name(&req.display_name)?;
    let url = validate_spoke_url(&req.url, req.allow_insecure_http)?;
    let ca_pem = validate_ca_pem(req.ca_pem.as_deref())?;
    let group_name = normalize_optional_text(req.group_name.as_deref());
    let tags = normalize_tags(req.tags);

    let token = req.relay_token.trim();
    if token.is_empty() {
        return Err(FleetError::Validation(
            "relayToken is required when linking a fleet node".to_owned(),
        ));
    }

    let id = match req.id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(custom) => {
            validate_node_id(custom)?;
            custom.to_owned()
        }
        None => Uuid::new_v4().to_string(),
    };

    let existing = sqlx::query("SELECT 1 FROM fleet_nodes WHERE id = ?")
        .bind(&id)
        .fetch_optional(store.pool())
        .await?;
    if existing.is_some() {
        return Err(FleetError::Conflict(format!(
            "fleet node '{id}' already exists"
        )));
    }

    let encrypted_relay_token = seal_str(master_key, token)?;
    let tags_json = serde_json::to_string(&tags)?;
    let now = now_utc_rfc3339();

    sqlx::query(
        "INSERT INTO fleet_nodes (\
           id, display_name, group_name, tags_json, url, ca_pem, allow_insecure_http, \
           encrypted_relay_token, created_at, updated_at\
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&display_name)
    .bind(&group_name)
    .bind(&tags_json)
    .bind(&url)
    .bind(&ca_pem)
    .bind(i64::from(req.allow_insecure_http))
    .bind(&encrypted_relay_token)
    .bind(&now)
    .bind(&now)
    .execute(store.pool())
    .await?;

    get_fleet_node(store, &id)
        .await?
        .ok_or_else(|| FleetError::NotFound(id))
}

/// Fetches a single linked node summary (never exposes encrypted or plaintext relay token).
pub async fn get_fleet_node(
    store: &StateStore,
    id: &str,
) -> Result<Option<FleetNodeSummary>, FleetError> {
    let row = sqlx::query(
        "SELECT id, display_name, group_name, tags_json, url, ca_pem, allow_insecure_http, \
                encrypted_relay_token, created_at, updated_at \
         FROM fleet_nodes WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(store.pool())
    .await?;

    row.as_ref().map(decode_summary_row).transpose()
}

/// Lists all linked nodes ordered deterministically by `display_name, id`.
pub async fn list_fleet_nodes(store: &StateStore) -> Result<Vec<FleetNodeSummary>, FleetError> {
    let rows = sqlx::query(
        "SELECT id, display_name, group_name, tags_json, url, ca_pem, allow_insecure_http, \
                encrypted_relay_token, created_at, updated_at \
         FROM fleet_nodes ORDER BY display_name ASC, id ASC",
    )
    .fetch_all(store.pool())
    .await?;

    rows.iter().map(decode_summary_row).collect()
}

/// Updates an existing linked node (`PUT /fleet/nodes/{id}`).
///
/// If `req.relay_token` is `None` or blank/whitespace, the existing encrypted relay token in SQLite
/// is preserved.
pub async fn update_fleet_node(
    store: &StateStore,
    master_key: &MasterKey,
    id: &str,
    req: UpdateFleetNodeRequest,
) -> Result<FleetNodeSummary, FleetError> {
    let existing_row = sqlx::query("SELECT encrypted_relay_token FROM fleet_nodes WHERE id = ?")
        .bind(id)
        .fetch_optional(store.pool())
        .await?
        .ok_or_else(|| FleetError::NotFound(id.to_owned()))?;
    let existing_encrypted_token: String = existing_row.try_get("encrypted_relay_token")?;

    let display_name = validate_display_name(&req.display_name)?;
    let url = validate_spoke_url(&req.url, req.allow_insecure_http)?;
    let ca_pem = validate_ca_pem(req.ca_pem.as_deref())?;
    let group_name = normalize_optional_text(req.group_name.as_deref());
    let tags = normalize_tags(req.tags);
    let tags_json = serde_json::to_string(&tags)?;

    let encrypted_relay_token = match req
        .relay_token
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
    {
        Some(new_token) => seal_str(master_key, new_token)?,
        None => existing_encrypted_token,
    };

    let now = now_utc_rfc3339();
    sqlx::query(
        "UPDATE fleet_nodes SET \
           display_name = ?, group_name = ?, tags_json = ?, url = ?, ca_pem = ?, \
           allow_insecure_http = ?, encrypted_relay_token = ?, updated_at = ? \
         WHERE id = ?",
    )
    .bind(&display_name)
    .bind(&group_name)
    .bind(&tags_json)
    .bind(&url)
    .bind(&ca_pem)
    .bind(i64::from(req.allow_insecure_http))
    .bind(&encrypted_relay_token)
    .bind(&now)
    .bind(id)
    .execute(store.pool())
    .await?;

    get_fleet_node(store, id)
        .await?
        .ok_or_else(|| FleetError::NotFound(id.to_owned()))
}

/// Deletes a linked node from `fleet_nodes`. Returns `true` if a row was deleted.
pub async fn delete_fleet_node(store: &StateStore, id: &str) -> Result<bool, FleetError> {
    let res = sqlx::query("DELETE FROM fleet_nodes WHERE id = ?")
        .bind(id)
        .execute(store.pool())
        .await?;
    Ok(res.rows_affected() > 0)
}

/// Internal-only: loads and decrypts a single linked node for outbound relay calls.
pub async fn load_decrypted_fleet_node(
    store: &StateStore,
    master_key: &MasterKey,
    id: &str,
) -> Result<DecryptedFleetNode, FleetError> {
    let row = sqlx::query(
        "SELECT id, display_name, group_name, tags_json, url, ca_pem, allow_insecure_http, \
                encrypted_relay_token \
         FROM fleet_nodes WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(store.pool())
    .await?
    .ok_or_else(|| FleetError::NotFound(id.to_owned()))?;

    decode_decrypted_row(&row, master_key)
}

/// Internal-only: loads and decrypts all linked nodes for fleet polling or bulk updates.
pub async fn load_all_decrypted_fleet_nodes(
    store: &StateStore,
    master_key: &MasterKey,
) -> Result<Vec<DecryptedFleetNode>, FleetError> {
    let rows = sqlx::query(
        "SELECT id, display_name, group_name, tags_json, url, ca_pem, allow_insecure_http, \
                encrypted_relay_token \
         FROM fleet_nodes ORDER BY display_name ASC, id ASC",
    )
    .fetch_all(store.pool())
    .await?;

    rows.iter()
        .map(|row| decode_decrypted_row(row, master_key))
        .collect()
}

/// Tests reachability and relay bearer authentication against a linked spoke node.
pub async fn test_fleet_node(
    store: &StateStore,
    master_key: &MasterKey,
    id: &str,
    hub_label: Option<&str>,
    no_proxy: bool,
) -> Result<FleetNodeTestResult, FleetError> {
    let node = load_decrypted_fleet_node(store, master_key, id).await?;
    // Enforce URL scheme policy defensively even if DB row was modified manually.
    let base_url = validate_spoke_url(&node.url, node.allow_insecure_http)?;
    let client =
        build_node_http_client(node.ca_pem.as_deref(), no_proxy, Some(DEFAULT_TEST_TIMEOUT))?;
    let effective_hub_label = sanitize_hub_label(hub_label.unwrap_or("hub"));

    let start = Instant::now();
    let session_url = format!("{base_url}/neosco-launcher/api/v1/auth/session");
    let first = send_test_probe(
        &client,
        &session_url,
        &node.relay_token,
        &effective_hub_label,
    )
    .await;

    let outcome = match first {
        Ok(resp) if resp.status() == reqwest::StatusCode::NOT_FOUND => {
            let live_url = format!("{base_url}/neosco-launcher/api/v1/observability/live");
            send_test_probe(&client, &live_url, &node.relay_token, &effective_hub_label).await
        }
        other => other,
    };

    let latency_ms = start.elapsed().as_millis() as u64;

    match outcome {
        Ok(resp) => {
            let status = resp.status();
            let header_version = resp
                .headers()
                .get("x-neosco-version")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);

            let body_json = resp.json::<serde_json::Value>().await.ok();
            let remote_version =
                header_version.or_else(|| body_json.as_ref().and_then(extract_version_from_json));

            if status.is_success() {
                Ok(FleetNodeTestResult {
                    node_id: node.id,
                    ok: true,
                    status_code: Some(status.as_u16()),
                    latency_ms,
                    remote_version,
                    message: "spoke reachable and relay authentication succeeded".to_owned(),
                })
            } else if status == reqwest::StatusCode::UNAUTHORIZED
                || status == reqwest::StatusCode::FORBIDDEN
            {
                let detail = body_json
                    .as_ref()
                    .and_then(|v| v.get("message").and_then(|m| m.as_str()))
                    .unwrap_or("relay authentication rejected by spoke");
                Ok(FleetNodeTestResult {
                    node_id: node.id,
                    ok: false,
                    status_code: Some(status.as_u16()),
                    latency_ms,
                    remote_version,
                    message: format!("HTTP {}: {detail}", status.as_u16()),
                })
            } else {
                Ok(FleetNodeTestResult {
                    node_id: node.id,
                    ok: false,
                    status_code: Some(status.as_u16()),
                    latency_ms,
                    remote_version,
                    message: format!("spoke returned unexpected HTTP {}", status.as_u16()),
                })
            }
        }
        Err(err) => Ok(FleetNodeTestResult {
            node_id: node.id,
            ok: false,
            status_code: None,
            latency_ms,
            remote_version: None,
            message: format!("connection failed: {}", err.without_url()),
        }),
    }
}

async fn send_test_probe(
    client: &reqwest::Client,
    url: &str,
    token: &str,
    hub_label: &str,
) -> Result<reqwest::Response, reqwest::Error> {
    client
        .get(url)
        .bearer_auth(token)
        .header("X-Neosco-Relay-Hub", hub_label)
        .send()
        .await
}

pub(crate) fn extract_version_from_json(value: &serde_json::Value) -> Option<String> {
    for key in ["launcherVersion", "version", "currentVersion"] {
        if let Some(v) = value
            .get(key)
            .and_then(|item| item.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(v.to_owned());
        }
    }
    None
}

fn validate_display_name(raw: &str) -> Result<String, FleetError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(FleetError::Validation(
            "displayName must not be empty".to_owned(),
        ));
    }
    if trimmed.contains('\0') {
        return Err(FleetError::Validation(
            "displayName must not contain NUL bytes".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

fn validate_node_id(id: &str) -> Result<(), FleetError> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(FleetError::Validation(
            "fleet node id must contain only ASCII letters, digits, '-', '_', or '.'".to_owned(),
        ));
    }
    Ok(())
}

fn normalize_optional_text(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn normalize_tags(tags: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for tag in tags {
        let trimmed = tag.trim();
        if trimmed.is_empty() {
            continue;
        }
        if seen.insert(trimmed.to_owned()) {
            out.push(trimmed.to_owned());
        }
    }
    out
}

fn decode_summary_row(row: &SqliteRow) -> Result<FleetNodeSummary, FleetError> {
    let tags_raw: String = row.try_get("tags_json")?;
    let tags: Vec<String> = serde_json::from_str(&tags_raw)?;
    let ca_pem: Option<String> = row.try_get("ca_pem")?;
    let ca_pem = ca_pem.filter(|p| !p.trim().is_empty());
    let has_custom_ca = ca_pem.is_some();
    let allow_insecure_raw: i64 = row.try_get("allow_insecure_http")?;
    let encrypted_token: String = row.try_get("encrypted_relay_token")?;

    Ok(FleetNodeSummary {
        id: row.try_get("id")?,
        display_name: row.try_get("display_name")?,
        group_name: row.try_get("group_name")?,
        tags,
        url: row.try_get("url")?,
        ca_pem,
        has_custom_ca,
        allow_insecure_http: allow_insecure_raw != 0,
        token_set: !encrypted_token.trim().is_empty(),
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

fn decode_decrypted_row(
    row: &SqliteRow,
    master_key: &MasterKey,
) -> Result<DecryptedFleetNode, FleetError> {
    let tags_raw: String = row.try_get("tags_json")?;
    let tags: Vec<String> = serde_json::from_str(&tags_raw)?;
    let ca_pem: Option<String> = row.try_get("ca_pem")?;
    let ca_pem = ca_pem.filter(|p| !p.trim().is_empty());
    let allow_insecure_raw: i64 = row.try_get("allow_insecure_http")?;
    let encrypted_token: String = row.try_get("encrypted_relay_token")?;
    let relay_token = open_str(master_key, &encrypted_token)?;

    Ok(DecryptedFleetNode {
        id: row.try_get("id")?,
        display_name: row.try_get("display_name")?,
        group_name: row.try_get("group_name")?,
        tags,
        url: row.try_get("url")?,
        ca_pem,
        allow_insecure_http: allow_insecure_raw != 0,
        relay_token,
    })
}
