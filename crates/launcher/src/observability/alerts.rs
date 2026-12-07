use std::fmt;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::Sha256;
use sqlx::{Row, SqlitePool};
use thiserror::Error;

use crate::crypto::{MasterKey, open_str, seal_str};
use crate::state::now_utc_rfc3339;

type HmacSha256 = Hmac<Sha256>;

pub const DEFAULT_COOLDOWN_SECONDS: u64 = 300;
pub const SIGNATURE_HEADER_NAME: &str = "X-Neosco-Signature-256";

/// Supported built-in webhook delivery formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookKind {
    Slack,
    Discord,
    Teams,
    GenericJson,
}

impl WebhookKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Slack => "slack",
            Self::Discord => "discord",
            Self::Teams => "teams",
            Self::GenericJson => "generic_json",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, AlertError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "slack" => Ok(Self::Slack),
            "discord" => Ok(Self::Discord),
            "teams" => Ok(Self::Teams),
            "generic_json" | "genericjson" => Ok(Self::GenericJson),
            other => Err(AlertError::InvalidInput(format!(
                "unsupported webhook kind '{other}'"
            ))),
        }
    }
}

/// Critical operational alert events supported by built-in webhook alerting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertEventKind {
    AppCrashLoop,
    HealthCheckFailed,
    BackupFailed,
    LowDiskSpace,
    TlsCertExpiring,
    #[serde(rename = "secops_burst")]
    SecOpsBurst,
}

impl AlertEventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AppCrashLoop => "app_crash_loop",
            Self::HealthCheckFailed => "health_check_failed",
            Self::BackupFailed => "backup_failed",
            Self::LowDiskSpace => "low_disk_space",
            Self::TlsCertExpiring => "tls_cert_expiring",
            Self::SecOpsBurst => "secops_burst",
        }
    }
}

/// Severity level included in alert payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AlertSeverity {
    Info,
    Warning,
    Critical,
}

impl AlertSeverity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }
}

/// Critical alert event payload dispatched to matching webhook targets.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlertEvent {
    pub kind: AlertEventKind,
    pub severity: AlertSeverity,
    pub title: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    pub scope_key: String,
    pub timestamp: String,
    #[serde(default)]
    pub details: Value,
}

impl AlertEvent {
    pub fn new(
        kind: AlertEventKind,
        severity: AlertSeverity,
        title: impl Into<String>,
        message: impl Into<String>,
        environment: Option<String>,
        app: Option<String>,
        details: Value,
    ) -> Self {
        let scope_key = format!(
            "{}:{}",
            environment.as_deref().unwrap_or("*"),
            app.as_deref().unwrap_or("*")
        );
        Self {
            kind,
            severity,
            title: title.into(),
            message: message.into(),
            environment,
            app,
            scope_key,
            timestamp: now_utc_rfc3339(),
            details,
        }
    }
}

/// Write-only input payload to create or update an alert webhook target.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlertWebhookUpsert {
    pub name: String,
    pub kind: WebhookKind,
    pub url: String,
    #[serde(default)]
    pub signing_secret: Option<String>,
    #[serde(default)]
    pub events: Vec<AlertEventKind>,
    #[serde(default = "default_cooldown_seconds")]
    pub cooldown_seconds: u64,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
}

fn default_cooldown_seconds() -> u64 {
    DEFAULT_COOLDOWN_SECONDS
}

fn default_enabled() -> bool {
    true
}

impl fmt::Debug for AlertWebhookUpsert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AlertWebhookUpsert")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("url", &"[REDACTED]")
            .field("secret_set", &self.signing_secret.is_some())
            .field("events", &self.events)
            .field("cooldown_seconds", &self.cooldown_seconds)
            .field("enabled", &self.enabled)
            .finish()
    }
}

/// API-safe public representation of an alert webhook target (never exposes URL or secret).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlertTargetPublic {
    pub name: String,
    pub kind: WebhookKind,
    pub url_set: bool,
    pub secret_set: bool,
    pub events: Vec<AlertEventKind>,
    pub cooldown_seconds: u64,
    pub enabled: bool,
    pub created_at: String,
    pub updated_at: String,
}

/// Internal runtime representation of a decrypted alert webhook target.
#[derive(Clone)]
pub struct AlertTarget {
    pub name: String,
    pub kind: WebhookKind,
    pub url: String,
    pub signing_secret: Option<String>,
    pub events: Vec<AlertEventKind>,
    pub cooldown_seconds: u64,
    pub enabled: bool,
}

impl fmt::Debug for AlertTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AlertTarget")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("url", &"[REDACTED]")
            .field("secret_set", &self.signing_secret.is_some())
            .field("events", &self.events)
            .field("cooldown_seconds", &self.cooldown_seconds)
            .field("enabled", &self.enabled)
            .finish()
    }
}

impl AlertTarget {
    /// Returns `true` if `enabled` and either `events` is empty (subscribed to all) or contains
    /// `kind`.
    pub fn subscribes_to(&self, kind: AlertEventKind) -> bool {
        self.enabled && (self.events.is_empty() || self.events.contains(&kind))
    }
}

/// Delivery outcome for a single webhook target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetDeliveryOutcome {
    pub target_name: String,
    pub status: DeliveryStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryStatus {
    Sent,
    SkippedCooldown,
    SkippedUnsubscribed,
    Failed,
}

/// Aggregated report returned by [`AlertDispatcher::dispatch_alert`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DispatchReport {
    pub outcomes: Vec<TargetDeliveryOutcome>,
}

/// Errors returned by alert webhook storage or delivery.
#[derive(Debug, Error)]
pub enum AlertError {
    #[error("invalid alert webhook input: {0}")]
    InvalidInput(String),

    #[error("alert webhook '{0}' not found")]
    NotFound(String),

    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("cryptographic error: {0}")]
    Crypto(#[from] crate::crypto::CryptoError),

    #[error("webhook HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),

    #[error("webhook endpoint returned HTTP {status}: {body}")]
    RemoteStatus { status: u16, body: String },
}

fn validate_webhook_input(input: &AlertWebhookUpsert) -> Result<(), AlertError> {
    if input.name.trim().is_empty() || input.name.trim() != input.name {
        return Err(AlertError::InvalidInput(
            "webhook name must be non-empty without leading/trailing whitespace".to_owned(),
        ));
    }
    let trimmed_url = input.url.trim();
    let parsed = url::Url::parse(trimmed_url)
        .map_err(|err| AlertError::InvalidInput(format!("invalid webhook URL: {err}")))?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err(AlertError::InvalidInput(format!(
            "webhook URL scheme '{}' must be http or https",
            parsed.scheme()
        )));
    }
    Ok(())
}

/// Creates or updates an `alert_webhooks` row with AES-256-GCM encrypted URL and optional signing
/// secret.
pub async fn upsert_alert_webhook(
    pool: &SqlitePool,
    master_key: &MasterKey,
    input: &AlertWebhookUpsert,
) -> Result<AlertTargetPublic, AlertError> {
    validate_webhook_input(input)?;
    let encrypted_url = seal_str(master_key, input.url.trim())?;
    let encrypted_secret = match input
        .signing_secret
        .as_ref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        Some(secret) => Some(seal_str(master_key, secret)?),
        None => None,
    };
    let events_json = serde_json::to_string(&input.events)?;
    let now = now_utc_rfc3339();
    let cooldown = i64::try_from(input.cooldown_seconds).unwrap_or(i64::MAX);
    let enabled_int: i64 = if input.enabled { 1 } else { 0 };

    sqlx::query(
        "INSERT INTO alert_webhooks \
         (name, kind, encrypted_url, encrypted_secret, events_json, cooldown_seconds, enabled, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) \
         ON CONFLICT(name) DO UPDATE SET \
           kind = excluded.kind, \
           encrypted_url = excluded.encrypted_url, \
           encrypted_secret = excluded.encrypted_secret, \
           events_json = excluded.events_json, \
           cooldown_seconds = excluded.cooldown_seconds, \
           enabled = excluded.enabled, \
           updated_at = excluded.updated_at",
    )
    .bind(&input.name)
    .bind(input.kind.as_str())
    .bind(&encrypted_url)
    .bind(&encrypted_secret)
    .bind(&events_json)
    .bind(cooldown)
    .bind(enabled_int)
    .bind(&now)
    .bind(&now)
    .execute(pool)
    .await?;

    get_alert_webhook(pool, &input.name)
        .await?
        .ok_or_else(|| AlertError::NotFound(input.name.clone()))
}

fn decode_public_row(row: &sqlx::sqlite::SqliteRow) -> Result<AlertTargetPublic, AlertError> {
    let kind_raw: String = row.try_get("kind")?;
    let encrypted_url: String = row.try_get("encrypted_url")?;
    let encrypted_secret: Option<String> = row.try_get("encrypted_secret")?;
    let events_raw: String = row.try_get("events_json")?;
    let cooldown: i64 = row.try_get("cooldown_seconds")?;
    let enabled: i64 = row.try_get("enabled")?;

    Ok(AlertTargetPublic {
        name: row.try_get("name")?,
        kind: WebhookKind::parse(&kind_raw)?,
        url_set: !encrypted_url.is_empty(),
        secret_set: encrypted_secret.is_some_and(|s| !s.is_empty()),
        events: serde_json::from_str(&events_raw)?,
        cooldown_seconds: u64::try_from(cooldown).unwrap_or(0),
        enabled: enabled != 0,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

/// Lists alert webhooks returning metadata only (`urlSet`, `secretSet`, never secrets/URLs).
pub async fn list_alert_webhooks(pool: &SqlitePool) -> Result<Vec<AlertTargetPublic>, AlertError> {
    let rows = sqlx::query(
        "SELECT name, kind, encrypted_url, encrypted_secret, events_json, cooldown_seconds, enabled, created_at, updated_at \
         FROM alert_webhooks ORDER BY name ASC",
    )
    .fetch_all(pool)
    .await?;
    rows.iter().map(decode_public_row).collect()
}

/// Retrieves public metadata for a single alert webhook by name.
pub async fn get_alert_webhook(
    pool: &SqlitePool,
    name: &str,
) -> Result<Option<AlertTargetPublic>, AlertError> {
    let row = sqlx::query(
        "SELECT name, kind, encrypted_url, encrypted_secret, events_json, cooldown_seconds, enabled, created_at, updated_at \
         FROM alert_webhooks WHERE name = ?",
    )
    .bind(name)
    .fetch_optional(pool)
    .await?;
    row.as_ref().map(decode_public_row).transpose()
}

/// Deletes an alert webhook by name, returning `true` if a row was removed.
pub async fn delete_alert_webhook(pool: &SqlitePool, name: &str) -> Result<bool, AlertError> {
    let res = sqlx::query("DELETE FROM alert_webhooks WHERE name = ?")
        .bind(name)
        .execute(pool)
        .await?;
    Ok(res.rows_affected() > 0)
}

fn decrypt_target_row(
    row: &sqlx::sqlite::SqliteRow,
    master_key: &MasterKey,
) -> Result<AlertTarget, AlertError> {
    let kind_raw: String = row.try_get("kind")?;
    let encrypted_url: String = row.try_get("encrypted_url")?;
    let encrypted_secret: Option<String> = row.try_get("encrypted_secret")?;
    let events_raw: String = row.try_get("events_json")?;
    let cooldown: i64 = row.try_get("cooldown_seconds")?;
    let enabled: i64 = row.try_get("enabled")?;

    let url = open_str(master_key, &encrypted_url)?;
    let signing_secret = encrypted_secret
        .map(|enc| open_str(master_key, &enc))
        .transpose()?;

    Ok(AlertTarget {
        name: row.try_get("name")?,
        kind: WebhookKind::parse(&kind_raw)?,
        url,
        signing_secret,
        events: serde_json::from_str(&events_raw)?,
        cooldown_seconds: u64::try_from(cooldown).unwrap_or(0),
        enabled: enabled != 0,
    })
}

/// Internal-only: loads and decrypts all alert targets for dispatching notifications.
pub async fn load_alert_targets(
    pool: &SqlitePool,
    master_key: &MasterKey,
) -> Result<Vec<AlertTarget>, AlertError> {
    let rows = sqlx::query(
        "SELECT name, kind, encrypted_url, encrypted_secret, events_json, cooldown_seconds, enabled \
         FROM alert_webhooks ORDER BY name ASC",
    )
    .fetch_all(pool)
    .await?;
    rows.iter()
        .map(|row| decrypt_target_row(row, master_key))
        .collect()
}

/// Internal-only: loads and decrypts a single alert target by name (e.g. for `/test`).
pub async fn load_alert_target(
    pool: &SqlitePool,
    master_key: &MasterKey,
    name: &str,
) -> Result<Option<AlertTarget>, AlertError> {
    let row = sqlx::query(
        "SELECT name, kind, encrypted_url, encrypted_secret, events_json, cooldown_seconds, enabled \
         FROM alert_webhooks WHERE name = ?",
    )
    .bind(name)
    .fetch_optional(pool)
    .await?;
    row.as_ref()
        .map(|r| decrypt_target_row(r, master_key))
        .transpose()
}

// -----------------------------------------------------------------------------
// Webhook payload builders & HMAC-SHA256 signing
// -----------------------------------------------------------------------------

/// Builds a Slack Block Kit webhook payload (`{ "text", "blocks" }`).
pub fn build_slack_payload(event: &AlertEvent) -> Value {
    let scope = event.scope_key.as_str();
    let header_text = format!(
        "[{}] {}",
        event.severity.as_str().to_uppercase(),
        event.title
    );
    json!({
        "text": format!("{}: {}", header_text, event.message),
        "blocks": [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": header_text
                }
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": format!("*Event:* `{}`\n*Scope:* `{}`\n*Message:* {}", event.kind.as_str(), scope, event.message)
                }
            },
            {
                "type": "context",
                "elements": [
                    {
                        "type": "mrkdwn",
                        "text": format!("Timestamp: {}", event.timestamp)
                    }
                ]
            }
        ]
    })
}

/// Builds a Discord webhook payload (`{ "content", "embeds" }`).
pub fn build_discord_payload(event: &AlertEvent) -> Value {
    let color = match event.severity {
        AlertSeverity::Info => 0x0038_BDF8_u32,
        AlertSeverity::Warning => 0x00F5_9E0B_u32,
        AlertSeverity::Critical => 0x00EF_4444_u32,
    };
    json!({
        "content": format!("[{}] {}", event.severity.as_str().to_uppercase(), event.title),
        "embeds": [
            {
                "title": event.title,
                "description": event.message,
                "color": color,
                "fields": [
                    { "name": "Event", "value": event.kind.as_str(), "inline": true },
                    { "name": "Severity", "value": event.severity.as_str(), "inline": true },
                    { "name": "Scope", "value": event.scope_key, "inline": true }
                ],
                "timestamp": event.timestamp
            }
        ]
    })
}

/// Builds a Microsoft Teams MessageCard webhook payload.
pub fn build_teams_payload(event: &AlertEvent) -> Value {
    let theme_color = match event.severity {
        AlertSeverity::Info => "38BDF8",
        AlertSeverity::Warning => "F59E0B",
        AlertSeverity::Critical => "EF4444",
    };
    json!({
        "@type": "MessageCard",
        "@context": "https://schema.org/extensions",
        "themeColor": theme_color,
        "summary": format!("[{}] {}", event.severity.as_str().to_uppercase(), event.title),
        "title": event.title,
        "text": event.message,
        "sections": [
            {
                "facts": [
                    { "name": "Event", "value": event.kind.as_str() },
                    { "name": "Severity", "value": event.severity.as_str() },
                    { "name": "Environment", "value": event.environment.as_deref().unwrap_or("-") },
                    { "name": "App", "value": event.app.as_deref().unwrap_or("-") },
                    { "name": "Timestamp", "value": event.timestamp }
                ]
            }
        ]
    })
}

/// Builds the standard signed JSON webhook payload (`{ "event", "severity", "title", "message",
/// "environment", "app", "timestamp", "details" }`).
pub fn build_generic_json_payload(event: &AlertEvent) -> Value {
    json!({
        "event": event.kind.as_str(),
        "severity": event.severity.as_str(),
        "title": event.title,
        "message": event.message,
        "environment": event.environment,
        "app": event.app,
        "timestamp": event.timestamp,
        "details": event.details,
    })
}

/// Formats the webhook JSON payload matching `kind`.
pub fn build_webhook_payload(kind: WebhookKind, event: &AlertEvent) -> Value {
    match kind {
        WebhookKind::Slack => build_slack_payload(event),
        WebhookKind::Discord => build_discord_payload(event),
        WebhookKind::Teams => build_teams_payload(event),
        WebhookKind::GenericJson => build_generic_json_payload(event),
    }
}

/// Computes `sha256=<lowercase-hex>` HMAC-SHA256 signature for `X-Neosco-Signature-256`.
pub fn sign_webhook_payload(secret: &str, body: &[u8]) -> String {
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts keys of any length");
    mac.update(body);
    let digest = mac.finalize().into_bytes();
    format!("sha256={}", hex::encode(digest))
}

/// Cooldown deduplication key: `(target_name, event_kind, scope_key)`.
type CooldownKey = (String, AlertEventKind, String);

/// Built-in webhook alert dispatcher with per-`(target, event_kind, scope_key)` cooldown and
/// deduplication.
pub struct AlertDispatcher {
    client: reqwest::Client,
    cooldowns: DashMap<CooldownKey, Instant>,
}

impl fmt::Debug for AlertDispatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AlertDispatcher")
            .field("tracked_cooldowns", &self.cooldowns.len())
            .finish()
    }
}

impl Default for AlertDispatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl AlertDispatcher {
    pub fn new() -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .expect("reqwest client build");
        Self::with_client(client)
    }

    /// Constructs an [`AlertDispatcher`] with a caller-supplied [`reqwest::Client`].
    pub fn with_client(client: reqwest::Client) -> Self {
        Self {
            client,
            cooldowns: DashMap::new(),
        }
    }

    /// Evaluates and records cooldown atomically for `(target.name, event.kind, event.scope_key)`.
    /// Returns `true` if delivery should proceed, `false` if suppressed by active cooldown.
    pub fn check_and_record_cooldown(
        &self,
        target: &AlertTarget,
        event: &AlertEvent,
        now: Instant,
    ) -> bool {
        if target.cooldown_seconds == 0 {
            return true;
        }
        let key = (target.name.clone(), event.kind, event.scope_key.clone());
        let window = Duration::from_secs(target.cooldown_seconds);

        let mut entry = self
            .cooldowns
            .entry(key)
            .or_insert_with(|| now - window - Duration::from_secs(1));
        if now.duration_since(*entry) < window {
            return false;
        }
        *entry = now;
        true
    }

    /// Dispatches `event` across `targets`, applying subscription filters and per-target cooldowns.
    pub async fn dispatch_alert(
        &self,
        targets: &[AlertTarget],
        event: &AlertEvent,
    ) -> DispatchReport {
        self.dispatch_alert_at(targets, event, Instant::now()).await
    }

    /// Time-injectable variant of [`Self::dispatch_alert`] for deterministic cooldown testing.
    pub async fn dispatch_alert_at(
        &self,
        targets: &[AlertTarget],
        event: &AlertEvent,
        now: Instant,
    ) -> DispatchReport {
        let mut outcomes = Vec::with_capacity(targets.len());

        for target in targets {
            if !target.subscribes_to(event.kind) {
                outcomes.push(TargetDeliveryOutcome {
                    target_name: target.name.clone(),
                    status: DeliveryStatus::SkippedUnsubscribed,
                    error: None,
                });
                continue;
            }

            if !self.check_and_record_cooldown(target, event, now) {
                outcomes.push(TargetDeliveryOutcome {
                    target_name: target.name.clone(),
                    status: DeliveryStatus::SkippedCooldown,
                    error: None,
                });
                continue;
            }

            match self.deliver_one(target, event).await {
                Ok(()) => outcomes.push(TargetDeliveryOutcome {
                    target_name: target.name.clone(),
                    status: DeliveryStatus::Sent,
                    error: None,
                }),
                Err(err) => {
                    tracing::warn!(
                        target_name = %target.name,
                        event = %event.kind.as_str(),
                        error = %err,
                        "alert webhook delivery failed"
                    );
                    outcomes.push(TargetDeliveryOutcome {
                        target_name: target.name.clone(),
                        status: DeliveryStatus::Failed,
                        error: Some(err.to_string()),
                    });
                }
            }
        }

        DispatchReport { outcomes }
    }

    /// Loads targets from SQLite, decrypts URLs/secrets, and dispatches `event`.
    pub async fn dispatch_alert_from_db(
        &self,
        pool: &SqlitePool,
        master_key: &MasterKey,
        event: &AlertEvent,
    ) -> Result<DispatchReport, AlertError> {
        let targets = load_alert_targets(pool, master_key).await?;
        Ok(self.dispatch_alert(&targets, event).await)
    }

    /// Sends an immediate test alert to `target`, bypassing cooldown suppression.
    pub async fn send_test_alert(&self, target: &AlertTarget) -> Result<(), AlertError> {
        let event = AlertEvent::new(
            AlertEventKind::HealthCheckFailed,
            AlertSeverity::Info,
            "Neosco Launcher test alert",
            format!(
                "Test webhook notification for target '{}' ({})",
                target.name,
                target.kind.as_str()
            ),
            None,
            None,
            json!({ "test": true }),
        );
        self.deliver_one(target, &event).await
    }

    async fn deliver_one(
        &self,
        target: &AlertTarget,
        event: &AlertEvent,
    ) -> Result<(), AlertError> {
        let payload = build_webhook_payload(target.kind, event);
        let body = serde_json::to_vec(&payload)?;

        let mut req = self
            .client
            .post(&target.url)
            .header("Content-Type", "application/json");

        if let Some(secret) = target.signing_secret.as_deref() {
            let signature = sign_webhook_payload(secret, &body);
            req = req.header(SIGNATURE_HEADER_NAME, signature);
        }

        let resp = req.body(body).send().await?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            let truncated = text.chars().take(512).collect();
            return Err(AlertError::RemoteStatus {
                status: status.as_u16(),
                body: truncated,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use crate::config::{LauncherConfig, PortRange};
    use crate::crypto::load_or_create_master_key;
    use crate::state::StateStore;

    use super::*;

    fn sample_event(env: Option<&str>, app: Option<&str>) -> AlertEvent {
        AlertEvent::new(
            AlertEventKind::AppCrashLoop,
            AlertSeverity::Critical,
            "App entered CRASH_LOOP",
            "Process exited repeatedly within backoff window",
            env.map(str::to_owned),
            app.map(str::to_owned),
            json!({ "restarts": 5 }),
        )
    }

    #[test]
    fn payload_builders_match_slack_discord_teams_and_generic_json() {
        let event = sample_event(Some("prod"), Some("api"));

        let slack = build_slack_payload(&event);
        assert!(slack.get("text").and_then(Value::as_str).is_some());
        assert!(slack.get("blocks").and_then(Value::as_array).is_some());

        let discord = build_discord_payload(&event);
        assert!(discord.get("content").and_then(Value::as_str).is_some());
        assert!(discord.get("embeds").and_then(Value::as_array).is_some());

        let teams = build_teams_payload(&event);
        assert_eq!(teams["@type"], "MessageCard");
        assert!(teams.get("sections").and_then(Value::as_array).is_some());

        let generic = build_generic_json_payload(&event);
        assert_eq!(generic["event"], "app_crash_loop");
        assert_eq!(generic["severity"], "critical");
        assert_eq!(generic["environment"], "prod");
        assert_eq!(generic["app"], "api");
        assert_eq!(generic["details"]["restarts"], 5);
        assert!(generic.get("title").is_some());
        assert!(generic.get("message").is_some());
        assert!(generic.get("timestamp").is_some());
    }

    #[test]
    fn hmac_sha256_signature_verifies_consistently() {
        let secret = "webhook-signing-secret";
        let body = br#"{"event":"app_crash_loop"}"#;
        let sig = sign_webhook_payload(secret, body);
        assert!(sig.starts_with("sha256="));
        let hex_part = sig.strip_prefix("sha256=").unwrap();
        assert_eq!(hex_part.len(), 64);

        let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(body);
        mac.verify_slice(&hex::decode(hex_part).unwrap())
            .expect("signature must verify");
    }

    #[tokio::test]
    async fn live_post_delivery_sends_signed_json_and_enforces_cooldown_deduplication() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock webhook server");
        let addr = listener.local_addr().unwrap();

        let (tx, mut rx) = tokio::sync::mpsc::channel::<(String, String)>(8);
        let server_handle = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let tx = tx.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        match socket.read(&mut chunk).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                buf.extend_from_slice(&chunk[..n]);
                                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                    let head = String::from_utf8_lossy(&buf[..pos]).to_string();
                                    let content_len = head
                                        .lines()
                                        .find_map(|l| {
                                            let (k, v) = l.split_once(':')?;
                                            if k.eq_ignore_ascii_case("content-length") {
                                                v.trim().parse::<usize>().ok()
                                            } else {
                                                None
                                            }
                                        })
                                        .unwrap_or(0);
                                    let body_start = pos + 4;
                                    while buf.len() < body_start + content_len {
                                        let Ok(more) = socket.read(&mut chunk).await else {
                                            break;
                                        };
                                        if more == 0 {
                                            break;
                                        }
                                        buf.extend_from_slice(&chunk[..more]);
                                    }
                                    let body = String::from_utf8_lossy(
                                        &buf[body_start..body_start + content_len],
                                    )
                                    .to_string();
                                    let _ = tx.send((head, body)).await;
                                    break;
                                }
                            }
                        }
                    }
                    let _ = socket
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                });
            }
        });

        let target = AlertTarget {
            name: "ops-webhook".to_owned(),
            kind: WebhookKind::GenericJson,
            url: format!("http://{addr}/alerts"),
            signing_secret: Some("super-secret-signing-key".to_owned()),
            events: vec![
                AlertEventKind::AppCrashLoop,
                AlertEventKind::HealthCheckFailed,
            ],
            cooldown_seconds: 300,
            enabled: true,
        };

        let dispatcher = AlertDispatcher::with_client(
            reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(5))
                .build()
                .expect("test client"),
        );
        let t0 = Instant::now();
        let ev1 = sample_event(Some("prod"), Some("web"));

        // 1st alert delivers and includes valid X-Neosco-Signature-256.
        let r1 = dispatcher
            .dispatch_alert_at(std::slice::from_ref(&target), &ev1, t0)
            .await;
        assert_eq!(r1.outcomes[0].status, DeliveryStatus::Sent);

        let (head1, body1) = rx.recv().await.expect("first webhook received");
        let sig_header = head1
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.eq_ignore_ascii_case(SIGNATURE_HEADER_NAME) {
                    Some(v.trim().to_owned())
                } else {
                    None
                }
            })
            .expect("signature header present");
        assert_eq!(
            sig_header,
            sign_webhook_payload("super-secret-signing-key", body1.as_bytes())
        );

        // 2nd identical alert within 300s cooldown is suppressed.
        let r2 = dispatcher
            .dispatch_alert_at(
                std::slice::from_ref(&target),
                &ev1,
                t0 + Duration::from_secs(60),
            )
            .await;
        assert_eq!(r2.outcomes[0].status, DeliveryStatus::SkippedCooldown);

        // Different scope (staging/web) is NOT suppressed.
        let ev_other_scope = sample_event(Some("staging"), Some("web"));
        let r3 = dispatcher
            .dispatch_alert_at(
                std::slice::from_ref(&target),
                &ev_other_scope,
                t0 + Duration::from_secs(60),
            )
            .await;
        assert_eq!(r3.outcomes[0].status, DeliveryStatus::Sent);
        let _ = rx.recv().await.expect("different scope webhook received");

        // After cooldown expires (t0 + 301s), original scope delivers again.
        let r4 = dispatcher
            .dispatch_alert_at(
                std::slice::from_ref(&target),
                &ev1,
                t0 + Duration::from_secs(301),
            )
            .await;
        assert_eq!(r4.outcomes[0].status, DeliveryStatus::Sent);
        let _ = rx.recv().await.expect("post-cooldown webhook received");

        // Test alert bypasses cooldown.
        dispatcher
            .send_test_alert(&target)
            .await
            .expect("test alert");
        let (_, test_body) = rx.recv().await.expect("test webhook received");
        assert!(test_body.contains("Neosco Launcher test alert"));

        server_handle.abort();
    }

    #[tokio::test]
    async fn sqlite_alert_webhooks_crud_encrypts_url_and_secret() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg = LauncherConfig {
            data_dir: tmp.path().to_path_buf(),
            port_range: PortRange::parse("41000-41999").unwrap(),
            port_block_size: 16,
            admin_port_override: None,
        };
        let store = StateStore::open(&cfg).await.expect("open store");
        let master_key = load_or_create_master_key(tmp.path()).expect("master key");

        let created = upsert_alert_webhook(
            store.pool(),
            &master_key,
            &AlertWebhookUpsert {
                name: "slack-ops".to_owned(),
                kind: WebhookKind::Slack,
                url: "https://hooks.example.test/services/T000/B000/SECRET".to_owned(),
                signing_secret: Some("hmac-key-123".to_owned()),
                events: vec![AlertEventKind::AppCrashLoop, AlertEventKind::LowDiskSpace],
                cooldown_seconds: 180,
                enabled: true,
            },
        )
        .await
        .expect("upsert webhook");

        assert_eq!(created.name, "slack-ops");
        assert_eq!(created.kind, WebhookKind::Slack);
        assert!(created.url_set);
        assert!(created.secret_set);
        assert_eq!(created.cooldown_seconds, 180);

        // Public projection never leaks URL or secret.
        let listed = list_alert_webhooks(store.pool()).await.expect("list");
        assert_eq!(listed.len(), 1);
        let public_json = serde_json::to_string(&listed).expect("serialize public");
        assert!(!public_json.contains("hooks.example.test"));
        assert!(!public_json.contains("hmac-key-123"));

        // Raw DB columns are encrypted.
        let row = sqlx::query(
            "SELECT encrypted_url, encrypted_secret FROM alert_webhooks WHERE name = ?",
        )
        .bind("slack-ops")
        .fetch_one(store.pool())
        .await
        .expect("raw row");
        let enc_url: String = row.try_get("encrypted_url").unwrap();
        let enc_secret: String = row.try_get("encrypted_secret").unwrap();
        assert!(!enc_url.contains("hooks.example.test"));
        assert!(!enc_secret.contains("hmac-key-123"));

        // Internal loader decrypts cleanly.
        let loaded = load_alert_target(store.pool(), &master_key, "slack-ops")
            .await
            .expect("load internal")
            .expect("exists");
        assert_eq!(
            loaded.url,
            "https://hooks.example.test/services/T000/B000/SECRET"
        );
        assert_eq!(loaded.signing_secret.as_deref(), Some("hmac-key-123"));

        // Delete removes row.
        assert!(
            delete_alert_webhook(store.pool(), "slack-ops")
                .await
                .unwrap()
        );
        assert!(list_alert_webhooks(store.pool()).await.unwrap().is_empty());

        store.close().await;
    }
}
