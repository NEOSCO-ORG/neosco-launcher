use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Provenance of a persisted launcher setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettingSource {
    EnvSeed,
    User,
}

impl SettingSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EnvSeed => "env_seed",
            Self::User => "user",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "env_seed" => Some(Self::EnvSeed),
            "user" => Some(Self::User),
            _ => None,
        }
    }
}

/// A persisted launcher setting entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingRecord {
    pub key: String,
    pub value: Value,
    pub source: SettingSource,
    pub updated_at: String,
}

/// Allocated port block assigned to an environment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PortBlock {
    pub environment: String,
    pub block_index: u16,
    pub base_port: u16,
    pub block_size: u16,
    pub updated_at: String,
}

impl PortBlock {
    /// Inclusive end port of this block.
    pub fn end_port(&self) -> u16 {
        self.base_port.saturating_add(self.block_size - 1)
    }
}

/// Write-only secret metadata (never contains secret plaintext or ciphertext).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretMeta {
    pub name: String,
    pub created_at: String,
    pub updated_at: String,
}

/// Append-only audit log entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEntry {
    pub id: i64,
    pub ts: String,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub details: Value,
}

/// Loopback admin listener discovery metadata written to `<data>/runtime.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeInfo {
    pub admin_url: String,
    pub admin_port: u16,
    pub pid: u32,
}

/// Returns the current UTC timestamp formatted as fixed-width RFC 3339 millisecond precision.
pub fn now_utc_rfc3339() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}
