use std::collections::BTreeMap;
use std::net::IpAddr;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Channel {
    Stable,
    Preview,
}

impl Channel {
    pub fn as_tag(self) -> &'static str {
        match self {
            Channel::Stable => "channel:stable",
            Channel::Preview => "channel:preview",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DatabaseMode {
    External,
    Compose,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Database {
    pub mode: DatabaseMode,
    pub url: String,
    pub username: String,
    pub password_ref: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComponentConfig {
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<Channel>,
    #[serde(default)]
    pub config: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvironmentDocument {
    pub schema_version: String,
    pub slug: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    pub client: String,
    pub channel: Channel,
    #[serde(default)]
    pub require_tags: Vec<String>,
    pub database: Database,
    pub components: BTreeMap<String, ComponentConfig>,
}

pub const COMPONENT_ORDER: [&str; 4] = ["backend", "manager", "mobile", "kiosk"];

impl EnvironmentDocument {
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != "1" {
            return Err(format!("unsupported schemaVersion {}", self.schema_version));
        }
        validate_slug(&self.slug)?;
        if self.slug == "neosco-launcher" {
            return Err("neosco-launcher is reserved".into());
        }
        if self.components.is_empty() {
            return Err("at least one component is required".into());
        }
        for name in self.components.keys() {
            if !COMPONENT_ORDER.contains(&name.as_str()) {
                return Err(format!("unknown component {name}"));
            }
        }
        Ok(())
    }

    pub fn component(&self, name: &str) -> Option<&ComponentConfig> {
        self.components.get(name)
    }

    pub fn channel_for(&self, name: &str) -> Channel {
        self.components
            .get(name)
            .and_then(|component| component.channel)
            .unwrap_or(self.channel)
    }
}

pub fn validate_slug(slug: &str) -> Result<(), String> {
    if slug.is_empty() || slug.len() > 32 {
        return Err("slug must be 1-32 characters".into());
    }
    let mut chars = slug.chars();
    let first = chars.next().unwrap();
    if !first.is_ascii_lowercase() && !first.is_ascii_digit() {
        return Err("slug must start with a lowercase letter or digit".into());
    }
    if !slug
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err("slug may contain only lowercase letters, digits, and hyphens".into());
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DesiredState {
    Running,
    Stopped,
}

impl DesiredState {
    pub fn as_str(self) -> &'static str {
        match self {
            DesiredState::Running => "RUNNING",
            DesiredState::Stopped => "STOPPED",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ComponentState {
    Stopped,
    Starting,
    Running,
    Degraded,
    Failed,
    Serving,
    Updating,
    RollingBack,
}

impl ComponentState {
    pub fn as_str(self) -> &'static str {
        match self {
            ComponentState::Stopped => "STOPPED",
            ComponentState::Starting => "STARTING",
            ComponentState::Running => "RUNNING",
            ComponentState::Degraded => "DEGRADED",
            ComponentState::Failed => "FAILED",
            ComponentState::Serving => "SERVING",
            ComponentState::Updating => "UPDATING",
            ComponentState::RollingBack => "ROLLING_BACK",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ComponentKind {
    Backend,
    Manager,
    Mobile,
    Kiosk,
    Launcher,
}

impl ComponentKind {
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "backend" => Some(ComponentKind::Backend),
            "manager" => Some(ComponentKind::Manager),
            "mobile" => Some(ComponentKind::Mobile),
            "kiosk" => Some(ComponentKind::Kiosk),
            "launcher" => Some(ComponentKind::Launcher),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            ComponentKind::Backend => "backend",
            ComponentKind::Manager => "manager",
            ComponentKind::Mobile => "mobile",
            ComponentKind::Kiosk => "kiosk",
            ComponentKind::Launcher => "launcher",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactManifest {
    pub manifest_version: String,
    pub release: ReleaseInfo,
    pub artifact: Artifact,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseInfo {
    pub version: String,
    pub commit: String,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pipeline: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Artifact {
    pub id: String,
    pub component: ComponentKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub tags: Vec<String>,
    pub platform: Platform,
    pub payload: Payload,
    pub runtime: RuntimeSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<ConfigDescriptor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compatibility: Option<Compatibility>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Compatibility {
    pub schema_version: u32,
    #[serde(default)]
    pub min_schema_version: Option<u32>,
    #[serde(default)]
    pub max_schema_version: Option<u32>,
    #[serde(default = "default_true")]
    pub rollback_safe: bool,
}

fn default_true() -> bool {
    true
}

impl Compatibility {
    pub fn min_schema_version(&self) -> u32 {
        self.min_schema_version.unwrap_or(0)
    }

    pub fn max_schema_version(&self) -> u32 {
        self.max_schema_version.unwrap_or(self.schema_version)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Platform {
    pub os: String,
    pub arch: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Payload {
    pub filename: String,
    pub sha256: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "lowercase",
    rename_all_fields = "camelCase"
)]
pub enum RuntimeSpec {
    Process {
        executable: String,
        #[serde(default)]
        arguments: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        working_directory: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        health_path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        readiness_path: Option<String>,
        #[serde(default = "default_stop_timeout")]
        stop_timeout_seconds: u64,
    },
    Static {
        root: String,
        #[serde(default = "default_spa")]
        spa: bool,
    },
}

fn default_stop_timeout() -> u64 {
    20
}

fn default_spa() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigDescriptor {
    pub fields: Vec<ConfigField>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigField {
    pub key: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub options: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default)]
    pub public: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slug_rules() {
        assert!(validate_slug("cnu-prod").is_ok());
        assert!(validate_slug("neosco-launcher").is_ok());
        assert!(validate_slug("CNU").is_err());
        assert!(validate_slug("-cnu").is_err());
        assert!(validate_slug("").is_err());
        assert!(validate_slug(&"a".repeat(33)).is_err());
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MaintenanceWindow {
    pub id: String,
    pub starts_at: String,
    pub ends_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default)]
    pub allowed_ips: Vec<String>,
}

impl MaintenanceWindow {
    pub fn validate(&self) -> Result<(), String> {
        if self.id.is_empty()
            || !self
                .id
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || "-_".contains(character))
        {
            return Err("maintenance id must be alphanumeric, hyphen, or underscore".into());
        }
        let start = self.start()?;
        let end = self.end()?;
        if end <= start {
            return Err("maintenance endsAt must be after startsAt".into());
        }
        if self
            .message
            .as_deref()
            .is_some_and(|message| message.len() > 500)
        {
            return Err("maintenance message must be at most 500 characters".into());
        }
        for entry in &self.allowed_ips {
            parse_network(entry)?;
        }
        Ok(())
    }

    pub fn start(&self) -> Result<DateTime<Utc>, String> {
        DateTime::parse_from_rfc3339(&self.starts_at)
            .map(|value| value.with_timezone(&Utc))
            .map_err(|_| "maintenance startsAt must be RFC3339".into())
    }

    pub fn end(&self) -> Result<DateTime<Utc>, String> {
        DateTime::parse_from_rfc3339(&self.ends_at)
            .map(|value| value.with_timezone(&Utc))
            .map_err(|_| "maintenance endsAt must be RFC3339".into())
    }

    pub fn is_active(&self, now: DateTime<Utc>) -> bool {
        match (self.start(), self.end()) {
            (Ok(start), Ok(end)) => start <= now && now < end,
            _ => false,
        }
    }

    pub fn is_upcoming(&self, now: DateTime<Utc>) -> bool {
        self.end().map(|end| end > now).unwrap_or(false)
    }

    pub fn allows(&self, ip: IpAddr) -> bool {
        self.allowed_ips.iter().any(|entry| {
            parse_network(entry)
                .map(|network| network.contains(&ip))
                .unwrap_or(false)
        })
    }

    pub fn retry_after_seconds(&self, now: DateTime<Utc>) -> u64 {
        self.end()
            .ok()
            .and_then(|end| (end - now).to_std().ok())
            .map(|duration| duration.as_secs().max(1))
            .unwrap_or(60)
    }
}

pub fn parse_network(value: &str) -> Result<IpNet, String> {
    let value = value.trim();
    if value.contains('/') {
        IpNet::from_str(value).map_err(|_| format!("invalid IP network {value}"))
    } else {
        let ip = IpAddr::from_str(value).map_err(|_| format!("invalid IP address {value}"))?;
        Ok(IpNet::from(ip))
    }
}
