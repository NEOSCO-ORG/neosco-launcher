use std::collections::HashSet;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::RwLock;

use maxminddb::{Reader, geoip2};
use serde::{Deserialize, Serialize};

/// Country allow/deny rule set evaluated against a local MaxMind `.mmdb` database.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeoIpRuleConfig {
    #[serde(default)]
    pub allow_countries: Vec<String>,
    #[serde(default)]
    pub deny_countries: Vec<String>,
    /// Behavior when a client IP cannot be mapped to a country (e.g. private/loopback or unknown).
    #[serde(default)]
    pub deny_unknown: bool,
}

impl GeoIpRuleConfig {
    pub fn is_empty(&self) -> bool {
        self.allow_countries.is_empty() && self.deny_countries.is_empty()
    }

    pub fn evaluate(&self, country_iso: Option<&str>) -> GeoIpDecision {
        if self.is_empty() {
            return GeoIpDecision::Allow;
        }

        let normalized = country_iso
            .map(|c| c.trim().to_ascii_uppercase())
            .filter(|c| !c.is_empty());

        let Some(code) = normalized else {
            return if self.deny_unknown {
                GeoIpDecision::Deny("unknown country".to_owned())
            } else {
                GeoIpDecision::Allow
            };
        };

        let allow_set: HashSet<String> = self
            .allow_countries
            .iter()
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| !s.is_empty())
            .collect();
        let deny_set: HashSet<String> = self
            .deny_countries
            .iter()
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| !s.is_empty())
            .collect();

        if !allow_set.is_empty() && !allow_set.contains(&code) {
            return GeoIpDecision::Deny(format!("country '{code}' not in allowlist"));
        }
        if deny_set.contains(&code) {
            return GeoIpDecision::Deny(format!("country '{code}' is in denylist"));
        }
        GeoIpDecision::Allow
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GeoIpDecision {
    Allow,
    Deny(String),
}

/// Diagnostic status reported to Tools and Doctor checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeoIpStatus {
    pub configured_path: Option<String>,
    pub loaded: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Pure-Rust local MaxMind `.mmdb` reader performing zero network requests.
#[derive(Debug, Default)]
pub struct GeoIpReader {
    inner: RwLock<GeoIpInner>,
}

#[derive(Debug, Default)]
struct GeoIpInner {
    path: Option<PathBuf>,
    reader: Option<Reader<Vec<u8>>>,
    error: Option<String>,
}

impl GeoIpReader {
    pub fn new() -> Self {
        Self::default()
    }

    /// Loads or reloads an `.mmdb` file from `path` (or clears the reader when `None`).
    /// Never fails startup on missing/unreadable files; records status cleanly instead.
    pub fn reload(&self, path: Option<&str>) {
        let trimmed = path.map(str::trim).filter(|s| !s.is_empty());
        let mut guard = match self.inner.write() {
            Ok(g) => g,
            Err(_) => return,
        };

        let Some(p) = trimmed else {
            guard.path = None;
            guard.reader = None;
            guard.error = None;
            return;
        };

        let path_buf = PathBuf::from(p);
        guard.path = Some(path_buf.clone());
        match Reader::open_readfile(&path_buf) {
            Ok(reader) => {
                guard.reader = Some(reader);
                guard.error = None;
            }
            Err(err) => {
                guard.reader = None;
                guard.error = Some(err.to_string());
            }
        }
    }

    /// Looks up the ISO 3166-1 alpha-2 country code for `ip` offline.
    pub fn lookup_country_iso(&self, ip: IpAddr) -> Option<String> {
        let guard = self.inner.read().ok()?;
        let reader = guard.reader.as_ref()?;
        let country: geoip2::Country = reader.lookup(ip).ok()?;
        country
            .country
            .and_then(|c| c.iso_code)
            .map(|code| code.to_ascii_uppercase())
    }

    pub fn status(&self) -> GeoIpStatus {
        let guard = match self.inner.read() {
            Ok(g) => g,
            Err(_) => {
                return GeoIpStatus {
                    configured_path: None,
                    loaded: false,
                    database_type: None,
                    error: Some("geoip lock poisoned".to_owned()),
                };
            }
        };

        GeoIpStatus {
            configured_path: guard.path.as_ref().map(|p| p.display().to_string()),
            loaded: guard.reader.is_some(),
            database_type: guard
                .reader
                .as_ref()
                .map(|r| r.metadata.database_type.clone()),
            error: guard.error.clone(),
        }
    }
}
