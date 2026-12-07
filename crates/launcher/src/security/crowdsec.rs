use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;

use super::SecurityError;
use super::blocklist::UnifiedBlocklist;
use super::config::CrowdSecConfig;
use super::events::SecurityEvent;

#[derive(Debug, Deserialize)]
struct CrowdSecStreamResponse {
    #[serde(default)]
    new: Option<Vec<CrowdSecDecision>>,
    #[serde(default)]
    deleted: Option<Vec<CrowdSecDecision>>,
}

#[derive(Debug, Deserialize)]
struct CrowdSecDecision {
    #[serde(default)]
    origin: Option<String>,
    #[serde(default, rename = "type")]
    decision_type: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    value: Option<String>,
    #[serde(default)]
    duration: Option<String>,
    #[serde(default)]
    scenario: Option<String>,
}

/// Summary returned by a CrowdSec LAPI `/v1/decisions/stream` sync cycle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CrowdSecSyncReport {
    pub added: usize,
    pub deleted: usize,
    pub startup: bool,
}

/// Pure-Rust CrowdSec LAPI bouncer + size-rotated structured JSON security log writer.
pub struct CrowdSecBouncer {
    http: reqwest::Client,
    startup_pending: AtomicBool,
    log_lock: Mutex<()>,
    default_log_path: PathBuf,
}

impl std::fmt::Debug for CrowdSecBouncer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CrowdSecBouncer")
            .field(
                "startup_pending",
                &self.startup_pending.load(Ordering::Relaxed),
            )
            .field("default_log_path", &self.default_log_path)
            .finish()
    }
}

impl CrowdSecBouncer {
    pub fn new(data_dir: &Path) -> Self {
        let http = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            http,
            startup_pending: AtomicBool::new(true),
            log_lock: Mutex::new(()),
            default_log_path: data_dir.join("logs").join("secops-crowdsec.jsonl"),
        }
    }

    /// Resets the `startup=true` query flag (e.g. when LAPI URL changes).
    pub fn reset_stream_cursor(&self) {
        self.startup_pending.store(true, Ordering::Relaxed);
    }

    /// Polls `<lapi_url>/v1/decisions/stream` once and updates [`UnifiedBlocklist`].
    pub async fn poll_once(
        &self,
        cfg: &CrowdSecConfig,
        blocklist: &Arc<UnifiedBlocklist>,
        pool: Option<&SqlitePool>,
    ) -> Result<CrowdSecSyncReport, SecurityError> {
        if !cfg.enabled {
            return Ok(CrowdSecSyncReport {
                added: 0,
                deleted: 0,
                startup: false,
            });
        }
        let api_key = cfg
            .api_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                SecurityError::CrowdSec("CrowdSec LAPI API key is not configured".to_owned())
            })?;

        let startup = self.startup_pending.swap(false, Ordering::SeqCst);
        let base = cfg.lapi_url.trim().trim_end_matches('/');
        let url = format!("{base}/v1/decisions/stream?startup={startup}");

        let resp = self
            .http
            .get(&url)
            .header("X-Api-Key", api_key)
            .send()
            .await
            .map_err(|err| {
                if startup {
                    self.startup_pending.store(true, Ordering::SeqCst);
                }
                SecurityError::CrowdSec(format!("CrowdSec LAPI request failed: {err}"))
            })?;

        if !resp.status().is_success() {
            let code = resp.status();
            if startup {
                self.startup_pending.store(true, Ordering::SeqCst);
            }
            return Err(SecurityError::CrowdSec(format!(
                "CrowdSec LAPI returned HTTP {code}"
            )));
        }

        let stream: CrowdSecStreamResponse = resp.json().await.map_err(|err| {
            SecurityError::CrowdSec(format!("invalid CrowdSec LAPI stream JSON: {err}"))
        })?;

        let now = Utc::now();
        let mut new_bans = Vec::new();
        for dec in stream.new.unwrap_or_default() {
            if let Some((cidr, reason, exp)) = parse_decision(&dec, now) {
                new_bans.push((cidr, reason, exp));
            }
        }

        let mut deleted_cidrs = Vec::new();
        for dec in stream.deleted.unwrap_or_default() {
            if let Some(cidr) = parse_decision_cidr(&dec) {
                deleted_cidrs.push(cidr);
            }
        }

        let (added, deleted) = blocklist
            .apply_crowdsec_delta(pool, new_bans, deleted_cidrs)
            .await?;

        Ok(CrowdSecSyncReport {
            added,
            deleted,
            startup,
        })
    }

    /// Writes a CrowdSec-parseable structured JSON line to the configured (or default) log file,
    /// rotating by `cfg.log_max_bytes` when exceeded.
    pub fn write_security_log(&self, cfg: &CrowdSecConfig, event: &SecurityEvent) {
        if !cfg.log_enabled {
            return;
        }
        let path = cfg
            .log_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| self.default_log_path.clone());

        let record = serde_json::json!({
            "ts": event.timestamp,
            "program": "neosco-launcher",
            "event_type": "secops",
            "client_ip": event.client_ip.to_string(),
            "env": event.env_slug,
            "app": event.app_name,
            "stage": event.stage,
            "action": event.action,
            "rule_id": event.rule_id,
            "status": event.status_code,
            "method": event.method,
            "path": event.path,
            "reason": event.reason,
        });

        let Ok(line) = serde_json::to_string(&record) else {
            return;
        };

        let _guard = match self.log_lock.lock() {
            Ok(g) => g,
            Err(_) => return,
        };

        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }

        if cfg.log_max_bytes > 0
            && let Ok(meta) = fs::metadata(&path)
            && meta.len() >= cfg.log_max_bytes
        {
            let rotated = PathBuf::from(format!("{}.1", path.display()));
            let _ = fs::rename(&path, &rotated);
        }

        if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&path) {
            let _ = writeln!(file, "{line}");
        }
    }
}

fn parse_decision_cidr(dec: &CrowdSecDecision) -> Option<IpNet> {
    let scope = dec
        .scope
        .as_deref()
        .unwrap_or("Ip")
        .trim()
        .to_ascii_lowercase();
    if scope != "ip" && scope != "range" {
        return None;
    }
    let val = dec.value.as_deref()?.trim();
    if let Ok(net) = IpNet::from_str(val) {
        return Some(net);
    }
    if let Ok(ip) = IpAddr::from_str(val) {
        return Some(IpNet::from(ip));
    }
    None
}

fn parse_decision(
    dec: &CrowdSecDecision,
    now: DateTime<Utc>,
) -> Option<(IpNet, String, Option<DateTime<Utc>>)> {
    let dtype = dec
        .decision_type
        .as_deref()
        .unwrap_or("ban")
        .trim()
        .to_ascii_lowercase();
    if dtype != "ban" {
        return None;
    }
    let cidr = parse_decision_cidr(dec)?;
    let origin = dec.origin.as_deref().unwrap_or("crowdsec");
    let scenario = dec.scenario.as_deref().unwrap_or("lapi-decision");
    let reason = format!("crowdsec ({origin}): {scenario}");
    let expires_at = dec
        .duration
        .as_deref()
        .and_then(parse_go_duration)
        .map(|dur| now + chrono::Duration::milliseconds(dur.as_millis() as i64));

    Some((cidr, reason, expires_at))
}

/// Parses Go duration strings emitted by CrowdSec LAPI (e.g. `"3h59m59s"`, `"15m"`, `"30s"`).
pub fn parse_go_duration(raw: &str) -> Option<Duration> {
    let mut s = raw.trim();
    if s.is_empty() || s.starts_with('-') {
        return None;
    }

    let mut total_nanos: u128 = 0;
    while !s.is_empty() {
        let num_end = s
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .unwrap_or(s.len());
        if num_end == 0 {
            return None;
        }
        let num_str = &s[..num_end];
        let val: f64 = num_str.parse().ok()?;
        let rest = &s[num_end..];
        let unit_end = rest
            .find(|c: char| c.is_ascii_digit())
            .unwrap_or(rest.len());
        let unit = &rest[..unit_end];
        let mult_nanos: f64 = match unit {
            "ns" => 1.0,
            "us" | "µs" | "μs" => 1_000.0,
            "ms" => 1_000_000.0,
            "s" => 1_000_000_000.0,
            "m" => 60.0 * 1_000_000_000.0,
            "h" => 3_600.0 * 1_000_000_000.0,
            _ => return None,
        };
        total_nanos = total_nanos.saturating_add((val * mult_nanos) as u128);
        s = &rest[unit_end..];
    }

    Some(Duration::from_nanos(
        u64::try_from(total_nanos).unwrap_or(u64::MAX),
    ))
}
