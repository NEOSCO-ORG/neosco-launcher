use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use dashmap::DashMap;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use sqlx::{Row, SqlitePool};
use uuid::Uuid;

use crate::state::now_utc_rfc3339;

use super::SecurityError;
use super::config::AutoBanPolicy;

/// Origin of a ban stored in the Unified Blocklist DB.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BanSource {
    Manual,
    AutoBan,
    Crowdsec,
}

impl BanSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::AutoBan => "auto_ban",
            Self::Crowdsec => "crowdsec",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, SecurityError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "manual" => Ok(Self::Manual),
            "auto_ban" | "autoban" => Ok(Self::AutoBan),
            "crowdsec" => Ok(Self::Crowdsec),
            other => Err(SecurityError::InvalidConfig(format!(
                "invalid ban source '{other}'"
            ))),
        }
    }
}

/// Public snapshot of an entry in the Unified Blocklist DB.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BanEntry {
    pub id: String,
    pub cidr: IpNet,
    pub source: BanSource,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    pub hits: u64,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug)]
struct InternalBan {
    id: String,
    cidr: IpNet,
    source: BanSource,
    reason: String,
    expires_at: Option<DateTime<Utc>>,
    hits: AtomicU64,
    created_at: String,
    updated_at: String,
}

impl InternalBan {
    fn is_expired(&self, now: DateTime<Utc>) -> bool {
        self.expires_at.is_some_and(|exp| exp <= now)
    }

    fn snapshot(&self) -> BanEntry {
        BanEntry {
            id: self.id.clone(),
            cidr: self.cidr,
            source: self.source,
            reason: self.reason.clone(),
            expires_at: self
                .expires_at
                .map(|dt| dt.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)),
            hits: self.hits.load(Ordering::Relaxed),
            created_at: self.created_at.clone(),
            updated_at: self.updated_at.clone(),
        }
    }
}

/// Result returned when an IP matches an active ban in [`UnifiedBlocklist`].
#[derive(Debug, Clone)]
pub struct BanMatch {
    pub id: String,
    pub cidr: IpNet,
    pub source: BanSource,
    pub reason: String,
    pub retry_after_secs: Option<u64>,
    pub hits: u64,
}

/// In-memory radix-bucketed CIDR index for fast IPv4/IPv6 matching without per-request SQLite I/O.
#[derive(Debug, Default)]
struct BlocklistIndex {
    /// Host IPv4 `/32` exact lookup.
    v4_exact: HashMap<u32, usize>,
    /// Host IPv6 `/128` exact lookup.
    v6_exact: HashMap<u128, usize>,
    /// Non-host CIDR prefixes sorted descending by prefix length (longest prefix first).
    v4_cidrs: Vec<(u32, u32, usize)>,
    v6_cidrs: Vec<(u128, u128, usize)>,
    entries: Vec<InternalBan>,
}

impl BlocklistIndex {
    fn rebuild(entries: Vec<InternalBan>) -> Self {
        let mut idx = Self {
            v4_exact: HashMap::new(),
            v6_exact: HashMap::new(),
            v4_cidrs: Vec::new(),
            v6_cidrs: Vec::new(),
            entries,
        };
        let mut v4_prefix_pairs: Vec<(u8, u32, u32, usize)> = Vec::new();
        let mut v6_prefix_pairs: Vec<(u8, u128, u128, usize)> = Vec::new();

        for (pos, entry) in idx.entries.iter().enumerate() {
            match entry.cidr {
                IpNet::V4(net) => {
                    let prefix = net.prefix_len();
                    let addr = u32::from(net.network());
                    if prefix == 32 {
                        idx.v4_exact.insert(addr, pos);
                    } else {
                        let mask = if prefix == 0 {
                            0u32
                        } else {
                            !0u32 << (32 - prefix)
                        };
                        v4_prefix_pairs.push((prefix, addr & mask, mask, pos));
                    }
                }
                IpNet::V6(net) => {
                    let prefix = net.prefix_len();
                    let addr = u128::from(net.network());
                    if prefix == 128 {
                        idx.v6_exact.insert(addr, pos);
                    } else {
                        let mask = if prefix == 0 {
                            0u128
                        } else {
                            !0u128 << (128 - prefix)
                        };
                        v6_prefix_pairs.push((prefix, addr & mask, mask, pos));
                    }
                }
            }
        }

        v4_prefix_pairs.sort_by_key(|a| std::cmp::Reverse(a.0));
        v6_prefix_pairs.sort_by_key(|a| std::cmp::Reverse(a.0));
        idx.v4_cidrs = v4_prefix_pairs
            .into_iter()
            .map(|(_, net, mask, pos)| (net, mask, pos))
            .collect();
        idx.v6_cidrs = v6_prefix_pairs
            .into_iter()
            .map(|(_, net, mask, pos)| (net, mask, pos))
            .collect();
        idx
    }

    fn find_match(&self, ip: IpAddr, now: DateTime<Utc>) -> Option<&InternalBan> {
        match ip {
            IpAddr::V4(v4) => {
                let raw = u32::from(v4);
                if let Some(&pos) = self.v4_exact.get(&raw) {
                    let entry = &self.entries[pos];
                    if !entry.is_expired(now) {
                        return Some(entry);
                    }
                }
                for &(net, mask, pos) in &self.v4_cidrs {
                    if (raw & mask) == net {
                        let entry = &self.entries[pos];
                        if !entry.is_expired(now) {
                            return Some(entry);
                        }
                    }
                }
            }
            IpAddr::V6(v6) => {
                let raw = u128::from(v6);
                if let Some(&pos) = self.v6_exact.get(&raw) {
                    let entry = &self.entries[pos];
                    if !entry.is_expired(now) {
                        return Some(entry);
                    }
                }
                for &(net, mask, pos) in &self.v6_cidrs {
                    if (raw & mask) == net {
                        let entry = &self.entries[pos];
                        if !entry.is_expired(now) {
                            return Some(entry);
                        }
                    }
                }
            }
        }
        None
    }
}

/// Centralized Unified Blocklist DB combining manual bans, behavioral auto-bans, and CrowdSec
/// LAPI decisions. Active-only: expired bans are pruned automatically.
#[derive(Debug, Default)]
pub struct UnifiedBlocklist {
    index: RwLock<BlocklistIndex>,
}

impl UnifiedBlocklist {
    pub fn new() -> Self {
        Self::default()
    }

    /// Loads active bans from `security_bans`, pruning expired rows at startup.
    pub async fn load_from_pool(&self, pool: &SqlitePool) -> Result<usize, SecurityError> {
        let now = Utc::now();
        let now_str = now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        sqlx::query("DELETE FROM security_bans WHERE expires_at IS NOT NULL AND expires_at <= ?")
            .bind(&now_str)
            .execute(pool)
            .await?;

        let rows = sqlx::query(
            "SELECT id, cidr, source, reason, expires_at, hits, created_at, updated_at \
             FROM security_bans ORDER BY created_at DESC",
        )
        .fetch_all(pool)
        .await?;

        let mut loaded = Vec::with_capacity(rows.len());
        for row in rows {
            let cidr_raw: String = row.try_get("cidr")?;
            let Ok(cidr) = IpNet::from_str(cidr_raw.trim()) else {
                continue;
            };
            let source_raw: String = row.try_get("source")?;
            let Ok(source) = BanSource::parse(&source_raw) else {
                continue;
            };
            let exp_raw: Option<String> = row.try_get("expires_at")?;
            let expires_at = exp_raw
                .as_deref()
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .map(|dt| dt.with_timezone(&Utc));
            let hits_raw: i64 = row.try_get("hits")?;
            let entry = InternalBan {
                id: row.try_get("id")?,
                cidr,
                source,
                reason: row.try_get("reason")?,
                expires_at,
                hits: AtomicU64::new(u64::try_from(hits_raw).unwrap_or(1)),
                created_at: row.try_get("created_at")?,
                updated_at: row.try_get("updated_at")?,
            };
            if !entry.is_expired(now) {
                loaded.push(entry);
            }
        }

        let count = loaded.len();
        if let Ok(mut guard) = self.index.write() {
            *guard = BlocklistIndex::rebuild(loaded);
        }
        Ok(count)
    }

    /// Checks whether `ip` matches an active ban; if so, increments its hit counter in memory.
    pub fn check_ip(&self, ip: IpAddr) -> Option<BanMatch> {
        let now = Utc::now();
        let guard = self.index.read().ok()?;
        let found = guard.find_match(ip, now)?;
        let hits = found.hits.fetch_add(1, Ordering::Relaxed) + 1;
        let retry_after_secs = found.expires_at.map(|exp| {
            let diff = exp.signed_duration_since(now).num_seconds();
            u64::try_from(diff.max(1)).unwrap_or(1)
        });
        Some(BanMatch {
            id: found.id.clone(),
            cidr: found.cidr,
            source: found.source,
            reason: found.reason.clone(),
            retry_after_secs,
            hits,
        })
    }

    /// Inserts or replaces a ban entry by CIDR and persists to SQLite when `pool` is provided.
    pub async fn upsert_ban(
        &self,
        pool: Option<&SqlitePool>,
        cidr: IpNet,
        source: BanSource,
        reason: impl Into<String>,
        ttl_secs: Option<u64>,
    ) -> Result<BanEntry, SecurityError> {
        let now = Utc::now();
        let expires_at = ttl_secs.map(|s| now + chrono::Duration::seconds(s as i64));
        self.upsert_ban_at(pool, cidr, source, reason, expires_at)
            .await
    }

    /// Inserts or replaces a ban entry with an explicit optional `expires_at` timestamp.
    pub async fn upsert_ban_at(
        &self,
        pool: Option<&SqlitePool>,
        cidr: IpNet,
        source: BanSource,
        reason: impl Into<String>,
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<BanEntry, SecurityError> {
        let reason = reason.into();
        let now_str = now_utc_rfc3339();
        let cidr_str = cidr.to_string();
        let expires_str =
            expires_at.map(|dt| dt.to_rfc3339_opts(chrono::SecondsFormat::Millis, true));
        let new_id = Uuid::new_v4().to_string();

        if let Some(pool) = pool {
            sqlx::query(
                "INSERT INTO security_bans (id, cidr, source, reason, expires_at, hits, created_at, updated_at) \
                 VALUES (?, ?, ?, ?, ?, 1, ?, ?) \
                 ON CONFLICT(cidr) DO UPDATE SET \
                   source = excluded.source, \
                   reason = excluded.reason, \
                   expires_at = excluded.expires_at, \
                   updated_at = excluded.updated_at",
            )
            .bind(&new_id)
            .bind(&cidr_str)
            .bind(source.as_str())
            .bind(&reason)
            .bind(&expires_str)
            .bind(&now_str)
            .bind(&now_str)
            .execute(pool)
            .await?;
        }

        let mut out_snapshot = None;
        if let Ok(mut guard) = self.index.write() {
            let mut entries = std::mem::take(&mut guard.entries);
            if let Some(existing) = entries.iter_mut().find(|e| e.cidr == cidr) {
                existing.source = source;
                existing.reason = reason;
                existing.expires_at = expires_at;
                existing.updated_at = now_str;
                out_snapshot = Some(existing.snapshot());
            } else {
                let entry = InternalBan {
                    id: new_id,
                    cidr,
                    source,
                    reason,
                    expires_at,
                    hits: AtomicU64::new(1),
                    created_at: now_str.clone(),
                    updated_at: now_str,
                };
                out_snapshot = Some(entry.snapshot());
                entries.push(entry);
            }
            *guard = BlocklistIndex::rebuild(entries);
        }

        Ok(out_snapshot.expect("ban snapshot constructed"))
    }

    /// Removes a ban by ID (unban).
    pub async fn remove_by_id(
        &self,
        pool: Option<&SqlitePool>,
        id: &str,
    ) -> Result<bool, SecurityError> {
        if let Some(pool) = pool {
            sqlx::query("DELETE FROM security_bans WHERE id = ?")
                .bind(id)
                .execute(pool)
                .await?;
        }
        let mut removed = false;
        if let Ok(mut guard) = self.index.write() {
            let mut entries = std::mem::take(&mut guard.entries);
            let before = entries.len();
            entries.retain(|e| e.id != id);
            removed = entries.len() < before;
            *guard = BlocklistIndex::rebuild(entries);
        }
        Ok(removed)
    }

    /// Removes a ban by CIDR (optionally filtered to a specific [`BanSource`]).
    pub async fn remove_by_cidr(
        &self,
        pool: Option<&SqlitePool>,
        cidr: IpNet,
        source_filter: Option<BanSource>,
    ) -> Result<bool, SecurityError> {
        if let Some(pool) = pool {
            let cidr_str = cidr.to_string();
            if let Some(src) = source_filter {
                sqlx::query("DELETE FROM security_bans WHERE cidr = ? AND source = ?")
                    .bind(&cidr_str)
                    .bind(src.as_str())
                    .execute(pool)
                    .await?;
            } else {
                sqlx::query("DELETE FROM security_bans WHERE cidr = ?")
                    .bind(&cidr_str)
                    .execute(pool)
                    .await?;
            }
        }
        let mut removed = false;
        if let Ok(mut guard) = self.index.write() {
            let mut entries = std::mem::take(&mut guard.entries);
            let before = entries.len();
            entries
                .retain(|e| !(e.cidr == cidr && source_filter.is_none_or(|src| e.source == src)));
            removed = entries.len() < before;
            *guard = BlocklistIndex::rebuild(entries);
        }
        Ok(removed)
    }

    /// Applies a CrowdSec `/v1/decisions/stream` delta atomically in memory (and SQLite if present).
    pub async fn apply_crowdsec_delta(
        &self,
        pool: Option<&SqlitePool>,
        new_decisions: Vec<(IpNet, String, Option<DateTime<Utc>>)>,
        deleted_cidrs: Vec<IpNet>,
    ) -> Result<(usize, usize), SecurityError> {
        for cidr in &deleted_cidrs {
            self.remove_by_cidr(pool, *cidr, Some(BanSource::Crowdsec))
                .await?;
        }
        let added_count = new_decisions.len();
        for (cidr, reason, exp) in new_decisions {
            self.upsert_ban_at(pool, cidr, BanSource::Crowdsec, reason, exp)
                .await?;
        }
        Ok((added_count, deleted_cidrs.len()))
    }

    /// Prunes expired bans from memory and SQLite, returning how many were removed.
    pub async fn prune_expired(&self, pool: Option<&SqlitePool>) -> Result<usize, SecurityError> {
        let now = Utc::now();
        if let Some(pool) = pool {
            let now_str = now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
            sqlx::query(
                "DELETE FROM security_bans WHERE expires_at IS NOT NULL AND expires_at <= ?",
            )
            .bind(&now_str)
            .execute(pool)
            .await?;
        }
        let mut removed = 0usize;
        if let Ok(mut guard) = self.index.write() {
            let mut entries = std::mem::take(&mut guard.entries);
            let before = entries.len();
            entries.retain(|e| !e.is_expired(now));
            removed = before - entries.len();
            *guard = BlocklistIndex::rebuild(entries);
        }
        Ok(removed)
    }

    /// Lists active (non-expired) bans sorted newest-first.
    pub fn list_active(&self) -> Vec<BanEntry> {
        let now = Utc::now();
        let Ok(guard) = self.index.read() else {
            return Vec::new();
        };
        guard
            .entries
            .iter()
            .filter(|e| !e.is_expired(now))
            .map(InternalBan::snapshot)
            .collect()
    }
}

/// Violation categories tracked in the behavioral auto-ban sliding window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ViolationKind {
    AuthFailure,
    WafTrigger,
    Burst4xx,
    RateLimit429,
}

impl ViolationKind {
    pub fn reason_label(self) -> &'static str {
        match self {
            Self::AuthFailure => "repeated admin authentication failures",
            Self::WafTrigger => "repeated WAF violations",
            Self::Burst4xx => "403/404 scanner burst",
            Self::RateLimit429 => "repeated rate-limit violations",
        }
    }
}

#[derive(Debug, Default)]
struct IpViolationState {
    auth_failures: VecDeque<Instant>,
    waf_triggers: VecDeque<Instant>,
    burst_4xx: VecDeque<Instant>,
    rate_limit_429: VecDeque<Instant>,
    offense_count: u32,
}

/// Result returned when an IP exceeds an auto-ban threshold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoBanTrigger {
    pub ip: IpAddr,
    pub reason: String,
    pub ttl_seconds: u64,
    pub offense_level: u32,
}

/// Sliding-window behavioral tracker producing escalating temporary bans.
#[derive(Debug, Default)]
pub struct AutoBanTracker {
    states: DashMap<IpAddr, IpViolationState>,
}

impl AutoBanTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a violation at `now` and returns [`Some(AutoBanTrigger)`] if a threshold is met.
    pub fn record_violation_at(
        &self,
        ip: IpAddr,
        kind: ViolationKind,
        policy: &AutoBanPolicy,
        now: Instant,
    ) -> Option<AutoBanTrigger> {
        if !policy.enabled {
            return None;
        }
        let window = Duration::from_secs(policy.window_seconds.max(1));
        let mut state = self.states.entry(ip).or_default();

        let (bucket, threshold) = match kind {
            ViolationKind::AuthFailure => {
                (&mut state.auth_failures, policy.auth_failures_threshold)
            }
            ViolationKind::WafTrigger => (&mut state.waf_triggers, policy.waf_triggers_threshold),
            ViolationKind::Burst4xx => (&mut state.burst_4xx, policy.burst_4xx_threshold),
            ViolationKind::RateLimit429 => {
                (&mut state.rate_limit_429, policy.rate_limit_429_threshold)
            }
        };

        if threshold == 0 {
            return None;
        }

        while let Some(&front) = bucket.front() {
            if now.duration_since(front) > window {
                bucket.pop_front();
            } else {
                break;
            }
        }
        bucket.push_back(now);

        if bucket.len() >= threshold as usize {
            bucket.clear();
            let level = state.offense_count;
            state.offense_count = state.offense_count.saturating_add(1);
            let ttl_seconds = if policy.escalation_ttls_seconds.is_empty() {
                300
            } else {
                let idx = (level as usize).min(policy.escalation_ttls_seconds.len() - 1);
                policy.escalation_ttls_seconds[idx].max(1)
            };
            return Some(AutoBanTrigger {
                ip,
                reason: format!("auto-ban: {} (offense #{})", kind.reason_label(), level + 1),
                ttl_seconds,
                offense_level: level + 1,
            });
        }

        None
    }

    pub fn record_violation(
        &self,
        ip: IpAddr,
        kind: ViolationKind,
        policy: &AutoBanPolicy,
    ) -> Option<AutoBanTrigger> {
        self.record_violation_at(ip, kind, policy, Instant::now())
    }
}
