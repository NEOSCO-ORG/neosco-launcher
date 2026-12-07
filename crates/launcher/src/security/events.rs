use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

use crate::observability::ObservabilityState;
use crate::observability::metrics::SecOpsAction;
use crate::observability::redaction::sanitize_url_path;
use crate::state::now_utc_rfc3339;

pub const DEFAULT_EVENT_RING_CAPACITY: usize = 2_000;
const EVENT_BROADCAST_CAPACITY: usize = 256;

/// Outcome of a SecOps evaluation step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SecOpsEventAction {
    Allow,
    Block,
    Detect,
    Ban,
}

impl From<SecOpsEventAction> for SecOpsAction {
    fn from(action: SecOpsEventAction) -> Self {
        match action {
            SecOpsEventAction::Allow => Self::allow,
            SecOpsEventAction::Block => Self::block,
            SecOpsEventAction::Detect => Self::detect,
            SecOpsEventAction::Ban => Self::ban,
        }
    }
}

/// Real-time security event stored in the bounded in-memory ring buffer.
///
/// Client IPs remain visible in the authenticated admin UI/API for triage and banning, while
/// external OpenTelemetry telemetry receives hashed client IPs only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityEvent {
    pub id: u64,
    pub timestamp: String,
    pub client_ip: IpAddr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_slug: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_name: Option<String>,
    pub stage: String,
    pub action: SecOpsEventAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    pub status_code: u16,
    pub method: String,
    pub path: String,
    pub reason: String,
}

/// Bounded in-memory ring buffer (`2,000` events by default) + broadcast channel for live SSE
/// streaming at `/neosco-launcher/api/v1/security/events`. Never writes per-request hits to SQLite.
#[derive(Debug)]
pub struct SecurityEventRing {
    capacity: usize,
    next_id: AtomicU64,
    events: RwLock<VecDeque<SecurityEvent>>,
    tx: broadcast::Sender<SecurityEvent>,
}

impl Default for SecurityEventRing {
    fn default() -> Self {
        Self::new()
    }
}

impl SecurityEventRing {
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_EVENT_RING_CAPACITY)
    }

    pub fn with_capacity(capacity: usize) -> Self {
        let cap = capacity.max(1);
        let (tx, _rx) = broadcast::channel(EVENT_BROADCAST_CAPACITY);
        Self {
            capacity: cap,
            next_id: AtomicU64::new(1),
            events: RwLock::new(VecDeque::with_capacity(cap.min(256))),
            tx,
        }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Appends an event, evicting the oldest event when full, and broadcasts it to SSE subscribers.
    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &self,
        client_ip: IpAddr,
        env_slug: Option<&str>,
        app_name: Option<&str>,
        stage: &str,
        action: SecOpsEventAction,
        rule_id: Option<&str>,
        status_code: u16,
        method: &str,
        raw_path: &str,
        reason: impl Into<String>,
    ) -> SecurityEvent {
        let event = SecurityEvent {
            id: self.next_id.fetch_add(1, Ordering::Relaxed),
            timestamp: now_utc_rfc3339(),
            client_ip,
            env_slug: env_slug.map(str::to_owned),
            app_name: app_name.map(str::to_owned),
            stage: stage.to_owned(),
            action,
            rule_id: rule_id.map(str::to_owned),
            status_code,
            method: method.to_owned(),
            path: sanitize_url_path(raw_path),
            reason: reason.into(),
        };

        if let Ok(mut guard) = self.events.write() {
            if guard.len() >= self.capacity {
                guard.pop_front();
            }
            guard.push_back(event.clone());
        }

        let _ = self.tx.send(event.clone());
        event
    }

    /// Returns up to `limit` most recent events (newest first).
    pub fn recent(&self, limit: usize) -> Vec<SecurityEvent> {
        let guard = match self.events.read() {
            Ok(g) => g,
            Err(_) => return Vec::new(),
        };
        if limit == 0 {
            return Vec::new();
        }
        guard.iter().rev().take(limit).cloned().collect()
    }

    /// Returns the number of events currently held in the ring buffer.
    pub fn len(&self) -> usize {
        self.events.read().map(|g| g.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Subscribes to real-time security events for SSE `/security/events`.
    pub fn subscribe(&self) -> broadcast::Receiver<SecurityEvent> {
        self.tx.subscribe()
    }
}

/// Records a security event into the in-memory ring buffer, updates Prometheus SecOps counters,
/// and emits a structured tracing log with the client IP HMAC-hashed for external OTel privacy.
#[allow(clippy::too_many_arguments)]
pub(crate) fn emit_secops_telemetry(
    ring: &Arc<SecurityEventRing>,
    obs: &Arc<ObservabilityState>,
    client_ip: IpAddr,
    env_slug: Option<&str>,
    app_name: Option<&str>,
    stage: &str,
    action: SecOpsEventAction,
    rule_id: Option<&str>,
    status_code: u16,
    method: &str,
    path: &str,
    reason: &str,
) -> SecurityEvent {
    let event = ring.record(
        client_ip,
        env_slug,
        app_name,
        stage,
        action,
        rule_id,
        status_code,
        method,
        path,
        reason,
    );

    let env_label = env_slug.unwrap_or("-");
    let app_label = app_name.unwrap_or("-");
    obs.metrics
        .record_secops_event(env_label, app_label, stage, action.into());

    let ip_hash = obs.hash_client_ip(&client_ip.to_string());
    let clean_path = &event.path;
    match action {
        SecOpsEventAction::Block | SecOpsEventAction::Ban => {
            tracing::warn!(
                target: "neosco_launcher::secops",
                env = env_label,
                app = app_label,
                stage = stage,
                action = ?action,
                rule_id = rule_id.unwrap_or("-"),
                status = status_code,
                method = method,
                path = clean_path.as_str(),
                client_ip_hash = ip_hash.as_str(),
                reason = reason,
                "secops request decision"
            );
        }
        SecOpsEventAction::Detect | SecOpsEventAction::Allow => {
            tracing::info!(
                target: "neosco_launcher::secops",
                env = env_label,
                app = app_label,
                stage = stage,
                action = ?action,
                rule_id = rule_id.unwrap_or("-"),
                status = status_code,
                method = method,
                path = clean_path.as_str(),
                client_ip_hash = ip_hash.as_str(),
                reason = reason,
                "secops request decision"
            );
        }
    }

    event
}
