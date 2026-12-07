pub mod alerts;
pub mod live;
pub mod logging;
pub mod metrics;
pub mod otel;
pub mod redaction;

use std::path::Path;
use std::sync::{Arc, RwLock};

use sqlx::SqlitePool;

use crate::crypto::MasterKey;

use self::alerts::{AlertDispatcher, AlertError, AlertEvent, DispatchReport};
use self::live::{DiskPreflightConfig, DiskSpaceError, DiskStatus, LiveCollector, LiveSnapshot};
use self::logging::{LogController, LoggingError};
use self::metrics::MetricsRegistry;
use self::otel::{ExporterStatus, OtelError, OtelManager, OtelSettings};

/// Unified observability facade combining Prometheus metrics, OpenTelemetry OTLP export, live
/// JSON log-level control, ephemeral dashboard snapshots, disk preflight checks, webhook alerting,
/// and privacy redaction.
#[derive(Debug)]
pub struct ObservabilityState {
    pub metrics: Arc<MetricsRegistry>,
    pub otel: Arc<OtelManager>,
    pub logging: Arc<LogController>,
    pub live: Arc<LiveCollector>,
    pub alerts: Arc<AlertDispatcher>,
    master_key: RwLock<MasterKey>,
}

impl ObservabilityState {
    /// Constructs a shared [`ObservabilityState`] facade ready for Axum, Supervisor, and SecOps.
    pub fn new(logging: LogController, master_key: MasterKey) -> Arc<Self> {
        Arc::new(Self {
            metrics: Arc::new(MetricsRegistry::new()),
            otel: Arc::new(OtelManager::new()),
            logging: Arc::new(logging),
            live: Arc::new(LiveCollector::new()),
            alerts: Arc::new(AlertDispatcher::new()),
            master_key: RwLock::new(master_key),
        })
    }

    /// Updates the in-memory master key snapshot (for example after `key rotate`).
    pub fn update_master_key(&self, key: MasterKey) {
        if let Ok(mut guard) = self.master_key.write() {
            *guard = key;
        }
    }

    /// Returns a cloned snapshot of the current master key.
    pub fn master_key_snapshot(&self) -> MasterKey {
        self.master_key
            .read()
            .map(|guard| guard.clone())
            .unwrap_or_else(|_| MasterKey::generate())
    }

    /// Deterministically hashes a client IP using HMAC-SHA256 keyed by the launcher master key.
    pub fn hash_client_ip(&self, ip: &str) -> String {
        let key = self.master_key_snapshot();
        redaction::hash_client_ip(&key, ip)
    }

    /// Encodes all Prometheus metrics in OpenMetrics text format for `/neosco-launcher/metrics`.
    pub fn prometheus_text(&self) -> String {
        self.metrics.encode_prometheus_text()
    }

    /// Captures an ephemeral in-memory [`LiveSnapshot`] for the "Launcher health" dashboard.
    pub fn live_snapshot(&self, data_dir: &Path) -> LiveSnapshot {
        self.live.snapshot(
            data_dir,
            &self.metrics,
            self.otel.exporter_status(),
            self.logging.get_level(),
        )
    }

    /// Enforces disk-space preflight thresholds before downloads or backups.
    pub fn check_disk_space(
        &self,
        path: &Path,
        cfg: &DiskPreflightConfig,
    ) -> Result<DiskStatus, DiskSpaceError> {
        live::check_disk_space(path, cfg)
    }

    /// Changes the runtime JSON log level (`trace` | `debug` | `info` | `warn` | `error`).
    pub fn set_log_level(&self, level: &str) -> Result<String, LoggingError> {
        self.logging.set_level(level)
    }

    /// Returns the active runtime log level.
    pub fn get_log_level(&self) -> String {
        self.logging.get_level()
    }

    /// Applies updated OpenTelemetry settings live without restarting the launcher.
    pub fn apply_otel_settings(&self, settings: OtelSettings) -> Result<ExporterStatus, OtelError> {
        self.otel.apply_settings(settings)
    }

    /// Dispatches a critical alert event to enabled matching webhooks stored in SQLite.
    pub async fn dispatch_alert(
        &self,
        pool: &SqlitePool,
        event: &AlertEvent,
    ) -> Result<DispatchReport, AlertError> {
        let key = self.master_key_snapshot();
        self.alerts.dispatch_alert_from_db(pool, &key, event).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn observability_state_facade_wires_all_subsystems() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (controller, _layer) = LogController::build_filter_layer("info").expect("log layer");
        let key = MasterKey::from_bytes([0x42; 32]);
        let obs = ObservabilityState::new(controller, key);

        assert_eq!(obs.get_log_level(), "info");
        let hashed = obs.hash_client_ip("198.51.100.10");
        assert_eq!(hashed.len(), 32);
        assert!(!hashed.contains("198.51.100.10"));

        obs.metrics.record_http_request(
            "prod",
            "web",
            metrics::RouteKind::app,
            "GET",
            200,
            0.01,
            100,
            200,
        );
        let prom = obs.prometheus_text();
        assert!(prom.contains("neosco_http_requests_total"));

        let snap = obs.live_snapshot(tmp.path());
        assert_eq!(snap.log_level, "info");
        assert_eq!(snap.exporter_status.state, otel::ExporterState::Disabled);
        assert!(snap.disk_total_bytes > 0);
    }
}
