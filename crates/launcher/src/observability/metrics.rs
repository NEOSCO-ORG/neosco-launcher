use prometheus_client::encoding::text::encode;
use prometheus_client::encoding::{EncodeLabelSet, EncodeLabelValue};
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::metrics::histogram::{Histogram, exponential_buckets};
use prometheus_client::registry::Registry;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, RwLock};

const LATENCY_BUCKETS_SECONDS: [f64; 12] = [
    0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];

/// Route classification label for HTTP metrics (low-cardinality).
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, EncodeLabelValue)]
pub enum RouteKind {
    #[allow(non_camel_case_types)]
    app,
    #[allow(non_camel_case_types)]
    fallback,
    #[allow(non_camel_case_types)]
    admin,
    #[allow(non_camel_case_types)]
    status,
    #[allow(non_camel_case_types)]
    r#static,
}

/// Upstream proxy timing phase label.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, EncodeLabelValue)]
pub enum ProxyPhase {
    #[allow(non_camel_case_types)]
    connect,
    #[allow(non_camel_case_types)]
    ttfb,
    #[allow(non_camel_case_types)]
    total,
}

/// Launcher lifecycle/internal operation kind label.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, EncodeLabelValue)]
pub enum OperationKind {
    #[allow(non_camel_case_types)]
    deploy,
    #[allow(non_camel_case_types)]
    rollback,
    #[allow(non_camel_case_types)]
    backup,
    #[allow(non_camel_case_types)]
    restore,
    #[allow(non_camel_case_types)]
    health_check,
    #[allow(non_camel_case_types)]
    self_update,
    #[allow(non_camel_case_types)]
    registry_fetch,
    #[allow(non_camel_case_types)]
    scheduler,
    #[allow(non_camel_case_types)]
    sqlite,
}

/// Binary operation outcome label (`ok` | `error`).
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, EncodeLabelValue)]
pub enum OperationStatus {
    #[allow(non_camel_case_types)]
    ok,
    #[allow(non_camel_case_types)]
    error,
}

/// Supervisor event kind label.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, EncodeLabelValue)]
pub enum SupervisorEventKind {
    #[allow(non_camel_case_types)]
    start,
    #[allow(non_camel_case_types)]
    stop,
    #[allow(non_camel_case_types)]
    crash,
    #[allow(non_camel_case_types)]
    restart,
    #[allow(non_camel_case_types)]
    adopt,
    #[allow(non_camel_case_types)]
    backoff,
    #[allow(non_camel_case_types)]
    unhealthy,
    #[allow(non_camel_case_types)]
    crash_loop,
    #[allow(non_camel_case_types)]
    memory_watchdog,
}

/// SecOps decision action label.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, EncodeLabelValue)]
pub enum SecOpsAction {
    #[allow(non_camel_case_types)]
    allow,
    #[allow(non_camel_case_types)]
    block,
    #[allow(non_camel_case_types)]
    detect,
    #[allow(non_camel_case_types)]
    ban,
}

/// Numeric encoding for `neosco_app_state` gauge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i64)]
pub enum AppRuntimeStateCode {
    Stopped = 0,
    Starting = 1,
    Running = 2,
    Unhealthy = 3,
    CrashLoop = 4,
    Stopping = 5,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct HttpRequestLabels {
    pub env: String,
    pub app: String,
    pub route_kind: RouteKind,
    pub method: String,
    pub status_class: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct ProxyUpstreamLabels {
    pub env: String,
    pub app: String,
    pub phase: ProxyPhase,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct OperationLabels {
    pub kind: OperationKind,
    pub status: OperationStatus,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct SupervisorEventLabels {
    pub env: String,
    pub app: String,
    pub event: SupervisorEventKind,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct DbQueryLabels {
    pub env: String,
    pub app: String,
    pub provider: String,
    pub status: OperationStatus,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct SecOpsEventLabels {
    pub env: String,
    pub app: String,
    pub stage: String,
    pub action: SecOpsAction,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct AppLabels {
    pub env: String,
    pub app: String,
}

/// Snapshot of per-app supervision gauges pushed into Prometheus metrics.
#[derive(Debug, Clone)]
pub struct AppMetricsSnapshot {
    pub cpu_percent: f64,
    pub rss_bytes: u64,
    pub total_restarts: u64,
    pub uptime_seconds: f64,
    pub health_latency_seconds: f64,
    pub state: AppRuntimeStateCode,
}

/// Maps an HTTP status code to a low-cardinality status class string.
pub fn status_class(status: u16) -> &'static str {
    match status {
        200..=299 => "2xx",
        300..=399 => "3xx",
        400..=499 => "4xx",
        500..=599 => "5xx",
        _ => "other",
    }
}

fn normalize_method(method: &str) -> String {
    match method.trim().to_ascii_uppercase().as_str() {
        "GET" => "GET".to_owned(),
        "HEAD" => "HEAD".to_owned(),
        "POST" => "POST".to_owned(),
        "PUT" => "PUT".to_owned(),
        "PATCH" => "PATCH".to_owned(),
        "DELETE" => "DELETE".to_owned(),
        "OPTIONS" => "OPTIONS".to_owned(),
        _ => "OTHER".to_owned(),
    }
}

/// Low-cardinality Prometheus metrics registry for `neosco-launcher`.
pub struct MetricsRegistry {
    registry: Arc<RwLock<Registry>>,

    // HTTP metrics
    pub http_requests: Family<HttpRequestLabels, Counter>,
    pub http_request_duration_seconds: Family<HttpRequestLabels, Histogram>,
    pub http_request_bytes: Family<HttpRequestLabels, Counter>,
    pub http_response_bytes: Family<HttpRequestLabels, Counter>,

    // Proxy upstream timings
    pub proxy_upstream_duration_seconds: Family<ProxyUpstreamLabels, Histogram>,

    // Operations (deploy, rollback, backup, restore, health_check, self_update, registry_fetch, scheduler, sqlite)
    pub operations: Family<OperationLabels, Counter>,
    pub operation_duration_seconds: Family<OperationLabels, Histogram>,

    // Supervisor events
    pub supervisor_events: Family<SupervisorEventLabels, Counter>,

    // DB query console metrics (metadata-only, never SQL text/params)
    pub db_queries: Family<DbQueryLabels, Counter>,
    pub db_query_duration_seconds: Family<DbQueryLabels, Histogram>,

    // SecOps metrics
    pub secops_events: Family<SecOpsEventLabels, Counter>,

    // Launcher process & Tokio runtime gauges
    pub process_cpu_percent: Gauge<f64, AtomicU64>,
    pub process_rss_bytes: Gauge<u64, AtomicU64>,
    pub process_open_fds: Gauge<u64, AtomicU64>,
    pub process_threads: Gauge<u64, AtomicU64>,
    pub tokio_workers: Gauge<u64, AtomicU64>,
    pub tokio_alive_tasks: Gauge<u64, AtomicU64>,
    pub tokio_global_queue_depth: Gauge<u64, AtomicU64>,

    // Per-app supervision gauges & restart counter
    pub app_cpu_percent: Family<AppLabels, Gauge<f64, AtomicU64>>,
    pub app_rss_bytes: Family<AppLabels, Gauge<u64, AtomicU64>>,
    pub app_restarts: Family<AppLabels, Counter>,
    pub app_uptime_seconds: Family<AppLabels, Gauge<f64, AtomicU64>>,
    pub app_health_latency_seconds: Family<AppLabels, Gauge<f64, AtomicU64>>,
    pub app_state: Family<AppLabels, Gauge>,
}

impl std::fmt::Debug for MetricsRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MetricsRegistry").finish_non_exhaustive()
    }
}

impl Default for MetricsRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl MetricsRegistry {
    /// Creates and registers all launcher Prometheus metric families.
    pub fn new() -> Self {
        let mut registry = Registry::default();

        let http_requests = Family::<HttpRequestLabels, Counter>::default();
        registry.register(
            "neosco_http_requests",
            "Total HTTP requests handled by the launcher across public and admin listeners",
            http_requests.clone(),
        );

        let http_request_duration_seconds =
            Family::<HttpRequestLabels, Histogram>::new_with_constructor(|| {
                Histogram::new(LATENCY_BUCKETS_SECONDS)
            });
        registry.register(
            "neosco_http_request_duration_seconds",
            "HTTP request latency in seconds",
            http_request_duration_seconds.clone(),
        );

        let http_request_bytes = Family::<HttpRequestLabels, Counter>::default();
        registry.register(
            "neosco_http_request_bytes",
            "Total HTTP request body bytes received",
            http_request_bytes.clone(),
        );

        let http_response_bytes = Family::<HttpRequestLabels, Counter>::default();
        registry.register(
            "neosco_http_response_bytes",
            "Total HTTP response body bytes sent",
            http_response_bytes.clone(),
        );

        let proxy_upstream_duration_seconds =
            Family::<ProxyUpstreamLabels, Histogram>::new_with_constructor(|| {
                Histogram::new(LATENCY_BUCKETS_SECONDS)
            });
        registry.register(
            "neosco_proxy_upstream_duration_seconds",
            "Proxy upstream timing breakdown (connect, ttfb, total) in seconds",
            proxy_upstream_duration_seconds.clone(),
        );

        let operations = Family::<OperationLabels, Counter>::default();
        registry.register(
            "neosco_operations",
            "Total lifecycle and internal launcher operations",
            operations.clone(),
        );

        let operation_duration_seconds =
            Family::<OperationLabels, Histogram>::new_with_constructor(|| {
                Histogram::new(exponential_buckets(0.005, 2.0, 14))
            });
        registry.register(
            "neosco_operation_duration_seconds",
            "Duration of lifecycle and internal launcher operations in seconds",
            operation_duration_seconds.clone(),
        );

        let supervisor_events = Family::<SupervisorEventLabels, Counter>::default();
        registry.register(
            "neosco_supervisor_events",
            "Total supervisor lifecycle events per managed app",
            supervisor_events.clone(),
        );

        let db_queries = Family::<DbQueryLabels, Counter>::default();
        registry.register(
            "neosco_db_queries",
            "Total database query console executions (metadata-only)",
            db_queries.clone(),
        );

        let db_query_duration_seconds =
            Family::<DbQueryLabels, Histogram>::new_with_constructor(|| {
                Histogram::new(LATENCY_BUCKETS_SECONDS)
            });
        registry.register(
            "neosco_db_query_duration_seconds",
            "Duration of database query console executions in seconds",
            db_query_duration_seconds.clone(),
        );

        let secops_events = Family::<SecOpsEventLabels, Counter>::default();
        registry.register(
            "neosco_secops_events",
            "Total SecOps middleware decisions per stage and action",
            secops_events.clone(),
        );

        let process_cpu_percent = Gauge::<f64, AtomicU64>::default();
        registry.register(
            "neosco_process_cpu_percent",
            "Launcher process CPU usage percentage",
            process_cpu_percent.clone(),
        );

        let process_rss_bytes = Gauge::<u64, AtomicU64>::default();
        registry.register(
            "neosco_process_rss_bytes",
            "Launcher process resident set size in bytes",
            process_rss_bytes.clone(),
        );

        let process_open_fds = Gauge::<u64, AtomicU64>::default();
        registry.register(
            "neosco_process_open_fds",
            "Launcher process open file descriptors or handles",
            process_open_fds.clone(),
        );

        let process_threads = Gauge::<u64, AtomicU64>::default();
        registry.register(
            "neosco_process_threads",
            "Launcher process OS thread count",
            process_threads.clone(),
        );

        let tokio_workers = Gauge::<u64, AtomicU64>::default();
        registry.register(
            "neosco_tokio_workers",
            "Tokio runtime worker thread count",
            tokio_workers.clone(),
        );

        let tokio_alive_tasks = Gauge::<u64, AtomicU64>::default();
        registry.register(
            "neosco_tokio_alive_tasks",
            "Tokio runtime active task count",
            tokio_alive_tasks.clone(),
        );

        let tokio_global_queue_depth = Gauge::<u64, AtomicU64>::default();
        registry.register(
            "neosco_tokio_global_queue_depth",
            "Tokio runtime global injection queue depth",
            tokio_global_queue_depth.clone(),
        );

        let app_cpu_percent = Family::<AppLabels, Gauge<f64, AtomicU64>>::default();
        registry.register(
            "neosco_app_cpu_percent",
            "Managed app CPU usage percentage",
            app_cpu_percent.clone(),
        );

        let app_rss_bytes = Family::<AppLabels, Gauge<u64, AtomicU64>>::default();
        registry.register(
            "neosco_app_rss_bytes",
            "Managed app resident set size in bytes",
            app_rss_bytes.clone(),
        );

        let app_restarts = Family::<AppLabels, Counter>::default();
        registry.register(
            "neosco_app_restarts",
            "Total restarts of a managed app",
            app_restarts.clone(),
        );

        let app_uptime_seconds = Family::<AppLabels, Gauge<f64, AtomicU64>>::default();
        registry.register(
            "neosco_app_uptime_seconds",
            "Managed app current uptime in seconds",
            app_uptime_seconds.clone(),
        );

        let app_health_latency_seconds = Family::<AppLabels, Gauge<f64, AtomicU64>>::default();
        registry.register(
            "neosco_app_health_latency_seconds",
            "Managed app latest health probe latency in seconds",
            app_health_latency_seconds.clone(),
        );

        let app_state = Family::<AppLabels, Gauge>::default();
        registry.register(
            "neosco_app_state",
            "Managed app runtime state code (0=STOPPED,1=STARTING,2=RUNNING,3=UNHEALTHY,4=CRASH_LOOP,5=STOPPING)",
            app_state.clone(),
        );

        Self {
            registry: Arc::new(RwLock::new(registry)),
            http_requests,
            http_request_duration_seconds,
            http_request_bytes,
            http_response_bytes,
            proxy_upstream_duration_seconds,
            operations,
            operation_duration_seconds,
            supervisor_events,
            db_queries,
            db_query_duration_seconds,
            secops_events,
            process_cpu_percent,
            process_rss_bytes,
            process_open_fds,
            process_threads,
            tokio_workers,
            tokio_alive_tasks,
            tokio_global_queue_depth,
            app_cpu_percent,
            app_rss_bytes,
            app_restarts,
            app_uptime_seconds,
            app_health_latency_seconds,
            app_state,
        }
    }

    /// Records an HTTP request with strictly low-cardinality labels (never raw URL paths or IPs).
    #[allow(clippy::too_many_arguments)]
    pub fn record_http_request(
        &self,
        env: &str,
        app: &str,
        route_kind: RouteKind,
        method: &str,
        status: u16,
        duration_seconds: f64,
        request_bytes: u64,
        response_bytes: u64,
    ) {
        let labels = HttpRequestLabels {
            env: env.to_owned(),
            app: app.to_owned(),
            route_kind,
            method: normalize_method(method),
            status_class: status_class(status).to_owned(),
        };
        self.http_requests.get_or_create(&labels).inc();
        self.http_request_duration_seconds
            .get_or_create(&labels)
            .observe(duration_seconds.max(0.0));
        if request_bytes > 0 {
            self.http_request_bytes
                .get_or_create(&labels)
                .inc_by(request_bytes);
        }
        if response_bytes > 0 {
            self.http_response_bytes
                .get_or_create(&labels)
                .inc_by(response_bytes);
        }
    }

    /// Records an upstream proxy timing observation (`connect` | `ttfb` | `total`).
    pub fn record_proxy_upstream(
        &self,
        env: &str,
        app: &str,
        phase: ProxyPhase,
        duration_seconds: f64,
    ) {
        let labels = ProxyUpstreamLabels {
            env: env.to_owned(),
            app: app.to_owned(),
            phase,
        };
        self.proxy_upstream_duration_seconds
            .get_or_create(&labels)
            .observe(duration_seconds.max(0.0));
    }

    /// Records a lifecycle or internal launcher operation.
    pub fn record_operation(
        &self,
        kind: OperationKind,
        status: OperationStatus,
        duration_seconds: f64,
    ) {
        let labels = OperationLabels { kind, status };
        self.operations.get_or_create(&labels).inc();
        self.operation_duration_seconds
            .get_or_create(&labels)
            .observe(duration_seconds.max(0.0));
    }

    /// Records a supervisor lifecycle event for a managed app.
    pub fn record_supervisor_event(&self, env: &str, app: &str, event: SupervisorEventKind) {
        let labels = SupervisorEventLabels {
            env: env.to_owned(),
            app: app.to_owned(),
            event,
        };
        self.supervisor_events.get_or_create(&labels).inc();
        if event == SupervisorEventKind::restart {
            self.app_restarts
                .get_or_create(&AppLabels {
                    env: env.to_owned(),
                    app: app.to_owned(),
                })
                .inc();
        }
    }

    /// Records a database query console execution (metadata-only; never SQL text or parameters).
    pub fn record_db_query(
        &self,
        env: &str,
        app: &str,
        provider: &str,
        status: OperationStatus,
        duration_seconds: f64,
    ) {
        let labels = DbQueryLabels {
            env: env.to_owned(),
            app: app.to_owned(),
            provider: provider.trim().to_ascii_lowercase(),
            status,
        };
        self.db_queries.get_or_create(&labels).inc();
        self.db_query_duration_seconds
            .get_or_create(&labels)
            .observe(duration_seconds.max(0.0));
    }

    /// Records a SecOps middleware decision event.
    pub fn record_secops_event(&self, env: &str, app: &str, stage: &str, action: SecOpsAction) {
        let labels = SecOpsEventLabels {
            env: env.to_owned(),
            app: app.to_owned(),
            stage: stage.to_owned(),
            action,
        };
        self.secops_events.get_or_create(&labels).inc();
    }

    /// Updates launcher process and Tokio runtime gauges.
    #[allow(clippy::too_many_arguments)]
    pub fn update_launcher_process_metrics(
        &self,
        cpu_percent: f64,
        rss_bytes: u64,
        open_fds: u64,
        threads: u64,
        tokio_workers: usize,
        tokio_alive_tasks: usize,
        tokio_global_queue_depth: usize,
    ) {
        self.process_cpu_percent.set(cpu_percent);
        self.process_rss_bytes.set(rss_bytes);
        self.process_open_fds.set(open_fds);
        self.process_threads.set(threads);
        self.tokio_workers.set(tokio_workers as u64);
        self.tokio_alive_tasks.set(tokio_alive_tasks as u64);
        self.tokio_global_queue_depth
            .set(tokio_global_queue_depth as u64);
    }

    /// Updates per-app supervision gauges and restart counter.
    pub fn update_app_metrics(&self, env: &str, app: &str, snapshot: &AppMetricsSnapshot) {
        let labels = AppLabels {
            env: env.to_owned(),
            app: app.to_owned(),
        };
        self.app_cpu_percent
            .get_or_create(&labels)
            .set(snapshot.cpu_percent);
        self.app_rss_bytes
            .get_or_create(&labels)
            .set(snapshot.rss_bytes);
        self.app_uptime_seconds
            .get_or_create(&labels)
            .set(snapshot.uptime_seconds);
        self.app_health_latency_seconds
            .get_or_create(&labels)
            .set(snapshot.health_latency_seconds);
        self.app_state
            .get_or_create(&labels)
            .set(snapshot.state as i64);

        let restarts = self.app_restarts.get_or_create(&labels);
        let current = restarts.get();
        if snapshot.total_restarts > current {
            restarts.inc_by(snapshot.total_restarts - current);
        }
    }

    /// Encodes all registered metrics in OpenMetrics / Prometheus text format.
    pub fn encode_prometheus_text(&self) -> String {
        let mut buffer = String::new();
        let guard = self.registry.read().expect("metrics registry lock");
        encode(&mut buffer, &guard).expect("writing to String never fails");
        buffer
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_class_maps_ranges_correctly() {
        assert_eq!(status_class(200), "2xx");
        assert_eq!(status_class(204), "2xx");
        assert_eq!(status_class(301), "3xx");
        assert_eq!(status_class(404), "4xx");
        assert_eq!(status_class(502), "5xx");
        assert_eq!(status_class(101), "other");
    }

    #[test]
    fn prometheus_text_encodes_expected_metrics_with_low_cardinality_labels_only() {
        let metrics = MetricsRegistry::new();

        metrics.record_http_request("prod", "web", RouteKind::app, "get", 200, 0.042, 512, 4096);
        metrics.record_proxy_upstream("prod", "web", ProxyPhase::ttfb, 0.015);
        metrics.record_operation(OperationKind::deploy, OperationStatus::ok, 1.25);
        metrics.record_supervisor_event("prod", "web", SupervisorEventKind::restart);
        metrics.record_db_query("prod", "db", "postgresql", OperationStatus::ok, 0.008);
        metrics.record_secops_event("prod", "web", "waf", SecOpsAction::block);
        metrics.update_launcher_process_metrics(12.5, 64_000_000, 32, 8, 4, 15, 0);
        metrics.update_app_metrics(
            "prod",
            "web",
            &AppMetricsSnapshot {
                cpu_percent: 3.2,
                rss_bytes: 128_000_000,
                total_restarts: 2,
                uptime_seconds: 3600.0,
                health_latency_seconds: 0.004,
                state: AppRuntimeStateCode::Running,
            },
        );

        let text = metrics.encode_prometheus_text();

        for expected in [
            "neosco_http_requests_total",
            "neosco_http_request_duration_seconds",
            "neosco_http_request_bytes_total",
            "neosco_http_response_bytes_total",
            "neosco_proxy_upstream_duration_seconds",
            "neosco_operations_total",
            "neosco_operation_duration_seconds",
            "neosco_supervisor_events_total",
            "neosco_db_queries_total",
            "neosco_db_query_duration_seconds",
            "neosco_secops_events_total",
            "neosco_process_cpu_percent",
            "neosco_process_rss_bytes",
            "neosco_process_open_fds",
            "neosco_process_threads",
            "neosco_tokio_workers",
            "neosco_tokio_alive_tasks",
            "neosco_tokio_global_queue_depth",
            "neosco_app_cpu_percent",
            "neosco_app_rss_bytes",
            "neosco_app_restarts_total",
            "neosco_app_uptime_seconds",
            "neosco_app_health_latency_seconds",
            "neosco_app_state",
        ] {
            assert!(
                text.contains(expected),
                "encoded metrics missing '{expected}'"
            );
        }

        // Verify low-cardinality label keys on HTTP requests line.
        let http_line = text
            .lines()
            .find(|l| l.starts_with("neosco_http_requests_total{"))
            .expect("http_requests_total sample line");
        assert!(http_line.contains(r#"env="prod""#));
        assert!(http_line.contains(r#"app="web""#));
        assert!(http_line.contains(r#"route_kind="app""#));
        assert!(http_line.contains(r#"method="GET""#));
        assert!(http_line.contains(r#"status_class="2xx""#));
        assert!(!http_line.contains("path="));
        assert!(!http_line.contains("ip="));
        assert!(!http_line.contains("client_ip="));
    }
}
