use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use sysinfo::{Disks, Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
use thiserror::Error;

use super::metrics::MetricsRegistry;
use super::otel::ExporterStatus;

const WINDOW_SECONDS: usize = 10;
const DEFAULT_MIN_FREE_BYTES: u64 = 500 * 1024 * 1024; // 500 MiB
const DEFAULT_MIN_FREE_PERCENT: f64 = 5.0;

/// Live supervision status for a managed app shown in the "Launcher health" dashboard.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PerAppLiveStats {
    pub env: String,
    pub app: String,
    pub state: String,
    pub request_rate_rps: f64,
    pub error_rate_rps: f64,
    pub avg_latency_ms: f64,
    pub cpu_percent: f32,
    pub rss_bytes: u64,
    pub restarts: u64,
    pub uptime_seconds: u64,
    pub health_latency_ms: f64,
}

/// Ephemeral in-memory live telemetry snapshot for the built-in "Launcher health" dashboard.
///
/// No local history is stored; rates reflect only the current 10-second sliding window.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveSnapshot {
    pub request_rate_rps: f64,
    pub error_rate_rps: f64,
    pub avg_latency_ms: f64,
    pub in_flight_operations: u64,
    pub per_app_live: Vec<PerAppLiveStats>,
    pub launcher_cpu_percent: f32,
    pub launcher_rss_bytes: u64,
    pub launcher_open_fds: u64,
    pub launcher_threads: u64,
    pub tokio_workers: usize,
    pub tokio_alive_tasks: usize,
    pub tokio_global_queue_depth: usize,
    pub disk_free_bytes: u64,
    pub disk_total_bytes: u64,
    pub disk_free_percent: f64,
    pub exporter_status: ExporterStatus,
    pub log_level: String,
}

#[derive(Debug, Clone, Copy, Default)]
struct SecondBucket {
    epoch_sec: u64,
    requests: u64,
    errors: u64,
    total_latency_ms: f64,
}

#[derive(Debug)]
struct SlidingRateWindow {
    started_at_sec: u64,
    buckets: [SecondBucket; WINDOW_SECONDS],
}

impl SlidingRateWindow {
    fn new(now_sec: u64) -> Self {
        Self {
            started_at_sec: now_sec,
            buckets: [SecondBucket::default(); WINDOW_SECONDS],
        }
    }

    fn record(&mut self, now_sec: u64, is_error: bool, latency_ms: f64) {
        let idx = (now_sec as usize) % WINDOW_SECONDS;
        let bucket = &mut self.buckets[idx];
        if bucket.epoch_sec != now_sec {
            *bucket = SecondBucket {
                epoch_sec: now_sec,
                requests: 0,
                errors: 0,
                total_latency_ms: 0.0,
            };
        }
        bucket.requests = bucket.requests.saturating_add(1);
        if is_error {
            bucket.errors = bucket.errors.saturating_add(1);
        }
        if latency_ms.is_finite() && latency_ms >= 0.0 {
            bucket.total_latency_ms += latency_ms;
        }
    }

    fn summarize(&self, now_sec: u64) -> (f64, f64, f64) {
        let mut total_reqs = 0u64;
        let mut total_errs = 0u64;
        let mut total_lat_ms = 0.0f64;

        for b in &self.buckets {
            if b.epoch_sec > 0 && now_sec.saturating_sub(b.epoch_sec) < WINDOW_SECONDS as u64 {
                total_reqs = total_reqs.saturating_add(b.requests);
                total_errs = total_errs.saturating_add(b.errors);
                total_lat_ms += b.total_latency_ms;
            }
        }

        let elapsed_secs = now_sec
            .saturating_sub(self.started_at_sec)
            .saturating_add(1)
            .clamp(1, WINDOW_SECONDS as u64) as f64;
        let req_rps = total_reqs as f64 / elapsed_secs;
        let err_rps = total_errs as f64 / elapsed_secs;
        let avg_latency_ms = if total_reqs > 0 {
            total_lat_ms / total_reqs as f64
        } else {
            0.0
        };
        (req_rps, err_rps, avg_latency_ms)
    }
}

/// Per-app supervision values fed into [`LiveCollector`].
#[derive(Debug, Clone)]
pub struct AppLiveInput {
    pub state: String,
    pub cpu_percent: f32,
    pub rss_bytes: u64,
    pub restarts: u64,
    pub uptime_seconds: u64,
    pub health_latency_ms: f64,
}

/// RAII guard decrementing `in_flight_operations` when an operation finishes.
#[derive(Debug)]
pub struct InFlightOperationGuard<'a> {
    counter: &'a AtomicU64,
}

impl Drop for InFlightOperationGuard<'_> {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Ephemeral in-memory collector for live launcher health metrics.
pub struct LiveCollector {
    global_window: Mutex<SlidingRateWindow>,
    per_app_windows: DashMap<(String, String), SlidingRateWindow>,
    per_app_supervision: DashMap<(String, String), AppLiveInput>,
    in_flight_operations: AtomicU64,
    system: Mutex<System>,
    disks: Mutex<Disks>,
}

impl std::fmt::Debug for LiveCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveCollector")
            .field(
                "in_flight_operations",
                &self.in_flight_operations.load(Ordering::Acquire),
            )
            .finish_non_exhaustive()
    }
}

impl Default for LiveCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl LiveCollector {
    pub fn new() -> Self {
        let now_sec = current_epoch_sec();
        Self {
            global_window: Mutex::new(SlidingRateWindow::new(now_sec)),
            per_app_windows: DashMap::new(),
            per_app_supervision: DashMap::new(),
            in_flight_operations: AtomicU64::new(0),
            system: Mutex::new(System::new()),
            disks: Mutex::new(Disks::new_with_refreshed_list()),
        }
    }

    /// Marks the start of an in-flight lifecycle operation; decremented automatically on drop.
    pub fn begin_operation(&self) -> InFlightOperationGuard<'_> {
        self.in_flight_operations.fetch_add(1, Ordering::AcqRel);
        InFlightOperationGuard {
            counter: &self.in_flight_operations,
        }
    }

    /// Returns the current number of in-flight operations.
    pub fn in_flight_operations(&self) -> u64 {
        self.in_flight_operations.load(Ordering::Acquire)
    }

    /// Records a single HTTP request into the 10-second in-memory rate window.
    pub fn record_request(
        &self,
        env: Option<&str>,
        app: Option<&str>,
        status: u16,
        latency_ms: f64,
    ) {
        let now_sec = current_epoch_sec();
        let is_error = status >= 500;
        if let Ok(mut global) = self.global_window.lock() {
            global.record(now_sec, is_error, latency_ms);
        }
        if let (Some(env_slug), Some(app_name)) = (env, app) {
            let key = (env_slug.to_owned(), app_name.to_owned());
            let mut entry = self
                .per_app_windows
                .entry(key)
                .or_insert_with(|| SlidingRateWindow::new(now_sec));
            entry.record(now_sec, is_error, latency_ms);
        }
    }

    /// Updates live per-app supervision stats (does not store historical series).
    pub fn update_app_supervision(&self, env: &str, app: &str, input: AppLiveInput) {
        self.per_app_supervision
            .insert((env.to_owned(), app.to_owned()), input);
    }

    /// Removes a deleted or stopped app from live supervision tracking.
    pub fn remove_app_supervision(&self, env: &str, app: &str) {
        let key = (env.to_owned(), app.to_owned());
        self.per_app_supervision.remove(&key);
        self.per_app_windows.remove(&key);
    }

    /// Builds a point-in-time [`LiveSnapshot`] and refreshes Prometheus launcher process gauges.
    pub fn snapshot(
        &self,
        data_dir: &Path,
        metrics: &MetricsRegistry,
        exporter_status: ExporterStatus,
        log_level: String,
    ) -> LiveSnapshot {
        let now_sec = current_epoch_sec();
        let (request_rate_rps, error_rate_rps, avg_latency_ms) = self
            .global_window
            .lock()
            .map(|g| g.summarize(now_sec))
            .unwrap_or((0.0, 0.0, 0.0));

        let (launcher_cpu_percent, launcher_rss_bytes) = self.sample_self_process();
        let (launcher_open_fds, launcher_threads) = sample_os_process_counts();
        let (tokio_workers, tokio_alive_tasks, tokio_global_queue_depth) =
            sample_tokio_runtime_metrics();

        metrics.update_launcher_process_metrics(
            f64::from(launcher_cpu_percent),
            launcher_rss_bytes,
            launcher_open_fds,
            launcher_threads,
            tokio_workers,
            tokio_alive_tasks,
            tokio_global_queue_depth,
        );

        let disk_status = self.sample_disk_for_path(data_dir).unwrap_or(DiskStatus {
            mount_point: String::new(),
            available_bytes: 0,
            total_bytes: 0,
            free_percent: 0.0,
        });

        let mut per_app_live = Vec::new();
        for entry in &self.per_app_supervision {
            let (env, app) = entry.key();
            let sup = entry.value();
            let (app_req_rps, app_err_rps, app_lat_ms) = self
                .per_app_windows
                .get(&(env.clone(), app.clone()))
                .map(|w| w.summarize(now_sec))
                .unwrap_or((0.0, 0.0, 0.0));

            per_app_live.push(PerAppLiveStats {
                env: env.clone(),
                app: app.clone(),
                state: sup.state.clone(),
                request_rate_rps: app_req_rps,
                error_rate_rps: app_err_rps,
                avg_latency_ms: app_lat_ms,
                cpu_percent: sup.cpu_percent,
                rss_bytes: sup.rss_bytes,
                restarts: sup.restarts,
                uptime_seconds: sup.uptime_seconds,
                health_latency_ms: sup.health_latency_ms,
            });
        }
        per_app_live.sort_by(|a, b| a.env.cmp(&b.env).then_with(|| a.app.cmp(&b.app)));

        LiveSnapshot {
            request_rate_rps,
            error_rate_rps,
            avg_latency_ms,
            in_flight_operations: self.in_flight_operations(),
            per_app_live,
            launcher_cpu_percent,
            launcher_rss_bytes,
            launcher_open_fds,
            launcher_threads,
            tokio_workers,
            tokio_alive_tasks,
            tokio_global_queue_depth,
            disk_free_bytes: disk_status.available_bytes,
            disk_total_bytes: disk_status.total_bytes,
            disk_free_percent: disk_status.free_percent,
            exporter_status,
            log_level,
        }
    }

    fn sample_self_process(&self) -> (f32, u64) {
        let pid = Pid::from_u32(std::process::id());
        let Ok(mut sys) = self.system.lock() else {
            return (0.0, 0);
        };
        let refresh = ProcessRefreshKind::nothing()
            .with_cpu()
            .with_memory()
            .with_exe(UpdateKind::OnlyIfNotSet);
        sys.refresh_processes_specifics(ProcessesToUpdate::Some(&[pid]), true, refresh);
        if let Some(proc_info) = sys.process(pid) {
            (proc_info.cpu_usage(), proc_info.memory())
        } else {
            (0.0, 0)
        }
    }

    fn sample_disk_for_path(&self, path: &Path) -> Result<DiskStatus, DiskSpaceError> {
        let mut disks = self
            .disks
            .lock()
            .map_err(|_| DiskSpaceError::Internal("disk list lock poisoned".to_owned()))?;
        disks.refresh(true);
        find_matching_disk(&disks, path)
    }
}

fn current_epoch_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn sample_tokio_runtime_metrics() -> (usize, usize, usize) {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        let m = handle.metrics();
        (m.num_workers(), m.num_alive_tasks(), m.global_queue_depth())
    } else {
        (0, 0, 0)
    }
}

fn sample_os_process_counts() -> (u64, u64) {
    #[cfg(target_os = "linux")]
    {
        let open_fds = std::fs::read_dir("/proc/self/fd")
            .map(|iter| iter.count() as u64)
            .unwrap_or(0);
        let threads = std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|status| {
                status
                    .lines()
                    .find(|l| l.starts_with("Threads:"))
                    .and_then(|l| l.trim_start_matches("Threads:").trim().parse::<u64>().ok())
            })
            .unwrap_or(0);
        (open_fds, threads)
    }
    #[cfg(not(target_os = "linux"))]
    {
        (0, 0)
    }
}

// -----------------------------------------------------------------------------
// Disk space preflight guard (before downloads and backups)
// -----------------------------------------------------------------------------

/// Thresholds enforced before artifact downloads or backups proceed.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskPreflightConfig {
    pub min_free_bytes: u64,
    pub min_free_percent: f64,
}

impl Default for DiskPreflightConfig {
    fn default() -> Self {
        Self {
            min_free_bytes: DEFAULT_MIN_FREE_BYTES,
            min_free_percent: DEFAULT_MIN_FREE_PERCENT,
        }
    }
}

/// Measured filesystem availability for a target directory.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskStatus {
    pub mount_point: String,
    pub available_bytes: u64,
    pub total_bytes: u64,
    pub free_percent: f64,
}

/// Error returned when free disk space fails preflight checks.
#[derive(Debug, Error)]
pub enum DiskSpaceError {
    #[error(
        "insufficient disk space on '{mount_point}': {available_bytes} bytes free ({free_percent:.2}%), minimum required {required_bytes} bytes"
    )]
    InsufficientBytes {
        mount_point: String,
        available_bytes: u64,
        required_bytes: u64,
        free_percent: f64,
    },

    #[error(
        "insufficient disk space on '{mount_point}': {free_percent:.2}% free, minimum required {required_percent:.2}%"
    )]
    InsufficientPercent {
        mount_point: String,
        available_bytes: u64,
        free_percent: f64,
        required_percent: f64,
    },

    #[error("unable to determine filesystem capacity for '{0}'")]
    NoMatchingDisk(String),

    #[error("disk preflight I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("internal disk preflight error: {0}")]
    Internal(String),
}

fn resolve_existing_ancestor(path: &Path) -> std::io::Result<std::path::PathBuf> {
    let mut cursor = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };

    loop {
        if cursor.exists() {
            return std::fs::canonicalize(&cursor);
        }
        if !cursor.pop() {
            return Ok(path.to_path_buf());
        }
    }
}

fn normalize_path_for_mount_match(path: &Path) -> std::path::PathBuf {
    #[cfg(windows)]
    {
        let raw = path.to_string_lossy();
        let stripped = raw
            .strip_prefix(r"\\?\UNC\")
            .map(|rest| format!(r"\\{rest}"))
            .or_else(|| raw.strip_prefix(r"\\?\").map(str::to_owned))
            .unwrap_or_else(|| raw.into_owned());
        std::path::PathBuf::from(stripped.to_ascii_lowercase())
    }
    #[cfg(not(windows))]
    {
        path.to_path_buf()
    }
}

fn find_matching_disk(disks: &Disks, path: &Path) -> Result<DiskStatus, DiskSpaceError> {
    let resolved = resolve_existing_ancestor(path)?;
    let normalized_resolved = normalize_path_for_mount_match(&resolved);

    let best = disks
        .list()
        .iter()
        .filter(|disk| {
            let normalized_mount = normalize_path_for_mount_match(disk.mount_point());
            normalized_resolved.starts_with(&normalized_mount) && disk.total_space() > 0
        })
        .max_by_key(|disk| disk.mount_point().as_os_str().len());

    if let Some(disk) = best {
        let available_bytes = disk.available_space();
        let total_bytes = disk.total_space();
        let free_percent = (available_bytes as f64 / total_bytes as f64) * 100.0;
        return Ok(DiskStatus {
            mount_point: disk.mount_point().display().to_string(),
            available_bytes,
            total_bytes,
            free_percent,
        });
    }

    #[cfg(unix)]
    {
        statvfs_disk_status(&resolved)
    }

    #[cfg(not(unix))]
    Err(DiskSpaceError::NoMatchingDisk(
        resolved.display().to_string(),
    ))
}

#[cfg(unix)]
fn statvfs_disk_status(resolved: &Path) -> Result<DiskStatus, DiskSpaceError> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let c_path = CString::new(resolved.as_os_str().as_bytes())
        .map_err(|_| DiskSpaceError::Internal("path contains interior NUL byte".to_owned()))?;
    // SAFETY: `c_path` is a valid NUL-terminated C string and `stat` is a plain C struct.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return Err(DiskSpaceError::Io(std::io::Error::last_os_error()));
    }

    let block_size = if stat.f_frsize > 0 {
        stat.f_frsize as u64
    } else {
        stat.f_bsize as u64
    };
    let available_bytes = (stat.f_bavail as u64).saturating_mul(block_size);
    let total_bytes = (stat.f_blocks as u64).saturating_mul(block_size);
    if total_bytes == 0 {
        return Err(DiskSpaceError::NoMatchingDisk(
            resolved.display().to_string(),
        ));
    }
    let free_percent = (available_bytes as f64 / total_bytes as f64) * 100.0;

    Ok(DiskStatus {
        mount_point: resolved.display().to_string(),
        available_bytes,
        total_bytes,
        free_percent,
    })
}

/// Checks whether the filesystem backing `path` satisfies `cfg` before starting a download or
/// backup.
pub fn check_disk_space(
    path: &Path,
    cfg: &DiskPreflightConfig,
) -> Result<DiskStatus, DiskSpaceError> {
    let disks = Disks::new_with_refreshed_list();
    let status = find_matching_disk(&disks, path)?;

    if status.available_bytes < cfg.min_free_bytes {
        return Err(DiskSpaceError::InsufficientBytes {
            mount_point: status.mount_point,
            available_bytes: status.available_bytes,
            required_bytes: cfg.min_free_bytes,
            free_percent: status.free_percent,
        });
    }
    if status.free_percent < cfg.min_free_percent {
        return Err(DiskSpaceError::InsufficientPercent {
            mount_point: status.mount_point,
            available_bytes: status.available_bytes,
            free_percent: status.free_percent,
            required_percent: cfg.min_free_percent,
        });
    }

    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn live_collector_builds_ephemeral_snapshot_and_tracks_in_flight() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let collector = LiveCollector::new();
        let metrics = MetricsRegistry::new();

        collector.record_request(Some("prod"), Some("web"), 200, 12.0);
        collector.record_request(Some("prod"), Some("web"), 502, 48.0);
        collector.update_app_supervision(
            "prod",
            "web",
            AppLiveInput {
                state: "RUNNING".to_owned(),
                cpu_percent: 4.5,
                rss_bytes: 32_000_000,
                restarts: 1,
                uptime_seconds: 600,
                health_latency_ms: 3.2,
            },
        );

        let _guard = collector.begin_operation();
        let snap = collector.snapshot(
            tmp.path(),
            &metrics,
            ExporterStatus::default(),
            "info".to_owned(),
        );

        assert!(snap.request_rate_rps > 0.0);
        assert!(snap.error_rate_rps > 0.0);
        assert!((snap.avg_latency_ms - 30.0).abs() < 0.001);
        assert_eq!(snap.in_flight_operations, 1);
        assert_eq!(snap.per_app_live.len(), 1);
        assert_eq!(snap.per_app_live[0].app, "web");
        assert_eq!(snap.per_app_live[0].restarts, 1);
        assert!(snap.disk_total_bytes > 0);
        assert_eq!(snap.log_level, "info");
        assert!(snap.tokio_workers >= 1);

        drop(_guard);
        assert_eq!(collector.in_flight_operations(), 0);
    }

    #[test]
    fn disk_preflight_passes_under_normal_threshold_and_fails_when_exceeded() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let non_existent_child = tmp.path().join("nested").join("backup.tar.gz");

        let relaxed = DiskPreflightConfig {
            min_free_bytes: 1,
            min_free_percent: 0.0,
        };
        let ok = check_disk_space(&non_existent_child, &relaxed).expect("should pass");
        assert!(ok.total_bytes > 0);
        assert!(ok.available_bytes >= 1);

        let impossible_bytes = DiskPreflightConfig {
            min_free_bytes: u64::MAX,
            min_free_percent: 0.0,
        };
        assert!(matches!(
            check_disk_space(tmp.path(), &impossible_bytes),
            Err(DiskSpaceError::InsufficientBytes { .. })
        ));

        let impossible_pct = DiskPreflightConfig {
            min_free_bytes: 0,
            min_free_percent: 100.1,
        };
        assert!(matches!(
            check_disk_space(tmp.path(), &impossible_pct),
            Err(DiskSpaceError::InsufficientPercent { .. })
        ));
    }
}
