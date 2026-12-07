pub mod adoption;
pub mod health;
pub mod logs;
pub mod process;
pub mod static_files;
pub mod watchdog;

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use serde::Serialize;
use thiserror::Error;
use tokio::process::Child;
use tokio::sync::{Mutex, broadcast, watch};
use tracing::{Instrument, info, info_span, warn};

use crate::contracts::app::{App, AppKind};
use crate::contracts::environment::{DesiredState, Environment};
use crate::state::{StateError, StateStore, now_utc_rfc3339};

use adoption::{
    PlatformProcessHandle, ProcessRuntimeRecord, ProcessRuntimeState, attach_after_spawn,
    get_process_runtime, list_process_runtimes, query_process_info, reopen_for_adoption,
    stop_platform_process, update_process_runtime_state, upsert_process_runtime,
    verify_adoption_candidate,
};
use health::wait_until_healthy;
use logs::{LogRotationConfig, app_log_path, maybe_rotate_log, open_inherited_log_files};
use process::{ResolvedProcessLaunch, resolve_process_launch, spawn_process_direct};
use watchdog::{
    DEFAULT_MEMORY_SUSTAINED_SECONDS, SupervisorEvent, SupervisorEventCallback,
    emit_supervisor_event, spawn_process_monitor,
};

pub use adoption::{
    ProcessOsInfo, ProcessRuntimeRecord as PersistedProcessRuntime,
    ProcessRuntimeState as RuntimeState,
};
pub use health::{
    CRASH_LOOP_THRESHOLD, CRASH_LOOP_WINDOW_SECONDS, CrashRecordOutcome, CrashWindowTracker,
    HealthProbeResult, MAX_RESTART_BACKOFF_SECONDS, calculate_backoff, probe_health,
};
pub use logs::{
    DEFAULT_MAX_LOG_SIZE_BYTES, DEFAULT_RETAIN_FILES, LogFollowHandle,
    LogRotationConfig as RotationConfig, RotationOutcome, follow_log_file, tail_log_lines,
};
pub use process::{
    PlaceholderContext, ProcessAppSettings, RedactedSecret, RestartPolicy, StaticAppSettings,
    StopSignal, compute_config_fingerprint, expand_placeholders, load_app_manifest,
    resolve_canonical_base_path,
};
pub use static_files::{StaticServeConfig, inject_base_href, serve_static_request};
pub use watchdog::{MemoryWatchdog, MemoryWatchdogStatus, SupervisorEvent as Event};

/// Errors returned by the process and static supervisor.
#[derive(Debug, Error)]
pub enum SupervisorError {
    #[error("state store error: {0}")]
    State(#[from] StateError),

    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid app kind for '{app}': expected {expected}")]
    InvalidAppKind { app: String, expected: &'static str },

    #[error("invalid settings: {0}")]
    InvalidSettings(String),

    #[error("invalid manifest: {0}")]
    InvalidManifest(String),

    #[error("missing executable configuration for process app '{app}'")]
    MissingExecutable { app: String },

    #[error("missing secret '{secret}' in environment '{env}'")]
    MissingSecret { env: String, secret: String },

    #[error("process app '{app}' is already running (pid {pid})")]
    AlreadyRunning { app: String, pid: u32 },

    #[error("no free port available in environment '{env}' block ({base_port}, size {block_size})")]
    NoFreePortInBlock {
        env: String,
        base_port: u16,
        block_size: u16,
    },

    #[error("startup health check failed: {0}")]
    HealthCheckFailed(String),

    #[error("process control error: {0}")]
    ProcessControl(String),

    #[error("app '{0}' not found")]
    NotFound(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MonitorControl {
    Running,
    StopAndExit,
    DetachLeaveChild,
}

pub(crate) struct LiveProcessState {
    pub pid: u32,
    pub start_time_secs: u64,
    pub port: Option<u16>,
    pub state: ProcessRuntimeState,
    pub started_at: String,
    pub started_instant: Instant,
    pub restarts: u32,
    pub cpu_percent: f32,
    pub rss_bytes: u64,
    pub last_health_latency_ms: Option<u64>,
    pub job_name: Option<String>,
    pub running_config_fingerprint: String,
    pub pending_reload: bool,
}

pub(crate) struct ManagedProcess {
    pub app_id: String,
    pub env_slug: String,
    pub app_name: String,
    pub launch: RwLock<ResolvedProcessLaunch>,
    pub log_path: PathBuf,
    pub live: RwLock<LiveProcessState>,
    pub child: Mutex<Option<Child>>,
    pub platform: RwLock<Arc<PlatformProcessHandle>>,
    pub control_tx: watch::Sender<MonitorControl>,
}

/// Live supervision snapshot for status, observability, and API views.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppRuntimeSnapshot {
    pub app_id: String,
    pub env_slug: String,
    pub app_name: String,
    pub pid: u32,
    pub state: ProcessRuntimeState,
    pub port: Option<u16>,
    pub uptime_secs: u64,
    pub restarts: u32,
    pub cpu_percent: f32,
    pub rss_bytes: u64,
    pub last_health_latency_ms: Option<u64>,
    pub pending_reload: bool,
    pub config_fingerprint: String,
    pub started_at: String,
    pub job_name: Option<String>,
}

/// Summary of startup reconciliation and child adoption.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReconcileReport {
    pub adopted: Vec<String>,
    pub started: Vec<String>,
    pub cleaned_stale: Vec<String>,
    pub stopped_unwanted: Vec<String>,
}

/// Cross-platform process and static app supervisor.
pub struct SupervisorManager {
    store: Arc<StateStore>,
    handles: Arc<DashMap<String, Arc<ManagedProcess>>>,
    events_tx: broadcast::Sender<SupervisorEvent>,
    callbacks: Arc<RwLock<Vec<Arc<dyn SupervisorEventCallback>>>>,
    log_rotation: LogRotationConfig,
    monitor_tick_interval: Duration,
    memory_sustained_duration: Duration,
}

impl SupervisorManager {
    pub fn new(store: Arc<StateStore>) -> Self {
        let (events_tx, _) = broadcast::channel(512);
        Self {
            store,
            handles: Arc::new(DashMap::new()),
            events_tx,
            callbacks: Arc::new(RwLock::new(Vec::new())),
            log_rotation: LogRotationConfig::default(),
            monitor_tick_interval: Duration::from_secs(1),
            memory_sustained_duration: Duration::from_secs(DEFAULT_MEMORY_SUSTAINED_SECONDS),
        }
    }

    pub fn with_log_rotation(mut self, config: LogRotationConfig) -> Self {
        self.log_rotation = config;
        self
    }

    #[cfg(all(test, unix))]
    pub(crate) fn with_monitor_timings(
        mut self,
        tick_interval: Duration,
        memory_sustained_duration: Duration,
    ) -> Self {
        self.monitor_tick_interval = tick_interval;
        self.memory_sustained_duration = memory_sustained_duration;
        self
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<SupervisorEvent> {
        self.events_tx.subscribe()
    }

    pub fn register_callback(&self, cb: Arc<dyn SupervisorEventCallback>) {
        self.callbacks.write().expect("callbacks lock").push(cb);
    }

    fn callbacks_snapshot(&self) -> Arc<Vec<Arc<dyn SupervisorEventCallback>>> {
        let guard = self.callbacks.read().expect("callbacks lock");
        Arc::new(guard.clone())
    }

    async fn default_environment_slug(&self) -> Result<Option<String>, SupervisorError> {
        let rec = self.store.get_setting("defaultEnvironment").await?;
        Ok(rec.and_then(|r| r.value.as_str().map(str::to_owned)))
    }

    /// Allocates a free loopback port in the environment's persisted port block, skipping ports
    /// currently assigned to active apps, `extra_reserved`, or already bound on `127.0.0.1`.
    pub async fn allocate_free_port(
        &self,
        env_slug: &str,
        extra_reserved: &[u16],
    ) -> Result<u16, SupervisorError> {
        let block = self.store.allocate_port_block(env_slug).await?;
        let mut used: HashSet<u16> = extra_reserved.iter().copied().collect();

        for entry in self.handles.iter() {
            if let Some(p) = entry.value().live.read().expect("live lock").port {
                used.insert(p);
            }
        }

        for row in list_process_runtimes(self.store.pool()).await? {
            if row.state.is_active()
                && let Some(p) = row.port
            {
                used.insert(p);
            }
        }

        for candidate in block.base_port..=block.end_port() {
            if used.contains(&candidate) {
                continue;
            }
            if is_loopback_port_available(candidate) {
                return Ok(candidate);
            }
        }

        Err(SupervisorError::NoFreePortInBlock {
            env: env_slug.to_owned(),
            base_port: block.base_port,
            block_size: block.block_size,
        })
    }

    /// Starts a managed `process` app, persisting its runtime metadata and waiting for its
    /// configured startup health probe within `healthTimeoutSeconds`.
    pub async fn start_app(
        &self,
        env: &Environment,
        app: &App,
        artifact_dir: Option<&Path>,
    ) -> Result<AppRuntimeSnapshot, SupervisorError> {
        if app.kind != AppKind::Process {
            return Err(SupervisorError::InvalidAppKind {
                app: format!("{}/{}", env.slug, app.name),
                expected: "process",
            });
        }

        let span = info_span!(
            "supervisor.start_app",
            env = %env.slug,
            app = %app.name,
            app_id = %app.id
        );

        async move {
            if let Some(existing) = self.handles.get(&app.id) {
                let pid = existing.live.read().expect("live lock").pid;
                if adoption::is_process_alive(pid) {
                    return Err(SupervisorError::AlreadyRunning {
                        app: format!("{}/{}", env.slug, app.name),
                        pid,
                    });
                }
                drop(existing);
                self.handles.remove(&app.id);
            }

            let default_env = self.default_environment_slug().await?;
            let port = self.allocate_free_port(&env.slug, &[]).await?;
            let launch = resolve_process_launch(
                self.store.data_dir(),
                env,
                app,
                &self.store,
                artifact_dir,
                default_env.as_deref(),
                Some(port),
            )
            .await?;

            let log_path = app_log_path(self.store.data_dir(), &env.slug, &app.name);
            let _ = maybe_rotate_log(&log_path, &self.log_rotation);
            let (stdout_file, stderr_file) = open_inherited_log_files(&log_path)?;

            let mut child = spawn_process_direct(&launch, stdout_file, stderr_file)?;
            let pid = child.id().ok_or_else(|| {
                SupervisorError::ProcessControl("spawned process has no PID".to_owned())
            })?;
            let (platform, job_name) = attach_after_spawn(&child, &env.slug, &app.name)?;
            let os_info = query_process_info(pid);
            let start_time_secs = os_info.map(|i| i.start_time_secs).unwrap_or(0);
            let now = now_utc_rfc3339();

            upsert_process_runtime(
                self.store.pool(),
                &ProcessRuntimeRecord {
                    app_id: app.id.clone(),
                    pid,
                    start_time_secs,
                    port: Some(port),
                    config_fingerprint: launch.config_fingerprint.clone(),
                    job_name: job_name.clone(),
                    state: ProcessRuntimeState::Starting,
                    started_at: now.clone(),
                    updated_at: now.clone(),
                },
            )
            .await?;

            let health_res = wait_until_healthy(
                Some(port),
                pid,
                &launch.health,
                Duration::from_secs(launch.health_timeout_seconds),
                || matches!(child.try_wait(), Ok(Some(_))),
            )
            .await;

            let probe = match health_res {
                Ok(p) => p,
                Err(err) => {
                    let _ = stop_platform_process(
                        &platform,
                        pid,
                        Some(&mut child),
                        launch.stop_signal,
                        Duration::from_secs(launch.stop_timeout_seconds),
                    )
                    .await;
                    let _ = update_process_runtime_state(
                        self.store.pool(),
                        &app.id,
                        ProcessRuntimeState::Stopped,
                    )
                    .await;
                    return Err(err);
                }
            };

            update_process_runtime_state(self.store.pool(), &app.id, ProcessRuntimeState::Running)
                .await?;

            let (control_tx, control_rx) = watch::channel(MonitorControl::Running);
            let managed = Arc::new(ManagedProcess {
                app_id: app.id.clone(),
                env_slug: env.slug.clone(),
                app_name: app.name.clone(),
                launch: RwLock::new(launch.clone()),
                log_path,
                live: RwLock::new(LiveProcessState {
                    pid,
                    start_time_secs,
                    port: Some(port),
                    state: ProcessRuntimeState::Running,
                    started_at: now,
                    started_instant: Instant::now(),
                    restarts: 0,
                    cpu_percent: os_info.map(|i| i.cpu_percent).unwrap_or(0.0),
                    rss_bytes: os_info.map(|i| i.memory_bytes).unwrap_or(0),
                    last_health_latency_ms: Some(probe.latency_ms),
                    job_name,
                    running_config_fingerprint: launch.config_fingerprint.clone(),
                    pending_reload: false,
                }),
                child: Mutex::new(Some(child)),
                platform: RwLock::new(Arc::new(platform)),
                control_tx,
            });

            self.handles.insert(app.id.clone(), Arc::clone(&managed));

            let callbacks = self.callbacks_snapshot();
            emit_supervisor_event(
                &self.events_tx,
                &callbacks,
                SupervisorEvent::Started {
                    env_slug: env.slug.clone(),
                    app_name: app.name.clone(),
                    app_id: app.id.clone(),
                    pid,
                    port: Some(port),
                },
            );

            spawn_process_monitor(
                Arc::clone(&managed),
                Arc::clone(&self.handles),
                Arc::clone(&self.store),
                self.events_tx.clone(),
                callbacks,
                self.log_rotation.clone(),
                control_rx,
                self.monitor_tick_interval,
                self.memory_sustained_duration,
            );

            Ok(snapshot_from_managed(&managed))
        }
        .instrument(span)
        .await
    }

    /// Stops a managed app gracefully (sending configured stop signal to its process group / Job
    /// Object, force-killing after `stopTimeoutSeconds`).
    pub async fn stop_app(&self, env_slug: &str, app_name: &str) -> Result<(), SupervisorError> {
        let app = self
            .store
            .get_app(env_slug, app_name)
            .await?
            .ok_or_else(|| SupervisorError::NotFound(format!("{env_slug}/{app_name}")))?;
        self.stop_app_by_id(&app.id).await
    }

    pub async fn stop_app_by_id(&self, app_id: &str) -> Result<(), SupervisorError> {
        let Some((_, managed)) = self.handles.remove(app_id) else {
            let _ = update_process_runtime_state(
                self.store.pool(),
                app_id,
                ProcessRuntimeState::Stopped,
            )
            .await;
            return Ok(());
        };

        let span = info_span!(
            "supervisor.stop_app",
            env = %managed.env_slug,
            app = %managed.app_name,
            app_id = %managed.app_id
        );

        async move {
            let _ = managed.control_tx.send(MonitorControl::StopAndExit);
            let (pid, stop_signal, stop_timeout) = {
                let mut live = managed.live.write().expect("live lock");
                live.state = ProcessRuntimeState::Stopping;
                let launch = managed.launch.read().expect("launch lock");
                (
                    live.pid,
                    launch.stop_signal,
                    Duration::from_secs(launch.stop_timeout_seconds),
                )
            };

            let _ = update_process_runtime_state(
                self.store.pool(),
                &managed.app_id,
                ProcessRuntimeState::Stopping,
            )
            .await;

            let mut child_guard = managed.child.lock().await;
            let platform = Arc::clone(&managed.platform.read().expect("platform lock"));
            stop_platform_process(
                &platform,
                pid,
                child_guard.as_mut(),
                stop_signal,
                stop_timeout,
            )
            .await?;
            *child_guard = None;

            {
                let mut live = managed.live.write().expect("live lock");
                live.state = ProcessRuntimeState::Stopped;
            }
            update_process_runtime_state(
                self.store.pool(),
                &managed.app_id,
                ProcessRuntimeState::Stopped,
            )
            .await?;

            let callbacks = self.callbacks_snapshot();
            emit_supervisor_event(
                &self.events_tx,
                &callbacks,
                SupervisorEvent::Stopped {
                    env_slug: managed.env_slug.clone(),
                    app_name: managed.app_name.clone(),
                    app_id: managed.app_id.clone(),
                    pid,
                },
            );

            Ok(())
        }
        .instrument(span)
        .await
    }

    pub async fn restart_app(
        &self,
        env: &Environment,
        app: &App,
        artifact_dir: Option<&Path>,
    ) -> Result<AppRuntimeSnapshot, SupervisorError> {
        self.stop_app_by_id(&app.id).await?;
        self.start_app(env, app, artifact_dir).await
    }

    /// Computes live config/secret fingerprint for `app` and compares it against the running
    /// process fingerprint persisted on `process_runtime` (or active handle).
    pub async fn is_pending_reload(
        &self,
        env: &Environment,
        app: &App,
        artifact_dir: Option<&Path>,
    ) -> Result<bool, SupervisorError> {
        if app.kind != AppKind::Process {
            return Ok(false);
        }

        let running_fp = if let Some(handle) = self.handles.get(&app.id) {
            let live = handle.live.read().expect("live lock");
            if !live.state.is_active() {
                return Ok(false);
            }
            live.running_config_fingerprint.clone()
        } else if let Some(row) = get_process_runtime(self.store.pool(), &app.id).await? {
            if !row.state.is_active() {
                return Ok(false);
            }
            row.config_fingerprint
        } else {
            return Ok(false);
        };

        let default_env = self.default_environment_slug().await?;
        let resolved = resolve_process_launch(
            self.store.data_dir(),
            env,
            app,
            &self.store,
            artifact_dir,
            default_env.as_deref(),
            None,
        )
        .await?;

        let pending = resolved.config_fingerprint != running_fp;
        if let Some(handle) = self.handles.get(&app.id) {
            handle.live.write().expect("live lock").pending_reload = pending;
        }
        Ok(pending)
    }

    pub fn get_app_runtime(&self, app_id: &str) -> Option<AppRuntimeSnapshot> {
        self.handles
            .get(app_id)
            .map(|entry| snapshot_from_managed(entry.value()))
    }

    pub fn get_app_runtime_by_name(
        &self,
        env_slug: &str,
        app_name: &str,
    ) -> Option<AppRuntimeSnapshot> {
        self.handles
            .iter()
            .find(|entry| {
                let m = entry.value();
                m.env_slug == env_slug && m.app_name == app_name
            })
            .map(|entry| snapshot_from_managed(entry.value()))
    }

    pub fn list_app_runtimes(&self) -> Vec<AppRuntimeSnapshot> {
        let mut out: Vec<AppRuntimeSnapshot> = self
            .handles
            .iter()
            .map(|entry| snapshot_from_managed(entry.value()))
            .collect();
        out.sort_by(|a, b| {
            a.env_slug
                .cmp(&b.env_slug)
                .then(a.app_name.cmp(&b.app_name))
        });
        out
    }

    /// Reconciles persisted `process_runtime` rows and two-level desired state on launcher startup.
    pub async fn reconcile_on_startup(&self) -> Result<ReconcileReport, SupervisorError> {
        self.reconcile_all(|_, _| None).await
    }

    /// Adopts surviving children whose `(pid, start_time_secs)` match OS state, cleans up stale
    /// rows, stops unwanted adopted apps whose desired state is now `STOPPED`, and starts any
    /// desired-running process apps not already active.
    pub async fn reconcile_all<F>(
        &self,
        artifact_dir_resolver: F,
    ) -> Result<ReconcileReport, SupervisorError>
    where
        F: Fn(&Environment, &App) -> Option<PathBuf>,
    {
        let mut report = ReconcileReport::default();
        let default_env = self.default_environment_slug().await?;

        // 1. Inspect persisted process_runtime rows for PID + start-time adoption.
        for row in list_process_runtimes(self.store.pool()).await? {
            if !row.state.is_active() {
                continue;
            }

            let Some(app) = self.store.get_app_by_id(&row.app_id).await? else {
                let _ = update_process_runtime_state(
                    self.store.pool(),
                    &row.app_id,
                    ProcessRuntimeState::Stopped,
                )
                .await;
                report.cleaned_stale.push(row.app_id);
                continue;
            };

            let Some(env) = self.store.get_environment(&app.environment).await? else {
                let _ = update_process_runtime_state(
                    self.store.pool(),
                    &row.app_id,
                    ProcessRuntimeState::Stopped,
                )
                .await;
                report.cleaned_stale.push(row.app_id);
                continue;
            };

            let Some(os_info) = verify_adoption_candidate(row.pid, row.start_time_secs) else {
                // Dead or PID reused by an unrelated process -> mark stopped, never kill/adopt.
                update_process_runtime_state(
                    self.store.pool(),
                    &row.app_id,
                    ProcessRuntimeState::Stopped,
                )
                .await?;
                report
                    .cleaned_stale
                    .push(format!("{}/{}", env.slug, app.name));
                continue;
            };

            let platform =
                reopen_for_adoption(row.pid, row.job_name.as_deref(), &env.slug, &app.name)?;

            let should_run = env.desired_state == DesiredState::Running
                && app.desired_state == DesiredState::Running
                && app.kind == AppKind::Process;

            let artifact_dir = artifact_dir_resolver(&env, &app);
            let launch = match resolve_process_launch(
                self.store.data_dir(),
                &env,
                &app,
                &self.store,
                artifact_dir.as_deref(),
                default_env.as_deref(),
                row.port,
            )
            .await
            {
                Ok(l) => l,
                Err(err) => {
                    warn!(
                        env = %env.slug,
                        app = %app.name,
                        error = %err,
                        "failed to resolve launch config while inspecting adoption candidate"
                    );
                    continue;
                }
            };

            if !should_run {
                let _ = stop_platform_process(
                    &platform,
                    row.pid,
                    None,
                    launch.stop_signal,
                    Duration::from_secs(launch.stop_timeout_seconds),
                )
                .await;
                update_process_runtime_state(
                    self.store.pool(),
                    &app.id,
                    ProcessRuntimeState::Stopped,
                )
                .await?;
                report
                    .stopped_unwanted
                    .push(format!("{}/{}", env.slug, app.name));
                continue;
            }

            let pending_reload = launch.config_fingerprint != row.config_fingerprint;
            let adopted_state = if row.state == ProcessRuntimeState::Unhealthy {
                ProcessRuntimeState::Unhealthy
            } else {
                ProcessRuntimeState::Running
            };

            update_process_runtime_state(self.store.pool(), &app.id, adopted_state).await?;

            let log_path = app_log_path(self.store.data_dir(), &env.slug, &app.name);
            let (control_tx, control_rx) = watch::channel(MonitorControl::Running);
            let managed = Arc::new(ManagedProcess {
                app_id: app.id.clone(),
                env_slug: env.slug.clone(),
                app_name: app.name.clone(),
                launch: RwLock::new(launch),
                log_path,
                live: RwLock::new(LiveProcessState {
                    pid: row.pid,
                    start_time_secs: os_info.start_time_secs,
                    port: row.port,
                    state: adopted_state,
                    started_at: row.started_at.clone(),
                    started_instant: Instant::now(),
                    restarts: 0,
                    cpu_percent: os_info.cpu_percent,
                    rss_bytes: os_info.memory_bytes,
                    last_health_latency_ms: None,
                    job_name: row.job_name.clone(),
                    running_config_fingerprint: row.config_fingerprint.clone(),
                    pending_reload,
                }),
                child: Mutex::new(None),
                platform: RwLock::new(Arc::new(platform)),
                control_tx,
            });

            self.handles.insert(app.id.clone(), Arc::clone(&managed));

            let callbacks = self.callbacks_snapshot();
            emit_supervisor_event(
                &self.events_tx,
                &callbacks,
                SupervisorEvent::Adopted {
                    env_slug: env.slug.clone(),
                    app_name: app.name.clone(),
                    app_id: app.id.clone(),
                    pid: row.pid,
                    port: row.port,
                },
            );

            spawn_process_monitor(
                Arc::clone(&managed),
                Arc::clone(&self.handles),
                Arc::clone(&self.store),
                self.events_tx.clone(),
                callbacks,
                self.log_rotation.clone(),
                control_rx,
                self.monitor_tick_interval,
                self.memory_sustained_duration,
            );

            info!(
                env = %env.slug,
                app = %app.name,
                pid = row.pid,
                "adopted surviving managed process"
            );
            report.adopted.push(format!("{}/{}", env.slug, app.name));
        }

        // 2. Start any desired-running process apps not already active.
        for env in self.store.list_environments().await? {
            if env.desired_state != DesiredState::Running {
                continue;
            }
            for app in self.store.list_apps(&env.slug).await? {
                if app.kind != AppKind::Process || app.desired_state != DesiredState::Running {
                    continue;
                }
                if self.handles.contains_key(&app.id) {
                    continue;
                }
                let artifact_dir = artifact_dir_resolver(&env, &app);
                match self.start_app(&env, &app, artifact_dir.as_deref()).await {
                    Ok(_) => report.started.push(format!("{}/{}", env.slug, app.name)),
                    Err(err) => {
                        warn!(
                            env = %env.slug,
                            app = %app.name,
                            error = %err,
                            "failed to start app during startup reconciliation"
                        );
                    }
                }
            }
        }

        Ok(report)
    }

    /// Detaches all monitor tasks and drops in-memory handles WITHOUT stopping managed child
    /// processes so launcher restarts (`SIGTERM`/`SIGINT`) and self-updates remain zero-downtime.
    pub async fn shutdown_leaving_children(&self) {
        let keys: Vec<String> = self.handles.iter().map(|e| e.key().clone()).collect();
        for key in keys {
            if let Some((_, managed)) = self.handles.remove(&key) {
                let _ = managed.control_tx.send(MonitorControl::DetachLeaveChild);
            }
        }
    }

    /// Explicitly stops all managed applications (`stop-all` CLI or `/system/shutdown?stopApps=true`).
    pub async fn stop_all_apps(&self) -> Result<(), SupervisorError> {
        let keys: Vec<String> = self.handles.iter().map(|e| e.key().clone()).collect();
        let mut first_err: Option<SupervisorError> = None;
        for key in keys {
            if let Err(err) = self.stop_app_by_id(&key).await
                && first_err.is_none()
            {
                first_err = Some(err);
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

fn snapshot_from_managed(managed: &ManagedProcess) -> AppRuntimeSnapshot {
    let live = managed.live.read().expect("live lock");
    AppRuntimeSnapshot {
        app_id: managed.app_id.clone(),
        env_slug: managed.env_slug.clone(),
        app_name: managed.app_name.clone(),
        pid: live.pid,
        state: live.state,
        port: live.port,
        uptime_secs: live.started_instant.elapsed().as_secs(),
        restarts: live.restarts,
        cpu_percent: live.cpu_percent,
        rss_bytes: live.rss_bytes,
        last_health_latency_ms: live.last_health_latency_ms,
        pending_reload: live.pending_reload,
        config_fingerprint: live.running_config_fingerprint.clone(),
        started_at: live.started_at.clone(),
        job_name: live.job_name.clone(),
    }
}

fn is_loopback_port_available(port: u16) -> bool {
    std::net::TcpListener::bind(("127.0.0.1", port)).is_ok()
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use serde_json::json;

    use crate::config::{LauncherConfig, PortRange};

    use super::*;

    fn test_env(slug: &str, desired: DesiredState) -> Environment {
        Environment {
            schema_version: "1".to_owned(),
            slug: slug.to_owned(),
            alias: None,
            display_name: None,
            group: None,
            domains: vec![],
            default_app: None,
            channel: "stable".to_owned(),
            canonical_domain_only: false,
            public_status_visible: true,
            desired_state: desired,
        }
    }

    #[cfg(unix)]
    fn test_app(id: &str, env: &str, name: &str, settings: serde_json::Value) -> App {
        App {
            id: id.to_owned(),
            environment: env.to_owned(),
            name: name.to_owned(),
            alias: None,
            display_name: None,
            domains: vec![],
            kind: AppKind::Process,
            provider: None,
            settings,
            desired_state: DesiredState::Running,
            public_status_visible: true,
            canonical_domain_only: false,
            created_at: "2026-12-01T00:00:00Z".to_owned(),
            updated_at: "2026-12-01T00:00:00Z".to_owned(),
        }
    }

    #[tokio::test]
    async fn port_allocation_skips_bound_ports_and_stays_in_env_block() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(
            StateStore::open(&LauncherConfig {
                data_dir: tmp.path().to_path_buf(),
                port_range: PortRange::parse("41000-41999").unwrap(),
                port_block_size: 16,
                admin_port_override: None,
            })
            .await
            .unwrap(),
        );
        let env = test_env("prod", DesiredState::Running);
        store.create_environment(&env).await.unwrap();
        let block = store.get_port_block("prod").await.unwrap().unwrap();

        // Bind the first port in the block externally so allocator skips it.
        let occupied = std::net::TcpListener::bind(("127.0.0.1", block.base_port)).unwrap();
        let supervisor = SupervisorManager::new(Arc::clone(&store));

        let p1 = supervisor.allocate_free_port("prod", &[]).await.unwrap();
        assert_ne!(p1, block.base_port);
        assert!(p1 > block.base_port && p1 <= block.end_port());

        let p2 = supervisor.allocate_free_port("prod", &[p1]).await.unwrap();
        assert_ne!(p2, block.base_port);
        assert_ne!(p2, p1);
        assert!(p2 >= block.base_port && p2 <= block.end_port());

        drop(occupied);
        store.close().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn start_adopt_with_pid_start_time_and_reject_tampered_start_time() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(
            StateStore::open(&LauncherConfig {
                data_dir: tmp.path().to_path_buf(),
                port_range: PortRange::parse("42000-42999").unwrap(),
                port_block_size: 16,
                admin_port_override: None,
            })
            .await
            .unwrap(),
        );

        let env = test_env("prod", DesiredState::Running);
        store.create_environment(&env).await.unwrap();
        store
            .set_secret("prod", "MY_SECRET", "alpha-1")
            .await
            .unwrap();

        let app = store
            .create_app(&test_app(
                "app-sleeper",
                "prod",
                "sleeper",
                json!({
                    "releaseSource": "none",
                    "executable": "sleep",
                    "args": ["30"],
                    "secrets": ["MY_SECRET"],
                    "health": { "type": "process" },
                    "healthTimeoutSeconds": 5,
                    "stopSignal": "TERM",
                    "stopTimeoutSeconds": 3
                }),
            ))
            .await
            .unwrap();

        let sup1 = SupervisorManager::new(Arc::clone(&store));
        let mut events1 = sup1.subscribe_events();
        let snap1 = sup1
            .start_app(&env, &app, None)
            .await
            .expect("start sleeper");
        assert_eq!(snap1.state, ProcessRuntimeState::Running);
        assert!(snap1.pid > 0);
        assert!(!sup1.is_pending_reload(&env, &app, None).await.unwrap());

        assert!(matches!(
            events1.try_recv(),
            Ok(SupervisorEvent::Started { pid, .. }) if pid == snap1.pid
        ));

        // Rotating the secret while running marks pending_reload = true!
        store
            .set_secret("prod", "MY_SECRET", "alpha-2")
            .await
            .unwrap();
        assert!(sup1.is_pending_reload(&env, &app, None).await.unwrap());

        // Simulate launcher graceful restart leaving child alive.
        sup1.shutdown_leaving_children().await;
        assert!(adoption::is_process_alive(snap1.pid));

        // New SupervisorManager adopts the surviving PID without spawning a duplicate.
        let sup2 = SupervisorManager::new(Arc::clone(&store));
        let mut events2 = sup2.subscribe_events();
        let report = sup2.reconcile_on_startup().await.expect("reconcile");
        assert_eq!(report.adopted, vec!["prod/sleeper"]);
        assert!(report.started.is_empty());

        let snap2 = sup2.get_app_runtime(&app.id).expect("adopted snapshot");
        assert_eq!(snap2.pid, snap1.pid);
        assert!(snap2.pending_reload);
        assert!(matches!(
            events2.try_recv(),
            Ok(SupervisorEvent::Adopted { pid, .. }) if pid == snap1.pid
        ));

        // Now test PID reuse rejection: detach sup2, tamper start_time_secs in DB, reconcile on sup3.
        sup2.shutdown_leaving_children().await;
        sqlx::query(
            "UPDATE process_runtime SET start_time_secs = start_time_secs + 120 WHERE app_id = ?",
        )
        .bind(&app.id)
        .execute(store.pool())
        .await
        .unwrap();

        let sup3 = SupervisorManager::new(Arc::clone(&store));
        // Stop app's desired state temporarily so reconcile doesn't spawn a new one after rejecting adoption.
        store
            .set_app_desired_state("prod", "sleeper", DesiredState::Stopped)
            .await
            .unwrap();
        let report3 = sup3
            .reconcile_on_startup()
            .await
            .expect("reconcile mismatch");
        assert!(report3.adopted.is_empty());
        assert_eq!(report3.cleaned_stale, vec!["prod/sleeper"]);

        // Clean up the still-running test sleeper child from sup1.
        let platform = reopen_for_adoption(snap1.pid, None, "prod", "sleeper").unwrap();
        stop_platform_process(
            &platform,
            snap1.pid,
            None,
            StopSignal::Term,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        store.close().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn periodic_unhealthy_transition_and_restart_on_unhealthy() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(
            StateStore::open(&LauncherConfig {
                data_dir: tmp.path().to_path_buf(),
                port_range: PortRange::parse("43000-43999").unwrap(),
                port_block_size: 16,
                admin_port_override: None,
            })
            .await
            .unwrap(),
        );

        let env = test_env("prod", DesiredState::Running);
        store.create_environment(&env).await.unwrap();

        // A sleeping process with NO TCP server listening on its allocated port:
        // startup check is `process`, Wait: startup uses `health` too!
        // So let's point HTTP/TCP health probe to a port we briefly listen on, then drop!
        let probe_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let probe_port = probe_listener.local_addr().unwrap().port();

        let app = store
            .create_app(&test_app(
                "app-unhealthy",
                "prod",
                "worker",
                json!({
                    "releaseSource": "none",
                    "executable": "sleep",
                    "args": ["30"],
                    "health": { "type": "tcp", "port": probe_port, "timeoutSeconds": 1 },
                    "healthTimeoutSeconds": 3,
                    "healthIntervalSeconds": 1,
                    "healthUnhealthyThreshold": 2,
                    "restartOnUnhealthy": false,
                    "stopTimeoutSeconds": 2
                }),
            ))
            .await
            .unwrap();

        let sup = SupervisorManager::new(Arc::clone(&store))
            .with_monitor_timings(Duration::from_millis(200), Duration::from_secs(30));
        let mut events = sup.subscribe_events();

        let snap = sup.start_app(&env, &app, None).await.expect("start worker");
        assert_eq!(snap.state, ProcessRuntimeState::Running);

        // Drop the TCP listener so periodic probes begin failing.
        drop(probe_listener);

        let marked = tokio::time::timeout(Duration::from_secs(6), async {
            loop {
                match events.recv().await {
                    Ok(SupervisorEvent::MarkedUnhealthy {
                        consecutive_failures,
                        ..
                    }) => {
                        return consecutive_failures;
                    }
                    Ok(_) => continue,
                    Err(e) => panic!("event stream closed: {e}"),
                }
            }
        })
        .await
        .expect("expected MarkedUnhealthy event");
        assert!(marked >= 2);
        assert_eq!(
            sup.get_app_runtime(&app.id).unwrap().state,
            ProcessRuntimeState::Unhealthy
        );

        // Re-bind the TCP listener -> periodic probe recovers to RUNNING and emits RecoveredHealthy.
        let _recovered_listener = std::net::TcpListener::bind(("127.0.0.1", probe_port)).unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match events.recv().await {
                    Ok(SupervisorEvent::RecoveredHealthy { .. }) => break,
                    Ok(_) => continue,
                    Err(e) => panic!("event stream closed: {e}"),
                }
            }
        })
        .await
        .expect("expected RecoveredHealthy event");
        assert_eq!(
            sup.get_app_runtime(&app.id).unwrap().state,
            ProcessRuntimeState::Running
        );

        sup.stop_all_apps().await.unwrap();
        store.close().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rapid_crashes_enter_crash_loop_after_five_failures() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(
            StateStore::open(&LauncherConfig {
                data_dir: tmp.path().to_path_buf(),
                port_range: PortRange::parse("44000-44999").unwrap(),
                port_block_size: 16,
                admin_port_override: None,
            })
            .await
            .unwrap(),
        );

        let env = test_env("prod", DesiredState::Running);
        store.create_environment(&env).await.unwrap();

        // A small script/binary that stays alive long enough (~150ms) to pass `process` startup
        // check, then exits non-zero to simulate repeated runtime crashes.
        // We invoke `sh` directly ONLY as the configured unmanaged executable in this test fixture
        // (launcher itself executes `executable` directly without wrapping in a shell).
        let script_path = tmp.path().join("crasher.sh");
        std::fs::write(&script_path, "#!/bin/sh\nsleep 0.15\nexit 1\n").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&script_path).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&script_path, perms).unwrap();
        }

        let app = store
            .create_app(&test_app(
                "app-crasher",
                "prod",
                "crasher",
                json!({
                    "releaseSource": "none",
                    "executable": script_path.to_string_lossy(),
                    "health": { "type": "process" },
                    "healthTimeoutSeconds": 3,
                    "restartPolicy": "always",
                    "restartBackoffSeconds": 1,
                    "stopTimeoutSeconds": 2
                }),
            ))
            .await
            .unwrap();

        let sup = SupervisorManager::new(Arc::clone(&store))
            .with_monitor_timings(Duration::from_millis(80), Duration::from_secs(30));
        let mut events = sup.subscribe_events();

        sup.start_app(&env, &app, None)
            .await
            .expect("start crasher");

        let crashes = tokio::time::timeout(Duration::from_secs(25), async {
            loop {
                match events.recv().await {
                    Ok(SupervisorEvent::CrashLoopEntered {
                        crashes_in_window, ..
                    }) => return crashes_in_window,
                    Ok(_) => continue,
                    Err(e) => panic!("event stream closed: {e}"),
                }
            }
        })
        .await
        .expect("expected CrashLoopEntered event");
        assert!(crashes >= 5);

        sup.stop_all_apps().await.unwrap();
        store.close().await;
    }
}
