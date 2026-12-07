use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::Row;
use tokio::sync::Mutex;
use tracing::{Instrument, info, info_span, warn};

use crate::contracts::app::{App, AppKind};
use crate::contracts::environment::{DesiredState, Environment};
use crate::contracts::maintenance::AppMaintenance;
use crate::contracts::manifest::AppManifest;
use crate::observability::ObservabilityState;
use crate::observability::live::DiskPreflightConfig;
use crate::observability::metrics::{OperationKind, OperationStatus};
use crate::proxy::ws::StreamingConnectionRegistry;
use crate::releases::archive::{
    ExtractionLimits, InstalledArtifact, extract_and_install_artifact, get_active_artifact,
    get_installed_artifact_by_version, mark_artifact_active, record_installed_artifact,
};
use crate::releases::client::{
    ArtifactKeeperClient, select_release_entry, sequence_cursor_key, validate_and_advance_sequence,
};
use crate::releases::retention::prune_retained_artifacts;
use crate::releases::sources::{resolve_release_source_for_app, resolve_source_token};
use crate::state::{StateStore, now_utc_rfc3339};
use crate::supervisor::SupervisorManager;
use crate::supervisor::adoption::{
    ProcessRuntimeRecord, ProcessRuntimeState, attach_after_spawn, is_process_alive,
    query_process_info, stop_platform_process, upsert_process_runtime,
};
use crate::supervisor::health::wait_until_healthy;
use crate::supervisor::logs::{app_log_path, open_inherited_log_files};
use crate::supervisor::process::{
    ProcessAppSettings, StaticAppSettings, load_app_manifest, resolve_process_launch,
    spawn_process_direct,
};

use super::DeployError;

/// Deployment execution strategy used for an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DeployMode {
    BlueGreen,
    ConfirmedDowntime,
    ColdStart,
    StagedStopped,
    AtomicStatic,
}

/// Request payload for deploying/updating an application.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeployRequest {
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub confirm_downtime: bool,
    #[serde(default)]
    pub repository: Option<String>,
    #[serde(default)]
    pub local_archive_path: Option<PathBuf>,
}

/// Request payload for zero-downtime (or confirmed-downtime) config/secret reload.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReloadRequest {
    #[serde(default)]
    pub confirm_downtime: bool,
}

/// Currently published active upstream target for an application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum ActiveRouteTarget {
    Process {
        port: u16,
        pid: u32,
        version: Option<String>,
        artifact_id: Option<String>,
    },
    Static {
        root_dir: PathBuf,
        version: Option<String>,
        artifact_id: Option<String>,
    },
}

/// Result summary returned after a deploy, reload, or rollback completes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeployOutcome {
    pub env_slug: String,
    pub app_name: String,
    pub app_id: String,
    pub kind: AppKind,
    pub mode: DeployMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    pub ws_sse_closed: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub static_root: Option<PathBuf>,
    #[serde(default)]
    pub pruned_versions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

/// Serialized deployment, zero-downtime reload, and rollback coordinator.
pub struct DeployManager {
    pub(crate) store: Arc<StateStore>,
    pub(crate) supervisor: Arc<SupervisorManager>,
    pub(crate) observability: Arc<ObservabilityState>,
    pub(crate) streams: Arc<StreamingConnectionRegistry>,
    app_locks: DashMap<String, Arc<Mutex<()>>>,
    env_locks: DashMap<String, Arc<Mutex<()>>>,
    adopt_lock: Mutex<()>,
    active_routes: DashMap<String, ActiveRouteTarget>,
    disk_preflight: DiskPreflightConfig,
    ws_close_jitter: Duration,
    drain_override: Option<Duration>,
    release_client: ArtifactKeeperClient,
    extraction_limits: ExtractionLimits,
}

impl DeployManager {
    pub fn new(
        store: Arc<StateStore>,
        supervisor: Arc<SupervisorManager>,
        observability: Arc<ObservabilityState>,
        streams: Arc<StreamingConnectionRegistry>,
    ) -> Self {
        Self {
            store,
            supervisor,
            observability,
            streams,
            app_locks: DashMap::new(),
            env_locks: DashMap::new(),
            adopt_lock: Mutex::new(()),
            active_routes: DashMap::new(),
            disk_preflight: DiskPreflightConfig::default(),
            ws_close_jitter: Duration::from_millis(150),
            drain_override: None,
            release_client: ArtifactKeeperClient::default(),
            extraction_limits: ExtractionLimits::default(),
        }
    }

    pub fn with_disk_preflight(mut self, cfg: DiskPreflightConfig) -> Self {
        self.disk_preflight = cfg;
        self
    }

    pub fn with_ws_close_jitter(mut self, jitter: Duration) -> Self {
        self.ws_close_jitter = jitter;
        self
    }

    pub fn with_drain_override(mut self, drain: Duration) -> Self {
        self.drain_override = Some(drain);
        self
    }

    pub fn with_extraction_limits(mut self, limits: ExtractionLimits) -> Self {
        self.extraction_limits = limits;
        self
    }

    pub(crate) fn app_lock(&self, app_id: &str) -> Arc<Mutex<()>> {
        self.app_locks
            .entry(app_id.to_owned())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    pub(crate) fn env_lock(&self, env_slug: &str) -> Arc<Mutex<()>> {
        self.env_locks
            .entry(env_slug.to_owned())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    pub fn get_active_route(&self, app_id: &str) -> Option<ActiveRouteTarget> {
        self.active_routes
            .get(app_id)
            .map(|entry| entry.value().clone())
    }

    /// Deploys or updates an application (`process` or `static`).
    pub async fn deploy_app(
        &self,
        env_slug: &str,
        app_name: &str,
        req: DeployRequest,
    ) -> Result<DeployOutcome, DeployError> {
        let env = self
            .store
            .get_environment(env_slug)
            .await?
            .ok_or_else(|| DeployError::NotFound(format!("environment '{env_slug}'")))?;
        let app = self
            .store
            .get_app(env_slug, app_name)
            .await?
            .ok_or_else(|| DeployError::NotFound(format!("app '{env_slug}/{app_name}'")))?;

        if app.kind == AppKind::Database {
            return Err(DeployError::Conflict(format!(
                "database app '{env_slug}/{app_name}' cannot be deployed"
            )));
        }

        let app_mutex = self.app_lock(&app.id);
        let _app_guard = app_mutex.lock().await;
        let env_mutex = self.env_lock(&env.slug);
        let _env_guard = env_mutex.lock().await;

        let _in_flight = self.observability.live.begin_operation();
        let started = Instant::now();
        let span = info_span!(
            "deploy.app",
            env = %env.slug,
            app = %app.name,
            app_id = %app.id
        );

        let res = async {
            self.run_disk_preflight()?;

            let AppReleaseSettings {
                release_source,
                artifact_component,
                channel: app_channel,
                version: pinned_version,
                retain_artifacts: retain_count,
            } = extract_release_settings(&app)?;

            let target_version = req
                .version
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .or(pinned_version);

            if release_source == "none" {
                return self
                    .deploy_unmanaged(&env, &app, req.confirm_downtime)
                    .await;
            }

            let target_artifact = if let Some(ref local_archive) = req.local_archive_path {
                let ver = target_version.ok_or_else(|| {
                    DeployError::InvalidTarget(
                        "version is required when deploying from a local archive".to_owned(),
                    )
                })?;
                let component = artifact_component
                    .as_deref()
                    .unwrap_or(&app.name)
                    .to_owned();
                let archive_bytes = tokio::fs::read(local_archive).await?;
                let sha = hex::encode(Sha256::digest(&archive_bytes));
                let layout = extract_and_install_artifact(
                    self.store.data_dir(),
                    &app.id,
                    &ver,
                    local_archive,
                    self.extraction_limits,
                )?;
                record_installed_artifact(
                    self.store.pool(),
                    &app.id,
                    &ver,
                    &component,
                    &sha,
                    &layout.install_dir,
                    layout.data_schema_version.as_deref(),
                    false,
                )
                .await?
            } else {
                self.fetch_and_stage_artifact(
                    &env,
                    &app,
                    &release_source,
                    artifact_component.as_deref(),
                    app_channel.as_deref(),
                    target_version.as_deref(),
                    req.repository.as_deref(),
                )
                .await?
            };

            self.deploy_staged_artifact(
                &env,
                &app,
                &target_artifact,
                retain_count,
                req.confirm_downtime,
                None,
            )
            .await
        }
        .instrument(span)
        .await;

        let status = if res.is_ok() {
            OperationStatus::ok
        } else {
            OperationStatus::error
        };
        self.observability.metrics.record_operation(
            OperationKind::deploy,
            status,
            started.elapsed().as_secs_f64(),
        );
        res
    }

    /// Performs a zero-downtime (or confirmed-downtime) config/secret reload on a running
    /// process app using its active artifact.
    pub async fn reload_app(
        &self,
        env_slug: &str,
        app_name: &str,
        req: ReloadRequest,
    ) -> Result<DeployOutcome, DeployError> {
        let env = self
            .store
            .get_environment(env_slug)
            .await?
            .ok_or_else(|| DeployError::NotFound(format!("environment '{env_slug}'")))?;
        let app = self
            .store
            .get_app(env_slug, app_name)
            .await?
            .ok_or_else(|| DeployError::NotFound(format!("app '{env_slug}/{app_name}'")))?;

        if app.kind != AppKind::Process {
            return Err(DeployError::Conflict(format!(
                "only process apps support config/secret reload (app '{env_slug}/{app_name}' is {:?})",
                app.kind
            )));
        }

        let app_mutex = self.app_lock(&app.id);
        let _app_guard = app_mutex.lock().await;
        let env_mutex = self.env_lock(&env.slug);
        let _env_guard = env_mutex.lock().await;

        let _in_flight = self.observability.live.begin_operation();
        let started = Instant::now();
        let span = info_span!(
            "deploy.reload",
            env = %env.slug,
            app = %app.name,
            app_id = %app.id
        );

        let res = async {
            let settings = ProcessAppSettings::from_app(&app)?;
            let active_art = if settings.is_unmanaged() {
                None
            } else {
                get_active_artifact(self.store.pool(), &app.id).await?
            };
            let artifact_dir = active_art
                .as_ref()
                .map(|a| PathBuf::from(&a.extracted_path));
            let active_version = active_art.as_ref().map(|a| a.version.clone());
            let active_id = active_art.as_ref().map(|a| a.id.clone());

            self.deploy_process_target(
                &env,
                &app,
                artifact_dir.as_deref(),
                active_version.as_deref(),
                active_id.as_deref(),
                active_art.as_ref(),
                req.confirm_downtime,
                false,
                None,
            )
            .await
        }
        .instrument(span)
        .await;

        let status = if res.is_ok() {
            OperationStatus::ok
        } else {
            OperationStatus::error
        };
        self.observability.metrics.record_operation(
            OperationKind::deploy,
            status,
            started.elapsed().as_secs_f64(),
        );
        res
    }

    /// Shared internal deployment path used by both `deploy_app` and `rollback_app`.
    pub(crate) async fn deploy_staged_artifact(
        &self,
        env: &Environment,
        app: &App,
        target_artifact: &InstalledArtifact,
        retain_count: u32,
        confirm_downtime: bool,
        warning: Option<String>,
    ) -> Result<DeployOutcome, DeployError> {
        let target_path = PathBuf::from(&target_artifact.extracted_path);
        match app.kind {
            AppKind::Database => Err(DeployError::Conflict(format!(
                "database app '{}/{}' cannot be deployed",
                env.slug, app.name
            ))),
            AppKind::Static => {
                let outcome = self
                    .deploy_static_artifact(env, app, target_artifact, &target_path, warning)
                    .await?;
                let prune =
                    prune_retained_artifacts(self.store.pool(), &app.id, retain_count).await?;
                Ok(DeployOutcome {
                    pruned_versions: prune.deleted_versions,
                    ..outcome
                })
            }
            AppKind::Process => {
                let prev_active = get_active_artifact(self.store.pool(), &app.id).await?;
                let outcome = self
                    .deploy_process_target(
                        env,
                        app,
                        Some(&target_path),
                        Some(&target_artifact.version),
                        Some(&target_artifact.id),
                        prev_active.as_ref(),
                        confirm_downtime,
                        true,
                        warning,
                    )
                    .await?;
                let prune =
                    prune_retained_artifacts(self.store.pool(), &app.id, retain_count).await?;
                Ok(DeployOutcome {
                    pruned_versions: prune.deleted_versions,
                    ..outcome
                })
            }
        }
    }

    fn run_disk_preflight(&self) -> Result<(), DeployError> {
        let artifacts_dir = self.store.data_dir().join("artifacts");
        self.observability
            .check_disk_space(&artifacts_dir, &self.disk_preflight)?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn fetch_and_stage_artifact(
        &self,
        env: &Environment,
        app: &App,
        release_source_name: &str,
        artifact_component: Option<&str>,
        app_channel: Option<&str>,
        target_version: Option<&str>,
        repository_override: Option<&str>,
    ) -> Result<InstalledArtifact, DeployError> {
        let source = resolve_release_source_for_app(self.store.pool(), Some(release_source_name))
            .await?
            .ok_or_else(|| {
                DeployError::NotFound(format!("release source '{release_source_name}'"))
            })?;

        let master_key = self.observability.master_key_snapshot();
        let token = resolve_source_token(self.store.pool(), &master_key, &source.name).await?;
        let effective_repo = repository_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| source.repository.clone());
        let effective_channel = app_channel
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&env.channel);

        let fetched = self
            .release_client
            .fetch_release_index(
                &source.url,
                effective_repo.as_deref(),
                token.as_deref(),
                effective_channel,
            )
            .await?;

        let cursor_key = sequence_cursor_key(effective_repo.as_deref(), effective_channel);
        validate_and_advance_sequence(
            self.store.pool(),
            &source.name,
            &cursor_key,
            fetched.index.sequence,
            &fetched.content_sha256,
        )
        .await?;

        let entry = match select_release_entry(
            &fetched.index,
            &app.name,
            artifact_component,
            target_version,
            effective_channel,
        ) {
            Ok(e) => e.clone(),
            Err(err) => {
                // SPEC §3 step 4: a pinned version no longer listed in the index may be redeployed
                // from retained local artifacts, never downloaded from an unlisted path.
                if let Some(pinned) = target_version
                    && let Some(retained) =
                        get_installed_artifact_by_version(self.store.pool(), &app.id, pinned)
                            .await?
                    && Path::new(&retained.extracted_path).exists()
                {
                    info!(
                        env = %env.slug,
                        app = %app.name,
                        version = %pinned,
                        "redeploying unlisted pinned version from retained local artifact"
                    );
                    return Ok(retained);
                }
                return Err(err.into());
            }
        };

        // If already extracted locally with matching SHA-256 and directory on disk, reuse it.
        if let Some(existing) =
            get_installed_artifact_by_version(self.store.pool(), &app.id, &entry.version).await?
            && existing.sha256.eq_ignore_ascii_case(&entry.sha256)
            && Path::new(&existing.extracted_path).exists()
        {
            return Ok(existing);
        }

        let downloads_dir = self.store.data_dir().join("artifacts/.downloads");
        let ext = if entry.path.ends_with(".zip") {
            "zip"
        } else {
            "tar.gz"
        };
        let archive_file = downloads_dir.join(format!("{}-{}.{ext}", app.id, entry.version));

        let downloaded = self
            .release_client
            .download_and_verify_artifact(
                &source.url,
                effective_repo.as_deref(),
                token.as_deref(),
                &entry,
                &archive_file,
            )
            .await?;

        let layout = extract_and_install_artifact(
            self.store.data_dir(),
            &app.id,
            &entry.version,
            &downloaded.path,
            self.extraction_limits,
        )?;
        let _ = tokio::fs::remove_file(&downloaded.path).await;

        let installed = record_installed_artifact(
            self.store.pool(),
            &app.id,
            &entry.version,
            &entry.component,
            &downloaded.sha256,
            &layout.install_dir,
            layout.data_schema_version.as_deref(),
            false,
        )
        .await?;

        Ok(installed)
    }

    async fn deploy_unmanaged(
        &self,
        env: &Environment,
        app: &App,
        confirm_downtime: bool,
    ) -> Result<DeployOutcome, DeployError> {
        match app.kind {
            AppKind::Database => Err(DeployError::Conflict(format!(
                "database app '{}/{}' cannot be deployed",
                env.slug, app.name
            ))),
            AppKind::Static => {
                let settings = StaticAppSettings::from_app(app)?;
                let app_base = self
                    .store
                    .data_dir()
                    .join("apps")
                    .join(&env.slug)
                    .join(&app.name);
                let local_raw = settings.local_path.as_deref().ok_or_else(|| {
                    DeployError::InvalidTarget(
                        "unmanaged static app (releaseSource: none) requires settings.localPath"
                            .to_owned(),
                    )
                })?;
                let p = PathBuf::from(local_raw);
                let docroot = if p.is_absolute() { p } else { app_base.join(p) };
                validate_static_docroot(&docroot)?;

                self.active_routes.insert(
                    app.id.clone(),
                    ActiveRouteTarget::Static {
                        root_dir: docroot.clone(),
                        version: None,
                        artifact_id: None,
                    },
                );

                Ok(DeployOutcome {
                    env_slug: env.slug.clone(),
                    app_name: app.name.clone(),
                    app_id: app.id.clone(),
                    kind: AppKind::Static,
                    mode: DeployMode::AtomicStatic,
                    version: None,
                    previous_version: None,
                    port: None,
                    previous_port: None,
                    pid: None,
                    ws_sse_closed: 0,
                    static_root: Some(docroot),
                    pruned_versions: Vec::new(),
                    warning: None,
                })
            }
            AppKind::Process => {
                self.deploy_process_target(
                    env,
                    app,
                    None,
                    None,
                    None,
                    None,
                    confirm_downtime,
                    false,
                    None,
                )
                .await
            }
        }
    }

    async fn deploy_static_artifact(
        &self,
        env: &Environment,
        app: &App,
        target_artifact: &InstalledArtifact,
        extracted_path: &Path,
        warning: Option<String>,
    ) -> Result<DeployOutcome, DeployError> {
        let manifest = load_app_manifest(extracted_path)
            .map_err(|e| DeployError::InvalidTarget(format!("invalid neosco-app.json: {e}")))?;
        let docroot = match manifest {
            Some(AppManifest::Static(s)) => extracted_path.join(&s.root),
            Some(AppManifest::Process(_)) => {
                return Err(DeployError::InvalidTarget(
                    "expected static manifest in neosco-app.json, found process".to_owned(),
                ));
            }
            None => extracted_path.to_path_buf(),
        };

        validate_static_docroot(&docroot)?;

        let prev_version = get_active_artifact(self.store.pool(), &app.id)
            .await?
            .map(|a| a.version);

        let app_base = self
            .store
            .data_dir()
            .join("apps")
            .join(&env.slug)
            .join(&app.name);
        fs::create_dir_all(&app_base)?;
        let current_link = app_base.join("current");
        atomic_switch_static_current(extracted_path, &current_link)?;

        mark_artifact_active(self.store.pool(), &app.id, &target_artifact.version).await?;

        self.active_routes.insert(
            app.id.clone(),
            ActiveRouteTarget::Static {
                root_dir: docroot.clone(),
                version: Some(target_artifact.version.clone()),
                artifact_id: Some(target_artifact.id.clone()),
            },
        );

        Ok(DeployOutcome {
            env_slug: env.slug.clone(),
            app_name: app.name.clone(),
            app_id: app.id.clone(),
            kind: AppKind::Static,
            mode: DeployMode::AtomicStatic,
            version: Some(target_artifact.version.clone()),
            previous_version: prev_version,
            port: None,
            previous_port: None,
            pid: None,
            ws_sse_closed: 0,
            static_root: Some(docroot),
            pruned_versions: Vec::new(),
            warning,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn deploy_process_target(
        &self,
        env: &Environment,
        app: &App,
        artifact_dir: Option<&Path>,
        target_version: Option<&str>,
        target_artifact_id: Option<&str>,
        previous_active: Option<&InstalledArtifact>,
        confirm_downtime: bool,
        activate_artifact_record: bool,
        warning: Option<String>,
    ) -> Result<DeployOutcome, DeployError> {
        let settings = ProcessAppSettings::from_app(app)?;
        let manifest_supports_parallel = if !settings.is_unmanaged()
            && let Some(dir) = artifact_dir
        {
            match load_app_manifest(dir)? {
                Some(AppManifest::Process(p)) => Some(p.supports_parallel_instances),
                Some(AppManifest::Static(_)) => {
                    return Err(DeployError::InvalidTarget(
                        "expected process manifest in neosco-app.json, found static".to_owned(),
                    ));
                }
                None => None,
            }
        } else {
            None
        };

        let supports_parallel = settings
            .supports_parallel_instances
            .or(manifest_supports_parallel)
            .unwrap_or(true);

        if !supports_parallel && !confirm_downtime {
            return Err(DeployError::Conflict(format!(
                "app '{}/{}' sets supportsParallelInstances=false; pass confirmDowntime=true to allow maintenance-wrapped downtime deployment",
                env.slug, app.name
            )));
        }

        let prev_version = previous_active.map(|a| a.version.clone());
        let old_snap = self.supervisor.get_app_runtime(&app.id);
        let old_is_alive = old_snap.as_ref().is_some_and(|s| is_process_alive(s.pid));

        if !supports_parallel {
            return self
                .deploy_process_with_confirmed_downtime(
                    env,
                    app,
                    artifact_dir,
                    target_version,
                    target_artifact_id,
                    previous_active,
                    confirm_downtime,
                    supports_parallel,
                    activate_artifact_record,
                    warning,
                )
                .await;
        }

        if !old_is_alive {
            // If old handle existed with dead process, clear it cleanly.
            if old_snap.is_some() {
                let _ = self.supervisor.stop_app_by_id(&app.id).await;
            }

            let should_run = env.desired_state == DesiredState::Running
                && app.desired_state == DesiredState::Running;
            if !should_run {
                if activate_artifact_record && let Some(ver) = target_version {
                    mark_artifact_active(self.store.pool(), &app.id, ver).await?;
                }
                return Ok(DeployOutcome {
                    env_slug: env.slug.clone(),
                    app_name: app.name.clone(),
                    app_id: app.id.clone(),
                    kind: AppKind::Process,
                    mode: DeployMode::StagedStopped,
                    version: target_version.map(str::to_owned),
                    previous_version: prev_version,
                    port: None,
                    previous_port: None,
                    pid: None,
                    ws_sse_closed: 0,
                    static_root: None,
                    pruned_versions: Vec::new(),
                    warning,
                });
            }

            let snap = self.supervisor.start_app(env, app, artifact_dir).await?;
            if activate_artifact_record && let Some(ver) = target_version {
                mark_artifact_active(self.store.pool(), &app.id, ver).await?;
            }
            if let Some(port) = snap.port {
                self.active_routes.insert(
                    app.id.clone(),
                    ActiveRouteTarget::Process {
                        port,
                        pid: snap.pid,
                        version: target_version.map(str::to_owned),
                        artifact_id: target_artifact_id.map(str::to_owned),
                    },
                );
            }

            return Ok(DeployOutcome {
                env_slug: env.slug.clone(),
                app_name: app.name.clone(),
                app_id: app.id.clone(),
                kind: AppKind::Process,
                mode: DeployMode::ColdStart,
                version: target_version.map(str::to_owned),
                previous_version: prev_version,
                port: snap.port,
                previous_port: None,
                pid: Some(snap.pid),
                ws_sse_closed: 0,
                static_root: None,
                pruned_versions: Vec::new(),
                warning,
            });
        }

        // Blue/green zero-downtime switch while old instance continues serving.
        let old_snap = old_snap.expect("checked old_is_alive");
        let old_port = old_snap.port;
        let extra_reserved: Vec<u16> = old_port.into_iter().collect();
        let candidate_port = self
            .supervisor
            .allocate_free_port(&env.slug, &extra_reserved)
            .await?;

        let default_env = self.default_environment_slug().await?;
        let launch = resolve_process_launch(
            self.store.data_dir(),
            env,
            app,
            &self.store,
            artifact_dir,
            default_env.as_deref(),
            Some(candidate_port),
        )
        .await?;

        let log_path = app_log_path(self.store.data_dir(), &env.slug, &app.name);
        let (stdout_file, stderr_file) = open_inherited_log_files(&log_path)?;
        let mut cand_child = spawn_process_direct(&launch, stdout_file, stderr_file)?;
        let cand_pid = cand_child.id().ok_or_else(|| {
            DeployError::Supervisor(crate::supervisor::SupervisorError::ProcessControl(
                "spawned candidate process has no OS PID".to_owned(),
            ))
        })?;
        let (cand_platform, cand_job_name) = attach_after_spawn(&cand_child, &env.slug, &app.name)?;
        let cand_os_info = query_process_info(cand_pid);
        let cand_start_time_secs = cand_os_info.map(|i| i.start_time_secs).unwrap_or(0);

        let health_res = wait_until_healthy(
            Some(candidate_port),
            cand_pid,
            &launch.health,
            Duration::from_secs(launch.health_timeout_seconds),
            || matches!(cand_child.try_wait(), Ok(Some(_))),
        )
        .await;

        if let Err(err) = health_res {
            let _ = stop_platform_process(
                &cand_platform,
                cand_pid,
                Some(&mut cand_child),
                launch.stop_signal,
                Duration::from_secs(launch.stop_timeout_seconds),
            )
            .await;
            return Err(DeployError::HealthCheckFailed(err.to_string()));
        }

        // Candidate is healthy: atomically publish new route target and mark new artifact active.
        self.active_routes.insert(
            app.id.clone(),
            ActiveRouteTarget::Process {
                port: candidate_port,
                pid: cand_pid,
                version: target_version.map(str::to_owned),
                artifact_id: target_artifact_id.map(str::to_owned),
            },
        );

        if activate_artifact_record && let Some(ver) = target_version {
            mark_artifact_active(self.store.pool(), &app.id, ver).await?;
        }

        // Cleanly close WebSockets (`1001 Going Away`) and SSE streams on the old port.
        let ws_sse_closed = if let Some(prev_p) = old_port {
            self.streams
                .close_connections_for_port(&env.slug, &app.name, prev_p, self.ws_close_jitter)
                .await
        } else {
            0
        };

        // Drain old in-flight HTTP requests before stopping the old process.
        let drain_dur = self
            .drain_override
            .unwrap_or_else(|| Duration::from_secs(launch.drain_seconds));
        if !drain_dur.is_zero() {
            tokio::time::sleep(drain_dur).await;
        }

        // Stop old process and hand off the running candidate process to SupervisorManager.
        {
            let _adopt_guard = self.adopt_lock.lock().await;
            self.supervisor.stop_app_by_id(&app.id).await?;

            let now = now_utc_rfc3339();
            upsert_process_runtime(
                self.store.pool(),
                &ProcessRuntimeRecord {
                    app_id: app.id.clone(),
                    pid: cand_pid,
                    start_time_secs: cand_start_time_secs,
                    port: Some(candidate_port),
                    config_fingerprint: launch.config_fingerprint.clone(),
                    job_name: cand_job_name,
                    state: ProcessRuntimeState::Running,
                    started_at: now.clone(),
                    updated_at: now,
                },
            )
            .await?;

            let mut active_dirs = self.load_active_artifact_dirs().await?;
            if let Some(dir) = artifact_dir {
                active_dirs.insert(app.id.clone(), dir.to_path_buf());
            }

            // Reap candidate exit asynchronously so no OS zombie accumulates after adoption.
            tokio::spawn(async move {
                let _ = cand_child.wait().await;
            });

            self.supervisor.shutdown_leaving_children().await;
            self.supervisor
                .reconcile_all(|_, a| active_dirs.get(&a.id).cloned())
                .await?;
        }

        Ok(DeployOutcome {
            env_slug: env.slug.clone(),
            app_name: app.name.clone(),
            app_id: app.id.clone(),
            kind: AppKind::Process,
            mode: DeployMode::BlueGreen,
            version: target_version.map(str::to_owned),
            previous_version: prev_version,
            port: Some(candidate_port),
            previous_port: old_port,
            pid: Some(cand_pid),
            ws_sse_closed,
            static_root: None,
            pruned_versions: Vec::new(),
            warning,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn deploy_process_with_confirmed_downtime(
        &self,
        env: &Environment,
        app: &App,
        artifact_dir: Option<&Path>,
        target_version: Option<&str>,
        target_artifact_id: Option<&str>,
        previous_active: Option<&InstalledArtifact>,
        confirm_downtime: bool,
        supports_parallel: bool,
        activate_artifact_record: bool,
        warning: Option<String>,
    ) -> Result<DeployOutcome, DeployError> {
        if supports_parallel || !confirm_downtime {
            return Err(DeployError::Conflict(
                "confirmed downtime swap requires supportsParallelInstances=false and confirmDowntime=true"
                    .to_owned(),
            ));
        }

        let prev_maint = self.store.get_app_maintenance(&env.slug, &app.name).await?;
        let prev_allowed_ips = prev_maint
            .as_ref()
            .map(|m| m.allowed_ips.clone())
            .unwrap_or_default();

        // Temporarily enable per-app maintenance mode during downtime swap.
        let temp_maint = AppMaintenance {
            enabled: true,
            message: Some("Application maintenance during deployment".to_owned()),
            retry_after_seconds: 30,
            starts_at: None,
            ends_at: None,
            allowed_ips: prev_allowed_ips,
        };
        self.store
            .set_app_maintenance(&env.slug, &app.name, &temp_maint)
            .await?;

        let swap_result: Result<DeployOutcome, DeployError> = async {
            let old_snap = self.supervisor.get_app_runtime(&app.id);
            let old_port = old_snap.as_ref().and_then(|s| s.port);
            let ws_sse_closed = if let Some(prev_p) = old_port {
                self.streams
                    .close_connections_for_port(&env.slug, &app.name, prev_p, Duration::ZERO)
                    .await
            } else {
                0
            };

            if old_snap.is_some() {
                self.supervisor.stop_app_by_id(&app.id).await?;
            }

            let prev_version = previous_active.map(|a| a.version.clone());
            let prev_artifact_path = previous_active.map(|a| PathBuf::from(&a.extracted_path));

            match self.supervisor.start_app(env, app, artifact_dir).await {
                Ok(snap) => {
                    if activate_artifact_record && let Some(ver) = target_version {
                        mark_artifact_active(self.store.pool(), &app.id, ver).await?;
                    }
                    if let Some(port) = snap.port {
                        self.active_routes.insert(
                            app.id.clone(),
                            ActiveRouteTarget::Process {
                                port,
                                pid: snap.pid,
                                version: target_version.map(str::to_owned),
                                artifact_id: target_artifact_id.map(str::to_owned),
                            },
                        );
                    }
                    Ok(DeployOutcome {
                        env_slug: env.slug.clone(),
                        app_name: app.name.clone(),
                        app_id: app.id.clone(),
                        kind: AppKind::Process,
                        mode: DeployMode::ConfirmedDowntime,
                        version: target_version.map(str::to_owned),
                        previous_version: prev_version,
                        port: snap.port,
                        previous_port: old_port,
                        pid: Some(snap.pid),
                        ws_sse_closed,
                        static_root: None,
                        pruned_versions: Vec::new(),
                        warning,
                    })
                }
                Err(start_err) => {
                    // Auto-recover previous version/binary when candidate fails health check.
                    let recovered_version = match self
                        .supervisor
                        .start_app(env, app, prev_artifact_path.as_deref())
                        .await
                    {
                        Ok(rec_snap) => {
                            if let Some(prev) = previous_active {
                                let _ = mark_artifact_active(
                                    self.store.pool(),
                                    &app.id,
                                    &prev.version,
                                )
                                .await;
                            }
                            if let Some(port) = rec_snap.port {
                                self.active_routes.insert(
                                    app.id.clone(),
                                    ActiveRouteTarget::Process {
                                        port,
                                        pid: rec_snap.pid,
                                        version: prev_version.clone(),
                                        artifact_id: previous_active.map(|a| a.id.clone()),
                                    },
                                );
                            }
                            prev_version.or_else(|| Some("previous".to_owned()))
                        }
                        Err(rec_err) => {
                            warn!(
                                env = %env.slug,
                                app = %app.name,
                                error = %rec_err,
                                "auto-recovery of previous version failed after downtime candidate failure"
                            );
                            None
                        }
                    };

                    Err(DeployError::HealthCheckFailedWithRecovery {
                        reason: start_err.to_string(),
                        recovered_version,
                    })
                }
            }
        }
        .await;

        // Always restore/clear temporary maintenance in every path.
        let restore_maint = prev_maint.unwrap_or_default();
        if let Err(err) = self
            .store
            .set_app_maintenance(&env.slug, &app.name, &restore_maint)
            .await
        {
            warn!(
                env = %env.slug,
                app = %app.name,
                error = %err,
                "failed to clear temporary maintenance after downtime swap"
            );
        }

        swap_result
    }

    async fn default_environment_slug(&self) -> Result<Option<String>, DeployError> {
        let rec = self.store.get_setting("defaultEnvironment").await?;
        Ok(rec.and_then(|r| r.value.as_str().map(str::to_owned)))
    }

    async fn load_active_artifact_dirs(&self) -> Result<HashMap<String, PathBuf>, DeployError> {
        let rows =
            sqlx::query("SELECT app_id, extracted_path FROM installed_artifacts WHERE active = 1")
                .fetch_all(self.store.pool())
                .await?;
        let mut map = HashMap::with_capacity(rows.len());
        for row in rows {
            let app_id: String = row.try_get("app_id")?;
            let path: String = row.try_get("extracted_path")?;
            map.insert(app_id, PathBuf::from(path));
        }
        Ok(map)
    }
}

struct AppReleaseSettings {
    release_source: String,
    artifact_component: Option<String>,
    channel: Option<String>,
    version: Option<String>,
    retain_artifacts: u32,
}

fn extract_release_settings(app: &App) -> Result<AppReleaseSettings, DeployError> {
    match app.kind {
        AppKind::Process => {
            let s = ProcessAppSettings::from_app(app)?;
            Ok(AppReleaseSettings {
                release_source: s.release_source,
                artifact_component: s.artifact_component,
                channel: s.channel,
                version: s.version,
                retain_artifacts: s.retain_artifacts,
            })
        }
        AppKind::Static => {
            let s = StaticAppSettings::from_app(app)?;
            Ok(AppReleaseSettings {
                release_source: s.release_source,
                artifact_component: s.artifact_component,
                channel: s.channel,
                version: s.version,
                retain_artifacts: s.retain_artifacts,
            })
        }
        AppKind::Database => Err(DeployError::Conflict(format!(
            "database app '{}/{}' has no release settings",
            app.environment, app.name
        ))),
    }
}

fn validate_static_docroot(docroot: &Path) -> Result<(), DeployError> {
    if !docroot.is_dir() {
        return Err(DeployError::InvalidTarget(format!(
            "static docroot '{}' does not exist or is not a directory",
            docroot.display()
        )));
    }
    if !docroot.join("index.html").is_file() {
        return Err(DeployError::InvalidTarget(format!(
            "static docroot '{}' is missing required index.html",
            docroot.display()
        )));
    }
    Ok(())
}

fn atomic_switch_static_current(
    target_artifact_dir: &Path,
    current_path: &Path,
) -> Result<(), DeployError> {
    let parent = current_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    #[cfg(unix)]
    {
        let tmp_link = parent.join(format!(".current.tmp.{}", uuid::Uuid::new_v4()));
        std::os::unix::fs::symlink(target_artifact_dir, &tmp_link)?;

        if let Ok(meta) = fs::symlink_metadata(current_path)
            && !meta.file_type().is_symlink()
        {
            let old_dir = parent.join(format!(".current.old.{}", uuid::Uuid::new_v4()));
            fs::rename(current_path, &old_dir)?;
            if let Err(err) = fs::rename(&tmp_link, current_path) {
                let _ = fs::rename(&old_dir, current_path);
                let _ = fs::remove_file(&tmp_link);
                return Err(err.into());
            }
            let _ = fs::remove_dir_all(&old_dir);
            return Ok(());
        }

        if let Err(err) = fs::rename(&tmp_link, current_path) {
            let _ = fs::remove_file(&tmp_link);
            return Err(err.into());
        }
        Ok(())
    }

    #[cfg(not(unix))]
    {
        let staging = parent.join(format!(".current.staging.{}", uuid::Uuid::new_v4()));
        copy_dir_recursive(target_artifact_dir, &staging)?;
        if current_path.exists() {
            let old_dir = parent.join(format!(".current.old.{}", uuid::Uuid::new_v4()));
            fs::rename(current_path, &old_dir)?;
            if let Err(err) = fs::rename(&staging, current_path) {
                let _ = fs::rename(&old_dir, current_path);
                let _ = fs::remove_dir_all(&staging);
                return Err(err.into());
            }
            let _ = fs::remove_dir_all(&old_dir);
        } else if let Err(err) = fs::rename(&staging, current_path) {
            let _ = fs::remove_dir_all(&staging);
            return Err(err.into());
        }
        Ok(())
    }
}

#[cfg(not(unix))]
fn copy_dir_recursive(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let target = dst.join(entry.file_name());
        if file_type.is_dir() {
            copy_dir_recursive(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}
