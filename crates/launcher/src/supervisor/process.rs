use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::Stdio;

use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use tokio::process::{Child, Command};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::contracts::app::{App, AppKind};
use crate::contracts::environment::Environment;
use crate::contracts::manifest::{AppManifest, HealthCheck, ProcessManifest};
use crate::state::StateStore;

use super::SupervisorError;

fn default_release_source() -> String {
    "default".to_owned()
}

fn default_retain_artifacts() -> u32 {
    3
}

fn default_health_timeout_seconds() -> u64 {
    30
}

fn default_health_interval_seconds() -> u64 {
    15
}

fn default_health_unhealthy_threshold() -> u32 {
    3
}

fn default_drain_seconds() -> u64 {
    10
}

fn default_stop_timeout_seconds() -> u64 {
    15
}

fn default_restart_backoff_seconds() -> u64 {
    2
}

fn default_true() -> bool {
    true
}

/// Wrapper for a secret plaintext string that redacts on `Debug`/`Display` and zeroizes on drop.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct RedactedSecret(String);

impl RedactedSecret {
    pub fn new(value: String) -> Self {
        Self(value)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for RedactedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for RedactedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Graceful stop signal sent to a managed process group on explicit stop/restart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum StopSignal {
    #[default]
    Term,
    Int,
    Hup,
    Quit,
}

impl StopSignal {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "TERM" | "SIGTERM" => Ok(Self::Term),
            "INT" | "SIGINT" => Ok(Self::Int),
            "HUP" | "SIGHUP" => Ok(Self::Hup),
            "QUIT" | "SIGQUIT" => Ok(Self::Quit),
            other => Err(format!(
                "unsupported stopSignal '{other}'; expected TERM, INT, HUP, or QUIT"
            )),
        }
    }
}

impl<'de> Deserialize<'de> for StopSignal {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Restart policy governing automatic recovery when a managed process exits unexpectedly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RestartPolicy {
    Always,
    #[default]
    OnFailure,
    Never,
}

/// Process application settings stored in `App.settings` JSON, optionally overriding `neosco-app.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessAppSettings {
    #[serde(default = "default_release_source")]
    pub release_source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_component: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default = "default_retain_artifacts")]
    pub retain_artifacts: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_directory: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_directory: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub secrets: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_arg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health: Option<HealthCheck>,
    #[serde(default = "default_health_timeout_seconds")]
    pub health_timeout_seconds: u64,
    #[serde(default = "default_health_interval_seconds")]
    pub health_interval_seconds: u64,
    #[serde(default = "default_health_unhealthy_threshold")]
    pub health_unhealthy_threshold: u32,
    #[serde(default)]
    pub restart_on_unhealthy: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_memory_mb: Option<u64>,
    #[serde(default)]
    pub restart_on_memory_exceeded: bool,
    #[serde(default = "default_drain_seconds")]
    pub drain_seconds: u64,
    #[serde(default)]
    pub stop_signal: StopSignal,
    #[serde(default = "default_stop_timeout_seconds")]
    pub stop_timeout_seconds: u64,
    #[serde(default)]
    pub restart_policy: RestartPolicy,
    #[serde(default = "default_restart_backoff_seconds")]
    pub restart_backoff_seconds: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supports_parallel_instances: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment: Option<String>,
}

impl Default for ProcessAppSettings {
    fn default() -> Self {
        Self {
            release_source: default_release_source(),
            artifact_component: None,
            channel: None,
            version: None,
            retain_artifacts: default_retain_artifacts(),
            executable: None,
            args: None,
            working_directory: None,
            data_directory: None,
            env: BTreeMap::new(),
            secrets: Vec::new(),
            port_env: None,
            port_arg: None,
            health: None,
            health_timeout_seconds: default_health_timeout_seconds(),
            health_interval_seconds: default_health_interval_seconds(),
            health_unhealthy_threshold: default_health_unhealthy_threshold(),
            restart_on_unhealthy: false,
            max_memory_mb: None,
            restart_on_memory_exceeded: false,
            drain_seconds: default_drain_seconds(),
            stop_signal: StopSignal::default(),
            stop_timeout_seconds: default_stop_timeout_seconds(),
            restart_policy: RestartPolicy::default(),
            restart_backoff_seconds: default_restart_backoff_seconds(),
            supports_parallel_instances: None,
            deployment: None,
        }
    }
}

impl ProcessAppSettings {
    pub fn from_app(app: &App) -> Result<Self, SupervisorError> {
        if app.kind != AppKind::Process {
            return Err(SupervisorError::InvalidAppKind {
                app: format!("{}/{}", app.environment, app.name),
                expected: "process",
            });
        }
        serde_json::from_value(app.settings.clone())
            .map_err(|e| SupervisorError::InvalidSettings(format!("process settings: {e}")))
    }

    pub fn is_unmanaged(&self) -> bool {
        self.release_source == "none"
    }
}

/// Static application settings stored in `App.settings` JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StaticAppSettings {
    #[serde(default = "default_release_source")]
    pub release_source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_component: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default = "default_retain_artifacts")]
    pub retain_artifacts: u32,
    #[serde(default = "default_true")]
    pub spa: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment: Option<String>,
}

impl Default for StaticAppSettings {
    fn default() -> Self {
        Self {
            release_source: default_release_source(),
            artifact_component: None,
            channel: None,
            version: None,
            retain_artifacts: default_retain_artifacts(),
            spa: true,
            local_path: None,
            deployment: None,
        }
    }
}

impl StaticAppSettings {
    pub fn from_app(app: &App) -> Result<Self, SupervisorError> {
        if app.kind != AppKind::Static {
            return Err(SupervisorError::InvalidAppKind {
                app: format!("{}/{}", app.environment, app.name),
                expected: "static",
            });
        }
        serde_json::from_value(app.settings.clone())
            .map_err(|e| SupervisorError::InvalidSettings(format!("static settings: {e}")))
    }

    pub fn is_unmanaged(&self) -> bool {
        self.release_source == "none"
    }
}

/// Returns the `<os>-<arch>` key used by `neosco-app.json` executable maps.
pub fn current_os_arch() -> String {
    format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

/// Loads and validates `neosco-app.json` from an extracted artifact directory if present.
pub fn load_app_manifest(artifact_dir: &Path) -> Result<Option<AppManifest>, SupervisorError> {
    let manifest_path = artifact_dir.join("neosco-app.json");
    if !manifest_path.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&manifest_path)?;
    let manifest: AppManifest = serde_json::from_str(&raw)
        .map_err(|e| SupervisorError::InvalidManifest(format!("invalid neosco-app.json: {e}")))?;
    manifest
        .validate()
        .map_err(|e| SupervisorError::InvalidManifest(e.to_string()))?;
    Ok(Some(manifest))
}

/// Resolves the canonical `{basePath}` injected at process startup:
/// - `/` if the app has its own `domains[]` OR is the global default app
///   (`default_environment == Some(env.slug)` and `env.default_app == Some(app.name)`),
/// - `/<app-alias>/` if its environment has `domains[]` OR is the default environment,
/// - `/<env-alias>/<app-alias>/` otherwise.
pub fn resolve_canonical_base_path(
    env: &Environment,
    app: &App,
    default_environment: Option<&str>,
) -> String {
    let is_default_env = default_environment == Some(env.slug.as_str());
    let is_env_default_app = env.default_app.as_deref() == Some(app.name.as_str());

    if !app.domains.is_empty() || (is_default_env && is_env_default_app) {
        "/".to_owned()
    } else if !env.domains.is_empty() || is_default_env {
        format!("/{}/", app.effective_alias())
    } else {
        format!("/{}/{}/", env.effective_alias(), app.effective_alias())
    }
}

/// Placeholder values expanded across process arguments and environment variables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaceholderContext {
    pub port: Option<u16>,
    pub slug: String,
    pub app: String,
    pub data_dir: String,
    pub base_path: String,
}

/// Expands `{port}`, `{slug}`, `{app}`, `{dataDir}`, and `{basePath}` in `input`.
pub fn expand_placeholders(input: &str, ctx: &PlaceholderContext) -> String {
    let mut out = input
        .replace("{slug}", &ctx.slug)
        .replace("{app}", &ctx.app)
        .replace("{dataDir}", &ctx.data_dir)
        .replace("{basePath}", &ctx.base_path);
    if let Some(port) = ctx.port {
        out = out.replace("{port}", &port.to_string());
    }
    out
}

/// Fully resolved launch configuration for a managed process application.
#[derive(Debug, Clone)]
pub struct ResolvedProcessLaunch {
    pub executable: PathBuf,
    pub args: Vec<String>,
    pub working_directory: PathBuf,
    pub data_directory: PathBuf,
    pub env: BTreeMap<String, String>,
    pub secrets: BTreeMap<String, RedactedSecret>,
    pub port: Option<u16>,
    pub health: HealthCheck,
    pub health_timeout_seconds: u64,
    pub health_interval_seconds: u64,
    pub health_unhealthy_threshold: u32,
    pub restart_on_unhealthy: bool,
    pub max_memory_mb: Option<u64>,
    pub restart_on_memory_exceeded: bool,
    pub drain_seconds: u64,
    pub stop_signal: StopSignal,
    pub stop_timeout_seconds: u64,
    pub restart_policy: RestartPolicy,
    pub restart_backoff_seconds: u64,
    pub supports_parallel_instances: bool,
    pub config_fingerprint: String,
    pub base_path: String,
}

/// Resolves settings, optional `neosco-app.json`, `{basePath}`, placeholders, secrets, and
/// deterministic config/secret drift fingerprint for a process app.
pub async fn resolve_process_launch(
    launcher_data_dir: &Path,
    env: &Environment,
    app: &App,
    store: &StateStore,
    artifact_dir: Option<&Path>,
    default_environment: Option<&str>,
    allocated_port: Option<u16>,
) -> Result<ResolvedProcessLaunch, SupervisorError> {
    let settings = ProcessAppSettings::from_app(app)?;
    let manifest: Option<ProcessManifest> = if !settings.is_unmanaged()
        && let Some(dir) = artifact_dir
    {
        match load_app_manifest(dir)? {
            Some(AppManifest::Process(m)) => Some(m),
            Some(AppManifest::Static(_)) => {
                return Err(SupervisorError::InvalidManifest(
                    "expected 'process' manifest in neosco-app.json, found 'static'".to_owned(),
                ));
            }
            None => None,
        }
    } else {
        None
    };

    let os_arch = current_os_arch();
    let raw_executable = if let Some(ref exec) = settings.executable {
        exec.clone()
    } else if let Some(ref m) = manifest {
        m.executable
            .resolve(&os_arch)
            .ok_or_else(|| {
                SupervisorError::InvalidManifest(format!(
                    "manifest executable has no entry for '{os_arch}'"
                ))
            })?
            .to_owned()
    } else {
        return Err(SupervisorError::MissingExecutable {
            app: format!("{}/{}", env.slug, app.name),
        });
    };

    if raw_executable.trim().is_empty() {
        return Err(SupervisorError::MissingExecutable {
            app: format!("{}/{}", env.slug, app.name),
        });
    }

    let base_path = resolve_canonical_base_path(env, app, default_environment);
    let default_app_root = launcher_data_dir
        .join("apps")
        .join(&env.slug)
        .join(&app.name);

    let pre_data_ctx = PlaceholderContext {
        port: None,
        slug: env.slug.clone(),
        app: app.name.clone(),
        data_dir: String::new(),
        base_path: base_path.clone(),
    };

    let data_directory = match settings.data_directory.as_deref() {
        Some(raw_data_dir) => {
            let expanded = expand_placeholders(raw_data_dir, &pre_data_ctx);
            let p = PathBuf::from(expanded);
            if p.is_absolute() {
                p
            } else {
                default_app_root.join(p)
            }
        }
        None => default_app_root.join("data"),
    };
    let data_dir_str = data_directory.to_string_lossy().into_owned();

    let mut ctx_without_port = PlaceholderContext {
        port: None,
        slug: env.slug.clone(),
        app: app.name.clone(),
        data_dir: data_dir_str.clone(),
        base_path: base_path.clone(),
    };

    let raw_working_dir = settings
        .working_directory
        .as_deref()
        .or_else(|| {
            manifest
                .as_ref()
                .and_then(|m| m.working_directory.as_deref())
        })
        .unwrap_or(".");
    let expanded_working_dir = expand_placeholders(raw_working_dir, &ctx_without_port);
    let working_directory = {
        let candidate = PathBuf::from(&expanded_working_dir);
        if candidate.is_absolute() {
            candidate
        } else if let Some(dir) = artifact_dir.filter(|_| !settings.is_unmanaged()) {
            if expanded_working_dir == "." {
                dir.to_path_buf()
            } else {
                dir.join(candidate)
            }
        } else if expanded_working_dir == "." {
            default_app_root.clone()
        } else {
            default_app_root.join(candidate)
        }
    };

    let executable = {
        let p = PathBuf::from(&raw_executable);
        if p.is_absolute() {
            p
        } else if let Some(dir) = artifact_dir.filter(|_| !settings.is_unmanaged()) {
            dir.join(p)
        } else if raw_executable.contains('/') || raw_executable.contains('\\') {
            working_directory.join(p)
        } else {
            // Bare binary name (resolved via PATH by OS).
            p
        }
    };

    let port_env = settings
        .port_env
        .clone()
        .or_else(|| manifest.as_ref().and_then(|m| m.port_env.clone()));
    let port_arg = settings
        .port_arg
        .clone()
        .or_else(|| manifest.as_ref().and_then(|m| m.port_arg.clone()));
    // Without an explicit port hand-off the app could never learn which port the proxy routes to,
    // so fall back to the conventional `PORT` variable.
    let port_env = port_env.or_else(|| port_arg.is_none().then(|| "PORT".to_owned()));

    let raw_args = settings
        .args
        .clone()
        .or_else(|| manifest.as_ref().map(|m| m.args.clone()))
        .unwrap_or_default();

    let canonical_args: Vec<String> = raw_args
        .iter()
        .map(|arg| expand_placeholders(arg, &ctx_without_port))
        .collect();

    let canonical_env: BTreeMap<String, String> = settings
        .env
        .iter()
        .map(|(k, v)| (k.clone(), expand_placeholders(v, &ctx_without_port)))
        .collect();

    let mut resolved_secrets = BTreeMap::new();
    for secret_name in &settings.secrets {
        let secret_val = store
            .resolve_secret_for_runtime(&env.slug, secret_name)
            .await?
            .ok_or_else(|| SupervisorError::MissingSecret {
                env: env.slug.clone(),
                secret: secret_name.clone(),
            })?;
        resolved_secrets.insert(secret_name.clone(), RedactedSecret::new(secret_val));
    }

    let config_fingerprint = compute_config_fingerprint(
        &executable,
        &canonical_args,
        &working_directory,
        &data_directory,
        port_env.as_deref(),
        port_arg.as_deref(),
        &canonical_env,
        &resolved_secrets,
    );

    ctx_without_port.port = allocated_port;
    let mut final_args: Vec<String> = raw_args
        .iter()
        .map(|arg| expand_placeholders(arg, &ctx_without_port))
        .collect();

    let mut final_env: BTreeMap<String, String> = settings
        .env
        .iter()
        .map(|(k, v)| (k.clone(), expand_placeholders(v, &ctx_without_port)))
        .collect();

    if let Some(port) = allocated_port {
        if let Some(ref p_arg) = port_arg {
            if p_arg.contains("{port}") {
                final_args.push(expand_placeholders(p_arg, &ctx_without_port));
            } else {
                final_args.push(p_arg.clone());
                final_args.push(port.to_string());
            }
        }
        if let Some(ref p_env) = port_env {
            final_env.insert(p_env.clone(), port.to_string());
        }
    }

    let health = settings
        .health
        .or_else(|| manifest.as_ref().and_then(|m| m.health.clone()))
        .unwrap_or(HealthCheck::Process {
            timeout_seconds: None,
        });
    let health_timeout_seconds = match &health {
        HealthCheck::Http {
            timeout_seconds: Some(t),
            ..
        }
        | HealthCheck::Tcp {
            timeout_seconds: Some(t),
            ..
        }
        | HealthCheck::Process {
            timeout_seconds: Some(t),
        } => {
            if app.settings.get("healthTimeoutSeconds").is_some() {
                settings.health_timeout_seconds
            } else {
                *t
            }
        }
        _ => settings.health_timeout_seconds,
    };

    let supports_parallel_instances = settings
        .supports_parallel_instances
        .or_else(|| manifest.as_ref().map(|m| m.supports_parallel_instances))
        .unwrap_or(true);

    Ok(ResolvedProcessLaunch {
        executable,
        args: final_args,
        working_directory,
        data_directory,
        env: final_env,
        secrets: resolved_secrets,
        port: allocated_port,
        health,
        health_timeout_seconds: health_timeout_seconds.max(1),
        health_interval_seconds: settings.health_interval_seconds.max(1),
        health_unhealthy_threshold: settings.health_unhealthy_threshold.max(1),
        restart_on_unhealthy: settings.restart_on_unhealthy,
        max_memory_mb: settings.max_memory_mb,
        restart_on_memory_exceeded: settings.restart_on_memory_exceeded,
        drain_seconds: settings.drain_seconds,
        stop_signal: settings.stop_signal,
        stop_timeout_seconds: settings.stop_timeout_seconds.max(1),
        restart_policy: settings.restart_policy,
        restart_backoff_seconds: settings.restart_backoff_seconds.max(1),
        supports_parallel_instances,
        config_fingerprint,
        base_path,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn compute_config_fingerprint(
    executable: &Path,
    args: &[String],
    working_dir: &Path,
    data_dir: &Path,
    port_env: Option<&str>,
    port_arg: Option<&str>,
    env: &BTreeMap<String, String>,
    resolved_secrets: &BTreeMap<String, RedactedSecret>,
) -> String {
    let mut hasher = Sha256::new();

    fn hash_str(hasher: &mut Sha256, tag: &[u8], s: &str) {
        hasher.update(tag);
        hasher.update((s.len() as u64).to_le_bytes());
        hasher.update(s.as_bytes());
    }

    hash_str(&mut hasher, b"exec:", &executable.to_string_lossy());
    hasher.update((args.len() as u64).to_le_bytes());
    for arg in args {
        hash_str(&mut hasher, b"arg:", arg);
    }
    hash_str(&mut hasher, b"wd:", &working_dir.to_string_lossy());
    hash_str(&mut hasher, b"dd:", &data_dir.to_string_lossy());
    hash_str(&mut hasher, b"pe:", port_env.unwrap_or(""));
    hash_str(&mut hasher, b"pa:", port_arg.unwrap_or(""));

    hasher.update((env.len() as u64).to_le_bytes());
    for (k, v) in env {
        hash_str(&mut hasher, b"ek:", k);
        hash_str(&mut hasher, b"ev:", v);
    }

    hasher.update((resolved_secrets.len() as u64).to_le_bytes());
    for (k, v) in resolved_secrets {
        hash_str(&mut hasher, b"sk:", k);
        hash_str(&mut hasher, b"sv:", v.as_str());
    }

    hex::encode(hasher.finalize())
}

/// Builds a direct `tokio::process::Command` without any shell wrapper and spawns the child in its
/// own OS process group (on Unix) with inherited stdout/stderr log handles.
pub fn spawn_process_direct(
    launch: &ResolvedProcessLaunch,
    stdout_file: File,
    stderr_file: File,
) -> Result<Child, SupervisorError> {
    fs::create_dir_all(&launch.working_directory)?;
    fs::create_dir_all(&launch.data_directory)?;

    let mut cmd = Command::new(&launch.executable);
    cmd.args(&launch.args)
        .current_dir(&launch.working_directory)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout_file))
        .stderr(Stdio::from(stderr_file));

    for (k, v) in &launch.env {
        cmd.env(k, v);
    }
    for (k, v) in &launch.secrets {
        cmd.env(k, v.as_str());
    }

    #[cfg(unix)]
    // SAFETY: `setpgid(0, 0)` is async-signal-safe and isolates the child into its own process
    // group so launcher restarts/signals do not terminate managed applications.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let child = cmd.spawn()?;
    Ok(child)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use crate::config::{LauncherConfig, PortRange};
    use crate::contracts::environment::DesiredState;

    use super::*;

    fn make_env(
        slug: &str,
        alias: Option<&str>,
        domains: Vec<&str>,
        default_app: Option<&str>,
    ) -> Environment {
        Environment {
            schema_version: "1".to_owned(),
            slug: slug.to_owned(),
            alias: alias.map(str::to_owned),
            display_name: None,
            group: None,
            domains: domains.into_iter().map(str::to_owned).collect(),
            default_app: default_app.map(str::to_owned),
            channel: "stable".to_owned(),
            canonical_domain_only: false,
            public_status_visible: true,
            desired_state: DesiredState::Running,
        }
    }

    fn make_process_app(
        env: &str,
        name: &str,
        alias: Option<&str>,
        domains: Vec<&str>,
        settings: serde_json::Value,
    ) -> App {
        App {
            id: format!("id-{env}-{name}"),
            environment: env.to_owned(),
            name: name.to_owned(),
            alias: alias.map(str::to_owned),
            display_name: None,
            domains: domains.into_iter().map(str::to_owned).collect(),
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

    #[test]
    fn canonical_base_path_precedence_matches_spec() {
        let env_plain = make_env("site-prod", Some("prod"), vec![], Some("web"));
        let env_domain = make_env(
            "site-stage",
            Some("stage"),
            vec!["stage.example.com"],
            Some("web"),
        );

        let app_domain = make_process_app(
            "site-prod",
            "api",
            Some("v1"),
            vec!["api.example.com"],
            json!({}),
        );
        assert_eq!(
            resolve_canonical_base_path(&env_plain, &app_domain, None),
            "/"
        );

        let app_web = make_process_app("site-prod", "web", Some("portal"), vec![], json!({}));
        // Global default app -> `/`
        assert_eq!(
            resolve_canonical_base_path(&env_plain, &app_web, Some("site-prod")),
            "/"
        );
        // Default environment, non-default app -> `/<app-alias>/`
        let app_api = make_process_app("site-prod", "api", Some("v1"), vec![], json!({}));
        assert_eq!(
            resolve_canonical_base_path(&env_plain, &app_api, Some("site-prod")),
            "/v1/"
        );

        // Environment has domains[] -> `/<app-alias>/`
        let stage_api = make_process_app("site-stage", "api", Some("v2"), vec![], json!({}));
        assert_eq!(
            resolve_canonical_base_path(&env_domain, &stage_api, None),
            "/v2/"
        );

        // Otherwise `/<env-alias>/<app-alias>/`
        assert_eq!(
            resolve_canonical_base_path(&env_plain, &app_api, None),
            "/prod/v1/"
        );
    }

    #[test]
    fn placeholder_expansion_replaces_all_tokens() {
        let ctx = PlaceholderContext {
            port: Some(41016),
            slug: "site-prod".to_owned(),
            app: "api".to_owned(),
            data_dir: "/var/lib/neosco/data".to_owned(),
            base_path: "/prod/api/".to_owned(),
        };
        assert_eq!(
            expand_placeholders(
                "--port={port} --env={slug} --app={app} --data={dataDir} --base={basePath}",
                &ctx
            ),
            "--port=41016 --env=site-prod --app=api --data=/var/lib/neosco/data --base=/prod/api/"
        );
    }

    #[tokio::test]
    async fn manifest_merge_secret_redaction_and_drift_fingerprint() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = StateStore::open(&LauncherConfig {
            data_dir: tmp.path().to_path_buf(),
            port_range: PortRange::parse("41000-41999").unwrap(),
            port_block_size: 16,
            admin_port_override: None,
        })
        .await
        .expect("open store");

        let env = make_env("site-prod", Some("prod"), vec![], None);
        store.create_environment(&env).await.unwrap();
        store
            .set_secret("site-prod", "API_TOKEN", "top-secret-alpha")
            .await
            .unwrap();

        let artifact_dir = tmp.path().join("artifact");
        fs::create_dir_all(&artifact_dir).unwrap();
        let os_arch = current_os_arch();
        let manifest_json = json!({
            "schemaVersion": 1,
            "kind": "process",
            "executable": {
                os_arch: "bin/server"
            },
            "args": ["--port", "{port}", "--base", "{basePath}"],
            "workingDirectory": ".",
            "health": { "type": "http", "path": "/healthz", "timeoutSeconds": 10 },
            "portEnv": "PORT",
            "supportsParallelInstances": false
        });
        fs::write(
            artifact_dir.join("neosco-app.json"),
            serde_json::to_string_pretty(&manifest_json).unwrap(),
        )
        .unwrap();

        let mut app = make_process_app(
            "site-prod",
            "api",
            Some("v1"),
            vec![],
            json!({
                "releaseSource": "default",
                "env": {
                    "PUBLIC_BASE": "{basePath}",
                    "DATA_PATH": "{dataDir}"
                },
                "secrets": ["API_TOKEN"],
                "portArg": "--listen"
            }),
        );

        let launch1 = resolve_process_launch(
            tmp.path(),
            &env,
            &app,
            &store,
            Some(&artifact_dir),
            None,
            Some(41016),
        )
        .await
        .expect("resolve launch1");

        assert_eq!(launch1.executable, artifact_dir.join("bin/server"));
        assert_eq!(
            launch1.args,
            vec![
                "--port",
                "41016",
                "--base",
                "/prod/v1/",
                "--listen",
                "41016"
            ]
        );
        assert_eq!(launch1.env.get("PORT").map(String::as_str), Some("41016"));
        assert_eq!(
            launch1.env.get("PUBLIC_BASE").map(String::as_str),
            Some("/prod/v1/")
        );
        assert_eq!(
            launch1.secrets.get("API_TOKEN").map(|s| s.as_str()),
            Some("top-secret-alpha")
        );
        // Debug output must never reveal secret values.
        let dbg_text = format!("{launch1:?}");
        assert!(!dbg_text.contains("top-secret-alpha"));
        assert!(dbg_text.contains("[REDACTED]"));
        assert!(!launch1.supports_parallel_instances);

        // Changing allocated port alone preserves config_fingerprint (important for blue/green!).
        let launch_other_port = resolve_process_launch(
            tmp.path(),
            &env,
            &app,
            &store,
            Some(&artifact_dir),
            None,
            Some(41017),
        )
        .await
        .expect("resolve launch other port");
        assert_eq!(
            launch1.config_fingerprint,
            launch_other_port.config_fingerprint
        );

        // Changing env or secret changes config_fingerprint.
        store
            .set_secret("site-prod", "API_TOKEN", "top-secret-beta")
            .await
            .unwrap();
        let launch_secret_changed = resolve_process_launch(
            tmp.path(),
            &env,
            &app,
            &store,
            Some(&artifact_dir),
            None,
            Some(41016),
        )
        .await
        .unwrap();
        assert_ne!(
            launch1.config_fingerprint,
            launch_secret_changed.config_fingerprint
        );

        app.settings = json!({
            "releaseSource": "default",
            "env": { "PUBLIC_BASE": "/changed/" },
            "secrets": ["API_TOKEN"]
        });
        let launch_env_changed = resolve_process_launch(
            tmp.path(),
            &env,
            &app,
            &store,
            Some(&artifact_dir),
            None,
            Some(41016),
        )
        .await
        .unwrap();
        assert_ne!(
            launch_secret_changed.config_fingerprint,
            launch_env_changed.config_fingerprint
        );

        store.close().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unmanaged_app_without_port_config_receives_port_env() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = StateStore::open(&LauncherConfig {
            data_dir: tmp.path().to_path_buf(),
            port_range: PortRange::parse("41000-41999").unwrap(),
            port_block_size: 16,
            admin_port_override: None,
        })
        .await
        .expect("open store");
        let env = make_env("plain", None, vec![], None);
        store.create_environment(&env).await.unwrap();

        // No portEnv/portArg anywhere: the app still needs to learn its port.
        let app = make_process_app(
            "plain",
            "web",
            None,
            vec![],
            json!({ "releaseSource": "none", "executable": "/bin/true" }),
        );
        let launch =
            resolve_process_launch(tmp.path(), &env, &app, &store, None, None, Some(41020))
                .await
                .expect("resolve");
        assert_eq!(launch.env.get("PORT").map(String::as_str), Some("41020"));

        // An explicit portArg means the app takes the port on its command line instead.
        let app = make_process_app(
            "plain",
            "web",
            None,
            vec![],
            json!({ "releaseSource": "none", "executable": "/bin/true", "portArg": "--port" }),
        );
        let launch =
            resolve_process_launch(tmp.path(), &env, &app, &store, None, None, Some(41020))
                .await
                .expect("resolve");
        assert!(!launch.env.contains_key("PORT"));
        assert_eq!(launch.args, vec!["--port", "41020"]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn direct_execution_passes_raw_shell_metacharacters_without_shell() {
        // POSIX utilities (`printf`, `touch`) are unavailable on Windows; the
        // direct-spawn path is covered there by the resolver tests.
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = StateStore::open(&LauncherConfig {
            data_dir: tmp.path().to_path_buf(),
            port_range: PortRange::parse("41000-41999").unwrap(),
            port_block_size: 16,
            admin_port_override: None,
        })
        .await
        .unwrap();
        let env = make_env("prod", None, vec![], None);
        store.create_environment(&env).await.unwrap();

        let marker = tmp.path().join("should-not-exist");
        let app = make_process_app(
            "prod",
            "echo",
            None,
            vec![],
            json!({
                "releaseSource": "none",
                "executable": "printf",
                "args": ["%s", format!("hello; touch {}", marker.display())]
            }),
        );

        let launch =
            resolve_process_launch(tmp.path(), &env, &app, &store, None, None, Some(41016))
                .await
                .unwrap();

        let log_path = crate::supervisor::logs::app_log_path(tmp.path(), "prod", "echo");
        let (out_f, err_f) = crate::supervisor::logs::open_inherited_log_files(&log_path).unwrap();
        let mut child = spawn_process_direct(&launch, out_f, err_f).unwrap();
        let status = child.wait().await.unwrap();
        assert!(status.success());

        // Because there is NO shell wrapper, `; touch ...` was printed literally and never executed.
        assert!(!marker.exists());
        let logged = fs::read_to_string(&log_path).unwrap();
        assert!(logged.contains("hello; touch "));

        store.close().await;
    }
}
