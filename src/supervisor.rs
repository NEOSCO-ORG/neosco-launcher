use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::{SecondsFormat, Utc};
use serde::Serialize;
use tokio::sync::broadcast;
use tracing::{info, warn};

use crate::domain::{
    AppMaintenance, ArtifactManifest, ComponentState, DesiredState, MaintenanceWindow, RuntimeSpec,
};
use crate::ports::{self, PortRange};
use crate::release::{ReleaseClient, ReleaseConfig, ReleaseSourceInfo, StoredReleaseSource};
use crate::secrets::SecretBox;
use crate::store::{
    AppRecord, BackupPolicy, BackupPolicyRecord, ComponentRuntime, EnvironmentRecord, Store,
};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LauncherEvent {
    pub slug: Option<String>,
    pub kind: String,
    pub message: String,
    pub at: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicStatus {
    pub generated_at: String,
    pub clients: Vec<PublicClient>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicClient {
    pub client: String,
    pub environment: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    pub status: String,
    pub components: Vec<PublicComponent>,
    pub maintenance: Vec<PublicMaintenance>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicComponent {
    pub component: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub health: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicMaintenance {
    pub starts_at: String,
    pub ends_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupInfo {
    pub name: String,
    pub size: u64,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvironmentStatus {
    pub environment: String,
    pub desired_state: DesiredState,
    pub components: Vec<ComponentStatus>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ComponentStatus {
    pub component: String,
    pub state: ComponentState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub health: Option<String>,
}

#[derive(Debug)]
pub struct RollbackBlocked(pub String);

impl std::fmt::Display for RollbackBlocked {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

impl std::error::Error for RollbackBlocked {}

pub struct Supervisor {
    pub store: Arc<Store>,
    pub artifacts_dir: PathBuf,
    pub logs_dir: PathBuf,
    pub proxy_key: String,
    pub public_scheme: String,
    release: RwLock<Option<ReleaseClient>>,
    release_url: RwLock<Option<String>>,
    pub drain_seconds: u64,
    pub port_range: PortRange,
    pub listen: String,
    port_lock: std::sync::Mutex<()>,
    pub secrets: SecretBox,
    client: reqwest::Client,
    events: broadcast::Sender<LauncherEvent>,
    restart_after: tokio::sync::Mutex<HashMap<String, Instant>>,
    restart_counts: tokio::sync::Mutex<HashMap<String, u32>>,
    backup_keys: std::sync::Mutex<HashMap<String, [u8; 32]>>,
}

impl Supervisor {
    pub fn new(
        store: Arc<Store>,
        artifacts_dir: PathBuf,
        logs_dir: PathBuf,
        proxy_key: String,
        public_scheme: String,
    ) -> Result<Self> {
        std::fs::create_dir_all(&artifacts_dir)?;
        std::fs::create_dir_all(&logs_dir)?;
        let artifacts_dir = artifacts_dir.canonicalize()?;
        let (events, _) = broadcast::channel(256);
        Ok(Self {
            store,
            artifacts_dir,
            logs_dir,
            proxy_key,
            public_scheme,
            release: RwLock::new(None),
            release_url: RwLock::new(None),
            drain_seconds: 2,
            port_range: PortRange::from_env()?,
            listen: "127.0.0.1:8080".into(),
            port_lock: std::sync::Mutex::new(()),
            secrets: SecretBox::random(),
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(3))
                .build()?,
            events,
            restart_after: tokio::sync::Mutex::new(HashMap::new()),
            restart_counts: tokio::sync::Mutex::new(HashMap::new()),
            backup_keys: std::sync::Mutex::new(HashMap::new()),
        })
    }

    pub fn with_secret_key(mut self, key: [u8; 32]) -> Self {
        self.secrets = SecretBox::from_key(key);
        self
    }

    pub fn with_port_range(mut self, port_range: PortRange) -> Self {
        self.port_range = port_range;
        self
    }

    /// Allocates a port block for a new environment. The caller persists it
    /// with `insert_environment_at`; the process-wide lock prevents two
    /// concurrent creates from picking the same block.
    pub fn allocate_environment_ports(&self, slug: &str, requested: Option<u16>) -> Result<u16> {
        let _guard = self.port_lock.lock().unwrap();
        let used: Vec<u16> = self
            .store
            .list_environments()?
            .into_iter()
            .filter(|record| record.slug != slug)
            .filter_map(|record| record.port_base)
            .collect();
        ports::allocate_block(&self.port_range, &used, requested)
    }

    pub fn set_port_block(&self, slug: &str, requested: Option<u16>) -> Result<()> {
        let _guard = self.port_lock.lock().unwrap();
        if self.store.get_environment(slug)?.is_none() {
            bail!("unknown environment {slug}");
        }
        if self
            .store
            .list_components(slug)?
            .iter()
            .any(|component| component.pid.is_some())
        {
            bail!("stop environment {slug} before changing its port block");
        }
        let used: Vec<u16> = self
            .store
            .list_environments()?
            .into_iter()
            .filter(|record| record.slug != slug)
            .filter_map(|record| record.port_base)
            .collect();
        let base = match requested {
            Some(base) => {
                ports::allocate_block(&self.port_range, &used, Some(base))?;
                Some(base)
            }
            None => None,
        };
        self.store.set_port_base(slug, base)?;
        self.emit(
            Some(slug),
            "ports.changed",
            &match base {
                Some(base) => format!("port block {base}-{}", self.port_range.block_end(base)?),
                None => "port block released".to_string(),
            },
        );
        Ok(())
    }

    pub fn port_report(&self) -> Result<serde_json::Value> {
        let environments = self.store.list_environments()?;
        let mut entries = Vec::new();
        for record in &environments {
            let components: Vec<serde_json::Value> = self
                .store
                .list_components(&record.slug)?
                .into_iter()
                .filter_map(|component| {
                    let port = component.port?;
                    Some(serde_json::json!({
                        "component": component.component,
                        "port": port,
                        "state": component.state,
                        "pid": component.pid,
                    }))
                })
                .collect();
            entries.push(serde_json::json!({
                "slug": record.slug,
                "base": record.port_base,
                "end": record.port_base.map(|base| base + self.port_range.block_size - 1),
                "components": components,
            }));
        }
        let used: Vec<u16> = environments
            .iter()
            .filter_map(|record| record.port_base)
            .collect();
        let active: std::collections::HashSet<u16> = environments
            .iter()
            .filter_map(|record| self.store.list_components(&record.slug).ok())
            .flatten()
            .filter(|component| component.pid.is_some())
            .filter_map(|component| component.port)
            .collect();
        let conflicts: Vec<u16> = used
            .iter()
            .flat_map(|base| *base..*base + self.port_range.block_size)
            .filter(|port| !active.contains(port) && !ports::port_available(*port))
            .collect();
        Ok(serde_json::json!({
            "range": self.port_range,
            "environments": entries,
            "conflicts": conflicts,
        }))
    }

    pub fn check_port_block(&self, base: Option<u16>) -> Result<serde_json::Value> {
        let used: Vec<u16> = self
            .store
            .list_environments()?
            .into_iter()
            .filter_map(|record| record.port_base)
            .collect();
        let base = base.unwrap_or(self.port_range.start);
        self.port_range.validate_base(base)?;
        let end = self.port_range.block_end(base)?;
        let overlap = used.iter().copied().find(|used| {
            let used_end = used.saturating_add(self.port_range.block_size - 1);
            base <= used_end && *used <= end
        });
        let conflicts = ports::block_conflicts(base, self.port_range.block_size);
        Ok(serde_json::json!({
            "base": base,
            "end": end,
            "available": overlap.is_none() && conflicts.is_empty(),
            "overlap": overlap,
            "conflicts": conflicts,
        }))
    }

    pub fn doctor(&self) -> serde_json::Value {
        let mut checks = Vec::new();
        let listen = self.listen.as_str();
        let listen_check = if listener_accepts(listen) {
            serde_json::json!({"name": "public_listener", "status": "ok", "detail": format!("{listen} is accepting")})
        } else if let Ok(listener) = std::net::TcpListener::bind(listen) {
            drop(listener);
            serde_json::json!({"name": "public_listener", "status": "ok", "detail": format!("{listen} is free")})
        } else {
            serde_json::json!({
                "name": "public_listener",
                "status": "error",
                "detail": format!("cannot bind {listen} and nothing is accepting; stop the process using it or pass --listen")
            })
        };
        checks.push(listen_check);
        let state_check = match self.store.list_environments() {
            Ok(records) => serde_json::json!({
                "name": "state_database",
                "status": "ok",
                "detail": format!("{} environment(s)", records.len())
            }),
            Err(error) => serde_json::json!({
                "name": "state_database",
                "status": "error",
                "detail": error.to_string()
            }),
        };
        checks.push(state_check);
        for (name, path) in [("artifacts", &self.artifacts_dir), ("logs", &self.logs_dir)] {
            let status = std::fs::create_dir_all(path)
                .and_then(|_| {
                    let probe = path.join(".neosco-write-check");
                    std::fs::write(&probe, b"ok")?;
                    std::fs::remove_file(&probe)
                })
                .map(|_| serde_json::json!({"name": name, "status": "ok", "detail": path.display().to_string()}))
                .unwrap_or_else(|error| {
                    serde_json::json!({
                        "name": name,
                        "status": "error",
                        "detail": format!("{}: {error}", path.display())
                    })
                });
            checks.push(status);
        }
        let report = match self.port_report() {
            Ok(report) => report,
            Err(error) => serde_json::json!({"error": error.to_string()}),
        };
        let port_conflicts = report
            .get("conflicts")
            .and_then(|value| value.as_array())
            .map(|value| !value.is_empty())
            .unwrap_or(false);
        checks.push(serde_json::json!({
            "name": "ports",
            "status": if port_conflicts { "warn" } else { "ok" },
            "detail": report,
        }));
        checks.push(serde_json::json!({
            "name": "artifact_keeper",
            "status": if self.release_client().is_some() { "ok" } else { "warn" },
            "detail": self.release_url().unwrap_or_else(|| "not configured".into()),
        }));
        let ok = checks
            .iter()
            .all(|check| check.get("status").and_then(|value| value.as_str()) != Some("error"));
        serde_json::json!({ "ok": ok, "checks": checks })
    }

    fn allocate_component_port(
        &self,
        record: &EnvironmentRecord,
        name: &str,
    ) -> Result<(u16, u16)> {
        let base = match record.port_base {
            Some(base) => base,
            None => {
                let base = self.allocate_environment_ports(&record.slug, None)?;
                self.store.set_port_base(&record.slug, Some(base))?;
                base
            }
        };
        let used: Vec<u16> = self
            .store
            .list_components(&record.slug)?
            .into_iter()
            .filter(|component| component.pid.is_some())
            .filter_map(|component| component.port)
            .collect();
        let preferred = self
            .store
            .get_component(&record.slug, name)?
            .and_then(|component| component.port);
        let port = ports::allocate_port(&self.port_range, base, &used, preferred)?;
        Ok((base, port))
    }

    pub fn set_secret(&self, slug: &str, name: &str, value: &str) -> Result<()> {
        let encrypted = self.secrets.encrypt(value)?;
        self.store.set_secret(slug, name, &encrypted)?;
        self.emit(
            Some(slug),
            "secret.updated",
            &format!("secret {name} updated"),
        );
        Ok(())
    }

    pub fn list_secrets(&self, slug: &str) -> Result<Vec<String>> {
        self.store.list_secret_names(slug)
    }

    pub fn delete_secret(&self, slug: &str, name: &str) -> Result<bool> {
        self.store.delete_secret(slug, name)
    }

    pub fn with_release(mut self, release: ReleaseClient, drain_seconds: u64) -> Self {
        self.set_release_client(Some(release));
        self.drain_seconds = drain_seconds;
        self
    }

    pub fn release_client(&self) -> Option<ReleaseClient> {
        self.release.read().unwrap().clone()
    }

    pub fn set_release_client(&self, client: Option<ReleaseClient>) {
        *self.release.write().unwrap() = client;
    }

    pub fn release_url(&self) -> Option<String> {
        self.release_url.read().unwrap().clone()
    }

    pub fn set_release_url(&self, url: Option<String>) {
        *self.release_url.write().unwrap() = url;
    }

    /// Loads release source settings saved from the web UI. Environment
    /// variables still win: `main` calls this after applying env overrides.
    pub fn load_stored_release(&self) -> Result<()> {
        let Some(url) = self.store.get_setting("release.url")? else {
            return Ok(());
        };
        let repo = self.store.get_setting("release.repo")?;
        let token = match self.store.get_setting("release.token")? {
            Some(value) => Some(self.secrets.decrypt(&value)?),
            None => None,
        };
        self.set_release_url(Some(url.clone()));
        if let (Some(repo), Some(token)) = (repo, token) {
            let client = ReleaseClient::new(url, repo, token)?;
            self.set_release_client(Some(client));
        }
        Ok(())
    }

    /// Saves the release source configuration, encrypting the read token with
    /// the launcher master key, and applies it without a restart.
    pub fn configure_release(&self, config: ReleaseConfig) -> Result<()> {
        let url = config
            .url
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| anyhow!("release URL is required"))?
            .trim_end_matches('/')
            .to_string();
        let existing_repo = self.store.get_setting("release.repo")?;
        let existing_token = match self.store.get_setting("release.token")? {
            Some(value) => Some(self.secrets.decrypt(&value)?),
            None => None,
        };
        let repo = config
            .repo
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .or(existing_repo);
        let token = config
            .token
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .or(existing_token);
        self.store.set_setting("release.url", &url)?;
        match &repo {
            Some(value) => self.store.set_setting("release.repo", value)?,
            None => self.store.delete_setting("release.repo")?,
        }
        match &token {
            Some(value) => {
                let encrypted = self.secrets.encrypt(value)?;
                self.store.set_setting("release.token", &encrypted)?;
            }
            None => self.store.delete_setting("release.token")?,
        }
        self.set_release_url(Some(url.clone()));
        match (repo, token) {
            (Some(repo), Some(token)) => {
                let client = ReleaseClient::new(url, repo, token)?;
                self.set_release_client(Some(client));
            }
            _ => self.set_release_client(None),
        }
        Ok(())
    }

    pub fn clear_release_config(&self) -> Result<()> {
        for key in ["release.url", "release.repo", "release.token"] {
            self.store.delete_setting(key)?;
        }
        self.set_release_client(None);
        self.set_release_url(None);
        Ok(())
    }

    fn release_source_index(&self) -> Result<Vec<StoredReleaseSource>> {
        match self.store.get_setting("release.sources")? {
            Some(raw) if !raw.trim().is_empty() => {
                serde_json::from_str(&raw).context("parse saved release source index")
            }
            _ => Ok(Vec::new()),
        }
    }

    fn write_release_source_index(&self, sources: &[StoredReleaseSource]) -> Result<()> {
        self.store
            .set_setting("release.sources", &serde_json::to_string(sources)?)
    }

    /// Loads a named release source. `default` resolves to the legacy global
    /// connection so existing installations keep working.
    pub fn release_client_named(&self, name: &str) -> Result<Option<ReleaseClient>> {
        if name == "default" {
            return Ok(self.release_client());
        }
        crate::domain::validate_component_name(name)
            .map_err(|error| anyhow!("invalid release source name: {error}"))?;
        let Some(source) = self
            .release_source_index()?
            .into_iter()
            .find(|source| source.name == name)
        else {
            return Ok(None);
        };
        let Some(token) = self
            .store
            .get_setting(&format!("release.source.{name}.token"))?
        else {
            return Ok(None);
        };
        let token = self.secrets.decrypt(&token)?;
        Ok(Some(ReleaseClient::new(source.url, source.repo, token)?))
    }

    pub fn release_source_exists(&self, name: &str) -> Result<bool> {
        if name == "default" {
            return Ok(true);
        }
        crate::domain::validate_component_name(name)
            .map_err(|error| anyhow!("invalid release source name: {error}"))?;
        Ok(self
            .release_source_index()?
            .iter()
            .any(|source| source.name == name))
    }

    pub fn list_release_sources(&self) -> Result<Vec<ReleaseSourceInfo>> {
        let mut sources = Vec::new();
        if let Some(url) = self.release_url() {
            let repo = self
                .store
                .get_setting("release.repo")?
                .or_else(|| self.release_client().map(|client| client.repo))
                .unwrap_or_default();
            let token_set = self.store.get_setting("release.token")?.is_some()
                || self.release_client().is_some();
            sources.push(ReleaseSourceInfo {
                name: "default".into(),
                url,
                repo,
                token_set,
                default: true,
            });
        }
        for source in self.release_source_index()? {
            let token_set = self
                .store
                .get_setting(&format!("release.source.{}.token", source.name))?
                .is_some();
            sources.push(ReleaseSourceInfo {
                name: source.name,
                url: source.url,
                repo: source.repo,
                token_set,
                default: false,
            });
        }
        Ok(sources)
    }

    /// Creates or updates a named release source. The token is encrypted at
    /// rest; passing no token keeps the existing one.
    pub fn configure_named_release(&self, name: &str, config: ReleaseConfig) -> Result<()> {
        if name == "default" {
            bail!("the default release source is configured through /release/config");
        }
        crate::domain::validate_component_name(name)
            .map_err(|error| anyhow!("invalid release source name: {error}"))?;
        let url = config
            .url
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| anyhow!("release URL is required"))?
            .trim_end_matches('/')
            .to_string();
        let mut index = self.release_source_index()?;
        let existing = index.iter().find(|source| source.name == name).cloned();
        let existing_token = match self
            .store
            .get_setting(&format!("release.source.{name}.token"))?
        {
            Some(value) => Some(self.secrets.decrypt(&value)?),
            None => None,
        };
        let repo = config
            .repo
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .or_else(|| existing.as_ref().map(|source| source.repo.clone()))
            .ok_or_else(|| anyhow!("release repository is required"))?;
        let token = config
            .token
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .or(existing_token)
            .ok_or_else(|| anyhow!("release read token is required"))?;
        self.store
            .set_setting(&format!("release.source.{name}.url"), &url)?;
        self.store
            .set_setting(&format!("release.source.{name}.repo"), &repo)?;
        let encrypted = self.secrets.encrypt(&token)?;
        self.store
            .set_setting(&format!("release.source.{name}.token"), &encrypted)?;
        index.retain(|source| source.name != name);
        index.push(StoredReleaseSource {
            name: name.to_string(),
            url,
            repo,
        });
        index.sort_by(|left, right| left.name.cmp(&right.name));
        self.write_release_source_index(&index)?;
        Ok(())
    }

    pub fn delete_named_release(&self, name: &str) -> Result<bool> {
        if name == "default" {
            bail!("the default release source is configured through /release/config");
        }
        crate::domain::validate_component_name(name)
            .map_err(|error| anyhow!("invalid release source name: {error}"))?;
        let mut index = self.release_source_index()?;
        let before = index.len();
        index.retain(|source| source.name != name);
        if index.len() == before {
            return Ok(false);
        }
        self.store
            .delete_settings_prefix(&format!("release.source.{name}."))?;
        self.write_release_source_index(&index)?;
        Ok(true)
    }

    /// Lists `<environment>/<app>` pairs that point at a named source.
    pub fn release_source_usage(&self, name: &str) -> Result<Vec<String>> {
        let mut usage = Vec::new();
        for environment in self.store.list_environments()? {
            for app in self.store.list_apps(&environment.slug)? {
                if app
                    .settings
                    .get("releaseSource")
                    .and_then(|value| value.as_str())
                    == Some(name)
                {
                    usage.push(format!("{}/{}", environment.slug, app.name));
                }
            }
        }
        usage.sort();
        Ok(usage)
    }

    /// Resolves the release source selected by an application. Applications
    /// without an explicit source use the default connection.
    pub fn release_client_for(
        &self,
        slug: &str,
        component: &str,
    ) -> Result<(ReleaseClient, String)> {
        let source_name = self
            .store
            .get_app(slug, component)?
            .and_then(|app| {
                app.settings
                    .get("releaseSource")
                    .and_then(|value| value.as_str())
                    .map(str::to_string)
            })
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| "default".to_string());
        let client = self
            .release_client_named(&source_name)?
            .ok_or_else(|| anyhow!("release source {source_name} is not configured"))?;
        Ok((client, source_name))
    }

    pub fn subscribe(&self) -> broadcast::Receiver<LauncherEvent> {
        self.events.subscribe()
    }

    pub fn component_dir(&self, slug: &str, component: &str) -> PathBuf {
        self.artifacts_dir.join(slug).join(component)
    }

    fn current_target(&self, slug: &str, component: &str) -> Result<PathBuf> {
        let current = self.component_dir(slug, component).join("current");
        if current.is_symlink() {
            let target = std::fs::read_link(&current)?;
            if target.is_absolute() {
                Ok(target)
            } else {
                Ok(current.parent().unwrap_or(Path::new(".")).join(target))
            }
        } else if current.exists() {
            Ok(current)
        } else {
            bail!("no current artifact for {slug}/{component}")
        }
    }

    fn prepare_previous(&self, slug: &str, component: &str) -> Result<Option<PathBuf>> {
        let current = self.component_dir(slug, component).join("current");
        if current.is_symlink() {
            let target = std::fs::read_link(&current)?;
            return Ok(Some(if target.is_absolute() {
                target
            } else {
                current.parent().unwrap_or(Path::new(".")).join(target)
            }));
        }
        if current.exists() {
            let legacy = self
                .component_dir(slug, component)
                .join("releases")
                .join(format!("legacy-{}", sanitize_label(&now())));
            std::fs::create_dir_all(legacy.parent().unwrap())?;
            std::fs::rename(&current, &legacy)?;
            return Ok(Some(legacy));
        }
        Ok(None)
    }

    fn switch_current(&self, slug: &str, component: &str, target: &Path) -> Result<()> {
        let component_dir = self.component_dir(slug, component);
        std::fs::create_dir_all(&component_dir)?;
        let current = component_dir.join("current");
        if current.exists() && !current.is_symlink() {
            let legacy = component_dir
                .join("releases")
                .join(format!("legacy-{}", sanitize_label(&now())));
            std::fs::create_dir_all(legacy.parent().unwrap())?;
            std::fs::rename(&current, &legacy)?;
        }
        #[cfg(unix)]
        {
            let temp = component_dir.join(format!(".current-{}", uuid::Uuid::new_v4()));
            std::os::unix::fs::symlink(target, &temp)?;
            if current.exists() {
                let _ = std::fs::remove_file(&current);
            }
            std::fs::rename(&temp, &current)?;
        }
        #[cfg(not(unix))]
        {
            // Windows service installs need a privileged symlink; copy the tree
            // as a portable fallback.
            if current.exists() {
                std::fs::remove_dir_all(&current)?;
            }
            copy_dir(target, &current)?;
        }
        Ok(())
    }

    /// Watch running environments and restart crashed process components.
    pub async fn monitor(self: Arc<Self>, interval: Duration) {
        loop {
            tokio::time::sleep(interval).await;
            if let Err(error) = self.check_once().await {
                warn!(%error, "health monitor iteration failed");
            }
        }
    }

    /// One deterministic health pass, also used by tests.
    pub async fn check_once(&self) -> Result<()> {
        for record in self.store.list_environments()? {
            if record.desired_state != DesiredState::Running {
                continue;
            }
            for name in record.document.components.keys() {
                let enabled = record
                    .document
                    .component(name)
                    .map(|component| component.enabled)
                    .unwrap_or(false);
                if !enabled {
                    continue;
                }
                let Some(runtime) = self.store.get_component(&record.slug, name)? else {
                    continue;
                };
                let Some(pid) = runtime.pid else {
                    continue;
                };
                let key = format!("{}:{name}", record.slug);
                if process_alive(pid) && runtime.port.map(port_open).unwrap_or(false) {
                    self.restart_counts.lock().await.remove(&key);
                    continue;
                }

                let now = Instant::now();
                let delay = {
                    let mut guard = self.restart_after.lock().await;
                    if guard.get(&key).is_some_and(|next| *next > now) {
                        continue;
                    }
                    let mut counts = self.restart_counts.lock().await;
                    let attempt = counts.entry(key.clone()).or_insert(0);
                    *attempt += 1;
                    let delay = restart_backoff(*attempt);
                    guard.insert(key.clone(), now + delay);
                    delay
                };

                self.emit(
                    Some(&record.slug),
                    "component.crashed",
                    &format!(
                        "{name} pid {pid} is not healthy; restarting in {}s",
                        delay.as_secs()
                    ),
                );
                self.store.update_component_state(
                    &record.slug,
                    name,
                    ComponentState::Failed,
                    Some("DOWN"),
                )?;
                if let Err(error) = self.start_component(&record, name).await {
                    warn!(slug = %record.slug, component = %name, %error, "restart failed");
                }
            }
        }
        Ok(())
    }

    pub fn client(&self) -> &reqwest::Client {
        &self.client
    }

    pub fn audit(&self, event: crate::store::AuditEvent) {
        if let Err(error) = self.store.append_event(&event) {
            warn!(%error, "failed to append launcher audit event");
        }
    }

    fn emit(&self, slug: Option<&str>, kind: &str, message: &str) {
        let event = LauncherEvent {
            slug: slug.map(str::to_string),
            kind: kind.to_string(),
            message: message.to_string(),
            at: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
        };
        let _ = self.events.send(event);
        let _ = self.store.add_event(slug, kind, message);
    }

    pub fn artifact_dir(&self, slug: &str, component: &str) -> PathBuf {
        self.artifacts_dir
            .join(slug)
            .join(component)
            .join("current")
    }

    pub fn log_path(&self, slug: &str, component: &str) -> PathBuf {
        self.logs_dir.join(format!("{slug}-{component}.log"))
    }

    pub async fn reconcile(&self) -> Result<()> {
        for record in self.store.list_environments()? {
            match record.desired_state {
                DesiredState::Running => {
                    info!(slug = %record.slug, "reconciling running environment");
                    if let Err(error) = self.start_environment(&record.slug).await {
                        warn!(slug = %record.slug, %error, "environment reconciliation failed");
                    }
                }
                DesiredState::Stopped => {
                    info!(slug = %record.slug, "reconciling stopped environment");
                    if let Err(error) = self.stop_environment(&record.slug).await {
                        warn!(slug = %record.slug, %error, "stopping environment failed");
                    }
                }
            }
        }
        Ok(())
    }

    pub async fn start_environment(&self, slug: &str) -> Result<()> {
        let record = self
            .store
            .get_environment(slug)?
            .ok_or_else(|| anyhow!("unknown environment {slug}"))?;
        self.store.set_desired_state(slug, DesiredState::Running)?;

        let mut errors = Vec::new();
        for name in record.document.components.keys() {
            let enabled = record
                .document
                .component(name)
                .map(|component| component.enabled)
                .unwrap_or(false);
            let result = if enabled {
                self.start_component(&record, name).await
            } else {
                self.stop_component(slug, name).await
            };
            if let Err(error) = result {
                errors.push(format!("{name}: {error}"));
            }
        }
        self.emit(
            Some(slug),
            "environment.started",
            "environment start requested",
        );
        if errors.is_empty() {
            Ok(())
        } else {
            bail!(
                "environment {slug} started with errors: {}",
                errors.join("; ")
            )
        }
    }

    pub async fn stop_environment(&self, slug: &str) -> Result<()> {
        let record = self
            .store
            .get_environment(slug)?
            .ok_or_else(|| anyhow!("unknown environment {slug}"))?;
        self.store.set_desired_state(slug, DesiredState::Stopped)?;
        for name in record.document.components.keys().rev() {
            if let Err(error) = self.stop_component(slug, name).await {
                warn!(slug, component = %name, %error, "component stop failed");
            }
        }
        self.emit(Some(slug), "environment.stopped", "environment stopped");
        Ok(())
    }

    async fn start_component(&self, record: &EnvironmentRecord, name: &str) -> Result<()> {
        let slug = record.slug.as_str();
        let artifact_dir = self.artifact_dir(slug, name);
        let manifest = load_manifest(&artifact_dir)?;
        ensure_component(&manifest, name)?;

        match &manifest.artifact.runtime {
            RuntimeSpec::Static { .. } => {
                self.store_static_runtime(record, name, &artifact_dir, &manifest)?;
                self.record_compat(record.slug.as_str(), name, &manifest)?;
                Ok(())
            }
            RuntimeSpec::Process {
                stop_timeout_seconds,
                ..
            } => {
                if let Some(existing) = self.store.get_component(slug, name)? {
                    if let Some(pid) = existing.pid {
                        if process_alive(pid) && existing.port.map(port_open).unwrap_or(false) {
                            self.store.update_component_state(
                                slug,
                                name,
                                ComponentState::Running,
                                Some("UP"),
                            )?;
                            self.record_compat(slug, name, &manifest)?;
                            self.emit(
                                Some(slug),
                                "component.adopted",
                                &format!("{name} adopted pid {pid}"),
                            );
                            return Ok(());
                        }
                        warn!(slug, component = %name, pid, "stale component process; restarting");
                        let _ = terminate_process(pid, *stop_timeout_seconds).await;
                    }
                }

                let spawned = self.spawn_process(record, name, &artifact_dir).await?;
                let runtime = ComponentRuntime {
                    slug: slug.to_string(),
                    component: name.to_string(),
                    enabled: true,
                    version: Some(spawned.version.clone()),
                    artifact_dir: Some(artifact_dir.to_string_lossy().into_owned()),
                    port: Some(spawned.port),
                    pid: Some(spawned.pid),
                    state: ComponentState::Running,
                    health: Some("UP".into()),
                    started_at: Some(now()),
                };
                self.store.upsert_component(&runtime)?;
                self.record_compat(slug, name, &manifest)?;
                self.emit(
                    Some(slug),
                    "component.started",
                    &format!("{name} healthy on 127.0.0.1:{}", spawned.port),
                );
                Ok(())
            }
        }
    }

    fn record_compat(&self, slug: &str, name: &str, manifest: &ArtifactManifest) -> Result<()> {
        if let Some(compatibility) = &manifest.artifact.compatibility {
            self.store.set_compat(
                slug,
                name,
                compatibility.schema_version,
                compatibility.min_schema_version(),
                compatibility.max_schema_version(),
                compatibility.rollback_safe,
            )?;
        } else {
            self.store.clear_compat(slug, name)?;
        }
        Ok(())
    }

    fn check_rollback_compat(
        &self,
        slug: &str,
        name: &str,
        previous: &ArtifactManifest,
    ) -> Result<()> {
        let Some(previous_compat) = &previous.artifact.compatibility else {
            return Err(RollbackBlocked(format!(
                "previous release {} has no compatibility metadata",
                previous.release.version
            ))
            .into());
        };
        let Some(current) = self.store.get_compat(slug, name)? else {
            return Err(RollbackBlocked(
                "current release has no recorded compatibility metadata".into(),
            )
            .into());
        };
        if !current.rollback_safe {
            return Err(RollbackBlocked(format!(
                "current release is marked rollbackSafe=false; database changes may not be reversible"
            ))
            .into());
        }
        let database_schema = current.schema_version;
        let min = previous_compat.min_schema_version();
        let max = previous_compat.max_schema_version();
        if database_schema < min || database_schema > max {
            return Err(RollbackBlocked(format!(
                "database schema {database_schema} is outside release {} supported range {min}..={max}; restore a database backup or deploy a compatible release",
                previous.release.version
            ))
            .into());
        }
        Ok(())
    }

    fn store_static_runtime(
        &self,
        record: &EnvironmentRecord,
        name: &str,
        artifact_dir: &Path,
        manifest: &ArtifactManifest,
    ) -> Result<()> {
        if !artifact_dir.exists() {
            bail!("artifact directory {} is missing", artifact_dir.display());
        }
        let runtime = ComponentRuntime {
            slug: record.slug.clone(),
            component: name.to_string(),
            enabled: true,
            version: Some(manifest.release.version.clone()),
            artifact_dir: Some(artifact_dir.to_string_lossy().into_owned()),
            port: None,
            pid: None,
            state: ComponentState::Serving,
            health: None,
            started_at: Some(now()),
        };
        self.store.upsert_component(&runtime)?;
        self.emit(
            Some(&record.slug),
            "component.serving",
            &format!("{name} serving {}", manifest.release.version),
        );
        Ok(())
    }

    async fn spawn_process(
        &self,
        record: &EnvironmentRecord,
        name: &str,
        artifact_dir: &Path,
    ) -> Result<SpawnedProcess> {
        let manifest = load_manifest(artifact_dir)?;
        ensure_component(&manifest, name)?;
        let RuntimeSpec::Process {
            executable,
            arguments,
            working_directory,
            health_path,
            stop_timeout_seconds,
            ..
        } = &manifest.artifact.runtime
        else {
            bail!("{name} is not a process artifact");
        };

        let slug = record.slug.as_str();
        let (_port_base, port) = self.allocate_component_port(record, name)?;
        let working_dir = if let Some(relative) = working_directory {
            artifact_dir.join(relative)
        } else {
            artifact_dir.to_path_buf()
        };
        if !working_dir.exists() {
            bail!("working directory {} is missing", working_dir.display());
        }
        let executable_path = artifact_dir.join(executable);
        if !executable_path.exists() {
            bail!("executable {} is missing", executable_path.display());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(metadata) = std::fs::metadata(&executable_path) {
                let mode = metadata.permissions().mode();
                if mode & 0o111 == 0 {
                    let mut permissions = metadata.permissions();
                    permissions.set_mode(mode | 0o755);
                    let _ = std::fs::set_permissions(&executable_path, permissions);
                }
            }
        }

        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.log_path(slug, name))
            .with_context(|| format!("open log for {slug}/{name}"))?;

        let expanded = expand_arguments(arguments, port, slug, name);
        let mut command = tokio::process::Command::new(&executable_path);
        command
            .args(&expanded)
            .current_dir(&working_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log.try_clone()?))
            .stderr(Stdio::from(log));

        for (key, value) in component_environment(
            record,
            name,
            port,
            &self.proxy_key,
            &self.public_scheme,
            &self.store,
            &self.secrets,
        ) {
            command.env(key, value);
        }

        #[cfg(unix)]
        {
            command.process_group(0);
        }

        let child = command
            .spawn()
            .with_context(|| format!("spawn {slug}/{name} from {}", executable_path.display()))?;
        let pid = child
            .id()
            .ok_or_else(|| anyhow!("spawned process has no pid"))?;

        self.emit(
            Some(slug),
            "component.starting",
            &format!("{name} starting on 127.0.0.1:{port} pid {pid}"),
        );

        let path = record
            .document
            .component(name)
            .and_then(|component| component.config.get("healthPath"))
            .and_then(|value| value.as_str())
            .map(str::to_string)
            .or_else(|| health_path.clone())
            .unwrap_or_else(|| "/".to_string());
        if let Err(error) = self.wait_health(port, &path).await {
            let _ = terminate_process(pid, *stop_timeout_seconds).await;
            self.emit(
                Some(slug),
                "component.failed",
                &format!("{name} failed health check: {error}"),
            );
            return Err(error);
        }

        Ok(SpawnedProcess {
            pid,
            port,
            version: manifest.release.version,
        })
    }

    pub async fn update_component(
        &self,
        slug: &str,
        name: &str,
        version: Option<String>,
    ) -> Result<ComponentRuntime> {
        let record = self
            .store
            .get_environment(slug)?
            .ok_or_else(|| anyhow!("unknown environment {slug}"))?;
        let component = record
            .document
            .component(name)
            .ok_or_else(|| anyhow!("environment {slug} has no component {name}"))?;
        if !component.enabled {
            bail!("component {name} is disabled in {slug}");
        }
        let policy = self
            .store
            .get_backup_policy(slug)?
            .unwrap_or(BackupPolicyRecord {
                policy: BackupPolicy::default(),
                last_backup_at: None,
                unlocked: false,
            });
        if policy.policy.before_deploy {
            self.backup_environment(slug).await?;
        }
        let (release, source_name) = self.release_client_for(slug, name)?;
        let channel = record.document.channel_for(name);
        let channel_name = channel.as_tag().trim_start_matches("channel:");
        let sequence_key = if source_name == "default" {
            format!("release.sequence.{}.{}", release.repo, channel_name)
        } else {
            format!(
                "release.sequence.{}.{}.{}",
                source_name, release.repo, channel_name
            )
        };
        let minimum_sequence = self
            .store
            .get_setting(&sequence_key)?
            .and_then(|value| value.parse::<u64>().ok());
        let (artifact, sequence) = release
            .resolve_checked(name, channel_name, version.as_deref(), minimum_sequence)
            .await?;
        self.store
            .set_setting(&sequence_key, &sequence.to_string())?;

        let component_dir = self.component_dir(slug, name);
        let releases_dir = component_dir.join("releases");
        std::fs::create_dir_all(&releases_dir)?;
        let label = format!(
            "{}-{}",
            sanitize_label(&artifact.version),
            &artifact.sha256[..artifact.sha256.len().min(8)]
        );
        let target = releases_dir.join(&label);
        if target.exists() {
            std::fs::remove_dir_all(&target)?;
        }
        std::fs::create_dir_all(&target)?;

        let download = component_dir.join(format!(".download-{}", &artifact.sha256[..8]));
        release.download(&artifact, &download).await?;
        let extracted = crate::archive::extract_artifact_tar_gz(&download, &target);
        let _ = std::fs::remove_file(&download);
        extracted?;
        let manifest = load_manifest(&target)?;
        ensure_component(&manifest, name)?;

        let old = self.store.get_component(slug, name)?;
        let old_pid = old.as_ref().and_then(|runtime| runtime.pid);
        let previous = self.prepare_previous(slug, name)?;

        match &manifest.artifact.runtime {
            RuntimeSpec::Static { .. } => {
                if let Some(previous) = &previous {
                    self.store
                        .set_previous(slug, name, &previous.to_string_lossy())?;
                }
                self.switch_current(slug, name, &target)?;
                let artifact_dir = self.artifact_dir(slug, name);
                self.store_static_runtime(&record, name, &artifact_dir, &manifest)?;
                self.record_compat(slug, name, &manifest)?;
            }
            RuntimeSpec::Process { .. } => {
                let spawned = self.spawn_process(&record, name, &target).await?;
                if let Some(previous) = &previous {
                    self.store
                        .set_previous(slug, name, &previous.to_string_lossy())?;
                }
                if let Err(error) = self.switch_current(slug, name, &target) {
                    let _ = terminate_process(spawned.pid, 5).await;
                    return Err(error);
                }
                let artifact_dir = self.artifact_dir(slug, name);
                let runtime = ComponentRuntime {
                    slug: slug.to_string(),
                    component: name.to_string(),
                    enabled: true,
                    version: Some(spawned.version.clone()),
                    artifact_dir: Some(artifact_dir.to_string_lossy().into_owned()),
                    port: Some(spawned.port),
                    pid: Some(spawned.pid),
                    state: ComponentState::Running,
                    health: Some("UP".into()),
                    started_at: Some(now()),
                };
                self.store.upsert_component(&runtime)?;
                self.record_compat(slug, name, &manifest)?;
                if let Some(pid) = old_pid {
                    if pid != spawned.pid {
                        tokio::time::sleep(Duration::from_secs(self.drain_seconds)).await;
                        let _ = terminate_process(pid, 30).await;
                    }
                }
            }
        }

        self.emit(
            Some(slug),
            "component.updated",
            &format!("{name} updated to {}", artifact.version),
        );
        self.store
            .get_component(slug, name)?
            .ok_or_else(|| anyhow!("component {name} missing after update"))
    }

    pub fn set_maintenance(&self, slug: &str, windows: &[MaintenanceWindow]) -> Result<()> {
        if self.store.get_environment(slug)?.is_none() {
            bail!("unknown environment {slug}");
        }
        let mut ids = std::collections::BTreeSet::new();
        for window in windows {
            window.validate().map_err(anyhow::Error::msg)?;
            if !ids.insert(window.id.clone()) {
                bail!("duplicate maintenance id {}", window.id);
            }
        }
        self.store.replace_maintenance(slug, windows)?;
        self.emit(
            Some(slug),
            "maintenance.updated",
            &format!("{} maintenance window(s) configured", windows.len()),
        );
        Ok(())
    }

    pub fn list_maintenance(&self, slug: &str) -> Result<Vec<MaintenanceWindow>> {
        if self.store.get_environment(slug)?.is_none() {
            bail!("unknown environment {slug}");
        }
        self.store.list_maintenance(slug)
    }

    pub fn app_maintenance(&self, slug: &str, app_name: &str) -> Result<AppMaintenance> {
        let app = self
            .store
            .get_app(slug, app_name)?
            .ok_or_else(|| anyhow!("unknown app {app_name}"))?;
        Ok(app
            .settings
            .get("maintenance")
            .and_then(|value| serde_json::from_value(value.clone()).ok())
            .unwrap_or_default())
    }

    pub fn set_app_maintenance(
        &self,
        slug: &str,
        app_name: &str,
        maintenance: AppMaintenance,
    ) -> Result<AppRecord> {
        maintenance.validate().map_err(anyhow::Error::msg)?;
        let mut app = self
            .store
            .get_app(slug, app_name)?
            .ok_or_else(|| anyhow!("unknown app {app_name}"))?;
        if app.kind != "process" && app.kind != "static" {
            bail!("maintenance mode applies to process and static apps");
        }
        let mut settings = app.settings.as_object().cloned().unwrap_or_default();
        settings.insert(
            "maintenance".into(),
            serde_json::to_value(&maintenance).context("encode app maintenance")?,
        );
        app.settings = serde_json::Value::Object(settings);
        app.updated_at = now();
        self.store.update_app(&app)?;
        self.emit(
            Some(slug),
            "maintenance.app",
            &format!(
                "app {app_name} maintenance {}",
                if maintenance.enabled {
                    "enabled"
                } else {
                    "disabled"
                }
            ),
        );
        Ok(app)
    }

    pub fn maintenance_blocks(
        &self,
        slug: &str,
        now: chrono::DateTime<Utc>,
        client_ip: std::net::IpAddr,
    ) -> Result<Option<MaintenanceWindow>> {
        let active: Vec<MaintenanceWindow> = self
            .store
            .list_maintenance(slug)?
            .into_iter()
            .filter(|window| window.is_active(now))
            .collect();
        if active.is_empty() || active.iter().any(|window| window.allows(client_ip)) {
            Ok(None)
        } else {
            Ok(active.into_iter().next())
        }
    }

    pub fn public_status(&self) -> Result<PublicStatus> {
        let now_dt = Utc::now();
        let mut clients = Vec::new();
        for record in self.store.list_environments()? {
            let runtimes = self.store.list_components(&record.slug)?;
            let windows = self.store.list_maintenance(&record.slug)?;
            let active = windows.iter().any(|window| window.is_active(now_dt));
            let mut components = Vec::new();
            let mut degraded = false;
            for name in record.document.components.keys() {
                let enabled = record
                    .document
                    .component(name)
                    .map(|component| component.enabled)
                    .unwrap_or(false);
                if !enabled {
                    continue;
                }
                let runtime = runtimes
                    .iter()
                    .find(|runtime| runtime.component == name.as_str());
                let health = match runtime {
                    Some(runtime) => match runtime.state {
                        ComponentState::Running => "UP".to_string(),
                        ComponentState::Serving => "SERVING".to_string(),
                        ComponentState::Starting => "STARTING".to_string(),
                        ComponentState::Failed | ComponentState::Degraded => {
                            degraded = true;
                            "DOWN".to_string()
                        }
                        _ => "DOWN".to_string(),
                    },
                    None => "DOWN".to_string(),
                };
                components.push(PublicComponent {
                    component: name.to_string(),
                    version: runtime.and_then(|runtime| runtime.version.clone()),
                    health,
                });
            }
            let status = if active {
                "maintenance"
            } else if record.desired_state == DesiredState::Stopped {
                "stopped"
            } else if degraded {
                "degraded"
            } else {
                "operational"
            };
            clients.push(PublicClient {
                client: record.document.client.clone(),
                environment: record.slug.clone(),
                display_name: record.document.display_name.clone(),
                status: status.to_string(),
                components,
                maintenance: windows
                    .into_iter()
                    .filter(|window| window.is_upcoming(now_dt))
                    .map(|window| PublicMaintenance {
                        active: window.is_active(now_dt),
                        starts_at: window.starts_at,
                        ends_at: window.ends_at,
                        message: window.message,
                    })
                    .collect(),
            });
        }
        clients.sort_by(|left, right| {
            left.client
                .cmp(&right.client)
                .then_with(|| left.environment.cmp(&right.environment))
        });
        Ok(PublicStatus {
            generated_at: now(),
            clients,
        })
    }

    fn backup_salt(&self, slug: &str) -> Result<Option<Vec<u8>>> {
        self.store
            .get_setting(&format!("backup.salt.{slug}"))?
            .map(|value| STANDARD.decode(value).map_err(Into::into))
            .transpose()
    }

    pub fn unlock_backup(&self, slug: &str, password: &str) -> Result<()> {
        if password.trim().is_empty() {
            bail!("backup password is required");
        }
        if self.store.get_environment(slug)?.is_none() {
            bail!("unknown environment {slug}");
        }
        let salt = match self.backup_salt(slug)? {
            Some(salt) => salt,
            None => {
                let salt = crate::backup_crypto::new_salt().to_vec();
                self.store
                    .set_setting(&format!("backup.salt.{slug}"), &STANDARD.encode(&salt))?;
                let check = crate::backup_crypto::key_check(password, &salt)?;
                self.store
                    .set_setting(&format!("backup.key_check.{slug}"), &check)?;
                salt
            }
        };
        let check = self
            .store
            .get_setting(&format!("backup.key_check.{slug}"))?
            .ok_or_else(|| anyhow!("backup encryption key check is missing"))?;
        crate::backup_crypto::verify_key_check(password, &salt, &check)?;
        let key = crate::backup_crypto::derive_key(password, &salt)?;
        self.backup_keys
            .lock()
            .unwrap()
            .insert(slug.to_string(), key);
        self.emit(
            Some(slug),
            "backup.unlocked",
            "backup encryption unlocked for this launcher session",
        );
        Ok(())
    }

    pub fn lock_backup(&self, slug: &str) {
        self.backup_keys.lock().unwrap().remove(slug);
        self.emit(
            Some(slug),
            "backup.locked",
            "backup encryption key removed from memory",
        );
    }

    fn backup_key(&self, slug: &str) -> Result<[u8; 32]> {
        self.backup_keys
            .lock()
            .unwrap()
            .get(slug)
            .copied()
            .ok_or_else(|| {
                anyhow!("backup encryption is locked; enter the backup password to unlock it")
            })
    }

    pub fn backup_policy(&self, slug: &str) -> Result<BackupPolicyRecord> {
        if self.store.get_environment(slug)?.is_none() {
            bail!("unknown environment {slug}");
        }
        let mut record = self
            .store
            .get_backup_policy(slug)?
            .unwrap_or(BackupPolicyRecord {
                policy: BackupPolicy::default(),
                last_backup_at: None,
                unlocked: false,
            });
        record.unlocked = self.backup_key(slug).is_ok();
        Ok(record)
    }

    pub fn set_backup_policy(&self, slug: &str, policy: &BackupPolicy) -> Result<()> {
        if self.store.get_environment(slug)?.is_none() {
            bail!("unknown environment {slug}");
        }
        if policy.interval_hours == 0 {
            bail!("intervalHours must be at least 1");
        }
        if policy.retention == 0 {
            bail!("retention must be at least 1");
        }
        if policy.encrypt && self.backup_key(slug).is_err() {
            bail!("unlock backup encryption before enabling encrypted backups");
        }
        if !policy.encrypt {
            self.backup_keys.lock().unwrap().remove(slug);
            self.store.delete_setting(&format!("backup.salt.{slug}"))?;
            self.store
                .delete_setting(&format!("backup.key_check.{slug}"))?;
        }
        self.store.set_backup_policy(slug, policy)?;
        self.emit(
            Some(slug),
            "backup.policy",
            &format!(
                "backup policy enabled={} interval={}h retention={} beforeDeploy={}",
                policy.enabled, policy.interval_hours, policy.retention, policy.before_deploy
            ),
        );
        Ok(())
    }

    fn prune_backups(&self, slug: &str, retention: usize) {
        let Ok(backups) = self.list_backups(slug) else {
            return;
        };
        for backup in backups.into_iter().skip(retention) {
            let path = self.backups_dir(slug).join(&backup.name);
            let _ = std::fs::remove_file(&path);
            let _ = std::fs::remove_file(path.with_file_name(format!("{}.sha256", backup.name)));
        }
    }

    pub async fn run_due_backups(&self, now: chrono::DateTime<Utc>) -> Result<usize> {
        let mut count = 0;
        for record in self.store.list_environments()? {
            let Some(stored) = self.store.get_backup_policy(&record.slug)? else {
                continue;
            };
            if !stored.policy.enabled {
                continue;
            }
            let due = match stored.last_backup_at.as_deref() {
                None => true,
                Some(value) => chrono::DateTime::parse_from_rfc3339(value)
                    .map(|last| {
                        last.with_timezone(&Utc)
                            + chrono::Duration::hours(stored.policy.interval_hours as i64)
                            <= now
                    })
                    .unwrap_or(true),
            };
            if due {
                self.backup_environment(&record.slug).await?;
                count += 1;
            }
        }
        Ok(count)
    }

    pub async fn backup_monitor(self: Arc<Self>, interval: Duration) {
        loop {
            tokio::time::sleep(interval).await;
            if let Err(error) = self.run_due_backups(Utc::now()).await {
                warn!(%error, "periodic backup iteration failed");
            }
            if let Err(error) = self.run_due_app_backups(Utc::now()).await {
                warn!(%error, "periodic app backup iteration failed");
            }
        }
    }

    pub async fn run_due_app_backups(&self, now: chrono::DateTime<Utc>) -> Result<usize> {
        let mut count = 0;
        for environment in self.store.list_environments()? {
            for app in self.store.list_apps(&environment.slug)? {
                if app.kind != "database" {
                    continue;
                }
                let backup = app.settings.get("backup").cloned().unwrap_or_default();
                let enabled = backup
                    .get("enabled")
                    .and_then(|value| value.as_bool())
                    .unwrap_or(false);
                if !enabled {
                    continue;
                }
                let interval = backup
                    .get("intervalHours")
                    .and_then(|value| value.as_u64())
                    .unwrap_or(24)
                    .max(1);
                let key = format!("app.backup.last.{}.{}", environment.slug, app.name);
                let due = match self.store.get_setting(&key)? {
                    None => true,
                    Some(value) => chrono::DateTime::parse_from_rfc3339(&value)
                        .map(|last| {
                            last.with_timezone(&Utc) + chrono::Duration::hours(interval as i64)
                                <= now
                        })
                        .unwrap_or(true),
                };
                if !due {
                    continue;
                }
                if backup
                    .get("encrypt")
                    .and_then(|value| value.as_bool())
                    .unwrap_or(false)
                {
                    warn!(app = %app.name, "scheduled encrypted app backup skipped; unlock it manually");
                    continue;
                }
                match self.backup_app(&environment.slug, &app.name, None).await {
                    Ok(_) => {
                        self.store
                            .set_setting(&key, &now.to_rfc3339_opts(SecondsFormat::Millis, true))?;
                        let retention = backup
                            .get("retention")
                            .and_then(|value| value.as_u64())
                            .unwrap_or(7)
                            .max(1) as usize;
                        self.prune_app_backups(&environment.slug, &app.name, retention);
                        count += 1;
                    }
                    Err(error) => warn!(app = %app.name, %error, "scheduled app backup failed"),
                }
            }
        }
        Ok(count)
    }

    fn prune_app_backups(&self, slug: &str, app: &str, retention: usize) {
        let Ok(backups) = self.list_app_backups(slug, app) else {
            return;
        };
        for backup in backups.into_iter().skip(retention) {
            let path = self.app_backups_dir(slug, app).join(&backup.name);
            let _ = std::fs::remove_file(&path);
            let _ = std::fs::remove_file(path.with_file_name(format!("{}.sha256", backup.name)));
        }
    }

    pub fn backups_dir(&self, slug: &str) -> PathBuf {
        self.artifacts_dir.join(".backups").join(slug)
    }

    pub fn app_backups_dir(&self, slug: &str, app: &str) -> PathBuf {
        self.backups_dir(slug).join("apps").join(app)
    }

    pub fn app_password(&self, app: &AppRecord) -> Option<String> {
        let reference = app
            .settings
            .get("passwordRef")
            .and_then(|value| value.as_str())
            .unwrap_or(&app.name);
        if let Ok(Some(encrypted)) = self.store.get_secret(&app.environment_slug, reference) {
            if let Ok(value) = self.secrets.decrypt(&encrypted) {
                return Some(value);
            }
        }
        std::env::var(format!(
            "NEOSCO_SECRET_{}",
            reference.to_uppercase().replace('-', "_")
        ))
        .ok()
    }

    pub fn list_app_backups(&self, slug: &str, app_name: &str) -> Result<Vec<BackupInfo>> {
        let directory = self.app_backups_dir(slug, app_name);
        if !directory.exists() {
            return Ok(Vec::new());
        }
        let mut backups = Vec::new();
        for entry in std::fs::read_dir(directory)? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let file_name = entry.file_name();
            if file_name.to_string_lossy().ends_with(".sha256") {
                continue;
            }
            let metadata = entry.metadata()?;
            backups.push(BackupInfo {
                name: entry.file_name().to_string_lossy().into_owned(),
                size: metadata.len(),
                created_at: metadata
                    .modified()
                    .ok()
                    .map(|time| {
                        chrono::DateTime::<Utc>::from(time)
                            .to_rfc3339_opts(SecondsFormat::Millis, true)
                    })
                    .unwrap_or_default(),
            });
        }
        backups.sort_by(|left, right| right.name.cmp(&left.name));
        Ok(backups)
    }

    pub async fn backup_app(
        &self,
        slug: &str,
        app_name: &str,
        password: Option<&str>,
    ) -> Result<BackupInfo> {
        let app = self
            .store
            .get_app(slug, app_name)?
            .ok_or_else(|| anyhow!("unknown app {app_name}"))?;
        if app.kind != "database" {
            bail!("app {app_name} is not a database app");
        }
        let backup_settings = app.settings.get("backup").cloned().unwrap_or_default();
        let encrypt = backup_settings
            .get("encrypt")
            .and_then(|value| value.as_bool())
            .unwrap_or(false);
        if encrypt && password.filter(|value| !value.trim().is_empty()).is_none() {
            bail!("this database backup is encrypted; enter its password");
        }
        let database = crate::db_apps::database(&app)?;
        let stopped = self.stop_running_components(slug).await?;
        let directory = self.app_backups_dir(slug, app_name);
        std::fs::create_dir_all(&directory)?;
        let stamp = Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
        let base_name = crate::backup::backup_file_name(&database.url, app_name, &stamp);
        let name = if encrypt {
            format!("{base_name}.enc")
        } else {
            base_name
        };
        let destination = directory.join(&name);
        let temporary = directory.join(format!(".{name}.tmp-{}", uuid::Uuid::new_v4()));
        let db_password = self.app_password(&app);
        let result = crate::backup::backup(
            &database,
            db_password.as_deref(),
            &temporary,
            &self.artifacts_dir,
        );

        for name in stopped {
            if self
                .store
                .get_environment(slug)?
                .and_then(|record| record.document.component(&name).cloned())
                .map(|component| component.enabled)
                .unwrap_or(false)
            {
                let _ = self.start_component_by_name(slug, &name).await;
            }
        }

        if let Err(error) = result {
            let _ = std::fs::remove_file(&temporary);
            return Err(error);
        }
        if encrypt {
            let password = password.unwrap();
            let salt = crate::backup_crypto::new_salt();
            if let Err(error) =
                crate::backup_crypto::encrypt_file(password, &salt, &temporary, &destination)
            {
                let _ = std::fs::remove_file(&temporary);
                return Err(error);
            }
            let _ = std::fs::remove_file(&temporary);
        } else {
            std::fs::rename(&temporary, &destination)?;
        }
        let digest = crate::backup::sha256_file(&destination)?;
        let sidecar = destination.with_file_name(format!("{name}.sha256"));
        std::fs::write(&sidecar, format!("{digest}  {name}\n"))?;
        let size = std::fs::metadata(&destination)?.len();
        let retention = backup_settings
            .get("retention")
            .and_then(|value| value.as_u64())
            .unwrap_or(7)
            .max(1) as usize;
        self.prune_app_backups(slug, app_name, retention);
        let _ = self
            .store
            .set_setting(&format!("app.backup.last.{slug}.{app_name}"), &now());
        self.emit(
            Some(slug),
            "database.backup",
            &format!("database app {app_name} backup {name} ({size} bytes)"),
        );
        Ok(BackupInfo {
            name,
            size,
            created_at: now(),
        })
    }

    pub async fn restore_app(
        &self,
        slug: &str,
        app_name: &str,
        name: &str,
        password: Option<&str>,
    ) -> Result<()> {
        if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains("..") {
            bail!("invalid backup name");
        }
        let app = self
            .store
            .get_app(slug, app_name)?
            .ok_or_else(|| anyhow!("unknown app {app_name}"))?;
        if app.kind != "database" {
            bail!("app {app_name} is not a database app");
        }
        let source = self.app_backups_dir(slug, app_name).join(name);
        if !source.is_file() {
            bail!("backup {name} does not exist");
        }
        let sidecar = source.with_file_name(format!("{name}.sha256"));
        if sidecar.is_file() {
            let contents = std::fs::read_to_string(&sidecar)?;
            let expected = contents.split_whitespace().next().unwrap_or_default();
            let actual = crate::backup::sha256_file(&source)?;
            if !actual.eq_ignore_ascii_case(expected) {
                bail!("backup {name} failed its SHA-256 integrity check");
            }
        }
        let encrypted = crate::backup_crypto::is_encrypted(&source)?;
        let (restore_source, temporary) = if encrypted {
            let password = password
                .filter(|value| !value.trim().is_empty())
                .ok_or_else(|| {
                    anyhow!("this backup is encrypted; enter its password to restore")
                })?;
            let temporary =
                source.with_file_name(format!(".{name}.restore-{}", uuid::Uuid::new_v4()));
            crate::backup_crypto::decrypt_file(password, &source, &temporary)
                .map_err(|error| anyhow!("cannot decrypt backup {name}: {error}"))?;
            (temporary.clone(), Some(temporary))
        } else {
            (source.clone(), None)
        };
        let database = crate::db_apps::database(&app)?;
        let stopped = self.stop_running_components(slug).await?;
        let db_password = self.app_password(&app);
        let result = crate::backup::restore(
            &database,
            db_password.as_deref(),
            &restore_source,
            &self.artifacts_dir,
        );
        for name in stopped {
            if self
                .store
                .get_environment(slug)?
                .and_then(|record| record.document.component(&name).cloned())
                .map(|component| component.enabled)
                .unwrap_or(false)
            {
                let _ = self.start_component_by_name(slug, &name).await;
            }
        }
        if let Some(temporary) = temporary {
            let _ = std::fs::remove_file(temporary);
        }
        result?;
        self.emit(
            Some(slug),
            "database.restore",
            &format!("database app {app_name} restored from {name}"),
        );
        Ok(())
    }

    async fn start_component_by_name(&self, slug: &str, name: &str) -> Result<()> {
        let record = self
            .store
            .get_environment(slug)?
            .ok_or_else(|| anyhow!("unknown environment {slug}"))?;
        self.start_component(&record, name).await
    }

    pub async fn backup_environment(&self, slug: &str) -> Result<BackupInfo> {
        let record = self
            .store
            .get_environment(slug)?
            .ok_or_else(|| anyhow!("unknown environment {slug}"))?;
        let policy = self.backup_policy(slug)?.policy;
        if policy.encrypt {
            self.backup_key(slug)?;
        }
        let stopped = self.stop_running_components(slug).await?;
        let base_dir = stopped
            .first()
            .map(|name| self.artifact_dir(slug, name))
            .unwrap_or_else(|| self.artifacts_dir.clone());

        let stamp = Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
        let base_name =
            crate::backup::backup_file_name(&record.document.database.url, slug, &stamp);
        let name = if policy.encrypt {
            format!("{base_name}.enc")
        } else {
            base_name
        };
        let directory = self.backups_dir(slug);
        std::fs::create_dir_all(&directory)?;
        let destination = directory.join(&name);
        let temporary = directory.join(format!(".{name}.tmp-{}", uuid::Uuid::new_v4()));
        let db_password = self.database_password(&record);
        let result = crate::backup::backup(
            &record.document.database,
            db_password.as_deref(),
            &temporary,
            &base_dir,
        );

        for stopped_name in stopped {
            if record
                .document
                .component(&stopped_name)
                .map(|component| component.enabled)
                .unwrap_or(false)
            {
                if let Err(error) = self.start_component(&record, &stopped_name).await {
                    warn!(slug, component = %stopped_name, %error, "component restart after backup failed");
                }
            }
        }

        if let Err(error) = result {
            let _ = std::fs::remove_file(&temporary);
            return Err(error);
        }

        if policy.encrypt {
            let key = self.backup_key(slug)?;
            let salt = self
                .backup_salt(slug)?
                .ok_or_else(|| anyhow!("backup encryption salt is missing"))?;
            if let Err(error) =
                crate::backup_crypto::encrypt_file_with_key(&key, &salt, &temporary, &destination)
            {
                let _ = std::fs::remove_file(&temporary);
                return Err(error);
            }
            let _ = std::fs::remove_file(&temporary);
        } else {
            std::fs::rename(&temporary, &destination)?;
        }

        let digest = crate::backup::sha256_file(&destination)?;
        let sidecar = destination.with_file_name(format!("{name}.sha256"));
        std::fs::write(&sidecar, format!("{digest}  {name}\n"))?;
        let size = std::fs::metadata(&destination)?.len();
        self.prune_backups(slug, policy.retention);
        if let Err(error) = self.store.set_last_backup(slug, &now()) {
            warn!(slug, %error, "failed to record last backup time");
        }
        self.emit(
            Some(slug),
            "database.backup",
            &format!(
                "database backup {name} ({size} bytes, encrypted={})",
                policy.encrypt
            ),
        );
        Ok(BackupInfo {
            name,
            size,
            created_at: now(),
        })
    }

    pub fn list_backups(&self, slug: &str) -> Result<Vec<BackupInfo>> {
        if self.store.get_environment(slug)?.is_none() {
            bail!("unknown environment {slug}");
        }
        let directory = self.backups_dir(slug);
        if !directory.exists() {
            return Ok(Vec::new());
        }
        let mut backups = Vec::new();
        for entry in std::fs::read_dir(directory)? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let file_name = entry.file_name();
            if file_name.to_string_lossy().ends_with(".sha256") {
                continue;
            }
            let metadata = entry.metadata()?;
            backups.push(BackupInfo {
                name: entry.file_name().to_string_lossy().into_owned(),
                size: metadata.len(),
                created_at: metadata
                    .modified()
                    .ok()
                    .map(|time| {
                        chrono::DateTime::<Utc>::from(time)
                            .to_rfc3339_opts(SecondsFormat::Millis, true)
                    })
                    .unwrap_or_default(),
            });
        }
        backups.sort_by(|left, right| right.name.cmp(&left.name));
        Ok(backups)
    }

    pub async fn restore_environment(
        &self,
        slug: &str,
        name: &str,
        password: Option<&str>,
    ) -> Result<()> {
        if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains("..") {
            bail!("invalid backup name");
        }
        let record = self
            .store
            .get_environment(slug)?
            .ok_or_else(|| anyhow!("unknown environment {slug}"))?;
        let source = self.backups_dir(slug).join(name);
        if !source.is_file() {
            bail!("backup {name} does not exist");
        }
        let sidecar = source.with_file_name(format!("{name}.sha256"));
        if sidecar.is_file() {
            let contents = std::fs::read_to_string(&sidecar)?;
            let expected = contents.split_whitespace().next().unwrap_or_default();
            let actual = crate::backup::sha256_file(&source)?;
            if !actual.eq_ignore_ascii_case(expected) {
                bail!("backup {name} failed its SHA-256 integrity check");
            }
        } else {
            tracing::warn!(%name, "backup has no SHA-256 sidecar; restoring legacy backup");
        }

        let encrypted = crate::backup_crypto::is_encrypted(&source)?;
        let (restore_source, temporary) = if encrypted {
            let password = password
                .filter(|value| !value.trim().is_empty())
                .ok_or_else(|| {
                    anyhow!("this backup is encrypted; enter its password to restore")
                })?;
            let temporary =
                source.with_file_name(format!(".{name}.restore-{}", uuid::Uuid::new_v4()));
            crate::backup_crypto::decrypt_file(password, &source, &temporary)
                .map_err(|error| anyhow!("cannot decrypt backup {name}: {error}"))?;
            (temporary.clone(), Some(temporary))
        } else {
            (source.clone(), None)
        };

        let stopped = self.stop_running_components(slug).await?;
        let base_dir = stopped
            .first()
            .map(|name| self.artifact_dir(slug, name))
            .unwrap_or_else(|| self.artifacts_dir.clone());

        let db_password = self.database_password(&record);
        let result = crate::backup::restore(
            &record.document.database,
            db_password.as_deref(),
            &restore_source,
            &base_dir,
        );

        for stopped_name in stopped {
            if record
                .document
                .component(&stopped_name)
                .map(|component| component.enabled)
                .unwrap_or(false)
            {
                if let Err(error) = self.start_component(&record, &stopped_name).await {
                    warn!(slug, component = %stopped_name, %error, "component restart after restore failed");
                }
            }
        }
        if let Some(temporary) = temporary {
            let _ = std::fs::remove_file(temporary);
        }

        result?;
        self.emit(
            Some(slug),
            "database.restore",
            &format!("database restored from {name}"),
        );
        Ok(())
    }

    pub async fn remove_component(&self, slug: &str, name: &str) -> Result<()> {
        if self.store.get_component(slug, name)?.is_some() {
            self.stop_component(slug, name).await?;
        }
        let mut record = self
            .store
            .get_environment(slug)?
            .ok_or_else(|| anyhow!("unknown environment {slug}"))?;
        record.document.components.remove(name);
        self.store.replace_environment(&record.document)?;
        self.store.delete_component(slug, name)?;
        self.emit(
            Some(slug),
            "component.removed",
            &format!("app {name} removed"),
        );
        Ok(())
    }

    async fn stop_running_components(&self, slug: &str) -> Result<Vec<String>> {
        let mut stopped = Vec::new();
        for runtime in self.store.list_components(slug)? {
            if runtime.pid.map(process_alive).unwrap_or(false) {
                self.stop_component(slug, &runtime.component).await?;
                stopped.push(runtime.component);
            }
        }
        Ok(stopped)
    }

    fn database_password(&self, record: &EnvironmentRecord) -> Option<String> {
        if let Ok(Some(encrypted)) = self
            .store
            .get_secret(&record.slug, &record.document.database.password_ref)
        {
            if let Ok(value) = self.secrets.decrypt(&encrypted) {
                return Some(value);
            }
        }
        std::env::var(format!(
            "NEOSCO_SECRET_{}",
            record
                .document
                .database
                .password_ref
                .to_uppercase()
                .replace('-', "_")
        ))
        .ok()
    }

    pub async fn rollback_component(&self, slug: &str, name: &str) -> Result<ComponentRuntime> {
        let record = self
            .store
            .get_environment(slug)?
            .ok_or_else(|| anyhow!("unknown environment {slug}"))?;
        let previous = self
            .store
            .get_previous(slug, name)?
            .ok_or_else(|| anyhow!("no previous release for {slug}/{name}"))?;
        let previous = PathBuf::from(previous);
        if !previous.exists() {
            bail!("previous artifact {} is missing", previous.display());
        }
        let manifest = load_manifest(&previous)?;
        ensure_component(&manifest, name)?;
        if matches!(manifest.artifact.runtime, RuntimeSpec::Process { .. }) {
            self.check_rollback_compat(slug, name, &manifest)?;
        }
        let current = self.current_target(slug, name).ok();
        let old = self.store.get_component(slug, name)?;

        match &manifest.artifact.runtime {
            RuntimeSpec::Static { .. } => {
                if let Some(current) = &current {
                    self.store
                        .set_previous(slug, name, &current.to_string_lossy())?;
                }
                self.switch_current(slug, name, &previous)?;
                let artifact_dir = self.artifact_dir(slug, name);
                self.store_static_runtime(&record, name, &artifact_dir, &manifest)?;
            }
            RuntimeSpec::Process { .. } => {
                if let Some(runtime) = &old {
                    if let Some(pid) = runtime.pid {
                        let _ = terminate_process(pid, 20).await;
                    }
                }
                if let Some(current) = &current {
                    self.store
                        .set_previous(slug, name, &current.to_string_lossy())?;
                }
                self.switch_current(slug, name, &previous)?;
                self.start_component(&record, name).await?;
            }
        }

        self.emit(
            Some(slug),
            "component.rolled_back",
            &format!("{name} rolled back to {}", manifest.release.version),
        );
        self.store
            .get_component(slug, name)?
            .ok_or_else(|| anyhow!("component {name} missing after rollback"))
    }

    async fn stop_component(&self, slug: &str, name: &str) -> Result<()> {
        let Some(runtime) = self.store.get_component(slug, name)? else {
            return Ok(());
        };
        if let Some(pid) = runtime.pid {
            terminate_process(pid, 20).await?;
            self.emit(
                Some(slug),
                "component.stopped",
                &format!("{name} pid {pid} stopped"),
            );
        }
        let stopped = ComponentRuntime {
            pid: None,
            port: None,
            state: ComponentState::Stopped,
            health: None,
            ..runtime
        };
        self.store.upsert_component(&stopped)?;
        Ok(())
    }

    async fn wait_health(&self, port: u16, path: &str) -> Result<()> {
        let path = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        };
        let url = format!("http://127.0.0.1:{port}{path}");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        loop {
            if tokio::time::Instant::now() > deadline {
                bail!("health check timed out for {url}");
            }
            match self.client.get(&url).send().await {
                Ok(response)
                    if response.status().is_success() || response.status().is_redirection() =>
                {
                    return Ok(());
                }
                Ok(response) => {
                    tracing::debug!(status = %response.status(), %url, "health probe not ready");
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
                Err(error) => {
                    tracing::debug!(%error, %url, "health probe failed");
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
        }
    }

    pub fn status(&self, slug: &str) -> Result<EnvironmentStatus> {
        let record = self
            .store
            .get_environment(slug)?
            .ok_or_else(|| anyhow!("unknown environment {slug}"))?;
        let runtimes = self.store.list_components(slug)?;
        let mut components = Vec::new();
        for name in record.document.components.keys() {
            let enabled = record
                .document
                .component(name)
                .map(|component| component.enabled)
                .unwrap_or(false);
            if !enabled {
                continue;
            }
            let runtime = runtimes
                .iter()
                .find(|runtime| runtime.component == name.as_str());
            components.push(ComponentStatus {
                component: name.to_string(),
                state: runtime
                    .map(|runtime| runtime.state)
                    .unwrap_or(ComponentState::Stopped),
                version: runtime.and_then(|runtime| runtime.version.clone()),
                port: runtime.and_then(|runtime| runtime.port),
                pid: runtime.and_then(|runtime| runtime.pid),
                health: runtime.and_then(|runtime| runtime.health.clone()),
            });
        }
        Ok(EnvironmentStatus {
            environment: slug.to_string(),
            desired_state: record.desired_state,
            components,
        })
    }

    pub fn tail_logs(&self, slug: &str, component: &str, lines: usize) -> Result<String> {
        let path = self.log_path(slug, component);
        if !path.exists() {
            return Ok(String::new());
        }
        let content = std::fs::read_to_string(path)?;
        let collected: Vec<&str> = content.lines().collect();
        let start = collected.len().saturating_sub(lines);
        Ok(collected[start..].join("\n"))
    }

    pub fn runtime_for(&self, slug: &str, component: &str) -> Result<Option<ComponentRuntime>> {
        self.store.get_component(slug, component)
    }

    pub fn artifact_path_exists(&self, slug: &str, component: &str) -> bool {
        self.artifact_dir(slug, component).exists()
    }
}

struct SpawnedProcess {
    pid: u32,
    port: u16,
    version: String,
}

fn ensure_component(manifest: &ArtifactManifest, name: &str) -> Result<()> {
    if manifest.artifact.component.as_str() != name {
        bail!(
            "manifest component {} does not match environment component {name}",
            manifest.artifact.component.as_str()
        );
    }
    Ok(())
}

fn sanitize_label(value: &str) -> String {
    value
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_') {
                character
            } else {
                '-'
            }
        })
        .collect()
}

#[cfg(not(unix))]
fn copy_dir(source: &Path, destination: &Path) -> Result<()> {
    std::fs::create_dir_all(destination)?;
    for entry in std::fs::read_dir(source)? {
        let entry = entry?;
        let target = destination.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir(&entry.path(), &target)?;
        } else {
            std::fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

fn now() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn load_manifest(dir: &Path) -> Result<ArtifactManifest> {
    let path = dir.join("manifest.json");
    let text = std::fs::read_to_string(&path)
        .with_context(|| format!("read artifact manifest {}", path.display()))?;
    let manifest: ArtifactManifest =
        serde_json::from_str(&text).with_context(|| format!("parse {}", path.display()))?;
    if manifest.manifest_version != "1" {
        bail!(
            "unsupported manifest version {} in {}",
            manifest.manifest_version,
            path.display()
        );
    }
    Ok(manifest)
}

fn expand_arguments(args: &[String], port: u16, slug: &str, component: &str) -> Vec<String> {
    args.iter()
        .map(|arg| {
            arg.replace("${PORT}", &port.to_string())
                .replace("${SLUG}", slug)
                .replace("${COMPONENT}", component)
        })
        .collect()
}

fn component_environment(
    record: &EnvironmentRecord,
    name: &str,
    port: u16,
    proxy_key: &str,
    public_scheme: &str,
    store: &Store,
    secrets: &SecretBox,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    env.insert("NEOSCO_PORT".into(), port.to_string());
    env.insert("NEOSCO_COMPONENT".into(), name.to_string());
    env.insert("NEOSCO_ENV_SLUG".into(), record.slug.clone());
    env.insert("NEOSCO_ENVIRONMENT".into(), record.slug.clone());
    env.insert("NEOSCO_INSTALLATION_CODE".into(), record.slug.clone());
    env.insert("NEOSCO_ENV_CLIENT".into(), record.document.client.clone());
    env.insert(
        "NEOSCO_ENV_CHANNEL".into(),
        record.document.channel.as_tag().into(),
    );
    env.insert("NEOSCO_PROXY_KEY".into(), proxy_key.to_string());
    env.insert("NEOSCO_PUBLIC_SCHEME".into(), public_scheme.to_string());
    env.insert("NEOSCO_DB_URL".into(), record.document.database.url.clone());
    env.insert(
        "NEOSCO_DB_USER".into(),
        record.document.database.username.clone(),
    );

    if let Ok(Some(encrypted)) =
        store.get_secret(&record.slug, &record.document.database.password_ref)
    {
        if let Ok(secret) = secrets.decrypt(&encrypted) {
            env.insert("NEOSCO_DB_PASSWORD".into(), secret);
        }
    } else if let Ok(secret) = std::env::var(format!(
        "NEOSCO_SECRET_{}",
        record
            .document
            .database
            .password_ref
            .to_uppercase()
            .replace('-', "_")
    )) {
        env.insert("NEOSCO_DB_PASSWORD".into(), secret);
    }

    if let Some(component) = record.document.component(name) {
        for (key, value) in &component.config {
            let env_key = format!("NEOSCO_{}", key.to_uppercase().replace('.', "_"));
            let value = match value {
                serde_json::Value::String(value) => value.clone(),
                serde_json::Value::Null => continue,
                other => other.to_string(),
            };
            env.insert(env_key, value);
        }
        if let Some(channel) = component.channel {
            env.insert("NEOSCO_COMPONENT_CHANNEL".into(), channel.as_tag().into());
        }
    }
    env
}

fn restart_backoff(attempt: u32) -> Duration {
    let exponent = attempt.saturating_sub(1).min(6);
    let seconds = 5u64.saturating_mul(1u64 << exponent).min(300);
    Duration::from_secs(seconds)
}

fn listener_accepts(listen: &str) -> bool {
    use std::net::{SocketAddr, TcpStream};
    let Ok(mut address) = listen.parse::<SocketAddr>() else {
        return false;
    };
    if address.ip().is_unspecified() {
        address.set_ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    }
    TcpStream::connect_timeout(&address, Duration::from_millis(300)).is_ok()
}

fn port_open(port: u16) -> bool {
    use std::net::{SocketAddr, TcpStream};
    let address: SocketAddr = ([127, 0, 0, 1], port).into();
    TcpStream::connect_timeout(&address, Duration::from_millis(300)).is_ok()
}

#[cfg(unix)]
fn process_alive(pid: u32) -> bool {
    unsafe { libc::kill(pid as i32, 0) == 0 }
}

#[cfg(not(unix))]
fn process_alive(pid: u32) -> bool {
    use std::process::Command;
    Command::new("tasklist")
        .args(["/FI", &format!("PID eq {pid}"), "/NH"])
        .output()
        .map(|output| {
            let text = String::from_utf8_lossy(&output.stdout);
            text.contains(&pid.to_string())
        })
        .unwrap_or(false)
}

#[cfg(unix)]
async fn terminate_process(pid: u32, timeout_seconds: u64) -> Result<()> {
    unsafe {
        if libc::kill(-(pid as i32), libc::SIGTERM) != 0 {
            libc::kill(pid as i32, libc::SIGTERM);
        }
    }

    let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_seconds);
    while tokio::time::Instant::now() < deadline {
        if !process_alive(pid) {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    unsafe {
        if libc::kill(-(pid as i32), libc::SIGKILL) != 0 {
            libc::kill(pid as i32, libc::SIGKILL);
        }
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    Ok(())
}

#[cfg(not(unix))]
async fn terminate_process(pid: u32, _timeout_seconds: u64) -> Result<()> {
    let status = tokio::process::Command::new("taskkill")
        .args(["/PID", &pid.to_string(), "/T", "/F"])
        .status()
        .await?;
    if !status.success() {
        warn!(pid, "taskkill failed");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::EnvironmentDocument;

    fn manifest_with_compat(max_schema: u32) -> ArtifactManifest {
        serde_json::from_value(serde_json::json!({
            "manifestVersion": "1",
            "release": {
                "version": "1.0.0",
                "commit": "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0",
                "createdAt": "2026-11-30T09:00:00Z"
            },
            "artifact": {
                "id": "app-1.0.0",
                "component": "app",
                "tags": ["component:app", "channel:stable"],
                "platform": { "os": "any", "arch": "any" },
                "payload": {
                    "filename": "app.tar.gz",
                    "sha256": "a".repeat(64),
                    "size": 1,
                },
                "runtime": {
                    "type": "process",
                    "executable": "bin/run.sh",
                    "healthPath": "/"
                },
                "compatibility": {
                    "schemaVersion": 3,
                    "minSchemaVersion": 2,
                    "maxSchemaVersion": max_schema,
                    "rollbackSafe": true
                }
            }
        }))
        .unwrap()
    }

    #[test]
    fn compatibility_blocks_newer_schema_and_unsafe_current() {
        let directory = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open_in_memory().unwrap());
        let supervisor = Supervisor::new(
            store.clone(),
            directory.path().join("artifacts"),
            directory.path().join("logs"),
            "key".into(),
            "http".into(),
        )
        .unwrap();
        store
            .insert_environment(
                &EnvironmentDocument {
                    schema_version: "1".into(),
                    slug: "site-prod".into(),
                    display_name: None,
                    client: "site".into(),
                    channel: crate::domain::Channel::Stable,
                    require_tags: vec![],
                    database: crate::domain::Database {
                        mode: crate::domain::DatabaseMode::External,
                        url: "jdbc:postgresql://db:5432/site".into(),
                        username: "site".into(),
                        password_ref: "site-db".into(),
                    },
                    components: BTreeMap::new(),
                },
                DesiredState::Stopped,
            )
            .unwrap();

        store.set_compat("site-prod", "app", 5, 4, 5, true).unwrap();
        let error = supervisor
            .check_rollback_compat("site-prod", "app", &manifest_with_compat(4))
            .unwrap_err();
        assert!(error
            .to_string()
            .contains("outside release 1.0.0 supported range 2..=4"));

        store.set_compat("site-prod", "app", 4, 3, 5, true).unwrap();
        supervisor
            .check_rollback_compat("site-prod", "app", &manifest_with_compat(5))
            .unwrap();

        store
            .set_compat("site-prod", "app", 4, 3, 5, false)
            .unwrap();
        let error = supervisor
            .check_rollback_compat("site-prod", "app", &manifest_with_compat(5))
            .unwrap_err();
        assert!(error.to_string().contains("rollbackSafe=false"));
    }

    #[test]
    fn expands_placeholders() {
        let args = vec!["--port".into(), "${PORT}".into(), "--slug=${SLUG}".into()];
        assert_eq!(
            expand_arguments(&args, 41001, "site-prod", "app"),
            vec!["--port", "41001", "--slug=site-prod"]
        );
    }
}
