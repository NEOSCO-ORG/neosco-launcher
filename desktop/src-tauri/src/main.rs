#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use neosco_launcher_desktop::discovery::Discovery;
use neosco_launcher_desktop::downloads::{
    available_download_path, navigation_is_external, new_window_is_external,
    suggested_name_from_url, DownloadRecord,
};
use neosco_launcher_desktop::lifecycle::{
    apply_desktop_update, check_desktop_update, control_service, enter_console, failed_state,
    inspect_engine, inspect_service, install_service_with_recovery, open_in_browser,
    prepare_engine, preview_admin_recovery, quit_engine, recover_admin_access,
    AdminRecoveryPreview, AdminRecoveryResult, DesktopPhase, DesktopUpdateCheck,
    DesktopUpdateImpact, DesktopUpdateOutcome, EnginePaths, EngineProcess, Host, Prepared,
    QuitChoice, ServiceAction,
};
use neosco_launcher_desktop::system_host::{
    default_data_dir, ensure_paths, preferred_public_port, write_desktop_log, SystemHost,
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem, Submenu};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::webview::{DownloadEvent, NewWindowResponse};
use tauri::{
    AppHandle, Manager, RunEvent, Runtime, State, Webview, WebviewUrl, WebviewWindowBuilder,
    WindowEvent,
};
use url::Url;

type Shared = Arc<Controller>;

const PENDING_DOWNLOAD_TTL_SECS: u64 = 30 * 60;
const MAX_PENDING_DOWNLOADS: usize = 64;

struct PendingDownload {
    url: String,
    path: PathBuf,
    suggested: String,
    started_at: u64,
}

struct Inner {
    paths: Option<EnginePaths>,
    host: SystemHost,
    state: Option<Prepared>,
    discovery: Option<Discovery>,
    process: Option<Box<dyn EngineProcess>>,
    downloads_dir: Option<PathBuf>,
    last_download: Option<DownloadRecord>,
    pending_downloads: Vec<PendingDownload>,
    busy: bool,
    action_error: Option<String>,
    theme: String,
    last_update_check: Option<DesktopUpdateCheck>,
}

struct Controller {
    inner: Mutex<Inner>,
    tray_available: AtomicBool,
    allow_exit: AtomicBool,
    folder_picker_open: AtomicBool,
}

struct BusyGuard<'a> {
    controller: &'a Controller,
    armed: bool,
}

impl<'a> BusyGuard<'a> {
    fn new(controller: &'a Controller) -> Self {
        Self {
            controller,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for BusyGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            if let Ok(mut inner) = self.controller.inner.lock() {
                inner.busy = false;
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ServiceRequest {
    action: ServiceAction,
    engine_pid: Option<u32>,
    expected_version: String,
    running_version: Option<String>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct DesktopView {
    #[serde(flatten)]
    engine: Prepared,
    tray_available: bool,
    downloads_dir: Option<String>,
    last_download: Option<DownloadRecord>,
    busy: bool,
    service_install_allowed: bool,
    action_error: Option<String>,
    desktop_version: String,
    theme: String,
    desktop_update: Option<DesktopUpdateCheck>,
    desktop_update_supported: bool,
    desktop_update_impact: DesktopUpdateImpact,
}

fn normalize_theme(value: &str) -> &'static str {
    match value.trim() {
        "light" => "light",
        "dark" => "dark",
        _ => "system",
    }
}

fn theme_file_path(paths: Option<&EnginePaths>) -> PathBuf {
    let data_dir = paths
        .map(|p| p.data_dir.clone())
        .unwrap_or_else(|| fallback_paths().data_dir);
    data_dir.join("desktop-theme")
}

fn load_persisted_theme(paths: Option<&EnginePaths>) -> String {
    let path = theme_file_path(paths);
    std::fs::read_to_string(path)
        .ok()
        .map(|value| normalize_theme(&value).to_string())
        .unwrap_or_else(|| "system".to_string())
}

fn persist_theme(paths: Option<&EnginePaths>, theme: &str) {
    let path = theme_file_path(paths);
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(path, theme);
}

fn theme_init_script(theme: &str) -> String {
    let normalized = normalize_theme(theme);
    let encoded = serde_json::to_string(normalized).unwrap_or_else(|_| "\"system\"".into());
    format!("window.__NEOSCO_THEME__ = {encoded};")
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DesktopUpdateHandoffPayload<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<&'a str>,
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<&'a str>,
}

fn format_desktop_update_handoff_result_script(
    request_id: Option<&str>,
    result: &Result<(), String>,
) -> Option<String> {
    let payload = DesktopUpdateHandoffPayload {
        id: request_id,
        ok: result.is_ok(),
        error: result.as_ref().err().map(String::as_str),
    };
    let encoded = serde_json::to_string(&payload).ok()?;
    Some(format!(
        "window.dispatchEvent(new CustomEvent('neosco-desktop-update-handoff-result', {{ detail: {encoded} }}));"
    ))
}

fn main_init_script(
    theme: &str,
    desktop_update_supported: bool,
    service_manager: Option<&str>,
) -> String {
    let supported_json = if desktop_update_supported {
        "true"
    } else {
        "false"
    };
    let service_manager_json =
        serde_json::to_string(&service_manager).unwrap_or_else(|_| "null".into());
    format!(
        "{theme_script}\n\
window.__NEOSCO_DESKTOP__ = true;\n\
(function() {{\n\
  var pending = new Map();\n\
  var seq = 0;\n\
  function settle(id, result) {{\n\
    var entry = id && pending.get(id);\n\
    if (entry) {{\n\
      pending.delete(id);\n\
      clearTimeout(entry.timer);\n\
      entry.resolve(result);\n\
      return;\n\
    }}\n\
    if (!id && pending.size > 0) {{\n\
      var firstKey = pending.keys().next().value;\n\
      var first = pending.get(firstKey);\n\
      pending.delete(firstKey);\n\
      clearTimeout(first.timer);\n\
      first.resolve(result);\n\
    }}\n\
  }}\n\
  window.addEventListener('neosco-desktop-update-handoff-result', function(event) {{\n\
    var detail = event && event.detail;\n\
    if (!detail || typeof detail !== 'object') return;\n\
    settle(detail.id || '', {{\n\
      ok: Boolean(detail.ok),\n\
      error: detail.error ? String(detail.error) : undefined,\n\
    }});\n\
  }});\n\
  window.__NEOSCO_DESKTOP_BRIDGE__ = {{\n\
    desktopUpdateSupported: {supported_json},\n\
    serviceManager: {service_manager_json},\n\
    openDesktopUpdater: function() {{\n\
      if (!this.desktopUpdateSupported) {{\n\
        return Promise.resolve({{\n\
          ok: false,\n\
          error: 'One-click desktop updates are only available on Windows and macOS.',\n\
        }});\n\
      }}\n\
      var id = 'u' + (++seq);\n\
      return new Promise(function(resolve) {{\n\
        var timer = setTimeout(function() {{\n\
          if (pending.has(id)) {{\n\
            pending.delete(id);\n\
            resolve({{\n\
              ok: false,\n\
              error: 'Desktop updater did not respond. Open Desktop Status and Service from the app menu to check for updates.',\n\
            }});\n\
          }}\n\
        }}, 5000);\n\
        pending.set(id, {{ resolve: resolve, timer: timer }});\n\
        location.assign('/neosco-launcher/desktop/update?id=' + encodeURIComponent(id));\n\
      }});\n\
    }},\n\
  }};\n\
}})();\n\
window.__NEOSCO_DESKTOP_SYNC_THEME__ = function(theme) {{\n\
  if (theme !== 'light' && theme !== 'dark' && theme !== 'system') return;\n\
  var sync = function() {{ location.assign('/neosco-launcher/desktop/theme?value=' + encodeURIComponent(theme)); }};\n\
  if (document.readyState === 'loading') {{ document.addEventListener('DOMContentLoaded', sync, {{ once: true }}); }} else {{ sync(); }}\n\
}};",
        theme_script = theme_init_script(theme),
    )
}

fn fallback_paths() -> EnginePaths {
    let data_dir = default_data_dir().unwrap_or_else(|_| {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join("neosco-launcher-data")
    });
    let name = if cfg!(windows) {
        "neosco-launcher.exe"
    } else {
        "neosco-launcher"
    };
    EnginePaths::new(data_dir, PathBuf::from(name), preferred_public_port())
}

fn downloads_directory() -> Option<PathBuf> {
    dirs::download_dir().or_else(|| dirs::home_dir().map(|home| home.join("Downloads")))
}

fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_secs())
        .unwrap_or_default()
}

fn paths_equal(a: &Path, b: &Path) -> bool {
    if cfg!(windows) {
        a.as_os_str().eq_ignore_ascii_case(b.as_os_str())
    } else {
        a == b
    }
}

fn snapshot_recovery_context(
    inner: &Inner,
) -> Result<(Discovery, EnginePaths, SystemHost), String> {
    if inner.busy {
        return Err("Another desktop operation is in progress.".into());
    }
    let discovery = inner.discovery.clone().ok_or_else(|| {
        "The launcher engine is not running. Check again, then retry.".to_string()
    })?;
    let paths = inner.paths.clone().ok_or("Desktop paths unavailable.")?;
    Ok((discovery, paths, inner.host.clone()))
}

fn verify_recovery_discovery(
    host: &mut SystemHost,
    paths: &EnginePaths,
    discovery: &Discovery,
) -> Result<(), String> {
    if host.read_discovery(&paths.runtime_path)?.as_ref() != Some(discovery)
        || !host.admin_blocked(discovery)?
    {
        return Err("Engine or access changed. Check status again.".into());
    }
    Ok(())
}

impl Controller {
    fn new() -> Self {
        Self {
            inner: Mutex::new(Inner {
                paths: None,
                host: SystemHost::default(),
                state: None,
                discovery: None,
                process: None,
                downloads_dir: downloads_directory(),
                last_download: None,
                pending_downloads: Vec::new(),
                busy: false,
                action_error: None,
                theme: load_persisted_theme(None),
                last_update_check: None,
            }),
            tray_available: AtomicBool::new(false),
            allow_exit: AtomicBool::new(false),
            folder_picker_open: AtomicBool::new(false),
        }
    }

    fn set_tray_available(&self, available: bool) {
        self.tray_available.store(available, Ordering::SeqCst);
    }

    fn tray_available(&self) -> bool {
        self.tray_available.load(Ordering::SeqCst)
    }

    fn mark_exit_allowed(&self) {
        self.allow_exit.store(true, Ordering::SeqCst);
    }

    fn exit_allowed(&self) -> bool {
        self.allow_exit.load(Ordering::SeqCst)
    }

    fn desktop_log(&self, message: &str) {
        let paths = self
            .inner
            .lock()
            .ok()
            .and_then(|inner| inner.paths.clone())
            .unwrap_or_else(fallback_paths);
        write_desktop_log(&paths, message);
    }

    fn set_action_error(&self, message: Option<String>) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.action_error = message;
        }
    }

    fn theme(&self) -> String {
        self.inner
            .lock()
            .map(|inner| inner.theme.clone())
            .unwrap_or_else(|_| "system".to_string())
    }

    fn set_theme(&self, value: &str) -> String {
        let normalized = normalize_theme(value).to_string();
        let paths = if let Ok(mut inner) = self.inner.lock() {
            inner.theme = normalized.clone();
            inner.paths.clone()
        } else {
            None
        };
        persist_theme(paths.as_ref(), &normalized);
        normalized
    }

    fn engine_origin(&self) -> Option<String> {
        let inner = self.inner.lock().ok()?;
        let discovery = inner.discovery.as_ref()?;
        let url = Url::parse(&discovery.url).ok()?;
        Some(url.origin().ascii_serialization())
    }

    fn desktop_update_supported(&self) -> bool {
        self.inner
            .lock()
            .map(|inner| inner.host.desktop_update_supported())
            .unwrap_or_else(|_| SystemHost::default().desktop_update_supported())
    }

    fn service_manager(&self) -> Option<String> {
        self.inner
            .lock()
            .ok()
            .and_then(|inner| {
                inner
                    .state
                    .as_ref()
                    .and_then(|state| state.service_manager.clone())
            })
            .filter(|value| !value.is_empty())
    }

    fn build_view(&self, inner: &Inner, include_sensitive: bool) -> DesktopView {
        let engine = match &inner.state {
            Some(state) if include_sensitive => state.clone(),
            Some(state) => state.sanitized(),
            None => {
                let paths = inner.paths.clone().unwrap_or_else(fallback_paths);
                failed_state(
                    &paths,
                    "The desktop engine has not been prepared yet.".into(),
                )
            }
        };
        let service_install_allowed = engine.phase == DesktopPhase::Ready
            && !engine.service_mode
            && engine.service_supported
            && !inner.busy;
        let desktop_update_impact = DesktopUpdateImpact::for_state(&engine);
        DesktopView {
            engine,
            tray_available: self.tray_available(),
            downloads_dir: inner
                .downloads_dir
                .as_ref()
                .map(|path| path.to_string_lossy().to_string()),
            last_download: inner.last_download.clone(),
            busy: inner.busy,
            service_install_allowed,
            action_error: inner.action_error.clone(),
            desktop_version: env!("CARGO_PKG_VERSION").into(),
            theme: inner.theme.clone(),
            desktop_update: inner.last_update_check.clone(),
            desktop_update_supported: inner.host.desktop_update_supported(),
            desktop_update_impact,
        }
    }

    fn state_view(&self) -> DesktopView {
        match self.inner.lock() {
            Ok(inner) => self.build_view(&inner, false),
            Err(_) => {
                let paths = fallback_paths();
                let engine = failed_state(&paths, "Desktop state lock is unavailable.".into());
                let desktop_update_impact = DesktopUpdateImpact::for_state(&engine);
                DesktopView {
                    engine,
                    tray_available: self.tray_available(),
                    downloads_dir: None,
                    last_download: None,
                    busy: false,
                    service_install_allowed: false,
                    action_error: None,
                    desktop_version: env!("CARGO_PKG_VERSION").into(),
                    theme: "system".into(),
                    desktop_update: None,
                    desktop_update_supported: SystemHost::default().desktop_update_supported(),
                    desktop_update_impact,
                }
            }
        }
    }

    fn prepare_view(&self) -> DesktopView {
        self.prepare_view_with(ensure_paths)
    }

    fn prepare_view_with(
        &self,
        resolve_paths: impl FnOnce() -> Result<EnginePaths, String>,
    ) -> DesktopView {
        let mut host = {
            let mut inner = match self.inner.lock() {
                Ok(inner) => inner,
                Err(_) => return self.state_view(),
            };
            if inner.busy {
                return self.build_view(&inner, false);
            }
            inner.busy = true;
            inner.action_error = None;
            inner.host.clone()
        };
        let mut guard = BusyGuard::new(self);
        let paths = match resolve_paths() {
            Ok(paths) => paths,
            Err(err) => {
                let (paths, view) = {
                    let mut inner = match self.inner.lock() {
                        Ok(inner) => inner,
                        Err(_) => return self.state_view(),
                    };
                    let paths = inner.paths.clone().unwrap_or_else(fallback_paths);
                    inner.paths = Some(paths.clone());
                    let state =
                        failed_state(&paths, format!("Bundled engine is unavailable: {err}"));
                    inner.state = Some(state);
                    inner.discovery = None;
                    inner.process = None;
                    inner.busy = false;
                    guard.disarm();
                    let view = self.build_view(&inner, true);
                    (paths, view)
                };
                write_desktop_log(&paths, &format!("engine binary resolution failed: {err}"));
                return view;
            }
        };
        let (previous_owned, previous_process_alive) = {
            let mut inner = match self.inner.lock() {
                Ok(inner) => inner,
                Err(_) => return self.state_view(),
            };
            inner.paths = Some(paths.clone());
            let previous_owned = inner
                .state
                .as_ref()
                .map(|state| state.engine_owned)
                .unwrap_or(false);
            if let Some(mut process) = inner.process.take() {
                if process.exited() {
                    let _ = process.kill();
                } else {
                    inner.process = Some(process);
                }
            }
            let previous_process_alive = inner.process.is_some();
            (previous_owned, previous_process_alive)
        };
        let outcome = prepare_engine(&mut host, &paths);
        let mut state = outcome.state;
        let summary = format!(
            "prepare phase={:?} expected={} running={:?} owned={} error={:?}",
            state.phase,
            state.expected_version,
            state.running_version,
            state.engine_owned,
            state.error
        );
        write_desktop_log(&paths, &summary);
        let mut inner = match self.inner.lock() {
            Ok(inner) => inner,
            Err(_) => return self.state_view(),
        };
        if let Some(process) = outcome.process {
            inner.process = Some(process);
        } else if previous_process_alive
            && previous_owned
            && !state.service_mode
            && state.phase == DesktopPhase::Ready
        {
            state.engine_owned = true;
            if state.engine_pid.is_none() {
                state.engine_pid = inner.process.as_ref().and_then(|process| process.pid());
            }
        }
        inner.discovery = outcome.discovery;
        inner.state = Some(state);
        inner.busy = false;
        guard.disarm();
        self.build_view(&inner, true)
    }

    fn inspect(&self) -> Result<DesktopView, String> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| "Desktop state unavailable.")?;
        if inner.busy {
            return Ok(self.build_view(&inner, false));
        }
        let paths = inner.paths.clone().ok_or("Desktop paths unavailable.")?;
        let previous = inner.state.clone().ok_or("Engine startup is pending.")?;
        let mut host = inner.host.clone();
        let before = inner.discovery.clone();
        drop(inner);
        let result = inspect_engine(&mut host, &paths, &previous.expected_version);
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| "Desktop state unavailable.")?;
        if inner.busy || inner.discovery != before {
            return Ok(self.build_view(&inner, false));
        }
        match result {
            Ok(mut outcome) => {
                outcome.state.engine_owned = !outcome.state.service_mode
                    && outcome.state.engine_pid.is_some()
                    && inner
                        .process
                        .as_mut()
                        .is_some_and(|p| !p.exited() && p.pid() == outcome.state.engine_pid);
                inner.discovery = outcome.discovery;
                inner.state = Some(outcome.state);
            }
            Err(e) => {
                let mut state = failed_state(&paths, format!("Engine connection unverified. {e}"));
                state.expected_version = previous.expected_version;
                state.service_mode = previous.service_mode;
                state.service_manager = previous.service_manager;
                state.owner = previous.owner;
                state.desktop_managed = previous.desktop_managed;
                inner.state = Some(state);
                inner.discovery = None;
            }
        }
        Ok(self.build_view(&inner, false))
    }

    fn service_view(&self, req: ServiceRequest) -> Result<DesktopView, String> {
        let lock = || {
            self.inner
                .lock()
                .map_err(|_| "Desktop state lock is unavailable.".to_string())
        };
        let (reviewed, paths, mut host) = {
            let mut inner = lock()?;
            let current = inner.state.as_ref().filter(|s| {
                s.service_manager.as_deref() == Some("launchd")
                    && s.desktop_managed
                    && (!s.service_actions.is_empty() || s.phase == DesktopPhase::Failed)
            });
            if inner.busy {
                return Err("Another desktop operation is in progress.".into());
            }
            let reviewed = current
                .ok_or("Check the registered Mac service first.")?
                .clone();
            let paths = inner
                .paths
                .clone()
                .ok_or("Desktop paths are unavailable.")?;
            let host = inner.host.clone();
            inner.busy = true;
            (reviewed, paths, host)
        };
        let mut guard = BusyGuard::new(self);

        // Keep window events and state reads responsive during the native prompt.
        let mut failure = None;
        let result = {
            let result = if reviewed.engine_pid != req.engine_pid
                || reviewed.expected_version != req.expected_version
                || reviewed.running_version != req.running_version
            {
                Err("The service changed. Review its current status before retrying.".into())
            } else {
                control_service(&mut host, &paths, &reviewed, req.action)
            };
            write_desktop_log(
                &paths,
                &format!(
                    "Mac service {:?} pid={:?} verified={}",
                    req.action,
                    reviewed.engine_pid,
                    result.is_ok()
                ),
            );
            result.or_else(|err| {
                failure = Some(err);
                inspect_service(&mut host, &paths)
            })
        };

        let mut inner = lock()?;
        inner.busy = false;
        guard.disarm();
        inner.action_error = failure;
        match result {
            Ok(mut outcome) => {
                if outcome.discovery.is_some()
                    && outcome.discovery == inner.discovery
                    && outcome.state.phase == DesktopPhase::Ready
                {
                    outcome.state.setup_required = reviewed.setup_required;
                    if reviewed.admin_access_blocked {
                        outcome.state = reviewed;
                    }
                }
                inner.discovery = outcome.discovery;
                inner.state = Some(outcome.state);
            }
            Err(err) => {
                let mut state = failed_state(&paths, err);
                state.service_mode = true;
                state.service_manager = Some("launchd".into());
                state.desktop_managed = true;
                inner.state = Some(state);
                inner.discovery = None;
            }
        }
        Ok(self.build_view(&inner, false))
    }

    fn admin_recovery_preview(&self) -> Result<AdminRecoveryPreview, String> {
        let (discovery, paths, mut host) = {
            let inner = self
                .inner
                .lock()
                .map_err(|_| "Desktop state lock is unavailable.".to_string())?;
            snapshot_recovery_context(&inner)?
        };
        verify_recovery_discovery(&mut host, &paths, &discovery)?;
        preview_admin_recovery(&mut host, &discovery)
    }

    fn recover_admin_access(&self, reset: bool) -> Result<AdminRecoveryResult, String> {
        let (discovery, paths, mut host) = {
            let mut inner = self
                .inner
                .lock()
                .map_err(|_| "Desktop state lock is unavailable.".to_string())?;
            let ctx = snapshot_recovery_context(&inner)?;
            inner.busy = true;
            ctx
        };
        let mut guard = BusyGuard::new(self);
        verify_recovery_discovery(&mut host, &paths, &discovery)?;
        let result = recover_admin_access(&mut host, &discovery, reset);
        if let Ok(mut inner) = self.inner.lock() {
            inner.busy = false;
            guard.disarm();
        }
        result
    }

    fn enter_console_url(&self) -> Result<String, String> {
        let (discovery, setup_required, mut host) = {
            let inner = self
                .inner
                .lock()
                .map_err(|_| "Desktop state lock is unavailable.".to_string())?;
            if inner.busy {
                return Err("Another desktop operation is in progress.".into());
            }
            let state = inner
                .state
                .clone()
                .ok_or_else(|| "The desktop engine has not been prepared yet.".to_string())?;
            if state.phase != DesktopPhase::Ready {
                return Err(match state.error {
                    Some(error) => error,
                    None => state.notice.unwrap_or_else(|| {
                        "The running engine is not ready for the console.".to_string()
                    }),
                });
            }
            let discovery = inner
                .discovery
                .clone()
                .ok_or_else(|| "No local engine discovery is available.".to_string())?;
            (discovery, state.setup_required, inner.host.clone())
        };
        enter_console(&mut host, &discovery, setup_required)
    }

    fn open_browser(&self) -> Result<(), String> {
        let (discovery, paths, mut host) = {
            let inner = self
                .inner
                .lock()
                .map_err(|_| "Desktop state lock is unavailable.".to_string())?;
            if inner.busy {
                return Err("Another desktop operation is in progress.".into());
            }
            let discovery = inner
                .discovery
                .clone()
                .ok_or_else(|| "No local engine is available to open.".to_string())?;
            (discovery, inner.paths.clone(), inner.host.clone())
        };
        let mut opener = |url: &str| {
            open::that(url).map_err(|err| format!("Could not open the system browser: {err}"))
        };
        let result = open_in_browser(&mut host, &discovery, &mut opener);
        if let Some(paths) = &paths {
            write_desktop_log(
                paths,
                &format!(
                    "open browser result={}",
                    if result.is_ok() { "ok" } else { "failed" }
                ),
            );
        }
        if let Ok(mut inner) = self.inner.lock() {
            inner.action_error = result.as_ref().err().cloned();
        }
        result
    }

    fn open_logs(&self) -> Result<(), String> {
        let paths = {
            let inner = self
                .inner
                .lock()
                .map_err(|_| "Desktop state lock is unavailable.".to_string())?;
            inner.paths.clone().unwrap_or_else(fallback_paths)
        };
        let dir = paths
            .engine_log
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| paths.data_dir.clone());
        std::fs::create_dir_all(&dir)
            .map_err(|err| format!("Could not create the log directory: {err}"))?;
        open::that(&dir).map_err(|err| format!("Could not open the log folder: {err}"))
    }

    fn open_downloads(&self) -> Result<(), String> {
        let dir = {
            let inner = self
                .inner
                .lock()
                .map_err(|_| "Desktop state lock is unavailable.".to_string())?;
            inner
                .downloads_dir
                .clone()
                .ok_or_else(|| "No user download directory is available.".to_string())?
        };
        std::fs::create_dir_all(&dir)
            .map_err(|err| format!("Could not create the download directory: {err}"))?;
        open::that(&dir).map_err(|err| format!("Could not open the download directory: {err}"))
    }

    fn install_service_view(&self) -> Result<DesktopView, String> {
        let (paths, expected, discovery, mut host) = {
            let mut inner = self
                .inner
                .lock()
                .map_err(|_| "Desktop state lock is unavailable.".to_string())?;
            if inner.busy {
                return Err("Another desktop engine operation is still running.".into());
            }
            let paths = inner
                .paths
                .clone()
                .ok_or_else(|| "The desktop engine paths are not configured.".to_string())?;
            let expected = inner
                .state
                .as_ref()
                .map(|state| state.expected_version.clone())
                .unwrap_or_default();
            let discovery = inner.discovery.clone();
            let host = inner.host.clone();
            inner.busy = true;
            (paths, expected, discovery, host)
        };
        let mut guard = BusyGuard::new(self);
        let result =
            install_service_with_recovery(&mut host, &paths, discovery.as_ref(), &expected);
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| "Desktop state lock is unavailable.".to_string())?;
        inner.busy = false;
        guard.disarm();
        match result {
            Ok(outcome) => {
                inner.state = Some(outcome.state);
                inner.discovery = outcome.discovery;
                if let Some(mut process) = inner.process.take() {
                    let _ = process.exited();
                }
                inner.action_error = None;
                let view = self.build_view(&inner, false);
                drop(inner);
                write_desktop_log(&paths, "host service installed and ready");
                Ok(view)
            }
            Err(err) => {
                if let Some(recovery) = err.recovery {
                    if let Some(mut old_process) = inner.process.take() {
                        let _ = old_process.exited();
                    }
                    inner.state = Some(recovery.state);
                    inner.discovery = recovery.discovery;
                    inner.process = recovery.process;
                }
                inner.action_error = Some(err.message.clone());
                drop(inner);
                write_desktop_log(
                    &paths,
                    &format!("host service install failed: {}", err.message),
                );
                Err(err.message)
            }
        }
    }

    fn check_update(&self) -> Result<DesktopUpdateCheck, String> {
        let (paths, mut host) = {
            let inner = self
                .inner
                .lock()
                .map_err(|_| "Desktop state lock is unavailable.".to_string())?;
            if inner.busy {
                return Err("Wait for the current desktop operation to finish.".into());
            }
            let paths = match inner.paths.clone() {
                Some(paths) => paths,
                None => {
                    drop(inner);
                    ensure_paths()?
                }
            };
            (paths, SystemHost::default())
        };
        let check = match check_desktop_update(&mut host, &paths) {
            Ok(check) => check,
            Err(err) => {
                if let Ok(mut inner) = self.inner.lock() {
                    inner.paths.get_or_insert(paths.clone());
                    inner.last_update_check = None;
                }
                write_desktop_log(&paths, &format!("desktop update check failed: {err}"));
                return Err(err);
            }
        };
        if let Ok(mut inner) = self.inner.lock() {
            inner.paths.get_or_insert(paths.clone());
            inner.last_update_check = if check.error.is_some() {
                None
            } else {
                Some(check.clone())
            };
            if check.error.is_none() {
                inner.action_error = None;
            }
        }
        write_desktop_log(
            &paths,
            &format!(
                "desktop update check available={} installer={} version={}",
                check.available,
                check.installer_available,
                check.version.as_deref().unwrap_or("none")
            ),
        );
        Ok(check)
    }

    fn apply_update(
        &self,
        version: String,
        sha256: String,
    ) -> Result<DesktopUpdateOutcome, String> {
        let (paths, had_paths, discovery, owned, mut host) = {
            let mut inner = self
                .inner
                .lock()
                .map_err(|_| "Desktop state lock is unavailable.".to_string())?;
            if inner.busy {
                return Err("Wait for the current desktop operation to finish.".into());
            }
            let (paths, had_paths) = match inner.paths.clone() {
                Some(paths) => (paths, true),
                None => (fallback_paths(), false),
            };
            let discovery = inner.discovery.clone();
            let owned = inner
                .state
                .as_ref()
                .map(|state| state.engine_owned)
                .unwrap_or(false);
            inner.busy = true;
            (paths, had_paths, discovery, owned, inner.host.clone())
        };
        let mut guard = BusyGuard::new(self);
        let paths = if had_paths {
            paths
        } else {
            ensure_paths().unwrap_or(paths)
        };
        let result = apply_desktop_update(
            &mut host,
            &paths,
            discovery.as_ref(),
            owned,
            &version,
            &sha256,
        );
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| "Desktop state lock is unavailable.".to_string())?;
        inner.busy = false;
        guard.disarm();
        match result {
            Ok(outcome) => {
                inner.action_error = None;
                drop(inner);
                write_desktop_log(
                    &paths,
                    &format!("desktop update applying version={}", outcome.version),
                );
                Ok(outcome)
            }
            Err(err) => {
                inner.action_error = Some(err.clone());
                drop(inner);
                write_desktop_log(&paths, &format!("desktop update failed: {err}"));
                Err(err)
            }
        }
    }

    fn quit(&self, choice: QuitChoice, reviewed_pid: Option<u32>) -> Result<(), String> {
        let (paths, discovery, owned, mut host) = {
            let mut inner = self
                .inner
                .lock()
                .map_err(|_| "Desktop state lock is unavailable.".to_string())?;
            if inner.busy {
                return Err("Wait for the current desktop operation to finish.".into());
            }
            if choice != QuitChoice::LeaveRunning
                && inner.discovery.as_ref().and_then(|d| d.pid) != reviewed_pid
            {
                return Err("The engine changed. Review the current status and retry.".into());
            }
            let paths = inner.paths.clone().unwrap_or_else(fallback_paths);
            let discovery = inner.discovery.clone();
            let owned = inner
                .state
                .as_ref()
                .map(|state| state.engine_owned)
                .unwrap_or(false);
            inner.busy = true;
            (paths, discovery, owned, inner.host.clone())
        };
        let mut guard = BusyGuard::new(self);
        let result = quit_engine(&mut host, &paths, discovery.as_ref(), owned, choice.clone());
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| "Desktop state lock is unavailable.")?;
        inner.busy = false;
        guard.disarm();
        if let Err(err) = &result {
            drop(inner);
            write_desktop_log(&paths, &format!("quit {choice:?} failed: {err}"));
        } else {
            // Dropping the handle never kills a detached engine. Stop-apps
            // already requested graceful shutdown for a desktop-owned engine.
            if let Some(mut process) = inner.process.take() {
                let _ = process.exited();
            }
            drop(inner);
            write_desktop_log(
                &paths,
                &format!(
                    "quit choice={}",
                    match choice {
                        QuitChoice::StopApps => "stop-apps",
                        QuitChoice::StopService => "stop-service",
                        QuitChoice::StopDesktop => "stop-desktop",
                        QuitChoice::LeaveRunning => "leave-running",
                    }
                ),
            );
        }
        result
    }

    fn begin_download(&self, url: &str, initial: Option<&str>) -> Result<PathBuf, String> {
        self.begin_download_with(url, initial, |dir, suggested, reserved| {
            available_download_path(dir, suggested, |candidate| {
                reserved
                    .iter()
                    .any(|path| path.as_os_str().eq_ignore_ascii_case(candidate.as_os_str()))
            })
        })
    }

    fn begin_download_with(
        &self,
        url: &str,
        initial: Option<&str>,
        mut resolve_path: impl FnMut(&Path, &str, &[PathBuf]) -> PathBuf,
    ) -> Result<PathBuf, String> {
        let initial = initial.map(str::trim).filter(|value| !value.is_empty());
        let suggested = match initial {
            Some(value) => value.to_string(),
            None => suggested_name_from_url(url),
        };
        let (dir, mut reserved) = {
            let now = now_seconds();
            let mut inner = self
                .inner
                .lock()
                .map_err(|_| "Desktop state lock is unavailable.".to_string())?;
            let dir = inner
                .downloads_dir
                .clone()
                .ok_or_else(|| "No user-visible download directory is available.".to_string())?;
            // Prune stale pending reservations if a webview dropped a download without emitting Finished.
            inner
                .pending_downloads
                .retain(|item| now.saturating_sub(item.started_at) < PENDING_DOWNLOAD_TTL_SECS);
            let reserved: Vec<PathBuf> = inner
                .pending_downloads
                .iter()
                .map(|item| item.path.clone())
                .collect();
            (dir, reserved)
        };
        std::fs::create_dir_all(&dir)
            .map_err(|err| format!("Could not create the download directory: {err}"))?;

        let max_attempts = MAX_PENDING_DOWNLOADS + 1;
        for _ in 0..max_attempts {
            let path = resolve_path(&dir, &suggested, &reserved);
            let now = now_seconds();
            let mut inner = self
                .inner
                .lock()
                .map_err(|_| "Desktop state lock is unavailable.".to_string())?;
            inner
                .pending_downloads
                .retain(|item| now.saturating_sub(item.started_at) < PENDING_DOWNLOAD_TTL_SECS);
            let conflict = inner
                .pending_downloads
                .iter()
                .any(|item| item.path.as_os_str().eq_ignore_ascii_case(path.as_os_str()));
            if conflict {
                reserved = inner
                    .pending_downloads
                    .iter()
                    .map(|item| item.path.clone())
                    .collect();
                continue;
            }
            while inner.pending_downloads.len() >= MAX_PENDING_DOWNLOADS {
                inner.pending_downloads.remove(0);
            }
            let record = DownloadRecord {
                path: path.to_string_lossy().to_string(),
                suggested_name: suggested.clone(),
                success: None,
                error: None,
                at: now,
            };
            inner.pending_downloads.push(PendingDownload {
                url: url.to_string(),
                path: path.clone(),
                suggested,
                started_at: now,
            });
            inner.last_download = Some(record);
            return Ok(path);
        }

        Err("Could not reserve a unique download path due to concurrent downloads.".to_string())
    }

    fn finish_download(
        &self,
        url: &str,
        success: bool,
        event_path: Option<&Path>,
    ) -> Option<DownloadRecord> {
        let mut inner = self.inner.lock().ok()?;
        // macOS omits the path, as does Windows on failure. Console exports
        // use distinct blob URLs and can finish in any order.
        let pending = &mut inner.pending_downloads;
        let index = event_path
            .and_then(|path| {
                pending
                    .iter()
                    .position(|item| paths_equal(&item.path, path))
            })
            .or_else(|| pending.iter().position(|item| item.url == url))?;
        let item = pending.remove(index);
        let mut record = DownloadRecord {
            path: item.path.to_string_lossy().into_owned(),
            suggested_name: item.suggested,
            success: Some(success),
            error: None,
            at: now_seconds(),
        };
        record.error = if success {
            None
        } else {
            Some(
                "Download failed. Check the linked address, permissions and available disk space."
                    .into(),
            )
        };
        inner.last_download = Some(record.clone());
        if !success {
            inner.action_error = record.error.clone();
        }
        Some(record)
    }

    fn record_download_error(&self, error: String) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.action_error = Some(error.clone());
            inner.last_download = Some(DownloadRecord {
                path: String::new(),
                suggested_name: String::new(),
                success: Some(false),
                error: Some(error),
                at: now_seconds(),
            });
        }
    }
}

fn service_choice(value: &str) -> Result<QuitChoice, String> {
    match value {
        "stop-apps" => Ok(QuitChoice::StopApps),
        "stop-desktop" => Ok(QuitChoice::StopDesktop),
        "stop-service" => Ok(QuitChoice::StopService),
        "leave-running" => Ok(QuitChoice::LeaveRunning),
        _ => Err("Choose a supported quit action.".into()),
    }
}

fn is_app_url(url: &Url) -> bool {
    matches!(url.scheme(), "tauri" | "asset" | "data" | "blob" | "about")
        || url.host_str() == Some("tauri.localhost")
        || url.host_str() == Some("localhost") && url.path().starts_with("/index")
}

fn open_external_async(target: String) {
    tauri::async_runtime::spawn_blocking(move || {
        let _ = open::that(target);
    });
}

fn allow_navigation(url: &Url, controller: &Shared, allow_engine: bool) -> bool {
    if is_app_url(url) {
        return true;
    }
    let engine_origin = controller.engine_origin();
    if url.scheme() == "http" || url.scheme() == "https" {
        if allow_engine
            && engine_origin.as_deref() == Some(url.origin().ascii_serialization().as_str())
        {
            return true;
        }
        if navigation_is_external(url.as_str(), engine_origin.as_deref()) {
            open_external_async(url.as_str().to_string());
        }
        return false;
    }
    if url.scheme() == "mailto" || url.scheme() == "tel" {
        open_external_async(url.as_str().to_string());
        return false;
    }
    false
}

fn handle_download<R: Runtime>(
    webview: Webview<R>,
    controller: Shared,
    event: DownloadEvent<'_>,
) -> bool {
    match event {
        DownloadEvent::Requested { url, destination } => {
            let initial = destination
                .file_name()
                .and_then(|value| value.to_str())
                .map(str::to_string);
            match controller.begin_download(url.as_str(), initial.as_deref()) {
                Ok(path) => {
                    *destination = path;
                    true
                }
                Err(err) => {
                    controller.record_download_error(format!("Download failed: {err}"));
                    let _ = show_status_window(webview.app_handle());
                    false
                }
            }
        }
        DownloadEvent::Finished { url, path, success } => {
            controller.finish_download(url.as_str(), success, path.as_deref());
            if !success {
                let _ = show_status_window(webview.app_handle());
            }
            true
        }
        _ => true,
    }
}

struct PickerGuard(Shared);

impl Drop for PickerGuard {
    fn drop(&mut self) {
        self.0.folder_picker_open.store(false, Ordering::SeqCst);
    }
}

// Keep the native picker outside the remote console's IPC permissions.
// Only return the choice to the original, local application editor.
// AsyncFileDialog runs safely on macOS AppKit and stays parented on Windows.
fn choose_site_folder<R: Runtime>(app: AppHandle<R>, controller: Shared, origin: String) {
    if controller
        .folder_picker_open
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }
    tauri::async_runtime::spawn(async move {
        let _guard = PickerGuard(controller);
        let Some(main) = app.get_webview_window("main") else {
            return;
        };
        let Ok(url) = main.url() else { return };
        if url.origin().ascii_serialization() != origin
            || !url.path().starts_with("/neosco-launcher/environments/")
            || url.query().is_some()
        {
            return;
        }
        let Some(handle) = rfd::AsyncFileDialog::new()
            .set_title("Select a public site folder")
            .set_parent(&main)
            .pick_folder()
            .await
        else {
            return;
        };
        let folder = handle.path();
        let (Ok(location), Ok(path)) = (
            serde_json::to_string(url.as_str()),
            serde_json::to_string(folder),
        ) else {
            return;
        };
        let _ = main.eval(format!("if (location.href === {location}) window.dispatchEvent(new CustomEvent('neosco-site-folder', {{detail: {path}}}))"));
    });
}

fn apply_theme_to_window<R: Runtime>(window: &tauri::WebviewWindow<R>, theme: &str) {
    let Ok(url) = window.url() else { return };
    if !is_app_url(&url) {
        return;
    }
    let Ok(encoded) = serde_json::to_string(normalize_theme(theme)) else {
        return;
    };
    let _ = window.eval(format!(
        "window.__NEOSCO_THEME__ = {encoded}; document.documentElement.dataset.theme = {encoded}; window.dispatchEvent(new CustomEvent('neosco-theme', {{ detail: {encoded} }}));"
    ));
}

fn sync_theme<R: Runtime>(app: &AppHandle<R>, controller: &Shared, value: &str) {
    let normalized = controller.set_theme(value);
    for label in ["main", "status", "quit"] {
        if let Some(window) = app.get_webview_window(label) {
            apply_theme_to_window(&window, &normalized);
        }
    }
}

fn deliver_desktop_update_handoff_result<R: Runtime>(
    app: &AppHandle<R>,
    expected_origin: &str,
    request_id: Option<&str>,
    result: &Result<(), String>,
) {
    let Some(script) = format_desktop_update_handoff_result_script(request_id, result) else {
        return;
    };
    let Some(main) = app.get_webview_window("main") else {
        return;
    };
    let Ok(url) = main.url() else { return };
    if url.origin().ascii_serialization() != expected_origin {
        return;
    }
    let _ = main.eval(script);
}

fn handle_desktop_update_navigation<F>(
    url: &Url,
    engine_origin: Option<&str>,
    desktop_update_supported: bool,
    open_updater: F,
) -> Option<(String, Option<String>, Result<(), String>)>
where
    F: FnOnce() -> Result<(), String>,
{
    let origin = url.origin().ascii_serialization();
    if engine_origin != Some(origin.as_str()) {
        return None;
    }
    let request_id = url
        .query_pairs()
        .find(|(k, _)| k == "id")
        .map(|(_, v)| v.into_owned());
    let result = if !desktop_update_supported {
        Err("One-click desktop updates are only available on Windows and macOS.".into())
    } else {
        open_updater()
    };
    Some((origin, request_id, result))
}

fn apply_window_handlers<R: Runtime, M: Manager<R>>(
    builder: WebviewWindowBuilder<'_, R, M>,
    controller: Shared,
    main_app: Option<AppHandle<R>>,
) -> WebviewWindowBuilder<'_, R, M> {
    let nav_controller = controller.clone();
    let download_controller = controller;
    builder
        .on_navigation(move |url| {
            if url.path() == "/neosco-launcher/desktop/choose-folder" {
                if let Some(app) = &main_app {
                    let origin = url.origin().ascii_serialization();
                    if nav_controller.engine_origin().as_deref() == Some(&origin) {
                        choose_site_folder(app.clone(), nav_controller.clone(), origin);
                    }
                }
                return false;
            }
            if url.path() == "/neosco-launcher/desktop/theme" {
                if let Some(app) = &main_app {
                    let origin = url.origin().ascii_serialization();
                    if nav_controller.engine_origin().as_deref() == Some(&origin) {
                        if let Some((_, value)) = url.query_pairs().find(|(k, _)| k == "value") {
                            sync_theme(app, &nav_controller, &value);
                        }
                    }
                }
                return false;
            }
            if url.path() == "/neosco-launcher/desktop/update" {
                if let Some(app) = &main_app {
                    let engine_origin = nav_controller.engine_origin();
                    let supported = nav_controller.desktop_update_supported();
                    if let Some((origin, request_id, result)) = handle_desktop_update_navigation(
                        url,
                        engine_origin.as_deref(),
                        supported,
                        || show_status_window_with_options(app, true),
                    ) {
                        if let Err(err) = &result {
                            nav_controller.desktop_log(err);
                        }
                        deliver_desktop_update_handoff_result(
                            app,
                            &origin,
                            request_id.as_deref(),
                            &result,
                        );
                    }
                }
                return false;
            }
            allow_navigation(url, &nav_controller, main_app.is_some())
        })
        .on_new_window(move |url, _features| {
            if new_window_is_external(url.as_str()) {
                open_external_async(url.as_str().to_string());
            }
            NewWindowResponse::Deny
        })
        .on_download(move |webview, event| {
            handle_download(webview, download_controller.clone(), event)
        })
}

const MAIN_WINDOW_SIZE: (f64, f64) = (1120.0, 700.0);
const STATUS_WINDOW_SIZE: (f64, f64) = (740.0, 660.0);
const QUIT_WINDOW_SIZE: (f64, f64) = (560.0, 530.0);

const APP_MENU_ACCELERATORS: [(&str, &str); 4] = [
    ("app-open", "CmdOrCtrl+O"),
    ("app-browser", "CmdOrCtrl+B"),
    ("app-status", "CmdOrCtrl+Shift+S"),
    ("app-quit", "CmdOrCtrl+Q"),
];

fn app_menu_accelerator(id: &str) -> Option<&'static str> {
    APP_MENU_ACCELERATORS
        .iter()
        .find_map(|(item_id, accel)| (*item_id == id).then_some(*accel))
}

fn show_main_window<R: Runtime>(app: &AppHandle<R>) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

fn show_status_window<R: Runtime>(app: &AppHandle<R>) -> Result<(), String> {
    show_status_window_with_options(app, false)
}

fn show_status_window_with_options<R: Runtime>(
    app: &AppHandle<R>,
    check_update: bool,
) -> Result<(), String> {
    let controller = app.state::<Shared>().inner().clone();
    let theme = controller.theme();
    if let Some(window) = app.get_webview_window("status") {
        apply_theme_to_window(&window, &theme);
        if check_update {
            if let Ok(url) = window.url() {
                if is_app_url(&url) {
                    let _ = window.eval(
                        "window.dispatchEvent(new CustomEvent('neosco-desktop-update-request'));",
                    );
                }
            }
        }
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
        return Ok(());
    }
    let target = if check_update {
        "index.html?mode=status&checkUpdate=1"
    } else {
        "index.html?mode=status"
    };
    let builder = WebviewWindowBuilder::new(app, "status", WebviewUrl::App(target.into()))
        .initialization_script(theme_init_script(&theme))
        .title("Neosco Launcher Desktop")
        .inner_size(STATUS_WINDOW_SIZE.0, STATUS_WINDOW_SIZE.1)
        .min_inner_size(560.0, 520.0)
        .center();
    apply_window_handlers(builder, controller, None)
        .build()
        .map_err(|err| format!("Could not open the desktop status window: {err}"))?;
    Ok(())
}

fn show_quit_window<R: Runtime>(app: &AppHandle<R>) -> Result<(), String> {
    let controller = app.state::<Shared>().inner().clone();
    let theme = controller.theme();
    if let Some(window) = app.get_webview_window("quit") {
        apply_theme_to_window(&window, &theme);
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
        return Ok(());
    }
    let builder =
        WebviewWindowBuilder::new(app, "quit", WebviewUrl::App("index.html?mode=quit".into()))
            .initialization_script(theme_init_script(&theme))
            .title("Quit Neosco Launcher")
            .inner_size(QUIT_WINDOW_SIZE.0, QUIT_WINDOW_SIZE.1)
            .min_inner_size(460.0, 340.0)
            .center()
            .always_on_top(true);
    apply_window_handlers(builder, controller, None)
        .build()
        .map_err(|err| format!("Could not open the quit window: {err}"))?;
    Ok(())
}

#[tauri::command]
async fn desktop_admin_recovery_preview(
    controller: State<'_, Shared>,
) -> Result<AdminRecoveryPreview, String> {
    let shared: Shared = Arc::clone(controller.inner());
    tauri::async_runtime::spawn_blocking(move || shared.admin_recovery_preview())
        .await
        .map_err(|err| format!("Admin allowlist recovery preview failed: {err}"))?
}

#[tauri::command]
async fn desktop_recover_admin_access(
    controller: State<'_, Shared>,
    reset: bool,
) -> Result<AdminRecoveryResult, String> {
    let shared: Shared = Arc::clone(controller.inner());
    tauri::async_runtime::spawn_blocking(move || shared.recover_admin_access(reset))
        .await
        .map_err(|err| format!("Admin allowlist recovery failed: {err}"))?
}

#[tauri::command]
async fn desktop_prepare(
    window: tauri::WebviewWindow,
    controller: State<'_, Shared>,
) -> Result<DesktopView, String> {
    let shared: Shared = Arc::clone(controller.inner());
    let sensitive = window.label() == "main";
    tauri::async_runtime::spawn_blocking(move || {
        let mut view = shared.prepare_view();
        if !sensitive {
            view.engine = view.engine.sanitized();
        }
        view
    })
    .await
    .map_err(|err| format!("Desktop startup failed: {err}"))
}

#[tauri::command]
async fn desktop_state(
    controller: State<'_, Shared>,
    refresh_service: Option<bool>,
) -> Result<DesktopView, String> {
    let shared = Arc::clone(controller.inner());
    if !refresh_service.unwrap_or(false) {
        return tauri::async_runtime::spawn_blocking(move || shared.state_view())
            .await
            .map_err(|err| format!("Desktop state failed: {err}"));
    }
    tauri::async_runtime::spawn_blocking(move || shared.inspect())
        .await
        .map_err(|err| format!("Service check failed: {err}"))?
}

#[tauri::command]
async fn desktop_control_service(
    window: tauri::WebviewWindow,
    controller: State<'_, Shared>,
    request: ServiceRequest,
) -> Result<DesktopView, String> {
    let shared = Arc::clone(controller.inner());
    let view = tauri::async_runtime::spawn_blocking(move || shared.service_view(request))
        .await
        .map_err(|err| format!("Service operation failed: {err}"))??;
    // The status window never receives setup credentials or sign-in URLs.
    // Reload the main shell so it leaves any stale console session behind.
    if window.label() == "status" && view.action_error.is_none() {
        if let Some(main) = window.app_handle().get_webview_window("main") {
            let mut url = window.url().map_err(|err| err.to_string())?;
            if is_app_url(&url) {
                url.set_query(None);
                main.navigate(url)
                    .map_err(|err| format!("Check the main window: {err}"))?;
            }
        }
    }
    Ok(view)
}

#[tauri::command]
async fn desktop_show_setup(
    window: tauri::WebviewWindow,
    controller: State<'_, Shared>,
) -> Result<(), String> {
    let shared = Arc::clone(controller.inner());
    let setup_required =
        tauri::async_runtime::spawn_blocking(move || shared.state_view().engine.setup_required)
            .await
            .map_err(|err| format!("Desktop state failed: {err}"))?;
    if window.label() != "status" || !setup_required {
        return Err("Setup is no longer required.".into());
    }
    let mut url = window.url().map_err(|e| e.to_string())?;
    url.set_query(None);
    let main = window
        .app_handle()
        .get_webview_window("main")
        .ok_or("Main window unavailable.")?;
    main.navigate(url).map_err(|e| e.to_string())?;
    show_main_window(window.app_handle());
    Ok(())
}

#[tauri::command]
async fn desktop_enter_console(controller: State<'_, Shared>) -> Result<String, String> {
    let shared = Arc::clone(controller.inner());
    tauri::async_runtime::spawn_blocking(move || shared.enter_console_url())
        .await
        .map_err(|err| format!("Console sign-in failed: {err}"))?
}

#[tauri::command]
async fn desktop_open_browser(controller: State<'_, Shared>) -> Result<(), String> {
    let shared = Arc::clone(controller.inner());
    tauri::async_runtime::spawn_blocking(move || shared.open_browser())
        .await
        .map_err(|err| format!("Browser open failed: {err}"))?
}

#[tauri::command]
async fn desktop_open_console(app: AppHandle, controller: State<'_, Shared>) -> Result<(), String> {
    let shared = Arc::clone(controller.inner());
    let url = tauri::async_runtime::spawn_blocking(move || shared.enter_console_url())
        .await
        .map_err(|err| format!("Console sign-in failed: {err}"))??;
    show_main_window(&app);
    let window = app
        .get_webview_window("main")
        .ok_or_else(|| "The main launcher window is unavailable.".to_string())?;
    window
        .navigate(
            Url::parse(&url)
                .map_err(|_| "The launcher returned an invalid console URL.".to_string())?,
        )
        .map_err(|err| format!("Could not open the launcher console: {err}"))?;
    let _ = window.set_focus();
    Ok(())
}

#[tauri::command]
async fn desktop_open_logs(controller: State<'_, Shared>) -> Result<(), String> {
    let shared = Arc::clone(controller.inner());
    tauri::async_runtime::spawn_blocking(move || shared.open_logs())
        .await
        .map_err(|err| format!("Log folder open failed: {err}"))?
}

#[tauri::command]
async fn desktop_open_downloads(controller: State<'_, Shared>) -> Result<(), String> {
    let shared = Arc::clone(controller.inner());
    tauri::async_runtime::spawn_blocking(move || shared.open_downloads())
        .await
        .map_err(|err| format!("Download folder open failed: {err}"))?
}

#[tauri::command]
async fn desktop_install_service(controller: State<'_, Shared>) -> Result<DesktopView, String> {
    let shared: Shared = Arc::clone(controller.inner());
    tauri::async_runtime::spawn_blocking(move || shared.install_service_view())
        .await
        .map_err(|err| format!("Service installation failed: {err}"))?
}

#[tauri::command]
async fn desktop_quit(
    app: AppHandle,
    controller: State<'_, Shared>,
    choice: String,
    engine_pid: Option<u32>,
) -> Result<(), String> {
    let choice = service_choice(&choice)?;
    let shared: Shared = Arc::clone(controller.inner());
    let result = tauri::async_runtime::spawn_blocking(move || shared.quit(choice, engine_pid))
        .await
        .map_err(|err| format!("Quit failed: {err}"))?;
    result?;
    controller.mark_exit_allowed();
    app.exit(0);
    Ok(())
}

#[tauri::command]
fn desktop_open_quit(app: AppHandle) -> Result<(), String> {
    show_quit_window(&app)
}

#[tauri::command]
fn desktop_open_status(app: AppHandle) -> Result<(), String> {
    show_status_window(&app)
}

#[tauri::command]
async fn desktop_check_update(controller: State<'_, Shared>) -> Result<DesktopUpdateCheck, String> {
    let shared: Shared = Arc::clone(controller.inner());
    tauri::async_runtime::spawn_blocking(move || shared.check_update())
        .await
        .map_err(|err| format!("Update check failed: {err}"))?
}

#[tauri::command]
async fn desktop_apply_update(
    app: AppHandle,
    controller: State<'_, Shared>,
    version: String,
    sha256: String,
) -> Result<DesktopUpdateOutcome, String> {
    let shared: Shared = Arc::clone(controller.inner());
    let mut outcome =
        tauri::async_runtime::spawn_blocking(move || shared.apply_update(version, sha256))
            .await
            .map_err(|err| format!("Update failed: {err}"))??;
    if outcome.exiting {
        controller.mark_exit_allowed();
        app.exit(0);
    } else if outcome.message.is_none() {
        outcome.message = Some(
            "Verified update applied. Close and reopen the desktop app to finish switching to the new version."
                .into(),
        );
    }
    Ok(outcome)
}

#[tauri::command]
fn desktop_cancel_quit(app: AppHandle) -> Result<(), String> {
    if let Some(window) = app.get_webview_window("quit") {
        window
            .destroy()
            .map_err(|err| format!("Could not close the quit dialog: {err}"))?;
    }
    Ok(())
}

fn build_tray_menu<R: Runtime, M: Manager<R>>(manager: &M, prefix: &str) -> tauri::Result<Menu<R>> {
    let open = MenuItem::with_id(
        manager,
        format!("{prefix}-open"),
        "Open Neosco Launcher",
        true,
        None::<&str>,
    )?;
    let browser = MenuItem::with_id(
        manager,
        format!("{prefix}-browser"),
        "Open in Browser",
        true,
        None::<&str>,
    )?;
    let status = MenuItem::with_id(
        manager,
        format!("{prefix}-status"),
        "Desktop Status and Service",
        true,
        None::<&str>,
    )?;
    let quit = MenuItem::with_id(
        manager,
        format!("{prefix}-quit"),
        "Quit…",
        true,
        None::<&str>,
    )?;
    let separator = PredefinedMenuItem::separator(manager)?;
    Menu::with_items(manager, &[&open, &browser, &status, &separator, &quit])
}

fn build_app_menu<R: Runtime>(app: &AppHandle<R>) -> tauri::Result<Menu<R>> {
    let open = MenuItem::with_id(
        app,
        "app-open",
        "Open Neosco Launcher",
        true,
        app_menu_accelerator("app-open"),
    )?;
    let browser = MenuItem::with_id(
        app,
        "app-browser",
        "Open in Browser",
        true,
        app_menu_accelerator("app-browser"),
    )?;
    let status = MenuItem::with_id(
        app,
        "app-status",
        "Desktop Status and Service",
        true,
        app_menu_accelerator("app-status"),
    )?;
    let quit = MenuItem::with_id(
        app,
        "app-quit",
        "Quit…",
        true,
        app_menu_accelerator("app-quit"),
    )?;
    let app_separator = PredefinedMenuItem::separator(app)?;
    let launcher_menu = Submenu::with_items(
        app,
        "Neosco Launcher",
        true,
        &[&open, &browser, &status, &app_separator, &quit],
    )?;
    let edit = Submenu::with_items(
        app,
        "Edit",
        true,
        &[
            &PredefinedMenuItem::undo(app, None)?,
            &PredefinedMenuItem::redo(app, None)?,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::cut(app, None)?,
            &PredefinedMenuItem::copy(app, None)?,
            &PredefinedMenuItem::paste(app, None)?,
            &PredefinedMenuItem::select_all(app, None)?,
        ],
    )?;
    let window = Submenu::with_items(
        app,
        "Window",
        true,
        &[
            &PredefinedMenuItem::minimize(app, None)?,
            &PredefinedMenuItem::maximize(app, None)?,
            &PredefinedMenuItem::close_window(app, None)?,
        ],
    )?;
    Menu::with_items(app, &[&launcher_menu, &edit, &window])
}

fn menu_action<R: Runtime>(app: &AppHandle<R>, controller: &Shared, action: &str) {
    match action {
        "open" => show_main_window(app),
        "browser" => {
            let shared = Arc::clone(controller);
            let app_handle = app.clone();
            tauri::async_runtime::spawn_blocking(move || {
                if let Err(err) = shared.open_browser() {
                    shared.set_action_error(Some(err));
                    let _ = show_status_window(&app_handle);
                }
            });
        }
        "status" => {
            if let Err(err) = show_status_window(app) {
                controller.desktop_log(&err);
            }
        }
        "quit" => {
            if let Err(err) = show_quit_window(app) {
                controller.desktop_log(&err);
            }
        }
        _ => {}
    }
}

fn main() {
    let controller: Shared = Arc::new(Controller::new());
    let setup_controller = controller.clone();
    let menu_controller = controller.clone();
    let exit_controller = controller.clone();
    let builder = tauri::Builder::default()
        .manage(controller.clone())
        .menu(build_app_menu)
        .on_menu_event(move |app, event| {
            let id = event.id().as_ref();
            if let Some(action) = id.strip_prefix("app-") {
                menu_action(app, &menu_controller, action);
            }
        })
        .invoke_handler(tauri::generate_handler![
            desktop_prepare,
            desktop_admin_recovery_preview,
            desktop_recover_admin_access,
            desktop_state,
            desktop_control_service,
            desktop_show_setup,
            desktop_enter_console,
            desktop_open_browser,
            desktop_open_console,
            desktop_open_logs,
            desktop_open_downloads,
            desktop_install_service,
            desktop_quit,
            desktop_open_quit,
            desktop_open_status,
            desktop_check_update,
            desktop_apply_update,
            desktop_cancel_quit
        ])
        .setup(move |app| {
            let app_handle = app.handle().clone();
            let main_controller = setup_controller.clone();
            let main_theme = main_controller.theme();
            let main_update_supported = main_controller.desktop_update_supported();
            let main_service_manager = main_controller.service_manager();
            let builder =
                WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
                    .initialization_script(main_init_script(
                        &main_theme,
                        main_update_supported,
                        main_service_manager.as_deref(),
                    ))
                    .title("Neosco Launcher")
                    .inner_size(MAIN_WINDOW_SIZE.0, MAIN_WINDOW_SIZE.1)
                    .min_inner_size(720.0, 520.0)
                    .center();
            let main =
                apply_window_handlers(builder, main_controller.clone(), Some(app_handle.clone()))
                    .build()
                    .map_err(|err| format!("Could not create the main window: {err}"))?;

            let menu = build_tray_menu(app, "tray")?;
            let tray_controller = setup_controller.clone();
            let mut tray_builder = TrayIconBuilder::with_id("neosco-launcher-tray")
                .menu(&menu)
                .tooltip("Neosco Launcher")
                .show_menu_on_left_click(false)
                .on_menu_event(move |app, event| {
                    let id = event.id().as_ref();
                    if let Some(action) = id.strip_prefix("tray-") {
                        menu_action(app, &tray_controller, action);
                    }
                })
                .on_tray_icon_event(move |tray, event| match event {
                    TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    }
                    | TrayIconEvent::DoubleClick {
                        button: MouseButton::Left,
                        ..
                    } => show_main_window(tray.app_handle()),
                    _ => {}
                });
            if let Some(icon) = app.default_window_icon() {
                tray_builder = tray_builder.icon(icon.clone());
            }
            // The Linux appindicator crate panics when no system tray library
            // is available. Treat that as an explicit no-tray platform so
            // closing the window opens the quit prompt instead of hiding an
            // unreachable process.
            let previous_hook = std::panic::take_hook();
            std::panic::set_hook(Box::new(|_| {}));
            let tray_result =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| tray_builder.build(app)));
            std::panic::set_hook(previous_hook);
            let tray_available = match tray_result {
                Ok(Ok(_)) => true,
                Ok(Err(err)) => {
                    setup_controller.desktop_log(&format!("tray unavailable: {err}"));
                    false
                }
                Err(_) => {
                    setup_controller
                        .desktop_log("tray unavailable: system tray library is not present");
                    false
                }
            };
            setup_controller.set_tray_available(tray_available);

            let close_app = app_handle.clone();
            let close_controller = setup_controller.clone();
            main.on_window_event(move |event| {
                if let WindowEvent::CloseRequested { api, .. } = event {
                    if close_controller.tray_available() {
                        api.prevent_close();
                        if let Some(window) = close_app.get_webview_window("main") {
                            let _ = window.hide();
                        }
                    } else {
                        api.prevent_close();
                        if let Err(err) = show_quit_window(&close_app) {
                            close_controller.desktop_log(&err);
                        }
                    }
                }
            });
            Ok(())
        });
    let app = builder
        .build(tauri::generate_context!())
        .expect("error while building Neosco Launcher desktop");
    app.run(move |app_handle, event| {
        if let RunEvent::ExitRequested { api, code, .. } = event {
            if code.is_none() && !exit_controller.exit_allowed() {
                api.prevent_exit();
                if let Err(err) = show_quit_window(app_handle) {
                    exit_controller.desktop_log(&err);
                }
            }
        } else {
            #[cfg(target_os = "macos")]
            if matches!(event, RunEvent::Reopen { .. }) {
                show_main_window(app_handle);
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlapping_exports_reserve_distinct_paths_before_files_exist() {
        let controller = Controller::new();
        let dir = std::env::temp_dir().join(format!("neosco-overlap-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        controller.inner.lock().unwrap().downloads_dir = Some(dir.clone());
        let first = controller
            .begin_download("blob:first", Some("export.json"))
            .unwrap();
        let second = controller
            .begin_download("blob:second", Some("export.json"))
            .unwrap();
        let second_done = controller
            .finish_download("blob:second", true, None)
            .unwrap();
        let first_done = controller
            .finish_download("blob:first", false, None)
            .unwrap();
        assert_eq!(second_done.path, second.to_string_lossy());
        assert_eq!(first_done.path, first.to_string_lossy());
        assert!(first_done.error.is_some());
        assert!(controller
            .finish_download("blob:unknown", true, None)
            .is_none());
        let next = controller
            .begin_download("blob:next", Some("export.json"))
            .unwrap();
        assert_eq!(next, first);
        std::fs::remove_dir(&dir).unwrap();
        assert_eq!(first, dir.join("export.json"));
        assert_eq!(second, dir.join("export (1).json"));
    }

    #[test]
    fn desktop_windows_fit_standard_laptop_viewport() {
        assert_eq!(MAIN_WINDOW_SIZE, (1120.0, 700.0));
        assert_eq!(STATUS_WINDOW_SIZE, (740.0, 660.0));
        assert_eq!(QUIT_WINDOW_SIZE, (560.0, 530.0));
        for (width, height) in [MAIN_WINDOW_SIZE, STATUS_WINDOW_SIZE, QUIT_WINDOW_SIZE] {
            assert!(width <= 1366.0);
            assert!(height <= 700.0);
        }
    }

    #[test]
    fn app_menu_accelerators_cover_all_shell_actions() {
        assert_eq!(app_menu_accelerator("app-open"), Some("CmdOrCtrl+O"));
        assert_eq!(app_menu_accelerator("app-browser"), Some("CmdOrCtrl+B"));
        assert_eq!(
            app_menu_accelerator("app-status"),
            Some("CmdOrCtrl+Shift+S")
        );
        assert_eq!(app_menu_accelerator("app-quit"), Some("CmdOrCtrl+Q"));
        assert_eq!(app_menu_accelerator("unknown"), None);
    }

    #[test]
    fn theme_normalization_persistence_and_view_propagation() {
        assert_eq!(normalize_theme("light"), "light");
        assert_eq!(normalize_theme("dark"), "dark");
        assert_eq!(normalize_theme("system"), "system");
        assert_eq!(normalize_theme(" dark "), "dark");
        assert_eq!(normalize_theme("unexpected"), "system");

        let dir = std::env::temp_dir().join(format!("neosco-theme-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let paths = EnginePaths::new(
            dir.clone(),
            PathBuf::from("neosco-launcher"),
            "20000".into(),
        );
        let controller = Controller::new();
        controller.inner.lock().unwrap().paths = Some(paths.clone());

        assert_eq!(controller.set_theme("dark"), "dark");
        assert_eq!(controller.theme(), "dark");
        assert_eq!(controller.state_view().theme, "dark");
        assert_eq!(load_persisted_theme(Some(&paths)), "dark");

        assert_eq!(controller.set_theme("light"), "light");
        assert_eq!(load_persisted_theme(Some(&paths)), "light");

        assert_eq!(controller.set_theme("invalid"), "system");
        assert_eq!(controller.state_view().theme, "system");
        assert_eq!(load_persisted_theme(Some(&paths)), "system");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn main_init_script_exposes_structured_bridge_and_legacy_flag() {
        let supported = main_init_script("dark", true, Some("launchd"));
        assert!(supported.contains("window.__NEOSCO_DESKTOP__ = true;"));
        assert!(supported.contains("window.__NEOSCO_DESKTOP_BRIDGE__ = {"));
        assert!(supported.contains("desktopUpdateSupported: true"));
        assert!(supported.contains("serviceManager: \"launchd\""));
        assert!(supported.contains("openDesktopUpdater: function()"));
        assert!(supported.contains("neosco-desktop-update-handoff-result"));

        let linux = main_init_script("system", false, None);
        assert!(linux.contains("window.__NEOSCO_DESKTOP__ = true;"));
        assert!(linux.contains("desktopUpdateSupported: false"));
        assert!(linux.contains("serviceManager: null"));
    }

    #[test]
    fn desktop_update_navigation_validates_origin_and_reports_handoff_failures() {
        let engine_origin = "http://127.0.0.1:20000";
        let foreign_url = Url::parse("https://evil.example/neosco-launcher/desktop/update?id=u1")
            .expect("valid url");
        let mut called = false;
        let foreign =
            handle_desktop_update_navigation(&foreign_url, Some(engine_origin), true, || {
                called = true;
                Ok(())
            });
        assert!(foreign.is_none());
        assert!(!called);

        let local_url = Url::parse("http://127.0.0.1:20000/neosco-launcher/desktop/update?id=u2")
            .expect("valid url");
        let unsupported =
            handle_desktop_update_navigation(&local_url, Some(engine_origin), false, || {
                called = true;
                Ok(())
            })
            .expect("local origin accepted");
        assert!(!called);
        assert_eq!(unsupported.1.as_deref(), Some("u2"));
        assert!(unsupported.2.is_err());

        let failed =
            handle_desktop_update_navigation(&local_url, Some(engine_origin), true, || {
                Err("Could not open the desktop status window: display unavailable".into())
            })
            .expect("local origin accepted");
        assert_eq!(failed.0, engine_origin);
        assert_eq!(failed.1.as_deref(), Some("u2"));
        let err_script =
            format_desktop_update_handoff_result_script(failed.1.as_deref(), &failed.2)
                .expect("script formatted");
        assert!(err_script.contains("\"id\":\"u2\""));
        assert!(err_script.contains("\"ok\":false"));
        assert!(err_script.contains("Could not open the desktop status window"));

        let ok = handle_desktop_update_navigation(&local_url, Some(engine_origin), true, || Ok(()))
            .expect("local origin accepted");
        let ok_script = format_desktop_update_handoff_result_script(ok.1.as_deref(), &ok.2)
            .expect("script formatted");
        assert!(ok_script.contains("\"id\":\"u2\""));
        assert!(ok_script.contains("\"ok\":true"));
    }

    #[test]
    fn desktop_update_impact_reports_exit_and_service_restart_metadata() {
        let paths = fallback_paths();
        let mut mac_service = failed_state(&paths, String::new());
        mac_service.phase = DesktopPhase::Ready;
        mac_service.service_mode = true;
        mac_service.service_manager = Some("launchd".into());
        let impact = DesktopUpdateImpact::for_state(&mac_service);
        assert!(impact.will_exit_desktop);
        assert!(impact.restarts_service);
        assert!(impact.disconnects_sessions);
        assert!(impact.requires_admin_prompt);
        assert!(impact.summary.contains("desktop app will exit"));
        assert!(impact
            .acknowledgment_label
            .contains("host service will restart"));

        let mut stopped = mac_service.clone();
        stopped.phase = DesktopPhase::ServiceStopped;
        let stopped_impact = DesktopUpdateImpact::for_state(&stopped);
        assert!(stopped_impact.will_exit_desktop);
        assert!(!stopped_impact.restarts_service);
        assert!(stopped_impact.summary.contains("remains stopped"));
        assert!(stopped_impact.summary.contains("desktop app will exit"));

        let mut user_mode = failed_state(&paths, String::new());
        user_mode.phase = DesktopPhase::Ready;
        let user_impact = DesktopUpdateImpact::for_state(&user_mode);
        assert!(user_impact.will_exit_desktop);
        assert!(!user_impact.restarts_service);
        assert!(user_impact.disconnects_sessions);
    }

    #[test]
    fn concurrent_begin_download_reserves_distinct_paths_and_retries_on_conflict() {
        use std::collections::HashSet;
        use std::sync::Barrier;

        let dir = std::env::temp_dir().join(format!(
            "neosco-concurrent-downloads-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let controller = Arc::new(Controller::new());
        controller.inner.lock().unwrap().downloads_dir = Some(dir.clone());

        let threads = 16usize;
        let barrier = Arc::new(Barrier::new(threads));
        let mut handles = Vec::with_capacity(threads);
        for i in 0..threads {
            let ctrl = Arc::clone(&controller);
            let bar = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                bar.wait();
                ctrl.begin_download(&format!("blob:concurrent-{i}"), Some("report.csv"))
                    .expect("concurrent download reservation should succeed")
            }));
        }
        let mut seen = HashSet::new();
        for handle in handles {
            let path = handle.join().unwrap();
            let key = path.to_string_lossy().to_ascii_lowercase();
            assert!(
                seen.insert(key),
                "duplicate download path reserved: {path:?}"
            );
        }
        assert_eq!(seen.len(), threads);

        // Deterministically exercise optimistic commit conflict & retry.
        let mut attempts = 0usize;
        let retried = controller
            .begin_download_with("blob:race", Some("race.json"), |d, suggested, reserved| {
                attempts += 1;
                if attempts == 1 {
                    // Simulate another thread committing the first choice while the lock is dropped.
                    let winner = controller
                        .begin_download("blob:winner", Some("race.json"))
                        .expect("winner reservation succeeds");
                    assert_eq!(winner, d.join("race.json"));
                    return winner;
                }
                available_download_path(d, suggested, |candidate| {
                    reserved
                        .iter()
                        .any(|path| path.as_os_str().eq_ignore_ascii_case(candidate.as_os_str()))
                })
            })
            .expect("retry after conflict should succeed");
        assert_eq!(attempts, 2);
        assert_eq!(retried, dir.join("race (1).json"));

        // Verify retry loop is bounded at MAX_PENDING_DOWNLOADS + 1 attempts.
        let existing = controller
            .begin_download("blob:stuck", Some("stuck.json"))
            .unwrap();
        let mut exhausted_attempts = 0usize;
        let err = controller
            .begin_download_with("blob:always-conflicts", Some("stuck.json"), |_, _, _| {
                exhausted_attempts += 1;
                existing.clone()
            })
            .expect_err("persistent conflict must fail after bounded retries");
        assert_eq!(exhausted_attempts, MAX_PENDING_DOWNLOADS + 1);
        assert!(err.contains("concurrent downloads"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn engine_origin_and_state_view_do_not_block_during_download_probe() {
        use std::sync::mpsc;
        use std::time::Duration;

        let dir =
            std::env::temp_dir().join(format!("neosco-download-lockfree-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let controller = Arc::new(Controller::new());
        {
            let mut inner = controller.inner.lock().unwrap();
            inner.downloads_dir = Some(dir.clone());
            inner.discovery = Some(Discovery {
                url: "http://127.0.0.1:20000/neosco-launcher/".into(),
                ..Discovery::default()
            });
        }

        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let worker_controller = Arc::clone(&controller);
        let worker = std::thread::spawn(move || {
            worker_controller
                .begin_download_with(
                    "blob:blocked",
                    Some("export.json"),
                    move |d, s, reserved| {
                        entered_tx.send(()).unwrap();
                        release_rx.recv().unwrap();
                        available_download_path(d, s, |candidate| {
                            reserved.iter().any(|path| {
                                path.as_os_str().eq_ignore_ascii_case(candidate.as_os_str())
                            })
                        })
                    },
                )
                .expect("download reservation should complete after release")
        });

        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("worker should enter probe hook");

        let (read_tx, read_rx) = mpsc::channel();
        let reader_controller = Arc::clone(&controller);
        let reader = std::thread::spawn(move || {
            let origin = reader_controller.engine_origin();
            let view = reader_controller.state_view();
            read_tx.send((origin, view.busy)).unwrap();
        });

        let read_result = read_rx.recv_timeout(Duration::from_millis(500));
        let _ = release_tx.send(());
        let reserved_path = worker.join().unwrap();
        reader.join().unwrap();

        let (origin, busy) = read_result
            .expect("engine_origin and state_view must not block while begin_download probes disk");
        assert_eq!(origin.as_deref(), Some("http://127.0.0.1:20000"));
        assert!(!busy);
        assert_eq!(reserved_path, dir.join("export.json"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn engine_origin_and_state_view_do_not_block_during_prepare_view_path_resolution() {
        use std::sync::mpsc;
        use std::time::Duration;

        let dir =
            std::env::temp_dir().join(format!("neosco-prepare-lockfree-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let controller = Arc::new(Controller::new());
        {
            let mut inner = controller.inner.lock().unwrap();
            inner.paths = Some(EnginePaths::new(
                dir.clone(),
                PathBuf::from("neosco-launcher"),
                "20000".into(),
            ));
            inner.discovery = Some(Discovery {
                url: "http://127.0.0.1:20000/neosco-launcher/".into(),
                ..Discovery::default()
            });
        }

        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let worker_controller = Arc::clone(&controller);
        let worker = std::thread::spawn(move || {
            worker_controller.prepare_view_with(move || {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                Err("simulated slow path resolution failure".into())
            })
        });

        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("worker should enter path resolution hook");

        let (read_tx, read_rx) = mpsc::channel();
        let reader_controller = Arc::clone(&controller);
        let reader = std::thread::spawn(move || {
            let origin = reader_controller.engine_origin();
            let view = reader_controller.state_view();
            read_tx.send((origin, view.busy)).unwrap();
        });

        let read_result = read_rx.recv_timeout(Duration::from_millis(500));
        let _ = release_tx.send(());
        let prepared = worker.join().unwrap();
        reader.join().unwrap();

        let (origin, busy_during_prepare) = read_result.expect(
            "engine_origin and state_view must not block during prepare_view path resolution",
        );
        assert_eq!(origin.as_deref(), Some("http://127.0.0.1:20000"));
        assert!(busy_during_prepare);
        assert!(!prepared.busy);
        assert_eq!(prepared.engine.phase, DesktopPhase::Failed);
        assert!(prepared
            .engine
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("simulated slow path resolution failure"));
        assert!(!controller.state_view().busy);
        assert!(controller.engine_origin().is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prepare_view_resets_busy_on_path_resolution_panic() {
        let controller = Controller::new();
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            controller.prepare_view_with(|| panic!("simulated panic in ensure_paths"))
        }));
        assert!(panicked.is_err());
        assert!(
            !controller.state_view().busy,
            "BusyGuard must reset busy to false if ensure_paths panics"
        );
    }

    #[test]
    fn benchmark_controller_read_latency_under_downloads_and_path_resolution() {
        use std::sync::atomic::AtomicUsize;
        use std::time::{Duration, Instant};

        let dir = std::env::temp_dir().join(format!("neosco-bench-after-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("export.json"), b"0").unwrap();
        for i in 1..500 {
            std::fs::write(dir.join(format!("export ({i}).json")), b"x").unwrap();
        }

        let controller = Arc::new(Controller::new());
        {
            let mut inner = controller.inner.lock().unwrap();
            inner.downloads_dir = Some(dir.clone());
            inner.paths = Some(EnginePaths::new(
                dir.clone(),
                PathBuf::from("neosco-launcher"),
                "20000".into(),
            ));
            inner.discovery = Some(Discovery {
                url: "http://127.0.0.1:20000/neosco-launcher/".into(),
                ..Discovery::default()
            });
        }

        let pct = |samples: &[Duration], p: usize| -> Duration {
            let idx = (samples.len() * p / 100).min(samples.len() - 1);
            samples[idx]
        };

        // Scenario 1: Concurrent N=500 colliding downloads.
        let running = Arc::new(AtomicBool::new(true));
        let worker_done = Arc::new(AtomicUsize::new(0));
        let worker_controller = Arc::clone(&controller);
        let worker_running = Arc::clone(&running);
        let worker_counter = Arc::clone(&worker_done);
        let worker = std::thread::spawn(move || {
            let mut seq = 0usize;
            while worker_running.load(Ordering::Relaxed) {
                let url = format!("blob:bench-{seq}");
                if worker_controller
                    .begin_download(&url, Some("export.json"))
                    .is_ok()
                {
                    let _ = worker_controller.finish_download(&url, true, None);
                }
                seq += 1;
                worker_counter.store(seq, Ordering::Relaxed);
            }
        });

        while worker_done.load(Ordering::Relaxed) == 0 {
            std::thread::yield_now();
        }

        let mut origin_latencies = Vec::with_capacity(200);
        let mut state_latencies = Vec::with_capacity(200);
        for _ in 0..200 {
            let t0 = Instant::now();
            let origin = controller.engine_origin();
            origin_latencies.push(t0.elapsed());
            assert_eq!(origin.as_deref(), Some("http://127.0.0.1:20000"));
            std::thread::sleep(Duration::from_micros(100));

            let t1 = Instant::now();
            let _view = controller.state_view();
            state_latencies.push(t1.elapsed());
            std::thread::sleep(Duration::from_micros(100));
        }

        running.store(false, Ordering::Relaxed);
        worker.join().unwrap();

        origin_latencies.sort();
        state_latencies.sort();
        let origin_p95 = pct(&origin_latencies, 95);
        let state_p95 = pct(&state_latencies, 95);
        println!(
            "AFTER downloads (N=500 colliding files, {} iterations): engine_origin p50={:?} p95={:?} max={:?} | state_view p50={:?} p95={:?} max={:?}",
            worker_done.load(Ordering::Relaxed),
            pct(&origin_latencies, 50),
            origin_p95,
            *origin_latencies.last().unwrap(),
            pct(&state_latencies, 50),
            state_p95,
            *state_latencies.last().unwrap(),
        );
        assert!(
            origin_p95 < Duration::from_millis(1),
            "engine_origin p95 exceeded 1ms during colliding downloads: {origin_p95:?}"
        );
        assert!(
            state_p95 < Duration::from_millis(1),
            "state_view p95 exceeded 1ms during colliding downloads: {state_p95:?}"
        );

        // Scenario 2: Simulated slow path resolution in prepare_view (25ms).
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let prepare_controller = Arc::clone(&controller);
        let prepare_worker = std::thread::spawn(move || {
            prepare_controller.prepare_view_with(move || {
                entered_tx.send(()).unwrap();
                std::thread::sleep(Duration::from_millis(25));
                Err("simulated slow path scan".into())
            })
        });
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("prepare_view worker should enter path resolution");

        let mut slow_origin = Vec::with_capacity(50);
        let mut slow_state = Vec::with_capacity(50);
        for _ in 0..50 {
            let t0 = Instant::now();
            let _ = controller.engine_origin();
            slow_origin.push(t0.elapsed());

            let t1 = Instant::now();
            let _ = controller.state_view();
            slow_state.push(t1.elapsed());

            std::thread::sleep(Duration::from_micros(200));
        }
        let _ = prepare_worker.join().unwrap();

        slow_origin.sort();
        slow_state.sort();
        let slow_origin_p95 = pct(&slow_origin, 95);
        let slow_state_p95 = pct(&slow_state, 95);
        println!(
            "AFTER slow path resolution (25ms): engine_origin p50={:?} p95={:?} max={:?} | state_view p50={:?} p95={:?} max={:?}",
            pct(&slow_origin, 50),
            slow_origin_p95,
            *slow_origin.last().unwrap(),
            pct(&slow_state, 50),
            slow_state_p95,
            *slow_state.last().unwrap(),
        );
        assert!(
            slow_origin_p95 < Duration::from_millis(1),
            "engine_origin p95 exceeded 1ms during slow path resolution: {slow_origin_p95:?}"
        );
        assert!(
            slow_state_p95 < Duration::from_millis(1),
            "state_view p95 exceeded 1ms during slow path resolution: {slow_state_p95:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
