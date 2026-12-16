#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use neosco_launcher_desktop::discovery::Discovery;
use neosco_launcher_desktop::downloads::{
    available_download_path, navigation_is_external, new_window_is_external,
    suggested_name_from_url, DownloadRecord,
};
use neosco_launcher_desktop::lifecycle::{
    control_service, enter_console, failed_state, inspect_engine, inspect_service, install_service,
    open_in_browser, prepare_engine, preview_admin_recovery, quit_engine, recover_admin_access,
    AdminRecoveryPreview, AdminRecoveryResult, DesktopPhase, EnginePaths, EngineProcess, Host,
    Prepared, QuitChoice, ServiceAction,
};
use neosco_launcher_desktop::system_host::{
    default_data_dir, ensure_paths, preferred_public_port, write_desktop_log, SystemHost,
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem, Submenu};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::webview::{DownloadEvent, NewWindowResponse};
#[cfg(target_os = "macos")]
use tauri::RunEvent;
use tauri::{
    AppHandle, Manager, Runtime, State, Webview, WebviewUrl, WebviewWindowBuilder, WindowEvent,
};
use url::Url;

const SERVICE_EXPLANATION: &str = "User mode runs the engine as your desktop session; quitting or logging out can end it. Service mode installs the single neosco-launcher native service so it starts at boot under systemd, launchd or the Windows Service Control Manager and re-adopts applications across restarts and upgrades. Installing a service requires administrator privileges and stops this user-mode engine without stopping applications.";

type Shared = Arc<Controller>;

struct PendingDownload {
    url: String,
    path: PathBuf,
    suggested: String,
}

struct Inner {
    paths: Option<EnginePaths>,
    init_error: Option<String>,
    host: SystemHost,
    state: Option<Prepared>,
    discovery: Option<Discovery>,
    process: Option<Box<dyn EngineProcess>>,
    tray_available: bool,
    downloads_dir: Option<PathBuf>,
    last_download: Option<DownloadRecord>,
    pending_downloads: Vec<PendingDownload>,
    busy: bool,
    action_error: Option<String>,
}

struct Controller {
    inner: Mutex<Inner>,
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
    service_explanation: String,
    action_error: Option<String>,
    desktop_version: String,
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

fn recovery_discovery(inner: &mut Inner) -> Result<(Discovery, EnginePaths), String> {
    if inner.busy {
        return Err("Another desktop operation is in progress.".into());
    }
    let discovery = inner.discovery.clone().ok_or_else(|| {
        "The launcher engine is not running. Check again, then retry.".to_string()
    })?;
    let paths = inner.paths.clone().ok_or("Desktop paths unavailable.")?;
    if inner.host.read_discovery(&paths.runtime_path)?.as_ref() != Some(&discovery)
        || !inner.host.admin_blocked(&discovery)?
    {
        return Err("Engine or access changed. Check status again.".into());
    }
    Ok((discovery, paths))
}

impl Controller {
    fn new() -> Self {
        Self {
            inner: Mutex::new(Inner {
                paths: None,
                init_error: None,
                host: SystemHost::default(),
                state: None,
                discovery: None,
                process: None,
                tray_available: false,
                downloads_dir: downloads_directory(),
                last_download: None,
                pending_downloads: Vec::new(),
                busy: false,
                action_error: None,
            }),
        }
    }

    fn set_tray_available(&self, available: bool) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.tray_available = available;
        }
    }

    fn tray_available(&self) -> bool {
        self.inner
            .lock()
            .map(|inner| inner.tray_available)
            .unwrap_or(false)
    }

    fn desktop_log(&self, message: &str) {
        if let Ok(inner) = self.inner.lock() {
            if let Some(paths) = &inner.paths {
                write_desktop_log(paths, message);
            }
        }
    }

    fn set_action_error(&self, message: Option<String>) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.action_error = message;
        }
    }

    fn engine_origin(&self) -> Option<String> {
        let inner = self.inner.lock().ok()?;
        let discovery = inner.discovery.as_ref()?;
        let url = Url::parse(&discovery.url).ok()?;
        Some(url.origin().ascii_serialization())
    }

    fn build_view(inner: &Inner, include_sensitive: bool) -> DesktopView {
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
        DesktopView {
            engine,
            tray_available: inner.tray_available,
            downloads_dir: inner
                .downloads_dir
                .as_ref()
                .map(|path| path.to_string_lossy().to_string()),
            last_download: inner.last_download.clone(),
            busy: inner.busy,
            service_install_allowed,
            service_explanation: SERVICE_EXPLANATION.into(),
            action_error: inner.action_error.clone(),
            desktop_version: env!("CARGO_PKG_VERSION").into(),
        }
    }

    fn state_view(&self) -> DesktopView {
        match self.inner.lock() {
            Ok(inner) => Self::build_view(&inner, false),
            Err(_) => {
                let paths = fallback_paths();
                DesktopView {
                    engine: failed_state(&paths, "Desktop state lock is unavailable.".into()),
                    tray_available: false,
                    downloads_dir: None,
                    last_download: None,
                    busy: false,
                    service_install_allowed: false,
                    service_explanation: SERVICE_EXPLANATION.into(),
                    action_error: None,
                    desktop_version: env!("CARGO_PKG_VERSION").into(),
                }
            }
        }
    }

    fn prepare_view(&self) -> DesktopView {
        let mut inner = match self.inner.lock() {
            Ok(inner) => inner,
            Err(_) => return self.state_view(),
        };
        if inner.busy {
            return Self::build_view(&inner, true);
        }
        inner.busy = true;
        inner.action_error = None;
        let paths = match ensure_paths() {
            Ok(paths) => {
                inner.paths = Some(paths.clone());
                inner.init_error = None;
                paths
            }
            Err(err) => {
                let paths = inner.paths.clone().unwrap_or_else(fallback_paths);
                inner.paths = Some(paths.clone());
                inner.init_error = Some(err.clone());
                let state = failed_state(&paths, format!("Bundled engine is unavailable: {err}"));
                inner.state = Some(state);
                inner.discovery = None;
                inner.process = None;
                inner.busy = false;
                write_desktop_log(&paths, &format!("engine binary resolution failed: {err}"));
                return Self::build_view(&inner, true);
            }
        };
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
        let outcome = prepare_engine(&mut inner.host, &paths);
        let mut state = outcome.state;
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
        let summary = format!(
            "prepare phase={:?} expected={} running={:?} owned={} error={:?}",
            state.phase,
            state.expected_version,
            state.running_version,
            state.engine_owned,
            state.error
        );
        write_desktop_log(&paths, &summary);
        inner.state = Some(state);
        inner.busy = false;
        Self::build_view(&inner, true)
    }

    fn inspect(&self) -> Result<DesktopView, String> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| "Desktop state unavailable.")?;
        if inner.busy {
            return Ok(Self::build_view(&inner, false));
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
            return Ok(Self::build_view(&inner, false));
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
        Ok(Self::build_view(&inner, false))
    }

    fn service_view(&self, request: Option<ServiceRequest>) -> Result<DesktopView, String> {
        let lock = || {
            self.inner
                .lock()
                .map_err(|_| "Desktop state lock is unavailable.".to_string())
        };
        let mut inner = lock()?;
        let current = inner.state.as_ref().filter(|s| {
            s.service_manager.as_deref() == Some("launchd")
                && s.desktop_managed
                && (!s.service_actions.is_empty() || s.phase == DesktopPhase::Failed)
        });
        if request.is_none() && (inner.busy || current.is_none()) {
            return Ok(Self::build_view(&inner, false));
        }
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
        let mut host = inner.host.clone();
        inner.busy = true;
        drop(inner);

        // Keep window events and state reads responsive during the native prompt.
        let mut failure = None;
        let result = if let Some(req) = request {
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
        } else {
            inspect_service(&mut host, &paths)
        };

        let mut inner = lock()?;
        inner.busy = false;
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
        Ok(Self::build_view(&inner, false))
    }

    fn admin_recovery_preview(&self) -> Result<AdminRecoveryPreview, String> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| "Desktop state lock is unavailable.".to_string())?;
        let (discovery, _) = recovery_discovery(&mut inner)?;
        preview_admin_recovery(&mut inner.host, &discovery)
    }

    fn recover_admin_access(&self, reset: bool) -> Result<AdminRecoveryResult, String> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| "Desktop state lock is unavailable.".to_string())?;
        let (discovery, _) = recovery_discovery(&mut inner)?;
        recover_admin_access(&mut inner.host, &discovery, reset)
    }

    fn enter_console_url(&self) -> Result<String, String> {
        let mut inner = self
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
        enter_console(&mut inner.host, &discovery, state.setup_required)
    }

    fn open_browser(&self) -> Result<(), String> {
        let mut inner = self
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
        let mut opener = |url: &str| {
            open::that(url).map_err(|err| format!("Could not open the system browser: {err}"))
        };
        let result = open_in_browser(&mut inner.host, &discovery, &mut opener);
        if let Some(paths) = &inner.paths {
            write_desktop_log(
                paths,
                &format!(
                    "open browser result={}",
                    if result.is_ok() { "ok" } else { "failed" }
                ),
            );
        }
        inner.action_error = result.as_ref().err().cloned();
        result
    }

    fn open_logs(&self) -> Result<(), String> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| "Desktop state lock is unavailable.".to_string())?;
        let paths = inner.paths.clone().unwrap_or_else(fallback_paths);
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
        let inner = self
            .inner
            .lock()
            .map_err(|_| "Desktop state lock is unavailable.".to_string())?;
        let dir = inner
            .downloads_dir
            .clone()
            .ok_or_else(|| "No user download directory is available.".to_string())?;
        std::fs::create_dir_all(&dir)
            .map_err(|err| format!("Could not create the download directory: {err}"))?;
        open::that(&dir).map_err(|err| format!("Could not open the download directory: {err}"))
    }

    fn install_service_view(&self) -> Result<DesktopView, String> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| "Desktop state lock is unavailable.".to_string())?;
        if inner.busy {
            return Err("Another desktop engine operation is still running.".into());
        }
        inner.busy = true;
        let paths = inner.paths.clone().ok_or_else(|| {
            inner.busy = false;
            "The desktop engine paths are not configured.".to_string()
        })?;
        let expected = inner
            .state
            .as_ref()
            .map(|state| state.expected_version.clone())
            .unwrap_or_default();
        let discovery = inner.discovery.clone();
        let result = install_service(&mut inner.host, &paths, discovery.as_ref(), &expected);
        inner.busy = false;
        match result {
            Ok(outcome) => {
                inner.state = Some(outcome.state);
                inner.discovery = outcome.discovery;
                if let Some(process) = inner.process.take() {
                    drop(process);
                }
                write_desktop_log(&paths, "host service installed and ready");
                Ok(Self::build_view(&inner, false))
            }
            Err(err) => {
                let recovery = prepare_engine(&mut inner.host, &paths);
                inner.state = Some(recovery.state);
                inner.discovery = recovery.discovery;
                inner.process = recovery.process;
                write_desktop_log(&paths, &format!("host service install failed: {err}"));
                inner.action_error = Some(err.clone());
                Err(err)
            }
        }
    }

    fn quit(&self, choice: QuitChoice, reviewed_pid: Option<u32>) -> Result<(), String> {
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
        let mut host = inner.host.clone();
        drop(inner);
        let result = quit_engine(&mut host, &paths, discovery.as_ref(), owned, choice.clone());
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| "Desktop state lock is unavailable.")?;
        inner.busy = false;
        if let Err(err) = &result {
            write_desktop_log(&paths, &format!("quit {choice:?} failed: {err}"));
        } else {
            // Dropping the handle never kills a detached engine. Stop-apps
            // already requested graceful shutdown for a desktop-owned engine.
            inner.process.take();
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

    fn begin_download(
        &self,
        url: &str,
        initial: Option<&str>,
    ) -> Result<(PathBuf, String), String> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| "Desktop state lock is unavailable.".to_string())?;
        let dir = inner
            .downloads_dir
            .clone()
            .ok_or_else(|| "No user-visible download directory is available.".to_string())?;
        std::fs::create_dir_all(&dir)
            .map_err(|err| format!("Could not create the download directory: {err}"))?;
        let initial = initial.map(str::trim).filter(|value| !value.is_empty());
        let suggested = match initial {
            Some(value) => value.to_string(),
            None => suggested_name_from_url(url),
        };
        let path = available_download_path(&dir, &suggested, |candidate| {
            inner.pending_downloads.iter().any(|item| {
                item.path
                    .as_os_str()
                    .eq_ignore_ascii_case(candidate.as_os_str())
            })
        });
        let record = DownloadRecord {
            path: path.to_string_lossy().to_string(),
            suggested_name: suggested.clone(),
            success: None,
            error: None,
            at: now_seconds(),
        };
        inner.pending_downloads.push(PendingDownload {
            url: url.to_string(),
            path: path.clone(),
            suggested: suggested.clone(),
        });
        inner.last_download = Some(record);
        Ok((path, suggested))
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
            .and_then(|path| pending.iter().position(|item| item.path == path))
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
            let _ = open::that(url.as_str());
        }
        return false;
    }
    if url.scheme() == "mailto" || url.scheme() == "tel" {
        let _ = open::that(url.as_str());
        return false;
    }
    true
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
                Ok((path, _suggested)) => {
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

// Keep the native picker outside the remote console's IPC permissions.
// Only return the choice to the original, local application editor.
fn choose_site_folder<R: Runtime>(app: AppHandle<R>, origin: String) {
    tauri::async_runtime::spawn_blocking(move || {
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
        let Some(folder) = rfd::FileDialog::new()
            .set_title("Select a public site folder")
            .pick_folder()
        else {
            return;
        };
        let (Ok(location), Ok(path)) = (
            serde_json::to_string(url.as_str()),
            serde_json::to_string(&folder),
        ) else {
            return;
        };
        let _ = main.eval(format!("if (location.href === {location}) window.dispatchEvent(new CustomEvent('neosco-site-folder', {{detail: {path}}}))"));
    });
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
                        choose_site_folder(app.clone(), origin);
                    }
                }
                return false;
            }
            allow_navigation(url, &nav_controller, main_app.is_some())
        })
        .on_new_window(move |url, _features| {
            if new_window_is_external(url.as_str()) {
                let _ = open::that(url.as_str());
            }
            NewWindowResponse::Deny
        })
        .on_download(move |webview, event| {
            handle_download(webview, download_controller.clone(), event)
        })
}

fn show_main_window<R: Runtime>(app: &AppHandle<R>) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

fn show_status_window<R: Runtime>(app: &AppHandle<R>) -> Result<(), String> {
    if let Some(window) = app.get_webview_window("status") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
        return Ok(());
    }
    let controller = app.state::<Shared>().inner().clone();
    let builder = WebviewWindowBuilder::new(
        app,
        "status",
        WebviewUrl::App("index.html?mode=status".into()),
    )
    .title("Neosco Launcher Desktop")
    .inner_size(780.0, 780.0)
    .min_inner_size(560.0, 520.0);
    apply_window_handlers(builder, controller, None)
        .build()
        .map_err(|err| format!("Could not open the desktop status window: {err}"))?;
    Ok(())
}

fn show_quit_window<R: Runtime>(app: &AppHandle<R>) -> Result<(), String> {
    if let Some(window) = app.get_webview_window("quit") {
        let _ = window.show();
        let _ = window.set_focus();
        return Ok(());
    }
    let controller = app.state::<Shared>().inner().clone();
    let builder =
        WebviewWindowBuilder::new(app, "quit", WebviewUrl::App("index.html?mode=quit".into()))
            .title("Quit Neosco Launcher")
            .inner_size(560.0, 530.0)
            .min_inner_size(460.0, 340.0)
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
    if !refresh_service.unwrap_or(false) {
        return Ok(controller.state_view());
    }
    let shared = Arc::clone(controller.inner());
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
    let view = tauri::async_runtime::spawn_blocking(move || shared.service_view(Some(request)))
        .await
        .map_err(|err| format!("Service operation failed: {err}"))??;
    // The status window never receives setup credentials or sign-in URLs.
    // Reload the main shell so it leaves any stale console session behind.
    if window.label() == "status" && view.action_error.is_none() {
        if let Some(main) = window.app_handle().get_webview_window("main") {
            let mut url = window.url().map_err(|err| err.to_string())?;
            if url.scheme() == "tauri" && url.host_str() == Some("localhost") {
                url.set_query(None);
                main.navigate(url)
                    .map_err(|err| format!("Check the main window: {err}"))?;
            }
        }
    }
    Ok(view)
}

#[tauri::command]
fn desktop_show_setup(
    window: tauri::WebviewWindow,
    controller: State<'_, Shared>,
) -> Result<(), String> {
    if window.label() != "status" || !controller.state_view().engine.setup_required {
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
fn desktop_enter_console(controller: State<'_, Shared>) -> Result<String, String> {
    controller.enter_console_url()
}

#[tauri::command]
fn desktop_open_browser(controller: State<'_, Shared>) -> Result<(), String> {
    controller.open_browser()
}

#[tauri::command]
fn desktop_open_console(app: AppHandle, controller: State<'_, Shared>) -> Result<(), String> {
    let url = controller.enter_console_url()?;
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
fn desktop_open_logs(controller: State<'_, Shared>) -> Result<(), String> {
    controller.open_logs()
}

#[tauri::command]
fn desktop_open_downloads(controller: State<'_, Shared>) -> Result<(), String> {
    controller.open_downloads()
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
    let open = MenuItem::with_id(app, "app-open", "Open Neosco Launcher", true, None::<&str>)?;
    let browser = MenuItem::with_id(app, "app-browser", "Open in Browser", true, None::<&str>)?;
    let status = MenuItem::with_id(
        app,
        "app-status",
        "Desktop Status and Service",
        true,
        None::<&str>,
    )?;
    let quit = MenuItem::with_id(app, "app-quit", "Quit…", true, None::<&str>)?;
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
            if let Err(err) = controller.open_browser() {
                controller.set_action_error(Some(err));
                let _ = show_status_window(app);
            }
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
            desktop_cancel_quit
        ])
        .setup(move |app| {
            let app_handle = app.handle().clone();
            let main_controller = setup_controller.clone();
            let builder =
                WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
                    .initialization_script("window.__NEOSCO_DESKTOP__ = true;")
                    .title("Neosco Launcher")
                    .inner_size(1180.0, 780.0)
                    .min_inner_size(720.0, 520.0);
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
        #[cfg(target_os = "macos")]
        {
            if matches!(event, RunEvent::Reopen { .. }) {
                show_main_window(app_handle);
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (app_handle, event);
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
        let (first, _) = controller
            .begin_download("blob:first", Some("export.json"))
            .unwrap();
        let (second, _) = controller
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
        let (next, _) = controller
            .begin_download("blob:next", Some("export.json"))
            .unwrap();
        assert_eq!(next, first);
        std::fs::remove_dir(&dir).unwrap();
        assert_eq!(first, dir.join("export.json"));
        assert_eq!(second, dir.join("export (1).json"));
    }
}
