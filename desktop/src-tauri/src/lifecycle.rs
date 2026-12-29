use crate::discovery::{validate_discovery, Discovery};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};
use url::Url;

mod mac_service;
pub use mac_service::{control_service, inspect_service, ServiceAction};

pub const DEFAULT_STARTUP_TIMEOUT: Duration = Duration::from_secs(15);
pub const DEFAULT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(15);
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(100);
pub const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(3);
const INITIAL_POLL_BACKOFF: Duration = Duration::from_millis(10);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PollBackoff {
    next: Duration,
    max: Duration,
}

impl PollBackoff {
    pub fn new(max_interval: Duration) -> Self {
        Self {
            next: INITIAL_POLL_BACKOFF.min(max_interval),
            max: max_interval,
        }
    }

    pub fn next_delay(&mut self, remaining: Duration) -> Duration {
        let delay = self.next.min(remaining);
        self.next = self.next.saturating_mul(2).min(self.max);
        delay
    }

    pub fn sleep(&mut self, remaining: Duration) {
        let delay = self.next_delay(remaining);
        if !delay.is_zero() {
            thread::sleep(delay);
        }
    }
}

#[derive(Clone, Debug)]
pub struct Timeouts {
    pub startup: Duration,
    pub shutdown: Duration,
    pub poll: Duration,
    pub http: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            startup: DEFAULT_STARTUP_TIMEOUT,
            shutdown: DEFAULT_SHUTDOWN_TIMEOUT,
            poll: DEFAULT_POLL_INTERVAL,
            http: DEFAULT_HTTP_TIMEOUT,
        }
    }
}

#[derive(Clone, Debug)]
pub struct EnginePaths {
    pub data_dir: PathBuf,
    pub engine_binary: PathBuf,
    pub runtime_path: PathBuf,
    pub engine_log: PathBuf,
    pub launcher_log: PathBuf,
    pub desktop_log: PathBuf,
    pub preferred_public_port: String,
    pub timeouts: Timeouts,
}

impl EnginePaths {
    pub fn new(data_dir: PathBuf, engine_binary: PathBuf, preferred_public_port: String) -> Self {
        let logs = data_dir.join("logs");
        Self {
            runtime_path: data_dir.join("runtime.json"),
            engine_log: logs.join("desktop-engine.log"),
            launcher_log: logs.join("launcher.log"),
            desktop_log: logs.join("desktop.log"),
            data_dir,
            engine_binary,
            preferred_public_port,
            timeouts: Timeouts::default(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum DesktopPhase {
    Ready,
    ServiceStopped,
    ServiceUnreachable,
    ServiceMismatch,
    PackageMismatch,
    Failed,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum QuitChoice {
    StopApps,
    StopService,
    StopDesktop,
    LeaveRunning,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Prepared {
    pub phase: DesktopPhase,
    pub expected_version: String,
    pub running_version: Option<String>,
    pub match_ok: bool,
    pub engine_url: Option<String>,
    pub public_address: Option<String>,
    pub public_fallback: bool,
    pub preferred_public_port: String,
    pub setup_required: bool,
    pub setup_code: Option<String>,
    pub console_url: Option<String>,
    pub navigate_url: Option<String>,
    pub service_mode: bool,
    #[serde(default)]
    pub service_actions: Vec<ServiceAction>,
    pub service_manager: Option<String>,
    pub owner: Option<String>,
    pub desktop_managed: bool,
    pub engine_owned: bool,
    pub engine_pid: Option<u32>,
    pub logs_dir: String,
    pub engine_log: String,
    pub launcher_log: String,
    pub desktop_log: String,
    pub log_tail: Option<String>,
    pub error: Option<String>,
    #[serde(default)]
    pub admin_access_blocked: bool,
    pub notice: Option<String>,
    pub service_supported: bool,
    pub service_install_command: String,
    pub desktop_update_note: String,
}

fn format_cli_arg(value: &Path) -> String {
    let text = value.to_string_lossy();
    if cfg!(windows) {
        if text.contains([' ', '\t', '"']) {
            format!("\"{}\"", text.replace('"', "\\\""))
        } else {
            text.into_owned()
        }
    } else if text.contains([' ', '\t', '\'', '"', '\\', '$', '`', '&', ';', '(', ')']) {
        format!("'{}'", text.replace('\'', "'\\''"))
    } else {
        text.into_owned()
    }
}

impl Prepared {
    fn base(paths: &EnginePaths, service_supported: bool) -> Self {
        let logs_dir = paths
            .engine_log
            .parent()
            .map(|path| path.to_string_lossy().to_string())
            .unwrap_or_default();
        let command = format!(
            "{} service install --data-dir {}",
            format_cli_arg(&paths.engine_binary),
            format_cli_arg(&paths.data_dir)
        );
        Self {
            phase: DesktopPhase::Failed,
            expected_version: String::new(),
            running_version: None,
            match_ok: false,
            engine_url: None,
            public_address: None,
            public_fallback: false,
            preferred_public_port: paths.preferred_public_port.clone(),
            setup_required: false,
            setup_code: None,
            console_url: None,
            navigate_url: None,
            service_mode: false,
            service_actions: Vec::new(),
            service_manager: None,
            owner: None,
            desktop_managed: false,
            engine_owned: false,
            engine_pid: None,
            logs_dir,
            engine_log: paths.engine_log.to_string_lossy().to_string(),
            launcher_log: paths.launcher_log.to_string_lossy().to_string(),
            desktop_log: paths.desktop_log.to_string_lossy().to_string(),
            log_tail: None,
            error: None,
            admin_access_blocked: false,
            notice: None,
            service_supported,
            service_install_command: command,
            desktop_update_note: "Desktop updates are explicit and verified with Ed25519 signatures and SHA-256 checksums. This shell never auto-updates in the background.".into(),
        }
    }

    pub fn sanitized(&self) -> Self {
        let mut copy = self.clone();
        copy.navigate_url = None;
        copy.setup_code = None;
        copy
    }
}

pub fn failed_state(paths: &EnginePaths, message: String) -> Prepared {
    let mut state = Prepared::base(paths, true);
    state.phase = DesktopPhase::Failed;
    state.error = Some(message);
    state
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadyInfo {
    pub status: String,
    pub version: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoginLink {
    pub url: String,
    pub expires: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StopSummary {
    pub stopped: usize,
    pub failed: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AdminRecoveryPreview {
    pub current: Vec<String>,
    pub proposed: Vec<String>,
    pub reset: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AdminRecoveryResult {
    pub mode: String,
    pub previous: Vec<String>,
    pub addresses: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiFailure {
    pub status: Option<u16>,
    pub message: String,
    pub setup_required: bool,
}

#[derive(Clone, Debug)]
pub struct LaunchSpec {
    pub engine: PathBuf,
    pub data_dir: PathBuf,
    pub log_path: PathBuf,
    pub preferred_public_port: String,
}

pub trait EngineProcess: Send {
    fn pid(&self) -> Option<u32>;
    fn exited(&mut self) -> bool;
    fn kill(&mut self) -> Result<(), String>;
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DesktopUpdateCheck {
    pub supported: bool,
    pub key_configured: bool,
    pub current: String,
    pub url: String,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub commit: Option<String>,
    #[serde(default)]
    pub published_at: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub available: bool,
    #[serde(default)]
    pub installer_available: bool,
    #[serde(default)]
    pub artifact_path: Option<String>,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(default)]
    pub release_url: Option<String>,
    #[serde(default)]
    pub checked_at: i64,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DesktopUpdatePlan {
    pub path: PathBuf,
    pub version: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DesktopUpdateMode {
    MacServiceRunning { pid: u32 },
    MacServiceStopped,
    WindowsServiceRunning,
    UserMode,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DesktopUpdateImpact {
    pub will_exit_desktop: bool,
    pub restarts_service: bool,
    pub disconnects_sessions: bool,
    pub requires_admin_prompt: bool,
    pub summary: String,
    pub warnings: Vec<String>,
    pub acknowledgment_label: String,
}

impl DesktopUpdateImpact {
    pub fn for_state(state: &Prepared) -> Self {
        if state.phase == DesktopPhase::ServiceStopped {
            return Self {
                will_exit_desktop: true,
                restarts_service: false,
                disconnects_sessions: false,
                requires_admin_prompt: true,
                summary: "The verified app bundle will be replaced while the Mac service remains stopped. Running applications stay untouched. The desktop app will exit and relaunch.".into(),
                warnings: vec![
                    "The desktop app will exit during installation and relaunch afterward.".into(),
                    "The Mac host service will remain stopped until you start it.".into(),
                    "macOS may ask for administrator permission.".into(),
                ],
                acknowledgment_label: "I understand the desktop app will exit to install this update".into(),
            };
        }
        if state.service_mode && state.service_manager.as_deref() == Some("launchd") {
            return Self {
                will_exit_desktop: true,
                restarts_service: true,
                disconnects_sessions: true,
                requires_admin_prompt: true,
                summary: "The Mac service will briefly restart with the new build while running applications stay online. The desktop app will exit and active console sessions will disconnect.".into(),
                warnings: vec![
                    "The Mac host service will briefly restart with the new build.".into(),
                    "The desktop app will exit and active console sessions will disconnect until it relaunches.".into(),
                    "Running applications stay online. macOS will ask for administrator permission.".into(),
                ],
                acknowledgment_label: "I understand the host service will restart and the desktop app will exit".into(),
            };
        }
        if state.service_mode && state.service_manager.as_deref() == Some("windows") {
            return Self {
                will_exit_desktop: true,
                restarts_service: true,
                disconnects_sessions: true,
                requires_admin_prompt: true,
                summary: "The Windows service will briefly stop and restart with the new build while running applications stay online. The desktop app will exit and active console sessions will disconnect.".into(),
                warnings: vec![
                    "The Windows host service will briefly stop and restart with the new build.".into(),
                    "The desktop app will exit and active console sessions will disconnect until it relaunches.".into(),
                    "Running applications stay online. Windows will ask for administrator permission.".into(),
                ],
                acknowledgment_label: "I understand the host service will restart and the desktop app will exit".into(),
            };
        }
        Self {
            will_exit_desktop: true,
            restarts_service: false,
            disconnects_sessions: true,
            requires_admin_prompt: false,
            summary: "The desktop app will verify and run the signed installer, restart any desktop-owned user engine without stopping applications, exit the desktop app, and relaunch.".into(),
            warnings: vec![
                "The desktop app will exit and active console sessions will disconnect until it relaunches.".into(),
                "Any desktop-owned user engine will restart while running applications stay online.".into(),
            ],
            acknowledgment_label: "I understand the desktop app will exit and restart to install this update".into(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DesktopUpdateOutcome {
    pub version: String,
    pub exiting: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

pub trait Host {
    fn system_service_supported(&self) -> bool;
    fn launchd_manages(&self, _paths: &EnginePaths) -> Result<bool, String> {
        Ok(false)
    }
    fn launchd_pid(&self) -> Result<Option<u32>, String> {
        Err("Mac service status is unavailable on this host.".into())
    }
    fn operate_launchd(&mut self, _action: ServiceAction, _pid: Option<u32>) -> Result<(), String> {
        Err("Mac service controls are unavailable on this host.".into())
    }
    fn desktop_update_supported(&self) -> bool {
        false
    }
    fn check_desktop_update(&mut self, _paths: &EnginePaths) -> Result<DesktopUpdateCheck, String> {
        Err(
            "One-click desktop updates are only available for Windows and macOS desktop packages."
                .into(),
        )
    }
    fn download_desktop_update(
        &mut self,
        _paths: &EnginePaths,
        _version: &str,
        _sha256: &str,
    ) -> Result<DesktopUpdatePlan, String> {
        Err(
            "One-click desktop updates are only available for Windows and macOS desktop packages."
                .into(),
        )
    }
    fn apply_desktop_update(
        &mut self,
        _paths: &EnginePaths,
        _plan: &DesktopUpdatePlan,
        _mode: DesktopUpdateMode,
    ) -> Result<(), String> {
        Err(
            "One-click desktop updates are only available for Windows and macOS desktop packages."
                .into(),
        )
    }
    fn relaunch_desktop(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn expected_version(&mut self, engine: &Path) -> Result<String, String>;
    fn read_discovery(&mut self, path: &Path) -> Result<Option<Discovery>, String>;
    fn readyz(&mut self, discovery: &Discovery) -> Result<ReadyInfo, String>;
    fn admin_blocked(&mut self, discovery: &Discovery) -> Result<bool, String>;
    fn inspect_probe(
        &mut self,
        discovery: &Discovery,
    ) -> (Result<ReadyInfo, String>, Result<bool, String>) {
        let ready = self.readyz(discovery);
        let blocked = self.admin_blocked(discovery);
        (ready, blocked)
    }
    fn create_login_link(&mut self, discovery: &Discovery) -> Result<LoginLink, ApiFailure>;
    fn preview_admin_recovery(
        &mut self,
        discovery: &Discovery,
    ) -> Result<AdminRecoveryPreview, String>;
    fn recover_admin_access(
        &mut self,
        discovery: &Discovery,
        reset: bool,
    ) -> Result<AdminRecoveryResult, String>;
    fn stop_apps(&mut self, discovery: &Discovery) -> Result<StopSummary, String>;
    fn stop_engine(&mut self, discovery: &Discovery) -> Result<(), String>;
    fn wait_unavailable(
        &mut self,
        runtime_path: &Path,
        discovery: &Discovery,
        timeout: Duration,
    ) -> Result<(), String>;
    fn launch(&mut self, spec: &LaunchSpec) -> Result<Box<dyn EngineProcess>, String>;
    fn install_service(&mut self, engine: &Path, data_dir: &Path) -> Result<String, String>;
    fn tail_log(&self, path: &Path, max_bytes: usize) -> String;
}

pub struct PreparedOutcome {
    pub state: Prepared,
    pub discovery: Option<Discovery>,
    pub process: Option<Box<dyn EngineProcess>>,
}

impl std::fmt::Debug for PreparedOutcome {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PreparedOutcome")
            .field("state", &self.state)
            .field("discovery", &self.discovery)
            .field("has_process", &self.process.is_some())
            .finish()
    }
}

fn fail(
    mut state: Prepared,
    host: &dyn Host,
    paths: &EnginePaths,
    message: String,
) -> PreparedOutcome {
    state.phase = DesktopPhase::Failed;
    state.error = Some(message);
    let mut tail = host.tail_log(&paths.engine_log, 6000);
    if tail.trim().is_empty() {
        tail = host.tail_log(&paths.launcher_log, 6000);
    }
    if !tail.trim().is_empty() {
        state.log_tail = Some(tail);
    }
    PreparedOutcome {
        state,
        discovery: None,
        process: None,
    }
}

fn fill_discovery(state: &mut Prepared, discovery: &Discovery) {
    state.engine_url = Some(discovery.url.clone());
    state.public_address = discovery.public_address.clone();
    state.public_fallback = public_fallback(
        &state.preferred_public_port,
        discovery.public_address.as_deref(),
    );
    state.service_manager = discovery.service_manager.clone();
    state.service_mode = discovery
        .service_manager
        .as_deref()
        .map(|value| !value.is_empty())
        .unwrap_or(false);
    state.owner = discovery.owner.clone();
    state.desktop_managed = discovery.owner.as_deref() == Some("desktop");
    if let Some(pid) = discovery.pid {
        state.engine_pid = Some(pid);
    }
}

fn public_port(address: Option<&str>) -> Option<u16> {
    let address = address?;
    let (_, port) = address.rsplit_once(':')?;
    port.parse::<u16>().ok()
}

fn public_fallback(preferred: &str, actual: Option<&str>) -> bool {
    let Some(actual_port) = public_port(actual) else {
        return false;
    };
    let Ok(preferred_port) = preferred.parse::<u16>() else {
        return false;
    };
    preferred_port != 0 && preferred_port != actual_port
}

fn connect_login(host: &mut dyn Host, discovery: &Discovery, state: &mut Prepared) {
    state.console_url = Some(discovery.url.clone());
    match host.create_login_link(discovery) {
        Ok(link) => match validate_login_link(discovery, &link.url) {
            Ok(()) => state.navigate_url = Some(link.url),
            Err(err) => {
                state.phase = DesktopPhase::Failed;
                state.error = Some(err);
            }
        },
        Err(failure) if failure.setup_required => {
            state.setup_required = true;
            state.setup_code = discovery.setup_code.clone();
        }
        Err(failure) => {
            state.phase = DesktopPhase::Failed;
            if failure.status == Some(403)
                && failure
                    .message
                    .to_ascii_lowercase()
                    .contains("not allowed for local administration")
            {
                state.admin_access_blocked = true;
                state.error = Some(
                    "The admin IP allowlist blocks this local desktop. Restore the default loopback allowlist to reconnect.".into(),
                );
            } else {
                state.error = Some(format!(
                    "Could not authenticate to the running engine with its local discovery credential: {}",
                    failure.message
                ));
            }
        }
    }
}

pub fn preview_admin_recovery(
    host: &mut dyn Host,
    discovery: &Discovery,
) -> Result<AdminRecoveryPreview, String> {
    host.preview_admin_recovery(discovery)
}

pub fn recover_admin_access(
    host: &mut dyn Host,
    discovery: &Discovery,
    reset: bool,
) -> Result<AdminRecoveryResult, String> {
    host.recover_admin_access(discovery, reset)
}

fn data_directory_locked(tail: &str) -> bool {
    let lower = tail.to_ascii_lowercase();
    lower.contains("owns this data directory") || lower.contains("use a private data directory")
}

fn lock_contention_message() -> String {
    "Another launcher process is already using this data directory. Stop that process or wait for it to exit, then check again.".into()
}

fn admin_port_error(tail: &str) -> Option<String> {
    const MARKER: &str = "NEOSCO_ADMIN_PORT must be within ";
    let start = tail.find(MARKER)? + MARKER.len();
    let rest = &tail[start..];
    let end = rest
        .find(|c: char| !(c.is_ascii_digit() || c == '–' || c == '-'))
        .unwrap_or(rest.len());
    let range = &rest[..end];
    if range.is_empty() || !range.chars().any(|c| c.is_ascii_digit()) {
        return None;
    }
    Some(format!(
        "The configured admin port is outside the allowed range. Set NEOSCO_ADMIN_PORT to a value from {range}, then check again."
    ))
}

fn port_range_error(tail: &str) -> Option<String> {
    if tail.contains("launcher port range must be within 1024–65535")
        || tail.contains("launcher port range must be within 1024-65535")
    {
        return Some(
            "The configured port range is invalid. Choose a range within 1024–65535 that fits at least two full blocks, then check again.".into(),
        );
    }
    for name in ["NEOSCO_PORT_START", "NEOSCO_PORT_END", "NEOSCO_BLOCK_SIZE"] {
        if tail.contains(&format!("invalid {name}")) {
            return Some(format!(
                "The configured {name} value is invalid. Check the port range settings, then check again."
            ));
        }
    }
    None
}

fn startup_failure_message(host: &dyn Host, paths: &EnginePaths, fallback: String) -> String {
    let tail = host.tail_log(&paths.engine_log, 6000);
    if data_directory_locked(&tail) {
        lock_contention_message()
    } else if let Some(message) = admin_port_error(&tail) {
        message
    } else if let Some(message) = port_range_error(&tail) {
        message
    } else {
        fallback
    }
}

pub fn validate_login_link(discovery: &Discovery, link: &str) -> Result<(), String> {
    let base =
        Url::parse(&discovery.url).map_err(|_| "runtime discovery URL is invalid".to_string())?;
    let target = Url::parse(link)
        .map_err(|_| "launcher returned an invalid one-time sign-in URL".to_string())?;
    if target.scheme() != base.scheme()
        || target.host_str() != base.host_str()
        || target.port_or_known_default() != base.port_or_known_default()
        || !target.username().is_empty()
        || target.password().is_some()
        || target.path() != "/neosco-launcher/login"
        || target
            .query_pairs()
            .all(|(key, value)| key != "token" || value.is_empty())
    {
        return Err("launcher returned a one-time sign-in URL outside its local origin".into());
    }
    Ok(())
}

fn apply_admin_blocked(
    outcome: &mut PreparedOutcome,
    blocked: Result<bool, String>,
) -> Result<(), String> {
    if blocked? {
        outcome.state.admin_access_blocked = true;
        outcome.state.phase = DesktopPhase::Failed;
        outcome.state.notice = None;
        outcome.state.error = Some(
            "The admin address list blocks this desktop. Restore loopback access to reconnect."
                .into(),
        );
    }
    Ok(())
}

/// Discover or start the engine and verify that its build identity matches the
/// bundled engine. A mismatched user-mode engine is stopped without stopping
/// applications, then the bundled engine starts and re-adopts survivors.
/// Inspect the live instance without issuing a login link, starting a process
/// or reconciling a version mismatch. A port alone is never proof of ownership.
pub fn inspect_engine(
    host: &mut dyn Host,
    paths: &EnginePaths,
    expected: &str,
) -> Result<PreparedOutcome, String> {
    let (mut outcome, blocked) = if host.launchd_manages(paths)? {
        mac_service::inspect_status(host, paths, expected)?
    } else {
        let d = host
            .read_discovery(&paths.runtime_path)?
            .ok_or("Engine offline. No running launcher was found.")?;
        validate_discovery(&d)?;
        let (ready, blocked) = host.inspect_probe(&d);
        let info = ready?;
        if info.status != "ready" || d.version.as_ref().is_some_and(|v| v != &info.version) {
            return Err("The engine identity changed. Check again.".into());
        }
        let mut state = Prepared::base(paths, host.system_service_supported());
        fill_discovery(&mut state, &d);
        state.expected_version = expected.to_string();
        state.match_ok = info.version == expected;
        state.running_version = Some(info.version);
        state.setup_required = d.setup_code.is_some();
        state.phase = if state.match_ok {
            DesktopPhase::Ready
        } else {
            state.notice = Some(
                "Build mismatch. Open the matching desktop or update the owning installation."
                    .into(),
            );
            if state.service_mode {
                DesktopPhase::ServiceMismatch
            } else {
                DesktopPhase::PackageMismatch
            }
        };
        (
            PreparedOutcome {
                state,
                discovery: Some(d),
                process: None,
            },
            Some(blocked),
        )
    };
    if outcome.discovery.is_some() {
        if let Some(blocked) = blocked {
            apply_admin_blocked(&mut outcome, blocked)?;
        }
    }
    Ok(outcome)
}

pub fn prepare_engine(host: &mut dyn Host, paths: &EnginePaths) -> PreparedOutcome {
    let state = Prepared::base(paths, host.system_service_supported());
    let expected = match host.expected_version(&paths.engine_binary) {
        Ok(value) => value,
        Err(err) => {
            return fail(
                state,
                host,
                paths,
                format!("Bundled engine is unavailable: {err}"),
            )
        }
    };
    let mut state = state;
    state.expected_version = expected.clone();

    // A registered job owns this data directory even when its HTTP listener
    // is down. Never start a competing user-mode engine during recovery.
    match host.launchd_manages(paths) {
        Ok(true) => {
            return mac_service::read_status(host, paths, &expected, true)
                .unwrap_or_else(|err| fail(state, host, paths, err));
        }
        Err(err) => return fail(state, host, paths, err),
        Ok(false) => {}
    }

    let existing = match host.read_discovery(&paths.runtime_path) {
        Ok(value) => value,
        Err(err) => return fail(state, host, paths, err),
    };
    if let Some(discovery) = existing {
        match host.readyz(&discovery) {
            Ok(info) if info.status == "ready" => {
                state.running_version = Some(info.version.clone());
                fill_discovery(&mut state, &discovery);
                state.match_ok = info.version == expected;
                if state.match_ok {
                    state.phase = DesktopPhase::Ready;
                    connect_login(host, &discovery, &mut state);
                    return PreparedOutcome {
                        state,
                        discovery: Some(discovery),
                        process: None,
                    };
                }
                if state.service_mode {
                    state.phase = DesktopPhase::ServiceMismatch;
                    state.notice = Some(format!(
                        "The running host-service engine reports {}. This desktop bundles {}. The service was left running because another installation manages it. Check the registered executable and service manager before reconnecting.",
                        info.version, expected
                    ));
                    return PreparedOutcome {
                        state,
                        discovery: Some(discovery),
                        process: None,
                    };
                }
                if discovery.owner.as_deref() == Some("package") {
                    state.phase = DesktopPhase::PackageMismatch;
                    state.notice = Some(format!(
                        "The running package-managed engine reports {}. This desktop bundles {}. The engine was left running; update it through the package manager before reconnecting.",
                        info.version, expected
                    ));
                    return PreparedOutcome {
                        state,
                        discovery: Some(discovery),
                        process: None,
                    };
                }
                // User-mode engine mismatch: stop gracefully without stop-all so
                // managed application processes survive for re-adoption.
                if let Err(err) = host.stop_engine(&discovery) {
                    if host.readyz(&discovery).is_ok() {
                        return fail(
                            state,
                            host,
                            paths,
                            format!("Could not stop the mismatched user-mode engine: {err}"),
                        );
                    }
                }
                if let Err(err) =
                    host.wait_unavailable(&paths.runtime_path, &discovery, paths.timeouts.shutdown)
                {
                    return fail(
                        state,
                        host,
                        paths,
                        format!("The mismatched user-mode engine did not stop: {err}"),
                    );
                }
                state.notice = Some(format!(
                    "Replaced user-mode engine {} with bundled {}. Managed applications were left running for adoption.",
                    info.version, expected
                ));
            }
            _ => {
                // A stale discovery or an engine that is still stopping is
                // ignored; launch reconciles the data-directory lock and will
                // report a clear startup error if another engine still owns it.
            }
        }
    }

    let spec = LaunchSpec {
        engine: paths.engine_binary.clone(),
        data_dir: paths.data_dir.clone(),
        log_path: paths.engine_log.clone(),
        preferred_public_port: paths.preferred_public_port.clone(),
    };
    let mut process = match host.launch(&spec) {
        Ok(process) => process,
        Err(err) => {
            return fail(
                state,
                host,
                paths,
                format!("Could not start the bundled engine: {err}"),
            )
        }
    };
    state.engine_owned = true;
    state.engine_pid = process.pid();
    let started = Instant::now();
    let mut backoff = PollBackoff::new(paths.timeouts.poll);
    loop {
        if process.exited() {
            let _ = process.kill();
            return fail(
                state,
                host,
                paths,
                startup_failure_message(
                    host,
                    paths,
                    "The bundled engine exited before becoming ready.".into(),
                ),
            );
        }
        let discovery = match host.read_discovery(&paths.runtime_path) {
            Ok(Some(discovery)) => Some(discovery),
            Ok(None) => None,
            Err(err) => {
                let _ = process.kill();
                return fail(state, host, paths, err);
            }
        };
        if let Some(discovery) = discovery {
            if let Ok(info) = host.readyz(&discovery) {
                if info.status == "ready" {
                    state.running_version = Some(info.version.clone());
                    fill_discovery(&mut state, &discovery);
                    state.engine_owned = true;
                    state.desktop_managed = true;
                    state.engine_pid = process.pid().or(discovery.pid);
                    if info.version != expected {
                        let _ = host.stop_engine(&discovery);
                        let _ = host.wait_unavailable(
                            &paths.runtime_path,
                            &discovery,
                            paths.timeouts.shutdown,
                        );
                        let _ = process.kill();
                        return fail(
                            state,
                            host,
                            paths,
                            format!(
                                "The started engine reports {info_version} but bundled engine identity is {expected}.",
                                info_version = info.version
                            ),
                        );
                    }
                    state.match_ok = true;
                    state.phase = DesktopPhase::Ready;
                    connect_login(host, &discovery, &mut state);
                    if state.phase != DesktopPhase::Ready && !state.admin_access_blocked {
                        let _ = process.kill();
                        return PreparedOutcome {
                            state,
                            discovery: None,
                            process: None,
                        };
                    }
                    return PreparedOutcome {
                        state,
                        discovery: Some(discovery),
                        process: Some(process),
                    };
                }
            }
        }
        let elapsed = started.elapsed();
        if elapsed >= paths.timeouts.startup {
            let _ = process.kill();
            let message = startup_failure_message(
                host,
                paths,
                format!(
                    "The engine did not become ready within {} seconds. Review the engine log and check that no other launcher process owns the data directory.",
                    paths.timeouts.startup.as_secs_f32()
                ),
            );
            return fail(state, host, paths, message);
        }
        backoff.sleep(paths.timeouts.startup.saturating_sub(elapsed));
    }
}

pub fn enter_console(
    host: &mut dyn Host,
    discovery: &Discovery,
    setup_required: bool,
) -> Result<String, String> {
    if setup_required {
        return Ok(discovery.url.clone());
    }
    let link = host.create_login_link(discovery).map_err(|failure| {
        if failure.setup_required {
            "Complete administrator setup in the desktop window before opening the console."
                .to_string()
        } else {
            format!(
                "Could not create a one-time sign-in link: {}",
                failure.message
            )
        }
    })?;
    validate_login_link(discovery, &link.url)?;
    Ok(link.url)
}

pub fn open_in_browser<F>(
    host: &mut dyn Host,
    discovery: &Discovery,
    opener: &mut F,
) -> Result<(), String>
where
    F: FnMut(&str) -> Result<(), String>,
{
    let link = host.create_login_link(discovery).map_err(|failure| {
        if failure.setup_required {
            "Complete administrator setup before opening a browser session.".to_string()
        } else {
            format!(
                "Could not create a one-time sign-in link: {}",
                failure.message
            )
        }
    })?;
    validate_login_link(discovery, &link.url)?;
    opener(&link.url)
}

/// Apply the explicit quit choice. Stop-apps stops managed applications first
/// and stops an engine owned by this desktop session. Leave-running detaches
/// and leaves both the engine and applications alone.
pub fn quit_engine(
    host: &mut dyn Host,
    paths: &EnginePaths,
    discovery: Option<&Discovery>,
    owned: bool,
    choice: QuitChoice,
) -> Result<(), String> {
    if matches!(choice, QuitChoice::LeaveRunning) {
        return Ok(());
    }
    let stop_service = matches!(choice, QuitChoice::StopService);
    let changed = "The engine changed or went offline. Application shutdown is unconfirmed. Check status before retrying, or quit the desktop only.";
    let discovery = discovery.ok_or(changed)?;
    let current = host.read_discovery(&paths.runtime_path)?.ok_or(changed)?;
    validate_discovery(&current)?;
    if current.pid != discovery.pid
        || current.local_token != discovery.local_token
        || current.url != discovery.url
        || current.owner != discovery.owner
        || current.service_manager != discovery.service_manager
    {
        return Err(changed.into());
    }
    let stop_desktop = matches!(choice, QuitChoice::StopDesktop);
    if stop_desktop {
        if current.owner.as_deref() != Some("desktop")
            || current.pid.is_none()
            || current
                .service_manager
                .as_deref()
                .is_some_and(|m| !m.is_empty())
            || current.version != discovery.version
            || host.launchd_manages(paths)?
        {
            return Err(changed.into());
        }
        let info = host.readyz(&current)?;
        if info.status != "ready" || current.version.as_ref() != Some(&info.version) {
            return Err(changed.into());
        }
    }
    if stop_service
        && (discovery.service_manager.as_deref() != Some("launchd")
            || discovery.owner.as_deref() != Some("desktop")
            || !host.launchd_manages(paths)?
            || discovery.pid.is_none()
            || host.launchd_pid()? != discovery.pid)
    {
        return Err(
            "Only the Mac service registered for this desktop installation can be stopped here. Check service status and try again."
                .into(),
        );
    }
    let summary = host.stop_apps(discovery).map_err(|err| format!(
        "Could not confirm that applications stopped. {err} Check engine status and retry, or quit the desktop only."
    ))?;
    if summary.failed > 0 {
        return Err(format!("{} application(s) failed to stop.", summary.failed));
    }
    if stop_service
        || stop_desktop
        || (owned
            && discovery
                .service_manager
                .as_deref()
                .unwrap_or_default()
                .is_empty())
    {
        let partial = |err: String| {
            format!("Applications stopped. Engine shutdown is unconfirmed. {err} Check status before retrying.")
        };
        if let Err(err) = host.stop_engine(discovery) {
            // A lost HTTP reply does not mean the service is still running.
            if !stop_service || host.launchd_pid().map_err(partial)?.is_some() {
                return Err(partial(err));
            }
        }
        host.wait_unavailable(&paths.runtime_path, discovery, paths.timeouts.shutdown)
            .map_err(partial)?;
        if stop_service {
            let started = Instant::now();
            let mut backoff = PollBackoff::new(paths.timeouts.poll);
            while let Some(pid) = host.launchd_pid().map_err(partial)? {
                let elapsed = started.elapsed();
                if discovery.pid != Some(pid) || elapsed >= paths.timeouts.shutdown {
                    return Err(partial("macOS still reports a running service.".into()));
                }
                backoff.sleep(paths.timeouts.shutdown.saturating_sub(elapsed));
            }
        }
    }
    Ok(())
}

fn wait_service_ready(
    host: &mut dyn Host,
    paths: &EnginePaths,
    expected: &str,
) -> Result<PreparedOutcome, String> {
    let state = Prepared::base(paths, true);
    let mut state = state;
    state.expected_version = expected.to_string();
    let started = Instant::now();
    let mut backoff = PollBackoff::new(paths.timeouts.poll);
    loop {
        if let Ok(Some(discovery)) = host.read_discovery(&paths.runtime_path) {
            if validate_discovery(&discovery).is_ok() {
                if let Ok(info) = host.readyz(&discovery) {
                    if info.status == "ready"
                        && info.version == expected
                        && discovery
                            .service_manager
                            .as_deref()
                            .is_some_and(|m| !m.is_empty())
                    {
                        if host.launchd_manages(paths)? {
                            let outcome = mac_service::read_status(host, paths, expected, true)?;
                            if outcome.state.phase == DesktopPhase::Ready {
                                return Ok(outcome);
                            }
                            return Err(
                                "Check the installed service and its running version.".into()
                            );
                        }
                        state.running_version = Some(info.version);
                        fill_discovery(&mut state, &discovery);
                        state.service_mode = true;
                        state.match_ok = true;
                        state.phase = DesktopPhase::Ready;
                        connect_login(host, &discovery, &mut state);
                        return Ok(PreparedOutcome {
                            state,
                            discovery: Some(discovery),
                            process: None,
                        });
                    }
                }
            }
        }
        let elapsed = started.elapsed();
        if elapsed >= paths.timeouts.startup {
            return Err(format!(
                "the system service did not report ready within {} seconds",
                paths.timeouts.startup.as_secs_f32()
            ));
        }
        backoff.sleep(paths.timeouts.startup.saturating_sub(elapsed));
    }
}

/// Stop the user-mode engine without stopping applications, install the single
/// native host service, and wait for the service engine to re-adopt survivors.
pub struct ServiceInstallError {
    pub message: String,
    pub recovery: Option<Box<PreparedOutcome>>,
}

pub fn install_service(
    host: &mut dyn Host,
    paths: &EnginePaths,
    discovery: Option<&Discovery>,
    expected_version: &str,
) -> Result<PreparedOutcome, String> {
    install_service_with_recovery(host, paths, discovery, expected_version)
        .map_err(|err| err.message)
}

pub fn install_service_with_recovery(
    host: &mut dyn Host,
    paths: &EnginePaths,
    discovery: Option<&Discovery>,
    expected_version: &str,
) -> Result<PreparedOutcome, ServiceInstallError> {
    if !host.system_service_supported() {
        return Err(ServiceInstallError {
            message: "Native host service installation is not supported on this operating system."
                .into(),
            recovery: None,
        });
    }
    if let Some(discovery) = discovery {
        if discovery
            .service_manager
            .as_deref()
            .map(|value| !value.is_empty())
            .unwrap_or(false)
        {
            return Err(ServiceInstallError {
                message: "The launcher is already running as a host service.".into(),
                recovery: None,
            });
        }
        if let Err(err) = host.stop_engine(discovery) {
            if host.readyz(discovery).is_ok() {
                return Err(ServiceInstallError {
                    message: format!(
                        "Could not stop the user-mode engine before service installation: {err}"
                    ),
                    recovery: None,
                });
            }
        } else if let Err(err) =
            host.wait_unavailable(&paths.runtime_path, discovery, paths.timeouts.shutdown)
        {
            return Err(ServiceInstallError {
                message: format!(
                    "Could not stop the user-mode engine before service installation: {err}"
                ),
                recovery: None,
            });
        }
    }
    if let Err(err) = host.install_service(&paths.engine_binary, &paths.data_dir) {
        let recovery = prepare_engine(host, paths);
        return Err(ServiceInstallError {
            message: format!("Could not install the host service: {err}"),
            recovery: Some(Box::new(recovery)),
        });
    }
    match wait_service_ready(host, paths, expected_version) {
        Ok(outcome) => Ok(outcome),
        Err(err) => {
            let recovery = prepare_engine(host, paths);
            Err(ServiceInstallError {
                message: format!("The host service was installed but did not become ready: {err}"),
                recovery: Some(Box::new(recovery)),
            })
        }
    }
}

fn validate_desktop_update_review(version: &str, sha256: &str) -> Result<(String, String), String> {
    let version = version.trim();
    let sha256 = sha256.trim();
    if version.is_empty() || version.starts_with('v') || semver::Version::parse(version).is_err() {
        return Err("Review a valid update version before installing.".into());
    }
    if sha256.len() != 64
        || !sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("Review a valid installer SHA-256 checksum before installing.".into());
    }
    Ok((version.to_string(), sha256.to_string()))
}

pub fn check_desktop_update(
    host: &mut dyn Host,
    paths: &EnginePaths,
) -> Result<DesktopUpdateCheck, String> {
    if !host.desktop_update_supported() {
        return Ok(DesktopUpdateCheck {
            supported: false,
            key_configured: false,
            current: env!("CARGO_PKG_VERSION").into(),
            url: String::new(),
            version: None,
            commit: None,
            published_at: None,
            notes: None,
            available: false,
            installer_available: false,
            artifact_path: None,
            sha256: None,
            size: None,
            release_url: None,
            checked_at: 0,
            error: Some(
                "One-click desktop updates are available for Windows and macOS desktop packages."
                    .into(),
            ),
        });
    }
    host.check_desktop_update(paths)
}

/// Download and verify a reviewed desktop installer before touching any running
/// engine or host service, then apply the update and prepare to exit.
pub fn apply_desktop_update(
    host: &mut dyn Host,
    paths: &EnginePaths,
    discovery: Option<&Discovery>,
    owned: bool,
    reviewed_version: &str,
    reviewed_sha256: &str,
) -> Result<DesktopUpdateOutcome, String> {
    if !host.desktop_update_supported() {
        return Err(
            "One-click desktop updates are only available for Windows and macOS desktop packages."
                .into(),
        );
    }
    let (version, sha256) = validate_desktop_update_review(reviewed_version, reviewed_sha256)?;
    let plan = host.download_desktop_update(paths, &version, &sha256)?;
    if plan.version != version || plan.sha256 != sha256 {
        return Err("Downloaded update does not match the reviewed version and checksum.".into());
    }
    let mode = if host.launchd_manages(paths)? {
        match host.launchd_pid()? {
            Some(pid) => DesktopUpdateMode::MacServiceRunning { pid },
            None => DesktopUpdateMode::MacServiceStopped,
        }
    } else if discovery.is_some_and(|d| d.service_manager.as_deref() == Some("windows")) {
        DesktopUpdateMode::WindowsServiceRunning
    } else {
        DesktopUpdateMode::UserMode
    };
    let is_windows_installer = plan
        .path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"));
    if mode == DesktopUpdateMode::UserMode && is_windows_installer {
        if owned {
            if let Some(d) = discovery {
                host.stop_engine(d)?;
                let _ = host.wait_unavailable(&paths.runtime_path, d, paths.timeouts.shutdown);
            }
        }
        host.apply_desktop_update(paths, &plan, mode)?;
        return Ok(DesktopUpdateOutcome {
            version,
            exiting: true,
            message: Some("Installing verified update and relaunching…".into()),
        });
    }
    if mode == DesktopUpdateMode::WindowsServiceRunning {
        host.apply_desktop_update(paths, &plan, mode)?;
        return Ok(DesktopUpdateOutcome {
            version,
            exiting: true,
            message: Some("Installing verified update and relaunching…".into()),
        });
    }
    // macOS (or DMG) path: replace the .app first so cancelling administrator
    // authorization leaves any running user-mode engine intact.
    host.apply_desktop_update(paths, &plan, mode.clone())?;
    if mode == DesktopUpdateMode::UserMode && owned {
        if let Some(d) = discovery {
            let _ = host.stop_engine(d);
            let _ = host.wait_unavailable(&paths.runtime_path, d, paths.timeouts.shutdown);
        }
    }
    host.relaunch_desktop()?;
    Ok(DesktopUpdateOutcome {
        version,
        exiting: true,
        message: Some("Installing verified update and relaunching…".into()),
    })
}

pub fn append_desktop_log(path: &Path, message: &str) {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        use std::io::Write;
        let _ = writeln!(file, "{message}");
    }
}

pub fn tail_file(path: &Path, max_bytes: usize) -> String {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut file) = std::fs::File::open(path) else {
        return String::new();
    };
    let Ok(meta) = file.metadata() else {
        return String::new();
    };
    let length = meta.len();
    let start = length.saturating_sub(max_bytes as u64);
    if file.seek(SeekFrom::Start(start)).is_err() {
        return String::new();
    }
    let mut data = Vec::new();
    if file.read_to_end(&mut data).is_err() {
        return String::new();
    }
    String::from_utf8_lossy(&data).to_string()
}
