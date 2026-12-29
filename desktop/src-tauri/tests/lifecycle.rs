use neosco_launcher_desktop::discovery::Discovery;
use neosco_launcher_desktop::lifecycle::*;
use std::cell::Cell;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

struct FakeProcess {
    pid: u32,
    exited: Arc<AtomicBool>,
    killed: Arc<AtomicBool>,
    exit_immediately: bool,
}

impl EngineProcess for FakeProcess {
    fn pid(&self) -> Option<u32> {
        Some(self.pid)
    }
    fn exited(&mut self) -> bool {
        if self.exit_immediately {
            return true;
        }
        self.exited.load(Ordering::SeqCst)
    }
    fn kill(&mut self) -> Result<(), String> {
        self.killed.store(true, Ordering::SeqCst);
        self.exited.store(true, Ordering::SeqCst);
        Ok(())
    }
}

#[derive(Clone)]
enum LaunchBehavior {
    Ready {
        discovery: Discovery,
        ready: ReadyInfo,
        pid: u32,
    },
    ExitImmediately,
    NeverReady,
    Error(String),
    ReadyMismatch {
        discovery: Discovery,
        ready: ReadyInfo,
        pid: u32,
    },
}

struct FakeHost {
    expected: Result<String, String>,
    discovery: Option<Discovery>,
    ready: Option<ReadyInfo>,
    admin_blocked_result: Result<bool, String>,
    login: Result<LoginLink, ApiFailure>,
    stop_apps_summary: StopSummary,
    stop_apps_error: Option<String>,
    clear_on_stop: bool,
    launch_behavior: LaunchBehavior,
    service_supported: bool,
    managed_by_launchd: bool,
    service_actions: Vec<ServiceAction>,
    native_pid: Option<u32>,
    service_install: Result<String, String>,
    service_state: Option<(Discovery, ReadyInfo)>,
    log_tail: String,
    login_calls: usize,
    preview_admin_calls: usize,
    recover_admin_calls: usize,
    recover_reset: Option<bool>,
    recovery_error: Option<String>,
    stop_apps_calls: usize,
    stop_engine_calls: usize,
    launch_calls: usize,
    launch_spec: Option<LaunchSpec>,
    install_service_calls: usize,
    expected_calls: usize,
    launchd_manages_calls: Cell<usize>,
    launchd_pid_calls: Cell<usize>,
    ready_after_checks: usize,
    ready_after_operate: usize,
    last_process_killed: Option<Arc<AtomicBool>>,
}

impl FakeHost {
    fn new(expected: &str) -> Self {
        Self {
            expected: Ok(expected.into()),
            discovery: None,
            ready: None,
            admin_blocked_result: Ok(false),
            login: Ok(LoginLink {
                url: "http://127.0.0.1:20001/neosco-launcher/login?token=one-time".into(),
                expires: 9999999999,
            }),
            stop_apps_summary: StopSummary {
                stopped: 1,
                failed: 0,
            },
            stop_apps_error: None,
            clear_on_stop: true,
            launch_behavior: LaunchBehavior::NeverReady,
            service_supported: true,
            managed_by_launchd: false,
            service_actions: Vec::new(),
            native_pid: None,
            service_install: Ok("installed".into()),
            service_state: None,
            log_tail: String::new(),
            login_calls: 0,
            preview_admin_calls: 0,
            recover_admin_calls: 0,
            recover_reset: None,
            recovery_error: None,
            stop_apps_calls: 0,
            stop_engine_calls: 0,
            launch_calls: 0,
            launch_spec: None,
            install_service_calls: 0,
            expected_calls: 0,
            launchd_manages_calls: Cell::new(0),
            launchd_pid_calls: Cell::new(0),
            ready_after_checks: 0,
            ready_after_operate: 0,
            last_process_killed: None,
        }
    }

    fn current_launchd_pid(&self) -> Option<u32> {
        self.native_pid
            .or_else(|| self.discovery.as_ref().and_then(|d| d.pid))
    }

    fn reset_service_counters(&mut self) {
        self.launchd_manages_calls.set(0);
        self.launchd_pid_calls.set(0);
        self.expected_calls = 0;
    }
}

impl Host for FakeHost {
    fn launchd_manages(&self, _paths: &EnginePaths) -> Result<bool, String> {
        self.launchd_manages_calls
            .set(self.launchd_manages_calls.get() + 1);
        Ok(self.managed_by_launchd)
    }
    fn launchd_pid(&self) -> Result<Option<u32>, String> {
        self.launchd_pid_calls.set(self.launchd_pid_calls.get() + 1);
        Ok(self.current_launchd_pid())
    }
    fn operate_launchd(&mut self, action: ServiceAction, pid: Option<u32>) -> Result<(), String> {
        assert_eq!(pid, self.current_launchd_pid());
        self.service_actions.push(action);
        if action == ServiceAction::Stop {
            self.discovery = None;
            self.ready = None;
            self.native_pid = None;
            return Ok(());
        }
        let (discovery, ready) = self.service_state.clone().ok_or("cancelled")?;
        self.discovery = Some(discovery);
        self.ready = Some(ready);
        self.ready_after_checks = self.ready_after_operate;
        Ok(())
    }
    fn system_service_supported(&self) -> bool {
        self.service_supported
    }
    fn expected_version(&mut self, _engine: &Path) -> Result<String, String> {
        self.expected_calls += 1;
        self.expected.clone()
    }
    fn read_discovery(&mut self, _path: &Path) -> Result<Option<Discovery>, String> {
        Ok(self.discovery.clone())
    }
    fn readyz(&mut self, _discovery: &Discovery) -> Result<ReadyInfo, String> {
        if self.ready_after_checks > 0 {
            self.ready_after_checks -= 1;
            return Err("not ready".into());
        }
        self.ready.clone().ok_or_else(|| "not ready".into())
    }
    fn admin_blocked(&mut self, _: &Discovery) -> Result<bool, String> {
        self.admin_blocked_result.clone()
    }
    fn create_login_link(&mut self, _discovery: &Discovery) -> Result<LoginLink, ApiFailure> {
        self.login_calls += 1;
        self.login.clone()
    }
    fn preview_admin_recovery(
        &mut self,
        _discovery: &Discovery,
    ) -> Result<AdminRecoveryPreview, String> {
        self.preview_admin_calls += 1;
        if let Some(error) = &self.recovery_error {
            return Err(error.clone());
        }
        Ok(AdminRecoveryPreview {
            current: vec!["192.0.2.1/32".into()],
            proposed: vec!["192.0.2.1/32".into(), "127.0.0.1/32".into()],
            reset: vec!["127.0.0.1/32".into()],
        })
    }
    fn recover_admin_access(
        &mut self,
        _discovery: &Discovery,
        reset: bool,
    ) -> Result<AdminRecoveryResult, String> {
        self.recover_admin_calls += 1;
        self.recover_reset = Some(reset);
        if let Some(error) = &self.recovery_error {
            return Err(error.clone());
        }
        Ok(AdminRecoveryResult {
            mode: if reset { "reset" } else { "preserve" }.into(),
            previous: vec!["192.0.2.1/32".into()],
            addresses: if reset {
                vec!["127.0.0.1/32".into()]
            } else {
                vec!["192.0.2.1/32".into(), "127.0.0.1/32".into()]
            },
        })
    }
    fn stop_apps(&mut self, _discovery: &Discovery) -> Result<StopSummary, String> {
        self.stop_apps_calls += 1;
        if let Some(error) = &self.stop_apps_error {
            return Err(error.clone());
        }
        Ok(self.stop_apps_summary.clone())
    }
    fn stop_engine(&mut self, _discovery: &Discovery) -> Result<(), String> {
        self.stop_engine_calls += 1;
        if self.clear_on_stop {
            self.discovery = None;
            self.ready = None;
        }
        Ok(())
    }
    fn wait_unavailable(
        &mut self,
        _runtime_path: &Path,
        _discovery: &Discovery,
        _timeout: Duration,
    ) -> Result<(), String> {
        if self.discovery.is_none() && self.ready.is_none() {
            Ok(())
        } else {
            Err("still available".into())
        }
    }
    fn launch(&mut self, spec: &LaunchSpec) -> Result<Box<dyn EngineProcess>, String> {
        self.launch_calls += 1;
        self.launch_spec = Some(spec.clone());
        match self.launch_behavior.clone() {
            LaunchBehavior::Ready {
                discovery,
                ready,
                pid,
            } => {
                self.discovery = Some(discovery);
                self.ready = Some(ready);
                Ok(Box::new(FakeProcess {
                    pid,
                    exited: Arc::new(AtomicBool::new(false)),
                    killed: Arc::new(AtomicBool::new(false)),
                    exit_immediately: false,
                }))
            }
            LaunchBehavior::ReadyMismatch {
                discovery,
                ready,
                pid,
            } => {
                self.discovery = Some(discovery);
                self.ready = Some(ready);
                Ok(Box::new(FakeProcess {
                    pid,
                    exited: Arc::new(AtomicBool::new(false)),
                    killed: Arc::new(AtomicBool::new(false)),
                    exit_immediately: false,
                }))
            }
            LaunchBehavior::ExitImmediately => Ok(Box::new(FakeProcess {
                pid: 1,
                exited: Arc::new(AtomicBool::new(false)),
                killed: Arc::new(AtomicBool::new(false)),
                exit_immediately: true,
            })),
            LaunchBehavior::NeverReady => {
                let killed = Arc::new(AtomicBool::new(false));
                self.last_process_killed = Some(killed.clone());
                Ok(Box::new(FakeProcess {
                    pid: 1,
                    exited: Arc::new(AtomicBool::new(false)),
                    killed,
                    exit_immediately: false,
                }))
            }
            LaunchBehavior::Error(error) => Err(error),
        }
    }
    fn install_service(&mut self, _engine: &Path, _data_dir: &Path) -> Result<String, String> {
        self.install_service_calls += 1;
        if self.service_install.is_ok() {
            if let Some((discovery, ready)) = self.service_state.clone() {
                self.discovery = Some(discovery);
                self.ready = Some(ready);
            }
        }
        self.service_install.clone()
    }
    fn tail_log(&self, _path: &Path, _max_bytes: usize) -> String {
        self.log_tail.clone()
    }
}

fn paths() -> EnginePaths {
    let root = std::env::temp_dir().join(format!("neosco-desktop-core-test-{}", rand_suffix()));
    let mut paths = EnginePaths::new(
        root.join("data"),
        root.join("bin/neosco-launcher"),
        "8080".into(),
    );
    paths.timeouts = Timeouts {
        startup: Duration::from_millis(80),
        shutdown: Duration::from_millis(80),
        poll: Duration::from_millis(5),
        http: Duration::from_millis(80),
    };
    paths
}

fn rand_suffix() -> u128 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_nanos())
        .unwrap_or_default()
}

fn discovery(version: &str) -> Discovery {
    Discovery {
        url: "http://127.0.0.1:20001/neosco-launcher/".into(),
        setup_code: Some("SETUP-CODE".into()),
        local_token: Some("local-token".into()),
        version: Some(version.into()),
        service_manager: None,
        owner: None,
        pid: Some(1111),
        public_address: Some("127.0.0.1:8080".into()),
    }
}

fn link() -> LoginLink {
    LoginLink {
        url: "http://127.0.0.1:20001/neosco-launcher/login?token=one-time".into(),
        expires: 9999999999,
    }
}

#[test]
fn starts_bundled_engine_when_none_is_running() {
    let paths = paths();
    let mut host = FakeHost::new("0.4.0+abc");
    let mut started = discovery("0.4.0+abc");
    started.service_manager = None;
    started.owner = Some("desktop".into());
    started.pid = Some(4242);
    host.launch_behavior = LaunchBehavior::Ready {
        discovery: started,
        ready: ReadyInfo {
            status: "ready".into(),
            version: "0.4.0+abc".into(),
        },
        pid: 4242,
    };
    host.login = Err(ApiFailure {
        status: Some(409),
        message: "setup".into(),
        setup_required: true,
    });
    let outcome = prepare_engine(&mut host, &paths);
    assert_eq!(outcome.state.phase, DesktopPhase::Ready);
    assert!(outcome.state.engine_owned);
    assert!(outcome.state.desktop_managed);
    assert!(outcome.state.match_ok);
    assert!(outcome.state.setup_required);
    assert_eq!(outcome.state.setup_code.as_deref(), Some("SETUP-CODE"));
    assert_eq!(
        outcome.state.console_url.as_deref(),
        Some("http://127.0.0.1:20001/neosco-launcher/")
    );
    assert!(outcome.state.navigate_url.is_none());
    assert_eq!(outcome.state.engine_pid, Some(4242));
    assert_eq!(outcome.state.running_version.as_deref(), Some("0.4.0+abc"));
    assert_eq!(host.launch_calls, 1);
    assert_eq!(
        host.launch_spec.as_ref().unwrap().preferred_public_port,
        "8080"
    );
    assert!(outcome.process.is_some());
    assert!(!outcome.state.public_fallback);
}

#[test]
fn allowlist_blocked_engine_is_preserved_and_recoverable() {
    let paths = paths();
    let mut host = FakeHost::new("0.5.0+new");
    let existing = discovery("0.5.0+new");
    host.discovery = Some(existing);
    host.ready = Some(ReadyInfo {
        status: "ready".into(),
        version: "0.5.0+new".into(),
    });
    host.login = Err(ApiFailure {
        status: Some(403),
        message: "This client address is not allowed for local administration.".into(),
        setup_required: false,
    });
    let outcome = prepare_engine(&mut host, &paths);
    assert_eq!(outcome.state.phase, DesktopPhase::Failed);
    assert!(outcome.state.admin_access_blocked);
    assert!(outcome.discovery.is_some());
    assert_eq!(host.launch_calls, 0);
    let discovery = outcome.discovery.as_ref().unwrap();
    let preview = preview_admin_recovery(&mut host, discovery).unwrap();
    assert_eq!(
        preview.proposed,
        vec!["192.0.2.1/32".to_string(), "127.0.0.1/32".to_string()]
    );
    let recovered_access = recover_admin_access(&mut host, discovery, false).unwrap();
    assert_eq!(recovered_access.mode, "preserve");
    assert_eq!(host.preview_admin_calls, 1);
    assert_eq!(host.recover_admin_calls, 1);
    assert_eq!(host.recover_reset, Some(false));

    host.login = Ok(link());
    let recovered = prepare_engine(&mut host, &paths);
    assert_eq!(recovered.state.phase, DesktopPhase::Ready);
    assert!(!recovered.state.admin_access_blocked);
    assert!(recovered.state.navigate_url.is_some());
}

#[test]
fn allowlist_blocked_new_engine_stays_running_for_recovery() {
    let paths = paths();
    let mut host = FakeHost::new("0.5.0+new");
    let mut started = discovery("0.5.0+new");
    started.owner = Some("desktop".into());
    host.launch_behavior = LaunchBehavior::Ready {
        discovery: started,
        ready: ReadyInfo {
            status: "ready".into(),
            version: "0.5.0+new".into(),
        },
        pid: 4242,
    };
    host.login = Err(ApiFailure {
        status: Some(403),
        message: "This client address is not allowed for local administration.".into(),
        setup_required: false,
    });
    let outcome = prepare_engine(&mut host, &paths);
    assert_eq!(outcome.state.phase, DesktopPhase::Failed);
    assert!(outcome.state.admin_access_blocked);
    assert!(outcome.discovery.is_some());
    assert!(outcome.process.is_some());
}

#[test]
fn connects_to_existing_engine_without_starting_second() {
    let paths = paths();
    let mut host = FakeHost::new("0.4.0+abc");
    let mut existing = discovery("0.4.0+abc");
    existing.public_address = Some("127.0.0.1:54321".into());
    host.discovery = Some(existing);
    host.ready = Some(ReadyInfo {
        status: "ready".into(),
        version: "0.4.0+abc".into(),
    });
    let outcome = prepare_engine(&mut host, &paths);
    assert_eq!(outcome.state.phase, DesktopPhase::Ready);
    assert!(!outcome.state.engine_owned);
    assert_eq!(host.launch_calls, 0);
    assert_eq!(host.login_calls, 1);
    assert_eq!(
        outcome.state.navigate_url.as_deref(),
        Some("http://127.0.0.1:20001/neosco-launcher/login?token=one-time")
    );
    assert_eq!(
        outcome.state.public_address.as_deref(),
        Some("127.0.0.1:54321")
    );
    assert!(outcome.state.public_fallback);
    assert_eq!(outcome.state.preferred_public_port, "8080");
    assert!(outcome.state.error.is_none());
}

#[test]
fn service_mismatch_is_non_destructive() {
    let paths = paths();
    let mut host = FakeHost::new("0.5.0+new");
    let mut existing = discovery("0.4.0+old");
    existing.service_manager = Some("systemd".into());
    host.discovery = Some(existing);
    host.ready = Some(ReadyInfo {
        status: "ready".into(),
        version: "0.4.0+old".into(),
    });
    let outcome = prepare_engine(&mut host, &paths);
    assert_eq!(outcome.state.phase, DesktopPhase::ServiceMismatch);
    assert!(outcome.state.service_mode);
    assert!(!outcome.state.match_ok);
    assert_eq!(outcome.state.running_version.as_deref(), Some("0.4.0+old"));
    assert_eq!(host.stop_engine_calls, 0);
    assert_eq!(host.stop_apps_calls, 0);
    assert_eq!(host.launch_calls, 0);
    let notice = outcome.state.notice.unwrap_or_default();
    assert!(
        notice.contains("0.4.0+old")
            && notice.contains("0.5.0+new")
            && notice.contains("left running")
    );
}

#[test]
fn package_mismatch_is_non_destructive() {
    let paths = paths();
    let mut host = FakeHost::new("0.5.0+new");
    let mut existing = discovery("0.4.0+old");
    existing.owner = Some("package".into());
    host.discovery = Some(existing);
    host.ready = Some(ReadyInfo {
        status: "ready".into(),
        version: "0.4.0+old".into(),
    });
    let outcome = prepare_engine(&mut host, &paths);
    assert_eq!(outcome.state.phase, DesktopPhase::PackageMismatch);
    assert_eq!(host.stop_engine_calls, 0);
    assert_eq!(host.launch_calls, 0);
    assert!(outcome
        .state
        .notice
        .unwrap_or_default()
        .contains("package manager"));
}

#[test]
fn user_mode_mismatch_restarts_without_stopping_applications() {
    let paths = paths();
    let mut host = FakeHost::new("0.5.0+new");
    host.discovery = Some(discovery("0.4.0+old"));
    host.ready = Some(ReadyInfo {
        status: "ready".into(),
        version: "0.4.0+old".into(),
    });
    let mut replacement = discovery("0.5.0+new");
    replacement.owner = Some("desktop".into());
    replacement.pid = Some(5151);
    host.launch_behavior = LaunchBehavior::Ready {
        discovery: replacement,
        ready: ReadyInfo {
            status: "ready".into(),
            version: "0.5.0+new".into(),
        },
        pid: 5151,
    };
    let outcome = prepare_engine(&mut host, &paths);
    assert_eq!(outcome.state.phase, DesktopPhase::Ready);
    assert_eq!(host.stop_engine_calls, 1);
    assert_eq!(host.stop_apps_calls, 0);
    assert_eq!(host.launch_calls, 1);
    assert!(outcome.state.engine_owned);
    assert_eq!(outcome.state.running_version.as_deref(), Some("0.5.0+new"));
    assert!(outcome
        .state
        .notice
        .unwrap_or_default()
        .contains("left running for adoption"));
}

#[test]
fn startup_failure_and_timeout_include_log_and_cleanup() {
    let paths = paths();
    let mut host = FakeHost::new("0.5.0+new");
    host.launch_behavior = LaunchBehavior::ExitImmediately;
    host.log_tail = "synthetic startup failure line".into();
    let outcome = prepare_engine(&mut host, &paths);
    assert_eq!(outcome.state.phase, DesktopPhase::Failed);
    assert!(outcome
        .state
        .error
        .unwrap_or_default()
        .contains("exited before becoming ready"));
    assert_eq!(
        outcome.state.log_tail.as_deref(),
        Some("synthetic startup failure line")
    );
    assert_eq!(outcome.state.engine_log, paths.engine_log.to_string_lossy());

    let mut host = FakeHost::new("0.5.0+new");
    host.launch_behavior = LaunchBehavior::NeverReady;
    let outcome = prepare_engine(&mut host, &paths);
    assert_eq!(outcome.state.phase, DesktopPhase::Failed);
    assert!(outcome
        .state
        .error
        .unwrap_or_default()
        .contains("did not become ready"));
    assert!(host
        .last_process_killed
        .as_ref()
        .unwrap()
        .load(Ordering::SeqCst));
}

#[test]
fn invalid_port_configuration_is_surfaced_before_the_raw_log() {
    let paths = paths();
    let mut host = FakeHost::new("0.5.0+new");
    host.launch_behavior = LaunchBehavior::ExitImmediately;
    host.log_tail = r#"{"level":"ERROR","msg":"launcher.startup-failed","stage":"state","error":"initialize state: NEOSCO_ADMIN_PORT must be within 20000–20015"}"#.into();
    let outcome = prepare_engine(&mut host, &paths);
    assert_eq!(outcome.state.phase, DesktopPhase::Failed);
    let error = outcome.state.error.unwrap_or_default();
    assert!(
        error.contains("NEOSCO_ADMIN_PORT") && error.contains("20000–20015"),
        "unexpected error: {error}"
    );
    assert!(outcome.state.log_tail.is_some());

    let mut host = FakeHost::new("0.5.0+new");
    host.launch_behavior = LaunchBehavior::ExitImmediately;
    host.log_tail =
        r#"{"level":"ERROR","msg":"launcher.startup-failed","error":"launcher port range must be within 1024–65535 and fit at least two full blocks"}"#.into();
    let outcome = prepare_engine(&mut host, &paths);
    let error = outcome.state.error.unwrap_or_default();
    assert!(
        error.contains("1024–65535") && error.contains("port range"),
        "unexpected error: {error}"
    );
}

#[test]
fn lock_contention_and_stale_discovery_are_actionable() {
    let paths = paths();
    let mut host = FakeHost::new("0.5.0+new");
    host.launch_behavior = LaunchBehavior::ExitImmediately;
    host.log_tail =
        "launcher.startup-failed stage=state error=\"another launcher owns this data directory\""
            .into();
    let blocked = prepare_engine(&mut host, &paths);
    assert_eq!(blocked.state.phase, DesktopPhase::Failed);
    assert!(blocked
        .state
        .error
        .unwrap_or_default()
        .contains("already using this data directory"));

    let mut host = FakeHost::new("0.5.0+new");
    host.launch_behavior = LaunchBehavior::NeverReady;
    host.log_tail = "another launcher owns this data directory".into();
    let timeout = prepare_engine(&mut host, &paths);
    assert!(timeout
        .state
        .error
        .unwrap_or_default()
        .contains("already using this data directory"));
    assert!(host
        .last_process_killed
        .as_ref()
        .unwrap()
        .load(Ordering::SeqCst));

    let mut host = FakeHost::new("0.5.0+new");
    host.discovery = Some(discovery("0.5.0+old"));
    host.ready = None;
    let mut replacement = discovery("0.5.0+new");
    replacement.owner = Some("desktop".into());
    replacement.pid = Some(6161);
    host.launch_behavior = LaunchBehavior::Ready {
        discovery: replacement,
        ready: ReadyInfo {
            status: "ready".into(),
            version: "0.5.0+new".into(),
        },
        pid: 6161,
    };
    let outcome = prepare_engine(&mut host, &paths);
    assert_eq!(outcome.state.phase, DesktopPhase::Ready);
    assert_eq!(host.launch_calls, 1);
    assert_eq!(host.stop_engine_calls, 0);
    assert!(outcome.state.engine_owned);
}

#[test]
fn started_engine_with_wrong_identity_is_rejected() {
    let paths = paths();
    let mut host = FakeHost::new("0.5.0+new");
    host.launch_behavior = LaunchBehavior::ReadyMismatch {
        discovery: discovery("0.4.0+old"),
        ready: ReadyInfo {
            status: "ready".into(),
            version: "0.4.0+old".into(),
        },
        pid: 77,
    };
    let outcome = prepare_engine(&mut host, &paths);
    assert_eq!(outcome.state.phase, DesktopPhase::Failed);
    assert!(outcome
        .state
        .error
        .unwrap_or_default()
        .contains("bundled engine identity"));
    assert_eq!(host.stop_engine_calls, 1);
}

#[test]
fn setup_and_browser_actions_use_local_credentials_correctly() {
    let paths = paths();
    let mut host = FakeHost::new("0.5.0+new");
    host.discovery = Some(discovery("0.5.0+new"));
    host.ready = Some(ReadyInfo {
        status: "ready".into(),
        version: "0.5.0+new".into(),
    });
    host.login = Err(ApiFailure {
        status: Some(409),
        message: "setup".into(),
        setup_required: true,
    });
    let outcome = prepare_engine(&mut host, &paths);
    assert_eq!(outcome.state.phase, DesktopPhase::Ready);
    assert!(outcome.state.setup_required);
    assert_eq!(outcome.state.setup_code.as_deref(), Some("SETUP-CODE"));
    assert_eq!(
        enter_console(&mut host, outcome.discovery.as_ref().unwrap(), true).unwrap(),
        "http://127.0.0.1:20001/neosco-launcher/"
    );
    let mut opened = 0;
    let mut opener = |_url: &str| {
        opened += 1;
        Ok(())
    };
    assert!(open_in_browser(&mut host, outcome.discovery.as_ref().unwrap(), &mut opener).is_err());
    assert_eq!(opened, 0);

    host.login = Ok(link());
    let mut captured = String::new();
    let mut opener = |url: &str| {
        captured = url.to_string();
        Ok(())
    };
    open_in_browser(&mut host, outcome.discovery.as_ref().unwrap(), &mut opener).unwrap();
    assert_eq!(captured, link().url);
    assert_eq!(
        enter_console(&mut host, outcome.discovery.as_ref().unwrap(), false).unwrap(),
        link().url
    );

    let bad = LoginLink {
        url: "https://evil.example/neosco-launcher/login?token=abc".into(),
        expires: 1,
    };
    host.login = Ok(bad);
    let mut opener = |_url: &str| panic!("must not open invalid URL");
    assert!(open_in_browser(&mut host, outcome.discovery.as_ref().unwrap(), &mut opener).is_err());
}

#[test]
fn quit_choices_stop_apps_or_leave_detached() {
    let paths = paths();
    let mut host = FakeHost::new("0.5.0+new");
    let existing = discovery("0.5.0+new");
    host.discovery = Some(existing.clone());
    quit_engine(
        &mut host,
        &paths,
        Some(&existing),
        true,
        QuitChoice::LeaveRunning,
    )
    .unwrap();
    assert_eq!(host.stop_apps_calls, 0);
    assert_eq!(host.stop_engine_calls, 0);

    let mut host = FakeHost::new("0.5.0+new");
    host.discovery = Some(existing.clone());
    quit_engine(
        &mut host,
        &paths,
        Some(&existing),
        true,
        QuitChoice::StopApps,
    )
    .unwrap();
    assert_eq!(host.stop_apps_calls, 1);
    assert_eq!(host.stop_engine_calls, 1);

    let mut host = FakeHost::new("0.5.0+new");
    host.discovery = Some(existing.clone());
    quit_engine(
        &mut host,
        &paths,
        Some(&existing),
        false,
        QuitChoice::StopApps,
    )
    .unwrap();
    assert_eq!(host.stop_apps_calls, 1);
    assert_eq!(host.stop_engine_calls, 0);

    let mut host = FakeHost::new("0.5.0+new");
    host.discovery = Some(existing.clone());
    host.stop_apps_summary = StopSummary {
        stopped: 0,
        failed: 1,
    };
    assert!(quit_engine(
        &mut host,
        &paths,
        Some(&existing),
        true,
        QuitChoice::StopApps
    )
    .is_err());
    assert_eq!(host.stop_engine_calls, 0);
}

#[test]
fn service_install_stops_user_engine_without_stopping_apps() {
    let paths = paths();
    let mut host = FakeHost::new("0.5.0+new");
    host.discovery = Some(discovery("0.5.0+new"));
    host.ready = Some(ReadyInfo {
        status: "ready".into(),
        version: "0.5.0+new".into(),
    });
    let mut service = discovery("0.5.0+new");
    service.service_manager = Some("systemd".into());
    service.pid = Some(9999);
    host.service_state = Some((
        service,
        ReadyInfo {
            status: "ready".into(),
            version: "0.5.0+new".into(),
        },
    ));
    let outcome = install_service(
        &mut host,
        &paths,
        Some(&discovery("0.5.0+new")),
        "0.5.0+new",
    )
    .unwrap();
    assert_eq!(outcome.state.phase, DesktopPhase::Ready);
    assert!(outcome.state.service_mode);
    assert!(!outcome.state.engine_owned);
    assert_eq!(host.stop_engine_calls, 1);
    assert_eq!(host.stop_apps_calls, 0);
    assert_eq!(host.install_service_calls, 1);
    assert!(outcome.state.navigate_url.is_some());
}

#[test]
fn service_install_failure_restores_user_engine() {
    let paths = paths();
    let mut host = FakeHost::new("0.5.0+new");
    host.discovery = Some(discovery("0.5.0+new"));
    host.ready = Some(ReadyInfo {
        status: "ready".into(),
        version: "0.5.0+new".into(),
    });
    host.service_install = Err("administrator privileges are required".into());
    let mut restarted = discovery("0.5.0+new");
    restarted.owner = Some("desktop".into());
    host.launch_behavior = LaunchBehavior::Ready {
        discovery: restarted,
        ready: ReadyInfo {
            status: "ready".into(),
            version: "0.5.0+new".into(),
        },
        pid: 333,
    };
    let err = install_service(
        &mut host,
        &paths,
        Some(&discovery("0.5.0+new")),
        "0.5.0+new",
    )
    .unwrap_err();
    assert!(err.contains("administrator privileges"));
    assert_eq!(host.install_service_calls, 1);
    assert_eq!(host.launch_calls, 1);
}

#[test]
fn service_install_refuses_unsupported_or_already_service_mode() {
    let paths = paths();
    let mut host = FakeHost::new("0.5.0+new");
    host.service_supported = false;
    assert!(install_service(&mut host, &paths, None, "0.5.0+new").is_err());
    let mut host = FakeHost::new("0.5.0+new");
    let mut existing = discovery("0.5.0+new");
    existing.service_manager = Some("launchd".into());
    let err = install_service(&mut host, &paths, Some(&existing), "0.5.0+new").unwrap_err();
    assert!(err.contains("already running as a host service"));
}

#[test]
fn launch_error_is_reported_with_log_tail() {
    let paths = paths();
    let mut host = FakeHost::new("0.5.0+new");
    host.launch_behavior = LaunchBehavior::Error("synthetic spawn failure".into());
    host.log_tail = "tail".into();
    let outcome = prepare_engine(&mut host, &paths);
    assert_eq!(outcome.state.phase, DesktopPhase::Failed);
    assert!(outcome
        .state
        .error
        .unwrap_or_default()
        .contains("synthetic spawn failure"));
    assert_eq!(outcome.state.log_tail.as_deref(), Some("tail"));
    assert_eq!(host.launch_calls, 1);
}

#[test]
fn stop_and_reopen_registered_mac_service_only_by_explicit_choice() {
    let paths = paths();
    let mut host = FakeHost::new(BUILD);
    let mut mac = discovery(BUILD);
    mac.service_manager = Some("launchd".into());
    mac.owner = Some("desktop".into());
    host.discovery = Some(mac.clone());
    assert!(quit_engine(
        &mut host,
        &paths,
        Some(&mac),
        false,
        QuitChoice::StopService
    )
    .is_err());
    host.managed_by_launchd = true;
    let mut other = mac.clone();
    other.owner = Some("package".into());
    assert!(quit_engine(
        &mut host,
        &paths,
        Some(&other),
        false,
        QuitChoice::StopService
    )
    .is_err());
    assert_eq!(host.stop_apps_calls, 0);
    quit_engine(&mut host, &paths, Some(&mac), false, QuitChoice::StopApps).unwrap();
    assert_eq!(host.stop_engine_calls, 0);
    host.stop_apps_summary.failed = 1;
    assert!(quit_engine(
        &mut host,
        &paths,
        Some(&mac),
        false,
        QuitChoice::StopService
    )
    .is_err());
    assert_eq!(host.stop_engine_calls, 0);
    host.stop_apps_summary.failed = 0;
    quit_engine(
        &mut host,
        &paths,
        Some(&mac),
        false,
        QuitChoice::StopService,
    )
    .unwrap();
    assert_eq!(host.stop_engine_calls, 1);
    assert!(host.discovery.is_none());
    assert_eq!(
        prepare_engine(&mut host, &paths).state.phase,
        DesktopPhase::ServiceStopped
    );
    let stopped = inspect_service(&mut host, &paths).unwrap().state;
    assert_eq!(stopped.service_actions, [ServiceAction::Start]);
    let cancelled = control_service(&mut host, &paths, &stopped, ServiceAction::Start).unwrap_err();
    assert!(cancelled.contains("cancelled"));
    host.service_state = Some((
        mac,
        ReadyInfo {
            status: "ready".into(),
            version: BUILD.into(),
        },
    ));
    control_service(&mut host, &paths, &stopped, ServiceAction::Start).unwrap();
    let outcome = prepare_engine(&mut host, &paths);
    assert_eq!(outcome.state.phase, DesktopPhase::Ready);
    assert!(outcome.state.service_mode);
    assert!(outcome.state.navigate_url.is_some());
    assert_eq!(host.launch_calls, 0);
}

const BUILD: &str = concat!(env!("CARGO_PKG_VERSION"), "+new");

fn mac_engine(version: &str, pid: u32) -> (Discovery, ReadyInfo) {
    let mut d = discovery(version);
    d.service_manager = Some("launchd".into());
    d.owner = Some("desktop".into());
    d.pid = Some(pid);
    (
        d,
        ReadyInfo {
            status: "ready".into(),
            version: version.into(),
        },
    )
}

fn mac_service(version: &str) -> FakeHost {
    let mut host = FakeHost::new(BUILD);
    host.managed_by_launchd = true;
    let (d, r) = mac_engine(version, 1111);
    host.discovery = Some(d);
    host.ready = Some(r);
    host
}

#[test]
fn upgrade_then_restart_verifies_new_pid_and_exact_build_and_preserves_apps() {
    let paths = paths();
    let mut host = mac_service("0.7.2+old");
    let review = prepare_engine(&mut host, &paths).state;
    assert_eq!(review.phase, DesktopPhase::ServiceMismatch);
    assert_eq!(
        review.service_actions,
        [ServiceAction::Upgrade, ServiceAction::Stop]
    );
    assert!(host.service_actions.is_empty());
    assert!(control_service(&mut host, &paths, &review, ServiceAction::Restart).is_err());
    assert!(host.service_actions.is_empty());
    assert!(
        control_service(&mut host, &paths, &review, ServiceAction::Upgrade)
            .unwrap_err()
            .contains("cancelled")
    );
    assert_eq!(host.discovery.as_ref().unwrap().pid, Some(1111));
    host.service_state = Some(mac_engine(BUILD, 2222));
    let upgraded = control_service(&mut host, &paths, &review, ServiceAction::Upgrade).unwrap();
    assert_eq!(upgraded.state.engine_pid, Some(2222));
    assert_eq!(
        upgraded.state.service_actions,
        [ServiceAction::Restart, ServiceAction::Stop]
    );
    host.service_state = Some(mac_engine(BUILD, 3333));
    let restarted =
        control_service(&mut host, &paths, &upgraded.state, ServiceAction::Restart).unwrap();
    assert_eq!(restarted.state.engine_pid, Some(3333));
    assert_eq!(restarted.state.phase, DesktopPhase::Ready);
    let stopped =
        control_service(&mut host, &paths, &restarted.state, ServiceAction::Stop).unwrap();
    assert_eq!(stopped.state.phase, DesktopPhase::ServiceStopped);
    assert_eq!(
        (
            host.stop_apps_calls,
            host.launch_calls,
            host.install_service_calls,
            host.login_calls
        ),
        (0, 0, 0, 0)
    );
}

#[test]
fn service_control_rejects_downgrade_drift_and_wrong_owner() {
    let paths = paths();
    for version in [
        "99.0.0",
        "unrecognized",
        concat!(env!("CARGO_PKG_VERSION"), "+other"),
    ] {
        let mut host = mac_service(version);
        let state = prepare_engine(&mut host, &paths).state;
        assert_eq!(state.service_actions, [ServiceAction::Stop]);
        assert!(control_service(&mut host, &paths, &state, ServiceAction::Upgrade).is_err());
        assert!(host.service_actions.is_empty());
    }
    let mut host = mac_service(BUILD);
    let review = prepare_engine(&mut host, &paths).state;
    host.discovery.as_mut().unwrap().pid = Some(123);
    assert!(control_service(&mut host, &paths, &review, ServiceAction::Stop).is_err());
    host.native_pid = Some(1111);
    assert!(inspect_service(&mut host, &paths).is_err());
    host.discovery.as_mut().unwrap().pid = Some(1111);
    host.expected = Ok("99.0.0".into());
    assert!(control_service(&mut host, &paths, &review, ServiceAction::Restart).is_err());
    host.discovery.as_mut().unwrap().owner = Some("package".into());
    assert!(control_service(&mut host, &paths, &review, ServiceAction::Stop).is_err());
    host.managed_by_launchd = false;
    assert!(control_service(&mut host, &paths, &review, ServiceAction::Stop).is_err());
    assert!(host.service_actions.is_empty());
}

#[test]
fn cannot_claim_restart_when_old_process_survives_or_wrong_build_answers() {
    let paths = paths();
    for (version, pid, error) in [
        (BUILD, 1111, "in time"),
        ("0.7.2+old", 3333, "different build"),
    ] {
        let mut host = mac_service(BUILD);
        let review = prepare_engine(&mut host, &paths).state;
        host.service_state = Some(mac_engine(version, pid));
        let err = control_service(&mut host, &paths, &review, ServiceAction::Restart).unwrap_err();
        assert!(err.contains(error));
        assert_eq!(host.stop_apps_calls, 0);
    }
}

#[test]
fn disconnected_mac_service_never_spawns_a_competitor_or_confirms_app_shutdown() {
    let paths = paths();
    let mut host = mac_service(BUILD);
    let cached = host.discovery.clone();
    host.ready = None;
    let offline = prepare_engine(&mut host, &paths);
    assert_eq!(offline.state.phase, DesktopPhase::ServiceUnreachable);
    assert!(offline.discovery.is_none());
    assert_eq!(
        offline.state.service_actions,
        [ServiceAction::Restart, ServiceAction::Stop]
    );
    host.stop_apps_error = Some("connection refused".into());
    let err = quit_engine(
        &mut host,
        &paths,
        cached.as_ref(),
        false,
        QuitChoice::StopService,
    )
    .unwrap_err();
    assert!(err.contains("Could not confirm") && err.contains("connection refused"));
    host.discovery.as_mut().unwrap().local_token = Some("replaced".into());
    assert!(quit_engine(
        &mut host,
        &paths,
        cached.as_ref(),
        false,
        QuitChoice::StopService
    )
    .is_err());
    host.discovery = None;
    host.native_pid = Some(1111);
    let no_record = prepare_engine(&mut host, &paths);
    assert_eq!(no_record.state.phase, DesktopPhase::ServiceUnreachable);
    assert_eq!(no_record.state.service_actions, [ServiceAction::Stop]);
    assert!(quit_engine(
        &mut host,
        &paths,
        cached.as_ref(),
        false,
        QuitChoice::StopService
    )
    .is_err());
    quit_engine(&mut host, &paths, None, false, QuitChoice::LeaveRunning).unwrap();
    assert_eq!(
        (
            host.stop_apps_calls,
            host.stop_engine_calls,
            host.launch_calls
        ),
        (1, 0, 0)
    );
    control_service(&mut host, &paths, &no_record.state, ServiceAction::Stop).unwrap();
}

#[test]
fn quit_reports_partial_stop_if_service_still_running() {
    let paths = paths();
    let mut host = mac_service(BUILD);
    let cached = host.discovery.clone();
    host.native_pid = Some(1111);
    let err = quit_engine(
        &mut host,
        &paths,
        cached.as_ref(),
        false,
        QuitChoice::StopService,
    )
    .unwrap_err();
    assert!(err.contains("Applications stopped") && err.contains("still reports"));
}

#[test]
fn inspection_never_starts_or_signs_in_and_reconnected_shutdown_is_verified() {
    let paths = paths();
    let mut host = FakeHost::new("1");
    assert!(inspect_engine(&mut host, &paths, "1").is_err());
    let mut d = discovery("1");
    d.owner = Some("desktop".into());
    host.discovery = Some(d.clone());
    host.ready = Some(ReadyInfo {
        status: "ready".into(),
        version: "1".into(),
    });
    let checked = inspect_engine(&mut host, &paths, "1").unwrap();
    assert!(checked.state.desktop_managed && !checked.state.engine_owned);
    assert_eq!((host.launch_calls, host.login_calls), (0, 0));
    host.discovery.as_mut().unwrap().local_token = Some("changed".into());
    assert!(quit_engine(&mut host, &paths, Some(&d), false, QuitChoice::StopDesktop).is_err());
    host.discovery = Some(d.clone());
    host.managed_by_launchd = true;
    assert!(quit_engine(&mut host, &paths, Some(&d), false, QuitChoice::StopDesktop).is_err());
    assert_eq!(host.stop_apps_calls, 0);
    host.managed_by_launchd = false;
    quit_engine(&mut host, &paths, Some(&d), false, QuitChoice::StopDesktop).unwrap();
    assert_eq!((host.stop_apps_calls, host.stop_engine_calls), (1, 1));
}

#[test]
fn inspect_engine_deduplicates_launchd_and_expected_version_checks() {
    let paths = paths();
    let mut host = mac_service(BUILD);
    host.reset_service_counters();

    let outcome = inspect_engine(&mut host, &paths, BUILD).unwrap();
    assert_eq!(outcome.state.phase, DesktopPhase::Ready);
    assert_eq!(outcome.state.engine_pid, Some(1111));
    assert_eq!(
        outcome.state.service_actions,
        [ServiceAction::Restart, ServiceAction::Stop]
    );
    assert_eq!(host.launchd_manages_calls.get(), 1);
    assert_eq!(host.launchd_pid_calls.get(), 1);
    assert_eq!(host.expected_calls, 0);
}

#[test]
fn control_service_reuses_pid_and_checks_launchd_manages_on_confirmation() {
    let mut paths = paths();
    paths.timeouts.startup = Duration::from_secs(2);
    paths.timeouts.poll = Duration::from_millis(1);
    let mut host = mac_service(BUILD);
    let review = prepare_engine(&mut host, &paths).state;

    host.reset_service_counters();
    host.service_state = Some(mac_engine(BUILD, 2222));
    host.ready_after_operate = 9;

    let restarted = control_service(&mut host, &paths, &review, ServiceAction::Restart).unwrap();
    assert_eq!(restarted.state.phase, DesktopPhase::Ready);
    assert_eq!(restarted.state.engine_pid, Some(2222));
    // Pre-authorization inspect_service accounts for 1 launchd_manages, 1 launchd_pid,
    // and 1 expected_version call. The 10-tick wait loop adds 10 launchd_pid calls
    // (1 per tick) and 1 launchd_manages confirmation call.
    assert_eq!(host.expected_calls, 1);
    assert_eq!(host.launchd_pid_calls.get(), 11);
    assert_eq!(host.launchd_manages_calls.get(), 2);

    host.reset_service_counters();
    let stopped =
        control_service(&mut host, &paths, &restarted.state, ServiceAction::Stop).unwrap();
    assert_eq!(stopped.state.phase, DesktopPhase::ServiceStopped);
    assert_eq!(host.expected_calls, 1);
    assert_eq!(host.launchd_pid_calls.get(), 2);
    assert_eq!(host.launchd_manages_calls.get(), 2);
}

#[test]
fn inspect_engine_non_launchd_preserves_readyz_and_identity_precedence_over_admin_blocked() {
    let paths = paths();

    // readyz failure takes precedence over admin_blocked true or error
    for blocked in [Ok(true), Err("session check failed".into())] {
        let mut host = FakeHost::new("1");
        host.discovery = Some(discovery("1"));
        host.ready = None;
        host.admin_blocked_result = blocked;
        let err = inspect_engine(&mut host, &paths, "1").unwrap_err();
        assert_eq!(err, "not ready");
    }

    // discovery vs readyz version mismatch takes precedence over admin_blocked true or error
    for blocked in [Ok(true), Err("session check failed".into())] {
        let mut host = FakeHost::new("1");
        host.discovery = Some(discovery("1"));
        host.ready = Some(ReadyInfo {
            status: "ready".into(),
            version: "2".into(),
        });
        host.admin_blocked_result = blocked;
        let err = inspect_engine(&mut host, &paths, "1").unwrap_err();
        assert_eq!(err, "The engine identity changed. Check again.");
    }

    // admin_blocked Ok(true) marks admin_access_blocked and Failed
    let mut host = FakeHost::new("1");
    host.discovery = Some(discovery("1"));
    host.ready = Some(ReadyInfo {
        status: "ready".into(),
        version: "1".into(),
    });
    host.admin_blocked_result = Ok(true);
    let blocked = inspect_engine(&mut host, &paths, "1").unwrap();
    assert!(blocked.state.admin_access_blocked);
    assert_eq!(blocked.state.phase, DesktopPhase::Failed);
    assert!(blocked.state.notice.is_none());
    assert!(blocked
        .state
        .error
        .as_deref()
        .unwrap_or("")
        .contains("admin address list blocks"));

    // admin_blocked Err propagates when readyz and identity check succeed
    host.admin_blocked_result = Err("Cannot verify console access (HTTP 500).".into());
    let err = inspect_engine(&mut host, &paths, "1").unwrap_err();
    assert_eq!(err, "Cannot verify console access (HTTP 500).");
}

#[test]
fn inspect_engine_launchd_preserves_unreachable_and_identity_precedence_over_admin_blocked() {
    let paths = paths();

    // ServiceUnreachable (readyz failure) ignores admin_blocked true or error
    for blocked in [Ok(true), Err("session check failed".into())] {
        let mut host = mac_service(BUILD);
        host.ready = None;
        host.admin_blocked_result = blocked;
        let outcome = inspect_engine(&mut host, &paths, BUILD).unwrap();
        assert_eq!(outcome.state.phase, DesktopPhase::ServiceUnreachable);
        assert!(!outcome.state.admin_access_blocked);
        assert!(outcome.discovery.is_none());
    }

    // discovery vs readyz version mismatch returns identity error before inspecting admin_blocked
    for blocked in [Ok(true), Err("session check failed".into())] {
        let mut host = mac_service(BUILD);
        host.ready = Some(ReadyInfo {
            status: "ready".into(),
            version: "9.9.9+other".into(),
        });
        host.admin_blocked_result = blocked;
        let err = inspect_engine(&mut host, &paths, BUILD).unwrap_err();
        assert_eq!(
            err,
            "Service identity changed during the check. Check again."
        );
    }

    // admin_blocked Ok(true) marks admin_access_blocked and Failed
    let mut host = mac_service(BUILD);
    host.admin_blocked_result = Ok(true);
    let blocked = inspect_engine(&mut host, &paths, BUILD).unwrap();
    assert!(blocked.state.admin_access_blocked);
    assert_eq!(blocked.state.phase, DesktopPhase::Failed);
    assert!(blocked.state.notice.is_none());
    assert!(blocked
        .state
        .error
        .as_deref()
        .unwrap_or("")
        .contains("admin address list blocks"));

    // admin_blocked Err propagates when launchd service is ready
    host.admin_blocked_result = Err("Cannot verify console access (HTTP 500).".into());
    let err = inspect_engine(&mut host, &paths, BUILD).unwrap_err();
    assert_eq!(err, "Cannot verify console access (HTTP 500).");
}

struct UpdateFakeHost {
    supported: bool,
    launchd: bool,
    pid: Option<u32>,
    plan_ext: &'static str,
    download_err: Option<String>,
    apply_err: Option<String>,
    events: Vec<String>,
}

impl UpdateFakeHost {
    fn new(plan_ext: &'static str) -> Self {
        Self {
            supported: true,
            launchd: false,
            pid: None,
            plan_ext,
            download_err: None,
            apply_err: None,
            events: Vec::new(),
        }
    }
}

impl Host for UpdateFakeHost {
    fn system_service_supported(&self) -> bool {
        true
    }
    fn launchd_manages(&self, _paths: &EnginePaths) -> Result<bool, String> {
        Ok(self.launchd)
    }
    fn launchd_pid(&self) -> Result<Option<u32>, String> {
        Ok(self.pid)
    }
    fn desktop_update_supported(&self) -> bool {
        self.supported
    }
    fn check_desktop_update(&mut self, _paths: &EnginePaths) -> Result<DesktopUpdateCheck, String> {
        self.events.push("check".into());
        Ok(DesktopUpdateCheck {
            supported: true,
            key_configured: true,
            current: env!("CARGO_PKG_VERSION").into(),
            url: "https://example.test/update.json".into(),
            version: Some("0.7.7".into()),
            commit: Some("a".repeat(40)),
            published_at: None,
            notes: Some("Fixes".into()),
            available: true,
            installer_available: true,
            artifact_path: Some("installer".into()),
            sha256: Some("b".repeat(64)),
            size: Some(42),
            release_url: None,
            checked_at: 100,
            error: None,
        })
    }
    fn download_desktop_update(
        &mut self,
        paths: &EnginePaths,
        version: &str,
        sha256: &str,
    ) -> Result<DesktopUpdatePlan, String> {
        self.events.push("download".into());
        if let Some(err) = &self.download_err {
            return Err(err.clone());
        }
        Ok(DesktopUpdatePlan {
            path: paths
                .data_dir
                .join("updates/staged")
                .join(format!("desktop-1.{}", self.plan_ext)),
            version: version.into(),
            sha256: sha256.into(),
            size: 42,
        })
    }
    fn apply_desktop_update(
        &mut self,
        _paths: &EnginePaths,
        _plan: &DesktopUpdatePlan,
        mode: DesktopUpdateMode,
    ) -> Result<(), String> {
        self.events.push(format!("apply:{mode:?}"));
        if let Some(err) = &self.apply_err {
            return Err(err.clone());
        }
        Ok(())
    }
    fn relaunch_desktop(&mut self) -> Result<(), String> {
        self.events.push("relaunch".into());
        Ok(())
    }
    fn expected_version(&mut self, _engine: &Path) -> Result<String, String> {
        Ok("0.7.6".into())
    }
    fn read_discovery(&mut self, _path: &Path) -> Result<Option<Discovery>, String> {
        Ok(None)
    }
    fn readyz(&mut self, _discovery: &Discovery) -> Result<ReadyInfo, String> {
        Err("offline".into())
    }
    fn admin_blocked(&mut self, _discovery: &Discovery) -> Result<bool, String> {
        Ok(false)
    }
    fn create_login_link(&mut self, _discovery: &Discovery) -> Result<LoginLink, ApiFailure> {
        Err(ApiFailure {
            status: None,
            message: "offline".into(),
            setup_required: false,
        })
    }
    fn preview_admin_recovery(
        &mut self,
        _discovery: &Discovery,
    ) -> Result<AdminRecoveryPreview, String> {
        Err("unused".into())
    }
    fn recover_admin_access(
        &mut self,
        _discovery: &Discovery,
        _reset: bool,
    ) -> Result<AdminRecoveryResult, String> {
        Err("unused".into())
    }
    fn stop_apps(&mut self, _discovery: &Discovery) -> Result<StopSummary, String> {
        self.events.push("stop_apps".into());
        Ok(StopSummary {
            stopped: 0,
            failed: 0,
        })
    }
    fn stop_engine(&mut self, _discovery: &Discovery) -> Result<(), String> {
        self.events.push("stop_engine".into());
        Ok(())
    }
    fn wait_unavailable(
        &mut self,
        _runtime_path: &Path,
        _discovery: &Discovery,
        _timeout: Duration,
    ) -> Result<(), String> {
        self.events.push("wait_unavailable".into());
        Ok(())
    }
    fn launch(&mut self, _spec: &LaunchSpec) -> Result<Box<dyn EngineProcess>, String> {
        Err("unused".into())
    }
    fn install_service(&mut self, _engine: &Path, _data_dir: &Path) -> Result<String, String> {
        Err("unused".into())
    }
    fn tail_log(&self, _path: &Path, _max_bytes: usize) -> String {
        String::new()
    }
}

#[test]
fn desktop_update_orchestration_covers_service_stopped_and_platform_modes() {
    let paths = paths();
    let sha = "b".repeat(64);

    // Unsupported platform
    let mut unsupported = UpdateFakeHost::new("dmg");
    unsupported.supported = false;
    assert!(
        !check_desktop_update(&mut unsupported, &paths)
            .unwrap()
            .supported
    );
    assert!(apply_desktop_update(&mut unsupported, &paths, None, false, "0.7.7", &sha).is_err());

    // Invalid review arguments fail before downloading
    let mut host = UpdateFakeHost::new("dmg");
    assert!(apply_desktop_update(&mut host, &paths, None, false, "v0.7.7", &sha).is_err());
    assert!(apply_desktop_update(&mut host, &paths, None, false, "0.7.7", "bad").is_err());
    assert!(host.events.is_empty());

    // Download failure leaves running engine untouched
    let d = discovery("0.7.6");
    host.download_err = Some("integrity mismatch".into());
    assert!(apply_desktop_update(&mut host, &paths, Some(&d), true, "0.7.7", &sha).is_err());
    assert_eq!(host.events, vec!["download"]);

    // macOS service stopped: works offline without discovery
    let mut mac_stopped = UpdateFakeHost::new("dmg");
    mac_stopped.launchd = true;
    mac_stopped.pid = None;
    let out = apply_desktop_update(&mut mac_stopped, &paths, None, false, "0.7.7", &sha).unwrap();
    assert!(out.exiting);
    assert_eq!(
        mac_stopped.events,
        vec!["download", "apply:MacServiceStopped", "relaunch"]
    );

    // macOS service running: carries reviewed PID
    let mut mac_running = UpdateFakeHost::new("dmg");
    mac_running.launchd = true;
    mac_running.pid = Some(1111);
    apply_desktop_update(&mut mac_running, &paths, Some(&d), false, "0.7.7", &sha).unwrap();
    assert_eq!(
        mac_running.events,
        vec![
            "download",
            "apply:MacServiceRunning { pid: 1111 }",
            "relaunch"
        ]
    );

    // macOS user mode cancel leaves owned engine running
    let mut mac_cancel = UpdateFakeHost::new("dmg");
    mac_cancel.apply_err = Some("cancelled".into());
    assert!(apply_desktop_update(&mut mac_cancel, &paths, Some(&d), true, "0.7.7", &sha).is_err());
    assert_eq!(mac_cancel.events, vec!["download", "apply:UserMode"]);

    // Windows user mode stops owned engine before launching installer (/RELAUNCH handles relaunch)
    let mut win_user = UpdateFakeHost::new("exe");
    apply_desktop_update(&mut win_user, &paths, Some(&d), true, "0.7.7", &sha).unwrap();
    assert_eq!(
        win_user.events,
        vec![
            "download",
            "stop_engine",
            "wait_unavailable",
            "apply:UserMode"
        ]
    );

    // Windows service mode delegates service stop/upgrade/start/relaunch to apply
    let mut win_service = UpdateFakeHost::new("exe");
    let mut sd = discovery("0.7.6");
    sd.service_manager = Some("windows".into());
    apply_desktop_update(&mut win_service, &paths, Some(&sd), false, "0.7.7", &sha).unwrap();
    assert_eq!(
        win_service.events,
        vec!["download", "apply:WindowsServiceRunning"]
    );
}

#[test]
fn poll_backoff_doubles_clamps_to_ceiling_and_remaining_deadline() {
    let paths = EnginePaths::new(
        "/tmp/neosco-test".into(),
        "/tmp/neosco-launcher".into(),
        "8080".into(),
    );
    assert_eq!(paths.timeouts.poll, Duration::from_millis(100));

    let mut backoff = PollBackoff::new(paths.timeouts.poll);
    let long = Duration::from_secs(5);
    assert_eq!(backoff.next_delay(long), Duration::from_millis(10));
    assert_eq!(backoff.next_delay(long), Duration::from_millis(20));
    assert_eq!(backoff.next_delay(long), Duration::from_millis(40));
    assert_eq!(backoff.next_delay(long), Duration::from_millis(80));
    assert_eq!(backoff.next_delay(long), Duration::from_millis(100));
    assert_eq!(backoff.next_delay(long), Duration::from_millis(100));

    // Remaining deadline clamping
    assert_eq!(
        backoff.next_delay(Duration::from_millis(35)),
        Duration::from_millis(35)
    );
    assert_eq!(backoff.next_delay(Duration::ZERO), Duration::ZERO);

    // Ceiling smaller than initial 10ms
    let mut small = PollBackoff::new(Duration::from_millis(5));
    assert_eq!(small.next_delay(long), Duration::from_millis(5));
    assert_eq!(small.next_delay(long), Duration::from_millis(5));

    // Zero ceiling
    let mut zero = PollBackoff::new(Duration::ZERO);
    assert_eq!(zero.next_delay(long), Duration::ZERO);
}

#[test]
fn fast_transitions_regression_benchmark_below_prior_100ms_floor() {
    let paths = EnginePaths::new(
        "/tmp/neosco-bench".into(),
        "/tmp/neosco-launcher".into(),
        "8080".into(),
    );
    assert_eq!(paths.timeouts.poll, Duration::from_millis(100));

    // Benchmark prepare_engine when the launched engine becomes ready on the second poll.
    let mut prepare_samples = Vec::with_capacity(5);
    for _ in 0..5 {
        let mut host = FakeHost::new("0.8.0");
        host.launch_behavior = LaunchBehavior::Ready {
            discovery: discovery("0.8.0"),
            ready: ReadyInfo {
                status: "ready".into(),
                version: "0.8.0".into(),
            },
            pid: 4242,
        };
        host.ready_after_checks = 1;
        let started = std::time::Instant::now();
        let outcome = prepare_engine(&mut host, &paths);
        let elapsed = started.elapsed();
        assert_eq!(outcome.state.phase, DesktopPhase::Ready);
        prepare_samples.push(elapsed);
    }
    prepare_samples.sort();
    let prepare_median = prepare_samples[prepare_samples.len() / 2];
    assert!(
        prepare_median < Duration::from_millis(45),
        "prepare_engine median latency {prepare_median:?} exceeded budget (prior fixed-sleep floor was 100ms); samples={prepare_samples:?}"
    );

    // Benchmark wait_service_ready (via install_service) when the service reports ready on the second poll.
    let mut service_samples = Vec::with_capacity(5);
    for _ in 0..5 {
        let mut host = FakeHost::new("0.8.0");
        let mut svc_discovery = discovery("0.8.0");
        svc_discovery.service_manager = Some("systemd".into());
        host.service_state = Some((
            svc_discovery,
            ReadyInfo {
                status: "ready".into(),
                version: "0.8.0".into(),
            },
        ));
        host.ready_after_checks = 1;
        let started = std::time::Instant::now();
        let outcome = install_service(&mut host, &paths, None, "0.8.0").unwrap();
        let elapsed = started.elapsed();
        assert_eq!(outcome.state.phase, DesktopPhase::Ready);
        service_samples.push(elapsed);
    }
    service_samples.sort();
    let service_median = service_samples[service_samples.len() / 2];
    assert!(
        service_median < Duration::from_millis(45),
        "wait_service_ready median latency {service_median:?} exceeded budget (prior fixed-sleep floor was 100ms); samples={service_samples:?}"
    );
}
