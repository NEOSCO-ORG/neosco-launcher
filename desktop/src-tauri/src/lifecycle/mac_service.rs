use super::{
    connect_login, fill_discovery, validate_discovery, DesktopPhase, EnginePaths, Host,
    PollBackoff, Prepared, PreparedOutcome,
};
use semver::Version;
use serde::{Deserialize, Serialize};
use std::time::Instant;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ServiceAction {
    Start,
    Stop,
    Restart,
    Upgrade,
}

fn newer_release(expected: &str, running: &str) -> bool {
    match (Version::parse(expected), Version::parse(running)) {
        (Ok(new), Ok(old)) => new.cmp_precedence(&old).is_gt(),
        _ => false,
    }
}

/// The caller has matched the launchd registration to this engine and data
/// directory. Readiness can fail independently of the native job's state.
pub(super) fn read_status(
    host: &mut dyn Host,
    paths: &EnginePaths,
    expected: &str,
    login: bool,
) -> Result<PreparedOutcome, String> {
    let pid = host.launchd_pid()?;
    let (outcome, _) = read_status_with_pid(host, paths, expected, login, false, pid)?;
    Ok(outcome)
}

pub(super) fn inspect_status(
    host: &mut dyn Host,
    paths: &EnginePaths,
    expected: &str,
) -> Result<(PreparedOutcome, Option<Result<bool, String>>), String> {
    let pid = host.launchd_pid()?;
    read_status_with_pid(host, paths, expected, false, true, pid)
}

fn read_status_with_pid(
    host: &mut dyn Host,
    paths: &EnginePaths,
    expected: &str,
    login: bool,
    probe_admin: bool,
    pid: Option<u32>,
) -> Result<(PreparedOutcome, Option<Result<bool, String>>), String> {
    let mut state = Prepared::base(paths, true);
    state.expected_version = expected.into();
    state.service_mode = true;
    state.desktop_managed = true;
    state.owner = Some("desktop".into());
    state.service_manager = Some("launchd".into());
    state.engine_pid = pid;
    let discovery = host.read_discovery(&paths.runtime_path)?;
    if let Some(d) = &discovery {
        validate_discovery(d)?;
        if d.service_manager.as_deref() != Some("launchd") || d.owner.as_deref() != Some("desktop")
        {
            return Err("The local engine does not belong to this Mac service. Check the service registration before continuing.".into());
        }
    }
    if let Some(d) = &discovery {
        if d.pid != pid && host.readyz(d).is_ok() {
            return Err("The console belongs to a different process than the Mac service. Check the active installation.".into());
        }
    }
    let mut connected = None;
    let mut admin_blocked = None;
    if let Some(pid) = pid {
        state.phase = DesktopPhase::ServiceUnreachable;
        state.notice = Some("The Mac service is running, but the console is unavailable. Check again after startup. Stopping the service alone leaves applications running.".into());
        if let Some(d) = discovery.filter(|d| d.pid == Some(pid)) {
            state.running_version = d.version.clone();
            let (ready, blocked) = if probe_admin {
                let (ready, blocked) = host.inspect_probe(&d);
                (ready, Some(blocked))
            } else {
                (host.readyz(&d), None)
            };
            if let Ok(info) = ready {
                if info.status != "ready" || d.version.as_ref().is_some_and(|v| v != &info.version)
                {
                    return Err("Service identity changed during the check. Check again.".into());
                }
                state.running_version = Some(info.version);
                fill_discovery(&mut state, &d);
                state.setup_required = d.setup_code.is_some();
                state.notice = None;
                state.phase = DesktopPhase::Ready;
                connected = Some(d);
                admin_blocked = blocked;
            }
        }
        if let Some(running) = &state.running_version {
            state.match_ok = running == expected;
            if state.match_ok {
                state.service_actions.push(ServiceAction::Restart);
            } else if newer_release(expected, running) {
                state.service_actions.push(ServiceAction::Upgrade);
                if connected.is_some() {
                    state.phase = DesktopPhase::ServiceMismatch;
                    state.notice = Some(format!("The Mac service is still running {running}. Upgrade service restarts it with {expected} from this app. No separate installer is needed."));
                }
            } else {
                state.phase = DesktopPhase::ServiceMismatch;
                state.notice = Some("The running build is newer or cannot be compared safely. Open the matching desktop app. An automatic downgrade is blocked.".into());
            }
        }
        state.service_actions.push(ServiceAction::Stop);
    } else {
        state.phase = DesktopPhase::ServiceStopped;
        state.notice = Some("The Mac service is stopped. Start it to reopen the console. Applications may still be running.".into());
        state.service_actions.push(ServiceAction::Start);
    }
    // A partial bundle replacement must not start an unexpected engine.
    if !matches!(Version::parse(expected), Ok(v) if v.cmp_precedence(&Version::parse(env!("CARGO_PKG_VERSION")).unwrap()).is_eq())
    {
        state.service_actions.retain(|a| *a == ServiceAction::Stop);
        state.notice = Some("The installed engine and desktop have different release versions. Replace the entire app before starting the service.".into());
    }
    if login && state.phase == DesktopPhase::Ready {
        if let Some(d) = &connected {
            connect_login(host, d, &mut state);
        }
    }
    Ok((
        PreparedOutcome {
            state,
            discovery: connected,
            process: None,
        },
        admin_blocked,
    ))
}

pub fn inspect_service(
    host: &mut dyn Host,
    paths: &EnginePaths,
) -> Result<PreparedOutcome, String> {
    if !host.launchd_manages(paths)? {
        return Err("This app does not own the registered Mac service. Open the copy installed for this data directory.".into());
    }
    let expected = host.expected_version(&paths.engine_binary)?;
    read_status(host, paths, &expected, false)
}

/// A service action never issues stop-all, installs a job or replaces a file.
/// Recheck the reviewed build and process before requesting authorization.
pub fn control_service(
    host: &mut dyn Host,
    paths: &EnginePaths,
    reviewed: &Prepared,
    action: ServiceAction,
) -> Result<PreparedOutcome, String> {
    let before = inspect_service(host, paths)?;
    if !reviewed.service_actions.contains(&action)
        || !before.state.service_actions.contains(&action)
        || before.state.engine_pid != reviewed.engine_pid
        || before.state.running_version != reviewed.running_version
        || before.state.expected_version != reviewed.expected_version
    {
        return Err(
            "The service or bundled engine changed. Check its status and review the action again."
                .into(),
        );
    }
    let old_pid = before.state.engine_pid;
    host.operate_launchd(action, old_pid)?;
    let started = Instant::now();
    let timeout = if action == ServiceAction::Stop {
        paths.timeouts.shutdown
    } else {
        paths.timeouts.startup
    };
    let mut backoff = PollBackoff::new(paths.timeouts.poll);
    loop {
        if let Ok(pid) = host.launchd_pid() {
            let changed = if action == ServiceAction::Stop {
                pid.is_none()
            } else {
                pid.is_some() && pid != old_pid
            };
            if changed {
                if let Ok((after, _)) =
                    read_status_with_pid(host, paths, &reviewed.expected_version, false, false, pid)
                {
                    if action == ServiceAction::Stop
                        && after.state.phase == DesktopPhase::ServiceStopped
                        && host.launchd_manages(paths)?
                    {
                        return Ok(after);
                    }
                    if action != ServiceAction::Stop
                        && after.discovery.is_some()
                        && host.launchd_manages(paths)?
                    {
                        if after.state.phase != DesktopPhase::Ready || !after.state.match_ok {
                            return Err("The service started a different build. Check the registered app and logs.".into());
                        }
                        return Ok(after);
                    }
                }
            }
        }
        let elapsed = started.elapsed();
        if elapsed >= timeout {
            return Err(if action == ServiceAction::Stop {
                "Could not confirm that the Mac service stopped. Check its status and logs."
            } else {
                "The new service did not report the expected build in time. Check service status and logs before retrying."
            }.into());
        }
        backoff.sleep(timeout.saturating_sub(elapsed));
    }
}
