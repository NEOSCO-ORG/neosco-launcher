use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sqlx::{Row, SqlitePool, sqlite::SqliteRow};
use sysinfo::{Pid, ProcessRefreshKind, ProcessStatus, ProcessesToUpdate, System, UpdateKind};
use tokio::process::Child;

use crate::state::now_utc_rfc3339;

use super::SupervisorError;
use super::process::StopSignal;

/// Persisted lifecycle state of a managed process in `process_runtime`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProcessRuntimeState {
    Starting,
    Running,
    Unhealthy,
    CrashLoop,
    Stopping,
    Stopped,
}

impl ProcessRuntimeState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Starting => "STARTING",
            Self::Running => "RUNNING",
            Self::Unhealthy => "UNHEALTHY",
            Self::CrashLoop => "CRASH_LOOP",
            Self::Stopping => "STOPPING",
            Self::Stopped => "STOPPED",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, SupervisorError> {
        match raw {
            "STARTING" => Ok(Self::Starting),
            "RUNNING" => Ok(Self::Running),
            "UNHEALTHY" => Ok(Self::Unhealthy),
            "CRASH_LOOP" => Ok(Self::CrashLoop),
            "STOPPING" => Ok(Self::Stopping),
            "STOPPED" => Ok(Self::Stopped),
            other => Err(SupervisorError::InvalidSettings(format!(
                "unknown process_runtime state '{other}'"
            ))),
        }
    }

    pub fn is_active(self) -> bool {
        !matches!(self, Self::Stopped)
    }
}

/// Persisted row in SQLite `process_runtime`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessRuntimeRecord {
    pub app_id: String,
    pub pid: u32,
    pub start_time_secs: u64,
    pub port: Option<u16>,
    pub config_fingerprint: String,
    pub job_name: Option<String>,
    pub state: ProcessRuntimeState,
    pub started_at: String,
    pub updated_at: String,
}

pub async fn upsert_process_runtime(
    pool: &SqlitePool,
    rec: &ProcessRuntimeRecord,
) -> Result<(), SupervisorError> {
    sqlx::query(
        "INSERT INTO process_runtime (\
           app_id, pid, start_time_secs, port, config_fingerprint, job_name, state, started_at, updated_at\
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) \
         ON CONFLICT(app_id) DO UPDATE SET \
           pid = excluded.pid, \
           start_time_secs = excluded.start_time_secs, \
           port = excluded.port, \
           config_fingerprint = excluded.config_fingerprint, \
           job_name = excluded.job_name, \
           state = excluded.state, \
           started_at = excluded.started_at, \
           updated_at = excluded.updated_at",
    )
    .bind(&rec.app_id)
    .bind(i64::from(rec.pid))
    .bind(i64::try_from(rec.start_time_secs).unwrap_or(i64::MAX))
    .bind(rec.port.map(i64::from))
    .bind(&rec.config_fingerprint)
    .bind(&rec.job_name)
    .bind(rec.state.as_str())
    .bind(&rec.started_at)
    .bind(&rec.updated_at)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn update_process_runtime_state(
    pool: &SqlitePool,
    app_id: &str,
    state: ProcessRuntimeState,
) -> Result<(), SupervisorError> {
    let now = now_utc_rfc3339();
    sqlx::query("UPDATE process_runtime SET state = ?, updated_at = ? WHERE app_id = ?")
        .bind(state.as_str())
        .bind(&now)
        .bind(app_id)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn get_process_runtime(
    pool: &SqlitePool,
    app_id: &str,
) -> Result<Option<ProcessRuntimeRecord>, SupervisorError> {
    let row = sqlx::query(
        "SELECT app_id, pid, start_time_secs, port, config_fingerprint, job_name, state, started_at, updated_at \
         FROM process_runtime WHERE app_id = ?",
    )
    .bind(app_id)
    .fetch_optional(pool)
    .await?;
    row.as_ref().map(decode_runtime_row).transpose()
}

pub async fn list_process_runtimes(
    pool: &SqlitePool,
) -> Result<Vec<ProcessRuntimeRecord>, SupervisorError> {
    let rows = sqlx::query(
        "SELECT app_id, pid, start_time_secs, port, config_fingerprint, job_name, state, started_at, updated_at \
         FROM process_runtime ORDER BY app_id ASC",
    )
    .fetch_all(pool)
    .await?;
    rows.iter().map(decode_runtime_row).collect()
}

pub async fn delete_process_runtime(
    pool: &SqlitePool,
    app_id: &str,
) -> Result<(), SupervisorError> {
    sqlx::query("DELETE FROM process_runtime WHERE app_id = ?")
        .bind(app_id)
        .execute(pool)
        .await?;
    Ok(())
}

fn decode_runtime_row(row: &SqliteRow) -> Result<ProcessRuntimeRecord, SupervisorError> {
    let pid_raw: i64 = row.try_get("pid")?;
    let start_raw: i64 = row.try_get("start_time_secs")?;
    let port_raw: Option<i64> = row.try_get("port")?;
    let state_raw: String = row.try_get("state")?;

    Ok(ProcessRuntimeRecord {
        app_id: row.try_get("app_id")?,
        pid: u32::try_from(pid_raw).unwrap_or(0),
        start_time_secs: u64::try_from(start_raw).unwrap_or(0),
        port: port_raw.and_then(|p| u16::try_from(p).ok()),
        config_fingerprint: row.try_get("config_fingerprint")?,
        job_name: row.try_get("job_name")?,
        state: ProcessRuntimeState::parse(&state_raw)?,
        started_at: row.try_get("started_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

/// Live OS process metrics retrieved via `sysinfo`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ProcessOsInfo {
    pub pid: u32,
    pub start_time_secs: u64,
    pub memory_bytes: u64,
    pub cpu_percent: f32,
    pub alive: bool,
}

/// Queries `sysinfo` for a single PID's start time, memory RSS, CPU usage, and liveness.
pub fn query_process_info(pid: u32) -> Option<ProcessOsInfo> {
    if pid == 0 {
        return None;
    }
    let sysinfo_pid = Pid::from_u32(pid);
    let mut sys = System::new();
    let refresh_kind = ProcessRefreshKind::nothing()
        .with_memory()
        .with_cpu()
        .with_exe(UpdateKind::OnlyIfNotSet);
    sys.refresh_processes_specifics(ProcessesToUpdate::Some(&[sysinfo_pid]), true, refresh_kind);

    let proc_entry = sys.process(sysinfo_pid)?;
    let alive = !matches!(
        proc_entry.status(),
        ProcessStatus::Zombie | ProcessStatus::Dead
    );
    Some(ProcessOsInfo {
        pid,
        start_time_secs: proc_entry.start_time(),
        memory_bytes: proc_entry.memory(),
        cpu_percent: proc_entry.cpu_usage(),
        alive,
    })
}

/// Queries `sysinfo` with an existing `System` instance so repeated CPU sampling works properly.
pub fn refresh_process_info(sys: &mut System, pid: u32) -> Option<ProcessOsInfo> {
    if pid == 0 {
        return None;
    }
    let sysinfo_pid = Pid::from_u32(pid);
    let refresh_kind = ProcessRefreshKind::nothing().with_memory().with_cpu();
    sys.refresh_processes_specifics(ProcessesToUpdate::Some(&[sysinfo_pid]), true, refresh_kind);

    let proc_entry = sys.process(sysinfo_pid)?;
    let alive = !matches!(
        proc_entry.status(),
        ProcessStatus::Zombie | ProcessStatus::Dead
    );
    Some(ProcessOsInfo {
        pid,
        start_time_secs: proc_entry.start_time(),
        memory_bytes: proc_entry.memory(),
        cpu_percent: proc_entry.cpu_usage(),
        alive,
    })
}

pub fn is_process_alive(pid: u32) -> bool {
    query_process_info(pid).is_some_and(|info| info.alive)
}

/// Verifies that `pid` is alive AND its OS start time matches `expected_start_time_secs` (with a
/// 1-second tolerance for OS tick rounding), preventing accidental adoption after PID reuse.
pub fn verify_adoption_candidate(pid: u32, expected_start_time_secs: u64) -> Option<ProcessOsInfo> {
    let info = query_process_info(pid)?;
    if !info.alive {
        return None;
    }
    if info.start_time_secs.abs_diff(expected_start_time_secs) <= 1 {
        Some(info)
    } else {
        None
    }
}

/// Returns the deterministic Windows named Job Object identifier for an app.
pub fn windows_job_name(env_slug: &str, app_name: &str) -> String {
    format!("Local\\neosco-launcher-{env_slug}-{app_name}")
}

/// Platform-specific process group / Job Object handle that keeps children alive across launcher
/// restarts (`SIGTERM`/`SIGINT`) and cleanly terminates the process tree on explicit stop.
#[derive(Debug)]
pub struct PlatformProcessHandle {
    #[cfg(unix)]
    pgid: u32,
    #[cfg(windows)]
    job_name: String,
    #[cfg(windows)]
    job_handle: OwnedWindowsHandle,
}

#[cfg(windows)]
#[derive(Debug)]
struct OwnedWindowsHandle(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
// SAFETY: Windows Job Object handles are kernel-thread-safe once created/opened.
unsafe impl Send for OwnedWindowsHandle {}
#[cfg(windows)]
// SAFETY: Windows Job Object handles are kernel-thread-safe once created/opened.
unsafe impl Sync for OwnedWindowsHandle {}

#[cfg(windows)]
impl Drop for OwnedWindowsHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: closing our handle without JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE keeps child
            // processes alive across launcher restarts.
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.0);
            }
        }
    }
}

/// Attaches a newly spawned child to its platform supervision group (Unix PGID or Windows named
/// Job Object without `KILL_ON_JOB_CLOSE`).
pub fn attach_after_spawn(
    child: &Child,
    env_slug: &str,
    app_name: &str,
) -> Result<(PlatformProcessHandle, Option<String>), SupervisorError> {
    let pid = child
        .id()
        .ok_or_else(|| SupervisorError::ProcessControl("spawned child has no OS PID".to_owned()))?;

    #[cfg(unix)]
    {
        let _ = (env_slug, app_name);
        Ok((PlatformProcessHandle { pgid: pid }, None))
    }

    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::JobObjects::{AssignProcessToJobObject, CreateJobObjectW};

        let job_name = windows_job_name(env_slug, app_name);
        let wide: Vec<u16> = job_name.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: creating a named Job Object with default limits (`LimitFlags == 0`, notably NOT
        // setting `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`).
        let job = unsafe { CreateJobObjectW(std::ptr::null(), wide.as_ptr()) };
        if job.is_null() {
            return Err(SupervisorError::Io(std::io::Error::last_os_error()));
        }
        let owned = OwnedWindowsHandle(job);
        let proc_handle = child.as_raw_handle();
        // SAFETY: assigning the freshly spawned process handle to the named Job Object.
        let ok = unsafe { AssignProcessToJobObject(owned.0, proc_handle as _) };
        if ok == 0 {
            return Err(SupervisorError::Io(std::io::Error::last_os_error()));
        }
        Ok((
            PlatformProcessHandle {
                job_name: job_name.clone(),
                job_handle: owned,
            },
            Some(job_name),
        ))
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = (pid, env_slug, app_name);
        Ok((PlatformProcessHandle {}, None))
    }
}

/// Reopens the platform supervision group handle when adopting a surviving child process.
pub fn reopen_for_adoption(
    pid: u32,
    job_name: Option<&str>,
    env_slug: &str,
    app_name: &str,
) -> Result<PlatformProcessHandle, SupervisorError> {
    #[cfg(unix)]
    {
        let _ = (job_name, env_slug, app_name);
        Ok(PlatformProcessHandle { pgid: pid })
    }

    #[cfg(windows)]
    {
        use windows_sys::Win32::System::JobObjects::{
            CreateJobObjectW, JOB_OBJECT_ALL_ACCESS, OpenJobObjectW,
        };

        let _ = pid;
        let resolved_name = job_name
            .map(str::to_owned)
            .unwrap_or_else(|| windows_job_name(env_slug, app_name));
        let wide: Vec<u16> = resolved_name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: reopening existing named Job Object for the surviving child process.
        let mut job = unsafe { OpenJobObjectW(JOB_OBJECT_ALL_ACCESS, 0, wide.as_ptr()) };
        if job.is_null() {
            // Fallback to CreateJobObjectW if the original handle closed and the object needs
            // recreation; returns a valid handle or error.
            job = unsafe { CreateJobObjectW(std::ptr::null(), wide.as_ptr()) };
            if job.is_null() {
                return Err(SupervisorError::Io(std::io::Error::last_os_error()));
            }
        }
        Ok(PlatformProcessHandle {
            job_name: resolved_name,
            job_handle: OwnedWindowsHandle(job),
        })
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = (pid, job_name, env_slug, app_name);
        Ok(PlatformProcessHandle {})
    }
}

/// Stops a managed process group (or Windows Job Object) gracefully with `signal`, waiting up to
/// `timeout` before force-killing, and reaps `owned_child` when present.
pub async fn stop_platform_process(
    handle: &PlatformProcessHandle,
    pid: u32,
    mut owned_child: Option<&mut Child>,
    signal: StopSignal,
    timeout: Duration,
) -> Result<(), SupervisorError> {
    #[cfg(unix)]
    {
        let sig = match signal {
            StopSignal::Term => libc::SIGTERM,
            StopSignal::Int => libc::SIGINT,
            StopSignal::Hup => libc::SIGHUP,
            StopSignal::Quit => libc::SIGQUIT,
        };
        let pgid = handle.pgid as libc::pid_t;
        // SAFETY: sending configured signal to the isolated child process group `-pgid`.
        let rc = unsafe { libc::kill(-pgid, sig) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ESRCH) {
                // Process group already gone; reap child if owned and return.
                if let Some(child) = owned_child.as_deref_mut() {
                    let _ = child.try_wait();
                }
                return Ok(());
            }
            // Fallback: signal the PID directly in case pgid differed.
            let _ = unsafe { libc::kill(pid as libc::pid_t, sig) };
        }

        let deadline = Instant::now() + timeout;
        loop {
            if let Some(child) = owned_child.as_deref_mut()
                && matches!(child.try_wait(), Ok(Some(_)))
            {
                // Child exited; also ensure any remaining background members in pgid are gone.
                if !is_pgid_alive(pgid) {
                    return Ok(());
                }
            } else if !is_process_alive(pid) && !is_pgid_alive(pgid) {
                return Ok(());
            }

            if Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        // Grace timeout exceeded: force-kill the entire process group.
        // SAFETY: sending SIGKILL to `-pgid` and `pid` after grace timeout elapsed.
        unsafe {
            libc::kill(-pgid, libc::SIGKILL);
            libc::kill(pid as libc::pid_t, libc::SIGKILL);
        }
        if let Some(child) = owned_child {
            let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
        }
        Ok(())
    }

    #[cfg(windows)]
    {
        use windows_sys::Win32::System::JobObjects::TerminateJobObject;

        let _ = (signal, pid);
        if let Some(child) = owned_child.as_deref_mut()
            && matches!(child.try_wait(), Ok(Some(_)))
        {
            return Ok(());
        } else if owned_child.is_none() && !is_process_alive(pid) {
            return Ok(());
        }

        // Brief grace wait before calling TerminateJobObject when stopping headless child trees.
        let grace = timeout.min(Duration::from_millis(250));
        let deadline = Instant::now() + grace;
        while Instant::now() < deadline {
            if let Some(child) = owned_child.as_deref_mut()
                && matches!(child.try_wait(), Ok(Some(_)))
            {
                return Ok(());
            } else if owned_child.is_none() && !is_process_alive(pid) {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        // SAFETY: explicitly terminating all processes inside the named Job Object on explicit stop.
        let ok = unsafe { TerminateJobObject(handle.job_handle.0, 1) };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            if is_process_alive(pid) {
                return Err(SupervisorError::Io(err));
            }
        }
        if let Some(child) = owned_child {
            let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
        }
        Ok(())
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = (handle, pid, owned_child, signal, timeout);
        Ok(())
    }
}

#[cfg(unix)]
fn is_pgid_alive(pgid: libc::pid_t) -> bool {
    if pgid <= 0 {
        return false;
    }
    // SAFETY: `kill(-pgid, 0)` checks whether any process remains in the group.
    let rc = unsafe { libc::kill(-pgid, 0) };
    if rc == 0 {
        return true;
    }
    let err = std::io::Error::last_os_error();
    err.raw_os_error() != Some(libc::ESRCH)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_adoption_rejects_mismatched_start_time() {
        let my_pid = std::process::id();
        let info = query_process_info(my_pid).expect("current process info");
        assert!(info.alive);
        assert!(verify_adoption_candidate(my_pid, info.start_time_secs).is_some());
        assert!(verify_adoption_candidate(my_pid, info.start_time_secs + 1).is_some());
        assert!(verify_adoption_candidate(my_pid, info.start_time_secs + 30).is_none());
        assert!(verify_adoption_candidate(0, 0).is_none());
    }
}
