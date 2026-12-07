use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use sysinfo::System;
use tokio::sync::{broadcast, watch};
use tracing::{debug, info, warn};

use crate::state::{StateStore, now_utc_rfc3339};

use super::adoption::{
    ProcessRuntimeRecord, ProcessRuntimeState, attach_after_spawn, query_process_info,
    refresh_process_info, stop_platform_process, update_process_runtime_state,
    upsert_process_runtime,
};
use super::health::{CrashWindowTracker, calculate_backoff, probe_health, wait_until_healthy};
use super::logs::{LogRotationConfig, RotationOutcome, maybe_rotate_log, open_inherited_log_files};
use super::process::{RestartPolicy, spawn_process_direct};
use super::{ManagedProcess, MonitorControl};

pub const DEFAULT_MEMORY_SUSTAINED_SECONDS: u64 = 30;

/// Events emitted by the supervisor for observability metrics, alerts, and live streams.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "camelCase")]
pub enum SupervisorEvent {
    Started {
        env_slug: String,
        app_name: String,
        app_id: String,
        pid: u32,
        port: Option<u16>,
    },
    Stopped {
        env_slug: String,
        app_name: String,
        app_id: String,
        pid: u32,
    },
    Crashed {
        env_slug: String,
        app_name: String,
        app_id: String,
        pid: u32,
        exit_code: Option<i32>,
    },
    Restarted {
        env_slug: String,
        app_name: String,
        app_id: String,
        pid: u32,
        port: Option<u16>,
        attempt: u32,
    },
    Adopted {
        env_slug: String,
        app_name: String,
        app_id: String,
        pid: u32,
        port: Option<u16>,
    },
    Backoff {
        env_slug: String,
        app_name: String,
        app_id: String,
        attempt: u32,
        delay_secs: u64,
    },
    MarkedUnhealthy {
        env_slug: String,
        app_name: String,
        app_id: String,
        consecutive_failures: u32,
        reason: String,
    },
    RecoveredHealthy {
        env_slug: String,
        app_name: String,
        app_id: String,
    },
    CrashLoopEntered {
        env_slug: String,
        app_name: String,
        app_id: String,
        crashes_in_window: usize,
    },
    MemoryThresholdExceeded {
        env_slug: String,
        app_name: String,
        app_id: String,
        pid: u32,
        rss_bytes: u64,
        limit_mb: u64,
    },
}

/// Optional synchronous/async-friendly callback hook for supervisor lifecycle events.
pub trait SupervisorEventCallback: Send + Sync {
    fn on_event(&self, event: &SupervisorEvent);
}

/// Status produced by evaluating an RSS sample against [`MemoryWatchdog`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryWatchdogStatus {
    Ok,
    WithinGrace,
    Exceeded { rss_bytes: u64, limit_bytes: u64 },
}

/// Cross-platform RSS watchdog checking whether process RSS stays above `maxMemoryMb`
/// continuously for `sustained_duration` (default `30s`).
#[derive(Debug, Clone)]
pub struct MemoryWatchdog {
    limit_bytes: u64,
    sustained_duration: Duration,
    exceeded_since: Option<Instant>,
}

impl MemoryWatchdog {
    pub fn new(max_memory_mb: u64, sustained_duration: Duration) -> Self {
        Self {
            limit_bytes: max_memory_mb.saturating_mul(1024 * 1024),
            sustained_duration,
            exceeded_since: None,
        }
    }

    pub fn evaluate(&mut self, rss_bytes: u64, now: Instant) -> MemoryWatchdogStatus {
        if rss_bytes > self.limit_bytes {
            match self.exceeded_since {
                None => {
                    self.exceeded_since = Some(now);
                    MemoryWatchdogStatus::WithinGrace
                }
                Some(since) => {
                    if now.duration_since(since) >= self.sustained_duration {
                        MemoryWatchdogStatus::Exceeded {
                            rss_bytes,
                            limit_bytes: self.limit_bytes,
                        }
                    } else {
                        MemoryWatchdogStatus::WithinGrace
                    }
                }
            }
        } else {
            self.exceeded_since = None;
            MemoryWatchdogStatus::Ok
        }
    }

    pub fn reset(&mut self) {
        self.exceeded_since = None;
    }
}

pub(crate) fn emit_supervisor_event(
    tx: &broadcast::Sender<SupervisorEvent>,
    callbacks: &[Arc<dyn SupervisorEventCallback>],
    event: SupervisorEvent,
) {
    for cb in callbacks {
        cb.on_event(&event);
    }
    let _ = tx.send(event);
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_process_monitor(
    managed: Arc<ManagedProcess>,
    handles: Arc<DashMap<String, Arc<ManagedProcess>>>,
    store: Arc<StateStore>,
    events_tx: broadcast::Sender<SupervisorEvent>,
    callbacks: Arc<Vec<Arc<dyn SupervisorEventCallback>>>,
    log_rotation: LogRotationConfig,
    mut control_rx: watch::Receiver<MonitorControl>,
    tick_interval: Duration,
    memory_sustained_duration: Duration,
) {
    tokio::spawn(async move {
        let mut sys = System::new();
        let mut crash_tracker = CrashWindowTracker::default();
        let mut consecutive_failures: u32 = 0;
        let mut restart_attempt: u32 = 0;
        let mut last_health_probe = Instant::now();
        let mut mem_watchdog = managed
            .launch
            .read()
            .expect("launch lock")
            .max_memory_mb
            .map(|mb| MemoryWatchdog::new(mb, memory_sustained_duration));
        let mut memory_alert_emitted = false;

        let mut ticker = tokio::time::interval(tick_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Consume initial immediate tick so we wait one interval first.
        ticker.tick().await;

        loop {
            tokio::select! {
                changed = control_rx.changed() => {
                    if changed.is_err() || *control_rx.borrow() != MonitorControl::Running {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    if *control_rx.borrow() != MonitorControl::Running {
                        break;
                    }

                    // 1. Check if process exited.
                    let (current_pid, current_state) = {
                        let live = managed.live.read().expect("live lock");
                        (live.pid, live.state)
                    };

                    let exit_status = {
                        let mut child_guard = managed.child.lock().await;
                        if let Some(child) = child_guard.as_mut() {
                            match child.try_wait() {
                                Ok(Some(status)) => Some(status.code()),
                                Ok(None) => None,
                                Err(_) => Some(None),
                            }
                        } else {
                            // Adopted process without Child handle: check OS liveness via sysinfo.
                            match refresh_process_info(&mut sys, current_pid) {
                                Some(info) if info.alive => None,
                                _ => Some(None),
                            }
                        }
                    };

                    if let Some(exit_code) = exit_status {
                        let launch = managed.launch.read().expect("launch lock").clone();
                        let should_restart = match launch.restart_policy {
                            RestartPolicy::Always => true,
                            RestartPolicy::OnFailure => exit_code != Some(0),
                            RestartPolicy::Never => false,
                        };

                        if !should_restart {
                            {
                                let mut live = managed.live.write().expect("live lock");
                                live.state = ProcessRuntimeState::Stopped;
                            }
                            let _ = update_process_runtime_state(
                                store.pool(),
                                &managed.app_id,
                                ProcessRuntimeState::Stopped,
                            )
                            .await;
                            handles.remove(&managed.app_id);
                            if exit_code == Some(0) {
                                emit_supervisor_event(
                                    &events_tx,
                                    &callbacks,
                                    SupervisorEvent::Stopped {
                                        env_slug: managed.env_slug.clone(),
                                        app_name: managed.app_name.clone(),
                                        app_id: managed.app_id.clone(),
                                        pid: current_pid,
                                    },
                                );
                            } else {
                                emit_supervisor_event(
                                    &events_tx,
                                    &callbacks,
                                    SupervisorEvent::Crashed {
                                        env_slug: managed.env_slug.clone(),
                                        app_name: managed.app_name.clone(),
                                        app_id: managed.app_id.clone(),
                                        pid: current_pid,
                                        exit_code,
                                    },
                                );
                            }
                            break;
                        }

                        // Unexpected exit with auto-restart enabled.
                        emit_supervisor_event(
                            &events_tx,
                            &callbacks,
                            SupervisorEvent::Crashed {
                                env_slug: managed.env_slug.clone(),
                                app_name: managed.app_name.clone(),
                                app_id: managed.app_id.clone(),
                                pid: current_pid,
                                exit_code,
                            },
                        );

                        let crash_res = crash_tracker.record_crash(Instant::now());
                        let mut entered_crash_loop = false;
                        if crash_res.in_crash_loop {
                            entered_crash_loop = true;
                            {
                                let mut live = managed.live.write().expect("live lock");
                                live.state = ProcessRuntimeState::CrashLoop;
                            }
                            let _ = update_process_runtime_state(
                                store.pool(),
                                &managed.app_id,
                                ProcessRuntimeState::CrashLoop,
                            )
                            .await;
                            emit_supervisor_event(
                                &events_tx,
                                &callbacks,
                                SupervisorEvent::CrashLoopEntered {
                                    env_slug: managed.env_slug.clone(),
                                    app_name: managed.app_name.clone(),
                                    app_id: managed.app_id.clone(),
                                    crashes_in_window: crash_res.crashes_in_window,
                                },
                            );
                        }

                        let delay = calculate_backoff(launch.restart_backoff_seconds, restart_attempt);
                        emit_supervisor_event(
                            &events_tx,
                            &callbacks,
                            SupervisorEvent::Backoff {
                                env_slug: managed.env_slug.clone(),
                                app_name: managed.app_name.clone(),
                                app_id: managed.app_id.clone(),
                                attempt: restart_attempt,
                                delay_secs: delay.as_secs(),
                            },
                        );

                        // Cancellable backoff sleep.
                        let cancelled = tokio::select! {
                            _ = tokio::time::sleep(delay) => false,
                            _ = control_rx.changed() => *control_rx.borrow() != MonitorControl::Running,
                        };
                        if cancelled {
                            break;
                        }

                        match perform_in_place_restart(
                            &managed,
                            &store,
                            &log_rotation,
                            entered_crash_loop,
                        )
                        .await
                        {
                            Ok((new_pid, port)) => {
                                restart_attempt = restart_attempt.saturating_add(1);
                                consecutive_failures = 0;
                                memory_alert_emitted = false;
                                if let Some(w) = mem_watchdog.as_mut() {
                                    w.reset();
                                }
                                last_health_probe = Instant::now();
                                emit_supervisor_event(
                                    &events_tx,
                                    &callbacks,
                                    SupervisorEvent::Restarted {
                                        env_slug: managed.env_slug.clone(),
                                        app_name: managed.app_name.clone(),
                                        app_id: managed.app_id.clone(),
                                        pid: new_pid,
                                        port,
                                        attempt: restart_attempt,
                                    },
                                );
                            }
                            Err(err) => {
                                warn!(
                                    env = %managed.env_slug,
                                    app = %managed.app_name,
                                    error = %err,
                                    "managed process restart attempt failed"
                                );
                                restart_attempt = restart_attempt.saturating_add(1);
                            }
                        }
                        continue;
                    }

                    // 2. Sample OS resource metrics (CPU & RSS).
                    if let Some(info) = refresh_process_info(&mut sys, current_pid) {
                        {
                            let mut live = managed.live.write().expect("live lock");
                            live.cpu_percent = info.cpu_percent;
                            live.rss_bytes = info.memory_bytes;
                        }

                        if let Some(watchdog) = mem_watchdog.as_mut() {
                            match watchdog.evaluate(info.memory_bytes, Instant::now()) {
                                MemoryWatchdogStatus::Ok => {
                                    memory_alert_emitted = false;
                                }
                                MemoryWatchdogStatus::WithinGrace => {}
                                MemoryWatchdogStatus::Exceeded { rss_bytes, .. } => {
                                    let launch = managed.launch.read().expect("launch lock").clone();
                                    let limit_mb = launch.max_memory_mb.unwrap_or(0);
                                    if !memory_alert_emitted {
                                        memory_alert_emitted = true;
                                        emit_supervisor_event(
                                            &events_tx,
                                            &callbacks,
                                            SupervisorEvent::MemoryThresholdExceeded {
                                                env_slug: managed.env_slug.clone(),
                                                app_name: managed.app_name.clone(),
                                                app_id: managed.app_id.clone(),
                                                pid: current_pid,
                                                rss_bytes,
                                                limit_mb,
                                            },
                                        );
                                    }
                                    if launch.restart_on_memory_exceeded {
                                        info!(
                                            env = %managed.env_slug,
                                            app = %managed.app_name,
                                            pid = current_pid,
                                            rss_bytes,
                                            limit_mb,
                                            "restarting process due to sustained memory threshold exceedance"
                                        );
                                        if stop_current_for_restart(&managed).await.is_ok()
                                            && let Ok((new_pid, port)) = perform_in_place_restart(
                                                &managed,
                                                &store,
                                                &log_rotation,
                                                false,
                                            )
                                            .await
                                        {
                                            restart_attempt = restart_attempt.saturating_add(1);
                                            consecutive_failures = 0;
                                            watchdog.reset();
                                            memory_alert_emitted = false;
                                            last_health_probe = Instant::now();
                                            emit_supervisor_event(
                                                &events_tx,
                                                &callbacks,
                                                SupervisorEvent::Restarted {
                                                    env_slug: managed.env_slug.clone(),
                                                    app_name: managed.app_name.clone(),
                                                    app_id: managed.app_id.clone(),
                                                    pid: new_pid,
                                                    port,
                                                    attempt: restart_attempt,
                                                },
                                            );
                                        }
                                        continue;
                                    }
                                }
                            }
                        }
                    }

                    // 3. Check size-based log rotation.
                    match maybe_rotate_log(&managed.log_path, &log_rotation) {
                        Ok(RotationOutcome::Rotated { rotated_path }) => {
                            debug!(
                                env = %managed.env_slug,
                                app = %managed.app_name,
                                rotated = %rotated_path.display(),
                                "rotated app log file"
                            );
                        }
                        Ok(RotationOutcome::RotatedOnRestartNeeded { reason }) => {
                            warn!(
                                env = %managed.env_slug,
                                app = %managed.app_name,
                                reason = %reason,
                                "live log truncation deferred until next restart"
                            );
                        }
                        Ok(RotationOutcome::NotNeeded) => {}
                        Err(err) => {
                            warn!(
                                env = %managed.env_slug,
                                app = %managed.app_name,
                                error = %err,
                                "log rotation check failed"
                            );
                        }
                    }

                    // 4. Periodic health probe.
                    let (health_spec, interval_secs, unhealthy_threshold, restart_on_unhealthy, port) = {
                        let launch = managed.launch.read().expect("launch lock");
                        (
                            launch.health.clone(),
                            launch.health_interval_seconds,
                            launch.health_unhealthy_threshold,
                            launch.restart_on_unhealthy,
                            launch.port,
                        )
                    };

                    if last_health_probe.elapsed() >= Duration::from_secs(interval_secs) {
                        last_health_probe = Instant::now();
                        let res = probe_health(
                            port,
                            current_pid,
                            &health_spec,
                            Duration::from_secs(5),
                        )
                        .await;

                        {
                            let mut live = managed.live.write().expect("live lock");
                            live.last_health_latency_ms = Some(res.latency_ms);
                        }

                        if res.healthy {
                            consecutive_failures = 0;
                            if current_state == ProcessRuntimeState::Unhealthy
                                || current_state == ProcessRuntimeState::CrashLoop
                            {
                                {
                                    let mut live = managed.live.write().expect("live lock");
                                    live.state = ProcessRuntimeState::Running;
                                }
                                let _ = update_process_runtime_state(
                                    store.pool(),
                                    &managed.app_id,
                                    ProcessRuntimeState::Running,
                                )
                                .await;
                                if current_state == ProcessRuntimeState::Unhealthy {
                                    emit_supervisor_event(
                                        &events_tx,
                                        &callbacks,
                                        SupervisorEvent::RecoveredHealthy {
                                            env_slug: managed.env_slug.clone(),
                                            app_name: managed.app_name.clone(),
                                            app_id: managed.app_id.clone(),
                                        },
                                    );
                                }
                            }
                            // Clear restart attempt streak once healthy on periodic check.
                            restart_attempt = 0;
                        } else {
                            consecutive_failures = consecutive_failures.saturating_add(1);
                            let reason = res
                                .message
                                .unwrap_or_else(|| "health check failed".to_owned());

                            if consecutive_failures >= unhealthy_threshold {
                                if current_state != ProcessRuntimeState::Unhealthy {
                                    {
                                        let mut live = managed.live.write().expect("live lock");
                                        live.state = ProcessRuntimeState::Unhealthy;
                                    }
                                    let _ = update_process_runtime_state(
                                        store.pool(),
                                        &managed.app_id,
                                        ProcessRuntimeState::Unhealthy,
                                    )
                                    .await;
                                    emit_supervisor_event(
                                        &events_tx,
                                        &callbacks,
                                        SupervisorEvent::MarkedUnhealthy {
                                            env_slug: managed.env_slug.clone(),
                                            app_name: managed.app_name.clone(),
                                            app_id: managed.app_id.clone(),
                                            consecutive_failures,
                                            reason,
                                        },
                                    );
                                }

                                if restart_on_unhealthy
                                    && stop_current_for_restart(&managed).await.is_ok()
                                    && let Ok((new_pid, new_port)) = perform_in_place_restart(
                                        &managed,
                                        &store,
                                        &log_rotation,
                                        false,
                                    )
                                    .await
                                {
                                    restart_attempt = restart_attempt.saturating_add(1);
                                    consecutive_failures = 0;
                                    memory_alert_emitted = false;
                                    if let Some(w) = mem_watchdog.as_mut() {
                                        w.reset();
                                    }
                                    last_health_probe = Instant::now();
                                    emit_supervisor_event(
                                        &events_tx,
                                        &callbacks,
                                        SupervisorEvent::Restarted {
                                            env_slug: managed.env_slug.clone(),
                                            app_name: managed.app_name.clone(),
                                            app_id: managed.app_id.clone(),
                                            pid: new_pid,
                                            port: new_port,
                                            attempt: restart_attempt,
                                        },
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    });
}

async fn stop_current_for_restart(managed: &ManagedProcess) -> Result<(), super::SupervisorError> {
    let (pid, stop_signal, stop_timeout) = {
        let live = managed.live.read().expect("live lock");
        let launch = managed.launch.read().expect("launch lock");
        (
            live.pid,
            launch.stop_signal,
            Duration::from_secs(launch.stop_timeout_seconds),
        )
    };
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
    Ok(())
}

async fn perform_in_place_restart(
    managed: &ManagedProcess,
    store: &StateStore,
    log_rotation: &LogRotationConfig,
    keep_crash_loop_state: bool,
) -> Result<(u32, Option<u16>), super::SupervisorError> {
    let _ = maybe_rotate_log(&managed.log_path, log_rotation);
    let (stdout_file, stderr_file) = open_inherited_log_files(&managed.log_path)?;
    let launch = managed.launch.read().expect("launch lock").clone();

    let mut child = spawn_process_direct(&launch, stdout_file, stderr_file)?;
    let pid = child.id().ok_or_else(|| {
        super::SupervisorError::ProcessControl("respawned child has no OS PID".to_owned())
    })?;
    let (platform, job_name) = attach_after_spawn(&child, &managed.env_slug, &managed.app_name)?;
    let os_info = query_process_info(pid);
    let start_time_secs = os_info.map(|i| i.start_time_secs).unwrap_or(0);
    let now = now_utc_rfc3339();
    let initial_state = if keep_crash_loop_state {
        ProcessRuntimeState::CrashLoop
    } else {
        ProcessRuntimeState::Starting
    };

    upsert_process_runtime(
        store.pool(),
        &ProcessRuntimeRecord {
            app_id: managed.app_id.clone(),
            pid,
            start_time_secs,
            port: launch.port,
            config_fingerprint: launch.config_fingerprint.clone(),
            job_name: job_name.clone(),
            state: initial_state,
            started_at: now.clone(),
            updated_at: now.clone(),
        },
    )
    .await?;

    let health_res = wait_until_healthy(
        launch.port,
        pid,
        &launch.health,
        Duration::from_secs(launch.health_timeout_seconds),
        || matches!(child.try_wait(), Ok(Some(_))),
    )
    .await;

    match health_res {
        Ok(probe) => {
            let final_state = ProcessRuntimeState::Running;
            update_process_runtime_state(store.pool(), &managed.app_id, final_state).await?;
            {
                let mut child_guard = managed.child.lock().await;
                *child_guard = Some(child);
            }
            {
                let mut plat_guard = managed.platform.write().expect("platform lock");
                *plat_guard = Arc::new(platform);
            }
            {
                let mut live = managed.live.write().expect("live lock");
                live.pid = pid;
                live.start_time_secs = start_time_secs;
                live.port = launch.port;
                live.state = final_state;
                live.started_at = now;
                live.started_instant = Instant::now();
                live.restarts = live.restarts.saturating_add(1);
                live.last_health_latency_ms = Some(probe.latency_ms);
                live.job_name = job_name;
            }
            Ok((pid, launch.port))
        }
        Err(err) => {
            let _ = stop_platform_process(
                &platform,
                pid,
                Some(&mut child),
                launch.stop_signal,
                Duration::from_secs(launch.stop_timeout_seconds),
            )
            .await;
            Err(err)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_watchdog_requires_sustained_threshold_for_window() {
        let mut watchdog = MemoryWatchdog::new(100, Duration::from_secs(30));
        let t0 = Instant::now();

        let above = 101 * 1024 * 1024;
        let below = 90 * 1024 * 1024;

        // First sample above threshold enters grace window.
        assert_eq!(
            watchdog.evaluate(above, t0),
            MemoryWatchdogStatus::WithinGrace
        );
        // Still within 30s at t0 + 29s.
        assert_eq!(
            watchdog.evaluate(above, t0 + Duration::from_secs(29)),
            MemoryWatchdogStatus::WithinGrace
        );
        // A transient drop below resets the timer.
        assert_eq!(
            watchdog.evaluate(below, t0 + Duration::from_secs(29)),
            MemoryWatchdogStatus::Ok
        );
        // Rising again restarts the 30s clock.
        assert_eq!(
            watchdog.evaluate(above, t0 + Duration::from_secs(30)),
            MemoryWatchdogStatus::WithinGrace
        );
        assert_eq!(
            watchdog.evaluate(above, t0 + Duration::from_secs(59)),
            MemoryWatchdogStatus::WithinGrace
        );
        // Continuously above for >= 30s triggers Exceeded.
        assert!(matches!(
            watchdog.evaluate(above, t0 + Duration::from_secs(60)),
            MemoryWatchdogStatus::Exceeded { .. }
        ));
    }
}
