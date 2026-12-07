use std::collections::VecDeque;
use std::time::{Duration, Instant};

use tokio::net::TcpStream;

use crate::contracts::manifest::HealthCheck;

use super::SupervisorError;
use super::adoption::is_process_alive;

/// Result of a single startup or periodic runtime health probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthProbeResult {
    pub healthy: bool,
    pub latency_ms: u64,
    pub message: Option<String>,
}

/// Runs a single health probe against `127.0.0.1:<port>` or OS `pid` according to `spec`.
pub async fn probe_health(
    port: Option<u16>,
    pid: u32,
    spec: &HealthCheck,
    default_timeout: Duration,
) -> HealthProbeResult {
    let started = Instant::now();
    match spec {
        HealthCheck::Http {
            path,
            timeout_seconds,
        } => {
            let Some(p) = port else {
                return HealthProbeResult {
                    healthy: false,
                    latency_ms: 0,
                    message: Some("no port allocated for HTTP health probe".to_owned()),
                };
            };
            let timeout = timeout_seconds
                .map(Duration::from_secs)
                .unwrap_or(default_timeout)
                .min(default_timeout);
            let normalized_path = if path.starts_with('/') {
                path.as_str()
            } else {
                "/"
            };
            let url = format!("http://127.0.0.1:{p}{normalized_path}");
            let client = match reqwest::Client::builder()
                .no_proxy()
                .timeout(timeout)
                .redirect(reqwest::redirect::Policy::none())
                .build()
            {
                Ok(c) => c,
                Err(e) => {
                    return HealthProbeResult {
                        healthy: false,
                        latency_ms: started.elapsed().as_millis() as u64,
                        message: Some(format!("failed to build HTTP probe client: {e}")),
                    };
                }
            };

            match client.get(&url).send().await {
                Ok(resp) => {
                    let status = resp.status();
                    let healthy = status.is_success() || status.is_redirection();
                    HealthProbeResult {
                        healthy,
                        latency_ms: started.elapsed().as_millis() as u64,
                        message: if healthy {
                            None
                        } else {
                            Some(format!("unexpected HTTP status {status}"))
                        },
                    }
                }
                Err(e) => HealthProbeResult {
                    healthy: false,
                    latency_ms: started.elapsed().as_millis() as u64,
                    message: Some(format!("HTTP probe failed: {e}")),
                },
            }
        }
        HealthCheck::Tcp {
            port: override_port,
            timeout_seconds,
        } => {
            let Some(p) = (*override_port).or(port) else {
                return HealthProbeResult {
                    healthy: false,
                    latency_ms: 0,
                    message: Some("no port available for TCP health probe".to_owned()),
                };
            };
            let timeout = timeout_seconds
                .map(Duration::from_secs)
                .unwrap_or(default_timeout)
                .min(default_timeout);
            match tokio::time::timeout(timeout, TcpStream::connect(("127.0.0.1", p))).await {
                Ok(Ok(_stream)) => HealthProbeResult {
                    healthy: true,
                    latency_ms: started.elapsed().as_millis() as u64,
                    message: None,
                },
                Ok(Err(e)) => HealthProbeResult {
                    healthy: false,
                    latency_ms: started.elapsed().as_millis() as u64,
                    message: Some(format!("TCP connect to 127.0.0.1:{p} failed: {e}")),
                },
                Err(_) => HealthProbeResult {
                    healthy: false,
                    latency_ms: started.elapsed().as_millis() as u64,
                    message: Some(format!("TCP probe to 127.0.0.1:{p} timed out")),
                },
            }
        }
        HealthCheck::Process { .. } => {
            let alive = is_process_alive(pid);
            HealthProbeResult {
                healthy: alive,
                latency_ms: started.elapsed().as_millis() as u64,
                message: if alive {
                    None
                } else {
                    Some(format!("process pid {pid} is not alive"))
                },
            }
        }
    }
}

/// Polls `probe_health` until the process becomes healthy, exits prematurely, or `timeout` elapses.
pub async fn wait_until_healthy<F>(
    port: Option<u16>,
    pid: u32,
    spec: &HealthCheck,
    timeout: Duration,
    mut is_child_dead: F,
) -> Result<HealthProbeResult, SupervisorError>
where
    F: FnMut() -> bool,
{
    let deadline = Instant::now() + timeout;
    let poll_interval = Duration::from_millis(150);
    let mut last_reason = String::from("health check timed out");

    loop {
        if is_child_dead() || !is_process_alive(pid) {
            return Err(SupervisorError::HealthCheckFailed(format!(
                "process pid {pid} exited before passing health check"
            )));
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        let probe_timeout = remaining
            .min(Duration::from_secs(2))
            .max(Duration::from_millis(100));
        let res = probe_health(port, pid, spec, probe_timeout).await;
        if res.healthy {
            return Ok(res);
        }
        if let Some(msg) = res.message {
            last_reason = msg;
        }

        if Instant::now() >= deadline {
            return Err(SupervisorError::HealthCheckFailed(last_reason));
        }
        let sleep_for = poll_interval.min(deadline.saturating_duration_since(Instant::now()));
        if !sleep_for.is_zero() {
            tokio::time::sleep(sleep_for).await;
        }
    }
}

pub const MAX_RESTART_BACKOFF_SECONDS: u64 = 60;
pub const CRASH_LOOP_WINDOW_SECONDS: u64 = 300;
pub const CRASH_LOOP_THRESHOLD: usize = 5;

/// Computes exponential restart backoff: `base_seconds * 2^attempt`, capped at `60s`.
pub fn calculate_backoff(base_seconds: u64, attempt: u32) -> Duration {
    let base = base_seconds.max(1);
    let factor = 1u64.checked_shl(attempt.min(20)).unwrap_or(u64::MAX);
    let secs = base.saturating_mul(factor).min(MAX_RESTART_BACKOFF_SECONDS);
    Duration::from_secs(secs)
}

/// Outcome returned when recording an unexpected crash in [`CrashWindowTracker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrashRecordOutcome {
    pub crashes_in_window: usize,
    pub in_crash_loop: bool,
}

/// Sliding-window crash counter detecting `5` crashes within `5` minutes (`CRASH_LOOP`).
#[derive(Debug, Clone)]
pub struct CrashWindowTracker {
    window: Duration,
    threshold: usize,
    crashes: VecDeque<Instant>,
}

impl Default for CrashWindowTracker {
    fn default() -> Self {
        Self::new(
            Duration::from_secs(CRASH_LOOP_WINDOW_SECONDS),
            CRASH_LOOP_THRESHOLD,
        )
    }
}

impl CrashWindowTracker {
    pub fn new(window: Duration, threshold: usize) -> Self {
        Self {
            window,
            threshold: threshold.max(1),
            crashes: VecDeque::new(),
        }
    }

    pub fn record_crash(&mut self, now: Instant) -> CrashRecordOutcome {
        while let Some(&front) = self.crashes.front() {
            if now.duration_since(front) > self.window {
                self.crashes.pop_front();
            } else {
                break;
            }
        }
        self.crashes.push_back(now);
        let count = self.crashes.len();
        CrashRecordOutcome {
            crashes_in_window: count,
            in_crash_loop: count >= self.threshold,
        }
    }

    pub fn reset(&mut self) {
        self.crashes.clear();
    }
}

#[cfg(test)]
mod tests {
    use axum::{Router, http::StatusCode, routing::get};
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn exponential_backoff_doubles_and_caps_at_60_seconds() {
        assert_eq!(calculate_backoff(2, 0), Duration::from_secs(2));
        assert_eq!(calculate_backoff(2, 1), Duration::from_secs(4));
        assert_eq!(calculate_backoff(2, 2), Duration::from_secs(8));
        assert_eq!(calculate_backoff(2, 3), Duration::from_secs(16));
        assert_eq!(calculate_backoff(2, 4), Duration::from_secs(32));
        assert_eq!(calculate_backoff(2, 5), Duration::from_secs(60));
        assert_eq!(calculate_backoff(2, 10), Duration::from_secs(60));
        assert_eq!(calculate_backoff(2, 31), Duration::from_secs(60));
    }

    #[test]
    fn crash_loop_triggers_after_5_crashes_within_5_minutes() {
        let mut tracker = CrashWindowTracker::default();
        let t0 = Instant::now();

        for i in 0..4 {
            let res = tracker.record_crash(t0 + Duration::from_secs(i * 10));
            assert_eq!(res.crashes_in_window, (i + 1) as usize);
            assert!(!res.in_crash_loop);
        }

        let fifth = tracker.record_crash(t0 + Duration::from_secs(60));
        assert_eq!(fifth.crashes_in_window, 5);
        assert!(fifth.in_crash_loop);

        // Once older crashes expire outside the 5-minute window, crash-loop clears on new single crash.
        let later = tracker.record_crash(t0 + Duration::from_secs(400));
        assert_eq!(later.crashes_in_window, 1);
        assert!(!later.in_crash_loop);
    }

    #[tokio::test]
    async fn tcp_and_http_health_probes_verify_live_and_dead_targets() {
        // TCP listener probe.
        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_port = tcp_listener.local_addr().unwrap().port();

        let ok_tcp = probe_health(
            Some(tcp_port),
            std::process::id(),
            &HealthCheck::Tcp {
                port: None,
                timeout_seconds: Some(2),
            },
            Duration::from_secs(2),
        )
        .await;
        assert!(ok_tcp.healthy);

        drop(tcp_listener);
        let fail_tcp = probe_health(
            Some(tcp_port),
            std::process::id(),
            &HealthCheck::Tcp {
                port: None,
                timeout_seconds: Some(1),
            },
            Duration::from_secs(1),
        )
        .await;
        assert!(!fail_tcp.healthy);

        // HTTP probe (200 and 302 accepted, 500 rejected).
        let app = Router::new()
            .route("/health", get(|| async { StatusCode::OK }))
            .route(
                "/redirect",
                get(|| async { (StatusCode::FOUND, [("location", "/other")]) }),
            )
            .route("/fail", get(|| async { StatusCode::INTERNAL_SERVER_ERROR }));

        let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_port = http_listener.local_addr().unwrap().port();
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(http_listener, app).await;
        });

        let ok_http = probe_health(
            Some(http_port),
            std::process::id(),
            &HealthCheck::Http {
                path: "/health".to_owned(),
                timeout_seconds: Some(2),
            },
            Duration::from_secs(2),
        )
        .await;
        assert!(ok_http.healthy);

        let redir_http = probe_health(
            Some(http_port),
            std::process::id(),
            &HealthCheck::Http {
                path: "/redirect".to_owned(),
                timeout_seconds: Some(2),
            },
            Duration::from_secs(2),
        )
        .await;
        assert!(redir_http.healthy);

        let fail_http = probe_health(
            Some(http_port),
            std::process::id(),
            &HealthCheck::Http {
                path: "/fail".to_owned(),
                timeout_seconds: Some(2),
            },
            Duration::from_secs(2),
        )
        .await;
        assert!(!fail_http.healthy);

        server_handle.abort();
    }
}
