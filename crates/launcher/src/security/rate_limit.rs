use std::net::IpAddr;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use dashmap::DashMap;
use governor::clock::{Clock, DefaultClock};
use governor::middleware::StateInformationMiddleware;
use governor::state::{InMemoryState, NotKeyed};
use governor::{Quota, RateLimiter};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

type DirectLimiter = RateLimiter<NotKeyed, InMemoryState, DefaultClock, StateInformationMiddleware>;

/// Per-route prefix override inside a [`RateLimitRuleConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteRateLimitOverride {
    pub path_prefix: String,
    pub requests_per_window: u32,
    #[serde(default = "default_window_seconds")]
    pub window_seconds: u64,
    #[serde(default)]
    pub burst: Option<u32>,
}

/// Rate limit rule payload scoped to Global, Selected Environments, or Selected Apps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RateLimitRuleConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_requests_per_window")]
    pub requests_per_window: u32,
    #[serde(default = "default_window_seconds")]
    pub window_seconds: u64,
    #[serde(default)]
    pub burst: Option<u32>,
    #[serde(default)]
    pub allow_cidrs: Vec<IpNet>,
    #[serde(default)]
    pub route_overrides: Vec<RouteRateLimitOverride>,
    /// Stricter bucket applied to `/neosco-launcher/api/v1/auth/login` or configured auth paths.
    #[serde(default = "default_auth_requests_per_window")]
    pub auth_requests_per_window: u32,
    #[serde(default = "default_auth_window_seconds")]
    pub auth_window_seconds: u64,
}

impl Default for RateLimitRuleConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            requests_per_window: default_requests_per_window(),
            window_seconds: default_window_seconds(),
            burst: None,
            allow_cidrs: Vec::new(),
            route_overrides: Vec::new(),
            auth_requests_per_window: default_auth_requests_per_window(),
            auth_window_seconds: default_auth_window_seconds(),
        }
    }
}

/// Outcome of a rate limit check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RateLimitDecision {
    Bypassed,
    Allowed {
        limit: u32,
        remaining: u32,
        reset_seconds: u64,
    },
    Limited {
        limit: u32,
        reset_seconds: u64,
        retry_after_seconds: u64,
        bucket: String,
    },
}

/// GCRA token-bucket rate limiter keyed by `(bucket_scope, client_ip)` using `governor` +
/// `dashmap`.
#[derive(Debug, Default)]
pub struct RateLimiterEngine {
    buckets: DashMap<(String, IpAddr), Arc<DirectLimiter>>,
    clock: DefaultClock,
}

impl RateLimiterEngine {
    pub fn new() -> Self {
        Self::default()
    }

    /// Clears all in-memory buckets (for example when rules are edited live in Tools).
    pub fn clear(&self) {
        self.buckets.clear();
    }

    /// Evaluates rate limits for `client_ip` on `path` against `policy`.
    pub fn check(
        &self,
        scope_key: &str,
        client_ip: IpAddr,
        path: &str,
        policy: &RateLimitRuleConfig,
    ) -> RateLimitDecision {
        if !policy.enabled {
            return RateLimitDecision::Bypassed;
        }
        if policy
            .allow_cidrs
            .iter()
            .any(|net| net.contains(&client_ip))
        {
            return RateLimitDecision::Bypassed;
        }

        let (bucket_name, reqs, window_secs, burst) = select_bucket(scope_key, path, policy);
        if reqs == 0 || window_secs == 0 {
            return RateLimitDecision::Bypassed;
        }

        let burst_size = burst.unwrap_or(reqs).max(1);
        let Some(quota) = build_quota(reqs, window_secs, burst_size) else {
            return RateLimitDecision::Bypassed;
        };

        let map_key = (bucket_name.clone(), client_ip);
        let limiter = self
            .buckets
            .entry(map_key)
            .or_insert_with(|| {
                Arc::new(RateLimiter::direct(quota).with_middleware::<StateInformationMiddleware>())
            })
            .clone();

        match limiter.check() {
            Ok(snapshot) => {
                let remaining = snapshot.remaining_burst_capacity();
                let reset_seconds = window_secs.max(1);
                RateLimitDecision::Allowed {
                    limit: burst_size,
                    remaining,
                    reset_seconds,
                }
            }
            Err(not_until) => {
                let wait = not_until.wait_time_from(self.clock.now());
                let wait_secs = wait.as_secs().max(1);
                RateLimitDecision::Limited {
                    limit: burst_size,
                    reset_seconds: wait_secs,
                    retry_after_seconds: wait_secs,
                    bucket: bucket_name,
                }
            }
        }
    }
}

fn select_bucket(
    scope_key: &str,
    path: &str,
    policy: &RateLimitRuleConfig,
) -> (String, u32, u64, Option<u32>) {
    // Stricter auth/login bucket takes priority for launcher auth endpoints.
    if is_auth_login_path(path) && policy.auth_requests_per_window > 0 {
        return (
            format!(
                "{scope_key}:auth:{}:{}:{}",
                policy.auth_requests_per_window,
                policy.auth_window_seconds,
                policy.auth_requests_per_window
            ),
            policy.auth_requests_per_window,
            policy.auth_window_seconds.max(1),
            Some(policy.auth_requests_per_window),
        );
    }

    // Longest-prefix route override wins.
    let mut best: Option<&RouteRateLimitOverride> = None;
    for ov in &policy.route_overrides {
        let prefix = ov.path_prefix.trim();
        if !prefix.is_empty()
            && path.starts_with(prefix)
            && best.is_none_or(|cur| prefix.len() > cur.path_prefix.trim().len())
        {
            best = Some(ov);
        }
    }

    if let Some(ov) = best {
        let burst = ov.burst.unwrap_or(ov.requests_per_window).max(1);
        return (
            format!(
                "{scope_key}:route:{}:{}:{}:{}",
                ov.path_prefix, ov.requests_per_window, ov.window_seconds, burst
            ),
            ov.requests_per_window,
            ov.window_seconds.max(1),
            Some(burst),
        );
    }

    let burst = policy.burst.unwrap_or(policy.requests_per_window).max(1);
    (
        format!(
            "{scope_key}:default:{}:{}:{}",
            policy.requests_per_window, policy.window_seconds, burst
        ),
        policy.requests_per_window,
        policy.window_seconds.max(1),
        Some(burst),
    )
}

fn is_auth_login_path(path: &str) -> bool {
    path == "/neosco-launcher/api/v1/auth/login"
        || path == "/neosco-launcher/api/v1/auth/totp"
        || path.starts_with("/neosco-launcher/api/v1/auth/login/")
}

fn build_quota(requests_per_window: u32, window_seconds: u64, burst: u32) -> Option<Quota> {
    let reqs = requests_per_window.max(1);
    let burst_nz = NonZeroU32::new(burst.max(1))?;
    let total_nanos = Duration::from_secs(window_seconds.max(1)).as_nanos();
    let per_cell_nanos = (total_nanos / u128::from(reqs)).max(1);
    let period = Duration::from_nanos(u64::try_from(per_cell_nanos).unwrap_or(u64::MAX));
    Quota::with_period(period).map(|q| q.allow_burst(burst_nz))
}

fn default_true() -> bool {
    true
}

fn default_requests_per_window() -> u32 {
    120
}

fn default_window_seconds() -> u64 {
    60
}

fn default_auth_requests_per_window() -> u32 {
    10
}

fn default_auth_window_seconds() -> u64 {
    60
}
