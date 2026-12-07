use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use cron::Schedule;
use dashmap::DashMap;
use tokio::sync::watch;

use crate::contracts::app::AppKind;
use crate::crypto::MasterKey;
use crate::observability::live::DiskPreflightConfig;
use crate::state::StateStore;

use super::{BackupError, BackupRecord, create_scheduled_backup, get_backup_policy};

/// Validates and parses either a standard 5-field Unix cron expression (`min hour dom month dow`)
/// or a 6/7-field `cron` crate expression.
pub fn parse_cron_schedule(expr: &str) -> Result<Schedule, BackupError> {
    let trimmed = expr.trim();
    if trimmed.is_empty() {
        return Err(BackupError::InvalidCron(
            "cron expression must not be empty".to_owned(),
        ));
    }

    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    let normalized = match parts.len() {
        5 => format!("0 {trimmed}"),
        6 | 7 => trimmed.to_owned(),
        n => {
            return Err(BackupError::InvalidCron(format!(
                "expected 5, 6, or 7 cron fields, got {n} in '{expr}'"
            )));
        }
    };

    Schedule::from_str(&normalized)
        .map_err(|err| BackupError::InvalidCron(format!("invalid cron '{expr}': {err}")))
}

/// Validates a cron expression string without returning the parsed schedule.
pub fn validate_cron_expr(expr: &str) -> Result<(), BackupError> {
    parse_cron_schedule(expr).map(|_| ())
}

/// Periodic background scheduler running enabled per-DB-app backup policies.
#[derive(Clone)]
pub struct BackupScheduler {
    store: Arc<StateStore>,
    last_triggered: Arc<DashMap<String, i64>>,
    master_key_override: Option<MasterKey>,
    preflight_override: Option<DiskPreflightConfig>,
}

impl BackupScheduler {
    pub fn new(store: Arc<StateStore>) -> Self {
        Self {
            store,
            last_triggered: Arc::new(DashMap::new()),
            master_key_override: None,
            preflight_override: None,
        }
    }

    /// Configures an explicit [`MasterKey`] (primarily for isolated tests).
    pub fn with_master_key(mut self, key: MasterKey) -> Self {
        self.master_key_override = Some(key);
        self
    }

    /// Configures an explicit [`DiskPreflightConfig`].
    pub fn with_preflight(mut self, cfg: DiskPreflightConfig) -> Self {
        self.preflight_override = Some(cfg);
        self
    }

    /// Evaluates all enabled database app backup policies at `now`, running any backup whose
    /// cron schedule has a firing timestamp within `(now - 60s, now]` that has not yet been
    /// triggered.
    pub async fn tick(
        &self,
        now: DateTime<Utc>,
    ) -> Vec<(String, Result<BackupRecord, BackupError>)> {
        let mut results = Vec::new();
        let Ok(envs) = self.store.list_environments().await else {
            return results;
        };

        let window_start = now - chrono::Duration::seconds(60);

        for env in envs {
            let Ok(apps) = self.store.list_apps(&env.slug).await else {
                continue;
            };
            for app in apps {
                if app.kind != AppKind::Database {
                    continue;
                }
                let Ok(policy) = get_backup_policy(&self.store, &app.id).await else {
                    continue;
                };
                if !policy.enabled {
                    continue;
                }
                let Ok(schedule) = parse_cron_schedule(&policy.cron_expr) else {
                    continue;
                };
                let Some(trigger) = schedule.after(&window_start).next() else {
                    continue;
                };
                if trigger > now {
                    continue;
                }
                let slot = trigger.timestamp();
                if self
                    .last_triggered
                    .get(&app.id)
                    .is_some_and(|prev| *prev == slot)
                {
                    continue;
                }
                self.last_triggered.insert(app.id.clone(), slot);

                let res = create_scheduled_backup(
                    &self.store,
                    &app,
                    self.master_key_override.as_ref(),
                    self.preflight_override.as_ref(),
                )
                .await;
                results.push((app.id.clone(), res));
            }
        }

        results
    }

    /// Spawns a background Tokio task polling every 15 seconds until the returned shutdown sender
    /// signals `true`.
    pub fn spawn(self: Arc<Self>) -> (watch::Sender<bool>, tokio::task::JoinHandle<()>) {
        let (tx, mut rx) = watch::channel(false);
        let handle = tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(15));
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        let _ = self.tick(Utc::now()).await;
                    }
                    changed = rx.changed() => {
                        if changed.is_err() || *rx.borrow() {
                            break;
                        }
                    }
                }
            }
        });
        (tx, handle)
    }
}
