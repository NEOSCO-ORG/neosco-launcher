use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use futures_util::future::join_all;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::Semaphore;

use crate::crypto::MasterKey;
use crate::state::{StateStore, now_utc_rfc3339};

use super::FleetError;
use super::hub::{
    DecryptedFleetNode, build_node_http_client, extract_version_from_json,
    load_all_decrypted_fleet_nodes, load_decrypted_fleet_node, validate_spoke_url,
};
use super::proxy::RELAY_HUB_HEADER;
use super::relay::sanitize_hub_label;

const DEFAULT_MAX_CONCURRENCY: usize = 8;
const DEFAULT_POLL_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_BULK_UPDATE_TIMEOUT: Duration = Duration::from_secs(30);

/// Live status summary for a single linked spoke node (cached in memory only).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FleetNodeOverview {
    pub node_id: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_name: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub url: String,
    pub online: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launcher_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub available_update: Option<String>,
    pub running_apps: u64,
    pub unhealthy_apps: u64,
    pub crash_loop_apps: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_free_percent: Option<f64>,
    pub active_maintenance_count: u64,
    pub active_bans_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub polled_at: String,
}

/// Aggregated live Fleet Overview snapshot across all linked nodes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FleetOverviewSnapshot {
    pub generated_at: String,
    pub total_nodes: usize,
    pub online_nodes: usize,
    pub offline_nodes: usize,
    pub nodes: Vec<FleetNodeOverview>,
}

/// Per-node outcome for an explicit bulk launcher self-update request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BulkUpdateNodeResult {
    pub node_id: String,
    pub display_name: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    pub message: String,
}

/// Aggregated response returned by [`apply_bulk_launcher_updates`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BulkUpdateResponse {
    pub results: Vec<BulkUpdateNodeResult>,
    pub succeeded: usize,
    pub failed: usize,
}

/// In-memory cached collector polling live status from linked spoke nodes with bounded concurrency.
///
/// Never duplicates remote environment or app SQLite rows into the hub's SQLite database.
#[derive(Debug)]
pub struct FleetOverviewCollector {
    cache: DashMap<String, FleetNodeOverview>,
    max_concurrency: usize,
}

impl Default for FleetOverviewCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl FleetOverviewCollector {
    pub fn new() -> Self {
        Self::with_max_concurrency(DEFAULT_MAX_CONCURRENCY)
    }

    pub fn with_max_concurrency(max_concurrency: usize) -> Self {
        Self {
            cache: DashMap::new(),
            max_concurrency: max_concurrency.max(1),
        }
    }

    /// Removes a deleted node from the in-memory cache.
    pub fn invalidate_node(&self, node_id: &str) {
        self.cache.remove(node_id);
    }

    /// Returns the most recently cached [`FleetOverviewSnapshot`] without performing network I/O.
    pub fn cached_snapshot(&self) -> FleetOverviewSnapshot {
        let mut nodes: Vec<FleetNodeOverview> =
            self.cache.iter().map(|e| e.value().clone()).collect();
        sort_overview_nodes(&mut nodes);
        build_snapshot(nodes)
    }

    /// Polls all linked spoke nodes concurrently (bounded by `max_concurrency`), refreshes the
    /// in-memory cache, prunes removed nodes, and returns the updated [`FleetOverviewSnapshot`].
    pub async fn poll_all(
        &self,
        store: &StateStore,
        master_key: &MasterKey,
        hub_label: Option<&str>,
        no_proxy: bool,
    ) -> Result<FleetOverviewSnapshot, FleetError> {
        let nodes = load_all_decrypted_fleet_nodes(store, master_key).await?;
        let active_ids: HashSet<String> = nodes.iter().map(|n| n.id.clone()).collect();
        let semaphore = Arc::new(Semaphore::new(self.max_concurrency));
        let effective_hub = sanitize_hub_label(hub_label.unwrap_or("hub"));

        let tasks = nodes.into_iter().map(|node| {
            let sem = Arc::clone(&semaphore);
            let hub = effective_hub.clone();
            async move {
                let _permit = sem.acquire_owned().await.ok();
                poll_decrypted_node(&node, &hub, no_proxy).await
            }
        });

        let mut polled = join_all(tasks).await;
        sort_overview_nodes(&mut polled);

        self.cache.retain(|k, _| active_ids.contains(k));
        for entry in &polled {
            self.cache.insert(entry.node_id.clone(), entry.clone());
        }

        Ok(build_snapshot(polled))
    }

    /// Polls a single linked spoke node and updates its entry in the in-memory cache.
    pub async fn poll_node(
        &self,
        store: &StateStore,
        master_key: &MasterKey,
        node_id: &str,
        hub_label: Option<&str>,
        no_proxy: bool,
    ) -> Result<FleetNodeOverview, FleetError> {
        let node = load_decrypted_fleet_node(store, master_key, node_id).await?;
        let effective_hub = sanitize_hub_label(hub_label.unwrap_or("hub"));
        let overview = poll_decrypted_node(&node, &effective_hub, no_proxy).await;
        self.cache
            .insert(overview.node_id.clone(), overview.clone());
        Ok(overview)
    }
}

/// Explicitly dispatches `POST /neosco-launcher/api/v1/release/update/apply` to each selected
/// linked node ID via relay authentication, without ever auto-deploying managed client apps.
pub async fn apply_bulk_launcher_updates(
    store: &StateStore,
    master_key: &MasterKey,
    node_ids: &[String],
    hub_label: Option<&str>,
    no_proxy: bool,
) -> Result<BulkUpdateResponse, FleetError> {
    let mut seen = HashSet::new();
    let mut unique_ids = Vec::new();
    for raw in node_ids {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_owned()) {
            unique_ids.push(trimmed.to_owned());
        }
    }

    if unique_ids.is_empty() {
        return Ok(BulkUpdateResponse {
            results: Vec::new(),
            succeeded: 0,
            failed: 0,
        });
    }

    let all_nodes = load_all_decrypted_fleet_nodes(store, master_key).await?;
    let by_id: HashMap<String, DecryptedFleetNode> =
        all_nodes.into_iter().map(|n| (n.id.clone(), n)).collect();

    let semaphore = Arc::new(Semaphore::new(DEFAULT_MAX_CONCURRENCY));
    let effective_hub = sanitize_hub_label(hub_label.unwrap_or("hub"));

    let tasks = unique_ids.into_iter().map(|node_id| {
        let node_opt = by_id.get(&node_id).cloned();
        let sem = Arc::clone(&semaphore);
        let hub = effective_hub.clone();
        async move {
            let _permit = sem.acquire_owned().await.ok();
            match node_opt {
                Some(node) => dispatch_launcher_update(&node, &hub, no_proxy).await,
                None => BulkUpdateNodeResult {
                    node_id: node_id.clone(),
                    display_name: node_id,
                    ok: false,
                    status_code: None,
                    message: "fleet node not found".to_owned(),
                },
            }
        }
    });

    let results = join_all(tasks).await;
    let succeeded = results.iter().filter(|r| r.ok).count();
    let failed = results.len().saturating_sub(succeeded);

    Ok(BulkUpdateResponse {
        results,
        succeeded,
        failed,
    })
}

async fn dispatch_launcher_update(
    node: &DecryptedFleetNode,
    hub_label: &str,
    no_proxy: bool,
) -> BulkUpdateNodeResult {
    let base_url = match validate_spoke_url(&node.url, node.allow_insecure_http) {
        Ok(u) => u,
        Err(err) => {
            return BulkUpdateNodeResult {
                node_id: node.id.clone(),
                display_name: node.display_name.clone(),
                ok: false,
                status_code: None,
                message: err.to_string(),
            };
        }
    };

    let client = match build_node_http_client(
        node.ca_pem.as_deref(),
        no_proxy,
        Some(DEFAULT_BULK_UPDATE_TIMEOUT),
    ) {
        Ok(c) => c,
        Err(err) => {
            return BulkUpdateNodeResult {
                node_id: node.id.clone(),
                display_name: node.display_name.clone(),
                ok: false,
                status_code: None,
                message: err.to_string(),
            };
        }
    };

    let target_url = format!("{base_url}/neosco-launcher/api/v1/release/update/apply");
    let resp = match client
        .post(&target_url)
        .bearer_auth(&node.relay_token)
        .header(RELAY_HUB_HEADER, hub_label)
        .json(&serde_json::json!({}))
        .send()
        .await
    {
        Ok(r) => r,
        Err(err) => {
            return BulkUpdateNodeResult {
                node_id: node.id.clone(),
                display_name: node.display_name.clone(),
                ok: false,
                status_code: None,
                message: format!("request failed: {}", err.without_url()),
            };
        }
    };

    let status = resp.status();
    let status_u16 = status.as_u16();
    let body_text = resp.text().await.unwrap_or_default();
    let body_msg = serde_json::from_str::<Value>(&body_text)
        .ok()
        .and_then(|v| {
            v.get("message")
                .or_else(|| v.get("status"))
                .and_then(|m| m.as_str())
                .map(str::to_owned)
        });

    if status.is_success() {
        BulkUpdateNodeResult {
            node_id: node.id.clone(),
            display_name: node.display_name.clone(),
            ok: true,
            status_code: Some(status_u16),
            message: body_msg.unwrap_or_else(|| "launcher self-update initiated".to_owned()),
        }
    } else {
        BulkUpdateNodeResult {
            node_id: node.id.clone(),
            display_name: node.display_name.clone(),
            ok: false,
            status_code: Some(status_u16),
            message: body_msg.unwrap_or_else(|| format!("spoke returned HTTP {status_u16}")),
        }
    }
}

async fn poll_decrypted_node(
    node: &DecryptedFleetNode,
    hub_label: &str,
    no_proxy: bool,
) -> FleetNodeOverview {
    let polled_at = now_utc_rfc3339();
    let base_url = match validate_spoke_url(&node.url, node.allow_insecure_http) {
        Ok(u) => u,
        Err(err) => return offline_overview(node, polled_at, None, err.to_string()),
    };

    let client = match build_node_http_client(
        node.ca_pem.as_deref(),
        no_proxy,
        Some(DEFAULT_POLL_TIMEOUT),
    ) {
        Ok(c) => c,
        Err(err) => return offline_overview(node, polled_at, None, err.to_string()),
    };

    let start = Instant::now();
    let live_url = format!("{base_url}/neosco-launcher/api/v1/observability/live");
    let session_url = format!("{base_url}/neosco-launcher/api/v1/auth/session");
    let update_url = format!("{base_url}/neosco-launcher/api/v1/release/update/check");
    let bans_url = format!("{base_url}/neosco-launcher/api/v1/security/bans");
    let status_url = format!("{base_url}/neosco-launcher/status");

    let (live_res, session_res, update_res, bans_res, status_res) = tokio::join!(
        fetch_json_get(&client, &live_url, &node.relay_token, hub_label),
        fetch_json_get(&client, &session_url, &node.relay_token, hub_label),
        fetch_json_get(&client, &update_url, &node.relay_token, hub_label),
        fetch_json_get(&client, &bans_url, &node.relay_token, hub_label),
        fetch_json_get(&client, &status_url, &node.relay_token, hub_label),
    );
    let latency_ms = start.elapsed().as_millis() as u64;

    // Surface transport or authentication failures clearly.
    for res in [&live_res, &session_res, &update_res, &bans_res] {
        match res {
            EndpointFetch::TransportError(msg) => {
                return offline_overview(node, polled_at, Some(latency_ms), msg.clone());
            }
            EndpointFetch::AuthError(code) => {
                return offline_overview(
                    node,
                    polled_at,
                    Some(latency_ms),
                    format!("relay authentication failed (HTTP {code})"),
                );
            }
            _ => {}
        }
    }

    let live_ok = matches!(live_res, EndpointFetch::Ok(_));
    let session_ok = matches!(session_res, EndpointFetch::Ok(_));
    if !live_ok && !session_ok {
        let msg = match live_res {
            EndpointFetch::HttpError(code) => format!("spoke returned HTTP {code}"),
            EndpointFetch::NotFound => "spoke live/session endpoints returned 404".to_owned(),
            _ => "spoke did not return a healthy response".to_owned(),
        };
        return offline_overview(node, polled_at, Some(latency_ms), msg);
    }

    let live_json = match live_res {
        EndpointFetch::Ok(v) => Some(v),
        _ => None,
    };
    let session_json = match session_res {
        EndpointFetch::Ok(v) => Some(v),
        _ => None,
    };
    let update_json = match update_res {
        EndpointFetch::Ok(v) => Some(v),
        _ => None,
    };
    let bans_json = match bans_res {
        EndpointFetch::Ok(v) => Some(v),
        _ => None,
    };
    let status_json = match status_res {
        EndpointFetch::Ok(v) => Some(v),
        _ => None,
    };

    let mut running_apps = 0u64;
    let mut unhealthy_apps = 0u64;
    let mut crash_loop_apps = 0u64;
    let mut disk_free_percent = None;

    if let Some(ref live) = live_json {
        disk_free_percent = live.get("diskFreePercent").and_then(Value::as_f64);
        if let Some(apps) = live.get("perAppLive").and_then(Value::as_array) {
            for app in apps {
                if let Some(state) = app.get("state").and_then(Value::as_str) {
                    match state.trim().to_ascii_uppercase().as_str() {
                        "RUNNING" => running_apps = running_apps.saturating_add(1),
                        "UNHEALTHY" => unhealthy_apps = unhealthy_apps.saturating_add(1),
                        "CRASH_LOOP" => crash_loop_apps = crash_loop_apps.saturating_add(1),
                        _ => {}
                    }
                }
            }
        } else {
            running_apps = live.get("runningApps").and_then(Value::as_u64).unwrap_or(0);
            unhealthy_apps = live
                .get("unhealthyApps")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            crash_loop_apps = live
                .get("crashLoopApps")
                .and_then(Value::as_u64)
                .unwrap_or(0);
        }
    }

    let launcher_version = update_json
        .as_ref()
        .and_then(extract_version_from_json)
        .or_else(|| session_json.as_ref().and_then(extract_version_from_json))
        .or_else(|| live_json.as_ref().and_then(extract_version_from_json));

    let available_update = update_json
        .as_ref()
        .and_then(extract_available_update)
        .or_else(|| live_json.as_ref().and_then(extract_available_update));

    let active_bans_count = bans_json
        .as_ref()
        .map(extract_bans_count)
        .or_else(|| {
            live_json
                .as_ref()
                .and_then(|v| v.get("activeBansCount").and_then(Value::as_u64))
        })
        .unwrap_or(0);

    let active_maintenance_count = live_json
        .as_ref()
        .and_then(|v| v.get("activeMaintenanceCount").and_then(Value::as_u64))
        .or_else(|| status_json.as_ref().map(extract_maintenance_count))
        .unwrap_or(0);

    FleetNodeOverview {
        node_id: node.id.clone(),
        display_name: node.display_name.clone(),
        group_name: node.group_name.clone(),
        tags: node.tags.clone(),
        url: node.url.clone(),
        online: true,
        launcher_version,
        available_update,
        running_apps,
        unhealthy_apps,
        crash_loop_apps,
        disk_free_percent,
        active_maintenance_count,
        active_bans_count,
        latency_ms: Some(latency_ms),
        error: None,
        polled_at,
    }
}

enum EndpointFetch {
    Ok(Value),
    NotFound,
    AuthError(u16),
    HttpError(u16),
    TransportError(String),
}

async fn fetch_json_get(
    client: &reqwest::Client,
    url: &str,
    token: &str,
    hub_label: &str,
) -> EndpointFetch {
    let resp = match client
        .get(url)
        .bearer_auth(token)
        .header(RELAY_HUB_HEADER, hub_label)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
    {
        Ok(r) => r,
        Err(err) => return EndpointFetch::TransportError(err.without_url().to_string()),
    };

    let status = resp.status();
    if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
        return EndpointFetch::AuthError(status.as_u16());
    }
    if status == reqwest::StatusCode::NOT_FOUND {
        return EndpointFetch::NotFound;
    }
    if !status.is_success() {
        return EndpointFetch::HttpError(status.as_u16());
    }

    match resp.json::<Value>().await {
        Ok(val) => EndpointFetch::Ok(val),
        Err(_) => EndpointFetch::Ok(Value::Null),
    }
}

fn extract_available_update(val: &Value) -> Option<String> {
    if val.get("updateAvailable").and_then(Value::as_bool) == Some(false) {
        return None;
    }
    for key in ["availableUpdate", "availableVersion", "latestVersion"] {
        if let Some(s) = val
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(s.to_owned());
        }
    }
    None
}

fn extract_bans_count(val: &Value) -> u64 {
    if let Some(arr) = val.as_array() {
        return arr.len() as u64;
    }
    if let Some(count) = val.get("count").and_then(Value::as_u64) {
        return count;
    }
    for key in ["bans", "items"] {
        if let Some(arr) = val.get(key).and_then(Value::as_array) {
            return arr.len() as u64;
        }
    }
    0
}

fn extract_maintenance_count(val: &Value) -> u64 {
    if let Some(count) = val.get("activeMaintenanceCount").and_then(Value::as_u64) {
        return count;
    }
    if let Some(arr) = val.get("maintenance").and_then(Value::as_array) {
        return arr.len() as u64;
    }
    0
}

fn offline_overview(
    node: &DecryptedFleetNode,
    polled_at: String,
    latency_ms: Option<u64>,
    error: String,
) -> FleetNodeOverview {
    FleetNodeOverview {
        node_id: node.id.clone(),
        display_name: node.display_name.clone(),
        group_name: node.group_name.clone(),
        tags: node.tags.clone(),
        url: node.url.clone(),
        online: false,
        launcher_version: None,
        available_update: None,
        running_apps: 0,
        unhealthy_apps: 0,
        crash_loop_apps: 0,
        disk_free_percent: None,
        active_maintenance_count: 0,
        active_bans_count: 0,
        latency_ms,
        error: Some(error),
        polled_at,
    }
}

fn sort_overview_nodes(nodes: &mut [FleetNodeOverview]) {
    nodes.sort_by(|a, b| {
        a.display_name
            .cmp(&b.display_name)
            .then_with(|| a.node_id.cmp(&b.node_id))
    });
}

fn build_snapshot(nodes: Vec<FleetNodeOverview>) -> FleetOverviewSnapshot {
    let total_nodes = nodes.len();
    let online_nodes = nodes.iter().filter(|n| n.online).count();
    let offline_nodes = total_nodes.saturating_sub(online_nodes);
    FleetOverviewSnapshot {
        generated_at: now_utc_rfc3339(),
        total_nodes,
        online_nodes,
        offline_nodes,
        nodes,
    }
}
