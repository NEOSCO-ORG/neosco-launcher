pub mod hub;
pub mod overview;
pub mod proxy;
pub mod relay;

#[cfg(test)]
mod tests;

use std::error::Error;

pub use hub::{
    CreateFleetNodeRequest, DecryptedFleetNode, FleetNodeSummary, FleetNodeTestResult,
    UpdateFleetNodeRequest, build_node_http_client, create_fleet_node, delete_fleet_node,
    get_fleet_node, list_fleet_nodes, load_all_decrypted_fleet_nodes, load_decrypted_fleet_node,
    test_fleet_node, update_fleet_node, validate_spoke_url,
};
pub use overview::{
    BulkUpdateNodeResult, BulkUpdateResponse, FleetNodeOverview, FleetOverviewCollector,
    FleetOverviewSnapshot, apply_bulk_launcher_updates,
};
pub use proxy::{
    RELAY_CHAINING_FORBIDDEN_CODE, RELAY_HUB_HEADER, enforce_relay_depth_one,
    enforce_relay_depth_one_for_path, is_fleet_route_path, proxy_to_spoke_node, proxy_with_client,
};
pub use relay::{
    RELAY_ENABLED_SETTING_KEY, RELAY_IP_ALLOWLIST_SETTING_KEY, RELAY_TOKEN_CREATED_AT_SETTING_KEY,
    RELAY_TOKEN_HASH_SETTING_KEY, RelayAuthError, RelayConfig, RelayPrincipal, RelaySettings,
    RelayTokenGenerated, RelayTokenMeta, authenticate_relay_request,
    generate_or_rotate_relay_token, get_relay_config, get_relay_token_meta, load_relay_settings,
    revoke_relay_token, seed_relay_defaults_from_env, set_relay_config,
};

/// Errors produced by the Fleet & Remote Relay subsystem.
#[derive(Debug, thiserror::Error)]
pub enum FleetError {
    #[error("validation error: {0}")]
    Validation(String),

    #[error("fleet node '{0}' not found")]
    NotFound(String),

    #[error("fleet node conflict: {0}")]
    Conflict(String),

    #[error("state store error: {0}")]
    State(#[from] crate::state::StateError),

    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),

    #[error("cryptographic error: {0}")]
    Crypto(#[from] crate::crypto::CryptoError),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("HTTP error: {0}")]
    Http(String),
}

impl From<reqwest::Error> for FleetError {
    fn from(err: reqwest::Error) -> Self {
        Self::Http(err.without_url().to_string())
    }
}

/// Ensures `FleetError` implements `Error + Send + Sync`.
const _: fn() = || {
    fn assert_send_sync<T: Error + Send + Sync>() {}
    assert_send_sync::<FleetError>();
};
