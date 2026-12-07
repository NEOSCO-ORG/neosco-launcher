use thiserror::Error;

/// Errors returned by the state persistence layer and domain operations.
#[derive(Debug, Error)]
pub enum StateError {
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),

    #[error("migration error: {0}")]
    Migration(#[from] sqlx::migrate::MigrateError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("cryptographic error: {0}")]
    Crypto(#[from] crate::crypto::CryptoError),

    #[error("configuration error: {0}")]
    Config(#[from] crate::config::ConfigError),

    #[error("validation error: {0}")]
    Validation(#[from] crate::contracts::ValidationError),

    #[error("{entity} '{id}' not found")]
    NotFound { entity: &'static str, id: String },

    #[error("conflict: {0}")]
    Conflict(String),

    #[error("port block exhausted in range {range} (block size {block_size})")]
    PortExhausted { range: String, block_size: u16 },

    #[error(
        "cannot rotate master key while NEOSCO_LAUNCHER_MASTER_KEY is set; unset it before rotating"
    )]
    MasterKeyEnvOverride,

    #[error("refusing operation while launcher engine appears to be running (pid {pid})")]
    EngineRunning { pid: u32 },

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("invalid recovery bundle state database: {0}")]
    InvalidBundle(String),
}
