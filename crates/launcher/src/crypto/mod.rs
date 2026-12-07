mod aead;
mod bundle;
mod master_key;
mod password_crypto;
mod token_hash;

pub use aead::{open, open_str, seal, seal_str};
pub use bundle::{RecoveryBundleContents, create_recovery_bundle, open_recovery_bundle};
pub use master_key::{
    MASTER_KEY_ENV, MASTER_KEY_FILE_NAME, MasterKey, env_master_key_is_set,
    load_or_create_master_key, write_master_key_file,
};
pub use password_crypto::{derive_key_from_password, open_with_password, seal_with_password};
pub use token_hash::{hash_token, verify_token};

/// Errors returned by cryptographic, key management, and recovery bundle operations.
#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("invalid master key: {0}")]
    InvalidMasterKey(String),

    #[error("master key I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("encryption failed: {0}")]
    EncryptionFailed(String),

    #[error("decryption failed")]
    DecryptionFailed,

    #[error("invalid encrypted payload: {0}")]
    InvalidFormat(String),

    #[error("invalid passphrase: {0}")]
    InvalidPassphrase(String),

    #[error("recovery bundle error: {0}")]
    BundleError(String),

    #[error("key derivation failed: {0}")]
    KeyDerivationFailed(String),

    #[error("token hashing failed: {0}")]
    TokenHashFailed(String),
}

#[cfg(test)]
mod tests {
    use super::CryptoError;

    fn assert_send_sync<T: Send + Sync + std::error::Error>() {}

    #[test]
    fn crypto_error_implements_error_send_sync() {
        assert_send_sync::<CryptoError>();
    }
}
