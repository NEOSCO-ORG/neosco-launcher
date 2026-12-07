use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use rand::RngCore as _;
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};

use crate::crypto::{
    MasterKey, derive_key_from_password, open_str, open_with_password, seal_str, seal_with_password,
};

use super::BackupError;

const MAGIC: &[u8; 8] = b"NEOSCOBK";
const FORMAT_VERSION: u8 = 1;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const DEFAULT_CHUNK_SIZE: u32 = 65_536;
const HEADER_LEN: usize = 8 + 1 + SALT_LEN + NONCE_LEN + 4;

/// Persisted encryption-only backup key (sealed with the launcher's [`MasterKey`]).
#[derive(Debug, Clone)]
pub struct SealedBackupKey {
    pub encrypted_key: String,
    pub salt_b64: String,
}

/// Computes lowercase hex SHA-256 of an in-memory byte slice.
pub fn sha256_bytes(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Computes lowercase hex SHA-256 of a file by streaming in 64 KiB chunks.
pub fn sha256_file(path: &Path) -> Result<String, BackupError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65_536];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Returns the `.sha256` sidecar path alongside `backup_file`.
pub fn sidecar_path(backup_file: &Path) -> PathBuf {
    let mut os = backup_file.as_os_str().to_os_string();
    os.push(".sha256");
    PathBuf::from(os)
}

/// Computes SHA-256 of `backup_file` (ciphertext if encrypted, raw payload if plain) and writes
/// `<backup_file>.sha256`.
pub fn write_sha256_sidecar(backup_file: &Path) -> Result<String, BackupError> {
    let digest = sha256_file(backup_file)?;
    let sidecar = sidecar_path(backup_file);
    let file_name = backup_file
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("backup");
    let contents = format!("{digest}  {file_name}\n");
    fs::write(&sidecar, contents.as_bytes())?;
    Ok(digest)
}

/// Verifies `<backup_file>.sha256` (and optional `expected_record_sha256`) BEFORE any decryption or
/// provider restore runs.
pub fn verify_sha256_sidecar(
    backup_file: &Path,
    expected_record_sha256: Option<&str>,
) -> Result<String, BackupError> {
    if !backup_file.is_file() {
        return Err(BackupError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("backup file '{}' does not exist", backup_file.display()),
        )));
    }
    let sidecar = sidecar_path(backup_file);
    if !sidecar.is_file() {
        return Err(BackupError::SidecarMissing(sidecar.display().to_string()));
    }

    let raw_sidecar = fs::read_to_string(&sidecar)?;
    let sidecar_hex = raw_sidecar
        .split_whitespace()
        .next()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit()))
        .ok_or_else(|| {
            BackupError::InvalidSidecar(format!(
                "invalid SHA-256 sidecar format in '{}'",
                sidecar.display()
            ))
        })?;

    let actual_hex = sha256_file(backup_file)?;
    if actual_hex != sidecar_hex {
        return Err(BackupError::ChecksumMismatch {
            expected: sidecar_hex,
            actual: actual_hex,
        });
    }

    if let Some(record_sha) = expected_record_sha256 {
        let normalized = record_sha.trim().to_ascii_lowercase();
        if actual_hex != normalized {
            return Err(BackupError::ChecksumMismatch {
                expected: normalized,
                actual: actual_hex,
            });
        }
    }

    Ok(actual_hex)
}

/// Encrypts `plaintext` directly with an operator-supplied backup password using a fresh random
/// salt and chunked AES-256-GCM (`NEOSCOBK` v1 format).
pub fn encrypt_with_password(password: &str, plaintext: &[u8]) -> Result<Vec<u8>, BackupError> {
    if password.is_empty() {
        return Err(BackupError::PasswordRequired);
    }
    Ok(seal_with_password(password, plaintext)?)
}

/// Decrypts a `NEOSCOBK` v1 backup payload using ONLY the operator-entered password (never reads
/// `backup_keys`).
pub fn decrypt_with_password(password: &str, ciphertext: &[u8]) -> Result<Vec<u8>, BackupError> {
    if password.is_empty() {
        return Err(BackupError::PasswordRequired);
    }
    Ok(open_with_password(password, ciphertext)?)
}

/// Derives an encryption-only key from `password` + a fresh random 16-byte salt and seals it
/// with the launcher's [`MasterKey`] for unattended scheduled backups (`/backup/unlock`).
pub fn derive_and_seal_scheduled_key(
    password: &str,
    launcher_master_key: &MasterKey,
) -> Result<SealedBackupKey, BackupError> {
    if password.is_empty() {
        return Err(BackupError::PasswordRequired);
    }
    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);

    let derived = derive_key_from_password(password, &salt)?;
    let encrypted_key = seal_str(launcher_master_key, &derived.to_base64())?;
    let salt_b64 = BASE64_STANDARD.encode(salt);

    Ok(SealedBackupKey {
        encrypted_key,
        salt_b64,
    })
}

/// Unseals a persisted encryption-only scheduled backup key using the launcher's [`MasterKey`].
pub fn unseal_scheduled_key(
    encrypted_key: &str,
    salt_b64: &str,
    launcher_master_key: &MasterKey,
) -> Result<(MasterKey, [u8; SALT_LEN]), BackupError> {
    let salt_vec = BASE64_STANDARD
        .decode(salt_b64.trim())
        .map_err(|_| BackupError::InvalidConfig("invalid backup key salt encoding".to_owned()))?;
    if salt_vec.len() != SALT_LEN {
        return Err(BackupError::InvalidConfig(format!(
            "invalid backup key salt length {} (expected {SALT_LEN})",
            salt_vec.len()
        )));
    }
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&salt_vec);

    let key_b64 = open_str(launcher_master_key, encrypted_key)?;
    let derived_key = MasterKey::from_base64(&key_b64)?;
    Ok((derived_key, salt))
}

/// Encrypts `plaintext` with a pre-derived scheduled backup key and its associated `salt` in the
/// standard `NEOSCOBK` v1 format so [`decrypt_with_password`] / `open_with_password` can decrypt it
/// directly with the original password.
pub fn seal_with_derived_key(
    derived_key: &MasterKey,
    salt: &[u8; SALT_LEN],
    plaintext: &[u8],
) -> Result<Vec<u8>, BackupError> {
    let mut base_nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut base_nonce);

    let cipher = Aes256Gcm::new_from_slice(derived_key.as_bytes()).map_err(|_| {
        BackupError::Crypto(crate::crypto::CryptoError::EncryptionFailed(
            "invalid derived backup key".to_owned(),
        ))
    })?;

    let chunk_size = DEFAULT_CHUNK_SIZE as usize;
    let total_chunks = if plaintext.is_empty() {
        1usize
    } else {
        plaintext.len().div_ceil(chunk_size)
    };

    let estimated_len = HEADER_LEN + plaintext.len() + total_chunks * (4 + TAG_LEN);
    let mut out = Vec::with_capacity(estimated_len);
    out.extend_from_slice(MAGIC);
    out.push(FORMAT_VERSION);
    out.extend_from_slice(salt);
    out.extend_from_slice(&base_nonce);
    out.extend_from_slice(&DEFAULT_CHUNK_SIZE.to_le_bytes());

    if plaintext.is_empty() {
        write_chunk(&cipher, &base_nonce, 0, true, b"", &mut out)?;
    } else {
        for (idx, chunk) in plaintext.chunks(chunk_size).enumerate() {
            let chunk_index = u64::try_from(idx).map_err(|_| {
                BackupError::Crypto(crate::crypto::CryptoError::EncryptionFailed(
                    "chunk index overflow".to_owned(),
                ))
            })?;
            let is_last = idx + 1 == total_chunks;
            write_chunk(&cipher, &base_nonce, chunk_index, is_last, chunk, &mut out)?;
        }
    }

    Ok(out)
}

fn write_chunk(
    cipher: &Aes256Gcm,
    base_nonce: &[u8; NONCE_LEN],
    chunk_index: u64,
    is_last: bool,
    plaintext_chunk: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), BackupError> {
    let mut nonce_bytes = *base_nonce;
    let idx_bytes = chunk_index.to_le_bytes();
    for i in 0..8 {
        nonce_bytes[i] ^= idx_bytes[i];
    }
    let nonce = Nonce::from_slice(&nonce_bytes);

    let mut aad = [0u8; 22];
    aad[0..8].copy_from_slice(MAGIC);
    aad[8] = FORMAT_VERSION;
    aad[9..13].copy_from_slice(&DEFAULT_CHUNK_SIZE.to_le_bytes());
    aad[13..21].copy_from_slice(&idx_bytes);
    aad[21] = u8::from(is_last);

    let ct = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext_chunk,
                aad: &aad,
            },
        )
        .map_err(|_| {
            BackupError::Crypto(crate::crypto::CryptoError::EncryptionFailed(
                "chunk AEAD encryption failed".to_owned(),
            ))
        })?;

    let ct_len = u32::try_from(ct.len()).map_err(|_| {
        BackupError::Crypto(crate::crypto::CryptoError::EncryptionFailed(
            "chunk ciphertext overflow".to_owned(),
        ))
    })?;
    out.extend_from_slice(&ct_len.to_le_bytes());
    out.extend_from_slice(&ct);
    Ok(())
}
