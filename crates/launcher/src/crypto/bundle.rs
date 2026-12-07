use std::fmt;
use std::io::{Cursor, Read, Write};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroize;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use super::password_crypto::{open_with_password, seal_with_password};
use super::{CryptoError, MASTER_KEY_FILE_NAME, MasterKey};

const BUNDLE_SCHEMA_VERSION: u32 = 1;
const STATE_DB_ENTRY: &str = "state.db";
const MANIFEST_ENTRY: &str = "manifest.json";
const MAX_MANIFEST_BYTES: u64 = 64 * 1024;
const MAX_MASTER_KEY_BYTES: u64 = 64;
const MAX_STATE_DB_BYTES: u64 = 512 * 1024 * 1024;

/// Decrypted contents of a passphrase-protected full recovery bundle.
pub struct RecoveryBundleContents {
    pub state_db: Vec<u8>,
    pub master_key: MasterKey,
}

impl fmt::Debug for RecoveryBundleContents {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryBundleContents")
            .field("state_db_len", &self.state_db.len())
            .field("master_key", &self.master_key)
            .finish()
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BundleManifest {
    schema_version: u32,
    state_db_sha256: String,
    master_key_sha256: String,
}

/// Packages `state_db` and `master_key` into a manifest-verified ZIP archive
/// encrypted with `passphrase`.
pub fn create_recovery_bundle(
    passphrase: &str,
    state_db: &[u8],
    master_key: &MasterKey,
) -> Result<Vec<u8>, CryptoError> {
    if passphrase.trim().is_empty() {
        return Err(CryptoError::InvalidPassphrase(
            "recovery bundle passphrase must not be empty".to_owned(),
        ));
    }

    let manifest = BundleManifest {
        schema_version: BUNDLE_SCHEMA_VERSION,
        state_db_sha256: sha256_hex(state_db),
        master_key_sha256: sha256_hex(master_key.as_bytes()),
    };
    let manifest_bytes = serde_json::to_vec(&manifest).map_err(|err| {
        CryptoError::BundleError(format!("failed to serialize bundle manifest: {err}"))
    })?;

    let mut zip_buf = Vec::new();
    {
        let mut writer = ZipWriter::new(Cursor::new(&mut zip_buf));
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

        writer
            .start_file(STATE_DB_ENTRY, options)
            .map_err(|err| CryptoError::BundleError(format!("zip write error: {err}")))?;
        writer.write_all(state_db)?;

        writer
            .start_file(MASTER_KEY_FILE_NAME, options)
            .map_err(|err| CryptoError::BundleError(format!("zip write error: {err}")))?;
        writer.write_all(master_key.as_bytes())?;

        writer
            .start_file(MANIFEST_ENTRY, options)
            .map_err(|err| CryptoError::BundleError(format!("zip write error: {err}")))?;
        writer.write_all(&manifest_bytes)?;

        writer
            .finish()
            .map_err(|err| CryptoError::BundleError(format!("zip finalize error: {err}")))?;
    }

    let encrypted = seal_with_password(passphrase, &zip_buf)?;
    zip_buf.zeroize();
    Ok(encrypted)
}

/// Decrypts a recovery bundle created by [`create_recovery_bundle`] and verifies
/// its manifest SHA-256 digests and master key length.
pub fn open_recovery_bundle(
    passphrase: &str,
    bundle: &[u8],
) -> Result<RecoveryBundleContents, CryptoError> {
    if passphrase.trim().is_empty() {
        return Err(CryptoError::InvalidPassphrase(
            "recovery bundle passphrase must not be empty".to_owned(),
        ));
    }

    let mut zip_bytes = open_with_password(passphrase, bundle)?;
    let result = parse_and_verify_bundle_zip(&zip_bytes);
    zip_bytes.zeroize();
    result
}

fn parse_and_verify_bundle_zip(zip_bytes: &[u8]) -> Result<RecoveryBundleContents, CryptoError> {
    let mut archive = ZipArchive::new(Cursor::new(zip_bytes))
        .map_err(|err| CryptoError::BundleError(format!("invalid bundle archive: {err}")))?;

    let manifest_bytes = read_zip_entry(&mut archive, MANIFEST_ENTRY, MAX_MANIFEST_BYTES)?;
    let manifest: BundleManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|err| CryptoError::BundleError(format!("invalid bundle manifest JSON: {err}")))?;

    if manifest.schema_version != BUNDLE_SCHEMA_VERSION {
        return Err(CryptoError::BundleError(format!(
            "unsupported bundle schema version {}",
            manifest.schema_version
        )));
    }

    let state_db = read_zip_entry(&mut archive, STATE_DB_ENTRY, MAX_STATE_DB_BYTES)?;
    let mut master_key_bytes =
        read_zip_entry(&mut archive, MASTER_KEY_FILE_NAME, MAX_MASTER_KEY_BYTES)?;

    if master_key_bytes.len() != 32 {
        let len = master_key_bytes.len();
        master_key_bytes.zeroize();
        return Err(CryptoError::InvalidMasterKey(format!(
            "bundle master.key has invalid length {len} (expected 32)"
        )));
    }

    let actual_state_sha = sha256_hex(&state_db);
    let actual_key_sha = sha256_hex(&master_key_bytes);

    let state_ok = bool::from(
        actual_state_sha
            .as_bytes()
            .ct_eq(manifest.state_db_sha256.trim().as_bytes()),
    );
    let key_ok = bool::from(
        actual_key_sha
            .as_bytes()
            .ct_eq(manifest.master_key_sha256.trim().as_bytes()),
    );

    if !state_ok || !key_ok {
        master_key_bytes.zeroize();
        return Err(CryptoError::BundleError(
            "bundle SHA-256 verification failed".to_owned(),
        ));
    }

    let mut key_arr = [0u8; 32];
    key_arr.copy_from_slice(&master_key_bytes);
    master_key_bytes.zeroize();

    Ok(RecoveryBundleContents {
        state_db,
        master_key: MasterKey::from_bytes(key_arr),
    })
}

fn read_zip_entry(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    name: &str,
    max_bytes: u64,
) -> Result<Vec<u8>, CryptoError> {
    let file = archive.by_name(name).map_err(|err| {
        CryptoError::BundleError(format!("missing or unreadable '{name}': {err}"))
    })?;
    if file.size() > max_bytes {
        return Err(CryptoError::BundleError(format!(
            "bundle entry '{name}' exceeds maximum allowed size"
        )));
    }
    let mut out = Vec::with_capacity(usize::try_from(file.size()).unwrap_or(0));
    let mut limited = file.take(max_bytes + 1);
    limited.read_to_end(&mut out)?;
    if out.len() as u64 > max_bytes {
        out.zeroize();
        return Err(CryptoError::BundleError(format!(
            "bundle entry '{name}' exceeds maximum allowed size"
        )));
    }
    Ok(out)
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_bundle_round_trip_and_redacted_debug() {
        let key = MasterKey::from_bytes([0x42; 32]);
        let db = b"SQLite format 3\0test-state-db-bytes".to_vec();
        let passphrase = "recovery-passphrase-123";

        let bundle = create_recovery_bundle(passphrase, &db, &key).expect("create bundle");
        let opened = open_recovery_bundle(passphrase, &bundle).expect("open bundle");

        assert_eq!(opened.state_db, db);
        assert_eq!(opened.master_key.as_bytes(), key.as_bytes());
        let dbg = format!("{opened:?}");
        assert!(dbg.contains("MasterKey([REDACTED])"));
    }

    #[test]
    fn recovery_bundle_rejects_empty_passphrase_wrong_passphrase_and_tampering() {
        let key = MasterKey::generate();
        let db = b"sample-state-db";

        assert!(matches!(
            create_recovery_bundle("", db, &key),
            Err(CryptoError::InvalidPassphrase(_))
        ));
        assert!(matches!(
            create_recovery_bundle("   ", db, &key),
            Err(CryptoError::InvalidPassphrase(_))
        ));

        let bundle = create_recovery_bundle("valid-passphrase", db, &key).expect("create");

        assert!(matches!(
            open_recovery_bundle("", &bundle),
            Err(CryptoError::InvalidPassphrase(_))
        ));
        assert!(matches!(
            open_recovery_bundle("wrong-passphrase", &bundle),
            Err(CryptoError::DecryptionFailed)
        ));

        let mut tampered = bundle.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x55;
        assert!(open_recovery_bundle("valid-passphrase", &tampered).is_err());
    }

    #[test]
    fn parse_and_verify_rejects_corrupted_manifest_or_key_length() {
        let key = MasterKey::generate();
        let mut zip_buf = Vec::new();
        {
            let mut writer = ZipWriter::new(Cursor::new(&mut zip_buf));
            let options =
                SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            writer.start_file(STATE_DB_ENTRY, options).unwrap();
            writer.write_all(b"db-bytes").unwrap();
            writer.start_file(MASTER_KEY_FILE_NAME, options).unwrap();
            writer.write_all(key.as_bytes()).unwrap();
            writer.start_file(MANIFEST_ENTRY, options).unwrap();
            let bad_manifest = BundleManifest {
                schema_version: 1,
                state_db_sha256: "0".repeat(64),
                master_key_sha256: sha256_hex(key.as_bytes()),
            };
            writer
                .write_all(&serde_json::to_vec(&bad_manifest).unwrap())
                .unwrap();
            writer.finish().unwrap();
        }
        let sealed = seal_with_password("pass", &zip_buf).unwrap();
        assert!(matches!(
            open_recovery_bundle("pass", &sealed),
            Err(CryptoError::BundleError(_))
        ));

        // Bad master.key length
        let mut bad_key_zip = Vec::new();
        {
            let mut writer = ZipWriter::new(Cursor::new(&mut bad_key_zip));
            let options =
                SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            writer.start_file(STATE_DB_ENTRY, options).unwrap();
            writer.write_all(b"db-bytes").unwrap();
            writer.start_file(MASTER_KEY_FILE_NAME, options).unwrap();
            writer.write_all(&[1u8; 16]).unwrap();
            writer.start_file(MANIFEST_ENTRY, options).unwrap();
            let manifest = BundleManifest {
                schema_version: 1,
                state_db_sha256: sha256_hex(b"db-bytes"),
                master_key_sha256: sha256_hex(&[1u8; 16]),
            };
            writer
                .write_all(&serde_json::to_vec(&manifest).unwrap())
                .unwrap();
            writer.finish().unwrap();
        }
        let sealed_bad_key = seal_with_password("pass", &bad_key_zip).unwrap();
        assert!(matches!(
            open_recovery_bundle("pass", &sealed_bad_key),
            Err(CryptoError::InvalidMasterKey(_))
        ));
    }
}
