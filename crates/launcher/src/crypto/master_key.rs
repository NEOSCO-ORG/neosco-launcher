use std::fmt;
use std::fs;
use std::io::{ErrorKind, Write};
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use rand::RngCore as _;
use rand::rngs::OsRng;
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::CryptoError;

pub const MASTER_KEY_ENV: &str = "NEOSCO_LAUNCHER_MASTER_KEY";
pub const MASTER_KEY_FILE_NAME: &str = "master.key";

const MASTER_KEY_LEN: usize = 32;

/// 256-bit launcher master key, redacted in debug output and zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterKey([u8; MASTER_KEY_LEN]);

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey([REDACTED])")
    }
}

impl MasterKey {
    /// Constructs a [`MasterKey`] from raw 32-byte key material.
    pub fn from_bytes(bytes: [u8; MASTER_KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// Generates a fresh random 256-bit key using the OS CSPRNG.
    pub fn generate() -> Self {
        let mut bytes = [0u8; MASTER_KEY_LEN];
        OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    /// Returns a reference to the raw 32-byte key material.
    pub fn as_bytes(&self) -> &[u8; MASTER_KEY_LEN] {
        &self.0
    }

    /// Encodes the raw key bytes using standard Base64.
    pub fn to_base64(&self) -> String {
        BASE64_STANDARD.encode(self.0)
    }

    /// Decodes a Base64-encoded 256-bit master key after trimming surrounding whitespace.
    pub fn from_base64(s: &str) -> Result<Self, CryptoError> {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Err(CryptoError::InvalidMasterKey(
                "base64 master key is empty".to_owned(),
            ));
        }
        let mut decoded = BASE64_STANDARD
            .decode(trimmed)
            .map_err(|_| CryptoError::InvalidMasterKey("invalid base64 encoding".to_owned()))?;
        if decoded.len() != MASTER_KEY_LEN {
            let len = decoded.len();
            decoded.zeroize();
            return Err(CryptoError::InvalidMasterKey(format!(
                "expected {MASTER_KEY_LEN} decoded bytes, got {len}"
            )));
        }
        let mut bytes = [0u8; MASTER_KEY_LEN];
        bytes.copy_from_slice(&decoded);
        decoded.zeroize();
        Ok(Self(bytes))
    }
}

/// Returns `true` when `NEOSCO_LAUNCHER_MASTER_KEY` is present and non-empty.
pub fn env_master_key_is_set() -> bool {
    match std::env::var_os(MASTER_KEY_ENV) {
        None => false,
        Some(raw) => match raw.into_string() {
            Ok(s) => !s.trim().is_empty(),
            Err(_) => true,
        },
    }
}

fn read_env_master_key() -> Result<Option<String>, CryptoError> {
    match std::env::var_os(MASTER_KEY_ENV) {
        None => Ok(None),
        Some(raw) => {
            let s = raw.into_string().map_err(|_| {
                CryptoError::InvalidMasterKey(format!("{MASTER_KEY_ENV} is not valid UTF-8"))
            })?;
            if s.trim().is_empty() {
                Ok(None)
            } else {
                Ok(Some(s))
            }
        }
    }
}

/// Loads the master key from `NEOSCO_LAUNCHER_MASTER_KEY` if set, or from
/// `<data_dir>/master.key` (creating it atomically with mode `0o600` if absent).
pub fn load_or_create_master_key(data_dir: &Path) -> Result<MasterKey, CryptoError> {
    if let Some(env_value) = read_env_master_key()? {
        // Never fall back to disk when the environment variable is explicitly set.
        return MasterKey::from_base64(&env_value);
    }

    let key_path = data_dir.join(MASTER_KEY_FILE_NAME);
    match fs::read(&key_path) {
        Ok(mut raw) => {
            if raw.len() != MASTER_KEY_LEN {
                let len = raw.len();
                raw.zeroize();
                return Err(CryptoError::InvalidMasterKey(format!(
                    "key file '{}' has invalid length {len} (expected {MASTER_KEY_LEN})",
                    key_path.display()
                )));
            }
            let mut bytes = [0u8; MASTER_KEY_LEN];
            bytes.copy_from_slice(&raw);
            raw.zeroize();
            Ok(MasterKey::from_bytes(bytes))
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let key = MasterKey::generate();
            write_master_key_file(data_dir, &key)?;
            Ok(key)
        }
        Err(err) => Err(CryptoError::Io(err)),
    }
}

/// Writes `key` atomically to `<data_dir>/master.key` with restrictive permissions.
pub fn write_master_key_file(data_dir: &Path, key: &MasterKey) -> Result<(), CryptoError> {
    fs::create_dir_all(data_dir)?;

    let mut suffix_bytes = [0u8; 8];
    OsRng.fill_bytes(&mut suffix_bytes);
    let tmp_name = format!(
        ".{MASTER_KEY_FILE_NAME}.tmp.{:016x}",
        u64::from_le_bytes(suffix_bytes)
    );
    let tmp_path = data_dir.join(tmp_name);
    let final_path = data_dir.join(MASTER_KEY_FILE_NAME);

    let write_res = write_temp_key_file(&tmp_path, key);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, &final_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CryptoError::Io(err));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&final_path, fs::Permissions::from_mode(0o600))?;
    }

    if let Ok(dir_handle) = fs::File::open(data_dir) {
        let _ = dir_handle.sync_all();
    }

    Ok(())
}

fn write_temp_key_file(tmp_path: &Path, key: &MasterKey) -> Result<(), CryptoError> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(tmp_path)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }

    file.write_all(key.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    struct EnvVarGuard {
        prev: Option<std::ffi::OsString>,
    }

    impl EnvVarGuard {
        fn set(val: &str) -> Self {
            let prev = std::env::var_os(MASTER_KEY_ENV);
            // SAFETY: serialized across all tests touching MASTER_KEY_ENV via ENV_LOCK.
            unsafe { std::env::set_var(MASTER_KEY_ENV, val) };
            Self { prev }
        }

        fn remove() -> Self {
            let prev = std::env::var_os(MASTER_KEY_ENV);
            // SAFETY: serialized across all tests touching MASTER_KEY_ENV via ENV_LOCK.
            unsafe { std::env::remove_var(MASTER_KEY_ENV) };
            Self { prev }
        }
    }

    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            match &self.prev {
                Some(v) => unsafe { std::env::set_var(MASTER_KEY_ENV, v) },
                None => unsafe { std::env::remove_var(MASTER_KEY_ENV) },
            }
        }
    }

    #[test]
    fn debug_redacts_master_key_bytes() {
        let key = MasterKey::from_bytes([0xAB; 32]);
        let dbg = format!("{key:?}");
        assert_eq!(dbg, "MasterKey([REDACTED])");
        assert!(!dbg.contains("ab"));
        assert!(!dbg.contains("171"));
    }

    #[test]
    fn base64_round_trip_and_validation() {
        let key = MasterKey::generate();
        let encoded = key.to_base64();
        let decoded = MasterKey::from_base64(&format!("  {encoded}\n")).expect("decode");
        assert_eq!(decoded.as_bytes(), key.as_bytes());

        assert!(MasterKey::from_base64("").is_err());
        assert!(MasterKey::from_base64("not-valid-base64!").is_err());
        let short = BASE64_STANDARD.encode([1u8; 16]);
        assert!(MasterKey::from_base64(&short).is_err());
    }

    #[test]
    fn load_or_create_creates_file_with_0600_and_reloads() {
        let _lock = ENV_LOCK.lock().expect("env lock");
        let _env = EnvVarGuard::remove();
        assert!(!env_master_key_is_set());

        let tmp = tempfile::tempdir().expect("tempdir");
        let nested_dir = tmp.path().join("nested");

        let created = load_or_create_master_key(&nested_dir).expect("create key");
        let key_path = nested_dir.join(MASTER_KEY_FILE_NAME);
        assert!(key_path.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&key_path)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let reloaded = load_or_create_master_key(&nested_dir).expect("reload key");
        assert_eq!(reloaded.as_bytes(), created.as_bytes());
    }

    #[test]
    fn load_rejects_wrong_length_key_file() {
        let _lock = ENV_LOCK.lock().expect("env lock");
        let _env = EnvVarGuard::remove();

        let tmp = tempfile::tempdir().expect("tempdir");
        fs::write(tmp.path().join(MASTER_KEY_FILE_NAME), [7u8; 31]).expect("write");
        let err = load_or_create_master_key(tmp.path()).expect_err("must reject 31 bytes");
        assert!(matches!(err, CryptoError::InvalidMasterKey(_)));
    }

    #[test]
    fn env_var_takes_precedence_and_invalid_env_never_falls_back() {
        let _lock = ENV_LOCK.lock().expect("env lock");
        let tmp = tempfile::tempdir().expect("tempdir");
        let file_key = MasterKey::from_bytes([0x11; 32]);
        write_master_key_file(tmp.path(), &file_key).expect("write file key");

        let env_key = MasterKey::from_bytes([0x22; 32]);
        {
            let _env = EnvVarGuard::set(&env_key.to_base64());
            assert!(env_master_key_is_set());
            let loaded = load_or_create_master_key(tmp.path()).expect("load from env");
            assert_eq!(loaded.as_bytes(), env_key.as_bytes());
        }

        {
            let _env = EnvVarGuard::set("invalid-key-material");
            assert!(env_master_key_is_set());
            let err =
                load_or_create_master_key(tmp.path()).expect_err("invalid env must not fall back");
            assert!(matches!(err, CryptoError::InvalidMasterKey(_)));
        }

        {
            let _env = EnvVarGuard::set("   ");
            assert!(!env_master_key_is_set());
            let loaded = load_or_create_master_key(tmp.path()).expect("blank env uses file");
            assert_eq!(loaded.as_bytes(), file_key.as_bytes());
        }
    }
}
