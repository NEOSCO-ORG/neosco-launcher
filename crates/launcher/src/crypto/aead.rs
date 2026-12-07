use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use rand::RngCore as _;
use rand::rngs::OsRng;

use super::{CryptoError, MasterKey};

const SEAL_VERSION: u8 = 1;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const MIN_SEALED_LEN: usize = 1 + NONCE_LEN + TAG_LEN;
const SEAL_STR_PREFIX: &str = "v1:";

/// Encrypts `plaintext` with AES-256-GCM in a versioned envelope:
/// `version (1B) || random nonce (12B) || ciphertext+tag`.
pub fn seal(key: &MasterKey, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let cipher = Aes256Gcm::new_from_slice(key.as_bytes())
        .map_err(|_| CryptoError::EncryptionFailed("invalid key length".to_owned()))?;

    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: &[SEAL_VERSION],
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed("AEAD encryption failed".to_owned()))?;

    let mut out = Vec::with_capacity(1 + NONCE_LEN + ciphertext.len());
    out.push(SEAL_VERSION);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypts a versioned AES-256-GCM envelope created by [`seal`].
pub fn open(key: &MasterKey, sealed: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if sealed.len() < MIN_SEALED_LEN {
        return Err(CryptoError::InvalidFormat(
            "sealed payload is too short".to_owned(),
        ));
    }
    if sealed[0] != SEAL_VERSION {
        return Err(CryptoError::InvalidFormat(format!(
            "unsupported sealed payload version {}",
            sealed[0]
        )));
    }

    let cipher = Aes256Gcm::new_from_slice(key.as_bytes())
        .map_err(|_| CryptoError::InvalidMasterKey("invalid key length".to_owned()))?;
    let nonce = Nonce::from_slice(&sealed[1..1 + NONCE_LEN]);
    let ciphertext = &sealed[1 + NONCE_LEN..];

    cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: &[SEAL_VERSION],
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)
}

/// Encrypts a UTF-8 string and encodes it as `"v1:<base64>"`.
pub fn seal_str(key: &MasterKey, plaintext: &str) -> Result<String, CryptoError> {
    let sealed = seal(key, plaintext.as_bytes())?;
    Ok(format!(
        "{SEAL_STR_PREFIX}{}",
        BASE64_STANDARD.encode(sealed)
    ))
}

/// Decrypts a string produced by [`seal_str`].
pub fn open_str(key: &MasterKey, sealed: &str) -> Result<String, CryptoError> {
    let encoded = sealed
        .strip_prefix(SEAL_STR_PREFIX)
        .ok_or_else(|| CryptoError::InvalidFormat("missing 'v1:' prefix".to_owned()))?;
    let raw = BASE64_STANDARD
        .decode(encoded)
        .map_err(|_| CryptoError::InvalidFormat("invalid base64 payload".to_owned()))?;
    let plaintext = open(key, &raw)?;
    String::from_utf8(plaintext)
        .map_err(|_| CryptoError::InvalidFormat("decrypted payload is not valid UTF-8".to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_round_trip_and_tamper_checks() {
        let key = MasterKey::generate();
        let wrong_key = MasterKey::generate();

        for msg in [
            b"".as_slice(),
            b"secret-token-value",
            &[0u8, 1, 2, 255, 128, 64],
        ] {
            let sealed = seal(&key, msg).expect("seal");
            let opened = open(&key, &sealed).expect("open");
            assert_eq!(opened, msg);

            assert!(matches!(
                open(&wrong_key, &sealed),
                Err(CryptoError::DecryptionFailed)
            ));
        }

        let sealed = seal(&key, b"sensitive").expect("seal");

        let mut bad_version = sealed.clone();
        bad_version[0] = 2;
        assert!(matches!(
            open(&key, &bad_version),
            Err(CryptoError::InvalidFormat(_))
        ));

        let mut bad_nonce = sealed.clone();
        bad_nonce[3] ^= 0x01;
        assert!(matches!(
            open(&key, &bad_nonce),
            Err(CryptoError::DecryptionFailed)
        ));

        let mut bad_ct = sealed.clone();
        let last = bad_ct.len() - 1;
        bad_ct[last] ^= 0xFF;
        assert!(matches!(
            open(&key, &bad_ct),
            Err(CryptoError::DecryptionFailed)
        ));

        assert!(matches!(
            open(&key, &sealed[..MIN_SEALED_LEN - 1]),
            Err(CryptoError::InvalidFormat(_))
        ));
    }

    #[test]
    fn seal_str_open_str_round_trip_and_rejections() {
        let key = MasterKey::generate();
        let wrong_key = MasterKey::generate();

        let sealed = seal_str(&key, "hello-world-secret").expect("seal_str");
        assert!(sealed.starts_with("v1:"));
        assert_eq!(
            open_str(&key, &sealed).expect("open_str"),
            "hello-world-secret"
        );
        assert!(open_str(&wrong_key, &sealed).is_err());

        let without_prefix = sealed.strip_prefix("v1:").expect("prefix");
        assert!(matches!(
            open_str(&key, without_prefix),
            Err(CryptoError::InvalidFormat(_))
        ));

        assert!(matches!(
            open_str(&key, "v1:!!!not-base64!!!"),
            Err(CryptoError::InvalidFormat(_))
        ));

        let invalid_utf8_sealed = seal(&key, &[0xFF, 0xFE, 0xFD]).expect("seal");
        let encoded = format!("v1:{}", BASE64_STANDARD.encode(invalid_utf8_sealed));
        assert!(matches!(
            open_str(&key, &encoded),
            Err(CryptoError::InvalidFormat(_))
        ));
    }
}
