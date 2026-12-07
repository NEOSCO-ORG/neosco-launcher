use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::Argon2;
use rand::RngCore as _;
use rand::rngs::OsRng;

use super::{CryptoError, MasterKey};

const MAGIC: &[u8; 8] = b"NEOSCOBK";
const FORMAT_VERSION: u8 = 1;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const DEFAULT_CHUNK_SIZE: u32 = 65_536;
const MAX_CHUNK_SIZE: u32 = 16 * 1024 * 1024;
const HEADER_LEN: usize = 8 + 1 + SALT_LEN + NONCE_LEN + 4;

/// Derives a 256-bit key from `password` and a 16-byte `salt` using Argon2id.
pub fn derive_key_from_password(password: &str, salt: &[u8; 16]) -> Result<MasterKey, CryptoError> {
    let mut key_bytes = [0u8; 32];
    Argon2::default()
        .hash_password_into(password.as_bytes(), salt, &mut key_bytes)
        .map_err(|err| CryptoError::KeyDerivationFailed(err.to_string()))?;
    Ok(MasterKey::from_bytes(key_bytes))
}

/// Encrypts `plaintext` with a password-derived Argon2id key and chunked AES-256-GCM.
///
/// Format:
/// `NEOSCOBK (8B) || version=1 (1B) || salt (16B) || base_nonce (12B) || chunk_size_le (4B)`
/// followed by one or more chunks:
/// `ct_len_le (4B) || ciphertext+tag (ct_len B)`.
///
/// Each chunk uses `nonce = (base_nonce[0..8] XOR chunk_index_le) || base_nonce[8..12]`
/// and authenticates `version || chunk_size_le || chunk_index_le || is_last` as AAD.
pub fn seal_with_password(password: &str, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut salt = [0u8; SALT_LEN];
    let mut base_nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut base_nonce);

    let key = derive_key_from_password(password, &salt)?;
    let cipher = Aes256Gcm::new_from_slice(key.as_bytes())
        .map_err(|_| CryptoError::EncryptionFailed("invalid derived key".to_owned()))?;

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
    out.extend_from_slice(&salt);
    out.extend_from_slice(&base_nonce);
    out.extend_from_slice(&DEFAULT_CHUNK_SIZE.to_le_bytes());

    if plaintext.is_empty() {
        write_encrypted_chunk(
            &cipher,
            &base_nonce,
            DEFAULT_CHUNK_SIZE,
            0,
            true,
            b"",
            &mut out,
        )?;
    } else {
        for (idx, chunk) in plaintext.chunks(chunk_size).enumerate() {
            let chunk_index = u64::try_from(idx)
                .map_err(|_| CryptoError::EncryptionFailed("chunk index overflow".to_owned()))?;
            let is_last = idx + 1 == total_chunks;
            write_encrypted_chunk(
                &cipher,
                &base_nonce,
                DEFAULT_CHUNK_SIZE,
                chunk_index,
                is_last,
                chunk,
                &mut out,
            )?;
        }
    }

    Ok(out)
}

/// Decrypts and authenticates a chunked password-encrypted payload from [`seal_with_password`].
pub fn open_with_password(password: &str, sealed: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if sealed.len() < HEADER_LEN {
        return Err(CryptoError::InvalidFormat(
            "encrypted stream header is truncated".to_owned(),
        ));
    }
    if &sealed[0..8] != MAGIC {
        return Err(CryptoError::InvalidFormat(
            "invalid backup magic header".to_owned(),
        ));
    }
    if sealed[8] != FORMAT_VERSION {
        return Err(CryptoError::InvalidFormat(format!(
            "unsupported backup format version {}",
            sealed[8]
        )));
    }

    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&sealed[9..9 + SALT_LEN]);
    let mut base_nonce = [0u8; NONCE_LEN];
    base_nonce.copy_from_slice(&sealed[9 + SALT_LEN..9 + SALT_LEN + NONCE_LEN]);

    let chunk_size_offset = 9 + SALT_LEN + NONCE_LEN;
    let chunk_size = u32::from_le_bytes(
        sealed[chunk_size_offset..chunk_size_offset + 4]
            .try_into()
            .map_err(|_| CryptoError::InvalidFormat("invalid chunk size header".to_owned()))?,
    );
    if chunk_size == 0 || chunk_size > MAX_CHUNK_SIZE {
        return Err(CryptoError::InvalidFormat(format!(
            "invalid chunk size {chunk_size}"
        )));
    }

    let key = derive_key_from_password(password, &salt)?;
    let cipher = Aes256Gcm::new_from_slice(key.as_bytes())
        .map_err(|_| CryptoError::InvalidMasterKey("invalid derived key".to_owned()))?;

    let mut cursor = HEADER_LEN;
    if cursor >= sealed.len() {
        return Err(CryptoError::InvalidFormat(
            "encrypted stream contains no chunks".to_owned(),
        ));
    }

    let mut plaintext = Vec::new();
    let mut chunk_index: u64 = 0;

    while cursor < sealed.len() {
        if sealed.len() - cursor < 4 {
            return Err(CryptoError::InvalidFormat(
                "truncated chunk length header".to_owned(),
            ));
        }
        let ct_len = u32::from_le_bytes(
            sealed[cursor..cursor + 4]
                .try_into()
                .map_err(|_| CryptoError::InvalidFormat("invalid chunk length".to_owned()))?,
        ) as usize;
        cursor += 4;

        let max_ct_len = chunk_size as usize + TAG_LEN;
        if ct_len < TAG_LEN || ct_len > max_ct_len {
            return Err(CryptoError::InvalidFormat(format!(
                "invalid chunk ciphertext length {ct_len}"
            )));
        }
        if sealed.len() - cursor < ct_len {
            return Err(CryptoError::InvalidFormat(
                "truncated chunk payload".to_owned(),
            ));
        }

        let ct = &sealed[cursor..cursor + ct_len];
        cursor += ct_len;
        let is_last = cursor == sealed.len();

        let nonce_bytes = derive_chunk_nonce(&base_nonce, chunk_index);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let aad = build_chunk_aad(chunk_size, chunk_index, is_last);

        let decrypted = cipher
            .decrypt(nonce, Payload { msg: ct, aad: &aad })
            .map_err(|_| CryptoError::DecryptionFailed)?;

        plaintext.extend_from_slice(&decrypted);
        chunk_index = chunk_index
            .checked_add(1)
            .ok_or_else(|| CryptoError::InvalidFormat("chunk index overflow".to_owned()))?;
    }

    Ok(plaintext)
}

fn write_encrypted_chunk(
    cipher: &Aes256Gcm,
    base_nonce: &[u8; NONCE_LEN],
    chunk_size: u32,
    chunk_index: u64,
    is_last: bool,
    plaintext_chunk: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), CryptoError> {
    let nonce_bytes = derive_chunk_nonce(base_nonce, chunk_index);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let aad = build_chunk_aad(chunk_size, chunk_index, is_last);

    let ct = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext_chunk,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed("chunk AEAD encryption failed".to_owned()))?;

    let ct_len = u32::try_from(ct.len())
        .map_err(|_| CryptoError::EncryptionFailed("chunk ciphertext overflow".to_owned()))?;
    out.extend_from_slice(&ct_len.to_le_bytes());
    out.extend_from_slice(&ct);
    Ok(())
}

fn derive_chunk_nonce(base_nonce: &[u8; NONCE_LEN], chunk_index: u64) -> [u8; NONCE_LEN] {
    let mut nonce = *base_nonce;
    let idx_bytes = chunk_index.to_le_bytes();
    for i in 0..8 {
        nonce[i] ^= idx_bytes[i];
    }
    nonce
}

fn build_chunk_aad(chunk_size: u32, chunk_index: u64, is_last: bool) -> [u8; 22] {
    let mut aad = [0u8; 22];
    aad[0..8].copy_from_slice(MAGIC);
    aad[8] = FORMAT_VERSION;
    aad[9..13].copy_from_slice(&chunk_size.to_le_bytes());
    aad[13..21].copy_from_slice(&chunk_index.to_le_bytes());
    aad[21] = u8::from(is_last);
    aad
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_chunked_round_trip_empty_small_and_multichunk() {
        let password = "correct-horse-battery-staple";

        // Empty
        let sealed_empty = seal_with_password(password, b"").expect("seal empty");
        assert_eq!(
            open_with_password(password, &sealed_empty).expect("open empty"),
            b""
        );

        // Small
        let small = b"small database snapshot payload";
        let sealed_small = seal_with_password(password, small).expect("seal small");
        assert_eq!(
            open_with_password(password, &sealed_small).expect("open small"),
            small
        );

        // Exact 64 KiB boundary and multi-chunk (> 64 KiB and > 128 KiB)
        for len in [65_536usize, 65_537, 200_000] {
            let payload: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let sealed = seal_with_password(password, &payload).expect("seal multichunk");
            let opened = open_with_password(password, &sealed).expect("open multichunk");
            assert_eq!(opened, payload);
        }
    }

    #[test]
    fn wrong_password_and_tamper_cases_fail() {
        let password = "strong-backup-passphrase";
        let payload: Vec<u8> = (0..140_000).map(|i| (i % 199) as u8).collect();
        let sealed = seal_with_password(password, &payload).expect("seal");

        // Wrong password
        assert!(matches!(
            open_with_password("wrong-passphrase", &sealed),
            Err(CryptoError::DecryptionFailed)
        ));

        // Tampered magic
        let mut bad_magic = sealed.clone();
        bad_magic[0] ^= 0x01;
        assert!(open_with_password(password, &bad_magic).is_err());

        // Tampered version
        let mut bad_ver = sealed.clone();
        bad_ver[8] = 9;
        assert!(open_with_password(password, &bad_ver).is_err());

        // Tampered chunk size in header (even within bounds, fails AAD)
        let mut bad_chunk_size = sealed.clone();
        let cs_off = 9 + SALT_LEN + NONCE_LEN;
        bad_chunk_size[cs_off..cs_off + 4].copy_from_slice(&65_535u32.to_le_bytes());
        assert!(open_with_password(password, &bad_chunk_size).is_err());

        // Tampered chunk payload byte
        let mut bad_chunk = sealed.clone();
        let mid = HEADER_LEN + 20;
        bad_chunk[mid] ^= 0x80;
        assert!(matches!(
            open_with_password(password, &bad_chunk),
            Err(CryptoError::DecryptionFailed)
        ));

        // Truncated mid-tail
        assert!(open_with_password(password, &sealed[..sealed.len() - 5]).is_err());

        // Truncated right at chunk boundary (dropping the last chunk)
        let first_ct_len =
            u32::from_le_bytes(sealed[HEADER_LEN..HEADER_LEN + 4].try_into().unwrap()) as usize;
        let boundary = HEADER_LEN + 4 + first_ct_len;
        assert!(boundary < sealed.len());
        assert!(matches!(
            open_with_password(password, &sealed[..boundary]),
            Err(CryptoError::DecryptionFailed)
        ));

        // Truncated to header only (0 chunks)
        assert!(open_with_password(password, &sealed[..HEADER_LEN]).is_err());

        // Extra trailing garbage appended
        let mut with_trailing = sealed.clone();
        with_trailing.extend_from_slice(&[0u8; 8]);
        assert!(open_with_password(password, &with_trailing).is_err());
    }
}
