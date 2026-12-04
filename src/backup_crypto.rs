use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use anyhow::{bail, Context, Result};
use argon2::Argon2;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rand::RngCore;

const MAGIC: &[u8; 9] = b"NEOSCOBK1";
const SALT_LEN: usize = 16;
const NONCE_PREFIX_LEN: usize = 8;
const CHUNK_SIZE: usize = 1024 * 1024;
const KEY_CHECK: &[u8] = b"neosco-backup-key-check-v1";

pub fn new_salt() -> [u8; SALT_LEN] {
    let mut salt = [0u8; SALT_LEN];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    salt
}

pub fn derive_key(password: &str, salt: &[u8]) -> Result<[u8; 32]> {
    let mut key = [0u8; 32];
    Argon2::default()
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .map_err(|error| anyhow::anyhow!("derive backup key: {error}"))?;
    Ok(key)
}

pub fn key_check(password: &str, salt: &[u8]) -> Result<String> {
    let key = derive_key(password, salt)?;
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));
    let mut nonce_bytes = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, KEY_CHECK)
        .map_err(|_| anyhow::anyhow!("create backup key check"))?;
    let mut combined = nonce_bytes.to_vec();
    combined.extend_from_slice(&ciphertext);
    Ok(STANDARD.encode(combined))
}

pub fn verify_key_check(password: &str, salt: &[u8], encoded: &str) -> Result<()> {
    let key = derive_key(password, salt)?;
    let combined = STANDARD.decode(encoded)?;
    if combined.len() < 13 {
        bail!("backup key check is malformed");
    }
    let (nonce_bytes, ciphertext) = combined.split_at(12);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));
    let plaintext = cipher
        .decrypt(Nonce::from_slice(nonce_bytes), ciphertext)
        .map_err(|_| anyhow::anyhow!("wrong backup password"))?;
    if plaintext != KEY_CHECK {
        bail!("wrong backup password");
    }
    Ok(())
}

pub fn is_encrypted(path: &Path) -> Result<bool> {
    let mut file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut magic = [0u8; MAGIC.len()];
    match file.read_exact(&mut magic) {
        Ok(()) => Ok(&magic == MAGIC),
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(error) => Err(error.into()),
    }
}

pub fn encrypt_file(
    password: &str,
    salt: &[u8],
    plaintext: &Path,
    destination: &Path,
) -> Result<()> {
    let key = derive_key(password, salt)?;
    encrypt_file_with_key(&key, salt, plaintext, destination)
}

pub fn encrypt_file_with_key(
    key: &[u8; 32],
    salt: &[u8],
    plaintext: &Path,
    destination: &Path,
) -> Result<()> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let mut nonce_prefix = [0u8; NONCE_PREFIX_LEN];
    rand::rngs::OsRng.fill_bytes(&mut nonce_prefix);

    let mut input =
        File::open(plaintext).with_context(|| format!("open {}", plaintext.display()))?;
    let mut output =
        File::create(destination).with_context(|| format!("create {}", destination.display()))?;
    output.write_all(MAGIC)?;
    output.write_all(salt)?;
    output.write_all(&nonce_prefix)?;
    output.write_all(&(CHUNK_SIZE as u32).to_le_bytes())?;

    let mut buffer = vec![0u8; CHUNK_SIZE];
    let mut counter: u32 = 0;
    loop {
        let read = input.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        let mut nonce = [0u8; 12];
        nonce[..NONCE_PREFIX_LEN].copy_from_slice(&nonce_prefix);
        nonce[NONCE_PREFIX_LEN..].copy_from_slice(&counter.to_be_bytes());
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &buffer[..read],
                    aad: &counter.to_be_bytes(),
                },
            )
            .map_err(|_| anyhow::anyhow!("encrypt backup chunk"))?;
        output.write_all(&(ciphertext.len() as u32).to_le_bytes())?;
        output.write_all(&ciphertext)?;
        counter = counter
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("backup is too large"))?;
    }
    output.flush()?;
    Ok(())
}

pub fn decrypt_file(password: &str, source: &Path, destination: &Path) -> Result<()> {
    let salt = read_salt(source)?;
    let key = derive_key(password, &salt)?;
    decrypt_file_with_key(&key, source, destination)
}

fn read_salt(source: &Path) -> Result<Vec<u8>> {
    let mut input = File::open(source).with_context(|| format!("open {}", source.display()))?;
    let mut magic = [0u8; MAGIC.len()];
    input.read_exact(&mut magic)?;
    if &magic != MAGIC {
        bail!("backup is not encrypted");
    }
    let mut salt = [0u8; SALT_LEN];
    input.read_exact(&mut salt)?;
    Ok(salt.to_vec())
}

pub fn decrypt_file_with_key(key: &[u8; 32], source: &Path, destination: &Path) -> Result<()> {
    let mut input = File::open(source).with_context(|| format!("open {}", source.display()))?;
    let mut magic = [0u8; MAGIC.len()];
    input.read_exact(&mut magic)?;
    if &magic != MAGIC {
        bail!("backup is not encrypted");
    }
    let mut salt = [0u8; SALT_LEN];
    input.read_exact(&mut salt)?;
    let mut nonce_prefix = [0u8; NONCE_PREFIX_LEN];
    input.read_exact(&mut nonce_prefix)?;
    let mut chunk_size_bytes = [0u8; 4];
    input.read_exact(&mut chunk_size_bytes)?;
    let chunk_size = u32::from_le_bytes(chunk_size_bytes) as usize;
    if chunk_size == 0 || chunk_size > 16 * 1024 * 1024 {
        bail!("invalid encrypted backup chunk size");
    }

    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let mut output =
        File::create(destination).with_context(|| format!("create {}", destination.display()))?;
    let mut counter: u32 = 0;
    loop {
        let mut length_bytes = [0u8; 4];
        match input.read_exact(&mut length_bytes) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(error) => return Err(error.into()),
        }
        let length = u32::from_le_bytes(length_bytes) as usize;
        if length == 0 || length > chunk_size + 16 {
            bail!("invalid encrypted backup chunk length");
        }
        let mut ciphertext = vec![0u8; length];
        input.read_exact(&mut ciphertext)?;
        let mut nonce = [0u8; 12];
        nonce[..NONCE_PREFIX_LEN].copy_from_slice(&nonce_prefix);
        nonce[NONCE_PREFIX_LEN..].copy_from_slice(&counter.to_be_bytes());
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &ciphertext,
                    aad: &counter.to_be_bytes(),
                },
            )
            .map_err(|_| anyhow::anyhow!("wrong backup password or corrupt backup"))?;
        output.write_all(&plaintext)?;
        counter = counter
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("backup is too large"))?;
    }
    output.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypts_and_decrypts_without_exposing_plaintext() {
        let directory = tempfile::tempdir().unwrap();
        let plain = directory.path().join("backup.dump");
        let encrypted = directory.path().join("backup.dump.enc");
        let restored = directory.path().join("restored.dump");
        let data = vec![7u8; 2 * 1024 * 1024 + 17];
        std::fs::write(&plain, &data).unwrap();
        let salt = new_salt();
        encrypt_file("correct horse", &salt, &plain, &encrypted).unwrap();
        assert!(is_encrypted(&encrypted).unwrap());
        assert!(!is_encrypted(&plain).unwrap());
        let ciphertext = std::fs::read(&encrypted).unwrap();
        assert!(!ciphertext.windows(16).any(|window| window == &data[..16]));
        decrypt_file("correct horse", &encrypted, &restored).unwrap();
        assert_eq!(std::fs::read(&restored).unwrap(), data);
        assert!(decrypt_file("wrong", &encrypted, &restored).is_err());
    }

    #[test]
    fn key_check_rejects_wrong_password() {
        let salt = new_salt();
        let check = key_check("secret", &salt).unwrap();
        verify_key_check("secret", &salt, &check).unwrap();
        assert!(verify_key_check("other", &salt, &check).is_err());
    }
}
