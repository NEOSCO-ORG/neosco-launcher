use argon2::Argon2;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use rand::rngs::OsRng;

use super::CryptoError;

/// Hashes a relay or API token using Argon2id with a random salt, returning a PHC string.
pub fn hash_token(token: &str) -> Result<String, CryptoError> {
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(token.as_bytes(), &salt)
        .map_err(|err| CryptoError::TokenHashFailed(err.to_string()))?;
    Ok(hash.to_string())
}

/// Verifies `token` against a stored Argon2id PHC string in constant time.
pub fn verify_token(token: &str, stored_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(stored_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(token.as_bytes(), &parsed)
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_and_verify_token_round_trip() {
        let token = "neosco_relay_test_token_value";
        let hash_a = hash_token(token).expect("hash a");
        let hash_b = hash_token(token).expect("hash b");

        assert!(hash_a.starts_with("$argon2id$"));
        assert_ne!(hash_a, hash_b);
        assert!(verify_token(token, &hash_a));
        assert!(verify_token(token, &hash_b));

        assert!(!verify_token("wrong-token", &hash_a));
        assert!(!verify_token("", &hash_a));
        assert!(!verify_token(token, "not-a-valid-phc-hash"));
    }
}
