use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::http::header::{HOST, ORIGIN, REFERER};
use axum::http::{HeaderMap, Method};
use hmac::{Hmac, Mac};
use ipnet::IpNet;
use rand::RngCore as _;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sqlx::{Row, SqlitePool};
use subtle::ConstantTimeEq;

use crate::crypto::{MasterKey, hash_token, open_str, seal_str, verify_token};
use crate::state::now_utc_rfc3339;

use super::SecurityError;

type HmacSha1 = Hmac<Sha1>;

pub const TOTP_DIGITS: u32 = 6;
pub const TOTP_PERIOD_SECS: u64 = 30;
pub const TOTP_WINDOW_STEPS: u64 = 1;

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Admin 2FA enrollment status (never contains plaintext TOTP secret or recovery codes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TotpStatus {
    pub enabled: bool,
    /// True while an enrollment was started but not yet confirmed with a valid code.
    #[serde(default)]
    pub pending_enrollment: bool,
    pub remaining_recovery_codes: usize,
    pub updated_at: Option<String>,
}

/// Result of initiating TOTP enrollment (returned once to display QR / recovery codes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TotpEnrollment {
    pub secret_base32: String,
    pub otpauth_uri: String,
    pub recovery_codes: Vec<String>,
    /// Self-contained SVG QR code encoding `otpauth_uri` (no external service involved).
    pub qr_svg: String,
}

/// Renders `data` as a standalone SVG QR code.
pub fn render_qr_svg(data: &str) -> Result<String, SecurityError> {
    let code = qrcode::QrCode::with_error_correction_level(data.as_bytes(), qrcode::EcLevel::M)
        .map_err(|e| SecurityError::InvalidConfig(format!("unable to encode QR code: {e}")))?;
    Ok(code
        .render::<qrcode::render::svg::Color<'_>>()
        .min_dimensions(200, 200)
        .quiet_zone(true)
        .dark_color(qrcode::render::svg::Color("#000000"))
        .light_color(qrcode::render::svg::Color("#ffffff"))
        .build())
}

/// Checks whether `client_ip` is permitted to access admin UI/API on the public listener.
/// An empty `admin_allow_cidrs` list means no extra IP restriction is active.
pub fn check_admin_ip_allowed(admin_allow_cidrs: &[IpNet], client_ip: IpAddr) -> bool {
    if admin_allow_cidrs.is_empty() {
        return true;
    }
    admin_allow_cidrs.iter().any(|net| net.contains(&client_ip))
}

/// Validates CSRF `Origin` / `Sec-Fetch-Site` headers on cookie-authenticated mutating requests.
pub fn check_csrf(method: &Method, headers: &HeaderMap, expected_host: Option<&str>) -> bool {
    if matches!(
        *method,
        Method::GET | Method::HEAD | Method::OPTIONS | Method::TRACE
    ) {
        return true;
    }

    if let Some(sfs) = headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase())
        && sfs != "same-origin"
        && sfs != "none"
    {
        return false;
    }

    let target_host = expected_host
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            headers
                .get(HOST)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        });

    if let Some(origin_raw) = headers.get(ORIGIN).and_then(|v| v.to_str().ok()) {
        return header_url_matches_host(origin_raw, target_host);
    }

    if let Some(referer_raw) = headers.get(REFERER).and_then(|v| v.to_str().ok()) {
        return header_url_matches_host(referer_raw, target_host);
    }

    // Allow if browser explicitly asserted Sec-Fetch-Site: same-origin | none without Origin.
    headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            let low = v.trim().to_ascii_lowercase();
            low == "same-origin" || low == "none"
        })
}

fn header_url_matches_host(url_str: &str, expected_host: Option<&str>) -> bool {
    let trimmed = url_str.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
        return false;
    }
    let Ok(parsed) = url::Url::parse(trimmed) else {
        return false;
    };
    let Some(origin_host) = parsed.host_str() else {
        return false;
    };
    let Some(expected) = expected_host else {
        return false;
    };

    if let Some((exp_host, exp_port_str)) = split_host_and_port(expected) {
        if !origin_host.eq_ignore_ascii_case(exp_host) {
            return false;
        }
        if let Ok(exp_port) = exp_port_str.parse::<u16>() {
            return parsed.port_or_known_default() == Some(exp_port);
        }
        return true;
    }

    origin_host.eq_ignore_ascii_case(expected)
}

fn split_host_and_port(host_header: &str) -> Option<(&str, &str)> {
    let trimmed = host_header.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (addr, after) = rest.split_once(']')?;
        let port = after.strip_prefix(':')?;
        return Some((addr, port));
    }
    if trimmed.matches(':').count() == 1 {
        return trimmed.split_once(':');
    }
    None
}

/// Generates a 160-bit random RFC 6238 secret encoded as unpadded uppercase Base32.
pub fn generate_totp_secret() -> String {
    let mut bytes = [0u8; 20];
    OsRng.fill_bytes(&mut bytes);
    base32_encode(&bytes)
}

/// Builds an `otpauth://totp/...` provisioning URI for authenticator apps.
pub fn build_otpauth_uri(issuer: &str, account: &str, secret_base32: &str) -> String {
    let label_issuer = percent_encode_component(issuer);
    let label_account = percent_encode_component(account);
    format!(
        "otpauth://totp/{label_issuer}:{label_account}?secret={secret_base32}&issuer={label_issuer}&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_PERIOD_SECS}"
    )
}

/// Computes the 6-digit RFC 6238 TOTP code for `secret_base32` at `unix_seconds`.
pub fn totp_code_at(secret_base32: &str, unix_seconds: u64) -> Result<String, SecurityError> {
    let key = base32_decode(secret_base32)?;
    let counter = unix_seconds / TOTP_PERIOD_SECS;
    Ok(hotp_sha1(&key, counter, TOTP_DIGITS))
}

/// Verifies `code` against `secret_base32` at `unix_seconds` allowing a `±1` 30s time-step window.
pub fn verify_totp_at(
    secret_base32: &str,
    code: &str,
    unix_seconds: u64,
) -> Result<bool, SecurityError> {
    let trimmed = code.trim();
    if trimmed.len() != TOTP_DIGITS as usize || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(false);
    }

    let key = base32_decode(secret_base32)?;
    let current_step = unix_seconds / TOTP_PERIOD_SECS;
    let start_step = current_step.saturating_sub(TOTP_WINDOW_STEPS);
    let end_step = current_step.saturating_add(TOTP_WINDOW_STEPS);

    let mut matched = false;
    for step in start_step..=end_step {
        let expected = hotp_sha1(&key, step, TOTP_DIGITS);
        if bool::from(expected.as_bytes().ct_eq(trimmed.as_bytes())) {
            matched = true;
        }
    }
    Ok(matched)
}

/// Verifies `code` against current system UTC time.
pub fn verify_totp_now(secret_base32: &str, code: &str) -> Result<bool, SecurityError> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    verify_totp_at(secret_base32, code, secs)
}

/// Generates `count` single-use recovery codes formatted as `XXXX-XXXX`.
pub fn generate_recovery_codes(count: usize) -> Vec<String> {
    const CHARSET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut codes = Vec::with_capacity(count);
    for _ in 0..count {
        let mut raw = [0u8; 8];
        OsRng.fill_bytes(&mut raw);
        let mut code = String::with_capacity(9);
        for (i, b) in raw.iter().enumerate() {
            if i == 4 {
                code.push('-');
            }
            code.push(CHARSET[(*b as usize) % CHARSET.len()] as char);
        }
        codes.push(code);
    }
    codes
}

/// Hashes recovery codes using Argon2id (`crate::crypto::hash_token`).
pub fn hash_recovery_codes(codes: &[String]) -> Result<Vec<String>, SecurityError> {
    codes
        .iter()
        .map(|c| {
            let norm = normalize_recovery_code(c);
            hash_token(&norm).map_err(SecurityError::from)
        })
        .collect()
}

/// Verifies and consumes a single-use recovery code from `stored_hashes`.
pub fn verify_and_consume_recovery_code(code: &str, stored_hashes: &mut Vec<String>) -> bool {
    let norm = normalize_recovery_code(code);
    if norm.is_empty() {
        return false;
    }
    if let Some(idx) = stored_hashes.iter().position(|h| verify_token(&norm, h)) {
        stored_hashes.remove(idx);
        return true;
    }
    false
}

fn normalize_recovery_code(code: &str) -> String {
    code.trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// Enrolls TOTP 2FA in SQLite `admin_auth` (`id = 1`), encrypting the TOTP secret with `master_key`
/// and storing Argon2id hashes of single-use recovery codes.
pub async fn enroll_totp(
    pool: &SqlitePool,
    master_key: &MasterKey,
    issuer: &str,
    account: &str,
) -> Result<TotpEnrollment, SecurityError> {
    let status = get_totp_status(pool).await?;
    if status.enabled {
        return Err(SecurityError::InvalidConfig(
            "two-factor authentication is already enabled; disable it before enrolling a new authenticator".to_owned(),
        ));
    }

    let secret_base32 = generate_totp_secret();
    let recovery_codes = generate_recovery_codes(8);
    let recovery_hashes = hash_recovery_codes(&recovery_codes)?;
    let encrypted_secret = seal_str(master_key, &secret_base32)?;
    let recovery_json = serde_json::to_string(&recovery_hashes)?;
    let now = now_utc_rfc3339();
    let otpauth_uri = build_otpauth_uri(issuer, account, &secret_base32);
    let qr_svg = render_qr_svg(&otpauth_uri)?;

    // The new secret is stored as *pending*; 2FA stays disabled until a valid code confirms it.
    sqlx::query(
        "INSERT INTO admin_auth (id, totp_enabled, totp_pending_secret_encrypted, totp_pending_recovery_json, updated_at) \
         VALUES (1, 0, ?, ?, ?) \
         ON CONFLICT(id) DO UPDATE SET \
           totp_pending_secret_encrypted = excluded.totp_pending_secret_encrypted, \
           totp_pending_recovery_json = excluded.totp_pending_recovery_json, \
           updated_at = excluded.updated_at",
    )
    .bind(&encrypted_secret)
    .bind(&recovery_json)
    .bind(&now)
    .execute(pool)
    .await?;

    Ok(TotpEnrollment {
        otpauth_uri,
        secret_base32,
        recovery_codes,
        qr_svg,
    })
}

/// Confirms a pending enrollment: verifies `code` against the pending secret and, if valid,
/// promotes it to the active secret and enables 2FA. Returns `Ok(false)` for a wrong code.
pub async fn confirm_totp_enrollment(
    pool: &SqlitePool,
    master_key: &MasterKey,
    code: &str,
) -> Result<bool, SecurityError> {
    let row = sqlx::query(
        "SELECT totp_pending_secret_encrypted, totp_pending_recovery_json FROM admin_auth WHERE id = 1",
    )
    .fetch_optional(pool)
    .await?;
    let Some(row) = row else {
        return Err(SecurityError::InvalidConfig(
            "no pending 2FA enrollment; start enrollment first".to_owned(),
        ));
    };
    let pending_secret: Option<String> = row.try_get("totp_pending_secret_encrypted")?;
    let pending_recovery: Option<String> = row.try_get("totp_pending_recovery_json")?;
    let (Some(enc), Some(recovery_json)) = (pending_secret, pending_recovery) else {
        return Err(SecurityError::InvalidConfig(
            "no pending 2FA enrollment; start enrollment first".to_owned(),
        ));
    };
    let secret = open_str(master_key, &enc)?;
    if !verify_totp_now(&secret, code.trim())? {
        return Ok(false);
    }
    let now = now_utc_rfc3339();
    sqlx::query(
        "UPDATE admin_auth SET \
           totp_secret_encrypted = totp_pending_secret_encrypted, \
           recovery_codes_json = ?, \
           totp_enabled = 1, \
           totp_pending_secret_encrypted = NULL, \
           totp_pending_recovery_json = NULL, \
           updated_at = ? \
         WHERE id = 1",
    )
    .bind(&recovery_json)
    .bind(&now)
    .execute(pool)
    .await?;
    Ok(true)
}

/// Verifies either a 6-digit TOTP code or a single-use recovery code against `admin_auth`.
pub async fn verify_totp_or_recovery(
    pool: &SqlitePool,
    master_key: &MasterKey,
    code: &str,
) -> Result<bool, SecurityError> {
    let row = sqlx::query(
        "SELECT totp_secret_encrypted, totp_enabled, recovery_codes_json FROM admin_auth WHERE id = 1",
    )
    .fetch_optional(pool)
    .await?;

    let Some(row) = row else {
        return Ok(false);
    };
    let enabled: i64 = row.try_get("totp_enabled")?;
    if enabled == 0 {
        return Ok(true);
    }

    let encrypted_secret: Option<String> = row.try_get("totp_secret_encrypted")?;
    let Some(enc) = encrypted_secret else {
        return Ok(false);
    };
    let secret = open_str(master_key, &enc)?;
    if verify_totp_now(&secret, code)? {
        return Ok(true);
    }

    let recovery_raw: String = row.try_get("recovery_codes_json")?;
    let mut hashes: Vec<String> = serde_json::from_str(&recovery_raw)?;
    if verify_and_consume_recovery_code(code, &mut hashes) {
        let updated_json = serde_json::to_string(&hashes)?;
        let now = now_utc_rfc3339();
        sqlx::query("UPDATE admin_auth SET recovery_codes_json = ?, updated_at = ? WHERE id = 1")
            .bind(&updated_json)
            .bind(&now)
            .execute(pool)
            .await?;
        return Ok(true);
    }

    Ok(false)
}

/// Resets TOTP 2FA (`neosco-launcher auth reset-2fa`), clearing secret and recovery codes.
pub async fn reset_totp(pool: &SqlitePool) -> Result<(), SecurityError> {
    let now = now_utc_rfc3339();
    sqlx::query(
        "INSERT INTO admin_auth (id, totp_secret_encrypted, totp_enabled, recovery_codes_json, updated_at) \
         VALUES (1, NULL, 0, '[]', ?) \
         ON CONFLICT(id) DO UPDATE SET \
           totp_secret_encrypted = NULL, \
           totp_enabled = 0, \
           recovery_codes_json = '[]', \
           totp_pending_secret_encrypted = NULL, \
           totp_pending_recovery_json = NULL, \
           updated_at = excluded.updated_at",
    )
    .bind(&now)
    .execute(pool)
    .await?;
    Ok(())
}

/// Returns public TOTP status from `admin_auth` without exposing secret material.
pub async fn get_totp_status(pool: &SqlitePool) -> Result<TotpStatus, SecurityError> {
    let row = sqlx::query(
        "SELECT totp_enabled, recovery_codes_json, totp_pending_secret_encrypted, updated_at \
         FROM admin_auth WHERE id = 1",
    )
    .fetch_optional(pool)
    .await?;
    let Some(row) = row else {
        return Ok(TotpStatus {
            enabled: false,
            pending_enrollment: false,
            remaining_recovery_codes: 0,
            updated_at: None,
        });
    };
    let enabled: i64 = row.try_get("totp_enabled")?;
    let recovery_raw: String = row.try_get("recovery_codes_json")?;
    let hashes: Vec<String> = serde_json::from_str(&recovery_raw)?;
    let pending: Option<String> = row.try_get("totp_pending_secret_encrypted")?;
    Ok(TotpStatus {
        enabled: enabled != 0,
        pending_enrollment: pending.is_some(),
        remaining_recovery_codes: if enabled != 0 { hashes.len() } else { 0 },
        updated_at: row.try_get("updated_at")?,
    })
}

fn hotp_sha1(key: &[u8], counter: u64, digits: u32) -> String {
    let mut mac = HmacSha1::new_from_slice(key).expect("HMAC-SHA1 accepts any key length");
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();

    let offset = (digest[19] & 0x0f) as usize;
    let bin_code = ((u32::from(digest[offset]) & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);

    let modulo = 10u32.pow(digits);
    let otp = bin_code % modulo;
    format!("{otp:0width$}", width = digits as usize)
}

pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    let mut buffer: u16 = 0;
    let mut bits: u8 = 0;
    for &byte in data {
        buffer = (buffer << 8) | u16::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buffer >> bits) & 0x1f) as usize;
            out.push(BASE32_ALPHABET[idx] as char);
        }
    }
    if bits > 0 {
        let idx = ((buffer << (5 - bits)) & 0x1f) as usize;
        out.push(BASE32_ALPHABET[idx] as char);
    }
    out
}

pub fn base32_decode(encoded: &str) -> Result<Vec<u8>, SecurityError> {
    let cleaned = encoded.trim().trim_end_matches('=');
    let mut out = Vec::with_capacity((cleaned.len() * 5) / 8);
    let mut buffer: u32 = 0;
    let mut bits: u8 = 0;

    for ch in cleaned.bytes() {
        if ch.is_ascii_whitespace() {
            continue;
        }
        let val = match ch.to_ascii_uppercase() {
            b'A'..=b'Z' => ch.to_ascii_uppercase() - b'A',
            b'2'..=b'7' => (ch - b'2') + 26,
            _ => {
                return Err(SecurityError::InvalidConfig(
                    "invalid Base32 character in TOTP secret".to_owned(),
                ));
            }
        };
        buffer = (buffer << 5) | u32::from(val);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }

    Ok(out)
}

fn percent_encode_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}
