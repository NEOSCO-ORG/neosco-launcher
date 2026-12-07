use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;

use axum::http::HeaderMap;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::crypto::MasterKey;

type HmacSha256 = Hmac<Sha256>;

/// Replacement marker used for redacted header values.
pub const REDACTED_VALUE: &str = "[REDACTED]";

/// Headers whose values must never appear in telemetry logs, spans, or error reports.
pub const SENSITIVE_HEADERS: &[&str] = &[
    "authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-neosco-admin-token",
    "proxy-authorization",
];

const IP_HASH_DOMAIN: &[u8] = b"neosco:client-ip:v1:";
const IP_HASH_HEX_BYTES: usize = 16;

/// Deterministically hashes a client IP using HMAC-SHA256 keyed by `master_key`, returning
/// 32 lowercase hex characters (128-bit truncated MAC) so raw client IPs never enter telemetry.
pub fn hash_client_ip(master_key: &MasterKey, ip: &str) -> String {
    let trimmed = ip.trim();
    let canonical = trimmed
        .parse::<IpAddr>()
        .map(|addr| addr.to_string())
        .unwrap_or_else(|_| trimmed.to_owned());

    let mut mac =
        HmacSha256::new_from_slice(master_key.as_bytes()).expect("HMAC-SHA256 accepts 32-byte key");
    mac.update(IP_HASH_DOMAIN);
    mac.update(canonical.as_bytes());
    let digest = mac.finalize().into_bytes();
    hex::encode(&digest[..IP_HASH_HEX_BYTES])
}

/// Strips query strings and URL fragments (and scheme/authority/userinfo if a full URL is passed)
/// so query tokens or credentials never enter logs, traces, or metrics.
pub fn sanitize_url_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    if (trimmed.starts_with("http://") || trimmed.starts_with("https://"))
        && let Ok(parsed) = url::Url::parse(trimmed)
    {
        return parsed.path().to_owned();
    }

    let before_query_or_frag = trimmed.split(['?', '#']).next().unwrap_or("");
    before_query_or_frag.to_owned()
}

/// Returns `true` if `name` (case-insensitive) is a sensitive authentication or session header.
pub fn is_sensitive_header(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    SENSITIVE_HEADERS.contains(&lower.as_str())
}

/// Returns a redacted copy of `headers`, replacing values of sensitive headers with
/// [`REDACTED_VALUE`].
pub fn redact_headers<I, K, V>(headers: I) -> Vec<(String, String)>
where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<str>,
    V: AsRef<str>,
{
    headers
        .into_iter()
        .map(|(k, v)| {
            let key = k.as_ref().to_owned();
            let val = if is_sensitive_header(&key) {
                REDACTED_VALUE.to_owned()
            } else {
                v.as_ref().to_owned()
            };
            (key, val)
        })
        .collect()
}

/// Returns a deterministic map of header names to sanitized/redacted values from an HTTP
/// [`HeaderMap`].
pub fn redact_header_map(headers: &HeaderMap) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (name, value) in headers {
        let key = name.as_str().to_ascii_lowercase();
        let val = if is_sensitive_header(&key) {
            REDACTED_VALUE.to_owned()
        } else {
            value.to_str().unwrap_or("<non-utf8>").to_owned()
        };
        out.insert(key, val);
    }
    out
}

/// Returns a copy of `headers` with all sensitive headers removed entirely.
pub fn strip_sensitive_headers<I, K, V>(headers: I) -> Vec<(String, String)>
where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<str>,
    V: AsRef<str>,
{
    headers
        .into_iter()
        .filter(|(k, _)| !is_sensitive_header(k.as_ref()))
        .map(|(k, v)| (k.as_ref().to_owned(), v.as_ref().to_owned()))
        .collect()
}

/// Metadata-only database query summary for telemetry; SQL text and parameters are excluded by
/// construction.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SqlTelemetrySummary {
    pub provider: String,
    pub duration_ms: f64,
    pub row_count: usize,
}

impl fmt::Display for SqlTelemetrySummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "provider={} duration_ms={:.3} row_count={}",
            self.provider, self.duration_ms, self.row_count
        )
    }
}

/// Constructs a metadata-only SQL telemetry summary without SQL text or query parameters.
pub fn redact_sql_summary(
    provider: &str,
    duration_ms: f64,
    row_count: usize,
) -> SqlTelemetrySummary {
    SqlTelemetrySummary {
        provider: provider.trim().to_ascii_lowercase(),
        duration_ms: if duration_ms.is_finite() && duration_ms >= 0.0 {
            duration_ms
        } else {
            0.0
        },
        row_count,
    }
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    #[test]
    fn hash_client_ip_is_deterministic_and_hides_raw_ip() {
        let key_a = MasterKey::from_bytes([0x11; 32]);
        let key_b = MasterKey::from_bytes([0x22; 32]);

        let h1 = hash_client_ip(&key_a, "203.0.113.42");
        let h2 = hash_client_ip(&key_a, " 203.0.113.42 ");
        let h3 = hash_client_ip(&key_a, "203.0.113.43");
        let h_other_key = hash_client_ip(&key_b, "203.0.113.42");

        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 32);
        assert!(h1.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(h1, h3);
        assert_ne!(h1, h_other_key);
        assert!(!h1.contains("203.0.113.42"));

        // IPv6 canonicalization.
        let v6_a = hash_client_ip(&key_a, "2001:0db8:0000:0000:0000:0000:0000:0001");
        let v6_b = hash_client_ip(&key_a, "2001:db8::1");
        assert_eq!(v6_a, v6_b);
        assert!(!v6_a.contains("2001"));
    }

    #[test]
    fn sanitize_url_path_strips_query_strings_and_fragments() {
        assert_eq!(
            sanitize_url_path("/neosco-launcher/api/v1/apps?token=secret123&x=1#section"),
            "/neosco-launcher/api/v1/apps"
        );
        assert_eq!(sanitize_url_path("/login?code=abc"), "/login");
        assert_eq!(sanitize_url_path("/#frag"), "/");
        assert_eq!(
            sanitize_url_path("https://user:pass@example.com/v1/items?api_key=xyz#top"),
            "/v1/items"
        );
        assert_eq!(sanitize_url_path(""), "");
    }

    #[test]
    fn redact_headers_redacts_all_sensitive_headers_case_insensitively() {
        let input = vec![
            ("Authorization", "Bearer top-secret"),
            ("Cookie", "session=abc"),
            ("Set-Cookie", "session=def; HttpOnly"),
            ("X-API-Key", "key-123"),
            ("X-Neosco-Admin-Token", "admin-tok"),
            ("Proxy-Authorization", "Basic abc"),
            ("Content-Type", "application/json"),
            ("X-Request-Id", "req-42"),
        ];

        let redacted = redact_headers(input.clone());
        assert_eq!(
            redacted[0],
            ("Authorization".to_owned(), "[REDACTED]".to_owned())
        );
        assert_eq!(redacted[1], ("Cookie".to_owned(), "[REDACTED]".to_owned()));
        assert_eq!(
            redacted[2],
            ("Set-Cookie".to_owned(), "[REDACTED]".to_owned())
        );
        assert_eq!(
            redacted[3],
            ("X-API-Key".to_owned(), "[REDACTED]".to_owned())
        );
        assert_eq!(
            redacted[4],
            ("X-Neosco-Admin-Token".to_owned(), "[REDACTED]".to_owned())
        );
        assert_eq!(
            redacted[5],
            ("Proxy-Authorization".to_owned(), "[REDACTED]".to_owned())
        );
        assert_eq!(
            redacted[6],
            ("Content-Type".to_owned(), "application/json".to_owned())
        );
        assert_eq!(
            redacted[7],
            ("X-Request-Id".to_owned(), "req-42".to_owned())
        );

        let stripped = strip_sensitive_headers(input);
        assert_eq!(
            stripped,
            vec![
                ("Content-Type".to_owned(), "application/json".to_owned()),
                ("X-Request-Id".to_owned(), "req-42".to_owned()),
            ]
        );

        let mut map = HeaderMap::new();
        map.insert("authorization", HeaderValue::from_static("Bearer xyz"));
        map.insert("x-neosco-admin-token", HeaderValue::from_static("adm"));
        map.insert("accept", HeaderValue::from_static("application/json"));
        let map_redacted = redact_header_map(&map);
        assert_eq!(
            map_redacted.get("authorization").map(String::as_str),
            Some("[REDACTED]")
        );
        assert_eq!(
            map_redacted.get("x-neosco-admin-token").map(String::as_str),
            Some("[REDACTED]")
        );
        assert_eq!(
            map_redacted.get("accept").map(String::as_str),
            Some("application/json")
        );
    }

    #[test]
    fn redact_sql_summary_is_metadata_only() {
        let summary = redact_sql_summary("PostgreSQL", 12.3456, 42);
        assert_eq!(summary.provider, "postgresql");
        assert_eq!(summary.row_count, 42);
        let serialized = serde_json::to_string(&summary).expect("serialize");
        let rendered = summary.to_string();
        assert!(serialized.contains("postgresql"));
        assert!(serialized.contains("42"));
        assert!(!serialized.contains("SELECT"));
        assert!(rendered.contains("provider=postgresql"));
        assert!(rendered.contains("row_count=42"));
    }
}
