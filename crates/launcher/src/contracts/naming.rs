use std::collections::HashSet;

use super::ValidationError;

pub const BINARY_NAME: &str = "neosco-launcher";
pub const ROUTE_PREFIX: &str = "/neosco-launcher/";
pub const API_BASE: &str = "/neosco-launcher/api/v1";
pub const ENV_PREFIX: &str = "NEOSCO_";

pub const RESERVED_PATHS: &[&str] = &[
    "/neosco-launcher/status",
    "/neosco-launcher/healthz",
    "/neosco-launcher/readyz",
    "/neosco-launcher/metrics",
    "/neosco-launcher/tools",
];

/// Returns `true` if `path` falls under the reserved `/neosco-launcher` namespace.
pub fn is_reserved_path(path: &str) -> bool {
    let normalized = path.split('?').next().unwrap_or(path);
    normalized == "/neosco-launcher"
        || normalized.starts_with(ROUTE_PREFIX)
        || RESERVED_PATHS.iter().any(|reserved| {
            normalized == *reserved
                || normalized
                    .strip_prefix(reserved)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
}

/// Validates an internal slug, route alias, or app name against `^[a-z0-9][a-z0-9-]{0,31}$`.
pub fn validate_name(value: &str) -> Result<(), ValidationError> {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return Err(ValidationError::new(
            "name",
            "must be between 1 and 32 characters",
        ));
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(ValidationError::new(
            "name",
            "must start with a lowercase ASCII letter or digit",
        ));
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
    {
        return Err(ValidationError::new(
            "name",
            "must contain only lowercase ASCII letters, digits, and '-'",
        ));
    }
    Ok(())
}

/// Validates a lowercase DNS hostname without scheme, port, or path.
pub fn validate_hostname(host: &str) -> Result<(), ValidationError> {
    if host.is_empty() || host.len() > 253 {
        return Err(ValidationError::new(
            "hostname",
            "must be between 1 and 253 characters",
        ));
    }
    if host.chars().any(|c| c.is_ascii_uppercase()) {
        return Err(ValidationError::new(
            "hostname",
            "must be lowercase without uppercase characters",
        ));
    }
    if host.contains("://")
        || host.contains(':')
        || host.contains('/')
        || host.contains(char::is_whitespace)
    {
        return Err(ValidationError::new(
            "hostname",
            "must not contain a scheme, port, slash, or whitespace",
        ));
    }
    if host.starts_with('.') || host.ends_with('.') {
        return Err(ValidationError::new(
            "hostname",
            "must not start or end with '.'",
        ));
    }

    let mut last_label = "";
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(ValidationError::new(
                "hostname",
                "each DNS label must be 1 to 63 characters",
            ));
        }
        let bytes = label.as_bytes();
        if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9')
            || !matches!(bytes[bytes.len() - 1], b'a'..=b'z' | b'0'..=b'9')
        {
            return Err(ValidationError::new(
                "hostname",
                "DNS labels must start and end with a lowercase letter or digit",
            ));
        }
        if !bytes
            .iter()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
        {
            return Err(ValidationError::new(
                "hostname",
                "DNS labels may contain only lowercase letters, digits, and '-'",
            ));
        }
        last_label = label;
    }

    if !last_label.bytes().any(|b| b.is_ascii_lowercase()) {
        return Err(ValidationError::new(
            "hostname",
            "top-level label must contain at least one lowercase letter",
        ));
    }

    Ok(())
}

/// Validates a list of domain hostnames, rejecting invalid or duplicate entries.
pub fn validate_domains(domains: &[String]) -> Result<(), ValidationError> {
    let mut seen = HashSet::with_capacity(domains.len());
    for domain in domains {
        validate_hostname(domain)?;
        if !seen.insert(domain.as_str()) {
            return Err(ValidationError::new(
                "domains",
                format!("duplicate domain '{domain}'"),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_match_spec() {
        assert_eq!(BINARY_NAME, "neosco-launcher");
        assert_eq!(ROUTE_PREFIX, "/neosco-launcher/");
        assert_eq!(API_BASE, "/neosco-launcher/api/v1");
        assert_eq!(ENV_PREFIX, "NEOSCO_");
        assert!(RESERVED_PATHS.contains(&"/neosco-launcher/status"));
        assert!(RESERVED_PATHS.contains(&"/neosco-launcher/healthz"));
        assert!(RESERVED_PATHS.contains(&"/neosco-launcher/readyz"));
        assert!(RESERVED_PATHS.contains(&"/neosco-launcher/metrics"));
        assert!(RESERVED_PATHS.contains(&"/neosco-launcher/tools"));
        assert!(is_reserved_path("/neosco-launcher/healthz"));
        assert!(is_reserved_path("/neosco-launcher/api/v1/environments"));
        assert!(!is_reserved_path("/production/api"));
    }

    #[test]
    fn name_validator_accepts_and_rejects_expected_values() {
        assert!(validate_name("a").is_ok());
        assert!(validate_name("site-prod").is_ok());
        assert!(validate_name("0-app-1").is_ok());
        assert!(validate_name(&"a".repeat(32)).is_ok());

        assert!(validate_name("").is_err());
        assert!(validate_name(&"a".repeat(33)).is_err());
        assert!(validate_name("-prod").is_err());
        assert!(validate_name("Prod").is_err());
        assert!(validate_name("site_prod").is_err());
        assert!(validate_name("site.prod").is_err());
    }

    #[test]
    fn hostname_validator_accepts_and_rejects_expected_values() {
        assert!(validate_hostname("prod.example.com").is_ok());
        assert!(validate_hostname("localhost").is_ok());
        assert!(validate_hostname("api-1.eu-west.example.org").is_ok());

        assert!(validate_hostname("").is_err());
        assert!(validate_hostname("Prod.example.com").is_err());
        assert!(validate_hostname("prod.example.com:8080").is_err());
        assert!(validate_hostname("https://prod.example.com").is_err());
        assert!(validate_hostname("prod.example.com/path").is_err());
        assert!(validate_hostname("-bad.example.com").is_err());
        assert!(validate_hostname("bad-.example.com").is_err());
        assert!(validate_hostname("prod..example.com").is_err());
        assert!(validate_hostname(".example.com").is_err());
        assert!(validate_hostname("example.com.").is_err());
        assert!(validate_hostname("127.0.0.1").is_err());
    }

    #[test]
    fn domains_validator_rejects_duplicates() {
        assert!(validate_domains(&["a.example.com".into(), "b.example.com".into()]).is_ok());
        assert!(validate_domains(&["a.example.com".into(), "a.example.com".into()]).is_err());
    }
}
