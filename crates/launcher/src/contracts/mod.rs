pub mod api_error;
pub mod app;
pub mod environment;
pub mod maintenance;
pub mod manifest;
pub mod naming;
pub mod release_index;

use std::net::IpAddr;
use thiserror::Error;

/// Validation error returned by contract validators.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{field}: {message}")]
pub struct ValidationError {
    pub field: String,
    pub message: String,
}

impl ValidationError {
    pub fn new(field: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            message: message.into(),
        }
    }
}

/// Validates a relative path inside an artifact or working directory without allowing traversal.
pub(crate) fn validate_relative_path(path: &str, field: &str) -> Result<(), ValidationError> {
    if path.is_empty() {
        return Err(ValidationError::new(field, "must not be empty"));
    }
    if path.contains('\0') {
        return Err(ValidationError::new(field, "must not contain NUL bytes"));
    }
    if path.starts_with('/') || path.starts_with('\\') {
        return Err(ValidationError::new(field, "must be a relative path"));
    }
    // Reject Windows drive prefixes like "C:" or "C:\..."
    let bytes = path.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(ValidationError::new(
            field,
            "must not contain a drive prefix",
        ));
    }
    for segment in path.split(['/', '\\']) {
        if segment == ".." {
            return Err(ValidationError::new(
                field,
                "must not contain parent directory traversal ('..')",
            ));
        }
    }
    Ok(())
}

/// Validates an IP address or CIDR notation (e.g. `10.0.0.1` or `10.0.0.0/24` or `::1/128`).
pub(crate) fn validate_ip_or_cidr(value: &str, field: &str) -> Result<(), ValidationError> {
    if let Some((ip_part, prefix_part)) = value.split_once('/') {
        let ip: IpAddr = ip_part
            .parse()
            .map_err(|_| ValidationError::new(field, format!("invalid IP in CIDR '{value}'")))?;
        let prefix: u8 = prefix_part
            .parse()
            .map_err(|_| ValidationError::new(field, format!("invalid CIDR prefix '{value}'")))?;
        let max_prefix = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix > max_prefix {
            return Err(ValidationError::new(
                field,
                format!("CIDR prefix out of range in '{value}'"),
            ));
        }
        Ok(())
    } else {
        value
            .parse::<IpAddr>()
            .map(|_| ())
            .map_err(|_| ValidationError::new(field, format!("invalid IP address '{value}'")))
    }
}
