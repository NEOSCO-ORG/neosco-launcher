use std::env;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;

use directories::ProjectDirs;
use thiserror::Error;

pub const DEFAULT_PORT_RANGE: &str = "41000-41999";
pub const DEFAULT_PORT_BLOCK_SIZE: u16 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("invalid NEOSCO_PORT_RANGE '{value}': {reason}")]
    InvalidPortRange { value: String, reason: String },
    #[error("invalid NEOSCO_PORT_BLOCK_SIZE '{value}': {reason}")]
    InvalidBlockSize { value: String, reason: String },
    #[error("unable to determine platform application data directory; set NEOSCO_DATA_DIR")]
    MissingDataDir,
    #[error("invalid data directory '{path}': {reason}")]
    InvalidDataDir { path: String, reason: String },
}

impl PortRange {
    pub fn parse(raw: &str) -> Result<Self, ConfigError> {
        let trimmed = raw.trim();
        let (start_str, end_str) =
            trimmed
                .split_once('-')
                .ok_or_else(|| ConfigError::InvalidPortRange {
                    value: raw.to_owned(),
                    reason: "expected '<start>-<end>'".to_owned(),
                })?;

        let start: u16 = start_str
            .trim()
            .parse()
            .map_err(|_| ConfigError::InvalidPortRange {
                value: raw.to_owned(),
                reason: "invalid start port".to_owned(),
            })?;
        let end: u16 = end_str
            .trim()
            .parse()
            .map_err(|_| ConfigError::InvalidPortRange {
                value: raw.to_owned(),
                reason: "invalid end port".to_owned(),
            })?;

        if start == 0 || start > end {
            return Err(ConfigError::InvalidPortRange {
                value: raw.to_owned(),
                reason: "start must be >= 1 and <= end".to_owned(),
            });
        }

        Ok(Self { start, end })
    }

    pub fn len(self) -> u32 {
        u32::from(self.end) - u32::from(self.start) + 1
    }

    pub fn is_empty(self) -> bool {
        false
    }
}

/// Resolved launcher startup configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LauncherConfig {
    pub data_dir: PathBuf,
    pub port_range: PortRange,
    pub port_block_size: u16,
    pub admin_port_override: Option<u16>,
}

impl LauncherConfig {
    /// Loads launcher configuration from `NEOSCO_*` environment variables and platform defaults.
    pub fn from_env() -> Result<Self, ConfigError> {
        let raw_range =
            env::var("NEOSCO_PORT_RANGE").unwrap_or_else(|_| DEFAULT_PORT_RANGE.to_owned());
        let port_range = PortRange::parse(&raw_range)?;

        let port_block_size = match env::var("NEOSCO_PORT_BLOCK_SIZE") {
            Ok(raw) => {
                let parsed: u16 =
                    raw.trim()
                        .parse()
                        .map_err(|_| ConfigError::InvalidBlockSize {
                            value: raw.clone(),
                            reason: "expected positive integer".to_owned(),
                        })?;
                if parsed < 2 {
                    return Err(ConfigError::InvalidBlockSize {
                        value: raw,
                        reason: "block size must be at least 2".to_owned(),
                    });
                }
                parsed
            }
            Err(_) => DEFAULT_PORT_BLOCK_SIZE,
        };

        let data_dir = resolve_data_dir()?;

        let config = Self {
            data_dir,
            port_range,
            port_block_size,
            admin_port_override: None,
        };
        config.validate()?;
        Ok(config)
    }

    /// Validates configuration invariants without mutating disk state.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.port_block_size < 2 {
            return Err(ConfigError::InvalidBlockSize {
                value: self.port_block_size.to_string(),
                reason: "block size must be at least 2".to_owned(),
            });
        }
        if self.port_range.len() < u32::from(self.port_block_size) {
            return Err(ConfigError::InvalidPortRange {
                value: format!("{}-{}", self.port_range.start, self.port_range.end),
                reason: format!(
                    "range size {} is smaller than block size {}",
                    self.port_range.len(),
                    self.port_block_size
                ),
            });
        }
        if self.data_dir.as_os_str().is_empty() {
            return Err(ConfigError::InvalidDataDir {
                path: String::new(),
                reason: "path must not be empty".to_owned(),
            });
        }
        if self.data_dir.exists() && !self.data_dir.is_dir() {
            return Err(ConfigError::InvalidDataDir {
                path: self.data_dir.display().to_string(),
                reason: "exists and is not a directory".to_owned(),
            });
        }
        Ok(())
    }

    /// Loopback admin listener socket address (first port of block 0, default `127.0.0.1:41000`).
    pub fn admin_bind_addr(&self) -> SocketAddr {
        let port = self.admin_port_override.unwrap_or(self.port_range.start);
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
    }
}

/// Resolves the launcher data directory from `NEOSCO_DATA_DIR` or platform app-data directory.
pub fn resolve_data_dir() -> Result<PathBuf, ConfigError> {
    if let Some(raw) = env::var_os("NEOSCO_DATA_DIR") {
        let trimmed = raw.to_string_lossy().trim().to_owned();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    ProjectDirs::from("", "", "neosco-launcher")
        .map(|dirs| dirs.data_local_dir().to_path_buf())
        .ok_or(ConfigError::MissingDataDir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_range_parses_valid_and_rejects_invalid() {
        let range = PortRange::parse("41000-41999").expect("parse");
        assert_eq!(range.start, 41000);
        assert_eq!(range.end, 41999);
        assert_eq!(range.len(), 1000);

        assert!(PortRange::parse("41999-41000").is_err());
        assert!(PortRange::parse("0-41010").is_err());
        assert!(PortRange::parse("41000").is_err());
        assert!(PortRange::parse("abc-def").is_err());
    }

    #[test]
    fn launcher_config_validates_block_size_and_data_dir() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg = LauncherConfig {
            data_dir: tmp.path().to_path_buf(),
            port_range: PortRange::parse("41000-41999").unwrap(),
            port_block_size: 16,
            admin_port_override: None,
        };
        assert!(cfg.validate().is_ok());
        assert_eq!(
            cfg.admin_bind_addr(),
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 41000))
        );

        let too_small = LauncherConfig {
            data_dir: tmp.path().to_path_buf(),
            port_range: PortRange::parse("41000-41005").unwrap(),
            port_block_size: 16,
            admin_port_override: None,
        };
        assert!(too_small.validate().is_err());

        let file_path = tmp.path().join("not-a-dir");
        std::fs::write(&file_path, b"x").expect("write file");
        let bad_dir = LauncherConfig {
            data_dir: file_path,
            port_range: PortRange::parse("41000-41999").unwrap(),
            port_block_size: 16,
            admin_port_override: None,
        };
        assert!(bad_dir.validate().is_err());
    }
}
