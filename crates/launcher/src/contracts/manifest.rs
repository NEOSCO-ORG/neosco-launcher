use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{ValidationError, validate_relative_path};

fn default_true() -> bool {
    true
}

/// Executable specification inside `neosco-app.json` (single relative path or `os-arch` map).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ExecutableSpec {
    Single(String),
    PlatformMap(BTreeMap<String, String>),
}

impl ExecutableSpec {
    /// Resolves the relative executable path for a target `<os>-<arch>` key.
    pub fn resolve(&self, os_arch: &str) -> Option<&str> {
        match self {
            Self::Single(path) => Some(path.as_str()),
            Self::PlatformMap(map) => map.get(os_arch).map(String::as_str),
        }
    }

    pub fn validate(&self) -> Result<(), ValidationError> {
        match self {
            Self::Single(path) => validate_relative_path(path, "executable"),
            Self::PlatformMap(map) => {
                if map.is_empty() {
                    return Err(ValidationError::new(
                        "executable",
                        "platform map must not be empty",
                    ));
                }
                for (platform, path) in map {
                    if platform.trim().is_empty() {
                        return Err(ValidationError::new(
                            "executable",
                            "platform key must not be empty",
                        ));
                    }
                    validate_relative_path(path, "executable")?;
                }
                Ok(())
            }
        }
    }
}

/// Health check specification inside `neosco-app.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum HealthCheck {
    #[serde(rename_all = "camelCase")]
    Http {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_seconds: Option<u64>,
    },
    #[serde(rename_all = "camelCase")]
    Tcp {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        port: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_seconds: Option<u64>,
    },
    #[serde(rename_all = "camelCase")]
    Process {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_seconds: Option<u64>,
    },
}

impl HealthCheck {
    pub fn validate(&self) -> Result<(), ValidationError> {
        match self {
            Self::Http {
                path,
                timeout_seconds,
            } => {
                if !path.starts_with('/') {
                    return Err(ValidationError::new(
                        "health.path",
                        "HTTP health path must start with '/'",
                    ));
                }
                if *timeout_seconds == Some(0) {
                    return Err(ValidationError::new(
                        "health.timeoutSeconds",
                        "must be greater than 0",
                    ));
                }
            }
            Self::Tcp {
                port,
                timeout_seconds,
            } => {
                if *port == Some(0) {
                    return Err(ValidationError::new("health.port", "must not be 0"));
                }
                if *timeout_seconds == Some(0) {
                    return Err(ValidationError::new(
                        "health.timeoutSeconds",
                        "must be greater than 0",
                    ));
                }
            }
            Self::Process { timeout_seconds } => {
                if *timeout_seconds == Some(0) {
                    return Err(ValidationError::new(
                        "health.timeoutSeconds",
                        "must be greater than 0",
                    ));
                }
            }
        }
        Ok(())
    }
}

/// `neosco-app.json` payload for a process application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessManifest {
    pub schema_version: u32,
    pub executable: ExecutableSpec,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_directory: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health: Option<HealthCheck>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_arg: Option<String>,
    #[serde(default = "default_true")]
    pub supports_parallel_instances: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_schema_version: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_rollback_data_schema: Option<u64>,
}

/// `neosco-app.json` payload for a static application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StaticManifest {
    pub schema_version: u32,
    pub root: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_schema_version: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_rollback_data_schema: Option<u64>,
}

/// Archive root manifest `neosco-app.json` for `process` and `static` apps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum AppManifest {
    Process(ProcessManifest),
    Static(StaticManifest),
}

impl AppManifest {
    pub fn validate(&self) -> Result<(), ValidationError> {
        match self {
            Self::Process(proc_manifest) => {
                if proc_manifest.schema_version != 1 {
                    return Err(ValidationError::new("schemaVersion", "must be 1"));
                }
                proc_manifest.executable.validate()?;
                if let Some(ref wd) = proc_manifest.working_directory {
                    validate_relative_path(wd, "workingDirectory")?;
                }
                if let Some(ref health) = proc_manifest.health {
                    health.validate()?;
                }
                if let Some(ref port_env) = proc_manifest.port_env
                    && port_env.trim().is_empty()
                {
                    return Err(ValidationError::new("portEnv", "must not be empty"));
                }
                if let Some(ref port_arg) = proc_manifest.port_arg
                    && port_arg.trim().is_empty()
                {
                    return Err(ValidationError::new("portArg", "must not be empty"));
                }
                Ok(())
            }
            Self::Static(static_manifest) => {
                if static_manifest.schema_version != 1 {
                    return Err(ValidationError::new("schemaVersion", "must be 1"));
                }
                validate_relative_path(&static_manifest.root, "root")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC_PROCESS_MANIFEST: &str = r#"{
      "schemaVersion": 1,
      "kind": "process",
      "executable": {
        "linux-x86_64": "bin/app",
        "windows-x86_64": "bin/app.exe"
      },
      "args": ["--port", "{port}"],
      "workingDirectory": ".",
      "health": {
        "type": "http",
        "path": "/health",
        "timeoutSeconds": 30
      },
      "portEnv": "PORT",
      "portArg": null,
      "supportsParallelInstances": true,
      "dataSchemaVersion": 1,
      "minRollbackDataSchema": 1
    }"#;

    const SPEC_STATIC_MANIFEST: &str = r#"{
      "schemaVersion": 1,
      "kind": "static",
      "root": "dist"
    }"#;

    #[test]
    fn process_manifest_spec_example_round_trips_and_validates() {
        let manifest: AppManifest =
            serde_json::from_str(SPEC_PROCESS_MANIFEST).expect("parse process manifest");
        assert!(manifest.validate().is_ok());
        match &manifest {
            AppManifest::Process(p) => {
                assert_eq!(p.executable.resolve("linux-x86_64"), Some("bin/app"));
                assert_eq!(p.executable.resolve("windows-x86_64"), Some("bin/app.exe"));
                assert!(p.supports_parallel_instances);
            }
            AppManifest::Static(_) => panic!("expected process manifest"),
        }

        let json = serde_json::to_string(&manifest).expect("serialize");
        let reparsed: AppManifest = serde_json::from_str(&json).expect("reparse");
        assert_eq!(manifest, reparsed);
    }

    #[test]
    fn static_manifest_spec_example_round_trips_and_validates() {
        let manifest: AppManifest =
            serde_json::from_str(SPEC_STATIC_MANIFEST).expect("parse static manifest");
        assert!(manifest.validate().is_ok());
        let json = serde_json::to_string(&manifest).expect("serialize");
        let reparsed: AppManifest = serde_json::from_str(&json).expect("reparse");
        assert_eq!(manifest, reparsed);
    }

    #[test]
    fn single_string_executable_and_invalid_paths() {
        let json = r#"{
          "schemaVersion": 1,
          "kind": "process",
          "executable": "bin/server",
          "health": { "type": "tcp", "port": 8080 }
        }"#;
        let manifest: AppManifest = serde_json::from_str(json).expect("parse");
        assert!(manifest.validate().is_ok());

        let traversal = r#"{
          "schemaVersion": 1,
          "kind": "static",
          "root": "../outside"
        }"#;
        let bad: AppManifest = serde_json::from_str(traversal).expect("parse");
        assert!(bad.validate().is_err());

        let abs_exec = r#"{
          "schemaVersion": 1,
          "kind": "process",
          "executable": "/usr/bin/app"
        }"#;
        let bad_exec: AppManifest = serde_json::from_str(abs_exec).expect("parse");
        assert!(bad_exec.validate().is_err());
    }
}
