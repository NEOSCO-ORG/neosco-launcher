use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use url::Url;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Discovery {
    pub url: String,
    #[serde(default)]
    pub setup_code: Option<String>,
    #[serde(default)]
    pub local_token: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub service_manager: Option<String>,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub public_address: Option<String>,
}

pub fn validate_discovery(d: &Discovery) -> Result<(), String> {
    let base = Url::parse(&d.url).map_err(|_| "runtime discovery URL is invalid".to_string())?;
    if base.scheme() != "http"
        || base.host_str() != Some("127.0.0.1")
        || !base.username().is_empty()
        || base.password().is_some()
        || base.query().is_some()
        || base.fragment().is_some()
        || base.path() != "/neosco-launcher/"
    {
        return Err("runtime discovery must point at the loopback launcher admin listener".into());
    }
    if d.local_token.as_deref().map(str::is_empty).unwrap_or(true) {
        return Err("runtime discovery is missing the local credential".into());
    }
    if let Some(value) = &d.setup_code {
        if value.is_empty() || value.chars().any(|c| c.is_control()) {
            return Err("runtime discovery setup code is invalid".into());
        }
    }
    if let Some(manager) = &d.service_manager {
        if !manager.is_empty() && !matches!(manager.as_str(), "systemd" | "launchd" | "windows") {
            return Err("runtime discovery has an unsupported service manager".into());
        }
    }
    if let Some(owner) = &d.owner {
        if !owner.is_empty() && !matches!(owner.as_str(), "desktop" | "package") {
            return Err("runtime discovery has an unsupported engine owner".into());
        }
    }
    if let Some(pid) = d.pid {
        if pid == 0 {
            return Err("runtime discovery PID is invalid".into());
        }
    }
    if let Some(address) = &d.public_address {
        if !address.is_empty() && !valid_loopback_address(address) {
            return Err("runtime discovery public address is invalid".into());
        }
    }
    Ok(())
}

fn valid_loopback_address(address: &str) -> bool {
    let Some((host, port)) = address.rsplit_once(':') else {
        return false;
    };
    if host != "127.0.0.1" && host != "[::1]" {
        return false;
    }
    port.parse::<u16>().map(|port| port > 0).unwrap_or(false)
}

pub fn discovery_missing(path: &Path) -> bool {
    matches!(
        fs::symlink_metadata(path),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound
    )
}

pub fn read_discovery(path: &Path) -> Result<Option<Discovery>, String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("cannot inspect runtime discovery: {err}")),
    };
    if !meta.file_type().is_file() {
        return Err("runtime discovery must be a regular file".into());
    }
    if meta.len() > 64 * 1024 {
        return Err("runtime discovery is too large".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err("runtime discovery must be owner-only (0600)".into());
        }
    }
    let data =
        fs::read_to_string(path).map_err(|err| format!("cannot read runtime discovery: {err}"))?;
    let discovery: Discovery = serde_json::from_str(&data)
        .map_err(|_| "runtime discovery contains invalid JSON".to_string())?;
    validate_discovery(&discovery)?;
    Ok(Some(discovery))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn valid() -> Discovery {
        Discovery {
            url: "http://127.0.0.1:20001/neosco-launcher/".into(),
            setup_code: Some("SETUP".into()),
            local_token: Some("local-secret".into()),
            version: Some("0.5.0+abc".into()),
            service_manager: None,
            owner: Some("desktop".into()),
            pid: Some(1234),
            public_address: Some("127.0.0.1:8080".into()),
        }
    }

    #[test]
    fn validates_discovery_fields() {
        assert!(validate_discovery(&valid()).is_ok());
        let mut bad = valid();
        bad.url = "https://127.0.0.1:20001/neosco-launcher/".into();
        assert!(validate_discovery(&bad).is_err());
        let mut bad = valid();
        bad.url = "http://example.test/neosco-launcher/".into();
        assert!(validate_discovery(&bad).is_err());
        let mut bad = valid();
        bad.local_token = None;
        assert!(validate_discovery(&bad).is_err());
        let mut bad = valid();
        bad.pid = Some(0);
        assert!(validate_discovery(&bad).is_err());
        let mut bad = valid();
        bad.public_address = Some("0.0.0.0:8080".into());
        assert!(validate_discovery(&bad).is_err());
        let mut bad = valid();
        bad.service_manager = Some("upstart".into());
        assert!(validate_discovery(&bad).is_err());
    }

    #[test]
    fn reads_only_owner_only_runtime_files() {
        let dir =
            std::env::temp_dir().join(format!("neosco-discovery-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("runtime.json");
        fs::write(&path, serde_json::to_vec(&valid()).unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let read = read_discovery(&path).unwrap().unwrap();
        assert_eq!(read.url, valid().url);
        assert_eq!(read.public_address.as_deref(), Some("127.0.0.1:8080"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(read_discovery(&path).is_err());
        }
        let mut file = fs::File::create(&path).unwrap();
        file.write_all(b"not json").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(read_discovery(&path).is_err());
        assert!(!discovery_missing(&path));
        fs::remove_file(&path).unwrap();
        assert!(discovery_missing(&path));
        assert!(read_discovery(&path).unwrap().is_none());
        let _ = fs::remove_dir_all(&dir);
    }
}
