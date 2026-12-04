use std::path::PathBuf;

fn install_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("install")
}

#[test]
fn systemd_unit_keeps_children_alive_across_restarts() {
    let unit = std::fs::read_to_string(install_dir().join("sma-launcher.service")).unwrap();
    assert!(unit.contains("ExecStart=/usr/local/bin/sma-launcher"));
    assert!(unit.contains("KillMode=process"));
    assert!(unit.contains("Restart=always"));
    assert!(unit.contains("EnvironmentFile=-/etc/sma/launcher.env"));
}

#[test]
fn launchd_plist_abandons_the_backend_process_group() {
    let file =
        std::fs::File::open(install_dir().join("com.wiseneosco.sma.launcher.plist")).unwrap();
    let value: plist::Value = plist::from_reader(file).unwrap();
    let dict = value.as_dictionary().unwrap();
    assert_eq!(
        dict.get("Label").and_then(|value| value.as_string()),
        Some("com.wiseneosco.sma.launcher")
    );
    assert_eq!(
        dict.get("AbandonProcessGroup")
            .and_then(|value| value.as_boolean()),
        Some(true)
    );
    assert_eq!(
        dict.get("KeepAlive").and_then(|value| value.as_boolean()),
        Some(true)
    );
}

#[test]
fn windows_service_keeps_backend_children_alive() {
    let script = std::fs::read_to_string(install_dir().join("install-windows.ps1")).unwrap();
    assert!(script.contains("install $service"));
    assert!(script.contains("AppKillProcessTree 0"));
    assert!(script.contains("AppStopMethodSkip 7"));
    assert!(script.contains("SERVICE_AUTO_START"));
    assert!(script.contains("Start-Service") || script.contains("$NSSM start"));
}

#[test]
fn docker_image_exposes_http_and_https() {
    let dockerfile =
        std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("Dockerfile"))
            .unwrap();
    assert!(dockerfile.contains("EXPOSE 8080 8443"));
    assert!(dockerfile.contains("USER sma"));
    assert!(dockerfile.contains("VOLUME [\"/data\"]"));
}
