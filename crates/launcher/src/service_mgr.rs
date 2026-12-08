use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use thiserror::Error;

pub const SERVICE_NAME_UNIX: &str = "neosco-launcher";
pub const LAUNCHD_LABEL: &str = "dev.neosco.launcher";
pub const WINDOWS_SERVICE_NAME: &str = "NeoscoLauncher";

#[derive(Debug, Error)]
pub enum ServiceError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("service command '{cmd}' failed (exit {code:?}): {stderr}")]
    CommandFailed {
        cmd: String,
        code: Option<i32>,
        stderr: String,
    },

    #[error("invalid service configuration: {0}")]
    InvalidConfig(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceInstallPlan {
    pub binary_path: PathBuf,
    pub data_dir: PathBuf,
    pub public_addr: String,
    pub system_wide: bool,
    pub env_user: Option<String>,
}

impl ServiceInstallPlan {
    pub fn from_current_process(
        data_dir: PathBuf,
        system_wide: bool,
    ) -> Result<Self, ServiceError> {
        let binary_path = std::env::current_exe()?;
        let public_addr =
            std::env::var("NEOSCO_PUBLIC_ADDR").unwrap_or_else(|_| "0.0.0.0:8080".to_owned());
        Ok(Self {
            binary_path,
            data_dir,
            public_addr,
            system_wide,
            env_user: std::env::var("SUDO_USER")
                .ok()
                .or_else(|| std::env::var("USER").ok()),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceOperationReport {
    pub platform: &'static str,
    pub service_name: String,
    pub descriptor_path: Option<PathBuf>,
    pub installed: bool,
    pub message: String,
}

/// Renders the single systemd unit file for `neosco-launcher`.
///
/// Uses `KillMode=process` and an explicit `ExecStop=/bin/kill -TERM $MAINPID` so managed
/// application child processes stay alive across `systemctl restart` and self-updates, and
/// re-adopts them cleanly on startup. Never generates per-app units.
pub fn render_systemd_unit(plan: &ServiceInstallPlan) -> String {
    let bin = plan.binary_path.display();
    let data = plan.data_dir.display();
    let capabilities = if plan.system_wide {
        "AmbientCapabilities=CAP_NET_BIND_SERVICE\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\n"
    } else {
        ""
    };
    let user_line = if plan.system_wide {
        plan.env_user
            .as_deref()
            .filter(|u| !u.trim().is_empty())
            .map(|u| format!("User={u}\n"))
            .unwrap_or_default()
    } else {
        String::new()
    };
    let wanted_by = if plan.system_wide {
        "multi-user.target"
    } else {
        "default.target"
    };

    format!(
        "[Unit]\n\
Description=Neosco Launcher Host Service\n\
After=network-online.target\n\
Wants=network-online.target\n\
\n\
[Service]\n\
Type=simple\n\
{user_line}\
Environment=NEOSCO_DATA_DIR={data}\n\
Environment=NEOSCO_PUBLIC_ADDR={public_addr}\n\
ExecStart={bin} serve\n\
ExecStop=/bin/kill -TERM $MAINPID\n\
KillMode=process\n\
KillSignal=SIGTERM\n\
SendSIGKILL=no\n\
Restart=on-failure\n\
RestartSec=5\n\
LimitNOFILE=65536\n\
{capabilities}\
\n\
[Install]\n\
WantedBy={wanted_by}\n",
        public_addr = plan.public_addr,
    )
}

/// Renders the single launchd property list for macOS with `AbandonProcessGroup=true` so child
/// applications survive launcher restarts and upgrades.
pub fn render_launchd_plist(plan: &ServiceInstallPlan) -> String {
    let bin = xml_escape(&plan.binary_path.display().to_string());
    let data = xml_escape(&plan.data_dir.display().to_string());
    let public_addr = xml_escape(&plan.public_addr);
    let log_dir = plan.data_dir.join("logs");
    let stdout_log = xml_escape(
        &log_dir
            .join("launcher.service.stdout.log")
            .display()
            .to_string(),
    );
    let stderr_log = xml_escape(
        &log_dir
            .join("launcher.service.stderr.log")
            .display()
            .to_string(),
    );

    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{LAUNCHD_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{bin}</string>
        <string>serve</string>
    </array>
    <key>EnvironmentVariables</key>
    <dict>
        <key>NEOSCO_DATA_DIR</key>
        <string>{data}</string>
        <key>NEOSCO_PUBLIC_ADDR</key>
        <string>{public_addr}</string>
    </dict>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>AbandonProcessGroup</key>
    <true/>
    <key>StandardOutPath</key>
    <string>{stdout_log}</string>
    <key>StandardErrorPath</key>
    <string>{stderr_log}</string>
</dict>
</plist>
"#
    )
}

/// Builds `sc.exe` command argument vectors for installing and starting the single Windows host
/// service (`NeoscoLauncher`). Never registers per-app Windows services.
pub fn windows_sc_install_args(plan: &ServiceInstallPlan) -> Vec<Vec<String>> {
    let bin_path = format!(
        "\"{}\" serve --public-addr \"{}\"",
        plan.binary_path.display(),
        plan.public_addr
    );
    vec![
        vec![
            "create".to_owned(),
            WINDOWS_SERVICE_NAME.to_owned(),
            "binPath=".to_owned(),
            bin_path,
            "start=".to_owned(),
            "auto".to_owned(),
            "DisplayName=".to_owned(),
            "Neosco Launcher".to_owned(),
        ],
        vec![
            "description".to_owned(),
            WINDOWS_SERVICE_NAME.to_owned(),
            "Single host supervisor and reverse proxy for Neosco Launcher applications".to_owned(),
        ],
        vec![
            "failure".to_owned(),
            WINDOWS_SERVICE_NAME.to_owned(),
            "reset=".to_owned(),
            "86400".to_owned(),
            "actions=".to_owned(),
            "restart/5000/restart/5000/restart/10000".to_owned(),
        ],
        vec!["start".to_owned(), WINDOWS_SERVICE_NAME.to_owned()],
    ]
}

pub fn windows_sc_uninstall_args() -> Vec<Vec<String>> {
    vec![
        vec!["stop".to_owned(), WINDOWS_SERVICE_NAME.to_owned()],
        vec!["delete".to_owned(), WINDOWS_SERVICE_NAME.to_owned()],
    ]
}

fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

pub fn systemd_unit_path(system_wide: bool) -> Result<PathBuf, ServiceError> {
    if system_wide {
        Ok(PathBuf::from("/etc/systemd/system").join(format!("{SERVICE_NAME_UNIX}.service")))
    } else if let Some(base) = directories::BaseDirs::new() {
        Ok(base
            .config_dir()
            .join("systemd/user")
            .join(format!("{SERVICE_NAME_UNIX}.service")))
    } else {
        Err(ServiceError::InvalidConfig(
            "unable to determine user systemd config directory".to_owned(),
        ))
    }
}

pub fn launchd_plist_path(system_wide: bool) -> Result<PathBuf, ServiceError> {
    if system_wide {
        Ok(PathBuf::from("/Library/LaunchDaemons").join(format!("{LAUNCHD_LABEL}.plist")))
    } else if let Some(base) = directories::BaseDirs::new() {
        Ok(base
            .home_dir()
            .join("Library/LaunchAgents")
            .join(format!("{LAUNCHD_LABEL}.plist")))
    } else {
        Err(ServiceError::InvalidConfig(
            "unable to determine user LaunchAgents directory".to_owned(),
        ))
    }
}

/// Writes the systemd/launchd service descriptor to `target_path` without running external service
/// control commands (useful for packaging and deterministic tests).
pub fn write_service_descriptor(target_path: &Path, contents: &str) -> Result<(), ServiceError> {
    if let Some(parent) = target_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(target_path, contents)?;
    Ok(())
}

fn run_command_checked(bin: &str, args: &[String]) -> Result<(), ServiceError> {
    let output = Command::new(bin).args(args).output()?;
    if output.status.success() {
        Ok(())
    } else {
        Err(ServiceError::CommandFailed {
            cmd: format!("{bin} {}", args.join(" ")),
            code: output.status.code(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        })
    }
}

/// Registers the single host OS service for `neosco-launcher`.
pub fn install_host_service(data_dir: &Path) -> Result<ServiceOperationReport, ServiceError> {
    #[cfg(target_os = "linux")]
    {
        let system_wide = is_effective_root();
        let plan = ServiceInstallPlan::from_current_process(data_dir.to_path_buf(), system_wide)?;
        let unit_path = systemd_unit_path(system_wide)?;
        let unit = render_systemd_unit(&plan);
        write_service_descriptor(&unit_path, &unit)?;
        let scope_flag = if system_wide { None } else { Some("--user") };
        let run_systemctl = |sub_args: &[&str]| -> Result<(), ServiceError> {
            let mut full: Vec<String> = Vec::new();
            if let Some(f) = scope_flag {
                full.push(f.to_owned());
            }
            full.extend(sub_args.iter().map(|s| (*s).to_owned()));
            run_command_checked("systemctl", &full)
        };
        run_systemctl(&["daemon-reload"])?;
        run_systemctl(&["enable", "--now", &format!("{SERVICE_NAME_UNIX}.service")])?;
        Ok(ServiceOperationReport {
            platform: "linux-systemd",
            service_name: format!("{SERVICE_NAME_UNIX}.service"),
            descriptor_path: Some(unit_path),
            installed: true,
            message: "Installed and started systemd host service".to_owned(),
        })
    }

    #[cfg(target_os = "macos")]
    {
        let system_wide = is_effective_root();
        let plan = ServiceInstallPlan::from_current_process(data_dir.to_path_buf(), system_wide)?;
        let plist_path = launchd_plist_path(system_wide)?;
        let plist = render_launchd_plist(&plan);
        fs::create_dir_all(data_dir.join("logs"))?;
        write_service_descriptor(&plist_path, &plist)?;
        let path_str = plist_path.display().to_string();
        let _ = run_command_checked("launchctl", &["unload".to_owned(), path_str.clone()]);
        run_command_checked("launchctl", &["load".to_owned(), "-w".to_owned(), path_str])?;
        Ok(ServiceOperationReport {
            platform: "macos-launchd",
            service_name: LAUNCHD_LABEL.to_owned(),
            descriptor_path: Some(plist_path),
            installed: true,
            message: "Installed and loaded launchd host service".to_owned(),
        })
    }

    #[cfg(windows)]
    {
        let plan = ServiceInstallPlan::from_current_process(data_dir.to_path_buf(), true)?;
        for (idx, args) in windows_sc_install_args(&plan).into_iter().enumerate() {
            let res = run_command_checked("sc.exe", &args);
            if idx == 3 && res.is_err() {
                // `sc start` can return already running or require delay; surface only non-start creation errors
                return res.map(|()| ServiceOperationReport {
                    platform: "windows-service",
                    service_name: WINDOWS_SERVICE_NAME.to_owned(),
                    descriptor_path: None,
                    installed: true,
                    message: "Installed Windows host service".to_owned(),
                });
            }
            res?;
        }
        Ok(ServiceOperationReport {
            platform: "windows-service",
            service_name: WINDOWS_SERVICE_NAME.to_owned(),
            descriptor_path: None,
            installed: true,
            message: "Installed and started Windows host service".to_owned(),
        })
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = data_dir;
        Err(ServiceError::InvalidConfig(
            "service installation is unsupported on this operating system".to_owned(),
        ))
    }
}

/// Unregisters the single host OS service for `neosco-launcher`.
pub fn uninstall_host_service() -> Result<ServiceOperationReport, ServiceError> {
    #[cfg(target_os = "linux")]
    {
        let system_wide = is_effective_root();
        let unit_path = systemd_unit_path(system_wide)?;
        let scope_flag = if system_wide { None } else { Some("--user") };
        let mut disable_args: Vec<String> = Vec::new();
        if let Some(f) = scope_flag {
            disable_args.push(f.to_owned());
        }
        disable_args.extend(
            ["disable", "--now", &format!("{SERVICE_NAME_UNIX}.service")]
                .into_iter()
                .map(str::to_owned),
        );
        let _ = run_command_checked("systemctl", &disable_args);
        if unit_path.exists() {
            fs::remove_file(&unit_path)?;
        }
        let mut reload_args: Vec<String> = Vec::new();
        if let Some(f) = scope_flag {
            reload_args.push(f.to_owned());
        }
        reload_args.push("daemon-reload".to_owned());
        let _ = run_command_checked("systemctl", &reload_args);
        Ok(ServiceOperationReport {
            platform: "linux-systemd",
            service_name: format!("{SERVICE_NAME_UNIX}.service"),
            descriptor_path: Some(unit_path),
            installed: false,
            message: "Uninstalled systemd host service".to_owned(),
        })
    }

    #[cfg(target_os = "macos")]
    {
        let system_wide = is_effective_root();
        let plist_path = launchd_plist_path(system_wide)?;
        let _ = run_command_checked(
            "launchctl",
            &[
                "unload".to_owned(),
                "-w".to_owned(),
                plist_path.display().to_string(),
            ],
        );
        if plist_path.exists() {
            fs::remove_file(&plist_path)?;
        }
        Ok(ServiceOperationReport {
            platform: "macos-launchd",
            service_name: LAUNCHD_LABEL.to_owned(),
            descriptor_path: Some(plist_path),
            installed: false,
            message: "Uninstalled launchd host service".to_owned(),
        })
    }

    #[cfg(windows)]
    {
        for (idx, args) in windows_sc_uninstall_args().into_iter().enumerate() {
            let res = run_command_checked("sc.exe", &args);
            if idx == 0 {
                // `sc stop` returns error when service is already stopped; continue to `sc delete`.
                continue;
            }
            res?;
        }
        Ok(ServiceOperationReport {
            platform: "windows-service",
            service_name: WINDOWS_SERVICE_NAME.to_owned(),
            descriptor_path: None,
            installed: false,
            message: "Uninstalled Windows host service".to_owned(),
        })
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        Err(ServiceError::InvalidConfig(
            "service uninstallation is unsupported on this operating system".to_owned(),
        ))
    }
}

#[cfg(unix)]
fn is_effective_root() -> bool {
    // SAFETY: `geteuid()` has no side effects and always succeeds.
    unsafe { libc::geteuid() == 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_plan(system_wide: bool) -> ServiceInstallPlan {
        ServiceInstallPlan {
            binary_path: PathBuf::from("/usr/local/bin/neosco-launcher"),
            data_dir: PathBuf::from("/var/lib/neosco-launcher"),
            public_addr: "0.0.0.0:80".to_owned(),
            system_wide,
            env_user: Some("neosco".to_owned()),
        }
    }

    #[test]
    fn systemd_unit_keeps_children_alive_with_process_kill_mode_and_capabilities() {
        let sys_unit = render_systemd_unit(&sample_plan(true));
        assert!(sys_unit.contains("ExecStart=/usr/local/bin/neosco-launcher serve"));
        assert!(sys_unit.contains("KillMode=process"));
        assert!(sys_unit.contains("SendSIGKILL=no"));
        assert!(sys_unit.contains("AmbientCapabilities=CAP_NET_BIND_SERVICE"));
        assert!(sys_unit.contains("User=neosco"));
        assert!(sys_unit.contains("WantedBy=multi-user.target"));

        let user_unit = render_systemd_unit(&sample_plan(false));
        assert!(user_unit.contains("KillMode=process"));
        assert!(!user_unit.contains("AmbientCapabilities="));
        assert!(user_unit.contains("WantedBy=default.target"));
    }

    #[test]
    fn launchd_plist_sets_abandon_process_group_and_escaped_xml() {
        let mut plan = sample_plan(true);
        plan.data_dir = PathBuf::from("/Library/Application Support/Neosco & Co");
        let plist = render_launchd_plist(&plan);
        assert!(plist.contains("<string>dev.neosco.launcher</string>"));
        assert!(plist.contains("<key>AbandonProcessGroup</key>\n    <true/>"));
        assert!(plist.contains("<key>RunAtLoad</key>\n    <true/>"));
        assert!(plist.contains("Neosco &amp; Co"));
    }

    #[test]
    fn windows_sc_install_and_uninstall_use_single_service_only() {
        let mut plan = sample_plan(true);
        plan.binary_path = PathBuf::from(r"C:\Program Files\Neosco\neosco-launcher.exe");
        let install_cmds = windows_sc_install_args(&plan);
        assert_eq!(install_cmds.len(), 4);
        assert_eq!(install_cmds[0][0], "create");
        assert_eq!(install_cmds[0][1], "NeoscoLauncher");
        assert!(install_cmds[0][3].contains("neosco-launcher.exe"));
        assert_eq!(install_cmds[3], vec!["start", "NeoscoLauncher"]);

        let uninstall_cmds = windows_sc_uninstall_args();
        assert_eq!(uninstall_cmds[0], vec!["stop", "NeoscoLauncher"]);
        assert_eq!(uninstall_cmds[1], vec!["delete", "NeoscoLauncher"]);
    }

    #[test]
    fn write_service_descriptor_creates_parent_dirs_and_writes_unit() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("systemd/user/neosco-launcher.service");
        let unit = render_systemd_unit(&sample_plan(false));
        write_service_descriptor(&path, &unit).unwrap();
        let read_back = fs::read_to_string(&path).unwrap();
        assert_eq!(read_back, unit);
    }
}
