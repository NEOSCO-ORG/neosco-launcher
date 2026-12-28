use crate::discovery::{self, Discovery};
use crate::http;
#[cfg(any(target_os = "macos", test))]
use crate::lifecycle::ServiceAction;
use crate::lifecycle::{
    tail_file, AdminRecoveryPreview, AdminRecoveryResult, ApiFailure, EnginePaths, EngineProcess,
    Host, LaunchSpec, LoginLink, ReadyInfo, StopSummary,
};
use serde::Deserialize;
use std::env;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Default)]
pub struct SystemHost {
    pub timeouts: crate::lifecycle::Timeouts,
}

impl SystemHost {
    fn probe_readyz(&self, discovery: &Discovery) -> Result<ReadyInfo, String> {
        #[derive(Deserialize)]
        struct Body {
            status: String,
            version: String,
        }
        let url = endpoint(discovery, "readyz")?;
        let response = http::request(&url, "GET", &[], None, self.timeouts.http)?;
        if response.status != 200 {
            return Err(format!(
                "launcher readiness returned status {}",
                response.status
            ));
        }
        let body: Body = serde_json::from_slice(&response.body)
            .map_err(|_| "invalid launcher readiness response".to_string())?;
        if body.status != "ready" || body.version.trim().is_empty() {
            return Err("launcher is not ready".into());
        }
        Ok(ReadyInfo {
            status: body.status,
            version: body.version,
        })
    }

    fn probe_admin_blocked(&self, discovery: &Discovery) -> Result<bool, String> {
        let url = endpoint(discovery, "api/v1/session")?;
        let response = http::request(&url, "GET", &[], None, self.timeouts.http)?;
        match response.status {
            200 => Ok(false),
            403 if serde_json::from_slice::<serde_json::Value>(&response.body)
                .ok()
                .is_some_and(|body| body["code"] == "address") =>
            {
                Ok(true)
            }
            status => Err(format!("Cannot verify console access (HTTP {status}).")),
        }
    }
}

#[derive(Debug)]
struct SystemProcess {
    child: Child,
}

impl EngineProcess for SystemProcess {
    fn pid(&self) -> Option<u32> {
        Some(self.child.id())
    }
    fn exited(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(Some(_)))
    }
    fn kill(&mut self) -> Result<(), String> {
        if self.exited() {
            return Ok(());
        }
        self.child
            .kill()
            .map_err(|err| format!("could not stop engine process: {err}"))?;
        let _ = self.child.wait();
        Ok(())
    }
}

fn endpoint(discovery: &Discovery, relative: &str) -> Result<String, String> {
    let base = url::Url::parse(&discovery.url)
        .map_err(|_| "runtime discovery URL is invalid".to_string())?;
    let mut target = base.clone();
    target.set_path(&format!(
        "/neosco-launcher/{}",
        relative.trim_start_matches('/')
    ));
    target.set_query(None);
    target.set_fragment(None);
    Ok(target.to_string())
}

fn origin(discovery: &Discovery) -> Result<String, String> {
    let base = url::Url::parse(&discovery.url)
        .map_err(|_| "runtime discovery URL is invalid".to_string())?;
    Ok(base.origin().ascii_serialization())
}

fn local_token(discovery: &Discovery) -> Result<String, String> {
    discovery
        .local_token
        .clone()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "runtime discovery is missing the local credential".to_string())
}

fn json_message(body: &[u8], fallback: &str) -> String {
    #[derive(Deserialize)]
    struct Problem {
        message: Option<String>,
    }
    match serde_json::from_slice::<Problem>(body) {
        Ok(problem) => problem.message.unwrap_or_else(|| fallback.to_string()),
        Err(_) => fallback.to_string(),
    }
}

fn api_failure(response: &http::HttpResponse) -> ApiFailure {
    #[derive(Deserialize)]
    struct Problem {
        message: Option<String>,
        code: Option<String>,
    }
    let problem = serde_json::from_slice::<Problem>(&response.body).ok();
    let code = problem.as_ref().and_then(|value| value.code.clone());
    let message = problem
        .and_then(|value| value.message)
        .unwrap_or_else(|| format!("local launcher returned status {}", response.status));
    let setup_required = response.status == 409
        && (code.as_deref() == Some("setup") || message.to_ascii_lowercase().contains("setup"));
    ApiFailure {
        status: Some(response.status),
        message,
        setup_required,
    }
}

impl Host for SystemHost {
    #[cfg(target_os = "macos")]
    fn launchd_manages(&self, paths: &EnginePaths) -> Result<bool, String> {
        let plist = "/Library/LaunchDaemons/com.neosco.launcher.plist";
        if !Path::new(plist)
            .try_exists()
            .map_err(|err| err.to_string())?
        {
            return Ok(false);
        }
        let output = run_command(
            Path::new("/usr/bin/plutil"),
            &["-extract", "ProgramArguments", "json", "-o", "-", plist],
            Duration::from_secs(5),
        )?;
        if !output.status.success() {
            return Err("Could not read the registered Mac service.".into());
        }
        if !matches_launchd_job(&output.stdout, paths)? {
            return Ok(false);
        }
        let bundled = env::current_exe().ok().and_then(|exe| {
            exe.parent()?
                .join("../Resources/neosco-launcher")
                .canonicalize()
                .ok()
        });
        if bundled.is_none() || bundled != paths.engine_binary.canonicalize().ok() {
            return Err("Open the Mac app that installed this service to manage it.".into());
        }
        Ok(true)
    }

    #[cfg(target_os = "macos")]
    fn launchd_pid(&self) -> Result<Option<u32>, String> {
        let result = run_command(
            Path::new("/bin/launchctl"),
            &["print", "system/com.neosco.launcher"],
            Duration::from_secs(4),
        )?;
        if !result.status.success() {
            return Err("The Mac service is installed but launchd could not confirm its status. Check the service registration and permissions.".into());
        }
        parse_launchd_status(&result.stdout)
    }

    #[cfg(target_os = "macos")]
    fn operate_launchd(&mut self, action: ServiceAction, pid: Option<u32>) -> Result<(), String> {
        let script = launchd_command(action, pid)?;
        let result = run_command(
            Path::new("/usr/bin/osascript"),
            &["-e", &script],
            Duration::from_secs(180),
        )?;
        if !result.status.success() {
            if String::from_utf8_lossy(&result.stderr).contains("(-128)") {
                return Err(
                    "Administrator authorization was cancelled. No service command was sent."
                        .into(),
                );
            }
            return Err("macOS could not complete the service action. Check administrator permission, service status and logs before retrying.".into());
        }
        Ok(())
    }

    fn system_service_supported(&self) -> bool {
        cfg!(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "windows"
        ))
    }

    fn expected_version(&mut self, engine: &Path) -> Result<String, String> {
        let output = run_command(engine, &["version"], Duration::from_secs(5))
            .map_err(|err| format!("{}: {err}", engine.display()))?;
        if !output.status.success() {
            let detail = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(if detail.is_empty() {
                format!(
                    "engine version command failed with status {}",
                    output.status
                )
            } else {
                format!("engine version command failed: {detail}")
            });
        }
        let text = String::from_utf8_lossy(&output.stdout);
        let identity = text
            .lines()
            .find_map(|line| line.trim().strip_prefix("neosco-launcher "))
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| "engine version output is invalid".to_string())?;
        Ok(identity.to_string())
    }

    fn read_discovery(&mut self, path: &Path) -> Result<Option<Discovery>, String> {
        discovery::read_discovery(path)
    }

    fn readyz(&mut self, discovery: &Discovery) -> Result<ReadyInfo, String> {
        self.probe_readyz(discovery)
    }

    fn admin_blocked(&mut self, discovery: &Discovery) -> Result<bool, String> {
        self.probe_admin_blocked(discovery)
    }

    fn inspect_probe(
        &mut self,
        discovery: &Discovery,
    ) -> (Result<ReadyInfo, String>, Result<bool, String>) {
        let host: &Self = self;
        thread::scope(|scope| {
            let ready = scope.spawn(|| host.probe_readyz(discovery));
            let blocked = host.probe_admin_blocked(discovery);
            let ready = ready
                .join()
                .unwrap_or_else(|_| Err("launcher readiness check panicked".into()));
            (ready, blocked)
        })
    }

    fn create_login_link(&mut self, discovery: &Discovery) -> Result<LoginLink, ApiFailure> {
        #[derive(Deserialize)]
        struct Body {
            url: String,
            expires: i64,
        }
        let fail = |message: String| ApiFailure {
            status: None,
            message,
            setup_required: false,
        };
        let url = endpoint(discovery, "api/v1/login-link").map_err(fail)?;
        let token = local_token(discovery).map_err(fail)?;
        let origin = origin(discovery).map_err(fail)?;
        let response = http::request(
            &url,
            "POST",
            &[("X-Neosco-Local-Token", token), ("Origin", origin)],
            Some("{}"),
            self.timeouts.http,
        )
        .map_err(fail)?;
        if response.status != 200 {
            return Err(api_failure(&response));
        }
        let body: Body = serde_json::from_slice(&response.body)
            .map_err(|_| fail("invalid one-time sign-in response from launcher".into()))?;
        if body.url.is_empty() {
            return Err(fail(
                "launcher returned an empty one-time sign-in URL".into(),
            ));
        }
        Ok(LoginLink {
            url: body.url,
            expires: body.expires,
        })
    }

    fn preview_admin_recovery(
        &mut self,
        discovery: &Discovery,
    ) -> Result<AdminRecoveryPreview, String> {
        let url = endpoint(discovery, "api/v1/access/allowlist/recovery")?;
        let token = local_token(discovery)?;
        let origin = origin(discovery)?;
        let response = http::request(
            &url,
            "GET",
            &[("X-Neosco-Local-Token", token), ("Origin", origin)],
            None,
            self.timeouts.http,
        )?;
        if response.status != 200 {
            return Err(json_message(
                &response.body,
                &format!(
                    "admin access recovery preview returned status {}",
                    response.status
                ),
            ));
        }
        serde_json::from_slice(&response.body)
            .map_err(|_| "invalid admin access recovery preview".to_string())
    }

    fn recover_admin_access(
        &mut self,
        discovery: &Discovery,
        reset: bool,
    ) -> Result<AdminRecoveryResult, String> {
        let url = endpoint(discovery, "api/v1/access/allowlist/recovery")?;
        let token = local_token(discovery)?;
        let origin = origin(discovery)?;
        let body = if reset {
            "{\"reset\":true}"
        } else {
            "{\"reset\":false}"
        };
        let response = http::request(
            &url,
            "POST",
            &[("X-Neosco-Local-Token", token), ("Origin", origin)],
            Some(body),
            self.timeouts.http,
        )?;
        if response.status != 200 {
            return Err(json_message(
                &response.body,
                &format!("admin access recovery returned status {}", response.status),
            ));
        }
        serde_json::from_slice(&response.body)
            .map_err(|_| "invalid admin access recovery result".to_string())
    }

    fn stop_apps(&mut self, discovery: &Discovery) -> Result<StopSummary, String> {
        #[derive(Deserialize)]
        struct Body {
            stopped: usize,
            failed: usize,
        }
        let url = endpoint(discovery, "api/v1/service/stop-all")?;
        let token = local_token(discovery)?;
        let origin = origin(discovery)?;
        let response = http::request(
            &url,
            "POST",
            &[("X-Neosco-Local-Token", token), ("Origin", origin)],
            Some("{\"confirm\":true}"),
            Duration::from_secs(3600),
        )?;
        if response.status != 200 {
            return Err(json_message(
                &response.body,
                &format!("launcher stop-all returned status {}", response.status),
            ));
        }
        let body: Body = serde_json::from_slice(&response.body)
            .map_err(|_| "invalid stop-all response".to_string())?;
        Ok(StopSummary {
            stopped: body.stopped,
            failed: body.failed,
        })
    }

    fn stop_engine(&mut self, discovery: &Discovery) -> Result<(), String> {
        let url = endpoint(discovery, "api/v1/update-shutdown")?;
        let token = local_token(discovery)?;
        let origin = origin(discovery)?;
        let response = http::request(
            &url,
            "POST",
            &[("X-Neosco-Local-Token", token), ("Origin", origin)],
            Some("{}"),
            self.timeouts.http,
        )?;
        if !matches!(response.status, 200 | 202 | 204) {
            return Err(json_message(
                &response.body,
                &format!("launcher shutdown returned status {}", response.status),
            ));
        }
        Ok(())
    }

    fn wait_unavailable(
        &mut self,
        runtime_path: &Path,
        discovery: &Discovery,
        timeout: Duration,
    ) -> Result<(), String> {
        let started = Instant::now();
        loop {
            let missing = matches!(discovery::read_discovery(runtime_path), Ok(None));
            let unreachable = self.readyz(discovery).is_err();
            if missing && unreachable {
                // Give the old engine a brief moment to finish releasing the
                // SQLite directory lock and loopback listener.
                thread::sleep(Duration::from_millis(120));
                return Ok(());
            }
            if started.elapsed() >= timeout {
                return Err("the previous engine did not become unavailable".into());
            }
            thread::sleep(Duration::from_millis(60));
        }
    }

    fn launch(&mut self, spec: &LaunchSpec) -> Result<Box<dyn EngineProcess>, String> {
        if let Some(parent) = spec.log_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|err| format!("cannot create log directory: {err}"))?;
        }
        let log = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&spec.log_path)
            .map_err(|err| format!("cannot open engine log: {err}"))?;
        let error_log = log
            .try_clone()
            .map_err(|err| format!("cannot open engine log: {err}"))?;
        let mut command = Command::new(&spec.engine);
        command
            .arg("serve")
            .arg("--data-dir")
            .arg(&spec.data_dir)
            .env("NEOSCO_DATA_DIR", &spec.data_dir)
            .env("NEOSCO_PUBLIC_PORT", &spec.preferred_public_port)
            .env("NEOSCO_DESKTOP_MANAGED", "1")
            .env_remove("NEOSCO_SERVICE_MANAGER")
            .env_remove("NEOSCO_UPDATE_OWNER")
            .stdin(Stdio::null())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(error_log));
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW);
        }
        let child = command
            .spawn()
            .map_err(|err| format!("cannot execute {}: {err}", spec.engine.display()))?;
        Ok(Box::new(SystemProcess { child }))
    }

    fn install_service(&mut self, engine: &Path, data_dir: &Path) -> Result<String, String> {
        let output = service_install_output(engine, data_dir)?;
        let mut text = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let errors = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if !errors.is_empty() {
            if !text.is_empty() {
                text.push('\n');
            }
            text.push_str(&errors);
        }
        if !output.status.success() {
            let lower = text.to_ascii_lowercase();
            if (cfg!(target_os = "macos")
                && (lower.contains("user canceled") || lower.contains("(-128)")))
                || (cfg!(windows)
                    && (lower.contains("canceled by the user")
                        || lower.contains("cancelled by the user")
                        || lower.contains("1223")))
            {
                return Err("Administrator authorization was cancelled.".into());
            }
            return Err(if text.is_empty() {
                format!("service install exited with status {}", output.status)
            } else {
                text
            });
        }
        Ok(text)
    }

    fn tail_log(&self, path: &Path, max_bytes: usize) -> String {
        tail_file(path, max_bytes)
    }
}

#[cfg(windows)]
const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

struct CommandOutput {
    status: std::process::ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

#[cfg(any(target_os = "macos", test))]
fn parse_launchd_status(output: &[u8]) -> Result<Option<u32>, String> {
    let text = String::from_utf8_lossy(output);
    // Nested entries (e.g. resource coalitions) have their own state.
    let field = |key: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(key))
            .map(str::trim)
    };
    if field("\tpath = ") != Some("/Library/LaunchDaemons/com.neosco.launcher.plist") {
        return Err(
            "launchd is using a different service registration. Check the installed app.".into(),
        );
    }
    match (field("\tstate = "), field("\tpid = ")) {
        (Some("running"), Some(pid)) => pid
            .parse::<u32>()
            .ok()
            .filter(|p| *p > 0)
            .map(Some)
            .ok_or_else(|| "Invalid Mac service process ID.".into()),
        (Some("not running" | "waiting" | "exited"), None) => Ok(None),
        _ => Err("The Mac service is changing state or its status is unknown. Check again.".into()),
    }
}

#[cfg(any(target_os = "macos", test))]
fn launchd_command(action: ServiceAction, pid: Option<u32>) -> Result<String, String> {
    // No paths, credentials or shell fragments from the webview. Re-check the
    // process after authorization, before asking the fixed job to exit.
    let verb = match (action, pid) {
        (ServiceAction::Start, None) => "start",
        (ServiceAction::Stop, Some(1..)) => "stop",
        (ServiceAction::Upgrade | ServiceAction::Restart, Some(1..)) => "restart",
        _ => return Err("The Mac service changed. Check again.".into()),
    };
    let script = include_str!("launchd_control.sh").replace("\r\n", "\n");
    let command = format!("set -- {verb} {}\n{script}", pid.unwrap_or_default());
    Ok(format!(
        "do shell script {} with administrator privileges",
        apple_script_string(&command).replace('\n', "\\n")
    ))
}

#[cfg(any(target_os = "macos", test))]
fn matches_launchd_job(json: &[u8], paths: &EnginePaths) -> Result<bool, String> {
    let args: Vec<String> =
        serde_json::from_slice(json).map_err(|_| "Invalid Mac service arguments.")?;
    let [engine, serve, flag, dir] = args.as_slice() else {
        return Ok(false);
    };
    let matches_path = |arg: &str, expected: &Path| {
        Path::new(arg) == expected
            || matches!((fs::canonicalize(arg),fs::canonicalize(expected)),(Ok(a),Ok(b)) if a==b)
    };
    if !matches_path(dir, &paths.data_dir) {
        return Ok(false);
    }
    if !matches_path(engine, &paths.engine_binary) || serve != "serve" || flag != "--data-dir" {
        return Err("This data directory belongs to a different service installation. Open the registered copy of Neosco Launcher.".into());
    }
    Ok(true)
}

#[cfg(any(windows, test))]
fn ps_quote(value: &str) -> Result<String, String> {
    if value.chars().any(|c| c == '\0' || c == '\r' || c == '\n') {
        return Err("path contains control characters".into());
    }
    Ok(format!("'{}'", value.replace('\'', "''")))
}

#[cfg(any(windows, test))]
fn windows_elevated_install_script(engine: &Path, data_dir: &Path) -> Result<String, String> {
    let engine = engine
        .to_str()
        .ok_or_else(|| "engine path is not valid UTF-8".to_string())?;
    let data_dir = data_dir
        .to_str()
        .ok_or_else(|| "data directory path is not valid UTF-8".to_string())?;
    // Escape double quotes inside Windows command-line arguments.
    let arg_data = format!("\"{}\"", data_dir.replace('"', "\\\""));
    Ok(format!(
        "$p = Start-Process -FilePath {} -ArgumentList @('service','install','--data-dir',{}) -Verb RunAs -WindowStyle Hidden -Wait -PassThru; exit $p.ExitCode",
        ps_quote(engine)?,
        ps_quote(&arg_data)?
    ))
}

fn service_install_output(engine: &Path, data_dir: &Path) -> Result<CommandOutput, String> {
    #[cfg(target_os = "macos")]
    {
        let script = macos_privileged_install_command(engine, data_dir)?;
        return run_command(
            Path::new("/usr/bin/osascript"),
            &["-e", script.as_str()],
            Duration::from_secs(180),
        );
    }
    #[cfg(windows)]
    {
        let script = windows_elevated_install_script(engine, data_dir)?;
        return run_command(
            Path::new("powershell.exe"),
            &[
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-Command",
                script.as_str(),
            ],
            Duration::from_secs(180),
        );
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let data = data_dir.to_string_lossy().to_string();
        run_command(
            engine,
            &["service", "install", "--data-dir", data.as_str()],
            Duration::from_secs(30),
        )
    }
}

#[cfg(any(target_os = "macos", test))]
fn shell_quote(value: &str) -> Result<String, String> {
    if value.chars().any(|c| c == '\0' || c == '\r' || c == '\n') {
        return Err("path contains control characters".into());
    }
    Ok(format!("'{}'", value.replace('\'', "'\\''")))
}

#[cfg(any(target_os = "macos", test))]
fn apple_script_string(value: &str) -> String {
    format!(
        "\"{}\"",
        value
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\r', "\\r")
    )
}

#[cfg(any(target_os = "macos", test))]
fn macos_privileged_install_command(engine: &Path, data_dir: &Path) -> Result<String, String> {
    let engine = engine
        .to_str()
        .ok_or_else(|| "engine path is not valid UTF-8".to_string())?;
    let data_dir = data_dir
        .to_str()
        .ok_or_else(|| "data directory path is not valid UTF-8".to_string())?;
    let command = format!(
        "{} service install --data-dir {}",
        shell_quote(engine)?,
        shell_quote(data_dir)?
    );
    Ok(format!(
        "do shell script {} with administrator privileges",
        apple_script_string(&command)
    ))
}

fn drain_pipe(mut reader: impl std::io::Read) -> Vec<u8> {
    const MAX_CAPTURE: usize = 1024 * 1024;
    let mut output = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if output.len() < MAX_CAPTURE {
                    let take = n.min(MAX_CAPTURE - output.len());
                    output.extend_from_slice(&buf[..take]);
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    output
}

fn run_command(program: &Path, args: &[&str], timeout: Duration) -> Result<CommandOutput, String> {
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = command
        .spawn()
        .map_err(|err| format!("cannot execute {}: {err}", program.display()))?;
    // Drain stdout and stderr concurrently while polling child exit so large
    // outputs cannot fill the OS pipe buffer and deadlock try_wait().
    let stdout_handle = child
        .stdout
        .take()
        .map(|pipe| thread::spawn(move || drain_pipe(pipe)));
    let stderr_handle = child
        .stderr
        .take()
        .map(|pipe| thread::spawn(move || drain_pipe(pipe)));
    let started = Instant::now();
    let mut poll = Duration::from_millis(1);
    const MAX_POLL: Duration = Duration::from_millis(25);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                let elapsed = started.elapsed();
                if elapsed >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(h) = stdout_handle {
                        let _ = h.join();
                    }
                    if let Some(h) = stderr_handle {
                        let _ = h.join();
                    }
                    return Err("command timed out".into());
                }
                let remaining = timeout.saturating_sub(elapsed);
                thread::sleep(poll.min(remaining));
                poll = (poll * 2).min(MAX_POLL);
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(h) = stdout_handle {
                    let _ = h.join();
                }
                if let Some(h) = stderr_handle {
                    let _ = h.join();
                }
                return Err(format!("cannot wait for command: {err}"));
            }
        }
    };
    let stdout = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    Ok(CommandOutput {
        status,
        stdout,
        stderr,
    })
}

pub fn default_data_dir() -> Result<PathBuf, String> {
    for variable in ["NEOSCO_DESKTOP_DATA_DIR", "NEOSCO_DATA_DIR"] {
        if let Some(value) = env::var_os(variable) {
            if !value.is_empty() {
                return Ok(PathBuf::from(value));
            }
        }
    }
    let config = dirs::config_dir()
        .ok_or_else(|| "cannot determine the user config directory".to_string())?;
    Ok(config.join("neosco-launcher").join("v1"))
}

pub fn preferred_public_port() -> String {
    for variable in ["NEOSCO_DESKTOP_PUBLIC_PORT", "NEOSCO_PUBLIC_PORT"] {
        if let Ok(value) = env::var(variable) {
            let value = value.trim();
            if !value.is_empty() {
                return value.to_string();
            }
        }
    }
    "8080".to_string()
}

pub fn resolve_engine_binary() -> Result<PathBuf, String> {
    for variable in ["NEOSCO_DESKTOP_ENGINE", "NEOSCO_ENGINE_BINARY"] {
        if let Some(value) = env::var_os(variable) {
            if !value.is_empty() {
                let path = PathBuf::from(value);
                if path.is_file() {
                    return Ok(path);
                }
                return Err(format!("{variable} does not point to an engine executable"));
            }
        }
    }
    let name = if cfg!(windows) {
        "neosco-launcher.exe"
    } else {
        "neosco-launcher"
    };
    let mut candidates = Vec::new();
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join(name));
            candidates.push(dir.join("../Resources").join(name));
            candidates.push(dir.join("../../../../bin").join(name));
            candidates.push(dir.join("../../bin").join(name));
        }
    }
    if let Ok(cwd) = env::current_dir() {
        candidates.push(cwd.join("bin").join(name));
    }
    if let Some(paths) = env::var_os("PATH") {
        for directory in env::split_paths(&paths) {
            candidates.push(directory.join(name));
        }
    }
    for candidate in candidates {
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    Err(format!(
        "bundled engine {name} was not found next to the desktop shell or on PATH"
    ))
}

pub fn ensure_paths() -> Result<EnginePaths, String> {
    let data_dir = default_data_dir()?;
    let engine = resolve_engine_binary()?;
    fs::create_dir_all(&data_dir)
        .map_err(|err| format!("cannot create launcher data directory: {err}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700));
    }
    let diagnostics = data_dir.join("logs");
    let _ = fs::create_dir_all(&diagnostics);
    let paths = EnginePaths::new(data_dir, engine, preferred_public_port());
    Ok(paths)
}

pub fn write_desktop_log(paths: &EnginePaths, message: &str) {
    let line = format!(
        "{} {message}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|value| value.as_secs())
            .unwrap_or_default()
    );
    crate::lifecycle::append_desktop_log(&paths.desktop_log, &line);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macos_admin_prompt_quotes_paths_safely() {
        let script = macos_privileged_install_command(
            Path::new("/Applications/Neosco Launcher.app/Contents/Resources/neosco-launcher"),
            Path::new("/home/alex/Library/Application Support/neosco-launcher/v1"),
        )
        .unwrap();
        assert_eq!(
            script,
            "do shell script \"'/Applications/Neosco Launcher.app/Contents/Resources/neosco-launcher' service install --data-dir '/home/alex/Library/Application Support/neosco-launcher/v1'\" with administrator privileges"
        );
        assert_eq!(
            shell_quote("/tmp/it's $bin").unwrap(),
            "'/tmp/it'\\''s $bin'"
        );
        assert_eq!(apple_script_string("a\"b\\c"), "\"a\\\"b\\\\c\"");
        assert!(
            macos_privileged_install_command(Path::new("/tmp/a\nb"), Path::new("/tmp/data"))
                .is_err()
        );
    }

    #[test]
    fn windows_elevated_install_quotes_spaces_and_rejects_control_chars() {
        let script = windows_elevated_install_script(
            Path::new(r"C:\Users\Alex\AppData\Local\Programs\Neosco Launcher\neosco-launcher.exe"),
            Path::new(r"C:\Users\Alex\AppData\Roaming\neosco-launcher\v1"),
        )
        .unwrap();
        assert!(script.contains("-Verb RunAs"));
        assert!(script.contains("-WindowStyle Hidden"));
        assert!(script.contains("Neosco Launcher"));
        assert!(windows_elevated_install_script(Path::new("a\nb"), Path::new("C:\\data")).is_err());
    }

    #[test]
    fn match_launchd_installation_before_controlling_it() {
        let paths = EnginePaths::new("/data".into(), "/App/engine".into(), "8080".into());
        assert!(
            matches_launchd_job(br#"["/App/engine","serve","--data-dir","/data"]"#, &paths)
                .unwrap()
        );
        assert!(
            !matches_launchd_job(br#"["/App/engine","serve","--data-dir","/other"]"#, &paths)
                .unwrap()
        );
        assert!(
            matches_launchd_job(br#"["/elsewhere","serve","--data-dir","/data"]"#, &paths).is_err()
        );
        assert!(matches_launchd_job(b"invalid", &paths).is_err());
    }

    #[test]
    fn launchd_status_requires_a_known_registration_and_consistent_job_state() {
        let job = |fields: &str| {
            format!("system/com.neosco.launcher = {{\n\tpath = /Library/LaunchDaemons/com.neosco.launcher.plist\n{fields}\n\t\tstate = active\n}}")
        };
        assert_eq!(
            parse_launchd_status(job("\tstate = running\n\tpid = 1234").as_bytes()).unwrap(),
            Some(1234)
        );
        assert_eq!(
            parse_launchd_status(job("\tstate = not running").as_bytes()).unwrap(),
            None
        );
        for fields in [
            "",
            "\tstate = running",
            "\tstate = running\n\tpid = 0",
            "\tstate = waiting\n\tpid = 4",
            "\tstate = spawning",
        ] {
            assert!(parse_launchd_status(job(fields).as_bytes()).is_err());
        }
        assert!(parse_launchd_status(b"\tstate = not running").is_err());
    }

    #[test]
    fn administrator_command_only_targets_the_reviewed_job_and_process() {
        assert!(launchd_command(ServiceAction::Start, Some(123)).is_err());
        assert!(launchd_command(ServiceAction::Restart, None).is_err());
        assert!(launchd_command(ServiceAction::Stop, Some(0)).is_err());
        let command = launchd_command(ServiceAction::Upgrade, Some(123)).unwrap();
        assert!(command.contains("set -- restart 123"));
        assert!(command.contains("system/com.neosco.launcher"));
        assert!(command.contains("kill SIGTERM"));
        assert!(!command.contains("kickstart -k"));
    }

    #[cfg(unix)]
    #[test]
    fn run_command_drains_large_stdout_and_stderr_without_deadlock() {
        // Emit >128 KiB on both stdout and stderr to exceed OS pipe buffers.
        let script = "i=0; line='0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'; while [ $i -lt 2500 ]; do printf '%s\\n' \"$line\"; printf '%s\\n' \"$line\" >&2; i=$((i+1)); done";
        let output = run_command(
            Path::new("/bin/sh"),
            &["-c", script],
            Duration::from_secs(10),
        )
        .expect("run_command should drain both pipes without deadlocking");
        assert!(output.status.success());
        assert!(output.stdout.len() >= 128 * 1024);
        assert!(output.stderr.len() >= 128 * 1024);
    }

    #[cfg(unix)]
    #[test]
    fn run_command_completes_fast_noop_below_legacy_poll_floor() {
        const RUNS: usize = 20;
        let mut samples = Vec::with_capacity(RUNS);
        let total_started = Instant::now();
        for _ in 0..RUNS {
            let started = Instant::now();
            let output = run_command(Path::new("/bin/sh"), &["-c", ":"], Duration::from_secs(5))
                .expect("fast no-op command should succeed");
            assert!(output.status.success());
            samples.push(started.elapsed());
        }
        let total = total_started.elapsed();
        samples.sort_unstable();
        let median = samples[RUNS / 2];
        assert!(
            median < Duration::from_millis(20),
            "expected median latency below 20ms (legacy 25ms floor), got {median:?} (total {total:?})"
        );
    }
}
