use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{bail, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use clap::{Parser, Subcommand};
use rand::RngCore;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

use neosco_launcher::release::ReleaseClient;
use neosco_launcher::store::Store;
use neosco_launcher::supervisor::Supervisor;

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum AuthMode {
    None,
    Password,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Inspect or change environment port blocks.
    Port {
        #[command(subcommand)]
        action: PortAction,
    },
    /// Check the listener, state, directories, ports, and release settings.
    Doctor,
}

#[derive(Debug, Subcommand)]
enum PortAction {
    /// List blocks, active ports, and conflicts.
    List,
    /// Check one block (defaults to the start of the range).
    Check {
        #[arg(long)]
        base: Option<u16>,
    },
    /// Assign a block to an environment. The environment must be stopped.
    Set {
        #[arg(long)]
        slug: String,
        #[arg(long)]
        base: u16,
    },
    /// Release an environment's block; it is allocated again on next start.
    Free {
        #[arg(long)]
        slug: String,
    },
}

#[derive(Debug, Parser)]
#[command(name = "neosco-launcher", version, about = "Neosco Launcher")]
struct Args {
    #[command(subcommand)]
    command: Option<Command>,
    #[arg(
        long,
        env = "NEOSCO_LAUNCHER_LISTEN",
        default_value = "127.0.0.1:8080",
        global = true
    )]
    listen: String,
    #[arg(
        long,
        env = "NEOSCO_LAUNCHER_STATE",
        default_value = "./data/launcher.db",
        global = true
    )]
    state: PathBuf,
    #[arg(
        long,
        env = "NEOSCO_LAUNCHER_ARTIFACTS",
        default_value = "./data/artifacts",
        global = true
    )]
    artifacts: PathBuf,
    #[arg(
        long,
        env = "NEOSCO_LAUNCHER_LOGS",
        default_value = "./data/logs",
        global = true
    )]
    logs: PathBuf,
    #[arg(
        long,
        env = "NEOSCO_PROXY_KEY",
        default_value = "development-proxy-key",
        global = true
    )]
    proxy_key: String,
    #[arg(
        long,
        env = "NEOSCO_PUBLIC_SCHEME",
        default_value = "http",
        global = true
    )]
    public_scheme: String,
    #[arg(long, env = "NEOSCO_RELEASE_URL")]
    release_url: Option<String>,
    #[arg(long, env = "NEOSCO_RELEASE_REPO")]
    release_repo: Option<String>,
    #[arg(long, env = "NEOSCO_RELEASE_TOKEN")]
    release_token: Option<String>,
    #[arg(long, env = "NEOSCO_LAUNCHER_DRAIN_SECONDS", default_value = "2")]
    drain_seconds: u64,
    #[arg(long, env = "NEOSCO_LAUNCHER_CHECK_UPDATE", default_value_t = false)]
    check_launcher_update: bool,
    #[arg(long, env = "NEOSCO_LAUNCHER_UPDATE", default_value_t = false)]
    update_launcher: bool,
    #[arg(long, env = "NEOSCO_LAUNCHER_ROLLBACK", default_value_t = false)]
    rollback_launcher: bool,
    #[arg(
        long,
        env = "NEOSCO_LAUNCHER_UPDATE_REPO",
        default_value = "NEOSCO-ORG/neosco-launcher"
    )]
    update_repo: String,
    #[arg(
        long,
        env = "NEOSCO_LAUNCHER_UPDATE_CHANNEL",
        default_value = "stable",
        value_parser = ["stable", "preview"]
    )]
    update_channel: String,
    #[arg(long, env = "NEOSCO_TLS_CERT")]
    tls_cert: Option<PathBuf>,
    #[arg(long, env = "NEOSCO_TLS_KEY")]
    tls_key: Option<PathBuf>,
    #[arg(long, env = "NEOSCO_LAUNCHER_ADMIN_TOKEN")]
    admin_token: Option<String>,
    #[arg(long, env = "NEOSCO_LAUNCHER_ADDRESS_FILE")]
    address_file: Option<PathBuf>,
    /// `password` enables the first-run setup and sign-in screen; `none` keeps
    /// the control API open (use only on loopback).
    #[arg(long, env = "NEOSCO_LAUNCHER_AUTH", default_value = "none")]
    auth: AuthMode,
    #[arg(long, env = "NEOSCO_TRUSTED_PROXIES", default_value = "")]
    trusted_proxies: String,
    #[arg(
        long,
        env = "NEOSCO_PORT_RANGE",
        default_value = "41000-41999",
        global = true
    )]
    port_range: String,
    #[arg(
        long,
        env = "NEOSCO_PORT_BLOCK_SIZE",
        default_value_t = 8,
        global = true
    )]
    port_block_size: u16,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();
    if let Some(command) = &args.command {
        match command {
            Command::Port { action } => run_port_action(&args, action)?,
            Command::Doctor => run_doctor(&args)?,
        }
        return Ok(());
    }
    if let Some(token) = &args.admin_token {
        if token.is_empty()
            || !token
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || "-._~".contains(character))
        {
            return Err(anyhow::anyhow!(
                "NEOSCO_LAUNCHER_ADMIN_TOKEN may contain only letters, digits, -, ., _, ~"
            ));
        }
    }

    if args.check_launcher_update {
        let info = neosco_launcher::launcher_update::check(&args.update_repo, &args.update_channel)
            .await?;
        println!("{}", serde_json::to_string_pretty(&info)?);
        return Ok(());
    }
    if args.update_launcher {
        println!(
            "updating the launcher from GitHub release repository {}",
            args.update_repo
        );
        let outcome =
            neosco_launcher::launcher_update::run(&args.update_repo, &args.update_channel).await?;
        if let Ok(store) = neosco_launcher::store::Store::open(&args.state) {
            let mut event = neosco_launcher::store::AuditEvent::new(
                "cli",
                "security",
                "info",
                "launcher.updated",
                format!(
                    "launcher updated to {} on channel {}",
                    outcome.version, args.update_channel
                ),
            );
            event.details = Some(serde_json::json!({
                "version": outcome.version,
                "channel": args.update_channel,
                "asset": outcome.asset,
                "sha256": outcome.sha256,
            }));
            let _ = store.append_event(&event);
        }
        println!(
            "launcher updated to {}; restart the service to load it",
            outcome.version
        );
        return Ok(());
    }

    let store = Arc::new(Store::open(&args.state)?);
    let master_key = load_master_key(&args.state.with_file_name("master.key"))?;
    let port_range =
        neosco_launcher::ports::PortRange::parse(&args.port_range, args.port_block_size)?;
    let cookie_secure = args.public_scheme == "https";
    let release = release_client(&args)?;
    let mut supervisor = Supervisor::new(
        store,
        args.artifacts,
        args.logs,
        args.proxy_key,
        args.public_scheme,
    )?
    .with_secret_key(master_key)
    .with_port_range(port_range);
    let has_env_release = release.is_some();
    if let Some(client) = release {
        supervisor = supervisor.with_release(client, args.drain_seconds);
    }
    // Saved UI settings fill in when the environment does not provide a full
    // client. Individual environment variables still override them.
    if !has_env_release {
        if let Err(error) = supervisor.load_stored_release() {
            warn!(%error, "could not load saved release settings");
        }
    }
    if args.release_url.is_some() {
        supervisor.set_release_url(args.release_url.clone());
    }
    supervisor.listen = args.listen.clone();
    let supervisor = Arc::new(supervisor);

    let previous_run = supervisor.store.begin_runtime(std::process::id())?;
    if let Some(previous) = previous_run {
        if !previous.clean_shutdown {
            let mut event = neosco_launcher::store::AuditEvent::new(
                "system",
                "security",
                "warn",
                "launcher.unclean_shutdown",
                "previous launcher run did not shut down cleanly",
            );
            event.details = Some(serde_json::json!({
                "startedAt": previous.started_at,
                "pid": previous.pid,
                "version": previous.version,
            }));
            supervisor.audit(event);
        }
    }
    let mut started = neosco_launcher::store::AuditEvent::new(
        "system",
        "security",
        "info",
        "launcher.started",
        format!(
            "launcher {} started on {}",
            env!("CARGO_PKG_VERSION"),
            args.listen
        ),
    );
    started.details = Some(serde_json::json!({
        "pid": std::process::id(),
        "listen": args.listen,
        "tls": args.tls_cert.is_some(),
    }));
    supervisor.audit(started);
    let _runtime_guard = RuntimeGuard {
        supervisor: supervisor.clone(),
    };

    supervisor.reconcile().await?;
    tokio::spawn(
        supervisor
            .clone()
            .monitor(std::time::Duration::from_secs(5)),
    );
    tokio::spawn(
        supervisor
            .clone()
            .backup_monitor(std::time::Duration::from_secs(300)),
    );

    let trusted_proxies: Vec<ipnet::IpNet> = args
        .trusted_proxies
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(neosco_launcher::domain::parse_network)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| anyhow::anyhow!(error))?;
    let app = neosco_launcher::api::build_app_full_with_auth(
        supervisor.clone(),
        args.admin_token.clone(),
        args.auth == AuthMode::Password || args.admin_token.is_some(),
        cookie_secure,
        trusted_proxies,
    );
    let address: SocketAddr = args.listen.parse()?;
    info!(%address, tls = args.tls_cert.is_some(), "Neosco launcher listening");
    info!(
        "child processes are not stopped when the launcher exits; they are re-adopted on restart"
    );

    match (args.tls_cert, args.tls_key) {
        (Some(cert), Some(key)) => {
            if let Some(path) = &args.address_file {
                std::fs::write(path, address.to_string())?;
            }
            let _ = rustls::crypto::ring::default_provider().install_default();
            let config = axum_server::tls_rustls::RustlsConfig::from_pem_file(cert, key).await?;
            let handle = axum_server::Handle::new();
            let shutdown_handle = handle.clone();
            tokio::spawn(async move {
                shutdown_signal().await;
                shutdown_handle.graceful_shutdown(Some(std::time::Duration::from_secs(30)));
            });
            axum_server::bind_rustls(address, config)
                .handle(handle)
                .serve(app.into_make_service_with_connect_info::<SocketAddr>())
                .await?;
        }
        (None, None) => {
            let listener = tokio::net::TcpListener::bind(address).await?;
            let local = listener.local_addr()?;
            if let Some(path) = &args.address_file {
                std::fs::write(path, local.to_string())?;
            }
            let mut listening = neosco_launcher::store::AuditEvent::new(
                "system",
                "security",
                "info",
                "launcher.listening",
                format!("launcher listening on {local}"),
            );
            listening.details = Some(serde_json::json!({ "address": local.to_string() }));
            supervisor.audit(listening);
            info!(%local, "Neosco launcher listening");
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(shutdown_signal())
            .await?;
        }
        _ => {
            return Err(anyhow::anyhow!(
                "NEOSCO_TLS_CERT and NEOSCO_TLS_KEY must be set together"
            ))
        }
    }

    Ok(())
}

struct RuntimeGuard {
    supervisor: Arc<Supervisor>,
}

impl Drop for RuntimeGuard {
    fn drop(&mut self) {
        let mut event = neosco_launcher::store::AuditEvent::new(
            "system",
            "security",
            "info",
            "launcher.stopped",
            "launcher stopped",
        );
        event.details = Some(serde_json::json!({ "pid": std::process::id() }));
        self.supervisor.audit(event);
        let _ = self.supervisor.store.finish_runtime();
    }
}

fn cli_supervisor(args: &Args) -> Result<Supervisor> {
    let store = Arc::new(Store::open(&args.state)?);
    let range = neosco_launcher::ports::PortRange::parse(&args.port_range, args.port_block_size)?;
    let mut supervisor = Supervisor::new(
        store,
        args.artifacts.clone(),
        args.logs.clone(),
        args.proxy_key.clone(),
        args.public_scheme.clone(),
    )?
    .with_port_range(range);
    supervisor.listen = args.listen.clone();
    Ok(supervisor)
}

fn run_port_action(args: &Args, action: &PortAction) -> Result<()> {
    let supervisor = cli_supervisor(args)?;
    match action {
        PortAction::List => {
            println!(
                "{}",
                serde_json::to_string_pretty(&supervisor.port_report()?)?
            );
        }
        PortAction::Check { base } => {
            println!(
                "{}",
                serde_json::to_string_pretty(&supervisor.check_port_block(*base)?)?
            );
        }
        PortAction::Set { slug, base } => {
            supervisor.set_port_block(slug, Some(*base))?;
            println!(
                "{}",
                serde_json::to_string_pretty(&supervisor.port_report()?)?
            );
        }
        PortAction::Free { slug } => {
            supervisor.set_port_block(slug, None)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&supervisor.port_report()?)?
            );
        }
    }
    Ok(())
}

fn run_doctor(args: &Args) -> Result<()> {
    let supervisor = cli_supervisor(args)?;
    let report = supervisor.doctor();
    println!("{}", serde_json::to_string_pretty(&report)?);
    if report.get("ok").and_then(|value| value.as_bool()) != Some(true) {
        bail!("doctor found errors");
    }
    Ok(())
}

fn release_client(args: &Args) -> Result<Option<ReleaseClient>> {
    let Some(url) = args.release_url.clone() else {
        return Ok(None);
    };
    let (Some(repo), Some(token)) = (
        args.release_repo.clone(),
        args.release_token
            .clone()
            .filter(|token| !token.trim().is_empty()),
    ) else {
        // Keep the URL so the UI can link to release source, but leave
        // downloads disabled until the repository and token are set.
        return Ok(None);
    };
    Ok(Some(ReleaseClient::new(url, repo, token)?))
}

fn load_master_key(path: &Path) -> Result<[u8; 32]> {
    if let Ok(encoded) = std::env::var("NEOSCO_LAUNCHER_MASTER_KEY") {
        let decoded = STANDARD
            .decode(encoded.trim())
            .map_err(|_| anyhow::anyhow!("NEOSCO_LAUNCHER_MASTER_KEY is not base64"))?;
        return decoded
            .try_into()
            .map_err(|_| anyhow::anyhow!("NEOSCO_LAUNCHER_MASTER_KEY must be 32 bytes"));
    }
    if path.exists() {
        let bytes = std::fs::read(path)?;
        return bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("{} must contain 32 bytes", path.display()));
    }
    let mut key = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut key);
    std::fs::write(path, key)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = std::fs::metadata(path)?.permissions();
        permissions.set_mode(0o600);
        std::fs::set_permissions(path, permissions)?;
    }
    Ok(key)
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("install SIGTERM handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
