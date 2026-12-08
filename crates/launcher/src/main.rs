use std::fs;
use std::io::Write;
use std::net::SocketAddr;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use clap::{Args, Parser, Subcommand};
use neosco_launcher::config::LauncherConfig;
use neosco_launcher::crypto::load_or_create_master_key;
use neosco_launcher::observability::ObservabilityState;
use neosco_launcher::observability::logging::LogController;
use neosco_launcher::proxy::tls::{TlsMode, build_tls_acceptor};
use neosco_launcher::security::totp::reset_totp;
use neosco_launcher::self_update::{
    DEFAULT_UPDATE_WATCHDOG_WINDOW_SECONDS, UPDATE_CHECK_INTERVAL_SECONDS,
    check_for_launcher_update, evaluate_update_watchdog,
};
use neosco_launcher::server::{self, ADMIN_TOKEN_FILE_NAME, AppServerState};
use neosco_launcher::service_mgr::{
    ServiceError, ServiceOperationReport, install_host_service, uninstall_host_service,
};
use neosco_launcher::state::{
    RuntimeInfo, StateStore, now_utc_rfc3339, read_runtime_json, remove_runtime_json,
    reset_all_settings_in_pool, reset_setting_in_pool, restore_recovery_bundle, rotate_master_key,
    write_runtime_json,
};
use neosco_launcher::supervisor::SupervisorManager;

#[derive(Debug, Parser)]
#[command(
    name = "neosco-launcher",
    version,
    about = "Neosco Launcher dual-listener operations engine"
)]
struct Cli {
    /// Validate configuration, data directory, and port range, then exit.
    #[arg(long, global = true)]
    self_check: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Start the launcher engine (default when no subcommand is given).
    Serve(ServeArgs),
    /// Configuration management commands.
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Master encryption key management commands.
    Key {
        #[command(subcommand)]
        action: KeyAction,
    },
    /// System backup and recovery commands.
    System {
        #[command(subcommand)]
        action: SystemAction,
    },
    /// Stop all managed applications and shut down.
    StopAll,
    /// Host OS service registration commands.
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },
    /// Authentication recovery commands.
    Auth {
        #[command(subcommand)]
        action: AuthAction,
    },
}

#[derive(Debug, Args, Default)]
struct ServeArgs {
    /// Override the loopback admin listener port (defaults to first port in NEOSCO_PORT_RANGE).
    #[arg(long)]
    port: Option<u16>,
    /// Bind address for the public HTTP/HTTPS listener (defaults to 0.0.0.0:8080; 'none' disables).
    #[arg(long, env = "NEOSCO_PUBLIC_ADDR")]
    public_addr: Option<String>,
}

#[derive(Debug, Subcommand)]
enum ConfigAction {
    /// Clear stored UI overrides back to NEOSCO_* defaults.
    Reset {
        key: Option<String>,
        #[arg(long)]
        all: bool,
    },
}

#[derive(Debug, Subcommand)]
enum KeyAction {
    /// Rotate the master encryption key.
    Rotate,
}

#[derive(Debug, Subcommand)]
enum SystemAction {
    /// Export raw state.db or a passphrase-encrypted full recovery bundle.
    Backup {
        output: String,
        #[arg(long)]
        bundle: bool,
        #[arg(long)]
        passphrase: Option<String>,
    },
    /// Restore state.db and master key from an encrypted recovery bundle.
    Restore {
        bundle: String,
        #[arg(long)]
        passphrase: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum ServiceAction {
    /// Install neosco-launcher as a host OS service.
    Install,
    /// Uninstall the neosco-launcher host OS service.
    Uninstall,
}

#[derive(Debug, Subcommand)]
enum AuthAction {
    /// Reset admin TOTP 2FA configuration.
    #[command(name = "reset-2fa")]
    Reset2fa,
}

fn report_service_exit(res: Result<ServiceOperationReport, ServiceError>) -> ExitCode {
    match res {
        Ok(report) => {
            println!(
                "{} ({}): {}",
                report.service_name, report.platform, report.message
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("service operation failed: {err}");
            ExitCode::FAILURE
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let initial_log_level = std::env::var("NEOSCO_LOG_LEVEL").unwrap_or_else(|_| "info".to_owned());
    let log_controller = LogController::init_global_json(&initial_log_level).unwrap_or_else(|_| {
        LogController::init_global_json("info").unwrap_or_else(|_| {
            let (ctrl, _) = LogController::build_filter_layer("info").expect("default log layer");
            ctrl
        })
    });

    let cli = Cli::parse();

    if cli.self_check {
        return run_self_check();
    }

    match cli.command {
        None => run_serve(ServeArgs::default(), log_controller).await,
        Some(Commands::Serve(args)) => run_serve(args, log_controller).await,
        Some(Commands::Config {
            action: ConfigAction::Reset { key, all },
        }) => run_config_reset(key, all).await,
        Some(Commands::Key {
            action: KeyAction::Rotate,
        }) => run_key_rotate().await,
        Some(Commands::System {
            action:
                SystemAction::Backup {
                    output,
                    bundle,
                    passphrase,
                },
        }) => run_system_backup(&output, bundle, passphrase).await,
        Some(Commands::System {
            action: SystemAction::Restore { bundle, passphrase },
        }) => run_system_restore(&bundle, passphrase).await,
        Some(Commands::StopAll) => run_stop_all().await,
        Some(Commands::Service {
            action: ServiceAction::Install,
        }) => {
            let Ok(cfg) = LauncherConfig::from_env() else {
                eprintln!("configuration error");
                return ExitCode::FAILURE;
            };
            report_service_exit(install_host_service(&cfg.data_dir))
        }
        Some(Commands::Service {
            action: ServiceAction::Uninstall,
        }) => report_service_exit(uninstall_host_service()),
        Some(Commands::Auth {
            action: AuthAction::Reset2fa,
        }) => run_auth_reset_2fa().await,
    }
}

fn run_self_check() -> ExitCode {
    match LauncherConfig::from_env() {
        Ok(cfg) => {
            tracing::info!(
                data_dir = %cfg.data_dir.display(),
                admin_bind = %cfg.admin_bind_addr(),
                "self-check passed"
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("self-check failed: {err}");
            ExitCode::FAILURE
        }
    }
}

fn parse_bind_addr(raw: &str) -> Result<SocketAddr, String> {
    let trimmed = raw.trim();
    let candidate = if trimmed.starts_with(':') {
        format!("0.0.0.0{trimmed}")
    } else {
        trimmed.to_owned()
    };
    candidate
        .parse::<SocketAddr>()
        .map_err(|e| format!("invalid bind address '{raw}': {e}"))
}

async fn run_serve(args: ServeArgs, log_controller: LogController) -> ExitCode {
    let mut cfg = match LauncherConfig::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("configuration error: {err}");
            return ExitCode::FAILURE;
        }
    };
    cfg.admin_port_override = args.port;

    let store = match StateStore::open(&cfg).await {
        Ok(store) => Arc::new(store),
        Err(err) => {
            eprintln!("failed to initialize state store: {err}");
            return ExitCode::FAILURE;
        }
    };

    if let Err(err) = store.seed_defaults_from_env().await {
        eprintln!("failed to seed default settings from environment: {err}");
        store.close().await;
        return ExitCode::FAILURE;
    }

    if let Err(err) = store.check_ready().await {
        eprintln!("state store readiness check failed: {err}");
        store.close().await;
        return ExitCode::FAILURE;
    }

    let master_key = match load_or_create_master_key(store.data_dir()) {
        Ok(k) => k,
        Err(err) => {
            eprintln!("failed to load master key: {err}");
            store.close().await;
            return ExitCode::FAILURE;
        }
    };
    let observability = ObservabilityState::new(log_controller, master_key);

    let supervisor = Arc::new(SupervisorManager::new(Arc::clone(&store)));
    match supervisor.reconcile_on_startup().await {
        Ok(report) => {
            tracing::info!(
                adopted = report.adopted.len(),
                started = report.started.len(),
                cleaned_stale = report.cleaned_stale.len(),
                stopped_unwanted = report.stopped_unwanted.len(),
                "startup supervisor reconciliation complete"
            );
        }
        Err(err) => {
            eprintln!("startup reconciliation failed: {err}");
            store.close().await;
            return ExitCode::FAILURE;
        }
    }

    let tls_mode = match TlsMode::from_env(store.data_dir()) {
        Ok(m) => m,
        Err(err) => {
            eprintln!("TLS configuration error: {err}");
            supervisor.shutdown_leaving_children().await;
            store.close().await;
            return ExitCode::FAILURE;
        }
    };
    let built_tls = match build_tls_acceptor(tls_mode) {
        Ok(t) => t,
        Err(err) => {
            eprintln!("failed to initialize TLS acceptor: {err}");
            supervisor.shutdown_leaving_children().await;
            store.close().await;
            return ExitCode::FAILURE;
        }
    };
    let tls_active = built_tls.is_some();
    let (tls_acceptor, acme_resolver, tls_tasks) = match built_tls {
        Some(b) => {
            let acme = b.acceptor.acme_resolver().cloned();
            (Some(b.acceptor), acme, b.background_tasks)
        }
        None => (None, None, Vec::new()),
    };

    let server_state = match AppServerState::initialize(
        Arc::clone(&store),
        Arc::clone(&supervisor),
        Arc::clone(&observability),
        true,
        tls_active,
        acme_resolver,
    )
    .await
    {
        Ok(s) => s,
        Err(err) => {
            eprintln!("failed to initialize server state: {err}");
            for t in tls_tasks {
                t.abort();
            }
            supervisor.shutdown_leaving_children().await;
            store.close().await;
            return ExitCode::FAILURE;
        }
    };

    let bind_addr = cfg.admin_bind_addr();
    let (bound_addr, admin_listener) = match server::bind_listener(bind_addr).await {
        Ok(res) => res,
        Err(err) => {
            eprintln!("failed to bind admin listener on {bind_addr}: {err}");
            for t in tls_tasks {
                t.abort();
            }
            supervisor.shutdown_leaving_children().await;
            store.close().await;
            return ExitCode::FAILURE;
        }
    };

    let raw_public = args
        .public_addr
        .as_deref()
        .map(str::trim)
        .unwrap_or("0.0.0.0:8080");
    let (bound_public_addr, public_listener) = if raw_public.is_empty()
        || raw_public.eq_ignore_ascii_case("none")
        || raw_public.eq_ignore_ascii_case("disabled")
    {
        (None, None)
    } else {
        let addr = match parse_bind_addr(raw_public) {
            Ok(a) => a,
            Err(msg) => {
                eprintln!("{msg}");
                for t in tls_tasks {
                    t.abort();
                }
                supervisor.shutdown_leaving_children().await;
                store.close().await;
                return ExitCode::FAILURE;
            }
        };
        match server::bind_listener(addr).await {
            Ok((bound, listener)) => (Some(bound), Some(listener)),
            Err(err) => {
                eprintln!("failed to bind public listener on {addr}: {err}");
                for t in tls_tasks {
                    t.abort();
                }
                supervisor.shutdown_leaving_children().await;
                store.close().await;
                return ExitCode::FAILURE;
            }
        }
    };

    let http_redirect_listener = if tls_active
        && let Ok(raw_redir) = std::env::var("NEOSCO_HTTP_REDIRECT_ADDR")
        && !raw_redir.trim().is_empty()
    {
        match parse_bind_addr(&raw_redir) {
            Ok(addr) => match server::bind_listener(addr).await {
                Ok((_, listener)) => Some((listener, bound_public_addr.map(|a| a.port()))),
                Err(err) => {
                    eprintln!("failed to bind HTTP redirect listener on {addr}: {err}");
                    for t in tls_tasks {
                        t.abort();
                    }
                    supervisor.shutdown_leaving_children().await;
                    store.close().await;
                    return ExitCode::FAILURE;
                }
            },
            Err(msg) => {
                eprintln!("{msg}");
                for t in tls_tasks {
                    t.abort();
                }
                supervisor.shutdown_leaving_children().await;
                store.close().await;
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
    };

    let admin_url = format!("http://{bound_addr}/neosco-launcher/");
    let runtime = RuntimeInfo {
        admin_url: admin_url.clone(),
        admin_port: bound_addr.port(),
        pid: std::process::id(),
    };
    if let Err(err) = write_runtime_json(store.data_dir(), &runtime) {
        eprintln!("failed to write runtime.json: {err}");
        for t in tls_tasks {
            t.abort();
        }
        supervisor.shutdown_leaving_children().await;
        store.close().await;
        return ExitCode::FAILURE;
    }

    tracing::info!(
        admin_url = %admin_url,
        public_addr = ?bound_public_addr,
        tls_active = tls_active,
        admin_token_file = %server_state.admin_token_file,
        data_dir = %cfg.data_dir.display(),
        "neosco-launcher dual listeners started"
    );

    let stop_apps_flag = Arc::clone(&server_state.stop_apps_on_shutdown);
    let (bg_shutdown_tx, mut bg_handles) = server::spawn_background_tasks(&server_state);

    // 20-second post-update stability watchdog: commits update once healthy after window elapses.
    let watchdog_data_dir = store.data_dir().to_path_buf();
    let watchdog_store = Arc::clone(&store);
    let mut watchdog_rx = bg_shutdown_tx.subscribe();
    bg_handles.push(tokio::spawn(async move {
        let _ = evaluate_update_watchdog(&watchdog_data_dir, true, None);
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(DEFAULT_UPDATE_WATCHDOG_WINDOW_SECONDS)) => {
                let healthy = watchdog_store.check_ready().await.is_ok();
                match evaluate_update_watchdog(&watchdog_data_dir, healthy, None) {
                    Ok(Some("rolled_back")) => {
                        tracing::error!("post-update health failed; rolled back binary to .prev");
                    }
                    Ok(Some("committed")) => {
                        tracing::info!("post-update 20s stability watchdog passed; upgrade committed");
                    }
                    Ok(_) => {}
                    Err(err) => {
                        tracing::warn!(error = %err, "post-update watchdog evaluation error");
                    }
                }
            }
            _ = watchdog_rx.changed() => {}
        }
    }));

    // Hourly launcher update check (never auto-installs; logs availability only).
    let update_store = Arc::clone(&store);
    let mut update_rx = bg_shutdown_tx.subscribe();
    bg_handles.push(tokio::spawn(async move {
        let mut interval =
            tokio::time::interval(Duration::from_secs(UPDATE_CHECK_INTERVAL_SECONDS));
        interval.tick().await;
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    if let Ok(Some(rec)) = update_store.get_setting("releaseConfig").await {
                        let auto_check = rec.value.get("autoCheck").and_then(|v| v.as_bool()).unwrap_or(true);
                        let feed = rec
                            .value
                            .get("updateUrl")
                            .and_then(|v| v.as_str())
                            .map(str::to_owned)
                            .or_else(|| std::env::var("NEOSCO_UPDATE_URL").ok());
                        if auto_check
                            && let Some(url) = feed
                            && !url.trim().is_empty()
                        {
                            match check_for_launcher_update(url.trim(), env!("CARGO_PKG_VERSION"), false).await {
                                Ok((res, _)) if res.update_available => {
                                    tracing::info!(
                                        current = %res.current_version,
                                        available = ?res.available_version,
                                        "launcher self-update available (explicit operator apply required)"
                                    );
                                }
                                Ok(_) => {}
                                Err(err) => {
                                    tracing::debug!(error = %err, "hourly launcher self-update check skipped/failed");
                                }
                            }
                        }
                    }
                }
                _ = update_rx.changed() => break,
            }
        }
    }));

    let serve_result = server::serve_dual(
        admin_listener,
        public_listener,
        http_redirect_listener,
        tls_acceptor,
        server_state,
    )
    .await;

    let _ = bg_shutdown_tx.send(true);
    for h in bg_handles {
        let _ = h.await;
    }
    for t in tls_tasks {
        t.abort();
    }
    if stop_apps_flag.load(Ordering::Acquire) {
        let _ = supervisor.stop_all_apps().await;
    } else {
        supervisor.shutdown_leaving_children().await;
    }
    remove_runtime_json(store.data_dir());
    store.close().await;

    if let Err(err) = serve_result {
        let _ = evaluate_update_watchdog(store.data_dir(), false, None);
        eprintln!("server error: {err}");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}

async fn run_stop_all() -> ExitCode {
    let cfg = match LauncherConfig::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("configuration error: {err}");
            return ExitCode::FAILURE;
        }
    };

    if let Ok(Some(runtime)) = read_runtime_json(&cfg.data_dir)
        && let Ok(token_raw) = fs::read_to_string(cfg.data_dir.join(ADMIN_TOKEN_FILE_NAME))
    {
        let token = token_raw.trim().to_owned();
        if !token.is_empty()
            && let Ok(client) = reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(10))
                .build()
        {
            let url = format!(
                "http://127.0.0.1:{}/neosco-launcher/api/v1/system/shutdown?stopApps=true",
                runtime.admin_port
            );
            if let Ok(resp) = client.post(url).bearer_auth(&token).send().await
                && resp.status().is_success()
            {
                println!("shutdown?stopApps=true sent to running launcher engine");
                return ExitCode::SUCCESS;
            }
        }
    }

    let pool = match StateStore::open_existing_db_only(&cfg.data_dir).await {
        Ok(Some(p)) => p,
        Ok(None) => {
            println!("no state database found; nothing to stop");
            return ExitCode::SUCCESS;
        }
        Err(err) => {
            eprintln!("failed to open state database: {err}");
            return ExitCode::FAILURE;
        }
    };
    pool.close().await;

    let store = match StateStore::open(&cfg).await {
        Ok(s) => Arc::new(s),
        Err(err) => {
            eprintln!("failed to open state store: {err}");
            return ExitCode::FAILURE;
        }
    };
    let supervisor = SupervisorManager::new(Arc::clone(&store));
    let stopped = supervisor.stop_all_apps().await;
    remove_runtime_json(&cfg.data_dir);
    store.close().await;

    match stopped {
        Ok(()) => {
            println!("stopped all managed applications");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("stop-all failed: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run_config_reset(key: Option<String>, all: bool) -> ExitCode {
    if (all && key.is_some()) || (!all && key.is_none()) {
        eprintln!("usage error: specify either <KEY> or --all");
        return ExitCode::FAILURE;
    }

    let cfg = match LauncherConfig::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("configuration error: {err}");
            return ExitCode::FAILURE;
        }
    };

    let pool = match StateStore::open_existing_db_only(&cfg.data_dir).await {
        Ok(Some(pool)) => pool,
        Ok(None) => {
            println!("no state database found; 0 setting overrides cleared");
            return ExitCode::SUCCESS;
        }
        Err(err) => {
            eprintln!("failed to open state database: {err}");
            return ExitCode::FAILURE;
        }
    };

    let res = if all {
        match reset_all_settings_in_pool(&pool).await {
            Ok(count) => {
                println!("cleared {count} user setting override(s)");
                Ok(())
            }
            Err(err) => Err(err),
        }
    } else if let Some(ref k) = key {
        match reset_setting_in_pool(&pool, k).await {
            Ok(true) => {
                println!("cleared user setting override for '{k}'");
                Ok(())
            }
            Ok(false) => {
                println!("no user setting override found for '{k}'");
                Ok(())
            }
            Err(err) => Err(err),
        }
    } else {
        Ok(())
    };

    pool.close().await;
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("config reset failed: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run_key_rotate() -> ExitCode {
    let cfg = match LauncherConfig::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("configuration error: {err}");
            return ExitCode::FAILURE;
        }
    };

    match rotate_master_key(&cfg.data_dir).await {
        Ok(()) => {
            println!("rotated master encryption key and re-encrypted state database secrets");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("key rotate failed: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run_system_backup(output: &str, bundle: bool, passphrase: Option<String>) -> ExitCode {
    let cfg = match LauncherConfig::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("configuration error: {err}");
            return ExitCode::FAILURE;
        }
    };

    let store = match StateStore::open(&cfg).await {
        Ok(store) => store,
        Err(err) => {
            eprintln!("failed to open state store: {err}");
            return ExitCode::FAILURE;
        }
    };

    let out_path = Path::new(output);
    let result: ExitCode = if bundle {
        let pass = match passphrase {
            Some(p) => p,
            None => match prompt_passphrase_confirmed() {
                Ok(p) => p,
                Err(msg) => {
                    eprintln!("{msg}");
                    store.close().await;
                    return ExitCode::FAILURE;
                }
            },
        };
        match store.export_recovery_bundle(&pass).await {
            Ok(bytes) => match write_restricted_file(out_path, &bytes) {
                Ok(()) => {
                    println!(
                        "wrote encrypted recovery bundle to {} (passphrase is never stored)",
                        out_path.display()
                    );
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("failed to write recovery bundle: {err}");
                    ExitCode::FAILURE
                }
            },
            Err(err) => {
                eprintln!("recovery bundle export failed: {err}");
                ExitCode::FAILURE
            }
        }
    } else {
        match store.export_raw_state_db(out_path).await {
            Ok(()) => {
                println!(
                    "wrote raw state.db snapshot to {} (note: master.key is stored separately)",
                    out_path.display()
                );
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("raw state.db backup failed: {err}");
                ExitCode::FAILURE
            }
        }
    };

    store.close().await;
    result
}

async fn run_system_restore(bundle: &str, passphrase: Option<String>) -> ExitCode {
    let cfg = match LauncherConfig::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("configuration error: {err}");
            return ExitCode::FAILURE;
        }
    };

    let pass = match passphrase {
        Some(p) => p,
        None => match rpassword::prompt_password("Recovery bundle passphrase: ") {
            Ok(p) => p,
            Err(err) => {
                eprintln!("failed to read passphrase: {err}");
                return ExitCode::FAILURE;
            }
        },
    };

    match restore_recovery_bundle(&cfg.data_dir, Path::new(bundle), &pass).await {
        Ok(()) => {
            println!(
                "restored state.db and master.key into {}",
                cfg.data_dir.display()
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("system restore failed: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run_auth_reset_2fa() -> ExitCode {
    let cfg = match LauncherConfig::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("configuration error: {err}");
            return ExitCode::FAILURE;
        }
    };

    let pool = match StateStore::open_existing_db_only(&cfg.data_dir).await {
        Ok(Some(pool)) => pool,
        Ok(None) => {
            println!("no state database found; 2FA is not configured");
            return ExitCode::SUCCESS;
        }
        Err(err) => {
            eprintln!("failed to open state database: {err}");
            return ExitCode::FAILURE;
        }
    };

    let res = async {
        reset_totp(&pool)
            .await
            .map_err(|e| format!("failed to reset 2FA: {e}"))?;
        let now = now_utc_rfc3339();
        sqlx::query(
            "INSERT INTO audit_log (ts, actor, action, target, details_json) VALUES (?, 'cli', 'auth.reset_2fa', 'admin_auth', '{}')",
        )
        .bind(&now)
        .execute(&pool)
        .await
        .map_err(|e| format!("failed to write audit log: {e}"))?;
        Ok::<(), String>(())
    }
    .await;

    pool.close().await;
    match res {
        Ok(()) => {
            println!("reset admin TOTP 2FA configuration");
            ExitCode::SUCCESS
        }
        Err(msg) => {
            eprintln!("{msg}");
            ExitCode::FAILURE
        }
    }
}

fn prompt_passphrase_confirmed() -> Result<String, String> {
    let first = rpassword::prompt_password("Recovery bundle passphrase: ")
        .map_err(|e| format!("failed to read passphrase: {e}"))?;
    if first.is_empty() {
        return Err("passphrase must not be empty".to_owned());
    }
    let second = rpassword::prompt_password("Confirm passphrase: ")
        .map_err(|e| format!("failed to read confirmation passphrase: {e}"))?;
    if first != second {
        return Err("passphrases do not match".to_owned());
    }
    Ok(first)
}

fn write_restricted_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    }

    #[cfg(not(unix))]
    {
        let mut f = fs::File::create(path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    }
}
