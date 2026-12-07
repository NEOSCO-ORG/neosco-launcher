use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Args, Parser, Subcommand};
use neosco_launcher::config::LauncherConfig;
use neosco_launcher::server;
use neosco_launcher::state::{
    RuntimeInfo, StateStore, remove_runtime_json, reset_all_settings_in_pool,
    reset_setting_in_pool, restore_recovery_bundle, rotate_master_key, write_runtime_json,
};
use tracing_subscriber::EnvFilter;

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

fn not_implemented(command: &str) -> ExitCode {
    eprintln!("neosco-launcher {command}: not implemented yet");
    ExitCode::from(2)
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();

    if cli.self_check {
        return run_self_check();
    }

    match cli.command {
        None => run_serve(ServeArgs::default()).await,
        Some(Commands::Serve(args)) => run_serve(args).await,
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
        Some(Commands::StopAll) => not_implemented("stop-all"),
        Some(Commands::Service {
            action: ServiceAction::Install,
        }) => not_implemented("service install"),
        Some(Commands::Service {
            action: ServiceAction::Uninstall,
        }) => not_implemented("service uninstall"),
        Some(Commands::Auth {
            action: AuthAction::Reset2fa,
        }) => not_implemented("auth reset-2fa"),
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

async fn run_serve(args: ServeArgs) -> ExitCode {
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

    let bind_addr = cfg.admin_bind_addr();
    let (bound_addr, listener) = match server::bind_listener(bind_addr).await {
        Ok(res) => res,
        Err(err) => {
            eprintln!("failed to bind admin listener on {bind_addr}: {err}");
            store.close().await;
            return ExitCode::FAILURE;
        }
    };

    let admin_url = format!("http://{bound_addr}/neosco-launcher/");
    let runtime = RuntimeInfo {
        admin_url: admin_url.clone(),
        admin_port: bound_addr.port(),
        pid: std::process::id(),
    };
    if let Err(err) = write_runtime_json(store.data_dir(), &runtime) {
        eprintln!("failed to write runtime.json: {err}");
        store.close().await;
        return ExitCode::FAILURE;
    }

    tracing::info!(
        admin_url = %admin_url,
        data_dir = %cfg.data_dir.display(),
        "neosco-launcher admin listener started"
    );

    let serve_result = server::serve(listener, Arc::clone(&store)).await;
    remove_runtime_json(store.data_dir());
    store.close().await;

    if let Err(err) = serve_result {
        eprintln!("server error: {err}");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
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
