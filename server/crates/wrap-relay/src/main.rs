//! `wrap-relay` entry point (`docs/PROTOCOL.md` 14, 16.14; ARCHITECTURE.md section 4):
//!
//! - `wrap-relay run --config <file>`: run until SIGINT/SIGTERM (Ctrl-C on Windows).
//! - `wrap-relay export-countersigns --host <uri> [--config <file>]`: print the relay's
//!   `countersign` records for one host as JSONL, after verifying the relay's audit chain (14.7,
//!   consumed by `wrapd verify-audit`, 15.9).

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use tokio_util::sync::CancellationToken;
use wrap_proto::uri::WrapUri;
use wrap_relay::config::{self, Config};

#[derive(Parser)]
#[command(
    name = "wrap-relay",
    version,
    about = "WRAP relay (PROTOCOL.md section 14)"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

fn default_config() -> PathBuf {
    config::default_data_dir().join(config::CONFIG_FILE_NAME)
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the relay.
    Run {
        /// Path of wrap-relay.toml (16.14).
        #[arg(long, default_value_os_t = default_config())]
        config: PathBuf,
    },
    /// Print the relay's countersign records for one host as JSONL (14.7).
    ExportCountersigns {
        /// The host URI, e.g. wrap://host/build-07.
        #[arg(long)]
        host: WrapUri,
        /// Path of wrap-relay.toml; its relay.data_dir locates the audit directory.
        #[arg(long, default_value_os_t = default_config())]
        config: PathBuf,
    },
}

fn init_logging() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();
}

async fn wait_for_signal(shutdown: CancellationToken) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "SIGTERM handler unavailable");
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
    shutdown.cancel();
}

async fn run(config_path: PathBuf) -> anyhow::Result<()> {
    let cfg = Config::load(&config_path)?;
    let shutdown = CancellationToken::new();
    tokio::spawn(wait_for_signal(shutdown.clone()));
    wrap_relay::run(cfg, shutdown).await?;
    Ok(())
}

fn export(host: &WrapUri, config_path: &std::path::Path) -> anyhow::Result<()> {
    let cfg = Config::load(config_path)?;
    let records = wrap_relay::audit::countersigns_for(&cfg.audit_dir(), &host.to_string())?;
    let mut out = String::new();
    for r in records {
        out.push_str(&serde_json::to_string(&r)?);
        out.push('\n');
    }
    print!("{out}");
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    init_logging();
    let result = match cli.cmd {
        Cmd::Run { config } => match tokio::runtime::Runtime::new() {
            Ok(rt) => rt.block_on(run(config)),
            Err(e) => Err(e.into()),
        },
        Cmd::ExportCountersigns { host, config } => export(&host, &config),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!("{e:#}");
            eprintln!("wrap-relay: {e:#}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn cli_parses_run_and_export_countersigns() {
        let cli =
            Cli::try_parse_from(["wrap-relay", "run", "--config", "/etc/wrap-relay.toml"]).unwrap();
        assert!(
            matches!(cli.cmd, Cmd::Run { config } if config.as_path() == Path::new("/etc/wrap-relay.toml"))
        );
        let cli = Cli::try_parse_from(["wrap-relay", "run"]).unwrap();
        assert!(matches!(cli.cmd, Cmd::Run { config } if config == default_config()));
        let cli = Cli::try_parse_from([
            "wrap-relay",
            "export-countersigns",
            "--host",
            "wrap://host/build-07",
        ])
        .unwrap();
        match cli.cmd {
            Cmd::ExportCountersigns { host, .. } => {
                assert_eq!(host.to_string(), "wrap://host/build-07")
            }
            Cmd::Run { .. } => panic!("wrong command"),
        }
        assert!(
            Cli::try_parse_from(["wrap-relay", "export-countersigns", "--host", "build-07"])
                .is_err()
        );
        assert!(Cli::try_parse_from(["wrap-relay", "export-countersigns"]).is_err());
    }
}
