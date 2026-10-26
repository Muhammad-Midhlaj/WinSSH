//! `wrapd` command-line entry point. See ARCHITECTURE.md section 3 ("Run modes").

#[cfg(windows)]
mod cli {
    use std::path::PathBuf;

    use anyhow::Context;
    use clap::{Parser, Subcommand};
    use wrapd::cert::{self, CaClass, LeafRequest};
    use wrapd::identity::RunMode;

    #[derive(Parser)]
    #[command(name = "wrapd", version, about = "WRAP host service for Windows")]
    struct Cli {
        #[command(subcommand)]
        cmd: Cmd,
    }

    #[derive(Subcommand)]
    enum Cmd {
        /// Run in the console (no SCM). `--dev` runs under the current account with virtual-profile semantics.
        Run {
            #[arg(long)]
            config: PathBuf,
            #[arg(long)]
            dev: bool,
        },
        /// Service Control Manager entry point (used by the installed service).
        Service {
            #[arg(long, default_value = wrapd::app::DEFAULT_CONFIG)]
            config: PathBuf,
        },
        /// Install the service, accounts, directories, ACLs and firewall rule (PROTOCOL.md 16.13).
        Install,
        /// Remove what `install` created.
        Uninstall,
        /// Certificate tooling (PROTOCOL.md 5.10).
        Cert {
            #[command(subcommand)]
            cmd: CertCmd,
        },
        /// Verify the audit hash chain and seals (PROTOCOL.md 15.9).
        VerifyAudit {
            /// The audit directory (default `<data_dir>\audit`).
            #[arg(long, default_value = r"C:\ProgramData\WRAP\audit")]
            dir: PathBuf,
        },
        /// Append an operator note, e.g. after retention deletion (PROTOCOL.md 15.9).
        AuditNote {
            /// The note kind (`retention`).
            kind: String,
            /// The file the note names.
            file: String,
        },
    }

    #[derive(Subcommand)]
    enum CertCmd {
        /// Root key + certificate (keep offline).
        InitRoot {
            #[arg(long)]
            name: String,
            #[arg(long, default_value = ".")]
            ca_dir: PathBuf,
            #[arg(long, default_value_t = wrap_proto::limits::ROOT_CA_YEARS)]
            years: u32,
            #[arg(long)]
            force: bool,
        },
        /// A class intermediate.
        IssueCa {
            #[arg(long, value_enum)]
            class: CaClass,
            #[arg(long, default_value = ".")]
            ca_dir: PathBuf,
            #[arg(long, default_value_t = wrap_proto::limits::INTERMEDIATE_CA_YEARS)]
            years: u32,
            #[arg(long)]
            force: bool,
        },
        /// A host leaf (`wrap://host/<name>`).
        IssueHost {
            #[arg(long)]
            name: String,
            #[arg(long, default_value = ".")]
            ca_dir: PathBuf,
            #[arg(long, default_value = ".")]
            out: PathBuf,
            #[arg(long)]
            days: Option<u32>,
        },
        /// An agent leaf (`wrap://agent/<name>`).
        IssueAgent {
            #[arg(long)]
            name: String,
            #[arg(long, default_value = ".")]
            ca_dir: PathBuf,
            #[arg(long, default_value = ".")]
            out: PathBuf,
            #[arg(long)]
            days: Option<u32>,
            #[arg(long)]
            pfx: Option<PathBuf>,
        },
        /// A relay leaf (`wrap://relay/<name>`).
        IssueRelay {
            #[arg(long)]
            name: String,
            #[arg(long, default_value = ".")]
            ca_dir: PathBuf,
            #[arg(long, default_value = ".")]
            out: PathBuf,
            #[arg(long)]
            days: Option<u32>,
        },
        /// A CRL for a class.
        Crl {
            #[arg(long, value_enum)]
            class: CaClass,
            #[arg(long, default_value = ".")]
            ca_dir: PathBuf,
            #[arg(long, num_args = 0..)]
            revoke: Vec<String>,
            #[arg(long, default_value_t = cert::CRL_DEFAULT_VALID_DAYS)]
            valid_days: u32,
        },
    }

    fn leaf(class: CaClass, name: String, days: Option<u32>) -> LeafRequest {
        let r = LeafRequest::new(class, name);
        match days {
            Some(d) => r.days(d),
            None => r,
        }
    }

    fn print_issued(i: &cert::Issued) {
        println!("certificate: {}", i.cert_path.display());
        println!("key:         {}", i.key_path.display());
        println!("fp:          {}", i.fp);
        println!("serial:      {}", i.serial_hex);
    }

    fn run_cert(cmd: CertCmd) -> anyhow::Result<()> {
        match cmd {
            CertCmd::InitRoot {
                name,
                ca_dir,
                years,
                force,
            } => {
                print_issued(&cert::init_root(&ca_dir, &name, years, force)?);
            }
            CertCmd::IssueCa {
                class,
                ca_dir,
                years,
                force,
            } => {
                print_issued(&cert::issue_ca(&ca_dir, class, years, force)?);
            }
            CertCmd::IssueHost {
                name,
                ca_dir,
                out,
                days,
            } => {
                print_issued(&cert::issue_host(
                    &ca_dir,
                    &out,
                    &leaf(CaClass::Hosts, name, days),
                )?);
            }
            CertCmd::IssueAgent {
                name,
                ca_dir,
                out,
                days,
                pfx,
            } => {
                let (issued, instructions) = cert::issue_agent(
                    &ca_dir,
                    &out,
                    &leaf(CaClass::Agents, name, days),
                    pfx.as_deref(),
                )?;
                print_issued(&issued);
                if let Some(text) = instructions {
                    println!("{text}");
                }
            }
            CertCmd::IssueRelay {
                name,
                ca_dir,
                out,
                days,
            } => {
                print_issued(&cert::issue_relay(
                    &ca_dir,
                    &out,
                    &leaf(CaClass::Relays, name, days),
                )?);
            }
            CertCmd::Crl {
                class,
                ca_dir,
                revoke,
                valid_days,
            } => {
                let path = cert::issue_crl(&ca_dir, class, &revoke, valid_days)?;
                println!("crl: {}", path.display());
            }
        }
        Ok(())
    }

    fn init_tracing() {
        use tracing_subscriber::EnvFilter;
        let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_target(false)
            .try_init();
    }

    pub fn main() -> anyhow::Result<()> {
        let cli = Cli::parse();
        init_tracing();
        match cli.cmd {
            Cmd::Run { config, dev } => {
                let mode = if dev { RunMode::Dev } else { RunMode::Console };
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()
                    .context("tokio runtime")?;
                rt.block_on(wrapd::app::run(&config, mode))
            }
            Cmd::Service { config } => wrapd::app::run_service(config),
            Cmd::Install | Cmd::Uninstall => {
                anyhow::bail!(
                    "install/uninstall (PROTOCOL.md 16.13) are not implemented in this build"
                )
            }
            Cmd::Cert { cmd } => run_cert(cmd),
            Cmd::VerifyAudit { dir } => {
                let report = wrapd::audit::verify(&dir).context("audit verification failed")?;
                println!("{report:#?}");
                Ok(())
            }
            Cmd::AuditNote { kind, file } => {
                anyhow::bail!(
                    "audit-note {kind} {file}: appending to the live chain needs the running service, which this build does not expose"
                )
            }
        }
    }
}

#[cfg(windows)]
fn main() -> anyhow::Result<()> {
    cli::main()
}

#[cfg(not(windows))]
fn main() {
    eprintln!("wrapd runs on Windows only");
    std::process::exit(1);
}
