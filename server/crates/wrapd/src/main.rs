//! `wrapd` command-line entry point. See ARCHITECTURE.md section 3 ("Run modes").

#[cfg(windows)]
mod cli {
    use std::path::PathBuf;

    use anyhow::Context;
    use clap::{Parser, Subcommand};
    use wrapd::access::cli::{KeyCmd, NetworkCmd};
    use wrapd::access::Cidr;
    use wrapd::cert::{self, CaClass, LeafRequest};
    use wrapd::config::Mode;
    use wrapd::enroll::cli::PairCmd;
    use wrapd::identity::RunMode;
    use wrapd::install;
    use wrapd::setup::{self, NetworkMode};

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
        /// Set this machine up as a WRAP host that agents reach with access keys: works out the
        /// network, makes the host key, installs and starts the service (run elevated).
        /// Running it again keeps keys, policy and settings.
        Setup {
            /// The host's name (default: the computer name).
            #[arg(long)]
            name: Option<String>,
            /// Who may connect: auto (the tailnet when Tailscale is connected here, otherwise
            /// the --allow list), tailscale or direct. Default: keep the current setting, or auto.
            #[arg(long, value_enum)]
            network: Option<NetworkMode>,
            /// An agent's address or range, e.g. 192.168.1.20 (repeatable).
            #[arg(long)]
            allow: Vec<Cidr>,
            /// The port to listen on (default 9727).
            #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
            port: Option<u16>,
            /// `host.data_dir`.
            #[arg(long, default_value = wrap_proto::limits::DEFAULT_DATA_DIR)]
            data_dir: PathBuf,
            /// Where wrapd.exe is installed (default %ProgramFiles%\WRAP\wrapd.exe).
            #[arg(long)]
            bin: Option<PathBuf>,
            /// Service identity profile (16.2).
            #[arg(long, value_enum, default_value_t = install::Profile::System)]
            profile: install::Profile,
            /// Do not start the service.
            #[arg(long)]
            no_start: bool,
            /// Print the plan and change nothing.
            #[arg(long)]
            dry_run: bool,
        },
        /// Access keys: make, accept, list or remove them (PROTOCOL.md 5.12).
        Key {
            #[command(subcommand)]
            cmd: KeyCmd,
        },
        /// Who may connect: show or change the network gate (PROTOCOL.md 4.5).
        Network {
            #[command(subcommand)]
            cmd: NetworkCmd,
        },
        /// Show the service, the host key, the network gate and the number of keys.
        Status {
            /// `host.data_dir`.
            #[arg(long, default_value = wrap_proto::limits::DEFAULT_DATA_DIR)]
            data_dir: PathBuf,
            /// Print one JSON object.
            #[arg(long)]
            json: bool,
        },
        /// Install the service, accounts, directories, ACLs and firewall rule (PROTOCOL.md 16.13).
        /// Idempotent: re-running repairs or upgrades an installation.
        Install {
            /// Service identity profile (16.2).
            #[arg(long, value_enum, default_value_t = install::Profile::System)]
            profile: install::Profile,
            /// Transport mode of a generated wrapd.toml (`listen`, `direct_dial`, `relay`).
            #[arg(long, value_parser = parse_mode)]
            mode: Option<Mode>,
            /// `host.data_dir`.
            #[arg(long, default_value = wrap_proto::limits::DEFAULT_DATA_DIR)]
            data_dir: PathBuf,
            /// The wrapd.exe the service runs (default: this executable).
            #[arg(long)]
            bin: Option<PathBuf>,
            /// wrapd.toml to install (default: keep the installed one, or write the template).
            #[arg(long)]
            config: Option<PathBuf>,
            /// policy.toml to install (default: keep the installed one, or a rule-less policy).
            #[arg(long)]
            policy: Option<PathBuf>,
            /// Directory with host.crt, host.key and the CA certificates to copy into `pki`.
            #[arg(long)]
            pki: Option<PathBuf>,
            /// The WRAP/Operational instrumentation manifest (default: wrap.man next to the binary).
            #[arg(long)]
            manifest: Option<PathBuf>,
            /// `remoteip` of the listen-mode firewall rule (16.9).
            #[arg(long, default_value = "localsubnet")]
            firewall_remote: String,
            /// Do not create the listen-mode firewall rule.
            #[arg(long)]
            no_firewall: bool,
            /// Start the service and confirm the service_start audit record (step 9).
            #[arg(long)]
            start: bool,
            /// Print the plan and change nothing.
            #[arg(long)]
            dry_run: bool,
        },
        /// Remove what `install` created; `host.data_dir` is kept unless `--purge`.
        Uninstall {
            /// `host.data_dir`.
            #[arg(long, default_value = wrap_proto::limits::DEFAULT_DATA_DIR)]
            data_dir: PathBuf,
            /// The wrapd.exe whose manifest is unregistered (default: this executable).
            #[arg(long)]
            bin: Option<PathBuf>,
            /// The instrumentation manifest (default: wrap.man next to the binary).
            #[arg(long)]
            manifest: Option<PathBuf>,
            /// Also delete `host.data_dir` (ledger, retention, audit, pki, configuration).
            #[arg(long)]
            purge: bool,
            /// Print the plan and change nothing.
            #[arg(long)]
            dry_run: bool,
        },
        /// Certificate tooling (PROTOCOL.md 5.10).
        Cert {
            #[command(subcommand)]
            cmd: CertCmd,
        },
        /// Enrollment: list, approve or deny agents pairing with this host (PROTOCOL.md 5.10).
        Pair {
            #[command(subcommand)]
            cmd: PairCmd,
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
            /// The bare name of the deleted audit file (`wrap-YYYYMMDD.jsonl`).
            file: String,
            /// The service's pipe, for a `--dev` instance (default: the installed service's).
            #[arg(long)]
            pipe: Option<String>,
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

    fn parse_mode(s: &str) -> Result<Mode, String> {
        match s {
            "listen" => Ok(Mode::Listen),
            "direct_dial" => Ok(Mode::DirectDial),
            "relay" => Ok(Mode::Relay),
            other => Err(format!(
                "unknown mode {other:?} (listen, direct_dial or relay)"
            )),
        }
    }

    fn absolute(p: PathBuf) -> anyhow::Result<PathBuf> {
        std::path::absolute(&p).with_context(|| format!("resolving {}", p.display()))
    }

    /// `--bin`, or this executable.
    fn binary(bin: Option<PathBuf>) -> anyhow::Result<PathBuf> {
        match bin {
            Some(b) => absolute(b),
            None => std::env::current_exe().context("locating wrapd.exe"),
        }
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
            Cmd::Setup {
                name,
                network,
                allow,
                port,
                data_dir,
                bin,
                profile,
                no_start,
                dry_run,
            } => {
                let opts = setup::SetupOptions {
                    name,
                    mode: network,
                    allow,
                    port,
                    data_dir: absolute(data_dir)?,
                    bin: match bin {
                        Some(b) => absolute(b)?,
                        None => setup::default_bin(),
                    },
                    profile,
                    start: !no_start,
                };
                setup::setup(&opts, dry_run, &mut std::io::stdout().lock())
            }
            Cmd::Key { cmd } => wrapd::access::cli::run_key(cmd),
            Cmd::Network { cmd } => wrapd::access::cli::run_network(cmd),
            Cmd::Status { data_dir, json } => {
                wrapd::access::cli::run_status(&data_dir, json, &mut std::io::stdout().lock())
            }
            Cmd::Install {
                profile,
                mode,
                data_dir,
                bin,
                config,
                policy,
                pki,
                manifest,
                firewall_remote,
                no_firewall,
                start,
                dry_run,
            } => {
                let opts = install::InstallOptions {
                    profile,
                    mode,
                    data_dir: absolute(data_dir)?,
                    bin: binary(bin)?,
                    config: config.map(absolute).transpose()?,
                    policy: policy.map(absolute).transpose()?,
                    pki: pki.map(absolute).transpose()?,
                    manifest: manifest.map(absolute).transpose()?,
                    firewall_remote,
                    no_firewall,
                    start,
                    setup: None,
                };
                install::install(&opts, dry_run, &mut std::io::stdout().lock())
            }
            Cmd::Uninstall {
                data_dir,
                bin,
                manifest,
                purge,
                dry_run,
            } => {
                let opts = install::UninstallOptions {
                    data_dir: absolute(data_dir)?,
                    bin: binary(bin)?,
                    manifest: manifest.map(absolute).transpose()?,
                    purge,
                };
                install::uninstall(&opts, dry_run, &mut std::io::stdout().lock())
            }
            Cmd::Cert { cmd } => run_cert(cmd),
            Cmd::Pair { cmd } => wrapd::enroll::cli::run(cmd),
            Cmd::VerifyAudit { dir } => {
                let report = wrapd::audit::verify(&dir).context("audit verification failed")?;
                println!("{report:#?}");
                Ok(())
            }
            Cmd::AuditNote { kind, file, pipe } => {
                use wrapd::audit_note::{self, NoteRequest};
                // The installed service must be the pipe's server (15.9); a console-mode host
                // has no service entry, and `--pipe` names a `--dev` instance's pipe.
                let expect = match &pipe {
                    Some(_) => None,
                    None => audit_note::service_pid()?,
                };
                if expect.is_none() && pipe.is_none() {
                    eprintln!(
                        "note: no wrapd service is installed; sending to a console-mode host"
                    );
                }
                let name = pipe.unwrap_or_else(|| audit_note::PIPE_NAME.to_owned());
                let seq = audit_note::send(&name, &NoteRequest { kind, file }, expect)?;
                println!("rotate record {seq} written");
                Ok(())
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
