//! `wrapd` command-line entry point. See ARCHITECTURE.md section 3 ("Run modes").

#[cfg(windows)]
fn main() -> anyhow::Result<()> {
    use clap::{Parser, Subcommand};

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
            config: std::path::PathBuf,
            #[arg(long)]
            dev: bool,
        },
        /// Service Control Manager entry point (used by the installed service).
        Service,
        /// Install the service, accounts, directories, ACLs and firewall rule (PROTOCOL.md 16.13).
        Install,
        /// Remove what `install` created.
        Uninstall,
        /// Certificate tooling (PROTOCOL.md 5.10).
        Cert,
        /// Verify the audit hash chain and seals (PROTOCOL.md 15.9).
        VerifyAudit,
        /// Append an operator note, e.g. after retention deletion (PROTOCOL.md 15.9).
        AuditNote,
    }

    let cli = Cli::parse();
    match cli.cmd {
        _ => anyhow::bail!("not implemented yet: see server/ARCHITECTURE.md"),
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("wrapd runs on Windows only");
    std::process::exit(1);
}
