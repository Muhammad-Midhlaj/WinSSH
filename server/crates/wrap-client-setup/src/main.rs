//! `wrap-client-setup` entry point: installs the WrapClient PowerShell module on an agent machine.
//!
//! - `wrap-client-setup` (or a double-click): install for all users under
//!   `%ProgramFiles%\WindowsPowerShell\Modules\WrapClient\<version>`, which both Windows
//!   PowerShell 5.1 and PowerShell 7 search, replacing any earlier version; then check that the
//!   module imports.
//! - `wrap-client-setup --uninstall`: remove it.
//! - `--no-pause`: do not wait for Enter at the end (for scripts).
//!
//! The executable carries the module files and requires elevation (manifest, see build.rs).

use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::process::{Command, ExitCode};

include!(concat!(env!("OUT_DIR"), "/files.rs"));

fn module_root() -> PathBuf {
    let pf = std::env::var_os("ProgramFiles").unwrap_or_else(|| r"C:\Program Files".into());
    PathBuf::from(pf).join(r"WindowsPowerShell\Modules\WrapClient")
}

fn powershell(command: &str) -> io::Result<(bool, String)> {
    let exe = PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into()))
        .join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let out = Command::new(exe)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            command,
        ])
        .output()?;
    let text = String::from_utf8_lossy(&out.stdout).trim().to_owned()
        + String::from_utf8_lossy(&out.stderr).trim();
    Ok((out.status.success(), text))
}

fn install() -> Result<(), String> {
    let root = module_root();
    if root.exists() {
        std::fs::remove_dir_all(&root).map_err(|e| format!("cannot remove the installed version at {} ({e}); close PowerShell windows that use WrapClient and retry", root.display()))?;
    }
    let dir = root.join(MODULE_VERSION);
    for (rel, bytes) in FILES {
        let path = dir.join(rel);
        std::fs::create_dir_all(path.parent().unwrap())
            .map_err(|e| format!("{}: {e}", path.display()))?;
        std::fs::write(&path, bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    println!(
        "installed WrapClient {MODULE_VERSION} ({} files) in {}",
        FILES.len(),
        dir.display()
    );

    match powershell(
        "Import-Module WrapClient -ErrorAction Stop; (Get-Module WrapClient).Version.ToString()",
    ) {
        Ok((true, v)) if v == MODULE_VERSION => println!("Windows PowerShell imports it: OK"),
        Ok((_, out)) => {
            return Err(format!(
                "installed, but Import-Module WrapClient failed:\n{out}"
            ))
        }
        Err(e) => println!("could not start Windows PowerShell to check the install ({e})"),
    }
    // The checks above run with -ExecutionPolicy Bypass; what the user gets is the first defined
    // of the CurrentUser and LocalMachine scopes, else Restricted (the Windows client default).
    if let Ok((true, policy)) = powershell("(Get-ExecutionPolicy -Scope CurrentUser).ToString() + ',' + (Get-ExecutionPolicy -Scope LocalMachine).ToString()") {
        let effective = policy.split(',').find(|p| *p != "Undefined").unwrap_or("Restricted");
        if matches!(effective, "Restricted" | "AllSigned") {
            println!();
            println!("note: the execution policy ({effective}) blocks script modules in Windows PowerShell 5.1.");
            println!("      To allow local modules for your account:  Set-ExecutionPolicy RemoteSigned -Scope CurrentUser");
            println!("      (PowerShell 7 defaults to RemoteSigned and needs nothing.)");
        }
    }
    println!();
    println!("Next: put your agent certificate (.pfx) and trust directory (root.crt, hosts-ca.crt) on this machine, then");
    println!("  Import-Module WrapClient");
    println!("  $s = Connect-WrapSession -Host <host>:9727 -HostUri wrap://host/<name> -Certificate <agent.pfx> -CertificatePassword (Read-Host -AsSecureString) -TrustRoot <trust dir>");
    Ok(())
}

fn uninstall() -> Result<(), String> {
    let root = module_root();
    if !root.exists() {
        println!("WrapClient is not installed in {}", root.display());
        return Ok(());
    }
    std::fs::remove_dir_all(&root).map_err(|e| {
        format!(
            "cannot remove {} ({e}); close PowerShell windows that use WrapClient and retry",
            root.display()
        )
    })?;
    println!("removed {}", root.display());
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let flag = |f: &str| args.iter().any(|a| a.eq_ignore_ascii_case(f));
    if flag("--help") || flag("-h") || flag("/?") {
        println!("wrap-client-setup {MODULE_VERSION}: installs the WrapClient PowerShell module for all users");
        println!("  wrap-client-setup [--no-pause]              install or upgrade");
        println!("  wrap-client-setup --uninstall [--no-pause]  remove");
        return ExitCode::SUCCESS;
    }
    if let Some(bad) = args.iter().find(|a| {
        !["--uninstall", "--no-pause"]
            .iter()
            .any(|f| a.eq_ignore_ascii_case(f))
    }) {
        eprintln!("unknown argument {bad}; see --help");
        return ExitCode::from(2);
    }
    let result = if flag("--uninstall") {
        uninstall()
    } else {
        install()
    };
    let code = match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    };
    if !flag("--no-pause") {
        print!("\nPress Enter to close.");
        let _ = io::stdout().flush();
        let _ = io::stdin().lock().lines().next();
    }
    code
}
