//! The command line of `wrap-client` (clap), output in text or `--json` mode, and exit codes.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use clap::{ArgAction, Args, Parser, Subcommand, ValueEnum};
use serde_json::{json, Value};
use wrap_client::body::{Command, ExecSpec, Shell, Stdin};
use wrap_client::client::{BufferSink, Client, ClientOptions, ExecResult, OutputSink};
use wrap_client::codepage::{self, StreamDecoder};
use wrap_client::creds::{read_access, Credential, CredentialSource};
use wrap_client::enroll::{self, EnrollOptions, KeyAlgorithm, KeyStore, TokenInfo};
use wrap_client::error::{ErrorKind, Result, WrapError};
use wrap_client::profile::{self, Profile};
use wrap_client::session_file::SessionFile;
use wrap_client::transport::{split_addr, uri_name, Endpoint, Mode};
use wrap_client::trust::{HostTrust, TrustMaterial};

/// WRAP agent client: the wire protocol, mTLS and enrollment contract of the WrapClient module,
/// without PowerShell.
#[derive(Debug, Parser)]
#[command(name = "wrap-client", version, about, long_about = None)]
pub struct Cli {
    #[command(flatten)]
    g: Global,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ModeArg {
    Listen,
    Relay,
    Wait,
}

#[derive(Debug, Args)]
struct Global {
    /// Listen mode: the host's address (host:port, default port 9727) or wrap://host/<name>.
    /// Relay and wait mode: wrap://host/<name>.
    #[arg(long, global = true)]
    host: Option<String>,
    /// The host URI the host certificate must carry (wrap://host/<name>).
    #[arg(long, global = true, conflicts_with = "host_name")]
    host_uri: Option<String>,
    /// The host's <name> (same as --host-uri wrap://host/<name>).
    #[arg(long, global = true)]
    host_name: Option<String>,
    /// listen (default), relay or wait (direct dial: the host dials this agent).
    #[arg(long, global = true, value_enum)]
    mode: Option<ModeArg>,
    /// Relay mode: the relay's address (host:port, default port 9728).
    #[arg(long, global = true)]
    relay: Option<String>,
    /// Relay mode: wrap://relay/<name> of the relay certificate.
    #[arg(long, global = true)]
    relay_uri: Option<String>,
    /// Relay leaf fingerprints (SHA-256 hex); repeatable.
    #[arg(long, global = true)]
    relay_pin: Vec<String>,
    /// Wait mode: the port to accept the host's dial on.
    #[arg(long, global = true)]
    listen_port: Option<u16>,
    /// Directory with root.crt, hosts-ca.crt and (relay mode) relays-ca.crt.
    #[arg(long, global = true)]
    trust_root: Option<PathBuf>,
    /// root.crt (PEM), instead of --trust-root.
    #[arg(long, global = true)]
    root: Option<PathBuf>,
    /// hosts-ca.crt (PEM), instead of --trust-root.
    #[arg(long, global = true)]
    hosts_ca: Option<PathBuf>,
    /// relays-ca.crt (PEM), instead of --trust-root.
    #[arg(long, global = true)]
    relays_ca: Option<PathBuf>,
    /// Host leaf fingerprints (SHA-256 hex); repeatable.
    #[arg(long, global = true)]
    host_pin: Vec<String>,
    /// SHA-1 thumbprint of the agent certificate in Cert:\CurrentUser\My (CNG key).
    #[arg(long, global = true)]
    cert_thumbprint: Option<String>,
    /// With --cert-thumbprint: LocalMachine\My instead of CurrentUser\My.
    #[arg(long, global = true)]
    machine_store: bool,
    /// Agent certificate PEM (with --key).
    #[arg(long, global = true, requires = "key")]
    cert: Option<PathBuf>,
    /// Agent PKCS#8 private key PEM (with --cert).
    #[arg(long, global = true, requires = "cert")]
    key: Option<PathBuf>,
    /// Access file from the host (`wrapd key new` / `wrapd key add`): address, host key and,
    /// in a .wrapkey file, the private key. Also read from WRAP_ACCESS.
    #[arg(long, global = true, conflicts_with_all = ["cert", "cert_thumbprint", "trust_root", "root", "hosts_ca", "connection"])]
    access: Option<PathBuf>,
    /// The agent's own private key, whose public half the host accepted (`wrapd key add`): an
    /// OpenSSH (~/.ssh/id_ed25519) or PKCS#8 file. Also read from WRAP_IDENTITY.
    #[arg(long, global = true, conflicts_with_all = ["cert", "cert_thumbprint"])]
    identity: Option<PathBuf>,
    /// The host's key fingerprint (`wrapd status` on the host), when there is no access file.
    #[arg(long, global = true, conflicts_with_all = ["trust_root", "root", "hosts_ca"])]
    host_key: Option<String>,
    /// Connection profile to read (default %LOCALAPPDATA%\WRAP\connection.json when no --host).
    #[arg(long, global = true)]
    connection: Option<PathBuf>,
    /// One JSON object on stdout per command; nothing else on stdout.
    #[arg(long, global = true)]
    json: bool,
    /// hello.label, and the default execute label.
    #[arg(long, global = true)]
    label: Option<String>,
    /// Retries of a retryable failure (17.1 rule 2).
    #[arg(long, global = true, default_value_t = 5)]
    max_retries: u32,
    /// Overall time limit of the command in seconds (enroll: how long to wait for the approval,
    /// default 900; wait mode: also how long to wait for the dial, default 60).
    #[arg(long, global = true)]
    timeout: Option<u64>,
    /// Session state file: resume the session it names and keep it open (detached) afterwards.
    #[arg(long, global = true)]
    session: Option<PathBuf>,
    /// Diagnostics on stderr (-vv: frame trace).
    #[arg(short, long, global = true, action = ArgAction::Count)]
    verbose: u8,
    /// The command line held a `--` (exec: the command after it is sent as is).
    #[arg(skip)]
    separator: bool,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Pair this agent with a host (5.10): prints the token for `wrapd pair approve`.
    Enroll(EnrollArgs),
    /// Make a key pair for `--identity`: writes <file> (private, keep it here) and <file>.pub
    /// (give it to the host: `wrapd key add <name> --public-key <file>.pub`).
    Keygen {
        /// The private key file to create.
        file: PathBuf,
    },
    /// Open a session and print the hello result.
    Hello,
    /// Run a program on the host (execute).
    Exec(ExecArgs),
    /// Output of a job started with --no-wait (stream_output; needs --session).
    Output(OutputArgs),
    /// Write to the stdin of a --stdin-stream job (write_stdin; needs --session).
    Stdin(StdinArgs),
    /// Read a remote file (read_file).
    Get(GetArgs),
    /// Write a remote file (write_file).
    Put(PutArgs),
    /// List processes (list_processes; default scope: this session only).
    Ps(PsArgs),
    /// Kill a process or a job (kill_process).
    Kill(KillArgs),
    /// Heartbeat round trip.
    Ping,
    /// End the session (with --session) or probe the host (connect, hello, goodbye).
    Goodbye,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum KeyAlgArg {
    Ecdsa,
    Rsa,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum KeyStoreArg {
    Cng,
    File,
}

#[derive(Debug, Args)]
struct EnrollArgs {
    /// Agent name (wrap://agent/<name>); default: the computer name, sanitised.
    #[arg(long)]
    name: Option<String>,
    /// Seconds between enroll_poll requests.
    #[arg(long, default_value_t = 3)]
    poll_seconds: u64,
    /// Key algorithm.
    #[arg(long, value_enum, default_value_t = KeyAlgArg::Ecdsa)]
    key_algorithm: KeyAlgArg,
    /// cng (default on Windows: non-exportable key, certificate in Cert:\CurrentUser\My) or
    /// file (<out>\<name>.crt and <name>.key, current user only).
    #[arg(long, value_enum)]
    key_store: Option<KeyStoreArg>,
    /// Directory for --key-store file.
    #[arg(long)]
    out: Option<PathBuf>,
    /// Write or update a connection profile (default %LOCALAPPDATA%\WRAP\connection.json).
    #[arg(long, num_args = 0..=1)]
    save_connection: Option<Option<PathBuf>>,
    /// CNG key container name (default `WRAP agent <name> <random>`).
    #[arg(long, hide = true)]
    key_name: Option<String>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ShellArg {
    Cmd,
    Powershell,
    Pwsh,
}

#[derive(Debug, Args)]
struct ExecArgs {
    /// Program (absolute path or bare allowlisted name), sent verbatim.
    #[arg(long, conflicts_with = "shell")]
    program: Option<String>,
    /// One argument (repeatable, in order).
    #[arg(long = "arg", allow_hyphen_values = true)]
    args: Vec<String>,
    /// Verbatim argument part of the command line (instead of --arg).
    #[arg(long, conflicts_with = "args")]
    raw_cmdline: Option<String>,
    /// Run COMMAND through cmd, powershell or pwsh with UTF-8 output (17.7).
    #[arg(long, value_enum)]
    shell: Option<ShellArg>,
    /// Working directory on the host.
    #[arg(long)]
    cwd: Option<String>,
    /// Environment variable NAME=VALUE (repeatable).
    #[arg(long = "env")]
    env: Vec<String>,
    /// run_as: runner, restricted, service or user:<name>.
    #[arg(long)]
    run_as: Option<String>,
    /// elevated (only with user:<name>).
    #[arg(long)]
    elevated: bool,
    /// Wall-clock limit of the job in seconds (timeout_ms).
    #[arg(long)]
    exec_timeout: Option<u64>,
    /// Text for stdin, encoded with the declared code page.
    #[arg(long, conflicts_with_all = ["stdin_file", "stdin_stream"])]
    stdin_text: Option<String>,
    /// File whose bytes are sent to stdin as is.
    #[arg(long, conflicts_with = "stdin_stream")]
    stdin_file: Option<PathBuf>,
    /// Keep stdin open for `stdin` (implies --no-wait; needs --session).
    #[arg(long)]
    stdin_stream: bool,
    /// Code page the program writes (default: the host's OEM code page; 65001 under --shell).
    #[arg(long)]
    codepage: Option<u32>,
    /// max_output_bytes.
    #[arg(long)]
    max_output_bytes: Option<u64>,
    /// Return once the job started (needs --session).
    #[arg(long)]
    no_wait: bool,
    /// JSON mode: add stdout_base64 / stderr_base64.
    #[arg(long)]
    binary: bool,
    /// Print the request body (and its argument digest) instead of sending it.
    #[arg(long, hide = true)]
    dry_run: bool,
    /// The command line for --shell. Everything from its first word on is sent to the remote
    /// shell, so options (--json, --session, --timeout, ...) must come before it; a global
    /// option name after it is refused unless `--` precedes the command
    /// (`exec --shell cmd -- echo --json` sends `echo --json`).
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    command: Vec<String>,
}

#[derive(Debug, Args)]
struct OutputArgs {
    /// The job id printed by exec --no-wait.
    job_id: String,
    /// Wait for the job's exit.
    #[arg(long)]
    follow: bool,
    /// Replay from the first retained output instead of the stored cursor.
    #[arg(long)]
    from_start: bool,
    /// JSON mode: add stdout_base64 / stderr_base64.
    #[arg(long)]
    binary: bool,
}

#[derive(Debug, Args)]
struct StdinArgs {
    /// The job id.
    job_id: String,
    /// Text, encoded with the job's declared code page.
    #[arg(long, conflicts_with = "file")]
    text: Option<String>,
    /// Append CRLF to --text.
    #[arg(long, requires = "text")]
    newline: bool,
    /// Send this file's bytes as is.
    #[arg(long)]
    file: Option<PathBuf>,
    /// Close stdin after the data (or alone).
    #[arg(long)]
    close: bool,
}

#[derive(Debug, Args)]
struct GetArgs {
    /// Remote path.
    remote: String,
    /// Local file, or `-` for stdout.
    local: String,
    /// Byte offset.
    #[arg(long, default_value_t = 0)]
    offset: u64,
    /// Bytes to read (default: to EOF).
    #[arg(long)]
    length: Option<u64>,
    /// Bytes per chunk event (1..1048576).
    #[arg(long, default_value_t = 262_144)]
    chunk_bytes: u64,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum PutMode {
    CreateNew,
    Overwrite,
    Append,
}

#[derive(Debug, Args)]
struct PutArgs {
    /// Local file.
    local: PathBuf,
    /// Remote path.
    remote: String,
    /// create-new (default; fails if the target exists), overwrite or append. (Named
    /// --write-mode because --mode is the global connection mode.)
    #[arg(long = "write-mode", value_enum, default_value_t = PutMode::CreateNew)]
    write_mode: PutMode,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ScopeArg {
    Session,
    All,
}

#[derive(Debug, Args)]
struct PsArgs {
    /// session (default: only this session's processes) or all.
    #[arg(long, value_enum, default_value_t = ScopeArg::Session)]
    scope: ScopeArg,
    /// Image name glob.
    #[arg(long)]
    name: Option<String>,
    /// One pid.
    #[arg(long)]
    pid: Option<u64>,
    /// Include command lines (policy cmdline_in_list).
    #[arg(long)]
    cmdline: bool,
}

#[derive(Debug, Args)]
struct KillArgs {
    /// Process id (its start time is looked up first as the guard).
    #[arg(long, conflicts_with = "job", required_unless_present = "job")]
    pid: Option<u64>,
    /// Job id of this session (needs --session).
    #[arg(long)]
    job: Option<String>,
    /// Scope for the --pid lookup.
    #[arg(long, value_enum, default_value_t = ScopeArg::Session)]
    scope: ScopeArg,
    /// Kill only the process, not its descendants.
    #[arg(long)]
    no_tree: bool,
}

fn scope_str(s: ScopeArg) -> &'static str {
    match s {
        ScopeArg::Session => "session",
        ScopeArg::All => "all",
    }
}

/// Exit code of text-mode `exec` for a client-side failure (like ssh).
const EXEC_CLIENT_FAILURE: i32 = 255;

/// What a command produced.
struct Outcome {
    json: Value,
    text: Option<String>,
    exit: i32,
}

impl Outcome {
    fn ok(json: Value, text: impl Into<String>) -> Outcome {
        Outcome {
            json,
            text: Some(text.into()),
            exit: 0,
        }
    }
}

/// Entry point; returns the process exit code.
pub fn main() -> i32 {
    let argv: Vec<String> = std::env::args().collect();
    let json_requested = argv.iter().any(|a| a == "--json");
    let mut cli = match Cli::try_parse_from(&argv) {
        Ok(c) => c,
        Err(e) => {
            use clap::error::ErrorKind as K;
            if matches!(e.kind(), K::DisplayHelp | K::DisplayVersion) {
                let _ = e.print();
                return 0;
            }
            if json_requested {
                println!(
                    "{}",
                    WrapError::usage(clap_message(&e.to_string())).to_json()
                );
            } else {
                let _ = e.print();
            }
            return 2;
        }
    };
    cli.g.separator = argv.iter().skip(1).any(|a| a == "--");
    wrap_client::set_verbosity(cli.g.verbose);
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("wrap-client: cannot start the runtime: {e}");
            return 3;
        }
    };
    let json_mode = cli.g.json;
    let is_text_exec = !json_mode && matches!(cli.cmd, Cmd::Exec(_));
    let result = rt.block_on(async move {
        // Boxed: the command's future is large, and block_on polls it on the main thread's stack.
        let fut = Box::pin(run(&cli));
        if matches!(cli.cmd, Cmd::Enroll(_)) {
            // Ctrl+C drops the enrollment; its key guard deletes the key (--timeout is how long
            // to wait for the approval, applied inside).
            return limited(None, fut).await;
        }
        // Every other command: `run` applies --timeout and Ctrl+C to the connection and the
        // verb only, so that what follows still runs when the command is cut short: the
        // session file is rewritten (--session), or the session is ended with goodbye.
        fut.await
    });
    rt.shutdown_timeout(Duration::from_millis(500));
    match result {
        Ok(o) => {
            if json_mode {
                println!("{}", o.json);
            } else if let Some(t) = o.text.filter(|t| !t.is_empty()) {
                println!("{t}");
            }
            o.exit
        }
        Err(e) => {
            if json_mode {
                println!("{}", e.to_json());
            } else {
                eprintln!("wrap-client: {} [{}]", e.message, e.code);
            }
            if is_text_exec {
                EXEC_CLIENT_FAILURE
            } else {
                e.exit_code()
            }
        }
    }
}

/// The `message` of the JSON usage error for a clap error: every non-empty line before
/// `Usage:` (the missing or unexpected arguments are on the lines after the first), joined,
/// within the 1 024-character cap of `err.message`.
fn clap_message(rendered: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for line in rendered.lines() {
        let t = line.trim();
        if t.starts_with("Usage:") || t.starts_with("For more information") {
            break;
        }
        if !t.is_empty() {
            parts.push(t.trim_start_matches("error: "));
        }
    }
    let mut msg = parts.join(" ");
    if msg.is_empty() {
        msg = "usage error".to_owned();
    }
    if msg.len() > 1024 {
        let mut cut = 1021;
        while !msg.is_char_boundary(cut) {
            cut -= 1;
        }
        msg.truncate(cut);
        msg.push_str("...");
    }
    msg
}

/// How long the cleanup after a command (goodbye, or a reconnect to say it) may take.
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(5);

fn command_timeout(g: &Global) -> Option<Duration> {
    g.timeout.map(Duration::from_secs)
}

/// Runs `fut` under the command's `--timeout` and Ctrl+C (exit codes 8 and 130).
async fn limited<T>(
    timeout: Option<Duration>,
    fut: impl std::future::Future<Output = Result<T>>,
) -> Result<T> {
    let fut = async {
        match timeout {
            Some(t) => tokio::time::timeout(t, fut).await.unwrap_or_else(|_| {
                Err(WrapError::new(
                    ErrorKind::Timeout,
                    "timeout",
                    format!("wrap: the command did not finish within {} s", t.as_secs()),
                ))
            }),
            None => fut.await,
        }
    };
    tokio::select! {
        r = fut => r,
        _ = tokio::signal::ctrl_c() => Err(WrapError::new(ErrorKind::Interrupted, "interrupted", "wrap: interrupted")),
    }
}

fn host_uri_from_name(name: &str) -> Result<String> {
    let uri = format!("wrap://host/{name}");
    uri_name(&uri)?;
    Ok(uri)
}

fn is_ip(s: &str) -> bool {
    s.parse::<std::net::IpAddr>().is_ok()
}

/// The connection settings from the options and, where they say nothing, the profile.
struct Settings {
    mode: Mode,
    host_uri: String,
    trust: HostTrust,
    cred: Option<CredentialSource>,
    profile: Option<Profile>,
}

fn load_profile(g: &Global) -> Result<Option<Profile>> {
    if let Some(p) = &g.connection {
        return Profile::load(p).map(Some);
    }
    if let Some(p) = std::env::var_os("WRAP_CONNECTION").filter(|v| !v.is_empty()) {
        return Profile::load(Path::new(&p)).map(Some);
    }
    if g.host.is_none() && g.relay.is_none() && g.mode != Some(ModeArg::Wait) {
        if let Some(p) = profile::default_path().filter(|p| p.is_file()) {
            wrap_client::diag(&format!("using the connection profile {}", p.display()));
            return Profile::load(&p).map(Some);
        }
    }
    Ok(None)
}

fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// The settings of an access-key connection (5.12), when the options ask for one. The
/// environment counts only when the command line names no other way to connect.
fn access_settings(g: &Global) -> Result<Option<Settings>> {
    let other_way = g.connection.is_some()
        || g.cert.is_some()
        || g.cert_thumbprint.is_some()
        || g.trust_root.is_some()
        || g.root.is_some()
        || g.hosts_ca.is_some();
    let from_env = |name| if other_way { None } else { env_path(name) };
    let asked = g.access.is_some() || g.identity.is_some() || g.host_key.is_some();
    // With --host and no access option this is the certificate way, whatever is in WRAP_ACCESS.
    let access_path = g.access.clone().or_else(|| {
        (g.host.is_none())
            .then(|| from_env("WRAP_ACCESS"))
            .flatten()
    });
    if access_path.is_none() && !asked {
        return Ok(None);
    }
    if g.mode.is_some_and(|m| m != ModeArg::Listen) || g.relay.is_some() {
        return Err(WrapError::usage(
            "wrap: access keys reach the host directly (--mode listen); relay and wait mode need certificates",
        ));
    }
    let identity = g.identity.clone().or_else(|| from_env("WRAP_IDENTITY"));
    let file = access_path.as_deref().map(read_access).transpose()?;
    let host_key = match (&g.host_key, &file) {
        (Some(k), _) => {
            let k = k.trim().to_ascii_lowercase();
            if !wrap_proto::keys::is_key_fp(&k) {
                return Err(WrapError::usage(
                    "wrap: --host-key is the 64-digit key fingerprint `wrapd status` prints on the host",
                ));
            }
            k
        }
        (None, Some(f)) => f.host.key.clone(),
        (None, None) => String::new(),
    };
    let named = match (&g.host_uri, &g.host_name) {
        (Some(u), _) => {
            uri_name(u)?;
            Some(u.clone())
        }
        (None, Some(n)) => Some(host_uri_from_name(n)?),
        (None, None) => file.as_ref().map(|f| f.host.uri.clone()),
    };
    let mode = match (&g.host, &file) {
        (Some(h), _) => Mode::Listen { addr: h.clone() },
        (None, Some(f)) => Mode::AnyOf {
            addrs: f.host.addresses.clone(),
        },
        (None, None) => {
            return Err(WrapError::usage(
                "wrap: no host: pass --access <file>, or --host <addr:port>",
            ))
        }
    };
    let check_uri = named.is_some();
    let host_uri = match (named, &mode) {
        (Some(u), _) => u,
        // The key says who the host is; this is only a label for the session file.
        (None, Mode::Listen { addr }) => {
            let (h, _) = split_addr(addr, 9727)?;
            host_uri_from_name(&h.replace(':', "-"))?
        }
        (None, _) => return Err(WrapError::usage("wrap: no host")),
    };
    let cred =
        match (identity, access_path, &file) {
            (Some(k), _, _) => Some(CredentialSource::Identity(k)),
            (None, Some(p), Some(_)) => Some(CredentialSource::AccessFile(p)),
            _ => return Err(WrapError::usage(
                "wrap: no private key: pass --identity <file>, or an access file that holds one",
            )),
        };
    Ok(Some(Settings {
        mode,
        host_uri,
        trust: HostTrust::Key {
            fp: host_key,
            check_uri,
        },
        cred,
        profile: None,
    }))
}

fn run_keygen(file: &Path) -> Result<Outcome> {
    let mut public_name = file.as_os_str().to_owned();
    public_name.push(".pub");
    let public_path = PathBuf::from(public_name);
    if file.exists() || public_path.exists() {
        return Err(WrapError::usage(format!(
            "wrap: {} or its .pub already exists; nothing was written",
            file.display()
        )));
    }
    let failed = |e: String| WrapError::usage(format!("wrap: cannot make the key: {e}"));
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|e| failed(e.to_string()))?;
    let public = wrap_proto::keys::PublicKey::from_spki(&key.public_key_der()).map_err(failed)?;
    enroll::write_private_file(file, key.serialize_pem().as_bytes())?;
    std::fs::write(&public_path, public.to_pem())
        .map_err(|e| failed(format!("{}: {e}", public_path.display())))?;
    Ok(Outcome::ok(
        json!({"ok": true, "private_key": file, "public_key": public_path, "fp": public.fp()}),
        format!(
            "private key: {} (keep it on this machine)\npublic key:  {}\n\nOn the host: wrapd key add <name> --public-key <the .pub file>",
            file.display(),
            public_path.display()
        ),
    ))
}

fn settings(g: &Global, for_enroll: bool) -> Result<Settings> {
    if !for_enroll {
        if let Some(s) = access_settings(g)? {
            return Ok(s);
        }
    } else if g.access.is_some() || g.identity.is_some() || g.host_key.is_some() {
        return Err(WrapError::usage(
            "wrap: enroll pairs a certificate; with an access key there is nothing to enroll",
        ));
    }
    let profile = load_profile(g)?;
    let p = profile.clone().unwrap_or_default();
    let mode_arg = g.mode.unwrap_or(
        if profile.as_ref().is_some_and(|p| p.relay) && g.host.is_none() {
            ModeArg::Relay
        } else {
            ModeArg::Listen
        },
    );
    if for_enroll && mode_arg != ModeArg::Listen {
        return Err(WrapError::usage(
            "wrap: enroll always goes to the host's own listen port (--mode listen)",
        ));
    }
    let host_is_uri = g.host.as_deref().is_some_and(|h| h.starts_with("wrap://"));
    // The expected host URI.
    let host_uri = if let Some(u) = &g.host_uri {
        uri_name(u)?;
        u.clone()
    } else if let Some(n) = &g.host_name {
        host_uri_from_name(n)?
    } else if host_is_uri {
        let u = g.host.clone().unwrap_or_default();
        uri_name(&u)?;
        u
    } else if !p.host_name.is_empty() && g.host.is_none() {
        host_uri_from_name(&p.host_name)?
    } else if let Some(h) = &g.host {
        let (name, _) = split_addr(h, 9727)?;
        if is_ip(&name) || !wrap_proto::uri::is_valid_name(&name) {
            return Err(WrapError::usage(format!(
                "wrap: cannot derive the host's wrap:// URI from '{h}'; pass --host-uri wrap://host/<name> or --host-name"
            )));
        }
        host_uri_from_name(&name)?
    } else {
        return Err(WrapError::usage(
            "wrap: no host: pass --host (and --host-uri), or set up a connection profile",
        ));
    };
    if !host_uri.starts_with("wrap://host/") {
        return Err(WrapError::usage(format!(
            "wrap: '{host_uri}' is not a wrap://host/ URI"
        )));
    }
    let mode = match mode_arg {
        ModeArg::Listen => {
            let addr = match &g.host {
                Some(h) if host_is_uri => format!("{}:9727", uri_name(h)?),
                Some(h) => h.clone(),
                None if !p.address.is_empty() => {
                    if p.address.contains(':') && !p.address.starts_with('[') {
                        format!("[{}]:{}", p.address, p.port)
                    } else {
                        format!("{}:{}", p.address, p.port)
                    }
                }
                None => {
                    return Err(WrapError::usage(
                        "wrap: listen mode needs --host <addr:port> (or a connection profile)",
                    ))
                }
            };
            Mode::Listen { addr }
        }
        ModeArg::Relay => {
            let addr = match &g.relay {
                Some(r) => r.clone(),
                None if !p.relay_address.is_empty() => {
                    format!("{}:{}", p.relay_address, p.relay_port)
                }
                None => {
                    return Err(WrapError::usage(
                        "wrap: relay mode needs --relay <addr:port>",
                    ))
                }
            };
            let relay_uri = if let Some(u) = &g.relay_uri {
                u.clone()
            } else if !p.relay_name.is_empty() && g.relay.is_none() {
                format!("wrap://relay/{}", p.relay_name)
            } else {
                let (name, _) = split_addr(&addr, 9728)?;
                if is_ip(&name) || !wrap_proto::uri::is_valid_name(&name) {
                    return Err(WrapError::usage(format!(
                        "wrap: cannot derive the relay's wrap:// URI from '{addr}'; pass --relay-uri wrap://relay/<name>"
                    )));
                }
                format!("wrap://relay/{name}")
            };
            uri_name(&relay_uri)?;
            if !relay_uri.starts_with("wrap://relay/") {
                return Err(WrapError::usage(format!(
                    "wrap: '{relay_uri}' is not a wrap://relay/ URI"
                )));
            }
            Mode::Relay {
                addr,
                relay_uri,
                pins: g.relay_pin.clone(),
            }
        }
        ModeArg::Wait => Mode::Wait {
            port: g
                .listen_port
                .ok_or_else(|| WrapError::usage("wrap: --mode wait needs --listen-port"))?,
            accept_timeout: Duration::from_secs(g.timeout.unwrap_or(60)),
        },
    };
    let relay = matches!(mode, Mode::Relay { .. });
    let trust = if let Some(dir) = &g.trust_root {
        TrustMaterial::from_dir(dir, relay)?
    } else if g.root.is_some() || g.hosts_ca.is_some() {
        let root = g
            .root
            .as_deref()
            .ok_or_else(|| WrapError::usage("wrap: --root is required with --hosts-ca"))?;
        let hosts = g
            .hosts_ca
            .as_deref()
            .ok_or_else(|| WrapError::usage("wrap: --hosts-ca is required with --root"))?;
        TrustMaterial::from_files(root, hosts, g.relays_ca.as_deref(), relay)?
    } else if !p.trust_dir.is_empty() {
        TrustMaterial::from_dir(Path::new(&p.trust_dir), relay)?
    } else {
        return Err(WrapError::usage(
            "wrap: no trust material: pass --trust-root <dir> (or --root and --hosts-ca)",
        ));
    };
    let cred = match (&g.cert_thumbprint, &g.cert, &g.key) {
        (Some(_), Some(_), _) => {
            return Err(WrapError::usage(
                "wrap: give either --cert-thumbprint or --cert/--key, not both",
            ))
        }
        (Some(t), None, _) => Some(CredentialSource::Store {
            thumbprint: t.clone(),
            machine: g.machine_store,
        }),
        (None, Some(c), Some(k)) => Some(CredentialSource::Files {
            cert: c.clone(),
            key: k.clone(),
        }),
        _ if !p.certificate_thumbprint.is_empty() => Some(CredentialSource::Store {
            thumbprint: p.certificate_thumbprint.clone(),
            machine: false,
        }),
        _ if !p.certificate_file.is_empty() => Some(CredentialSource::Files {
            cert: PathBuf::from(&p.certificate_file),
            key: PathBuf::from(&p.key_file),
        }),
        _ => None,
    };
    Ok(Settings {
        mode,
        host_uri,
        trust: Arc::new(trust).into(),
        cred,
        profile,
    })
}

fn needs_session(cmd: &Cmd) -> Option<&'static str> {
    match cmd {
        Cmd::Exec(a) if a.no_wait => Some("exec --no-wait"),
        Cmd::Exec(a) if a.stdin_stream => Some("exec --stdin-stream"),
        Cmd::Output(_) => Some("output"),
        Cmd::Stdin(_) => Some("stdin"),
        Cmd::Kill(a) if a.job.is_some() => Some("kill --job"),
        _ => None,
    }
}

async fn run(cli: &Cli) -> Result<Outcome> {
    let g = &cli.g;
    if let Cmd::Enroll(a) = &cli.cmd {
        return run_enroll(g, a).await;
    }
    if let Cmd::Keygen { file } = &cli.cmd {
        return run_keygen(file);
    }
    if let Cmd::Exec(a) = &cli.cmd {
        if a.dry_run {
            return exec_dry_run(g, a);
        }
    }
    if let Some(what) = needs_session(&cli.cmd) {
        if g.session.is_none() {
            return Err(WrapError::usage(format!(
                "wrap: {what} needs --session <file>: the job outlives this command"
            )));
        }
    }
    // Local checks of the command's own arguments come before any connection.
    let spec = match &cli.cmd {
        Cmd::Exec(a) => Some(exec_spec(a, g.separator)?),
        Cmd::Put(a) if !a.local.is_file() => {
            return Err(WrapError::usage(format!(
                "wrap: {} is not a file",
                a.local.display()
            )))
        }
        Cmd::Get(a) if a.chunk_bytes == 0 || a.chunk_bytes > 1_048_576 => {
            return Err(WrapError::usage("wrap: --chunk-bytes must be 1..1048576"))
        }
        Cmd::Stdin(a) if a.text.is_none() && a.file.is_none() && !a.close => {
            return Err(WrapError::usage(
                "wrap: stdin needs --text, --file or --close",
            ))
        }
        _ => None,
    };
    let s = settings(g, false)?;
    let source = s.cred.clone().ok_or_else(|| {
        WrapError::usage(
            "wrap: no agent credential: pass --access <file>, or --cert-thumbprint or --cert/--key",
        )
    })?;
    let credential = Credential::load(&source)?;
    let mut session = match &g.session {
        Some(p) => Some(SessionFile::open(p)?),
        None => None,
    };
    let label = g
        .label
        .clone()
        .or_else(|| session.as_ref().map(|f| f.data.label.clone()))
        .unwrap_or_default();
    let mut client = Client::new(ClientOptions {
        endpoint: Endpoint {
            mode: s.mode.clone(),
            host_uri: s.host_uri.clone(),
            host_pins: g.host_pin.clone(),
            trust: s.trust.clone(),
            credential: Some(credential),
        },
        client_id: wrap_client::client_id(),
        label: label.clone(),
        max_retries: g.max_retries,
    });
    let mut requested_resume = false;
    if let Some(f) = &session {
        if f.data.sid.is_some() {
            if !f.data.host_uri.is_empty() && f.data.host_uri != s.host_uri {
                return Err(WrapError::usage(format!(
                    "wrap: the session file {} belongs to {}, not {}",
                    f.path().display(),
                    f.data.host_uri,
                    s.host_uri
                )));
            }
            client.state.sid = f.data.sid.clone();
            client.state.cursors = f.data.cursors.clone();
            client.state.jobs = f.data.jobs.clone();
            requested_resume = true;
        }
    }
    if matches!(cli.cmd, Cmd::Goodbye) && session.as_ref().is_some_and(|f| f.data.sid.is_none()) {
        // Nothing to end: no session was ever opened through this file.
        let f = session.take().expect("session");
        let path = f.path().display().to_string();
        f.remove()?;
        return Ok(Outcome::ok(
            json!({"ok": true, "ended": false, "session": {"file": path}}),
            "no session to end",
        ));
    }
    let old_cursors = client.state.cursors.clone();
    let old_jobs: std::collections::BTreeSet<String> = client.state.jobs.keys().cloned().collect();
    let work = Box::pin(async {
        let resumed = client.connect().await?;
        let lost = requested_resume && !resumed;
        if lost {
            // The old session is gone (grace expired, host restart): so are its jobs.
            client.state.cursors.clear();
            client.state.jobs.clear();
            wrap_client::diag("the session could not be resumed; a fresh one was opened");
        }
        let result = verb(cli, spec.as_ref(), &mut client).await;
        Ok((resumed, lost, result))
    });
    // --timeout and Ctrl+C stop the connection and the verb only, never what follows: with
    // --session the file is still rewritten (and the connection detached), so the session, a
    // job this command started and the cursors are not lost; without it the session is still
    // ended with goodbye (and close_notify), so its jobs end now and it does not linger
    // detached for grace_ms counting against max_sessions (17.9, 17.1 rule 12).
    let (resumed, lost, result, cut) =
        match limited(command_timeout(g), async { Ok(work.await) }).await {
            Ok(r) => {
                let (resumed, lost, result) = r?;
                (resumed, lost, result, None)
            }
            Err(e) => {
                let resumed = client.hello().is_some_and(|h| h.resumed);
                let lost = requested_resume && client.hello().is_some() && !resumed;
                (resumed, lost, Err(e.clone()), Some(e))
            }
        };

    // End of the invocation.
    let ended = matches!(cli.cmd, Cmd::Goodbye) && result.is_ok();
    match session {
        Some(mut f) => {
            if ended {
                let path = f.path().display().to_string();
                f.remove()?;
                let mut o = result?;
                o.json["session"] = json!({"file": path, "ended": true});
                return Ok(o);
            }
            let failure = result.as_ref().err().cloned();
            if g.json && failure.is_some() {
                // A failed command (cut short or not) printed none of the output that arrived:
                // keep the cursors where they were, so the next `output` delivers it (a new
                // job starts from 0). 17.9: never advance a cursor past unprinted output.
                for (job, c) in client.state.cursors.iter_mut() {
                    *c = old_cursors.get(job).copied().unwrap_or_default();
                }
            }
            if client.is_connected() {
                client.detach_connection().await;
            }
            let gone = client.state.unusable.is_some();
            let hello = client.hello().cloned();
            f.data.host_uri = s.host_uri.clone();
            f.data.label = label;
            f.data.sid = if gone { None } else { client.state.sid.clone() };
            f.data.cursors = if gone {
                Default::default()
            } else {
                client.state.cursors.clone()
            };
            f.data.jobs = if gone {
                Default::default()
            } else {
                client.state.jobs.clone()
            };
            if let Some(h) = &hello {
                f.data.grace_ms = Some(h.grace_ms);
                f.data.principal = h
                    .body
                    .get("principal")
                    .and_then(|p| p.get("uri"))
                    .and_then(Value::as_str)
                    .map(str::to_owned);
            }
            f.save()?;
            let info = json!({
                "file": f.path().display().to_string(),
                "sid": f.data.sid,
                "resumed": resumed,
                "lost_session": lost || client.state.lost_session,
                "grace_ms": f.data.grace_ms,
            });
            if let Some(e) = failure {
                // The error object, plus the session and the jobs this command started (or was
                // starting, or lost the answer for): they live on in the session and `output`
                // and `kill --job` reach them.
                let started: Vec<&String> = client
                    .state
                    .jobs
                    .keys()
                    .filter(|j| !old_jobs.contains(*j))
                    .collect();
                let mut v = e.to_json();
                v["session"] = info;
                if !started.is_empty() {
                    v["job_ids"] = json!(started);
                }
                if !g.json {
                    eprintln!("wrap-client: {} [{}]", e.message, e.code);
                    for j in &started {
                        eprintln!("wrap-client: job {j} was started in the session; `output {j}` reaches it");
                    }
                }
                let exit = if matches!(cli.cmd, Cmd::Exec(_)) && !g.json {
                    EXEC_CLIENT_FAILURE
                } else {
                    e.exit_code()
                };
                return Ok(Outcome {
                    json: v,
                    text: None,
                    exit,
                });
            }
            let mut o = result?;
            o.json["session"] = info;
            if lost {
                if let Some(t) = o.text.as_mut() {
                    t.push_str("\n(note: the previous session had ended; a fresh one was opened)");
                }
            }
            Ok(o)
        }
        None => {
            if !ended {
                end_one_shot(&mut client, cut.is_some()).await;
            }
            result
        }
    }
}

/// The end of a command without `--session`: goodbye, so the session and its jobs end now. On
/// the open connection when it is intact; otherwise (none, a dead one, a frame cut short by
/// --timeout or Ctrl+C) on a new connection that resumes the session. That second path, and
/// every path after a cut, is bounded by [`CLEANUP_TIMEOUT`]; another Ctrl+C gives up (the
/// session then expires after grace_ms).
async fn end_one_shot(client: &mut Client, cut: bool) {
    let bounded = cut || !client.is_connected();
    let end = async {
        if bounded {
            match tokio::time::timeout(CLEANUP_TIMEOUT, client.end_session("client_disconnect"))
                .await
            {
                Ok(r) => r,
                Err(_) => Err(WrapError::new(
                    ErrorKind::Timeout,
                    "timeout",
                    "wrap: ending the session took too long; it expires after grace_ms",
                )),
            }
        } else {
            client.end_session("client_disconnect").await
        }
    };
    tokio::select! {
        r = end => {
            if let Err(e) = r {
                wrap_client::diag(&format!("goodbye: {e}"));
            }
        }
        _ = tokio::signal::ctrl_c() => {
            wrap_client::diag("interrupted again: the session is left to expire after grace_ms");
        }
    }
}

async fn verb(cli: &Cli, spec: Option<&ExecSpec>, client: &mut Client) -> Result<Outcome> {
    let g = &cli.g;
    match &cli.cmd {
        Cmd::Enroll(_) | Cmd::Keygen { .. } => unreachable!("handled before connecting"),
        Cmd::Hello => {
            let h = client.hello().cloned().expect("connected");
            let mut v = h.body.clone();
            let text = format!(
                "sid {}\nresumed {}\nprincipal {}\nhost {} ({})\ncodepage {}\nheartbeat_ms {}\ngrace_ms {}\nservice_profile {}",
                h.sid,
                h.resumed,
                v["principal"]["uri"].as_str().unwrap_or("?"),
                v["host"]["uri"].as_str().unwrap_or("?"),
                v["host"]["wrapd"].as_str().unwrap_or("?"),
                h.codepage,
                h.heartbeat_ms,
                h.grace_ms,
                v["service_profile"].as_str().unwrap_or("?"),
            );
            v["ok"] = json!(true);
            v["codepage"] = json!(h.codepage);
            Ok(Outcome::ok(v, text))
        }
        Cmd::Exec(a) => {
            let spec = spec.ok_or_else(|| WrapError::usage("wrap: exec without a command"))?;
            exec(g, a, spec, client).await
        }
        Cmd::Output(a) => {
            let mut text_sink = TextSink::default();
            let mut buf = BufferSink::default();
            let sink: &mut dyn OutputSink = if g.json { &mut buf } else { &mut text_sink };
            let r = client
                .stream_output(&a.job_id, a.from_start, a.follow, sink)
                .await?;
            text_sink.finish();
            let mut v = job_json(&r, &buf, a.binary);
            v["state"] = json!(if r.unknown {
                "unknown"
            } else if r.exit.is_some() {
                "completed"
            } else {
                "running"
            });
            // JSON: 0 (6 for an indeterminate outcome), the exit code is in the object. Text:
            // once the job's exit arrived, the remote exit code exactly as text-mode exec
            // reports it; 0 while it is still running or unknown.
            let exit = if g.json {
                if r.indeterminate() {
                    6
                } else {
                    0
                }
            } else if r.exit.is_some() {
                text_exit(&r)
            } else {
                0
            };
            Ok(Outcome {
                json: v,
                text: Some(if r.unknown {
                    format!("job {} is not known to this session", r.job_id)
                } else {
                    String::new()
                }),
                exit,
            })
        }
        Cmd::Stdin(a) => {
            let data = match (&a.text, &a.file) {
                (Some(t), _) => client.encode_stdin_text(&a.job_id, t, a.newline)?,
                (None, Some(f)) => std::fs::read(f).map_err(|e| {
                    WrapError::usage(format!("wrap: cannot read {}: {e}", f.display()))
                })?,
                // `run` refused the call without --text, --file or --close.
                (None, None) => Vec::new(),
            };
            let (written, closed) = client.write_stdin(&a.job_id, &data, a.close).await?;
            Ok(Outcome::ok(
                json!({"ok": true, "job_id": a.job_id, "bytes_written": written, "closed": closed}),
                format!(
                    "{written} bytes written{}",
                    if closed { ", stdin closed" } else { "" }
                ),
            ))
        }
        Cmd::Get(a) => get(g, a, client).await,
        Cmd::Put(a) => {
            let mode = match a.write_mode {
                PutMode::CreateNew => "create_new",
                PutMode::Overwrite => "overwrite",
                PutMode::Append => "append",
            };
            let b = client.write_file(&a.local, &a.remote, mode).await?;
            let v = json!({
                "ok": true,
                "path": b["path"],
                "committed": b["committed"],
                "bytes_written": b["committed_offset"],
                "sha256": b["sha256"],
                "write_id": b["write_id"],
            });
            let text = format!(
                "{} bytes -> {} (sha256 {})",
                b["committed_offset"],
                b["path"].as_str().unwrap_or(&a.remote),
                b["sha256"].as_str().unwrap_or("?")
            );
            Ok(Outcome::ok(v, text))
        }
        Cmd::Ps(a) => {
            let list = client
                .list_processes(scope_str(a.scope), a.name.as_deref(), a.pid, a.cmdline)
                .await?;
            let mut text = format!("{:>7} {:>7} {:<28} {}", "PID", "PPID", "NAME", "JOB");
            for p in &list {
                text.push_str(&format!(
                    "\n{:>7} {:>7} {:<28} {}",
                    p["pid"],
                    p["ppid"],
                    p["name"].as_str().unwrap_or("?"),
                    p["job_id"].as_str().unwrap_or("-")
                ));
                if a.cmdline {
                    if let Some(c) = p["cmdline"].as_str() {
                        text.push_str(&format!("  {c}"));
                    }
                }
            }
            Ok(Outcome::ok(
                json!({"ok": true, "scope": scope_str(a.scope), "processes": list}),
                text,
            ))
        }
        Cmd::Kill(a) => {
            let tree = !a.no_tree;
            let b = match (&a.pid, &a.job) {
                (Some(pid), _) => client.kill_pid(*pid, scope_str(a.scope), tree).await?,
                (None, Some(job)) => client.kill_job(job, tree).await?,
                (None, None) => return Err(WrapError::usage("wrap: kill needs --pid or --job")),
            };
            let text = format!(
                "killed {:?}{}{}",
                b["killed"]
                    .as_array()
                    .map(|a| a.iter().filter_map(Value::as_u64).collect::<Vec<_>>())
                    .unwrap_or_default(),
                if b["already_exited"] == json!(true) {
                    " (already exited)"
                } else {
                    ""
                },
                if b["not_found"] == json!(true) {
                    " (not found)"
                } else {
                    ""
                },
            );
            Ok(Outcome::ok(
                json!({"ok": true, "killed": b["killed"], "already_exited": b["already_exited"], "not_found": b["not_found"]}),
                text,
            ))
        }
        Cmd::Ping => {
            let (b, rtt) = client.heartbeat().await?;
            let ms = u64::try_from(rtt.as_millis()).unwrap_or(u64::MAX);
            Ok(Outcome::ok(
                json!({"ok": true, "rtt_ms": ms, "host_ts": b["ts"], "uptime_ms": b["uptime_ms"],
                       "inflight": b["inflight"], "session_deadline_ms": b["session_deadline_ms"]}),
                format!("rtt {ms} ms"),
            ))
        }
        Cmd::Goodbye => {
            let sid = client.state.sid.clone();
            client.goodbye("client_disconnect").await?;
            Ok(Outcome::ok(
                json!({"ok": true, "sid": sid, "ended": true}),
                "session ended",
            ))
        }
    }
}

/// Text mode: output decoded with the code page the event carries, written as UTF-8.
#[derive(Default)]
struct TextSink {
    out: Option<StreamDecoder>,
    err: Option<StreamDecoder>,
}

impl OutputSink for TextSink {
    fn output(&mut self, channel: &str, bytes: &[u8], cp: u32) {
        let (dec, mut w): (&mut Option<StreamDecoder>, Box<dyn Write>) = if channel == "stderr" {
            (&mut self.err, Box::new(std::io::stderr()))
        } else {
            (&mut self.out, Box::new(std::io::stdout()))
        };
        let d = dec.get_or_insert_with(|| StreamDecoder::new(cp));
        let s = d.push(bytes);
        let _ = w.write_all(s.as_bytes());
        let _ = w.flush();
    }
}

impl TextSink {
    fn finish(&mut self) {
        if let Some(d) = self.out.as_mut() {
            let _ = std::io::stdout().write_all(d.finish().as_bytes());
        }
        if let Some(d) = self.err.as_mut() {
            let _ = std::io::stderr().write_all(d.finish().as_bytes());
        }
        let _ = std::io::stdout().flush();
    }
}

fn job_json(r: &ExecResult, buf: &BufferSink, binary: bool) -> Value {
    let x = r.exit.clone().unwrap_or(Value::Null);
    let mut v = json!({
        "ok": true,
        "job_id": r.job_id,
        "codepage": r.codepage,
        "exit_code": x.get("exit_code").cloned().unwrap_or(Value::Null),
        "reason": x.get("reason").cloned().unwrap_or(Value::Null),
        "duration_ms": x.get("duration_ms").cloned().unwrap_or(Value::Null),
        "stdout": codepage::decode(&buf.stdout, r.codepage),
        "stderr": codepage::decode(&buf.stderr, r.codepage),
        "stdout_bytes": x.get("stdout_bytes").cloned().unwrap_or(Value::Null),
        "stderr_bytes": x.get("stderr_bytes").cloned().unwrap_or(Value::Null),
        "stdout_sha256": x.get("stdout_sha256").cloned().unwrap_or(Value::Null),
        "stderr_sha256": x.get("stderr_sha256").cloned().unwrap_or(Value::Null),
        "truncated": x.get("truncated").cloned().unwrap_or(Value::Null),
        "gap": r.gap,
        "outcome_unknown": r.indeterminate(),
    });
    if let Some(pid) = r.pid {
        v["pid"] = json!(pid);
    }
    if binary {
        let b64 = base64::engine::general_purpose::STANDARD;
        v["stdout_base64"] = json!(b64.encode(&buf.stdout));
        v["stderr_base64"] = json!(b64.encode(&buf.stderr));
    }
    v
}

/// A global option written after the `--shell` command would silently become part of the remote
/// command line (`exec --shell cmd del x --session s.json`): refused unless the command line
/// marked the command with `--`.
fn check_trailing_options(a: &ExecArgs, separator: bool) -> Result<()> {
    if separator {
        return Ok(());
    }
    use clap::CommandFactory;
    let globals: Vec<String> = Cli::command()
        .get_arguments()
        .filter(|x| x.is_global_set())
        .filter_map(|x| x.get_long().map(|l| format!("--{l}")))
        .collect();
    for t in &a.command {
        if let Some(g) = globals
            .iter()
            .find(|g| t == *g || t.starts_with(&format!("{g}=")))
        {
            return Err(WrapError::usage(format!(
                "wrap: '{g}' after the command would be sent to the remote shell as part of the command line; put options before the command, or pass -- before the command to send it as is"
            )));
        }
    }
    Ok(())
}

fn exec_spec(a: &ExecArgs, separator: bool) -> Result<ExecSpec> {
    let command = match (&a.shell, &a.program) {
        (Some(sh), None) => {
            if a.command.is_empty() {
                return Err(WrapError::usage("wrap: --shell needs a COMMAND"));
            }
            check_trailing_options(a, separator)?;
            if !a.args.is_empty() || a.raw_cmdline.is_some() || a.codepage.is_some() {
                return Err(WrapError::usage(
                    "wrap: --arg, --raw-cmdline and --codepage go with --program, not --shell",
                ));
            }
            Command::Shell {
                shell: match sh {
                    ShellArg::Cmd => Shell::Cmd,
                    ShellArg::Powershell => Shell::PowerShell,
                    ShellArg::Pwsh => Shell::Pwsh,
                },
                command: a.command.join(" "),
            }
        }
        (None, Some(p)) => {
            if !a.command.is_empty() {
                return Err(WrapError::usage(
                    "wrap: with --program pass arguments as --arg <a> (repeatable)",
                ));
            }
            Command::Program {
                program: p.clone(),
                args: a.args.clone(),
                raw_cmdline: a.raw_cmdline.clone(),
            }
        }
        _ => {
            return Err(WrapError::usage(
                "wrap: exec needs --program <p> or --shell <shell> <command>",
            ))
        }
    };
    let mut env = BTreeMap::new();
    for kv in &a.env {
        let (k, v) = kv
            .split_once('=')
            .ok_or_else(|| WrapError::usage(format!("wrap: --env '{kv}' is not NAME=VALUE")))?;
        env.insert(k.to_owned(), v.to_owned());
    }
    let stdin = if let Some(t) = &a.stdin_text {
        Stdin::Text(t.clone())
    } else if let Some(f) = &a.stdin_file {
        Stdin::Bytes(
            std::fs::read(f)
                .map_err(|e| WrapError::usage(format!("wrap: cannot read {}: {e}", f.display())))?,
        )
    } else if a.stdin_stream {
        Stdin::Stream
    } else {
        Stdin::None
    };
    let spec = ExecSpec {
        command,
        cwd: a.cwd.clone(),
        env,
        timeout_sec: a.exec_timeout.unwrap_or(0),
        run_as: a.run_as.clone(),
        elevated: a.elevated,
        stdin,
        codepage: a.codepage,
        max_output_bytes: a.max_output_bytes,
        label: None,
    };
    Ok(spec)
}

/// `exec --dry-run`: the request body and payload this call would send (17.7), without
/// connecting. The host code page is taken as `--codepage` (65001 when absent) and the session
/// label as `--label`.
fn exec_dry_run(g: &Global, a: &ExecArgs) -> Result<Outcome> {
    let spec = exec_spec(a, g.separator)?;
    let req = wrap_client::body::execute(
        &spec,
        a.codepage.unwrap_or(codepage::UTF8),
        g.label.as_deref().unwrap_or(""),
    )?;
    let b64 = base64::engine::general_purpose::STANDARD;
    let v = json!({"ok": true, "op": "execute", "body": req.body, "payload_base64": b64.encode(&req.payload),
        "arg_digest": wrap_proto::canonical::arg_digest("execute", &req.body, &req.payload)});
    let text = serde_json::to_string_pretty(&v).unwrap_or_default();
    Ok(Outcome::ok(v, text))
}

async fn exec(g: &Global, a: &ExecArgs, spec: &ExecSpec, client: &mut Client) -> Result<Outcome> {
    let no_wait = a.no_wait || a.stdin_stream;
    let mut text_sink = TextSink::default();
    let mut buf = BufferSink::default();
    let sink: &mut dyn OutputSink = if g.json { &mut buf } else { &mut text_sink };
    let r = client.execute(spec, no_wait, sink).await?;
    text_sink.finish();
    if no_wait {
        let mut v = json!({"ok": true, "job_id": r.job_id, "codepage": r.codepage, "stdin": r.stdin_mode, "running": true});
        if let Some(pid) = r.pid {
            v["pid"] = json!(pid);
        }
        return Ok(Outcome::ok(v, r.job_id.clone()));
    }
    let v = job_json(&r, &buf, a.binary);
    let indeterminate = r.indeterminate();
    if g.json {
        return Ok(Outcome {
            json: v,
            text: None,
            exit: if indeterminate { 6 } else { 0 },
        });
    }
    Ok(Outcome {
        json: v,
        text: None,
        exit: text_exit(&r),
    })
}

/// Text mode (`exec`, and `output` once the exit arrived): the remote exit code like ssh
/// (0..=254; larger NTSTATUS-style codes -> 254; 255 = a client-side failure or an
/// indeterminate outcome, explained on stderr).
fn text_exit(r: &ExecResult) -> i32 {
    if r.indeterminate() {
        eprintln!(
            "wrap-client: job {} ended with reason {}: its side effects are indeterminate; verify before running it again",
            r.job_id,
            r.reason().unwrap_or("?")
        );
        return EXEC_CLIENT_FAILURE;
    }
    let code = r.exit_code().unwrap_or(255);
    i32::try_from(code.min(254)).unwrap_or(254)
}

/// The `.wrap-part` file of a `get`: deleted on drop unless `keep` (set once it was renamed into
/// place). The handle is closed first: Windows cannot delete an open file.
struct PartFile {
    path: PathBuf,
    file: Option<std::fs::File>,
    keep: bool,
}

impl Drop for PartFile {
    fn drop(&mut self) {
        self.file = None;
        if !self.keep {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

async fn get(g: &Global, a: &GetArgs, client: &mut Client) -> Result<Outcome> {
    if a.local == "-" {
        let mut data: Vec<u8> = Vec::new();
        let r = client
            .read_file(&a.remote, a.offset, a.length, a.chunk_bytes, &mut data)
            .await?;
        let mut v = json!({"ok": true, "path": r.info["path"], "size": r.info["size"],
            "mtime_ms": r.info["mtime_ms"], "offset": r.info["offset"], "bytes": r.bytes, "sha256": r.sha256});
        if g.json {
            v["data_base64"] = json!(base64::engine::general_purpose::STANDARD.encode(&data));
            return Ok(Outcome::ok(v, ""));
        }
        let mut out = std::io::stdout();
        let _ = out.write_all(&data);
        let _ = out.flush();
        return Ok(Outcome {
            json: v,
            text: None,
            exit: 0,
        });
    }
    let dest = std::path::absolute(&a.local)
        .map_err(|e| WrapError::usage(format!("wrap: bad destination {}: {e}", a.local)))?;
    let part_path = PathBuf::from(format!("{}.wrap-part", dest.display()));
    let file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&part_path)
        .map_err(|e| {
            WrapError::usage(format!("wrap: cannot create {}: {e}", part_path.display()))
        })?;
    // Removes the partial file on every way out but the rename, including the future being
    // dropped by --timeout or Ctrl+C.
    let mut part = PartFile {
        path: part_path,
        file: Some(file),
        keep: false,
    };
    let f = part.file.as_mut().expect("opened above");
    let r = client
        .read_file(&a.remote, a.offset, a.length, a.chunk_bytes, f)
        .await;
    part.file = None; // closed before the rename (or the removal)
    let r = r?;
    if dest.exists() {
        let _ = std::fs::remove_file(&dest);
    }
    std::fs::rename(&part.path, &dest).map_err(|e| {
        WrapError::usage(format!(
            "wrap: cannot move {} into place: {e}",
            dest.display()
        ))
    })?;
    part.keep = true;
    Ok(Outcome::ok(
        json!({"ok": true, "path": r.info["path"], "local": dest.display().to_string(), "size": r.info["size"],
            "mtime_ms": r.info["mtime_ms"], "offset": r.info["offset"], "bytes": r.bytes, "sha256": r.sha256}),
        format!(
            "{} bytes -> {} (sha256 {})",
            r.bytes,
            dest.display(),
            r.sha256
        ),
    ))
}

async fn run_enroll(g: &Global, a: &EnrollArgs) -> Result<Outcome> {
    let s = settings(g, true)?;
    let addr = match &s.mode {
        Mode::Listen { addr } => addr.clone(),
        _ => return Err(WrapError::usage("wrap: enroll needs --host <addr:port>")),
    };
    let name = a.name.clone().unwrap_or_else(|| {
        enroll::default_agent_name(&std::env::var("COMPUTERNAME").unwrap_or_default())
    });
    let key_store = match a.key_store.unwrap_or(if cfg!(windows) {
        KeyStoreArg::Cng
    } else {
        KeyStoreArg::File
    }) {
        KeyStoreArg::Cng => {
            if a.out.is_some() {
                return Err(WrapError::usage("wrap: --out goes with --key-store file"));
            }
            KeyStore::Cng
        }
        KeyStoreArg::File => KeyStore::File(
            a.out
                .clone()
                .ok_or_else(|| WrapError::usage("wrap: --key-store file needs --out <dir>"))?,
        ),
    };
    // --save-connection is settled before any key exists: the profile to update must load, and
    // the trust directory it will name must be known (a profile-only command needs it).
    let save = match &a.save_connection {
        Some(save) => {
            let path = match save {
                Some(p) => p.clone(),
                None => profile::default_path().ok_or_else(|| {
                    WrapError::usage("wrap: LOCALAPPDATA is not set; pass --save-connection <file>")
                })?,
            };
            let base = if path.is_file() {
                Profile::load(&path)?
            } else {
                s.profile.clone().unwrap_or_default()
            };
            let nonempty = |d: &str| (!d.is_empty()).then(|| PathBuf::from(d));
            let trust_dir = g
                .trust_root
                .clone()
                .or_else(|| trust_dir_of_files(g))
                .or_else(|| nonempty(&base.trust_dir))
                .or_else(|| s.profile.as_ref().and_then(|p| nonempty(&p.trust_dir)))
                .ok_or_else(|| {
                    WrapError::usage(
                        "wrap: --save-connection needs a trust directory the profile can name: pass --trust-root <dir> (root.crt and hosts-ca.crt), or --root/--hosts-ca files named root.crt and hosts-ca.crt in one directory",
                    )
                })?;
            Some((path, base, trust_dir))
        }
        None => None,
    };
    let HostTrust::Pki(trust) = &s.trust else {
        return Err(WrapError::usage("wrap: enroll needs trust material"));
    };
    let opts = EnrollOptions {
        host_addr: addr.clone(),
        host_uri: s.host_uri.clone(),
        trust: Arc::clone(trust),
        host_pins: g.host_pin.clone(),
        name,
        timeout: Duration::from_secs(g.timeout.unwrap_or(900).max(1)),
        poll: Duration::from_secs(a.poll_seconds.max(1)),
        key_alg: match a.key_algorithm {
            KeyAlgArg::Ecdsa => KeyAlgorithm::Ecdsa,
            KeyAlgArg::Rsa => KeyAlgorithm::Rsa,
        },
        key_store,
        client_id: wrap_client::client_id(),
        key_name: a.key_name.clone(),
    };
    let json_mode = g.json;
    let mut on_token = |t: &TokenInfo| {
        if json_mode {
            println!(
                "{}",
                json!({"event": "token", "token": t.display, "request_id": t.request_id,
                    "principal": t.principal, "host": t.host, "expires_ms": t.expires_ms,
                    "wait_until_ms": t.wait_until_ms, "approve": "wrapd pair approve <token>"})
            );
        } else {
            let line = "-".repeat(70);
            println!("{line}\n  WRAP pairing token for {}:\n\n      {}\n\n  Give it to the administrator of {}, who approves it on the host with:\n      wrapd pair approve {}\n  Waiting for the approval ...\n{line}",
                t.principal, t.display, t.host, t.display);
        }
        let _ = std::io::stdout().flush();
    };
    let done = enroll::enroll(&opts, &mut on_token).await?;
    let mut v = json!({
        "ok": true,
        "principal": done.principal,
        "request_id": done.request_id,
        "not_after_ms": done.not_after_ms,
        "fp": done.fp,
        "key_store": if done.thumbprint.is_some() { "cng" } else { "file" },
    });
    let mut text = format!("Enrolled as {}", done.principal);
    if let Some(t) = &done.thumbprint {
        v["thumbprint"] = json!(t);
        v["key_name"] = json!(done.key_name);
        text.push_str(&format!(": certificate {t} in Cert:\\CurrentUser\\My"));
    }
    if let (Some(c), Some(k)) = (&done.cert_file, &done.key_file) {
        v["cert_file"] = json!(c.display().to_string());
        v["key_file"] = json!(k.display().to_string());
        text.push_str(&format!(": {} and {}", c.display(), k.display()));
    }
    if let Some((path, mut p, trust_dir)) = save {
        // The certificate and key are installed now: a failure to write the profile must not
        // hide them, so it is reported next to the success object, not instead of it.
        match save_profile(&mut p, &path, &addr, &s.host_uri, &done, &trust_dir) {
            Ok(()) => {
                v["connection_file"] = json!(path.display().to_string());
                text.push_str(&format!("\nconnection profile: {}", path.display()));
            }
            Err(e) => {
                eprintln!(
                    "wrap-client: enrolled, but the connection profile {} was not written: {} [{}]",
                    path.display(),
                    e.message,
                    e.code
                );
                v["connection_error"] = e.to_json()["error"].clone();
            }
        }
    }
    Ok(Outcome::ok(v, text))
}

/// root.crt and hosts-ca.crt (and relays-ca.crt when given) side by side in one directory,
/// under exactly those names: that directory can stand for them in a profile's trustDir.
fn trust_dir_of_files(g: &Global) -> Option<PathBuf> {
    let named = |p: &Path, n: &str| {
        p.file_name()
            .and_then(|f| f.to_str())
            .is_some_and(|f| f.eq_ignore_ascii_case(n))
    };
    let root = std::path::absolute(g.root.as_ref()?).ok()?;
    let hosts = std::path::absolute(g.hosts_ca.as_ref()?).ok()?;
    let dir = root.parent()?.to_path_buf();
    if !named(&root, "root.crt") || !named(&hosts, "hosts-ca.crt") || hosts.parent()? != dir {
        return None;
    }
    if let Some(r) = &g.relays_ca {
        let r = std::path::absolute(r).ok()?;
        if !named(&r, "relays-ca.crt") || r.parent()? != dir {
            return None;
        }
    }
    Some(dir)
}

fn save_profile(
    p: &mut Profile,
    path: &Path,
    addr: &str,
    host_uri: &str,
    done: &enroll::Enrolled,
    trust_dir: &Path,
) -> Result<()> {
    let (h, port) = split_addr(addr, 9727)?;
    p.relay = false;
    p.address = h;
    p.port = port;
    p.host_name = uri_name(host_uri)?.to_owned();
    p.agent_uri = done.principal.clone();
    p.certificate_thumbprint = done.thumbprint.clone().unwrap_or_default();
    p.certificate_file = done
        .cert_file
        .as_ref()
        .map(|c| c.display().to_string())
        .unwrap_or_default();
    p.key_file = done
        .key_file
        .as_ref()
        .map(|c| c.display().to_string())
        .unwrap_or_default();
    p.trust_dir = std::path::absolute(trust_dir)
        .unwrap_or_else(|_| trust_dir.to_path_buf())
        .display()
        .to_string();
    p.save(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn command_line_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn sessions_are_required_where_jobs_outlive_the_command() {
        let parse = |a: &[&str]| Cli::try_parse_from(a).expect("parses");
        let c = parse(&["wrap-client", "exec", "--no-wait", "--program", "x"]);
        assert!(needs_session(&c.cmd).is_some());
        let c = parse(&["wrap-client", "exec", "--program", "x", "--stdin-stream"]);
        assert!(needs_session(&c.cmd).is_some());
        let c = parse(&["wrap-client", "kill", "--job", "j"]);
        assert!(needs_session(&c.cmd).is_some());
        let c = parse(&["wrap-client", "kill", "--pid", "5"]);
        assert!(needs_session(&c.cmd).is_none());
        let c = parse(&["wrap-client", "exec", "--shell", "cmd", "dir", "/b", "C:\\"]);
        match c.cmd {
            Cmd::Exec(a) => assert_eq!(a.command.join(" "), "dir /b C:\\"),
            _ => panic!("exec"),
        }
        // Global options are accepted after the subcommand too.
        let c = parse(&["wrap-client", "ping", "--json", "--host", "h:1"]);
        assert!(c.g.json);
        assert!(
            Cli::try_parse_from(["wrap-client", "put", "a", "b", "--write-mode", "append"]).is_ok()
        );
    }

    /// A global option after the `--shell` command would be sent to the remote shell: refused
    /// (exit 2) unless `--` marks the command; before the command it is an option as usual.
    #[test]
    fn global_options_after_the_shell_command_are_refused() {
        let exec_args = |argv: &[&str]| -> (ExecArgs, bool) {
            let c = Cli::try_parse_from(argv).expect("parses");
            let sep = argv.iter().skip(1).any(|a| *a == "--");
            match c.cmd {
                Cmd::Exec(a) => (a, sep),
                _ => panic!("exec"),
            }
        };
        for argv in [
            &[
                "wrap-client",
                "exec",
                "--shell",
                "cmd",
                "echo",
                "hi",
                "--json",
            ][..],
            &[
                "wrap-client",
                "exec",
                "--shell",
                "cmd",
                "del",
                "out.txt",
                "--session",
                "s.json",
            ],
            &["wrap-client", "exec", "--shell", "cmd", "x", "--timeout=30"],
        ] {
            let (a, sep) = exec_args(argv);
            let e = exec_spec(&a, sep).expect_err("refused");
            assert_eq!(e.exit_code(), 2);
            assert!(e.message.contains("before the command"), "{e}");
        }
        // `--` sends the command as is.
        let (a, sep) = exec_args(&[
            "wrap-client",
            "exec",
            "--shell",
            "cmd",
            "--",
            "echo",
            "--json",
        ]);
        let spec = exec_spec(&a, sep).expect("explicit command");
        match spec.command {
            Command::Shell { command, .. } => assert_eq!(command, "echo --json"),
            Command::Program { .. } => panic!("shell"),
        }
        // Options before the command are options; other hyphen words are the command's.
        let c = Cli::try_parse_from([
            "wrap-client",
            "--json",
            "exec",
            "--shell",
            "cmd",
            "dir",
            "-v",
            "/s",
        ])
        .expect("parses");
        assert!(c.g.json);
        if let Cmd::Exec(a) = c.cmd {
            exec_spec(&a, false).expect("no global option in the command");
        }
    }

    /// The JSON usage message names what is missing (clap puts it on the lines after the first).
    #[test]
    fn usage_messages_keep_the_argument_names() {
        let msg = |argv: &[&str]| {
            clap_message(&Cli::try_parse_from(argv).expect_err("usage").to_string())
        };
        let m = msg(&["wrap-client", "--json", "kill"]);
        assert!(m.contains("--pid"), "{m}");
        assert!(!m.contains("Usage:"), "{m}");
        let m = msg(&["wrap-client", "--json", "get", "onlyone"]);
        assert!(m.contains("<LOCAL>"), "{m}");
        let m = msg(&["wrap-client", "--json", "ping", "--bogus"]);
        assert!(m.contains("--bogus"), "{m}");
        assert!(clap_message(&"x".repeat(5000)).len() <= 1024);
    }

    #[test]
    fn trust_dir_from_explicit_files() {
        let c = |argv: &[&str]| Cli::try_parse_from(argv).expect("parses").g;
        let dir = std::env::temp_dir().join("t");
        let r = dir.join("root.crt").display().to_string();
        let h = dir.join("hosts-ca.crt").display().to_string();
        let g = c(&["wrap-client", "--root", &r, "--hosts-ca", &h, "hello"]);
        assert_eq!(trust_dir_of_files(&g), Some(dir.clone()));
        let other = std::env::temp_dir()
            .join("u")
            .join("hosts-ca.crt")
            .display()
            .to_string();
        let g = c(&["wrap-client", "--root", &r, "--hosts-ca", &other, "hello"]);
        assert_eq!(trust_dir_of_files(&g), None, "two directories");
        let renamed = dir.join("my-root.pem").display().to_string();
        let g = c(&["wrap-client", "--root", &renamed, "--hosts-ca", &h, "hello"]);
        assert_eq!(trust_dir_of_files(&g), None, "other file names");
    }
}
