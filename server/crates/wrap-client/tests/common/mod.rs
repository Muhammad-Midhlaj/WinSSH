//! Shared helpers: an in-process `--dev` wrapd on loopback and a client for it, and a scripted
//! fake host (`fake`).
#![allow(dead_code)]

pub mod fake;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use wrap_client::client::{Client, ClientOptions};
use wrap_client::creds::Credential;
use wrap_client::transport::{Endpoint, Mode};
use wrap_client::trust::TrustMaterial;
use wrapd::app::{self, StopRequest};
use wrapd::cert::TestPki;
use wrapd::identity::RunMode;

/// A running host and its material.
pub struct Host {
    pub dir: tempfile::TempDir,
    pub data: PathBuf,
    pub pki: TestPki,
    pub addr: std::net::SocketAddr,
    pub host: app::App,
}

/// Writes the test policy (every verb for `wrap://agent/*`, cmd.exe, `<data>\out`).
pub fn write_policy(data: &Path) {
    let out = data.join("out");
    std::fs::create_dir_all(&out).expect("out dir");
    let policy = format!(
        "[defaults]
env_allow = [\"WRAP_*\"]

[[rule]]
principal = \"wrap://agent/*\"
allowed_verbs = [\"hello\",\"execute\",\"stream_output\",\"write_stdin\",\"read_file\",\"write_file\",\"list_processes\",\"kill_process\",\"heartbeat\",\"goodbye\"]
exec_allowlist = ['C:\\Windows\\System32\\cmd.exe', 'C:\\Windows\\System32\\PING.EXE']
read_roots = ['{data}']
write_roots = ['{out}']
run_as_allowed = [\"restricted\"]
default_run_as = \"restricted\"
",
        data = data.display(),
        out = out.display(),
    );
    std::fs::write(data.join("policy.toml"), policy).expect("policy.toml");
}

/// Starts a listen-mode dev host on loopback; `extra` is appended to wrapd.toml.
pub async fn start_host(extra: &str) -> Host {
    let dir = tempfile::tempdir().expect("tempdir");
    let data = dir.path().join("wrap");
    std::fs::create_dir_all(&data).expect("data dir");
    let pki = wrapd::cert::generate_test_pki(&dir.path().join("pki")).expect("test pki");
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .expect("free port")
        .port();
    write_policy(&data);
    let config = format!(
        "[host]\nmode = \"listen\"\ndata_dir = '{data}'\n\n[listen]\nbind = \"127.0.0.1:{port}\"\n\n[tls]\nhost_cert = '{hc}'\nhost_key = '{hk}'\nagents_ca = '{ca}'\n{extra}",
        data = data.display(),
        hc = pki.host.cert_path.display(),
        hk = pki.host.key_path.display(),
        ca = pki.agents_ca.cert_path.display(),
    );
    let path = data.join("wrapd.toml");
    std::fs::write(&path, config).expect("wrapd.toml");
    let host = app::start(&path, RunMode::Dev).await.expect("wrapd starts");
    let addr = host.ctx.local_addr().expect("bound address");
    Host {
        dir,
        data,
        pki,
        addr,
        host,
    }
}

impl Host {
    /// The trust material of the test PKI (its directory holds root.crt, hosts-ca.crt and
    /// relays-ca.crt).
    pub fn trust(&self) -> Arc<TrustMaterial> {
        Arc::new(TrustMaterial::from_dir(&self.pki.dir, false).expect("trust"))
    }

    pub fn host_uri(&self) -> String {
        self.pki.host.uri.as_ref().expect("uri").to_string()
    }

    /// Client options for the PEM agent credential.
    pub fn options(&self, credential: Credential) -> ClientOptions {
        ClientOptions {
            endpoint: Endpoint {
                mode: Mode::Listen {
                    addr: self.addr.to_string(),
                },
                host_uri: self.host_uri(),
                host_pins: Vec::new(),
                trust: self.trust().into(),
                credential: Some(credential),
            },
            client_id: wrap_client::client_id(),
            label: "wrap-client-tests".to_owned(),
            max_retries: 3,
        }
    }

    pub fn pem_credential(&self) -> Credential {
        Credential::from_files(&self.pki.agent.cert_path, &self.pki.agent.key_path)
            .expect("credential")
    }

    pub fn client(&self) -> Client {
        Client::new(self.options(self.pem_credential()))
    }

    pub async fn stop(self) {
        self.host
            .stop(StopRequest::Stop, None)
            .await
            .expect("clean stop");
        wrapd::audit::verify(&self.data.join("audit")).expect("audit chain verifies");
    }

    /// The connection options of the `wrap-client` binary for this host (listen mode, PEM
    /// credential), followed by `extra`.
    pub fn cli(&self, extra: &[&str]) -> Vec<String> {
        let mut a: Vec<String> = vec![
            "--host".into(),
            self.addr.to_string(),
            "--host-uri".into(),
            self.host_uri(),
            "--trust-root".into(),
            self.pki.dir.display().to_string(),
            "--cert".into(),
            self.pki.agent.cert_path.display().to_string(),
            "--key".into(),
            self.pki.agent.key_path.display().to_string(),
        ];
        a.extend(extra.iter().map(|s| (*s).to_owned()));
        a
    }
}

/// Serialises the tests of one test binary that start processes (`std::process::Command`).
///
/// An in-process host marks a job's child pipe ends inheritable from their creation until
/// `CreateProcessAsUserW` returns; wrapd's own spawns pass exactly those handles in a
/// `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` (16.5), but `std::process::Command` inherits every
/// inheritable handle of the process. A `wrap-client.exe` started by one test while another
/// test's host is in that window would hold that job's stdout (or stdin) pipe open, so the job
/// never reaches EOF and whoever waits for its exit hangs. A real wrapd is the only spawner in
/// its process; in these tests every test that starts processes holds this lock throughout.
pub async fn serial() -> tokio::sync::MutexGuard<'static, ()> {
    static SERIAL: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    SERIAL
        .get_or_init(|| tokio::sync::Mutex::new(()))
        .lock()
        .await
}

/// What one run of the `wrap-client` binary produced.
pub struct Run {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl Run {
    /// The one JSON object on stdout (`--json` prints exactly one line, nothing else).
    pub fn json(&self) -> serde_json::Value {
        let lines: Vec<&str> = self
            .stdout
            .lines()
            .filter(|l| !l.trim().is_empty())
            .collect();
        assert_eq!(
            lines.len(),
            1,
            "exactly one JSON line on stdout: {:?} / {}",
            self.stdout,
            self.stderr
        );
        serde_json::from_str(lines[0]).expect("JSON on stdout")
    }
}

/// Runs the `wrap-client` binary (without the caller's `WRAP_CONNECTION`) on a blocking thread.
pub async fn run_cli(args: Vec<String>) -> Run {
    tokio::task::spawn_blocking(move || {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_wrap-client"))
            .args(&args)
            .env_remove("WRAP_CONNECTION")
            .output()
            .expect("wrap-client runs");
        Run {
            code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    })
    .await
    .expect("join")
}

/// A free loopback port.
pub fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .expect("free port")
        .port()
}

/// The configuration of an in-process wrap-relay on loopback.
pub fn relay_config(data_dir: &Path, pki: &TestPki) -> wrap_relay::config::Config {
    use wrap_proto::limits;
    use wrap_relay::config::{
        AuditSection, Config, LimitsSection, RelaySection, TlsSection, TlsVersion,
    };
    Config {
        relay: RelaySection {
            bind: "127.0.0.1:0".parse().expect("bind"),
            data_dir: data_dir.to_path_buf(),
            pairing_acl: None,
            pairing_ttl_ms: limits::RELAY_PAIRING_TTL_MS,
            register_drop_ms: limits::RELAY_REGISTER_DROP_MS,
            relay_idle_ms: limits::RELAY_IDLE_MS,
        },
        tls: TlsSection {
            cert: pki.relay.cert_path.clone(),
            key: pki.relay.key_path.clone(),
            hosts_ca: pki.hosts_ca.cert_path.clone(),
            agents_ca: pki.agents_ca.cert_path.clone(),
            hosts_crl: None,
            agents_crl: None,
            min_version: TlsVersion::V1_2,
            handshake_timeout_ms: limits::TLS_HANDSHAKE_TIMEOUT_MS,
        },
        limits: LimitsSection::default(),
        audit: AuditSection::default(),
    }
}

/// An in-process wrap-relay and a relay-mode host registered at it.
pub struct RelayHost {
    pub dir: tempfile::TempDir,
    pub pki: TestPki,
    pub data: PathBuf,
    pub relay: wrap_relay::RelayHandle,
    pub host: app::App,
}

/// Starts the relay (`wrap_relay::server::start`) and a relay-mode host, and waits until the
/// host has registered.
pub async fn start_relay_host() -> RelayHost {
    let dir = tempfile::tempdir().expect("tempdir");
    let pki = wrapd::cert::generate_test_pki(&dir.path().join("pki")).expect("pki");
    let relay_dir = dir.path().join("relay");
    std::fs::create_dir_all(&relay_dir).expect("relay dir");
    let relay = wrap_relay::server::start(relay_config(&relay_dir, &pki))
        .await
        .expect("relay starts");
    let relay_addr = relay.local_addr();
    let data = dir.path().join("wrap");
    std::fs::create_dir_all(&data).expect("data");
    write_policy(&data);
    let config = format!(
        "[host]\nmode = \"relay\"\ndata_dir = '{data}'\n\n[relay]\naddr = \"{relay_addr}\"\nuri = \"{ru}\"\n\n[tls]\nhost_cert = '{hc}'\nhost_key = '{hk}'\nagents_ca = '{ca}'\nrelays_ca = '{rca}'\nroot = '{root}'\n",
        data = data.display(),
        ru = pki.relay.uri.as_ref().expect("relay uri"),
        hc = pki.host.cert_path.display(),
        hk = pki.host.key_path.display(),
        ca = pki.agents_ca.cert_path.display(),
        rca = pki.relays_ca.cert_path.display(),
        root = pki.root.cert_path.display(),
    );
    std::fs::write(data.join("wrapd.toml"), config).expect("wrapd.toml");
    let host = app::start(&data.join("wrapd.toml"), RunMode::Dev)
        .await
        .expect("wrapd starts in relay mode");
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        while relay.state().registry.snapshot().registrations == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the host registered at the relay");
    RelayHost {
        dir,
        pki,
        data,
        relay,
        host,
    }
}

impl RelayHost {
    pub fn relay_uri(&self) -> String {
        self.pki.relay.uri.as_ref().expect("uri").to_string()
    }

    pub async fn stop(self) {
        self.host
            .stop(StopRequest::Stop, None)
            .await
            .expect("clean stop");
        self.relay.shutdown().await;
        wrapd::audit::verify(&self.data.join("audit")).expect("audit chain verifies");
    }
}

/// A direct-dial host (4.2) that dials `127.0.0.1:<port>` for `wrap://agent/ci-07`.
pub struct DialHost {
    pub dir: tempfile::TempDir,
    pub pki: TestPki,
    pub data: PathBuf,
    pub port: u16,
    pub host: app::App,
}

pub async fn start_direct_dial_host() -> DialHost {
    let dir = tempfile::tempdir().expect("tempdir");
    let pki = wrapd::cert::generate_test_pki(&dir.path().join("pki")).expect("pki");
    let port = free_port();
    let data = dir.path().join("wrap");
    std::fs::create_dir_all(&data).expect("data");
    write_policy(&data);
    let config = format!(
        "[host]\nmode = \"direct_dial\"\ndata_dir = '{data}'\n\n[[direct_dial.endpoints]]\naddr = \"127.0.0.1:{port}\"\nprincipal = \"wrap://agent/ci-07\"\n\n[tls]\nhost_cert = '{hc}'\nhost_key = '{hk}'\nagents_ca = '{ca}'\n",
        data = data.display(),
        hc = pki.host.cert_path.display(),
        hk = pki.host.key_path.display(),
        ca = pki.agents_ca.cert_path.display(),
    );
    std::fs::write(data.join("wrapd.toml"), config).expect("wrapd.toml");
    let host = app::start(&data.join("wrapd.toml"), RunMode::Dev)
        .await
        .expect("wrapd starts in direct-dial mode");
    DialHost {
        dir,
        pki,
        data,
        port,
        host,
    }
}

impl DialHost {
    pub async fn stop(self) {
        self.host
            .stop(StopRequest::Stop, None)
            .await
            .expect("clean stop");
        wrapd::audit::verify(&self.data.join("audit")).expect("audit chain verifies");
    }
}
