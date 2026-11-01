//! A small WRAP client over `wrap-proto` for the in-process integration tests
//! (ARCHITECTURE.md section 5): mutual TLS with a test agent certificate, frame sequencing, and
//! automatic answers to host `heartbeat` requests.

#![allow(dead_code)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncWrite, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use wrap_proto::envelope::{Envelope, Kind};
use wrap_proto::frame::{encode_frame, read_frame, Caps, Frame};
use wrap_proto::ids::{RequestId, Sid};
use wrapd::cert::Issued;

/// Accepts any host certificate: the agent's 5.6 recipe is not under test here.
#[derive(Debug)]
struct AcceptAny(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Any byte stream the inner TLS runs over (TCP, or an outer relay TLS stream).
pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

type Io = Box<dyn Stream>;

/// One client connection.
pub struct Client {
    rd: ReadHalf<Io>,
    wr: WriteHalf<Io>,
    seq: u64,
    last_in: u64,
    caps: Caps,
    /// The session after `hello`.
    pub sid: Option<Sid>,
}

/// The inner TLS client configuration of the test agent (host certificate not verified).
pub fn connector(agent: &Issued) -> tokio_rustls::TlsConnector {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let key = rustls_pemfile::private_key(&mut agent.key_pem.as_bytes())
        .expect("agent key PEM")
        .expect("agent key present");
    let cfg = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny(provider)))
        .with_client_auth_cert(vec![CertificateDer::from(agent.cert_der.clone())], key)
        .expect("client auth cert");
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
}

/// A TLS client that presents no certificate: an enrollment connection (5.10).
pub fn anonymous_connector() -> tokio_rustls::TlsConnector {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny(provider)))
        .with_no_client_auth();
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
}

impl Client {
    /// Connects and completes the TLS handshake.
    pub async fn connect(addr: SocketAddr, agent: &Issued) -> Client {
        let tcp = TcpStream::connect(addr).await.expect("tcp connect");
        Client::connect_over(tcp, agent).await
    }

    /// Connects without a client certificate (5.10); `Err` when the host refuses the handshake.
    pub async fn connect_anonymous(addr: SocketAddr) -> Result<Client, std::io::Error> {
        let tcp = TcpStream::connect(addr).await.expect("tcp connect");
        let tls = anonymous_connector()
            .connect(ServerName::try_from("wrap-host").expect("server name"), tcp)
            .await?;
        let io: Io = Box::new(tls);
        let (rd, wr) = tokio::io::split(io);
        Ok(Client {
            rd,
            wr,
            seq: 0,
            last_in: 0,
            caps: Caps::default(),
            sid: None,
        })
    }

    /// Writes already encoded bytes (for tests that must not panic on a closed connection).
    pub async fn send_bytes_raw(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        use tokio::io::AsyncWriteExt;
        self.wr.write_all(bytes).await?;
        self.wr.flush().await
    }

    /// Reads the next frame, or `None` at EOF / on an error (a connection the host closed).
    pub async fn try_next(&mut self) -> Option<Frame> {
        tokio::time::timeout(
            Duration::from_secs(60),
            read_frame(&mut self.rd, &self.caps),
        )
        .await
        .ok()?
        .ok()
    }

    /// Runs the inner TLS client handshake over an existing stream (relay mode, 4.3).
    pub async fn connect_over<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        stream: S,
        agent: &Issued,
    ) -> Client {
        let tls = connector(agent)
            .connect(
                ServerName::try_from("wrap-host").expect("server name"),
                stream,
            )
            .await
            .expect("tls handshake");
        let io: Io = Box::new(tls);
        let (rd, wr) = tokio::io::split(io);
        Client {
            rd,
            wr,
            seq: 0,
            last_in: 0,
            caps: Caps::default(),
            sid: None,
        }
    }

    /// Sends a frame with the next `seq`.
    pub async fn send(&mut self, mut env: Envelope, payload: &[u8]) {
        use tokio::io::AsyncWriteExt;
        self.seq += 1;
        env.seq = self.seq;
        env.pay = payload.len() as u64;
        env.ts = wrap_proto::time::now_ms();
        let bytes = encode_frame(&env, payload, &self.caps).expect("encode");
        self.wr.write_all(&bytes).await.expect("write");
        self.wr.flush().await.expect("flush");
    }

    /// Sends a request and returns its id.
    pub async fn request(&mut self, op: &str, body: Value, payload: &[u8]) -> RequestId {
        let id = RequestId::new_now();
        self.request_with_id(op, id, body, payload).await;
        id
    }

    /// Sends a request with a given id (retries reuse the id byte for byte, 7.3).
    pub async fn request_with_id(&mut self, op: &str, id: RequestId, body: Value, payload: &[u8]) {
        let env = Envelope::req(op, id, self.sid, body);
        self.send(env, payload).await;
    }

    /// Reads the next frame that is not a host heartbeat (heartbeats are answered here).
    pub async fn next(&mut self) -> Frame {
        loop {
            let f = tokio::time::timeout(
                Duration::from_secs(60),
                read_frame(&mut self.rd, &self.caps),
            )
            .await
            .expect("frame within 60 s")
            .expect("frame");
            assert_eq!(
                f.envelope.seq,
                self.last_in + 1,
                "inbound seq is contiguous (6.4)"
            );
            self.last_in = f.envelope.seq;
            if f.envelope.kind == Kind::Req && f.envelope.op == "heartbeat" {
                let res = Envelope::res_ok(
                    &f.envelope,
                    json!({"ts": wrap_proto::time::now_ms(), "uptime_ms": 0, "inflight": [], "session_deadline_ms": null}),
                );
                self.send(res, &[]).await;
                continue;
            }
            return f;
        }
    }

    /// Reads frames until the `res` for `id`, returning it.
    pub async fn response(&mut self, id: RequestId) -> Envelope {
        loop {
            let f = self.next().await;
            if f.envelope.kind == Kind::Res && f.envelope.id == Some(id) {
                return f.envelope;
            }
        }
    }

    /// `hello` (9.1); stores the `sid`.
    pub async fn hello(&mut self, resume: Option<Sid>) -> Envelope {
        let body = json!({
            "version": 1,
            "client": "wrapd-tests",
            "label": "integration",
            "resume_sid": resume,
            "resume_streams": [],
            "features": [],
        });
        let id = self.request("hello", body, &[]).await;
        let res = self.response(id).await;
        if res.ok == Some(true) {
            self.sid = res.sid;
        }
        res
    }

    /// Collects an `execute`'s events after its `res`: stdout, stderr and the `exit` body.
    pub async fn collect_job(&mut self, job_id: RequestId) -> (Vec<u8>, Vec<u8>, Value) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        loop {
            let f = self.next().await;
            if f.envelope.id != Some(job_id) || f.envelope.kind != Kind::Evt {
                continue;
            }
            match f.envelope.body.get("channel").and_then(Value::as_str) {
                Some("stdout") => out.extend_from_slice(&f.payload),
                Some("stderr") => err.extend_from_slice(&f.payload),
                _ => {}
            }
            if f.envelope.evt == Some(wrap_proto::envelope::Evt::Exit) {
                return (out, err, f.envelope.body);
            }
        }
    }

    /// Sends raw payload bytes as a frame (for tests that need `Bytes`).
    pub async fn send_bytes(&mut self, env: Envelope, payload: Bytes) {
        self.send(env, &payload).await;
    }
}

/// Writes `wrapd.toml` and `policy.toml` for a dev-mode relay host (16.14) dialling the relay at
/// `relay_addr`, whose certificate is `wrap://relay/<relay name of the PKI>`.
pub fn write_relay_config(
    data_dir: &Path,
    pki: &wrapd::cert::TestPki,
    relay_addr: SocketAddr,
) -> PathBuf {
    write_policy(data_dir);
    let relay_uri = pki.relay.uri.as_ref().expect("relay URI");
    let config = format!(
        "[host]
mode = \"relay\"
data_dir = '{data}'

[relay]
addr = \"{relay_addr}\"
uri = \"{relay_uri}\"

[tls]
host_cert = '{hc}'
host_key = '{hk}'
agents_ca = '{ca}'
relays_ca = '{rca}'
root = '{root}'
",
        data = data_dir.display(),
        hc = pki.host.cert_path.display(),
        hk = pki.host.key_path.display(),
        ca = pki.agents_ca.cert_path.display(),
        rca = pki.relays_ca.cert_path.display(),
        root = pki.root.cert_path.display(),
    );
    let path = data_dir.join("wrapd.toml");
    std::fs::write(&path, config).expect("wrapd.toml");
    path
}

/// Writes the test `policy.toml` (every verb for `wrap://agent/*`, cmd.exe, `<data>\out`).
fn write_policy(data_dir: &Path) {
    let out_dir = data_dir.join("out");
    std::fs::create_dir_all(&out_dir).expect("out dir");
    let policy = format!(
        "[defaults]
env_allow = [\"WRAP_*\"]

[[rule]]
principal = \"wrap://agent/*\"
allowed_verbs = [\"hello\",\"execute\",\"stream_output\",\"write_stdin\",\"read_file\",\"write_file\",\"list_processes\",\"kill_process\",\"heartbeat\",\"goodbye\"]
exec_allowlist = ['C:\\Windows\\System32\\cmd.exe']
read_roots = ['{data}']
write_roots = ['{out}']
run_as_allowed = [\"restricted\"]
default_run_as = \"restricted\"
",
        data = data_dir.display(),
        out = out_dir.display(),
    );
    std::fs::write(data_dir.join("policy.toml"), policy).expect("policy.toml");
}

/// Writes `wrapd.toml` and `policy.toml` for a dev-mode listen host on loopback.
pub fn write_config(data_dir: &Path, pki: &wrapd::cert::TestPki) -> PathBuf {
    write_config_with(data_dir, pki, "")
}

/// [`write_config`] with extra TOML appended (another table, e.g. `[enroll]`).
pub fn write_config_with(data_dir: &Path, pki: &wrapd::cert::TestPki, extra: &str) -> PathBuf {
    // `listen.bind` must name a port (1..65535): take a free one.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .expect("free port")
        .port();
    write_policy(data_dir);
    let config = format!(
        "[host]\nmode = \"listen\"\ndata_dir = '{data}'\n\n[listen]\nbind = \"127.0.0.1:{port}\"\n\n[tls]\nhost_cert = '{hc}'\nhost_key = '{hk}'\nagents_ca = '{ca}'\n{extra}",
        data = data_dir.display(),
        hc = pki.host.cert_path.display(),
        hk = pki.host.key_path.display(),
        ca = pki.agents_ca.cert_path.display(),
    );
    let path = data_dir.join("wrapd.toml");
    std::fs::write(&path, config).expect("wrapd.toml");
    path
}
