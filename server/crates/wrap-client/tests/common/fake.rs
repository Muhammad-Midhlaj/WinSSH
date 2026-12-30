//! A scripted fake host: a TLS listener with the test PKI's host certificate whose connections
//! are handed, one by one, to a test script. The script speaks WRAP frames itself, so a test can
//! stage exactly what a real host does only by accident: a response lost with the connection, a
//! goodbye followed by an exit event, a replay that skips sequence numbers.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use serde_json::{json, Value};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::server::TlsStream;
use wrap_proto::envelope::{Envelope, ErrorObject, Evt, Kind};
use wrap_proto::frame::{read_frame, write_frame, Caps, Frame, SeqTracker};
use wrap_proto::ids::RequestId;
use wrapd::cert::TestPki;

type Script =
    Arc<dyn Fn(usize, FakeConn) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// The listener and its material.
pub struct FakeHost {
    pub dir: tempfile::TempDir,
    pub pki: TestPki,
    pub addr: SocketAddr,
    /// Connections accepted so far.
    pub accepted: Arc<AtomicUsize>,
    accept: tokio::task::JoinHandle<()>,
}

impl Drop for FakeHost {
    fn drop(&mut self) {
        self.accept.abort();
    }
}

fn server_config(pki: &TestPki) -> Arc<rustls::ServerConfig> {
    let certs: Vec<_> = rustls_pemfile::certs(&mut pki.host.cert_pem.as_bytes())
        .collect::<std::result::Result<_, _>>()
        .expect("host cert");
    let key_pem = std::fs::read(&pki.host.key_path).expect("host key");
    let key = rustls_pemfile::private_key(&mut key_pem.as_slice())
        .expect("key pem")
        .expect("a key");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .expect("server config"),
    )
}

impl FakeHost {
    /// Starts the listener; `script(n, conn)` runs for the n-th accepted connection (0-based).
    pub async fn start<F, Fut>(script: F) -> FakeHost
    where
        F: Fn(usize, FakeConn) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let script: Script = Arc::new(move |n, c| Box::pin(script(n, c)));
        let dir = tempfile::tempdir().expect("tempdir");
        let pki = wrapd::cert::generate_test_pki(&dir.path().join("pki")).expect("test pki");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let acceptor = tokio_rustls::TlsAcceptor::from(server_config(&pki));
        let accepted = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&accepted);
        let accept = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let n = count.fetch_add(1, Ordering::SeqCst);
                let acceptor = acceptor.clone();
                let script = Arc::clone(&script);
                tokio::spawn(async move {
                    if let Ok(io) = acceptor.accept(tcp).await {
                        script(n, FakeConn::new(io)).await;
                    }
                });
            }
        });
        FakeHost {
            dir,
            pki,
            addr,
            accepted,
            accept,
        }
    }

    pub fn host_uri(&self) -> String {
        self.pki.host.uri.as_ref().expect("uri").to_string()
    }

    /// Client options (PEM agent credential; the fake host does not ask for it).
    pub fn options(&self, max_retries: u32) -> wrap_client::client::ClientOptions {
        wrap_client::client::ClientOptions {
            endpoint: wrap_client::transport::Endpoint {
                mode: wrap_client::transport::Mode::Listen {
                    addr: self.addr.to_string(),
                },
                host_uri: self.host_uri(),
                host_pins: Vec::new(),
                trust: Arc::new(
                    wrap_client::trust::TrustMaterial::from_dir(&self.pki.dir, false)
                        .expect("trust"),
                )
                .into(),
                credential: Some(
                    wrap_client::creds::Credential::from_files(
                        &self.pki.agent.cert_path,
                        &self.pki.agent.key_path,
                    )
                    .expect("credential"),
                ),
            },
            client_id: wrap_client::client_id(),
            label: "fake-host-tests".to_owned(),
            max_retries,
        }
    }

    /// The connection options of the `wrap-client` binary for this host, followed by `extra`.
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

/// One accepted connection, driven by the script.
pub struct FakeConn {
    io: TlsStream<TcpStream>,
    out: SeqTracker,
    inbound: SeqTracker,
}

impl FakeConn {
    fn new(io: TlsStream<TcpStream>) -> FakeConn {
        FakeConn {
            io,
            out: SeqTracker::new(),
            inbound: SeqTracker::new(),
        }
    }

    /// The next frame from the client (`None`: EOF, close_notify or a broken stream).
    pub async fn recv(&mut self) -> Option<Frame> {
        let f = read_frame(&mut self.io, &Caps::PROTOCOL_MAX).await.ok()?;
        self.inbound.check_in(f.envelope.seq).expect("client seq");
        Some(f)
    }

    /// The next request (responses, e.g. to host heartbeats, are skipped).
    pub async fn recv_req(&mut self) -> Option<Frame> {
        loop {
            let f = self.recv().await?;
            if f.envelope.kind == Kind::Req {
                return Some(f);
            }
        }
    }

    /// The next request, which must be `op`.
    pub async fn expect(&mut self, op: &str) -> Frame {
        let f = self
            .recv_req()
            .await
            .unwrap_or_else(|| panic!("expected {op}, got EOF"));
        assert_eq!(f.envelope.op, op, "{:?}", f.envelope);
        f
    }

    pub async fn send(&mut self, mut env: Envelope, payload: &[u8]) {
        env.seq = self.out.next_out();
        env.ts = wrap_proto::time::now_ms();
        env.pay = payload.len() as u64;
        // A client that already went away is not the script's failure.
        let _ = write_frame(&mut self.io, &env, payload, &Caps::PROTOCOL_MAX).await;
    }

    pub async fn res_ok(&mut self, req: &Envelope, body: Value) {
        self.send(Envelope::res_ok(req, body), &[]).await;
    }

    pub async fn res_err(&mut self, req: &Envelope, err: ErrorObject) {
        self.send(
            Envelope::res_err(req.id.expect("id"), &req.op, req.sid, err),
            &[],
        )
        .await;
    }

    pub async fn evt(
        &mut self,
        op: &str,
        id: Option<RequestId>,
        evt: Evt,
        body: Value,
        payload: &[u8],
    ) {
        self.send(Envelope::evt(op, id, None, evt, body), payload)
            .await;
    }

    /// An `output` event of `job`.
    pub async fn output(&mut self, job: RequestId, channel: &str, seq: u64, bytes: &[u8]) {
        self.evt(
            "execute",
            Some(job),
            Evt::Output,
            json!({"job_id": job.to_string(), "channel": channel, "seq": seq, "codepage": 65001}),
            bytes,
        )
        .await;
    }

    /// Waits for `hello` and answers it with session `sid`; returns the request.
    pub async fn hello(&mut self, sid: &str, resumed: bool) -> Envelope {
        let f = self.expect("hello").await;
        self.res_ok(
            &f.envelope,
            json!({
                "sid": sid,
                "resumed": resumed,
                "principal": {"uri": "wrap://agent/ci-07"},
                "host": {"uri": "wrap://host/build-07", "codepage": 437, "wrapd": "fake"},
                "heartbeat_ms": 20_000,
                "grace_ms": 120_000,
                "limits": {"max_header": 65_536, "max_payload": 1_048_576},
                "jobs": [],
            }),
        )
        .await;
        f.envelope
    }

    /// Orderly close: close_notify.
    pub async fn close(mut self) {
        let _ = self.io.shutdown().await;
    }

    /// Answers what follows until the client leaves: heartbeat and stream_output (detach) with
    /// `ok`, goodbye with `ok` and a close. Returns the ops seen.
    pub async fn serve_rest(mut self) -> Vec<String> {
        let mut seen = Vec::new();
        while let Some(f) = self.recv_req().await {
            seen.push(f.envelope.op.clone());
            match f.envelope.op.as_str() {
                "goodbye" => {
                    self.res_ok(&f.envelope, json!({})).await;
                    self.close().await;
                    return seen;
                }
                "stream_output" => {
                    let job = f.envelope.body["job_id"].clone();
                    self.res_ok(&f.envelope, json!({"job_id": job, "state": "running"}))
                        .await;
                }
                _ => self.res_ok(&f.envelope, json!({})).await,
            }
        }
        seen
    }
}
