//! Transport establishment for the three topologies (PROTOCOL.md 4, 14.2-14.4, 14.10, 17.6).
//!
//! - listen: dial the host and run the TLS client handshake;
//! - relay: outer mTLS to the relay on a control connection (`relay_connect`, then
//!   `close_notify`), a NEW outer connection for `relay_data`, then the inner TLS handshake over
//!   the outer stream (TLS in TLS); each layer has its own 5.6 verifier instance;
//! - wait (direct dial): bind the port, accept one inbound dial, run the TLS client handshake on
//!   the accepted socket, stop listening.
//!
//! Every handshake sends SNI with the `<name>` of the expected URI; the name is never what is
//! verified (the SAN URI is).

use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use wrap_proto::envelope::{Envelope, Kind};
use wrap_proto::frame::{read_frame, write_frame, Caps, SeqTracker};
use wrap_proto::ids::RequestId;

use crate::conn::BoxIo;
use crate::creds::{client_config, Credential};
use crate::error::{ErrorKind, Result, WrapError};
use crate::trust::{PeerVerifier, TrustMaterial};

/// Handshake and connect timeout (60 000 ms, the pre-`hello` window of 8.4 rule 6).
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(60);

/// How the agent reaches the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    /// Dial the host at `host:port` (4.1).
    Listen {
        /// `host:port`.
        addr: String,
    },
    /// Through a relay (4.3).
    Relay {
        /// The relay's `host:port`.
        addr: String,
        /// `wrap://relay/<name>`.
        relay_uri: String,
        /// Optional relay leaf pins.
        pins: Vec<String>,
    },
    /// Direct dial: the host dials us (4.2).
    Wait {
        /// The port to bind.
        port: u16,
        /// How long to wait for the dial.
        accept_timeout: Duration,
    },
}

/// Everything needed to open a connection.
#[derive(Clone)]
pub struct Endpoint {
    /// The topology.
    pub mode: Mode,
    /// `wrap://host/<name>`: the SAN URI the host must present.
    pub host_uri: String,
    /// Optional host leaf pins (5.4).
    pub host_pins: Vec<String>,
    /// Trust material (17.6).
    pub trust: Arc<TrustMaterial>,
    /// The agent credential; `None` for an enrollment connection.
    pub credential: Option<Credential>,
}

impl std::fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Endpoint")
            .field("mode", &self.mode)
            .field("host_uri", &self.host_uri)
            .finish_non_exhaustive()
    }
}

/// The `<name>` of a `wrap://class/<name>` URI.
pub fn uri_name(uri: &str) -> Result<&str> {
    let rest = uri
        .strip_prefix("wrap://")
        .ok_or_else(|| WrapError::usage(format!("wrap: '{uri}' is not a wrap:// URI")))?;
    let (class, name) = rest
        .split_once('/')
        .ok_or_else(|| WrapError::usage(format!("wrap: '{uri}' is not a wrap:// URI")))?;
    if !matches!(class, "host" | "agent" | "relay") || !wrap_proto::uri::is_valid_name(name) {
        return Err(WrapError::usage(format!(
            "wrap: '{uri}' is not a valid wrap:// URI"
        )));
    }
    Ok(name)
}

fn server_name(name: &str) -> rustls_pki_types::ServerName<'static> {
    rustls_pki_types::ServerName::try_from(name.to_owned()).unwrap_or_else(|_| {
        rustls_pki_types::ServerName::try_from("wrap-peer.invalid").expect("static DNS name")
    })
}

/// The TLS client handshake over `io`, verifying the peer with a fresh 5.6 verifier.
async fn handshake<S>(
    io: S,
    trust: &TrustMaterial,
    class_ca: &crate::trust::TrustCert,
    expected_uri: &str,
    pins: &[String],
    credential: Option<&Credential>,
) -> Result<tokio_rustls::client::TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let verifier = Arc::new(PeerVerifier::new(
        &trust.root,
        class_ca,
        expected_uri,
        pins,
    )?);
    let cfg = client_config(Arc::clone(&verifier), credential)?;
    let name = uri_name(expected_uri)?;
    let connector = TlsConnector::from(cfg);
    match tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(server_name(name), io)).await {
        Ok(Ok(s)) => Ok(s),
        Ok(Err(e)) => Err(match verifier.last_failure() {
            Some(why) => WrapError::new(
                ErrorKind::Connection,
                "trust",
                format!("wrap: TLS handshake with {expected_uri} rejected: {why}"),
            ),
            None => WrapError::connection(
                "tls",
                format!("wrap: TLS handshake with {expected_uri} failed: {e}"),
            ),
        }),
        Err(_) => Err(WrapError::connection(
            "connection_lost",
            format!("wrap: TLS handshake with {expected_uri} timed out"),
        )),
    }
}

/// `host:port` with a default port; `[v6]:port` is accepted.
pub fn split_addr(addr: &str, default_port: u16) -> Result<(String, u16)> {
    if addr.starts_with("wrap://") {
        return Err(WrapError::usage(format!(
            "wrap: '{addr}' is a URI, not a host:port address"
        )));
    }
    if let Some(rest) = addr.strip_prefix('[') {
        let (h, tail) = rest
            .split_once(']')
            .ok_or_else(|| WrapError::usage(format!("wrap: bad address '{addr}'")))?;
        let port = match tail.strip_prefix(':') {
            Some(p) => p
                .parse()
                .map_err(|_| WrapError::usage(format!("wrap: bad port in '{addr}'")))?,
            None => default_port,
        };
        return Ok((h.to_owned(), port));
    }
    match addr.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => Ok((
            h.to_owned(),
            p.parse()
                .map_err(|_| WrapError::usage(format!("wrap: bad port in '{addr}'")))?,
        )),
        _ => Ok((addr.to_owned(), default_port)),
    }
}

async fn dial(addr: &str, default_port: u16) -> Result<TcpStream> {
    let (h, p) = split_addr(addr, default_port)?;
    match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect((h.as_str(), p))).await {
        Ok(Ok(s)) => {
            let _ = s.set_nodelay(true);
            Ok(s)
        }
        Ok(Err(e)) => Err(WrapError::connection(
            "connection_lost",
            format!("wrap: cannot connect to {h}:{p}: {e}"),
        )),
        Err(_) => Err(WrapError::connection(
            "connection_lost",
            format!("wrap: connecting to {h}:{p} timed out"),
        )),
    }
}

/// One request and its response on a relay control or data connection (14.3), answering any
/// relay heartbeat seen meanwhile.
async fn relay_call<S>(io: &mut S, seq: &mut SeqTracker, op: &str, body: Value) -> Result<Value>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let caps = Caps::default();
    let id = RequestId::new_now();
    let mut env = Envelope::req(op, id, None, body);
    env.seq = seq.next_out();
    let lost =
        |e: String| WrapError::connection("connection_lost", format!("wrap: relay {op}: {e}"));
    write_frame(io, &env, &[], &caps)
        .await
        .map_err(|e| lost(e.to_string()))?;
    loop {
        let f = tokio::time::timeout(CONNECT_TIMEOUT, read_frame(io, &caps))
            .await
            .map_err(|_| lost("no answer within 60 s".to_owned()))?
            .map_err(|e| lost(e.to_string()))?;
        let e = f.envelope;
        if e.kind == Kind::Req && e.op == "heartbeat" {
            let mut res = Envelope::res_ok(
                &e,
                json!({"ts": wrap_proto::time::now_ms(), "uptime_ms": 0, "inflight": [], "session_deadline_ms": null}),
            );
            res.seq = seq.next_out();
            write_frame(io, &res, &[], &caps)
                .await
                .map_err(|e| lost(e.to_string()))?;
            continue;
        }
        if e.kind == Kind::Evt && e.op == "goodbye" {
            return Err(lost(format!("the relay said goodbye ({})", e.body)));
        }
        if e.kind != Kind::Res || e.id != Some(id) {
            continue;
        }
        if e.ok == Some(true) {
            return Ok(e.body);
        }
        return Err(match e.err {
            Some(err) => WrapError::from_wire(&err),
            None => lost("error without err".to_owned()),
        });
    }
}

/// Opens the transport of `ep` and returns the stream the inner WRAP frames run over.
pub async fn open(ep: &Endpoint) -> Result<BoxIo> {
    let trust = &ep.trust;
    let cred = ep.credential.as_ref();
    match &ep.mode {
        Mode::Listen { addr } => {
            let tcp = dial(addr, wrap_proto::limits::LISTEN_PORT).await?;
            let tls = handshake(
                tcp,
                trust,
                &trust.hosts_ca,
                &ep.host_uri,
                &ep.host_pins,
                cred,
            )
            .await?;
            Ok(Box::new(tls))
        }
        Mode::Wait {
            port,
            accept_timeout,
        } => {
            let listener = TcpListener::bind(("0.0.0.0", *port)).await.map_err(|e| {
                WrapError::connection(
                    "connection_lost",
                    format!("wrap: cannot bind port {port}: {e}"),
                )
            })?;
            let (tcp, peer) = tokio::time::timeout(*accept_timeout, listener.accept())
                .await
                .map_err(|_| {
                    WrapError::new(
                        ErrorKind::Timeout,
                        "timeout",
                        format!(
                            "wrap: no dial from {} on port {port} within {} ms",
                            ep.host_uri,
                            accept_timeout.as_millis()
                        ),
                    )
                })?
                .map_err(|e| {
                    WrapError::connection("connection_lost", format!("wrap: accept failed: {e}"))
                })?;
            drop(listener);
            crate::diag(&format!("accepted a dial from {peer}"));
            let _ = tcp.set_nodelay(true);
            let tls = handshake(
                tcp,
                trust,
                &trust.hosts_ca,
                &ep.host_uri,
                &ep.host_pins,
                cred,
            )
            .await?;
            Ok(Box::new(tls))
        }
        Mode::Relay {
            addr,
            relay_uri,
            pins,
        } => {
            let relays_ca = trust.relays_ca.as_ref().ok_or_else(|| {
                WrapError::new(
                    ErrorKind::Connection,
                    "trust",
                    "wrap: relay mode needs relays-ca.crt",
                )
            })?;
            let port = wrap_proto::limits::RELAY_PORT;
            // Control connection: relay_connect, then close_notify.
            let tcp = dial(addr, port).await?;
            let mut control = handshake(tcp, trust, relays_ca, relay_uri, pins, cred).await?;
            let mut seq = SeqTracker::new();
            let res = relay_call(
                &mut control,
                &mut seq,
                "relay_connect",
                json!({ "host_id": ep.host_uri }),
            )
            .await;
            {
                use tokio::io::AsyncWriteExt;
                let _ = tokio::time::timeout(Duration::from_secs(5), control.shutdown()).await;
            }
            drop(control);
            let pairing_id = res?
                .get("pairing_id")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| {
                    WrapError::protocol("bad_request", "wrap: relay_connect without pairing_id")
                })?;
            // A NEW data connection: relay_data, then the inner TLS over it (14.4, 14.10).
            let tcp = dial(addr, port).await?;
            let mut outer = handshake(tcp, trust, relays_ca, relay_uri, pins, cred).await?;
            let mut seq = SeqTracker::new();
            let paired = relay_call(
                &mut outer,
                &mut seq,
                "relay_data",
                json!({ "pairing_id": pairing_id, "role": "agent" }),
            )
            .await?;
            if paired.get("paired").and_then(Value::as_bool) != Some(true) {
                return Err(WrapError::connection(
                    "connection_lost",
                    "wrap: the relay did not pair the connection",
                ));
            }
            let inner = handshake(
                outer,
                trust,
                &trust.hosts_ca,
                &ep.host_uri,
                &ep.host_pins,
                cred,
            )
            .await?;
            Ok(Box::new(inner))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        assert_eq!(split_addr("h:1", 9).expect("a"), ("h".to_owned(), 1));
        assert_eq!(split_addr("h", 9).expect("a"), ("h".to_owned(), 9));
        assert_eq!(split_addr("[::1]:5", 9).expect("a"), ("::1".to_owned(), 5));
        assert_eq!(split_addr("[::1]", 9).expect("a"), ("::1".to_owned(), 9));
        assert!(split_addr("wrap://host/x", 9).is_err());
        assert!(split_addr("h:x", 9).is_err());
        assert_eq!(uri_name("wrap://host/build-07").expect("n"), "build-07");
        assert!(uri_name("wrap://user/x").is_err());
        assert!(uri_name("wrap://host/a b").is_err());
    }
}
