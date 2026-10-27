//! Relay mode, host side (PROTOCOL.md 4.3, 14.1–14.4, 14.7, 14.9).
//!
//! - **Control connection** (14.2): one long-lived outer mTLS connection to `relay.addr`
//!   (verified with [`TlsState::relay_connector`](crate::tls::TlsState::relay_connector): the
//!   host certificate as client certificate, the relay checked against Relays-CA/Root, the
//!   configured relay URI and pins). It sends `relay_register {host_id, ttl_ms}`, then keeps the
//!   registration alive with `heartbeat` (every `limits.heartbeat_ms`, and at least three times
//!   per `register_ttl_ms`), answers `relay_open` and carries `relay_seal` (14.7, through
//!   [`Countersigning`]). On stop (16.10 step 2) it stops accepting pairings (`relay_open` is
//!   refused with `shutting_down`) but keeps the registration until the stop sequence has
//!   written the final seal (step 7, [`FinalSeal`](crate::relay_countersign::FinalSeal)), sends
//!   that seal as `relay_seal`, waits up to
//!   [`FINAL_COUNTERSIGN_WAIT`](crate::relay_countersign::FINAL_COUNTERSIGN_WAIT) for the
//!   countersignature, and then deregisters with `goodbye {reason:"service_stop"}`.
//! - **Data connections** (14.4): for every `relay_open` the host answers `{}` at once and opens
//!   a *new* outer connection, sends `relay_data {pairing_id, role:"host"}`, waits for
//!   `{paired:true}` and then runs the inner TLS **server** handshake over the outer stream and
//!   [`crate::session::serve`] exactly as in the other topologies (4.4).
//! - **Backoff** (14.9): every dial reconnects with full-jitter exponential backoff
//!   (`limits.backoff_base_ms`, `limits.backoff_cap_ms`); a registration that succeeded resets
//!   it. A host superseded at the relay (`evt goodbye superseded`, 14.5) waits the full cap
//!   before re-registering and writes Event Log 1801.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context};
use serde::Serialize;
use serde_json::Value;
use tokio::io::{AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_rustls::client::TlsStream;
use tokio_util::sync::CancellationToken;
use wrap_proto::envelope::{Envelope, ErrorCode, ErrorObject, Kind};
use wrap_proto::frame::{read_frame, write_frame, Caps, Frame, FrameError, SeqTracker};
use wrap_proto::ids::RequestId;
use wrap_proto::messages::{
    GoodbyeEvt, GoodbyeReason, GoodbyeReq, HeartbeatReq, HeartbeatRes, RelayDataReq, RelayDataRes,
    RelayOpenReq, RelayOpenRes, RelayRegisterReq, RelayRegisterRes, RelayRole, RelaySealRes,
};

use crate::app::AppContext;
use crate::audit::{event_ids, EventLogEvent, Level};
use crate::config::RelayCfg;
use crate::identity::PeerInfo;
use crate::relay_countersign::Countersigning;

/// The relay-plane ops the host uses (14.3).
mod ops {
    pub const REGISTER: &str = "relay_register";
    pub const OPEN: &str = "relay_open";
    pub const DATA: &str = "relay_data";
    pub const SEAL: &str = "relay_seal";
    pub const HEARTBEAT: &str = "heartbeat";
    pub const GOODBYE: &str = "goodbye";
}

/// How long the host waits for the relay's answer to its `goodbye` on stop.
const DEREGISTER_WAIT: Duration = Duration::from_millis(2_000);
/// How long the stop sequence lets the relay client finish after the final seal: the
/// countersignature round trip, the deregistration, and some slack.
pub const STOP_LINGER: Duration = Duration::from_millis(
    crate::relay_countersign::FINAL_COUNTERSIGN_WAIT.as_millis() as u64
        + DEREGISTER_WAIT.as_millis() as u64
        + 500,
);
/// Extra time a data connection waits for `{paired}` past the pairing's `expires_ms`.
const PAIRING_SLACK_MS: i64 = 2_000;
/// Inbound control frames buffered between the reader task and the control loop.
const INBOX_DEPTH: usize = 16;

/// The outer stream: TLS client over TCP to the relay.
type Outer = TlsStream<TcpStream>;

/// How a control connection ended.
#[derive(Debug)]
enum Outcome {
    /// `stop` fired (after deregistering).
    Stopped,
    /// The relay replaced this registration with a newer one (14.5).
    Superseded,
    /// Anything else: a dial, handshake, registration, framing or liveness failure, or the
    /// relay shutting down. `registered` says whether a registration had succeeded.
    Lost {
        registered: bool,
        error: anyhow::Error,
    },
}

/// Runs relay mode until `stop`: the control connection with reconnects, and the data
/// connections it opens.
pub async fn run(
    ctx: Arc<AppContext>,
    cfg: RelayCfg,
    stop: CancellationToken,
) -> anyhow::Result<()> {
    // Unusable outer TLS material is a configuration error, not something to retry.
    ctx.tls
        .relay_connector(&cfg)
        .context("outer TLS configuration for the relay (14.1)")?;
    let mut countersign = Countersigning::new(cfg.countersign, ctx.seal_feed.clone());
    let base = ctx.config.limits.backoff_base_ms;
    let cap = ctx.config.limits.backoff_cap_ms;
    let mut attempt = 0u32;
    tracing::info!(relay = %cfg.addr, uri = %cfg.uri, countersign = cfg.countersign, "relay mode");
    loop {
        if stop.is_cancelled() {
            break;
        }
        let delay = match control_session(&ctx, &cfg, &mut countersign, &stop).await {
            Outcome::Stopped => break,
            Outcome::Superseded => {
                tracing::warn!(
                    relay = %cfg.addr,
                    host = %ctx.host.uri,
                    "ALERT: this host's relay registration was superseded by another connection (14.5); re-registering after {cap} ms"
                );
                ctx.eventlog.emit(&EventLogEvent {
                    id: event_ids::SUPERSEDED,
                    level: Level::Warning,
                    strings: vec![ctx.host.uri.to_string(), cfg.addr.clone()],
                });
                attempt = 0;
                Duration::from_millis(cap)
            }
            Outcome::Lost { registered, error } => {
                if registered {
                    attempt = 0;
                    tracing::warn!(relay = %cfg.addr, error = %format!("{error:#}"), "relay control connection lost");
                } else {
                    tracing::info!(relay = %cfg.addr, error = %format!("{error:#}"), "relay registration failed");
                }
                let d = super::backoff(base, cap, attempt);
                attempt = attempt.saturating_add(1);
                d
            }
        };
        tokio::select! {
            () = stop.cancelled() => break,
            () = tokio::time::sleep(delay) => {}
        }
    }
    Ok(())
}

/// Dials the relay and completes the outer mTLS handshake (14.1), each step bounded by
/// `tls.handshake_timeout_ms`.
async fn dial(ctx: &AppContext, cfg: &RelayCfg) -> anyhow::Result<Outer> {
    let connector = ctx.tls.relay_connector(cfg)?;
    let timeout = Duration::from_millis(ctx.config.tls.handshake_timeout_ms);
    let tcp = tokio::time::timeout(timeout, TcpStream::connect(&cfg.addr))
        .await
        .map_err(|_| anyhow!("connecting to {} timed out", cfg.addr))?
        .with_context(|| format!("connecting to {}", cfg.addr))?;
    let _ = tcp.set_nodelay(true);
    let tls = tokio::time::timeout(
        timeout,
        connector.connect(crate::tls::relay_server_name(&cfg.addr), tcp),
    )
    .await
    .map_err(|_| anyhow!("outer TLS handshake with {} timed out", cfg.addr))?
    .with_context(|| format!("outer TLS handshake with {}", cfg.addr))?;
    Ok(tls)
}

fn body<T: Serialize>(v: &T) -> Value {
    serde_json::to_value(v).unwrap_or_else(|_| Value::Object(serde_json::Map::new()))
}

/// The writing half of the control connection with its outbound `seq` (6.4).
struct ControlWriter {
    wr: WriteHalf<Outer>,
    seq: SeqTracker,
}

impl ControlWriter {
    async fn send(&mut self, mut env: Envelope) -> Result<(), FrameError> {
        env.seq = self.seq.next_out();
        env.ts = wrap_proto::time::now_ms();
        env.pay = 0;
        write_frame(&mut self.wr, &env, &[], &Caps::default()).await
    }

    async fn request<T: Serialize>(&mut self, op: &str, b: &T) -> Result<RequestId, FrameError> {
        let id = RequestId::new_now();
        self.send(Envelope::req(op, id, None, body(b))).await?;
        Ok(id)
    }
}

/// Reads control frames into a channel so the control loop can `select!` on them without
/// cancelling a half-read frame.
fn spawn_reader(
    mut rd: ReadHalf<Outer>,
) -> (
    mpsc::Receiver<Result<Frame, FrameError>>,
    tokio::task::JoinHandle<()>,
) {
    let (tx, rx) = mpsc::channel(INBOX_DEPTH);
    let task = tokio::spawn(async move {
        loop {
            let r = read_frame(&mut rd, &Caps::default()).await;
            let end = r.is_err();
            if tx.send(r).await.is_err() || end {
                break;
            }
        }
    });
    (rx, task)
}

/// Aborts the reader task when the control connection ends.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// One control connection: dial, register, serve until it ends.
async fn control_session(
    ctx: &Arc<AppContext>,
    cfg: &RelayCfg,
    countersign: &mut Countersigning,
    stop: &CancellationToken,
) -> Outcome {
    let lost = |registered: bool, error: anyhow::Error| Outcome::Lost { registered, error };
    let outer = tokio::select! {
        () = stop.cancelled() => return Outcome::Stopped,
        r = dial(ctx, cfg) => match r {
            Ok(s) => s,
            Err(e) => return lost(false, e),
        },
    };
    // The relay certificate this connection authenticated: countersignatures must verify
    // against it (14.7).
    let relay_leaf = outer
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|c| c.first())
        .map(|c| c.as_ref().to_vec())
        .unwrap_or_default();
    let (rd, wr) = tokio::io::split(outer);
    let (mut inbox, reader) = spawn_reader(rd);
    let _reader = AbortOnDrop(reader);
    let mut out = ControlWriter {
        wr,
        seq: SeqTracker::new(),
    };
    let mut seq_in = SeqTracker::new();
    let op_timeout = Duration::from_millis(ctx.config.limits.host_op_timeout_ms);

    // relay_register (14.4).
    let register = RelayRegisterReq {
        host_id: ctx.host.uri.clone(),
        ttl_ms: cfg.register_ttl_ms,
    };
    let reg_id = match out.request(ops::REGISTER, &register).await {
        Ok(id) => id,
        Err(e) => return lost(false, anyhow!(e).context("sending relay_register")),
    };
    let deadline = Instant::now() + op_timeout;
    let registered: RelayRegisterRes = loop {
        let frame = tokio::select! {
            () = stop.cancelled() => return Outcome::Stopped,
            f = tokio::time::timeout_at(deadline, inbox.recv()) => match f {
                Err(_) => return lost(false, anyhow!("no relay_register answer within {} ms", op_timeout.as_millis())),
                Ok(None) => return lost(false, anyhow!("relay closed the control connection")),
                Ok(Some(Err(e))) => return lost(false, anyhow!(e).context("control connection")),
                Ok(Some(Ok(f))) => f,
            },
        };
        let env = frame.envelope;
        if let Err(e) = seq_in.check_in(env.seq) {
            return lost(false, anyhow!(e));
        }
        if let Some(outcome) = goodbye_outcome(&env, false) {
            return outcome;
        }
        if env.kind == Kind::Res && env.id == Some(reg_id) {
            if !env.is_ok() {
                return lost(
                    false,
                    anyhow!("relay refused relay_register: {}", describe(&env)),
                );
            }
            match env.body_as() {
                Ok(b) => break b,
                Err(e) => return lost(false, anyhow!("relay_register answer: {}", e.message)),
            }
        }
        tracing::debug!(op = %env.op, kind = ?env.kind, "control frame before registration ignored");
    };
    let relay_id = registered.relay_id;
    tracing::info!(
        relay = %cfg.addr,
        relay_id = %relay_id,
        expires_ms = registered.expires_ms,
        "registered at the relay"
    );
    countersign.on_registered();

    // Liveness: the relay drops a registration `ttl_ms` (and a control connection 60 s) after
    // its last frame (14.5), so heartbeat well inside both.
    let every = ctx
        .config
        .limits
        .heartbeat_ms
        .min(cfg.register_ttl_ms / 3)
        .max(1_000);
    let mut ticker = tokio::time::interval(Duration::from_millis(every));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await;
    let mut heartbeat: Option<(RequestId, Instant)> = None;
    // After `stop`: no new pairings; the registration lives on for the final seal (16.10).
    let mut draining = false;
    let mut final_rx = ctx.final_seal.subscribe();
    // The final seal's `seq` and how long to wait for its countersignature.
    let mut final_wait: Option<(u64, Instant)> = None;

    loop {
        if draining && final_wait.is_none() {
            let fin = *final_rx.borrow_and_update();
            if let Some(f) = fin {
                if f.countersign && countersign.enabled() {
                    final_wait = Some((
                        f.seq,
                        Instant::now() + crate::relay_countersign::FINAL_COUNTERSIGN_WAIT,
                    ));
                } else {
                    deregister(&mut out, &mut inbox).await;
                    return Outcome::Stopped;
                }
            }
        }
        if let Some((seq, until)) = final_wait {
            let answered = countersign.answered_through() >= seq;
            if answered || Instant::now() >= until {
                if !answered {
                    tracing::error!(
                        seal_seq = seq,
                        "ALERT: the final seal was not countersigned before deregistering"
                    );
                }
                deregister(&mut out, &mut inbox).await;
                return Outcome::Stopped;
            }
        }
        let id = RequestId::new_now();
        if let Some(req) = countersign.next_request(id) {
            let env = Envelope::req(ops::SEAL, id, None, body(&req));
            tracing::debug!(seal_seq = req.seq, "relay_seal");
            if let Err(e) = out.send(env).await {
                return lost(true, anyhow!(e).context("sending relay_seal"));
            }
        }
        let final_deadline = final_wait.map(|(_, until)| until);
        tokio::select! {
            biased;
            () = stop.cancelled(), if !draining => {
                tracing::info!("stopping: relay pairings refused; registration kept for the final seal (16.10)");
                draining = true;
            }
            r = final_rx.changed(), if draining && final_wait.is_none() => {
                if r.is_err() {
                    // The context is gone: nothing more will be sealed.
                    deregister(&mut out, &mut inbox).await;
                    return Outcome::Stopped;
                }
            }
            () = sleep_until_opt(final_deadline) => {}
            f = inbox.recv() => {
                let frame = match f {
                    None => return lost(true, anyhow!("relay closed the control connection")),
                    Some(Err(FrameError::Eof)) => return lost(true, anyhow!("relay closed the control connection")),
                    Some(Err(e)) => return lost(true, anyhow!(e).context("control connection")),
                    Some(Ok(f)) => f,
                };
                let env = frame.envelope;
                if let Err(e) = seq_in.check_in(env.seq) {
                    return lost(true, anyhow!(e));
                }
                if let Some(outcome) = goodbye_outcome(&env, true) {
                    return outcome;
                }
                match env.kind {
                    Kind::Req => {
                        if let Err(e) = answer(ctx, cfg, &mut out, &env, &relay_id, draining).await {
                            return lost(true, anyhow!(e).context("answering the relay"));
                        }
                    }
                    Kind::Res => {
                        let Some(id) = env.id else { continue };
                        if heartbeat.as_ref().is_some_and(|(h, _)| *h == id) {
                            heartbeat = None;
                        } else if countersign.is_inflight(id) {
                            let result = if env.is_ok() {
                                env.body_as::<RelaySealRes>()
                            } else {
                                Err(env.err.clone().unwrap_or_else(|| {
                                    ErrorObject::new(ErrorCode::Internal, "relay_seal failed without an error object")
                                }))
                            };
                            let host_id = ctx.host.uri.to_string();
                            match countersign.on_response(&ctx.audit, &host_id, &relay_leaf, result).await {
                                Ok(seq) => tracing::info!(audit_seq = seq, "seal countersigned by the relay"),
                                Err(e) => tracing::error!(error = %e, "ALERT: seal not countersigned"),
                            }
                        } else {
                            tracing::debug!(op = %env.op, "unsolicited relay response ignored");
                        }
                    }
                    Kind::Evt => tracing::debug!(op = %env.op, "relay event ignored"),
                }
            }
            _ = ticker.tick() => {
                if let Some((_, sent)) = heartbeat {
                    if sent.elapsed() > op_timeout {
                        return lost(true, anyhow!("relay did not answer heartbeat within {} ms", op_timeout.as_millis()));
                    }
                } else {
                    match out.request(ops::HEARTBEAT, &HeartbeatReq {}).await {
                        Ok(id) => heartbeat = Some((id, Instant::now())),
                        Err(e) => return lost(true, anyhow!(e).context("sending heartbeat")),
                    }
                }
            }
            () = countersign.changed() => {}
        }
    }
}

/// Sleeps until `at`, or forever without one (for use inside `select!`).
async fn sleep_until_opt(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// A relay `goodbye` event ends the control connection (14.3, 14.5).
fn goodbye_outcome(env: &Envelope, registered: bool) -> Option<Outcome> {
    if env.kind != Kind::Evt || env.op != ops::GOODBYE {
        return None;
    }
    let reason = env.body_as::<GoodbyeEvt>().map(|g| g.reason);
    Some(match reason {
        Ok(GoodbyeReason::Superseded) => Outcome::Superseded,
        Ok(r) => Outcome::Lost {
            registered,
            error: anyhow!("relay said goodbye ({r:?})"),
        },
        Err(e) => Outcome::Lost {
            registered,
            error: anyhow!("relay goodbye: {}", e.message),
        },
    })
}

fn describe(env: &Envelope) -> String {
    env.err.as_ref().map_or_else(
        || "no error object".to_owned(),
        |e| format!("{}: {}", e.code.as_str(), e.message),
    )
}

/// Answers a relay request on the control connection.
async fn answer(
    ctx: &Arc<AppContext>,
    cfg: &RelayCfg,
    out: &mut ControlWriter,
    env: &Envelope,
    relay_id: &str,
    draining: bool,
) -> Result<(), FrameError> {
    let Some(id) = env.id else {
        return Ok(());
    };
    match env.op.as_str() {
        ops::OPEN if draining => {
            let e = ErrorObject::new(ErrorCode::ShuttingDown, "the host is stopping (16.10)");
            out.send(Envelope::res_err(id, &env.op, None, e)).await
        }
        ops::OPEN => match env.body_as::<RelayOpenReq>() {
            Ok(open) => {
                out.send(Envelope::res_ok(env, body(&RelayOpenRes {})))
                    .await?;
                tracing::info!(pairing_id = %open.pairing_id, agent = %open.agent_uri, "relay_open");
                tokio::spawn(data_connection(
                    Arc::clone(ctx),
                    cfg.clone(),
                    open,
                    relay_id.to_owned(),
                ));
                Ok(())
            }
            Err(e) => out.send(Envelope::res_err(id, &env.op, None, e)).await,
        },
        ops::HEARTBEAT => {
            let res = HeartbeatRes {
                ts: wrap_proto::time::now_ms(),
                uptime_ms: u64::try_from(ctx.started.elapsed().as_millis()).unwrap_or(u64::MAX),
                inflight: Vec::new(),
                session_deadline_ms: None,
            };
            out.send(Envelope::res_ok(env, body(&res))).await
        }
        other => {
            let e = ErrorObject::new(
                ErrorCode::BadRequest,
                format!("unexpected relay request {other:?}"),
            );
            out.send(Envelope::res_err(id, &env.op, None, e)).await
        }
    }
}

/// Deregisters on stop (16.10, after the final seal): `goodbye {reason:"service_stop"}`, a short
/// wait for the answer, `close_notify`.
async fn deregister(
    out: &mut ControlWriter,
    inbox: &mut mpsc::Receiver<Result<Frame, FrameError>>,
) {
    let req = GoodbyeReq {
        reason: "service_stop".to_owned(),
    };
    if let Ok(id) = out.request(ops::GOODBYE, &req).await {
        let _ = tokio::time::timeout(DEREGISTER_WAIT, async {
            while let Some(Ok(f)) = inbox.recv().await {
                if f.envelope.kind == Kind::Res && f.envelope.id == Some(id) {
                    break;
                }
            }
        })
        .await;
    }
    let _ = out.wr.shutdown().await;
    tracing::info!("deregistered from the relay");
}

/// One data connection (14.4): a new outer connection, `relay_data {role:"host"}`, the
/// `{paired:true}` answer, then the inner TLS server handshake and the session layer.
async fn data_connection(
    ctx: Arc<AppContext>,
    cfg: RelayCfg,
    open: RelayOpenReq,
    relay_id: String,
) {
    let pairing_id = open.pairing_id.clone();
    let paired = async {
        let mut outer = dial(&ctx, &cfg).await?;
        let relay_addr = outer.get_ref().0.peer_addr().ok();
        let req = RelayDataReq {
            pairing_id: open.pairing_id.clone(),
            role: RelayRole::Host,
        };
        let id = RequestId::new_now();
        let mut env = Envelope::req(ops::DATA, id, None, body(&req));
        env.seq = 1;
        write_frame(&mut outer, &env, &[], &Caps::default())
            .await
            .context("sending relay_data")?;
        let wait_ms = open
            .expires_ms
            .saturating_sub(wrap_proto::time::now_ms())
            .saturating_add(PAIRING_SLACK_MS)
            .clamp(1_000, 120_000);
        let wait = Duration::from_millis(u64::try_from(wait_ms).unwrap_or(1_000));
        let frame = tokio::time::timeout(wait, read_frame(&mut outer, &Caps::default()))
            .await
            .map_err(|_| anyhow!("no relay_data answer within {} ms", wait.as_millis()))?
            .context("reading the relay_data answer")?;
        let res = frame.envelope;
        if res.seq != 1 || res.kind != Kind::Res || res.id != Some(id) {
            bail!(
                "unexpected frame instead of the relay_data answer ({} {:?})",
                res.op,
                res.kind
            );
        }
        if !res.is_ok() {
            bail!("relay refused relay_data: {}", describe(&res));
        }
        let body: RelayDataRes = res
            .body_as()
            .map_err(|e| anyhow!("relay_data answer: {}", e.message))?;
        if !body.paired {
            bail!("relay_data answered without paired:true");
        }
        anyhow::Ok((outer, relay_addr))
    }
    .await;
    match paired {
        Err(e) => {
            tracing::warn!(pairing_id = %pairing_id, error = %format!("{e:#}"), "relay data connection failed");
        }
        Ok((outer, relay_addr)) => {
            tracing::info!(pairing_id = %pairing_id, agent = %open.agent_uri, "paired; inner TLS handshake");
            // The host never sees the agent's address: `ip`/`port` are the relay's, and the
            // relay registration id and the agent URI the relay announced go in
            // `relay_id`/`relay_peer` (15.5 `peer`).
            let peer = PeerInfo {
                ip: relay_addr.map(|a| a.ip().to_string()).unwrap_or_default(),
                port: relay_addr.map_or(0, |a| a.port()),
                relay_id: Some(relay_id),
                relay_peer: Some(open.agent_uri.to_string()),
            };
            super::accept_and_serve(ctx, outer, peer, None, None).await;
        }
    }
}
