//! Control connections (`docs/PROTOCOL.md` 14.2–14.5): the per-connection frame loop for
//! `relay_register`, `relay_connect`, `relay_seal`, `heartbeat` and `goodbye`, and the
//! relay-initiated `relay_open` to the host.
//!
//! **Class binding (14.3).** `relay_register` is accepted only from a certificate chaining to
//! Hosts-CA whose SAN URI equals `host_id`; `relay_connect` only from a certificate chaining to
//! Agents-CA, with a `host_id` of class `host`. Anything else is answered `auth_failed` and the
//! connection is closed. `relay_seal` requires a registration held by the same connection.
//!
//! **Liveness (14.5).** A control connection is dropped `register_drop_ms` after its last frame,
//! and a registration additionally after its clamped `ttl_ms` without a frame; every frame
//! refreshes both. A duplicate register for the same `host_id` from another connection wins;
//! the older connection receives `evt goodbye {reason:"superseded", grace_ms:0}` and is closed.
//! At relay shutdown every control connection receives `evt goodbye {reason:"shutting_down"}`.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use wrap_proto::envelope::{Envelope, ErrorCode, ErrorObject, Evt, Kind};
use wrap_proto::frame::{read_frame, Caps, Frame, SeqTracker};
use wrap_proto::ids::RequestId;
use wrap_proto::limits;
use wrap_proto::messages::{
    GoodbyeEvt, GoodbyeReason, GoodbyeRes, HeartbeatRes, RelayConnectReq, RelayConnectRes,
    RelayOpenReq, RelayRegisterReq, RelayRegisterRes, RelaySealReq,
};
use wrap_proto::uri::{Class, WrapUri};

use crate::audit::{ConnectResult, PeerAddr, RelayRecord};
use crate::pairing::{ControlHandle, DataStream};
use crate::server::RelayState;
use crate::splice;
use crate::tls::PeerIdentity;
use crate::wire;

/// Frames a control connection may have queued before the sender waits (back-pressure).
pub const OUTBOX_DEPTH: usize = 64;

/// The relay-plane ops (14.3).
pub mod ops {
    /// host → relay.
    pub const REGISTER: &str = "relay_register";
    /// relay → host.
    pub const OPEN: &str = "relay_open";
    /// agent → relay.
    pub const CONNECT: &str = "relay_connect";
    /// host → relay.
    pub const SEAL: &str = "relay_seal";
    /// Either direction.
    pub const HEARTBEAT: &str = "heartbeat";
    /// Request from a dialer, event from the relay.
    pub const GOODBYE: &str = "goodbye";
}

/// The relay's `goodbye` event (14.3): no `id`, no `sid`, `grace_ms` 0.
pub fn goodbye_event(reason: GoodbyeReason) -> Envelope {
    Envelope::evt(
        ops::GOODBYE,
        None,
        None,
        Evt::Goodbye,
        wire::body(&GoodbyeEvt {
            reason,
            grace_ms: 0,
        }),
    )
}

fn ms_i64(d: Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

struct Registered {
    host_id: WrapUri,
    lifetime: Duration,
}

#[derive(Debug, PartialEq, Eq)]
enum Flow {
    Continue,
    Close,
}

#[derive(Debug)]
enum Exit {
    Closed,
    Shutdown,
    Expired,
    Eof,
    Frame(String),
}

struct ControlConn {
    state: Arc<RelayState>,
    id: PeerIdentity,
    peer: PeerAddr,
    ctl: ControlHandle,
    reader: ReadHalf<DataStream>,
    seq_in: SeqTracker,
    registered: Option<Registered>,
    last_frame: Instant,
}

/// Serves a control connection whose first frame is `first` (already read, `seq` 1).
pub async fn serve_control(
    state: Arc<RelayState>,
    stream: DataStream,
    id: PeerIdentity,
    peer: PeerAddr,
    first: Frame,
) {
    let conn_id = format!("rc-{}", wrap_proto::random_hex(4));
    let (reader, writer) = tokio::io::split(stream);
    let (tx, rx) = mpsc::channel(OUTBOX_DEPTH);
    let close = CancellationToken::new();
    let ctl = ControlHandle::new(conn_id.clone(), peer.clone(), tx, close.clone());
    let writer_task = tokio::spawn(writer_loop(writer, rx, close));
    tracing::debug!(conn_id = %conn_id, principal = %id.uri, peer = %peer, "control connection");

    let mut conn = ControlConn {
        state: Arc::clone(&state),
        id,
        peer,
        ctl: ctl.clone(),
        reader,
        seq_in: SeqTracker::new(),
        registered: None,
        last_frame: Instant::now(),
    };
    let exit = conn.run(first).await;
    match &exit {
        Exit::Frame(e) => {
            tracing::info!(conn_id = %conn_id, error = %e, "control connection closed on a framing error (6.5)")
        }
        Exit::Expired => {
            tracing::info!(conn_id = %conn_id, "control connection dropped: no frame within its lifetime (14.5)")
        }
        other => tracing::debug!(conn_id = %conn_id, exit = ?other, "control connection ending"),
    }
    if matches!(exit, Exit::Shutdown) {
        ctl.send(goodbye_event(GoodbyeReason::ShuttingDown));
    }
    if let Some(reg) = conn.registered.take() {
        if state.registry.deregister(&reg.host_id, &conn_id) {
            tracing::info!(host = %reg.host_id, conn_id = %conn_id, "registration dropped");
        }
    }
    ctl.close();
    drop(conn);
    drop(ctl);
    if let Err(e) = writer_task.await {
        tracing::debug!(error = %e, "control writer task failed");
    }
}

/// Numbers and writes every queued frame (6.4); on close, flushes what is queued (a `goodbye`
/// event in particular) and shuts the stream down with `close_notify`.
async fn writer_loop(
    mut w: WriteHalf<DataStream>,
    mut rx: mpsc::Receiver<Envelope>,
    close: CancellationToken,
) {
    let mut seq = SeqTracker::new();
    loop {
        tokio::select! {
            biased;
            msg = rx.recv() => match msg {
                Some(env) => {
                    if let Err(e) = wire::write_seq(&mut w, env, seq.next_out()).await {
                        tracing::debug!(error = %e, "control write failed");
                        break;
                    }
                }
                None => break,
            },
            () = close.cancelled() => {
                while let Ok(env) = rx.try_recv() {
                    if wire::write_seq(&mut w, env, seq.next_out()).await.is_err() {
                        break;
                    }
                }
                break;
            }
        }
    }
    let _ = w.shutdown().await;
}

impl ControlConn {
    fn lifetime(&self) -> Duration {
        let drop_after = Duration::from_millis(self.state.config.relay.register_drop_ms);
        match &self.registered {
            Some(r) => r.lifetime.min(drop_after),
            None => drop_after,
        }
    }

    fn deadline(&self) -> Instant {
        self.last_frame + self.lifetime()
    }

    async fn run(&mut self, first: Frame) -> Exit {
        let caps = Caps::default();
        let mut next = Some(first);
        loop {
            let frame = match next.take() {
                Some(f) => f,
                None => {
                    let deadline = self.deadline();
                    let close = self.ctl.close_token().clone();
                    let shutdown = self.state.shutdown.clone();
                    tokio::select! {
                        () = close.cancelled() => return Exit::Closed,
                        () = shutdown.cancelled() => return Exit::Shutdown,
                        r = tokio::time::timeout_at(deadline, read_frame(&mut self.reader, &caps)) => match r {
                            Err(_) => return Exit::Expired,
                            Ok(Err(wrap_proto::frame::FrameError::Eof)) => return Exit::Eof,
                            Ok(Err(e)) => return Exit::Frame(e.to_string()),
                            Ok(Ok(f)) => f,
                        },
                    }
                }
            };
            if let Err(e) = self.seq_in.check_in(frame.envelope.seq) {
                return Exit::Frame(e.to_string());
            }
            self.last_frame = Instant::now();
            if self.handle(frame.envelope).await == Flow::Close {
                return Exit::Closed;
            }
        }
    }

    async fn reply(&self, env: Envelope) {
        if !self.ctl.send_wait(env).await {
            tracing::debug!(conn_id = %self.ctl.conn_id, "reply dropped: connection closing");
        }
    }

    async fn fail(&self, req: &Envelope, err: ErrorObject, close: bool) -> Flow {
        tracing::info!(
            conn_id = %self.ctl.conn_id,
            principal = %self.id.uri,
            op = %req.op,
            code = %err.code.as_str(),
            "refused: {}",
            err.message
        );
        self.reply(wire::err(wire::req_id(req), &req.op, err)).await;
        if close {
            Flow::Close
        } else {
            Flow::Continue
        }
    }

    async fn handle(&mut self, env: Envelope) -> Flow {
        match env.kind {
            Kind::Res => {
                if !self.ctl.complete(env) {
                    tracing::debug!(conn_id = %self.ctl.conn_id, "unsolicited response ignored");
                }
                Flow::Continue
            }
            Kind::Evt => Flow::Continue,
            Kind::Req => match env.op.as_str() {
                ops::REGISTER => self.register(&env).await,
                ops::CONNECT => self.connect(&env).await,
                ops::SEAL => self.seal(&env).await,
                ops::HEARTBEAT => self.heartbeat(&env).await,
                ops::GOODBYE => {
                    self.reply(wire::ok(
                        wire::req_id(&env),
                        ops::GOODBYE,
                        wire::body(&GoodbyeRes {}),
                    ))
                    .await;
                    Flow::Close
                }
                splice::OP_RELAY_DATA => {
                    let e = ErrorObject::new(
                        ErrorCode::BadRequest,
                        "relay_data must be the first frame of a new data connection (14.4)",
                    );
                    self.fail(&env, e, true).await
                }
                other => {
                    let e = ErrorObject::new(
                        ErrorCode::BadRequest,
                        format!("unknown relay op {other:?}"),
                    );
                    self.fail(&env, e, false).await
                }
            },
        }
    }

    async fn register(&mut self, env: &Envelope) -> Flow {
        let body: RelayRegisterReq = match env.body_as() {
            Ok(b) => b,
            Err(e) => return self.fail(env, e, false).await,
        };
        if self.id.class != Class::Host || body.host_id != self.id.uri {
            let e = ErrorObject::new(
                ErrorCode::AuthFailed,
                "relay_register requires a Hosts-CA certificate whose SAN URI equals host_id (14.3)",
            );
            return self.fail(env, e, true).await;
        }
        let ttl_ms = body
            .ttl_ms
            .clamp(limits::RELAY_TTL_MIN_MS, limits::RELAY_TTL_MAX_MS);
        let superseded =
            match self
                .state
                .registry
                .register(&body.host_id, &self.id.fp, self.ctl.clone())
            {
                Ok(s) => s,
                Err(e) => return self.fail(env, e, false).await,
            };
        if let Some(old) = &superseded {
            tracing::warn!(
                host = %body.host_id,
                old_conn_id = %old.conn_id,
                old_peer = %old.peer,
                new_conn_id = %self.ctl.conn_id,
                new_peer = %self.peer,
                "ALERT: registration superseded (14.5)"
            );
            if !old.send(goodbye_event(GoodbyeReason::Superseded)) {
                tracing::debug!(conn_id = %old.conn_id, "superseded connection could not take the goodbye");
            }
            old.close();
        }
        let record = RelayRecord::Register {
            host_id: body.host_id.to_string(),
            host_fp: self.id.fp.clone(),
            conn_id: self.ctl.conn_id.clone(),
            peer: self.peer.clone(),
            ttl_ms,
            superseded_conn_id: superseded.map(|o| o.conn_id),
        };
        if let Err(e) = self.state.audit.append_async(record).await {
            tracing::error!(error = %e, "audit write failed; registration refused");
            self.state
                .registry
                .deregister(&body.host_id, &self.ctl.conn_id);
            return self
                .fail(
                    env,
                    ErrorObject::new(ErrorCode::Internal, "relay audit write failed"),
                    true,
                )
                .await;
        }
        self.registered = Some(Registered {
            host_id: body.host_id.clone(),
            lifetime: Duration::from_millis(ttl_ms),
        });
        tracing::info!(host = %body.host_id, conn_id = %self.ctl.conn_id, peer = %self.peer, ttl_ms, "registered");
        let res = RelayRegisterRes {
            relay_id: format!("rl-{}", wrap_proto::random_hex(4)),
            expires_ms: wrap_proto::now_ms().saturating_add(ms_i64(self.lifetime())),
        };
        self.reply(wire::ok(wire::req_id(env), ops::REGISTER, wire::body(&res)))
            .await;
        Flow::Continue
    }

    async fn audit_connect(
        &self,
        host_id: &WrapUri,
        pairing_id: Option<String>,
        result: ConnectResult,
    ) -> bool {
        let record = RelayRecord::Connect {
            agent_uri: self.id.uri.to_string(),
            agent_fp: self.id.fp.clone(),
            host_id: host_id.to_string(),
            peer: self.peer.clone(),
            pairing_id,
            result,
        };
        match self.state.audit.append_async(record).await {
            Ok(_) => true,
            Err(e) => {
                tracing::error!(error = %e, "audit write failed for connect");
                false
            }
        }
    }

    async fn connect(&mut self, env: &Envelope) -> Flow {
        let body: RelayConnectReq = match env.body_as() {
            Ok(b) => b,
            Err(e) => return self.fail(env, e, false).await,
        };
        if self.id.class != Class::Agent || body.host_id.class != Class::Host {
            let e = ErrorObject::new(
                ErrorCode::AuthFailed,
                "relay_connect requires an Agents-CA certificate and a wrap://host/ host_id (14.3)",
            );
            return self.fail(env, e, true).await;
        }
        let state = Arc::clone(&self.state);
        let minted = match state
            .registry
            .begin_connect(&self.id.uri, &body.host_id, &state.acl)
        {
            Ok(m) => m,
            Err(refusal) => {
                self.audit_connect(&body.host_id, None, refusal.result)
                    .await;
                return self.fail(env, refusal.error, false).await;
            }
        };
        let deadline = Instant::now() + state.registry.limits().pairing_ttl;
        let open = RelayOpenReq {
            pairing_id: minted.pairing_id.clone(),
            agent_uri: self.id.uri.clone(),
            expires_ms: minted.expires_ms,
        };
        let open = Envelope::req(ops::OPEN, RequestId::new_now(), None, wire::body(&open));
        let outcome = minted
            .host
            .request(open, deadline.saturating_duration_since(Instant::now()))
            .await;
        let refused = match outcome {
            Ok(res) if res.is_ok() => None,
            Ok(res) => Some(ErrorObject::new(
                ErrorCode::NotFound,
                format!(
                    "host refused relay_open: {}",
                    res.err
                        .map(|e| e.code.as_str().to_owned())
                        .unwrap_or_else(|| "no error object".to_owned())
                ),
            )),
            Err(e) => Some(e),
        };
        if let Some(e) = refused {
            for mut p in state.registry.abandon(&minted.pairing_id) {
                let gone = ErrorObject::new(ErrorCode::NotFound, "pairing abandoned");
                wire::answer_and_close(
                    &mut p.stream,
                    wire::err(p.req_id, splice::OP_RELAY_DATA, gone),
                )
                .await;
            }
            self.audit_connect(&body.host_id, None, ConnectResult::NotFound)
                .await;
            return self.fail(env, e, false).await;
        }
        splice::spawn_expiry(Arc::clone(&state), minted.pairing_id.clone(), deadline);
        if !self
            .audit_connect(
                &body.host_id,
                Some(minted.pairing_id.clone()),
                ConnectResult::Pending,
            )
            .await
        {
            state.registry.abandon(&minted.pairing_id);
            return self
                .fail(
                    env,
                    ErrorObject::new(ErrorCode::Internal, "relay audit write failed"),
                    false,
                )
                .await;
        }
        tracing::info!(
            agent = %self.id.uri,
            host = %body.host_id,
            pairing_id = %minted.pairing_id,
            "pairing pending"
        );
        let res = RelayConnectRes {
            pairing_id: minted.pairing_id,
            expires_ms: minted.expires_ms,
        };
        self.reply(wire::ok(wire::req_id(env), ops::CONNECT, wire::body(&res)))
            .await;
        Flow::Continue
    }

    async fn seal(&mut self, env: &Envelope) -> Flow {
        if self.id.class != Class::Host {
            let e = ErrorObject::new(
                ErrorCode::AuthFailed,
                "relay_seal is accepted from hosts only (14.3)",
            );
            return self.fail(env, e, true).await;
        }
        let Some(host_id) = self.registered.as_ref().map(|r| r.host_id.clone()) else {
            let e = ErrorObject::new(
                ErrorCode::BadRequest,
                "relay_seal requires a registration on this connection",
            );
            return self.fail(env, e, false).await;
        };
        let body: RelaySealReq = match env.body_as() {
            Ok(b) => b,
            Err(e) => return self.fail(env, e, false).await,
        };
        match self
            .state
            .signer
            .seal_async(&self.state.audit, host_id, body)
            .await
        {
            Ok(res) => {
                self.reply(wire::ok(wire::req_id(env), ops::SEAL, wire::body(&res)))
                    .await;
                Flow::Continue
            }
            Err(e) => self.fail(env, e, false).await,
        }
    }

    async fn heartbeat(&mut self, env: &Envelope) -> Flow {
        let now = Instant::now();
        let res = HeartbeatRes {
            ts: wrap_proto::now_ms(),
            uptime_ms: u64::try_from(self.state.started.elapsed().as_millis()).unwrap_or(u64::MAX),
            inflight: self.ctl.inflight(),
            session_deadline_ms: self
                .registered
                .as_ref()
                .map(|_| ms_i64(self.deadline().saturating_duration_since(now))),
        };
        self.reply(wire::ok(
            wire::req_id(env),
            ops::HEARTBEAT,
            wire::body(&res),
        ))
        .await;
        Flow::Continue
    }
}
