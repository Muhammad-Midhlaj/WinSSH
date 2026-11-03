//! One inner WRAP connection (PROTOCOL.md 6, 8.2–8.5, 9.10): the frame loop, the writer task
//! that assigns `seq`/`ts`/`pay` under its own ordering, heartbeats, idle and stall detection,
//! and the goodbye/close ordering.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::Duration;

use bytes::Bytes;
use parking_lot::Mutex;
use serde_json::json;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use wrap_proto::envelope::{Envelope, ErrorCode, ErrorObject, Evt, Kind, PROTOCOL_VERSION};
use wrap_proto::frame::{encode_frame, read_frame, Caps, Frame, FrameError, SeqTracker};
use wrap_proto::ids::{random_hex, RequestId, Sid};
use wrap_proto::messages::{Channel, GoodbyeReason};
use wrap_proto::uri::WrapUri;

use super::{hello, Session, SessionState};
use crate::app::AppContext;
use crate::audit::{AuthFail, AuthFailReason, Record};
use crate::identity::PeerInfo;

/// Frames queued for the writer before senders wait (backpressure; never on client acks).
const OUT_QUEUE: usize = 256;
/// Liveness check period.
const TICK: Duration = Duration::from_millis(500);
/// How long the writer may take to send `close_notify`.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(2_000);

/// One frame queued for the writer: `seq`, `ts` and `pay` are filled when it is written (6.4).
#[derive(Debug)]
pub struct OutFrame {
    /// The envelope.
    pub env: Envelope,
    /// The payload.
    pub payload: Bytes,
}

/// A send on a connection that is gone.
#[derive(Debug, thiserror::Error)]
pub enum ConnError {
    /// The connection is closed or dead.
    #[error("connection closed")]
    Closed,
}

/// One connection (2, 7.4).
#[derive(Debug)]
pub struct Connection {
    /// Host-assigned connection id (7.4).
    pub conn_id: String,
    /// Where it came from (audit `peer`).
    pub peer: PeerInfo,
    out: mpsc::Sender<OutFrame>,
    /// Per `(job, channel)`: the last output `seq` delivered on this connection (11.3).
    pub cursors: Mutex<HashMap<(RequestId, Channel), u64>>,
    attachments: Mutex<HashMap<RequestId, (u64, CancellationToken)>>,
    next_attachment: std::sync::atomic::AtomicU64,
    /// The connection must stop now (stall, heartbeat death, writer end).
    pub dead: CancellationToken,
    closing: CancellationToken,
    goodbye_sent: AtomicBool,
    sid: OnceLock<Sid>,
    session: OnceLock<Weak<Session>>,
    last_rx: Mutex<Instant>,
    last_tx: Mutex<Instant>,
    host_reqs: Mutex<HashMap<RequestId, Instant>>,
    streams: AtomicUsize,
}

impl Connection {
    fn new(peer: PeerInfo, out: mpsc::Sender<OutFrame>) -> Connection {
        let now = Instant::now();
        Connection {
            conn_id: random_hex(8),
            peer,
            out,
            cursors: Mutex::new(HashMap::new()),
            attachments: Mutex::new(HashMap::new()),
            next_attachment: std::sync::atomic::AtomicU64::new(1),
            dead: CancellationToken::new(),
            closing: CancellationToken::new(),
            goodbye_sent: AtomicBool::new(false),
            sid: OnceLock::new(),
            session: OnceLock::new(),
            last_rx: Mutex::new(now),
            last_tx: Mutex::new(now),
            host_reqs: Mutex::new(HashMap::new()),
            streams: AtomicUsize::new(0),
        }
    }

    /// The session this connection carries (after `hello`).
    pub fn sid(&self) -> Option<Sid> {
        self.sid.get().copied()
    }

    pub(crate) fn bind_session(&self, s: &Arc<Session>) {
        let _ = self.sid.set(s.sid);
        let _ = self.session.set(Arc::downgrade(s));
    }

    fn session(&self) -> Option<Arc<Session>> {
        self.session.get().and_then(Weak::upgrade)
    }

    /// Queues a frame (the writer assigns `seq`/`ts`/`pay`, 6.4). Waits while the queue is full;
    /// fails once the connection is gone.
    pub async fn send(&self, env: Envelope, payload: Bytes) -> Result<(), ConnError> {
        if self.dead.is_cancelled() {
            return Err(ConnError::Closed);
        }
        let frame = OutFrame { env, payload };
        tokio::select! {
            r = self.out.send(frame) => r.map_err(|_| ConnError::Closed),
            () = self.dead.cancelled() => Err(ConnError::Closed),
        }
    }

    /// Sends a `res` answering `req` with `body`, or the error.
    pub async fn respond(&self, req: &Envelope, result: Result<serde_json::Value, ErrorObject>) {
        let id = req.id.unwrap_or(RequestId::ZERO);
        let mut env = match result {
            Ok(body) => Envelope::res_ok(req, body),
            Err(err) => Envelope::res_err(id, &req.op, req.sid, err),
        };
        if env.sid.is_none() {
            env.sid = self.sid();
        }
        let _ = self.send(env, Bytes::new()).await;
    }

    /// Whether `goodbye` was emitted on this connection (9.10: new requests get `shutting_down`).
    pub fn goodbye_sent(&self) -> bool {
        self.goodbye_sent.load(Ordering::SeqCst)
    }

    /// Sends `evt goodbye` once (9.10).
    pub async fn send_goodbye(&self, sid: Sid, reason: GoodbyeReason, grace_ms: u64) {
        if self.goodbye_sent.swap(true, Ordering::SeqCst) {
            return;
        }
        let env = Envelope::evt(
            "goodbye",
            None,
            Some(sid),
            Evt::Goodbye,
            json!({ "reason": reason, "grace_ms": grace_ms }),
        );
        let _ = self.send(env, Bytes::new()).await;
    }

    /// Orderly close (6.6): the writer sends what is queued, then `close_notify`; the reader
    /// keeps reading for at most the post-goodbye window.
    pub fn close_graceful(&self) {
        self.closing.cancel();
    }

    /// Immediate close.
    pub fn kill(&self) {
        self.dead.cancel();
    }

    /// Starts a stream of a job's events on this connection, replacing (cancelling) an earlier
    /// one for the same job (11.3: re-attaching only moves the cursor). Returns the attachment's
    /// generation (for [`Connection::end_attachment`]) and its cancellation token.
    pub fn begin_attachment(&self, job_id: RequestId) -> (u64, CancellationToken) {
        let token = self.dead.child_token();
        let generation = self.next_attachment.fetch_add(1, Ordering::Relaxed);
        if let Some((_, old)) = self
            .attachments
            .lock()
            .insert(job_id, (generation, token.clone()))
        {
            old.cancel();
        }
        (generation, token)
    }

    /// Ends the stream of generation `generation` (if it is still the current one).
    pub fn end_attachment(&self, job_id: RequestId, generation: u64) {
        let mut a = self.attachments.lock();
        if a.get(&job_id).is_some_and(|(g, _)| *g == generation) {
            a.remove(&job_id);
        }
    }

    /// Detaches a job's stream (9.3 `detach:true`).
    pub fn detach_job(&self, job_id: RequestId) {
        if let Some((_, t)) = self.attachments.lock().remove(&job_id) {
            t.cancel();
        }
    }

    /// Marks a `read_file` (or other) stream in progress (8.4 rule 2 "in-flight work").
    pub fn stream_started(&self) -> StreamGuard<'_> {
        self.streams.fetch_add(1, Ordering::Relaxed);
        StreamGuard(self)
    }

    /// The cursor of `(job, channel)` on this connection (0 = from the beginning).
    pub fn cursor(&self, job_id: RequestId, ch: Channel) -> u64 {
        self.cursors.lock().get(&(job_id, ch)).copied().unwrap_or(0)
    }

    /// Sets a job's cursors from the client (`hello.resume_streams`, `stream_output`) and cancels
    /// its stream, so that no delivery still in flight can move them afterwards (11.3: the
    /// client's cursor wins over a superseded replay).
    pub fn reset_cursors(&self, job_id: RequestId, stdout_seq: u64, stderr_seq: u64) {
        let mut a = self.attachments.lock();
        if let Some((_, t)) = a.remove(&job_id) {
            t.cancel();
        }
        let mut c = self.cursors.lock();
        c.insert((job_id, Channel::Stdout), stdout_seq);
        c.insert((job_id, Channel::Stderr), stderr_seq);
    }

    /// Records a delivery of attachment `generation`; `false` (cursor unchanged) once that
    /// attachment was replaced, detached or reset.
    pub fn advance_cursor(
        &self,
        job_id: RequestId,
        ch: Channel,
        seq: u64,
        generation: u64,
    ) -> bool {
        let a = self.attachments.lock();
        if !a.get(&job_id).is_some_and(|(g, _)| *g == generation) {
            return false;
        }
        self.cursors.lock().insert((job_id, ch), seq);
        true
    }

    fn has_streams(&self) -> bool {
        self.streams.load(Ordering::Relaxed) > 0 || !self.attachments.lock().is_empty()
    }
}

/// Decrements the stream count when dropped.
#[derive(Debug)]
pub struct StreamGuard<'a>(&'a Connection);

impl Drop for StreamGuard<'_> {
    fn drop(&mut self) {
        self.0.streams.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The writer (6.3): one frame at a time, contiguously, flushed; `seq` assigned in order of
/// writing; a write making no progress for `write_stall_ms` kills the connection (6.7).
async fn writer_task<W: AsyncWrite + Unpin>(
    mut w: W,
    mut rx: mpsc::Receiver<OutFrame>,
    conn: Arc<Connection>,
    caps: Caps,
    stall: Duration,
) {
    let mut seq = SeqTracker::new();
    let mut graceful = false;
    loop {
        let frame = tokio::select! {
            biased;
            () = conn.dead.cancelled() => break,
            f = rx.recv() => match f {
                Some(f) => f,
                None => { graceful = true; break }
            },
            () = conn.closing.cancelled() => {
                graceful = true;
                break;
            }
        };
        if !write_one(&mut w, frame, &conn, &caps, &mut seq, stall).await {
            break;
        }
    }
    if graceful && !conn.dead.is_cancelled() {
        // Frames already due are still sent (9.10), then close_notify (6.6).
        while let Ok(frame) = rx.try_recv() {
            if !write_one(&mut w, frame, &conn, &caps, &mut seq, stall).await {
                graceful = false;
                break;
            }
        }
        if graceful {
            let _ = tokio::time::timeout(SHUTDOWN_TIMEOUT, w.shutdown()).await;
        }
    }
    rx.close();
    conn.dead.cancel();
}

async fn write_one<W: AsyncWrite + Unpin>(
    w: &mut W,
    frame: OutFrame,
    conn: &Arc<Connection>,
    caps: &Caps,
    seq: &mut SeqTracker,
    stall: Duration,
) -> bool {
    let OutFrame { mut env, payload } = frame;
    env.v = PROTOCOL_VERSION;
    env.seq = seq.peek_out();
    env.ts = wrap_proto::time::now_ms();
    env.pay = payload.len() as u64;
    let bytes = match encode_frame(&env, &payload, caps) {
        Ok(b) => b,
        Err(e) => {
            tracing::error!(conn_id = %conn.conn_id, op = %env.op, error = %e, "frame not encodable");
            if env.kind != Kind::Res {
                return true;
            }
            let err = ErrorObject::new(ErrorCode::Internal, "response could not be encoded");
            let mut alt =
                Envelope::res_err(env.id.unwrap_or(RequestId::ZERO), &env.op, env.sid, err);
            alt.seq = env.seq;
            match encode_frame(&alt, &[], caps) {
                Ok(b) => b,
                Err(_) => return true,
            }
        }
    };
    seq.next_out();
    let write = async {
        w.write_all(&bytes).await?;
        w.flush().await
    };
    match tokio::time::timeout(stall, write).await {
        Ok(Ok(())) => {
            *conn.last_tx.lock() = Instant::now();
            if let Some(s) = conn.session() {
                s.bytes_out
                    .fetch_add(payload.len() as u64, Ordering::Relaxed);
            }
            true
        }
        Ok(Err(e)) => {
            tracing::info!(conn_id = %conn.conn_id, error = %e, "connection write failed");
            false
        }
        Err(_) => {
            tracing::warn!(conn_id = %conn.conn_id, "write stalled; closing connection (6.7)");
            false
        }
    }
}

/// Reads frames one at a time (6.3) and hands them to the frame loop; ends at the first error.
async fn reader_task<R: AsyncRead + Unpin>(
    mut rd: R,
    tx: mpsc::Sender<Result<Frame, FrameError>>,
    caps: Caps,
) {
    loop {
        let r = read_frame(&mut rd, &caps).await;
        let stop = r.is_err();
        if tx.send(r).await.is_err() || stop {
            break;
        }
    }
}

/// Serves one authenticated TLS connection until it ends (sections 6–9). `endpoint_principal`
/// is the configured principal of a direct-dial endpoint (4.2).
pub async fn serve<IO>(
    ctx: Arc<AppContext>,
    stream: tokio_rustls::server::TlsStream<IO>,
    peer: PeerInfo,
    endpoint_principal: Option<WrapUri>,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let limits = &ctx.config.limits;
    let caps = Caps {
        max_header: limits.max_header,
        max_payload: limits.max_payload,
    };
    let (identity, leaf) = {
        let (_, tls) = stream.get_ref();
        let leaf = tls
            .peer_certificates()
            .and_then(|c| c.first())
            .map(|c| c.as_ref().to_vec())
            .unwrap_or_default();
        (ctx.tls.peer_identity(tls), leaf)
    };
    let (rd, wr) = tokio::io::split(stream);
    let (tx, rx) = mpsc::channel(OUT_QUEUE);
    let conn = Arc::new(Connection::new(peer, tx));
    let stall = Duration::from_millis(limits.write_stall_ms);
    let writer = tokio::spawn(writer_task(wr, rx, Arc::clone(&conn), caps, stall));
    let (ftx, mut frx) = mpsc::channel(1);
    let reader = tokio::spawn(reader_task(rd, ftx, caps));
    let mut seq_in = SeqTracker::new();

    // 8.2: `hello` within `hello_deadline_ms` of the handshake.
    let deadline = Duration::from_millis(limits.hello_deadline_ms);
    let first = tokio::time::timeout(deadline, frx.recv()).await;
    let session = match first {
        Err(_) => {
            auth_fail(
                &ctx,
                &conn,
                AuthFailReason::HelloTimeout,
                identity.ok().map(|i| i.principal),
            );
            conn.kill();
            None
        }
        Ok(None) | Ok(Some(Err(FrameError::Eof))) => None,
        Ok(Some(Err(FrameError::Io(_)))) => None,
        Ok(Some(Err(e))) => {
            frame_error(&conn, RequestId::ZERO, &e.to_string()).await;
            None
        }
        Ok(Some(Ok(frame))) => {
            let env = &frame.envelope;
            if let Err(e) = seq_in.check_in(env.seq) {
                frame_error(&conn, env.id.unwrap_or(RequestId::ZERO), &e.to_string()).await;
                None
            } else if env.kind != Kind::Req || env.op != "hello" {
                frame_error(
                    &conn,
                    env.id.unwrap_or(RequestId::ZERO),
                    "the first frame must be a hello request",
                )
                .await;
                None
            } else {
                *conn.last_rx.lock() = Instant::now();
                hello::handle(&ctx, &conn, frame, identity, leaf, endpoint_principal).await
            }
        }
    };

    if let Some(sess) = session {
        frame_loop(&ctx, &sess, &conn, &mut frx, &mut seq_in).await;
        sess.connection_lost(&ctx, &conn);
    }

    conn.close_graceful();
    if tokio::time::timeout(stall + SHUTDOWN_TIMEOUT, writer)
        .await
        .is_err()
    {
        conn.kill();
    }
    conn.kill();
    reader.abort();
    tracing::debug!(conn_id = %conn.conn_id, "connection ended");
}

/// 6.5: answer `frame_error` and close.
async fn frame_error(conn: &Arc<Connection>, id: RequestId, detail: &str) {
    tracing::info!(conn_id = %conn.conn_id, detail, "framing error");
    let err = ErrorObject::new(
        ErrorCode::FrameError,
        detail.chars().take(512).collect::<String>(),
    );
    let env = Envelope::res_err(id, "frame_error", conn.sid(), err);
    let _ = conn.send(env, Bytes::new()).await;
    conn.close_graceful();
}

/// Writes an `auth_fail` record (batched, 15.2).
pub(super) fn auth_fail(
    ctx: &Arc<AppContext>,
    conn: &Arc<Connection>,
    reason: AuthFailReason,
    principal: Option<crate::identity::Principal>,
) {
    let rec = Record::AuthFail(AuthFail::single(
        Some(conn.conn_id.clone()),
        conn.peer.clone(),
        reason,
        principal,
    ));
    if let Err(e) = ctx.audit.append(rec) {
        tracing::error!(error = %e, "auth_fail audit failed");
    }
}

/// The main loop after `hello` (6.4, 6.5, 6.7, 8.4, 8.5).
async fn frame_loop(
    ctx: &Arc<AppContext>,
    sess: &Arc<Session>,
    conn: &Arc<Connection>,
    frx: &mut mpsc::Receiver<Result<Frame, FrameError>>,
    seq_in: &mut SeqTracker,
) {
    let limits = &ctx.config.limits;
    let heartbeat = Duration::from_millis(limits.heartbeat_ms);
    let dead_after = heartbeat * 3;
    let idle = Duration::from_millis(limits.idle_timeout_ms);
    let drain_window = Duration::from_millis(wrap_proto::limits::GOODBYE_READ_WINDOW_MS);
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut drain_until: Option<Instant> = None;

    loop {
        tokio::select! {
            f = frx.recv() => match f {
                None | Some(Err(FrameError::Eof)) => break,
                Some(Err(FrameError::Io(e))) => {
                    tracing::info!(conn_id = %conn.conn_id, error = %e, "connection truncated");
                    break;
                }
                Some(Err(e)) => {
                    if drain_until.is_some() { break; }
                    frame_error(conn, RequestId::ZERO, &e.to_string()).await;
                    drain_until.get_or_insert(Instant::now() + drain_window);
                }
                Some(Ok(frame)) => {
                    *conn.last_rx.lock() = Instant::now();
                    if drain_until.is_some() {
                        // After goodbye/close: keep reading (6.6) but process nothing new.
                        continue;
                    }
                    if !on_frame(ctx, sess, conn, frame, seq_in).await {
                        drain_until.get_or_insert(Instant::now() + drain_window);
                    }
                }
            },
            () = conn.dead.cancelled() => break,
            () = conn.closing.cancelled(), if drain_until.is_none() => {
                drain_until = Some(Instant::now() + drain_window);
            }
            _ = tick.tick() => {
                let now = Instant::now();
                if let Some(until) = drain_until {
                    if now >= until { break; }
                    continue;
                }
                // 8.4 rule 3: an unanswered heartbeat for 3 x heartbeat_ms -> dead.
                let oldest = conn.host_reqs.lock().values().min().copied();
                if oldest.is_some_and(|at| now.duration_since(at) >= dead_after) {
                    tracing::info!(conn_id = %conn.conn_id, "heartbeat unanswered; connection dead (8.4)");
                    conn.close_graceful();
                    break;
                }
                let has_work = !sess.inflight.is_empty()
                    || !sess.jobs.lock().is_empty()
                    || !sess.transfers.lock().is_empty()
                    || conn.has_streams();
                let last_tx = *conn.last_tx.lock();
                let last_rx = *conn.last_rx.lock();
                if has_work {
                    // 8.4 rule 2: at least one frame every heartbeat_ms.
                    if now.duration_since(last_tx) >= heartbeat && conn.host_reqs.lock().is_empty() {
                        let id = RequestId::new_now();
                        conn.host_reqs.lock().insert(id, now);
                        let env = Envelope::req("heartbeat", id, Some(sess.sid), json!({}));
                        let _ = conn.send(env, Bytes::new()).await;
                    }
                } else if now.duration_since(last_tx.max(last_rx)) >= idle
                    && sess.current_state() == SessionState::Attached
                {
                    // 8.5: idle goodbye; the session detaches and stays resumable.
                    tracing::info!(conn_id = %conn.conn_id, "idle timeout");
                    conn.send_goodbye(sess.sid, GoodbyeReason::Idle, limits.grace_ms).await;
                    conn.close_graceful();
                }
            }
        }
    }
}

/// Handles one inbound frame after `hello`; `false` when the connection must close.
async fn on_frame(
    ctx: &Arc<AppContext>,
    sess: &Arc<Session>,
    conn: &Arc<Connection>,
    frame: Frame,
    seq_in: &mut SeqTracker,
) -> bool {
    let Frame {
        envelope: env,
        payload,
    } = frame;
    let id = env.id.unwrap_or(RequestId::ZERO);
    if let Err(e) = seq_in.check_in(env.seq) {
        frame_error(conn, id, &e.to_string()).await;
        return false;
    }
    if env.v != PROTOCOL_VERSION {
        frame_error(conn, id, "unsupported envelope version").await;
        return false;
    }
    if env.sid != Some(sess.sid) {
        frame_error(conn, id, "sid missing or not this connection's session").await;
        return false;
    }
    match env.kind {
        Kind::Res => {
            if conn.host_reqs.lock().remove(&id).is_none() {
                frame_error(conn, id, "response to no outstanding request").await;
                return false;
            }
            true
        }
        Kind::Evt => {
            tracing::debug!(conn_id = %conn.conn_id, op = %env.op, "ignoring client event");
            true
        }
        Kind::Req => {
            if env.op == "hello" {
                frame_error(conn, id, "second hello on a connection").await;
                return false;
            }
            sess.bytes_in
                .fetch_add(payload.len() as u64, Ordering::Relaxed);
            let closing = conn.goodbye_sent() || !sess.is_live();
            if closing {
                let result = if env.op == "goodbye" {
                    Ok(json!({}))
                } else {
                    Err(ErrorObject::new(
                        ErrorCode::ShuttingDown,
                        "the connection is closing",
                    ))
                };
                conn.respond(&env, result).await;
                return true;
            }
            match env.op.as_str() {
                "heartbeat" | "goodbye" => {
                    crate::verbs::dispatch(ctx, sess, conn, env, payload).await;
                }
                _ => match sess.admit_inflight(id) {
                    Err(e) => conn.respond(&env, Err(e)).await,
                    Ok(guard) => {
                        let ctx = Arc::clone(ctx);
                        let sess = Arc::clone(sess);
                        let conn = Arc::clone(conn);
                        tokio::spawn(async move {
                            crate::verbs::dispatch(&ctx, &sess, &conn, env, payload).await;
                            drop(guard);
                        });
                    }
                },
            }
            true
        }
    }
}
