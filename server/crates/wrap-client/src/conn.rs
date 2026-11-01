//! One WRAP connection (PROTOCOL.md 6, 8.4, 17.1 rules 9-12, 17.8 in Rust terms).
//!
//! A background reader task owns the read half for the whole life of the connection: it checks
//! every frame's `seq` (6.4), answers host `heartbeat` requests itself under the write lock (so
//! heartbeats are answered however long the caller takes), and hands every other frame to the
//! caller through a bounded channel (256). The caller sends under the same lock; the outbound
//! `seq` is read and incremented only while it is held. Writes time out after 3 x `heartbeat_ms`
//! (60 000 ms before `hello`); a caller that waits on the channel treats 3 x `heartbeat_ms`
//! without any inbound frame as a dead connection.
//!
//! An orderly close sends TLS `close_notify` (`poll_shutdown`, which in relay mode closes the
//! inner TLS first and then the outer one) and keeps reading until the peer's `close_notify` or
//! EOF for at most 5 000 ms (6.6). A dead connection is dropped without any shutdown (17.5 step
//! 1).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use serde_json::json;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::{mpsc, Mutex};
use tokio::task::JoinHandle;
use wrap_proto::envelope::{Envelope, Evt, Kind};
use wrap_proto::frame::{encode_frame, read_frame, Caps, Frame, FrameError, SeqTracker};
use wrap_proto::limits;

use crate::error::{Result, WrapError};

/// Any byte stream a WRAP connection runs over (a TLS stream, possibly over an outer TLS stream).
pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// A boxed [`Io`].
pub type BoxIo = Box<dyn Io>;

/// What [`Connection::scan_pending`] found.
#[derive(Debug)]
pub enum Pending {
    /// Nothing that ends the connection.
    None,
    /// A host `goodbye` (its body).
    Goodbye(serde_json::Value),
    /// The connection ended.
    Dead,
}

/// What the reader hands to the caller.
#[derive(Debug)]
pub enum Inbound {
    /// A frame that is not a host heartbeat request.
    Frame(Frame),
    /// The peer ended the stream in order (`close_notify`, then EOF at a frame boundary).
    Closed,
    /// The connection failed: I/O error, truncation, framing error, `seq` violation.
    Dead(String),
}

struct Writer {
    wr: WriteHalf<BoxIo>,
    seq: SeqTracker,
    caps: Caps,
    /// A frame write started and did not complete (the caller's future was dropped mid-write,
    /// or the write failed): the stream may end inside a frame, so the connection is dead.
    dirty: bool,
}

/// Why [`send_locked`] did not send a frame.
enum SendError {
    /// The frame could not be encoded (envelope over `max_header`, payload over `max_payload`):
    /// nothing was written and no `seq` was used; the connection is intact.
    Encode(String),
    /// The write failed, timed out, or the connection was already broken.
    Io(String),
}

/// State shared with the reader task.
#[derive(Debug)]
pub struct Shared {
    /// Request ids awaiting a response, reported in heartbeat answers (9.9).
    pub inflight: StdMutex<Vec<String>>,
    /// Unix ms of the last inbound frame.
    pub last_activity_ms: AtomicI64,
    started_ms: i64,
}

/// One open connection.
pub struct Connection {
    writer: Arc<Mutex<Writer>>,
    rx: mpsc::Receiver<Inbound>,
    /// Items taken off the channel by [`Connection::scan_pending`] and not consumed yet.
    stash: VecDeque<Inbound>,
    reader: JoinHandle<()>,
    /// State shared with the reader.
    pub shared: Arc<Shared>,
    io_timeout: Duration,
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

async fn send_locked(
    writer: &Mutex<Writer>,
    mut env: Envelope,
    payload: &[u8],
    timeout: Duration,
) -> std::result::Result<(), SendError> {
    let mut w = writer.lock().await;
    if w.dirty {
        return Err(SendError::Io(
            "a previous write was cut short inside a frame".to_owned(),
        ));
    }
    // Encode first: a frame that cannot be encoded uses no `seq` and writes nothing (6.4).
    env.seq = w.seq.peek_out();
    env.ts = wrap_proto::time::now_ms();
    env.pay = payload.len() as u64;
    let bytes =
        encode_frame(&env, payload, &w.caps).map_err(|e| SendError::Encode(e.to_string()))?;
    w.seq.next_out();
    w.dirty = true;
    let write = async {
        w.wr.write_all(&bytes).await?;
        w.wr.flush().await
    };
    let r = tokio::time::timeout(timeout, write).await;
    if matches!(r, Ok(Ok(()))) {
        w.dirty = false;
    }
    match r {
        Ok(Ok(())) => {
            crate::trace(&format!(
                "-> {:?} {} id={} seq={} pay={}",
                env.kind,
                env.op,
                env.id.map(|i| i.to_string()).unwrap_or_default(),
                env.seq,
                env.pay
            ));
            Ok(())
        }
        Ok(Err(e)) => Err(SendError::Io(format!("write failed: {e}"))),
        Err(_) => Err(SendError::Io(format!(
            "write timed out after {} ms",
            timeout.as_millis()
        ))),
    }
}

async fn reader_loop(
    mut rd: ReadHalf<BoxIo>,
    tx: mpsc::Sender<Inbound>,
    writer: Arc<Mutex<Writer>>,
    shared: Arc<Shared>,
    write_timeout: Duration,
) {
    let caps = Caps::PROTOCOL_MAX;
    let mut seq = SeqTracker::new();
    loop {
        let frame = match read_frame(&mut rd, &caps).await {
            Ok(f) => f,
            Err(FrameError::Eof) => {
                let _ = tx.send(Inbound::Closed).await;
                return;
            }
            Err(e) => {
                let _ = tx.send(Inbound::Dead(e.to_string())).await;
                return;
            }
        };
        if let Err(e) = seq.check_in(frame.envelope.seq) {
            let _ = tx.send(Inbound::Dead(e.to_string())).await;
            return;
        }
        shared
            .last_activity_ms
            .store(wrap_proto::time::now_ms(), Ordering::Relaxed);
        let env = &frame.envelope;
        crate::trace(&format!(
            "<- {:?}{} {} id={} seq={} pay={}",
            env.kind,
            env.evt.map(|e| format!("/{e:?}")).unwrap_or_default(),
            env.op,
            env.id.map(|i| i.to_string()).unwrap_or_default(),
            env.seq,
            env.pay
        ));
        if env.kind == Kind::Req && env.op == "heartbeat" {
            let now = wrap_proto::time::now_ms();
            let inflight = shared
                .inflight
                .lock()
                .map(|g| g.clone())
                .unwrap_or_default();
            let body = json!({
                "ts": now,
                "uptime_ms": now - shared.started_ms,
                "inflight": inflight,
                "session_deadline_ms": null,
            });
            let res = Envelope::res_ok(env, body);
            if let Err(SendError::Io(e) | SendError::Encode(e)) =
                send_locked(&writer, res, &[], write_timeout).await
            {
                let _ = tx.send(Inbound::Dead(e)).await;
                return;
            }
            continue;
        }
        if tx.send(Inbound::Frame(frame)).await.is_err() {
            return;
        }
    }
}

impl Connection {
    /// Starts the reader over `io`. `heartbeat_ms` is 20 000 until `hello` says otherwise.
    pub fn start(io: BoxIo) -> Connection {
        let (rd, wr) = tokio::io::split(io);
        let writer = Arc::new(Mutex::new(Writer {
            wr,
            seq: SeqTracker::new(),
            caps: Caps::PROTOCOL_MAX,
            dirty: false,
        }));
        let now = wrap_proto::time::now_ms();
        let shared = Arc::new(Shared {
            inflight: StdMutex::new(Vec::new()),
            last_activity_ms: AtomicI64::new(now),
            started_ms: now,
        });
        let io_timeout = Duration::from_millis(limits::CLIENT_READ_TIMEOUT_MS);
        let (tx, rx) = mpsc::channel(256);
        let reader = tokio::spawn(reader_loop(
            rd,
            tx,
            Arc::clone(&writer),
            Arc::clone(&shared),
            io_timeout,
        ));
        Connection {
            writer,
            rx,
            stash: VecDeque::new(),
            reader,
            shared,
            io_timeout,
        }
    }

    /// After `hello`: the host's caps (6.2) and timers (8.4 rule 6).
    pub async fn configure(&mut self, heartbeat_ms: u64, caps: Caps) {
        self.io_timeout = Duration::from_millis(3 * heartbeat_ms.max(1000));
        self.writer.lock().await.caps = caps.clamped();
    }

    /// The dead-connection window: 3 x `heartbeat_ms` (60 000 ms before `hello`).
    pub fn liveness(&self) -> Duration {
        self.io_timeout
    }

    /// Sends one frame (fresh `seq` and `ts`). A [`ErrorKind::Connection`] failure means the
    /// connection is dead; a frame that cannot be encoded (over `max_header`/`max_payload`) is a
    /// usage error with code `frame_too_large`, and the connection stays usable.
    ///
    /// [`ErrorKind::Connection`]: crate::error::ErrorKind::Connection
    pub async fn send(&self, env: Envelope, payload: &[u8]) -> Result<()> {
        send_locked(&self.writer, env, payload, self.io_timeout)
            .await
            .map_err(|e| match e {
                SendError::Encode(m) => WrapError::new(
                    crate::error::ErrorKind::Usage,
                    "frame_too_large",
                    format!("wrap: the request cannot be sent: {m}"),
                ),
                SendError::Io(m) => WrapError::connection("connection_lost", format!("wrap: {m}")),
            })
    }

    /// Whether a frame write was cut short or failed: the connection is dead and no
    /// `close_notify` may be attempted on it (6.6).
    pub async fn is_broken(&self) -> bool {
        self.writer.lock().await.dirty
    }

    /// The next inbound frame. `Dead` when nothing at all arrived for `window` (8.4 rule 6).
    pub async fn recv(&mut self, window: Duration) -> Inbound {
        if let Some(i) = self.stash.pop_front() {
            return i;
        }
        loop {
            match tokio::time::timeout(window, self.rx.recv()).await {
                Ok(Some(i)) => return i,
                Ok(None) => return Inbound::Dead("reader stopped".to_owned()),
                Err(_) => {
                    let idle = wrap_proto::time::now_ms()
                        - self.shared.last_activity_ms.load(Ordering::Relaxed);
                    if idle >= i64::try_from(window.as_millis()).unwrap_or(i64::MAX) {
                        return Inbound::Dead(format!(
                            "liveness timeout: no frame for {} ms",
                            window.as_millis()
                        ));
                    }
                }
            }
        }
    }

    /// Looks at everything the reader has queued while no call was waiting, keeping it for the
    /// next [`Connection::recv`] in order. Reports a host `goodbye` among it (the items up to and
    /// including the goodbye are dropped; what follows stays for the drain) or a dead connection.
    pub fn scan_pending(&mut self) -> Pending {
        while let Ok(i) = self.rx.try_recv() {
            self.stash.push_back(i);
        }
        for (n, item) in self.stash.iter().enumerate() {
            match item {
                Inbound::Frame(f)
                    if f.envelope.kind == Kind::Evt && f.envelope.evt == Some(Evt::Goodbye) =>
                {
                    let body = f.envelope.body.clone();
                    self.stash.drain(..=n);
                    return Pending::Goodbye(body);
                }
                Inbound::Frame(_) => {}
                Inbound::Closed | Inbound::Dead(_) => return Pending::Dead,
            }
        }
        Pending::None
    }

    /// The next inbound item, or `None` when `deadline` passes first.
    pub async fn recv_until(&mut self, deadline: tokio::time::Instant) -> Option<Inbound> {
        if let Some(i) = self.stash.pop_front() {
            return Some(i);
        }
        tokio::time::timeout_at(deadline, self.rx.recv())
            .await
            .ok()
            .map(|o| o.unwrap_or(Inbound::Dead("reader stopped".to_owned())))
    }

    /// Sends `close_notify` (6.6; inner then outer in relay mode), unless a frame write was cut
    /// short: a peer never attempts the shutdown on a connection it considers dead.
    pub async fn send_close_notify(&self) {
        let mut w = self.writer.lock().await;
        if w.dirty {
            return;
        }
        let _ = tokio::time::timeout(Duration::from_millis(5000), w.wr.shutdown()).await;
    }

    /// Orderly close: `close_notify`, then read until the peer's `close_notify` or EOF for at
    /// most 5 000 ms (6.6), dropping whatever still arrives.
    pub async fn close(mut self) {
        self.send_close_notify().await;
        let deadline =
            tokio::time::Instant::now() + Duration::from_millis(limits::GOODBYE_READ_WINDOW_MS);
        while let Some(i) = self.recv_until(deadline).await {
            if !matches!(i, Inbound::Frame(_)) {
                break;
            }
        }
    }

    /// Records the request ids in flight (reported in heartbeat answers).
    pub fn set_inflight(&self, ids: Vec<String>) {
        if let Ok(mut g) = self.shared.inflight.lock() {
            *g = ids;
        }
    }
}
