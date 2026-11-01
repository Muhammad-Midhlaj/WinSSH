//! The session client: `hello`, the request exchange with retries, reconnect and resume, the host
//! `goodbye` drain, and the ten verbs (PROTOCOL.md 9, 10.5, 17.1, 17.4, 17.5, 17.7).
//!
//! The client owns every id (7.3) and the per-job cursors (17.1 rule 4). A request is retried with
//! the same `op`, `id`, body and payload and a fresh `seq`/`ts`, only for `err.retryable == true`,
//! with full-jitter backoff (base 1 000 ms, cap 30 000 ms) up to `max_retries`. A dead connection
//! during a call is replaced (reconnect + `hello{resume_sid, resume_streams}`) and the same id is
//! sent again; `unknown_outcome`, `id_too_old` and `id_conflict` are never retried, and an
//! `execute` whose exit reason is `session_closed`, `service_stop` or `unknown` is returned as is,
//! never reissued.

use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::str::FromStr;
use std::time::{Duration, Instant};

use rand::Rng;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use wrap_proto::envelope::{Envelope, Evt, Kind};
use wrap_proto::frame::{Caps, Frame};
use wrap_proto::ids::{RequestId, Sid};

use crate::body::{self, ExecSpec};
use crate::conn::{Connection, Inbound, Pending};
use crate::error::{is_retryable_code, ErrorKind, Result, WrapError};
use crate::session_file::{Cursor, JobMeta};
use crate::transport::{self, Endpoint};

/// Full-jitter backoff base (17.1 rule 2, 14.9).
pub const BACKOFF_BASE_MS: u64 = 1_000;
/// Full-jitter backoff cap.
pub const BACKOFF_CAP_MS: u64 = 30_000;
/// The `resume_streams` cap of 9.1.
pub const MAX_RESUME_STREAMS: usize = 64;

/// `random(0, min(cap, base * 2^attempt))`.
pub fn backoff_ms(attempt: u32) -> u64 {
    let exp = BACKOFF_BASE_MS.saturating_mul(1u64 << attempt.min(20));
    rand::thread_rng().gen_range(0..=exp.min(BACKOFF_CAP_MS))
}

/// Exit reasons after which the work's side effects are indeterminate (9.2, 10.8).
pub fn indeterminate_reason(reason: &str) -> bool {
    matches!(reason, "session_closed" | "service_stop" | "unknown")
}

/// Connection options.
#[derive(Debug, Clone)]
pub struct ClientOptions {
    /// Where and how to connect.
    pub endpoint: Endpoint,
    /// `hello.client` (<= 128 chars).
    pub client_id: String,
    /// `hello.label`, and the default `execute.label`.
    pub label: String,
    /// Retry budget (17.1 rule 2), default 5.
    pub max_retries: u32,
}

/// What `hello` returned.
#[derive(Debug, Clone)]
pub struct HelloInfo {
    /// The whole response body.
    pub body: Value,
    /// Session id.
    pub sid: String,
    /// `resumed`.
    pub resumed: bool,
    /// `heartbeat_ms` (20 000 if absent or < 1 000).
    pub heartbeat_ms: u64,
    /// `grace_ms`.
    pub grace_ms: u64,
    /// `host.codepage` (`GetOEMCP()` of the host).
    pub codepage: u32,
    /// `limits.max_header` / `max_payload`.
    pub caps: Caps,
}

/// The protocol state of a session.
#[derive(Debug, Clone, Default)]
pub struct SessionState {
    /// Session id once `hello` succeeded (or loaded from a session file).
    pub sid: Option<String>,
    /// The last `hello`.
    pub hello: Option<HelloInfo>,
    /// Per-job cursors.
    pub cursors: BTreeMap<String, Cursor>,
    /// Jobs started on this session.
    pub jobs: BTreeMap<String, JobMeta>,
    /// Set when the host ended the session (`policy`, `revoked`, `limit`) or another holder took
    /// it over: every further call fails with this error.
    pub unusable: Option<WrapError>,
    /// A transparent reconnect resumed into a fresh session (`resumed:false`).
    pub lost_session: bool,
    /// This client itself opened the connection that replaced the one a `superseded` goodbye
    /// arrived on (never the case for this strictly sequential client).
    pub self_replaced: bool,
    /// `output` events of this session's jobs that arrived while another call was waiting (a
    /// resume makes the host replay every resumed job at once, 11.3). They are kept, without
    /// advancing the cursors, and delivered before the job's next `stream_output` or `execute`
    /// retry is sent; never persisted (an undelivered chunk is simply asked for again).
    pub pending: BTreeMap<String, Vec<PendingChunk>>,
}

/// An `output` chunk kept for a later call (see [`SessionState::pending`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingChunk {
    /// `stdout` or `stderr`.
    pub channel: String,
    /// The per-channel `seq`.
    pub seq: u64,
    /// The code page the event declared.
    pub codepage: u32,
    /// The payload.
    pub bytes: Vec<u8>,
}

/// Upper bound of [`SessionState::pending`] per job; beyond it chunks are dropped (and asked
/// for again by the next `stream_output`, from the unchanged cursor).
pub const MAX_PENDING_BYTES: usize = 8 * 1024 * 1024;

/// Keeps an `output` event of a job of this session that arrived during another call.
fn keep_pending(st: &mut SessionState, frame: &Frame) {
    let e = &frame.envelope;
    let Some(job) = e.id.map(|i| i.to_string()) else {
        return;
    };
    if !st.jobs.contains_key(&job) && !st.cursors.contains_key(&job) {
        return;
    }
    let channel = e.body.get("channel").and_then(Value::as_str).unwrap_or("");
    if channel != "stdout" && channel != "stderr" {
        return;
    }
    let Some(seq) = u64_of(&e.body, "seq") else {
        return;
    };
    let c = st.cursors.get(&job).copied().unwrap_or_default();
    let seen = if channel == "stderr" {
        c.stderr_seq
    } else {
        c.stdout_seq
    };
    let list = st.pending.entry(job).or_default();
    let size: usize = list.iter().map(|p| p.bytes.len()).sum();
    if seq <= seen
        || list.iter().any(|p| p.channel == channel && p.seq == seq)
        || size + frame.payload.len() > MAX_PENDING_BYTES
    {
        return;
    }
    list.push(PendingChunk {
        channel: channel.to_owned(),
        seq,
        codepage: u64_of(&e.body, "codepage")
            .and_then(|c| u32::try_from(c).ok())
            .unwrap_or(crate::codepage::UTF8),
        bytes: frame.payload.to_vec(),
    });
}

/// Output delivery for `execute` and `stream_output`.
pub trait OutputSink {
    /// One `output` chunk (`channel` is `stdout` or `stderr`), in `seq` order per channel.
    fn output(&mut self, channel: &str, bytes: &[u8], codepage: u32);
}

/// Buffers everything.
#[derive(Debug, Default)]
pub struct BufferSink {
    /// stdout bytes.
    pub stdout: Vec<u8>,
    /// stderr bytes.
    pub stderr: Vec<u8>,
}

impl OutputSink for BufferSink {
    fn output(&mut self, channel: &str, bytes: &[u8], _codepage: u32) {
        if channel == "stderr" {
            self.stderr.extend_from_slice(bytes);
        } else {
            self.stdout.extend_from_slice(bytes);
        }
    }
}

/// Where `read_file` chunks go; `reset` starts over (a retried read delivers everything again).
pub trait ReadSink {
    /// Discards what was written so far.
    fn reset(&mut self) -> std::io::Result<()>;
    /// Appends a chunk.
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<()>;
}

impl ReadSink for Vec<u8> {
    fn reset(&mut self) -> std::io::Result<()> {
        self.clear();
        Ok(())
    }
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.extend_from_slice(bytes);
        Ok(())
    }
}

impl ReadSink for std::fs::File {
    fn reset(&mut self) -> std::io::Result<()> {
        self.set_len(0)?;
        self.seek(SeekFrom::Start(0)).map(|_| ())
    }
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.write_all(bytes)
    }
}

/// The result of an `execute`.
#[derive(Debug, Clone)]
pub struct ExecResult {
    /// `job_id` (= the request id).
    pub job_id: String,
    /// Root process id.
    pub pid: Option<u64>,
    /// The declared code page.
    pub codepage: u32,
    /// The stdin mode sent.
    pub stdin_mode: String,
    /// The `exit` event body (absent for `--no-wait`, or when the job is unknown).
    pub exit: Option<Value>,
    /// Part of the output was lost to a ring-buffer overrun (11.4).
    pub gap: bool,
    /// `stream_output` said the job is unknown to the session.
    pub unknown: bool,
    /// `stream_output` without `--follow` stopped before the exit.
    pub still_running: bool,
}

impl ExecResult {
    /// `exit.reason`.
    pub fn reason(&self) -> Option<&str> {
        self.exit.as_ref()?.get("reason")?.as_str()
    }
    /// `exit.exit_code`.
    pub fn exit_code(&self) -> Option<u64> {
        self.exit.as_ref()?.get("exit_code")?.as_u64()
    }
    /// Whether the exit reason makes the outcome indeterminate (10.8).
    pub fn indeterminate(&self) -> bool {
        self.reason().is_some_and(indeterminate_reason)
    }
}

/// The result of a `read_file`.
#[derive(Debug, Clone)]
pub struct ReadResult {
    /// The response body (`path`, `size`, `mtime_ms`, `offset`, `length`).
    pub info: Value,
    /// Bytes delivered and verified.
    pub bytes: u64,
    /// Their SHA-256.
    pub sha256: String,
}

trait Collector {
    fn on_send(&mut self, _body: &mut Value, _st: &mut SessionState) -> Result<()> {
        Ok(())
    }
    fn on_res(&mut self, env: &Envelope, st: &mut SessionState) -> Result<bool>;
    fn on_evt(&mut self, _frame: &Frame, _st: &mut SessionState) -> Result<bool> {
        Ok(false)
    }
}

/// Terminal on the `res`; keeps its body.
#[derive(Default)]
struct ResBody(Value);

impl Collector for ResBody {
    fn on_res(&mut self, env: &Envelope, _st: &mut SessionState) -> Result<bool> {
        self.0 = env.body.clone();
        Ok(true)
    }
}

fn u64_of(v: &Value, k: &str) -> Option<u64> {
    v.get(k).and_then(Value::as_u64)
}

/// Output and exit events of one job (execute and stream_output).
struct JobCollector<'a> {
    job_id: String,
    codepage: u32,
    sink: &'a mut dyn OutputSink,
    no_wait: bool,
    stream: bool,
    follow: bool,
    pid: Option<u64>,
    exit: Option<Value>,
    gap: bool,
    unknown: bool,
    targets: Option<(u64, u64)>,
    caught_up: bool,
    /// An `execute` retry was answered `output_evicted:true` (only the `exit` follows, 9.2).
    evicted: bool,
}

impl JobCollector<'_> {
    /// A collector for `job_id` (`stream`: a `stream_output` call, else an `execute`).
    fn new(
        job_id: String,
        codepage: u32,
        sink: &mut dyn OutputSink,
        no_wait: bool,
        stream: bool,
        follow: bool,
    ) -> JobCollector<'_> {
        JobCollector {
            job_id,
            codepage,
            sink,
            no_wait,
            stream,
            follow,
            pid: None,
            exit: None,
            gap: false,
            unknown: false,
            targets: None,
            caught_up: false,
            evicted: false,
        }
    }

    fn cursor(&self, st: &SessionState) -> Cursor {
        st.cursors.get(&self.job_id).copied().unwrap_or_default()
    }

    /// Delivers the kept chunks of this job that continue its cursors (`seq` = cursor + 1, in
    /// order, per channel); the rest stay kept.
    fn deliver_pending(&mut self, st: &mut SessionState) {
        let Some(mut list) = st.pending.remove(&self.job_id) else {
            return;
        };
        list.sort_by(|a, b| (a.channel.as_str(), a.seq).cmp(&(b.channel.as_str(), b.seq)));
        let mut rest = Vec::new();
        for p in list {
            let c = st.cursors.entry(self.job_id.clone()).or_default();
            let slot = if p.channel == "stderr" {
                &mut c.stderr_seq
            } else {
                &mut c.stdout_seq
            };
            if p.seq <= *slot {
                continue;
            }
            if p.seq == *slot + 1 {
                *slot = p.seq;
                self.sink.output(&p.channel, &p.bytes, p.codepage);
            } else {
                rest.push(p);
            }
        }
        if !rest.is_empty() {
            st.pending.insert(self.job_id.clone(), rest);
        }
    }

    fn reached_targets(&mut self, st: &SessionState) -> bool {
        if self.follow {
            return false;
        }
        match self.targets {
            Some((o, e)) => {
                let c = self.cursor(st);
                if c.stdout_seq >= o && c.stderr_seq >= e {
                    self.caught_up = true;
                    true
                } else {
                    false
                }
            }
            None => false,
        }
    }
}

impl Collector for JobCollector<'_> {
    fn on_send(&mut self, body: &mut Value, st: &mut SessionState) -> Result<()> {
        // Output of this job that arrived during other calls continues the cursors first, so
        // the request below asks only for what follows it.
        self.deliver_pending(st);
        if self.stream {
            // Each (re)send re-attaches from the current cursors (9.3, 11.3).
            let c = self.cursor(st);
            body["stdout_seq"] = json!(c.stdout_seq);
            body["stderr_seq"] = json!(c.stderr_seq);
        }
        Ok(())
    }

    fn on_res(&mut self, env: &Envelope, st: &mut SessionState) -> Result<bool> {
        let b = &env.body;
        if self.stream {
            if b.get("gap").and_then(Value::as_bool) == Some(true) {
                self.gap = true;
            }
            match b.get("state").and_then(Value::as_str) {
                Some("unknown") => {
                    self.unknown = true;
                    return Ok(true);
                }
                Some("running") => {
                    let last = |k: &str| b.get(k).and_then(|a| u64_of(a, "last_seq")).unwrap_or(0);
                    self.targets = Some((last("available_stdout"), last("available_stderr")));
                    return Ok(self.reached_targets(st));
                }
                _ => return Ok(false),
            }
        }
        self.pid = u64_of(b, "pid");
        if b.get("output_evicted").and_then(Value::as_bool) == Some(true) {
            self.evicted = true;
        }
        Ok(self.no_wait)
    }

    fn on_evt(&mut self, frame: &Frame, st: &mut SessionState) -> Result<bool> {
        let e = &frame.envelope;
        match e.evt {
            Some(Evt::Output) => {
                let channel = e.body.get("channel").and_then(Value::as_str).unwrap_or("");
                let seq = u64_of(&e.body, "seq").unwrap_or(0);
                let c = st.cursors.entry(self.job_id.clone()).or_default();
                let slot = if channel == "stderr" {
                    &mut c.stderr_seq
                } else {
                    &mut c.stdout_seq
                };
                if seq <= *slot {
                    return Ok(false); // a replay of what we already have (11.3)
                }
                if seq > *slot + 1 {
                    // A replay that starts after the cursor: the bytes in between were lost to
                    // a ring-buffer overrun (8.4 rule 7, 11.4).
                    self.gap = true;
                }
                *slot = seq;
                let cp = u64_of(&e.body, "codepage")
                    .and_then(|c| u32::try_from(c).ok())
                    .unwrap_or(self.codepage);
                self.sink.output(channel, &frame.payload, cp);
                Ok(self.reached_targets(st))
            }
            Some(Evt::Exit) => {
                // Output the host emitted (`last_*_seq`, 9.2) that never reached the cursor is
                // lost (an overrun, or an evicted capture): report it as a gap (8.4 rule 7).
                let c = self.cursor(st);
                let behind = |k: &str, have: u64| u64_of(&e.body, k).map(|last| last > have);
                match (
                    behind("last_stdout_seq", c.stdout_seq),
                    behind("last_stderr_seq", c.stderr_seq),
                ) {
                    (None, None) => self.gap |= self.evicted,
                    (o, r) => self.gap |= o == Some(true) || r == Some(true),
                }
                self.exit = Some(e.body.clone());
                Ok(true)
            }
            _ => Ok(false),
        }
    }
}

/// `read_file` chunks and `done`.
struct ReadCollector<'a> {
    sink: &'a mut dyn ReadSink,
    sha: Sha256,
    count: u64,
    next_seq: u64,
    info: Value,
    done: Option<Value>,
    failure: Option<WrapError>,
}

impl Collector for ReadCollector<'_> {
    fn on_send(&mut self, _body: &mut Value, _st: &mut SessionState) -> Result<()> {
        self.sink
            .reset()
            .map_err(|e| WrapError::usage(format!("wrap: cannot reset the local file: {e}")))?;
        self.sha = Sha256::new();
        self.count = 0;
        self.next_seq = 1;
        self.done = None;
        self.failure = None;
        Ok(())
    }

    fn on_res(&mut self, env: &Envelope, _st: &mut SessionState) -> Result<bool> {
        self.info = env.body.clone();
        Ok(false)
    }

    fn on_evt(&mut self, frame: &Frame, _st: &mut SessionState) -> Result<bool> {
        let e = &frame.envelope;
        match e.evt {
            Some(Evt::Chunk) => {
                let seq = u64_of(&e.body, "seq").unwrap_or(0);
                if seq != self.next_seq {
                    self.failure = Some(WrapError::protocol(
                        "out_of_order",
                        format!(
                            "wrap: chunk {seq} arrived where {} was expected",
                            self.next_seq
                        ),
                    ));
                    return Ok(true);
                }
                self.sink.write(&frame.payload).map_err(|e| {
                    WrapError::usage(format!("wrap: cannot write the local file: {e}"))
                })?;
                self.sha.update(&frame.payload);
                self.count += frame.payload.len() as u64;
                self.next_seq += 1;
                Ok(false)
            }
            Some(Evt::Done) => {
                self.done = Some(e.body.clone());
                Ok(true)
            }
            _ => Ok(false),
        }
    }
}

enum Step {
    Done,
    /// The host answered the request with a retryable error.
    Retry(WrapError),
    Dead(String),
    Resume,
    /// The host answered the request with an error that is not retried: a definite answer.
    Refused(WrapError),
    Fail(WrapError),
}

/// What the current (or last) [`Client::exchange`] did on the wire.
#[derive(Debug, Clone, Copy, Default)]
struct CallInfo {
    /// How often the request was written to a connection (a re-send after a reconnect counts).
    sends: u32,
    /// The host answered the request itself with an error (no side effect, except for the
    /// outcome-unknown codes).
    refused: bool,
}

/// Verbs whose effect a lost response leaves unknown (re-running the command could repeat it).
fn side_effecting(op: &str) -> bool {
    matches!(
        op,
        "execute" | "write_stdin" | "write_file" | "kill_process"
    )
}

/// A WRAP session client.
pub struct Client {
    opts: ClientOptions,
    conn: Option<Connection>,
    /// The protocol state (persisted by `--session`).
    pub state: SessionState,
    /// What the last request exchange did on the wire.
    call: CallInfo,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("connected", &self.conn.is_some())
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

fn parse_sid(s: &Option<String>) -> Option<Sid> {
    s.as_deref().and_then(|s| Sid::from_str(s).ok())
}

fn transient(e: &WrapError) -> bool {
    matches!(e.kind, ErrorKind::Retryable)
        || (e.kind == ErrorKind::Connection && (e.code == "connection_lost" || e.code == "tls"))
}

async fn receive(
    conn: &mut Connection,
    st: &mut SessionState,
    id: &str,
    evt_id: &str,
    col: &mut dyn Collector,
) -> (Step, bool) {
    let window = conn.liveness();
    loop {
        let frame = match conn.recv(window).await {
            Inbound::Frame(f) => f,
            Inbound::Closed => return (Step::Dead("the host closed the connection".into()), true),
            Inbound::Dead(m) => return (Step::Dead(m), true),
        };
        let e = &frame.envelope;
        if e.kind == Kind::Evt && e.evt == Some(Evt::Goodbye) {
            let step = drain(conn, st, id, evt_id, col, e.body.clone()).await;
            return (step, true);
        }
        if e.kind == Kind::Req {
            continue;
        }
        let want = if e.kind == Kind::Evt { evt_id } else { id };
        if e.id.map(|i| i.to_string()).as_deref() != Some(want) {
            if e.kind == Kind::Evt && e.evt == Some(Evt::Output) {
                keep_pending(st, &frame);
            }
            continue;
        }
        if e.kind == Kind::Res {
            if e.ok != Some(true) {
                let err =
                    e.err.as_ref().map(WrapError::from_wire).unwrap_or_else(|| {
                        WrapError::protocol("internal", "wrap: error without err")
                    });
                if is_retryable_code(&err.code) {
                    return (Step::Retry(err), false);
                }
                return (Step::Refused(err), false);
            }
            match col.on_res(e, st) {
                Ok(true) => return (Step::Done, false),
                Ok(false) => {}
                Err(x) => return (Step::Fail(x), false),
            }
        } else {
            match col.on_evt(&frame, st) {
                Ok(true) => return (Step::Done, false),
                Ok(false) => {}
                Err(x) => return (Step::Fail(x), false),
            }
        }
    }
}

/// 17.5 "Drain after a host goodbye": keep reading until `close_notify`/EOF for at most
/// `grace_ms + 5 000` ms, dispatching what still arrives, then answer with `close_notify` and act
/// on the reason.
async fn drain(
    conn: &mut Connection,
    st: &mut SessionState,
    id: &str,
    evt_id: &str,
    col: &mut dyn Collector,
    body: Value,
) -> Step {
    let reason = body
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let grace = u64_of(&body, "grace_ms").unwrap_or(0);
    crate::diag(&format!("host goodbye: reason={reason} grace_ms={grace}"));
    let deadline = tokio::time::Instant::now() + Duration::from_millis(grace.saturating_add(5_000));
    let mut terminal = false;
    let mut pending_err: Option<WrapError> = None;
    let mut dead = false;
    loop {
        let frame = match conn.recv_until(deadline).await {
            Some(Inbound::Frame(f)) => f,
            Some(Inbound::Dead(m)) => {
                crate::diag(&format!("the connection died during the drain ({m})"));
                dead = true;
                break;
            }
            // The peer's close_notify (or EOF at a frame boundary), or the drain deadline.
            Some(Inbound::Closed) | None => break,
        };
        let e = &frame.envelope;
        if e.kind == Kind::Req || e.evt == Some(Evt::Goodbye) {
            continue;
        }
        let want = if e.kind == Kind::Evt { evt_id } else { id };
        if e.id.map(|i| i.to_string()).as_deref() != Some(want) {
            if e.kind == Kind::Evt && e.evt == Some(Evt::Output) {
                keep_pending(st, &frame);
            }
            continue;
        }
        if e.kind == Kind::Res {
            if e.ok == Some(true) {
                if matches!(col.on_res(e, st), Ok(true)) {
                    terminal = true;
                }
            } else if let Some(err) = &e.err {
                pending_err = Some(WrapError::from_wire(err));
            }
        } else if matches!(col.on_evt(&frame, st), Ok(true)) {
            terminal = true;
        }
    }
    // Never a shutdown on a connection already considered dead (6.6, 17.1 rule 12).
    if !dead {
        conn.send_close_notify().await;
    }
    match reason.as_str() {
        "idle" => Step::Resume,
        "service_stop" => {
            if terminal {
                Step::Done
            } else {
                Step::Resume
            }
        }
        "superseded" if st.self_replaced => Step::Resume,
        "superseded" => {
            let e = WrapError::new(
                ErrorKind::Takeover,
                "superseded",
                "wrap: the session was superseded by another holder of the credential",
            );
            st.unusable = Some(e.clone());
            Step::Fail(e)
        }
        other => {
            let e = WrapError::new(
                ErrorKind::SessionClosed,
                other,
                format!("wrap: the host closed the session (reason={other})"),
            );
            // Every later call fails and nothing reconnects; but a call whose terminal frame
            // (the exit event, a success response) arrived during the drain is not in flight
            // any more and returns its result (17.4, 17.5).
            st.unusable = Some(e.clone());
            match pending_err {
                None if terminal => Step::Done,
                Some(p) => Step::Fail(p),
                None => Step::Fail(e),
            }
        }
    }
}

impl Client {
    /// A client that is not connected yet. Set `state.sid` (and cursors) before [`Client::connect`]
    /// to resume a session.
    pub fn new(opts: ClientOptions) -> Client {
        Client {
            opts,
            conn: None,
            state: SessionState::default(),
            call: CallInfo::default(),
        }
    }

    /// The options.
    pub fn options(&self) -> &ClientOptions {
        &self.opts
    }

    /// Whether a connection is open.
    pub fn is_connected(&self) -> bool {
        self.conn.is_some()
    }

    /// The last `hello`.
    pub fn hello(&self) -> Option<&HelloInfo> {
        self.state.hello.as_ref()
    }

    fn resume_streams(&self) -> Vec<Value> {
        let n = self.state.cursors.len();
        self.state
            .cursors
            .iter()
            .skip(n.saturating_sub(MAX_RESUME_STREAMS))
            .map(|(job, c)| json!({"job_id": job, "stdout_seq": c.stdout_seq, "stderr_seq": c.stderr_seq}))
            .collect()
    }

    /// Opens a connection and sends `hello` (resuming `state.sid` when set). Returns whether the
    /// session was resumed.
    pub async fn connect(&mut self) -> Result<bool> {
        self.open_connection().await?;
        Ok(self.state.hello.as_ref().is_some_and(|h| h.resumed))
    }

    async fn open_connection(&mut self) -> Result<()> {
        self.conn = None;
        let io = transport::open(&self.opts.endpoint).await?;
        let mut conn = Connection::start(io);
        let resume = self.state.sid.clone();
        let body = json!({
            "version": 1,
            "client": self.opts.client_id,
            "label": self.opts.label,
            "resume_sid": resume,
            "resume_streams": if resume.is_some() { self.resume_streams() } else { Vec::new() },
            "features": [],
        });
        let id = RequestId::new_now();
        conn.send(Envelope::req("hello", id, None, body), &[])
            .await?;
        let window = conn.liveness();
        let res = loop {
            match conn.recv(window).await {
                Inbound::Frame(f) => {
                    let e = f.envelope;
                    if e.kind == Kind::Res && e.id == Some(id) {
                        break e;
                    }
                }
                Inbound::Closed | Inbound::Dead(_) => {
                    return Err(WrapError::connection(
                        "connection_lost",
                        "wrap: the host closed the connection before answering hello",
                    ))
                }
            }
        };
        if res.ok != Some(true) {
            let err = res
                .err
                .as_ref()
                .map(WrapError::from_wire)
                .unwrap_or_else(|| WrapError::protocol("internal", "wrap: hello failed"));
            return Err(err);
        }
        let b = res.body;
        let sid = b
            .get("sid")
            .and_then(Value::as_str)
            .ok_or_else(|| WrapError::protocol("bad_request", "wrap: hello response without sid"))?
            .to_owned();
        let resumed = b.get("resumed").and_then(Value::as_bool) == Some(true);
        let heartbeat_ms = u64_of(&b, "heartbeat_ms")
            .filter(|h| *h >= 1000)
            .unwrap_or(wrap_proto::limits::HEARTBEAT_MS);
        let lim = b.get("limits").cloned().unwrap_or(Value::Null);
        let caps = Caps {
            max_header: u64_of(&lim, "max_header")
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(wrap_proto::limits::MAX_HEADER),
            max_payload: u64_of(&lim, "max_payload")
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(wrap_proto::limits::MAX_PAYLOAD),
        }
        .clamped();
        conn.configure(heartbeat_ms, caps).await;
        let codepage = b
            .get("host")
            .and_then(|h| u64_of(h, "codepage"))
            .and_then(|c| u32::try_from(c).ok())
            .unwrap_or(crate::codepage::UTF8);
        if resume.is_some() && !resumed {
            self.state.lost_session = true;
        }
        self.state.sid = Some(sid.clone());
        self.state.hello = Some(HelloInfo {
            grace_ms: u64_of(&b, "grace_ms").unwrap_or(wrap_proto::limits::GRACE_MS),
            body: b,
            sid,
            resumed,
            heartbeat_ms,
            codepage,
            caps,
        });
        self.conn = Some(conn);
        Ok(())
    }

    fn max_payload(&self) -> usize {
        self.state
            .hello
            .as_ref()
            .map_or(wrap_proto::limits::MAX_PAYLOAD, |h| h.caps.max_payload)
            .min(wrap_proto::limits::MAX_PAYLOAD) as usize
    }

    /// One request: send, collect, retry/reconnect/resume per 17.5. A side-effecting request
    /// that reached the host and then lost its connection beyond the retry budget fails with
    /// `retryable:false`: its outcome is unknown, so running the command again could repeat it.
    async fn exchange(
        &mut self,
        op: &str,
        id: RequestId,
        body: Value,
        payload: &[u8],
        evt_id: Option<&str>,
        col: &mut dyn Collector,
    ) -> Result<()> {
        self.call = CallInfo::default();
        let r = self
            .exchange_inner(op, id, body, payload, evt_id, col)
            .await;
        r.map_err(|mut e| {
            if self.call.sends > 0
                && !self.call.refused
                && side_effecting(op)
                && e.kind == ErrorKind::Connection
            {
                e.retryable = false;
                e.message
                    .push_str("; the request had reached the host, so it may have taken effect");
            }
            e
        })
    }

    async fn exchange_inner(
        &mut self,
        op: &str,
        id: RequestId,
        mut body: Value,
        payload: &[u8],
        evt_id: Option<&str>,
        col: &mut dyn Collector,
    ) -> Result<()> {
        if let Some(e) = &self.state.unusable {
            return Err(e.clone());
        }
        let id_s = id.to_string();
        let evt_id = evt_id.map_or_else(|| id_s.clone(), str::to_owned);
        let max = self.opts.max_retries;
        let mut attempt: u32 = 0;
        loop {
            if self.conn.is_none() {
                if let Err(e) = self.open_connection().await {
                    if !transient(&e) {
                        return Err(e);
                    }
                    attempt += 1;
                    if attempt > max {
                        return Err(e);
                    }
                    crate::diag(&format!("reconnect failed ({e}); retrying"));
                    tokio::time::sleep(Duration::from_millis(backoff_ms(attempt))).await;
                    continue;
                }
                crate::diag(&format!(
                    "reconnected, resumed={}",
                    self.state.hello.as_ref().is_some_and(|h| h.resumed)
                ));
            }
            // A host goodbye that arrived between calls is acted on before anything is sent
            // (17.5): a superseded connection must not be silently replaced by a resume.
            match self.between_calls().await {
                Ok(true) => {}
                Ok(false) => continue,
                Err(e) => return Err(e),
            }
            col.on_send(&mut body, &mut self.state)?;
            let sid = parse_sid(&self.state.sid);
            let conn = self.conn.as_mut().expect("connected above");
            conn.set_inflight(vec![id_s.clone()]);
            if let Err(e) = conn
                .send(Envelope::req(op, id, sid, body.clone()), payload)
                .await
            {
                if e.kind != ErrorKind::Connection {
                    // A local failure (the frame cannot be encoded): nothing was written and
                    // the connection is intact; re-sending cannot help.
                    conn.set_inflight(Vec::new());
                    return Err(e);
                }
                // The reader may still deliver the goodbye that explains the failure.
                self.after_send_failure().await?;
                self.conn = None;
                attempt += 1;
                if attempt > max {
                    return Err(e);
                }
                continue;
            }
            self.call.sends += 1;
            let (step, finished) = receive(conn, &mut self.state, &id_s, &evt_id, col).await;
            if finished {
                self.conn = None;
            } else {
                conn.set_inflight(Vec::new());
            }
            match step {
                Step::Done => return Ok(()),
                Step::Retry(e) => {
                    if attempt >= max {
                        self.call.refused = true;
                        return Err(e);
                    }
                    crate::diag(&format!("{op}: {e}; retrying"));
                    tokio::time::sleep(Duration::from_millis(backoff_ms(attempt))).await;
                    attempt += 1;
                }
                Step::Dead(m) => {
                    crate::diag(&format!("{op}: connection lost ({m})"));
                    attempt += 1;
                    if attempt > max {
                        return Err(WrapError::connection(
                            "connection_lost",
                            format!("wrap: connection lost ({m}); retries exhausted"),
                        ));
                    }
                }
                Step::Resume => {}
                Step::Refused(e) => {
                    self.call.refused = true;
                    return Err(e);
                }
                Step::Fail(e) => return Err(e),
            }
        }
    }

    /// Looks at what the reader queued while no call was waiting. `Ok(true)`: the connection is
    /// usable (queued frames stay for the next call, which may own them: output replayed after a
    /// resume); `Ok(false)`: it is gone (dead, or a goodbye that resumes: reconnect); `Err`: the
    /// host ended the session or another holder took it over.
    async fn between_calls(&mut self) -> Result<bool> {
        let Some(conn) = self.conn.as_mut() else {
            return Ok(false);
        };
        match conn.scan_pending() {
            Pending::None => Ok(true),
            Pending::Dead => {
                self.conn = None;
                Ok(false)
            }
            Pending::Goodbye(body) => {
                let mut none = ResBody::default();
                let step = drain(conn, &mut self.state, "", "", &mut none, body).await;
                self.conn = None;
                match step {
                    Step::Fail(e) => Err(e),
                    _ => Ok(false),
                }
            }
        }
    }

    /// A send failed: give the reader up to 2 000 ms to deliver what the peer sent before the
    /// connection broke, and act on a goodbye among it (17.5 step 0 must win over a resume).
    async fn after_send_failure(&mut self) -> Result<()> {
        let Some(conn) = self.conn.as_mut() else {
            return Ok(());
        };
        let deadline = tokio::time::Instant::now() + Duration::from_millis(2_000);
        while let Some(Inbound::Frame(f)) = conn.recv_until(deadline).await {
            if f.envelope.kind == Kind::Evt && f.envelope.evt == Some(Evt::Goodbye) {
                let mut none = ResBody::default();
                let step = drain(conn, &mut self.state, "", "", &mut none, f.envelope.body).await;
                if let Step::Fail(e) = step {
                    self.conn = None;
                    return Err(e);
                }
                break;
            }
        }
        Ok(())
    }

    /// `execute` (9.2) as `Invoke-RemoteExecute` sends it (17.7). Waits for the exit unless
    /// `no_wait` (or a `stream` stdin), in which case live delivery is detached after the accept.
    pub async fn execute(
        &mut self,
        spec: &ExecSpec,
        no_wait: bool,
        sink: &mut dyn OutputSink,
    ) -> Result<ExecResult> {
        let host_cp = self
            .state
            .hello
            .as_ref()
            .map_or(crate::codepage::UTF8, |h| h.codepage);
        let req = body::execute(spec, host_cp, &self.opts.label)?;
        // Inline stdin travels as the request's payload (9.2): over max_payload it cannot be
        // sent at all, which is the caller's mistake, not a connection failure.
        let max = self.max_payload();
        if req.payload.len() > max {
            return Err(WrapError::usage(format!(
                "wrap: inline stdin is {} bytes; the limit is {max}; use --stdin-stream",
                req.payload.len()
            )));
        }
        let no_wait = no_wait || req.stdin_mode == "stream";
        let job_id = RequestId::new_now();
        let job = job_id.to_string();
        self.state.jobs.insert(
            job.clone(),
            JobMeta {
                codepage: req.codepage,
                stdin: req.stdin_mode.to_owned(),
                stdin_open: req.stdin_mode == "stream",
            },
        );
        self.state.cursors.entry(job.clone()).or_default();
        let mut col = JobCollector::new(job.clone(), req.codepage, sink, no_wait, false, true);
        let r = self
            .exchange(
                "execute",
                job_id,
                req.body.clone(),
                &req.payload,
                None,
                &mut col,
            )
            .await;
        let (pid, exit, gap) = (col.pid, col.exit.take(), col.gap);
        if let Err(mut e) = r {
            let call = self.call;
            // The request reached the host and was not refused: the job may be running (the
            // host accepted it when a pid came back). Keep it in the session state so `output`
            // and `kill --job` reach it, and name it in the error.
            let may_run = call.sends > 0 && !call.refused;
            if may_run || (call.sends > 0 && e.kind == ErrorKind::OutcomeUnknown) {
                e.job_id = Some(job.clone());
            }
            if pid.is_some() {
                e.accepted = Some(true);
            }
            if !may_run {
                self.state.jobs.remove(&job);
                self.state.cursors.remove(&job);
                self.state.pending.remove(&job);
            }
            return Err(e);
        }
        if no_wait {
            // Nobody drains this job's events between calls: stop live delivery (9.3). A lost
            // answer is not fatal: the job runs, and the next command's resume or
            // `stream_output` re-attaches it from its cursor anyway.
            if let Err(e) = self.detach(&job).await {
                crate::diag(&format!("detaching job {job}: {e}"));
            }
        } else {
            self.state.jobs.remove(&job);
            self.state.cursors.remove(&job);
            self.state.pending.remove(&job);
        }
        Ok(ExecResult {
            job_id: job,
            pid,
            codepage: req.codepage,
            stdin_mode: req.stdin_mode.to_owned(),
            exit,
            gap,
            unknown: false,
            still_running: no_wait,
        })
    }

    async fn detach(&mut self, job: &str) -> Result<()> {
        let mut col = ResBody::default();
        self.exchange(
            "stream_output",
            RequestId::new_now(),
            body::stream_output(job, 0, 0, true),
            &[],
            None,
            &mut col,
        )
        .await
    }

    /// `stream_output` (9.3): re-attaches to `job_id` from the stored cursor (or from the start),
    /// delivers retained and live output, and returns at the exit (`follow`) or once everything
    /// available at the response has arrived (then detaches again).
    pub async fn stream_output(
        &mut self,
        job_id: &str,
        from_start: bool,
        follow: bool,
        sink: &mut dyn OutputSink,
    ) -> Result<ExecResult> {
        let codepage = self
            .state
            .jobs
            .get(job_id)
            .map(|j| j.codepage)
            .or_else(|| self.state.hello.as_ref().map(|h| h.codepage))
            .unwrap_or(crate::codepage::UTF8);
        if from_start {
            self.state
                .cursors
                .insert(job_id.to_owned(), Cursor::default());
        }
        self.state.cursors.entry(job_id.to_owned()).or_default();
        let mut col = JobCollector::new(job_id.to_owned(), codepage, sink, false, true, follow);
        let r = self
            .exchange(
                "stream_output",
                RequestId::new_now(),
                body::stream_output(job_id, 0, 0, false),
                &[],
                Some(job_id),
                &mut col,
            )
            .await;
        let (exit, gap, unknown, caught_up) =
            (col.exit.take(), col.gap, col.unknown, col.caught_up);
        r?;
        if caught_up && exit.is_none() {
            // As in `execute`: the output was delivered; a lost detach answer is not fatal.
            if let Err(e) = self.detach(job_id).await {
                crate::diag(&format!("detaching job {job_id}: {e}"));
            }
        }
        if exit.is_some() || unknown {
            self.state.jobs.remove(job_id);
            self.state.cursors.remove(job_id);
            self.state.pending.remove(job_id);
        }
        Ok(ExecResult {
            job_id: job_id.to_owned(),
            pid: None,
            codepage,
            stdin_mode: String::new(),
            still_running: exit.is_none() && !unknown,
            exit,
            gap,
            unknown,
        })
    }

    /// `write_stdin` (9.4): `data` in chunks of at most `max_payload` bytes, each awaited before
    /// the next; `close` on the last one. Returns `(bytes_written, closed)`.
    pub async fn write_stdin(
        &mut self,
        job_id: &str,
        data: &[u8],
        close: bool,
    ) -> Result<(u64, bool)> {
        let max = self.max_payload();
        let parts = body::chunks(data, max);
        let n = parts.len();
        let mut written = 0u64;
        let mut closed = false;
        for (i, part) in parts.into_iter().enumerate() {
            let last = i + 1 == n;
            let mut col = ResBody::default();
            self.exchange(
                "write_stdin",
                RequestId::new_now(),
                body::write_stdin(job_id, close && last),
                part,
                None,
                &mut col,
            )
            .await?;
            written += u64_of(&col.0, "bytes_written").unwrap_or(0);
            closed = col.0.get("closed").and_then(Value::as_bool) == Some(true);
        }
        if closed {
            if let Some(j) = self.state.jobs.get_mut(job_id) {
                j.stdin_open = false;
            }
        }
        Ok((written, closed))
    }

    /// Text for a job's stdin, encoded with the job's declared code page (17.7), `\r\n` appended
    /// with `newline`.
    pub fn encode_stdin_text(&self, job_id: &str, text: &str, newline: bool) -> Result<Vec<u8>> {
        let cp = self
            .state
            .jobs
            .get(job_id)
            .map(|j| j.codepage)
            .or_else(|| self.state.hello.as_ref().map(|h| h.codepage))
            .unwrap_or(crate::codepage::UTF8);
        let mut t = text.to_owned();
        if newline {
            t.push_str("\r\n");
        }
        crate::codepage::encode(&t, cp)
    }

    /// `read_file` (9.5) into `sink`, verifying `done.sha256` and `done.bytes` (17.7).
    pub async fn read_file(
        &mut self,
        path: &str,
        offset: u64,
        length: Option<u64>,
        chunk_bytes: u64,
        sink: &mut dyn ReadSink,
    ) -> Result<ReadResult> {
        let mut col = ReadCollector {
            sink,
            sha: Sha256::new(),
            count: 0,
            next_seq: 1,
            info: Value::Null,
            done: None,
            failure: None,
        };
        self.exchange(
            "read_file",
            RequestId::new_now(),
            body::read_file(path, offset, length, chunk_bytes),
            &[],
            None,
            &mut col,
        )
        .await?;
        if let Some(f) = col.failure.take() {
            return Err(f);
        }
        let done = col.done.take().unwrap_or(Value::Null);
        if let Some(err) = done.get("error").filter(|e| !e.is_null()) {
            let mut e = WrapError::from_wire_value(err);
            e.partial_length = Some(col.count);
            return Err(e);
        }
        let hex = hex::encode(std::mem::take(&mut col.sha).finalize());
        let want = done.get("sha256").and_then(Value::as_str).unwrap_or("");
        let want_bytes = u64_of(&done, "bytes");
        if hex != want || want_bytes != Some(col.count) {
            return Err(WrapError::protocol(
                "hash_mismatch",
                format!(
                    "wrap: {path} arrived with sha256 {hex} over {} bytes; the host reported {want} over {}",
                    col.count,
                    want_bytes.map_or_else(|| "?".to_owned(), |b| b.to_string())
                ),
            ));
        }
        Ok(ReadResult {
            info: col.info.clone(),
            bytes: col.count,
            sha256: hex,
        })
    }

    /// `write_file` (9.6) as `Send-RemoteFile` does it: one `write_id` per transfer, chunks of
    /// `max_payload` (1 MiB) with `offset` and `total_size`, the SHA-256 on the final chunk (an
    /// empty file is one final chunk), restarted with a new `write_id` when the host lost the
    /// transfer (`not_found` after a non-resumed reconnect). Returns the final response body plus
    /// `write_id`.
    pub async fn write_file(&mut self, local: &Path, remote: &str, mode: &str) -> Result<Value> {
        let max = self.max_payload();
        let mut restarts = 0;
        'transfer: loop {
            let write_id = RequestId::new_now().to_string();
            let mut f = std::fs::File::open(local).map_err(|e| {
                WrapError::usage(format!("wrap: cannot read {}: {e}", local.display()))
            })?;
            let total = f
                .metadata()
                .map_err(|e| {
                    WrapError::usage(format!("wrap: cannot read {}: {e}", local.display()))
                })?
                .len();
            let mut sha = Sha256::new();
            let mut offset = 0u64;
            loop {
                let n = usize::try_from((total - offset).min(max as u64)).unwrap_or(max);
                let mut buf = vec![0u8; n];
                f.read_exact(&mut buf).map_err(|e| {
                    WrapError::usage(format!(
                        "wrap: {} changed while it was being sent: {e}",
                        local.display()
                    ))
                })?;
                sha.update(&buf);
                let is_final = offset + n as u64 >= total;
                let digest = is_final.then(|| hex::encode(sha.clone().finalize()));
                let b = body::write_file(
                    remote,
                    mode,
                    &write_id,
                    offset,
                    is_final,
                    total,
                    digest.as_deref(),
                );
                let mut col = ResBody::default();
                match self
                    .exchange("write_file", RequestId::new_now(), b, &buf, None, &mut col)
                    .await
                {
                    Ok(()) => {}
                    // `not_found` means the host discarded this write_id (10.7) when chunks of
                    // it were accepted before (offset > 0), or when this chunk itself had to be
                    // re-sent after a reconnect (its first send may have been accepted, and a
                    // host restart or a `resumed:false` session discarded it). A first-attempt
                    // `not_found` at offset 0 is the real thing (a missing parent directory).
                    Err(e)
                        if e.code == "not_found"
                            && (offset > 0 || self.call.sends > 1)
                            && restarts < 2 =>
                    {
                        restarts += 1;
                        crate::diag(&format!(
                            "the host lost transfer {write_id}; restarting from offset 0"
                        ));
                        continue 'transfer;
                    }
                    Err(e) => return Err(e),
                }
                offset += n as u64;
                if is_final {
                    let mut out = col.0;
                    out["write_id"] = json!(write_id);
                    return Ok(out);
                }
            }
        }
    }

    /// `list_processes` (9.7), every page.
    pub async fn list_processes(
        &mut self,
        scope: &str,
        name: Option<&str>,
        pid: Option<u64>,
        include_cmdline: bool,
    ) -> Result<Vec<Value>> {
        let mut out = Vec::new();
        let mut after: Option<u64> = None;
        loop {
            let mut col = ResBody::default();
            self.exchange(
                "list_processes",
                RequestId::new_now(),
                body::list_processes(scope, name, pid, include_cmdline, after),
                &[],
                None,
                &mut col,
            )
            .await?;
            if let Some(list) = col.0.get("processes").and_then(Value::as_array) {
                out.extend(list.iter().filter(|p| !p.is_null()).cloned());
            }
            match u64_of(&col.0, "next_pid") {
                Some(n) => after = Some(n),
                None => return Ok(out),
            }
        }
    }

    /// `kill_process` by pid (9.8): `list_processes` first for the `start_ft` guard (17.7).
    pub async fn kill_pid(&mut self, pid: u64, scope: &str, tree: bool) -> Result<Value> {
        let found = self.list_processes(scope, None, Some(pid), false).await?;
        let p = found.first().ok_or_else(|| {
            WrapError::new(
                ErrorKind::NotFound,
                "not_found",
                format!("wrap: process {pid} was not found in scope {scope}"),
            )
        })?;
        let start_ft = u64_of(p, "start_ft");
        let mut col = ResBody::default();
        self.exchange(
            "kill_process",
            RequestId::new_now(),
            body::kill_pid(pid, start_ft, tree),
            &[],
            None,
            &mut col,
        )
        .await?;
        Ok(col.0)
    }

    /// `kill_process` by job (9.8): how a running `execute` is cancelled.
    pub async fn kill_job(&mut self, job_id: &str, tree: bool) -> Result<Value> {
        let mut col = ResBody::default();
        self.exchange(
            "kill_process",
            RequestId::new_now(),
            body::kill_job(job_id, tree),
            &[],
            None,
            &mut col,
        )
        .await?;
        Ok(col.0)
    }

    /// `heartbeat` (9.9): the response body and the round trip time.
    pub async fn heartbeat(&mut self) -> Result<(Value, Duration)> {
        let start = Instant::now();
        let mut col = ResBody::default();
        self.exchange(
            "heartbeat",
            RequestId::new_now(),
            json!({}),
            &[],
            None,
            &mut col,
        )
        .await?;
        Ok((col.0, start.elapsed()))
    }

    /// `goodbye` (9.10): ends the session. Sends the request, waits up to 5 000 ms for its
    /// response, then `close_notify` and the read window of 6.6. Not retried; a dead connection is
    /// only dropped.
    pub async fn goodbye(&mut self, reason: &str) -> Result<()> {
        self.goodbye_inner(reason).await.1
    }

    /// [`Client::goodbye`], and whether the request was written.
    async fn goodbye_inner(&mut self, reason: &str) -> (bool, Result<()>) {
        let Some(mut conn) = self.conn.take() else {
            self.state.sid = None;
            return (false, Ok(()));
        };
        let id = RequestId::new_now();
        let sid = parse_sid(&self.state.sid);
        let sent = conn
            .send(
                Envelope::req("goodbye", id, sid, json!({ "reason": reason })),
                &[],
            )
            .await;
        let mut answered = false;
        if sent.is_ok() {
            let deadline = tokio::time::Instant::now()
                + Duration::from_millis(wrap_proto::limits::GOODBYE_READ_WINDOW_MS);
            while let Some(Inbound::Frame(f)) = conn.recv_until(deadline).await {
                if f.envelope.kind == Kind::Res && f.envelope.id == Some(id) {
                    answered = true;
                    break;
                }
            }
        }
        if sent.is_ok() {
            conn.close().await;
        }
        self.state.sid = None;
        self.state.hello = None;
        self.state.cursors.clear();
        self.state.jobs.clear();
        self.state.pending.clear();
        match (sent, answered) {
            (Err(e), _) => (false, Err(e)),
            (Ok(()), false) => (
                true,
                Err(WrapError::connection(
                    "connection_lost",
                    "wrap: no answer to goodbye within 5 000 ms",
                )),
            ),
            _ => (true, Ok(())),
        }
    }

    /// Ends the session whatever state the connection is in (the one-shot mode, 17.9): `goodbye`
    /// on the open connection; when there is none, or it is dead (a write was cut short inside a
    /// frame, the goodbye could not be sent), a new connection resumes the session and says
    /// goodbye there, so the session's jobs end now instead of after `grace_ms`. Not retried.
    pub async fn end_session(&mut self, reason: &str) -> Result<()> {
        let sid = self.state.sid.clone();
        if self.conn.is_some() {
            match self.goodbye_inner(reason).await {
                (_, Ok(())) => return Ok(()),
                // Sent, but no answer: the host has it (or the connection broke after it).
                (true, Err(e)) => return Err(e),
                (false, Err(e)) => crate::diag(&format!("goodbye: {e}; ending the session anew")),
            }
        }
        if sid.is_none() || self.state.unusable.is_some() {
            self.state.sid = None;
            return Ok(());
        }
        self.state.sid = sid;
        self.open_connection().await?;
        self.goodbye(reason).await
    }

    /// Leaves the session attached to nothing: `close_notify` without `goodbye`, so the session
    /// detaches and survives `grace_ms` (the `--session` mode).
    pub async fn detach_connection(&mut self) {
        if let Some(conn) = self.conn.take() {
            conn.close().await;
        }
    }

    /// Drops the connection without `close_notify` (a connection considered dead).
    pub fn abort(&mut self) {
        self.conn = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_is_full_jitter_with_cap() {
        for a in 0..30 {
            let v = backoff_ms(a);
            assert!(v <= BACKOFF_CAP_MS);
            assert!(v <= BACKOFF_BASE_MS << a.min(20));
        }
    }

    /// Output of a job that arrives during another call is kept (not dropped: the host may not
    /// send it again, see `keep_pending`) and continues the cursors before the job's next
    /// `stream_output`, in order, without duplicates or holes.
    #[test]
    fn output_arriving_during_other_calls_is_kept_and_delivered_in_order() {
        let job = RequestId::new_now();
        let js = job.to_string();
        let mut st = SessionState::default();
        st.cursors.insert(js.clone(), Cursor::default());
        let ev = |id: RequestId, seq: u64, ch: &str, data: &[u8]| Frame {
            envelope: Envelope::evt(
                "execute",
                Some(id),
                None,
                Evt::Output,
                json!({"job_id": id.to_string(), "channel": ch, "seq": seq, "codepage": 65001}),
            ),
            payload: data.to_vec().into(),
        };
        keep_pending(&mut st, &ev(job, 2, "stdout", b"two"));
        keep_pending(&mut st, &ev(job, 1, "stdout", b"one"));
        keep_pending(&mut st, &ev(job, 1, "stdout", b"one")); // a replay of the same chunk
        keep_pending(&mut st, &ev(job, 4, "stdout", b"four")); // not contiguous yet
        keep_pending(&mut st, &ev(job, 1, "stderr", b"e1"));
        // A job this session never started is not kept.
        let other = RequestId::new_now();
        keep_pending(&mut st, &ev(other, 1, "stdout", b"x"));
        assert!(!st.pending.contains_key(&other.to_string()));
        assert_eq!(
            st.cursors[&js],
            Cursor::default(),
            "cursors not advanced yet"
        );

        let mut sink = BufferSink::default();
        let mut col = JobCollector::new(js.clone(), 65001, &mut sink, false, true, true);
        let mut body = json!({});
        col.on_send(&mut body, &mut st).expect("on_send");
        assert_eq!(body["stdout_seq"], json!(2));
        assert_eq!(body["stderr_seq"], json!(1));
        // The live event for seq 2 (a replay) is ignored, seq 3 continues.
        assert!(!col
            .on_evt(&ev(job, 2, "stdout", b"two"), &mut st)
            .expect("evt"));
        assert!(!col
            .on_evt(&ev(job, 3, "stdout", b"three"), &mut st)
            .expect("evt"));
        assert!(!col.gap, "contiguous delivery is no gap");
        drop(col);
        assert_eq!(sink.stdout, b"onetwothree");
        assert_eq!(sink.stderr, b"e1");
        assert_eq!(st.pending[&js].len(), 1, "seq 4 waits for its turn");
    }

    fn exit_evt(id: RequestId, body: Value) -> Frame {
        Frame {
            envelope: Envelope::evt("execute", Some(id), None, Evt::Exit, body),
            payload: Vec::new().into(),
        }
    }

    fn out_evt(id: RequestId, seq: u64, ch: &str) -> Frame {
        Frame {
            envelope: Envelope::evt(
                "execute",
                Some(id),
                None,
                Evt::Output,
                json!({"job_id": id.to_string(), "channel": ch, "seq": seq, "codepage": 65001}),
            ),
            payload: b"x".to_vec().into(),
        }
    }

    /// 8.4 rule 7: output lost to a ring-buffer overrun (a replay that starts after the cursor),
    /// or never delivered before the exit (`last_*_seq` beyond the cursor, an evicted capture),
    /// is reported as a gap on the execute path too.
    #[test]
    fn lost_output_is_reported_as_a_gap() {
        let job = RequestId::new_now();
        let js = job.to_string();
        // A seq jump after a resume replay.
        let mut st = SessionState::default();
        let mut sink = BufferSink::default();
        let mut col = JobCollector::new(js.clone(), 65001, &mut sink, false, false, true);
        col.on_evt(&out_evt(job, 1, "stdout"), &mut st)
            .expect("evt");
        assert!(!col.gap);
        col.on_evt(&out_evt(job, 5, "stdout"), &mut st)
            .expect("evt");
        assert!(col.gap, "seq 2..4 were lost");
        assert_eq!(st.cursors[&js].stdout_seq, 5);

        // Everything arrived: no gap.
        let mut st = SessionState::default();
        let mut sink = BufferSink::default();
        let mut col = JobCollector::new(js.clone(), 65001, &mut sink, false, false, true);
        col.on_evt(&out_evt(job, 1, "stdout"), &mut st)
            .expect("evt");
        col.on_evt(&out_evt(job, 1, "stderr"), &mut st)
            .expect("evt");
        assert!(col
            .on_evt(
                &exit_evt(
                    job,
                    json!({"reason": "exited", "last_stdout_seq": 1, "last_stderr_seq": 1})
                ),
                &mut st
            )
            .expect("exit"));
        assert!(!col.gap);

        // An execute retry answered output_evicted:true: only the exit follows.
        let mut st = SessionState::default();
        let mut sink = BufferSink::default();
        let mut col = JobCollector::new(js.clone(), 65001, &mut sink, false, false, true);
        let res = Envelope {
            body: json!({"job_id": js, "pid": 7, "state": "completed", "output_evicted": true}),
            ..Envelope::evt("execute", Some(job), None, Evt::Exit, json!({}))
        };
        assert!(!col.on_res(&res, &mut st).expect("res"));
        col.on_evt(
            &exit_evt(
                job,
                json!({"reason": "exited", "last_stdout_seq": 3, "last_stderr_seq": 0}),
            ),
            &mut st,
        )
        .expect("exit");
        assert!(col.gap, "three stdout events were never delivered");
        // Without the last_*_seq members, output_evicted alone marks the gap.
        let mut st = SessionState::default();
        let mut sink = BufferSink::default();
        let mut col = JobCollector::new(js.clone(), 65001, &mut sink, false, false, true);
        col.on_res(&res, &mut st).expect("res");
        col.on_evt(&exit_evt(job, json!({"reason": "exited"})), &mut st)
            .expect("exit");
        assert!(col.gap);
    }

    /// A connection over an in-memory pipe and the "host" end of it.
    fn pipe() -> (Connection, tokio::io::DuplexStream) {
        let (a, b) = tokio::io::duplex(1 << 20);
        (Connection::start(Box::new(a)), b)
    }

    async fn host_send(
        io: &mut tokio::io::DuplexStream,
        seq: &mut wrap_proto::frame::SeqTracker,
        mut env: Envelope,
    ) {
        env.seq = seq.next_out();
        wrap_proto::frame::write_frame(io, &env, &[], &Caps::default())
            .await
            .expect("host write");
    }

    /// Whether the client shut its side down (close_notify; EOF on the pipe) within 300 ms.
    async fn client_shut_down(io: &mut tokio::io::DuplexStream) -> bool {
        use tokio::io::AsyncReadExt;
        let mut buf = [0u8; 64];
        matches!(
            tokio::time::timeout(Duration::from_millis(300), io.read(&mut buf)).await,
            Ok(Ok(0))
        )
    }

    /// 17.4/17.5: after goodbye `policy`, a call whose terminal frame (the exit event of the job
    /// the host terminated) arrived during the drain returns its result; only a call still in
    /// flight after the drain fails with the session-closed error. The session stays unusable.
    #[tokio::test]
    async fn drain_after_policy_goodbye_returns_a_call_that_completed() {
        use tokio::io::AsyncWriteExt;
        let job = RequestId::new_now();
        let js = job.to_string();
        let goodbye = json!({"reason": "policy", "grace_ms": 0});

        let (mut conn, mut host) = pipe();
        let mut seq = wrap_proto::frame::SeqTracker::new();
        host_send(
            &mut host,
            &mut seq,
            Envelope::evt(
                "execute",
                Some(job),
                None,
                Evt::Exit,
                json!({"exit_code": 1, "reason": "session_closed"}),
            ),
        )
        .await;
        host.shutdown().await.expect("host close");
        let mut st = SessionState::default();
        let mut sink = BufferSink::default();
        let mut col = JobCollector::new(js.clone(), 65001, &mut sink, false, false, true);
        let step = drain(&mut conn, &mut st, &js, &js, &mut col, goodbye.clone()).await;
        assert!(
            matches!(step, Step::Done),
            "the exit arrived: not in flight"
        );
        assert_eq!(
            col.exit.as_ref().expect("exit")["reason"],
            json!("session_closed")
        );
        assert_eq!(st.unusable.as_ref().expect("unusable").code, "policy");

        // Nothing for the call arrived: it was in flight, so it fails (exit 9).
        let (mut conn, mut host) = pipe();
        host.shutdown().await.expect("host close");
        let mut st = SessionState::default();
        let mut sink = BufferSink::default();
        let mut col = JobCollector::new(js.clone(), 65001, &mut sink, false, false, true);
        match drain(&mut conn, &mut st, &js, &js, &mut col, goodbye).await {
            Step::Fail(e) => {
                assert_eq!(e.kind, ErrorKind::SessionClosed);
                assert_eq!(e.exit_code(), 9);
            }
            _ => panic!("a call in flight fails"),
        }
        assert!(st.unusable.is_some());
    }

    /// 6.6, 17.1 rule 12: the drain answers the host's close_notify (or its deadline) with its
    /// own, but never attempts a shutdown on a connection that died during the drain.
    #[tokio::test]
    async fn drain_never_shuts_down_a_dead_connection() {
        use tokio::io::AsyncWriteExt;
        let idle = json!({"reason": "idle", "grace_ms": 0});
        // The host closes in order: the client answers with close_notify.
        let (mut conn, mut host) = pipe();
        host.shutdown().await.expect("host close");
        let mut st = SessionState::default();
        let step = drain(
            &mut conn,
            &mut st,
            "",
            "",
            &mut ResBody::default(),
            idle.clone(),
        )
        .await;
        assert!(matches!(step, Step::Resume));
        assert!(client_shut_down(&mut host).await, "close_notify answered");

        // The stream breaks inside the drain (a framing error): no shutdown attempt.
        let (mut conn, mut host) = pipe();
        host.write_all(b"this is not a WRAP frame header")
            .await
            .expect("garbage");
        let mut st = SessionState::default();
        let step = drain(&mut conn, &mut st, "", "", &mut ResBody::default(), idle).await;
        assert!(matches!(step, Step::Resume), "idle still resumes");
        assert!(
            !client_shut_down(&mut host).await,
            "no close_notify on a dead connection"
        );
        drop(conn);
    }

    /// A frame that cannot be encoded is a local usage error: it uses no `seq`, writes nothing,
    /// and the connection stays usable (the next frame carries the next `seq`).
    #[tokio::test]
    async fn an_oversized_frame_is_a_usage_error_and_leaves_the_connection_intact() {
        let (mut conn, mut host) = pipe();
        conn.configure(
            20_000,
            Caps {
                max_header: 65_536,
                max_payload: 1024,
            },
        )
        .await;
        let id = RequestId::new_now();
        let e = conn
            .send(
                Envelope::req("write_stdin", id, None, json!({})),
                &[0u8; 2048],
            )
            .await
            .expect_err("payload over max_payload");
        assert_eq!(e.kind, ErrorKind::Usage);
        assert_eq!(e.code, "frame_too_large");
        assert_eq!(e.exit_code(), 2);
        assert!(!conn.is_broken().await);
        conn.send(Envelope::req("heartbeat", id, None, json!({})), &[])
            .await
            .expect("the connection is intact");
        let f = wrap_proto::frame::read_frame(&mut host, &Caps::PROTOCOL_MAX)
            .await
            .expect("frame");
        assert_eq!(f.envelope.op, "heartbeat");
        assert_eq!(f.envelope.seq, 1, "the refused frame used no seq");
    }

    #[test]
    fn indeterminate_reasons() {
        for r in ["session_closed", "service_stop", "unknown"] {
            assert!(indeterminate_reason(r));
        }
        for r in ["exited", "killed", "timed_out", "limit_memory"] {
            assert!(!indeterminate_reason(r));
        }
    }
}
