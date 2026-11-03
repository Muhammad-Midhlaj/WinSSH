//! A running `execute` job and its lifecycle (PROTOCOL.md 9.2, 10.4 steps 5–8, 11, 12.1–12.4):
//! pipe readers feeding [`JobOutput`], the flush timer, the wall-clock timeout, the exit object,
//! and the per-connection streams of `output`/`exit` events (11.3).

use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use parking_lot::Mutex;
use serde_json::json;
use tokio::sync::{broadcast, oneshot, watch, Notify};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use wrap_proto::envelope::{Envelope, Evt};
use wrap_proto::ids::{RequestId, Sid};
use wrap_proto::messages::{
    Available, Channel, ExecuteRes, ExitInfo, ExitReason, JobState, StdinMode,
};

use super::{audit_result, blocking, ResultInfo};
use crate::app::AppContext;
use crate::audit::{ExitSummary, OutputDigest};
use crate::identity::PeerInfo;
use crate::ledger::{Entry, StoredResult};
use crate::output::{JobOutput, OutputChunk, OutputError};
use crate::session::{Connection, Session};
use crate::win::handle::OwnedHandle;
use crate::win::job::{JobObject, TERMINATE_EXIT_CODE};
use crate::win::pipes::{PipeReader, PipeWriter};
use crate::win::process;

/// `ERROR_NOT_ENOUGH_QUOTA` (1816): the fallback for a lost end-of-job-time message (12.1).
const ERROR_NOT_ENOUGH_QUOTA: u32 = 1816;
/// Pipe read buffer.
const READ_BUF: usize = 64 * 1024;

/// One `execute` job (2: "Job").
#[derive(Debug)]
pub struct Job {
    /// `job_id` = the `execute` request id.
    pub id: RequestId,
    /// The session that started it.
    pub sid: Sid,
    /// Root process id.
    pub pid: u32,
    /// The per-execute nested Job Object (12.2).
    pub job: JobObject,
    /// Its completion key (12.1).
    pub key: u64,
    /// Output capture, hashes and ring buffers (11).
    pub output: Arc<JobOutput>,
    /// The stdin mode the job was started with (9.2).
    pub stdin_mode: StdinMode,
    stdin: Mutex<Option<PipeWriter>>,
    stdin_busy: AtomicBool,
    stdin_closed: AtomicBool,
    /// The exit object, set once the ledger and the audit `result` are durable (10.4 step 8).
    pub exit: watch::Sender<Option<ExitInfo>>,
    process: Mutex<Option<OwnedHandle>>,
    /// Unix ms of the spawn.
    pub started_at: i64,
    started: Instant,
    reason_override: Mutex<Option<ExitReason>>,
    /// The code page echoed on `output` events (11.5).
    pub codepage: u32,
    tree_done: Notify,
    pids: Mutex<HashSet<u32>>,
    /// `S-1-…` of the run-as identity (audit `run_as_sid`).
    pub run_as_sid: String,
    /// The creating connection (audit `result`).
    pub conn_id: String,
    /// The creating peer.
    pub peer: PeerInfo,
    /// Wall-clock limit (12.4).
    pub timeout: Duration,
    /// Audit capture files (15.9).
    pub capture_paths: Option<[String; 2]>,
    /// Payload bytes of the `execute` request (inline stdin).
    pub bytes_in: u64,
}

/// What [`Job::new`] needs.
pub(crate) struct JobSpec {
    pub id: RequestId,
    pub sid: Sid,
    pub pid: u32,
    pub job: JobObject,
    pub key: u64,
    pub output: Arc<JobOutput>,
    pub stdin_mode: StdinMode,
    pub stdin: PipeWriter,
    pub process: OwnedHandle,
    pub codepage: u32,
    pub run_as_sid: String,
    pub conn_id: String,
    pub peer: PeerInfo,
    pub timeout: Duration,
    pub capture_paths: Option<[String; 2]>,
    pub bytes_in: u64,
}

impl Job {
    pub(crate) fn new(s: JobSpec) -> Arc<Job> {
        let (exit, _) = watch::channel(None);
        let mut pids = HashSet::new();
        pids.insert(s.pid);
        Arc::new(Job {
            id: s.id,
            sid: s.sid,
            pid: s.pid,
            job: s.job,
            key: s.key,
            output: s.output,
            stdin_mode: s.stdin_mode,
            stdin: Mutex::new(Some(s.stdin)),
            stdin_busy: AtomicBool::new(false),
            stdin_closed: AtomicBool::new(false),
            exit,
            process: Mutex::new(Some(s.process)),
            started_at: wrap_proto::time::now_ms(),
            started: Instant::now(),
            reason_override: Mutex::new(None),
            codepage: s.codepage,
            tree_done: Notify::new(),
            pids: Mutex::new(pids),
            run_as_sid: s.run_as_sid,
            conn_id: s.conn_id,
            peer: s.peer,
            timeout: s.timeout,
            capture_paths: s.capture_paths,
            bytes_in: s.bytes_in,
        })
    }

    /// The exit object exists (the job is finished, 10.4 step 8).
    pub fn is_exited(&self) -> bool {
        self.exit.borrow().is_some()
    }

    /// Resolves when the exit object exists.
    pub fn wait_finished(&self) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
        let mut rx = self.exit.subscribe();
        Box::pin(async move {
            let _ = rx.wait_for(Option::is_some).await;
        })
    }

    /// Records the reason the exit will carry; the first reason set wins (12.1, 9.8, 12.4, 8.6).
    pub fn set_reason(&self, r: ExitReason) {
        let mut o = self.reason_override.lock();
        if o.is_none() {
            *o = Some(r);
        }
    }

    /// `JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO` (12.1).
    pub fn tree_exited(&self) {
        self.tree_done.notify_waiters();
    }

    /// `JOB_OBJECT_MSG_NEW_PROCESS` under this job's key (12.1 pid mapping).
    pub fn note_pid(&self, pid: u32) {
        self.pids.lock().insert(pid);
    }

    /// Whether `pid` was seen in this job.
    pub fn has_pid(&self, pid: u32) -> bool {
        self.pids.lock().contains(&pid)
    }

    /// Closes the child's stdin (8.6 step 2, 9.4 `close`).
    pub fn close_stdin(&self) {
        self.stdin_closed.store(true, Ordering::SeqCst);
        if let Some(w) = self.stdin.lock().take() {
            w.close();
        }
    }

    /// stdin has been closed.
    pub fn stdin_closed(&self) -> bool {
        self.stdin_closed.load(Ordering::SeqCst)
    }

    /// Marks a `write_stdin` chunk in progress; `false` when one already is (9.4 `busy`).
    pub fn begin_stdin_write(&self) -> bool {
        !self.stdin_busy.swap(true, Ordering::SeqCst)
    }

    /// Ends a `write_stdin` chunk.
    pub fn end_stdin_write(&self) {
        self.stdin_busy.store(false, Ordering::SeqCst);
    }

    /// Takes the stdin writer for a blocking write (put back with [`Job::put_stdin`]).
    pub fn take_stdin(&self) -> Option<PipeWriter> {
        self.stdin.lock().take()
    }

    /// Returns the stdin writer after a write.
    pub fn put_stdin(&self, w: PipeWriter) {
        if self.stdin_closed() {
            w.close();
        } else {
            *self.stdin.lock() = Some(w);
        }
    }

    /// The root process handle while it is open.
    pub fn with_process<T>(&self, f: impl FnOnce(&OwnedHandle) -> T) -> Option<T> {
        self.process.lock().as_ref().map(f)
    }
}

fn read_pipe(r: PipeReader, out: Arc<JobOutput>, ch: Channel) {
    let mut buf = vec![0u8; READ_BUF];
    loop {
        match r.read_blocking(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => out.push(ch, &buf[..n]),
        }
    }
    out.close(ch);
}

/// Starts the job's reader threads, flush timer, stdin handling and supervisor (12.1–12.4).
pub(crate) fn start(
    ctx: &Arc<AppContext>,
    sess: &Arc<Session>,
    job: Arc<Job>,
    stdout: PipeReader,
    stderr: PipeReader,
    inline: Option<Bytes>,
) {
    let (out_tx, out_rx) = oneshot::channel::<()>();
    let (err_tx, err_rx) = oneshot::channel::<()>();
    let o = Arc::clone(&job.output);
    tokio::task::spawn_blocking(move || {
        read_pipe(stdout, o, Channel::Stdout);
        let _ = out_tx.send(());
    });
    let o = Arc::clone(&job.output);
    tokio::task::spawn_blocking(move || {
        read_pipe(stderr, o, Channel::Stderr);
        let _ = err_tx.send(());
    });

    let o = Arc::clone(&job.output);
    let flush_ms = o.cfg().flush_ms.max(1);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(flush_ms));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            if o.is_closed(Channel::Stdout) && o.is_closed(Channel::Stderr) {
                break;
            }
            o.tick();
        }
    });

    match job.stdin_mode {
        StdinMode::None => job.close_stdin(),
        StdinMode::Inline => {
            let j = Arc::clone(&job);
            let data = inline.unwrap_or_default();
            tokio::task::spawn_blocking(move || {
                if let Some(w) = j.take_stdin() {
                    if let Err(e) = w.write_all_blocking(&data) {
                        tracing::debug!(job_id = %j.id, error = %e, "inline stdin write ended early");
                    }
                    w.close();
                }
                j.close_stdin();
            });
        }
        StdinMode::Stream => {}
    }

    let ctx = Arc::clone(ctx);
    let sess = Arc::clone(sess);
    tokio::spawn(async move { supervise(ctx, sess, job, out_rx, err_rx).await });
}

/// Waits for the process to exit on a blocking-pool thread (`process::wait` registers a
/// thread-pool wait whose future is not `Send`, so it is driven where it is created).
fn wait_exit(h: &OwnedHandle) -> tokio::task::JoinHandle<()> {
    let dup = h.try_clone();
    tokio::task::spawn_blocking(move || match dup {
        Ok(h) => tokio::runtime::Handle::current().block_on(process::wait(&h)),
        Err(e) => tracing::warn!(error = %e, "process handle duplication failed"),
    })
}

/// Waits for the tree to exit and both pipes to reach EOF (12.1), enforcing the wall-clock
/// timeout (12.4), then writes the terminal result (10.4 steps 6–8).
async fn supervise(
    ctx: Arc<AppContext>,
    sess: Arc<Session>,
    job: Arc<Job>,
    out_rx: oneshot::Receiver<()>,
    err_rx: oneshot::Receiver<()>,
) {
    let deadline = tokio::time::sleep(job.timeout);
    tokio::pin!(deadline);
    let mut timed_out = false;
    let fire = |job: &Job| {
        job.set_reason(ExitReason::TimedOut);
        if let Err(e) = job.job.terminate(TERMINATE_EXIT_CODE) {
            tracing::warn!(job_id = %job.id, error = %e, "timeout TerminateJobObject failed");
        }
    };

    let root = job.with_process(|h| h.try_clone().ok()).flatten();
    if let Some(h) = &root {
        let mut waited = wait_exit(h);
        tokio::select! {
            _ = &mut waited => {}
            () = &mut deadline => {
                timed_out = true;
                fire(&job);
                let _ = waited.await;
            }
        }
    }
    let code = root
        .as_ref()
        .and_then(|h| {
            use crate::win::handle::HandleExt;
            process::exit_code(h.as_win32()).ok().flatten()
        })
        .unwrap_or(TERMINATE_EXIT_CODE);
    drop(root);
    // 12.1: close the process handle as soon as the exit code has been read.
    job.process.lock().take();

    let readers = async {
        let _ = out_rx.await;
        let _ = err_rx.await;
    };
    tokio::pin!(readers);
    if timed_out {
        readers.await;
    } else {
        tokio::select! {
            () = &mut readers => {}
            () = &mut deadline => {
                fire(&job);
                readers.await;
            }
        }
    }

    let reason = job
        .reason_override
        .lock()
        .unwrap_or(if code == ERROR_NOT_ENOUGH_QUOTA {
            ExitReason::LimitCpuTime
        } else {
            ExitReason::Exited
        });
    let summary = job.output.summary();
    let exit = ExitInfo {
        exit_code: code,
        reason,
        duration_ms: u64::try_from(job.started.elapsed().as_millis()).unwrap_or(u64::MAX),
        stdout_bytes: summary.stdout_bytes,
        stderr_bytes: summary.stderr_bytes,
        stdout_sha256: summary.stdout_sha256.clone(),
        stderr_sha256: summary.stderr_sha256.clone(),
        truncated: summary.truncated,
        last_stdout_seq: summary.last_stdout_seq,
        last_stderr_seq: summary.last_stderr_seq,
    };
    finalize(&ctx, &sess, &job, exit).await;
}

/// 10.4 steps 6–8: `completed` with the exit object, the audit `result`, then the `exit` event
/// (by setting [`Job::exit`], which every attached stream is waiting on).
async fn finalize(ctx: &Arc<AppContext>, sess: &Arc<Session>, job: &Arc<Job>, exit: ExitInfo) {
    let body = ExecuteRes {
        job_id: job.id,
        pid: job.pid,
        state: JobState::Completed,
        exit: Some(exit.clone()),
        output_evicted: false,
    };
    let stored = StoredResult {
        ok: true,
        body: serde_json::to_value(&body).unwrap_or_else(|_| json!({})),
        err: None,
    };
    let ledger = Arc::clone(&ctx.ledger);
    let uri = sess.uri.clone();
    let id = job.id;
    let now = wrap_proto::time::now_ms();
    if let Err(e) = blocking(move || {
        ledger
            .complete(&uri, id, stored, now)
            .map_err(wrap_proto::envelope::ErrorObject::from)
    })
    .await
    {
        tracing::error!(job_id = %job.id, error = %e.message, "ledger completion failed");
    }
    let info = ResultInfo {
        ok: true,
        code: None,
        exit: Some(ExitSummary {
            exit_code: exit.exit_code,
            reason: exit.reason,
        }),
        output: Some(OutputDigest {
            stdout_sha256: exit.stdout_sha256.clone(),
            stderr_sha256: exit.stderr_sha256.clone(),
            stdout_bytes: exit.stdout_bytes,
            stderr_bytes: exit.stderr_bytes,
            truncated: exit.truncated,
            capture_paths: job.capture_paths.clone(),
        }),
        pid: Some(job.pid),
        job_id: Some(job.id),
        bytes_in: job.bytes_in,
        bytes_out: exit.stdout_bytes.saturating_add(exit.stderr_bytes),
        duration_ms: exit.duration_ms,
        run_as_sid: Some(job.run_as_sid.clone()),
    };
    if let Err(e) = audit_result(
        ctx,
        sess,
        &job.conn_id,
        Some(job.peer.clone()),
        job.id,
        "execute",
        info,
    )
    .await
    {
        tracing::error!(job_id = %job.id, error = %e.message, "audit result failed");
    }
    tracing::info!(job_id = %job.id, exit_code = exit.exit_code, reason = ?exit.reason, "job finished");
    job.exit.send_replace(Some(exit));
    sess.jobs.lock().remove(&job.id);
    ctx.sessions.unroute(job.key);
    let retention = Arc::clone(&ctx.retention);
    let sid = sess.sid;
    let cap = sess.rule.rule.limits.retention_bytes;
    let _ = tokio::task::spawn_blocking(move || retention.enforce_session_cap(sid, cap)).await;
}

/// The `output` event of a chunk (9.2).
fn output_event(job_id: RequestId, sid: Option<Sid>, c: &OutputChunk) -> Envelope {
    Envelope::evt(
        "execute",
        Some(job_id),
        sid,
        Evt::Output,
        json!({ "channel": c.channel, "seq": c.seq, "codepage": c.codepage }),
    )
}

/// The `exit` event (9.2).
fn exit_event(job_id: RequestId, sid: Option<Sid>, exit: &ExitInfo) -> Envelope {
    Envelope::evt(
        "execute",
        Some(job_id),
        sid,
        Evt::Exit,
        serde_json::to_value(exit).unwrap_or_else(|_| json!({})),
    )
}

/// One stream of a job's events on a connection ([`Connection::begin_attachment`]).
struct Attachment {
    generation: u64,
    token: CancellationToken,
}

impl Attachment {
    fn begin(conn: &Connection, job_id: RequestId) -> Attachment {
        let (generation, token) = conn.begin_attachment(job_id);
        Attachment { generation, token }
    }

    /// Queues a frame unless the attachment is cancelled first: a stream that a `stream_output`,
    /// a detach or a newer attachment superseded sends nothing more, even mid-send.
    async fn send(&self, conn: &Connection, env: Envelope, payload: Bytes) -> bool {
        tokio::select! {
            biased;
            () = self.token.cancelled() => false,
            r = conn.send(env, payload) => r.is_ok(),
        }
    }
}

/// Sends a chunk if it is past the connection's cursor, advancing the cursor. `false` ends the
/// stream: the connection is gone, or the attachment was superseded, whose client-set cursor
/// then stands (11.3).
async fn deliver(
    conn: &Arc<Connection>,
    att: &Attachment,
    job_id: RequestId,
    c: &OutputChunk,
) -> bool {
    if c.seq <= conn.cursor(job_id, c.channel) {
        return true;
    }
    let env = output_event(job_id, conn.sid(), c);
    if !att.send(conn, env, c.bytes.clone()).await {
        return false;
    }
    conn.advance_cursor(job_id, c.channel, c.seq, att.generation)
}

/// Streams a job that is still in memory on `conn` from its cursors: retained events, live
/// events, then `exit` (11.3, 9.2).
pub fn attach_live(
    _ctx: &Arc<AppContext>,
    _sess: &Arc<Session>,
    conn: &Arc<Connection>,
    job: Arc<Job>,
) {
    let att = Attachment::begin(conn, job.id);
    let conn = Arc::clone(conn);
    tokio::spawn(async move {
        stream_live(&conn, &job, &att).await;
        conn.end_attachment(job.id, att.generation);
    });
}

async fn resubscribe(
    conn: &Arc<Connection>,
    att: &Attachment,
    job: &Arc<Job>,
    ch: Channel,
) -> Option<broadcast::Receiver<OutputChunk>> {
    let (replay, rx) = job.output.subscribe(ch, conn.cursor(job.id, ch));
    for c in &replay.chunks {
        if !deliver(conn, att, job.id, c).await {
            return None;
        }
    }
    Some(rx)
}

async fn stream_live(conn: &Arc<Connection>, job: &Arc<Job>, att: &Attachment) {
    let Some(mut out) = resubscribe(conn, att, job, Channel::Stdout).await else {
        return;
    };
    let Some(mut err) = resubscribe(conn, att, job, Channel::Stderr).await else {
        return;
    };
    let (mut out_done, mut err_done) = (false, false);
    while !(out_done && err_done) {
        let (ch, r) = tokio::select! {
            () = att.token.cancelled() => return,
            r = out.recv(), if !out_done => (Channel::Stdout, r),
            r = err.recv(), if !err_done => (Channel::Stderr, r),
        };
        match r {
            Ok(c) => {
                if !deliver(conn, att, job.id, &c).await {
                    return;
                }
            }
            Err(broadcast::error::RecvError::Lagged(_)) => {
                // 11.4: a slow client gets a gap, never a stalled job: resume from the ring.
                let Some(rx) = resubscribe(conn, att, job, ch).await else {
                    return;
                };
                match ch {
                    Channel::Stdout => out = rx,
                    Channel::Stderr => err = rx,
                }
            }
            Err(broadcast::error::RecvError::Closed) => match ch {
                Channel::Stdout => out_done = true,
                Channel::Stderr => err_done = true,
            },
        }
    }
    let mut rx = job.exit.subscribe();
    let exit = tokio::select! {
        () = att.token.cancelled() => return,
        r = rx.wait_for(Option::is_some) => match r {
            Ok(v) => v.clone(),
            Err(_) => return,
        },
    };
    if let Some(exit) = exit {
        att.send(conn, exit_event(job.id, conn.sid(), &exit), Bytes::new())
            .await;
    }
}

/// Replays a completed job from the retention store from the connection's cursors, then
/// re-emits `exit` (9.2 retry, 9.3, 11.7).
pub fn attach_completed(
    ctx: &Arc<AppContext>,
    _sess: &Arc<Session>,
    conn: &Arc<Connection>,
    job_sid: Sid,
    job_id: RequestId,
    exit: ExitInfo,
) {
    let att = Attachment::begin(conn, job_id);
    let conn = Arc::clone(conn);
    let retention = Arc::clone(&ctx.retention);
    tokio::spawn(async move {
        for ch in [Channel::Stdout, Channel::Stderr] {
            let cursor = conn.cursor(job_id, ch);
            let r = Arc::clone(&retention);
            let replay =
                tokio::task::spawn_blocking(move || r.replay(job_sid, job_id, ch, cursor)).await;
            if let Ok(Ok(replay)) = replay {
                for c in &replay.chunks {
                    if !deliver(&conn, &att, job_id, c).await {
                        conn.end_attachment(job_id, att.generation);
                        return;
                    }
                }
            }
        }
        att.send(&conn, exit_event(job_id, conn.sid(), &exit), Bytes::new())
            .await;
        conn.end_attachment(job_id, att.generation);
    });
}

/// The exit object stored in a completed `execute` entry (10.2).
pub fn stored_exit(entry: &Entry) -> Option<ExitInfo> {
    let body = &entry.result.as_ref()?.body;
    serde_json::from_value(body.get("exit")?.clone()).ok()
}

/// `available_*` of a completed job from the retention store; when its capture is gone,
/// `first_seq` 0 and the ledger's `last_seq` (9.3, 11.4).
pub fn retained_available(
    ctx: &Arc<AppContext>,
    sid: Sid,
    job_id: RequestId,
    exit: &ExitInfo,
) -> (Available, Available) {
    let one = |ch: Channel, last: u64| match ctx.retention.replay(sid, job_id, ch, u64::MAX) {
        Ok(r) => Available {
            first_seq: r.available.first_seq,
            last_seq: r.available.last_seq.max(last),
        },
        Err(_) => Available {
            first_seq: 0,
            last_seq: last,
        },
    };
    (
        one(Channel::Stdout, exit.last_stdout_seq),
        one(Channel::Stderr, exit.last_stderr_seq),
    )
}

/// Whether a completed job's capture has been evicted (9.2 `output_evicted`).
pub fn output_evicted(ctx: &Arc<AppContext>, sid: Sid, job_id: RequestId) -> bool {
    matches!(
        ctx.retention.replay(sid, job_id, Channel::Stdout, u64::MAX),
        Err(OutputError::NotRetained { .. })
    )
}

/// 16.10 step 4: before the kill grace, a running job's entry becomes `completed` with reason
/// `service_stop` (exit code `0xC000013A`, hashes and counts so far). The job's own finalization
/// overwrites it with the final figures if it still finishes.
pub(crate) async fn premark_service_stop(
    ctx: &Arc<AppContext>,
    sess: &Arc<Session>,
    job: &Arc<Job>,
) {
    if job.is_exited() {
        return;
    }
    let s = job.output.summary();
    let exit = ExitInfo {
        exit_code: TERMINATE_EXIT_CODE,
        reason: ExitReason::ServiceStop,
        duration_ms: u64::try_from(job.started.elapsed().as_millis()).unwrap_or(u64::MAX),
        stdout_bytes: s.stdout_bytes,
        stderr_bytes: s.stderr_bytes,
        stdout_sha256: s.stdout_sha256,
        stderr_sha256: s.stderr_sha256,
        truncated: s.truncated,
        last_stdout_seq: s.last_stdout_seq,
        last_stderr_seq: s.last_stderr_seq,
    };
    let body = ExecuteRes {
        job_id: job.id,
        pid: job.pid,
        state: JobState::Completed,
        exit: Some(exit),
        output_evicted: false,
    };
    let stored = StoredResult {
        ok: true,
        body: serde_json::to_value(&body).unwrap_or_else(|_| json!({})),
        err: None,
    };
    let ledger = Arc::clone(&ctx.ledger);
    let uri = sess.uri.clone();
    let id = job.id;
    let now = wrap_proto::time::now_ms();
    if let Err(e) = blocking(move || {
        ledger
            .complete(&uri, id, stored, now)
            .map_err(wrap_proto::envelope::ErrorObject::from)
    })
    .await
    {
        tracing::error!(job_id = %id, error = %e.message, "service_stop pre-mark failed");
    }
}
