//! The ten verbs (PROTOCOL.md section 9) and the write-ahead discipline shared by the ledgered
//! ones (10.4, 10.5). One file per verb; [`dispatch`] routes a request after the connection has
//! checked framing, `sid` and `max_inflight`.

pub mod execute;
pub mod goodbye;
pub mod heartbeat;
pub mod job;
pub mod kill_process;
pub mod list_processes;
pub mod read_file;
pub mod stream_output;
pub mod write_file;
pub mod write_stdin;

use std::sync::Arc;

use bytes::Bytes;
use serde_json::Value;
use wrap_proto::envelope::{Envelope, ErrorCode, ErrorObject};
use wrap_proto::ids::RequestId;

use crate::app::AppContext;
use crate::audit::{
    ExitSummary, OutputDigest, Record, Request, RequestArgs, ResultRec, ResultStatus,
};
use crate::identity::PeerInfo;
use crate::ledger::{Admission, Entry, State, StoredResult};
use crate::policy::VERBS;
use crate::session::{Connection, LiveGuard, Session};

/// What a verb handler produced: a body for the `res` the dispatcher sends, or nothing because
/// the handler already sent its `res` (verbs whose events must follow the response).
pub type Reply = Result<Option<Value>, ErrorObject>;

/// Routes one request (section 9). Sends the `res` unless the handler already did.
pub async fn dispatch(
    ctx: &Arc<AppContext>,
    sess: &Arc<Session>,
    conn: &Arc<Connection>,
    env: Envelope,
    payload: Bytes,
) {
    let op = env.op.clone();
    let result: Reply = if !VERBS.contains(&op.as_str()) || op == "hello" {
        Err(ErrorObject::new(
            ErrorCode::BadRequest,
            format!("unknown op {}", truncate(&op, 64)),
        ))
    } else if !sess.rule.rule.allowed_verbs.contains(&op) {
        Err(ErrorObject::new(
            ErrorCode::PolicyDenied,
            format!("verb {op} is not allowed for this principal"),
        ))
    } else if !payload.is_empty()
        && !matches!(op.as_str(), "execute" | "write_stdin" | "write_file")
    {
        Err(ErrorObject::new(
            ErrorCode::BadRequest,
            format!("{op} takes no payload"),
        ))
    } else {
        match op.as_str() {
            "heartbeat" => heartbeat::handle(ctx, sess, conn, &env).await,
            "goodbye" => goodbye::handle(ctx, sess, conn, &env).await,
            "execute" => execute::handle(ctx, sess, conn, &env, payload).await,
            "stream_output" => stream_output::handle(ctx, sess, conn, &env).await,
            "write_stdin" => write_stdin::handle(ctx, sess, conn, &env, payload).await,
            "read_file" => read_file::handle(ctx, sess, conn, &env).await,
            "write_file" => write_file::handle(ctx, sess, conn, &env, payload).await,
            "list_processes" => list_processes::handle(ctx, sess, conn, &env).await,
            "kill_process" => kill_process::handle(ctx, sess, conn, &env).await,
            _ => Err(ErrorObject::new(ErrorCode::BadRequest, "unknown op")),
        }
    };
    match result {
        Ok(Some(body)) => conn.respond(&env, Ok(body)).await,
        Ok(None) => {}
        Err(e) => conn.respond(&env, Err(e)).await,
    }
}

fn truncate(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// `internal` with a message.
pub(crate) fn internal(msg: impl Into<String>) -> ErrorObject {
    ErrorObject::new(ErrorCode::Internal, msg)
}

/// `bad_request` with a message.
pub(crate) fn bad_request(msg: impl Into<String>) -> ErrorObject {
    ErrorObject::new(ErrorCode::BadRequest, msg)
}

/// `unknown_outcome` (10.8).
pub(crate) fn unknown_outcome() -> ErrorObject {
    ErrorObject::new(
        ErrorCode::UnknownOutcome,
        "the host recorded this request but cannot prove whether it took effect; verify externally",
    )
}

/// Runs blocking work (ledger, audit, Win32 without impersonation) off the async threads.
pub(crate) async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, ErrorObject> + Send + 'static,
) -> Result<T, ErrorObject> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| internal(format!("blocking task failed: {e}")))?
}

/// The request id of a request envelope (the frame layer guarantees it is present).
pub(crate) fn req_id(env: &Envelope) -> RequestId {
    env.id.unwrap_or(RequestId::ZERO)
}

/// 10.5: the ledger lookup that comes first. `Some(entry)` for a retry with the same digest;
/// `id_conflict` for a different digest; `None` when no entry exists.
pub(crate) async fn lookup(
    ctx: &Arc<AppContext>,
    sess: &Arc<Session>,
    id: RequestId,
    digest: &str,
) -> Result<Option<Entry>, ErrorObject> {
    let ledger = Arc::clone(&ctx.ledger);
    let uri = sess.uri.clone();
    let entry = blocking(move || ledger.get(&uri, id).map_err(ErrorObject::from)).await?;
    match entry {
        Some(e) if e.arg_digest != digest => Err(ErrorObject::new(
            ErrorCode::IdConflict,
            "this request id was used with different arguments",
        )),
        other => Ok(other),
    }
}

/// The outcome of [`admit`].
#[allow(clippy::large_enum_variant)]
pub(crate) enum Admitted {
    /// `received` is durable (10.4 step 2); the guard marks the request as live.
    Fresh(LiveGuard),
    /// An entry appeared meanwhile (same digest): answer it as a retry.
    Existing(Entry),
}

/// 10.4 step 2 (with the 7.3 window when no entry exists).
pub(crate) async fn admit(
    ctx: &Arc<AppContext>,
    sess: &Arc<Session>,
    conn: &Arc<Connection>,
    id: RequestId,
    op: &str,
    digest: &str,
) -> Result<Admitted, ErrorObject> {
    let ledger = Arc::clone(&ctx.ledger);
    let uri = sess.uri.clone();
    let op_s = op.to_owned();
    let digest_s = digest.to_owned();
    let sid = sess.sid;
    let conn_id = conn.conn_id.clone();
    let cfg = ctx.ledger_cfg;
    // The live guard is registered before the entry so a retry never sees `received` without
    // a live processor in between.
    let guard = ctx.sessions.begin_live(&sess.uri, id);
    let admission = blocking(move || {
        ledger
            .admit(
                &uri,
                id,
                &op_s,
                &digest_s,
                sid,
                &conn_id,
                wrap_proto::time::now_ms(),
                &cfg,
            )
            .map_err(ErrorObject::from)
    })
    .await?;
    match admission {
        Admission::Fresh => Ok(Admitted::Fresh(guard)),
        Admission::Retry(e) => {
            drop(guard);
            Ok(Admitted::Existing(e))
        }
        Admission::Conflict => Err(ErrorObject::new(
            ErrorCode::IdConflict,
            "this request id was used with different arguments",
        )),
        Admission::TooOld => Err(ErrorObject::new(
            ErrorCode::IdTooOld,
            "request id too old: verify externally",
        )),
        Admission::InFuture => Err(ErrorObject::new(
            ErrorCode::IdInFuture,
            "request id time is ahead of the host clock beyond the skew allowance",
        )),
    }
}

/// The stored terminal result of an entry (10.5 `completed`/`failed`).
pub(crate) fn stored_result(entry: &Entry) -> Option<Result<Value, ErrorObject>> {
    let r = entry.result.as_ref()?;
    Some(if r.ok {
        Ok(r.body.clone())
    } else {
        Err(r
            .err
            .clone()
            .unwrap_or_else(|| internal("stored error missing")))
    })
}

/// 10.5 for a non-`execute` ledgered verb: the stored `res`, `unknown_outcome`, or — for a
/// `received` entry still being processed — the original's answer once it is done.
pub(crate) async fn answer_retry(
    ctx: &Arc<AppContext>,
    sess: &Arc<Session>,
    mut entry: Entry,
) -> Result<Value, ErrorObject> {
    for _ in 0..2 {
        match entry.state {
            State::Completed | State::Failed => {
                return stored_result(&entry).unwrap_or_else(|| Err(unknown_outcome()));
            }
            State::Received => {
                let Some(mut rx) = ctx.sessions.live_of(&sess.uri, entry.id) else {
                    return Err(unknown_outcome());
                };
                let _ = rx.wait_for(|done| *done).await;
                let ledger = Arc::clone(&ctx.ledger);
                let uri = sess.uri.clone();
                let id = entry.id;
                match blocking(move || ledger.get(&uri, id).map_err(ErrorObject::from)).await? {
                    Some(e) => entry = e,
                    None => return Err(unknown_outcome()),
                }
            }
            State::Running | State::Unknown => return Err(unknown_outcome()),
        }
    }
    Err(unknown_outcome())
}

/// Audit `request` (10.4 step 3), fsync'd before the side effect.
pub(crate) async fn audit_request(
    ctx: &Arc<AppContext>,
    sess: &Arc<Session>,
    conn: &Arc<Connection>,
    env: &Envelope,
    args: RequestArgs,
) -> Result<(), ErrorObject> {
    let rec = Record::Request(Request {
        sid: sess.sid,
        conn_id: conn.conn_id.clone(),
        req_id: req_id(env),
        op: env.op.clone(),
        principal: sess.principal(),
        peer: conn.peer.clone(),
        label: Some(sess.label.clone()),
        args,
        policy_digest: sess.rule.policy_digest.clone(),
    });
    let audit = Arc::clone(&ctx.audit);
    blocking(move || audit.append(rec).map(|_| ()).map_err(ErrorObject::from)).await
}

/// The variable part of an audit `result` record (15.5).
#[derive(Debug, Default)]
pub(crate) struct ResultInfo {
    pub ok: bool,
    pub code: Option<ErrorCode>,
    pub exit: Option<ExitSummary>,
    pub output: Option<OutputDigest>,
    pub pid: Option<u32>,
    pub job_id: Option<RequestId>,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub duration_ms: u64,
    pub run_as_sid: Option<String>,
}

/// Audit `result` (10.4 step 7), fsync'd before the terminal frame.
pub(crate) async fn audit_result(
    ctx: &Arc<AppContext>,
    sess: &Arc<Session>,
    conn_id: &str,
    peer: Option<PeerInfo>,
    id: RequestId,
    op: &str,
    info: ResultInfo,
) -> Result<(), ErrorObject> {
    let rec = Record::Result(ResultRec {
        sid: sess.sid,
        conn_id: conn_id.to_owned(),
        req_id: id,
        op: op.to_owned(),
        principal: sess.principal(),
        peer,
        result: ResultStatus {
            ok: info.ok,
            code: info.code,
        },
        exit: info.exit,
        output: info.output,
        pid: info.pid,
        job_id: info.job_id,
        bytes_in: info.bytes_in,
        bytes_out: info.bytes_out,
        duration_ms: info.duration_ms,
        run_as_sid: info.run_as_sid,
    });
    let audit = Arc::clone(&ctx.audit);
    blocking(move || audit.append(rec).map(|_| ()).map_err(ErrorObject::from)).await
}

/// 10.4 steps 6–7 for a non-`execute` ledgered verb: stores the terminal result, writes the
/// audit `result`, and returns what the dispatcher sends (step 8).
pub(crate) async fn finish(
    ctx: &Arc<AppContext>,
    sess: &Arc<Session>,
    conn: &Arc<Connection>,
    env: &Envelope,
    outcome: Result<Value, ErrorObject>,
    bytes_in: u64,
    started: tokio::time::Instant,
) -> Reply {
    let id = req_id(env);
    let ledger = Arc::clone(&ctx.ledger);
    let uri = sess.uri.clone();
    let now = wrap_proto::time::now_ms();
    let stored = match &outcome {
        Ok(body) => {
            let r = StoredResult {
                ok: true,
                body: body.clone(),
                err: None,
            };
            blocking(move || ledger.complete(&uri, id, r, now).map_err(ErrorObject::from)).await
        }
        Err(err) => {
            let e = err.clone();
            blocking(move || ledger.fail(&uri, id, e, now).map_err(ErrorObject::from)).await
        }
    };
    stored?;
    let info = ResultInfo {
        ok: outcome.is_ok(),
        code: outcome.as_ref().err().map(|e| e.code),
        bytes_in,
        duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        ..ResultInfo::default()
    };
    audit_result(
        ctx,
        sess,
        &conn.conn_id,
        Some(conn.peer.clone()),
        id,
        &env.op,
        info,
    )
    .await?;
    outcome.map(Some)
}
