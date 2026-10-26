//! `kill_process` (PROTOCOL.md 9.8): cancel a job, or terminate a pid behind a start-time guard
//! on the same handle that performs the kill (3.3).

use std::collections::HashMap;
use std::sync::Arc;

use serde_json::json;
use tokio::time::Instant;
use wrap_proto::canonical::arg_digest;
use wrap_proto::envelope::{Envelope, ErrorCode, ErrorObject};
use wrap_proto::messages::{ExitReason, KillProcessReq, KillProcessRes};

use super::job::Job;
use super::{
    admit, answer_retry, audit_request, blocking, finish, lookup, req_id, Admitted, Reply,
};
use crate::app::AppContext;
use crate::audit::{event_ids, EventLogEvent, Level, RequestArgs};
use crate::session::{Connection, Session};
use crate::win::handle::{HandleExt, OwnedHandle};
use crate::win::job::TERMINATE_EXIT_CODE;
use crate::win::process;

/// `ERROR_INVALID_PARAMETER`: `OpenProcess` of a pid that does not exist.
const ERROR_INVALID_PARAMETER: i32 = 87;
/// The System process.
const SYSTEM_PID: u32 = 4;

fn bad(msg: &str) -> ErrorObject {
    ErrorObject::new(ErrorCode::BadRequest, msg)
}

fn res(killed: Vec<u32>, already_exited: bool, not_found: bool) -> serde_json::Value {
    serde_json::to_value(KillProcessRes {
        killed,
        already_exited,
        not_found,
    })
    .unwrap_or_else(|_| json!({}))
}

/// What the admission step decided to terminate.
enum Target {
    /// A job of this session (9.8 `job_id`, or the root pid of one).
    Job(Arc<Job>),
    /// A pid inside the session job, with its descendants (`tree`).
    InSession(OwnedHandle, u32, bool),
    /// A pid outside the session job (policy- and guard-gated).
    Outside(OwnedHandle, u32),
    /// Answered without a side effect.
    Answer(serde_json::Value),
}

/// `kill_process`.
pub async fn handle(
    ctx: &Arc<AppContext>,
    sess: &Arc<Session>,
    conn: &Arc<Connection>,
    env: &Envelope,
) -> Reply {
    let t0 = Instant::now();
    let req: KillProcessReq = env.body_as()?;
    let id = req_id(env);
    let digest = arg_digest("kill_process", &env.body, &[]);
    if let Some(entry) = lookup(ctx, sess, id, &digest).await? {
        return answer_retry(ctx, sess, entry).await.map(Some);
    }

    // Admission: target, guard, policy (never ledgered).
    let target = match (req.pid, req.job_id) {
        (Some(_), Some(_)) | (None, None) => {
            return Err(bad("exactly one of pid and job_id must be given"));
        }
        (None, Some(job_id)) => match sess.jobs.lock().get(&job_id).cloned() {
            Some(j) if j.is_exited() => Target::Answer(res(vec![], true, false)),
            Some(j) => Target::Job(j),
            None => Target::Answer(res(vec![], false, true)),
        },
        (Some(pid), None) => admit_pid(ctx, sess, pid, req.start_ft, req.tree).await?,
    };
    if let Target::Answer(body) = &target {
        // A pure report still goes through the ledger so that a retry returns the same result.
        let body = body.clone();
        return ledgered(ctx, sess, conn, env, &req, &digest, t0, move || Ok(body)).await;
    }
    let ctx2 = Arc::clone(ctx);
    let sess2 = Arc::clone(sess);
    ledgered(ctx, sess, conn, env, &req, &digest, t0, move || {
        let body = execute(&ctx2, &sess2, target)?;
        Ok(body)
    })
    .await
}

#[allow(clippy::too_many_arguments)]
async fn ledgered(
    ctx: &Arc<AppContext>,
    sess: &Arc<Session>,
    conn: &Arc<Connection>,
    env: &Envelope,
    req: &KillProcessReq,
    digest: &str,
    t0: Instant,
    effect: impl FnOnce() -> Result<serde_json::Value, ErrorObject> + Send + 'static,
) -> Reply {
    let id = req_id(env);
    let _live = match admit(ctx, sess, conn, id, "kill_process", digest).await? {
        Admitted::Fresh(g) => g,
        Admitted::Existing(entry) => return answer_retry(ctx, sess, entry).await.map(Some),
    };
    let args = RequestArgs::KillProcess {
        pid: req.pid,
        job_id: req.job_id,
        start_ft: req.start_ft,
        tree: req.tree,
    };
    if let Err(e) = audit_request(ctx, sess, conn, env, args).await {
        return finish(ctx, sess, conn, env, Err(e), 0, t0).await;
    }
    let outcome = blocking(effect).await;
    if let Ok(body) = &outcome {
        ctx.eventlog.emit(&EventLogEvent {
            id: event_ids::KILL_PROCESS,
            level: Level::Information,
            strings: vec![
                sess.sid.to_string(),
                sess.uri.to_string(),
                id.to_string(),
                body.to_string(),
            ],
        });
    }
    finish(ctx, sess, conn, env, outcome, 0, t0).await
}

/// 9.8 admission for a pid: one handle for guard check and kill.
async fn admit_pid(
    ctx: &Arc<AppContext>,
    sess: &Arc<Session>,
    pid: u32,
    start_ft: Option<u64>,
    tree: bool,
) -> Result<Target, ErrorObject> {
    if pid == 0 || pid == SYSTEM_PID || pid == std::process::id() {
        return Err(bad("this pid cannot be targeted"));
    }
    let sess2 = Arc::clone(sess);
    let allow_outside = sess.rule.rule.kill_outside_session;
    let _ = ctx;
    blocking(move || {
        let h = match process::open_limited(pid, true) {
            Ok(h) => h,
            Err(e) if e.raw_os_error() == Some(ERROR_INVALID_PARAMETER) => {
                return Ok(Target::Answer(res(vec![], false, true)));
            }
            Err(e) => {
                return Err(ErrorObject::new(
                    ErrorCode::PathDenied,
                    format!("the process cannot be opened: {e}"),
                ));
            }
        };
        let raw = h.as_win32();
        let in_session = sess2.job.contains(raw).unwrap_or(false);
        if !in_session {
            if !allow_outside {
                return Err(ErrorObject::new(
                    ErrorCode::PolicyDenied,
                    "the pid is outside the session and kill_outside_session is not allowed",
                ));
            }
            if start_ft.is_none() {
                return Err(bad("start_ft is required for a pid outside the session"));
            }
        }
        if let Some(ft) = start_ft {
            let actual = process::creation_time(raw).map_err(|e| {
                ErrorObject::new(ErrorCode::Internal, format!("process times: {e}"))
            })?;
            if actual != ft {
                return Err(ErrorObject::new(
                    ErrorCode::StaleTarget,
                    "the process with this pid has a different start time",
                ));
            }
        }
        if process::exit_code(raw).ok().flatten().is_some() {
            return Ok(Target::Answer(res(vec![], true, false)));
        }
        if !in_session {
            return Ok(Target::Outside(h, pid));
        }
        if let Some(j) = sess2.running_jobs().into_iter().find(|j| j.pid == pid) {
            return Ok(Target::Job(j));
        }
        Ok(Target::InSession(h, pid, tree))
    })
    .await
}

/// 9.8 step 4: the termination itself (runs on a blocking thread as the service).
fn execute(
    _ctx: &Arc<AppContext>,
    sess: &Arc<Session>,
    target: Target,
) -> Result<serde_json::Value, ErrorObject> {
    match target {
        Target::Answer(body) => Ok(body),
        Target::Job(j) => {
            let killed = j.job.pids().unwrap_or_default();
            j.set_reason(ExitReason::Killed);
            j.job.terminate(TERMINATE_EXIT_CODE).map_err(|e| {
                ErrorObject::new(ErrorCode::Internal, format!("TerminateJobObject: {e}"))
            })?;
            Ok(res(killed, false, false))
        }
        Target::Outside(h, pid) => {
            process::terminate(h.as_win32(), TERMINATE_EXIT_CODE).map_err(|e| {
                ErrorObject::new(ErrorCode::Internal, format!("TerminateProcess: {e}"))
            })?;
            Ok(res(vec![pid], false, false))
        }
        Target::InSession(h, pid, tree) => {
            let mut killed = Vec::new();
            if tree {
                for (dh, dpid) in descendants(sess, pid, &h) {
                    if process::terminate(dh.as_win32(), TERMINATE_EXIT_CODE).is_ok() {
                        killed.push(dpid);
                    }
                }
            }
            process::terminate(h.as_win32(), TERMINATE_EXIT_CODE).map_err(|e| {
                ErrorObject::new(ErrorCode::Internal, format!("TerminateProcess: {e}"))
            })?;
            killed.push(pid);
            Ok(res(killed, false, false))
        }
    }
}

/// Descendants of `root` among the session job's members, children first; a candidate counts
/// only if it was created after its parent (pid-reuse safety, 9.8).
fn descendants(sess: &Session, root: u32, root_handle: &OwnedHandle) -> Vec<(OwnedHandle, u32)> {
    let members = sess.job.pids().unwrap_or_default();
    let snapshot = process::snapshot().unwrap_or_default();
    let ppid_of: HashMap<u32, u32> = snapshot.iter().map(|p| (p.pid, p.ppid)).collect();
    let mut handles: HashMap<u32, (OwnedHandle, u64)> = HashMap::new();
    for pid in members {
        if pid == root {
            continue;
        }
        if let Ok(h) = process::open_limited(pid, true) {
            let ft = process::creation_time(h.as_win32()).unwrap_or(0);
            handles.insert(pid, (h, ft));
        }
    }
    let root_ft = process::creation_time(root_handle.as_win32()).unwrap_or(0);
    // Breadth-first from the root; collected parents-first, returned children-first.
    let mut order: Vec<u32> = Vec::new();
    let mut frontier = vec![(root, root_ft)];
    while let Some((parent, parent_ft)) = frontier.pop() {
        for (pid, (_, ft)) in &handles {
            if ppid_of.get(pid) == Some(&parent) && *ft > parent_ft && !order.contains(pid) {
                order.push(*pid);
                frontier.push((*pid, *ft));
            }
        }
    }
    order.reverse();
    order
        .into_iter()
        .filter_map(|pid| handles.remove(&pid).map(|(h, _)| (h, pid)))
        .collect()
}
