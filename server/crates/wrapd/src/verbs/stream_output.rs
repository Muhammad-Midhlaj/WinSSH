//! `stream_output` (PROTOCOL.md 9.3, 11.3): cursor control for a job's output on this
//! connection.

use std::sync::Arc;

use serde_json::json;
use wrap_proto::envelope::{Envelope, ErrorObject};
use wrap_proto::messages::{Available, Channel, JobState, StreamOutputReq, StreamOutputRes};

use super::job;
use super::{blocking, Reply};
use crate::app::AppContext;
use crate::ledger::State;
use crate::output;
use crate::session::{Connection, Session};

/// `stream_output`.
pub async fn handle(
    ctx: &Arc<AppContext>,
    sess: &Arc<Session>,
    conn: &Arc<Connection>,
    env: &Envelope,
) -> Reply {
    let req: StreamOutputReq = env.body_as()?;
    let job_id = req.job_id;
    let respond = |state, out: Available, err: Available, gap| StreamOutputRes {
        state,
        available_stdout: out,
        available_stderr: err,
        gap,
    };

    let live = sess.jobs.lock().get(&job_id).cloned();
    if let Some(j) = live {
        let out = j.output.available(Channel::Stdout);
        let err = j.output.available(Channel::Stderr);
        let state = if j.is_exited() {
            JobState::Completed
        } else {
            JobState::Running
        };
        if req.detach {
            conn.detach_job(job_id);
            let res = respond(state, out, err, false);
            return Ok(Some(
                serde_json::to_value(&res).unwrap_or_else(|_| json!({})),
            ));
        }
        conn.set_cursor(job_id, Channel::Stdout, req.stdout_seq);
        conn.set_cursor(job_id, Channel::Stderr, req.stderr_seq);
        let gap = output::gap(req.stdout_seq, out) || output::gap(req.stderr_seq, err);
        let res = respond(state, out, err, gap);
        conn.respond(
            env,
            Ok(serde_json::to_value(&res).unwrap_or_else(|_| json!({}))),
        )
        .await;
        job::attach_live(ctx, sess, conn, j);
        return Ok(None);
    }

    // Not running in memory: a completed job of this session is answered from the ledger and
    // the retention store; anything else is `unknown` (not an error, 9.3).
    let ledger = Arc::clone(&ctx.ledger);
    let uri = sess.uri.clone();
    let entry = blocking(move || ledger.get(&uri, job_id).map_err(ErrorObject::from)).await?;
    let completed = entry
        .filter(|e| e.op == "execute" && e.sid == sess.sid && e.state == State::Completed)
        .and_then(|e| job::stored_exit(&e).map(|x| (e, x)));
    let Some((entry, exit)) = completed else {
        let z = Available::default();
        let res = respond(JobState::Unknown, z, z, false);
        return Ok(Some(
            serde_json::to_value(&res).unwrap_or_else(|_| json!({})),
        ));
    };
    let (out, err) = job::retained_available(ctx, entry.sid, job_id, &exit);
    if req.detach {
        conn.detach_job(job_id);
        let res = respond(JobState::Completed, out, err, false);
        return Ok(Some(
            serde_json::to_value(&res).unwrap_or_else(|_| json!({})),
        ));
    }
    conn.set_cursor(job_id, Channel::Stdout, req.stdout_seq);
    conn.set_cursor(job_id, Channel::Stderr, req.stderr_seq);
    let gap = output::gap(req.stdout_seq, out) || output::gap(req.stderr_seq, err);
    let res = respond(JobState::Completed, out, err, gap);
    conn.respond(
        env,
        Ok(serde_json::to_value(&res).unwrap_or_else(|_| json!({}))),
    )
    .await;
    job::attach_completed(ctx, sess, conn, entry.sid, job_id, exit);
    Ok(None)
}
