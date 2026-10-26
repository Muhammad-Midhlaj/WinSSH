//! `write_stdin` (PROTOCOL.md 9.4): ledgered; a retried chunk is never written twice.

use std::sync::Arc;

use bytes::Bytes;
use serde_json::json;
use tokio::time::Instant;
use wrap_proto::canonical::arg_digest;
use wrap_proto::envelope::{Envelope, ErrorCode, ErrorObject};
use wrap_proto::messages::{StdinMode, WriteStdinReq, WriteStdinRes};

use super::{admit, answer_retry, audit_request, finish, lookup, req_id, Admitted, Reply};
use crate::app::AppContext;
use crate::audit::{PayloadSummary, RequestArgs};
use crate::session::{Connection, Session};

/// `write_stdin`.
pub async fn handle(
    ctx: &Arc<AppContext>,
    sess: &Arc<Session>,
    conn: &Arc<Connection>,
    env: &Envelope,
    payload: Bytes,
) -> Reply {
    let t0 = Instant::now();
    let req: WriteStdinReq = env.body_as()?;
    let id = req_id(env);
    let digest = arg_digest("write_stdin", &env.body, &payload);
    if let Some(entry) = lookup(ctx, sess, id, &digest).await? {
        return answer_retry(ctx, sess, entry).await.map(Some);
    }

    // Admission (never ledgered).
    let job = sess
        .jobs
        .lock()
        .get(&req.job_id)
        .cloned()
        .filter(|j| !j.is_exited())
        .ok_or_else(|| {
            ErrorObject::new(ErrorCode::NotFound, "no such running job in this session")
        })?;
    if job.stdin_mode != StdinMode::Stream {
        return Err(ErrorObject::new(
            ErrorCode::BadRequest,
            "the job's stdin mode is not stream",
        ));
    }
    if job.stdin_closed() {
        return Err(ErrorObject::new(
            ErrorCode::OutOfOrder,
            "the job's stdin is already closed",
        ));
    }
    if !job.begin_stdin_write() {
        return Err(ErrorObject::new(
            ErrorCode::Busy,
            "a previous chunk for this job is still being written",
        ));
    }
    struct Busy<'a>(&'a crate::verbs::job::Job);
    impl Drop for Busy<'_> {
        fn drop(&mut self) {
            self.0.end_stdin_write();
        }
    }
    let _busy = Busy(&job);

    let _live = match admit(ctx, sess, conn, id, "write_stdin", &digest).await? {
        Admitted::Fresh(g) => g,
        Admitted::Existing(entry) => return answer_retry(ctx, sess, entry).await.map(Some),
    };
    let args = RequestArgs::WriteStdin {
        job_id: req.job_id,
        close: req.close,
        payload: PayloadSummary::of(&payload),
    };
    if let Err(e) = audit_request(ctx, sess, conn, env, args).await {
        return finish(ctx, sess, conn, env, Err(e), payload.len() as u64, t0).await;
    }

    // Step 4: the write, on a blocking thread; a job that exits meanwhile is `cancelled`.
    let len = payload.len() as u64;
    let outcome: Result<serde_json::Value, ErrorObject> = match job.take_stdin() {
        None => Err(ErrorObject::new(
            ErrorCode::Cancelled,
            "the job's stdin is no longer available",
        )),
        Some(w) => {
            let close = req.close;
            let data = payload.clone();
            let mut exited = job.exit.subscribe();
            let write = tokio::task::spawn_blocking(move || {
                let r = if data.is_empty() {
                    Ok(())
                } else {
                    w.write_all_blocking(&data)
                };
                (w, r)
            });
            tokio::pin!(write);
            let joined = tokio::select! {
                j = &mut write => Some(j),
                _ = exited.wait_for(Option::is_some) => None,
            };
            let joined = match joined {
                Some(j) => Some(j),
                // The job exited while the write was pending: its pipe is broken, so the
                // blocking write returns promptly.
                None => Some(write.await),
            };
            match joined {
                Some(Ok((w, Ok(())))) => {
                    if close {
                        w.close();
                        job.close_stdin();
                    } else {
                        job.put_stdin(w);
                    }
                    let res = WriteStdinRes {
                        bytes_written: len,
                        closed: close,
                    };
                    Ok(serde_json::to_value(&res).unwrap_or_else(|_| json!({})))
                }
                Some(Ok((w, Err(e)))) => {
                    tracing::debug!(job_id = %job.id, error = %e, "stdin write failed");
                    w.close();
                    job.close_stdin();
                    Err(ErrorObject::new(
                        ErrorCode::Cancelled,
                        "the job exited while the write was pending",
                    ))
                }
                _ => Err(ErrorObject::new(
                    ErrorCode::Internal,
                    "stdin write task failed",
                )),
            }
        }
    };
    finish(ctx, sess, conn, env, outcome, len, t0).await
}
