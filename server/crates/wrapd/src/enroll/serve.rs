//! The enrollment connection (PROTOCOL.md 5.10, 12.8): a TLS connection that presented **no**
//! client certificate (possible only with `enroll.enabled = true`). It gets the pre-authentication
//! treatment of 12.8: the `hello` deadline is its first-frame deadline, it may send exactly one
//! request frame whose op is `enroll` or `enroll_poll`, it gets exactly one response, and then the
//! host sends `close_notify` and closes. Any other op (or kind) is answered `auth_failed` with
//! `details.reason = "enroll_only"`, audited as `auth_fail` reason `enroll_only`, and closed. The
//! per-IP pre-auth slot of the transport stays held for the whole connection.

use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use wrap_proto::envelope::{Envelope, ErrorCode, ErrorObject, Kind, PROTOCOL_VERSION};
use wrap_proto::frame::{encode_frame, read_frame, Caps, FrameError, SeqTracker};
use wrap_proto::ids::RequestId;
use wrap_proto::limits;

use super::store::{EnrollStore, PollOutcome, SubmitError, SubmitOutcome};
use super::{
    validate_enroll, validate_poll, EnrollPollReq, EnrollReq, NewRequest, OP_ENROLL,
    OP_ENROLL_POLL, REASON_ENROLL_ONLY, STATUS_DENIED, STATUS_ISSUED, STATUS_PENDING,
};
use crate::app::AppContext;
use crate::audit::{AuthFail, AuthFailReason, Enroll, EnrollPhase, Record};
use crate::identity::PeerInfo;

/// How long the writer may take to send the response and `close_notify`.
const CLOSE_TIMEOUT: Duration = Duration::from_millis(2_000);

fn audit_fail(ctx: &AppContext, peer: &PeerInfo, reason: AuthFailReason) {
    if let Err(e) = ctx.audit.append(Record::AuthFail(AuthFail::single(
        None,
        peer.clone(),
        reason,
        None,
    ))) {
        tracing::error!(error = %e, "auth_fail audit failed");
    }
}

/// Appends enrollment records off the async threads (each is fsync'd).
async fn audit_records(ctx: &Arc<AppContext>, records: Vec<Record>) {
    if records.is_empty() {
        return;
    }
    let audit = Arc::clone(&ctx.audit);
    let r = tokio::task::spawn_blocking(move || {
        for rec in records {
            audit.append(rec)?;
        }
        Ok::<(), crate::audit::AuditError>(())
    })
    .await;
    match r {
        Ok(Ok(())) => {}
        Ok(Err(e)) => tracing::error!(error = %e, "enroll audit failed"),
        Err(e) => tracing::error!(error = %e, "enroll audit task failed"),
    }
}

fn enroll_record(
    phase: EnrollPhase,
    request_id: &str,
    name: &str,
    key_fp: &str,
    peer: &PeerInfo,
    principal: Option<&str>,
) -> Record {
    Record::Enroll(Enroll {
        phase,
        request_id: request_id.to_owned(),
        name: name.to_owned(),
        key_fp: key_fp.to_owned(),
        peer: peer.clone(),
        principal: principal.and_then(|p| p.parse().ok()),
    })
}

/// Prunes expired records and writes their audit records: `expired` for a lapsed pending
/// request, `issued` + `expired` for a certificate nobody picked up, `denied` for a denial
/// nobody polled for. Called at start and before every enrollment request.
pub async fn prune_and_audit(ctx: &Arc<AppContext>, store: &Arc<EnrollStore>) {
    let s = Arc::clone(store);
    let now = wrap_proto::time::now_ms();
    let pruned = match tokio::task::spawn_blocking(move || s.prune(now)).await {
        Ok(Ok(p)) => p,
        Ok(Err(e)) => {
            tracing::error!(error = %e, "enrollment store prune failed");
            return;
        }
        Err(e) => {
            tracing::error!(error = %e, "enrollment store prune task failed");
            return;
        }
    };
    if pruned.is_empty() {
        return;
    }
    let mut records = Vec::new();
    for p in &pruned.pending {
        tracing::info!(request_id = %p.request_id, name = %p.name, "enrollment request expired");
        records.push(enroll_record(
            EnrollPhase::Expired,
            &p.request_id,
            &p.name,
            &p.key_fp,
            &p.peer,
            None,
        ));
    }
    for i in &pruned.issued {
        tracing::warn!(request_id = %i.request_id, principal = %i.principal, "issued certificate was never picked up");
        records.push(enroll_record(
            EnrollPhase::Issued,
            &i.request_id,
            &i.name,
            &i.key_fp,
            &i.peer,
            Some(&i.principal),
        ));
        records.push(enroll_record(
            EnrollPhase::Expired,
            &i.request_id,
            &i.name,
            &i.key_fp,
            &i.peer,
            Some(&i.principal),
        ));
    }
    for d in &pruned.denied {
        records.push(enroll_record(
            EnrollPhase::Denied,
            &d.request_id,
            &d.name,
            &d.key_fp,
            &d.peer,
            None,
        ));
    }
    audit_records(ctx, records).await;
}

/// The outcome of the one request an enrollment connection may send.
enum Answer {
    /// Send this response.
    Response(Result<serde_json::Value, ErrorObject>),
    /// Send a `frame_error` (6.5) with this detail.
    FrameError(String),
    /// Send nothing (EOF, I/O error, deadline); the audit reason, if any.
    Silent(Option<AuthFailReason>),
}

/// Serves one enrollment connection (see the module documentation).
pub async fn serve<IO>(
    ctx: Arc<AppContext>,
    stream: tokio_rustls::server::TlsStream<IO>,
    peer: PeerInfo,
    store: Arc<EnrollStore>,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let limits = &ctx.config.limits;
    let caps = Caps {
        max_header: limits.max_header,
        max_payload: limits.max_payload,
    };
    let (mut rd, mut wr) = tokio::io::split(stream);
    let deadline = Duration::from_millis(limits.hello_deadline_ms);
    let first = tokio::time::timeout(deadline, read_frame(&mut rd, &caps)).await;
    let mut seq_in = SeqTracker::new();
    let (answer, req): (Answer, Option<Envelope>) = match first {
        Err(_) => (Answer::Silent(Some(AuthFailReason::HelloTimeout)), None),
        Ok(Err(FrameError::Eof | FrameError::Io(_))) => (Answer::Silent(None), None),
        Ok(Err(e)) => (Answer::FrameError(e.to_string()), None),
        Ok(Ok(frame)) => {
            let env = frame.envelope;
            if let Err(e) = seq_in.check_in(env.seq) {
                (Answer::FrameError(e.to_string()), Some(env))
            } else if env.v != PROTOCOL_VERSION {
                (
                    Answer::FrameError("unsupported envelope version".to_owned()),
                    Some(env),
                )
            } else if env.kind != Kind::Req || (env.op != OP_ENROLL && env.op != OP_ENROLL_POLL) {
                // 5.10: nothing but enroll / enroll_poll on a certificate-less connection.
                tracing::info!(ip = %peer.ip, op = %env.op, "non-enroll frame on an enrollment connection refused");
                audit_fail(&ctx, &peer, AuthFailReason::EnrollOnly);
                let err = ErrorObject::new(
                    ErrorCode::AuthFailed,
                    "a connection without a client certificate may send only enroll or enroll_poll",
                )
                .with_details(json!({ "reason": REASON_ENROLL_ONLY }));
                (Answer::Response(Err(err)), Some(env))
            } else {
                prune_and_audit(&ctx, &store).await;
                let result = if env.op == OP_ENROLL {
                    handle_enroll(&ctx, &store, &peer, &env).await
                } else {
                    handle_poll(&ctx, &store, &env).await
                };
                (Answer::Response(result), Some(env))
            }
        }
    };

    let response = match answer {
        Answer::Silent(reason) => {
            if let Some(r) = reason {
                audit_fail(&ctx, &peer, r);
            }
            None
        }
        Answer::FrameError(detail) => {
            tracing::info!(ip = %peer.ip, detail, "framing error on an enrollment connection");
            let id = req.as_ref().and_then(|e| e.id).unwrap_or(RequestId::ZERO);
            let err = ErrorObject::new(
                ErrorCode::FrameError,
                detail.chars().take(512).collect::<String>(),
            );
            Some(Envelope::res_err(id, "frame_error", None, err))
        }
        Answer::Response(result) => {
            let env = req.as_ref().expect("a response answers a request");
            Some(match result {
                Ok(body) => Envelope::res_ok(env, body),
                Err(err) => {
                    Envelope::res_err(env.id.unwrap_or(RequestId::ZERO), &env.op, None, err)
                }
            })
        }
    };
    if let Some(mut env) = response {
        env.seq = 1;
        env.ts = wrap_proto::time::now_ms();
        env.pay = 0;
        match encode_frame(&env, &[], &caps) {
            Ok(bytes) => {
                let write = async {
                    wr.write_all(&bytes).await?;
                    wr.flush().await?;
                    // Exactly one response, then close_notify (5.10).
                    wr.shutdown().await
                };
                if let Err(e) = tokio::time::timeout(CLOSE_TIMEOUT, write)
                    .await
                    .unwrap_or_else(|_| Err(std::io::Error::from(std::io::ErrorKind::TimedOut)))
                {
                    tracing::debug!(ip = %peer.ip, error = %e, "enrollment response not delivered");
                }
            }
            Err(e) => tracing::error!(error = %e, "enrollment response not encodable"),
        }
    } else {
        let _ = tokio::time::timeout(CLOSE_TIMEOUT, wr.shutdown()).await;
    }
    drop(rd);
    tracing::debug!(ip = %peer.ip, "enrollment connection ended");
}

async fn handle_enroll(
    ctx: &Arc<AppContext>,
    store: &Arc<EnrollStore>,
    peer: &PeerInfo,
    env: &Envelope,
) -> Result<serde_json::Value, ErrorObject> {
    let req: EnrollReq = env.body_as()?;
    let valid = validate_enroll(&req)?;
    let new = NewRequest {
        name: valid.name,
        csr_pem: valid.csr_pem,
        token_sha256: valid.token_sha256,
        key_fp: valid.key_fp,
        peer: peer.clone(),
        client: valid.client,
    };
    let s = Arc::clone(store);
    let now = wrap_proto::time::now_ms();
    let outcome = tokio::task::spawn_blocking(move || s.submit(new, now))
        .await
        .map_err(|e| ErrorObject::new(ErrorCode::Internal, format!("store task failed: {e}")))?
        .map_err(|e| match e {
            SubmitError::LimitExceeded => ErrorObject::new(
                ErrorCode::LimitExceeded,
                "too many enrollment requests are pending on this host; try again later",
            ),
            SubmitError::TooSoon => ErrorObject::new(
                ErrorCode::LimitExceeded,
                format!(
                    "a request for this key arrived less than {} s ago; send the same token again or wait",
                    limits::ENROLL_REPLACE_COOLDOWN_MS / 1000
                ),
            ),
            SubmitError::Io(e) => {
                tracing::error!(error = %e, "enrollment store write failed");
                ErrorObject::new(ErrorCode::Internal, "the enrollment store is unavailable")
            }
        })?;
    let mut records = Vec::new();
    match &outcome {
        SubmitOutcome::Created(rec) => {
            tracing::info!(request_id = %rec.request_id, name = %rec.name, ip = %peer.ip, "enrollment request pending; approve with: wrapd pair approve <token>");
            records.push(enroll_record(
                EnrollPhase::Requested,
                &rec.request_id,
                &rec.name,
                &rec.key_fp,
                peer,
                None,
            ));
        }
        SubmitOutcome::Replaced { old, new } => {
            tracing::info!(request_id = %new.request_id, replaced = %old.request_id, name = %new.name, ip = %peer.ip, "enrollment request replaced an earlier one for the same key");
            records.push(enroll_record(
                EnrollPhase::Expired,
                &old.request_id,
                &old.name,
                &old.key_fp,
                &old.peer,
                None,
            ));
            records.push(enroll_record(
                EnrollPhase::Requested,
                &new.request_id,
                &new.name,
                &new.key_fp,
                peer,
                None,
            ));
        }
        SubmitOutcome::Repeated(rec) => {
            tracing::debug!(request_id = %rec.request_id, "repeated enroll for a pending request");
        }
    }
    audit_records(ctx, records).await;
    let rec = outcome.record();
    Ok(json!({
        "status": STATUS_PENDING,
        "request_id": rec.request_id,
        "expires_ms": rec.expires_ms,
        "poll_after_ms": limits::ENROLL_POLL_AFTER_MS,
        "host": ctx.host.uri.to_string(),
    }))
}

async fn handle_poll(
    ctx: &Arc<AppContext>,
    store: &Arc<EnrollStore>,
    env: &Envelope,
) -> Result<serde_json::Value, ErrorObject> {
    let req: EnrollPollReq = env.body_as()?;
    let hash = validate_poll(&req)?;
    let s = Arc::clone(store);
    let outcome = tokio::task::spawn_blocking(move || s.poll(&hash))
        .await
        .map_err(|e| ErrorObject::new(ErrorCode::Internal, format!("store task failed: {e}")))?
        .map_err(|e| {
            tracing::error!(error = %e, "enrollment store read failed");
            ErrorObject::new(ErrorCode::Internal, "the enrollment store is unavailable")
        })?;
    match outcome {
        PollOutcome::Pending(_) => Ok(json!({ "status": STATUS_PENDING })),
        PollOutcome::Issued(rec) => {
            tracing::info!(request_id = %rec.request_id, principal = %rec.principal, "issued certificate picked up");
            audit_records(
                ctx,
                vec![
                    enroll_record(
                        EnrollPhase::Issued,
                        &rec.request_id,
                        &rec.name,
                        &rec.key_fp,
                        &rec.peer,
                        Some(&rec.principal),
                    ),
                    enroll_record(
                        EnrollPhase::PickedUp,
                        &rec.request_id,
                        &rec.name,
                        &rec.key_fp,
                        &rec.peer,
                        Some(&rec.principal),
                    ),
                ],
            )
            .await;
            Ok(json!({
                "status": STATUS_ISSUED,
                "cert": rec.cert_pem,
                "principal": rec.principal,
                "not_after_ms": rec.not_after_ms,
            }))
        }
        PollOutcome::Denied(rec) => {
            tracing::info!(request_id = %rec.request_id, name = %rec.name, "denial reported to the agent");
            audit_records(
                ctx,
                vec![enroll_record(
                    EnrollPhase::Denied,
                    &rec.request_id,
                    &rec.name,
                    &rec.key_fp,
                    &rec.peer,
                    None,
                )],
            )
            .await;
            Ok(json!({ "status": STATUS_DENIED }))
        }
        PollOutcome::NotFound => Err(ErrorObject::new(
            ErrorCode::NotFound,
            "no enrollment request carries this token (unknown, expired, already picked up, or not yet sent)",
        )),
    }
}
