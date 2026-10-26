//! `hello` (PROTOCOL.md 9.1): the post-handshake identity checks of 5.5, session creation (8.2),
//! resume and takeover (8.3).

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use serde_json::json;
use wrap_proto::envelope::{Envelope, ErrorCode, ErrorObject};
use wrap_proto::frame::Frame;
use wrap_proto::ids::{RequestId, Sid};
use wrap_proto::messages::{
    Available, Channel, GoodbyeReason, HelloJob, HelloReq, HelloRes, HostInfo, JobState,
    PrincipalInfo, QuotaEnforcement, ServiceProfile,
};
use wrap_proto::uri::WrapUri;

use super::conn::{auth_fail, Connection};
use super::{CloseCause, Session, SessionParts, SessionState};
use crate::app::AppContext;
use crate::audit::{
    event_ids, AuthFailReason, AuthOk, EventLogEvent, Level, Record, SessionOpen, SessionResume,
    SessionTakeover, TlsInfo,
};
use crate::identity::Principal;
use crate::ledger::State;
use crate::output;
use crate::policy::{EffectiveRule, QuotaMode};
use crate::scratch::Scratch;
use crate::tls::PeerIdentity;
use crate::verbs::job;
use crate::win::job::{JobLimits, JobObject};
use crate::win::token::{self, Logon, Token};
use crate::win::winsta;

/// The protocol versions this host speaks (9.1, 19).
const SUPPORTED_VERSIONS: [u32; 1] = [1];
/// The runner account (16.3).
pub const RUNNER_ACCOUNT: &str = "WrapRunner";

#[allow(clippy::large_enum_variant)]
struct Rejection {
    err: ErrorObject,
    reason: Option<AuthFailReason>,
    principal: Option<Principal>,
}

fn reject(
    err: ErrorObject,
    reason: Option<AuthFailReason>,
    principal: Option<Principal>,
) -> Rejection {
    Rejection {
        err,
        reason,
        principal,
    }
}

fn reason_detail(err: &ErrorObject) -> Option<&str> {
    err.details.as_ref()?.get("reason")?.as_str()
}

/// Handles the first frame of a connection. Returns the session now attached to `conn`, or
/// `None` after answering an error (every `hello` error is fatal, 9.1).
pub(super) async fn handle(
    ctx: &Arc<AppContext>,
    conn: &Arc<Connection>,
    frame: Frame,
    identity: Result<PeerIdentity, ErrorObject>,
    leaf: Vec<u8>,
    endpoint: Option<WrapUri>,
) -> Option<Arc<Session>> {
    let env = frame.envelope;
    match admit(ctx, conn, &env, identity, leaf, endpoint).await {
        Ok(s) => Some(s),
        Err(r) => {
            if let Some(reason) = r.reason {
                auth_fail(ctx, conn, reason, r.principal);
            }
            tracing::info!(conn_id = %conn.conn_id, code = ?r.err.code, msg = %r.err.message, "hello refused");
            let id = env.id.unwrap_or(RequestId::ZERO);
            let res = Envelope::res_err(id, "hello", None, r.err);
            let _ = conn.send(res, Bytes::new()).await;
            conn.close_graceful();
            None
        }
    }
}

#[allow(clippy::result_large_err)]
async fn admit(
    ctx: &Arc<AppContext>,
    conn: &Arc<Connection>,
    env: &Envelope,
    identity: Result<PeerIdentity, ErrorObject>,
    leaf: Vec<u8>,
    endpoint: Option<WrapUri>,
) -> Result<Arc<Session>, Rejection> {
    let req: HelloReq = env.body_as().map_err(|e| reject(e, None, None))?;
    if !SUPPORTED_VERSIONS.contains(&req.version) {
        return Err(reject(
            ErrorObject::new(
                ErrorCode::UnsupportedVersion,
                format!("hello version {} is not supported", req.version),
            )
            .with_details(json!({ "supported": SUPPORTED_VERSIONS })),
            Some(AuthFailReason::UnsupportedVersion),
            identity.as_ref().ok().map(|i| i.principal.clone()),
        ));
    }
    if req.client.chars().count() > wrap_proto::limits::MAX_CLIENT_LEN
        || req.label.chars().count() > wrap_proto::limits::MAX_LABEL_LEN
    {
        return Err(reject(
            ErrorObject::new(ErrorCode::BadRequest, "hello client or label too long"),
            None,
            None,
        ));
    }

    // 5.5 step 5: exactly one wrap://agent/ SAN; direct-dial endpoint principal.
    let id = identity.map_err(|e| reject(e, Some(AuthFailReason::NoSan), None))?;
    let principal = id.principal.clone();
    if let Some(ep) = &endpoint {
        if ep != &principal.uri {
            return Err(reject(
                ErrorObject::new(
                    ErrorCode::AuthFailed,
                    "the authenticated principal is not this endpoint's configured principal",
                )
                .with_details(json!({ "reason": "endpoint_principal" })),
                Some(AuthFailReason::EndpointPrincipal),
                Some(principal),
            ));
        }
    }
    // Step 6: cert_time deferral.
    if id.cert_time_invalid {
        return Err(reject(
            ErrorObject::new(
                ErrorCode::AuthClock,
                "the client certificate is outside its validity period",
            )
            .with_details(json!({ "reason": "cert_time" })),
            Some(AuthFailReason::CertTime),
            Some(principal),
        ));
    }
    // Steps 7-8: policy rule and pin.
    let rule = ctx
        .policy
        .match_principal(&principal, ctx.run.profile)
        .map_err(|e| {
            let reason = match reason_detail(&e) {
                Some("pin_mismatch") => AuthFailReason::PinMismatch,
                _ => AuthFailReason::NoRule,
            };
            reject(e, Some(reason), Some(principal.clone()))
        })?;
    // Step 9: a CRL loaded after the handshake.
    if !leaf.is_empty() && ctx.tls.is_revoked(&leaf) {
        return Err(reject(
            ErrorObject::new(ErrorCode::Revoked, "the client certificate is revoked"),
            Some(AuthFailReason::Revoked),
            Some(principal),
        ));
    }
    // Step 10: clock skew.
    let now = wrap_proto::time::now_ms();
    let skew = i64::try_from(ctx.config.limits.skew_allowance_ms).unwrap_or(i64::MAX);
    if (env.ts - now).abs() > skew {
        return Err(reject(
            ErrorObject::new(
                ErrorCode::AuthClock,
                "client and host clocks differ beyond the skew allowance",
            )
            .with_details(json!({ "reason": "skew", "server_ts": now })),
            Some(AuthFailReason::Skew),
            Some(principal),
        ));
    }
    if req.resume_streams.len() > wrap_proto::limits::MAX_RESUME_STREAMS {
        return Err(reject(
            ErrorObject::new(ErrorCode::LimitExceeded, "too many resume_streams"),
            None,
            None,
        ));
    }

    // 8.3 resume / takeover.
    if let Some(rsid) = req.resume_sid {
        if let Some(s) = ctx.sessions.get(rsid).filter(|s| s.uri == principal.uri) {
            match s.current_state() {
                SessionState::Closing => {
                    return Err(reject(
                        ErrorObject::new(ErrorCode::ResumeFailed, "the session is closing"),
                        None,
                        None,
                    ));
                }
                SessionState::Closed => {}
                SessionState::Detached | SessionState::Attached => {
                    return resume(ctx, conn, env, &req, &id, s, leaf).await;
                }
            }
        }
    }

    // 8.2: a fresh session.
    if ctx.sessions.is_stopping() {
        return Err(reject(
            ErrorObject::new(ErrorCode::ShuttingDown, "the host is stopping"),
            None,
            None,
        ));
    }
    if rule.rule.limits.scratch_quota_mode == QuotaMode::Hard && !ctx.hard_quota_ok {
        return Err(reject(
            ErrorObject::new(
                ErrorCode::PolicyDenied,
                "the rule requires a hard scratch quota, which this host cannot provide",
            )
            .with_details(json!({ "reason": "hard_quota" })),
            None,
            None,
        ));
    }
    let slot = ctx
        .sessions
        .reserve(
            &principal.uri,
            rule.rule.limits.max_sessions,
            ctx.config.limits.max_total_sessions,
        )
        .map_err(|e| reject(e, None, None))?;
    let sess = create(ctx, &principal, rule, req.label.clone(), leaf)
        .await
        .map_err(|e| reject(e, None, None))?;
    ctx.sessions.insert(Arc::clone(&sess));
    drop(slot);
    conn.bind_session(&sess);
    let leaf_now = sess.leaf_der.lock().clone();
    sess.attach(conn, principal.clone(), leaf_now);
    sess.start_tasks(ctx);

    // 8.2 step 5: auth_ok and session_open, fsync'd, before the answer.
    let records = vec![
        Record::AuthOk(AuthOk {
            conn_id: conn.conn_id.clone(),
            principal: principal.clone(),
            peer: conn.peer.clone(),
            client: req.client.clone(),
            tls: TlsInfo {
                version: id.tls_version.clone(),
                cipher: id.cipher.clone(),
            },
        }),
        Record::SessionOpen(SessionOpen {
            sid: sess.sid,
            conn_id: conn.conn_id.clone(),
            principal: principal.clone(),
            peer: conn.peer.clone(),
            label: Some(sess.label.clone()),
            rule: sess.rule.rule.principal.clone(),
            policy_digest: sess.rule.policy_digest.clone(),
            scratch_dir: sess.scratch_dir(),
            file_identity_sid: sess.file_identity_sid.to_string(),
        }),
    ];
    if let Err(e) = append_all(ctx, records).await {
        sess.close(ctx, CloseCause::GOODBYE).await;
        return Err(reject(e, None, None));
    }
    let body = hello_body(ctx, conn, &sess, &principal, false, None);
    send_hello_res(conn, env, &sess, body).await;
    tracing::info!(sid = %sess.sid, conn_id = %conn.conn_id, principal = %principal.uri, "session opened");
    Ok(sess)
}

async fn append_all(ctx: &Arc<AppContext>, records: Vec<Record>) -> Result<(), ErrorObject> {
    let audit = Arc::clone(&ctx.audit);
    tokio::task::spawn_blocking(move || {
        for r in records {
            audit.append(r)?;
        }
        Ok::<(), crate::audit::AuditError>(())
    })
    .await
    .map_err(|e| ErrorObject::new(ErrorCode::Internal, format!("audit task failed: {e}")))?
    .map_err(ErrorObject::from)
}

async fn send_hello_res(
    conn: &Arc<Connection>,
    req: &Envelope,
    sess: &Arc<Session>,
    body: HelloRes,
) {
    let value = serde_json::to_value(&body).unwrap_or_else(|_| json!({}));
    let mut env = Envelope::res_ok(req, value);
    env.sid = Some(sess.sid);
    let _ = conn.send(env, Bytes::new()).await;
}

fn hello_body(
    ctx: &Arc<AppContext>,
    conn: &Arc<Connection>,
    sess: &Arc<Session>,
    principal: &Principal,
    resumed: bool,
    jobs: Option<Vec<HelloJob>>,
) -> HelloRes {
    let limits = &ctx.config.limits;
    HelloRes {
        sid: sess.sid,
        conn_id: conn.conn_id.clone(),
        resumed,
        host: HostInfo {
            uri: ctx.host.uri.clone(),
            name: ctx.host.name.clone(),
            os: ctx.os_version.clone(),
            wrapd: env!("CARGO_PKG_VERSION").to_owned(),
            codepage: ctx.codepage,
        },
        principal: PrincipalInfo {
            uri: principal.uri.clone(),
            fp: principal.fp.clone(),
            subject: principal.subject.clone(),
        },
        policy: crate::policy::hello_policy(&sess.rule),
        limits: crate::policy::hello_limits(&sess.rule, limits, sess.quota_enforced),
        scratch_dir: sess.scratch_dir(),
        heartbeat_ms: limits.heartbeat_ms,
        grace_ms: limits.grace_ms,
        idle_timeout_ms: limits.idle_timeout_ms,
        ledger_ttl_ms: limits.ledger_ttl_ms,
        policy_digest: sess.rule.policy_digest.clone(),
        service_profile: if ctx.dev() {
            ServiceProfile::Virtual
        } else {
            ctx.run.profile
        },
        server_ts: wrap_proto::time::now_ms(),
        features: Vec::new(),
        jobs,
    }
}

fn internal(msg: impl Into<String>) -> ErrorObject {
    ErrorObject::new(ErrorCode::Internal, msg)
}

/// 8.2 step 4: the session Job Object, the runner logon, the scratch directory and its ACL.
async fn create(
    ctx: &Arc<AppContext>,
    principal: &Principal,
    rule: EffectiveRule,
    label: String,
    leaf: Vec<u8>,
) -> Result<Arc<Session>, ErrorObject> {
    let sid = Sid::random();
    let l = rule.rule.limits.clone();
    let limits = JobLimits {
        max_processes: l.max_processes,
        process_memory: l.process_memory_bytes,
        job_memory: l.job_memory_bytes,
        process_cpu_ms: l.process_cpu_time_ms,
        job_cpu_ms: l.job_cpu_time_ms,
        cpu_percent: l.cpu_percent,
    };
    let hard = l.scratch_quota_mode == QuotaMode::Hard;
    let key = ctx.sessions.alloc_key();
    let c = Arc::clone(ctx);
    let system = ctx.run.profile == ServiceProfile::System && !ctx.dev();
    let built = tokio::task::spawn_blocking(move || -> Result<_, ErrorObject> {
        let job = JobObject::new_session(&limits)
            .map_err(|e| internal(format!("session Job Object: {e}")))?;
        c.port
            .associate(&job, key)
            .map_err(|e| internal(format!("completion port association: {e}")))?;
        let mut grants = HashSet::new();
        let (runner, file_identity, fid_sid): (Option<Logon>, Arc<Token>, _) = if system {
            let logon =
                Token::s4u_batch_logon(RUNNER_ACCOUNT, &c.ids.computer_name).map_err(|e| {
                    if e.raw_os_error() == Some(1385) {
                        internal("logon type not granted")
                    } else {
                        internal(format!("runner logon failed: {e}"))
                    }
                })?;
            logon
                .token
                .set_default_dacl(&token::default_dacl_aces(
                    &logon.logon_sid,
                    &c.ids.service_sid,
                ))
                .map_err(|e| internal(format!("default DACL: {e}")))?;
            winsta::grant(&logon.logon_sid)
                .map_err(|e| internal(format!("window station ACL: {e}")))?;
            grants.insert(logon.logon_sid.to_string());
            let t = Arc::clone(&logon.token);
            let s = logon.logon_sid.clone();
            (Some(logon), t, s)
        } else {
            let (t, s) = c
                .ids
                .shared_restricted
                .clone()
                .ok_or_else(|| internal("no restricted token is available"))?;
            (None, t, s)
        };
        let scratch = if hard {
            Scratch::create_hard(
                &c.sessions_dir,
                sid,
                &c.ids.service_sid,
                &fid_sid,
                l.scratch_quota_bytes,
            )
        } else {
            Scratch::create(&c.sessions_dir, sid, &c.ids.service_sid, &fid_sid)
        }
        .map_err(|e| internal(format!("scratch directory: {e}")))?;
        Ok((job, runner, file_identity, fid_sid, scratch, grants))
    })
    .await
    .map_err(|e| internal(format!("session setup task failed: {e}")))?;
    let (job, runner, file_identity, fid_sid, scratch, grants) = match built {
        Ok(b) => b,
        Err(e) => {
            tracing::error!(error = %e.message, "session setup failed");
            return Err(e);
        }
    };
    let sess = Session::from_parts(SessionParts {
        sid,
        principal: principal.clone(),
        rule,
        label,
        job,
        session_key: key,
        scratch: Arc::new(scratch),
        file_identity,
        file_identity_sid: fid_sid,
        runner,
        leaf_der: leaf,
        quota_enforced: if hard {
            QuotaEnforcement::Hard
        } else {
            QuotaEnforcement::Advisory
        },
        winsta_grants: grants,
    });
    ctx.sessions.route_session(key, &sess);
    Ok(sess)
}

/// 8.3: resume of a detached session, or newest-wins takeover of an attached one.
#[allow(clippy::result_large_err)]
async fn resume(
    ctx: &Arc<AppContext>,
    conn: &Arc<Connection>,
    env: &Envelope,
    req: &HelloReq,
    id: &PeerIdentity,
    sess: Arc<Session>,
    leaf: Vec<u8>,
) -> Result<Arc<Session>, Rejection> {
    let principal = id.principal.clone();
    let mut records = vec![Record::AuthOk(AuthOk {
        conn_id: conn.conn_id.clone(),
        principal: principal.clone(),
        peer: conn.peer.clone(),
        client: req.client.clone(),
        tls: TlsInfo {
            version: id.tls_version.clone(),
            cipher: id.cipher.clone(),
        },
    })];
    let old = sess.connection();
    if let Some(old) = &old {
        let window = Duration::from_millis(ctx.config.limits.takeover_window_ms);
        let count = ctx.sessions.note_takeover(sess.sid, window);
        if count > u64::from(ctx.config.limits.takeover_cap) {
            tracing::warn!(sid = %sess.sid, count, "takeover cap reached; closing session (8.3)");
            ctx.eventlog.emit(&EventLogEvent {
                id: event_ids::TAKEOVER_CAP,
                level: Level::Error,
                strings: vec![
                    sess.sid.to_string(),
                    principal.uri.to_string(),
                    count.to_string(),
                ],
            });
            let c = Arc::clone(ctx);
            let s = Arc::clone(&sess);
            tokio::spawn(async move { s.close(&c, CloseCause::TAKEOVER_LIMIT).await });
            return Err(reject(
                ErrorObject::new(
                    ErrorCode::LimitExceeded,
                    "takeover cap reached for this session",
                ),
                None,
                None,
            ));
        }
        old.send_goodbye(
            sess.sid,
            GoodbyeReason::Superseded,
            ctx.config.limits.grace_ms,
        )
        .await;
        old.close_graceful();
        records.push(Record::SessionTakeover(SessionTakeover {
            sid: sess.sid,
            principal: principal.clone(),
            old_conn_id: old.conn_id.clone(),
            new_conn_id: conn.conn_id.clone(),
            old_peer: old.peer.clone(),
            new_peer: conn.peer.clone(),
            count,
        }));
    }
    if !sess.is_live() {
        return Err(reject(
            ErrorObject::new(ErrorCode::ResumeFailed, "the session is closing"),
            None,
            None,
        ));
    }
    conn.bind_session(&sess);
    sess.attach(conn, principal.clone(), leaf);
    records.push(Record::SessionResume(SessionResume {
        sid: sess.sid,
        conn_id: conn.conn_id.clone(),
        prev_conn_id: old.as_ref().map(|o| o.conn_id.clone()),
        principal: principal.clone(),
        peer: conn.peer.clone(),
        jobs: req.resume_streams.len() as u64,
    }));
    if let Err(e) = append_all(ctx, records).await {
        return Err(reject(e, None, None));
    }

    // 11.3: cursors from resume_streams, the per-job state, then replay.
    let mut jobs = Vec::with_capacity(req.resume_streams.len());
    let mut replays = Vec::new();
    for rs in &req.resume_streams {
        conn.set_cursor(rs.job_id, Channel::Stdout, rs.stdout_seq);
        conn.set_cursor(rs.job_id, Channel::Stderr, rs.stderr_seq);
        let (state, out, err, target) = job_state(ctx, &sess, rs.job_id).await;
        let gap = output::gap(rs.stdout_seq, out) || output::gap(rs.stderr_seq, err);
        jobs.push(HelloJob {
            job_id: rs.job_id,
            state,
            available_stdout: out,
            available_stderr: err,
            gap,
        });
        if let Some(t) = target {
            replays.push(t);
        }
    }
    let body = hello_body(ctx, conn, &sess, &principal, true, Some(jobs));
    send_hello_res(conn, env, &sess, body).await;
    for t in replays {
        match t {
            ReplayTarget::Live(j) => job::attach_live(ctx, &sess, conn, j),
            ReplayTarget::Completed(job_id, exit) => {
                job::attach_completed(ctx, &sess, conn, sess.sid, job_id, exit)
            }
        }
    }
    tracing::info!(sid = %sess.sid, conn_id = %conn.conn_id, "session resumed");
    Ok(sess)
}

enum ReplayTarget {
    Live(Arc<job::Job>),
    Completed(RequestId, wrap_proto::messages::ExitInfo),
}

/// The `jobs` entry of a resume (9.1) and what to replay for it.
async fn job_state(
    ctx: &Arc<AppContext>,
    sess: &Arc<Session>,
    job_id: RequestId,
) -> (JobState, Available, Available, Option<ReplayTarget>) {
    let none = Available::default();
    if let Some(j) = sess.jobs.lock().get(&job_id).cloned() {
        let out = j.output.available(Channel::Stdout);
        let err = j.output.available(Channel::Stderr);
        let state = if j.is_exited() {
            JobState::Completed
        } else {
            JobState::Running
        };
        return (state, out, err, Some(ReplayTarget::Live(j)));
    }
    let ledger = Arc::clone(&ctx.ledger);
    let uri = sess.uri.clone();
    let entry = tokio::task::spawn_blocking(move || ledger.get(&uri, job_id))
        .await
        .ok()
        .and_then(Result::ok)
        .flatten();
    let Some(entry) = entry.filter(|e| e.op == "execute" && e.sid == sess.sid) else {
        return (JobState::Unknown, none, none, None);
    };
    match entry.state {
        State::Completed => {
            let Some(exit) = job::stored_exit(&entry) else {
                return (JobState::Unknown, none, none, None);
            };
            let (out, err) = job::retained_available(ctx, entry.sid, job_id, &exit);
            (
                JobState::Completed,
                out,
                err,
                Some(ReplayTarget::Completed(job_id, exit)),
            )
        }
        _ => (JobState::Unknown, none, none, None),
    }
}
