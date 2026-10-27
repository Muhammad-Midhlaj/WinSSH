//! `execute` (PROTOCOL.md 9.2): authorization (13.4–13.7), the write-ahead ledger (10.4), the
//! nested Job Object and process creation (12.2, 12.3, 16.4–16.7), and the retry table of 9.2.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use serde_json::{json, Value};
use tokio::time::Instant;
use wrap_proto::canonical::arg_digest;
use wrap_proto::envelope::{Envelope, ErrorCode, ErrorObject};
use wrap_proto::ids::RequestId;
use wrap_proto::messages::{ExecuteReq, ExecuteRes, JobState, RunAs, ServiceProfile, StdinMode};

use super::job::{self, Job, JobSpec};
use super::{
    admit, audit_request, audit_result, blocking, internal, lookup, req_id, stored_result,
    unknown_outcome, Admitted, Reply, ResultInfo,
};
use crate::app::AppContext;
use crate::audit::{day_of, redact_args, RequestArgs};
use crate::authz::{self, Roots};
use crate::ledger::{Entry, State};
use crate::output::{JobOutput, OutputCfg};
use crate::pathrules::PathUse;
use crate::policy::{self, ProgramRef};
use crate::session::{Connection, Session};
use crate::win::job::JobObject;
use crate::win::{env as winenv, pipes, process};

fn bad(msg: impl Into<String>) -> ErrorObject {
    ErrorObject::new(ErrorCode::BadRequest, msg)
}

fn denied(msg: impl Into<String>) -> ErrorObject {
    ErrorObject::new(ErrorCode::PolicyDenied, msg)
}

/// `execute`.
pub async fn handle(
    ctx: &Arc<AppContext>,
    sess: &Arc<Session>,
    conn: &Arc<Connection>,
    env: &Envelope,
    payload: Bytes,
) -> Reply {
    let t0 = Instant::now();
    let req: ExecuteReq = env.body_as()?;
    let id = req_id(env);
    let digest = arg_digest("execute", &env.body, &payload);

    // 10.5: the ledger lookup is authoritative and comes first.
    if let Some(entry) = lookup(ctx, sess, id, &digest).await? {
        return retry(ctx, sess, conn, env, entry).await;
    }
    if !ctx
        .sessions
        .job_nesting_ok
        .load(std::sync::atomic::Ordering::Relaxed)
    {
        return Err(internal(
            "Job Object nesting is unavailable on this host (12.3)",
        ));
    }

    // Step 1: validation and authorization (admission errors are never ledgered).
    let rule = &sess.rule.rule;
    let limits = &rule.limits;
    if req.raw_cmdline.is_some() && !req.args.is_empty() {
        return Err(bad("raw_cmdline cannot be combined with non-empty args"));
    }
    if !payload.is_empty() && req.stdin != StdinMode::Inline {
        return Err(bad("a payload is permitted only with stdin \"inline\""));
    }
    if req.label.chars().count() > wrap_proto::limits::MAX_LABEL_LEN {
        return Err(bad("label too long"));
    }
    let timeout_ms = match req.timeout_ms {
        Some(0) => return Err(bad("timeout_ms must be at least 1")),
        Some(t) => t.min(limits.exec_timeout_max_ms),
        None => limits.exec_timeout_default_ms,
    };
    let codepage = match req.codepage {
        Some(c) if (1..=65_535).contains(&c) => c,
        Some(_) => return Err(bad("codepage must be in 1..65535")),
        None => ctx.codepage,
    };
    let max_output = req
        .max_output_bytes
        .unwrap_or(limits.max_output_bytes)
        .min(limits.max_output_bytes);
    policy::check_env(rule, &req.env)?;
    let run_as = req
        .run_as
        .clone()
        .unwrap_or_else(|| sess.rule.default_run_as.clone());
    // The effective rule is the policy rule intersected with what the service profile can
    // provide (13.3, 16.2). What the rule allows but the profile cannot mint is
    // `elevation_unavailable` (7.6), not `policy_denied`.
    let unavailable = |what: String| {
        ErrorObject::new(
            ErrorCode::ElevationUnavailable,
            format!(
                "{what} is not available under the {} service profile",
                match ctx.run.profile {
                    ServiceProfile::System => "system",
                    ServiceProfile::Virtual => "virtual",
                }
            ),
        )
    };
    if !sess.rule.run_as_allowed.contains(&run_as) {
        if sess.rule.rule.run_as_allowed.contains(&run_as) {
            return Err(unavailable(format!("run_as {run_as}")));
        }
        return Err(denied(format!("run_as {run_as} is not allowed")));
    }
    if req.elevated {
        if !matches!(run_as, RunAs::User(_)) {
            return Err(bad("elevated requires run_as user:<name>"));
        }
        if !sess.rule.elevation_allowed {
            if sess.rule.rule.elevation_allowed {
                return Err(unavailable("elevation".to_owned()));
            }
            return Err(denied("elevation is not allowed for this principal"));
        }
    }
    let running = sess.jobs.lock().len();
    if running >= limits.max_running_jobs as usize {
        return Err(ErrorObject::new(
            ErrorCode::LimitExceeded,
            format!(
                "{running} jobs running (max_running_jobs {})",
                limits.max_running_jobs
            ),
        ));
    }
    let procs = sess.job.pids().map(|p| p.len()).unwrap_or(0);
    if procs >= limits.max_processes as usize {
        return Err(ErrorObject::new(
            ErrorCode::LimitExceeded,
            format!(
                "the session has {procs} processes (max_processes {})",
                limits.max_processes
            ),
        ));
    }

    // 13.5 program resolution, then the canonicalisation under the run-as token (13.4).
    let program = match policy::resolve_program(rule, &req.program)? {
        ProgramRef::Absolute(p) | ProgramRef::Literal(p) => p,
    };
    let runas = sess.run_as_token(ctx, &run_as, req.elevated).await?;
    let roots = Roots {
        read: &rule.read_roots,
        write: &rule.write_roots,
        scratch: &sess.scratch_root,
    };
    let prog =
        authz::canonicalize(&program, PathUse::Program, roots, Arc::clone(&runas.token)).await?;
    drop(prog.handle);
    if !policy::program_allowed(rule, &prog.path.display) {
        return Err(denied(format!(
            "{} is not in the exec allowlist",
            prog.path.display
        )));
    }
    let (cwd_display, cwd_verbatim) = match &req.cwd {
        Some(c) => {
            let r = authz::canonicalize(c, PathUse::Cwd, roots, Arc::clone(&runas.token)).await?;
            (r.path.display, r.path.verbatim)
        }
        None => (
            sess.scratch_root.display.clone(),
            sess.scratch_root.verbatim.clone(),
        ),
    };
    let command_line = match &req.raw_cmdline {
        Some(raw) => process::build_raw_command_line(&prog.path.display, raw),
        None => process::build_command_line(&prog.path.display, &req.args),
    };
    if !process::command_line_fits(&command_line) {
        return Err(bad("command line exceeds 32767 UTF-16 code units"));
    }

    // 9.2 base environment.
    let token = Arc::clone(&runas.token);
    let mut vars = blocking(move || {
        winenv::block_for_token(&token).map_err(|e| internal(format!("environment block: {e}")))
    })
    .await?;
    let tmp = sess.tmp_dir().to_string_lossy().into_owned();
    winenv::set_var(&mut vars, "TEMP", &tmp);
    winenv::set_var(&mut vars, "TMP", &tmp);
    winenv::set_var(&mut vars, "WRAP_SID", &sess.sid.to_string());
    winenv::set_var(&mut vars, "WRAP_JOB_ID", &id.to_string());
    winenv::set_var(&mut vars, "WRAP_SCRATCH", &sess.scratch_root.display);
    for (k, v) in &req.env {
        winenv::set_var(&mut vars, k, v);
    }

    // Step 2: `received`, durable.
    let live = match admit(ctx, sess, conn, id, "execute", &digest).await? {
        Admitted::Fresh(g) => g,
        Admitted::Existing(entry) => return retry(ctx, sess, conn, env, entry).await,
    };

    // Step 3: audit `request` before the side effect.
    let tokens: Vec<String> = match &req.raw_cmdline {
        Some(raw) => vec![raw.clone()],
        None => req.args.clone(),
    };
    let args = RequestArgs::Execute {
        program: prog.path.display.clone(),
        args: redact_args(&rule.redact, &tokens),
        cwd: cwd_display.clone(),
        run_as: run_as.clone(),
        elevated: req.elevated,
        stdin: req.stdin,
        timeout_ms,
        env_names: req.env.keys().cloned().collect(),
    };
    let request_ts = wrap_proto::time::now_ms();
    if let Err(e) = audit_request(ctx, sess, conn, env, args).await {
        return fail_spawn(
            ctx,
            sess,
            conn,
            env,
            e,
            t0,
            payload.len() as u64,
            &runas.user_sid,
        )
        .await;
    }

    // Step 4: the nested job, the pipes and the spawn (after RevertToSelf, 16.4).
    let ejob = match JobObject::new_execute(limits.max_processes) {
        Ok(j) => j,
        Err(e) => {
            let err = internal(format!("execute Job Object: {e}"));
            return fail_spawn(
                ctx,
                sess,
                conn,
                env,
                err,
                t0,
                payload.len() as u64,
                &runas.user_sid,
            )
            .await;
        }
    };
    let key = ctx.sessions.alloc_key();
    if let Err(e) = ctx.port.associate(&ejob, key) {
        let err = internal(format!("completion port association: {e}"));
        return fail_spawn(
            ctx,
            sess,
            conn,
            env,
            err,
            t0,
            payload.len() as u64,
            &runas.user_sid,
        )
        .await;
    }
    ctx.sessions.route_execute(key, sess, id);
    let stdio = match pipes::create_stdio_pipes() {
        Ok(p) => p,
        Err(e) => {
            ctx.sessions.unroute(key);
            let err = internal(format!("pipes: {e}"));
            return fail_spawn(
                ctx,
                sess,
                conn,
                env,
                err,
                t0,
                payload.len() as u64,
                &runas.user_sid,
            )
            .await;
        }
    };
    let spec = process::SpawnSpec {
        application: process::application_name_form(&prog.path.display, &prog.path.verbatim),
        command_line,
        cwd: process::current_directory_form(&cwd_display, &cwd_verbatim),
        env: vars,
        token: Arc::clone(&runas.token),
        desktop: ctx.ids.desktop.clone(),
        jobs: vec![sess.job.raw(), ejob.raw()],
        stdio,
        prefer_system32: true,
    };
    let check = runas.check_unprivileged;
    let token = Arc::clone(&runas.token);
    let spawned = tokio::task::spawn_blocking(move || -> Result<process::Child, ErrorObject> {
        if check {
            // 16.3 invariant, immediately before CreateProcessAsUserW.
            token
                .check_unprivileged()
                .map_err(|e| internal(format!("run-as token invariant failed: {e}")))?;
        }
        process::spawn(spec).map_err(ErrorObject::from)
    })
    .await
    .map_err(|e| internal(format!("spawn task failed: {e}")))
    .and_then(|r| r);
    let child = match spawned {
        Ok(c) => c,
        Err(err) => {
            ctx.sessions.unroute(key);
            return fail_spawn(
                ctx,
                sess,
                conn,
                env,
                err,
                t0,
                payload.len() as u64,
                &runas.user_sid,
            )
            .await;
        }
    };

    // Step 5: `running`, durable, then the accept `res`.
    let pid = child.pid;
    let ledger = Arc::clone(&ctx.ledger);
    let uri = sess.uri.clone();
    if let Err(e) = blocking(move || {
        ledger
            .mark_running(&uri, id, pid)
            .map_err(ErrorObject::from)
    })
    .await
    {
        tracing::error!(job_id = %id, error = %e.message, "ledger running transition failed");
    }
    let cfg = OutputCfg {
        ring_bytes: ctx.config.limits.ring_buffer_bytes,
        max_output_bytes: max_output,
        flush_bytes: u64::from(wrap_proto::limits::FLUSH_BYTES),
        flush_ms: wrap_proto::limits::FLUSH_MS,
        chunk_bytes: u64::from(ctx.config.limits.output_chunk_bytes),
        codepage,
    };
    let output = JobOutput::new(sess.sid, id, Arc::clone(&ctx.retention), cfg);
    let capture_paths = if rule.capture_output {
        match ctx
            .audit
            .capture_writer(&day_of(request_ts), id, max_output)
        {
            Ok(w) => {
                let paths = w.capture_paths();
                output.add_sink(Box::new(w));
                Some(paths)
            }
            Err(e) => {
                tracing::error!(job_id = %id, error = %e, "audit capture unavailable");
                None
            }
        }
    } else {
        None
    };
    let process::Child {
        pid,
        process: proc_handle,
        stdin_w,
        stdout_r,
        stderr_r,
    } = child;
    let job = Job::new(JobSpec {
        id,
        sid: sess.sid,
        pid,
        job: ejob,
        key,
        output,
        stdin_mode: req.stdin,
        stdin: stdin_w,
        process: proc_handle,
        codepage,
        run_as_sid: runas.user_sid.clone(),
        conn_id: conn.conn_id.clone(),
        peer: conn.peer.clone(),
        timeout: Duration::from_millis(timeout_ms),
        capture_paths,
        bytes_in: payload.len() as u64,
    });
    sess.jobs.lock().insert(id, Arc::clone(&job));
    let res = ExecuteRes {
        job_id: id,
        pid,
        state: JobState::Running,
        exit: None,
        output_evicted: false,
    };
    conn.respond(
        env,
        Ok(serde_json::to_value(&res).unwrap_or_else(|_| json!({}))),
    )
    .await;
    drop(live);
    tracing::info!(job_id = %id, pid, program = %prog.path.display, "job started");
    job::attach_live(ctx, sess, conn, Arc::clone(&job));
    let inline = (req.stdin == StdinMode::Inline).then_some(payload);
    job::start(ctx, sess, job, stdout_r, stderr_r, inline);
    Ok(None)
}

/// A failed spawn after `received`: `failed` with the error, audit `result`, error `res`
/// (10.4 steps 6–8; the stored error answers every retry, 9.2).
#[allow(clippy::too_many_arguments)]
async fn fail_spawn(
    ctx: &Arc<AppContext>,
    sess: &Arc<Session>,
    conn: &Arc<Connection>,
    env: &Envelope,
    err: ErrorObject,
    t0: Instant,
    bytes_in: u64,
    run_as_sid: &str,
) -> Reply {
    let id = req_id(env);
    tracing::info!(job_id = %id, code = ?err.code, msg = %err.message, "execute failed");
    let ledger = Arc::clone(&ctx.ledger);
    let uri = sess.uri.clone();
    let e = err.clone();
    let now = wrap_proto::time::now_ms();
    blocking(move || ledger.fail(&uri, id, e, now).map_err(ErrorObject::from)).await?;
    let info = ResultInfo {
        ok: false,
        code: Some(err.code),
        bytes_in,
        duration_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX),
        run_as_sid: Some(run_as_sid.to_owned()),
        ..ResultInfo::default()
    };
    audit_result(
        ctx,
        sess,
        &conn.conn_id,
        Some(conn.peer.clone()),
        id,
        "execute",
        info,
    )
    .await?;
    Err(err)
}

/// The retry table of 9.2 / 10.5.
async fn retry(
    ctx: &Arc<AppContext>,
    sess: &Arc<Session>,
    conn: &Arc<Connection>,
    env: &Envelope,
    mut entry: Entry,
) -> Reply {
    for _ in 0..3 {
        match entry.state {
            State::Unknown => return Err(unknown_outcome()),
            State::Failed => {
                return stored_result(&entry)
                    .unwrap_or_else(|| Err(unknown_outcome()))
                    .map(Some);
            }
            State::Received => {
                let Some(mut rx) = ctx.sessions.live_of(&sess.uri, entry.id) else {
                    return Err(unknown_outcome());
                };
                // Held until the original reaches its `res` (10.5).
                let _ = rx.wait_for(|done| *done).await;
                entry = reload(ctx, sess, entry.id).await?;
            }
            State::Running => {
                let job = ctx
                    .sessions
                    .get(entry.sid)
                    .and_then(|s| s.jobs.lock().get(&entry.id).cloned());
                match job {
                    Some(j) => {
                        let res = ExecuteRes {
                            job_id: j.id,
                            pid: j.pid,
                            state: JobState::Running,
                            exit: None,
                            output_evicted: false,
                        };
                        conn.respond(env, Ok(to_value(&res))).await;
                        job::attach_live(ctx, sess, conn, j);
                        return Ok(None);
                    }
                    None => {
                        // The job is finishing (its session is closing): wait for the terminal
                        // transition, bounded.
                        tokio::time::sleep(Duration::from_millis(ctx.config.limits.kill_grace_ms))
                            .await;
                        entry = reload(ctx, sess, entry.id).await?;
                        if entry.state == State::Running {
                            let res = ExecuteRes {
                                job_id: entry.id,
                                pid: entry.pid.unwrap_or(0),
                                state: JobState::Running,
                                exit: None,
                                output_evicted: false,
                            };
                            return Ok(Some(to_value(&res)));
                        }
                    }
                }
            }
            State::Completed => {
                let Some(exit) = job::stored_exit(&entry) else {
                    return stored_result(&entry)
                        .unwrap_or_else(|| Err(unknown_outcome()))
                        .map(Some);
                };
                let evicted = job::output_evicted(ctx, entry.sid, entry.id);
                let res = ExecuteRes {
                    job_id: entry.id,
                    pid: entry.pid.unwrap_or_else(|| {
                        entry
                            .result
                            .as_ref()
                            .and_then(|r| r.body.get("pid"))
                            .and_then(Value::as_u64)
                            .and_then(|p| u32::try_from(p).ok())
                            .unwrap_or(0)
                    }),
                    state: JobState::Completed,
                    exit: Some(exit.clone()),
                    output_evicted: evicted,
                };
                conn.respond(env, Ok(to_value(&res))).await;
                job::attach_completed(ctx, sess, conn, entry.sid, entry.id, exit);
                return Ok(None);
            }
        }
    }
    Err(unknown_outcome())
}

fn to_value<T: serde::Serialize>(v: &T) -> Value {
    serde_json::to_value(v).unwrap_or_else(|_| json!({}))
}

async fn reload(
    ctx: &Arc<AppContext>,
    sess: &Arc<Session>,
    id: RequestId,
) -> Result<Entry, ErrorObject> {
    let ledger = Arc::clone(&ctx.ledger);
    let uri = sess.uri.clone();
    blocking(move || ledger.get(&uri, id).map_err(ErrorObject::from))
        .await?
        .ok_or_else(unknown_outcome)
}
