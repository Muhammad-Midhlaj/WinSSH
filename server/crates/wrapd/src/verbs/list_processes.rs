//! `list_processes` (PROTOCOL.md 9.7): a paged snapshot, by default of the session Job Object,
//! opened under the service token (never impersonating).

use std::collections::HashMap;
use std::sync::Arc;

use globset::GlobBuilder;
use serde_json::json;
use wrap_proto::envelope::{Envelope, ErrorCode, ErrorObject};
use wrap_proto::messages::{ListProcessesReq, ListProcessesRes, ProcessEntry, Scope};

use super::{blocking, Reply};
use crate::app::AppContext;
use crate::session::{Connection, Session};
use crate::win::handle::HandleExt;
use crate::win::process;

/// `list_processes`.
pub async fn handle(
    _ctx: &Arc<AppContext>,
    sess: &Arc<Session>,
    _conn: &Arc<Connection>,
    _env: &Envelope,
) -> Reply {
    let req: ListProcessesReq = _env.body_as()?;
    let rule = &sess.rule.rule;
    if req.scope == Scope::All && !rule.process_scope_all {
        return Err(ErrorObject::new(
            ErrorCode::PolicyDenied,
            "scope all is not allowed for this principal",
        ));
    }
    if req.include_cmdline && !rule.cmdline_in_list {
        return Err(ErrorObject::new(
            ErrorCode::PolicyDenied,
            "include_cmdline is not allowed for this principal",
        ));
    }
    let matcher = match &req.name {
        Some(n) => Some(
            GlobBuilder::new(n)
                .case_insensitive(true)
                .literal_separator(true)
                .build()
                .map_err(|_| ErrorObject::new(ErrorCode::BadRequest, "invalid name glob"))?
                .compile_matcher(),
        ),
        None => None,
    };
    let sess2 = Arc::clone(sess);
    let page = blocking(move || {
        let snapshot = process::snapshot()
            .map_err(|e| ErrorObject::new(ErrorCode::Internal, format!("process snapshot: {e}")))?;
        let members: Option<Vec<u32>> = match req.scope {
            Scope::Session => Some(sess2.job.pids().unwrap_or_default()),
            Scope::All => None,
        };
        let by_pid: HashMap<u32, &process::RawProcess> =
            snapshot.iter().map(|p| (p.pid, p)).collect();
        let mut pids: Vec<u32> = match &members {
            Some(m) => m.clone(),
            None => snapshot.iter().map(|p| p.pid).collect(),
        };
        pids.sort_unstable();
        pids.dedup();
        let jobs = sess2.running_jobs();
        let mut out = Vec::new();
        let mut size = 0usize;
        let mut next = None;
        for pid in pids {
            if req.after_pid.is_some_and(|a| pid <= a) {
                continue;
            }
            if req.pid.is_some_and(|p| p != pid) {
                continue;
            }
            let raw = by_pid.get(&pid);
            let name = raw.map(|r| r.name.clone()).unwrap_or_default();
            if let Some(m) = &matcher {
                if !m.is_match(&name) {
                    continue;
                }
            }
            let entry = describe(
                pid,
                raw.map_or(0, |r| r.ppid),
                name,
                &sess2,
                &jobs,
                req.include_cmdline,
            );
            let len = serde_json::to_vec(&entry).map(|v| v.len() + 1).unwrap_or(0);
            if size + len > wrap_proto::limits::LIST_PROCESSES_PAGE_BYTES && !out.is_empty() {
                next = out.last().map(|e: &ProcessEntry| e.pid);
                break;
            }
            size += len;
            out.push(entry);
        }
        Ok(ListProcessesRes {
            processes: out,
            next_pid: next,
        })
    })
    .await?;
    Ok(Some(
        serde_json::to_value(&page).unwrap_or_else(|_| json!({})),
    ))
}

fn describe(
    pid: u32,
    ppid: u32,
    name: String,
    sess: &Session,
    jobs: &[Arc<crate::verbs::job::Job>],
    include_cmdline: bool,
) -> ProcessEntry {
    let mut e = ProcessEntry {
        pid,
        ppid,
        name,
        exe: None,
        user: None,
        start_ft: 0,
        cpu_ms: 0,
        working_set_bytes: 0,
        in_session: false,
        job_id: None,
        cmdline: None,
    };
    let Ok(h) = process::open_limited(pid, false) else {
        return e;
    };
    let raw = h.as_win32();
    e.exe = process::image_path(raw).ok();
    e.user = process::user_of(raw).ok();
    e.start_ft = process::creation_time(raw).unwrap_or(0);
    e.cpu_ms = process::cpu_ms(raw).unwrap_or(0);
    e.working_set_bytes = process::working_set(raw).unwrap_or(0);
    e.in_session = sess.job.contains(raw).unwrap_or(false);
    if e.in_session {
        e.job_id = jobs
            .iter()
            .find(|j| j.job.contains(raw).unwrap_or(false))
            .map(|j| j.id);
    }
    if include_cmdline {
        e.cmdline = process::command_line(raw).ok().flatten();
    }
    e
}
