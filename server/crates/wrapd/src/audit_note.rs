//! `wrapd audit-note` (PROTOCOL.md 15.9): the retention task tells the running service which
//! audit file it deleted, and the service appends a `rotate` record with `reason:"retention"`
//! naming it, so deletion is audited in the same chain.
//!
//! The service listens on the local named pipe [`PIPE_NAME`] (remote clients rejected; DACL:
//! the service's token user full, `SYSTEM`, `Administrators` and `WRAP Audit Operators` read and
//! write data only, [`crate::win::notepipe`]). One request per connection, one JSON line each
//! way: `{"kind":"retention","file":"wrap-YYYYMMDD.jsonl"}` →
//! `{"ok":true,"seq":<rotate record seq>}` or `{"ok":false,"error":"..."}`. The service accepts
//! only kind `retention` and a bare audit log file name that no longer exists in the audit
//! directory. The CLI side checks that the pipe's server process is the running `wrapd`
//! service before it sends anything.

use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::NamedPipeServer;
use tokio_util::sync::CancellationToken;

use crate::audit::{AuditLog, Record, Rotate, RotateReason};
use crate::win::notepipe::{self, PipeSecurity, CLIENT_ACCESS};
use crate::win::sid::{self, Sid};

/// The pipe of an installed or console-mode service.
pub const PIPE_NAME: &str = r"\\.\pipe\wrapd-audit-note";

/// The only note kind (15.9).
pub const KIND_RETENTION: &str = "retention";

/// Longest request line the service reads.
const MAX_REQUEST: usize = 4096;
/// How long the service waits for a connected client's request.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the CLI retries while every pipe instance is busy.
const BUSY_WAIT: Duration = Duration::from_secs(10);
/// `ERROR_PIPE_BUSY`.
const ERROR_PIPE_BUSY: i32 = 231;
/// `SECURITY_IDENTIFICATION`: the service may identify the CLI's caller, not impersonate it.
const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;

/// A note, as sent by `wrapd audit-note <kind> <file>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoteRequest {
    /// `retention`.
    pub kind: String,
    /// The bare name of the deleted audit file.
    pub file: String,
}

/// The service's answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoteResponse {
    /// Whether the `rotate` record was written.
    pub ok: bool,
    /// Its `seq`, when `ok`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
    /// Why not, when not `ok`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// The pipe name for a process: [`PIPE_NAME`], or in `--dev` mode a name unique to this process
/// and start (dev instances and tests run side by side).
pub fn pipe_name(dev: bool) -> String {
    static N: AtomicU64 = AtomicU64::new(0);
    if dev {
        format!(
            r"{PIPE_NAME}-dev-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        )
    } else {
        PIPE_NAME.to_owned()
    }
}

/// Validates a note against the audit directory; returns the deleted file's full path.
///
/// # Errors
/// A message for the CLI: unknown kind, not an audit file name, or the file still exists.
pub fn check(audit_dir: &Path, req: &NoteRequest) -> Result<PathBuf, String> {
    if req.kind != KIND_RETENTION {
        return Err(format!(
            "unknown note kind {:?}; the only kind is {KIND_RETENTION:?}",
            req.kind
        ));
    }
    if !crate::audit::is_log_file_name(&req.file) {
        return Err(format!(
            "{:?} is not an audit file name (wrap-YYYYMMDD.jsonl or wrap-YYYYMMDD-<n>.jsonl)",
            req.file
        ));
    }
    let path = audit_dir.join(&req.file);
    match std::fs::symlink_metadata(&path) {
        Ok(_) => Err(format!(
            "{} still exists; a retention note names a file that was deleted",
            path.display()
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(path),
        Err(e) => Err(format!("checking {}: {e}", path.display())),
    }
}

/// Starts the note listener on `name` until `stop`. `owner` is the service's token user. The
/// first instance is created before this returns, so a name already taken by another process is
/// reported here.
///
/// # Errors
/// Returns an error if the pipe's security descriptor or first instance cannot be created.
pub fn start(
    audit: Arc<AuditLog>,
    name: String,
    owner: &Sid,
    stop: CancellationToken,
) -> io::Result<()> {
    let mut clients = vec![Sid::system(), Sid::administrators()];
    match sid::lookup_account(crate::install::AUDIT_OPERATORS) {
        Ok(s) => clients.push(s),
        Err(e) => tracing::debug!(
            group = crate::install::AUDIT_OPERATORS,
            error = %e,
            "group not found; audit-note open to SYSTEM and Administrators only"
        ),
    }
    let sec = Arc::new(PipeSecurity::new(owner, &clients)?);
    let mut server = notepipe::create_server(&name, true, &sec)?;
    tokio::spawn(async move {
        loop {
            let connected = tokio::select! {
                () = stop.cancelled() => break,
                r = server.connect() => r,
            };
            let next = match notepipe::create_server(&name, false, &sec) {
                Ok(s) => s,
                Err(e) => {
                    tracing::error!(pipe = %name, error = %e, "audit-note pipe: no new instance; listener stops");
                    break;
                }
            };
            let conn = std::mem::replace(&mut server, next);
            match connected {
                Ok(()) => {
                    let audit = Arc::clone(&audit);
                    let stop = stop.clone();
                    tokio::spawn(async move { serve(conn, &audit, &stop).await });
                }
                Err(e) => tracing::debug!(error = %e, "audit-note pipe connect"),
            }
        }
    });
    Ok(())
}

/// Answers one connection.
async fn serve(mut conn: NamedPipeServer, audit: &Arc<AuditLog>, stop: &CancellationToken) {
    let pid = notepipe::client_pid(&conn).ok();
    let resp = match tokio::time::timeout(REQUEST_TIMEOUT, read_line(&mut conn)).await {
        Err(_) => Err("no request within 5 s".to_owned()),
        Ok(Err(e)) => Err(format!("reading the request: {e}")),
        Ok(Ok(line)) => match serde_json::from_slice::<NoteRequest>(&line) {
            Err(e) => Err(format!("malformed request: {e}")),
            Ok(req) => apply(audit, &req, stop).await,
        },
    };
    let resp = match resp {
        Ok(seq) => {
            tracing::info!(client_pid = ?pid, seq, "audit-note: retention rotate record written");
            NoteResponse {
                ok: true,
                seq: Some(seq),
                error: None,
            }
        }
        Err(error) => {
            tracing::warn!(client_pid = ?pid, %error, "audit-note refused");
            NoteResponse {
                ok: false,
                seq: None,
                error: Some(error),
            }
        }
    };
    let mut line = serde_json::to_vec(&resp).unwrap_or_default();
    line.push(b'\n');
    if conn.write_all(&line).await.is_ok() {
        // DisconnectNamedPipe would discard what the client has not read yet, so wait for the
        // client to close its end after reading the answer, then just drop ours.
        let mut rest = [0u8; 64];
        let _ = tokio::time::timeout(REQUEST_TIMEOUT, async {
            while matches!(conn.read(&mut rest).await, Ok(n) if n > 0) {}
        })
        .await;
    }
}

/// Reads one `\n`-terminated line (or up to EOF), at most [`MAX_REQUEST`] bytes.
async fn read_line(conn: &mut NamedPipeServer) -> io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 512];
    loop {
        let n = conn.read(&mut chunk).await?;
        if n == 0 {
            return Ok(buf);
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(i) = buf.iter().position(|b| *b == b'\n') {
            buf.truncate(i);
            return Ok(buf);
        }
        if buf.len() > MAX_REQUEST {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "request too long",
            ));
        }
    }
}

/// Validates a note and appends its `rotate` record.
async fn apply(
    audit: &Arc<AuditLog>,
    req: &NoteRequest,
    stop: &CancellationToken,
) -> Result<u64, String> {
    let path = check(audit.dir(), req)?;
    // After STOP the final seal must stay the last record (16.10 step 7).
    if stop.is_cancelled() {
        return Err("the service is stopping; run the note again after it restarts".to_owned());
    }
    let audit = Arc::clone(audit);
    let record = Record::Rotate(Rotate {
        reason: RotateReason::Retention,
        file: path.display().to_string(),
        next_file: None,
    });
    tokio::task::spawn_blocking(move || audit.append(record))
        .await
        .map_err(|e| format!("audit task: {e}"))?
        .map_err(|e| format!("writing the rotate record: {e}"))
}

/// The process id of the running `wrapd` service; `None` when no such service is installed
/// (console mode).
///
/// # Errors
/// Returns an error if the service is installed but not running, or the SCM cannot be queried.
pub fn service_pid() -> anyhow::Result<Option<u32>> {
    use windows_service::service::{ServiceAccess, ServiceState};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    let scm = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .context("connecting to the Service Control Manager")?;
    let Ok(svc) = scm.open_service(
        crate::win::service::SERVICE_NAME,
        ServiceAccess::QUERY_STATUS,
    ) else {
        return Ok(None);
    };
    let status = svc.query_status().context("querying the wrapd service")?;
    if status.current_state != ServiceState::Running {
        bail!(
            "the wrapd service is {:?}, not running; the note cannot be recorded",
            status.current_state
        );
    }
    Ok(status.process_id)
}

/// Sends `req` to the service on `name` and returns the `seq` of the `rotate` record. With
/// `expect_server`, the pipe's server process must have that id.
///
/// # Errors
/// Returns an error if the pipe cannot be opened, belongs to another process, or the service
/// refuses the note.
pub fn send(name: &str, req: &NoteRequest, expect_server: Option<u32>) -> anyhow::Result<u64> {
    let deadline = Instant::now() + BUSY_WAIT;
    let mut pipe = loop {
        match OpenOptions::new()
            .access_mode(CLIENT_ACCESS)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(name)
        {
            Ok(f) => break f,
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                bail!("{name} does not exist: wrapd is not running")
            }
            Err(e) => return Err(e).with_context(|| format!("opening {name}")),
        }
    };
    if let Some(want) = expect_server {
        let got = notepipe::server_pid(&pipe).context("server process of the pipe")?;
        if got != want {
            bail!("{name} is served by process {got}, not the wrapd service (process {want}); nothing sent");
        }
    }
    let mut line = serde_json::to_vec(req)?;
    line.push(b'\n');
    pipe.write_all(&line).context("sending the note")?;
    // One line back; the service waits for this end to close before it closes its own.
    let mut answer = Vec::new();
    let mut chunk = [0u8; 512];
    let end = loop {
        let n = pipe.read(&mut chunk).context("reading the answer")?;
        if n == 0 {
            bail!("wrapd closed the pipe without answering");
        }
        answer.extend_from_slice(&chunk[..n]);
        if let Some(i) = answer.iter().position(|b| *b == b'\n') {
            break i;
        }
        if answer.len() > MAX_REQUEST {
            bail!("answer from wrapd too long");
        }
    };
    drop(pipe);
    let resp: NoteResponse =
        serde_json::from_slice(&answer[..end]).context("malformed answer from wrapd")?;
    match (resp.ok, resp.seq) {
        (true, Some(seq)) => Ok(seq),
        _ => bail!(
            "wrapd refused the note: {}",
            resp.error.unwrap_or_else(|| "no reason given".to_owned())
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(kind: &str, file: &str) -> NoteRequest {
        NoteRequest {
            kind: kind.to_owned(),
            file: file.to_owned(),
        }
    }

    #[test]
    fn check_accepts_only_deleted_audit_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("wrap-20260101.jsonl"), b"").expect("file");
        assert_eq!(
            check(dir.path(), &req("retention", "wrap-20251231.jsonl")),
            Ok(dir.path().join("wrap-20251231.jsonl"))
        );
        assert!(check(dir.path(), &req("retention", "wrap-20251231-2.jsonl")).is_ok());
        let still = check(dir.path(), &req("retention", "wrap-20260101.jsonl"));
        assert!(still.is_err_and(|e| e.contains("still exists")));
        for bad in [
            "wrap-2025123.jsonl",
            "..\\wrap-20251231.jsonl",
            "wrap-20251231.jsonl\\..\\x",
            "C:\\wrap-20251231.jsonl",
            "policy.toml",
            "",
        ] {
            let r = check(dir.path(), &req("retention", bad));
            assert!(
                r.is_err_and(|e| e.contains("not an audit file name")),
                "{bad}"
            );
        }
        assert!(check(dir.path(), &req("rotate", "wrap-20251231.jsonl"))
            .is_err_and(|e| e.contains("unknown note kind")));
    }

    #[test]
    fn dev_pipe_names_are_unique() {
        assert_eq!(pipe_name(false), PIPE_NAME);
        assert_ne!(pipe_name(true), pipe_name(true));
    }
}
