//! `write_file` (PROTOCOL.md 9.6): chunked transfers grouped by `write_id`, staged in a share-0
//! temporary file in the target's canonical parent directory, committed atomically on `final`.
//! All file I/O runs under impersonation of the session file identity (13.4, 16.4).

use std::fs::File;
use std::io;
use std::os::windows::fs::FileExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use parking_lot::Mutex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::time::Instant;
use windows::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE};
use windows::Win32::Storage::FileSystem::{
    CREATE_NEW, DELETE, FILE_APPEND_DATA, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_NONE, OPEN_ALWAYS, SYNCHRONIZE,
};
use wrap_proto::canonical::{arg_digest, sha256_hex};
use wrap_proto::envelope::{Envelope, ErrorCode, ErrorObject};
use wrap_proto::ids::RequestId;
use wrap_proto::messages::{QuotaEnforcement, WriteFileReq, WriteFileRes, WriteMode};

use super::{
    admit, answer_retry, audit_request, blocking, finish, lookup, req_id, Admitted, Reply,
};
use crate::app::AppContext;
use crate::audit::{PayloadSummary, RequestArgs};
use crate::authz::{self, Roots};
use crate::ledger::ChunkInfo;
use crate::pathrules::{CanonicalPath, PathUse};
use crate::session::{Connection, Session};
use crate::win::handle::{HandleExt, OwnedHandle};
use crate::win::{impersonate, paths};

/// `ERROR_FILE_EXISTS` / `ERROR_ALREADY_EXISTS`.
const EXISTS_CODES: [i32; 2] = [80, 183];

fn err(code: ErrorCode, msg: impl Into<String>) -> ErrorObject {
    ErrorObject::new(code, msg)
}

/// Maps an I/O failure of a transfer to the 7.7 code.
fn io_error(e: &io::Error, what: &str) -> ErrorObject {
    match e.raw_os_error() {
        Some(5) => err(ErrorCode::PathDenied, format!("{what}: access denied")),
        Some(2 | 3) => err(ErrorCode::NotFound, format!("{what}: not found")),
        Some(c) if EXISTS_CODES.contains(&c) => {
            err(ErrorCode::Exists, format!("{what}: the target exists"))
        }
        _ => err(ErrorCode::Internal, format!("{what}: {e}")),
    }
}

/// Live state of one `write_id` (9.6 "Host state per write_id").
#[derive(Debug)]
pub struct Transfer {
    /// The transfer id.
    pub write_id: RequestId,
    /// The request's `path` string (all chunks must carry the same one).
    pub path_req: String,
    /// The mode (all chunks must carry the same one).
    pub mode: WriteMode,
    /// The canonical target.
    pub target: CanonicalPath,
    /// The temporary file `<name>.<write_id>.wrap-part` in the target's parent.
    pub temp: PathBuf,
    state: Mutex<TransferState>,
    busy: AtomicBool,
}

#[derive(Debug)]
struct TransferState {
    handle: Option<OwnedHandle>,
    committed_offset: u64,
    hasher: Sha256,
    last_activity: Instant,
    discarded: bool,
}

impl Transfer {
    fn try_busy(&self) -> bool {
        !self.busy.swap(true, Ordering::SeqCst)
    }

    fn idle_for(&self) -> Duration {
        self.state.lock().last_activity.elapsed()
    }

    fn committed_offset(&self) -> u64 {
        self.state.lock().committed_offset
    }

    /// Deletes the temporary file (by handle) unless it is in use; marks the transfer discarded.
    fn discard(&self) {
        let mut st = self.state.lock();
        st.discarded = true;
        if let Some(h) = st.handle.take() {
            if let Err(e) = paths::delete_by_handle(h.as_win32()) {
                tracing::warn!(write_id = %self.write_id, error = %e, "temporary file not deleted");
            }
        }
    }
}

struct BusyGuard(Arc<Transfer>);

impl Drop for BusyGuard {
    fn drop(&mut self) {
        self.0.busy.store(false, Ordering::SeqCst);
        self.0.state.lock().last_activity = Instant::now();
    }
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn res_value(r: &WriteFileRes) -> Value {
    serde_json::to_value(r).unwrap_or_else(|_| json!({}))
}

/// `write_file`.
pub async fn handle(
    ctx: &Arc<AppContext>,
    sess: &Arc<Session>,
    conn: &Arc<Connection>,
    env: &Envelope,
    payload: Bytes,
) -> Reply {
    let t0 = Instant::now();
    let req: WriteFileReq = env.body_as()?;
    let id = req_id(env);
    let digest = arg_digest("write_file", &env.body, &payload);
    if let Some(entry) = lookup(ctx, sess, id, &digest).await? {
        return answer_retry(ctx, sess, entry).await.map(Some);
    }
    if req.r#final && req.sha256.is_none() {
        return Err(err(
            ErrorCode::BadRequest,
            "sha256 is required on the final chunk",
        ));
    }
    if req.sha256.as_deref().is_some_and(|s| !is_hex64(s)) {
        return Err(err(
            ErrorCode::BadRequest,
            "sha256 must be 64 lowercase hex characters",
        ));
    }
    let chunk_sha = sha256_hex(&payload);
    let len = payload.len() as u64;

    // Admission (never ledgered): the transfer, the chunk rules of 9.6, the quota.
    let existing = sess.transfers.lock().get(&req.write_id).cloned();
    let (transfer, is_new, target) = match existing {
        Some(t) => {
            if t.path_req != req.path || t.mode != req.mode {
                return Err(err(
                    ErrorCode::IdConflict,
                    "path and mode must match the transfer's first chunk",
                ));
            }
            let target = t.target.clone();
            (Some(t), false, target)
        }
        None => {
            let ledger = Arc::clone(&ctx.ledger);
            let uri = sess.uri.clone();
            let write_id = req.write_id;
            let prior = blocking(move || {
                ledger
                    .chunks_of_transfer(&uri, write_id)
                    .map_err(ErrorObject::from)
            })
            .await?;
            if !prior.is_empty() || req.offset != 0 {
                return Err(err(
                    ErrorCode::NotFound,
                    "write_id discarded or unknown: start a new write_id",
                ));
            }
            let rule = &sess.rule.rule;
            let roots = Roots {
                read: &[],
                write: &rule.write_roots,
                scratch: &sess.scratch_root,
            };
            let op_timeout = Duration::from_millis(ctx.config.limits.host_op_timeout_ms);
            let resolved = tokio::time::timeout(
                op_timeout,
                authz::canonicalize(
                    &req.path,
                    PathUse::WriteFileTarget,
                    roots,
                    Arc::clone(&sess.file_identity),
                ),
            )
            .await
            .map_err(|_| {
                err(
                    ErrorCode::Timeout,
                    "the target directory could not be opened in time",
                )
            })??;
            drop(resolved.handle);
            (None, true, resolved.path)
        }
    };
    let _busy = match &transfer {
        Some(t) => {
            if !t.try_busy() {
                return Err(err(
                    ErrorCode::Busy,
                    "a previous chunk of this write_id is still being written",
                ));
            }
            Some(BusyGuard(Arc::clone(t)))
        }
        None => None,
    };
    if let Some(t) = &transfer {
        let co = t.committed_offset();
        if req.offset > co {
            return Err(err(
                ErrorCode::OutOfOrder,
                format!("offset {} is past committed_offset {co}", req.offset),
            ));
        }
        if req.offset < co {
            // A duplicate of an accepted chunk is acknowledged without rewriting (9.6).
            let ledger = Arc::clone(&ctx.ledger);
            let uri = sess.uri.clone();
            let write_id = req.write_id;
            let chunks = blocking(move || {
                ledger
                    .chunks_of_transfer(&uri, write_id)
                    .map_err(ErrorObject::from)
            })
            .await?;
            let dup = chunks
                .iter()
                .any(|c| c.offset == req.offset && c.length == len && c.sha256 == chunk_sha);
            if !dup {
                return Err(err(
                    ErrorCode::IdConflict,
                    "a different chunk was already accepted at this offset",
                ));
            }
            let body = res_value(&WriteFileRes {
                bytes_written: 0,
                committed_offset: co,
                committed: false,
                sha256: None,
                path: target.display.clone(),
            });
            let _live = match admit(ctx, sess, conn, id, "write_file", &digest).await? {
                Admitted::Fresh(g) => g,
                Admitted::Existing(entry) => return answer_retry(ctx, sess, entry).await.map(Some),
            };
            audit_write(ctx, sess, conn, env, &req, &target, &payload).await?;
            return finish(ctx, sess, conn, env, Ok(body), len, t0).await;
        }
    }
    if sess.quota_enforced == QuotaEnforcement::Advisory {
        let quota = sess.rule.rule.limits.scratch_quota_bytes;
        let staged: u64 = sess
            .transfers
            .lock()
            .values()
            .map(|t| t.committed_offset())
            .sum();
        let planned = if is_new {
            req.total_size.unwrap_or(len).max(len)
        } else {
            len
        };
        let metered = sess
            .quota_walked
            .load(Ordering::Relaxed)
            .saturating_add(staged)
            .saturating_add(planned);
        if metered > quota {
            return Err(err(
                ErrorCode::QuotaExceeded,
                "the scratch quota would be exceeded by this chunk",
            ));
        }
    }

    // 10.4 steps 2-3.
    let _live = match admit(ctx, sess, conn, id, "write_file", &digest).await? {
        Admitted::Fresh(g) => g,
        Admitted::Existing(entry) => return answer_retry(ctx, sess, entry).await.map(Some),
    };
    if let Err(e) = audit_write(ctx, sess, conn, env, &req, &target, &payload).await {
        return finish(ctx, sess, conn, env, Err(e), len, t0).await;
    }

    // Step 4.
    let outcome = side_effect(ctx, sess, &req, id, transfer, target, payload, chunk_sha).await;
    finish(ctx, sess, conn, env, outcome, len, t0).await
}

async fn audit_write(
    ctx: &Arc<AppContext>,
    sess: &Arc<Session>,
    conn: &Arc<Connection>,
    env: &Envelope,
    req: &WriteFileReq,
    target: &CanonicalPath,
    payload: &[u8],
) -> Result<(), ErrorObject> {
    let args = RequestArgs::WriteFile {
        path: target.display.clone(),
        mode: req.mode,
        write_id: req.write_id,
        offset: req.offset,
        is_final: req.r#final,
        payload: PayloadSummary::of(payload),
    };
    audit_request(ctx, sess, conn, env, args).await
}

fn temp_name(target: &CanonicalPath, write_id: RequestId) -> Option<PathBuf> {
    let name = target.final_component.as_deref()?;
    let parent = target.display.rsplit_once('\\').map(|(p, _)| p)?;
    let parent = if parent.ends_with(':') {
        format!("{parent}\\")
    } else {
        parent.to_owned()
    };
    let display = format!(
        "{}\\{name}.{write_id}.wrap-part",
        parent.trim_end_matches('\\')
    );
    Some(crate::pathrules::to_verbatim(&display))
}

#[allow(clippy::too_many_arguments)]
async fn side_effect(
    ctx: &Arc<AppContext>,
    sess: &Arc<Session>,
    req: &WriteFileReq,
    id: RequestId,
    transfer: Option<Arc<Transfer>>,
    target: CanonicalPath,
    payload: Bytes,
    chunk_sha: String,
) -> Result<Value, ErrorObject> {
    let token = Arc::clone(&sess.file_identity);
    let (transfer, _busy, first) = match transfer {
        Some(t) => (t, None, false),
        None => {
            let temp = temp_name(&target, req.write_id)
                .ok_or_else(|| err(ErrorCode::BadRequest, "invalid target path"))?;
            let tp = temp.clone();
            let h = impersonate::impersonated(Arc::clone(&token), move || {
                paths::create_file(
                    &tp,
                    GENERIC_READ.0 | GENERIC_WRITE.0 | DELETE.0,
                    FILE_SHARE_NONE,
                    CREATE_NEW,
                    FILE_ATTRIBUTE_HIDDEN,
                )
            })
            .await
            .map_err(|e| io_error(&e, "temporary file"))?;
            let temp_display = crate::pathrules::strip_verbatim(&temp.to_string_lossy());
            let ledger = Arc::clone(&ctx.ledger);
            let uri = sess.uri.clone();
            let write_id = req.write_id;
            let sid = sess.sid;
            let td = temp_display.clone();
            if let Err(e) = blocking(move || {
                ledger
                    .open_transfer(&uri, write_id, sid, &td)
                    .map_err(ErrorObject::from)
            })
            .await
            {
                let _ = paths::delete_by_handle(h.as_win32());
                return Err(e);
            }
            let t = Arc::new(Transfer {
                write_id: req.write_id,
                path_req: req.path.clone(),
                mode: req.mode,
                target: target.clone(),
                temp,
                state: Mutex::new(TransferState {
                    handle: Some(h),
                    committed_offset: 0,
                    hasher: Sha256::new(),
                    last_activity: Instant::now(),
                    discarded: false,
                }),
                busy: AtomicBool::new(true),
            });
            sess.transfers.lock().insert(req.write_id, Arc::clone(&t));
            let guard = BusyGuard(Arc::clone(&t));
            (t, Some(guard), true)
        }
    };

    // The chunk, through the transfer's own handle.
    let handle = transfer
        .state
        .lock()
        .handle
        .take()
        .ok_or_else(|| err(ErrorCode::Cancelled, "the transfer was discarded"))?;
    let offset = req.offset;
    let data = payload.clone();
    let written =
        impersonate::impersonated(Arc::clone(&token), move || -> io::Result<OwnedHandle> {
            let file = File::from(handle);
            let mut done = 0usize;
            while done < data.len() {
                let n = file.seek_write(&data[done..], offset + done as u64)?;
                if n == 0 {
                    return Err(io::Error::from(io::ErrorKind::WriteZero));
                }
                done += n;
            }
            Ok(OwnedHandle::from(file))
        })
        .await;
    let handle = match written {
        Ok(h) => h,
        Err(e) => {
            discard_one(ctx, sess, &transfer).await;
            return Err(io_error(&e, "chunk write"));
        }
    };
    {
        let mut st = transfer.state.lock();
        if st.discarded {
            drop(st);
            let _ = paths::delete_by_handle(handle.as_win32());
            return Err(err(
                ErrorCode::Cancelled,
                "the transfer was discarded while the chunk was written",
            ));
        }
        st.hasher.update(&payload);
        st.committed_offset += payload.len() as u64;
        st.handle = Some(handle);
        st.last_activity = Instant::now();
    }
    let ledger = Arc::clone(&ctx.ledger);
    let uri = sess.uri.clone();
    let chunk = ChunkInfo {
        write_id: req.write_id,
        offset: req.offset,
        length: payload.len() as u64,
        sha256: chunk_sha,
        temp_path: first
            .then(|| crate::pathrules::strip_verbatim(&transfer.temp.to_string_lossy())),
        is_final: req.r#final,
    };
    blocking(move || ledger.set_chunk(&uri, id, chunk).map_err(ErrorObject::from)).await?;
    let committed_offset = transfer.committed_offset();
    if !req.r#final {
        return Ok(res_value(&WriteFileRes {
            bytes_written: payload.len() as u64,
            committed_offset,
            committed: false,
            sha256: None,
            path: target.display.clone(),
        }));
    }
    let hash = commit(
        ctx,
        sess,
        &transfer,
        req.sha256.as_deref().unwrap_or_default(),
    )
    .await?;
    Ok(res_value(&WriteFileRes {
        bytes_written: payload.len() as u64,
        committed_offset,
        committed: true,
        sha256: Some(hash),
        path: target.display.clone(),
    }))
}

/// 9.6 "On final": verify the content through the transfer's own handle, then rename (or
/// append) and delete the temporary file. Any failure discards the transfer.
async fn commit(
    ctx: &Arc<AppContext>,
    sess: &Arc<Session>,
    transfer: &Arc<Transfer>,
    expected: &str,
) -> Result<String, ErrorObject> {
    let running = {
        let st = transfer.state.lock();
        hex::encode(st.hasher.clone().finalize())
    };
    let handle = transfer
        .state
        .lock()
        .handle
        .take()
        .ok_or_else(|| err(ErrorCode::Cancelled, "the transfer was discarded"))?;
    let mode = transfer.mode;
    let target = transfer.target.verbatim.clone();
    let expected = expected.to_owned();
    let token = Arc::clone(&sess.file_identity);
    let outcome = impersonate::impersonated(
        token,
        move || -> io::Result<Result<String, (ErrorObject, OwnedHandle)>> {
            // Re-read the whole temporary file through its own handle (9.6).
            let file = File::from(handle);
            let mut content = Vec::new();
            let mut pos = 0u64;
            let mut buf = vec![0u8; 1 << 20];
            loop {
                let n = file.seek_read(&mut buf, pos)?;
                if n == 0 {
                    break;
                }
                content.extend_from_slice(&buf[..n]);
                pos += n as u64;
            }
            let h = OwnedHandle::from(file);
            let reread = sha256_hex(&content);
            if reread != running || reread != expected {
                return Ok(Err((
                    err(
                        ErrorCode::BadRequest,
                        "content hash mismatch: the transfer is discarded",
                    ),
                    h,
                )));
            }
            paths::flush(h.as_win32())?;
            match mode {
                WriteMode::CreateNew | WriteMode::Overwrite => {
                    // The rename keeps the attributes of the temporary file.
                    if let Err(e) = paths::clear_hidden(h.as_win32()) {
                        return Ok(Err((io_error(&e, "file attributes"), h)));
                    }
                    if mode == WriteMode::CreateNew {
                        // Exclusive claim of the target (9.6).
                        match paths::create_file(
                            &target,
                            GENERIC_WRITE.0 | FILE_READ_ATTRIBUTES.0 | SYNCHRONIZE.0,
                            FILE_SHARE_NONE,
                            CREATE_NEW,
                            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                        ) {
                            Ok(claim) => drop(claim),
                            Err(e) => return Ok(Err((io_error(&e, "target"), h))),
                        }
                    }
                    if let Err(e) = paths::rename_by_handle(h.as_win32(), &target, true) {
                        return Ok(Err((io_error(&e, "commit rename"), h)));
                    }
                    drop(h);
                }
                WriteMode::Append => {
                    let t = match paths::create_file(
                        &target,
                        FILE_APPEND_DATA.0 | FILE_READ_ATTRIBUTES.0 | SYNCHRONIZE.0,
                        FILE_SHARE_NONE,
                        OPEN_ALWAYS,
                        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                    ) {
                        Ok(t) => t,
                        Err(e) => return Ok(Err((io_error(&e, "append target"), h))),
                    };
                    if paths::handle_is_reparse_point(t.as_win32())? {
                        return Ok(Err((
                            err(
                                ErrorCode::PathDenied,
                                "the append target is a reparse point",
                            ),
                            h,
                        )));
                    }
                    let mut tf = File::from(t);
                    std::io::Write::write_all(&mut tf, &content)?;
                    let t = OwnedHandle::from(tf);
                    paths::flush(t.as_win32())?;
                    drop(t);
                    paths::delete_by_handle(h.as_win32())?;
                    drop(h);
                }
            }
            Ok(Ok(reread))
        },
    )
    .await;
    match outcome {
        Ok(Ok(hash)) => {
            let ledger = Arc::clone(&ctx.ledger);
            let uri = sess.uri.clone();
            let write_id = transfer.write_id;
            blocking(move || {
                ledger
                    .commit_transfer(&uri, write_id)
                    .map_err(ErrorObject::from)
            })
            .await?;
            sess.transfers.lock().remove(&transfer.write_id);
            tracing::info!(write_id = %transfer.write_id, "write_file committed");
            Ok(hash)
        }
        Ok(Err((e, h))) => {
            transfer.state.lock().handle = Some(h);
            discard_one(ctx, sess, transfer).await;
            Err(e)
        }
        Err(e) => {
            discard_one(ctx, sess, transfer).await;
            Err(io_error(&e, "commit"))
        }
    }
}

/// Discards one transfer (9.6): the temporary file goes, the non-committed chunk entries become
/// `failed`/`not_found`.
async fn discard_one(ctx: &Arc<AppContext>, sess: &Arc<Session>, t: &Arc<Transfer>) {
    t.discard();
    sess.transfers.lock().remove(&t.write_id);
    let ledger = Arc::clone(&ctx.ledger);
    let uri = sess.uri.clone();
    let write_id = t.write_id;
    if let Err(e) = blocking(move || {
        ledger
            .discard_transfer(&uri, write_id)
            .map_err(ErrorObject::from)
    })
    .await
    {
        tracing::error!(%write_id, error = %e.message, "ledger discard failed");
    }
}

/// Discards transfers idle for `write_idle_timeout_ms` (9.6).
pub async fn expire_idle(ctx: &Arc<AppContext>, sess: &Arc<Session>) {
    let limit = Duration::from_millis(ctx.config.limits.write_idle_timeout_ms);
    let idle: Vec<Arc<Transfer>> = sess
        .transfers
        .lock()
        .values()
        .filter(|t| !t.busy.load(Ordering::SeqCst) && t.idle_for() >= limit)
        .cloned()
        .collect();
    for t in idle {
        tracing::info!(write_id = %t.write_id, "write_file transfer idle; discarded");
        discard_one(ctx, sess, &t).await;
    }
}

/// 8.6 step 5: every transfer of the session is discarded.
pub async fn discard_session(ctx: &Arc<AppContext>, sess: &Arc<Session>) {
    let all: Vec<Arc<Transfer>> = sess.transfers.lock().values().cloned().collect();
    for t in all {
        discard_one(ctx, sess, &t).await;
    }
    let ledger = Arc::clone(&ctx.ledger);
    let sid = sess.sid;
    let left = blocking(move || {
        let mut paths_left = Vec::new();
        for (uri, write_id) in ledger
            .transfers_of_session(sid)
            .map_err(ErrorObject::from)?
        {
            paths_left.extend(
                ledger
                    .discard_transfer(&uri, write_id)
                    .map_err(ErrorObject::from)?,
            );
        }
        Ok(paths_left)
    })
    .await;
    if let Ok(paths_left) = left {
        for p in paths_left {
            let _ = std::fs::remove_file(crate::pathrules::to_verbatim(&p));
        }
    }
}
