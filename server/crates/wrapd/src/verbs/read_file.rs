//! `read_file` (PROTOCOL.md 9.5): canonicalised and read under impersonation of the session file
//! identity (13.4, 16.4), streamed as `chunk` events and closed by `done`.

use std::fs::File;
use std::io;
use std::os::windows::fs::FileExt;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;
use wrap_proto::envelope::{Envelope, ErrorCode, ErrorObject, Evt};
use wrap_proto::messages::{ChunkEvt, DoneEvt, ReadFileReq, ReadFileRes};

use super::{blocking, req_id, Reply};
use crate::app::AppContext;
use crate::authz::{self, Roots};
use crate::pathrules::PathUse;
use crate::session::{Connection, Session};
use crate::win::handle::HandleExt;
use crate::win::{impersonate, paths};

/// Chunks read ahead of the connection.
const READ_AHEAD: usize = 4;

/// `read_file`.
pub async fn handle(
    ctx: &Arc<AppContext>,
    sess: &Arc<Session>,
    conn: &Arc<Connection>,
    env: &Envelope,
) -> Reply {
    let req: ReadFileReq = env.body_as()?;
    let max_chunk = ctx
        .config
        .limits
        .max_payload
        .min(wrap_proto::limits::READ_FILE_CHUNK_BYTES_MAX);
    if req.chunk_bytes == 0 || req.chunk_bytes > max_chunk {
        return Err(ErrorObject::new(
            ErrorCode::BadRequest,
            format!("chunk_bytes must be in 1..{max_chunk}"),
        ));
    }
    let rule = &sess.rule.rule;
    let roots = Roots {
        read: &rule.read_roots,
        write: &[],
        scratch: &sess.scratch_root,
    };
    let op_timeout = Duration::from_millis(ctx.config.limits.host_op_timeout_ms);
    let resolved = tokio::time::timeout(
        op_timeout,
        authz::canonicalize(
            &req.path,
            PathUse::ReadFile,
            roots,
            Arc::clone(&sess.file_identity),
        ),
    )
    .await
    .map_err(|_| ErrorObject::new(ErrorCode::Timeout, "the file could not be opened in time"))??;
    let handle = resolved
        .handle
        .ok_or_else(|| ErrorObject::new(ErrorCode::Internal, "no handle from canonicalisation"))?;
    let (info, handle) = blocking(move || {
        let info = paths::file_info(handle.as_win32())
            .map_err(|e| ErrorObject::new(ErrorCode::Internal, format!("file information: {e}")))?;
        Ok((info, handle))
    })
    .await?;
    if info.is_dir {
        return Err(ErrorObject::new(
            ErrorCode::PathDenied,
            "the path is a directory",
        ));
    }
    let offset = req.offset.min(info.size);
    let available = info.size - offset;
    let length = req.length.map_or(available, |l| l.min(available));
    let res = ReadFileRes {
        path: resolved.path.display.clone(),
        size: info.size,
        mtime_ms: info.mtime_ms,
        offset,
        length,
    };
    conn.respond(
        env,
        Ok(serde_json::to_value(&res).unwrap_or_else(|_| json!({}))),
    )
    .await;

    // Events: the reads run on one impersonating thread through the authorization handle.
    let id = req_id(env);
    let conn = Arc::clone(conn);
    let token = Arc::clone(&sess.file_identity);
    let chunk = u64::from(req.chunk_bytes);
    tokio::spawn(async move {
        let _stream = conn.stream_started();
        let (tx, mut rx) = mpsc::channel::<io::Result<(u64, Bytes)>>(READ_AHEAD);
        let reader = impersonate::impersonated(token, move || -> io::Result<()> {
            let file = File::from(handle);
            let mut pos = offset;
            let end = offset + length;
            while pos < end {
                let n = usize::try_from(chunk.min(end - pos)).unwrap_or(usize::MAX);
                let mut buf = vec![0u8; n];
                let mut filled = 0usize;
                while filled < n {
                    match file.seek_read(&mut buf[filled..], pos + filled as u64) {
                        Ok(0) => break,
                        Ok(k) => filled += k,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                        Err(e) => {
                            let _ = tx.blocking_send(Err(e));
                            return Ok(());
                        }
                    }
                }
                if filled == 0 {
                    break;
                }
                buf.truncate(filled);
                if tx.blocking_send(Ok((pos, Bytes::from(buf)))).is_err() {
                    return Ok(());
                }
                pos += filled as u64;
            }
            Ok(())
        });
        let reader = tokio::spawn(reader);
        let mut hasher = Sha256::new();
        let mut seq = 0u64;
        let mut bytes = 0u64;
        let mut error = None;
        while let Some(item) = rx.recv().await {
            match item {
                Ok((off, data)) => {
                    seq += 1;
                    hasher.update(&data);
                    bytes += data.len() as u64;
                    let body = serde_json::to_value(ChunkEvt { seq, offset: off })
                        .unwrap_or_else(|_| json!({}));
                    let ev = Envelope::evt("read_file", Some(id), conn.sid(), Evt::Chunk, body);
                    if conn.send(ev, data).await.is_err() {
                        return;
                    }
                }
                Err(e) => {
                    error = Some(ErrorObject::new(
                        ErrorCode::Internal,
                        format!("read failed: {e}"),
                    ));
                    break;
                }
            }
        }
        drop(rx);
        if let Ok(Err(e)) = reader.await {
            error.get_or_insert_with(|| {
                ErrorObject::new(ErrorCode::Internal, format!("read failed: {e}"))
            });
        }
        let done = DoneEvt {
            bytes,
            sha256: hex::encode(hasher.finalize()),
            last_seq: seq,
            error,
        };
        let ev = Envelope::evt(
            "read_file",
            Some(id),
            conn.sid(),
            Evt::Done,
            serde_json::to_value(&done).unwrap_or_else(|_| json!({})),
        );
        let _ = conn.send(ev, Bytes::new()).await;
    });
    Ok(None)
}
