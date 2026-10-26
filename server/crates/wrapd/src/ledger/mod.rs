//! The idempotency ledger (`docs/PROTOCOL.md` section 10): a host-global, durable redb store
//! keyed by (principal URI, request id) that makes every ledgered verb run at most once and lets
//! a retry learn its outcome.
//!
//! The write-ahead API follows 10.4: [`Ledger::admit`] writes `received` durably before any side
//! effect; [`Ledger::mark_running`], [`Ledger::complete`] and [`Ledger::fail`] record the later
//! transitions, each as one committed write transaction. The retry decision of 10.5 is taken by
//! [`Ledger::admit`] (lookup first, then the id time window of 7.3). TTL garbage collection
//! (10.6), crash reconciliation (10.7) and `write_id` transfer discard (9.6) live in
//! [`reconcile`]. Every method blocks on file I/O (redb commits durably); callers on the tokio
//! runtime wrap them in `spawn_blocking`.

mod reconcile;
mod schema;
#[cfg(test)]
mod tests;

use std::path::{Path, PathBuf};

use redb::{Database, ReadableTable};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use wrap_proto::envelope::{ErrorCode, ErrorObject};
use wrap_proto::ids::{RequestId, Sid};
use wrap_proto::limits;
use wrap_proto::uri::WrapUri;

pub use reconcile::{GcReport, ReconcileReport};
use schema::{
    chunk_key, entry_key, write_key, WriteRow, BY_TIME, CHUNKS, DB_FILE, ENTRIES, META,
    META_LAST_CLEAN_STOP, META_SCHEMA_VERSION, SCHEMA_VERSION, WRITES,
};

/// The exit code of a job terminated by the host or reconciled after a restart: `0xC000013A`
/// (`STATUS_CONTROL_C_EXIT`, 9.2 `exit_code`, 10.7, 16.10 step 4).
pub const HOST_TERMINATED_EXIT_CODE: u32 = 0xC000_013A;

/// The state of a ledger entry (10.2 `state`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// Written before the side effect (10.4 step 2); a retry with no live processing is `unknown_outcome`.
    Received,
    /// `execute` only: `CreateProcess` returned and the process is in both jobs (10.4 step 5).
    Running,
    /// A terminal success `res` is stored; for `execute`, an exit object exists whatever its reason.
    Completed,
    /// A terminal error `res` is stored (a failed spawn, a discarded `write_file` chunk, 9.6).
    Failed,
    /// Reserved: the outcome can never be learned; a retry is `unknown_outcome` (10.5).
    Unknown,
}

/// The chunk bookkeeping of a `write_file` entry (10.2 `result`, 9.6 "Host state per `write_id`").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkInfo {
    /// The transfer this chunk belongs to.
    pub write_id: RequestId,
    /// Offset of the chunk within the content being sent.
    pub offset: u64,
    /// Payload length of the chunk.
    pub length: u64,
    /// SHA-256 of the chunk payload; a duplicate is matched against it without re-reading the file (9.6).
    pub sha256: String,
    /// The temporary file, recorded on the first chunk of a `write_id` only (9.6 "Cleanup").
    pub temp_path: Option<String>,
    /// The request carried `final:true` (9.6). A `final` chunk still `received` at a discard may
    /// already have committed the target (a crash between the rename and the ledger write), so
    /// the discard leaves it `received` and a retry answers `unknown_outcome` (10.5, 10.8)
    /// instead of inviting a second append.
    #[serde(default)]
    pub is_final: bool,
}

/// The terminal `res` of an entry (10.2 `result`): either a success body or an error object.
///
/// For `execute` the body holds the exit object under `"exit"` next to `job_id`, `pid`,
/// `state:"completed"` and `output_evicted` (the `execute` response shape of 9.2).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoredResult {
    /// `true` for a success response.
    pub ok: bool,
    /// The success body (`{}` for an error).
    pub body: Value,
    /// The error object when `ok` is `false`.
    pub err: Option<ErrorObject>,
}

/// One ledger entry (10.2).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    /// The principal that issued the request (key part; never the fingerprint, 10.2).
    pub principal: WrapUri,
    /// The request id (key part).
    pub id: RequestId,
    /// Current state.
    pub state: State,
    /// The verb.
    pub op: String,
    /// The argument digest of 10.2 (`wrap_proto::canonical::arg_digest`).
    pub arg_digest: String,
    /// Host clock when the entry was first written, Unix ms.
    pub received_at: i64,
    /// Host clock of the terminal transition or of the reconciliation (10.7); `None` while
    /// `received`/`running`.
    pub completed_at: Option<i64>,
    /// The terminal result, at most 64 KiB inline (table 18).
    pub result: Option<StoredResult>,
    /// The session that created the entry (audit aid).
    pub sid: Sid,
    /// The connection that created the entry (audit aid).
    pub conn_id: String,
    /// `write_file` chunk bookkeeping (9.6).
    pub chunk: Option<ChunkInfo>,
    /// `execute`: the root process id once `running`.
    pub pid: Option<u32>,
}

/// The outcome of [`Ledger::admit`] (10.5, 7.3).
#[derive(Debug, Clone, PartialEq)]
#[allow(clippy::large_enum_variant)] // `Retry(Entry)` is the INTERFACES.md contract; admissions are short-lived
pub enum Admission {
    /// No entry existed and the id is inside the time window: `received` has been written durably.
    Fresh,
    /// An entry with the same `arg_digest` exists; the caller answers from its state (10.5).
    Retry(Entry),
    /// An entry exists with a different `arg_digest`: `id_conflict`.
    Conflict,
    /// No entry, and the embedded time is older than `ttl − skew_allowance`: `id_too_old`.
    TooOld,
    /// No entry, and the embedded time is more than `skew_allowance` ahead: `id_in_future`.
    InFuture,
}

/// The ledger's timing configuration (table 18 `ledger_ttl_ms`, `skew_allowance_ms`,
/// `output_retention_ms`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LedgerCfg {
    /// Entry lifetime from `received_at` (10.6).
    pub ttl_ms: u64,
    /// Clock skew allowance; the id window is `ttl − skew` behind and `skew` ahead (7.3).
    pub skew_allowance_ms: u64,
    /// How long a completed job's capture is kept after `completed_at` (11.4, 11.7); the GC sweep
    /// reports captures past it.
    pub output_retention_ms: u64,
}

impl Default for LedgerCfg {
    /// The defaults of table 18.
    fn default() -> Self {
        LedgerCfg {
            ttl_ms: limits::LEDGER_TTL_MS,
            skew_allowance_ms: limits::SKEW_ALLOWANCE_MS,
            output_retention_ms: limits::OUTPUT_RETENTION_MS,
        }
    }
}

/// Why a ledger operation failed.
#[derive(Debug, thiserror::Error)]
pub enum LedgerError {
    /// File system failure (directory creation).
    #[error("ledger I/O: {0}")]
    Io(#[from] std::io::Error),
    /// A redb failure: opening the database, a transaction, a table, storage or the durable
    /// commit (boxed: redb's error types are large).
    #[error("ledger database: {0}")]
    Db(Box<redb::Error>),
    /// An entry could not be encoded or decoded.
    #[error("ledger entry encoding: {0}")]
    Json(#[from] serde_json::Error),
    /// No entry exists for the (principal, id) a transition names.
    #[error("no ledger entry for {principal} {id}")]
    NotFound {
        /// The principal.
        principal: WrapUri,
        /// The request id.
        id: RequestId,
    },
    /// No `write_id` row exists for the transfer named.
    #[error("no transfer {write_id} of {principal}")]
    NoTransfer {
        /// The principal.
        principal: WrapUri,
        /// The transfer id.
        write_id: RequestId,
    },
    /// A terminal result exceeds the 64 KiB inline cap of table 18.
    #[error("stored result of {bytes} bytes exceeds the inline cap")]
    ResultTooLarge {
        /// Encoded size of the result.
        bytes: usize,
    },
    /// The database holds a schema this build does not understand.
    #[error("ledger schema version {found} is not {expected}")]
    Schema {
        /// The version found in `meta`.
        found: String,
        /// The version this build writes.
        expected: &'static str,
    },
}

macro_rules! from_redb {
    ($($t:ty),*) => {$(
        impl From<$t> for LedgerError {
            fn from(e: $t) -> Self {
                LedgerError::Db(Box::new(redb::Error::from(e)))
            }
        }
    )*};
}
from_redb!(
    redb::Error,
    redb::DatabaseError,
    redb::TransactionError,
    redb::TableError,
    redb::StorageError,
    redb::CommitError
);

impl From<LedgerError> for ErrorObject {
    /// Every ledger failure is `internal` at the verb boundary (7.7); the message never carries
    /// paths or stored content.
    fn from(e: LedgerError) -> Self {
        tracing::error!(error = %e, "ledger failure");
        ErrorObject::new(ErrorCode::Internal, "ledger failure")
    }
}

/// The ledger (10.2): one redb file under `<data_dir>\ledger`.
pub struct Ledger {
    db: Database,
    path: PathBuf,
}

impl std::fmt::Debug for Ledger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ledger").field("path", &self.path).finish()
    }
}

fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, LedgerError> {
    Ok(serde_json::to_vec(value)?)
}

fn to_i64(ms: u64) -> i64 {
    i64::try_from(ms).unwrap_or(i64::MAX)
}

impl Ledger {
    /// Opens (creating if needed) `<dir>\wrap.redb` (10.2), creates the tables and checks the
    /// schema version.
    pub fn open(dir: &Path) -> Result<Ledger, LedgerError> {
        std::fs::create_dir_all(dir)?;
        let path = dir.join(DB_FILE);
        let db = Database::create(&path)?;
        let txn = db.begin_write()?;
        {
            let _ = txn.open_table(ENTRIES)?;
            let _ = txn.open_table(BY_TIME)?;
            let _ = txn.open_table(WRITES)?;
            let _ = txn.open_table(CHUNKS)?;
            let mut meta = txn.open_table(META)?;
            let found = meta.get(META_SCHEMA_VERSION)?.map(|g| g.value().to_owned());
            match found {
                None => {
                    meta.insert(META_SCHEMA_VERSION, SCHEMA_VERSION)?;
                }
                Some(v) if v == SCHEMA_VERSION => {}
                Some(v) => {
                    return Err(LedgerError::Schema {
                        found: v,
                        expected: SCHEMA_VERSION,
                    });
                }
            }
        }
        txn.commit()?;
        tracing::info!(path = %path.display(), "ledger opened");
        Ok(Ledger { db, path })
    }

    /// The database file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The retry decision of 10.5 followed by the id time window of 7.3.
    ///
    /// The lookup is authoritative and comes first: an existing entry answers `Retry` (same
    /// digest) or `Conflict` (different digest) however old its embedded time. Only when no entry
    /// exists is the embedded time checked against `now − (ttl − skew)` (`TooOld`) and
    /// `now + skew` (`InFuture`); neither is ledgered. Otherwise a `received` entry is written and
    /// committed durably before `Fresh` is returned (10.4 step 2). Lookup and insert share one
    /// write transaction, so two concurrent admissions of the same id cannot both be `Fresh`.
    #[allow(clippy::too_many_arguments)] // the signature is the INTERFACES.md contract
    pub fn admit(
        &self,
        p: &WrapUri,
        id: RequestId,
        op: &str,
        digest: &str,
        sid: Sid,
        conn_id: &str,
        now: i64,
        cfg: &LedgerCfg,
    ) -> Result<Admission, LedgerError> {
        let key = entry_key(p, id);
        let txn = self.db.begin_write()?;
        let (admission, wrote) = {
            let mut entries = txn.open_table(ENTRIES)?;
            let existing = entries.get(key.as_slice())?.map(|g| g.value().to_vec());
            match existing {
                Some(bytes) => {
                    let entry: Entry = serde_json::from_slice(&bytes)?;
                    if entry.arg_digest == digest {
                        (Admission::Retry(entry), false)
                    } else {
                        (Admission::Conflict, false)
                    }
                }
                None => {
                    let t = id.embedded_time_ms();
                    let behind = to_i64(cfg.ttl_ms.saturating_sub(cfg.skew_allowance_ms));
                    let ahead = to_i64(cfg.skew_allowance_ms);
                    if t < now.saturating_sub(behind) {
                        (Admission::TooOld, false)
                    } else if t > now.saturating_add(ahead) {
                        (Admission::InFuture, false)
                    } else {
                        let entry = Entry {
                            principal: p.clone(),
                            id,
                            state: State::Received,
                            op: op.to_owned(),
                            arg_digest: digest.to_owned(),
                            received_at: now,
                            completed_at: None,
                            result: None,
                            sid,
                            conn_id: conn_id.to_owned(),
                            chunk: None,
                            pid: None,
                        };
                        let encoded = encode(&entry)?;
                        entries.insert(key.as_slice(), encoded.as_slice())?;
                        let mut by_time = txn.open_table(BY_TIME)?;
                        by_time.insert((now, key.as_slice()), ())?;
                        (Admission::Fresh, true)
                    }
                }
            }
        };
        if wrote {
            txn.commit()?;
        } else {
            txn.abort()?;
        }
        Ok(admission)
    }

    /// Runs `f` on the stored entry and writes it back in one committed transaction.
    fn update_entry<T>(
        &self,
        p: &WrapUri,
        id: RequestId,
        f: impl FnOnce(&mut Entry) -> Result<T, LedgerError>,
    ) -> Result<T, LedgerError> {
        let key = entry_key(p, id);
        let txn = self.db.begin_write()?;
        let out = {
            let mut entries = txn.open_table(ENTRIES)?;
            let bytes = entries
                .get(key.as_slice())?
                .map(|g| g.value().to_vec())
                .ok_or_else(|| LedgerError::NotFound {
                    principal: p.clone(),
                    id,
                })?;
            let mut entry: Entry = serde_json::from_slice(&bytes)?;
            let out = f(&mut entry)?;
            let encoded = encode(&entry)?;
            entries.insert(key.as_slice(), encoded.as_slice())?;
            out
        };
        txn.commit()?;
        Ok(out)
    }

    /// Records a `write_file` chunk's `(offset, length, sha256)` and, on the first chunk, the
    /// temporary file path (10.2, 9.6), and indexes the entry under its `write_id`.
    pub fn set_chunk(
        &self,
        p: &WrapUri,
        id: RequestId,
        chunk: ChunkInfo,
    ) -> Result<(), LedgerError> {
        let key = entry_key(p, id);
        let ckey = chunk_key(p, chunk.write_id, id);
        let txn = self.db.begin_write()?;
        {
            let mut entries = txn.open_table(ENTRIES)?;
            let bytes = entries
                .get(key.as_slice())?
                .map(|g| g.value().to_vec())
                .ok_or_else(|| LedgerError::NotFound {
                    principal: p.clone(),
                    id,
                })?;
            let mut entry: Entry = serde_json::from_slice(&bytes)?;
            entry.chunk = Some(chunk);
            let encoded = encode(&entry)?;
            entries.insert(key.as_slice(), encoded.as_slice())?;
            let mut chunks = txn.open_table(CHUNKS)?;
            chunks.insert(ckey.as_slice(), ())?;
        }
        txn.commit()?;
        Ok(())
    }

    /// `execute`: the process is in both jobs; the entry becomes `running` with its pid
    /// (10.4 step 5), committed durably.
    pub fn mark_running(&self, p: &WrapUri, id: RequestId, pid: u32) -> Result<(), LedgerError> {
        self.update_entry(p, id, |e| {
            e.state = State::Running;
            e.pid = Some(pid);
            Ok(())
        })
    }

    /// Stores the terminal success result and makes the entry `completed` (10.4 step 6).
    /// The encoded result must fit the 64 KiB inline cap (table 18).
    pub fn complete(
        &self,
        p: &WrapUri,
        id: RequestId,
        result: StoredResult,
        now: i64,
    ) -> Result<(), LedgerError> {
        check_result_size(&result)?;
        self.update_entry(p, id, |e| {
            e.state = State::Completed;
            e.result = Some(result);
            e.completed_at = Some(now);
            Ok(())
        })
    }

    /// Stores the terminal error and makes the entry `failed` (10.4 step 6).
    pub fn fail(
        &self,
        p: &WrapUri,
        id: RequestId,
        err: ErrorObject,
        now: i64,
    ) -> Result<(), LedgerError> {
        let result = StoredResult {
            ok: false,
            body: Value::Object(serde_json::Map::new()),
            err: Some(err),
        };
        check_result_size(&result)?;
        self.update_entry(p, id, |e| {
            e.state = State::Failed;
            e.result = Some(result);
            e.completed_at = Some(now);
            Ok(())
        })
    }

    /// Reads one entry.
    pub fn get(&self, p: &WrapUri, id: RequestId) -> Result<Option<Entry>, LedgerError> {
        let key = entry_key(p, id);
        let txn = self.db.begin_read()?;
        let entries = txn.open_table(ENTRIES)?;
        let bytes = entries.get(key.as_slice())?.map(|g| g.value().to_vec());
        match bytes {
            Some(b) => Ok(Some(serde_json::from_slice(&b)?)),
            None => Ok(None),
        }
    }

    /// Records a new `write_id` transfer with its temporary file so the startup pass can find
    /// and delete it (9.6 "Cleanup", 10.7).
    pub fn open_transfer(
        &self,
        p: &WrapUri,
        write_id: RequestId,
        sid: Sid,
        temp_path: &str,
    ) -> Result<(), LedgerError> {
        let key = write_key(p, write_id);
        let row = WriteRow {
            sid,
            temp_path: temp_path.to_owned(),
            committed: false,
            opened_at: wrap_proto::time::now_ms(),
        };
        let encoded = encode(&row)?;
        let txn = self.db.begin_write()?;
        {
            let mut writes = txn.open_table(WRITES)?;
            writes.insert(key.as_slice(), encoded.as_slice())?;
        }
        txn.commit()?;
        Ok(())
    }

    /// Marks the transfer committed: the `final` chunk renamed or appended the content (9.6), so
    /// a later discard or restart leaves it alone.
    pub fn commit_transfer(&self, p: &WrapUri, write_id: RequestId) -> Result<(), LedgerError> {
        let key = write_key(p, write_id);
        let txn = self.db.begin_write()?;
        {
            let mut writes = txn.open_table(WRITES)?;
            let bytes = writes
                .get(key.as_slice())?
                .map(|g| g.value().to_vec())
                .ok_or_else(|| LedgerError::NoTransfer {
                    principal: p.clone(),
                    write_id,
                })?;
            let mut row: WriteRow = serde_json::from_slice(&bytes)?;
            row.committed = true;
            let encoded = encode(&row)?;
            writes.insert(key.as_slice(), encoded.as_slice())?;
        }
        txn.commit()?;
        Ok(())
    }

    /// Discards a transfer (9.6): every chunk entry of the `write_id` that does not hold a
    /// committed success becomes `failed` with `not_found` (`write_id discarded`), the transfer
    /// row is removed and the temporary file paths recorded for it are returned for deletion.
    /// A committed `final` keeps its stored success.
    pub fn discard_transfer(
        &self,
        p: &WrapUri,
        write_id: RequestId,
    ) -> Result<Vec<String>, LedgerError> {
        let now = wrap_proto::time::now_ms();
        let txn = self.db.begin_write()?;
        let outcome = reconcile::discard_in_txn(&txn, p, write_id, now)?;
        txn.commit()?;
        Ok(outcome.temp_paths)
    }

    /// The transfers a session opened and has not committed, for discard at session close
    /// (8.6 step 5, 9.6).
    pub fn transfers_of_session(
        &self,
        sid: Sid,
    ) -> Result<Vec<(WrapUri, RequestId)>, LedgerError> {
        let txn = self.db.begin_read()?;
        let writes = txn.open_table(WRITES)?;
        let mut out = Vec::new();
        for item in writes.iter()? {
            let (k, v) = item?;
            let row: WriteRow = serde_json::from_slice(v.value())?;
            if row.sid != sid || row.committed {
                continue;
            }
            if let Some(pair) = schema::parse_pair_key(k.value()) {
                out.push(pair);
            }
        }
        Ok(out)
    }

    /// The chunk bookkeeping of every accepted chunk entry of a live transfer, ordered by
    /// offset: the per-chunk `(offset, length, sha256)` list against which a duplicate chunk with
    /// an unknown id is matched without re-reading the file (9.6 "Chunk rules"). Empty once the
    /// transfer has been discarded.
    pub fn chunks_of_transfer(
        &self,
        p: &WrapUri,
        write_id: RequestId,
    ) -> Result<Vec<ChunkInfo>, LedgerError> {
        let prefix = schema::chunk_prefix(p, write_id);
        let txn = self.db.begin_read()?;
        let chunks = txn.open_table(CHUNKS)?;
        let entries = txn.open_table(ENTRIES)?;
        let mut out = Vec::new();
        for item in chunks.range(prefix.as_slice()..)? {
            let (k, _) = item?;
            if !k.value().starts_with(&prefix) {
                break;
            }
            let Some(id) = schema::parse_chunk_key(k.value()) else {
                continue;
            };
            let key = entry_key(p, id);
            let Some(bytes) = entries.get(key.as_slice())?.map(|g| g.value().to_vec()) else {
                continue;
            };
            let entry: Entry = serde_json::from_slice(&bytes)?;
            if let Some(c) = entry.chunk {
                out.push(c);
            }
        }
        out.sort_by_key(|c| c.offset);
        Ok(out)
    }

    /// Records whether the service stopped cleanly (`meta.last_clean_stop`): `true` at the end of
    /// the stop sequence (16.10), `false` right after start so a crash leaves `false`.
    pub fn set_clean_stop(&self, clean: bool) -> Result<(), LedgerError> {
        let txn = self.db.begin_write()?;
        {
            let mut meta = txn.open_table(META)?;
            meta.insert(META_LAST_CLEAN_STOP, if clean { "true" } else { "false" })?;
        }
        txn.commit()?;
        Ok(())
    }

    /// The last value written by [`Ledger::set_clean_stop`]; `None` on a fresh ledger. The
    /// authoritative signal is the audit log's final seal (15.7, 10.7); this is the ledger's
    /// own cross-check.
    pub fn clean_stop(&self) -> Result<Option<bool>, LedgerError> {
        let txn = self.db.begin_read()?;
        let meta = txn.open_table(META)?;
        Ok(meta
            .get(META_LAST_CLEAN_STOP)?
            .map(|g| g.value() == "true"))
    }
}

/// Table 18 "ledger `result` inline cap".
fn check_result_size(result: &StoredResult) -> Result<(), LedgerError> {
    let bytes = encode(result)?.len();
    if bytes as u64 > limits::LEDGER_RESULT_INLINE_CAP {
        return Err(LedgerError::ResultTooLarge { bytes });
    }
    Ok(())
}
