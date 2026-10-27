//! The host audit log (`docs/PROTOCOL.md` section 15): an append-only, hash-chained JSONL file
//! per day under `<data_dir>\audit` (15.1), the record types of 15.2/15.5 ([`Record`]), seals
//! mirrored to the Event Log (15.7, 16.12) through an [`EventLogSink`], `auth_fail` batching and
//! coalescing (15.2), daily and size rotation with chain continuity (15.4, 15.9), redaction
//! ([`redact_args`]), verification ([`verify`]) and captured output files ([`CaptureWriter`]).
//!
//! The chain itself is `wrap_proto::audit::Chain`, shared with the relay. Every method that
//! writes blocks on file I/O and an fsync; async callers wrap it in `spawn_blocking`.

mod capture;
mod file;
mod records;
#[cfg(test)]
mod tests;
mod verify;

use std::collections::HashMap;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use parking_lot::Mutex;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;
use wrap_proto::audit::{record_hash, Chain, ChainError};
use wrap_proto::canonical::canonical_json;
use wrap_proto::ids::RequestId;
use wrap_proto::limits;

use crate::identity::HostIdentity;

pub use capture::{CaptureWriter, CAPTURE_DIR};
pub use file::day_of;

/// Whether `name` is an audit log file name: `wrap-YYYYMMDD.jsonl`, or `wrap-YYYYMMDD-<n>.jsonl`
/// after a size rotation (15.1). Such a name never contains a path separator.
pub fn is_log_file_name(name: &str) -> bool {
    file::parse_name(name).is_some()
}
pub use records::*;
pub use verify::{verify, VerifyReport};

use file::{file_name, list_files, open_append, Line, ReverseLines};

/// The `[audit]` settings of 16.14 that the log needs (defaults from table 18).
///
/// `config::AuditCfg` is expected to carry the same fields; this module defines its own copy so
/// that it does not depend on the configuration module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditCfg {
    /// Seal period (15.7).
    pub seal_interval_ms: u64,
    /// Size at which the current file is rotated (15.9).
    pub rotate_bytes: u64,
    /// Retention horizon of the external retention task (15.9); `wrapd` never deletes a file.
    pub retention_days: u32,
}

impl Default for AuditCfg {
    fn default() -> Self {
        AuditCfg {
            seal_interval_ms: limits::SEAL_INTERVAL_MS,
            rotate_bytes: limits::AUDIT_ROTATE_BYTES,
            retention_days: limits::AUDIT_RETENTION_DAYS,
        }
    }
}

/// Event Log level (16.12).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Level {
    /// Information.
    Information,
    /// Warning.
    Warning,
    /// Error.
    Error,
}

/// The `WRAP/Operational` event ids of 16.12.
pub mod event_ids {
    /// Every `seal` (`seq`, `cumulative_hash`, `count`).
    pub const SEAL: u16 = 1101;
    /// `unclean_shutdown`.
    pub const UNCLEAN_SHUTDOWN: u16 = 1102;
    /// `auth_fail` (rate-limited per source).
    pub const AUTH_FAIL: u16 = 1201;
    /// `auth_fail` reason `cert_time`.
    pub const AUTH_FAIL_CERT_TIME: u16 = 1202;
    /// `policy_load` with `ok:false`.
    pub const POLICY_LOAD_FAILED: u16 = 1301;
    /// Policy load warnings.
    pub const POLICY_WARNINGS: u16 = 1302;
    /// `policy_load` with `ok:true`.
    pub const POLICY_LOADED: u16 = 1303;
    /// `crl_load`.
    pub const CRL_LOAD: u16 = 1401;
    /// `session_open`.
    pub const SESSION_OPEN: u16 = 1501;
    /// `session_close`.
    pub const SESSION_CLOSE: u16 = 1502;
    /// `session_takeover`.
    pub const SESSION_TAKEOVER: u16 = 1503;
    /// Takeover cap reached (8.3); emitted by the session layer.
    pub const TAKEOVER_CAP: u16 = 1504;
    /// `kill_process`; emitted by the verb.
    pub const KILL_PROCESS: u16 = 1601;
    /// `scratch_tamper`.
    pub const SCRATCH_TAMPER: u16 = 1701;
    /// This host was superseded at the relay (14.5); emitted by the relay client.
    pub const SUPERSEDED: u16 = 1801;
}

/// One Event Log event (16.12): the payload travels as event strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventLogEvent {
    /// Event id (16.12).
    pub id: u16,
    /// Level.
    pub level: Level,
    /// Event strings (for a seal: `seq`, `cumulative_hash`, `count`).
    pub strings: Vec<String>,
}

/// Where Event Log mirrors go: `win::eventlog::EtwSink` in the service, [`NoopSink`] in console
/// mode or when the provider is not registered.
pub trait EventLogSink: Send + Sync {
    /// Emits one event; must not block for long and never fails the caller.
    fn emit(&self, event: &EventLogEvent);
}

/// A sink that drops every event.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopSink;

impl EventLogSink for NoopSink {
    fn emit(&self, _event: &EventLogEvent) {}
}

/// What [`AuditLog::open`] found (15.7, 15.9, 16.11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartInfo {
    /// How the previous run ended: `None` on the first start, `Clean` when the log ends with
    /// `service_stop` and its final seal, `Unclean` otherwise.
    pub prev_shutdown: PrevShutdown,
    /// The last seal found.
    pub last_seal_seq: Option<u64>,
    /// The last record found.
    pub last_record_seq: Option<u64>,
    /// No record exists: the next record is the genesis `service_start` (15.4).
    pub genesis: bool,
}

/// A written seal (15.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealInfo {
    /// The seal's own `seq`.
    pub seq: u64,
    /// `hash` of the last record covered.
    pub cumulative_hash: String,
    /// Records covered.
    pub count: u64,
}

/// Why an audit operation failed.
#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    /// File system failure.
    #[error("audit I/O: {0}")]
    Io(#[from] std::io::Error),
    /// A record could not be encoded.
    #[error("audit record encoding: {0}")]
    Json(#[from] serde_json::Error),
    /// `verify`: the chain diverges.
    #[error("{file}:{line}: {source}")]
    Chain {
        /// The file.
        file: PathBuf,
        /// 1-based line of the divergent record (0 when unknown).
        line: usize,
        /// The divergence.
        source: ChainError,
    },
    /// `verify`: a record violates 15.2/15.3.
    #[error("{file}:{line}: {detail}")]
    Invalid {
        /// The file.
        file: PathBuf,
        /// 1-based line.
        line: usize,
        /// What is wrong.
        detail: String,
    },
    /// `verify`: no audit file in the directory.
    #[error("no audit files in {0}")]
    NoAuditFiles(PathBuf),
    /// Seals are written by [`AuditLog::seal`] only.
    #[error("seal records are written by AuditLog::seal")]
    SealViaAppend,
    /// There is no record to seal yet.
    #[error("nothing to seal")]
    NothingToSeal,
}

impl From<AuditError> for wrap_proto::envelope::ErrorObject {
    /// An audit failure is `internal` at the verb boundary (7.7): a side effect never proceeds
    /// without its `request` record (10.4).
    fn from(e: AuditError) -> Self {
        tracing::error!(error = %e, "audit failure");
        wrap_proto::envelope::ErrorObject::new(
            wrap_proto::envelope::ErrorCode::Internal,
            "audit failure",
        )
    }
}

/// Argv redaction (15.9, 13.3 `audit.redact_patterns`): every token in which any pattern finds a
/// match becomes `[redacted:sha256:<hex>]` (SHA-256 of the token's UTF-8 bytes); other tokens are
/// kept. Patterns match anywhere in the token; anchor them (`^…$`) to require a full match.
pub fn redact_args(patterns: &[regex::Regex], args: &[String]) -> Vec<String> {
    args.iter()
        .map(|a| {
            if patterns.iter().any(|p| p.is_match(a)) {
                format!(
                    "[redacted:sha256:{}]",
                    hex::encode(Sha256::digest(a.as_bytes()))
                )
            } else {
                a.clone()
            }
        })
        .collect()
}

/// The file currently written.
struct OpenFile {
    file: File,
    path: PathBuf,
    day: String,
    index: u32,
    bytes: u64,
    /// The file ends with a torn line: the next write starts a new line.
    needs_newline: bool,
}

/// The newest file found at open, reused for appending when it is today's and not full.
#[derive(Debug, Clone)]
struct Latest {
    path: PathBuf,
    day: String,
    index: u32,
    bytes: u64,
    terminated: bool,
}

/// One source address's `auth_fail` window (15.2).
struct AuthWindow {
    opened_at: i64,
    /// A record of this window has been written (the first one goes out at the next flush).
    written: bool,
    /// Failures not yet written, coalesced.
    pending: Option<AuthFail>,
}

struct Inner {
    chain: Chain,
    out: Option<OpenFile>,
    latest: Option<Latest>,
    last_seal_seq: Option<u64>,
    /// `seq` of the first record of the chain this process knows (1 unless older files are gone).
    first_seq: u64,
    auth: HashMap<String, AuthWindow>,
}

/// The audit log (15.1): chain state, the append-only file, `auth_fail` batching and the Event
/// Log sink. Shared as `Arc<AuditLog>`; all methods take `&self`.
pub struct AuditLog {
    dir: PathBuf,
    host_uri: String,
    cfg: AuditCfg,
    sink: Arc<dyn EventLogSink>,
    inner: Mutex<Inner>,
}

impl std::fmt::Debug for AuditLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditLog")
            .field("dir", &self.dir)
            .field("host_uri", &self.host_uri)
            .finish()
    }
}

fn str_field<'a>(map: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    map.get(key).and_then(Value::as_str)
}

/// The state recovered from the existing files by [`scan`].
struct Scan {
    last: Option<(u64, String)>,
    first_seq: u64,
    last_seal_seq: Option<u64>,
    prev_shutdown: PrevShutdown,
    latest: Option<Latest>,
}

/// Walks the existing files backward (newest first) to recover the chain position, the last
/// seal and how the previous run ended (15.7: a clean stop ends with `service_stop` and its
/// final seal). Records whose stored `hash` does not verify, and lines that are not records (a
/// torn final line), are skipped with an error log; `verify` reports them.
fn scan(dir: &Path) -> Result<Scan, AuditError> {
    let files = list_files(dir)?;
    let latest = match files.last() {
        Some((day, index, path)) => {
            let rl = ReverseLines::open(path)?;
            Some(Latest {
                path: path.clone(),
                day: day.clone(),
                index: *index,
                bytes: std::fs::metadata(path)?.len(),
                terminated: rl.terminated,
            })
        }
        None => None,
    };
    let mut last: Option<(u64, String)> = None;
    let mut last_seal_seq = None;
    // Types seen walking backward, until the clean/unclean decision is made. `countersign`
    // records are transparent: the final seal's countersignature follows it (16.10 step 7).
    let mut decided: Option<PrevShutdown> = None;
    let mut tail_seen = false;
    let mut first_seq = 1;
    'files: for (_, _, path) in files.iter().rev() {
        let mut lines = ReverseLines::open(path)?;
        while let Some(line) = lines.next_line()? {
            let map = match line {
                Line::Record(m) => m,
                Line::Bad => {
                    tracing::error!(file = %path.display(), "unparseable audit line skipped");
                    continue;
                }
            };
            let (Some(seq), Some(hash)) = (
                map.get("seq").and_then(Value::as_u64),
                str_field(&map, "hash"),
            ) else {
                tracing::error!(file = %path.display(), "audit record without seq/hash skipped");
                continue;
            };
            if last.is_none() {
                if record_hash(&map) != hash {
                    tracing::error!(file = %path.display(), seq, "last audit record fails its hash; skipped");
                    continue;
                }
                last = Some((seq, hash.to_owned()));
            }
            first_seq = seq;
            let ty = str_field(&map, "type").unwrap_or_default();
            if decided.is_none() && ty != "countersign" {
                let is_last = !tail_seen;
                tail_seen = true;
                if is_last && ty != "seal" {
                    decided = Some(PrevShutdown::Unclean);
                } else if ty == "service_stop" {
                    decided = Some(PrevShutdown::Clean);
                } else if ty != "seal" && ty != "rotate" {
                    decided = Some(PrevShutdown::Unclean);
                }
            }
            if ty == "seal" && last_seal_seq.is_none() {
                last_seal_seq = Some(seq);
            }
            if decided.is_some() && last_seal_seq.is_some() {
                break 'files;
            }
        }
    }
    let prev_shutdown = match (&last, decided) {
        (None, _) => PrevShutdown::None,
        (Some(_), Some(d)) => d,
        // Only seals and rotations remain: no service_stop precedes them.
        (Some(_), None) => PrevShutdown::Unclean,
    };
    Ok(Scan {
        last,
        first_seq,
        last_seal_seq,
        prev_shutdown,
        latest,
    })
}

impl AuditLog {
    /// Opens the audit directory (15.1), resuming the chain from the newest file's last record
    /// (15.4) or preparing the genesis record when there is none. The previous shutdown is
    /// `Clean` when the log ends with `service_stop` followed by its final seal (15.7, 15.9),
    /// `Unclean` otherwise; the caller then writes `service_start` (with `genesis` and
    /// `prev_shutdown` from the returned [`StartInfo`]) and, when unclean, `unclean_shutdown`
    /// with the ledger's reconciliation counts (10.7, 16.11). No record is written here; the
    /// file is opened at the first write.
    pub fn open(
        dir: &Path,
        host: &HostIdentity,
        cfg: &AuditCfg,
        sink: Arc<dyn EventLogSink>,
    ) -> Result<(Arc<AuditLog>, StartInfo), AuditError> {
        std::fs::create_dir_all(dir)?;
        let scan = scan(dir)?;
        let (chain, genesis) = match &scan.last {
            Some((seq, hash)) => (Chain::resume(*seq, hash.clone()), false),
            None => (Chain::genesis(), true),
        };
        let info = StartInfo {
            prev_shutdown: scan.prev_shutdown,
            last_seal_seq: scan.last_seal_seq,
            last_record_seq: scan.last.as_ref().map(|(s, _)| *s),
            genesis,
        };
        tracing::info!(
            dir = %dir.display(),
            genesis,
            prev_shutdown = ?info.prev_shutdown,
            last_record_seq = ?info.last_record_seq,
            "audit log opened"
        );
        let log = AuditLog {
            dir: dir.to_path_buf(),
            host_uri: host.uri.to_string(),
            cfg: *cfg,
            sink,
            inner: Mutex::new(Inner {
                chain,
                out: None,
                latest: scan.latest,
                last_seal_seq: scan.last_seal_seq,
                first_seq: if genesis { 1 } else { scan.first_seq },
                auth: HashMap::new(),
            }),
        };
        Ok((Arc::new(log), info))
    }

    /// The audit directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The `host_uri` every record carries (15.3).
    pub fn host_uri(&self) -> &str {
        &self.host_uri
    }

    /// Appends a record stamped with the current time (15.2): written and fsync'd before
    /// returning for every type except `auth_fail`, which is buffered and coalesced per source
    /// address (written by [`AuditLog::tick`]/[`AuditLog::flush`] within
    /// `AUTH_FAIL_FLUSH_MS`). Returns the record's `seq`, or 0 for a buffered `auth_fail`.
    pub fn append(&self, record: Record) -> Result<u64, AuditError> {
        self.append_at(record, wrap_proto::time::now_ms())
    }

    /// [`AuditLog::append`] with an explicit `ts` (Unix ms).
    pub fn append_at(&self, record: Record, ts: i64) -> Result<u64, AuditError> {
        let mut events = Vec::new();
        let result = {
            let mut inner = self.inner.lock();
            match record {
                Record::Seal(_) => Err(AuditError::SealViaAppend),
                Record::AuthFail(af) => {
                    self.buffer_auth_fail(&mut inner, af, ts);
                    Ok(0)
                }
                other => {
                    let map = other.to_map_at(ts, &self.host_uri);
                    let seq = self.write_locked(&mut inner, map, ts, true, &mut events)?;
                    events.extend(mirror(&other, seq));
                    Ok(seq)
                }
            }
        };
        self.emit_all(&events);
        result
    }

    /// Writes a seal now (15.7): `cumulative_hash` is the `hash` of the last record, covering
    /// every record since the previous seal; mirrored to the Event Log as event 1101.
    pub fn seal(&self) -> Result<SealInfo, AuditError> {
        self.seal_at(wrap_proto::time::now_ms())
    }

    /// [`AuditLog::seal`] with an explicit `ts`.
    pub fn seal_at(&self, ts: i64) -> Result<SealInfo, AuditError> {
        let mut events = Vec::new();
        let result = {
            let mut inner = self.inner.lock();
            self.seal_locked(&mut inner, ts, &mut events)
        };
        self.emit_all(&events);
        result
    }

    /// Writes every buffered `auth_fail` and fsyncs the file.
    pub fn flush(&self) -> Result<(), AuditError> {
        self.flush_at(wrap_proto::time::now_ms())
    }

    /// [`AuditLog::flush`] with an explicit `ts` for the records it writes.
    pub fn flush_at(&self, now: i64) -> Result<(), AuditError> {
        let mut events = Vec::new();
        let result = {
            let mut inner = self.inner.lock();
            let r = self.flush_auth_locked(&mut inner, now, true, &mut events);
            match (r, inner.out.as_mut()) {
                (Ok(()), Some(out)) => out.file.sync_data().map_err(AuditError::from),
                (r, _) => r,
            }
        };
        self.emit_all(&events);
        result
    }

    /// The periodic `auth_fail` flush (15.2): a window's first failures go out at the first
    /// tick, later failures of the same source are coalesced and written when the window ends.
    pub fn tick(&self, now: i64) -> Result<(), AuditError> {
        let mut events = Vec::new();
        let result = {
            let mut inner = self.inner.lock();
            self.flush_auth_locked(&mut inner, now, false, &mut events)
        };
        self.emit_all(&events);
        result
    }

    /// The `seq` of the last record written (0 before genesis).
    pub fn current_seq(&self) -> u64 {
        self.inner.lock().chain.seq
    }

    /// Starts the background task that seals every `interval_ms` (15.7; skipped when nothing
    /// was written since the last seal) and flushes `auth_fail` every `AUTH_FAIL_FLUSH_MS`
    /// (15.2). On `shutdown` it flushes and exits; the final seal of the stop sequence is
    /// written by the caller after `service_stop` (16.10). Needs a tokio runtime.
    pub fn start_sealer(self: &Arc<Self>, interval_ms: u64, shutdown: CancellationToken) {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            let mut seal_every =
                tokio::time::interval(std::time::Duration::from_millis(interval_ms.max(1)));
            let mut flush_every =
                tokio::time::interval(std::time::Duration::from_millis(limits::AUTH_FAIL_FLUSH_MS));
            seal_every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            flush_every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            seal_every.tick().await;
            loop {
                tokio::select! {
                    () = shutdown.cancelled() => {
                        let log = Arc::clone(&this);
                        if let Ok(Err(e)) = tokio::task::spawn_blocking(move || log.flush()).await {
                            tracing::error!(error = %e, "audit flush at shutdown failed");
                        }
                        break;
                    }
                    _ = seal_every.tick() => {
                        let log = Arc::clone(&this);
                        let r = tokio::task::spawn_blocking(move || {
                            if log.has_unsealed() { log.seal().map(Some) } else { Ok(None) }
                        }).await;
                        if let Ok(Err(e)) = r {
                            tracing::error!(error = %e, "periodic seal failed");
                        }
                    }
                    _ = flush_every.tick() => {
                        let log = Arc::clone(&this);
                        let r = tokio::task::spawn_blocking(move || log.tick(wrap_proto::time::now_ms())).await;
                        if let Ok(Err(e)) = r {
                            tracing::error!(error = %e, "auth_fail flush failed");
                        }
                    }
                }
            }
        });
    }

    /// Creates the capture files of an `execute` whose rule sets `audit.capture_output` (15.9).
    /// `day` is `day_of(ts)` of its `request` record.
    pub fn capture_writer(
        &self,
        day: &str,
        req_id: RequestId,
        max_output_bytes: u64,
    ) -> Result<CaptureWriter, AuditError> {
        CaptureWriter::create(&self.dir, day, req_id, max_output_bytes)
    }

    /// Records were written since the last seal.
    fn has_unsealed(&self) -> bool {
        let inner = self.inner.lock();
        inner.chain.seq > inner.last_seal_seq.unwrap_or(0)
    }

    fn emit_all(&self, events: &[EventLogEvent]) {
        for e in events {
            self.sink.emit(e);
        }
    }

    /// Opens the file the next record at `ts` goes to: today's newest file when it is not full,
    /// otherwise a new one.
    fn open_for(&self, inner: &mut Inner, ts: i64) -> Result<(), AuditError> {
        let day = day_of(ts);
        let (index, reuse) = match inner.latest.take() {
            Some(l) if l.day == day && l.bytes < self.cfg.rotate_bytes => (l.index, Some(l)),
            Some(l) if l.day == day => (l.index.saturating_add(1), None),
            _ => (0, None),
        };
        let path = match &reuse {
            Some(l) => l.path.clone(),
            None => self.dir.join(file_name(&day, index)),
        };
        let file = open_append(&path)?;
        inner.out = Some(OpenFile {
            file,
            bytes: reuse.as_ref().map_or(0, |l| l.bytes),
            needs_newline: reuse.as_ref().is_some_and(|l| !l.terminated && l.bytes > 0),
            path,
            day,
            index,
        });
        Ok(())
    }

    /// Chains and writes one record (15.4), rotating first when the day changed or the file is
    /// full (15.9). Returns its `seq`.
    fn write_locked(
        &self,
        inner: &mut Inner,
        map: Map<String, Value>,
        ts: i64,
        sync: bool,
        events: &mut Vec<EventLogEvent>,
    ) -> Result<u64, AuditError> {
        if inner.out.is_none() {
            self.open_for(inner, ts)?;
        }
        let rotate = inner.out.as_ref().and_then(|o| {
            if o.day != day_of(ts) {
                Some(RotateReason::Daily)
            } else if o.bytes >= self.cfg.rotate_bytes {
                Some(RotateReason::Size)
            } else {
                None
            }
        });
        if let Some(reason) = rotate {
            self.rotate_locked(inner, reason, ts, events)?;
        }
        self.write_raw(inner, map, sync)
    }

    /// Appends one chained line to the open file without any rotation check.
    fn write_raw(
        &self,
        inner: &mut Inner,
        map: Map<String, Value>,
        sync: bool,
    ) -> Result<u64, AuditError> {
        if inner.out.is_none() {
            self.open_for(inner, wrap_proto::time::now_ms())?;
        }
        let mut next = inner.chain.clone();
        let record = next.append(map);
        let mut line = Vec::with_capacity(512);
        let Some(out) = inner.out.as_mut() else {
            return Err(AuditError::Io(std::io::Error::other("audit file not open")));
        };
        if out.needs_newline {
            line.push(b'\n');
        }
        line.extend_from_slice(&canonical_json(&Value::Object(record)));
        line.push(b'\n');
        out.file.write_all(&line)?;
        if sync {
            out.file.sync_data()?;
        }
        out.needs_newline = false;
        out.bytes += line.len() as u64;
        // The chain advances only once the line is written.
        inner.chain = next;
        Ok(inner.chain.seq)
    }

    /// Rotation (15.9): a `rotate` record and a seal close the current file; the next record
    /// goes to the new file and chains from the seal's `hash` (15.4).
    fn rotate_locked(
        &self,
        inner: &mut Inner,
        reason: RotateReason,
        ts: i64,
        events: &mut Vec<EventLogEvent>,
    ) -> Result<Option<SealInfo>, AuditError> {
        let Some(old) = inner.out.as_ref() else {
            return Ok(None);
        };
        let new_day = day_of(ts);
        let new_index = if old.day == new_day {
            old.index.saturating_add(1)
        } else {
            0
        };
        let new_path = self.dir.join(file_name(&new_day, new_index));
        let rotate = Record::Rotate(Rotate {
            reason,
            file: old.path.display().to_string(),
            next_file: Some(new_path.display().to_string()),
        });
        let map = rotate.to_map_at(ts, &self.host_uri);
        self.write_raw(inner, map, true)?;
        let sealed = self.seal_raw(inner, ts, events)?;
        let file = open_append(&new_path)?;
        tracing::info!(file = %new_path.display(), ?reason, "audit file rotated");
        inner.out = Some(OpenFile {
            file,
            path: new_path,
            day: new_day,
            index: new_index,
            bytes: 0,
            needs_newline: false,
        });
        Ok(Some(sealed))
    }

    fn seal_locked(
        &self,
        inner: &mut Inner,
        ts: i64,
        events: &mut Vec<EventLogEvent>,
    ) -> Result<SealInfo, AuditError> {
        if inner.chain.seq == 0 {
            return Err(AuditError::NothingToSeal);
        }
        if inner.out.is_none() {
            self.open_for(inner, ts)?;
        }
        // A seal due on a new day or a full file: the rotation writes it (into the closing file).
        let rotate = inner.out.as_ref().and_then(|o| {
            if o.day != day_of(ts) {
                Some(RotateReason::Daily)
            } else if o.bytes >= self.cfg.rotate_bytes {
                Some(RotateReason::Size)
            } else {
                None
            }
        });
        if let Some(reason) = rotate {
            if let Some(sealed) = self.rotate_locked(inner, reason, ts, events)? {
                return Ok(sealed);
            }
        }
        self.seal_raw(inner, ts, events)
    }

    /// Writes a seal into the open file (15.7).
    fn seal_raw(
        &self,
        inner: &mut Inner,
        ts: i64,
        events: &mut Vec<EventLogEvent>,
    ) -> Result<SealInfo, AuditError> {
        let last_seq = inner.chain.seq;
        let first_seq = inner
            .last_seal_seq
            .map_or(inner.first_seq, |s| s.saturating_add(1));
        let count = (last_seq + 1).saturating_sub(first_seq);
        let cumulative_hash = inner.chain.prev.clone();
        let seal = Record::Seal(Seal {
            cumulative_hash: cumulative_hash.clone(),
            count,
            first_seq,
            last_seq,
        });
        let map = seal.to_map_at(ts, &self.host_uri);
        let seq = self.write_raw(inner, map, true)?;
        inner.last_seal_seq = Some(seq);
        events.push(EventLogEvent {
            id: event_ids::SEAL,
            level: Level::Information,
            strings: vec![seq.to_string(), cumulative_hash.clone(), count.to_string()],
        });
        Ok(SealInfo {
            seq,
            cumulative_hash,
            count,
        })
    }

    /// Buffers one `auth_fail` into its source address's window (15.2).
    fn buffer_auth_fail(&self, inner: &mut Inner, af: AuthFail, ts: i64) {
        let window_ms = i64::try_from(limits::AUTH_FAIL_COALESCE_WINDOW_MS).unwrap_or(i64::MAX);
        let key = af.peer.ip.clone();
        let window = inner.auth.entry(key).or_insert(AuthWindow {
            opened_at: ts,
            written: false,
            pending: None,
        });
        if ts >= window.opened_at.saturating_add(window_ms) && window.pending.is_none() {
            // The previous window ended with nothing pending: a new window opens.
            window.opened_at = ts;
            window.written = false;
        }
        match window.pending.as_mut() {
            None => {
                let mut af = af;
                af.window_ms = limits::AUTH_FAIL_COALESCE_WINDOW_MS;
                af.reasons.dedup();
                if !af.reasons.contains(&af.reason) {
                    af.reasons.insert(0, af.reason);
                }
                window.pending = Some(af);
            }
            Some(p) => {
                p.count = p.count.saturating_add(af.count.max(1));
                for r in std::iter::once(af.reason).chain(af.reasons) {
                    if !p.reasons.contains(&r) {
                        p.reasons.push(r);
                    }
                }
                if p.peer.port != af.peer.port {
                    // Several connections from the address: the port is not meaningful.
                    p.peer.port = 0;
                }
                if p.conn_id.is_none() {
                    p.conn_id = af.conn_id;
                }
                if p.principal.is_none() {
                    p.principal = af.principal;
                }
            }
        }
    }

    /// Writes the `auth_fail` records that are due (15.2): a window's first record at the first
    /// flush, the coalesced rest when the window ends; everything when `force`.
    fn flush_auth_locked(
        &self,
        inner: &mut Inner,
        now: i64,
        force: bool,
        events: &mut Vec<EventLogEvent>,
    ) -> Result<(), AuditError> {
        let window_ms = i64::try_from(limits::AUTH_FAIL_COALESCE_WINDOW_MS).unwrap_or(i64::MAX);
        let mut due: Vec<(String, AuthFail)> = Vec::new();
        for (ip, w) in inner.auth.iter_mut() {
            let ended = now >= w.opened_at.saturating_add(window_ms);
            if w.pending.is_some() && (force || !w.written || ended) {
                if let Some(p) = w.pending.take() {
                    due.push((ip.clone(), p));
                }
                w.written = true;
            }
        }
        inner
            .auth
            .retain(|_, w| w.pending.is_some() || now < w.opened_at.saturating_add(window_ms));
        due.sort_by(|a, b| a.0.cmp(&b.0));
        let mut wrote = false;
        for (_, af) in due {
            let record = Record::AuthFail(af);
            let map = record.to_map_at(now, &self.host_uri);
            let seq = self.write_locked(inner, map, now, false, events)?;
            events.extend(mirror(&record, seq));
            wrote = true;
        }
        if wrote {
            if let Some(out) = inner.out.as_mut() {
                out.file.sync_data()?;
            }
        }
        Ok(())
    }
}

/// The Event Log mirror of a record (16.12), if any. Strings: the record's `seq` and its compact
/// JSON (a collector can verify without the message file).
fn mirror(record: &Record, seq: u64) -> Vec<EventLogEvent> {
    let json =
        String::from_utf8_lossy(&canonical_json(&Value::Object(record.to_map()))).into_owned();
    let strings = vec![seq.to_string(), json];
    let ev = |id: u16, level: Level| EventLogEvent {
        id,
        level,
        strings: strings.clone(),
    };
    match record {
        Record::UncleanShutdown(_) => vec![ev(event_ids::UNCLEAN_SHUTDOWN, Level::Error)],
        Record::AuthFail(af) => {
            if af.reason == AuthFailReason::CertTime
                || af.reasons.contains(&AuthFailReason::CertTime)
            {
                vec![ev(event_ids::AUTH_FAIL_CERT_TIME, Level::Warning)]
            } else {
                vec![ev(event_ids::AUTH_FAIL, Level::Warning)]
            }
        }
        Record::PolicyLoad(p) => {
            let mut out = vec![if p.ok {
                ev(event_ids::POLICY_LOADED, Level::Information)
            } else {
                ev(event_ids::POLICY_LOAD_FAILED, Level::Error)
            }];
            if !p.warnings.is_empty() {
                out.push(ev(event_ids::POLICY_WARNINGS, Level::Warning));
            }
            out
        }
        Record::CrlLoad(c) => vec![ev(
            event_ids::CRL_LOAD,
            if c.ok {
                Level::Information
            } else {
                Level::Error
            },
        )],
        Record::SessionOpen(_) => vec![ev(event_ids::SESSION_OPEN, Level::Information)],
        Record::SessionClose(_) => vec![ev(event_ids::SESSION_CLOSE, Level::Information)],
        Record::SessionTakeover(_) => vec![ev(event_ids::SESSION_TAKEOVER, Level::Warning)],
        Record::ScratchTamper(_) => vec![ev(event_ids::SCRATCH_TAMPER, Level::Error)],
        _ => Vec::new(),
    }
}
