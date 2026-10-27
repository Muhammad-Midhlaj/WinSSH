//! TTL garbage collection (10.6), crash reconciliation (10.7) and `write_id` transfer discard
//! (9.6) of the ledger.

use redb::{ReadableTable, WriteTransaction};
use serde_json::{json, Value};
use wrap_proto::envelope::{ErrorCode, ErrorObject};
use wrap_proto::ids::{RequestId, Sid};
use wrap_proto::messages::{ExitInfo, ExitReason};
use wrap_proto::uri::WrapUri;

use super::schema::{
    chunk_key, chunk_prefix, entry_key, parse_chunk_key, parse_pair_key, write_key, WriteRow,
    BY_TIME, CHUNKS, ENTRIES, WRITES,
};
use super::{
    encode, to_i64, Entry, Ledger, LedgerCfg, LedgerError, State, StoredResult,
    HOST_TERMINATED_EXIT_CODE,
};
use crate::output::{OutputSummary, RetentionStore};

/// What one GC sweep (10.6) removed and which captures must now be evicted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GcReport {
    /// `(sid, job_id)` of every `execute` whose retained output is to be evicted: the entries
    /// deleted by this sweep plus the completed jobs whose `output_retention_ms` has lapsed
    /// (11.7 "Eviction and GC"). Eviction is idempotent, so a job may be reported again.
    pub expired: Vec<(Sid, RequestId)>,
    /// Entries deleted.
    pub entries_removed: u64,
    /// `write_id` rows deleted.
    pub transfers_removed: u64,
}

/// What the startup pass (10.7) found and did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReconcileReport {
    /// `running` entries turned `completed` (`service_stop` or `unknown`).
    pub running: u32,
    /// `received` entries left in place (a retry answers `unknown_outcome`).
    pub received: u32,
    /// In-flight transfers discarded.
    pub write_ids: u32,
    /// Temporary files of the discarded transfers, for the caller to delete.
    pub temp_paths: Vec<String>,
}

/// The result of discarding one transfer inside a transaction.
pub(super) struct DiscardOutcome {
    /// Temporary file paths recorded for the transfer (row and first-chunk entry), deduplicated.
    pub temp_paths: Vec<String>,
    /// Chunk entries rewritten to `failed`.
    pub rewritten: u32,
}

/// A `completed` chunk entry whose stored `res` says `committed:true` keeps its success (9.6).
fn keeps_success(entry: &Entry) -> bool {
    entry.state == State::Completed
        && entry
            .result
            .as_ref()
            .is_some_and(|r| r.ok && r.body.get("committed").and_then(Value::as_bool) == Some(true))
}

/// The error stored on a discarded chunk (9.6: `not_found`, message `write_id discarded`).
fn discarded_error() -> ErrorObject {
    ErrorObject::new(ErrorCode::NotFound, "write_id discarded")
}

/// Discards a transfer inside `txn` (9.6 "A transfer is bound to its session", 10.7): removes
/// its `writes` row, rewrites every chunk entry that is not a committed success to `failed`
/// with `not_found`, and collects the temporary paths to delete.
pub(super) fn discard_in_txn(
    txn: &WriteTransaction,
    p: &WrapUri,
    write_id: RequestId,
    now: i64,
) -> Result<DiscardOutcome, LedgerError> {
    let mut temp_paths: Vec<String> = Vec::new();
    {
        let mut writes = txn.open_table(WRITES)?;
        let wkey = write_key(p, write_id);
        let removed = writes.remove(wkey.as_slice())?.map(|g| g.value().to_vec());
        if let Some(bytes) = removed {
            let row: WriteRow = serde_json::from_slice(&bytes)?;
            if !row.temp_path.is_empty() {
                temp_paths.push(row.temp_path);
            }
        }
    }
    let prefix = chunk_prefix(p, write_id);
    let ids: Vec<RequestId> = {
        let chunks = txn.open_table(CHUNKS)?;
        let mut ids = Vec::new();
        for item in chunks.range(prefix.as_slice()..)? {
            let (k, _) = item?;
            if !k.value().starts_with(&prefix) {
                break;
            }
            if let Some(id) = parse_chunk_key(k.value()) {
                ids.push(id);
            }
        }
        ids
    };
    let mut rewritten = 0u32;
    let mut entries = txn.open_table(ENTRIES)?;
    for &id in &ids {
        let key = entry_key(p, id);
        let Some(bytes) = entries.get(key.as_slice())?.map(|g| g.value().to_vec()) else {
            continue;
        };
        let mut entry: Entry = serde_json::from_slice(&bytes)?;
        if let Some(tp) = entry.chunk.as_ref().and_then(|c| c.temp_path.clone()) {
            if !tp.is_empty() && !temp_paths.contains(&tp) {
                temp_paths.push(tp);
            }
        }
        if keeps_success(&entry) || entry.state == State::Failed {
            continue;
        }
        if entry.state == State::Received && entry.chunk.as_ref().is_some_and(|c| c.is_final) {
            // The commit may have happened before a crash (rename done, ledger not yet
            // written): the outcome is unknown, so the entry stays `received` and a retry is
            // answered `unknown_outcome` (10.5, 10.8), never invited to append twice.
            continue;
        }
        entry.state = State::Failed;
        entry.result = Some(StoredResult {
            ok: false,
            body: Value::Object(serde_json::Map::new()),
            err: Some(discarded_error()),
        });
        entry.completed_at = Some(now);
        let encoded = encode(&entry)?;
        entries.insert(key.as_slice(), encoded.as_slice())?;
        rewritten += 1;
    }
    // The transfer no longer exists: drop its chunk index so a repeated discard is a no-op.
    {
        let mut chunks = txn.open_table(CHUNKS)?;
        for id in &ids {
            chunks.remove(chunk_key(p, write_id, *id).as_slice())?;
        }
    }
    Ok(DiscardOutcome {
        temp_paths,
        rewritten,
    })
}

impl Ledger {
    /// One TTL sweep (10.6): deletes every entry whose `received_at` is at least `ttl_ms` old
    /// (and its index rows), deletes `write_id` rows of the same age, and reports the `execute`
    /// jobs whose retained output must be evicted — those just deleted and those completed more
    /// than `output_retention_ms` ago (11.7).
    pub fn gc(&self, now: i64, cfg: &LedgerCfg) -> Result<GcReport, LedgerError> {
        let cutoff = now.saturating_sub(to_i64(cfg.ttl_ms));
        let retention_cutoff = now.saturating_sub(to_i64(cfg.output_retention_ms));
        let mut report = GcReport::default();
        let txn = self.db.begin_write()?;
        {
            let mut by_time = txn.open_table(BY_TIME)?;
            let expired_keys: Vec<(i64, Vec<u8>)> = {
                let mut keys = Vec::new();
                for item in by_time.iter()? {
                    let (k, _) = item?;
                    let (received_at, key) = k.value();
                    if received_at > cutoff {
                        break;
                    }
                    keys.push((received_at, key.to_vec()));
                }
                keys
            };
            let mut entries = txn.open_table(ENTRIES)?;
            let mut chunks = txn.open_table(CHUNKS)?;
            for (received_at, key) in expired_keys {
                by_time.remove((received_at, key.as_slice()))?;
                let removed = entries.remove(key.as_slice())?.map(|g| g.value().to_vec());
                if let Some(bytes) = removed {
                    let entry: Entry = serde_json::from_slice(&bytes)?;
                    if let Some(c) = &entry.chunk {
                        let ck = chunk_key(&entry.principal, c.write_id, entry.id);
                        chunks.remove(ck.as_slice())?;
                    }
                    if entry.op == "execute" {
                        report.expired.push((entry.sid, entry.id));
                    }
                    report.entries_removed += 1;
                }
            }
            for item in entries.iter()? {
                let (_, v) = item?;
                let entry: Entry = serde_json::from_slice(v.value())?;
                let lapsed = entry.op == "execute"
                    && entry.state == State::Completed
                    && entry.completed_at.is_some_and(|c| c <= retention_cutoff);
                if lapsed {
                    report.expired.push((entry.sid, entry.id));
                }
            }
            let mut writes = txn.open_table(WRITES)?;
            let old_rows: Vec<Vec<u8>> = {
                let mut keys = Vec::new();
                for item in writes.iter()? {
                    let (k, v) = item?;
                    let row: WriteRow = serde_json::from_slice(v.value())?;
                    if row.opened_at <= cutoff {
                        keys.push(k.value().to_vec());
                    }
                }
                keys
            };
            for key in old_rows {
                writes.remove(key.as_slice())?;
                report.transfers_removed += 1;
            }
        }
        txn.commit()?;
        Ok(report)
    }

    /// The startup pass of 10.7, run before any connection is accepted.
    ///
    /// `running` entries become `completed` with an exit object whose `reason` is
    /// `service_stop` when `clean_stop` is `true` (the previous run left a final seal, 15.7) and
    /// `unknown` otherwise; the exit code is `0xC000013A` and the hashes, byte counts, `truncated`
    /// and last sequence numbers are recomputed over the retention files (11.7), so they describe
    /// the retained prefix. `received` entries are left alone. Every in-flight `write_id` is
    /// discarded as in 9.6 and its temporary paths are returned for deletion. One committed
    /// transaction covers the whole pass.
    pub fn reconcile_on_start(
        &self,
        clean_stop: bool,
        now: i64,
        retention: &RetentionStore,
    ) -> Result<ReconcileReport, LedgerError> {
        let mut report = ReconcileReport::default();
        let txn = self.db.begin_write()?;
        let inflight: Vec<(WrapUri, RequestId)> = {
            let writes = txn.open_table(WRITES)?;
            let mut out = Vec::new();
            for item in writes.iter()? {
                let (k, v) = item?;
                let row: WriteRow = serde_json::from_slice(v.value())?;
                if row.committed {
                    continue;
                }
                if let Some(pair) = parse_pair_key(k.value()) {
                    out.push(pair);
                }
            }
            out
        };
        for (p, write_id) in inflight {
            let outcome = discard_in_txn(&txn, &p, write_id, now)?;
            tracing::info!(principal = %p, %write_id, rewritten = outcome.rewritten, "discarded in-flight transfer");
            for tp in outcome.temp_paths {
                if !report.temp_paths.contains(&tp) {
                    report.temp_paths.push(tp);
                }
            }
            report.write_ids += 1;
        }
        {
            let mut entries = txn.open_table(ENTRIES)?;
            let mut running: Vec<(Vec<u8>, Entry)> = Vec::new();
            for item in entries.iter()? {
                let (k, v) = item?;
                let entry: Entry = serde_json::from_slice(v.value())?;
                match entry.state {
                    State::Running => running.push((k.value().to_vec(), entry)),
                    State::Received => report.received += 1,
                    _ => {}
                }
            }
            let reason = if clean_stop {
                ExitReason::ServiceStop
            } else {
                ExitReason::Unknown
            };
            for (key, mut entry) in running {
                let summary = match retention.summary_from_files(entry.sid, entry.id) {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::warn!(job_id = %entry.id, error = %e, "no retained output for a reconciled job");
                        OutputSummary::default()
                    }
                };
                let exit = ExitInfo {
                    exit_code: HOST_TERMINATED_EXIT_CODE,
                    reason,
                    duration_ms: u64::try_from(now.saturating_sub(entry.received_at)).unwrap_or(0),
                    stdout_bytes: summary.stdout_bytes,
                    stderr_bytes: summary.stderr_bytes,
                    stdout_sha256: summary.stdout_sha256,
                    stderr_sha256: summary.stderr_sha256,
                    truncated: summary.truncated,
                    last_stdout_seq: summary.last_stdout_seq,
                    last_stderr_seq: summary.last_stderr_seq,
                };
                let body = json!({
                    "job_id": entry.id,
                    "pid": entry.pid.unwrap_or(0),
                    "state": "completed",
                    "exit": exit,
                    "output_evicted": false,
                });
                entry.state = State::Completed;
                entry.result = Some(StoredResult {
                    ok: true,
                    body,
                    err: None,
                });
                entry.completed_at = Some(now);
                let encoded = encode(&entry)?;
                entries.insert(key.as_slice(), encoded.as_slice())?;
                report.running += 1;
            }
        }
        txn.commit()?;
        tracing::info!(
            running = report.running,
            received = report.received,
            write_ids = report.write_ids,
            "ledger reconciled"
        );
        Ok(report)
    }
}
