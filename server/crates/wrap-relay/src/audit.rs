//! The relay's own audit log (`docs/PROTOCOL.md` 14.7): append-only JSONL at
//! `<data_dir>/audit/relay-YYYYMMDD.jsonl`, hash-chained exactly like the host's (15.3, 15.4)
//! with `relay_uri` in place of `host_uri`, using [`wrap_proto::audit::Chain`].
//!
//! Files rotate daily (UTC) and at `audit.rotate_bytes` (16.14); a size rotation within one day
//! continues in `relay-YYYYMMDD.<n>.jsonl`. The first record of every file chains from the last
//! `hash` of the previous file (15.4), and the chain resumes from the newest file at start, so a
//! relay restart never restarts the chain. Every record is written with one `write_all` of one
//! LF-terminated line followed by `sync_data` (durable before the operation it records is
//! answered). The relay never deletes an audit file; retention is the deployment's job (16.14).

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use parking_lot::Mutex;
use serde::Serialize;
use serde_json::{Map, Value};
use wrap_proto::audit::{verify_records, Chain, ChainError, ChainSummary};

/// One audit record as read back: a JSON object (15.3).
pub type Record = Map<String, Value>;

/// File name prefix of the relay audit files (14.7).
pub const FILE_PREFIX: &str = "relay-";
/// File name suffix of the relay audit files (14.7).
pub const FILE_SUFFIX: &str = ".jsonl";

/// Why the audit log could not be opened, written or read.
#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    /// A file or directory operation failed.
    #[error("{path}: {source}")]
    Io {
        /// The file or directory.
        path: PathBuf,
        /// The underlying error.
        #[source]
        source: io::Error,
    },
    /// A line of an existing audit file is not a JSON object.
    #[error("{path}:{line}: {reason}")]
    Parse {
        /// The file.
        path: PathBuf,
        /// 1-based line number.
        line: usize,
        /// What is wrong.
        reason: String,
    },
    /// The chain does not verify (15.4); names the first divergent `seq`.
    #[error("audit chain: {0}")]
    Chain(#[from] ChainError),
    /// A record could not be serialised (a bug, never input-dependent).
    #[error("audit record: {0}")]
    Encode(String),
    /// The blocking writer task was lost (runtime shutting down).
    #[error("audit writer task failed: {0}")]
    Join(String),
}

fn io_err(path: &Path, source: io::Error) -> AuditError {
    AuditError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// A peer address as audited (14.7 `peer {ip, port}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PeerAddr {
    /// The IP address, textual.
    pub ip: String,
    /// The TCP port.
    pub port: u16,
}

impl From<std::net::SocketAddr> for PeerAddr {
    fn from(a: std::net::SocketAddr) -> Self {
        PeerAddr {
            ip: a.ip().to_canonical().to_string(),
            port: a.port(),
        }
    }
}

impl std::fmt::Display for PeerAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.ip, self.port)
    }
}

/// `connect.result` (14.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectResult {
    /// A pairing was minted and announced to the host.
    Pending,
    /// No registration for `host_id`, or the host did not accept `relay_open`.
    NotFound,
    /// The pairing ACL denied it (14.6).
    PolicyDenied,
    /// A rate or pending/splice cap was reached (14.6).
    LimitExceeded,
}

/// `close.reason` (14.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CloseReason {
    /// The host side closed first.
    HostClosed,
    /// The agent side closed first.
    AgentClosed,
    /// No bytes for `relay_idle_ms` (14.5).
    Idle,
    /// A `PENDING` pairing was not completed within `pairing_ttl_ms` (14.5).
    Expired,
    /// The relay is stopping.
    RelayStop,
}

/// The five relay record types of 14.7, with the fields beyond the common ones (`ts`, `seq`,
/// `prev`, `hash`, `type`, `relay_uri`), which [`RelayAudit::append`] adds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RelayRecord {
    /// `relay_register` accepted.
    Register {
        /// The registered host URI.
        host_id: String,
        /// Fingerprint of the host's outer certificate (5.4).
        host_fp: String,
        /// Relay-assigned control connection id.
        conn_id: String,
        /// The host's address.
        peer: PeerAddr,
        /// The clamped `ttl_ms`.
        ttl_ms: u64,
        /// The control connection this one replaced (newest wins, 14.5), or `null`.
        superseded_conn_id: Option<String>,
    },
    /// `relay_connect` processed.
    Connect {
        /// The agent principal.
        agent_uri: String,
        /// Fingerprint of the agent's outer certificate.
        agent_fp: String,
        /// The requested host.
        host_id: String,
        /// The agent's address.
        peer: PeerAddr,
        /// The minted pairing, `null` unless `result` is `pending`.
        pairing_id: Option<String>,
        /// The outcome.
        result: ConnectResult,
    },
    /// Both data connections arrived.
    Pair {
        /// The pairing.
        pairing_id: String,
        /// The host principal.
        host_id: String,
        /// The agent principal.
        agent_uri: String,
        /// The host data connection's address.
        host_peer: PeerAddr,
        /// The agent data connection's address.
        agent_peer: PeerAddr,
        /// Milliseconds from `connect` to splice.
        wait_ms: u64,
    },
    /// A splice ended or a pairing expired.
    Close {
        /// The pairing.
        pairing_id: String,
        /// The host principal.
        host_id: String,
        /// The agent principal.
        agent_uri: String,
        /// Why it ended.
        reason: CloseReason,
        /// Bytes copied host → agent.
        bytes_host_to_agent: u64,
        /// Bytes copied agent → host.
        bytes_agent_to_host: u64,
        /// Milliseconds from pairing (or from `connect` for an expired pairing) to close.
        duration_ms: u64,
    },
    /// A `relay_seal` was answered or refused.
    Countersign {
        /// The host that sent the seal.
        host_id: String,
        /// The host's seal `seq`.
        seal_seq: u64,
        /// The host's seal `cumulative_hash`.
        cumulative_hash: String,
        /// The relay clock as signed (also the record's `ts`).
        relay_ts: i64,
        /// `true` when the seal regressed and was refused with `id_conflict`.
        refused: bool,
    },
}

/// The audit file of a `(day, index)` position: `relay-YYYYMMDD.jsonl` for index 0,
/// `relay-YYYYMMDD.<n>.jsonl` after a size rotation.
pub fn file_name(day: &str, index: u32) -> String {
    if index == 0 {
        format!("{FILE_PREFIX}{day}{FILE_SUFFIX}")
    } else {
        format!("{FILE_PREFIX}{day}.{index}{FILE_SUFFIX}")
    }
}

fn parse_file_name(name: &str) -> Option<(String, u32)> {
    let stem = name.strip_prefix(FILE_PREFIX)?.strip_suffix(FILE_SUFFIX)?;
    let (day, index) = match stem.split_once('.') {
        Some((day, n)) => (day, n.parse::<u32>().ok()?),
        None => (stem, 0),
    };
    if day.len() != 8 || !day.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((day.to_owned(), index))
}

/// Every relay audit file of `dir` in chain order (day, then rotation index).
pub fn list_files(dir: &Path) -> Result<Vec<(String, u32, PathBuf)>, AuditError> {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(io_err(dir, e)),
    };
    let mut files = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| io_err(dir, e))?;
        let name = entry.file_name();
        if let Some((day, index)) = name.to_str().and_then(parse_file_name) {
            files.push((day, index, entry.path()));
        }
    }
    files.sort_by(|a, b| (&a.0, a.1).cmp(&(&b.0, b.1)));
    Ok(files)
}

/// Reads every record of one file.
pub fn read_file(path: &Path) -> Result<Vec<Map<String, Value>>, AuditError> {
    let file = File::open(path).map_err(|e| io_err(path, e))?;
    let mut out = Vec::new();
    for (i, line) in BufReader::new(file).lines().enumerate() {
        let line = line.map_err(|e| io_err(path, e))?;
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<Value>(&line) {
            Ok(Value::Object(map)) => out.push(map),
            Ok(_) => {
                return Err(AuditError::Parse {
                    path: path.to_path_buf(),
                    line: i + 1,
                    reason: "not a JSON object".to_owned(),
                })
            }
            Err(e) => {
                return Err(AuditError::Parse {
                    path: path.to_path_buf(),
                    line: i + 1,
                    reason: e.to_string(),
                })
            }
        }
    }
    Ok(out)
}

/// Every record of the relay audit directory, in chain order.
pub fn read_all(dir: &Path) -> Result<Vec<Map<String, Value>>, AuditError> {
    let mut out = Vec::new();
    for (_, _, path) in list_files(dir)? {
        out.extend(read_file(&path)?);
    }
    Ok(out)
}

/// Verifies the whole relay chain across files (15.4, 15.9 applied to 14.7). An empty
/// directory is [`ChainError::Empty`].
pub fn verify(dir: &Path) -> Result<ChainSummary, AuditError> {
    let records = read_all(dir)?;
    Ok(verify_records(records.iter())?)
}

/// The `countersign` records of one host, in chain order: what
/// `wrap-relay export-countersigns --host <uri>` prints (14.7, 15.9). The chain is verified
/// first; a broken chain is an error, never a silent partial export.
pub fn countersigns_for(dir: &Path, host_id: &str) -> Result<Vec<Map<String, Value>>, AuditError> {
    let records = read_all(dir)?;
    if records.is_empty() {
        return Ok(Vec::new());
    }
    verify_records(records.iter())?;
    Ok(records
        .into_iter()
        .filter(|r| {
            r.get("type").and_then(Value::as_str) == Some("countersign")
                && r.get("host_id").and_then(Value::as_str) == Some(host_id)
        })
        .collect())
}

/// The last accepted `(seal_seq, cumulative_hash)` per host, rebuilt from the chain at start so
/// that regression refusal survives a relay restart (14.7).
pub fn last_countersigns(
    records: &[Map<String, Value>],
) -> std::collections::HashMap<String, (u64, String)> {
    let mut last = std::collections::HashMap::new();
    for r in records {
        if r.get("type").and_then(Value::as_str) != Some("countersign") {
            continue;
        }
        if r.get("refused").and_then(Value::as_bool) != Some(false) {
            continue;
        }
        let (Some(host), Some(seq), Some(hash)) = (
            r.get("host_id").and_then(Value::as_str),
            r.get("seal_seq").and_then(Value::as_u64),
            r.get("cumulative_hash").and_then(Value::as_str),
        ) else {
            continue;
        };
        last.insert(host.to_owned(), (seq, hash.to_owned()));
    }
    last
}

/// The UTC day `YYYYMMDD` of a Unix-ms timestamp.
pub fn day_of(ts_ms: i64) -> String {
    let secs = ts_ms.div_euclid(1000);
    match time::OffsetDateTime::from_unix_timestamp(secs) {
        Ok(t) => format!("{:04}{:02}{:02}", t.year(), u8::from(t.month()), t.day()),
        Err(_) => "19700101".to_owned(),
    }
}

struct Writer {
    chain: Chain,
    file: Option<File>,
    day: String,
    index: u32,
    bytes: u64,
}

/// The relay audit writer (14.7).
pub struct RelayAudit {
    dir: PathBuf,
    relay_uri: String,
    rotate_bytes: u64,
    writer: Mutex<Writer>,
}

impl std::fmt::Debug for RelayAudit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayAudit")
            .field("dir", &self.dir)
            .field("relay_uri", &self.relay_uri)
            .finish_non_exhaustive()
    }
}

impl RelayAudit {
    /// Opens (creating) the audit directory and resumes the chain from the newest record, or
    /// starts at genesis when there is none (15.4). Returns the writer and every existing record
    /// (the caller rebuilds the countersign state from them).
    pub fn open(
        dir: &Path,
        relay_uri: &str,
        rotate_bytes: u64,
    ) -> Result<(Arc<RelayAudit>, Vec<Record>), AuditError> {
        fs::create_dir_all(dir).map_err(|e| io_err(dir, e))?;
        let records = read_all(dir)?;
        let chain = if records.is_empty() {
            Chain::genesis()
        } else {
            let summary = verify_records(records.iter())?;
            Chain::resume(summary.last_seq, summary.last_hash)
        };
        let (day, index) = list_files(dir)?
            .last()
            .map(|(d, i, _)| (d.clone(), *i))
            .unwrap_or_default();
        let audit = RelayAudit {
            dir: dir.to_path_buf(),
            relay_uri: relay_uri.to_owned(),
            rotate_bytes,
            writer: Mutex::new(Writer {
                chain,
                file: None,
                day,
                index,
                bytes: 0,
            }),
        };
        Ok((Arc::new(audit), records))
    }

    /// The audit directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The `seq` of the last record written (0 before genesis).
    pub fn current_seq(&self) -> u64 {
        self.writer.lock().chain.seq
    }

    /// Appends one record with `ts` = now and returns its `seq`.
    pub fn append(&self, record: &RelayRecord) -> Result<u64, AuditError> {
        self.append_at(wrap_proto::now_ms(), record)
    }

    /// Appends one record with the given `ts` (the countersign record's `ts` is its `relay_ts`)
    /// and returns its `seq`. The record is on disk (`sync_data`) when this returns; a failed
    /// write leaves the chain position unchanged.
    pub fn append_at(&self, ts: i64, record: &RelayRecord) -> Result<u64, AuditError> {
        let mut map = match serde_json::to_value(record) {
            Ok(Value::Object(map)) => map,
            Ok(_) => return Err(AuditError::Encode("record is not an object".to_owned())),
            Err(e) => return Err(AuditError::Encode(e.to_string())),
        };
        map.insert("ts".to_owned(), Value::from(ts));
        map.insert(
            "relay_uri".to_owned(),
            Value::String(self.relay_uri.clone()),
        );

        let mut w = self.writer.lock();
        let mut chain = w.chain.clone();
        let line_map = chain.append(map);
        let mut line = serde_json::to_vec(&Value::Object(line_map))
            .map_err(|e| AuditError::Encode(e.to_string()))?;
        line.push(b'\n');

        let day = day_of(ts);
        let line_len = u64::try_from(line.len()).unwrap_or(u64::MAX);
        let rotate = w.file.is_none()
            || w.day != day
            || w.bytes.saturating_add(line_len) > self.rotate_bytes;
        if rotate {
            let (next_day, next_index) = if w.file.is_none() && w.day == day {
                // First write of this run: continue the newest file of today (it may be full).
                (day.clone(), w.index)
            } else if w.day == day {
                (day.clone(), w.index.saturating_add(1))
            } else {
                (day.clone(), 0)
            };
            let mut index = next_index;
            loop {
                let path = self.dir.join(file_name(&next_day, index));
                let existing = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                if existing > 0 && existing.saturating_add(line_len) > self.rotate_bytes {
                    index = index.saturating_add(1);
                    continue;
                }
                let file = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&path)
                    .map_err(|e| io_err(&path, e))?;
                w.file = Some(file);
                w.day = next_day;
                w.index = index;
                w.bytes = existing;
                break;
            }
        }
        let path = self.dir.join(file_name(&w.day, w.index));
        let Some(file) = w.file.as_mut() else {
            return Err(io_err(&path, io::Error::other("audit file not open")));
        };
        file.write_all(&line).map_err(|e| io_err(&path, e))?;
        file.sync_data().map_err(|e| io_err(&path, e))?;
        w.bytes = w.bytes.saturating_add(line_len);
        let seq = chain.seq;
        w.chain = chain;
        Ok(seq)
    }

    /// [`RelayAudit::append`] on the blocking pool, for async callers (the write fsyncs).
    pub async fn append_async(self: &Arc<Self>, record: RelayRecord) -> Result<u64, AuditError> {
        let audit = Arc::clone(self);
        tokio::task::spawn_blocking(move || audit.append(&record))
            .await
            .map_err(|e| AuditError::Join(e.to_string()))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer() -> PeerAddr {
        PeerAddr {
            ip: "203.0.113.40".to_owned(),
            port: 58822,
        }
    }

    fn register(n: u32) -> RelayRecord {
        RelayRecord::Register {
            host_id: "wrap://host/build-07".to_owned(),
            host_fp: "ab".repeat(32),
            conn_id: format!("rc-{n}"),
            peer: peer(),
            ttl_ms: 60_000,
            superseded_conn_id: None,
        }
    }

    #[test]
    fn records_have_the_14_7_shape() {
        let dir = tempfile::tempdir().unwrap();
        let (audit, existing) =
            RelayAudit::open(dir.path(), "wrap://relay/edge-01", 1 << 24).unwrap();
        assert!(existing.is_empty());
        assert_eq!(audit.append(&register(1)).unwrap(), 1);
        let rec = RelayRecord::Connect {
            agent_uri: "wrap://agent/ci-07".to_owned(),
            agent_fp: "cd".repeat(32),
            host_id: "wrap://host/build-07".to_owned(),
            peer: peer(),
            pairing_id: None,
            result: ConnectResult::NotFound,
        };
        assert_eq!(audit.append(&rec).unwrap(), 2);
        let records = read_all(dir.path()).unwrap();
        assert_eq!(records.len(), 2);
        let r = &records[0];
        assert_eq!(r["type"], "register");
        assert_eq!(r["relay_uri"], "wrap://relay/edge-01");
        assert_eq!(r["superseded_conn_id"], Value::Null);
        assert_eq!(r["peer"]["port"], 58822);
        assert_eq!(r["prev"], wrap_proto::ZERO_HASH);
        assert_eq!(records[1]["result"], "not_found");
        assert_eq!(records[1]["pairing_id"], Value::Null);
        assert_eq!(records[1]["prev"], r["hash"]);
        let s = verify(dir.path()).unwrap();
        assert_eq!((s.first_seq, s.last_seq, s.count), (1, 2, 2));
    }

    #[test]
    fn chain_resumes_across_reopen_and_size_rotation() {
        let dir = tempfile::tempdir().unwrap();
        {
            let (audit, _) = RelayAudit::open(dir.path(), "wrap://relay/edge-01", 400).unwrap();
            for n in 0..5 {
                audit.append(&register(n)).unwrap();
            }
        }
        let files = list_files(dir.path()).unwrap();
        assert!(
            files.len() >= 2,
            "size rotation produced several files: {files:?}"
        );
        let (audit, existing) = RelayAudit::open(dir.path(), "wrap://relay/edge-01", 400).unwrap();
        assert_eq!(existing.len(), 5);
        assert_eq!(audit.current_seq(), 5);
        assert_eq!(audit.append(&register(9)).unwrap(), 6);
        let s = verify(dir.path()).unwrap();
        assert_eq!((s.first_seq, s.last_seq), (1, 6));

        // Tampering with any line breaks verification and reopening.
        let (_, _, first) = &list_files(dir.path()).unwrap()[0];
        let text = fs::read_to_string(first).unwrap().replace("rc-0", "rc-X");
        fs::write(first, text).unwrap();
        assert!(matches!(verify(dir.path()), Err(AuditError::Chain(_))));
        assert!(RelayAudit::open(dir.path(), "wrap://relay/edge-01", 400).is_err());
    }

    #[test]
    fn file_names_sort_in_chain_order() {
        assert_eq!(file_name("20261026", 0), "relay-20261026.jsonl");
        assert_eq!(file_name("20261026", 2), "relay-20261026.2.jsonl");
        assert_eq!(
            parse_file_name("relay-20261026.jsonl"),
            Some(("20261026".to_owned(), 0))
        );
        assert_eq!(
            parse_file_name("relay-20261026.12.jsonl"),
            Some(("20261026".to_owned(), 12))
        );
        assert_eq!(parse_file_name("relay-2026102.jsonl"), None);
        assert_eq!(parse_file_name("wrap-20261026.jsonl"), None);
        assert_eq!(day_of(1_792_944_000_000), "20261025");
    }

    #[test]
    fn last_countersigns_ignores_refusals() {
        let dir = tempfile::tempdir().unwrap();
        let (audit, _) = RelayAudit::open(dir.path(), "wrap://relay/edge-01", 1 << 24).unwrap();
        let cs = |seq: u64, refused: bool| RelayRecord::Countersign {
            host_id: "wrap://host/build-07".to_owned(),
            seal_seq: seq,
            cumulative_hash: format!("{seq:064x}"),
            relay_ts: 1,
            refused,
        };
        audit.append(&cs(4, false)).unwrap();
        audit.append(&cs(2, true)).unwrap();
        let last = last_countersigns(&read_all(dir.path()).unwrap());
        assert_eq!(last["wrap://host/build-07"], (4, format!("{:064x}", 4)));
        assert_eq!(
            countersigns_for(dir.path(), "wrap://host/build-07")
                .unwrap()
                .len(),
            2
        );
        assert!(countersigns_for(dir.path(), "wrap://host/other")
            .unwrap()
            .is_empty());
    }
}
