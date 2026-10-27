//! `wrapd verify-audit` (`docs/PROTOCOL.md` 15.9): recomputes the whole chain across files,
//! checks `prev` linkage across file boundaries and every seal's `cumulative_hash`, and reports
//! the first divergence and every start not preceded by a final seal (an unclean shutdown).
//!
//! The cross-checks against the `WRAP/Operational` Event Log and the relay's exported
//! countersign records need those external inputs and are done by the caller.

use std::path::{Path, PathBuf};

use serde_json::{Map, Value};
use wrap_proto::audit::{verify_records, ChainError};

use super::file::{list_files, read_lines, Line};
use super::records::RECORD_TYPES;
use super::AuditError;

/// What [`verify`] found in a log that verified.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerifyReport {
    /// The files verified, in chain order.
    pub files: Vec<PathBuf>,
    /// Records verified.
    pub records: u64,
    /// `seq` of the first record.
    pub first_seq: u64,
    /// `seq` of the last record.
    pub last_seq: u64,
    /// `hash` of the last record.
    pub last_hash: String,
    /// Seals checked.
    pub seals: u64,
    /// `seq` of the last seal.
    pub last_seal_seq: Option<u64>,
    /// `seq` of every `service_start` not preceded by `service_stop` and a final seal (15.9:
    /// reported as an unclean shutdown).
    pub unclean_starts: Vec<u64>,
    /// Whether the log ends with `service_stop` followed by its final seal.
    pub ends_clean: bool,
    /// Lines that are not JSON objects (e.g. torn by a crash mid-write): `(file, line)`. They
    /// carry no `seq` and do not break the chain, but are reported.
    pub bad_lines: Vec<(PathBuf, usize)>,
}

/// Tracks the "final seal" condition of 15.7/15.9 across records: ignoring `countersign`
/// records (the final seal's countersignature follows it, 16.10 step 7), the last record is a
/// `seal` and the last record before it that is neither a `seal` nor a `rotate` is
/// `service_stop`.
#[derive(Debug, Default, Clone)]
pub(super) struct StopTracker {
    last_type: Option<String>,
    last_significant: Option<String>,
}

impl StopTracker {
    /// Feeds the next record's `type`.
    pub fn push(&mut self, ty: &str) {
        if ty == "countersign" {
            return;
        }
        if ty != "seal" && ty != "rotate" {
            self.last_significant = Some(ty.to_owned());
        }
        self.last_type = Some(ty.to_owned());
    }

    /// Whether the records so far end with a clean stop.
    pub fn clean(&self) -> bool {
        self.last_type.as_deref() == Some("seal")
            && self.last_significant.as_deref() == Some("service_stop")
    }
}

fn locate(lines: &[(usize, u64)], seq: u64) -> usize {
    lines
        .iter()
        .find(|(_, s)| *s == seq)
        .map_or(0, |(line, _)| *line)
}

fn chain_seq(e: &ChainError) -> u64 {
    match e {
        ChainError::Field { seq, .. }
        | ChainError::Hash { seq, .. }
        | ChainError::Prev { seq, .. }
        | ChainError::Seal { seq, .. }
        | ChainError::SealRange { seq, .. } => *seq,
        ChainError::Seq { got, .. } => *got,
        ChainError::Empty => 0,
    }
}

/// Verifies every audit file of `dir` (15.9).
pub fn verify(dir: &Path) -> Result<VerifyReport, AuditError> {
    let files = list_files(dir)?;
    if files.is_empty() {
        return Err(AuditError::NoAuditFiles(dir.to_path_buf()));
    }
    let mut report = VerifyReport::default();
    // The last record of the previous file: prepended to the next file's run so that
    // verify_records checks the linkage across the boundary and seals that cover it.
    let mut carried: Option<Map<String, Value>> = None;
    let mut stops = StopTracker::default();
    for (_, _, path) in files {
        let (lines, _) = read_lines(&path)?;
        let mut records: Vec<Map<String, Value>> = Vec::with_capacity(lines.len() + 1);
        let mut seq_lines: Vec<(usize, u64)> = Vec::new();
        if let Some(prev) = carried.take() {
            records.push(prev);
        }
        for (line_no, line) in lines {
            match line {
                Line::Bad => report.bad_lines.push((path.clone(), line_no)),
                Line::Record(map) => {
                    let ty = map.get("type").and_then(Value::as_str).unwrap_or_default();
                    if !RECORD_TYPES.contains(&ty) {
                        return Err(AuditError::Invalid {
                            file: path.clone(),
                            line: line_no,
                            detail: format!("unknown record type {ty:?}"),
                        });
                    }
                    if map.get("host_uri").and_then(Value::as_str).is_none() {
                        return Err(AuditError::Invalid {
                            file: path.clone(),
                            line: line_no,
                            detail: "host_uri missing".to_owned(),
                        });
                    }
                    let seq = map.get("seq").and_then(Value::as_u64).unwrap_or_default();
                    if ty == "service_start" && report.records > 0 && !stops.clean() {
                        report.unclean_starts.push(seq);
                    }
                    if ty == "seal" {
                        report.seals += 1;
                        report.last_seal_seq = Some(seq);
                    }
                    stops.push(ty);
                    seq_lines.push((line_no, seq));
                    records.push(map);
                    report.records += 1;
                }
            }
        }
        if records.is_empty() {
            report.files.push(path);
            continue;
        }
        let summary = verify_records(records.iter()).map_err(|source| AuditError::Chain {
            file: path.clone(),
            line: locate(&seq_lines, chain_seq(&source)),
            source,
        })?;
        if report.first_seq == 0 {
            report.first_seq = summary.first_seq;
        }
        report.last_seq = summary.last_seq;
        report.last_hash = summary.last_hash.clone();
        carried = records.pop();
        report.files.push(path);
    }
    report.ends_clean = stops.clean();
    Ok(report)
}
