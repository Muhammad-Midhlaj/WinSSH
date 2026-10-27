//! The audit hash chain shared by the host and the relay (`docs/PROTOCOL.md` 15.3–15.6, 14.7).
//!
//! Every record carries `ts`, `seq`, `prev`, `hash` and `type` (15.3). `hash` is the lowercase
//! hex SHA-256 of the canonical JSON (15.4, [`crate::canonical`]) of the record without its
//! `hash` member; `prev` of record N is the `hash` of record N−1, all zeroes for genesis. A seal's
//! `cumulative_hash` is the `hash` of the last record it covers (15.6, 15.7). The relay's chain
//! is built the same way with `relay_uri` in place of `host_uri` (14.7).

use serde_json::{Map, Value};

use crate::canonical::{canonical_json, sha256_hex};

/// `prev` of the genesis record: 64 zeros (15.3, 15.4).
pub const ZERO_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// The `hash` of a record (15.4): SHA-256 of the canonical JSON of the record with the `hash`
/// member removed. Any other member, including an unknown one, takes part (19).
pub fn record_hash(record: &Map<String, Value>) -> String {
    let mut without_hash = record.clone();
    without_hash.remove("hash");
    sha256_hex(&canonical_json(&Value::Object(without_hash)))
}

/// The writer's position in a chain: the last `seq` assigned and the last `hash` written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chain {
    /// The `seq` of the last record appended; 0 before genesis (15.3).
    pub seq: u64,
    /// The `hash` of the last record appended; [`ZERO_HASH`] before genesis (15.4).
    pub prev: String,
}

impl Chain {
    /// The position before the first record of a host's or relay's life (15.4): the next record
    /// gets `seq` 1 and `prev` all zeroes.
    pub fn genesis() -> Self {
        Chain {
            seq: 0,
            prev: ZERO_HASH.to_owned(),
        }
    }

    /// The position after an existing record, e.g. the last record of the previous file on
    /// rotation (15.4) or of the previous run at start.
    pub fn resume(last_seq: u64, last_hash: impl Into<String>) -> Self {
        Chain {
            seq: last_seq,
            prev: last_hash.into(),
        }
    }

    /// Appends a record (15.3, 15.4): sets its `seq` to the next value and its `prev` to the
    /// previous `hash`, computes and inserts `hash`, advances the chain and returns the record
    /// ready to be written as one JSONL line. Any `seq`, `prev` or `hash` already present in
    /// `record` is overwritten.
    pub fn append(&mut self, mut record: Map<String, Value>) -> Map<String, Value> {
        let seq = self.seq.saturating_add(1);
        record.insert("seq".to_owned(), Value::from(seq));
        record.insert("prev".to_owned(), Value::String(self.prev.clone()));
        record.remove("hash");
        let hash = record_hash(&record);
        record.insert("hash".to_owned(), Value::String(hash.clone()));
        self.seq = seq;
        self.prev = hash;
        record
    }
}

/// What [`verify_records`] found in a chain that verified.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ChainSummary {
    /// Number of records verified.
    pub count: u64,
    /// `seq` of the first record seen.
    pub first_seq: u64,
    /// `seq` of the last record seen.
    pub last_seq: u64,
    /// `hash` of the last record seen: the `prev` a continuation must carry.
    pub last_hash: String,
    /// Number of `seal` records whose `cumulative_hash` was checked.
    pub seals: u64,
    /// `seq` of the last `seal` record seen, if any.
    pub last_seal_seq: Option<u64>,
}

/// The first divergence [`verify_records`] found; every variant names the record's `seq`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChainError {
    /// A common field (15.3) or seal field (15.7) is missing or has the wrong type. `seq` is the
    /// record's own `seq`, or the expected one when `seq` itself is the problem.
    #[error("record {seq}: field `{field}` missing or mistyped")]
    Field {
        /// The record's `seq`.
        seq: u64,
        /// The offending field.
        field: &'static str,
    },
    /// The stored `hash` is not the hash of the record (15.4): the record was edited.
    #[error("record {seq}: stored hash {stored} but computed {computed}")]
    Hash {
        /// The record's `seq`.
        seq: u64,
        /// The `hash` member found.
        stored: String,
        /// The hash recomputed over the record.
        computed: String,
    },
    /// `prev` is not the previous record's `hash` (15.4): a record was removed, reordered or replaced.
    #[error("record {seq}: prev {stored} but the previous hash is {expected}")]
    Prev {
        /// The record's `seq`.
        seq: u64,
        /// The `prev` member found.
        stored: String,
        /// The hash of the record before it.
        expected: String,
    },
    /// `seq` is not one more than the previous record's (15.3), or the first record has `seq` 0.
    #[error("record {got}: expected seq {expected}")]
    Seq {
        /// The `seq` that should have followed.
        expected: u64,
        /// The `seq` found.
        got: u64,
    },
    /// A seal's `cumulative_hash` is not the `hash` of the record its `last_seq` names (15.6, 15.7).
    #[error("seal {seq}: cumulative_hash {stored} but record {last_seq} has hash {expected}")]
    Seal {
        /// The seal's `seq`.
        seq: u64,
        /// The `cumulative_hash` found.
        stored: String,
        /// The `seq` the seal claims to cover.
        last_seq: u64,
        /// The hash of that record.
        expected: String,
    },
    /// A seal's `count`, `first_seq` and `last_seq` do not describe one contiguous range, or the
    /// range does not end at the record just before the seal (`last_seq != seq - 1`): a seal is
    /// appended immediately after the last record it covers (15.6, 15.7).
    #[error(
        "seal {seq}: count {count}, first_seq {first_seq}..=last_seq {last_seq} do not describe the records just before it"
    )]
    SealRange {
        /// The seal's `seq`.
        seq: u64,
        /// The seal's `count`.
        count: u64,
        /// The seal's `first_seq`.
        first_seq: u64,
        /// The seal's `last_seq`.
        last_seq: u64,
    },
    /// The iterator yielded no records.
    #[error("no records to verify")]
    Empty,
}

fn field_str<'a>(
    record: &'a Map<String, Value>,
    seq: u64,
    field: &'static str,
) -> Result<&'a str, ChainError> {
    record
        .get(field)
        .and_then(Value::as_str)
        .ok_or(ChainError::Field { seq, field })
}

fn field_u64(
    record: &Map<String, Value>,
    seq: u64,
    field: &'static str,
) -> Result<u64, ChainError> {
    record
        .get(field)
        .and_then(Value::as_u64)
        .ok_or(ChainError::Field { seq, field })
}

/// Verifies a run of consecutive records (15.4, 15.9 `verify-audit`): recomputes every `hash`,
/// checks that each `prev` is the previous record's `hash` and each `seq` the previous plus one,
/// and checks every `seal` (15.7): it covers the records up to the one just before it
/// (`last_seq == seq − 1`), `count` equals `last_seq − first_seq + 1` (or is 0), and
/// `cumulative_hash` equals the `hash` of record `last_seq` (15.6: "which is also this seal's
/// `prev`"). Memory use is constant whatever the length of the run.
///
/// The run may start anywhere: the first record's `prev` is only checked when its `seq` is 1 (it
/// must then be [`ZERO_HASH`]), and the `cumulative_hash` of a seal that is the first record of
/// the run is not checked (the record it covers is outside the run). Hostile numbers are
/// reported as errors, never by panicking. The error names the first divergent record.
pub fn verify_records<'a>(
    records: impl Iterator<Item = &'a Map<String, Value>>,
) -> Result<ChainSummary, ChainError> {
    let mut summary = ChainSummary::default();
    let mut previous: Option<(u64, String)> = None;

    for record in records {
        let expected_seq = previous.as_ref().map_or(1, |(s, _)| s.saturating_add(1));
        let seq = field_u64(record, expected_seq, "seq")?;
        let stored_hash = field_str(record, seq, "hash")?;
        let stored_prev = field_str(record, seq, "prev")?;

        let computed = record_hash(record);
        if computed != stored_hash {
            return Err(ChainError::Hash {
                seq,
                stored: stored_hash.to_owned(),
                computed,
            });
        }
        match &previous {
            Some((prev_seq, prev_hash)) => {
                if seq != prev_seq.saturating_add(1) {
                    return Err(ChainError::Seq {
                        expected: prev_seq.saturating_add(1),
                        got: seq,
                    });
                }
                if stored_prev != prev_hash {
                    return Err(ChainError::Prev {
                        seq,
                        stored: stored_prev.to_owned(),
                        expected: prev_hash.clone(),
                    });
                }
            }
            None => {
                if seq == 0 {
                    return Err(ChainError::Seq {
                        expected: 1,
                        got: 0,
                    });
                }
                if seq == 1 && stored_prev != ZERO_HASH {
                    return Err(ChainError::Prev {
                        seq,
                        stored: stored_prev.to_owned(),
                        expected: ZERO_HASH.to_owned(),
                    });
                }
                summary.first_seq = seq;
            }
        }

        if record.get("type").and_then(Value::as_str) == Some("seal") {
            let cumulative = field_str(record, seq, "cumulative_hash")?;
            let last_seq = field_u64(record, seq, "last_seq")?;
            let first_seq = field_u64(record, seq, "first_seq")?;
            let count = field_u64(record, seq, "count")?;
            let span = last_seq
                .checked_sub(first_seq)
                .and_then(|d| d.checked_add(1));
            let range_ok =
                (count == 0 || span == Some(count)) && seq.checked_sub(1) == Some(last_seq);
            if !range_ok {
                return Err(ChainError::SealRange {
                    seq,
                    count,
                    first_seq,
                    last_seq,
                });
            }
            // `last_seq == seq - 1`, so the covered record is the previous one of the run.
            if let Some((_, covered)) = &previous {
                if covered != cumulative {
                    return Err(ChainError::Seal {
                        seq,
                        stored: cumulative.to_owned(),
                        last_seq,
                        expected: covered.clone(),
                    });
                }
                summary.seals += 1;
            }
            summary.last_seal_seq = Some(seq);
        }

        summary.count += 1;
        summary.last_seq = seq;
        summary.last_hash.clone_from(&computed);
        previous = Some((seq, computed));
    }

    if previous.is_none() {
        return Err(ChainError::Empty);
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn obj(v: Value) -> Map<String, Value> {
        match v {
            Value::Object(m) => m,
            _ => panic!("not an object"),
        }
    }

    /// 15.6 record 4 as written on disk (15.8).
    const SEAL_4: &str = r#"{"ts":1792944050000,"seq":4,"prev":"12f2ecdb2c9781e4bb32a8af09479f7e361abe2a888e3b1f5b4056c2ff3143a9","type":"seal","host_uri":"wrap://host/build-07","cumulative_hash":"12f2ecdb2c9781e4bb32a8af09479f7e361abe2a888e3b1f5b4056c2ff3143a9","count":3,"first_seq":1,"last_seq":3,"hash":"e297600c8d0174b01cdfb9d75f08c9705d032b89463120fad41d74c9e637e634"}"#;

    #[test]
    fn record_hash_ignores_the_hash_member_and_key_order() {
        let on_disk = obj(serde_json::from_str(SEAL_4).unwrap());
        assert_eq!(
            record_hash(&on_disk),
            "e297600c8d0174b01cdfb9d75f08c9705d032b89463120fad41d74c9e637e634"
        );
        let mut without = on_disk.clone();
        without.remove("hash");
        assert_eq!(record_hash(&without), record_hash(&on_disk));
        let mut wrong = on_disk.clone();
        wrong.insert("hash".to_owned(), json!("junk"));
        assert_eq!(record_hash(&wrong), record_hash(&on_disk));
    }

    #[test]
    fn chain_append_sets_seq_prev_and_hash() {
        let mut chain = Chain::genesis();
        assert_eq!(chain.seq, 0);
        assert_eq!(chain.prev, ZERO_HASH);
        let r1 = chain.append(obj(json!({"ts": 1, "type": "service_start", "host_uri": "wrap://host/x", "seq": 99, "prev": "garbage", "hash": "garbage"})));
        assert_eq!(r1["seq"], json!(1));
        assert_eq!(r1["prev"], json!(ZERO_HASH));
        assert_eq!(r1["hash"].as_str().unwrap(), record_hash(&r1));
        assert_eq!(chain.seq, 1);
        assert_eq!(chain.prev, r1["hash"].as_str().unwrap());
        let r2 = chain.append(obj(json!({"ts": 2, "type": "seal", "host_uri": "wrap://host/x", "cumulative_hash": r1["hash"], "count": 1, "first_seq": 1, "last_seq": 1})));
        assert_eq!(r2["seq"], json!(2));
        assert_eq!(r2["prev"], r1["hash"]);
        let summary = verify_records([&r1, &r2].into_iter()).unwrap();
        assert_eq!(summary.count, 2);
        assert_eq!(summary.seals, 1);
        assert_eq!(summary.last_hash, r2["hash"].as_str().unwrap());

        let mut resumed = Chain::resume(2, r2["hash"].as_str().unwrap());
        let r3 = resumed.append(obj(
            json!({"ts": 3, "type": "rotate", "host_uri": "wrap://host/x"}),
        ));
        assert_eq!(r3["seq"], json!(3));
        assert_eq!(r3["prev"], r2["hash"]);
        assert!(verify_records([&r1, &r2, &r3].into_iter()).is_ok());
    }

    #[test]
    fn verify_detects_each_kind_of_tampering() {
        let mut chain = Chain::genesis();
        let mut records: Vec<Map<String, Value>> = (1..=5)
            .map(|i| chain.append(obj(json!({"ts": i, "type": "policy_load", "host_uri": "wrap://host/x", "ok": true}))))
            .collect();
        assert_eq!(verify_records(records.iter()).unwrap().count, 5);

        // Edit a field of record 3.
        let mut edited = records.clone();
        edited[2].insert("ok".to_owned(), json!(false));
        assert!(matches!(
            verify_records(edited.iter()),
            Err(ChainError::Hash { seq: 3, .. })
        ));

        // Edit record 3 and recompute its hash: record 4's prev no longer matches.
        let h = record_hash(&edited[2]);
        edited[2].insert("hash".to_owned(), json!(h));
        assert!(matches!(
            verify_records(edited.iter()),
            Err(ChainError::Prev { seq: 4, .. })
        ));

        // Delete record 3 (interior deletion).
        let mut deleted = records.clone();
        deleted.remove(2);
        assert!(matches!(
            verify_records(deleted.iter()),
            Err(ChainError::Seq {
                expected: 3,
                got: 4
            })
        ));

        // Reorder records 2 and 3.
        let mut reordered = records.clone();
        reordered.swap(1, 2);
        assert!(matches!(
            verify_records(reordered.iter()),
            Err(ChainError::Seq {
                expected: 2,
                got: 3
            })
        ));

        // Genesis with a non-zero prev.
        let mut bad_genesis = records.clone();
        bad_genesis[0].insert("prev".to_owned(), json!("ab"));
        let h = record_hash(&bad_genesis[0]);
        bad_genesis[0].insert("hash".to_owned(), json!(h));
        assert!(matches!(
            verify_records(bad_genesis.iter()),
            Err(ChainError::Prev { seq: 1, .. })
        ));

        // Missing fields.
        let mut no_hash = records.clone();
        no_hash[4].remove("hash");
        assert!(matches!(
            verify_records(no_hash.iter()),
            Err(ChainError::Field {
                seq: 5,
                field: "hash"
            })
        ));
        let mut no_seq = records.clone();
        no_seq[1].remove("seq");
        assert!(matches!(
            verify_records(no_seq.iter()),
            Err(ChainError::Field {
                seq: 2,
                field: "seq"
            })
        ));
        let mut str_seq = records.clone();
        str_seq[1].insert("seq".to_owned(), json!("2"));
        assert!(matches!(
            verify_records(str_seq.iter()),
            Err(ChainError::Field {
                seq: 2,
                field: "seq"
            })
        ));

        // A segment that starts mid-chain verifies on its own.
        let tail = verify_records(records[2..].iter()).unwrap();
        assert_eq!(tail.first_seq, 3);
        assert_eq!(tail.count, 3);

        assert_eq!(verify_records(std::iter::empty()), Err(ChainError::Empty));
        records.clear();
        assert_eq!(verify_records(records.iter()), Err(ChainError::Empty));
    }

    #[test]
    fn seal_checks() {
        let mut chain = Chain::genesis();
        let r1 = chain.append(obj(
            json!({"ts": 1, "type": "service_start", "host_uri": "wrap://host/x"}),
        ));
        let r2 = chain.append(obj(
            json!({"ts": 2, "type": "policy_load", "host_uri": "wrap://host/x"}),
        ));
        let good_seal = chain.clone().append(obj(json!({"ts": 3, "type": "seal", "host_uri": "wrap://host/x", "cumulative_hash": r2["hash"], "count": 2, "first_seq": 1, "last_seq": 2})));
        let s = verify_records([&r1, &r2, &good_seal].into_iter()).unwrap();
        assert_eq!(s.seals, 1);
        assert_eq!(s.last_seal_seq, Some(3));

        let wrong_cumulative = chain.clone().append(obj(json!({"ts": 3, "type": "seal", "host_uri": "wrap://host/x", "cumulative_hash": r1["hash"], "count": 2, "first_seq": 1, "last_seq": 2})));
        assert!(matches!(
            verify_records([&r1, &r2, &wrong_cumulative].into_iter()),
            Err(ChainError::Seal {
                seq: 3,
                last_seq: 2,
                ..
            })
        ));
        let wrong_range = chain.clone().append(obj(json!({"ts": 3, "type": "seal", "host_uri": "wrap://host/x", "cumulative_hash": r2["hash"], "count": 3, "first_seq": 1, "last_seq": 2})));
        assert!(matches!(
            verify_records([&r1, &r2, &wrong_range].into_iter()),
            Err(ChainError::SealRange {
                seq: 3,
                count: 3,
                first_seq: 1,
                last_seq: 2
            })
        ));
        let no_count = chain.clone().append(obj(json!({"ts": 3, "type": "seal", "host_uri": "wrap://host/x", "cumulative_hash": r2["hash"], "first_seq": 1, "last_seq": 2})));
        assert!(matches!(
            verify_records([&r1, &r2, &no_count].into_iter()),
            Err(ChainError::Field {
                seq: 3,
                field: "count"
            })
        ));
        // A seal covering a record outside the verified segment is not checked but still counted as seen.
        let s = verify_records([&r2, &good_seal].into_iter()).unwrap();
        assert_eq!(s.seals, 1, "record 2 is in the segment");
        let s = verify_records([&good_seal].into_iter()).unwrap();
        assert_eq!(s.seals, 0);
        assert_eq!(s.last_seal_seq, Some(3));
    }

    #[test]
    fn hostile_seal_ranges_are_errors_not_panics() {
        let mut chain = Chain::genesis();
        let r1 = chain.append(obj(
            json!({"ts": 1, "type": "service_start", "host_uri": "wrap://host/x"}),
        ));
        // `last_seq - first_seq + 1` would overflow u64.
        for (first_seq, last_seq, count) in [
            (0u64, u64::MAX, 1u64),
            (0, u64::MAX, 5),
            (u64::MAX, 0, 1),
            (1, 1, u64::MAX),
        ] {
            let seal = chain.clone().append(obj(json!({"ts": 2, "type": "seal", "host_uri": "wrap://host/x", "cumulative_hash": r1["hash"], "count": count, "first_seq": first_seq, "last_seq": last_seq})));
            assert!(
                matches!(
                    verify_records([&r1, &seal].into_iter()),
                    Err(ChainError::SealRange { seq: 2, .. })
                ),
                "{first_seq}..={last_seq} count {count}"
            );
        }
    }

    #[test]
    fn a_seal_covers_the_records_just_before_it() {
        let mut chain = Chain::genesis();
        let r1 = chain.append(obj(
            json!({"ts": 1, "type": "service_start", "host_uri": "wrap://host/x"}),
        ));
        let r2 = chain.append(obj(
            json!({"ts": 2, "type": "policy_load", "host_uri": "wrap://host/x"}),
        ));
        // A self-consistent range that stops short of the seal (last_seq 1, seal seq 3) is
        // refused: 15.6/15.7 append a seal right after the last record it covers.
        let short = chain.clone().append(obj(json!({"ts": 3, "type": "seal", "host_uri": "wrap://host/x", "cumulative_hash": r1["hash"], "count": 1, "first_seq": 1, "last_seq": 1})));
        assert!(matches!(
            verify_records([&r1, &r2, &short].into_iter()),
            Err(ChainError::SealRange {
                seq: 3,
                count: 1,
                first_seq: 1,
                last_seq: 1
            })
        ));
        // Naming a record after the seal is refused too.
        let ahead = chain.clone().append(obj(json!({"ts": 3, "type": "seal", "host_uri": "wrap://host/x", "cumulative_hash": r2["hash"], "count": 3, "first_seq": 1, "last_seq": 3})));
        assert!(matches!(
            verify_records([&r1, &r2, &ahead].into_iter()),
            Err(ChainError::SealRange { seq: 3, .. })
        ));
    }
}
