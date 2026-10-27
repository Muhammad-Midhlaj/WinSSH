use serde_json::json;
use tempfile::TempDir;
use wrap_proto::canonical::sha256_hex;
use wrap_proto::messages::Channel;

use super::*;
use crate::output::{JobOutput, OutputCfg, RetentionStore};

const NOW: i64 = 1_792_944_001_500;
const SID: &str = "26b7f9d232512454bb1fdf6339b4d676";

fn open() -> (TempDir, Ledger) {
    let dir = tempfile::tempdir().unwrap();
    let ledger = Ledger::open(&dir.path().join("ledger")).unwrap();
    (dir, ledger)
}

fn principal() -> WrapUri {
    "wrap://agent/ci-07".parse().unwrap()
}

fn sid() -> Sid {
    SID.parse().unwrap()
}

fn cfg() -> LedgerCfg {
    LedgerCfg::default()
}

fn admit(ledger: &Ledger, id: RequestId, op: &str, digest: &str, now: i64) -> Admission {
    ledger
        .admit(
            &principal(),
            id,
            op,
            digest,
            sid(),
            "b367bf881dc31d7d",
            now,
            &cfg(),
        )
        .unwrap()
}

fn success(body: serde_json::Value) -> StoredResult {
    StoredResult {
        ok: true,
        body,
        err: None,
    }
}

#[test]
fn fresh_then_retry_then_conflict() {
    let (_d, ledger) = open();
    let id = RequestId::with_time(NOW);
    assert_eq!(admit(&ledger, id, "execute", "d1", NOW), Admission::Fresh);
    let entry = ledger.get(&principal(), id).unwrap().unwrap();
    assert_eq!(entry.state, State::Received);
    assert_eq!(entry.op, "execute");
    assert_eq!(entry.arg_digest, "d1");
    assert_eq!(entry.received_at, NOW);
    assert_eq!(entry.sid, sid());
    assert_eq!(entry.conn_id, "b367bf881dc31d7d");
    assert!(entry.completed_at.is_none() && entry.result.is_none() && entry.pid.is_none());
    match admit(&ledger, id, "execute", "d1", NOW + 10) {
        Admission::Retry(e) => assert_eq!(e, entry),
        other => panic!("expected Retry, got {other:?}"),
    }
    assert_eq!(
        admit(&ledger, id, "execute", "d2", NOW + 10),
        Admission::Conflict
    );
    // Another principal with the same id is a different key.
    let other: WrapUri = "wrap://agent/ci-08".parse().unwrap();
    assert_eq!(
        ledger
            .admit(&other, id, "execute", "d9", sid(), "c", NOW, &cfg())
            .unwrap(),
        Admission::Fresh
    );
    assert!(ledger.get(&other, id).unwrap().is_some());
}

#[test]
fn time_window_applies_only_without_an_entry() {
    let (_d, ledger) = open();
    let behind = i64::try_from(limits::ID_TOO_OLD_MS).unwrap();
    let ahead = i64::try_from(limits::SKEW_ALLOWANCE_MS).unwrap();
    assert_eq!(
        admit(
            &ledger,
            RequestId::with_time(NOW - behind - 1),
            "execute",
            "d",
            NOW
        ),
        Admission::TooOld
    );
    assert_eq!(
        admit(
            &ledger,
            RequestId::with_time(NOW - behind),
            "execute",
            "d",
            NOW
        ),
        Admission::Fresh,
        "the window boundary is inclusive"
    );
    assert_eq!(
        admit(
            &ledger,
            RequestId::with_time(NOW + ahead + 1),
            "execute",
            "d",
            NOW
        ),
        Admission::InFuture
    );
    assert_eq!(
        admit(
            &ledger,
            RequestId::with_time(NOW + ahead),
            "execute",
            "d",
            NOW
        ),
        Admission::Fresh
    );
    // Lookup first: an entry answers however old its embedded time (10.5).
    let id = RequestId::with_time(NOW);
    assert_eq!(
        admit(&ledger, id, "kill_process", "k", NOW),
        Admission::Fresh
    );
    let ttl = i64::try_from(limits::LEDGER_TTL_MS).unwrap();
    assert!(matches!(
        admit(&ledger, id, "kill_process", "k", NOW + ttl - 1),
        Admission::Retry(_)
    ));
    assert_eq!(
        admit(&ledger, id, "kill_process", "other", NOW + ttl - 1),
        Admission::Conflict
    );
    // Neither rejection creates an entry.
    let future = RequestId::with_time(NOW + ahead + 1);
    assert!(ledger.get(&principal(), future).unwrap().is_none());
    // A custom window.
    let tight = LedgerCfg {
        ttl_ms: 10_000,
        skew_allowance_ms: 1_000,
        output_retention_ms: 1_000,
    };
    assert_eq!(
        ledger
            .admit(
                &principal(),
                RequestId::with_time(NOW - 9_001),
                "x",
                "d",
                sid(),
                "c",
                NOW,
                &tight
            )
            .unwrap(),
        Admission::TooOld
    );
    assert_eq!(
        ledger
            .admit(
                &principal(),
                RequestId::with_time(NOW + 1_001),
                "x",
                "d",
                sid(),
                "c",
                NOW,
                &tight
            )
            .unwrap(),
        Admission::InFuture
    );
}

#[test]
fn execute_state_transitions() {
    let (_d, ledger) = open();
    let id = RequestId::with_time(NOW);
    assert_eq!(admit(&ledger, id, "execute", "d", NOW), Admission::Fresh);
    ledger.mark_running(&principal(), id, 4820).unwrap();
    let e = ledger.get(&principal(), id).unwrap().unwrap();
    assert_eq!((e.state, e.pid), (State::Running, Some(4820)));
    let body = json!({"job_id": id, "pid": 4820, "state": "completed", "exit": {"exit_code": 0, "reason": "exited"}, "output_evicted": false});
    ledger
        .complete(&principal(), id, success(body.clone()), NOW + 812)
        .unwrap();
    let e = ledger.get(&principal(), id).unwrap().unwrap();
    assert_eq!(e.state, State::Completed);
    assert_eq!(e.completed_at, Some(NOW + 812));
    assert_eq!(e.result.unwrap().body, body);
    match admit(&ledger, id, "execute", "d", NOW + 900) {
        Admission::Retry(r) => assert_eq!(r.state, State::Completed),
        other => panic!("{other:?}"),
    }

    let failed = RequestId::with_time(NOW + 1);
    assert_eq!(
        admit(&ledger, failed, "execute", "d", NOW),
        Admission::Fresh
    );
    ledger
        .fail(
            &principal(),
            failed,
            ErrorObject::new(ErrorCode::NotFound, "program missing"),
            NOW + 5,
        )
        .unwrap();
    let e = ledger.get(&principal(), failed).unwrap().unwrap();
    assert_eq!(e.state, State::Failed);
    let r = e.result.unwrap();
    assert!(!r.ok);
    assert_eq!(r.err.unwrap().code, ErrorCode::NotFound);

    let missing = RequestId::with_time(NOW + 2);
    assert!(matches!(
        ledger.complete(&principal(), missing, success(json!({})), NOW),
        Err(LedgerError::NotFound { .. })
    ));
    assert!(matches!(
        ledger.mark_running(&principal(), missing, 1),
        Err(LedgerError::NotFound { .. })
    ));
    let huge = success(json!({"blob": "x".repeat(70_000)}));
    assert!(matches!(
        ledger.complete(&principal(), id, huge, NOW),
        Err(LedgerError::ResultTooLarge { .. })
    ));
    let err: ErrorObject = LedgerError::NotFound {
        principal: principal(),
        id,
    }
    .into();
    assert_eq!(err.code, ErrorCode::Internal);
}

#[test]
fn entries_survive_reopen_and_schema_is_checked() {
    let dir = tempfile::tempdir().unwrap();
    let id = RequestId::with_time(NOW);
    {
        let ledger = Ledger::open(dir.path()).unwrap();
        assert_eq!(
            admit(&ledger, id, "write_stdin", "d", NOW),
            Admission::Fresh
        );
        assert_eq!(ledger.clean_stop().unwrap(), None);
        ledger.set_clean_stop(true).unwrap();
    }
    let ledger = Ledger::open(dir.path()).unwrap();
    assert!(ledger.get(&principal(), id).unwrap().is_some());
    assert_eq!(ledger.clean_stop().unwrap(), Some(true));
    ledger.set_clean_stop(false).unwrap();
    assert_eq!(ledger.clean_stop().unwrap(), Some(false));
    assert!(ledger.path().ends_with("wrap.redb"));
}

#[test]
fn gc_removes_expired_entries_and_reports_output_to_evict() {
    let (_d, ledger) = open();
    let exec = RequestId::with_time(NOW);
    let stdin = RequestId::with_time(NOW + 1);
    assert_eq!(admit(&ledger, exec, "execute", "d", NOW), Admission::Fresh);
    assert_eq!(
        admit(&ledger, stdin, "write_stdin", "d", NOW),
        Admission::Fresh
    );
    let later = RequestId::with_time(NOW + 2);
    assert_eq!(
        admit(&ledger, later, "execute", "d", NOW + 5_000),
        Admission::Fresh
    );
    ledger
        .complete(&principal(), later, success(json!({})), NOW + 6_000)
        .unwrap();
    let ttl = i64::try_from(limits::LEDGER_TTL_MS).unwrap();

    let r = ledger
        .gc(
            NOW + 6_000 + i64::try_from(limits::OUTPUT_RETENTION_MS).unwrap() - 1,
            &cfg(),
        )
        .unwrap();
    assert_eq!(r.entries_removed, 0);
    assert!(
        r.expired.is_empty(),
        "output retention of `later` has not lapsed yet"
    );

    let retention = i64::try_from(limits::OUTPUT_RETENTION_MS).unwrap();
    let r = ledger.gc(NOW + 6_000 + retention, &cfg()).unwrap();
    assert_eq!(r.entries_removed, 0);
    assert_eq!(
        r.expired,
        vec![(sid(), later)],
        "completed_at + output_retention_ms lapsed"
    );

    let r = ledger.gc(NOW + ttl, &cfg()).unwrap();
    assert_eq!(
        r.entries_removed, 2,
        "exec and stdin received at NOW expire together"
    );
    assert!(r.expired.contains(&(sid(), exec)));
    assert!(r.expired.contains(&(sid(), later)));
    assert!(
        !r.expired.contains(&(sid(), stdin)),
        "only execute entries reference output"
    );
    assert!(ledger.get(&principal(), exec).unwrap().is_none());
    assert!(ledger.get(&principal(), stdin).unwrap().is_none());
    assert!(ledger.get(&principal(), later).unwrap().is_some());
    // After GC the old id is a fresh admission decision again: outside the window it is TooOld.
    assert_eq!(
        admit(&ledger, exec, "execute", "d", NOW + ttl),
        Admission::TooOld
    );
    let r = ledger.gc(NOW + 5_000 + ttl, &cfg()).unwrap();
    assert_eq!(r.entries_removed, 1);
}

#[test]
fn gc_removes_old_transfer_rows() {
    let (_d, ledger) = open();
    let write_id = RequestId::new_now();
    ledger
        .open_transfer(&principal(), write_id, sid(), "C:\\ci\\out\\f.wrap-part")
        .unwrap();
    assert_eq!(
        ledger.transfers_of_session(sid()).unwrap(),
        vec![(principal(), write_id)]
    );
    let now = wrap_proto::time::now_ms();
    let r = ledger.gc(now, &cfg()).unwrap();
    assert_eq!(r.transfers_removed, 0);
    let r = ledger
        .gc(
            now + i64::try_from(limits::LEDGER_TTL_MS).unwrap() + 1,
            &cfg(),
        )
        .unwrap();
    assert_eq!(r.transfers_removed, 1);
    assert!(ledger.transfers_of_session(sid()).unwrap().is_empty());
}

/// A transfer with an accepted first chunk (success, `committed:false`), a chunk still
/// `received`, and a committed `final`.
fn seed_transfer(ledger: &Ledger, write_id: RequestId) -> (RequestId, RequestId, RequestId) {
    let p = principal();
    let c0 = RequestId::with_time(NOW);
    let c1 = RequestId::with_time(NOW + 1);
    let fin = RequestId::with_time(NOW + 2);
    assert_eq!(admit(ledger, c0, "write_file", "a", NOW), Admission::Fresh);
    ledger
        .set_chunk(
            &p,
            c0,
            ChunkInfo {
                write_id,
                offset: 0,
                length: 10,
                sha256: sha256_hex(b"0123456789"),
                temp_path: Some("C:\\ci\\out\\f.txt.wid.wrap-part".to_owned()),
                is_final: false,
            },
        )
        .unwrap();
    ledger
        .complete(
            &p,
            c0,
            success(json!({"bytes_written": 10, "committed_offset": 10, "committed": false, "sha256": null, "path": "C:\\ci\\out\\f.txt"})),
            NOW + 3,
        )
        .unwrap();
    assert_eq!(
        admit(ledger, c1, "write_file", "b", NOW + 4),
        Admission::Fresh
    );
    ledger
        .set_chunk(
            &p,
            c1,
            ChunkInfo {
                write_id,
                offset: 10,
                length: 5,
                sha256: sha256_hex(b"abcde"),
                temp_path: None,
                is_final: false,
            },
        )
        .unwrap();
    assert_eq!(
        admit(ledger, fin, "write_file", "c", NOW + 5),
        Admission::Fresh
    );
    ledger
        .set_chunk(
            &p,
            fin,
            ChunkInfo {
                write_id,
                offset: 15,
                length: 5,
                sha256: sha256_hex(b"fghij"),
                temp_path: None,
                is_final: true,
            },
        )
        .unwrap();
    ledger
        .complete(
            &p,
            fin,
            success(json!({"bytes_written": 5, "committed_offset": 20, "committed": true, "sha256": "ab", "path": "C:\\ci\\out\\f.txt"})),
            NOW + 6,
        )
        .unwrap();
    (c0, c1, fin)
}

#[test]
fn discard_transfer_rewrites_non_committed_chunks_and_keeps_a_committed_final() {
    let (_d, ledger) = open();
    let p = principal();
    let write_id = RequestId::with_time(NOW - 1);
    ledger
        .open_transfer(&p, write_id, sid(), "C:\\ci\\out\\f.txt.wid.wrap-part")
        .unwrap();
    let (c0, c1, fin) = seed_transfer(&ledger, write_id);
    let unrelated = RequestId::with_time(NOW + 7);
    assert_eq!(
        admit(&ledger, unrelated, "write_file", "z", NOW),
        Admission::Fresh
    );

    let temp = ledger.discard_transfer(&p, write_id).unwrap();
    assert_eq!(temp, vec!["C:\\ci\\out\\f.txt.wid.wrap-part".to_owned()]);

    for id in [c0, c1] {
        let e = ledger.get(&p, id).unwrap().unwrap();
        assert_eq!(e.state, State::Failed, "{id}");
        let err = e.result.unwrap().err.unwrap();
        assert_eq!(err.code, ErrorCode::NotFound);
        assert_eq!(err.message, "write_id discarded");
        assert!(e.completed_at.is_some());
        assert!(e.chunk.is_some(), "chunk bookkeeping is kept");
    }
    let f = ledger.get(&p, fin).unwrap().unwrap();
    assert_eq!(f.state, State::Completed);
    assert_eq!(f.result.unwrap().body["committed"], json!(true));
    assert_eq!(
        ledger.get(&p, unrelated).unwrap().unwrap().state,
        State::Received,
        "entries of other transfers are untouched"
    );
    // A retry of the discarded chunk is answered from the ledger with the stored error.
    match admit(&ledger, c0, "write_file", "a", NOW + 10) {
        Admission::Retry(e) => assert_eq!(e.state, State::Failed),
        other => panic!("{other:?}"),
    }
    assert!(ledger.transfers_of_session(sid()).unwrap().is_empty());
    // Discarding again is harmless and finds no temp path.
    assert!(ledger.discard_transfer(&p, write_id).unwrap().is_empty());
    assert!(matches!(
        ledger.commit_transfer(&p, write_id),
        Err(LedgerError::NoTransfer { .. })
    ));
}

#[test]
fn transfers_of_session_lists_only_uncommitted_rows_of_that_session() {
    let (_d, ledger) = open();
    let p = principal();
    let w1 = RequestId::with_time(NOW);
    let w2 = RequestId::with_time(NOW + 1);
    let w3 = RequestId::with_time(NOW + 2);
    ledger.open_transfer(&p, w1, sid(), "t1").unwrap();
    ledger.open_transfer(&p, w2, sid(), "t2").unwrap();
    ledger.commit_transfer(&p, w2).unwrap();
    ledger.open_transfer(&p, w3, Sid::random(), "t3").unwrap();
    assert_eq!(ledger.transfers_of_session(sid()).unwrap(), vec![(p, w1)]);
}

fn retention(dir: &TempDir) -> Arc<RetentionStore> {
    RetentionStore::open(&dir.path().join("retention"), false).unwrap()
}

use std::sync::Arc;

#[test]
fn reconcile_clean_and_unclean_running_entries() {
    for clean in [true, false] {
        let (dir, ledger) = open();
        let store = retention(&dir);
        let p = principal();
        let job = RequestId::with_time(NOW);
        assert_eq!(admit(&ledger, job, "execute", "d", NOW), Admission::Fresh);
        ledger.mark_running(&p, job, 4820).unwrap();
        let waiting = RequestId::with_time(NOW + 1);
        assert_eq!(
            admit(&ledger, waiting, "kill_process", "k", NOW),
            Admission::Fresh
        );
        let done = RequestId::with_time(NOW + 2);
        assert_eq!(admit(&ledger, done, "execute", "e", NOW), Admission::Fresh);
        ledger
            .complete(&p, done, success(json!({"state": "completed"})), NOW + 1)
            .unwrap();
        // The job wrote one event before the crash; nothing closed it.
        let out = JobOutput::new(
            sid(),
            job,
            store.clone(),
            OutputCfg {
                ring_bytes: 1 << 20,
                max_output_bytes: 1 << 20,
                flush_bytes: 1,
                flush_ms: 0,
                chunk_bytes: 1 << 20,
                codepage: 437,
            },
        );
        out.push(Channel::Stdout, b"hello\r\n");
        drop(out);

        let report = ledger
            .reconcile_on_start(clean, NOW + 5_000, &store)
            .unwrap();
        assert_eq!(report.running, 1);
        assert_eq!(report.received, 1);
        assert_eq!(report.write_ids, 0);
        assert!(report.temp_paths.is_empty());

        let e = ledger.get(&p, job).unwrap().unwrap();
        assert_eq!(e.state, State::Completed);
        assert_eq!(e.completed_at, Some(NOW + 5_000));
        assert_eq!(e.pid, Some(4820));
        let r = e.result.unwrap();
        assert!(r.ok);
        let body = r.body;
        assert_eq!(body["state"], json!("completed"));
        assert_eq!(body["pid"], json!(4820));
        assert_eq!(body["job_id"], json!(job));
        assert_eq!(body["output_evicted"], json!(false));
        let exit = &body["exit"];
        assert_eq!(
            exit["reason"],
            json!(if clean { "service_stop" } else { "unknown" })
        );
        assert_eq!(exit["exit_code"], json!(HOST_TERMINATED_EXIT_CODE));
        assert_eq!(exit["exit_code"], json!(3_221_225_786_u32));
        assert_eq!(exit["duration_ms"], json!(5_000));
        assert_eq!(exit["stdout_bytes"], json!(7));
        assert_eq!(
            exit["stdout_sha256"],
            json!("cd2eca3535741f27a8ae40c31b0c41d4057a7a7b912b33b9aed86485d1c84676")
        );
        assert_eq!(exit["stderr_bytes"], json!(0));
        assert_eq!(exit["stderr_sha256"], json!(crate::output::EMPTY_SHA256));
        assert_eq!(exit["truncated"], json!(false));
        assert_eq!(exit["last_stdout_seq"], json!(1));
        assert_eq!(exit["last_stderr_seq"], json!(0));
        // A retry is answered with the terminal result, never re-run.
        assert!(matches!(
            admit(&ledger, job, "execute", "d", NOW + 6_000),
            Admission::Retry(Entry {
                state: State::Completed,
                ..
            })
        ));
        assert_eq!(
            ledger.get(&p, waiting).unwrap().unwrap().state,
            State::Received,
            "received stays received: unknown_outcome on retry"
        );
        assert_eq!(
            ledger.get(&p, done).unwrap().unwrap().state,
            State::Completed
        );
        // The capture is still replayable after the restart (11.7).
        let replay = store.replay(sid(), job, Channel::Stdout, 0).unwrap();
        assert_eq!(&replay.chunks[0].bytes[..], b"hello\r\n");
    }
}

#[test]
fn reconcile_without_retained_output_uses_an_empty_summary() {
    let (dir, ledger) = open();
    let store = retention(&dir);
    let job = RequestId::with_time(NOW);
    assert_eq!(admit(&ledger, job, "execute", "d", NOW), Admission::Fresh);
    ledger.mark_running(&principal(), job, 7).unwrap();
    let report = ledger.reconcile_on_start(false, NOW + 1, &store).unwrap();
    assert_eq!(report.running, 1);
    let body = ledger
        .get(&principal(), job)
        .unwrap()
        .unwrap()
        .result
        .unwrap()
        .body;
    assert_eq!(
        body["exit"]["stdout_sha256"],
        json!(crate::output::EMPTY_SHA256)
    );
    assert_eq!(body["exit"]["reason"], json!("unknown"));
}

#[test]
fn reconcile_discards_inflight_transfers_but_not_committed_ones() {
    let (dir, ledger) = open();
    let store = retention(&dir);
    let p = principal();
    let inflight = RequestId::with_time(NOW - 10);
    ledger
        .open_transfer(&p, inflight, sid(), "C:\\ci\\out\\f.txt.wid.wrap-part")
        .unwrap();
    let (c0, c1, fin) = seed_transfer(&ledger, inflight);
    let committed = RequestId::with_time(NOW - 20);
    ledger
        .open_transfer(&p, committed, sid(), "C:\\ci\\out\\g.part")
        .unwrap();
    ledger.commit_transfer(&p, committed).unwrap();
    let g = RequestId::with_time(NOW + 20);
    assert_eq!(admit(&ledger, g, "write_file", "g", NOW), Admission::Fresh);
    ledger
        .set_chunk(
            &p,
            g,
            ChunkInfo {
                write_id: committed,
                offset: 0,
                length: 1,
                sha256: sha256_hex(b"g"),
                temp_path: Some("C:\\ci\\out\\g.part".to_owned()),
                is_final: true,
            },
        )
        .unwrap();
    ledger
        .complete(&p, g, success(json!({"committed": true})), NOW)
        .unwrap();

    let report = ledger.reconcile_on_start(true, NOW + 100, &store).unwrap();
    assert_eq!(report.write_ids, 1);
    assert_eq!(
        report.temp_paths,
        vec!["C:\\ci\\out\\f.txt.wid.wrap-part".to_owned()]
    );
    assert_eq!(report.running, 0);
    assert_eq!(
        report.received, 0,
        "chunk c1 was received but its transfer was discarded first"
    );
    assert_eq!(ledger.get(&p, c0).unwrap().unwrap().state, State::Failed);
    assert_eq!(ledger.get(&p, c1).unwrap().unwrap().state, State::Failed);
    assert_eq!(
        ledger.get(&p, fin).unwrap().unwrap().state,
        State::Completed
    );
    assert_eq!(ledger.get(&p, g).unwrap().unwrap().state, State::Completed);
    assert!(ledger.transfers_of_session(sid()).unwrap().is_empty());
    // Running it again finds nothing in flight.
    let again = ledger.reconcile_on_start(true, NOW + 200, &store).unwrap();
    assert_eq!(again.write_ids, 0);
    assert_eq!(again.received, 0);
}

#[test]
fn entry_round_trips_through_json() {
    let entry = Entry {
        principal: principal(),
        id: RequestId::with_time(NOW),
        state: State::Failed,
        op: "write_file".into(),
        arg_digest: "d".into(),
        received_at: NOW,
        completed_at: Some(NOW + 1),
        result: Some(StoredResult {
            ok: false,
            body: json!({}),
            err: Some(ErrorObject::new(ErrorCode::OutOfOrder, "x")),
        }),
        sid: sid(),
        conn_id: "c".into(),
        chunk: Some(ChunkInfo {
            write_id: RequestId::with_time(NOW),
            offset: 1,
            length: 2,
            sha256: "s".into(),
            temp_path: None,
            is_final: false,
        }),
        pid: None,
    };
    let text = serde_json::to_string(&entry).unwrap();
    assert!(text.contains("\"state\":\"failed\""));
    let back: Entry = serde_json::from_str(&text).unwrap();
    assert_eq!(back, entry);
}

#[test]
fn chunks_of_transfer_lists_accepted_chunks_until_discard() {
    let (_d, ledger) = open();
    let p = principal();
    let write_id = RequestId::with_time(NOW - 1);
    ledger
        .open_transfer(&p, write_id, sid(), r"C:\ci\out\f.txt.wid.wrap-part")
        .unwrap();
    seed_transfer(&ledger, write_id);
    let chunks = ledger.chunks_of_transfer(&p, write_id).unwrap();
    assert_eq!(
        chunks
            .iter()
            .map(|c| (c.offset, c.length))
            .collect::<Vec<_>>(),
        [(0, 10), (10, 5), (15, 5)]
    );
    assert_eq!(chunks[1].sha256, sha256_hex(b"abcde"));
    ledger.discard_transfer(&p, write_id).unwrap();
    assert!(ledger.chunks_of_transfer(&p, write_id).unwrap().is_empty());
}

#[test]
fn a_received_final_chunk_survives_a_discard_as_unknown_outcome() {
    let (dir, ledger) = open();
    let store = retention(&dir);
    let p = principal();
    let write_id = RequestId::with_time(NOW - 1);
    ledger
        .open_transfer(&p, write_id, sid(), r"C:\ci\out\f.txt.wid.wrap-part")
        .unwrap();
    let fin = RequestId::with_time(NOW);
    assert_eq!(
        admit(&ledger, fin, "write_file", "f", NOW),
        Admission::Fresh
    );
    ledger
        .set_chunk(
            &p,
            fin,
            ChunkInfo {
                write_id,
                offset: 0,
                length: 3,
                sha256: sha256_hex(b"abc"),
                temp_path: Some(r"C:\ci\out\f.txt.wid.wrap-part".to_owned()),
                is_final: true,
            },
        )
        .unwrap();
    // Crash between the commit rename and the ledger write: the final is still `received`.
    let report = ledger.reconcile_on_start(false, NOW + 10, &store).unwrap();
    assert_eq!(report.write_ids, 1);
    assert_eq!(report.received, 1);
    assert_eq!(ledger.get(&p, fin).unwrap().unwrap().state, State::Received);
    match admit(&ledger, fin, "write_file", "f", NOW + 20) {
        Admission::Retry(e) => assert_eq!(e.state, State::Received),
        other => panic!("{other:?}"),
    }
}
