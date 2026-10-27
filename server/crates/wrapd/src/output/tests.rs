use std::sync::Arc;

use parking_lot::Mutex;
use tempfile::TempDir;
use tokio::sync::broadcast::error::TryRecvError;
use wrap_proto::canonical::sha256_hex;

use super::*;

fn cfg(ring: u64, cap: u64, flush_bytes: u64, flush_ms: u64, chunk: u64) -> OutputCfg {
    OutputCfg {
        ring_bytes: ring,
        max_output_bytes: cap,
        flush_bytes,
        flush_ms,
        chunk_bytes: chunk,
        codepage: 437,
    }
}

fn store() -> (TempDir, Arc<RetentionStore>) {
    let dir = tempfile::tempdir().unwrap();
    let store = RetentionStore::open(&dir.path().join("retention"), true).unwrap();
    (dir, store)
}

fn drain(rx: &mut broadcast::Receiver<OutputChunk>) -> Vec<OutputChunk> {
    let mut out = Vec::new();
    loop {
        match rx.try_recv() {
            Ok(c) => out.push(c),
            Err(TryRecvError::Lagged(_)) => continue,
            Err(TryRecvError::Empty | TryRecvError::Closed) => break,
        }
    }
    out
}

const BIG: u64 = 1 << 20;
const NEVER: u64 = 1_000_000;

#[test]
fn gap_formula_of_9_3() {
    // The 9.3 example: cursor 3, ring begins at 5.
    assert!(gap(
        3,
        Available {
            first_seq: 5,
            last_seq: 212
        }
    ));
    // Nothing produced.
    assert!(!gap(
        0,
        Available {
            first_seq: 0,
            last_seq: 0
        }
    ));
    // Whole capture evicted while last_seq is known.
    assert!(gap(
        2,
        Available {
            first_seq: 0,
            last_seq: 5
        }
    ));
    // cursor + 1 == first_seq: contiguous, no gap.
    assert!(!gap(
        4,
        Available {
            first_seq: 5,
            last_seq: 10
        }
    ));
    // Up to date.
    assert!(!gap(
        10,
        Available {
            first_seq: 5,
            last_seq: 10
        }
    ));
    // Cursor ahead of everything held (the client has more than the host): no gap.
    assert!(!gap(
        12,
        Available {
            first_seq: 5,
            last_seq: 10
        }
    ));
}

#[test]
fn empty_sha256_constant_matches_the_hash_of_nothing() {
    assert_eq!(EMPTY_SHA256, sha256_hex(b""));
    assert_eq!(OutputSummary::default().stdout_sha256, EMPTY_SHA256);
}

#[test]
fn defaults_come_from_table_18() {
    let c = OutputCfg::defaults(65001);
    assert_eq!(c.ring_bytes, 4_194_304);
    assert_eq!(c.max_output_bytes, 10_485_760);
    assert_eq!(c.flush_bytes, 65_536);
    assert_eq!(c.flush_ms, 50);
    assert_eq!(c.chunk_bytes, 262_144);
    assert_eq!(c.codepage, 65001);
}

#[test]
fn flush_by_bytes_and_chunk_cap() {
    let (_d, store) = store();
    let sid = Sid::random();
    let job = RequestId::new_now();
    let out = JobOutput::new(sid, job, store, cfg(BIG, BIG, 10, NEVER, 10));
    let (replay, mut rx) = out.subscribe(Channel::Stdout, 0);
    assert!(replay.chunks.is_empty());
    assert!(!replay.gap);
    assert_eq!(replay.available, Available::default());

    out.push(Channel::Stdout, b"123456789");
    assert!(
        matches!(rx.try_recv(), Err(TryRecvError::Empty)),
        "9 < flush_bytes"
    );
    out.push(Channel::Stdout, b"0");
    let c = rx.try_recv().unwrap();
    assert_eq!((c.channel, c.seq, c.codepage), (Channel::Stdout, 1, 437));
    assert_eq!(&c.bytes[..], b"1234567890");

    out.push(Channel::Stdout, &[b'a'; 25]);
    let got = drain(&mut rx);
    assert_eq!(
        got.len(),
        2,
        "25 pending: two events of chunk_bytes, 5 wait"
    );
    assert_eq!(got[0].seq, 2);
    assert_eq!(got[1].seq, 3);
    assert!(got.iter().all(|c| c.bytes.len() == 10));
    out.tick();
    assert!(
        matches!(rx.try_recv(), Err(TryRecvError::Empty)),
        "flush_ms not elapsed"
    );
    assert_eq!(
        out.available(Channel::Stdout),
        Available {
            first_seq: 1,
            last_seq: 3
        }
    );
    assert_eq!(out.available(Channel::Stderr), Available::default());

    out.close(Channel::Stdout);
    let got = drain(&mut rx);
    assert_eq!(got.len(), 1, "close flushes the remainder");
    assert_eq!(got[0].seq, 4);
    assert_eq!(got[0].bytes.len(), 5);
    assert!(matches!(rx.try_recv(), Err(TryRecvError::Closed)));
    assert!(out.is_closed(Channel::Stdout));
    // Subscribing after close still yields the ring and a closed receiver.
    let (replay, mut rx2) = out.subscribe(Channel::Stdout, 2);
    assert_eq!(
        replay.chunks.iter().map(|c| c.seq).collect::<Vec<_>>(),
        [3, 4]
    );
    assert!(matches!(rx2.try_recv(), Err(TryRecvError::Closed)));
    // Output after close is ignored (not hashed, not counted).
    out.push(Channel::Stdout, b"late");
    assert_eq!(out.summary().stdout_bytes, 35);
}

#[test]
fn flush_by_time_via_tick() {
    let (_d, store) = store();
    let out = JobOutput::new(
        Sid::random(),
        RequestId::new_now(),
        store,
        cfg(BIG, BIG, 10, 0, 10),
    );
    let (_, mut rx) = out.subscribe(Channel::Stderr, 0);
    out.push(Channel::Stderr, b"abc");
    assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));
    out.tick();
    let c = rx.try_recv().unwrap();
    assert_eq!((c.channel, c.seq), (Channel::Stderr, 1));
    assert_eq!(&c.bytes[..], b"abc");
    out.tick();
    assert!(
        matches!(rx.try_recv(), Err(TryRecvError::Empty)),
        "nothing pending"
    );
}

#[test]
fn ring_eviction_and_gap_detection() {
    let (_d, store) = store();
    let out = JobOutput::new(
        Sid::random(),
        RequestId::new_now(),
        store,
        cfg(100, BIG, 10, NEVER, 10),
    );
    for _ in 0..20 {
        out.push(Channel::Stdout, &[b'x'; 10]);
    }
    assert_eq!(
        out.available(Channel::Stdout),
        Available {
            first_seq: 11,
            last_seq: 20
        }
    );
    let (r, _) = out.subscribe(Channel::Stdout, 0);
    assert!(r.gap);
    assert_eq!(r.chunks.first().unwrap().seq, 11);
    assert_eq!(r.chunks.len(), 10);
    let (r, _) = out.subscribe(Channel::Stdout, 9);
    assert!(r.gap, "cursor 9: event 10 is lost");
    let (r, _) = out.subscribe(Channel::Stdout, 10);
    assert!(!r.gap, "cursor 10: contiguous with first_seq 11");
    assert_eq!(r.chunks.len(), 10);
    let (r, _) = out.subscribe(Channel::Stdout, 12);
    assert!(!r.gap);
    assert_eq!(
        r.chunks.iter().map(|c| c.seq).collect::<Vec<_>>(),
        (13..=20).collect::<Vec<_>>()
    );
    let (r, _) = out.subscribe(Channel::Stdout, 20);
    assert!(!r.gap);
    assert!(r.chunks.is_empty());
    // An event larger than the whole ring is broadcast but not retained.
    let out = JobOutput::new(
        Sid::random(),
        RequestId::new_now(),
        out.store.clone(),
        cfg(5, BIG, 10, NEVER, 10),
    );
    let (_, mut rx) = out.subscribe(Channel::Stdout, 0);
    out.push(Channel::Stdout, &[b'x'; 10]);
    assert_eq!(rx.try_recv().unwrap().seq, 1);
    assert_eq!(
        out.available(Channel::Stdout),
        Available {
            first_seq: 0,
            last_seq: 1
        }
    );
    assert!(out.subscribe(Channel::Stdout, 0).0.gap);
}

#[test]
fn replay_from_files_reproduces_the_original_boundaries() {
    let (_d, store) = store();
    let sid = Sid::random();
    let job = RequestId::new_now();
    let out = JobOutput::new(sid, job, store.clone(), cfg(BIG, BIG, 7, 0, 5));
    let (_, mut rx_out) = out.subscribe(Channel::Stdout, 0);
    let (_, mut rx_err) = out.subscribe(Channel::Stderr, 0);
    out.push(Channel::Stdout, b"abc");
    out.push(Channel::Stderr, b"E1");
    out.tick(); // time flush: stdout seq 1 "abc", stderr seq 1 "E1"
    out.push(Channel::Stdout, b"defghijklmnop"); // 13 >= 7: "defgh", "ijklm" emitted, "nop" pending
    out.push(Channel::Stderr, b"E2E2E2E2"); // 8 >= 7: "E2E2E" emitted, "2E2" pending
    out.close(Channel::Stdout); // "nop"
    out.close(Channel::Stderr); // "2E2"
    let original_out = drain(&mut rx_out);
    let original_err = drain(&mut rx_err);
    assert_eq!(original_out.len(), 4);
    assert_eq!(original_err.len(), 3);
    let live = out.summary();
    assert_eq!(live.stdout_bytes, 16);
    assert_eq!(live.stderr_bytes, 10);
    assert_eq!(live.last_stdout_seq, 4);
    assert_eq!(live.last_stderr_seq, 3);
    assert!(!live.truncated);
    assert!(!store.is_running(sid, job));
    drop(out);

    let replay = store.replay(sid, job, Channel::Stdout, 0).unwrap();
    assert_eq!(replay.chunks, original_out);
    assert!(!replay.gap);
    assert_eq!(
        replay.available,
        Available {
            first_seq: 1,
            last_seq: 4
        }
    );
    let replay = store.replay(sid, job, Channel::Stderr, 0).unwrap();
    assert_eq!(replay.chunks, original_err);
    let partial = store.replay(sid, job, Channel::Stdout, 2).unwrap();
    assert_eq!(partial.chunks, original_out[2..].to_vec());
    assert!(!partial.gap);
    let none = store.replay(sid, job, Channel::Stdout, 4).unwrap();
    assert!(none.chunks.is_empty());
    assert!(!none.gap);

    let from_files = store.summary_from_files(sid, job).unwrap();
    assert_eq!(
        from_files, live,
        "no truncation: the files hold the full streams"
    );
    assert_eq!(from_files.stdout_sha256, sha256_hex(b"abcdefghijklmnop"));
}

#[test]
fn truncation_flags_and_full_stream_hashes() {
    let (_d, store) = store();
    let sid = Sid::random();
    let job = RequestId::new_now();
    let out = JobOutput::new(sid, job, store.clone(), cfg(BIG, 5, 5, NEVER, 5));
    out.push(Channel::Stdout, b"hello");
    out.push(Channel::Stdout, b"world");
    out.push(Channel::Stderr, b"err");
    out.close(Channel::Stdout);
    out.close(Channel::Stderr);
    let s = out.summary();
    assert_eq!(s.stdout_bytes, 10);
    assert_eq!(
        s.stdout_sha256,
        sha256_hex(b"helloworld"),
        "hash over the full stream"
    );
    assert_eq!(s.stderr_bytes, 3);
    assert_eq!(s.stderr_sha256, sha256_hex(b"err"));
    assert!(s.truncated);
    assert_eq!(s.last_stdout_seq, 2);
    assert_eq!(s.last_stderr_seq, 1);
    drop(out);

    let paths = store.job_paths(sid, job);
    assert_eq!(
        std::fs::read(&paths.stdout).unwrap(),
        b"hello",
        "retained prefix only"
    );
    let f = store.summary_from_files(sid, job).unwrap();
    assert_eq!(f.stdout_bytes, 5);
    assert_eq!(f.stdout_sha256, sha256_hex(b"hello"));
    assert!(f.truncated, "retained length equals the cap");
    assert_eq!(f.last_stdout_seq, 2, "the unretained event still counts");
    assert_eq!(f.stderr_bytes, 3);
    assert!(f.stderr_sha256 == sha256_hex(b"err"));

    let r = store.replay(sid, job, Channel::Stdout, 0).unwrap();
    assert_eq!(r.chunks.len(), 1);
    assert_eq!(&r.chunks[0].bytes[..], b"hello");
    assert_eq!(
        r.available,
        Available {
            first_seq: 1,
            last_seq: 2
        }
    );
    assert!(!r.gap);
    assert_eq!(
        store.session_bytes(sid),
        5 + 3 + idx::HEADER_LEN as u64 + 3 * idx::RECORD_LEN as u64
    );
}

#[test]
fn cap_zero_retains_nothing_but_counts_and_hashes() {
    let (_d, store) = store();
    let sid = Sid::random();
    let job = RequestId::new_now();
    let out = JobOutput::new(sid, job, store.clone(), cfg(BIG, 0, 1, NEVER, BIG));
    out.push(Channel::Stdout, b"data");
    out.close(Channel::Stdout);
    out.close(Channel::Stderr);
    assert_eq!(out.summary().stdout_bytes, 4);
    assert!(out.summary().truncated);
    drop(out);
    let r = store.replay(sid, job, Channel::Stdout, 0).unwrap();
    assert!(r.chunks.is_empty());
    assert_eq!(
        r.available,
        Available {
            first_seq: 0,
            last_seq: 1
        }
    );
    assert!(r.gap, "first_seq 0 with last_seq > cursor");
}

#[test]
fn evict_and_not_retained() {
    let (_d, store) = store();
    let sid = Sid::random();
    let job = RequestId::new_now();
    let out = JobOutput::new(sid, job, store.clone(), cfg(BIG, BIG, 1, NEVER, BIG));
    out.push(Channel::Stdout, b"x");
    assert!(matches!(
        store.evict(sid, job),
        Err(OutputError::JobRunning { .. })
    ));
    out.close(Channel::Stdout);
    out.close(Channel::Stderr);
    drop(out);
    assert!(store.session_bytes(sid) > 0);
    store.evict(sid, job).unwrap();
    assert!(matches!(
        store.replay(sid, job, Channel::Stdout, 0),
        Err(OutputError::NotRetained { .. })
    ));
    assert!(matches!(
        store.summary_from_files(sid, job),
        Err(OutputError::NotRetained { .. })
    ));
    assert_eq!(store.session_bytes(sid), 0);
    assert!(
        !store.root().join(sid.to_string()).exists(),
        "empty <sid> directory removed"
    );
    store.evict(sid, job).unwrap();
    let err: ErrorObject = OutputError::NotRetained { sid, job_id: job }.into();
    assert_eq!(err.code, ErrorCode::NotFound);
}

fn finished_job(store: &Arc<RetentionStore>, sid: Sid, bytes: usize) -> RequestId {
    let job = RequestId::new_now();
    let out = JobOutput::new(sid, job, store.clone(), cfg(BIG, BIG, 1, NEVER, BIG));
    out.push(Channel::Stdout, &vec![b'z'; bytes]);
    out.close(Channel::Stdout);
    out.close(Channel::Stderr);
    job
}

#[test]
fn session_cap_evicts_oldest_completed_first_and_never_running_jobs() {
    let (_d, store) = store();
    let sid = Sid::random();
    let a = RequestId::new_now();
    let b = RequestId::new_now();
    let c = RequestId::new_now();
    let mk = |id| JobOutput::new(sid, id, store.clone(), cfg(BIG, BIG, 1, NEVER, BIG));
    let (oa, ob, oc) = (mk(a), mk(b), mk(c));
    for o in [&oa, &ob, &oc] {
        o.push(Channel::Stdout, &[b'q'; 100]);
    }
    let running = mk(RequestId::new_now());
    running.push(Channel::Stdout, &[b'r'; 100]);
    // Completion order: b, a, c.
    for o in [&ob, &oa, &oc] {
        o.close(Channel::Stdout);
        o.close(Channel::Stderr);
    }
    let per_job = store.session_bytes(sid) / 4;
    assert_eq!(
        store.enforce_session_cap(sid, 4 * per_job),
        Vec::<RequestId>::new()
    );
    assert_eq!(
        store.enforce_session_cap(sid, 3 * per_job),
        vec![b],
        "oldest completed first"
    );
    assert_eq!(
        store.enforce_session_cap(sid, 0),
        vec![a, c],
        "then the rest in order; the running job stays"
    );
    assert_eq!(store.session_bytes(sid), per_job);
    assert!(store.is_running(sid, running.job_id()));
    assert!(matches!(
        store.replay(sid, b, Channel::Stdout, 0),
        Err(OutputError::NotRetained { .. })
    ));
    drop(running);
}

#[test]
fn captures_of_a_previous_run_go_before_this_runs_completions() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("retention");
    let sid = Sid::random();
    let old = {
        let store = RetentionStore::open(&root, false).unwrap();
        finished_job(&store, sid, 50)
    };
    // A new process: the old capture is known only from disk.
    let store = RetentionStore::open(&root, false).unwrap();
    let fresh = finished_job(&store, sid, 50);
    assert_eq!(store.enforce_session_cap(sid, 0), vec![old, fresh]);
}

type Seen = Arc<Mutex<Vec<(Channel, Vec<u8>)>>>;
struct Recorder(Seen);

impl ByteSink for Recorder {
    fn write(&mut self, ch: Channel, bytes: &[u8]) {
        self.0.lock().push((ch, bytes.to_vec()));
    }
}

#[test]
fn sinks_receive_exactly_the_retained_bytes() {
    let (_d, store) = store();
    let out = JobOutput::new(
        Sid::random(),
        RequestId::new_now(),
        store,
        cfg(BIG, 5, 1, NEVER, BIG),
    );
    let seen = Arc::new(Mutex::new(Vec::new()));
    out.add_sink(Box::new(Recorder(seen.clone())));
    out.push(Channel::Stdout, b"hello world");
    out.push(Channel::Stderr, b"e");
    out.push(Channel::Stdout, b"more");
    let got = seen.lock().clone();
    assert_eq!(
        got,
        vec![
            (Channel::Stdout, b"hello".to_vec()),
            (Channel::Stderr, b"e".to_vec())
        ]
    );
}

#[test]
fn index_parser_ignores_a_torn_tail_and_rejects_bad_headers() {
    let header = idx::IdxHeader {
        codepage: 65001,
        max_output_bytes: 7,
    };
    let rec = idx::IdxRecord {
        channel: Channel::Stderr,
        seq: 3,
        offset: 10,
        length: 4,
    };
    let mut bytes = header.encode().to_vec();
    bytes.extend_from_slice(&rec.encode());
    bytes.extend_from_slice(&rec.encode()[..13]);
    let path = std::path::Path::new("x.idx");
    let (h, records) = idx::parse(path, &bytes).unwrap();
    assert_eq!(h, header);
    assert_eq!(records, vec![rec]);
    assert!(matches!(
        idx::parse(path, b"nope"),
        Err(OutputError::Corrupt { .. })
    ));
    let mut bad = header.encode().to_vec();
    let mut r = rec.encode();
    r[0] = 9;
    bad.extend_from_slice(&r);
    assert!(matches!(
        idx::parse(path, &bad),
        Err(OutputError::Corrupt { .. })
    ));
}

#[test]
fn job_without_capture_still_hashes_and_streams() {
    // A store root that cannot be written: the capture is abandoned, the job works.
    let dir = tempfile::tempdir().unwrap();
    let store = RetentionStore::open(&dir.path().join("r"), false).unwrap();
    let sid = Sid::random();
    std::fs::write(store.root().join(sid.to_string()), b"not a directory").unwrap();
    let job = RequestId::new_now();
    let out = JobOutput::new(sid, job, store.clone(), cfg(BIG, BIG, 1, NEVER, BIG));
    let (_, mut rx) = out.subscribe(Channel::Stdout, 0);
    out.push(Channel::Stdout, b"abc");
    assert_eq!(rx.try_recv().unwrap().seq, 1);
    out.close(Channel::Stdout);
    out.close(Channel::Stderr);
    assert_eq!(out.summary().stdout_sha256, sha256_hex(b"abc"));
    drop(out);
    assert!(matches!(
        store.summary_from_files(sid, job),
        Err(OutputError::NotRetained { .. }) | Err(OutputError::Io(_))
    ));
}

#[cfg(unix)]
#[test]
fn symlinked_retention_file_is_refused() {
    let (_d, store) = store();
    let sid = Sid::random();
    let job = RequestId::new_now();
    let paths = store.job_paths(sid, job);
    std::fs::create_dir_all(paths.idx.parent().unwrap()).unwrap();
    std::fs::write(store.root().join("target"), b"x").unwrap();
    std::os::unix::fs::symlink(store.root().join("target"), &paths.idx).unwrap();
    assert!(matches!(
        store.replay(sid, job, Channel::Stdout, 0),
        Err(OutputError::ReparsePoint(_))
    ));
}

#[cfg(windows)]
#[test]
fn open_no_reparse_opens_regular_files_and_sees_attributes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("plain.stdout");
    let f = store::open_no_reparse(&path, true, true).unwrap();
    drop(f);
    std::fs::write(&path, b"abc").unwrap();
    let mut f = store::open_no_reparse(&path, false, false).unwrap();
    let mut buf = Vec::new();
    std::io::Read::read_to_end(&mut f, &mut buf).unwrap();
    assert_eq!(buf, b"abc");
    assert!(matches!(
        store::open_no_reparse(&dir.path().join("missing"), false, false),
        Err(OutputError::Io(_))
    ));
}

#[test]
fn a_closed_channel_replays_from_the_capture_merged_with_the_ring() {
    let (_d, store) = store();
    let sid = Sid::random();
    let job = RequestId::new_now();
    // Ring of 30 bytes (3 events), capture cap of 50 bytes (5 events), 8 events of 10 bytes.
    let out = JobOutput::new(sid, job, store.clone(), cfg(30, 50, 10, NEVER, 10));
    for i in 0..8u8 {
        out.push(Channel::Stdout, &[b'0' + i; 10]);
    }
    let running = out.available(Channel::Stdout);
    assert_eq!(
        running,
        Available {
            first_seq: 6,
            last_seq: 8
        },
        "ring only while open"
    );
    out.close(Channel::Stdout);
    out.close(Channel::Stderr);
    assert_eq!(
        out.available(Channel::Stdout),
        Available {
            first_seq: 1,
            last_seq: 8
        }
    );

    let (r, _) = out.subscribe(Channel::Stdout, 0);
    assert_eq!(
        r.chunks.iter().map(|c| c.seq).collect::<Vec<_>>(),
        [1, 2, 3, 4, 5, 6, 7, 8]
    );
    assert!(r.chunks.iter().all(|c| c.bytes.len() == 10));
    assert!(!r.gap);
    let (r, _) = out.subscribe(Channel::Stdout, 3);
    assert_eq!(r.chunks.first().unwrap().seq, 4);
    assert!(!r.gap);

    // Cap of 25 bytes: events 1-2 full, 3 cut to 5 bytes, 4-5 not retained; ring holds 6-8.
    let job2 = RequestId::new_now();
    let out = JobOutput::new(sid, job2, store.clone(), cfg(30, 25, 10, NEVER, 10));
    for i in 0..8u8 {
        out.push(Channel::Stdout, &[b'a' + i; 10]);
    }
    out.close(Channel::Stdout);
    out.close(Channel::Stderr);
    let (r, _) = out.subscribe(Channel::Stdout, 0);
    assert_eq!(
        r.chunks.iter().map(|c| c.seq).collect::<Vec<_>>(),
        [1, 2, 3, 6, 7, 8]
    );
    assert_eq!(
        r.chunks[2].bytes.len(),
        5,
        "the capture copy of the event crossing the cap"
    );
    assert!(!r.gap, "delivery continues at cursor + 1");
    let (r, _) = out.subscribe(Channel::Stdout, 3);
    assert!(r.gap, "events 4 and 5 are lost");
    assert_eq!(r.chunks.first().unwrap().seq, 6);
    let (r, _) = out.subscribe(Channel::Stdout, 5);
    assert!(!r.gap);
}
