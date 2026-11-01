//! The client against a scripted fake host (tests/common/fake.rs) for what a real host does
//! only by accident: an accepted `execute` whose connection is lost beyond the retry budget, a
//! `follow` cut the same way, goodbye `policy` with the exit event inside the drain, oversized
//! requests, a re-sent first `write_file` chunk the host no longer knows, and a `get` cut by
//! `--timeout`.
#![cfg(windows)]

mod common;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::fake::FakeHost;
use common::run_cli;
use serde_json::{json, Value};
use wrap_client::body::{Command, ExecSpec, Stdin};
use wrap_client::client::{BufferSink, Client};
use wrap_proto::envelope::{ErrorCode, ErrorObject, Evt};

fn new_sid() -> String {
    wrap_proto::ids::random_hex(16)
}

fn program(p: &str) -> ExecSpec {
    ExecSpec {
        command: Command::Program {
            program: p.to_owned(),
            args: Vec::new(),
            raw_cmdline: None,
        },
        cwd: None,
        env: BTreeMap::new(),
        timeout_sec: 0,
        run_as: None,
        elevated: false,
        stdin: Stdin::None,
        codepage: None,
        max_output_bytes: None,
        label: None,
    }
}

fn read_json(path: &std::path::Path) -> Value {
    serde_json::from_str(
        std::fs::read_to_string(path)
            .expect("file")
            .trim_start_matches('\u{feff}'),
    )
    .expect("json")
}

/// Findings: an `execute` the host accepted (pid) whose connection is then lost beyond the
/// retry budget keeps its job in the session file and names it (`error.job_id`, `job_ids`,
/// `accepted`, `retryable:false`), and the cursors are not advanced past output that was never
/// printed, for that exec and for an `output --follow` cut the same way (17.9). The next
/// `output` then delivers everything.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_accepted_job_survives_a_lost_connection_in_the_session() {
    let _serial = common::serial().await;
    let sid = new_sid();
    let seen: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let (s, log) = (sid.clone(), Arc::clone(&seen));
    let fake = FakeHost::start(move |n, mut c| {
        let (sid, log) = (s.clone(), Arc::clone(&log));
        async move {
            match n {
                0 => {
                    c.hello(&sid, false).await;
                    let f = c.expect("execute").await;
                    let job = f.envelope.id.expect("id");
                    c.res_ok(
                        &f.envelope,
                        json!({"job_id": job.to_string(), "pid": 4242, "state": "running", "output_evicted": false}),
                    )
                    .await;
                    c.output(job, "stdout", 1, b"partial\r\n").await;
                    // The connection breaks: no close_notify, no answer.
                }
                1 | 2 => {
                    let hello = c.hello(&sid, true).await;
                    log.lock().expect("lock").push(hello.body.clone());
                    let f = c.expect("stream_output").await;
                    log.lock().expect("lock").push(f.envelope.body.clone());
                    let job_s = f.envelope.body["job_id"].as_str().expect("job").to_owned();
                    let job: wrap_proto::ids::RequestId = job_s.parse().expect("job id");
                    c.res_ok(
                        &f.envelope,
                        json!({"job_id": job_s, "state": "running", "gap": false,
                            "available_stdout": {"first_seq": 1, "last_seq": 2},
                            "available_stderr": {"first_seq": 0, "last_seq": 0}}),
                    )
                    .await;
                    c.output(job, "stdout", 1, b"partial\r\n").await;
                    c.output(job, "stdout", 2, b"more\r\n").await;
                    if n == 2 {
                        c.serve_rest().await;
                    }
                }
                _ => {}
            }
        }
    })
    .await;
    let file = fake.dir.path().join("s.json");
    let fs = file.display().to_string();

    let r = run_cli(fake.cli(&[
        "--json",
        "--session",
        &fs,
        "--max-retries",
        "0",
        "exec",
        "--program",
        r"C:\fake\long.exe",
    ]))
    .await;
    assert_eq!(r.code, 3, "{} {}", r.stdout, r.stderr);
    let v = r.json();
    assert_eq!(v["ok"], json!(false));
    assert_eq!(v["error"]["kind"], json!("connection"));
    assert_eq!(v["error"]["retryable"], json!(false), "{v}");
    assert_eq!(v["error"]["accepted"], json!(true), "{v}");
    let job = v["error"]["job_id"]
        .as_str()
        .expect("error.job_id")
        .to_owned();
    assert_eq!(v["job_ids"], json!([job]), "{v}");
    assert_eq!(v["session"]["sid"], json!(sid));
    let saved = read_json(&file);
    assert_eq!(saved["sid"], json!(sid));
    assert!(saved["jobs"].get(&job).is_some(), "the job stays: {saved}");
    assert_eq!(
        saved["cursors"][&job]["stdout_seq"],
        json!(0),
        "nothing was printed: {saved}"
    );

    // output --follow cut by the same failure: the cursor stays where it was.
    let r = run_cli(fake.cli(&[
        "--json",
        "--session",
        &fs,
        "--max-retries",
        "0",
        "output",
        &job,
        "--follow",
    ]))
    .await;
    assert_eq!(r.code, 3, "{} {}", r.stdout, r.stderr);
    let v = r.json();
    assert_eq!(v["error"]["kind"], json!("connection"));
    assert_eq!(v["session"]["sid"], json!(sid));
    let saved = read_json(&file);
    assert_eq!(saved["cursors"][&job]["stdout_seq"], json!(0), "{saved}");
    assert!(saved["jobs"].get(&job).is_some());

    // The next output delivers everything, from the unchanged cursor.
    let r = run_cli(fake.cli(&["--json", "--session", &fs, "output", &job])).await;
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    let v = r.json();
    assert_eq!(v["stdout"], json!("partial\r\nmore\r\n"), "{v}");
    assert_eq!(v["state"], json!("running"));
    let saved = read_json(&file);
    assert_eq!(saved["cursors"][&job]["stdout_seq"], json!(2), "{saved}");

    // Each re-attach asked from cursor 0, in the resume and in stream_output.
    let seen = seen.lock().expect("lock").clone();
    assert_eq!(seen.len(), 4, "{seen:?}");
    for hello in [&seen[0], &seen[2]] {
        assert_eq!(hello["resume_sid"], json!(sid));
        assert_eq!(
            hello["resume_streams"],
            json!([{"job_id": job, "stdout_seq": 0, "stderr_seq": 0}])
        );
    }
    for so in [&seen[1], &seen[3]] {
        assert_eq!(so["stdout_seq"], json!(0), "{so}");
    }
}

/// 17.4/17.5: goodbye `policy` while an execute runs. The exit event the host sends during the
/// drain makes the call complete: the exit object (reason session_closed, outcome unknown, exit
/// 6), not a session-closed error. Without it the call was in flight: exit 9.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn goodbye_policy_returns_the_exit_that_arrived_in_the_drain() {
    let _serial = common::serial().await;
    let fake = FakeHost::start(move |n, mut c| async move {
        c.hello(&new_sid(), false).await;
        let f = c.expect("execute").await;
        let job = f.envelope.id.expect("id");
        c.res_ok(
            &f.envelope,
            json!({"job_id": job.to_string(), "pid": 77, "state": "running", "output_evicted": false}),
        )
        .await;
        c.output(job, "stdout", 1, b"started\r\n").await;
        c.evt(
            "goodbye",
            None,
            Evt::Goodbye,
            json!({"reason": "policy", "grace_ms": 0}),
            &[],
        )
        .await;
        if n == 0 {
            c.evt(
                "execute",
                Some(job),
                Evt::Exit,
                json!({"exit_code": 1, "reason": "session_closed", "duration_ms": 5,
                    "stdout_bytes": 9, "stderr_bytes": 0, "truncated": false,
                    "last_stdout_seq": 1, "last_stderr_seq": 0}),
                &[],
            )
            .await;
        }
        c.close().await;
    })
    .await;
    let r = run_cli(fake.cli(&["--json", "exec", "--program", r"C:\fake\x.exe"])).await;
    assert_eq!(r.code, 6, "{} {}", r.stdout, r.stderr);
    let v = r.json();
    assert_eq!(v["ok"], json!(true), "{v}");
    assert_eq!(v["reason"], json!("session_closed"));
    assert_eq!(v["outcome_unknown"], json!(true));
    assert_eq!(v["stdout"], json!("started\r\n"));
    assert_eq!(v["gap"], json!(false));

    let r = run_cli(fake.cli(&["--json", "exec", "--program", r"C:\fake\x.exe"])).await;
    assert_eq!(r.code, 9, "{} {}", r.stdout, r.stderr);
    let v = r.json();
    assert_eq!(v["error"]["kind"], json!("session_closed"));
    assert_eq!(v["error"]["code"], json!("policy"));
}

/// A request that cannot be encoded (inline stdin over max_payload, an envelope over
/// max_header) is a usage error at once: no reconnect, no re-send, the connection stays usable.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oversized_requests_fail_locally_without_reconnecting() {
    let ops: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&ops);
    let fake = FakeHost::start(move |_, mut c| {
        let log = Arc::clone(&log);
        async move {
            c.hello(&new_sid(), false).await;
            let seen = c.serve_rest().await;
            log.lock().expect("lock").extend(seen);
        }
    })
    .await;
    let mut c = Client::new(fake.options(5));
    c.connect().await.expect("hello");
    let started = std::time::Instant::now();
    let spec = ExecSpec {
        stdin: Stdin::Bytes(vec![b'x'; 1_048_577]),
        ..program(r"C:\fake\findstr.exe")
    };
    let e = c
        .execute(&spec, false, &mut BufferSink::default())
        .await
        .expect_err("inline stdin over the limit");
    assert_eq!(e.exit_code(), 2, "{e}");
    assert!(e.message.contains("--stdin-stream"), "{e}");
    let mut env = BTreeMap::new();
    env.insert("BIG".to_owned(), "x".repeat(70_000));
    let spec = ExecSpec {
        env,
        ..program(r"C:\fake\x.exe")
    };
    let e = c
        .execute(&spec, false, &mut BufferSink::default())
        .await
        .expect_err("envelope over max_header");
    assert_eq!(e.code, "frame_too_large", "{e}");
    assert_eq!(e.exit_code(), 2);
    assert!(c.state.jobs.is_empty(), "nothing was started");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "no backoff, no reconnect"
    );
    c.heartbeat().await.expect("the connection is intact");
    c.goodbye("done").await.expect("goodbye");
    assert_eq!(fake.accepted.load(std::sync::atomic::Ordering::SeqCst), 1);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(*ops.lock().expect("lock"), ["heartbeat", "goodbye"]);
}

/// 9.6 / 17.5 step 5: the first (offset 0) chunk was sent, its answer lost with the connection,
/// and the reconnect found a fresh session (`resumed:false`): the re-sent chunk gets `not_found`
/// (the write_id was discarded) and the transfer restarts under a new write_id. A first-attempt
/// `not_found` at offset 0 stays a real `not_found`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn write_file_restarts_when_a_resent_first_chunk_is_unknown() {
    let seen: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let fake = FakeHost::start(move |n, mut c| {
        let log = Arc::clone(&log);
        async move {
            let rec = |f: &wrap_proto::frame::Frame| {
                (
                    f.envelope.id.expect("id").to_string(),
                    f.envelope.body["write_id"]
                        .as_str()
                        .unwrap_or("")
                        .to_owned(),
                )
            };
            match n {
                0 => {
                    c.hello(&new_sid(), false).await;
                    let f = c.expect("write_file").await;
                    log.lock().expect("lock").push(rec(&f));
                    // Lost with the connection (the host restarted).
                }
                1 => {
                    c.hello(&new_sid(), false).await; // resumed:false
                    let f = c.expect("write_file").await;
                    log.lock().expect("lock").push(rec(&f));
                    c.res_err(
                        &f.envelope,
                        ErrorObject::new(ErrorCode::NotFound, "write_id discarded"),
                    )
                    .await;
                    let f = c.expect("write_file").await;
                    log.lock().expect("lock").push(rec(&f));
                    assert_eq!(f.envelope.body["offset"], json!(0));
                    c.res_ok(
                        &f.envelope,
                        json!({"path": "C:\\out\\r.txt", "committed": true, "committed_offset": 5,
                            "sha256": wrap_proto::canonical::sha256_hex(b"hello")}),
                    )
                    .await;
                    c.serve_rest().await;
                }
                _ => {
                    c.hello(&new_sid(), false).await;
                    let f = c.expect("write_file").await;
                    log.lock().expect("lock").push(rec(&f));
                    c.res_err(
                        &f.envelope,
                        ErrorObject::new(ErrorCode::NotFound, "no parent"),
                    )
                    .await;
                    c.serve_rest().await;
                }
            }
        }
    })
    .await;
    let local = fake.dir.path().join("small.txt");
    std::fs::write(&local, b"hello").expect("local");
    let mut c = Client::new(fake.options(3));
    c.connect().await.expect("hello");
    let out = c
        .write_file(&local, r"C:\out\r.txt", "create_new")
        .await
        .expect("restarted under a new write_id");
    c.goodbye("done").await.expect("goodbye");
    let s = seen.lock().expect("lock").clone();
    assert_eq!(s.len(), 3, "{s:?}");
    assert_eq!(s[0], s[1], "the same request (id and write_id) re-sent");
    assert_ne!(s[2].0, s[0].0, "a new request id");
    assert_ne!(s[2].1, s[0].1, "a new write_id");
    assert_eq!(out["write_id"], json!(s[2].1));
    assert_eq!(out["committed"], json!(true));

    // A first-attempt not_found at offset 0 is final.
    let mut c = Client::new(fake.options(3));
    c.connect().await.expect("hello");
    let e = c
        .write_file(&local, r"C:\missing\r.txt", "create_new")
        .await
        .expect_err("not_found");
    assert_eq!(e.code, "not_found");
    let _ = c.goodbye("done").await;
    assert_eq!(seen.lock().expect("lock").len(), 4, "no restart");
}

/// --timeout cuts a `get`: no `.wrap-part` is left behind, and (no --session) the session is
/// still ended with goodbye on the open connection (17.9).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_get_cut_by_timeout_leaves_no_partial_file_and_says_goodbye() {
    let _serial = common::serial().await;
    let ops: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&ops);
    let fake = FakeHost::start(move |_, mut c| {
        let log = Arc::clone(&log);
        async move {
            c.hello(&new_sid(), false).await;
            let f = c.expect("read_file").await;
            let id = f.envelope.id;
            c.res_ok(
                &f.envelope,
                json!({"path": "C:\\images\\big.iso", "size": 1_000_000, "mtime_ms": 0, "offset": 0, "length": 1_000_000}),
            )
            .await;
            c.evt("read_file", id, Evt::Chunk, json!({"seq": 1}), b"abc")
                .await;
            // ... and nothing more: the client's --timeout fires.
            let seen = c.serve_rest().await;
            log.lock().expect("lock").extend(seen);
        }
    })
    .await;
    let local = fake.dir.path().join("big.iso");
    let r = run_cli(fake.cli(&[
        "--json",
        "--timeout",
        "2",
        "get",
        r"C:\images\big.iso",
        &local.display().to_string(),
    ]))
    .await;
    assert_eq!(r.code, 8, "{} {}", r.stdout, r.stderr);
    assert_eq!(r.json()["error"]["kind"], json!("timeout"));
    assert!(!local.exists());
    assert!(
        !std::path::Path::new(&format!("{}.wrap-part", local.display())).exists(),
        "the partial file is removed"
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        *ops.lock().expect("lock"),
        ["goodbye"],
        "goodbye after the cut"
    );
}
