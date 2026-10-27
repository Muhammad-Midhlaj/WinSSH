//! In-process integration tests in `--dev` mode on loopback (ARCHITECTURE.md section 5;
//! conformance rows 1, 3, 5, 8, 9, 13, 33 of PROTOCOL.md 20.2 that need no SYSTEM).
#![cfg(windows)]

mod support;

use serde_json::{json, Value};
use support::client::{write_config, Client};
use wrap_proto::canonical::sha256_hex;
use wrap_proto::envelope::Kind;
use wrapd::app::{self, StopRequest};
use wrapd::identity::RunMode;

fn code(env: &wrap_proto::envelope::Envelope) -> Option<String> {
    env.err
        .as_ref()
        .and_then(|e| serde_json::to_value(e.code).ok())
        .and_then(|v| v.as_str().map(str::to_owned))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hello_execute_retry_write_read_goodbye() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data = dir.path().join("wrap");
    std::fs::create_dir_all(&data).expect("data dir");
    let pki = wrapd::cert::generate_test_pki(&dir.path().join("pki")).expect("test pki");
    let config = write_config(&data, &pki);
    let host = app::start(&config, RunMode::Dev)
        .await
        .expect("wrapd starts");
    let addr = host.ctx.local_addr().expect("bound address");

    let mut c = Client::connect(addr, &pki.agent).await;
    let hello = c.hello(None).await;
    assert_eq!(hello.ok, Some(true), "hello: {:?}", hello.err);
    assert_eq!(hello.body["resumed"], json!(false));
    assert_eq!(hello.body["service_profile"], json!("virtual"));

    // execute: one res, output, exactly one exit (9.2).
    let body =
        json!({"program": "C:\\Windows\\System32\\cmd.exe", "args": ["/c", "echo", "hello"]});
    let id = c.request("execute", body.clone(), &[]).await;
    let res = c.response(id).await;
    assert_eq!(res.ok, Some(true), "execute: {:?}", res.err);
    assert_eq!(res.body["state"], json!("running"));
    let (out, _err, exit) = c.collect_job(id).await;
    assert_eq!(out, b"hello\r\n");
    assert_eq!(exit["exit_code"], json!(0));
    assert_eq!(exit["reason"], json!("exited"));
    assert_eq!(exit["stdout_sha256"], json!(sha256_hex(b"hello\r\n")));

    // Test 1: retry on the live connection returns the stored result, replays, re-emits exit.
    c.request_with_id("execute", id, body.clone(), &[]).await;
    let again = c.response(id).await;
    assert_eq!(again.body["state"], json!("completed"));
    assert_eq!(again.body["exit"], exit);
    // This connection's cursor for the job is already at stdout seq 1, so the retry is attached
    // after it (11.3, 9.2, Appendix B phase 5): no output is replayed, only `exit` is re-emitted.
    let (out2, _, exit2) = c.collect_job(id).await;
    assert!(
        out2.is_empty(),
        "no replay on the same connection: {out2:?}"
    );
    assert_eq!(exit2, exit);
    // From the beginning on request: stream_output with cursor 0 replays the retained output.
    let sid = c
        .request(
            "stream_output",
            json!({"job_id": id, "stdout_seq": 0, "stderr_seq": 0}),
            &[],
        )
        .await;
    let so = c.response(sid).await;
    assert_eq!(so.body["state"], json!("completed"));
    assert_eq!(so.body["gap"], json!(false));
    let (out3, _, exit3) = c.collect_job(id).await;
    assert_eq!(out3, b"hello\r\n");
    assert_eq!(exit3, exit);

    // Test 5: same id, different body.
    c.request_with_id(
        "execute",
        id,
        json!({"program": "cmd.exe", "args": ["/c", "ver"]}),
        &[],
    )
    .await;
    let conflict = c.response(id).await;
    assert_eq!(code(&conflict).as_deref(), Some("id_conflict"));

    // write_file single chunk, then its retry (tests 8, 9), then read_file.
    let target = data.join("out").join("result.txt");
    let content = b"0123456789abcdefghij";
    let write_id = wrap_proto::ids::RequestId::new_now();
    let wbody = json!({
        "path": target.display().to_string(), "mode": "overwrite", "write_id": write_id,
        "offset": 0, "final": true, "total_size": content.len(), "sha256": sha256_hex(content),
    });
    let wid = c.request("write_file", wbody.clone(), content).await;
    let w = c.response(wid).await;
    assert_eq!(w.ok, Some(true), "write_file: {:?}", w.err);
    assert_eq!(w.body["committed"], json!(true));
    c.request_with_id("write_file", wid, wbody, content).await;
    let w2 = c.response(wid).await;
    assert_eq!(w2.body, w.body);
    assert_eq!(std::fs::read(&target).expect("target"), content);

    let rid = c
        .request(
            "read_file",
            json!({"path": target.display().to_string()}),
            &[],
        )
        .await;
    let r = c.response(rid).await;
    assert_eq!(r.ok, Some(true), "read_file: {:?}", r.err);
    assert_eq!(r.body["length"], json!(content.len()));
    let mut got = Vec::new();
    loop {
        let f = c.next().await;
        if f.envelope.id != Some(rid) {
            continue;
        }
        match f.envelope.evt {
            Some(wrap_proto::envelope::Evt::Chunk) => got.extend_from_slice(&f.payload),
            Some(wrap_proto::envelope::Evt::Done) => {
                assert_eq!(f.envelope.body["sha256"], json!(sha256_hex(content)));
                assert_eq!(f.envelope.body["error"], Value::Null);
                break;
            }
            _ => {}
        }
    }
    assert_eq!(got, content);

    // A path outside the roots is path_denied without opening anything (13.4 step 1).
    let pid = c
        .request("read_file", json!({"path": "C:\\Windows\\win.ini"}), &[])
        .await;
    let denied = c.response(pid).await;
    assert_eq!(code(&denied).as_deref(), Some("path_denied"));

    // Test 13: cancel a running job by job_id.
    let long = json!({"program": "C:\\Windows\\System32\\cmd.exe", "args": ["/c", "ping", "-n", "30", "127.0.0.1"]});
    let lid = c.request("execute", long, &[]).await;
    let lres = c.response(lid).await;
    assert_eq!(lres.ok, Some(true), "long execute: {:?}", lres.err);
    let kid = c.request("kill_process", json!({"job_id": lid}), &[]).await;
    let k = c.response(kid).await;
    assert_eq!(k.ok, Some(true), "kill: {:?}", k.err);
    let (_, _, kexit) = c.collect_job(lid).await;
    assert_eq!(kexit["reason"], json!("killed"));

    // heartbeat and goodbye.
    let hid = c.request("heartbeat", json!({}), &[]).await;
    let hb = c.response(hid).await;
    assert_eq!(hb.ok, Some(true));
    let gid = c.request("goodbye", json!({"reason": "done"}), &[]).await;
    let g = c.response(gid).await;
    assert_eq!(g.kind, Kind::Res);
    assert_eq!(g.ok, Some(true));

    host.stop(StopRequest::Stop, None)
        .await
        .expect("clean stop");
    let report = wrapd::audit::verify(&data.join("audit")).expect("audit chain verifies");
    assert!(report.records > 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn second_hello_is_a_frame_error() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data = dir.path().join("wrap");
    std::fs::create_dir_all(&data).expect("data dir");
    let pki = wrapd::cert::generate_test_pki(&dir.path().join("pki")).expect("test pki");
    let config = write_config(&data, &pki);
    let host = app::start(&config, RunMode::Dev)
        .await
        .expect("wrapd starts");
    let addr = host.ctx.local_addr().expect("bound address");

    let mut c = Client::connect(addr, &pki.agent).await;
    assert_eq!(c.hello(None).await.ok, Some(true));
    let id = c
        .request("hello", json!({"version": 1, "client": "again"}), &[])
        .await;
    let res = c.response(id).await;
    assert_eq!(code(&res).as_deref(), Some("frame_error"));
    host.stop(StopRequest::Stop, None)
        .await
        .expect("clean stop");
}

/// `wrapd audit-note` (15.9): a retention note becomes a `rotate` record in the live chain; a
/// note naming a file that still exists, or no audit file at all, is refused; after STOP the
/// pipe is gone and the final seal stays the last record.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_note_appends_retention_rotate() {
    use wrapd::audit_note::{self, NoteRequest};

    let dir = tempfile::tempdir().expect("tempdir");
    let data = dir.path().join("wrap");
    std::fs::create_dir_all(&data).expect("data dir");
    let pki = wrapd::cert::generate_test_pki(&dir.path().join("pki")).expect("test pki");
    let config = write_config(&data, &pki);
    let host = app::start(&config, RunMode::Dev)
        .await
        .expect("wrapd starts");
    let pipe = host.note_pipe().expect("audit-note pipe").to_owned();
    let note = |file: &str| {
        let pipe = pipe.clone();
        let req = NoteRequest {
            kind: "retention".to_owned(),
            file: file.to_owned(),
        };
        tokio::task::spawn_blocking(move || audit_note::send(&pipe, &req, Some(std::process::id())))
    };

    let seq = note("wrap-20200101.jsonl")
        .await
        .expect("task")
        .expect("retention note accepted");
    assert!(seq > 0);

    let live = std::fs::read_dir(data.join("audit"))
        .expect("audit dir")
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .find(|n| wrapd::audit::is_log_file_name(n))
        .expect("current audit file");
    let err = note(&live)
        .await
        .expect("task")
        .expect_err("existing file refused");
    assert!(format!("{err:#}").contains("still exists"), "{err:#}");
    let err = note(r"..\wrapd.toml")
        .await
        .expect("task")
        .expect_err("bad name refused");
    assert!(
        format!("{err:#}").contains("not an audit file name"),
        "{err:#}"
    );
    // The pipe is served by this process; anyone else is not the service.
    let pipe2 = pipe.clone();
    let err = tokio::task::spawn_blocking(move || {
        let req = NoteRequest {
            kind: "retention".to_owned(),
            file: "wrap-20200102.jsonl".to_owned(),
        };
        audit_note::send(&pipe2, &req, Some(std::process::id() + 1))
    })
    .await
    .expect("task")
    .expect_err("wrong server refused");
    assert!(format!("{err:#}").contains("nothing sent"), "{err:#}");

    host.stop(StopRequest::Stop, None)
        .await
        .expect("clean stop");
    let gone = note("wrap-20200103.jsonl").await.expect("task");
    assert!(gone.is_err(), "the pipe outlived STOP");

    let report = wrapd::audit::verify(&data.join("audit")).expect("audit chain verifies");
    assert!(report.records > 0);
    let mut records = Vec::new();
    for e in std::fs::read_dir(data.join("audit")).expect("audit dir") {
        let p = e.expect("entry").path();
        if p.extension().is_some_and(|x| x == "jsonl") {
            for line in std::fs::read_to_string(&p).expect("audit file").lines() {
                records.push(serde_json::from_str::<Value>(line).expect("record"));
            }
        }
    }
    let rotate = records
        .iter()
        .find(|r| r["type"] == "rotate" && r["reason"] == "retention")
        .expect("retention rotate record");
    assert_eq!(rotate["seq"], json!(seq));
    assert!(rotate["file"]
        .as_str()
        .is_some_and(|f| f.ends_with(r"\wrap-20200101.jsonl")));
    assert_eq!(rotate["next_file"], Value::Null);
    assert_eq!(
        records
            .iter()
            .filter(|r| r["type"] == "rotate" && r["reason"] == "retention")
            .count(),
        1
    );
    assert_eq!(records.last().expect("records")["type"], json!("seal"));
}
