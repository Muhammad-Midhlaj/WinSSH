//! `stream_output` from cursor 0 while a resume replay is in flight (PROTOCOL.md 9.3, 11.3): the
//! cursor the client asked for wins over the one the superseded replay was about to record.
#![cfg(windows)]

mod support;

use std::time::Duration;

use serde_json::json;
use support::client::{write_config_with, Client};
use wrap_proto::envelope::{Evt, Kind};
use wrapd::app::{self, StopRequest};
use wrapd::identity::RunMode;

/// Lines the job writes before it idles, each `LINE_CHARS` + CRLF bytes.
const LINES: u64 = 8_000;
const LINE_CHARS: usize = 1_000;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stream_output_from_zero_wins_over_an_inflight_resume_replay() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data = dir.path().join("wrap");
    std::fs::create_dir_all(&data).expect("data dir");
    let pki = wrapd::cert::generate_test_pki(&dir.path().join("pki")).expect("test pki");
    // Small events and a ring that holds the whole burst: the replay is thousands of frames, far
    // more than the out queue and the socket buffers take while the client is not reading.
    let config = write_config_with(
        &data,
        &pki,
        "\n[limits]\noutput_chunk_bytes = 4096\nring_buffer_bytes = 16777216\n",
    );
    let host = app::start(&config, RunMode::Dev)
        .await
        .expect("wrapd starts");
    let addr = host.ctx.local_addr().expect("bound address");

    // Connection A: start a job that writes ~8 MB at once, then stays alive.
    let mut a = Client::connect(addr, &pki.agent).await;
    let hello = a.hello(None).await;
    assert_eq!(hello.ok, Some(true), "hello: {:?}", hello.err);
    let sid = a.sid.expect("sid");
    let line = "x".repeat(LINE_CHARS);
    let raw =
        format!("/c (for /L %i in (1,1,{LINES}) do @echo {line}) & ping -n 120 127.0.0.1 >nul");
    let job_id = a
        .request(
            "execute",
            json!({"program": "C:\\Windows\\System32\\cmd.exe", "raw_cmdline": raw}),
            &[],
        )
        .await;
    let res = a.response(job_id).await;
    assert_eq!(res.ok, Some(true), "execute: {:?}", res.err);
    let burst = LINES * (LINE_CHARS as u64 + 2);
    let mut got = 0u64;
    while got < burst {
        let f = a.next().await;
        if f.envelope.id == Some(job_id)
            && f.envelope.evt == Some(Evt::Output)
            && f.envelope.body["channel"] == json!("stdout")
        {
            got += f.payload.len() as u64;
        }
    }
    assert_eq!(got, burst, "the whole burst arrived on A");
    drop(a);

    // Connection B: resume from cursor 0 and do not read, so the replay blocks mid-way.
    let mut b = Client::connect(addr, &pki.agent).await;
    let body = json!({
        "version": 1,
        "client": "wrapd-tests",
        "label": "integration",
        "resume_sid": sid,
        "resume_streams": [{"job_id": job_id, "stdout_seq": 0, "stderr_seq": 0}],
        "features": [],
    });
    let hid = b.request("hello", body, &[]).await;
    let resumed = b.response(hid).await;
    assert_eq!(resumed.ok, Some(true), "resume: {:?}", resumed.err);
    assert_eq!(resumed.body["resumed"], json!(true));
    b.sid = resumed.sid;
    tokio::time::sleep(Duration::from_secs(2)).await;

    // stream_output from 0 while that replay is still in flight.
    let so = b
        .request(
            "stream_output",
            json!({"job_id": job_id, "stdout_seq": 0, "stderr_seq": 0}),
            &[],
        )
        .await;
    let so_res = b.response(so).await;
    assert_eq!(so_res.ok, Some(true), "stream_output: {:?}", so_res.err);
    assert_eq!(so_res.body["state"], json!("running"));
    assert_eq!(so_res.body["gap"], json!(false));
    assert_eq!(so_res.body["available_stdout"]["first_seq"], json!(1));
    let last = so_res.body["available_stdout"]["last_seq"]
        .as_u64()
        .expect("last_seq");
    assert!(last > 1000, "a long replay: last_seq {last}");

    // After the response: every stdout event from seq 1, in order, nothing skipped or repeated.
    let mut next = 1u64;
    let mut bytes = 0u64;
    while next <= last {
        let f = b.next().await;
        if f.envelope.id != Some(job_id) || f.envelope.evt != Some(Evt::Output) {
            continue;
        }
        if f.envelope.body["channel"] != json!("stdout") {
            continue;
        }
        let seq = f.envelope.body["seq"].as_u64().expect("seq");
        assert_eq!(
            seq, next,
            "stdout after stream_output from 0 starts at 1 and is contiguous"
        );
        bytes += f.payload.len() as u64;
        next += 1;
    }
    assert_eq!(bytes, burst, "the replay after stream_output is complete");

    // End the job; its exit follows on B.
    let kid = b
        .request("kill_process", json!({"job_id": job_id}), &[])
        .await;
    let k = b.response(kid).await;
    assert_eq!(k.ok, Some(true), "kill: {:?}", k.err);
    let exit = loop {
        let f = b.next().await;
        if f.envelope.id == Some(job_id) && f.envelope.evt == Some(Evt::Exit) {
            break f.envelope.body;
        }
        assert!(
            !(f.envelope.kind == Kind::Evt
                && f.envelope.id == Some(job_id)
                && f.envelope.body["channel"] == json!("stdout")),
            "no stdout event after the complete replay: {:?}",
            f.envelope.body
        );
    };
    assert_eq!(exit["reason"], json!("killed"));
    assert_eq!(exit["last_stdout_seq"], json!(last));

    host.stop(StopRequest::Stop, None)
        .await
        .expect("clean stop");
}
