//! The client library against an in-process `--dev` wrapd (listen mode on loopback) with PEM
//! credentials: hello, execute (program and `--shell cmd`, inline stdin), put/get (multi-chunk),
//! ps, kill by pid and by job, ping, a stdin-stream job across a detach and a resume (the
//! `--session` pattern), a transparent reconnect + resume after a connection dropped between calls
//! and during an `execute` (through a TCP proxy that cuts it), takeover, service stop, goodbye.
#![cfg(windows)]

mod common;

use std::collections::BTreeMap;

use serde_json::json;
use wrap_client::body::{Command, ExecSpec, Shell, Stdin};
use wrap_client::client::{BufferSink, Client};
use wrap_proto::canonical::sha256_hex;

const CMD: &str = "C:\\Windows\\System32\\cmd.exe";

fn program(args: &[&str]) -> ExecSpec {
    ExecSpec {
        command: Command::Program {
            program: CMD.to_owned(),
            args: args.iter().map(|s| (*s).to_owned()).collect(),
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verbs_end_to_end_with_pem_credentials() {
    let h = common::start_host("").await;
    let mut c = h.client();
    let resumed = c.connect().await.expect("hello");
    assert!(!resumed);
    let hello = c.hello().cloned().expect("hello info");
    assert_eq!(hello.body["principal"]["uri"], json!("wrap://agent/ci-07"));
    assert_eq!(hello.body["host"]["uri"], json!(h.host_uri()));
    assert!(hello.codepage > 0);
    assert_eq!(hello.sid.len(), 32);

    // execute: a program with arguments.
    let mut out = BufferSink::default();
    let r = c
        .execute(&program(&["/c", "echo", "hello"]), false, &mut out)
        .await
        .expect("execute");
    assert_eq!(out.stdout, b"hello\r\n");
    assert_eq!(r.exit_code(), Some(0));
    assert_eq!(r.reason(), Some("exited"));
    assert!(!r.indeterminate());
    assert_eq!(
        r.exit.as_ref().expect("exit")["stdout_sha256"],
        json!(sha256_hex(b"hello\r\n"))
    );
    assert!(c.state.jobs.is_empty(), "a finished job is forgotten");

    // --shell cmd: the second cmd.exe after chcp 65001; quoted metacharacters survive.
    let mut out = BufferSink::default();
    let spec = ExecSpec {
        command: Command::Shell {
            shell: Shell::Cmd,
            command: "echo \"a&b\" & echo é".to_owned(),
        },
        ..program(&[])
    };
    let r = c.execute(&spec, false, &mut out).await.expect("shell cmd");
    assert_eq!(r.codepage, 65001);
    assert_eq!(r.exit_code(), Some(0));
    let text = String::from_utf8(out.stdout.clone()).expect("utf-8 output");
    assert!(text.contains("\"a&b\""), "{text:?}");
    assert!(text.contains('é'), "{text:?}");

    // Inline stdin, encoded with the declared code page.
    let mut out = BufferSink::default();
    let spec = ExecSpec {
        stdin: Stdin::Text("from stdin\r\n".to_owned()),
        ..program(&["/c", "more"])
    };
    let r = c
        .execute(&spec, false, &mut out)
        .await
        .expect("stdin inline");
    assert_eq!(r.exit_code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("from stdin"));

    // put (3 chunks) and get it back, to a file and to memory.
    let local = h.dir.path().join("up.bin");
    let content: Vec<u8> = (0..(2 * 1_048_576 + 12_345))
        .map(|i| (i % 251) as u8)
        .collect();
    std::fs::write(&local, &content).expect("local file");
    let remote = h.data.join("out").join("up.bin").display().to_string();
    let w = c
        .write_file(&local, &remote, "create_new")
        .await
        .expect("put");
    assert_eq!(w["committed"], json!(true));
    assert_eq!(w["sha256"], json!(sha256_hex(&content)));
    assert_eq!(
        std::fs::read(h.data.join("out").join("up.bin")).expect("target"),
        content
    );
    // create_new against an existing target: exists.
    let e = c
        .write_file(&local, &remote, "create_new")
        .await
        .expect_err("exists");
    assert_eq!(e.code, "exists");
    assert_eq!(e.exit_code(), 5);
    // An empty file is one final chunk.
    let empty = h.dir.path().join("empty.bin");
    std::fs::write(&empty, b"").expect("empty");
    let remote_empty = h.data.join("out").join("empty.bin").display().to_string();
    let w = c
        .write_file(&empty, &remote_empty, "overwrite")
        .await
        .expect("put empty");
    assert_eq!(w["sha256"], json!(sha256_hex(b"")));

    let back = h.dir.path().join("down.bin");
    let mut f = std::fs::File::create(&back).expect("down");
    let r = c
        .read_file(&remote, 0, None, 262_144, &mut f)
        .await
        .expect("get");
    drop(f);
    assert_eq!(r.bytes, content.len() as u64);
    assert_eq!(std::fs::read(&back).expect("down"), content);
    let mut mem: Vec<u8> = Vec::new();
    let r = c
        .read_file(&remote, 10, Some(100), 7, &mut mem)
        .await
        .expect("range");
    assert_eq!(mem, &content[10..110]);
    assert_eq!(r.sha256, sha256_hex(&content[10..110]));
    // Outside the roots: path_denied, exit 4.
    let e = c
        .read_file("C:\\Windows\\win.ini", 0, None, 262_144, &mut Vec::new())
        .await
        .expect_err("denied");
    assert_eq!(e.code, "path_denied");
    assert_eq!(e.exit_code(), 4);

    // ps + kill by pid (start_ft guard looked up first) and by job.
    let ping = ExecSpec {
        command: Command::Program {
            program: "C:\\Windows\\System32\\PING.EXE".to_owned(),
            args: vec!["-n".into(), "60".into(), "127.0.0.1".into()],
            raw_cmdline: None,
        },
        ..program(&[])
    };
    let mut sink = BufferSink::default();
    let j1 = c.execute(&ping, true, &mut sink).await.expect("ping 1");
    let pid = j1.pid.expect("pid");
    let list = c
        .list_processes("session", None, None, false)
        .await
        .expect("ps");
    assert!(list.iter().any(|p| p["pid"] == json!(pid)), "{list:?}");
    let k = c.kill_pid(pid, "session", true).await.expect("kill pid");
    assert!(
        k["killed"]
            .as_array()
            .expect("killed")
            .contains(&json!(pid)),
        "{k}"
    );
    let mut sink = BufferSink::default();
    let done = c
        .stream_output(&j1.job_id, false, true, &mut sink)
        .await
        .expect("wait 1");
    assert_eq!(done.reason(), Some("killed"));

    let j2 = c
        .execute(&ping, true, &mut BufferSink::default())
        .await
        .expect("ping 2");
    let k = c.kill_job(&j2.job_id, true).await.expect("kill job");
    assert_eq!(k["not_found"], json!(false));
    let done = c
        .stream_output(&j2.job_id, false, true, &mut BufferSink::default())
        .await
        .expect("wait 2");
    assert_eq!(done.reason(), Some("killed"));
    // A pid that is not in the session scope.
    let e = c
        .kill_pid(4, "session", true)
        .await
        .expect_err("not in session");
    assert_eq!(e.code, "not_found");

    // ping.
    let (b, _rtt) = c.heartbeat().await.expect("heartbeat");
    assert!(b["ts"].as_i64().is_some());

    // goodbye ends the session and closes in order.
    c.goodbye("client_disconnect").await.expect("goodbye");
    assert!(!c.is_connected());
    assert!(c.state.sid.is_none());
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stdin_stream_job_across_detach_resume_and_reconnect() {
    let h = common::start_host("").await;
    let mut c = h.client();
    c.connect().await.expect("hello");
    let sid = c.state.sid.clone().expect("sid");

    // A job that echoes its stdin; returns at once (no_wait), live delivery detached.
    let spec = ExecSpec {
        stdin: Stdin::Stream,
        ..program(&["/c", "more"])
    };
    let job = c
        .execute(&spec, false, &mut BufferSink::default())
        .await
        .expect("stream job");
    assert!(job.still_running);
    assert_eq!(job.stdin_mode, "stream");
    assert!(c.state.jobs[&job.job_id].stdin_open);

    // The --session pattern: close_notify without goodbye, then a new client resumes.
    c.detach_connection().await;
    let state = c.state.clone();
    let mut c2 = h.client();
    c2.state.sid = state.sid.clone();
    c2.state.cursors = state.cursors.clone();
    c2.state.jobs = state.jobs.clone();
    assert!(c2.connect().await.expect("resume"), "resumed");
    assert_eq!(c2.state.sid.as_deref(), Some(sid.as_str()));

    let data = c2
        .encode_stdin_text(&job.job_id, "line one", true)
        .expect("encode");
    let (n, closed) = c2
        .write_stdin(&job.job_id, &data, false)
        .await
        .expect("stdin");
    assert_eq!(n, data.len() as u64);
    assert!(!closed);

    // A dead connection mid-session: the next call reconnects, resumes and goes on (17.5).
    c2.abort();
    let (_b, _) = c2
        .heartbeat()
        .await
        .expect("heartbeat after a dropped connection");
    assert_eq!(c2.state.sid.as_deref(), Some(sid.as_str()), "same session");
    assert!(!c2.state.lost_session);

    let (_, closed) = c2
        .write_stdin(&job.job_id, b"", true)
        .await
        .expect("close stdin");
    assert!(closed);
    let mut out = BufferSink::default();
    let r = c2
        .stream_output(&job.job_id, false, true, &mut out)
        .await
        .expect("follow");
    assert_eq!(r.exit_code(), Some(0));
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("line one"),
        "{:?}",
        out.stdout
    );
    // Again from the start: the retained output is replayed.
    let mut again = BufferSink::default();
    let r = c2
        .stream_output(&job.job_id, true, true, &mut again)
        .await
        .expect("replay");
    assert!(r.exit.is_some());
    assert_eq!(again.stdout, out.stdout);

    c2.goodbye("done").await.expect("goodbye");
    // The session is gone: resuming it yields a fresh one.
    let mut c3: Client = h.client();
    c3.state.sid = Some(sid.clone());
    assert!(!c3.connect().await.expect("hello"), "not resumed");
    assert!(c3.state.lost_session);
    assert_ne!(c3.state.sid.as_deref(), Some(sid.as_str()));
    c3.goodbye("done").await.expect("goodbye");
    h.stop().await;
}

/// A loopback TCP proxy whose current connections can be cut (both sockets dropped) while new
/// ones are still accepted: a network failure in the middle of a call.
struct Proxy {
    addr: std::net::SocketAddr,
    conns: std::sync::Arc<std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>>,
    accept: tokio::task::JoinHandle<()>,
}

impl Proxy {
    async fn start(target: std::net::SocketAddr) -> Proxy {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("proxy bind");
        let addr = l.local_addr().expect("proxy addr");
        let conns = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let list = std::sync::Arc::clone(&conns);
        let accept = tokio::spawn(async move {
            while let Ok((mut a, _)) = l.accept().await {
                let h = tokio::spawn(async move {
                    if let Ok(mut b) = tokio::net::TcpStream::connect(target).await {
                        let _ = tokio::io::copy_bidirectional(&mut a, &mut b).await;
                    }
                });
                list.lock().expect("lock").push(h);
            }
        });
        Proxy {
            addr,
            conns,
            accept,
        }
    }

    /// Drops every connection open now (no TLS close_notify, no goodbye).
    fn cut(&self) -> usize {
        let mut l = self.conns.lock().expect("lock");
        let n = l.len();
        for h in l.drain(..) {
            h.abort();
        }
        n
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.accept.abort();
        self.cut();
    }
}

/// 17.5 and 20.2 test 2 for wrap-client: the connection dies while an `execute` is waiting for
/// its exit. The client reconnects, resumes the session with the job's cursors, re-sends the
/// same request id, and the host re-attaches: the output arrives complete and once, and the
/// command ran once (one audit `request` record for the id).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connection_dropped_mid_execute_is_resumed_and_runs_once() {
    let h = common::start_host("").await;
    let proxy = Proxy::start(h.addr).await;
    let mut opts = h.options(h.pem_credential());
    opts.endpoint.mode = wrap_client::transport::Mode::Listen {
        addr: proxy.addr.to_string(),
    };
    let mut c = Client::new(opts);
    c.connect().await.expect("hello");
    let sid = c.state.sid.clone().expect("sid");
    let ping = ExecSpec {
        command: Command::Program {
            program: r"C:\Windows\System32\PING.EXE".to_owned(),
            args: vec!["-n".into(), "5".into(), "127.0.0.1".into()],
            raw_cmdline: None,
        },
        ..program(&[])
    };
    let mut out = BufferSink::default();
    let (r, cut) = tokio::join!(c.execute(&ping, false, &mut out), async {
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        proxy.cut()
    });
    assert_eq!(cut, 1, "the call's connection was cut");
    let r = r.expect("execute survives the dropped connection");
    assert_eq!(r.reason(), Some("exited"));
    assert_eq!(r.exit_code(), Some(0));
    assert_eq!(c.state.sid.as_deref(), Some(sid.as_str()), "same session");
    assert!(!c.state.lost_session);
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        text.matches("Reply from 127.0.0.1").count(),
        5,
        "every reply exactly once: {text}"
    );
    assert_eq!(text.matches("Pinging 127.0.0.1").count(), 1, "{text}");
    // The bytes received equal what the host counted and hashed (11.6).
    let exit = r.exit.as_ref().expect("exit");
    assert_eq!(exit["stdout_bytes"], json!(out.stdout.len()));
    assert_eq!(exit["stdout_sha256"], json!(sha256_hex(&out.stdout)));
    c.goodbye("done").await.expect("goodbye");

    // One run: exactly one audit `request` record for the job's id.
    let mut requests = 0;
    for entry in std::fs::read_dir(h.data.join("audit")).expect("audit dir") {
        let path = entry.expect("entry").path();
        if path.extension().and_then(|e| e.to_str()) != Some("jsonl") {
            continue;
        }
        for line in std::fs::read_to_string(&path).expect("audit").lines() {
            let v: serde_json::Value = serde_json::from_str(line).expect("record");
            if v["type"] == json!("request") && v["req_id"] == json!(r.job_id) {
                requests += 1;
            }
        }
    }
    assert_eq!(requests, 1, "the command ran once");
    drop(proxy);
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trust_and_identity_failures_are_classified() {
    let h = common::start_host("").await;
    // The wrong expected host URI: the handshake is rejected by the 5.6 verifier (exit 3).
    let mut opts = h.options(h.pem_credential());
    opts.endpoint.host_uri = "wrap://host/someone-else".to_owned();
    let e = Client::new(opts).connect().await.expect_err("wrong host");
    assert_eq!(e.code, "trust");
    assert_eq!(e.exit_code(), 3);
    assert!(e.message.contains("someone-else"), "{e}");
    // A pin that does not match.
    let mut opts = h.options(h.pem_credential());
    opts.endpoint.host_pins = vec!["00".repeat(32)];
    let e = Client::new(opts).connect().await.expect_err("pin");
    assert!(e.message.contains("not pinned"), "{e}");
    // The right pin.
    let mut opts = h.options(h.pem_credential());
    opts.endpoint.host_pins = vec![h.pki.host.fp.clone()];
    let mut c = Client::new(opts);
    c.connect().await.expect("pinned host");
    c.goodbye("done").await.expect("goodbye");
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn takeover_by_another_holder_is_not_resumed() {
    let h = common::start_host("").await;
    let mut c1 = h.client();
    c1.connect().await.expect("hello");
    let sid = c1.state.sid.clone().expect("sid");
    // Another holder of the credential resumes the attached session: newest wins (8.3).
    let mut c2 = h.client();
    c2.state.sid = Some(sid.clone());
    assert!(c2.connect().await.expect("takeover"), "resumed");
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    // c1 got goodbye superseded: no automatic resume, a takeover error (17.5 step 0), exit 9.
    let e = c1.heartbeat().await.expect_err("superseded");
    assert_eq!(e.code, "superseded");
    assert_eq!(e.exit_code(), 9);
    assert!(c1.state.unusable.is_some());
    assert!(
        c1.heartbeat().await.is_err(),
        "the session object stays unusable"
    );
    // The new holder is unaffected.
    c2.heartbeat().await.expect("c2 still attached");
    c2.goodbye("done").await.expect("goodbye");
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_stop_returns_the_exit_and_is_not_reissued() {
    let h = common::start_host("").await;
    let mut c = h.client();
    c.connect().await.expect("hello");
    let common::Host {
        dir: _dir,
        data,
        host,
        ..
    } = h;
    let ping = ExecSpec {
        command: Command::Program {
            program: r"C:\Windows\System32\PING.EXE".to_owned(),
            args: vec!["-n".into(), "60".into(), "127.0.0.1".into()],
            raw_cmdline: None,
        },
        ..program(&[])
    };
    let mut sink = BufferSink::default();
    // The host stops while the job runs: goodbye service_stop, then the job's exit with reason
    // service_stop arrives during the drain and is returned as is (17.4, 17.5).
    let (r, ()) = tokio::join!(c.execute(&ping, false, &mut sink), async {
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        host.stop(wrapd::app::StopRequest::Stop, None)
            .await
            .expect("clean stop");
    });
    let r = r.expect("the exit object is returned");
    assert_eq!(r.reason(), Some("service_stop"));
    assert!(
        r.indeterminate(),
        "side effects indeterminate: never reissued"
    );
    assert!(!c.is_connected());
    wrapd::audit::verify(&data.join("audit")).expect("audit chain verifies");
}
