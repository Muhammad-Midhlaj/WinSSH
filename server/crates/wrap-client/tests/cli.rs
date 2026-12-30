//! The `wrap-client` binary against an in-process host: every verb through the command line with
//! `--json` (exactly one JSON object on stdout, its shape, the exit code), the `--session` file
//! across separate processes (stdin-stream job, stdin, output, kill --job, resume after each
//! detach, goodbye), enrollment into files and into CNG followed by a session with the issued
//! certificate, and the mapping of failures to exit codes.
#![cfg(windows)]

mod common;

use std::io::BufRead;
use std::path::Path;
use std::process::Command;

use common::{run_cli as run, Host};
use serde_json::{json, Value};

const CMD: &str = "C:\\Windows\\System32\\cmd.exe";
const PING: &str = "C:\\Windows\\System32\\PING.EXE";

fn with(h: &Host, extra: &[&str]) -> Vec<String> {
    h.cli(extra)
}

fn keys(v: &Value) -> Vec<String> {
    let mut k: Vec<String> = v.as_object().expect("object").keys().cloned().collect();
    k.sort_unstable();
    k
}

/// Asserts that `v` is a success object holding at least `fields`.
fn assert_ok_shape(v: &Value, fields: &[&str]) {
    assert_eq!(v["ok"], json!(true), "{v}");
    let k = keys(v);
    for f in fields {
        assert!(k.iter().any(|x| x == f), "field {f} missing in {v}");
    }
}

/// Asserts the JSON error object of README "JSON output": exactly ok + error{kind,code,message,
/// retryable}.
fn assert_err(r: &common::Run, exit: i32, kind: &str, code: &str) -> Value {
    assert_eq!(r.code, exit, "stdout {} stderr {}", r.stdout, r.stderr);
    let v = r.json();
    assert_eq!(keys(&v), ["error", "ok"], "{v}");
    assert_eq!(v["ok"], json!(false));
    assert_eq!(
        keys(&v["error"]),
        ["code", "kind", "message", "retryable"],
        "{v}"
    );
    assert_eq!(v["error"]["kind"], json!(kind), "{v}");
    assert_eq!(v["error"]["code"], json!(code), "{v}");
    assert!(v["error"]["retryable"].is_boolean());
    assert!(!v["error"]["message"].as_str().expect("message").is_empty());
    v
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_verb_through_the_binary() {
    let _serial = common::serial().await;
    let h = common::start_host("").await;

    // hello
    let r = run(with(&h, &["--json", "hello"])).await;
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    let v = r.json();
    assert_ok_shape(
        &v,
        &[
            "sid",
            "resumed",
            "principal",
            "host",
            "policy",
            "limits",
            "heartbeat_ms",
            "grace_ms",
            "codepage",
        ],
    );
    assert_eq!(v["principal"]["uri"], json!("wrap://agent/ci-07"));
    assert_eq!(v["host"]["uri"], json!(h.host_uri()));
    assert_eq!(v["resumed"], json!(false));
    assert!(v["codepage"].as_u64().is_some());

    // execute: JSON mode exits 0 when the job ran and reported an exit, whatever its code.
    let r = run(with(
        &h,
        &[
            "--json",
            "exec",
            "--program",
            CMD,
            "--arg",
            "/c",
            "--arg",
            "echo out& echo err 1>&2& exit 3",
        ],
    ))
    .await;
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    let v = r.json();
    assert_ok_shape(
        &v,
        &[
            "job_id",
            "codepage",
            "exit_code",
            "reason",
            "duration_ms",
            "stdout",
            "stderr",
            "stdout_bytes",
            "stderr_bytes",
            "stdout_sha256",
            "stderr_sha256",
            "truncated",
            "gap",
            "outcome_unknown",
            "pid",
        ],
    );
    assert_eq!(v["exit_code"], json!(3));
    assert_eq!(v["reason"], json!("exited"));
    assert_eq!(v["outcome_unknown"], json!(false));
    assert_eq!(v["stdout"], json!("out\r\n"));
    assert!(v["stderr"].as_str().expect("stderr").contains("err"));
    assert_eq!(v["stdout_bytes"], json!(5));
    assert_eq!(v["job_id"].as_str().expect("job").len(), 32);

    // --binary adds the raw bytes; --shell cmd output is UTF-8 (65001).
    let r = run(with(
        &h,
        &[
            "--json",
            "exec",
            "--binary",
            "--shell",
            "cmd",
            "echo caf\u{e9}",
        ],
    ))
    .await;
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    let v = r.json();
    assert_eq!(v["codepage"], json!(65001));
    assert_eq!(v["stdout"], json!("caf\u{e9}\r\n"));
    assert_eq!(v["stdout_base64"], json!("Y2Fmw6kNCg=="));

    // inline stdin
    let r = run(with(
        &h,
        &[
            "--json",
            "exec",
            "--stdin-text",
            "line one\r\n",
            "--program",
            CMD,
            "--arg",
            "/c",
            "--arg",
            "more",
        ],
    ))
    .await;
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    assert!(r.json()["stdout"]
        .as_str()
        .expect("stdout")
        .contains("line one"));

    // Text exec: the remote exit code; output streamed to the local stdout.
    let r = run(with(&h, &["exec", "--shell", "cmd", "echo hi & exit 7"])).await;
    assert_eq!(r.code, 7, "{}", r.stderr);
    assert_eq!(r.stdout, "hi \r\n");

    // write_file: put (create_new, then exists, then overwrite and append).
    let local = h.dir.path().join("cli-up.txt");
    std::fs::write(&local, b"cli content").expect("local");
    let local_s = local.display().to_string();
    let remote = h.data.join("out").join("cli.txt").display().to_string();
    let r = run(with(&h, &["--json", "put", &local_s, &remote])).await;
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    let v = r.json();
    assert_ok_shape(
        &v,
        &["path", "committed", "bytes_written", "sha256", "write_id"],
    );
    assert_eq!(v["committed"], json!(true));
    assert_eq!(v["bytes_written"], json!(11));
    assert_eq!(
        v["sha256"],
        json!(wrap_proto::canonical::sha256_hex(b"cli content"))
    );
    // The hidden attribute of the temporary file does not stay on the target (9.6).
    let hidden = |p: &str| {
        use std::os::windows::fs::MetadataExt;
        std::fs::metadata(p).expect("remote").file_attributes() & 0x2 != 0
    };
    assert!(!hidden(&remote), "create_new left the target hidden");
    let r = run(with(&h, &["--json", "put", &local_s, &remote])).await;
    assert_err(&r, 5, "exists", "exists");
    let r = run(with(
        &h,
        &["--json", "put", &local_s, &remote, "--write-mode", "append"],
    ))
    .await;
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    assert_eq!(
        std::fs::read(&remote).expect("remote"),
        b"cli contentcli content"
    );
    let r = run(with(
        &h,
        &[
            "--json",
            "put",
            &local_s,
            &remote,
            "--write-mode",
            "overwrite",
        ],
    ))
    .await;
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    assert_eq!(std::fs::read(&remote).expect("remote"), b"cli content");
    assert!(!hidden(&remote), "overwrite left the target hidden");
    // An empty file is one final chunk.
    let empty = h.dir.path().join("empty.txt");
    std::fs::write(&empty, b"").expect("empty");
    let remote_empty = h.data.join("out").join("empty.txt").display().to_string();
    let r = run(with(
        &h,
        &["--json", "put", &empty.display().to_string(), &remote_empty],
    ))
    .await;
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    assert_eq!(r.json()["bytes_written"], json!(0));
    assert_eq!(
        std::fs::metadata(&remote_empty)
            .expect("empty remote")
            .len(),
        0
    );

    // read_file: get into a file (no .wrap-part left), to stdout, and a range in JSON.
    let down = h.dir.path().join("cli-down.txt");
    let r = run(with(
        &h,
        &["--json", "get", &remote, &down.display().to_string()],
    ))
    .await;
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    let v = r.json();
    assert_ok_shape(
        &v,
        &[
            "path", "local", "size", "mtime_ms", "offset", "bytes", "sha256",
        ],
    );
    assert_eq!(v["bytes"], json!(11));
    assert_eq!(std::fs::read(&down).expect("down"), b"cli content");
    assert!(!Path::new(&format!("{}.wrap-part", down.display())).exists());
    let r = run(with(&h, &["get", &remote, "-"])).await;
    assert_eq!(r.code, 0);
    assert_eq!(r.stdout, "cli content");
    let r = run(with(
        &h,
        &[
            "--json", "get", &remote, "-", "--offset", "4", "--length", "3",
        ],
    ))
    .await;
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    let v = r.json();
    assert_eq!(v["data_base64"], json!("Y29u")); // "con"
    assert_eq!(v["bytes"], json!(3));

    // list_processes and heartbeat.
    let r = run(with(&h, &["--json", "ps"])).await;
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    let v = r.json();
    assert_ok_shape(&v, &["scope", "processes"]);
    assert_eq!(v["scope"], json!("session"));
    assert_eq!(
        v["processes"].as_array().expect("array").len(),
        0,
        "a one-shot session has no processes of its own"
    );
    let r = run(with(&h, &["--json", "ping"])).await;
    assert_eq!(r.code, 0);
    let v = r.json();
    assert_ok_shape(&v, &["rtt_ms", "host_ts", "uptime_ms", "inflight"]);
    assert!(v["rtt_ms"].is_u64());

    // goodbye without --session: a probe (connect, hello, goodbye).
    let r = run(with(&h, &["--json", "goodbye"])).await;
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    let v = r.json();
    assert_ok_shape(&v, &["sid", "ended"]);
    assert_eq!(v["ended"], json!(true));

    // Text mode of the non-exec verbs prints something and exits 0.
    for verb in [&["hello"][..], &["ping"], &["ps", "--scope", "session"]] {
        let r = run(with(&h, verb)).await;
        assert_eq!(r.code, 0, "{verb:?}: {}", r.stderr);
        assert!(!r.stdout.trim().is_empty(), "{verb:?}");
    }
    h.stop().await;
}

fn session_args(h: &Host, file: &Path, extra: &[&str]) -> Vec<String> {
    let mut a = with(h, &["--json", "--session", &file.display().to_string()]);
    a.extend(extra.iter().map(|s| (*s).to_owned()));
    a
}

/// The `--session` flow across separate processes: exec --no-wait --stdin-stream, stdin,
/// output, kill --job, output --follow, ps/kill --pid of a session process, goodbye. Every
/// invocation after the first resumes the detached session (same sid, `resumed:true`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn session_flow_across_processes() {
    let _serial = common::serial().await;
    let h = common::start_host("").await;
    let file = h.dir.path().join("s").join("session.json");

    let r = run(session_args(
        &h,
        &file,
        &[
            "exec",
            "--no-wait",
            "--stdin-stream",
            "--program",
            CMD,
            "--arg",
            "/c",
            "--arg",
            "more",
        ],
    ))
    .await;
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    let v = r.json();
    assert_ok_shape(
        &v,
        &["job_id", "codepage", "stdin", "running", "pid", "session"],
    );
    let job = v["job_id"].as_str().expect("job id").to_owned();
    assert_eq!(v["running"], json!(true));
    assert_eq!(v["stdin"], json!("stream"));
    let sid = v["session"]["sid"].as_str().expect("sid").to_owned();
    assert_eq!(v["session"]["resumed"], json!(false));
    assert_eq!(v["session"]["lost_session"], json!(false));
    assert!(v["session"]["grace_ms"].as_u64().expect("grace_ms") > 0);
    let saved: Value =
        serde_json::from_str(&std::fs::read_to_string(&file).expect("file")).expect("json");
    assert_eq!(saved["sid"], json!(sid));
    assert_eq!(saved["jobs"][&job]["stdin"], json!("stream"));
    assert_eq!(saved["jobs"][&job]["stdin_open"], json!(true));

    // stdin without closing: the job keeps running.
    let r = run(session_args(
        &h,
        &file,
        &["stdin", &job, "--text", "first line", "--newline"],
    ))
    .await;
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    let v = r.json();
    assert_ok_shape(&v, &["job_id", "bytes_written", "closed", "session"]);
    assert_eq!(v["bytes_written"], json!(12));
    assert_eq!(v["closed"], json!(false));
    assert_eq!(v["session"]["resumed"], json!(true));
    assert_eq!(v["session"]["sid"], json!(sid));

    // output without --follow: what is available, the job still running. `more` may need a
    // moment to echo the line, so poll a few times.
    let mut seen = String::new();
    for _ in 0..20 {
        let r = run(session_args(&h, &file, &["output", &job])).await;
        assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
        let v = r.json();
        assert_eq!(v["session"]["resumed"], json!(true));
        assert_eq!(v["state"], json!("running"));
        seen.push_str(v["stdout"].as_str().unwrap_or(""));
        if seen.contains("first line") {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    assert!(seen.contains("first line"), "{seen:?}");
    // The cursor moved: the same line is not delivered twice.
    let r = run(session_args(&h, &file, &["output", &job])).await;
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    assert_eq!(r.json()["stdout"], json!(""));
    // --from-start replays it.
    let r = run(session_args(&h, &file, &["output", &job, "--from-start"])).await;
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    assert!(r.json()["stdout"]
        .as_str()
        .expect("stdout")
        .contains("first line"));

    // ps in the session lists the job's process; kill --job cancels it.
    let r = run(session_args(&h, &file, &["ps"])).await;
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    let v = r.json();
    let procs = v["processes"].as_array().expect("processes");
    assert!(
        procs.iter().any(|p| p["job_id"] == json!(job)),
        "the job's process is listed: {v}"
    );
    let r = run(session_args(&h, &file, &["kill", "--job", &job])).await;
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    let v = r.json();
    assert_ok_shape(&v, &["killed", "already_exited", "not_found", "session"]);
    assert!(!v["killed"].as_array().expect("killed").is_empty(), "{v}");
    let r = run(session_args(&h, &file, &["output", &job, "--follow"])).await;
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    let v = r.json();
    assert_eq!(v["state"], json!("completed"));
    assert_eq!(v["reason"], json!("killed"));
    let saved: Value =
        serde_json::from_str(&std::fs::read_to_string(&file).expect("file")).expect("json");
    assert!(
        saved["jobs"].get(&job).is_none(),
        "a finished job leaves the file"
    );

    // kill --pid: a session process found through list_processes (the start_ft guard).
    let r = run(session_args(
        &h,
        &file,
        &[
            "exec",
            "--no-wait",
            "--program",
            PING,
            "--arg",
            "-n",
            "--arg",
            "60",
            "--arg",
            "127.0.0.1",
        ],
    ))
    .await;
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    let v = r.json();
    let job2 = v["job_id"].as_str().expect("job").to_owned();
    let pid = v["pid"].as_u64().expect("pid");
    // --timeout on a session command: exit 8, the session is kept (file rewritten, connection
    // detached) and, in JSON mode, the cursor is not advanced past output that was never printed.
    let r = run(session_args(
        &h,
        &file,
        &["--timeout", "2", "output", &job2, "--follow"],
    ))
    .await;
    assert_eq!(r.code, 8, "{} {}", r.stdout, r.stderr);
    let v = r.json();
    assert_eq!(v["ok"], json!(false));
    assert_eq!(v["error"]["kind"], json!("timeout"));
    assert_eq!(v["session"]["sid"], json!(sid));
    let r = run(session_args(&h, &file, &["output", &job2])).await;
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    let v = r.json();
    assert_eq!(v["state"], json!("running"));
    assert!(
        v["stdout"].as_str().expect("stdout").contains("127.0.0.1"),
        "the output of the interrupted call is delivered now: {v}"
    );
    // An exec cut short by --timeout names the job it started; it runs on in the session.
    let r = run(session_args(
        &h,
        &file,
        &[
            "--timeout",
            "2",
            "exec",
            "--program",
            PING,
            "--arg",
            "-n",
            "--arg",
            "60",
            "--arg",
            "127.0.0.1",
        ],
    ))
    .await;
    assert_eq!(r.code, 8, "{} {}", r.stdout, r.stderr);
    let v = r.json();
    let job3 = v["job_ids"][0].as_str().expect("job_ids").to_owned();
    let r = run(session_args(&h, &file, &["kill", "--job", &job3])).await;
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    assert!(!r.json()["killed"].as_array().expect("killed").is_empty());
    let r = run(session_args(&h, &file, &["output", &job3, "--follow"])).await;
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    let v = r.json();
    assert_eq!(v["reason"], json!("killed"));
    assert!(v["stdout"].as_str().expect("stdout").contains("127.0.0.1"));
    // Without the session the pid is outside the one-shot session's scope: not_found (5).
    let r = run(with(&h, &["--json", "kill", "--pid", &pid.to_string()])).await;
    assert_err(&r, 5, "not_found", "not_found");
    let r = run(session_args(
        &h,
        &file,
        &["kill", "--pid", &pid.to_string()],
    ))
    .await;
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    assert!(r.json()["killed"]
        .as_array()
        .expect("killed")
        .contains(&json!(pid)));
    let r = run(session_args(&h, &file, &["output", &job2, "--follow"])).await;
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    assert_eq!(r.json()["reason"], json!("killed"));

    // An unknown job id: state unknown.
    let r = run(session_args(
        &h,
        &file,
        &["output", "0123456789abcdef0123456789abcdef"],
    ))
    .await;
    assert_eq!(r.json()["state"], json!("unknown"), "{}", r.stdout);

    let r = run(session_args(&h, &file, &["ping"])).await;
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    assert_eq!(r.json()["session"]["sid"], json!(sid));

    let r = run(session_args(&h, &file, &["goodbye"])).await;
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    let v = r.json();
    assert_eq!(v["ended"], json!(true));
    assert_eq!(v["sid"], json!(sid));
    assert!(!file.exists(), "goodbye --session deletes the file");

    // The ended session cannot be resumed: a new file opens a fresh session.
    let r = run(session_args(&h, &file, &["ping"])).await;
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    let v = r.json();
    assert_ne!(v["session"]["sid"], json!(sid));
    assert_eq!(v["session"]["resumed"], json!(false));
    let r = run(session_args(&h, &file, &["goodbye"])).await;
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    h.stop().await;
}

/// The original stdin-stream test: close stdin, follow to the exit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn session_stdin_close_and_follow() {
    let _serial = common::serial().await;
    let h = common::start_host("").await;
    let file = h.dir.path().join("s").join("session.json");
    let r = run(session_args(
        &h,
        &file,
        &[
            "exec",
            "--stdin-stream",
            "--program",
            CMD,
            "--arg",
            "/c",
            "--arg",
            "more",
        ],
    ))
    .await;
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    let job = r.json()["job_id"].as_str().expect("job id").to_owned();
    let r = run(session_args(
        &h,
        &file,
        &[
            "stdin",
            &job,
            "--text",
            "via the session file",
            "--newline",
            "--close",
        ],
    ))
    .await;
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    assert_eq!(r.json()["closed"], json!(true));
    let r = run(session_args(&h, &file, &["output", &job, "--follow"])).await;
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    let v = r.json();
    assert_eq!(v["state"], json!("completed"));
    assert_eq!(v["exit_code"], json!(0));
    assert!(v["stdout"]
        .as_str()
        .expect("stdout")
        .contains("via the session file"));

    // A session the host no longer knows (here: a sid it never issued) is reported as lost: a
    // fresh session is opened, `resumed:false`, `lost_session:true`, the old jobs are dropped.
    let mut saved: Value =
        serde_json::from_str(&std::fs::read_to_string(&file).expect("file")).expect("json");
    saved["sid"] = json!(wrap_proto::ids::random_hex(16));
    saved["jobs"] = json!({"0123456789abcdef0123456789abcdef": {"codepage": 437, "stdin": "stream", "stdin_open": true}});
    std::fs::write(&file, saved.to_string()).expect("write");
    let r = run(session_args(&h, &file, &["ping"])).await;
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    let v = r.json();
    assert_eq!(v["session"]["resumed"], json!(false));
    assert_eq!(v["session"]["lost_session"], json!(true));
    let saved: Value =
        serde_json::from_str(&std::fs::read_to_string(&file).expect("file")).expect("json");
    assert_eq!(saved["sid"], v["session"]["sid"]);
    assert_eq!(saved["jobs"], json!({}));
    let r = run(session_args(&h, &file, &["goodbye"])).await;
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    h.stop().await;
}

/// Failures and their exit codes (README "Exit codes", 17.4).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failures_map_to_exit_codes() {
    let _serial = common::serial().await;
    let h = common::start_host("").await;

    // policy_denied (4): a program outside exec_allowlist.
    let r = run(with(
        &h,
        &[
            "--json",
            "exec",
            "--program",
            "C:\\Windows\\System32\\whoami.exe",
        ],
    ))
    .await;
    assert_err(&r, 4, "policy", "policy_denied");
    // Text-mode exec: a client-side failure is 255 (like ssh).
    let r = run(with(
        &h,
        &["exec", "--program", "C:\\Windows\\System32\\whoami.exe"],
    ))
    .await;
    assert_eq!(r.code, 255, "{}", r.stderr);
    assert!(r.stderr.contains("policy_denied"), "{}", r.stderr);
    // path_denied (4): outside read_roots.
    let r = run(with(&h, &["--json", "get", "C:\\Windows\\win.ini", "-"])).await;
    assert_err(&r, 4, "policy", "path_denied");
    // not_found (5): a missing file inside read_roots; nothing is left behind locally.
    let missing = h.data.join("no-such-file.txt").display().to_string();
    let local = h.dir.path().join("never.txt");
    let r = run(with(
        &h,
        &["--json", "get", &missing, &local.display().to_string()],
    ))
    .await;
    assert_err(&r, 5, "not_found", "not_found");
    assert!(!local.exists());
    assert!(!Path::new(&format!("{}.wrap-part", local.display())).exists());
    // Wrong host pin (3): the 5.6 pin set does not contain the host leaf.
    let r = run(with(
        &h,
        &["--json", "--host-pin", &"ab".repeat(32), "hello"],
    ))
    .await;
    assert_eq!(r.code, 3, "{}", r.stdout);
    assert_eq!(r.json()["error"]["kind"], json!("connection"));
    // ... while the right pin is accepted.
    let r = run(with(&h, &["--json", "--host-pin", &h.pki.host.fp, "ping"])).await;
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    // Wrong host URI (3): the SAN URI check of 5.6.
    let mut a = with(&h, &["--json", "ping"]);
    let i = a.iter().position(|x| x == "--host-uri").expect("pos");
    a[i + 1] = "wrap://host/someone-else".into();
    let r = run(a).await;
    assert_eq!(r.code, 3, "{}", r.stdout);
    // Missing trust material (3, before any socket).
    let mut a = with(&h, &["--json", "hello"]);
    let i = a.iter().position(|x| x == "--trust-root").expect("pos");
    a[i + 1] = h.dir.path().join("nope").display().to_string();
    let r = run(a).await;
    assert_err(&r, 3, "connection", "trust");
    // Nobody listening (3).
    let mut a = with(&h, &["--json", "--max-retries", "0", "ping"]);
    let i = a.iter().position(|x| x == "--host").expect("pos");
    a[i + 1] = format!("127.0.0.1:{}", common::free_port());
    let r = run(a).await;
    assert_eq!(r.code, 3, "{}", r.stdout);
    // Usage (2): a session-only command without --session, an unknown option, no command.
    let r = run(with(&h, &["--json", "exec", "--no-wait", "--program", CMD])).await;
    assert_err(&r, 2, "usage", "usage");
    let r = run(with(&h, &["--json", "kill", "--job", "x"])).await;
    assert_err(&r, 2, "usage", "usage");
    let r = run(with(&h, &["--json", "output", "x"])).await;
    assert_err(&r, 2, "usage", "usage");
    let r = run(with(&h, &["--json", "exec", "--bogus"])).await;
    assert_err(&r, 2, "usage", "usage");
    let r = run(with(&h, &["--json", "exec"])).await;
    assert_err(&r, 2, "usage", "usage");
    // A missing argument is named in the message.
    let r = run(with(&h, &["--json", "kill"])).await;
    let v = assert_err(&r, 2, "usage", "usage");
    assert!(
        v["error"]["message"]
            .as_str()
            .expect("message")
            .contains("--pid"),
        "{v}"
    );
    // A global option after the --shell command is refused, not sent to the remote shell.
    let r = run(with(
        &h,
        &[
            "--json",
            "exec",
            "--shell",
            "cmd",
            "del",
            "x",
            "--session",
            "s.json",
        ],
    ))
    .await;
    let v = assert_err(&r, 2, "usage", "usage");
    assert!(
        v["error"]["message"]
            .as_str()
            .expect("message")
            .contains("'--session'"),
        "{v}"
    );
    // An unknown principal (4): a certificate from another Agents-CA fails the handshake or
    // hello; covered in session.rs (`trust_and_identity_failures_are_classified`).
    h.stop().await;
}

/// The `session_close` audit records of a host so far.
fn session_closes(data: &Path) -> Vec<Value> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(data.join("audit")).expect("audit dir") {
        let path = entry.expect("entry").path();
        if path.extension().and_then(|e| e.to_str()) != Some("jsonl") {
            continue;
        }
        for line in std::fs::read_to_string(&path).expect("audit").lines() {
            if let Ok(v) = serde_json::from_str::<Value>(line) {
                if v["type"] == json!("session_close") {
                    out.push(v);
                }
            }
        }
    }
    out
}

/// 17.9 / 17.1 rule 12: without --session, a command cut short by --timeout still ends its
/// session with goodbye: the host closes it (reason goodbye) and terminates its job at once,
/// instead of keeping it detached, and the job running, for grace_ms.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_one_shot_command_cut_by_timeout_still_ends_its_session() {
    let _serial = common::serial().await;
    let h = common::start_host("").await;
    let before = session_closes(&h.data).len();
    let r = run(with(
        &h,
        &[
            "--json",
            "--timeout",
            "2",
            "exec",
            "--program",
            PING,
            "--arg",
            "-n",
            "--arg",
            "60",
            "--arg",
            "127.0.0.1",
        ],
    ))
    .await;
    assert_eq!(r.code, 8, "{} {}", r.stdout, r.stderr);
    assert_eq!(r.json()["error"]["kind"], json!("timeout"));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let closes = session_closes(&h.data);
        let ended = closes[before..].iter().any(|c| {
            c["reason"] == json!("goodbye") && c["jobs_terminated"].as_u64().unwrap_or(0) >= 1
        });
        if ended {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the session was not ended by goodbye: {closes:?}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    h.stop().await;
}

/// Text-mode `output --follow` exits with the job's exit code, as text-mode exec does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn text_output_follow_exits_with_the_remote_code() {
    let _serial = common::serial().await;
    let h = common::start_host("").await;
    let file = h.dir.path().join("t").join("session.json");
    let fs = file.display().to_string();
    let r = run(session_args(
        &h,
        &file,
        &[
            "exec",
            "--no-wait",
            "--program",
            CMD,
            "--arg",
            "/c",
            "--arg",
            "echo done& exit 3",
        ],
    ))
    .await;
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    let job = r.json()["job_id"].as_str().expect("job").to_owned();
    let r = run(with(&h, &["--session", &fs, "output", &job, "--follow"])).await;
    assert_eq!(r.code, 3, "{} {}", r.stdout, r.stderr);
    assert!(r.stdout.contains("done"), "{}", r.stdout);
    let r = run(session_args(&h, &file, &["goodbye"])).await;
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    h.stop().await;
}

/// Runs `wrap-client ... enroll ...`, approves the token it prints with
/// `wrapd::enroll::cli::approve` (as `wrapd pair approve` does), and returns (token event,
/// final object, exit code).
async fn enroll_via_cli(h: &Host, args: Vec<String>) -> (Value, Value, i32) {
    let data = h.data.clone();
    let ca = h.pki.dir.clone();
    let (first, rest, code) = tokio::task::spawn_blocking(move || {
        let mut child = Command::new(env!("CARGO_BIN_EXE_wrap-client"))
            .args(&args)
            .env_remove("WRAP_CONNECTION")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn");
        let mut reader = std::io::BufReader::new(child.stdout.take().expect("stdout"));
        let mut first = String::new();
        reader.read_line(&mut first).expect("token line");
        let ev: Value = serde_json::from_str(&first).expect("token event JSON");
        let token = ev["token"].as_str().expect("token").to_owned();
        let opts = wrapd::enroll::cli::ApproveOptions {
            allow_shadowed: true,
            ..wrapd::enroll::cli::ApproveOptions::new(data, ca)
        };
        wrapd::enroll::cli::approve(&token, &opts).expect("approve");
        let mut rest = String::new();
        std::io::Read::read_to_string(&mut reader, &mut rest).expect("rest");
        let status = child.wait().expect("wait");
        (ev, rest, status.code().unwrap_or(-1))
    })
    .await
    .expect("join");
    let lines: Vec<&str> = rest.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(lines.len(), 1, "one final JSON line: {rest}");
    let done: Value = serde_json::from_str(lines[0]).expect("final JSON");
    (first, done, code)
}

fn enroll_args(h: &Host, extra: &[&str]) -> Vec<String> {
    let mut a: Vec<String> = vec![
        "--json".into(),
        "--host".into(),
        h.addr.to_string(),
        "--host-uri".into(),
        h.host_uri(),
        "--trust-root".into(),
        h.pki.dir.display().to_string(),
        "--timeout".into(),
        "60".into(),
        "enroll".into(),
        "--poll-seconds".into(),
        "1".into(),
    ];
    a.extend(extra.iter().map(|s| (*s).to_owned()));
    a
}

fn assert_token_event(ev: &Value, principal: &str) {
    assert_eq!(ev["event"], json!("token"));
    assert_eq!(ev["principal"], json!(principal));
    let token = ev["token"].as_str().expect("token");
    // 52 characters in 13 groups of 4 (5.10).
    assert_eq!(token.len(), 64, "{token}");
    assert_eq!(token.split('-').count(), 13, "{token}");
    assert!(ev["request_id"].as_str().is_some());
    assert!(ev["expires_ms"].as_u64().is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enroll_into_files_then_use_the_saved_profile() {
    let _serial = common::serial().await;
    let h = common::start_host("\n[enroll]\nenabled = true\n").await;
    let out_dir = h.dir.path().join("creds");
    let profile = h.dir.path().join("conn").join("connection.json");
    let (ev, done, code) = enroll_via_cli(
        &h,
        enroll_args(
            &h,
            &[
                "--name",
                "wrapcli-test-cli",
                "--key-store",
                "file",
                "--out",
                &out_dir.display().to_string(),
                "--save-connection",
                &profile.display().to_string(),
            ],
        ),
    )
    .await;
    assert_token_event(&ev, "wrap://agent/wrapcli-test-cli");
    assert_eq!(code, 0, "{done}");
    assert_ok_shape(
        &done,
        &[
            "principal",
            "request_id",
            "not_after_ms",
            "fp",
            "key_store",
            "cert_file",
            "key_file",
            "connection_file",
        ],
    );
    assert_eq!(done["key_store"], json!("file"));
    assert!(Path::new(done["key_file"].as_str().expect("key file")).is_file());

    // The saved profile names the host, the trust directory and the files: no --host needed.
    let r = run(vec![
        "--json".into(),
        "--connection".into(),
        profile.display().to_string(),
        "hello".into(),
    ])
    .await;
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    assert_eq!(
        r.json()["principal"]["uri"],
        json!("wrap://agent/wrapcli-test-cli")
    );
    let saved: Value = serde_json::from_str(
        std::fs::read_to_string(&profile)
            .expect("profile")
            .trim_start_matches('\u{feff}'),
    )
    .expect("json");
    assert_eq!(saved["mode"], json!("direct"));
    assert_eq!(saved["hostName"], json!("build-07"));
    assert_eq!(saved["agentUri"], json!("wrap://agent/wrapcli-test-cli"));
    h.stop().await;
}

/// `enroll --save-connection` with `--root/--hosts-ca`: the profile names their directory when
/// they are root.crt and hosts-ca.crt side by side, so profile-only commands work; otherwise,
/// and when the profile to update does not load, it is refused before any key exists.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enroll_save_connection_with_explicit_trust_files() {
    let _serial = common::serial().await;
    let h = common::start_host("\n[enroll]\nenabled = true\n").await;
    let out_dir = h.dir.path().join("creds2");
    let base = |root: &Path, hosts: &Path, profile: &Path| -> Vec<String> {
        vec![
            "--json".into(),
            "--host".into(),
            h.addr.to_string(),
            "--host-uri".into(),
            h.host_uri(),
            "--root".into(),
            root.display().to_string(),
            "--hosts-ca".into(),
            hosts.display().to_string(),
            "--timeout".into(),
            "60".into(),
            "enroll".into(),
            "--poll-seconds".into(),
            "1".into(),
            "--name".into(),
            "wrapcli-test-trustfiles".into(),
            "--key-store".into(),
            "file".into(),
            "--out".into(),
            out_dir.display().to_string(),
            "--save-connection".into(),
            profile.display().to_string(),
        ]
    };
    // Renamed copies: no directory can stand for them.
    let odd = h.dir.path().join("odd");
    std::fs::create_dir_all(&odd).expect("odd");
    std::fs::copy(&h.pki.root.cert_path, odd.join("my-root.pem")).expect("copy");
    std::fs::copy(&h.pki.hosts_ca.cert_path, odd.join("my-hosts.pem")).expect("copy");
    let profile = h.dir.path().join("conn2").join("connection.json");
    let r = run(base(
        &odd.join("my-root.pem"),
        &odd.join("my-hosts.pem"),
        &profile,
    ))
    .await;
    let v = assert_err(&r, 2, "usage", "usage");
    assert!(
        v["error"]["message"]
            .as_str()
            .expect("message")
            .contains("--save-connection"),
        "{v}"
    );
    assert!(!out_dir.exists(), "refused before any key was made");
    assert!(!profile.exists());
    // A malformed profile to update: refused up front as well.
    let bad = h.dir.path().join("bad.json");
    std::fs::write(&bad, "{not json").expect("bad");
    let r = run(base(
        &h.pki.dir.join("root.crt"),
        &h.pki.dir.join("hosts-ca.crt"),
        &bad,
    ))
    .await;
    assert_eq!(r.code, 2, "{} {}", r.stdout, r.stderr);
    assert!(!out_dir.exists(), "refused before any key was made");

    // root.crt and hosts-ca.crt side by side: their directory becomes trustDir.
    let (_, done, code) = enroll_via_cli(
        &h,
        base(
            &h.pki.dir.join("root.crt"),
            &h.pki.dir.join("hosts-ca.crt"),
            &profile,
        ),
    )
    .await;
    assert_eq!(code, 0, "{done}");
    assert_eq!(
        done["connection_file"],
        json!(profile.display().to_string())
    );
    assert!(done.get("connection_error").is_none(), "{done}");
    let saved: Value = serde_json::from_str(
        std::fs::read_to_string(&profile)
            .expect("profile")
            .trim_start_matches('\u{feff}'),
    )
    .expect("json");
    assert_eq!(
        saved["trustDir"],
        json!(std::path::absolute(&h.pki.dir)
            .expect("abs")
            .display()
            .to_string())
    );
    let r = run(vec![
        "--json".into(),
        "--connection".into(),
        profile.display().to_string(),
        "hello".into(),
    ])
    .await;
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    assert_eq!(
        r.json()["principal"]["uri"],
        json!("wrap://agent/wrapcli-test-trustfiles")
    );
    h.stop().await;
}

/// `enroll --key-store cng`: a persisted non-exportable key in the user KSP and the certificate
/// in Cert:\CurrentUser\My, then `--cert-thumbprint` for every later command. Removed again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enroll_into_cng_then_use_the_thumbprint() {
    let _serial = common::serial().await;
    use wrap_client::cng;
    struct Cleanup(String, Option<String>);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            if let Some(t) = &self.1 {
                let _ = cng::remove_certificate(t, false);
            }
            let _ = cng::delete_persisted_key(&self.0);
        }
    }
    let h = common::start_host("\n[enroll]\nenabled = true\n").await;
    let key_name = format!("wrapcli-test-clicng-{}", wrap_proto::ids::random_hex(8));
    let mut cleanup = Cleanup(key_name.clone(), None);
    let (ev, done, code) = enroll_via_cli(
        &h,
        enroll_args(
            &h,
            &[
                "--name",
                "wrapcli-test-clicng",
                "--key-store",
                "cng",
                "--key-name",
                &key_name,
            ],
        ),
    )
    .await;
    assert_token_event(&ev, "wrap://agent/wrapcli-test-clicng");
    cleanup.1 = done["thumbprint"].as_str().map(str::to_owned);
    assert_eq!(code, 0, "{done}");
    assert_ok_shape(
        &done,
        &[
            "principal",
            "request_id",
            "not_after_ms",
            "fp",
            "key_store",
            "thumbprint",
            "key_name",
        ],
    );
    assert_eq!(done["key_store"], json!("cng"));
    assert_eq!(done["key_name"], json!(key_name));
    let thumb = done["thumbprint"].as_str().expect("thumbprint").to_owned();
    assert!(cng::persisted_key_exists(&key_name));

    let base = |extra: &[&str]| {
        let mut a: Vec<String> = vec![
            "--json".into(),
            "--host".into(),
            h.addr.to_string(),
            "--host-uri".into(),
            h.host_uri(),
            "--trust-root".into(),
            h.pki.dir.display().to_string(),
            "--cert-thumbprint".into(),
            thumb.clone(),
        ];
        a.extend(extra.iter().map(|s| (*s).to_owned()));
        a
    };
    let r = run(base(&["hello"])).await;
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    assert_eq!(
        r.json()["principal"]["uri"],
        json!("wrap://agent/wrapcli-test-clicng")
    );
    let r = run(base(&["exec", "--shell", "cmd", "echo cng"])).await;
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    assert_eq!(r.json()["stdout"], json!("cng\r\n"));
    // An unknown thumbprint is a usage error before connecting.
    let r = run(vec![
        "--json".into(),
        "--host".into(),
        h.addr.to_string(),
        "--host-uri".into(),
        h.host_uri(),
        "--trust-root".into(),
        h.pki.dir.display().to_string(),
        "--cert-thumbprint".into(),
        "00".repeat(20),
        "hello".into(),
    ])
    .await;
    assert_ne!(r.code, 0);
    assert_eq!(r.json()["ok"], json!(false));

    drop(cleanup);
    assert!(!cng::persisted_key_exists(&key_name), "key removed");
    let r = run(base(&["hello"])).await;
    assert_ne!(r.code, 0, "the certificate is gone");
    h.stop().await;
}
