//! Enrollment end to end against an in-process `--dev` listen host (PROTOCOL.md 5.10; the
//! enrollment rows of 20.2): a certificate-less connection submits `enroll`, `wrapd pair
//! approve` signs it, `enroll_poll` hands the certificate out once, and the agent's first mutual
//! TLS session opens with it. Negative paths: `hello` without a certificate, a wrong token, a
//! second pickup, and a certificate-less handshake against a host with enrollment disabled.
#![cfg(windows)]

mod support;

use std::path::PathBuf;

use rcgen::{CertificateParams, DistinguishedName, DnType, Ia5String, KeyPair, SanType};
use serde_json::{json, Value};
use support::client::{write_config, write_config_with, Client};
use wrap_proto::envelope::Kind;
use wrapd::app::{self, StopRequest};
use wrapd::cert::Issued;
use wrapd::enroll::cli::{approve, deny, ApproveOptions, RuleSource};
use wrapd::enroll::{display_token, generate_token, HostLayout};
use wrapd::identity::RunMode;

fn code(env: &wrap_proto::envelope::Envelope) -> Option<String> {
    env.err
        .as_ref()
        .and_then(|e| serde_json::to_value(e.code).ok())
        .and_then(|v| v.as_str().map(str::to_owned))
}

fn reason(env: &wrap_proto::envelope::Envelope) -> Option<String> {
    env.err
        .as_ref()
        .and_then(|e| e.details.as_ref())
        .and_then(|d| d.get("reason"))
        .and_then(Value::as_str)
        .map(str::to_owned)
}

/// A P-256 key and the PKCS#10 request an enrolling agent sends (CN and a SAN the issuer must
/// ignore).
fn csr(name: &str) -> (KeyPair, String) {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key");
    let mut p = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, name);
    dn.push(DnType::OrganizationalUnitName, "Agents");
    p.distinguished_name = dn;
    p.subject_alt_names = vec![SanType::URI(
        Ia5String::try_from(format!("wrap://agent/{name}")).expect("san"),
    )];
    let pem = p.serialize_request(&key).expect("csr").pem().expect("pem");
    (key, pem)
}

fn enroll_body(name: &str, csr: &str, token: &str) -> Value {
    json!({ "name": name, "csr": csr, "token": token, "client": "wrapd-tests" })
}

/// One enrollment request on a fresh certificate-less connection; the host answers once and
/// closes.
async fn one_shot(
    addr: std::net::SocketAddr,
    op: &str,
    body: Value,
) -> wrap_proto::envelope::Envelope {
    let mut c = Client::connect_anonymous(addr)
        .await
        .expect("certificate-less handshake with enrollment enabled");
    let id = c.request(op, body, &[]).await;
    let res = c.response(id).await;
    assert_eq!(res.kind, Kind::Res);
    assert_eq!(res.seq, 1, "exactly one response frame");
    assert!(res.sid.is_none(), "no session on an enrollment connection");
    assert!(
        c.try_next().await.is_none(),
        "the host closes after the one response (5.10)"
    );
    res
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enrollment_issues_a_certificate_the_agent_then_connects_with() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data = dir.path().join("wrap");
    std::fs::create_dir_all(&data).expect("data dir");
    let pki = wrapd::cert::generate_test_pki(&dir.path().join("pki")).expect("test pki");
    let config = write_config_with(&data, &pki, "\n[enroll]\nenabled = true\nmax_pending = 2\n");
    let host = app::start(&config, RunMode::Dev)
        .await
        .expect("wrapd starts");
    let addr = host.ctx.local_addr().expect("bound address");
    assert!(host.ctx.enroll.is_some());
    assert!(data.join("enroll").join("pending").is_dir());

    // A certificate-less connection may not say hello (auth_failed, reason enroll_only).
    {
        let mut c = Client::connect_anonymous(addr).await.expect("handshake");
        let res = c.hello(None).await;
        assert_eq!(res.ok, Some(false));
        assert_eq!(code(&res).as_deref(), Some("auth_failed"));
        assert_eq!(reason(&res).as_deref(), Some("enroll_only"));
        assert!(c.try_next().await.is_none(), "closed after the refusal");
    }
    // ... nor send any other verb.
    {
        let mut c = Client::connect_anonymous(addr).await.expect("handshake");
        let id = c
            .request("execute", json!({"program": "cmd.exe"}), &[])
            .await;
        let res = c.response(id).await;
        assert_eq!(code(&res).as_deref(), Some("auth_failed"));
        assert_eq!(reason(&res).as_deref(), Some("enroll_only"));
    }
    // A poll for a token nobody enrolled with is not_found.
    let stray = one_shot(addr, "enroll_poll", json!({ "token": generate_token() })).await;
    assert_eq!(code(&stray).as_deref(), Some("not_found"));
    // A malformed enroll is bad_request.
    let bad = one_shot(
        addr,
        "enroll",
        enroll_body("bad name!", "-----BEGIN NOTHING-----", "T"),
    )
    .await;
    assert_eq!(code(&bad).as_deref(), Some("bad_request"));

    // The real thing: a P-256 key, a CSR, a token shown as groups of four.
    let (key, csr_pem) = csr("ws-01");
    let token = generate_token();
    let shown = display_token(&token);
    let res = one_shot(addr, "enroll", enroll_body("ws-01", &csr_pem, &shown)).await;
    assert_eq!(res.ok, Some(true), "enroll: {:?}", res.err);
    assert_eq!(res.body["status"], json!("pending"));
    assert_eq!(res.body["poll_after_ms"], json!(3000));
    assert_eq!(res.body["host"], json!(host.ctx.host.uri.to_string()));
    let request_id = res.body["request_id"]
        .as_str()
        .expect("request_id")
        .to_owned();
    assert_eq!(request_id.len(), 32);
    let expires = res.body["expires_ms"].as_i64().expect("expires_ms");
    assert!(expires > wrap_proto::time::now_ms());
    // Idempotent: the same token (another spelling) returns the same pending request.
    let again = one_shot(
        addr,
        "enroll",
        enroll_body("ws-01", &csr_pem, &token.to_lowercase()),
    )
    .await;
    assert_eq!(again.body["request_id"], json!(request_id));
    // Still pending.
    let poll = one_shot(addr, "enroll_poll", json!({ "token": token })).await;
    assert_eq!(poll.ok, Some(true), "poll: {:?}", poll.err);
    assert_eq!(poll.body["status"], json!("pending"));
    // The cap: a second key fills max_pending = 2, a third is limit_exceeded.
    let (_, c2) = csr("ws-02");
    let r2 = one_shot(addr, "enroll", enroll_body("ws-02", &c2, &generate_token())).await;
    assert_eq!(r2.ok, Some(true));
    let (_, c3) = csr("ws-03");
    let r3 = one_shot(addr, "enroll", enroll_body("ws-03", &c3, &generate_token())).await;
    assert_eq!(code(&r3).as_deref(), Some("limit_exceeded"));

    // The operator approves with the shown token (the spelling people type).
    // The test policy's `wrap://agent/*` rule already matches the name: refused unless the
    // operator says so, before anything is signed or written.
    let opts = ApproveOptions {
        days: 7,
        rule: RuleSource::Default,
        org: "WRAP".into(),
        ..ApproveOptions::new(data.clone(), pki.dir.clone())
    };
    let before = std::fs::read_to_string(data.join("policy.toml")).expect("policy");
    let refused = approve(&shown, &opts).expect_err("shadowed name refused");
    assert!(refused.to_string().contains("already matches"), "{refused}");
    assert_eq!(
        std::fs::read_to_string(data.join("policy.toml")).expect("policy"),
        before
    );
    let done = approve(
        &shown,
        &ApproveOptions {
            allow_shadowed: true,
            ..opts
        },
    )
    .expect("approve");
    assert_eq!(done.leaf.uri.to_string(), "wrap://agent/ws-01");
    assert_eq!(done.request.request_id, request_id);
    // The test policy's `wrap://agent/*` rule comes first and shadows the new block.
    assert_eq!(done.shadowed_by, vec!["wrap://agent/*".to_owned()]);
    let policy = std::fs::read_to_string(data.join("policy.toml")).expect("policy");
    assert!(policy.contains("# wrapd pair: wrap://agent/ws-01 (begin)"));

    // Pickup: once.
    let picked = one_shot(addr, "enroll_poll", json!({ "token": shown })).await;
    assert_eq!(picked.ok, Some(true), "pickup: {:?}", picked.err);
    assert_eq!(picked.body["status"], json!("issued"));
    assert_eq!(picked.body["principal"], json!("wrap://agent/ws-01"));
    assert_eq!(
        picked.body["not_after_ms"],
        json!(done.leaf.not_after * 1000)
    );
    let cert_pem = picked.body["cert"].as_str().expect("cert").to_owned();
    assert_eq!(cert_pem, done.leaf.cert_pem);
    let second = one_shot(addr, "enroll_poll", json!({ "token": token })).await;
    assert_eq!(code(&second).as_deref(), Some("not_found"));

    // First session with the issued certificate and the agent's own key: ordinary mutual TLS.
    let agent = Issued {
        cert_path: PathBuf::new(),
        key_path: PathBuf::new(),
        cert_pem: cert_pem.clone(),
        chain_pem: cert_pem,
        key_pem: key.serialize_pem(),
        cert_der: done.leaf.cert_der.clone(),
        fp: done.leaf.fp.clone(),
        serial_hex: done.leaf.serial_hex.clone(),
        uri: Some(done.leaf.uri.clone()),
        not_before: done.leaf.not_before,
        not_after: done.leaf.not_after,
    };
    // The policy reload after the approval may still be in flight; hello works either way
    // (the shadowing `wrap://agent/*` rule admits the principal too).
    let mut c = Client::connect(addr, &agent).await;
    let hello = c.hello(None).await;
    assert_eq!(hello.ok, Some(true), "hello: {:?}", hello.err);
    assert_eq!(hello.body["principal"]["uri"], json!("wrap://agent/ws-01"));
    assert_eq!(hello.body["principal"]["fp"], json!(done.leaf.fp));
    let id = c
        .request(
            "execute",
            json!({"program": "C:\\Windows\\System32\\cmd.exe", "args": ["/c", "echo", "paired"]}),
            &[],
        )
        .await;
    let res = c.response(id).await;
    assert_eq!(res.ok, Some(true), "execute: {:?}", res.err);
    let (out, _, exit) = c.collect_job(id).await;
    assert_eq!(out, b"paired\r\n");
    assert_eq!(exit["exit_code"], json!(0));
    let gid = c.request("goodbye", json!({"reason": "done"}), &[]).await;
    assert_eq!(c.response(gid).await.ok, Some(true));

    // Deny the second request: its next poll says so, once.
    let denied = deny(r2.body["request_id"].as_str().unwrap(), &data).expect("deny");
    assert_eq!(denied.name, "ws-02");

    // The audit log carries the enroll records: requested (x2), expired (none yet), issued,
    // picked_up; denied is written when the agent polls (not here, the token is gone).
    host.stop(StopRequest::Stop, None).await.expect("stop");
    let mut phases = Vec::new();
    for entry in std::fs::read_dir(data.join("audit")).expect("audit dir") {
        let path = entry.expect("entry").path();
        if path.extension().is_some_and(|e| e == "jsonl") {
            for line in std::fs::read_to_string(&path).expect("log").lines() {
                let v: Value = serde_json::from_str(line).expect("record");
                if v["type"] == json!("enroll") {
                    phases.push((
                        v["phase"].as_str().unwrap().to_owned(),
                        v["name"].as_str().unwrap().to_owned(),
                        v["principal"].clone(),
                    ));
                }
                if v["type"] == json!("auth_fail") {
                    assert_eq!(v["reasons"], json!(["enroll_only"]), "{v}");
                }
            }
        }
    }
    assert!(
        phases.contains(&("requested".into(), "ws-01".into(), Value::Null)),
        "{phases:?}"
    );
    assert!(phases.contains(&("requested".into(), "ws-02".into(), Value::Null)));
    assert!(phases.contains(&("issued".into(), "ws-01".into(), json!("wrap://agent/ws-01"))));
    assert!(phases.contains(&(
        "picked_up".into(),
        "ws-01".into(),
        json!("wrap://agent/ws-01")
    )));
    assert!(!phases.iter().any(|(p, _, _)| p == "denied"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enrollment_disabled_refuses_a_certificate_less_handshake() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data = dir.path().join("wrap");
    std::fs::create_dir_all(&data).expect("data dir");
    let pki = wrapd::cert::generate_test_pki(&dir.path().join("pki")).expect("test pki");
    let config = write_config(&data, &pki);
    let host = app::start(&config, RunMode::Dev)
        .await
        .expect("wrapd starts");
    let addr = host.ctx.local_addr().expect("bound address");
    assert!(host.ctx.enroll.is_none());
    assert!(!data.join("enroll").exists());
    // Under TLS 1.3 the client's handshake completes before the host's verdict arrives, so the
    // refusal (the certificate is required, 5.5) shows either as a handshake error or as a
    // connection that carries no frame: nothing is ever answered.
    match Client::connect_anonymous(addr).await {
        Err(_) => {}
        Ok(mut c) => {
            let env = wrap_proto::envelope::Envelope::req(
                "hello",
                wrap_proto::ids::RequestId::new_now(),
                None,
                json!({"version": 1, "client": "wrapd-tests", "label": "", "resume_sid": null, "resume_streams": [], "features": []}),
            );
            // The write may itself fail once the alert has arrived; either way no frame comes.
            let _ = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                let bytes = wrap_proto::frame::encode_frame(
                    &wrap_proto::envelope::Envelope { seq: 1, ..env },
                    &[],
                    &wrap_proto::frame::Caps::default(),
                )
                .expect("encode");
                let _ = c.send_bytes_raw(&bytes).await;
                c.try_next().await
            })
            .await
            .map(|frame| {
                assert!(
                    frame.is_none(),
                    "no frame on a refused connection: {frame:?}"
                )
            });
        }
    }
    // An agent with a certificate is unaffected.
    let mut c = Client::connect(addr, &pki.agent).await;
    assert_eq!(c.hello(None).await.ok, Some(true));
    host.stop(StopRequest::Stop, None).await.expect("stop");
}

#[test]
fn enroll_enabled_outside_listen_mode_is_a_startup_error() {
    let err = wrapd::config::Config::parse(
        "[host]\nmode = \"relay\"\n[relay]\naddr = \"r:9728\"\nuri = \"wrap://relay/x\"\n[enroll]\nenabled = true\n",
    )
    .unwrap_err();
    assert!(err.to_string().contains("enroll.enabled"), "{err}");
}

/// `wrapd pair approve --preset full` (5.10, 20.2 test 63): the rule it writes loads on the
/// host, `hello` reports it intersected with the `--dev` (virtual) profile, programs run by
/// bare name and through the System32 glob, another certificate for the same name is refused
/// because the rule pins the one the approval issued, and a `--repin` renewal admits the old
/// and the new certificate side by side.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_preset_rule_loads_and_is_pinned_to_the_issued_certificate() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data = dir.path().join("wrap");
    std::fs::create_dir_all(&data).expect("data dir");
    let pki = wrapd::cert::generate_test_pki(&dir.path().join("pki")).expect("test pki");
    let config = write_config_with(&data, &pki, "\n[enroll]\nenabled = true\n");
    // No catch-all rule: the pairing block alone decides what the new agent may do.
    std::fs::write(
        data.join("policy.toml"),
        "[[rule]]\nprincipal = \"wrap://agent/ci-07\"\nallowed_verbs = [\"hello\", \"goodbye\"]\n",
    )
    .expect("policy");
    let host = app::start(&config, RunMode::Dev)
        .await
        .expect("wrapd starts");
    let addr = host.ctx.local_addr().expect("bound address");

    let layout = HostLayout::current().expect("host layout");
    let first = pair(
        addr,
        &data,
        &pki,
        "ops-01",
        RuleSource::Full {
            run_as_users: Vec::new(),
            layout,
        },
    )
    .await;
    let policy = std::fs::read_to_string(data.join("policy.toml")).expect("policy");
    assert!(policy.contains(&first.fp), "pinned: {policy}");

    let (mut c, hello) = hello_when_admitted(addr, &first).await;
    let pol = &hello.body["policy"];
    let verbs: Vec<&str> = pol["allowed_verbs"]
        .as_array()
        .expect("verbs")
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    for v in wrapd::policy::VERBS {
        assert!(verbs.contains(v), "{v} in {verbs:?}");
    }
    for flag in [
        "process_scope_all",
        "kill_outside_session",
        "cmdline_in_list",
    ] {
        assert_eq!(pol[flag], json!(true), "{flag}: {pol}");
    }
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    let reads: Vec<String> = pol["read_roots"]
        .as_array()
        .expect("read_roots")
        .iter()
        .map(|v| v.as_str().unwrap().to_ascii_uppercase())
        .collect();
    assert!(
        reads
            .iter()
            .any(|r| r.trim_end_matches('\\') == drive.to_ascii_uppercase()),
        "{drive} in {reads:?}"
    );
    // `--dev` has virtual-profile semantics (16.2): runner, service and elevation are removed
    // by the profile, whatever the rule allows.
    assert_eq!(pol["run_as_allowed"], json!(["restricted"]), "{pol}");
    assert_eq!(pol["elevation_allowed"], json!(false), "{pol}");

    // A bare name resolves through the literal entry, another program through the glob.
    let windir = wrapd::enroll::windows_dir().expect("Windows directory");
    for (program, args) in [
        ("cmd.exe".to_owned(), json!(["/c", "echo", "full"])),
        (format!("{windir}\\System32\\whoami.exe"), json!([])),
    ] {
        let id = c
            .request("execute", json!({"program": program, "args": args}), &[])
            .await;
        let res = c.response(id).await;
        assert_eq!(res.ok, Some(true), "execute {program}: {:?}", res.err);
        let (_, _, exit) = c.collect_job(id).await;
        assert_eq!(exit["exit_code"], json!(0), "{program}");
    }
    let gid = c.request("goodbye", json!({"reason": "done"}), &[]).await;
    assert_eq!(c.response(gid).await.ok, Some(true));

    // Another certificate for the same name, from the same Agents-CA: the pin refuses it.
    let other = pki.issue_agent("ops-01", 24).expect("second certificate");
    assert_ne!(other.fp, first.fp);
    assert_refused(addr, &other).await;

    // Renewal with --repin: the new certificate is admitted and the old one still is (5.4).
    let second = pair(addr, &data, &pki, "ops-01", RuleSource::Repin).await;
    let (mut c2, _) = hello_when_admitted(addr, &second).await;
    let gid = c2.request("goodbye", json!({"reason": "done"}), &[]).await;
    assert_eq!(c2.response(gid).await.ok, Some(true));
    let mut c1 = Client::connect(addr, &first).await;
    let hello = c1.hello(None).await;
    assert_eq!(hello.ok, Some(true), "old certificate: {:?}", hello.err);
    let gid = c1.request("goodbye", json!({"reason": "done"}), &[]).await;
    assert_eq!(c1.response(gid).await.ok, Some(true));
    assert_refused(addr, &other).await;

    host.stop(StopRequest::Stop, None).await.expect("stop");
}

/// Enrolls `name` with a fresh key, approves it with `rule`, picks the certificate up.
async fn pair(
    addr: std::net::SocketAddr,
    data: &std::path::Path,
    pki: &wrapd::cert::TestPki,
    name: &str,
    rule: RuleSource,
) -> Issued {
    let (key, csr_pem) = csr(name);
    let token = generate_token();
    let res = one_shot(addr, "enroll", enroll_body(name, &csr_pem, &token)).await;
    assert_eq!(res.ok, Some(true), "enroll: {:?}", res.err);
    let opts = ApproveOptions {
        days: 7,
        rule,
        org: "WRAP".into(),
        ..ApproveOptions::new(data.to_path_buf(), pki.dir.clone())
    };
    let done = approve(&token, &opts).expect("approve");
    let picked = one_shot(addr, "enroll_poll", json!({ "token": token })).await;
    assert_eq!(picked.body["status"], json!("issued"));
    let cert_pem = picked.body["cert"].as_str().expect("cert").to_owned();
    Issued {
        cert_path: PathBuf::new(),
        key_path: PathBuf::new(),
        cert_pem: cert_pem.clone(),
        chain_pem: cert_pem,
        key_pem: key.serialize_pem(),
        cert_der: done.leaf.cert_der.clone(),
        fp: done.leaf.fp.clone(),
        serial_hex: done.leaf.serial_hex.clone(),
        uri: Some(done.leaf.uri.clone()),
        not_before: done.leaf.not_before,
        not_after: done.leaf.not_after,
    }
}

/// `hello` with `agent` until the host has reloaded the policy that admits it (13.8).
async fn hello_when_admitted(
    addr: std::net::SocketAddr,
    agent: &Issued,
) -> (Client, wrap_proto::envelope::Envelope) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    loop {
        let mut c = Client::connect(addr, agent).await;
        let hello = c.hello(None).await;
        if hello.ok == Some(true) {
            return (c, hello);
        }
        assert!(
            std::time::Instant::now() < deadline,
            "never admitted: {:?}",
            hello.err
        );
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
}

async fn assert_refused(addr: std::net::SocketAddr, agent: &Issued) {
    let mut c = Client::connect(addr, agent).await;
    let hello = c.hello(None).await;
    assert_eq!(hello.ok, Some(false));
    assert_eq!(
        code(&hello).as_deref(),
        Some("auth_failed"),
        "{:?}",
        hello.err
    );
}
