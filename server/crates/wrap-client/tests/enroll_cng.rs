//! Enrollment (5.10) through the library against an in-process host with `[enroll] enabled`,
//! approved with `wrapd pair approve` (the library function), into the file store and into CNG
//! (ECDSA and RSA keys: the `NCryptSignHash` signing key, ECDSA r||s -> DER and RSA-PSS, is then
//! used for the TLS client authentication of the first session). Every CNG key and certificate
//! the test creates is named `wrapcli-test-*` and removed again.
#![cfg(windows)]

mod common;

use std::sync::mpsc;
use std::time::Duration;

use serde_json::json;
use wrap_client::body::{Command, ExecSpec, Stdin};
use wrap_client::client::{BufferSink, Client};
use wrap_client::cng;
use wrap_client::creds::Credential;
use wrap_client::enroll::{self, EnrollOptions, Enrolled, KeyAlgorithm, KeyStore};
use wrapd::enroll::cli::{approve, ApproveOptions, RuleSource};

/// Removes the test's certificate and key whatever happens.
struct Cleanup {
    thumbprint: Option<String>,
    key_name: String,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        if let Some(t) = &self.thumbprint {
            let _ = cng::remove_certificate(t, false);
        }
        let _ = cng::delete_persisted_key(&self.key_name);
    }
}

fn options(
    h: &common::Host,
    name: &str,
    store: KeyStore,
    alg: KeyAlgorithm,
    key_name: Option<String>,
) -> EnrollOptions {
    EnrollOptions {
        host_addr: h.addr.to_string(),
        host_uri: h.host_uri(),
        trust: h.trust(),
        host_pins: Vec::new(),
        name: name.to_owned(),
        timeout: Duration::from_secs(60),
        poll: Duration::from_millis(1000),
        key_alg: alg,
        key_store: store,
        client_id: wrap_client::client_id(),
        key_name,
    }
}

/// Runs the enrollment and approves its token from another task, as an operator would.
async fn enroll_and_approve(
    h: &common::Host,
    opts: &EnrollOptions,
) -> wrap_client::error::Result<Enrolled> {
    let (tx, rx) = mpsc::channel::<String>();
    let data = h.data.clone();
    let ca = h.pki.dir.clone();
    let approver = tokio::task::spawn_blocking(move || {
        let token = rx
            .recv_timeout(Duration::from_secs(60))
            .expect("token shown");
        let opts = ApproveOptions {
            days: 7,
            rule: RuleSource::Default,
            org: "WRAP".into(),
            allow_shadowed: true,
            ..ApproveOptions::new(data, ca)
        };
        approve(&token, &opts).expect("approve");
    });
    let mut on_token = |t: &enroll::TokenInfo| {
        assert_eq!(t.display.len(), 64);
        let _ = tx.send(t.display.clone());
    };
    let r = enroll::enroll(opts, &mut on_token).await;
    approver.await.expect("approver");
    r
}

async fn first_session(h: &common::Host, cred: Credential, principal: &str) {
    let mut c = Client::new(h.options(cred));
    c.connect().await.expect("first session");
    let hello = c.hello().cloned().expect("hello");
    assert_eq!(hello.body["principal"]["uri"], json!(principal));
    let spec = ExecSpec {
        command: Command::Program {
            program: "C:\\Windows\\System32\\cmd.exe".into(),
            args: vec!["/c".into(), "echo".into(), "enrolled".into()],
            raw_cmdline: None,
        },
        cwd: None,
        env: Default::default(),
        timeout_sec: 0,
        run_as: None,
        elevated: false,
        stdin: Stdin::None,
        codepage: None,
        max_output_bytes: None,
        label: None,
    };
    let mut out = BufferSink::default();
    let r = c.execute(&spec, false, &mut out).await.expect("execute");
    assert_eq!(r.exit_code(), Some(0));
    assert_eq!(out.stdout, b"enrolled\r\n");
    c.goodbye("done").await.expect("goodbye");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enroll_into_files_then_connect() {
    let h = common::start_host("\n[enroll]\nenabled = true\n").await;
    let out = h.dir.path().join("agent");
    let opts = options(
        &h,
        "wrapcli-test-file",
        KeyStore::File(out.clone()),
        KeyAlgorithm::Ecdsa,
        None,
    );
    let done = enroll_and_approve(&h, &opts).await.expect("enrolled");
    assert_eq!(done.principal, "wrap://agent/wrapcli-test-file");
    let cert = done.cert_file.clone().expect("cert file");
    let key = done.key_file.clone().expect("key file");
    assert!(done.not_after_ms.is_some());
    // The files are never overwritten by a second enrollment.
    let e = enroll::enroll(&opts, &mut |_| {})
        .await
        .expect_err("refuses to overwrite");
    assert!(e.message.contains("already exists"), "{e}");
    first_session(
        &h,
        Credential::from_files(&cert, &key).expect("credential"),
        &done.principal,
    )
    .await;
    h.stop().await;
}

async fn cng_case(alg: KeyAlgorithm, tag: &str) {
    let h = common::start_host("\n[enroll]\nenabled = true\n").await;
    let key_name = format!("wrapcli-test-{tag}-{}", wrap_proto::ids::random_hex(8));
    let mut cleanup = Cleanup {
        thumbprint: None,
        key_name: key_name.clone(),
    };
    let name = format!("wrapcli-test-{tag}");
    let opts = options(&h, &name, KeyStore::Cng, alg, Some(key_name.clone()));
    let done = enroll_and_approve(&h, &opts).await.expect("enrolled");
    cleanup.thumbprint = done.thumbprint.clone();
    let thumb = done.thumbprint.clone().expect("thumbprint");
    assert_eq!(done.key_name.as_deref(), Some(key_name.as_str()));
    assert!(cng::persisted_key_exists(&key_name));
    // The certificate in Cert:\CurrentUser\My, its key used through NCryptSignHash.
    let cred = Credential::from_store(&thumb, false).expect("store credential");
    assert_eq!(cred.principal.as_deref(), Some(done.principal.as_str()));
    assert_eq!(cred.fp, done.fp);
    first_session(&h, cred, &done.principal).await;
    drop(cleanup);
    assert!(!cng::persisted_key_exists(&key_name), "key removed");
    assert!(
        Credential::from_store(&thumb, false).is_err(),
        "certificate removed"
    );
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enroll_into_cng_ecdsa_then_connect_with_the_thumbprint() {
    cng_case(KeyAlgorithm::Ecdsa, "ec").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enroll_into_cng_rsa_then_connect_with_the_thumbprint() {
    cng_case(KeyAlgorithm::Rsa, "rsa").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enroll_against_a_host_without_enrollment() {
    let h = common::start_host("").await;
    let key_name = format!("wrapcli-test-noenroll-{}", wrap_proto::ids::random_hex(8));
    let _cleanup = Cleanup {
        thumbprint: None,
        key_name: key_name.clone(),
    };
    let opts = options(
        &h,
        "wrapcli-test-noenroll",
        KeyStore::Cng,
        KeyAlgorithm::Ecdsa,
        Some(key_name.clone()),
    );
    let e = enroll::enroll(&opts, &mut |_| panic!("no token without enrollment"))
        .await
        .expect_err("refused");
    assert_eq!(e.code, "auth_failed");
    assert_eq!(e.exit_code(), 4);
    assert!(e.message.contains("[enroll] enabled = true"), "{e}");
    assert!(
        !cng::persisted_key_exists(&key_name),
        "the key is deleted on failure"
    );
    h.stop().await;
}
