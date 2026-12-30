//! Relay mode (4.3, 14.4, 14.10: outer TLS to an in-process wrap-relay, `relay_connect` on a
//! control connection, `relay_data` on a new one, inner TLS over the outer stream) and wait mode
//! (4.2: the host dials the agent, which runs the TLS client handshake on the accepted socket),
//! through the library and through the `wrap-client` binary.
#![cfg(windows)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use wrap_client::client::{Client, ClientOptions};
use wrap_client::creds::Credential;
use wrap_client::transport::{Endpoint, Mode};
use wrap_client::trust::TrustMaterial;
use wrapd::cert::TestPki;

fn options(pki: &TestPki, mode: Mode, relay: bool) -> ClientOptions {
    ClientOptions {
        endpoint: Endpoint {
            mode,
            host_uri: pki.host.uri.as_ref().expect("uri").to_string(),
            host_pins: Vec::new(),
            trust: Arc::new(TrustMaterial::from_dir(&pki.dir, relay).expect("trust")).into(),
            credential: Some(
                Credential::from_files(&pki.agent.cert_path, &pki.agent.key_path).expect("cred"),
            ),
        },
        client_id: wrap_client::client_id(),
        label: "topologies".into(),
        max_retries: 3,
    }
}

fn pem_args(pki: &TestPki) -> Vec<String> {
    vec![
        "--host-uri".into(),
        pki.host.uri.as_ref().expect("uri").to_string(),
        "--trust-root".into(),
        pki.dir.display().to_string(),
        "--cert".into(),
        pki.agent.cert_path.display().to_string(),
        "--key".into(),
        pki.agent.key_path.display().to_string(),
    ]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_mode_hello_heartbeat_goodbye() {
    let _serial = common::serial().await;
    let r = common::start_relay_host().await;
    let relay_addr = r.relay.local_addr();
    let pki = &r.pki;
    let mode = Mode::Relay {
        addr: relay_addr.to_string(),
        relay_uri: r.relay_uri(),
        pins: vec![pki.relay.fp.clone()],
    };
    let mut c = Client::new(options(pki, mode, true));
    c.connect().await.expect("hello through the relay");
    assert_eq!(
        c.hello().expect("hello").body["host"]["uri"],
        json!(pki.host.uri.as_ref().expect("uri").to_string())
    );
    c.heartbeat().await.expect("heartbeat");
    c.goodbye("done").await.expect("goodbye");

    // A wrong relay URI is refused by the outer 5.6 verifier.
    let mode = Mode::Relay {
        addr: relay_addr.to_string(),
        relay_uri: "wrap://relay/other".into(),
        pins: Vec::new(),
    };
    let e = Client::new(options(pki, mode, true))
        .connect()
        .await
        .expect_err("wrong relay");
    assert_eq!(e.code, "trust");
    r.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_mode_through_the_binary() {
    let _serial = common::serial().await;
    let r = common::start_relay_host().await;
    let relay_addr = r.relay.local_addr().to_string();
    let relay_uri = r.relay_uri();
    let with = |extra: &[&str]| {
        let mut a: Vec<String> = vec![
            "--json".into(),
            "--mode".into(),
            "relay".into(),
            "--relay".into(),
            relay_addr.clone(),
            "--relay-uri".into(),
            relay_uri.clone(),
            "--relay-pin".into(),
            r.pki.relay.fp.clone(),
        ];
        a.extend(pem_args(&r.pki));
        a.extend(extra.iter().map(|s| (*s).to_owned()));
        a
    };
    let out = common::run_cli(with(&["hello"])).await;
    assert_eq!(out.code, 0, "{}", out.stderr);
    let v = out.json();
    assert_eq!(v["ok"], json!(true));
    assert_eq!(v["principal"]["uri"], json!("wrap://agent/ci-07"));
    assert_eq!(
        v["host"]["uri"],
        json!(r.pki.host.uri.as_ref().expect("uri").to_string())
    );

    let out = common::run_cli(with(&["exec", "--shell", "cmd", "echo via-relay"])).await;
    assert_eq!(out.code, 0, "{}", out.stderr);
    let v = out.json();
    assert_eq!(v["exit_code"], json!(0));
    assert_eq!(v["stdout"], json!("via-relay\r\n"));

    // relays-ca.crt is required in relay mode: a trust directory without it is refused before
    // any socket is opened (exit 3, code trust).
    let partial = r.dir.path().join("trust-norelay");
    std::fs::create_dir_all(&partial).expect("dir");
    for f in ["root.crt", "hosts-ca.crt"] {
        std::fs::copy(r.pki.dir.join(f), partial.join(f)).expect("copy");
    }
    let mut a = with(&["ping"]);
    let i = a.iter().position(|x| x == "--trust-root").expect("pos");
    a[i + 1] = partial.display().to_string();
    let out = common::run_cli(a).await;
    assert_eq!(out.code, 3, "{}", out.stdout);
    assert_eq!(out.json()["error"]["code"], json!("trust"));

    // A relay pin that does not match the relay leaf: exit 3.
    let mut a = with(&["ping"]);
    let i = a.iter().position(|x| x == "--relay-pin").expect("pos");
    a[i + 1] = "00".repeat(32);
    let out = common::run_cli(a).await;
    assert_eq!(out.code, 3, "{}", out.stdout);
    r.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wait_mode_accepts_the_host_dial() {
    let _serial = common::serial().await;
    let d = common::start_direct_dial_host().await;
    let mode = Mode::Wait {
        port: d.port,
        accept_timeout: Duration::from_secs(60),
    };
    let mut c = Client::new(options(&d.pki, mode, false));
    c.connect().await.expect("hello on the dialled socket");
    c.heartbeat().await.expect("heartbeat");
    c.goodbye("done").await.expect("goodbye");

    // The binary in wait mode: it binds the port and serves one command on the host's next dial.
    let mut a: Vec<String> = vec![
        "--json".into(),
        "--mode".into(),
        "wait".into(),
        "--listen-port".into(),
        d.port.to_string(),
        "--timeout".into(),
        "90".into(),
    ];
    a.extend(pem_args(&d.pki));
    a.extend(["exec", "--shell", "cmd", "echo dialled"].map(String::from));
    let out = common::run_cli(a).await;
    assert_eq!(out.code, 0, "{}", out.stderr);
    let v = out.json();
    assert_eq!(v["exit_code"], json!(0));
    assert_eq!(v["stdout"], json!("dialled\r\n"));
    d.stop().await;
}
