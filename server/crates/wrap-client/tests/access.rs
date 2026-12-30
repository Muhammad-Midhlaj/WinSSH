//! Access keys end to end (PROTOCOL.md 4.5, 5.12): `wrapd key new` / `wrapd key add` against a
//! running `--dev` host, used by the `wrap-client` binary and the library.
#![cfg(windows)]

use std::path::{Path, PathBuf};
use std::process::Command as Process;
use std::time::Duration;

use serde_json::Value;
use wrap_client::client::{Client, ClientOptions};
use wrap_client::creds::{read_access, Credential};
use wrap_client::transport::{Endpoint, Mode};
use wrap_client::trust::HostTrust;
use wrapd::access::cli::{add_key, create_key, remove_key, set_network, KeyOptions, Role};
use wrapd::access::AccessDoc;
use wrapd::app::{self, App, StopRequest};
use wrapd::identity::RunMode;

mod common;

#[allow(dead_code)]
mod ssh_keys {
    include!("../../wrap-proto/tests/data/ssh_keys.rs");
}
use ssh_keys::{ED25519_KEY, ED25519_PUB, P256_KEY, P256_PUB, P384_KEY, P384_PUB};

struct Host {
    dir: tempfile::TempDir,
    data: PathBuf,
    app: App,
}

fn free_port(ip: &str) -> u16 {
    std::net::TcpListener::bind((ip, 0))
        .and_then(|l| l.local_addr())
        .expect("free port")
        .port()
}

/// A key-only host: no CA anywhere, nobody admitted but this machine.
async fn start(bind_ip: &str) -> Host {
    let dir = tempfile::tempdir().expect("tempdir");
    let data = dir.path().join("wrap");
    std::fs::create_dir_all(data.join("pki")).expect("dirs");
    wrapd::setup::write_host_key(&data.join("pki"), "key-host").expect("host key");
    std::fs::write(
        data.join("wrapd.toml"),
        format!(
            "[host]\nmode = \"listen\"\ndata_dir = '{}'\n\n[listen]\nbind = \"{bind_ip}:{}\"\n\n[access]\nenabled = true\n",
            data.display(),
            free_port("127.0.0.1")
        ),
    )
    .expect("wrapd.toml");
    std::fs::write(
        data.join("access.toml"),
        AccessDoc::default().to_text().expect("text"),
    )
    .expect("access.toml");
    let app = app::start(&data.join("wrapd.toml"), RunMode::Dev)
        .await
        .expect("a host without any CA starts");
    Host { dir, data, app }
}

impl Host {
    fn options(&self, file: &str) -> KeyOptions {
        KeyOptions {
            role: Role::Standard,
            existing_rule: false,
            run_as_users: Vec::new(),
            days: None,
            out: Some(self.dir.path().join(file)),
            addresses: vec![self.app.ctx.local_addr().expect("addr").to_string()],
            data_dir: self.data.clone(),
            json: false,
        }
    }

    /// Waits until the service has picked up `access.toml` and `policy.toml`.
    async fn settle(&self, keys: usize) {
        let access = self.app.ctx.access.as_ref().expect("access");
        for _ in 0..100 {
            let rules = self.app.ctx.policy.current().map_or(0, |p| p.rules.len());
            if access.current().key_count() == keys && rules == keys {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("the service did not pick up the change");
    }

    async fn stop(self) {
        self.app
            .stop(StopRequest::Stop, None)
            .await
            .expect("clean stop");
        wrapd::audit::verify(&self.data.join("audit")).expect("audit chain verifies");
    }

    fn audit(&self, kind: &str) -> Vec<Value> {
        let mut out = Vec::new();
        for e in std::fs::read_dir(self.data.join("audit")).expect("audit") {
            let p = e.expect("entry").path();
            if p.extension().is_some_and(|x| x == "jsonl") {
                for l in std::fs::read_to_string(&p).expect("log").lines() {
                    let v: Value = serde_json::from_str(l).expect("record");
                    if v["type"] == kind {
                        out.push(v);
                    }
                }
            }
        }
        out
    }
}

/// Runs the binary with `--json`; returns the exit code and the object it printed.
async fn cli(args: Vec<String>) -> (i32, Value) {
    tokio::task::spawn_blocking(move || {
        let o = Process::new(env!("CARGO_BIN_EXE_wrap-client"))
            .arg("--json")
            .args(["--max-retries", "0"])
            .args(&args)
            .env_remove("WRAP_ACCESS")
            .env_remove("WRAP_IDENTITY")
            .env_remove("WRAP_CONNECTION")
            .output()
            .expect("wrap-client runs");
        let text = String::from_utf8_lossy(&o.stdout).into_owned();
        let v = serde_json::from_str(text.trim())
            .unwrap_or_else(|e| panic!("{e}: {text} {}", String::from_utf8_lossy(&o.stderr)));
        (o.status.code().unwrap_or(-1), v)
    })
    .await
    .expect("join")
}

fn args(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| (*s).to_owned()).collect()
}

fn show(p: &Path) -> String {
    p.display().to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_downloaded_key_connects_until_it_is_removed() {
    let _serial = common::serial().await;
    let h = start("127.0.0.1").await;
    let made = create_key("agent-1", &h.options("agent-1.wrapkey")).expect("key new");
    h.settle(1).await;
    // The host keeps nothing it could connect with.
    for f in ["access.toml", "policy.toml", "wrapd.toml"] {
        let text = std::fs::read_to_string(h.data.join(f)).expect(f);
        assert!(!text.contains("PRIVATE KEY"), "{f}");
    }
    let file = show(&made.file);

    // One file is all the agent needs.
    let (code, v) = cli(args(&[
        "--access",
        &file,
        "exec",
        "--shell",
        "cmd",
        "echo",
        "over-a-key",
    ]))
    .await;
    assert_eq!(code, 0, "{v}");
    assert!(
        v["stdout"].as_str().expect("stdout").contains("over-a-key"),
        "{v}"
    );
    let (code, v) = cli(args(&["--access", &file, "hello"])).await;
    assert_eq!(code, 0, "{v}");
    let text = v.to_string();
    assert!(
        text.contains("wrap://agent/agent-1") && text.contains(&made.fp),
        "{v}"
    );

    // The rule is the narrow one: no file access outside the scratch directory.
    let (code, _) = cli(args(&[
        "--access",
        &file,
        "get",
        r"C:\Windows\win.ini",
        "-",
    ]))
    .await;
    assert_eq!(code, 4, "standard keys read no files");

    // An open session ends when the key is removed, and the key opens nothing afterwards.
    let access = read_access(&made.file).expect("access file");
    let mut live = Client::new(ClientOptions {
        endpoint: Endpoint {
            mode: Mode::AnyOf {
                addrs: access.host.addresses.clone(),
            },
            host_uri: access.host.uri.clone(),
            host_pins: Vec::new(),
            trust: HostTrust::Key {
                fp: access.host.key.clone(),
                check_uri: true,
            },
            credential: Some(Credential::from_access(&access).expect("credential")),
        },
        client_id: wrap_client::client_id(),
        label: "live".into(),
        max_retries: 0,
    });
    live.connect().await.expect("hello");
    assert_eq!(
        h.app
            .ctx
            .sessions
            .all()
            .iter()
            .filter(|s| s.is_live())
            .count(),
        1
    );
    remove_key("agent-1", &h.data).expect("key remove");
    h.settle(0).await;
    for i in 0.. {
        if !h.app.ctx.sessions.all().iter().any(|s| s.is_live()) {
            break;
        }
        assert!(i < 100, "the session outlived its key");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (code, v) = cli(args(&["--access", &file, "hello"])).await;
    assert_ne!(code, 0, "a removed key must not connect: {v}");
    let policy = std::fs::read_to_string(h.data.join("policy.toml")).expect("policy");
    assert!(
        !policy.contains("agent-1"),
        "its rule is gone too: {policy}"
    );

    let loads = h.audit("access_load");
    assert_eq!(
        loads.iter().map(|r| r["keys"].as_u64()).collect::<Vec<_>>(),
        vec![Some(0), Some(1), Some(0)]
    );
    assert!(h
        .audit("auth_ok")
        .iter()
        .all(|r| r["principal"]["fp"] == made.fp.as_str()));
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_uploaded_public_key_connects_with_the_agents_own_private_key() {
    let _serial = common::serial().await;
    let h = start("127.0.0.1").await;
    let write = |name: &str, text: &str| {
        let p = h.dir.path().join(name);
        std::fs::write(&p, format!("{text}\n")).expect("write");
        show(&p)
    };
    let mut keys = 0;
    let mut files = Vec::new();
    // As pasted text, and as files: SSH Ed25519, SSH ECDSA P-256 and P-384.
    for (name, public, private) in [
        ("ed", ED25519_PUB.to_owned(), ED25519_KEY),
        ("p256", write("p256.pub", P256_PUB), P256_KEY),
        ("p384", write("p384.pub", P384_PUB), P384_KEY),
    ] {
        let a = add_key(name, &public, &h.options(&format!("{name}.wraphost"))).expect("key add");
        keys += 1;
        let text = std::fs::read_to_string(&a.file).expect("access file");
        assert!(!text.contains("PRIVATE KEY") && !text.contains("private_key"));
        files.push((
            name,
            show(&a.file),
            write(&format!("{name}.key"), private),
            a,
        ));
    }
    // And one from `wrap-client keygen`.
    let own = h.dir.path().join("own");
    let (code, v) = cli(args(&["keygen", &show(&own)])).await;
    assert_eq!(code, 0, "{v}");
    let a = add_key(
        "own",
        &format!("{}.pub", show(&own)),
        &h.options("own.wraphost"),
    )
    .expect("add");
    assert_eq!(v["fp"], a.fp.as_str());
    files.push(("own", show(&a.file), show(&own), a));
    keys += 1;
    h.settle(keys).await;

    for (name, file, private, added) in &files {
        let (code, v) = cli(args(&["--access", file, "--identity", private, "hello"])).await;
        assert_eq!(code, 0, "{name}: {v}");
        assert!(
            v.to_string().contains(&format!("wrap://agent/{name}")),
            "{v}"
        );
        assert!(v.to_string().contains(&added.fp), "{v}");
        // The file alone is not enough.
        let (code, v) = cli(args(&["--access", file, "hello"])).await;
        assert_eq!(code, 2, "{v}");
    }

    // Without the file: the address and the host key are enough; an unknown host key is shown
    // for confirmation and never accepted by itself.
    let (_, file, private, _) = &files[0];
    let access = read_access(Path::new(file)).expect("file");
    let addr = &access.host.addresses[0];
    let (code, _) = cli(args(&[
        "--host",
        addr,
        "--host-key",
        &access.host.key,
        "--identity",
        private,
        "ping",
    ]))
    .await;
    assert_eq!(code, 0);
    let (code, v) = cli(args(&["--host", addr, "--identity", private, "hello"])).await;
    assert_eq!(code, 3, "{v}");
    assert!(v.to_string().contains(&access.host.key), "{v}");
    let (code, v) = cli(args(&[
        "--host",
        addr,
        "--host-key",
        &"0".repeat(64),
        "--identity",
        private,
        "hello",
    ]))
    .await;
    assert_eq!(code, 3, "{v}");
    assert!(v.to_string().contains("another machine"), "{v}");

    // The same key or name twice, and a private key by mistake.
    let twice = add_key("other", ED25519_PUB, &h.options("x.wraphost")).expect_err("same key");
    assert!(twice.to_string().contains("already accepted"), "{twice}");
    let twice = create_key("ED", &h.options("y.wrapkey")).expect_err("same name");
    assert!(twice.to_string().contains("already exists"), "{twice}");
    let private = add_key("oops", ED25519_KEY, &h.options("z.wraphost")).expect_err("private");
    assert!(private.to_string().contains("PRIVATE key"), "{private}");
    for f in ["x.wraphost", "y.wrapkey", "z.wraphost"] {
        assert!(!h.dir.path().join(f).exists(), "{f} left behind");
    }
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_nobody_accepted_gets_nothing_whatever_it_calls_itself() {
    let _serial = common::serial().await;
    let h = start("127.0.0.1").await;
    let made = create_key("agent-1", &h.options("agent-1.wrapkey")).expect("key new");
    h.settle(1).await;
    let access = read_access(&made.file).expect("access file");
    // A self-signed certificate naming the accepted agent, on another key.
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key");
    let cert =
        wrapd::cert::key_envelope(wrapd::cert::CaClass::Agents, "agent-1", &key).expect("envelope");
    let forged = wrap_proto::keys::AccessFile {
        certificate: Some(cert.pem()),
        private_key: Some(key.serialize_pem()),
        ..access.clone()
    };
    let path = h.dir.path().join("forged.wrapkey");
    std::fs::write(&path, forged.to_json()).expect("write");
    let (code, v) = cli(args(&["--access", &show(&path), "hello"])).await;
    assert_ne!(code, 0, "{v}");
    // The accepted certificate with a key that does not belong to it.
    let mixed = wrap_proto::keys::AccessFile {
        private_key: Some(key.serialize_pem()),
        ..access
    };
    std::fs::write(&path, mixed.to_json()).expect("write");
    let (code, v) = cli(args(&["--access", &show(&path), "hello"])).await;
    assert_ne!(code, 0, "{v}");
    // An expired key.
    let mut doc = AccessDoc::load(&h.data.join("access.toml")).expect("doc");
    doc.keys[0].expires_ms = Some(1);
    std::fs::write(h.data.join("access.toml"), doc.to_text().expect("text")).expect("write");
    let state = h.app.ctx.access.as_ref().expect("access");
    let spki = wrap_proto::keys::PublicKey::from_base64(&doc.keys[0].public_key)
        .expect("key")
        .spki;
    for _ in 0..100 {
        if state.current().key(&spki, 2).is_err() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (code, v) = cli(args(&["--access", &show(&made.file), "hello"])).await;
    assert_ne!(code, 0, "expired: {v}");
    assert!(h.audit("auth_ok").is_empty());
    h.stop().await;
}

/// Moving an agent from a certificate to a key: the rule it already has decides, and survives.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_can_take_over_an_existing_rule() {
    let _serial = common::serial().await;
    let h = start("127.0.0.1").await;
    let policy = h.data.join("policy.toml");
    let keep = KeyOptions {
        existing_rule: true,
        ..h.options("gw.wraphost")
    };
    let e = add_key("gw", ED25519_PUB, &keep).expect_err("no rule yet");
    assert!(e.to_string().contains("no rule that matches"), "{e}");
    let rule = "[[rule]]\nprincipal = \"wrap://agent/gw\"\nallowed_verbs = [\"hello\", \"goodbye\"]\nexec_allowlist = []\n";
    let pinned = format!("{rule}pin = [\"{}\"]\n", "a".repeat(64));
    std::fs::write(&policy, &pinned).expect("policy");
    let e = add_key("gw", ED25519_PUB, &keep).expect_err("pinned elsewhere");
    assert!(e.to_string().contains("pinned"), "{e}");
    std::fs::write(&policy, rule).expect("policy");
    let e = add_key("gw", ED25519_PUB, &h.options("gw.wraphost")).expect_err("shadowed");
    assert!(e.to_string().contains("already matches"), "{e}");
    let a = add_key("gw", ED25519_PUB, &keep).expect("existing rule");
    h.settle(1).await;
    let id = h.dir.path().join("ed.key");
    std::fs::write(&id, format!("{ED25519_KEY}\n")).expect("key");
    let id = show(&id);
    let with = |cmd: &[&str]| {
        let mut v = args(&["--access", &show(&a.file), "--identity", &id]);
        v.extend(args(cmd));
        v
    };
    assert_eq!(cli(with(&["hello"])).await.0, 0);
    let (code, v) = cli(with(&["exec", "--shell", "cmd", "echo", "x"])).await;
    assert_eq!(code, 4, "the existing rule decides: {v}");
    remove_key("gw", &h.data).expect("remove");
    assert_eq!(std::fs::read_to_string(&policy).expect("policy"), rule);
    h.stop().await;
}

/// The network gate on real addresses. Listening beyond loopback makes Windows Firewall ask about
/// the test executable on some machines, so this runs only when asked for:
/// `cargo test -p wrap-client --test access -- --ignored`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "listens beyond loopback (Windows Firewall may ask)"]
async fn only_admitted_addresses_reach_the_handshake() {
    use wrapd::access::{adapters, Network};
    let lan = adapters::local_address_for("192.0.2.1".parse().expect("ip"))
        .expect("this test needs a network");
    let _serial = common::serial().await;
    let h = start("0.0.0.0").await;
    let port = h.app.ctx.local_addr().expect("addr").port();
    let mut o = h.options("a.wrapkey");
    o.addresses = vec![format!("{lan}:{port}")];
    let made = create_key("a", &o).expect("key");
    h.settle(1).await;
    let file = show(&made.file);
    let state = h.app.ctx.access.as_ref().expect("access");
    let set = |n: Network| {
        set_network(&h.data, |_| Ok(n.clone())).expect("network set");
        let state = std::sync::Arc::clone(state);
        async move {
            for _ in 0..100 {
                if state.current().network == n {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            panic!("network change not picked up");
        }
    };

    // The right key from an address nobody admitted: closed before TLS.
    let (code, v) = cli(args(&["--access", &file, "hello"])).await;
    assert_eq!(code, 3, "{v}");
    let direct = Network {
        tailscale: false,
        allow: vec![lan.to_string().parse().expect("cidr")],
    };
    set(direct).await;
    let (code, v) = cli(args(&["--access", &file, "hello"])).await;
    assert_eq!(code, 0, "{v}");

    // Tailnet only: the local network is out again; the Tailscale address is in.
    let tailnet = Network {
        tailscale: true,
        allow: Vec::new(),
    };
    set(tailnet).await;
    if !wrapd::access::is_tailscale_range(lan) {
        let (code, v) = cli(args(&["--access", &file, "hello"])).await;
        assert_eq!(code, 3, "{v}");
    }
    match adapters::tailscale_addresses().first() {
        Some(ts) => {
            let (code, v) = cli(args(&[
                "--access",
                &file,
                "--host",
                &format!("{ts}:{port}"),
                "hello",
            ]))
            .await;
            assert_eq!(code, 0, "{v}");
        }
        None => eprintln!("Tailscale is not connected here; its half was not tested"),
    }
    tokio::time::sleep(Duration::from_secs(6)).await; // auth_fail records are batched
    let refused = h.audit("auth_fail");
    assert!(
        refused.iter().any(|r| r["reason"] == "network"),
        "{refused:?}"
    );
    h.stop().await;
}
