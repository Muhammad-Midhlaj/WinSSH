//! Relay mode end to end (PROTOCOL.md 4.3, 14.1–14.4, 14.7): an in-process `wrap-relay`, a
//! `--dev` `wrapd` in relay mode, and a test agent that pairs through the relay and runs the
//! inner TLS handshake over its outer relay connection; one `execute`, then a seal that the
//! relay countersigns.
#![cfg(windows)]

mod support;

use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, ServerName};
use serde_json::{json, Map, Value};
use support::client::{connector, write_relay_config, Client};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use wrap_proto::envelope::{Envelope, Kind};
use wrap_proto::frame::{read_frame, write_frame, Caps, SeqTracker};
use wrap_proto::ids::RequestId;
use wrap_proto::limits;
use wrap_proto::messages::{RelaySealReq, RelaySealRes};
use wrap_relay::config::{
    AuditSection, Config, LimitsSection, RelaySection, TlsSection, TlsVersion,
};
use wrapd::app::{self, StopRequest};
use wrapd::cert::{Issued, TestPki};
use wrapd::identity::RunMode;

const WAIT: Duration = Duration::from_secs(30);

fn relay_config(data_dir: &Path, pki: &TestPki) -> Config {
    Config {
        relay: RelaySection {
            bind: "127.0.0.1:0".parse().expect("bind"),
            data_dir: data_dir.to_path_buf(),
            pairing_acl: None,
            pairing_ttl_ms: limits::RELAY_PAIRING_TTL_MS,
            register_drop_ms: limits::RELAY_REGISTER_DROP_MS,
            relay_idle_ms: limits::RELAY_IDLE_MS,
        },
        tls: TlsSection {
            cert: pki.relay.cert_path.clone(),
            key: pki.relay.key_path.clone(),
            hosts_ca: pki.hosts_ca.cert_path.clone(),
            agents_ca: pki.agents_ca.cert_path.clone(),
            hosts_crl: None,
            agents_crl: None,
            min_version: TlsVersion::V1_2,
            handshake_timeout_ms: limits::TLS_HANDSHAKE_TIMEOUT_MS,
        },
        limits: LimitsSection::default(),
        audit: AuditSection::default(),
    }
}

/// One outer relay connection of the test agent (14.1; the relay certificate is not verified:
/// the agent's 5.6 recipe is not under test here).
struct Outer {
    stream: TlsStream<TcpStream>,
    out: SeqTracker,
}

impl Outer {
    async fn dial(addr: SocketAddr, agent: &Issued) -> Outer {
        let tcp = TcpStream::connect(addr)
            .await
            .expect("tcp connect to the relay");
        let stream = connector(agent)
            .connect(ServerName::try_from("edge-01").expect("server name"), tcp)
            .await
            .expect("outer TLS handshake with the relay");
        Outer {
            stream,
            out: SeqTracker::new(),
        }
    }

    async fn call(&mut self, op: &str, body: Value) -> Envelope {
        let id = RequestId::new_now();
        let mut env = Envelope::req(op, id, None, body);
        env.seq = self.out.next_out();
        write_frame(&mut self.stream, &env, &[], &Caps::default())
            .await
            .expect("relay frame written");
        let res = tokio::time::timeout(WAIT, read_frame(&mut self.stream, &Caps::default()))
            .await
            .expect("relay answers in time")
            .expect("relay frame")
            .envelope;
        assert_eq!(res.kind, Kind::Res, "{res:?}");
        assert_eq!(res.id, Some(id));
        res
    }
}

/// Every record of the host's audit log, in file order.
fn host_records(audit_dir: &Path) -> Vec<Map<String, Value>> {
    let mut files: Vec<_> = std::fs::read_dir(audit_dir)
        .expect("audit dir")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "jsonl"))
        .collect();
    files.sort();
    let mut out = Vec::new();
    for f in files {
        let text = std::fs::read_to_string(&f).expect("audit file");
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            if let Ok(Value::Object(m)) = serde_json::from_str(line) {
                out.push(m);
            }
        }
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn execute_through_the_relay_and_countersign_a_seal() {
    let dir = tempfile::tempdir().expect("tempdir");
    let pki = wrapd::cert::generate_test_pki(&dir.path().join("pki")).expect("test pki");
    let relay_dir = dir.path().join("relay");
    std::fs::create_dir_all(&relay_dir).expect("relay dir");
    let relay = wrap_relay::start(relay_config(&relay_dir, &pki))
        .await
        .expect("wrap-relay starts");
    let relay_addr = relay.local_addr();

    let data = dir.path().join("wrap");
    std::fs::create_dir_all(&data).expect("data dir");
    let config = write_relay_config(&data, &pki, relay_addr);
    let host = app::start(&config, RunMode::Dev)
        .await
        .expect("wrapd starts in relay mode");
    let host_uri = pki.host.uri.clone().expect("host URI");

    // The host dials out and registers (14.4).
    let registered = tokio::time::timeout(WAIT, async {
        while relay.state().registry.snapshot().registrations == 0 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(registered.is_ok(), "the host registered at the relay");

    // Agent: relay_connect on a control connection, relay_data on a new one (14.4).
    let mut control = Outer::dial(relay_addr, &pki.agent).await;
    let connect = control
        .call("relay_connect", json!({"host_id": host_uri}))
        .await;
    assert_eq!(connect.ok, Some(true), "relay_connect: {:?}", connect.err);
    let pairing_id = connect.body["pairing_id"]
        .as_str()
        .expect("pairing_id")
        .to_owned();
    let mut data_conn = Outer::dial(relay_addr, &pki.agent).await;
    let paired = data_conn
        .call(
            "relay_data",
            json!({"pairing_id": pairing_id, "role": "agent"}),
        )
        .await;
    assert_eq!(paired.ok, Some(true), "relay_data: {:?}", paired.err);
    assert_eq!(paired.body["paired"], json!(true));

    // Inner mTLS end to end over the splice: agent = client, host = server (4.3).
    let mut c = Client::connect_over(data_conn.stream, &pki.agent).await;
    let hello = c.hello(None).await;
    assert_eq!(hello.ok, Some(true), "hello: {:?}", hello.err);
    let id = c
        .request(
            "execute",
            json!({"program": "C:\\Windows\\System32\\cmd.exe", "args": ["/c", "echo", "relayed"]}),
            &[],
        )
        .await;
    let res = c.response(id).await;
    assert_eq!(res.ok, Some(true), "execute: {:?}", res.err);
    let (out, _err, exit) = c.collect_job(id).await;
    assert_eq!(out, b"relayed\r\n");
    assert_eq!(exit["exit_code"], json!(0));

    // A seal is sent as relay_seal and the answer stored as a countersign record (14.7, 15.7).
    let audit = std::sync::Arc::clone(&host.ctx.audit);
    let seal = tokio::task::spawn_blocking(move || audit.seal())
        .await
        .expect("seal task")
        .expect("seal written");
    let audit_dir = data.join("audit");
    let record = tokio::time::timeout(WAIT, async {
        loop {
            let found = host_records(&audit_dir).into_iter().find(|r| {
                r.get("type") == Some(&json!("countersign"))
                    && r.get("seal_seq") == Some(&json!(seal.seq))
            });
            if let Some(r) = found {
                return r;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("a countersign record for the seal");
    assert_eq!(record["cumulative_hash"], json!(seal.cumulative_hash));
    assert_eq!(record["relay_fp"], json!(pki.relay.fp));

    // The signature verifies against the relay certificate, and the relay's own audit holds the
    // matching countersign record (the evidence `verify-audit` uses, 14.7).
    let req = RelaySealReq {
        seq: seal.seq,
        cumulative_hash: seal.cumulative_hash.clone(),
    };
    let res = RelaySealRes {
        signature: record["signature"].as_str().expect("signature").to_owned(),
        relay_fp: record["relay_fp"].as_str().expect("relay_fp").to_owned(),
        relay_ts: record["relay_ts"].as_i64().expect("relay_ts"),
        relay_audit_seq: record["relay_audit_seq"].as_u64().expect("relay_audit_seq"),
    };
    let relay_leaf = CertificateDer::from(pki.relay.cert_der.clone());
    wrap_relay::countersign::verify(&relay_leaf, &host_uri.to_string(), &req, &res)
        .expect("the countersignature verifies");
    let relay_side =
        wrap_relay::audit::countersigns_for(&relay_dir.join("audit"), &host_uri.to_string())
            .expect("relay countersign export");
    assert!(
        relay_side
            .iter()
            .any(|r| r.get("seal_seq") == Some(&json!(seal.seq))
                && r.get("seq") == Some(&json!(res.relay_audit_seq))
                && r.get("refused") == Some(&json!(false))),
        "relay countersign records: {relay_side:?}"
    );

    // Requests that came through the relay say so in their audit peer (15.5).
    let request = host_records(&data.join("audit"))
        .into_iter()
        .find(|r| {
            r.get("type") == Some(&json!("request")) && r.get("op") == Some(&json!("execute"))
        })
        .expect("request record");
    assert!(request["peer"]["relay_id"].is_string(), "{request:?}");
    assert_eq!(
        request["peer"]["relay_peer"],
        json!(pki.agent.uri.as_ref().expect("agent URI").to_string())
    );

    let gid = c.request("goodbye", json!({"reason": "done"}), &[]).await;
    assert_eq!(c.response(gid).await.ok, Some(true));
    drop(control);

    host.stop(StopRequest::Stop, None)
        .await
        .expect("clean stop");
    let report = wrapd::audit::verify(&data.join("audit")).expect("audit chain verifies");
    assert!(report.records > 0);
    assert!(
        report.ends_clean,
        "a countersign after the final seal is a clean stop"
    );

    // The final seal (16.10 step 7) is countersigned before the host deregisters: the log ends
    // service_stop, seal, countersign of that seal, and the relay holds its own record of it.
    let records = host_records(&data.join("audit"));
    let tail: Vec<&str> = records[records.len() - 3..]
        .iter()
        .map(|r| r["type"].as_str().unwrap_or_default())
        .collect();
    assert_eq!(tail, ["service_stop", "seal", "countersign"], "log tail");
    let final_seal = &records[records.len() - 2];
    let last = &records[records.len() - 1];
    assert_eq!(last["seal_seq"], final_seal["seq"]);
    assert_eq!(last["cumulative_hash"], final_seal["cumulative_hash"]);
    let relay_side =
        wrap_relay::audit::countersigns_for(&relay_dir.join("audit"), &host_uri.to_string())
            .expect("relay countersign export");
    assert!(
        relay_side
            .iter()
            .any(|r| r.get("seal_seq") == Some(&final_seal["seq"])),
        "the relay has no record of the final seal: {relay_side:?}"
    );

    // The next start sees the clean stop (the first host releases the ledger first).
    drop(host);
    let host = app::start(&config, RunMode::Dev).await.expect("restart");
    let starts: Vec<_> = host_records(&data.join("audit"))
        .into_iter()
        .filter(|r| r["type"] == json!("service_start"))
        .collect();
    assert_eq!(
        starts.last().expect("restart record")["prev_shutdown"],
        json!("clean")
    );
    host.stop(StopRequest::Stop, None)
        .await
        .expect("clean stop after restart");
    relay.shutdown().await;
}
