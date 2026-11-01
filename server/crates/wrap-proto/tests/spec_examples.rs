//! Every tagged example of `docs/PROTOCOL.md`, copied verbatim into `tests/data/spec_examples.rs`,
//! must parse into its typed body and round-trip; the audit chains of 15.6, 15.8 and 14.11 must
//! verify and reproduce the stated hashes (`ARCHITECTURE.md` section 2, "Tests").

use std::collections::BTreeMap;
use std::fmt::Debug;

use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::{Map, Value};
use wrap_proto::audit::{record_hash, verify_records, Chain, ZERO_HASH};
use wrap_proto::canonical::{arg_digest, canonical_json, sha256_hex, strip_nulls};
use wrap_proto::envelope::{Envelope, ErrorCode, Evt, Kind};
use wrap_proto::frame::{encode_frame, read_frame, Caps};
use wrap_proto::limits;
use wrap_proto::messages::*;

#[allow(dead_code)]
mod data {
    include!("data/spec_examples.rs");
}

use data::{CANONICAL_15_6, EXAMPLES};

// ---------------------------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------------------------

fn examples_with_prefix(prefix: &str) -> Vec<(&'static str, u32, &'static str)> {
    EXAMPLES
        .iter()
        .copied()
        .filter(|(name, _, _)| name.starts_with(prefix))
        .collect()
}

fn object(text: &str) -> Map<String, Value> {
    match serde_json::from_str::<Value>(text).expect("valid JSON") {
        Value::Object(m) => m,
        other => panic!("not an object: {other}"),
    }
}

/// `a` is a subset of `b`: every object member of `a` is present in `b` with a value that is
/// itself a subset; arrays must have equal length; scalars must be equal.
fn assert_subset(a: &Value, b: &Value, path: &str) {
    match (a, b) {
        (Value::Object(ma), Value::Object(mb)) => {
            for (k, va) in ma {
                let vb = mb
                    .get(k)
                    .unwrap_or_else(|| panic!("{path}.{k} missing after round trip"));
                assert_subset(va, vb, &format!("{path}.{k}"));
            }
        }
        (Value::Array(aa), Value::Array(ab)) => {
            assert_eq!(aa.len(), ab.len(), "{path}: array length");
            for (i, (va, vb)) in aa.iter().zip(ab).enumerate() {
                assert_subset(va, vb, &format!("{path}[{i}]"));
            }
        }
        _ => assert_eq!(a, b, "{path}"),
    }
}

/// Parses `body` as `T`, serialises it back, parses again, and checks that the typed value is
/// stable and that every member of the original survives (absent-vs-null aside, 7.5 rule 7).
fn round_trip<T>(body: &Value, what: &str) -> T
where
    T: Serialize + DeserializeOwned + PartialEq + Debug,
{
    let typed: T = serde_json::from_value(body.clone()).unwrap_or_else(|e| {
        panic!(
            "{what}: body does not parse as {}: {e}\n{body}",
            std::any::type_name::<T>()
        )
    });
    let re = serde_json::to_value(&typed).unwrap();
    let again: T = serde_json::from_value(re.clone()).unwrap();
    assert_eq!(
        typed, again,
        "{what}: typed value unstable across a round trip"
    );
    assert_subset(&strip_nulls(body), &strip_nulls(&re), what);
    typed
}

/// The member names of a JSON object, sorted.
fn keys(v: &Value) -> Vec<&str> {
    let mut k: Vec<&str> = v
        .as_object()
        .expect("an object")
        .keys()
        .map(String::as_str)
        .collect();
    k.sort_unstable();
    k
}

fn envelope_examples() -> Vec<(&'static str, u32, Envelope)> {
    EXAMPLES
        .iter()
        .filter(|(name, _, _)| {
            name.starts_with("envelope_")
                || name.starts_with("relay_req_")
                || name.starts_with("relay_res_")
                || name.starts_with("relay_evt_")
        })
        .map(|(name, line, text)| {
            let env: Envelope =
                serde_json::from_str(text).unwrap_or_else(|e| panic!("{name} (line {line}): {e}"));
            (*name, *line, env)
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------
// coverage of the data file
// ---------------------------------------------------------------------------------------------

#[test]
fn every_tagged_example_is_valid_json_of_a_known_kind() {
    assert!(
        EXAMPLES.len() >= 70,
        "expected the 70 tagged examples of the spec, found {}",
        EXAMPLES.len()
    );
    let mut unknown = Vec::new();
    for (name, line, text) in EXAMPLES {
        let v: Value =
            serde_json::from_str(text).unwrap_or_else(|e| panic!("{name} (line {line}): {e}"));
        assert!(v.is_object(), "{name}: not an object");
        let known = name.starts_with("envelope_")
            || name.starts_with("relay_req_")
            || name.starts_with("relay_res_")
            || name.starts_with("relay_evt_")
            || name.starts_with("audit_record_")
            || name.starts_with("relay_audit_record_");
        if !known {
            unknown.push(*name);
        }
    }
    assert!(
        unknown.is_empty(),
        "examples of a kind this test does not cover: {unknown:?}"
    );
    assert_eq!(CANONICAL_15_6.len(), 4);
}

// ---------------------------------------------------------------------------------------------
// envelopes (7.8, 9.x, 14.11)
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn every_envelope_example_parses_round_trips_and_frames() {
    let examples = envelope_examples();
    assert!(examples.len() >= 46);
    for (name, line, env) in &examples {
        let what = format!("{name} (line {line})");
        assert_eq!(env.v, 1, "{what}: v");
        assert!(env.seq >= 1, "{what}: seq starts at 1 (6.4)");
        assert!(env.body.is_object(), "{what}: body is an object");
        match env.kind {
            Kind::Req => {
                assert!(env.id.is_some(), "{what}: req carries id");
                assert!(
                    env.ok.is_none() && env.err.is_none() && env.evt.is_none(),
                    "{what}"
                );
            }
            Kind::Res => {
                assert!(env.id.is_some(), "{what}: res carries id");
                assert!(env.evt.is_none(), "{what}");
                match env.ok {
                    Some(true) => assert!(env.err.is_none(), "{what}: err absent when ok"),
                    Some(false) => {
                        assert!(env.err.is_some(), "{what}: err present when not ok");
                        assert_eq!(
                            env.body,
                            Value::Object(Map::new()),
                            "{what}: failed res body is {{}}"
                        );
                    }
                    None => panic!("{what}: res without ok"),
                }
            }
            Kind::Evt => {
                let evt = env.evt.expect("evt frames carry evt");
                assert!(env.ok.is_none() && env.err.is_none(), "{what}");
                if evt == Evt::Goodbye {
                    assert!(env.id.is_none(), "{what}: goodbye has no id (7.1)");
                } else {
                    assert!(env.id.is_some(), "{what}: {evt:?} carries id");
                }
            }
        }
        if name.starts_with("relay_") {
            assert!(
                env.sid.is_none(),
                "{what}: relay-plane frames carry no sid (14.1)"
            );
        }
        if env.op == "hello" && env.kind == Kind::Req {
            assert!(
                env.sid.is_none(),
                "{what}: first hello carries no sid (7.1)"
            );
        }

        // Envelope JSON round trip: typed -> text -> typed.
        let text = serde_json::to_string(env).unwrap();
        let again: Envelope = serde_json::from_str(&text).unwrap();
        assert_eq!(&again, env, "{what}: envelope unstable");
        for (key, present) in [
            ("evt", env.evt.is_some()),
            ("id", env.id.is_some()),
            ("sid", env.sid.is_some()),
            ("ok", env.ok.is_some()),
            ("err", env.err.is_some()),
        ] {
            let needle = format!("\"{key}\":");
            if !present {
                assert!(
                    !text.contains(&needle),
                    "{what}: absent {key} must be omitted, not null"
                );
            }
        }

        // Frame round trip with a payload of the declared length.
        let payload = vec![0x41u8; usize::try_from(env.pay).unwrap()];
        let bytes = encode_frame(env, &payload, &Caps::default()).unwrap();
        let frame = read_frame(&mut bytes.as_slice(), &Caps::default())
            .await
            .unwrap();
        assert_eq!(&frame.envelope, env, "{what}: frame round trip");
        assert_eq!(&frame.payload[..], &payload[..], "{what}: payload");
    }
}

#[test]
fn every_envelope_example_body_matches_its_typed_message() {
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    for (name, line, env) in envelope_examples() {
        let what = format!("{name} (line {line})");
        let body = &env.body;
        let key = match (env.kind, env.op.as_str(), env.evt, env.ok) {
            (Kind::Req, "hello", _, _) => {
                round_trip::<HelloReq>(body, &what);
                "hello.req"
            }
            (Kind::Res, "hello", _, Some(true)) => {
                let r = round_trip::<HelloRes>(body, &what);
                assert_eq!(
                    r.limits,
                    HelloLimits::default(),
                    "{what}: example limits are the table 18 defaults"
                );
                assert_eq!(r.heartbeat_ms, limits::HEARTBEAT_MS);
                assert_eq!(r.grace_ms, limits::GRACE_MS);
                assert_eq!(r.idle_timeout_ms, limits::IDLE_TIMEOUT_MS);
                assert_eq!(r.ledger_ttl_ms, limits::LEDGER_TTL_MS);
                assert_eq!(r.sid, env.sid.unwrap());
                assert_eq!(
                    r.resumed,
                    r.jobs.is_some(),
                    "{what}: jobs present exactly when resumed"
                );
                assert_eq!(r.policy.default_run_as, RunAs::Runner);
                assert_eq!(r.policy.run_as_allowed, [RunAs::Runner, RunAs::Restricted]);
                assert_eq!(r.policy.allowed_verbs.len(), 10, "{what}: all ten verbs");
                "hello.res"
            }
            (Kind::Req, "execute", _, _) => {
                let r = round_trip::<ExecuteReq>(body, &what);
                assert_eq!(r.program, "C:\\Windows\\System32\\cmd.exe");
                assert_eq!(r.args, ["/c", "echo", "hello"]);
                assert_eq!(r.env.get("WRAP_BUILD_ID").map(String::as_str), Some("4411"));
                assert_eq!(r.stdin, StdinMode::None);
                assert_eq!(r.timeout_ms, Some(600_000));
                assert!(r.cwd.is_none() && r.run_as.is_none() && !r.elevated);
                "execute.req"
            }
            (Kind::Res, "execute", _, Some(true)) => {
                let r = round_trip::<ExecuteRes>(body, &what);
                assert_eq!(
                    Some(r.job_id),
                    env.id,
                    "{what}: job_id equals the request id"
                );
                assert_eq!(r.pid, 4820);
                assert_eq!(r.exit.is_some(), r.state == JobState::Completed, "{what}");
                "execute.res"
            }
            (Kind::Evt, "execute", Some(Evt::Output), _) => {
                let r = round_trip::<OutputEvt>(body, &what);
                assert_eq!(
                    r,
                    OutputEvt {
                        channel: Channel::Stdout,
                        seq: 1,
                        codepage: 437
                    }
                );
                assert_eq!(env.pay, 7, "{what}: followed by `hello\\r\\n`");
                "execute.output"
            }
            (Kind::Evt, "execute", Some(Evt::Exit), _) => {
                let r = round_trip::<ExitInfo>(body, &what);
                assert_eq!(r.reason, ExitReason::Exited);
                assert_eq!(r.stdout_sha256, sha256_hex(b"hello\r\n"));
                assert_eq!(r.stderr_sha256, sha256_hex(b""));
                "execute.exit"
            }
            (Kind::Req, "stream_output", _, _) => {
                let r = round_trip::<StreamOutputReq>(body, &what);
                assert_eq!((r.stdout_seq, r.stderr_seq, r.detach), (3, 0, false));
                "stream_output.req"
            }
            (Kind::Res, "stream_output", _, Some(true)) => {
                let r = round_trip::<StreamOutputRes>(body, &what);
                assert_eq!(r.state, JobState::Running);
                assert_eq!(
                    r.available_stdout,
                    Available {
                        first_seq: 5,
                        last_seq: 212
                    }
                );
                assert!(r.gap, "{what}: cursor 3 + 1 < first_seq 5");
                "stream_output.res"
            }
            (Kind::Req, "write_stdin", _, _) => {
                let r = round_trip::<WriteStdinReq>(body, &what);
                assert!(r.close);
                assert_eq!(env.pay, 6);
                "write_stdin.req"
            }
            (Kind::Res, "write_stdin", _, Some(true)) => {
                let r = round_trip::<WriteStdinRes>(body, &what);
                assert_eq!(
                    r,
                    WriteStdinRes {
                        bytes_written: 6,
                        closed: true
                    }
                );
                "write_stdin.res"
            }
            (Kind::Req, "read_file", _, _) => {
                let r = round_trip::<ReadFileReq>(body, &what);
                assert_eq!(r.path, "C:\\ci\\logs\\build.log");
                assert_eq!((r.offset, r.length, r.chunk_bytes), (0, None, 262_144));
                "read_file.req"
            }
            (Kind::Res, "read_file", _, Some(true)) => {
                let r = round_trip::<ReadFileRes>(body, &what);
                assert_eq!(
                    (r.size, r.offset, r.length, r.mtime_ms),
                    (20, 0, 20, 1_792_943_000_000)
                );
                "read_file.res"
            }
            (Kind::Evt, "read_file", Some(Evt::Chunk), _) => {
                let r = round_trip::<ChunkEvt>(body, &what);
                assert_eq!(r, ChunkEvt { seq: 1, offset: 0 });
                assert_eq!(env.pay, 20);
                "read_file.chunk"
            }
            (Kind::Evt, "read_file", Some(Evt::Done), _) => {
                let r = round_trip::<DoneEvt>(body, &what);
                assert_eq!((r.bytes, r.last_seq), (20, 1));
                assert!(r.error.is_none());
                assert_eq!(r.sha256.len(), 64);
                "read_file.done"
            }
            (Kind::Req, "write_file", _, _) => {
                let r = round_trip::<WriteFileReq>(body, &what);
                assert_eq!(r.mode, WriteMode::Overwrite);
                assert!(r.r#final);
                assert_eq!(r.total_size, Some(20));
                assert_eq!(r.write_id.to_string(), "01a173cb59881212343456567878abab");
                assert_eq!(env.pay, 20);
                "write_file.req"
            }
            (Kind::Res, "write_file", _, Some(true)) => {
                let r = round_trip::<WriteFileRes>(body, &what);
                assert!(r.committed && r.sha256.is_some());
                assert_eq!(r.committed_offset, 20);
                "write_file.res"
            }
            (Kind::Req, "list_processes", _, _) => {
                let r = round_trip::<ListProcessesReq>(body, &what);
                assert_eq!(r.scope, Scope::Session);
                assert!(
                    r.name.is_none()
                        && r.pid.is_none()
                        && r.after_pid.is_none()
                        && !r.include_cmdline
                );
                "list_processes.req"
            }
            (Kind::Res, "list_processes", _, Some(true)) => {
                let r = round_trip::<ListProcessesRes>(body, &what);
                assert_eq!(r.processes.len(), 2);
                assert_eq!(r.processes[0].start_ft, 134_028_288_015_000_000);
                assert!(
                    r.processes[1].start_ft > (1u64 << 53),
                    "{what}: start_ft exceeds 2^53 (7.5 rule 3)"
                );
                assert_eq!(r.processes[1].job_id, r.processes[0].job_id);
                assert_eq!(
                    r.processes[0].job_id.unwrap().to_string(),
                    "01a173ca51dc7c1d9e2f3a4b5c6d7e8f"
                );
                assert!(r
                    .processes
                    .iter()
                    .all(|p| p.cmdline.is_none() && p.in_session));
                assert!(r.next_pid.is_none());
                "list_processes.res"
            }
            (Kind::Req, "kill_process", _, _) => {
                let r = round_trip::<KillProcessReq>(body, &what);
                assert!(r.tree);
                assert!(
                    r.pid.is_some() != r.job_id.is_some(),
                    "{what}: exactly one of pid/job_id"
                );
                if r.pid == Some(5012) {
                    assert_eq!(r.start_ft, Some(134_028_288_021_000_000));
                }
                "kill_process.req"
            }
            (Kind::Res, "kill_process", _, Some(true)) => {
                let r = round_trip::<KillProcessRes>(body, &what);
                assert_eq!(r.killed, [4820, 5012]);
                assert!(!r.already_exited && !r.not_found);
                "kill_process.res"
            }
            (Kind::Req, "heartbeat", _, _) => {
                round_trip::<HeartbeatReq>(body, &what);
                assert_eq!(body, &Value::Object(Map::new()));
                "heartbeat.req"
            }
            (Kind::Res, "heartbeat", _, Some(true)) => {
                let r = round_trip::<HeartbeatRes>(body, &what);
                if name.starts_with("relay_") {
                    assert_eq!(r.session_deadline_ms, Some(38_497));
                    assert!(r.inflight.is_empty());
                } else {
                    assert!(r.session_deadline_ms.is_none());
                    assert_eq!(r.inflight.len(), 1);
                }
                "heartbeat.res"
            }
            (Kind::Req, "goodbye", _, _) => {
                let r = round_trip::<GoodbyeReq>(body, &what);
                assert!(r.reason.len() <= limits::MAX_GOODBYE_REASON_LEN);
                "goodbye.req"
            }
            (Kind::Res, "goodbye", _, Some(true)) => {
                round_trip::<GoodbyeRes>(body, &what);
                assert_eq!(body, &Value::Object(Map::new()));
                "goodbye.res"
            }
            (Kind::Evt, "goodbye", Some(Evt::Goodbye), _) => {
                let r = round_trip::<GoodbyeEvt>(body, &what);
                match r.reason {
                    GoodbyeReason::Idle => assert_eq!(r.grace_ms, limits::GRACE_MS),
                    GoodbyeReason::ServiceStop => assert_eq!(r.grace_ms, limits::KILL_GRACE_MS),
                    GoodbyeReason::Superseded => assert_eq!(r.grace_ms, 0, "{what}: relay goodbye"),
                    other => panic!("{what}: unexpected reason {other:?}"),
                }
                "goodbye.evt"
            }
            (Kind::Req, "relay_register", _, _) => {
                let r = round_trip::<RelayRegisterReq>(body, &what);
                assert_eq!(r.host_id.to_string(), "wrap://host/build-07");
                assert_eq!(r.ttl_ms, limits::RELAY_REGISTER_TTL_MS);
                "relay_register.req"
            }
            (Kind::Res, "relay_register", _, Some(true)) => {
                round_trip::<RelayRegisterRes>(body, &what);
                "relay_register.res"
            }
            (Kind::Req, "relay_connect", _, _) => {
                round_trip::<RelayConnectReq>(body, &what);
                "relay_connect.req"
            }
            (Kind::Res, "relay_connect", _, Some(true)) => {
                let r = round_trip::<RelayConnectRes>(body, &what);
                assert_eq!(r.pairing_id.len(), 32);
                "relay_connect.res"
            }
            (Kind::Req, "relay_open", _, _) => {
                let r = round_trip::<RelayOpenReq>(body, &what);
                assert_eq!(r.agent_uri.class, wrap_proto::uri::Class::Agent);
                "relay_open.req"
            }
            (Kind::Res, "relay_open", _, Some(true)) => {
                round_trip::<RelayOpenRes>(body, &what);
                "relay_open.res"
            }
            (Kind::Req, "relay_data", _, _) => {
                let r = round_trip::<RelayDataReq>(body, &what);
                assert_eq!(r.role, RelayRole::Agent);
                "relay_data.req"
            }
            (Kind::Res, "relay_data", _, Some(true)) => {
                let r = round_trip::<RelayDataRes>(body, &what);
                assert!(r.paired);
                "relay_data.res"
            }
            (Kind::Req, "relay_seal", _, _) => {
                let r = round_trip::<RelaySealReq>(body, &what);
                assert_eq!(r.seq, 4);
                "relay_seal.req"
            }
            (Kind::Res, "relay_seal", _, Some(true)) => {
                let r = round_trip::<RelaySealRes>(body, &what);
                assert_eq!(r.relay_audit_seq, 911);
                "relay_seal.res"
            }
            // Enrollment (5.10): pre-authentication operations on a connection without a session;
            // the bodies are wrapd's, so they are checked field by field here.
            (Kind::Req, "enroll", _, _) => {
                assert!(
                    env.sid.is_none(),
                    "{what}: no sid on an enrollment connection"
                );
                assert_eq!(keys(body), ["client", "csr", "name", "token"], "{what}");
                assert!(body["csr"]
                    .as_str()
                    .unwrap()
                    .starts_with("-----BEGIN CERTIFICATE REQUEST-----\n"));
                let token: String = body["token"]
                    .as_str()
                    .unwrap()
                    .chars()
                    .filter(|c| *c != '-')
                    .collect();
                assert_eq!(token.len(), 52, "{what}: 32 bytes as unpadded base32");
                assert!(token.chars().all(|c| matches!(c, 'A'..='Z' | '2'..='7')));
                "enroll.req"
            }
            (Kind::Res, "enroll", _, Some(true)) => {
                assert!(env.sid.is_none(), "{what}");
                assert_eq!(body["status"], "pending");
                assert_eq!(body["request_id"].as_str().unwrap().len(), 32);
                assert_eq!(
                    body["poll_after_ms"].as_u64(),
                    Some(limits::ENROLL_POLL_AFTER_MS)
                );
                assert_eq!(
                    body["expires_ms"].as_i64().unwrap() - env.ts,
                    i64::try_from(limits::ENROLL_PENDING_TTL_MS).unwrap(),
                    "{what}: pending TTL of table 18"
                );
                assert_eq!(body["host"], "wrap://host/build-07");
                "enroll.res"
            }
            (Kind::Req, "enroll_poll", _, _) => {
                assert!(env.sid.is_none(), "{what}");
                assert_eq!(keys(body), ["token"], "{what}");
                "enroll_poll.req"
            }
            (Kind::Res, "enroll_poll", _, Some(true)) => {
                assert!(env.sid.is_none(), "{what}");
                assert_eq!(body["status"], "issued");
                assert!(body["cert"]
                    .as_str()
                    .unwrap()
                    .starts_with("-----BEGIN CERTIFICATE-----\n"));
                assert_eq!(body["principal"], "wrap://agent/ws-01");
                assert!(body["not_after_ms"].as_i64().unwrap() > env.ts);
                "enroll_poll.res"
            }
            (Kind::Res, _, _, Some(false)) => {
                let err = env.err.as_ref().unwrap();
                assert_eq!(err.code, ErrorCode::PathDenied);
                assert!(!err.retryable);
                assert_eq!(
                    err.retryable,
                    err.code.retryable(),
                    "{what}: retryable is the 7.7 value"
                );
                "error.res"
            }
            other => panic!("{what}: no typed body for {other:?}"),
        };
        *seen.entry(key.to_owned()).or_default() += 1;
    }
    // Every verb's request and response, every event, and every relay message appeared.
    for required in [
        "enroll.req",
        "enroll.res",
        "enroll_poll.req",
        "enroll_poll.res",
        "hello.req",
        "hello.res",
        "execute.req",
        "execute.res",
        "execute.output",
        "execute.exit",
        "stream_output.req",
        "stream_output.res",
        "write_stdin.req",
        "write_stdin.res",
        "read_file.req",
        "read_file.res",
        "read_file.chunk",
        "read_file.done",
        "write_file.req",
        "write_file.res",
        "list_processes.req",
        "list_processes.res",
        "kill_process.req",
        "kill_process.res",
        "heartbeat.req",
        "heartbeat.res",
        "goodbye.req",
        "goodbye.res",
        "goodbye.evt",
        "error.res",
        "relay_register.req",
        "relay_register.res",
        "relay_connect.req",
        "relay_connect.res",
        "relay_open.req",
        "relay_open.res",
        "relay_data.req",
        "relay_data.res",
        "relay_seal.req",
        "relay_seal.res",
    ] {
        assert!(
            seen.contains_key(required),
            "no example exercised {required}: {seen:?}"
        );
    }
}

#[test]
fn request_ids_of_the_examples_embed_their_timestamps() {
    // 7.3: the time part is the creation time, so every example id decodes to a time on the
    // same day as the frame's ts (2026-10-25).
    for (name, line, env) in envelope_examples() {
        if let Some(id) = env.id {
            let t = id.embedded_time_ms();
            assert!(
                (t - env.ts).abs() < 86_400_000,
                "{name} (line {line}): id time {t} vs ts {}",
                env.ts
            );
        }
    }
    let execute = envelope_examples()
        .into_iter()
        .find(|(n, _, _)| *n == "envelope_req_execute")
        .unwrap()
        .2;
    assert_eq!(execute.id.unwrap().embedded_time_ms(), 1_792_944_001_500);
}

#[test]
fn arg_digest_of_the_kill_process_examples_is_null_and_order_insensitive() {
    let kills: Vec<Envelope> = envelope_examples()
        .into_iter()
        .filter(|(n, _, _)| *n == "envelope_req_kill_process")
        .map(|(_, _, e)| e)
        .collect();
    assert_eq!(kills.len(), 2);
    let cancel = &kills[0];
    // {"pid":null,"job_id":...,"start_ft":null,"tree":true} == {"tree":true,"job_id":...}
    let minimal: Value =
        serde_json::from_str(r#"{"tree":true,"job_id":"01a173ca51dc7c1d9e2f3a4b5c6d7e8f"}"#)
            .unwrap();
    assert_eq!(
        arg_digest("kill_process", &cancel.body, b""),
        arg_digest("kill_process", &minimal, b"")
    );
    assert_ne!(
        arg_digest("kill_process", &cancel.body, b""),
        arg_digest("kill_process", &kills[1].body, b"")
    );
    // The typed struct re-serialises to a body with the same digest.
    let typed: KillProcessReq = cancel.body_as().unwrap();
    assert_eq!(
        arg_digest("kill_process", &serde_json::to_value(&typed).unwrap(), b""),
        arg_digest("kill_process", &cancel.body, b"")
    );
    // 10.2: write_stdin {job_id} with an empty payload and kill_process {job_id} never collide.
    let stdin_body: Value =
        serde_json::from_str(r#"{"job_id":"01a173ca51dc7c1d9e2f3a4b5c6d7e8f"}"#).unwrap();
    let kill_body: Value =
        serde_json::from_str(r#"{"job_id":"01a173ca51dc7c1d9e2f3a4b5c6d7e8f"}"#).unwrap();
    assert_ne!(
        arg_digest("write_stdin", &stdin_body, b""),
        arg_digest("kill_process", &kill_body, b"")
    );
}

// ---------------------------------------------------------------------------------------------
// audit chains (15.6, 15.8, 14.11)
// ---------------------------------------------------------------------------------------------

fn host_records() -> Vec<Map<String, Value>> {
    examples_with_prefix("audit_record_")
        .into_iter()
        .map(|(_, _, t)| object(t))
        .collect()
}

fn relay_records() -> Vec<Map<String, Value>> {
    examples_with_prefix("relay_audit_record_")
        .into_iter()
        .map(|(_, _, t)| object(t))
        .collect()
}

#[test]
fn spec_15_6_canonical_bytes_and_hashes_are_reproduced_exactly() {
    let records = host_records();
    assert!(records.len() >= 4);
    let expected_hashes = [
        "c34786440be192d6d161470b001e8f800bca961f988b2dd8e3214c3451cdb80f",
        "fde1d531d3078d99fcc7c3794756173050b5a9eb583603184bec03481216974b",
        "12f2ecdb2c9781e4bb32a8af09479f7e361abe2a888e3b1f5b4056c2ff3143a9",
        "e297600c8d0174b01cdfb9d75f08c9705d032b89463120fad41d74c9e637e634",
    ];
    for (i, ((canonical, hash), record)) in CANONICAL_15_6.iter().zip(&records).enumerate() {
        let mut without_hash = record.clone();
        without_hash.remove("hash");
        let bytes = canonical_json(&Value::Object(without_hash));
        assert_eq!(
            String::from_utf8(bytes.clone()).unwrap(),
            *canonical,
            "record {}: canonical bytes",
            i + 1
        );
        assert_eq!(sha256_hex(&bytes), *hash, "record {}: hash", i + 1);
        assert_eq!(*hash, expected_hashes[i]);
        assert_eq!(record_hash(record), *hash, "record {}: record_hash", i + 1);
        assert_eq!(record["hash"], Value::String((*hash).to_owned()));
    }
    // The seal's cumulative_hash is the hash of record 3 and also the seal's prev (15.6).
    assert_eq!(
        records[3]["cumulative_hash"],
        Value::String(expected_hashes[2].to_owned())
    );
    assert_eq!(
        records[3]["prev"],
        Value::String(expected_hashes[2].to_owned())
    );
    assert_eq!(records[0]["prev"], Value::String(ZERO_HASH.to_owned()));
}

#[test]
fn spec_15_8_nineteen_records_verify_as_one_chain() {
    let records = host_records();
    assert_eq!(records.len(), 19, "15.8 has nineteen records");
    let summary = verify_records(records.iter()).unwrap();
    assert_eq!(summary.count, 19);
    assert_eq!(summary.first_seq, 1);
    assert_eq!(summary.last_seq, 19);
    assert_eq!(summary.seals, 2, "seals at seq 4 and 19");
    assert_eq!(summary.last_seal_seq, Some(19));
    assert_eq!(
        summary.last_hash,
        "e7f4e173b7004e4577de743956698f8a8c9be1a47b3d3e466f4a7fdd185c0180"
    );
    // The final seal covers 5..=18 and its cumulative_hash is record 18's hash.
    assert_eq!(records[18]["cumulative_hash"], records[17]["hash"]);
    assert_eq!(records[18]["last_seq"], Value::from(18));
    assert_eq!(records[18]["count"], Value::from(14));

    // Every prefix and every suffix verifies too.
    for n in 1..=19 {
        assert!(verify_records(records[..n].iter()).is_ok(), "prefix of {n}");
        assert!(
            verify_records(records[19 - n..].iter()).is_ok(),
            "suffix of {n}"
        );
    }
    // Any single-character edit anywhere breaks the chain at that record.
    for (i, record) in records.iter().enumerate() {
        let mut edited = records.clone();
        edited[i].insert(
            "ts".to_owned(),
            Value::from(record["ts"].as_i64().unwrap() + 1),
        );
        let err = verify_records(edited.iter()).unwrap_err();
        assert!(
            matches!(err, wrap_proto::audit::ChainError::Hash { seq, .. } if seq == (i as u64) + 1),
            "record {}: {err}",
            i + 1
        );
    }
}

#[test]
fn spec_14_11_five_relay_records_verify_as_a_chain() {
    let records = relay_records();
    assert_eq!(records.len(), 5, "14.11 has five relay records");
    let summary = verify_records(records.iter()).unwrap();
    assert_eq!(summary.count, 5);
    assert_eq!(summary.first_seq, 908);
    assert_eq!(summary.last_seq, 912);
    assert_eq!(summary.seals, 0);
    assert_eq!(
        summary.last_hash,
        "8373c3d19172fd5ce8ae002faa757d94c51b4b83bcc1c6664cbacd04d7c9d6ca"
    );
    for record in &records {
        assert_eq!(
            record["relay_uri"],
            Value::String("wrap://relay/edge-01".to_owned())
        );
        assert!(
            record.get("host_uri").is_none(),
            "relay records carry relay_uri in place of host_uri (14.7)"
        );
    }
    // The countersign record is the one the relay_res_seal example names as relay_audit_seq.
    let countersign = records.iter().find(|r| r["type"] == "countersign").unwrap();
    assert_eq!(countersign["seq"], Value::from(911));
    assert_eq!(countersign["seal_seq"], Value::from(4));
    assert_eq!(countersign["cumulative_hash"], host_records()[2]["hash"]);
}

#[test]
fn chain_append_reproduces_both_example_chains() {
    let host = host_records();
    let mut chain = Chain::genesis();
    for (i, original) in host.iter().enumerate() {
        let mut input = original.clone();
        input.remove("seq");
        input.remove("prev");
        input.remove("hash");
        let produced = chain.append(input);
        assert_eq!(&produced, original, "host record {}", i + 1);
    }
    assert_eq!(chain.seq, 19);
    assert_eq!(chain.prev, host[18]["hash"].as_str().unwrap());

    let relay = relay_records();
    let mut chain = Chain::resume(907, relay[0]["prev"].as_str().unwrap());
    for (i, original) in relay.iter().enumerate() {
        let mut input = original.clone();
        input.remove("seq");
        input.remove("prev");
        input.remove("hash");
        let produced = chain.append(input);
        assert_eq!(&produced, original, "relay record {}", i + 908);
    }
    assert_eq!(chain.seq, 912);
}

#[test]
fn audit_principal_objects_parse_as_principal_info() {
    for record in host_records() {
        if let Some(p) = record.get("principal").filter(|p| !p.is_null()) {
            let info: PrincipalInfo = serde_json::from_value(p.clone()).unwrap();
            assert_eq!(info.uri.to_string(), "wrap://agent/ci-07");
            assert_eq!(info.fp.len(), 64);
        }
    }
}

/// The data file is a hand copy of PROTOCOL.md; this guard fails as soon as the two drift. It
/// runs whenever the spec is present in the checkout and is skipped otherwise (a packaged crate).
#[test]
fn data_file_matches_the_tagged_blocks_of_protocol_md() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../docs/PROTOCOL.md");
    let Ok(spec) = std::fs::read_to_string(&path) else {
        eprintln!("skipped: {} not present", path.display());
        return;
    };
    let lines: Vec<&str> = spec.lines().collect();
    let mut found: Vec<(String, u32, String)> = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        if let Some(name) = lines[i]
            .strip_prefix("<!-- wrap-schema: ")
            .and_then(|r| r.strip_suffix(" -->"))
        {
            let open = (i + 1..lines.len())
                .find(|&j| lines[j].starts_with("```"))
                .expect("opening fence after a wrap-schema tag");
            let close = (open + 1..lines.len())
                .find(|&j| lines[j].starts_with("```"))
                .expect("closing fence");
            let line = u32::try_from(open + 2).expect("line number fits u32");
            found.push((name.to_owned(), line, lines[open + 1..close].join("\n")));
            i = close;
        }
        i += 1;
    }
    assert_eq!(found.len(), EXAMPLES.len(), "number of tagged examples");
    for ((n1, l1, t1), (n2, l2, t2)) in found.iter().zip(EXAMPLES) {
        assert_eq!((n1.as_str(), *l1), (*n2, *l2), "example name/line drifted");
        assert_eq!(
            t1.as_str(),
            *t2,
            "{n1} (line {l1}): tests/data/spec_examples.rs is not byte-identical to PROTOCOL.md"
        );
    }
}
