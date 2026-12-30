use std::io::Write as _;
use std::sync::Arc;

use parking_lot::Mutex;
use serde_json::{Map, Value};
use tempfile::TempDir;
use wrap_proto::audit::{verify_records, Chain, ZERO_HASH};
use wrap_proto::ids::{RequestId, Sid};
use wrap_proto::messages::{Channel, ExitReason, RunAs, ServiceProfile, StdinMode};
use wrap_proto::uri::WrapUri;

use super::*;
use crate::identity::{HostIdentity, PeerInfo, Principal};

const HOST: &str = "wrap://host/build-07";
const HOST_FP: &str = "353bfb7220c425b98f6c766649289f01d4ffcbb4da857e42ff52fe014d57e4bd";
const DIGEST: &str = "f17fa1bff1e6f0507f9eac4165234c07f5a39cef2c1805ae21b1f90150e3137a";
const DIGEST2: &str = "a3c1e5f7092b4d6e8f0a1c3e5a7c9e1b3d5f7a9c0e2b4d6f8a1c3e5b7d9f0a2c";
const SID1: &str = "26b7f9d232512454bb1fdf6339b4d676";
const SID2: &str = "7d3e0f9a1b2c4d5e6f708192a3b4c5d6";
const JOB: &str = "01a173ca51dc7c1d9e2f3a4b5c6d7e8f";

/// The `hash` of records 1–19 of PROTOCOL.md 15.8 (1–4 are also 15.6).
const SPEC_HASHES: [&str; 19] = [
    "c34786440be192d6d161470b001e8f800bca961f988b2dd8e3214c3451cdb80f",
    "fde1d531d3078d99fcc7c3794756173050b5a9eb583603184bec03481216974b",
    "12f2ecdb2c9781e4bb32a8af09479f7e361abe2a888e3b1f5b4056c2ff3143a9",
    "e297600c8d0174b01cdfb9d75f08c9705d032b89463120fad41d74c9e637e634",
    "b71236bb2ed8783431fdd56c53aee7d58723cdf7822733f2a751c66c89076954",
    "51a3224b39eeeb6970cce2703339edf219c0daddbabf67b70cda03246c5807fd",
    "91d7cc3cd8d6ebf5b446244633857db2382b40a7b2d7b041125afa9c387ebc97",
    "42896e007f886f6785e29723ea629175968f9c8448b4f96e2039332211d814e5",
    "02eb054f7a3c0a2acf3ee6a2c0266f7c507542041ae75d9d564cf17a0c9a59d2",
    "d545b83dfedcf73ddc924058b5ad6b96b8bdeae1bc4e3aba094ed151bba70e25",
    "5d96cb4cd6206c084c41183439d054f728b0fbdca80471b3c9cee34d9b28b6e1",
    "71ef2822b2f5aaef6b814b52db87fa3dd445602ae69edcfa2b5ccd296208b6ec",
    "895d52e12624df30931b1dff378e63eb9d5bd2d3a6ffd774e9fea46492b1357e",
    "f665f0571d1a205a0c1a7a6e66db5d160206483ee864c9c6eafc788f96d9c926",
    "d4ec6291161d2de7c65e6eb08b2bd69bc901b0652b817e378a1b847d0e1dbf06",
    "25eded41a06fa42e4bfcecc397ca273fcf17af5b27b407e7b9538984642503cf",
    "71e4552b87bdd5a207dc342235a586632f0269b550f6bf32e4412b97e4dbbaeb",
    "13321cc593f07b10b39bb84faaec10ee7f47b153409a4157cd2ee7bac496d7f6",
    "e7f4e173b7004e4577de743956698f8a8c9be1a47b3d3e466f4a7fdd185c0180",
];

fn ci07() -> Principal {
    Principal {
        uri: "wrap://agent/ci-07".parse().unwrap(),
        fp: "ce5e9407c938b880784dc931297b78fc4bb988aef154e117ea1d89b0bca19bb8".into(),
        subject: "CN=ci-07,OU=Agents,O=Example".into(),
    }
}

fn peer(ip: &str, port: u16) -> PeerInfo {
    PeerInfo {
        ip: ip.into(),
        port,
        relay_id: None,
        relay_peer: None,
    }
}

fn sid(s: &str) -> Sid {
    s.parse().unwrap()
}

fn privileges() -> Vec<String> {
    [
        "SeImpersonatePrivilege",
        "SeAssignPrimaryTokenPrivilege",
        "SeIncreaseQuotaPrivilege",
        "SeChangeNotifyPrivilege",
        "SeTcbPrivilege",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect()
}

fn service_start(genesis: bool, prev: PrevShutdown, digest: &str) -> Record {
    Record::ServiceStart(ServiceStart {
        wrapd: "1.0.0".into(),
        os: "10.0.26100".into(),
        service_profile: ServiceProfile::System,
        mode: HostMode::Listen,
        genesis,
        prev_shutdown: prev,
        host_fp: HOST_FP.into(),
        policy_digest: Some(digest.into()),
        privileges: privileges(),
    })
}

/// Records 1–19 of 15.8 with their `ts`, built through the typed records. Seals are built
/// explicitly here; [`AuditLog`] computes the same values itself.
fn spec_records() -> Vec<(i64, Record)> {
    let scratch1 = format!(r"C:\ProgramData\WRAP\sessions\{SID1}\scratch");
    vec![
        (1_792_943_990_000, service_start(true, PrevShutdown::None, DIGEST)),
        (
            1_792_944_001_500,
            Record::Request(Request {
                sid: sid(SID1),
                conn_id: "b367bf881dc31d7d".into(),
                req_id: JOB.parse().unwrap(),
                op: "execute".into(),
                principal: ci07(),
                peer: peer("10.20.0.15", 51234),
                label: Some("ci-runner-07/job-4411".into()),
                args: RequestArgs::Execute {
                    program: r"C:\Windows\System32\cmd.exe".into(),
                    args: vec!["/c".into(), "echo".into(), "hello".into()],
                    cwd: scratch1,
                    run_as: RunAs::Runner,
                    elevated: false,
                    stdin: StdinMode::None,
                    timeout_ms: 600_000,
                    env_names: vec!["WRAP_BUILD_ID".into()],
                },
                policy_digest: DIGEST.into(),
            }),
        ),
        (
            1_792_944_002_400,
            Record::Result(ResultRec {
                sid: sid(SID1),
                conn_id: "b367bf881dc31d7d".into(),
                req_id: JOB.parse().unwrap(),
                op: "execute".into(),
                principal: ci07(),
                peer: None,
                result: ResultStatus { ok: true, code: None },
                exit: Some(ExitSummary {
                    exit_code: 0,
                    reason: ExitReason::Exited,
                }),
                output: Some(OutputDigest {
                    stdout_sha256: "cd2eca3535741f27a8ae40c31b0c41d4057a7a7b912b33b9aed86485d1c84676"
                        .into(),
                    stderr_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                        .into(),
                    stdout_bytes: 7,
                    stderr_bytes: 0,
                    truncated: false,
                    capture_paths: None,
                }),
                pid: Some(4820),
                job_id: Some(JOB.parse().unwrap()),
                bytes_in: 0,
                bytes_out: 7,
                duration_ms: 812,
                run_as_sid: Some("S-1-5-21-1004336348-1177238915-682003330-1104".into()),
            }),
        ),
        (
            1_792_944_050_000,
            Record::Seal(Seal {
                cumulative_hash: SPEC_HASHES[2].into(),
                count: 3,
                first_seq: 1,
                last_seq: 3,
            }),
        ),
        (
            1_792_944_050_030,
            Record::Countersign(Countersign {
                seal_seq: 4,
                cumulative_hash: SPEC_HASHES[2].into(),
                relay_fp: "433b44fcb593598e0216ac5203b28da5bbccec6d71ad94943078f1ce7a5dbed2".into(),
                signature: "MEUCIQDf2b1Xk3m0dG9mQ2x0aU5c8xk0b2p3a4b5c6d7e8f9gAIgA1B2C3D4E5F6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4".into(),
                relay_ts: 1_792_944_050_018,
                relay_audit_seq: 911,
            }),
        ),
        (
            1_792_944_120_000,
            Record::AuthOk(AuthOk {
                conn_id: "c9a0e2b17f4d6e85".into(),
                principal: ci07(),
                peer: peer("10.20.0.15", 51240),
                client: "WrapClient/1.0 (PowerShell 7.4.6)".into(),
                tls: TlsInfo {
                    version: "1.3".into(),
                    cipher: "TLS_AES_128_GCM_SHA256".into(),
                },
            }),
        ),
        (
            1_792_944_120_005,
            Record::SessionOpen(SessionOpen {
                sid: sid(SID2),
                conn_id: "c9a0e2b17f4d6e85".into(),
                principal: ci07(),
                peer: peer("10.20.0.15", 51240),
                label: Some("ci-runner-07/job-4412".into()),
                rule: "wrap://agent/ci-*".into(),
                policy_digest: DIGEST.into(),
                scratch_dir: format!(r"C:\ProgramData\WRAP\sessions\{SID2}\scratch"),
                file_identity_sid: "S-1-5-5-0-1842077".into(),
            }),
        ),
        (
            1_792_944_185_000,
            Record::SessionResume(SessionResume {
                sid: sid(SID2),
                conn_id: "0f1e2d3c4b5a6978".into(),
                prev_conn_id: Some("c9a0e2b17f4d6e85".into()),
                principal: ci07(),
                peer: peer("10.20.0.15", 51302),
                jobs: 1,
            }),
        ),
        (
            1_792_944_190_000,
            Record::SessionTakeover(SessionTakeover {
                sid: sid(SID2),
                principal: ci07(),
                old_conn_id: "0f1e2d3c4b5a6978".into(),
                new_conn_id: "5a6b7c8d9e0f1a2b".into(),
                old_peer: peer("10.20.0.15", 51302),
                new_peer: peer("10.20.0.16", 40110),
                count: 1,
            }),
        ),
        (
            1_792_944_200_000,
            Record::AuthFail(AuthFail {
                conn_id: None,
                peer: peer("10.20.0.99", 0),
                reason: AuthFailReason::Chain,
                count: 7,
                reasons: vec![AuthFailReason::Chain, AuthFailReason::NoSan],
                window_ms: 60_000,
                principal: None,
            }),
        ),
        (
            1_792_944_260_000,
            Record::PolicyLoad(PolicyLoad {
                ok: true,
                trigger: LoadTrigger::Change,
                policy_digest: Some(DIGEST2.into()),
                rules: Some(2),
                error: None,
                warnings: vec![
                    "rule 1: exec_allowlist names a shell or interpreter (cmd.exe, powershell.exe)"
                        .into(),
                ],
            }),
        ),
        (
            1_792_944_260_500,
            Record::CrlLoad(CrlLoad {
                ok: true,
                trigger: LoadTrigger::Periodic,
                class: CrlClass::Agents,
                path: r"C:\ProgramData\WRAP\pki\agents.crl".into(),
                this_update: Some(1_792_900_000_000),
                next_update: Some(1_793_504_800_000),
                revoked_count: Some(2),
                error: None,
            }),
        ),
        (
            1_792_944_300_000,
            Record::ScratchTamper(ScratchTamper {
                sid: sid(SID2),
                principal: ci07(),
                entry: format!(r"C:\ProgramData\WRAP\sessions\{SID2}\scratch\out\link"),
                final_path: r"C:\ProgramData\WRAP\ledger".into(),
                action: TamperAction::Aborted,
            }),
        ),
        (
            1_792_944_300_010,
            Record::SessionClose(SessionClose {
                sid: sid(SID2),
                principal: ci07(),
                reason: CloseReason::ScratchTamper,
                jobs_terminated: 1,
                duration_ms: 180_005,
                bytes_in: 4096,
                bytes_out: 18_422,
            }),
        ),
        (
            1_792_972_800_000,
            Record::Rotate(Rotate {
                reason: RotateReason::Daily,
                file: r"C:\ProgramData\WRAP\audit\wrap-20261025.jsonl".into(),
                next_file: Some(r"C:\ProgramData\WRAP\audit\wrap-20261026.jsonl".into()),
            }),
        ),
        (1_793_000_000_000, service_start(false, PrevShutdown::Unclean, DIGEST2)),
        (
            1_793_000_000_005,
            Record::UncleanShutdown(UncleanShutdown {
                last_seal_seq: Some(4),
                last_record_seq: Some(15),
                reconciled: Reconciled {
                    running: 1,
                    received: 0,
                    write_ids: 1,
                },
            }),
        ),
        (
            1_793_030_000_000,
            Record::ServiceStop(ServiceStop {
                reason: StopReason::Stop,
                sessions_closed: 2,
                jobs_terminated: 1,
                duration_ms: 5200,
            }),
        ),
        (
            1_793_030_000_050,
            Record::Seal(Seal {
                cumulative_hash: SPEC_HASHES[17].into(),
                count: 14,
                first_seq: 5,
                last_seq: 18,
            }),
        ),
    ]
}

#[test]
fn the_15_8_records_rebuilt_through_the_types_hash_like_the_spec() {
    let mut chain = Chain::genesis();
    let mut written: Vec<Map<String, Value>> = Vec::new();
    for (i, (ts, record)) in spec_records().into_iter().enumerate() {
        let out = chain.append(record.to_map_at(ts, HOST));
        assert_eq!(
            out.get("hash").and_then(Value::as_str),
            Some(SPEC_HASHES[i]),
            "record {} ({})",
            i + 1,
            record.type_name()
        );
        written.push(out);
    }
    assert_eq!(written[0]["prev"], Value::String(ZERO_HASH.into()));
    let summary = verify_records(written.iter()).unwrap();
    assert_eq!(summary.count, 19);
    assert_eq!(summary.seals, 2);
}

#[test]
fn record_types_cover_the_closed_set_and_field_names_match_the_spec() {
    let records = spec_records();
    let mut types: Vec<&str> = records.iter().map(|(_, r)| r.type_name()).collect();
    types.sort_unstable();
    types.dedup();
    // 15.8 shows every type except `enroll` (5.10) and `access_load` (5.12), whose records are
    // not part of the 15.8 chain; their field names are checked below.
    assert_eq!(types.len() + 2, RECORD_TYPES.len(), "{types:?}");
    for t in &types {
        assert!(RECORD_TYPES.contains(t));
    }
    assert!(!types.contains(&"enroll") && RECORD_TYPES.contains(&"enroll"));
    assert!(!types.contains(&"access_load") && RECORD_TYPES.contains(&"access_load"));
    let access = Record::AccessLoad(AccessLoad {
        ok: true,
        trigger: LoadTrigger::Change,
        access_digest: Some("a".repeat(64)),
        keys: Some(2),
        tailscale: Some(true),
        allow: vec!["192.168.1.20".into()],
        error: None,
    })
    .to_map();
    let mut keys: Vec<&str> = access.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "access_digest",
            "allow",
            "error",
            "keys",
            "ok",
            "tailscale",
            "trigger",
            "type"
        ]
    );
    assert_eq!(
        serde_json::to_value(AuthFailReason::Network).unwrap(),
        Value::String("network".into())
    );
    let enroll = Record::Enroll(Enroll {
        phase: EnrollPhase::Requested,
        request_id: "0".repeat(32),
        name: "ws-01".into(),
        key_fp: "a".repeat(64),
        peer: peer("10.20.0.15", 51300),
        principal: None,
    })
    .to_map();
    let mut keys: Vec<&str> = enroll.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "key_fp",
            "name",
            "peer",
            "phase",
            "principal",
            "request_id",
            "type"
        ]
    );
    assert_eq!(enroll["phase"], Value::String("requested".into()));
    assert_eq!(enroll["principal"], Value::Null);
    assert_eq!(
        serde_json::to_value(EnrollPhase::PickedUp).unwrap(),
        Value::String("picked_up".into())
    );
    assert_eq!(
        serde_json::to_value(AuthFailReason::EnrollOnly).unwrap(),
        Value::String("enroll_only".into())
    );
    let auth_fail = records[9].1.to_map();
    let mut keys: Vec<&str> = auth_fail.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "conn_id",
            "count",
            "peer",
            "principal",
            "reason",
            "reasons",
            "type",
            "window_ms"
        ]
    );
    // Optional result members are omitted, not null.
    let result = ResultRec {
        sid: sid(SID1),
        conn_id: "c".into(),
        req_id: JOB.parse().unwrap(),
        op: "write_stdin".into(),
        principal: ci07(),
        peer: Some(peer("10.0.0.1", 1)),
        result: ResultStatus {
            ok: false,
            code: Some(wrap_proto::envelope::ErrorCode::NotFound),
        },
        exit: None,
        output: None,
        pid: None,
        job_id: None,
        bytes_in: 3,
        bytes_out: 0,
        duration_ms: 1,
        run_as_sid: None,
    };
    let map = Record::Result(result).to_map();
    assert!(!map.contains_key("exit") && !map.contains_key("pid"));
    assert_eq!(map["result"]["code"], Value::String("not_found".into()));
    assert_eq!(map["peer"]["relay_id"], Value::Null);
    let wf = RequestArgs::WriteFile {
        path: r"C:\ci\out\r.txt".into(),
        mode: wrap_proto::messages::WriteMode::Overwrite,
        write_id: JOB.parse().unwrap(),
        offset: 0,
        is_final: true,
        payload: PayloadSummary::of(b"abc"),
    };
    let v = serde_json::to_value(&wf).unwrap();
    assert_eq!(v["final"], Value::Bool(true));
    assert_eq!(v["mode"], Value::String("overwrite".into()));
    assert_eq!(v["payload"]["length"], Value::from(3));
}

fn host() -> HostIdentity {
    HostIdentity {
        uri: HOST.parse::<WrapUri>().unwrap(),
        fp: HOST_FP.into(),
        name: "build-07".into(),
    }
}

#[derive(Default)]
struct RecordingSink(Mutex<Vec<EventLogEvent>>);

impl EventLogSink for RecordingSink {
    fn emit(&self, event: &EventLogEvent) {
        self.0.lock().push(event.clone());
    }
}

fn open_log(dir: &TempDir, cfg: AuditCfg) -> (Arc<AuditLog>, StartInfo, Arc<RecordingSink>) {
    let sink = Arc::new(RecordingSink::default());
    let (log, info) =
        AuditLog::open(&dir.path().join("audit"), &host(), &cfg, sink.clone()).unwrap();
    (log, info, sink)
}

fn read_records(dir: &std::path::Path) -> Vec<Map<String, Value>> {
    let mut out = Vec::new();
    for (_, _, path) in file::list_files(dir).unwrap() {
        for line in std::fs::read_to_string(path).unwrap().lines() {
            if let Ok(Value::Object(m)) = serde_json::from_str::<Value>(line) {
                out.push(m);
            }
        }
    }
    out
}

#[test]
fn the_log_writes_the_spec_chain_byte_for_byte_semantics() {
    let dir = tempfile::tempdir().unwrap();
    let (log, info, sink) = open_log(&dir, AuditCfg::default());
    assert!(info.genesis);
    assert_eq!(info.prev_shutdown, PrevShutdown::None);
    assert_eq!(info.last_record_seq, None);
    // Records 1–14 of 15.8 all fall on 2026-10-25: written through the log, seals computed by it.
    for (ts, record) in spec_records().into_iter().take(14) {
        match record {
            Record::Seal(_) => {
                let s = log.seal_at(ts).unwrap();
                assert_eq!((s.seq, s.count), (4, 3));
                assert_eq!(s.cumulative_hash, SPEC_HASHES[2]);
            }
            Record::AuthFail(af) => {
                assert_eq!(
                    log.append_at(Record::AuthFail(af), ts).unwrap(),
                    0,
                    "buffered"
                );
                assert_eq!(log.current_seq(), 9);
                log.tick(ts).unwrap();
            }
            other => {
                log.append_at(other, ts).unwrap();
            }
        }
    }
    assert_eq!(log.current_seq(), 14);
    let audit_dir = dir.path().join("audit");
    let files = file::list_files(&audit_dir).unwrap();
    assert_eq!(files.len(), 1);
    assert!(files[0].2.ends_with("wrap-20261025.jsonl"));
    let records = read_records(&audit_dir);
    let hashes: Vec<&str> = records
        .iter()
        .map(|r| r["hash"].as_str().unwrap())
        .collect();
    assert_eq!(hashes, SPEC_HASHES[..14].to_vec());
    let events = sink.0.lock().clone();
    let ids: Vec<u16> = events.iter().map(|e| e.id).collect();
    assert_eq!(
        ids,
        [
            event_ids::SEAL,
            event_ids::SESSION_OPEN,
            event_ids::SESSION_TAKEOVER,
            event_ids::AUTH_FAIL,
            event_ids::POLICY_LOADED,
            event_ids::POLICY_WARNINGS,
            event_ids::CRL_LOAD,
            event_ids::SCRATCH_TAMPER,
            event_ids::SESSION_CLOSE
        ]
    );
    assert_eq!(
        events[0].strings,
        ["4".to_owned(), SPEC_HASHES[2].to_owned(), "3".to_owned()]
    );
    let report = verify(&audit_dir).unwrap();
    assert_eq!(
        (report.first_seq, report.last_seq, report.records),
        (1, 14, 14)
    );
    assert_eq!(report.last_hash, SPEC_HASHES[13]);
    assert!(!report.ends_clean);
}

#[test]
fn reopen_detects_clean_and_unclean_shutdowns_and_resumes_the_chain() {
    let dir = tempfile::tempdir().unwrap();
    let t0 = 1_792_943_990_000;
    {
        let (log, _, _) = open_log(&dir, AuditCfg::default());
        log.append_at(service_start(true, PrevShutdown::None, DIGEST), t0)
            .unwrap();
        log.seal_at(t0 + 1).unwrap();
        log.append_at(
            Record::PolicyLoad(PolicyLoad {
                ok: false,
                trigger: LoadTrigger::Start,
                policy_digest: None,
                rules: None,
                error: Some("bad".into()),
                warnings: vec![],
            }),
            t0 + 2,
        )
        .unwrap();
        // Crash: no service_stop, no final seal.
    }
    let (log, info, _) = open_log(&dir, AuditCfg::default());
    assert_eq!(
        info,
        StartInfo {
            prev_shutdown: PrevShutdown::Unclean,
            last_seal_seq: Some(2),
            last_record_seq: Some(3),
            genesis: false,
        }
    );
    assert_eq!(log.current_seq(), 3);
    log.append_at(service_start(false, PrevShutdown::Unclean, DIGEST), t0 + 10)
        .unwrap();
    log.append_at(
        Record::UncleanShutdown(UncleanShutdown {
            last_seal_seq: info.last_seal_seq,
            last_record_seq: info.last_record_seq,
            reconciled: Reconciled::default(),
        }),
        t0 + 11,
    )
    .unwrap();
    log.append_at(
        Record::ServiceStop(ServiceStop {
            reason: StopReason::Stop,
            sessions_closed: 0,
            jobs_terminated: 0,
            duration_ms: 3,
        }),
        t0 + 20,
    )
    .unwrap();
    let s = log.seal_at(t0 + 21).unwrap();
    assert_eq!(
        (s.seq, s.count),
        (7, 4),
        "seal covers 3..=6 after the seal at 2"
    );
    drop(log);

    let (log, info, _) = open_log(&dir, AuditCfg::default());
    assert_eq!(info.prev_shutdown, PrevShutdown::Clean);
    assert_eq!(info.last_seal_seq, Some(7));
    assert!(!info.genesis);
    log.append_at(service_start(false, PrevShutdown::Clean, DIGEST), t0 + 30)
        .unwrap();
    let report = verify(&dir.path().join("audit")).unwrap();
    assert_eq!(report.unclean_starts, vec![4], "the start after the crash");
    assert_eq!(report.last_seq, 8);
    assert_eq!(report.seals, 2);
    assert!(report.bad_lines.is_empty());
}

/// The final seal's countersignature follows it (16.10 step 7) and does not make the stop
/// unclean, for the next start or for `verify-audit`; a countersign alone after data records
/// is no final seal.
#[test]
fn countersign_after_the_final_seal_is_still_a_clean_stop() {
    let dir = tempfile::tempdir().unwrap();
    let t0 = 1_792_943_990_000;
    let countersign = |seal: &SealInfo| {
        Record::Countersign(Countersign {
            seal_seq: seal.seq,
            cumulative_hash: seal.cumulative_hash.clone(),
            relay_fp: HOST_FP.into(),
            signature: "MEUCIQ==".into(),
            relay_ts: t0,
            relay_audit_seq: 911,
        })
    };
    {
        let (log, _, _) = open_log(&dir, AuditCfg::default());
        log.append_at(service_start(true, PrevShutdown::None, DIGEST), t0)
            .unwrap();
        log.append_at(
            Record::ServiceStop(ServiceStop {
                reason: StopReason::Stop,
                sessions_closed: 0,
                jobs_terminated: 0,
                duration_ms: 1,
            }),
            t0 + 1,
        )
        .unwrap();
        let seal = log.seal_at(t0 + 2).unwrap();
        log.append_at(countersign(&seal), t0 + 3).unwrap();
    }
    let report = verify(&dir.path().join("audit")).unwrap();
    assert!(report.ends_clean);
    let (log, info, _) = open_log(&dir, AuditCfg::default());
    assert_eq!(info.prev_shutdown, PrevShutdown::Clean);
    assert_eq!(info.last_record_seq, Some(4));
    assert_eq!(log.current_seq(), 4);

    // A run that crashed after a countersign of an interior seal: unclean.
    log.append_at(service_start(false, PrevShutdown::Clean, DIGEST), t0 + 10)
        .unwrap();
    let seal = log.seal_at(t0 + 11).unwrap();
    log.append_at(
        Record::PolicyLoad(PolicyLoad {
            ok: true,
            trigger: LoadTrigger::Start,
            policy_digest: Some(DIGEST.into()),
            rules: Some(1),
            error: None,
            warnings: vec![],
        }),
        t0 + 12,
    )
    .unwrap();
    log.append_at(countersign(&seal), t0 + 13).unwrap();
    drop(log);
    let (_, info, _) = open_log(&dir, AuditCfg::default());
    assert_eq!(info.prev_shutdown, PrevShutdown::Unclean);
    assert!(!verify(&dir.path().join("audit")).unwrap().ends_clean);
}

#[test]
fn auth_fail_is_batched_and_coalesced_per_source_address() {
    let dir = tempfile::tempdir().unwrap();
    let (log, _, sink) = open_log(&dir, AuditCfg::default());
    let t = 1_792_944_200_000;
    log.append_at(service_start(true, PrevShutdown::None, DIGEST), t)
        .unwrap();
    let fail = |ip: &str, port: u16, reason: AuthFailReason| {
        Record::AuthFail(AuthFail::single(None, peer(ip, port), reason, None))
    };
    log.append_at(fail("10.0.0.9", 1000, AuthFailReason::Chain), t)
        .unwrap();
    log.append_at(fail("10.0.0.9", 1001, AuthFailReason::NoSan), t + 10)
        .unwrap();
    log.append_at(fail("10.0.0.7", 2000, AuthFailReason::CertTime), t + 20)
        .unwrap();
    assert_eq!(log.current_seq(), 1, "nothing written before the flush");
    log.tick(t + 1_000).unwrap();
    assert_eq!(log.current_seq(), 3, "one record per source address");
    // More failures inside the window are held until the window ends.
    log.append_at(fail("10.0.0.9", 1002, AuthFailReason::Chain), t + 5_000)
        .unwrap();
    log.append_at(fail("10.0.0.9", 1003, AuthFailReason::Revoked), t + 6_000)
        .unwrap();
    log.tick(t + 7_000).unwrap();
    assert_eq!(log.current_seq(), 3);
    log.tick(t + 60_000).unwrap();
    assert_eq!(
        log.current_seq(),
        4,
        "the coalesced remainder at the window's end"
    );
    // A failure after the window opens a new window, written at the next tick.
    log.append_at(fail("10.0.0.9", 1004, AuthFailReason::Skew), t + 70_000)
        .unwrap();
    log.tick(t + 70_500).unwrap();
    assert_eq!(log.current_seq(), 5);
    log.append_at(fail("10.0.0.8", 1, AuthFailReason::Chain), t + 71_000)
        .unwrap();
    log.flush_at(t + 71_500).unwrap();
    assert_eq!(log.current_seq(), 6, "flush writes everything pending");

    let records = read_records(&dir.path().join("audit"));
    let fails: Vec<&Map<String, Value>> = records
        .iter()
        .filter(|r| r["type"] == "auth_fail")
        .collect();
    assert_eq!(fails.len(), 5);
    let first_9 = fails
        .iter()
        .find(|r| r["peer"]["ip"] == "10.0.0.9")
        .unwrap();
    assert_eq!(first_9["count"], Value::from(2));
    assert_eq!(first_9["reason"], Value::from("chain"));
    assert_eq!(first_9["reasons"], serde_json::json!(["chain", "no_san"]));
    assert_eq!(
        first_9["peer"]["port"],
        Value::from(0),
        "several ports coalesced"
    );
    assert_eq!(first_9["window_ms"], Value::from(60_000));
    let second_9 = fails[2];
    assert_eq!(second_9["peer"]["ip"], "10.0.0.9");
    assert_eq!(second_9["count"], Value::from(2));
    assert_eq!(second_9["reasons"], serde_json::json!(["chain", "revoked"]));
    let ids: Vec<u16> = sink.0.lock().iter().map(|e| e.id).collect();
    assert!(ids.contains(&event_ids::AUTH_FAIL_CERT_TIME));
    assert_eq!(
        ids.iter().filter(|i| **i == event_ids::AUTH_FAIL).count(),
        4
    );
    verify(&dir.path().join("audit")).unwrap();
}

#[test]
fn rotation_by_size_and_by_day_keeps_the_chain_continuous() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = AuditCfg {
        rotate_bytes: 1_500,
        ..AuditCfg::default()
    };
    let (log, _, _) = open_log(&dir, cfg);
    let t = 1_792_944_000_000; // 2026-10-25
    log.append_at(service_start(true, PrevShutdown::None, DIGEST), t)
        .unwrap();
    for i in 0..8 {
        log.append_at(
            Record::Countersign(Countersign {
                seal_seq: i,
                cumulative_hash: ZERO_HASH.into(),
                relay_fp: HOST_FP.into(),
                signature: "x".repeat(200),
                relay_ts: t,
                relay_audit_seq: i,
            }),
            t + i64::try_from(i).unwrap(),
        )
        .unwrap();
    }
    let next_day = 1_793_059_200_000; // 2026-10-27T00:00Z
    log.append_at(service_start(false, PrevShutdown::Clean, DIGEST), next_day)
        .unwrap();
    let audit_dir = dir.path().join("audit");
    let files: Vec<String> = file::list_files(&audit_dir)
        .unwrap()
        .into_iter()
        .map(|(_, _, p)| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert!(files.len() >= 3, "{files:?}");
    assert_eq!(files[0], "wrap-20261025.jsonl");
    assert_eq!(files[1], "wrap-20261025-1.jsonl");
    assert_eq!(files.last().unwrap(), "wrap-20261027.jsonl");
    let records = read_records(&audit_dir);
    let rotates: Vec<&Map<String, Value>> =
        records.iter().filter(|r| r["type"] == "rotate").collect();
    assert_eq!(rotates.len(), files.len() - 1);
    assert_eq!(rotates.last().unwrap()["reason"], "daily");
    assert_eq!(rotates[0]["reason"], "size");
    // Each rotation is followed by a seal in the closing file.
    for (i, r) in records.iter().enumerate() {
        if r["type"] == "rotate" {
            assert_eq!(records[i + 1]["type"], "seal");
        }
    }
    let report = verify(&audit_dir).unwrap();
    assert_eq!(report.records, records.len() as u64);
    assert_eq!(report.files.len(), files.len());
    // Reopening resumes from the newest file.
    drop(log);
    let (log, info, _) = open_log(&dir, cfg);
    assert_eq!(info.last_record_seq, Some(report.last_seq));
    log.append_at(
        Record::ServiceStop(ServiceStop {
            reason: StopReason::Shutdown,
            sessions_closed: 0,
            jobs_terminated: 0,
            duration_ms: 0,
        }),
        next_day + 5,
    )
    .unwrap();
    log.seal_at(next_day + 6).unwrap();
    assert!(verify(&audit_dir).unwrap().ends_clean);
}

#[test]
fn verify_names_the_first_tampered_record() {
    let dir = tempfile::tempdir().unwrap();
    let (log, _, _) = open_log(&dir, AuditCfg::default());
    for (ts, record) in spec_records().into_iter().take(3) {
        log.append_at(record, ts).unwrap();
    }
    drop(log);
    let audit_dir = dir.path().join("audit");
    let path = file::list_files(&audit_dir).unwrap()[0].2.clone();
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, text.replace("\"bytes_out\":7", "\"bytes_out\":8")).unwrap();
    match verify(&audit_dir) {
        Err(AuditError::Chain { line, source, .. }) => {
            assert_eq!(line, 3);
            assert!(matches!(source, ChainError::Hash { seq: 3, .. }));
        }
        other => panic!("{other:?}"),
    }
    // Deleting an interior record breaks the linkage.
    let lines: Vec<&str> = text.lines().collect();
    std::fs::write(&path, format!("{}\n{}\n", lines[0], lines[2])).unwrap();
    assert!(matches!(
        verify(&audit_dir),
        Err(AuditError::Chain {
            source: ChainError::Seq { .. },
            ..
        })
    ));
    assert!(matches!(
        verify(&dir.path().join("none")),
        Err(AuditError::NoAuditFiles(_))
    ));
}

#[test]
fn a_torn_last_line_is_skipped_on_resume_and_reported_by_verify() {
    let dir = tempfile::tempdir().unwrap();
    let t = 1_792_944_000_000;
    {
        let (log, _, _) = open_log(&dir, AuditCfg::default());
        log.append_at(service_start(true, PrevShutdown::None, DIGEST), t)
            .unwrap();
    }
    let audit_dir = dir.path().join("audit");
    let path = file::list_files(&audit_dir).unwrap()[0].2.clone();
    std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap()
        .write_all(b"{\"ts\":1792944000001,\"seq\":2,\"pr")
        .unwrap();
    let (log, info, _) = open_log(&dir, AuditCfg::default());
    assert_eq!(info.last_record_seq, Some(1));
    assert_eq!(info.prev_shutdown, PrevShutdown::Unclean);
    assert_eq!(
        log.append_at(service_start(false, PrevShutdown::Unclean, DIGEST), t + 5)
            .unwrap(),
        2
    );
    let report = verify(&audit_dir).unwrap();
    assert_eq!(report.records, 2);
    assert_eq!(report.bad_lines, vec![(path, 2)]);
    assert_eq!(report.unclean_starts, vec![2]);
}

#[test]
fn seal_rules() {
    let dir = tempfile::tempdir().unwrap();
    let (log, _, _) = open_log(&dir, AuditCfg::default());
    assert!(matches!(log.seal(), Err(AuditError::NothingToSeal)));
    assert!(matches!(
        log.append(Record::Seal(Seal {
            cumulative_hash: ZERO_HASH.into(),
            count: 0,
            first_seq: 1,
            last_seq: 0
        })),
        Err(AuditError::SealViaAppend)
    ));
    log.append(service_start(true, PrevShutdown::None, DIGEST))
        .unwrap();
    let s = log.seal().unwrap();
    assert_eq!((s.seq, s.count), (2, 1));
    assert!(!log.has_unsealed());
    log.flush().unwrap();
}

#[tokio::test]
async fn the_sealer_seals_periodically_and_stops_on_shutdown() {
    let dir = tempfile::tempdir().unwrap();
    let (log, _, sink) = open_log(&dir, AuditCfg::default());
    log.append(service_start(true, PrevShutdown::None, DIGEST))
        .unwrap();
    let shutdown = CancellationToken::new();
    log.start_sealer(20, shutdown.clone());
    for _ in 0..200 {
        if !log.has_unsealed() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(!log.has_unsealed());
    shutdown.cancel();
    assert!(sink.0.lock().iter().any(|e| e.id == event_ids::SEAL));
}

#[test]
fn redaction_hashes_matching_tokens_only() {
    let patterns = vec![
        regex::Regex::new("(?i)password=").unwrap(),
        regex::Regex::new("^ghp_[A-Za-z0-9]+$").unwrap(),
    ];
    let args: Vec<String> = ["/c", "login", "PASSWORD=hunter2", "ghp_abc123", "xghp_abc"]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    let out = redact_args(&patterns, &args);
    assert_eq!(out[0], "/c");
    assert_eq!(out[1], "login");
    assert_eq!(
        out[2],
        format!(
            "[redacted:sha256:{}]",
            wrap_proto::canonical::sha256_hex(b"PASSWORD=hunter2")
        )
    );
    assert!(out[3].starts_with("[redacted:sha256:"));
    assert_eq!(out[4], "xghp_abc");
    assert_eq!(redact_args(&[], &args), args);
}

#[test]
fn capture_writer_appends_capped_bytes_and_plugs_into_job_output() {
    let dir = tempfile::tempdir().unwrap();
    let (log, _, _) = open_log(&dir, AuditCfg::default());
    let req: RequestId = JOB.parse().unwrap();
    let day = day_of(1_792_944_001_500);
    assert_eq!(day, "20261025");
    let mut w = log.capture_writer(&day, req, 5).unwrap();
    w.write_channel(Channel::Stdout, b"abc");
    w.write_channel(Channel::Stdout, b"defg");
    w.write_channel(Channel::Stderr, b"e");
    w.sync().unwrap();
    let [out, err] = w.capture_paths();
    assert!(
        out.ends_with(&format!("capture/20261025-{JOB}.stdout"))
            || out.ends_with(&format!("capture\\20261025-{JOB}.stdout"))
    );
    assert_eq!(std::fs::read(&out).unwrap(), b"abcde");
    assert_eq!(std::fs::read(&err).unwrap(), b"e");

    let store = crate::output::RetentionStore::open(&dir.path().join("retention"), false).unwrap();
    let job = RequestId::new_now();
    let output = crate::output::JobOutput::new(
        Sid::random(),
        job,
        store,
        crate::output::OutputCfg::defaults(65001),
    );
    output.add_sink(Box::new(log.capture_writer(&day, job, 1 << 20).unwrap()));
    output.push(Channel::Stdout, b"hello");
    output.close(Channel::Stdout);
    output.close(Channel::Stderr);
    let path = dir
        .path()
        .join("audit")
        .join(CAPTURE_DIR)
        .join(format!("{day}-{job}.stdout"));
    assert_eq!(std::fs::read(path).unwrap(), b"hello");
}

#[test]
fn day_of_matches_the_spec_file_names() {
    assert_eq!(day_of(1_792_944_300_010), "20261025");
    assert_eq!(day_of(1_792_972_800_000), "20261026");
    assert_eq!(day_of(0), "19700101");
    assert_eq!(day_of(951_782_400_000), "20000229");
    assert_eq!(
        file::parse_name("wrap-20261025-3.jsonl"),
        Some(("20261025".into(), 3))
    );
    assert_eq!(file::parse_name("wrap-2026102.jsonl"), None);
    assert_eq!(file::file_name("20261025", 0), "wrap-20261025.jsonl");
}

#[test]
fn a_seal_due_on_a_new_day_is_the_rotation_seal() {
    let dir = tempfile::tempdir().unwrap();
    let (log, _, _) = open_log(&dir, AuditCfg::default());
    let t = 1_792_944_000_000;
    log.append_at(service_start(true, PrevShutdown::None, DIGEST), t)
        .unwrap();
    let s = log.seal_at(1_793_059_200_000).unwrap();
    assert_eq!((s.seq, s.count), (3, 2), "covers service_start and rotate");
    assert_eq!(log.current_seq(), 3, "no second, empty seal");
    let files = file::list_files(&dir.path().join("audit")).unwrap();
    assert_eq!(files.len(), 2);
    assert_eq!(
        std::fs::metadata(&files[1].2).unwrap().len(),
        0,
        "the new file is empty until the next record"
    );
    drop(log);
    let (_, info, _) = open_log(&dir, AuditCfg::default());
    assert_eq!(
        (info.last_record_seq, info.last_seal_seq),
        (Some(3), Some(3))
    );
    assert!(verify(&dir.path().join("audit")).unwrap().records == 3);
}
