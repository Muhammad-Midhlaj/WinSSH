//! Unit tests of enrollment (5.10): the store's caps, TTLs and one-time pickup, the policy rule
//! block, body validation and the `wrapd pair` library functions over a test PKI.

use std::path::Path;

use rcgen::{CertificateParams, DistinguishedName, DnType, Ia5String, KeyPair, SanType};

use super::cli::{approve, deny, ApproveOptions, RuleSource};
use super::*;
use crate::config::EnrollCfg;
use crate::identity::PeerInfo;

fn peer(port: u16) -> PeerInfo {
    PeerInfo {
        ip: "10.20.0.15".into(),
        port,
        relay_id: None,
        relay_peer: None,
    }
}

/// A P-256 key and a PKCS#10 request for it with the subject and SAN an agent would send.
fn csr(name: &str) -> (KeyPair, String) {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut p = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, name);
    dn.push(DnType::OrganizationalUnitName, "Agents");
    p.distinguished_name = dn;
    p.subject_alt_names = vec![SanType::URI(
        Ia5String::try_from(format!("wrap://agent/{name}")).unwrap(),
    )];
    let pem = p.serialize_request(&key).unwrap().pem().unwrap();
    (key, pem)
}

fn request(name: &str, token: &str, csr_pem: &str, port: u16) -> NewRequest {
    let v = validate_enroll(&EnrollReq {
        name: name.into(),
        csr: csr_pem.into(),
        token: token.into(),
        client: "test".into(),
    })
    .unwrap();
    NewRequest {
        name: v.name,
        csr_pem: v.csr_pem,
        token_sha256: v.token_sha256,
        key_fp: v.key_fp,
        peer: peer(port),
        client: v.client,
    }
}

fn store(dir: &Path, max_pending: u32) -> EnrollStore {
    store_ttl(dir, max_pending, 60_000)
}

fn store_ttl(dir: &Path, max_pending: u32, pending_ttl_ms: u64) -> EnrollStore {
    EnrollStore::open(
        dir,
        &EnrollCfg {
            enabled: true,
            max_pending,
            pending_ttl_ms,
            pickup_ttl_ms: 120_000,
        },
    )
    .unwrap()
}

/// What `wrapd pair approve --ca-dir <ca> --data-dir <data> --days 3 --org WRAP` uses.
fn opts(data: &Path, ca: &Path) -> ApproveOptions {
    ApproveOptions {
        days: 3,
        org: "WRAP".into(),
        ..ApproveOptions::new(data.to_path_buf(), ca.to_path_buf())
    }
}

#[test]
fn validate_enroll_checks_name_csr_token_and_client() {
    let (_, good) = csr("ws-01");
    let ok = validate_enroll(&EnrollReq {
        name: "ws-01".into(),
        csr: good.clone(),
        token: "abcd-efgh ijkl".into(),
        client: "WrapClient/1.0".into(),
    })
    .unwrap();
    assert_eq!(ok.token_sha256, token_hash("ABCDEFGHIJKL"));
    assert_eq!(ok.key_fp.len(), 64);
    let code = |req: EnrollReq| validate_enroll(&req).unwrap_err().code;
    let base = EnrollReq {
        name: "ws-01".into(),
        csr: good.clone(),
        token: "T".into(),
        client: "c".into(),
    };
    assert_eq!(
        code(EnrollReq {
            name: "bad name".into(),
            ..base.clone()
        }),
        ErrorCode::BadRequest
    );
    assert_eq!(
        code(EnrollReq {
            name: "x".repeat(65),
            ..base.clone()
        }),
        ErrorCode::BadRequest
    );
    assert_eq!(
        code(EnrollReq {
            csr: "not a csr".into(),
            ..base.clone()
        }),
        ErrorCode::BadRequest
    );
    assert_eq!(
        code(EnrollReq {
            token: " - - ".into(),
            ..base.clone()
        }),
        ErrorCode::BadRequest
    );
    assert_eq!(
        code(EnrollReq {
            token: "A".repeat(MAX_TOKEN_LEN + 1),
            ..base.clone()
        }),
        ErrorCode::BadRequest
    );
    assert_eq!(
        code(EnrollReq {
            client: "c".repeat(129),
            ..base.clone()
        }),
        ErrorCode::BadRequest
    );
    // A P-384 key is not the agent profile.
    let p384 = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
    let pem = CertificateParams::default()
        .serialize_request(&p384)
        .unwrap()
        .pem()
        .unwrap();
    assert_eq!(code(EnrollReq { csr: pem, ..base }), ErrorCode::BadRequest);
    assert!(validate_poll(&EnrollPollReq { token: "".into() }).is_err());
    assert_eq!(
        validate_poll(&EnrollPollReq {
            token: "ab-cd".into()
        })
        .unwrap(),
        token_hash("ABCD")
    );
}

#[test]
fn store_is_idempotent_per_token_replaces_per_key_and_caps_pending() {
    let dir = tempfile::tempdir().unwrap();
    let s = store_ttl(dir.path(), 2, 600_000);
    let cool = i64::try_from(limits::ENROLL_REPLACE_COOLDOWN_MS).unwrap();
    assert!(dir.path().join("enroll").join("pending").is_dir());
    let (_, c1) = csr("a");
    let (_, c2) = csr("b");
    let (_, c3) = csr("c");
    let now = 1_000_000;
    let first = s.submit(request("a", "T1", &c1, 1), now).unwrap();
    let SubmitOutcome::Created(rec1) = &first else {
        panic!("{first:?}")
    };
    assert_eq!(rec1.expires_ms, now + 600_000);
    assert_eq!(rec1.received_ms, now);
    assert!(is_request_id(&rec1.request_id));
    // Same token: the same pending request, nothing new.
    let again = s.submit(request("a", "t-1", &c1, 2), now + 1).unwrap();
    assert_eq!(again, SubmitOutcome::Repeated(rec1.clone()));
    assert_eq!(s.list_pending().unwrap().len(), 1);
    // Same key, new token, within the cooldown: limit_exceeded, the request stays.
    assert!(matches!(
        s.submit(request("a2", "T2", &c1, 3), now + 2),
        Err(SubmitError::TooSoon)
    ));
    assert_eq!(s.list_pending().unwrap(), vec![rec1.clone()]);
    // After the cooldown: replaced.
    let repl = s.submit(request("a2", "T2", &c1, 3), now + cool).unwrap();
    let SubmitOutcome::Replaced { old, new } = &repl else {
        panic!("{repl:?}")
    };
    assert_eq!(old, rec1);
    assert_eq!(new.name, "a2");
    assert_eq!(new.key_fp, rec1.key_fp);
    assert_eq!(s.list_pending().unwrap().len(), 1);
    // Second key fills the cap; a third is limit_exceeded.
    assert!(matches!(
        s.submit(request("b", "T3", &c2, 4), now + cool + 3)
            .unwrap(),
        SubmitOutcome::Created(_)
    ));
    assert!(matches!(
        s.submit(request("c", "T4", &c3, 5), now + cool + 4),
        Err(SubmitError::LimitExceeded)
    ));
    // At the cap, a replacement of a known key is still allowed, once its cooldown is over.
    assert!(matches!(
        s.submit(request("b2", "T5", &c2, 6), now + cool + 5),
        Err(SubmitError::TooSoon)
    ));
    assert!(matches!(
        s.submit(request("b2", "T5", &c2, 6), now + 2 * cool + 3)
            .unwrap(),
        SubmitOutcome::Replaced { .. }
    ));
    // Lookups.
    let by_hash = s.find_pending_by_hash(&token_hash("T2")).unwrap().unwrap();
    assert_eq!(by_hash.name, "a2");
    assert_eq!(
        s.find_pending_by_id(&by_hash.request_id).unwrap().unwrap(),
        by_hash
    );
    assert!(s.find_pending_by_id("not-an-id").unwrap().is_none());
    assert!(s
        .find_pending_by_hash(&token_hash("nope"))
        .unwrap()
        .is_none());
    // Poll: pending for a known token, not_found otherwise.
    assert!(matches!(
        s.poll(&token_hash("T2")).unwrap(),
        PollOutcome::Pending(_)
    ));
    assert_eq!(s.poll(&token_hash("T9")).unwrap(), PollOutcome::NotFound);
    // Pruning: nothing before the TTL, everything after.
    assert!(s.prune(now + cool + 599_999).unwrap().is_empty());
    let pruned = s.prune(now + 2 * cool + 600_005).unwrap();
    assert_eq!(pruned.pending.len(), 2);
    assert!(s.list_pending().unwrap().is_empty());
    assert_eq!(s.poll(&token_hash("T2")).unwrap(), PollOutcome::NotFound);
    // Foreign files in the directory are ignored.
    std::fs::write(dir.path().join("enroll/pending/readme.txt"), b"x").unwrap();
    std::fs::write(
        dir.path()
            .join("enroll/pending")
            .join(format!("{}.json", "0".repeat(32))),
        b"not json",
    )
    .unwrap();
    assert!(s.list_pending().unwrap().is_empty());
}

#[test]
fn issued_certificates_are_picked_up_once_and_denials_reported_once() {
    let dir = tempfile::tempdir().unwrap();
    let s = store(dir.path(), 4);
    let (_, c1) = csr("a");
    let (_, c2) = csr("b");
    let now = 5_000_000;
    let a = s.submit(request("a", "TA", &c1, 1), now).unwrap();
    let b = s.submit(request("b", "TB", &c2, 2), now).unwrap();
    let a = a.record().clone();
    let b = b.record().clone();
    let issued = IssuedRecord {
        request_id: a.request_id.clone(),
        token_sha256: a.token_sha256.clone(),
        cert_pem: "-----BEGIN CERTIFICATE-----\n".into(),
        principal: "wrap://agent/a".into(),
        not_after_ms: now + 7 * 86_400_000,
        issued_ms: now + 10,
        pickup_expires_ms: now + 10 + 120_000,
        name: a.name.clone(),
        key_fp: a.key_fp.clone(),
        peer: a.peer.clone(),
    };
    s.put_issued(&issued).unwrap();
    assert!(s.find_pending_by_id(&a.request_id).unwrap().is_none());
    assert_eq!(s.list_issued().unwrap(), vec![issued.clone()]);
    // The wrong token sees nothing of it.
    assert_eq!(s.poll(&token_hash("TX")).unwrap(), PollOutcome::NotFound);
    // The right token gets it exactly once.
    assert_eq!(
        s.poll(&token_hash("ta")).unwrap(),
        PollOutcome::Issued(issued.clone())
    );
    assert_eq!(s.poll(&token_hash("TA")).unwrap(), PollOutcome::NotFound);
    assert!(s.list_issued().unwrap().is_empty());
    // Denial: reported once, then gone.
    let denied = DeniedRecord {
        request_id: b.request_id.clone(),
        token_sha256: b.token_sha256.clone(),
        name: b.name.clone(),
        key_fp: b.key_fp.clone(),
        peer: b.peer.clone(),
        denied_ms: now + 20,
        expires_ms: now + 20 + 120_000,
    };
    s.put_denied(&denied).unwrap();
    assert!(s.list_pending().unwrap().is_empty());
    assert_eq!(
        s.poll(&token_hash("TB")).unwrap(),
        PollOutcome::Denied(denied.clone())
    );
    assert_eq!(s.poll(&token_hash("TB")).unwrap(), PollOutcome::NotFound);
    // An unclaimed certificate and an unpolled denial lapse with the pickup TTL.
    s.put_issued(&issued).unwrap();
    s.put_denied(&denied).unwrap();
    assert!(s.prune(now + 100_000).unwrap().is_empty());
    let pruned = s.prune(now + 20 + 120_000).unwrap();
    assert_eq!(pruned.issued, vec![issued]);
    assert_eq!(pruned.denied, vec![denied]);
    assert!(s.list_issued().unwrap().is_empty());
    assert!(s.list_denied().unwrap().is_empty());
}

#[test]
fn rule_block_is_appended_then_replaced_in_place() {
    let p = "wrap://agent/ws-01";
    let body = default_rule_body(p);
    assert!(body.starts_with("[[rule]]\n"));
    assert!(body.contains(&format!("principal      = \"{p}\"")));
    assert!(body.contains("\\cmd.exe'"));
    assert!(body.contains("read_roots     = []"));
    assert!(!body.contains("run_as"), "profile defaults apply");
    check_body(&body, p).unwrap();
    assert!(check_body(&body, "wrap://agent/other").is_err());
    assert!(check_body(
        "[[rule]]\nprincipal = \"wrap://agent/ws-01\"\nbogus = 1\n",
        p
    )
    .is_err());

    // Empty policy: just the block.
    let first = insert_rule_block("", p, &body).unwrap();
    assert!(!first.replaced);
    assert!(first.shadowed_by.is_empty());
    assert!(first.text.starts_with(&begin_marker(p)));
    assert!(first.text.ends_with(&format!("{}\n", end_marker(p))));
    assert_eq!(check_rule_count(&first.text), 1);

    // Existing policy with a matching glob first: appended, warned.
    let existing = "[defaults]\nenv_allow = [\"WRAP_*\"]\n\n[[rule]]\nprincipal = \"wrap://agent/*\"\nallowed_verbs = [\"hello\"]";
    let second = insert_rule_block(existing, p, &body).unwrap();
    assert!(!second.replaced);
    assert_eq!(second.shadowed_by, vec!["wrap://agent/*".to_owned()]);
    assert!(second.text.starts_with(existing));
    assert!(second.text.contains("\n\n# wrapd pair"));
    assert_eq!(check_rule_count(&second.text), 2);

    // Replacing keeps the position and the text after the block.
    let mut with_tail = second.text.clone();
    with_tail.push_str("\n[[rule]]\nprincipal = \"wrap://agent/zz\"\n");
    let body2 = body.replace("read_roots     = []", "read_roots     = ['C:\\ci']");
    let third = insert_rule_block(&with_tail, p, &body2).unwrap();
    assert!(third.replaced);
    assert_eq!(third.shadowed_by, vec!["wrap://agent/*".to_owned()]);
    assert_eq!(third.text.matches(&begin_marker(p)).count(), 1);
    assert!(third.text.contains("['C:\\ci']"));
    assert!(!third.text.contains("read_roots     = []"));
    assert!(third.text.ends_with("principal = \"wrap://agent/zz\"\n"));
    assert_eq!(check_rule_count(&third.text), 3);
    // A rule for another principal keeps its own block.
    let fourth = insert_rule_block(
        &third.text,
        "wrap://agent/ws-02",
        &default_rule_body("wrap://agent/ws-02"),
    )
    .unwrap();
    assert!(!fourth.replaced);
    assert_eq!(fourth.text.matches("# wrapd pair:").count(), 4);
    // A begin marker without its end is refused.
    assert!(insert_rule_block(&format!("{}\n[[rule]]\n", begin_marker(p)), p, &body).is_err());
    // CRLF files keep working.
    let crlf = third.text.replace('\n', "\r\n");
    let fifth = insert_rule_block(&crlf, p, &body).unwrap();
    assert!(fifth.replaced);
    assert_eq!(check_rule_count(&fifth.text), 3);
}

fn check_rule_count(text: &str) -> usize {
    let table: toml::Table = toml::from_str(text).unwrap();
    table
        .get("rule")
        .and_then(|r| r.as_array())
        .map_or(0, Vec::len)
}

#[test]
fn rule_file_bodies_get_the_principal_overwritten() {
    let p = "wrap://agent/ws-01";
    // Bare fields.
    let bare = "principal = \"wrap://agent/*\"\nallowed_verbs = [\"hello\", \"goodbye\"]\n[limits]\nmax_inflight = 2\n";
    let body = body_from_rule_file(bare, p).unwrap();
    assert!(body.contains("[[rule]]"));
    assert!(body.contains("principal = \"wrap://agent/ws-01\""));
    assert!(body.contains("[rule.limits]"));
    check_body(&body, p).unwrap();
    // One [[rule]].
    let one = "[[rule]]\nprincipal = \"x\"\nallowed_verbs = [\"hello\"]\n";
    check_body(&body_from_rule_file(one, p).unwrap(), p).unwrap();
    // Two rules, unknown field, not TOML.
    assert!(
        body_from_rule_file("[[rule]]\nprincipal=\"a\"\n[[rule]]\nprincipal=\"b\"\n", p).is_err()
    );
    assert!(body_from_rule_file("allowed_verbs = [\"hello\"]\nbogus = 1\n", p).is_err());
    assert!(body_from_rule_file("= =", p).is_err());
}

#[test]
fn approve_and_deny_round_trip_through_the_store_and_policy() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let pki = crate::cert::generate_test_pki(&dir.path().join("pki")).unwrap();
    let s = store(&data, 4);
    let (key, c1) = csr("ws-01");
    let (_, c2) = csr("ws-02");
    let now = wrap_proto::time::now_ms();
    s.submit(request("ws-01", "TOKEN-ONE", &c1, 1), now)
        .unwrap();
    let b = s
        .submit(request("ws-02", "TOKEN-TWO", &c2, 2), now)
        .unwrap()
        .record()
        .clone();
    std::fs::write(
        data.join("policy.toml"),
        "[[rule]]\nprincipal = \"wrap://agent/ci-*\"\nallowed_verbs = [\"hello\"]\n",
    )
    .unwrap();
    // The CLI takes the [enroll] settings from <data_dir>\wrapd.toml when it is there.
    std::fs::write(
        data.join("wrapd.toml"),
        format!(
            "[host]\nmode = \"listen\"\ndata_dir = '{}'\n[listen]\n[enroll]\nenabled = true\npickup_ttl_ms = 120000\n",
            data.display()
        ),
    )
    .unwrap();
    let opts = opts(&data, &pki.dir);
    // Wrong token: nothing happens.
    assert!(approve("TOKEN-NOPE", &opts).is_err());
    assert_eq!(s.list_pending().unwrap().len(), 2);
    // Right token, any spelling.
    let done = approve("token one", &opts).unwrap();
    assert_eq!(done.leaf.uri.to_string(), "wrap://agent/ws-01");
    assert_eq!(done.leaf.not_after - done.leaf.not_before, 3 * 86_400);
    assert!(done.shadowed_by.is_empty(), "ci-* does not match ws-01");
    assert!(!done.replaced);
    assert_eq!(
        done.policy_path.as_deref(),
        Some(data.join("policy.toml").as_path())
    );
    let policy = std::fs::read_to_string(data.join("policy.toml")).unwrap();
    assert!(policy.contains(&begin_marker("wrap://agent/ws-01")));
    assert_eq!(check_rule_count(&policy), 2);
    // The issued certificate carries the requester's key and is picked up by the token.
    assert_eq!(s.list_pending().unwrap().len(), 1);
    let picked = s.poll(&token_hash("TOKEN-ONE")).unwrap();
    let PollOutcome::Issued(rec) = picked else {
        panic!("{picked:?}")
    };
    assert_eq!(rec.cert_pem, done.leaf.cert_pem);
    assert_eq!(rec.principal, "wrap://agent/ws-01");
    assert_eq!(rec.not_after_ms, done.leaf.not_after * 1000);
    assert_eq!(rec.pickup_expires_ms - rec.issued_ms, 120_000);
    let (_, parsed) = x509_parser::parse_x509_certificate(&done.leaf.cert_der).unwrap();
    assert_eq!(parsed.public_key().raw, key.public_key_der().as_slice());
    assert_eq!(
        s.poll(&token_hash("TOKEN-ONE")).unwrap(),
        PollOutcome::NotFound
    );
    // Approving the same name again is refused before anything is signed or written: the name
    // already has a pairing block (another certificate is in use, or the agent is renewing).
    let (_, c3) = csr("ws-01");
    s.submit(request("ws-01", "TOKEN-THREE", &c3, 3), now)
        .unwrap();
    let with_file = ApproveOptions {
        rule: RuleSource::File(write_rule_file(dir.path())),
        ..opts.clone()
    };
    let before = std::fs::read_to_string(data.join("policy.toml")).unwrap();
    let err = approve("TOKEN-THREE", &with_file).unwrap_err().to_string();
    assert!(
        err.contains("already has a `# wrapd pair: wrap://agent/ws-01` block"),
        "{err}"
    );
    assert_eq!(
        std::fs::read_to_string(data.join("policy.toml")).unwrap(),
        before
    );
    assert!(s.list_issued().unwrap().is_empty());
    // The plan shows the collision without changing anything.
    let plan = super::cli::prepare(
        "TOKEN-THREE",
        &ApproveOptions {
            replace: true,
            ..with_file.clone()
        },
    )
    .unwrap();
    assert!(plan.rule.as_ref().unwrap().placement.replaced);
    assert_eq!(plan.request.name, "ws-01");
    assert_eq!(
        std::fs::read_to_string(data.join("policy.toml")).unwrap(),
        before
    );
    // --replace rewrites the block in place.
    let again = approve(
        "TOKEN-THREE",
        &ApproveOptions {
            replace: true,
            ..with_file
        },
    )
    .unwrap();
    assert!(again.replaced);
    let policy = std::fs::read_to_string(data.join("policy.toml")).unwrap();
    assert_eq!(policy.matches("# wrapd pair:").count(), 2);
    assert!(policy.contains("max_inflight = 2"));
    assert_eq!(check_rule_count(&policy), 2);
    // --no-rule leaves the policy alone; a bad lifetime refuses before touching anything.
    let (_, c4) = csr("ws-04");
    s.submit(request("ws-04", "TOKEN-FOUR", &c4, 4), now)
        .unwrap();
    assert!(approve(
        "TOKEN-FOUR",
        &ApproveOptions {
            days: 31,
            ..opts.clone()
        }
    )
    .is_err());
    let before = std::fs::read_to_string(data.join("policy.toml")).unwrap();
    let quiet = approve(
        "TOKEN-FOUR",
        &ApproveOptions {
            rule: RuleSource::None,
            ..opts.clone()
        },
    )
    .unwrap();
    assert!(quiet.policy_path.is_none());
    assert_eq!(
        std::fs::read_to_string(data.join("policy.toml")).unwrap(),
        before
    );
    // Deny by id, then by token.
    let d = deny(&b.request_id, &data).unwrap();
    assert_eq!(d.request_id, b.request_id);
    assert_eq!(
        s.poll(&token_hash("TOKEN-TWO")).unwrap(),
        PollOutcome::Denied(d)
    );
    let (_, c5) = csr("ws-05");
    s.submit(request("ws-05", "TOKEN-FIVE", &c5, 5), now)
        .unwrap();
    let d5 = deny("token-five", &data).unwrap();
    assert_eq!(d5.name, "ws-05");
    assert!(deny("nothing", &data).is_err());
    assert!(s.list_pending().unwrap().is_empty());
}

fn write_rule_file(dir: &Path) -> std::path::PathBuf {
    let path = dir.join("rule.toml");
    std::fs::write(
        &path,
        "allowed_verbs = [\"hello\", \"execute\", \"goodbye\"]\nexec_allowlist = ['C:\\Windows\\System32\\cmd.exe']\n[limits]\nmax_inflight = 2\n",
    )
    .unwrap();
    path
}

#[test]
fn expired_requests_cannot_be_approved() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let pki = crate::cert::generate_test_pki(&dir.path().join("pki")).unwrap();
    let s = store(&data, 4);
    let (_, c1) = csr("old");
    // Received an hour ago with a 60 s TTL.
    s.submit(
        request("old", "OLD-TOKEN", &c1, 1),
        wrap_proto::time::now_ms() - 3_600_000,
    )
    .unwrap();
    let err = approve(
        "OLD-TOKEN",
        &ApproveOptions {
            rule: RuleSource::None,
            ..opts(&data, &pki.dir)
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("expired"), "{err}");
}

/// Writes `body` as a `--rule` file and approves `token` with it; returns the error text.
fn approve_with_rule(data: &Path, ca: &Path, token: &str, body: &str) -> String {
    let file = data.join("bad-rule.toml");
    std::fs::write(&file, body).unwrap();
    approve(
        token,
        &ApproveOptions {
            rule: RuleSource::File(file),
            ..opts(data, ca)
        },
    )
    .unwrap_err()
    .to_string()
}

#[test]
fn a_rule_the_host_would_refuse_is_never_written_and_no_certificate_is_issued() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let pki = crate::cert::generate_test_pki(&dir.path().join("pki")).unwrap();
    let s = store(&data, 4);
    let (_, c1) = csr("badrule-01");
    s.submit(
        request("badrule-01", "BAD-TOKEN", &c1, 1),
        wrap_proto::time::now_ms(),
    )
    .unwrap();
    let existing = "[[rule]]\nprincipal = \"wrap://agent/ci-07\"\nallowed_verbs = [\"hello\"]\n";
    std::fs::write(data.join("policy.toml"), existing).unwrap();
    let verbs = "allowed_verbs = [\"hello\", \"execute\"]\nread_roots = []\nwrite_roots = []\n";
    // Each is valid TOML of the right shape but refused by the 13.3 / 13.5 model.
    for (body, why) in [
        (
            format!("{verbs}exec_allowlist = ['cmd.exe']\n"),
            "absolute drive-letter path",
        ),
        (format!("{verbs}pin = [\"abc\"]\n"), "fingerprint"),
        (
            format!("{verbs}exec_allowlist = ['C:\\Tools\\**\\x.exe']\n"),
            "recursive globs",
        ),
        (
            "allowed_verbs = [\"hello\"]\nwrite_roots = ['C:\\Tools']\nexec_allowlist = ['C:\\Tools\\x.exe']\n"
                .to_owned(),
            "write root",
        ),
        (
            format!("{verbs}run_as_allowed = [\"runner\"]\ndefault_run_as = \"restricted\"\n"),
            "default_run_as",
        ),
        (format!("{verbs}run_as_allowed = [\"nobody\"]\n"), "run_as"),
        (
            format!("{verbs}exec_allowlist = ['{}\\sessions\\x.exe']\n", data.display()),
            "scratch root",
        ),
    ] {
        let err = approve_with_rule(&data, &pki.dir, "BAD-TOKEN", &body);
        assert!(err.contains("would not load on the host"), "{why}: {err}");
        assert!(err.contains(why), "{why}: {err}");
        assert_eq!(
            std::fs::read_to_string(data.join("policy.toml")).unwrap(),
            existing,
            "{why}: the policy file is untouched"
        );
        assert!(s.list_issued().unwrap().is_empty(), "{why}: nothing issued");
        assert_eq!(s.list_pending().unwrap().len(), 1, "{why}: still pending");
    }
    // A profile-dependent rule: refused when the profile is not known, accepted for it.
    let sys_only = format!("{verbs}default_run_as = \"runner\"\n");
    let err = approve_with_rule(&data, &pki.dir, "BAD-TOKEN", &sys_only);
    assert!(err.contains("profile virtual"), "{err}");
    let file = data.join("sys-rule.toml");
    std::fs::write(&file, &sys_only).unwrap();
    let done = approve(
        "BAD-TOKEN",
        &ApproveOptions {
            rule: RuleSource::File(file),
            profile: Some(wrap_proto::messages::ServiceProfile::System),
            ..opts(&data, &pki.dir)
        },
    )
    .unwrap();
    assert_eq!(done.leaf.uri.to_string(), "wrap://agent/badrule-01");
    // A policy file that does not load now is reported, not made worse.
    let (_, c2) = csr("later-01");
    s.submit(
        request("later-01", "LATER", &c2, 2),
        wrap_proto::time::now_ms(),
    )
    .unwrap();
    let broken = "[[rule]]\nprincipal = \"wrap://agent/x\"\npin = [\"zz\"]\n";
    std::fs::write(data.join("policy.toml"), broken).unwrap();
    let err = approve("LATER", &opts(&data, &pki.dir))
        .unwrap_err()
        .to_string();
    assert!(err.contains("does not load now"), "{err}");
    assert_eq!(
        std::fs::read_to_string(data.join("policy.toml")).unwrap(),
        broken
    );
}

#[test]
fn a_name_an_earlier_rule_matches_is_refused_unless_allowed() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let pki = crate::cert::generate_test_pki(&dir.path().join("pki")).unwrap();
    let s = store(&data, 4);
    let (_, c1) = csr("ci-99");
    s.submit(
        request("ci-99", "CI-TOKEN", &c1, 1),
        wrap_proto::time::now_ms(),
    )
    .unwrap();
    let existing = "[[rule]]\nprincipal = \"wrap://agent/ci-*\"\nallowed_verbs = [\"hello\"]\nread_roots = ['C:\\build']\n";
    std::fs::write(data.join("policy.toml"), existing).unwrap();
    let plan = super::cli::prepare(
        "CI-TOKEN",
        &ApproveOptions {
            allow_shadowed: true,
            ..opts(&data, &pki.dir)
        },
    )
    .unwrap();
    assert_eq!(
        plan.rule.as_ref().unwrap().placement.shadowed_by,
        vec!["wrap://agent/ci-*".to_owned()]
    );
    let err = approve("CI-TOKEN", &opts(&data, &pki.dir))
        .unwrap_err()
        .to_string();
    assert!(err.contains("already matches wrap://agent/ci-99"), "{err}");
    assert!(s.list_issued().unwrap().is_empty());
    assert_eq!(
        std::fs::read_to_string(data.join("policy.toml")).unwrap(),
        existing
    );
    // --no-rule relies on the existing rules and says which one applies.
    let plan = super::cli::prepare(
        "CI-TOKEN",
        &ApproveOptions {
            rule: RuleSource::None,
            ..opts(&data, &pki.dir)
        },
    )
    .unwrap();
    assert_eq!(plan.matching, vec!["wrap://agent/ci-*".to_owned()]);
    let done = approve(
        "CI-TOKEN",
        &ApproveOptions {
            allow_shadowed: true,
            ..opts(&data, &pki.dir)
        },
    )
    .unwrap();
    assert_eq!(done.shadowed_by, vec!["wrap://agent/ci-*".to_owned()]);
}

#[test]
fn a_request_signed_with_a_hash_that_does_not_fit_the_key_is_refused() {
    let (_, good) = csr("ws-01");
    // Swap ecdsa-with-SHA256 (1.2.840.10045.4.3.2) for ecdsa-with-SHA384 (...4.3.3): rcgen
    // would derive a secp384r1 SubjectPublicKeyInfo for the leaf from it.
    let der = rustls_pemfile::csr(&mut good.as_bytes()).unwrap().unwrap();
    let mut bytes = der.as_ref().to_vec();
    let sha256 = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    let at = bytes
        .windows(sha256.len())
        .rposition(|w| w == sha256)
        .unwrap();
    bytes[at + sha256.len() - 1] = 0x03;
    let pem = format!(
        "-----BEGIN CERTIFICATE REQUEST-----\n{}\n-----END CERTIFICATE REQUEST-----\n",
        base64_lines(&bytes)
    );
    let err = crate::cert::inspect_csr(&pem).unwrap_err().to_string();
    assert!(err.contains("signature algorithm"), "{err}");
    assert!(crate::cert::inspect_csr(&good).is_ok());
}

fn base64_lines(bytes: &[u8]) -> String {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
    b64.as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn same_key_enrolls_cannot_drive_a_store_write_per_connect() {
    // Every Created / Replaced outcome is one or two fsync'd audit records (serve.rs); a sender
    // reusing one key with a fresh token per connection gets one replacement per cooldown.
    let dir = tempfile::tempdir().unwrap();
    let s = store_ttl(dir.path(), 16, 900_000);
    let (_, c1) = csr("flood");
    let now = 10_000_000;
    let mut written = 0;
    for i in 0..200 {
        match s.submit(
            request("flood", &format!("TOKEN{i}"), &c1, 1),
            now + i * 100,
        ) {
            Ok(SubmitOutcome::Created(_) | SubmitOutcome::Replaced { .. }) => written += 1,
            Ok(SubmitOutcome::Repeated(_)) => {}
            Err(SubmitError::TooSoon) => {}
            Err(e) => panic!("{e}"),
        }
    }
    // 200 connects over 20 s: the first request only.
    assert_eq!(written, 1);
    assert_eq!(s.list_pending().unwrap().len(), 1);
}

use wrap_proto::messages::ServiceProfile;

fn layout(drives: &[char]) -> HostLayout {
    HostLayout {
        system_root: r"C:\Windows".into(),
        fixed_drives: drives.to_vec(),
        pwsh: Some(r"C:\Program Files\PowerShell\7\pwsh.exe".into()),
        program_data: Some(r"C:\ProgramData".into()),
    }
}

fn rule_of(body: &str) -> toml::Table {
    let t: toml::Table = toml::from_str(body).unwrap();
    t["rule"].as_array().unwrap()[0].as_table().unwrap().clone()
}

fn strings(rule: &toml::Table, key: &str) -> Vec<String> {
    rule[key]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect()
}

fn block_rule(policy: &str, principal: &str) -> toml::Table {
    rule_of(existing_block(policy, principal).unwrap())
}

#[test]
fn full_preset_body_is_the_widest_rule_the_policy_loads() {
    let p = "wrap://agent/ops-01";
    let fp = "ab".repeat(32);
    let body = full_rule_body(
        p,
        std::slice::from_ref(&fp),
        &layout(&['D', 'C', 'C']),
        &["ops".into(), " ops ".into(), "O'Brien".into()],
        true,
    );
    check_body(&body, p).unwrap();
    assert!(body.contains(FULL_PRESET_MARK));
    let rule = rule_of(&body);
    assert_eq!(strings(&rule, "pin"), vec![fp.clone()]);
    assert_eq!(
        strings(&rule, "allowed_verbs"),
        crate::policy::VERBS.to_vec()
    );
    let exec = strings(&rule, "exec_allowlist");
    for e in [
        r"C:\Windows\System32\cmd.exe",
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        r"C:\Program Files\PowerShell\7\pwsh.exe",
        r"C:\Windows\System32\*.exe",
        r"C:\Windows\*.exe",
    ] {
        assert!(exec.contains(&e.to_owned()), "{e}: {exec:?}");
    }
    assert_eq!(strings(&rule, "read_roots"), vec![r"C:\", r"D:\"]);
    // C: holds the allowlisted programs, so it is not a write root (13.5); D: is.
    assert_eq!(
        strings(&rule, "write_roots"),
        vec![r"C:\Users", r"C:\ProgramData", r"D:\"]
    );
    assert_eq!(strings(&rule, "env_allow"), vec!["*"]);
    assert!(!rule.contains_key("env_allow_dangerous"));
    assert_eq!(
        strings(&rule, "run_as_allowed"),
        vec![
            "runner",
            "restricted",
            "service",
            "user:ops",
            "user:O'Brien"
        ]
    );
    for flag in [
        "elevation_allowed",
        "process_scope_all",
        "kill_outside_session",
        "cmdline_in_list",
    ] {
        assert_eq!(rule[flag].as_bool(), Some(true), "{flag}");
    }
    assert!(!rule.contains_key("limits") && !rule.contains_key("audit"));

    // It loads through the host's own checks under both profiles.
    let scratch = r"C:\ProgramData\WRAP\sessions";
    for profile in [ServiceProfile::System, ServiceProfile::Virtual] {
        crate::policy::check_policy_text(&body, profile, true, Some(scratch)).unwrap();
    }
    // The naive widest rule (write on C:\ as well) is exactly what 13.5 refuses.
    let mut t: toml::Table = toml::from_str(&body).unwrap();
    let r = t.get_mut("rule").unwrap().as_array_mut().unwrap()[0]
        .as_table_mut()
        .unwrap();
    let roots = [r"C:\", r"D:\"].map(|x| toml::Value::String(x.to_owned()));
    r.insert("write_roots".into(), toml::Value::Array(roots.to_vec()));
    let naive = toml::to_string(&t).unwrap();
    let err = crate::policy::check_policy_text(&naive, ServiceProfile::System, true, Some(scratch))
        .unwrap_err();
    assert!(err.contains("write root"), "{err}");

    // Without service.allow_service_run_as the rule carries no dormant `service` grant.
    let no_service = rule_of(&full_rule_body(
        p,
        std::slice::from_ref(&fp),
        &layout(&['C']),
        &[],
        false,
    ));
    assert_eq!(
        strings(&no_service, "run_as_allowed"),
        vec!["runner", "restricted"]
    );

    // Windows on D: (a fixed drive list that leaves it out): D: holds the programs, so it is
    // not a bare write root, and C: is.
    let d = HostLayout {
        system_root: r"D:\Windows".into(),
        fixed_drives: vec!['C'],
        pwsh: None,
        program_data: Some(r"D:\ProgramData".into()),
    };
    let rule = rule_of(&full_rule_body(p, std::slice::from_ref(&fp), &d, &[], true));
    assert!(strings(&rule, "exec_allowlist")
        .iter()
        .all(|e| e.starts_with("D:")));
    assert_eq!(strings(&rule, "read_roots"), vec![r"C:\", r"D:\"]);
    assert_eq!(
        strings(&rule, "write_roots"),
        vec![r"C:\", r"D:\Users", r"D:\ProgramData"]
    );

    // Without PowerShell 7 or a second drive.
    let mut l = layout(&['C']);
    l.pwsh = None;
    let rule = rule_of(&full_rule_body(p, std::slice::from_ref(&fp), &l, &[], true));
    assert!(!strings(&rule, "exec_allowlist")
        .iter()
        .any(|e| e.contains("pwsh")));
    assert_eq!(strings(&rule, "read_roots"), vec![r"C:\"]);
    // A path with a quote stays valid TOML.
    let mut q = layout(&['C']);
    q.program_data = Some(r"C:\Data 'shared'".into());
    check_body(
        &full_rule_body(p, std::slice::from_ref(&fp), &q, &[], true),
        p,
    )
    .unwrap();
    // This machine's own layout loads too, and its system drive root is never a write root.
    let mine = HostLayout::current().unwrap();
    let body = full_rule_body(p, &[fp], &mine, &[], true);
    crate::policy::check_policy_text(&body, ServiceProfile::System, true, None).unwrap();
    let sys_drive = format!("{}\\", &mine.system_root[..2]);
    assert!(!strings(&rule_of(&body), "write_roots")
        .iter()
        .any(|w| w.eq_ignore_ascii_case(&sys_drive)));
}

#[test]
fn repin_adds_the_new_fp_and_keeps_the_block() {
    let old = "aa".repeat(32);
    let new = "bb".repeat(32);
    let block = format!(
        "[[rule]]\n# hand edit: no file writes\nprincipal = \"wrap://agent/x\"\npin = [\"{old}\"]  # first certificate\nallowed_verbs = [\"hello\"]\nelevation_allowed = false\n"
    );
    let body = repin_body(&block, &new).unwrap();
    let rule = rule_of(&body);
    assert_eq!(strings(&rule, "pin"), vec![old.clone(), new.clone()]);
    assert_eq!(rule["elevation_allowed"].as_bool(), Some(false));
    assert!(body.contains("# hand edit: no file writes"), "{body}");
    assert!(body.contains("# first certificate"), "{body}");
    // Twice is the same as once.
    assert_eq!(repin_body(&body, &new).unwrap(), body);
    // A block without a pin admits any certificate already: nothing to re-pin.
    let open = "[[rule]]\nprincipal = \"wrap://agent/x\"\nallowed_verbs = [\"hello\"]\n";
    assert!(repin_body(open, &new).unwrap_err().contains("no pin"));
    let empty = "[[rule]]\nprincipal = \"wrap://agent/x\"\npin = []\n";
    assert!(repin_body(empty, &new).is_err());
}

#[test]
fn approve_with_the_full_preset_pins_the_issued_certificate() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let pki = crate::cert::generate_test_pki(&dir.path().join("pki")).unwrap();
    let s = store(&data, 8);
    let now = wrap_proto::time::now_ms();
    let (_, c1) = csr("ops-01");
    s.submit(request("ops-01", "FULL-ONE", &c1, 1), now)
        .unwrap();
    let existing = "[[rule]]\nprincipal = \"wrap://agent/ci-07\"\nallowed_verbs = [\"hello\"]\n";
    std::fs::write(data.join("policy.toml"), existing).unwrap();
    let full = |users: Vec<String>| RuleSource::Full {
        run_as_users: users,
        layout: layout(&['C', 'E']),
    };

    // --run-as-user values are checked before anything happens.
    for bad in ["user:ops", "a:b", " ", "x\ny"] {
        let err = approve(
            "FULL-ONE",
            &ApproveOptions {
                rule: full(vec![bad.into()]),
                ..opts(&data, &pki.dir)
            },
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("--run-as-user"), "{bad:?}: {err}");
    }
    assert_eq!(
        std::fs::read_to_string(data.join("policy.toml")).unwrap(),
        existing
    );

    // The plan holds the checked body; nothing is written yet.
    let o = ApproveOptions {
        rule: full(vec!["ops".into()]),
        ..opts(&data, &pki.dir)
    };
    let plan = super::cli::prepare("FULL-ONE", &o).unwrap();
    let rp = plan.rule.as_ref().unwrap();
    assert!(matches!(
        rp.finish,
        super::cli::Finish::Full {
            include_service: false,
            ..
        }
    ));
    assert!(rp.body.contains(PIN_PLACEHOLDER));
    assert_eq!(
        std::fs::read_to_string(data.join("policy.toml")).unwrap(),
        existing
    );

    let done = super::cli::commit(plan, &o).unwrap();
    let policy = std::fs::read_to_string(data.join("policy.toml")).unwrap();
    assert!(!policy.contains(PIN_PLACEHOLDER), "{policy}");
    assert!(
        policy.starts_with(existing),
        "the earlier rule is untouched"
    );
    let p = "wrap://agent/ops-01";
    assert_eq!(
        existing_block_pins(&policy, p),
        Some(vec![done.leaf.fp.clone()])
    );
    let rule = block_rule(&policy, p);
    assert_eq!(strings(&rule, "read_roots"), vec![r"C:\", r"E:\"]);
    // No wrapd.toml: service.allow_service_run_as is off, so `service` is left out.
    assert_eq!(
        strings(&rule, "run_as_allowed"),
        vec!["runner", "restricted", "user:ops"]
    );
    for profile in [ServiceProfile::System, ServiceProfile::Virtual] {
        crate::policy::check_policy_text(&policy, profile, false, None).unwrap();
    }
    assert_eq!(check_rule_count(&policy), 2);

    // The operator narrows the block by hand.
    let narrowed = policy.replace(
        "elevation_allowed    = true",
        "elevation_allowed    = false",
    );
    assert_ne!(narrowed, policy);
    std::fs::write(data.join("policy.toml"), &narrowed).unwrap();

    // The agent renews: a plain approval is refused and points at --repin, not at a preset.
    let (_, c2) = csr("ops-01");
    s.submit(request("ops-01", "FULL-TWO", &c2, 2), now)
        .unwrap();
    let err = approve("FULL-TWO", &opts(&data, &pki.dir))
        .unwrap_err()
        .to_string();
    assert!(err.contains("--repin"), "{err}");
    // --no-rule would keep a block that refuses the new certificate: the plan says so.
    let keep = ApproveOptions {
        rule: RuleSource::None,
        ..opts(&data, &pki.dir)
    };
    let plan = super::cli::prepare("FULL-TWO", &keep).unwrap();
    assert_eq!(plan.kept_pins, vec![done.leaf.fp.clone()]);
    // --repin keeps the old pin and the operator's edit and adds the new certificate.
    let renewed = approve(
        "FULL-TWO",
        &ApproveOptions {
            rule: RuleSource::Repin,
            ..opts(&data, &pki.dir)
        },
    )
    .unwrap();
    assert!(renewed.replaced);
    assert!(renewed.dropped_pins.is_empty());
    let policy = std::fs::read_to_string(data.join("policy.toml")).unwrap();
    assert_eq!(
        existing_block_pins(&policy, p),
        Some(vec![done.leaf.fp.clone(), renewed.leaf.fp.clone()])
    );
    assert_eq!(
        block_rule(&policy, p)["elevation_allowed"].as_bool(),
        Some(false)
    );
    assert!(policy.contains(FULL_PRESET_MARK));
    assert_eq!(check_rule_count(&policy), 2);

    // --replace --preset full rewrites the block, drops the old pins and says which.
    let (_, c3) = csr("ops-01");
    s.submit(request("ops-01", "FULL-THREE", &c3, 3), now)
        .unwrap();
    let replaced = approve(
        "FULL-THREE",
        &ApproveOptions {
            replace: true,
            rule: full(Vec::new()),
            ..opts(&data, &pki.dir)
        },
    )
    .unwrap();
    assert_eq!(
        replaced.dropped_pins,
        vec![done.leaf.fp.clone(), renewed.leaf.fp.clone()]
    );
    let policy = std::fs::read_to_string(data.join("policy.toml")).unwrap();
    assert_eq!(
        existing_block_pins(&policy, p),
        Some(vec![replaced.leaf.fp.clone()])
    );
    assert_eq!(
        block_rule(&policy, p)["elevation_allowed"].as_bool(),
        Some(true)
    );

    // --repin without a pinned block for the name is refused before anything happens.
    let (_, c4) = csr("plain-01");
    s.submit(request("plain-01", "PLAIN", &c4, 4), now).unwrap();
    let err = approve(
        "PLAIN",
        &ApproveOptions {
            rule: RuleSource::Repin,
            ..opts(&data, &pki.dir)
        },
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("no complete"), "{err}");
    // The default stays the narrow starting rule.
    let plain = approve("PLAIN", &opts(&data, &pki.dir)).unwrap();
    assert_eq!(
        plain.rule_body.as_deref(),
        Some(default_rule_body("wrap://agent/plain-01").as_str())
    );
    // A hand-pinned narrow block: the hint offers --repin and never the full preset.
    let hand = std::fs::read_to_string(data.join("policy.toml"))
        .unwrap()
        .replace(
            "principal      = \"wrap://agent/plain-01\"\n",
            &format!(
                "principal      = \"wrap://agent/plain-01\"\npin = [\"{}\"]\n",
                plain.leaf.fp
            ),
        );
    std::fs::write(data.join("policy.toml"), &hand).unwrap();
    let (_, c5) = csr("plain-01");
    s.submit(request("plain-01", "PLAIN-TWO", &c5, 5), now)
        .unwrap();
    let err = approve("PLAIN-TWO", &opts(&data, &pki.dir))
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("--repin") && !err.contains("--preset full"),
        "{err}"
    );
}

#[test]
fn a_name_equal_to_the_pin_placeholder_is_pinned_correctly() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let pki = crate::cert::generate_test_pki(&dir.path().join("pki")).unwrap();
    let s = store(&data, 4);
    let name = PIN_PLACEHOLDER; // 64 zeros: a valid agent name (5.3) the requester may choose
    let (_, c1) = csr(name);
    s.submit(request(name, "ZEROS", &c1, 1), wrap_proto::time::now_ms())
        .unwrap();
    let done = approve(
        "ZEROS",
        &ApproveOptions {
            rule: RuleSource::Full {
                run_as_users: Vec::new(),
                layout: layout(&['C']),
            },
            ..opts(&data, &pki.dir)
        },
    )
    .unwrap();
    let principal = format!("wrap://agent/{name}");
    let policy = std::fs::read_to_string(data.join("policy.toml")).unwrap();
    let rule = block_rule(&policy, &principal);
    assert_eq!(rule["principal"].as_str(), Some(principal.as_str()));
    assert_eq!(strings(&rule, "pin"), vec![done.leaf.fp.clone()]);
}

#[test]
fn no_rule_warns_only_when_the_pinned_block_decides() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let pki = crate::cert::generate_test_pki(&dir.path().join("pki")).unwrap();
    let s = store(&data, 4);
    let p = "wrap://agent/ops-02";
    let pinned = format!(
        "{}\n[[rule]]\nprincipal = \"{p}\"\npin = [\"{}\"]\nallowed_verbs = [\"hello\"]\n{}\n",
        begin_marker(p),
        "cd".repeat(32),
        end_marker(p)
    );
    std::fs::write(data.join("policy.toml"), &pinned).unwrap();
    let (_, c1) = csr("ops-02");
    s.submit(
        request("ops-02", "NR-ONE", &c1, 1),
        wrap_proto::time::now_ms(),
    )
    .unwrap();
    let keep = ApproveOptions {
        rule: RuleSource::None,
        ..opts(&data, &pki.dir)
    };
    let done = approve("NR-ONE", &keep).unwrap();
    assert_eq!(done.kept_pins, vec!["cd".repeat(32)]);
    // An earlier unpinned rule decides instead: no warning.
    let shadowed = format!(
        "[[rule]]\nprincipal = \"wrap://agent/ops-*\"\nallowed_verbs = [\"hello\"]\n\n{pinned}"
    );
    std::fs::write(data.join("policy.toml"), &shadowed).unwrap();
    let (_, c2) = csr("ops-02");
    s.submit(
        request("ops-02", "NR-TWO", &c2, 2),
        wrap_proto::time::now_ms(),
    )
    .unwrap();
    let done = approve("NR-TWO", &keep).unwrap();
    assert!(done.kept_pins.is_empty());
    assert_eq!(
        done.matching.first().map(String::as_str),
        Some("wrap://agent/ops-*")
    );
}
