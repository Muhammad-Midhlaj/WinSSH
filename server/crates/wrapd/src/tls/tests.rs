use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, DistinguishedName,
    DnType, ExtendedKeyUsagePurpose, IsCa, KeyIdMethod, KeyPair, KeyUsagePurpose,
    RevokedCertParams, SanType, SerialNumber,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::server::danger::ClientCertVerifier;
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use time::OffsetDateTime;
use wrap_proto::envelope::ErrorCode;
use wrap_proto::fingerprint::fp_of_der;

use super::verifier::{CrlGate, DeferredSet, VerifierSettings};
use super::*;
use crate::config::{RelayCfg, TlsCfg};

const HOUR: i64 = 3_600;
const DAY: i64 = 86_400;

struct Ca {
    cert: rcgen::Certificate,
    key: KeyPair,
}

fn dn(cn: &str, ou: Option<&str>) -> DistinguishedName {
    let mut d = DistinguishedName::new();
    d.push(DnType::OrganizationName, "Example");
    if let Some(ou) = ou {
        d.push(DnType::OrganizationalUnitName, ou);
    }
    d.push(DnType::CommonName, cn);
    d
}

fn root() -> Ca {
    let key = KeyPair::generate().unwrap();
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.distinguished_name = dn("Test WRAP Root CA", None);
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    Ca {
        cert: p.self_signed(&key).unwrap(),
        key,
    }
}

fn intermediate(root: &Ca, cn: &str) -> Ca {
    let key = KeyPair::generate().unwrap();
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.distinguished_name = dn(cn, None);
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    Ca {
        cert: p.signed_by(&key, &root.cert, &root.key).unwrap(),
        key,
    }
}

struct Leaf {
    cert: rcgen::Certificate,
    key: KeyPair,
}

impl Leaf {
    fn der(&self) -> CertificateDer<'static> {
        self.cert.der().clone()
    }
    fn key_der(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::try_from(self.key.serialize_der()).unwrap()
    }
}

fn now_s() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

fn at(secs: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(secs).unwrap()
}

#[allow(clippy::too_many_arguments)]
fn leaf_with(
    issuer: &Ca,
    cn: &str,
    ou: &str,
    uris: &[&str],
    ekus: Vec<ExtendedKeyUsagePurpose>,
    nb: i64,
    na: i64,
    serial: u8,
) -> Leaf {
    let key = KeyPair::generate().unwrap();
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.distinguished_name = dn(cn, Some(ou));
    p.subject_alt_names = uris
        .iter()
        .map(|u| SanType::URI((*u).try_into().unwrap()))
        .collect();
    p.extended_key_usages = ekus;
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.not_before = at(nb);
    p.not_after = at(na);
    p.serial_number = Some(SerialNumber::from(vec![0x42, serial]));
    Leaf {
        cert: p.signed_by(&key, &issuer.cert, &issuer.key).unwrap(),
        key,
    }
}

fn agent(issuer: &Ca, name: &str, serial: u8) -> Leaf {
    let n = now_s();
    leaf_with(
        issuer,
        name,
        "Agents",
        &[&format!("wrap://agent/{name}")],
        vec![ExtendedKeyUsagePurpose::ClientAuth],
        n - HOUR,
        n + 7 * DAY,
        serial,
    )
}

fn host_leaf(issuer: &Ca, name: &str, serial: u8) -> Leaf {
    let n = now_s();
    leaf_with(
        issuer,
        name,
        "Hosts",
        &[&format!("wrap://host/{name}")],
        vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ],
        n - HOUR,
        n + 90 * DAY,
        serial,
    )
}

fn crl_of(
    issuer: &Ca,
    revoked: &[u8],
    this_update: i64,
    next_update: i64,
) -> rcgen::CertificateRevocationList {
    CertificateRevocationListParams {
        this_update: at(this_update),
        next_update: at(next_update),
        crl_number: SerialNumber::from(vec![1]),
        issuing_distribution_point: None,
        revoked_certs: revoked
            .iter()
            .map(|s| RevokedCertParams {
                serial_number: SerialNumber::from(vec![0x42, *s]),
                revocation_time: at(this_update),
                reason_code: None,
                invalidity_date: None,
            })
            .collect(),
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(&issuer.cert, &issuer.key)
    .unwrap()
}

/// A whole deployment PKI written to a temp dir.
struct Pki {
    dir: tempfile::TempDir,
    root: Ca,
    agents_ca: Ca,
    hosts_ca: Ca,
    relays_ca: Ca,
    host: Leaf,
}

impl Pki {
    fn new() -> Pki {
        let root = root();
        let agents_ca = intermediate(&root, "WRAP Agents CA");
        let hosts_ca = intermediate(&root, "WRAP Hosts CA");
        let relays_ca = intermediate(&root, "WRAP Relays CA");
        let host = host_leaf(&hosts_ca, "h1", 1);
        let pki = Pki {
            dir: tempfile::tempdir().unwrap(),
            root,
            agents_ca,
            hosts_ca,
            relays_ca,
            host,
        };
        pki.write_host(&pki.host);
        std::fs::write(pki.path("agents-ca.crt"), pki.agents_ca.cert.pem()).unwrap();
        std::fs::write(pki.path("relays-ca.crt"), pki.relays_ca.cert.pem()).unwrap();
        std::fs::write(pki.path("root.crt"), pki.root.cert.pem()).unwrap();
        pki
    }

    fn path(&self, name: &str) -> std::path::PathBuf {
        self.dir.path().join(name)
    }

    fn write_host(&self, leaf: &Leaf) {
        std::fs::write(
            self.path("host.crt"),
            format!("{}{}", leaf.cert.pem(), self.hosts_ca.cert.pem()),
        )
        .unwrap();
        std::fs::write(self.path("host.key"), leaf.key.serialize_pem()).unwrap();
    }

    fn cfg(&self, crl: bool) -> TlsCfg {
        TlsCfg {
            host_cert: self.path("host.crt"),
            host_key: self.path("host.key"),
            agents_ca: self.path("agents-ca.crt"),
            relays_ca: Some(self.path("relays-ca.crt")),
            root: Some(self.path("root.crt")),
            agents_crl: crl.then(|| self.path("agents.crl")),
            ..TlsCfg::default()
        }
    }
}

type CrlRecords = Arc<Mutex<Vec<CrlLoadRecord>>>;

fn sink() -> (CrlRecords, Arc<dyn CrlAuditSink>) {
    let recs: CrlRecords = Arc::default();
    let r = Arc::clone(&recs);
    (
        recs,
        Arc::new(move |rec: &CrlLoadRecord| r.lock().push(rec.clone())),
    )
}

/// Client-side verifier that accepts any host certificate (the agent's 5.6 recipe is not under
/// test here).
#[derive(Debug)]
struct AcceptAny(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn agent_client(leaf: &Leaf) -> tokio_rustls::TlsConnector {
    let p = provider();
    let cfg = ClientConfig::builder_with_provider(Arc::clone(&p))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny(p)))
        .with_client_auth_cert(vec![leaf.der()], leaf.key_der())
        .unwrap();
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
}

/// Runs an inner handshake: returns the server-side result (identity or the auth_fail reason).
async fn handshake(
    state: &TlsState,
    leaf: &Leaf,
) -> Result<Result<PeerIdentity, ErrorObject>, String> {
    let (c, s) = tokio::io::duplex(64 * 1024);
    let acceptor = state.acceptor();
    let connector = agent_client(leaf);
    let server = tokio::spawn(async move { acceptor.accept(s).await });
    let client = connector
        .connect(ServerName::try_from("h1").unwrap(), c)
        .await;
    let server = server.await.unwrap();
    match server {
        Ok(stream) => {
            assert!(client.is_ok());
            Ok(state.peer_identity(stream.get_ref().1))
        }
        Err(e) => {
            let reason = e
                .get_ref()
                .and_then(|i| i.downcast_ref::<rustls::Error>())
                .map_or("io", auth_fail_reason);
            Err(reason.to_owned())
        }
    }
}

fn verifier_for(
    pki: &Pki,
    gate: CrlGate,
    crl: Option<&rcgen::CertificateRevocationList>,
) -> (WrapClientVerifier, Arc<DeferredSet>) {
    let mut roots = RootCertStore::empty();
    roots.add(pki.agents_ca.cert.der().clone()).unwrap();
    let mut b = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider());
    if let Some(c) = crl {
        b = b.with_crls(vec![c.der().clone()]);
    }
    let deferred = Arc::new(DeferredSet::new(Duration::from_secs(60)));
    let v = WrapClientVerifier::new(
        Some(b.build().unwrap()),
        None,
        Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        gate,
        VerifierSettings {
            notbefore_tolerance_ms: 300_000,
            crl_max_staleness_ms: 86_400_000,
            agent_max_lifetime_days: 30,
            client_auth_mandatory: true,
        },
        Arc::clone(&deferred),
    );
    (v, deferred)
}

fn t(secs: i64) -> UnixTime {
    UnixTime::since_unix_epoch(Duration::from_secs(u64::try_from(secs).unwrap()))
}

fn reason(r: Result<rustls::server::danger::ClientCertVerified, rustls::Error>) -> &'static str {
    match r {
        Ok(_) => "ok",
        Err(e) => auth_fail_reason(&e),
    }
}

#[test]
fn verifier_time_rules_of_5_5() {
    let pki = Pki::new();
    let (v, deferred) = verifier_for(&pki, CrlGate::NotConfigured, None);
    let n = now_s();
    let a = leaf_with(
        &pki.agents_ca,
        "a",
        "Agents",
        &["wrap://agent/a"],
        vec![ExtendedKeyUsagePurpose::ClientAuth],
        n,
        n + 7 * DAY,
        1,
    );
    let fp = fp_of_der(a.der().as_ref());
    assert_eq!(
        reason(v.verify_client_cert(&a.der(), &[], t(n + HOUR))),
        "ok"
    );
    // notBefore tolerance: 200 s early is fine and not deferred.
    assert_eq!(
        reason(v.verify_client_cert(&a.der(), &[], t(n - 200))),
        "ok"
    );
    assert!(!deferred.contains(&fp));
    // One hour early: beyond the tolerance, within the 24 h deferral.
    assert_eq!(
        reason(v.verify_client_cert(&a.der(), &[], t(n - HOUR))),
        "ok"
    );
    assert!(deferred.contains(&fp));
    // Two days early / late: refused at the handshake with cert_time.
    assert_eq!(
        reason(v.verify_client_cert(&a.der(), &[], t(n - 2 * DAY))),
        "cert_time"
    );
    assert_eq!(
        reason(v.verify_client_cert(&a.der(), &[], t(n + 9 * DAY))),
        "cert_time"
    );
    // One hour after notAfter: deferred.
    let b = leaf_with(
        &pki.agents_ca,
        "b",
        "Agents",
        &["wrap://agent/b"],
        vec![ExtendedKeyUsagePurpose::ClientAuth],
        n - 2 * DAY,
        n - HOUR,
        2,
    );
    assert_eq!(reason(v.verify_client_cert(&b.der(), &[], t(n))), "ok");
    assert!(deferred.contains(&fp_of_der(b.der().as_ref())));
}

#[test]
fn verifier_lifetime_chain_and_eku() {
    let pki = Pki::new();
    let (v, _) = verifier_for(&pki, CrlGate::NotConfigured, None);
    let n = now_s();
    let long = leaf_with(
        &pki.agents_ca,
        "l",
        "Agents",
        &["wrap://agent/l"],
        vec![ExtendedKeyUsagePurpose::ClientAuth],
        n - HOUR,
        n + 31 * DAY,
        3,
    );
    assert_eq!(
        reason(v.verify_client_cert(&long.der(), &[], t(n))),
        "lifetime"
    );
    let exact = leaf_with(
        &pki.agents_ca,
        "e",
        "Agents",
        &["wrap://agent/e"],
        vec![ExtendedKeyUsagePurpose::ClientAuth],
        n - HOUR,
        n - HOUR + 30 * DAY,
        4,
    );
    assert_eq!(reason(v.verify_client_cert(&exact.der(), &[], t(n))), "ok");
    // A host leaf (Hosts-CA) never satisfies the agent verifier.
    assert_eq!(
        reason(v.verify_client_cert(&pki.host.der(), &[], t(n))),
        "chain"
    );
    // serverAuth-only leaf from Agents-CA: wrong EKU.
    let srv = leaf_with(
        &pki.agents_ca,
        "s",
        "Agents",
        &["wrap://agent/s"],
        vec![ExtendedKeyUsagePurpose::ServerAuth],
        n - HOUR,
        n + DAY,
        5,
    );
    assert_eq!(reason(v.verify_client_cert(&srv.der(), &[], t(n))), "chain");
}

#[test]
fn verifier_crl_gate_and_revocation() {
    let pki = Pki::new();
    let n = now_s();
    let good = agent(&pki.agents_ca, "good", 10);
    let bad = agent(&pki.agents_ca, "bad", 11);
    let (missing, _) = verifier_for(&pki, CrlGate::Missing, None);
    assert_eq!(
        reason(missing.verify_client_cert(&good.der(), &[], t(n))),
        "crl_stale"
    );

    let crl = crl_of(&pki.agents_ca, &[11], n - HOUR, n + DAY);
    let next_ms = (n + DAY) * 1000;
    let (v, _) = verifier_for(
        &pki,
        CrlGate::Loaded {
            next_update_ms: Some(next_ms),
        },
        Some(&crl),
    );
    assert_eq!(reason(v.verify_client_cert(&good.der(), &[], t(n))), "ok");
    assert_eq!(
        reason(v.verify_client_cert(&bad.der(), &[], t(n))),
        "revoked"
    );
    // Past nextUpdate but within the 24 h staleness allowance: still accepted.
    assert_eq!(
        reason(v.verify_client_cert(&good.der(), &[], t(n + DAY + 23 * HOUR))),
        "ok"
    );
    // Beyond it: every handshake is refused.
    assert_eq!(
        reason(v.verify_client_cert(&good.der(), &[], t(n + DAY + 25 * HOUR))),
        "crl_stale"
    );
}

#[test]
fn crl_loading_checks_signature_issuer_and_this_update() {
    let pki = Pki::new();
    let p = provider();
    let n = now_s();
    let cas = vec![pki.agents_ca.cert.der().clone()];
    let crl = crl_of(&pki.agents_ca, &[7, 8], n - HOUR, n + DAY);
    let pem = pki.path("a.crl");
    std::fs::write(&pem, crl.pem().unwrap()).unwrap();
    let der = pki.path("b.crl");
    std::fs::write(&der, crl.der().as_ref()).unwrap();
    for path in [&pem, &der] {
        let l = crl::load_crl(path, &cas, &p, n * 1000, 300_000).unwrap();
        assert_eq!(l.revoked.len(), 2);
        assert_eq!(l.next_update_ms, Some((n + DAY) * 1000));
        assert_eq!(l.this_update_ms, (n - HOUR) * 1000);
    }
    // Issued by another CA.
    let other = crl_of(&pki.hosts_ca, &[], n - HOUR, n + DAY);
    std::fs::write(&der, other.der().as_ref()).unwrap();
    assert!(crl::load_crl(&der, &cas, &p, n * 1000, 300_000)
        .unwrap_err()
        .contains("not issued"));
    // Same issuer name, different key: the signature does not verify.
    let impostor = intermediate(&pki.root, "WRAP Agents CA");
    let forged = crl_of(&impostor, &[], n - HOUR, n + DAY);
    std::fs::write(&der, forged.der().as_ref()).unwrap();
    assert!(crl::load_crl(&der, &cas, &p, n * 1000, 300_000)
        .unwrap_err()
        .contains("signature"));
    // thisUpdate too far in the future.
    let future = crl_of(&pki.agents_ca, &[], n + HOUR, n + DAY);
    std::fs::write(&der, future.der().as_ref()).unwrap();
    assert!(crl::load_crl(&der, &cas, &p, n * 1000, 300_000)
        .unwrap_err()
        .contains("future"));
    assert!(crl::load_crl(&der, &cas, &p, n * 1000, 2 * 3_600_000).is_ok());
    // Garbage and missing files.
    std::fs::write(&der, b"not a crl").unwrap();
    assert!(crl::load_crl(&der, &cas, &p, n * 1000, 0).is_err());
    assert!(crl::load_crl(&pki.path("absent.crl"), &cas, &p, n * 1000, 0).is_err());
}

#[tokio::test]
async fn handshake_and_peer_identity() {
    let pki = Pki::new();
    let (recs, audit) = sink();
    let state = TlsState::new(&pki.cfg(false), audit).unwrap();
    assert!(recs.lock().is_empty());
    let id = state.host_identity();
    assert_eq!(id.uri.to_string(), "wrap://host/h1");
    assert_eq!(id.name, "h1");
    assert_eq!(id.fp, fp_of_der(pki.host.der().as_ref()));
    assert_eq!(
        state.server_config().alpn_protocols,
        vec![ALPN_WRAP_1.to_vec()]
    );

    let a = agent(&pki.agents_ca, "ci-07", 20);
    let peer = handshake(&state, &a).await.unwrap().unwrap();
    assert_eq!(peer.principal.uri.to_string(), "wrap://agent/ci-07");
    assert_eq!(peer.principal.fp, fp_of_der(a.der().as_ref()));
    assert_eq!(peer.principal.subject, "CN=ci-07,OU=Agents,O=Example");
    assert!(!peer.cert_time_invalid);
    assert_eq!(peer.tls_version, "1.3");
    assert!(peer.cipher.starts_with("TLS13_"), "{}", peer.cipher);

    // No wrap:// SAN, two SANs, or a host-class SAN: handshake succeeds, identity fails no_san.
    let n = now_s();
    for (i, uris) in [
        vec![],
        vec!["wrap://agent/x", "wrap://agent/y"],
        vec!["wrap://host/x"],
    ]
    .into_iter()
    .enumerate()
    {
        let l = leaf_with(
            &pki.agents_ca,
            "x",
            "Agents",
            &uris,
            vec![ExtendedKeyUsagePurpose::ClientAuth],
            n - HOUR,
            n + DAY,
            30 + i as u8,
        );
        let err = handshake(&state, &l).await.unwrap().unwrap_err();
        assert_eq!(err.code, ErrorCode::AuthFailed);
        assert_eq!(err.details.unwrap()["reason"], "no_san");
    }

    // A certificate one hour from validity: accepted, marked cert_time_invalid.
    let early = leaf_with(
        &pki.agents_ca,
        "early",
        "Agents",
        &["wrap://agent/early"],
        vec![ExtendedKeyUsagePurpose::ClientAuth],
        n + HOUR,
        n + DAY,
        40,
    );
    let peer = handshake(&state, &early).await.unwrap().unwrap();
    assert!(peer.cert_time_invalid);

    // Lifetime and chain failures abort the handshake with the right reason.
    let long = leaf_with(
        &pki.agents_ca,
        "long",
        "Agents",
        &["wrap://agent/long"],
        vec![ExtendedKeyUsagePurpose::ClientAuth],
        n - HOUR,
        n + 40 * DAY,
        41,
    );
    assert_eq!(handshake(&state, &long).await.unwrap_err(), "lifetime");
    let foreign = agent(&pki.hosts_ca, "foreign", 42);
    assert_eq!(handshake(&state, &foreign).await.unwrap_err(), "chain");
}

#[tokio::test]
async fn tls13_floor_refuses_tls12() {
    let pki = Pki::new();
    let mut cfg = pki.cfg(false);
    cfg.min_version = crate::config::TlsVersion::V1_3;
    let state = TlsState::new(&cfg, sink().1).unwrap();
    let a = agent(&pki.agents_ca, "a", 1);
    let p = provider();
    let client = ClientConfig::builder_with_provider(Arc::clone(&p))
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny(p)))
        .with_client_auth_cert(vec![a.der()], a.key_der())
        .unwrap();
    let (c, s) = tokio::io::duplex(64 * 1024);
    let acceptor = state.acceptor();
    let server = tokio::spawn(async move { acceptor.accept(s).await });
    let _ = tokio_rustls::TlsConnector::from(Arc::new(client))
        .connect(ServerName::try_from("h1").unwrap(), c)
        .await;
    assert!(server.await.unwrap().is_err());
}

#[tokio::test]
async fn crl_fail_closed_then_reload_and_revocation_scan() {
    let pki = Pki::new();
    let (recs, audit) = sink();
    let state = TlsState::new(&pki.cfg(true), audit).unwrap();
    {
        let r = recs.lock();
        assert_eq!(r.len(), 1);
        assert!(!r[0].ok);
        assert_eq!(r[0].trigger, LoadTrigger::Start);
        assert_eq!(r[0].class, "agents");
        assert!(r[0].error.is_some());
    }
    let good = agent(&pki.agents_ca, "good", 50);
    let bad = agent(&pki.agents_ca, "bad", 51);
    // Configured but missing CRL: every handshake refused.
    assert_eq!(handshake(&state, &good).await.unwrap_err(), "crl_stale");

    // A CRL arrives that revokes nothing yet; "bad" connects and is remembered.
    let n = now_s();
    std::fs::write(
        pki.path("agents.crl"),
        crl_of(&pki.agents_ca, &[], n - HOUR, n + DAY)
            .pem()
            .unwrap(),
    )
    .unwrap();
    let mut events = state.subscribe_crl();
    assert!(state.reload_crl(LoadTrigger::Change));
    assert_eq!(
        events.try_recv().unwrap(),
        CrlEvent::Loaded {
            revoked_fps: vec![]
        }
    );
    handshake(&state, &good).await.unwrap().unwrap();
    handshake(&state, &bad).await.unwrap().unwrap();
    assert!(!state.is_revoked(bad.der().as_ref()));

    // The next CRL lists "bad": the scan names it, new handshakes are refused.
    std::fs::write(
        pki.path("agents.crl"),
        crl_of(&pki.agents_ca, &[51], n - HOUR, n + DAY)
            .der()
            .as_ref(),
    )
    .unwrap();
    assert!(state.reload_crl(LoadTrigger::Periodic));
    assert_eq!(
        events.try_recv().unwrap(),
        CrlEvent::Loaded {
            revoked_fps: vec![fp_of_der(bad.der().as_ref())]
        }
    );
    assert!(state.is_revoked(bad.der().as_ref()));
    assert!(!state.is_revoked(good.der().as_ref()));
    assert_eq!(handshake(&state, &bad).await.unwrap_err(), "revoked");
    handshake(&state, &good).await.unwrap().unwrap();
    {
        let r = recs.lock();
        let last = r.last().unwrap();
        assert!(last.ok);
        assert_eq!(last.trigger, LoadTrigger::Periodic);
        assert_eq!(last.revoked_count, Some(1));
        assert_eq!(last.next_update, Some((n + DAY) * 1000));
    }

    // A broken reload keeps the last-known-good CRL.
    std::fs::write(pki.path("agents.crl"), b"garbage").unwrap();
    assert!(!state.reload_crl(LoadTrigger::Change));
    assert!(state.is_revoked(bad.der().as_ref()));
    assert_eq!(handshake(&state, &bad).await.unwrap_err(), "revoked");
    handshake(&state, &good).await.unwrap().unwrap();
}

#[test]
fn host_identity_rules_and_reload() {
    let pki = Pki::new();
    let state = TlsState::new(&pki.cfg(false), sink().1).unwrap();
    let before = state.host_identity();
    // Renewal with the same URI is picked up.
    let renewed = host_leaf(&pki.hosts_ca, "h1", 2);
    pki.write_host(&renewed);
    state.reload_host().unwrap();
    assert_eq!(state.host_identity().fp, fp_of_der(renewed.der().as_ref()));
    assert_eq!(state.host_identity().uri, before.uri);
    // A certificate for another host is refused; the material in force stays.
    let other = host_leaf(&pki.hosts_ca, "h2", 3);
    pki.write_host(&other);
    assert!(matches!(state.reload_host(), Err(TlsError::Identity(_))));
    assert_eq!(state.host_identity().fp, fp_of_der(renewed.der().as_ref()));
    // A key that does not match the certificate is refused.
    std::fs::write(
        pki.path("host.crt"),
        format!("{}{}", renewed.cert.pem(), pki.hosts_ca.cert.pem()),
    )
    .unwrap();
    std::fs::write(
        pki.path("host.key"),
        KeyPair::generate().unwrap().serialize_pem(),
    )
    .unwrap();
    assert!(state.reload_host().is_err());
    assert_eq!(state.host_identity().fp, fp_of_der(renewed.der().as_ref()));

    // Startup: zero or two wrap:// SANs, or an agent-class SAN, is an identity error.
    let n = now_s();
    for uris in [
        vec![],
        vec!["wrap://host/a", "wrap://host/b"],
        vec!["wrap://agent/a"],
    ] {
        let bad = leaf_with(
            &pki.hosts_ca,
            "x",
            "Hosts",
            &uris,
            vec![ExtendedKeyUsagePurpose::ServerAuth],
            n - HOUR,
            n + DAY,
            9,
        );
        pki.write_host(&bad);
        assert!(
            matches!(
                TlsState::new(&pki.cfg(false), sink().1),
                Err(TlsError::Identity(_))
            ),
            "{uris:?}"
        );
    }
    // Missing files are I/O errors.
    let mut cfg = pki.cfg(false);
    cfg.agents_ca = pki.path("absent.crt");
    pki.write_host(&renewed);
    assert!(matches!(
        TlsState::new(&cfg, sink().1),
        Err(TlsError::Io { .. })
    ));
}

/// Starts a relay-side TLS server on a duplex stream that presents `leaf` (+ Relays-CA) and
/// requires a client certificate from Hosts-CA.
async fn relay_handshake(
    pki: &Pki,
    state: &TlsState,
    relay_leaf: &Leaf,
    chain_ca: Option<&Ca>,
    relay: &RelayCfg,
) -> bool {
    let p = provider();
    let mut roots = RootCertStore::empty();
    roots.add(pki.hosts_ca.cert.der().clone()).unwrap();
    let client_verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&p))
            .build()
            .unwrap();
    let mut chain = vec![relay_leaf.der()];
    if let Some(ca) = chain_ca {
        chain.push(ca.cert.der().clone());
    }
    let server_cfg = ServerConfig::builder_with_provider(p)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(chain, relay_leaf.key_der())
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
    let (c, s) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(async move { acceptor.accept(s).await.is_ok() });
    let connector = state.relay_connector(relay).unwrap();
    // Keep the client stream open until the server has read the client's Finished.
    let client = connector.connect(relay_server_name(&relay.addr), c).await;
    let server_ok = server.await.unwrap();
    client.is_ok() && server_ok
}

#[tokio::test]
async fn relay_connector_verifies_the_relay() {
    let pki = Pki::new();
    let state = TlsState::new(&pki.cfg(false), sink().1).unwrap();
    let n = now_s();
    let relay_leaf = leaf_with(
        &pki.relays_ca,
        "edge-01",
        "Relays",
        &["wrap://relay/edge-01"],
        vec![ExtendedKeyUsagePurpose::ServerAuth],
        n - HOUR,
        n + 90 * DAY,
        60,
    );
    let mut relay = RelayCfg {
        addr: "relay.example:9728".into(),
        uri: "wrap://relay/edge-01".parse().unwrap(),
        pins: vec![],
        countersign: true,
        register_ttl_ms: 60_000,
    };
    assert!(relay_handshake(&pki, &state, &relay_leaf, Some(&pki.relays_ca), &relay).await);
    // The relay need not send its intermediate: the host has Relays-CA locally.
    assert!(relay_handshake(&pki, &state, &relay_leaf, None, &relay).await);
    // Pins: matching passes, other pins fail.
    relay.pins = vec![fp_of_der(relay_leaf.der().as_ref())];
    assert!(relay_handshake(&pki, &state, &relay_leaf, None, &relay).await);
    relay.pins = vec!["0".repeat(64)];
    assert!(!relay_handshake(&pki, &state, &relay_leaf, None, &relay).await);
    relay.pins.clear();
    // Wrong expected URI.
    relay.uri = "wrap://relay/edge-02".parse().unwrap();
    assert!(!relay_handshake(&pki, &state, &relay_leaf, None, &relay).await);
    relay.uri = "wrap://relay/edge-01".parse().unwrap();
    // A relay leaf issued by Hosts-CA (another class) or directly by the Root is refused.
    let wrong_class = leaf_with(
        &pki.hosts_ca,
        "edge-01",
        "Relays",
        &["wrap://relay/edge-01"],
        vec![ExtendedKeyUsagePurpose::ServerAuth],
        n - HOUR,
        n + DAY,
        61,
    );
    assert!(!relay_handshake(&pki, &state, &wrong_class, Some(&pki.hosts_ca), &relay).await);
    let by_root = leaf_with(
        &pki.root,
        "edge-01",
        "Relays",
        &["wrap://relay/edge-01"],
        vec![ExtendedKeyUsagePurpose::ServerAuth],
        n - HOUR,
        n + DAY,
        62,
    );
    assert!(!relay_handshake(&pki, &state, &by_root, None, &relay).await);
}

#[tokio::test]
async fn watchers_reload_crl_on_change() {
    let pki = Pki::new();
    let n = now_s();
    std::fs::write(
        pki.path("agents.crl"),
        crl_of(&pki.agents_ca, &[], n - HOUR, n + DAY)
            .pem()
            .unwrap(),
    )
    .unwrap();
    let (recs, audit) = sink();
    let state = TlsState::new(&pki.cfg(true), audit).unwrap();
    assert!(recs.lock()[0].ok);
    let mut events = state.subscribe_crl();
    let shutdown = CancellationToken::new();
    state.start_watchers(shutdown.clone());
    tokio::time::sleep(Duration::from_millis(200)).await;
    std::fs::write(
        pki.path("agents.crl"),
        crl_of(&pki.agents_ca, &[1], n - HOUR, n + DAY)
            .pem()
            .unwrap(),
    )
    .unwrap();
    let ev = tokio::time::timeout(Duration::from_secs(10), events.recv()).await;
    shutdown.cancel();
    assert!(matches!(ev.unwrap().unwrap(), CrlEvent::Loaded { .. }));
    assert_eq!(recs.lock().last().unwrap().trigger, LoadTrigger::Change);
    assert_eq!(recs.lock().last().unwrap().revoked_count, Some(1));
}

#[test]
fn rfc4514_and_server_name_helpers() {
    let key = KeyPair::generate().unwrap();
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    let mut d = DistinguishedName::new();
    d.push(DnType::OrganizationName, "Acme, Inc.");
    d.push(DnType::CommonName, " #lead+trail ");
    p.distinguished_name = d;
    let cert = p.self_signed(&key).unwrap();
    let facts = x509::leaf_facts(cert.der().as_ref()).unwrap();
    assert_eq!(facts.subject, r"CN=\ #lead\+trail\ ,O=Acme\, Inc.");
    assert_eq!(x509::normalise_serial(&[0, 0, 5, 0]), vec![5, 0]);
    assert_eq!(
        relay_server_name("relay.example:9728"),
        ServerName::try_from("relay.example").unwrap()
    );
    assert_eq!(
        relay_server_name("10.0.0.1:9728"),
        ServerName::try_from("10.0.0.1").unwrap()
    );
    assert_eq!(
        relay_server_name("[::1]:9728"),
        ServerName::try_from("::1").unwrap()
    );
    assert_eq!(
        relay_server_name("bad host:1"),
        ServerName::try_from("wrap-relay.invalid").unwrap()
    );
}

/// A client that presents no certificate (an enrollment connection, 5.10).
fn anonymous_client() -> tokio_rustls::TlsConnector {
    let p = provider();
    let cfg = ClientConfig::builder_with_provider(Arc::clone(&p))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny(p)))
        .with_no_client_auth();
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
}

/// Server-side outcome of a handshake from `connector`: `Ok(presented a certificate)` or the
/// `auth_fail` reason.
async fn handshake_with(
    state: &TlsState,
    connector: tokio_rustls::TlsConnector,
) -> Result<bool, String> {
    let (c, s) = tokio::io::duplex(64 * 1024);
    let acceptor = state.acceptor();
    let server = tokio::spawn(async move { acceptor.accept(s).await });
    let client = connector
        .connect(ServerName::try_from("h1").unwrap(), c)
        .await;
    match server.await.unwrap() {
        Ok(stream) => {
            assert!(client.is_ok());
            Ok(stream.get_ref().1.peer_certificates().is_some())
        }
        Err(e) => Err(e
            .get_ref()
            .and_then(|i| i.downcast_ref::<rustls::Error>())
            .map_or("io", auth_fail_reason)
            .to_owned()),
    }
}

#[tokio::test]
async fn certificate_less_handshake_is_accepted_only_with_enrollment_enabled() {
    let pki = Pki::new();
    // Default: a client certificate is required (5.5); no certificate fails the handshake.
    let strict = TlsState::new(&pki.cfg(false), sink().1).unwrap();
    assert!(!strict.enrollment_enabled());
    assert!(handshake_with(&strict, anonymous_client()).await.is_err());
    // With [enroll] enabled the handshake completes without a certificate (5.10) ...
    let enroll = TlsState::with_enrollment(&pki.cfg(false), true, sink().1).unwrap();
    assert!(enroll.enrollment_enabled());
    assert_eq!(
        handshake_with(&enroll, anonymous_client()).await,
        Ok(false),
        "no certificate presented"
    );
    // ... a valid agent certificate is still accepted and identified ...
    let good = agent(&pki.agents_ca, "ci-07", 1);
    assert_eq!(handshake_with(&enroll, agent_client(&good)).await, Ok(true));
    let id = handshake(&enroll, &good).await.unwrap().unwrap();
    assert_eq!(id.principal.uri.to_string(), "wrap://agent/ci-07");
    // ... and a presented certificate that does not verify is refused exactly as before: the
    // relaxation covers only the absence of a certificate.
    let other_ca = intermediate(&pki.root, "Not The Agents CA");
    let wrong = agent(&other_ca, "ci-07", 2);
    assert_eq!(
        handshake_with(&enroll, agent_client(&wrong)).await,
        Err("chain".to_owned())
    );
    let n = now_s();
    let long = leaf_with(
        &pki.agents_ca,
        "long",
        "Agents",
        &["wrap://agent/long"],
        vec![ExtendedKeyUsagePurpose::ClientAuth],
        n - HOUR,
        n + 40 * DAY,
        3,
    );
    assert_eq!(
        handshake_with(&enroll, agent_client(&long)).await,
        Err("lifetime".to_owned())
    );
    // The flag survives a server rebuild (CRL / host reload path).
    enroll.reload_host().unwrap();
    assert_eq!(handshake_with(&enroll, anonymous_client()).await, Ok(false));
}
