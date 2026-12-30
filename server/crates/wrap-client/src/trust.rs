//! Trust material and the agent-side verification of hosts and relays (PROTOCOL.md 5.6, 17.6).
//!
//! The trust material comes from a `--trust-root` directory (`root.crt`, `hosts-ca.crt` and, for
//! relay mode, `relays-ca.crt`: PEM, exactly one certificate per file) or from the explicit
//! `--root`/`--hosts-ca`/`--relays-ca` files. The class of an intermediate is decided only by the
//! file it was read from. Every refusal of 17.6 happens here, before any socket is opened: a
//! missing file, a file holding more or fewer than one certificate, an intermediate not issued
//! by `root.crt`.
//!
//! [`PeerVerifier`] is the 5.6 recipe as a rustls `ServerCertVerifier`, one instance per
//! connection: the chain is exactly leaf -> the configured class intermediate -> the Root (the
//! Root is the only anchor and the intermediate the only allowed issuer, whatever the peer
//! sends), EKU serverAuth, exactly one `wrap://` URI SAN equal to the expected URI, and the
//! optional pin set of leaf fingerprints. No DNS name is checked.
//!
//! With an access key (5.12) there is no CA: the host is whoever proves possession of the one key
//! the access file names ([`PeerVerifier::for_key`]), as with SSH's `known_hosts`.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::{CertificateError, DigitallySignedStruct, Error, OtherError, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, TrustAnchor, UnixTime};
use wrap_proto::fingerprint::fp_of_der;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::error::{ErrorKind, Result, WrapError};

/// One trusted CA certificate and its `fp` (5.4).
#[derive(Debug, Clone)]
pub struct TrustCert {
    /// DER of the certificate.
    pub der: CertificateDer<'static>,
    /// Lowercase hex SHA-256 of the DER.
    pub fp: String,
    /// Where it was read from.
    pub source: PathBuf,
}

/// The validated trust material of 17.6.
#[derive(Debug, Clone)]
pub struct TrustMaterial {
    /// `root.crt`: the only anchor (`RootFp`).
    pub root: TrustCert,
    /// `hosts-ca.crt`: the required issuer of host leaves (`IssuerFp` of the inner connection).
    pub hosts_ca: TrustCert,
    /// `relays-ca.crt`: the required issuer of relay leaves; `None` when not supplied.
    pub relays_ca: Option<TrustCert>,
}

/// How the host is recognised.
#[derive(Debug, Clone)]
pub enum HostTrust {
    /// By a certificate of the deployment's PKI (5.6).
    Pki(Arc<TrustMaterial>),
    /// By its key (5.12).
    Key {
        /// The host's key fingerprint; empty when the user has not confirmed one yet, in which
        /// case the handshake fails and says which key the host presented.
        fp: String,
        /// Also require the certificate to carry the expected `wrap://host/` URI.
        check_uri: bool,
    },
}

impl From<Arc<TrustMaterial>> for HostTrust {
    fn from(t: Arc<TrustMaterial>) -> Self {
        HostTrust::Pki(t)
    }
}

fn trust_err(message: impl Into<String>) -> WrapError {
    WrapError::new(ErrorKind::Connection, "trust", message)
}

/// Every certificate of a PEM file, as DER (other PEM items are not counted).
fn read_pem_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let bytes = std::fs::read(path).map_err(|e| {
        trust_err(format!(
            "wrap: cannot read trust file {}: {e}",
            path.display()
        ))
    })?;
    let mut out = Vec::new();
    for item in rustls_pemfile::certs(&mut bytes.as_slice()) {
        let der = item.map_err(|e| {
            trust_err(format!(
                "wrap: trust file {} is not valid PEM: {e}",
                path.display()
            ))
        })?;
        out.push(der);
    }
    Ok(out)
}

/// A trust file that MUST hold exactly one certificate (17.6).
fn single_cert(path: &Path, label: &str) -> Result<TrustCert> {
    if !path.is_file() {
        return Err(trust_err(format!(
            "wrap: {label} file '{}' does not exist",
            path.display()
        )));
    }
    let mut certs = read_pem_certs(path)?;
    if certs.len() != 1 {
        return Err(trust_err(format!(
            "wrap: {label} file '{}' holds {} certificates; exactly one is required",
            path.display(),
            certs.len()
        )));
    }
    let der = certs.remove(0);
    Ok(TrustCert {
        fp: fp_of_der(der.as_ref()),
        der,
        source: path.to_path_buf(),
    })
}

impl TrustMaterial {
    /// Loads `root.crt`, `hosts-ca.crt` and (when present, required with `require_relay`)
    /// `relays-ca.crt` from `dir` and runs the 17.6 checks.
    pub fn from_dir(dir: &Path, require_relay: bool) -> Result<TrustMaterial> {
        if !dir.is_dir() {
            return Err(trust_err(format!(
                "wrap: --trust-root '{}' is not a directory",
                dir.display()
            )));
        }
        let root = dir.join("root.crt");
        let hosts = dir.join("hosts-ca.crt");
        let relays = dir.join("relays-ca.crt");
        for (p, n) in [(&root, "root.crt"), (&hosts, "hosts-ca.crt")] {
            if !p.is_file() {
                return Err(trust_err(format!(
                    "wrap: trust directory '{}' is missing {n}",
                    dir.display()
                )));
            }
        }
        if require_relay && !relays.is_file() {
            return Err(trust_err(format!(
                "wrap: trust directory '{}' is missing relays-ca.crt (required for relay mode)",
                dir.display()
            )));
        }
        let relays = relays.is_file().then_some(relays);
        TrustMaterial::from_files(&root, &hosts, relays.as_deref(), require_relay)
    }

    /// The explicit form (`--root`, `--hosts-ca`, `--relays-ca`), under the same rules.
    pub fn from_files(
        root: &Path,
        hosts_ca: &Path,
        relays_ca: Option<&Path>,
        require_relay: bool,
    ) -> Result<TrustMaterial> {
        if require_relay && relays_ca.is_none() {
            return Err(trust_err("wrap: --relays-ca is required for relay mode"));
        }
        let root = single_cert(root, "root")?;
        let hosts_ca = single_cert(hosts_ca, "hosts-ca")?;
        check_root(&root)?;
        if !issued_by(&hosts_ca.der, &root.der) {
            return Err(trust_err("wrap: hosts-ca.crt is not issued by root.crt"));
        }
        let relays_ca = match relays_ca {
            Some(p) => {
                let c = single_cert(p, "relays-ca")?;
                if !issued_by(&c.der, &root.der) {
                    return Err(trust_err("wrap: relays-ca.crt is not issued by root.crt"));
                }
                Some(c)
            }
            None => None,
        };
        Ok(TrustMaterial {
            root,
            hosts_ca,
            relays_ca,
        })
    }
}

/// The Root must be a self-signed CA certificate valid now (the chain of 5.6 terminates there).
fn check_root(root: &TrustCert) -> Result<()> {
    let ok = (|| {
        let (_, cert) = X509Certificate::from_der(root.der.as_ref()).ok()?;
        if cert.issuer().as_raw() != cert.subject().as_raw() || !cert.validity().is_valid() {
            return None;
        }
        if !matches!(cert.basic_constraints(), Ok(Some(bc)) if bc.value.ca) {
            return None;
        }
        signature_ok(root.der.as_ref(), root.der.as_ref()).then_some(())
    })();
    ok.ok_or_else(|| {
        trust_err(format!(
            "wrap: root.crt '{}' is not a valid self-signed CA certificate",
            root.source.display()
        ))
    })
}

/// 17.6: `intermediate` is accepted only when the chain build of 5.6 applied to it ends at
/// `root` in exactly two elements: its issuer is the Root's subject, its signature verifies
/// with the Root's key, both are within their validity, and the Root is a CA.
pub fn issued_by(intermediate: &[u8], root: &[u8]) -> bool {
    let Ok((_, i)) = X509Certificate::from_der(intermediate) else {
        return false;
    };
    let Ok((_, r)) = X509Certificate::from_der(root) else {
        return false;
    };
    if i.issuer().as_raw() != r.subject().as_raw() {
        return false;
    }
    if !i.validity().is_valid() || !r.validity().is_valid() {
        return false;
    }
    if !matches!(r.basic_constraints(), Ok(Some(bc)) if bc.value.ca) {
        return false;
    }
    signature_ok(intermediate, root)
}

/// One DER TLV: `(tag, content, whole, rest)`.
type Tlv<'a> = (u8, &'a [u8], &'a [u8], &'a [u8]);

fn tlv(input: &[u8]) -> Option<Tlv<'_>> {
    let tag = *input.first()?;
    let first = *input.get(1)?;
    let (len, hdr) = if first < 0x80 {
        (usize::from(first), 2)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 {
            return None;
        }
        let mut v = 0usize;
        for i in 0..n {
            v = (v << 8) | usize::from(*input.get(2 + i)?);
        }
        (v, 2 + n)
    };
    let end = hdr.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some((tag, &input[hdr..end], &input[..end], &input[end..]))
}

/// Verifies the signature of the certificate `signed` with the public key of `signer`, using
/// the signature algorithms of the rustls aws-lc-rs provider.
fn signature_ok(signed: &[u8], signer: &[u8]) -> bool {
    (|| {
        // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
        let (0x30, cert, _, _) = tlv(signed)? else {
            return None;
        };
        let (0x30, _, tbs, rest) = tlv(cert)? else {
            return None;
        };
        let (0x30, sig_alg, _, rest) = tlv(rest)? else {
            return None;
        };
        let (0x03, sig_bits, _, _) = tlv(rest)? else {
            return None;
        };
        let signature = sig_bits.get(1..)?;
        // The signer's SubjectPublicKeyInfo ::= SEQUENCE { AlgorithmIdentifier, BIT STRING }
        let (_, signer_cert) = X509Certificate::from_der(signer).ok()?;
        let spki = signer_cert.public_key().raw;
        let (0x30, spki, _, _) = tlv(spki)? else {
            return None;
        };
        let (0x30, pk_alg, _, rest) = tlv(spki)? else {
            return None;
        };
        let (0x03, pk_bits, _, _) = tlv(rest)? else {
            return None;
        };
        let public_key = pk_bits.get(1..)?;
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        for alg in provider.signature_verification_algorithms.all {
            if alg.public_key_alg_id().as_ref() == pk_alg
                && alg.signature_alg_id().as_ref() == sig_alg
                && alg.verify_signature(public_key, tbs, signature).is_ok()
            {
                return Some(());
            }
        }
        None
    })()
    .is_some()
}

/// The `wrap://` URI SANs of a certificate.
pub fn wrap_uris(der: &[u8]) -> Vec<String> {
    let Ok((_, cert)) = X509Certificate::from_der(der) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for name in &san.value.general_names {
            if let GeneralName::URI(uri) = name {
                if uri.starts_with("wrap://") {
                    out.push((*uri).to_owned());
                }
            }
        }
    }
    out
}

/// 5.6 `Test-WrapEku`: the certificate has an extendedKeyUsage extension and it contains
/// id-kp-serverAuth (1.3.6.1.5.5.7.3.1). An absent extension is a failure.
pub fn leaf_has_server_auth(der: &[u8]) -> bool {
    let Ok((_, cert)) = X509Certificate::from_der(der) else {
        return false;
    };
    matches!(cert.extended_key_usage(), Ok(Some(eku)) if eku.value.server_auth)
}

/// The single `wrap://` URI SAN of a certificate, `None` for zero or several (5.2).
pub fn single_wrap_uri(der: &[u8]) -> Option<String> {
    let mut v = wrap_uris(der);
    (v.len() == 1).then(|| v.remove(0))
}

fn other(msg: String) -> Error {
    #[derive(Debug)]
    struct Msg(String);
    impl std::fmt::Display for Msg {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(&self.0)
        }
    }
    impl std::error::Error for Msg {}
    CertificateError::Other(OtherError(Arc::new(Msg(msg)))).into()
}

/// The 5.6 recipe for one connection. Its configuration is a private copy fixed at construction;
/// [`PeerVerifier::last_failure`] says why the last handshake was rejected.
#[derive(Debug)]
pub struct PeerVerifier {
    anchors: Vec<TrustAnchor<'static>>,
    issuer: CertificateDer<'static>,
    expected_uri: String,
    pins: Vec<String>,
    /// 5.12: the host's key fingerprint; everything above but `expected_uri` is then unused.
    key: Option<String>,
    provider: Arc<CryptoProvider>,
    last_failure: Mutex<Option<String>>,
}

impl PeerVerifier {
    /// A verifier: `root` is the only anchor, `issuer` the only intermediate and the required
    /// issuer of the leaf, `expected_uri` the SAN URI the leaf must carry, `pins` an optional
    /// set of leaf `fp` values (empty = no pin).
    pub fn new(
        root: &TrustCert,
        issuer: &TrustCert,
        expected_uri: &str,
        pins: &[String],
    ) -> Result<PeerVerifier> {
        let anchor = webpki::anchor_from_trusted_cert(&root.der)
            .map_err(|e| trust_err(format!("wrap: root.crt is not a usable trust anchor: {e}")))?
            .to_owned();
        Ok(PeerVerifier {
            anchors: vec![anchor],
            issuer: issuer.der.clone(),
            expected_uri: expected_uri.to_owned(),
            pins: pins.iter().map(|p| p.trim().to_lowercase()).collect(),
            key: None,
            provider: Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
            last_failure: Mutex::new(None),
        })
    }

    /// A verifier that accepts exactly the host whose key has the fingerprint `fp` (5.12) and,
    /// unless `expected_uri` is empty, names itself `expected_uri`. Dates and issuer do not count.
    pub fn for_key(fp: &str, expected_uri: &str) -> PeerVerifier {
        PeerVerifier {
            anchors: Vec::new(),
            issuer: CertificateDer::from(Vec::new()),
            expected_uri: expected_uri.to_owned(),
            pins: Vec::new(),
            key: Some(fp.trim().to_lowercase()),
            provider: Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
            last_failure: Mutex::new(None),
        }
    }

    fn check_key(&self, end_entity: &[u8], want: &str) -> std::result::Result<(), Error> {
        let Ok((_, cert)) = X509Certificate::from_der(end_entity) else {
            return Err(self.fail(
                "the host's certificate cannot be parsed".to_owned(),
                CertificateError::BadEncoding.into(),
            ));
        };
        let got = wrap_proto::keys::key_fp(cert.public_key().raw);
        if want.is_empty() {
            return Err(self.fail(
                format!(
                    "the host's key is not known yet. It presented {got}; compare that with \"host key\" in `wrapd status` on the host and, if they are equal, pass --host-key {got}"
                ),
                CertificateError::UnknownIssuer.into(),
            ));
        }
        if got != want {
            return Err(self.fail(
                format!(
                    "the host's key is {got}, not {want}: this is another machine, or the host was set up again with a new key"
                ),
                CertificateError::UnknownIssuer.into(),
            ));
        }
        if !self.expected_uri.is_empty()
            && single_wrap_uri(end_entity).as_deref() != Some(self.expected_uri.as_str())
        {
            return Err(self.fail(
                format!("the host does not name itself {}", self.expected_uri),
                CertificateError::NotValidForName.into(),
            ));
        }
        Ok(())
    }

    /// Why the last handshake was rejected by this verifier, if it was.
    pub fn last_failure(&self) -> Option<String> {
        self.last_failure.lock().ok().and_then(|g| g.clone())
    }

    fn fail(&self, why: String, err: Error) -> Error {
        if let Ok(mut g) = self.last_failure.lock() {
            *g = Some(why);
        }
        err
    }

    /// The checks of 5.6 on a leaf (also used by tests without a handshake).
    pub fn check(
        &self,
        end_entity: &CertificateDer<'_>,
        now: UnixTime,
    ) -> std::result::Result<(), Error> {
        if let Some(want) = &self.key {
            return self.check_key(end_entity.as_ref(), want);
        }
        let cert = webpki::EndEntityCert::try_from(end_entity).map_err(|e| {
            self.fail(
                format!("the peer certificate cannot be parsed: {e}"),
                CertificateError::BadEncoding.into(),
            )
        })?;
        let issuer = self.issuer.as_ref();
        let only_configured_issuer =
            |path: &webpki::VerifiedPath<'_>| -> std::result::Result<(), webpki::Error> {
                let mut it = path.intermediate_certificates();
                match (it.next(), it.next()) {
                    (Some(ca), None) if ca.der().as_ref() == issuer => Ok(()),
                    _ => Err(webpki::Error::UnknownIssuer),
                }
            };
        let intermediates = [self.issuer.clone()];
        cert.verify_for_usage(
            self.provider.signature_verification_algorithms.all,
            &self.anchors,
            &intermediates,
            now,
            webpki::KeyUsage::server_auth(),
            None,
            Some(&only_configured_issuer),
        )
        .map_err(|e| {
            let why = match e {
                webpki::Error::CertExpired { .. } | webpki::Error::CertNotValidYet { .. } => {
                    format!("the peer certificate is outside its validity ({e})")
                }
                webpki::Error::RequiredEkuNotFoundContext(_) => {
                    "the peer certificate lacks the serverAuth EKU".to_owned()
                }
                _ => format!(
                    "the peer certificate does not chain to the configured root through the configured class intermediate ({e})"
                ),
            };
            self.fail(why, CertificateError::UnknownIssuer.into())
        })?;
        // webpki's `server_auth()` is "required if present": it accepts a leaf without any EKU
        // extension (and must stay that way for the intermediates, which carry none). The 5.6
        // recipe (Test-WrapEku) requires the leaf to name serverAuth explicitly.
        if !leaf_has_server_auth(end_entity.as_ref()) {
            return Err(self.fail(
                "the peer certificate lacks the serverAuth EKU".to_owned(),
                CertificateError::InvalidPurpose.into(),
            ));
        }
        let uris = wrap_uris(end_entity.as_ref());
        match uris.as_slice() {
            [one] if *one == self.expected_uri => {}
            [one] => {
                return Err(self.fail(
                    format!(
                        "the peer certificate names {one}, expected {}",
                        self.expected_uri
                    ),
                    CertificateError::NotValidForName.into(),
                ))
            }
            _ => {
                return Err(self.fail(
                    format!(
                        "the peer certificate carries {} wrap:// URIs, expected exactly {}",
                        uris.len(),
                        self.expected_uri
                    ),
                    CertificateError::NotValidForName.into(),
                ))
            }
        }
        if !self.pins.is_empty() && !self.pins.contains(&fp_of_der(end_entity.as_ref())) {
            return Err(self.fail(
                "the peer certificate fingerprint is not pinned".to_owned(),
                other("the peer certificate fingerprint is not pinned".to_owned()),
            ));
        }
        Ok(())
    }
}

impl ServerCertVerifier for PeerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, Error> {
        self.check(end_entity, now)?;
        if let Ok(mut g) = self.last_failure.lock() {
            *g = None;
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pki(dir: &Path) -> wrapd::cert::TestPki {
        wrapd::cert::generate_test_pki(dir).expect("test pki")
    }

    fn now() -> UnixTime {
        UnixTime::now()
    }

    /// A leaf with EKU serverAuth and SAN `wrap://host/<name>` signed by `<ca>.key` of `dir`.
    fn rogue_host_leaf(dir: &Path, ca: &str, name: &str) -> CertificateDer<'static> {
        host_leaf_with_ekus(
            dir,
            ca,
            name,
            vec![
                rcgen::ExtendedKeyUsagePurpose::ServerAuth,
                rcgen::ExtendedKeyUsagePurpose::ClientAuth,
            ],
        )
    }

    /// A leaf with SAN `wrap://host/<name>` and the given EKUs (none: no EKU extension at all)
    /// signed by `<ca>.key` of `dir`.
    fn host_leaf_with_ekus(
        dir: &Path,
        ca: &str,
        name: &str,
        ekus: Vec<rcgen::ExtendedKeyUsagePurpose>,
    ) -> CertificateDer<'static> {
        let ca_pem = std::fs::read_to_string(dir.join(format!("{ca}.crt"))).expect("ca crt");
        let ca_key_pem = std::fs::read_to_string(dir.join(format!("{ca}.key"))).expect("ca key");
        let ca_key = rcgen::KeyPair::from_pem(&ca_key_pem).expect("ca key");
        let ca_params = rcgen::CertificateParams::from_ca_cert_pem(&ca_pem).expect("ca params");
        let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");
        let mut params = rcgen::CertificateParams::default();
        params.subject_alt_names = vec![rcgen::SanType::URI(
            rcgen::Ia5String::try_from(format!("wrap://host/{name}")).expect("uri"),
        )];
        params.extended_key_usages = ekus;
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key");
        let leaf = params.signed_by(&key, &ca_cert, &ca_key).expect("leaf");
        leaf.der().clone()
    }

    fn copy(from: &Path, to: &Path) {
        std::fs::copy(from, to).expect("copy");
    }

    #[test]
    fn trust_dir_refusals() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let p = pki(&tmp.path().join("pki"));
        let dir = tmp.path().join("trust");
        std::fs::create_dir_all(&dir).expect("dir");

        // Missing root.crt, then missing hosts-ca.crt.
        let e = TrustMaterial::from_dir(&dir, false).expect_err("empty dir");
        assert!(e.message.contains("missing root.crt"), "{e}");
        assert_eq!(e.exit_code(), 3);
        copy(&p.root.cert_path, &dir.join("root.crt"));
        let e = TrustMaterial::from_dir(&dir, false).expect_err("no hosts-ca");
        assert!(e.message.contains("missing hosts-ca.crt"), "{e}");
        copy(&p.hosts_ca.cert_path, &dir.join("hosts-ca.crt"));
        let t = TrustMaterial::from_dir(&dir, false).expect("valid trust dir");
        assert_eq!(t.root.fp, p.root.fp);
        assert_eq!(t.hosts_ca.fp, p.hosts_ca.fp);
        assert!(t.relays_ca.is_none());
        // Relay mode needs relays-ca.crt.
        let e = TrustMaterial::from_dir(&dir, true).expect_err("relay mode");
        assert!(e.message.contains("relays-ca.crt"), "{e}");

        // A bundle (two certificates) in one file is refused.
        let bundle = format!("{}{}", p.hosts_ca.cert_pem, p.root.cert_pem);
        std::fs::write(dir.join("hosts-ca.crt"), bundle).expect("bundle");
        let e = TrustMaterial::from_dir(&dir, false).expect_err("bundle");
        assert!(e.message.contains("holds 2 certificates"), "{e}");
        // An empty file holds zero.
        std::fs::write(dir.join("hosts-ca.crt"), "").expect("empty");
        let e = TrustMaterial::from_dir(&dir, false).expect_err("empty");
        assert!(e.message.contains("holds 0 certificates"), "{e}");

        // An intermediate of another root is not issued by root.crt.
        let other = pki(&tmp.path().join("other"));
        copy(&other.hosts_ca.cert_path, &dir.join("hosts-ca.crt"));
        let e = TrustMaterial::from_dir(&dir, false).expect_err("foreign intermediate");
        assert!(e.message.contains("not issued by root.crt"), "{e}");
        // A leaf posing as root.crt is not a self-signed CA.
        copy(&p.hosts_ca.cert_path, &dir.join("hosts-ca.crt"));
        copy(&p.host.cert_path, &dir.join("root.crt"));
        assert!(TrustMaterial::from_dir(&dir, false).is_err());
        copy(&p.root.cert_path, &dir.join("root.crt"));

        // relays-ca.crt from another deployment is refused even when not required.
        copy(&other.relays_ca.cert_path, &dir.join("relays-ca.crt"));
        let e = TrustMaterial::from_dir(&dir, false).expect_err("foreign relays-ca");
        assert!(e.message.contains("relays-ca.crt is not issued"), "{e}");
        copy(&p.relays_ca.cert_path, &dir.join("relays-ca.crt"));
        assert!(TrustMaterial::from_dir(&dir, true)
            .expect("relay trust")
            .relays_ca
            .is_some());

        // The explicit form follows the same rules.
        let e =
            TrustMaterial::from_files(&p.root.cert_path, &other.hosts_ca.cert_path, None, false)
                .expect_err("explicit foreign");
        assert!(e.message.contains("not issued"), "{e}");
        let e = TrustMaterial::from_files(&p.root.cert_path, &p.hosts_ca.cert_path, None, true)
            .expect_err("explicit relay without relays-ca");
        assert!(e.message.contains("--relays-ca"), "{e}");
    }

    #[test]
    fn peer_verifier_recipe() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let p = pki(&tmp.path().join("pki"));
        let t = TrustMaterial::from_files(
            &p.root.cert_path,
            &p.hosts_ca.cert_path,
            Some(&p.relays_ca.cert_path),
            true,
        )
        .expect("trust");
        let host_uri = p.host.uri.as_ref().expect("uri").to_string();
        let leaf = CertificateDer::from(p.host.cert_der.clone());

        let v = PeerVerifier::new(&t.root, &t.hosts_ca, &host_uri, &[]).expect("verifier");
        v.check(&leaf, now()).expect("host leaf accepted");

        // Wrong expected URI (a mispairing relay, 14.8).
        let v = PeerVerifier::new(&t.root, &t.hosts_ca, "wrap://host/other", &[]).expect("v");
        assert!(v.check(&leaf, now()).is_err());
        assert!(v
            .last_failure()
            .expect("why")
            .contains("expected wrap://host/other"));

        // The right URI but checked against the relay class intermediate: wrong issuer (14b).
        let relays = t.relays_ca.as_ref().expect("relays");
        let v = PeerVerifier::new(&t.root, relays, &host_uri, &[]).expect("v");
        assert!(v.check(&leaf, now()).is_err());

        // A serverAuth leaf with the host URI issued by Agents-CA or Relays-CA (test 14b).
        for ca in ["agents-ca", "relays-ca"] {
            let rogue = rogue_host_leaf(&p.dir, ca, "build-07");
            let v = PeerVerifier::new(&t.root, &t.hosts_ca, &host_uri, &[]).expect("v");
            assert!(v.check(&rogue, now()).is_err(), "{ca} leaf refused");
        }
        // The same profile issued by Hosts-CA is accepted.
        let good = rogue_host_leaf(&p.dir, "hosts-ca", "build-07");
        let v = PeerVerifier::new(&t.root, &t.hosts_ca, &host_uri, &[]).expect("v");
        v.check(&good, now()).expect("hosts-ca leaf accepted");

        // An agent leaf (clientAuth only) is not a host.
        let v = PeerVerifier::new(&t.root, &t.hosts_ca, &host_uri, &[]).expect("v");
        assert!(v
            .check(&CertificateDer::from(p.agent.cert_der.clone()), now())
            .is_err());

        // 5.6 Test-WrapEku: a Hosts-CA leaf with the host URI but no EKU extension at all is
        // refused (webpki alone would accept it), as is a clientAuth-only one; serverAuth alone
        // and serverAuth + clientAuth are accepted.
        use rcgen::ExtendedKeyUsagePurpose as Eku;
        let no_eku = host_leaf_with_ekus(&p.dir, "hosts-ca", "build-07", vec![]);
        assert!(!leaf_has_server_auth(no_eku.as_ref()));
        let v = PeerVerifier::new(&t.root, &t.hosts_ca, &host_uri, &[]).expect("v");
        assert!(v.check(&no_eku, now()).is_err(), "a leaf without EKU");
        assert!(
            v.last_failure()
                .expect("why")
                .contains("lacks the serverAuth EKU"),
            "{:?}",
            v.last_failure()
        );
        let client_only =
            host_leaf_with_ekus(&p.dir, "hosts-ca", "build-07", vec![Eku::ClientAuth]);
        let v = PeerVerifier::new(&t.root, &t.hosts_ca, &host_uri, &[]).expect("v");
        assert!(v.check(&client_only, now()).is_err(), "clientAuth only");
        for ekus in [
            vec![Eku::ServerAuth],
            vec![Eku::ServerAuth, Eku::ClientAuth],
        ] {
            let leaf = host_leaf_with_ekus(&p.dir, "hosts-ca", "build-07", ekus);
            let v = PeerVerifier::new(&t.root, &t.hosts_ca, &host_uri, &[]).expect("v");
            v.check(&leaf, now()).expect("serverAuth leaf accepted");
        }
        // The deployment's own host leaf carries serverAuth.
        assert!(leaf_has_server_auth(&p.host.cert_der));

        // Pins: the right fp passes, another fails.
        let v = PeerVerifier::new(&t.root, &t.hosts_ca, &host_uri, &[p.host.fp.to_uppercase()])
            .expect("v");
        v.check(&leaf, now()).expect("pinned");
        let v = PeerVerifier::new(&t.root, &t.hosts_ca, &host_uri, &["00".repeat(32)]).expect("v");
        assert!(v.check(&leaf, now()).is_err());
        assert!(v.last_failure().expect("why").contains("not pinned"));

        // Outside the validity window.
        let later = UnixTime::since_unix_epoch(std::time::Duration::from_secs(
            u64::try_from(p.host.not_after).expect("not_after") + 10,
        ));
        let v = PeerVerifier::new(&t.root, &t.hosts_ca, &host_uri, &[]).expect("v");
        assert!(v.check(&leaf, later).is_err());

        // The relay leaf against the relay chain.
        let relay_uri = p.relay.uri.as_ref().expect("uri").to_string();
        let v = PeerVerifier::new(&t.root, relays, &relay_uri, &[]).expect("v");
        v.check(&CertificateDer::from(p.relay.cert_der.clone()), now())
            .expect("relay leaf accepted");
    }

    #[test]
    fn issued_by_checks_signature_not_just_names() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let a = pki(&tmp.path().join("a"));
        let b = pki(&tmp.path().join("b"));
        // Same subject names (same deployment name), different keys.
        assert!(issued_by(&a.hosts_ca.cert_der, &a.root.cert_der));
        assert!(!issued_by(&b.hosts_ca.cert_der, &a.root.cert_der));
        assert!(!issued_by(&a.host.cert_der, &a.root.cert_der));
    }
}
