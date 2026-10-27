//! Outer TLS of the relay (`docs/PROTOCOL.md` 14.1, 5.1, 5.7, 5.11): the rustls `ServerConfig`
//! presenting the relay certificate, a client verifier trusting Hosts-CA and Agents-CA with
//! optional per-class CRLs, and the extraction of a dialer's identity (class from the issuing
//! intermediate, principal from the SAN URI) after the handshake.
//!
//! The verifier is one `WebPkiClientVerifier` per class, each trusting exactly its intermediate
//! and carrying exactly its CRL, selected by the leaf's issuer name. Two separate verifiers
//! rather than one with both roots keep rustls's `UnknownStatusPolicy::Deny` meaningful when
//! only one class has a CRL configured (5.5: unknown revocation status is denied, never
//! allowed). CRL staleness (`now > nextUpdate + 24 h`, 5.7) is checked here because rustls's
//! own expiration enforcement has no tolerance (5.5). A configured CRL that does not load at
//! start is a startup error; a failed reload keeps the last-known-good CRL (5.7).

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use rustls::client::danger::HandshakeSignatureValid;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::WebPkiClientVerifier;
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, RootCertStore, ServerConfig,
    SignatureScheme,
};
use rustls_pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer, UnixTime};
use tokio_rustls::TlsAcceptor;
use wrap_proto::envelope::{ErrorCode, ErrorObject};
use wrap_proto::limits;
use wrap_proto::uri::{Class, WrapUri};
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

use crate::config::{TlsSection, TlsVersion};

/// Why the TLS material could not be loaded (a startup error, 16.14).
#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    /// A file could not be read.
    #[error("{path}: {source}")]
    Io {
        /// The file.
        path: PathBuf,
        /// The underlying error.
        #[source]
        source: io::Error,
    },
    /// A PEM/DER file did not parse or holds the wrong thing.
    #[error("{path}: {reason}")]
    Parse {
        /// The file.
        path: PathBuf,
        /// What is wrong.
        reason: String,
    },
    /// The relay certificate does not carry exactly one `wrap://relay/` SAN URI (16.14).
    #[error("relay certificate: {0}")]
    Identity(String),
    /// A CRL is unusable (5.7): wrong issuer, `thisUpdate` in the future, no `nextUpdate`.
    #[error("CRL {path}: {reason}")]
    Crl {
        /// The CRL file.
        path: PathBuf,
        /// What is wrong.
        reason: String,
    },
    /// rustls refused the configuration.
    #[error("TLS configuration: {0}")]
    Rustls(#[from] rustls::Error),
    /// The client verifier could not be built (bad root or CRL).
    #[error("client verifier: {0}")]
    Verifier(#[from] rustls::server::VerifierBuilderError),
}

fn io_err(path: &Path, source: io::Error) -> TlsError {
    TlsError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// The identity of a dialer after the outer handshake (14.1, 14.3 class binding).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerIdentity {
    /// The principal: the single `wrap://` SAN URI of the leaf (5.2).
    pub uri: WrapUri,
    /// The class of the intermediate that issued the leaf (5.1); always equals `uri.class`.
    pub class: Class,
    /// Lowercase hex SHA-256 of the leaf DER (5.4).
    pub fp: String,
    /// The leaf subject, for logs and audit.
    pub subject: String,
}

/// The relay's own identity from its certificate (16.14: the SAN URI is the identity).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayIdentity {
    /// `wrap://relay/<name>`.
    pub uri: WrapUri,
    /// Fingerprint of the relay leaf (5.4), returned in `relay_seal` responses (14.3).
    pub fp: String,
    /// DER of the relay leaf.
    pub cert_der: Vec<u8>,
}

/// Reads every certificate of a PEM file.
pub fn read_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let bytes = fs::read(path).map_err(|e| io_err(path, e))?;
    let mut reader = io::BufReader::new(bytes.as_slice());
    let certs = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| TlsError::Parse {
            path: path.to_path_buf(),
            reason: format!("not a PEM certificate file: {e}"),
        })?;
    if certs.is_empty() {
        return Err(TlsError::Parse {
            path: path.to_path_buf(),
            reason: "no CERTIFICATE block".to_owned(),
        });
    }
    Ok(certs)
}

/// Reads the PKCS#8 private key of a PEM file.
pub fn read_key(path: &Path) -> Result<PrivateKeyDer<'static>, TlsError> {
    let bytes = fs::read(path).map_err(|e| io_err(path, e))?;
    let mut reader = io::BufReader::new(bytes.as_slice());
    rustls_pemfile::private_key(&mut reader)
        .map_err(|e| TlsError::Parse {
            path: path.to_path_buf(),
            reason: format!("not a PEM private key: {e}"),
        })?
        .ok_or_else(|| TlsError::Parse {
            path: path.to_path_buf(),
            reason: "no PRIVATE KEY block".to_owned(),
        })
}

/// The `wrap://` SAN URIs of a leaf, in certificate order (5.2 counts them: exactly one).
pub fn wrap_san_uris(cert: &X509Certificate<'_>) -> Result<Vec<String>, String> {
    let san = cert
        .subject_alternative_name()
        .map_err(|e| format!("subjectAltName: {e}"))?;
    Ok(san
        .map(|ext| {
            ext.value
                .general_names
                .iter()
                .filter_map(|g| match g {
                    GeneralName::URI(u) if u.starts_with(wrap_proto::uri::SCHEME) => {
                        Some((*u).to_owned())
                    }
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default())
}

/// The single `wrap://` SAN URI of a leaf, or the reason there is not exactly one (`no_san`).
pub fn single_wrap_uri(cert: &X509Certificate<'_>) -> Result<WrapUri, String> {
    let uris = wrap_san_uris(cert)?;
    match uris.as_slice() {
        [one] => one
            .parse::<WrapUri>()
            .map_err(|e| format!("SAN URI {one:?}: {e}")),
        [] => Err("no wrap:// URI SAN".to_owned()),
        many => Err(format!("{} wrap:// URI SANs", many.len())),
    }
}

/// A loaded CRL (5.7).
#[derive(Debug, Clone)]
pub struct LoadedCrl {
    /// The DER handed to rustls.
    pub der: CertificateRevocationListDer<'static>,
    /// `nextUpdate`, Unix ms; staleness is measured from it.
    pub next_update_ms: i64,
    /// `thisUpdate`, Unix ms.
    pub this_update_ms: i64,
    /// Number of revoked entries.
    pub revoked: usize,
    /// The file it came from.
    pub path: PathBuf,
}

/// Loads a PEM or DER CRL and checks it against its issuing intermediate (5.7): issuer name
/// equal to the CA subject, `thisUpdate ≤ now + 300 s`, `nextUpdate` present. The signature is
/// verified by webpki against the intermediate every time the CRL is consulted during a
/// handshake, so a CRL with a bad signature rejects every handshake of its class (fail closed).
pub fn load_crl(path: &Path, ca: &CertificateDer<'_>, now_ms: i64) -> Result<LoadedCrl, TlsError> {
    let bytes = fs::read(path).map_err(|e| io_err(path, e))?;
    let der: Vec<u8> = if bytes.starts_with(b"-----") {
        let mut reader = io::BufReader::new(bytes.as_slice());
        let crls = rustls_pemfile::crls(&mut reader)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| TlsError::Crl {
                path: path.to_path_buf(),
                reason: format!("not a PEM CRL: {e}"),
            })?;
        crls.into_iter()
            .next()
            .ok_or_else(|| TlsError::Crl {
                path: path.to_path_buf(),
                reason: "no X509 CRL block".to_owned(),
            })?
            .to_vec()
    } else {
        bytes
    };
    let (_, crl) = x509_parser::parse_x509_crl(&der).map_err(|e| TlsError::Crl {
        path: path.to_path_buf(),
        reason: format!("not an X.509 CRL: {e}"),
    })?;
    let (_, ca_cert) = X509Certificate::from_der(ca.as_ref()).map_err(|e| TlsError::Crl {
        path: path.to_path_buf(),
        reason: format!("issuing CA does not parse: {e}"),
    })?;
    if crl.issuer().as_raw() != ca_cert.subject().as_raw() {
        return Err(TlsError::Crl {
            path: path.to_path_buf(),
            reason: format!(
                "issuer {} is not the configured intermediate {}",
                crl.issuer(),
                ca_cert.subject()
            ),
        });
    }
    let this_update_ms = crl.last_update().timestamp().saturating_mul(1000);
    let tolerance = i64::try_from(limits::CRL_THIS_UPDATE_TOLERANCE_MS).unwrap_or(i64::MAX);
    if this_update_ms > now_ms.saturating_add(tolerance) {
        return Err(TlsError::Crl {
            path: path.to_path_buf(),
            reason: "thisUpdate is more than 300 s in the future (5.7)".to_owned(),
        });
    }
    let next_update_ms = crl
        .next_update()
        .map(|t| t.timestamp().saturating_mul(1000))
        .ok_or_else(|| TlsError::Crl {
            path: path.to_path_buf(),
            reason: "no nextUpdate: staleness cannot be evaluated (5.7)".to_owned(),
        })?;
    let revoked = crl.iter_revoked_certificates().count();
    Ok(LoadedCrl {
        der: CertificateRevocationListDer::from(der),
        next_update_ms,
        this_update_ms,
        revoked,
        path: path.to_path_buf(),
    })
}

/// One class of dialers: its intermediate, its verifier and its CRL state.
struct ClassVerifier {
    class: Class,
    /// Raw DER of the intermediate's subject name, matched against leaf issuers.
    subject_raw: Vec<u8>,
    verifier: Arc<dyn ClientCertVerifier>,
    /// `nextUpdate` of the CRL in force, Unix ms; `None` when no CRL is configured.
    crl_next_update_ms: Option<i64>,
}

/// The relay's client verifier (14.1): dispatches to the class verifier named by the leaf's
/// issuer and adds the 5.7 staleness check.
#[derive(Debug)]
pub struct RelayClientVerifier {
    classes: Vec<ClassVerifier>,
    hints: Vec<DistinguishedName>,
}

impl std::fmt::Debug for ClassVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClassVerifier")
            .field("class", &self.class)
            .field("crl_next_update_ms", &self.crl_next_update_ms)
            .finish_non_exhaustive()
    }
}

impl RelayClientVerifier {
    fn classify(&self, end_entity: &CertificateDer<'_>) -> Vec<&ClassVerifier> {
        let issuer_raw = X509Certificate::from_der(end_entity.as_ref())
            .ok()
            .map(|(_, c)| c.issuer().as_raw().to_vec());
        let mut matching: Vec<&ClassVerifier> = self
            .classes
            .iter()
            .filter(|c| issuer_raw.as_deref() == Some(c.subject_raw.as_slice()))
            .collect();
        if matching.is_empty() {
            // Unknown issuer name: let every class verifier say so (the first error is returned).
            matching = self.classes.iter().collect();
        }
        matching
    }

    fn stale(class: &ClassVerifier, now: UnixTime) -> bool {
        match class.crl_next_update_ms {
            Some(next) => {
                let now_ms = i64::try_from(now.as_secs())
                    .unwrap_or(i64::MAX)
                    .saturating_mul(1000);
                let staleness = i64::try_from(limits::CRL_MAX_STALENESS_MS).unwrap_or(i64::MAX);
                now_ms > next.saturating_add(staleness)
            }
            None => false,
        }
    }
}

impl ClientCertVerifier for RelayClientVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &self.hints
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let mut last_err = rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer);
        for class in self.classify(end_entity) {
            if Self::stale(class, now) {
                tracing::warn!(class = %class.class, "CRL stale: refusing handshake (5.7 crl_stale)");
                last_err =
                    rustls::Error::InvalidCertificate(CertificateError::ExpiredRevocationList);
                continue;
            }
            match class
                .verifier
                .verify_client_cert(end_entity, intermediates, now)
            {
                Ok(v) => return Ok(v),
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.classes
            .first()
            .ok_or(rustls::Error::NoCertificatesPresented)?
            .verifier
            .verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.classes
            .first()
            .ok_or(rustls::Error::NoCertificatesPresented)?
            .verifier
            .verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.classes
            .first()
            .map(|c| c.verifier.supported_verify_schemes())
            .unwrap_or_default()
    }
}

/// What a CRL (re)load found, for logging.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CrlReport {
    /// Revoked entries per loaded CRL, `(class, count, nextUpdate ms)`.
    pub loaded: Vec<(Class, usize, i64)>,
}

/// The relay's TLS state: the swapped `ServerConfig`, the relay identity, the trust anchors and
/// the CRL paths for reloads.
pub struct RelayTls {
    config: ArcSwap<ServerConfig>,
    identity: RelayIdentity,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    hosts_ca: CertificateDer<'static>,
    agents_ca: CertificateDer<'static>,
    hosts_crl: Option<PathBuf>,
    agents_crl: Option<PathBuf>,
    min_version: TlsVersion,
    handshake_timeout: Duration,
}

impl std::fmt::Debug for RelayTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayTls")
            .field("identity", &self.identity)
            .field("hosts_crl", &self.hosts_crl)
            .field("agents_crl", &self.agents_crl)
            .finish_non_exhaustive()
    }
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// The protocol versions for a `min_version` (5.11).
pub fn protocol_versions(min: TlsVersion) -> &'static [&'static rustls::SupportedProtocolVersion] {
    static TLS12_UP: [&rustls::SupportedProtocolVersion; 2] =
        [&rustls::version::TLS13, &rustls::version::TLS12];
    static TLS13_ONLY: [&rustls::SupportedProtocolVersion; 1] = [&rustls::version::TLS13];
    match min {
        TlsVersion::V1_2 => &TLS12_UP,
        TlsVersion::V1_3 => &TLS13_ONLY,
    }
}

impl RelayTls {
    /// Loads the `[tls]` material (16.14): the relay chain and key, the two intermediates and
    /// the optional CRLs, and builds the first `ServerConfig`. Any failure is a startup error.
    pub fn load(cfg: &TlsSection) -> Result<Arc<RelayTls>, TlsError> {
        let chain = read_certs(&cfg.cert)?;
        let key = read_key(&cfg.key)?;
        let hosts_ca = read_certs(&cfg.hosts_ca)?.swap_remove(0);
        let agents_ca = read_certs(&cfg.agents_ca)?.swap_remove(0);

        let (_, leaf) =
            X509Certificate::from_der(chain[0].as_ref()).map_err(|e| TlsError::Parse {
                path: cfg.cert.clone(),
                reason: format!("not an X.509 certificate: {e}"),
            })?;
        let uri = single_wrap_uri(&leaf).map_err(TlsError::Identity)?;
        if uri.class != Class::Relay {
            return Err(TlsError::Identity(format!(
                "SAN URI {uri} is not a wrap://relay/ URI (5.2)"
            )));
        }
        let identity = RelayIdentity {
            uri,
            fp: wrap_proto::fp_of_der(chain[0].as_ref()),
            cert_der: chain[0].to_vec(),
        };

        let tls = RelayTls {
            config: ArcSwap::from_pointee(
                ServerConfig::builder_with_provider(provider())
                    .with_protocol_versions(protocol_versions(cfg.min_version))?
                    .with_no_client_auth()
                    .with_single_cert(chain.clone(), key.clone_key())?,
            ),
            identity,
            chain,
            key,
            hosts_ca,
            agents_ca,
            hosts_crl: cfg.hosts_crl.clone(),
            agents_crl: cfg.agents_crl.clone(),
            min_version: cfg.min_version,
            handshake_timeout: Duration::from_millis(cfg.handshake_timeout_ms),
        };
        tls.reload_crls()?;
        Ok(Arc::new(tls))
    }

    fn build_config(&self, now_ms: i64) -> Result<(ServerConfig, CrlReport), TlsError> {
        let mut report = CrlReport::default();
        let mut classes = Vec::with_capacity(2);
        let mut hints = Vec::with_capacity(2);
        for (class, ca, crl_path) in [
            (Class::Host, &self.hosts_ca, self.hosts_crl.as_deref()),
            (Class::Agent, &self.agents_ca, self.agents_crl.as_deref()),
        ] {
            let mut roots = RootCertStore::empty();
            roots.add(ca.clone())?;
            hints.extend(roots.subjects());
            let crl = match crl_path {
                Some(path) => Some(load_crl(path, ca, now_ms)?),
                None => None,
            };
            let mut builder =
                WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider());
            if let Some(crl) = &crl {
                // Default UnknownStatusPolicy::Deny and RevocationCheckDepth::Chain are kept (5.5).
                builder = builder.with_crls([crl.der.clone()]);
                report.loaded.push((class, crl.revoked, crl.next_update_ms));
            }
            let verifier = builder.build()?;
            let (_, parsed) =
                X509Certificate::from_der(ca.as_ref()).map_err(|e| TlsError::Parse {
                    path: PathBuf::from(format!("{class} CA")),
                    reason: format!("not an X.509 certificate: {e}"),
                })?;
            classes.push(ClassVerifier {
                class,
                subject_raw: parsed.subject().as_raw().to_vec(),
                verifier,
                crl_next_update_ms: crl.as_ref().map(|c| c.next_update_ms),
            });
        }
        let verifier = Arc::new(RelayClientVerifier { classes, hints });
        let config = ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(protocol_versions(self.min_version))?
            .with_client_cert_verifier(verifier)
            .with_single_cert(self.chain.clone(), self.key.clone_key())?;
        Ok((config, report))
    }

    /// (Re)loads the configured CRLs and swaps in a new `ServerConfig` (5.7). On failure the
    /// previous configuration stays in force and the error is returned for the caller to log;
    /// at start the caller treats it as fatal (fail closed once a CRL is configured).
    pub fn reload_crls(&self) -> Result<CrlReport, TlsError> {
        let (config, report) = self.build_config(wrap_proto::now_ms())?;
        self.config.store(Arc::new(config));
        Ok(report)
    }

    /// Whether any CRL is configured (and so [`RelayTls::reload_crls`] is worth scheduling).
    pub fn has_crls(&self) -> bool {
        self.hosts_crl.is_some() || self.agents_crl.is_some()
    }

    /// An acceptor over the configuration currently in force.
    pub fn acceptor(&self) -> TlsAcceptor {
        TlsAcceptor::from(self.config.load_full())
    }

    /// The outer handshake timeout (14.6, `tls.handshake_timeout_ms`).
    pub fn handshake_timeout(&self) -> Duration {
        self.handshake_timeout
    }

    /// The relay's identity (16.14).
    pub fn identity(&self) -> &RelayIdentity {
        &self.identity
    }

    /// The relay private key (the countersigning key, 14.7).
    pub fn private_key(&self) -> PrivateKeyDer<'static> {
        self.key.clone_key()
    }

    /// The intermediate of a class.
    pub fn ca(&self, class: Class) -> Option<&CertificateDer<'static>> {
        match class {
            Class::Host => Some(&self.hosts_ca),
            Class::Agent => Some(&self.agents_ca),
            Class::Relay => None,
        }
    }

    /// The identity of the dialer on an established connection (14.1, 14.3): the leaf must
    /// chain to Hosts-CA or Agents-CA (that decides the class), carry exactly one `wrap://` SAN
    /// URI (`auth_failed`, `no_san`), and the URI's class must be the issuing class.
    pub fn peer_identity(&self, conn: &rustls::CommonState) -> Result<PeerIdentity, ErrorObject> {
        let certs = conn
            .peer_certificates()
            .ok_or_else(|| ErrorObject::new(ErrorCode::AuthFailed, "no client certificate"))?;
        let leaf = certs
            .first()
            .ok_or_else(|| ErrorObject::new(ErrorCode::AuthFailed, "no client certificate"))?;
        let intermediates: Vec<CertificateDer<'_>> = certs.iter().skip(1).cloned().collect();
        self.identity_of(leaf, &intermediates)
    }

    /// [`RelayTls::peer_identity`] over raw certificates (the leaf first).
    pub fn identity_of(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
    ) -> Result<PeerIdentity, ErrorObject> {
        let class = self.class_of(leaf, intermediates).ok_or_else(|| {
            ErrorObject::new(
                ErrorCode::AuthFailed,
                "leaf chains to neither Hosts-CA nor Agents-CA",
            )
        })?;
        let (_, parsed) = X509Certificate::from_der(leaf.as_ref()).map_err(|e| {
            ErrorObject::new(ErrorCode::AuthFailed, format!("leaf does not parse: {e}"))
        })?;
        let uri = single_wrap_uri(&parsed).map_err(|reason| {
            ErrorObject::new(ErrorCode::AuthFailed, format!("no_san: {reason}"))
        })?;
        if uri.class != class {
            return Err(ErrorObject::new(
                ErrorCode::AuthFailed,
                format!("SAN URI {uri} issued by the {class} intermediate (class binding, 14.3)"),
            ));
        }
        Ok(PeerIdentity {
            uri,
            class,
            fp: wrap_proto::fp_of_der(leaf.as_ref()),
            subject: parsed.subject().to_string(),
        })
    }

    /// The class of the intermediate `leaf` chains to, decided by building the path to each
    /// intermediate alone with webpki (never by the subject or the SAN: 5.1).
    pub fn class_of(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
    ) -> Option<Class> {
        let ee = webpki::EndEntityCert::try_from(leaf).ok()?;
        let now = UnixTime::now();
        for (class, ca) in [
            (Class::Host, &self.hosts_ca),
            (Class::Agent, &self.agents_ca),
        ] {
            let Ok(anchor) = webpki::anchor_from_trusted_cert(ca) else {
                continue;
            };
            let anchors = [anchor];
            if ee
                .verify_for_usage(
                    webpki::ALL_VERIFICATION_ALGS,
                    &anchors,
                    intermediates,
                    now,
                    webpki::KeyUsage::client_auth(),
                    None,
                    None,
                )
                .is_ok()
            {
                return Some(class);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> PathBuf {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/pki");
        assert!(dir.join("root.crt").exists(), "the relay fixture PKI is missing (it is git-ignored: *.crt/*.key); generate it with `cargo test -p wrapd -- --ignored regenerate_relay_fixture_pki`");
        dir.join(name)
    }

    fn section() -> TlsSection {
        TlsSection {
            cert: fixture("edge-01.crt"),
            key: fixture("edge-01.key"),
            hosts_ca: fixture("hosts-ca.crt"),
            agents_ca: fixture("agents-ca.crt"),
            hosts_crl: None,
            agents_crl: None,
            min_version: TlsVersion::V1_2,
            handshake_timeout_ms: limits::TLS_HANDSHAKE_TIMEOUT_MS,
        }
    }

    #[test]
    fn loads_the_relay_identity_from_the_san() {
        let tls = RelayTls::load(&section()).unwrap();
        assert_eq!(tls.identity().uri.to_string(), "wrap://relay/edge-01");
        assert_eq!(tls.identity().fp.len(), 64);
        assert_eq!(
            tls.handshake_timeout(),
            Duration::from_millis(limits::TLS_HANDSHAKE_TIMEOUT_MS)
        );
        assert!(!tls.has_crls());
    }

    #[test]
    fn a_host_certificate_is_not_a_relay_identity() {
        let mut s = section();
        s.cert = fixture("build-07.crt");
        s.key = fixture("build-07.key");
        let err = RelayTls::load(&s).unwrap_err();
        assert!(matches!(err, TlsError::Identity(_)), "{err}");
        s.cert = fixture("hosts-ca.crt");
        s.key = fixture("hosts-ca.key");
        assert!(
            matches!(RelayTls::load(&s).unwrap_err(), TlsError::Identity(_)),
            "no SAN at all"
        );
        s.cert = fixture("edge-01.crt");
        s.key = fixture("build-07.key");
        assert!(
            matches!(RelayTls::load(&s).unwrap_err(), TlsError::Rustls(_)),
            "key/cert mismatch"
        );
        s.key = fixture("nope.key");
        assert!(matches!(
            RelayTls::load(&s).unwrap_err(),
            TlsError::Io { .. }
        ));
    }

    #[test]
    fn identity_of_decides_the_class_from_the_issuing_intermediate() {
        let tls = RelayTls::load(&section()).unwrap();
        let host = read_certs(&fixture("build-07.crt")).unwrap();
        let id = tls.identity_of(&host[0], &host[1..]).unwrap();
        assert_eq!(id.class, Class::Host);
        assert_eq!(id.uri.to_string(), "wrap://host/build-07");
        assert_eq!(id.fp, wrap_proto::fp_of_der(host[0].as_ref()));
        assert!(id.subject.contains("build-07"));
        // Without the intermediate in the presented chain the class is still found.
        let id2 = tls.identity_of(&host[0], &[]).unwrap();
        assert_eq!(id2, id);

        let agent = read_certs(&fixture("ci-07.crt")).unwrap();
        let id = tls.identity_of(&agent[0], &[]).unwrap();
        assert_eq!(id.class, Class::Agent);
        assert_eq!(id.uri.to_string(), "wrap://agent/ci-07");

        // The relay's own leaf chains to neither intermediate the verifier trusts.
        let relay = read_certs(&fixture("edge-01.crt")).unwrap();
        let err = tls.identity_of(&relay[0], &relay[1..]).unwrap_err();
        assert_eq!(err.code, ErrorCode::AuthFailed);
        // A CA certificate has no SAN.
        let ca = read_certs(&fixture("hosts-ca.crt")).unwrap();
        assert_eq!(
            tls.identity_of(&ca[0], &[]).unwrap_err().code,
            ErrorCode::AuthFailed
        );
    }

    #[test]
    fn crl_must_belong_to_its_intermediate() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = section();
        // A CRL "for agents" that is actually missing is a startup error (fail closed, 5.7).
        s.agents_crl = Some(dir.path().join("agents.crl"));
        assert!(matches!(
            RelayTls::load(&s).unwrap_err(),
            TlsError::Io { .. }
        ));
        fs::write(dir.path().join("agents.crl"), "not a crl").unwrap();
        assert!(matches!(
            RelayTls::load(&s).unwrap_err(),
            TlsError::Crl { .. }
        ));
    }

    #[test]
    fn protocol_versions_follow_min_version() {
        assert_eq!(protocol_versions(TlsVersion::V1_2).len(), 2);
        assert_eq!(protocol_versions(TlsVersion::V1_3).len(), 1);
        let mut s = section();
        s.min_version = TlsVersion::V1_3;
        assert!(RelayTls::load(&s).is_ok());
    }
}
