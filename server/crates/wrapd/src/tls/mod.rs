//! TLS for `wrapd` (`docs/PROTOCOL.md` section 5, 14.1): the inner WRAP `ServerConfig` behind an
//! `ArcSwap` with the [`WrapClientVerifier`] of 5.5, CRL loading and watching (5.7), host
//! certificate/key hot reload (5.10), peer identity extraction for `hello` (5.5 steps 5–6), and
//! the outer TLS client configuration for the relay (14.1).
//!
//! **Audit.** Every CRL load attempt produces a [`CrlLoadRecord`] (the `crl_load` fields of 15.5)
//! handed to a [`CrlAuditSink`], a small trait owned here so that this module does not depend on
//! the `audit` module; the app implements it over `AuditLog` (append `Record::CrlLoad`, mirror
//! Event Log 1401). Any `Fn(&CrlLoadRecord)` closure is a sink too.

mod crl;
mod relay;
mod verifier;
mod x509;

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::{ArcSwap, ArcSwapOption};
use parking_lot::Mutex;
use rustls::crypto::CryptoProvider;
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig, SupportedProtocolVersion};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;
use wrap_proto::envelope::{ErrorCode, ErrorObject};
use wrap_proto::uri::Class;

use crate::access::AccessState;
use crate::config::{RelayCfg, TlsCfg, TlsVersion};
use crate::identity::{HostIdentity, Principal};
use crate::policy::LoadTrigger;

pub use relay::relay_server_name;
pub use verifier::{auth_fail_reason, LifetimeExceeded, WrapClientVerifier, CERT_TIME_DEFER_MS};

use crl::LoadedCrl;
use verifier::{CrlGate, DeferredSet, VerifierSettings};

/// ALPN offered by the host (5.5); informational.
pub const ALPN_WRAP_1: &[u8] = b"wrap/1";

/// `crl_load.class` of the host's only CRL (15.5).
pub const CRL_CLASS_AGENTS: &str = "agents";

/// How long a `cert_time`-deferred fingerprint stays marked beyond the handshake timeout: long
/// enough for the `hello` deadline (at most 30 000 ms, table 18) to pass.
const DEFERRED_MARK_EXTRA: Duration = Duration::from_secs(60);

/// How many recently authenticated leaves are remembered so a CRL load can name the revoked
/// fingerprints among them ([`CrlEvent::Loaded`]).
const SEEN_CAP: usize = 4096;

/// How long a burst of file-system events is coalesced before material is re-read.
const RELOAD_DEBOUNCE: Duration = Duration::from_millis(250);

/// Capacity of the [`CrlEvent`] broadcast channel.
const EVENT_CAPACITY: usize = 16;

/// Why TLS material could not be loaded (a startup error at [`TlsState::new`]).
#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    /// A file could not be read.
    #[error("cannot read {path}: {source}")]
    Io {
        /// The file.
        path: PathBuf,
        /// The error.
        #[source]
        source: std::io::Error,
    },
    /// A file did not contain what it should (PEM, certificate, key).
    #[error("{path}: {reason}")]
    Material {
        /// The file.
        path: PathBuf,
        /// What is wrong.
        reason: String,
    },
    /// The host certificate does not carry exactly one `wrap://host/` URI SAN (16.14), or a
    /// reload would change the host identity.
    #[error("host identity: {0}")]
    Identity(String),
    /// rustls refused the configuration (key mismatch, unsupported key, ...).
    #[error("TLS configuration: {0}")]
    Rustls(#[from] rustls::Error),
    /// The client verifier could not be built.
    #[error("client verifier: {0}")]
    Verifier(String),
    /// Relay mode material is missing or invalid.
    #[error("relay TLS: {0}")]
    Relay(String),
}

/// The type-specific fields of a `crl_load` audit record (15.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrlLoadRecord {
    /// Whether the CRL is now in force.
    pub ok: bool,
    /// What caused the load.
    pub trigger: LoadTrigger,
    /// Always [`CRL_CLASS_AGENTS`] on the host.
    pub class: &'static str,
    /// The configured file.
    pub path: String,
    /// `thisUpdate` in Unix ms, when parsed.
    pub this_update: Option<i64>,
    /// `nextUpdate` in Unix ms, when parsed and present.
    pub next_update: Option<i64>,
    /// Number of revoked entries, when loaded.
    pub revoked_count: Option<u64>,
    /// Why the load failed; `None` when `ok`.
    pub error: Option<String>,
}

/// Receiver of `crl_load` records. Implemented by the app over `AuditLog` (and Event Log 1401).
pub trait CrlAuditSink: Send + Sync {
    /// Records one load attempt.
    fn crl_load(&self, rec: &CrlLoadRecord);
}

impl<F: Fn(&CrlLoadRecord) + Send + Sync> CrlAuditSink for F {
    fn crl_load(&self, rec: &CrlLoadRecord) {
        self(rec);
    }
}

/// Broadcast after every successful CRL load (5.7: the live-session scan).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CrlEvent {
    /// A CRL is in force. `revoked_fps` are the fingerprints, among the leaves recently seen by
    /// [`TlsState::peer_identity`], that it lists; the session manager should still call
    /// [`TlsState::is_revoked`] on each live session's leaf, which is authoritative.
    Loaded {
        /// Revoked fingerprints among recently seen leaves.
        revoked_fps: Vec<String>,
    },
}

/// The authenticated peer of an inner WRAP connection (5.5 steps 5–6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerIdentity {
    /// SAN URI, fingerprint and RFC 4514 subject of the leaf.
    pub principal: Principal,
    /// The handshake was accepted under the `cert_time` deferral: the connection admits only a
    /// `hello`, answered `auth_clock` (5.5 step 6).
    pub cert_time_invalid: bool,
    /// `"1.3"` or `"1.2"` (audit `auth_ok.tls.version`).
    pub tls_version: String,
    /// The negotiated cipher suite name (audit `auth_ok.tls.cipher`).
    pub cipher: String,
}

/// The single `wrap://<class>/` URI and the **key** fingerprint (5.12) of a certificate.
pub fn certificate_identity(
    der: &[u8],
    class: Class,
) -> Result<(wrap_proto::uri::WrapUri, String), String> {
    let facts = x509::leaf_facts(der)?;
    let uri = x509::single_wrap_uri(&facts, class)?;
    Ok((uri, wrap_proto::keys::key_fp(&facts.spki)))
}

/// Host certificate chain, key and the identity taken from it.
struct HostMaterial {
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    identity: HostIdentity,
}

/// Leaves recently seen by `peer_identity`, for naming revoked fingerprints on a CRL load.
#[derive(Default)]
struct Seen {
    order: VecDeque<String>,
    by_fp: std::collections::HashMap<String, (Vec<u8>, Vec<u8>)>,
}

/// TLS state shared by the transports (ARCHITECTURE.md `tls`).
pub struct TlsState {
    cfg: TlsCfg,
    /// `enroll.enabled` (5.10): the inner handshake completes without a client certificate.
    enroll: bool,
    /// `access.enabled` (5.12): bare keys of `access.toml` authenticate too.
    access: Option<Arc<AccessState>>,
    provider: Arc<CryptoProvider>,
    server: ArcSwap<ServerConfig>,
    host: ArcSwap<HostMaterial>,
    agents_ca: Vec<CertificateDer<'static>>,
    crl: ArcSwapOption<LoadedCrl>,
    deferred: Arc<DeferredSet>,
    seen: Mutex<Seen>,
    crl_events: broadcast::Sender<CrlEvent>,
    audit: Arc<dyn CrlAuditSink>,
    reload_lock: Mutex<()>,
}

impl std::fmt::Debug for TlsState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsState")
            .field("host", &self.host.load().identity)
            .field("crl_loaded", &self.crl.load().is_some())
            .finish_non_exhaustive()
    }
}

fn read_file(path: &Path) -> Result<Vec<u8>, TlsError> {
    std::fs::read(path).map_err(|source| TlsError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn material(path: &Path, reason: impl Into<String>) -> TlsError {
    TlsError::Material {
        path: path.to_path_buf(),
        reason: reason.into(),
    }
}

/// All certificates of a PEM file (or the single certificate of a DER file).
fn read_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let bytes = read_file(path)?;
    if !bytes.windows(10).any(|w| w == b"-----BEGIN") {
        return Ok(vec![CertificateDer::from(bytes)]);
    }
    let certs = rustls_pemfile::certs(&mut std::io::BufReader::new(bytes.as_slice()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| material(path, format!("invalid PEM: {e}")))?;
    if certs.is_empty() {
        return Err(material(path, "no CERTIFICATE block"));
    }
    Ok(certs)
}

fn read_key(path: &Path) -> Result<PrivateKeyDer<'static>, TlsError> {
    let bytes = read_file(path)?;
    rustls_pemfile::private_key(&mut std::io::BufReader::new(bytes.as_slice()))
        .map_err(|e| material(path, format!("invalid PEM: {e}")))?
        .ok_or_else(|| material(path, "no PRIVATE KEY block"))
}

fn versions(min: TlsVersion) -> &'static [&'static SupportedProtocolVersion] {
    static BOTH: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13, &rustls::version::TLS12];
    static ONLY_13: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];
    match min {
        TlsVersion::V1_2 => BOTH,
        TlsVersion::V1_3 => ONLY_13,
    }
}

impl TlsState {
    /// Loads the host chain and key (whose single `wrap://host/` SAN URI is the host identity,
    /// 16.14), Agents-CA and, when configured, the agents CRL (`crl_load` trigger `start`), and
    /// builds the inner `ServerConfig`. A configured CRL that fails to load is **not** a startup
    /// error: the host runs and refuses every handshake until a valid CRL loads (5.7).
    pub fn new(cfg: &TlsCfg, audit: Arc<dyn CrlAuditSink>) -> Result<Arc<TlsState>, TlsError> {
        Self::with_access(cfg, false, None, audit)
    }

    /// [`TlsState::new`] with `enroll.enabled` (5.10): when `enroll` is true the inner handshake
    /// requests but does not require a client certificate, so an enrollment connection (one
    /// that presented none) can reach the `enroll` / `enroll_poll` handler. A presented
    /// certificate is verified exactly as without enrollment.
    pub fn with_enrollment(
        cfg: &TlsCfg,
        enroll: bool,
        audit: Arc<dyn CrlAuditSink>,
    ) -> Result<Arc<TlsState>, TlsError> {
        Self::with_access(cfg, enroll, None, audit)
    }

    /// [`TlsState::with_enrollment`] with the access keys of 5.12. With `access` the Agents-CA
    /// file may be absent: the host then accepts access keys only.
    pub fn with_access(
        cfg: &TlsCfg,
        enroll: bool,
        access: Option<Arc<AccessState>>,
        audit: Arc<dyn CrlAuditSink>,
    ) -> Result<Arc<TlsState>, TlsError> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let host = Self::load_host(cfg, &provider)?;
        let agents_ca = if access.is_some() && !enroll && !cfg.agents_ca.exists() {
            tracing::info!("no Agents-CA certificate: only access keys authenticate");
            Vec::new()
        } else {
            read_certs(&cfg.agents_ca)?
        };
        let deferred = Arc::new(DeferredSet::new(
            Duration::from_millis(cfg.handshake_timeout_ms) + DEFERRED_MARK_EXTRA,
        ));
        let (crl_events, _) = broadcast::channel(EVENT_CAPACITY);
        // Until a CRL loads, a configured CRL gates every handshake closed (5.7).
        let initial = Self::build_server(
            cfg,
            enroll,
            access.as_ref(),
            &provider,
            &host,
            &agents_ca,
            None,
            &deferred,
        )?;
        let state = Arc::new(TlsState {
            cfg: cfg.clone(),
            enroll,
            access,
            provider,
            server: ArcSwap::from_pointee(initial),
            host: ArcSwap::from_pointee(host),
            agents_ca,
            crl: ArcSwapOption::empty(),
            deferred,
            seen: Mutex::new(Seen::default()),
            crl_events,
            audit,
            reload_lock: Mutex::new(()),
        });
        if state.cfg.agents_crl.is_some() {
            // Rebuilds the server configuration itself on success.
            state.reload_crl(LoadTrigger::Start);
        }
        Ok(state)
    }

    fn load_host(cfg: &TlsCfg, provider: &CryptoProvider) -> Result<HostMaterial, TlsError> {
        let chain = read_certs(&cfg.host_cert)?;
        let key = read_key(&cfg.host_key)?;
        // Key/certificate consistency (catches a half-replaced pair on reload).
        rustls::sign::CertifiedKey::from_der(chain.clone(), key.clone_key(), provider)?;
        let facts = x509::leaf_facts(chain[0].as_ref()).map_err(|e| material(&cfg.host_cert, e))?;
        let uri = x509::single_wrap_uri(&facts, Class::Host).map_err(TlsError::Identity)?;
        Ok(HostMaterial {
            chain,
            key,
            identity: HostIdentity {
                name: uri.name.clone(),
                uri,
                fp: facts.fp,
            },
        })
    }

    fn crl_gate(&self) -> CrlGate {
        match (&self.cfg.agents_crl, self.crl.load().as_ref()) {
            (None, _) => CrlGate::NotConfigured,
            (Some(_), None) => CrlGate::Missing,
            (Some(_), Some(c)) => CrlGate::Loaded {
                next_update_ms: c.next_update_ms,
            },
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_server(
        cfg: &TlsCfg,
        enroll: bool,
        access: Option<&Arc<AccessState>>,
        provider: &Arc<CryptoProvider>,
        host: &HostMaterial,
        agents_ca: &[CertificateDer<'static>],
        crl: Option<(CrlGate, Option<&LoadedCrl>)>,
        deferred: &Arc<DeferredSet>,
    ) -> Result<ServerConfig, TlsError> {
        let mut roots = RootCertStore::empty();
        for ca in agents_ca {
            roots
                .add(ca.clone())
                .map_err(|e| material(&cfg.agents_ca, format!("not a usable trust anchor: {e}")))?;
        }
        let (gate, loaded) = crl.unwrap_or((
            if cfg.agents_crl.is_some() {
                CrlGate::Missing
            } else {
                CrlGate::NotConfigured
            },
            None,
        ));
        // Default UnknownStatusPolicy::Deny and RevocationCheckDepth::Chain are kept (5.5).
        let inner = if roots.is_empty() {
            None
        } else {
            let mut builder =
                WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(provider));
            if let Some(c) = loaded {
                builder = builder.with_crls(vec![c.der.clone()]);
            }
            Some(
                builder
                    .build()
                    .map_err(|e| TlsError::Verifier(e.to_string()))?,
            )
        };
        let verifier = WrapClientVerifier::new(
            inner,
            access.cloned(),
            Arc::clone(provider),
            gate,
            VerifierSettings {
                notbefore_tolerance_ms: cfg.notbefore_tolerance_ms,
                crl_max_staleness_ms: cfg.crl_max_staleness_ms,
                agent_max_lifetime_days: cfg.agent_max_lifetime_days,
                client_auth_mandatory: !enroll,
            },
            Arc::clone(deferred),
        );
        let mut config = ServerConfig::builder_with_provider(Arc::clone(provider))
            .with_protocol_versions(versions(cfg.min_version))?
            .with_client_cert_verifier(Arc::new(verifier))
            .with_single_cert(host.chain.clone(), host.key.clone_key())?;
        config.alpn_protocols = vec![ALPN_WRAP_1.to_vec()];
        config.require_ems = true;
        Ok(config)
    }

    fn rebuild_server(&self) -> Result<(), TlsError> {
        let crl = self.crl.load_full();
        let config = Self::build_server(
            &self.cfg,
            self.enroll,
            self.access.as_ref(),
            &self.provider,
            &self.host.load(),
            &self.agents_ca,
            Some((self.crl_gate(), crl.as_deref())),
            &self.deferred,
        )?;
        self.server.store(Arc::new(config));
        Ok(())
    }

    /// The inner WRAP acceptor (5.5) built from the configuration in force; call it per
    /// connection so that reloads take effect for new handshakes.
    pub fn acceptor(&self) -> tokio_rustls::TlsAcceptor {
        tokio_rustls::TlsAcceptor::from(self.server.load_full())
    }

    /// The `ServerConfig` in force (for tests and diagnostics).
    pub fn server_config(&self) -> Arc<ServerConfig> {
        self.server.load_full()
    }

    /// Whether the inner handshake completes without a client certificate (`enroll.enabled`,
    /// 5.10). Such a connection is an enrollment connection and never carries a session.
    pub fn enrollment_enabled(&self) -> bool {
        self.enroll
    }

    /// The outer TLS connector to the relay (14.1): the host certificate as client certificate,
    /// the relay verified against `tls.root` (anchor) and `tls.relays_ca` (required issuer), its
    /// SAN URI equal to `relay.uri`, and `relay.pins` when non-empty. Built per call from the
    /// material in force. Use [`relay_server_name`] for the `ServerName` argument.
    pub fn relay_connector(
        &self,
        relay: &RelayCfg,
    ) -> Result<tokio_rustls::TlsConnector, TlsError> {
        let root_path = self
            .cfg
            .root
            .as_ref()
            .ok_or_else(|| TlsError::Relay("tls.root is not configured".into()))?;
        let relays_ca_path = self
            .cfg
            .relays_ca
            .as_ref()
            .ok_or_else(|| TlsError::Relay("tls.relays_ca is not configured".into()))?;
        let root = read_certs(root_path)?.remove(0);
        let relays_ca = read_certs(relays_ca_path)?.remove(0);
        let verifier = relay::RelayServerVerifier::new(
            &root,
            relays_ca,
            relay.uri.clone(),
            relay.pins.clone(),
            Arc::clone(&self.provider),
        )
        .map_err(TlsError::Relay)?;
        let host = self.host.load();
        let mut config = ClientConfig::builder_with_provider(Arc::clone(&self.provider))
            .with_protocol_versions(versions(self.cfg.min_version))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_client_auth_cert(host.chain.clone(), host.key.clone_key())?;
        config.enable_sni = false;
        config.require_ems = true;
        Ok(tokio_rustls::TlsConnector::from(Arc::new(config)))
    }

    /// This host's identity (the SAN URI of `host.crt`, its fingerprint and name).
    pub fn host_identity(&self) -> HostIdentity {
        self.host.load().identity.clone()
    }

    /// 5.5 steps 5–6 on an established inner connection: the leaf's single `wrap://agent/` SAN
    /// URI (else `auth_failed`, details `reason: "no_san"`), fingerprint and subject, whether the
    /// handshake was a `cert_time` deferral, and the negotiated version and suite. Pins, policy
    /// and post-handshake revocation (steps 7–9) are the caller's: see [`TlsState::is_revoked`].
    pub fn peer_identity(&self, conn: &rustls::CommonState) -> Result<PeerIdentity, ErrorObject> {
        let no_san = |msg: String| {
            ErrorObject::new(ErrorCode::AuthFailed, msg)
                .with_details(serde_json::json!({ "reason": "no_san" }))
        };
        let leaf = conn
            .peer_certificates()
            .and_then(|c| c.first())
            .ok_or_else(|| no_san("no client certificate".to_owned()))?;
        let facts = x509::leaf_facts(leaf.as_ref()).map_err(no_san)?;
        let now = wrap_proto::time::now_ms();
        // 5.12: a bare key's name and fingerprint come from access.toml, never from the
        // certificate that carried it.
        let known = match &self.access {
            Some(a) if facts.self_issued => {
                Some(a.current().key(&facts.spki, now).cloned().map_err(|_| {
                    ErrorObject::new(
                        ErrorCode::AuthFailed,
                        "the access key was removed or has expired",
                    )
                    .with_details(serde_json::json!({ "reason": "access_key" }))
                })?)
            }
            _ => None,
        };
        let is_key = known.is_some();
        let (uri, fp) = match known {
            Some(k) => (k.uri, k.fp),
            None => (
                x509::single_wrap_uri(&facts, Class::Agent).map_err(no_san)?,
                facts.fp.clone(),
            ),
        };
        let tolerance = i64::try_from(self.cfg.notbefore_tolerance_ms).unwrap_or(i64::MAX);
        let out_of_window =
            facts.not_before_ms > now.saturating_add(tolerance) || now >= facts.not_after_ms;
        let cert_time_invalid = !is_key && (self.deferred.contains(&facts.fp) || out_of_window);
        if !is_key {
            self.remember(&facts);
        }
        let tls_version = match conn.protocol_version() {
            Some(rustls::ProtocolVersion::TLSv1_3) => "1.3".to_owned(),
            Some(rustls::ProtocolVersion::TLSv1_2) => "1.2".to_owned(),
            Some(other) => format!("{other:?}"),
            None => String::new(),
        };
        let cipher = conn
            .negotiated_cipher_suite()
            .map(|s| format!("{:?}", s.suite()))
            .unwrap_or_default();
        Ok(PeerIdentity {
            principal: Principal {
                uri,
                fp,
                subject: facts.subject,
            },
            cert_time_invalid,
            tls_version,
            cipher,
        })
    }

    fn remember(&self, facts: &x509::LeafFacts) {
        let mut seen = self.seen.lock();
        if seen.by_fp.contains_key(&facts.fp) {
            return;
        }
        if seen.order.len() >= SEEN_CAP {
            if let Some(old) = seen.order.pop_front() {
                seen.by_fp.remove(&old);
            }
        }
        seen.order.push_back(facts.fp.clone());
        seen.by_fp.insert(
            facts.fp.clone(),
            (facts.issuer_raw.clone(), facts.serial.clone()),
        );
    }

    /// Whether the CRL in force lists `leaf_der` (5.5 step 9, 5.7 live-session scan). `false`
    /// when no CRL is loaded or the leaf cannot be parsed. A leaf that carried an access key
    /// (5.12) is revoked once `access.toml` no longer accepts the key.
    pub fn is_revoked(&self, leaf_der: &[u8]) -> bool {
        if let Some(a) = &self.access {
            if let Ok(f) = x509::leaf_facts(leaf_der) {
                if f.self_issued {
                    return a
                        .current()
                        .key(&f.spki, wrap_proto::time::now_ms())
                        .is_err();
                }
            }
        }
        let Some(crl) = self.crl.load_full() else {
            return false;
        };
        match x509::leaf_facts(leaf_der) {
            Ok(f) => f.issuer_raw == crl.issuer_raw && crl.revoked.contains(&f.serial),
            Err(_) => false,
        }
    }

    /// Re-reads the agents CRL (5.7) and records `crl_load`. On success the CRL is swapped in,
    /// the server configuration rebuilt and [`CrlEvent::Loaded`] broadcast; on failure the
    /// last-known-good CRL (if any) stays in force. Returns whether the load succeeded.
    pub fn reload_crl(&self, trigger: LoadTrigger) -> bool {
        let Some(path) = self.cfg.agents_crl.clone() else {
            return false;
        };
        let _guard = self.reload_lock.lock();
        let now = wrap_proto::time::now_ms();
        let result = crl::load_crl(
            &path,
            &self.agents_ca,
            &self.provider,
            now,
            self.cfg.crl_this_update_tolerance_ms,
        );
        let path_str = path.display().to_string();
        match result {
            Ok(loaded) => {
                let rec = CrlLoadRecord {
                    ok: true,
                    trigger,
                    class: CRL_CLASS_AGENTS,
                    path: path_str,
                    this_update: Some(loaded.this_update_ms),
                    next_update: loaded.next_update_ms,
                    revoked_count: Some(loaded.revoked.len() as u64),
                    error: None,
                };
                let previous = self.crl.swap(Some(Arc::new(loaded)));
                if let Err(e) = self.rebuild_server() {
                    // Cannot happen for a CRL webpki already parsed; keep the old state.
                    self.crl.store(previous);
                    let rec = CrlLoadRecord {
                        ok: false,
                        error: Some(e.to_string()),
                        ..rec
                    };
                    tracing::error!(error = %e, "CRL accepted but the verifier could not be rebuilt");
                    self.audit.crl_load(&rec);
                    return false;
                }
                tracing::info!(
                    revoked = rec.revoked_count,
                    trigger = trigger.as_str(),
                    "agents CRL loaded"
                );
                self.audit.crl_load(&rec);
                let revoked_fps = self.revoked_among_seen();
                let _ = self.crl_events.send(CrlEvent::Loaded { revoked_fps });
                true
            }
            Err(error) => {
                tracing::error!(error = %error, keeps_last_known_good = self.crl.load().is_some(), "agents CRL load failed");
                self.audit.crl_load(&CrlLoadRecord {
                    ok: false,
                    trigger,
                    class: CRL_CLASS_AGENTS,
                    path: path_str,
                    this_update: None,
                    next_update: None,
                    revoked_count: None,
                    error: Some(error),
                });
                false
            }
        }
    }

    fn revoked_among_seen(&self) -> Vec<String> {
        let Some(crl) = self.crl.load_full() else {
            return Vec::new();
        };
        let seen = self.seen.lock();
        let mut fps: Vec<String> = seen
            .by_fp
            .iter()
            .filter(|(_, (issuer, serial))| {
                *issuer == crl.issuer_raw && crl.revoked.contains(serial)
            })
            .map(|(fp, _)| fp.clone())
            .collect();
        fps.sort();
        fps
    }

    /// Re-reads `host.crt` / `host.key` (5.10). A pair that does not load, does not match, or
    /// names a different host URI is refused and the material in force is kept.
    pub fn reload_host(&self) -> Result<(), TlsError> {
        let _guard = self.reload_lock.lock();
        let fresh = Self::load_host(&self.cfg, &self.provider)?;
        let current = self.host.load();
        if fresh.identity.uri != current.identity.uri {
            return Err(TlsError::Identity(format!(
                "the new host certificate names {} but this host is {}",
                fresh.identity.uri, current.identity.uri
            )));
        }
        let changed = fresh.identity.fp != current.identity.fp;
        let previous = self.host.swap(Arc::new(fresh));
        if let Err(e) = self.rebuild_server() {
            self.host.store(previous);
            return Err(e);
        }
        if changed {
            tracing::info!(fp = %self.host.load().identity.fp, "host certificate reloaded");
        }
        Ok(())
    }

    /// Receives [`CrlEvent::Loaded`] after every successful CRL load.
    pub fn subscribe_crl(&self) -> broadcast::Receiver<CrlEvent> {
        self.crl_events.subscribe()
    }

    /// Watches `host.crt`, `host.key` and `agents.crl` (their directories) and reloads on change,
    /// and re-reads the CRL every `tls.crl_reload_ms` (trigger `periodic`). Runs until
    /// `shutdown`. Must be called within a tokio runtime.
    pub fn start_watchers(self: &Arc<Self>, shutdown: CancellationToken) {
        const HOST_CERT: usize = 0;
        const HOST_KEY: usize = 1;
        const CRL: usize = 2;
        let mut paths = vec![self.cfg.host_cert.clone(), self.cfg.host_key.clone()];
        if let Some(p) = &self.cfg.agents_crl {
            paths.push(p.clone());
        }
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<usize>();
        let watcher = crate::policy::watch_files(&paths, move |i| {
            let _ = tx.send(i);
        });
        let state = Arc::clone(self);
        let crl_configured = self.cfg.agents_crl.is_some();
        let period = Duration::from_millis(self.cfg.crl_reload_ms);
        tokio::spawn(async move {
            let _watcher = watcher;
            let mut periodic = tokio::time::interval(period);
            periodic.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            periodic.tick().await;
            loop {
                let (host, crl, trigger) = tokio::select! {
                    () = shutdown.cancelled() => break,
                    ev = rx.recv() => match ev {
                        None => {
                            periodic.tick().await;
                            (false, crl_configured, LoadTrigger::Periodic)
                        }
                        Some(first) => {
                            tokio::time::sleep(RELOAD_DEBOUNCE).await;
                            let mut hit = vec![first];
                            while let Ok(i) = rx.try_recv() {
                                hit.push(i);
                            }
                            (
                                hit.iter().any(|i| *i == HOST_CERT || *i == HOST_KEY),
                                hit.contains(&CRL),
                                LoadTrigger::Change,
                            )
                        }
                    },
                    _ = periodic.tick() => (false, crl_configured, LoadTrigger::Periodic),
                };
                let st = Arc::clone(&state);
                let _ = tokio::task::spawn_blocking(move || {
                    if host {
                        if let Err(e) = st.reload_host() {
                            tracing::warn!(error = %e, "host certificate reload refused; keeping the material in force");
                        }
                    }
                    if crl {
                        st.reload_crl(trigger);
                    }
                })
                .await;
            }
        });
    }
}

#[cfg(test)]
mod tests;
