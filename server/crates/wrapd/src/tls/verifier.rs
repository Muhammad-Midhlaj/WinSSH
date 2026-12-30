//! `WrapClientVerifier` (`docs/PROTOCOL.md` 5.5): the rustls `WebPkiClientVerifier` (Agents-CA
//! only, CRLs with the default deny-unknown / whole-chain policy) plus the four WRAP additions:
//! CRL staleness (fail closed, 5.7), the `notBefore` tolerance, the `cert_time` deferral and the
//! agent lifetime cap. Every check uses the `now` rustls passes in, so tests can drive it.
//!
//! With `access.enabled` (5.12) a **self-issued** certificate is only the envelope of a bare key:
//! it is accepted exactly when that key is in `access.toml`, and nothing else in it counts (not
//! its names, not its dates). Everything else takes the certificate path, which without an
//! Agents-CA accepts nobody. The handshake signature proves possession on both paths.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error, OtherError, SignatureScheme,
};
use rustls_pki_types::{CertificateDer, UnixTime};

use super::x509::leaf_facts;
use crate::access::{AccessState, KeyRefusal};

/// The `cert_time` deferral window of 5.5 / 5.8 (fixed by the spec, not configurable): a
/// certificate whose validity window is within this distance of `now` is accepted at the
/// handshake and its `hello` answered `auth_clock`.
pub const CERT_TIME_DEFER_MS: u64 = 86_400_000;

/// Milliseconds per day, for `tls.agent_max_lifetime_days`.
const MS_PER_DAY: u64 = 86_400_000;

/// The handshake was refused because the agent certificate's lifetime exceeds the cap
/// (audit `auth_fail` reason `lifetime`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LifetimeExceeded;

impl fmt::Display for LifetimeExceeded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("agent certificate lifetime exceeds tls.agent_max_lifetime_days")
    }
}

impl std::error::Error for LifetimeExceeded {}

/// The `auth_fail` reason (15.5) for a failed handshake: `crl_stale`, `revoked`, `cert_time`,
/// `lifetime` or `chain` (everything else). Used by the transports when the acceptor fails.
pub fn auth_fail_reason(err: &Error) -> &'static str {
    match err {
        Error::InvalidCertificate(ce) => match ce {
            CertificateError::ExpiredRevocationList
            | CertificateError::ExpiredRevocationListContext { .. } => "crl_stale",
            CertificateError::Revoked => "revoked",
            CertificateError::Expired
            | CertificateError::ExpiredContext { .. }
            | CertificateError::NotValidYet
            | CertificateError::NotValidYetContext { .. } => "cert_time",
            CertificateError::Other(OtherError(e))
                if e.downcast_ref::<LifetimeExceeded>().is_some() =>
            {
                "lifetime"
            }
            _ => "chain",
        },
        _ => "chain",
    }
}

/// Leaf fingerprints whose handshake was accepted under the `cert_time` deferral, kept for a
/// short time so that `peer_identity` can mark the connection (5.5).
#[derive(Debug)]
pub(crate) struct DeferredSet {
    ttl: Duration,
    map: Mutex<HashMap<String, Instant>>,
}

impl DeferredSet {
    pub(crate) fn new(ttl: Duration) -> Self {
        DeferredSet {
            ttl,
            map: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn insert(&self, fp: String) {
        let now = Instant::now();
        let mut map = self.map.lock();
        map.retain(|_, until| *until > now);
        map.insert(fp, now + self.ttl);
    }

    pub(crate) fn contains(&self, fp: &str) -> bool {
        self.map
            .lock()
            .get(fp)
            .is_some_and(|until| *until > Instant::now())
    }
}

/// The CRL state a verifier was built with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CrlGate {
    /// `tls.agents_crl` is not configured: no revocation checking.
    NotConfigured,
    /// Configured but no valid CRL has loaded: every handshake is refused (fail closed, 5.7).
    Missing,
    /// A CRL is loaded; stale (and refused) once `now > next_update + crl_max_staleness`.
    Loaded {
        /// `nextUpdate` in Unix ms, `None` when the CRL has none.
        next_update_ms: Option<i64>,
    },
}

/// The client certificate verifier of 5.5.
pub struct WrapClientVerifier {
    /// The Agents-CA verifier; `None` on a host that accepts access keys only.
    inner: Option<Arc<dyn ClientCertVerifier>>,
    access: Option<Arc<AccessState>>,
    provider: Arc<CryptoProvider>,
    crl: CrlGate,
    client_auth_mandatory: bool,
    notbefore_tolerance_ms: u64,
    time_defer_ms: u64,
    crl_max_staleness_ms: u64,
    agent_max_lifetime_ms: u64,
    deferred: Arc<DeferredSet>,
}

impl fmt::Debug for WrapClientVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WrapClientVerifier")
            .field("crl", &self.crl)
            .field("client_auth_mandatory", &self.client_auth_mandatory)
            .field("notbefore_tolerance_ms", &self.notbefore_tolerance_ms)
            .field("agent_max_lifetime_ms", &self.agent_max_lifetime_ms)
            .finish_non_exhaustive()
    }
}

/// The settings of a [`WrapClientVerifier`] (from `[tls]` and `[enroll]`, 16.14).
#[derive(Debug, Clone, Copy)]
pub(crate) struct VerifierSettings {
    pub notbefore_tolerance_ms: u64,
    pub crl_max_staleness_ms: u64,
    pub agent_max_lifetime_days: u32,
    /// `false` only with `enroll.enabled = true` (5.10): the handshake then REQUESTS a client
    /// certificate but completes without one; a presented certificate is verified exactly as
    /// otherwise, and a connection without one is admitted to enrollment only.
    pub client_auth_mandatory: bool,
}

fn unix_ms(t: UnixTime) -> i64 {
    i64::try_from(t.as_secs())
        .unwrap_or(i64::MAX)
        .saturating_mul(1000)
}

fn at_ms(ms: i64) -> UnixTime {
    UnixTime::since_unix_epoch(Duration::from_millis(u64::try_from(ms).unwrap_or(0)))
}

fn is_not_valid_yet(e: &Error) -> bool {
    matches!(
        e,
        Error::InvalidCertificate(
            CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. }
        )
    )
}

fn is_expired(e: &Error) -> bool {
    matches!(
        e,
        Error::InvalidCertificate(
            CertificateError::Expired | CertificateError::ExpiredContext { .. }
        )
    )
}

impl WrapClientVerifier {
    pub(crate) fn new(
        inner: Option<Arc<dyn ClientCertVerifier>>,
        access: Option<Arc<AccessState>>,
        provider: Arc<CryptoProvider>,
        crl: CrlGate,
        settings: VerifierSettings,
        deferred: Arc<DeferredSet>,
    ) -> Self {
        WrapClientVerifier {
            inner,
            access,
            provider,
            crl,
            client_auth_mandatory: settings.client_auth_mandatory,
            notbefore_tolerance_ms: settings.notbefore_tolerance_ms,
            time_defer_ms: CERT_TIME_DEFER_MS,
            crl_max_staleness_ms: settings.crl_max_staleness_ms,
            agent_max_lifetime_ms: u64::from(settings.agent_max_lifetime_days)
                .saturating_mul(MS_PER_DAY),
            deferred,
        }
    }

    /// 5.12: `Some` when the certificate is the envelope of a bare key and access keys are on.
    fn check_access_key(
        &self,
        facts: &super::x509::LeafFacts,
        now_ms: i64,
    ) -> Option<Result<ClientCertVerified, Error>> {
        let access = self.access.as_ref()?;
        if !facts.self_issued {
            return None;
        }
        Some(match access.current().key(&facts.spki, now_ms) {
            Ok(_) => Ok(ClientCertVerified::assertion()),
            Err(KeyRefusal::Expired) => Err(CertificateError::Expired.into()),
            Err(KeyRefusal::Unknown) => Err(CertificateError::UnknownIssuer.into()),
        })
    }

    fn check_crl_gate(&self, now_ms: i64) -> Result<(), Error> {
        match self.crl {
            CrlGate::NotConfigured => Ok(()),
            CrlGate::Missing => Err(CertificateError::ExpiredRevocationList.into()),
            CrlGate::Loaded {
                next_update_ms: None,
            } => Ok(()),
            CrlGate::Loaded {
                next_update_ms: Some(next),
            } => {
                let staleness = i64::try_from(self.crl_max_staleness_ms).unwrap_or(i64::MAX);
                if now_ms > next.saturating_add(staleness) {
                    Err(CertificateError::ExpiredRevocationList.into())
                } else {
                    Ok(())
                }
            }
        }
    }

    /// The Agents-CA chain check of 5.5.
    fn verify_chain(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        match &self.inner {
            Some(v) => v.verify_client_cert(end_entity, intermediates, now),
            None => Err(CertificateError::UnknownIssuer.into()),
        }
    }

    fn check_lifetime(&self, not_before_ms: i64, not_after_ms: i64) -> Result<(), Error> {
        let lifetime = not_after_ms.saturating_sub(not_before_ms);
        if lifetime < 0 || lifetime.unsigned_abs() > self.agent_max_lifetime_ms {
            return Err(CertificateError::Other(OtherError(Arc::new(LifetimeExceeded))).into());
        }
        Ok(())
    }

    /// The `cert_time` deferral: the certificate failed only on time and its window is within
    /// `time_defer` of `now`. Re-verify at a time inside the window to prove nothing else is
    /// wrong, then accept and mark the fingerprint.
    fn defer(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now_ms: i64,
        facts: &super::x509::LeafFacts,
        original: Error,
    ) -> Result<ClientCertVerified, Error> {
        let defer = i64::try_from(self.time_defer_ms).unwrap_or(i64::MAX);
        let probe_ms = if now_ms < facts.not_before_ms {
            if facts.not_before_ms - now_ms > defer {
                return Err(original);
            }
            facts.not_before_ms
        } else if now_ms >= facts.not_after_ms {
            if now_ms - facts.not_after_ms > defer {
                return Err(original);
            }
            // notAfter is the last valid second; webpki refuses at `time >= notAfter`.
            facts
                .not_after_ms
                .saturating_sub(1000)
                .max(facts.not_before_ms)
        } else {
            return Err(original);
        };
        let verified = self.verify_chain(end_entity, intermediates, at_ms(probe_ms))?;
        self.check_lifetime(facts.not_before_ms, facts.not_after_ms)?;
        self.deferred.insert(facts.fp.clone());
        tracing::warn!(fp = %facts.fp, "agent certificate outside its validity window; deferring to hello (cert_time)");
        Ok(verified)
    }
}

impl ClientCertVerifier for WrapClientVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        self.client_auth_mandatory
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        match &self.inner {
            // A hint naming Agents-CA alone would tell a client to hold back its bare key.
            Some(v) if self.access.is_none() => v.root_hint_subjects(),
            _ => &[],
        }
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        let now_ms = unix_ms(now);
        let facts = leaf_facts(end_entity.as_ref());
        if let Some(r) = facts
            .as_ref()
            .ok()
            .and_then(|f| self.check_access_key(f, now_ms))
        {
            return r;
        }
        self.check_crl_gate(now_ms)?;
        let facts = match facts {
            Ok(f) => f,
            // Let webpki produce the precise encoding error.
            Err(_) => return self.verify_chain(end_entity, intermediates, now),
        };
        match self.verify_chain(end_entity, intermediates, now) {
            Ok(v) => {
                self.check_lifetime(facts.not_before_ms, facts.not_after_ms)?;
                Ok(v)
            }
            Err(e) if is_not_valid_yet(&e) => {
                let tolerance = i64::try_from(self.notbefore_tolerance_ms).unwrap_or(i64::MAX);
                match self.verify_chain(
                    end_entity,
                    intermediates,
                    at_ms(now_ms.saturating_add(tolerance)),
                ) {
                    Ok(v) => {
                        self.check_lifetime(facts.not_before_ms, facts.not_after_ms)?;
                        Ok(v)
                    }
                    Err(e2) if is_not_valid_yet(&e2) => {
                        self.defer(end_entity, intermediates, now_ms, &facts, e2)
                    }
                    Err(e2) => Err(e2),
                }
            }
            Err(e) if is_expired(&e) => self.defer(end_entity, intermediates, now_ms, &facts, e),
            Err(e) => Err(e),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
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
    ) -> Result<HandshakeSignatureValid, Error> {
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
