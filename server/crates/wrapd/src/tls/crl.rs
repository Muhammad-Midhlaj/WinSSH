//! CRL loading (`docs/PROTOCOL.md` 5.7): PEM or DER, signature verified against the issuing
//! intermediate (Agents-CA) at load, `thisUpdate ≤ now + tolerance`, and the facts the verifier
//! and the live-session scan need (`nextUpdate`, revoked serials).

use std::collections::HashSet;
use std::path::Path;

use rustls::crypto::CryptoProvider;
use rustls_pki_types::{CertificateDer, CertificateRevocationListDer};
use x509_parser::prelude::{FromDer, X509Certificate};
use x509_parser::revocation_list::CertificateRevocationList;

use super::x509::{bit_string_bytes, normalise_serial, read_tlv};

/// A CRL that passed every load check.
#[derive(Debug, Clone)]
pub(crate) struct LoadedCrl {
    /// The DER handed to the rustls verifier.
    pub der: CertificateRevocationListDer<'static>,
    /// `thisUpdate` in Unix ms.
    pub this_update_ms: i64,
    /// `nextUpdate` in Unix ms; `None` when the CRL carries none (never stale).
    pub next_update_ms: Option<i64>,
    /// DER of the issuer name (equals the issuing CA's subject).
    pub issuer_raw: Vec<u8>,
    /// Revoked serials, normalised like [`super::x509::normalise_serial`].
    pub revoked: HashSet<Vec<u8>>,
}

/// Reads the CRL at `path` and checks it against the CA certificates `cas` (5.7).
pub(crate) fn load_crl(
    path: &Path,
    cas: &[CertificateDer<'static>],
    provider: &CryptoProvider,
    now_ms: i64,
    this_update_tolerance_ms: u64,
) -> Result<LoadedCrl, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let der = decode(&bytes)?;
    check_crl(der, cas, provider, now_ms, this_update_tolerance_ms)
}

/// PEM (`-----BEGIN X509 CRL-----`) or raw DER.
fn decode(bytes: &[u8]) -> Result<CertificateRevocationListDer<'static>, String> {
    let trimmed = bytes
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map_or(&bytes[..0], |i| &bytes[i..]);
    if trimmed.starts_with(b"-----BEGIN") {
        let mut reader = std::io::BufReader::new(bytes);
        let mut crls = rustls_pemfile::crls(&mut reader);
        match crls.next() {
            Some(Ok(crl)) => Ok(crl),
            Some(Err(e)) => Err(format!("invalid PEM: {e}")),
            None => Err("the PEM file contains no X509 CRL block".to_owned()),
        }
    } else {
        Ok(CertificateRevocationListDer::from(bytes.to_vec()))
    }
}

/// The load checks of 5.7 on an already decoded CRL.
pub(crate) fn check_crl(
    der: CertificateRevocationListDer<'static>,
    cas: &[CertificateDer<'static>],
    provider: &CryptoProvider,
    now_ms: i64,
    this_update_tolerance_ms: u64,
) -> Result<LoadedCrl, String> {
    let (rest, crl) = CertificateRevocationList::from_der(der.as_ref())
        .map_err(|e| format!("cannot parse CRL: {e}"))?;
    if !rest.is_empty() {
        return Err("trailing data after the CRL".to_owned());
    }
    // rustls must accept it too, or the verifier build would fail later.
    webpki::OwnedCertRevocationList::from_der(der.as_ref())
        .map_err(|e| format!("CRL rejected by webpki: {e}"))?;

    let issuer_raw = crl.issuer().as_raw().to_vec();
    let mut verified = false;
    let mut issuer_found = false;
    for ca in cas {
        let Ok((_, ca_cert)) = X509Certificate::from_der(ca.as_ref()) else {
            continue;
        };
        if ca_cert.subject().as_raw() != issuer_raw.as_slice() {
            continue;
        }
        issuer_found = true;
        if verify_signature(der.as_ref(), ca_cert.public_key().raw, provider) {
            verified = true;
            break;
        }
    }
    if !issuer_found {
        return Err("the CRL is not issued by the configured Agents-CA".to_owned());
    }
    if !verified {
        return Err("the CRL signature does not verify against the Agents-CA key".to_owned());
    }

    let this_update_ms = crl.last_update().timestamp().saturating_mul(1000);
    let tolerance = i64::try_from(this_update_tolerance_ms).unwrap_or(i64::MAX);
    if this_update_ms > now_ms.saturating_add(tolerance) {
        return Err(format!(
            "CRL thisUpdate {this_update_ms} is more than {this_update_tolerance_ms} ms in the future"
        ));
    }
    let next_update_ms = crl
        .next_update()
        .map(|t| t.timestamp().saturating_mul(1000));
    let revoked = crl
        .iter_revoked_certificates()
        .map(|r| normalise_serial(r.raw_serial()))
        .collect();
    Ok(LoadedCrl {
        der,
        this_update_ms,
        next_update_ms,
        issuer_raw,
        revoked,
    })
}

/// Verifies `CertificateList.signatureValue` over the DER of `tbsCertList` with the issuer's
/// SubjectPublicKeyInfo (`spki_der`), using the provider's webpki algorithms and matching their
/// AlgorithmIdentifiers exactly as webpki does.
fn verify_signature(crl_der: &[u8], spki_der: &[u8], provider: &CryptoProvider) -> bool {
    const SEQUENCE: u8 = 0x30;
    let parsed = (|| {
        let outer = read_tlv(crl_der).filter(|t| t.tag == SEQUENCE)?;
        let tbs = read_tlv(outer.contents).filter(|t| t.tag == SEQUENCE)?;
        let sig_alg = read_tlv(tbs.rest).filter(|t| t.tag == SEQUENCE)?;
        let sig = read_tlv(sig_alg.rest)?;
        let signature = bit_string_bytes(&sig)?;
        let spki = read_tlv(spki_der).filter(|t| t.tag == SEQUENCE)?;
        let key_alg = read_tlv(spki.contents).filter(|t| t.tag == SEQUENCE)?;
        let key_bits = read_tlv(key_alg.rest)?;
        let public_key = bit_string_bytes(&key_bits)?;
        Some((
            tbs.whole,
            sig_alg.contents,
            signature,
            key_alg.contents,
            public_key,
        ))
    })();
    let Some((message, sig_alg, signature, key_alg, public_key)) = parsed else {
        return false;
    };
    provider
        .signature_verification_algorithms
        .all
        .iter()
        .any(|alg| {
            alg.public_key_alg_id().as_ref() == key_alg
                && alg.signature_alg_id().as_ref() == sig_alg
                && alg.verify_signature(public_key, message, signature).is_ok()
        })
}
