//! Countersignature of host audit seals (`docs/PROTOCOL.md` 14.7).
//!
//! For every `relay_seal {seq, cumulative_hash}` the relay keeps, per `host_id`, the last signed
//! `(seq, cumulative_hash)`. A seal whose `seq` is less than or equal to the last signed one is
//! refused with `id_conflict` (and audited `refused:true`) unless it is an exact retransmission
//! of the last signed seal. Otherwise the relay first appends its own `countersign` audit record
//! (obtaining `relay_audit_seq`), then signs
//!
//! ```text
//! host_id (UTF-8) || seq (u64 BE) || cumulative_hash (32 bytes) || relay_ts (i64 BE) || relay_audit_seq (u64 BE)
//! ```
//!
//! with the relay's P-256 key (ECDSA over SHA-256, DER signature) through the aws-lc-rs signing
//! API of the rustls crypto provider, and answers `{signature (base64), relay_fp, relay_ts,
//! relay_audit_seq}`. The per-host state is rebuilt from the relay's own audit chain at start.

use std::collections::HashMap;
use std::sync::Arc;

use base64::Engine as _;
use parking_lot::Mutex;
use rustls::sign::Signer;
use rustls::SignatureScheme;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use wrap_proto::envelope::{ErrorCode, ErrorObject};
use wrap_proto::messages::{RelaySealReq, RelaySealRes};
use wrap_proto::uri::WrapUri;

use crate::audit::{RelayAudit, RelayRecord};

/// Length of `cumulative_hash` once decoded: a SHA-256 (15.4).
pub const HASH_LEN: usize = 32;

/// Why the countersigning key is unusable (a startup error: 5.2 makes P-256 REQUIRED).
#[derive(Debug, thiserror::Error)]
pub enum CountersignError {
    /// The key is not an ECDSA key the provider can load.
    #[error("relay key is not a usable ECDSA key: {0}")]
    Key(String),
    /// The key is ECDSA but not on P-256.
    #[error("relay key is not ECDSA P-256 (5.2: countersignatures use this key)")]
    NotP256,
}

/// The exact message signed for one countersignature (14.7).
pub fn message(
    host_id: &str,
    seq: u64,
    cumulative_hash: &[u8; HASH_LEN],
    relay_ts: i64,
    relay_audit_seq: u64,
) -> Vec<u8> {
    let mut m = Vec::with_capacity(host_id.len() + 8 + HASH_LEN + 8 + 8);
    m.extend_from_slice(host_id.as_bytes());
    m.extend_from_slice(&seq.to_be_bytes());
    m.extend_from_slice(cumulative_hash);
    m.extend_from_slice(&relay_ts.to_be_bytes());
    m.extend_from_slice(&relay_audit_seq.to_be_bytes());
    m
}

/// Decodes a `cumulative_hash`: exactly 64 lowercase hex characters (15.4).
pub fn decode_hash(hex_str: &str) -> Option<[u8; HASH_LEN]> {
    if hex_str.len() != HASH_LEN * 2
        || !hex_str
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let bytes = hex::decode(hex_str).ok()?;
    <[u8; HASH_LEN]>::try_from(bytes.as_slice()).ok()
}

/// Verifies a `relay_seal` response against the relay certificate (the check `wrapd
/// verify-audit` performs against exported records, 15.9). `Err` names what failed.
pub fn verify(
    relay_cert: &CertificateDer<'_>,
    host_id: &str,
    req: &RelaySealReq,
    res: &RelaySealRes,
) -> Result<(), String> {
    if res.relay_fp != wrap_proto::fp_of_der(relay_cert.as_ref()) {
        return Err("relay_fp is not the fingerprint of the relay certificate".to_owned());
    }
    let hash =
        decode_hash(&req.cumulative_hash).ok_or("cumulative_hash is not 64 lowercase hex")?;
    let sig = base64::engine::general_purpose::STANDARD
        .decode(&res.signature)
        .map_err(|e| format!("signature is not base64: {e}"))?;
    let msg = message(host_id, req.seq, &hash, res.relay_ts, res.relay_audit_seq);
    let ee = webpki::EndEntityCert::try_from(relay_cert)
        .map_err(|e| format!("relay certificate: {e}"))?;
    ee.verify_signature(webpki::aws_lc_rs::ECDSA_P256_SHA256, &msg, &sig)
        .map_err(|e| format!("signature does not verify: {e}"))
}

/// The countersigning state (14.7): the relay key and the per-host last signed seal.
pub struct Countersigner {
    signer: Box<dyn Signer>,
    relay_fp: String,
    last: Mutex<HashMap<String, (u64, String)>>,
}

impl std::fmt::Debug for Countersigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Countersigner")
            .field("relay_fp", &self.relay_fp)
            .finish_non_exhaustive()
    }
}

impl Countersigner {
    /// Loads the relay key (PKCS#8 PEM, read by `tls::read_key`) and checks that it is ECDSA
    /// P-256; `last` is the per-host state rebuilt from the audit chain.
    pub fn new(
        key: &PrivateKeyDer<'_>,
        relay_fp: String,
        last: HashMap<String, (u64, String)>,
    ) -> Result<Countersigner, CountersignError> {
        let signing_key = rustls::crypto::aws_lc_rs::sign::any_ecdsa_type(key)
            .map_err(|e| CountersignError::Key(e.to_string()))?;
        let signer = signing_key
            .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
            .ok_or(CountersignError::NotP256)?;
        Ok(Countersigner {
            signer,
            relay_fp,
            last: Mutex::new(last),
        })
    }

    /// The relay certificate fingerprint returned as `relay_fp`.
    pub fn relay_fp(&self) -> &str {
        &self.relay_fp
    }

    /// The last signed `(seq, cumulative_hash)` of a host.
    pub fn last_signed(&self, host_id: &str) -> Option<(u64, String)> {
        self.last.lock().get(host_id).cloned()
    }

    /// Answers one `relay_seal` (14.7): refusal of regressions, audit record first, then the
    /// signature. Blocking (the audit write fsyncs); async callers use [`Countersigner::seal_async`].
    pub fn seal(
        &self,
        audit: &RelayAudit,
        host_id: &WrapUri,
        req: &RelaySealReq,
    ) -> Result<RelaySealRes, ErrorObject> {
        let hash = decode_hash(&req.cumulative_hash).ok_or_else(|| {
            ErrorObject::new(
                ErrorCode::BadRequest,
                "cumulative_hash must be 64 lowercase hex",
            )
        })?;
        let host = host_id.to_string();
        // One lock across check, audit and update: seals of one host are serialised.
        let mut last = self.last.lock();
        let relay_ts = wrap_proto::now_ms();
        if let Some((last_seq, last_hash)) = last.get(&host) {
            let retransmission = req.seq == *last_seq && req.cumulative_hash == *last_hash;
            if req.seq <= *last_seq && !retransmission {
                let refused = RelayRecord::Countersign {
                    host_id: host.clone(),
                    seal_seq: req.seq,
                    cumulative_hash: req.cumulative_hash.clone(),
                    relay_ts,
                    refused: true,
                };
                if let Err(e) = audit.append_at(relay_ts, &refused) {
                    tracing::error!(error = %e, "audit write failed for a refused countersign");
                }
                tracing::warn!(
                    host_id = %host,
                    seal_seq = req.seq,
                    last_seq = *last_seq,
                    "ALERT: relay_seal regression refused (14.7)"
                );
                return Err(ErrorObject::new(
                    ErrorCode::IdConflict,
                    format!(
                        "seal seq {} does not advance past the last countersigned seq {last_seq}",
                        req.seq
                    ),
                ));
            }
        }
        let record = RelayRecord::Countersign {
            host_id: host.clone(),
            seal_seq: req.seq,
            cumulative_hash: req.cumulative_hash.clone(),
            relay_ts,
            refused: false,
        };
        let relay_audit_seq = audit.append_at(relay_ts, &record).map_err(|e| {
            tracing::error!(error = %e, "audit write failed; countersign not issued");
            ErrorObject::new(ErrorCode::Internal, "relay audit write failed")
        })?;
        let msg = message(&host, req.seq, &hash, relay_ts, relay_audit_seq);
        let sig = self.signer.sign(&msg).map_err(|e| {
            tracing::error!(error = %e, "countersign signature failed");
            ErrorObject::new(ErrorCode::Internal, "signing failed")
        })?;
        last.insert(host, (req.seq, req.cumulative_hash.clone()));
        Ok(RelaySealRes {
            signature: base64::engine::general_purpose::STANDARD.encode(sig),
            relay_fp: self.relay_fp.clone(),
            relay_ts,
            relay_audit_seq,
        })
    }

    /// [`Countersigner::seal`] on the blocking pool.
    pub async fn seal_async(
        self: &Arc<Self>,
        audit: &Arc<RelayAudit>,
        host_id: WrapUri,
        req: RelaySealReq,
    ) -> Result<RelaySealRes, ErrorObject> {
        let me = Arc::clone(self);
        let audit = Arc::clone(audit);
        tokio::task::spawn_blocking(move || me.seal(&audit, &host_id, &req))
            .await
            .map_err(|e| {
                ErrorObject::new(ErrorCode::Internal, format!("countersign task failed: {e}"))
            })?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    fn fixture(name: &str) -> PathBuf {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/pki");
        assert!(dir.join("root.crt").exists(), "the relay fixture PKI is missing (it is git-ignored: *.crt/*.key); generate it with `cargo test -p wrapd -- --ignored regenerate_relay_fixture_pki`");
        dir.join(name)
    }

    fn relay_cert() -> CertificateDer<'static> {
        crate::tls::read_certs(&fixture("edge-01.crt"))
            .unwrap()
            .swap_remove(0)
    }

    fn signer() -> Countersigner {
        let key = crate::tls::read_key(&fixture("edge-01.key")).unwrap();
        Countersigner::new(
            &key,
            wrap_proto::fp_of_der(relay_cert().as_ref()),
            HashMap::new(),
        )
        .unwrap()
    }

    fn req(seq: u64, h: u8) -> RelaySealReq {
        RelaySealReq {
            seq,
            cumulative_hash: hex::encode([h; HASH_LEN]),
        }
    }

    #[test]
    fn message_layout_is_the_14_7_concatenation() {
        let m = message("wrap://host/a", 4, &[0xab; 32], 0x0102, 911);
        assert_eq!(&m[..13], b"wrap://host/a");
        assert_eq!(&m[13..21], &4u64.to_be_bytes());
        assert_eq!(&m[21..53], &[0xab; 32]);
        assert_eq!(&m[53..61], &0x0102i64.to_be_bytes());
        assert_eq!(&m[61..69], &911u64.to_be_bytes());
        assert_eq!(m.len(), 69);
        assert!(decode_hash(&"A".repeat(64)).is_none(), "lowercase only");
        assert!(decode_hash(&"a".repeat(63)).is_none());
        assert!(decode_hash(&"a".repeat(64)).is_some());
    }

    #[test]
    fn seals_are_signed_and_regressions_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (audit, _) = RelayAudit::open(dir.path(), "wrap://relay/edge-01", 1 << 24).unwrap();
        let cs = signer();
        let host: WrapUri = "wrap://host/build-07".parse().unwrap();
        let cert = relay_cert();

        let r4 = req(4, 1);
        let res = cs.seal(&audit, &host, &r4).unwrap();
        assert_eq!(res.relay_audit_seq, 1);
        assert_eq!(res.relay_fp, wrap_proto::fp_of_der(cert.as_ref()));
        verify(&cert, "wrap://host/build-07", &r4, &res).unwrap();
        // The signature binds every field.
        assert!(verify(&cert, "wrap://host/build-08", &r4, &res).is_err());
        let mut forged = res.clone();
        forged.relay_audit_seq += 1;
        assert!(verify(&cert, "wrap://host/build-07", &r4, &forged).is_err());

        // Exact retransmission: accepted and signed again.
        let again = cs.seal(&audit, &host, &r4).unwrap();
        assert_eq!(again.relay_audit_seq, 2);
        verify(&cert, "wrap://host/build-07", &r4, &again).unwrap();
        // Same seq, different hash; lower seq: refused with id_conflict and audited.
        assert_eq!(
            cs.seal(&audit, &host, &req(4, 2)).unwrap_err().code,
            ErrorCode::IdConflict
        );
        assert_eq!(
            cs.seal(&audit, &host, &req(3, 1)).unwrap_err().code,
            ErrorCode::IdConflict
        );
        // Progress and an unrelated host are fine.
        cs.seal(&audit, &host, &req(5, 3)).unwrap();
        let other: WrapUri = "wrap://host/build-08".parse().unwrap();
        cs.seal(&audit, &other, &req(1, 3)).unwrap();
        assert_eq!(
            cs.seal(
                &audit,
                &host,
                &RelaySealReq {
                    seq: 9,
                    cumulative_hash: "xyz".into()
                }
            )
            .unwrap_err()
            .code,
            ErrorCode::BadRequest
        );

        let records = crate::audit::read_all(dir.path()).unwrap();
        let refused: Vec<bool> = records
            .iter()
            .map(|r| r["refused"].as_bool().unwrap())
            .collect();
        assert_eq!(refused, vec![false, false, true, true, false, false]);
        assert_eq!(records[0]["ts"], records[0]["relay_ts"]);
        // A restarted relay rebuilds the state and still refuses the regression.
        let rebuilt = crate::audit::last_countersigns(&records);
        let key = crate::tls::read_key(&fixture("edge-01.key")).unwrap();
        let cs2 = Countersigner::new(&key, res.relay_fp.clone(), rebuilt).unwrap();
        assert_eq!(
            cs2.last_signed("wrap://host/build-07"),
            Some((5, hex::encode([3u8; 32])))
        );
        assert_eq!(
            cs2.seal(&audit, &host, &req(5, 9)).unwrap_err().code,
            ErrorCode::IdConflict
        );
    }

    #[test]
    fn a_p384_key_is_refused() {
        // The CA keys of the fixture PKI are P-384 (5.2).
        let key = crate::tls::read_key(&fixture("hosts-ca.key")).unwrap();
        assert!(matches!(
            Countersigner::new(&key, String::new(), HashMap::new()),
            Err(CountersignError::NotP256)
        ));
    }
}
