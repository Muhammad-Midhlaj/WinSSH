//! Relay countersignatures of audit seals (PROTOCOL.md 14.7, 15.7).
//!
//! - [`tap`] wraps the Event Log sink: every seal the audit log writes is mirrored as event 1101
//!   (`seq`, `cumulative_hash`, `count`, 16.12), and the tap publishes it as the **latest seal**
//!   on a `watch` channel. Seals therefore reach this module whoever wrote them (the periodic
//!   sealer, a rotation, an explicit [`AuditLog::seal`](crate::audit::AuditLog::seal)) without
//!   the audit module knowing about relays.
//! - [`Countersigning`] is the per-process state the relay control connection
//!   ([`crate::transport::relay_client`]) drives: which seal to send as `relay_seal` next, what
//!   is in flight, and the handling of the relay's answer. Only the latest seal is sent: a seal
//!   covers the whole chain up to its `cumulative_hash`, so countersigning the newest one
//!   subsumes any older seal that was never sent (for instance while the relay was unreachable).
//! - A signed answer is checked (the `relay_fp` is the fingerprint of the relay certificate the
//!   control connection authenticated, and the ECDSA P-256 signature verifies over the 14.7
//!   message) and then stored as a `countersign` audit record (15.5).
//!
//! The host-side record proves nothing by itself (14.7): `wrapd verify-audit` checks against the
//! relay's exported records. Checking the signature here only keeps garbage out of the log.

use std::sync::Arc;

use base64::Engine;
use tokio::sync::watch;
use wrap_proto::envelope::ErrorObject;
use wrap_proto::ids::RequestId;
use wrap_proto::messages::{RelaySealReq, RelaySealRes};

use crate::audit::{
    event_ids, AuditLog, Countersign, EventLogEvent, EventLogSink, Record, SealInfo,
};

/// Receives every seal the audit log writes (the newest one; older unread ones are dropped).
pub type SealFeed = watch::Receiver<Option<SealInfo>>;

/// How long the relay client waits, after the stop sequence wrote the final seal, for the relay
/// to countersign it before deregistering (16.10 step 7).
pub const FINAL_COUNTERSIGN_WAIT: std::time::Duration = std::time::Duration::from_millis(2_000);

/// Published by the stop sequence once the final seal is on disk (16.10 step 7), for the relay
/// client: countersign seal `seq` (if `countersign`) and then deregister.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FinalSeal {
    /// The final seal's `seq` (0 if it could not be written).
    pub seq: u64,
    /// Whether to wait for its countersignature (`false` on `SERVICE_CONTROL_SHUTDOWN`, whose
    /// budget has no room for it, and when the final records failed).
    pub countersign: bool,
}

/// An [`EventLogSink`] that forwards everything to `inner` and publishes each seal (event
/// 1101) on a `watch` channel.
struct SealTap {
    inner: Arc<dyn EventLogSink>,
    tx: watch::Sender<Option<SealInfo>>,
}

impl EventLogSink for SealTap {
    fn emit(&self, event: &EventLogEvent) {
        self.inner.emit(event);
        if event.id != event_ids::SEAL {
            return;
        }
        match parse_seal_event(&event.strings) {
            Some(seal) => {
                self.tx.send_replace(Some(seal));
            }
            None => {
                tracing::error!(strings = ?event.strings, "malformed seal event; not countersigned")
            }
        }
    }
}

/// Event 1101 strings: `seq`, `cumulative_hash`, `count` (16.12).
fn parse_seal_event(strings: &[String]) -> Option<SealInfo> {
    let [seq, hash, count] = strings else {
        return None;
    };
    Some(SealInfo {
        seq: seq.parse().ok()?,
        cumulative_hash: hash.clone(),
        count: count.parse().ok()?,
    })
}

/// Wraps the Event Log sink so seals are also published to the returned [`SealFeed`]. The
/// returned sink is the one to give the audit log (and everything else).
pub fn tap(inner: Arc<dyn EventLogSink>) -> (Arc<dyn EventLogSink>, SealFeed) {
    let (tx, rx) = watch::channel(None);
    (Arc::new(SealTap { inner, tx }), rx)
}

/// Why a countersignature was not stored.
#[derive(Debug, thiserror::Error)]
pub enum CountersignError {
    /// The relay refused the seal (`id_conflict` for a regression, 14.7, or anything else).
    #[error("relay refused relay_seal for seal {seq}: {code}: {message}")]
    Refused {
        /// The seal's `seq`.
        seq: u64,
        /// The relay's error code.
        code: &'static str,
        /// The relay's message.
        message: String,
    },
    /// The answer does not verify against the relay certificate.
    #[error("relay countersignature for seal {seq} does not verify: {reason}")]
    BadSignature {
        /// The seal's `seq`.
        seq: u64,
        /// What failed.
        reason: String,
    },
    /// The `countersign` audit record could not be written.
    #[error("countersign audit record for seal {seq}: {reason}")]
    Audit {
        /// The seal's `seq`.
        seq: u64,
        /// The audit error.
        reason: String,
    },
}

/// Countersigning state shared across control-connection reconnects.
#[derive(Debug)]
pub struct Countersigning {
    enabled: bool,
    feed: SealFeed,
    /// The newest seal not yet countersigned (or whose `relay_seal` got no answer).
    pending: Option<SealInfo>,
    /// The `relay_seal` in flight on the current control connection.
    inflight: Option<(RequestId, SealInfo)>,
    /// `seq` of the newest seal that was countersigned or definitively refused.
    done_seq: u64,
}

impl Countersigning {
    /// `enabled` is `relay.countersign` (16.14).
    pub fn new(enabled: bool, feed: SealFeed) -> Countersigning {
        Countersigning {
            enabled,
            feed,
            pending: None,
            inflight: None,
            done_seq: 0,
        }
    }

    /// Whether countersigning is on.
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// Waits for the audit log's next seal and takes it as pending. Never resolves when
    /// countersigning is off or the audit log is gone (for use inside `select!`).
    pub async fn changed(&mut self) {
        if !self.enabled || self.feed.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
        self.absorb();
    }

    /// Takes the latest published seal as pending if it is newer than anything handled.
    fn absorb(&mut self) {
        let latest = self.feed.borrow_and_update().clone();
        if let Some(seal) = latest {
            let newer_than_pending = self.pending.as_ref().is_none_or(|p| seal.seq > p.seq);
            if seal.seq > self.done_seq && newer_than_pending {
                self.pending = Some(seal);
            }
        }
    }

    /// The control connection was (re)registered: a `relay_seal` in flight on the previous
    /// connection is sent again (the relay accepts an identical retransmission, 14.7), unless a
    /// newer seal superseded it.
    pub fn on_registered(&mut self) {
        if let Some((_, seal)) = self.inflight.take() {
            if self.pending.as_ref().is_none_or(|p| p.seq < seal.seq) {
                self.pending = Some(seal);
            }
        }
        if self.enabled {
            self.absorb();
        }
    }

    /// The next `relay_seal` to send, if one is due and none is in flight; marks it in flight
    /// under `id`.
    pub fn next_request(&mut self, id: RequestId) -> Option<RelaySealReq> {
        if !self.enabled || self.inflight.is_some() {
            return None;
        }
        let seal = self.pending.take()?;
        let req = RelaySealReq {
            seq: seal.seq,
            cumulative_hash: seal.cumulative_hash.clone(),
        };
        self.inflight = Some((id, seal));
        Some(req)
    }

    /// `seq` of the newest seal the relay answered (countersigned or refused).
    pub fn answered_through(&self) -> u64 {
        self.done_seq
    }

    /// Whether `id` is the `relay_seal` in flight.
    pub fn is_inflight(&self, id: RequestId) -> bool {
        self.inflight.as_ref().is_some_and(|(i, _)| *i == id)
    }

    /// Handles the relay's answer to the in-flight `relay_seal`: verifies it against the relay
    /// certificate of the control connection (`relay_leaf`, DER) and appends the `countersign`
    /// record (15.5). Returns the record's `seq`.
    pub async fn on_response(
        &mut self,
        audit: &Arc<AuditLog>,
        host_id: &str,
        relay_leaf: &[u8],
        result: Result<RelaySealRes, ErrorObject>,
    ) -> Result<u64, CountersignError> {
        let Some((_, seal)) = self.inflight.take() else {
            return Err(CountersignError::Refused {
                seq: 0,
                code: "internal",
                message: "no relay_seal in flight".to_owned(),
            });
        };
        // Whatever happens below, this seal is not sent again (a refusal is definitive: a
        // regression stays a regression, and a resend would only add relay alerts).
        self.done_seq = self.done_seq.max(seal.seq);
        let res = match result {
            Ok(res) => res,
            Err(e) => {
                return Err(CountersignError::Refused {
                    seq: seal.seq,
                    code: e.code.as_str(),
                    message: e.message,
                })
            }
        };
        let req = RelaySealReq {
            seq: seal.seq,
            cumulative_hash: seal.cumulative_hash.clone(),
        };
        verify(relay_leaf, host_id, &req, &res).map_err(|reason| {
            CountersignError::BadSignature {
                seq: seal.seq,
                reason,
            }
        })?;
        let record = Record::Countersign(Countersign {
            seal_seq: seal.seq,
            cumulative_hash: seal.cumulative_hash,
            relay_fp: res.relay_fp,
            signature: res.signature,
            relay_ts: res.relay_ts,
            relay_audit_seq: res.relay_audit_seq,
        });
        let log = Arc::clone(audit);
        match tokio::task::spawn_blocking(move || log.append(record)).await {
            Ok(Ok(seq)) => Ok(seq),
            Ok(Err(e)) => Err(CountersignError::Audit {
                seq: seal.seq,
                reason: e.to_string(),
            }),
            Err(e) => Err(CountersignError::Audit {
                seq: seal.seq,
                reason: e.to_string(),
            }),
        }
    }
}

/// The message the relay signs (14.7): `host_id || seq (u64 BE) || cumulative_hash (32 bytes)
/// || relay_ts (i64 BE) || relay_audit_seq (u64 BE)`.
pub fn message(
    host_id: &str,
    seq: u64,
    cumulative_hash: &[u8; 32],
    relay_ts: i64,
    relay_audit_seq: u64,
) -> Vec<u8> {
    let mut m = Vec::with_capacity(host_id.len() + 8 + 32 + 8 + 8);
    m.extend_from_slice(host_id.as_bytes());
    m.extend_from_slice(&seq.to_be_bytes());
    m.extend_from_slice(cumulative_hash);
    m.extend_from_slice(&relay_ts.to_be_bytes());
    m.extend_from_slice(&relay_audit_seq.to_be_bytes());
    m
}

/// Checks a `relay_seal` answer against the relay certificate (DER): `relay_fp` is its
/// fingerprint and the signature is a valid ECDSA P-256/SHA-256 signature over [`message`].
pub fn verify(
    relay_leaf: &[u8],
    host_id: &str,
    req: &RelaySealReq,
    res: &RelaySealRes,
) -> Result<(), String> {
    if res.relay_fp != wrap_proto::fp_of_der(relay_leaf) {
        return Err("relay_fp is not the fingerprint of the relay certificate".to_owned());
    }
    let hash: [u8; 32] = hex::decode(&req.cumulative_hash)
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
        .ok_or("cumulative_hash is not 64 hex")?;
    let sig = base64::engine::general_purpose::STANDARD
        .decode(&res.signature)
        .map_err(|e| format!("signature is not base64: {e}"))?;
    let msg = message(host_id, req.seq, &hash, res.relay_ts, res.relay_audit_seq);
    let der = rustls_pki_types::CertificateDer::from(relay_leaf);
    let ee =
        webpki::EndEntityCert::try_from(&der).map_err(|e| format!("relay certificate: {e}"))?;
    ee.verify_signature(webpki::aws_lc_rs::ECDSA_P256_SHA256, &msg, &sig)
        .map_err(|e| format!("signature: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{Level, NoopSink};

    fn seal_event(seq: u64) -> EventLogEvent {
        EventLogEvent {
            id: event_ids::SEAL,
            level: Level::Information,
            strings: vec![seq.to_string(), "ab".repeat(32), "3".to_owned()],
        }
    }

    #[test]
    fn tap_publishes_seals_only() {
        let (sink, feed) = tap(Arc::new(NoopSink));
        sink.emit(&EventLogEvent {
            id: event_ids::SESSION_OPEN,
            level: Level::Information,
            strings: vec![],
        });
        assert!(feed.borrow().is_none());
        sink.emit(&seal_event(7));
        assert_eq!(feed.borrow().as_ref().map(|s| s.seq), Some(7));
    }

    #[tokio::test]
    async fn latest_seal_wins_and_inflight_is_resent_after_reconnect() {
        let (sink, feed) = tap(Arc::new(NoopSink));
        let mut cs = Countersigning::new(true, feed);
        sink.emit(&seal_event(4));
        sink.emit(&seal_event(9));
        cs.changed().await;
        let id = RequestId::new_now();
        assert_eq!(cs.next_request(id).map(|r| r.seq), Some(9));
        assert!(cs.is_inflight(id));
        // Nothing else while one is in flight.
        assert!(cs.next_request(RequestId::new_now()).is_none());
        // The connection drops before the answer: the seal goes again after re-registering.
        cs.on_registered();
        assert_eq!(
            cs.next_request(RequestId::new_now()).map(|r| r.seq),
            Some(9)
        );
    }

    #[test]
    fn disabled_sends_nothing() {
        let (sink, feed) = tap(Arc::new(NoopSink));
        let mut cs = Countersigning::new(false, feed);
        sink.emit(&seal_event(2));
        cs.on_registered();
        assert!(cs.next_request(RequestId::new_now()).is_none());
    }
}
