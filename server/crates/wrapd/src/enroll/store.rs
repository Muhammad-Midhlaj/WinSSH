//! The enrollment store (PROTOCOL.md 5.10): one JSON file per record under
//! `<data_dir>\enroll\{pending,issued,denied}\<request_id>.json`. The directory inherits the
//! data directory ACL (SYSTEM / Administrators; the service identity reads and writes), so the
//! service and `wrapd pair` (run as an administrator) share it with no pipe between them.
//!
//! Rules kept here: at most `max_pending` pending requests; one pending request per key (a new
//! request with a known `key_fp` replaces the old one, but not within
//! `ENROLL_REPLACE_COOLDOWN_MS` of it, 12.8); a repeat `enroll` with the same token
//! hash returns the same pending request; an issued certificate is handed out once (the poll
//! that returns it deletes the record); expired records are pruned on every enroll / poll and at
//! start. Every file is written whole to a temporary name and renamed into place, and a file
//! that disappears between a listing and its read is simply skipped, so the service and the CLI
//! never see a half-written record.

use std::io;
use std::path::{Path, PathBuf};

use parking_lot::Mutex;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use wrap_proto::limits;

use super::token::{is_request_id, select_by_hash};
use crate::config::EnrollCfg;
use crate::identity::PeerInfo;

/// The enrollment subdirectory of `host.data_dir`.
pub const ENROLL_DIR: &str = "enroll";
/// Pending requests.
pub const PENDING_DIR: &str = "pending";
/// Issued certificates awaiting pickup.
pub const ISSUED_DIR: &str = "issued";
/// Denials awaiting the agent's next poll.
pub const DENIED_DIR: &str = "denied";

/// A pending request (`enroll/pending/<request_id>.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingRecord {
    /// 32 hex, minted by the host.
    pub request_id: String,
    /// SHA-256 of the normalised token, lowercase hex: the only form of the token kept.
    pub token_sha256: String,
    /// The requested agent name (5.3).
    pub name: String,
    /// The PKCS#10 request as received.
    pub csr_pem: String,
    /// SHA-256 of the CSR SubjectPublicKeyInfo DER, lowercase hex.
    pub key_fp: String,
    /// Where the request came from.
    pub peer: PeerInfo,
    /// When it arrived (Unix ms).
    pub received_ms: i64,
    /// When it lapses unless approved or denied (Unix ms).
    pub expires_ms: i64,
    /// The untrusted client string of the request.
    pub client: String,
}

/// An issued certificate awaiting pickup (`enroll/issued/<request_id>.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuedRecord {
    /// The pending request this answers.
    pub request_id: String,
    /// The token hash the pickup poll must present.
    pub token_sha256: String,
    /// PEM of the leaf.
    pub cert_pem: String,
    /// `wrap://agent/<name>`.
    pub principal: String,
    /// `notAfter` of the leaf (Unix ms).
    pub not_after_ms: i64,
    /// When `wrapd pair approve` signed it (Unix ms).
    pub issued_ms: i64,
    /// When the unclaimed certificate is dropped (Unix ms).
    pub pickup_expires_ms: i64,
    /// Copied from the pending request for the audit record.
    pub name: String,
    /// Copied from the pending request for the audit record.
    pub key_fp: String,
    /// Copied from the pending request for the audit record.
    pub peer: PeerInfo,
}

/// A denial awaiting the agent's next poll (`enroll/denied/<request_id>.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeniedRecord {
    /// The pending request that was refused.
    pub request_id: String,
    /// The token hash the poll must present.
    pub token_sha256: String,
    /// Copied from the pending request for the audit record.
    pub name: String,
    /// Copied from the pending request for the audit record.
    pub key_fp: String,
    /// Copied from the pending request for the audit record.
    pub peer: PeerInfo,
    /// When `wrapd pair deny` wrote it (Unix ms).
    pub denied_ms: i64,
    /// When the marker is dropped unobserved (Unix ms).
    pub expires_ms: i64,
}

/// What `enroll` carries into the store.
#[derive(Debug, Clone)]
pub struct NewRequest {
    pub name: String,
    pub csr_pem: String,
    pub token_sha256: String,
    pub key_fp: String,
    pub peer: PeerInfo,
    pub client: String,
}

/// The result of [`EnrollStore::submit`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)] // one value per request; two records in the rare case
pub enum SubmitOutcome {
    /// A new pending request was stored.
    Created(PendingRecord),
    /// The same token hash is already pending: the stored request is returned unchanged.
    Repeated(PendingRecord),
    /// A pending request for the same key was replaced.
    Replaced {
        /// The request that was dropped.
        old: PendingRecord,
        /// The request that took its place.
        new: PendingRecord,
    },
}

impl SubmitOutcome {
    /// The pending request now in the store.
    pub fn record(&self) -> &PendingRecord {
        match self {
            SubmitOutcome::Created(r) | SubmitOutcome::Repeated(r) => r,
            SubmitOutcome::Replaced { new, .. } => new,
        }
    }
}

/// Why [`EnrollStore::submit`] refused.
#[derive(Debug, thiserror::Error)]
pub enum SubmitError {
    /// `enroll.max_pending` requests are pending (`limit_exceeded`).
    #[error("too many pending enrollment requests")]
    LimitExceeded,
    /// A request for the same key arrived less than `ENROLL_REPLACE_COOLDOWN_MS` ago
    /// (`limit_exceeded`, 12.8).
    #[error("a request for this key arrived moments ago")]
    TooSoon,
    /// A file could not be written or read.
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// The result of [`EnrollStore::poll`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PollOutcome {
    /// Still waiting for `wrapd pair approve`.
    Pending(PendingRecord),
    /// Issued; the record has been deleted (one-time pickup).
    Issued(IssuedRecord),
    /// Denied; the marker has been deleted.
    Denied(DeniedRecord),
    /// No record carries this token hash.
    NotFound,
}

/// What [`EnrollStore::prune`] removed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pruned {
    pub pending: Vec<PendingRecord>,
    pub issued: Vec<IssuedRecord>,
    pub denied: Vec<DeniedRecord>,
}

impl Pruned {
    /// Nothing was removed.
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty() && self.issued.is_empty() && self.denied.is_empty()
    }
}

/// The store (see the module documentation).
pub struct EnrollStore {
    root: PathBuf,
    max_pending: usize,
    pending_ttl_ms: i64,
    pickup_ttl_ms: i64,
    lock: Mutex<()>,
}

impl std::fmt::Debug for EnrollStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnrollStore")
            .field("root", &self.root)
            .field("max_pending", &self.max_pending)
            .finish_non_exhaustive()
    }
}

fn ms(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

impl EnrollStore {
    /// Opens (creating when absent) `<data_dir>\enroll` and its three subdirectories.
    pub fn open(data_dir: &Path, cfg: &EnrollCfg) -> io::Result<EnrollStore> {
        let root = data_dir.join(ENROLL_DIR);
        for sub in [PENDING_DIR, ISSUED_DIR, DENIED_DIR] {
            std::fs::create_dir_all(root.join(sub))?;
        }
        Ok(EnrollStore {
            root,
            max_pending: usize::try_from(cfg.max_pending).unwrap_or(usize::MAX),
            pending_ttl_ms: ms(cfg.pending_ttl_ms),
            pickup_ttl_ms: ms(cfg.pickup_ttl_ms),
            lock: Mutex::new(()),
        })
    }

    /// `<data_dir>\enroll`.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// `enroll.pickup_ttl_ms`, for the CLI's issued record.
    pub fn pickup_ttl_ms(&self) -> i64 {
        self.pickup_ttl_ms
    }

    fn path(&self, sub: &str, request_id: &str) -> PathBuf {
        self.root.join(sub).join(format!("{request_id}.json"))
    }

    /// Every record of `sub` (files that are not `<32 hex>.json`, or that vanish or fail to
    /// parse, are skipped), sorted by request id for a stable order.
    fn list<T: DeserializeOwned>(&self, sub: &str) -> io::Result<Vec<T>> {
        let dir = self.root.join(sub);
        let mut ids: Vec<String> = Vec::new();
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if let Some(id) = name.strip_suffix(".json") {
                if is_request_id(id) {
                    ids.push(id.to_owned());
                }
            }
        }
        ids.sort_unstable();
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            match std::fs::read(self.path(sub, &id)) {
                Ok(bytes) => match serde_json::from_slice::<T>(&bytes) {
                    Ok(rec) => out.push(rec),
                    Err(e) => {
                        tracing::warn!(dir = %dir.display(), id, error = %e, "unreadable enrollment record skipped")
                    }
                },
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    }

    fn write<T: Serialize>(&self, sub: &str, request_id: &str, rec: &T) -> io::Result<()> {
        let path = self.path(sub, request_id);
        let tmp = path.with_extension("json.tmp");
        let bytes = serde_json::to_vec_pretty(rec).map_err(io::Error::other)?;
        std::fs::write(&tmp, bytes)?;
        std::fs::rename(&tmp, &path)
    }

    fn remove(&self, sub: &str, request_id: &str) -> io::Result<bool> {
        match std::fs::remove_file(self.path(sub, request_id)) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Removes every record whose time is up and returns them (the service audits them).
    pub fn prune(&self, now_ms: i64) -> io::Result<Pruned> {
        let _guard = self.lock.lock();
        let mut pruned = Pruned::default();
        for rec in self.list::<PendingRecord>(PENDING_DIR)? {
            if rec.expires_ms <= now_ms && self.remove(PENDING_DIR, &rec.request_id)? {
                pruned.pending.push(rec);
            }
        }
        for rec in self.list::<IssuedRecord>(ISSUED_DIR)? {
            if rec.pickup_expires_ms <= now_ms && self.remove(ISSUED_DIR, &rec.request_id)? {
                pruned.issued.push(rec);
            }
        }
        for rec in self.list::<DeniedRecord>(DENIED_DIR)? {
            if rec.expires_ms <= now_ms && self.remove(DENIED_DIR, &rec.request_id)? {
                pruned.denied.push(rec);
            }
        }
        Ok(pruned)
    }

    /// Stores an `enroll` request: idempotent per token hash, one request per key, capped at
    /// `max_pending`.
    pub fn submit(&self, req: NewRequest, now_ms: i64) -> Result<SubmitOutcome, SubmitError> {
        let _guard = self.lock.lock();
        let pending = self.list::<PendingRecord>(PENDING_DIR)?;
        if let Some(same) = select_by_hash(&pending, |r| &r.token_sha256, &req.token_sha256) {
            return Ok(SubmitOutcome::Repeated(same.clone()));
        }
        let replaced = pending.iter().find(|r| r.key_fp == req.key_fp).cloned();
        if let Some(old) = &replaced {
            // 12.8: a replacement rewrites the store and writes two audit records, so it is not
            // free for a sender without a certificate: one per key per cooldown.
            if old.expires_ms > now_ms
                && now_ms.saturating_sub(old.received_ms) < ms(limits::ENROLL_REPLACE_COOLDOWN_MS)
            {
                return Err(SubmitError::TooSoon);
            }
        } else if pending.len() >= self.max_pending {
            return Err(SubmitError::LimitExceeded);
        }
        if let Some(old) = &replaced {
            self.remove(PENDING_DIR, &old.request_id)?;
        }
        let rec = PendingRecord {
            request_id: wrap_proto::random_hex(16),
            token_sha256: req.token_sha256,
            name: req.name,
            csr_pem: req.csr_pem,
            key_fp: req.key_fp,
            peer: req.peer,
            received_ms: now_ms,
            expires_ms: now_ms.saturating_add(self.pending_ttl_ms),
            client: req.client,
        };
        self.write(PENDING_DIR, &rec.request_id, &rec)?;
        Ok(match replaced {
            Some(old) => SubmitOutcome::Replaced { old, new: rec },
            None => SubmitOutcome::Created(rec),
        })
    }

    /// Answers an `enroll_poll`: an issued certificate is returned once and its record deleted;
    /// a denial is reported once; otherwise the pending state or `NotFound`.
    pub fn poll(&self, token_sha256: &str) -> io::Result<PollOutcome> {
        let _guard = self.lock.lock();
        let issued = self.list::<IssuedRecord>(ISSUED_DIR)?;
        if let Some(rec) = select_by_hash(&issued, |r| &r.token_sha256, token_sha256) {
            // Deleted before it is returned: a second pickup finds nothing (5.10).
            if self.remove(ISSUED_DIR, &rec.request_id)? {
                return Ok(PollOutcome::Issued(rec.clone()));
            }
        }
        let denied = self.list::<DeniedRecord>(DENIED_DIR)?;
        if let Some(rec) = select_by_hash(&denied, |r| &r.token_sha256, token_sha256) {
            if self.remove(DENIED_DIR, &rec.request_id)? {
                return Ok(PollOutcome::Denied(rec.clone()));
            }
        }
        let pending = self.list::<PendingRecord>(PENDING_DIR)?;
        if let Some(rec) = select_by_hash(&pending, |r| &r.token_sha256, token_sha256) {
            return Ok(PollOutcome::Pending(rec.clone()));
        }
        Ok(PollOutcome::NotFound)
    }

    /// Every pending request, oldest first.
    pub fn list_pending(&self) -> io::Result<Vec<PendingRecord>> {
        let _guard = self.lock.lock();
        let mut v = self.list::<PendingRecord>(PENDING_DIR)?;
        v.sort_by_key(|r| r.received_ms);
        Ok(v)
    }

    /// Every issued certificate awaiting pickup.
    pub fn list_issued(&self) -> io::Result<Vec<IssuedRecord>> {
        let _guard = self.lock.lock();
        self.list::<IssuedRecord>(ISSUED_DIR)
    }

    /// Every denial awaiting its poll.
    pub fn list_denied(&self) -> io::Result<Vec<DeniedRecord>> {
        let _guard = self.lock.lock();
        self.list::<DeniedRecord>(DENIED_DIR)
    }

    /// The pending request carrying `token_sha256` (constant-time scan).
    pub fn find_pending_by_hash(&self, token_sha256: &str) -> io::Result<Option<PendingRecord>> {
        let _guard = self.lock.lock();
        let pending = self.list::<PendingRecord>(PENDING_DIR)?;
        Ok(select_by_hash(&pending, |r| &r.token_sha256, token_sha256).cloned())
    }

    /// The pending request with this id.
    pub fn find_pending_by_id(&self, request_id: &str) -> io::Result<Option<PendingRecord>> {
        if !is_request_id(request_id) {
            return Ok(None);
        }
        let _guard = self.lock.lock();
        match std::fs::read(self.path(PENDING_DIR, request_id)) {
            Ok(bytes) => Ok(serde_json::from_slice(&bytes).ok()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// `wrapd pair approve`: records the issued certificate and drops the pending request.
    pub fn put_issued(&self, rec: &IssuedRecord) -> io::Result<()> {
        let _guard = self.lock.lock();
        self.write(ISSUED_DIR, &rec.request_id, rec)?;
        self.remove(PENDING_DIR, &rec.request_id)?;
        Ok(())
    }

    /// `wrapd pair deny`: records the denial and drops the pending request.
    pub fn put_denied(&self, rec: &DeniedRecord) -> io::Result<()> {
        let _guard = self.lock.lock();
        self.write(DENIED_DIR, &rec.request_id, rec)?;
        self.remove(PENDING_DIR, &rec.request_id)?;
        Ok(())
    }
}
