//! Access keys and the network gate (PROTOCOL.md 4.5, 5.12): who may connect without a
//! certificate from Agents-CA, and from where.
//!
//! `<data_dir>\access.toml` holds both: the [`Network`] table and one `[[key]]` per access key,
//! the equivalent of SSH's `authorized_keys`. It is written by `wrapd setup`, `wrapd key` and
//! `wrapd network` (and the WRAP Host app over them) and holds **public** keys only. The service
//! reads it when `access.enabled = true`, watches it, and applies a change at once: a removed or
//! expired key, or an address no longer admitted, also ends the live sessions that used it. A
//! file that does not load is refused and the last good one stays in force; at start it is a
//! startup error.
//!
//! What a key's agent may *do* is not decided here: the key's name is the principal
//! `wrap://agent/<name>`, and `policy.toml` holds its rule (13), pinned to the key.
//!
//! Layout: `network.rs` (addresses), `adapters.rs` (this machine's addresses), `files.rs` (atomic
//! replacement), `cli.rs` (`wrapd key`, `wrapd network`).

#[cfg(windows)]
pub mod adapters;
#[cfg(windows)]
pub mod cli;
mod files;
mod network;

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;
use wrap_proto::keys::PublicKey;
use wrap_proto::uri::{Class, WrapUri};

pub use files::{replace_file, write_new_private};
pub use network::{is_tailscale_range, Cidr, Network, TAILSCALE_V4, TAILSCALE_V6};

use crate::policy::LoadTrigger;

/// `<data_dir>\access.toml`.
pub const ACCESS_FILE: &str = "access.toml";

/// How long a burst of file-system events is coalesced before the file is re-read.
const RELOAD_DEBOUNCE: Duration = Duration::from_millis(250);
/// How often expired keys are looked for among the live sessions, and the file is re-read in
/// case a change notification was lost.
const SWEEP: Duration = Duration::from_secs(30);

const HEADER: &str = "\
# WRAP access: who may connect, and from where (PROTOCOL.md 4.5, 5.12).
# Managed by `wrapd key` and `wrapd network` (or the WRAP Host app); reloaded on change.
# It holds public keys only. What each key may do is its rule in policy.toml.

";

/// Where a key pair was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeySource {
    /// `wrapd key new`: the host made it and handed out the private half once.
    Generated,
    /// `wrapd key add`: the owner brought the public half.
    Uploaded,
}

impl KeySource {
    /// The TOML spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            KeySource::Generated => "generated",
            KeySource::Uploaded => "uploaded",
        }
    }
}

/// One `[[key]]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessKey {
    /// `<name>` of the principal `wrap://agent/<name>`.
    pub name: String,
    /// Base64 of the `SubjectPublicKeyInfo`.
    pub public_key: String,
    /// Where it came from.
    pub source: KeySource,
    /// The rule template it was given (`standard`, `full`, `custom`); information only.
    #[serde(default)]
    pub role: String,
    /// The comment of an uploaded SSH key.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub comment: String,
    /// Unix ms.
    pub created_ms: i64,
    /// Unix ms; absent = until removed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_ms: Option<i64>,
}

/// The whole of `access.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessDoc {
    /// `[network]`.
    #[serde(default)]
    pub network: Network,
    /// `[[key]]`.
    #[serde(default, rename = "key", skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<AccessKey>,
}

impl AccessDoc {
    /// Parses and validates the text of the file.
    pub fn parse(text: &str) -> Result<AccessDoc, String> {
        let doc: AccessDoc = toml::from_str(text).map_err(|e| e.to_string())?;
        Access::new(&doc)?;
        Ok(doc)
    }

    /// Reads the file; an absent one is an error.
    pub fn load(path: &Path) -> Result<AccessDoc, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        AccessDoc::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// The file's text.
    pub fn to_text(&self) -> Result<String, String> {
        let body = toml::to_string(self).map_err(|e| e.to_string())?;
        Ok(format!("{HEADER}{body}"))
    }
}

/// An accepted key, as the handshake looks it up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownKey {
    /// `wrap://agent/<name>`.
    pub uri: WrapUri,
    /// Fingerprint of the public key (the principal's `fp`).
    pub fp: String,
    /// Unix ms; `None` = until removed.
    pub expires_ms: Option<i64>,
}

/// Why a key is not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyRefusal {
    /// Not in `access.toml`.
    Unknown,
    /// Past its `expires_ms`.
    Expired,
}

/// The file as it is in force.
#[derive(Debug, Default)]
pub struct Access {
    /// The network gate.
    pub network: Network,
    keys: HashMap<Vec<u8>, KnownKey>,
}

impl Access {
    /// Validates `doc`: names and keys well formed, no name and no key twice.
    pub fn new(doc: &AccessDoc) -> Result<Access, String> {
        let mut keys = HashMap::new();
        let mut names = HashSet::new();
        for k in &doc.keys {
            let uri = WrapUri::new(Class::Agent, &k.name)
                .map_err(|e| format!("key {:?}: {e}", k.name))?;
            if !names.insert(k.name.to_ascii_lowercase()) {
                return Err(format!("the key name {:?} appears twice", k.name));
            }
            let public = PublicKey::from_base64(&k.public_key)
                .map_err(|e| format!("key {:?}: {e}", k.name))?;
            let known = KnownKey {
                uri,
                fp: public.fp(),
                expires_ms: k.expires_ms,
            };
            if let Some(other) = keys.insert(public.spki, known) {
                return Err(format!(
                    "the keys {:?} and {:?} are the same key",
                    other.uri.name, k.name
                ));
            }
        }
        Ok(Access {
            network: doc.network.clone(),
            keys,
        })
    }

    /// The accepted key with this `SubjectPublicKeyInfo`.
    pub fn key(&self, spki: &[u8], now_ms: i64) -> Result<&KnownKey, KeyRefusal> {
        let k = self.keys.get(spki).ok_or(KeyRefusal::Unknown)?;
        if k.expires_ms.is_some_and(|t| now_ms >= t) {
            return Err(KeyRefusal::Expired);
        }
        Ok(k)
    }

    /// Number of keys.
    pub fn key_count(&self) -> usize {
        self.keys.len()
    }
}

/// The type-specific fields of an `access_load` audit record (15.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessLoadRecord {
    /// Whether the file is now in force.
    pub ok: bool,
    /// What caused the load.
    pub trigger: LoadTrigger,
    /// SHA-256 of the file.
    pub digest: Option<String>,
    /// Number of keys.
    pub keys: Option<u64>,
    /// `network.tailscale`.
    pub tailscale: Option<bool>,
    /// `network.allow`.
    pub allow: Vec<String>,
    /// Why the load failed.
    pub error: Option<String>,
}

/// Receiver of `access_load` records.
pub trait AccessAuditSink: Send + Sync {
    /// Records one load attempt.
    fn access_load(&self, rec: &AccessLoadRecord);
}

impl<F: Fn(&AccessLoadRecord) + Send + Sync> AccessAuditSink for F {
    fn access_load(&self, rec: &AccessLoadRecord) {
        self(rec);
    }
}

/// `access.toml` in force, reloaded on change.
pub struct AccessState {
    path: PathBuf,
    current: ArcSwap<Access>,
    /// Digest of the last text looked at, so an unchanged file is not loaded (or logged) twice.
    seen: parking_lot::Mutex<String>,
    events: broadcast::Sender<()>,
    audit: Arc<dyn AccessAuditSink>,
}

impl std::fmt::Debug for AccessState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccessState")
            .field("path", &self.path)
            .field("keys", &self.current.load().key_count())
            .finish_non_exhaustive()
    }
}

impl AccessState {
    /// Loads the file at start. A missing or invalid file is an error: with `access.enabled` the
    /// network gate must never silently be open.
    pub fn load(path: &Path, audit: Arc<dyn AccessAuditSink>) -> Result<Arc<AccessState>, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let access = AccessDoc::parse(&text)
            .and_then(|d| Access::new(&d))
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let digest = wrap_proto::sha256_hex(text.as_bytes());
        audit.access_load(&record(&access, LoadTrigger::Start, &digest));
        Ok(Arc::new(AccessState {
            path: path.to_path_buf(),
            current: ArcSwap::from_pointee(access),
            seen: parking_lot::Mutex::new(digest),
            events: broadcast::channel(16).0,
            audit,
        }))
    }

    /// What is in force.
    pub fn current(&self) -> Arc<Access> {
        self.current.load_full()
    }

    /// Fires after every change that may end a session.
    pub fn subscribe(&self) -> broadcast::Receiver<()> {
        self.events.subscribe()
    }

    /// Re-reads the file. Returns whether a new version is in force.
    pub fn reload(&self, trigger: LoadTrigger) -> bool {
        let mut seen = self.seen.lock();
        let loaded = match std::fs::read_to_string(&self.path) {
            Ok(text) => {
                let digest = wrap_proto::sha256_hex(text.as_bytes());
                if *seen == digest {
                    return false;
                }
                let r = AccessDoc::parse(&text).and_then(|d| Access::new(&d));
                seen.clone_from(&digest);
                r.map(|a| (a, digest))
            }
            Err(e) => {
                let mark = format!("error: {e}");
                if *seen == mark {
                    return false;
                }
                seen.clone_from(&mark);
                Err(format!("cannot read the file: {e}"))
            }
        };
        match loaded {
            Ok((access, digest)) => {
                tracing::info!(keys = access.key_count(), network = %access.network.describe(), "access.toml loaded");
                self.audit.access_load(&record(&access, trigger, &digest));
                self.current.store(Arc::new(access));
                let _ = self.events.send(());
                true
            }
            Err(error) => {
                tracing::error!(%error, "access.toml refused; the last good version stays in force");
                self.audit.access_load(&AccessLoadRecord {
                    ok: false,
                    trigger,
                    digest: None,
                    keys: None,
                    tailscale: None,
                    allow: Vec::new(),
                    error: Some(error),
                });
                false
            }
        }
    }

    /// Watches the file and sweeps for expired keys until `stop`.
    pub fn start_watcher(self: &Arc<Self>, stop: CancellationToken) {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<()>();
        let watcher = crate::policy::watch_files(std::slice::from_ref(&self.path), move |_| {
            let _ = tx.send(());
        });
        let state = Arc::clone(self);
        tokio::spawn(async move {
            let _watcher = watcher;
            let mut sweep = tokio::time::interval(SWEEP);
            sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            sweep.tick().await;
            let mut watching = true;
            loop {
                let trigger = tokio::select! {
                    () = stop.cancelled() => break,
                    ev = rx.recv(), if watching => {
                        if ev.is_none() {
                            watching = false;
                            continue;
                        }
                        tokio::time::sleep(RELOAD_DEBOUNCE).await;
                        while rx.try_recv().is_ok() {}
                        LoadTrigger::Change
                    }
                    _ = sweep.tick() => LoadTrigger::Periodic,
                };
                let st = Arc::clone(&state);
                let changed = tokio::task::spawn_blocking(move || st.reload(trigger))
                    .await
                    .unwrap_or(false);
                if !changed && trigger == LoadTrigger::Periodic {
                    // A key may have expired since the last look.
                    let _ = state.events.send(());
                }
            }
        });
    }
}

fn record(access: &Access, trigger: LoadTrigger, digest: &str) -> AccessLoadRecord {
    AccessLoadRecord {
        ok: true,
        trigger,
        digest: Some(digest.to_owned()),
        keys: Some(access.key_count() as u64),
        tailscale: Some(access.network.tailscale),
        allow: access
            .network
            .allow
            .iter()
            .map(ToString::to_string)
            .collect(),
        error: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn public() -> String {
        let k = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key");
        PublicKey::from_spki(&k.public_key_der())
            .expect("spki")
            .to_base64()
    }

    fn key(name: &str, public_key: String) -> AccessKey {
        AccessKey {
            name: name.into(),
            public_key,
            source: KeySource::Generated,
            role: "standard".into(),
            comment: String::new(),
            created_ms: 1,
            expires_ms: None,
        }
    }

    #[test]
    fn the_file_round_trips_and_duplicates_are_refused() {
        let mut doc = AccessDoc {
            network: Network {
                tailscale: true,
                allow: vec!["10.0.0.0/24".parse().expect("cidr")],
            },
            keys: vec![key("laptop", public()), key("ci", public())],
        };
        doc.keys[1].expires_ms = Some(500);
        let text = doc.to_text().expect("text");
        assert_eq!(AccessDoc::parse(&text).expect("parse"), doc);
        let a = Access::new(&doc).expect("access");
        let spki = PublicKey::from_base64(&doc.keys[1].public_key)
            .expect("k")
            .spki;
        assert_eq!(
            a.key(&spki, 499).expect("valid").uri.to_string(),
            "wrap://agent/ci"
        );
        assert_eq!(a.key(&spki, 500), Err(KeyRefusal::Expired));
        assert_eq!(a.key(b"other", 0), Err(KeyRefusal::Unknown));

        let mut twice = doc.clone();
        twice.keys[1].name = "LAPTOP".into();
        assert!(Access::new(&twice).expect_err("name").contains("twice"));
        let mut same = doc.clone();
        same.keys[1].public_key = same.keys[0].public_key.clone();
        assert!(Access::new(&same).expect_err("key").contains("same key"));
        for bad in [
            "[network]\ntailscale = true\nallowed = []",
            "[network]\nallow = [\"0.0.0.0/0\"]",
            "[[key]]\nname = \"x\"",
            "nonsense",
        ] {
            assert!(AccessDoc::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_bad_edit_keeps_the_last_good_version() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join(ACCESS_FILE);
        let sink = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let s2 = Arc::clone(&sink);
        let audit: Arc<dyn AccessAuditSink> =
            Arc::new(move |r: &AccessLoadRecord| s2.lock().push(r.ok));
        assert!(
            AccessState::load(&path, Arc::clone(&audit)).is_err(),
            "missing file"
        );
        let mut doc = AccessDoc {
            keys: vec![key("a", public())],
            ..AccessDoc::default()
        };
        std::fs::write(&path, doc.to_text().expect("text")).expect("write");
        let st = AccessState::load(&path, audit).expect("load");
        assert!(!st.reload(LoadTrigger::Periodic), "unchanged");
        std::fs::write(&path, "broken").expect("write");
        assert!(!st.reload(LoadTrigger::Change));
        assert!(!st.reload(LoadTrigger::Periodic), "logged once");
        assert_eq!(st.current().key_count(), 1);
        doc.keys.clear();
        std::fs::write(&path, doc.to_text().expect("text")).expect("write");
        assert!(st.reload(LoadTrigger::Change));
        assert_eq!(st.current().key_count(), 0);
        assert_eq!(*sink.lock(), vec![true, false, true]);
    }
}
