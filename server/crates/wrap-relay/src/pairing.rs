//! The registration and pairing table (`docs/PROTOCOL.md` 14.3–14.6).
//!
//! - **Registrations** map a `host_id` to the control connection that registered it. A duplicate
//!   register for the same `host_id` from another connection replaces it (newest wins, 14.5); the
//!   caller sends the superseded connection `evt goodbye {reason:"superseded"}` and closes it.
//! - **Pairings** are minted by `relay_connect` in state `PENDING`; they record the host principal
//!   and the agent principal, and a `relay_data` is accepted for a role only from the principal
//!   recorded for it (14.3). When both data connections are present the pairing is `PAIRED` and
//!   both streams are handed to the splice; a `PENDING` pairing not completed within
//!   `pairing_ttl_ms` is discarded by [`Registry::expire`] (14.5).
//! - **Abuse limits** of 14.6: `relay_register` per `host_id` and `relay_connect` per agent
//!   principal per `rate_window_ms` (sliding window; an expired pairing still counts because the
//!   attempt was recorded when it was made), pending pairings per host and per agent principal,
//!   spliced sessions per host.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use wrap_proto::envelope::{Envelope, ErrorCode, ErrorObject};
use wrap_proto::ids::RequestId;
use wrap_proto::messages::RelayRole;
use wrap_proto::uri::WrapUri;

use crate::acl::AclState;
use crate::audit::{ConnectResult, PeerAddr};
use crate::config::Config;

/// The stream type of a data connection: the relay side of the outer TLS session.
pub type DataStream = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;

/// The 14.6 limits and the 14.5 pairing lifetime, taken from the configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingLimits {
    /// How long a `PENDING` pairing waits (`relay.pairing_ttl_ms`).
    pub pairing_ttl: Duration,
    /// `relay_connect` per agent principal per window.
    pub connect_per_agent: u32,
    /// `relay_register` per `host_id` per window.
    pub register_per_host: u32,
    /// The rate window.
    pub rate_window: Duration,
    /// Pending pairings per host.
    pub pending_per_host: u32,
    /// Pending pairings per agent principal.
    pub pending_per_agent: u32,
    /// Spliced sessions per host.
    pub spliced_per_host: u32,
}

impl From<&Config> for PairingLimits {
    fn from(cfg: &Config) -> Self {
        PairingLimits {
            pairing_ttl: Duration::from_millis(cfg.relay.pairing_ttl_ms),
            connect_per_agent: cfg.limits.connect_per_agent,
            register_per_host: cfg.limits.register_per_host,
            rate_window: Duration::from_millis(cfg.limits.rate_window_ms),
            pending_per_host: cfg.limits.pending_per_host,
            pending_per_agent: cfg.limits.pending_per_agent,
            spliced_per_host: cfg.limits.spliced_per_host,
        }
    }
}

/// A sliding-window counter per key (14.6 rate limits).
#[derive(Debug)]
pub struct RateLimiter {
    window: Duration,
    max: u32,
    events: HashMap<String, VecDeque<Instant>>,
}

impl RateLimiter {
    /// `max` events per `window` per key.
    pub fn new(max: u32, window: Duration) -> Self {
        RateLimiter {
            window,
            max,
            events: HashMap::new(),
        }
    }

    /// Records an event for `key` at `now` if the key is under its limit; `false` (nothing
    /// recorded) when the limit is reached.
    pub fn allow(&mut self, key: &str, now: Instant) -> bool {
        let window = self.window;
        let q = self.events.entry(key.to_owned()).or_default();
        while q
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= window)
        {
            q.pop_front();
        }
        if q.len() >= usize::try_from(self.max).unwrap_or(usize::MAX) {
            return false;
        }
        q.push_back(now);
        // Keep the map from growing without bound: drop keys whose windows have drained.
        if self.events.len() > 1024 {
            self.events.retain(|_, q| {
                q.back()
                    .is_some_and(|t| now.saturating_duration_since(*t) < window)
            });
        }
        true
    }
}

/// The relay's handle on a control connection: its outbox (frames are numbered by the
/// connection's writer task), the requests it has outstanding to the peer (`relay_open`), and
/// the token that closes it.
#[derive(Debug, Clone)]
pub struct ControlHandle {
    /// Relay-assigned connection id (`rc-…`, 14.7 `conn_id`).
    pub conn_id: String,
    /// Address of the peer.
    pub peer: PeerAddr,
    outbox: mpsc::Sender<Envelope>,
    pending: Arc<Mutex<HashMap<RequestId, oneshot::Sender<Envelope>>>>,
    close: CancellationToken,
}

impl ControlHandle {
    /// A handle over a connection's outbox and close token.
    pub fn new(
        conn_id: String,
        peer: PeerAddr,
        outbox: mpsc::Sender<Envelope>,
        close: CancellationToken,
    ) -> Self {
        ControlHandle {
            conn_id,
            peer,
            outbox,
            pending: Arc::new(Mutex::new(HashMap::new())),
            close,
        }
    }

    /// Sends a request to the peer and waits for its response (`relay_open`, 14.4).
    pub async fn request(&self, env: Envelope, timeout: Duration) -> Result<Envelope, ErrorObject> {
        let id = env
            .id
            .ok_or_else(|| ErrorObject::new(ErrorCode::Internal, "request without id"))?;
        let (tx, rx) = oneshot::channel();
        self.pending.lock().insert(id, tx);
        if self.outbox.send(env).await.is_err() {
            self.pending.lock().remove(&id);
            return Err(ErrorObject::new(
                ErrorCode::NotFound,
                "host control connection closed",
            ));
        }
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(res)) => Ok(res),
            Ok(Err(_)) => Err(ErrorObject::new(
                ErrorCode::NotFound,
                "host control connection closed",
            )),
            Err(_) => {
                self.pending.lock().remove(&id);
                Err(ErrorObject::new(
                    ErrorCode::Timeout,
                    "host did not answer relay_open in time",
                ))
            }
        }
    }

    /// Hands a response frame to the request waiting for it; `false` if none was.
    pub fn complete(&self, res: Envelope) -> bool {
        let Some(id) = res.id else {
            return false;
        };
        match self.pending.lock().remove(&id) {
            Some(tx) => tx.send(res).is_ok(),
            None => false,
        }
    }

    /// The request ids outstanding on this connection (`heartbeat.inflight`, 14.3).
    pub fn inflight(&self) -> Vec<RequestId> {
        let mut ids: Vec<RequestId> = self.pending.lock().keys().copied().collect();
        ids.sort();
        ids
    }

    /// Queues a frame without waiting; `false` when the connection is gone or its outbox full.
    pub fn send(&self, env: Envelope) -> bool {
        self.outbox.try_send(env).is_ok()
    }

    /// Queues a frame, waiting for outbox space; `false` when the connection is gone.
    pub async fn send_wait(&self, env: Envelope) -> bool {
        self.outbox.send(env).await.is_ok()
    }

    /// Closes the connection (its writer flushes what is queued first).
    pub fn close(&self) {
        self.close.cancel();
    }

    /// The connection's close token.
    pub fn close_token(&self) -> &CancellationToken {
        &self.close
    }
}

/// A data connection parked until its partner arrives.
pub struct Parked {
    /// The relay side of the outer TLS stream.
    pub stream: DataStream,
    /// The peer address (14.7 `host_peer` / `agent_peer`).
    pub peer: PeerAddr,
    /// The id of its `relay_data` request, echoed in the response.
    pub req_id: RequestId,
}

impl std::fmt::Debug for Parked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Parked")
            .field("peer", &self.peer)
            .field("req_id", &self.req_id)
            .finish_non_exhaustive()
    }
}

struct Registration {
    host_fp: String,
    ctl: ControlHandle,
}

struct Pairing {
    host_id: WrapUri,
    agent_uri: WrapUri,
    created: Instant,
    paired: bool,
    host: Option<Parked>,
    agent: Option<Parked>,
}

/// Why a `relay_connect` was refused (14.6), with the audit `result` and the error to return.
#[derive(Debug, Clone, PartialEq)]
pub struct Refusal {
    /// The 14.7 `connect.result`.
    pub result: ConnectResult,
    /// The error object for the `relay_connect` response.
    pub error: ErrorObject,
}

impl Refusal {
    fn new(result: ConnectResult, code: ErrorCode, message: impl Into<String>) -> Self {
        Refusal {
            result,
            error: ErrorObject::new(code, message),
        }
    }
}

/// A pairing minted by [`Registry::begin_connect`].
#[derive(Debug, Clone)]
pub struct Minted {
    /// 32 hex, relay-minted.
    pub pairing_id: String,
    /// When the `PENDING` pairing expires, Unix ms.
    pub expires_ms: i64,
    /// The registered host's control connection, to send `relay_open` on.
    pub host: ControlHandle,
    /// The host's outer certificate fingerprint.
    pub host_fp: String,
}

/// Both data connections of a pairing, ready to splice.
#[derive(Debug)]
pub struct PairedConns {
    /// The pairing.
    pub pairing_id: String,
    /// The host principal.
    pub host_id: WrapUri,
    /// The agent principal.
    pub agent_uri: WrapUri,
    /// The host's data connection.
    pub host: Parked,
    /// The agent's data connection.
    pub agent: Parked,
    /// Time from `relay_connect` to pairing (14.7 `wait_ms`).
    pub wait: Duration,
}

/// What [`Registry::arrive`] decided for a `relay_data`.
#[derive(Debug)]
pub enum Arrival {
    /// Refused: the stream comes back with the error to send before closing it (14.5).
    Rejected(Box<Parked>, ErrorObject),
    /// The stream is parked in the pairing until the partner arrives or the pairing expires.
    Waiting,
    /// Both sides are present.
    Paired(Box<PairedConns>),
}

/// A `PENDING` pairing discarded at expiry (14.5).
#[derive(Debug)]
pub struct Expired {
    /// The pairing.
    pub pairing_id: String,
    /// The host principal.
    pub host_id: WrapUri,
    /// The agent principal.
    pub agent_uri: WrapUri,
    /// The data connection that did arrive, if any: it gets `timeout` and is closed.
    pub parked: Vec<Parked>,
    /// Age of the pairing.
    pub age: Duration,
}

/// Counts for tests and status logging.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Snapshot {
    /// Registered hosts.
    pub registrations: usize,
    /// `PENDING` pairings.
    pub pending: usize,
    /// `PAIRED` (spliced) pairings.
    pub paired: usize,
}

struct Inner {
    registrations: HashMap<WrapUri, Registration>,
    pairings: HashMap<String, Pairing>,
    register_rate: RateLimiter,
    connect_rate: RateLimiter,
    spliced: HashMap<WrapUri, u32>,
}

/// The registration and pairing table (14.5).
pub struct Registry {
    limits: PairingLimits,
    inner: Mutex<Inner>,
}

impl std::fmt::Debug for Registry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registry")
            .field("limits", &self.limits)
            .field("snapshot", &self.snapshot())
            .finish()
    }
}

impl Registry {
    /// An empty table.
    pub fn new(limits: PairingLimits) -> Self {
        let inner = Inner {
            registrations: HashMap::new(),
            pairings: HashMap::new(),
            register_rate: RateLimiter::new(limits.register_per_host, limits.rate_window),
            connect_rate: RateLimiter::new(limits.connect_per_agent, limits.rate_window),
            spliced: HashMap::new(),
        };
        Registry {
            limits,
            inner: Mutex::new(inner),
        }
    }

    /// The limits in force.
    pub fn limits(&self) -> &PairingLimits {
        &self.limits
    }

    /// Registers `host_id` on a control connection (14.4). `Ok(Some(old))` names the control
    /// connection that was superseded (newest wins, 14.5); re-registering on the same
    /// connection is a refresh. `limit_exceeded` past `register_per_host` per window.
    pub fn register(
        &self,
        host_id: &WrapUri,
        host_fp: &str,
        ctl: ControlHandle,
    ) -> Result<Option<ControlHandle>, ErrorObject> {
        let mut inner = self.inner.lock();
        if !inner
            .register_rate
            .allow(&host_id.to_string(), Instant::now())
        {
            return Err(ErrorObject::new(
                ErrorCode::LimitExceeded,
                "relay_register rate exceeded for this host_id (14.5)",
            ));
        }
        let old = inner.registrations.insert(
            host_id.clone(),
            Registration {
                host_fp: host_fp.to_owned(),
                ctl: ctl.clone(),
            },
        );
        Ok(old.map(|r| r.ctl).filter(|old| old.conn_id != ctl.conn_id))
    }

    /// Removes the registration of `host_id` if it is still held by `conn_id`.
    pub fn deregister(&self, host_id: &WrapUri, conn_id: &str) -> bool {
        let mut inner = self.inner.lock();
        if inner
            .registrations
            .get(host_id)
            .is_some_and(|r| r.ctl.conn_id == conn_id)
        {
            inner.registrations.remove(host_id);
            return true;
        }
        false
    }

    /// Whether `host_id` is currently registered on `conn_id`.
    pub fn is_registered_on(&self, host_id: &WrapUri, conn_id: &str) -> bool {
        self.inner
            .lock()
            .registrations
            .get(host_id)
            .is_some_and(|r| r.ctl.conn_id == conn_id)
    }

    /// Processes the admission part of a `relay_connect` (14.4, 14.6): rate, registration, ACL,
    /// pending and splice caps, then mints a `PENDING` pairing.
    pub fn begin_connect(
        &self,
        agent_uri: &WrapUri,
        host_id: &WrapUri,
        acl: &AclState,
    ) -> Result<Minted, Refusal> {
        let now = Instant::now();
        let mut inner = self.inner.lock();
        if !inner.connect_rate.allow(&agent_uri.to_string(), now) {
            return Err(Refusal::new(
                ConnectResult::LimitExceeded,
                ErrorCode::LimitExceeded,
                "relay_connect rate exceeded for this agent (14.6)",
            ));
        }
        let Some(reg) = inner.registrations.get(host_id) else {
            return Err(Refusal::new(
                ConnectResult::NotFound,
                ErrorCode::NotFound,
                "host is not registered",
            ));
        };
        let host = reg.ctl.clone();
        let host_fp = reg.host_fp.clone();
        if !acl.allows(agent_uri, host_id) {
            return Err(Refusal::new(
                ConnectResult::PolicyDenied,
                ErrorCode::PolicyDenied,
                "pairing ACL denies this agent for this host (14.6)",
            ));
        }
        let (mut per_host, mut per_agent) = (0u32, 0u32);
        for p in inner.pairings.values().filter(|p| !p.paired) {
            if &p.host_id == host_id {
                per_host += 1;
            }
            if &p.agent_uri == agent_uri {
                per_agent += 1;
            }
        }
        if per_host >= self.limits.pending_per_host {
            return Err(Refusal::new(
                ConnectResult::LimitExceeded,
                ErrorCode::LimitExceeded,
                "too many pending pairings for this host (14.6)",
            ));
        }
        if per_agent >= self.limits.pending_per_agent {
            return Err(Refusal::new(
                ConnectResult::LimitExceeded,
                ErrorCode::LimitExceeded,
                "too many pending pairings for this agent (14.6)",
            ));
        }
        if inner.spliced.get(host_id).copied().unwrap_or(0) >= self.limits.spliced_per_host {
            return Err(Refusal::new(
                ConnectResult::LimitExceeded,
                ErrorCode::LimitExceeded,
                "too many spliced sessions for this host (14.6)",
            ));
        }
        let pairing_id = loop {
            let id = wrap_proto::random_hex(16);
            if !inner.pairings.contains_key(&id) {
                break id;
            }
        };
        inner.pairings.insert(
            pairing_id.clone(),
            Pairing {
                host_id: host_id.clone(),
                agent_uri: agent_uri.clone(),
                created: now,
                paired: false,
                host: None,
                agent: None,
            },
        );
        let ttl_ms = i64::try_from(self.limits.pairing_ttl.as_millis()).unwrap_or(i64::MAX);
        Ok(Minted {
            pairing_id,
            expires_ms: wrap_proto::now_ms().saturating_add(ttl_ms),
            host,
            host_fp,
        })
    }

    /// Discards a pairing whose `relay_open` the host did not accept; returns what was parked.
    pub fn abandon(&self, pairing_id: &str) -> Vec<Parked> {
        let mut inner = self.inner.lock();
        match inner.pairings.get(pairing_id) {
            Some(p) if !p.paired => inner
                .pairings
                .remove(pairing_id)
                .map(|p| p.host.into_iter().chain(p.agent).collect())
                .unwrap_or_default(),
            _ => Vec::new(),
        }
    }

    /// Processes a `relay_data` (14.3, 14.5): unknown pairing → `not_found`; principal other than
    /// the one recorded for `role` → `auth_failed`; role already present or pairing already
    /// spliced → `bad_request`; otherwise the stream is parked, and the second arrival returns
    /// both streams.
    pub fn arrive(
        &self,
        pairing_id: &str,
        role: RelayRole,
        principal: &WrapUri,
        parked: Parked,
    ) -> Arrival {
        let mut inner = self.inner.lock();
        let Some(p) = inner.pairings.get_mut(pairing_id) else {
            return Arrival::Rejected(
                Box::new(parked),
                ErrorObject::new(ErrorCode::NotFound, "unknown or expired pairing_id"),
            );
        };
        let expected = match role {
            RelayRole::Host => &p.host_id,
            RelayRole::Agent => &p.agent_uri,
        };
        if expected != principal {
            return Arrival::Rejected(
                Box::new(parked),
                ErrorObject::new(
                    ErrorCode::AuthFailed,
                    "this principal is not the one recorded for that role (14.3)",
                ),
            );
        }
        if p.paired {
            return Arrival::Rejected(
                Box::new(parked),
                ErrorObject::new(ErrorCode::BadRequest, "pairing already spliced"),
            );
        }
        let slot = match role {
            RelayRole::Host => &mut p.host,
            RelayRole::Agent => &mut p.agent,
        };
        if slot.is_some() {
            return Arrival::Rejected(
                Box::new(parked),
                ErrorObject::new(
                    ErrorCode::BadRequest,
                    "role already present for this pairing (14.5)",
                ),
            );
        }
        *slot = Some(parked);
        if p.host.is_none() || p.agent.is_none() {
            return Arrival::Waiting;
        }
        let (Some(host), Some(agent)) = (p.host.take(), p.agent.take()) else {
            return Arrival::Waiting;
        };
        p.paired = true;
        let conns = PairedConns {
            pairing_id: pairing_id.to_owned(),
            host_id: p.host_id.clone(),
            agent_uri: p.agent_uri.clone(),
            host,
            agent,
            wait: p.created.elapsed(),
        };
        *inner.spliced.entry(conns.host_id.clone()).or_default() += 1;
        Arrival::Paired(Box::new(conns))
    }

    /// Discards the pairing if it is still `PENDING` (14.5 expiry); `None` once it is spliced
    /// or gone.
    pub fn expire(&self, pairing_id: &str) -> Option<Expired> {
        let mut inner = self.inner.lock();
        if inner.pairings.get(pairing_id).is_none_or(|p| p.paired) {
            return None;
        }
        let p = inner.pairings.remove(pairing_id)?;
        Some(Expired {
            pairing_id: pairing_id.to_owned(),
            host_id: p.host_id,
            agent_uri: p.agent_uri,
            parked: p.host.into_iter().chain(p.agent).collect(),
            age: p.created.elapsed(),
        })
    }

    /// Removes a spliced pairing when its splice ended (`PAIRED → CLOSED`).
    pub fn finish(&self, pairing_id: &str) {
        let mut inner = self.inner.lock();
        if let Some(p) = inner.pairings.remove(pairing_id) {
            if p.paired {
                if let Some(n) = inner.spliced.get_mut(&p.host_id) {
                    *n = n.saturating_sub(1);
                    if *n == 0 {
                        inner.spliced.remove(&p.host_id);
                    }
                }
            }
        }
    }

    /// The control connections of every registration (shutdown).
    pub fn control_handles(&self) -> Vec<ControlHandle> {
        self.inner
            .lock()
            .registrations
            .values()
            .map(|r| r.ctl.clone())
            .collect()
    }

    /// Counts for tests and logs.
    pub fn snapshot(&self) -> Snapshot {
        let inner = self.inner.lock();
        Snapshot {
            registrations: inner.registrations.len(),
            pending: inner.pairings.values().filter(|p| !p.paired).count(),
            paired: inner.pairings.values().filter(|p| p.paired).count(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl::{Acl, AclDefault, PairRule};

    fn uri(s: &str) -> WrapUri {
        s.parse().unwrap()
    }

    fn limits() -> PairingLimits {
        PairingLimits {
            pairing_ttl: Duration::from_millis(wrap_proto::limits::RELAY_PAIRING_TTL_MS),
            connect_per_agent: 3,
            register_per_host: 2,
            rate_window: Duration::from_millis(wrap_proto::limits::RELAY_RATE_WINDOW_MS),
            pending_per_host: 3,
            pending_per_agent: 2,
            spliced_per_host: 1,
        }
    }

    fn ctl(id: &str) -> (ControlHandle, mpsc::Receiver<Envelope>) {
        let (tx, rx) = mpsc::channel(4);
        let peer = PeerAddr {
            ip: "127.0.0.1".into(),
            port: 1,
        };
        (
            ControlHandle::new(id.to_owned(), peer, tx, CancellationToken::new()),
            rx,
        )
    }

    #[test]
    fn rate_limiter_is_a_sliding_window() {
        let mut rl = RateLimiter::new(2, Duration::from_secs(60));
        let t0 = Instant::now();
        assert!(rl.allow("a", t0));
        assert!(rl.allow("a", t0));
        assert!(!rl.allow("a", t0 + Duration::from_secs(59)));
        assert!(rl.allow("b", t0), "per key");
        assert!(rl.allow("a", t0 + Duration::from_secs(60)), "window slid");
    }

    #[tokio::test]
    async fn register_newest_wins_and_is_rate_limited() {
        let reg = Registry::new(limits());
        let host = uri("wrap://host/build-07");
        let (a, _ra) = ctl("rc-a");
        let (b, _rb) = ctl("rc-b");
        assert!(reg.register(&host, "fp", a.clone()).unwrap().is_none());
        let old = reg.register(&host, "fp", b.clone()).unwrap().unwrap();
        assert_eq!(old.conn_id, "rc-a");
        assert!(
            !reg.deregister(&host, "rc-a"),
            "the superseded connection cannot drop the new one"
        );
        assert!(reg.is_registered_on(&host, "rc-b"));
        assert_eq!(
            reg.register(&host, "fp", b).unwrap_err().code,
            ErrorCode::LimitExceeded
        );
        assert!(reg.deregister(&host, "rc-b"));
        assert_eq!(reg.snapshot().registrations, 0);
    }

    #[tokio::test]
    async fn connect_checks_registration_acl_and_caps() {
        let reg = Registry::new(limits());
        let host = uri("wrap://host/build-07");
        let agent = uri("wrap://agent/ci-07");
        let allow = AclState::fixed(Acl::allow_all());
        assert_eq!(
            reg.begin_connect(&agent, &host, &allow).unwrap_err().result,
            ConnectResult::NotFound
        );
        let (c, _rx) = ctl("rc-a");
        reg.register(&host, "fp", c).unwrap();
        let deny = AclState::fixed(Acl {
            default: AclDefault::Deny,
            pairs: vec![PairRule {
                agent: "wrap://agent/x-*".into(),
                host: "*".into(),
                allow: true,
            }],
        });
        let r = reg.begin_connect(&agent, &host, &deny).unwrap_err();
        assert_eq!(
            (r.result, r.error.code),
            (ConnectResult::PolicyDenied, ErrorCode::PolicyDenied)
        );
        // That was attempt 2 of 3 for ci-07: pending_per_agent (2) is hit before the rate.
        let other = uri("wrap://agent/ci-08");
        let m1 = reg.begin_connect(&other, &host, &allow).unwrap();
        assert_eq!(m1.pairing_id.len(), 32);
        reg.begin_connect(&other, &host, &allow).unwrap();
        let r = reg.begin_connect(&other, &host, &allow).unwrap_err();
        assert_eq!(r.result, ConnectResult::LimitExceeded, "pending per agent");
        reg.begin_connect(&agent, &host, &allow).unwrap();
        let r = reg.begin_connect(&agent, &host, &allow).unwrap_err();
        assert_eq!(
            r.error.code,
            ErrorCode::LimitExceeded,
            "pending per host (3) / rate"
        );
        assert_eq!(reg.snapshot().pending, 3);
        assert!(reg.expire(&m1.pairing_id).is_some());
        assert!(reg.expire(&m1.pairing_id).is_none());
        assert_eq!(reg.snapshot().pending, 2);
    }
}
