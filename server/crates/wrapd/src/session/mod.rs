//! Sessions (PROTOCOL.md section 8; ARCHITECTURE.md `session`).
//!
//! A [`Session`] is created by the first `hello` of a connection, bound to one principal, and
//! owns the session Job Object, the scratch directory, the jobs started in it, its `write_file`
//! transfers and the per-session logons. It is `attached` to at most one [`Connection`] at a
//! time; without one it is `detached` and the grace timer runs. The [`SessionManager`] holds every
//! live session, the per-principal counts of 12.7, the takeover windows of 8.3, the completion
//! port routing of 12.1 and the registry of requests still being processed (10.5 "held"
//! retries). [`Session::close`] is the close sequence of 8.6.

mod conn;
mod hello;
mod runas;

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use parking_lot::{Mutex, RwLock};
use tokio::sync::watch;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use wrap_proto::envelope::{ErrorCode, ErrorObject};
use wrap_proto::ids::{RequestId, Sid};
use wrap_proto::messages::{ExitReason, GoodbyeReason, QuotaEnforcement};
use wrap_proto::uri::WrapUri;

use crate::app::AppContext;
use crate::audit::{CloseReason, Record, ScratchTamper, SessionClose, TamperAction};
use crate::identity::Principal;
use crate::pathrules::CanonicalRoot;
use crate::policy::EffectiveRule;
use crate::scratch::{Scratch, ScratchError};
use crate::verbs::job::Job;
use crate::verbs::write_file::Transfer;
use crate::win::job::{JobMessage, JobObject, TERMINATE_EXIT_CODE};
use crate::win::sid::Sid as WinSid;
use crate::win::token::{Logon, Token};

pub use conn::{serve, ConnError, Connection, OutFrame};
pub use hello::RUNNER_ACCOUNT;
pub use runas::RunAsToken;

/// `SessionState` of 8.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    /// Exactly one live connection carries the session.
    Attached,
    /// No live connection; the grace timer runs.
    Detached,
    /// Teardown has begun (8.6).
    Closing,
    /// Torn down; the `sid` is forgotten.
    Closed,
}

/// Why and how a session is closed (8.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CloseCause {
    /// `session_close.reason`.
    pub reason: CloseReason,
    /// The `goodbye` event sent on an attached connection, if any (8.6 step 1).
    pub goodbye: Option<GoodbyeReason>,
    /// The `exit.reason` of every job the sequence terminates (8.6 step 3).
    pub exit_reason: ExitReason,
    /// Wait `kill_grace_ms` after closing stdin before terminating (8.6 step 2). `false` for a
    /// revoked certificate (5.7, "no grace") and the SHUTDOWN fallback (16.10).
    pub grace: bool,
}

impl CloseCause {
    /// The client's own `goodbye` (9.10): no goodbye event, kill grace.
    pub const GOODBYE: CloseCause = CloseCause {
        reason: CloseReason::Goodbye,
        goodbye: None,
        exit_reason: ExitReason::SessionClosed,
        grace: true,
    };
    /// Grace expired while detached (8.1).
    pub const GRACE_EXPIRED: CloseCause = CloseCause {
        reason: CloseReason::GraceExpired,
        goodbye: None,
        exit_reason: ExitReason::SessionClosed,
        grace: true,
    };
    /// `session_max_ms` reached (8.6).
    pub const SESSION_MAX: CloseCause = CloseCause {
        reason: CloseReason::SessionMax,
        goodbye: Some(GoodbyeReason::Limit),
        exit_reason: ExitReason::SessionClosed,
        grace: true,
    };
    /// The certificate is on a freshly loaded CRL (5.7): no grace.
    pub const REVOKED: CloseCause = CloseCause {
        reason: CloseReason::Revoked,
        goodbye: Some(GoodbyeReason::Revoked),
        exit_reason: ExitReason::SessionClosed,
        grace: false,
    };
    /// A policy reload left the principal without its rule (13.8).
    pub const POLICY: CloseCause = CloseCause {
        reason: CloseReason::Policy,
        goodbye: Some(GoodbyeReason::Policy),
        exit_reason: ExitReason::SessionClosed,
        grace: true,
    };
    /// The session job's CPU-time limit fired (12.1).
    pub const JOB_TIME: CloseCause = CloseCause {
        reason: CloseReason::JobTime,
        goodbye: Some(GoodbyeReason::Limit),
        exit_reason: ExitReason::LimitCpuTime,
        grace: false,
    };
    /// The takeover cap (8.3).
    pub const TAKEOVER_LIMIT: CloseCause = CloseCause {
        reason: CloseReason::TakeoverLimit,
        goodbye: Some(GoodbyeReason::Limit),
        exit_reason: ExitReason::SessionClosed,
        grace: true,
    };
    /// A scratch traversal found a tampered entry (12.5).
    pub const SCRATCH_TAMPER: CloseCause = CloseCause {
        reason: CloseReason::ScratchTamper,
        goodbye: Some(GoodbyeReason::Policy),
        exit_reason: ExitReason::SessionClosed,
        grace: true,
    };
    /// STOP / PRESHUTDOWN (16.10).
    pub const SERVICE_STOP: CloseCause = CloseCause {
        reason: CloseReason::ServiceStop,
        goodbye: Some(GoodbyeReason::ServiceStop),
        exit_reason: ExitReason::ServiceStop,
        grace: true,
    };
    /// SHUTDOWN fallback (16.10): no goodbye, no grace.
    pub const SERVICE_SHUTDOWN: CloseCause = CloseCause {
        reason: CloseReason::ServiceStop,
        goodbye: None,
        exit_reason: ExitReason::ServiceStop,
        grace: false,
    };
}

/// Requests admitted on a session and not yet answered (6.7 `max_inflight`, 9.9 `inflight`).
#[derive(Debug, Default)]
pub struct InflightTable {
    ids: Mutex<HashMap<RequestId, u32>>,
}

/// Removes its request from the [`InflightTable`] when dropped (after the `res` was queued).
#[derive(Debug)]
pub struct InflightGuard {
    table: Weak<Session>,
    id: RequestId,
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        if let Some(s) = self.table.upgrade() {
            let mut ids = s.inflight.ids.lock();
            if let Some(n) = ids.get_mut(&self.id) {
                *n -= 1;
                if *n == 0 {
                    ids.remove(&self.id);
                }
            }
        }
    }
}

impl InflightTable {
    /// Number of admitted requests without a `res`.
    pub fn len(&self) -> usize {
        self.ids.lock().values().map(|n| *n as usize).sum()
    }

    /// Whether nothing is in flight.
    pub fn is_empty(&self) -> bool {
        self.ids.lock().is_empty()
    }

    /// The ids in flight (9.9).
    pub fn ids(&self) -> Vec<RequestId> {
        self.ids.lock().keys().copied().collect()
    }
}

/// Where a completion-port message goes (12.1).
#[derive(Debug, Clone)]
enum Route {
    Session(Weak<Session>),
    Execute(Weak<Session>, RequestId),
}

/// Live processing of a ledgered request (10.5 "a live request still processing it").
#[derive(Debug)]
pub struct LiveGuard {
    manager: Weak<SessionManager>,
    key: (WrapUri, RequestId),
    tx: watch::Sender<bool>,
    /// This guard registered the entry (a concurrent duplicate does not own it).
    owned: bool,
}

impl Drop for LiveGuard {
    fn drop(&mut self) {
        if !self.owned {
            return;
        }
        if let Some(m) = self.manager.upgrade() {
            m.live.lock().remove(&self.key);
        }
        self.tx.send_replace(true);
    }
}

/// Every live session and the host-wide bookkeeping around them.
#[derive(Debug)]
pub struct SessionManager {
    sessions: Mutex<HashMap<Sid, Arc<Session>>>,
    /// Sessions whose creation is in progress, per principal (counted for `max_sessions`).
    pending: Mutex<HashMap<WrapUri, u32>>,
    live: Mutex<HashMap<(WrapUri, RequestId), watch::Receiver<bool>>>,
    routes: Mutex<HashMap<u64, Route>>,
    next_key: AtomicU64,
    /// Takeover timestamps per `sid` (8.3).
    takeovers: Mutex<HashMap<Sid, VecDeque<Instant>>>,
    /// The host is stopping: `hello` answers `shutting_down` (8.2 step 3).
    stopping: AtomicBool,
    /// Job nesting failed its self-test: `execute` answers `internal` (12.3).
    pub job_nesting_ok: AtomicBool,
}

impl Default for SessionManager {
    fn default() -> Self {
        SessionManager {
            sessions: Mutex::new(HashMap::new()),
            pending: Mutex::new(HashMap::new()),
            live: Mutex::new(HashMap::new()),
            routes: Mutex::new(HashMap::new()),
            next_key: AtomicU64::new(1),
            takeovers: Mutex::new(HashMap::new()),
            stopping: AtomicBool::new(false),
            job_nesting_ok: AtomicBool::new(true),
        }
    }
}

/// Holds a `max_sessions` slot while a session is being created.
#[derive(Debug)]
pub(crate) struct PendingSlot {
    manager: Arc<SessionManager>,
    uri: WrapUri,
}

impl Drop for PendingSlot {
    fn drop(&mut self) {
        let mut p = self.manager.pending.lock();
        if let Some(n) = p.get_mut(&self.uri) {
            *n -= 1;
            if *n == 0 {
                p.remove(&self.uri);
            }
        }
    }
}

impl SessionManager {
    /// An empty manager.
    pub fn new() -> Arc<SessionManager> {
        Arc::new(SessionManager::default())
    }

    /// Marks the host as stopping (16.10): new `hello`s get `shutting_down`.
    pub fn set_stopping(&self) {
        self.stopping.store(true, Ordering::SeqCst);
    }

    /// Whether the host is stopping.
    pub fn is_stopping(&self) -> bool {
        self.stopping.load(Ordering::SeqCst)
    }

    /// A live session by id.
    pub fn get(&self, sid: Sid) -> Option<Arc<Session>> {
        self.sessions.lock().get(&sid).cloned()
    }

    /// Every live session.
    pub fn all(&self) -> Vec<Arc<Session>> {
        self.sessions.lock().values().cloned().collect()
    }

    /// Number of live sessions.
    pub fn count(&self) -> usize {
        self.sessions.lock().len()
    }

    /// 8.2 step 2 / 12.7: reserves a session slot for `uri`, or `limit_exceeded`.
    pub(crate) fn reserve(
        self: &Arc<Self>,
        uri: &WrapUri,
        max_sessions: u32,
        max_total: u32,
    ) -> Result<PendingSlot, ErrorObject> {
        let sessions = self.sessions.lock();
        let mut pending = self.pending.lock();
        let live_of = |u: &WrapUri| {
            sessions
                .values()
                .filter(|s| &s.uri == u && s.is_live())
                .count()
        };
        let mine = live_of(uri) + *pending.get(uri).unwrap_or(&0) as usize;
        if mine >= max_sessions as usize {
            return Err(ErrorObject::new(
                ErrorCode::LimitExceeded,
                format!("principal already has {mine} sessions (max_sessions {max_sessions})"),
            ));
        }
        let total = sessions.values().filter(|s| s.is_live()).count()
            + pending.values().map(|n| *n as usize).sum::<usize>();
        if total >= max_total as usize {
            return Err(ErrorObject::new(
                ErrorCode::LimitExceeded,
                format!("host has {total} sessions (max_total_sessions {max_total})"),
            ));
        }
        *pending.entry(uri.clone()).or_insert(0) += 1;
        Ok(PendingSlot {
            manager: Arc::clone(self),
            uri: uri.clone(),
        })
    }

    fn insert(&self, s: Arc<Session>) {
        self.sessions.lock().insert(s.sid, s);
    }

    fn remove(&self, sid: Sid) {
        self.sessions.lock().remove(&sid);
        self.takeovers.lock().remove(&sid);
    }

    /// A fresh completion key (12.1).
    pub(crate) fn alloc_key(&self) -> u64 {
        self.next_key.fetch_add(1, Ordering::Relaxed)
    }

    /// Routes completion-port messages of `key` to a session.
    pub(crate) fn route_session(&self, key: u64, s: &Arc<Session>) {
        self.routes
            .lock()
            .insert(key, Route::Session(Arc::downgrade(s)));
    }

    /// Routes completion-port messages of `key` to an execute job.
    pub(crate) fn route_execute(&self, key: u64, s: &Arc<Session>, job_id: RequestId) {
        self.routes
            .lock()
            .insert(key, Route::Execute(Arc::downgrade(s), job_id));
    }

    /// Forgets a completion key.
    pub(crate) fn unroute(&self, key: u64) {
        self.routes.lock().remove(&key);
    }

    /// Registers the live processing of a ledgered request (10.5).
    pub(crate) fn begin_live(self: &Arc<Self>, uri: &WrapUri, id: RequestId) -> LiveGuard {
        let (tx, rx) = watch::channel(false);
        let key = (uri.clone(), id);
        let owned = {
            let mut live = self.live.lock();
            if live.contains_key(&key) {
                false
            } else {
                live.insert(key.clone(), rx);
                true
            }
        };
        LiveGuard {
            manager: Arc::downgrade(self),
            key,
            tx,
            owned,
        }
    }

    /// The live processing of `(uri, id)`, if any: resolves when it ends.
    pub(crate) fn live_of(&self, uri: &WrapUri, id: RequestId) -> Option<watch::Receiver<bool>> {
        self.live.lock().get(&(uri.clone(), id)).cloned()
    }

    /// Records a takeover of `sid` and returns the number in the current window (8.3).
    pub(crate) fn note_takeover(&self, sid: Sid, window: Duration) -> u64 {
        let now = Instant::now();
        let mut t = self.takeovers.lock();
        let q = t.entry(sid).or_default();
        while q.front().is_some_and(|at| now.duration_since(*at) > window) {
            q.pop_front();
        }
        q.push_back(now);
        q.len() as u64
    }

    /// Dispatches one completion-port message (12.1 table).
    pub(crate) fn on_job_message(&self, ctx: &Arc<AppContext>, key: u64, msg: JobMessage) {
        let route = self.routes.lock().get(&key).cloned();
        match route {
            Some(Route::Session(w)) => {
                let Some(s) = w.upgrade() else { return };
                match msg {
                    JobMessage::EndOfJobTime => {
                        tracing::warn!(sid = %s.sid, "session job CPU time exhausted; closing session");
                        let ctx = Arc::clone(ctx);
                        tokio::spawn(async move { s.close(&ctx, CloseCause::JOB_TIME).await });
                    }
                    JobMessage::EndOfProcessTime { pid } => {
                        if let Some(job) = s.job_of_pid(pid) {
                            job.set_reason(ExitReason::LimitCpuTime);
                        }
                    }
                    JobMessage::ProcessMemoryLimit { pid } | JobMessage::JobMemoryLimit { pid } => {
                        if let Some(job) = s.job_of_pid(pid) {
                            job.set_reason(ExitReason::LimitMemory);
                            if let Err(e) = job.job.terminate(TERMINATE_EXIT_CODE) {
                                tracing::warn!(job_id = %job.id, error = %e, "terminate on memory limit failed");
                            }
                        }
                    }
                    JobMessage::ActiveProcessLimit => {
                        tracing::info!(sid = %s.sid, "session job refused a process (active-process limit)");
                    }
                    _ => {}
                }
            }
            Some(Route::Execute(w, job_id)) => {
                let Some(s) = w.upgrade() else { return };
                let Some(job) = s.jobs.lock().get(&job_id).cloned() else {
                    return;
                };
                match msg {
                    JobMessage::ActiveProcessZero => job.tree_exited(),
                    JobMessage::NewProcess { pid } => job.note_pid(pid),
                    JobMessage::ActiveProcessLimit => job.set_reason(ExitReason::LimitProcessCount),
                    JobMessage::EndOfProcessTime { .. } => job.set_reason(ExitReason::LimitCpuTime),
                    JobMessage::ProcessMemoryLimit { .. } | JobMessage::JobMemoryLimit { .. } => {
                        job.set_reason(ExitReason::LimitMemory);
                        if let Err(e) = job.job.terminate(TERMINATE_EXIT_CODE) {
                            tracing::warn!(%job_id, error = %e, "terminate on memory limit failed");
                        }
                    }
                    _ => {}
                }
            }
            None => {}
        }
    }

    /// 13.8: after a successful policy reload, closes every session whose rule changed.
    pub(crate) fn on_policy_reloaded(&self, ctx: &Arc<AppContext>) {
        for s in self.all() {
            if !s.is_live() {
                continue;
            }
            let p = s.principal();
            if !ctx.policy.still_valid(&p, &s.rule) {
                tracing::info!(sid = %s.sid, principal = %p.uri, "policy reload changed the session's rule; closing");
                let ctx = Arc::clone(ctx);
                tokio::spawn(async move { s.close(&ctx, CloseCause::POLICY).await });
            }
        }
    }

    /// 4.5, 5.12: after `access.toml` changed or a key expired, closes every session whose key is
    /// no longer accepted or whose agent connects from an address no longer admitted.
    pub(crate) fn on_access_changed(&self, ctx: &Arc<AppContext>) {
        let Some(access) = &ctx.access else { return };
        let network = access.current().network.clone();
        for s in self.all() {
            if !s.is_live() {
                continue;
            }
            let leaf = s.leaf_der.lock().clone();
            let key_gone = !leaf.is_empty() && ctx.tls.is_revoked(&leaf);
            let peer = s
                .conn
                .lock()
                .as_ref()
                .and_then(|c| c.peer.ip.parse::<std::net::IpAddr>().ok());
            let address_gone = peer.is_some_and(|ip| !network.still_covers(ip));
            if key_gone || address_gone {
                tracing::warn!(sid = %s.sid, key_gone, address_gone, "access withdrawn; closing the session");
                let ctx = Arc::clone(ctx);
                tokio::spawn(async move { s.close(&ctx, CloseCause::REVOKED).await });
            }
        }
    }

    /// 5.7: after a successful CRL load, closes every session whose certificate is listed.
    pub(crate) fn on_crl_loaded(&self, ctx: &Arc<AppContext>) {
        for s in self.all() {
            if !s.is_live() {
                continue;
            }
            let leaf = s.leaf_der.lock().clone();
            if !leaf.is_empty() && ctx.tls.is_revoked(&leaf) {
                tracing::warn!(sid = %s.sid, "session certificate revoked; closing");
                let ctx = Arc::clone(ctx);
                tokio::spawn(async move { s.close(&ctx, CloseCause::REVOKED).await });
            }
        }
    }
}

/// A `user:<name>` logon of a session: `(limited, full, logon SID)` (16.3).
pub(crate) type UserLogon = (Arc<Token>, Option<Arc<Token>>, WinSid);

/// Per-session run-as logons beyond the runner (16.3).
#[derive(Debug, Default)]
pub(crate) struct RunAsCache {
    /// `restricted` under `system`: derived from the runner token once per session.
    pub restricted: Option<Arc<Token>>,
    /// `user:<name>` logons by upper-cased name: `(limited, full, logon SID)`.
    pub users: HashMap<String, UserLogon>,
}

/// One session (8.1).
#[derive(Debug)]
pub struct Session {
    /// Session id.
    pub sid: Sid,
    /// The principal URI (constant for the session's life; the fingerprint may change on resume).
    pub uri: WrapUri,
    principal: RwLock<Principal>,
    /// The effective rule the session was admitted under (13.8 re-match compares against it).
    pub rule: EffectiveRule,
    /// The untrusted `hello.label` of the creating connection.
    pub label: String,
    /// The session Job Object (12.1).
    pub job: JobObject,
    /// The completion key of the session job.
    pub session_key: u64,
    /// Scratch directory (12.5).
    pub scratch: Arc<Scratch>,
    /// The scratch root as an authorization root (13.4).
    pub scratch_root: CanonicalRoot,
    /// The session file identity (13.4).
    pub file_identity: Arc<Token>,
    /// Logon SID of the file identity (audit `session_open.file_identity_sid`).
    pub file_identity_sid: WinSid,
    /// The runner logon (`system` profile).
    pub runner: Option<Logon>,
    pub(crate) runas: tokio::sync::Mutex<RunAsCache>,
    /// Jobs of this session that have not finished yet, by `job_id`.
    pub jobs: Mutex<HashMap<RequestId, Arc<Job>>>,
    /// Admitted requests without a `res`.
    pub inflight: InflightTable,
    /// The state of 8.1.
    pub state: watch::Sender<SessionState>,
    /// Unix ms of creation.
    pub created_at: i64,
    created: Instant,
    conn: Mutex<Option<Arc<Connection>>>,
    /// Payload bytes received / sent (audit `session_close`).
    pub bytes_in: AtomicU64,
    /// Payload bytes sent.
    pub bytes_out: AtomicU64,
    /// Live `write_file` transfers by `write_id` (9.6).
    pub transfers: Mutex<HashMap<RequestId, Arc<Transfer>>>,
    /// DER of the agent leaf currently attached (5.7 scan).
    pub leaf_der: Mutex<Vec<u8>>,
    /// Cancels the session's timers and background tasks at close.
    pub tasks: CancellationToken,
    grace: Mutex<Option<CancellationToken>>,
    /// Bytes found by the last quota walk (12.6).
    pub quota_walked: AtomicU64,
    /// What `hello.limits.scratch_quota_enforced` reports.
    pub quota_enforced: QuotaEnforcement,
    /// Logon SIDs granted on the window station (revoked at close, 16.6).
    pub(crate) winsta_grants: Mutex<HashSet<String>>,
    jobs_terminated: AtomicU64,
}

impl Session {
    /// The principal as last authenticated.
    pub fn principal(&self) -> Principal {
        self.principal.read().clone()
    }

    /// The current state.
    pub fn current_state(&self) -> SessionState {
        *self.state.borrow()
    }

    /// `attached` or `detached`.
    pub fn is_live(&self) -> bool {
        matches!(
            self.current_state(),
            SessionState::Attached | SessionState::Detached
        )
    }

    /// The attached connection.
    pub fn connection(&self) -> Option<Arc<Connection>> {
        self.conn.lock().clone()
    }

    /// Milliseconds until `session_max_ms` (9.9 `session_deadline_ms`).
    pub fn deadline_remaining_ms(&self) -> i64 {
        let max = Duration::from_millis(self.rule.rule.limits.session_max_ms);
        let left = max.saturating_sub(self.created.elapsed());
        i64::try_from(left.as_millis()).unwrap_or(i64::MAX)
    }

    /// Unfinished jobs.
    pub fn running_jobs(&self) -> Vec<Arc<Job>> {
        self.jobs.lock().values().cloned().collect()
    }

    /// The execute job a process belongs to (12.1 pid mapping), by the pids seen in
    /// `NEW_PROCESS` messages, then by `IsProcessInJob`.
    pub fn job_of_pid(&self, pid: u32) -> Option<Arc<Job>> {
        let jobs = self.running_jobs();
        if let Some(j) = jobs.iter().find(|j| j.has_pid(pid)) {
            return Some(Arc::clone(j));
        }
        let h = crate::win::process::open_limited(pid, false).ok()?;
        use crate::win::handle::HandleExt;
        jobs.into_iter()
            .find(|j| j.job.contains(h.as_win32()).unwrap_or(false))
    }

    /// Admits a request into the in-flight table (6.7): `busy` beyond `max_inflight`.
    pub fn admit_inflight(self: &Arc<Self>, id: RequestId) -> Result<InflightGuard, ErrorObject> {
        let max = self.rule.rule.limits.max_inflight as usize;
        let mut ids = self.inflight.ids.lock();
        let n: usize = ids.values().map(|n| *n as usize).sum();
        if n >= max {
            return Err(ErrorObject::new(
                ErrorCode::Busy,
                format!("{n} requests in flight (max_inflight {max})"),
            ));
        }
        *ids.entry(id).or_insert(0) += 1;
        Ok(InflightGuard {
            table: Arc::downgrade(self),
            id,
        })
    }

    /// Attaches `conn` (8.2, 8.3): cancels the grace timer.
    pub(crate) fn attach(&self, conn: &Arc<Connection>, principal: Principal, leaf: Vec<u8>) {
        *self.conn.lock() = Some(Arc::clone(conn));
        *self.principal.write() = principal;
        *self.leaf_der.lock() = leaf;
        if let Some(g) = self.grace.lock().take() {
            g.cancel();
        }
        self.state.send_if_modified(|s| {
            if matches!(s, SessionState::Detached | SessionState::Attached) {
                *s = SessionState::Attached;
                true
            } else {
                false
            }
        });
    }

    /// The connection ended (8.4 rule 7, 8.5, 8.3): if it is still the attached one, the session
    /// detaches and the grace timer starts.
    pub(crate) fn connection_lost(self: &Arc<Self>, ctx: &Arc<AppContext>, conn: &Arc<Connection>) {
        {
            let mut cur = self.conn.lock();
            match cur.as_ref() {
                Some(c) if Arc::ptr_eq(c, conn) => *cur = None,
                _ => return,
            }
        }
        let detached = self.state.send_if_modified(|s| {
            if *s == SessionState::Attached {
                *s = SessionState::Detached;
                true
            } else {
                false
            }
        });
        if detached {
            tracing::info!(sid = %self.sid, conn_id = %conn.conn_id, "session detached");
            self.start_grace(ctx);
        }
    }

    fn start_grace(self: &Arc<Self>, ctx: &Arc<AppContext>) {
        let token = self.tasks.child_token();
        if let Some(old) = self.grace.lock().replace(token.clone()) {
            old.cancel();
        }
        let grace = Duration::from_millis(ctx.config.limits.grace_ms);
        let me = Arc::clone(self);
        let ctx = Arc::clone(ctx);
        tokio::spawn(async move {
            tokio::select! {
                () = token.cancelled() => {}
                () = tokio::time::sleep(grace) => {
                    if me.current_state() == SessionState::Detached {
                        tracing::info!(sid = %me.sid, "session grace expired");
                        me.close(&ctx, CloseCause::GRACE_EXPIRED).await;
                    }
                }
            }
        });
    }

    /// Starts the session's background tasks: the `session_max_ms` deadline and the quota walk
    /// (12.6).
    pub(crate) fn start_tasks(self: &Arc<Self>, ctx: &Arc<AppContext>) {
        let me = Arc::clone(self);
        let c = Arc::clone(ctx);
        let token = self.tasks.clone();
        let max = Duration::from_millis(self.rule.rule.limits.session_max_ms);
        tokio::spawn(async move {
            tokio::select! {
                () = token.cancelled() => {}
                () = tokio::time::sleep(max) => {
                    tracing::info!(sid = %me.sid, "session_max_ms reached");
                    me.close(&c, CloseCause::SESSION_MAX).await;
                }
            }
        });

        let me = Arc::clone(self);
        let c = Arc::clone(ctx);
        let token = self.tasks.clone();
        let every = Duration::from_millis(ctx.config.limits.quota_walk_ms);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(every);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    () = token.cancelled() => break,
                    _ = tick.tick() => {}
                }
                match me.scratch.measure(Arc::clone(&me.file_identity)).await {
                    Ok(bytes) => me.quota_walked.store(bytes, Ordering::Relaxed),
                    Err(ScratchError::Tamper { entry, final_path }) => {
                        me.record_tamper(&c, entry, final_path).await;
                        me.close(&c, CloseCause::SCRATCH_TAMPER).await;
                        break;
                    }
                    Err(e) => tracing::debug!(sid = %me.sid, error = %e, "quota walk failed"),
                }
                crate::verbs::write_file::expire_idle(&c, &me).await;
            }
        });
    }

    async fn record_tamper(&self, ctx: &Arc<AppContext>, entry: String, final_path: String) {
        tracing::error!(sid = %self.sid, %entry, %final_path, "scratch entry resolves outside the scratch root");
        let rec = Record::ScratchTamper(ScratchTamper {
            sid: self.sid,
            principal: self.principal(),
            entry,
            final_path,
            action: TamperAction::Aborted,
        });
        let audit = Arc::clone(&ctx.audit);
        let _ = tokio::task::spawn_blocking(move || audit.append(rec)).await;
    }

    /// Waits until the session is `closed`.
    pub async fn wait_closed(&self) {
        let mut rx = self.state.subscribe();
        let _ = rx.wait_for(|s| *s == SessionState::Closed).await;
    }

    /// The close sequence of 8.6. Idempotent: a second caller waits for the first to finish.
    pub async fn close(self: &Arc<Self>, ctx: &Arc<AppContext>, cause: CloseCause) {
        let started = self.state.send_if_modified(|s| {
            if matches!(s, SessionState::Attached | SessionState::Detached) {
                *s = SessionState::Closing;
                true
            } else {
                false
            }
        });
        if !started {
            self.wait_closed().await;
            return;
        }
        let t0 = Instant::now();
        tracing::info!(sid = %self.sid, reason = ?cause.reason, "closing session");
        self.tasks.cancel();
        let kill_grace = Duration::from_millis(ctx.config.limits.kill_grace_ms);

        // Step 1: goodbye on the attached connection; new requests get `shutting_down`.
        let conn = self.conn.lock().clone();
        if let (Some(c), Some(reason)) = (&conn, cause.goodbye) {
            c.send_goodbye(self.sid, reason, ctx.config.limits.kill_grace_ms)
                .await;
        }

        // Step 2: close every running job's stdin, then wait up to kill_grace for them.
        let jobs = self.running_jobs();
        for j in &jobs {
            j.close_stdin();
        }
        if cause.grace && !jobs.is_empty() {
            let all = futures_all(jobs.iter().map(|j| j.wait_finished()).collect());
            let _ = tokio::time::timeout(kill_grace, all).await;
        }

        // Step 3: terminate what is still running, then the session job.
        let mut terminated = 0u64;
        for j in self.running_jobs() {
            if !j.is_exited() {
                j.set_reason(cause.exit_reason);
                if let Err(e) = j.job.terminate(TERMINATE_EXIT_CODE) {
                    tracing::warn!(job_id = %j.id, error = %e, "TerminateJobObject failed");
                }
                terminated += 1;
            }
        }
        if let Err(e) = self.job.terminate(TERMINATE_EXIT_CODE) {
            tracing::debug!(sid = %self.sid, error = %e, "session job terminate");
        }
        // The jobs' own tasks write `completed` + `result` and send `exit` (8.6 step 3).
        let remaining = self.running_jobs();
        if !remaining.is_empty() {
            let budget = kill_grace + Duration::from_millis(ctx.config.limits.host_op_timeout_ms);
            let all = futures_all(remaining.iter().map(|j| j.wait_finished()).collect());
            if tokio::time::timeout(budget, all).await.is_err() {
                tracing::error!(sid = %self.sid, "jobs did not finish after termination");
            }
        }
        self.jobs_terminated
            .fetch_add(terminated, Ordering::Relaxed);

        // Step 5: discard write transfers, delete scratch.
        crate::verbs::write_file::discard_session(ctx, self).await;
        match self.scratch.delete(Arc::clone(&self.file_identity)).await {
            Ok(()) => {}
            Err(ScratchError::Tamper { entry, final_path }) => {
                self.record_tamper(ctx, entry, final_path).await;
            }
            Err(e) => tracing::warn!(sid = %self.sid, error = %e, "scratch deletion failed"),
        }
        if !ctx.dev() {
            let grants: Vec<String> = self.winsta_grants.lock().drain().collect();
            for g in grants {
                if let Ok(sid) = g.parse::<WinSid>() {
                    if let Err(e) = crate::win::winsta::revoke(&sid) {
                        tracing::warn!(error = %e, "window-station ACE removal failed");
                    }
                }
            }
        }

        // Step 6: session_close, then close the connection.
        let rec = Record::SessionClose(SessionClose {
            sid: self.sid,
            principal: self.principal(),
            reason: cause.reason,
            jobs_terminated: self.jobs_terminated.load(Ordering::Relaxed),
            duration_ms: u64::try_from(self.created.elapsed().as_millis()).unwrap_or(u64::MAX),
            bytes_in: self.bytes_in.load(Ordering::Relaxed),
            bytes_out: self.bytes_out.load(Ordering::Relaxed),
        });
        let audit = Arc::clone(&ctx.audit);
        match tokio::task::spawn_blocking(move || audit.append(rec)).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => tracing::error!(error = %e, "session_close audit failed"),
            Err(e) => tracing::error!(error = %e, "session_close audit task failed"),
        }
        if let Some(c) = self.conn.lock().take() {
            c.close_graceful();
        }
        ctx.sessions.unroute(self.session_key);
        ctx.sessions.remove(self.sid);
        self.state.send_replace(SessionState::Closed);
        tracing::info!(sid = %self.sid, elapsed_ms = t0.elapsed().as_millis() as u64, "session closed");
    }

    /// Jobs terminated by the close sequence (16.10 `service_stop.jobs_terminated`).
    pub fn jobs_terminated(&self) -> u64 {
        self.jobs_terminated.load(Ordering::Relaxed)
    }
}

/// Awaits every future (no `futures` crate dependency).
async fn futures_all(futs: Vec<std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>>) {
    let mut set = tokio::task::JoinSet::new();
    for f in futs {
        set.spawn(f);
    }
    while set.join_next().await.is_some() {}
}

/// Everything needed to construct a [`Session`] (built by `hello`).
pub(crate) struct SessionParts {
    pub sid: Sid,
    pub principal: Principal,
    pub rule: EffectiveRule,
    pub label: String,
    pub job: JobObject,
    pub session_key: u64,
    pub scratch: Arc<Scratch>,
    pub file_identity: Arc<Token>,
    pub file_identity_sid: WinSid,
    pub runner: Option<Logon>,
    pub leaf_der: Vec<u8>,
    pub quota_enforced: QuotaEnforcement,
    pub winsta_grants: HashSet<String>,
}

impl Session {
    pub(crate) fn from_parts(p: SessionParts) -> Arc<Session> {
        let scratch_root = p.scratch.canonical.clone();
        let (state, _) = watch::channel(SessionState::Detached);
        Arc::new(Session {
            sid: p.sid,
            uri: p.principal.uri.clone(),
            principal: RwLock::new(p.principal),
            rule: p.rule,
            label: p.label,
            job: p.job,
            session_key: p.session_key,
            scratch: p.scratch,
            scratch_root,
            file_identity: p.file_identity,
            file_identity_sid: p.file_identity_sid,
            runner: p.runner,
            runas: tokio::sync::Mutex::new(RunAsCache::default()),
            jobs: Mutex::new(HashMap::new()),
            inflight: InflightTable::default(),
            state,
            created_at: wrap_proto::time::now_ms(),
            created: Instant::now(),
            conn: Mutex::new(None),
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            transfers: Mutex::new(HashMap::new()),
            leaf_der: Mutex::new(p.leaf_der),
            tasks: CancellationToken::new(),
            grace: Mutex::new(None),
            quota_walked: AtomicU64::new(0),
            quota_enforced: p.quota_enforced,
            winsta_grants: Mutex::new(p.winsta_grants),
            jobs_terminated: AtomicU64::new(0),
        })
    }

    /// The scratch directory display path.
    pub fn scratch_dir(&self) -> String {
        self.scratch.display()
    }

    /// The `tmp` directory inside scratch.
    pub fn tmp_dir(&self) -> PathBuf {
        self.scratch.tmp.clone()
    }
}
