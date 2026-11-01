//! Authorization policy (`docs/PROTOCOL.md` section 13): the `policy.toml` model, the
//! `[defaults]` merge, first-match principal globs, pins, the effective rule per service profile,
//! environment filtering (13.6), program resolution (13.5), hot reload with last-known-good
//! (13.8) and the digest (13.9).
//!
//! Layout: `model.rs` is the TOML model exactly as written, `rules.rs` resolves it into [`Rule`]s
//! (merge, clamps, load-time checks, per-rule content digest), and this file holds the live
//! [`PolicyState`] and the request-time checks the verbs call.
//!
//! **Audit.** Every load attempt produces a [`PolicyLoadRecord`] (the `policy_load` fields of
//! 15.5) handed to a [`PolicyAuditSink`]. The sink is a small trait owned here so that this module
//! does not depend on the `audit` module; the app implements it over `AuditLog` (append
//! `Record::PolicyLoad`, mirror Event Log 1301 / 1302 / 1303). Any `Fn(&PolicyLoadRecord)` closure
//! is a sink too.

mod model;
mod rules;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwapOption;
use parking_lot::Mutex;
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;
use wrap_proto::canonical::sha256_hex;
use wrap_proto::envelope::{ErrorCode, ErrorObject};
use wrap_proto::messages::{HelloLimits, HelloPolicy, QuotaEnforcement, ServiceProfile};

use crate::config::LimitsCfg;
use crate::identity::Principal;
use crate::pathrules::{self, CanonicalRoot, RootResolver};

pub(crate) use rules::{check_policy_text, check_rule_text, principals_matching};
pub use rules::{
    effective_rule, file_name_of, glob_base_dir, is_protected_env, is_shell_name, parent_dir,
    AllowEntry, EffectiveRule, Limits, Policy, PolicyError, QuotaMode, Rule, DEFAULT_ENV_ALLOW,
    PROTECTED_ENV, VERBS,
};

/// Name of the scratch tree under `host.data_dir` (16.14 persistence layout): the 13.5 load-time
/// refusal covers allowlist entries under it.
pub const SESSIONS_SUBDIR: &str = "sessions";

/// How long a burst of file-system events is coalesced before the policy is re-read.
const RELOAD_DEBOUNCE: Duration = Duration::from_millis(250);

/// Interval of the `periodic` re-read that backs up the directory watcher (a missed event can
/// never leave a stale policy in force for longer than this). Unchanged bytes are not re-loaded.
const PERIODIC_RECHECK: Duration = Duration::from_secs(60);

/// Capacity of the [`PolicyEvent`] broadcast channel.
const EVENT_CAPACITY: usize = 16;

// ---------------------------------------------------------------------------------------------
// Audit hook
// ---------------------------------------------------------------------------------------------

/// `policy_load.trigger` / `crl_load.trigger` (15.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LoadTrigger {
    /// The load at service start.
    Start,
    /// A file-system change notification.
    Change,
    /// A timer-driven re-read.
    Periodic,
}

impl LoadTrigger {
    /// The audit spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            LoadTrigger::Start => "start",
            LoadTrigger::Change => "change",
            LoadTrigger::Periodic => "periodic",
        }
    }
}

/// The type-specific fields of a `policy_load` audit record (15.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyLoadRecord {
    /// Whether the file was accepted and is now in force.
    pub ok: bool,
    /// What caused the load.
    pub trigger: LoadTrigger,
    /// Digest of the file bytes (13.9); `None` when the file could not be read.
    pub policy_digest: Option<String>,
    /// Number of rules; `None` when not loaded.
    pub rules: Option<u64>,
    /// Why the file was refused; `None` when `ok`.
    pub error: Option<String>,
    /// Load-time warnings (13.3, 13.5, 16.3); each is mirrored as Event Log 1302.
    pub warnings: Vec<String>,
}

/// Receiver of `policy_load` records. Implemented by the app over `AuditLog` (and its Event Log
/// mirror: 1303 on `ok`, 1301 on failure, 1302 per warning). Errors are the sink's to handle.
pub trait PolicyAuditSink: Send + Sync {
    /// Records one load attempt.
    fn policy_load(&self, rec: &PolicyLoadRecord);
}

impl<F: Fn(&PolicyLoadRecord) + Send + Sync> PolicyAuditSink for F {
    fn policy_load(&self, rec: &PolicyLoadRecord) {
        self(rec);
    }
}

// ---------------------------------------------------------------------------------------------
// Live state
// ---------------------------------------------------------------------------------------------

/// Broadcast after every successful load that changed the policy in force (13.8): the session
/// manager re-matches every live session with [`PolicyState::still_valid`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyEvent {
    /// A new policy is in force.
    Reloaded {
        /// Its digest (13.9).
        digest: String,
    },
}

/// What a reload attempt did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReloadOutcome {
    /// A new policy is in force.
    Loaded {
        /// Its digest.
        digest: String,
    },
    /// The bytes equal the policy in force (or the last refused file); nothing was recorded.
    Unchanged,
    /// The file was refused; the last-known-good policy (if any) stays in force.
    Failed {
        /// Why.
        error: String,
    },
}

/// Remembers the last refused input so a broken file is audited once, not on every event.
#[derive(Default)]
struct ReloadMemo {
    last_failure: Option<String>,
}

/// The policy in force behind an `ArcSwap` (13.8), plus what is needed to reload it.
pub struct PolicyState {
    current: ArcSwapOption<Policy>,
    events: broadcast::Sender<PolicyEvent>,
    path: PathBuf,
    profile: ServiceProfile,
    allow_service_run_as: bool,
    resolver: Arc<dyn RootResolver>,
    audit: Arc<dyn PolicyAuditSink>,
    scratch_root: Option<CanonicalRoot>,
    memo: Mutex<ReloadMemo>,
}

impl std::fmt::Debug for PolicyState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PolicyState")
            .field("path", &self.path)
            .field("profile", &self.profile)
            .field("digest", &self.current().map(|p| p.digest.clone()))
            .finish_non_exhaustive()
    }
}

fn policy_denied(message: &str, reason: &str) -> ErrorObject {
    ErrorObject::new(ErrorCode::PolicyDenied, message)
        .with_details(serde_json::json!({ "reason": reason }))
}

impl PolicyState {
    /// Loads `policy.toml` at start (trigger `start`) and returns the live state. A file that
    /// cannot be read or is refused leaves no policy in force: every `hello` is then answered
    /// `policy_denied` (13.8, "never-valid"), and the watcher keeps trying.
    ///
    /// The scratch root of the 13.5 refusal is `<dir of path>\sessions`, because `policy.toml`
    /// lives directly under `host.data_dir` (16.14); it is skipped when that directory is not a
    /// drive-letter path (tests on other platforms).
    pub fn load(
        path: &Path,
        profile: ServiceProfile,
        allow_service_run_as: bool,
        resolver: Arc<dyn RootResolver>,
        audit: Arc<dyn PolicyAuditSink>,
    ) -> Arc<PolicyState> {
        let scratch_root = path.parent().and_then(|dir| {
            let s = format!(
                "{}\\{SESSIONS_SUBDIR}",
                dir.to_string_lossy().trim_end_matches(['\\', '/'])
            );
            resolver
                .resolve(&s)
                .or_else(|_| pathrules::LexicalResolver.resolve(&s))
                .ok()
        });
        let (events, _) = broadcast::channel(EVENT_CAPACITY);
        let state = Arc::new(PolicyState {
            current: ArcSwapOption::empty(),
            events,
            path: path.to_path_buf(),
            profile,
            allow_service_run_as,
            resolver,
            audit,
            scratch_root,
            memo: Mutex::new(ReloadMemo::default()),
        });
        state.reload(LoadTrigger::Start);
        state
    }

    /// The policy in force, or `None` when no valid policy has ever loaded.
    pub fn current(&self) -> Option<Arc<Policy>> {
        self.current.load_full()
    }

    /// The file this state reloads from.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Re-reads the file (13.8). On success the new policy is swapped in, `policy_load ok:true`
    /// is recorded and [`PolicyEvent::Reloaded`] is broadcast; on failure the last-known-good
    /// policy stays and `policy_load ok:false` is recorded. Bytes identical to the policy in
    /// force (or to the last refused file) are ignored, except at `start`.
    pub fn reload(&self, trigger: LoadTrigger) -> ReloadOutcome {
        let mut memo = self.memo.lock();
        let bytes = match std::fs::read(&self.path) {
            Ok(b) => b,
            Err(e) => {
                let error = format!("cannot read {}: {e}", self.path.display());
                if trigger != LoadTrigger::Start && memo.last_failure.as_deref() == Some(&error) {
                    return ReloadOutcome::Unchanged;
                }
                memo.last_failure = Some(error.clone());
                self.record_failure(trigger, None, &error);
                return ReloadOutcome::Failed { error };
            }
        };
        let digest = sha256_hex(&bytes);
        if trigger != LoadTrigger::Start {
            if self.current().is_some_and(|p| p.digest == digest) {
                memo.last_failure = None;
                return ReloadOutcome::Unchanged;
            }
            if memo.last_failure.as_deref() == Some(&digest) {
                return ReloadOutcome::Unchanged;
            }
        }
        let ctx = rules::BuildCtx {
            profile: self.profile,
            allow_service_run_as: self.allow_service_run_as,
            resolver: self.resolver.as_ref(),
            scratch_root: self.scratch_root.as_ref(),
        };
        match rules::build_policy(&bytes, &ctx) {
            Ok(policy) => {
                memo.last_failure = None;
                let policy = Arc::new(policy);
                self.audit.policy_load(&PolicyLoadRecord {
                    ok: true,
                    trigger,
                    policy_digest: Some(policy.digest.clone()),
                    rules: Some(policy.rules.len() as u64),
                    error: None,
                    warnings: policy.warnings.clone(),
                });
                for w in &policy.warnings {
                    tracing::warn!(warning = %w, "policy load warning");
                }
                tracing::info!(digest = %policy.digest, rules = policy.rules.len(), trigger = trigger.as_str(), "policy loaded");
                self.current.store(Some(Arc::clone(&policy)));
                // No receiver is not an error: nobody is watching yet.
                let _ = self.events.send(PolicyEvent::Reloaded {
                    digest: policy.digest.clone(),
                });
                ReloadOutcome::Loaded {
                    digest: policy.digest.clone(),
                }
            }
            Err(e) => {
                let error = e.to_string();
                memo.last_failure = Some(digest.clone());
                self.record_failure(trigger, Some(digest), &error);
                ReloadOutcome::Failed { error }
            }
        }
    }

    fn record_failure(&self, trigger: LoadTrigger, digest: Option<String>, error: &str) {
        tracing::error!(error = %error, keeps_last_known_good = self.current().is_some(), "policy load failed");
        self.audit.policy_load(&PolicyLoadRecord {
            ok: false,
            trigger,
            policy_digest: digest,
            rules: None,
            error: Some(error.to_owned()),
            warnings: Vec::new(),
        });
    }

    /// Matches an authenticated principal against the policy in force (5.5 steps 7–8, 13.3):
    /// the first rule in file order whose glob matches the SAN URI wins. No valid policy or no
    /// matching rule → `policy_denied` (details `reason: "no_rule"`); a non-empty pin set that
    /// does not contain `p.fp` → `auth_failed` (details `reason: "pin_mismatch"`).
    pub fn match_principal(
        &self,
        p: &Principal,
        profile: ServiceProfile,
    ) -> Result<EffectiveRule, ErrorObject> {
        let Some(policy) = self.current() else {
            return Err(policy_denied("no valid policy is loaded", "no_rule"));
        };
        match_in(&policy, p, profile)
    }

    /// 13.8 re-match after a reload: whether a live session admitted under `admitted` may
    /// continue. It may only if its principal still matches a rule, that rule's canonical content
    /// is identical to the one it was admitted under, the pin (if any) still holds, and the
    /// profile intersection is unchanged. Otherwise the session is closed with `goodbye` reason
    /// `policy`.
    pub fn still_valid(&self, p: &Principal, admitted: &EffectiveRule) -> bool {
        match self.match_principal(p, self.profile) {
            Ok(now) => {
                now.rule.content_digest == admitted.rule.content_digest
                    && now.run_as_allowed == admitted.run_as_allowed
                    && now.elevation_allowed == admitted.elevation_allowed
                    && now.default_run_as == admitted.default_run_as
            }
            Err(_) => false,
        }
    }

    /// Receives [`PolicyEvent::Reloaded`] after every successful reload.
    pub fn subscribe(&self) -> broadcast::Receiver<PolicyEvent> {
        self.events.subscribe()
    }

    /// Watches the directory of `path` (the file is usually replaced, not written in place) and
    /// reloads on change (trigger `change`, coalesced over a short debounce), plus a `periodic`
    /// re-read that only acts when the bytes changed. Runs until `shutdown`. Must be called
    /// within a tokio runtime.
    pub fn start_watcher(self: &Arc<Self>, path: PathBuf, shutdown: CancellationToken) {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<()>();
        let watcher = watch_file(&path, tx);
        let state = Arc::clone(self);
        tokio::spawn(async move {
            // Keep the watcher alive for the lifetime of the task.
            let _watcher = watcher;
            let mut periodic = tokio::time::interval(PERIODIC_RECHECK);
            periodic.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            periodic.tick().await;
            loop {
                let trigger = tokio::select! {
                    () = shutdown.cancelled() => break,
                    ev = rx.recv() => {
                        if ev.is_none() {
                            // Watcher gone: keep the periodic re-read only.
                            periodic.tick().await;
                            LoadTrigger::Periodic
                        } else {
                            tokio::time::sleep(RELOAD_DEBOUNCE).await;
                            while rx.try_recv().is_ok() {}
                            LoadTrigger::Change
                        }
                    }
                    _ = periodic.tick() => LoadTrigger::Periodic,
                };
                let st = Arc::clone(&state);
                // File I/O and root resolution are blocking.
                let _ = tokio::task::spawn_blocking(move || st.reload(trigger)).await;
            }
        });
    }
}

/// Starts a directory watcher that sends `()` whenever an event names `path`'s file name.
/// Returns `None` (with a warning) when the platform watcher cannot be created; the periodic
/// re-read still runs.
pub(crate) fn watch_file(
    path: &Path,
    tx: tokio::sync::mpsc::UnboundedSender<()>,
) -> Option<notify::RecommendedWatcher> {
    watch_files(&[path.to_path_buf()], move |_| {
        let _ = tx.send(());
    })
}

/// Watches the parent directories of `paths` and calls `on_change(index)` with the index of the
/// path an event names. Shared with the `tls` watchers.
pub(crate) fn watch_files<F>(paths: &[PathBuf], on_change: F) -> Option<notify::RecommendedWatcher>
where
    F: Fn(usize) + Send + 'static,
{
    use notify::{RecursiveMode, Watcher};
    let names: Vec<(PathBuf, Option<std::ffi::OsString>)> = paths
        .iter()
        .map(|p| (p.clone(), p.file_name().map(|n| n.to_os_string())))
        .collect();
    let watched = names.clone();
    let mut watcher = match notify::recommended_watcher(
        move |res: notify::Result<notify::Event>| {
            let Ok(event) = res else { return };
            if matches!(event.kind, notify::EventKind::Access(_)) {
                return;
            }
            for (i, (_, name)) in watched.iter().enumerate() {
                if event
                    .paths
                    .iter()
                    .any(|p| p.file_name().map(|n| n.to_os_string()) == *name)
                {
                    on_change(i);
                }
            }
        },
    ) {
        Ok(w) => w,
        Err(e) => {
            tracing::warn!(error = %e, "cannot create a file watcher; relying on periodic re-reads");
            return None;
        }
    };
    let mut dirs: Vec<PathBuf> = Vec::new();
    for (p, _) in &names {
        let dir = p
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        if !dirs.contains(&dir) {
            dirs.push(dir);
        }
    }
    for dir in dirs {
        if let Err(e) = watcher.watch(&dir, RecursiveMode::NonRecursive) {
            tracing::warn!(dir = %dir.display(), error = %e, "cannot watch directory; relying on periodic re-reads");
        }
    }
    Some(watcher)
}

fn match_in(
    policy: &Arc<Policy>,
    p: &Principal,
    profile: ServiceProfile,
) -> Result<EffectiveRule, ErrorObject> {
    let uri = p.uri.to_string();
    let Some(rule) = policy.rules.iter().find(|r| r.matches_principal(&uri)) else {
        return Err(policy_denied(
            "no policy rule matches the principal",
            "no_rule",
        ));
    };
    if !rule.pin.is_empty() && !rule.pin.contains(&p.fp) {
        return Err(ErrorObject::new(
            ErrorCode::AuthFailed,
            "the certificate fingerprint is not in the rule's pin set",
        )
        .with_details(serde_json::json!({ "reason": "pin_mismatch" })));
    }
    Ok(effective_rule(rule, &policy.digest, profile))
}

// ---------------------------------------------------------------------------------------------
// Request-time checks
// ---------------------------------------------------------------------------------------------

/// 13.6: every name of `execute.env` must be a plain name (`=` or NUL → `bad_request`, as is a
/// NUL in a value or an empty name). A name in the protected set is allowed only when listed in
/// the rule's `env_allow_dangerous`, never through a glob; any other name must match an
/// `env_allow` glob (case-insensitive). Otherwise `policy_denied`.
pub fn check_env(rule: &Rule, env: &BTreeMap<String, String>) -> Result<(), ErrorObject> {
    for (name, value) in env {
        if name.is_empty() {
            return Err(ErrorObject::new(
                ErrorCode::BadRequest,
                "environment variable name is empty",
            ));
        }
        if name.contains(['=', '\0']) {
            return Err(ErrorObject::new(
                ErrorCode::BadRequest,
                format!("environment variable name {name:?} contains '=' or NUL"),
            ));
        }
        if value.contains('\0') {
            return Err(ErrorObject::new(
                ErrorCode::BadRequest,
                format!("environment variable {name} has a NUL in its value"),
            ));
        }
    }
    for name in env.keys() {
        let allowed = if is_protected_env(name) {
            rule.env_allow_dangerous.contains(&name.to_uppercase())
        } else {
            rule.env_allow.is_match(name)
        };
        if !allowed {
            return Err(ErrorObject::new(
                ErrorCode::PolicyDenied,
                format!("environment variable {name} is not allowed by policy"),
            ));
        }
    }
    Ok(())
}

/// The outcome of 13.5 program resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProgramRef {
    /// An absolute `program`, lexically normalised (13.4 step 1) and syntactically allowed. The
    /// caller still canonicalises it under the run-as token (`authz::canonicalize`,
    /// `PathUse::Program`) and checks the final path with [`program_allowed`].
    Absolute(String),
    /// A bare name resolved to exactly one literal allowlist entry (canonical display form).
    Literal(String),
}

/// 13.5 program resolution.
///
/// - A `program` containing a separator or a `:` is absolute: it must pass the syntactic check
///   of 13.4 step 1 (`path_denied`), and its lexical form must already match an allowlist entry,
///   so that nothing outside the allowlist is ever opened (the existence-oracle rule of 13.4
///   step 1; `policy_denied`). An 8.3 short name or link path is therefore refused even when it
///   would resolve to an allowed image.
/// - A bare name selects the literal (non-glob) entries whose final component equals it
///   case-insensitively: none → `policy_denied`, several → `bad_request`. There is no `PATH`
///   search.
pub fn resolve_program(rule: &Rule, program: &str) -> Result<ProgramRef, ErrorObject> {
    if program.is_empty() {
        return Err(ErrorObject::new(ErrorCode::BadRequest, "program is empty"));
    }
    if program.contains(['\\', '/', ':']) {
        let normalised = pathrules::syntactic_check(program)?;
        if !program_allowed(rule, &normalised) {
            return Err(ErrorObject::new(
                ErrorCode::PolicyDenied,
                "program is not in the exec allowlist",
            ));
        }
        return Ok(ProgramRef::Absolute(normalised));
    }
    let wanted = program.to_uppercase();
    let matches: Vec<&str> = rule
        .exec_allowlist
        .iter()
        .filter_map(|e| match e {
            AllowEntry::Literal(lit) if file_name_of(lit).to_uppercase() == wanted => {
                Some(lit.as_str())
            }
            _ => None,
        })
        .collect();
    match matches.as_slice() {
        [] => Err(ErrorObject::new(
            ErrorCode::PolicyDenied,
            format!("no exec allowlist entry is named {program}"),
        )),
        [one] => Ok(ProgramRef::Literal((*one).to_owned())),
        _ => Err(ErrorObject::new(
            ErrorCode::BadRequest,
            format!("{program} is ambiguous: several exec allowlist entries have that name; give the absolute path"),
        )),
    }
}

/// Whether a canonical program path (13.4 step 3 display form) matches an `exec_allowlist`
/// entry (13.5): literal entries case-insensitively, globs with `*`/`?` confined to one
/// component.
pub fn program_allowed(rule: &Rule, canonical_display: &str) -> bool {
    rule.exec_allowlist
        .iter()
        .any(|e| e.matches(canonical_display))
}

/// `hello.policy` (9.1): the effective rule, with `run_as_allowed` / `elevation_allowed`
/// already intersected with the service profile. Verbs are listed in section-9 order (unknown
/// names, which policy load warned about, follow sorted).
pub fn hello_policy(eff: &EffectiveRule) -> HelloPolicy {
    let rule = &eff.rule;
    let mut verbs: Vec<String> = VERBS
        .iter()
        .filter(|v| rule.allowed_verbs.contains(**v))
        .map(|v| (*v).to_owned())
        .collect();
    let mut extra: Vec<String> = rule
        .allowed_verbs
        .iter()
        .filter(|v| !VERBS.contains(&v.as_str()))
        .cloned()
        .collect();
    extra.sort();
    verbs.extend(extra);
    HelloPolicy {
        allowed_verbs: verbs,
        exec_allowlist: rule
            .exec_allowlist
            .iter()
            .map(|e| e.display().to_owned())
            .collect(),
        read_roots: rule.read_roots.iter().map(|r| r.display.clone()).collect(),
        write_roots: rule.write_roots.iter().map(|r| r.display.clone()).collect(),
        run_as_allowed: eff.run_as_allowed.clone(),
        default_run_as: eff.default_run_as.clone(),
        elevation_allowed: eff.elevation_allowed,
        process_scope_all: rule.process_scope_all,
        kill_outside_session: rule.kill_outside_session,
        cmdline_in_list: rule.cmdline_in_list,
    }
}

/// `hello.limits` (9.1): the rule's limits plus the host's frame caps; `quota_enforced` is what
/// the host can actually enforce for this session (12.6).
pub fn hello_limits(
    eff: &EffectiveRule,
    cfg: &LimitsCfg,
    quota_enforced: QuotaEnforcement,
) -> HelloLimits {
    let l = &eff.rule.limits;
    HelloLimits {
        max_inflight: l.max_inflight,
        max_payload: cfg.max_payload,
        max_header: cfg.max_header,
        cpu_percent: l.cpu_percent,
        process_memory_bytes: l.process_memory_bytes,
        job_memory_bytes: l.job_memory_bytes,
        max_processes: l.max_processes,
        max_running_jobs: l.max_running_jobs,
        process_cpu_time_ms: l.process_cpu_time_ms,
        job_cpu_time_ms: l.job_cpu_time_ms,
        exec_timeout_default_ms: l.exec_timeout_default_ms,
        exec_timeout_max_ms: l.exec_timeout_max_ms,
        session_max_ms: l.session_max_ms,
        scratch_quota_bytes: l.scratch_quota_bytes,
        scratch_quota_enforced: quota_enforced,
        max_output_bytes: l.max_output_bytes,
        retention_bytes: l.retention_bytes,
    }
}

#[cfg(test)]
mod tests;
