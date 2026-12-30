//! Wiring (ARCHITECTURE.md `app`): the [`AppContext`] every layer shares, the startup sequence
//! (self-tests, privilege trimming, TLS, audit, ledger reconciliation, `service_start`, orphan
//! scratch GC, background tasks, transports; PROTOCOL.md 16.5, 16.11) and the stop sequences of
//! 16.10.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::{bail, Context};
use parking_lot::Mutex;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use wrap_proto::frame::Caps;
use wrap_proto::messages::{ExitReason, ServiceProfile};

use crate::access::{AccessAuditSink, AccessLoadRecord, AccessState};
use crate::audit::{
    self, AccessLoad, AuditLog, CrlClass, CrlLoad, EventLogEvent, EventLogSink, HostMode, Level,
    NoopSink, PolicyLoad, PrevShutdown, Reconciled, Record, ServiceStart, ServiceStop, StopReason,
    UncleanShutdown,
};
use crate::authz::WinRootResolver;
use crate::config::{Config, Mode};
use crate::enroll::EnrollStore;
use crate::identity::{HostIdentity, RunContext, RunMode};
use crate::ledger::{Ledger, LedgerCfg};
use crate::output::RetentionStore;
use crate::policy::{self, PolicyAuditSink, PolicyLoadRecord, PolicyState, QuotaMode};
use crate::scratch::Scratch;
use crate::session::{CloseCause, SessionManager};
use crate::tls::{CrlAuditSink, CrlEvent, CrlLoadRecord, TlsState};
use crate::win::eventlog::{self, EtwSink, EventLevel};
use crate::win::job::{CompletionPort, TERMINATE_EXIT_CODE};
use crate::win::service::{self, Control, ServiceHandle, SERVICE_NAME};
use crate::win::sid::Sid as WinSid;
use crate::win::token::{self, RestrictOpts, Token};
use crate::win::{codepage, privileges, selftest, winsta};

/// Default configuration file of the installed service (16.14).
pub const DEFAULT_CONFIG: &str = r"C:\ProgramData\WRAP\wrapd.toml";
/// The policy file under `host.data_dir` (13.1).
pub const POLICY_FILE: &str = "policy.toml";
/// Time kept back from the drain budget for the final audit records and the seal (16.10).
const FINAL_RECORDS_RESERVE: Duration = Duration::from_millis(2_000);

/// Service-identity material for run-as selection (16.2, 16.3).
#[derive(Debug)]
pub struct Identities {
    /// `NT SERVICE\wrapd` (or the current user under `--dev`): owner/ACE of scratch, default DACLs.
    pub service_sid: WinSid,
    /// A primary copy of the service token (`run_as:"service"`).
    pub service_primary: Arc<Token>,
    /// `restricted` under `virtual` (and `--dev`), with its logon SID; `None` under `system`,
    /// where `restricted` is derived from each session's runner token.
    pub shared_restricted: Option<(Arc<Token>, WinSid)>,
    /// NetBIOS computer name (the S4U domain of local accounts).
    pub computer_name: String,
    /// `STARTUPINFO.lpDesktop` of every child (16.6).
    pub desktop: String,
}

/// Everything the layers share (INTERFACES.md `app`).
pub struct AppContext {
    /// Process-wide facts.
    pub run: RunContext,
    /// `wrapd.toml`.
    pub config: Arc<Config>,
    /// TLS state.
    pub tls: Arc<TlsState>,
    /// Policy in force.
    pub policy: Arc<PolicyState>,
    /// The ledger.
    pub ledger: Arc<Ledger>,
    /// The audit log.
    pub audit: Arc<AuditLog>,
    /// The retention store.
    pub retention: Arc<RetentionStore>,
    /// Live sessions.
    pub sessions: Arc<SessionManager>,
    /// The job completion port (12.1).
    pub port: Arc<CompletionPort>,
    /// This host.
    pub host: HostIdentity,
    /// The (trimmed) service process token.
    pub service_token: Arc<Token>,
    /// Cancelled when the stop sequence has finished.
    pub shutdown: CancellationToken,
    /// Event Log mirror for events the session layer and verbs emit themselves (16.12).
    pub eventlog: Arc<dyn EventLogSink>,
    /// The latest audit seal, for relay countersigning (14.7).
    pub seal_feed: crate::relay_countersign::SealFeed,
    /// Set by the stop sequence once the final seal is written (16.10 step 7): the relay client
    /// countersigns it, then deregisters.
    pub final_seal: tokio::sync::watch::Sender<Option<crate::relay_countersign::FinalSeal>>,
    /// Ledger timing (table 18).
    pub ledger_cfg: LedgerCfg,
    /// Frame caps in force.
    pub caps: Caps,
    /// `<data_dir>\sessions`.
    pub sessions_dir: PathBuf,
    /// Run-as material.
    pub ids: Identities,
    /// `major.minor.build` (9.1 `host.os`).
    pub os_version: String,
    /// `GetOEMCP()` (9.1 `host.codepage`, 11.5).
    pub codepage: u32,
    /// Process start.
    pub started: Instant,
    /// A hard-quota rule can be served (12.6).
    pub hard_quota_ok: bool,
    /// The enrollment store (5.10); `Some` only with `enroll.enabled = true` (listen mode).
    pub enroll: Option<Arc<EnrollStore>>,
    /// Access keys and the network gate (4.5, 5.12); `Some` only with `access.enabled = true`.
    pub access: Option<Arc<AccessState>>,
    listener: Mutex<Option<TcpListener>>,
    local_addr: OnceLock<SocketAddr>,
}

impl std::fmt::Debug for AppContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppContext")
            .field("host", &self.host.uri.to_string())
            .field("mode", &self.run.mode)
            .finish_non_exhaustive()
    }
}

impl AppContext {
    /// `wrapd run --dev`.
    pub fn dev(&self) -> bool {
        self.run.mode == RunMode::Dev
    }

    /// The bound listen address (listen mode).
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.local_addr.get().copied()
    }

    pub(crate) fn take_listener(&self) -> Option<TcpListener> {
        self.listener.lock().take()
    }
}

/// Which stop sequence of 16.10 to run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopRequest {
    /// `SERVICE_CONTROL_STOP` or Ctrl-C.
    Stop,
    /// `SERVICE_CONTROL_PRESHUTDOWN`.
    Preshutdown,
    /// `SERVICE_CONTROL_SHUTDOWN` (no goodbye, no grace).
    Shutdown,
}

impl From<Control> for StopRequest {
    fn from(c: Control) -> Self {
        match c {
            Control::Stop => StopRequest::Stop,
            Control::Preshutdown => StopRequest::Preshutdown,
            Control::Shutdown => StopRequest::Shutdown,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Audit hooks of policy and tls (INTERFACES.md "Audit hooks")
// ---------------------------------------------------------------------------------------------

/// Receives `policy_load`/`crl_load` from before the audit log exists (TLS needs to load before
/// the host identity is known) and appends them once `service_start` has been written, so the
/// genesis record stays first (15.4).
#[derive(Default)]
struct AuditHub {
    log: OnceLock<Arc<AuditLog>>,
    pending: Mutex<Vec<Record>>,
}

impl AuditHub {
    fn record(&self, r: Record) {
        {
            let mut pending = self.pending.lock();
            if self.log.get().is_none() {
                pending.push(r);
                return;
            }
        }
        if let Some(log) = self.log.get() {
            if let Err(e) = log.append(r) {
                tracing::error!(error = %e, "audit append failed");
            }
        }
    }

    fn ready(&self, log: Arc<AuditLog>) {
        let mut pending = self.pending.lock();
        for r in pending.drain(..) {
            if let Err(e) = log.append(r) {
                tracing::error!(error = %e, "audit append failed");
            }
        }
        let _ = self.log.set(log);
    }
}

fn trigger(t: policy::LoadTrigger) -> audit::LoadTrigger {
    match t {
        policy::LoadTrigger::Start => audit::LoadTrigger::Start,
        policy::LoadTrigger::Change => audit::LoadTrigger::Change,
        policy::LoadTrigger::Periodic => audit::LoadTrigger::Periodic,
    }
}

impl PolicyAuditSink for AuditHub {
    fn policy_load(&self, rec: &PolicyLoadRecord) {
        self.record(Record::PolicyLoad(PolicyLoad {
            ok: rec.ok,
            trigger: trigger(rec.trigger),
            policy_digest: rec.policy_digest.clone(),
            rules: rec.rules,
            error: rec.error.clone(),
            warnings: rec.warnings.clone(),
        }));
    }
}

impl AccessAuditSink for AuditHub {
    fn access_load(&self, rec: &AccessLoadRecord) {
        self.record(Record::AccessLoad(AccessLoad {
            ok: rec.ok,
            trigger: trigger(rec.trigger),
            access_digest: rec.digest.clone(),
            keys: rec.keys,
            tailscale: rec.tailscale,
            allow: rec.allow.clone(),
            error: rec.error.clone(),
        }));
    }
}

impl CrlAuditSink for AuditHub {
    fn crl_load(&self, rec: &CrlLoadRecord) {
        self.record(Record::CrlLoad(CrlLoad {
            ok: rec.ok,
            trigger: trigger(rec.trigger),
            class: if rec.class == "hosts" {
                CrlClass::Hosts
            } else {
                CrlClass::Agents
            },
            path: rec.path.clone(),
            this_update: rec.this_update,
            next_update: rec.next_update,
            revoked_count: rec.revoked_count,
            error: rec.error.clone(),
        }));
    }
}

/// The Event Log sink over the ETW provider (16.12).
struct EtwEventLog(EtwSink);

impl EventLogSink for EtwEventLog {
    fn emit(&self, event: &EventLogEvent) {
        let level = match event.level {
            Level::Information => EventLevel::Information,
            Level::Warning => EventLevel::Warning,
            Level::Error => EventLevel::Error,
        };
        if let Err(e) = self.0.write(event.id, level, &event.strings) {
            tracing::debug!(id = event.id, error = %e, "Event Log write failed");
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Startup
// ---------------------------------------------------------------------------------------------

/// `major.minor.build` of the running OS (9.1 `host.os`), from the `ver` banner.
fn os_version() -> String {
    let out = std::process::Command::new("cmd.exe")
        .args(["/d", "/c", "ver"])
        .output();
    let text = out
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let digits: String = text
        .split(|c: char| !(c.is_ascii_digit() || c == '.'))
        .find(|s| s.matches('.').count() >= 2)
        .unwrap_or("")
        .to_owned();
    let parts: Vec<&str> = digits.split('.').take(3).collect();
    if parts.len() == 3 {
        parts.join(".")
    } else {
        "unknown".to_owned()
    }
}

fn host_mode(m: Mode) -> HostMode {
    match m {
        Mode::Listen => HostMode::Listen,
        Mode::DirectDial => HostMode::DirectDial,
        Mode::Relay => HostMode::Relay,
    }
}

/// A started host: the context and its background tasks.
pub struct App {
    /// The shared context.
    pub ctx: Arc<AppContext>,
    background: CancellationToken,
    transport_stop: CancellationToken,
    transport: Mutex<Option<JoinHandle<anyhow::Result<()>>>>,
    /// The `wrapd audit-note` pipe (15.9), when its listener started.
    note_pipe: Option<String>,
    /// Stops the audit-note listener (16.10 step 2: nothing may follow the final seal).
    note_stop: CancellationToken,
}

impl std::fmt::Debug for App {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("App")
            .field("ctx", &self.ctx)
            .finish_non_exhaustive()
    }
}

/// The startup sequence (16.5, 16.11, 16.14). Returns once the transports accept connections.
pub async fn start(config_path: &Path, mode: RunMode) -> anyhow::Result<App> {
    let config = Arc::new(
        Config::load(config_path)
            .with_context(|| format!("configuration {}", config_path.display()))?,
    );
    let data_dir = config.host.data_dir.clone();
    std::fs::create_dir_all(&data_dir)
        .with_context(|| format!("data directory {}", data_dir.display()))?;

    // Profile from the process token (16.2); `--dev` behaves as `virtual`.
    let me = Token::current_process().context("opening the process token")?;
    let user = me.user_sid().context("querying the process token")?;
    let service_sid_wk = WinSid::service_sid(SERVICE_NAME);
    let profile = match mode {
        RunMode::Dev => ServiceProfile::Virtual,
        _ if user == WinSid::system() => ServiceProfile::System,
        _ if user == service_sid_wk => ServiceProfile::Virtual,
        _ => bail!("wrapd must run as LocalSystem or NT SERVICE\\wrapd; use `wrapd run --dev` under an ordinary account"),
    };
    if mode == RunMode::Dev {
        tracing::warn!("*** DEV MODE: running under the current account with virtual-profile semantics; no runner account, no S4U, no window-station ACLs. Not for production. ***");
    }
    let run = RunContext {
        profile,
        mode,
        data_dir: data_dir.clone(),
    };

    // 16.5 self-tests.
    let mut job_nesting_ok = true;
    for r in selftest::run(&run) {
        if r.ok {
            tracing::info!(test = %r.name, detail = %r.detail, "self-test passed");
        } else if r.fatal {
            bail!("self-test {} failed: {}", r.name, r.detail);
        } else {
            tracing::warn!(test = %r.name, detail = %r.detail, "self-test failed (not fatal)");
            if r.name == "job_nesting" {
                job_nesting_ok = false;
            }
        }
    }

    let sink: Arc<dyn EventLogSink> = match eventlog::open() {
        Some(e) => Arc::new(EtwEventLog(e)),
        None => {
            tracing::warn!(
                "the WRAP-wrapd Event Log provider is not registered; Event Log mirroring is off"
            );
            Arc::new(NoopSink)
        }
    };
    // Every seal is also published for relay countersigning (14.7, 15.7).
    let (sink, seal_feed) = crate::relay_countersign::tap(sink);

    // TLS first: the host identity comes from host.crt (16.14).
    let hub = Arc::new(AuditHub::default());
    // 4.5, 5.12: with access.enabled a missing or broken access.toml is a startup error.
    let access = if config.access.enabled {
        let state = AccessState::load(
            &data_dir.join(crate::access::ACCESS_FILE),
            Arc::clone(&hub) as Arc<dyn AccessAuditSink>,
        )
        .map_err(anyhow::Error::msg)
        .context("access keys")?;
        let now = state.current();
        tracing::info!(keys = now.key_count(), network = %now.network.describe(), "access keys enabled");
        Some(state)
    } else {
        None
    };
    let tls = TlsState::with_access(
        &config.tls,
        config.enroll.enabled,
        access.clone(),
        Arc::clone(&hub) as Arc<dyn CrlAuditSink>,
    )
    .context("TLS material")?;
    let host = tls.host_identity();

    let audit_cfg = audit::AuditCfg {
        seal_interval_ms: config.audit.seal_interval_ms,
        rotate_bytes: config.audit.rotate_bytes,
        retention_days: config.audit.retention_days,
    };
    let (audit_log, start_info) = AuditLog::open(
        &data_dir.join("audit"),
        &host,
        &audit_cfg,
        Arc::clone(&sink),
    )
    .context("opening the audit log")?;
    let ledger = Arc::new(Ledger::open(&data_dir.join("ledger")).context("opening the ledger")?);
    let retention = RetentionStore::open(
        &data_dir.join(wrap_proto::limits::RETENTION_SUBDIR),
        mode != RunMode::Dev,
    )
    .context("opening the retention store")?;

    // Service identity material (16.2, 16.3).
    let service_token = Arc::new(me);
    let service_primary = Arc::new(
        service_token
            .duplicate_primary()
            .context("duplicating the service token")?,
    );
    let service_sid = if mode == RunMode::Dev {
        user.clone()
    } else {
        service_sid_wk
    };
    let shared_restricted = if profile == ServiceProfile::Virtual {
        let logon = service_token.logon_sid().context("service logon SID")?;
        let opts = if mode == RunMode::Dev {
            RestrictOpts::de_elevate()
        } else {
            RestrictOpts::virtual_restricted(&logon)
        };
        let t = service_token
            .restricted(&opts)
            .context("restricted token")?;
        t.set_default_dacl(&token::default_dacl_aces(&logon, &service_sid))
            .context("restricted token default DACL")?;
        if mode != RunMode::Dev {
            // A restricted token passes an access check only if its restricting SIDs are granted
            // too; the service's window station and desktop do not name its logon SID, so without
            // these ACEs every child fails user32 initialisation (0xC0000142, 16.6).
            winsta::grant(&logon).context("window station ACL for the restricted token")?;
        }
        Some((Arc::new(t), logon))
    } else {
        None
    };
    let computer_name = token::computer_name().unwrap_or_else(|_| ".".to_owned());
    let desktop = winsta::desktop_string().unwrap_or_default();

    // Policy (13.8: never-valid => every hello policy_denied).
    let policy_path = data_dir.join(POLICY_FILE);
    let resolver = Arc::new(WinRootResolver {
        token: Arc::clone(&service_token),
    });
    let policy = PolicyState::load(
        &policy_path,
        profile,
        config.service.allow_service_run_as,
        resolver,
        Arc::clone(&hub) as Arc<dyn PolicyAuditSink>,
    );
    let hard_any = policy.current().is_some_and(|p| {
        p.rules
            .iter()
            .any(|r| r.limits.scratch_quota_mode == QuotaMode::Hard)
    });

    // 16.2.1 privilege trimming (system profile).
    let privileges: Vec<String> = if profile == ServiceProfile::System && mode != RunMode::Dev {
        privileges::trim_to(&privileges::system_keep_set(hard_any))
            .context("trimming privileges")?
    } else {
        privileges::process_privileges()
            .map(|v| v.into_iter().map(|(n, _)| n).collect())
            .unwrap_or_default()
    };
    let hard_quota_ok = hard_any
        && privileges
            .iter()
            .any(|p| p.eq_ignore_ascii_case(privileges::SE_MANAGE_VOLUME));

    // 10.7 / 16.11 reconciliation before accepting connections.
    let clean = start_info.prev_shutdown == PrevShutdown::Clean;
    let report = {
        let ledger = Arc::clone(&ledger);
        let retention = Arc::clone(&retention);
        tokio::task::spawn_blocking(move || {
            ledger.reconcile_on_start(clean, wrap_proto::time::now_ms(), &retention)
        })
        .await
        .context("reconciliation task")?
        .context("ledger reconciliation")?
    };
    for p in &report.temp_paths {
        let _ = std::fs::remove_file(crate::pathrules::to_verbatim(p));
    }
    ledger.set_clean_stop(false).context("ledger meta")?;

    // service_start (genesis on first start), then unclean_shutdown, then the buffered loads.
    let os = os_version();
    audit_log
        .append(Record::ServiceStart(ServiceStart {
            wrapd: env!("CARGO_PKG_VERSION").to_owned(),
            os: os.clone(),
            service_profile: profile,
            mode: host_mode(config.mode()),
            genesis: start_info.genesis,
            prev_shutdown: start_info.prev_shutdown,
            host_fp: host.fp.clone(),
            policy_digest: policy.current().map(|p| p.digest.clone()),
            privileges: privileges.clone(),
        }))
        .context("service_start audit")?;
    if start_info.prev_shutdown == PrevShutdown::Unclean {
        audit_log
            .append(Record::UncleanShutdown(UncleanShutdown {
                last_seal_seq: start_info.last_seal_seq,
                last_record_seq: start_info.last_record_seq,
                reconciled: Reconciled {
                    running: report.running,
                    received: report.received,
                    write_ids: report.write_ids,
                },
            }))
            .context("unclean_shutdown audit")?;
    }
    hub.ready(Arc::clone(&audit_log));

    // 16.11 orphan scratch GC, impersonating a fresh runner logon (or the restricted token).
    let sessions_dir = data_dir.join(policy::SESSIONS_SUBDIR);
    std::fs::create_dir_all(&sessions_dir).context("sessions directory")?;
    let gc_identity: Option<Arc<Token>> = match &shared_restricted {
        Some((t, _)) => Some(Arc::clone(t)),
        None => match Token::s4u_batch_logon(crate::session::RUNNER_ACCOUNT, &computer_name) {
            Ok(l) => Some(l.token),
            Err(e) => {
                tracing::error!(error = %e, "runner logon for scratch GC failed; orphans left in place");
                None
            }
        },
    };
    if let Some(identity) = gc_identity {
        for e in Scratch::gc_orphans(&sessions_dir, identity).await {
            tracing::error!(error = %e, "orphan scratch GC");
        }
    }

    // 12.1 completion port.
    let port = CompletionPort::new().context("completion port")?;
    let (port_tx, mut port_rx) = tokio::sync::mpsc::unbounded_channel();
    port.start_pump(port_tx);

    let sessions = SessionManager::new();
    sessions
        .job_nesting_ok
        .store(job_nesting_ok, std::sync::atomic::Ordering::Relaxed);
    // 5.10: the enrollment store under <data_dir>\enroll (inherits the data directory ACL).
    let enroll = if config.enroll.enabled {
        let store = EnrollStore::open(&data_dir, &config.enroll).context("enrollment store")?;
        tracing::info!(dir = %store.root().display(), "enrollment enabled: connections without a client certificate may enroll (5.10)");
        Some(Arc::new(store))
    } else {
        None
    };
    let listener = if config.mode() == Mode::Listen {
        let cfg = config.listen.clone().unwrap_or_default();
        Some(crate::transport::bind(&cfg).await?)
    } else {
        None
    };
    let local = listener.as_ref().and_then(|l| l.local_addr().ok());

    let ctx = Arc::new(AppContext {
        run,
        caps: Caps {
            max_header: config.limits.max_header,
            max_payload: config.limits.max_payload,
        },
        ledger_cfg: LedgerCfg {
            ttl_ms: config.limits.ledger_ttl_ms,
            skew_allowance_ms: config.limits.skew_allowance_ms,
            output_retention_ms: config.limits.output_retention_ms,
        },
        config: Arc::clone(&config),
        tls,
        policy,
        ledger,
        audit: audit_log,
        retention,
        sessions,
        port,
        host,
        service_token,
        shutdown: CancellationToken::new(),
        eventlog: sink,
        seal_feed,
        final_seal: tokio::sync::watch::channel(None).0,
        sessions_dir,
        ids: Identities {
            service_sid,
            service_primary,
            shared_restricted,
            computer_name,
            desktop,
        },
        os_version: os,
        codepage: codepage::oem(),
        started: Instant::now(),
        hard_quota_ok,
        enroll,
        access,
        listener: Mutex::new(listener),
        local_addr: OnceLock::new(),
    });
    if let Some(a) = local {
        let _ = ctx.local_addr.set(a);
    }
    // 5.10: expired enrollment records are pruned (and audited) at start.
    if let Some(store) = &ctx.enroll {
        crate::enroll::prune_and_audit(&ctx, store).await;
    }

    // Background tasks.
    let background = CancellationToken::new();
    ctx.audit
        .start_sealer(config.audit.seal_interval_ms, background.clone());
    ctx.policy.start_watcher(policy_path, background.clone());
    ctx.tls.start_watchers(background.clone());
    {
        let c = Arc::clone(&ctx);
        let stop = background.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = stop.cancelled() => break,
                    m = port_rx.recv() => match m {
                        Some((key, msg)) => c.sessions.on_job_message(&c, key, msg),
                        None => break,
                    },
                }
            }
        });
    }
    {
        let c = Arc::clone(&ctx);
        let stop = background.clone();
        let mut rx = ctx.policy.subscribe();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = stop.cancelled() => break,
                    r = rx.recv() => match r {
                        Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => c.sessions.on_policy_reloaded(&c),
                        Err(_) => break,
                    },
                }
            }
        });
    }
    {
        let c = Arc::clone(&ctx);
        let stop = background.clone();
        let mut rx = ctx.tls.subscribe_crl();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = stop.cancelled() => break,
                    r = rx.recv() => match r {
                        Ok(CrlEvent::Loaded { .. }) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => c.sessions.on_crl_loaded(&c),
                        Err(_) => break,
                    },
                }
            }
        });
    }
    if let Some(access) = &ctx.access {
        access.start_watcher(background.clone());
        let c = Arc::clone(&ctx);
        let stop = background.clone();
        let mut rx = access.subscribe();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = stop.cancelled() => break,
                    r = rx.recv() => match r {
                        Ok(()) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => c.sessions.on_access_changed(&c),
                        Err(_) => break,
                    },
                }
            }
        });
    }
    {
        // 10.6 ledger GC and 11.7 retention eviction.
        let c = Arc::clone(&ctx);
        let stop = background.clone();
        let every = Duration::from_millis(config.limits.ledger_gc_ms);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(every);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            tick.tick().await;
            loop {
                tokio::select! {
                    () = stop.cancelled() => break,
                    _ = tick.tick() => {}
                }
                let ledger = Arc::clone(&c.ledger);
                let retention = Arc::clone(&c.retention);
                let cfg = c.ledger_cfg;
                let r = tokio::task::spawn_blocking(
                    move || -> Result<(u64, u64), crate::ledger::LedgerError> {
                        let report = ledger.gc(wrap_proto::time::now_ms(), &cfg)?;
                        for (sid, job_id) in &report.expired {
                            if let Err(e) = retention.evict(*sid, *job_id) {
                                tracing::debug!(%job_id, error = %e, "retention eviction");
                            }
                        }
                        Ok((report.entries_removed, report.transfers_removed))
                    },
                )
                .await;
                match r {
                    Ok(Ok((e, t))) if e + t > 0 => {
                        tracing::info!(entries = e, transfers = t, "ledger GC")
                    }
                    Ok(Err(e)) => tracing::error!(error = %e, "ledger GC failed"),
                    _ => {}
                }
            }
        });
    }

    // `wrapd audit-note` (15.9). Not fatal: a name taken by another process only stops retention
    // notes, which the retention task then reports as failed.
    let note_stop = CancellationToken::new();
    let note_pipe = {
        let name = crate::audit_note::pipe_name(mode == RunMode::Dev);
        let started = ctx.service_token.user_sid().and_then(|owner| {
            crate::audit_note::start(
                Arc::clone(&ctx.audit),
                name.clone(),
                &owner,
                note_stop.clone(),
            )
        });
        match started {
            Ok(()) => Some(name),
            Err(e) => {
                tracing::error!(pipe = %name, error = %e, "audit-note pipe not started; retention deletions will not be recorded");
                None
            }
        }
    };

    let transport_stop = CancellationToken::new();
    let transport = tokio::spawn(crate::transport::run(
        Arc::clone(&ctx),
        transport_stop.clone(),
    ));
    tracing::info!(host = %ctx.host.uri, mode = %config.mode(), profile = ?profile, "wrapd started");
    Ok(App {
        ctx,
        background,
        transport_stop,
        transport: Mutex::new(Some(transport)),
        note_pipe,
        note_stop,
    })
}

impl App {
    /// The `wrapd audit-note` pipe name (15.9), if its listener is running.
    pub fn note_pipe(&self) -> Option<&str> {
        self.note_pipe.as_deref()
    }

    /// Resolves if the transport task ends on its own (a fatal transport error).
    pub async fn transport_failed(&self) -> anyhow::Error {
        let handle = self.transport.lock().take();
        match handle {
            Some(h) => match h.await {
                Ok(Ok(())) => anyhow::anyhow!("transport ended"),
                Ok(Err(e)) => e,
                Err(e) => anyhow::anyhow!("transport task failed: {e}"),
            },
            None => std::future::pending().await,
        }
    }

    /// The stop sequences of 16.10. `status` reports `STOP_PENDING` checkpoints to the SCM.
    pub async fn stop(
        &self,
        req: StopRequest,
        status: Option<&ServiceHandle>,
    ) -> anyhow::Result<()> {
        let ctx = &self.ctx;
        let t0 = Instant::now();
        let drain = Duration::from_millis(ctx.config.service.drain_budget_ms);
        let budget = match req {
            StopRequest::Stop => drain,
            StopRequest::Preshutdown => {
                let pre = service::preshutdown_timeout_ms()
                    .map(|ms| Duration::from_millis(u64::from(ms)))
                    .unwrap_or(drain);
                drain.min(pre.saturating_sub(FINAL_RECORDS_RESERVE))
            }
            StopRequest::Shutdown => Duration::from_millis(wrap_proto::limits::SHUTDOWN_BUDGET_MS),
        };
        tracing::info!(?req, budget_ms = budget.as_millis() as u64, "stopping");

        // Step 1: STOP_PENDING checkpoints every 2 000 ms.
        let checkpoints = CancellationToken::new();
        if let Some(h) = status {
            let h = h.clone();
            let stop = checkpoints.clone();
            let hint = u32::try_from(budget.as_millis()).unwrap_or(u32::MAX);
            tokio::spawn(async move {
                let mut n = 1u32;
                let mut tick = tokio::time::interval(Duration::from_millis(
                    wrap_proto::limits::SCM_STOP_PENDING_CHECKPOINT_MS,
                ));
                loop {
                    tokio::select! {
                        () = stop.cancelled() => break,
                        _ = tick.tick() => {
                            h.stop_pending(n, hint);
                            n += 1;
                        }
                    }
                }
            });
        }

        // Step 2: stop listeners / dialers; no new sessions.
        ctx.sessions.set_stopping();
        self.transport_stop.cancel();
        self.note_stop.cancel();

        // Step 4 (before the grace): every running job is marked `completed`/`service_stop`.
        let sessions = ctx.sessions.all();
        for s in &sessions {
            for j in s.running_jobs() {
                crate::verbs::job::premark_service_stop(ctx, s, &j).await;
            }
        }

        // Steps 3, 5, 6: goodbye, stdin close + kill grace, TerminateJobObject (8.6).
        let cause = if req == StopRequest::Shutdown {
            CloseCause::SERVICE_SHUTDOWN
        } else {
            CloseCause::SERVICE_STOP
        };
        let mut set = tokio::task::JoinSet::new();
        for s in sessions.clone() {
            let c = Arc::clone(ctx);
            set.spawn(async move { s.close(&c, cause).await });
        }
        let closing = async { while set.join_next().await.is_some() {} };
        let deadline = budget.saturating_sub(FINAL_RECORDS_RESERVE);
        if tokio::time::timeout(deadline, closing).await.is_err() {
            // Escalate to step 6 at once (16.10).
            tracing::warn!("drain budget exhausted; terminating every job now");
            for s in &sessions {
                for j in s.running_jobs() {
                    j.set_reason(ExitReason::ServiceStop);
                    let _ = j.job.terminate(TERMINATE_EXIT_CODE);
                }
                let _ = s.job.terminate(TERMINATE_EXIT_CODE);
            }
            let rest = ctx.sessions.all();
            let wait = async {
                for s in rest {
                    s.wait_closed().await;
                }
            };
            let _ = tokio::time::timeout(FINAL_RECORDS_RESERVE / 2, wait).await;
        }
        let jobs_terminated: u64 = sessions.iter().map(|s| s.jobs_terminated()).sum();

        // Step 7: service_stop, the final seal, fsync; the ledger remembers the clean stop.
        let rec = Record::ServiceStop(ServiceStop {
            reason: match req {
                StopRequest::Stop => StopReason::Stop,
                StopRequest::Preshutdown => StopReason::Preshutdown,
                StopRequest::Shutdown => StopReason::Shutdown,
            },
            sessions_closed: sessions.len() as u64,
            jobs_terminated,
            duration_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX),
        });
        let audit = Arc::clone(&ctx.audit);
        let ledger = Arc::clone(&ctx.ledger);
        let final_records = tokio::task::spawn_blocking(move || -> anyhow::Result<u64> {
            audit.append(rec).context("service_stop audit")?;
            ledger.set_clean_stop(true).context("ledger clean stop")?;
            let seal = audit.seal().context("final seal")?;
            audit.flush().context("audit flush")?;
            Ok(seal.seq)
        })
        .await
        .context("final audit task")?;
        // In relay mode the control connection is still up (step 2 only stopped new pairings):
        // the final seal is countersigned like any other (14.7), then the host deregisters. The
        // shutdown branch has no budget for the round trip.
        let countersign = req != StopRequest::Shutdown && final_records.is_ok();
        ctx.final_seal
            .send_replace(Some(crate::relay_countersign::FinalSeal {
                seq: final_records.as_ref().map_or(0, |s| *s),
                countersign,
            }));

        // Step 8: background tasks end; the caller reports SERVICE_STOPPED.
        self.background.cancel();
        let _ = ctx.port.stop();
        let transport = self.transport.lock().take();
        if let Some(t) = transport {
            let linger = if countersign {
                crate::transport::relay_client::STOP_LINGER
            } else {
                Duration::from_millis(500)
            };
            let _ = tokio::time::timeout(linger, t).await;
        }
        checkpoints.cancel();
        let final_records = final_records.map(|_| ());
        ctx.shutdown.cancel();
        tracing::info!(elapsed_ms = t0.elapsed().as_millis() as u64, "stopped");
        final_records
    }
}

/// `wrapd run [--dev]`: console mode, Ctrl-C is STOP.
pub async fn run(config_path: &Path, mode: RunMode) -> anyhow::Result<()> {
    let app = start(config_path, mode).await?;
    let failure = tokio::select! {
        r = tokio::signal::ctrl_c() => {
            r.context("waiting for Ctrl-C")?;
            None
        }
        e = app.transport_failed() => Some(e),
    };
    app.stop(StopRequest::Stop, None).await?;
    match failure {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// `wrapd service`: the SCM entry point (16.1, 16.10).
pub fn run_service(config_path: PathBuf) -> anyhow::Result<()> {
    service::run_dispatcher(SERVICE_NAME, move |handle, mut controls| {
        let rt = match tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                tracing::error!(error = %e, "tokio runtime");
                handle.stopped_with_error(1);
                return;
            }
        };
        rt.block_on(async move {
            let app = match start(&config_path, RunMode::Service).await {
                Ok(a) => a,
                Err(e) => {
                    tracing::error!(error = %format!("{e:#}"), "startup failed");
                    handle.stopped_with_error(1);
                    return;
                }
            };
            handle.running();
            let req = tokio::select! {
                c = controls.recv() => c.map_or(StopRequest::Stop, StopRequest::from),
                e = app.transport_failed() => {
                    tracing::error!(error = %format!("{e:#}"), "transport failed; stopping");
                    StopRequest::Stop
                }
            };
            if let Err(e) = app.stop(req, Some(&handle)).await {
                tracing::error!(error = %format!("{e:#}"), "stop sequence failed");
            }
            handle.stopped();
        });
    })
    .context("connecting to the Service Control Manager")
}
