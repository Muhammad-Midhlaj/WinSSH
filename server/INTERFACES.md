# `wrapd` module interfaces

Companion to [ARCHITECTURE.md](ARCHITECTURE.md) section 3. Each module below is implemented by one
owner; the signatures are the contract other modules code against. Names are fixed; bodies, private
helpers and extra items are the owner's. Where a signature turns out to be impossible, the owner
changes it here in the same change and says so in the hand-off. Spec section numbers refer to
[docs/PROTOCOL.md](../docs/PROTOCOL.md).

Shared conventions: every `ms` value is `u64`; wall-clock timestamps are `i64` Unix ms from
`wrap_proto::time::now_ms()`; every error that reaches a verb handler is a
`wrap_proto::envelope::ErrorObject`; `Sid` means `wrap_proto::ids::Sid` (session id) and the
Windows security identifier type is `win::sid::Sid`.

## Module ownership for the parallel implementation

| Owner | Files |
|---|---|
| win-process | `win/job.rs`, `win/pipes.rs`, `win/process.rs`, `win/env.rs`, `win/paths.rs`, `win/codepage.rs`, `authz.rs` |
| win-security | `win/sid.rs`, `win/token.rs`, `win/impersonate.rs`, `win/privileges.rs`, `win/acl.rs`, `win/winsta.rs`, `win/service.rs`, `win/eventlog.rs`, `win/selftest.rs`, `win/vhdx.rs` |
| data | `ledger/`, `output/`, `audit/` |
| policy-tls | `config.rs`, `pathrules.rs`, `policy/`, `tls/` |
| relay-cert | `crates/wrap-relay/`, `cert.rs` |
| integration (after merge) | `session/`, `verbs/`, `transport/`, `app.rs`, `main.rs`, `scratch.rs`, `relay_countersign.rs`, `install.rs` |

Already written: `identity.rs`, `win/handle.rs`, `win/mod.rs`, `lib.rs`, the manifests. Nobody edits `Cargo.toml`/`Cargo.lock`: a needed dependency is reported, not added.

## `identity` (small shared types, `src/identity.rs`)

```rust
pub struct Principal { pub uri: WrapUri, pub fp: String, pub subject: String }
pub struct PeerInfo { pub ip: String, pub port: u16, pub relay_id: Option<String>, pub relay_peer: Option<String> }
pub struct HostIdentity { pub uri: WrapUri, pub fp: String, pub name: String }
pub enum RunMode { Service, Console, Dev }        // ARCHITECTURE.md "Run modes"
pub struct RunContext { pub profile: ServiceProfile, pub mode: RunMode, pub data_dir: PathBuf }
```

## `config`

```rust
pub struct Config { pub host: HostCfg, pub listen: Option<ListenCfg>, pub direct_dial: Option<DirectDialCfg>,
    pub relay: Option<RelayCfg>, pub tls: TlsCfg, pub limits: LimitsCfg, pub audit: AuditCfg, pub service: ServiceCfg }
pub enum Mode { Listen, DirectDial, Relay }
pub struct HostCfg { pub mode: Mode, pub data_dir: PathBuf }
pub struct ListenCfg { pub bind: SocketAddr, pub preauth_per_ip: u32 }
pub struct DirectDialCfg { pub endpoints: Vec<Endpoint> }   pub struct Endpoint { pub addr: String, pub principal: WrapUri }
pub struct RelayCfg { pub addr: String, pub uri: WrapUri, pub pins: Vec<String>, pub countersign: bool, pub register_ttl_ms: u64 }
pub struct TlsCfg { pub host_cert: PathBuf, pub host_key: PathBuf, pub agents_ca: PathBuf, pub relays_ca: Option<PathBuf>,
    pub root: Option<PathBuf>, pub agents_crl: Option<PathBuf>, pub min_version: TlsVersion, pub agent_max_lifetime_days: u32,
    pub handshake_timeout_ms: u64, pub notbefore_tolerance_ms: u64, pub crl_this_update_tolerance_ms: u64,
    pub crl_max_staleness_ms: u64, pub crl_reload_ms: u64 }
pub struct LimitsCfg { /* every key of the [limits] table of 16.14, u64/u32, defaults from wrap_proto::limits */ }
pub struct AuditCfg { pub seal_interval_ms: u64, pub rotate_bytes: u64, pub retention_days: u32 }
pub struct ServiceCfg { pub allow_service_run_as: bool, pub drain_budget_ms: u64 }
impl Config {
    pub fn load(path: &Path) -> Result<Config, ConfigError>;   // deny_unknown_fields; mode/table consistency; table-18 ranges; relative paths resolved against data_dir
    pub fn example(mode: Mode) -> String;                      // the 16.14 template, used by the test harness
    pub fn parse(text: &str) -> Result<Config, ConfigError>;   // body of load (tests, harness)
}
pub fn resolve_path(data_dir: &Path, p: &Path) -> PathBuf;  pub fn is_fingerprint(fp: &str) -> bool;
```

## `tls`

```rust
pub struct TlsState { /* ArcSwap<ServerConfig>, ArcSwap<ClientConfig> (relay), CRL state, host identity, deferred-time map */ }
pub struct PeerIdentity { pub principal: Principal, pub cert_time_invalid: bool, pub tls_version: String, pub cipher: String }
impl TlsState {
    pub fn new(cfg: &TlsCfg, audit: Arc<dyn CrlAuditSink>) -> Result<Arc<TlsState>, TlsError>;   // CHANGED: was Arc<AuditLog> (see "audit hooks" below)
    pub fn acceptor(&self) -> tokio_rustls::TlsAcceptor;                       // inner WRAP TLS (5.5), swapped on reload
    pub fn relay_connector(&self, relay: &RelayCfg) -> Result<tokio_rustls::TlsConnector, TlsError>; // outer TLS to the relay (14.1): host cert as client cert; verifier = Relays-CA + Root chain, SAN URI == relay.uri, pin set
    pub fn host_identity(&self) -> HostIdentity;
    pub fn peer_identity(&self, conn: &rustls::CommonState) -> Result<PeerIdentity, ErrorObject>;   // leaf SAN URI (exactly one wrap://agent/), fp, subject; auth_failed(no_san)
    pub fn is_revoked(&self, leaf_der: &[u8]) -> bool;                        // for the live-session scan after a CRL reload (5.7)
    pub fn start_watchers(self: &Arc<Self>, shutdown: CancellationToken);     // host.crt/host.key/agents.crl: reload + crl_load audit (5.7, 5.10)
    pub fn subscribe_crl(&self) -> tokio::sync::broadcast::Receiver<CrlEvent>; // CrlEvent::Loaded { revoked_fps: Vec<String> }
}
// Added by the owner:
//   impl TlsState { pub fn reload_crl(&self, trigger: LoadTrigger) -> bool; pub fn reload_host(&self) -> Result<(), TlsError>;
//                   pub fn server_config(&self) -> Arc<ServerConfig>; }
//   pub fn auth_fail_reason(err: &rustls::Error) -> &'static str;   // handshake failure -> auth_fail reason: crl_stale|revoked|cert_time|lifetime|chain
//   pub fn relay_server_name(addr: &str) -> ServerName<'static>;      // ServerName for relay_connector().connect (never verified; SNI off)
//   PeerIdentity errors carry details {"reason": "no_san"}; CrlEvent::Loaded.revoked_fps lists revoked fps among leaves
//   recently seen by peer_identity -- the session layer must still call is_revoked(leaf) per live session (authoritative).
//   peer_identity does not check pins/policy/revocation (5.5 steps 7-9 are the caller's).
// WrapClientVerifier (5.5): wraps WebPkiClientVerifier; adds CRL staleness, notBefore tolerance, cert_time deferral
// (records the leaf fp in a short-lived set that peer_identity consults), agent lifetime cap. Lives in tls/verifier.rs.
```

## `policy`

```rust
pub struct Limits { pub cpu_percent: u32, pub process_memory_bytes: u64, pub job_memory_bytes: u64, pub max_processes: u32,
    pub max_running_jobs: u32, pub process_cpu_time_ms: u64, pub job_cpu_time_ms: u64, pub exec_timeout_default_ms: u64,
    pub exec_timeout_max_ms: u64, pub session_max_ms: u64, pub scratch_quota_bytes: u64, pub scratch_quota_mode: QuotaMode,
    pub max_output_bytes: u64, pub retention_bytes: u64, pub max_inflight: u32, pub max_sessions: u32 }
pub enum QuotaMode { Advisory, Hard }
pub struct Rule { pub principal: String /* glob */, pub pin: Vec<String>, pub allowed_verbs: HashSet<String>,
    pub exec_allowlist: Vec<AllowEntry>, pub read_roots: Vec<pathrules::CanonicalRoot>, pub write_roots: Vec<pathrules::CanonicalRoot>,
    pub env_allow: GlobSet, pub env_allow_dangerous: HashSet<String> /* upper-cased */, pub run_as_allowed: Vec<RunAs>,
    pub default_run_as: RunAs, pub elevation_allowed: bool, pub process_scope_all: bool, pub kill_outside_session: bool,
    pub cmdline_in_list: bool, pub limits: Limits, pub redact: Vec<regex::Regex>, pub capture_output: bool }
pub enum AllowEntry { Literal(String /* canonical display form, resolved like a root */), Glob(globset::GlobMatcher, String) }
pub struct Policy { pub digest: String, pub rules: Vec<Arc<Rule>>, pub warnings: Vec<String> }
pub struct EffectiveRule { pub rule: Arc<Rule>, pub policy_digest: String, pub run_as_allowed: Vec<RunAs>,
    pub elevation_allowed: bool, pub default_run_as: RunAs }   // intersected with the profile (13.3, 16.2)
pub struct PolicyState { /* ArcSwap<Option<Arc<Policy>>>, broadcast */ }
impl PolicyState {
    pub fn load(path: &Path, profile: ServiceProfile, allow_service_run_as: bool, resolver: Arc<dyn pathrules::RootResolver>, audit: Arc<dyn PolicyAuditSink>) -> Arc<PolicyState>; // never-valid => None; CHANGED: audit was Arc<AuditLog>; scratch root of the 13.5 refusal = <dir of path>\sessions
    pub fn reload(&self, trigger: LoadTrigger) -> ReloadOutcome;                     // added: Loaded{digest} | Unchanged | Failed{error}
    pub fn still_valid(&self, p: &Principal, admitted: &EffectiveRule) -> bool;     // added: 13.8 live-session re-match after PolicyEvent::Reloaded
    pub fn current(&self) -> Option<Arc<Policy>>;
    pub fn match_principal(&self, p: &Principal, profile: ServiceProfile) -> Result<EffectiveRule, ErrorObject>;  // policy_denied(no rule), auth_failed(pin)
    pub fn subscribe(&self) -> broadcast::Receiver<PolicyEvent>;   // PolicyEvent::Reloaded { digest: String }
    pub fn start_watcher(self: &Arc<Self>, path: PathBuf, shutdown: CancellationToken);
}
pub fn check_env(rule: &Rule, env: &BTreeMap<String, String>) -> Result<(), ErrorObject>;      // 13.6 (protected set, globs, = / NUL)
pub fn resolve_program(rule: &Rule, program: &str) -> Result<ProgramRef, ErrorObject>;      // 13.5: ProgramRef::Absolute(String) | ProgramRef::Literal(String)
pub fn program_allowed(rule: &Rule, canonical_display: &str) -> bool;
pub fn hello_policy(eff: &EffectiveRule) -> wrap_proto::messages::HelloPolicy;
pub fn hello_limits(eff: &EffectiveRule, cfg: &LimitsCfg, quota_enforced: QuotaEnforcement) -> wrap_proto::messages::HelloLimits;
// match_principal errors carry details {"reason": "no_rule"} (policy_denied) or {"reason": "pin_mismatch"} (auth_failed).
// resolve_program: an absolute program must already match the allowlist lexically (else policy_denied, nothing opened).
// Rule also carries: principal_glob, env_allow_patterns, index, content_digest (13.8 re-match).
```

### Audit hooks of `policy` and `tls` (the `audit` module is not a dependency of either)

```rust
pub enum LoadTrigger { Start, Change, Periodic }                                      // policy::LoadTrigger, used by tls too
pub struct PolicyLoadRecord { pub ok: bool, pub trigger: LoadTrigger, pub policy_digest: Option<String>, pub rules: Option<u64>,
    pub error: Option<String>, pub warnings: Vec<String> }                            // policy_load fields of 15.5
pub trait PolicyAuditSink: Send + Sync { fn policy_load(&self, rec: &PolicyLoadRecord); }   // policy::
pub struct CrlLoadRecord { pub ok: bool, pub trigger: LoadTrigger, pub class: &'static str /* "agents" */, pub path: String,
    pub this_update: Option<i64>, pub next_update: Option<i64>, pub revoked_count: Option<u64>, pub error: Option<String> }
pub trait CrlAuditSink: Send + Sync { fn crl_load(&self, rec: &CrlLoadRecord); }            // tls::
// Both are implemented for every Fn(&Record) + Send + Sync closure. The integration implements them over AuditLog:
// append Record::PolicyLoad / Record::CrlLoad (fsync'd) and mirror Event Log 1303 (ok) / 1301 (failed) / 1302 (one per
// warning) and 1401 respectively.
```

## `pathrules` (platform-independent path logic, `src/pathrules.rs`)

```rust
pub struct CanonicalRoot { pub display: String /* no prefix, no trailing separator, as returned by the resolver */, pub verbatim: PathBuf /* \?\ form */ }
pub struct CanonicalPath { pub display: String, pub verbatim: PathBuf, pub final_component: Option<String> /* WriteFileTarget only */ }
pub enum PathUse { ReadFile, WriteFileTarget, Cwd, Program }
pub fn syntactic_check(req: &str) -> Result<String /* lexically normalised */, ErrorObject>;   // 13.4 step 1: absolute drive-letter only, no UNC/device/ADS/relative; collapses . and ..
pub fn is_under(canonical_display: &str, root: &CanonicalRoot) -> bool;                          // case-insensitive, separator boundary (13.4 step 5)
pub fn under_any(canonical_display: &str, roots: &[CanonicalRoot]) -> bool;
pub fn validate_final_component(name: &str) -> Result<(), ErrorObject>;                          // 13.4 step 6 (device names, trailing dot/space, separators, colon)
pub fn split_target(normalised: &str) -> Result<(String /* parent */, String /* final component */), ErrorObject>;
pub fn to_verbatim(display: &str) -> PathBuf;   pub fn strip_verbatim(s: &str) -> String;
/// Resolves a root string to its canonical form at policy load. Injected so that `policy` has no Win32 dependency:
/// on Windows the app supplies an implementation over `win::paths` (13.4 steps 2-3 on the root itself); tests supply a passthrough.
pub trait RootResolver: Send + Sync { fn resolve(&self, root: &str) -> Result<CanonicalRoot, String>;
    // added, optional (default: no warning); the Windows implementation should provide them:
    fn writable_by(&self, _dir: &str, _run_as: &[RunAs]) -> Vec<RunAs> { vec![] }   // 13.5 warning: allowlisted dir writable by a run-as identity
    fn lacks_batch_logon_right(&self, _user: &str) -> bool { false }                // 16.3 warning: user:<name> without SeBatchLogonRight
}
pub struct LexicalResolver;   // passthrough for tests and for policy validation on non-Windows hosts
```

## `authz` (Windows; the impersonated canonicalisation pipeline, `src/authz.rs`)

```rust
pub struct Roots<'a> { pub read: &'a [CanonicalRoot], pub write: &'a [CanonicalRoot], pub scratch: &'a CanonicalRoot }
pub struct Resolved { pub path: CanonicalPath, pub handle: Option<win::handle::OwnedHandle> /* the open used by read_file */ }
pub async fn canonicalize(req: &str, usage: PathUse, roots: Roots<'_>, token: Arc<win::token::Token>) -> Result<Resolved, ErrorObject>;
   // 13.4 steps 1-7: pathrules::syntactic_check, impersonated open (win::impersonate::impersonated + win::paths), final path, disk-file check, root check, final-component rules
pub struct WinRootResolver { pub token: Arc<win::token::Token> }   impl pathrules::RootResolver for WinRootResolver
```

## `ledger`

```rust
pub struct Ledger { /* redb::Database */ }
pub enum State { Received, Running, Completed, Failed, Unknown }
pub struct ChunkInfo { pub write_id: RequestId, pub offset: u64, pub length: u64, pub sha256: String, pub temp_path: Option<String>,
    pub is_final: bool /* serde default false; CHANGED (data owner): a `received` final chunk is left `received` by a discard (its commit may have happened), so a retry is unknown_outcome, never a second append */ }
pub struct Entry { pub principal: WrapUri, pub id: RequestId, pub state: State, pub op: String, pub arg_digest: String,
    pub received_at: i64, pub completed_at: Option<i64>, pub result: Option<StoredResult>, pub sid: Sid, pub conn_id: String,
    pub chunk: Option<ChunkInfo>, pub pid: Option<u32> }
pub struct StoredResult { pub ok: bool, pub body: serde_json::Value, pub err: Option<ErrorObject> }  // execute: body holds the ExitInfo as "exit"
pub enum Admission { Fresh, Retry(Entry), Conflict, TooOld, InFuture }
pub struct LedgerCfg { pub ttl_ms: u64, pub skew_allowance_ms: u64, pub output_retention_ms: u64 }   // CHANGED: + output_retention_ms (11.7 GC horizon); impl Default = table 18
impl Ledger {
    pub fn open(dir: &Path) -> Result<Ledger, LedgerError>;
    pub fn admit(&self, p: &WrapUri, id: RequestId, op: &str, digest: &str, sid: Sid, conn_id: &str, now: i64, cfg: &LedgerCfg)
        -> Result<Admission, LedgerError>;                        // Fresh writes received (durable commit) before returning (10.4 step 2)
    pub fn set_chunk(&self, p: &WrapUri, id: RequestId, chunk: ChunkInfo) -> Result<(), LedgerError>;
    pub fn mark_running(&self, p: &WrapUri, id: RequestId, pid: u32) -> Result<(), LedgerError>;
    pub fn complete(&self, p: &WrapUri, id: RequestId, result: StoredResult, now: i64) -> Result<(), LedgerError>;   // state Completed
    pub fn fail(&self, p: &WrapUri, id: RequestId, err: ErrorObject, now: i64) -> Result<(), LedgerError>;          // state Failed
    pub fn get(&self, p: &WrapUri, id: RequestId) -> Result<Option<Entry>, LedgerError>;
    pub fn open_transfer(&self, p: &WrapUri, write_id: RequestId, sid: Sid, temp_path: &str) -> Result<(), LedgerError>;
    pub fn commit_transfer(&self, p: &WrapUri, write_id: RequestId) -> Result<(), LedgerError>;
    pub fn discard_transfer(&self, p: &WrapUri, write_id: RequestId) -> Result<Vec<String> /* temp paths */, LedgerError>; // 9.6: non-committed chunk entries -> Failed(not_found)
    pub fn transfers_of_session(&self, sid: Sid) -> Result<Vec<(WrapUri, RequestId)>, LedgerError>;
    pub fn gc(&self, now: i64, cfg: &LedgerCfg) -> Result<GcReport { expired: Vec<(Sid, RequestId)>, entries_removed: u64, transfers_removed: u64 }, LedgerError>;   // 10.6; `expired` also lists completed executes past output_retention_ms (evict is idempotent)
    pub fn reconcile_on_start(&self, clean_stop: bool, now: i64, retention: &RetentionStore) -> Result<ReconcileReport { running: u32, received: u32, write_ids: u32, temp_paths: Vec<String> }, LedgerError>; // 10.7. CHANGED: + `retention`, because 11.7 requires the reconciled exit object's hashes/counts/truncated/last seqs to be recomputed over the retained files (RetentionStore::summary_from_files). Transfers are discarded first, so `received` counts entries left `received` afterwards.
    pub fn set_clean_stop(&self, clean: bool) -> Result<(), LedgerError>;   // meta table; read by reconcile_on_start via AuditLog::open's prev_shutdown as well
    pub fn chunks_of_transfer(&self, p: &WrapUri, write_id: RequestId) -> Result<Vec<ChunkInfo>, LedgerError>;   // ADDED: accepted chunks by offset, for the 9.6 duplicate-chunk check
    pub fn clean_stop(&self) -> Result<Option<bool>, LedgerError>;   // ADDED: last value of set_clean_stop
}
```

## `audit`

```rust
pub enum PrevShutdown { None, Clean, Unclean }
pub struct StartInfo { pub prev_shutdown: PrevShutdown, pub last_seal_seq: Option<u64>, pub last_record_seq: Option<u64>, pub genesis: bool }
pub struct AuditLog { /* chain state, file handle (FILE_APPEND_DATA), batching for auth_fail, sink */ }
pub trait EventLogSink: Send + Sync { fn emit(&self, event: &EventLogEvent); }
pub struct EventLogEvent { pub id: u16, pub level: Level, pub strings: Vec<String> }   // ids of 16.12
pub struct NoopSink;
impl AuditLog {
    pub fn open(dir: &Path, host: &HostIdentity, cfg: &AuditCfg, sink: Arc<dyn EventLogSink>) -> Result<(Arc<AuditLog>, StartInfo), AuditError>;
    pub fn append(&self, record: Record) -> Result<u64, AuditError>;      // durable for every type except AuthFail (batched, 15.2)
    pub fn seal(&self) -> Result<SealInfo { seq: u64, cumulative_hash: String, count: u64 }, AuditError>;   // + Event Log 1101
    pub fn start_sealer(self: &Arc<Self>, interval_ms: u64, shutdown: CancellationToken);
    pub fn flush(&self) -> Result<(), AuditError>;
    pub fn current_seq(&self) -> u64;
}
pub enum Record { ServiceStart(ServiceStart), ServiceStop(ServiceStop), UncleanShutdown(UncleanShutdown), PolicyLoad(PolicyLoad),
    CrlLoad(CrlLoad), AuthOk(AuthOk), AuthFail(AuthFail), SessionOpen(SessionOpen), SessionResume(SessionResume),
    SessionTakeover(SessionTakeover), SessionClose(SessionClose), Request(Request), Result(ResultRec), Countersign(Countersign),
    Rotate(Rotate), ScratchTamper(ScratchTamper) }           // field structs exactly as 15.5; Record::to_map() -> serde_json::Map
pub fn redact_args(patterns: &[regex::Regex], args: &[String]) -> Vec<String>;         // "[redacted:sha256:<hex>]"
pub fn verify(dir: &Path) -> Result<VerifyReport, AuditError>;                       // 15.9, used by `wrapd verify-audit`
pub struct CaptureWriter;  // audit\capture files for capture_output (15.9); AuditLog::capture_writer(day, req_id) -> CaptureWriter
// CHANGES / ADDITIONS by the data owner:
// - `AuditCfg { seal_interval_ms, rotate_bytes, retention_days }` is defined in `audit` (impl Default from table 18) because
//   `config` is still a stub; `config::AuditCfg` should be `pub use crate::audit::AuditCfg` (or carry the same fields).
// - `Record` has an extra variant `Seal(Seal)` (to_map of all 17 types); `AuditLog::append(Record::Seal(_))` is refused
//   (`AuditError::SealViaAppend`): seals come only from `seal()`. `append` returns 0 for a buffered `AuthFail`.
// - `pub enum Level { Information, Warning, Error }`, `pub mod event_ids` (16.12 ids), `pub fn day_of(ts_ms) -> String` (YYYYMMDD UTC),
//   `RECORD_TYPES`, field enums (HostMode, StopReason, LoadTrigger, CrlClass, AuthFailReason, CloseReason, RotateReason, TamperAction)
//   and sub-objects (TlsInfo, Reconciled, PayloadSummary, RequestArgs, ResultStatus, ExitSummary, OutputDigest). `ResultRec.peer`
//   and the execute-only members are omitted when `None` (the 15.6 `result` example has no `peer`).
// - `AuditLog::{append_at, seal_at, flush_at}(…, ts)`, `tick(now)` (auth_fail flush; driven by `start_sealer`, which also
//   flushes auth_fail every AUTH_FAIL_FLUSH_MS), `dir()`, `host_uri()`.
// - `AuditLog::capture_writer(day: &str, req_id: RequestId, max_output_bytes: u64) -> Result<CaptureWriter, AuditError>`
//   (extra cap argument); `CaptureWriter` implements `output::ByteSink` (plug into `JobOutput::add_sink`) and has `capture_paths()`.
// - `VerifyReport { files, records, first_seq, last_seq, last_hash, seals, last_seal_seq, unclean_starts, ends_clean, bad_lines }`.
//   Event Log / relay countersign cross-checks need external inputs and are left to the `verify-audit` caller.
```

## `output`

```rust
pub struct OutputCfg { pub ring_bytes: u64, pub max_output_bytes: u64, pub flush_bytes: u64, pub flush_ms: u64, pub chunk_bytes: u64, pub codepage: u32 }
pub struct OutputChunk { pub channel: Channel, pub seq: u64, pub codepage: u32, pub bytes: Bytes }
pub struct Available { pub first_seq: u64, pub last_seq: u64 }
pub struct Replay { pub chunks: Vec<OutputChunk>, pub gap: bool, pub available: Available }
pub struct OutputSummary { pub stdout_bytes: u64, pub stderr_bytes: u64, pub stdout_sha256: String, pub stderr_sha256: String,
    pub truncated: bool, pub last_stdout_seq: u64, pub last_stderr_seq: u64 }
pub struct JobOutput { /* per channel: hasher, counters, ring, capture writer, broadcast */ }
impl JobOutput {
    pub fn new(sid: Sid, job_id: RequestId, store: Arc<RetentionStore>, cfg: OutputCfg) -> Arc<JobOutput>;
    pub fn push(&self, ch: Channel, bytes: &[u8]);          // called from blocking reader threads; applies the flush rule (11.5)
    pub fn tick(&self);                                     // called every flush_ms by a timer task to emit time-based flushes
    pub fn close(&self, ch: Channel);                       // EOF: flush the remainder
    pub fn subscribe(&self, ch: Channel, after_seq: u64) -> (Replay, broadcast::Receiver<OutputChunk>);
    pub fn available(&self, ch: Channel) -> Available;
    pub fn summary(&self) -> OutputSummary;
}
pub struct RetentionStore { /* <data_dir>\retention (11.7) */ }
impl RetentionStore {
    pub fn open(root: &Path, acl_setup: bool) -> Result<Arc<RetentionStore>, OutputError>;
    pub fn replay(&self, sid: Sid, job_id: RequestId, ch: Channel, after_seq: u64) -> Result<Replay, OutputError>;  // from the .idx
    pub fn evict(&self, sid: Sid, job_id: RequestId) -> Result<(), OutputError>;
    pub fn session_bytes(&self, sid: Sid) -> u64;
    pub fn enforce_session_cap(&self, sid: Sid, cap: u64) -> Vec<RequestId>;   // evicts oldest completed first (12.7)
    pub fn summary_from_files(&self, sid: Sid, job_id: RequestId) -> Result<OutputSummary, OutputError>;  // for reconciled jobs (11.7)
}
// ADDED by the data owner (no signature above changed):
pub type Cursor = u64;   pub const EMPTY_SHA256: &str;   pub fn gap(cursor: u64, available: Available) -> bool;   // 9.3 formula
pub trait ByteSink: Send { fn write(&mut self, ch: Channel, bytes: &[u8]); }   // receives exactly the retained bytes; JobOutput::add_sink(Box<dyn ByteSink>) — the hook for audit::CaptureWriter (15.9)
// JobOutput::subscribe/available: ring while the channel is open; after EOF the retention files merged with the ring (11.7).
// RetentionStore::job_paths(sid, job_id) -> JobPaths { stdout, stderr, idx }; RetentionStore::is_running(sid, job_id) -> bool; OutputCfg::defaults(codepage).
```

## `scratch`

```rust
pub struct Scratch { pub root: PathBuf, pub tmp: PathBuf, pub root_handle: OwnedHandle, pub canonical: CanonicalRoot /* final path of root */, … }
impl Scratch {
    pub fn create(sessions_dir: &Path, sid: Sid, service_sid: &win::sid::Sid, logon_sid: &win::sid::Sid) -> Result<Scratch, ScratchError>;  // 12.5 ACL
    pub fn create_hard(sessions_dir, sid, service_sid, logon_sid, quota_bytes: u64) -> Result<Scratch, ScratchError>;  // ADDED: 12.6 VHDX mounted on the scratch dir
    pub fn display(&self) -> String;                                                    // ADDED: hello.scratch_dir
    pub fn grant(&self, logon_sid: &win::sid::Sid) -> Result<(), ScratchError>;        // user:<name> on first use
    pub async fn measure(&self, identity: Arc<Token>) -> Result<u64, ScratchError>;      // quota walk under the 12.5 traversal rules; Err(Tamper{entry, final_path}) aborts
    pub async fn delete(&self, identity: Arc<Token>) -> Result<(), ScratchError>;        // CHANGED: &self (the session holds Arc<Scratch>; the quota walk may still hold a clone)
    pub async fn gc_orphans(sessions_dir: &Path, identity: Arc<Token>) -> Vec<ScratchError>;  // 16.11
}
pub enum ScratchError { Io(io::Error), Tamper { entry: String, final_path: String } }
```

## `win` (all Win32; the only place with `unsafe`)

```rust
pub mod handle { pub struct OwnedHandle(HANDLE); unsafe impl Send + Sync; Drop closes; pub fn raw(&self) -> HANDLE; pub fn try_clone_non_inheritable(&self) -> io::Result<OwnedHandle> }
pub mod sid    { pub struct Sid(Vec<u8>) + Display("S-1-…") + FromStr; well-known: SYSTEM, ADMINISTRATORS, USERS, EVERYONE, RESTRICTED, OWNER_RIGHTS; pub fn service_sid(name: &str) -> Sid; pub fn lookup_account(name) -> Sid }
pub mod token  {
    pub struct Token(OwnedHandle);
    pub struct Logon { pub token: Arc<Token>, pub logon_sid: Sid }
    pub enum ElevationType { Default, Full, Limited }
    pub struct RestrictOpts { pub lua: bool, pub disable_max_privilege: bool, pub disable: Vec<Sid>, pub restrict: Vec<Sid>, pub integrity: Option<IntegrityLevel> }
    impl Token {
        pub fn current_process() -> io::Result<Token>;
        pub fn s4u_batch_logon(user: &str, domain: &str) -> io::Result<Logon>;      // LsaRegisterLogonProcess + MSV1_0_S4U_LOGON (16.3)
        pub fn password_batch_logon(user, domain, password) -> io::Result<Logon>;    // WrapRunner fallback only
        pub fn restricted(&self, opts: &RestrictOpts) -> io::Result<Token>;
        pub fn elevation_type(&self) -> io::Result<ElevationType>;  pub fn is_elevated(&self) -> io::Result<bool>;
        pub fn linked_token(&self) -> io::Result<Token>;            pub fn duplicate_primary(&self) -> io::Result<Token>;
        pub fn user_sid(&self) -> io::Result<Sid>;  pub fn logon_sid(&self) -> io::Result<Sid>;  pub fn is_member(&self, sid: &Sid) -> io::Result<bool>;
        pub fn set_default_dacl(&self, aces: &[acl::Ace]) -> io::Result<()>;
        pub fn user_name(&self) -> io::Result<String>;   // DOMAIN\name
    }
    pub fn derive_user_tokens(logon: &Logon) -> io::Result<UserTokens { limited: Arc<Token>, full: Option<Arc<Token>> }>;  // the 16.3 pipeline
}
pub mod impersonate { pub struct Guard(…); impl Drop { RevertToSelf }  pub fn begin(token: &Token) -> io::Result<Guard>;
    pub async fn impersonated<T, E, F>(token: Arc<Token>, f: F) -> Result<T, E> where F: FnOnce() -> Result<T, E> + Send + 'static, T: Send + 'static, E: Send + 'static + From<io::Error>;  // spawn_blocking + guard on one thread (16.4)
}
pub mod privileges { pub fn trim_to(keep: &[&str]) -> io::Result<Vec<String>>;  pub struct ThreadPrivilege;  pub fn enable_thread(name: &str) -> io::Result<ThreadPrivilege>;  pub fn enable_process(name: &str) -> io::Result<()> /* ADDED: installer only */ }
pub mod acl { pub struct Ace { pub sid: Sid, pub mask: u32, pub flags: u8 /* OI|CI|IO|NP */, pub deny: bool }
    pub fn set_protected_dacl(path: &Path, owner: Option<&Sid>, aces: &[Ace]) -> io::Result<()>;
    pub fn add_ace(path: &Path, ace: &Ace) -> io::Result<()>;  pub fn set_file_dacl_by_handle(h: HANDLE, aces: &[Ace]) -> io::Result<()> }
pub mod job { pub struct JobObject(OwnedHandle);  pub struct JobLimits { pub max_processes: u32, pub process_memory: u64, pub job_memory: u64, pub process_cpu_ms: u64, pub job_cpu_ms: u64, pub cpu_percent: u32 }
    impl JobObject { pub fn new_session(l: &JobLimits) -> io::Result<JobObject>; pub fn new_execute(max_processes: u32) -> io::Result<JobObject>;
        pub fn terminate(&self, exit_code: u32) -> io::Result<()>; pub fn pids(&self) -> io::Result<Vec<u32>>; pub fn contains(&self, process: HANDLE) -> io::Result<bool>; pub fn raw(&self) -> HANDLE }
    pub struct CompletionPort(OwnedHandle);  pub enum JobMessage { ActiveProcessZero, EndOfJobTime, EndOfProcessTime { pid: u32 }, ProcessMemoryLimit { pid: u32 }, JobMemoryLimit { pid: u32 }, ActiveProcessLimit, NewProcess { pid: u32 }, ExitProcess { pid: u32 }, AbnormalExit { pid: u32 }, Other(u32) }
    impl CompletionPort { pub fn new() -> io::Result<Arc<CompletionPort>>; pub fn associate(&self, job: &JobObject, key: u64) -> io::Result<()>;
        pub fn start_pump(self: &Arc<Self>, tx: mpsc::UnboundedSender<(u64, JobMessage)>) }   // dedicated OS thread (12.1)
}
pub mod pipes { pub struct PipeReader(OwnedHandle); pub struct PipeWriter(OwnedHandle); pub fn create_stdio_pipes() -> io::Result<StdioPipes { child_stdin: OwnedHandle(inheritable), child_stdout, child_stderr, stdin_w: PipeWriter, stdout_r: PipeReader, stderr_r: PipeReader }>;
    impl PipeReader { pub fn read_blocking(&self, buf: &mut [u8]) -> io::Result<usize> }  impl PipeWriter { pub fn write_all_blocking(&self, b: &[u8]) -> io::Result<()>; pub fn close(self) } }
pub mod process { pub struct SpawnSpec { pub application: PathBuf /* \\?\ */, pub command_line: String, pub cwd: PathBuf /* \\?\ */, pub env: Vec<(String, String)>, pub token: Arc<Token>, pub desktop: String, pub jobs: Vec<HANDLE> /* [session, execute] */, pub stdio: pipes::StdioPipes, pub prefer_system32: bool }
    pub enum SpawnError { ElevationRequired, NotFound, PathNotFound, BadExeFormat, AccessDenied, PrivilegeNotHeld, Other(u32) }
    pub struct Child { pub pid: u32, pub process: OwnedHandle }
    pub fn spawn(spec: SpawnSpec) -> Result<Child, SpawnError>;    // CreateProcessAsUserW after RevertToSelf; PROC_THREAD_ATTRIBUTE_JOB_LIST (fallback CREATE_SUSPENDED+Assign), HANDLE_LIST, MITIGATION_POLICY; flags of 16.7
    pub fn build_command_line(program_display: &str, args: &[String]) -> String;     // 9.2 MSVCRT quoting
    pub fn exit_code(process: HANDLE) -> io::Result<Option<u32>>;                   // None = STILL_ACTIVE
    pub async fn wait(process: &OwnedHandle);                                        // RegisterWaitForSingleObject or blocking thread
    pub fn creation_time(process: HANDLE) -> io::Result<u64>;  pub fn image_path(process: HANDLE) -> io::Result<String>;  pub fn user_of(process: HANDLE) -> io::Result<String>;
    pub fn open_limited(pid: u32, terminate: bool) -> io::Result<OwnedHandle>;  pub fn terminate(process: HANDLE, code: u32) -> io::Result<()>;
    pub fn snapshot() -> io::Result<Vec<RawProcess { pid, ppid, name }>>;   pub fn cpu_ms(process) ; pub fn working_set(process) ; pub fn command_line(process) -> io::Result<Option<String>> }
pub mod env { pub fn block_for_token(token: &Token) -> io::Result<Vec<(String, String)>>;  pub fn to_block(vars: &[(String, String)]) -> Vec<u16> }
pub mod paths { pub fn open_for_canonicalise(path: &str, write_parent: bool) -> io::Result<OwnedHandle>;  pub fn final_path(h: HANDLE) -> io::Result<String>;  pub fn is_disk_file(h: HANDLE) -> io::Result<bool>;
    pub fn is_reparse_point(path_verbatim: &Path) -> io::Result<bool>;  pub fn open_relative(dir: HANDLE, name: &str, flags) -> io::Result<OwnedHandle>;  pub fn list_dir(h: HANDLE) -> io::Result<Vec<DirEntry { name, is_dir, is_reparse, size }>>;
    pub fn rename_by_handle(h: HANDLE, new_verbatim: &Path, replace: bool) -> io::Result<()>;  pub fn flush(h: HANDLE) -> io::Result<()>;  pub fn delete_by_handle(h: HANDLE) -> io::Result<()> }
pub mod winsta { pub fn desktop_string() -> io::Result<String>;  pub fn grant(logon_sid: &Sid) -> io::Result<()>;  pub fn revoke(logon_sid: &Sid) -> io::Result<()> }   // 16.6
pub mod codepage { pub fn oem() -> u32 }
pub mod service { pub fn run_dispatcher<F>(name: &str, body: F) where F: FnOnce(ServiceHandle, mpsc::Receiver<Control>);  pub enum Control { Stop, Shutdown, Preshutdown }
    pub struct ServiceHandle; impl { pub fn running(&self); pub fn stop_pending(&self, checkpoint: u32, wait_hint_ms: u32); pub fn stopped(&self) }  pub fn preshutdown_timeout_ms() -> io::Result<u32> }
pub mod eventlog { pub struct EtwSink; impl EventLogSink for EtwSink; pub fn open() -> Option<EtwSink> /* None when the provider is not registered: caller falls back to NoopSink with a warning */ }
pub mod selftest { pub struct Result { pub name: String, pub ok: bool, pub detail: String, pub fatal: bool }  pub fn run(ctx: &RunContext) -> Vec<Result> }   // 16.5: handle inheritance, service SID, audit flush, job nesting probe
pub mod vhdx { pub fn mount_fixed(path: &Path, size: u64, mount_point: &Path) -> io::Result<()>;  pub fn unmount(mount_point: &Path) -> io::Result<()> }
```

## `session`, `verbs`, `transport`, `app` (integration layer; implemented after the modules above)

```rust
// app.rs
pub struct AppContext { pub run: RunContext, pub config: Arc<Config>, pub tls: Arc<TlsState>, pub policy: Arc<PolicyState>, pub ledger: Arc<Ledger>,
    pub audit: Arc<AuditLog>, pub retention: Arc<RetentionStore>, pub sessions: Arc<SessionManager>, pub port: Arc<CompletionPort>,
    pub host: HostIdentity, pub service_token: Arc<Token>, pub shutdown: CancellationToken,
    // ADDED: eventlog: Arc<dyn EventLogSink> (1504/1601 emitted by session/verbs), ledger_cfg: LedgerCfg, caps: Caps, sessions_dir,
    //        ids: Identities { service_sid, service_primary, shared_restricted: Option<(Arc<Token>, logon SID)>, computer_name, desktop },
    //        os_version, codepage, started: Instant, hard_quota_ok }
impl AppContext { pub fn dev(&self) -> bool; pub fn local_addr(&self) -> Option<SocketAddr> }
pub enum StopRequest { Stop, Preshutdown, Shutdown }                          // ADDED: From<win::service::Control>
pub async fn start(config_path: &Path, mode: RunMode) -> anyhow::Result<App>;  // ADDED: startup only (tests drive it in-process)
impl App { pub ctx: Arc<AppContext>; pub async fn stop(&self, req: StopRequest, status: Option<&ServiceHandle>) -> anyhow::Result<()>;  // 16.10
           pub async fn transport_failed(&self) -> anyhow::Error }
pub async fn run(config_path: &Path, mode: RunMode) -> anyhow::Result<()>;   // console: start + Ctrl-C + stop
pub fn run_service(config_path: PathBuf) -> anyhow::Result<()>;              // ADDED: SCM dispatcher body

// session/
pub struct SessionManager;  // sid -> Arc<Session>; per-principal counts; takeover windows; completion-key routing; live (held-retry) registry
pub struct Session { pub sid: Sid, pub uri: WrapUri, pub rule: EffectiveRule, pub label: String, pub job: JobObject, pub session_key: u64,
    pub scratch: Arc<Scratch>, pub scratch_root: CanonicalRoot, pub file_identity: Arc<Token>, pub file_identity_sid: win::sid::Sid,
    pub runner: Option<Logon> /* None under virtual/--dev */, pub jobs: Mutex<HashMap<RequestId, Arc<Job>>> /* unfinished jobs */,
    pub inflight: InflightTable, pub state: watch::Sender<SessionState>, pub created_at: i64, pub transfers, pub leaf_der, … }
impl Session { pub fn principal(&self) -> Principal; pub async fn close(self: &Arc<Self>, ctx, cause: CloseCause);  // 8.6, idempotent
               pub async fn run_as_token(self: &Arc<Self>, ctx, run_as: &RunAs, elevated: bool) -> Result<RunAsToken, ErrorObject> }  // 16.3
pub struct CloseCause { pub reason: CloseReason, pub goodbye: Option<GoodbyeReason>, pub exit_reason: ExitReason, pub grace: bool }  // consts GOODBYE, REVOKED, POLICY, …
pub struct Connection { pub conn_id: String, pub peer: PeerInfo, pub cursors: Mutex<HashMap<(RequestId, Channel), u64>>, pub dead: CancellationToken, … }
impl Connection { pub async fn send(&self, env: Envelope, payload: Bytes) -> Result<(), ConnError>;   // the writer task assigns seq/ts/pay
                  pub async fn respond(&self, req: &Envelope, r: Result<Value, ErrorObject>); pub async fn send_goodbye(&self, sid, reason, grace_ms);
                  pub fn close_graceful(&self); pub fn begin_attachment(&self, job_id) -> (u64, CancellationToken); … }
pub async fn serve<IO>(ctx: Arc<AppContext>, stream: tokio_rustls::server::TlsStream<IO>, peer: PeerInfo, endpoint_principal: Option<WrapUri>);

// verbs/
pub async fn dispatch(ctx: &Arc<AppContext>, sess: &Arc<Session>, conn: &Arc<Connection>, env: Envelope, payload: Bytes);   // verbs/mod.rs
pub struct Job { pub id: RequestId, pub sid: Sid, pub pid: u32, pub job: JobObject, pub key: u64, pub output: Arc<JobOutput>, pub stdin_mode: StdinMode,
    pub exit: watch::Sender<Option<ExitInfo>> /* set after ledger + audit result (10.4 step 8) */, pub started_at: i64, pub codepage: u32, … }
    // CHANGED: stdin and the process handle are private (`take_stdin`/`close_stdin`; the process handle is closed as soon as the exit code
    // is read, 12.1); `reason_override` is `set_reason()` (first reason wins).

// transport/
pub async fn run(ctx: Arc<AppContext>, stop: CancellationToken) -> anyhow::Result<()>;   // listen, direct_dial, relay
// transport/relay_client.rs: pub async fn run(ctx, cfg: RelayCfg, stop) -> anyhow::Result<()>  (control connection, data connections, 14)

// relay_countersign.rs (14.7)
pub type SealFeed = watch::Receiver<Option<SealInfo>>;
pub fn tap(inner: Arc<dyn EventLogSink>) -> (Arc<dyn EventLogSink>, SealFeed);   // publishes every seal (Event Log 1101); AppContext.seal_feed
pub struct Countersigning;  // new(enabled, feed), changed(), on_registered(), next_request(id), is_inflight(id), on_response(audit, host_id, relay_leaf, result)
pub fn verify(relay_leaf: &[u8], host_id: &str, req: &RelaySealReq, res: &RelaySealRes) -> Result<(), String>;

// install.rs (16.13): plan (no side effects) + execute; every step idempotent
pub enum Profile { System, Virtual }
pub struct InstallOptions { profile, mode: Option<Mode>, data_dir, bin, config, policy, pki, manifest: Option<PathBuf>, firewall_remote: String, no_firewall: bool, start: bool }
pub struct UninstallOptions { data_dir, bin, manifest: Option<PathBuf>, purge: bool }
pub struct Step { pub id: &'static str /* 16.13 checklist number */, pub action: Action }
pub fn plan_install(o: &InstallOptions) -> anyhow::Result<Vec<Step>>;   pub fn plan_uninstall(o: &UninstallOptions) -> Vec<Step>;
pub fn render(steps: &[Step]) -> String;   // the --dry-run output
pub fn execute(steps: &[Step], out: &mut dyn Write) -> anyhow::Result<Report>;
pub fn install(o, dry_run, out) -> anyhow::Result<()>;   pub fn uninstall(o, dry_run, out) -> anyhow::Result<()>;
```

ADDED for the installer (integration; reported in the hand-off): `win/accounts.rs` —
`user_exists`, `create_user(name, password, comment) -> io::Result<bool>`, `set_password`,
`delete_user`, `create_local_group`, `delete_local_group`, `add_group_member(group, &Sid)`,
`remove_group_member`, `add_account_rights(&Sid, &[&str])`, `remove_account_rights`,
`remove_all_account_rights`, `account_rights(&Sid) -> io::Result<Vec<String>>` (netapi32 + LSA;
the `bool` results mean "changed") — and `win::privileges::enable_process(name)` (process-wide
enable, for the short-lived `install`/`uninstall` commands only).
