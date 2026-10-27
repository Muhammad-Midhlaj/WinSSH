//! Typed message bodies (`docs/PROTOCOL.md` section 9 for the ten verbs, 14.3 for the relay
//! plane). Field names and serde defaults follow the spec tables exactly; a field whose default
//! is a policy or host limit (`timeout_ms`, `run_as`, `max_output_bytes`) is an `Option` that
//! the host resolves, because the default is not a constant of the protocol.
//!
//! Absent optional fields take their documented default (7.5 rule 7); `null` is accepted only
//! where a field is typed `T|null`, which these structs model as `Option<T>`; unknown fields
//! are ignored everywhere (7.5 rule 6).

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::envelope::ErrorObject;
use crate::ids::{RequestId, Sid};
use crate::limits;
use crate::uri::WrapUri;

// ---------------------------------------------------------------------------------------------
// Enumerations
// ---------------------------------------------------------------------------------------------

/// `execute.stdin` (9.2): how the child's stdin is fed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StdinMode {
    /// The child's stdin pipe is closed at spawn. The default.
    #[default]
    None,
    /// This frame's payload is written to stdin, then stdin is closed.
    Inline,
    /// stdin stays open and is fed by `write_stdin` (9.4).
    Stream,
}

/// `execute.run_as` (9.2, 16.3): the identity a job runs under. Serialised as `runner`,
/// `restricted`, `service` or `user:<name>`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum RunAs {
    /// The runner account (`WrapRunner`) of the `system` profile.
    Runner,
    /// A restricted copy of the service token.
    Restricted,
    /// The service identity itself (gated by `allow_service_run_as`, 16.3).
    Service,
    /// A named user, `user:<name>`, via S4U (16.3).
    User(String),
}

/// Why a string is not a `run_as` value (9.2).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("run_as must be runner, restricted, service or user:<name>")]
pub struct RunAsError;

impl fmt::Display for RunAs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RunAs::Runner => f.write_str("runner"),
            RunAs::Restricted => f.write_str("restricted"),
            RunAs::Service => f.write_str("service"),
            RunAs::User(name) => write!(f, "user:{name}"),
        }
    }
}

impl FromStr for RunAs {
    type Err = RunAsError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "runner" => Ok(RunAs::Runner),
            "restricted" => Ok(RunAs::Restricted),
            "service" => Ok(RunAs::Service),
            _ => match s.strip_prefix("user:") {
                Some(name) if !name.is_empty() => Ok(RunAs::User(name.to_owned())),
                _ => Err(RunAsError),
            },
        }
    }
}

impl Serialize for RunAs {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for RunAs {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// `exit.reason` (9.2): why a job ended. `session_closed`, `service_stop` and `unknown` mean the
/// command ran for an indeterminate time and the caller must verify externally (10.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExitReason {
    /// The process tree exited on its own.
    Exited,
    /// `timeout_ms` elapsed; the execute job was terminated.
    TimedOut,
    /// Terminated by `kill_process` (9.8).
    Killed,
    /// A Job Object memory limit fired (12.1).
    LimitMemory,
    /// A Job Object CPU time limit fired (12.1).
    LimitCpuTime,
    /// The active process limit fired (12.1).
    LimitProcessCount,
    /// The session closed while the job ran (8.6).
    SessionClosed,
    /// The service stopped while the job ran (16.10).
    ServiceStop,
    /// Reconciled after an unclean restart (10.7).
    Unknown,
}

/// `output.channel` (9.2, 11.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Channel {
    /// The child's standard output.
    Stdout,
    /// The child's standard error.
    Stderr,
}

/// `write_file.mode` (9.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WriteMode {
    /// Fails with `exists` if the target exists at commit.
    CreateNew,
    /// Replaces the target.
    Overwrite,
    /// Adds to the end of the target.
    Append,
}

/// `list_processes.scope` (9.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    /// Only the session Job Object's members. The default.
    #[default]
    Session,
    /// Every process; requires `policy.process_scope_all`.
    All,
}

/// `goodbye` event `reason` (9.10, 14.3). `idle` and `superseded` end only the connection; the
/// relay additionally uses `shutting_down` (14.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GoodbyeReason {
    /// The host or relay is stopping (16.10).
    ServiceStop,
    /// The connection was idle for `idle_timeout_ms` (8.5).
    Idle,
    /// A newer connection of the same session, or a newer registration, replaced this one (8.3, 14.5).
    Superseded,
    /// The policy no longer admits the session (13.8).
    Policy,
    /// The certificate was revoked (5.7).
    Revoked,
    /// A session limit was reached (12.7).
    Limit,
    /// The relay is shutting down (14.3 relay `goodbye` event).
    ShuttingDown,
}

/// `relay_data.role` (14.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayRole {
    /// The registered host's data connection.
    Host,
    /// The connecting agent's data connection.
    Agent,
}

/// `hello.service_profile` (9.1, 16.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceProfile {
    /// The service runs as `LocalSystem` with a runner account.
    System,
    /// The service runs as a virtual service account.
    Virtual,
}

/// `hello.limits.scratch_quota_enforced` (9.1, 12.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaEnforcement {
    /// The quota is metered and reported but not enforced by the file system. The default.
    #[default]
    Advisory,
    /// The quota is enforced (VHDX, optional).
    Hard,
}

/// Job state as reported by `execute`, `stream_output` and `hello.jobs` (9.2, 9.3, 9.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    /// The job is alive.
    Running,
    /// An exit object exists.
    Completed,
    /// The job is not known to this session or the ledger (`stream_output`, `hello.jobs`).
    Unknown,
}

// ---------------------------------------------------------------------------------------------
// Defaults
// ---------------------------------------------------------------------------------------------

fn default_true() -> bool {
    true
}

fn default_chunk_bytes() -> u32 {
    limits::READ_FILE_CHUNK_BYTES
}

// ---------------------------------------------------------------------------------------------
// hello (9.1)
// ---------------------------------------------------------------------------------------------

/// One `hello.resume_streams` item (9.1): the last per-channel `seq` seen for a job (`0` = none).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumeStream {
    /// The job (its `execute` request id).
    pub job_id: RequestId,
    /// Last stdout `seq` the client has; `0` for none.
    #[serde(default)]
    pub stdout_seq: u64,
    /// Last stderr `seq` the client has; `0` for none.
    #[serde(default)]
    pub stderr_seq: u64,
}

/// `hello` request body (9.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloReq {
    /// Protocol version; must be `1`.
    pub version: u32,
    /// Client description, at most 128 characters; logged as untrusted.
    pub client: String,
    /// Free text identifying the orchestrator instance, at most 256 characters. Default `""`.
    #[serde(default)]
    pub label: String,
    /// Session to resume (8.3). Default `null`.
    #[serde(default)]
    pub resume_sid: Option<Sid>,
    /// At most 64 cursors; ignored unless the resume succeeds. Default `[]`.
    #[serde(default)]
    pub resume_streams: Vec<ResumeStream>,
    /// Feature names the client supports; v1 defines none. Default `[]`.
    #[serde(default)]
    pub features: Vec<String>,
}

/// `hello.host` (9.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostInfo {
    /// The host URI (5.3).
    pub uri: WrapUri,
    /// Its `<name>`.
    pub name: String,
    /// OS version `major.minor.build`.
    pub os: String,
    /// `wrapd` version string.
    pub wrapd: String,
    /// The host's `GetOEMCP()`: the code page an `execute` that declares none is given (11.5).
    pub codepage: u32,
}

/// `hello.principal` and the audit `principal` object (9.1, 15.5): as authenticated from the TLS
/// client certificate, never agent-claimed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrincipalInfo {
    /// The agent URI from the SAN (5.3).
    pub uri: WrapUri,
    /// Certificate fingerprint (5.4).
    pub fp: String,
    /// RFC 4514 subject string of the leaf.
    pub subject: String,
}

/// `hello.policy` (9.1, section 13): the effective rule, already intersected with what the
/// service profile can provide.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloPolicy {
    /// Verbs the session may use.
    pub allowed_verbs: Vec<String>,
    /// Canonical program paths that may be executed (13.5).
    pub exec_allowlist: Vec<String>,
    /// Roots under which `read_file`, `cwd` and `execute` paths must canonicalise (13.4).
    pub read_roots: Vec<String>,
    /// Roots under which `write_file` targets must canonicalise (13.4).
    pub write_roots: Vec<String>,
    /// Admissible `run_as` values (16.3).
    pub run_as_allowed: Vec<RunAs>,
    /// The `run_as` of an `execute` that names none.
    pub default_run_as: RunAs,
    /// Whether `elevated:true` is admissible.
    pub elevation_allowed: bool,
    /// Whether `list_processes` `scope:"all"` is admissible.
    pub process_scope_all: bool,
    /// Whether `kill_process` may target a pid outside the session job.
    pub kill_outside_session: bool,
    /// Whether `list_processes` `include_cmdline` is admissible.
    pub cmdline_in_list: bool,
}

/// `hello.limits` (9.1, 12.7): all 17 names are always present (schema `hello_limits`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloLimits {
    /// Requests admitted without a `res` per session (6.7).
    pub max_inflight: u32,
    /// Largest payload this host accepts (6.2).
    pub max_payload: u32,
    /// Largest envelope this host accepts (6.2).
    pub max_header: u32,
    /// Whole-system CPU hard cap (12.1).
    pub cpu_percent: u32,
    /// Per-process commit limit (12.1).
    pub process_memory_bytes: u64,
    /// Per-session-job commit limit (12.1).
    pub job_memory_bytes: u64,
    /// Active process limit (12.1).
    pub max_processes: u32,
    /// Jobs without an `exit` per session (12.7).
    pub max_running_jobs: u32,
    /// Per-process user CPU time limit (12.1).
    pub process_cpu_time_ms: u64,
    /// Per-session-job user CPU time limit (12.1).
    pub job_cpu_time_ms: u64,
    /// `timeout_ms` of an `execute` that names none (9.2).
    pub exec_timeout_default_ms: u64,
    /// Larger `timeout_ms` values are clamped to this (9.2).
    pub exec_timeout_max_ms: u64,
    /// Hard session deadline (8.1).
    pub session_max_ms: u64,
    /// Scratch directory quota (12.6).
    pub scratch_quota_bytes: u64,
    /// How the scratch quota is enforced (12.6).
    pub scratch_quota_enforced: QuotaEnforcement,
    /// Retained capture per channel (11.6).
    pub max_output_bytes: u64,
    /// Retained captures per session (11.4).
    pub retention_bytes: u64,
}

impl Default for HelloLimits {
    /// The defaults of table 18 (`crate::limits`).
    fn default() -> Self {
        HelloLimits {
            max_inflight: limits::MAX_INFLIGHT,
            max_payload: limits::MAX_PAYLOAD,
            max_header: limits::MAX_HEADER,
            cpu_percent: limits::CPU_PERCENT,
            process_memory_bytes: limits::PROCESS_MEMORY_BYTES,
            job_memory_bytes: limits::JOB_MEMORY_BYTES,
            max_processes: limits::MAX_PROCESSES,
            max_running_jobs: limits::MAX_RUNNING_JOBS,
            process_cpu_time_ms: limits::PROCESS_CPU_TIME_MS,
            job_cpu_time_ms: limits::JOB_CPU_TIME_MS,
            exec_timeout_default_ms: limits::EXEC_TIMEOUT_DEFAULT_MS,
            exec_timeout_max_ms: limits::EXEC_TIMEOUT_MAX_MS,
            session_max_ms: limits::SESSION_MAX_MS,
            scratch_quota_bytes: limits::SCRATCH_QUOTA_BYTES,
            scratch_quota_enforced: QuotaEnforcement::Advisory,
            max_output_bytes: limits::MAX_OUTPUT_BYTES,
            retention_bytes: limits::RETENTION_BYTES,
        }
    }
}

/// The retained range of one channel (9.3): `first_seq` is the lowest `seq` still replayable
/// (`0` if nothing is retained), `last_seq` the highest produced so far (`0` if none).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Available {
    /// Lowest replayable `seq`, `0` when nothing is retained.
    pub first_seq: u64,
    /// Highest `seq` produced so far, `0` when none.
    pub last_seq: u64,
}

/// One `hello.jobs` entry (9.1): the state of a job named in `resume_streams`, with the
/// semantics, including the `gap` formula, of 9.3.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloJob {
    /// The job.
    pub job_id: RequestId,
    /// `running`, `completed` or `unknown`.
    pub state: JobState,
    /// Retained stdout range.
    pub available_stdout: Available,
    /// Retained stderr range.
    pub available_stderr: Available,
    /// Whether data the client has not seen is no longer available (9.3).
    pub gap: bool,
}

/// `hello` response body (9.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloRes {
    /// Session id, new or resumed.
    pub sid: Sid,
    /// This connection's id (7.4).
    pub conn_id: String,
    /// `true` if `resume_sid` was honoured.
    pub resumed: bool,
    /// The host.
    pub host: HostInfo,
    /// The authenticated principal.
    pub principal: PrincipalInfo,
    /// The effective policy.
    pub policy: HelloPolicy,
    /// The effective limits.
    pub limits: HelloLimits,
    /// Absolute path of the session scratch directory (12.5).
    pub scratch_dir: String,
    /// Host heartbeat interval (8.4).
    pub heartbeat_ms: u64,
    /// Session grace (8.1).
    pub grace_ms: u64,
    /// Connection idle timeout (8.5).
    pub idle_timeout_ms: u64,
    /// Ledger entry lifetime (10.6).
    pub ledger_ttl_ms: u64,
    /// SHA-256 of the policy file bytes in force (13.9).
    pub policy_digest: String,
    /// Service identity profile (16.2).
    pub service_profile: ServiceProfile,
    /// Host clock at the time of the response, Unix ms.
    pub server_ts: i64,
    /// Features the host enables for this session; empty in v1.
    #[serde(default)]
    pub features: Vec<String>,
    /// Present when `resumed` is `true`: one entry per `resume_streams` item.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jobs: Option<Vec<HelloJob>>,
}

// ---------------------------------------------------------------------------------------------
// execute (9.2)
// ---------------------------------------------------------------------------------------------

/// `execute` request body (9.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecuteReq {
    /// Absolute drive-letter path or a bare file name resolved only against the allowlist (13.5).
    pub program: String,
    /// Arguments excluding the program, quoted by the host (9.2). Default `[]`.
    #[serde(default)]
    pub args: Vec<String>,
    /// Verbatim replacement for the argument part of the command line; never with non-empty `args`. Default `null`.
    #[serde(default)]
    pub raw_cmdline: Option<String>,
    /// Working directory; `null` means the scratch directory. Default `null`.
    #[serde(default)]
    pub cwd: Option<String>,
    /// Environment merged onto the base block; names must match `env_allow` (13.6). Default `{}`.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// How stdin is fed. Default `none`.
    #[serde(default)]
    pub stdin: StdinMode,
    /// Wall-clock limit from spawn to exit, at least 1; `None` means `limits.exec_timeout_default_ms`.
    /// Typed `int`, not `int|null`: omitted when `None`, never sent as `null` (7.5 rule 7).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    /// Identity to run under; `None` means `policy.default_run_as`. Omitted when `None` (7.5
    /// rule 7).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_as: Option<RunAs>,
    /// Use the user's full token; only with `user:<name>` and `policy.elevation_allowed`. Default `false`.
    #[serde(default)]
    pub elevated: bool,
    /// Code page the child will write, `1..65535`; `null` means the host's `GetOEMCP()`. Default `null`.
    #[serde(default)]
    pub codepage: Option<u32>,
    /// Cap on retained capture per channel; `None` means `limits.max_output_bytes`. Omitted when
    /// `None` (7.5 rule 7).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_bytes: Option<u64>,
    /// Audit-only label, at most 256 characters. Default `""`.
    #[serde(default)]
    pub label: String,
}

/// The `exit` event body and `execute.exit` on retry (9.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitInfo {
    /// Raw `DWORD` from `GetExitCodeProcess`; never sign-mangled.
    pub exit_code: u32,
    /// Why the job ended.
    pub reason: ExitReason,
    /// Spawn to exit.
    pub duration_ms: u64,
    /// Total stdout bytes the child wrote, including bytes beyond `max_output_bytes`.
    pub stdout_bytes: u64,
    /// Total stderr bytes the child wrote.
    pub stderr_bytes: u64,
    /// SHA-256 over the full raw stdout stream (11.6).
    pub stdout_sha256: String,
    /// SHA-256 over the full raw stderr stream (11.6).
    pub stderr_sha256: String,
    /// Capture on at least one channel exceeded `max_output_bytes`.
    pub truncated: bool,
    /// Highest stdout `seq` emitted, `0` if none.
    pub last_stdout_seq: u64,
    /// Highest stderr `seq` emitted, `0` if none.
    pub last_stderr_seq: u64,
}

/// `execute` response body (9.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecuteRes {
    /// Equals the request id.
    pub job_id: RequestId,
    /// Process id of the root process.
    pub pid: u32,
    /// `running` on first acceptance and on retry of a live job; `completed` on retry of a finished job.
    pub state: JobState,
    /// Present when `state` is `completed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit: Option<ExitInfo>,
    /// `true` when `state` is `completed` and the retained output has aged out.
    #[serde(default)]
    pub output_evicted: bool,
}

/// `output` event body (9.2, 11.2); the payload carries the bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputEvt {
    /// Which channel.
    pub channel: Channel,
    /// Per job, per channel, from 1.
    pub seq: u64,
    /// The code page declared for the job (11.5).
    pub codepage: u32,
}

// ---------------------------------------------------------------------------------------------
// stream_output (9.3)
// ---------------------------------------------------------------------------------------------

/// `stream_output` request body (9.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamOutputReq {
    /// The job.
    pub job_id: RequestId,
    /// Last stdout `seq` the client has; `0` = from the beginning. Default `0`.
    #[serde(default)]
    pub stdout_seq: u64,
    /// Last stderr `seq` the client has. Default `0`.
    #[serde(default)]
    pub stderr_seq: u64,
    /// Stop delivering this job's events on this connection. Default `false`.
    #[serde(default)]
    pub detach: bool,
}

/// `stream_output` response body (9.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamOutputRes {
    /// `running`, `completed` or `unknown` (no events follow `unknown`).
    pub state: JobState,
    /// Retained stdout range.
    pub available_stdout: Available,
    /// Retained stderr range.
    pub available_stderr: Available,
    /// `true` when, on either channel, `last_seq > cursor` and (`first_seq == 0` or `cursor + 1 < first_seq`).
    pub gap: bool,
}

// ---------------------------------------------------------------------------------------------
// write_stdin (9.4)
// ---------------------------------------------------------------------------------------------

/// `write_stdin` request body (9.4); the payload carries the bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteStdinReq {
    /// A job of this session started with `stdin:"stream"`.
    pub job_id: RequestId,
    /// After writing the payload, close the child's stdin. Default `false`.
    #[serde(default)]
    pub close: bool,
}

/// `write_stdin` response body (9.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteStdinRes {
    /// Bytes written to the pipe.
    pub bytes_written: u64,
    /// stdin is now closed.
    pub closed: bool,
}

// ---------------------------------------------------------------------------------------------
// read_file (9.5)
// ---------------------------------------------------------------------------------------------

/// `read_file` request body (9.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadFileReq {
    /// Absolute path under a read root (13.4).
    pub path: String,
    /// Byte offset. Default `0`.
    #[serde(default)]
    pub offset: u64,
    /// Bytes to deliver; `null` = to EOF. Default `null`.
    #[serde(default)]
    pub length: Option<u64>,
    /// Payload size of each `chunk` event, `1..1 048 576`. Default `262144`.
    #[serde(default = "default_chunk_bytes")]
    pub chunk_bytes: u32,
}

/// `read_file` response body (9.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadFileRes {
    /// Canonical final path.
    pub path: String,
    /// File size at open.
    pub size: u64,
    /// Last write time, Unix ms.
    pub mtime_ms: i64,
    /// Effective start offset.
    pub offset: u64,
    /// Number of bytes that will be delivered.
    pub length: u64,
}

/// `chunk` event body (9.5); the payload carries the bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkEvt {
    /// Per request, from 1.
    pub seq: u64,
    /// Offset of this chunk within the file.
    pub offset: u64,
}

/// `done` event body (9.5).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DoneEvt {
    /// Bytes delivered.
    pub bytes: u64,
    /// SHA-256 over the delivered bytes (11.6).
    pub sha256: String,
    /// Highest `chunk` `seq` emitted, `0` if none.
    pub last_seq: u64,
    /// Non-null when the read failed after the response had been sent.
    pub error: Option<ErrorObject>,
}

// ---------------------------------------------------------------------------------------------
// write_file (9.6)
// ---------------------------------------------------------------------------------------------

/// `write_file` request body (9.6); the payload carries the chunk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteFileReq {
    /// Absolute target path whose parent canonicalises under a write root (13.4).
    pub path: String,
    /// How the target is written.
    pub mode: WriteMode,
    /// Client-minted id of the whole transfer, in request-id format.
    pub write_id: RequestId,
    /// Offset of this chunk within the content being sent. Default `0`.
    #[serde(default)]
    pub offset: u64,
    /// Last chunk; triggers commit. Default `false`.
    #[serde(default)]
    pub r#final: bool,
    /// Expected total size, for quota admission. Default `null`.
    #[serde(default)]
    pub total_size: Option<u64>,
    /// SHA-256 of the complete content; required when `final` is `true`. Default `null`.
    #[serde(default)]
    pub sha256: Option<String>,
}

/// `write_file` response body (9.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteFileRes {
    /// Bytes accepted from this chunk (0 for a duplicate).
    pub bytes_written: u64,
    /// High-water mark after this chunk.
    pub committed_offset: u64,
    /// The transfer is complete and the target is in place.
    pub committed: bool,
    /// Hash of the committed content; non-null only when `committed`.
    pub sha256: Option<String>,
    /// Canonical final path of the target.
    pub path: String,
}

// ---------------------------------------------------------------------------------------------
// list_processes (9.7)
// ---------------------------------------------------------------------------------------------

/// `list_processes` request body (9.7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListProcessesReq {
    /// `session` or `all`. Default `session`.
    #[serde(default)]
    pub scope: Scope,
    /// Case-insensitive glob on the image name. Default `null`.
    #[serde(default)]
    pub name: Option<String>,
    /// Restrict to one pid. Default `null`.
    #[serde(default)]
    pub pid: Option<u32>,
    /// Include command lines; requires `policy.cmdline_in_list`. Default `false`.
    #[serde(default)]
    pub include_cmdline: bool,
    /// Paging cursor: only entries with a greater `pid`. Default `null`.
    #[serde(default)]
    pub after_pid: Option<u32>,
}

/// One `list_processes` entry (9.7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessEntry {
    /// Process id.
    pub pid: u32,
    /// Parent process id.
    pub ppid: u32,
    /// Image file name.
    pub name: String,
    /// Full image path, `null` if inaccessible.
    pub exe: Option<String>,
    /// `DOMAIN\name` of the token owner, `null` if inaccessible.
    pub user: Option<String>,
    /// Creation time as a Windows `FILETIME`; exceeds 2^53 and is the kill guard (9.8).
    pub start_ft: u64,
    /// User + kernel time in ms.
    pub cpu_ms: u64,
    /// Current working set.
    pub working_set_bytes: u64,
    /// Member of this session's Job Object.
    pub in_session: bool,
    /// The execute job it belongs to, if any.
    pub job_id: Option<RequestId>,
    /// Only with `include_cmdline`; otherwise `null`.
    pub cmdline: Option<String>,
}

/// `list_processes` response body (9.7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListProcessesRes {
    /// At most as many entries as fit in 49 152 bytes of envelope, ordered by `pid`.
    pub processes: Vec<ProcessEntry>,
    /// The last `pid` included when more remain; `null` on the last page.
    pub next_pid: Option<u32>,
}

// ---------------------------------------------------------------------------------------------
// kill_process (9.8)
// ---------------------------------------------------------------------------------------------

/// `kill_process` request body (9.8): exactly one of `pid`/`job_id` must be non-null.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillProcessReq {
    /// Target pid. Default `null`.
    #[serde(default)]
    pub pid: Option<u32>,
    /// Target execute job of this session. Default `null`.
    #[serde(default)]
    pub job_id: Option<RequestId>,
    /// Creation-time guard from `list_processes`; required for a pid outside the session job. Default `null`.
    #[serde(default)]
    pub start_ft: Option<u64>,
    /// Terminate descendants too; ignored for `job_id` and for pids outside the session. Default `true`.
    #[serde(default = "default_true")]
    pub tree: bool,
}

/// `kill_process` response body (9.8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillProcessRes {
    /// Pids terminated by this request.
    pub killed: Vec<u32>,
    /// The target had already exited.
    pub already_exited: bool,
    /// No such pid or job.
    pub not_found: bool,
}

// ---------------------------------------------------------------------------------------------
// heartbeat (9.9) and goodbye (9.10)
// ---------------------------------------------------------------------------------------------

/// `heartbeat` request body (9.9): `{}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HeartbeatReq {}

/// `heartbeat` response body (9.9, 14.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatRes {
    /// Responder's clock, Unix ms.
    pub ts: i64,
    /// Responder process uptime.
    pub uptime_ms: u64,
    /// Request ids the responder considers in flight.
    pub inflight: Vec<RequestId>,
    /// Host: ms until the session's hard deadline; client: `null`; relay: ms until the registration expires.
    pub session_deadline_ms: Option<i64>,
}

/// `goodbye` request body (9.10, 14.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoodbyeReq {
    /// Free text, at most 64 characters, e.g. `"done"`.
    pub reason: String,
}

/// `goodbye` response body (9.10, 14.3): `{}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct GoodbyeRes {}

/// `goodbye` event body (9.10, 14.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoodbyeEvt {
    /// Why the connection or session ends.
    pub reason: GoodbyeReason,
    /// For `idle`/`superseded` the session grace; otherwise how long running jobs have (9.10); `0` from the relay.
    pub grace_ms: u64,
}

// ---------------------------------------------------------------------------------------------
// Relay message set (14.3)
// ---------------------------------------------------------------------------------------------

/// `relay_register` request body (14.3), host → relay on the control connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayRegisterReq {
    /// The host URI; must equal the certificate's SAN URI (class binding, 14.3).
    pub host_id: WrapUri,
    /// Requested registration lifetime, clamped to `[10000, 120000]`.
    pub ttl_ms: u64,
}

/// `relay_register` response body (14.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayRegisterRes {
    /// Relay-assigned registration id.
    pub relay_id: String,
    /// When the registration expires, Unix ms.
    pub expires_ms: i64,
}

/// `relay_open` request body (14.3), relay → host on the control connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayOpenReq {
    /// Relay-minted pairing id, 32 hex.
    pub pairing_id: String,
    /// The agent that asked to connect.
    pub agent_uri: WrapUri,
    /// When the pending pairing expires, Unix ms.
    pub expires_ms: i64,
}

/// `relay_open` response body (14.3): `{}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RelayOpenRes {}

/// `relay_connect` request body (14.3), agent → relay on the control connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayConnectReq {
    /// The host to reach; must match `^wrap://host/`.
    pub host_id: WrapUri,
}

/// `relay_connect` response body (14.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayConnectRes {
    /// Relay-minted pairing id, 32 hex.
    pub pairing_id: String,
    /// When the pending pairing expires, Unix ms.
    pub expires_ms: i64,
}

/// `relay_data` request body (14.3), the single handshake on a data connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayDataReq {
    /// The pairing this connection joins.
    pub pairing_id: String,
    /// Which side this connection is; bound to the recorded principal (14.3).
    pub role: RelayRole,
}

/// `relay_data` response body (14.3): sent once both data connections have arrived.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayDataRes {
    /// `true` once both sides are present and the splice begins.
    pub paired: bool,
}

/// `relay_seal` request body (14.3, 14.7), host → relay every `seal_interval_ms`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelaySealReq {
    /// The host's seal `seq`.
    pub seq: u64,
    /// The seal's `cumulative_hash` (15.7).
    pub cumulative_hash: String,
}

/// `relay_seal` response body (14.3, 14.7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelaySealRes {
    /// Base64 of the DER ECDSA P-256 signature over the 14.7 message.
    pub signature: String,
    /// The relay certificate fingerprint (5.4).
    pub relay_fp: String,
    /// The relay clock, Unix ms, as signed.
    pub relay_ts: i64,
    /// The `seq` of the relay's own `countersign` audit record.
    pub relay_audit_seq: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn run_as_wire_forms() {
        for (v, s) in [
            (RunAs::Runner, "runner"),
            (RunAs::Restricted, "restricted"),
            (RunAs::Service, "service"),
            (RunAs::User("builder".to_owned()), "user:builder"),
            (RunAs::User("CORP\\svc".to_owned()), "user:CORP\\svc"),
        ] {
            assert_eq!(v.to_string(), s);
            assert_eq!(s.parse::<RunAs>().unwrap(), v);
            assert_eq!(serde_json::to_value(&v).unwrap(), json!(s));
            assert_eq!(serde_json::from_value::<RunAs>(json!(s)).unwrap(), v);
        }
        assert_eq!("user:".parse::<RunAs>(), Err(RunAsError));
        assert_eq!("Runner".parse::<RunAs>(), Err(RunAsError));
        assert_eq!("admin".parse::<RunAs>(), Err(RunAsError));
        assert!(serde_json::from_value::<RunAs>(json!(1)).is_err());
    }

    #[test]
    fn enum_wire_names_are_snake_case() {
        assert_eq!(
            serde_json::to_value(StdinMode::None).unwrap(),
            json!("none")
        );
        assert_eq!(
            serde_json::to_value(ExitReason::LimitCpuTime).unwrap(),
            json!("limit_cpu_time")
        );
        assert_eq!(
            serde_json::to_value(ExitReason::TimedOut).unwrap(),
            json!("timed_out")
        );
        assert_eq!(
            serde_json::to_value(WriteMode::CreateNew).unwrap(),
            json!("create_new")
        );
        assert_eq!(
            serde_json::to_value(GoodbyeReason::ServiceStop).unwrap(),
            json!("service_stop")
        );
        assert_eq!(
            serde_json::to_value(GoodbyeReason::ShuttingDown).unwrap(),
            json!("shutting_down")
        );
        assert_eq!(
            serde_json::to_value(QuotaEnforcement::Advisory).unwrap(),
            json!("advisory")
        );
        assert_eq!(
            serde_json::to_value(ServiceProfile::Virtual).unwrap(),
            json!("virtual")
        );
        assert_eq!(
            serde_json::to_value(JobState::Completed).unwrap(),
            json!("completed")
        );
        assert_eq!(
            serde_json::to_value(RelayRole::Agent).unwrap(),
            json!("agent")
        );
        assert_eq!(
            serde_json::to_value(Channel::Stderr).unwrap(),
            json!("stderr")
        );
        assert_eq!(serde_json::to_value(Scope::All).unwrap(), json!("all"));
        assert!(serde_json::from_value::<ExitReason>(json!("TimedOut")).is_err());
    }

    #[test]
    fn execute_req_never_emits_null_for_fields_not_typed_t_or_null() {
        let e: ExecuteReq = serde_json::from_value(json!({"program": "cmd.exe"})).unwrap();
        let v = serde_json::to_value(&e).unwrap();
        for f in ["timeout_ms", "run_as", "max_output_bytes"] {
            assert!(
                v.get(f).is_none(),
                "7.5 rule 7: {f} is typed int/string, so it is absent, never null"
            );
        }
        // `T|null` fields are required on the wire (present, possibly null; appendix A).
        for f in ["raw_cmdline", "cwd", "codepage"] {
            assert_eq!(v.get(f), Some(&serde_json::Value::Null), "{f}");
        }
        assert_eq!(v["args"], json!([]));
        assert_eq!(v["stdin"], json!("none"));
        assert_eq!(v["elevated"], json!(false));
        let back: ExecuteReq = serde_json::from_value(v).unwrap();
        assert_eq!(back, e);
        // Set values are still sent.
        let e: ExecuteReq = serde_json::from_value(
            json!({"program": "cmd.exe", "timeout_ms": 5, "max_output_bytes": 0}),
        )
        .unwrap();
        let v = serde_json::to_value(&e).unwrap();
        assert_eq!(v["timeout_ms"], json!(5));
        assert_eq!(v["max_output_bytes"], json!(0));
    }

    #[test]
    fn exit_code_is_an_unsigned_dword_never_sign_mangled() {
        let base = json!({"exit_code": 3_221_225_477u32, "reason": "exited", "duration_ms": 1,
            "stdout_bytes": 0, "stderr_bytes": 0, "stdout_sha256": "", "stderr_sha256": "",
            "truncated": false, "last_stdout_seq": 0, "last_stderr_seq": 0});
        let e: ExitInfo = serde_json::from_value(base.clone()).unwrap();
        assert_eq!(e.exit_code, 0xC000_0005);
        assert_eq!(
            serde_json::to_value(&e).unwrap()["exit_code"],
            json!(3_221_225_477u32)
        );
        let mut neg = base;
        neg["exit_code"] = json!(-1_073_741_819);
        assert!(
            serde_json::from_value::<ExitInfo>(neg).is_err(),
            "9.2: a sign-mangled exit code is rejected"
        );
    }

    #[test]
    fn request_defaults_match_the_tables() {
        let e: ExecuteReq = serde_json::from_value(json!({"program": "cmd.exe"})).unwrap();
        assert!(e.args.is_empty());
        assert!(e.raw_cmdline.is_none() && e.cwd.is_none() && e.codepage.is_none());
        assert!(e.env.is_empty());
        assert_eq!(e.stdin, StdinMode::None);
        assert!(e.timeout_ms.is_none() && e.run_as.is_none() && e.max_output_bytes.is_none());
        assert!(!e.elevated);
        assert_eq!(e.label, "");
        assert!(
            serde_json::from_value::<ExecuteReq>(json!({})).is_err(),
            "program is required"
        );

        let h: HelloReq = serde_json::from_value(json!({"version": 1, "client": "c"})).unwrap();
        assert_eq!(h.label, "");
        assert!(h.resume_sid.is_none() && h.resume_streams.is_empty() && h.features.is_empty());

        let s: StreamOutputReq =
            serde_json::from_value(json!({"job_id": "01a173ca51dc7c1d9e2f3a4b5c6d7e8f"})).unwrap();
        assert_eq!((s.stdout_seq, s.stderr_seq, s.detach), (0, 0, false));

        let w: WriteStdinReq =
            serde_json::from_value(json!({"job_id": "01a173ca51dc7c1d9e2f3a4b5c6d7e8f"})).unwrap();
        assert!(!w.close);

        let r: ReadFileReq = serde_json::from_value(json!({"path": "C:\\x"})).unwrap();
        assert_eq!((r.offset, r.length, r.chunk_bytes), (0, None, 262_144));

        let f: WriteFileReq = serde_json::from_value(json!({"path": "C:\\x", "mode": "append", "write_id": "01a173cb59881212343456567878abab"})).unwrap();
        assert_eq!(
            (f.offset, f.r#final, f.total_size, f.sha256.clone()),
            (0, false, None, None)
        );
        assert_eq!(serde_json::to_value(&f).unwrap()["final"], json!(false));

        let l: ListProcessesReq = serde_json::from_value(json!({})).unwrap();
        assert_eq!(l.scope, Scope::Session);
        assert!(l.name.is_none() && l.pid.is_none() && l.after_pid.is_none() && !l.include_cmdline);

        let k: KillProcessReq = serde_json::from_value(json!({"pid": 5})).unwrap();
        assert!(k.tree, "tree defaults to true");
        assert!(k.job_id.is_none() && k.start_ft.is_none());
        let k: KillProcessReq = serde_json::from_value(json!({"pid": 5, "tree": false})).unwrap();
        assert!(!k.tree);

        let hb: HeartbeatReq = serde_json::from_value(json!({})).unwrap();
        assert_eq!(serde_json::to_value(hb).unwrap(), json!({}));
        let gr: GoodbyeRes = serde_json::from_value(json!({"ignored": 1})).unwrap();
        assert_eq!(serde_json::to_value(gr).unwrap(), json!({}));
    }

    #[test]
    fn hello_limits_default_is_table_18() {
        let d = HelloLimits::default();
        assert_eq!(d.max_inflight, 8);
        assert_eq!(d.max_payload, 1_048_576);
        assert_eq!(d.max_header, 65_536);
        assert_eq!(d.cpu_percent, 50);
        assert_eq!(d.process_memory_bytes, 536_870_912);
        assert_eq!(d.job_memory_bytes, 2_147_483_648);
        assert_eq!(d.max_processes, 64);
        assert_eq!(d.max_running_jobs, 16);
        assert_eq!(d.process_cpu_time_ms, 3_600_000);
        assert_eq!(d.job_cpu_time_ms, 28_800_000);
        assert_eq!(d.exec_timeout_default_ms, 600_000);
        assert_eq!(d.exec_timeout_max_ms, 14_400_000);
        assert_eq!(d.session_max_ms, 86_400_000);
        assert_eq!(d.scratch_quota_bytes, 1_073_741_824);
        assert_eq!(d.scratch_quota_enforced, QuotaEnforcement::Advisory);
        assert_eq!(d.max_output_bytes, 10_485_760);
        assert_eq!(d.retention_bytes, 268_435_456);
        let v = serde_json::to_value(&d).unwrap();
        assert_eq!(
            v.as_object().unwrap().len(),
            17,
            "all 17 names are always present"
        );
    }

    #[test]
    fn nullable_response_fields_serialise_as_null_and_optional_presence_fields_are_omitted() {
        let r = ExecuteRes {
            job_id: RequestId::ZERO,
            pid: 1,
            state: JobState::Running,
            exit: None,
            output_evicted: false,
        };
        let v = serde_json::to_value(&r).unwrap();
        assert!(
            v.get("exit").is_none(),
            "exit is present only when completed"
        );
        let d = DoneEvt {
            bytes: 0,
            sha256: String::new(),
            last_seq: 0,
            error: None,
        };
        assert_eq!(serde_json::to_value(&d).unwrap()["error"], json!(null));
        let p = ListProcessesRes {
            processes: vec![],
            next_pid: None,
        };
        assert_eq!(serde_json::to_value(&p).unwrap()["next_pid"], json!(null));
    }

    #[test]
    fn start_ft_beyond_2_53_survives() {
        let e: ProcessEntry = serde_json::from_value(json!({
            "pid": 1, "ppid": 0, "name": "x", "exe": null, "user": null,
            "start_ft": 134_028_288_015_000_000_u64, "cpu_ms": 0, "working_set_bytes": 0,
            "in_session": false, "job_id": null, "cmdline": null
        }))
        .unwrap();
        assert_eq!(e.start_ft, 134_028_288_015_000_000);
        assert!(e.start_ft > (1u64 << 53));
        assert_eq!(
            serde_json::to_value(&e).unwrap()["start_ft"],
            json!(134_028_288_015_000_000_u64)
        );
    }
}
