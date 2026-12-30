//! The host audit record types (`docs/PROTOCOL.md` 15.2) and their fields (15.3, 15.5).
//!
//! Each record type is a struct whose serde form is exactly the field table of 15.5 (names,
//! types, `null` for absent optional values). [`Record::to_map`] produces the type-specific
//! members plus `type`; [`super::AuditLog`] adds the common fields `ts` and `host_uri` (15.3) and
//! `wrap_proto::audit::Chain::append` adds `seq`, `prev` and `hash` (15.4).
//!
//! Field types that have a closed set of values in 15.5 are enums serialised in snake_case.
//! Members that 15.5 lists for only some verbs (`exit`, `output`, `pid`, `job_id`, `run_as_sid`
//! on an `execute` result; `peer` on a result) are omitted, not `null`, when absent: the hash of
//! the 15.6 `result` example covers no `peer` member.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use wrap_proto::envelope::ErrorCode;
use wrap_proto::ids::{RequestId, Sid};
use wrap_proto::messages::{ExitReason, RunAs, ServiceProfile, StdinMode, WriteMode};

use crate::identity::{PeerInfo, Principal};

/// `service_start.prev_shutdown` (15.5): how the previous run ended, from the final seal (15.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrevShutdown {
    /// First start of the host's life (genesis).
    None,
    /// The previous run ended with `service_stop` and a final seal.
    Clean,
    /// The previous run left no final seal (a crash, power loss or kill).
    Unclean,
}

/// `service_start.mode` (15.5, 16.14 `host.mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostMode {
    /// Listen mode (4.1).
    Listen,
    /// Direct-dial mode (4.2).
    DirectDial,
    /// Relay mode (4.3).
    Relay,
}

/// `service_stop.reason` (15.5, 16.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    /// SCM STOP or Ctrl-C.
    Stop,
    /// SCM PRESHUTDOWN.
    Preshutdown,
    /// SCM SHUTDOWN.
    Shutdown,
}

/// `policy_load.trigger` and `crl_load.trigger` (15.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoadTrigger {
    /// Loaded at service start.
    Start,
    /// The file changed.
    Change,
    /// Periodic reload.
    Periodic,
}

/// `crl_load.class` (15.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrlClass {
    /// The Agents-CA CRL.
    Agents,
    /// The Hosts-CA CRL.
    Hosts,
}

/// `auth_fail.reason` (15.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthFailReason {
    /// Chain validation failed.
    Chain,
    /// No (or more than one) `wrap://agent/` SAN URI.
    NoSan,
    /// The leaf fingerprint is not in the rule's pin set.
    PinMismatch,
    /// Certificate validity window (5.5, 5.8).
    CertTime,
    /// Agent certificate lifetime above the cap.
    Lifetime,
    /// The CRL is stale (5.7).
    CrlStale,
    /// The certificate is revoked.
    Revoked,
    /// `hello` clock skew (5.5 step 10).
    Skew,
    /// No policy rule matches the principal.
    NoRule,
    /// `hello` with an unsupported protocol version.
    UnsupportedVersion,
    /// No `hello` within the deadline.
    HelloTimeout,
    /// TLS handshake timeout.
    HandshakeTimeout,
    /// Pre-authentication limit breached (12.8).
    PreauthLimit,
    /// The peer address is not admitted by `access.toml` (4.5).
    Network,
    /// Direct-dial endpoint principal mismatch (4.2).
    EndpointPrincipal,
    /// A connection without a client certificate sent something other than one `enroll` /
    /// `enroll_poll` request (5.10).
    EnrollOnly,
}

/// `enroll.phase` (15.5, 5.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnrollPhase {
    /// A new pending request was stored (written by the service).
    Requested,
    /// `wrapd pair approve` signed the request (written by the service when it next observes
    /// the issued record: at pickup or when the pickup window lapsed).
    Issued,
    /// `wrapd pair deny` refused the request (written by the service when it next observes the
    /// marker: at the poll that reports it or when it lapsed).
    Denied,
    /// A pending request, an issued certificate or a denial lapsed unobserved.
    Expired,
    /// The agent picked the issued certificate up (one time, 5.10).
    PickedUp,
}

/// `session_close.reason` (15.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloseReason {
    /// The agent said goodbye.
    Goodbye,
    /// The resume grace period expired.
    GraceExpired,
    /// `session_max_ms` reached.
    SessionMax,
    /// The principal's certificate was revoked.
    Revoked,
    /// A policy reload removed the session's access.
    Policy,
    /// A limit closed the session.
    Limit,
    /// The session Job Object's time limit fired.
    JobTime,
    /// The service stopped.
    ServiceStop,
    /// The takeover cap was reached (8.3).
    TakeoverLimit,
    /// A scratch traversal found an escaping entry (12.5).
    ScratchTamper,
}

/// `rotate.reason` (15.5, 15.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RotateReason {
    /// The day changed.
    Daily,
    /// The file reached `rotate_bytes`.
    Size,
    /// The retention task deleted a file (`wrapd audit-note retention`).
    Retention,
    /// The service stopped.
    Stop,
}

/// `scratch_tamper.action` (15.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TamperAction {
    /// The traversal was aborted.
    Aborted,
}

/// `auth_ok.tls` (15.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsInfo {
    /// Negotiated TLS version, e.g. `1.3`.
    pub version: String,
    /// Negotiated cipher suite name.
    pub cipher: String,
}

/// `unclean_shutdown.reconciled` (15.5, 10.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Reconciled {
    /// `running` ledger entries reconciled.
    pub running: u32,
    /// `received` ledger entries left for `unknown_outcome`.
    pub received: u32,
    /// In-flight `write_id` transfers discarded.
    pub write_ids: u32,
}

/// A payload summary (15.5 `args.payload`): never the bytes, only their hash and length.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayloadSummary {
    /// Lowercase hex SHA-256 of the payload.
    pub sha256: String,
    /// Payload length in bytes.
    pub length: u64,
}

impl PayloadSummary {
    /// The summary of `payload`.
    pub fn of(payload: &[u8]) -> Self {
        PayloadSummary {
            sha256: wrap_proto::canonical::sha256_hex(payload),
            length: payload.len() as u64,
        }
    }
}

/// `request.args` (15.5): the redacted summary, keyed by verb.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RequestArgs {
    /// `execute`: argv already passed through [`super::redact_args`]; environment names only.
    Execute {
        /// The resolved program (canonical display form).
        program: String,
        /// Redacted argv tokens.
        args: Vec<String>,
        /// The canonical working directory.
        cwd: String,
        /// The requested identity.
        run_as: RunAs,
        /// Elevation requested.
        elevated: bool,
        /// stdin mode.
        stdin: StdinMode,
        /// Effective timeout.
        timeout_ms: u64,
        /// Environment variable **names** (never values).
        env_names: Vec<String>,
    },
    /// `write_file`.
    WriteFile {
        /// Canonical target path.
        path: String,
        /// Write mode.
        mode: WriteMode,
        /// Transfer id.
        write_id: RequestId,
        /// Chunk offset.
        offset: u64,
        /// Last chunk.
        #[serde(rename = "final")]
        is_final: bool,
        /// Chunk payload summary.
        payload: PayloadSummary,
    },
    /// `write_stdin`.
    WriteStdin {
        /// The job.
        job_id: RequestId,
        /// Close stdin after the payload.
        close: bool,
        /// Payload summary.
        payload: PayloadSummary,
    },
    /// `kill_process`.
    KillProcess {
        /// Target pid.
        pid: Option<u32>,
        /// Target job.
        job_id: Option<RequestId>,
        /// Creation-time guard.
        start_ft: Option<u64>,
        /// Terminate descendants.
        tree: bool,
    },
}

/// `result.result` (15.5): `{ok, code}`, `code` `null` when `ok`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultStatus {
    /// Success.
    pub ok: bool,
    /// The error code, `null` on success.
    pub code: Option<ErrorCode>,
}

/// `result.exit` (15.5): execute only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitSummary {
    /// Raw exit code.
    pub exit_code: u32,
    /// Exit reason.
    pub reason: ExitReason,
}

/// `result.output` (15.5, 11.6): execute only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputDigest {
    /// SHA-256 of the full stdout stream.
    pub stdout_sha256: String,
    /// SHA-256 of the full stderr stream.
    pub stderr_sha256: String,
    /// Total stdout bytes.
    pub stdout_bytes: u64,
    /// Total stderr bytes.
    pub stderr_bytes: u64,
    /// Either channel exceeded `max_output_bytes`.
    pub truncated: bool,
    /// `[stdout, stderr]` capture file paths, only when the rule captures output (15.9).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub capture_paths: Option<[String; 2]>,
}

/// `service_start` (15.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceStart {
    /// `wrapd` version string.
    pub wrapd: String,
    /// OS version.
    pub os: String,
    /// Service identity profile.
    pub service_profile: ServiceProfile,
    /// Topology.
    pub mode: HostMode,
    /// First record of the host's life.
    pub genesis: bool,
    /// How the previous run ended.
    pub prev_shutdown: PrevShutdown,
    /// Host certificate fingerprint.
    pub host_fp: String,
    /// Policy digest, `null` when no valid policy has loaded.
    pub policy_digest: Option<String>,
    /// Privileges retained after trimming (16.2.1).
    pub privileges: Vec<String>,
}

/// `service_stop` (15.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceStop {
    /// Why the service stopped.
    pub reason: StopReason,
    /// Sessions closed by the stop sequence.
    pub sessions_closed: u64,
    /// Jobs terminated by the stop sequence.
    pub jobs_terminated: u64,
    /// Duration of the stop sequence.
    pub duration_ms: u64,
}

/// `unclean_shutdown` (15.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UncleanShutdown {
    /// The last seal found, `null` if none.
    pub last_seal_seq: Option<u64>,
    /// The last record found in the previous run.
    pub last_record_seq: Option<u64>,
    /// Ledger reconciliation counts (10.7).
    pub reconciled: Reconciled,
}

/// `policy_load` (15.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyLoad {
    /// The load succeeded.
    pub ok: bool,
    /// What triggered the load.
    pub trigger: LoadTrigger,
    /// Digest of the loaded policy, `null` on failure.
    pub policy_digest: Option<String>,
    /// Number of rules, `null` on failure.
    pub rules: Option<u64>,
    /// The error, `null` on success.
    pub error: Option<String>,
    /// Load-time warnings.
    pub warnings: Vec<String>,
}

/// `access_load` (15.5, 5.12).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessLoad {
    /// The load succeeded.
    pub ok: bool,
    /// What triggered the load.
    pub trigger: LoadTrigger,
    /// SHA-256 of `access.toml`, `null` on failure.
    pub access_digest: Option<String>,
    /// Number of access keys, `null` on failure.
    pub keys: Option<u64>,
    /// `network.tailscale`, `null` on failure.
    pub tailscale: Option<bool>,
    /// `network.allow`.
    pub allow: Vec<String>,
    /// The error, `null` on success.
    pub error: Option<String>,
}

/// `crl_load` (15.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrlLoad {
    /// The load succeeded.
    pub ok: bool,
    /// What triggered the load.
    pub trigger: LoadTrigger,
    /// Which CRL.
    pub class: CrlClass,
    /// The CRL file.
    pub path: String,
    /// `thisUpdate`, Unix ms.
    pub this_update: Option<i64>,
    /// `nextUpdate`, Unix ms.
    pub next_update: Option<i64>,
    /// Revoked serials.
    pub revoked_count: Option<u64>,
    /// The error, `null` on success.
    pub error: Option<String>,
}

/// `auth_ok` (15.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthOk {
    /// Connection id.
    pub conn_id: String,
    /// Authenticated principal.
    pub principal: Principal,
    /// Peer address.
    pub peer: PeerInfo,
    /// The untrusted `hello.client`.
    pub client: String,
    /// TLS parameters.
    pub tls: TlsInfo,
}

/// `auth_fail` (15.5). Appended through [`super::AuditLog::append`] with `count` 1 (or more) per
/// failure; the log coalesces failures of one source address per window (15.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthFail {
    /// Connection id, `null` before one is assigned.
    pub conn_id: Option<String>,
    /// Peer address (the coalescing key is `peer.ip`).
    pub peer: PeerInfo,
    /// First reason in the window.
    pub reason: AuthFailReason,
    /// Failures in the window.
    pub count: u64,
    /// Distinct reasons in the window.
    pub reasons: Vec<AuthFailReason>,
    /// The coalescing window.
    pub window_ms: u64,
    /// The presented certificate's identity, `null` when none.
    pub principal: Option<Principal>,
}

impl AuthFail {
    /// One failure from `peer` (count 1, the configured window).
    pub fn single(
        conn_id: Option<String>,
        peer: PeerInfo,
        reason: AuthFailReason,
        principal: Option<Principal>,
    ) -> Self {
        AuthFail {
            conn_id,
            peer,
            reason,
            count: 1,
            reasons: vec![reason],
            window_ms: wrap_proto::limits::AUTH_FAIL_COALESCE_WINDOW_MS,
            principal,
        }
    }
}

/// `session_open` (15.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionOpen {
    /// Session id.
    pub sid: Sid,
    /// Connection id.
    pub conn_id: String,
    /// Principal.
    pub principal: Principal,
    /// Peer.
    pub peer: PeerInfo,
    /// The untrusted `hello.label`.
    pub label: Option<String>,
    /// The matched principal glob.
    pub rule: String,
    /// Policy digest of the rule.
    pub policy_digest: String,
    /// Session scratch directory.
    pub scratch_dir: String,
    /// Logon SID of the session file identity (13.4).
    pub file_identity_sid: String,
}

/// `session_resume` (15.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionResume {
    /// Session id.
    pub sid: Sid,
    /// New connection id.
    pub conn_id: String,
    /// Previous connection id.
    pub prev_conn_id: Option<String>,
    /// Principal.
    pub principal: Principal,
    /// Peer.
    pub peer: PeerInfo,
    /// Number of `resume_streams` entries.
    pub jobs: u64,
}

/// `session_takeover` (15.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionTakeover {
    /// Session id.
    pub sid: Sid,
    /// Principal.
    pub principal: Principal,
    /// Connection taken over.
    pub old_conn_id: String,
    /// New connection.
    pub new_conn_id: String,
    /// Old peer.
    pub old_peer: PeerInfo,
    /// New peer.
    pub new_peer: PeerInfo,
    /// Takeovers of this `sid` in the current window (8.3).
    pub count: u64,
}

/// `session_close` (15.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionClose {
    /// Session id.
    pub sid: Sid,
    /// Principal.
    pub principal: Principal,
    /// Why the session closed.
    pub reason: CloseReason,
    /// Jobs terminated.
    pub jobs_terminated: u64,
    /// Session lifetime.
    pub duration_ms: u64,
    /// Payload bytes received.
    pub bytes_in: u64,
    /// Payload bytes sent.
    pub bytes_out: u64,
}

/// `request` (15.5): written before the side effect (10.4 step 3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    /// Session id.
    pub sid: Sid,
    /// Connection id.
    pub conn_id: String,
    /// Request id.
    pub req_id: RequestId,
    /// The verb.
    pub op: String,
    /// Principal.
    pub principal: Principal,
    /// Peer.
    pub peer: PeerInfo,
    /// The untrusted `hello.label`.
    pub label: Option<String>,
    /// Redacted argument summary.
    pub args: RequestArgs,
    /// Digest of the policy the session's rule came from (13.8).
    pub policy_digest: String,
}

/// `result` (15.5): written before the terminal frame (10.4 step 7). The record type is
/// `result`; the struct is named `ResultRec` to avoid shadowing `Result`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultRec {
    /// Session id.
    pub sid: Sid,
    /// Connection id.
    pub conn_id: String,
    /// Request id.
    pub req_id: RequestId,
    /// The verb.
    pub op: String,
    /// Principal.
    pub principal: Principal,
    /// Peer; omitted when `None` (the 15.6 example carries none).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub peer: Option<PeerInfo>,
    /// `{ok, code}`.
    pub result: ResultStatus,
    /// Execute: `{exit_code, reason}`.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub exit: Option<ExitSummary>,
    /// Execute: output hashes and counts.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub output: Option<OutputDigest>,
    /// Execute: the started process.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub pid: Option<u32>,
    /// Execute: the job id.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub job_id: Option<RequestId>,
    /// Payload bytes received for the request.
    pub bytes_in: u64,
    /// Payload bytes sent for the request.
    pub bytes_out: u64,
    /// Processing time.
    pub duration_ms: u64,
    /// Execute: the SID the child ran under.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub run_as_sid: Option<String>,
}

/// `seal` (15.7): built by [`super::AuditLog::seal`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Seal {
    /// `hash` of the last record covered.
    pub cumulative_hash: String,
    /// Records covered.
    pub count: u64,
    /// First `seq` covered.
    pub first_seq: u64,
    /// Last `seq` covered.
    pub last_seq: u64,
}

/// `countersign` (15.5, 14.7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Countersign {
    /// The countersigned seal.
    pub seal_seq: u64,
    /// The seal's `cumulative_hash`.
    pub cumulative_hash: String,
    /// The relay's certificate fingerprint.
    pub relay_fp: String,
    /// Base64 ECDSA signature.
    pub signature: String,
    /// Relay clock at signing.
    pub relay_ts: i64,
    /// The relay's audit `seq` of its countersign record.
    pub relay_audit_seq: u64,
}

/// `rotate` (15.5, 15.9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rotate {
    /// Why.
    pub reason: RotateReason,
    /// The file closed (or deleted, for `retention`).
    pub file: String,
    /// The next file, `null` when none.
    pub next_file: Option<String>,
}

/// `enroll` (15.5, 5.10): one record per phase of a pairing request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Enroll {
    /// Which step this record marks.
    pub phase: EnrollPhase,
    /// The pending request id (32 hex).
    pub request_id: String,
    /// The requested agent name (5.3).
    pub name: String,
    /// SHA-256 of the CSR SubjectPublicKeyInfo DER, lowercase hex.
    pub key_fp: String,
    /// Where the request came from.
    pub peer: PeerInfo,
    /// `wrap://agent/<name>`, once a certificate carries it (`issued`, `picked_up`); `null`
    /// before.
    pub principal: Option<wrap_proto::uri::WrapUri>,
}

/// `scratch_tamper` (15.5, 12.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScratchTamper {
    /// Session id.
    pub sid: Sid,
    /// Principal.
    pub principal: Principal,
    /// The offending entry inside scratch.
    pub entry: String,
    /// Where it resolved.
    pub final_path: String,
    /// What the host did.
    pub action: TamperAction,
}

/// Every host record type of 15.2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Record {
    /// `service_start`.
    ServiceStart(ServiceStart),
    /// `service_stop`.
    ServiceStop(ServiceStop),
    /// `unclean_shutdown`.
    UncleanShutdown(UncleanShutdown),
    /// `policy_load`.
    PolicyLoad(PolicyLoad),
    /// `crl_load`.
    CrlLoad(CrlLoad),
    /// `access_load`.
    AccessLoad(AccessLoad),
    /// `auth_ok`.
    AuthOk(AuthOk),
    /// `auth_fail` (batched and coalesced by the log).
    AuthFail(AuthFail),
    /// `session_open`.
    SessionOpen(SessionOpen),
    /// `session_resume`.
    SessionResume(SessionResume),
    /// `session_takeover`.
    SessionTakeover(SessionTakeover),
    /// `session_close`.
    SessionClose(SessionClose),
    /// `request`.
    Request(Request),
    /// `result`.
    Result(ResultRec),
    /// `seal`: only [`super::AuditLog::seal`] writes one; `append` refuses it.
    Seal(Seal),
    /// `countersign`.
    Countersign(Countersign),
    /// `rotate`.
    Rotate(Rotate),
    /// `scratch_tamper`.
    ScratchTamper(ScratchTamper),
    /// `enroll`.
    Enroll(Enroll),
}

/// The closed set of record `type` values (15.2, schema `audit_record_type`).
pub const RECORD_TYPES: [&str; 19] = [
    "service_start",
    "service_stop",
    "unclean_shutdown",
    "policy_load",
    "crl_load",
    "access_load",
    "auth_ok",
    "auth_fail",
    "session_open",
    "session_resume",
    "session_takeover",
    "session_close",
    "request",
    "result",
    "seal",
    "countersign",
    "rotate",
    "scratch_tamper",
    "enroll",
];

fn fields<T: Serialize>(value: &T) -> Map<String, Value> {
    match serde_json::to_value(value) {
        Ok(Value::Object(map)) => map,
        // Every field struct serialises to an object; anything else would be a programming
        // error that the unit tests catch. Never panic in the service.
        Ok(other) => {
            tracing::error!(?other, "audit record did not serialise to an object");
            Map::new()
        }
        Err(e) => {
            tracing::error!(error = %e, "audit record serialisation failed");
            Map::new()
        }
    }
}

impl Record {
    /// The record's `type` (15.2).
    pub fn type_name(&self) -> &'static str {
        match self {
            Record::ServiceStart(_) => "service_start",
            Record::ServiceStop(_) => "service_stop",
            Record::UncleanShutdown(_) => "unclean_shutdown",
            Record::PolicyLoad(_) => "policy_load",
            Record::CrlLoad(_) => "crl_load",
            Record::AccessLoad(_) => "access_load",
            Record::AuthOk(_) => "auth_ok",
            Record::AuthFail(_) => "auth_fail",
            Record::SessionOpen(_) => "session_open",
            Record::SessionResume(_) => "session_resume",
            Record::SessionTakeover(_) => "session_takeover",
            Record::SessionClose(_) => "session_close",
            Record::Request(_) => "request",
            Record::Result(_) => "result",
            Record::Seal(_) => "seal",
            Record::Countersign(_) => "countersign",
            Record::Rotate(_) => "rotate",
            Record::ScratchTamper(_) => "scratch_tamper",
            Record::Enroll(_) => "enroll",
        }
    }

    /// The type-specific members of 15.5 plus `type`, with exactly the spec's field names. The
    /// common fields `ts`, `host_uri`, `seq`, `prev` and `hash` (15.3) are added by the writer.
    pub fn to_map(&self) -> Map<String, Value> {
        let mut map = match self {
            Record::ServiceStart(r) => fields(r),
            Record::ServiceStop(r) => fields(r),
            Record::UncleanShutdown(r) => fields(r),
            Record::PolicyLoad(r) => fields(r),
            Record::CrlLoad(r) => fields(r),
            Record::AccessLoad(r) => fields(r),
            Record::AuthOk(r) => fields(r),
            Record::AuthFail(r) => fields(r),
            Record::SessionOpen(r) => fields(r),
            Record::SessionResume(r) => fields(r),
            Record::SessionTakeover(r) => fields(r),
            Record::SessionClose(r) => fields(r),
            Record::Request(r) => fields(r),
            Record::Result(r) => fields(r),
            Record::Seal(r) => fields(r),
            Record::Countersign(r) => fields(r),
            Record::Rotate(r) => fields(r),
            Record::ScratchTamper(r) => fields(r),
            Record::Enroll(r) => fields(r),
        };
        map.insert(
            "type".to_owned(),
            Value::String(self.type_name().to_owned()),
        );
        map
    }

    /// The full record body before chaining: [`Record::to_map`] plus `ts` and `host_uri` (15.3).
    pub fn to_map_at(&self, ts: i64, host_uri: &str) -> Map<String, Value> {
        let mut map = self.to_map();
        map.insert("ts".to_owned(), Value::from(ts));
        map.insert("host_uri".to_owned(), Value::String(host_uri.to_owned()));
        map
    }
}
