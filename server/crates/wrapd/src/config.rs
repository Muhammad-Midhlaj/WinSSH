//! `wrapd.toml` model (`docs/PROTOCOL.md` 16.14) and its start-time validation.
//!
//! The file is read once at start. An unknown key, a table that belongs to another
//! `host.mode`, a missing required key, or a value outside the Min / Max column of section 18 is
//! a startup error ([`ConfigError`]), so that a typo can never silently leave a default in force.
//! Every key has the default of section 18 (every number comes from [`wrap_proto::limits`]), so a
//! minimal file is a few lines. Relative paths resolve against `host.data_dir`.
//!
//! The identity of the host is **not** a configuration key: it is the SAN URI of the certificate
//! named under `[tls]` (5.2); the `tls` module extracts it.

use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use wrap_proto::limits;
use wrap_proto::uri::{Class, WrapUri};

/// Why `wrapd.toml` was refused at start (16.14: every variant is a startup error).
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The file could not be read.
    #[error("cannot read {path}: {source}")]
    Io {
        /// The file that failed.
        path: PathBuf,
        /// The underlying error.
        #[source]
        source: std::io::Error,
    },
    /// TOML syntax error, unknown key or wrong type (`deny_unknown_fields` on every table).
    #[error("wrapd.toml: {0}")]
    Parse(String),
    /// The table `host.mode` requires is absent.
    #[error("wrapd.toml: [{table}] is required when host.mode = \"{mode}\"")]
    MissingTable {
        /// The absent table.
        table: &'static str,
        /// The configured mode.
        mode: Mode,
    },
    /// A table of another mode is present.
    #[error(
        "wrapd.toml: [{table}] belongs to host.mode = \"{expected}\" but host.mode = \"{mode}\""
    )]
    WrongModeTable {
        /// The offending table.
        table: &'static str,
        /// The mode the table belongs to.
        expected: Mode,
        /// The configured mode.
        mode: Mode,
    },
    /// A value is outside the Min / Max column of table 18.
    #[error("wrapd.toml: {key} = {value} is outside the allowed range {min}..={max}")]
    OutOfRange {
        /// The dotted key.
        key: &'static str,
        /// The configured value.
        value: String,
        /// The smallest allowed value.
        min: String,
        /// The largest allowed value (`-` when unbounded).
        max: String,
    },
    /// Any other semantic error (wrong URI class, malformed pin, empty list, ...).
    #[error("wrapd.toml: {key}: {reason}")]
    Invalid {
        /// The dotted key.
        key: &'static str,
        /// What is wrong with it.
        reason: String,
    },
}

/// `host.mode` (16.14): which transport the host runs (section 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// 4.1: the host binds `listen.bind` and agents connect to it.
    Listen,
    /// 4.2: the host dials each `[[direct_dial.endpoints]]`.
    DirectDial,
    /// 4.3: the host dials the relay of `[relay]`.
    Relay,
}

impl Mode {
    /// The TOML / audit spelling (`service_start.mode`, 15.5).
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Listen => "listen",
            Mode::DirectDial => "direct_dial",
            Mode::Relay => "relay",
        }
    }
}

impl fmt::Display for Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `tls.min_version` (16.14, 5.11): the TLS floor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
pub enum TlsVersion {
    /// `"1.2"`: TLS 1.2 and 1.3 enabled (the default).
    #[serde(rename = "1.2")]
    V1_2,
    /// `"1.3"`: TLS 1.3 only.
    #[serde(rename = "1.3")]
    V1_3,
}

impl TlsVersion {
    /// The TOML spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            TlsVersion::V1_2 => "1.2",
            TlsVersion::V1_3 => "1.3",
        }
    }
}

/// The whole of `wrapd.toml` (16.14). Exactly one of `listen`, `direct_dial` and `relay` is
/// `Some`, matching `host.mode`, after [`Config::load`].
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// `[host]`.
    pub host: HostCfg,
    /// `[listen]` (mode `listen` only).
    #[serde(default)]
    pub listen: Option<ListenCfg>,
    /// `[direct_dial]` with its `[[direct_dial.endpoints]]` (mode `direct_dial` only).
    #[serde(default)]
    pub direct_dial: Option<DirectDialCfg>,
    /// `[relay]` (mode `relay` only).
    #[serde(default)]
    pub relay: Option<RelayCfg>,
    /// `[tls]`.
    #[serde(default)]
    pub tls: TlsCfg,
    /// `[limits]`: host-wide timers and caps (not the per-rule policy limits of 13.3).
    #[serde(default)]
    pub limits: LimitsCfg,
    /// `[audit]`.
    #[serde(default)]
    pub audit: AuditCfg,
    /// `[service]`.
    #[serde(default)]
    pub service: ServiceCfg,
    /// `[enroll]`: client-initiated pairing (5.10); listen mode only.
    #[serde(default)]
    pub enroll: EnrollCfg,
    /// `[access]`: access keys and the network gate (4.5, 5.12); listen mode only.
    #[serde(default)]
    pub access: AccessCfg,
}

/// `[host]` (16.14).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostCfg {
    /// `host.mode`, required.
    pub mode: Mode,
    /// `host.data_dir`: `ledger\`, `retention\`, `audit\`, `sessions\`, `pki\` and `policy.toml`
    /// live under it. Default `C:\ProgramData\WRAP` (table 18).
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
}

fn default_data_dir() -> PathBuf {
    PathBuf::from(limits::DEFAULT_DATA_DIR)
}

/// `[listen]` (16.14, 4.1).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenCfg {
    /// `listen.bind`: the socket address to bind; port 1..65535. Default `0.0.0.0:9727`.
    #[serde(default = "default_bind")]
    pub bind: SocketAddr,
    /// `listen.preauth_per_ip` (12.8). Default 16, minimum 1.
    #[serde(default = "default_preauth_per_ip")]
    pub preauth_per_ip: u32,
}

fn default_bind() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], limits::LISTEN_PORT))
}

fn default_preauth_per_ip() -> u32 {
    limits::PREAUTH_PER_IP
}

impl Default for ListenCfg {
    fn default() -> Self {
        ListenCfg {
            bind: default_bind(),
            preauth_per_ip: default_preauth_per_ip(),
        }
    }
}

/// `[direct_dial]` (16.14, 4.2): the agent endpoints the host dials.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectDialCfg {
    /// `[[direct_dial.endpoints]]`, at least one.
    #[serde(default)]
    pub endpoints: Vec<Endpoint>,
}

/// One `[[direct_dial.endpoints]]` table (16.14, 4.2).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    /// `addr`: `host:port` the host dials.
    pub addr: String,
    /// `principal`: the only agent principal accepted on that socket (`auth_fail`
    /// `endpoint_principal`, 4.2); must be a `wrap://agent/` URI.
    pub principal: WrapUri,
}

/// `[relay]` (16.14, section 14).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayCfg {
    /// `relay.addr`: `host:port` of the relay.
    pub addr: String,
    /// `relay.uri`: the expected SAN URI of the relay certificate (5.6 ExpectedUri); must be a
    /// `wrap://relay/` URI.
    pub uri: WrapUri,
    /// `relay.pins`: optional set of relay leaf fingerprints (5.4), 64 lowercase hex each.
    #[serde(default)]
    pub pins: Vec<String>,
    /// `relay.countersign` (14.7). Default true.
    #[serde(default = "default_countersign")]
    pub countersign: bool,
    /// `relay.register_ttl_ms`: `ttl_ms` sent in `relay_register`; 10 000..=120 000. Default 60 000.
    #[serde(default = "default_register_ttl_ms")]
    pub register_ttl_ms: u64,
}

fn default_countersign() -> bool {
    limits::RELAY_COUNTERSIGN
}

fn default_register_ttl_ms() -> u64 {
    limits::RELAY_REGISTER_TTL_MS
}

/// `[tls]` (16.14, section 5). Paths are resolved against `host.data_dir` by [`Config::load`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsCfg {
    /// `tls.host_cert`: leaf followed by Hosts-CA (5.9); its SAN URI is the host identity.
    #[serde(default = "default_host_cert")]
    pub host_cert: PathBuf,
    /// `tls.host_key`: PKCS#8 PEM.
    #[serde(default = "default_host_key")]
    pub host_key: PathBuf,
    /// `tls.agents_ca`: the only trust anchor of the inner verifier (5.5).
    #[serde(default = "default_agents_ca")]
    pub agents_ca: PathBuf,
    /// `tls.relays_ca`: issuer pinned by the outer verifier (relay mode only, 14.1). Absent in
    /// relay mode defaults to `pki\relays-ca.crt`.
    #[serde(default)]
    pub relays_ca: Option<PathBuf>,
    /// `tls.root`: anchor of the outer verification (relay mode only, 5.1). Absent in relay
    /// mode defaults to `pki\root.crt`.
    #[serde(default)]
    pub root: Option<PathBuf>,
    /// `tls.agents_crl`: absent = no CRL; fail-closed once set (5.7).
    #[serde(default)]
    pub agents_crl: Option<PathBuf>,
    /// `tls.min_version` (5.11). Default `"1.2"`.
    #[serde(default = "default_min_version")]
    pub min_version: TlsVersion,
    /// `tls.agent_max_lifetime_days` (5.5): 1..=30. Default 30.
    #[serde(default = "default_agent_max_lifetime_days")]
    pub agent_max_lifetime_days: u32,
    /// `tls.handshake_timeout_ms` (12.8): 1 000..=60 000. Default 10 000.
    #[serde(default = "default_handshake_timeout_ms")]
    pub handshake_timeout_ms: u64,
    /// `tls.notbefore_tolerance_ms` (5.8): 0..=`limits.skew_allowance_ms`. Default 300 000.
    #[serde(default = "default_notbefore_tolerance_ms")]
    pub notbefore_tolerance_ms: u64,
    /// `tls.crl_this_update_tolerance_ms` (5.7): ≥ 0. Default 300 000.
    #[serde(default = "default_crl_this_update_tolerance_ms")]
    pub crl_this_update_tolerance_ms: u64,
    /// `tls.crl_max_staleness_ms` (5.7): ≥ 0. Default 86 400 000.
    #[serde(default = "default_crl_max_staleness_ms")]
    pub crl_max_staleness_ms: u64,
    /// `tls.crl_reload_ms` (5.7): ≥ 60 000. Default 600 000.
    #[serde(default = "default_crl_reload_ms")]
    pub crl_reload_ms: u64,
}

/// Default `tls.host_cert` relative to `host.data_dir` (16.14).
pub const DEFAULT_HOST_CERT: &str = r"pki\host.crt";
/// Default `tls.host_key` relative to `host.data_dir` (16.14).
pub const DEFAULT_HOST_KEY: &str = r"pki\host.key";
/// Default `tls.agents_ca` relative to `host.data_dir` (16.14).
pub const DEFAULT_AGENTS_CA: &str = r"pki\agents-ca.crt";
/// Default `tls.relays_ca` relative to `host.data_dir` (16.14, relay mode).
pub const DEFAULT_RELAYS_CA: &str = r"pki\relays-ca.crt";
/// Default `tls.root` relative to `host.data_dir` (16.14, relay mode).
pub const DEFAULT_ROOT: &str = r"pki\root.crt";

fn default_host_cert() -> PathBuf {
    PathBuf::from(DEFAULT_HOST_CERT)
}
fn default_host_key() -> PathBuf {
    PathBuf::from(DEFAULT_HOST_KEY)
}
fn default_agents_ca() -> PathBuf {
    PathBuf::from(DEFAULT_AGENTS_CA)
}
fn default_min_version() -> TlsVersion {
    match limits::TLS_MIN_VERSION {
        "1.3" => TlsVersion::V1_3,
        _ => TlsVersion::V1_2,
    }
}
fn default_agent_max_lifetime_days() -> u32 {
    limits::AGENT_MAX_LIFETIME_DAYS
}
fn default_handshake_timeout_ms() -> u64 {
    limits::TLS_HANDSHAKE_TIMEOUT_MS
}
fn default_notbefore_tolerance_ms() -> u64 {
    limits::NOTBEFORE_TOLERANCE_MS
}
fn default_crl_this_update_tolerance_ms() -> u64 {
    limits::CRL_THIS_UPDATE_TOLERANCE_MS
}
fn default_crl_max_staleness_ms() -> u64 {
    limits::CRL_MAX_STALENESS_MS
}
fn default_crl_reload_ms() -> u64 {
    limits::CRL_RELOAD_MS
}

impl Default for TlsCfg {
    fn default() -> Self {
        TlsCfg {
            host_cert: default_host_cert(),
            host_key: default_host_key(),
            agents_ca: default_agents_ca(),
            relays_ca: None,
            root: None,
            agents_crl: None,
            min_version: default_min_version(),
            agent_max_lifetime_days: default_agent_max_lifetime_days(),
            handshake_timeout_ms: default_handshake_timeout_ms(),
            notbefore_tolerance_ms: default_notbefore_tolerance_ms(),
            crl_this_update_tolerance_ms: default_crl_this_update_tolerance_ms(),
            crl_max_staleness_ms: default_crl_max_staleness_ms(),
            crl_reload_ms: default_crl_reload_ms(),
        }
    }
}

/// `[limits]` (16.14): host-wide timers and caps, every key of the table with its table-18
/// default and range.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LimitsCfg {
    /// Sessions per host (12.7): 1..=65 536.
    pub max_total_sessions: u32,
    /// Largest envelope (6.2): 4 096..=65 536.
    pub max_header: u32,
    /// Largest payload (6.2): 65 536..=1 048 576.
    pub max_payload: u32,
    /// Largest `output` event payload (11.5): 4 096..=1 048 576.
    pub output_chunk_bytes: u32,
    /// Replay window per job per channel (11.4): 65 536..=67 108 864.
    pub ring_buffer_bytes: u64,
    /// Retention of a completed job's capture (11.4): 60 000..=`ledger_ttl_ms`.
    pub output_retention_ms: u64,
    /// Heartbeat interval (8.4): 1 000..=300 000.
    pub heartbeat_ms: u64,
    /// Session grace after a detach (8.1): `backoff_cap_ms`..=600 000.
    pub grace_ms: u64,
    /// Time running jobs get before termination at session close (8.6): 0..=60 000.
    pub kill_grace_ms: u64,
    /// Connection idle timeout (8.5): ≥ 60 000.
    pub idle_timeout_ms: u64,
    /// `write_id` idle timeout (9.6): ≥ 60 000.
    pub write_idle_timeout_ms: u64,
    /// Host write stall (6.7): ≥ 5 000.
    pub write_stall_ms: u64,
    /// Admission timeout (7.7): ≥ 1 000.
    pub host_op_timeout_ms: u64,
    /// `hello` deadline after the handshake (12.8): 1 000..=30 000.
    pub hello_deadline_ms: u64,
    /// Takeovers per `sid` per window (8.3): ≥ 1.
    pub takeover_cap: u32,
    /// Takeover window (8.3): ≥ 1.
    pub takeover_window_ms: u64,
    /// Ledger entry lifetime (10.6): ≥ 3 600 000.
    pub ledger_ttl_ms: u64,
    /// Clock skew allowance (5.8, 7.3): 0..=`ledger_ttl_ms`.
    pub skew_allowance_ms: u64,
    /// Ledger GC sweep interval (10.6): ≥ 60 000.
    pub ledger_gc_ms: u64,
    /// Scratch quota walk interval (12.6): ≥ 1 000.
    pub quota_walk_ms: u64,
    /// Backoff base of every dialer (14.9): ≥ 1, ≤ `backoff_cap_ms`.
    pub backoff_base_ms: u64,
    /// Backoff cap of every dialer (14.9).
    pub backoff_cap_ms: u64,
}

impl Default for LimitsCfg {
    fn default() -> Self {
        LimitsCfg {
            max_total_sessions: limits::MAX_TOTAL_SESSIONS,
            max_header: limits::MAX_HEADER,
            max_payload: limits::MAX_PAYLOAD,
            output_chunk_bytes: limits::OUTPUT_CHUNK_BYTES,
            ring_buffer_bytes: limits::RING_BUFFER_BYTES,
            output_retention_ms: limits::OUTPUT_RETENTION_MS,
            heartbeat_ms: limits::HEARTBEAT_MS,
            grace_ms: limits::GRACE_MS,
            kill_grace_ms: limits::KILL_GRACE_MS,
            idle_timeout_ms: limits::IDLE_TIMEOUT_MS,
            write_idle_timeout_ms: limits::WRITE_IDLE_TIMEOUT_MS,
            write_stall_ms: limits::WRITE_STALL_MS,
            host_op_timeout_ms: limits::HOST_OP_TIMEOUT_MS,
            hello_deadline_ms: limits::HELLO_DEADLINE_MS,
            takeover_cap: limits::TAKEOVER_CAP,
            takeover_window_ms: limits::TAKEOVER_WINDOW_MS,
            ledger_ttl_ms: limits::LEDGER_TTL_MS,
            skew_allowance_ms: limits::SKEW_ALLOWANCE_MS,
            ledger_gc_ms: limits::LEDGER_GC_MS,
            quota_walk_ms: limits::QUOTA_WALK_MS,
            backoff_base_ms: limits::BACKOFF_BASE_MS,
            backoff_cap_ms: limits::BACKOFF_CAP_MS,
        }
    }
}

/// `[audit]` (16.14, section 15).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AuditCfg {
    /// Seal interval (15.7): ≥ 10 000.
    pub seal_interval_ms: u64,
    /// Rotation size (15.9): ≥ 16 MiB.
    pub rotate_bytes: u64,
    /// Retention in days, read by the retention task (15.9): ≥ 1.
    pub retention_days: u32,
}

impl Default for AuditCfg {
    fn default() -> Self {
        AuditCfg {
            seal_interval_ms: limits::SEAL_INTERVAL_MS,
            rotate_bytes: limits::AUDIT_ROTATE_BYTES,
            retention_days: limits::AUDIT_RETENTION_DAYS,
        }
    }
}

/// `[service]` (16.14).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ServiceCfg {
    /// Whether rules may keep `run_as = "service"` (13.3, 16.2). Default false.
    pub allow_service_run_as: bool,
    /// STOP/PRESHUTDOWN drain budget (16.10): 5 000..=the preshutdown timeout.
    pub drain_budget_ms: u64,
}

impl Default for ServiceCfg {
    fn default() -> Self {
        ServiceCfg {
            allow_service_run_as: limits::ALLOW_SERVICE_RUN_AS,
            drain_budget_ms: limits::DRAIN_BUDGET_MS,
        }
    }
}

/// `[access]` (16.14, 4.5, 5.12): `<data_dir>\access.toml` says which bare keys authenticate and
/// from which addresses anyone may connect. `enabled = true` in relay or direct-dial mode is a
/// startup error.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AccessCfg {
    /// Whether `access.toml` is in force. Default false: certificates only, no address check.
    pub enabled: bool,
}

/// `[enroll]` (16.14, 5.10): client-initiated pairing over the listen port. `enabled = true` in
/// relay or direct-dial mode is a startup error.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct EnrollCfg {
    /// Whether a connection without a client certificate is admitted as an enrollment connection.
    /// Default false.
    pub enabled: bool,
    /// Pending requests kept at once (5.10): ≥ 1. Default 16.
    pub max_pending: u32,
    /// How long a pending request waits for approval (5.10): ≥ 10 000. Default 900 000.
    pub pending_ttl_ms: u64,
    /// How long an issued certificate waits to be picked up (5.10): ≥ 10 000. Default 3 600 000.
    pub pickup_ttl_ms: u64,
}

impl Default for EnrollCfg {
    fn default() -> Self {
        EnrollCfg {
            enabled: false,
            max_pending: limits::ENROLL_MAX_PENDING,
            pending_ttl_ms: limits::ENROLL_PENDING_TTL_MS,
            pickup_ttl_ms: limits::ENROLL_PICKUP_TTL_MS,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Table-18 Min / Max bounds that `wrap_proto::limits` does not carry as named constants. Each is
// the Min / Max column of the row named in the comment; defaults are never spelled here.
// ---------------------------------------------------------------------------------------------

/// Table 18 `max_total_sessions` maximum.
const MAX_TOTAL_SESSIONS_MAX: u32 = 65_536;
/// Table 18 `output_chunk_bytes` minimum.
const OUTPUT_CHUNK_BYTES_MIN: u32 = 4_096;
/// Table 18 `output_chunk_bytes` maximum.
const OUTPUT_CHUNK_BYTES_MAX: u32 = 1_048_576;
/// Table 18 `ring_buffer_bytes` minimum.
const RING_BUFFER_BYTES_MIN: u64 = 65_536;
/// Table 18 `ring_buffer_bytes` maximum.
const RING_BUFFER_BYTES_MAX: u64 = 67_108_864;
/// Table 18 `output_retention_ms` minimum.
const OUTPUT_RETENTION_MS_MIN: u64 = 60_000;
/// Table 18 `heartbeat_ms` minimum.
const HEARTBEAT_MS_MIN: u64 = 1_000;
/// Table 18 `heartbeat_ms` maximum.
const HEARTBEAT_MS_MAX: u64 = 300_000;
/// Table 18 `grace_ms` maximum.
const GRACE_MS_MAX: u64 = 600_000;
/// Table 18 `kill_grace_ms` maximum.
const KILL_GRACE_MS_MAX: u64 = 60_000;
/// Table 18 `idle_timeout_ms` / `write_idle_timeout_ms` minimum.
const IDLE_TIMEOUT_MS_MIN: u64 = 60_000;
/// Table 18 `write_stall_ms` minimum.
const WRITE_STALL_MS_MIN: u64 = 5_000;
/// Table 18 `host_op_timeout_ms` minimum.
const HOST_OP_TIMEOUT_MS_MIN: u64 = 1_000;
/// Table 18 `hello_deadline_ms` minimum.
const HELLO_DEADLINE_MS_MIN: u64 = 1_000;
/// Table 18 `hello_deadline_ms` maximum.
const HELLO_DEADLINE_MS_MAX: u64 = 30_000;
/// Table 18 `ledger_ttl_ms` minimum.
const LEDGER_TTL_MS_MIN: u64 = 3_600_000;
/// Table 18 ledger GC sweep minimum.
const LEDGER_GC_MS_MIN: u64 = 60_000;
/// Table 18 scratch quota walk minimum.
const QUOTA_WALK_MS_MIN: u64 = 1_000;
/// Table 18 `seal_interval_ms` minimum.
const SEAL_INTERVAL_MS_MIN: u64 = 10_000;
/// Table 18 audit rotation size minimum (16 MiB).
const AUDIT_ROTATE_BYTES_MIN: u64 = 16 * 1024 * 1024;
/// Table 18 TLS handshake timeout minimum.
const TLS_HANDSHAKE_TIMEOUT_MS_MIN: u64 = 1_000;
/// Table 18 TLS handshake timeout maximum.
const TLS_HANDSHAKE_TIMEOUT_MS_MAX: u64 = 60_000;
/// Table 18 agent certificate lifetime cap maximum (`AGENT_CERT_MAX_DAYS`).
const AGENT_MAX_LIFETIME_DAYS_MAX: u32 = limits::AGENT_CERT_MAX_DAYS;
/// Table 18 CRL reload interval minimum.
const CRL_RELOAD_MS_MIN: u64 = 60_000;
/// Table 18 drain budget minimum.
const DRAIN_BUDGET_MS_MIN: u64 = 5_000;
/// Table 18 drain budget maximum: the preshutdown timeout the installer registers.
const DRAIN_BUDGET_MS_MAX: u64 = limits::PRESHUTDOWN_TIMEOUT_MS;
/// Table 18 enrollment TTL minimum (`enroll.pending_ttl_ms`, `enroll.pickup_ttl_ms`).
const ENROLL_TTL_MS_MIN: u64 = 10_000;

fn out_of_range<T: fmt::Display>(
    key: &'static str,
    value: T,
    min: T,
    max: Option<T>,
) -> ConfigError {
    ConfigError::OutOfRange {
        key,
        value: value.to_string(),
        min: min.to_string(),
        max: max.map_or_else(|| "-".to_owned(), |m| m.to_string()),
    }
}

fn check_range<T: PartialOrd + fmt::Display + Copy>(
    key: &'static str,
    value: T,
    min: T,
    max: Option<T>,
) -> Result<(), ConfigError> {
    if value < min || max.is_some_and(|m| value > m) {
        return Err(out_of_range(key, value, min, max));
    }
    Ok(())
}

fn invalid(key: &'static str, reason: impl Into<String>) -> ConfigError {
    ConfigError::Invalid {
        key,
        reason: reason.into(),
    }
}

/// Whether a configured path string is absolute on any platform: a drive-letter path
/// (`X:\` or `X:/`), a UNC path (`\\`) or a POSIX absolute path (`/`, for the Linux test
/// container).
fn is_absolute_str(s: &str) -> bool {
    let b = s.as_bytes();
    (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/'))
        || s.starts_with("\\\\")
        || s.starts_with('/')
}

/// Resolves a configured path against `data_dir` (16.14: "relative paths resolve against
/// `host.data_dir`"). On a non-Windows host (tests, the Linux container) backslashes in a
/// relative path are treated as separators so the template defaults resolve naturally.
pub fn resolve_path(data_dir: &Path, p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    if is_absolute_str(&s) {
        return p.to_path_buf();
    }
    #[cfg(windows)]
    {
        data_dir.join(p)
    }
    #[cfg(not(windows))]
    {
        data_dir.join(s.replace('\\', "/"))
    }
}

/// Whether `fp` is a 64-character lowercase hex fingerprint (5.4).
pub fn is_fingerprint(fp: &str) -> bool {
    fp.len() == 64 && fp.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl Config {
    /// Reads and validates `wrapd.toml` (16.14): unknown keys, tables of another mode, missing
    /// required tables and values outside table 18 are errors; relative paths are resolved
    /// against `host.data_dir`; in relay mode absent `tls.relays_ca` / `tls.root` take their
    /// defaults.
    pub fn load(path: &Path) -> Result<Config, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Config::parse(&text)
    }

    /// Parses and validates the text of a `wrapd.toml` (the body of [`Config::load`]).
    pub fn parse(text: &str) -> Result<Config, ConfigError> {
        let mut cfg: Config =
            toml::from_str(text).map_err(|e| ConfigError::Parse(e.to_string()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// The `wrapd.toml` template of 16.14 for `mode`, every key at its default; used by the test
    /// harness (20.1) and `wrapd install`. The result parses back into the defaults.
    pub fn example(mode: Mode) -> String {
        let head = match mode {
            Mode::Listen => EXAMPLE_HEAD_LISTEN,
            Mode::DirectDial => EXAMPLE_HEAD_DIRECT_DIAL,
            Mode::Relay => EXAMPLE_HEAD_RELAY,
        };
        format!("{head}{EXAMPLE_TAIL}")
    }

    /// The configured mode.
    pub fn mode(&self) -> Mode {
        self.host.mode
    }

    fn validate(&mut self) -> Result<(), ConfigError> {
        self.validate_mode_tables()?;
        self.validate_host()?;
        self.validate_limits()?;
        self.validate_tls()?;
        self.validate_audit_service()?;
        self.validate_enroll()?;
        self.validate_access()?;
        self.resolve_paths();
        Ok(())
    }

    fn validate_mode_tables(&self) -> Result<(), ConfigError> {
        let mode = self.host.mode;
        let tables: [(&'static str, Mode, bool); 3] = [
            ("listen", Mode::Listen, self.listen.is_some()),
            ("direct_dial", Mode::DirectDial, self.direct_dial.is_some()),
            ("relay", Mode::Relay, self.relay.is_some()),
        ];
        for (table, expected, present) in tables {
            if expected == mode && !present {
                return Err(ConfigError::MissingTable { table, mode });
            }
            if expected != mode && present {
                return Err(ConfigError::WrongModeTable {
                    table,
                    expected,
                    mode,
                });
            }
        }
        match mode {
            Mode::Listen => {
                let l = self.listen.as_ref().ok_or(ConfigError::MissingTable {
                    table: "listen",
                    mode,
                })?;
                if l.bind.port() == 0 {
                    return Err(out_of_range("listen.bind port", 0u32, 1, Some(65_535)));
                }
                check_range("listen.preauth_per_ip", l.preauth_per_ip, 1, None)?;
            }
            Mode::DirectDial => {
                let d = self.direct_dial.as_ref().ok_or(ConfigError::MissingTable {
                    table: "direct_dial",
                    mode,
                })?;
                if d.endpoints.is_empty() {
                    return Err(invalid(
                        "direct_dial.endpoints",
                        "at least one [[direct_dial.endpoints]] table is required",
                    ));
                }
                for ep in &d.endpoints {
                    if ep.addr.trim().is_empty() {
                        return Err(invalid("direct_dial.endpoints.addr", "must be host:port"));
                    }
                    if ep.principal.class != Class::Agent {
                        return Err(invalid(
                            "direct_dial.endpoints.principal",
                            format!("{} is not a wrap://agent/ URI", ep.principal),
                        ));
                    }
                }
            }
            Mode::Relay => {
                let r = self.relay.as_ref().ok_or(ConfigError::MissingTable {
                    table: "relay",
                    mode,
                })?;
                if r.addr.trim().is_empty() {
                    return Err(invalid("relay.addr", "must be host:port"));
                }
                if r.uri.class != Class::Relay {
                    return Err(invalid(
                        "relay.uri",
                        format!("{} is not a wrap://relay/ URI", r.uri),
                    ));
                }
                for pin in &r.pins {
                    if !is_fingerprint(pin) {
                        return Err(invalid(
                            "relay.pins",
                            format!("{pin:?} is not a 64-character lowercase hex fingerprint"),
                        ));
                    }
                }
                check_range(
                    "relay.register_ttl_ms",
                    r.register_ttl_ms,
                    limits::RELAY_TTL_MIN_MS,
                    Some(limits::RELAY_TTL_MAX_MS),
                )?;
            }
        }
        Ok(())
    }

    fn validate_host(&self) -> Result<(), ConfigError> {
        let s = self.host.data_dir.to_string_lossy();
        if s.trim().is_empty() || !is_absolute_str(&s) {
            return Err(invalid("host.data_dir", "must be an absolute path"));
        }
        Ok(())
    }

    fn validate_limits(&self) -> Result<(), ConfigError> {
        let l = &self.limits;
        check_range(
            "limits.max_total_sessions",
            l.max_total_sessions,
            1,
            Some(MAX_TOTAL_SESSIONS_MAX),
        )?;
        check_range(
            "limits.max_header",
            l.max_header,
            limits::MAX_HEADER_MIN,
            Some(limits::MAX_HEADER),
        )?;
        check_range(
            "limits.max_payload",
            l.max_payload,
            limits::MAX_PAYLOAD_MIN,
            Some(limits::MAX_PAYLOAD),
        )?;
        check_range(
            "limits.output_chunk_bytes",
            l.output_chunk_bytes,
            OUTPUT_CHUNK_BYTES_MIN,
            Some(OUTPUT_CHUNK_BYTES_MAX),
        )?;
        check_range(
            "limits.ring_buffer_bytes",
            l.ring_buffer_bytes,
            RING_BUFFER_BYTES_MIN,
            Some(RING_BUFFER_BYTES_MAX),
        )?;
        check_range(
            "limits.ledger_ttl_ms",
            l.ledger_ttl_ms,
            LEDGER_TTL_MS_MIN,
            None,
        )?;
        check_range(
            "limits.output_retention_ms",
            l.output_retention_ms,
            OUTPUT_RETENTION_MS_MIN,
            Some(l.ledger_ttl_ms),
        )?;
        check_range(
            "limits.heartbeat_ms",
            l.heartbeat_ms,
            HEARTBEAT_MS_MIN,
            Some(HEARTBEAT_MS_MAX),
        )?;
        check_range(
            "limits.grace_ms",
            l.grace_ms,
            l.backoff_cap_ms,
            Some(GRACE_MS_MAX),
        )?;
        check_range(
            "limits.kill_grace_ms",
            l.kill_grace_ms,
            0,
            Some(KILL_GRACE_MS_MAX),
        )?;
        check_range(
            "limits.idle_timeout_ms",
            l.idle_timeout_ms,
            IDLE_TIMEOUT_MS_MIN,
            None,
        )?;
        check_range(
            "limits.write_idle_timeout_ms",
            l.write_idle_timeout_ms,
            IDLE_TIMEOUT_MS_MIN,
            None,
        )?;
        check_range(
            "limits.write_stall_ms",
            l.write_stall_ms,
            WRITE_STALL_MS_MIN,
            None,
        )?;
        check_range(
            "limits.host_op_timeout_ms",
            l.host_op_timeout_ms,
            HOST_OP_TIMEOUT_MS_MIN,
            None,
        )?;
        check_range(
            "limits.hello_deadline_ms",
            l.hello_deadline_ms,
            HELLO_DEADLINE_MS_MIN,
            Some(HELLO_DEADLINE_MS_MAX),
        )?;
        check_range("limits.takeover_cap", l.takeover_cap, 1, None)?;
        check_range("limits.takeover_window_ms", l.takeover_window_ms, 1, None)?;
        check_range(
            "limits.skew_allowance_ms",
            l.skew_allowance_ms,
            0,
            Some(l.ledger_ttl_ms),
        )?;
        check_range(
            "limits.ledger_gc_ms",
            l.ledger_gc_ms,
            LEDGER_GC_MS_MIN,
            None,
        )?;
        check_range(
            "limits.quota_walk_ms",
            l.quota_walk_ms,
            QUOTA_WALK_MS_MIN,
            None,
        )?;
        check_range(
            "limits.backoff_base_ms",
            l.backoff_base_ms,
            1,
            Some(l.backoff_cap_ms),
        )?;
        Ok(())
    }

    fn validate_tls(&self) -> Result<(), ConfigError> {
        let t = &self.tls;
        for (key, p) in [
            ("tls.host_cert", &t.host_cert),
            ("tls.host_key", &t.host_key),
            ("tls.agents_ca", &t.agents_ca),
        ] {
            if p.as_os_str().is_empty() {
                return Err(invalid(key, "must not be empty"));
            }
        }
        check_range(
            "tls.agent_max_lifetime_days",
            t.agent_max_lifetime_days,
            1,
            Some(AGENT_MAX_LIFETIME_DAYS_MAX),
        )?;
        check_range(
            "tls.handshake_timeout_ms",
            t.handshake_timeout_ms,
            TLS_HANDSHAKE_TIMEOUT_MS_MIN,
            Some(TLS_HANDSHAKE_TIMEOUT_MS_MAX),
        )?;
        check_range(
            "tls.notbefore_tolerance_ms",
            t.notbefore_tolerance_ms,
            0,
            Some(self.limits.skew_allowance_ms),
        )?;
        check_range(
            "tls.crl_reload_ms",
            t.crl_reload_ms,
            CRL_RELOAD_MS_MIN,
            None,
        )?;
        // crl_this_update_tolerance_ms and crl_max_staleness_ms: 0 / — (any u64).
        Ok(())
    }

    fn validate_audit_service(&self) -> Result<(), ConfigError> {
        let a = &self.audit;
        check_range(
            "audit.seal_interval_ms",
            a.seal_interval_ms,
            SEAL_INTERVAL_MS_MIN,
            None,
        )?;
        check_range(
            "audit.rotate_bytes",
            a.rotate_bytes,
            AUDIT_ROTATE_BYTES_MIN,
            None,
        )?;
        check_range("audit.retention_days", a.retention_days, 1, None)?;
        check_range(
            "service.drain_budget_ms",
            self.service.drain_budget_ms,
            DRAIN_BUDGET_MS_MIN,
            Some(DRAIN_BUDGET_MS_MAX),
        )?;
        Ok(())
    }

    fn validate_enroll(&self) -> Result<(), ConfigError> {
        let e = &self.enroll;
        if e.enabled && self.host.mode != Mode::Listen {
            return Err(invalid(
                "enroll.enabled",
                format!(
                    "enrollment runs over the listen port only (5.10); host.mode = \"{}\"",
                    self.host.mode
                ),
            ));
        }
        check_range("enroll.max_pending", e.max_pending, 1, None)?;
        check_range(
            "enroll.pending_ttl_ms",
            e.pending_ttl_ms,
            ENROLL_TTL_MS_MIN,
            None,
        )?;
        check_range(
            "enroll.pickup_ttl_ms",
            e.pickup_ttl_ms,
            ENROLL_TTL_MS_MIN,
            None,
        )?;
        Ok(())
    }

    fn validate_access(&self) -> Result<(), ConfigError> {
        if self.access.enabled && self.host.mode != Mode::Listen {
            return Err(invalid(
                "access.enabled",
                format!(
                    "access keys and the network gate belong to the listen port (4.5); host.mode = \"{}\"",
                    self.host.mode
                ),
            ));
        }
        Ok(())
    }

    fn resolve_paths(&mut self) {
        let data_dir = self.host.data_dir.clone();
        let t = &mut self.tls;
        t.host_cert = resolve_path(&data_dir, &t.host_cert);
        t.host_key = resolve_path(&data_dir, &t.host_key);
        t.agents_ca = resolve_path(&data_dir, &t.agents_ca);
        if self.host.mode == Mode::Relay {
            t.relays_ca
                .get_or_insert_with(|| PathBuf::from(DEFAULT_RELAYS_CA));
            t.root.get_or_insert_with(|| PathBuf::from(DEFAULT_ROOT));
        }
        for p in [&mut t.relays_ca, &mut t.root, &mut t.agents_crl]
            .into_iter()
            .flatten()
        {
            *p = resolve_path(&data_dir, p);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// 16.14 template. The head carries [host] and the mode table; the tail is common to every mode.
// ---------------------------------------------------------------------------------------------

const EXAMPLE_HEAD_LISTEN: &str = r#"[host]
mode     = "listen"                         # "listen" | "direct_dial" | "relay" (15.5 service_start.mode)
data_dir = 'C:\ProgramData\WRAP'            # ledger\, retention\, audit\, sessions\, pki\ and policy.toml live under it

[listen]                                    # mode = "listen" only
bind           = "0.0.0.0:9727"             # "[::]:9727" for IPv6; port 1..65535
preauth_per_ip = 16                         # 12.8

# [[direct_dial.endpoints]]                 # mode = "direct_dial" only; one table per agent endpoint (4.2)
# addr      = "10.20.0.15:9729"             # host:port the host dials
# principal = "wrap://agent/ci-07"          # the only principal accepted on that socket (auth_fail endpoint_principal)

# [relay]                                   # mode = "relay" only (section 14)
# addr            = "relay.example:9728"
# uri             = "wrap://relay/edge-01"  # expected SAN URI of the relay certificate (5.6 ExpectedUri)
# pins            = []                      # optional set of relay leaf fp (5.4)
# countersign     = true                    # 14.7
# register_ttl_ms = 60000                   # ttl_ms sent in relay_register (clamped by the relay to 10000..120000)
"#;

const EXAMPLE_HEAD_DIRECT_DIAL: &str = r#"[host]
mode     = "direct_dial"                    # "listen" | "direct_dial" | "relay" (15.5 service_start.mode)
data_dir = 'C:\ProgramData\WRAP'            # ledger\, retention\, audit\, sessions\, pki\ and policy.toml live under it

# [listen]                                  # mode = "listen" only
# bind           = "0.0.0.0:9727"           # "[::]:9727" for IPv6; port 1..65535
# preauth_per_ip = 16                       # 12.8

[[direct_dial.endpoints]]                   # mode = "direct_dial" only; one table per agent endpoint (4.2)
addr      = "10.20.0.15:9729"               # host:port the host dials
principal = "wrap://agent/ci-07"            # the only principal accepted on that socket (auth_fail endpoint_principal)

# [relay]                                   # mode = "relay" only (section 14)
# addr            = "relay.example:9728"
# uri             = "wrap://relay/edge-01"  # expected SAN URI of the relay certificate (5.6 ExpectedUri)
# pins            = []                      # optional set of relay leaf fp (5.4)
# countersign     = true                    # 14.7
# register_ttl_ms = 60000                   # ttl_ms sent in relay_register (clamped by the relay to 10000..120000)
"#;

const EXAMPLE_HEAD_RELAY: &str = r#"[host]
mode     = "relay"                          # "listen" | "direct_dial" | "relay" (15.5 service_start.mode)
data_dir = 'C:\ProgramData\WRAP'            # ledger\, retention\, audit\, sessions\, pki\ and policy.toml live under it

# [listen]                                  # mode = "listen" only
# bind           = "0.0.0.0:9727"           # "[::]:9727" for IPv6; port 1..65535
# preauth_per_ip = 16                       # 12.8

# [[direct_dial.endpoints]]                 # mode = "direct_dial" only; one table per agent endpoint (4.2)
# addr      = "10.20.0.15:9729"             # host:port the host dials
# principal = "wrap://agent/ci-07"          # the only principal accepted on that socket (auth_fail endpoint_principal)

[relay]                                     # mode = "relay" only (section 14)
addr            = "relay.example:9728"
uri             = "wrap://relay/edge-01"    # expected SAN URI of the relay certificate (5.6 ExpectedUri)
pins            = []                        # optional set of relay leaf fp (5.4)
countersign     = true                      # 14.7
register_ttl_ms = 60000                     # ttl_ms sent in relay_register (clamped by the relay to 10000..120000)
"#;

const EXAMPLE_TAIL: &str = r#"
[tls]
host_cert               = 'pki\host.crt'    # leaf followed by Hosts-CA (5.9); its SAN URI is the host identity
host_key                = 'pki\host.key'    # PKCS#8 PEM
agents_ca               = 'pki\agents-ca.crt'
relays_ca               = 'pki\relays-ca.crt'   # relay mode only
root                    = 'pki\root.crt'    # relay mode only (anchor of the outer verification, 5.1)
# agents_crl            = 'pki\agents.crl'  # absent = no CRL; RECOMMENDED in production (5.7); fail-closed once set
min_version             = "1.2"             # "1.2" | "1.3" (5.11)
agent_max_lifetime_days = 30                # 5.5
handshake_timeout_ms    = 10000             # 12.8
notbefore_tolerance_ms  = 300000            # 5.8
crl_this_update_tolerance_ms = 300000       # 5.7
crl_max_staleness_ms    = 86400000          # 5.7
crl_reload_ms           = 600000            # 5.7

[limits]                                    # host-wide timers and caps (NOT the per-rule policy limits of 13.3)
max_total_sessions    = 64
max_header            = 65536
max_payload           = 1048576
output_chunk_bytes    = 262144
ring_buffer_bytes     = 4194304
output_retention_ms   = 3600000
heartbeat_ms          = 20000
grace_ms              = 120000              # MUST be >= backoff_cap_ms
kill_grace_ms         = 5000
idle_timeout_ms       = 1800000
write_idle_timeout_ms = 600000
write_stall_ms        = 30000
host_op_timeout_ms    = 30000
hello_deadline_ms     = 5000
takeover_cap          = 3
takeover_window_ms    = 600000
ledger_ttl_ms         = 86400000
skew_allowance_ms     = 3600000
ledger_gc_ms          = 600000
quota_walk_ms         = 5000
backoff_base_ms       = 1000                # every dialer in this process (direct-dial, relay)
backoff_cap_ms        = 30000

[audit]
seal_interval_ms = 60000
rotate_bytes     = 268435456
retention_days   = 90                       # read by the WRAP Audit Retention task (15.9)

[service]
allow_service_run_as = false                # 13.3, 16.2
drain_budget_ms      = 20000                # 16.10

[enroll]                                    # client-initiated pairing (5.10); listen mode only
enabled        = false                      # true: a connection without a client certificate may send enroll / enroll_poll
max_pending    = 16                         # pending requests kept at once
pending_ttl_ms = 900000                     # a request waits this long for `wrapd pair approve`
pickup_ttl_ms  = 3600000                    # an issued certificate waits this long to be picked up

[access]                                    # access keys and the network gate (4.5, 5.12); listen mode only
enabled        = false                      # true: access.toml says which keys authenticate and who may connect
"#;

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal(mode: &str, table: &str) -> String {
        format!("[host]\nmode = \"{mode}\"\n{table}\n")
    }

    #[test]
    fn example_parses_to_defaults_in_every_mode() {
        for mode in [Mode::Listen, Mode::DirectDial, Mode::Relay] {
            let cfg =
                Config::parse(&Config::example(mode)).unwrap_or_else(|e| panic!("{mode}: {e}"));
            assert_eq!(cfg.host.mode, mode);
            assert_eq!(cfg.limits, LimitsCfg::default());
            assert_eq!(cfg.audit, AuditCfg::default());
            assert_eq!(cfg.service, ServiceCfg::default());
            assert_eq!(cfg.enroll, EnrollCfg::default());
            assert_eq!(cfg.access, AccessCfg::default());
            let expected_tls = TlsCfg {
                relays_ca: Some(PathBuf::from(DEFAULT_RELAYS_CA)),
                root: Some(PathBuf::from(DEFAULT_ROOT)),
                ..TlsCfg::default()
            };
            let data_dir = PathBuf::from(limits::DEFAULT_DATA_DIR);
            let resolved = |p: &PathBuf| resolve_path(&data_dir, p);
            assert_eq!(cfg.tls.host_cert, resolved(&expected_tls.host_cert));
            assert_eq!(cfg.tls.host_key, resolved(&expected_tls.host_key));
            assert_eq!(cfg.tls.agents_ca, resolved(&expected_tls.agents_ca));
            assert_eq!(
                cfg.tls.relays_ca,
                expected_tls.relays_ca.as_ref().map(resolved)
            );
            assert_eq!(cfg.tls.root, expected_tls.root.as_ref().map(resolved));
            assert_eq!(cfg.tls.agents_crl, None);
            assert_eq!(cfg.tls.min_version, TlsVersion::V1_2);
            assert_eq!(
                cfg.tls.agent_max_lifetime_days,
                limits::AGENT_MAX_LIFETIME_DAYS
            );
            assert_eq!(
                cfg.tls.handshake_timeout_ms,
                limits::TLS_HANDSHAKE_TIMEOUT_MS
            );
            assert_eq!(
                cfg.tls.notbefore_tolerance_ms,
                limits::NOTBEFORE_TOLERANCE_MS
            );
            assert_eq!(
                cfg.tls.crl_this_update_tolerance_ms,
                limits::CRL_THIS_UPDATE_TOLERANCE_MS
            );
            assert_eq!(cfg.tls.crl_max_staleness_ms, limits::CRL_MAX_STALENESS_MS);
            assert_eq!(cfg.tls.crl_reload_ms, limits::CRL_RELOAD_MS);
            match mode {
                Mode::Listen => {
                    let l = cfg.listen.as_ref().unwrap();
                    assert_eq!(l.bind.port(), limits::LISTEN_PORT);
                    assert_eq!(l.preauth_per_ip, limits::PREAUTH_PER_IP);
                    assert!(cfg.direct_dial.is_none() && cfg.relay.is_none());
                }
                Mode::DirectDial => {
                    let d = cfg.direct_dial.as_ref().unwrap();
                    assert_eq!(d.endpoints.len(), 1);
                    assert_eq!(d.endpoints[0].addr, "10.20.0.15:9729");
                    assert_eq!(d.endpoints[0].principal.to_string(), "wrap://agent/ci-07");
                    assert!(cfg.listen.is_none() && cfg.relay.is_none());
                }
                Mode::Relay => {
                    let r = cfg.relay.as_ref().unwrap();
                    assert_eq!(r.uri.to_string(), "wrap://relay/edge-01");
                    assert!(r.pins.is_empty());
                    assert!(r.countersign);
                    assert_eq!(r.register_ttl_ms, limits::RELAY_REGISTER_TTL_MS);
                    assert!(cfg.listen.is_none() && cfg.direct_dial.is_none());
                }
            }
        }
    }

    #[test]
    fn minimal_file_takes_every_default() {
        let cfg = Config::parse(&minimal("listen", "[listen]")).unwrap();
        assert_eq!(cfg.host.data_dir, PathBuf::from(limits::DEFAULT_DATA_DIR));
        assert_eq!(cfg.listen.unwrap(), ListenCfg::default());
        assert_eq!(cfg.limits, LimitsCfg::default());
        // Not relay mode: relays_ca / root stay absent.
        assert_eq!(cfg.tls.relays_ca, None);
        assert_eq!(cfg.tls.root, None);
        let relay = Config::parse(&minimal(
            "relay",
            "[relay]\naddr = \"r:9728\"\nuri = \"wrap://relay/x\"",
        ))
        .unwrap();
        assert!(relay.tls.relays_ca.is_some());
        assert!(relay.tls.root.is_some());
    }

    #[test]
    fn unknown_keys_are_startup_errors() {
        let bad = [
            "[host]\nmode = \"listen\"\nbogus = 1\n[listen]\n",
            "[host]\nmode = \"listen\"\n[listen]\nport = 1\n",
            "[host]\nmode = \"listen\"\n[listen]\n[tls]\ncrl = 'x'\n",
            "[host]\nmode = \"listen\"\n[listen]\n[limits]\nmax_sessions = 4\n",
            "[host]\nmode = \"listen\"\n[listen]\n[audit]\nx = 1\n",
            "[host]\nmode = \"listen\"\n[listen]\n[service]\nx = 1\n",
            "[host]\nmode = \"listen\"\n[listen]\n[extra]\n",
        ];
        for text in bad {
            assert!(
                matches!(Config::parse(text), Err(ConfigError::Parse(_))),
                "{text}"
            );
        }
        // A missing required key (host.mode) is a parse error too.
        assert!(matches!(
            Config::parse("[host]\n[listen]\n"),
            Err(ConfigError::Parse(_))
        ));
        assert!(matches!(
            Config::parse("[listen]\n"),
            Err(ConfigError::Parse(_))
        ));
    }

    #[test]
    fn mode_and_table_consistency() {
        assert!(matches!(
            Config::parse("[host]\nmode = \"listen\"\n"),
            Err(ConfigError::MissingTable {
                table: "listen",
                ..
            })
        ));
        assert!(matches!(
            Config::parse("[host]\nmode = \"direct_dial\"\n"),
            Err(ConfigError::MissingTable {
                table: "direct_dial",
                ..
            })
        ));
        assert!(matches!(
            Config::parse("[host]\nmode = \"relay\"\n"),
            Err(ConfigError::MissingTable { table: "relay", .. })
        ));
        assert!(matches!(
            Config::parse("[host]\nmode = \"listen\"\n[listen]\n[relay]\naddr=\"a:1\"\nuri=\"wrap://relay/x\"\n"),
            Err(ConfigError::WrongModeTable { table: "relay", expected: Mode::Relay, mode: Mode::Listen })
        ));
        assert!(matches!(
            Config::parse("[host]\nmode = \"relay\"\n[relay]\naddr=\"a:1\"\nuri=\"wrap://relay/x\"\n[listen]\n"),
            Err(ConfigError::WrongModeTable { table: "listen", .. })
        ));
        assert!(matches!(
            Config::parse("[host]\nmode = \"listen\"\n[listen]\n[[direct_dial.endpoints]]\naddr=\"a:1\"\nprincipal=\"wrap://agent/x\"\n"),
            Err(ConfigError::WrongModeTable { table: "direct_dial", .. })
        ));
        assert!(matches!(
            Config::parse("[host]\nmode = \"direct_dial\"\n[direct_dial]\n"),
            Err(ConfigError::Invalid {
                key: "direct_dial.endpoints",
                ..
            })
        ));
        assert!(matches!(
            Config::parse("[host]\nmode = \"direct_dial\"\n[[direct_dial.endpoints]]\naddr=\"a:1\"\nprincipal=\"wrap://host/x\"\n"),
            Err(ConfigError::Invalid { key: "direct_dial.endpoints.principal", .. })
        ));
        assert!(matches!(
            Config::parse(
                "[host]\nmode = \"relay\"\n[relay]\naddr=\"a:1\"\nuri=\"wrap://agent/x\"\n"
            ),
            Err(ConfigError::Invalid {
                key: "relay.uri",
                ..
            })
        ));
        assert!(matches!(
            Config::parse("[host]\nmode = \"relay\"\n[relay]\naddr=\"a:1\"\nuri=\"wrap://relay/x\"\npins=[\"ABC\"]\n"),
            Err(ConfigError::Invalid { key: "relay.pins", .. })
        ));
        let ok = Config::parse(&format!(
            "[host]\nmode = \"relay\"\n[relay]\naddr=\"a:1\"\nuri=\"wrap://relay/x\"\npins=[\"{}\"]\n",
            "a".repeat(64)
        ))
        .unwrap();
        assert_eq!(ok.relay.unwrap().pins.len(), 1);
    }

    #[test]
    fn table_18_ranges_are_enforced() {
        let cases: &[(&str, &str)] = &[
            ("[listen]\nbind = \"0.0.0.0:0\"", "listen.bind port"),
            ("[listen]\npreauth_per_ip = 0", "listen.preauth_per_ip"),
            (
                "[listen]\n[limits]\nmax_total_sessions = 0",
                "limits.max_total_sessions",
            ),
            (
                "[listen]\n[limits]\nmax_total_sessions = 65537",
                "limits.max_total_sessions",
            ),
            ("[listen]\n[limits]\nmax_header = 4095", "limits.max_header"),
            (
                "[listen]\n[limits]\nmax_header = 65537",
                "limits.max_header",
            ),
            (
                "[listen]\n[limits]\nmax_payload = 65535",
                "limits.max_payload",
            ),
            (
                "[listen]\n[limits]\nmax_payload = 1048577",
                "limits.max_payload",
            ),
            (
                "[listen]\n[limits]\noutput_chunk_bytes = 4095",
                "limits.output_chunk_bytes",
            ),
            (
                "[listen]\n[limits]\nring_buffer_bytes = 65535",
                "limits.ring_buffer_bytes",
            ),
            (
                "[listen]\n[limits]\nring_buffer_bytes = 67108865",
                "limits.ring_buffer_bytes",
            ),
            (
                "[listen]\n[limits]\noutput_retention_ms = 59999",
                "limits.output_retention_ms",
            ),
            (
                "[listen]\n[limits]\noutput_retention_ms = 86400001",
                "limits.output_retention_ms",
            ),
            (
                "[listen]\n[limits]\nheartbeat_ms = 999",
                "limits.heartbeat_ms",
            ),
            (
                "[listen]\n[limits]\nheartbeat_ms = 300001",
                "limits.heartbeat_ms",
            ),
            ("[listen]\n[limits]\ngrace_ms = 29999", "limits.grace_ms"),
            ("[listen]\n[limits]\ngrace_ms = 600001", "limits.grace_ms"),
            (
                "[listen]\n[limits]\nkill_grace_ms = 60001",
                "limits.kill_grace_ms",
            ),
            (
                "[listen]\n[limits]\nidle_timeout_ms = 59999",
                "limits.idle_timeout_ms",
            ),
            (
                "[listen]\n[limits]\nwrite_idle_timeout_ms = 59999",
                "limits.write_idle_timeout_ms",
            ),
            (
                "[listen]\n[limits]\nwrite_stall_ms = 4999",
                "limits.write_stall_ms",
            ),
            (
                "[listen]\n[limits]\nhost_op_timeout_ms = 999",
                "limits.host_op_timeout_ms",
            ),
            (
                "[listen]\n[limits]\nhello_deadline_ms = 999",
                "limits.hello_deadline_ms",
            ),
            (
                "[listen]\n[limits]\nhello_deadline_ms = 30001",
                "limits.hello_deadline_ms",
            ),
            (
                "[listen]\n[limits]\ntakeover_cap = 0",
                "limits.takeover_cap",
            ),
            (
                "[listen]\n[limits]\nledger_ttl_ms = 3599999",
                "limits.ledger_ttl_ms",
            ),
            (
                "[listen]\n[limits]\nskew_allowance_ms = 86400001",
                "limits.skew_allowance_ms",
            ),
            (
                "[listen]\n[limits]\nledger_gc_ms = 59999",
                "limits.ledger_gc_ms",
            ),
            (
                "[listen]\n[limits]\nquota_walk_ms = 999",
                "limits.quota_walk_ms",
            ),
            (
                "[listen]\n[limits]\nbackoff_base_ms = 30001",
                "limits.backoff_base_ms",
            ),
            (
                "[listen]\n[tls]\nagent_max_lifetime_days = 0",
                "tls.agent_max_lifetime_days",
            ),
            (
                "[listen]\n[tls]\nagent_max_lifetime_days = 31",
                "tls.agent_max_lifetime_days",
            ),
            (
                "[listen]\n[tls]\nhandshake_timeout_ms = 999",
                "tls.handshake_timeout_ms",
            ),
            (
                "[listen]\n[tls]\nhandshake_timeout_ms = 60001",
                "tls.handshake_timeout_ms",
            ),
            (
                "[listen]\n[tls]\nnotbefore_tolerance_ms = 3600001",
                "tls.notbefore_tolerance_ms",
            ),
            (
                "[listen]\n[tls]\ncrl_reload_ms = 59999",
                "tls.crl_reload_ms",
            ),
            (
                "[listen]\n[audit]\nseal_interval_ms = 9999",
                "audit.seal_interval_ms",
            ),
            (
                "[listen]\n[audit]\nrotate_bytes = 16777215",
                "audit.rotate_bytes",
            ),
            (
                "[listen]\n[audit]\nretention_days = 0",
                "audit.retention_days",
            ),
            (
                "[listen]\n[service]\ndrain_budget_ms = 4999",
                "service.drain_budget_ms",
            ),
            (
                "[listen]\n[service]\ndrain_budget_ms = 30001",
                "service.drain_budget_ms",
            ),
            (
                "[relay]\naddr=\"a:1\"\nuri=\"wrap://relay/x\"\nregister_ttl_ms = 9999",
                "relay.register_ttl_ms",
            ),
            (
                "[relay]\naddr=\"a:1\"\nuri=\"wrap://relay/x\"\nregister_ttl_ms = 120001",
                "relay.register_ttl_ms",
            ),
        ];
        for (table, key) in cases {
            let mode = if table.starts_with("[relay]") {
                "relay"
            } else {
                "listen"
            };
            let text = minimal(mode, table);
            match Config::parse(&text) {
                Err(ConfigError::OutOfRange { key: k, .. }) => assert_eq!(&k, key, "{text}"),
                other => panic!("{text}: expected OutOfRange {key}, got {other:?}"),
            }
        }
        // Boundary values are accepted.
        for table in [
            "[listen]\n[limits]\nmax_header = 4096\nmax_payload = 65536",
            "[listen]\n[limits]\nheartbeat_ms = 300000\ngrace_ms = 30000\nkill_grace_ms = 0",
            "[listen]\n[tls]\nagent_max_lifetime_days = 1\nnotbefore_tolerance_ms = 0\ncrl_this_update_tolerance_ms = 0\ncrl_max_staleness_ms = 0",
            "[listen]\n[tls]\nmin_version = \"1.3\"",
        ] {
            Config::parse(&minimal("listen", table)).unwrap_or_else(|e| panic!("{table}: {e}"));
        }
    }

    #[test]
    fn invalid_enum_values_are_parse_errors() {
        assert!(matches!(
            Config::parse("[host]\nmode = \"tcp\"\n[listen]\n"),
            Err(ConfigError::Parse(_))
        ));
        assert!(matches!(
            Config::parse("[host]\nmode = \"listen\"\n[listen]\n[tls]\nmin_version = \"1.1\"\n"),
            Err(ConfigError::Parse(_))
        ));
        assert!(matches!(
            Config::parse("[host]\nmode = \"listen\"\n[listen]\nbind = \"nonsense\"\n"),
            Err(ConfigError::Parse(_))
        ));
    }

    #[test]
    fn relative_paths_resolve_against_data_dir() {
        let text = "[host]\nmode = \"listen\"\ndata_dir = 'D:\\wrap'\n[listen]\n[tls]\nhost_cert = 'certs\\h.crt'\nhost_key = 'D:\\keys\\h.key'\nagents_crl = 'pki\\agents.crl'\n";
        let cfg = Config::parse(text).unwrap();
        let data_dir = PathBuf::from(r"D:\wrap");
        assert_eq!(
            cfg.tls.host_cert,
            resolve_path(&data_dir, Path::new(r"certs\h.crt"))
        );
        assert_eq!(cfg.tls.host_key, PathBuf::from(r"D:\keys\h.key"));
        assert_eq!(
            cfg.tls.agents_crl,
            Some(resolve_path(&data_dir, Path::new(r"pki\agents.crl")))
        );
        assert_eq!(
            cfg.tls.agents_ca,
            resolve_path(&data_dir, Path::new(DEFAULT_AGENTS_CA))
        );
        #[cfg(not(windows))]
        assert_eq!(cfg.tls.host_cert, PathBuf::from(r"D:\wrap/certs/h.crt"));
        #[cfg(windows)]
        assert_eq!(cfg.tls.host_cert, PathBuf::from(r"D:\wrap\certs\h.crt"));
        // POSIX absolute paths pass through (the Linux test container).
        let posix = Config::parse("[host]\nmode = \"listen\"\ndata_dir = '/tmp/w'\n[listen]\n[tls]\nhost_cert = '/etc/h.crt'\n").unwrap();
        assert_eq!(posix.tls.host_cert, PathBuf::from("/etc/h.crt"));
        assert!(matches!(
            Config::parse("[host]\nmode = \"listen\"\ndata_dir = 'relative'\n[listen]\n"),
            Err(ConfigError::Invalid {
                key: "host.data_dir",
                ..
            })
        ));
    }

    #[test]
    fn load_reports_io_errors() {
        let err = Config::load(Path::new("/definitely/not/here/wrapd.toml")).unwrap_err();
        assert!(matches!(err, ConfigError::Io { .. }));
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("wrapd.toml");
        std::fs::write(&file, Config::example(Mode::Listen)).unwrap();
        let cfg = Config::load(&file).unwrap();
        assert_eq!(cfg.mode(), Mode::Listen);
    }

    #[test]
    fn enroll_table_is_listen_mode_only_and_range_checked() {
        // Absent: disabled with the table-18 defaults.
        let cfg = Config::parse(&minimal("listen", "[listen]")).unwrap();
        assert_eq!(cfg.enroll, EnrollCfg::default());
        assert!(!cfg.enroll.enabled);
        // Enabled in listen mode is fine; the other keys keep their defaults.
        let cfg = Config::parse(&minimal("listen", "[listen]\n[enroll]\nenabled = true")).unwrap();
        assert!(cfg.enroll.enabled);
        assert_eq!(cfg.enroll.max_pending, limits::ENROLL_MAX_PENDING);
        assert_eq!(cfg.enroll.pending_ttl_ms, limits::ENROLL_PENDING_TTL_MS);
        assert_eq!(cfg.enroll.pickup_ttl_ms, limits::ENROLL_PICKUP_TTL_MS);
        // Enabled in relay or direct-dial mode is a startup error (5.10).
        for text in [
            "[host]\nmode = \"relay\"\n[relay]\naddr=\"a:1\"\nuri=\"wrap://relay/x\"\n[enroll]\nenabled = true\n",
            "[host]\nmode = \"direct_dial\"\n[[direct_dial.endpoints]]\naddr=\"a:1\"\nprincipal=\"wrap://agent/x\"\n[enroll]\nenabled = true\n",
        ] {
            assert!(
                matches!(
                    Config::parse(text),
                    Err(ConfigError::Invalid {
                        key: "enroll.enabled",
                        ..
                    })
                ),
                "{text}"
            );
        }
        // A disabled table is allowed in every mode.
        Config::parse(
            "[host]\nmode = \"relay\"\n[relay]\naddr=\"a:1\"\nuri=\"wrap://relay/x\"\n[enroll]\nenabled = false\n",
        )
        .unwrap();
        // Ranges.
        for (table, key) in [
            ("[listen]\n[enroll]\nmax_pending = 0", "enroll.max_pending"),
            (
                "[listen]\n[enroll]\npending_ttl_ms = 9999",
                "enroll.pending_ttl_ms",
            ),
            (
                "[listen]\n[enroll]\npickup_ttl_ms = 1",
                "enroll.pickup_ttl_ms",
            ),
        ] {
            match Config::parse(&minimal("listen", table)) {
                Err(ConfigError::OutOfRange { key: k, .. }) => assert_eq!(k, key, "{table}"),
                other => panic!("{table}: expected OutOfRange {key}, got {other:?}"),
            }
        }
        // Unknown keys are refused like everywhere else.
        assert!(matches!(
            Config::parse(&minimal("listen", "[listen]\n[enroll]\nenable = true")),
            Err(ConfigError::Parse(_))
        ));
    }

    #[test]
    fn fingerprint_and_mode_helpers() {
        assert!(is_fingerprint(&"0".repeat(64)));
        assert!(!is_fingerprint(&"0".repeat(63)));
        assert!(!is_fingerprint(&"A".repeat(64)));
        assert_eq!(Mode::DirectDial.to_string(), "direct_dial");
        assert_eq!(TlsVersion::V1_3.as_str(), "1.3");
    }
}
