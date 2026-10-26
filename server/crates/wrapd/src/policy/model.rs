//! The TOML model of `policy.toml` (`docs/PROTOCOL.md` 13.2, 13.3), exactly as the file is
//! written: every table denies unknown fields so that a typo can never silently widen or narrow a
//! rule. The `[defaults]` table carries the limit fields plus `env_allow` /
//! `env_allow_dangerous`; each `[[rule]]` carries the fields of the 13.3 table with optional
//! `[rule.limits]` and `[rule.audit]` sub-tables. Resolution into a [`super::Rule`] happens in
//! `rules.rs`.

use serde::Deserialize;

use super::QuotaMode;

/// The whole file: `[defaults]` and the ordered `[[rule]]` tables (13.2).
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub(crate) struct PolicyFile {
    /// `[defaults]`: applied to any field a matched rule omits.
    pub defaults: DefaultsToml,
    /// `[[rule]]` in file order (first match wins).
    #[serde(rename = "rule")]
    pub rules: Vec<RuleToml>,
}

/// The 16 limit fields of 13.3, each optional (`[defaults]` and `[rule.limits]` share them).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub(crate) struct LimitsToml {
    pub cpu_percent: Option<u32>,
    pub process_memory_bytes: Option<u64>,
    pub job_memory_bytes: Option<u64>,
    pub max_processes: Option<u32>,
    pub max_running_jobs: Option<u32>,
    pub process_cpu_time_ms: Option<u64>,
    pub job_cpu_time_ms: Option<u64>,
    pub exec_timeout_default_ms: Option<u64>,
    pub exec_timeout_max_ms: Option<u64>,
    pub session_max_ms: Option<u64>,
    pub scratch_quota_bytes: Option<u64>,
    pub scratch_quota_mode: Option<QuotaMode>,
    pub max_output_bytes: Option<u64>,
    pub retention_bytes: Option<u64>,
    pub max_inflight: Option<u32>,
    pub max_sessions: Option<u32>,
}

/// `[defaults]` (13.2): the limit fields plus the two environment lists.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub(crate) struct DefaultsToml {
    pub cpu_percent: Option<u32>,
    pub process_memory_bytes: Option<u64>,
    pub job_memory_bytes: Option<u64>,
    pub max_processes: Option<u32>,
    pub max_running_jobs: Option<u32>,
    pub process_cpu_time_ms: Option<u64>,
    pub job_cpu_time_ms: Option<u64>,
    pub exec_timeout_default_ms: Option<u64>,
    pub exec_timeout_max_ms: Option<u64>,
    pub session_max_ms: Option<u64>,
    pub scratch_quota_bytes: Option<u64>,
    pub scratch_quota_mode: Option<QuotaMode>,
    pub max_output_bytes: Option<u64>,
    pub retention_bytes: Option<u64>,
    pub max_inflight: Option<u32>,
    pub max_sessions: Option<u32>,
    pub env_allow: Option<Vec<String>>,
    pub env_allow_dangerous: Option<Vec<String>>,
}

impl DefaultsToml {
    /// The limit part of `[defaults]` as a [`LimitsToml`].
    pub(crate) fn limits(&self) -> LimitsToml {
        LimitsToml {
            cpu_percent: self.cpu_percent,
            process_memory_bytes: self.process_memory_bytes,
            job_memory_bytes: self.job_memory_bytes,
            max_processes: self.max_processes,
            max_running_jobs: self.max_running_jobs,
            process_cpu_time_ms: self.process_cpu_time_ms,
            job_cpu_time_ms: self.job_cpu_time_ms,
            exec_timeout_default_ms: self.exec_timeout_default_ms,
            exec_timeout_max_ms: self.exec_timeout_max_ms,
            session_max_ms: self.session_max_ms,
            scratch_quota_bytes: self.scratch_quota_bytes,
            scratch_quota_mode: self.scratch_quota_mode,
            max_output_bytes: self.max_output_bytes,
            retention_bytes: self.retention_bytes,
            max_inflight: self.max_inflight,
            max_sessions: self.max_sessions,
        }
    }
}

/// One `[[rule]]` table (13.3).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RuleToml {
    /// Glob on the agent SAN URI; required.
    pub principal: String,
    /// Optional set of certificate fingerprints (64 hex).
    #[serde(default)]
    pub pin: Vec<String>,
    /// Verbs the principal may use.
    #[serde(default)]
    pub allowed_verbs: Vec<String>,
    /// Absolute paths or globs (13.5).
    #[serde(default)]
    pub exec_allowlist: Vec<String>,
    /// Absolute directory prefixes for `read_file` and `cwd`.
    #[serde(default)]
    pub read_roots: Vec<String>,
    /// Absolute directory prefixes for `write_file` targets and `cwd`.
    #[serde(default)]
    pub write_roots: Vec<String>,
    /// Globs on environment variable names; default from `[defaults]` or `["WRAP_*"]`.
    #[serde(default)]
    pub env_allow: Option<Vec<String>>,
    /// Literal protected names a request may set; default from `[defaults]` or `[]`.
    #[serde(default)]
    pub env_allow_dangerous: Option<Vec<String>>,
    /// Permitted `run_as` values; default per profile (13.3).
    #[serde(default)]
    pub run_as_allowed: Option<Vec<String>>,
    /// Used when `execute` omits `run_as`; default the first of `run_as_allowed`.
    #[serde(default)]
    pub default_run_as: Option<String>,
    #[serde(default)]
    pub elevation_allowed: bool,
    #[serde(default)]
    pub process_scope_all: bool,
    #[serde(default)]
    pub kill_outside_session: bool,
    #[serde(default)]
    pub cmdline_in_list: bool,
    /// `[rule.limits]`: per-rule overrides of `[defaults]`.
    #[serde(default)]
    pub limits: Option<LimitsToml>,
    /// `[rule.audit]`.
    #[serde(default)]
    pub audit: Option<AuditToml>,
}

/// `[rule.audit]` (13.3).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub(crate) struct AuditToml {
    /// Regexes; matching argv tokens are replaced by `[redacted:sha256:<hex>]` (15.5).
    pub redact_patterns: Vec<String>,
    /// Whether output bytes are additionally written to the audit capture directory (15.9).
    pub capture_output: bool,
}
