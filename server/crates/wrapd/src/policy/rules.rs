//! Resolution of the TOML model into rules (`docs/PROTOCOL.md` 13.3, 13.5, 13.9): the
//! `[defaults]` merge, glob compilation, root canonicalisation through the injected
//! [`RootResolver`], limit clamping, the `service` drop (13.3), the load-time refusal and
//! warnings of 13.5, and the per-rule content digest the live-session re-match of 13.8 uses.

use std::collections::HashSet;
use std::sync::Arc;

use globset::{GlobBuilder, GlobMatcher, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use wrap_proto::canonical::{canonical_json, sha256_hex};
use wrap_proto::limits;
use wrap_proto::messages::{QuotaEnforcement, RunAs, ServiceProfile};

use crate::pathrules::{self, CanonicalRoot, RootResolver};

use super::model::{LimitsToml, PolicyFile, RuleToml};

/// `scratch_quota_mode` (13.3, 12.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum QuotaMode {
    /// Metered and reported, not enforced by the file system. The default.
    #[default]
    Advisory,
    /// Enforced (VHDX, optional).
    Hard,
}

impl From<QuotaMode> for QuotaEnforcement {
    fn from(m: QuotaMode) -> Self {
        match m {
            QuotaMode::Advisory => QuotaEnforcement::Advisory,
            QuotaMode::Hard => QuotaEnforcement::Hard,
        }
    }
}

/// The 16 per-rule limits of 13.3 after the `[defaults]` merge and the table-18 clamp.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    pub cpu_percent: u32,
    pub process_memory_bytes: u64,
    pub job_memory_bytes: u64,
    pub max_processes: u32,
    pub max_running_jobs: u32,
    pub process_cpu_time_ms: u64,
    pub job_cpu_time_ms: u64,
    pub exec_timeout_default_ms: u64,
    pub exec_timeout_max_ms: u64,
    pub session_max_ms: u64,
    pub scratch_quota_bytes: u64,
    pub scratch_quota_mode: QuotaMode,
    pub max_output_bytes: u64,
    pub retention_bytes: u64,
    pub max_inflight: u32,
    pub max_sessions: u32,
}

impl Default for Limits {
    /// The defaults of table 18.
    fn default() -> Self {
        Limits {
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
            scratch_quota_mode: QuotaMode::Advisory,
            max_output_bytes: limits::MAX_OUTPUT_BYTES,
            retention_bytes: limits::RETENTION_BYTES,
            max_inflight: limits::MAX_INFLIGHT,
            max_sessions: limits::MAX_SESSIONS,
        }
    }
}

// Table-18 Min / Max bounds of the policy limits that `wrap_proto::limits` does not name.
const CPU_PERCENT_MAX: u32 = 100;
/// `process_memory_bytes` minimum: 16 MiB.
const PROCESS_MEMORY_BYTES_MIN: u64 = 16 * 1024 * 1024;
/// `job_memory_bytes` minimum: 64 MiB.
const JOB_MEMORY_BYTES_MIN: u64 = 64 * 1024 * 1024;
const MAX_PROCESSES_MAX: u32 = 4_096;
const MAX_RUNNING_JOBS_MAX: u32 = 256;
const MAX_INFLIGHT_MAX: u32 = 64;
const MAX_SESSIONS_MAX: u32 = 1_024;
const CPU_TIME_MS_MIN: u64 = 1_000;
const EXEC_TIMEOUT_MAX_MS_MIN: u64 = 1_000;
const SESSION_MAX_MS_MIN: u64 = 60_000;

/// One `exec_allowlist` entry (13.5).
#[derive(Debug, Clone)]
pub enum AllowEntry {
    /// A literal absolute path in canonical display form (resolved like a root at load).
    Literal(String),
    /// A glob: the compiled matcher (case-insensitive, `*` and `?` never cross a separator) and
    /// the normalised pattern for display (`hello.policy.exec_allowlist`).
    Glob(GlobMatcher, String),
}

impl AllowEntry {
    /// The display form reported in `hello.policy.exec_allowlist`.
    pub fn display(&self) -> &str {
        match self {
            AllowEntry::Literal(s) | AllowEntry::Glob(_, s) => s,
        }
    }

    /// Whether `canonical_display` (13.4 step 3 form) matches this entry: literal entries
    /// compare case-insensitively, globs match case-insensitively with `*`/`?` confined to one
    /// path component.
    pub fn matches(&self, canonical_display: &str) -> bool {
        match self {
            AllowEntry::Literal(lit) => fold(lit) == fold(canonical_display),
            AllowEntry::Glob(m, _) => m.is_match(slashed(canonical_display)),
        }
    }
}

/// A resolved `[[rule]]` (13.3).
#[derive(Debug)]
pub struct Rule {
    /// The principal glob as written.
    pub principal: String,
    /// Compiled principal glob (`*` never crosses `/`, case-sensitive).
    pub principal_glob: GlobMatcher,
    /// Pin set, lowercase hex; empty = no pin.
    pub pin: Vec<String>,
    pub allowed_verbs: HashSet<String>,
    pub exec_allowlist: Vec<AllowEntry>,
    pub read_roots: Vec<CanonicalRoot>,
    pub write_roots: Vec<CanonicalRoot>,
    /// Compiled `env_allow` globs (case-insensitive).
    pub env_allow: GlobSet,
    /// The `env_allow` patterns as written (for the content digest).
    pub env_allow_patterns: Vec<String>,
    /// Upper-cased literal protected names a request may set (13.6).
    pub env_allow_dangerous: HashSet<String>,
    /// After the `service` drop of 13.3; before the profile intersection.
    pub run_as_allowed: Vec<RunAs>,
    pub default_run_as: RunAs,
    pub elevation_allowed: bool,
    pub process_scope_all: bool,
    pub kill_outside_session: bool,
    pub cmdline_in_list: bool,
    pub limits: Limits,
    pub redact: Vec<regex::Regex>,
    pub capture_output: bool,
    /// Position in the file (0-based), for messages.
    pub index: usize,
    /// SHA-256 of the canonical content of the rule (13.8: a live session is closed when the
    /// rule it now matches has a different digest from the one it was admitted under).
    pub content_digest: String,
}

impl Rule {
    /// Whether `uri` (the `wrap://agent/<name>` string) matches this rule's principal glob.
    pub fn matches_principal(&self, uri: &str) -> bool {
        self.principal_glob.is_match(uri)
    }
}

/// A loaded policy file (13.1, 13.9).
#[derive(Debug)]
pub struct Policy {
    /// Lowercase hex SHA-256 of the exact file bytes (13.9).
    pub digest: String,
    /// Rules in file order.
    pub rules: Vec<Arc<Rule>>,
    /// Load-time warnings (13.3, 13.5) reported in the `policy_load` record.
    pub warnings: Vec<String>,
}

/// The effective rule of a session (13.3, 16.2): `run_as_allowed`, `elevation_allowed` and
/// `default_run_as` intersected with what the service profile can provide.
#[derive(Debug, Clone)]
pub struct EffectiveRule {
    pub rule: Arc<Rule>,
    /// The digest of the policy file the rule came from (13.8).
    pub policy_digest: String,
    pub run_as_allowed: Vec<RunAs>,
    pub elevation_allowed: bool,
    pub default_run_as: RunAs,
}

/// Why a policy file was refused (13.8: the last-known-good policy stays in force).
#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    /// The file could not be read.
    #[error("cannot read policy file: {0}")]
    Io(#[from] std::io::Error),
    /// TOML syntax error, unknown key or wrong type.
    #[error("policy.toml: {0}")]
    Parse(String),
    /// `[defaults]` is invalid.
    #[error("policy.toml [defaults]: {0}")]
    Defaults(String),
    /// A rule is invalid or refused (13.5).
    #[error("policy.toml rule {index} ({principal}): {reason}")]
    Rule {
        /// 0-based position of the rule.
        index: usize,
        /// The rule's principal glob.
        principal: String,
        /// What is wrong.
        reason: String,
    },
}

/// The ten verbs of section 9, in the order `hello.policy.allowed_verbs` lists them.
pub const VERBS: &[&str] = &[
    "hello",
    "execute",
    "stream_output",
    "write_stdin",
    "read_file",
    "write_file",
    "list_processes",
    "kill_process",
    "heartbeat",
    "goodbye",
];

/// The protected environment names of 13.6, upper-cased.
pub const PROTECTED_ENV: &[&str] = &[
    "PATH",
    "PATHEXT",
    "COMSPEC",
    "SYSTEMROOT",
    "WINDIR",
    "PSMODULEPATH",
    "TEMP",
    "TMP",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMDATA",
    "WRAP_SID",
    "WRAP_JOB_ID",
    "WRAP_SCRATCH",
];

/// Shells and interpreters whose presence in an allowlist warns at load (13.5); `python*.exe`
/// is matched by prefix.
const SHELL_NAMES: &[&str] = &[
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "node.exe",
    "msiexec.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "mshta.exe",
];

/// The default `env_allow` of 13.3.
pub const DEFAULT_ENV_ALLOW: &[&str] = &["WRAP_*"];

/// Whether `name` is in the protected set of 13.6 (case-insensitive).
pub fn is_protected_env(name: &str) -> bool {
    let upper = name.to_uppercase();
    PROTECTED_ENV.contains(&upper.as_str())
}

/// Whether a file name is a shell or interpreter of 13.5 (case-insensitive).
pub fn is_shell_name(file_name: &str) -> bool {
    let lower = file_name.to_lowercase();
    SHELL_NAMES.contains(&lower.as_str())
        || (lower.starts_with("python") && lower.ends_with(".exe"))
}

fn fold(s: &str) -> String {
    s.replace('/', "\\").to_uppercase()
}

fn slashed(s: &str) -> String {
    s.replace('\\', "/")
}

/// The final component of a display path (after the last separator).
pub fn file_name_of(display: &str) -> &str {
    display.rsplit(['\\', '/']).next().unwrap_or(display)
}

/// The parent directory of a display path (`C:\x\y.exe` -> `C:\x`, `C:\y.exe` -> `C:\`).
pub fn parent_dir(display: &str) -> String {
    match display.rfind(['\\', '/']) {
        Some(2) if display.as_bytes().get(1) == Some(&b':') => display[..3].to_owned(),
        Some(i) => display[..i].to_owned(),
        None => display.to_owned(),
    }
}

fn is_glob(s: &str) -> bool {
    s.contains(['*', '?'])
}

/// What a rule is built with.
pub(crate) struct BuildCtx<'a> {
    pub profile: ServiceProfile,
    pub allow_service_run_as: bool,
    pub resolver: &'a dyn RootResolver,
    /// The scratch root (`<data_dir>\sessions`), for the 13.5 refusal; `None` skips that check.
    pub scratch_root: Option<&'a CanonicalRoot>,
}

/// Parses and resolves the bytes of a `policy.toml` (13.1–13.5, 13.9).
pub(crate) fn build_policy(bytes: &[u8], ctx: &BuildCtx<'_>) -> Result<Policy, PolicyError> {
    let digest = sha256_hex(bytes);
    let text =
        std::str::from_utf8(bytes).map_err(|e| PolicyError::Parse(format!("not UTF-8: {e}")))?;
    let file: PolicyFile = toml::from_str(text).map_err(|e| PolicyError::Parse(e.to_string()))?;
    let mut warnings = Vec::new();
    validate_defaults(&file)?;
    let mut rules = Vec::with_capacity(file.rules.len());
    for (index, raw) in file.rules.iter().enumerate() {
        let rule = build_rule(index, raw, &file, ctx, &mut warnings)?;
        rules.push(Arc::new(rule));
    }
    Ok(Policy {
        digest,
        rules,
        warnings,
    })
}

/// Builds `text` as the host would load it (13.1–13.5), with the lexical resolver, for a
/// policy file that is about to be written by `wrapd pair approve` (5.10): the same refusals as
/// the hot reload of 13.8, so an approval never leaves a file the host refuses. `scratch_root`
/// is `<data_dir>\sessions` (skipped when it is not a drive-letter path). Returns the load-time
/// warnings.
pub(crate) fn check_policy_text(
    text: &str,
    profile: ServiceProfile,
    allow_service_run_as: bool,
    scratch_root: Option<&str>,
) -> Result<Vec<String>, String> {
    let scratch = scratch_root.and_then(|s| pathrules::LexicalResolver.resolve(s).ok());
    let ctx = BuildCtx {
        profile,
        allow_service_run_as,
        resolver: &pathrules::LexicalResolver,
        scratch_root: scratch.as_ref(),
    };
    build_policy(text.as_bytes(), &ctx)
        .map(|p| p.warnings)
        .map_err(|e| e.to_string())
}

/// Parses the text of a rule block as `wrapd pair` writes it (5.10): a TOML document holding
/// exactly one `[[rule]]` with the fields of 13.3 and nothing else. Returns the rule's
/// `principal`.
pub(crate) fn check_rule_text(text: &str) -> Result<String, String> {
    let file: PolicyFile = toml::from_str(text).map_err(|e| e.to_string())?;
    match file.rules.as_slice() {
        [one] => Ok(one.principal.clone()),
        [] => Err("no [[rule]] table".to_owned()),
        _ => Err("more than one [[rule]] table".to_owned()),
    }
}

/// The `principal` globs of every `[[rule]]` in `text`, in file order, that match `uri`
/// (5.10: first match wins, so an earlier match hides a rule added after it). Unparseable text
/// yields no matches.
pub(crate) fn principals_matching(text: &str, uri: &str) -> Vec<String> {
    let Ok(file) = toml::from_str::<PolicyFile>(text) else {
        return Vec::new();
    };
    file.rules
        .iter()
        .filter(|r| principal_glob(&r.principal).is_ok_and(|g| g.is_match(uri)))
        .map(|r| r.principal.clone())
        .collect()
}

fn validate_defaults(file: &PolicyFile) -> Result<(), PolicyError> {
    if let Some(patterns) = &file.defaults.env_allow {
        compile_env_allow(patterns).map_err(PolicyError::Defaults)?;
    }
    if let Some(names) = &file.defaults.env_allow_dangerous {
        dangerous_set(names).map_err(PolicyError::Defaults)?;
    }
    Ok(())
}

fn compile_env_allow(patterns: &[String]) -> Result<GlobSet, String> {
    let mut b = GlobSetBuilder::new();
    for p in patterns {
        let g = GlobBuilder::new(p)
            .case_insensitive(true)
            .literal_separator(false)
            .backslash_escape(false)
            .build()
            .map_err(|e| format!("env_allow pattern {p:?}: {e}"))?;
        b.add(g);
    }
    b.build().map_err(|e| format!("env_allow: {e}"))
}

fn dangerous_set(names: &[String]) -> Result<HashSet<String>, String> {
    let mut set = HashSet::new();
    for n in names {
        if is_glob(n) {
            return Err(format!(
                "env_allow_dangerous entry {n:?} must be a literal name, not a glob"
            ));
        }
        if !is_protected_env(n) {
            return Err(format!(
                "env_allow_dangerous entry {n:?} is not in the protected set of 13.6"
            ));
        }
        set.insert(n.to_uppercase());
    }
    Ok(set)
}

pub(crate) fn principal_glob(pattern: &str) -> Result<GlobMatcher, String> {
    if pattern.is_empty() {
        return Err("principal must not be empty".to_owned());
    }
    GlobBuilder::new(pattern)
        .literal_separator(true)
        .case_insensitive(false)
        .backslash_escape(false)
        .build()
        .map(|g| g.compile_matcher())
        .map_err(|e| format!("principal glob {pattern:?}: {e}"))
}

/// Resolves a root through the resolver; a resolver failure (the directory does not exist yet,
/// for instance) falls back to the lexical form with a warning, which is still safe: a kernel
/// final path can only equal the lexical form when the directory exists under that exact name.
fn resolve_root(
    what: &str,
    root: &str,
    ctx: &BuildCtx<'_>,
    warnings: &mut Vec<String>,
    rule_tag: &str,
) -> Result<CanonicalRoot, String> {
    let lexical = pathrules::LexicalResolver
        .resolve(root)
        .map_err(|e| format!("{what} {root:?}: {e}"))?;
    match ctx.resolver.resolve(root) {
        Ok(r) => Ok(r),
        Err(e) => {
            warnings.push(format!(
                "{rule_tag}: {what} {root:?} could not be canonicalised ({e}); using its lexical form"
            ));
            Ok(lexical)
        }
    }
}

fn allow_glob(pattern: &str) -> Result<AllowEntry, String> {
    if pattern.contains("**") {
        return Err(format!(
            "exec_allowlist glob {pattern:?}: recursive globs (**) are not allowed (13.5)"
        ));
    }
    let display = pathrules::syntactic_check(pattern)
        .map_err(|e| format!("exec_allowlist glob {pattern:?}: {}", e.message))?;
    let matcher = GlobBuilder::new(&slashed(&display))
        .literal_separator(true)
        .case_insensitive(true)
        .backslash_escape(false)
        .build()
        .map_err(|e| format!("exec_allowlist glob {pattern:?}: {e}"))?
        .compile_matcher();
    Ok(AllowEntry::Glob(matcher, display))
}

/// The directory part of a glob pattern before its first wildcard component (13.5).
pub fn glob_base_dir(display_pattern: &str) -> String {
    let mut base = String::new();
    for (i, comp) in display_pattern.split('\\').enumerate() {
        if i > 0 && is_glob(comp) {
            break;
        }
        if i > 0 {
            base.push('\\');
        }
        base.push_str(comp);
    }
    if base.len() == 2 {
        base.push('\\');
    }
    base
}

fn build_rule(
    index: usize,
    raw: &RuleToml,
    file: &PolicyFile,
    ctx: &BuildCtx<'_>,
    warnings: &mut Vec<String>,
) -> Result<Rule, PolicyError> {
    let rule_tag = format!("rule {index} ({})", raw.principal);
    let fail = |reason: String| PolicyError::Rule {
        index,
        principal: raw.principal.clone(),
        reason,
    };

    let principal_glob = principal_glob(&raw.principal).map_err(fail)?;

    let mut pin = Vec::with_capacity(raw.pin.len());
    for p in &raw.pin {
        let lower = p.to_lowercase();
        if !crate::config::is_fingerprint(&lower) {
            return Err(fail(format!(
                "pin {p:?} is not a 64-character hex fingerprint"
            )));
        }
        if !pin.contains(&lower) {
            pin.push(lower);
        }
    }

    let mut allowed_verbs = HashSet::new();
    for v in &raw.allowed_verbs {
        if !VERBS.contains(&v.as_str()) {
            warnings.push(format!(
                "{rule_tag}: allowed_verbs names unknown verb {v:?}"
            ));
        }
        allowed_verbs.insert(v.clone());
    }

    let mut read_roots = Vec::new();
    for r in &raw.read_roots {
        read_roots
            .push(resolve_root("read_roots entry", r, ctx, warnings, &rule_tag).map_err(fail)?);
    }
    let mut write_roots = Vec::new();
    for r in &raw.write_roots {
        write_roots
            .push(resolve_root("write_roots entry", r, ctx, warnings, &rule_tag).map_err(fail)?);
    }

    let mut exec_allowlist = Vec::with_capacity(raw.exec_allowlist.len());
    for entry in &raw.exec_allowlist {
        let built = if is_glob(entry) {
            allow_glob(entry).map_err(fail)?
        } else {
            AllowEntry::Literal(
                resolve_root("exec_allowlist entry", entry, ctx, warnings, &rule_tag)
                    .map_err(fail)?
                    .display,
            )
        };
        // 13.5 load-time refusal: the entry (or the glob's base directory) under a write root
        // or under the scratch root.
        let base = match &built {
            AllowEntry::Literal(s) => s.clone(),
            AllowEntry::Glob(_, s) => glob_base_dir(s),
        };
        if let Some(root) = write_roots.iter().find(|r| pathrules::is_under(&base, r)) {
            return Err(fail(format!(
                "exec_allowlist entry {entry:?} lies under write root {:?} (13.5)",
                root.display
            )));
        }
        if let Some(scratch) = ctx.scratch_root {
            if pathrules::is_under(&base, scratch) {
                return Err(fail(format!(
                    "exec_allowlist entry {entry:?} lies under the scratch root {:?} (13.5)",
                    scratch.display
                )));
            }
        }
        let name = file_name_of(built.display());
        if is_shell_name(name) {
            warnings.push(format!(
                "{rule_tag}: exec_allowlist names the shell or interpreter {name:?}, which grants unrestricted execution (13.5)"
            ));
        }
        exec_allowlist.push(built);
    }

    let env_allow_patterns: Vec<String> = raw
        .env_allow
        .clone()
        .or_else(|| file.defaults.env_allow.clone())
        .unwrap_or_else(|| DEFAULT_ENV_ALLOW.iter().map(|s| (*s).to_owned()).collect());
    let env_allow = compile_env_allow(&env_allow_patterns).map_err(fail)?;
    let dangerous_names: Vec<String> = raw
        .env_allow_dangerous
        .clone()
        .or_else(|| file.defaults.env_allow_dangerous.clone())
        .unwrap_or_default();
    let env_allow_dangerous = dangerous_set(&dangerous_names).map_err(fail)?;
    let mut dangerous_sorted: Vec<&String> = env_allow_dangerous.iter().collect();
    dangerous_sorted.sort();
    for n in dangerous_sorted {
        warnings.push(format!(
            "{rule_tag}: env_allow_dangerous permits the protected variable {n} (13.3)"
        ));
    }

    let default_run_as_set: Vec<RunAs> = match ctx.profile {
        ServiceProfile::System => vec![RunAs::Runner],
        ServiceProfile::Virtual => vec![RunAs::Restricted],
    };
    let mut run_as_allowed: Vec<RunAs> = Vec::new();
    match &raw.run_as_allowed {
        Some(list) => {
            for s in list {
                let r: RunAs = s.parse().map_err(|_| {
                    fail(format!("run_as_allowed entry {s:?} is not a run_as value"))
                })?;
                if !run_as_allowed.contains(&r) {
                    run_as_allowed.push(r);
                }
            }
        }
        None => run_as_allowed = default_run_as_set.clone(),
    }
    if run_as_allowed.contains(&RunAs::Service) && !ctx.allow_service_run_as {
        run_as_allowed.retain(|r| *r != RunAs::Service);
        warnings.push(format!(
            "{rule_tag}: run_as \"service\" dropped because service.allow_service_run_as is false (13.3, 16.2)"
        ));
    }
    let first_or_profile_default = |warnings: &mut Vec<String>| match run_as_allowed.first() {
        Some(r) => r.clone(),
        None => {
            warnings.push(format!(
                "{rule_tag}: run_as_allowed is empty; execute is impossible for this rule"
            ));
            default_run_as_set[0].clone()
        }
    };
    let default_run_as = match &raw.default_run_as {
        Some(s) => {
            let r: RunAs = s
                .parse()
                .map_err(|_| fail(format!("default_run_as {s:?} is not a run_as value")))?;
            if r == RunAs::Service && !ctx.allow_service_run_as {
                // Dropped above with its own warning; fall back like an omitted default.
                first_or_profile_default(warnings)
            } else if !run_as_allowed.contains(&r) {
                return Err(fail(format!(
                    "default_run_as {s:?} is not in the effective run_as_allowed"
                )));
            } else {
                r
            }
        }
        None => first_or_profile_default(warnings),
    };

    // 13.5 / 16.3 warnings that need Win32 knowledge, through the resolver's optional hooks.
    for entry in &exec_allowlist {
        let dir = match entry {
            AllowEntry::Literal(s) => parent_dir(s),
            AllowEntry::Glob(_, s) => glob_base_dir(s),
        };
        for who in ctx.resolver.writable_by(&dir, &run_as_allowed) {
            warnings.push(format!(
                "{rule_tag}: allowlisted directory {dir:?} is writable by run_as {who} (13.5)"
            ));
        }
    }
    for r in &run_as_allowed {
        if let RunAs::User(name) = r {
            if ctx.resolver.lacks_batch_logon_right(name) {
                warnings.push(format!(
                    "{rule_tag}: run_as user:{name} lacks SeBatchLogonRight; its logons will fail (16.3)"
                ));
            }
        }
    }

    let limits = resolve_limits(
        &file.defaults.limits(),
        raw.limits.as_ref(),
        warnings,
        &rule_tag,
    );

    let (redact, capture_output) = match &raw.audit {
        Some(a) => {
            let mut redact = Vec::with_capacity(a.redact_patterns.len());
            for p in &a.redact_patterns {
                redact.push(
                    regex::Regex::new(p)
                        .map_err(|e| fail(format!("audit.redact_patterns entry {p:?}: {e}")))?,
                );
            }
            if a.capture_output {
                warnings.push(format!(
                    "{rule_tag}: audit.capture_output is on; output bytes are stored in the audit capture directory (13.3, 15.9)"
                ));
            }
            (redact, a.capture_output)
        }
        None => (Vec::new(), false),
    };

    let content_digest = content_digest(
        raw,
        &pin,
        &allowed_verbs,
        &exec_allowlist,
        &read_roots,
        &write_roots,
        &env_allow_patterns,
        &env_allow_dangerous,
        &run_as_allowed,
        &default_run_as,
        &limits,
        &redact,
        capture_output,
    );

    Ok(Rule {
        principal: raw.principal.clone(),
        principal_glob,
        pin,
        allowed_verbs,
        exec_allowlist,
        read_roots,
        write_roots,
        env_allow,
        env_allow_patterns,
        env_allow_dangerous,
        run_as_allowed,
        default_run_as,
        elevation_allowed: raw.elevation_allowed,
        process_scope_all: raw.process_scope_all,
        kill_outside_session: raw.kill_outside_session,
        cmdline_in_list: raw.cmdline_in_list,
        limits,
        redact,
        capture_output,
        index,
        content_digest,
    })
}

#[derive(Serialize)]
struct RuleCanon<'a> {
    principal: &'a str,
    pin: Vec<&'a str>,
    allowed_verbs: Vec<&'a str>,
    exec_allowlist: Vec<&'a str>,
    read_roots: Vec<&'a str>,
    write_roots: Vec<&'a str>,
    env_allow: &'a [String],
    env_allow_dangerous: Vec<&'a str>,
    run_as_allowed: Vec<String>,
    default_run_as: String,
    elevation_allowed: bool,
    process_scope_all: bool,
    kill_outside_session: bool,
    cmdline_in_list: bool,
    limits: &'a Limits,
    redact: Vec<&'a str>,
    capture_output: bool,
}

#[allow(clippy::too_many_arguments)]
fn content_digest(
    raw: &RuleToml,
    pin: &[String],
    allowed_verbs: &HashSet<String>,
    exec_allowlist: &[AllowEntry],
    read_roots: &[CanonicalRoot],
    write_roots: &[CanonicalRoot],
    env_allow: &[String],
    env_allow_dangerous: &HashSet<String>,
    run_as_allowed: &[RunAs],
    default_run_as: &RunAs,
    limits: &Limits,
    redact: &[regex::Regex],
    capture_output: bool,
) -> String {
    let mut verbs: Vec<&str> = allowed_verbs.iter().map(String::as_str).collect();
    verbs.sort_unstable();
    let mut pins: Vec<&str> = pin.iter().map(String::as_str).collect();
    pins.sort_unstable();
    let mut dangerous: Vec<&str> = env_allow_dangerous.iter().map(String::as_str).collect();
    dangerous.sort_unstable();
    let canon = RuleCanon {
        principal: &raw.principal,
        pin: pins,
        allowed_verbs: verbs,
        exec_allowlist: exec_allowlist.iter().map(AllowEntry::display).collect(),
        read_roots: read_roots.iter().map(|r| r.display.as_str()).collect(),
        write_roots: write_roots.iter().map(|r| r.display.as_str()).collect(),
        env_allow,
        env_allow_dangerous: dangerous,
        run_as_allowed: run_as_allowed.iter().map(ToString::to_string).collect(),
        default_run_as: default_run_as.to_string(),
        elevation_allowed: raw.elevation_allowed,
        process_scope_all: raw.process_scope_all,
        kill_outside_session: raw.kill_outside_session,
        cmdline_in_list: raw.cmdline_in_list,
        limits,
        redact: redact.iter().map(regex::Regex::as_str).collect(),
        capture_output,
    };
    // Serialising a struct of plain strings, bools and integers cannot fail.
    let value = serde_json::to_value(&canon).unwrap_or(serde_json::Value::Null);
    sha256_hex(&canonical_json(&value))
}

fn clamp<T: PartialOrd + Copy + std::fmt::Display>(
    key: &str,
    value: T,
    min: T,
    max: Option<T>,
    warnings: &mut Vec<String>,
    rule_tag: &str,
) -> T {
    if value < min {
        warnings.push(format!(
            "{rule_tag}: limits.{key} = {value} raised to the minimum {min}"
        ));
        return min;
    }
    if let Some(m) = max {
        if value > m {
            warnings.push(format!(
                "{rule_tag}: limits.{key} = {value} clamped to the maximum {m}"
            ));
            return m;
        }
    }
    value
}

/// `[rule.limits]` over `[defaults]` over table 18, then clamped to the Min / Max column (13.3:
/// "values above a host maximum are clamped and the clamp is logged").
fn resolve_limits(
    defaults: &LimitsToml,
    rule: Option<&LimitsToml>,
    warnings: &mut Vec<String>,
    rule_tag: &str,
) -> Limits {
    let d = Limits::default();
    macro_rules! pick {
        ($field:ident) => {
            rule.and_then(|r| r.$field)
                .or(defaults.$field)
                .unwrap_or(d.$field)
        };
    }
    let exec_timeout_max_ms = clamp(
        "exec_timeout_max_ms",
        pick!(exec_timeout_max_ms),
        EXEC_TIMEOUT_MAX_MS_MIN,
        None,
        warnings,
        rule_tag,
    );
    Limits {
        cpu_percent: clamp(
            "cpu_percent",
            pick!(cpu_percent),
            1,
            Some(CPU_PERCENT_MAX),
            warnings,
            rule_tag,
        ),
        process_memory_bytes: clamp(
            "process_memory_bytes",
            pick!(process_memory_bytes),
            PROCESS_MEMORY_BYTES_MIN,
            None,
            warnings,
            rule_tag,
        ),
        job_memory_bytes: clamp(
            "job_memory_bytes",
            pick!(job_memory_bytes),
            JOB_MEMORY_BYTES_MIN,
            None,
            warnings,
            rule_tag,
        ),
        max_processes: clamp(
            "max_processes",
            pick!(max_processes),
            1,
            Some(MAX_PROCESSES_MAX),
            warnings,
            rule_tag,
        ),
        max_running_jobs: clamp(
            "max_running_jobs",
            pick!(max_running_jobs),
            1,
            Some(MAX_RUNNING_JOBS_MAX),
            warnings,
            rule_tag,
        ),
        process_cpu_time_ms: clamp(
            "process_cpu_time_ms",
            pick!(process_cpu_time_ms),
            CPU_TIME_MS_MIN,
            None,
            warnings,
            rule_tag,
        ),
        job_cpu_time_ms: clamp(
            "job_cpu_time_ms",
            pick!(job_cpu_time_ms),
            CPU_TIME_MS_MIN,
            None,
            warnings,
            rule_tag,
        ),
        exec_timeout_default_ms: clamp(
            "exec_timeout_default_ms",
            pick!(exec_timeout_default_ms),
            1,
            Some(exec_timeout_max_ms),
            warnings,
            rule_tag,
        ),
        exec_timeout_max_ms,
        session_max_ms: clamp(
            "session_max_ms",
            pick!(session_max_ms),
            SESSION_MAX_MS_MIN,
            None,
            warnings,
            rule_tag,
        ),
        scratch_quota_bytes: pick!(scratch_quota_bytes),
        scratch_quota_mode: pick!(scratch_quota_mode),
        max_output_bytes: clamp(
            "max_output_bytes",
            pick!(max_output_bytes),
            0,
            Some(limits::MAX_OUTPUT_BYTES_MAX),
            warnings,
            rule_tag,
        ),
        retention_bytes: pick!(retention_bytes),
        max_inflight: clamp(
            "max_inflight",
            pick!(max_inflight),
            1,
            Some(MAX_INFLIGHT_MAX),
            warnings,
            rule_tag,
        ),
        max_sessions: clamp(
            "max_sessions",
            pick!(max_sessions),
            1,
            Some(MAX_SESSIONS_MAX),
            warnings,
            rule_tag,
        ),
    }
}

/// Intersects a rule with what the service profile can provide (13.3, 16.2): under `virtual`
/// only `restricted` and `service` remain and elevation is never available.
pub fn effective_rule(
    rule: &Arc<Rule>,
    policy_digest: &str,
    profile: ServiceProfile,
) -> EffectiveRule {
    let run_as_allowed: Vec<RunAs> = match profile {
        ServiceProfile::System => rule.run_as_allowed.clone(),
        ServiceProfile::Virtual => rule
            .run_as_allowed
            .iter()
            .filter(|r| matches!(r, RunAs::Restricted | RunAs::Service))
            .cloned()
            .collect(),
    };
    // 13.7: elevation needs the `system` profile and a `user:<name>` run-as to elevate.
    let elevation_allowed = rule.elevation_allowed
        && profile == ServiceProfile::System
        && run_as_allowed.iter().any(|r| matches!(r, RunAs::User(_)));
    let default_run_as = if run_as_allowed.contains(&rule.default_run_as) {
        rule.default_run_as.clone()
    } else {
        run_as_allowed
            .first()
            .cloned()
            .unwrap_or_else(|| rule.default_run_as.clone())
    };
    EffectiveRule {
        rule: Arc::clone(rule),
        policy_digest: policy_digest.to_owned(),
        run_as_allowed,
        elevation_allowed,
        default_run_as,
    }
}
