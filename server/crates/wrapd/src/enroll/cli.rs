//! `wrapd pair` (PROTOCOL.md 5.10): the operator side of enrollment. It reads and writes the
//! enrollment store under `host.data_dir` directly (as an administrator for the installed
//! service, as the user for a `--dev` instance); the running service notices the issued or
//! denied record on the agent's next poll and writes the `issued` / `denied` audit records then,
//! because the CLI cannot append to the service's audit chain.
//!
//! | Command | Does |
//! |---|---|
//! | `wrapd pair list` | prints the pending requests: id, name, key fingerprint, source, age, expiry |
//! | `wrapd pair approve [<token>] --ca-dir <dir>` | finds the request by token hash (constant time) and shows it; refuses a name that already has a pairing block (`--replace`) or that an earlier rule matches (`--allow-shadowed`) and a policy file the host would not load; asks for confirmation on a console (`--yes`); then signs the CSR's public key with Agents-CA per the 5.2 agent profile (name from the request, default 7 days, at most 30), writes the marked `[[rule]]` block to `policy.toml` (`--rule <file>` for another body, `--no-rule` to skip), stores the issued record and drops the pending one |
//! | `wrapd pair deny <request_id\|token>` | writes a denial the agent's next poll reports |
//!
//! The token is read without echo from the console when it is not given on the command line;
//! it is never written to disk or to the log.

use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context};
use clap::Subcommand;
use wrap_proto::limits;
use wrap_proto::messages::ServiceProfile;
use wrap_proto::uri::{Class, WrapUri};

use super::store::{DeniedRecord, EnrollStore, IssuedRecord, PendingRecord};
use super::{
    body_from_rule_file, check_body, default_rule_body, insert_rule_block, is_request_id,
    read_policy, replace_policy, token_hash, Placement,
};
use crate::cert::{self, SignedLeaf};
use crate::config::{Config, EnrollCfg};
use crate::policy::{check_policy_text, principals_matching};

/// `policy.toml` under `host.data_dir` (13.1).
pub const POLICY_FILE: &str = "policy.toml";
/// `wrapd.toml` under `host.data_dir` (16.14), read for the `[enroll]` settings when present.
pub const CONFIG_FILE: &str = "wrapd.toml";

/// `wrapd pair …` subcommands (5.10).
#[derive(Debug, Clone, Subcommand)]
pub enum PairCmd {
    /// List the pending enrollment requests.
    List {
        /// `host.data_dir` of the service (or of the `--dev` instance).
        #[arg(long, default_value = limits::DEFAULT_DATA_DIR)]
        data_dir: PathBuf,
    },
    /// Approve a pending request: sign its key with Agents-CA and add a policy rule for it.
    Approve {
        /// The pairing token the agent shows (any spelling); read from the console without
        /// echo when omitted.
        token: Option<String>,
        /// Directory holding agents-ca.key and agents-ca.crt.
        #[arg(long)]
        ca_dir: PathBuf,
        /// `host.data_dir` of the service (or of the `--dev` instance).
        #[arg(long, default_value = limits::DEFAULT_DATA_DIR)]
        data_dir: PathBuf,
        /// Certificate lifetime in days, 1..=30.
        #[arg(long, default_value_t = limits::AGENT_CERT_DAYS)]
        days: u32,
        /// A TOML file with the rule body to write instead of the conservative default
        /// (its `principal` is overwritten).
        #[arg(long, conflicts_with = "no_rule")]
        rule: Option<PathBuf>,
        /// Do not touch the policy file.
        #[arg(long)]
        no_rule: bool,
        /// The policy file to edit (default `<data-dir>\policy.toml`).
        #[arg(long)]
        policy: Option<PathBuf>,
        /// `O=` of the issued certificate's subject (5.2).
        #[arg(long, default_value = cert::DEFAULT_ORG)]
        org: String,
        /// The name already has a `# wrapd pair:` block (an agent renewing): rewrite that block
        /// with the new body. Without it such an approval is refused (`--no-rule` keeps the
        /// block as it is).
        #[arg(long, conflicts_with = "no_rule")]
        replace: bool,
        /// Approve although an earlier rule's principal glob already matches the name (that
        /// rule, not the new block, then decides what the agent may do: first match wins).
        #[arg(long, conflicts_with = "no_rule")]
        allow_shadowed: bool,
        /// The service identity profile the policy is checked for (`system` or `virtual`,
        /// 16.2); by default the file must load under every profile it loads under now.
        #[arg(long, value_parser = parse_profile)]
        profile: Option<ServiceProfile>,
        /// Do not ask for confirmation on the console.
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Deny a pending request: the agent's next poll reports `denied`.
    Deny {
        /// The request id from `wrapd pair list`, or the pairing token.
        request: String,
        /// `host.data_dir` of the service (or of the `--dev` instance).
        #[arg(long, default_value = limits::DEFAULT_DATA_DIR)]
        data_dir: PathBuf,
    },
}

/// Where the rule body of an approval comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleSource {
    /// [`default_rule_body`].
    Default,
    /// `--rule <file>`.
    File(PathBuf),
    /// `--no-rule`.
    None,
}

fn parse_profile(s: &str) -> Result<ServiceProfile, String> {
    match s.to_ascii_lowercase().as_str() {
        "system" => Ok(ServiceProfile::System),
        "virtual" => Ok(ServiceProfile::Virtual),
        _ => Err("expected system or virtual".to_owned()),
    }
}

fn profile_name(p: ServiceProfile) -> &'static str {
    match p {
        ServiceProfile::System => "system",
        ServiceProfile::Virtual => "virtual",
    }
}

/// What [`approve`] needs.
#[derive(Debug, Clone)]
pub struct ApproveOptions {
    pub data_dir: PathBuf,
    pub ca_dir: PathBuf,
    pub days: u32,
    pub rule: RuleSource,
    /// The policy file (default `<data_dir>\policy.toml`).
    pub policy: Option<PathBuf>,
    pub org: String,
    /// `--replace`: an existing `# wrapd pair:` block for the principal may be rewritten.
    pub replace: bool,
    /// `--allow-shadowed`: an earlier rule matching the principal does not refuse the approval.
    pub allow_shadowed: bool,
    /// `--profile`: the one profile the policy is checked for.
    pub profile: Option<ServiceProfile>,
}

impl ApproveOptions {
    /// The defaults of the command line for `data_dir` and `ca_dir`.
    pub fn new(data_dir: PathBuf, ca_dir: PathBuf) -> Self {
        ApproveOptions {
            data_dir,
            ca_dir,
            days: limits::AGENT_CERT_DAYS,
            rule: RuleSource::Default,
            policy: None,
            org: cert::DEFAULT_ORG.to_owned(),
            replace: false,
            allow_shadowed: false,
            profile: None,
        }
    }

    fn policy_path(&self) -> PathBuf {
        self.policy
            .clone()
            .unwrap_or_else(|| self.data_dir.join(POLICY_FILE))
    }
}

/// The policy edit an approval will make.
#[derive(Debug, Clone)]
pub struct RulePlan {
    /// The policy file.
    pub path: PathBuf,
    /// The rule body (one `[[rule]]`).
    pub body: String,
    /// The file as it was read (the edit is refused if it changes before it is written).
    pub existing: String,
    /// The file with the block in place.
    pub placement: Placement,
    /// Load-time warnings (13.3, 13.5) about the new rule.
    pub warnings: Vec<String>,
}

/// What an approval will do, worked out (and checked) before anything is signed or written:
/// [`prepare`] makes it, the operator sees it, [`commit`] carries it out.
#[derive(Debug, Clone)]
pub struct Plan {
    /// The pending request.
    pub request: PendingRecord,
    /// `wrap://agent/<name>`.
    pub principal: String,
    /// `P-256` or `RSA-<bits>`.
    pub key_kind: String,
    /// The policy edit (`None` with `--no-rule`).
    pub rule: Option<RulePlan>,
    /// With `--no-rule`: the `principal` globs of the rules in the policy file that match the
    /// principal (the first decides what the agent may do).
    pub matching: Vec<String>,
}

/// What [`approve`] did.
#[derive(Debug, Clone)]
pub struct Approved {
    /// The request that was approved (now deleted from `pending`).
    pub request: PendingRecord,
    /// The certificate.
    pub leaf: SignedLeaf,
    /// The record written to `issued`.
    pub issued: IssuedRecord,
    /// The policy file edited, when a rule was written.
    pub policy_path: Option<PathBuf>,
    /// The rule body written, when one was.
    pub rule_body: Option<String>,
    /// An earlier block for the principal was replaced.
    pub replaced: bool,
    /// Earlier rules whose glob already matches the principal (they win, 13.3); non-empty only
    /// with `--allow-shadowed`.
    pub shadowed_by: Vec<String>,
    /// Load-time warnings about the rule written (13.3, 13.5).
    pub warnings: Vec<String>,
    /// With `--no-rule`: the rules of the policy file that match the principal.
    pub matching: Vec<String>,
}

/// Opens the store of `data_dir`, taking the `[enroll]` settings from `<data_dir>\wrapd.toml`
/// when that file is present and valid, and the table-18 defaults otherwise.
pub fn open_store(data_dir: &Path) -> anyhow::Result<EnrollStore> {
    let config = data_dir.join(CONFIG_FILE);
    let cfg = match Config::load(&config) {
        Ok(c) => c.enroll,
        Err(e) => {
            if config.exists() {
                eprintln!(
                    "note: {} did not load ({e}); using the default [enroll] settings",
                    config.display()
                );
            }
            EnrollCfg::default()
        }
    };
    EnrollStore::open(data_dir, &cfg)
        .with_context(|| format!("opening the enrollment store under {}", data_dir.display()))
}

/// Works out what approving the pending request whose token hash matches `token` would do
/// (5.10), and refuses before anything is signed or written when it should not happen: the
/// request is unknown or expired, the request no longer verifies, the lifetime is out of range,
/// the name already has a pairing block (unless `--replace`) or an earlier rule already matches
/// it (unless `--allow-shadowed`), or the policy file with the new block would not load on the
/// host (13.3–13.5, checked as the hot reload of 13.8 checks it).
pub fn prepare(token: &str, opts: &ApproveOptions) -> anyhow::Result<Plan> {
    let store = open_store(&opts.data_dir)?;
    let hash = token_hash(token);
    let request = store
        .find_pending_by_hash(&hash)
        .context("reading pending requests")?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "no pending request carries this token (mistyped, expired after {} s, already approved or denied, or the agent has not sent it yet); `wrapd pair list` shows what is pending",
                store_pending_ttl_hint(&opts.data_dir)
            )
        })?;
    let now = wrap_proto::time::now_ms();
    if request.expires_ms <= now {
        bail!(
            "request {} for {} expired; ask the agent to enroll again",
            request.request_id,
            request.name
        );
    }
    if opts.days == 0 || opts.days > limits::AGENT_CERT_MAX_DAYS {
        bail!(
            "--days {} is outside 1..={} (5.2)",
            opts.days,
            limits::AGENT_CERT_MAX_DAYS
        );
    }
    let facts = cert::inspect_csr(&request.csr_pem).context("checking the request")?;
    let principal = WrapUri::new(Class::Agent, &request.name)
        .map_err(|e| anyhow::anyhow!("name {:?}: {e}", request.name))?
        .to_string();

    let path = opts.policy_path();
    let existing = read_policy(&path).map_err(anyhow::Error::msg)?;
    let (rule, matching) = match &opts.rule {
        RuleSource::None => (None, principals_matching(&existing, &principal)),
        source => {
            let body = match source {
                RuleSource::File(file) => {
                    let text = std::fs::read_to_string(file)
                        .with_context(|| format!("reading {}", file.display()))?;
                    body_from_rule_file(&text, &principal).map_err(anyhow::Error::msg)?
                }
                _ => default_rule_body(&principal),
            };
            check_body(&body, &principal).map_err(anyhow::Error::msg)?;
            let placement = insert_rule_block(&existing, &principal, &body)
                .map_err(anyhow::Error::msg)
                .with_context(|| format!("editing {}", path.display()))?;
            if placement.replaced && !opts.replace {
                bail!(
                    "{} already has a `# wrapd pair: {principal}` block: another certificate for this name is already in use, or this agent is renewing. Check `wrapd pair list` (request {} from {}:{}); to renew, approve again with --no-rule (keeps the current rule) or --replace (rewrites it with the new body). Nothing was changed.",
                    path.display(),
                    request.request_id,
                    request.peer.ip,
                    request.peer.port
                );
            }
            if !placement.shadowed_by.is_empty() && !opts.allow_shadowed {
                bail!(
                    "an earlier rule in {} already matches {principal} (principal {}); first match wins (13.3), so that rule and not the new block would decide what this agent may do. Rename the agent, narrow or reorder that rule, or approve with --allow-shadowed (or --no-rule) if that is intended. Nothing was changed.",
                    path.display(),
                    placement
                        .shadowed_by
                        .iter()
                        .map(|g| format!("{g:?}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
            let warnings = check_policy_file(opts, &path, &existing, &placement.text, &principal)?;
            (
                Some(RulePlan {
                    path,
                    body,
                    existing,
                    placement,
                    warnings,
                }),
                Vec::new(),
            )
        }
    };
    Ok(Plan {
        request,
        principal,
        key_kind: facts.key_kind,
        rule,
        matching,
    })
}

/// Builds `merged` (the policy file with the new block) as the host would load it: under
/// `--profile`, or under each profile the file as it stands loads under (the CLI cannot tell
/// which one the service runs with). Returns the warnings about `principal`'s rule.
fn check_policy_file(
    opts: &ApproveOptions,
    path: &Path,
    existing: &str,
    merged: &str,
    principal: &str,
) -> anyhow::Result<Vec<String>> {
    let allow_service_run_as = Config::load(&opts.data_dir.join(CONFIG_FILE))
        .map(|c| c.service.allow_service_run_as)
        .unwrap_or(limits::ALLOW_SERVICE_RUN_AS);
    let data_dir = std::path::absolute(&opts.data_dir).unwrap_or_else(|_| opts.data_dir.clone());
    let scratch = format!(
        "{}\\{}",
        data_dir.to_string_lossy().trim_end_matches(['\\', '/']),
        crate::policy::SESSIONS_SUBDIR
    );
    let profiles = match opts.profile {
        Some(p) => vec![p],
        None => vec![ServiceProfile::System, ServiceProfile::Virtual],
    };
    let mut warnings: Vec<String> = Vec::new();
    let mut checked = 0;
    let mut now_error = None;
    for p in profiles {
        if !existing.trim().is_empty() {
            if let Err(e) = check_policy_text(existing, p, allow_service_run_as, Some(&scratch)) {
                now_error = Some(e);
                continue;
            }
        }
        checked += 1;
        let w = check_policy_text(merged, p, allow_service_run_as, Some(&scratch)).map_err(|e| {
            anyhow::anyhow!(
                "with the new rule {} would not load on the host (profile {}): {e}. Nothing was changed; fix the rule{}",
                path.display(),
                profile_name(p),
                if opts.profile.is_none() {
                    " (or pass --profile system|virtual when the service runs with the other profile)"
                } else {
                    ""
                }
            )
        })?;
        let tag = format!("({principal})");
        for x in w {
            if x.contains(&tag) && !warnings.contains(&x) {
                warnings.push(x);
            }
        }
    }
    if checked == 0 {
        bail!(
            "{} does not load now ({}); the host keeps its last valid policy until it does. Fix the file before approving; nothing was changed",
            path.display(),
            now_error.unwrap_or_default()
        );
    }
    Ok(warnings)
}

/// Carries out a [`Plan`]: signs only the request's public key with the Agents-CA of
/// `opts.ca_dir` per the 5.2 agent profile, writes the policy file (if the plan edits it; a
/// file changed since [`prepare`] read it is refused), then the issued record, and drops the
/// pending request.
pub fn commit(plan: Plan, opts: &ApproveOptions) -> anyhow::Result<Approved> {
    let store = open_store(&opts.data_dir)?;
    if store
        .find_pending_by_id(&plan.request.request_id)
        .context("reading the pending request")?
        .is_none()
    {
        bail!(
            "request {} is no longer pending (approved, denied or expired meanwhile); nothing was changed",
            plan.request.request_id
        );
    }
    let request = plan.request;
    let hours = opts.days.saturating_mul(24);
    let leaf = cert::sign_agent_csr(
        &opts.ca_dir,
        &request.csr_pem,
        &request.name,
        &opts.org,
        hours,
    )
    .context("signing the request")?;
    let principal = leaf.uri.to_string();
    if principal != plan.principal {
        bail!("the certificate names {principal}, not {}", plan.principal);
    }

    // The rule first: an approval whose rule cannot be written must not hand out a certificate
    // that no rule admits (the operator would see a policy_denied agent and no explanation).
    let (policy_path, rule_body, replaced, shadowed_by, warnings) = match plan.rule {
        None => (None, None, false, Vec::new(), Vec::new()),
        Some(r) => {
            replace_policy(&r.path, &r.existing, &r.placement.text).map_err(anyhow::Error::msg)?;
            (
                Some(r.path),
                Some(r.body),
                r.placement.replaced,
                r.placement.shadowed_by,
                r.warnings,
            )
        }
    };

    let now = wrap_proto::time::now_ms();
    let issued = IssuedRecord {
        request_id: request.request_id.clone(),
        token_sha256: request.token_sha256.clone(),
        cert_pem: leaf.cert_pem.clone(),
        principal,
        not_after_ms: leaf.not_after.saturating_mul(1000),
        issued_ms: now,
        pickup_expires_ms: now.saturating_add(store.pickup_ttl_ms()),
        name: request.name.clone(),
        key_fp: request.key_fp.clone(),
        peer: request.peer.clone(),
    };
    store
        .put_issued(&issued)
        .context("writing the issued record")?;
    Ok(Approved {
        request,
        leaf,
        issued,
        policy_path,
        rule_body,
        replaced,
        shadowed_by,
        warnings,
        matching: plan.matching,
    })
}

/// [`prepare`] and [`commit`] without a confirmation in between (scripts and tests).
pub fn approve(token: &str, opts: &ApproveOptions) -> anyhow::Result<Approved> {
    let plan = prepare(token, opts)?;
    commit(plan, opts)
}

fn store_pending_ttl_hint(data_dir: &Path) -> u64 {
    Config::load(&data_dir.join(CONFIG_FILE))
        .map(|c| c.enroll.pending_ttl_ms)
        .unwrap_or(limits::ENROLL_PENDING_TTL_MS)
        / 1000
}

/// Denies the pending request named by id or token: writes the denial the agent's next poll
/// reports and removes the pending record.
pub fn deny(selector: &str, data_dir: &Path) -> anyhow::Result<DeniedRecord> {
    let store = open_store(data_dir)?;
    let by_id = if is_request_id(selector.trim()) {
        store
            .find_pending_by_id(selector.trim())
            .context("reading the pending request")?
    } else {
        None
    };
    let request = match by_id {
        Some(r) => r,
        None => store
            .find_pending_by_hash(&token_hash(selector))
            .context("reading pending requests")?
            .ok_or_else(|| {
                anyhow::anyhow!("no pending request has this id or token; `wrapd pair list` shows what is pending")
            })?,
    };
    let now = wrap_proto::time::now_ms();
    let rec = DeniedRecord {
        request_id: request.request_id.clone(),
        token_sha256: request.token_sha256.clone(),
        name: request.name.clone(),
        key_fp: request.key_fp.clone(),
        peer: request.peer.clone(),
        denied_ms: now,
        expires_ms: now.saturating_add(store.pickup_ttl_ms()),
    };
    store.put_denied(&rec).context("writing the denial")?;
    Ok(rec)
}

/// Reads the token from the console without echo (Windows console API); from a pipe or
/// redirected stdin it reads one line as is.
pub fn read_token_no_echo() -> anyhow::Result<String> {
    eprint!("Pairing token: ");
    io::stderr().flush().ok();
    let _quiet = EchoOff::new();
    let mut line = String::new();
    io::stdin()
        .lock()
        .read_line(&mut line)
        .context("reading the token")?;
    drop(_quiet);
    eprintln!();
    let token = line.trim();
    if token.is_empty() {
        bail!("no token given");
    }
    Ok(token.to_owned())
}

/// Turns console echo off for its lifetime (no-op when stdin is not a console).
struct EchoOff {
    #[cfg(windows)]
    restore: Option<(
        windows::Win32::Foundation::HANDLE,
        windows::Win32::System::Console::CONSOLE_MODE,
    )>,
}

impl EchoOff {
    #[cfg(windows)]
    fn new() -> Self {
        use windows::Win32::System::Console::{
            GetConsoleMode, GetStdHandle, SetConsoleMode, CONSOLE_MODE, ENABLE_ECHO_INPUT,
            STD_INPUT_HANDLE,
        };
        // SAFETY: plain console API calls on the process's own standard input handle; the
        // handle is not closed and the mode pointer is a valid local.
        let restore = unsafe {
            let Ok(handle) = GetStdHandle(STD_INPUT_HANDLE) else {
                return EchoOff { restore: None };
            };
            let mut mode = CONSOLE_MODE(0);
            if GetConsoleMode(handle, &mut mode).is_err() {
                return EchoOff { restore: None };
            }
            if SetConsoleMode(handle, CONSOLE_MODE(mode.0 & !ENABLE_ECHO_INPUT.0)).is_err() {
                return EchoOff { restore: None };
            }
            Some((handle, mode))
        };
        EchoOff { restore }
    }

    #[cfg(not(windows))]
    fn new() -> Self {
        EchoOff {}
    }
}

impl Drop for EchoOff {
    fn drop(&mut self) {
        #[cfg(windows)]
        if let Some((handle, mode)) = self.restore.take() {
            // SAFETY: restores the mode read by `new` on the same still-open handle.
            let _ = unsafe { windows::Win32::System::Console::SetConsoleMode(handle, mode) };
        }
    }
}

fn age(now: i64, then: i64) -> String {
    let secs = now.saturating_sub(then).max(0) / 1000;
    if secs < 90 {
        format!("{secs}s")
    } else if secs < 5400 {
        format!("{}m", secs / 60)
    } else {
        format!("{}h", secs / 3600)
    }
}

fn short_fp(fp: &str) -> String {
    if fp.len() > 16 {
        format!("{}...", &fp[..16])
    } else {
        fp.to_owned()
    }
}

/// `2026-11-08 17:49:58 UTC` for Unix seconds (the raw number when it is out of range).
fn utc_date(secs: i64) -> String {
    match time::OffsetDateTime::from_unix_timestamp(secs) {
        Ok(t) => format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
            t.year(),
            u8::from(t.month()),
            t.day(),
            t.hour(),
            t.minute(),
            t.second()
        ),
        Err(_) => format!("{secs} (Unix s)"),
    }
}

/// `in 7 days`, `in 23 hours`.
fn time_left(now_ms: i64, then_secs: i64) -> String {
    let secs = then_secs.saturating_sub(now_ms / 1000).max(0);
    let hours = (secs + 1800) / 3600;
    if hours >= 48 {
        format!("in {} days", (secs + 43_200) / 86_400)
    } else {
        format!("in {hours} hours")
    }
}

/// Prints what [`commit`] is about to do, so the operator sees the name the agent asked for
/// (and what already matches it) before anything is signed.
fn print_plan(plan: &Plan) {
    let r = &plan.request;
    let now = wrap_proto::time::now_ms();
    println!(
        "request:    {} ({} ago)",
        r.request_id,
        age(now, r.received_ms)
    );
    println!("name:       {}  ->  {}", r.name, plan.principal);
    println!("key:        {}, key_fp {}", plan.key_kind, r.key_fp);
    println!(
        "from:       {}:{}, client {:?}",
        r.peer.ip,
        r.peer.port,
        r.client.chars().take(128).collect::<String>()
    );
    match &plan.rule {
        Some(rp) => {
            println!(
                "policy:     {} {} ({})",
                if rp.placement.replaced {
                    "REPLACES the existing pairing block for this name in"
                } else {
                    "appends a rule block to"
                },
                rp.path.display(),
                if rp.placement.replaced {
                    "--replace"
                } else {
                    "checked: the host loads it"
                }
            );
            for glob in &rp.placement.shadowed_by {
                eprintln!(
                    "warning: an earlier rule with principal {glob:?} already matches {}; first match wins (13.3), so that rule applies until you reorder or narrow it (--allow-shadowed)",
                    plan.principal
                );
            }
        }
        None if plan.matching.is_empty() => println!(
            "policy:     not edited (--no-rule), and no rule matches {} yet: its sessions are refused until you add one",
            plan.principal
        ),
        None => println!(
            "policy:     not edited (--no-rule); the first matching rule decides what it may do: {}",
            plan.matching
                .iter()
                .map(|g| format!("{g:?}"))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

/// Asks "Issue ...? [y/N]" on the console; anything but y / yes declines.
fn confirm(principal: &str) -> anyhow::Result<bool> {
    eprint!("Issue a certificate for {principal}? [y/N] ");
    io::stderr().flush().ok();
    let mut line = String::new();
    io::stdin()
        .lock()
        .read_line(&mut line)
        .context("reading the answer")?;
    let a = line.trim().to_ascii_lowercase();
    Ok(a == "y" || a == "yes")
}

/// Runs one `wrapd pair` subcommand.
pub fn run(cmd: PairCmd) -> anyhow::Result<()> {
    match cmd {
        PairCmd::List { data_dir } => {
            let store = open_store(&data_dir)?;
            let now = wrap_proto::time::now_ms();
            let pending = store.list_pending().context("reading pending requests")?;
            if pending.is_empty() {
                println!(
                    "no pending enrollment requests under {}",
                    store.root().display()
                );
            } else {
                // Names are shown whole (at most 64 characters, 5.3): two requests must never
                // look alike here, since `pair deny <request_id>` is chosen from this list.
                let w = pending
                    .iter()
                    .map(|r| r.name.chars().count())
                    .max()
                    .unwrap_or(0)
                    .clamp(4, 64);
                println!(
                    "{:<32}  {:<w$}  {:<19}  {:<21}  {:>5}  expires",
                    "request_id", "name", "key_fp", "from", "age"
                );
                for r in &pending {
                    let expires = if r.expires_ms <= now {
                        "expired".to_owned()
                    } else {
                        format!("in {}", age(r.expires_ms, now))
                    };
                    println!(
                        "{:<32}  {:<w$}  {:<19}  {:<21}  {:>5}  {}",
                        r.request_id,
                        r.name,
                        short_fp(&r.key_fp),
                        format!("{}:{}", r.peer.ip, r.peer.port),
                        age(now, r.received_ms),
                        expires
                    );
                }
            }
            let issued = store.list_issued().context("reading issued records")?;
            if !issued.is_empty() {
                println!(
                    "{} issued certificate(s) awaiting pickup: {}",
                    issued.len(),
                    issued
                        .iter()
                        .map(|i| i.principal.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
            Ok(())
        }
        PairCmd::Approve {
            token,
            ca_dir,
            data_dir,
            days,
            rule,
            no_rule,
            policy,
            org,
            replace,
            allow_shadowed,
            profile,
            yes,
        } => {
            let token = match token {
                Some(t) => t,
                None => read_token_no_echo()?,
            };
            let rule = if no_rule {
                RuleSource::None
            } else {
                rule.map_or(RuleSource::Default, RuleSource::File)
            };
            let opts = ApproveOptions {
                days,
                rule,
                policy,
                org,
                replace,
                allow_shadowed,
                profile,
                ..ApproveOptions::new(data_dir, ca_dir)
            };
            let plan = prepare(&token, &opts)?;
            print_plan(&plan);
            if !yes && io::stdin().is_terminal() && !confirm(&plan.principal)? {
                bail!("not approved; nothing was changed (the request stays pending)");
            }
            let done = commit(plan, &opts)?;
            let now = wrap_proto::time::now_ms();
            println!(
                "approved:   {} ({})",
                done.request.name, done.request.request_id
            );
            println!("principal:  {}", done.leaf.uri);
            println!("fp:         {}", done.leaf.fp);
            println!("serial:     {}", done.leaf.serial_hex);
            println!(
                "not_after:  {} ({}); the agent picks the certificate up on its next poll",
                utc_date(done.leaf.not_after),
                time_left(now, done.leaf.not_after)
            );
            match (&done.policy_path, &done.rule_body) {
                (Some(path), Some(body)) => {
                    println!(
                        "policy:     {} ({} the rule block; the host reloads it)",
                        path.display(),
                        if done.replaced {
                            "replaced"
                        } else {
                            "appended"
                        }
                    );
                    println!("{body}");
                    for w in &done.warnings {
                        println!("note:       {w}");
                    }
                    if matches!(opts.rule, RuleSource::Default) {
                        println!(
                            "edit:       this starting rule lets {} connect and start cmd.exe and powershell.exe, which can run any program as its run_as identity, and gives it no file access beyond its session scratch directory. Narrow exec_allowlist, or add read_roots / write_roots, in the block between \"{}\" and \"{}\" in {}; the host reloads the file when it is saved.",
                            done.leaf.uri,
                            super::begin_marker(&done.issued.principal),
                            super::end_marker(&done.issued.principal),
                            path.display()
                        );
                    } else {
                        println!(
                            "edit:       the rule above is what {} may do; change it in the block between \"{}\" and \"{}\" in {}; the host reloads the file when it is saved.",
                            done.leaf.uri,
                            super::begin_marker(&done.issued.principal),
                            super::end_marker(&done.issued.principal),
                            path.display()
                        );
                    }
                }
                _ if done.matching.is_empty() => println!(
                    "policy:     not edited (--no-rule); add a [[rule]] for {} yourself",
                    done.leaf.uri
                ),
                _ => println!(
                    "policy:     not edited (--no-rule); {} is admitted by the rule with principal {:?}",
                    done.leaf.uri, done.matching[0]
                ),
            }
            Ok(())
        }

        PairCmd::Deny { request, data_dir } => {
            let rec = deny(&request, &data_dir)?;
            println!(
                "denied:     {} ({}); the agent's next poll is answered \"denied\"",
                rec.name, rec.request_id
            );
            Ok(())
        }
    }
}
