//! `wrapd install` / `wrapd uninstall`: the install checklist of PROTOCOL.md 16.13 and its
//! reversal (ARCHITECTURE.md section 3, `install`).
//!
//! The work is split in two: [`plan_install`] / [`plan_uninstall`] turn the options into an
//! ordered list of [`Step`]s without touching the machine (only the source `wrapd.toml` /
//! `policy.toml` are read), and [`execute`] runs a plan. `--dry-run` prints the plan and stops.
//! Every step is idempotent: it inspects the current state and changes only what differs, so a
//! second `install` (an upgrade or a repair) converges on the same state, and `uninstall` treats
//! "already gone" as success. `uninstall` keeps `host.data_dir` (ledger, retention, audit, pki,
//! configuration) unless `--purge` is given.
//!
//! Step ids are the checklist numbers of 16.13; the accounts of step 2b are created before the
//! directory ACLs of step 2 because the audit DACL names the `WRAP Audit Operators` group.

use std::fmt;
use std::fs;
use std::io::Write;
use std::os::windows::fs::MetadataExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use rand::Rng;
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceErrorControl, ServiceFailureActions,
    ServiceFailureResetPeriod, ServiceInfo, ServiceSidType, ServiceStartType, ServiceState,
    ServiceType,
};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

use crate::access::{AccessDoc, Network};
use crate::config::{Config, Mode};
use crate::win::accounts::{
    self, SE_BATCH_LOGON, SE_DENY_INTERACTIVE, SE_DENY_NETWORK, SE_DENY_REMOTE_INTERACTIVE,
    SE_DENY_SERVICE,
};
use crate::win::acl::{self, Ace, CI, IO, OI};
use crate::win::privileges;
use crate::win::service::SERVICE_NAME;
use crate::win::sid::{self, Sid};
use wrap_proto::limits;

/// The runner account of 16.3 (`run_as:"runner"`).
pub const RUNNER_ACCOUNT: &str = crate::session::RUNNER_ACCOUNT;
/// The account the retention task runs as (16.13 step 2b, 15.9).
pub const RETENTION_ACCOUNT: &str = "WrapAuditRetention";
/// The break-glass group of 15.1 / 16.13 step 2b.
pub const AUDIT_OPERATORS: &str = "WRAP Audit Operators";
/// The scheduled task of 15.9.
pub const RETENTION_TASK: &str = "WRAP Audit Retention";
/// The inbound firewall rule of 16.9 (listen mode only).
pub const FIREWALL_RULE: &str = "WRAP wrapd";
/// The SCM display name.
pub const DISPLAY_NAME: &str = "WRAP host service";
/// The instrumentation manifest of 16.12, looked for next to `wrapd.exe` by default.
pub const MANIFEST_FILE: &str = "wrap.man";
/// `host.data_dir` file names (16.14).
pub const CONFIG_FILE: &str = "wrapd.toml";
/// The PKI subdirectory (5.9).
pub const PKI_DIR: &str = "pki";
/// The ledger subdirectory (10.2).
pub const LEDGER_DIR: &str = "ledger";
/// The audit subdirectory (15.1).
pub const AUDIT_DIR: &str = "audit";
/// The files `--pki <dir>` copies into `<data_dir>\pki` when present (5.9).
pub const PKI_FILES: [&str; 6] = [
    "host.crt",
    "host.key",
    "agents-ca.crt",
    "relays-ca.crt",
    "root.crt",
    "agents.crl",
];

/// Time allowed for the service to reach RUNNING or STOPPED.
const SERVICE_WAIT: Duration = Duration::from_secs(90);
/// Time allowed for a deleted service to disappear from the SCM database.
const DELETE_WAIT: Duration = Duration::from_secs(30);
/// Time allowed after RUNNING for the `service_start` audit record to be visible.
const AUDIT_WAIT: Duration = Duration::from_secs(15);
/// Time allowed for the old executable to be released before it is replaced.
const COPY_WAIT: Duration = Duration::from_secs(15);
/// SCM polling interval.
const POLL: Duration = Duration::from_millis(250);
/// Length of generated account passwords.
const PASSWORD_LEN: usize = 32;
/// Daily start time of the retention task.
const RETENTION_TASK_AT: &str = "03:30";
/// `ERROR_SERVICE_DOES_NOT_EXIST`.
const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;
/// `ERROR_SERVICE_ALREADY_RUNNING`.
const ERROR_SERVICE_ALREADY_RUNNING: i32 = 1056;
/// `NERR_ServiceInstalled` from `net start` when the service is already running.
const NET_ALREADY_STARTED: &str = "2182";

// Access masks (winnt.h).
/// `FILE_ALL_ACCESS` ("FULL").
const FULL: u32 = acl::FILE_ALL_ACCESS;
/// `FILE_GENERIC_READ | FILE_GENERIC_EXECUTE` ("READ" of 5.9 / 15.1: read, list, traverse).
const READ: u32 = 0x0012_00A9;
/// `FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE` ("MODIFY").
const MODIFY: u32 = 0x0013_01BF;
/// 15.1 audit directory, service SID: `FILE_LIST_DIRECTORY | FILE_ADD_FILE |
/// FILE_READ_ATTRIBUTES | FILE_TRAVERSE | SYNCHRONIZE`.
const AUDIT_DIR_SERVICE: u32 = 0x0001 | 0x0002 | 0x0080 | 0x0020 | 0x0010_0000;
/// 15.1 audit files, service SID deny: `FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA
/// | DELETE | WRITE_DAC | WRITE_OWNER`.
const AUDIT_FILE_DENY: u32 = 0x0002 | 0x0100 | 0x0010 | 0x0001_0000 | 0x0004_0000 | 0x0008_0000;
/// 15.1 audit files, service SID allow: `FILE_APPEND_DATA | FILE_READ_DATA |
/// FILE_READ_ATTRIBUTES | SYNCHRONIZE`.
const AUDIT_FILE_ALLOW: u32 = 0x0004 | 0x0001 | 0x0080 | 0x0010_0000;
/// 15.1 audit directory object, service SID deny: `FILE_DELETE_CHILD | DELETE | WRITE_DAC |
/// WRITE_OWNER`. Under the `system` profile the process is also `SYSTEM`, whose `FULL` grant
/// would otherwise include `FILE_DELETE_CHILD`; the service SID in the token makes this bind.
const AUDIT_DIR_DENY: u32 = 0x0040 | 0x0001_0000 | 0x0004_0000 | 0x0008_0000;
/// `FILE_ATTRIBUTE_REPARSE_POINT`.
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

/// The service identity profile of 16.2.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Profile {
    /// `LocalSystem` with the `WrapRunner` account (default).
    System,
    /// The `NT SERVICE\wrapd` virtual account.
    Virtual,
}

impl Profile {
    fn as_str(self) -> &'static str {
        match self {
            Profile::System => "system",
            Profile::Virtual => "virtual",
        }
    }

    /// The SCM account name (`None` = `LocalSystem`).
    fn account(self) -> Option<String> {
        match self {
            Profile::System => None,
            Profile::Virtual => Some(format!("NT SERVICE\\{SERVICE_NAME}")),
        }
    }
}

/// Options of `wrapd install`.
#[derive(Clone, Debug)]
pub struct InstallOptions {
    /// Service identity profile (16.2).
    pub profile: Profile,
    /// Transport mode for a generated `wrapd.toml`; must match `--config` when both are given.
    pub mode: Option<Mode>,
    /// `host.data_dir` (16.14).
    pub data_dir: PathBuf,
    /// The `wrapd.exe` the service runs (absolute).
    pub bin: PathBuf,
    /// `wrapd.toml` to install; default: keep the installed one, or write the 16.14 template.
    pub config: Option<PathBuf>,
    /// `policy.toml` to install; default: keep the installed one, or write a rule-less policy.
    pub policy: Option<PathBuf>,
    /// Directory holding the host key/cert and CA certificates (16.13 step 3).
    pub pki: Option<PathBuf>,
    /// The `WRAP/Operational` instrumentation manifest; default `wrap.man` next to `bin`.
    pub manifest: Option<PathBuf>,
    /// `remoteip=` of the firewall rule (16.9).
    pub firewall_remote: String,
    /// Skip the firewall rule (a third-party firewall manages the port).
    pub no_firewall: bool,
    /// Start the service and confirm `service_start` (16.13 step 9).
    pub start: bool,
    /// What `wrapd setup` prepared (4.5, 5.12); `None` for a plain install.
    pub setup: Option<SetupFiles>,
}

/// The material `wrapd setup` adds to an install.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetupFiles {
    /// The complete `wrapd.toml` to write.
    pub config: String,
    /// The complete `access.toml` to write.
    pub access: String,
    /// The running executable, copied to [`InstallOptions::bin`] when it is another file.
    pub exe: PathBuf,
}

/// Options of `wrapd uninstall`.
#[derive(Clone, Debug)]
pub struct UninstallOptions {
    /// `host.data_dir` (16.14).
    pub data_dir: PathBuf,
    /// The `wrapd.exe` whose manifest is unregistered.
    pub bin: PathBuf,
    /// The instrumentation manifest; default `wrap.man` next to `bin`.
    pub manifest: Option<PathBuf>,
    /// Also delete `host.data_dir` (ledger, retention, audit, pki, configuration).
    pub purge: bool,
}

/// An identity named in an ACL or a rights assignment, resolved to a SID when the step runs (the
/// group of step 2b does not exist yet when the plan is made).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Trustee {
    /// `NT AUTHORITY\SYSTEM`.
    System,
    /// `BUILTIN\Administrators`.
    Administrators,
    /// The service SID `NT SERVICE\wrapd` (16.1).
    Service,
    /// `OWNER RIGHTS` (`S-1-3-4`).
    OwnerRights,
    /// A local account or group by name.
    Account(String),
}

impl Trustee {
    fn sid(&self) -> Result<Sid> {
        Ok(match self {
            Trustee::System => Sid::system(),
            Trustee::Administrators => Sid::administrators(),
            Trustee::Service => sid::service_sid(SERVICE_NAME),
            Trustee::OwnerRights => Sid::owner_rights(),
            Trustee::Account(name) => {
                sid::lookup_account(name).with_context(|| format!("looking up account {name}"))?
            }
        })
    }
}

impl fmt::Display for Trustee {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Trustee::System => f.write_str("SYSTEM"),
            Trustee::Administrators => f.write_str("Administrators"),
            Trustee::Service => write!(f, "NT SERVICE\\{SERVICE_NAME}"),
            Trustee::OwnerRights => f.write_str("OWNER RIGHTS"),
            Trustee::Account(n) => f.write_str(n),
        }
    }
}

/// One ACE of a planned DACL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AceSpec {
    /// Who.
    pub trustee: Trustee,
    /// Access mask.
    pub mask: u32,
    /// `OI | CI | IO | NP`.
    pub flags: u8,
    /// Deny instead of allow.
    pub deny: bool,
}

fn allow(trustee: Trustee, mask: u32, flags: u8) -> AceSpec {
    AceSpec {
        trustee,
        mask,
        flags,
        deny: false,
    }
}

fn deny(trustee: Trustee, mask: u32, flags: u8) -> AceSpec {
    AceSpec {
        trustee,
        mask,
        flags,
        deny: true,
    }
}

impl fmt::Display for AceSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mask = match self.mask {
            FULL => "FULL".to_owned(),
            READ => "READ".to_owned(),
            MODIFY => "MODIFY".to_owned(),
            m => format!("0x{m:X}"),
        };
        let mut flags = Vec::new();
        for (bit, name) in [(OI, "OI"), (CI, "CI"), (IO, "IO")] {
            if self.flags & bit != 0 {
                flags.push(name);
            }
        }
        let kind = if self.deny { "DENY " } else { "" };
        if flags.is_empty() {
            write!(f, "{}:{kind}{mask}", self.trustee)
        } else {
            write!(f, "{}:{kind}{mask}({})", self.trustee, flags.join("|"))
        }
    }
}

fn resolve(aces: &[AceSpec]) -> Result<Vec<Ace>> {
    aces.iter()
        .map(|a| {
            Ok(Ace {
                sid: a.trustee.sid()?,
                mask: a.mask,
                flags: a.flags,
                deny: a.deny,
            })
        })
        .collect()
}

fn show_aces(aces: &[AceSpec]) -> String {
    aces.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Where a configuration file's content comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FileSource {
    /// Copy this file (replacing a different installed one).
    Copy(PathBuf),
    /// Write this text only when no file is installed yet.
    Default(String),
    /// Write this text, replacing what is installed.
    Replace(String),
}

/// One unit of work. Every action is idempotent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Create a local account (random password); with `rotate` the password is replaced on every
    /// run and handed to a later step; with `only_group` it is removed from `BUILTIN\Users`.
    CreateUser {
        name: String,
        comment: String,
        rotate: bool,
        only_group: bool,
    },
    /// `LsaAddAccountRights`; `optional` turns a missing account into a warning.
    GrantRights {
        account: Trustee,
        rights: Vec<&'static str>,
        optional: bool,
    },
    /// Create a local group.
    CreateGroup { name: String, comment: String },
    /// Add an account to a local group.
    AddMember { group: String, member: String },
    /// Create a directory and set its protected DACL.
    Dir { path: PathBuf, aces: Vec<AceSpec> },
    /// Install a configuration file and set its protected DACL.
    File {
        path: PathBuf,
        source: FileSource,
        aces: Vec<AceSpec>,
    },
    /// Copy the PKI files (when `src` is given), set the 5.9 DACL, check the referenced files.
    Pki {
        dir: PathBuf,
        src: Option<PathBuf>,
        aces: Vec<AceSpec>,
        required: Vec<PathBuf>,
    },
    /// Put `wrapd.exe` and its Event Log manifest where the service runs them.
    InstallBinary { src: PathBuf, dst: PathBuf },
    /// Create or reconfigure the service (auto start, profile account, command line).
    RegisterService {
        bin: PathBuf,
        config: PathBuf,
        profile: Profile,
    },
    /// `SERVICE_SID_TYPE_UNRESTRICTED` (16.1).
    ServiceSidType,
    /// Restart after 5/30/60 s, reset after 86 400 s, also on non-crash failures (16.1).
    FailureActions,
    /// `SERVICE_CONFIG_PRESHUTDOWN_INFO` = 30 000 ms (16.10).
    Preshutdown,
    /// `wevtutil im` (16.12); skipped with a warning when the manifest is absent.
    InstallManifest { manifest: PathBuf, bin: PathBuf },
    /// The `WRAP Audit Retention` task running as `WrapAuditRetention` (15.9).
    RetentionTask {
        bin: PathBuf,
        audit_dir: PathBuf,
        days: u32,
    },
    /// Inbound allow rule scoped by program and remote address (16.9).
    Firewall {
        program: PathBuf,
        port: u16,
        remote: String,
        profiles: &'static str,
    },
    /// `HKLM\...\FileSystem\LongPathsEnabled = 1` (16.8).
    LongPaths,
    /// `w32time` automatic, running, resync requested (5.8). Warnings only.
    TimeSync,
    /// Start the service and confirm the `service_start` audit record (16.13 step 9).
    StartService { audit_dir: PathBuf },
    /// Information only.
    Note(String),
    /// Stop the service if it runs.
    StopService,
    /// Delete the service registration.
    DeleteService,
    /// Delete the retention task.
    RemoveTask,
    /// `wevtutil um`.
    UninstallManifest { manifest: PathBuf },
    /// Delete the firewall rule.
    RemoveFirewall,
    /// `LsaRemoveAccountRights`.
    RevokeRights {
        account: Trustee,
        rights: Vec<&'static str>,
    },
    /// Remove every LSA right of a local account, then delete it.
    DeleteUser { name: String },
    /// Delete a local group.
    DeleteGroup { name: String },
    /// Take ownership of and delete `host.data_dir`.
    Purge { dir: PathBuf },
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Action::CreateUser {
                name,
                rotate,
                only_group,
                ..
            } => {
                write!(f, "create local account {name} (random password")?;
                if *rotate {
                    f.write_str(", rotated on every install")?;
                }
                if *only_group {
                    f.write_str("; removed from BUILTIN\\Users")?;
                }
                f.write_str(")")
            }
            Action::GrantRights {
                account,
                rights,
                optional,
            } => {
                write!(f, "grant {} to {account}", rights.join(", "))?;
                if *optional {
                    f.write_str(" (warn if the account does not exist)")?;
                }
                Ok(())
            }
            Action::CreateGroup { name, .. } => write!(f, "create local group {name}"),
            Action::AddMember { group, member } => write!(f, "add {member} to {group}"),
            Action::Dir { path, aces } => write!(
                f,
                "directory {} with protected DACL [{}]",
                path.display(),
                show_aces(aces)
            ),
            Action::File { path, source, aces } => {
                match source {
                    FileSource::Copy(src) => {
                        write!(f, "install {} from {}", path.display(), src.display())?;
                    }
                    FileSource::Default(_) => write!(
                        f,
                        "install {} (default content, only if absent)",
                        path.display()
                    )?,
                    FileSource::Replace(_) => write!(f, "write {}", path.display())?,
                }
                write!(f, " with protected DACL [{}]", show_aces(aces))
            }
            Action::Pki {
                dir,
                src,
                aces,
                required,
            } => {
                match src {
                    Some(s) => write!(
                        f,
                        "copy PKI files from {} to {}",
                        s.display(),
                        dir.display()
                    )?,
                    None => write!(f, "keep PKI files in {}", dir.display())?,
                }
                write!(f, " with protected DACL [{}]; require ", show_aces(aces))?;
                let names: Vec<String> = required.iter().map(|p| p.display().to_string()).collect();
                f.write_str(&names.join(", "))
            }
            Action::InstallBinary { src, dst } => write!(
                f,
                "copy {} to {} with its Event Log manifest",
                src.display(),
                dst.display()
            ),
            Action::RegisterService {
                bin,
                config,
                profile,
            } => write!(
                f,
                "register service {SERVICE_NAME} ({DISPLAY_NAME}), auto start, profile {} as {}: \"{}\" service --config \"{}\"",
                profile.as_str(),
                profile.account().unwrap_or_else(|| "LocalSystem".to_owned()),
                bin.display(),
                config.display()
            ),
            Action::ServiceSidType => write!(
                f,
                "set service SID type of {SERVICE_NAME} to SERVICE_SID_TYPE_UNRESTRICTED"
            ),
            Action::FailureActions => write!(
                f,
                "set failure actions: restart after {} ms, reset period {} s (also on non-crash failures)",
                limits::SCM_FAILURE_RESTART_MS
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("/"),
                limits::SCM_FAILURE_RESET_S
            ),
            Action::Preshutdown => write!(
                f,
                "set preshutdown timeout to {} ms",
                limits::PRESHUTDOWN_TIMEOUT_MS
            ),
            Action::InstallManifest { manifest, bin } => write!(
                f,
                "wevtutil im {} /rf:{} /mf:{} (skipped if the manifest is absent)",
                manifest.display(),
                bin.display(),
                bin.display()
            ),
            Action::RetentionTask {
                audit_dir, days, ..
            } => write!(
                f,
                "scheduled task \"{RETENTION_TASK}\" as {RETENTION_ACCOUNT}: daily {RETENTION_TASK_AT}, delete {}\\wrap-*.jsonl and capture files older than {days} days, then wrapd audit-note retention <file>",
                audit_dir.display()
            ),
            Action::Firewall {
                program,
                port,
                remote,
                profiles,
            } => write!(
                f,
                "firewall rule \"{FIREWALL_RULE}\": inbound TCP {port}, program {}, remoteip {remote}, profiles {profiles}",
                program.display()
            ),
            Action::LongPaths => f.write_str("set HKLM\\SYSTEM\\CurrentControlSet\\Control\\FileSystem\\LongPathsEnabled = 1"),
            Action::TimeSync => f.write_str("ensure w32time is automatic, running and resynchronised (warnings only)"),
            Action::StartService { audit_dir } => write!(
                f,
                "start {SERVICE_NAME}; confirm a service_start record in {}",
                audit_dir.display()
            ),
            Action::Note(text) => write!(f, "note: {text}"),
            Action::StopService => write!(f, "stop service {SERVICE_NAME} if running"),
            Action::DeleteService => write!(f, "delete service {SERVICE_NAME}"),
            Action::RemoveTask => write!(f, "delete scheduled task \"{RETENTION_TASK}\""),
            Action::UninstallManifest { manifest } => {
                write!(f, "wevtutil um {} (skipped if absent)", manifest.display())
            }
            Action::RemoveFirewall => write!(f, "delete firewall rule \"{FIREWALL_RULE}\""),
            Action::RevokeRights { account, rights } => {
                write!(f, "revoke {} from {account}", rights.join(", "))
            }
            Action::DeleteUser { name } => {
                write!(f, "remove all rights of {name} and delete the local account")
            }
            Action::DeleteGroup { name } => write!(f, "delete local group {name}"),
            Action::Purge { dir } => write!(
                f,
                "take ownership of and delete {} (ledger, retention, audit, pki, configuration)",
                dir.display()
            ),
        }
    }
}

/// A plan entry: the 16.13 checklist number and the action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
    /// `"1"`, `"1b"`, `"2"`, `"2b"`, `"3"` … `"9"`.
    pub id: &'static str,
    /// What the step does.
    pub action: Action,
}

impl fmt::Display for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{:>2}] {}", self.id, self.action)
    }
}

fn step(id: &'static str, action: Action) -> Step {
    Step { id, action }
}

/// The plan as text, one line per step (what `--dry-run` prints).
pub fn render(steps: &[Step]) -> String {
    let mut s = String::new();
    for st in steps {
        s.push_str(&st.to_string());
        s.push('\n');
    }
    s
}

// ---------------------------------------------------------------------------------------------
// Planning (no side effects)
// ---------------------------------------------------------------------------------------------

/// What the planner needs from `policy.toml` (16.13 steps 1b and 5).
#[derive(Debug, Default, PartialEq, Eq)]
struct PolicyFacts {
    /// Every `<name>` of a `user:<name>` in `run_as_allowed` / `default_run_as`.
    users: Vec<String>,
    /// Whether any rule (or `[defaults]`) sets `scratch_quota_mode = "hard"`.
    hard_quota: bool,
}

fn scan_policy(text: &str) -> Result<PolicyFacts> {
    let v: toml::Value = toml::from_str(text).context("policy.toml is not valid TOML")?;
    let mut facts = PolicyFacts::default();
    let is_hard = |t: Option<&toml::Value>| {
        t.and_then(|t| t.get("scratch_quota_mode"))
            .and_then(toml::Value::as_str)
            == Some("hard")
    };
    if let Some(d) = v.get("defaults") {
        facts.hard_quota |= is_hard(Some(d)) || is_hard(d.get("limits"));
    }
    let rules = v.get("rule").and_then(toml::Value::as_array);
    for r in rules.into_iter().flatten() {
        facts.hard_quota |= is_hard(r.get("limits"));
        let mut names: Vec<&str> = r
            .get("run_as_allowed")
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(toml::Value::as_str)
            .collect();
        if let Some(d) = r.get("default_run_as").and_then(toml::Value::as_str) {
            names.push(d);
        }
        for n in names {
            if let Some(user) = n.strip_prefix("user:") {
                if !user.is_empty() && !facts.users.iter().any(|u| u.eq_ignore_ascii_case(user)) {
                    facts.users.push(user.to_owned());
                }
            }
        }
    }
    facts.users.sort();
    Ok(facts)
}

/// `policy.toml` written when none is installed and none is given: no rules, so every `hello`
/// is answered `policy_denied` until the operator adds one (13.8).
pub const DEFAULT_POLICY: &str = "\
# WRAP host policy (PROTOCOL.md 13). Written by `wrapd install` because no policy was given.
# It has no [[rule]] tables, so every hello is answered policy_denied until rules are added.
# The file is watched and reloaded on change (13.8).
";

fn same_dir(a: &Path, b: &Path) -> bool {
    let norm = |p: &Path| {
        p.to_string_lossy()
            .trim_end_matches(['\\', '/'])
            .replace('/', "\\")
            .to_ascii_lowercase()
    };
    norm(a) == norm(b)
}

pub(crate) fn default_config(mode: Mode, data_dir: &Path) -> Result<String> {
    let template = Config::example(mode);
    let dir = data_dir.display().to_string();
    if dir.contains('\'') {
        bail!("data directory {dir} contains a single quote");
    }
    let default = format!("'{}'", limits::DEFAULT_DATA_DIR);
    Ok(template.replacen(&default, &format!("'{dir}'"), 1))
}

fn manifest_path(bin: &Path, manifest: Option<&PathBuf>) -> PathBuf {
    manifest.cloned().unwrap_or_else(|| {
        bin.parent()
            .unwrap_or_else(|| Path::new("."))
            .join(MANIFEST_FILE)
    })
}

/// Builds the install plan (16.13). Reads the source (or installed) `wrapd.toml` and
/// `policy.toml`; changes nothing.
///
/// # Errors
/// Returns an error when the inputs are inconsistent: an unreadable or invalid `wrapd.toml`, a
/// `host.data_dir` that differs from `--data-dir`, a `--mode` that contradicts the
/// configuration, a relative binary path, or an invalid `policy.toml`.
pub fn plan_install(o: &InstallOptions) -> Result<Vec<Step>> {
    if !o.bin.is_absolute() {
        bail!(
            "the service binary path must be absolute: {}",
            o.bin.display()
        );
    }
    if !o.data_dir.is_absolute() {
        bail!(
            "the data directory must be absolute: {}",
            o.data_dir.display()
        );
    }
    let data = &o.data_dir;
    let config_dst = data.join(CONFIG_FILE);
    let policy_dst = data.join(crate::app::POLICY_FILE);

    // wrapd.toml: given, installed, or the 16.14 template.
    let (config_source, config_text) = if let Some(s) = &o.setup {
        (FileSource::Replace(s.config.clone()), s.config.clone())
    } else if let Some(src) = &o.config {
        let text = fs::read_to_string(src).with_context(|| format!("reading {}", src.display()))?;
        (FileSource::Copy(src.clone()), text)
    } else if config_dst.exists() {
        let text = fs::read_to_string(&config_dst)
            .with_context(|| format!("reading {}", config_dst.display()))?;
        (FileSource::Default(text.clone()), text)
    } else {
        let text = default_config(o.mode.unwrap_or(Mode::Listen), data)?;
        (FileSource::Default(text.clone()), text)
    };
    let cfg = Config::parse(&config_text).map_err(|e| anyhow!("wrapd.toml: {e}"))?;
    if !same_dir(&cfg.host.data_dir, data) {
        bail!(
            "wrapd.toml sets host.data_dir = {} but the install targets {}",
            cfg.host.data_dir.display(),
            data.display()
        );
    }
    if let Some(m) = o.mode {
        if m != cfg.mode() {
            bail!(
                "--mode {m} contradicts host.mode = {} in wrapd.toml",
                cfg.mode()
            );
        }
    }

    // policy.toml: given, installed, or the rule-less default.
    let (policy_source, policy_text) = if let Some(src) = &o.policy {
        let text = fs::read_to_string(src).with_context(|| format!("reading {}", src.display()))?;
        (FileSource::Copy(src.clone()), text)
    } else if policy_dst.exists() {
        let text = fs::read_to_string(&policy_dst)
            .with_context(|| format!("reading {}", policy_dst.display()))?;
        (FileSource::Default(text.clone()), text)
    } else {
        (
            FileSource::Default(DEFAULT_POLICY.to_owned()),
            DEFAULT_POLICY.to_owned(),
        )
    };
    let facts = scan_policy(&policy_text)?;

    // access.toml (4.5, 5.12): prepared by setup, installed, or one that admits nobody.
    let access_dst = data.join(crate::access::ACCESS_FILE);
    let access = if !cfg.access.enabled {
        None
    } else if let Some(s) = &o.setup {
        Some((FileSource::Replace(s.access.clone()), s.access.clone()))
    } else {
        let text = if access_dst.exists() {
            fs::read_to_string(&access_dst)
                .with_context(|| format!("reading {}", access_dst.display()))?
        } else {
            AccessDoc::default().to_text().map_err(anyhow::Error::msg)?
        };
        Some((FileSource::Default(text.clone()), text))
    };
    let network = match &access {
        Some((_, text)) => Some(
            AccessDoc::parse(text)
                .map_err(|e| anyhow!("access.toml: {e}"))?
                .network,
        ),
        None => None,
    };

    let virt = o.profile == Profile::Virtual;
    let ops = || Trustee::Account(AUDIT_OPERATORS.to_owned());
    let mut steps = Vec::new();

    // 0. `wrapd setup`: the running service holds its executable and the old configuration.
    if let Some(s) = &o.setup {
        steps.push(step("0", Action::StopService));
        if !same_dir(&s.exe, &o.bin) {
            steps.push(step(
                "0",
                Action::InstallBinary {
                    src: s.exe.clone(),
                    dst: o.bin.clone(),
                },
            ));
        }
    }

    // 1. WrapRunner.
    steps.push(step(
        "1",
        Action::CreateUser {
            name: RUNNER_ACCOUNT.to_owned(),
            comment: "WRAP runner account (run_as runner, PROTOCOL.md 16.3)".to_owned(),
            rotate: false,
            only_group: false,
        },
    ));
    steps.push(step(
        "1",
        Action::GrantRights {
            account: Trustee::Account(RUNNER_ACCOUNT.to_owned()),
            rights: vec![
                SE_BATCH_LOGON,
                SE_DENY_INTERACTIVE,
                SE_DENY_REMOTE_INTERACTIVE,
                SE_DENY_NETWORK,
                SE_DENY_SERVICE,
            ],
            optional: false,
        },
    ));
    // 1b. user:<name> of policy.toml.
    for user in &facts.users {
        steps.push(step(
            "1b",
            Action::GrantRights {
                account: Trustee::Account(user.clone()),
                rights: vec![SE_BATCH_LOGON],
                optional: true,
            },
        ));
    }
    // 2b. Audit operators group and the retention account (before the ACLs that name them).
    steps.push(step(
        "2b",
        Action::CreateGroup {
            name: AUDIT_OPERATORS.to_owned(),
            comment: "May delete or rewrite WRAP audit files (break-glass, PROTOCOL.md 15.1)"
                .to_owned(),
        },
    ));
    steps.push(step(
        "2b",
        Action::CreateUser {
            name: RETENTION_ACCOUNT.to_owned(),
            comment: "Runs the WRAP Audit Retention task (PROTOCOL.md 15.9)".to_owned(),
            rotate: true,
            only_group: true,
        },
    ));
    steps.push(step(
        "2b",
        Action::AddMember {
            group: AUDIT_OPERATORS.to_owned(),
            member: RETENTION_ACCOUNT.to_owned(),
        },
    ));
    steps.push(step(
        "2b",
        Action::GrantRights {
            account: Trustee::Account(RETENTION_ACCOUNT.to_owned()),
            rights: vec![
                SE_BATCH_LOGON,
                SE_DENY_INTERACTIVE,
                SE_DENY_REMOTE_INTERACTIVE,
                SE_DENY_NETWORK,
            ],
            optional: false,
        },
    ));

    // 2. Directories and their protected DACLs.
    let tree = OI | CI;
    steps.push(step(
        "2",
        Action::Dir {
            path: data.clone(),
            aces: vec![
                allow(Trustee::System, FULL, tree),
                allow(Trustee::Administrators, FULL, tree),
                allow(Trustee::Service, READ, 0),
            ],
        },
    ));
    let writable = vec![
        allow(Trustee::System, FULL, tree),
        allow(Trustee::Administrators, FULL, tree),
        allow(Trustee::Service, MODIFY, tree),
    ];
    for sub in [LEDGER_DIR, limits::RETENTION_SUBDIR] {
        steps.push(step(
            "2",
            Action::Dir {
                path: data.join(sub),
                aces: writable.clone(),
            },
        ));
    }
    let audit_aces = vec![
        deny(Trustee::Service, AUDIT_DIR_DENY, 0),
        deny(Trustee::Service, AUDIT_FILE_DENY, IO | OI),
        allow(Trustee::Service, AUDIT_DIR_SERVICE, 0),
        allow(Trustee::Administrators, READ, 0),
        allow(ops(), FULL, 0),
        allow(Trustee::System, FULL, 0),
        allow(Trustee::Service, AUDIT_FILE_ALLOW, IO | OI),
        allow(Trustee::OwnerRights, acl::READ_CONTROL, IO | OI),
        allow(Trustee::Administrators, READ, IO | OI),
        allow(ops(), FULL, IO | OI),
    ];
    let audit_dir = data.join(AUDIT_DIR);
    steps.push(step(
        "2",
        Action::Dir {
            path: audit_dir.clone(),
            aces: audit_aces.clone(),
        },
    ));
    steps.push(step(
        "2",
        Action::Dir {
            path: audit_dir.join(crate::audit::CAPTURE_DIR),
            aces: audit_aces,
        },
    ));
    steps.push(step(
        "2",
        Action::Dir {
            path: data.join(crate::policy::SESSIONS_SUBDIR),
            aces: vec![
                allow(Trustee::System, FULL, tree),
                allow(Trustee::Service, FULL, tree),
            ],
        },
    ));

    // 3. PKI (5.9).
    let mut pki_aces = vec![
        allow(Trustee::System, FULL, tree),
        allow(Trustee::Administrators, READ, tree),
    ];
    if virt {
        pki_aces.push(allow(Trustee::Service, READ, tree));
    }
    let t = &cfg.tls;
    let mut required = vec![t.host_cert.clone(), t.host_key.clone()];
    // With access keys the host can do without an Agents-CA (5.12).
    if !cfg.access.enabled {
        required.push(t.agents_ca.clone());
    }
    if cfg.mode() == Mode::Relay {
        required.extend(t.relays_ca.iter().cloned());
        required.extend(t.root.iter().cloned());
    }
    required.extend(t.agents_crl.iter().cloned());
    steps.push(step(
        "3",
        Action::Pki {
            dir: data.join(PKI_DIR),
            src: o.pki.clone(),
            aces: pki_aces,
            required,
        },
    ));

    // 4. policy.toml and wrapd.toml (16.13 step 2 ACL; 16.14).
    let conf_aces = vec![
        allow(Trustee::System, FULL, 0),
        allow(Trustee::Administrators, FULL, 0),
        allow(Trustee::Service, READ, 0),
    ];
    steps.push(step(
        "4",
        Action::File {
            path: policy_dst,
            source: policy_source,
            aces: conf_aces.clone(),
        },
    ));
    steps.push(step(
        "4",
        Action::File {
            path: config_dst.clone(),
            source: config_source,
            aces: conf_aces.clone(),
        },
    ));
    if let Some((source, _)) = access {
        steps.push(step(
            "4",
            Action::File {
                path: access_dst,
                source,
                aces: conf_aces,
            },
        ));
    }

    // 5. Service registration.
    steps.push(step(
        "5",
        Action::RegisterService {
            bin: o.bin.clone(),
            config: config_dst,
            profile: o.profile,
        },
    ));
    steps.push(step("5", Action::ServiceSidType));
    steps.push(step("5", Action::FailureActions));
    steps.push(step("5", Action::Preshutdown));
    if virt && facts.hard_quota {
        steps.push(step(
            "5",
            Action::GrantRights {
                account: Trustee::Service,
                rights: vec![privileges::SE_MANAGE_VOLUME],
                optional: false,
            },
        ));
    }

    // 6. Event Log manifest, forwarding, retention task.
    steps.push(step(
        "6",
        Action::InstallManifest {
            manifest: manifest_path(&o.bin, o.manifest.as_ref()),
            bin: o.bin.clone(),
        },
    ));
    steps.push(step(
        "6",
        Action::Note(
            "configure Windows Event Forwarding of WRAP/Operational to an off-box collector (15.1); not automated".to_owned(),
        ),
    ));
    steps.push(step(
        "6",
        Action::RetentionTask {
            bin: o.bin.clone(),
            audit_dir: audit_dir.clone(),
            days: cfg.audit.retention_days,
        },
    ));

    // 7. Firewall (listen mode) and long paths.
    match (&cfg.listen, o.no_firewall) {
        // The rule follows access.toml (4.5) when there is one, --firewall-remote otherwise.
        (Some(l), false) => match &network {
            Some(n) => steps.push(step("7", network_firewall(&o.bin, l.bind.port(), n))),
            None => steps.push(step(
                "7",
                Action::Firewall {
                    program: o.bin.clone(),
                    port: l.bind.port(),
                    remote: o.firewall_remote.clone(),
                    profiles: "domain,private",
                },
            )),
        },
        (Some(_), true) => steps.push(step(
            "7",
            Action::Note("firewall rule skipped (--no-firewall)".to_owned()),
        )),
        (None, _) => steps.push(step(
            "7",
            Action::Note(format!(
                "no inbound firewall rule in {} mode (16.9)",
                cfg.mode()
            )),
        )),
    }
    steps.push(step("7", Action::LongPaths));

    // 8. Clock.
    steps.push(step("8", Action::TimeSync));

    // 9. Start.
    if o.start {
        steps.push(step("9", Action::StartService { audit_dir }));
    } else {
        steps.push(step(
            "9",
            Action::Note(format!(
                "service not started (pass --start, or: sc start {SERVICE_NAME})"
            )),
        ));
    }
    Ok(steps)
}

/// The firewall step for a network gate (4.5): the same addresses, on every network profile
/// (Windows often files the Tailscale adapter or an office Wi-Fi under "public"), or no rule at
/// all when nobody is admitted.
fn network_firewall(program: &Path, port: u16, network: &Network) -> Action {
    match network.firewall_remote() {
        Some(remote) => Action::Firewall {
            program: program.to_path_buf(),
            port,
            remote,
            profiles: "any",
        },
        None => Action::RemoveFirewall,
    }
}

/// Brings the firewall rule of the installed service in line with `network` (`wrapd network`).
/// Returns what was done.
pub fn sync_firewall(port: u16, network: &Network) -> Result<String> {
    let Some(program) = service_binary()? else {
        return Ok("the service is not installed; no firewall rule was changed".to_owned());
    };
    let action = network_firewall(&program, port, network);
    let outcome = run_action(&action, &mut Ctx::default())?;
    Ok(format!("{action}: {outcome}"))
}

/// The executable the registered service runs; `None` when it is not registered.
pub fn service_binary() -> Result<Option<PathBuf>> {
    let Some(svc) = open_service(ServiceAccess::QUERY_CONFIG)? else {
        return Ok(None);
    };
    let line = svc
        .query_config()
        .context("QueryServiceConfig")?
        .executable_path;
    let line = line.to_string_lossy();
    let exe = match line.strip_prefix('"') {
        Some(rest) => rest.split('"').next().unwrap_or(rest),
        None => line.split(" service ").next().unwrap_or(&line),
    };
    Ok(Some(PathBuf::from(exe)))
}

/// Whether the service is registered and running: `(installed, running)`.
pub fn service_state() -> Result<(bool, bool)> {
    let Some(svc) = open_service(ServiceAccess::QUERY_STATUS)? else {
        return Ok((false, false));
    };
    let st = svc.query_status().context("QueryServiceStatus")?;
    Ok((true, st.current_state == ServiceState::Running))
}

/// Builds the uninstall plan: the reverse of [`plan_install`]. `host.data_dir` is kept unless
/// `purge`.
pub fn plan_uninstall(o: &UninstallOptions) -> Vec<Step> {
    let mut steps = vec![
        step("9", Action::StopService),
        step("5", Action::DeleteService),
        step("6", Action::RemoveTask),
        step(
            "6",
            Action::UninstallManifest {
                manifest: manifest_path(&o.bin, o.manifest.as_ref()),
            },
        ),
        step("7", Action::RemoveFirewall),
        step(
            "5",
            Action::RevokeRights {
                account: Trustee::Service,
                rights: vec![privileges::SE_MANAGE_VOLUME],
            },
        ),
        step(
            "2b",
            Action::DeleteUser {
                name: RETENTION_ACCOUNT.to_owned(),
            },
        ),
        step(
            "2b",
            Action::DeleteGroup {
                name: AUDIT_OPERATORS.to_owned(),
            },
        ),
        step(
            "1",
            Action::DeleteUser {
                name: RUNNER_ACCOUNT.to_owned(),
            },
        ),
        step(
            "1b",
            Action::Note(
                "SeBatchLogonRight granted to policy user:<name> accounts is left in place (it may predate the install)".to_owned(),
            ),
        ),
    ];
    if o.purge {
        steps.push(step(
            "2",
            Action::Purge {
                dir: o.data_dir.clone(),
            },
        ));
    } else {
        steps.push(step(
            "2",
            Action::Note(format!(
                "{} kept (ledger, retention, audit, pki, configuration); pass --purge to delete it",
                o.data_dir.display()
            )),
        ));
    }
    steps.push(step(
        "7",
        Action::Note("LongPathsEnabled left at its current value (system-wide setting)".to_owned()),
    ));
    steps.push(step(
        "8",
        Action::Note("w32time left running (system-wide service)".to_owned()),
    ));
    steps
}

// ---------------------------------------------------------------------------------------------
// Execution
// ---------------------------------------------------------------------------------------------

/// The result of one step.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The machine was changed.
    Changed(String),
    /// Already in the desired state.
    Unchanged(String),
    /// Not applicable here.
    Skipped(String),
    /// Done as far as possible; the operator should look.
    Warning(String),
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Outcome::Changed(s) => write!(f, "changed: {s}"),
            Outcome::Unchanged(s) => write!(f, "ok: {s}"),
            Outcome::Skipped(s) => write!(f, "skipped: {s}"),
            Outcome::Warning(s) => write!(f, "WARNING: {s}"),
        }
    }
}

/// State carried between steps.
#[derive(Default)]
struct Ctx {
    /// The rotated `WrapAuditRetention` password, handed to the task scheduler (step 6).
    retention_password: Option<String>,
}

/// Summary of an executed plan.
#[derive(Debug, Default)]
pub struct Report {
    /// Steps that changed something.
    pub changed: usize,
    /// Warnings, in order.
    pub warnings: Vec<String>,
}

/// Runs a plan, printing one line per step to `out`. Stops at the first failing step.
///
/// # Errors
/// Returns the first step error (with the step in its context), or an error if the process is
/// not elevated.
pub fn execute(steps: &[Step], out: &mut dyn Write) -> Result<Report> {
    let me = crate::win::token::Token::current_process().context("process token")?;
    if !me.is_elevated().unwrap_or(false) {
        bail!("wrapd install/uninstall must run elevated (as an administrator)");
    }
    // Re-ACLing the protected data directory (and purging it) needs these; administrators hold
    // them disabled.
    for p in [
        "SeRestorePrivilege",
        "SeBackupPrivilege",
        "SeTakeOwnershipPrivilege",
    ] {
        if let Err(e) = privileges::enable_process(p) {
            writeln!(out, "      note: could not enable {p}: {e}")?;
        }
    }
    let mut ctx = Ctx::default();
    let mut report = Report::default();
    for st in steps {
        writeln!(out, "{st}")?;
        let outcome = run_action(&st.action, &mut ctx).with_context(|| format!("step {st}"))?;
        writeln!(out, "      {outcome}")?;
        match outcome {
            Outcome::Changed(_) => report.changed += 1,
            Outcome::Warning(w) => report.warnings.push(format!("[{}] {w}", st.id)),
            Outcome::Unchanged(_) | Outcome::Skipped(_) => {}
        }
    }
    Ok(report)
}

/// `wrapd install`: plan, then print (`dry_run`) or execute.
///
/// # Errors
/// Planning or execution errors.
pub fn install(o: &InstallOptions, dry_run: bool, out: &mut dyn Write) -> Result<()> {
    let steps = plan_install(o)?;
    finish(&steps, dry_run, "install", out)
}

/// `wrapd uninstall`: plan, then print (`dry_run`) or execute.
///
/// # Errors
/// Execution errors.
pub fn uninstall(o: &UninstallOptions, dry_run: bool, out: &mut dyn Write) -> Result<()> {
    let steps = plan_uninstall(o);
    finish(&steps, dry_run, "uninstall", out)
}

fn finish(steps: &[Step], dry_run: bool, what: &str, out: &mut dyn Write) -> Result<()> {
    if dry_run {
        writeln!(out, "wrapd {what} plan (dry run, nothing changed):")?;
        out.write_all(render(steps).as_bytes())?;
        return Ok(());
    }
    let report = execute(steps, out)?;
    writeln!(
        out,
        "wrapd {what} complete: {} step(s) changed, {} warning(s)",
        report.changed,
        report.warnings.len()
    )?;
    for w in &report.warnings {
        writeln!(out, "  warning {w}")?;
    }
    Ok(())
}

fn run_action(a: &Action, ctx: &mut Ctx) -> Result<Outcome> {
    match a {
        Action::CreateUser {
            name,
            comment,
            rotate,
            only_group,
        } => create_user(name, comment, *rotate, *only_group, ctx),
        Action::GrantRights {
            account,
            rights,
            optional,
        } => grant_rights(account, rights, *optional),
        Action::CreateGroup { name, comment } => Ok(
            if accounts::create_local_group(name, comment).context("NetLocalGroupAdd")? {
                Outcome::Changed(format!("group {name} created"))
            } else {
                Outcome::Unchanged(format!("group {name} exists"))
            },
        ),
        Action::AddMember { group, member } => {
            let sid =
                sid::lookup_account(member).with_context(|| format!("looking up {member}"))?;
            Ok(
                if accounts::add_group_member(group, &sid).context("NetLocalGroupAddMembers")? {
                    Outcome::Changed(format!("{member} added to {group}"))
                } else {
                    Outcome::Unchanged(format!("{member} already in {group}"))
                },
            )
        }
        Action::Dir { path, aces } => ensure_dir(path, aces),
        Action::File { path, source, aces } => install_file(path, source, aces),
        Action::Pki {
            dir,
            src,
            aces,
            required,
        } => install_pki(dir, src.as_deref(), aces, required),
        Action::RegisterService {
            bin,
            config,
            profile,
        } => register_service(bin, config, *profile),
        Action::ServiceSidType => {
            let svc = open_service(ServiceAccess::CHANGE_CONFIG | ServiceAccess::QUERY_CONFIG)?
                .ok_or_else(|| anyhow!("service {SERVICE_NAME} is not registered"))?;
            if svc.get_config_service_sid_info().ok() == Some(ServiceSidType::Unrestricted) {
                return Ok(Outcome::Unchanged("already unrestricted".to_owned()));
            }
            svc.set_config_service_sid_info(ServiceSidType::Unrestricted)
                .context("ChangeServiceConfig2(SERVICE_CONFIG_SERVICE_SID_INFO)")?;
            Ok(Outcome::Changed("SERVICE_SID_TYPE_UNRESTRICTED".to_owned()))
        }
        Action::FailureActions => {
            // SC_ACTION_RESTART needs SERVICE_START on the handle.
            let svc = open_service(ServiceAccess::CHANGE_CONFIG | ServiceAccess::START)?
                .ok_or_else(|| anyhow!("service {SERVICE_NAME} is not registered"))?;
            let actions = limits::SCM_FAILURE_RESTART_MS
                .iter()
                .map(|ms| ServiceAction {
                    action_type: ServiceActionType::Restart,
                    delay: Duration::from_millis(*ms),
                })
                .collect();
            svc.update_failure_actions(ServiceFailureActions {
                reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(
                    limits::SCM_FAILURE_RESET_S,
                )),
                reboot_msg: None,
                command: None,
                actions: Some(actions),
            })
            .context("ChangeServiceConfig2(SERVICE_CONFIG_FAILURE_ACTIONS)")?;
            svc.set_failure_actions_on_non_crash_failures(true)
                .context("ChangeServiceConfig2(SERVICE_CONFIG_FAILURE_ACTIONS_FLAG)")?;
            Ok(Outcome::Changed("failure actions applied".to_owned()))
        }
        Action::Preshutdown => {
            let svc = open_service(ServiceAccess::CHANGE_CONFIG)?
                .ok_or_else(|| anyhow!("service {SERVICE_NAME} is not registered"))?;
            if crate::win::service::preshutdown_timeout_ms()
                .ok()
                .map(u64::from)
                == Some(limits::PRESHUTDOWN_TIMEOUT_MS)
            {
                return Ok(Outcome::Unchanged(format!(
                    "already {} ms",
                    limits::PRESHUTDOWN_TIMEOUT_MS
                )));
            }
            svc.set_preshutdown_timeout(Duration::from_millis(limits::PRESHUTDOWN_TIMEOUT_MS))
                .context("ChangeServiceConfig2(SERVICE_CONFIG_PRESHUTDOWN_INFO)")?;
            Ok(Outcome::Changed(format!(
                "{} ms",
                limits::PRESHUTDOWN_TIMEOUT_MS
            )))
        }
        Action::InstallManifest { manifest, bin } => install_manifest(manifest, bin),
        Action::RetentionTask {
            bin,
            audit_dir,
            days,
        } => retention_task(bin, audit_dir, *days, ctx),
        Action::Firewall {
            program,
            port,
            remote,
            profiles,
        } => firewall(program, *port, remote, profiles),
        Action::InstallBinary { src, dst } => install_binary(src, dst),
        Action::LongPaths => long_paths(),
        Action::TimeSync => Ok(time_sync()),
        Action::StartService { audit_dir } => start_service(audit_dir),
        Action::Note(_) => Ok(Outcome::Skipped("informational".to_owned())),
        Action::StopService => stop_service(),
        Action::DeleteService => delete_service(),
        Action::RemoveTask => remove_task(),
        Action::UninstallManifest { manifest } => uninstall_manifest(manifest),
        Action::RemoveFirewall => remove_firewall(),
        Action::RevokeRights { account, rights } => {
            let sid = match account.sid() {
                Ok(s) => s,
                Err(_) => return Ok(Outcome::Unchanged(format!("{account} does not exist"))),
            };
            let held = accounts::account_rights(&sid).context("LsaEnumerateAccountRights")?;
            let to_remove: Vec<&'static str> = rights
                .iter()
                .copied()
                .filter(|r| held.iter().any(|h| h.eq_ignore_ascii_case(r)))
                .collect();
            if to_remove.is_empty() {
                return Ok(Outcome::Unchanged("not held".to_owned()));
            }
            accounts::remove_account_rights(&sid, &to_remove).context("LsaRemoveAccountRights")?;
            Ok(Outcome::Changed(format!(
                "revoked {}",
                to_remove.join(", ")
            )))
        }
        Action::DeleteUser { name } => {
            let Ok(sid) = sid::lookup_account(name) else {
                return Ok(Outcome::Unchanged(format!("{name} does not exist")));
            };
            accounts::remove_all_account_rights(&sid).context("LsaRemoveAccountRights")?;
            Ok(if accounts::delete_user(name).context("NetUserDel")? {
                Outcome::Changed(format!("{name} deleted"))
            } else {
                Outcome::Unchanged(format!("{name} does not exist"))
            })
        }
        Action::DeleteGroup { name } => Ok(
            if accounts::delete_local_group(name).context("NetLocalGroupDel")? {
                Outcome::Changed(format!("{name} deleted"))
            } else {
                Outcome::Unchanged(format!("{name} does not exist"))
            },
        ),
        Action::Purge { dir } => purge(dir),
    }
}

/// A random password with upper, lower, digit and symbol characters (complexity policy).
fn random_password() -> String {
    const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
    const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
    const DIGIT: &[u8] = b"23456789";
    const SYMBOL: &[u8] = b"!#%+-.:=?@^_~";
    let mut rng = rand::rngs::OsRng;
    let mut pick = |set: &[u8]| char::from(set[rng.gen_range(0..set.len())]);
    let all: Vec<u8> = [UPPER, LOWER, DIGIT, SYMBOL].concat();
    let mut chars: Vec<char> = vec![pick(UPPER), pick(LOWER), pick(DIGIT), pick(SYMBOL)];
    while chars.len() < PASSWORD_LEN {
        chars.push(pick(&all));
    }
    // Shuffle so the class-guaranteeing characters are not always first.
    for i in (1..chars.len()).rev() {
        let j = rand::rngs::OsRng.gen_range(0..=i);
        chars.swap(i, j);
    }
    chars.into_iter().collect()
}

fn create_user(
    name: &str,
    comment: &str,
    rotate: bool,
    only_group: bool,
    ctx: &mut Ctx,
) -> Result<Outcome> {
    let password = random_password();
    let created = accounts::create_user(name, &password, comment).context("NetUserAdd")?;
    let mut what = if created {
        format!("{name} created")
    } else {
        format!("{name} exists")
    };
    let mut changed = created;
    if rotate {
        if !created {
            accounts::set_password(name, &password).context("NetUserSetInfo")?;
            what.push_str("; password rotated");
            changed = true;
        }
        ctx.retention_password = Some(password);
    }
    if only_group {
        let sid = sid::lookup_account(name).with_context(|| format!("looking up {name}"))?;
        let users = sid::lookup_name(&Sid::users()).context("resolving BUILTIN\\Users")?;
        let users = users.rsplit('\\').next().unwrap_or(&users).to_owned();
        if accounts::remove_group_member(&users, &sid).context("NetLocalGroupDelMembers")? {
            what.push_str("; removed from BUILTIN\\Users");
            changed = true;
        }
    }
    Ok(if changed {
        Outcome::Changed(what)
    } else {
        Outcome::Unchanged(what)
    })
}

fn grant_rights(account: &Trustee, rights: &[&'static str], optional: bool) -> Result<Outcome> {
    let sid = match account.sid() {
        Ok(s) => s,
        Err(e) if optional => {
            return Ok(Outcome::Warning(format!(
                "{account}: {e:#}; policy load will warn (Event Log 1302)"
            )))
        }
        Err(e) => return Err(e),
    };
    let held = accounts::account_rights(&sid).context("LsaEnumerateAccountRights")?;
    let missing: Vec<&'static str> = rights
        .iter()
        .copied()
        .filter(|r| !held.iter().any(|h| h.eq_ignore_ascii_case(r)))
        .collect();
    if missing.is_empty() {
        return Ok(Outcome::Unchanged("all rights held".to_owned()));
    }
    accounts::add_account_rights(&sid, &missing).context("LsaAddAccountRights")?;
    Ok(Outcome::Changed(format!("granted {}", missing.join(", "))))
}

fn ensure_dir(path: &Path, aces: &[AceSpec]) -> Result<Outcome> {
    let existed = path.is_dir();
    fs::create_dir_all(path).with_context(|| format!("creating {}", path.display()))?;
    let resolved = resolve(aces)?;
    acl::set_protected_dacl(path, None, &resolved)
        .with_context(|| format!("setting the DACL of {}", path.display()))?;
    Ok(if existed {
        Outcome::Unchanged("exists; DACL (re)applied".to_owned())
    } else {
        Outcome::Changed("created; DACL applied".to_owned())
    })
}

fn install_file(path: &Path, source: &FileSource, aces: &[AceSpec]) -> Result<Outcome> {
    let current = fs::read(path).ok();
    let outcome = match source {
        FileSource::Copy(src) => {
            let new = fs::read(src).with_context(|| format!("reading {}", src.display()))?;
            if current.as_deref() == Some(new.as_slice()) {
                Outcome::Unchanged("identical; DACL (re)applied".to_owned())
            } else {
                fs::write(path, &new).with_context(|| format!("writing {}", path.display()))?;
                Outcome::Changed(format!("copied from {}", src.display()))
            }
        }
        FileSource::Default(text) => {
            if current.is_some() {
                Outcome::Unchanged("kept the installed file; DACL (re)applied".to_owned())
            } else {
                fs::write(path, text).with_context(|| format!("writing {}", path.display()))?;
                Outcome::Changed("written with default content".to_owned())
            }
        }
        FileSource::Replace(text) => {
            if current.as_deref() == Some(text.as_bytes()) {
                Outcome::Unchanged("identical; DACL (re)applied".to_owned())
            } else {
                crate::access::replace_file(path, text)
                    .with_context(|| format!("writing {}", path.display()))?;
                Outcome::Changed("written".to_owned())
            }
        }
    };
    acl::set_protected_dacl(path, None, &resolve(aces)?)
        .with_context(|| format!("setting the DACL of {}", path.display()))?;
    Ok(outcome)
}

fn install_pki(
    dir: &Path,
    src: Option<&Path>,
    aces: &[AceSpec],
    required: &[PathBuf],
) -> Result<Outcome> {
    fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let mut copied = Vec::new();
    if let Some(src) = src {
        // The final DACL gives Administrators read only; open it up while copying.
        let staging = [
            Ace::allow(Sid::system(), FULL, OI | CI),
            Ace::allow(Sid::administrators(), FULL, OI | CI),
        ];
        acl::set_protected_dacl(dir, None, &staging)
            .with_context(|| format!("staging the DACL of {}", dir.display()))?;
        for name in PKI_FILES {
            let from = src.join(name);
            if !from.is_file() {
                continue;
            }
            let to = dir.join(name);
            let new = fs::read(&from).with_context(|| format!("reading {}", from.display()))?;
            if fs::read(&to).ok().as_deref() != Some(new.as_slice()) {
                fs::write(&to, &new).with_context(|| format!("writing {}", to.display()))?;
                copied.push(name);
            }
        }
    }
    acl::set_protected_dacl(dir, None, &resolve(aces)?)
        .with_context(|| format!("setting the DACL of {}", dir.display()))?;
    let missing: Vec<String> = required
        .iter()
        .filter(|p| !p.is_file())
        .map(|p| p.display().to_string())
        .collect();
    if !missing.is_empty() {
        return Ok(Outcome::Warning(format!(
            "missing TLS material (the service will not start without it): {}",
            missing.join(", ")
        )));
    }
    Ok(if copied.is_empty() {
        Outcome::Unchanged("PKI files present; DACL (re)applied".to_owned())
    } else {
        Outcome::Changed(format!("copied {}", copied.join(", ")))
    })
}

fn manager(access: ServiceManagerAccess) -> Result<ServiceManager> {
    ServiceManager::local_computer(None::<&str>, access).context("OpenSCManager")
}

fn is_missing_service(e: &windows_service::Error) -> bool {
    matches!(e, windows_service::Error::Winapi(io) if io.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST))
}

/// Opens the service; `None` when it is not registered.
fn open_service(access: ServiceAccess) -> Result<Option<windows_service::service::Service>> {
    let m = manager(ServiceManagerAccess::CONNECT)?;
    match m.open_service(SERVICE_NAME, access) {
        Ok(s) => Ok(Some(s)),
        Err(e) if is_missing_service(&e) => Ok(None),
        Err(e) => Err(e).context("OpenService"),
    }
}

/// The Event Log manifest, so a copied `wrapd.exe` needs no second file.
const MANIFEST_TEXT: &[u8] = include_bytes!("../wrap.man");

fn install_binary(src: &Path, dst: &Path) -> Result<Outcome> {
    let dir = dst.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    // The stopped service's process can hold its image a moment longer than the SCM says.
    let deadline = Instant::now() + COPY_WAIT;
    while let Err(e) = fs::copy(src, dst) {
        if Instant::now() >= deadline {
            return Err(e)
                .with_context(|| format!("copying {} to {}", src.display(), dst.display()));
        }
        std::thread::sleep(POLL);
    }
    let man = dir.join(MANIFEST_FILE);
    fs::write(&man, MANIFEST_TEXT).with_context(|| format!("writing {}", man.display()))?;
    Ok(Outcome::Changed(format!("{} installed", dst.display())))
}

fn register_service(bin: &Path, config: &Path, profile: Profile) -> Result<Outcome> {
    if !bin.is_file() {
        bail!("service binary {} does not exist", bin.display());
    }
    let info = ServiceInfo {
        name: SERVICE_NAME.into(),
        display_name: DISPLAY_NAME.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: bin.to_path_buf(),
        launch_arguments: vec![
            "service".into(),
            "--config".into(),
            config.as_os_str().to_owned(),
        ],
        dependencies: vec![],
        account_name: profile.account().map(Into::into),
        account_password: None,
    };
    let access = ServiceAccess::CHANGE_CONFIG | ServiceAccess::QUERY_CONFIG;
    let outcome = if let Some(svc) = open_service(access)? {
        svc.change_config(&info).context("ChangeServiceConfig")?;
        Outcome::Changed(
            "existing registration reconfigured (takes effect at next start)".to_owned(),
        )
    } else {
        let m = manager(ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?;
        m.create_service(&info, access).context("CreateService")?;
        Outcome::Changed("service created".to_owned())
    };
    if let Some(svc) = open_service(ServiceAccess::CHANGE_CONFIG)? {
        svc.set_description(
            "WRAP host service: authenticated remote execution for agents (docs/PROTOCOL.md)",
        )
        .context("ChangeServiceConfig2(SERVICE_CONFIG_DESCRIPTION)")?;
    }
    Ok(outcome)
}

fn wait_state(
    svc: &windows_service::service::Service,
    want: ServiceState,
    timeout: Duration,
) -> Result<windows_service::service::ServiceStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        let st = svc.query_status().context("QueryServiceStatus")?;
        if st.current_state == want {
            return Ok(st);
        }
        if want == ServiceState::Running && st.current_state == ServiceState::Stopped {
            bail!(
                "service stopped during start (exit code {:?})",
                st.exit_code
            );
        }
        if Instant::now() >= deadline {
            bail!(
                "service did not reach {want:?} within {} s (state {:?})",
                timeout.as_secs(),
                st.current_state
            );
        }
        std::thread::sleep(POLL);
    }
}

fn start_service(audit_dir: &Path) -> Result<Outcome> {
    let svc = open_service(ServiceAccess::START | ServiceAccess::QUERY_STATUS)?
        .ok_or_else(|| anyhow!("service {SERVICE_NAME} is not registered"))?;
    let st = svc.query_status().context("QueryServiceStatus")?;
    if st.current_state == ServiceState::Running {
        return Ok(Outcome::Unchanged("already running".to_owned()));
    }
    let started_at = std::time::SystemTime::now();
    match svc.start::<&str>(&[]) {
        Ok(()) => {}
        Err(windows_service::Error::Winapi(e))
            if e.raw_os_error() == Some(ERROR_SERVICE_ALREADY_RUNNING) => {}
        // The SCM reports ERROR_ACCESS_DENIED when the service account cannot open its own
        // executable: a virtual account (NT SERVICE\wrapd) cannot read a user's profile.
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(5) => {
            return Err(e).context(
                "StartService: access denied; the service account must be able to read and execute \
                 wrapd.exe (with --profile virtual, NT SERVICE\\wrapd cannot read files under a user \
                 profile: install wrapd.exe under %ProgramFiles% or pass such a path with --bin)",
            )
        }
        Err(e) => return Err(e).context("StartService"),
    }
    wait_state(&svc, ServiceState::Running, SERVICE_WAIT)?;
    // 16.13 step 9: confirm the service_start record.
    let deadline = Instant::now() + AUDIT_WAIT;
    loop {
        if audit_has_service_start(audit_dir, started_at) {
            return Ok(Outcome::Changed(
                "running; service_start audit record confirmed".to_owned(),
            ));
        }
        if Instant::now() >= deadline {
            return Ok(Outcome::Warning(format!(
                "running, but no service_start record found in {}",
                audit_dir.display()
            )));
        }
        std::thread::sleep(POLL);
    }
}

/// Whether an audit file modified since `since` holds a `service_start` record (the installer
/// runs as an administrator, which the 15.1 DACL grants read).
fn audit_has_service_start(audit_dir: &Path, since: std::time::SystemTime) -> bool {
    let Ok(entries) = fs::read_dir(audit_dir) else {
        return false;
    };
    entries.flatten().any(|e| {
        let name = e.file_name().to_string_lossy().into_owned();
        let fresh = e
            .metadata()
            .and_then(|m| m.modified())
            .map(|t| t + Duration::from_secs(2) >= since)
            .unwrap_or(false);
        name.starts_with("wrap-")
            && name.ends_with(".jsonl")
            && fresh
            && fs::read_to_string(e.path())
                .map(|t| t.contains("\"service_start\""))
                .unwrap_or(false)
    })
}

fn stop_service() -> Result<Outcome> {
    let Some(svc) = open_service(ServiceAccess::STOP | ServiceAccess::QUERY_STATUS)? else {
        return Ok(Outcome::Unchanged("not registered".to_owned()));
    };
    let st = svc.query_status().context("QueryServiceStatus")?;
    if st.current_state == ServiceState::Stopped {
        return Ok(Outcome::Unchanged("not running".to_owned()));
    }
    if st.current_state != ServiceState::StopPending {
        svc.stop().context("ControlService(STOP)")?;
    }
    wait_state(&svc, ServiceState::Stopped, SERVICE_WAIT)?;
    Ok(Outcome::Changed("stopped".to_owned()))
}

fn delete_service() -> Result<Outcome> {
    let Some(svc) = open_service(ServiceAccess::DELETE)? else {
        return Ok(Outcome::Unchanged("not registered".to_owned()));
    };
    match svc.delete() {
        Ok(()) => {}
        // ERROR_SERVICE_MARKED_FOR_DELETE: an earlier run already asked.
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(1072) => {}
        Err(e) => return Err(e).context("DeleteService"),
    }
    drop(svc);
    let deadline = Instant::now() + DELETE_WAIT;
    while open_service(ServiceAccess::QUERY_STATUS)?.is_some() {
        if Instant::now() >= deadline {
            return Ok(Outcome::Warning(
                "marked for deletion; it disappears when the last handle to it closes".to_owned(),
            ));
        }
        std::thread::sleep(POLL);
    }
    Ok(Outcome::Changed("deleted".to_owned()))
}

// --- external tools -------------------------------------------------------------------------

/// `%SystemRoot%\System32\<exe>`: tools are never resolved through `PATH`.
fn system32(exe: &str) -> PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    PathBuf::from(root).join("System32").join(exe)
}

fn powershell() -> PathBuf {
    system32(r"WindowsPowerShell\v1.0\powershell.exe")
}

/// Runs a tool with raw (already quoted) arguments and captures its output.
fn tool(exe: &Path, raw_args: &[String]) -> Result<Output> {
    let mut c = Command::new(exe);
    for a in raw_args {
        c.raw_arg(a);
    }
    c.stdin(Stdio::null())
        .output()
        .with_context(|| format!("running {}", exe.display()))
}

/// A tool's stdout and stderr on one line.
fn text(o: &Output) -> String {
    let one_line = |b: &[u8]| {
        String::from_utf8_lossy(b)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    };
    let (out, err) = (one_line(&o.stdout), one_line(&o.stderr));
    match (out.is_empty(), err.is_empty()) {
        (false, false) => format!("{out} | {err}"),
        (true, _) => err,
        (false, true) => out,
    }
}

fn quote(p: &Path) -> String {
    format!("\"{}\"", p.display())
}

/// PowerShell single-quoted literal.
fn ps_literal(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// `-EncodedCommand` payload (base64 of UTF-16LE).
fn ps_encode(script: &str) -> String {
    let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn run_ps(script: &str, env: &[(&str, &str)]) -> Result<Output> {
    let mut c = Command::new(powershell());
    c.args([
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-EncodedCommand",
    ])
    .arg(ps_encode(script))
    .stdin(Stdio::null());
    for (k, v) in env {
        c.env(k, v);
    }
    c.output().context("running powershell.exe")
}

fn install_manifest(manifest: &Path, bin: &Path) -> Result<Outcome> {
    if !manifest.is_file() {
        return Ok(Outcome::Warning(format!(
            "{} not found: the WRAP/Operational channel is not installed and Event Log mirroring stays off (16.12)",
            manifest.display()
        )));
    }
    let wevtutil = system32("wevtutil.exe");
    // Re-registering replaces an older registration (upgrade).
    let _ = tool(&wevtutil, &["um".to_owned(), quote(manifest)]);
    let o = tool(
        &wevtutil,
        &[
            "im".to_owned(),
            quote(manifest),
            format!("/rf:{}", quote(bin)),
            format!("/mf:{}", quote(bin)),
        ],
    )?;
    if !o.status.success() {
        bail!("wevtutil im failed: {}", text(&o));
    }
    Ok(Outcome::Changed("manifest registered".to_owned()))
}

fn uninstall_manifest(manifest: &Path) -> Result<Outcome> {
    if !manifest.is_file() {
        return Ok(Outcome::Skipped(format!(
            "{} not found",
            manifest.display()
        )));
    }
    let o = tool(
        &system32("wevtutil.exe"),
        &["um".to_owned(), quote(manifest)],
    )?;
    Ok(if o.status.success() {
        Outcome::Changed("manifest unregistered".to_owned())
    } else {
        Outcome::Unchanged(format!("not registered ({})", text(&o)))
    })
}

/// The task body (15.9): delete day files older than `days` (by the date in the file name),
/// then record each deleted log file with `wrapd audit-note retention <file>`.
fn retention_script(audit_dir: &Path, days: u32, bin: &Path) -> String {
    format!(
        "$ErrorActionPreference = 'Continue'\n\
         $dir = {dir}\n\
         $cut = (Get-Date).Date.AddDays(-{days}).ToString('yyyyMMdd')\n\
         Get-ChildItem -LiteralPath $dir -File -Filter 'wrap-*.jsonl' | Where-Object {{ $_.Name -match '^wrap-(\\d{{8}})' -and $Matches[1] -lt $cut }} | ForEach-Object {{\n\
         \x20 Remove-Item -LiteralPath $_.FullName -Force\n\
         \x20 if ($?) {{ & {bin} audit-note retention $_.Name }}\n\
         }}\n\
         $cap = Join-Path $dir 'capture'\n\
         if (Test-Path -LiteralPath $cap) {{\n\
         \x20 Get-ChildItem -LiteralPath $cap -File | Where-Object {{ $_.Name -match '^(\\d{{8}})-' -and $Matches[1] -lt $cut }} | Remove-Item -Force\n\
         }}\n",
        dir = ps_literal(&audit_dir.display().to_string()),
        bin = ps_literal(&bin.display().to_string()),
    )
}

fn retention_task(bin: &Path, audit_dir: &Path, days: u32, ctx: &Ctx) -> Result<Outcome> {
    let password = ctx
        .retention_password
        .as_deref()
        .ok_or_else(|| anyhow!("the {RETENTION_ACCOUNT} password was not set by step 2b"))?;
    let body = ps_encode(&retention_script(audit_dir, days, bin));
    let action_args =
        format!("-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {body}");
    let script = format!(
        "$ErrorActionPreference = 'Stop'\n\
         $pw = $env:WRAP_TASK_SECRET\n\
         Remove-Item Env:WRAP_TASK_SECRET\n\
         $a = New-ScheduledTaskAction -Execute {exe} -Argument {args}\n\
         $t = New-ScheduledTaskTrigger -Daily -At {at}\n\
         $s = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Hours 2)\n\
         Register-ScheduledTask -TaskName {name} -Description {desc} -Action $a -Trigger $t -Settings $s -User (\"$env:COMPUTERNAME\\\" + {user}) -Password $pw -RunLevel Limited -Force | Out-Null\n",
        exe = ps_literal(&powershell().display().to_string()),
        args = ps_literal(&action_args),
        at = ps_literal(RETENTION_TASK_AT),
        name = ps_literal(RETENTION_TASK),
        desc = ps_literal("Deletes WRAP audit files older than audit.retention_days (PROTOCOL.md 15.9)"),
        user = ps_literal(RETENTION_ACCOUNT),
    );
    let o = run_ps(&script, &[("WRAP_TASK_SECRET", password)])?;
    if !o.status.success() {
        bail!("Register-ScheduledTask failed: {}", text(&o));
    }
    Ok(Outcome::Changed(format!(
        "task registered (or replaced) as {RETENTION_ACCOUNT}"
    )))
}

fn task_exists() -> Result<bool> {
    let o = tool(
        &system32("schtasks.exe"),
        &[
            "/Query".to_owned(),
            "/TN".to_owned(),
            format!("\"{RETENTION_TASK}\""),
        ],
    )?;
    Ok(o.status.success())
}

fn remove_task() -> Result<Outcome> {
    if !task_exists()? {
        return Ok(Outcome::Unchanged("no such task".to_owned()));
    }
    let o = tool(
        &system32("schtasks.exe"),
        &[
            "/Delete".to_owned(),
            "/TN".to_owned(),
            format!("\"{RETENTION_TASK}\""),
            "/F".to_owned(),
        ],
    )?;
    if !o.status.success() {
        bail!("schtasks /Delete failed: {}", text(&o));
    }
    Ok(Outcome::Changed("task deleted".to_owned()))
}

fn netsh(args: &[String]) -> Result<Output> {
    let mut all = vec!["advfirewall".to_owned(), "firewall".to_owned()];
    all.extend_from_slice(args);
    tool(&system32("netsh.exe"), &all)
}

fn firewall_rule_exists() -> Result<bool> {
    let o = netsh(&[
        "show".to_owned(),
        "rule".to_owned(),
        format!("name=\"{FIREWALL_RULE}\""),
    ])?;
    Ok(o.status.success())
}

fn firewall(program: &Path, port: u16, remote: &str, profiles: &str) -> Result<Outcome> {
    if remote.contains('"') || remote.contains(' ') {
        bail!("invalid firewall remote address list: {remote}");
    }
    let existed = firewall_rule_exists()?;
    if existed {
        // Replace rather than merge, so a changed port, program or scope converges.
        let o = netsh(&[
            "delete".to_owned(),
            "rule".to_owned(),
            format!("name=\"{FIREWALL_RULE}\""),
        ])?;
        if !o.status.success() {
            bail!("netsh delete rule failed: {}", text(&o));
        }
    }
    let o = netsh(&[
        "add".to_owned(),
        "rule".to_owned(),
        format!("name=\"{FIREWALL_RULE}\""),
        "dir=in".to_owned(),
        "action=allow".to_owned(),
        "protocol=TCP".to_owned(),
        format!("localport={port}"),
        format!("program={}", quote(program)),
        format!("remoteip={remote}"),
        format!("profile={profiles}"),
    ])?;
    if !o.status.success() {
        bail!("netsh add rule failed: {}", text(&o));
    }
    Ok(Outcome::Changed(if existed {
        "rule replaced".to_owned()
    } else {
        "rule created".to_owned()
    }))
}

fn remove_firewall() -> Result<Outcome> {
    if !firewall_rule_exists()? {
        return Ok(Outcome::Unchanged("no such rule".to_owned()));
    }
    let o = netsh(&[
        "delete".to_owned(),
        "rule".to_owned(),
        format!("name=\"{FIREWALL_RULE}\""),
    ])?;
    if !o.status.success() {
        bail!("netsh delete rule failed: {}", text(&o));
    }
    Ok(Outcome::Changed("rule deleted".to_owned()))
}

const FS_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\FileSystem";

fn long_paths() -> Result<Outcome> {
    let reg = system32("reg.exe");
    let q = tool(
        &reg,
        &[
            "query".to_owned(),
            quote(Path::new(FS_KEY)),
            "/v".to_owned(),
            "LongPathsEnabled".to_owned(),
        ],
    )?;
    if q.status.success() && String::from_utf8_lossy(&q.stdout).contains("0x1") {
        return Ok(Outcome::Unchanged("already 1".to_owned()));
    }
    let o = tool(
        &reg,
        &[
            "add".to_owned(),
            quote(Path::new(FS_KEY)),
            "/v".to_owned(),
            "LongPathsEnabled".to_owned(),
            "/t".to_owned(),
            "REG_DWORD".to_owned(),
            "/d".to_owned(),
            "1".to_owned(),
            "/f".to_owned(),
        ],
    )?;
    if !o.status.success() {
        bail!("reg add failed: {}", text(&o));
    }
    Ok(Outcome::Changed("LongPathsEnabled = 1".to_owned()))
}

fn time_sync() -> Outcome {
    let mut problems = Vec::new();
    match tool(
        &system32("sc.exe"),
        &[
            "config".to_owned(),
            "w32time".to_owned(),
            "start=".to_owned(),
            "auto".to_owned(),
        ],
    ) {
        Ok(o) if o.status.success() => {}
        Ok(o) => problems.push(format!("sc config w32time: {}", text(&o))),
        Err(e) => problems.push(format!("{e:#}")),
    }
    match tool(
        &system32("net.exe"),
        &["start".to_owned(), "w32time".to_owned()],
    ) {
        Ok(o) if o.status.success() || text(&o).contains(NET_ALREADY_STARTED) => {}
        Ok(o) => problems.push(format!("net start w32time: {}", text(&o))),
        Err(e) => problems.push(format!("{e:#}")),
    }
    match tool(
        &system32("w32tm.exe"),
        &["/resync".to_owned(), "/nowait".to_owned()],
    ) {
        Ok(o) if o.status.success() => {}
        Ok(o) => problems.push(format!("w32tm /resync: {}", text(&o))),
        Err(e) => problems.push(format!("{e:#}")),
    }
    if problems.is_empty() {
        Outcome::Changed("w32time automatic and running; resync requested".to_owned())
    } else {
        Outcome::Warning(format!(
            "clock synchronisation not confirmed (5.8): {}",
            problems.join("; ")
        ))
    }
}

/// Re-ACLs `dir` top-down (owner Administrators, protected, Administrators and SYSTEM full) so
/// that an administrator can delete it — the audit and session DACLs deliberately deny that
/// (15.1, 12.5) — then deletes it. Reparse points are never followed: they are removed as links.
fn purge(dir: &Path) -> Result<Outcome> {
    if !dir.exists() {
        return Ok(Outcome::Unchanged(format!(
            "{} does not exist",
            dir.display()
        )));
    }
    let aces = [
        Ace::allow(Sid::administrators(), FULL, OI | CI),
        Ace::allow(Sid::system(), FULL, OI | CI),
    ];
    let admins = Sid::administrators();
    let mut failures = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(p) = stack.pop() {
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            continue;
        }
        if let Err(e) = acl::set_protected_dacl(&p, Some(&admins), &aces) {
            failures.push(format!("{}: {e}", p.display()));
        }
        if meta.is_dir() {
            match fs::read_dir(&p) {
                Ok(rd) => stack.extend(rd.flatten().map(|e| e.path())),
                Err(e) => failures.push(format!("{}: {e}", p.display())),
            }
        }
    }
    fs::remove_dir_all(dir).with_context(|| {
        format!(
            "deleting {} (ACL problems: {})",
            dir.display(),
            if failures.is_empty() {
                "none".to_owned()
            } else {
                failures.join("; ")
            }
        )
    })?;
    Ok(Outcome::Changed(format!("{} deleted", dir.display())))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(dir: &Path, name: &str, text: &str) -> PathBuf {
        let p = dir.join(name);
        fs::write(&p, text).expect("write");
        p
    }

    fn opts(tmp: &Path) -> InstallOptions {
        InstallOptions {
            profile: Profile::System,
            mode: None,
            data_dir: tmp.join("data"),
            bin: tmp.join("bin").join("wrapd.exe"),
            config: None,
            policy: None,
            pki: None,
            manifest: None,
            firewall_remote: "localsubnet".to_owned(),
            no_firewall: false,
            start: true,
            setup: None,
        }
    }

    #[test]
    fn dry_run_plan_follows_the_checklist_and_changes_nothing() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let o = opts(tmp.path());
        let steps = plan_install(&o).expect("plan");
        let ids: Vec<&str> = steps.iter().map(|s| s.id).collect();
        assert_eq!(
            ids,
            [
                "1", "1", "2b", "2b", "2b", "2b", "2", "2", "2", "2", "2", "2", "3", "4", "4", "5",
                "5", "5", "5", "6", "6", "6", "7", "7", "8", "9"
            ]
        );
        let text = render(&steps);
        // Planning has no side effects.
        assert!(
            !o.data_dir.exists(),
            "plan_install created {}",
            o.data_dir.display()
        );
        let has = |needle: &str| {
            assert!(text.contains(needle), "plan lacks {needle:?}:\n{text}");
        };
        has("create local account WrapRunner (random password)");
        has("grant SeBatchLogonRight, SeDenyInteractiveLogonRight, SeDenyRemoteInteractiveLogonRight, SeDenyNetworkLogonRight, SeDenyServiceLogonRight to WrapRunner");
        has("create local group WRAP Audit Operators");
        has("create local account WrapAuditRetention (random password, rotated on every install; removed from BUILTIN\\Users)");
        has("add WrapAuditRetention to WRAP Audit Operators");
        // 15.1 audit DACL, exactly.
        has("audit with protected DACL [NT SERVICE\\wrapd:DENY 0xD0040, NT SERVICE\\wrapd:DENY 0xD0112(OI|IO), NT SERVICE\\wrapd:0x1000A3, Administrators:READ, WRAP Audit Operators:FULL, SYSTEM:FULL, NT SERVICE\\wrapd:0x100085(OI|IO), OWNER RIGHTS:0x20000(OI|IO), Administrators:READ(OI|IO), WRAP Audit Operators:FULL(OI|IO)]");
        has("capture with protected DACL [NT SERVICE\\wrapd:DENY");
        has("ledger with protected DACL [SYSTEM:FULL(OI|CI), Administrators:FULL(OI|CI), NT SERVICE\\wrapd:MODIFY(OI|CI)]");
        has("sessions with protected DACL [SYSTEM:FULL(OI|CI), NT SERVICE\\wrapd:FULL(OI|CI)]");
        // 5.9 under system: no service ACE on pki.
        has("keep PKI files in");
        has("with protected DACL [SYSTEM:FULL(OI|CI), Administrators:READ(OI|CI)]; require");
        has("policy.toml (default content, only if absent)");
        has("wrapd.toml (default content, only if absent)");
        has("profile system as LocalSystem");
        has("service --config");
        has("SERVICE_SID_TYPE_UNRESTRICTED");
        has("restart after 5000/30000/60000 ms, reset period 86400 s");
        has("set preshutdown timeout to 30000 ms");
        has("wevtutil im");
        has("scheduled task \"WRAP Audit Retention\" as WrapAuditRetention");
        has("older than 90 days");
        has("firewall rule \"WRAP wrapd\": inbound TCP 9727");
        has("remoteip localsubnet, profiles domain,private");
        has("LongPathsEnabled = 1");
        has("w32time");
        has("start wrapd; confirm a service_start record");
        assert!(!text.contains("SeManageVolumePrivilege"), "{text}");
        // The default config written at install parses and points at the data directory.
        let Some(Action::File {
            source: FileSource::Default(cfg_text),
            ..
        }) = steps
            .iter()
            .find(|s| matches!(&s.action, Action::File { path, .. } if path.ends_with(CONFIG_FILE)))
            .map(|s| s.action.clone())
        else {
            panic!("no wrapd.toml step");
        };
        let cfg = Config::parse(&cfg_text).expect("default config parses");
        assert!(same_dir(&cfg.host.data_dir, &o.data_dir));
    }

    #[test]
    fn virtual_profile_with_users_and_hard_quota() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut o = opts(tmp.path());
        o.profile = Profile::Virtual;
        o.start = false;
        let data = o.data_dir.display().to_string();
        o.config = Some(write(
            tmp.path(),
            "wrapd.toml",
            &format!(
                "[host]\nmode = \"relay\"\ndata_dir = '{data}'\n\n[relay]\naddr = \"relay.example:9728\"\nuri = \"wrap://relay/edge-01\"\n"
            ),
        ));
        o.policy = Some(write(
            tmp.path(),
            "policy.toml",
            "[defaults]\nscratch_quota_mode = \"hard\"\n\n[[rule]]\nprincipal = \"wrap://agent/*\"\nrun_as_allowed = [\"restricted\", \"user:alice\"]\ndefault_run_as = \"user:bob\"\n",
        ));
        o.pki = Some(tmp.path().join("pki-src"));
        let steps = plan_install(&o).expect("plan");
        let text = render(&steps);
        let has = |needle: &str| assert!(text.contains(needle), "plan lacks {needle:?}:\n{text}");
        has("[1b] grant SeBatchLogonRight to alice (warn if the account does not exist)");
        has("[1b] grant SeBatchLogonRight to bob");
        has("profile virtual as NT SERVICE\\wrapd");
        has("[ 5] grant SeManageVolumePrivilege to NT SERVICE\\wrapd");
        has("Administrators:READ(OI|CI), NT SERVICE\\wrapd:READ(OI|CI)]");
        has("copy PKI files from");
        has("relays-ca.crt");
        has("root.crt");
        has("no inbound firewall rule in relay mode");
        has("service not started");
        has("install ");
        assert!(text.contains(&format!(
            "from {}",
            tmp.path().join("policy.toml").display()
        )));
        assert!(!o.data_dir.exists());
    }

    #[test]
    fn inconsistent_inputs_are_refused() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut o = opts(tmp.path());
        o.config = Some(write(
            tmp.path(),
            "wrapd.toml",
            "[host]\nmode = \"listen\"\ndata_dir = 'D:\\Elsewhere'\n",
        ));
        assert!(plan_install(&o).is_err(), "data_dir mismatch accepted");
        let mut o = opts(tmp.path());
        o.mode = Some(Mode::Relay);
        o.config = Some(write(
            tmp.path(),
            "wrapd2.toml",
            &format!(
                "[host]\nmode = \"listen\"\ndata_dir = '{}'\n",
                o.data_dir.display()
            ),
        ));
        assert!(plan_install(&o).is_err(), "mode mismatch accepted");
        let mut o = opts(tmp.path());
        o.bin = PathBuf::from("wrapd.exe");
        assert!(plan_install(&o).is_err(), "relative binary accepted");
    }

    #[test]
    fn uninstall_plan_reverses_and_keeps_data_unless_purge() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut u = UninstallOptions {
            data_dir: tmp.path().join("data"),
            bin: tmp.path().join("wrapd.exe"),
            manifest: None,
            purge: false,
        };
        let kept = render(&plan_uninstall(&u));
        assert!(
            kept.starts_with("[ 9] stop service wrapd if running\n[ 5] delete service wrapd\n"),
            "{kept}"
        );
        for needle in [
            "delete scheduled task \"WRAP Audit Retention\"",
            "wevtutil um",
            "delete firewall rule \"WRAP wrapd\"",
            "remove all rights of WrapAuditRetention and delete the local account",
            "delete local group WRAP Audit Operators",
            "remove all rights of WrapRunner and delete the local account",
            "kept (ledger, retention, audit, pki, configuration)",
        ] {
            assert!(kept.contains(needle), "lacks {needle:?}:\n{kept}");
        }
        assert!(!kept.contains("take ownership"), "{kept}");
        u.purge = true;
        let purged = render(&plan_uninstall(&u));
        assert!(purged.contains("take ownership of and delete"), "{purged}");
    }

    #[test]
    fn policy_scan() {
        let f = scan_policy(
            "[[rule]]\nprincipal = \"a\"\nrun_as_allowed = [\"user:Zed\", \"runner\", \"user:amy\", \"user:zed\"]\n[rule.limits]\nscratch_quota_mode = \"hard\"\n",
        )
        .expect("scan");
        assert_eq!(f.users, ["Zed", "amy"]);
        assert!(f.hard_quota);
        assert_eq!(
            scan_policy(DEFAULT_POLICY).expect("scan"),
            PolicyFacts::default()
        );
    }

    #[test]
    fn retention_script_quotes_paths() {
        let s = retention_script(
            Path::new(r"C:\Data's\audit"),
            30,
            Path::new(r"C:\WRAP\wrapd.exe"),
        );
        assert!(s.contains(r"$dir = 'C:\Data''s\audit'"), "{s}");
        assert!(s.contains("AddDays(-30)"), "{s}");
        assert!(
            s.contains(r"& 'C:\WRAP\wrapd.exe' audit-note retention $_.Name"),
            "{s}"
        );
        assert!(s.contains(r"'^wrap-(\d{8})'"), "{s}");
    }

    #[test]
    fn passwords_meet_complexity() {
        for _ in 0..32 {
            let p = random_password();
            assert_eq!(p.len(), PASSWORD_LEN);
            assert!(p.chars().any(|c| c.is_ascii_uppercase()));
            assert!(p.chars().any(|c| c.is_ascii_lowercase()));
            assert!(p.chars().any(|c| c.is_ascii_digit()));
            assert!(p.chars().any(|c| !c.is_ascii_alphanumeric()));
        }
    }
}
