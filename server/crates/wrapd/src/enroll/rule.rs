//! The policy rule `wrapd pair approve` writes (PROTOCOL.md 5.10): one `[[rule]]` block between
//! the marker comments `# wrapd pair: wrap://agent/<name> (begin)` and `(end)`, appended to
//! `policy.toml` or (with `--replace`) replacing an earlier block for the same principal in
//! place. Access is defined only by explicit rules, and the default block is a starting point
//! for the operator to edit: the principal exactly, the ten verbs, `cmd.exe` and
//! `powershell.exe` by full path (shells: they can run any program as the `run_as` identity,
//! 13.5), no read or write roots (no file access beyond the session scratch directory), and no
//! `run_as` or limits (the profile defaults of 13.3 apply). `--preset full` writes the widest
//! rule the 13.3/13.5 model accepts instead ([`full_rule_body`]), pinned to the certificate the
//! approval issues; `--repin` renews a pinned block by adding the new certificate's `fp` to its
//! `pin` set and keeping the rest ([`repin_body`]). `--rule <file>` supplies another body, whose
//! `principal` is overwritten.

use std::path::Path;

use crate::policy::{check_rule_text, principals_matching, VERBS};

/// The begin marker of a block.
pub fn begin_marker(principal: &str) -> String {
    format!("# wrapd pair: {principal} (begin)")
}

/// The end marker of a block.
pub fn end_marker(principal: &str) -> String {
    format!("# wrapd pair: {principal} (end)")
}

/// The Windows directory without a trailing separator: on Windows from
/// `GetSystemWindowsDirectoryW`, so the caller's environment cannot move it; elsewhere from
/// `%SystemRoot%`. `None` when it cannot be determined.
pub fn windows_dir() -> Option<String> {
    #[cfg(windows)]
    {
        let mut buf = [0u16; 512];
        // SAFETY: `buf` is a valid, writable buffer; the call writes at most its length.
        let n = unsafe {
            windows::Win32::System::SystemInformation::GetSystemWindowsDirectoryW(Some(&mut buf))
        } as usize;
        if n == 0 || n >= buf.len() {
            return None;
        }
        let dir = String::from_utf16_lossy(&buf[..n]);
        let dir = dir.trim_end_matches(['\\', '/']);
        (!dir.is_empty()).then(|| dir.to_owned())
    }
    #[cfg(not(windows))]
    {
        std::env::var("SystemRoot")
            .ok()
            .map(|s| s.trim().trim_end_matches(['\\', '/']).to_owned())
            .filter(|s| !s.is_empty())
    }
}

/// `<Windows directory>\System32` (`C:\Windows\System32` when it cannot be determined; the
/// starting rule names only programs there and no roots, so a wrong guess grants nothing).
fn system32() -> String {
    let root = windows_dir().unwrap_or_else(|| r"C:\Windows".to_owned());
    format!(r"{root}\System32")
}

/// The default rule body for `principal` (see the module documentation).
pub fn default_rule_body(principal: &str) -> String {
    let verbs = VERBS
        .iter()
        .map(|v| format!("\"{v}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let sys32 = system32();
    format!(
        "[[rule]]\n\
         principal      = \"{principal}\"\n\
         allowed_verbs  = [{verbs}]\n\
         exec_allowlist = ['{sys32}\\cmd.exe', '{sys32}\\WindowsPowerShell\\v1.0\\powershell.exe']\n\
         read_roots     = []\n\
         write_roots    = []\n"
    )
}

/// The rule templates of `wrapd pair approve --preset` (5.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, clap::ValueEnum)]
pub enum Preset {
    /// The starting rule (the default).
    #[default]
    Narrow,
    /// The widest rule the policy accepts, pinned to the new certificate.
    Full,
}

/// The `pin` a full-preset or re-pinned body carries while the approval is checked, before the
/// certificate exists. `commit` builds the body again with the issued certificate's `fp` (no
/// text substitution), and any 64-hex value checks the same way (13.3), so the checked file
/// and the written one differ only in that value.
pub const PIN_PLACEHOLDER: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// The first line of a full-preset body after `[[rule]]`: how a block written by
/// `--preset full` is recognised.
pub const FULL_PRESET_MARK: &str = "# wrapd pair approve --preset full";

/// What the full preset needs to know about the host it is written for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostLayout {
    /// The Windows directory, e.g. `C:\Windows`.
    pub system_root: String,
    /// The fixed local drives (`DRIVE_FIXED`) whose root is their own volume (a `subst` letter
    /// resolves to another drive's directory and is left out), upper-case letters.
    pub fixed_drives: Vec<char>,
    /// PowerShell 7 at `%ProgramFiles%\PowerShell\7\pwsh.exe`, when it is installed there.
    pub pwsh: Option<String>,
    /// `%ProgramData%`, e.g. `C:\ProgramData`.
    pub program_data: Option<String>,
}

impl HostLayout {
    /// The layout of this machine; an error when the Windows directory cannot be determined or
    /// holds no `System32\cmd.exe` (the full preset is written for the host it runs on).
    pub fn current() -> Result<Self, String> {
        let env = |name: &str| {
            std::env::var(name)
                .ok()
                .map(|s| s.trim().trim_end_matches(['\\', '/']).to_owned())
                .filter(|s| !s.is_empty())
        };
        let system_root =
            windows_dir().ok_or("cannot determine the Windows directory of this host")?;
        let cmd = format!(r"{system_root}\System32\cmd.exe");
        if !Path::new(&cmd).is_file() {
            return Err(format!(
                "{cmd} does not exist; --preset full is written for the host it runs on"
            ));
        }
        let pwsh = env("ProgramFiles")
            .map(|pf| format!(r"{pf}\PowerShell\7\pwsh.exe"))
            .filter(|p| Path::new(p).is_file());
        let mut fixed_drives: Vec<char> = fixed_drives()
            .into_iter()
            .filter(|d| is_own_root(*d))
            .collect();
        if let Some(d) = drive_of(&system_root) {
            if !fixed_drives.contains(&d) {
                fixed_drives.push(d);
                fixed_drives.sort_unstable();
            }
        }
        Ok(HostLayout {
            system_root,
            fixed_drives,
            pwsh,
            program_data: env("ProgramData"),
        })
    }
}

/// The fixed local drives of this machine (removable, network, optical and RAM drives are left
/// out: 13.4 step 4 refuses paths on them anyway).
#[cfg(windows)]
fn fixed_drives() -> Vec<char> {
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
    use windows::Win32::System::WindowsProgramming::DRIVE_FIXED;
    // SAFETY: GetLogicalDrives takes no arguments and only returns a bit mask.
    let mask = unsafe { GetLogicalDrives() };
    let mut out = Vec::new();
    for i in 0..26u8 {
        if mask & (1 << i) == 0 {
            continue;
        }
        let letter = char::from(b'A' + i);
        let root: Vec<u16> = format!("{letter}:\\").encode_utf16().chain([0]).collect();
        // SAFETY: `root` is a NUL-terminated UTF-16 string that outlives the call.
        if unsafe { GetDriveTypeW(PCWSTR(root.as_ptr())) } == DRIVE_FIXED {
            out.push(letter);
        }
    }
    out
}

#[cfg(not(windows))]
fn fixed_drives() -> Vec<char> {
    vec!['C']
}

/// The drive's root resolves to itself (the host canonicalises roots to their final path,
/// 13.4): a `subst` letter resolves to a directory of another drive, and as a write root it
/// could cover the allowlisted programs there.
fn is_own_root(letter: char) -> bool {
    match std::fs::canonicalize(format!("{letter}:\\")) {
        Ok(p) => {
            let s = p.to_string_lossy().to_ascii_uppercase();
            let s = s.strip_prefix(r"\\?\").unwrap_or(&s);
            s.trim_end_matches('\\') == format!("{letter}:")
        }
        Err(_) => false,
    }
}

/// The upper-case drive letter of a drive-letter path.
fn drive_of(path: &str) -> Option<char> {
    let mut chars = path.chars();
    let letter = chars.next()?.to_ascii_uppercase();
    (letter.is_ascii_uppercase() && chars.next() == Some(':')).then_some(letter)
}

/// A TOML string for `s` (a literal string when it can be one).
fn toml_str(s: &str) -> String {
    toml::Value::String(s.to_owned()).to_string()
}

fn toml_list<S: AsRef<str>>(items: &[S]) -> String {
    let inner = items
        .iter()
        .map(|s| toml_str(s.as_ref()))
        .collect::<Vec<_>>()
        .join(", ");
    format!("[{inner}]")
}

/// The full-preset rule body for `principal` (5.10): the widest rule the 13.3 model and the
/// 13.5 load-time checks accept, so it loads like any other rule and keeps every check:
///
/// - `pin`: `pins` (the certificate the approval issues): another certificate for the name gets
///   nothing;
/// - every verb;
/// - `exec_allowlist`: `cmd.exe`, `powershell.exe` and `pwsh.exe` (7, when installed under
///   `%ProgramFiles%`) by full path, so bare names resolve, plus every program directly in the
///   Windows directory and `System32` (globs never cross a separator and `**` is refused,
///   13.5; the shells start anything else);
/// - `read_roots`: every fixed drive's root;
/// - `write_roots`: every fixed drive's root except a drive that holds an allowlisted program
///   (13.5 refuses an allowlist entry under a write root: an agent that can write the image
///   controls what runs); on that drive `<drive>:\Users` (the system drive) and `%ProgramData%`
///   instead;
/// - `env_allow = ["*"]` (the protected names of 13.6 stay protected; no `env_allow_dangerous`);
/// - `run_as_allowed`: `runner`, `restricted`, `service` only when `include_service` (the host
///   has `service.allow_service_run_as = true` at approval, so the rule never carries a grant
///   the host is not making), and `user:<name>` for each `run_as_users` entry, with
///   `elevation_allowed` (13.7: elevation needs a `user:<name>` run-as and the `system`
///   profile); the profile intersection of 16.2 still applies at `hello`;
/// - `process_scope_all`, `kill_outside_session`, `cmdline_in_list`.
///
/// Limits and `[rule.audit]` are not set: `[defaults]`, the host maxima and the audit apply.
pub fn full_rule_body(
    principal: &str,
    pins: &[String],
    layout: &HostLayout,
    run_as_users: &[String],
    include_service: bool,
) -> String {
    let root = layout.system_root.trim_end_matches(['\\', '/']);
    let sys32 = format!(r"{root}\System32");
    let mut exec = vec![
        format!(r"{sys32}\cmd.exe"),
        format!(r"{sys32}\WindowsPowerShell\v1.0\powershell.exe"),
    ];
    if let Some(p) = &layout.pwsh {
        exec.push(p.clone());
    }
    exec.push(format!(r"{sys32}\*.exe"));
    exec.push(format!(r"{root}\*.exe"));
    let exec_drives: Vec<char> = exec.iter().filter_map(|e| drive_of(e)).collect();

    let mut drives = layout.fixed_drives.clone();
    if let Some(d) = drive_of(root) {
        drives.push(d);
    }
    drives.sort_unstable();
    drives.dedup();
    let read_roots: Vec<String> = drives.iter().map(|d| format!(r"{d}:\")).collect();
    let mut write_roots: Vec<String> = Vec::new();
    for d in &drives {
        if !exec_drives.contains(d) {
            write_roots.push(format!(r"{d}:\"));
            continue;
        }
        if drive_of(root) == Some(*d) {
            write_roots.push(format!(r"{d}:\Users"));
        }
        if let Some(pd) = &layout.program_data {
            if drive_of(pd) == Some(*d) && !write_roots.iter().any(|w| w.eq_ignore_ascii_case(pd)) {
                write_roots.push(pd.clone());
            }
        }
    }

    let mut run_as: Vec<String> = vec!["runner".into(), "restricted".into()];
    if include_service {
        run_as.push("service".into());
    }
    for u in run_as_users {
        let entry = format!("user:{}", u.trim());
        if !run_as.iter().any(|r| r.eq_ignore_ascii_case(&entry)) {
            run_as.push(entry);
        }
    }
    let verbs: Vec<&str> = VERBS.to_vec();
    format!(
        "[[rule]]\n\
         {FULL_PRESET_MARK}: the widest access the policy allows, for the\n\
         # pinned certificate(s) only. Renew with `wrapd pair approve --repin`.\n\
         principal            = {principal}\n\
         pin                  = {pins}\n\
         allowed_verbs        = {verbs}\n\
         exec_allowlist       = {exec}\n\
         read_roots           = {read}\n\
         write_roots          = {write}\n\
         env_allow            = [\"*\"]\n\
         run_as_allowed       = {run_as}\n\
         elevation_allowed    = true\n\
         process_scope_all    = true\n\
         kill_outside_session = true\n\
         cmdline_in_list      = true\n",
        principal = toml_str(principal),
        pins = toml_list(pins),
        verbs = toml_list(&verbs),
        exec = toml_list(&exec),
        read = toml_list(&read_roots),
        write = toml_list(&write_roots),
        run_as = toml_list(&run_as),
    )
}

/// The text between the markers of the existing `# wrapd pair:` block for `principal` (the
/// rule body as written, comments included), if there is a complete block.
pub fn existing_block<'a>(existing: &'a str, principal: &str) -> Option<&'a str> {
    let begin = begin_marker(principal);
    let end = end_marker(principal);
    let bi = existing.find(&begin)? + begin.len();
    let ei = bi + existing[bi..].find(&end)?;
    Some(existing[bi..ei].trim_matches(['\r', '\n']))
}

/// The `pin` set of the existing `# wrapd pair:` block for `principal`, if there is a block
/// and it parses (empty when the block has no pin).
pub fn existing_block_pins(existing: &str, principal: &str) -> Option<Vec<String>> {
    let table: toml::Table = toml::from_str(existing_block(existing, principal)?).ok()?;
    let rule = table.get("rule")?.as_array()?.first()?.as_table()?;
    Some(
        rule.get("pin")
            .and_then(|p| p.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default(),
    )
}

/// `--repin` (5.10): `block` (an existing pairing block's body) with `fp` added to its
/// non-empty `pin` set and everything else, comments and the operator's edits included, left
/// as it is. The old certificate stays admitted until the operator removes its `fp` (5.4: the
/// new certificate is added before it is deployed, the old one removed afterwards).
pub fn repin_body(block: &str, fp: &str) -> Result<String, String> {
    let mut doc: toml_edit::DocumentMut = block
        .parse()
        .map_err(|e| format!("the pairing block is not TOML: {e}"))?;
    let rules = doc
        .get_mut("rule")
        .and_then(|r| r.as_array_of_tables_mut())
        .ok_or("the pairing block holds no [[rule]]")?;
    if rules.len() != 1 {
        return Err("the pairing block must hold exactly one [[rule]]".to_owned());
    }
    let rule = rules
        .get_mut(0)
        .ok_or("the pairing block holds no [[rule]]")?;
    let pins = match rule.get_mut("pin").and_then(|p| p.as_array_mut()) {
        Some(a) if !a.is_empty() => a,
        _ => {
            return Err(
                "the pairing block has no pin to add to (it admits any certificate for the name): approve with --no-rule to keep it, or --replace to rewrite it"
                    .to_owned(),
            )
        }
    };
    if !pins
        .iter()
        .any(|v| v.as_str().is_some_and(|s| s.eq_ignore_ascii_case(fp)))
    {
        pins.push(fp);
    }
    Ok(doc.to_string())
}

/// A rule body taken from `--rule <file>`: the file holds one rule, either as a bare table of
/// 13.3 fields or as a single `[[rule]]`; its `principal` is replaced by `principal`. The
/// result is re-serialised as one `[[rule]]` block and checked for its shape here (one rule,
/// 13.3 field names and types); `wrapd pair approve` then builds the whole policy file with the
/// block in place exactly as the host loads it (paths, pins, `run_as`, globs) before it writes
/// anything.
pub fn body_from_rule_file(text: &str, principal: &str) -> Result<String, String> {
    let mut table: toml::Table =
        toml::from_str(text).map_err(|e| format!("rule file is not TOML: {e}"))?;
    let mut rule = match table.remove("rule") {
        Some(toml::Value::Array(mut rules)) => {
            if rules.len() != 1 || !table.is_empty() {
                return Err("rule file must hold exactly one [[rule]] and nothing else".to_owned());
            }
            match rules.remove(0) {
                toml::Value::Table(t) => t,
                _ => return Err("[[rule]] is not a table".to_owned()),
            }
        }
        Some(_) => return Err("`rule` must be an array of tables".to_owned()),
        None => table,
    };
    rule.insert(
        "principal".to_owned(),
        toml::Value::String(principal.to_owned()),
    );
    let mut doc = toml::Table::new();
    doc.insert(
        "rule".to_owned(),
        toml::Value::Array(vec![toml::Value::Table(rule)]),
    );
    let body = toml::to_string(&doc).map_err(|e| format!("rule cannot be serialised: {e}"))?;
    let got = check_rule_text(&body).map_err(|e| format!("rule file is not a valid rule: {e}"))?;
    if got != principal {
        return Err("principal was not applied".to_owned());
    }
    Ok(body)
}

/// Validates `body` (one `[[rule]]` for `principal`, 13.3 fields only).
pub fn check_body(body: &str, principal: &str) -> Result<(), String> {
    let got = check_rule_text(body)?;
    if got != principal {
        return Err(format!(
            "the rule names principal {got:?}, not {principal:?}"
        ));
    }
    Ok(())
}

/// The marked block for `principal` around `body`.
pub fn rule_block(principal: &str, body: &str) -> String {
    let body = body.trim_end_matches(['\r', '\n']);
    format!(
        "{}\n{body}\n{}\n",
        begin_marker(principal),
        end_marker(principal)
    )
}

/// How [`insert_rule_block`] placed the block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placement {
    /// The new policy text.
    pub text: String,
    /// An earlier block for the principal was replaced in place.
    pub replaced: bool,
    /// `principal` globs of rules **before** the block that already match the principal (first
    /// match wins, 13.3): the new rule is unreachable while they stand.
    pub shadowed_by: Vec<String>,
}

/// Inserts `block` into `existing` (`policy.toml`): an earlier block for the same principal is
/// replaced where it stands, otherwise the block is appended. Fails on a begin marker without
/// its end marker (a hand-edited file), which is left alone.
pub fn insert_rule_block(existing: &str, principal: &str, body: &str) -> Result<Placement, String> {
    let block = rule_block(principal, body);
    let begin = begin_marker(principal);
    let end = end_marker(principal);
    if let Some(bi) = existing.find(&begin) {
        let Some(rel) = existing[bi..].find(&end) else {
            return Err(format!(
                "policy has `{begin}` without `{end}`; fix the file by hand"
            ));
        };
        let mut ei = bi + rel + end.len();
        // Consume the line end after the marker so the block's own newline does not double it.
        if existing[ei..].starts_with("\r\n") {
            ei += 2;
        } else if existing[ei..].starts_with('\n') {
            ei += 1;
        }
        let before = &existing[..bi];
        let text = format!("{before}{block}{}", &existing[ei..]);
        return Ok(Placement {
            text,
            replaced: true,
            shadowed_by: principals_matching(before, principal),
        });
    }
    let mut text = existing.to_owned();
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    if !text.is_empty() {
        text.push('\n');
    }
    text.push_str(&block);
    Ok(Placement {
        text,
        replaced: false,
        shadowed_by: principals_matching(existing, principal),
    })
}

/// Removes the marked block for `principal`; `None` when there is none.
pub fn remove_rule_block(existing: &str, principal: &str) -> Option<String> {
    let bi = existing.find(&begin_marker(principal))?;
    let end = end_marker(principal);
    let mut ei = bi + existing[bi..].find(&end)? + end.len();
    if existing[ei..].starts_with("\r\n") {
        ei += 2;
    } else if existing[ei..].starts_with('\n') {
        ei += 1;
    }
    let before = existing[..bi].trim_end_matches(['\r', '\n']);
    let after = &existing[ei..];
    let sep = if before.is_empty() { "" } else { "\n" };
    Some(format!("{before}{sep}{after}"))
}

/// Reads `policy_path`; an absent file is an empty policy.
pub fn read_policy(policy_path: &Path) -> Result<String, String> {
    match std::fs::read_to_string(policy_path) {
        Ok(s) => Ok(s),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(format!("cannot read {}: {e}", policy_path.display())),
    }
}

/// Replaces `policy_path` with `text` through a temporary name and a rename (the watcher of
/// 13.8 sees one replacement), provided the file still holds `expected` (what the caller
/// planned the edit on): a file edited in the meantime is left alone. The caller has checked
/// `text` against the 13.3 model ([`crate::policy::check_policy_text`]).
pub fn replace_policy(policy_path: &Path, expected: &str, text: &str) -> Result<(), String> {
    if read_policy(policy_path)? != expected {
        return Err(format!(
            "{} changed while the approval was being prepared; nothing was written, run the command again",
            policy_path.display()
        ));
    }
    crate::access::replace_file(policy_path, text)
        .map_err(|e| format!("cannot replace {}: {e}", policy_path.display()))
}
