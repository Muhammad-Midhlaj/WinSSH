//! The policy rule `wrapd pair approve` writes (PROTOCOL.md 5.10): one `[[rule]]` block between
//! the marker comments `# wrapd pair: wrap://agent/<name> (begin)` and `(end)`, appended to
//! `policy.toml` or (with `--replace`) replacing an earlier block for the same principal in
//! place. Access is defined only by explicit rules, and the default block is a starting point
//! for the operator to edit: the principal exactly, the ten verbs, `cmd.exe` and
//! `powershell.exe` by full path (shells: they can run any program as the `run_as` identity,
//! 13.5), no read or write roots (no file access beyond the session scratch directory), and no
//! `run_as` or limits (the profile defaults of 13.3 apply). `--rule <file>` supplies another
//! body, whose `principal` is overwritten.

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

/// `%SystemRoot%\System32` (or `C:\Windows\System32` when the variable is unset).
fn system32() -> String {
    let root = std::env::var("SystemRoot")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| r"C:\Windows".to_owned());
    format!(r"{}\System32", root.trim_end_matches(['\\', '/']))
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
    let tmp = policy_path.with_extension("toml.tmp");
    std::fs::write(&tmp, text.as_bytes())
        .map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, policy_path)
        .map_err(|e| format!("cannot replace {}: {e}", policy_path.display()))
}
