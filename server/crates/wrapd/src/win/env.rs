//! Environment blocks for children (PROTOCOL.md 9.2 "Base environment", 13.6; INTERFACES.md
//! `win::env`).
//!
//! [`block_for_token`] captures the base environment of a run-as token with
//! `CreateEnvironmentBlock(token, FALSE)` — the system variables plus the account's own, with
//! no profile loaded (16.3) — and [`to_block`] serialises a merged variable list into the
//! `CREATE_UNICODE_ENVIRONMENT` block that `CreateProcessAsUserW` takes. Policy filtering of
//! request variables (13.6: `env_allow` globs, the protected set) is `policy::check_env`'s job
//! and runs before the merge; this module only knows the block format and the merge rule
//! "later entries win, names compare case-insensitively".
//!
//! Values are never logged (ARCHITECTURE.md section 3).

use std::cmp::Ordering;
use std::ffi::c_void;
use std::io;
use std::ptr;
use std::slice;

use windows::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};

use crate::win::token::Token;

/// The base environment of `token` (9.2): `CreateEnvironmentBlock(token, FALSE)` parsed into
/// `(name, value)` pairs in block order. No user profile is loaded (16.3).
pub fn block_for_token(token: &Token) -> io::Result<Vec<(String, String)>> {
    let mut block: *mut c_void = ptr::null_mut();
    // SAFETY: `block` is a valid out-pointer; the token handle stays open for the call because
    // `token` is borrowed. `bInherit = FALSE` means the block does not inherit our own
    // environment (9.2: the base block comes from the token only).
    unsafe { CreateEnvironmentBlock(&mut block, Some(token.raw()), false) }.map_err(to_io)?;
    let _guard = BlockGuard(block);
    if block.is_null() {
        return Ok(Vec::new());
    }
    // SAFETY: on success `block` points at a UTF-16 block of NUL-terminated `NAME=value`
    // strings ended by an empty string, owned by us until `DestroyEnvironmentBlock` runs in the
    // guard's drop; `parse_block_ptr` reads no further than that terminator.
    let vars = unsafe { parse_block_ptr(block as *const u16) };
    Ok(vars)
}

/// Frees a block returned by `CreateEnvironmentBlock` exactly once.
struct BlockGuard(*mut c_void);

impl Drop for BlockGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the pointer came from `CreateEnvironmentBlock` and is freed exactly once.
            let _ = unsafe { DestroyEnvironmentBlock(self.0) };
        }
    }
}

/// Reads a double-NUL-terminated UTF-16 environment block.
///
/// # Safety
/// `p` must point at a readable sequence of NUL-terminated UTF-16 strings that ends with an
/// empty string (the double NUL).
unsafe fn parse_block_ptr(p: *const u16) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut cur = p;
    loop {
        let mut len = 0usize;
        // SAFETY: guaranteed readable up to and including the terminating empty string.
        while unsafe { *cur.add(len) } != 0 {
            len += 1;
        }
        if len == 0 {
            break;
        }
        // SAFETY: `len` code units starting at `cur` were just read and are non-NUL.
        let entry = String::from_utf16_lossy(unsafe { slice::from_raw_parts(cur, len) });
        if let Some(pair) = split_entry(&entry) {
            out.push(pair);
        }
        // SAFETY: skip the string and its NUL; the terminator guarantees this stays in bounds.
        cur = unsafe { cur.add(len + 1) };
    }
    out
}

/// Parses an environment block held in a slice (the output of [`to_block`], or a block read
/// from a child) into `(name, value)` pairs in block order. Entries without a `=` after their
/// first character are skipped.
pub fn parse_block(block: &[u16]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for entry in block.split(|&u| u == 0) {
        if entry.is_empty() {
            break;
        }
        if let Some(pair) = split_entry(&String::from_utf16_lossy(entry)) {
            out.push(pair);
        }
    }
    out
}

/// Splits `NAME=value` at the first `=` that is not the first character (drive-letter entries
/// such as `=C:=C:\` start with `=`, which is part of the name on Windows).
fn split_entry(entry: &str) -> Option<(String, String)> {
    let (i, _) = entry.char_indices().skip(1).find(|&(_, c)| c == '=')?;
    Some((entry[..i].to_string(), entry[i + 1..].to_string()))
}

/// Whether `name` is a legal environment variable name (13.6: no `=`, no NUL, non-empty).
pub fn valid_name(name: &str) -> bool {
    !name.is_empty() && !name.contains('=') && !name.contains('\0')
}

/// Case-insensitive sort key: Windows requires the block to be sorted by name,
/// case-insensitively in Unicode order (`CreateProcessW`, `lpEnvironment`).
fn sort_key(name: &str) -> Vec<u16> {
    name.to_uppercase().encode_utf16().collect()
}

/// Sets `name` to `value` in `vars`, replacing an existing entry whose name matches
/// case-insensitively (keeping its spelling) or appending a new one. Used for the host-set
/// variables of 9.2 (`TEMP`, `TMP`, `WRAP_SID`, `WRAP_JOB_ID`, `WRAP_SCRATCH`).
pub fn set_var(vars: &mut Vec<(String, String)>, name: &str, value: &str) {
    let key = sort_key(name);
    match vars.iter_mut().find(|(n, _)| sort_key(n) == key) {
        Some(entry) => entry.1 = value.to_string(),
        None => vars.push((name.to_string(), value.to_string())),
    }
}

/// Serialises `vars` into the `CREATE_UNICODE_ENVIRONMENT` block of 9.2: `NAME=value` strings,
/// each NUL-terminated, sorted case-insensitively by name, ended by a second NUL.
///
/// Names that repeat case-insensitively keep the **last** occurrence (so a caller may append
/// host-set variables and then the request's `env` to the base block and let the later entries
/// win). Entries whose name is empty or contains `=` or NUL, or whose value contains NUL, are
/// dropped with a warning instead of corrupting the block (13.6 rejects them earlier).
pub fn to_block(vars: &[(String, String)]) -> Vec<u16> {
    let mut entries: Vec<(Vec<u16>, &str, &str)> = Vec::with_capacity(vars.len());
    for (name, value) in vars {
        if !valid_name(name) || value.contains('\0') {
            tracing::warn!(name = %name.replace('\0', "\\0"), "environment entry dropped: invalid name or value");
            continue;
        }
        let key = sort_key(name);
        match entries.iter_mut().find(|e| e.0 == key) {
            Some(e) => {
                e.1 = name;
                e.2 = value;
            }
            None => entries.push((key, name, value)),
        }
    }
    entries.sort_by(|a, b| match a.0.cmp(&b.0) {
        Ordering::Equal => a.1.cmp(b.1),
        other => other,
    });
    let mut out = Vec::new();
    for (_, name, value) in entries {
        out.extend(name.encode_utf16());
        out.push(u16::from(b'='));
        out.extend(value.encode_utf16());
        out.push(0);
    }
    if out.is_empty() {
        // An empty block is still two NULs: one empty string plus the block terminator.
        out.push(0);
    }
    out.push(0);
    out
}

fn to_io(e: windows::core::Error) -> io::Error {
    let hr = e.code().0 as u32;
    if hr & 0xFFFF_0000 == 0x8007_0000 {
        io::Error::from_raw_os_error((hr & 0xFFFF) as i32)
    } else {
        io::Error::other(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(n, x)| (n.to_string(), x.to_string()))
            .collect()
    }

    #[test]
    fn block_round_trips_and_is_sorted_case_insensitively() {
        let vars = v(&[
            ("Path", r"C:\Windows"),
            ("a", "1"),
            ("B", "2"),
            ("WRAP_SID", "x"),
        ]);
        let block = to_block(&vars);
        assert_eq!(&block[block.len() - 2..], &[0, 0]);
        let parsed = parse_block(&block);
        let names: Vec<&str> = parsed.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["a", "B", "Path", "WRAP_SID"]);
        assert_eq!(parsed[2].1, r"C:\Windows");
    }

    #[test]
    fn later_entries_win_case_insensitively() {
        let vars = v(&[("TEMP", r"C:\old"), ("temp", r"C:\new"), ("X", "1")]);
        let parsed = parse_block(&to_block(&vars));
        assert_eq!(parsed, v(&[("temp", r"C:\new"), ("X", "1")]));
    }

    #[test]
    fn invalid_entries_are_dropped() {
        let vars = v(&[
            ("", "1"),
            ("A=B", "2"),
            ("NUL\0", "3"),
            ("V", "a\0b"),
            ("OK", "4"),
        ]);
        assert_eq!(parse_block(&to_block(&vars)), v(&[("OK", "4")]));
    }

    #[test]
    fn empty_block_is_two_nuls() {
        assert_eq!(to_block(&[]), vec![0, 0]);
        assert!(parse_block(&[0, 0]).is_empty());
    }

    #[test]
    fn set_var_replaces_case_insensitively() {
        let mut vars = v(&[("Temp", r"C:\a"), ("X", "1")]);
        set_var(&mut vars, "TEMP", r"C:\scratch\tmp");
        set_var(&mut vars, "WRAP_SID", "abc");
        assert_eq!(
            vars,
            v(&[("Temp", r"C:\scratch\tmp"), ("X", "1"), ("WRAP_SID", "abc")])
        );
    }

    #[test]
    fn drive_letter_entries_keep_leading_equals_in_name() {
        assert_eq!(
            split_entry("=C:=C:\\x"),
            Some(("=C:".to_string(), "C:\\x".to_string()))
        );
        assert_eq!(
            split_entry("A=b=c"),
            Some(("A".to_string(), "b=c".to_string()))
        );
        assert_eq!(split_entry("novalue"), None);
    }

    #[cfg(windows)]
    #[test]
    fn base_block_of_current_token_has_systemroot() {
        let token = Token::current_process().expect("process token");
        let vars = block_for_token(&token).expect("CreateEnvironmentBlock");
        assert!(vars
            .iter()
            .any(|(n, _)| n.eq_ignore_ascii_case("SystemRoot")));
        assert!(vars.iter().all(|(n, _)| valid_name(n)));
    }
}
