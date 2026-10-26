//! Platform-independent path logic of the canonicalisation pipeline (`docs/PROTOCOL.md` 13.4
//! steps 1, 5 and 6).
//!
//! Everything here is pure string logic so that it can be unit-tested on any platform and so
//! that `policy` has no Win32 dependency: the syntactic pre-check of step 1, the root check of
//! step 5, the final-component rules of step 6, the `\\?\` prefix helpers of step 7 and the
//! [`RootResolver`] trait through which `policy` canonicalises roots at load (on Windows the app
//! injects an implementation over `win::paths`; tests and non-Windows hosts use the
//! [`LexicalResolver`]).
//!
//! Display forms carry no `\\?\` prefix and no trailing separator (except the bare drive root
//! `X:\`); verbatim forms are the `\\?\` form the Win32 calls receive.

use std::path::PathBuf;

use wrap_proto::envelope::{ErrorCode, ErrorObject};
use wrap_proto::messages::RunAs;

/// The `\\?\` prefix that disables Win32 path normalisation (13.4 step 7).
pub const VERBATIM_PREFIX: &str = r"\\?\";
/// The `\\?\UNC\` prefix of a verbatim UNC path (13.4 step 4).
pub const VERBATIM_UNC_PREFIX: &str = r"\\?\UNC\";

/// Reserved device names a `write_file` final component may never be, with or without an
/// extension, compared case-insensitively (13.4 step 6). The superscript digits are included
/// because Win32 treats `COM¹`–`COM³` and `LPT¹`–`LPT³` as devices too.
pub const RESERVED_DEVICE_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "COM¹", "COM²", "COM³", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8",
    "LPT9", "LPT¹", "LPT²", "LPT³", "CONIN$", "CONOUT$",
];

/// A policy root in canonical form (13.4 step 5): `display` is the comparison form (no prefix,
/// no trailing separator, as returned by the resolver), `verbatim` the `\\?\` form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalRoot {
    /// Comparison form, e.g. `C:\ci`.
    pub display: String,
    /// `\\?\` form, e.g. `\\?\C:\ci`.
    pub verbatim: PathBuf,
}

/// A request path after the full pipeline of 13.4: the canonical final path in display and
/// verbatim form plus, for `write_file` targets only, the validated final component (step 6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalPath {
    /// Comparison form without the `\\?\` prefix (13.4 step 3).
    pub display: String,
    /// The `\\?\` form every file API receives (13.4 step 7).
    pub verbatim: PathBuf,
    /// The validated file name of a `write_file` target (13.4 step 6); `None` otherwise.
    pub final_component: Option<String>,
}

/// Which agent-supplied path is being canonicalised (13.4): it selects the roots that apply and
/// whether the final component rules of step 6 run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PathUse {
    /// `read_file.path` (9.5): must resolve under a read root or the scratch dir.
    ReadFile,
    /// `write_file.path` (9.6): the parent must resolve under a write root or the scratch dir
    /// and the final component is validated (step 6).
    WriteFileTarget,
    /// `execute.cwd` (9.2): read roots, write roots or the scratch dir.
    Cwd,
    /// `execute.program` when absolute (13.5): must match the `exec_allowlist`.
    Program,
}

fn path_denied(msg: &str) -> ErrorObject {
    ErrorObject::new(ErrorCode::PathDenied, msg)
}

fn bad_request(msg: &str) -> ErrorObject {
    ErrorObject::new(ErrorCode::BadRequest, msg)
}

fn is_sep(c: char) -> bool {
    c == '\\' || c == '/'
}

/// 13.4 step 1, the syntactic pre-check: `req` must be an absolute drive-letter path
/// (`^[A-Za-z]:\\`); a relative path, a UNC path (`\\server\share`), a device path (`\\.\`,
/// `\\?\`), a path containing an alternate-data-stream marker (a `:` after the drive letter) or
/// a NUL character is `path_denied`. The string is then normalised lexically — `/` becomes `\`,
/// `.` components and empty components are dropped, `..` pops the previous component (and never
/// climbs above the drive root, as Win32 does) — and returned without a trailing separator (the
/// bare drive root is returned as `X:\`). The drive letter is upper-cased.
///
/// The result is only ever used for the "syntactically under a root" check of step 1; the
/// operated path is the kernel's final path of step 3.
pub fn syntactic_check(req: &str) -> Result<String, ErrorObject> {
    if req.contains('\0') {
        return Err(path_denied("path contains a NUL character"));
    }
    let b = req.as_bytes();
    if b.len() < 3 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
        return Err(path_denied(
            "path must be an absolute drive-letter path (X:\\...); relative, UNC and device paths are refused",
        ));
    }
    let rest = &req[2..];
    if rest.contains(':') {
        return Err(path_denied("path contains an alternate data stream marker"));
    }
    let drive = b[0].to_ascii_uppercase() as char;
    let mut comps: Vec<&str> = Vec::new();
    for comp in rest.split(is_sep) {
        match comp {
            "" | "." => {}
            ".." => {
                comps.pop();
            }
            c => comps.push(c),
        }
    }
    let mut out = String::with_capacity(req.len());
    out.push(drive);
    out.push_str(":\\");
    out.push_str(&comps.join("\\"));
    Ok(out)
}

/// Folds a display path for comparison: `/` to `\`, trailing separators removed, upper-cased
/// (Windows path comparison is case-insensitive).
fn fold(display: &str) -> String {
    let s = display.replace('/', "\\");
    let trimmed = s.trim_end_matches('\\');
    trimmed.to_uppercase()
}

/// 13.4 step 5: `P` is under root `R` iff `P == R` or `P` starts with `R` followed by a path
/// separator, compared case-insensitively. The separator boundary keeps `C:\ci-secret` from
/// matching the root `C:\ci`. Both arguments are display forms; a trailing separator on either
/// side is ignored, so the drive root `C:\` contains `C:\x`.
pub fn is_under(canonical_display: &str, root: &CanonicalRoot) -> bool {
    let p = fold(canonical_display);
    let r = fold(&root.display);
    if r.is_empty() || p.is_empty() {
        return false;
    }
    p == r || (p.starts_with(&r) && p[r.len()..].starts_with('\\'))
}

/// Whether `canonical_display` is under at least one of `roots` (13.4 step 5).
pub fn under_any(canonical_display: &str, roots: &[CanonicalRoot]) -> bool {
    roots.iter().any(|r| is_under(canonical_display, r))
}

/// The part of a file name Win32 compares against the device-name table: everything before the
/// first `.`, with trailing spaces ignored.
fn device_stem(name: &str) -> &str {
    let stem = name.split('.').next().unwrap_or("");
    stem.trim_end_matches(' ')
}

/// Whether `name` is a reserved device name with or without an extension (13.4 step 6),
/// compared case-insensitively.
pub fn is_reserved_device_name(name: &str) -> bool {
    let stem = device_stem(name).to_uppercase();
    RESERVED_DEVICE_NAMES.iter().any(|d| *d == stem)
}

/// 13.4 step 6: a `write_file` final component must be a plain file name — not empty, no
/// separator, not `.` or `..`, no `:`, not ending in a dot or a space (Win32 strips those and
/// the file would land under a different name), not a reserved device name with or without an
/// extension, and none of the characters Win32 refuses in a file name (`<>"|?*` and control
/// characters) → `bad_request`.
pub fn validate_final_component(name: &str) -> Result<(), ErrorObject> {
    if name.is_empty() {
        return Err(bad_request("file name is empty"));
    }
    if name == "." || name == ".." {
        return Err(bad_request("file name must not be . or .."));
    }
    if name.contains(is_sep) {
        return Err(bad_request("file name must not contain a path separator"));
    }
    if name.contains(':') {
        return Err(bad_request("file name must not contain ':'"));
    }
    if name.ends_with('.') || name.ends_with(' ') {
        return Err(bad_request("file name must not end in a dot or a space"));
    }
    if name
        .chars()
        .any(|c| matches!(c, '<' | '>' | '"' | '|' | '?' | '*') || c.is_control())
    {
        return Err(bad_request(
            "file name contains a character Win32 does not allow",
        ));
    }
    if is_reserved_device_name(name) {
        return Err(bad_request("file name is a reserved device name"));
    }
    Ok(())
}

/// Splits a lexically normalised target path (the output of [`syntactic_check`]) into its parent
/// directory and its final component, validating the component with
/// [`validate_final_component`] (13.4 step 6). The parent of `C:\x.txt` is the drive root `C:\`.
/// A bare drive root has no final component → `bad_request`.
pub fn split_target(normalised: &str) -> Result<(String, String), ErrorObject> {
    let Some(idx) = normalised.rfind('\\') else {
        return Err(bad_request("target path has no file name"));
    };
    let (parent, name) = (&normalised[..idx], &normalised[idx + 1..]);
    if name.is_empty() {
        return Err(bad_request("target path has no file name"));
    }
    validate_final_component(name)?;
    let parent = if parent.len() == 2 && parent.as_bytes()[1] == b':' {
        format!("{parent}\\")
    } else {
        parent.to_owned()
    };
    Ok((parent, name.to_owned()))
}

/// The `\\?\` form of a display path (13.4 step 7): `C:\x` → `\\?\C:\x`, `\\server\share` →
/// `\\?\UNC\server\share`; an already verbatim path is returned unchanged.
pub fn to_verbatim(display: &str) -> PathBuf {
    if display.starts_with(VERBATIM_PREFIX) {
        return PathBuf::from(display);
    }
    if let Some(unc) = display.strip_prefix(r"\\") {
        return PathBuf::from(format!("{VERBATIM_UNC_PREFIX}{unc}"));
    }
    PathBuf::from(format!("{VERBATIM_PREFIX}{display}"))
}

/// Strips the `\\?\` prefix of a final path (13.4 step 3): `\\?\C:\x` → `C:\x`,
/// `\\?\UNC\server\share` → `\\server\share`; a path without the prefix is returned unchanged.
pub fn strip_verbatim(s: &str) -> String {
    if let Some(unc) = s.strip_prefix(VERBATIM_UNC_PREFIX) {
        return format!(r"\\{unc}");
    }
    if let Some(rest) = s.strip_prefix(VERBATIM_PREFIX) {
        return rest.to_owned();
    }
    s.to_owned()
}

/// Resolves a root string to its canonical form at policy load (13.4 step 5: "roots are
/// canonicalised the same way at policy load"). Injected so that `policy` has no Win32
/// dependency: on Windows the app supplies an implementation over `win::paths` (13.4 steps 2–3
/// on the root itself); tests and non-Windows hosts supply the [`LexicalResolver`].
///
/// The two provided methods are optional load-time warning hooks (13.5, 16.3) that need Win32
/// (ACL evaluation, LSA account rights); the defaults know nothing and produce no warning, so a
/// passthrough implementation only has to provide [`RootResolver::resolve`].
pub trait RootResolver: Send + Sync {
    /// Canonicalises `root`; the error string is reported in the `policy_load` record.
    fn resolve(&self, root: &str) -> Result<CanonicalRoot, String>;

    /// 13.5 warning hook: the members of `run_as` that can write into the allowlisted directory
    /// `dir` (canonical display form). Each one returned becomes a `policy_load` warning.
    fn writable_by(&self, _dir: &str, _run_as: &[RunAs]) -> Vec<RunAs> {
        Vec::new()
    }

    /// 16.3 warning hook: `true` when the local account `user` (the `<name>` of a
    /// `user:<name>` run-as) is known to lack `SeBatchLogonRight`.
    fn lacks_batch_logon_right(&self, _user: &str) -> bool {
        false
    }
}

/// Passthrough resolver: the lexical normalisation of 13.4 step 1 only (no kernel final path).
/// Used by tests and for policy validation on non-Windows hosts.
#[derive(Debug, Default, Clone, Copy)]
pub struct LexicalResolver;

impl RootResolver for LexicalResolver {
    fn resolve(&self, root: &str) -> Result<CanonicalRoot, String> {
        let display = syntactic_check(root).map_err(|e| e.message)?;
        Ok(CanonicalRoot {
            verbatim: to_verbatim(&display),
            display,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root(s: &str) -> CanonicalRoot {
        LexicalResolver.resolve(s).unwrap()
    }

    #[test]
    fn syntactic_check_accepts_drive_letter_paths_and_normalises() {
        assert_eq!(syntactic_check(r"C:\ci\out").unwrap(), r"C:\ci\out");
        assert_eq!(syntactic_check(r"c:\ci\out\").unwrap(), r"C:\ci\out");
        assert_eq!(syntactic_check(r"C:\").unwrap(), r"C:\");
        assert_eq!(syntactic_check(r"C:\ci\.\out\..\x").unwrap(), r"C:\ci\x");
        assert_eq!(syntactic_check(r"C:\ci\\out").unwrap(), r"C:\ci\out");
        assert_eq!(syntactic_check(r"C:\ci/out/x").unwrap(), r"C:\ci\out\x");
        // `..` never climbs above the drive root (Win32 semantics).
        assert_eq!(syntactic_check(r"C:\..\..\x").unwrap(), r"C:\x");
        assert_eq!(syntactic_check(r"C:\..").unwrap(), r"C:\");
    }

    #[test]
    fn syntactic_check_rejects_everything_else_with_path_denied() {
        for bad in [
            "",
            "C:",
            "C:foo",
            "C:/foo",
            r"ci\out",
            r"\ci\out",
            r"\\server\share\x",
            r"\\.\C:\x",
            r"\\?\C:\x",
            r"\\?\UNC\server\share",
            r"C:\x:stream",
            r"C:\x:$DATA",
            "C:\\x\0y",
            r"1:\x",
            r"CC:\x",
        ] {
            let err = syntactic_check(bad).unwrap_err();
            assert_eq!(err.code, ErrorCode::PathDenied, "{bad:?}");
        }
    }

    #[test]
    fn is_under_uses_a_separator_boundary_and_ignores_case() {
        let r = root(r"C:\ci");
        assert!(is_under(r"C:\ci", &r));
        assert!(is_under(r"c:\CI", &r));
        assert!(is_under(r"C:\ci\out\x.txt", &r));
        assert!(is_under(r"C:\ci\", &r));
        assert!(!is_under(r"C:\ci-secret", &r));
        assert!(!is_under(r"C:\cix", &r));
        assert!(!is_under(r"C:\c", &r));
        assert!(!is_under(r"D:\ci", &r));
        assert!(!is_under("", &r));
    }

    #[test]
    fn drive_root_contains_everything_on_the_drive() {
        let r = root(r"C:\");
        assert_eq!(r.display, r"C:\");
        assert!(is_under(r"C:\x", &r));
        assert!(is_under(r"C:\", &r));
        assert!(!is_under(r"D:\x", &r));
        let empty = CanonicalRoot {
            display: String::new(),
            verbatim: PathBuf::new(),
        };
        assert!(!is_under(r"C:\x", &empty));
    }

    #[test]
    fn under_any_checks_every_root() {
        let roots = [root(r"C:\ci"), root(r"D:\data")];
        assert!(under_any(r"C:\ci\x", &roots));
        assert!(under_any(r"d:\DATA\y", &roots));
        assert!(!under_any(r"E:\x", &roots));
        assert!(!under_any(r"C:\x", &[]));
    }

    #[test]
    fn final_component_rules() {
        for ok in [
            "x.txt",
            "build.log",
            "a b",
            "nul_x",
            "com10",
            "console.txt",
            "lpt0",
            ".hidden",
        ] {
            assert!(validate_final_component(ok).is_ok(), "{ok:?}");
        }
        for bad in [
            "",
            ".",
            "..",
            "a\\b",
            "a/b",
            "a:b",
            "x.",
            "x ",
            "x. ",
            "CON",
            "con",
            "NUL.txt",
            "nul.tar.gz",
            "COM1",
            "com9.log",
            "LPT1",
            "lpt9.x",
            "CONIN$",
            "conout$",
            "AUX",
            "prn",
            "NUL .txt",
            "COM¹",
            "con.sole.txt",
            "a<b",
            "a>b",
            "a\"b",
            "a|b",
            "a?b",
            "a*b",
            "a\tb",
            "a\0b",
        ] {
            let err = validate_final_component(bad).unwrap_err();
            assert_eq!(err.code, ErrorCode::BadRequest, "{bad:?}");
        }
        assert!(!is_reserved_device_name("console"));
        assert!(is_reserved_device_name("Con.Sole"));
    }

    #[test]
    fn split_target_splits_and_validates() {
        assert_eq!(
            split_target(r"C:\ci\out\x.txt").unwrap(),
            (r"C:\ci\out".to_owned(), "x.txt".to_owned())
        );
        assert_eq!(
            split_target(r"C:\x.txt").unwrap(),
            (r"C:\".to_owned(), "x.txt".to_owned())
        );
        assert_eq!(
            split_target(r"C:\").unwrap_err().code,
            ErrorCode::BadRequest
        );
        assert_eq!(
            split_target(r"C:\ci\NUL").unwrap_err().code,
            ErrorCode::BadRequest
        );
        assert_eq!(
            split_target(r"C:\ci\x.").unwrap_err().code,
            ErrorCode::BadRequest
        );
        assert_eq!(
            split_target("no-separator").unwrap_err().code,
            ErrorCode::BadRequest
        );
    }

    #[test]
    fn verbatim_round_trip() {
        assert_eq!(to_verbatim(r"C:\ci"), PathBuf::from(r"\\?\C:\ci"));
        assert_eq!(to_verbatim(r"\\?\C:\ci"), PathBuf::from(r"\\?\C:\ci"));
        assert_eq!(
            to_verbatim(r"\\srv\share\x"),
            PathBuf::from(r"\\?\UNC\srv\share\x")
        );
        assert_eq!(strip_verbatim(r"\\?\C:\ci"), r"C:\ci");
        assert_eq!(strip_verbatim(r"\\?\UNC\srv\share\x"), r"\\srv\share\x");
        assert_eq!(strip_verbatim(r"C:\ci"), r"C:\ci");
        assert_eq!(strip_verbatim(r"\\.\NUL"), r"\\.\NUL");
    }

    #[test]
    fn lexical_resolver_normalises_and_rejects() {
        let r = root(r"c:\CI\tools\..\out\");
        assert_eq!(r.display, r"C:\CI\out");
        assert_eq!(r.verbatim, PathBuf::from(r"\\?\C:\CI\out"));
        assert!(LexicalResolver.resolve(r"\\srv\share").is_err());
        assert!(LexicalResolver.resolve("relative").is_err());
    }
}
