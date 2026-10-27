//! The impersonated path canonicalisation pipeline (PROTOCOL.md 13.4; INTERFACES.md `authz`).
//!
//! [`canonicalize`] applies steps 1–7 of 13.4 to every agent-supplied path before
//! authorization: the syntactic pre-check and lexical normalisation (`pathrules::syntactic_check`,
//! step 1, including the "syntactically under a root" check that keeps `not_found` from acting
//! as an existence oracle), the `CreateFileW` open **under impersonation** of the given token
//! (step 2, `win::impersonate::impersonated`), `GetFinalPathNameByHandleW` and the
//! `FILE_TYPE_DISK` check (step 3), the volume rule (step 4), the case-insensitive
//! separator-boundary root comparison (step 5, `pathrules::is_under`), the final-component rules
//! for `write_file` targets (step 6, `pathrules::validate_final_component`) and the `\\?\` form
//! of the result (step 7, `pathrules::to_verbatim`).
//!
//! Which token: the session file identity for `read_file`/`write_file`, the execute's run-as
//! token for `execute.program`/`execute.cwd` (13.4 "Which token"). The caller chooses; this
//! module only guarantees that the open and the final-path query run on one impersonating OS
//! thread with no `.await` in between (16.4).

use std::io;
use std::path::PathBuf;
use std::sync::Arc;

use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, GENERIC_EXECUTE, GENERIC_READ,
};
use wrap_proto::envelope::{ErrorCode, ErrorObject};

use crate::pathrules::{self, CanonicalPath, CanonicalRoot, PathUse, RootResolver};
use crate::win::handle::{HandleExt, OwnedHandle};
use crate::win::impersonate;
use crate::win::paths;
use crate::win::token::Token;

/// The roots a path may resolve under (13.3 `read_roots`, `write_roots`; 12.5 the scratch dir).
/// The scratch directory is an applicable root for every use (13.4 step 1: "under at least one
/// applicable root or the scratch dir").
#[derive(Clone, Copy, Debug)]
pub struct Roots<'a> {
    /// `read_roots`: `read_file.path` and `execute.cwd`.
    pub read: &'a [CanonicalRoot],
    /// `write_roots`: `write_file.path` parents and `execute.cwd`.
    pub write: &'a [CanonicalRoot],
    /// The session scratch directory (12.5).
    pub scratch: &'a CanonicalRoot,
}

/// The outcome of [`canonicalize`]: the canonical path and the handle of the authorization
/// open (the file for `read_file`, which reads through it; the parent directory for a
/// `write_file` target; the directory for `cwd`; the image for `program`).
#[derive(Debug)]
pub struct Resolved {
    /// Display form (no prefix), `\\?\` form and, for `write_file` targets, the validated final
    /// component.
    pub path: CanonicalPath,
    /// The handle opened in step 2, non-inheritable. Callers that do not need it drop it.
    pub handle: Option<OwnedHandle>,
}

/// What is being canonicalised, as a `Copy` summary of [`PathUse`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// `read_file.path`: a file under a read root.
    Read,
    /// `write_file.path`: the **parent** directory under a write root plus a plain final name.
    WriteParent,
    /// `execute.cwd`: a directory under a read root, a write root or scratch.
    Cwd,
    /// `execute.program` (absolute): a file; the allowlist, not the roots, authorises it (13.5).
    Program,
}

impl Kind {
    fn of(usage: PathUse) -> Kind {
        match usage {
            PathUse::ReadFile => Kind::Read,
            PathUse::WriteFileTarget => Kind::WriteParent,
            PathUse::Cwd => Kind::Cwd,
            PathUse::Program => Kind::Program,
        }
    }
}

fn path_denied(msg: &str) -> ErrorObject {
    ErrorObject::new(ErrorCode::PathDenied, msg)
}

fn not_found(msg: &str) -> ErrorObject {
    ErrorObject::new(ErrorCode::NotFound, msg)
}

fn internal(msg: &str) -> ErrorObject {
    ErrorObject::new(ErrorCode::Internal, msg)
}

/// Step 1 / step 5: whether `path` (display form) is under an applicable root for `kind`.
fn under_roots(path: &str, kind: Kind, roots: &Roots<'_>) -> bool {
    let scratch = pathrules::is_under(path, roots.scratch);
    match kind {
        Kind::Read => scratch || pathrules::under_any(path, roots.read),
        Kind::WriteParent => scratch || pathrules::under_any(path, roots.write),
        Kind::Cwd => {
            scratch
                || pathrules::under_any(path, roots.read)
                || pathrules::under_any(path, roots.write)
        }
        Kind::Program => true,
    }
}

/// What the impersonated closure returns.
struct Opened {
    handle: OwnedHandle,
    /// `GetFinalPathNameByHandleW` output, prefix included.
    final_path: String,
}

/// Why the impersonated steps failed, kept apart so that each maps to the 13.4 error.
#[derive(Debug)]
enum OpenStep {
    /// Step 2: `CreateFileW` failed.
    Open(io::Error),
    /// Step 3: `GetFinalPathNameByHandleW` or the type query failed.
    Resolve(io::Error),
    /// Step 3: `GetFileType` is not `FILE_TYPE_DISK`.
    NotDisk,
    /// The entry exists but is the wrong kind for the use (a file as `cwd`, a directory as a
    /// program or `read_file` target).
    WrongType(&'static str),
    /// `impersonated` itself failed (impersonation or task join).
    Internal(io::Error),
}

impl From<io::Error> for OpenStep {
    fn from(e: io::Error) -> Self {
        OpenStep::Internal(e)
    }
}

impl OpenStep {
    /// 13.4 step 2: open failure maps to `not_found` (2/3) or `path_denied` (5), anything else
    /// is `internal`; step 3 failures are `path_denied`.
    fn into_error(self) -> ErrorObject {
        match self {
            OpenStep::Open(e) => match e.raw_os_error().map(|c| c as u32) {
                Some(c) if c == ERROR_FILE_NOT_FOUND.0 || c == ERROR_PATH_NOT_FOUND.0 => {
                    not_found("path not found")
                }
                Some(c) if c == ERROR_ACCESS_DENIED.0 => path_denied("access denied"),
                _ => {
                    tracing::warn!(error = %e, "authorization open failed");
                    internal("cannot open path")
                }
            },
            OpenStep::Resolve(e) => {
                tracing::debug!(error = %e, "final path query failed");
                path_denied("path cannot be resolved")
            }
            OpenStep::NotDisk => path_denied("path is not a disk file"),
            OpenStep::WrongType(msg) => not_found(msg),
            OpenStep::Internal(e) => {
                tracing::warn!(error = %e, "impersonated canonicalisation failed");
                internal("canonicalisation failed")
            }
        }
    }
}

/// Steps 2–3 on the impersonating thread: open, final path, disk-file and entry-kind checks.
fn open_and_resolve(path: &str, kind: Kind) -> Result<Opened, OpenStep> {
    let handle = match kind {
        Kind::WriteParent => paths::open_for_canonicalise(path, true),
        // 13.5: the image is opened with GENERIC_READ | GENERIC_EXECUTE under the run-as token.
        Kind::Program => {
            paths::open_for_canonicalise_with(path, GENERIC_READ.0 | GENERIC_EXECUTE.0)
        }
        Kind::Read | Kind::Cwd => paths::open_for_canonicalise(path, false),
    }
    .map_err(OpenStep::Open)?;
    let final_path = paths::final_path(handle.as_win32()).map_err(OpenStep::Resolve)?;
    if !paths::is_disk_file(handle.as_win32()).map_err(OpenStep::Resolve)? {
        return Err(OpenStep::NotDisk);
    }
    let is_dir = paths::handle_is_directory(handle.as_win32()).map_err(OpenStep::Resolve)?;
    match kind {
        Kind::Cwd if !is_dir => Err(OpenStep::WrongType("cwd is not a directory")),
        Kind::WriteParent if !is_dir => Err(OpenStep::WrongType("parent is not a directory")),
        Kind::Read if is_dir => Err(OpenStep::WrongType("path is a directory")),
        Kind::Program if is_dir => Err(OpenStep::WrongType("program is a directory")),
        _ => Ok(Opened { handle, final_path }),
    }
}

/// Joins a canonical directory display path and a validated final component.
fn join_component(parent: &str, name: &str) -> String {
    if parent.ends_with('\\') {
        format!("{parent}{name}")
    } else {
        format!("{parent}\\{name}")
    }
}

/// The 13.4 pipeline. `req` is the agent's string; `usage` selects the applicable roots, the
/// access mask of the open and the extra rules (`write_file`: parent + final component;
/// `cwd`: must be a directory; `program`: `GENERIC_READ | GENERIC_EXECUTE`, no root check —
/// the caller matches the result against `exec_allowlist`, 13.5); `token` is the identity the
/// open runs under (13.4 "Which token").
///
/// Errors: `path_denied` (form, outside the roots, OS access denied, not a disk file, not a
/// fixed local volume), `not_found` (only for a path whose parent lies under a root),
/// `bad_request` (invalid final component), `internal`.
pub async fn canonicalize(
    req: &str,
    usage: PathUse,
    roots: Roots<'_>,
    token: Arc<Token>,
) -> Result<Resolved, ErrorObject> {
    let kind = Kind::of(usage);

    // Step 1: form, lexical normalisation, syntactic root pre-check (no open yet).
    let normalised = pathrules::syntactic_check(req)?;
    let (open_path, final_component) = if kind == Kind::WriteParent {
        let (parent, name) = pathrules::split_target(&normalised)?;
        pathrules::validate_final_component(&name)?;
        (parent, Some(name))
    } else {
        (normalised, None)
    };
    if !under_roots(&open_path, kind, &roots) {
        return Err(path_denied("path is not under a permitted root"));
    }

    // Steps 2–3 under impersonation, on one OS thread (16.4).
    let path_for_open = open_path.clone();
    let opened = impersonate::impersonated(token, move || open_and_resolve(&path_for_open, kind))
        .await
        .map_err(OpenStep::into_error)?;

    // Step 4: the canonical path must be a drive-letter path on a fixed local volume unless a
    // root explicitly covers it (roots are canonicalised the same way, so a root on another
    // kind of volume matches here).
    let display = pathrules::strip_verbatim(&opened.final_path);
    let plain_fixed =
        paths::is_drive_letter_path(&display) && paths::is_fixed_local_volume(&display);
    if !plain_fixed && (kind == Kind::Program || !under_roots(&display, kind, &roots)) {
        return Err(path_denied("path is not on a fixed local volume"));
    }

    // Step 5: the final path, not the request string, is compared against the roots.
    if !under_roots(&display, kind, &roots) {
        return Err(path_denied("path resolves outside the permitted roots"));
    }

    // Step 7: the operation uses the canonical final path (plus the validated final component).
    let (display, final_component) = match final_component {
        Some(name) => (join_component(&display, &name), Some(name)),
        None => (display, None),
    };
    let verbatim = pathrules::to_verbatim(&display);
    Ok(Resolved {
        path: CanonicalPath {
            display,
            verbatim,
            final_component,
        },
        handle: Some(opened.handle),
    })
}

/// Canonicalises policy roots at load time the same way request paths are (13.4 step 5:
/// "roots are canonicalised the same way at policy load"), under impersonation of `token`.
/// Synchronous because `pathrules::RootResolver` is; the impersonation guard is held only for
/// the open and the final-path query, with no `.await` (16.4).
pub struct WinRootResolver {
    /// The identity the root is opened under (the service token at startup).
    pub token: Arc<Token>,
}

impl RootResolver for WinRootResolver {
    fn resolve(&self, root: &str) -> Result<CanonicalRoot, String> {
        let normalised = pathrules::syntactic_check(root).map_err(|e| e.message)?;
        let final_path = {
            let _guard = impersonate::begin(&self.token)
                .map_err(|e| format!("impersonation failed: {e}"))?;
            let h = paths::open_for_canonicalise(&normalised, false)
                .map_err(|e| format!("cannot open root {normalised}: {e}"))?;
            if !paths::is_disk_file(h.as_win32())
                .map_err(|e| format!("cannot query root {normalised}: {e}"))?
            {
                return Err(format!("root {normalised} is not a disk directory"));
            }
            if !paths::handle_is_directory(h.as_win32())
                .map_err(|e| format!("cannot query root {normalised}: {e}"))?
            {
                return Err(format!("root {normalised} is not a directory"));
            }
            paths::final_path(h.as_win32())
                .map_err(|e| format!("cannot resolve root {normalised}: {e}"))?
        };
        let mut display = pathrules::strip_verbatim(&final_path);
        while display.len() > 2 && display.ends_with('\\') {
            display.pop();
        }
        // A drive root displays as `C:`; its `\\?\` form must keep the trailing separator,
        // because `\\?\C:` would name the drive-relative current directory.
        let verbatim = if display.len() == 2 && paths::is_drive_letter_path(&display) {
            PathBuf::from(format!(r"\\?\{display}\"))
        } else {
            pathrules::to_verbatim(&display)
        };
        Ok(CanonicalRoot { display, verbatim })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn join_handles_drive_roots() {
        assert_eq!(join_component(r"C:\ci", "out.txt"), r"C:\ci\out.txt");
        assert_eq!(join_component(r"C:\", "out.txt"), r"C:\out.txt");
    }

    #[test]
    fn open_errors_map_per_13_4() {
        let code = |e: OpenStep| e.into_error().code;
        assert_eq!(
            code(OpenStep::Open(io::Error::from_raw_os_error(2))),
            ErrorCode::NotFound
        );
        assert_eq!(
            code(OpenStep::Open(io::Error::from_raw_os_error(3))),
            ErrorCode::NotFound
        );
        assert_eq!(
            code(OpenStep::Open(io::Error::from_raw_os_error(5))),
            ErrorCode::PathDenied
        );
        assert_eq!(
            code(OpenStep::Open(io::Error::from_raw_os_error(32))),
            ErrorCode::Internal
        );
        assert_eq!(
            code(OpenStep::Resolve(io::Error::other("x"))),
            ErrorCode::PathDenied
        );
        assert_eq!(code(OpenStep::NotDisk), ErrorCode::PathDenied);
        assert_eq!(
            code(OpenStep::WrongType("cwd is not a directory")),
            ErrorCode::NotFound
        );
        assert_eq!(
            code(OpenStep::Internal(io::Error::other("x"))),
            ErrorCode::Internal
        );
    }

    #[cfg(windows)]
    fn setup(name: &str) -> (std::path::PathBuf, CanonicalRoot, Arc<Token>) {
        let d = std::env::temp_dir().join(format!("wrap-authz-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("sub")).unwrap();
        std::fs::write(d.join("sub\\a.txt"), b"hello").unwrap();
        let token = Arc::new(Token::current_process().expect("process token"));
        let root = WinRootResolver {
            token: Arc::clone(&token),
        }
        .resolve(&d.to_string_lossy())
        .expect("root");
        (d, root, token)
    }

    #[cfg(windows)]
    fn run<T>(f: impl std::future::Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(f)
    }

    #[cfg(windows)]
    #[test]
    fn read_file_under_root_resolves_to_final_path() {
        let (d, root, token) = setup("read");
        let other: Vec<CanonicalRoot> = Vec::new();
        let roots = Roots {
            read: std::slice::from_ref(&root),
            write: &other,
            scratch: &root,
        };
        let req = format!(r"{}\sub\..\SUB\a.txt", d.display());
        let r = run(canonicalize(
            &req,
            PathUse::ReadFile,
            roots,
            Arc::clone(&token),
        ))
        .expect("resolves");
        assert!(
            r.path.display.ends_with(r"\sub\a.txt"),
            "{}",
            r.path.display
        );
        assert!(r.path.verbatim.to_string_lossy().starts_with(r"\\?\"));
        assert!(r.path.final_component.is_none());
        assert!(r.handle.is_some());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(windows)]
    #[test]
    fn outside_roots_is_path_denied_without_an_oracle() {
        let (d, root, token) = setup("oracle");
        let other: Vec<CanonicalRoot> = Vec::new();
        let roots = Roots {
            read: std::slice::from_ref(&root),
            write: &other,
            scratch: &root,
        };
        // Exists, but outside the roots: path_denied, never not_found.
        let e = run(canonicalize(
            r"C:\Windows\notepad.exe",
            PathUse::ReadFile,
            roots,
            Arc::clone(&token),
        ))
        .unwrap_err();
        assert_eq!(e.code, ErrorCode::PathDenied);
        // Does not exist, outside the roots: still path_denied (13.4 step 1).
        let e = run(canonicalize(
            r"C:\wrap-nowhere\x.txt",
            PathUse::ReadFile,
            roots,
            Arc::clone(&token),
        ))
        .unwrap_err();
        assert_eq!(e.code, ErrorCode::PathDenied);
        // Does not exist, under a root: not_found.
        let req = format!(r"{}\sub\missing.txt", d.display());
        let e = run(canonicalize(
            &req,
            PathUse::ReadFile,
            roots,
            Arc::clone(&token),
        ))
        .unwrap_err();
        assert_eq!(e.code, ErrorCode::NotFound);
        // Relative and UNC forms are rejected before any open.
        for bad in [
            r"sub\a.txt",
            r"\\server\share\a.txt",
            r"\\?\C:\x",
            r"C:\x:stream",
        ] {
            let e = run(canonicalize(
                bad,
                PathUse::ReadFile,
                roots,
                Arc::clone(&token),
            ))
            .unwrap_err();
            assert_eq!(e.code, ErrorCode::PathDenied, "{bad}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(windows)]
    #[test]
    fn device_names_and_directories_are_rejected() {
        let (d, root, token) = setup("device");
        let roots = Roots {
            read: std::slice::from_ref(&root),
            write: std::slice::from_ref(&root),
            scratch: &root,
        };
        let nul = format!(r"{}\sub\NUL", d.display());
        let e = run(canonicalize(
            &nul,
            PathUse::ReadFile,
            roots,
            Arc::clone(&token),
        ))
        .unwrap_err();
        assert_eq!(
            e.code,
            ErrorCode::PathDenied,
            "13.4 step 3: NUL is not a disk file"
        );
        let dir = format!(r"{}\sub", d.display());
        let e = run(canonicalize(
            &dir,
            PathUse::ReadFile,
            roots,
            Arc::clone(&token),
        ))
        .unwrap_err();
        assert_eq!(e.code, ErrorCode::NotFound);
        let r = run(canonicalize(&dir, PathUse::Cwd, roots, Arc::clone(&token)))
            .expect("a directory is a valid cwd");
        assert!(r.path.display.ends_with(r"\sub"));
        let file = format!(r"{}\sub\a.txt", d.display());
        let e = run(canonicalize(&file, PathUse::Cwd, roots, Arc::clone(&token))).unwrap_err();
        assert_eq!(e.code, ErrorCode::NotFound);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(windows)]
    #[test]
    fn write_target_validates_parent_and_final_component() {
        let (d, root, token) = setup("write");
        let other: Vec<CanonicalRoot> = Vec::new();
        let roots = Roots {
            read: &other,
            write: std::slice::from_ref(&root),
            scratch: &root,
        };
        let req = format!(r"{}\sub\new.txt", d.display());
        let r = run(canonicalize(
            &req,
            PathUse::WriteFileTarget,
            roots,
            Arc::clone(&token),
        ))
        .expect("resolves");
        assert_eq!(r.path.final_component.as_deref(), Some("new.txt"));
        assert!(r.path.display.ends_with(r"\sub\new.txt"));
        assert!(r.handle.is_some(), "the parent directory handle");
        for bad in ["con", "x.", "x ", "COM1.txt"] {
            let req = format!(r"{}\sub\{bad}", d.display());
            let e = run(canonicalize(
                &req,
                PathUse::WriteFileTarget,
                roots,
                Arc::clone(&token),
            ))
            .unwrap_err();
            assert_eq!(e.code, ErrorCode::BadRequest, "{bad}");
        }
        // A colon after the drive letter is an alternate-data-stream marker: 13.4 step 1 rejects
        // the whole request string with path_denied before any final-component rule runs.
        let req = format!(r"{}\sub\a:b", d.display());
        let e = run(canonicalize(
            &req,
            PathUse::WriteFileTarget,
            roots,
            Arc::clone(&token),
        ))
        .unwrap_err();
        assert_eq!(e.code, ErrorCode::PathDenied, "a:b");
        let req = format!(r"{}\nosuchdir\new.txt", d.display());
        let e = run(canonicalize(
            &req,
            PathUse::WriteFileTarget,
            roots,
            Arc::clone(&token),
        ))
        .unwrap_err();
        assert_eq!(e.code, ErrorCode::NotFound);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(windows)]
    #[test]
    fn program_needs_no_root_but_must_be_a_file() {
        let (d, root, token) = setup("program");
        let other: Vec<CanonicalRoot> = Vec::new();
        let roots = Roots {
            read: &other,
            write: &other,
            scratch: &root,
        };
        let r = run(canonicalize(
            r"C:\Windows\System32\cmd.exe",
            PathUse::Program,
            roots,
            Arc::clone(&token),
        ))
        .expect("program");
        assert!(r
            .path
            .display
            .to_ascii_lowercase()
            .ends_with(r"\system32\cmd.exe"));
        let e = run(canonicalize(
            r"C:\Windows\System32",
            PathUse::Program,
            roots,
            Arc::clone(&token),
        ))
        .unwrap_err();
        assert_eq!(e.code, ErrorCode::NotFound);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(windows)]
    #[test]
    fn root_resolver_normalises_and_strips_separators() {
        let (d, root, token) = setup("resolver");
        assert!(!root.display.ends_with('\\'));
        assert!(root.verbatim.to_string_lossy().starts_with(r"\\?\"));
        let drive = WinRootResolver { token }.resolve(r"C:\").unwrap();
        assert_eq!(drive.display, "C:");
        assert_eq!(drive.verbatim.to_string_lossy(), r"\\?\C:\");
        let _ = std::fs::remove_dir_all(&d);
    }
}
