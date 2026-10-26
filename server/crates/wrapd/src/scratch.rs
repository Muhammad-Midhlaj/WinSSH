//! The session scratch directory (PROTOCOL.md 12.5, 12.6, 16.11; INTERFACES.md `scratch`).
//!
//! `<data_dir>\sessions\<sid>\scratch` (and `tmp` inside it) is created at session open with a
//! protected DACL (owner and `FULL` for the service SID, `SYSTEM`, and the session's logon SID,
//! all inheritable) and deleted at session close.
//!
//! Every host-initiated traversal (the quota walk, deletion at close, orphan GC at start) runs
//! under impersonation of the session file identity, opens each entry **relative to a directory
//! handle** (never by re-resolving a path), treats a reparse point as a leaf (counted as zero
//! bytes, deleted as an entry, never descended into) and verifies with
//! `GetFinalPathNameByHandleW` that every entry it sizes or deletes resolves under the scratch
//! root; anything else aborts the traversal with [`ScratchError::Tamper`].

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use windows::Win32::Foundation::HANDLE;
use windows::Win32::Storage::FileSystem::{
    DELETE, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_LIST_DIRECTORY,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    SYNCHRONIZE,
};
use wrap_proto::ids::Sid;

use crate::pathrules::{self, CanonicalRoot};
use crate::win::acl::{self, Ace, CI, OI};
use crate::win::handle::{HandleExt, OwnedHandle};
use crate::win::impersonate;
use crate::win::paths::{self, RelativeOpen};
use crate::win::sid::Sid as WinSid;
use crate::win::token::Token;
use crate::win::vhdx;

/// Name of the scratch directory under `sessions\<sid>`.
pub const SCRATCH_DIR: &str = "scratch";
/// Name of the `TEMP`/`TMP` directory inside scratch (9.2 base environment).
pub const TMP_DIR: &str = "tmp";
/// File name of the hard-quota disk under `sessions\<sid>` (12.6).
pub const VHDX_FILE: &str = "scratch.vhdx";

/// Why a scratch operation failed.
#[derive(Debug, thiserror::Error)]
pub enum ScratchError {
    /// File-system or Win32 failure.
    #[error("scratch I/O: {0}")]
    Io(#[from] io::Error),
    /// A traversal met an entry resolving outside the scratch root (12.5): the traversal was
    /// aborted and the directory left for the operator.
    #[error("scratch entry {entry} resolves outside the scratch root ({final_path})")]
    Tamper {
        /// The offending entry, relative to the scratch root.
        entry: String,
        /// Where it resolved.
        final_path: String,
    },
}

/// One session's scratch directory (12.5).
#[derive(Debug)]
pub struct Scratch {
    /// `<sessions>\<sid>\scratch` (plain form).
    pub root: PathBuf,
    /// `<root>\tmp` (`TEMP`/`TMP` of every child).
    pub tmp: PathBuf,
    /// Directory handle taken at creation; every traversal starts from it (12.5).
    pub root_handle: OwnedHandle,
    /// The canonical final path of `root` (the bound every traversal checks against).
    pub canonical: CanonicalRoot,
    /// `<sessions>\<sid>`.
    session_dir: PathBuf,
    /// The hard-quota disk mounted on `root`, if any (12.6).
    vhdx: Option<PathBuf>,
}

/// The access every scratch traversal opens directories with.
const LIST_DELETE: RelativeOpen = RelativeOpen {
    access: FILE_LIST_DIRECTORY.0 | FILE_READ_ATTRIBUTES.0 | DELETE.0,
    follow_reparse: false,
};

fn root_aces(service_sid: &WinSid, logon_sid: &WinSid) -> Vec<Ace> {
    vec![
        Ace::allow(service_sid.clone(), acl::FILE_ALL_ACCESS, OI | CI),
        Ace::allow(WinSid::system(), acl::FILE_ALL_ACCESS, OI | CI),
        Ace::allow(logon_sid.clone(), acl::FILE_ALL_ACCESS, OI | CI),
    ]
}

/// Opens a directory (not following a reparse point) for listing and deletion.
fn open_dir_no_follow(path: &Path) -> io::Result<OwnedHandle> {
    paths::create_file(
        path,
        FILE_LIST_DIRECTORY.0 | FILE_READ_ATTRIBUTES.0 | DELETE.0 | SYNCHRONIZE.0,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
    )
}

fn canonical_of(h: HANDLE) -> io::Result<CanonicalRoot> {
    let display = pathrules::strip_verbatim(&paths::final_path(h)?);
    Ok(CanonicalRoot {
        verbatim: pathrules::to_verbatim(&display),
        display,
    })
}

impl Scratch {
    /// Creates `<sessions_dir>\<sid>\scratch` and its `tmp`, with the protected DACL of 12.5:
    /// owner the service SID; inheritable `FULL` for the service SID, `SYSTEM` and the session's
    /// runner logon SID (never the `WrapRunner` user SID).
    pub fn create(
        sessions_dir: &Path,
        sid: Sid,
        service_sid: &WinSid,
        logon_sid: &WinSid,
    ) -> Result<Scratch, ScratchError> {
        let session_dir = sessions_dir.join(sid.to_string());
        fs::create_dir_all(&session_dir)?;
        let root = session_dir.join(SCRATCH_DIR);
        fs::create_dir(&root)?;
        Self::finish(root, session_dir, service_sid, logon_sid, None)
    }

    /// [`Scratch::create`] in hard-quota mode (12.6): a fixed-size VHDX of `quota_bytes` is
    /// mounted on the (empty) scratch directory before the DACL is applied to its root.
    pub fn create_hard(
        sessions_dir: &Path,
        sid: Sid,
        service_sid: &WinSid,
        logon_sid: &WinSid,
        quota_bytes: u64,
    ) -> Result<Scratch, ScratchError> {
        let session_dir = sessions_dir.join(sid.to_string());
        fs::create_dir_all(&session_dir)?;
        let root = session_dir.join(SCRATCH_DIR);
        fs::create_dir(&root)?;
        let disk = session_dir.join(VHDX_FILE);
        if let Err(e) = vhdx::mount_fixed(&disk, quota_bytes, &root) {
            let _ = fs::remove_dir(&root);
            let _ = fs::remove_dir(&session_dir);
            return Err(e.into());
        }
        match Self::finish(
            root.clone(),
            session_dir.clone(),
            service_sid,
            logon_sid,
            Some(disk.clone()),
        ) {
            Ok(s) => Ok(s),
            Err(e) => {
                let _ = vhdx::unmount(&root);
                let _ = fs::remove_file(&disk);
                let _ = fs::remove_dir(&root);
                let _ = fs::remove_dir(&session_dir);
                Err(e)
            }
        }
    }

    fn finish(
        root: PathBuf,
        session_dir: PathBuf,
        service_sid: &WinSid,
        logon_sid: &WinSid,
        vhdx: Option<PathBuf>,
    ) -> Result<Scratch, ScratchError> {
        let aces = root_aces(service_sid, logon_sid);
        if let Err(e) = acl::set_protected_dacl(&root, Some(service_sid), &aces) {
            // Setting a group SID as owner needs SE_GROUP_OWNER (or SeRestorePrivilege, which
            // the trimmed token no longer holds); the DACL is what isolates sessions.
            tracing::debug!(error = %e, "scratch owner not settable; applying the DACL only");
            acl::set_protected_dacl(&root, None, &aces)?;
        }
        let tmp = root.join(TMP_DIR);
        match fs::create_dir(&tmp) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        }
        let root_handle = open_dir_no_follow(&root)?;
        if paths::handle_is_reparse_point(root_handle.as_win32())? && vhdx.is_none() {
            return Err(ScratchError::Io(io::Error::other(
                "scratch root is a reparse point",
            )));
        }
        let canonical = canonical_of(root_handle.as_win32())?;
        Ok(Scratch {
            root,
            tmp,
            root_handle,
            canonical,
            session_dir,
            vhdx,
        })
    }

    /// The display path reported in `hello.scratch_dir`.
    pub fn display(&self) -> String {
        self.canonical.display.clone()
    }

    /// Adds an inheritable `FULL` ACE for a further run-as logon SID (`user:<name>` on first
    /// use, 12.5). ACEs are never removed before session close.
    pub fn grant(&self, logon_sid: &WinSid) -> Result<(), ScratchError> {
        acl::add_ace(
            &self.root,
            &Ace::allow(logon_sid.clone(), acl::FILE_ALL_ACCESS, OI | CI),
        )?;
        Ok(())
    }

    /// The quota walk of 12.6 under the traversal rules of 12.5, impersonating `identity`.
    /// Returns the bytes allocated under the scratch root (reparse points count zero).
    pub async fn measure(&self, identity: Arc<Token>) -> Result<u64, ScratchError> {
        let root = self.root_handle.try_clone()?;
        let canonical = self.canonical.clone();
        impersonate::impersonated(identity, move || walk_size(root.as_win32(), "", &canonical))
            .await
    }

    /// Deletes the scratch tree under the traversal rules of 12.5 (impersonating `identity`),
    /// then the root, the hard-quota disk and `<sessions>\<sid>`. A tamper aborts and leaves the
    /// directory for the operator.
    pub async fn delete(&self, identity: Arc<Token>) -> Result<(), ScratchError> {
        let root = self.root_handle.try_clone()?;
        let canonical = self.canonical.clone();
        let mounted = self.vhdx.is_some();
        impersonate::impersonated(identity, move || {
            walk_delete(root.as_win32(), "", &canonical, mounted)
        })
        .await?;
        if let Some(disk) = &self.vhdx {
            if let Err(e) = vhdx::unmount(&self.root) {
                tracing::warn!(error = %e, "scratch VHDX unmount failed");
            }
            if let Err(e) = fs::remove_file(disk) {
                tracing::warn!(error = %e, "scratch VHDX removal failed");
            }
        }
        // The root itself (empty now) and the per-session directory. The root is removed by
        // handle so a root swapped for a junction meanwhile is never followed.
        if let Ok(h) = open_dir_no_follow(&self.root) {
            match canonical_of(h.as_win32()) {
                Ok(c) if c.display.eq_ignore_ascii_case(&self.canonical.display) => {
                    if let Err(e) = paths::delete_by_handle(h.as_win32()) {
                        tracing::warn!(error = %e, root = %self.root.display(), "scratch root not deleted");
                    }
                }
                _ => {
                    tracing::warn!(root = %self.root.display(), "scratch root changed identity; left in place")
                }
            }
        }
        drop_session_dir(&self.session_dir);
        Ok(())
    }

    /// Startup GC of orphaned scratch directories (16.11): every `<sessions_dir>\<sid>\scratch`
    /// left by a previous run is deleted under the traversal rules of 12.5, impersonating
    /// `identity`. Returns the failures (a tamper leaves that directory in place).
    pub async fn gc_orphans(sessions_dir: &Path, identity: Arc<Token>) -> Vec<ScratchError> {
        let mut errors = Vec::new();
        let entries = match fs::read_dir(sessions_dir) {
            Ok(e) => e,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return errors,
            Err(e) => {
                errors.push(e.into());
                return errors;
            }
        };
        for entry in entries.flatten() {
            let session_dir = entry.path();
            let is_plain_dir = entry
                .file_type()
                .map(|t| t.is_dir() && !t.is_symlink())
                .unwrap_or(false);
            if !is_plain_dir {
                // A link or file directly under `sessions` is service-created debris: remove the
                // entry itself, never its target.
                if let Ok(h) = open_dir_no_follow(&session_dir) {
                    let _ = paths::delete_by_handle(h.as_win32());
                }
                continue;
            }
            let root = session_dir.join(SCRATCH_DIR);
            let disk = session_dir.join(VHDX_FILE);
            if root.exists() {
                let handle = match open_dir_no_follow(&root) {
                    Ok(h) => h,
                    Err(e) => {
                        errors.push(e.into());
                        continue;
                    }
                };
                let reparse = paths::handle_is_reparse_point(handle.as_win32()).unwrap_or(true);
                if reparse && !disk.exists() {
                    // The scratch root itself was replaced by a link: delete the link only.
                    if let Err(e) = paths::delete_by_handle(handle.as_win32()) {
                        errors.push(e.into());
                    }
                } else {
                    let canonical = match canonical_of(handle.as_win32()) {
                        Ok(c) => c,
                        Err(e) => {
                            errors.push(e.into());
                            continue;
                        }
                    };
                    let token = Arc::clone(&identity);
                    let walked = impersonate::impersonated(token, move || {
                        walk_delete(handle.as_win32(), "", &canonical, false)
                    })
                    .await;
                    if let Err(e) = walked {
                        errors.push(e);
                        continue;
                    }
                    if let Ok(h) = open_dir_no_follow(&root) {
                        let _ = paths::delete_by_handle(h.as_win32());
                    }
                }
            }
            if disk.exists() {
                // A disk left attached by a crash is detached when the process died; the file
                // is service-owned.
                let _ = fs::remove_file(&disk);
            }
            drop_session_dir(&session_dir);
        }
        errors
    }
}

/// Removes `<sessions>\<sid>` when it is empty (best effort).
fn drop_session_dir(dir: &Path) {
    if let Err(e) = fs::remove_dir(dir) {
        if e.kind() != io::ErrorKind::NotFound {
            tracing::debug!(error = %e, dir = %dir.display(), "session directory not removed");
        }
    }
}

fn join_rel(rel: &str, name: &str) -> String {
    if rel.is_empty() {
        name.to_owned()
    } else {
        format!("{rel}\\{name}")
    }
}

/// 12.5: the entry behind `h` must resolve under the scratch root.
fn verify_under(h: HANDLE, entry: &str, root: &CanonicalRoot) -> Result<(), ScratchError> {
    let final_path = pathrules::strip_verbatim(&paths::final_path(h)?);
    if pathrules::is_under(&final_path, root) {
        Ok(())
    } else {
        Err(ScratchError::Tamper {
            entry: entry.to_owned(),
            final_path,
        })
    }
}

fn is_gone(e: &io::Error) -> bool {
    matches!(e.kind(), io::ErrorKind::NotFound) || matches!(e.raw_os_error(), Some(2 | 3))
}

/// Sizes the tree below `dir` (12.6). Runs on an impersonating thread.
fn walk_size(dir: HANDLE, rel: &str, root: &CanonicalRoot) -> Result<u64, ScratchError> {
    let mut total = 0u64;
    for e in paths::list_dir(dir)? {
        if e.is_reparse {
            continue;
        }
        if e.is_dir {
            let entry = join_rel(rel, &e.name);
            let h = match paths::open_relative(dir, &e.name, RelativeOpen::LIST) {
                Ok(h) => h,
                Err(err) if is_gone(&err) => continue,
                Err(err) => {
                    tracing::debug!(error = %err, entry = %entry, "scratch walk: entry not opened");
                    continue;
                }
            };
            verify_under(h.as_win32(), &entry, root)?;
            total = total.saturating_add(walk_size(h.as_win32(), &entry, root)?);
        } else {
            total = total.saturating_add(e.allocated.max(e.size));
        }
    }
    Ok(total)
}

/// Deletes the tree below `dir` (12.5), children first. Runs on an impersonating thread.
/// `mounted`: the root is a VHDX volume root, whose system entries cannot be deleted.
fn walk_delete(
    dir: HANDLE,
    rel: &str,
    root: &CanonicalRoot,
    mounted: bool,
) -> Result<(), ScratchError> {
    for e in paths::list_dir(dir)? {
        let entry = join_rel(rel, &e.name);
        let h = match paths::open_relative(dir, &e.name, LIST_DELETE) {
            Ok(h) => h,
            Err(err) if is_gone(&err) => continue,
            Err(err) => {
                if !(mounted && rel.is_empty()) {
                    tracing::warn!(error = %err, entry = %entry, "scratch delete: entry not opened");
                }
                continue;
            }
        };
        verify_under(h.as_win32(), &entry, root)?;
        if e.is_dir && !e.is_reparse {
            walk_delete(h.as_win32(), &entry, root, false)?;
        }
        if let Err(err) = paths::delete_by_handle(h.as_win32()) {
            if !(mounted && rel.is_empty()) {
                tracing::warn!(error = %err, entry = %entry, "scratch delete: entry not deleted");
            }
        }
    }
    Ok(())
}
