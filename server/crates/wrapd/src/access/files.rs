//! Writing the files of this module: replacing a managed file without losing its ACL, and
//! creating a file that holds a private key.

use std::io::{self, Write};
use std::path::Path;

/// Replaces `dst` with `text` in one step (a reader or the service's watcher never sees half a
/// file). An existing `dst` keeps its own security descriptor: a plain rename would give it the
/// one inherited by the temporary file, and the service could lose its access.
pub fn replace_file(dst: &Path, text: &str) -> io::Result<()> {
    let mut name = dst.file_name().unwrap_or_default().to_os_string();
    name.push(".tmp");
    let tmp = dst.with_file_name(name);
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
    }
    let done = if dst.exists() {
        swap(&tmp, dst)
    } else {
        std::fs::rename(&tmp, dst)
    };
    if done.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    done
}

#[cfg(windows)]
fn swap(tmp: &Path, dst: &Path) -> io::Result<()> {
    use windows::core::HSTRING;
    use windows::Win32::Storage::FileSystem::{ReplaceFileW, REPLACE_FILE_FLAGS};
    // SAFETY: both names are valid NUL-terminated strings that outlive the call; no backup name
    // and no reserved arguments are passed.
    unsafe {
        ReplaceFileW(
            &HSTRING::from(dst),
            &HSTRING::from(tmp),
            None,
            REPLACE_FILE_FLAGS(0),
            None,
            None,
        )
    }
    .map_err(io::Error::from)
}

#[cfg(not(windows))]
fn swap(tmp: &Path, dst: &Path) -> io::Result<()> {
    std::fs::rename(tmp, dst)
}

/// Creates `path` (which must not exist) readable by the current user, administrators and
/// SYSTEM only, and writes `text`. The restriction is in place before the secret is written.
pub fn write_new_private(path: &Path, text: &str) -> io::Result<()> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
    }
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    let written = restrict(path)
        .and_then(|()| f.write_all(text.as_bytes()))
        .and_then(|()| f.sync_all());
    if written.is_err() {
        drop(f);
        let _ = std::fs::remove_file(path);
    }
    written
}

#[cfg(windows)]
fn restrict(path: &Path) -> io::Result<()> {
    use crate::win::acl::{self, Ace};
    use crate::win::sid::Sid;
    use crate::win::token::Token;
    let me = Token::current_process()?.user_sid()?;
    let aces: Vec<Ace> = [me, Sid::system(), Sid::administrators()]
        .into_iter()
        .map(|sid| Ace {
            sid,
            mask: acl::FILE_ALL_ACCESS,
            flags: 0,
            deny: false,
        })
        .collect();
    acl::set_protected_dacl(path, None, &aces)
}

#[cfg(unix)]
fn restrict(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
}
