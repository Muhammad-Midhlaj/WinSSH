//! Token privileges (INTERFACES.md, `win::privileges`; PROTOCOL.md 16.2.1).
//!
//! [`trim_to`] removes (`SE_PRIVILEGE_REMOVED`, irreversible for the process lifetime) every
//! privilege of the process token outside a keep list; [`enable_thread`] enables one retained
//! privilege on the calling thread only, through a thread token, for exactly as long as the
//! returned [`ThreadPrivilege`] lives (16.2.1: `SeManageVolumePrivilege` around the VHDX calls).

use std::ffi::c_void;
use std::io;
use std::marker::PhantomData;
use std::mem::size_of;
use std::ptr;

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{GetLastError, ERROR_NOT_ALL_ASSIGNED, HANDLE, LUID};
use windows::Win32::Security::{
    AdjustTokenPrivileges, GetTokenInformation, ImpersonateSelf, LookupPrivilegeNameW,
    LookupPrivilegeValueW, RevertToSelf, SecurityImpersonation, TokenPrivileges,
    LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED, SE_PRIVILEGE_REMOVED, TOKEN_ADJUST_PRIVILEGES,
    TOKEN_PRIVILEGES, TOKEN_PRIVILEGES_ATTRIBUTES, TOKEN_QUERY,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken,
};

use super::handle::{from_win32, HandleExt, OwnedHandle};

/// `SeImpersonatePrivilege`.
pub const SE_IMPERSONATE: &str = "SeImpersonatePrivilege";
/// `SeAssignPrimaryTokenPrivilege`.
pub const SE_ASSIGN_PRIMARY_TOKEN: &str = "SeAssignPrimaryTokenPrivilege";
/// `SeIncreaseQuotaPrivilege`.
pub const SE_INCREASE_QUOTA: &str = "SeIncreaseQuotaPrivilege";
/// `SeChangeNotifyPrivilege`.
pub const SE_CHANGE_NOTIFY: &str = "SeChangeNotifyPrivilege";
/// `SeTcbPrivilege` (S4U, 16.3).
pub const SE_TCB: &str = "SeTcbPrivilege";
/// `SeManageVolumePrivilege` (hard scratch quota, 12.6).
pub const SE_MANAGE_VOLUME: &str = "SeManageVolumePrivilege";

/// The privileges the `system` profile retains (PROTOCOL.md 16.2.1); with `hard_quota`
/// `SeManageVolumePrivilege` is added (kept disabled by [`trim_to`]).
#[must_use]
pub fn system_keep_set(hard_quota: bool) -> Vec<&'static str> {
    let mut keep = vec![
        SE_IMPERSONATE,
        SE_ASSIGN_PRIMARY_TOKEN,
        SE_INCREASE_QUOTA,
        SE_CHANGE_NOTIFY,
        SE_TCB,
    ];
    if hard_quota {
        keep.push(SE_MANAGE_VOLUME);
    }
    keep
}

/// Removes every privilege of the process token whose name is not in `keep` (case-insensitive)
/// and returns the names of the privileges retained, for the `service_start` audit record
/// (PROTOCOL.md 16.2.1, 15.5). A retained `SeManageVolumePrivilege` is left **disabled**; it is
/// enabled only per thread by [`enable_thread`].
///
/// # Errors
/// Returns an error if the token cannot be opened, queried or adjusted.
pub fn trim_to(keep: &[&str]) -> io::Result<Vec<String>> {
    let token = open_process_token()?;
    let current = list_privileges(token.as_win32())?;
    let mut changes: Vec<LUID_AND_ATTRIBUTES> = Vec::new();
    let mut retained = Vec::new();
    for (luid, name, _attrs) in current {
        if keep.iter().any(|k| k.eq_ignore_ascii_case(&name)) {
            if name.eq_ignore_ascii_case(SE_MANAGE_VOLUME) {
                // Keep it, but disabled (attribute 0 = disable).
                changes.push(LUID_AND_ATTRIBUTES {
                    Luid: luid,
                    Attributes: TOKEN_PRIVILEGES_ATTRIBUTES(0),
                });
            }
            retained.push(name);
        } else {
            changes.push(LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_REMOVED,
            });
        }
    }
    adjust(token.as_win32(), &changes)?;
    retained.sort();
    Ok(retained)
}

/// The privileges currently held by the process token, as `(name, enabled)`.
///
/// # Errors
/// Returns an error if the token cannot be opened or queried.
pub fn process_privileges() -> io::Result<Vec<(String, bool)>> {
    let token = open_process_token()?;
    Ok(list_privileges(token.as_win32())?
        .into_iter()
        .map(|(_, name, attrs)| (name, attrs.0 & SE_PRIVILEGE_ENABLED.0 != 0))
        .collect())
}

/// Enables privilege `name` on the whole process token, for short-lived administrative commands
/// only (`wrapd install`/`uninstall` enable `SeRestorePrivilege`, `SeBackupPrivilege` and
/// `SeTakeOwnershipPrivilege` to re-ACL and remove the protected data directory, 16.13). Never
/// called by the service.
///
/// # Errors
/// Returns an error if the privilege is unknown or not held (`ERROR_NOT_ALL_ASSIGNED`).
pub fn enable_process(name: &str) -> io::Result<()> {
    let token = open_process_token()?;
    let luid = lookup_value(name)?;
    adjust(
        token.as_win32(),
        &[LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    )
}

/// A privilege enabled on the calling thread's own impersonation-of-self token; dropping it
/// disables the privilege again and reverts the thread (PROTOCOL.md 16.2.1).
///
/// `!Send`: the thread token belongs to the creating thread.
pub struct ThreadPrivilege {
    token: OwnedHandle,
    luid: LUID,
    _not_send: PhantomData<*const ()>,
}

/// Enables privilege `name` on the calling thread only, by impersonating the process's own token
/// (`ImpersonateSelf`) and enabling the privilege in that thread token. The process token is never
/// changed, so other threads keep the privilege disabled.
///
/// The thread must not already be impersonating (a run-as token would not hold the privilege, and
/// 16.4 forbids mixing): that case fails with `PermissionDenied`.
///
/// # Errors
/// Returns an error if the privilege is unknown, not held (removed or never granted:
/// `ERROR_NOT_ALL_ASSIGNED`, 1300), or a token call fails.
pub fn enable_thread(name: &str) -> io::Result<ThreadPrivilege> {
    if super::impersonate::thread_is_impersonating() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "enable_thread called on an impersonating thread",
        ));
    }
    let luid = lookup_value(name)?;
    // SAFETY: plain FFI; the impersonation is reverted by `ThreadPrivilege::drop` or below.
    unsafe { ImpersonateSelf(SecurityImpersonation) }.map_err(io::Error::other)?;
    let token = match open_thread_token() {
        Ok(t) => t,
        Err(e) => {
            // SAFETY: undo the ImpersonateSelf above on this same thread.
            let _ = unsafe { RevertToSelf() };
            return Err(e);
        }
    };
    let enable = [LUID_AND_ATTRIBUTES {
        Luid: luid,
        Attributes: SE_PRIVILEGE_ENABLED,
    }];
    if let Err(e) = adjust(token.as_win32(), &enable) {
        // SAFETY: undo the ImpersonateSelf above on this same thread.
        let _ = unsafe { RevertToSelf() };
        return Err(e);
    }
    Ok(ThreadPrivilege {
        token,
        luid,
        _not_send: PhantomData,
    })
}

impl Drop for ThreadPrivilege {
    fn drop(&mut self) {
        let disable = [LUID_AND_ATTRIBUTES {
            Luid: self.luid,
            Attributes: TOKEN_PRIVILEGES_ATTRIBUTES(0),
        }];
        let _ = adjust(self.token.as_win32(), &disable);
        // SAFETY: reverts the ImpersonateSelf made by `enable_thread` on this thread (the guard is
        // !Send, so this is the same thread).
        if unsafe { RevertToSelf() }.is_err() {
            tracing::error!("RevertToSelf failed after a thread privilege; aborting");
            std::process::abort();
        }
    }
}

/// Opens the process token for query + adjust.
fn open_process_token() -> io::Result<OwnedHandle> {
    let mut h = HANDLE::default();
    // SAFETY: pseudo-handle for the current process; `h` is a valid out-pointer.
    unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES,
            &mut h,
        )
    }
    .map_err(io::Error::other)?;
    // SAFETY: `h` is a token handle we now own.
    Ok(unsafe { from_win32(h) })
}

/// Opens the calling thread's token for query + adjust.
fn open_thread_token() -> io::Result<OwnedHandle> {
    let mut h = HANDLE::default();
    // SAFETY: pseudo-handle for the current thread; `h` is a valid out-pointer.
    unsafe {
        OpenThreadToken(
            GetCurrentThread(),
            TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES,
            true,
            &mut h,
        )
    }
    .map_err(io::Error::other)?;
    // SAFETY: `h` is a token handle we now own.
    Ok(unsafe { from_win32(h) })
}

/// `AdjustTokenPrivileges` for a list of entries; treats `ERROR_NOT_ALL_ASSIGNED` as failure.
fn adjust(token: HANDLE, entries: &[LUID_AND_ATTRIBUTES]) -> io::Result<()> {
    if entries.is_empty() {
        return Ok(());
    }
    // TOKEN_PRIVILEGES is a DWORD count followed by a variable array; build it in a u64 buffer so
    // the LUIDs inside are aligned.
    let bytes = size_of::<u32>().next_multiple_of(4) + std::mem::size_of_val(entries);
    let bytes = bytes.max(size_of::<TOKEN_PRIVILEGES>());
    let mut buf = vec![0u64; bytes.div_ceil(8)];
    let tp = buf.as_mut_ptr() as *mut TOKEN_PRIVILEGES;
    // SAFETY: `buf` is large enough for the header plus `entries.len()` elements and 8-aligned.
    unsafe {
        (*tp).PrivilegeCount = entries.len() as u32;
        let base = ptr::addr_of_mut!((*tp).Privileges) as *mut LUID_AND_ATTRIBUTES;
        for (i, e) in entries.iter().enumerate() {
            base.add(i).write(*e);
        }
        AdjustTokenPrivileges(token, false, Some(tp), 0, None, None).map_err(io::Error::other)?;
        // AdjustTokenPrivileges succeeds with ERROR_NOT_ALL_ASSIGNED when a privilege is not held.
        if GetLastError() == ERROR_NOT_ALL_ASSIGNED {
            return Err(io::Error::from_raw_os_error(
                ERROR_NOT_ALL_ASSIGNED.0 as i32,
            ));
        }
    }
    Ok(())
}

/// Every privilege in `token`: `(luid, name, attributes)`.
fn list_privileges(token: HANDLE) -> io::Result<Vec<(LUID, String, TOKEN_PRIVILEGES_ATTRIBUTES)>> {
    let mut len = 0u32;
    // SAFETY: sizing probe.
    let _ = unsafe { GetTokenInformation(token, TokenPrivileges, None, 0, &mut len) };
    if len == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buf = vec![0u64; (len as usize).div_ceil(8)];
    // SAFETY: `buf` holds at least `len` bytes, 8-aligned.
    unsafe {
        GetTokenInformation(
            token,
            TokenPrivileges,
            Some(buf.as_mut_ptr() as *mut c_void),
            len,
            &mut len,
        )
    }
    .map_err(io::Error::other)?;
    let tp = buf.as_ptr() as *const TOKEN_PRIVILEGES;
    let mut out = Vec::new();
    // SAFETY: the buffer holds a TOKEN_PRIVILEGES with PrivilegeCount trailing entries.
    unsafe {
        let count = (*tp).PrivilegeCount as usize;
        let base = ptr::addr_of!((*tp).Privileges) as *const LUID_AND_ATTRIBUTES;
        for i in 0..count {
            let e = base.add(i).read();
            out.push((e.Luid, lookup_name(&e.Luid)?, e.Attributes));
        }
    }
    Ok(out)
}

/// `LookupPrivilegeValueW` on the local system.
fn lookup_value(name: &str) -> io::Result<LUID> {
    let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut luid = LUID::default();
    // SAFETY: `wide` is NUL-terminated; `luid` is a valid out-pointer.
    unsafe { LookupPrivilegeValueW(PCWSTR::null(), PCWSTR(wide.as_ptr()), &mut luid) }
        .map_err(io::Error::other)?;
    Ok(luid)
}

/// `LookupPrivilegeNameW` on the local system.
fn lookup_name(luid: &LUID) -> io::Result<String> {
    let mut buf = vec![0u16; 64];
    let mut len = buf.len() as u32;
    // SAFETY: `buf` has `len` units; `len` receives the length written (or required).
    let first = unsafe {
        LookupPrivilegeNameW(
            PCWSTR::null(),
            luid,
            Some(PWSTR(buf.as_mut_ptr())),
            &mut len,
        )
    };
    if first.is_err() {
        buf = vec![0u16; len as usize + 1];
        len = buf.len() as u32;
        // SAFETY: as above with the larger buffer.
        unsafe {
            LookupPrivilegeNameW(
                PCWSTR::null(),
                luid,
                Some(PWSTR(buf.as_mut_ptr())),
                &mut len,
            )
        }
        .map_err(io::Error::other)?;
    }
    Ok(String::from_utf16_lossy(&buf[..len as usize]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keep_set_matches_spec() {
        let base = system_keep_set(false);
        assert_eq!(base.len(), 5);
        assert!(!base.contains(&SE_MANAGE_VOLUME));
        assert!(system_keep_set(true).contains(&SE_MANAGE_VOLUME));
    }

    #[test]
    fn lists_own_privileges() {
        let privs = process_privileges().expect("query");
        assert!(privs.iter().any(|(n, _)| n == SE_CHANGE_NOTIFY));
    }
}
