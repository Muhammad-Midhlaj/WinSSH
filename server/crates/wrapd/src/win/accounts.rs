//! Local accounts, local groups and LSA account rights for the installer (PROTOCOL.md 16.13
//! steps 1, 1b, 2b and 5; 16.2.1).
//!
//! Thin, idempotent wrappers: creating something that exists or deleting something that does not
//! is reported through the `bool` result ("changed") rather than as an error, so every installer
//! step can be re-run. Accounts and groups go through `netapi32` (`NetUserAdd`,
//! `NetLocalGroupAdd`, ...); rights through the LSA policy (`LsaAddAccountRights`,
//! `LsaRemoveAccountRights`, `LsaEnumerateAccountRights`).

use std::ffi::c_void;
use std::io;
use std::ptr;

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    ERROR_ALIAS_EXISTS, ERROR_MEMBER_IN_ALIAS, ERROR_MEMBER_NOT_IN_ALIAS, ERROR_NO_SUCH_ALIAS,
    ERROR_NO_SUCH_MEMBER, NTSTATUS, STATUS_OBJECT_NAME_NOT_FOUND,
};
use windows::Win32::NetworkManagement::NetManagement::{
    NetApiBufferFree, NetLocalGroupAdd, NetLocalGroupAddMembers, NetLocalGroupDel,
    NetLocalGroupDelMembers, NetUserAdd, NetUserDel, NetUserGetInfo, NetUserSetInfo,
    LOCALGROUP_INFO_1, LOCALGROUP_MEMBERS_INFO_0, NERR_GroupExists, NERR_GroupNotFound,
    NERR_UserExists, NERR_UserNotFound, UF_DONT_EXPIRE_PASSWD, UF_PASSWD_CANT_CHANGE, UF_SCRIPT,
    USER_INFO_1, USER_INFO_1003, USER_PRIV_USER,
};
use windows::Win32::Security::Authentication::Identity::{
    LsaAddAccountRights, LsaClose, LsaEnumerateAccountRights, LsaFreeMemory,
    LsaNtStatusToWinError, LsaOpenPolicy, LsaRemoveAccountRights, LSA_HANDLE,
    LSA_OBJECT_ATTRIBUTES, LSA_UNICODE_STRING, POLICY_CREATE_ACCOUNT, POLICY_LOOKUP_NAMES,
    POLICY_VIEW_LOCAL_INFORMATION,
};

use super::sid::Sid;

/// `NERR_Success`.
const NERR_SUCCESS: u32 = 0;

/// `SeBatchLogonRight` (16.3).
pub const SE_BATCH_LOGON: &str = "SeBatchLogonRight";
/// `SeDenyInteractiveLogonRight` (16.3).
pub const SE_DENY_INTERACTIVE: &str = "SeDenyInteractiveLogonRight";
/// `SeDenyRemoteInteractiveLogonRight` (16.3).
pub const SE_DENY_REMOTE_INTERACTIVE: &str = "SeDenyRemoteInteractiveLogonRight";
/// `SeDenyNetworkLogonRight` (16.3).
pub const SE_DENY_NETWORK: &str = "SeDenyNetworkLogonRight";
/// `SeDenyServiceLogonRight` (16.3).
pub const SE_DENY_SERVICE: &str = "SeDenyServiceLogonRight";

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn net_err(code: u32) -> io::Error {
    io::Error::from_raw_os_error(code as i32)
}

/// Whether the local user `name` exists.
///
/// # Errors
/// Returns an error for any failure other than "user not found".
pub fn user_exists(name: &str) -> io::Result<bool> {
    let n = wide(name);
    let mut buf: *mut u8 = ptr::null_mut();
    // SAFETY: `n` is NUL-terminated; `buf` receives a NetApi buffer freed below.
    let rc = unsafe { NetUserGetInfo(PCWSTR::null(), PCWSTR(n.as_ptr()), 0, &mut buf) };
    if !buf.is_null() {
        // SAFETY: allocated by NetUserGetInfo; freed once.
        unsafe {
            NetApiBufferFree(Some(buf as *const c_void));
        }
    }
    match rc {
        NERR_SUCCESS => Ok(true),
        x if x == NERR_UserNotFound => Ok(false),
        other => Err(net_err(other)),
    }
}

/// Creates the local user `name` (normal user, no administrators membership, password never
/// expires and cannot be changed by the user). Returns `false` when it already existed (the
/// password is then left alone; see [`set_password`]).
///
/// # Errors
/// Returns an error if `NetUserAdd` fails for any other reason.
pub fn create_user(name: &str, password: &str, comment: &str) -> io::Result<bool> {
    let mut n = wide(name);
    let mut p = wide(password);
    let mut c = wide(comment);
    let info = USER_INFO_1 {
        usri1_name: PWSTR(n.as_mut_ptr()),
        usri1_password: PWSTR(p.as_mut_ptr()),
        usri1_password_age: 0,
        usri1_priv: USER_PRIV_USER,
        usri1_home_dir: PWSTR::null(),
        usri1_comment: PWSTR(c.as_mut_ptr()),
        usri1_flags: UF_SCRIPT | UF_DONT_EXPIRE_PASSWD | UF_PASSWD_CANT_CHANGE,
        usri1_script_path: PWSTR::null(),
    };
    // SAFETY: `info` and the strings it points to outlive the call.
    let rc = unsafe {
        NetUserAdd(
            PCWSTR::null(),
            1,
            &info as *const USER_INFO_1 as *const u8,
            None,
        )
    };
    zero(&mut p);
    match rc {
        NERR_SUCCESS => Ok(true),
        x if x == NERR_UserExists => Ok(false),
        other => Err(net_err(other)),
    }
}

/// Sets the password of the local user `name` (16.13 step 2b: rotated on every install).
///
/// # Errors
/// Returns an error if `NetUserSetInfo` fails.
pub fn set_password(name: &str, password: &str) -> io::Result<()> {
    let n = wide(name);
    let mut p = wide(password);
    let info = USER_INFO_1003 {
        usri1003_password: PWSTR(p.as_mut_ptr()),
    };
    // SAFETY: `info` and its string outlive the call.
    let rc = unsafe {
        NetUserSetInfo(
            PCWSTR::null(),
            PCWSTR(n.as_ptr()),
            1003,
            &info as *const USER_INFO_1003 as *const u8,
            None,
        )
    };
    zero(&mut p);
    match rc {
        NERR_SUCCESS => Ok(()),
        other => Err(net_err(other)),
    }
}

/// Deletes the local user `name`; `false` when it did not exist.
///
/// # Errors
/// Returns an error if `NetUserDel` fails for any other reason.
pub fn delete_user(name: &str) -> io::Result<bool> {
    let n = wide(name);
    // SAFETY: `n` is NUL-terminated.
    match unsafe { NetUserDel(PCWSTR::null(), PCWSTR(n.as_ptr())) } {
        NERR_SUCCESS => Ok(true),
        x if x == NERR_UserNotFound => Ok(false),
        other => Err(net_err(other)),
    }
}

/// Creates the local group `name`; `false` when it already existed.
///
/// # Errors
/// Returns an error if `NetLocalGroupAdd` fails for any other reason.
pub fn create_local_group(name: &str, comment: &str) -> io::Result<bool> {
    let mut n = wide(name);
    let mut c = wide(comment);
    let info = LOCALGROUP_INFO_1 {
        lgrpi1_name: PWSTR(n.as_mut_ptr()),
        lgrpi1_comment: PWSTR(c.as_mut_ptr()),
    };
    // SAFETY: `info` and its strings outlive the call.
    let rc = unsafe {
        NetLocalGroupAdd(
            PCWSTR::null(),
            1,
            &info as *const LOCALGROUP_INFO_1 as *const u8,
            None,
        )
    };
    match rc {
        NERR_SUCCESS => Ok(true),
        x if x == NERR_GroupExists || x == ERROR_ALIAS_EXISTS.0 => Ok(false),
        other => Err(net_err(other)),
    }
}

/// Deletes the local group `name`; `false` when it did not exist.
///
/// # Errors
/// Returns an error if `NetLocalGroupDel` fails for any other reason.
pub fn delete_local_group(name: &str) -> io::Result<bool> {
    let n = wide(name);
    // SAFETY: `n` is NUL-terminated.
    match unsafe { NetLocalGroupDel(PCWSTR::null(), PCWSTR(n.as_ptr())) } {
        NERR_SUCCESS => Ok(true),
        x if x == NERR_GroupNotFound || x == ERROR_NO_SUCH_ALIAS.0 => Ok(false),
        other => Err(net_err(other)),
    }
}

/// Adds `member` to the local group `group`; `false` when it already was a member.
///
/// # Errors
/// Returns an error if `NetLocalGroupAddMembers` fails for any other reason.
pub fn add_group_member(group: &str, member: &Sid) -> io::Result<bool> {
    let g = wide(group);
    let info = LOCALGROUP_MEMBERS_INFO_0 {
        lgrmi0_sid: member.as_psid(),
    };
    // SAFETY: `info` borrows `member`, which outlives the call; one entry.
    let rc = unsafe {
        NetLocalGroupAddMembers(
            PCWSTR::null(),
            PCWSTR(g.as_ptr()),
            0,
            &info as *const LOCALGROUP_MEMBERS_INFO_0 as *const u8,
            1,
        )
    };
    match rc {
        NERR_SUCCESS => Ok(true),
        x if x == ERROR_MEMBER_IN_ALIAS.0 => Ok(false),
        other => Err(net_err(other)),
    }
}

/// Removes `member` from the local group `group`; `false` when it was not a member (or the group
/// does not exist).
///
/// # Errors
/// Returns an error if `NetLocalGroupDelMembers` fails for any other reason.
pub fn remove_group_member(group: &str, member: &Sid) -> io::Result<bool> {
    let g = wide(group);
    let info = LOCALGROUP_MEMBERS_INFO_0 {
        lgrmi0_sid: member.as_psid(),
    };
    // SAFETY: `info` borrows `member`, which outlives the call; one entry.
    let rc = unsafe {
        NetLocalGroupDelMembers(
            PCWSTR::null(),
            PCWSTR(g.as_ptr()),
            0,
            &info as *const LOCALGROUP_MEMBERS_INFO_0 as *const u8,
            1,
        )
    };
    match rc {
        NERR_SUCCESS => Ok(true),
        x if x == ERROR_MEMBER_NOT_IN_ALIAS.0
            || x == ERROR_NO_SUCH_MEMBER.0
            || x == ERROR_NO_SUCH_ALIAS.0
            || x == NERR_GroupNotFound =>
        {
            Ok(false)
        }
        other => Err(net_err(other)),
    }
}

/// An open LSA policy handle, closed on drop.
struct Policy(LSA_HANDLE);

impl Policy {
    fn open() -> io::Result<Policy> {
        let attrs = LSA_OBJECT_ATTRIBUTES::default();
        let mut h = LSA_HANDLE::default();
        let access = (POLICY_CREATE_ACCOUNT | POLICY_LOOKUP_NAMES | POLICY_VIEW_LOCAL_INFORMATION)
            as u32;
        // SAFETY: `attrs` is a zeroed LSA_OBJECT_ATTRIBUTES (as documented); `h` is a valid
        // out-pointer.
        let st = unsafe { LsaOpenPolicy(None, &attrs, access, &mut h) };
        status(st)?;
        Ok(Policy(h))
    }
}

impl Drop for Policy {
    fn drop(&mut self) {
        // SAFETY: opened by LsaOpenPolicy; closed once.
        unsafe {
            let _ = LsaClose(self.0);
        }
    }
}

fn status(st: NTSTATUS) -> io::Result<()> {
    if st.is_ok() {
        Ok(())
    } else {
        // SAFETY: pure conversion.
        let code = unsafe { LsaNtStatusToWinError(st) };
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

/// Counted strings over `names`; the `Vec<Vec<u16>>` owns the buffers and must outlive the
/// returned `LSA_UNICODE_STRING`s.
fn lsa_strings(names: &[&str]) -> (Vec<Vec<u16>>, Vec<LSA_UNICODE_STRING>) {
    let mut bufs: Vec<Vec<u16>> = names.iter().map(|n| n.encode_utf16().collect()).collect();
    let strings = bufs
        .iter_mut()
        .map(|b| LSA_UNICODE_STRING {
            Length: (b.len() * 2) as u16,
            MaximumLength: (b.len() * 2) as u16,
            Buffer: PWSTR(b.as_mut_ptr()),
        })
        .collect();
    (bufs, strings)
}

/// Grants `rights` (privilege or logon-right names) to `sid` (`LsaAddAccountRights`, which is
/// idempotent).
///
/// # Errors
/// Returns an error if the LSA policy cannot be opened or the rights cannot be added.
pub fn add_account_rights(sid: &Sid, rights: &[&str]) -> io::Result<()> {
    if rights.is_empty() {
        return Ok(());
    }
    let policy = Policy::open()?;
    let (_bufs, strings) = lsa_strings(rights);
    // SAFETY: `strings` and their buffers (`_bufs`) and `sid` outlive the call.
    status(unsafe { LsaAddAccountRights(policy.0, sid.as_psid(), &strings) })
}

/// Removes `rights` from `sid`; rights it does not hold, or an account LSA does not know, are not
/// an error.
///
/// # Errors
/// Returns an error if the LSA policy cannot be opened or the removal fails otherwise.
pub fn remove_account_rights(sid: &Sid, rights: &[&str]) -> io::Result<()> {
    if rights.is_empty() {
        return Ok(());
    }
    let policy = Policy::open()?;
    let (_bufs, strings) = lsa_strings(rights);
    // SAFETY: `strings` and their buffers (`_bufs`) and `sid` outlive the call.
    let st = unsafe { LsaRemoveAccountRights(policy.0, sid.as_psid(), false, Some(&strings)) };
    if st == STATUS_OBJECT_NAME_NOT_FOUND {
        return Ok(());
    }
    status(st)
}

/// Removes every right of `sid` and its LSA account object (used before deleting a local account,
/// so no orphaned SID is left in the user-rights assignment).
///
/// # Errors
/// Returns an error if the LSA policy cannot be opened or the removal fails otherwise.
pub fn remove_all_account_rights(sid: &Sid) -> io::Result<()> {
    let policy = Policy::open()?;
    // SAFETY: `sid` outlives the call; no rights array with `allrights = true`.
    let st = unsafe { LsaRemoveAccountRights(policy.0, sid.as_psid(), true, None) };
    if st == STATUS_OBJECT_NAME_NOT_FOUND {
        return Ok(());
    }
    status(st)
}

/// The rights currently assigned to `sid` (empty when LSA holds no account object for it).
///
/// # Errors
/// Returns an error if the LSA policy cannot be opened or the enumeration fails otherwise.
pub fn account_rights(sid: &Sid) -> io::Result<Vec<String>> {
    let policy = Policy::open()?;
    let mut list: *mut LSA_UNICODE_STRING = ptr::null_mut();
    let mut count = 0u32;
    // SAFETY: valid out-pointers; `list` is freed with LsaFreeMemory below.
    let st = unsafe { LsaEnumerateAccountRights(policy.0, sid.as_psid(), &mut list, &mut count) };
    if st == STATUS_OBJECT_NAME_NOT_FOUND {
        return Ok(Vec::new());
    }
    status(st)?;
    let mut out = Vec::with_capacity(count as usize);
    for i in 0..count as usize {
        // SAFETY: LSA returned `count` contiguous LSA_UNICODE_STRINGs whose buffers hold
        // `Length` bytes of UTF-16.
        unsafe {
            let s = list.add(i).read();
            let slice = std::slice::from_raw_parts(s.Buffer.0, usize::from(s.Length) / 2);
            out.push(String::from_utf16_lossy(slice));
        }
    }
    if !list.is_null() {
        // SAFETY: allocated by LsaEnumerateAccountRights; freed once.
        unsafe {
            let _ = LsaFreeMemory(Some(list as *const c_void));
        }
    }
    Ok(out)
}

/// Overwrites a password buffer before it is dropped.
fn zero(buf: &mut [u16]) {
    for c in buf.iter_mut() {
        // SAFETY: `c` is a valid, aligned `&mut u16`; a volatile write keeps the store from being
        // optimised away.
        unsafe { ptr::write_volatile(c, 0) };
    }
}
