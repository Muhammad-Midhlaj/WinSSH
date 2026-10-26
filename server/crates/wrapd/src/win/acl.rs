//! Discretionary ACL helpers (INTERFACES.md, `win::acl`; PROTOCOL.md 15.1, 12.5, 16.3).
//!
//! Builds explicit-entry DACLs with `SetEntriesInAclW` and applies them, protected (no inheritance
//! from the parent) where the spec requires it, by name (`SetNamedSecurityInfoW`) or by handle
//! (`SetSecurityInfo`). [`AclBuffer`] is the RAII owner of an ACL that `LocalFree` must release;
//! `win::token` reuses [`build_acl`] for the default-DACL of a token (PROTOCOL.md 16.3).

use std::ffi::c_void;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;

use windows::core::PCWSTR;
use windows::Win32::Foundation::{HANDLE, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    ACCESS_MODE, DENY_ACCESS, EXPLICIT_ACCESS_W, GRANT_ACCESS, GetNamedSecurityInfoW,
    NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT, SetEntriesInAclW, SetNamedSecurityInfoW, SetSecurityInfo,
    TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows::Win32::Security::{
    ACE_FLAGS, ACL, DACL_SECURITY_INFORMATION, OBJECT_SECURITY_INFORMATION,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
};

use super::sid::Sid;

/// `OBJECT_INHERIT_ACE`: child files inherit the ACE (PROTOCOL.md 12.5, 15.1).
pub const OI: u8 = 0x01;
/// `CONTAINER_INHERIT_ACE`: child directories inherit the ACE (PROTOCOL.md 12.5).
pub const CI: u8 = 0x02;
/// `NO_PROPAGATE_INHERIT_ACE`: inheritance does not propagate past the immediate child
/// (PROTOCOL.md 16.6 window-station mask).
pub const NP: u8 = 0x04;
/// `INHERIT_ONLY_ACE`: the ACE applies to children only, not the object itself (PROTOCOL.md 15.1
/// file deny ACE, 16.6).
pub const IO: u8 = 0x08;

/// One access-control entry (INTERFACES.md, `win::acl`).
///
/// `flags` is a bit-OR of [`OI`], [`CI`], [`NP`], [`IO`], which map one-to-one onto the Win32
/// `ACE_FLAGS` bits.
#[derive(Clone, Debug)]
pub struct Ace {
    /// The trustee the ACE applies to.
    pub sid: Sid,
    /// The access mask (e.g. `GENERIC_ALL`, `FILE_APPEND_DATA`).
    pub mask: u32,
    /// Inheritance flags: a bit-OR of [`OI`], [`CI`], [`NP`], [`IO`].
    pub flags: u8,
    /// `true` for a deny ACE, `false` for an allow ACE.
    pub deny: bool,
}

impl Ace {
    /// An allow ACE.
    #[must_use]
    pub fn allow(sid: Sid, mask: u32, flags: u8) -> Ace {
        Ace { sid, mask, flags, deny: false }
    }

    /// A deny ACE.
    #[must_use]
    pub fn deny(sid: Sid, mask: u32, flags: u8) -> Ace {
        Ace { sid, mask, flags, deny: true }
    }
}

/// Owns an ACL allocated by `SetEntriesInAclW`; frees it with `LocalFree` on drop.
pub struct AclBuffer {
    acl: *mut ACL,
}

// SAFETY: `AclBuffer` owns a heap allocation it alone frees; it has no interior mutability and the
// pointer is never aliased, so it is safe to move between threads.
unsafe impl Send for AclBuffer {}

impl AclBuffer {
    /// The raw ACL pointer, valid while `self` lives.
    #[must_use]
    pub fn as_ptr(&self) -> *const ACL {
        self.acl
    }
}

impl Drop for AclBuffer {
    fn drop(&mut self) {
        if !self.acl.is_null() {
            // SAFETY: `acl` was allocated by `SetEntriesInAclW`, which documents `LocalFree` as its
            // deallocator; it is freed exactly once here.
            unsafe {
                let _ = LocalFree(Some(HLOCAL(self.acl as *mut c_void)));
            }
        }
    }
}

/// Builds an ACL from `aces`. The returned [`AclBuffer`] owns it (PROTOCOL.md 16.3).
///
/// # Errors
/// Returns an error if `SetEntriesInAclW` fails.
pub fn build_acl(aces: &[Ace]) -> io::Result<AclBuffer> {
    let entries = to_explicit(aces);
    let mut acl: *mut ACL = ptr::null_mut();
    // SAFETY: `entries` borrows the SID bytes of `aces`, which outlive this call; `acl` is a valid
    // out-pointer that receives a `LocalFree`-owned ACL.
    unsafe {
        SetEntriesInAclW(Some(&entries), None, &mut acl).ok()?;
    }
    Ok(AclBuffer { acl })
}

/// Writes a protected DACL (no inheritance from the parent) on the file or directory at `path`,
/// optionally setting the owner (PROTOCOL.md 12.5 scratch, 15.1 audit).
///
/// # Errors
/// Returns an error if the ACL cannot be built or applied.
pub fn set_protected_dacl(path: &Path, owner: Option<&Sid>, aces: &[Ace]) -> io::Result<()> {
    let acl = build_acl(aces)?;
    let wide = to_wide(path);
    let mut info = PROTECTED_DACL_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    let owner_psid = owner.map(Sid::as_psid);
    if owner_psid.is_some() {
        info = info | OWNER_SECURITY_INFORMATION;
    }
    // SAFETY: `wide` is NUL-terminated; `acl` and the optional owner SID outlive the call.
    unsafe {
        SetNamedSecurityInfoW(
            PCWSTR(wide.as_ptr()),
            SE_FILE_OBJECT,
            info,
            owner_psid,
            None,
            Some(acl.as_ptr()),
            None,
        )
        .ok()?;
    }
    Ok(())
}

/// Adds a single ACE to the existing DACL of `path`, preserving the other entries and the DACL's
/// protection flag (PROTOCOL.md 12.5 per-identity scratch grant).
///
/// # Errors
/// Returns an error if the current DACL cannot be read or the merged DACL cannot be applied.
pub fn add_ace(path: &Path, ace: &Ace) -> io::Result<()> {
    let wide = to_wide(path);
    let mut psd = PSECURITY_DESCRIPTOR::default();
    let mut old_dacl: *mut ACL = ptr::null_mut();
    // SAFETY: valid out-pointers; `psd` receives a `LocalFree`-owned security descriptor freed below.
    unsafe {
        GetNamedSecurityInfoW(
            PCWSTR(wide.as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(&mut old_dacl),
            None,
            &mut psd,
        )
        .ok()?;
    }
    let result = merge_and_apply(&wide, old_dacl, ace);
    // SAFETY: `psd` was allocated by `GetNamedSecurityInfoW`; freed exactly once here.
    unsafe {
        let _ = LocalFree(Some(HLOCAL(psd.0)));
    }
    result
}

/// Builds the merged DACL (old entries plus `ace`) and applies it. Split out so `add_ace` can free
/// the security descriptor whether or not the merge succeeded.
fn merge_and_apply(wide: &[u16], old_dacl: *mut ACL, ace: &Ace) -> io::Result<()> {
    let entries = to_explicit(std::slice::from_ref(ace));
    let mut new_dacl: *mut ACL = ptr::null_mut();
    let old = if old_dacl.is_null() {
        None
    } else {
        Some(old_dacl as *const ACL)
    };
    // SAFETY: `entries` borrows the ACE's SID (alive for the call); `old` is the valid DACL just
    // read; `new_dacl` receives a `LocalFree`-owned ACL that `AclBuffer` frees.
    unsafe {
        SetEntriesInAclW(Some(&entries), old, &mut new_dacl).ok()?;
    }
    let buf = AclBuffer { acl: new_dacl };
    // SAFETY: `wide` is NUL-terminated and `buf` outlives the call.
    unsafe {
        SetNamedSecurityInfoW(
            PCWSTR(wide.as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(buf.as_ptr()),
            None,
        )
        .ok()?;
    }
    Ok(())
}

/// Writes a protected DACL on an open file handle (PROTOCOL.md 15.1 append-only audit handle).
///
/// # Errors
/// Returns an error if the ACL cannot be built or applied.
pub fn set_file_dacl_by_handle(h: HANDLE, aces: &[Ace]) -> io::Result<()> {
    let acl = build_acl(aces)?;
    // SAFETY: `h` is a handle the caller owns; `acl` outlives the call.
    unsafe {
        SetSecurityInfo(
            h,
            SE_FILE_OBJECT,
            PROTECTED_DACL_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(acl.as_ptr()),
            None,
        )
        .ok()?;
    }
    Ok(())
}

/// Builds an `EXPLICIT_ACCESS_W` for a SID trustee. The returned struct borrows `sid`'s bytes
/// through `ptstrName`, so `sid` must outlive every use of it (PROTOCOL.md 16.6 reuses this).
pub(crate) fn explicit_access(sid: &Sid, mask: u32, flags: u8, mode: ACCESS_MODE) -> EXPLICIT_ACCESS_W {
    EXPLICIT_ACCESS_W {
        grfAccessPermissions: mask,
        grfAccessMode: mode,
        grfInheritance: ACE_FLAGS(u32::from(flags)),
        Trustee: TRUSTEE_W {
            pMultipleTrustee: ptr::null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: windows::core::PWSTR(sid_ptr(sid)),
        },
    }
}

/// The SID bytes as the `PWSTR` that a SID-form trustee expects (a pointer reinterpretation, the
/// documented idiom for `TRUSTEE_IS_SID`).
fn sid_ptr(sid: &Sid) -> *mut u16 {
    let psid: PSID = sid.as_psid();
    psid.0 as *mut u16
}

/// Converts `aces` to the explicit-entry array `SetEntriesInAclW` consumes. Borrows the ACEs.
fn to_explicit(aces: &[Ace]) -> Vec<EXPLICIT_ACCESS_W> {
    aces.iter()
        .map(|a| {
            let mode = if a.deny { DENY_ACCESS } else { GRANT_ACCESS };
            explicit_access(&a.sid, a.mask, a.flags, mode)
        })
        .collect()
}

/// NUL-terminated UTF-16 of a path for a `*W` Win32 call.
fn to_wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
}
