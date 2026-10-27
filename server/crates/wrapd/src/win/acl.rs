//! Discretionary ACL helpers (INTERFACES.md, `win::acl`; PROTOCOL.md 15.1, 12.5, 16.3, 16.6).
//!
//! Builds DACLs ACE by ACE (`InitializeAcl` + `AddAccess{Allowed,Denied}AceEx`, canonical order:
//! deny before allow, explicit before inherited) and applies them, protected (no inheritance from
//! the parent) where the spec requires it, by name (`SetNamedSecurityInfoW`) or by handle
//! (`SetSecurityInfo`). Building the ACL directly rather than through `SetEntriesInAclW` keeps
//! every ACE exactly as written — `SetEntriesInAclW` merges entries per trustee and does not
//! reliably emit the empty-mask `OWNER RIGHTS` ACE of the 16.3 default DACL.
//!
//! [`AclBuffer`] is the RAII owner of an ACL (`LocalAlloc`/`LocalFree`); `win::token` reuses
//! [`build_acl`] for a token's default DACL and `win::winsta` reuses [`rebuild_acl`] for the
//! window-station and desktop DACLs.

use std::ffi::c_void;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;

use windows::core::PCWSTR;
use windows::Win32::Foundation::{LocalFree, HANDLE, HLOCAL};
use windows::Win32::Security::Authorization::{
    GetNamedSecurityInfoW, SetNamedSecurityInfoW, SetSecurityInfo, SE_FILE_OBJECT,
};
use windows::Win32::Security::{
    AddAccessAllowedAceEx, AddAccessDeniedAceEx, AddAce, GetAce, GetSecurityDescriptorControl,
    InitializeAcl, ACE_FLAGS, ACE_HEADER, ACE_REVISION, ACL, ACL_REVISION,
    DACL_SECURITY_INFORMATION, INHERITED_ACE, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SE_DACL_PROTECTED,
    UNPROTECTED_DACL_SECURITY_INFORMATION,
};
use windows::Win32::System::Memory::{LocalAlloc, LPTR};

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

/// `GENERIC_ALL` (PROTOCOL.md 16.3 default DACL, 16.6).
pub const GENERIC_ALL: u32 = 0x1000_0000;
/// `FILE_ALL_ACCESS`, the "FULL" of PROTOCOL.md 12.5 and 15.1.
pub const FILE_ALL_ACCESS: u32 = 0x001F_01FF;
/// `READ_CONTROL`.
pub const READ_CONTROL: u32 = 0x0002_0000;

/// `ACCESS_ALLOWED_ACE_TYPE`.
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
/// `ACCESS_DENIED_ACE_TYPE`.
const ACCESS_DENIED_ACE_TYPE: u8 = 1;
/// `ACL_REVISION_DS`: the revision an ACL needs once it holds object ACEs.
const ACL_REVISION_DS: u32 = 4;
/// Size of the `ACL` header.
const ACL_HEADER_BYTES: usize = 8;
/// `ACE_HEADER` (4) + `ACCESS_MASK` (4); a basic ACE's SID follows at `SidStart`.
const ACE_FIXED_BYTES: usize = 8;

/// One access-control entry (INTERFACES.md, `win::acl`).
///
/// `flags` is a bit-OR of [`OI`], [`CI`], [`NP`], [`IO`], which map one-to-one onto the Win32
/// `ACE_FLAGS` bits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ace {
    /// The trustee the ACE applies to.
    pub sid: Sid,
    /// The access mask (e.g. `GENERIC_ALL`, `FILE_APPEND_DATA`). May be 0 (16.3 `OWNER RIGHTS`).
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
        Ace {
            sid,
            mask,
            flags,
            deny: false,
        }
    }

    /// A deny ACE.
    #[must_use]
    pub fn deny(sid: Sid, mask: u32, flags: u8) -> Ace {
        Ace {
            sid,
            mask,
            flags,
            deny: true,
        }
    }
}

/// Owns an ACL in a `LocalAlloc` block and frees it with `LocalFree` on drop.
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

    /// Allocates and initialises an empty ACL of `size` bytes and `revision`.
    fn with_capacity(size: usize, revision: u32) -> io::Result<AclBuffer> {
        if size > usize::from(u16::MAX) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ACL exceeds 64 KiB",
            ));
        }
        // SAFETY: plain allocation of a zero-initialised block that the buffer then owns.
        let block = unsafe { LocalAlloc(LPTR, size) }.map_err(io::Error::other)?;
        let buf = AclBuffer {
            acl: block.0 as *mut ACL,
        };
        // SAFETY: `buf.acl` points to `size` writable bytes with LocalAlloc (≥ 8-byte) alignment.
        unsafe { InitializeAcl(buf.acl, size as u32, ACE_REVISION(revision)) }
            .map_err(io::Error::other)?;
        Ok(buf)
    }

    /// Appends one allow or deny ACE (any mask, including the empty one).
    fn push(&mut self, ace: &Ace, revision: u32) -> io::Result<()> {
        let flags = ACE_FLAGS(u32::from(ace.flags & (OI | CI | NP | IO)));
        // SAFETY: the ACL was sized for every ACE pushed into it; the SID outlives the call.
        unsafe {
            if ace.deny {
                AddAccessDeniedAceEx(
                    self.acl,
                    ACE_REVISION(revision),
                    flags,
                    ace.mask,
                    ace.sid.as_psid(),
                )
            } else {
                AddAccessAllowedAceEx(
                    self.acl,
                    ACE_REVISION(revision),
                    flags,
                    ace.mask,
                    ace.sid.as_psid(),
                )
            }
        }
        .map_err(io::Error::other)
    }

    /// Appends a raw ACE copied from another ACL.
    fn push_raw(&mut self, ace: *const c_void, size: u16, revision: u32) -> io::Result<()> {
        // SAFETY: `ace` points at a complete ACE of `size` bytes inside a live ACL; the destination
        // was sized to hold it. `u32::MAX` (MAXDWORD) appends at the end.
        unsafe {
            AddAce(
                self.acl,
                ACE_REVISION(revision),
                u32::MAX,
                ace,
                u32::from(size),
            )
        }
        .map_err(io::Error::other)
    }
}

impl Drop for AclBuffer {
    fn drop(&mut self) {
        if !self.acl.is_null() {
            // SAFETY: `acl` is a LocalAlloc block owned by this buffer; freed exactly once here.
            unsafe {
                let _ = LocalFree(Some(HLOCAL(self.acl as *mut c_void)));
            }
        }
    }
}

/// Bytes one basic allow/deny ACE for `sid` occupies (DWORD-aligned).
fn ace_bytes(sid: &Sid) -> usize {
    (ACE_FIXED_BYTES + sid.as_bytes().len() + 3) & !3
}

/// Builds an ACL from `aces`. The returned [`AclBuffer`] owns it (PROTOCOL.md 16.3, 15.1, 12.5).
///
/// Every ACE is written exactly as given — including empty masks — in canonical order: all deny
/// ACEs first, then all allow ACEs, each group in the order supplied.
///
/// # Errors
/// Returns an error if the ACL would exceed 64 KiB or a Win32 ACL call fails.
pub fn build_acl(aces: &[Ace]) -> io::Result<AclBuffer> {
    let size = ACL_HEADER_BYTES + aces.iter().map(|a| ace_bytes(&a.sid)).sum::<usize>();
    let revision = ACL_REVISION.0;
    let mut buf = AclBuffer::with_capacity(size, revision)?;
    for ace in aces.iter().filter(|a| a.deny) {
        buf.push(ace, revision)?;
    }
    for ace in aces.iter().filter(|a| !a.deny) {
        buf.push(ace, revision)?;
    }
    Ok(buf)
}

/// Builds a new ACL from an existing one (PROTOCOL.md 12.5 scratch grants, 16.6 window-station
/// grants and revocations).
///
/// Every basic allow/deny ACE whose SID equals `remove` is dropped; the deny ACEs of `add` are
/// placed first, the allow ACEs of `add` after the last existing explicit ACE and before the
/// inherited ones, so canonical order is preserved. Object and other ACE types are copied as-is.
/// A null `old` (a NULL DACL) yields an ACL holding only `add`.
///
/// # Safety
/// `old` must be null or point to a valid ACL that stays alive for the duration of the call.
///
/// # Errors
/// Returns an error if the ACL would exceed 64 KiB or a Win32 ACL call fails.
pub(crate) unsafe fn rebuild_acl(
    old: *const ACL,
    add: &[Ace],
    remove: Option<&Sid>,
) -> io::Result<AclBuffer> {
    // (pointer, size, inherited) of every existing ACE that is kept.
    let mut kept: Vec<(*const c_void, u16, bool)> = Vec::new();
    let mut revision = ACL_REVISION.0;
    if !old.is_null() {
        // SAFETY: the caller guarantees `old` is a valid ACL.
        let header = unsafe { &*old };
        revision = revision
            .max(u32::from(header.AclRevision))
            .min(ACL_REVISION_DS);
        for i in 0..u32::from(header.AceCount) {
            let mut ace: *mut c_void = ptr::null_mut();
            // SAFETY: `i` is below AceCount; `ace` receives a pointer into `old`.
            unsafe { GetAce(old, i, &mut ace) }.map_err(io::Error::other)?;
            // SAFETY: every ACE starts with an ACE_HEADER.
            let ah = unsafe { *(ace as *const ACE_HEADER) };
            let basic =
                ah.AceType == ACCESS_ALLOWED_ACE_TYPE || ah.AceType == ACCESS_DENIED_ACE_TYPE;
            if let (true, Some(sid)) = (basic, remove) {
                let want = sid.as_bytes();
                let avail = usize::from(ah.AceSize).saturating_sub(ACE_FIXED_BYTES);
                if avail >= want.len() {
                    // SAFETY: a basic ACE carries its SID at offset 8, and `avail` bytes of it lie
                    // within AceSize.
                    let have = unsafe {
                        std::slice::from_raw_parts(
                            (ace as *const u8).add(ACE_FIXED_BYTES),
                            want.len(),
                        )
                    };
                    if have == want {
                        continue;
                    }
                }
            }
            let inherited = u32::from(ah.AceFlags) & INHERITED_ACE.0 != 0;
            kept.push((ace as *const c_void, ah.AceSize, inherited));
        }
    }
    let size = ACL_HEADER_BYTES
        + kept.iter().map(|k| usize::from(k.1)).sum::<usize>()
        + add.iter().map(|a| ace_bytes(&a.sid)).sum::<usize>();
    let mut buf = AclBuffer::with_capacity(size, revision)?;
    for ace in add.iter().filter(|a| a.deny) {
        buf.push(ace, revision)?;
    }
    for &(p, sz, _) in kept.iter().filter(|k| !k.2) {
        buf.push_raw(p, sz, revision)?;
    }
    for ace in add.iter().filter(|a| !a.deny) {
        buf.push(ace, revision)?;
    }
    for &(p, sz, _) in kept.iter().filter(|k| k.2) {
        buf.push_raw(p, sz, revision)?;
    }
    Ok(buf)
}

/// Writes a protected DACL (no inheritance from the parent) on the file or directory at `path`,
/// optionally setting the owner (PROTOCOL.md 12.5 scratch, 15.1 audit, 16.13 install).
///
/// Setting an owner other than the caller needs `SeRestorePrivilege` unless the SID is the caller's
/// own user or an owner-capable group of its token (the service SID is, 12.5).
///
/// # Errors
/// Returns an error if the ACL cannot be built or applied.
pub fn set_protected_dacl(path: &Path, owner: Option<&Sid>, aces: &[Ace]) -> io::Result<()> {
    let acl = build_acl(aces)?;
    let wide = to_wide(path);
    let mut info = PROTECTED_DACL_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    let owner_psid = owner.map(Sid::as_psid);
    if owner_psid.is_some() {
        info |= OWNER_SECURITY_INFORMATION;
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
/// protection flag (PROTOCOL.md 12.5 per-identity scratch grant). An earlier explicit ACE for the
/// same SID is kept; callers grant each identity once.
///
/// # Errors
/// Returns an error if the current DACL cannot be read or the merged DACL cannot be applied.
pub fn add_ace(path: &Path, ace: &Ace) -> io::Result<()> {
    modify_dacl(path, std::slice::from_ref(ace), None)
}

/// Removes every explicit allow/deny ACE for `sid` from the DACL of `path` (the inverse of
/// [`add_ace`]); the protection flag is preserved.
///
/// # Errors
/// Returns an error if the current DACL cannot be read or the new DACL cannot be applied.
pub fn remove_aces_for(path: &Path, sid: &Sid) -> io::Result<()> {
    modify_dacl(path, &[], Some(sid))
}

/// Read-modify-write of a file object's DACL with [`rebuild_acl`], keeping its protection flag
/// explicitly (`PROTECTED_`/`UNPROTECTED_DACL_SECURITY_INFORMATION`).
fn modify_dacl(path: &Path, add: &[Ace], remove: Option<&Sid>) -> io::Result<()> {
    let wide = to_wide(path);
    let mut psd = PSECURITY_DESCRIPTOR::default();
    let mut old_dacl: *mut ACL = ptr::null_mut();
    // SAFETY: valid out-pointers; `psd` receives a `LocalFree`-owned security descriptor (owned by
    // `LocalSd` below) and `old_dacl` points into it.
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
    let sd = LocalSd(psd);
    let mut control = 0u16;
    let mut sd_revision = 0u32;
    // SAFETY: `sd.0` is the valid descriptor just returned; both out-pointers are valid.
    unsafe { GetSecurityDescriptorControl(sd.0, &mut control, &mut sd_revision) }
        .map_err(io::Error::other)?;
    let protection = if control & SE_DACL_PROTECTED.0 != 0 {
        PROTECTED_DACL_SECURITY_INFORMATION
    } else {
        UNPROTECTED_DACL_SECURITY_INFORMATION
    };
    // SAFETY: `old_dacl` is null or points into `sd`, which is alive until the end of this scope.
    let new_dacl = unsafe { rebuild_acl(old_dacl, add, remove) }?;
    // SAFETY: `wide` is NUL-terminated and `new_dacl` outlives the call.
    unsafe {
        SetNamedSecurityInfoW(
            PCWSTR(wide.as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | protection,
            None,
            None,
            Some(new_dacl.as_ptr()),
            None,
        )
        .ok()?;
    }
    drop(sd);
    Ok(())
}

/// A security descriptor allocated by a Win32 getter; `LocalFree`d on drop.
pub(crate) struct LocalSd(pub(crate) PSECURITY_DESCRIPTOR);

impl Drop for LocalSd {
    fn drop(&mut self) {
        if !self.0 .0.is_null() {
            // SAFETY: allocated by the Win32 getter, which documents LocalFree; freed once.
            unsafe {
                let _ = LocalFree(Some(HLOCAL(self.0 .0)));
            }
        }
    }
}

/// Writes a protected DACL on an open file handle (PROTOCOL.md 15.1 append-only audit handle).
/// The handle needs `WRITE_DAC`.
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

/// NUL-terminated UTF-16 of a path for a `*W` Win32 call.
fn to_wide(path: &Path) -> Vec<u16> {
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ace_sizes_are_dword_aligned() {
        // S-1-5-18: 12-byte SID -> 8 + 12 = 20 bytes.
        assert_eq!(ace_bytes(&Sid::system()), 20);
        // S-1-5-32-544: 16-byte SID -> 24 bytes.
        assert_eq!(ace_bytes(&Sid::administrators()), 24);
    }

    #[test]
    fn build_acl_keeps_empty_mask_and_orders_deny_first() {
        let aces = [
            Ace::allow(Sid::system(), GENERIC_ALL, 0),
            Ace::allow(Sid::owner_rights(), 0, 0),
            Ace::deny(Sid::everyone(), GENERIC_ALL, 0),
        ];
        let acl = build_acl(&aces).expect("build");
        // SAFETY: test reads the header of the ACL it just built.
        let header = unsafe { *acl.as_ptr() };
        assert_eq!(header.AceCount, 3);
        let mut first: *mut c_void = ptr::null_mut();
        // SAFETY: index 0 exists.
        unsafe { GetAce(acl.as_ptr(), 0, &mut first) }.expect("GetAce");
        // SAFETY: an ACE begins with ACE_HEADER.
        let first_type = unsafe { (*(first as *const ACE_HEADER)).AceType };
        assert_eq!(first_type, ACCESS_DENIED_ACE_TYPE);
        // Removing OWNER RIGHTS and adding nothing leaves two ACEs.
        // SAFETY: `acl` is valid for the call.
        let rebuilt =
            unsafe { rebuild_acl(acl.as_ptr(), &[], Some(&Sid::owner_rights())) }.expect("rebuild");
        // SAFETY: header of the ACL just built.
        assert_eq!(unsafe { (*rebuilt.as_ptr()).AceCount }, 2);
    }
}
