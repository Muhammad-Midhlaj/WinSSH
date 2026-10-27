//! Window station and desktop access for session-0 children (INTERFACES.md, `win::winsta`;
//! PROTOCOL.md 16.6).
//!
//! A non-SYSTEM child in session 0 fails `user32` initialisation (`STATUS_DLL_INIT_FAILED`) unless
//! the DACLs of the service's window station and desktop grant its logon SID. [`grant`] appends
//! the 16.6 ACEs for a run-as logon SID, [`revoke`] removes them at session close, and
//! [`desktop_string`] is the `STARTUPINFO.lpDesktop` value for every child.
//!
//! The objects are re-opened **by name** with `READ_CONTROL | WRITE_DAC` because the handles from
//! `GetProcessWindowStation` / `GetThreadDesktop` need not carry `WRITE_DAC`. Every DACL update is
//! a read-modify-write, serialised by a process-wide lock so concurrent session opens cannot lose
//! each other's ACEs.

use std::ffi::c_void;
use std::io;
use std::ptr;

use parking_lot::Mutex;
use windows::core::BOOL;
use windows::core::PCWSTR;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::Security::{
    GetSecurityDescriptorDacl, GetUserObjectSecurity, InitializeSecurityDescriptor,
    SetSecurityDescriptorDacl, SetUserObjectSecurity, ACL, DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR,
};
use windows::Win32::System::StationsAndDesktops::{
    CloseDesktop, CloseWindowStation, GetProcessWindowStation, GetThreadDesktop,
    GetUserObjectInformationW, OpenDesktopW, OpenWindowStationW, DESKTOP_CONTROL_FLAGS, HDESK,
    HWINSTA, UOI_NAME,
};
use windows::Win32::System::Threading::GetCurrentThreadId;

use super::acl::{self, Ace, CI, IO, NP, OI};
use super::sid::Sid;

/// `WINSTA_ALL` of PROTOCOL.md 16.6: `WINSTA_ENUMDESKTOPS | WINSTA_READATTRIBUTES |
/// WINSTA_ACCESSCLIPBOARD | WINSTA_CREATEDESKTOP | WINSTA_WRITEATTRIBUTES |
/// WINSTA_ACCESSGLOBALATOMS | WINSTA_EXITWINDOWS | WINSTA_ENUMERATE | WINSTA_READSCREEN |
/// STANDARD_RIGHTS_REQUIRED`.
pub const WINSTA_ALL: u32 = 0x0000_037F | STANDARD_RIGHTS_REQUIRED;
/// `DESKTOP_ALL` of PROTOCOL.md 16.6: `DESKTOP_READOBJECTS | DESKTOP_CREATEWINDOW |
/// DESKTOP_CREATEMENU | DESKTOP_HOOKCONTROL | DESKTOP_JOURNALRECORD | DESKTOP_JOURNALPLAYBACK |
/// DESKTOP_ENUMERATE | DESKTOP_WRITEOBJECTS | DESKTOP_SWITCHDESKTOP | STANDARD_RIGHTS_REQUIRED`.
pub const DESKTOP_ALL: u32 = 0x0000_01FF | STANDARD_RIGHTS_REQUIRED;
/// `STANDARD_RIGHTS_REQUIRED` (`DELETE | READ_CONTROL | WRITE_DAC | WRITE_OWNER`).
const STANDARD_RIGHTS_REQUIRED: u32 = 0x000F_0000;
/// `READ_CONTROL`.
const READ_CONTROL: u32 = 0x0002_0000;
/// `WRITE_DAC`.
const WRITE_DAC: u32 = 0x0004_0000;
/// `DESKTOP_READOBJECTS`.
const DESKTOP_READOBJECTS: u32 = 0x0001;
/// `DESKTOP_WRITEOBJECTS`.
const DESKTOP_WRITEOBJECTS: u32 = 0x0080;
/// `SECURITY_DESCRIPTOR_REVISION`.
const SECURITY_DESCRIPTOR_REVISION: u32 = 1;
/// Size of an absolute `SECURITY_DESCRIPTOR` on 64-bit Windows, rounded up.
const ABSOLUTE_SD_BYTES: usize = 64;

/// Serialises every read-modify-write of the window-station and desktop DACLs.
static DACL_LOCK: Mutex<()> = Mutex::new(());

/// `"<winsta>\\<desktop>"` of this process (e.g. `Service-0x0-3e7$\Default`), the
/// `STARTUPINFO.lpDesktop` of every child (PROTOCOL.md 16.6).
///
/// # Errors
/// Returns an error if the names cannot be read.
pub fn desktop_string() -> io::Result<String> {
    let (winsta, desktop) = names()?;
    Ok(format!("{winsta}\\{desktop}"))
}

/// Appends the 16.6 ACEs for `logon_sid` to the window-station and desktop DACLs: on the window
/// station `GENERIC_ALL` inherit-only (`CI | IO | OI`) and `WINSTA_ALL` (`NP`); on the desktop
/// `DESKTOP_ALL`. Idempotent: earlier ACEs for the same SID are replaced, not duplicated.
///
/// Callers skip this in `--dev` mode (same user). Under `virtual` it runs once at start for the
/// service's logon SID, the restricting SID that lets the shared `restricted` token pass (16.6).
///
/// # Errors
/// Returns an error if either object cannot be opened or its DACL cannot be rewritten.
pub fn grant(logon_sid: &Sid) -> io::Result<()> {
    let winsta_aces = [
        Ace::allow(logon_sid.clone(), acl::GENERIC_ALL, CI | IO | OI),
        Ace::allow(logon_sid.clone(), WINSTA_ALL, NP),
    ];
    let desktop_aces = [Ace::allow(logon_sid.clone(), DESKTOP_ALL, 0)];
    update(logon_sid, &winsta_aces, &desktop_aces)
}

/// Removes every ACE for `logon_sid` from the window-station and desktop DACLs (session close,
/// PROTOCOL.md 16.6).
///
/// # Errors
/// Returns an error if either object cannot be opened or its DACL cannot be rewritten.
pub fn revoke(logon_sid: &Sid) -> io::Result<()> {
    update(logon_sid, &[], &[])
}

/// Re-opens both objects by name and rewrites their DACLs: ACEs for `sid` removed, `*_add` added.
fn update(sid: &Sid, winsta_add: &[Ace], desktop_add: &[Ace]) -> io::Result<()> {
    let (winsta_name, desktop_name) = names()?;
    let _lock = DACL_LOCK.lock();
    let winsta = open_winsta(&winsta_name)?;
    let desktop = open_desktop(&desktop_name)?;
    rewrite_dacl(winsta.handle(), winsta_add, sid)?;
    rewrite_dacl(desktop.handle(), desktop_add, sid)?;
    Ok(())
}

/// Read-modify-write of a user object's DACL with `GetUserObjectSecurity` /
/// `SetUserObjectSecurity`.
fn rewrite_dacl(object: HANDLE, add: &[Ace], remove: &Sid) -> io::Result<()> {
    let info = DACL_SECURITY_INFORMATION;
    let mut needed = 0u32;
    // SAFETY: sizing probe with a null descriptor and zero length.
    let _ = unsafe { GetUserObjectSecurity(object, &info.0, None, 0, &mut needed) };
    if needed == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut sd_buf = vec![0u64; (needed as usize).div_ceil(8)];
    let psd = PSECURITY_DESCRIPTOR(sd_buf.as_mut_ptr() as *mut c_void);
    // SAFETY: `sd_buf` holds `needed` bytes, 8-aligned; it receives a self-relative descriptor.
    unsafe { GetUserObjectSecurity(object, &info.0, Some(psd), needed, &mut needed) }
        .map_err(io::Error::other)?;

    let mut present = BOOL(0);
    let mut defaulted = BOOL(0);
    let mut old_dacl: *mut ACL = ptr::null_mut();
    // SAFETY: `psd` is the valid descriptor just read; `old_dacl` points into `sd_buf`.
    unsafe { GetSecurityDescriptorDacl(psd, &mut present, &mut old_dacl, &mut defaulted) }
        .map_err(io::Error::other)?;
    if !present.as_bool() {
        old_dacl = ptr::null_mut();
    }
    // SAFETY: `old_dacl` is null or points into `sd_buf`, alive for the call.
    let new_dacl = unsafe { acl::rebuild_acl(old_dacl, add, Some(remove)) }?;

    let mut abs = [0u64; ABSOLUTE_SD_BYTES / 8];
    let new_sd = PSECURITY_DESCRIPTOR(abs.as_mut_ptr() as *mut c_void);
    // SAFETY: `abs` is large and aligned enough for an absolute SECURITY_DESCRIPTOR; the DACL it
    // references (`new_dacl`) outlives the SetUserObjectSecurity call below.
    unsafe {
        InitializeSecurityDescriptor(new_sd, SECURITY_DESCRIPTOR_REVISION)
            .map_err(io::Error::other)?;
        SetSecurityDescriptorDacl(new_sd, true, Some(new_dacl.as_ptr()), false)
            .map_err(io::Error::other)?;
        SetUserObjectSecurity(object, &info, new_sd).map_err(io::Error::other)?;
    }
    Ok(())
}

/// The names of this process's window station and of the calling thread's desktop.
fn names() -> io::Result<(String, String)> {
    // SAFETY: plain queries; the returned handles are not owned and must not be closed.
    let winsta = unsafe { GetProcessWindowStation() }.map_err(io::Error::other)?;
    // SAFETY: as above.
    let desktop = unsafe { GetThreadDesktop(GetCurrentThreadId()) }.map_err(io::Error::other)?;
    Ok((
        object_name(HANDLE(winsta.0))?,
        object_name(HANDLE(desktop.0))?,
    ))
}

/// `GetUserObjectInformationW(UOI_NAME)`.
fn object_name(object: HANDLE) -> io::Result<String> {
    let mut needed = 0u32;
    // SAFETY: sizing probe.
    let _ = unsafe { GetUserObjectInformationW(object, UOI_NAME, None, 0, Some(&mut needed)) };
    if needed == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buf = vec![0u16; (needed as usize).div_ceil(2)];
    // SAFETY: `buf` holds `needed` bytes.
    unsafe {
        GetUserObjectInformationW(
            object,
            UOI_NAME,
            Some(buf.as_mut_ptr() as *mut c_void),
            needed,
            Some(&mut needed),
        )
    }
    .map_err(io::Error::other)?;
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Ok(String::from_utf16_lossy(&buf[..end]))
}

/// An opened window station, closed on drop.
struct Winsta(HWINSTA);

impl Winsta {
    fn handle(&self) -> HANDLE {
        HANDLE(self.0 .0)
    }
}

impl Drop for Winsta {
    fn drop(&mut self) {
        // SAFETY: opened by `open_winsta`; closed once.
        unsafe {
            let _ = CloseWindowStation(self.0);
        }
    }
}

/// An opened desktop, closed on drop.
struct Desktop(HDESK);

impl Desktop {
    fn handle(&self) -> HANDLE {
        HANDLE(self.0 .0)
    }
}

impl Drop for Desktop {
    fn drop(&mut self) {
        // SAFETY: opened by `open_desktop`; closed once.
        unsafe {
            let _ = CloseDesktop(self.0);
        }
    }
}

fn open_winsta(name: &str) -> io::Result<Winsta> {
    let wide = to_wide(name);
    // SAFETY: `wide` is NUL-terminated; non-inheritable open.
    let h = unsafe { OpenWindowStationW(PCWSTR(wide.as_ptr()), false, READ_CONTROL | WRITE_DAC) }
        .map_err(io::Error::other)?;
    Ok(Winsta(h))
}

fn open_desktop(name: &str) -> io::Result<Desktop> {
    let wide = to_wide(name);
    // SAFETY: `wide` is NUL-terminated; non-inheritable open. The desktop is resolved within the
    // process window station, which is the one named by `names()`.
    let h = unsafe {
        OpenDesktopW(
            PCWSTR(wide.as_ptr()),
            DESKTOP_CONTROL_FLAGS(0),
            false,
            READ_CONTROL | WRITE_DAC | DESKTOP_READOBJECTS | DESKTOP_WRITEOBJECTS,
        )
    }
    .map_err(io::Error::other)?;
    Ok(Desktop(h))
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_match_spec() {
        assert_eq!(WINSTA_ALL, 0x000F_037F);
        assert_eq!(DESKTOP_ALL, 0x000F_01FF);
    }

    #[test]
    fn desktop_string_has_two_parts() {
        let s = desktop_string().expect("names");
        assert_eq!(s.split('\\').count(), 2, "{s}");
    }
}
