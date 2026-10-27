//! Owned Win32 handles (INTERFACES.md, `win::handle`).
//!
//! `OwnedHandle` is the standard library type: it closes the handle on drop and `try_clone`
//! duplicates it **non-inheritable**. The helpers here bridge to the `windows` crate's `HANDLE`
//! and enforce the rule of PROTOCOL.md 16.5 that every long-lived handle is non-inheritable.

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};

pub use std::os::windows::io::OwnedHandle;

use windows::Win32::Foundation::{
    GetHandleInformation, SetHandleInformation, HANDLE, HANDLE_FLAGS, HANDLE_FLAG_INHERIT,
    INVALID_HANDLE_VALUE,
};

/// Bridge between the standard owned handle and the `windows` crate `HANDLE`.
pub trait HandleExt {
    fn as_win32(&self) -> HANDLE;
}

impl HandleExt for OwnedHandle {
    fn as_win32(&self) -> HANDLE {
        HANDLE(self.as_raw_handle())
    }
}

/// Take ownership of a handle returned by a Win32 call.
///
/// # Safety
/// `h` must be a valid, open handle that nothing else will close.
pub unsafe fn from_win32(h: HANDLE) -> OwnedHandle {
    // SAFETY: the caller guarantees `h` is a valid handle owned by us.
    unsafe { OwnedHandle::from_raw_handle(h.0 as RawHandle) }
}

/// Convert a Win32 result handle into an owned handle, mapping null and
/// `INVALID_HANDLE_VALUE` to the last OS error.
pub fn check(h: HANDLE) -> io::Result<OwnedHandle> {
    if h.is_invalid() || h == INVALID_HANDLE_VALUE || h.0.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a non-null, non-invalid handle just returned by a creating API is ours to own.
    Ok(unsafe { from_win32(h) })
}

/// Whether the handle is marked inheritable (`HANDLE_FLAG_INHERIT`).
pub fn is_inheritable(h: HANDLE) -> io::Result<bool> {
    let mut flags = 0u32;
    // SAFETY: `flags` is a valid out-pointer for the lifetime of the call.
    unsafe { GetHandleInformation(h, &mut flags) }.map_err(io::Error::other)?;
    Ok(flags & HANDLE_FLAG_INHERIT.0 != 0)
}

/// Set or clear the inheritable flag. Only the three child pipe ends are ever set (16.5).
pub fn set_inheritable(h: HANDLE, inheritable: bool) -> io::Result<()> {
    let value = if inheritable {
        HANDLE_FLAG_INHERIT
    } else {
        HANDLE_FLAGS(0)
    };
    // SAFETY: plain FFI call on a handle the caller owns.
    unsafe { SetHandleInformation(h, HANDLE_FLAG_INHERIT.0, value) }.map_err(io::Error::other)
}
