//! The local named pipe of `wrapd audit-note` (PROTOCOL.md 15.9): its security descriptor, the
//! server instances the service creates, and the peer process ids each side checks.
//!
//! On a pipe `FILE_CREATE_PIPE_INSTANCE` is the same bit as `FILE_APPEND_DATA` (0x4), which
//! `GENERIC_WRITE` includes, so clients are granted [`CLIENT_ACCESS`] and never `GENERIC_WRITE`:
//! with it a client could create instances of the service's pipe and answer other clients. Only
//! the service's own token user gets `GENERIC_ALL`.

use std::ffi::c_void;
use std::fs::File;
use std::io;
use std::mem::size_of;
use std::os::windows::io::AsRawHandle;

use tokio::net::windows::named_pipe::{NamedPipeServer, PipeMode, ServerOptions};
use windows::core::BOOL;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::Security::{
    InitializeSecurityDescriptor, SetSecurityDescriptorDacl, PSECURITY_DESCRIPTOR,
    SECURITY_ATTRIBUTES,
};
use windows::Win32::System::Pipes::{GetNamedPipeClientProcessId, GetNamedPipeServerProcessId};

use crate::win::acl::{self, Ace, AclBuffer, GENERIC_ALL};

/// What a client of the pipe may do: `FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES |
/// SYNCHRONIZE` (no `FILE_CREATE_PIPE_INSTANCE`).
pub const CLIENT_ACCESS: u32 = 0x0001 | 0x0002 | 0x0080 | 0x0010_0000;

/// `SECURITY_DESCRIPTOR_REVISION`.
const SECURITY_DESCRIPTOR_REVISION: u32 = 1;

/// A self-contained absolute security descriptor and the DACL it points to.
pub struct PipeSecurity {
    // Field order: `attrs` points at `sd`, which points into `_acl`; all live as long as `self`.
    attrs: Box<SECURITY_ATTRIBUTES>,
    sd: Box<[u64; 8]>,
    _acl: AclBuffer,
}

// SAFETY: the raw pointers inside point only into the boxes and the ACL this value owns, which
// move with it and are never shared mutably.
unsafe impl Send for PipeSecurity {}
// SAFETY: as above; after construction the buffers are only read (by CreateNamedPipeW).
unsafe impl Sync for PipeSecurity {}

impl PipeSecurity {
    /// `owner` (the service's token user) gets `GENERIC_ALL`; every SID in `clients` gets
    /// [`CLIENT_ACCESS`].
    ///
    /// # Errors
    /// Returns an error if the ACL or descriptor cannot be built.
    pub fn new(owner: &crate::win::sid::Sid, clients: &[crate::win::sid::Sid]) -> io::Result<Self> {
        let mut aces = vec![Ace::allow(owner.clone(), GENERIC_ALL, 0)];
        aces.extend(
            clients
                .iter()
                .map(|s| Ace::allow(s.clone(), CLIENT_ACCESS, 0)),
        );
        let acl = acl::build_acl(&aces)?;
        let mut sd = Box::new([0u64; 8]);
        let psd = PSECURITY_DESCRIPTOR(sd.as_mut_ptr() as *mut c_void);
        // SAFETY: `sd` is 64 bytes, 8-aligned, enough for an absolute SECURITY_DESCRIPTOR (40
        // bytes on x64); the DACL it references is owned by the returned value.
        unsafe {
            InitializeSecurityDescriptor(psd, SECURITY_DESCRIPTOR_REVISION)
                .map_err(io::Error::other)?;
            SetSecurityDescriptorDacl(psd, true, Some(acl.as_ptr()), false)
                .map_err(io::Error::other)?;
        }
        let attrs = Box::new(SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: psd.0,
            bInheritHandle: BOOL(0),
        });
        Ok(PipeSecurity {
            attrs,
            sd,
            _acl: acl,
        })
    }
}

/// Creates one server instance of `name`: byte mode, duplex, local clients only. `first` asks
/// for `FILE_FLAG_FIRST_PIPE_INSTANCE`, so the call fails if another process already owns the
/// name.
///
/// # Errors
/// Returns the `CreateNamedPipeW` error.
pub fn create_server(name: &str, first: bool, sec: &PipeSecurity) -> io::Result<NamedPipeServer> {
    debug_assert!(std::ptr::eq(
        sec.attrs.lpSecurityDescriptor as *const u64,
        sec.sd.as_ptr()
    ));
    let mut opts = ServerOptions::new();
    opts.first_pipe_instance(first)
        .reject_remote_clients(true)
        .pipe_mode(PipeMode::Byte)
        .access_inbound(true)
        .access_outbound(true);
    let attrs = &*sec.attrs as *const SECURITY_ATTRIBUTES as *mut c_void;
    // SAFETY: `attrs` is a valid SECURITY_ATTRIBUTES whose descriptor and DACL `sec` keeps alive
    // for the call; CreateNamedPipeW only reads it.
    unsafe { opts.create_with_security_attributes_raw(name, attrs) }
}

/// The process id of the client connected to a server instance.
///
/// # Errors
/// Returns the `GetNamedPipeClientProcessId` error.
pub fn client_pid(server: &NamedPipeServer) -> io::Result<u32> {
    let mut pid = 0u32;
    // SAFETY: the handle is the live server instance `server` owns; `pid` is a valid out-pointer.
    unsafe { GetNamedPipeClientProcessId(HANDLE(server.as_raw_handle()), &mut pid) }
        .map_err(io::Error::other)?;
    Ok(pid)
}

/// The process id of the server end of a pipe opened as a file.
///
/// # Errors
/// Returns the `GetNamedPipeServerProcessId` error.
pub fn server_pid(client: &File) -> io::Result<u32> {
    let mut pid = 0u32;
    // SAFETY: the handle is the open pipe `client` owns; `pid` is a valid out-pointer.
    unsafe { GetNamedPipeServerProcessId(HANDLE(client.as_raw_handle()), &mut pid) }
        .map_err(io::Error::other)?;
    Ok(pid)
}
