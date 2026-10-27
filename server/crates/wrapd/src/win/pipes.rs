//! Anonymous stdio pipes for children (PROTOCOL.md 16.5, 16.7; INTERFACES.md `win::pipes`).
//!
//! Three `CreatePipe` pairs per child. The **child ends** (stdin read, stdout write, stderr
//! write) are the only inheritable handles `wrapd` ever holds, and they are handed to
//! `CreateProcessAsUserW` through `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` (16.5); the parent ends
//! are non-inheritable. Reads and writes are blocking `ReadFile`/`WriteFile` calls meant for
//! `spawn_blocking` reader threads (ARCHITECTURE.md section 3, "Child stdio").

use std::io;
use std::mem::size_of;
use std::ptr;

use windows::core::BOOL;
use windows::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_PIPE_NOT_CONNECTED, HANDLE,
};
use windows::Win32::Security::SECURITY_ATTRIBUTES;
use windows::Win32::Storage::FileSystem::{ReadFile, WriteFile};
use windows::Win32::System::Pipes::CreatePipe;

use crate::win::handle::{from_win32, set_inheritable, HandleExt, OwnedHandle};

/// The parent's read end of a child's stdout or stderr pipe.
#[derive(Debug)]
pub struct PipeReader(OwnedHandle);

/// The parent's write end of a child's stdin pipe.
#[derive(Debug)]
pub struct PipeWriter(OwnedHandle);

/// The six ends of a child's stdio pipes (16.7). `child_*` are inheritable and go into the
/// handle list; the rest are the parent's non-inheritable ends.
#[derive(Debug)]
pub struct StdioPipes {
    /// Child stdin, read end (inheritable).
    pub child_stdin: OwnedHandle,
    /// Child stdout, write end (inheritable).
    pub child_stdout: OwnedHandle,
    /// Child stderr, write end (inheritable).
    pub child_stderr: OwnedHandle,
    /// Our write end of the child's stdin.
    pub stdin_w: PipeWriter,
    /// Our read end of the child's stdout.
    pub stdout_r: PipeReader,
    /// Our read end of the child's stderr.
    pub stderr_r: PipeReader,
}

/// Creates one anonymous pipe; both ends come back non-inheritable (16.5).
fn create_pair() -> io::Result<(OwnedHandle, OwnedHandle)> {
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: ptr::null_mut(),
        bInheritHandle: BOOL(0),
    };
    let mut read = HANDLE::default();
    let mut write = HANDLE::default();
    // SAFETY: both out-pointers are valid for the call; `sa` outlives it. On success each
    // handle is a fresh pipe end owned by us.
    unsafe { CreatePipe(&mut read, &mut write, Some(&sa), 0) }.map_err(to_io)?;
    // SAFETY: both handles were just created by `CreatePipe` and nothing else owns them.
    Ok(unsafe { (from_win32(read), from_win32(write)) })
}

/// Creates the three stdio pipes of a child (16.5, 16.7): the child ends are marked
/// inheritable, the parent ends are not.
pub fn create_stdio_pipes() -> io::Result<StdioPipes> {
    let (child_stdin, stdin_w) = create_pair()?;
    let (stdout_r, child_stdout) = create_pair()?;
    let (stderr_r, child_stderr) = create_pair()?;
    set_inheritable(child_stdin.as_win32(), true)?;
    set_inheritable(child_stdout.as_win32(), true)?;
    set_inheritable(child_stderr.as_win32(), true)?;
    Ok(StdioPipes {
        child_stdin,
        child_stdout,
        child_stderr,
        stdin_w: PipeWriter(stdin_w),
        stdout_r: PipeReader(stdout_r),
        stderr_r: PipeReader(stderr_r),
    })
}

impl PipeReader {
    /// Wraps an owned read end (for tests and for reading a `child_*` end in-process).
    pub fn from_handle(h: OwnedHandle) -> PipeReader {
        PipeReader(h)
    }

    /// The raw handle.
    pub fn raw(&self) -> HANDLE {
        self.0.as_win32()
    }

    /// Blocking `ReadFile`. Returns `Ok(0)` at EOF (every write end closed), which is how a
    /// reader thread learns the channel is finished (12.1: the host waits for EOF on both pipes
    /// before building the exit object).
    pub fn read_blocking(&self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut n = 0u32;
        // SAFETY: `buf` is valid for writes of its length, `n` is a valid out-pointer and no
        // OVERLAPPED is used (the pipe was created synchronous).
        match unsafe { ReadFile(self.0.as_win32(), Some(buf), Some(&mut n), None) } {
            Ok(()) => Ok(n as usize),
            Err(e) => {
                let code = win32_code(&e);
                if code == ERROR_BROKEN_PIPE.0
                    || code == ERROR_PIPE_NOT_CONNECTED.0
                    || code == ERROR_NO_DATA.0
                {
                    Ok(0)
                } else {
                    Err(to_io(e))
                }
            }
        }
    }
}

impl io::Read for PipeReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.read_blocking(buf)
    }
}

impl PipeWriter {
    /// Wraps an owned write end.
    pub fn from_handle(h: OwnedHandle) -> PipeWriter {
        PipeWriter(h)
    }

    /// The raw handle.
    pub fn raw(&self) -> HANDLE {
        self.0.as_win32()
    }

    /// Blocking `WriteFile` until every byte is written. A child that has closed its stdin
    /// surfaces as `io::ErrorKind::BrokenPipe` (9.4: `out_of_order` for a closed stdin is the
    /// verb layer's mapping).
    pub fn write_all_blocking(&self, mut b: &[u8]) -> io::Result<()> {
        while !b.is_empty() {
            let chunk = &b[..b.len().min(u32::MAX as usize)];
            let mut n = 0u32;
            // SAFETY: `chunk` is valid for reads of its length, `n` is a valid out-pointer and
            // no OVERLAPPED is used.
            unsafe { WriteFile(self.0.as_win32(), Some(chunk), Some(&mut n), None) }.map_err(
                |e| {
                    let code = win32_code(&e);
                    if code == ERROR_NO_DATA.0 || code == ERROR_BROKEN_PIPE.0 {
                        io::Error::new(io::ErrorKind::BrokenPipe, "child closed its stdin")
                    } else {
                        to_io(e)
                    }
                },
            )?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "pipe write wrote zero bytes",
                ));
            }
            b = &b[n as usize..];
        }
        Ok(())
    }

    /// Closes our end: the child sees EOF on stdin (`stdin:"none"` at spawn, `stdin:"inline"`
    /// after the payload, `write_stdin.eof`, 9.2/9.4).
    pub fn close(self) {
        drop(self);
    }
}

impl io::Write for PipeWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_all_blocking(buf)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn win32_code(e: &windows::core::Error) -> u32 {
    let hr = e.code().0 as u32;
    if hr & 0xFFFF_0000 == 0x8007_0000 {
        hr & 0xFFFF
    } else {
        hr
    }
}

fn to_io(e: windows::core::Error) -> io::Error {
    let hr = e.code().0 as u32;
    if hr & 0xFFFF_0000 == 0x8007_0000 {
        io::Error::from_raw_os_error((hr & 0xFFFF) as i32)
    } else {
        io::Error::other(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::win::handle::is_inheritable;

    #[cfg(windows)]
    #[test]
    fn only_child_ends_are_inheritable() {
        let p = create_stdio_pipes().expect("pipes");
        assert!(is_inheritable(p.child_stdin.as_win32()).unwrap());
        assert!(is_inheritable(p.child_stdout.as_win32()).unwrap());
        assert!(is_inheritable(p.child_stderr.as_win32()).unwrap());
        assert!(!is_inheritable(p.stdin_w.raw()).unwrap());
        assert!(!is_inheritable(p.stdout_r.raw()).unwrap());
        assert!(!is_inheritable(p.stderr_r.raw()).unwrap());
    }

    #[cfg(windows)]
    #[test]
    fn write_read_and_eof() {
        let p = create_stdio_pipes().expect("pipes");
        let reader = PipeReader::from_handle(p.child_stdin);
        p.stdin_w.write_all_blocking(b"hello").unwrap();
        let mut buf = [0u8; 16];
        let n = reader.read_blocking(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"hello");
        p.stdin_w.close();
        assert_eq!(
            reader.read_blocking(&mut buf).unwrap(),
            0,
            "EOF after the writer closes"
        );
    }

    #[cfg(windows)]
    #[test]
    fn write_to_closed_reader_is_broken_pipe() {
        let p = create_stdio_pipes().expect("pipes");
        drop(p.child_stdin);
        let err = p.stdin_w.write_all_blocking(b"x").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }
}
