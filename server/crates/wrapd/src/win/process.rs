//! Child process creation and inspection (PROTOCOL.md 9.2, 9.7, 9.8, 12.3, 16.3–16.8;
//! INTERFACES.md `win::process`).
//!
//! [`spawn`] is `CreateProcessAsUserW` with a `STARTUPINFOEXW` attribute list carrying
//! `PROC_THREAD_ATTRIBUTE_JOB_LIST` (`[session_job, execute_job]`, parent first, 12.3),
//! `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` (exactly the three child pipe ends, 16.5) and
//! `PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY` (`IMAGE_LOAD_PREFER_SYSTEM32_ALWAYS_ON`, 9.2), the
//! flags of 16.7, `lpApplicationName` / `lpCurrentDirectory` as the plain canonical path where
//! that names exactly the checked file and otherwise in `\\?\` form ([`application_name_form`],
//! [`current_directory_form`]), and the plain canonical path as `argv[0]` (13.4 step 7, 16.8). When the job-list attribute is unavailable
//! the fallback of 12.3 is used: `CREATE_SUSPENDED`, `AssignProcessToJobObject` session then
//! execute, `ResumeThread`.
//!
//! The call itself runs **after `RevertToSelf`** with the run-as primary token as `hToken`
//! (16.4): `SeAssignPrimaryTokenPrivilege` is checked against the thread's effective token.

use std::ffi::{c_void, OsStr};
use std::io;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::oneshot;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_BAD_EXE_FORMAT, ERROR_ELEVATION_REQUIRED, ERROR_FILE_NOT_FOUND,
    ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED, ERROR_PATH_NOT_FOUND,
    ERROR_PRIVILEGE_NOT_HELD, FILETIME, HANDLE, INVALID_HANDLE_VALUE, NTSTATUS,
    STATUS_INFO_LENGTH_MISMATCH, STILL_ACTIVE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows::Win32::Security::{
    GetTokenInformation, LookupAccountSidW, RevertToSelf, TokenUser, SID_NAME_USE, TOKEN_QUERY,
    TOKEN_USER,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::JobObjects::AssignProcessToJobObject;
use windows::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows::Win32::System::Threading::{
    CreateProcessAsUserW, DeleteProcThreadAttributeList, GetExitCodeProcess, GetProcessTimes,
    InitializeProcThreadAttributeList, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW,
    RegisterWaitForSingleObject, ResumeThread, TerminateProcess, UnregisterWaitEx,
    UpdateProcThreadAttribute, WaitForSingleObject, CREATE_NO_WINDOW, CREATE_SUSPENDED,
    CREATE_UNICODE_ENVIRONMENT, EXTENDED_STARTUPINFO_PRESENT, INFINITE,
    LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_ACCESS_RIGHTS, PROCESS_CREATION_FLAGS,
    PROCESS_INFORMATION, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    PROC_THREAD_ATTRIBUTE_JOB_LIST, PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, STARTF_USESTDHANDLES,
    STARTUPINFOEXW, WT_EXECUTEONLYONCE,
};
use wrap_proto::envelope::{ErrorCode, ErrorObject};
use wrap_proto::limits;

use crate::win::env;
use crate::win::handle::{from_win32, HandleExt, OwnedHandle};
use crate::win::pipes::{PipeReader, PipeWriter, StdioPipes};
use crate::win::token::Token;

/// `PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_PREFER_SYSTEM32_ALWAYS_ON` (winbase.h: bit 60 of
/// the first policy qword). A DLL that exists in `System32` is loaded from there even when a
/// same-named file sits in `cwd` or beside the image (9.2).
pub const MITIGATION_PREFER_SYSTEM32_ALWAYS_ON: u64 = 1u64 << 60;

/// Everything `spawn` needs (9.2, 12.3, 16.5–16.8).
pub struct SpawnSpec {
    /// `lpApplicationName`: the canonical program path in `\\?\` form (13.4 step 7).
    pub application: PathBuf,
    /// `lpCommandLine` from [`build_command_line`] / [`build_raw_command_line`] (9.2).
    pub command_line: String,
    /// `lpCurrentDirectory` in `\\?\` form (13.4 step 7).
    pub cwd: PathBuf,
    /// The merged environment (9.2), serialised by `env::to_block`.
    pub env: Vec<(String, String)>,
    /// The run-as primary token (16.3), passed as `hToken`.
    pub token: Arc<Token>,
    /// `STARTUPINFO.lpDesktop`: `"<winsta>\<desktop>"` from `win::winsta::desktop_string`, or
    /// `""` to let the system pick a per-logon-session window station (16.6).
    pub desktop: String,
    /// `PROC_THREAD_ATTRIBUTE_JOB_LIST` in order: `[session_job, execute_job]` (12.3). Empty
    /// means no job assignment (self-test probes only).
    pub jobs: Vec<HANDLE>,
    /// The six pipe ends; the child ends are closed after the spawn, the parent ends come back
    /// in [`Child`].
    pub stdio: StdioPipes,
    /// Apply `IMAGE_LOAD_PREFER_SYSTEM32_ALWAYS_ON` (9.2). Always `true` for agent jobs.
    pub prefer_system32: bool,
}

// SAFETY: every field is `Send` except the raw job handles, which are plain kernel handle values
// usable from any thread of this process; the caller keeps the owning `JobObject`s alive for the
// duration of `spawn` (the handles are only read there). `spawn` is run via `spawn_blocking`.
unsafe impl Send for SpawnSpec {}

/// Why `CreateProcessAsUserW` (or the 12.3 fallback) failed, by Win32 error (9.2, 16.7).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SpawnError {
    /// `ERROR_ELEVATION_REQUIRED` (740): the image needs elevation; never prompted (16.7).
    #[error("the program requires elevation")]
    ElevationRequired,
    /// `ERROR_FILE_NOT_FOUND` (2).
    #[error("program not found")]
    NotFound,
    /// `ERROR_PATH_NOT_FOUND` (3): program or `cwd` path missing.
    #[error("program or working directory path not found")]
    PathNotFound,
    /// `ERROR_BAD_EXE_FORMAT` (193): not a valid Win32 image.
    #[error("program is not a valid Win32 application")]
    BadExeFormat,
    /// `ERROR_ACCESS_DENIED` (5).
    #[error("access denied")]
    AccessDenied,
    /// `ERROR_PRIVILEGE_NOT_HELD` (1314): `SeAssignPrimaryTokenPrivilege` missing on the calling
    /// thread (16.4: the call must run after `RevertToSelf`).
    #[error("a required privilege is not held by the service")]
    PrivilegeNotHeld,
    /// Any other Win32 error, including a failed job assignment in the 12.3 fallback (`internal`).
    #[error("process creation failed with Win32 error {0}")]
    Other(u32),
}

impl SpawnError {
    /// Maps a Win32 error code (9.2 "Elevation", 16.7).
    pub fn from_code(code: u32) -> SpawnError {
        match code {
            c if c == ERROR_ELEVATION_REQUIRED.0 => SpawnError::ElevationRequired,
            c if c == ERROR_FILE_NOT_FOUND.0 => SpawnError::NotFound,
            c if c == ERROR_PATH_NOT_FOUND.0 => SpawnError::PathNotFound,
            c if c == ERROR_BAD_EXE_FORMAT.0 => SpawnError::BadExeFormat,
            c if c == ERROR_ACCESS_DENIED.0 => SpawnError::AccessDenied,
            c if c == ERROR_PRIVILEGE_NOT_HELD.0 => SpawnError::PrivilegeNotHeld,
            other => SpawnError::Other(other),
        }
    }
}

impl From<SpawnError> for ErrorObject {
    /// The 9.2 error mapping: `elevation_required`, `not_found` (program or `cwd`), `path_denied`
    /// (OS access denied), `bad_request` (not an executable), `internal` otherwise.
    fn from(e: SpawnError) -> ErrorObject {
        let code = match e {
            SpawnError::ElevationRequired => ErrorCode::ElevationRequired,
            SpawnError::NotFound | SpawnError::PathNotFound => ErrorCode::NotFound,
            SpawnError::AccessDenied => ErrorCode::PathDenied,
            SpawnError::BadExeFormat => ErrorCode::BadRequest,
            SpawnError::PrivilegeNotHeld | SpawnError::Other(_) => ErrorCode::Internal,
        };
        ErrorObject::new(code, e.to_string())
    }
}

/// A spawned child (9.2 `pid`) with the parent's pipe ends.
#[derive(Debug)]
pub struct Child {
    /// `PROCESS_INFORMATION.dwProcessId`.
    pub pid: u32,
    /// The process handle (`PROCESS_ALL_ACCESS` as returned by `CreateProcessAsUserW`). Close it
    /// as soon as the exit code has been read (12.1: `ActiveProcessLimit` counts a terminated
    /// process until all handles to it are closed).
    pub process: OwnedHandle,
    /// Our end of the child's stdin.
    pub stdin_w: PipeWriter,
    /// Our end of the child's stdout.
    pub stdout_r: PipeReader,
    /// Our end of the child's stderr.
    pub stderr_r: PipeReader,
}

/// An initialised `PROC_THREAD_ATTRIBUTE_LIST` (freed on drop).
struct AttributeList {
    /// Backing storage of `list`; only kept alive, never read directly.
    _buf: Vec<u64>,
    list: LPPROC_THREAD_ATTRIBUTE_LIST,
}

impl AttributeList {
    fn new(count: u32) -> Result<AttributeList, SpawnError> {
        let mut size = 0usize;
        // SAFETY: a NULL list with a size out-pointer is the documented size query; the
        // `ERROR_INSUFFICIENT_BUFFER` it returns is expected and ignored.
        let _ = unsafe { InitializeProcThreadAttributeList(None, count, None, &mut size) };
        if size == 0 {
            return Err(SpawnError::Other(ERROR_INVALID_PARAMETER.0));
        }
        let mut buf = vec![0u64; size.div_ceil(size_of::<u64>())];
        let list = LPPROC_THREAD_ATTRIBUTE_LIST(buf.as_mut_ptr().cast::<c_void>());
        // SAFETY: `buf` is at least `size` bytes and pointer-aligned; it lives as long as `self`.
        unsafe { InitializeProcThreadAttributeList(Some(list), count, None, &mut size) }
            .map_err(|e| SpawnError::from_code(win32_code(&e)))?;
        Ok(AttributeList { _buf: buf, list })
    }

    /// `UpdateProcThreadAttribute`; `value` must outlive the `CreateProcess` call.
    fn add(
        &mut self,
        attribute: u32,
        value: *const c_void,
        size: usize,
    ) -> Result<(), windows::core::Error> {
        // SAFETY: the list was initialised with room for this attribute; the caller keeps
        // `value` alive until the process is created.
        unsafe {
            UpdateProcThreadAttribute(
                self.list,
                0,
                attribute as usize,
                Some(value),
                size,
                None,
                None,
            )
        }
    }
}

impl Drop for AttributeList {
    fn drop(&mut self) {
        // SAFETY: the list was initialised by `new` and is deleted exactly once; `buf` is still
        // alive here.
        unsafe { DeleteProcThreadAttributeList(self.list) };
    }
}

/// UTF-16 with a terminating NUL.
fn wide_nul(s: &OsStr) -> Vec<u16> {
    let mut v: Vec<u16> = s.encode_wide().collect();
    v.push(0);
    v
}

/// Creates the child (9.2, 12.3, 16.5–16.8). See the module documentation for the sequence.
///
/// The three child pipe ends are closed before returning, whatever the outcome, so the
/// parent's read ends see EOF when the child exits.
pub fn spawn(spec: SpawnSpec) -> Result<Child, SpawnError> {
    let SpawnSpec {
        application,
        command_line,
        cwd,
        env,
        token,
        desktop,
        jobs,
        stdio,
        prefer_system32,
    } = spec;
    let StdioPipes {
        child_stdin,
        child_stdout,
        child_stderr,
        stdin_w,
        stdout_r,
        stderr_r,
    } = stdio;

    // 16.4: `CreateProcessAsUserW` runs with the service's own token on this thread. On a thread
    // that is not impersonating this is a no-op.
    // SAFETY: no arguments; reverts this thread's impersonation if any.
    if let Err(e) = unsafe { RevertToSelf() } {
        return Err(SpawnError::from_code(win32_code(&e)));
    }

    let app_w = wide_nul(application.as_os_str());
    let mut cmd_w = wide_nul(OsStr::new(&command_line));
    let cwd_w = wide_nul(cwd.as_os_str());
    let mut desktop_w = wide_nul(OsStr::new(&desktop));
    let env_block = env::to_block(&env);
    let inherit = [
        child_stdin.as_win32(),
        child_stdout.as_win32(),
        child_stderr.as_win32(),
    ];
    let mitigation: u64 = MITIGATION_PREFER_SYSTEM32_ALWAYS_ON;

    let mut use_job_list = !jobs.is_empty();
    loop {
        let fallback_assign = !use_job_list && !jobs.is_empty();
        let count = 1 + u32::from(use_job_list) + u32::from(prefer_system32);
        let mut attrs = AttributeList::new(count)?;
        if use_job_list {
            let r = attrs.add(
                PROC_THREAD_ATTRIBUTE_JOB_LIST,
                jobs.as_ptr().cast::<c_void>(),
                jobs.len() * size_of::<HANDLE>(),
            );
            if let Err(e) = r {
                tracing::warn!(code = win32_code(&e), "PROC_THREAD_ATTRIBUTE_JOB_LIST unavailable; using the suspended-assign fallback (12.3)");
                use_job_list = false;
                continue;
            }
        }
        attrs
            .add(
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                inherit.as_ptr().cast::<c_void>(),
                inherit.len() * size_of::<HANDLE>(),
            )
            .map_err(|e| SpawnError::from_code(win32_code(&e)))?;
        if prefer_system32 {
            attrs
                .add(
                    PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
                    (&mitigation as *const u64).cast::<c_void>(),
                    size_of::<u64>(),
                )
                .map_err(|e| SpawnError::from_code(win32_code(&e)))?;
        }

        // SAFETY: an all-zero STARTUPINFOEXW (null pointers, zero handles and counters) is a
        // valid initial state; every field used is set below.
        let mut si: STARTUPINFOEXW = unsafe { zeroed() };
        si.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        si.StartupInfo.hStdInput = child_stdin.as_win32();
        si.StartupInfo.hStdOutput = child_stdout.as_win32();
        si.StartupInfo.hStdError = child_stderr.as_win32();
        si.StartupInfo.lpDesktop = PWSTR(desktop_w.as_mut_ptr());
        si.lpAttributeList = attrs.list;

        let mut flags: PROCESS_CREATION_FLAGS =
            CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT;
        if fallback_assign {
            flags |= CREATE_SUSPENDED;
        }
        // SAFETY: an all-zero PROCESS_INFORMATION is the documented initial state.
        let mut pi: PROCESS_INFORMATION = unsafe { zeroed() };

        // SAFETY: every pointer refers to a NUL-terminated buffer or struct that outlives the
        // call; `cmd_w` is mutable because the API may modify it; the environment block is
        // double-NUL-terminated UTF-16 (CREATE_UNICODE_ENVIRONMENT); the attribute values
        // (`jobs`, `inherit`, `mitigation`) are alive for the call; `bInheritHandles = TRUE`
        // with the handle list limits inheritance to the three pipe ends (16.5).
        let created = unsafe {
            CreateProcessAsUserW(
                Some(token.raw()),
                PCWSTR(app_w.as_ptr()),
                Some(PWSTR(cmd_w.as_mut_ptr())),
                None,
                None,
                true,
                flags,
                Some(env_block.as_ptr().cast::<c_void>()),
                PCWSTR(cwd_w.as_ptr()),
                &si.StartupInfo,
                &mut pi,
            )
        };
        if let Err(e) = created {
            let code = win32_code(&e);
            if use_job_list && (code == ERROR_NOT_SUPPORTED.0 || code == ERROR_INVALID_PARAMETER.0)
            {
                tracing::warn!(code, "CreateProcessAsUserW rejected the job list; using the suspended-assign fallback (12.3)");
                use_job_list = false;
                continue;
            }
            tracing::debug!(code, "CreateProcessAsUserW failed");
            return Err(SpawnError::from_code(code));
        }

        // SAFETY: both handles were just returned by `CreateProcessAsUserW` and are ours.
        let (process, thread) = unsafe { (from_win32(pi.hProcess), from_win32(pi.hThread)) };
        if fallback_assign {
            // 12.3: session job first, then the execute job, before the first instruction runs.
            for job in &jobs {
                // SAFETY: both handles are valid; the process is suspended.
                if let Err(e) = unsafe { AssignProcessToJobObject(*job, process.as_win32()) } {
                    let code = win32_code(&e);
                    tracing::error!(
                        code,
                        "AssignProcessToJobObject failed; terminating the suspended child"
                    );
                    // SAFETY: our own suspended child; it never ran.
                    let _ = unsafe {
                        TerminateProcess(process.as_win32(), crate::win::job::TERMINATE_EXIT_CODE)
                    };
                    return Err(SpawnError::Other(code));
                }
            }
            // SAFETY: the primary thread handle is ours and the process is assigned.
            if unsafe { ResumeThread(thread.as_win32()) } == u32::MAX {
                let code = io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32;
                // SAFETY: our own child; it never ran.
                let _ = unsafe {
                    TerminateProcess(process.as_win32(), crate::win::job::TERMINATE_EXIT_CODE)
                };
                return Err(SpawnError::Other(code));
            }
        }
        drop(thread);
        drop(attrs);
        // The child ends are dropped here (end of scope) so that the parent's read ends
        // observe EOF when the child exits.
        return Ok(Child {
            pid: pi.dwProcessId,
            process,
            stdin_w,
            stdout_r,
            stderr_r,
        });
    }
}

/// Quotes one argument by the Microsoft C runtime convention (9.2): emitted as is when it is
/// non-empty and contains no space, tab, double quote or newline; otherwise wrapped in double
/// quotes, inner `"` become `\"`, runs of backslashes immediately before a `"` (or the closing
/// quote) are doubled, other backslashes are left alone.
pub fn quote_arg(arg: &str, out: &mut String) {
    let needs_quotes = arg.is_empty() || arg.chars().any(|c| matches!(c, ' ' | '\t' | '"' | '\n'));
    if !needs_quotes {
        out.push_str(arg);
        return;
    }
    out.push('"');
    let mut backslashes = 0usize;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            other => {
                out.extend(std::iter::repeat_n('\\', backslashes));
                out.push(other);
                backslashes = 0;
            }
        }
    }
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
}

/// `lpCommandLine` of 9.2: `quote(program)` followed by a space and each argument quoted by
/// [`quote_arg`]. `program_display` is the plain canonical path without the `\\?\` prefix
/// (13.4 step 7). The caller enforces the length rule with [`command_line_utf16_len`].
pub fn build_command_line(program_display: &str, args: &[String]) -> String {
    let mut out = String::with_capacity(
        program_display.len() + 2 + args.iter().map(|a| a.len() + 3).sum::<usize>(),
    );
    quote_arg(program_display, &mut out);
    for arg in args {
        out.push(' ');
        quote_arg(arg, &mut out);
    }
    out
}

/// Longest current directory a process can have without the long-path opt-in: `MAX_PATH` less
/// the terminating NUL and the trailing backslash `SetCurrentDirectoryW` appends.
const MAX_CURRENT_DIRECTORY: usize = 258;

/// `lpCurrentDirectory` for a canonical directory (13.4 step 7): the plain canonical path when
/// the child can use it as its current directory and Win32 normalisation would leave it exactly
/// as it is, else the `\\?\` form. The child sees this string as its own current directory, and
/// `cmd.exe` (like other programs) refuses a `\\?\` one as a UNC path; the plain form names the
/// same directory only when no component has a trailing dot or space, none is `.`/`..` or a DOS
/// device name, and it is short enough, which is what is checked.
pub fn current_directory_form(display: &str, verbatim: &Path) -> PathBuf {
    if plain_path_is_exact(display) && display.encode_utf16().count() <= MAX_CURRENT_DIRECTORY {
        PathBuf::from(display)
    } else {
        verbatim.to_path_buf()
    }
}

/// Longest image path a process without the long-path opt-in can use: `MAX_PATH` less the NUL.
const MAX_PLAIN_IMAGE_PATH: usize = 259;

/// `lpApplicationName` for a canonical image path (13.4 step 7), by the rule of
/// [`current_directory_form`]: the child sees this string as its own image path
/// (`GetModuleFileName`), and .NET Framework, which derives `<image>.config` from it, cannot
/// start from a `\\?\` one (Windows PowerShell 5.1 then fails with "The type initializer for
/// 'System.Net.ServicePointManager' threw an exception").
pub fn application_name_form(display: &str, verbatim: &Path) -> PathBuf {
    if plain_path_is_exact(display) && display.encode_utf16().count() <= MAX_PLAIN_IMAGE_PATH {
        PathBuf::from(display)
    } else {
        verbatim.to_path_buf()
    }
}

/// Whether Win32 path normalisation leaves `display` (a drive-letter absolute path) unchanged.
fn plain_path_is_exact(display: &str) -> bool {
    let b = display.as_bytes();
    if b.len() < 3
        || !b[0].is_ascii_alphabetic()
        || b[1] != b':'
        || b[2] != b'\\'
        || display.contains('/')
    {
        return false;
    }
    const DEVICES: [&str; 6] = ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"];
    display[3..].split('\\').filter(|c| !c.is_empty()).all(|c| {
        let stem = c
            .split('.')
            .next()
            .unwrap_or(c)
            .trim_end()
            .to_ascii_uppercase();
        let numbered = (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.len() == 4
            && stem.as_bytes()[3].is_ascii_digit();
        !c.ends_with('.') && !c.ends_with(' ') && !DEVICES.contains(&stem.as_str()) && !numbered
    })
}

/// `lpCommandLine` with `raw_cmdline` (9.2): `quote(program)` + space + the raw string verbatim.
pub fn build_raw_command_line(program_display: &str, raw_cmdline: &str) -> String {
    let mut out = String::with_capacity(program_display.len() + 3 + raw_cmdline.len());
    quote_arg(program_display, &mut out);
    out.push(' ');
    out.push_str(raw_cmdline);
    out
}

/// Length of a command line in UTF-16 code units, to compare with
/// [`limits::MAX_CMDLINE_UTF16`] (9.2: longer is `bad_request`).
pub fn command_line_utf16_len(command_line: &str) -> usize {
    command_line.encode_utf16().count()
}

/// Whether a command line fits the 9.2 limit (`MAX_CMDLINE_UTF16` code units).
pub fn command_line_fits(command_line: &str) -> bool {
    command_line_utf16_len(command_line) <= limits::MAX_CMDLINE_UTF16
}

/// `GetExitCodeProcess`: `None` while the process is still running. A process that exited
/// with the raw value `STILL_ACTIVE` (259) is still reported as exited, because the handle is
/// checked with a zero-timeout wait (9.2: the raw `DWORD`, never sign-mangled).
pub fn exit_code(process: HANDLE) -> io::Result<Option<u32>> {
    let mut code = 0u32;
    // SAFETY: `code` is a valid out-pointer; the caller owns the process handle.
    unsafe { GetExitCodeProcess(process, &mut code) }.map_err(to_io)?;
    if code != STILL_ACTIVE.0 as u32 {
        return Ok(Some(code));
    }
    // SAFETY: a zero-timeout wait on a process handle.
    match unsafe { WaitForSingleObject(process, 0) } {
        WAIT_OBJECT_0 => Ok(Some(code)),
        WAIT_TIMEOUT => Ok(None),
        _ => Err(io::Error::last_os_error()),
    }
}

/// Shared between the wait callback and the future.
struct WaitCtx {
    tx: Mutex<Option<oneshot::Sender<()>>>,
}

/// Thread-pool callback of `RegisterWaitForSingleObject`.
unsafe extern "system" fn wait_callback(ctx: *mut c_void, _timed_out: bool) {
    // SAFETY: `ctx` is the `Box<WaitCtx>` leaked by `wait`, which stays allocated until
    // `UnregisterWaitEx` has waited for this callback to complete.
    let ctx = unsafe { &*ctx.cast::<WaitCtx>() };
    if let Ok(mut slot) = ctx.tx.lock() {
        if let Some(tx) = slot.take() {
            let _ = tx.send(());
        }
    }
}

/// Unregisters the wait and frees the context, blocking for an in-flight callback.
struct WaitRegistration {
    handle: HANDLE,
    ctx: *mut WaitCtx,
}

// SAFETY: the raw pointer is only touched in `drop`, after `UnregisterWaitEx` has guaranteed
// that no callback runs; the wait handle is a plain kernel handle.
unsafe impl Send for WaitRegistration {}

impl Drop for WaitRegistration {
    fn drop(&mut self) {
        // SAFETY: `INVALID_HANDLE_VALUE` makes the call block until any running callback has
        // returned, after which the context is unreachable and freed exactly once.
        unsafe {
            let _ = UnregisterWaitEx(self.handle, Some(INVALID_HANDLE_VALUE));
            drop(Box::from_raw(self.ctx));
        }
    }
}

/// Poll interval of the last-resort fallback in [`wait`] (not a protocol parameter).
const FALLBACK_POLL_MS: u64 = 50;

/// Resolves when the process has exited. Uses `RegisterWaitForSingleObject` (one thread-pool
/// wait, no dedicated thread); if registration fails, a `spawn_blocking` wait on a duplicated
/// handle is used instead (ARCHITECTURE.md section 3). Cancelling the future unregisters the
/// wait.
pub async fn wait(process: &OwnedHandle) {
    let (tx, rx) = oneshot::channel::<()>();
    let ctx = Box::into_raw(Box::new(WaitCtx {
        tx: Mutex::new(Some(tx)),
    }));
    let mut wait_handle = HANDLE::default();
    // SAFETY: `wait_handle` is a valid out-pointer; `ctx` stays allocated until the
    // registration guard frees it; the process handle is borrowed for the whole future.
    let registered = unsafe {
        RegisterWaitForSingleObject(
            &mut wait_handle,
            process.as_win32(),
            Some(wait_callback),
            Some(ctx.cast::<c_void>()),
            INFINITE,
            WT_EXECUTEONLYONCE,
        )
    };
    match registered {
        Ok(()) => {
            let _registration = WaitRegistration {
                handle: wait_handle,
                ctx,
            };
            let _ = rx.await;
        }
        Err(e) => {
            // SAFETY: registration failed, so the callback can never run and the box is ours.
            drop(unsafe { Box::from_raw(ctx) });
            tracing::warn!(error = %e, "RegisterWaitForSingleObject failed; falling back to a blocking wait");
            match process.try_clone() {
                Ok(dup) => {
                    let _ = tokio::task::spawn_blocking(move || {
                        // SAFETY: `dup` is our own duplicate handle, alive for the call.
                        unsafe { WaitForSingleObject(dup.as_win32(), INFINITE) }
                    })
                    .await;
                }
                Err(e) => {
                    tracing::error!(error = %e, "cannot duplicate the process handle; polling");
                    while matches!(exit_code(process.as_win32()), Ok(None)) {
                        tokio::time::sleep(Duration::from_millis(FALLBACK_POLL_MS)).await;
                    }
                }
            }
        }
    }
}

fn filetime_u64(ft: FILETIME) -> u64 {
    (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)
}

/// `GetProcessTimes` as `(creation, kernel, user)` in 100 ns units.
fn process_times(process: HANDLE) -> io::Result<(u64, u64, u64)> {
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: four valid out-pointers; the caller owns the process handle.
    unsafe { GetProcessTimes(process, &mut creation, &mut exit, &mut kernel, &mut user) }
        .map_err(to_io)?;
    Ok((
        filetime_u64(creation),
        filetime_u64(kernel),
        filetime_u64(user),
    ))
}

/// Creation time as a Windows `FILETIME` value (9.7 `start_ft`, the 9.8 kill guard).
pub fn creation_time(process: HANDLE) -> io::Result<u64> {
    Ok(process_times(process)?.0)
}

/// User + kernel CPU time in ms (9.7 `cpu_ms`).
pub fn cpu_ms(process: HANDLE) -> io::Result<u64> {
    let (_, kernel, user) = process_times(process)?;
    Ok(kernel.saturating_add(user) / 10_000)
}

/// Current working set in bytes (9.7 `working_set_bytes`).
pub fn working_set(process: HANDLE) -> io::Result<u64> {
    // SAFETY: an all-zero counters struct is a valid initial state; `cb` is set below.
    let mut counters: PROCESS_MEMORY_COUNTERS = unsafe { zeroed() };
    counters.cb = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
    // SAFETY: `counters` is a valid out-struct of the declared size.
    unsafe { GetProcessMemoryInfo(process, &mut counters, counters.cb) }.map_err(to_io)?;
    Ok(counters.WorkingSetSize as u64)
}

/// Longest Win32 path `QueryFullProcessImageNameW` can return (`\\?\` + 32767 characters).
const MAX_IMAGE_PATH: u32 = 32_772;

/// `QueryFullProcessImageNameW(PROCESS_NAME_WIN32)` (9.7 `exe`).
pub fn image_path(process: HANDLE) -> io::Result<String> {
    let mut capacity = 1024u32;
    loop {
        let mut buf = vec![0u16; capacity as usize];
        let mut len = capacity;
        // SAFETY: `buf` holds `len` code units; `len` is updated to the written length.
        match unsafe {
            QueryFullProcessImageNameW(
                process,
                PROCESS_NAME_WIN32,
                PWSTR(buf.as_mut_ptr()),
                &mut len,
            )
        } {
            Ok(()) => return Ok(String::from_utf16_lossy(&buf[..len as usize])),
            Err(e)
                if win32_code(&e) == ERROR_INSUFFICIENT_BUFFER.0 && capacity < MAX_IMAGE_PATH =>
            {
                capacity = (capacity * 2).min(MAX_IMAGE_PATH);
            }
            Err(e) => return Err(to_io(e)),
        }
    }
}

/// `DOMAIN\name` of the process token's user (9.7 `user`): `OpenProcessToken(TOKEN_QUERY)`,
/// `GetTokenInformation(TokenUser)`, `LookupAccountSidW`.
pub fn user_of(process: HANDLE) -> io::Result<String> {
    let mut token = HANDLE::default();
    // SAFETY: `token` is a valid out-pointer; the caller owns the process handle.
    unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) }.map_err(to_io)?;
    // SAFETY: a handle just returned by `OpenProcessToken`.
    let token = unsafe { from_win32(token) };

    let mut len = 0u32;
    // SAFETY: a size query with no buffer; the expected error is ERROR_INSUFFICIENT_BUFFER.
    let _ = unsafe { GetTokenInformation(token.as_win32(), TokenUser, None, 0, &mut len) };
    if len == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buf = vec![0u64; (len as usize).div_ceil(size_of::<u64>())];
    // SAFETY: `buf` is at least `len` bytes and 8-byte aligned.
    unsafe {
        GetTokenInformation(
            token.as_win32(),
            TokenUser,
            Some(buf.as_mut_ptr().cast::<c_void>()),
            len,
            &mut len,
        )
    }
    .map_err(to_io)?;
    // SAFETY: the kernel filled a TOKEN_USER at the start of `buf`; its SID pointer points into
    // the same buffer, which outlives the lookups below.
    let sid = unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };

    let mut name_len = 0u32;
    let mut domain_len = 0u32;
    let mut use_ = SID_NAME_USE::default();
    // SAFETY: a size query with no buffers.
    let _ = unsafe {
        LookupAccountSidW(
            PCWSTR::null(),
            sid,
            None,
            &mut name_len,
            None,
            &mut domain_len,
            &mut use_,
        )
    };
    if name_len == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut name = vec![0u16; name_len as usize];
    let mut domain = vec![0u16; domain_len.max(1) as usize];
    // SAFETY: both buffers have the lengths the size query asked for.
    unsafe {
        LookupAccountSidW(
            PCWSTR::null(),
            sid,
            Some(PWSTR(name.as_mut_ptr())),
            &mut name_len,
            Some(PWSTR(domain.as_mut_ptr())),
            &mut domain_len,
            &mut use_,
        )
    }
    .map_err(to_io)?;
    let name = String::from_utf16_lossy(&name[..name_len as usize]);
    let domain = String::from_utf16_lossy(&domain[..domain_len as usize]);
    Ok(if domain.is_empty() {
        name
    } else {
        format!("{domain}\\{name}")
    })
}

/// `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION [| PROCESS_TERMINATE])`, non-inheritable
/// (9.7 enumeration, 9.8 the single handle used for guard check and kill).
pub fn open_limited(pid: u32, terminate: bool) -> io::Result<OwnedHandle> {
    // SYNCHRONIZE: `exit_code` confirms STILL_ACTIVE with a zero-timeout wait (kill_process
    // reports `already_exited` from it, 9.8).
    let mut access: PROCESS_ACCESS_RIGHTS = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE;
    if terminate {
        access |= PROCESS_TERMINATE;
    }
    // SAFETY: plain call; the returned handle is ours.
    let h = unsafe { OpenProcess(access, false, pid) }.map_err(to_io)?;
    // SAFETY: a handle just returned by `OpenProcess`.
    Ok(unsafe { from_win32(h) })
}

/// `TerminateProcess` on the given handle (9.8: the same handle that passed the guard).
pub fn terminate(process: HANDLE, code: u32) -> io::Result<()> {
    // SAFETY: plain call; the caller owns the handle with `PROCESS_TERMINATE`.
    unsafe { TerminateProcess(process, code) }.map_err(to_io)
}

/// One row of a Toolhelp snapshot (9.7 `scope:"all"`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawProcess {
    pub pid: u32,
    pub ppid: u32,
    /// Image file name as reported by Toolhelp (`szExeFile`).
    pub name: String,
}

/// `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS)` (9.7 `scope:"all"`), ordered by pid.
pub fn snapshot() -> io::Result<Vec<RawProcess>> {
    // SAFETY: plain call; the returned handle is ours.
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }.map_err(to_io)?;
    // SAFETY: a handle just returned by `CreateToolhelp32Snapshot`.
    let snap = unsafe { from_win32(snap) };
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut out = Vec::new();
    // SAFETY: `entry` is a valid, sized out-struct.
    let mut r = unsafe { Process32FirstW(snap.as_win32(), &mut entry) };
    while r.is_ok() {
        let end = entry
            .szExeFile
            .iter()
            .position(|&u| u == 0)
            .unwrap_or(entry.szExeFile.len());
        out.push(RawProcess {
            pid: entry.th32ProcessID,
            ppid: entry.th32ParentProcessID,
            name: String::from_utf16_lossy(&entry.szExeFile[..end]),
        });
        // SAFETY: as above; `ERROR_NO_MORE_FILES` ends the loop.
        r = unsafe { Process32NextW(snap.as_win32(), &mut entry) };
    }
    out.sort_by_key(|p| p.pid);
    Ok(out)
}

/// `ProcessCommandLineInformation` (Windows 8.1+): readable with
/// `PROCESS_QUERY_LIMITED_INFORMATION`, no PEB walk.
const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *const u16,
}

#[link(name = "ntdll")]
extern "system" {
    fn NtQueryInformationProcess(
        process: HANDLE,
        class: u32,
        info: *mut c_void,
        len: u32,
        return_len: *mut u32,
    ) -> NTSTATUS;
}

/// The command line of a process (9.7 `include_cmdline`), `None` when it cannot be read
/// (protected process, exited, access denied).
pub fn command_line(process: HANDLE) -> io::Result<Option<String>> {
    let mut len = 4096u32;
    for _ in 0..4 {
        let mut buf = vec![0u64; (len as usize).div_ceil(size_of::<u64>())];
        let mut ret = 0u32;
        // SAFETY: `buf` is at least `len` bytes and 8-byte aligned; `ret` is a valid out-pointer.
        let status = unsafe {
            NtQueryInformationProcess(
                process,
                PROCESS_COMMAND_LINE_INFORMATION,
                buf.as_mut_ptr().cast::<c_void>(),
                len,
                &mut ret,
            )
        };
        if status == STATUS_INFO_LENGTH_MISMATCH {
            if ret <= len {
                return Ok(None);
            }
            len = ret;
            continue;
        }
        if status.0 < 0 {
            return Ok(None);
        }
        // SAFETY: on success the buffer starts with a UNICODE_STRING whose `buffer` points
        // inside `buf`; the bounds are checked before the characters are read.
        let us = unsafe { buf.as_ptr().cast::<UnicodeString>().read_unaligned() };
        let start = buf.as_ptr() as usize;
        let end = start + buf.len() * size_of::<u64>();
        let ptr = us.buffer as usize;
        let bytes = us.length as usize;
        if ptr < start || ptr.saturating_add(bytes) > end {
            return Ok(None);
        }
        // SAFETY: `bytes/2` code units at `ptr` lie within `buf` (checked above).
        let chars = unsafe { std::slice::from_raw_parts(us.buffer, bytes / 2) };
        return Ok(Some(String::from_utf16_lossy(chars)));
    }
    Ok(None)
}

/// The Win32 error code of a `windows` error (`HRESULT` facility `WIN32` unwrapped).
pub fn win32_code(e: &windows::core::Error) -> u32 {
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
mod cwd_tests {
    use super::*;

    #[test]
    fn plain_current_directory_only_when_normalisation_is_exact() {
        let v = |s: &str| PathBuf::from(format!(r"\\?\{s}"));
        let plain = r"C:\ProgramData\WRAP\sessions\26b7\scratch";
        assert_eq!(
            current_directory_form(plain, &v(plain)),
            PathBuf::from(plain)
        );
        assert_eq!(
            current_directory_form(r"C:\", &v(r"C:\")),
            PathBuf::from(r"C:\")
        );
        for odd in [
            r"C:\data\trailing.",
            r"C:\data\trailing ",
            r"C:\data\NUL",
            r"C:\data\com1.txt",
            r"C:\data\CONOUT$",
            r"\\server\share\dir",
        ] {
            assert_eq!(current_directory_form(odd, &v(odd)), v(odd), "{odd}");
        }
        let long = format!(r"C:\{}", "d".repeat(300));
        assert_eq!(current_directory_form(&long, &v(&long)), v(&long));
        // COM10 and CONSOLE are ordinary names.
        let fine = r"C:\data\COM10\CONSOLE";
        assert_eq!(current_directory_form(fine, &v(fine)), PathBuf::from(fine));
    }

    #[test]
    fn plain_image_path_only_when_normalisation_is_exact() {
        let v = |s: &str| PathBuf::from(format!(r"\\?\{s}"));
        let ps = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
        assert_eq!(application_name_form(ps, &v(ps)), PathBuf::from(ps));
        let odd = r"C:\tools\trailing.\run.exe";
        assert_eq!(application_name_form(odd, &v(odd)), v(odd));
        let long = format!(r"C:\{}\run.exe", "d".repeat(260));
        assert_eq!(application_name_form(&long, &v(&long)), v(&long));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    /// The 9.2 quoting table: (argument, how it appears on the command line).
    #[test]
    fn msvcrt_quoting_table() {
        let cases: &[(&str, &str)] = &[
            ("plain", "plain"),
            ("", "\"\""),
            ("has space", "\"has space\""),
            ("tab\there", "\"tab\there\""),
            ("new\nline", "\"new\nline\""),
            ("say \"hi\"", "\"say \\\"hi\\\"\""),
            ("back\\slash", "back\\slash"),
            ("trail\\", "trail\\"),
            ("trail \\", "\"trail \\\\\""),
            ("a\\\"b", "\"a\\\\\\\"b\""),
            ("a\\\\\"b", "\"a\\\\\\\\\\\"b\""),
            ("C:\\dir with space\\", "\"C:\\dir with space\\\\\""),
            ("x\\\\y z", "\"x\\\\y z\""),
            ("ünï cödé", "\"ünï cödé\""),
        ];
        for (arg, expected) in cases {
            let mut out = String::new();
            quote_arg(arg, &mut out);
            assert_eq!(&out, expected, "argument {arg:?}");
        }
    }

    #[test]
    fn command_line_is_program_then_quoted_args() {
        assert_eq!(
            build_command_line(r"C:\Windows\System32\cmd.exe", &[]),
            r"C:\Windows\System32\cmd.exe"
        );
        assert_eq!(
            build_command_line(
                r"C:\Program Files\Git\bin\git.exe",
                &s(&["log", "--format=%H %s", ""])
            ),
            "\"C:\\Program Files\\Git\\bin\\git.exe\" log \"--format=%H %s\" \"\""
        );
        assert_eq!(
            build_raw_command_line(r"C:\Windows\System32\cmd.exe", "/c echo \"a b\" & dir"),
            "C:\\Windows\\System32\\cmd.exe /c echo \"a b\" & dir"
        );
    }

    #[test]
    fn command_line_length_rule() {
        assert!(command_line_fits("a"));
        let long = "x".repeat(limits::MAX_CMDLINE_UTF16);
        assert!(command_line_fits(&long));
        assert!(!command_line_fits(&(long + "y")));
        assert_eq!(
            command_line_utf16_len("𝄞"),
            2,
            "surrogate pairs count twice"
        );
    }

    #[test]
    fn spawn_errors_map_per_9_2() {
        assert_eq!(SpawnError::from_code(740), SpawnError::ElevationRequired);
        assert_eq!(SpawnError::from_code(2), SpawnError::NotFound);
        assert_eq!(SpawnError::from_code(3), SpawnError::PathNotFound);
        assert_eq!(SpawnError::from_code(5), SpawnError::AccessDenied);
        assert_eq!(SpawnError::from_code(193), SpawnError::BadExeFormat);
        assert_eq!(SpawnError::from_code(1314), SpawnError::PrivilegeNotHeld);
        assert_eq!(SpawnError::from_code(1816), SpawnError::Other(1816));
        assert_eq!(
            ErrorObject::from(SpawnError::ElevationRequired).code,
            ErrorCode::ElevationRequired
        );
        assert_eq!(
            ErrorObject::from(SpawnError::PathNotFound).code,
            ErrorCode::NotFound
        );
        assert_eq!(
            ErrorObject::from(SpawnError::AccessDenied).code,
            ErrorCode::PathDenied
        );
        assert_eq!(
            ErrorObject::from(SpawnError::Other(1)).code,
            ErrorCode::Internal
        );
    }

    #[test]
    fn mitigation_constant_is_bit_60() {
        assert_eq!(MITIGATION_PREFER_SYSTEM32_ALWAYS_ON, 0x1000_0000_0000_0000);
    }

    #[cfg(windows)]
    fn system32(exe: &str) -> PathBuf {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        PathBuf::from(format!(r"{root}\System32\{exe}"))
    }

    #[cfg(windows)]
    fn spec_for(cmd: &str, jobs: Vec<HANDLE>) -> SpawnSpec {
        let exe = system32("cmd.exe");
        let display = exe.to_string_lossy().to_string();
        let token = Arc::new(Token::current_process().expect("process token"));
        let mut env = env::block_for_token(&token).expect("env");
        env::set_var(&mut env, "WRAP_TEST", "1");
        SpawnSpec {
            application: PathBuf::from(format!(r"\\?\{display}")),
            command_line: build_raw_command_line(&display, cmd),
            cwd: PathBuf::from(format!(r"\\?\{}", std::env::temp_dir().display())),
            env,
            token,
            desktop: String::new(),
            jobs,
            stdio: crate::win::pipes::create_stdio_pipes().expect("pipes"),
            prefer_system32: true,
        }
    }

    #[cfg(windows)]
    #[test]
    fn spawn_runs_in_both_jobs_and_reports_exit_code() {
        use crate::win::job::{JobLimits, JobObject};
        let session = JobObject::new_session(&JobLimits::default()).unwrap();
        let exec = JobObject::new_execute(limits::MAX_PROCESSES).unwrap();
        let child = spawn(spec_for(
            "/c echo %WRAP_TEST% & exit 7",
            vec![session.raw(), exec.raw()],
        ))
        .expect("spawn");
        child.stdin_w.close();
        assert!(
            session.contains(child.process.as_win32()).unwrap(),
            "12.3: member of the session job"
        );
        assert!(
            exec.contains(child.process.as_win32()).unwrap(),
            "12.3: member of the execute job"
        );
        let mut out = Vec::new();
        let mut buf = [0u8; 256];
        loop {
            let n = child.stdout_r.read_blocking(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
        }
        assert_eq!(String::from_utf8_lossy(&out).trim(), "1");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(wait(&child.process));
        assert_eq!(exit_code(child.process.as_win32()).unwrap(), Some(7));
        assert!(creation_time(child.process.as_win32()).unwrap() > 0);
        // QueryFullProcessImageNameW fails with ERROR_GEN_FAILURE (31) once a process has exited,
        // so the image path is checked on a live process: this test's own.
        let me = open_limited(std::process::id(), false).unwrap();
        assert!(image_path(me.as_win32())
            .unwrap()
            .to_ascii_lowercase()
            .ends_with(".exe"));
        assert!(user_of(child.process.as_win32()).unwrap().contains('\\'));
    }

    #[cfg(windows)]
    #[test]
    fn terminate_job_kills_the_tree_and_reports_c000013a() {
        use crate::win::job::{JobLimits, JobObject, TERMINATE_EXIT_CODE};
        let session = JobObject::new_session(&JobLimits::default()).unwrap();
        let exec = JobObject::new_execute(limits::MAX_PROCESSES).unwrap();
        let child = spawn(spec_for(
            "/c ping -n 30 127.0.0.1 > nul",
            vec![session.raw(), exec.raw()],
        ))
        .expect("spawn");
        assert_eq!(exit_code(child.process.as_win32()).unwrap(), None);
        exec.terminate(TERMINATE_EXIT_CODE).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(wait(&child.process));
        assert_eq!(
            exit_code(child.process.as_win32()).unwrap(),
            Some(TERMINATE_EXIT_CODE)
        );
        assert!(session.pids().unwrap().is_empty());
    }

    /// 12.3: with the job list parent first, each execute job nests under the session job, so
    /// terminating one execute leaves a sibling execute of the same session alive (the order the
    /// startup self-test of 16.5 also probes).
    #[cfg(windows)]
    #[test]
    fn execute_jobs_nest_under_the_session_job() {
        use crate::win::job::{JobLimits, JobObject, TERMINATE_EXIT_CODE};
        let session = JobObject::new_session(&JobLimits::default()).unwrap();
        let exec_a = JobObject::new_execute(limits::MAX_PROCESSES).unwrap();
        let exec_b = JobObject::new_execute(limits::MAX_PROCESSES).unwrap();
        let sleeper = "/c ping -n 30 127.0.0.1 > nul";
        let a = spawn(spec_for(sleeper, vec![session.raw(), exec_a.raw()])).expect("first execute");
        let b = spawn(spec_for(sleeper, vec![session.raw(), exec_b.raw()]))
            .expect("second execute joins the same session");
        assert!(session.contains(a.process.as_win32()).unwrap());
        assert!(session.contains(b.process.as_win32()).unwrap());
        assert!(exec_a.contains(a.process.as_win32()).unwrap());
        assert!(!exec_a.contains(b.process.as_win32()).unwrap());
        exec_a.terminate(TERMINATE_EXIT_CODE).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(wait(&a.process));
        assert_eq!(
            exit_code(a.process.as_win32()).unwrap(),
            Some(TERMINATE_EXIT_CODE)
        );
        assert_eq!(
            exit_code(b.process.as_win32()).unwrap(),
            None,
            "the sibling execute is untouched"
        );
        session.terminate(TERMINATE_EXIT_CODE).unwrap();
        rt.block_on(wait(&b.process));
        assert_eq!(
            exit_code(b.process.as_win32()).unwrap(),
            Some(TERMINATE_EXIT_CODE)
        );
    }

    #[cfg(windows)]
    #[test]
    fn spawn_of_missing_program_is_not_found() {
        let mut spec = spec_for("/c exit 0", Vec::new());
        spec.application = PathBuf::from(format!(
            r"\\?\{}",
            std::env::temp_dir().join("wrap-nothing.exe").display()
        ));
        assert_eq!(spawn(spec).unwrap_err(), SpawnError::NotFound);
        let mut spec = spec_for("/c exit 0", Vec::new());
        spec.application = PathBuf::from(r"\\?\C:\wrap-does-not-exist\nothing.exe");
        assert_eq!(spawn(spec).unwrap_err(), SpawnError::PathNotFound);
    }

    #[cfg(windows)]
    #[test]
    fn snapshot_and_command_line_of_self() {
        let me = std::process::id();
        let procs = snapshot().unwrap();
        assert!(procs.iter().any(|p| p.pid == me));
        let h = open_limited(me, false).unwrap();
        assert!(exit_code(h.as_win32()).unwrap().is_none());
        assert!(working_set(h.as_win32()).unwrap() > 0);
        assert!(command_line(h.as_win32()).unwrap().is_some());
    }
}
