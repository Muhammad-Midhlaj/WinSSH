//! Startup self-tests (INTERFACES.md, `win::selftest`; PROTOCOL.md 16.5, 16.1, 15.1, 12.3).
//!
//! [`run`] performs, in order:
//!
//! 1. `handle_inheritance` — every handle `wrapd` holds is non-inheritable (16.5). Handles are
//!    enumerated by probing handle values with `GetHandleInformation` up to the count reported by
//!    `GetProcessHandleCount`. The process's own standard handles (inherited from a console in
//!    console/dev mode; absent under the SCM) are reported but not failed: they are never passed to
//!    a child, which receives only the handle list of 16.5. Fatal.
//! 2. `service_sid` — the process token carries `NT SERVICE\wrapd` as user (`virtual`) or enabled
//!    group (`system`) (16.1). Fatal, except in `--dev` mode where it is a warning.
//! 3. `audit_flush` — `FlushFileBuffers` succeeds on a `FILE_APPEND_DATA | SYNCHRONIZE` handle
//!    (15.1). The probe runs on a delete-on-close file in `<data_dir>\ledger` (or `<data_dir>`):
//!    the service cannot delete audit files, and a probe record in the audit chain is the audit
//!    module's to write. The property tested — the kernel accepting a flush on an append-only
//!    handle on that volume — is the same. Fatal.
//! 4. `job_nesting` — two suspended probes created with `PROC_THREAD_ATTRIBUTE_JOB_LIST =
//!    [session, execute_n]` are in both jobs, and `TerminateJobObject` on the first probe's
//!    execute job leaves the second probe alive in the session job (12.3). Not fatal: on failure
//!    `execute` fails with `internal` and the condition is logged once.

use std::ffi::c_void;
use std::io;
use std::mem::size_of;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};

use windows::core::{BOOL, PCWSTR, PWSTR};
use windows::Win32::Foundation::{HANDLE, WAIT_OBJECT_0};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FlushFileBuffers, WriteFile, CREATE_ALWAYS, DELETE, FILE_APPEND_DATA,
    FILE_ATTRIBUTE_TEMPORARY, FILE_FLAG_DELETE_ON_CLOSE, FILE_SHARE_NONE, SYNCHRONIZE,
};
use windows::Win32::System::JobObjects::{
    CreateJobObjectW, IsProcessInJob, JobObjectExtendedLimitInformation, SetInformationJobObject,
    TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, GetCurrentProcess, GetExitCodeProcess,
    GetProcessHandleCount, InitializeProcThreadAttributeList, UpdateProcThreadAttribute,
    WaitForSingleObject, CREATE_NO_WINDOW, CREATE_SUSPENDED, EXTENDED_STARTUPINFO_PRESENT,
    LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_JOB_LIST,
    STARTUPINFOEXW,
};

use wrap_proto::messages::ServiceProfile;

use super::handle::{check, from_win32, is_inheritable, HandleExt, OwnedHandle};
use super::service::SERVICE_NAME;
use super::sid::Sid;
use super::token::Token;
use crate::identity::{RunContext, RunMode};

/// One self-test outcome (INTERFACES.md). `fatal && !ok` stops start-up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Result {
    /// Test name: `handle_inheritance`, `service_sid`, `audit_flush`, `job_nesting`.
    pub name: String,
    /// Whether the test passed.
    pub ok: bool,
    /// Human-readable detail (never secrets).
    pub detail: String,
    /// Whether a failure must stop start-up.
    pub fatal: bool,
}

impl Result {
    fn new(name: &str, outcome: io::Result<String>, fatal: bool) -> Result {
        match outcome {
            Ok(detail) => Result {
                name: name.into(),
                ok: true,
                detail,
                fatal,
            },
            Err(e) => Result {
                name: name.into(),
                ok: false,
                detail: e.to_string(),
                fatal,
            },
        }
    }
}

/// `STILL_ACTIVE`.
const STILL_ACTIVE: u32 = 259;
/// Exit code used to terminate the probes (`STATUS_CONTROL_C_EXIT`, as for every job kill).
const PROBE_EXIT_CODE: u32 = 0xC000_013A;
/// How long to wait for a terminated probe to be signalled.
const PROBE_WAIT_MS: u32 = 5_000;
/// Upper bound on probed handle values (handles are multiples of 4 below this).
const MAX_HANDLE_VALUE: usize = 1 << 24;

/// Runs every 16.5 self-test and returns all outcomes (start-up stops on any `fatal && !ok`).
#[must_use]
pub fn run(ctx: &RunContext) -> Vec<Result> {
    let dev = ctx.mode == RunMode::Dev;
    vec![
        // Not fatal in --dev: a developer or test process inherits handles from its parent, and
        // concurrent tests create inheritable child pipe ends while the walk runs (16.5 applies
        // to the service, which starts from the SCM with nothing inherited).
        Result::new("handle_inheritance", check_handle_inheritance(), !dev),
        Result::new("service_sid", check_service_sid(ctx), !dev),
        Result::new(
            "audit_flush",
            check_append_flush(&probe_dir(&ctx.data_dir)),
            true,
        ),
        Result::new("job_nesting", check_job_nesting(), false),
    ]
}

/// 16.5: no inheritable handle other than the process's own standard handles.
fn check_handle_inheritance() -> io::Result<String> {
    let mut count = 0u32;
    // SAFETY: pseudo-handle for this process; `count` is a valid out-pointer.
    unsafe { GetProcessHandleCount(GetCurrentProcess(), &mut count) }.map_err(io::Error::other)?;
    let std_handles = [
        io::stdin().as_raw_handle() as usize,
        io::stdout().as_raw_handle() as usize,
        io::stderr().as_raw_handle() as usize,
    ];
    let mut seen = 0u32;
    let mut inheritable = Vec::new();
    let mut std_inheritable = 0u32;
    let mut value = 4usize;
    // Handles may be closed or opened by other threads meanwhile; the count only bounds the walk.
    while value < MAX_HANDLE_VALUE && seen < count {
        let h = HANDLE(value as *mut c_void);
        if let Ok(inh) = is_inheritable(h) {
            seen += 1;
            if inh {
                if std_handles.contains(&value) {
                    std_inheritable += 1;
                } else {
                    inheritable.push(value);
                }
            }
        }
        value += 4;
    }
    if inheritable.is_empty() {
        Ok(format!(
            "{seen} handles checked; none inheritable ({std_inheritable} inherited standard handles ignored)"
        ))
    } else {
        let list: Vec<String> = inheritable.iter().map(|v| format!("0x{v:x}")).collect();
        Err(io::Error::other(format!(
            "inheritable handles: {}",
            list.join(", ")
        )))
    }
}

/// 16.1: the process token carries the service SID (user under `virtual`, enabled group under
/// `system`). `CheckTokenMembership` covers both.
fn check_service_sid(ctx: &RunContext) -> io::Result<String> {
    let sid = Sid::service_sid(SERVICE_NAME);
    let token = Token::current_process()?;
    let user = token.user_sid()?;
    let member = user == sid || token.is_member(&sid)?;
    if member {
        let role = if user == sid { "user" } else { "enabled group" };
        Ok(format!("{sid} present as {role}"))
    } else {
        let hint = match ctx.profile {
            ServiceProfile::System => {
                "set the service SID type to unrestricted (sc sidtype wrapd unrestricted)"
            }
            ServiceProfile::Virtual => "the service must run as NT SERVICE\\wrapd",
        };
        Err(io::Error::other(format!(
            "process token lacks {sid}: {hint}"
        )))
    }
}

/// Directory for the append/flush probe: `<data_dir>\ledger` if it exists, else `<data_dir>`.
fn probe_dir(data_dir: &Path) -> PathBuf {
    let ledger = data_dir.join("ledger");
    if ledger.is_dir() {
        ledger
    } else {
        data_dir.to_path_buf()
    }
}

/// 15.1: `FlushFileBuffers` on a `FILE_APPEND_DATA | SYNCHRONIZE` handle. Also usable by the audit
/// module on its own directory.
///
/// # Errors
/// Returns the failing step's error.
pub fn check_append_flush(dir: &Path) -> io::Result<String> {
    let path = dir.join(format!(".wrapd-flush-probe-{}", std::process::id()));
    let wide: Vec<u16> = path.as_os_str().encode_wide_nul();
    // DELETE is needed only for FILE_FLAG_DELETE_ON_CLOSE; it grants no write access.
    // SAFETY: `wide` is NUL-terminated; the handle is owned below and non-inheritable (no SA).
    let raw = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            FILE_APPEND_DATA.0 | SYNCHRONIZE.0 | DELETE.0,
            FILE_SHARE_NONE,
            None,
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE,
            None,
        )
    }
    .map_err(io::Error::other)?;
    let file = check(raw)?;
    let probe = b"{\"probe\":\"wrapd self-test\"}\n";
    let mut written = 0u32;
    // SAFETY: `file` is open for append; the buffer outlives the call.
    unsafe { WriteFile(file.as_win32(), Some(probe), Some(&mut written), None) }
        .map_err(io::Error::other)?;
    // SAFETY: `file` is open.
    unsafe { FlushFileBuffers(file.as_win32()) }.map_err(|e| {
        io::Error::other(format!(
            "FlushFileBuffers on an append-only handle failed: {e}"
        ))
    })?;
    drop(file);
    Ok(format!("append + flush ok in {}", dir.display()))
}

/// Encodes an `OsStr` as NUL-terminated UTF-16.
trait EncodeWideNul {
    fn encode_wide_nul(&self) -> Vec<u16>;
}

impl EncodeWideNul for std::ffi::OsStr {
    fn encode_wide_nul(&self) -> Vec<u16> {
        use std::os::windows::ffi::OsStrExt;
        self.encode_wide().chain(std::iter::once(0)).collect()
    }
}

/// 12.3: job-list nesting order and execute-job isolation.
fn check_job_nesting() -> io::Result<String> {
    let session = new_job()?;
    let exec_a = new_job()?;
    let exec_b = new_job()?;
    let probe_a = spawn_probe(&[session.as_win32(), exec_a.as_win32()])?;
    let probe_b = match spawn_probe(&[session.as_win32(), exec_b.as_win32()]) {
        Ok(p) => p,
        Err(e) => {
            terminate(&session);
            return Err(e);
        }
    };
    let outcome = (|| -> io::Result<String> {
        for (job, label) in [(&session, "session"), (&exec_a, "execute")] {
            if !in_job(&probe_a, job)? {
                return Err(io::Error::other(format!("probe is not in the {label} job")));
            }
        }
        // SAFETY: `exec_a` is a job handle we own.
        unsafe { TerminateJobObject(exec_a.as_win32(), PROBE_EXIT_CODE) }
            .map_err(io::Error::other)?;
        // SAFETY: `probe_a` is a process handle we own.
        if unsafe { WaitForSingleObject(probe_a.as_win32(), PROBE_WAIT_MS) } != WAIT_OBJECT_0 {
            return Err(io::Error::other(
                "execute-job termination did not end its probe",
            ));
        }
        let mut code = 0u32;
        // SAFETY: `probe_b` is a process handle we own; `code` is a valid out-pointer.
        unsafe { GetExitCodeProcess(probe_b.as_win32(), &mut code) }.map_err(io::Error::other)?;
        if code != STILL_ACTIVE || !in_job(&probe_b, &session)? {
            return Err(io::Error::other(
                "terminating one execute job affected another (session job nested under an execute job)",
            ));
        }
        Ok("job list [session, execute] nests correctly; execute termination is isolated".into())
    })();
    terminate(&session);
    outcome
        .map_err(|e| io::Error::other(format!("{e}; execute will fail with internal on this host")))
}

/// A fresh unnamed Job Object with `KILL_ON_JOB_CLOSE`, so a failed test leaks nothing.
fn new_job() -> io::Result<OwnedHandle> {
    // SAFETY: unnamed job, default (non-inheritable) security.
    let raw = unsafe { CreateJobObjectW(None, PCWSTR::null()) }.map_err(io::Error::other)?;
    // SAFETY: `raw` is a new job handle we now own.
    let job = unsafe { from_win32(raw) };
    let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    // SAFETY: `info` is the struct for this information class; its size is passed.
    unsafe {
        SetInformationJobObject(
            job.as_win32(),
            JobObjectExtendedLimitInformation,
            std::ptr::addr_of!(info) as *const c_void,
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    }
    .map_err(io::Error::other)?;
    Ok(job)
}

fn terminate(job: &OwnedHandle) {
    // SAFETY: `job` is a job handle we own.
    let _ = unsafe { TerminateJobObject(job.as_win32(), PROBE_EXIT_CODE) };
}

fn in_job(process: &OwnedHandle, job: &OwnedHandle) -> io::Result<bool> {
    let mut result = BOOL(0);
    // SAFETY: both handles are ours; `result` is a valid out-pointer.
    unsafe { IsProcessInJob(process.as_win32(), Some(job.as_win32()), &mut result) }
        .map_err(io::Error::other)?;
    Ok(result.as_bool())
}

/// Creates a suspended `cmd.exe` (it never runs an instruction) in `jobs`, in order, through
/// `PROC_THREAD_ATTRIBUTE_JOB_LIST`; returns its process handle.
fn spawn_probe(jobs: &[HANDLE]) -> io::Result<OwnedHandle> {
    let mut sysdir = vec![0u16; 260];
    // SAFETY: `sysdir` is a writable buffer of its length.
    let n = unsafe { GetSystemDirectoryW(Some(&mut sysdir)) } as usize;
    if n == 0 || n >= sysdir.len() {
        return Err(io::Error::last_os_error());
    }
    let app = format!("{}\\cmd.exe", String::from_utf16_lossy(&sysdir[..n]));
    let app_w: Vec<u16> = app.encode_utf16().chain(std::iter::once(0)).collect();
    let mut cmd_w: Vec<u16> = "cmd.exe /c exit 0"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    let mut size = 0usize;
    // SAFETY: sizing probe with a null list.
    let _ = unsafe { InitializeProcThreadAttributeList(None, 1, None, &mut size) };
    let mut attr_buf = vec![0u64; size.div_ceil(8).max(1)];
    let list = LPPROC_THREAD_ATTRIBUTE_LIST(attr_buf.as_mut_ptr() as *mut c_void);
    // SAFETY: `attr_buf` holds `size` bytes, 8-aligned.
    unsafe { InitializeProcThreadAttributeList(Some(list), 1, None, &mut size) }
        .map_err(io::Error::other)?;
    let result = (|| -> io::Result<OwnedHandle> {
        // SAFETY: `jobs` outlives the CreateProcessW call below; the list was initialised.
        unsafe {
            UpdateProcThreadAttribute(
                list,
                0,
                PROC_THREAD_ATTRIBUTE_JOB_LIST as usize,
                Some(jobs.as_ptr() as *const c_void),
                std::mem::size_of_val(jobs),
                None,
                None,
            )
        }
        .map_err(io::Error::other)?;
        let mut si = STARTUPINFOEXW::default();
        si.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        si.lpAttributeList = list;
        let mut pi = PROCESS_INFORMATION::default();
        // SAFETY: all pointers are valid for the call; no handles are inherited.
        unsafe {
            CreateProcessW(
                PCWSTR(app_w.as_ptr()),
                Some(PWSTR(cmd_w.as_mut_ptr())),
                None,
                None,
                false,
                CREATE_SUSPENDED | CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT,
                None,
                PCWSTR::null(),
                &si.StartupInfo,
                &mut pi,
            )
        }
        .map_err(io::Error::other)?;
        // SAFETY: both handles were just returned to us; the thread handle is closed at once.
        unsafe {
            drop(from_win32(pi.hThread));
            Ok(from_win32(pi.hProcess))
        }
    })();
    // SAFETY: the list was initialised above and is deleted once.
    unsafe { DeleteProcThreadAttributeList(list) };
    result
}
