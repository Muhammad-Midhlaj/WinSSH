//! Job Objects and the completion port (PROTOCOL.md 12.1–12.4; INTERFACES.md `win::job`).
//!
//! A **session job** carries every limit of 12.1 (`KILL_ON_JOB_CLOSE`, `DIE_ON_UNHANDLED_EXCEPTION`,
//! active-process, memory and CPU-time limits, a hard CPU-rate cap, `POST_AT_END_OF_JOB`); an
//! **execute job** nested inside it carries only `KILL_ON_JOB_CLOSE` and the active-process limit
//! (12.2). Both are unnamed, non-inheritable, and owned solely by `wrapd` so that
//! `KILL_ON_JOB_CLOSE` reaps (12.1, 16.5). Breakaway flags are never set.
//!
//! One [`CompletionPort`] per host is associated with every job before its first process is
//! created; a dedicated OS thread (the pump) turns `GetQueuedCompletionStatus` messages into
//! `(key, JobMessage)` pairs on a tokio channel (12.1). Delivery is best-effort by design, so
//! every consumer keeps the fallbacks of the 12.1 table.

use std::ffi::c_void;
use std::io;
use std::mem::{offset_of, size_of};
use std::ptr;
use std::slice;
use std::sync::Arc;
use std::thread;

use tokio::sync::mpsc;
use windows::core::{BOOL, PCWSTR};
use windows::Win32::Foundation::{ERROR_MORE_DATA, HANDLE, INVALID_HANDLE_VALUE};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, IsProcessInJob,
    JobObjectAssociateCompletionPortInformation, JobObjectBasicProcessIdList,
    JobObjectCpuRateControlInformation, JobObjectEndOfJobTimeInformation,
    JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
    TerminateJobObject, JOBOBJECTINFOCLASS, JOBOBJECT_ASSOCIATE_COMPLETION_PORT,
    JOBOBJECT_BASIC_PROCESS_ID_LIST, JOBOBJECT_CPU_RATE_CONTROL_INFORMATION,
    JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0, JOBOBJECT_END_OF_JOB_TIME_INFORMATION,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_CPU_RATE_CONTROL_ENABLE,
    JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_JOB_MEMORY,
    JOB_OBJECT_LIMIT_JOB_TIME, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
    JOB_OBJECT_LIMIT_PROCESS_TIME, JOB_OBJECT_POST_AT_END_OF_JOB,
};
use windows::Win32::System::SystemServices::{
    JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS, JOB_OBJECT_MSG_ACTIVE_PROCESS_LIMIT,
    JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO, JOB_OBJECT_MSG_END_OF_JOB_TIME,
    JOB_OBJECT_MSG_END_OF_PROCESS_TIME, JOB_OBJECT_MSG_EXIT_PROCESS,
    JOB_OBJECT_MSG_JOB_MEMORY_LIMIT, JOB_OBJECT_MSG_NEW_PROCESS,
    JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT,
};
use windows::Win32::System::Threading::INFINITE;
use windows::Win32::System::IO::{
    CreateIoCompletionPort, GetQueuedCompletionStatus, PostQueuedCompletionStatus, OVERLAPPED,
};
use wrap_proto::limits;

use crate::win::handle::{from_win32, HandleExt, OwnedHandle};

/// The exit code of every host-initiated termination (`TerminateJobObject` / `TerminateProcess`):
/// `0xC000013A`, `STATUS_CONTROL_C_EXIT` (9.2 `exit_code`, 9.8, 12.1).
pub const TERMINATE_EXIT_CODE: u32 = 0xC000_013A;

/// Completion key reserved for the pump's stop message ([`CompletionPort::stop`]). Callers never
/// associate a job with this key.
pub const STOP_KEY: u64 = u64::MAX;

/// Session job limits (12.1). Every default is the table-18 value from `wrap_proto::limits`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JobLimits {
    /// `JOB_OBJECT_LIMIT_ACTIVE_PROCESS` (`limits.max_processes`).
    pub max_processes: u32,
    /// `JOB_OBJECT_LIMIT_PROCESS_MEMORY` in bytes (`limits.process_memory_bytes`).
    pub process_memory: u64,
    /// `JOB_OBJECT_LIMIT_JOB_MEMORY` in bytes (`limits.job_memory_bytes`).
    pub job_memory: u64,
    /// `JOB_OBJECT_LIMIT_PROCESS_TIME` in ms of user CPU (`limits.process_cpu_time_ms`).
    pub process_cpu_ms: u64,
    /// `JOB_OBJECT_LIMIT_JOB_TIME` in ms of user CPU (`limits.job_cpu_time_ms`).
    pub job_cpu_ms: u64,
    /// Hard CPU cap as a percentage of the whole system (`limits.cpu_percent`); `CpuRate` is
    /// `cpu_percent * 100`.
    pub cpu_percent: u32,
}

impl Default for JobLimits {
    fn default() -> Self {
        JobLimits {
            max_processes: limits::MAX_PROCESSES,
            process_memory: limits::PROCESS_MEMORY_BYTES,
            job_memory: limits::JOB_MEMORY_BYTES,
            process_cpu_ms: limits::PROCESS_CPU_TIME_MS,
            job_cpu_ms: limits::JOB_CPU_TIME_MS,
            cpu_percent: limits::CPU_PERCENT,
        }
    }
}

/// An unnamed Job Object owned by this process (12.1, 12.2). Dropping the handle with
/// `KILL_ON_JOB_CLOSE` set terminates every member.
#[derive(Debug)]
pub struct JobObject(OwnedHandle);

impl JobObject {
    /// `CreateJobObjectW(NULL, NULL)`: unnamed, non-inheritable (12.1).
    fn create() -> io::Result<JobObject> {
        // SAFETY: no security attributes (the handle is non-inheritable with a default DACL)
        // and no name; the returned handle is ours.
        let h = unsafe { CreateJobObjectW(None, PCWSTR::null()) }.map_err(to_io)?;
        // SAFETY: a handle just returned by `CreateJobObjectW`.
        Ok(JobObject(unsafe { from_win32(h) }))
    }

    /// `SetInformationJobObject` for a plain information struct.
    fn set_info<T>(&self, class: JOBOBJECTINFOCLASS, info: &T) -> io::Result<()> {
        // SAFETY: `info` is a valid, fully initialised struct of the class's expected type and
        // size for the duration of the call.
        unsafe {
            SetInformationJobObject(
                self.raw(),
                class,
                (info as *const T).cast::<c_void>(),
                size_of::<T>() as u32,
            )
        }
        .map_err(to_io)
    }

    /// Creates the session job of 12.1 with every limit of the table, the hard CPU-rate cap and
    /// `JOB_OBJECT_POST_AT_END_OF_JOB` (so an exhausted `PerJobUserTimeLimit` posts
    /// `END_OF_JOB_TIME` instead of silently terminating the session).
    pub fn new_session(l: &JobLimits) -> io::Result<JobObject> {
        let job = Self::create()?;

        let mut ext = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        ext.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
            | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            | JOB_OBJECT_LIMIT_PROCESS_MEMORY
            | JOB_OBJECT_LIMIT_JOB_MEMORY
            | JOB_OBJECT_LIMIT_PROCESS_TIME
            | JOB_OBJECT_LIMIT_JOB_TIME;
        ext.BasicLimitInformation.ActiveProcessLimit = l.max_processes;
        ext.BasicLimitInformation.PerProcessUserTimeLimit = ms_to_100ns(l.process_cpu_ms);
        ext.BasicLimitInformation.PerJobUserTimeLimit = ms_to_100ns(l.job_cpu_ms);
        ext.ProcessMemoryLimit = usize::try_from(l.process_memory).unwrap_or(usize::MAX);
        ext.JobMemoryLimit = usize::try_from(l.job_memory).unwrap_or(usize::MAX);
        job.set_info(JobObjectExtendedLimitInformation, &ext)?;

        let cpu = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION {
            ControlFlags: JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
            Anonymous: JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0 {
                CpuRate: cpu_rate(l.cpu_percent),
            },
        };
        job.set_info(JobObjectCpuRateControlInformation, &cpu)?;

        let eoj = JOBOBJECT_END_OF_JOB_TIME_INFORMATION {
            EndOfJobTimeAction: JOB_OBJECT_POST_AT_END_OF_JOB,
        };
        job.set_info(JobObjectEndOfJobTimeInformation, &eoj)?;
        Ok(job)
    }

    /// Creates the per-execute nested job of 12.2: `KILL_ON_JOB_CLOSE` and an active-process
    /// limit equal to the session's (so `ACTIVE_PROCESS_LIMIT` arrives under the execute key).
    pub fn new_execute(max_processes: u32) -> io::Result<JobObject> {
        let job = Self::create()?;
        let mut ext = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        ext.BasicLimitInformation.LimitFlags =
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        ext.BasicLimitInformation.ActiveProcessLimit = max_processes;
        job.set_info(JobObjectExtendedLimitInformation, &ext)?;
        Ok(job)
    }

    /// `TerminateJobObject`: tree termination of an execute (9.2 timeout, 9.8 `job_id`, 12.1
    /// memory-limit messages) or of a session's jobs at close (8.6).
    pub fn terminate(&self, exit_code: u32) -> io::Result<()> {
        // SAFETY: plain call on our own job handle.
        unsafe { TerminateJobObject(self.raw(), exit_code) }.map_err(to_io)
    }

    /// `AssignProcessToJobObject` (the 12.3 fallback path; parent job first).
    pub fn assign(&self, process: HANDLE) -> io::Result<()> {
        // SAFETY: both handles are valid for the call; the caller owns the process handle.
        unsafe { AssignProcessToJobObject(self.raw(), process) }.map_err(to_io)
    }

    /// The members' pids (`JobObjectBasicProcessIdList`, 9.7 `scope:"session"`, 9.8 descendants).
    pub fn pids(&self) -> io::Result<Vec<u32>> {
        let header = offset_of!(JOBOBJECT_BASIC_PROCESS_ID_LIST, ProcessIdList);
        let mut capacity = 64usize;
        for _ in 0..16 {
            let bytes = header + capacity * size_of::<usize>();
            let mut buf = vec![0u64; bytes.div_ceil(size_of::<u64>())];
            let mut returned = 0u32;
            // SAFETY: `buf` is at least `bytes` long and 8-byte aligned, which satisfies the
            // struct's alignment; `returned` is a valid out-pointer.
            let r = unsafe {
                QueryInformationJobObject(
                    Some(self.raw()),
                    JobObjectBasicProcessIdList,
                    buf.as_mut_ptr().cast::<c_void>(),
                    bytes as u32,
                    Some(&mut returned),
                )
            };
            let more = match r {
                Ok(()) => false,
                Err(e) if win32_code(&e) == ERROR_MORE_DATA.0 => true,
                Err(e) => return Err(to_io(e)),
            };
            let base = buf.as_ptr().cast::<u8>();
            // SAFETY: the kernel filled at least the two header counters; both reads stay
            // inside `buf`.
            let (assigned, listed) = unsafe {
                let p = base.cast::<JOBOBJECT_BASIC_PROCESS_ID_LIST>();
                (
                    (*p).NumberOfAssignedProcesses as usize,
                    (*p).NumberOfProcessIdsInList as usize,
                )
            };
            if !more && listed <= capacity {
                // SAFETY: `listed` entries of `usize` start at `header` and lie within `buf`.
                let ids =
                    unsafe { slice::from_raw_parts(base.add(header).cast::<usize>(), listed) };
                return Ok(ids.iter().map(|&id| id as u32).collect());
            }
            capacity = assigned.max(capacity * 2).max(listed + 1);
        }
        Err(io::Error::other("job process list keeps growing"))
    }

    /// `IsProcessInJob(process, job)` (9.7 `in_session`/`job_id`, 12.1 pid-to-execute mapping).
    pub fn contains(&self, process: HANDLE) -> io::Result<bool> {
        let mut result = BOOL(0);
        // SAFETY: both handles are valid for the call; `result` is a valid out-pointer.
        unsafe { IsProcessInJob(process, Some(self.raw()), &mut result) }.map_err(to_io)?;
        Ok(result.as_bool())
    }

    /// The raw job handle (for `PROC_THREAD_ATTRIBUTE_JOB_LIST`, 12.3).
    pub fn raw(&self) -> HANDLE {
        self.0.as_win32()
    }
}

/// A completion-port message decoded from `GetQueuedCompletionStatus` (12.1 table).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobMessage {
    /// `JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO`: the job's tree has fully exited.
    ActiveProcessZero,
    /// `JOB_OBJECT_MSG_END_OF_JOB_TIME`: `PerJobUserTimeLimit` exhausted; nothing terminated yet
    /// because of `POST_AT_END_OF_JOB`.
    EndOfJobTime,
    /// `JOB_OBJECT_MSG_END_OF_PROCESS_TIME`: the kernel terminated `pid` for exceeding
    /// `PerProcessUserTimeLimit`.
    EndOfProcessTime { pid: u32 },
    /// `JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT`: advisory; `pid` was **not** terminated.
    ProcessMemoryLimit { pid: u32 },
    /// `JOB_OBJECT_MSG_JOB_MEMORY_LIMIT`: advisory; `pid` was **not** terminated.
    JobMemoryLimit { pid: u32 },
    /// `JOB_OBJECT_MSG_ACTIVE_PROCESS_LIMIT`: a new child was refused (no pid).
    ActiveProcessLimit,
    /// `JOB_OBJECT_MSG_NEW_PROCESS`.
    NewProcess { pid: u32 },
    /// `JOB_OBJECT_MSG_EXIT_PROCESS`.
    ExitProcess { pid: u32 },
    /// `JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS`.
    AbnormalExit { pid: u32 },
    /// Any other message id.
    Other(u32),
}

impl JobMessage {
    /// Decodes `(lpNumberOfBytesTransferred, lpOverlapped)` of a job message (12.1: the
    /// overlapped pointer carries the pid where one applies).
    pub fn decode(msg: u32, pid: u32) -> JobMessage {
        match msg {
            JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO => JobMessage::ActiveProcessZero,
            JOB_OBJECT_MSG_END_OF_JOB_TIME => JobMessage::EndOfJobTime,
            JOB_OBJECT_MSG_END_OF_PROCESS_TIME => JobMessage::EndOfProcessTime { pid },
            JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT => JobMessage::ProcessMemoryLimit { pid },
            JOB_OBJECT_MSG_JOB_MEMORY_LIMIT => JobMessage::JobMemoryLimit { pid },
            JOB_OBJECT_MSG_ACTIVE_PROCESS_LIMIT => JobMessage::ActiveProcessLimit,
            JOB_OBJECT_MSG_NEW_PROCESS => JobMessage::NewProcess { pid },
            JOB_OBJECT_MSG_EXIT_PROCESS => JobMessage::ExitProcess { pid },
            JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS => JobMessage::AbnormalExit { pid },
            other => JobMessage::Other(other),
        }
    }
}

/// The host's one I/O completion port for job messages (12.1).
#[derive(Debug)]
pub struct CompletionPort(OwnedHandle);

impl CompletionPort {
    /// `CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1)`: a port with no file handle,
    /// drained by exactly one pump thread.
    pub fn new() -> io::Result<Arc<CompletionPort>> {
        // SAFETY: creating a bare port; the returned handle is ours and non-inheritable.
        let h =
            unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, None, 0, 1) }.map_err(to_io)?;
        // SAFETY: a handle just returned by `CreateIoCompletionPort`.
        Ok(Arc::new(CompletionPort(unsafe { from_win32(h) })))
    }

    /// Associates `job` with this port under `key` (`JobObjectAssociateCompletionPortInformation`).
    /// Must run before the first process is created in the job (12.1); `key` must not be
    /// [`STOP_KEY`].
    pub fn associate(&self, job: &JobObject, key: u64) -> io::Result<()> {
        if key == STOP_KEY {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "completion key is reserved",
            ));
        }
        let info = JOBOBJECT_ASSOCIATE_COMPLETION_PORT {
            CompletionKey: key as usize as *mut c_void,
            CompletionPort: self.raw(),
        };
        job.set_info(JobObjectAssociateCompletionPortInformation, &info)
    }

    /// Starts the pump: a dedicated OS thread that blocks in `GetQueuedCompletionStatus` and
    /// forwards every message as `(key, message)` on `tx` (12.1). The thread ends when `tx`'s
    /// receiver is dropped, when [`CompletionPort::stop`] is called, or when the port is closed.
    pub fn start_pump(self: &Arc<Self>, tx: mpsc::UnboundedSender<(u64, JobMessage)>) {
        let port = Arc::clone(self);
        let spawned = thread::Builder::new()
            .name("wrap-jobport".to_string())
            .spawn(move || pump(port, tx));
        if let Err(e) = spawned {
            tracing::error!(error = %e, "cannot start the job completion-port pump thread");
        }
    }

    /// Posts the reserved stop message so the pump thread exits (16.10 shutdown).
    pub fn stop(&self) -> io::Result<()> {
        // SAFETY: plain call on our own port handle; no overlapped structure is attached.
        unsafe { PostQueuedCompletionStatus(self.raw(), 0, STOP_KEY as usize, None) }.map_err(to_io)
    }

    /// The raw port handle.
    pub fn raw(&self) -> HANDLE {
        self.0.as_win32()
    }
}

/// The pump loop (12.1): one `GetQueuedCompletionStatus` per message.
fn pump(port: Arc<CompletionPort>, tx: mpsc::UnboundedSender<(u64, JobMessage)>) {
    loop {
        let mut msg = 0u32;
        let mut key = 0usize;
        let mut overlapped: *mut OVERLAPPED = ptr::null_mut();
        // SAFETY: all three out-pointers are valid for the call; the port handle is kept alive
        // by the `Arc` this thread holds.
        let r = unsafe {
            GetQueuedCompletionStatus(port.raw(), &mut msg, &mut key, &mut overlapped, INFINITE)
        };
        if let Err(e) = r {
            if overlapped.is_null() {
                // The port was closed or the wait was abandoned: nothing more will arrive.
                tracing::debug!(error = %e, "job completion port pump exiting");
                return;
            }
            // A failed I/O completion packet; job messages never carry one.
            continue;
        }
        let key = key as u64;
        if key == STOP_KEY {
            return;
        }
        // 12.1: for pid-carrying messages `lpOverlapped` is the pid, not a pointer.
        let message = JobMessage::decode(msg, overlapped as usize as u32);
        if tx.send((key, message)).is_err() {
            return;
        }
    }
}

/// Milliseconds to the 100 ns units of `PerProcessUserTimeLimit` / `PerJobUserTimeLimit`.
fn ms_to_100ns(ms: u64) -> i64 {
    i64::try_from(ms).unwrap_or(i64::MAX).saturating_mul(10_000)
}

/// `CpuRate` of `JOBOBJECT_CPU_RATE_CONTROL_INFORMATION`: hundredths of a percent of the whole
/// system's CPU (12.1). The valid range is 1..=10000.
fn cpu_rate(cpu_percent: u32) -> u32 {
    cpu_percent.clamp(1, 100) * 100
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

    #[test]
    fn defaults_come_from_table_18() {
        let l = JobLimits::default();
        assert_eq!(l.max_processes, limits::MAX_PROCESSES);
        assert_eq!(l.process_memory, limits::PROCESS_MEMORY_BYTES);
        assert_eq!(l.job_memory, limits::JOB_MEMORY_BYTES);
        assert_eq!(l.process_cpu_ms, limits::PROCESS_CPU_TIME_MS);
        assert_eq!(l.job_cpu_ms, limits::JOB_CPU_TIME_MS);
        assert_eq!(l.cpu_percent, limits::CPU_PERCENT);
    }

    #[test]
    fn cpu_rate_is_hundredths_of_a_percent() {
        assert_eq!(
            cpu_rate(50),
            5_000,
            "12.1: the default 50 gives CpuRate 5000"
        );
        assert_eq!(cpu_rate(100), 10_000);
        assert_eq!(cpu_rate(0), 100, "clamped into the valid range");
        assert_eq!(cpu_rate(1_000), 10_000);
    }

    #[test]
    fn time_limits_are_100ns_units() {
        assert_eq!(ms_to_100ns(1), 10_000);
        assert_eq!(ms_to_100ns(limits::PROCESS_CPU_TIME_MS), 36_000_000_000);
        assert_eq!(ms_to_100ns(u64::MAX), i64::MAX);
    }

    #[test]
    fn messages_decode_per_12_1() {
        assert_eq!(JobMessage::decode(4, 0), JobMessage::ActiveProcessZero);
        assert_eq!(JobMessage::decode(1, 0), JobMessage::EndOfJobTime);
        assert_eq!(
            JobMessage::decode(2, 77),
            JobMessage::EndOfProcessTime { pid: 77 }
        );
        assert_eq!(
            JobMessage::decode(9, 77),
            JobMessage::ProcessMemoryLimit { pid: 77 }
        );
        assert_eq!(
            JobMessage::decode(10, 77),
            JobMessage::JobMemoryLimit { pid: 77 }
        );
        assert_eq!(JobMessage::decode(3, 0), JobMessage::ActiveProcessLimit);
        assert_eq!(JobMessage::decode(6, 5), JobMessage::NewProcess { pid: 5 });
        assert_eq!(JobMessage::decode(7, 5), JobMessage::ExitProcess { pid: 5 });
        assert_eq!(
            JobMessage::decode(8, 5),
            JobMessage::AbnormalExit { pid: 5 }
        );
        assert_eq!(JobMessage::decode(11, 0), JobMessage::Other(11));
    }

    #[cfg(windows)]
    #[test]
    fn session_and_execute_jobs_configure_without_error() {
        let session = JobObject::new_session(&JobLimits::default()).expect("session job");
        let exec = JobObject::new_execute(limits::MAX_PROCESSES).expect("execute job");
        assert!(session.pids().unwrap().is_empty());
        assert!(exec.pids().unwrap().is_empty());
        let me = crate::win::process::open_limited(std::process::id(), false).unwrap();
        assert!(!session.contains(me.as_win32()).unwrap());
        assert!(!crate::win::handle::is_inheritable(session.raw()).unwrap());
    }

    #[cfg(windows)]
    #[test]
    fn completion_port_pump_delivers_and_stops() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let port = CompletionPort::new().expect("port");
        let job = JobObject::new_execute(limits::MAX_PROCESSES).expect("job");
        port.associate(&job, 42).expect("associate");
        assert!(port.associate(&job, STOP_KEY).is_err());
        let (tx, mut rx) = mpsc::unbounded_channel();
        port.start_pump(tx);
        // A synthetic message: the pump decodes whatever the port delivers.
        // SAFETY: test-only post with no overlapped structure.
        unsafe {
            PostQueuedCompletionStatus(port.raw(), JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO, 42, None)
        }
        .unwrap();
        let got = rt.block_on(rx.recv()).expect("message");
        assert_eq!(got, (42, JobMessage::ActiveProcessZero));
        port.stop().unwrap();
        assert!(
            rt.block_on(rx.recv()).is_none(),
            "the pump dropped the sender after stop"
        );
    }
}
