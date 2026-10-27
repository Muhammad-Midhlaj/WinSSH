//! SCM glue (INTERFACES.md, `win::service`; PROTOCOL.md 16.1, 16.10).
//!
//! [`run_dispatcher`] connects the process to the Service Control Manager through
//! `windows-service` and runs `body` on the SCM's service thread with a [`ServiceHandle`] (status
//! reporting) and a channel of [`Control`] requests. The control handler accepts `STOP` and
//! `PRESHUTDOWN` (`SERVICE_ACCEPT_PRESHUTDOWN`); `SHUTDOWN` is accepted instead only on a host
//! where the preshutdown accept is refused (the two accepts are mutually exclusive, and 16.10 keeps
//! `SHUTDOWN` as the fallback branch). The handler never blocks: it forwards with `try_send`.
//!
//! [`preshutdown_timeout_ms`] reads the effective preshutdown timeout at start so the drain can be
//! budgeted against it (16.10).

use std::ffi::OsString;
use std::io;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use parking_lot::Mutex;
use tokio::sync::mpsc;
use windows::core::PCWSTR;
use windows::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceConfig2W, SC_HANDLE,
    SC_MANAGER_CONNECT, SERVICE_CONFIG_PRESHUTDOWN_INFO, SERVICE_PRESHUTDOWN_INFO,
    SERVICE_QUERY_CONFIG,
};
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{
    self, ServiceControlHandlerResult, ServiceStatusHandle,
};
use windows_service::{define_windows_service, service_dispatcher};

/// The installed service name (PROTOCOL.md 16.1); also the default for [`preshutdown_timeout_ms`].
pub const SERVICE_NAME: &str = "wrapd";

/// Capacity of the control channel. Controls are idempotent requests to stop; extra ones beyond
/// this are dropped.
const CONTROL_CHANNEL_CAPACITY: usize = 8;

/// Wait hint reported with `SERVICE_START_PENDING` while start-up (self-tests, reconcile) runs.
const START_WAIT_HINT_MS: u64 = 30_000;

/// A control request from the SCM (PROTOCOL.md 16.10).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Control {
    /// `SERVICE_CONTROL_STOP`: the 20 000 ms drain.
    Stop,
    /// `SERVICE_CONTROL_SHUTDOWN`: the short fallback branch (no goodbye, no grace).
    Shutdown,
    /// `SERVICE_CONTROL_PRESHUTDOWN`: the drain, bounded by the effective preshutdown timeout.
    Preshutdown,
}

type Body = Box<dyn FnOnce(ServiceHandle, mpsc::Receiver<Control>) + Send + 'static>;

/// The body handed to `run_dispatcher`, taken by the service main exactly once.
static BODY: Mutex<Option<Body>> = Mutex::new(None);
/// The service name registered by `run_dispatcher`.
static NAME: OnceLock<String> = OnceLock::new();

/// Status reporting for the running service (PROTOCOL.md 16.10). Cheap to clone; usable from any
/// thread or task.
#[derive(Clone)]
pub struct ServiceHandle {
    status: ServiceStatusHandle,
    accept: ServiceControlAccept,
    stopped: Arc<AtomicU32>,
}

impl ServiceHandle {
    /// Reports `SERVICE_RUNNING`, accepting STOP and PRESHUTDOWN (or STOP and SHUTDOWN where the
    /// preshutdown accept is refused).
    pub fn running(&self) {
        self.set(
            ServiceState::Running,
            self.accept,
            ServiceExitCode::NO_ERROR,
            0,
            0,
        );
    }

    /// Reports `SERVICE_STOP_PENDING` with a checkpoint and wait hint; call at least every
    /// 2 000 ms during the drain with an increasing checkpoint (16.10 step 1).
    pub fn stop_pending(&self, checkpoint: u32, wait_hint_ms: u32) {
        self.set(
            ServiceState::StopPending,
            ServiceControlAccept::empty(),
            ServiceExitCode::NO_ERROR,
            checkpoint,
            wait_hint_ms,
        );
    }

    /// Reports `SERVICE_STOPPED` (16.10 step 8). After this the process may be terminated by the
    /// SCM at any time.
    pub fn stopped(&self) {
        self.stopped_with(ServiceExitCode::NO_ERROR);
    }

    /// Reports `SERVICE_STOPPED` with a service-specific exit code (startup failure, e.g. a fatal
    /// self-test), which makes the SCM apply the failure actions of 16.1.
    pub fn stopped_with_error(&self, service_specific: u32) {
        self.stopped_with(ServiceExitCode::ServiceSpecific(service_specific));
    }

    fn stopped_with(&self, code: ServiceExitCode) {
        self.stopped.store(1, Ordering::SeqCst);
        self.set(
            ServiceState::Stopped,
            ServiceControlAccept::empty(),
            code,
            0,
            0,
        );
    }

    fn set(
        &self,
        state: ServiceState,
        accept: ServiceControlAccept,
        exit_code: ServiceExitCode,
        checkpoint: u32,
        wait_hint_ms: u32,
    ) {
        let status = ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: accept,
            exit_code,
            checkpoint,
            wait_hint: Duration::from_millis(u64::from(wait_hint_ms)),
            process_id: None,
        };
        if let Err(e) = self.status.set_service_status(status) {
            tracing::error!(error = %e, ?state, "SetServiceStatus failed");
        }
    }
}

define_windows_service!(ffi_service_main, service_main);

/// Runs the SCM dispatcher for service `name`; blocks until the service has stopped
/// (PROTOCOL.md 16.1). `body` runs on the SCM's service thread once the control handler is
/// registered; it must report [`ServiceHandle::running`] when started and
/// [`ServiceHandle::stopped`] when done (reported automatically if it returns without doing so).
///
/// The INTERFACES.md sketch had no return value and an unbounded `F`; the body must be
/// `Send + 'static` (it crosses to the SCM thread) and a dispatcher failure — typically
/// `ERROR_FAILED_SERVICE_CONTROLLER_CONNECT` (1063) when started from a console — is returned.
///
/// # Errors
/// Returns an error if the dispatcher cannot connect to the SCM or was already started.
pub fn run_dispatcher<F>(name: &str, body: F) -> io::Result<()>
where
    F: FnOnce(ServiceHandle, mpsc::Receiver<Control>) + Send + 'static,
{
    if NAME.set(name.to_owned()).is_err() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "dispatcher already started",
        ));
    }
    *BODY.lock() = Some(Box::new(body));
    service_dispatcher::start(name, ffi_service_main).map_err(to_io)
}

/// The service main, called by the SCM on its own thread.
fn service_main(_arguments: Vec<OsString>) {
    let Some(body) = BODY.lock().take() else {
        return;
    };
    let name = NAME.get().map_or(SERVICE_NAME, String::as_str);
    let (tx, rx) = mpsc::channel(CONTROL_CHANNEL_CAPACITY);
    let handler = move |control: ServiceControl| -> ServiceControlHandlerResult {
        let mapped = match control {
            ServiceControl::Stop => Control::Stop,
            ServiceControl::Shutdown => Control::Shutdown,
            ServiceControl::Preshutdown => Control::Preshutdown,
            ServiceControl::Interrogate => return ServiceControlHandlerResult::NoError,
            _ => return ServiceControlHandlerResult::NotImplemented,
        };
        // Never block the SCM's handler thread; a full channel already holds a stop request.
        let _ = tx.try_send(mapped);
        ServiceControlHandlerResult::NoError
    };
    let status = match service_control_handler::register(name, handler) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(error = %e, "RegisterServiceCtrlHandlerExW failed");
            return;
        }
    };
    let accept = choose_accept(status);
    let handle = ServiceHandle {
        status,
        accept,
        stopped: Arc::new(AtomicU32::new(0)),
    };
    let stopped = Arc::clone(&handle.stopped);
    let fallback = handle.clone();
    body(handle, rx);
    if stopped.load(Ordering::SeqCst) == 0 {
        fallback.stopped();
    }
}

/// Reports `SERVICE_START_PENDING` with the preshutdown accept; if the SCM refuses it, falls back
/// to the shutdown accept (PROTOCOL.md 16.10, SERVICE_CONTROL_SHUTDOWN fallback).
fn choose_accept(status: ServiceStatusHandle) -> ServiceControlAccept {
    let start_pending = |accept: ServiceControlAccept| ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::StartPending,
        controls_accepted: accept,
        exit_code: ServiceExitCode::NO_ERROR,
        checkpoint: 1,
        wait_hint: Duration::from_millis(START_WAIT_HINT_MS),
        process_id: None,
    };
    let preferred = ServiceControlAccept::STOP | ServiceControlAccept::PRESHUTDOWN;
    match status.set_service_status(start_pending(preferred)) {
        Ok(()) => preferred,
        Err(e) => {
            tracing::warn!(error = %e, "preshutdown accept refused; falling back to SHUTDOWN");
            let fallback = ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN;
            let _ = status.set_service_status(start_pending(fallback));
            fallback
        }
    }
}

/// The effective preshutdown timeout of the service, read at start (PROTOCOL.md 16.10). Uses the
/// name given to [`run_dispatcher`], or [`SERVICE_NAME`].
///
/// # Errors
/// Returns an error if the SCM or the service cannot be opened or queried.
pub fn preshutdown_timeout_ms() -> io::Result<u32> {
    let name = NAME.get().map_or(SERVICE_NAME, String::as_str);
    let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: null machine/database names select the local active database.
    let scm = ScHandle(
        unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }
            .map_err(io::Error::other)?,
    );
    // SAFETY: `scm` is open; `wide` is NUL-terminated.
    let svc = ScHandle(
        unsafe { OpenServiceW(scm.0, PCWSTR(wide.as_ptr()), SERVICE_QUERY_CONFIG) }
            .map_err(io::Error::other)?,
    );
    let mut buf = [0u8; std::mem::size_of::<SERVICE_PRESHUTDOWN_INFO>()];
    let mut needed = 0u32;
    // SAFETY: `buf` is exactly the size of SERVICE_PRESHUTDOWN_INFO; `needed` is a valid pointer.
    unsafe {
        QueryServiceConfig2W(
            svc.0,
            SERVICE_CONFIG_PRESHUTDOWN_INFO,
            Some(&mut buf),
            &mut needed,
        )
    }
    .map_err(io::Error::other)?;
    // SAFETY: the buffer now holds a SERVICE_PRESHUTDOWN_INFO (a single u32).
    let info = unsafe { std::ptr::read_unaligned(buf.as_ptr() as *const SERVICE_PRESHUTDOWN_INFO) };
    Ok(info.dwPreshutdownTimeout)
}

/// An SCM handle closed on drop.
struct ScHandle(SC_HANDLE);

impl Drop for ScHandle {
    fn drop(&mut self) {
        // SAFETY: opened above; closed once.
        unsafe {
            let _ = CloseServiceHandle(self.0);
        }
    }
}

fn to_io(e: windows_service::Error) -> io::Error {
    match e {
        windows_service::Error::Winapi(io) => io,
        other => io::Error::other(other.to_string()),
    }
}
