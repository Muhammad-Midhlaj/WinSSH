//! Thread impersonation (INTERFACES.md, `win::impersonate`; PROTOCOL.md 16.4, normative).
//!
//! [`Guard`] brackets `ImpersonateLoggedOnUser` / `RevertToSelf` on one OS thread with RAII; it is
//! `!Send`, so it can never be held across an `.await` (that would let tokio migrate the task to a
//! thread still running as the service, or leak one session's token into another's I/O).
//! [`impersonated`] is the only sanctioned way to run impersonated work from async code: it moves
//! the closure onto a `spawn_blocking` thread, creates the guard there, and drops it — reverting —
//! before that thread returns.

use std::io;
use std::marker::PhantomData;
use std::sync::Arc;

use windows::Win32::Security::{ImpersonateLoggedOnUser, RevertToSelf};

use super::token::Token;

/// RAII impersonation on the current OS thread; reverts on drop (PROTOCOL.md 16.4).
///
/// Deliberately `!Send` (holds a thread-affine `PhantomData<*const ()>`) so the compiler forbids
/// carrying it across an `.await`.
pub struct Guard {
    _not_send: PhantomData<*const ()>,
}

/// Begins impersonating `token` on the calling thread (PROTOCOL.md 16.4).
///
/// The returned [`Guard`] reverts when dropped. The caller must not `.await` while it is alive;
/// use [`impersonated`] from async code.
///
/// # Errors
/// Returns an error if `ImpersonateLoggedOnUser` fails.
pub fn begin(token: &Token) -> io::Result<Guard> {
    // SAFETY: `token.raw()` is a valid token handle the caller owns; impersonation is undone by the
    // guard's `Drop` on this same thread.
    unsafe {
        ImpersonateLoggedOnUser(token.raw())?;
    }
    Ok(Guard { _not_send: PhantomData })
}

impl Drop for Guard {
    fn drop(&mut self) {
        // SAFETY: plain FFI; reverts the impersonation begun on this thread.
        let reverted = unsafe { RevertToSelf() };
        debug_assert!(
            reverted.is_ok(),
            "RevertToSelf failed while dropping the impersonation guard"
        );
    }
}

/// Runs `f` while impersonating `token`, on a dedicated blocking thread (PROTOCOL.md 16.4).
///
/// The guard is created and dropped inside the `spawn_blocking` closure, so impersonation begins
/// and ends on the same OS thread and no `.await` happens while it is in effect. A panic or join
/// failure is surfaced as the caller's error type via `From<io::Error>`.
pub async fn impersonated<T, E, F>(token: Arc<Token>, f: F) -> Result<T, E>
where
    F: FnOnce() -> Result<T, E> + Send + 'static,
    T: Send + 'static,
    E: Send + 'static + From<io::Error>,
{
    let joined = tokio::task::spawn_blocking(move || {
        let _guard = begin(&token).map_err(E::from)?;
        // `f` runs under impersonation; `_guard` drops (RevertToSelf) at the end of this scope,
        // before the thread returns the value.
        f()
    })
    .await;

    match joined {
        Ok(result) => result,
        Err(join_err) => Err(E::from(io::Error::other(format!(
            "impersonation task failed: {join_err}"
        )))),
    }
}
