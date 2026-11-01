//! `wrap_client`: the agent side of WRAP v1 in Rust (PROTOCOL.md section 17).
//!
//! It speaks exactly the wire protocol, the host validation (5.6), the enrollment (5.10) and the
//! client rules (17.1, 17.4, 17.5, 17.7) of the `WrapClient` PowerShell module, so automation can
//! call `wrap-client.exe` (or this library) without PowerShell. Where 17.x is written in
//! PowerShell terms its intent is applied: tokio + tokio-rustls instead of a synchronous
//! `SslStream`, a background reader task instead of the reader runspace of 17.8, and a
//! `rustls::sign::SigningKey` over `NCryptSignHash` for certificates whose key lives in CNG.
//!
//! - [`trust`]: trust material and the 5.6 verifier;
//! - [`creds`]: the agent credential (CNG store or PEM files) and the rustls configuration;
//! - [`transport`]: listen, relay and wait (direct-dial) connections;
//! - [`conn`]: framing, the background reader and heartbeats;
//! - [`client`]: `hello`, retries, reconnect/resume, goodbye handling and the ten verbs;
//! - [`body`]: request bodies identical to the module's;
//! - [`enroll`]: pairing (5.10);
//! - [`session_file`], [`profile`]: state across invocations and the wizard's connection file.

#![warn(missing_docs)]

pub mod body;
pub mod client;
#[cfg(windows)]
pub mod cng;
pub mod codepage;
pub mod conn;
pub mod creds;
pub mod enroll;
pub mod error;
pub mod profile;
pub mod session_file;
pub mod sig;
pub mod transport;
pub mod trust;

pub use client::{Client, ClientOptions, ExecResult, HelloInfo, SessionState};
pub use conn::Connection;
pub use error::{ErrorKind, WrapError};

use std::sync::atomic::{AtomicU8, Ordering};

static VERBOSITY: AtomicU8 = AtomicU8::new(0);

/// Sets the diagnostic level: 0 quiet, 1 diagnostics (`-v`), 2 frame trace (`-vv`). Everything
/// goes to stderr.
pub fn set_verbosity(level: u8) {
    VERBOSITY.store(level, Ordering::Relaxed);
}

/// A diagnostic line on stderr at `-v`.
pub fn diag(msg: &str) {
    if VERBOSITY.load(Ordering::Relaxed) >= 1 {
        eprintln!("wrap-client: {msg}");
    }
}

/// A frame trace line on stderr at `-vv` (never bodies or payloads).
pub fn trace(msg: &str) {
    if VERBOSITY.load(Ordering::Relaxed) >= 2 {
        eprintln!("wrap-client: {msg}");
    }
}

/// The `hello.client` / `enroll.client` string.
pub fn client_id() -> String {
    format!("wrap-client/{} (Rust)", env!("CARGO_PKG_VERSION"))
}
