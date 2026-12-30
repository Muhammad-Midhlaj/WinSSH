//! `wrapd`: the WRAP host service.
//!
//! Module map: `server/ARCHITECTURE.md` section 3; interfaces: `server/INTERFACES.md`;
//! protocol: `docs/PROTOCOL.md`.
//!
//! The platform-independent modules build and test on every platform (so the Linux container of
//! `scripts/cargo-linux.sh` can run their unit tests); everything that touches Win32 is behind
//! `cfg(windows)`.

pub mod access;
pub mod audit;
pub mod cert;
pub mod config;
pub mod enroll;
pub mod identity;
pub mod ledger;
pub mod output;
pub mod pathrules;
pub mod policy;
pub mod tls;

#[cfg(windows)]
pub mod app;
#[cfg(windows)]
pub mod audit_note;
#[cfg(windows)]
pub mod authz;
#[cfg(windows)]
pub mod install;
#[cfg(windows)]
pub mod relay_countersign;
#[cfg(windows)]
pub mod scratch;
#[cfg(windows)]
pub mod session;
#[cfg(windows)]
pub mod setup;
#[cfg(windows)]
pub mod transport;
#[cfg(windows)]
pub mod verbs;
#[cfg(windows)]
pub mod win;
