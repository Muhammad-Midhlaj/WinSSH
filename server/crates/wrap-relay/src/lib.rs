//! `wrap-relay`: pairs outbound host and agent connections and splices them
//! (`docs/PROTOCOL.md` section 14). Module map: `server/ARCHITECTURE.md` section 4.
//!
//! | Module | Owns |
//! |---|---|
//! | [`config`] | `wrap-relay.toml` (16.14) |
//! | [`tls`] | outer TLS: client verifier over Hosts-CA + Agents-CA, CRLs, peer identity (14.1) |
//! | [`control`] | control connections: register, connect, seal, heartbeat, goodbye; `relay_open` (14.3) |
//! | [`pairing`] | registrations, pairing state machine, ACL use, rate and cap limits (14.5, 14.6) |
//! | [`splice`] | data connections: `relay_data`, `copy_bidirectional`, idle teardown (14.4, 14.5) |
//! | [`audit`] | hash-chained JSONL audit, `export-countersigns` (14.7) |
//! | [`countersign`] | per-host regression refusal and the ECDSA P-256 countersignature (14.7) |
//! | [`acl`] | the pairing ACL file (14.6) |
//! | [`server`] | start-up, accept loop, deadlines, reloads, shutdown |
//!
//! The binary (`src/main.rs`) is a thin clap front end over [`server::run`] and
//! [`audit::countersigns_for`].

pub mod acl;
pub mod audit;
pub mod config;
pub mod control;
pub mod countersign;
pub mod pairing;
pub mod server;
pub mod splice;
pub mod tls;
pub mod wire;

pub use server::{run, start, start_with, RelayHandle, RelayState, StartError};
