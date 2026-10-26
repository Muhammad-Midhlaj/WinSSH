//! Small identity types shared by every module (INTERFACES.md, `identity`).

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use wrap_proto::messages::ServiceProfile;
use wrap_proto::uri::WrapUri;

/// The authenticated agent identity: the SAN URI is the principal (PROTOCOL.md 2, 5.5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Principal {
    pub uri: WrapUri,
    /// Lowercase hex SHA-256 of the DER certificate (PROTOCOL.md 5.4). Audit only; never a key.
    pub fp: String,
    /// RFC 4514 subject string of the leaf.
    pub subject: String,
}

/// Where a connection came from, as recorded in audit `peer` objects (PROTOCOL.md 15.5).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerInfo {
    pub ip: String,
    pub port: u16,
    pub relay_id: Option<String>,
    pub relay_peer: Option<String>,
}

/// This host's own identity, taken from the host certificate's SAN URI (PROTOCOL.md 5.2, 16.14).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostIdentity {
    pub uri: WrapUri,
    pub fp: String,
    pub name: String,
}

/// How the process was started (ARCHITECTURE.md "Run modes").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunMode {
    /// Under the Service Control Manager.
    Service,
    /// `wrapd run`: console mode, same code path, Ctrl-C is STOP.
    Console,
    /// `wrapd run --dev`: console mode under an ordinary account with `virtual` profile semantics.
    Dev,
}

/// Process-wide facts every module may need.
#[derive(Clone, Debug)]
pub struct RunContext {
    pub profile: ServiceProfile,
    pub mode: RunMode,
    pub data_dir: PathBuf,
}
