//! redb schema of the ledger (`ARCHITECTURE.md` section 3 "Ledger schema", `docs/PROTOCOL.md`
//! 10.2).
//!
//! Four tables carry the documented schema; a fifth, `chunks`, is an index from a `write_id` to
//! the request ids of its chunk entries so that a transfer discard (9.6, 10.7) touches only the
//! entries of that transfer instead of scanning a principal's whole history.

use std::str::FromStr;

use redb::TableDefinition;
use serde::{Deserialize, Serialize};
use wrap_proto::ids::{RequestId, Sid};
use wrap_proto::uri::WrapUri;

/// `entries`: `principal_uri + "\0" + request_id` → JSON of [`super::Entry`] (10.2).
pub(super) const ENTRIES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("entries");
/// `by_time`: `(received_at, entry key)` → `()`: the sweep order of the TTL GC (10.6).
pub(super) const BY_TIME: TableDefinition<(i64, &[u8]), ()> = TableDefinition::new("by_time");
/// `writes`: `principal_uri + "\0" + write_id` → JSON of [`WriteRow`] (9.6, 10.7).
pub(super) const WRITES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("writes");
/// `chunks`: `principal_uri + "\0" + write_id + "\0" + request_id` → `()`: the chunk entries
/// grouped under one `write_id` (9.6).
pub(super) const CHUNKS: TableDefinition<&[u8], ()> = TableDefinition::new("chunks");
/// `meta`: `schema_version` and `last_clean_stop` (ARCHITECTURE.md "Ledger schema").
pub(super) const META: TableDefinition<&str, &str> = TableDefinition::new("meta");

/// The separator byte of composite keys.
pub(super) const SEP: u8 = 0;
/// `meta` key of the schema version.
pub(super) const META_SCHEMA_VERSION: &str = "schema_version";
/// `meta` key of the clean-stop flag written by [`super::Ledger::set_clean_stop`].
pub(super) const META_LAST_CLEAN_STOP: &str = "last_clean_stop";
/// The schema version this build writes and accepts.
pub(super) const SCHEMA_VERSION: &str = "1";
/// Name of the database file under the ledger directory (10.2, ARCHITECTURE.md "Persistence layout").
pub(super) const DB_FILE: &str = "wrap.redb";

/// One row of the `writes` table: the host state of a `write_id` that must survive a crash so
/// that the startup pass can discard the transfer and delete its temporary file (9.6, 10.7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct WriteRow {
    /// The session that opened the transfer (a transfer is bound to its session, 9.6).
    pub sid: Sid,
    /// The temporary file recorded on the first chunk (9.6 "Cleanup").
    pub temp_path: String,
    /// Whether the `final` chunk committed the target.
    pub committed: bool,
    /// Host clock when the transfer was opened; the row expires with the ledger TTL (10.6).
    pub opened_at: i64,
}

/// Key of the `entries` and `by_time` tables (10.2).
pub(super) fn entry_key(principal: &WrapUri, id: RequestId) -> Vec<u8> {
    let mut key = principal.to_string().into_bytes();
    key.push(SEP);
    key.extend_from_slice(id.to_string().as_bytes());
    key
}

/// Key of the `writes` table.
pub(super) fn write_key(principal: &WrapUri, write_id: RequestId) -> Vec<u8> {
    entry_key(principal, write_id)
}

/// Prefix of every `chunks` key of one transfer.
pub(super) fn chunk_prefix(principal: &WrapUri, write_id: RequestId) -> Vec<u8> {
    let mut key = write_key(principal, write_id);
    key.push(SEP);
    key
}

/// Key of the `chunks` table.
pub(super) fn chunk_key(principal: &WrapUri, write_id: RequestId, id: RequestId) -> Vec<u8> {
    let mut key = chunk_prefix(principal, write_id);
    key.extend_from_slice(id.to_string().as_bytes());
    key
}

/// Splits a `principal + "\0" + id` key back into its parts; `None` for a malformed key.
pub(super) fn parse_pair_key(key: &[u8]) -> Option<(WrapUri, RequestId)> {
    let sep = key.iter().position(|b| *b == SEP)?;
    let principal = WrapUri::from_str(std::str::from_utf8(&key[..sep]).ok()?).ok()?;
    let id = RequestId::from_str(std::str::from_utf8(&key[sep + 1..]).ok()?).ok()?;
    Some((principal, id))
}

/// The request id at the end of a `chunks` key (the part after the second separator).
pub(super) fn parse_chunk_key(key: &[u8]) -> Option<RequestId> {
    let last_sep = key.iter().rposition(|b| *b == SEP)?;
    RequestId::from_str(std::str::from_utf8(&key[last_sep + 1..]).ok()?).ok()
}
