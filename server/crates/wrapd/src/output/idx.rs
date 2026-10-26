//! The `.idx` event index of the retention store (`docs/PROTOCOL.md` 11.7).
//!
//! The spec leaves the record format implementation-defined and requires only that a replay
//! carries the same `seq` numbers and event boundaries as the original delivery (11.2). The
//! format here is a 24-byte header (`WRAPIDX1`, the job's code page, the per-channel cap) followed
//! by fixed 32-byte little-endian records `(channel, seq, offset, length)`: `offset` and `length`
//! locate the retained bytes of the event in the channel's file. An event whose bytes fell beyond
//! `max_output_bytes` is still recorded (with the retained length, possibly 0) so that
//! `last_seq` can be reproduced; a trailing partial record (a crash mid-write) is ignored.

use wrap_proto::messages::Channel;

use super::OutputError;

/// File magic and format version.
pub(super) const MAGIC: [u8; 8] = *b"WRAPIDX1";
/// Header length in bytes: magic, code page (u32), reserved (u32), cap (u64).
pub(super) const HEADER_LEN: usize = 24;
/// Record length in bytes: channel (u8), reserved (7), seq (u64), offset (u64), length (u64).
pub(super) const RECORD_LEN: usize = 32;

/// The per-job header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct IdxHeader {
    /// The code page every `output` event of the job carries (11.5).
    pub codepage: u32,
    /// `max_output_bytes` of the job: the per-channel cap of the retained files (11.6).
    pub max_output_bytes: u64,
}

/// One `output` event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct IdxRecord {
    /// The channel.
    pub channel: Channel,
    /// Per-channel `seq` from 1 (11.2).
    pub seq: u64,
    /// Offset of the retained bytes in the channel file.
    pub offset: u64,
    /// Retained length; less than the event's payload when the cap was crossed, 0 beyond it.
    pub length: u64,
}

fn channel_byte(ch: Channel) -> u8 {
    match ch {
        Channel::Stdout => 0,
        Channel::Stderr => 1,
    }
}

fn channel_from(b: u8) -> Option<Channel> {
    match b {
        0 => Some(Channel::Stdout),
        1 => Some(Channel::Stderr),
        _ => None,
    }
}

impl IdxHeader {
    /// The header bytes.
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[..8].copy_from_slice(&MAGIC);
        out[8..12].copy_from_slice(&self.codepage.to_le_bytes());
        out[16..24].copy_from_slice(&self.max_output_bytes.to_le_bytes());
        out
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < HEADER_LEN || bytes[..8] != MAGIC {
            return None;
        }
        let codepage = u32::from_le_bytes(bytes[8..12].try_into().ok()?);
        let max_output_bytes = u64::from_le_bytes(bytes[16..24].try_into().ok()?);
        Some(IdxHeader {
            codepage,
            max_output_bytes,
        })
    }
}

impl IdxRecord {
    /// The record bytes.
    pub fn encode(&self) -> [u8; RECORD_LEN] {
        let mut out = [0u8; RECORD_LEN];
        out[0] = channel_byte(self.channel);
        out[8..16].copy_from_slice(&self.seq.to_le_bytes());
        out[16..24].copy_from_slice(&self.offset.to_le_bytes());
        out[24..32].copy_from_slice(&self.length.to_le_bytes());
        out
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < RECORD_LEN {
            return None;
        }
        Some(IdxRecord {
            channel: channel_from(bytes[0])?,
            seq: u64::from_le_bytes(bytes[8..16].try_into().ok()?),
            offset: u64::from_le_bytes(bytes[16..24].try_into().ok()?),
            length: u64::from_le_bytes(bytes[24..32].try_into().ok()?),
        })
    }
}

/// Parses a whole `.idx` file. A trailing partial record is dropped; a record with an unknown
/// channel byte is corruption.
pub(super) fn parse(
    path: &std::path::Path,
    bytes: &[u8],
) -> Result<(IdxHeader, Vec<IdxRecord>), OutputError> {
    let header = IdxHeader::decode(bytes).ok_or_else(|| OutputError::Corrupt {
        path: path.to_path_buf(),
        detail: "bad index header".to_owned(),
    })?;
    let body = &bytes[HEADER_LEN..];
    let mut records = Vec::with_capacity(body.len() / RECORD_LEN);
    for chunk in body.as_chunks::<RECORD_LEN>().0 {
        let rec = IdxRecord::decode(chunk).ok_or_else(|| OutputError::Corrupt {
            path: path.to_path_buf(),
            detail: "bad index record".to_owned(),
        })?;
        records.push(rec);
    }
    Ok((header, records))
}
