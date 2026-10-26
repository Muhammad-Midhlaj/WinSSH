//! Frame layer (`docs/PROTOCOL.md` 6.1–6.5): the 12-byte header, caps, strict validation, the
//! async reader and writer, and the per-direction sequence tracker.
//!
//! Every failure is a [`FrameError`]; nothing here panics on malformed input. A framing error
//! ends the connection (6.5); the session layer sends the `frame_error` response and closes.

use std::io;

use bytes::Bytes;
use serde::Deserialize;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::envelope::{json_depth, Envelope, MAX_DEPTH};
use crate::limits;

/// The frame magic, bytes 0–2 (6.1): ASCII `WRP`.
pub const MAGIC: [u8; 3] = *b"WRP";
/// The frame version, byte 3 (6.1).
pub const FRAME_VERSION: u8 = 1;
/// Length of the fixed header (6.1).
pub const HEADER_LEN: usize = limits::FRAME_HEADER_LEN;
/// The UTF-8 byte order mark, forbidden at the start of an envelope (6.1, 7.5 rule 5).
const BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];
/// The common fields a receiver requires on every envelope (7.1); a missing one is
/// [`FrameError::MissingField`].
static REQUIRED_FIELDS: [&str; 7] = ["v", "kind", "op", "seq", "ts", "pay", "body"];

/// Per-connection size caps (6.2). A host may run with smaller caps than the protocol maxima and
/// reports them in `hello.limits`; clients must respect them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Caps {
    /// Largest `hdr_len` accepted or produced (6.2 `max_header`).
    pub max_header: u32,
    /// Largest `pay_len` accepted or produced (6.2 `max_payload`).
    pub max_payload: u32,
}

impl Caps {
    /// The protocol maxima of 6.1: 65 536 / 1 048 576. No cap may exceed these.
    pub const PROTOCOL_MAX: Caps = Caps {
        max_header: limits::MAX_HEADER,
        max_payload: limits::MAX_PAYLOAD,
    };
}

impl Default for Caps {
    /// The defaults of table 18: `max_header` 65 536, `max_payload` 1 048 576.
    fn default() -> Self {
        Caps::PROTOCOL_MAX
    }
}

/// One decoded frame (6.1): the envelope and the raw payload that followed it.
#[derive(Debug, Clone, PartialEq)]
pub struct Frame {
    /// The envelope (section 7).
    pub envelope: Envelope,
    /// The payload bytes, opaque to the framer; empty when `pay` is 0.
    pub payload: Bytes,
}

/// Every way a frame can fail to be read or written (6.5). All of them end the connection.
#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    /// The underlying stream failed, including a stream that ended inside a frame
    /// (`io::ErrorKind::UnexpectedEof`: a truncated frame, 6.6).
    #[error("i/o error: {0}")]
    Io(#[from] io::Error),
    /// The stream ended cleanly at a frame boundary (no bytes of a next header).
    #[error("end of stream")]
    Eof,
    /// Bytes 0–2 are not `WRP` (6.1).
    #[error("bad frame magic")]
    BadMagic,
    /// Byte 3 is not the supported frame version; carries the byte seen (6.1, 19).
    #[error("unsupported frame version {0}")]
    BadVersion(u8),
    /// `hdr_len` is 0 or exceeds the cap; carries the value seen (6.1, 6.5).
    #[error("header length {0} out of range")]
    HeaderLen(u32),
    /// `pay_len` exceeds the cap; carries the value seen (6.1, 6.5).
    #[error("payload length {0} out of range")]
    PayloadLen(u32),
    /// The envelope is not valid UTF-8 (6.5).
    #[error("envelope is not valid UTF-8")]
    Utf8,
    /// The envelope starts with a byte order mark (6.1, 7.5 rule 5).
    #[error("envelope starts with a BOM")]
    Bom,
    /// The envelope contains a NUL byte (6.1, 7.5 rule 5).
    #[error("envelope contains a NUL byte")]
    Nul,
    /// The envelope is not well-formed JSON, or a field is mistyped; carries the parser's message (6.5).
    #[error("envelope JSON error: {0}")]
    Json(String),
    /// The envelope is valid JSON but not an object (6.5).
    #[error("envelope is not a JSON object")]
    NotObject,
    /// The envelope nests deeper than [`MAX_DEPTH`] (6.5, 7.5 rule 2).
    #[error("envelope nests deeper than {MAX_DEPTH}")]
    Depth,
    /// `pay` in the envelope does not equal `pay_len` in the header (6.1, 6.5).
    #[error("envelope pay {pay} does not match header pay_len {pay_len}")]
    PayMismatch {
        /// The envelope's `pay`.
        pay: u64,
        /// The header's `pay_len`.
        pay_len: u32,
    },
    /// A required common field is missing (6.5, 7.1).
    #[error("envelope is missing required field `{0}`")]
    MissingField(&'static str),
    /// The inbound `seq` is not the expected next value: a gap or a repetition (6.4, 6.5).
    #[error("sequence error: expected seq {expected}, got {got}")]
    Seq {
        /// The seq the receiver expected.
        expected: u64,
        /// The seq the frame carried.
        got: u64,
    },
}

/// Validates the 12-byte header and returns `(hdr_len, pay_len)` (6.1, 6.3).
///
/// Checks, in order: magic, version, `1 ≤ hdr_len ≤ 65 536`, `pay_len ≤ 1 048 576`. These are
/// the protocol maxima; [`read_frame`] additionally applies the connection's [`Caps`].
pub fn decode_header(h: &[u8; HEADER_LEN]) -> Result<(u32, u32), FrameError> {
    if h[..3] != MAGIC {
        return Err(FrameError::BadMagic);
    }
    if h[3] != FRAME_VERSION {
        return Err(FrameError::BadVersion(h[3]));
    }
    let hdr_len = u32::from_be_bytes([h[4], h[5], h[6], h[7]]);
    let pay_len = u32::from_be_bytes([h[8], h[9], h[10], h[11]]);
    if hdr_len == 0 || hdr_len > limits::MAX_HEADER {
        return Err(FrameError::HeaderLen(hdr_len));
    }
    if pay_len > limits::MAX_PAYLOAD {
        return Err(FrameError::PayloadLen(pay_len));
    }
    Ok((hdr_len, pay_len))
}

/// Encodes the fixed header (6.1) for the given lengths.
pub fn encode_header(hdr_len: u32, pay_len: u32) -> [u8; HEADER_LEN] {
    let mut h = [0u8; HEADER_LEN];
    h[..3].copy_from_slice(&MAGIC);
    h[3] = FRAME_VERSION;
    h[4..8].copy_from_slice(&hdr_len.to_be_bytes());
    h[8..12].copy_from_slice(&pay_len.to_be_bytes());
    h
}

/// Maps a serde error on the envelope to [`FrameError::MissingField`] when it names one of the
/// required common fields, otherwise to [`FrameError::Json`].
fn map_envelope_error(e: &serde_json::Error) -> FrameError {
    let msg = e.to_string();
    if let Some(rest) = msg.strip_prefix("missing field `") {
        if let Some(name) = rest.split('`').next() {
            if let Some(field) = REQUIRED_FIELDS.iter().find(|f| **f == name) {
                return FrameError::MissingField(field);
            }
        }
    }
    FrameError::Json(msg)
}

/// Decodes and validates the envelope bytes of one frame (6.1, 6.5, 7.1): no BOM, no NUL, valid
/// UTF-8, one JSON object, depth at most [`MAX_DEPTH`], every required common field present and
/// well-typed, `body` an object. Does not check `pay` against the header; [`read_frame`] does.
pub fn decode_envelope(bytes: &[u8]) -> Result<Envelope, FrameError> {
    if bytes.is_empty() {
        return Err(FrameError::HeaderLen(0));
    }
    if bytes.starts_with(&BOM) {
        return Err(FrameError::Bom);
    }
    if bytes.contains(&0) {
        return Err(FrameError::Nul);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| FrameError::Utf8)?;
    let value: Value = serde_json::from_str(text).map_err(|e| FrameError::Json(e.to_string()))?;
    if !value.is_object() {
        return Err(FrameError::NotObject);
    }
    if json_depth(&value) > MAX_DEPTH {
        return Err(FrameError::Depth);
    }
    let envelope = Envelope::deserialize(value).map_err(|e| map_envelope_error(&e))?;
    if !envelope.body.is_object() {
        return Err(FrameError::Json("body must be a JSON object".to_owned()));
    }
    Ok(envelope)
}

/// Reads exactly one frame header, distinguishing a clean end of stream (no bytes at all,
/// [`FrameError::Eof`]) from a truncation inside the header (`UnexpectedEof`).
async fn read_header<R: AsyncRead + Unpin>(
    r: &mut R,
    buf: &mut [u8; HEADER_LEN],
) -> Result<(), FrameError> {
    let mut filled = 0;
    while filled < HEADER_LEN {
        let n = r.read(&mut buf[filled..]).await?;
        if n == 0 {
            return Err(if filled == 0 {
                FrameError::Eof
            } else {
                FrameError::Io(io::Error::from(io::ErrorKind::UnexpectedEof))
            });
        }
        filled += n;
    }
    Ok(())
}

/// Reads one frame (6.3): exactly 12 header bytes, validation of magic, version and both lengths
/// against the protocol maxima and then against `caps`, then exactly `hdr_len` envelope bytes,
/// envelope validation (6.5), the `pay == pay_len` check, then exactly `pay_len` payload bytes.
///
/// TLS streams deliver short reads; every read loops until the count is complete (`read_exact`).
/// A stream that ends with no bytes of a header is [`FrameError::Eof`]; one that ends inside a
/// frame is [`FrameError::Io`] with `UnexpectedEof` (a truncated frame, 6.6).
pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R, caps: &Caps) -> Result<Frame, FrameError> {
    let mut header = [0u8; HEADER_LEN];
    read_header(r, &mut header).await?;
    let (hdr_len, pay_len) = decode_header(&header)?;
    if hdr_len > caps.max_header {
        return Err(FrameError::HeaderLen(hdr_len));
    }
    if pay_len > caps.max_payload {
        return Err(FrameError::PayloadLen(pay_len));
    }
    let mut envelope_bytes = vec![0u8; hdr_len as usize];
    r.read_exact(&mut envelope_bytes).await?;
    let envelope = decode_envelope(&envelope_bytes)?;
    if envelope.pay != u64::from(pay_len) {
        return Err(FrameError::PayMismatch {
            pay: envelope.pay,
            pay_len,
        });
    }
    let mut payload = vec![0u8; pay_len as usize];
    r.read_exact(&mut payload).await?;
    Ok(Frame {
        envelope,
        payload: Bytes::from(payload),
    })
}

/// Nesting depth the envelope will have once serialised (7.5 rule 2): one for the envelope
/// object itself plus the deeper of `body` and `err` (whose `details` may nest); every other
/// member is a scalar.
fn envelope_depth(env: &Envelope) -> usize {
    let err_depth = env
        .err
        .as_ref()
        .map_or(0, |e| 1 + e.details.as_ref().map_or(0, json_depth));
    1 + json_depth(&env.body).max(err_depth)
}

/// Encodes one complete frame (header, compact envelope JSON, payload) into a buffer (6.1, 6.3).
///
/// Refuses, with the matching [`FrameError`], a payload over `caps.max_payload`, an envelope
/// whose `pay` differs from `payload.len()`, a body that is not an object, an envelope that
/// would nest deeper than [`MAX_DEPTH`] (through `body` or `err.details`), and an envelope over
/// `caps.max_header`.
pub fn encode_frame(env: &Envelope, payload: &[u8], caps: &Caps) -> Result<Vec<u8>, FrameError> {
    let pay_len = u32::try_from(payload.len()).map_err(|_| FrameError::PayloadLen(u32::MAX))?;
    if pay_len > caps.max_payload {
        return Err(FrameError::PayloadLen(pay_len));
    }
    if env.pay != u64::from(pay_len) {
        return Err(FrameError::PayMismatch {
            pay: env.pay,
            pay_len,
        });
    }
    if !env.body.is_object() {
        return Err(FrameError::Json("body must be a JSON object".to_owned()));
    }
    if envelope_depth(env) > MAX_DEPTH {
        return Err(FrameError::Depth);
    }
    let json = serde_json::to_vec(env).map_err(|e| FrameError::Json(e.to_string()))?;
    let hdr_len = u32::try_from(json.len()).map_err(|_| FrameError::HeaderLen(u32::MAX))?;
    if hdr_len == 0 || hdr_len > caps.max_header {
        return Err(FrameError::HeaderLen(hdr_len));
    }
    let mut out = Vec::with_capacity(HEADER_LEN + json.len() + payload.len());
    out.extend_from_slice(&encode_header(hdr_len, pay_len));
    out.extend_from_slice(&json);
    out.extend_from_slice(payload);
    Ok(out)
}

/// Writes one frame contiguously and flushes (6.3). The caller holds the connection's write lock
/// across the call so that frames never interleave within a frame.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    w: &mut W,
    env: &Envelope,
    payload: &[u8],
    caps: &Caps,
) -> Result<(), FrameError> {
    let bytes = encode_frame(env, payload, caps)?;
    w.write_all(&bytes).await?;
    w.flush().await?;
    Ok(())
}

/// Per-direction sequence numbers of one connection (6.4): outbound `seq` starts at 1 and
/// increments by exactly 1 per frame; inbound `seq` must do the same, and a gap or repetition is
/// a framing error. A new connection, including the new connection of a resumed session, starts
/// a fresh tracker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeqTracker {
    next_out: u64,
    last_in: u64,
}

impl Default for SeqTracker {
    fn default() -> Self {
        SeqTracker::new()
    }
}

impl SeqTracker {
    /// A tracker for a fresh connection: the next outbound `seq` is 1 and no frame has arrived.
    pub const fn new() -> Self {
        SeqTracker {
            next_out: 1,
            last_in: 0,
        }
    }

    /// Takes the next outbound `seq` (1, 2, 3, …) (6.4).
    pub fn next_out(&mut self) -> u64 {
        let seq = self.next_out;
        self.next_out = self.next_out.saturating_add(1);
        seq
    }

    /// The outbound `seq` the next call to [`next_out`](Self::next_out) will return.
    pub const fn peek_out(&self) -> u64 {
        self.next_out
    }

    /// Checks an inbound `seq` (6.4): it must be exactly one more than the previous inbound
    /// frame's (1 for the first). Anything else is [`FrameError::Seq`] and the tracker is left
    /// unchanged.
    pub fn check_in(&mut self, seq: u64) -> Result<(), FrameError> {
        let expected = self.last_in.saturating_add(1);
        if seq != expected {
            return Err(FrameError::Seq { expected, got: seq });
        }
        self.last_in = seq;
        Ok(())
    }

    /// The last inbound `seq` accepted (0 before the first frame).
    pub const fn last_in(&self) -> u64 {
        self.last_in
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::Kind;
    use crate::ids::{RequestId, Sid};
    use serde_json::json;

    /// The hex dump of 6.8 (175 bytes), verbatim.
    const DUMP_6_8: &str = "\
00000000  57 52 50 01 00 00 00 a3 00 00 00 00 7b 22 76 22   WRP.........{\"v\"
00000010  3a 31 2c 22 6b 69 6e 64 22 3a 22 72 65 71 22 2c   :1,\"kind\":\"req\",
00000020  22 69 64 22 3a 22 30 31 61 31 37 33 63 61 39 66   \"id\":\"01a173ca9f
00000030  66 63 30 66 30 65 30 64 30 63 30 62 30 61 30 39   fc0f0e0d0c0b0a09
00000040  30 38 30 37 30 36 22 2c 22 6f 70 22 3a 22 68 65   080706\",\"op\":\"he
00000050  61 72 74 62 65 61 74 22 2c 22 73 69 64 22 3a 22   artbeat\",\"sid\":\"
00000060  32 36 62 37 66 39 64 32 33 32 35 31 32 34 35 34   26b7f9d232512454
00000070  62 62 31 66 64 66 36 33 33 39 62 34 64 36 37 36   bb1fdf6339b4d676
00000080  22 2c 22 73 65 71 22 3a 37 2c 22 74 73 22 3a 31   \",\"seq\":7,\"ts\":1
00000090  37 39 32 39 34 34 30 32 31 35 30 30 2c 22 70 61   792944021500,\"pa
000000a0  79 22 3a 30 2c 22 62 6f 64 79 22 3a 7b 7d 7d      y\":0,\"body\":{}}";

    /// The envelope text of 6.8 (163 bytes), verbatim.
    const ENVELOPE_6_8: &str = r#"{"v":1,"kind":"req","id":"01a173ca9ffc0f0e0d0c0b0a09080706","op":"heartbeat","sid":"26b7f9d232512454bb1fdf6339b4d676","seq":7,"ts":1792944021500,"pay":0,"body":{}}"#;

    /// Parses a classic hex dump: offset, 16 hex byte columns, ASCII gutter.
    fn parse_dump(dump: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for line in dump.lines() {
            let hex_part = &line[10..58];
            for tok in hex_part.split_whitespace() {
                out.push(u8::from_str_radix(tok, 16).unwrap());
            }
        }
        out
    }

    fn heartbeat_env() -> Envelope {
        let id: RequestId = "01a173ca9ffc0f0e0d0c0b0a09080706".parse().unwrap();
        let sid: Sid = "26b7f9d232512454bb1fdf6339b4d676".parse().unwrap();
        let mut env = Envelope::req("heartbeat", id, Some(sid), json!({}));
        env.seq = 7;
        env.ts = 1_792_944_021_500;
        env
    }

    fn frame_bytes(envelope: &str, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&encode_header(envelope.len() as u32, payload.len() as u32));
        out.extend_from_slice(envelope.as_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn env_with_pay(pay: u64) -> String {
        ENVELOPE_6_8.replace("\"pay\":0", &format!("\"pay\":{pay}"))
    }

    async fn read(bytes: &[u8]) -> Result<Frame, FrameError> {
        let mut cursor = bytes;
        read_frame(&mut cursor, &Caps::default()).await
    }

    #[tokio::test]
    async fn spec_6_8_round_trips_byte_for_byte() {
        let bytes = parse_dump(DUMP_6_8);
        assert_eq!(bytes.len(), 175);
        assert_eq!(&bytes[12..], ENVELOPE_6_8.as_bytes());

        let frame = read(&bytes).await.unwrap();
        assert_eq!(frame.envelope.kind, Kind::Req);
        assert_eq!(frame.envelope.op, "heartbeat");
        assert_eq!(frame.envelope.seq, 7);
        assert_eq!(frame.envelope.ts, 1_792_944_021_500);
        assert_eq!(frame.envelope.pay, 0);
        assert_eq!(
            frame.envelope.id.unwrap().to_string(),
            "01a173ca9ffc0f0e0d0c0b0a09080706"
        );
        assert_eq!(
            frame.envelope.sid.unwrap().to_string(),
            "26b7f9d232512454bb1fdf6339b4d676"
        );
        assert!(frame.payload.is_empty());
        assert_eq!(frame.envelope, heartbeat_env());

        let encoded = encode_frame(&frame.envelope, &frame.payload, &Caps::default()).unwrap();
        assert_eq!(
            encoded, bytes,
            "re-encoding must reproduce the dump exactly"
        );

        let mut written = Vec::new();
        write_frame(&mut written, &heartbeat_env(), b"", &Caps::default())
            .await
            .unwrap();
        assert_eq!(written, bytes);
        assert_eq!(&written[4..8], &[0, 0, 0, 0xa3]);
        assert_eq!(&written[8..12], &[0, 0, 0, 0]);
    }

    #[tokio::test]
    async fn payload_round_trip_and_two_frames_back_to_back() {
        let mut env = heartbeat_env();
        env.pay = 7;
        let mut stream = encode_frame(&env, b"hello\r\n", &Caps::default()).unwrap();
        stream.extend(encode_frame(&heartbeat_env(), b"", &Caps::default()).unwrap());
        let mut cursor = stream.as_slice();
        let first = read_frame(&mut cursor, &Caps::default()).await.unwrap();
        assert_eq!(&first.payload[..], b"hello\r\n");
        assert_eq!(first.envelope.pay, 7);
        let second = read_frame(&mut cursor, &Caps::default()).await.unwrap();
        assert!(second.payload.is_empty());
        assert!(matches!(
            read_frame(&mut cursor, &Caps::default()).await,
            Err(FrameError::Eof)
        ));
    }

    #[tokio::test]
    async fn decode_header_validates_each_field() {
        let mut h = encode_header(10, 0);
        assert_eq!(decode_header(&h).unwrap(), (10, 0));
        h[0] = b'X';
        assert!(matches!(decode_header(&h), Err(FrameError::BadMagic)));
        let mut h = encode_header(10, 0);
        h[3] = 2;
        assert!(matches!(decode_header(&h), Err(FrameError::BadVersion(2))));
        assert!(matches!(
            decode_header(&encode_header(0, 0)),
            Err(FrameError::HeaderLen(0))
        ));
        assert!(matches!(
            decode_header(&encode_header(65_537, 0)),
            Err(FrameError::HeaderLen(65_537))
        ));
        assert!(decode_header(&encode_header(65_536, 1_048_576)).is_ok());
        assert!(matches!(
            decode_header(&encode_header(1, 1_048_577)),
            Err(FrameError::PayloadLen(1_048_577))
        ));
        assert!(matches!(
            decode_header(&encode_header(u32::MAX, u32::MAX)),
            Err(FrameError::HeaderLen(u32::MAX))
        ));
    }

    #[tokio::test]
    async fn caps_smaller_than_the_protocol_maxima_are_enforced() {
        let caps = Caps {
            max_header: 100,
            max_payload: 4,
        };
        let bytes = frame_bytes(ENVELOPE_6_8, b"");
        assert!(matches!(
            read_frame(&mut bytes.as_slice(), &caps).await,
            Err(FrameError::HeaderLen(163))
        ));
        let env_text = env_with_pay(5);
        let bytes = frame_bytes(&env_text, b"12345");
        let caps = Caps {
            max_header: 65_536,
            max_payload: 4,
        };
        assert!(matches!(
            read_frame(&mut bytes.as_slice(), &caps).await,
            Err(FrameError::PayloadLen(5))
        ));
        let mut env = heartbeat_env();
        env.pay = 5;
        assert!(matches!(
            encode_frame(&env, b"12345", &caps),
            Err(FrameError::PayloadLen(5))
        ));
        let caps = Caps {
            max_header: 100,
            max_payload: 4,
        };
        assert!(matches!(
            encode_frame(&heartbeat_env(), b"", &caps),
            Err(FrameError::HeaderLen(163))
        ));
    }

    #[tokio::test]
    async fn maximum_sizes_are_accepted_and_one_more_is_rejected() {
        // Envelope of exactly max_header bytes: pad the label string.
        let base = heartbeat_env();
        let base_len = serde_json::to_vec(&base).unwrap().len();
        let pad = 65_536 - base_len - r#"{"label":""}"#.len() + 2; // body "{}" is already counted
        let mut env = base.clone();
        env.body = json!({ "label": "x".repeat(pad) });
        let json_len = serde_json::to_vec(&env).unwrap().len();
        assert_eq!(json_len, 65_536);
        let bytes = encode_frame(&env, b"", &Caps::default()).unwrap();
        assert_eq!(bytes.len(), 12 + 65_536);
        let back = read(&bytes).await.unwrap();
        assert_eq!(back.envelope, env);
        env.body = json!({ "label": "x".repeat(pad + 1) });
        assert!(matches!(
            encode_frame(&env, b"", &Caps::default()),
            Err(FrameError::HeaderLen(65_537))
        ));

        // Payload of exactly max_payload bytes.
        let payload = vec![0xA5u8; 1_048_576];
        let mut env = base.clone();
        env.pay = 1_048_576;
        let bytes = encode_frame(&env, &payload, &Caps::default()).unwrap();
        let json_len = serde_json::to_vec(&env).unwrap().len();
        assert_eq!(bytes.len(), HEADER_LEN + json_len + 1_048_576);
        assert!(bytes.len() <= limits::MAX_FRAME_LEN);
        let back = read(&bytes).await.unwrap();
        assert_eq!(back.payload.len(), 1_048_576);
        let payload = vec![0u8; 1_048_577];
        env.pay = 1_048_577;
        assert!(matches!(
            encode_frame(&env, &payload, &Caps::default()),
            Err(FrameError::PayloadLen(1_048_577))
        ));
    }

    #[tokio::test]
    async fn envelope_hygiene_errors() {
        let bom = frame_bytes(&format!("\u{FEFF}{ENVELOPE_6_8}"), b"");
        assert!(matches!(read(&bom).await, Err(FrameError::Bom)));

        let mut with_nul = ENVELOPE_6_8.as_bytes().to_vec();
        with_nul.push(0);
        let mut bytes = encode_header(with_nul.len() as u32, 0).to_vec();
        bytes.extend(&with_nul);
        assert!(matches!(read(&bytes).await, Err(FrameError::Nul)));

        let mut bad_utf8 = ENVELOPE_6_8.as_bytes().to_vec();
        bad_utf8[2] = 0xFF;
        let mut bytes = encode_header(bad_utf8.len() as u32, 0).to_vec();
        bytes.extend(&bad_utf8);
        assert!(matches!(read(&bytes).await, Err(FrameError::Utf8)));

        assert!(matches!(
            read(&frame_bytes("[1,2]", b"")).await,
            Err(FrameError::NotObject)
        ));
        assert!(matches!(
            read(&frame_bytes("\"str\"", b"")).await,
            Err(FrameError::NotObject)
        ));
        assert!(matches!(
            read(&frame_bytes("{\"v\":1,", b"")).await,
            Err(FrameError::Json(_))
        ));
        assert!(matches!(
            read(&frame_bytes(&format!("{ENVELOPE_6_8} x"), b"")).await,
            Err(FrameError::Json(_))
        ));
        // Whitespace is accepted (7.5 rule 9).
        let spaced = ENVELOPE_6_8.replace(',', ", ").replace(':', " : ");
        assert!(read(&frame_bytes(&format!("  {spaced}\n"), b""))
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn depth_limit_is_eight_counting_the_envelope() {
        // A body of depth 7 makes the whole envelope depth 8: accepted.
        let body8 = r#"{"a":{"b":{"c":{"d":{"e":{"f":[1]}}}}}}"#;
        assert_eq!(
            json_depth(&serde_json::from_str::<Value>(body8).unwrap()),
            7
        );
        let ok = ENVELOPE_6_8.replace("\"body\":{}", &format!("\"body\":{body8}"));
        assert!(read(&frame_bytes(&ok, b"")).await.is_ok());
        // A body of depth 8 makes the envelope depth 9: rejected.
        let body9 = r#"{"a":{"b":{"c":{"d":{"e":{"f":[[1]]}}}}}}"#;
        assert_eq!(
            json_depth(&serde_json::from_str::<Value>(body9).unwrap()),
            8
        );
        let deep = ENVELOPE_6_8.replace("\"body\":{}", &format!("\"body\":{body9}"));
        assert!(matches!(
            read(&frame_bytes(&deep, b"")).await,
            Err(FrameError::Depth)
        ));
        let very_deep = format!(
            "{}{}{}",
            ENVELOPE_6_8.replace("\"body\":{}", "\"body\":{\"a\":"),
            "[".repeat(300),
            "]".repeat(300)
        ) + "}";
        assert!(read(&frame_bytes(&very_deep, b"")).await.is_err());

        let mut env = heartbeat_env();
        env.body = serde_json::from_str(body8).unwrap();
        assert!(encode_frame(&env, b"", &Caps::default()).is_ok());
        env.body = serde_json::from_str(body9).unwrap();
        assert!(matches!(
            encode_frame(&env, b"", &Caps::default()),
            Err(FrameError::Depth)
        ));

        // The depth rule also covers `err.details` (7.6): the error object is one level below
        // the envelope, so details of depth 6 give an envelope of depth 8 and depth 7 gives 9.
        use crate::envelope::{ErrorCode, ErrorObject};
        let id: RequestId = "01a173ca9ffc0f0e0d0c0b0a09080706".parse().unwrap();
        let details6: Value =
            serde_json::from_str(r#"{"a":{"b":{"c":{"d":{"e":{"f":1}}}}}}"#).unwrap();
        assert_eq!(json_depth(&details6), 6);
        let err = ErrorObject::new(ErrorCode::BadRequest, "x").with_details(details6);
        let mut env = Envelope::res_err(id, "execute", None, err);
        env.seq = 1;
        let bytes = encode_frame(&env, b"", &Caps::default()).unwrap();
        let back = read(&bytes).await.unwrap();
        assert_eq!(back.envelope, env);
        let details7: Value =
            serde_json::from_str(r#"{"a":{"b":{"c":{"d":{"e":{"f":{"g":1}}}}}}}"#).unwrap();
        assert_eq!(json_depth(&details7), 7);
        env.err = Some(ErrorObject::new(ErrorCode::BadRequest, "x").with_details(details7));
        assert!(matches!(
            encode_frame(&env, b"", &Caps::default()),
            Err(FrameError::Depth)
        ));
    }

    #[tokio::test]
    async fn required_fields_and_pay_consistency() {
        let no_body = ENVELOPE_6_8.replace(",\"body\":{}", "");
        assert!(matches!(
            read(&frame_bytes(&no_body, b"")).await,
            Err(FrameError::MissingField("body"))
        ));
        let no_seq = ENVELOPE_6_8.replace("\"seq\":7,", "");
        assert!(matches!(
            read(&frame_bytes(&no_seq, b"")).await,
            Err(FrameError::MissingField("seq"))
        ));
        let no_kind = ENVELOPE_6_8.replace("\"kind\":\"req\",", "");
        assert!(matches!(
            read(&frame_bytes(&no_kind, b"")).await,
            Err(FrameError::MissingField("kind"))
        ));
        let bad_kind = ENVELOPE_6_8.replace("\"kind\":\"req\"", "\"kind\":\"request\"");
        assert!(matches!(
            read(&frame_bytes(&bad_kind, b"")).await,
            Err(FrameError::Json(_))
        ));
        let body_not_object = ENVELOPE_6_8.replace("\"body\":{}", "\"body\":5");
        assert!(matches!(
            read(&frame_bytes(&body_not_object, b"")).await,
            Err(FrameError::Json(_))
        ));
        // pay says 3 but the header says 0.
        let mismatch = frame_bytes(&env_with_pay(3), b"");
        assert!(matches!(
            read(&mismatch).await,
            Err(FrameError::PayMismatch { pay: 3, pay_len: 0 })
        ));
        let mut env = heartbeat_env();
        env.pay = 2;
        assert!(matches!(
            encode_frame(&env, b"abc", &Caps::default()),
            Err(FrameError::PayMismatch { pay: 2, pay_len: 3 })
        ));
        env.body = json!(5);
        env.pay = 0;
        assert!(matches!(
            encode_frame(&env, b"", &Caps::default()),
            Err(FrameError::Json(_))
        ));
    }

    #[tokio::test]
    async fn unknown_fields_are_ignored() {
        let extra = ENVELOPE_6_8.replace("\"pay\":0", "\"pay\":0,\"future\":{\"x\":[1,2]}");
        let frame = read(&frame_bytes(&extra, b"")).await.unwrap();
        assert_eq!(frame.envelope, heartbeat_env());
    }

    #[tokio::test]
    async fn truncated_streams() {
        let full = encode_frame(&heartbeat_env(), b"", &Caps::default()).unwrap();
        assert!(matches!(read(&[]).await, Err(FrameError::Eof)));
        match read(&full[..5]).await {
            Err(FrameError::Io(e)) => assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof),
            other => panic!("expected truncated header, got {other:?}"),
        }
        match read(&full[..12]).await {
            Err(FrameError::Io(e)) => assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof),
            other => panic!("expected truncated envelope, got {other:?}"),
        }
        match read(&full[..100]).await {
            Err(FrameError::Io(e)) => assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof),
            other => panic!("expected truncated envelope, got {other:?}"),
        }
        let mut env = heartbeat_env();
        env.pay = 4;
        let with_payload = encode_frame(&env, b"abcd", &Caps::default()).unwrap();
        match read(&with_payload[..with_payload.len() - 1]).await {
            Err(FrameError::Io(e)) => assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof),
            other => panic!("expected truncated payload, got {other:?}"),
        }
    }

    #[test]
    fn seq_tracker_detects_gaps_and_repeats() {
        let mut t = SeqTracker::new();
        assert_eq!(t.peek_out(), 1);
        assert_eq!(t.next_out(), 1);
        assert_eq!(t.next_out(), 2);
        assert_eq!(t.next_out(), 3);
        assert_eq!(t.peek_out(), 4);
        assert_eq!(t.last_in(), 0);
        assert!(t.check_in(1).is_ok());
        assert!(t.check_in(2).is_ok());
        assert!(matches!(
            t.check_in(2),
            Err(FrameError::Seq {
                expected: 3,
                got: 2
            })
        ));
        assert!(matches!(
            t.check_in(4),
            Err(FrameError::Seq {
                expected: 3,
                got: 4
            })
        ));
        assert!(matches!(
            t.check_in(0),
            Err(FrameError::Seq {
                expected: 3,
                got: 0
            })
        ));
        assert_eq!(
            t.last_in(),
            2,
            "a rejected frame does not advance the tracker"
        );
        assert!(t.check_in(3).is_ok());
        let mut fresh = SeqTracker::default();
        assert!(matches!(
            fresh.check_in(2),
            Err(FrameError::Seq {
                expected: 1,
                got: 2
            })
        ));
        assert_eq!(SeqTracker::default(), SeqTracker::new());
    }

    #[test]
    fn caps_default_are_table_18() {
        assert_eq!(Caps::default().max_header, 65_536);
        assert_eq!(Caps::default().max_payload, 1_048_576);
        assert_eq!(Caps::default(), Caps::PROTOCOL_MAX);
    }
}
