//! Request and session identifiers (`docs/PROTOCOL.md` 7.3, 7.4).
//!
//! A request id is 32 lowercase hexadecimal characters: 12 hex digits of the creation time
//! (Unix milliseconds, 48-bit big-endian) followed by 20 hex digits (80 bits) from a
//! cryptographically secure generator. A session id has the same string form with all 128 bits
//! random. Both are compared byte for byte, so parsing is strict: uppercase digits are rejected.

use std::fmt;
use std::str::FromStr;

use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Length of the string form of a request or session id (7.3, 7.4).
pub const HEX_LEN: usize = 32;
/// Mask of the 48-bit time part of a request id (7.3).
const TIME_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;

/// Why a string is not a request or session id (7.3).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdError {
    /// The string is not exactly 32 characters long; carries the length seen.
    #[error("identifier must be 32 hex characters, got {0}")]
    Length(usize),
    /// A character is not a lowercase hexadecimal digit.
    #[error("identifier must be lowercase hexadecimal")]
    NotLowerHex,
}

fn nibble(c: u8) -> Result<u8, IdError> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        _ => Err(IdError::NotLowerHex),
    }
}

/// Parses exactly 32 lowercase hex characters into 16 bytes (7.3).
fn parse_hex32(s: &str) -> Result<[u8; 16], IdError> {
    let bytes = s.as_bytes();
    if bytes.len() != HEX_LEN {
        return Err(IdError::Length(s.chars().count()));
    }
    let mut out = [0u8; 16];
    let (pairs, _) = bytes.as_chunks::<2>();
    for (slot, pair) in out.iter_mut().zip(pairs) {
        *slot = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Ok(out)
}

/// Fills `buf` from the operating system's CSPRNG (7.3: `getrandom` in Rust).
///
/// `OsRng` aborts the process only if the OS generator is unavailable, which on Windows means
/// `ProcessPrng`/`BCryptGenRandom` failed; there is no meaningful fallback for key-like material.
fn fill_random(buf: &mut [u8]) {
    OsRng.fill_bytes(buf);
}

/// Lowercase hex of `n_bytes` fresh random bytes from the CSPRNG (7.4 `sid`, 14.3 `pairing_id`).
pub fn random_hex(n_bytes: usize) -> String {
    let mut buf = vec![0u8; n_bytes];
    fill_random(&mut buf);
    hex::encode(buf)
}

/// A request id (7.3): 48-bit big-endian Unix milliseconds followed by 80 random bits.
///
/// Its `Display`, `FromStr`, `Serialize` and `Deserialize` forms are the 32-character lowercase
/// hex string of the wire. Ordering is byte order, so ids sort by creation time first.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RequestId([u8; 16]);

impl RequestId {
    /// The all-zero id used on a `frame_error` response when no id could be parsed (6.5).
    pub const ZERO: RequestId = RequestId([0u8; 16]);

    /// Mints an id whose time part is the current wall clock (7.3).
    pub fn new_now() -> Self {
        Self::with_time(crate::time::now_ms())
    }

    /// Mints an id whose time part is `ms` (truncated to 48 bits) and whose random part is fresh (7.3).
    pub fn with_time(ms: i64) -> Self {
        let t = u64::from_ne_bytes(ms.to_ne_bytes()) & TIME_MASK;
        let mut bytes = [0u8; 16];
        bytes[..6].copy_from_slice(&t.to_be_bytes()[2..]);
        fill_random(&mut bytes[6..]);
        RequestId(bytes)
    }

    /// Wraps raw bytes; no validation is needed because every 16-byte value is a syntactically valid id.
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        RequestId(bytes)
    }

    /// The raw 16 bytes.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// The Unix-millisecond time embedded in the first 48 bits (7.3). Always in `0..2^48`.
    pub fn embedded_time_ms(&self) -> i64 {
        let mut t = [0u8; 8];
        t[2..].copy_from_slice(&self.0[..6]);
        i64::try_from(u64::from_be_bytes(t)).unwrap_or(i64::MAX)
    }
}

impl fmt::Display for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

impl fmt::Debug for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RequestId({})", hex::encode(self.0))
    }
}

impl FromStr for RequestId {
    type Err = IdError;

    /// Accepts exactly 32 lowercase hex characters (7.3).
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_hex32(s).map(RequestId)
    }
}

impl Serialize for RequestId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for RequestId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// A session id (7.4): 128 random bits, host-assigned, in the same 32-hex string form.
///
/// A handle, not a secret: possession grants nothing without the owning principal.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Sid([u8; 16]);

impl Sid {
    /// Mints a fresh session id from the CSPRNG (7.4).
    pub fn random() -> Self {
        let mut bytes = [0u8; 16];
        fill_random(&mut bytes);
        Sid(bytes)
    }

    /// Wraps raw bytes.
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Sid(bytes)
    }

    /// The raw 16 bytes.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Display for Sid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

impl fmt::Debug for Sid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sid({})", hex::encode(self.0))
    }
}

impl FromStr for Sid {
    type Err = IdError;

    /// Accepts exactly 32 lowercase hex characters (7.4).
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_hex32(s).map(Sid)
    }
}

impl Serialize for Sid {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Sid {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 7.3: the example id embeds 0x01a173ca51dc = 1 792 944 001 500 ms.
    const EXAMPLE: &str = "01a173ca51dc7c1d9e2f3a4b5c6d7e8f";

    #[test]
    fn spec_example_embeds_the_stated_time() {
        let id: RequestId = EXAMPLE.parse().unwrap();
        assert_eq!(id.embedded_time_ms(), 1_792_944_001_500);
        assert_eq!(id.to_string(), EXAMPLE);
        assert_eq!(format!("{id:?}"), format!("RequestId({EXAMPLE})"));
    }

    #[test]
    fn with_time_round_trips_48_bits() {
        let id = RequestId::with_time(1_792_944_001_500);
        assert_eq!(id.embedded_time_ms(), 1_792_944_001_500);
        assert_eq!(&id.to_string()[..12], "01a173ca51dc");
        let max = RequestId::with_time(i64::MAX);
        assert_eq!(max.embedded_time_ms(), 0x0000_FFFF_FFFF_FFFF);
        let neg = RequestId::with_time(-1);
        assert_eq!(neg.embedded_time_ms(), 0x0000_FFFF_FFFF_FFFF);
        assert_eq!(RequestId::with_time(0).embedded_time_ms(), 0);
    }

    #[test]
    fn new_now_is_fresh_and_current() {
        let before = crate::time::now_ms();
        let a = RequestId::new_now();
        let b = RequestId::new_now();
        let after = crate::time::now_ms();
        assert_ne!(a, b, "random part must differ");
        assert!(a.embedded_time_ms() >= before && a.embedded_time_ms() <= after);
        assert_eq!(a.to_string().len(), 32);
    }

    #[test]
    fn zero_is_all_zero_hex() {
        assert_eq!(RequestId::ZERO.to_string(), "0".repeat(32));
        assert_eq!(RequestId::ZERO.embedded_time_ms(), 0);
        assert_eq!(
            "0".repeat(32).parse::<RequestId>().unwrap(),
            RequestId::ZERO
        );
    }

    #[test]
    fn parsing_is_strict() {
        assert_eq!(
            "01a173ca51dc7c1d9e2f3a4b5c6d7e8".parse::<RequestId>(),
            Err(IdError::Length(31))
        );
        assert_eq!(
            "01a173ca51dc7c1d9e2f3a4b5c6d7e8f0".parse::<RequestId>(),
            Err(IdError::Length(33))
        );
        assert_eq!("".parse::<RequestId>(), Err(IdError::Length(0)));
        assert_eq!(
            "01A173CA51DC7C1D9E2F3A4B5C6D7E8F".parse::<RequestId>(),
            Err(IdError::NotLowerHex)
        );
        assert_eq!(
            "01a173ca51dc7c1d9e2f3a4b5c6d7e8g".parse::<RequestId>(),
            Err(IdError::NotLowerHex)
        );
        // 32 bytes that are not 32 ASCII characters.
        assert!("é1a173ca51dc7c1d9e2f3a4b5c6d7e8"
            .parse::<RequestId>()
            .is_err());
        assert_eq!(EXAMPLE.parse::<Sid>().unwrap().to_string(), EXAMPLE);
    }

    #[test]
    fn serde_is_the_string_form() {
        let id: RequestId = EXAMPLE.parse().unwrap();
        assert_eq!(
            serde_json::to_string(&id).unwrap(),
            format!("\"{EXAMPLE}\"")
        );
        let back: RequestId = serde_json::from_str(&format!("\"{EXAMPLE}\"")).unwrap();
        assert_eq!(back, id);
        assert!(serde_json::from_str::<RequestId>("\"xyz\"").is_err());
        assert!(serde_json::from_str::<RequestId>("12").is_err());
        let sid = Sid::random();
        let json = serde_json::to_string(&sid).unwrap();
        assert_eq!(serde_json::from_str::<Sid>(&json).unwrap(), sid);
    }

    #[test]
    fn ordering_follows_time() {
        let older = RequestId::with_time(1_000);
        let newer = RequestId::with_time(2_000);
        assert!(older < newer);
    }

    #[test]
    fn sids_and_random_hex_are_random() {
        assert_ne!(Sid::random(), Sid::random());
        let h = random_hex(8);
        assert_eq!(h.len(), 16);
        assert!(h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert_eq!(random_hex(0), "");
    }
}
