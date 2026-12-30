//! WRAP v1 protocol library shared by `wrapd` and `wrap-relay`.
//!
//! See `server/ARCHITECTURE.md` section 2 for the public API this crate exposes and
//! `docs/PROTOCOL.md` for the protocol it implements. The crate is platform-independent and
//! byte-exact: framing (section 6), the envelope (7), request ids (7.3), canonical JSON and the
//! argument digest (15.4, 10.2), the audit hash chain (15.3–15.6), typed message bodies (9,
//! 14.3), URIs (5.3), fingerprints (5.4) and the defaults of table 18.

#![warn(missing_docs)]

pub mod audit;
pub mod canonical;
pub mod envelope;
pub mod fingerprint;
pub mod frame;
pub mod ids;
pub mod keys;
pub mod limits;
pub mod messages;
pub mod time;
pub mod uri;

pub use audit::{record_hash, verify_records, Chain, ChainError, ChainSummary, ZERO_HASH};
pub use canonical::{arg_digest, canonical_json, sha256_hex};
pub use envelope::{json_depth, Envelope, ErrorCode, ErrorObject, Evt, Kind, MAX_DEPTH};
pub use fingerprint::fp_of_der;
pub use frame::{
    decode_header, encode_frame, read_frame, read_frame_detailed, write_frame, Caps, Frame,
    FrameError, FrameFailure, SeqTracker, FRAME_VERSION, MAGIC,
};
pub use ids::{random_hex, RequestId, Sid};
pub use time::now_ms;
pub use uri::{Class, WrapUri};
