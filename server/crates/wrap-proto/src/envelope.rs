//! The WRAP envelope (`docs/PROTOCOL.md` 7.1, 7.5–7.8): the JSON object every frame carries,
//! its error object (7.6), the closed set of error codes (7.7) and the depth rule (7.5 rule 2).

use std::fmt;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::ids::{RequestId, Sid};
use crate::limits;

/// The protocol version carried in `v` (7.1): always `1` in this specification.
pub const PROTOCOL_VERSION: u32 = 1;

/// Maximum nesting depth of an envelope, the envelope object itself counting as depth 1
/// (7.5 rule 2, table 18 "frame envelope max depth"). Deeper frames are framing errors (6.5).
pub const MAX_DEPTH: usize = limits::FRAME_ENVELOPE_MAX_DEPTH;

/// Frame kind (7.1 `kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// A request; carries `id` and `op`.
    Req,
    /// A response; carries the request's `id`, `ok` and, when `ok` is false, `err`.
    Res,
    /// An event; carries `evt` and, except for `goodbye`, the `id` it belongs to.
    Evt,
}

/// Event name (7.1 `evt`).
///
/// `evt` is an open-ended position (section 19): a name this crate does not know deserialises
/// to [`Evt::Unknown`] instead of failing the frame, and the receiver ignores and logs the event
/// (7.5 rule 6). `kind`, `op`, error `code` and the body enums stay closed for v1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Evt {
    /// `execute` output chunk (9.2).
    Output,
    /// `execute` terminal event (9.2).
    Exit,
    /// `read_file` data chunk (9.5).
    Chunk,
    /// `read_file` terminal event (9.5).
    Done,
    /// Connection-scoped host event without `id` (9.10).
    Goodbye,
    /// An event name of a later minor version (7.5 rule 6, 19): decoded so the frame is not a
    /// framing error, to be ignored and logged by the receiver. It is never sent: serialising it
    /// fails and [`crate::frame::encode_frame`] refuses it.
    #[serde(other, skip_serializing)]
    Unknown,
}

/// The closed set of error codes (7.7), serialised in `snake_case`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// Unknown `op` or a body that fails validation (7.7).
    BadRequest,
    /// `hello.version` unsupported; fatal (7.7).
    UnsupportedVersion,
    /// Any condition of 6.5; fatal (7.7).
    FrameError,
    /// Identity checks at `hello` failed; fatal (7.7).
    AuthFailed,
    /// Clock skew or certificate validity at `hello`; fatal (7.7).
    AuthClock,
    /// Certificate listed in the current CRL at `hello`; fatal (7.7).
    Revoked,
    /// Policy forbids the request (7.7).
    PolicyDenied,
    /// Path outside the roots, forbidden form or OS access denied (7.7).
    PathDenied,
    /// Path, program, job or `write_id` not found (7.7).
    NotFound,
    /// `write_file` `create_new` target exists at commit (7.7).
    Exists,
    /// A session, process, job or relay cap is reached; retryable (7.7).
    LimitExceeded,
    /// Scratch quota exceeded (7.7).
    QuotaExceeded,
    /// Too many in-flight requests or a stdin chunk still being written; retryable (7.7).
    Busy,
    /// Admission timeout; retryable (7.7).
    Timeout,
    /// Same id, different argument digest, or a relay seal regression (7.7).
    IdConflict,
    /// Embedded id time older than the window (7.3, 7.7).
    IdTooOld,
    /// Embedded id time ahead of the window (7.3, 7.7).
    IdInFuture,
    /// Ledger holds the id in `received`/`unknown` with no live processing (7.7, 10.8).
    UnknownOutcome,
    /// Permanent ordering violation of a chunk or a closed stdin (7.7).
    OutOfOrder,
    /// `kill_process` guard mismatch (7.7).
    StaleTarget,
    /// `CreateProcess` failed with `ERROR_ELEVATION_REQUIRED` (7.7).
    ElevationRequired,
    /// The host cannot mint the requested token (7.7).
    ElevationUnavailable,
    /// Reserved for responses on a replaced connection (7.7).
    Superseded,
    /// The request was abandoned because its session or job ended (7.7).
    Cancelled,
    /// The host or relay is stopping; retryable (7.7).
    ShuttingDown,
    /// `resume_sid` names a closing session; retryable, fatal (7.7).
    ResumeFailed,
    /// Unexpected host failure (7.7).
    Internal,
}

impl ErrorCode {
    /// Every code of 7.7, in table order.
    pub const ALL: [ErrorCode; 27] = [
        ErrorCode::BadRequest,
        ErrorCode::UnsupportedVersion,
        ErrorCode::FrameError,
        ErrorCode::AuthFailed,
        ErrorCode::AuthClock,
        ErrorCode::Revoked,
        ErrorCode::PolicyDenied,
        ErrorCode::PathDenied,
        ErrorCode::NotFound,
        ErrorCode::Exists,
        ErrorCode::LimitExceeded,
        ErrorCode::QuotaExceeded,
        ErrorCode::Busy,
        ErrorCode::Timeout,
        ErrorCode::IdConflict,
        ErrorCode::IdTooOld,
        ErrorCode::IdInFuture,
        ErrorCode::UnknownOutcome,
        ErrorCode::OutOfOrder,
        ErrorCode::StaleTarget,
        ErrorCode::ElevationRequired,
        ErrorCode::ElevationUnavailable,
        ErrorCode::Superseded,
        ErrorCode::Cancelled,
        ErrorCode::ShuttingDown,
        ErrorCode::ResumeFailed,
        ErrorCode::Internal,
    ];

    /// The row of table 7.7 for this code: `(wire name, retryable)`. This is the single place the
    /// table is encoded; `as_str`, `retryable` and the serde names are checked against it.
    pub const fn row(self) -> (&'static str, bool) {
        match self {
            ErrorCode::BadRequest => ("bad_request", false),
            ErrorCode::UnsupportedVersion => ("unsupported_version", false),
            ErrorCode::FrameError => ("frame_error", false),
            ErrorCode::AuthFailed => ("auth_failed", false),
            ErrorCode::AuthClock => ("auth_clock", false),
            ErrorCode::Revoked => ("revoked", false),
            ErrorCode::PolicyDenied => ("policy_denied", false),
            ErrorCode::PathDenied => ("path_denied", false),
            ErrorCode::NotFound => ("not_found", false),
            ErrorCode::Exists => ("exists", false),
            ErrorCode::LimitExceeded => ("limit_exceeded", true),
            ErrorCode::QuotaExceeded => ("quota_exceeded", false),
            ErrorCode::Busy => ("busy", true),
            ErrorCode::Timeout => ("timeout", true),
            ErrorCode::IdConflict => ("id_conflict", false),
            ErrorCode::IdTooOld => ("id_too_old", false),
            ErrorCode::IdInFuture => ("id_in_future", false),
            ErrorCode::UnknownOutcome => ("unknown_outcome", false),
            ErrorCode::OutOfOrder => ("out_of_order", false),
            ErrorCode::StaleTarget => ("stale_target", false),
            ErrorCode::ElevationRequired => ("elevation_required", false),
            ErrorCode::ElevationUnavailable => ("elevation_unavailable", false),
            ErrorCode::Superseded => ("superseded", false),
            ErrorCode::Cancelled => ("cancelled", false),
            ErrorCode::ShuttingDown => ("shutting_down", true),
            ErrorCode::ResumeFailed => ("resume_failed", true),
            ErrorCode::Internal => ("internal", false),
        }
    }

    /// The fixed `retryable` value of 7.7: a generic retry loop retries only when `true`, and
    /// only with the same id.
    pub const fn retryable(self) -> bool {
        self.row().1
    }

    /// The wire name (`snake_case`) of 7.7.
    pub const fn as_str(self) -> &'static str {
        self.row().0
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The error object of a failed response (7.6).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ErrorObject {
    /// Stable machine-readable code (7.7).
    pub code: ErrorCode,
    /// Human-readable, at most 1024 characters, never containing secrets (7.6).
    pub message: String,
    /// The fixed value from 7.7 for `code`.
    pub retryable: bool,
    /// Code-specific structured data; unknown members are ignored (7.6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
}

impl ErrorObject {
    /// Builds an error object with `retryable` taken from the 7.7 table and no `details`. The
    /// message is cut to `limits::MAX_ERR_MESSAGE_LEN` characters (7.6, table 18) so that an
    /// error response always fits the frame; callers keep secrets out of it (7.6) and can run
    /// text that quotes foreign input through [`redact_literals`] first.
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        let mut message: String = message.into();
        if message.chars().count() > limits::MAX_ERR_MESSAGE_LEN {
            let cut = message
                .char_indices()
                .nth(limits::MAX_ERR_MESSAGE_LEN - 1)
                .map_or(message.len(), |(i, _)| i);
            message.truncate(cut);
            message.push('…');
        }
        ErrorObject {
            code,
            message,
            retryable: code.retryable(),
            details: None,
        }
    }

    /// Attaches `details` (7.6), e.g. `{"supported":[1]}` on `unsupported_version`.
    pub fn with_details(mut self, details: Value) -> Self {
        self.details = Some(details);
        self
    }
}

impl fmt::Display for ErrorObject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for ErrorObject {}

/// Longest run of backtick-quoted text [`redact_literals`] keeps; serde puts numbers, booleans
/// and enum variant names there, field names too, so a short prefix stays informative.
const MAX_BACKTICK_LITERAL: usize = 64;

/// Removes foreign values from a parser message before it goes into an error object (7.6:
/// a `message` MUST NOT contain secrets). serde quotes string values in `"…"` (whose contents
/// become `…`) and numbers, booleans and variant names in `` `…` `` (whose contents are cut to
/// 64 characters). `missing field `program`` therefore keeps its field name while
/// `invalid type: string "hunter2", expected u64` loses the value.
pub fn redact_literals(msg: &str) -> String {
    let mut out = String::with_capacity(msg.len());
    let mut chars = msg.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                // Rust `{:?}` escaping: a backslash escapes the next character.
                let mut escaped = false;
                for c in chars.by_ref() {
                    if escaped {
                        escaped = false;
                    } else if c == '\\' {
                        escaped = true;
                    } else if c == '"' {
                        break;
                    }
                }
                out.push_str("\"…\"");
            }
            '`' => {
                out.push('`');
                let mut kept = 0;
                let mut cut = false;
                for c in chars.by_ref() {
                    if c == '`' {
                        break;
                    }
                    if kept < MAX_BACKTICK_LITERAL {
                        out.push(c);
                        kept += 1;
                    } else {
                        cut = true;
                    }
                }
                if cut {
                    out.push('…');
                }
                out.push('`');
            }
            other => out.push(other),
        }
    }
    out
}

/// The envelope (7.1). Optional fields are omitted when `None`; unknown fields are ignored on
/// input at every level (7.1, 7.5 rule 6).
///
/// Serialisation order follows the spec's examples (`v`, `kind`, `evt`, `id`, `op`, `sid`,
/// `seq`, `ts`, `pay`, `ok`, `err`, `body`) so that the worked frame of 6.8 re-encodes byte for
/// byte; receivers never depend on key order.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Envelope {
    /// Protocol version, `1` (7.1).
    pub v: u32,
    /// Frame kind (7.1).
    pub kind: Kind,
    /// Event name; `evt` frames only (7.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evt: Option<Evt>,
    /// Request id (7.3); absent only on the connection-scoped `goodbye` event (7.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<RequestId>,
    /// Verb or relay message name; `res` and `evt` echo the request's (7.1).
    pub op: String,
    /// Session id; absent before a session exists and on every relay-plane frame (7.1, 14.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<Sid>,
    /// Per-direction, per-connection sequence from 1 (6.4).
    pub seq: u64,
    /// Sender's wall clock, Unix milliseconds, never a string (7.1).
    pub ts: i64,
    /// Byte length of the payload that follows; must equal the header's `pay_len` (6.1, 7.1).
    pub pay: u64,
    /// `true` on a successful `res`; `res` only (7.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,
    /// Error object when `ok` is `false`; `res` only (7.1, 7.6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub err: Option<ErrorObject>,
    /// Verb-specific content; always present, possibly `{}` (7.1).
    pub body: Value,
}

impl Envelope {
    /// A request (7.1).
    ///
    /// Every constructor leaves `seq` at 0 and `pay` at 0 and sets `ts` to the current clock:
    /// the connection writer assigns `seq` (6.4), may refresh `ts`, and MUST set `pay` to the
    /// payload length before encoding (6.1); [`crate::frame::encode_frame`] refuses `seq` 0 and
    /// a `pay` that differs from the payload.
    pub fn req(op: &str, id: RequestId, sid: Option<Sid>, body: Value) -> Self {
        Envelope {
            v: PROTOCOL_VERSION,
            kind: Kind::Req,
            evt: None,
            id: Some(id),
            op: op.to_owned(),
            sid,
            seq: 0,
            ts: crate::time::now_ms(),
            pay: 0,
            ok: None,
            err: None,
            body,
        }
    }

    /// A successful response to `req` (7.1): echoes its `id`, `op` and `sid`, sets `ok:true`.
    ///
    /// The first `hello` request carries no `sid`, while its successful response must (7.1):
    /// the session layer sets `sid` on that response explicitly. `seq` and `pay` are left for
    /// the writer, as for [`Envelope::req`].
    pub fn res_ok(req: &Envelope, body: Value) -> Self {
        Envelope {
            v: PROTOCOL_VERSION,
            kind: Kind::Res,
            evt: None,
            id: req.id,
            op: req.op.clone(),
            sid: req.sid,
            seq: 0,
            ts: crate::time::now_ms(),
            pay: 0,
            ok: Some(true),
            err: None,
            body,
        }
    }

    /// A failed response (7.1, 7.6): `ok:false`, the error object, and an empty body. `seq` and
    /// `pay` are left for the writer, as for [`Envelope::req`].
    pub fn res_err(req_id: RequestId, op: &str, sid: Option<Sid>, err: ErrorObject) -> Self {
        Envelope {
            v: PROTOCOL_VERSION,
            kind: Kind::Res,
            evt: None,
            id: Some(req_id),
            op: op.to_owned(),
            sid,
            seq: 0,
            ts: crate::time::now_ms(),
            pay: 0,
            ok: Some(false),
            err: Some(err),
            body: Value::Object(Map::new()),
        }
    }

    /// An event (7.1): `id` is the request it belongs to, `None` only for `goodbye`. `seq` and
    /// `pay` are left for the writer, as for [`Envelope::req`].
    pub fn evt(op: &str, id: Option<RequestId>, sid: Option<Sid>, evt: Evt, body: Value) -> Self {
        Envelope {
            v: PROTOCOL_VERSION,
            kind: Kind::Evt,
            evt: Some(evt),
            id,
            op: op.to_owned(),
            sid,
            seq: 0,
            ts: crate::time::now_ms(),
            pay: 0,
            ok: None,
            err: None,
            body,
        }
    }

    /// Decodes `body` into a typed message (section 9, 14.3). A body that does not fit is a
    /// `bad_request` error object (7.7), never a framing error (6.5). The message names the
    /// field and the type class but never echoes the offending value (7.6, [`redact_literals`]).
    pub fn body_as<T: DeserializeOwned>(&self) -> Result<T, ErrorObject> {
        T::deserialize(&self.body).map_err(|e| {
            ErrorObject::new(
                ErrorCode::BadRequest,
                format!(
                    "invalid {} body: {}",
                    self.op,
                    redact_literals(&e.to_string())
                ),
            )
        })
    }

    /// Whether this is a response reporting success (`kind == res` and `ok == Some(true)`).
    pub fn is_ok(&self) -> bool {
        self.kind == Kind::Res && self.ok == Some(true)
    }

    /// The kind-conditional common field of 7.1 this envelope lacks, if any: `id` on a `req`, a
    /// `res` and every known `evt` but `goodbye`; `ok` on a `res`; `err` on a `res` whose `ok`
    /// is `false`; `evt` on an `evt`. A missing one is a framing error (6.5), which the frame
    /// layer raises on both decode and encode. An [`Evt::Unknown`] event is exempt from the
    /// `id` rule because the receiver ignores it anyway (7.5 rule 6).
    pub fn missing_field(&self) -> Option<&'static str> {
        match self.kind {
            Kind::Req => self.id.is_none().then_some("id"),
            Kind::Res => {
                if self.id.is_none() {
                    Some("id")
                } else if self.ok.is_none() {
                    Some("ok")
                } else if self.ok == Some(false) && self.err.is_none() {
                    Some("err")
                } else {
                    None
                }
            }
            Kind::Evt => match self.evt {
                None => Some("evt"),
                Some(Evt::Goodbye | Evt::Unknown) => None,
                Some(_) => self.id.is_none().then_some("id"),
            },
        }
    }
}

/// Nesting depth of a JSON value (7.5 rule 2): a scalar is 0, an object or array is 1 plus the
/// depth of its deepest member, so an envelope `{"body":{}}` has depth 2.
pub fn json_depth(v: &Value) -> usize {
    match v {
        Value::Object(map) => 1 + map.values().map(json_depth).max().unwrap_or(0),
        Value::Array(items) => 1 + items.iter().map(json_depth).max().unwrap_or(0),
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn error_code_table_matches_7_7() {
        let retryable: Vec<ErrorCode> = ErrorCode::ALL
            .iter()
            .copied()
            .filter(|c| c.retryable())
            .collect();
        assert_eq!(
            retryable,
            [
                ErrorCode::LimitExceeded,
                ErrorCode::Busy,
                ErrorCode::Timeout,
                ErrorCode::ShuttingDown,
                ErrorCode::ResumeFailed
            ]
        );
        assert_eq!(ErrorCode::ALL.len(), 27);
        let mut names: Vec<&str> = ErrorCode::ALL.iter().map(|c| c.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), 27, "every code has a distinct wire name");
    }

    #[test]
    fn error_code_serde_names_match_the_table() {
        for code in ErrorCode::ALL {
            let json = serde_json::to_string(&code).unwrap();
            assert_eq!(json, format!("\"{}\"", code.as_str()));
            let back: ErrorCode = serde_json::from_str(&json).unwrap();
            assert_eq!(back, code);
            assert_eq!(code.to_string(), code.as_str());
        }
        assert!(serde_json::from_str::<ErrorCode>("\"nope\"").is_err());
        assert!(serde_json::from_str::<ErrorCode>("\"Bad_Request\"").is_err());
    }

    #[test]
    fn kind_and_evt_are_lowercase() {
        assert_eq!(serde_json::to_string(&Kind::Req).unwrap(), "\"req\"");
        assert_eq!(serde_json::to_string(&Kind::Res).unwrap(), "\"res\"");
        assert_eq!(serde_json::to_string(&Kind::Evt).unwrap(), "\"evt\"");
        for (e, s) in [
            (Evt::Output, "\"output\""),
            (Evt::Exit, "\"exit\""),
            (Evt::Chunk, "\"chunk\""),
            (Evt::Done, "\"done\""),
            (Evt::Goodbye, "\"goodbye\""),
        ] {
            assert_eq!(serde_json::to_string(&e).unwrap(), s);
            assert_eq!(serde_json::from_str::<Evt>(s).unwrap(), e);
        }
        assert!(serde_json::from_str::<Kind>("\"request\"").is_err());
        // 7.5 rule 6, 19: `evt` is open-ended; an unknown name decodes and is never re-sent.
        assert_eq!(
            serde_json::from_str::<Evt>("\"progress\"").unwrap(),
            Evt::Unknown
        );
        assert!(serde_json::to_string(&Evt::Unknown).is_err());
    }

    #[test]
    fn unknown_evt_is_exempt_from_the_id_rule_but_known_ones_are_not() {
        let mut ev = Envelope::evt("execute", None, None, Evt::Output, json!({}));
        assert_eq!(ev.missing_field(), Some("id"));
        ev.evt = Some(Evt::Unknown);
        assert_eq!(ev.missing_field(), None);
        ev.evt = Some(Evt::Goodbye);
        assert_eq!(ev.missing_field(), None);
        ev.evt = None;
        assert_eq!(ev.missing_field(), Some("evt"));
    }

    #[test]
    fn error_messages_are_capped_at_1024_chars() {
        let e = ErrorObject::new(ErrorCode::Internal, "é".repeat(5_000));
        assert_eq!(e.message.chars().count(), limits::MAX_ERR_MESSAGE_LEN);
        assert!(e.message.ends_with('…'));
        let exact = "x".repeat(limits::MAX_ERR_MESSAGE_LEN);
        assert_eq!(
            ErrorObject::new(ErrorCode::Internal, exact.clone()).message,
            exact
        );
    }

    #[test]
    fn redact_literals_drops_values_and_keeps_names() {
        assert_eq!(
            redact_literals(r#"invalid type: string "hunter2", expected u64"#),
            r#"invalid type: string "…", expected u64"#
        );
        assert_eq!(
            redact_literals(r#"invalid type: string "a \"quoted\" secret", expected u64"#),
            r#"invalid type: string "…", expected u64"#
        );
        assert_eq!(
            redact_literals("missing field `program`"),
            "missing field `program`"
        );
        let long = format!("unknown variant `{}`", "v".repeat(100));
        assert_eq!(
            redact_literals(&long),
            format!("unknown variant `{}…`", "v".repeat(64))
        );
    }

    #[test]
    fn a_huge_mistyped_body_yields_a_short_error_that_still_encodes() {
        #[derive(Debug, Deserialize)]
        struct Body {
            #[allow(dead_code)]
            timeout_ms: u64,
        }
        let secret = "x".repeat(65_000);
        let env = Envelope::req(
            "execute",
            RequestId::ZERO,
            None,
            json!({ "timeout_ms": secret }),
        );
        let err = env.body_as::<Body>().unwrap_err();
        assert_eq!(err.code, ErrorCode::BadRequest);
        assert!(err.message.chars().count() <= limits::MAX_ERR_MESSAGE_LEN);
        assert!(
            !err.message.contains("xxxx"),
            "7.6: the value is not echoed"
        );
        assert!(err.message.contains("execute"));
        let mut res = Envelope::res_err(RequestId::ZERO, "execute", None, err);
        res.seq = 1;
        assert!(crate::frame::encode_frame(&res, b"", &crate::frame::Caps::default()).is_ok());
    }

    #[test]
    fn error_object_round_trip_and_defaults() {
        let e = ErrorObject::new(ErrorCode::Busy, "too many");
        assert!(e.retryable);
        assert_eq!(
            serde_json::to_value(&e).unwrap(),
            json!({"code":"busy","message":"too many","retryable":true})
        );
        let e = ErrorObject::new(ErrorCode::UnsupportedVersion, "v")
            .with_details(json!({"supported":[1]}));
        let v = serde_json::to_value(&e).unwrap();
        assert_eq!(v["details"], json!({"supported":[1]}));
        let back: ErrorObject = serde_json::from_value(v).unwrap();
        assert_eq!(back, e);
        // 7.8 example error object; unknown members ignored.
        let parsed: ErrorObject = serde_json::from_str(
            r#"{"code":"path_denied","message":"C:\\Windows\\win.ini is not under a write root","retryable":false,"extra":1}"#,
        )
        .unwrap();
        assert_eq!(parsed.code, ErrorCode::PathDenied);
        assert_eq!(
            parsed.message,
            "C:\\Windows\\win.ini is not under a write root"
        );
        assert!(parsed.details.is_none());
        assert_eq!(
            parsed.to_string(),
            "path_denied: C:\\Windows\\win.ini is not under a write root"
        );
    }

    #[test]
    fn constructors_fill_the_common_fields() {
        let id: RequestId = "01a173ca51dc7c1d9e2f3a4b5c6d7e8f".parse().unwrap();
        let sid: Sid = "26b7f9d232512454bb1fdf6339b4d676".parse().unwrap();
        let req = Envelope::req("execute", id, Some(sid), json!({"program":"x"}));
        assert_eq!(req.v, 1);
        assert_eq!(req.kind, Kind::Req);
        assert_eq!(req.id, Some(id));
        assert_eq!(req.sid, Some(sid));
        assert_eq!(req.seq, 0);
        assert!(req.ts > 0);
        assert!(req.ok.is_none() && req.err.is_none() && req.evt.is_none());

        let ok = Envelope::res_ok(&req, json!({"job_id": id}));
        assert_eq!(ok.kind, Kind::Res);
        assert_eq!(ok.id, Some(id));
        assert_eq!(ok.op, "execute");
        assert_eq!(ok.sid, Some(sid));
        assert_eq!(ok.ok, Some(true));
        assert!(ok.is_ok());

        let err = Envelope::res_err(
            id,
            "execute",
            None,
            ErrorObject::new(ErrorCode::NotFound, "x"),
        );
        assert_eq!(err.ok, Some(false));
        assert_eq!(err.body, json!({}));
        assert_eq!(err.err.as_ref().unwrap().code, ErrorCode::NotFound);
        assert!(!err.is_ok());

        let ev = Envelope::evt(
            "goodbye",
            None,
            Some(sid),
            Evt::Goodbye,
            json!({"reason":"idle"}),
        );
        assert_eq!(ev.kind, Kind::Evt);
        assert_eq!(ev.evt, Some(Evt::Goodbye));
        assert!(ev.id.is_none());
    }

    #[test]
    fn serialisation_omits_absent_options_and_follows_example_order() {
        let id: RequestId = "01a173ca9ffc0f0e0d0c0b0a09080706".parse().unwrap();
        let sid: Sid = "26b7f9d232512454bb1fdf6339b4d676".parse().unwrap();
        let mut env = Envelope::req("heartbeat", id, Some(sid), json!({}));
        env.seq = 7;
        env.ts = 1_792_944_021_500;
        assert_eq!(
            serde_json::to_string(&env).unwrap(),
            r#"{"v":1,"kind":"req","id":"01a173ca9ffc0f0e0d0c0b0a09080706","op":"heartbeat","sid":"26b7f9d232512454bb1fdf6339b4d676","seq":7,"ts":1792944021500,"pay":0,"body":{}}"#
        );
        let text = serde_json::to_string(&env).unwrap();
        assert!(!text.contains("null"));
    }

    #[test]
    fn deserialisation_ignores_unknown_fields_and_requires_the_common_ones() {
        let env: Envelope = serde_json::from_str(
            r#"{"v":1,"kind":"req","id":"01a173ca51dc7c1d9e2f3a4b5c6d7e8f","op":"x","seq":1,"ts":0,"pay":0,"body":{"a":{"b":1}},"future":true}"#,
        )
        .unwrap();
        assert_eq!(env.op, "x");
        assert_eq!(env.body, json!({"a":{"b":1}}));
        let missing_body = serde_json::from_str::<Envelope>(
            r#"{"v":1,"kind":"req","id":"01a173ca51dc7c1d9e2f3a4b5c6d7e8f","op":"x","seq":1,"ts":0,"pay":0}"#,
        );
        assert!(missing_body
            .unwrap_err()
            .to_string()
            .contains("missing field `body`"));
        let bad_id = serde_json::from_str::<Envelope>(
            r#"{"v":1,"kind":"req","id":"XYZ","op":"x","seq":1,"ts":0,"pay":0,"body":{}}"#,
        );
        assert!(bad_id.is_err());
        let string_ts = serde_json::from_str::<Envelope>(
            r#"{"v":1,"kind":"req","id":"01a173ca51dc7c1d9e2f3a4b5c6d7e8f","op":"x","seq":1,"ts":"2026-10-25T16:00:00Z","pay":0,"body":{}}"#,
        );
        assert!(string_ts.is_err(), "7.1: ts is never a string");
    }

    #[test]
    fn body_as_maps_failures_to_bad_request() {
        #[derive(Debug, Deserialize)]
        struct Body {
            reason: String,
        }
        let env = Envelope::req("goodbye", RequestId::ZERO, None, json!({"reason":"done"}));
        assert_eq!(env.body_as::<Body>().unwrap().reason, "done");
        let env = Envelope::req("goodbye", RequestId::ZERO, None, json!({"reason":5}));
        let err = env.body_as::<Body>().unwrap_err();
        assert_eq!(err.code, ErrorCode::BadRequest);
        assert!(!err.retryable);
        assert!(err.message.contains("goodbye"));
    }

    #[test]
    fn depth_counts_the_envelope_as_one() {
        assert_eq!(json_depth(&json!(1)), 0);
        assert_eq!(json_depth(&json!("s")), 0);
        assert_eq!(json_depth(&json!({})), 1);
        assert_eq!(json_depth(&json!([])), 1);
        assert_eq!(json_depth(&json!({"body":{}})), 2);
        assert_eq!(json_depth(&json!({"a":[[1]],"b":{}})), 3);
        assert_eq!(
            json_depth(&json!({"a":{"b":{"c":{"d":{"e":{"f":{"g":1}}}}}}})),
            7
        );
        assert_eq!(MAX_DEPTH, 8);
    }
}
