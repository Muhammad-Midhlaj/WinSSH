//! Errors of the client and their mapping (PROTOCOL.md 17.4): every failure carries a `code` (the
//! wire `err.code` of 7.7, a goodbye reason, or a client-side code such as `connection_lost`), a
//! [`ErrorKind`] that decides the process exit code of the command-line tool, and `retryable`.

use std::fmt;

use serde_json::{json, Value};
use wrap_proto::envelope::ErrorObject;

/// The class of a failure, which fixes the exit code of `wrap-client` (see [`ErrorKind::exit_code`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    /// Bad command line, missing option, unreadable local input, a refused local check.
    Usage,
    /// Transport, TLS handshake, trust material, or a connection lost beyond the retry budget.
    Connection,
    /// `auth_failed`, `auth_clock`, `revoked`, `unsupported_version` (17.4 `WrapAuthException`).
    Auth,
    /// `policy_denied`, `path_denied` (17.4 `WrapPolicyException`).
    Policy,
    /// `elevation_required`, `elevation_unavailable` (17.4 `WrapElevationException`).
    Elevation,
    /// `not_found` (17.4 `WrapNotFoundException`).
    NotFound,
    /// `exists` (17.4 `WrapExistsException`).
    Exists,
    /// `unknown_outcome`, `id_too_old`, `id_conflict`, or an `execute` whose exit reason is
    /// `session_closed`, `service_stop` or `unknown` (17.4 `WrapOutcomeUnknownException`, 10.8).
    OutcomeUnknown,
    /// `id_in_future` (17.4 `WrapClockException`).
    Clock,
    /// A retryable code (`busy`, `limit_exceeded`, `shutting_down`, `resume_failed`) after the
    /// retry budget was spent (17.4 `WrapRetryableException`).
    Retryable,
    /// Every other wire code and client-side protocol failures (`hash_mismatch`, ...).
    Protocol,
    /// The `timeout` code after the retry budget, or the command's own `--timeout`.
    Timeout,
    /// `evt goodbye` `policy`/`revoked`/`limit` (17.4 `WrapSessionClosedException`).
    SessionClosed,
    /// `evt goodbye` `superseded` on a connection this client did not replace (17.5 step 0).
    Takeover,
    /// Interrupted by Ctrl+C.
    Interrupted,
}

impl ErrorKind {
    /// The `kind` string of the JSON error object.
    pub fn as_str(self) -> &'static str {
        match self {
            ErrorKind::Usage => "usage",
            ErrorKind::Connection => "connection",
            ErrorKind::Auth => "auth",
            ErrorKind::Policy => "policy",
            ErrorKind::Elevation => "elevation",
            ErrorKind::NotFound => "not_found",
            ErrorKind::Exists => "exists",
            ErrorKind::OutcomeUnknown => "outcome_unknown",
            ErrorKind::Clock => "clock",
            ErrorKind::Retryable => "retryable",
            ErrorKind::Protocol => "protocol",
            ErrorKind::Timeout => "timeout",
            ErrorKind::SessionClosed => "session_closed",
            ErrorKind::Takeover => "takeover",
            ErrorKind::Interrupted => "interrupted",
        }
    }

    /// The process exit code (README "Exit codes"): 2 usage; 3 connection/TLS/trust; 4
    /// authentication and authorization; 5 not found / exists; 6 outcome unknown; 7 other
    /// protocol errors; 8 timeout; 9 session closed or taken over; 130 interrupted.
    pub fn exit_code(self) -> i32 {
        match self {
            ErrorKind::Usage => 2,
            ErrorKind::Connection => 3,
            ErrorKind::Auth | ErrorKind::Policy | ErrorKind::Elevation => 4,
            ErrorKind::NotFound | ErrorKind::Exists => 5,
            ErrorKind::OutcomeUnknown => 6,
            ErrorKind::Clock | ErrorKind::Retryable | ErrorKind::Protocol => 7,
            ErrorKind::Timeout => 8,
            ErrorKind::SessionClosed | ErrorKind::Takeover => 9,
            ErrorKind::Interrupted => 130,
        }
    }
}

/// A client failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrapError {
    /// Class of the failure.
    pub kind: ErrorKind,
    /// `err.code` of 7.7, the goodbye reason, or a client code (`connection_lost`,
    /// `hash_mismatch`, `tls`, `trust`, `usage`, ...).
    pub code: String,
    /// Human-readable text; never carries secrets (tokens, keys, file contents).
    pub message: String,
    /// The `retryable` of the wire error, or whether a later attempt could succeed.
    pub retryable: bool,
    /// `read_file`: bytes delivered before a `done.error` (17.7 `PartialLength`).
    pub partial_length: Option<u64>,
    /// `execute`: the job the failed call may have started (the request reached the host and
    /// was not refused). It may be running: in a session, `output`/`kill --job` reach it.
    pub job_id: Option<String>,
    /// `execute`: `true` when the host had accepted the job (its response carried a `pid`).
    pub accepted: Option<bool>,
}

impl fmt::Display for WrapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.message, self.code)
    }
}

impl std::error::Error for WrapError {}

/// The kind of a wire error code, per the table of 17.4. Unknown codes are protocol errors.
pub fn kind_of_code(code: &str) -> ErrorKind {
    match code {
        "unknown_outcome" | "id_too_old" | "id_conflict" => ErrorKind::OutcomeUnknown,
        "id_in_future" => ErrorKind::Clock,
        "policy_denied" | "path_denied" => ErrorKind::Policy,
        "not_found" => ErrorKind::NotFound,
        "exists" => ErrorKind::Exists,
        "auth_failed" | "auth_clock" | "revoked" | "unsupported_version" => ErrorKind::Auth,
        "elevation_required" | "elevation_unavailable" => ErrorKind::Elevation,
        "timeout" => ErrorKind::Timeout,
        "busy" | "limit_exceeded" | "shutting_down" | "resume_failed" => ErrorKind::Retryable,
        _ => ErrorKind::Protocol,
    }
}

/// The fixed retryable codes of 7.7 / 17.4: the only ones the client retries.
pub fn is_retryable_code(code: &str) -> bool {
    matches!(
        code,
        "busy" | "limit_exceeded" | "timeout" | "shutting_down" | "resume_failed"
    )
}

impl WrapError {
    /// A new error.
    pub fn new(kind: ErrorKind, code: impl Into<String>, message: impl Into<String>) -> Self {
        WrapError {
            kind,
            code: code.into(),
            message: message.into(),
            retryable: false,
            partial_length: None,
            job_id: None,
            accepted: None,
        }
    }

    /// The error a wire `err` object maps to (17.4).
    pub fn from_wire(err: &ErrorObject) -> Self {
        let code = err.code.as_str();
        WrapError {
            kind: kind_of_code(code),
            code: code.to_owned(),
            message: if err.message.is_empty() {
                format!("wrap: {code}")
            } else {
                err.message.clone()
            },
            retryable: err.retryable,
            partial_length: None,
            job_id: None,
            accepted: None,
        }
    }

    /// The error a wire `err` given as JSON maps to (a `read_file` `done.error`, 9.5).
    pub fn from_wire_value(v: &Value) -> Self {
        let code = v
            .get("code")
            .and_then(Value::as_str)
            .unwrap_or("internal")
            .to_owned();
        let message = v
            .get("message")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| format!("wrap: {code}"));
        WrapError {
            kind: kind_of_code(&code),
            retryable: v.get("retryable").and_then(Value::as_bool).unwrap_or(false),
            code,
            message,
            partial_length: None,
            job_id: None,
            accepted: None,
        }
    }

    /// A usage error (exit 2).
    pub fn usage(message: impl Into<String>) -> Self {
        WrapError::new(ErrorKind::Usage, "usage", message)
    }

    /// A connection / TLS / trust failure (exit 3).
    pub fn connection(code: &str, message: impl Into<String>) -> Self {
        let mut e = WrapError::new(ErrorKind::Connection, code, message);
        e.retryable = code == "connection_lost";
        e
    }

    /// A client-side protocol failure (exit 7).
    pub fn protocol(code: &str, message: impl Into<String>) -> Self {
        WrapError::new(ErrorKind::Protocol, code, message)
    }

    /// The exit code of this error (see [`ErrorKind::exit_code`]).
    pub fn exit_code(&self) -> i32 {
        self.kind.exit_code()
    }

    /// The JSON error object printed on stdout in `--json` mode:
    /// `{"ok":false,"error":{"kind","code","message","retryable"}}` (plus `partial_length`,
    /// `job_id` and `accepted` when known).
    pub fn to_json(&self) -> Value {
        let mut err = json!({
            "kind": self.kind.as_str(),
            "code": self.code,
            "message": self.message,
            "retryable": self.retryable,
        });
        if let Some(n) = self.partial_length {
            err["partial_length"] = json!(n);
        }
        if let Some(j) = &self.job_id {
            err["job_id"] = json!(j);
        }
        if let Some(a) = self.accepted {
            err["accepted"] = json!(a);
        }
        json!({ "ok": false, "error": err })
    }
}

/// Shorthand for results of this crate.
pub type Result<T> = std::result::Result<T, WrapError>;

#[cfg(test)]
mod tests {
    use super::*;
    use wrap_proto::envelope::ErrorCode;

    #[test]
    fn every_wire_code_maps_to_the_17_4_table() {
        let expect = |c: ErrorCode| -> (ErrorKind, i32) {
            let k = kind_of_code(c.as_str());
            (k, k.exit_code())
        };
        for c in ErrorCode::ALL {
            let (kind, exit) = expect(c);
            let want = match c.as_str() {
                "unknown_outcome" | "id_too_old" | "id_conflict" => (ErrorKind::OutcomeUnknown, 6),
                "id_in_future" => (ErrorKind::Clock, 7),
                "policy_denied" | "path_denied" => (ErrorKind::Policy, 4),
                "auth_failed" | "auth_clock" | "revoked" | "unsupported_version" => {
                    (ErrorKind::Auth, 4)
                }
                "elevation_required" | "elevation_unavailable" => (ErrorKind::Elevation, 4),
                "not_found" => (ErrorKind::NotFound, 5),
                "exists" => (ErrorKind::Exists, 5),
                "timeout" => (ErrorKind::Timeout, 8),
                "busy" | "limit_exceeded" | "shutting_down" | "resume_failed" => {
                    (ErrorKind::Retryable, 7)
                }
                _ => (ErrorKind::Protocol, 7),
            };
            assert_eq!((kind, exit), want, "{}", c.as_str());
            // Retryable exactly where 7.7 says so.
            assert_eq!(
                is_retryable_code(c.as_str()),
                c.retryable(),
                "{}",
                c.as_str()
            );
        }
    }

    #[test]
    fn exit_codes_of_the_client_kinds() {
        assert_eq!(ErrorKind::Usage.exit_code(), 2);
        assert_eq!(ErrorKind::Connection.exit_code(), 3);
        assert_eq!(ErrorKind::SessionClosed.exit_code(), 9);
        assert_eq!(ErrorKind::Takeover.exit_code(), 9);
        assert_eq!(ErrorKind::Interrupted.exit_code(), 130);
        assert_eq!(kind_of_code("frame_error").exit_code(), 7);
        assert_eq!(kind_of_code("something_new").exit_code(), 7);
    }

    #[test]
    fn json_error_shape() {
        let e = WrapError::from_wire(&ErrorObject::new(ErrorCode::PathDenied, "C:\\x is denied"));
        let v = e.to_json();
        assert_eq!(v["ok"], json!(false));
        let o = v["error"].as_object().expect("error object");
        let mut keys: Vec<&str> = o.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["code", "kind", "message", "retryable"]);
        assert_eq!(o["kind"], json!("policy"));
        assert_eq!(o["code"], json!("path_denied"));
        assert_eq!(o["message"], json!("C:\\x is denied"));
        assert_eq!(o["retryable"], json!(false));
        let busy = WrapError::from_wire(&ErrorObject::new(ErrorCode::Busy, "busy"));
        assert_eq!(busy.to_json()["error"]["retryable"], json!(true));
        let mut partial = WrapError::from_wire_value(
            &json!({"code": "internal", "message": "read failed", "retryable": false}),
        );
        partial.partial_length = Some(42);
        assert_eq!(partial.to_json()["error"]["partial_length"], json!(42));
        assert_eq!(partial.to_json()["error"]["kind"], json!("protocol"));
    }
}
