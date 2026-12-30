//! Client-initiated enrollment (`docs/PROTOCOL.md` 5.10): an agent that has no certificate yet
//! connects to the listen port **without** a client certificate, sends one `enroll` request
//! (its name, a PKCS#10 request for a key it generated, a one-time pairing token), and polls
//! with `enroll_poll` until the operator has run `wrapd pair approve <token>` on the host. The
//! host signs the request's public key with Agents-CA, adds a narrow starting `[[rule]]` (or, with
//! `--preset full`, the widest rule the policy allows, pinned to the certificate) for the new
//! principal to `policy.toml`, and hands the certificate out exactly once. From then on
//! every session is ordinary mutual TLS.
//!
//! Layout: `token.rs` (tokens, hashing, constant-time lookup), `store.rs` (the file store under
//! `<data_dir>\enroll`), `rule.rs` (the marked policy block), `cli.rs` (`wrapd pair`), and, on
//! Windows, `serve.rs` (the enrollment connection handler the transports call for a connection
//! that presented no certificate). This file holds the wire bodies and their validation, which
//! the handler and the tests share.

pub mod cli;
mod rule;
#[cfg(windows)]
mod serve;
mod store;
#[cfg(test)]
mod tests;
mod token;

use serde::Deserialize;
use wrap_proto::envelope::{ErrorCode, ErrorObject};
use wrap_proto::limits;

use crate::cert;

pub use rule::{
    begin_marker, body_from_rule_file, check_body, default_rule_body, end_marker, existing_block,
    existing_block_pins, full_rule_body, insert_rule_block, read_policy, remove_rule_block,
    repin_body, replace_policy, rule_block, windows_dir, HostLayout, Placement, Preset,
    FULL_PRESET_MARK, PIN_PLACEHOLDER,
};
#[cfg(windows)]
pub use serve::{prune_and_audit, serve};
pub use store::{
    DeniedRecord, EnrollStore, IssuedRecord, NewRequest, PendingRecord, PollOutcome, Pruned,
    SubmitError, SubmitOutcome, DENIED_DIR, ENROLL_DIR, ISSUED_DIR, PENDING_DIR,
};
pub use token::{
    base32_encode, display_token, generate_token, hashes_equal, is_request_id, normalise_token,
    token_hash, MAX_TOKEN_LEN,
};

/// The pre-authentication request op that submits a request (5.10).
pub const OP_ENROLL: &str = "enroll";
/// The pre-authentication request op that polls for the outcome (5.10).
pub const OP_ENROLL_POLL: &str = "enroll_poll";
/// `status` while the request waits for the operator.
pub const STATUS_PENDING: &str = "pending";
/// `status` when the certificate is handed out (once).
pub const STATUS_ISSUED: &str = "issued";
/// `status` when the operator refused the request.
pub const STATUS_DENIED: &str = "denied";
/// `auth_fail.details.reason` / audit reason of a non-enroll op on an enrollment connection.
pub const REASON_ENROLL_ONLY: &str = "enroll_only";
/// Longest PKCS#10 PEM accepted (an EC request is well under 1 KiB; an RSA-4096 one about 2).
pub const MAX_CSR_LEN: usize = 16 * 1024;

/// `enroll` request body (5.10).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct EnrollReq {
    /// The agent name (5.3 grammar).
    pub name: String,
    /// PEM PKCS#10 request.
    pub csr: String,
    /// The pairing token, any spelling (normalised here).
    pub token: String,
    /// The untrusted client string (≤ 128 chars, like `hello.client`).
    pub client: String,
}

/// `enroll_poll` request body (5.10).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct EnrollPollReq {
    /// The pairing token, any spelling.
    pub token: String,
}

/// An `enroll` body after validation: what goes into the store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedEnroll {
    pub name: String,
    pub csr_pem: String,
    pub token_sha256: String,
    pub key_fp: String,
    pub client: String,
}

fn bad_request(msg: impl Into<String>) -> ErrorObject {
    ErrorObject::new(ErrorCode::BadRequest, msg)
}

/// Normalises and bounds a token; the result is what gets hashed.
fn checked_token(token: &str) -> Result<String, ErrorObject> {
    let normalised = normalise_token(token);
    if normalised.is_empty() {
        return Err(bad_request("token is empty"));
    }
    if normalised.len() > MAX_TOKEN_LEN {
        return Err(bad_request("token too long"));
    }
    Ok(normalised)
}

/// Validates an `enroll` body (5.10): the name against 5.3, the CSR (parse, self-signature,
/// P-256 or RSA ≥ 2048), the token and the client string. Every failure is `bad_request`.
pub fn validate_enroll(req: &EnrollReq) -> Result<ValidatedEnroll, ErrorObject> {
    if !wrap_proto::uri::is_valid_name(&req.name) {
        return Err(bad_request(format!(
            "name {:?} does not match ^[A-Za-z0-9._-]{{1,64}}$ (5.3)",
            req.name.chars().take(80).collect::<String>()
        )));
    }
    if req.client.chars().count() > limits::MAX_CLIENT_LEN {
        return Err(bad_request("client too long"));
    }
    if req.csr.len() > MAX_CSR_LEN {
        return Err(bad_request("csr too long"));
    }
    let facts = cert::inspect_csr(&req.csr).map_err(|e| bad_request(e.to_string()))?;
    let token = checked_token(&req.token)?;
    Ok(ValidatedEnroll {
        name: req.name.clone(),
        csr_pem: req.csr.clone(),
        token_sha256: token_hash(&token),
        key_fp: facts.key_fp,
        client: req.client.clone(),
    })
}

/// Validates an `enroll_poll` body: returns the token hash to look up.
pub fn validate_poll(req: &EnrollPollReq) -> Result<String, ErrorObject> {
    checked_token(&req.token).map(|t| token_hash(&t))
}
