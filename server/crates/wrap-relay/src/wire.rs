//! Small helpers for relay-plane frames (`docs/PROTOCOL.md` 14.1): the relay uses the 12-byte
//! framing of section 6 with no `sid`; every connection numbers its outbound frames from 1 (6.4).

use serde_json::Value;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use wrap_proto::envelope::{Envelope, ErrorObject, Kind, PROTOCOL_VERSION};
use wrap_proto::frame::{write_frame, Caps, FrameError};
use wrap_proto::ids::RequestId;

/// A successful relay-plane response (7.1) to request `id` of `op`, without `sid`.
pub fn ok(id: RequestId, op: &str, body: Value) -> Envelope {
    Envelope {
        v: PROTOCOL_VERSION,
        kind: Kind::Res,
        evt: None,
        id: Some(id),
        op: op.to_owned(),
        sid: None,
        seq: 0,
        ts: wrap_proto::now_ms(),
        pay: 0,
        ok: Some(true),
        err: None,
        body,
    }
}

/// A failed relay-plane response (7.6) to request `id` of `op`, without `sid`.
pub fn err(id: RequestId, op: &str, error: ErrorObject) -> Envelope {
    Envelope::res_err(id, op, None, error)
}

/// The id of a request frame (`RequestId::ZERO` when a malformed peer omitted it).
pub fn req_id(env: &Envelope) -> RequestId {
    env.id.unwrap_or(RequestId::ZERO)
}

/// Writes one frame with the given outbound `seq` and a fresh `ts`, then flushes (6.3, 6.4).
pub async fn write_seq<W: AsyncWrite + Unpin>(
    w: &mut W,
    mut env: Envelope,
    seq: u64,
) -> Result<(), FrameError> {
    env.seq = seq;
    env.ts = wrap_proto::now_ms();
    env.pay = 0;
    write_frame(w, &env, &[], &Caps::default()).await
}

/// Writes the single response of a data connection (its first and only relay frame, `seq` 1)
/// and closes the stream with `close_notify` (14.5: refused data connections are closed).
pub async fn answer_and_close<W: AsyncWrite + Unpin>(w: &mut W, env: Envelope) {
    if let Err(e) = write_seq(w, env, 1).await {
        tracing::debug!(error = %e, "could not deliver the relay_data answer");
    }
    let _ = w.shutdown().await;
}

/// Serialises a typed body (section 9, 14.3). The relay's bodies are plain structs whose
/// serialisation cannot fail; should it ever, the body is `{}` and the failure is logged.
pub fn body<T: serde::Serialize>(v: &T) -> Value {
    serde_json::to_value(v).unwrap_or_else(|e| {
        tracing::error!(error = %e, "body serialisation failed");
        Value::Object(serde_json::Map::new())
    })
}
