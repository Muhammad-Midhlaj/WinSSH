//! `goodbye` (PROTOCOL.md 9.10): `res {}` at once, `close_notify` at once, then the session
//! close sequence of 8.6 entirely after the connection has gone.

use std::sync::Arc;

use serde_json::json;
use wrap_proto::envelope::Envelope;
use wrap_proto::messages::GoodbyeReq;

use super::{bad_request, Reply};
use crate::app::AppContext;
use crate::session::{CloseCause, Connection, Session};

/// The client's `goodbye`.
pub async fn handle(
    ctx: &Arc<AppContext>,
    sess: &Arc<Session>,
    conn: &Arc<Connection>,
    env: &Envelope,
) -> Reply {
    let req: GoodbyeReq = env.body_as()?;
    if req.reason.chars().count() > wrap_proto::limits::MAX_GOODBYE_REASON_LEN {
        return Err(bad_request("goodbye reason too long"));
    }
    tracing::info!(sid = %sess.sid, conn_id = %conn.conn_id, "client goodbye");
    conn.respond(env, Ok(json!({}))).await;
    conn.close_graceful();
    let ctx = Arc::clone(ctx);
    let sess = Arc::clone(sess);
    tokio::spawn(async move { sess.close(&ctx, CloseCause::GOODBYE).await });
    Ok(None)
}
