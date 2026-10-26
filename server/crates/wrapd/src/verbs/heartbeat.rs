//! `heartbeat` (PROTOCOL.md 9.9, 8.4).

use std::sync::Arc;

use serde_json::json;
use wrap_proto::envelope::Envelope;
use wrap_proto::messages::HeartbeatRes;

use super::Reply;
use crate::app::AppContext;
use crate::session::{Connection, Session};

/// Answers a client `heartbeat`: host clock, uptime, the request ids in flight (admitted without
/// a `res`, plus running jobs) and the time left until `session_max_ms`.
pub async fn handle(
    ctx: &Arc<AppContext>,
    sess: &Arc<Session>,
    _conn: &Arc<Connection>,
    _env: &Envelope,
) -> Reply {
    let mut inflight = sess.inflight.ids();
    for id in sess.jobs.lock().keys() {
        if !inflight.contains(id) {
            inflight.push(*id);
        }
    }
    inflight.sort();
    let res = HeartbeatRes {
        ts: wrap_proto::time::now_ms(),
        uptime_ms: u64::try_from(ctx.started.elapsed().as_millis()).unwrap_or(u64::MAX),
        inflight,
        session_deadline_ms: Some(sess.deadline_remaining_ms()),
    };
    Ok(Some(
        serde_json::to_value(&res).unwrap_or_else(|_| json!({})),
    ))
}
