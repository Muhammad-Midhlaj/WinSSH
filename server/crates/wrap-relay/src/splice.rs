//! Data connections (`docs/PROTOCOL.md` 14.2, 14.4, 14.5): the single `relay_data` handshake,
//! then `tokio::io::copy_bidirectional` between the host's and the agent's streams with byte
//! counters, idle teardown (`relay_idle_ms`) and the `pair` / `close` audit records (14.7).
//! Once paired the relay parses nothing further: it copies opaque inner-TLS bytes.

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use wrap_proto::envelope::{ErrorCode, ErrorObject};
use wrap_proto::frame::Frame;
use wrap_proto::messages::{RelayDataReq, RelayDataRes};

use crate::audit::{CloseReason, PeerAddr, RelayRecord};
use crate::pairing::{Arrival, DataStream, PairedConns, Parked};
use crate::server::RelayState;
use crate::tls::PeerIdentity;
use crate::wire;

/// `op` of the data-connection handshake (14.3).
pub const OP_RELAY_DATA: &str = "relay_data";

/// Which side of a splice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// The host's data connection.
    Host,
    /// The agent's data connection.
    Agent,
}

const CLOSED_NONE: u8 = 0;
const CLOSED_HOST: u8 = 1;
const CLOSED_AGENT: u8 = 2;

/// Byte counters and activity of one splice.
#[derive(Debug)]
struct Stats {
    start: Instant,
    from_host: AtomicU64,
    from_agent: AtomicU64,
    last_activity_ms: AtomicU64,
    first_closed: AtomicU8,
}

impl Stats {
    fn touch(&self) {
        let ms = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last_activity_ms.store(ms, Ordering::Relaxed);
    }

    fn closed(&self, side: Side) {
        let v = match side {
            Side::Host => CLOSED_HOST,
            Side::Agent => CLOSED_AGENT,
        };
        let _ = self.first_closed.compare_exchange(
            CLOSED_NONE,
            v,
            Ordering::Relaxed,
            Ordering::Relaxed,
        );
    }
}

/// A stream that counts the bytes read from it and notes when its peer closed.
struct Counted<S> {
    inner: S,
    side: Side,
    stats: Arc<Stats>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Counted<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let res = Pin::new(&mut this.inner).poll_read(cx, buf);
        match &res {
            Poll::Ready(Ok(())) => {
                let n = buf.filled().len().saturating_sub(before);
                if n > 0 {
                    let counter = match this.side {
                        Side::Host => &this.stats.from_host,
                        Side::Agent => &this.stats.from_agent,
                    };
                    counter.fetch_add(u64::try_from(n).unwrap_or(u64::MAX), Ordering::Relaxed);
                    this.stats.touch();
                } else if buf.remaining() > 0 {
                    this.stats.closed(this.side);
                }
            }
            Poll::Ready(Err(_)) => this.stats.closed(this.side),
            Poll::Pending => {}
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let res = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Err(_)) = &res {
            // This side's peer is gone: count it as this side closing.
            this.stats.closed(this.side);
        }
        res
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// How a splice ended (14.7 `close`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpliceOutcome {
    /// Why it ended.
    pub reason: CloseReason,
    /// Bytes copied host → agent.
    pub host_to_agent: u64,
    /// Bytes copied agent → host.
    pub agent_to_host: u64,
}

async fn idle_watch(stats: &Stats, idle: Duration) {
    loop {
        let last = stats.last_activity_ms.load(Ordering::Relaxed);
        let deadline = stats.start + Duration::from_millis(last) + idle;
        tokio::time::sleep_until(deadline).await;
        if stats.last_activity_ms.load(Ordering::Relaxed) == last {
            return;
        }
    }
}

/// Copies bytes both ways between `host` and `agent` until both directions end, either side
/// fails, no byte moves for `idle` (14.5 `relay_idle_ms`), or `stop` fires (relay shutdown).
/// The reason is the side that closed first (`host_closed` / `agent_closed`), `idle` or
/// `relay_stop`.
pub async fn splice<H, A>(
    host: H,
    agent: A,
    idle: Duration,
    stop: CancellationToken,
) -> SpliceOutcome
where
    H: AsyncRead + AsyncWrite + Unpin,
    A: AsyncRead + AsyncWrite + Unpin,
{
    let stats = Arc::new(Stats {
        start: Instant::now(),
        from_host: AtomicU64::new(0),
        from_agent: AtomicU64::new(0),
        last_activity_ms: AtomicU64::new(0),
        first_closed: AtomicU8::new(CLOSED_NONE),
    });
    let mut h = Counted {
        inner: host,
        side: Side::Host,
        stats: Arc::clone(&stats),
    };
    let mut a = Counted {
        inner: agent,
        side: Side::Agent,
        stats: Arc::clone(&stats),
    };
    let reason = tokio::select! {
        res = tokio::io::copy_bidirectional(&mut h, &mut a) => {
            if let Err(e) = res {
                tracing::debug!(error = %e, "splice ended with an error");
            }
            match stats.first_closed.load(Ordering::Relaxed) {
                CLOSED_HOST => CloseReason::HostClosed,
                _ => CloseReason::AgentClosed,
            }
        }
        () = idle_watch(&stats, idle) => CloseReason::Idle,
        () = stop.cancelled() => CloseReason::RelayStop,
    };
    SpliceOutcome {
        reason,
        host_to_agent: stats.from_host.load(Ordering::Relaxed),
        agent_to_host: stats.from_agent.load(Ordering::Relaxed),
    }
}

fn ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// Handles a connection whose first frame is `relay_data` (14.4, 14.5).
pub async fn serve_data(
    state: Arc<RelayState>,
    mut stream: DataStream,
    id: PeerIdentity,
    peer: PeerAddr,
    first: Frame,
) {
    let req_id = wire::req_id(&first.envelope);
    let body: RelayDataReq = match first.envelope.body_as() {
        Ok(b) => b,
        Err(e) => {
            tracing::info!(peer = %peer, principal = %id.uri, "relay_data refused: {}", e.message);
            wire::answer_and_close(&mut stream, wire::err(req_id, OP_RELAY_DATA, e)).await;
            return;
        }
    };
    let parked = Parked {
        stream,
        peer,
        req_id,
    };
    match state
        .registry
        .arrive(&body.pairing_id, body.role, &id.uri, parked)
    {
        Arrival::Rejected(mut p, e) => {
            tracing::warn!(peer = %p.peer, principal = %id.uri, code = %e.code.as_str(), "relay_data refused: {}", e.message);
            wire::answer_and_close(&mut p.stream, wire::err(p.req_id, OP_RELAY_DATA, e)).await;
        }
        Arrival::Waiting => {
            tracing::debug!(principal = %id.uri, role = ?body.role, "data connection waiting for its partner");
        }
        Arrival::Paired(conns) => run_pairing(state, *conns).await,
    }
}

async fn run_pairing(state: Arc<RelayState>, conns: PairedConns) {
    let PairedConns {
        pairing_id,
        host_id,
        agent_uri,
        mut host,
        mut agent,
        wait,
    } = conns;
    let paired = wire::body(&RelayDataRes { paired: true });
    let host_ok = wire::write_seq(
        &mut host.stream,
        wire::ok(host.req_id, OP_RELAY_DATA, paired.clone()),
        1,
    )
    .await
    .is_ok();
    let agent_ok = wire::write_seq(
        &mut agent.stream,
        wire::ok(agent.req_id, OP_RELAY_DATA, paired),
        1,
    )
    .await
    .is_ok();
    let pair = RelayRecord::Pair {
        pairing_id: pairing_id.clone(),
        host_id: host_id.to_string(),
        agent_uri: agent_uri.to_string(),
        host_peer: host.peer.clone(),
        agent_peer: agent.peer.clone(),
        wait_ms: ms(wait),
    };
    if let Err(e) = state.audit.append_async(pair).await {
        tracing::error!(error = %e, pairing_id = %pairing_id, "audit write failed for pair");
    }
    tracing::info!(pairing_id = %pairing_id, host = %host_id, agent = %agent_uri, "paired");

    let started = Instant::now();
    let outcome = if host_ok && agent_ok {
        let idle = Duration::from_millis(state.config.relay.relay_idle_ms);
        splice(host.stream, agent.stream, idle, state.shutdown.clone()).await
    } else {
        SpliceOutcome {
            reason: if host_ok {
                CloseReason::AgentClosed
            } else {
                CloseReason::HostClosed
            },
            host_to_agent: 0,
            agent_to_host: 0,
        }
    };
    state.registry.finish(&pairing_id);
    tracing::info!(
        pairing_id = %pairing_id,
        reason = ?outcome.reason,
        bytes_host_to_agent = outcome.host_to_agent,
        bytes_agent_to_host = outcome.agent_to_host,
        "splice closed"
    );
    let close = RelayRecord::Close {
        pairing_id: pairing_id.clone(),
        host_id: host_id.to_string(),
        agent_uri: agent_uri.to_string(),
        reason: outcome.reason,
        bytes_host_to_agent: outcome.host_to_agent,
        bytes_agent_to_host: outcome.agent_to_host,
        duration_ms: ms(started.elapsed()),
    };
    if let Err(e) = state.audit.append_async(close).await {
        tracing::error!(error = %e, pairing_id = %pairing_id, "audit write failed for close");
    }
}

/// Discards the pairing at `deadline` (its `relay_connect` time plus `pairing_ttl_ms`) if it is
/// still `PENDING` (14.5): the side that did arrive gets `timeout` and is closed, and a `close`
/// record with reason `expired` is written. Armed once the host has accepted `relay_open`; a
/// pairing the host never accepted is abandoned by the connect handler instead.
pub fn spawn_expiry(state: Arc<RelayState>, pairing_id: String, deadline: Instant) {
    tokio::spawn(async move {
        tokio::time::sleep_until(deadline).await;
        let Some(expired) = state.registry.expire(&pairing_id) else {
            return;
        };
        tracing::info!(pairing_id = %pairing_id, host = %expired.host_id, agent = %expired.agent_uri, "pairing expired");
        for mut p in expired.parked {
            let e = ErrorObject::new(
                ErrorCode::Timeout,
                "pairing expired before both data connections arrived (14.5)",
            );
            wire::answer_and_close(&mut p.stream, wire::err(p.req_id, OP_RELAY_DATA, e)).await;
        }
        let close = RelayRecord::Close {
            pairing_id: pairing_id.clone(),
            host_id: expired.host_id.to_string(),
            agent_uri: expired.agent_uri.to_string(),
            reason: CloseReason::Expired,
            bytes_host_to_agent: 0,
            bytes_agent_to_host: 0,
            duration_ms: ms(expired.age),
        };
        if let Err(e) = state.audit.append_async(close).await {
            tracing::error!(error = %e, pairing_id = %pairing_id, "audit write failed for close");
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn bytes_flow_both_ways_and_are_counted() {
        let (host_relay, mut host) = tokio::io::duplex(1024);
        let (agent_relay, mut agent) = tokio::io::duplex(1024);
        let stop = CancellationToken::new();
        let task = tokio::spawn(splice(
            host_relay,
            agent_relay,
            Duration::from_secs(60),
            stop,
        ));
        agent.write_all(b"hello host").await.unwrap();
        let mut buf = [0u8; 10];
        host.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello host");
        let big = vec![7u8; 5000];
        host.write_all(&big).await.unwrap();
        let mut got = vec![0u8; 5000];
        agent.read_exact(&mut got).await.unwrap();
        assert_eq!(got, big);
        agent.shutdown().await.unwrap();
        let mut rest = Vec::new();
        host.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty());
        host.shutdown().await.unwrap();
        let out = task.await.unwrap();
        assert_eq!(out.reason, CloseReason::AgentClosed);
        assert_eq!((out.host_to_agent, out.agent_to_host), (5000, 10));
    }

    #[tokio::test]
    async fn idle_splices_are_torn_down() {
        let (host_relay, mut host) = tokio::io::duplex(64);
        let (agent_relay, _agent) = tokio::io::duplex(64);
        let idle = Duration::from_millis(400);
        let started = Instant::now();
        let task = tokio::spawn(splice(
            host_relay,
            agent_relay,
            idle,
            CancellationToken::new(),
        ));
        tokio::time::sleep(Duration::from_millis(250)).await;
        host.write_all(b"x").await.unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(!task.is_finished(), "activity pushed the deadline out");
        let out = task.await.unwrap();
        assert!(started.elapsed() >= Duration::from_millis(650));
        assert_eq!(out.reason, CloseReason::Idle);
        assert_eq!(out.host_to_agent, 1);
    }

    #[tokio::test]
    async fn stop_tears_down_with_relay_stop() {
        let (host_relay, _h) = tokio::io::duplex(64);
        let (agent_relay, _a) = tokio::io::duplex(64);
        let stop = CancellationToken::new();
        let task = tokio::spawn(splice(
            host_relay,
            agent_relay,
            Duration::from_secs(60),
            stop.clone(),
        ));
        stop.cancel();
        assert_eq!(task.await.unwrap().reason, CloseReason::RelayStop);
    }
}
