//! Transports (PROTOCOL.md 4, 12.8): every topology ends in the TLS server handshake and
//! [`crate::session::serve`].
//!
//! - `listen`: a `TcpListener` with the pre-authentication limits of 12.8 (handshake timeout,
//!   per-source-IP cap, one frame before `hello`, enforced in the session layer).
//! - `direct_dial`: one outbound connection per configured agent endpoint, the TLS *server*
//!   handshake on it, the endpoint principal check of 4.2 (in `hello`) and full-jitter backoff.
//! - `relay`: section 14, in [`relay_client`]: the control connection to the relay (register,
//!   heartbeat, `relay_open`, countersigned seals) and one data connection per pairing, over
//!   which the inner TLS server handshake runs.

pub mod relay_client;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use parking_lot::Mutex;
use rand::Rng;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

use crate::app::AppContext;
use crate::audit::{AuthFail, AuthFailReason, Record};
use crate::config::{DirectDialCfg, Endpoint, ListenCfg, Mode};
use crate::identity::PeerInfo;

/// Runs the configured transport until `stop` (16.10 step 2: listeners stop first).
pub async fn run(ctx: Arc<AppContext>, stop: CancellationToken) -> anyhow::Result<()> {
    match ctx.config.mode() {
        Mode::Listen => {
            let cfg = ctx.config.listen.clone().unwrap_or_default();
            listen(ctx, cfg, stop).await
        }
        Mode::DirectDial => {
            let cfg = ctx
                .config
                .direct_dial
                .clone()
                .context("direct_dial mode without [direct_dial] endpoints")?;
            direct_dial(ctx, cfg, stop).await
        }
        Mode::Relay => {
            let cfg = ctx
                .config
                .relay
                .clone()
                .context("relay mode without a [relay] table")?;
            relay_client::run(ctx, cfg, stop).await
        }
    }
}

/// Binds the listen socket (separately from [`run`] so the bound address is known at start).
pub async fn bind(cfg: &ListenCfg) -> anyhow::Result<TcpListener> {
    TcpListener::bind(cfg.bind)
        .await
        .with_context(|| format!("binding {}", cfg.bind))
}

fn peer_of(addr: SocketAddr) -> PeerInfo {
    PeerInfo {
        ip: addr.ip().to_string(),
        port: addr.port(),
        relay_id: None,
        relay_peer: None,
    }
}

fn audit_fail(ctx: &AppContext, peer: PeerInfo, reason: AuthFailReason) {
    if let Err(e) = ctx
        .audit
        .append(Record::AuthFail(AuthFail::single(None, peer, reason, None)))
    {
        tracing::error!(error = %e, "auth_fail audit failed");
    }
}

fn handshake_reason(e: &std::io::Error) -> AuthFailReason {
    let reason = e
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        .map_or("chain", crate::tls::auth_fail_reason);
    match reason {
        "crl_stale" => AuthFailReason::CrlStale,
        "revoked" => AuthFailReason::Revoked,
        "cert_time" => AuthFailReason::CertTime,
        "lifetime" => AuthFailReason::Lifetime,
        _ => AuthFailReason::Chain,
    }
}

/// The TLS server handshake (5.5) with the 12.8 timeout, then the session layer. `io` is a TCP
/// stream (listen, direct-dial) or the outer relay stream (relay mode, 4.3).
async fn accept_and_serve<IO>(
    ctx: Arc<AppContext>,
    io: IO,
    peer: PeerInfo,
    endpoint: Option<wrap_proto::uri::WrapUri>,
    preauth: Option<PreauthGuard>,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let timeout = Duration::from_millis(ctx.config.tls.handshake_timeout_ms);
    let acceptor = ctx.tls.acceptor();
    let stream = match tokio::time::timeout(timeout, acceptor.accept(io)).await {
        Err(_) => {
            audit_fail(&ctx, peer, AuthFailReason::HandshakeTimeout);
            return;
        }
        Ok(Err(e)) => {
            tracing::info!(ip = %peer.ip, error = %e, "TLS handshake failed");
            audit_fail(&ctx, peer, handshake_reason(&e));
            return;
        }
        Ok(Ok(s)) => s,
    };
    if stream.get_ref().1.peer_certificates().is_none() {
        // 5.10: no client certificate. Only possible with `enroll.enabled` (the verifier
        // requires one otherwise); the connection stays pre-auth (12.8, `preauth` held) and
        // may carry exactly one enroll / enroll_poll request.
        match ctx.enroll.clone() {
            Some(store) => {
                crate::enroll::serve(Arc::clone(&ctx), stream, peer, store).await;
            }
            None => {
                tracing::warn!(ip = %peer.ip, "handshake without a client certificate while enrollment is disabled; closing");
                audit_fail(&ctx, peer, AuthFailReason::Chain);
            }
        }
        drop(preauth);
        return;
    }
    // Authenticated at the TLS layer: the connection no longer counts as pre-auth.
    drop(preauth);
    crate::session::serve(ctx, stream, peer, endpoint).await;
}

/// Releases a per-IP pre-auth slot (12.8).
struct PreauthGuard {
    table: Arc<Mutex<HashMap<IpAddr, u32>>>,
    ip: IpAddr,
}

impl Drop for PreauthGuard {
    fn drop(&mut self) {
        let mut t = self.table.lock();
        if let Some(n) = t.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                t.remove(&self.ip);
            }
        }
    }
}

/// Listen mode (4.1).
async fn listen(
    ctx: Arc<AppContext>,
    cfg: ListenCfg,
    stop: CancellationToken,
) -> anyhow::Result<()> {
    let listener = match ctx.take_listener() {
        Some(l) => l,
        None => bind(&cfg).await?,
    };
    let local = listener.local_addr()?;
    tracing::info!(%local, "listening");
    let table: Arc<Mutex<HashMap<IpAddr, u32>>> = Arc::new(Mutex::new(HashMap::new()));
    loop {
        let (tcp, addr) = tokio::select! {
            () = stop.cancelled() => break,
            r = listener.accept() => match r {
                Ok(x) => x,
                Err(e) => {
                    tracing::warn!(error = %e, "accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
        };
        let _ = tcp.set_nodelay(true);
        let peer = peer_of(addr);
        let ip = addr.ip();
        // 4.5: who may connect at all, before a single byte is read.
        if let Some(access) = &ctx.access {
            let admitted = tcp.local_addr().is_ok_and(|local| {
                access.current().network.admits(
                    ip,
                    local.ip(),
                    crate::access::adapters::on_tailscale,
                )
            });
            if !admitted {
                tracing::info!(%ip, "connection refused: the address is not admitted by access.toml");
                audit_fail(&ctx, peer, AuthFailReason::Network);
                drop(tcp);
                continue;
            }
        }
        let admitted = {
            let mut t = table.lock();
            let n = t.entry(ip).or_insert(0);
            if *n >= cfg.preauth_per_ip {
                false
            } else {
                *n += 1;
                true
            }
        };
        if !admitted {
            audit_fail(&ctx, peer, AuthFailReason::PreauthLimit);
            drop(tcp);
            continue;
        }
        let guard = PreauthGuard {
            table: Arc::clone(&table),
            ip,
        };
        tokio::spawn(accept_and_serve(
            Arc::clone(&ctx),
            tcp,
            peer,
            None,
            Some(guard),
        ));
    }
    Ok(())
}

/// Full-jitter exponential backoff (4.2): a uniform delay in `[0, min(cap, base * 2^attempt)]`.
fn backoff(base_ms: u64, cap_ms: u64, attempt: u32) -> Duration {
    let ceiling = base_ms
        .saturating_mul(1u64 << attempt.min(20))
        .min(cap_ms)
        .max(1);
    Duration::from_millis(rand::thread_rng().gen_range(0..=ceiling))
}

/// Direct-dial mode (4.2).
async fn direct_dial(
    ctx: Arc<AppContext>,
    cfg: DirectDialCfg,
    stop: CancellationToken,
) -> anyhow::Result<()> {
    let mut tasks = tokio::task::JoinSet::new();
    for ep in cfg.endpoints {
        tasks.spawn(dial_loop(Arc::clone(&ctx), ep, stop.clone()));
    }
    while tasks.join_next().await.is_some() {}
    Ok(())
}

async fn dial_loop(ctx: Arc<AppContext>, ep: Endpoint, stop: CancellationToken) {
    let base = ctx.config.limits.backoff_base_ms;
    let cap = ctx.config.limits.backoff_cap_ms;
    let connect_timeout = Duration::from_millis(ctx.config.tls.handshake_timeout_ms);
    let mut attempt = 0u32;
    loop {
        if stop.is_cancelled() {
            break;
        }
        let dialled = tokio::select! {
            () = stop.cancelled() => break,
            r = tokio::time::timeout(connect_timeout, TcpStream::connect(&ep.addr)) => r,
        };
        match dialled {
            Ok(Ok(tcp)) => {
                let _ = tcp.set_nodelay(true);
                let started = tokio::time::Instant::now();
                let peer = tcp.peer_addr().map(peer_of).unwrap_or_default();
                tracing::info!(addr = %ep.addr, principal = %ep.principal, "dialled agent endpoint");
                // Not raced against `stop`: the stop sequence ends the session (goodbye, exits,
                // close_notify), which ends this connection.
                accept_and_serve(
                    Arc::clone(&ctx),
                    tcp,
                    peer,
                    Some(ep.principal.clone()),
                    None,
                )
                .await;
                // A connection that carried a session resets the backoff.
                if started.elapsed() > Duration::from_millis(cap) {
                    attempt = 0;
                }
            }
            Ok(Err(e)) => tracing::debug!(addr = %ep.addr, error = %e, "dial failed"),
            Err(_) => tracing::debug!(addr = %ep.addr, "dial timed out"),
        }
        let delay = backoff(base, cap, attempt);
        attempt = attempt.saturating_add(1);
        tokio::select! {
            () = stop.cancelled() => break,
            () = tokio::time::sleep(delay) => {}
        }
    }
}
