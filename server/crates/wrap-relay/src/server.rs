//! The relay process (`docs/PROTOCOL.md` section 14): start-up (TLS material, pairing ACL, audit
//! chain, countersigning key), the accept loop with the 14.6 connection cap, the outer handshake
//! and first-frame deadlines, dispatch to control or data handling, periodic CRL and ACL reloads
//! (5.7, 14.6), and shutdown.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use wrap_proto::envelope::Kind;
use wrap_proto::frame::{read_frame, Caps};
use wrap_proto::limits;

use crate::acl::{AclError, AclState};
use crate::audit::{self, AuditError, PeerAddr, RelayAudit};
use crate::config::Config;
use crate::control;
use crate::countersign::{CountersignError, Countersigner};
use crate::pairing::{PairingLimits, Registry};
use crate::splice;
use crate::tls::{RelayTls, TlsError};

/// How often the pairing ACL file is checked for changes (14.6 hot reload). Not a table-18
/// value: a polling period short enough that an edit takes effect promptly.
pub const ACL_POLL_MS: u64 = 5_000;
/// Pause after a failed `accept` (e.g. file-descriptor exhaustion) before trying again.
pub const ACCEPT_ERROR_BACKOFF_MS: u64 = 100;

/// Why the relay could not start (16.14: a startup error stops the process non-zero).
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    /// TLS material or CRLs.
    #[error(transparent)]
    Tls(#[from] TlsError),
    /// The pairing ACL file.
    #[error("pairing ACL: {0}")]
    Acl(#[from] AclError),
    /// The audit directory or chain.
    #[error("audit: {0}")]
    Audit(#[from] AuditError),
    /// The countersigning key.
    #[error(transparent)]
    Countersign(#[from] CountersignError),
    /// The listening socket.
    #[error("bind {addr}: {source}")]
    Bind {
        /// The configured address.
        addr: SocketAddr,
        /// The underlying error.
        #[source]
        source: std::io::Error,
    },
}

/// Everything a connection task needs.
#[derive(Debug)]
pub struct RelayState {
    /// The configuration read at start (16.14).
    pub config: Config,
    /// Outer TLS (14.1).
    pub tls: Arc<RelayTls>,
    /// The pairing ACL (14.6).
    pub acl: Arc<AclState>,
    /// The relay audit chain (14.7).
    pub audit: Arc<RelayAudit>,
    /// The countersigning state (14.7).
    pub signer: Arc<Countersigner>,
    /// Registrations and pairings (14.5).
    pub registry: Registry,
    /// Process start, for `heartbeat.uptime_ms`.
    pub started: Instant,
    /// Fires at shutdown.
    pub shutdown: CancellationToken,
}

impl RelayState {
    /// Loads everything named by the configuration. Any failure is a startup error.
    pub fn open(
        config: Config,
        shutdown: CancellationToken,
    ) -> Result<Arc<RelayState>, StartError> {
        let tls = RelayTls::load(&config.tls)?;
        let acl = AclState::open(config.relay.pairing_acl.as_deref())?;
        let relay_uri = tls.identity().uri.to_string();
        let (audit, records) =
            RelayAudit::open(&config.audit_dir(), &relay_uri, config.audit.rotate_bytes)?;
        let last = audit::last_countersigns(&records);
        let signer = Countersigner::new(&tls.private_key(), tls.identity().fp.clone(), last)?;
        let registry = Registry::new(PairingLimits::from(&config));
        tracing::info!(
            relay = %relay_uri,
            relay_fp = %tls.identity().fp,
            audit_seq = audit.current_seq(),
            "relay state loaded"
        );
        Ok(Arc::new(RelayState {
            config,
            tls,
            acl,
            audit,
            signer: Arc::new(signer),
            registry,
            started: Instant::now(),
            shutdown,
        }))
    }
}

/// A running relay.
#[derive(Debug)]
pub struct RelayHandle {
    local_addr: SocketAddr,
    state: Arc<RelayState>,
    accept: JoinHandle<()>,
    maintenance: JoinHandle<()>,
}

impl RelayHandle {
    /// The bound address (useful with port 0).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// The shared state.
    pub fn state(&self) -> &Arc<RelayState> {
        &self.state
    }

    /// Stops accepting, tells every control connection `goodbye shutting_down`, tears splices
    /// down (`close` reason `relay_stop`) and waits for the accept loop to end.
    pub async fn shutdown(self) {
        self.state.shutdown.cancel();
        if let Err(e) = self.accept.await {
            tracing::debug!(error = %e, "accept task failed");
        }
        if let Err(e) = self.maintenance.await {
            tracing::debug!(error = %e, "maintenance task failed");
        }
    }
}

/// Starts a relay with its own shutdown token.
pub async fn start(config: Config) -> Result<RelayHandle, StartError> {
    start_with(config, CancellationToken::new()).await
}

/// Starts a relay: loads the state, binds `relay.bind` and spawns the accept and maintenance
/// tasks. `shutdown` stops it.
pub async fn start_with(
    config: Config,
    shutdown: CancellationToken,
) -> Result<RelayHandle, StartError> {
    let bind = config.relay.bind;
    let state = RelayState::open(config, shutdown)?;
    let listener = TcpListener::bind(bind)
        .await
        .map_err(|source| StartError::Bind { addr: bind, source })?;
    let local_addr = listener
        .local_addr()
        .map_err(|source| StartError::Bind { addr: bind, source })?;
    tracing::info!(addr = %local_addr, "relay listening");
    let accept = tokio::spawn(accept_loop(Arc::clone(&state), listener));
    let maintenance = tokio::spawn(maintenance_loop(Arc::clone(&state)));
    Ok(RelayHandle {
        local_addr,
        state,
        accept,
        maintenance,
    })
}

/// Runs a relay until `shutdown` fires (the `run` subcommand).
pub async fn run(config: Config, shutdown: CancellationToken) -> Result<(), StartError> {
    let handle = start_with(config, shutdown.clone()).await?;
    shutdown.cancelled().await;
    tracing::info!("relay stopping");
    handle.shutdown().await;
    Ok(())
}

async fn accept_loop(state: Arc<RelayState>, listener: TcpListener) {
    let max = usize::try_from(state.config.limits.max_connections).unwrap_or(usize::MAX);
    let permits = Arc::new(Semaphore::new(max));
    loop {
        tokio::select! {
            () = state.shutdown.cancelled() => break,
            r = listener.accept() => match r {
                Ok((tcp, addr)) => match Arc::clone(&permits).try_acquire_owned() {
                    Ok(permit) => {
                        tokio::spawn(handle_conn(Arc::clone(&state), tcp, addr, permit));
                    }
                    Err(_) => {
                        tracing::warn!(peer = %addr, max, "connection refused: relay connection cap reached (14.6)");
                        drop(tcp);
                    }
                },
                Err(e) => {
                    tracing::warn!(error = %e, "accept failed");
                    tokio::time::sleep(Duration::from_millis(ACCEPT_ERROR_BACKOFF_MS)).await;
                }
            },
        }
    }
    // Every control connection observes the same token and sends its own `goodbye
    // shutting_down` (control.rs); splices observe it and close with `relay_stop`.
}

async fn handle_conn(
    state: Arc<RelayState>,
    tcp: TcpStream,
    addr: SocketAddr,
    _permit: OwnedSemaphorePermit,
) {
    let peer = PeerAddr::from(addr);
    if let Err(e) = tcp.set_nodelay(true) {
        tracing::debug!(error = %e, "set_nodelay failed");
    }
    let acceptor = state.tls.acceptor();
    let mut stream =
        match tokio::time::timeout(state.tls.handshake_timeout(), acceptor.accept(tcp)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                tracing::info!(peer = %peer, error = %e, "outer handshake rejected");
                return;
            }
            Err(_) => {
                tracing::info!(peer = %peer, "outer handshake timed out");
                return;
            }
        };
    let id = match state.tls.peer_identity(stream.get_ref().1) {
        Ok(id) => id,
        Err(e) => {
            tracing::warn!(peer = %peer, "dialer refused after handshake: {}", e.message);
            return;
        }
    };
    let first_frame = Duration::from_millis(state.config.limits.first_frame_ms);
    let first = match tokio::time::timeout(first_frame, read_frame(&mut stream, &Caps::default()))
        .await
    {
        Ok(Ok(f)) => f,
        Ok(Err(e)) => {
            tracing::info!(peer = %peer, principal = %id.uri, error = %e, "bad first frame");
            return;
        }
        Err(_) => {
            tracing::info!(peer = %peer, principal = %id.uri, "no frame within the first-frame deadline (14.6)");
            return;
        }
    };
    if first.envelope.seq != 1 || first.envelope.kind != Kind::Req {
        tracing::info!(peer = %peer, principal = %id.uri, "first frame is not request seq 1 (6.4)");
        return;
    }
    if first.envelope.op == splice::OP_RELAY_DATA {
        splice::serve_data(state, stream, id, peer, first).await;
    } else {
        control::serve_control(state, stream, id, peer, first).await;
    }
}

async fn maintenance_loop(state: Arc<RelayState>) {
    let mut crl = tokio::time::interval(Duration::from_millis(limits::CRL_RELOAD_MS));
    let mut acl = tokio::time::interval(Duration::from_millis(ACL_POLL_MS));
    crl.tick().await;
    acl.tick().await;
    loop {
        tokio::select! {
            () = state.shutdown.cancelled() => break,
            _ = crl.tick(), if state.tls.has_crls() => match state.tls.reload_crls() {
                Ok(report) => tracing::info!(loaded = ?report.loaded, "CRLs reloaded"),
                Err(e) => tracing::error!(error = %e, "ALERT: CRL reload failed; last-known-good stays in force (5.7)"),
            },
            _ = acl.tick(), if state.acl.path().is_some() => match state.acl.reload_if_changed() {
                Ok(true) => tracing::info!("pairing ACL reloaded"),
                Ok(false) => {}
                Err(e) => tracing::error!(error = %e, "ALERT: pairing ACL reload failed; last-known-good stays in force (14.6)"),
            },
        }
    }
}
