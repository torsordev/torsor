use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc};
use tokio::time::{sleep, timeout};
use torsor_consensus::{BlockAcceptStatus, ConsensusError, hash_meets_target};
use torsor_core::{Block, Transaction};
use torsor_crypto::{Hash384, Network};

use crate::compact::{CompactBlock, ReconstructOutcome};
use crate::discovery::{
    MAX_ADDR_MSGS_PER_PEER, MAX_GETADDR_PER_PEER, MAX_NEW_ADDRS_PER_PEER, OutboundSessionGuard,
    PeerBook, default_seed_peers,
};
pub use crate::engine::SharedChainEngine;
use crate::engine::{InboundIpLimiter, PeerCompactCache, PeerRegistry};
use crate::error::{P2pError, Result};
use crate::tls::{PqcTlsIdentity, verify_negotiated_pqc};
use crate::tor::{PeerEndpoint, connect_via_socks5};
use crate::wire::{
    IDLE_HEADER_TIMEOUT, IO_TIMEOUT, MAX_GETBLOCKS_COUNT, MAX_HANDSHAKE_FRAME_BYTES,
    MAX_P2P_FRAME_BYTES, P2P_PROTOCOL_VERSION, WireMessage, read_frame, write_frame,
};

const PEER_CHANNEL_CAP: usize = 64;
const MAX_INBOUND_PEERS: usize = 64;
const HANDSHAKE_IO_TIMEOUT: Duration = Duration::from_secs(10);
const USER_AGENT: &str = "torsor/0.1.0";

/// Configuration for launching a `P2pNode`.
#[derive(Debug, Clone)]
pub struct P2pConfig {
    pub listen_addr: SocketAddr,
    /// Optional local Tor SOCKS5 proxy (e.g. `127.0.0.1:9050`). When set, ALL outbound
    /// peers (`.onion`, hostnames, and IPs) are routed through SOCKS5 to prevent DNS/IP leaks.
    pub tor_socks5_proxy: Option<SocketAddr>,
    /// Test-only: allow future block timestamps during fast synthetic test mining.
    pub allow_future_timestamps_for_tests: bool,
    /// Test-only: allow loopback/private IP endpoints in `Addr` gossip & `--external-addr`.
    /// MUST remain `false` in production (`torsor-cli serve`).
    pub allow_local_gossip_for_tests: bool,
}

/// Multi-peer asynchronous Torsor P2P node enforcing TLS 1.3 `X25519MLKEM768`, headers-first sync,
/// Compact Blocks, eclipse-resistant `GetAddr`/`Addr` discovery, and leak-free Tor SOCKS5 routing.
pub struct P2pNode {
    pub local_addr: SocketAddr,
    pub peer_id: Hash384,
    session_nonce: u64,
    identity: Arc<PqcTlsIdentity>,
    engine: Arc<Mutex<SharedChainEngine>>,
    peers: Arc<Mutex<PeerRegistry>>,
    peer_book: Arc<Mutex<PeerBook>>,
    global_compact_bytes: Arc<AtomicUsize>,
    tor_proxy: Option<SocketAddr>,
    allow_future_for_tests: bool,
    allow_local_gossip_for_tests: bool,
    peer_manager_started: AtomicBool,
    shutdown_tx: Mutex<Option<tokio::sync::broadcast::Sender<()>>>,
}

impl P2pNode {
    /// Bind TCP listener and spawn bounded inbound TLS 1.3 `X25519MLKEM768` accept loop.
    pub async fn start(engine: Arc<Mutex<SharedChainEngine>>, config: P2pConfig) -> Result<Self> {
        let identity = Arc::new(PqcTlsIdentity::generate()?);
        let session_nonce = random_u64()?;
        let listener = TcpListener::bind(config.listen_addr).await?;
        let local_addr = listener.local_addr()?;
        let peers = Arc::new(Mutex::new(PeerRegistry::default()));
        let mut initial_book = PeerBook::default();
        initial_book.set_local_addr(local_addr);
        let peer_book = Arc::new(Mutex::new(initial_book));
        let global_compact_bytes = Arc::new(AtomicUsize::new(0));
        let inbound_ip_limiter = Arc::new(InboundIpLimiter::default());
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::broadcast::channel::<()>(1);
        let inbound_slots = Arc::new(Semaphore::new(MAX_INBOUND_PEERS));

        let accept_ctx = SessionSharedCtx {
            engine: Arc::clone(&engine),
            peers: Arc::clone(&peers),
            peer_book: Arc::clone(&peer_book),
            global_compact_bytes: Arc::clone(&global_compact_bytes),
            session_nonce,
            tor_enabled: config.tor_socks5_proxy.is_some(),
            allow_future_for_tests: config.allow_future_timestamps_for_tests,
            allow_local_gossip_for_tests: config.allow_local_gossip_for_tests,
        };
        let accept_id = Arc::clone(&identity);
        let accept_shutdown = shutdown_tx.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.recv() => break,
                    res = listener.accept() => {
                        let (tcp, remote_addr) = match res {
                            Ok(pair) => pair,
                            Err(_) => {
                                sleep(Duration::from_millis(50)).await;
                                continue;
                            }
                        };
                        let Ok(permit) = Arc::clone(&inbound_slots).try_acquire_owned() else {
                            drop(tcp);
                            continue;
                        };
                        let Some(ip_guard) = inbound_ip_limiter.try_acquire(remote_addr.ip()) else {
                            drop(tcp);
                            continue;
                        };
                        let id_clone = Arc::clone(&accept_id);
                        let ctx_clone = accept_ctx.clone();
                        let mut sd_rx = accept_shutdown.subscribe();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let _ip_guard = ip_guard;
                            let acceptor = id_clone.acceptor();
                            let tls_res = tokio::select! {
                                _ = sd_rx.recv() => return,
                                res = timeout(HANDSHAKE_IO_TIMEOUT, acceptor.accept(tcp)) => res,
                            };
                            let Ok(Ok(tls_stream)) = tls_res else {
                                return;
                            };
                            if verify_negotiated_pqc(
                                tls_stream.get_ref().1.negotiated_key_exchange_group(),
                            )
                            .is_err()
                            {
                                return;
                            }
                            let _ = run_peer_session(tls_stream, ctx_clone, sd_rx, None).await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            local_addr,
            peer_id: identity.peer_id,
            session_nonce,
            identity,
            engine,
            peers,
            peer_book,
            global_compact_bytes,
            tor_proxy: config.tor_socks5_proxy,
            allow_future_for_tests: config.allow_future_timestamps_for_tests,
            allow_local_gossip_for_tests: config.allow_local_gossip_for_tests,
            peer_manager_started: AtomicBool::new(false),
            shutdown_tx: Mutex::new(Some(shutdown_tx)),
        })
    }

    pub fn engine(&self) -> Arc<Mutex<SharedChainEngine>> {
        Arc::clone(&self.engine)
    }

    pub fn peer_count(&self) -> usize {
        self.peers.lock().map(|p| p.count()).unwrap_or(0)
    }

    pub fn known_peer_count(&self) -> usize {
        self.peer_book.lock().map(|b| b.known_count()).unwrap_or(0)
    }

    /// Configure this node's reachable public IP:port or Tor v3 `.onion:port` to advertise in `Addr`.
    /// Rejects clearnet IP addresses when `--tor-proxy` is active to prevent IP deanonymization.
    pub fn set_external_addr(&self, spec: &str) -> Result<()> {
        self.peer_book
            .lock()
            .map_err(|_| P2pError::Protocol("peer book poisoned".into()))?
            .set_external_addr(
                spec,
                self.allow_local_gossip_for_tests,
                self.tor_proxy.is_some(),
            )
    }

    /// Register a persistent operator seed endpoint managed by [`Self::start_peer_manager`].
    pub fn add_seed_peer(&self, spec: &str) -> Result<()> {
        self.peer_book
            .lock()
            .map_err(|_| P2pError::Protocol("peer book poisoned".into()))?
            .add_seed(spec)
    }

    /// Launch background peer-discovery and exponential-backoff auto-reconnect loop (idempotent).
    pub fn start_peer_manager(
        self: &Arc<Self>,
        seeds: Vec<String>,
        interval: Duration,
    ) -> Result<()> {
        let network = self
            .engine
            .lock()
            .map_err(|_| P2pError::Protocol("engine lock poisoned".into()))?
            .network();
        {
            let mut book = self
                .peer_book
                .lock()
                .map_err(|_| P2pError::Protocol("peer book poisoned".into()))?;
            for &default_seed in default_seed_peers(network) {
                book.add_seed(default_seed)?;
            }
            for seed in seeds {
                book.add_seed(&seed)?;
            }
        }

        if self
            .peer_manager_started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Ok(());
        }

        let mut sd_rx = {
            let guard = self
                .shutdown_tx
                .lock()
                .map_err(|_| P2pError::Disconnected)?;
            match guard.as_ref() {
                Some(tx) => tx.subscribe(),
                None => return Ok(()),
            }
        };

        let weak = Arc::downgrade(self);
        let tick = interval.max(Duration::from_millis(50));
        tokio::spawn(async move {
            loop {
                let Some(node) = weak.upgrade() else {
                    break;
                };
                // Claim canonical keys under lock, then construct RAII guards AFTER unlocking (no Drop deadlock).
                let claimed_pairs: Vec<(String, String)> = {
                    let has_tor = node.tor_proxy.is_some();
                    match node.peer_book.lock() {
                        Ok(mut book) => {
                            let candidates = book.next_dial_candidates(Instant::now(), has_tor);
                            let mut claimed = Vec::with_capacity(candidates.len());
                            for (key, dial_spec) in candidates {
                                if book.try_begin_dial(&key) {
                                    claimed.push((key, dial_spec));
                                }
                            }
                            claimed
                        }
                        Err(_) => Vec::new(),
                    }
                };
                for (key, dial_spec) in claimed_pairs {
                    let guard = OutboundSessionGuard::new(Arc::clone(&node.peer_book), key);
                    let node_c = Arc::clone(&node);
                    tokio::spawn(async move {
                        let _ = node_c.connect_peer_with_guard(&dial_spec, guard).await;
                    });
                }
                drop(node);

                tokio::select! {
                    _ = sd_rx.recv() => break,
                    _ = sleep(tick) => {}
                }
            }
        });
        Ok(())
    }

    /// Dial a remote peer (`[peer_id_hex@]host:port` or `.onion:port`) and upgrade strictly
    /// to TLS 1.3 `X25519MLKEM768` (with optional `PeerId` pinning and leak-free Tor routing).
    pub async fn connect_peer(&self, target_spec: &str) -> Result<()> {
        let (canonical_key, effective_spec) = {
            let mut book = self
                .peer_book
                .lock()
                .map_err(|_| P2pError::Protocol("peer book poisoned".into()))?;
            let (key, spec) = book.resolve_dial_spec(target_spec)?;
            if !book.try_begin_dial(&key) {
                return Ok(());
            }
            (key, spec)
        };
        let guard = OutboundSessionGuard::new(Arc::clone(&self.peer_book), canonical_key);
        self.connect_peer_with_guard(&effective_spec, guard).await
    }

    async fn connect_peer_with_guard(
        &self,
        target_spec: &str,
        guard: OutboundSessionGuard,
    ) -> Result<()> {
        let parsed = PeerEndpoint::parse_target(target_spec)?;
        let mut sd_rx = self
            .shutdown_tx
            .lock()
            .map_err(|_| P2pError::Disconnected)?
            .as_ref()
            .ok_or(P2pError::Disconnected)?
            .subscribe();

        // When `tor_proxy` is configured, route ALL outbound endpoints via SOCKS5 so neither
        // local DNS nor clearnet IP can ever leak.
        let tcp_fut = async {
            if let Some(proxy) = self.tor_proxy {
                let (host, port) = parsed.endpoint.host_and_port();
                connect_via_socks5(proxy, &host, port).await
            } else {
                match parsed.endpoint {
                    PeerEndpoint::Direct(addr) => timeout(IO_TIMEOUT, TcpStream::connect(addr))
                        .await
                        .map_err(|_| P2pError::Protocol("TCP connect timeout".into()))?
                        .map_err(P2pError::Io),
                    PeerEndpoint::Hostname { host, port } => {
                        timeout(IO_TIMEOUT, TcpStream::connect((host.as_str(), port)))
                            .await
                            .map_err(|_| P2pError::Protocol("TCP connect timeout".into()))?
                            .map_err(P2pError::Io)
                    }
                    PeerEndpoint::Onion { .. } => Err(P2pError::Socks5(
                        "tor_socks5_proxy must be configured to dial .onion peers".into(),
                    )),
                }
            }
        };

        let tcp = tokio::select! {
            _ = sd_rx.recv() => return Err(P2pError::Disconnected),
            res = tcp_fut => res?,
        };

        let connector = match parsed.pinned_peer_id {
            Some(expected_id) => PqcTlsIdentity::connector_pinned(expected_id)?,
            None => self.identity.connector(),
        };
        let tls_stream = tokio::select! {
            _ = sd_rx.recv() => return Err(P2pError::Disconnected),
            res = timeout(HANDSHAKE_IO_TIMEOUT, connector.connect(PqcTlsIdentity::peer_server_name(), tcp)) => {
                res.map_err(|_| P2pError::Tls("TLS 1.3 handshake timed out".into()))?
                    .map_err(|e| P2pError::Tls(e.to_string()))?
            }
        };

        verify_negotiated_pqc(tls_stream.get_ref().1.negotiated_key_exchange_group())?;

        let ctx = SessionSharedCtx {
            engine: Arc::clone(&self.engine),
            peers: Arc::clone(&self.peers),
            peer_book: Arc::clone(&self.peer_book),
            global_compact_bytes: Arc::clone(&self.global_compact_bytes),
            session_nonce: self.session_nonce,
            tor_enabled: self.tor_proxy.is_some(),
            allow_future_for_tests: self.allow_future_for_tests,
            allow_local_gossip_for_tests: self.allow_local_gossip_for_tests,
        };

        tokio::spawn(async move {
            let _ = run_peer_session(tls_stream, ctx, sd_rx, Some(guard)).await;
        });

        Ok(())
    }

    /// Broadcast a newly mined or accepted block to all connected peers using **Compact Blocks**.
    pub fn broadcast_block(&self, block: &Block) -> Result<()> {
        let nonce = random_u64()?;
        let compact = CompactBlock::from_block(block, nonce)?;
        if let Ok(reg) = self.peers.lock() {
            reg.broadcast(WireMessage::CompactBlock(Box::new(compact)), None);
        }
        Ok(())
    }

    /// Announce a newly admitted mempool transaction to all connected peers via `InvTx`.
    pub fn broadcast_txid(&self, txid: Hash384) {
        if let Ok(reg) = self.peers.lock() {
            reg.broadcast(WireMessage::InvTx(vec![txid]), None);
        }
    }

    /// Trigger an immediate headers sync request to all connected peers.
    pub fn request_sync(&self) -> Result<()> {
        let locator = self
            .engine
            .lock()
            .map_err(|_| P2pError::Protocol("engine lock poisoned".into()))?
            .build_locator()?;
        if let Ok(reg) = self.peers.lock() {
            reg.broadcast(
                WireMessage::GetHeaders {
                    locator,
                    stop_hash: Hash384::ZERO,
                },
                None,
            );
        }
        Ok(())
    }

    /// Gracefully stop listener and all peer session tasks (callable through `Arc<P2pNode>`).
    pub fn shutdown(&self) {
        if let Ok(mut guard) = self.shutdown_tx.lock()
            && let Some(tx) = guard.take()
        {
            let _ = tx.send(());
        }
    }
}

impl Drop for P2pNode {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[derive(Clone)]
struct SessionSharedCtx {
    engine: Arc<Mutex<SharedChainEngine>>,
    peers: Arc<Mutex<PeerRegistry>>,
    peer_book: Arc<Mutex<PeerBook>>,
    global_compact_bytes: Arc<AtomicUsize>,
    session_nonce: u64,
    tor_enabled: bool,
    allow_future_for_tests: bool,
    allow_local_gossip_for_tests: bool,
}

struct PeerSessionState {
    pending_compact: PeerCompactCache,
    in_flight_blocks: HashSet<Hash384>,
    in_flight_since: Option<Instant>,
    is_outbound: bool,
    getaddr_served: u8,
    addr_msgs_received: u8,
    new_addrs_ingested: usize,
}

async fn run_peer_session<S>(
    stream: S,
    ctx: SessionSharedCtx,
    mut shutdown_rx: tokio::sync::broadcast::Receiver<()>,
    mut outbound_guard: Option<OutboundSessionGuard>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let is_outbound = outbound_guard.is_some();
    let eng_c = Arc::clone(&ctx.engine);
    let (network, genesis_hash, tip_height) = tokio::task::spawn_blocking(move || {
        let eng = eng_c
            .lock()
            .map_err(|_| P2pError::Protocol("engine lock poisoned".into()))?;
        let (_, height, _) = eng.chain.tip_info()?;
        Ok::<_, P2pError>((eng.network(), eng.genesis_hash(), height))
    })
    .await
    .map_err(|_| P2pError::Protocol("blocking task panicked".into()))??;

    let (mut reader, mut writer) = tokio::io::split(stream);

    // 1. Handshake with strict 4 KiB frame cap, short timeout, and self-connection nonce check.
    let my_version = WireMessage::Version {
        protocol_version: P2P_PROTOCOL_VERSION,
        network,
        genesis_hash,
        tip_height,
        session_nonce: ctx.session_nonce,
        user_agent: USER_AGENT.to_string(),
    };

    let (remote_tip_height, remote_nonce) = if is_outbound {
        write_frame(&mut writer, network, &my_version).await?;
        let peer_ver = read_frame(
            &mut reader,
            network,
            MAX_HANDSHAKE_FRAME_BYTES,
            HANDSHAKE_IO_TIMEOUT,
        )
        .await?;
        let parsed = validate_peer_version(peer_ver, network, genesis_hash, ctx.session_nonce);
        if matches!(parsed, Err(P2pError::Protocol(ref m)) if m.contains("self-connection"))
            && let Some(guard) = outbound_guard.as_ref()
            && let Ok(mut book) = ctx.peer_book.lock()
        {
            book.mark_self_endpoint(guard.canonical_key());
        }
        let pair = parsed?;
        write_frame(&mut writer, network, &WireMessage::VerAck).await?;
        match read_frame(
            &mut reader,
            network,
            MAX_HANDSHAKE_FRAME_BYTES,
            HANDSHAKE_IO_TIMEOUT,
        )
        .await?
        {
            WireMessage::VerAck => pair,
            _ => return Err(P2pError::Protocol("expected VerAck".into())),
        }
    } else {
        let peer_ver = read_frame(
            &mut reader,
            network,
            MAX_HANDSHAKE_FRAME_BYTES,
            HANDSHAKE_IO_TIMEOUT,
        )
        .await?;
        let pair = validate_peer_version(peer_ver, network, genesis_hash, ctx.session_nonce)?;
        write_frame(&mut writer, network, &my_version).await?;
        write_frame(&mut writer, network, &WireMessage::VerAck).await?;
        match read_frame(
            &mut reader,
            network,
            MAX_HANDSHAKE_FRAME_BYTES,
            HANDSHAKE_IO_TIMEOUT,
        )
        .await?
        {
            WireMessage::VerAck => pair,
            _ => return Err(P2pError::Protocol("expected VerAck".into())),
        }
    };
    let _ = remote_nonce;

    if let Some(guard) = outbound_guard.as_mut() {
        guard.mark_connected(ctx.allow_local_gossip_for_tests);
    }

    let (out_tx, mut out_rx) = mpsc::channel::<WireMessage>(PEER_CHANNEL_CAP);
    let session_id = ctx
        .peers
        .lock()
        .map_err(|_| P2pError::Protocol("peer registry poisoned".into()))?
        .register(out_tx.clone());

    let writer_handle = tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            if write_frame(&mut writer, network, &msg).await.is_err() {
                break;
            }
        }
    });

    // Request known peers on outbound connections; advertise external address only on inbound
    // sessions or clearnet nodes (never broadcast own address over outbound Tor client circuits!).
    let mut init_ok = true;
    if is_outbound && send_msg(&out_tx, WireMessage::GetAddr).await.is_err() {
        init_ok = false;
    }
    if init_ok
        && (!is_outbound || !ctx.tor_enabled)
        && let Some(ext) = ctx.peer_book.lock().ok().and_then(|b| b.external_addr())
        && send_msg(&out_tx, WireMessage::Addr(vec![ext]))
            .await
            .is_err()
    {
        init_ok = false;
    }

    if init_ok && remote_tip_height >= tip_height {
        let eng_loc = Arc::clone(&ctx.engine);
        if let Ok(Ok(locator)) = tokio::task::spawn_blocking(move || {
            let eng = eng_loc
                .lock()
                .map_err(|_| P2pError::Protocol("lock".into()))?;
            eng.build_locator()
        })
        .await
            && send_msg(
                &out_tx,
                WireMessage::GetHeaders {
                    locator,
                    stop_hash: Hash384::ZERO,
                },
            )
            .await
            .is_err()
        {
            init_ok = false;
        }
    }

    let mut session = PeerSessionState {
        pending_compact: PeerCompactCache::new(Arc::clone(&ctx.global_compact_bytes)),
        in_flight_blocks: HashSet::new(),
        in_flight_since: None,
        is_outbound,
        getaddr_served: 0,
        addr_msgs_received: 0,
        new_addrs_ingested: 0,
    };

    if init_ok {
        loop {
            tokio::select! {
                _ = shutdown_rx.recv() => break,
                frame = read_frame(&mut reader, network, MAX_P2P_FRAME_BYTES, IDLE_HEADER_TIMEOUT) => {
                    let msg = match frame {
                        Ok(m) => m,
                        Err(_) => break,
                    };
                    if handle_wire_message(msg, session_id, &ctx, &out_tx, &mut session).await.is_err() {
                        break;
                    }
                }
            }
        }
    }

    if let Ok(mut reg) = ctx.peers.lock() {
        reg.unregister(session_id);
    }
    drop(out_tx);
    writer_handle.abort();
    Ok(())
}

async fn send_msg(out_tx: &mpsc::Sender<WireMessage>, msg: WireMessage) -> Result<()> {
    out_tx.send(msg).await.map_err(|_| P2pError::Disconnected)
}

fn validate_peer_version(
    msg: WireMessage,
    expected_network: Network,
    expected_genesis: Hash384,
    local_nonce: u64,
) -> Result<(u64, u64)> {
    match msg {
        WireMessage::Version {
            protocol_version,
            network,
            genesis_hash,
            tip_height,
            session_nonce,
            ..
        } => {
            if protocol_version != P2P_PROTOCOL_VERSION {
                return Err(P2pError::Protocol(format!(
                    "unsupported peer protocol version {protocol_version}"
                )));
            }
            if network != expected_network {
                return Err(P2pError::NetworkMismatch {
                    expected: expected_network,
                    actual: network,
                });
            }
            if genesis_hash != expected_genesis {
                return Err(P2pError::GenesisMismatch {
                    expected: expected_genesis,
                    actual: genesis_hash,
                });
            }
            if session_nonce == local_nonce {
                return Err(P2pError::Protocol(
                    "self-connection detected via matching session nonce".into(),
                ));
            }
            Ok((tip_height, session_nonce))
        }
        _ => Err(P2pError::Protocol("expected Version message".into())),
    }
}

async fn handle_wire_message(
    msg: WireMessage,
    session_id: u64,
    ctx: &SessionSharedCtx,
    out_tx: &mpsc::Sender<WireMessage>,
    session: &mut PeerSessionState,
) -> Result<()> {
    session.pending_compact.evict_expired(Instant::now());

    match msg {
        WireMessage::Ping(n) => send_msg(out_tx, WireMessage::Pong(n)).await?,
        WireMessage::Pong(_) | WireMessage::VerAck | WireMessage::Version { .. } => {}

        WireMessage::GetAddr => {
            // Serve GetAddr at most once and ONLY on inbound connections (anti-amplification).
            if !session.is_outbound && session.getaddr_served < MAX_GETADDR_PER_PEER {
                session.getaddr_served += 1;
                let addrs = ctx
                    .peer_book
                    .lock()
                    .map(|b| b.select_for_reply(ctx.allow_local_gossip_for_tests))
                    .unwrap_or_default();
                if !addrs.is_empty() {
                    send_msg(out_tx, WireMessage::Addr(addrs)).await?;
                }
            }
        }

        WireMessage::Addr(addrs) => {
            let remaining = MAX_NEW_ADDRS_PER_PEER.saturating_sub(session.new_addrs_ingested);
            if session.addr_msgs_received < MAX_ADDR_MSGS_PER_PEER && remaining > 0 {
                session.addr_msgs_received += 1;
                if let Ok(mut book) = ctx.peer_book.lock() {
                    let added =
                        book.ingest_addrs(&addrs, ctx.allow_local_gossip_for_tests, remaining);
                    session.new_addrs_ingested = session.new_addrs_ingested.saturating_add(added);
                }
            }
        }

        WireMessage::GetHeaders { locator, stop_hash } => {
            let eng_c = Arc::clone(&ctx.engine);
            let headers = tokio::task::spawn_blocking(move || {
                let eng = eng_c
                    .lock()
                    .map_err(|_| P2pError::Protocol("lock".into()))?;
                eng.headers_after_locator(&locator, stop_hash)
            })
            .await
            .map_err(|_| P2pError::Protocol("blocking task panicked".into()))??;
            if !headers.is_empty() {
                send_msg(out_tx, WireMessage::Headers(headers)).await?;
            }
        }

        WireMessage::Headers(headers) => {
            if session
                .in_flight_since
                .is_some_and(|t| t.elapsed() >= IO_TIMEOUT)
            {
                session.in_flight_blocks.clear();
                session.in_flight_since = None;
            }
            let in_flight_snapshot = session.in_flight_blocks.clone();
            let eng_c = Arc::clone(&ctx.engine);
            let missing = tokio::task::spawn_blocking(move || {
                let eng = eng_c
                    .lock()
                    .map_err(|_| P2pError::Protocol("lock".into()))?;
                let mut seen = HashSet::new();
                let mut req = Vec::new();
                for hdr in headers {
                    let h = hdr.block_hash();
                    if seen.insert(h)
                        && !in_flight_snapshot.contains(&h)
                        && eng.chain.store().get_header(&h)?.is_none()
                        && !eng.chain.store().is_marked_invalid(&h)?
                    {
                        req.push(h);
                        if req.len() >= MAX_GETBLOCKS_COUNT {
                            break;
                        }
                    }
                }
                Ok::<_, P2pError>(req)
            })
            .await
            .map_err(|_| P2pError::Protocol("blocking task panicked".into()))??;
            if !missing.is_empty() {
                for &h in &missing {
                    session.in_flight_blocks.insert(h);
                }
                session.in_flight_since = Some(Instant::now());
                send_msg(out_tx, WireMessage::GetBlocks(missing)).await?;
            }
        }

        WireMessage::GetBlocks(hashes) => {
            let mut seen = HashSet::new();
            for h in hashes {
                if !seen.insert(h) {
                    continue;
                }
                let eng_c = Arc::clone(&ctx.engine);
                let blk_opt = tokio::task::spawn_blocking(move || {
                    let eng = eng_c
                        .lock()
                        .map_err(|_| P2pError::Protocol("lock".into()))?;
                    Ok::<_, P2pError>(eng.chain.store().get_block(&h)?)
                })
                .await
                .map_err(|_| P2pError::Protocol("blocking task panicked".into()))??;
                if let Some(blk) = blk_opt {
                    send_msg(out_tx, WireMessage::Block(Box::new(blk))).await?;
                }
            }
        }

        WireMessage::Block(block) => {
            process_received_block(*block, session_id, ctx, out_tx, session).await?;
        }

        WireMessage::CompactBlock(cb) => {
            handle_compact_block(*cb, session_id, ctx, out_tx, session).await?;
        }

        WireMessage::GetBlockTxn {
            block_hash,
            indices,
        } => {
            let mut prev: Option<u32> = None;
            for &idx in &indices {
                if let Some(p) = prev
                    && idx <= p
                {
                    return Err(P2pError::Protocol(
                        "GetBlockTxn indices must be strictly increasing without duplicates".into(),
                    ));
                }
                prev = Some(idx);
            }

            let eng_c = Arc::clone(&ctx.engine);
            let txs_opt = tokio::task::spawn_blocking(move || {
                let eng = eng_c
                    .lock()
                    .map_err(|_| P2pError::Protocol("lock".into()))?;
                let Some(blk) = eng.chain.store().get_block(&block_hash)? else {
                    return Ok::<_, P2pError>(None);
                };
                if indices.len() > blk.transactions.len() {
                    return Err(P2pError::Protocol(
                        "GetBlockTxn requested more indices than block tx count".into(),
                    ));
                }
                let mut total_bytes: usize = 64;
                let mut out = Vec::with_capacity(indices.len());
                for idx in indices {
                    let tx = blk.transactions.get(idx as usize).ok_or_else(|| {
                        P2pError::Protocol("GetBlockTxn index out of range".into())
                    })?;
                    let sz = tx.serialized_size();
                    total_bytes = total_bytes.saturating_add(sz + 9);
                    if total_bytes > MAX_P2P_FRAME_BYTES {
                        return Err(P2pError::FrameTooLarge {
                            actual: total_bytes,
                            max: MAX_P2P_FRAME_BYTES,
                        });
                    }
                    out.push(tx.clone());
                }
                Ok(Some(out))
            })
            .await
            .map_err(|_| P2pError::Protocol("blocking task panicked".into()))??;

            if let Some(txs) = txs_opt {
                send_msg(out_tx, WireMessage::BlockTxn { block_hash, txs }).await?;
            }
        }

        WireMessage::BlockTxn { block_hash, txs } => {
            if let Some(partial) = session.pending_compact.remove(&block_hash)
                && let Ok(block) = partial.finish(txs)
            {
                process_received_block(block, session_id, ctx, out_tx, session).await?;
            }
        }

        WireMessage::InvTx(txids) => {
            let eng_c = Arc::clone(&ctx.engine);
            let missing = tokio::task::spawn_blocking(move || {
                let eng = eng_c
                    .lock()
                    .map_err(|_| P2pError::Protocol("lock".into()))?;
                let mut seen = HashSet::new();
                Ok::<_, P2pError>(
                    txids
                        .into_iter()
                        .filter(|id| seen.insert(*id) && eng.mempool.get(id).is_none())
                        .take(64)
                        .collect::<Vec<_>>(),
                )
            })
            .await
            .map_err(|_| P2pError::Protocol("blocking task panicked".into()))??;
            if !missing.is_empty() {
                send_msg(out_tx, WireMessage::GetTx(missing)).await?;
            }
        }

        WireMessage::GetTx(txids) => {
            let eng_c = Arc::clone(&ctx.engine);
            let txs = tokio::task::spawn_blocking(move || {
                let eng = eng_c
                    .lock()
                    .map_err(|_| P2pError::Protocol("lock".into()))?;
                let mut seen = HashSet::new();
                let mut total_bytes: usize = 0;
                let mut out: Vec<Transaction> = Vec::new();
                for id in txids {
                    if !seen.insert(id) {
                        continue;
                    }
                    if let Some(entry) = eng.mempool.get(&id) {
                        if total_bytes.saturating_add(entry.size_bytes) > MAX_P2P_FRAME_BYTES {
                            break;
                        }
                        total_bytes += entry.size_bytes;
                        out.push(entry.tx.clone());
                    }
                }
                Ok::<_, P2pError>(out)
            })
            .await
            .map_err(|_| P2pError::Protocol("blocking task panicked".into()))??;
            for tx in txs {
                send_msg(out_tx, WireMessage::Tx(Box::new(tx))).await?;
            }
        }

        WireMessage::Tx(tx) => {
            let eng_c = Arc::clone(&ctx.engine);
            let admitted = tokio::task::spawn_blocking(move || {
                let mut eng = eng_c
                    .lock()
                    .map_err(|_| P2pError::Protocol("lock".into()))?;
                Ok::<_, P2pError>(eng.admit_transaction(*tx).ok().flatten())
            })
            .await
            .map_err(|_| P2pError::Protocol("blocking task panicked".into()))??;

            if let Some(txid) = admitted
                && let Ok(reg) = ctx.peers.lock()
            {
                reg.broadcast(WireMessage::InvTx(vec![txid]), Some(session_id));
            }
        }
    }

    Ok(())
}

enum CompactPrecheck {
    Ignore,
    UnknownParent(Vec<Hash384>),
    Outcome(Box<ReconstructOutcome>),
}

async fn handle_compact_block(
    cb: CompactBlock,
    session_id: u64,
    ctx: &SessionSharedCtx,
    out_tx: &mpsc::Sender<WireMessage>,
    session: &mut PeerSessionState,
) -> Result<()> {
    let block_hash = cb.header.block_hash();
    if !hash_meets_target(&block_hash, cb.header.bits).unwrap_or(false) {
        return Err(P2pError::Protocol("compact block failed PoW check".into()));
    }

    let eng_c = Arc::clone(&ctx.engine);
    let precheck = tokio::task::spawn_blocking(move || {
        let eng = eng_c
            .lock()
            .map_err(|_| P2pError::Protocol("lock".into()))?;
        if eng.chain.store().get_header(&block_hash)?.is_some()
            || eng.chain.store().is_marked_invalid(&block_hash)?
        {
            return Ok::<_, P2pError>(CompactPrecheck::Ignore);
        }
        // Validate parent & exact consensus difficulty BEFORE hashing mempool (anti-CPU/OOM DoS).
        let expected_bits = match eng.chain.next_difficulty_bits(&cb.header.prev_block_hash) {
            Ok(b) => b,
            Err(ConsensusError::UnknownParent(_)) => {
                return Ok(CompactPrecheck::UnknownParent(eng.build_locator()?));
            }
            Err(e) => return Err(P2pError::Consensus(e)),
        };
        if cb.header.bits != expected_bits {
            return Err(P2pError::Protocol(
                "compact block bits do not match expected consensus difficulty".into(),
            ));
        }
        Ok(CompactPrecheck::Outcome(Box::new(
            cb.reconstruct(eng.mempool.all_transactions())?,
        )))
    })
    .await
    .map_err(|_| P2pError::Protocol("blocking task panicked".into()))??;

    match precheck {
        CompactPrecheck::Ignore => Ok(()),
        CompactPrecheck::UnknownParent(locator) => {
            send_msg(
                out_tx,
                WireMessage::GetHeaders {
                    locator,
                    stop_hash: Hash384::ZERO,
                },
            )
            .await
        }
        CompactPrecheck::Outcome(outcome) => match *outcome {
            ReconstructOutcome::Complete(block) => {
                process_received_block(block, session_id, ctx, out_tx, session).await
            }
            ReconstructOutcome::Missing {
                partial,
                missing_indices,
            } => {
                if session.pending_compact.insert(block_hash, partial) {
                    send_msg(
                        out_tx,
                        WireMessage::GetBlockTxn {
                            block_hash,
                            indices: missing_indices,
                        },
                    )
                    .await?;
                }
                Ok(())
            }
        },
    }
}

enum BlockAdmitOutcome {
    Accepted {
        relay: Option<Box<CompactBlock>>,
        locator: Option<Vec<Hash384>>,
    },
    SideBranchOrDuplicate,
    Orphan(Option<Vec<Hash384>>),
    InvalidPeerBlock(String),
}

async fn process_received_block(
    block: Block,
    from_peer: u64,
    ctx: &SessionSharedCtx,
    out_tx: &mpsc::Sender<WireMessage>,
    session: &mut PeerSessionState,
) -> Result<()> {
    let received_hash = block.block_hash();
    session.in_flight_blocks.remove(&received_hash);
    if session.in_flight_blocks.is_empty() {
        session.in_flight_since = None;
    }

    let now = if ctx.allow_future_for_tests {
        current_unix_secs().max(block.header.timestamp)
    } else {
        current_unix_secs()
    };

    let eng_c = Arc::clone(&ctx.engine);
    let outcome = tokio::task::spawn_blocking(move || {
        let mut eng = eng_c
            .lock()
            .map_err(|_| P2pError::Protocol("lock".into()))?;
        match eng.admit_block(&block, now) {
            Ok(BlockAcceptStatus::ExtendedTip { .. } | BlockAcceptStatus::Reorganized { .. }) => {
                let relay = random_u64()
                    .ok()
                    .and_then(|nonce| CompactBlock::from_block(&block, nonce).ok())
                    .map(Box::new);
                let locator = eng.build_locator().ok();
                Ok::<_, P2pError>(BlockAdmitOutcome::Accepted { relay, locator })
            }
            Ok(BlockAcceptStatus::StoredSideBranch { .. })
            | Err(P2pError::Consensus(ConsensusError::DuplicateBlock(_))) => {
                Ok(BlockAdmitOutcome::SideBranchOrDuplicate)
            }
            Err(P2pError::Consensus(ConsensusError::UnknownParent(_))) => {
                Ok(BlockAdmitOutcome::Orphan(eng.build_locator().ok()))
            }
            Err(err) => Ok(BlockAdmitOutcome::InvalidPeerBlock(err.to_string())),
        }
    })
    .await
    .map_err(|_| P2pError::Protocol("blocking task panicked".into()))??;

    match outcome {
        BlockAdmitOutcome::Accepted { relay, locator } => {
            if let Some(cb) = relay
                && let Ok(reg) = ctx.peers.lock()
            {
                reg.broadcast(WireMessage::CompactBlock(cb), Some(from_peer));
            }
            // Only request next header batch once all in-flight GetBlocks have arrived (avoids IBD storms).
            if session.in_flight_blocks.is_empty()
                && let Some(locator) = locator
            {
                send_msg(
                    out_tx,
                    WireMessage::GetHeaders {
                        locator,
                        stop_hash: Hash384::ZERO,
                    },
                )
                .await?;
            }
        }
        BlockAdmitOutcome::SideBranchOrDuplicate => {}
        BlockAdmitOutcome::Orphan(Some(locator)) => {
            session.in_flight_blocks.clear();
            session.in_flight_since = None;
            send_msg(
                out_tx,
                WireMessage::GetHeaders {
                    locator,
                    stop_hash: Hash384::ZERO,
                },
            )
            .await?;
        }
        BlockAdmitOutcome::Orphan(None) => {}
        BlockAdmitOutcome::InvalidPeerBlock(reason) => {
            return Err(P2pError::Protocol(format!(
                "peer sent consensus-invalid block: {reason}"
            )));
        }
    }

    Ok(())
}

fn random_u64() -> Result<u64> {
    let mut bytes = [0u8; 8];
    getrandom::getrandom(&mut bytes).map_err(|e| P2pError::Protocol(format!("rng failed: {e}")))?;
    Ok(u64::from_le_bytes(bytes))
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_767_000_000)
}
