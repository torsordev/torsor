use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use torsor_core::{QBITS_PER_TORS, Transaction};
use torsor_crypto::{Address, Hash384, Network};
use torsor_p2p::{P2pNode, SharedChainEngine};
use tower_http::services::ServeDir;

use crate::challenge::{
    ChallengeConfig, ChallengeManager, ChallengeToken, RateLimiter, now_unix_secs,
    verify_reserved_argon2id,
};
use crate::error::{GatewayError, Result};
use crate::mining::{
    MAX_BLOCK_SUBMIT_BODY_BYTES, MAX_CONCURRENT_MINING_OPS, handle_mining_template,
    handle_submit_block, mining_rpc_guard,
};

const MAX_GENERAL_BODY_BYTES: usize = 64 * 1024;
/// Supports hex-encoded max-size Torsor transactions (`400 KB * 2` hex + JSON wrapper).
const MAX_TX_BODY_BYTES: usize = 1024 * 1024;
const MAX_CONCURRENT_ARGON2: usize = 8;
const MAX_CONCURRENT_UTXO_SCANS: usize = 4;
const MAX_UTXOS_RETURNED: usize = 1_000;
const MAX_BATCH_ADDRESSES: usize = 64;
/// Upper bound on PoW hashes executed per HTTP faucet call (runs lock-free outside `engine.lock()`).
/// Prevents dynamic-difficulty ASERT escalation from ever freezing the node.
const MAX_FAUCET_POW_ATTEMPTS: u64 = 250_000;

/// Configuration for the peripheral anti-bot HTTP gateway (`torsor-gateway`).
#[derive(Debug, Clone)]
pub struct GatewayConfig {
    pub listen_addr: SocketAddr,
    pub challenge: ChallengeConfig,
    /// Enable devnet/testnet faucet (strictly ignored & disabled on `Network::Mainnet`).
    pub enable_faucet: bool,
    /// Enable loopback-only pool mining RPC (`POST /api/v1/mining/template`, `/api/v1/mining/submit`).
    /// Disabled by default; never expose behind a public reverse proxy.
    pub enable_mining_rpc: bool,
    /// Optional static web portal directory (e.g. `apps/web-portal`) served with strict asset allowlist.
    pub portal_dir: Option<PathBuf>,
    /// Maximum general read requests per IP (/64 for IPv6) per 60s window.
    pub rate_limit_per_min: usize,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            listen_addr: "127.0.0.1:8080".parse().expect("valid addr"),
            challenge: ChallengeConfig::default(),
            enable_faucet: true,
            enable_mining_rpc: false,
            portal_dir: None,
            rate_limit_per_min: 120,
        }
    }
}

#[derive(Clone)]
pub struct GatewayState {
    pub engine: Arc<Mutex<SharedChainEngine>>,
    pub p2p: Option<Arc<P2pNode>>,
    pub challenges: Arc<Mutex<ChallengeManager>>,
    pub argon2_permits: Arc<Semaphore>,
    pub utxo_scan_permits: Arc<Semaphore>,
    pub mining_permits: Arc<Semaphore>,
    pub general_limiter: Arc<Mutex<RateLimiter>>,
    pub challenge_limiter: Arc<Mutex<RateLimiter>>,
    pub faucet_limiter: Arc<Mutex<RateLimiter>>,
    pub mining_limiter: Arc<Mutex<RateLimiter>>,
    pub faucet_enabled: bool,
    pub mining_rpc_enabled: bool,
    pub max_target_bits: u32,
}

#[derive(Serialize, Deserialize)]
pub struct StatusResponse {
    pub network: String,
    pub tip_height: u64,
    pub tip_hash: String,
    pub difficulty_bits: String,
    pub mempool_txs: usize,
    pub mempool_bytes: usize,
    pub peer_count: usize,
    #[serde(default)]
    pub syncing: bool,
    pub current_challenge_bits: u8,
    pub faucet_enabled: bool,
    pub max_supply_tors: u64,
}

#[derive(Serialize)]
pub struct BlockSummary {
    pub height: u64,
    pub hash: String,
    pub prev_hash: String,
    pub timestamp: u64,
    pub bits: String,
    pub tx_count: usize,
    pub size_bytes: usize,
    pub pruned: bool,
}

#[derive(Serialize)]
pub struct BlockDetail {
    pub height: u64,
    pub hash: String,
    pub prev_hash: String,
    pub merkle_root: String,
    pub witness_root: String,
    pub timestamp: u64,
    pub bits: String,
    pub nonce: u64,
    pub txids: Vec<String>,
    pub size_bytes: usize,
}

#[derive(Serialize)]
pub struct UtxoInfo {
    pub txid: String,
    pub vout: u32,
    pub value_qbits: u64,
    pub height: u64,
    pub is_coinbase: bool,
    pub mature: bool,
}

#[derive(Serialize)]
pub struct AddressUtxosResponse {
    pub address: String,
    pub network: String,
    pub spendable_qbits: u64,
    pub immature_qbits: u64,
    pub total_utxo_count: u64,
    pub truncated: bool,
    pub utxos: Vec<UtxoInfo>,
}

#[derive(Deserialize)]
pub struct ChallengeRequest {
    pub scope: String,
}

#[derive(Deserialize)]
pub struct SubmitTxRequest {
    pub tx_hex: String,
    pub challenge: ChallengeToken,
    pub nonce: u64,
}

#[derive(Serialize, Deserialize)]
pub struct SubmitTxResponse {
    pub txid: String,
    pub status: String,
}

/// Request payload for `POST /api/v1/utxos/batch` (bounded to `1..=64` Bech32m addresses).
#[derive(Debug, Clone, Deserialize)]
pub struct BatchUtxosRequest {
    pub addresses: Vec<String>,
}

/// Single UTXO entry returned by `POST /api/v1/utxos/batch`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchUtxoItem {
    pub txid: String,
    pub vout: u32,
    pub value_qbits: u64,
    pub script_hash: String,
    pub height: u64,
    pub is_coinbase: bool,
    pub mature: bool,
}

/// Response payload for `POST /api/v1/utxos/batch` with active tip height/hash, coinbase maturity,
/// and exact O(1)-memory untruncated balance totals even when `utxos` exceeds `MAX_UTXOS_RETURNED`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchUtxosResponse {
    pub network: String,
    pub tip_height: u64,
    #[serde(default)]
    pub tip_hash: String,
    pub coinbase_maturity: u64,
    pub truncated: bool,
    #[serde(default)]
    pub total_utxo_count: u64,
    #[serde(default)]
    pub spendable_qbits: u64,
    #[serde(default)]
    pub immature_qbits: u64,
    pub utxos: Vec<BatchUtxoItem>,
}

#[derive(Deserialize)]
pub struct FaucetRequest {
    pub address: String,
    pub challenge: ChallengeToken,
    pub nonce: u64,
}

#[derive(Serialize)]
pub struct FaucetResponse {
    pub address: String,
    pub block_hash: String,
    pub block_height: u64,
    pub reward_qbits: u64,
    pub reward_tors: String,
}

/// Build the Axum router with same-origin policy, strict security headers, per-endpoint
/// rate limiters, offloaded `spawn_blocking` Argon2id verification, and allowlisted portal assets.
pub fn build_router(
    engine: Arc<Mutex<SharedChainEngine>>,
    p2p: Option<Arc<P2pNode>>,
    config: &GatewayConfig,
) -> Result<Router> {
    let (network, max_target_bits) = {
        let eng = engine
            .lock()
            .map_err(|_| GatewayError::Internal("engine lock poisoned".into()))?;
        (eng.network(), eng.chain.params().max_target_bits)
    };
    let faucet_enabled = config.enable_faucet && network != Network::Mainnet;

    let state = GatewayState {
        engine,
        p2p,
        challenges: Arc::new(Mutex::new(ChallengeManager::new(config.challenge)?)),
        argon2_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_ARGON2)),
        utxo_scan_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_UTXO_SCANS)),
        mining_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_MINING_OPS)),
        general_limiter: Arc::new(Mutex::new(RateLimiter::new(config.rate_limit_per_min, 60))),
        challenge_limiter: Arc::new(Mutex::new(RateLimiter::new(30, 60))),
        faucet_limiter: Arc::new(Mutex::new(RateLimiter::new(10, 60))),
        mining_limiter: Arc::new(Mutex::new(RateLimiter::new(120, 60))),
        faucet_enabled,
        mining_rpc_enabled: config.enable_mining_rpc,
        max_target_bits,
    };

    let tx_route = Router::new()
        .route("/api/v1/tx", post(handle_submit_tx))
        .layer(DefaultBodyLimit::max(MAX_TX_BODY_BYTES));

    // Apply mining_rpc_guard as route_layer so disabled/non-loopback/proxied/rate-limited
    // callers are rejected BEFORE Axum buffers any request body bytes (zero 16 MB pre-auth DoS).
    let submit_body_cap = if config.enable_mining_rpc {
        MAX_BLOCK_SUBMIT_BODY_BYTES
    } else {
        MAX_GENERAL_BODY_BYTES
    };
    let mining_template_route = Router::new()
        .route("/api/v1/mining/template", post(handle_mining_template))
        .layer(DefaultBodyLimit::max(MAX_GENERAL_BODY_BYTES))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            mining_rpc_guard,
        ));
    let mining_submit_route = Router::new()
        .route("/api/v1/mining/submit", post(handle_submit_block))
        .layer(DefaultBodyLimit::max(submit_body_cap))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            mining_rpc_guard,
        ));

    let api = Router::new()
        .route("/api/v1/status", get(handle_status))
        .route("/api/v1/blocks/recent", get(handle_recent_blocks))
        .route("/api/v1/block/{id}", get(handle_get_block))
        .route("/api/v1/address/{addr}/utxos", get(handle_address_utxos))
        .route("/api/v1/utxos/batch", post(handle_batch_utxos))
        .route("/api/v1/challenge", post(handle_issue_challenge))
        .route("/api/v1/faucet", post(handle_faucet))
        .layer(DefaultBodyLimit::max(MAX_GENERAL_BODY_BYTES))
        .merge(tx_route)
        .merge(mining_template_route)
        .merge(mining_submit_route)
        .with_state(state);

    let router = if let Some(dir) = &config.portal_dir {
        let static_svc = Router::new()
            .fallback_service(ServeDir::new(dir))
            .layer(middleware::from_fn(portal_asset_allowlist));
        api.merge(static_svc)
    } else {
        api
    };

    Ok(router.layer(middleware::from_fn(security_headers_middleware)))
}

/// Start serving the HTTP gateway on `config.listen_addr`.
pub async fn serve_gateway(
    engine: Arc<Mutex<SharedChainEngine>>,
    p2p: Option<Arc<P2pNode>>,
    config: GatewayConfig,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let router = build_router(engine, p2p, &config)?;
    let listener = tokio::net::TcpListener::bind(config.listen_addr)
        .await
        .map_err(|e| GatewayError::Internal(e.to_string()))?;
    let addr = listener
        .local_addr()
        .map_err(|e| GatewayError::Internal(e.to_string()))?;

    let handle = tokio::spawn(async move {
        if let Err(err) = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        {
            eprintln!("[torsor-gateway] HTTP server exited with error: {err}");
        }
    });
    Ok((addr, handle))
}

async fn security_headers_middleware(req: Request, next: Next) -> Response {
    let is_api = req.uri().path().starts_with("/api/");
    let mut res = next.run(req).await;
    let headers = res.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self'; worker-src 'self'; style-src 'self'; \
             connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; \
             frame-ancestors 'none'; form-action 'self'",
        ),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    );
    if is_api {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    res
}

/// Strict exact allowlist of static web portal assets (zero `node_modules` exposure,
/// zero directory traversal surface, zero test scripts or source maps).
async fn portal_asset_allowlist(req: Request, next: Next) -> Response {
    let path = req.uri().path();
    let allowed = matches!(
        path,
        "/" | "/index.html"
            | "/styles.css"
            | "/app.js"
            | "/argon2.worker.js"
            | "/lib/noble-hashes/argon2.js"
            | "/lib/noble-hashes/blake2.js"
            | "/lib/noble-hashes/_blake.js"
            | "/lib/noble-hashes/_md.js"
            | "/lib/noble-hashes/_u64.js"
            | "/lib/noble-hashes/utils.js"
            | "/lib/noble-hashes/crypto.js"
    );

    if !allowed {
        return StatusCode::NOT_FOUND.into_response();
    }
    next.run(req).await
}

fn check_limiter(limiter: &Arc<Mutex<RateLimiter>>, addr: SocketAddr) -> Result<()> {
    let now = now_unix_secs();
    limiter
        .lock()
        .map_err(|_| GatewayError::Internal("rate limiter lock poisoned".into()))?
        .check_and_record(addr.ip(), now)
}

async fn verify_challenge_async(
    state: &GatewayState,
    token: &ChallengeToken,
    nonce: u64,
    expected_scope: &str,
    now_unix: u64,
) -> Result<()> {
    // 1. Acquire owned concurrency permit BEFORE verifying and move it into spawn_blocking so
    //    client disconnects cannot leak Argon2id slots.
    let permit = Arc::clone(&state.argon2_permits)
        .try_acquire_owned()
        .map_err(|_| GatewayError::RateLimited)?;

    // 2. Microsecond lock-held HMAC + expiry + single-use salt consumption (prevents retry-DoS!).
    let reserved = {
        let mut mgr = state
            .challenges
            .lock()
            .map_err(|_| GatewayError::Internal("challenge lock poisoned".into()))?;
        mgr.pre_verify_and_consume(token, expected_scope, now_unix)?
    };

    // 3. Execute Argon2id lock-free on blocking thread pool while holding the owned permit!
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        verify_reserved_argon2id(&reserved, nonce)
    })
    .await
    .map_err(|_| GatewayError::Internal("argon2 task panicked".into()))?
}

async fn handle_status(
    State(state): State<GatewayState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
) -> Result<Json<StatusResponse>> {
    check_limiter(&state.general_limiter, addr)?;
    let now = now_unix_secs();
    let current_challenge_bits = state
        .challenges
        .lock()
        .map_err(|_| GatewayError::Internal("challenge lock".into()))?
        .current_difficulty(now);

    let eng_c = Arc::clone(&state.engine);
    let (network, tip_height, tip_hash, difficulty_bits, mempool_txs, mempool_bytes) =
        tokio::task::spawn_blocking(move || {
            let eng = eng_c
                .lock()
                .map_err(|_| GatewayError::Internal("engine lock".into()))?;
            let (hash, height, _) = eng
                .chain
                .tip_info()
                .map_err(|e| GatewayError::Internal(e.to_string()))?;
            let bits = eng
                .chain
                .next_difficulty_bits(&hash)
                .map_err(|e| GatewayError::Internal(e.to_string()))?;
            Ok::<_, GatewayError>((
                format!("{:?}", eng.network()),
                height,
                hash.to_hex(),
                format!("0x{bits:08x}"),
                eng.mempool.len(),
                eng.mempool.total_bytes(),
            ))
        })
        .await
        .map_err(|_| GatewayError::Internal("status task panicked".into()))??;

    let peer_count = state.p2p.as_ref().map(|p| p.peer_count()).unwrap_or(0);
    let syncing = state.p2p.as_ref().map(|p| p.is_syncing()).unwrap_or(false);

    Ok(Json(StatusResponse {
        network,
        tip_height,
        tip_hash,
        difficulty_bits,
        mempool_txs,
        mempool_bytes,
        peer_count,
        syncing,
        current_challenge_bits,
        faucet_enabled: state.faucet_enabled,
        max_supply_tors: 21_000_000,
    }))
}

async fn handle_recent_blocks(
    State(state): State<GatewayState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
) -> Result<Json<Vec<BlockSummary>>> {
    check_limiter(&state.general_limiter, addr)?;
    let eng_c = Arc::clone(&state.engine);
    let blocks = tokio::task::spawn_blocking(move || {
        let eng = eng_c
            .lock()
            .map_err(|_| GatewayError::Internal("engine lock".into()))?;
        let (_, tip_height, _) = eng
            .chain
            .tip_info()
            .map_err(|e| GatewayError::Internal(e.to_string()))?;

        let start = tip_height.saturating_sub(19);
        let mut out = Vec::new();
        for h in (start..=tip_height).rev() {
            let Some(hash) = eng
                .chain
                .store()
                .get_block_hash_at_height(h)
                .map_err(|e| GatewayError::Internal(e.to_string()))?
            else {
                continue;
            };
            let Some(rec) = eng
                .chain
                .store()
                .get_header(&hash)
                .map_err(|e| GatewayError::Internal(e.to_string()))?
            else {
                continue;
            };
            let (tx_count, size_bytes) = if rec.pruned {
                (0, 0)
            } else {
                match eng
                    .chain
                    .store()
                    .get_block(&hash)
                    .map_err(|e| GatewayError::Internal(e.to_string()))?
                {
                    Some(blk) => (blk.transactions.len(), blk.serialized_size()),
                    None => (0, 0),
                }
            };
            out.push(BlockSummary {
                height: rec.height,
                hash: hash.to_hex(),
                prev_hash: rec.header.prev_block_hash.to_hex(),
                timestamp: rec.header.timestamp,
                bits: format!("0x{:08x}", rec.header.bits),
                tx_count,
                size_bytes,
                pruned: rec.pruned,
            });
        }
        Ok::<_, GatewayError>(out)
    })
    .await
    .map_err(|_| GatewayError::Internal("recent blocks task panicked".into()))??;

    Ok(Json(blocks))
}

async fn handle_get_block(
    State(state): State<GatewayState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(id): Path<String>,
) -> Result<Json<BlockDetail>> {
    check_limiter(&state.general_limiter, addr)?;
    let eng_c = Arc::clone(&state.engine);
    let detail = tokio::task::spawn_blocking(move || {
        let eng = eng_c
            .lock()
            .map_err(|_| GatewayError::Internal("engine lock".into()))?;

        let hash = if let Ok(height) = id.parse::<u64>() {
            eng.chain
                .store()
                .get_block_hash_at_height(height)
                .map_err(|e| GatewayError::Internal(e.to_string()))?
                .ok_or_else(|| GatewayError::NotFound(format!("block at height {height}")))?
        } else {
            Hash384::from_hex(&id)
                .map_err(|_| GatewayError::BadRequest("invalid block id".into()))?
        };

        let rec = eng
            .chain
            .store()
            .get_header(&hash)
            .map_err(|e| GatewayError::Internal(e.to_string()))?
            .ok_or_else(|| GatewayError::NotFound(format!("block {hash}")))?;
        let blk = eng
            .chain
            .store()
            .get_block(&hash)
            .map_err(|e| GatewayError::Internal(e.to_string()))?
            .ok_or_else(|| GatewayError::NotFound(format!("block {hash} was pruned")))?;

        Ok::<_, GatewayError>(BlockDetail {
            height: rec.height,
            hash: hash.to_hex(),
            prev_hash: blk.header.prev_block_hash.to_hex(),
            merkle_root: blk.header.merkle_root.to_hex(),
            witness_root: blk.header.witness_root.to_hex(),
            timestamp: blk.header.timestamp,
            bits: format!("0x{:08x}", blk.header.bits),
            nonce: blk.header.nonce,
            txids: blk.transactions.iter().map(|t| t.txid().to_hex()).collect(),
            size_bytes: blk.serialized_size(),
        })
    })
    .await
    .map_err(|_| GatewayError::Internal("get block task panicked".into()))??;

    Ok(Json(detail))
}

async fn handle_address_utxos(
    State(state): State<GatewayState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(raw_addr): Path<String>,
) -> Result<Json<AddressUtxosResponse>> {
    check_limiter(&state.general_limiter, addr)?;
    let parsed = Address::decode(&raw_addr)
        .map_err(|e| GatewayError::BadRequest(format!("invalid Torsor address: {e}")))?;
    let scan_permit = Arc::clone(&state.utxo_scan_permits)
        .try_acquire_owned()
        .map_err(|_| GatewayError::RateLimited)?;

    let eng_c = Arc::clone(&state.engine);
    let resp = tokio::task::spawn_blocking(move || {
        let _scan_permit = scan_permit;
        // Brief lock only to verify network & clone Arc<redb::Database>; tip + UTXO scan run
        // atomically in ONE lock-free redb MVCC read transaction!
        let (maturity, store) = {
            let eng = eng_c
                .lock()
                .map_err(|_| GatewayError::Internal("engine lock".into()))?;
            if parsed.network() != eng.network() {
                return Err(GatewayError::BadRequest(format!(
                    "address belongs to {:?}, node runs {:?}",
                    parsed.network(),
                    eng.network()
                )));
            }
            (
                eng.chain.params().coinbase_maturity,
                eng.chain.store().clone(),
            )
        };

        let mut target = std::collections::HashSet::with_capacity(1);
        target.insert(parsed.script_hash());
        let (_, tip_height, page) = store
            .scan_utxos_at_tip_for_scripts_with_totals(&target, maturity, MAX_UTXOS_RETURNED)
            .map_err(|e| GatewayError::Internal(e.to_string()))?;

        let mut utxos = Vec::with_capacity(page.utxos.len());
        for (op, entry) in page.utxos {
            let mature = !entry.is_coinbase || tip_height >= entry.height.saturating_add(maturity);
            utxos.push(UtxoInfo {
                txid: op.txid.to_hex(),
                vout: op.vout,
                value_qbits: entry.output.value,
                height: entry.height,
                is_coinbase: entry.is_coinbase,
                mature,
            });
        }

        Ok::<_, GatewayError>(AddressUtxosResponse {
            address: raw_addr,
            network: format!("{:?}", parsed.network()),
            spendable_qbits: page.spendable_qbits,
            immature_qbits: page.immature_qbits,
            total_utxo_count: page.total_utxo_count,
            truncated: page.truncated,
            utxos,
        })
    })
    .await
    .map_err(|_| GatewayError::Internal("utxo lookup task panicked".into()))??;

    Ok(Json(resp))
}

async fn handle_issue_challenge(
    State(state): State<GatewayState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Json(req): Json<ChallengeRequest>,
) -> Result<Json<ChallengeToken>> {
    check_limiter(&state.challenge_limiter, addr)?;
    if req.scope == "faucet" && !state.faucet_enabled {
        return Err(GatewayError::FaucetDisabled);
    }
    let now = now_unix_secs();
    let token = state
        .challenges
        .lock()
        .map_err(|_| GatewayError::Internal("challenge lock".into()))?
        .issue(&req.scope, now)?;
    Ok(Json(token))
}

async fn handle_submit_tx(
    State(state): State<GatewayState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Json(req): Json<SubmitTxRequest>,
) -> Result<Json<SubmitTxResponse>> {
    check_limiter(&state.general_limiter, addr)?;
    let now = now_unix_secs();

    verify_challenge_async(&state, &req.challenge, req.nonce, "tx", now).await?;

    let tx_bytes = hex::decode(&req.tx_hex)
        .map_err(|_| GatewayError::BadRequest("invalid hex transaction".into()))?;
    let tx = Transaction::deserialize_with_witness(&tx_bytes)
        .map_err(|_| GatewayError::BadRequest("malformed canonical transaction".into()))?;

    let eng_c = Arc::clone(&state.engine);
    let admitted_txid = tokio::task::spawn_blocking(move || {
        let mut eng = eng_c
            .lock()
            .map_err(|_| GatewayError::Internal("engine lock".into()))?;
        eng.admit_transaction(tx)
            .map_err(|_| GatewayError::BadRequest("transaction rejected by mempool policy".into()))
    })
    .await
    .map_err(|_| GatewayError::Internal("tx admission task panicked".into()))??;

    if let Some(txid) = admitted_txid {
        if let Some(p2p) = &state.p2p {
            p2p.broadcast_txid(txid);
        }
        Ok(Json(SubmitTxResponse {
            txid: txid.to_hex(),
            status: "admitted".to_string(),
        }))
    } else {
        Ok(Json(SubmitTxResponse {
            txid: String::new(),
            status: "already_known".to_string(),
        }))
    }
}

async fn handle_batch_utxos(
    State(state): State<GatewayState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Json(req): Json<BatchUtxosRequest>,
) -> Result<Json<BatchUtxosResponse>> {
    check_limiter(&state.general_limiter, addr)?;
    if req.addresses.is_empty() || req.addresses.len() > MAX_BATCH_ADDRESSES {
        return Err(GatewayError::BadRequest(format!(
            "addresses count must be in 1..={MAX_BATCH_ADDRESSES}"
        )));
    }

    let mut seen_raw = std::collections::HashSet::with_capacity(req.addresses.len());
    let mut parsed_addrs = Vec::with_capacity(req.addresses.len());
    for raw in &req.addresses {
        if !seen_raw.insert(raw.as_str()) {
            continue;
        }
        let parsed = Address::decode(raw)
            .map_err(|e| GatewayError::BadRequest(format!("invalid Torsor address: {e}")))?;
        parsed_addrs.push(parsed);
    }

    let scan_permit = Arc::clone(&state.utxo_scan_permits)
        .try_acquire_owned()
        .map_err(|_| GatewayError::RateLimited)?;

    let eng_c = Arc::clone(&state.engine);
    let resp = tokio::task::spawn_blocking(move || {
        let _scan_permit = scan_permit;
        // Brief lock only to verify network & clone Arc<redb::Database>; tip + UTXO scan run
        // atomically in ONE lock-free redb MVCC read transaction!
        let (node_net, maturity, script_hashes, store) = {
            let eng = eng_c
                .lock()
                .map_err(|_| GatewayError::Internal("engine lock".into()))?;
            let node_net = eng.network();
            let mut script_hashes = std::collections::HashSet::with_capacity(parsed_addrs.len());
            for a in &parsed_addrs {
                if a.network() != node_net {
                    return Err(GatewayError::BadRequest(format!(
                        "address belongs to {:?}, node runs {node_net:?}",
                        a.network()
                    )));
                }
                script_hashes.insert(a.script_hash());
            }
            (
                node_net,
                eng.chain.params().coinbase_maturity,
                script_hashes,
                eng.chain.store().clone(),
            )
        };

        let (tip_hash, tip_height, page) = store
            .scan_utxos_at_tip_for_scripts_with_totals(&script_hashes, maturity, MAX_UTXOS_RETURNED)
            .map_err(|e| GatewayError::Internal(e.to_string()))?;

        let mut utxos = Vec::with_capacity(page.utxos.len());
        for (op, entry) in page.utxos {
            let mature = !entry.is_coinbase || tip_height >= entry.height.saturating_add(maturity);
            utxos.push(BatchUtxoItem {
                txid: op.txid.to_hex(),
                vout: op.vout,
                value_qbits: entry.output.value,
                script_hash: entry.output.script_hash.to_hex(),
                height: entry.height,
                is_coinbase: entry.is_coinbase,
                mature,
            });
        }

        Ok::<_, GatewayError>(BatchUtxosResponse {
            network: format!("{node_net:?}"),
            tip_height,
            tip_hash: tip_hash.to_hex(),
            coinbase_maturity: maturity,
            truncated: page.truncated,
            total_utxo_count: page.total_utxo_count,
            spendable_qbits: page.spendable_qbits,
            immature_qbits: page.immature_qbits,
            utxos,
        })
    })
    .await
    .map_err(|_| GatewayError::Internal("batch utxo lookup task panicked".into()))??;

    Ok(Json(resp))
}

async fn handle_faucet(
    State(state): State<GatewayState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Json(req): Json<FaucetRequest>,
) -> Result<Json<FaucetResponse>> {
    check_limiter(&state.faucet_limiter, addr)?;
    if !state.faucet_enabled {
        return Err(GatewayError::FaucetDisabled);
    }

    let recipient = Address::decode(&req.address)
        .map_err(|e| GatewayError::BadRequest(format!("invalid Torsor address: {e}")))?;

    let now = now_unix_secs();
    verify_challenge_async(&state, &req.challenge, req.nonce, "faucet", now).await?;

    let eng_c = Arc::clone(&state.engine);
    let (block, height, reward_qbits) = tokio::task::spawn_blocking(move || {
        // 1. Snapshot block template under a brief lock, then RELEASE engine.lock() before PoW!
        let (mut blk, target) = {
            let eng = eng_c
                .lock()
                .map_err(|_| GatewayError::Internal("engine lock".into()))?;
            if recipient.network() != eng.network() {
                return Err(GatewayError::BadRequest(format!(
                    "address network {:?} does not match node network {:?}",
                    recipient.network(),
                    eng.network()
                )));
            }
            let (_, tip_h, _) = eng
                .chain
                .tip_info()
                .map_err(|e| GatewayError::Internal(e.to_string()))?;
            let dummy_cb =
                Transaction::coinbase(tip_h.saturating_add(1), 0, recipient.script_hash())
                    .serialized_size();
            let txs = eng.mempool.select_for_block(dummy_cb);
            let tpl = eng
                .chain
                .build_block_template(recipient.script_hash(), txs, now)
                .map_err(|e| GatewayError::Internal(e.to_string()))?;
            let target = torsor_consensus::compact_to_target(tpl.header.bits)
                .map_err(|e| GatewayError::Internal(e.to_string()))?;
            (tpl, target)
        };

        // 2. Bounded PoW search WITHOUT holding engine.lock() (C1 anti-freeze protection).
        let mut solved = false;
        for _ in 0..MAX_FAUCET_POW_ATTEMPTS {
            if torsor_consensus::U384::from_be_bytes(blk.header.block_hash().as_bytes()) <= target {
                solved = true;
                break;
            }
            blk.header.nonce = blk.header.nonce.wrapping_add(1);
        }
        if !solved {
            return Err(GatewayError::ServiceUnavailable(
                "faucet paused: network difficulty exceeded instant-mine cap; mine with torsor-cli serve --mine-to"
                    .into(),
            ));
        }

        // 3. Re-acquire engine.lock() briefly to validate and admit the mined faucet block.
        let reward = blk.transactions[0].outputs[0].value;
        let tip_h = {
            let mut eng = eng_c
                .lock()
                .map_err(|_| GatewayError::Internal("engine lock".into()))?;
            // Pass exact wall-clock `now` so faucet blocks cannot drift >2h ahead of P2P peers!
            eng.admit_block(&blk, now)
                .map_err(|e| GatewayError::Internal(e.to_string()))?;
            let (_, h, _) = eng
                .chain
                .tip_info()
                .map_err(|e| GatewayError::Internal(e.to_string()))?;
            h
        };
        Ok::<_, GatewayError>((blk, tip_h, reward))
    })
    .await
    .map_err(|_| GatewayError::Internal("faucet mining task panicked".into()))??;

    if let Some(p2p) = &state.p2p
        && let Err(err) = p2p.broadcast_block(&block)
    {
        eprintln!("[torsor-gateway] failed to broadcast faucet block: {err}");
    }

    let whole = reward_qbits / QBITS_PER_TORS;
    let frac = reward_qbits % QBITS_PER_TORS;
    Ok(Json(FaucetResponse {
        address: req.address,
        block_hash: block.block_hash().to_hex(),
        block_height: height,
        reward_qbits,
        reward_tors: format!("{whole}.{frac:08}"),
    }))
}
