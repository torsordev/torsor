use std::net::SocketAddr;
use std::sync::Arc;

use axum::Json;
use axum::extract::{ConnectInfo, Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use torsor_consensus::{
    BlockAcceptStatus, ConsensusError, MAX_FUTURE_BLOCK_TIME_SECS, U384, compact_to_target,
    hash_meets_target,
};
use torsor_core::{BLOCK_HEADER_LEN, Block, BlockHeader, CoreError, MAX_BLOCK_BYTES, Transaction};
use torsor_crypto::Address;
use torsor_p2p::P2pError;

use crate::api::GatewayState;
use crate::challenge::now_unix_secs;
use crate::error::{GatewayError, Result};

/// Maximum JSON request body for `POST /api/v1/mining/submit` (`MAX_BLOCK_BYTES * 2` hex + JSON wrapper).
pub const MAX_BLOCK_SUBMIT_BODY_BYTES: usize = MAX_BLOCK_BYTES * 2 + 4_096;
/// Concurrent permit cap protecting consensus locks from parallel template/submit floods.
pub const MAX_CONCURRENT_MINING_OPS: usize = 2;

const PROXY_MARKER_HEADERS: &[&str] = &[
    "x-forwarded-for",
    "forwarded",
    "x-real-ip",
    "via",
    "cf-connecting-ip",
    "true-client-ip",
    "x-forwarded-host",
    "x-forwarded-proto",
];

#[derive(Debug, Deserialize)]
pub struct BlockTemplateRequest {
    /// Bech32m TORS address (`tors1...` / `ttors1...` / `dtors1...`) receiving coinbase subsidy + fees.
    pub payout_address: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockTemplateResponse {
    pub network: String,
    pub height: u64,
    pub prev_block_hash: String,
    pub merkle_root: String,
    pub witness_root: String,
    pub timestamp: u64,
    pub bits: String,
    /// Full 384-bit big-endian Proof-of-Work target hex (`double_sha3_384(header) <= target`).
    pub target_hex: String,
    pub reward_qbits: u64,
    pub tx_count: usize,
    /// Exact 168-byte canonical header hex (8-byte little-endian `nonce` sits at byte offsets `160..168`).
    pub header_hex: String,
    /// Full canonical block hex with `nonce = 0` (patch bytes `160..168` or rebuild coinbase + roots).
    pub block_hex: String,
}

#[derive(Debug, Deserialize)]
pub struct SubmitBlockRequest {
    /// Full canonical serialized block hex (header + transactions with PQC witnesses).
    pub block_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmitBlockResponse {
    pub status: String,
    pub block_hash: String,
    pub height: u64,
}

/// Route-level middleware enforcing opt-in flag, direct loopback peer IP (including IPv4-mapped
/// `::ffff:127.0.0.1`), absence of proxy forwarding/marker headers, and rate limits **before**
/// Axum buffers or parses any request body bytes.
pub(crate) async fn mining_rpc_guard(
    State(state): State<GatewayState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    req: Request,
    next: Next,
) -> Response {
    if !state.mining_rpc_enabled || !addr.ip().to_canonical().is_loopback() {
        return GatewayError::MiningRpcDisabled.into_response();
    }
    for &hdr in PROXY_MARKER_HEADERS {
        if req.headers().contains_key(hdr) {
            return GatewayError::MiningRpcDisabled.into_response();
        }
    }
    let lim_res = match state.mining_limiter.lock() {
        Ok(mut lim) => lim.check_and_record(addr.ip(), now_unix_secs()),
        Err(_) => Err(GatewayError::Internal("mining limiter lock".into())),
    };
    if let Err(err) = lim_res {
        return err.into_response();
    }
    next.run(req).await
}

/// `POST /api/v1/mining/template` (`getblocktemplate` equivalent for Stratum pools & external miners).
pub(crate) async fn handle_mining_template(
    State(state): State<GatewayState>,
    Json(req): Json<BlockTemplateRequest>,
) -> Result<Json<BlockTemplateResponse>> {
    let payout = Address::decode(&req.payout_address)
        .map_err(|e| GatewayError::BadRequest(format!("invalid payout_address: {e}")))?;

    let permit = Arc::clone(&state.mining_permits)
        .try_acquire_owned()
        .map_err(|_| GatewayError::ServiceUnavailable("mining RPC busy; retry shortly".into()))?;

    let now = now_unix_secs();
    let eng_c = Arc::clone(&state.engine);
    let resp = tokio::task::spawn_blocking(move || {
        // Hold semaphore permit for the entire lifetime of the blocking task (even on client disconnect).
        let _permit = permit;

        // Release engine.lock() right after building the template, BEFORE serializing/hex-encoding up to 16 MB!
        let (network, next_height, block) = {
            let eng = eng_c
                .lock()
                .map_err(|_| GatewayError::Internal("engine lock".into()))?;
            let network = eng.network();
            if payout.network() != network {
                return Err(GatewayError::BadRequest(format!(
                    "payout_address network {:?} does not match node network {:?}",
                    payout.network(),
                    network
                )));
            }
            let (_, tip_height, _) = eng
                .chain
                .tip_info()
                .map_err(|e| GatewayError::Internal(e.to_string()))?;
            let next_height = tip_height
                .checked_add(1)
                .ok_or_else(|| GatewayError::Internal("chain height overflow".into()))?;
            let dummy_cb_size =
                Transaction::coinbase(next_height, 0, payout.script_hash()).serialized_size();
            let txs = eng.mempool.select_for_block(dummy_cb_size);
            let block = eng
                .chain
                .build_block_template(payout.script_hash(), txs, now)
                .map_err(|e| GatewayError::Internal(e.to_string()))?;
            (network, next_height, block)
        };

        let max_allowed = now.saturating_add(MAX_FUTURE_BLOCK_TIME_SECS);
        if block.header.timestamp > max_allowed {
            return Err(GatewayError::ServiceUnavailable(
                "local clock is behind chain MTP by >2h; sync system clock".into(),
            ));
        }

        let target = compact_to_target(block.header.bits)
            .map_err(|e| GatewayError::Internal(e.to_string()))?;
        let reward_qbits = block
            .transactions
            .first()
            .and_then(|cb| cb.outputs.first())
            .map(|o| o.value)
            .unwrap_or(0);

        Ok::<_, GatewayError>(BlockTemplateResponse {
            network: format!("{network:?}"),
            height: next_height,
            prev_block_hash: block.header.prev_block_hash.to_hex(),
            merkle_root: block.header.merkle_root.to_hex(),
            witness_root: block.header.witness_root.to_hex(),
            timestamp: block.header.timestamp,
            bits: format!("0x{:08x}", block.header.bits),
            target_hex: hex::encode(target.to_be_bytes()),
            reward_qbits,
            tx_count: block.transactions.len(),
            header_hex: hex::encode(block.header.serialize_canonical()),
            block_hex: hex::encode(block.serialize_canonical()),
        })
    })
    .await
    .map_err(|_| GatewayError::Internal("mining template task panicked".into()))??;

    Ok(Json(resp))
}

/// `POST /api/v1/mining/submit` (`submitblock` equivalent for Stratum pools & external miners).
pub(crate) async fn handle_submit_block(
    State(state): State<GatewayState>,
    Json(req): Json<SubmitBlockRequest>,
) -> Result<Json<SubmitBlockResponse>> {
    let permit = Arc::clone(&state.mining_permits)
        .try_acquire_owned()
        .map_err(|_| GatewayError::ServiceUnavailable("mining RPC busy; retry shortly".into()))?;

    let block_hex = req.block_hex;
    let now = now_unix_secs();
    let max_target_bits = state.max_target_bits;
    let eng_c = Arc::clone(&state.engine);
    let p2p_c = state.p2p.clone();

    let resp = tokio::task::spawn_blocking(move || {
        // Hold semaphore permit for the entire blocking execution (anti-disconnect-abort flood).
        let _permit = permit;

        let trimmed = block_hex.trim();
        let min_hex_len = BLOCK_HEADER_LEN * 2;
        let max_hex_len = MAX_BLOCK_BYTES * 2;
        if trimmed.len() < min_hex_len
            || trimmed.len() > max_hex_len
            || !trimmed.len().is_multiple_of(2)
        {
            return Err(GatewayError::BadRequest(format!(
                "block_hex length must be an even hex string between {min_hex_len} and {max_hex_len} chars"
            )));
        }

        // 1. Header-only decode & PoW + network max_target pre-check BEFORE decoding up to 16 MB hex!
        let hdr_raw = hex::decode(&trimmed[..min_hex_len])
            .map_err(|e| GatewayError::BadRequest(format!("invalid header hex: {e}")))?;
        let header = BlockHeader::deserialize_canonical(&hdr_raw)
            .map_err(|e| GatewayError::BadRequest(format!("invalid canonical header: {e}")))?;
        let header_target = compact_to_target(header.bits)
            .map_err(|e| GatewayError::BadRequest(format!("invalid difficulty bits: {e}")))?;
        let network_max_target = compact_to_target(max_target_bits)
            .map_err(|e| GatewayError::Internal(e.to_string()))?;
        if header_target > network_max_target {
            return Err(GatewayError::BadRequest(
                "block header target exceeds network maximum difficulty target".into(),
            ));
        }
        let block_hash = header.block_hash();
        let pow_ok = hash_meets_target(&block_hash, header.bits)
            .map_err(|e| GatewayError::BadRequest(format!("invalid difficulty bits: {e}")))?;
        if !pow_ok || U384::from_be_bytes(block_hash.as_bytes()) > header_target {
            return Err(GatewayError::BadRequest(
                "block hash does not meet header PoW target".into(),
            ));
        }

        // 2. Decode full canonical block and drop intermediate buffers promptly to minimize peak RAM.
        let raw = hex::decode(trimmed)
            .map_err(|e| GatewayError::BadRequest(format!("invalid block_hex: {e}")))?;
        drop(block_hex);
        if raw.len() > MAX_BLOCK_BYTES {
            return Err(GatewayError::BadRequest(format!(
                "block exceeds MAX_BLOCK_BYTES ({} > {MAX_BLOCK_BYTES})",
                raw.len()
            )));
        }
        let block = Block::deserialize_canonical(&raw)
            .map_err(|e| GatewayError::BadRequest(format!("invalid canonical block: {e}")))?;
        drop(raw);

        // 3. Admit block under brief engine lock; map internal/storage errors to 500 (never leak internals).
        let status = {
            let mut eng = eng_c
                .lock()
                .map_err(|_| GatewayError::Internal("engine lock".into()))?;
            eng.admit_block(&block, now).map_err(map_admit_error)?
        };

        let (status_str, height, broadcast) = match status {
            BlockAcceptStatus::ExtendedTip { height, .. } => ("accepted_tip", height, true),
            BlockAcceptStatus::Reorganized { new_height, .. } => ("reorganized", new_height, true),
            BlockAcceptStatus::StoredSideBranch { height, .. } => ("side_branch", height, false),
        };

        // 4. Broadcast Compact Block inside spawn_blocking (off Tokio async worker threads).
        if broadcast
            && let Some(p2p) = &p2p_c
            && let Err(err) = p2p.broadcast_block(&block)
        {
            eprintln!("[torsor-gateway] failed to broadcast submitted block: {err}");
        }

        Ok::<_, GatewayError>(SubmitBlockResponse {
            status: status_str.to_string(),
            block_hash: block_hash.to_hex(),
            height,
        })
    })
    .await
    .map_err(|_| GatewayError::Internal("submit block task panicked".into()))??;

    Ok(Json(resp))
}

fn map_admit_error(err: P2pError) -> GatewayError {
    match err {
        P2pError::Consensus(
            ConsensusError::Storage(msg)
            | ConsensusError::Core(CoreError::StorageLookupFailed(msg)),
        ) => GatewayError::Internal(msg),
        P2pError::Consensus(ConsensusError::GenesisMismatch { expected, actual }) => {
            GatewayError::Internal(format!(
                "genesis mismatch: expected {expected}, actual {actual}"
            ))
        }
        P2pError::Io(e) => GatewayError::Internal(e.to_string()),
        other => GatewayError::BadRequest(format!("block rejected: {other}")),
    }
}
