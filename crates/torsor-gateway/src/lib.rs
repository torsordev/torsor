//! Torsor peripheral HTTP gateway with adaptive Argon2id anti-bot protection,
//! rate limiting, block/UTXO explorer API, and devnet/testnet faucet (ADR-0004).

pub mod api;
pub mod challenge;
pub mod error;
pub mod mining;

pub use api::{
    BatchUtxoItem, BatchUtxosResponse, GatewayConfig, GatewayState, StatusResponse,
    SubmitTxResponse, build_router, serve_gateway,
};
pub use challenge::{
    ChallengeConfig, ChallengeManager, ChallengeToken, DEFAULT_MAX_SOLVE_ATTEMPTS, RateLimiter,
    ReservedChallenge, compute_argon2id_digest, count_leading_zero_bits, normalize_client_ip,
    solve_challenge, solve_challenge_bounded, verify_reserved_argon2id,
};
pub use error::{GatewayError, Result};
pub use mining::{
    BlockTemplateRequest, BlockTemplateResponse, MAX_BLOCK_SUBMIT_BODY_BYTES,
    MAX_CONCURRENT_MINING_OPS, SubmitBlockRequest, SubmitBlockResponse,
};
