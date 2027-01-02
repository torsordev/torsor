//! Torsor Consensus engine: `SHA3-384` double-hash PoW, lossless 448-bit integer ASERT
//! per-block difficulty, atomic `redb` UTXO/undo storage, chain reorganizations, and pruning.

pub mod chain;
pub mod error;
pub mod params;
pub mod pow;
pub mod storage;

pub use chain::{BlockAcceptStatus, ChainState};
pub use error::{ConsensusError, Result};
pub use params::{
    ChainParams, INITIAL_SUBSIDY, MAINNET_GENESIS_HASH_HEX, MAINNET_GENESIS_NONCE,
    MAINNET_GENESIS_TAG, MAINNET_GENESIS_TIMESTAMP, MAINNET_INITIAL_BITS, MAINNET_MAX_TARGET_BITS,
    MAX_FUTURE_BLOCK_TIME_SECS,
};
pub use pow::{
    AsertParams, U384, block_work, calculate_asert_bits, compact_to_target, hash_meets_target,
    target_to_compact,
};
pub use storage::{BlockUndo, ChainStore, HeaderRecord, TxUndo, UtxoDelta, UtxoScanPage};
