use thiserror::Error;
use torsor_crypto::Hash384;

/// Typed errors across `torsor-consensus` (PoW, ASERT, validation, reorgs, storage).
#[derive(Debug, Error)]
pub enum ConsensusError {
    #[error("core validation error: {0}")]
    Core(#[from] torsor_core::CoreError),

    #[error("block already known: {0}")]
    DuplicateBlock(Hash384),

    #[error("block or ancestor previously marked invalid: {0}")]
    InvalidAncestor(Hash384),

    #[error("previous block header not found: {0}")]
    UnknownParent(Hash384),

    #[error("unsupported block header version: {0}")]
    UnsupportedBlockVersion(u32),

    #[error(
        "database genesis hash ({actual}) does not match configured network genesis ({expected})"
    )]
    GenesisMismatch { expected: Hash384, actual: Hash384 },

    #[error("block hash does not meet Proof-of-Work target (bits 0x{bits:08x})")]
    InvalidPoW { bits: u32 },

    #[error("unexpected difficulty bits: expected 0x{expected:08x}, got 0x{actual:08x}")]
    InvalidDifficultyBits { expected: u32, actual: u32 },

    #[error("invalid ASERT consensus parameter: {0}")]
    InvalidAsertParam(&'static str),

    #[error("block timestamp ({timestamp}) is not greater than median-time-past ({mtp})")]
    TimestampTooOld { timestamp: u64, mtp: u64 },

    #[error("block timestamp ({timestamp}) exceeds allowed future drift ({max_allowed})")]
    TimestampTooFarInFuture { timestamp: u64, max_allowed: u64 },

    #[error("block has no transactions")]
    EmptyBlock,

    #[error("first transaction must be coinbase")]
    MissingCoinbase,

    #[error("non-first transaction cannot be coinbase")]
    UnexpectedCoinbase,

    #[error("coinbase lock_time ({actual}) must equal block height ({expected})")]
    InvalidCoinbaseHeight { expected: u64, actual: u64 },

    #[error("coinbase output ({actual}) exceeds allowed subsidy + fees ({max_allowed})")]
    ExcessiveCoinbaseReward { actual: u64, max_allowed: u64 },

    #[error("block merkle_root mismatch")]
    InvalidMerkleRoot,

    #[error("block witness_root mismatch")]
    InvalidWitnessRoot,

    #[error("block exceeds MAX_BLOCK_BYTES ({actual} > {max})")]
    BlockTooLarge { actual: usize, max: usize },

    #[error("block exceeds MAX_BLOCK_SIGOPS ({actual} > {max})")]
    BlockSigopsExceeded { actual: u64, max: u64 },

    #[error("invalid compact difficulty bits encoding: 0x{0:08x}")]
    InvalidCompactBits(u32),

    #[error("cannot reorganize through pruned block: {0}")]
    PrunedBlockUnavailable(Hash384),

    #[error("storage error: {0}")]
    Storage(String),
}

pub type Result<T> = std::result::Result<T, ConsensusError>;
