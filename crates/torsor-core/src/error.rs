use thiserror::Error;

/// Typed errors across `torsor-core` (serialization, scripts, transactions, blocks, mempool).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CoreError {
    #[error("unexpected end of input while decoding {0}")]
    UnexpectedEof(&'static str),

    #[error("non-minimal varint encoding")]
    NonMinimalVarInt,

    #[error("trailing unparsed bytes ({0} remaining)")]
    TrailingBytes(usize),

    #[error("payload exceeds maximum size bound ({actual} > {max})")]
    OversizedPayload { actual: usize, max: usize },

    #[error("transaction has no inputs")]
    EmptyInputs,

    #[error("transaction has no outputs")]
    EmptyOutputs,

    #[error("witness count ({witnesses}) does not match input count ({inputs})")]
    WitnessCountMismatch { inputs: usize, witnesses: usize },

    #[error("input index {index} out of bounds (inputs len {len})")]
    InvalidInputIndex { index: usize, len: usize },

    #[error("SigHashType::Single requires output at index {index} (outputs len {len})")]
    MissingSingleOutput { index: usize, len: usize },

    #[error("output value exceeds MAX_MONEY or overflows u64")]
    ValueOverflow,

    #[error("duplicate input outpoint in transaction")]
    DuplicateInput,

    #[error("script execution failed: {0}")]
    ScriptFailed(&'static str),

    #[error("script resource budget exceeded: {0}")]
    ScriptBudgetExceeded(&'static str),

    #[error("invalid opcode: 0x{0:02x}")]
    InvalidOpcode(u8),

    #[error("script stack underflow")]
    StackUnderflow,

    #[error("script stack overflow")]
    StackOverflow,

    #[error("timelock not satisfied (required {required}, tx lock_time {actual})")]
    TimelockNotSatisfied { required: u64, actual: u64 },

    #[error(
        "transaction is not final at height {current_height} / mtp {block_mtp} (lock_time {lock_time})"
    )]
    TransactionNotFinal {
        lock_time: u64,
        current_height: u64,
        block_mtp: u64,
    },

    #[error("OP_CHECKLOCKTIMEVERIFY requires non-final input sequence (< u32::MAX)")]
    NonFinalSequenceRequired,

    #[error("OP_CHECKLOCKTIMEVERIFY lock_time type mismatch (height vs timestamp)")]
    TimelockTypeMismatch,

    #[error("script hash mismatch for P2MR output")]
    ScriptHashMismatch,

    #[error("transaction exceeds maximum allowed size ({actual} > {max})")]
    TxTooLarge { actual: usize, max: usize },

    #[error("exceeds sigops budget ({actual} > {max})")]
    ExceedsSigopsLimit { actual: u64, max: u64 },

    #[error("missing UTXO for input")]
    MissingUtxo,

    #[error(
        "attempted to spend immature coinbase output (height {created_height}, current {current_height})"
    )]
    ImmatureCoinbase {
        created_height: u64,
        current_height: u64,
    },

    #[error("insufficient input value ({input_sum} < {output_sum})")]
    InsufficientInputValue { input_sum: u64, output_sum: u64 },

    #[error("transaction fee rate too low ({actual_fee} < min required {min_fee})")]
    FeeTooLow { actual_fee: u64, min_fee: u64 },

    #[error("mempool conflict: outpoint already spent by another pending transaction")]
    MempoolDoubleSpend,

    #[error("mempool ancestor limit exceeded ({actual} > {max})")]
    AncestorLimitExceeded { actual: usize, max: usize },

    #[error("mempool full and transaction fee rate too low for eviction")]
    MempoolFull,

    #[error("storage backend error during UTXO lookup: {0}")]
    StorageLookupFailed(String),

    #[error("cryptographic error: {0}")]
    Crypto(#[from] torsor_crypto::CryptoError),
}

pub type Result<T> = std::result::Result<T, CoreError>;
