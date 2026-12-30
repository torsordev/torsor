use thiserror::Error;

#[derive(Debug, Error)]
pub enum NodeError {
    #[error("crypto error: {0}")]
    Crypto(#[from] torsor_crypto::CryptoError),

    #[error("core error: {0}")]
    Core(#[from] torsor_core::CoreError),

    #[error("consensus error: {0}")]
    Consensus(#[from] torsor_consensus::ConsensusError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),

    #[error("wallet encryption or decryption failed (wrong passphrase or corrupted file)")]
    WalletCryptoFailed,

    #[error("wallet file already exists at {0}")]
    WalletAlreadyExists(String),

    #[error("insufficient mature balance: have {available} qbits, need {required} qbits")]
    InsufficientFunds { available: u64, required: u64 },

    #[error("address network mismatch: expected {expected:?}, got {actual:?}")]
    NetworkMismatch {
        expected: torsor_crypto::Network,
        actual: torsor_crypto::Network,
    },

    #[error("invalid passphrase: must not be empty")]
    EmptyPassphrase,

    #[error("index overflow in wallet derivation")]
    IndexOverflow,

    #[error("transfer amount + fee overflowed u64")]
    AmountOverflow,

    #[error("scan limit exceeded (max receive/change={max_std}, max vault={max_vault})")]
    ScanLimitExceeded { max_std: u32, max_vault: u32 },

    #[error("invalid miner thread count {actual} (must be between 1 and {max})")]
    InvalidMinerThreads { actual: usize, max: usize },

    #[error("RPC client error: {0}")]
    Rpc(String),
}

pub type Result<T> = std::result::Result<T, NodeError>;
