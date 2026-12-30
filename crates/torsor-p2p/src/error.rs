use thiserror::Error;
use torsor_crypto::{Hash384, Network};

#[derive(Debug, Error)]
pub enum P2pError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("TLS 1.3 post-quantum error: {0}")]
    Tls(String),

    #[error("Tor SOCKS5 proxy error: {0}")]
    Socks5(String),

    #[error("core protocol error: {0}")]
    Core(#[from] torsor_core::CoreError),

    #[error("consensus error: {0}")]
    Consensus(#[from] torsor_consensus::ConsensusError),

    #[error("wire protocol violation: {0}")]
    Protocol(String),

    #[error("frame length {actual} exceeds maximum {max}")]
    FrameTooLarge { actual: usize, max: usize },

    #[error("network magic mismatch")]
    InvalidMagic,

    #[error("peer network mismatch: expected {expected:?}, got {actual:?}")]
    NetworkMismatch { expected: Network, actual: Network },

    #[error("peer genesis mismatch: expected {expected}, got {actual}")]
    GenesisMismatch { expected: Hash384, actual: Hash384 },

    #[error("peer failed to negotiate post-quantum TLS 1.3 X25519MLKEM768")]
    NonPostQuantumHandshake,

    #[error("peer disconnected")]
    Disconnected,
}

pub type Result<T> = std::result::Result<T, P2pError>;
