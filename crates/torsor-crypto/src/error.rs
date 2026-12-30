use thiserror::Error;

/// Typed cryptographic errors across `torsor-crypto`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CryptoError {
    #[error("invalid byte length for {kind}: expected {expected}, got {actual}")]
    InvalidLength {
        kind: &'static str,
        expected: usize,
        actual: usize,
    },

    #[error("invalid hex encoding: {0}")]
    InvalidHex(String),

    #[error("invalid address HRP: {0}")]
    InvalidAddressHrp(String),

    #[error("invalid Bech32m address encoding: {0}")]
    InvalidAddressEncoding(String),

    #[error("unsupported witness version: {0}")]
    UnsupportedWitnessVersion(u8),

    #[error("invalid sighash type byte: 0x{0:02x}")]
    InvalidSigHashType(u8),

    #[error("context string exceeds FIPS maximum of 255 bytes (got {0})")]
    ContextTooLong(usize),

    #[error("signing operation failed: {0}")]
    SigningFailed(&'static str),

    #[error("deserialization failed for {0}")]
    DeserializationFailed(&'static str),

    #[error("OS randomness unavailable: {0}")]
    RngUnavailable(String),

    #[error("HKDF expansion failed")]
    HkdfExpansionFailed,

    #[error("invalid recovery phrase word count: expected 24, got {actual}")]
    InvalidMnemonicWordCount { actual: usize },

    #[error("unknown word in recovery phrase at position {position}")]
    UnknownMnemonicWord { position: usize },

    #[error("recovery phrase SHA3-384 checksum mismatch")]
    InvalidMnemonicChecksum,
}

pub type Result<T> = std::result::Result<T, CryptoError>;
