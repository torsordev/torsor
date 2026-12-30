//! Homogeneous NIST Level 3 Post-Quantum Cryptography for Torsor.
//!
//! Provides:
//! - SHA3-384 (FIPS 202) hashing and binary Merkle roots (zero truncation)
//! - ML-DSA-65 (FIPS 204) primary transaction signatures
//! - SLH-DSA-SHA2-192s (FIPS 205) conservative hash-based vault signatures
//! - Bech32m `tors1...` / `ttors1...` / `dtors1...` address encoding over 48-byte script hashes
//! - Hardened-only HKDF-SHA3-384 hierarchical deterministic key derivation (`TORS-HD-v1`)
//! - Explicit network & sighash domain separation contexts

pub mod address;
pub mod error;
pub mod hash;
pub mod hd;
pub mod mldsa;
pub mod mnemonic;
pub mod slhdsa;
pub mod wordlist;

pub use address::{Address, WITNESS_VERSION_P2MR};
pub use error::{CryptoError, Result};
pub use hash::{HASH384_LEN, Hash384, double_sha3_384, merkle_root, sha3_384};
pub use hd::{DerivationPath, KeyScheme, MasterSeed};
pub use mldsa::{
    MLDSA65_PK_LEN, MLDSA65_SEED_LEN, MLDSA65_SIG_LEN, MLDSA65_SK_LEN, MlDsa65PublicKey,
    MlDsa65SecretKey, MlDsa65Signature,
};
pub use mnemonic::{MNEMONIC_WORD_COUNT, decode_recovery_phrase, encode_recovery_phrase};
pub use slhdsa::{
    SLHDSA192S_PK_LEN, SLHDSA192S_SEED_LEN, SLHDSA192S_SIG_LEN, SLHDSA192S_SK_LEN,
    SlhDsa192sPublicKey, SlhDsa192sSecretKey, SlhDsa192sSignature,
};
pub use wordlist::{WORDLIST, WORDLIST_LEN};

/// Network identifier used for address HRPs and cryptographic domain separation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[repr(u8)]
pub enum Network {
    Mainnet = 0x01,
    Testnet = 0x02,
    Devnet = 0x03,
}

impl Network {
    /// Human-readable part (HRP) for Bech32m addresses.
    pub const fn address_hrp(self) -> &'static str {
        match self {
            Self::Mainnet => "tors",
            Self::Testnet => "ttors",
            Self::Devnet => "dtors",
        }
    }

    /// Parse network from Bech32m HRP (zero heap allocation on match).
    pub fn from_hrp(hrp: &str) -> Result<Self> {
        if hrp.eq_ignore_ascii_case("tors") {
            Ok(Self::Mainnet)
        } else if hrp.eq_ignore_ascii_case("ttors") {
            Ok(Self::Testnet)
        } else if hrp.eq_ignore_ascii_case("dtors") {
            Ok(Self::Devnet)
        } else {
            Err(CryptoError::InvalidAddressHrp(hrp.to_string()))
        }
    }

    /// Stable ASCII tag included in FIPS 204/205 context strings.
    pub const fn domain_tag(self) -> &'static [u8] {
        match self {
            Self::Mainnet => b"mainnet",
            Self::Testnet => b"testnet",
            Self::Devnet => b"devnet",
        }
    }
}

/// Transaction signature hash scope committed into FIPS 204/205 context bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[repr(u8)]
pub enum SigHashType {
    /// Signs all inputs and all outputs (default, recommended).
    All = 0x01,
    /// Signs all inputs and no outputs.
    None = 0x02,
    /// Signs all inputs and the single output at the same index.
    Single = 0x03,
    /// Signs only the current input and all outputs.
    AllAnyoneCanPay = 0x81,
}

impl SigHashType {
    pub fn from_byte(byte: u8) -> Result<Self> {
        match byte {
            0x01 => Ok(Self::All),
            0x02 => Ok(Self::None),
            0x03 => Ok(Self::Single),
            0x81 => Ok(Self::AllAnyoneCanPay),
            _ => Err(CryptoError::InvalidSigHashType(byte)),
        }
    }

    pub const fn as_byte(self) -> u8 {
        self as u8
    }
}

/// Build the FIPS 204/205 context byte string `TORS:<network>:<sighash_byte>`.
///
/// Guarantees strict domain separation across networks and sighash modes so a
/// signature created for devnet/testnet or one sighash mode can never replay
/// on mainnet or under another sighash mode.
pub fn domain_context(network: Network, sighash: SigHashType) -> Vec<u8> {
    let tag = network.domain_tag();
    let mut ctx = Vec::with_capacity(5 + tag.len() + 2);
    ctx.extend_from_slice(b"TORS:");
    ctx.extend_from_slice(tag);
    ctx.push(b':');
    ctx.push(sighash.as_byte());
    ctx
}
