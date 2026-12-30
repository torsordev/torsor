use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{CryptoError, Result};
use crate::{Network, SigHashType, domain_context};

/// FIPS 204 ML-DSA-65 byte sizes (NIST Category 3).
pub const MLDSA65_PK_LEN: usize = ml_dsa_65::PK_LEN; // 1,952 bytes
pub const MLDSA65_SK_LEN: usize = ml_dsa_65::SK_LEN; // 4,032 bytes
pub const MLDSA65_SIG_LEN: usize = ml_dsa_65::SIG_LEN; // 3,309 bytes
pub const MLDSA65_SEED_LEN: usize = 32;

/// Immutable ML-DSA-65 public verification key (1,952 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MlDsa65PublicKey {
    bytes: Box<[u8; MLDSA65_PK_LEN]>,
}

impl MlDsa65PublicKey {
    pub fn from_bytes(slice: &[u8]) -> Result<Self> {
        let arr: [u8; MLDSA65_PK_LEN] =
            slice.try_into().map_err(|_| CryptoError::InvalidLength {
                kind: "MlDsa65PublicKey",
                expected: MLDSA65_PK_LEN,
                actual: slice.len(),
            })?;
        let _ = ml_dsa_65::PublicKey::try_from_bytes(arr)
            .map_err(|_| CryptoError::DeserializationFailed("MlDsa65PublicKey"))?;
        Ok(Self {
            bytes: Box::new(arr),
        })
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }

    /// Verify a signature under the Torsor domain-separated context (`TORS:<network>:<sighash>`).
    pub fn verify(
        &self,
        message: &[u8],
        signature: &MlDsa65Signature,
        network: Network,
        sighash: SigHashType,
    ) -> bool {
        let ctx = domain_context(network, sighash);
        self.verify_with_context(message, signature, &ctx)
    }

    /// Verify a signature with an explicit FIPS 204 context string (max 255 bytes).
    pub fn verify_with_context(
        &self,
        message: &[u8],
        signature: &MlDsa65Signature,
        ctx: &[u8],
    ) -> bool {
        if ctx.len() > 255 {
            return false;
        }
        let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(*self.bytes) else {
            return false;
        };
        pk.verify(message, &signature.bytes, ctx)
    }
}

/// ML-DSA-65 secret signing key (4,032 bytes, zeroized on drop).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MlDsa65SecretKey {
    bytes: Box<[u8; MLDSA65_SK_LEN]>,
}

impl MlDsa65SecretKey {
    /// Generate a fresh random ML-DSA-65 keypair using the OS CSPRNG.
    pub fn generate() -> Result<(MlDsa65PublicKey, Self)> {
        let mut seed = Zeroizing::new([0u8; MLDSA65_SEED_LEN]);
        getrandom::getrandom(seed.as_mut())
            .map_err(|e| CryptoError::RngUnavailable(e.to_string()))?;
        Ok(Self::from_seed(&seed))
    }

    /// Deterministically derive an ML-DSA-65 keypair from a 32-byte seed (`xi`).
    pub fn from_seed(seed: &[u8; MLDSA65_SEED_LEN]) -> (MlDsa65PublicKey, Self) {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(seed);
        let sk_raw = Zeroizing::new(sk.into_bytes());
        (
            MlDsa65PublicKey {
                bytes: Box::new(pk.into_bytes()),
            },
            Self {
                bytes: Box::new(*sk_raw),
            },
        )
    }

    pub fn from_bytes(slice: &[u8]) -> Result<Self> {
        let arr = Zeroizing::new(<[u8; MLDSA65_SK_LEN]>::try_from(slice).map_err(|_| {
            CryptoError::InvalidLength {
                kind: "MlDsa65SecretKey",
                expected: MLDSA65_SK_LEN,
                actual: slice.len(),
            }
        })?);
        let _ = ml_dsa_65::PrivateKey::try_from_bytes(*arr)
            .map_err(|_| CryptoError::DeserializationFailed("MlDsa65SecretKey"))?;
        Ok(Self {
            bytes: Box::new(*arr),
        })
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }

    /// Sign `message` under Torsor's mandatory network & sighash domain context.
    pub fn sign(
        &self,
        message: &[u8],
        network: Network,
        sighash: SigHashType,
    ) -> Result<MlDsa65Signature> {
        let ctx = domain_context(network, sighash);
        self.sign_with_context(message, &ctx)
    }

    /// Sign `message` with an explicit FIPS 204 context string (max 255 bytes).
    pub fn sign_with_context(&self, message: &[u8], ctx: &[u8]) -> Result<MlDsa65Signature> {
        if ctx.len() > 255 {
            return Err(CryptoError::ContextTooLong(ctx.len()));
        }
        let sk_copy = Zeroizing::new(*self.bytes);
        let sk = ml_dsa_65::PrivateKey::try_from_bytes(*sk_copy)
            .map_err(|_| CryptoError::DeserializationFailed("MlDsa65SecretKey"))?;
        let sig = sk
            .try_sign(message, ctx)
            .map_err(|_| CryptoError::SigningFailed("ML-DSA-65"))?;
        Ok(MlDsa65Signature {
            bytes: Box::new(sig),
        })
    }
}

/// Immutable ML-DSA-65 signature (3,309 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MlDsa65Signature {
    bytes: Box<[u8; MLDSA65_SIG_LEN]>,
}

impl MlDsa65Signature {
    pub fn from_bytes(slice: &[u8]) -> Result<Self> {
        let arr: [u8; MLDSA65_SIG_LEN] =
            slice.try_into().map_err(|_| CryptoError::InvalidLength {
                kind: "MlDsa65Signature",
                expected: MLDSA65_SIG_LEN,
                actual: slice.len(),
            })?;
        Ok(Self {
            bytes: Box::new(arr),
        })
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }
}
