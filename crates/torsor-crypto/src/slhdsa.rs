use fips205::slh_dsa_sha2_192s;
use fips205::traits::{KeyGen, SerDes, Signer, Verifier};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{CryptoError, Result};
use crate::{Network, SigHashType, domain_context};

/// FIPS 205 SLH-DSA-SHA2-192s byte sizes (NIST Category 3, hash-only assumption).
pub const SLHDSA192S_PK_LEN: usize = slh_dsa_sha2_192s::PK_LEN; // 48 bytes
pub const SLHDSA192S_SK_LEN: usize = slh_dsa_sha2_192s::SK_LEN; // 96 bytes
pub const SLHDSA192S_SIG_LEN: usize = slh_dsa_sha2_192s::SIG_LEN; // 16,224 bytes
/// Seed material length for `SLH-DSA-SHA2-192s`: `SK.seed (24) || SK.prf (24) || PK.seed (24)`.
pub const SLHDSA192S_SEED_LEN: usize = 72;

/// Immutable SLH-DSA-SHA2-192s public key (48 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlhDsa192sPublicKey {
    bytes: [u8; SLHDSA192S_PK_LEN],
}

impl SlhDsa192sPublicKey {
    pub fn from_bytes(slice: &[u8]) -> Result<Self> {
        let arr: [u8; SLHDSA192S_PK_LEN] =
            slice.try_into().map_err(|_| CryptoError::InvalidLength {
                kind: "SlhDsa192sPublicKey",
                expected: SLHDSA192S_PK_LEN,
                actual: slice.len(),
            })?;
        let _ = slh_dsa_sha2_192s::PublicKey::try_from_bytes(arr)
            .map_err(|_| CryptoError::DeserializationFailed("SlhDsa192sPublicKey"))?;
        Ok(Self { bytes: arr })
    }

    pub const fn as_bytes(&self) -> &[u8; SLHDSA192S_PK_LEN] {
        &self.bytes
    }

    /// Verify a signature under the Torsor domain-separated context (`TORS:<network>:<sighash>`).
    pub fn verify(
        &self,
        message: &[u8],
        signature: &SlhDsa192sSignature,
        network: Network,
        sighash: SigHashType,
    ) -> bool {
        let ctx = domain_context(network, sighash);
        self.verify_with_context(message, signature, &ctx)
    }

    /// Verify a signature with an explicit FIPS 205 context string (max 255 bytes).
    pub fn verify_with_context(
        &self,
        message: &[u8],
        signature: &SlhDsa192sSignature,
        ctx: &[u8],
    ) -> bool {
        if ctx.len() > 255 {
            return false;
        }
        let Ok(pk) = slh_dsa_sha2_192s::PublicKey::try_from_bytes(self.bytes) else {
            return false;
        };
        pk.verify(message, &signature.bytes, ctx)
    }
}

/// SLH-DSA-SHA2-192s secret signing key (96 bytes, zeroized on drop).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SlhDsa192sSecretKey {
    bytes: [u8; SLHDSA192S_SK_LEN],
}

impl SlhDsa192sSecretKey {
    /// Generate a fresh random SLH-DSA-SHA2-192s vault keypair using OS CSPRNG.
    pub fn generate() -> Result<(SlhDsa192sPublicKey, Self)> {
        let mut seed = Zeroizing::new([0u8; SLHDSA192S_SEED_LEN]);
        getrandom::getrandom(seed.as_mut())
            .map_err(|e| CryptoError::RngUnavailable(e.to_string()))?;
        Ok(Self::from_seed(&seed))
    }

    /// Deterministically derive an SLH-DSA-SHA2-192s keypair from 72 bytes (`SK.seed || SK.prf || PK.seed`).
    pub fn from_seed(seed: &[u8; SLHDSA192S_SEED_LEN]) -> (SlhDsa192sPublicKey, Self) {
        let mut sk_seed = Zeroizing::new([0u8; 24]);
        let mut sk_prf = Zeroizing::new([0u8; 24]);
        let mut pk_seed = [0u8; 24];
        sk_seed.copy_from_slice(&seed[0..24]);
        sk_prf.copy_from_slice(&seed[24..48]);
        pk_seed.copy_from_slice(&seed[48..72]);

        let (pk, sk) = slh_dsa_sha2_192s::KG::keygen_from_seed(&sk_seed, &sk_prf, &pk_seed);
        let sk_raw = Zeroizing::new(sk.into_bytes());
        (
            SlhDsa192sPublicKey {
                bytes: pk.into_bytes(),
            },
            Self { bytes: *sk_raw },
        )
    }

    pub fn from_bytes(slice: &[u8]) -> Result<Self> {
        let arr = Zeroizing::new(<[u8; SLHDSA192S_SK_LEN]>::try_from(slice).map_err(|_| {
            CryptoError::InvalidLength {
                kind: "SlhDsa192sSecretKey",
                expected: SLHDSA192S_SK_LEN,
                actual: slice.len(),
            }
        })?);
        let _ = slh_dsa_sha2_192s::PrivateKey::try_from_bytes(*arr)
            .map_err(|_| CryptoError::DeserializationFailed("SlhDsa192sSecretKey"))?;
        Ok(Self { bytes: *arr })
    }

    pub fn as_bytes(&self) -> &[u8; SLHDSA192S_SK_LEN] {
        &self.bytes
    }

    /// Sign `message` under Torsor's mandatory network & sighash domain context.
    pub fn sign(
        &self,
        message: &[u8],
        network: Network,
        sighash: SigHashType,
    ) -> Result<SlhDsa192sSignature> {
        let ctx = domain_context(network, sighash);
        self.sign_with_context(message, &ctx)
    }

    /// Sign `message` with an explicit FIPS 205 context string (max 255 bytes).
    pub fn sign_with_context(&self, message: &[u8], ctx: &[u8]) -> Result<SlhDsa192sSignature> {
        if ctx.len() > 255 {
            return Err(CryptoError::ContextTooLong(ctx.len()));
        }
        let sk_copy = Zeroizing::new(self.bytes);
        let sk = slh_dsa_sha2_192s::PrivateKey::try_from_bytes(*sk_copy)
            .map_err(|_| CryptoError::DeserializationFailed("SlhDsa192sSecretKey"))?;
        let sig = sk
            .try_sign(message, ctx, true)
            .map_err(|_| CryptoError::SigningFailed("SLH-DSA-SHA2-192s"))?;
        Ok(SlhDsa192sSignature {
            bytes: Box::new(sig),
        })
    }
}

/// Immutable SLH-DSA-SHA2-192s signature (16,224 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlhDsa192sSignature {
    bytes: Box<[u8; SLHDSA192S_SIG_LEN]>,
}

impl SlhDsa192sSignature {
    pub fn from_bytes(slice: &[u8]) -> Result<Self> {
        let arr: [u8; SLHDSA192S_SIG_LEN] =
            slice.try_into().map_err(|_| CryptoError::InvalidLength {
                kind: "SlhDsa192sSignature",
                expected: SLHDSA192S_SIG_LEN,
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
