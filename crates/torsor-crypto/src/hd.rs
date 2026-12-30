use hkdf::Hkdf;
use sha3::Sha3_384;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::Network;
use crate::error::{CryptoError, Result};
use crate::mldsa::{MLDSA65_SEED_LEN, MlDsa65PublicKey, MlDsa65SecretKey};
use crate::slhdsa::{SLHDSA192S_SEED_LEN, SlhDsa192sPublicKey, SlhDsa192sSecretKey};

const HD_SALT: &[u8] = b"TORS-HD-v1";

/// Cryptographic signature scheme selector embedded in HD derivation paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum KeyScheme {
    MlDsa65 = 0x01,
    SlhDsaSha2192s = 0x02,
}

/// Hardened-only derivation coordinates (`scheme / network / account' / change' / index'`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DerivationPath {
    pub network: Network,
    pub account: u32,
    pub change: u32,
    pub index: u32,
}

impl DerivationPath {
    pub const fn new(network: Network, account: u32, change: u32, index: u32) -> Self {
        Self {
            network,
            account,
            change,
            index,
        }
    }

    /// Return a new path incremented to the next single-use address index.
    pub const fn next_index(self) -> Option<Self> {
        match self.index.checked_add(1) {
            Some(next) => Some(Self {
                index: next,
                ..self
            }),
            None => None,
        }
    }

    fn to_info_bytes(self, scheme: KeyScheme) -> [u8; 14] {
        let mut info = [0u8; 14];
        info[0] = scheme as u8;
        info[1] = self.network as u8;
        info[2..6].copy_from_slice(&self.account.to_be_bytes());
        info[6..10].copy_from_slice(&self.change.to_be_bytes());
        info[10..14].copy_from_slice(&self.index.to_be_bytes());
        info
    }
}

/// 32-byte master entropy for hardened-only PQC key derivation. Zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MasterSeed([u8; 32]);

impl MasterSeed {
    /// Generate fresh 256-bit entropy from the OS CSPRNG.
    pub fn generate() -> Result<Self> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(bytes.as_mut())
            .map_err(|e| CryptoError::RngUnavailable(e.to_string()))?;
        Ok(Self(*bytes))
    }

    /// Construct from an existing 32-byte seed (e.g., restored from encrypted wallet backup).
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Encode this 256-bit master seed as a 24-word `TORS-Mnemonic-v1` recovery phrase.
    pub fn to_recovery_phrase(&self) -> Zeroizing<String> {
        crate::mnemonic::encode_recovery_phrase(&self.0)
    }

    /// Recover a `MasterSeed` from a validated 24-word `TORS-Mnemonic-v1` phrase.
    pub fn from_recovery_phrase(phrase: &str) -> Result<Self> {
        let bytes = crate::mnemonic::decode_recovery_phrase(phrase)?;
        Ok(Self(*bytes))
    }

    /// Access raw seed bytes for encrypted persistence.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Derive a 32-byte zeroizing child seed for ML-DSA-65 at `path` using HKDF-SHA3-384.
    pub fn derive_mldsa65_seed(
        &self,
        path: DerivationPath,
    ) -> Result<Zeroizing<[u8; MLDSA65_SEED_LEN]>> {
        let hk = Hkdf::<Sha3_384>::new(Some(HD_SALT), &self.0);
        let info = path.to_info_bytes(KeyScheme::MlDsa65);
        let mut okm = Zeroizing::new([0u8; MLDSA65_SEED_LEN]);
        hk.expand(&info, okm.as_mut())
            .map_err(|_| CryptoError::HkdfExpansionFailed)?;
        Ok(okm)
    }

    /// Deterministically derive an ML-DSA-65 keypair at `path`.
    pub fn derive_mldsa65_keypair(
        &self,
        path: DerivationPath,
    ) -> Result<(MlDsa65PublicKey, MlDsa65SecretKey)> {
        let seed = self.derive_mldsa65_seed(path)?;
        Ok(MlDsa65SecretKey::from_seed(&seed))
    }

    /// Derive a 72-byte zeroizing child seed (`3 * 24`) for SLH-DSA-SHA2-192s at `path`.
    pub fn derive_slhdsa192s_seed(
        &self,
        path: DerivationPath,
    ) -> Result<Zeroizing<[u8; SLHDSA192S_SEED_LEN]>> {
        let hk = Hkdf::<Sha3_384>::new(Some(HD_SALT), &self.0);
        let info = path.to_info_bytes(KeyScheme::SlhDsaSha2192s);
        let mut okm = Zeroizing::new([0u8; SLHDSA192S_SEED_LEN]);
        hk.expand(&info, okm.as_mut())
            .map_err(|_| CryptoError::HkdfExpansionFailed)?;
        Ok(okm)
    }

    /// Deterministically derive an SLH-DSA-SHA2-192s vault keypair at `path`.
    pub fn derive_slhdsa192s_keypair(
        &self,
        path: DerivationPath,
    ) -> Result<(SlhDsa192sPublicKey, SlhDsa192sSecretKey)> {
        let seed = self.derive_slhdsa192s_seed(path)?;
        Ok(SlhDsa192sSecretKey::from_seed(&seed))
    }
}
