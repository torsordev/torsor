use core::fmt;

use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha3::{Digest, Sha3_384};

use crate::error::{CryptoError, Result};

/// Digest length in bytes for SHA3-384 (FIPS 202, NIST Category 3).
pub const HASH384_LEN: usize = 48;

/// Immutable 48-byte SHA3-384 digest (used for txids, block hashes, Merkle roots, and script hashes).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Hash384([u8; HASH384_LEN]);

impl Hash384 {
    /// All-zero hash (used for genesis previous block hash and coinbase null outpoint).
    pub const ZERO: Self = Self([0u8; HASH384_LEN]);

    /// Maximum 384-bit value (`0xff..ff`).
    pub const MAX: Self = Self([0xffu8; HASH384_LEN]);

    /// Construct from an owned 48-byte array.
    pub const fn from_bytes(bytes: [u8; HASH384_LEN]) -> Self {
        Self(bytes)
    }

    /// Construct from a slice, validating exact length.
    pub fn from_slice(slice: &[u8]) -> Result<Self> {
        let bytes: [u8; HASH384_LEN] =
            slice.try_into().map_err(|_| CryptoError::InvalidLength {
                kind: "Hash384",
                expected: HASH384_LEN,
                actual: slice.len(),
            })?;
        Ok(Self(bytes))
    }

    /// Parse a lowercase or uppercase 96-character hex string.
    pub fn from_hex(s: &str) -> Result<Self> {
        let raw = hex::decode(s).map_err(|e| CryptoError::InvalidHex(e.to_string()))?;
        Self::from_slice(&raw)
    }

    /// Borrow underlying 48 bytes.
    pub const fn as_bytes(&self) -> &[u8; HASH384_LEN] {
        &self.0
    }

    /// Convert to owned byte array.
    pub const fn to_bytes(self) -> [u8; HASH384_LEN] {
        self.0
    }

    /// Encode as lowercase hexadecimal string (96 characters).
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

impl fmt::Debug for Hash384 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Hash384(")?;
        for b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        f.write_str(")")
    }
}

impl fmt::Display for Hash384 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl Serialize for Hash384 {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&self.to_hex())
        } else {
            serializer.serialize_bytes(&self.0)
        }
    }
}

struct Hash384BytesVisitor;

impl<'de> Visitor<'de> for Hash384BytesVisitor {
    type Value = Hash384;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "exactly {HASH384_LEN} bytes")
    }

    fn visit_bytes<E: de::Error>(self, v: &[u8]) -> std::result::Result<Self::Value, E> {
        Hash384::from_slice(v).map_err(E::custom)
    }

    fn visit_seq<A: SeqAccess<'de>>(
        self,
        mut seq: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        let mut out = [0u8; HASH384_LEN];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = seq
                .next_element()?
                .ok_or_else(|| de::Error::invalid_length(i, &self))?;
        }
        if seq.next_element::<u8>()?.is_some() {
            return Err(de::Error::invalid_length(HASH384_LEN + 1, &self));
        }
        Ok(Hash384(out))
    }
}

impl<'de> Deserialize<'de> for Hash384 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            let s = String::deserialize(deserializer)?;
            Self::from_hex(&s).map_err(de::Error::custom)
        } else {
            deserializer.deserialize_bytes(Hash384BytesVisitor)
        }
    }
}

/// Compute single-pass `SHA3-384(data)`.
pub fn sha3_384(data: &[u8]) -> Hash384 {
    let digest = Sha3_384::digest(data);
    let mut out = [0u8; HASH384_LEN];
    out.copy_from_slice(&digest);
    Hash384(out)
}

/// Compute double-pass `SHA3-384(SHA3-384(data))` (used for PoW header hashing).
pub fn double_sha3_384(data: &[u8]) -> Hash384 {
    let first = sha3_384(data);
    sha3_384(first.as_bytes())
}

/// Compute a domain-separated binary Merkle root over leaf hashes.
///
/// Uses distinct leaf (`0x00`) and internal node (`0x01`) prefixes, plus an explicit
/// `0x02` odd-node marker (instead of duplicating the last child) to prevent both
/// leaf/internal second-preimage attacks and CVE-2012-2459 duplicate-tail malleability.
pub fn merkle_root(leaves: &[Hash384]) -> Hash384 {
    if leaves.is_empty() {
        return Hash384::ZERO;
    }

    let mut level: Vec<Hash384> = leaves
        .iter()
        .map(|leaf| {
            let mut hasher = Sha3_384::new();
            hasher.update([0x00u8]);
            hasher.update(leaf.as_bytes());
            let mut out = [0u8; HASH384_LEN];
            out.copy_from_slice(&hasher.finalize());
            Hash384(out)
        })
        .collect();

    while level.len() > 1 {
        let mut next_level = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let mut hasher = Sha3_384::new();
            hasher.update([0x01u8]);
            hasher.update(pair[0].as_bytes());
            if pair.len() == 2 {
                hasher.update(pair[1].as_bytes());
            } else {
                hasher.update([0x02u8]);
            }
            let mut out = [0u8; HASH384_LEN];
            out.copy_from_slice(&hasher.finalize());
            next_level.push(Hash384(out));
        }
        level = next_level;
    }

    level[0]
}
