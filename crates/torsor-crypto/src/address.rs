use core::fmt;

use bech32::primitives::decode::CheckedHrpstring;
use bech32::{Bech32m, Fe32, Fe32IterExt, Hrp};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::Network;
use crate::error::{CryptoError, Result};
use crate::hash::Hash384;

/// Witness version 0: Pay-to-Merkle-Root / Pay-to-Script-Hash-384 (BIP-360-inspired, zero key-path).
pub const WITNESS_VERSION_P2MR: u8 = 0;

/// Maximum Bech32m string length guaranteed for error-detection properties (BIP-350).
pub const MAX_BECH32M_ADDRESS_LEN: usize = 90;

/// Immutable Torsor Bech32m address encoding a 48-byte SHA3-384 script/Merkle commitment.
///
/// Format: `<hrp>1<ver><77-char-base32-payload><6-char-bech32m-checksum>`
/// Total length: 89 chars for `tors1...`, 90 chars for `ttors1...`/`dtors1...` (all <= 90).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Address {
    network: Network,
    witness_version: u8,
    script_hash: Hash384,
}

impl Address {
    /// Construct a P2MR address from a network and 48-byte script commitment hash.
    pub const fn from_script_hash(network: Network, script_hash: Hash384) -> Self {
        Self {
            network,
            witness_version: WITNESS_VERSION_P2MR,
            script_hash,
        }
    }

    pub const fn network(&self) -> Network {
        self.network
    }

    pub const fn witness_version(&self) -> u8 {
        self.witness_version
    }

    pub const fn script_hash(&self) -> Hash384 {
        self.script_hash
    }

    /// Encode this address as a canonical lowercase Bech32m string.
    pub fn encode(&self) -> Result<String> {
        let hrp = Hrp::parse(self.network.address_hrp())
            .map_err(|e| CryptoError::InvalidAddressEncoding(e.to_string()))?;

        let ver_fe = Fe32::try_from(self.witness_version)
            .map_err(|_| CryptoError::UnsupportedWitnessVersion(self.witness_version))?;

        let mut fe_data = Vec::with_capacity(78);
        fe_data.push(ver_fe);
        fe_data.extend(bytes_to_fe32(self.script_hash.as_bytes())?);

        let encoded: String = fe_data
            .into_iter()
            .with_checksum::<Bech32m>(&hrp)
            .chars()
            .collect();
        Ok(encoded)
    }

    /// Decode and validate a Bech32m TORS address string (strictly <= 90 chars).
    pub fn decode(encoded: &str) -> Result<Self> {
        if encoded.len() > MAX_BECH32M_ADDRESS_LEN {
            return Err(CryptoError::InvalidAddressEncoding(format!(
                "address length {} exceeds Bech32m maximum {}",
                encoded.len(),
                MAX_BECH32M_ADDRESS_LEN
            )));
        }

        let checked = CheckedHrpstring::new::<Bech32m>(encoded)
            .map_err(|e| CryptoError::InvalidAddressEncoding(e.to_string()))?;

        let network = Network::from_hrp(checked.hrp().as_str())?;
        let mut fe_iter = checked.fe32_iter::<std::vec::IntoIter<u8>>();

        let ver_fe = fe_iter.next().ok_or_else(|| {
            CryptoError::InvalidAddressEncoding("missing witness version".to_string())
        })?;
        let witness_version = ver_fe.to_u8();
        if witness_version != WITNESS_VERSION_P2MR {
            return Err(CryptoError::UnsupportedWitnessVersion(witness_version));
        }

        let remaining_fe: Vec<Fe32> = fe_iter.collect();
        let raw_bytes = fe32_to_bytes(&remaining_fe)?;
        let script_hash = Hash384::from_slice(&raw_bytes)?;

        Ok(Self {
            network,
            witness_version,
            script_hash,
        })
    }
}

impl Serialize for Address {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let encoded = self.encode().map_err(serde::ser::Error::custom)?;
        serializer.serialize_str(&encoded)
    }
}

impl<'de> Deserialize<'de> for Address {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::decode(&s).map_err(serde::de::Error::custom)
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.encode() {
            Ok(s) => f.write_str(&s),
            Err(_) => f.write_str("<invalid-address>"),
        }
    }
}

/// Convert 8-bit bytes into 5-bit Bech32 field elements (zero-padded on the right).
fn bytes_to_fe32(bytes: &[u8]) -> Result<Vec<Fe32>> {
    let mut out = Vec::with_capacity((bytes.len() * 8).div_ceil(5));
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let val = ((acc >> bits) & 0x1f) as u8;
            let fe = Fe32::try_from(val)
                .map_err(|_| CryptoError::InvalidAddressEncoding("invalid 5-bit value".into()))?;
            out.push(fe);
        }
    }
    if bits > 0 {
        let val = ((acc << (5 - bits)) & 0x1f) as u8;
        let fe = Fe32::try_from(val)
            .map_err(|_| CryptoError::InvalidAddressEncoding("invalid 5-bit pad".into()))?;
        out.push(fe);
    }
    Ok(out)
}

/// Convert 5-bit Bech32 field elements back into 8-bit bytes, rejecting non-zero padding.
fn fe32_to_bytes(elements: &[Fe32]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity((elements.len() * 5) / 8);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &fe in elements {
        acc = (acc << 5) | u32::from(fe.to_u8());
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    if bits >= 5 {
        return Err(CryptoError::InvalidAddressEncoding(
            "excess trailing padding bits".to_string(),
        ));
    }
    let mask = (1u32 << bits) - 1;
    if (acc & mask) != 0 {
        return Err(CryptoError::InvalidAddressEncoding(
            "non-zero trailing padding bits".to_string(),
        ));
    }
    Ok(out)
}
