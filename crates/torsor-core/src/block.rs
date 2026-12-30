use serde::{Deserialize, Serialize};
use torsor_crypto::{Hash384, double_sha3_384, merkle_root};

use crate::codec::{CanonReader, CanonWriter};
use crate::error::{CoreError, Result};
use crate::tx::Transaction;

/// Maximum serialized block size in bytes (8 MB, ADR-0001).
pub const MAX_BLOCK_BYTES: usize = 8_000_000;
/// Maximum CPU verification `sigops` units per block (ADR-0001).
pub const MAX_BLOCK_SIGOPS: u64 = 4_000;
/// Canonical block header serialized size: 4 + 48 + 48 + 48 + 8 + 4 + 8 = 168 bytes.
pub const BLOCK_HEADER_LEN: usize = 168;
/// Current canonical block version.
pub const BLOCK_VERSION_V1: u32 = 1;
/// Hard ceiling on transactions per block (prevents pathological varint preallocation).
pub const MAX_BLOCK_TX_COUNT: usize = 100_000;

/// Immutable 168-byte Torsor block header hashed with double `SHA3-384` for Proof-of-Work.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeader {
    pub version: u32,
    pub prev_block_hash: Hash384,
    pub merkle_root: Hash384,
    pub witness_root: Hash384,
    pub timestamp: u64,
    pub bits: u32,
    pub nonce: u64,
}

impl BlockHeader {
    /// Canonical 168-byte little-endian serialization.
    pub fn serialize_canonical(&self) -> [u8; BLOCK_HEADER_LEN] {
        let mut w = CanonWriter::with_capacity(BLOCK_HEADER_LEN);
        w.write_u32(self.version);
        w.write_hash(&self.prev_block_hash);
        w.write_hash(&self.merkle_root);
        w.write_hash(&self.witness_root);
        w.write_u64(self.timestamp);
        w.write_u32(self.bits);
        w.write_u64(self.nonce);
        let bytes = w.into_bytes();
        let mut out = [0u8; BLOCK_HEADER_LEN];
        out.copy_from_slice(&bytes);
        out
    }

    pub fn deserialize_canonical(bytes: &[u8]) -> Result<Self> {
        let mut r = CanonReader::new(bytes);
        let header = Self::read_from(&mut r)?;
        r.ensure_finished()?;
        Ok(header)
    }

    pub(crate) fn read_from(r: &mut CanonReader<'_>) -> Result<Self> {
        Ok(Self {
            version: r.read_u32("header.version")?,
            prev_block_hash: r.read_hash("header.prev_block_hash")?,
            merkle_root: r.read_hash("header.merkle_root")?,
            witness_root: r.read_hash("header.witness_root")?,
            timestamp: r.read_u64("header.timestamp")?,
            bits: r.read_u32("header.bits")?,
            nonce: r.read_u64("header.nonce")?,
        })
    }

    /// Block identifier and Proof-of-Work digest: `SHA3-384(SHA3-384(header_bytes))`.
    pub fn block_hash(&self) -> Hash384 {
        double_sha3_384(&self.serialize_canonical())
    }

    /// Return a new header with updated nonce (immutable helper for mining).
    pub const fn with_nonce(self, nonce: u64) -> Self {
        Self { nonce, ..self }
    }
}

/// Complete Torsor block containing its header and ordered transactions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    pub header: BlockHeader,
    pub transactions: Vec<Transaction>,
}

impl Block {
    /// Compute canonical `txid` Merkle root over the block's transactions.
    pub fn compute_merkle_root(transactions: &[Transaction]) -> Hash384 {
        let txids: Vec<Hash384> = transactions.iter().map(Transaction::txid).collect();
        merkle_root(&txids)
    }

    /// Compute canonical `wtxid` witness Merkle root over the block's transactions.
    pub fn compute_witness_root(transactions: &[Transaction]) -> Hash384 {
        let wtxids: Vec<Hash384> = transactions.iter().map(Transaction::wtxid).collect();
        merkle_root(&wtxids)
    }

    pub fn block_hash(&self) -> Hash384 {
        self.header.block_hash()
    }

    /// Canonical binary block encoding: `168-byte header || varint(tx_count) || tx_0 || ... || tx_n`.
    /// Streams transactions directly without double-length framing.
    pub fn serialize_canonical(&self) -> Vec<u8> {
        let mut w = CanonWriter::new();
        w.write_raw(&self.header.serialize_canonical());
        w.write_varint(self.transactions.len() as u64);
        for tx in &self.transactions {
            tx.write_with_witness_to(&mut w);
        }
        w.into_bytes()
    }

    pub fn deserialize_canonical(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_BLOCK_BYTES {
            return Err(CoreError::OversizedPayload {
                actual: bytes.len(),
                max: MAX_BLOCK_BYTES,
            });
        }
        let mut r = CanonReader::new(bytes);
        let header = BlockHeader::read_from(&mut r)?;
        let tx_count = usize::try_from(r.read_varint("block.tx_count")?).map_err(|_| {
            CoreError::OversizedPayload {
                actual: usize::MAX,
                max: MAX_BLOCK_TX_COUNT,
            }
        })?;
        if tx_count > MAX_BLOCK_TX_COUNT {
            return Err(CoreError::OversizedPayload {
                actual: tx_count,
                max: MAX_BLOCK_TX_COUNT,
            });
        }
        let mut transactions = Vec::with_capacity(tx_count.min(4096));
        for _ in 0..tx_count {
            transactions.push(Transaction::read_with_witness(&mut r)?);
        }
        r.ensure_finished()?;
        Ok(Self {
            header,
            transactions,
        })
    }

    pub fn serialized_size(&self) -> usize {
        self.serialize_canonical().len()
    }
}
