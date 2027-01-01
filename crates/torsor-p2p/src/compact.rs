use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use torsor_core::{
    BLOCK_HEADER_LEN, Block, BlockHeader, MAX_BLOCK_BYTES, MAX_BLOCK_SIGOPS, MAX_BLOCK_TX_COUNT,
    Transaction,
};
use torsor_crypto::{Hash384, sha3_384};

use crate::error::{P2pError, Result};

/// 48-bit (6-byte) short transaction ID used by Compact Blocks (BIP-152 adapted for SHA3-384).
pub type ShortTxId = [u8; 6];

/// Prefilled transaction included directly in a `CompactBlock` (always includes coinbase at index 0).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrefilledTx {
    pub index: u32,
    pub tx: Transaction,
}

/// Bandwidth-optimized Compact Block avoiding re-transmission of 5.4 KB `ML-DSA-65` and
/// 16.2 KB `SLH-DSA-192s` witnesses already present in the receiver's mempool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactBlock {
    pub header: BlockHeader,
    pub nonce: u64,
    pub short_ids: Vec<ShortTxId>,
    pub prefilled_txs: Vec<PrefilledTx>,
}

/// Outcome of attempting to reconstruct a full `Block` from a `CompactBlock` and local mempool.
#[derive(Debug, Clone)]
pub enum ReconstructOutcome {
    /// All transactions were matched locally; zero extra round-trip required!
    Complete(Block),
    /// Some transactions were absent from local mempool; request exact indices via `GetBlockTxn`.
    Missing {
        partial: PartiallyReconstructedBlock,
        missing_indices: Vec<u32>,
    },
}

/// Intermediate state waiting for `BlockTxn` responses to finish assembling a compact block.
#[derive(Debug, Clone)]
pub struct PartiallyReconstructedBlock {
    pub header: BlockHeader,
    pub slots: Vec<Option<Transaction>>,
    pub missing_indices: Vec<u32>,
}

impl PartiallyReconstructedBlock {
    /// Conservative memory estimate for global pending-compact-block byte accounting.
    pub fn estimated_memory_bytes(&self) -> usize {
        let tx_bytes: usize = self
            .slots
            .iter()
            .filter_map(|s| s.as_ref().map(Transaction::serialized_size))
            .sum();
        let slot_overhead = self
            .slots
            .len()
            .saturating_mul(std::mem::size_of::<Option<Transaction>>());
        let index_overhead = self
            .missing_indices
            .len()
            .saturating_mul(std::mem::size_of::<u32>());
        BLOCK_HEADER_LEN
            .saturating_add(tx_bytes)
            .saturating_add(slot_overhead)
            .saturating_add(index_overhead)
    }

    /// Fill missing transaction slots from a peer's `BlockTxn` reply and verify Merkle commitments.
    pub fn finish(mut self, received_txs: Vec<Transaction>) -> Result<Block> {
        if received_txs.len() != self.missing_indices.len() {
            return Err(P2pError::Protocol(format!(
                "BlockTxn count mismatch: expected {}, got {}",
                self.missing_indices.len(),
                received_txs.len()
            )));
        }
        for (&idx, tx) in self.missing_indices.iter().zip(received_txs) {
            let slot = self
                .slots
                .get_mut(idx as usize)
                .ok_or_else(|| P2pError::Protocol("invalid missing tx index".into()))?;
            *slot = Some(tx);
        }

        let mut transactions = Vec::with_capacity(self.slots.len());
        for slot in self.slots {
            transactions.push(
                slot.ok_or_else(|| P2pError::Protocol("incomplete compact block assembly".into()))?,
            );
        }

        let block = Block {
            header: self.header,
            transactions,
        };
        if Block::compute_merkle_root(&block.transactions) != block.header.merkle_root {
            return Err(P2pError::Protocol(
                "reconstructed compact block merkle_root mismatch".into(),
            ));
        }
        if Block::compute_witness_root(&block.transactions) != block.header.witness_root {
            return Err(P2pError::Protocol(
                "reconstructed compact block witness_root mismatch".into(),
            ));
        }
        Ok(block)
    }
}

/// Compute salted 6-byte short ID over a transaction's `wtxid` (`SHA3-384(header || nonce || wtxid)[0..6]`).
pub fn compute_short_txid(header: &BlockHeader, nonce: u64, wtxid: &Hash384) -> ShortTxId {
    let header_bytes = header.serialize_canonical();
    let mut preimage = Vec::with_capacity(header_bytes.len() + 8 + 48);
    preimage.extend_from_slice(&header_bytes);
    preimage.extend_from_slice(&nonce.to_le_bytes());
    preimage.extend_from_slice(wtxid.as_bytes());
    let digest = sha3_384(&preimage);
    let b = digest.as_bytes();
    [b[0], b[1], b[2], b[3], b[4], b[5]]
}

impl CompactBlock {
    /// Construct a `CompactBlock` from a full `Block`, prefilling index 0 (coinbase) and
    /// encoding all remaining transactions as 6-byte salted short IDs.
    pub fn from_block(block: &Block, nonce: u64) -> Result<Self> {
        let Some(coinbase) = block.transactions.first() else {
            return Err(P2pError::Protocol("cannot compact an empty block".into()));
        };
        let mut short_ids = Vec::with_capacity(block.transactions.len().saturating_sub(1));
        for tx in &block.transactions[1..] {
            short_ids.push(compute_short_txid(&block.header, nonce, &tx.wtxid()));
        }
        Ok(Self {
            header: block.header,
            nonce,
            short_ids,
            prefilled_txs: vec![PrefilledTx {
                index: 0,
                tx: coinbase.clone(),
            }],
        })
    }

    /// Attempt to reconstruct the full `Block` using locally known mempool transactions.
    pub fn reconstruct<'a, I>(&self, mempool_txs: I) -> Result<ReconstructOutcome>
    where
        I: IntoIterator<Item = &'a Transaction>,
    {
        let total_txs = self
            .short_ids
            .len()
            .checked_add(self.prefilled_txs.len())
            .ok_or_else(|| P2pError::Protocol("compact block tx count overflow".into()))?;
        if total_txs == 0 || total_txs > MAX_BLOCK_TX_COUNT {
            return Err(P2pError::Protocol("invalid compact block tx count".into()));
        }

        let mut slots: Vec<Option<Transaction>> = vec![None; total_txs];
        let mut cumulative_bytes: usize = BLOCK_HEADER_LEN + 9;
        let mut cumulative_sigops: u64 = 0;

        for pre in &self.prefilled_txs {
            let idx = pre.index as usize;
            if idx >= total_txs || slots[idx].is_some() {
                return Err(P2pError::Protocol(
                    "invalid or duplicate prefilled tx index".into(),
                ));
            }
            pre.tx.check_basic_structure()?;
            if idx == 0 && !pre.tx.is_coinbase() {
                return Err(P2pError::Protocol(
                    "prefilled tx at index 0 must be coinbase".into(),
                ));
            }
            cumulative_bytes = cumulative_bytes.saturating_add(pre.tx.serialized_size());
            if cumulative_bytes > MAX_BLOCK_BYTES {
                return Err(P2pError::Protocol(
                    "compact block prefilled bytes exceed MAX_BLOCK_BYTES".into(),
                ));
            }
            if idx > 0 {
                let ops = pre.tx.static_sigops()?;
                cumulative_sigops = cumulative_sigops.saturating_add(ops);
                if cumulative_sigops > MAX_BLOCK_SIGOPS {
                    return Err(P2pError::Protocol(
                        "compact block prefilled sigops exceed MAX_BLOCK_SIGOPS".into(),
                    ));
                }
            }
            slots[idx] = Some(pre.tx.clone());
        }

        // Skip mempool hashing entirely when there are no short IDs (coinbase-only block!).
        let mut by_short: HashMap<ShortTxId, Option<&'a Transaction>> = HashMap::new();
        if !self.short_ids.is_empty() {
            for tx in mempool_txs {
                let sid = compute_short_txid(&self.header, self.nonce, &tx.wtxid());
                by_short
                    .entry(sid)
                    .and_modify(|slot| *slot = None) // collision -> force explicit fetch
                    .or_insert(Some(tx));
            }
        }

        let mut short_iter = self.short_ids.iter();
        let mut missing_indices = Vec::new();
        for (idx, slot) in slots.iter_mut().enumerate() {
            if slot.is_some() {
                continue;
            }
            let Some(&sid) = short_iter.next() else {
                return Err(P2pError::Protocol("short_ids count mismatch".into()));
            };
            if let Some(Some(tx)) = by_short.get(&sid) {
                cumulative_bytes = cumulative_bytes.saturating_add(tx.serialized_size());
                if cumulative_bytes > MAX_BLOCK_BYTES {
                    return Err(P2pError::Protocol(
                        "reconstructed compact block exceeds MAX_BLOCK_BYTES".into(),
                    ));
                }
                if idx > 0 {
                    let ops = tx.static_sigops()?;
                    cumulative_sigops = cumulative_sigops.saturating_add(ops);
                    if cumulative_sigops > MAX_BLOCK_SIGOPS {
                        return Err(P2pError::Protocol(
                            "reconstructed compact block exceeds MAX_BLOCK_SIGOPS".into(),
                        ));
                    }
                }
                *slot = Some((*tx).clone());
            } else {
                missing_indices.push(idx as u32);
            }
        }

        if missing_indices.is_empty() {
            let partial = PartiallyReconstructedBlock {
                header: self.header,
                slots,
                missing_indices: Vec::new(),
            };
            // Verify Merkle root & witness root; if a mismatched collision occurred, request all non-prefilled txs.
            match partial.finish(Vec::new()) {
                Ok(block) => return Ok(ReconstructOutcome::Complete(block)),
                Err(_) => {
                    let mut fallback_slots = vec![None; total_txs];
                    let mut fallback_missing = Vec::new();
                    for pre in &self.prefilled_txs {
                        fallback_slots[pre.index as usize] = Some(pre.tx.clone());
                    }
                    for (idx, slot) in fallback_slots.iter().enumerate() {
                        if slot.is_none() {
                            fallback_missing.push(idx as u32);
                        }
                    }
                    return Ok(ReconstructOutcome::Missing {
                        partial: PartiallyReconstructedBlock {
                            header: self.header,
                            slots: fallback_slots,
                            missing_indices: fallback_missing.clone(),
                        },
                        missing_indices: fallback_missing,
                    });
                }
            }
        }

        Ok(ReconstructOutcome::Missing {
            partial: PartiallyReconstructedBlock {
                header: self.header,
                slots,
                missing_indices: missing_indices.clone(),
            },
            missing_indices,
        })
    }
}
