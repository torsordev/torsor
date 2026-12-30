use std::collections::HashMap;
use std::path::Path;

use torsor_core::{
    BLOCK_HEADER_LEN, BLOCK_VERSION_V1, Block, BlockHeader, CoreError, MAX_BLOCK_BYTES,
    MAX_BLOCK_SIGOPS, OutPoint, Transaction, TxVerifyContext, UtxoEntry, varint_len,
};
use torsor_crypto::Hash384;

use crate::error::{ConsensusError, Result};
use crate::params::{ChainParams, MAX_FUTURE_BLOCK_TIME_SECS};
use crate::pow::{
    AsertParams, U384, block_work, calculate_asert_bits, compact_to_target, hash_meets_target,
};
use crate::storage::{BlockUndo, ChainStore, HeaderRecord, TxUndo, UtxoDelta};

/// Outcome of submitting a validated block to `ChainState`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockAcceptStatus {
    /// Block extended the current active chain tip.
    ExtendedTip { hash: Hash384, height: u64 },
    /// Block triggered a reorganization onto a heavier competing chain.
    Reorganized {
        new_tip: Hash384,
        new_height: u64,
        reorg_depth: u64,
    },
    /// Block is valid on a side branch with lower or equal cumulative chainwork.
    StoredSideBranch { hash: Hash384, height: u64 },
}

/// Full Torsor consensus state manager combining header/PoW validation, ASERT, UTXO execution,
/// atomic reorganizations, invalid-block tracking, and pruning.
pub struct ChainState {
    params: ChainParams,
    store: ChainStore,
}

impl ChainState {
    /// Open existing chain storage or initialize it with the deterministic genesis block.
    /// Verifies that an existing database matches `params.genesis_block`.
    pub fn open<P: AsRef<Path>>(path: P, params: ChainParams) -> Result<Self> {
        let store = ChainStore::open(path)?;
        let expected_genesis = params.genesis_block.block_hash();

        if store.tip()?.is_none() {
            let genesis = params.genesis_block.clone();
            let work = block_work(genesis.header.bits)?;
            let rec = HeaderRecord {
                header: genesis.header,
                height: 0,
                chainwork: work,
                pruned: false,
            };
            let delta = UtxoDelta {
                remove: Vec::new(),
                insert: Vec::new(),
            };
            store.commit_tip_block(&rec, &genesis, &delta, &BlockUndo::default())?;
        } else {
            let actual_genesis = store
                .get_block_hash_at_height(0)?
                .ok_or_else(|| ConsensusError::Storage("missing genesis height index".into()))?;
            if actual_genesis != expected_genesis {
                return Err(ConsensusError::GenesisMismatch {
                    expected: expected_genesis,
                    actual: actual_genesis,
                });
            }
        }
        Ok(Self { params, store })
    }

    pub fn params(&self) -> &ChainParams {
        &self.params
    }

    pub fn store(&self) -> &ChainStore {
        &self.store
    }

    /// Return current active chain tip `(hash, height, chainwork)`.
    pub fn tip_info(&self) -> Result<(Hash384, u64, U384)> {
        let (hash, height) = self
            .store
            .tip()?
            .ok_or_else(|| ConsensusError::Storage("uninitialized chain tip".to_string()))?;
        let rec = self
            .store
            .get_header(&hash)?
            .ok_or_else(|| ConsensusError::Storage("missing tip header".to_string()))?;
        Ok((hash, height, rec.chainwork))
    }

    /// Compute expected compact `bits` for the next block building on `parent_hash`.
    pub fn next_difficulty_bits(&self, parent_hash: &Hash384) -> Result<u32> {
        let parent = self
            .store
            .get_header(parent_hash)?
            .ok_or(ConsensusError::UnknownParent(*parent_hash))?;
        if parent.height == 0 {
            return Ok(self.params.genesis_block.header.bits);
        }
        let anchor = &self.params.genesis_block.header;
        calculate_asert_bits(AsertParams {
            anchor_bits: anchor.bits,
            anchor_height: 0,
            anchor_parent_time: anchor
                .timestamp
                .saturating_sub(self.params.target_spacing_secs),
            eval_height: parent.height,
            eval_time: parent.header.timestamp,
            target_spacing_secs: self.params.target_spacing_secs as i64,
            half_life_secs: self.params.asert_half_life_secs,
            max_target_bits: self.params.max_target_bits,
        })
    }

    /// Validate and apply a candidate block, handling tip extension, side branches, and reorgs.
    pub fn submit_block(&self, block: &Block, current_unix_time: u64) -> Result<BlockAcceptStatus> {
        let block_hash = block.block_hash();
        if self.store.is_marked_invalid(&block_hash)? {
            return Err(ConsensusError::InvalidAncestor(block_hash));
        }
        if self
            .store
            .is_marked_invalid(&block.header.prev_block_hash)?
        {
            let _ = self.store.mark_invalid(&block_hash);
            return Err(ConsensusError::InvalidAncestor(
                block.header.prev_block_hash,
            ));
        }
        if self.store.get_header(&block_hash)?.is_some() {
            return Err(ConsensusError::DuplicateBlock(block_hash));
        }

        let parent = self
            .store
            .get_header(&block.header.prev_block_hash)?
            .ok_or(ConsensusError::UnknownParent(block.header.prev_block_hash))?;
        let height = parent.height + 1;

        let mtp = self.median_time_past(&block.header.prev_block_hash)?;
        self.validate_header(block, mtp, current_unix_time)?;
        self.validate_block_structure(block, height)?;

        let work = block_work(block.header.bits)?;
        let new_chainwork = parent.chainwork.saturating_add(work);
        let new_record = HeaderRecord {
            header: block.header,
            height,
            chainwork: new_chainwork,
            pruned: false,
        };

        let (tip_hash, tip_height, tip_work) = self.tip_info()?;

        // Fast path: directly extends the active chain tip.
        if block.header.prev_block_hash == tip_hash {
            let mut overlay = StagingUtxoView::new(&self.store);
            let undo = self
                .validate_and_stage_transactions(block, height, mtp, &mut overlay)
                .inspect_err(|_| {
                    let _ = self.store.mark_invalid(&block_hash);
                })?;
            let delta = overlay.into_delta();
            self.store
                .commit_tip_block(&new_record, block, &delta, &undo)?;
            return Ok(BlockAcceptStatus::ExtendedTip {
                hash: block_hash,
                height,
            });
        }

        // Side branch with less or equal cumulative work: store without switching tip.
        if new_chainwork <= tip_work {
            self.store.put_side_block(&new_record, block)?;
            return Ok(BlockAcceptStatus::StoredSideBranch {
                hash: block_hash,
                height,
            });
        }

        // Competing branch has strictly more work -> validate full branch and reorg atomically.
        self.reorg_to_candidate(block, new_record, tip_hash, tip_height)
    }

    /// Build a consensus-valid block template (nonce = 0) extending the current tip without
    /// solving Proof-of-Work yet. Used by both `mine_next_block` and multi-thread CPU miners.
    pub fn build_block_template(
        &self,
        coinbase_script_hash: Hash384,
        candidate_txs: Vec<Transaction>,
        timestamp: u64,
    ) -> Result<Block> {
        let (tip_hash, tip_height, _) = self.tip_info()?;
        let next_height = tip_height
            .checked_add(1)
            .ok_or_else(|| ConsensusError::Storage("chain height overflow".into()))?;
        let bits = self.next_difficulty_bits(&tip_hash)?;

        let mtp = self.median_time_past(&tip_hash)?;
        let safe_timestamp = timestamp.max(mtp.saturating_add(1));

        // Pre-compute exact coinbase framing bytes to guarantee block never exceeds MAX_BLOCK_BYTES.
        let dummy_cb = Transaction::coinbase(next_height, 0, coinbase_script_hash);
        let mut used_bytes = BLOCK_HEADER_LEN
            + varint_len(1 + candidate_txs.len() as u64)
            + dummy_cb.serialized_size();
        let mut overlay = StagingUtxoView::new(&self.store);
        let mut included = Vec::new();
        let mut total_fees: u64 = 0;
        let mut total_sigops: u64 = 0;

        let verify_ctx = TxVerifyContext {
            network: self.params.network,
            current_height: next_height,
            block_mtp: mtp,
            coinbase_maturity: self.params.coinbase_maturity,
        };

        for tx in candidate_txs {
            let tx_size = tx.serialized_size();
            if used_bytes.saturating_add(tx_size) > MAX_BLOCK_BYTES {
                continue;
            }
            let Ok(static_ops) = tx.static_sigops() else {
                continue;
            };
            if total_sigops.saturating_add(static_ops) > MAX_BLOCK_SIGOPS {
                continue;
            }
            let (fee, sigops) = match tx.verify_scripts(verify_ctx, |op| overlay.get_result(op)) {
                Ok(pair) => pair,
                Err(CoreError::StorageLookupFailed(msg)) => {
                    return Err(ConsensusError::Storage(msg));
                }
                Err(_) => continue,
            };
            if total_sigops.saturating_add(sigops) > MAX_BLOCK_SIGOPS {
                continue;
            }
            for inp in &tx.inputs {
                overlay.remove(&inp.prevout)?;
            }
            let txid = tx.txid();
            for (vout, out) in tx.outputs.iter().enumerate() {
                overlay.insert(
                    OutPoint::new(txid, vout as u32),
                    UtxoEntry {
                        output: out.clone(),
                        height: next_height,
                        is_coinbase: false,
                    },
                );
            }
            total_fees = total_fees.saturating_add(fee);
            total_sigops += sigops;
            used_bytes += tx_size;
            included.push(tx);
        }

        let reward = self
            .params
            .block_subsidy(next_height)
            .saturating_add(total_fees);
        let coinbase = Transaction::coinbase(next_height, reward, coinbase_script_hash);
        let mut transactions = Vec::with_capacity(1 + included.len());
        transactions.push(coinbase);
        transactions.extend(included);

        let header = BlockHeader {
            version: BLOCK_VERSION_V1,
            prev_block_hash: tip_hash,
            merkle_root: Block::compute_merkle_root(&transactions),
            witness_root: Block::compute_witness_root(&transactions),
            timestamp: safe_timestamp,
            bits,
            nonce: 0,
        };

        Ok(Block {
            header,
            transactions,
        })
    }

    /// Build and mine a valid block extending the current tip (for local devnet & tests).
    pub fn mine_next_block(
        &self,
        coinbase_script_hash: Hash384,
        candidate_txs: Vec<Transaction>,
        timestamp: u64,
    ) -> Result<Block> {
        let mut block =
            self.build_block_template(coinbase_script_hash, candidate_txs, timestamp)?;
        let target = compact_to_target(block.header.bits)?;
        while U384::from_be_bytes(block.header.block_hash().as_bytes()) > target {
            block.header.nonce = block.header.nonce.wrapping_add(1);
        }
        Ok(block)
    }

    fn validate_header(&self, block: &Block, mtp: u64, current_unix_time: u64) -> Result<()> {
        if block.header.version != BLOCK_VERSION_V1 {
            return Err(ConsensusError::UnsupportedBlockVersion(
                block.header.version,
            ));
        }
        if !hash_meets_target(&block.block_hash(), block.header.bits)? {
            return Err(ConsensusError::InvalidPoW {
                bits: block.header.bits,
            });
        }

        let expected_bits = self.next_difficulty_bits(&block.header.prev_block_hash)?;
        if block.header.bits != expected_bits {
            return Err(ConsensusError::InvalidDifficultyBits {
                expected: expected_bits,
                actual: block.header.bits,
            });
        }

        if block.header.timestamp <= mtp {
            return Err(ConsensusError::TimestampTooOld {
                timestamp: block.header.timestamp,
                mtp,
            });
        }

        let max_allowed = current_unix_time.saturating_add(MAX_FUTURE_BLOCK_TIME_SECS);
        if block.header.timestamp > max_allowed {
            return Err(ConsensusError::TimestampTooFarInFuture {
                timestamp: block.header.timestamp,
                max_allowed,
            });
        }

        Ok(())
    }

    fn validate_block_structure(&self, block: &Block, height: u64) -> Result<()> {
        let size = block.serialized_size();
        if size > MAX_BLOCK_BYTES {
            return Err(ConsensusError::BlockTooLarge {
                actual: size,
                max: MAX_BLOCK_BYTES,
            });
        }
        if block.transactions.is_empty() {
            return Err(ConsensusError::EmptyBlock);
        }
        let coinbase = &block.transactions[0];
        if !coinbase.is_coinbase() {
            return Err(ConsensusError::MissingCoinbase);
        }
        // Enforce structural bounds (MAX_TX_BYTES, non-empty outputs, witness len, MAX_TX_IO_COUNT) on coinbase too!
        coinbase.check_basic_structure()?;
        if coinbase.lock_time != height {
            return Err(ConsensusError::InvalidCoinbaseHeight {
                expected: height,
                actual: coinbase.lock_time,
            });
        }

        let mut static_sigops: u64 = 0;
        for tx in &block.transactions[1..] {
            if tx.is_coinbase() {
                return Err(ConsensusError::UnexpectedCoinbase);
            }
            tx.check_basic_structure()?;
            static_sigops = static_sigops
                .checked_add(tx.static_sigops()?)
                .ok_or(ConsensusError::Core(CoreError::ValueOverflow))?;
            if static_sigops > MAX_BLOCK_SIGOPS {
                return Err(ConsensusError::BlockSigopsExceeded {
                    actual: static_sigops,
                    max: MAX_BLOCK_SIGOPS,
                });
            }
        }
        if Block::compute_merkle_root(&block.transactions) != block.header.merkle_root {
            return Err(ConsensusError::InvalidMerkleRoot);
        }
        if Block::compute_witness_root(&block.transactions) != block.header.witness_root {
            return Err(ConsensusError::InvalidWitnessRoot);
        }
        Ok(())
    }

    fn validate_and_stage_transactions(
        &self,
        block: &Block,
        height: u64,
        block_mtp: u64,
        overlay: &mut StagingUtxoView<'_>,
    ) -> Result<BlockUndo> {
        let mut tx_undos = Vec::with_capacity(block.transactions.len());
        let mut total_fees: u64 = 0;
        let mut total_sigops: u64 = 0;

        let verify_ctx = TxVerifyContext {
            network: self.params.network,
            current_height: height,
            block_mtp,
            coinbase_maturity: self.params.coinbase_maturity,
        };

        for tx in &block.transactions[1..] {
            let (fee, sigops) = tx.verify_scripts(verify_ctx, |op| overlay.get_result(op))?;
            total_sigops = total_sigops
                .checked_add(sigops)
                .ok_or(ConsensusError::Core(CoreError::ValueOverflow))?;
            if total_sigops > MAX_BLOCK_SIGOPS {
                return Err(ConsensusError::BlockSigopsExceeded {
                    actual: total_sigops,
                    max: MAX_BLOCK_SIGOPS,
                });
            }
            total_fees = total_fees
                .checked_add(fee)
                .ok_or(ConsensusError::Core(CoreError::ValueOverflow))?;

            let mut tx_undo = TxUndo::default();
            for inp in &tx.inputs {
                let spent = overlay
                    .remove(&inp.prevout)?
                    .ok_or(ConsensusError::Core(CoreError::MissingUtxo))?;
                tx_undo.spent_utxos.push((inp.prevout, spent));
            }
            let txid = tx.txid();
            for (vout, out) in tx.outputs.iter().enumerate() {
                let op = OutPoint::new(txid, vout as u32);
                overlay.insert(
                    op,
                    UtxoEntry {
                        output: out.clone(),
                        height,
                        is_coinbase: false,
                    },
                );
                tx_undo.created_outpoints.push(op);
            }
            tx_undos.push(tx_undo);
        }

        let coinbase = &block.transactions[0];
        let coinbase_val = coinbase.total_output_value()?;
        let max_allowed = self
            .params
            .block_subsidy(height)
            .checked_add(total_fees)
            .ok_or(ConsensusError::Core(CoreError::ValueOverflow))?;
        if coinbase_val > max_allowed {
            return Err(ConsensusError::ExcessiveCoinbaseReward {
                actual: coinbase_val,
                max_allowed,
            });
        }

        let cb_txid = coinbase.txid();
        let mut cb_undo = TxUndo::default();
        for (vout, out) in coinbase.outputs.iter().enumerate() {
            let op = OutPoint::new(cb_txid, vout as u32);
            overlay.insert(
                op,
                UtxoEntry {
                    output: out.clone(),
                    height,
                    is_coinbase: true,
                },
            );
            cb_undo.created_outpoints.push(op);
        }
        tx_undos.push(cb_undo);

        Ok(BlockUndo { tx_undos })
    }

    fn reorg_to_candidate(
        &self,
        candidate_block: &Block,
        candidate_record: HeaderRecord,
        old_tip_hash: Hash384,
        old_tip_height: u64,
    ) -> Result<BlockAcceptStatus> {
        let mut branch_blocks: Vec<(HeaderRecord, Block)> =
            vec![(candidate_record.clone(), candidate_block.clone())];
        let mut cursor = candidate_block.header.prev_block_hash;

        let fork_height = loop {
            if self.store.is_marked_invalid(&cursor)? {
                let _ = self.store.mark_invalid(&candidate_block.block_hash());
                return Err(ConsensusError::InvalidAncestor(cursor));
            }
            let rec = self
                .store
                .get_header(&cursor)?
                .ok_or(ConsensusError::UnknownParent(cursor))?;
            if self.store.get_block_hash_at_height(rec.height)? == Some(cursor) {
                break rec.height;
            }
            let blk = self
                .store
                .get_block(&cursor)?
                .ok_or(ConsensusError::PrunedBlockUnavailable(cursor))?;
            let next_cursor = blk.header.prev_block_hash;
            branch_blocks.push((rec, blk));
            cursor = next_cursor;
        };

        branch_blocks.reverse();

        // Unwind active chain from `old_tip_height` down to `fork_height + 1` in strict reverse tx order!
        let mut overlay = StagingUtxoView::new(&self.store);
        let mut disconnect_hash = old_tip_hash;
        let mut reorg_depth: u64 = 0;

        for h in ((fork_height + 1)..=old_tip_height).rev() {
            let undo = self
                .store
                .get_undo(&disconnect_hash)?
                .ok_or(ConsensusError::PrunedBlockUnavailable(disconnect_hash))?;
            for tx_undo in undo.tx_undos.iter().rev() {
                for op in tx_undo.created_outpoints.iter().rev() {
                    let _ = overlay.remove(op)?;
                }
                for (op, entry) in tx_undo.spent_utxos.iter().rev() {
                    overlay.insert(*op, entry.clone());
                }
            }
            let rec = self
                .store
                .get_header(&disconnect_hash)?
                .ok_or(ConsensusError::UnknownParent(disconnect_hash))?;
            debug_assert_eq!(rec.height, h);
            disconnect_hash = rec.header.prev_block_hash;
            reorg_depth += 1;
        }

        // Validate and stage every block on the competing heavier branch.
        let mut validated_branch: Vec<(HeaderRecord, Block, BlockUndo)> =
            Vec::with_capacity(branch_blocks.len());
        for (rec, blk) in branch_blocks {
            let blk_hash = blk.block_hash();
            let blk_mtp = self.median_time_past(&blk.header.prev_block_hash)?;
            let undo = self
                .validate_and_stage_transactions(&blk, rec.height, blk_mtp, &mut overlay)
                .inspect_err(|_| {
                    let _ = self.store.mark_invalid(&blk_hash);
                    let _ = self.store.mark_invalid(&candidate_block.block_hash());
                })?;
            validated_branch.push((rec, blk, undo));
        }

        let net_delta = overlay.into_delta();
        self.store
            .commit_reorg(old_tip_height, &validated_branch, &net_delta)?;

        Ok(BlockAcceptStatus::Reorganized {
            new_tip: candidate_block.block_hash(),
            new_height: candidate_record.height,
            reorg_depth,
        })
    }

    /// Median-Time-Past (MTP) of up to the last 11 ancestors starting at `tip_hash`.
    pub fn median_time_past(&self, tip_hash: &Hash384) -> Result<u64> {
        let mut times = Vec::with_capacity(11);
        let mut cursor = *tip_hash;
        for _ in 0..11 {
            let Some(rec) = self.store.get_header(&cursor)? else {
                break;
            };
            times.push(rec.header.timestamp);
            if rec.height == 0 {
                break;
            }
            cursor = rec.header.prev_block_hash;
        }
        if times.is_empty() {
            return Err(ConsensusError::UnknownParent(*tip_hash));
        }
        times.sort_unstable();
        Ok(times[times.len() / 2])
    }
}

/// In-memory copy-on-write UTXO overlay over `ChainStore` propagating storage errors cleanly.
struct StagingUtxoView<'a> {
    store: &'a ChainStore,
    changes: HashMap<OutPoint, Option<UtxoEntry>>,
}

impl<'a> StagingUtxoView<'a> {
    fn new(store: &'a ChainStore) -> Self {
        Self {
            store,
            changes: HashMap::new(),
        }
    }

    fn get_result(&self, op: &OutPoint) -> torsor_core::Result<Option<UtxoEntry>> {
        if let Some(entry_opt) = self.changes.get(op) {
            return Ok(entry_opt.clone());
        }
        self.store
            .get_utxo(op)
            .map_err(|e| CoreError::StorageLookupFailed(e.to_string()))
    }

    fn remove(&mut self, op: &OutPoint) -> Result<Option<UtxoEntry>> {
        let prev = self.get_result(op)?;
        self.changes.insert(*op, None);
        Ok(prev)
    }

    fn insert(&mut self, op: OutPoint, entry: UtxoEntry) {
        self.changes.insert(op, Some(entry));
    }

    fn into_delta(self) -> UtxoDelta {
        let mut remove = Vec::new();
        let mut insert = Vec::new();
        for (op, opt) in self.changes {
            match opt {
                Some(entry) => insert.push((op, entry)),
                None => remove.push(op),
            }
        }
        UtxoDelta { remove, insert }
    }
}
