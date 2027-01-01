use std::path::Path;
use std::sync::Arc;

use redb::{Database, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use torsor_core::{Block, BlockHeader, OutPoint, UtxoEntry};
use torsor_crypto::{HASH384_LEN, Hash384};

use crate::error::{ConsensusError, Result};
use crate::pow::U384;

const HEADERS_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("headers");
const HEIGHT_INDEX_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("height_index");
const BLOCKS_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("blocks");
const UTXOS_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("utxos");
const UNDO_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("undo");
const INVALID_BLOCKS_TABLE: TableDefinition<&[u8], u8> = TableDefinition::new("invalid_blocks");
const META_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");

const META_TIP_HASH: &str = "tip_hash";
const META_TIP_HEIGHT: &str = "tip_height";
const META_PRUNED_BELOW: &str = "pruned_below";

/// Persisted metadata for every known valid block header (main chain or fork).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeaderRecord {
    pub header: BlockHeader,
    pub height: u64,
    pub chainwork: U384,
    pub pruned: bool,
}

/// Per-transaction undo entry so block disconnect replays strictly in reverse tx order
/// (prevents resurrecting intra-block parent-child spent outputs — CRITICAL #2).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TxUndo {
    pub spent_utxos: Vec<(OutPoint, UtxoEntry)>,
    pub created_outpoints: Vec<OutPoint>,
}

/// Ordered per-transaction undo journal for a connected block.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BlockUndo {
    pub tx_undos: Vec<TxUndo>,
}

/// Atomic changeset applied in a single `redb` write transaction.
#[derive(Debug, Clone)]
pub struct UtxoDelta {
    pub remove: Vec<OutPoint>,
    pub insert: Vec<(OutPoint, UtxoEntry)>,
}

/// Bounded UTXO scan page carrying exact untruncated totals (computed in O(1) memory)
/// alongside up to `limit` individual UTXO entries.
#[derive(Debug, Clone)]
pub struct UtxoScanPage {
    pub utxos: Vec<(OutPoint, UtxoEntry)>,
    pub total_utxo_count: u64,
    pub spendable_qbits: u64,
    pub immature_qbits: u64,
    pub truncated: bool,
}

fn storage_err<E: core::fmt::Display>(e: E) -> ConsensusError {
    ConsensusError::Storage(e.to_string())
}

/// Atomic embedded `redb` persistence for Torsor headers, blocks, UTXO set, undo data, and pruning.
/// Cloning a `ChainStore` cheaply shares the underlying `Arc<redb::Database>` handle so read-only
/// MVCC queries (e.g. HTTP UTXO scans) run lock-free outside the consensus write mutex.
#[derive(Clone)]
pub struct ChainStore {
    db: Arc<Database>,
}

impl ChainStore {
    /// Open or create the `redb` database at `path` and ensure all tables exist.
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self> {
        let db = Arc::new(Database::create(path).map_err(storage_err)?);
        let write_txn = db.begin_write().map_err(storage_err)?;
        {
            let _ = write_txn.open_table(HEADERS_TABLE).map_err(storage_err)?;
            let _ = write_txn
                .open_table(HEIGHT_INDEX_TABLE)
                .map_err(storage_err)?;
            let _ = write_txn.open_table(BLOCKS_TABLE).map_err(storage_err)?;
            let _ = write_txn.open_table(UTXOS_TABLE).map_err(storage_err)?;
            let _ = write_txn.open_table(UNDO_TABLE).map_err(storage_err)?;
            let _ = write_txn
                .open_table(INVALID_BLOCKS_TABLE)
                .map_err(storage_err)?;
            let _ = write_txn.open_table(META_TABLE).map_err(storage_err)?;
        }
        write_txn.commit().map_err(storage_err)?;
        Ok(Self { db })
    }

    pub fn tip(&self) -> Result<Option<(Hash384, u64)>> {
        let read_txn = self.db.begin_read().map_err(storage_err)?;
        let meta = read_txn.open_table(META_TABLE).map_err(storage_err)?;
        let Some(hash_guard) = meta.get(META_TIP_HASH).map_err(storage_err)? else {
            return Ok(None);
        };
        let Some(height_guard) = meta.get(META_TIP_HEIGHT).map_err(storage_err)? else {
            return Ok(None);
        };
        let hash = Hash384::from_slice(hash_guard.value()).map_err(storage_err)?;
        let height_bytes: [u8; 8] = height_guard
            .value()
            .try_into()
            .map_err(|_| ConsensusError::Storage("corrupt tip_height".to_string()))?;
        Ok(Some((hash, u64::from_le_bytes(height_bytes))))
    }

    pub fn pruned_below(&self) -> Result<u64> {
        let read_txn = self.db.begin_read().map_err(storage_err)?;
        let meta = read_txn.open_table(META_TABLE).map_err(storage_err)?;
        match meta.get(META_PRUNED_BELOW).map_err(storage_err)? {
            Some(guard) => {
                let bytes: [u8; 8] = guard
                    .value()
                    .try_into()
                    .map_err(|_| ConsensusError::Storage("corrupt pruned_below".to_string()))?;
                Ok(u64::from_le_bytes(bytes))
            }
            None => Ok(0),
        }
    }

    pub fn is_marked_invalid(&self, hash: &Hash384) -> Result<bool> {
        let read_txn = self.db.begin_read().map_err(storage_err)?;
        let tbl = read_txn
            .open_table(INVALID_BLOCKS_TABLE)
            .map_err(storage_err)?;
        Ok(tbl
            .get(hash.as_bytes().as_slice())
            .map_err(storage_err)?
            .is_some())
    }

    pub fn mark_invalid(&self, hash: &Hash384) -> Result<()> {
        let write_txn = self.db.begin_write().map_err(storage_err)?;
        {
            let mut tbl = write_txn
                .open_table(INVALID_BLOCKS_TABLE)
                .map_err(storage_err)?;
            tbl.insert(hash.as_bytes().as_slice(), 1u8)
                .map_err(storage_err)?;
        }
        write_txn.commit().map_err(storage_err)?;
        Ok(())
    }

    pub fn get_header(&self, hash: &Hash384) -> Result<Option<HeaderRecord>> {
        let read_txn = self.db.begin_read().map_err(storage_err)?;
        let headers = read_txn.open_table(HEADERS_TABLE).map_err(storage_err)?;
        match headers
            .get(hash.as_bytes().as_slice())
            .map_err(storage_err)?
        {
            Some(v) => Ok(Some(
                serde_json::from_slice(v.value()).map_err(storage_err)?,
            )),
            None => Ok(None),
        }
    }

    pub fn get_block_hash_at_height(&self, height: u64) -> Result<Option<Hash384>> {
        let read_txn = self.db.begin_read().map_err(storage_err)?;
        let idx = read_txn
            .open_table(HEIGHT_INDEX_TABLE)
            .map_err(storage_err)?;
        match idx.get(height).map_err(storage_err)? {
            Some(v) => Ok(Some(Hash384::from_slice(v.value()).map_err(storage_err)?)),
            None => Ok(None),
        }
    }

    pub fn get_block(&self, hash: &Hash384) -> Result<Option<Block>> {
        let read_txn = self.db.begin_read().map_err(storage_err)?;
        let blocks = read_txn.open_table(BLOCKS_TABLE).map_err(storage_err)?;
        match blocks
            .get(hash.as_bytes().as_slice())
            .map_err(storage_err)?
        {
            Some(v) => Ok(Some(Block::deserialize_canonical(v.value())?)),
            None => Ok(None),
        }
    }

    pub fn get_undo(&self, hash: &Hash384) -> Result<Option<BlockUndo>> {
        let read_txn = self.db.begin_read().map_err(storage_err)?;
        let undo = read_txn.open_table(UNDO_TABLE).map_err(storage_err)?;
        match undo.get(hash.as_bytes().as_slice()).map_err(storage_err)? {
            Some(v) => Ok(Some(
                serde_json::from_slice(v.value()).map_err(storage_err)?,
            )),
            None => Ok(None),
        }
    }

    pub fn get_utxo(&self, outpoint: &OutPoint) -> Result<Option<UtxoEntry>> {
        let read_txn = self.db.begin_read().map_err(storage_err)?;
        let utxos = read_txn.open_table(UTXOS_TABLE).map_err(storage_err)?;
        let key = encode_outpoint_key(outpoint);
        match utxos.get(key.as_slice()).map_err(storage_err)? {
            Some(v) => Ok(Some(
                serde_json::from_slice(v.value()).map_err(storage_err)?,
            )),
            None => Ok(None),
        }
    }

    /// Single-pass UTXO table scan returning all UTXOs matching any script hash in `targets`.
    pub fn list_utxos_for_scripts(
        &self,
        targets: &std::collections::HashSet<Hash384>,
    ) -> Result<Vec<(OutPoint, UtxoEntry)>> {
        self.list_utxos_for_scripts_limited(targets, usize::MAX)
    }

    /// Single-pass UTXO table scan stopping early once `limit` matching UTXOs are collected
    /// (prevents unbounded pre-truncation allocations on RPC/gateway endpoints).
    pub fn list_utxos_for_scripts_limited(
        &self,
        targets: &std::collections::HashSet<Hash384>,
        limit: usize,
    ) -> Result<Vec<(OutPoint, UtxoEntry)>> {
        if targets.is_empty() || limit == 0 {
            return Ok(Vec::new());
        }
        let read_txn = self.db.begin_read().map_err(storage_err)?;
        let utxos = read_txn.open_table(UTXOS_TABLE).map_err(storage_err)?;
        let mut results = Vec::new();
        for item in utxos.iter().map_err(storage_err)? {
            let (k, v) = item.map_err(storage_err)?;
            let entry: UtxoEntry = serde_json::from_slice(v.value()).map_err(storage_err)?;
            if targets.contains(&entry.output.script_hash) {
                let outpoint = decode_outpoint_key(k.value())?;
                results.push((outpoint, entry));
                if results.len() >= limit {
                    break;
                }
            }
        }
        Ok(results)
    }

    /// Single-pass atomic MVCC snapshot reading `(tip_hash, tip_height)` and scanning `UTXOS_TABLE`
    /// inside ONE `redb` read transaction, returning up to `limit` concrete UTXOs plus exact
    /// O(1)-memory untruncated totals with zero torn-snapshot skew and zero write-mutex contention.
    pub fn scan_utxos_at_tip_for_scripts_with_totals(
        &self,
        targets: &std::collections::HashSet<Hash384>,
        coinbase_maturity: u64,
        limit: usize,
    ) -> Result<(Hash384, u64, UtxoScanPage)> {
        let read_txn = self.db.begin_read().map_err(storage_err)?;
        let meta = read_txn.open_table(META_TABLE).map_err(storage_err)?;
        let hash_guard = meta
            .get(META_TIP_HASH)
            .map_err(storage_err)?
            .ok_or_else(|| ConsensusError::Storage("uninitialized chain tip".into()))?;
        let height_guard = meta
            .get(META_TIP_HEIGHT)
            .map_err(storage_err)?
            .ok_or_else(|| ConsensusError::Storage("uninitialized chain tip height".into()))?;
        let tip_hash = Hash384::from_slice(hash_guard.value()).map_err(storage_err)?;
        let height_bytes: [u8; 8] = height_guard
            .value()
            .try_into()
            .map_err(|_| ConsensusError::Storage("corrupt tip_height".into()))?;
        let tip_height = u64::from_le_bytes(height_bytes);
        drop(hash_guard);
        drop(height_guard);
        drop(meta);

        let page =
            scan_utxos_in_read_txn(&read_txn, targets, tip_height, coinbase_maturity, limit)?;
        Ok((tip_hash, tip_height, page))
    }

    /// Single-pass UTXO table scan returning up to `limit` concrete UTXOs while accumulating
    /// exact untruncated balance totals (`total_utxo_count`, `spendable_qbits`, `immature_qbits`)
    /// in O(1) memory regardless of how many UTXOs match `targets`.
    pub fn scan_utxos_for_scripts_with_totals(
        &self,
        targets: &std::collections::HashSet<Hash384>,
        tip_height: u64,
        coinbase_maturity: u64,
        limit: usize,
    ) -> Result<UtxoScanPage> {
        let read_txn = self.db.begin_read().map_err(storage_err)?;
        scan_utxos_in_read_txn(&read_txn, targets, tip_height, coinbase_maturity, limit)
    }

    /// List all currently unspent UTXOs matching a single `script_hash`.
    pub fn list_utxos_for_script(
        &self,
        script_hash: &Hash384,
    ) -> Result<Vec<(OutPoint, UtxoEntry)>> {
        let mut set = std::collections::HashSet::with_capacity(1);
        set.insert(*script_hash);
        self.list_utxos_for_scripts(&set)
    }

    /// Store a side-branch block and header without changing the active main chain tip or UTXO set.
    pub fn put_side_block(&self, record: &HeaderRecord, block: &Block) -> Result<()> {
        let hash = block.block_hash();
        let header_bytes = serde_json::to_vec(record).map_err(storage_err)?;
        let block_bytes = block.serialize_canonical();

        let write_txn = self.db.begin_write().map_err(storage_err)?;
        {
            let mut headers = write_txn.open_table(HEADERS_TABLE).map_err(storage_err)?;
            let mut blocks = write_txn.open_table(BLOCKS_TABLE).map_err(storage_err)?;
            headers
                .insert(hash.as_bytes().as_slice(), header_bytes.as_slice())
                .map_err(storage_err)?;
            blocks
                .insert(hash.as_bytes().as_slice(), block_bytes.as_slice())
                .map_err(storage_err)?;
        }
        write_txn.commit().map_err(storage_err)?;
        Ok(())
    }

    /// Atomically commit a block extending the active tip (header, block, UTXO delta, undo, tip).
    pub fn commit_tip_block(
        &self,
        record: &HeaderRecord,
        block: &Block,
        delta: &UtxoDelta,
        undo: &BlockUndo,
    ) -> Result<()> {
        let hash = block.block_hash();
        let header_bytes = serde_json::to_vec(record).map_err(storage_err)?;
        let block_bytes = block.serialize_canonical();
        let undo_bytes = serde_json::to_vec(undo).map_err(storage_err)?;

        let write_txn = self.db.begin_write().map_err(storage_err)?;
        {
            let mut headers = write_txn.open_table(HEADERS_TABLE).map_err(storage_err)?;
            let mut height_idx = write_txn
                .open_table(HEIGHT_INDEX_TABLE)
                .map_err(storage_err)?;
            let mut blocks = write_txn.open_table(BLOCKS_TABLE).map_err(storage_err)?;
            let mut utxos = write_txn.open_table(UTXOS_TABLE).map_err(storage_err)?;
            let mut undo_tbl = write_txn.open_table(UNDO_TABLE).map_err(storage_err)?;
            let mut meta = write_txn.open_table(META_TABLE).map_err(storage_err)?;

            headers
                .insert(hash.as_bytes().as_slice(), header_bytes.as_slice())
                .map_err(storage_err)?;
            height_idx
                .insert(record.height, hash.as_bytes().as_slice())
                .map_err(storage_err)?;
            blocks
                .insert(hash.as_bytes().as_slice(), block_bytes.as_slice())
                .map_err(storage_err)?;
            undo_tbl
                .insert(hash.as_bytes().as_slice(), undo_bytes.as_slice())
                .map_err(storage_err)?;

            apply_utxo_delta(&mut utxos, delta)?;

            meta.insert(META_TIP_HASH, hash.as_bytes().as_slice())
                .map_err(storage_err)?;
            meta.insert(META_TIP_HEIGHT, record.height.to_le_bytes().as_slice())
                .map_err(storage_err)?;
        }
        write_txn.commit().map_err(storage_err)?;
        Ok(())
    }

    /// Atomically commit a chain reorganization in a single `redb` write transaction.
    pub fn commit_reorg(
        &self,
        old_tip_height: u64,
        new_branch: &[(HeaderRecord, Block, BlockUndo)],
        net_utxo_delta: &UtxoDelta,
    ) -> Result<()> {
        let Some((new_tip_rec, new_tip_block, _)) = new_branch.last() else {
            return Ok(());
        };
        let new_tip_hash = new_tip_block.block_hash();

        let write_txn = self.db.begin_write().map_err(storage_err)?;
        {
            let mut headers = write_txn.open_table(HEADERS_TABLE).map_err(storage_err)?;
            let mut height_idx = write_txn
                .open_table(HEIGHT_INDEX_TABLE)
                .map_err(storage_err)?;
            let mut blocks = write_txn.open_table(BLOCKS_TABLE).map_err(storage_err)?;
            let mut utxos = write_txn.open_table(UTXOS_TABLE).map_err(storage_err)?;
            let mut undo_tbl = write_txn.open_table(UNDO_TABLE).map_err(storage_err)?;
            let mut meta = write_txn.open_table(META_TABLE).map_err(storage_err)?;

            for (rec, blk, undo) in new_branch {
                let h = blk.block_hash();
                let hdr_bytes = serde_json::to_vec(rec).map_err(storage_err)?;
                let blk_bytes = blk.serialize_canonical();
                let undo_bytes = serde_json::to_vec(undo).map_err(storage_err)?;

                headers
                    .insert(h.as_bytes().as_slice(), hdr_bytes.as_slice())
                    .map_err(storage_err)?;
                height_idx
                    .insert(rec.height, h.as_bytes().as_slice())
                    .map_err(storage_err)?;
                blocks
                    .insert(h.as_bytes().as_slice(), blk_bytes.as_slice())
                    .map_err(storage_err)?;
                undo_tbl
                    .insert(h.as_bytes().as_slice(), undo_bytes.as_slice())
                    .map_err(storage_err)?;
            }

            if old_tip_height > new_tip_rec.height {
                for h in (new_tip_rec.height + 1)..=old_tip_height {
                    height_idx.remove(h).map_err(storage_err)?;
                }
            }

            apply_utxo_delta(&mut utxos, net_utxo_delta)?;

            meta.insert(META_TIP_HASH, new_tip_hash.as_bytes().as_slice())
                .map_err(storage_err)?;
            meta.insert(META_TIP_HEIGHT, new_tip_rec.height.to_le_bytes().as_slice())
                .map_err(storage_err)?;
        }
        write_txn.commit().map_err(storage_err)?;
        Ok(())
    }

    /// Prune raw block & undo payloads (both main chain AND stale side branches) at height
    /// `< tip_height + 1 - keep_recent`, preserving headers and the complete UTXO set.
    /// Computes cutoff atomically inside the write transaction.
    pub fn prune_blocks(&self, keep_recent: u64) -> Result<u64> {
        let mut pruned_count: u64 = 0;
        let write_txn = self.db.begin_write().map_err(storage_err)?;
        {
            let mut headers = write_txn.open_table(HEADERS_TABLE).map_err(storage_err)?;
            let mut blocks = write_txn.open_table(BLOCKS_TABLE).map_err(storage_err)?;
            let mut undo_tbl = write_txn.open_table(UNDO_TABLE).map_err(storage_err)?;
            let mut meta = write_txn.open_table(META_TABLE).map_err(storage_err)?;

            let Some(height_guard) = meta.get(META_TIP_HEIGHT).map_err(storage_err)? else {
                return Ok(0);
            };
            let tip_height_bytes: [u8; 8] = height_guard
                .value()
                .try_into()
                .map_err(|_| ConsensusError::Storage("corrupt tip_height".to_string()))?;
            let tip_height = u64::from_le_bytes(tip_height_bytes);
            drop(height_guard);

            // Keep exactly `keep_recent` recent heights (`cutoff..=tip_height`).
            let cutoff = tip_height.saturating_add(1).saturating_sub(keep_recent);
            let already_pruned = match meta.get(META_PRUNED_BELOW).map_err(storage_err)? {
                Some(g) => {
                    let b: [u8; 8] = g
                        .value()
                        .try_into()
                        .map_err(|_| ConsensusError::Storage("corrupt pruned_below".to_string()))?;
                    u64::from_le_bytes(b)
                }
                None => 0,
            };
            if cutoff <= already_pruned {
                return Ok(0);
            }

            // Collect all unpruned headers (main chain + stale side branches) strictly below cutoff (except genesis).
            let mut to_prune: Vec<(Vec<u8>, HeaderRecord)> = Vec::new();
            for item in headers.iter().map_err(storage_err)? {
                let (k, v) = item.map_err(storage_err)?;
                let rec: HeaderRecord = serde_json::from_slice(v.value()).map_err(storage_err)?;
                if !rec.pruned && rec.height >= 1 && rec.height < cutoff {
                    to_prune.push((k.value().to_vec(), rec));
                }
            }

            for (hash_bytes, mut rec) in to_prune {
                let removed = blocks.remove(hash_bytes.as_slice()).map_err(storage_err)?;
                let _ = undo_tbl
                    .remove(hash_bytes.as_slice())
                    .map_err(storage_err)?;
                if removed.is_some() {
                    pruned_count += 1;
                }
                rec.pruned = true;
                let updated = serde_json::to_vec(&rec).map_err(storage_err)?;
                headers
                    .insert(hash_bytes.as_slice(), updated.as_slice())
                    .map_err(storage_err)?;
            }

            meta.insert(META_PRUNED_BELOW, cutoff.to_le_bytes().as_slice())
                .map_err(storage_err)?;
        }
        write_txn.commit().map_err(storage_err)?;
        Ok(pruned_count)
    }
}

fn scan_utxos_in_read_txn(
    read_txn: &redb::ReadTransaction,
    targets: &std::collections::HashSet<Hash384>,
    tip_height: u64,
    coinbase_maturity: u64,
    limit: usize,
) -> Result<UtxoScanPage> {
    if targets.is_empty() {
        return Ok(UtxoScanPage {
            utxos: Vec::new(),
            total_utxo_count: 0,
            spendable_qbits: 0,
            immature_qbits: 0,
            truncated: false,
        });
    }
    let utxos_tbl = read_txn.open_table(UTXOS_TABLE).map_err(storage_err)?;
    let mut results = Vec::with_capacity(limit.min(1_024));
    let mut total_utxo_count: u64 = 0;
    let mut spendable_qbits: u64 = 0;
    let mut immature_qbits: u64 = 0;
    let mut truncated = false;

    for item in utxos_tbl.iter().map_err(storage_err)? {
        let (k, v) = item.map_err(storage_err)?;
        let entry: UtxoEntry = serde_json::from_slice(v.value()).map_err(storage_err)?;
        if !targets.contains(&entry.output.script_hash) {
            continue;
        }
        total_utxo_count = total_utxo_count
            .checked_add(1)
            .ok_or_else(|| ConsensusError::Storage("utxo count overflow".into()))?;
        let mature =
            !entry.is_coinbase || tip_height >= entry.height.saturating_add(coinbase_maturity);
        if mature {
            spendable_qbits = spendable_qbits
                .checked_add(entry.output.value)
                .ok_or_else(|| ConsensusError::Storage("spendable balance overflow".into()))?;
        } else {
            immature_qbits = immature_qbits
                .checked_add(entry.output.value)
                .ok_or_else(|| ConsensusError::Storage("immature balance overflow".into()))?;
        }
        if results.len() < limit {
            let outpoint = decode_outpoint_key(k.value())?;
            results.push((outpoint, entry));
        } else {
            truncated = true;
        }
    }
    Ok(UtxoScanPage {
        utxos: results,
        total_utxo_count,
        spendable_qbits,
        immature_qbits,
        truncated,
    })
}

fn apply_utxo_delta(utxos: &mut redb::Table<'_, &[u8], &[u8]>, delta: &UtxoDelta) -> Result<()> {
    for op in &delta.remove {
        let key = encode_outpoint_key(op);
        utxos.remove(key.as_slice()).map_err(storage_err)?;
    }
    for (op, entry) in &delta.insert {
        let key = encode_outpoint_key(op);
        let val = serde_json::to_vec(entry).map_err(storage_err)?;
        utxos
            .insert(key.as_slice(), val.as_slice())
            .map_err(storage_err)?;
    }
    Ok(())
}

fn encode_outpoint_key(op: &OutPoint) -> [u8; HASH384_LEN + 4] {
    let mut key = [0u8; HASH384_LEN + 4];
    key[0..HASH384_LEN].copy_from_slice(op.txid.as_bytes());
    key[HASH384_LEN..].copy_from_slice(&op.vout.to_be_bytes());
    key
}

fn decode_outpoint_key(bytes: &[u8]) -> Result<OutPoint> {
    if bytes.len() != HASH384_LEN + 4 {
        return Err(ConsensusError::Storage("corrupt outpoint key".to_string()));
    }
    let txid = Hash384::from_slice(&bytes[0..HASH384_LEN]).map_err(storage_err)?;
    let vout = u32::from_be_bytes([
        bytes[HASH384_LEN],
        bytes[HASH384_LEN + 1],
        bytes[HASH384_LEN + 2],
        bytes[HASH384_LEN + 3],
    ]);
    Ok(OutPoint::new(txid, vout))
}
