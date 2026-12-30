use std::collections::{HashMap, HashSet};

use torsor_crypto::Hash384;

use crate::block::{BLOCK_HEADER_LEN, MAX_BLOCK_BYTES, MAX_BLOCK_SIGOPS};
use crate::codec::varint_len;
use crate::error::{CoreError, Result};
use crate::tx::{OutPoint, SIGOP_WEIGHT_FACTOR, Transaction, TxVerifyContext, UtxoEntry};

/// Permissionless economic anti-spam mempool configuration (ADR-0004).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MempoolConfig {
    /// Minimum fee in qbits per 1,000 weight units (blocks zero-fee spam by default).
    pub min_fee_per_kw: u64,
    /// Maximum total serialized bytes held in mempool.
    pub max_bytes: usize,
    /// Maximum unconfirmed ancestor chain depth per transaction.
    pub max_ancestors: usize,
    /// Coinbase maturity required before spending.
    pub coinbase_maturity: u64,
}

impl Default for MempoolConfig {
    fn default() -> Self {
        Self {
            min_fee_per_kw: 1_000, // 1 qbit / weight unit minimum
            max_bytes: 64 * 1024 * 1024,
            max_ancestors: 25,
            coinbase_maturity: 100,
        }
    }
}

#[derive(Debug, Clone)]
pub struct MempoolEntry {
    pub tx: Transaction,
    pub txid: Hash384,
    pub fee: u64,
    pub weight: u64,
    pub size_bytes: usize,
    pub sigops: u64,
}

impl MempoolEntry {
    /// Fee rate in qbits per 1,000 weight units (integer division, overflow-safe via u128).
    pub fn fee_rate_per_kw(&self) -> u128 {
        if self.weight == 0 {
            return 0;
        }
        (u128::from(self.fee) * 1_000) / u128::from(self.weight)
    }
}

/// Economic anti-spam mempool enforcing fee floor, double-spend rejection, ancestor limits,
/// atomic lowest-feerate eviction, and child-preserving block confirmation cleanup.
#[derive(Debug, Clone)]
pub struct Mempool {
    config: MempoolConfig,
    entries: HashMap<Hash384, MempoolEntry>,
    spent_outpoints: HashMap<OutPoint, Hash384>,
    children_index: HashMap<Hash384, HashSet<Hash384>>,
    total_bytes: usize,
}

impl Mempool {
    pub fn new(config: MempoolConfig) -> Self {
        Self {
            config,
            entries: HashMap::new(),
            spent_outpoints: HashMap::new(),
            children_index: HashMap::new(),
            total_bytes: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    pub fn get(&self, txid: &Hash384) -> Option<&MempoolEntry> {
        self.entries.get(txid)
    }

    /// Iterate over all transactions currently in the mempool (zero sorting, zero cloning).
    pub fn all_transactions(&self) -> impl Iterator<Item = &Transaction> {
        self.entries.values().map(|e| &e.tx)
    }

    /// Validate and insert a transaction into the mempool against the confirmed UTXO view.
    /// Eviction is strictly atomic: if admission fails, no existing transactions are evicted.
    pub fn insert<F>(
        &mut self,
        tx: Transaction,
        verify_ctx: TxVerifyContext,
        mut confirmed_utxo: F,
    ) -> Result<Hash384>
    where
        F: FnMut(&OutPoint) -> Result<Option<UtxoEntry>>,
    {
        tx.check_basic_structure()?;
        if tx.is_coinbase() {
            return Err(CoreError::ScriptFailed("coinbase not allowed in mempool"));
        }

        let txid = tx.txid();
        if self.entries.contains_key(&txid) {
            return Ok(txid);
        }

        for input in &tx.inputs {
            if self.spent_outpoints.contains_key(&input.prevout) {
                return Err(CoreError::MempoolDoubleSpend);
            }
        }

        let ancestors = self.collect_ancestors(&tx);
        if ancestors.len() > self.config.max_ancestors {
            return Err(CoreError::AncestorLimitExceeded {
                actual: ancestors.len(),
                max: self.config.max_ancestors,
            });
        }

        // Pre-check static sigops & fee bounds before expensive signature verification.
        let static_sigops = tx.static_sigops()?;
        if static_sigops > MAX_BLOCK_SIGOPS {
            return Err(CoreError::ExceedsSigopsLimit {
                actual: static_sigops,
                max: MAX_BLOCK_SIGOPS,
            });
        }

        let mempool_view = &self.entries;
        let ctx_with_maturity = TxVerifyContext {
            coinbase_maturity: self.config.coinbase_maturity,
            ..verify_ctx
        };
        let (fee, sigops) = tx.verify_scripts(ctx_with_maturity, |outpoint| {
            if let Some(u) = confirmed_utxo(outpoint)? {
                return Ok(Some(u));
            }
            Ok(mempool_view.get(&outpoint.txid).and_then(|parent| {
                parent
                    .tx
                    .outputs
                    .get(outpoint.vout as usize)
                    .map(|output| UtxoEntry {
                        output: output.clone(),
                        height: verify_ctx.current_height,
                        is_coinbase: false,
                    })
            }))
        })?;

        if sigops > MAX_BLOCK_SIGOPS {
            return Err(CoreError::ExceedsSigopsLimit {
                actual: sigops,
                max: MAX_BLOCK_SIGOPS,
            });
        }

        let size_bytes = tx.serialized_size();
        let cpu_weight = sigops
            .checked_mul(SIGOP_WEIGHT_FACTOR)
            .ok_or(CoreError::ValueOverflow)?;
        let weight = (size_bytes as u64)
            .checked_add(cpu_weight)
            .ok_or(CoreError::ValueOverflow)?;

        let min_fee = compute_min_fee(weight, self.config.min_fee_per_kw);
        if fee < min_fee {
            return Err(CoreError::FeeTooLow {
                actual_fee: fee,
                min_fee,
            });
        }

        let candidate = MempoolEntry {
            tx,
            txid,
            fee,
            weight,
            size_bytes,
            sigops,
        };

        if candidate.size_bytes > self.config.max_bytes {
            return Err(CoreError::MempoolFull);
        }

        // Plan eviction set read-only first, excluding candidate's own ancestors!
        let victims = self.plan_evictions(
            candidate.size_bytes,
            candidate.fee_rate_per_kw(),
            &ancestors,
        )?;
        for victim_id in victims {
            self.remove_single_entry(&victim_id);
        }

        for input in &candidate.tx.inputs {
            self.spent_outpoints.insert(input.prevout, txid);
            if self.entries.contains_key(&input.prevout.txid) {
                self.children_index
                    .entry(input.prevout.txid)
                    .or_default()
                    .insert(txid);
            }
        }
        self.total_bytes += candidate.size_bytes;
        self.entries.insert(txid, candidate);
        Ok(txid)
    }

    /// Clean up mempool after a block is confirmed:
    /// - Confirmed transactions are removed **without** dropping their valid unconfirmed children;
    /// - Conflicting (double-spent) transactions are removed together with their descendants.
    pub fn remove_confirmed(&mut self, block_txs: &[Transaction]) {
        let mut confirmed_ids: HashSet<Hash384> = HashSet::new();
        for tx in block_txs {
            let txid = tx.txid();
            if self.entries.contains_key(&txid) {
                confirmed_ids.insert(txid);
            }
        }

        // 1. Remove confirmed parents cleanly, preserving their unconfirmed children.
        for txid in &confirmed_ids {
            self.remove_single_entry(txid);
        }

        // 2. Remove any remaining conflicting transactions (and their invalid descendants).
        let mut conflicts: HashSet<Hash384> = HashSet::new();
        for tx in block_txs {
            for input in &tx.inputs {
                if let Some(&conflict_txid) = self.spent_outpoints.get(&input.prevout) {
                    conflicts.insert(conflict_txid);
                }
            }
        }
        for conflict_txid in conflicts {
            self.remove_with_descendants(&conflict_txid);
        }
    }

    /// Evict mempool transactions (and their descendants) whose referenced UTXOs are no longer
    /// present in either the active chain UTXO set or the mempool (e.g. after a multi-block reorg).
    pub fn prune_missing_utxos<F>(&mut self, mut has_utxo: F)
    where
        F: FnMut(&OutPoint) -> bool,
    {
        loop {
            let stale: Vec<Hash384> = self
                .entries
                .iter()
                .filter_map(|(&txid, entry)| {
                    let missing = entry.tx.inputs.iter().any(|inp| {
                        let in_mempool =
                            self.entries.get(&inp.prevout.txid).is_some_and(|parent| {
                                (inp.prevout.vout as usize) < parent.tx.outputs.len()
                            });
                        !in_mempool && !has_utxo(&inp.prevout)
                    });
                    missing.then_some(txid)
                })
                .collect();
            if stale.is_empty() {
                break;
            }
            for txid in stale {
                self.remove_with_descendants(&txid);
            }
        }
    }

    /// Select top-feerate transactions fitting within exact block byte and CPU `sigops` caps,
    /// preserving topological parent-before-child ordering.
    pub fn select_for_block(&self, coinbase_bytes: usize) -> Vec<Transaction> {
        let mut candidates: Vec<&MempoolEntry> = self.entries.values().collect();
        candidates.sort_by(|a, b| {
            b.fee_rate_per_kw()
                .cmp(&a.fee_rate_per_kw())
                .then_with(|| a.txid.cmp(&b.txid))
        });

        let mut selected: Vec<Transaction> = Vec::new();
        let mut selected_ids: HashSet<Hash384> = HashSet::new();
        // Account for exact 168-byte header + coinbase bytes + worst-case 9-byte tx_count varint.
        let mut used_bytes = BLOCK_HEADER_LEN + coinbase_bytes + varint_len(u64::MAX);
        let mut used_sigops: u64 = 0;

        loop {
            let mut progressed = false;
            for entry in &candidates {
                if selected_ids.contains(&entry.txid) {
                    continue;
                }
                let parents_ready = entry.tx.inputs.iter().all(|inp| {
                    !self.entries.contains_key(&inp.prevout.txid)
                        || selected_ids.contains(&inp.prevout.txid)
                });
                if !parents_ready {
                    continue;
                }
                if used_bytes.saturating_add(entry.size_bytes) > MAX_BLOCK_BYTES {
                    continue;
                }
                if used_sigops.saturating_add(entry.sigops) > MAX_BLOCK_SIGOPS {
                    continue;
                }
                used_bytes += entry.size_bytes;
                used_sigops += entry.sigops;
                selected_ids.insert(entry.txid);
                selected.push(entry.tx.clone());
                progressed = true;
            }
            if !progressed {
                break;
            }
        }

        selected
    }

    fn collect_ancestors(&self, tx: &Transaction) -> HashSet<Hash384> {
        let mut visited: HashSet<Hash384> = HashSet::new();
        let mut stack: Vec<Hash384> = tx
            .inputs
            .iter()
            .filter_map(|i| {
                self.entries
                    .contains_key(&i.prevout.txid)
                    .then_some(i.prevout.txid)
            })
            .collect();
        while let Some(id) = stack.pop() {
            if visited.insert(id)
                && let Some(entry) = self.entries.get(&id)
            {
                for inp in &entry.tx.inputs {
                    if self.entries.contains_key(&inp.prevout.txid) {
                        stack.push(inp.prevout.txid);
                    }
                }
            }
        }
        visited
    }

    /// Compute the exact set of entries (including descendants) to evict read-only,
    /// never evicting any transaction in `protected_ancestors`.
    fn plan_evictions(
        &self,
        incoming_bytes: usize,
        incoming_rate: u128,
        protected_ancestors: &HashSet<Hash384>,
    ) -> Result<Vec<Hash384>> {
        if self.total_bytes.saturating_add(incoming_bytes) <= self.config.max_bytes {
            return Ok(Vec::new());
        }

        let mut planned: HashSet<Hash384> = HashSet::new();
        let mut freed_bytes: usize = 0;

        while self
            .total_bytes
            .saturating_sub(freed_bytes)
            .saturating_add(incoming_bytes)
            > self.config.max_bytes
        {
            let best_victim = self
                .entries
                .keys()
                .filter(|id| !planned.contains(*id) && !protected_ancestors.contains(*id))
                .filter_map(|id| {
                    let pkg = self.collect_descendants_excluding(*id, &planned);
                    // Never choose a victim whose descendant set overlaps protected ancestors.
                    if pkg.iter().any(|d| protected_ancestors.contains(d)) {
                        return None;
                    }
                    let rate = self.package_fee_rate(&pkg);
                    Some((*id, rate, pkg))
                })
                .min_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(&a.0)));

            let Some((_root_id, victim_rate, pkg)) = best_victim else {
                return Err(CoreError::MempoolFull);
            };
            if incoming_rate <= victim_rate {
                return Err(CoreError::MempoolFull);
            }
            for id in pkg {
                if planned.insert(id)
                    && let Some(e) = self.entries.get(&id)
                {
                    freed_bytes = freed_bytes.saturating_add(e.size_bytes);
                }
            }
        }

        Ok(planned.into_iter().collect())
    }

    fn collect_descendants_excluding(
        &self,
        root: Hash384,
        excluded: &HashSet<Hash384>,
    ) -> Vec<Hash384> {
        let mut out = Vec::new();
        let mut seen: HashSet<Hash384> = HashSet::new();
        let mut stack = vec![root];
        while let Some(id) = stack.pop() {
            if excluded.contains(&id) || !seen.insert(id) {
                continue;
            }
            out.push(id);
            if let Some(children) = self.children_index.get(&id) {
                for &c in children {
                    if !excluded.contains(&c) {
                        stack.push(c);
                    }
                }
            }
        }
        out
    }

    fn package_fee_rate(&self, pkg: &[Hash384]) -> u128 {
        let mut total_fee: u128 = 0;
        let mut total_weight: u128 = 0;
        for id in pkg {
            if let Some(e) = self.entries.get(id) {
                total_fee += u128::from(e.fee);
                total_weight += u128::from(e.weight);
            }
        }
        if total_weight == 0 {
            return 0;
        }
        (total_fee * 1_000) / total_weight
    }

    fn remove_single_entry(&mut self, txid: &Hash384) {
        if let Some(removed) = self.entries.remove(txid) {
            self.total_bytes = self.total_bytes.saturating_sub(removed.size_bytes);
            for inp in &removed.tx.inputs {
                self.spent_outpoints.remove(&inp.prevout);
                if let Some(siblings) = self.children_index.get_mut(&inp.prevout.txid) {
                    siblings.remove(txid);
                    if siblings.is_empty() {
                        self.children_index.remove(&inp.prevout.txid);
                    }
                }
            }
            self.children_index.remove(txid);
        }
    }

    fn remove_with_descendants(&mut self, root_txid: &Hash384) {
        let empty = HashSet::new();
        let to_remove = self.collect_descendants_excluding(*root_txid, &empty);
        for id in to_remove {
            self.remove_single_entry(&id);
        }
    }
}

fn compute_min_fee(weight: u64, min_fee_per_kw: u64) -> u64 {
    let prod = u128::from(weight) * u128::from(min_fee_per_kw);
    u64::try_from(prod.div_ceil(1_000)).unwrap_or(u64::MAX)
}
