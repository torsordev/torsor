use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::mpsc;
use torsor_consensus::{BlockAcceptStatus, ChainState};
use torsor_core::{
    Block, BlockHeader, CoreError, Mempool, MempoolConfig, Transaction, TxVerifyContext,
};
use torsor_crypto::{Hash384, Network};

use crate::compact::PartiallyReconstructedBlock;
use crate::error::Result;
use crate::wire::{MAX_HEADERS_PER_MSG, WireMessage};

pub(crate) const MAX_INBOUND_PER_IP: usize = 4;
pub(crate) const MAX_PENDING_COMPACT_PER_PEER: usize = 8;
pub(crate) const MAX_PENDING_COMPACT_BYTES_PER_PEER: usize = 4 * 1024 * 1024;
pub(crate) const MAX_GLOBAL_PENDING_COMPACT_BYTES: usize = 32 * 1024 * 1024;
pub(crate) const PENDING_COMPACT_TTL: Duration = Duration::from_secs(60);
pub(crate) const MAX_PENDING_BLOCK_QUEUE: usize = MAX_HEADERS_PER_MSG;

/// Shared node consensus + mempool state accessible by `torsor-p2p`, `torsor-gateway`, and `torsor-node`.
pub struct SharedChainEngine {
    pub chain: ChainState,
    pub mempool: Mempool,
    tip_generation: Arc<AtomicU64>,
}

impl SharedChainEngine {
    pub fn new(chain: ChainState) -> Self {
        let maturity = chain.params().coinbase_maturity;
        let mempool = Mempool::new(MempoolConfig {
            coinbase_maturity: maturity,
            ..MempoolConfig::default()
        });
        Self {
            chain,
            mempool,
            tip_generation: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Lock-free monotonic generation counter incremented on every `ExtendedTip` or `Reorganized`.
    pub fn tip_generation(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.tip_generation)
    }

    pub fn network(&self) -> Network {
        self.chain.params().network
    }

    pub fn genesis_hash(&self) -> Hash384 {
        self.chain.params().genesis_block.block_hash()
    }

    /// Submit a transaction to the local mempool, returning `Ok(Some(txid))` if newly admitted.
    pub fn admit_transaction(&mut self, tx: Transaction) -> Result<Option<Hash384>> {
        let txid = tx.txid();
        if self.mempool.get(&txid).is_some() {
            return Ok(None);
        }
        let (tip_hash, height, _) = self.chain.tip_info()?;
        let mtp = self.chain.median_time_past(&tip_hash)?;
        let ctx = TxVerifyContext {
            network: self.network(),
            current_height: height.saturating_add(1),
            block_mtp: mtp,
            coinbase_maturity: self.chain.params().coinbase_maturity,
        };
        let store = self.chain.store();
        self.mempool.insert(tx, ctx, |op| {
            store
                .get_utxo(op)
                .map_err(|e| CoreError::StorageLookupFailed(e.to_string()))
        })?;
        Ok(Some(txid))
    }

    /// Submit a validated block to consensus, reconcile mempool, and bump `tip_generation`.
    pub fn admit_block(&mut self, block: &Block, now: u64) -> Result<BlockAcceptStatus> {
        let status = self.chain.submit_block(block, now)?;
        match status {
            BlockAcceptStatus::ExtendedTip { .. } => {
                self.mempool.remove_confirmed(&block.transactions);
                self.tip_generation.fetch_add(1, Ordering::Release);
            }
            BlockAcceptStatus::Reorganized { .. } => {
                self.mempool.remove_confirmed(&block.transactions);
                let store = self.chain.store();
                self.mempool
                    .prune_missing_utxos(|op| matches!(store.get_utxo(op), Ok(Some(_))));
                self.tip_generation.fetch_add(1, Ordering::Release);
            }
            BlockAcceptStatus::StoredSideBranch { .. } => {}
        }
        Ok(status)
    }

    /// Build exponential block locator hashes starting from active tip down to genesis.
    pub fn build_locator(&self) -> Result<Vec<Hash384>> {
        let (_, tip_height, _) = self.chain.tip_info()?;
        let mut locator = Vec::new();
        let mut height = tip_height;
        let mut step: u64 = 1;
        loop {
            if let Some(h) = self.chain.store().get_block_hash_at_height(height)? {
                locator.push(h);
            }
            if height == 0 || locator.len() >= 31 {
                break;
            }
            height = height.saturating_sub(step);
            if locator.len() >= 10 {
                step = step.saturating_mul(2);
            }
        }
        let genesis = self.genesis_hash();
        if locator.last() != Some(&genesis) {
            locator.push(genesis);
        }
        Ok(locator)
    }

    /// Build a block locator anchored at `start_hash` (supporting deep side-branch syncs beyond
    /// `MAX_HEADERS_PER_MSG` = 2,000 blocks): prepends up to 10 O(1) immediate `prev_block_hash`
    /// ancestors of `start_hash` before the standard active-chain exponential locator.
    pub fn build_locator_from(&self, start_hash: Hash384) -> Result<Vec<Hash384>> {
        let mut locator = Vec::with_capacity(32);
        let mut seen = HashSet::new();
        let mut cur = start_hash;
        for _ in 0..10 {
            let Some(rec) = self.chain.store().get_header(&cur)? else {
                break;
            };
            if seen.insert(cur) {
                locator.push(cur);
            }
            if rec.height == 0 {
                break;
            }
            cur = rec.header.prev_block_hash;
        }
        for h in self.build_locator()? {
            if locator.len() >= 31 {
                break;
            }
            if seen.insert(h) {
                locator.push(h);
            }
        }
        let genesis = self.genesis_hash();
        if locator.last() != Some(&genesis) {
            if seen.contains(&genesis) {
                locator.retain(|h| *h != genesis);
            }
            locator.push(genesis);
        }
        Ok(locator)
    }

    /// Collect up to `MAX_HEADERS_PER_MSG` active-chain headers following the first known locator hash.
    pub fn headers_after_locator(
        &self,
        locator: &[Hash384],
        stop_hash: Hash384,
    ) -> Result<Vec<BlockHeader>> {
        let mut start_height: u64 = 0;
        for hash in locator {
            if let Some(rec) = self.chain.store().get_header(hash)?
                && self.chain.store().get_block_hash_at_height(rec.height)? == Some(*hash)
            {
                start_height = rec.height.saturating_add(1);
                break;
            }
        }

        let (_, tip_height, _) = self.chain.tip_info()?;
        let mut out = Vec::new();
        let end_height =
            tip_height.min(start_height.saturating_add(MAX_HEADERS_PER_MSG as u64 - 1));
        for h in start_height..=end_height {
            if let Some(hash) = self.chain.store().get_block_hash_at_height(h)?
                && let Some(rec) = self.chain.store().get_header(&hash)?
            {
                out.push(rec.header);
                if hash == stop_hash {
                    break;
                }
            }
        }
        Ok(out)
    }
}

/// Per-peer Initial Block Download (IBD) synchronization state used to pause CPU mining
/// while catching up to a cryptographically heavier PoW peer chain.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct PeerSyncState {
    /// Active download of PoW-validated headers/blocks whose cumulative chainwork strictly
    /// exceeds our active tip.
    pub(crate) downloading: bool,
    /// Strictly bounded deadline while awaiting a `Headers` reply after either:
    /// - an outbound handshake where `remote_tip_height > local_tip_height`, or
    /// - completing a full `MAX_HEADERS_PER_MSG` wave on a heavier PoW chain.
    ///
    /// Cleared immediately on the next `Headers` message or peer disconnect.
    pub(crate) awaiting_headers_until: Option<Instant>,
}

impl PeerSyncState {
    pub(crate) fn is_active(&self, now: Instant) -> bool {
        self.downloading
            || self
                .awaiting_headers_until
                .is_some_and(|deadline| now < deadline)
    }
}

struct PeerEntry {
    tx: mpsc::Sender<WireMessage>,
    is_outbound: bool,
    sync: PeerSyncState,
}

#[derive(Default)]
pub(crate) struct PeerRegistry {
    next_id: u64,
    peers: HashMap<u64, PeerEntry>,
    bootstrap_grace_until: Option<Instant>,
}

impl PeerRegistry {
    pub(crate) fn register(
        &mut self,
        tx: mpsc::Sender<WireMessage>,
        is_outbound: bool,
        initial_sync: PeerSyncState,
    ) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        if is_outbound {
            self.bootstrap_grace_until = None;
        }
        self.peers.insert(
            id,
            PeerEntry {
                tx,
                is_outbound,
                sync: if is_outbound {
                    initial_sync
                } else {
                    PeerSyncState::default()
                },
            },
        );
        id
    }

    pub(crate) fn unregister(&mut self, id: u64) {
        self.peers.remove(&id);
    }

    pub(crate) fn set_sync_state(&mut self, id: u64, state: PeerSyncState) {
        if let Some(entry) = self.peers.get_mut(&id)
            && entry.is_outbound
        {
            entry.sync = state;
        }
    }

    pub(crate) fn set_bootstrap_grace(&mut self, deadline: Instant) {
        if !self.peers.values().any(|p| p.is_outbound) {
            self.bootstrap_grace_until = Some(deadline);
        }
    }

    /// Only outbound peers (or the bounded startup dial grace while 0 outbound peers are
    /// connected) can report `is_syncing() == true`, preventing unauthenticated inbound peers
    /// from halting local CPU mining via unsolicited `Headers` or fake `Version` messages.
    pub(crate) fn is_syncing(&self, now: Instant) -> bool {
        if !self.peers.values().any(|p| p.is_outbound) {
            return self.bootstrap_grace_until.is_some_and(|d| now < d);
        }
        self.peers
            .values()
            .any(|p| p.is_outbound && p.sync.is_active(now))
    }

    pub(crate) fn broadcast(&self, msg: WireMessage, exclude_peer: Option<u64>) {
        for (&id, entry) in &self.peers {
            if Some(id) == exclude_peer {
                continue;
            }
            let _ = entry.tx.try_send(msg.clone());
        }
    }

    pub(crate) fn count(&self) -> usize {
        self.peers.len()
    }
}

/// Per-source-IP inbound connection limiter (IPv4 `/32`, IPv6 `/64`) exempting loopback so
/// Tor Onion Service (`HiddenServicePort -> 127.0.0.1:18444`) and local tests remain unblocked.
#[derive(Default)]
pub(crate) struct InboundIpLimiter {
    counts: Mutex<HashMap<IpAddr, usize>>,
}

impl InboundIpLimiter {
    pub(crate) fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<InboundIpGuard> {
        if ip.is_loopback() {
            return Some(InboundIpGuard {
                limiter: None,
                key: ip,
            });
        }
        let key = normalize_ip(ip);
        let mut map = self.counts.lock().ok()?;
        let entry = map.entry(key).or_insert(0);
        if *entry >= MAX_INBOUND_PER_IP {
            return None;
        }
        *entry += 1;
        Some(InboundIpGuard {
            limiter: Some(Arc::clone(self)),
            key,
        })
    }
}

pub(crate) struct InboundIpGuard {
    limiter: Option<Arc<InboundIpLimiter>>,
    key: IpAddr,
}

impl Drop for InboundIpGuard {
    fn drop(&mut self) {
        if let Some(lim) = &self.limiter
            && let Ok(mut map) = lim.counts.lock()
            && let Some(c) = map.get_mut(&self.key)
        {
            *c = c.saturating_sub(1);
            if *c == 0 {
                map.remove(&self.key);
            }
        }
    }
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return IpAddr::V4(v4);
            }
            let s = v6.segments();
            IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
    }
}

/// Per-peer pending Compact Block map tied to both a per-peer byte cap and a global byte budget.
pub(crate) struct PeerCompactCache {
    global_bytes: Arc<AtomicUsize>,
    local_bytes: usize,
    entries: HashMap<Hash384, (Instant, usize, PartiallyReconstructedBlock)>,
}

impl PeerCompactCache {
    pub(crate) fn new(global_bytes: Arc<AtomicUsize>) -> Self {
        Self {
            global_bytes,
            local_bytes: 0,
            entries: HashMap::new(),
        }
    }

    pub(crate) fn evict_expired(&mut self, now: Instant) {
        let mut freed: usize = 0;
        self.entries.retain(|_, (ts, bytes, _)| {
            if now.duration_since(*ts) < PENDING_COMPACT_TTL {
                true
            } else {
                freed = freed.saturating_add(*bytes);
                false
            }
        });
        if freed > 0 {
            self.local_bytes = self.local_bytes.saturating_sub(freed);
            self.release_bytes(freed);
        }
    }

    pub(crate) fn insert(&mut self, hash: Hash384, partial: PartiallyReconstructedBlock) -> bool {
        let now = Instant::now();
        self.evict_expired(now);
        let size = partial.estimated_memory_bytes();
        if size > MAX_PENDING_COMPACT_BYTES_PER_PEER {
            return false;
        }
        if let Some((_, old_size, _)) = self.entries.remove(&hash) {
            self.local_bytes = self.local_bytes.saturating_sub(old_size);
            self.release_bytes(old_size);
        }
        while (self.entries.len() >= MAX_PENDING_COMPACT_PER_PEER
            || self.local_bytes.saturating_add(size) > MAX_PENDING_COMPACT_BYTES_PER_PEER)
            && let Some(&oldest_hash) = self
                .entries
                .iter()
                .min_by_key(|(_, (ts, _, _))| *ts)
                .map(|(k, _)| k)
        {
            if let Some((_, old_size, _)) = self.entries.remove(&oldest_hash) {
                self.local_bytes = self.local_bytes.saturating_sub(old_size);
                self.release_bytes(old_size);
            }
        }
        if !self.try_reserve_bytes(size) {
            return false;
        }
        self.local_bytes = self.local_bytes.saturating_add(size);
        self.entries.insert(hash, (now, size, partial));
        true
    }

    pub(crate) fn remove(&mut self, hash: &Hash384) -> Option<PartiallyReconstructedBlock> {
        let (_, size, partial) = self.entries.remove(hash)?;
        self.local_bytes = self.local_bytes.saturating_sub(size);
        self.release_bytes(size);
        Some(partial)
    }

    fn try_reserve_bytes(&self, amount: usize) -> bool {
        let mut current = self.global_bytes.load(Ordering::Acquire);
        loop {
            let Some(next) = current.checked_add(amount) else {
                return false;
            };
            if next > MAX_GLOBAL_PENDING_COMPACT_BYTES {
                return false;
            }
            match self.global_bytes.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(observed) => current = observed,
            }
        }
    }

    fn release_bytes(&self, amount: usize) {
        let mut current = self.global_bytes.load(Ordering::Acquire);
        loop {
            let next = current.saturating_sub(amount);
            match self.global_bytes.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(observed) => current = observed,
            }
        }
    }
}

impl Drop for PeerCompactCache {
    fn drop(&mut self) {
        let total: usize = self.entries.values().map(|(_, b, _)| *b).sum();
        if total > 0 {
            self.release_bytes(total);
        }
    }
}

/// Bounded deduplicated FIFO queue of block hashes learned from `Headers` messages,
/// letting IBD drain an entire 2,000-header reply in `MAX_GETBLOCKS_COUNT` waves
/// instead of re-requesting 336 KiB of `Headers` every 32 blocks.
#[derive(Default)]
pub(crate) struct PendingBlockQueue {
    queue: VecDeque<Hash384>,
    set: HashSet<Hash384>,
}

impl PendingBlockQueue {
    pub(crate) fn push_unique(&mut self, hash: Hash384) -> bool {
        if self.queue.len() >= MAX_PENDING_BLOCK_QUEUE || !self.set.insert(hash) {
            return false;
        }
        self.queue.push_back(hash);
        true
    }

    pub(crate) fn pop_front(&mut self) -> Option<Hash384> {
        let hash = self.queue.pop_front()?;
        self.set.remove(&hash);
        Some(hash)
    }

    pub(crate) fn clear(&mut self) {
        self.queue.clear();
        self.set.clear();
    }

    pub(crate) fn contains(&self, hash: &Hash384) -> bool {
        self.set.contains(hash)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    pub(crate) fn is_full(&self) -> bool {
        self.queue.len() >= MAX_PENDING_BLOCK_QUEUE
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use torsor_crypto::sha3_384;

    #[test]
    fn pending_block_queue_deduplicates_and_enforces_cap() {
        let mut q = PendingBlockQueue::default();
        let h1 = sha3_384(b"b1");
        let h2 = sha3_384(b"b2");
        assert!(q.push_unique(h1));
        assert!(!q.push_unique(h1));
        assert!(q.push_unique(h2));
        assert!(q.contains(&h1));
        assert_eq!(q.pop_front(), Some(h1));
        assert!(!q.contains(&h1));
        assert!(q.push_unique(h1));
        q.clear();
        assert!(q.is_empty());

        for i in 0..(MAX_PENDING_BLOCK_QUEUE + 50) {
            let h = sha3_384(&i.to_le_bytes());
            let pushed = q.push_unique(h);
            assert_eq!(pushed, i < MAX_PENDING_BLOCK_QUEUE);
        }
    }

    #[test]
    fn peer_registry_sync_state_and_bootstrap_grace_transitions() {
        let mut reg = PeerRegistry::default();
        let now = Instant::now();
        assert!(!reg.is_syncing(now));

        // Bootstrap grace holds while outbound_count == 0 and before deadline.
        let grace_deadline = now + Duration::from_secs(10);
        reg.set_bootstrap_grace(grace_deadline);
        assert!(reg.is_syncing(now));
        assert!(!reg.is_syncing(grace_deadline));

        // An inbound peer MUST NOT clear bootstrap grace or set is_syncing() on its own.
        let (tx_in, _rx_in) = mpsc::channel(4);
        let id_in = reg.register(
            tx_in,
            false,
            PeerSyncState {
                downloading: true,
                awaiting_headers_until: Some(now + Duration::from_secs(60)),
            },
        );
        assert!(reg.is_syncing(now));
        assert!(!reg.is_syncing(grace_deadline));
        reg.set_sync_state(
            id_in,
            PeerSyncState {
                downloading: true,
                awaiting_headers_until: None,
            },
        );
        assert!(!reg.is_syncing(grace_deadline));

        // Registering first outbound peer atomically clears bootstrap grace and applies peer state.
        let (tx1, _rx1) = mpsc::channel(4);
        let id1 = reg.register(tx1, true, PeerSyncState::default());
        assert!(!reg.is_syncing(now));

        // Active PoW download on outbound peer reports syncing until cleared or disconnected.
        reg.set_sync_state(
            id1,
            PeerSyncState {
                downloading: true,
                awaiting_headers_until: None,
            },
        );
        assert!(reg.is_syncing(now));

        // Bounded awaiting_headers deadline expires cleanly even without a Headers reply.
        let header_deadline = now + Duration::from_secs(5);
        reg.set_sync_state(
            id1,
            PeerSyncState {
                downloading: false,
                awaiting_headers_until: Some(header_deadline),
            },
        );
        assert!(reg.is_syncing(now));
        assert!(!reg.is_syncing(header_deadline));

        // Unregister removes peer sync state immediately.
        reg.set_sync_state(
            id1,
            PeerSyncState {
                downloading: true,
                awaiting_headers_until: None,
            },
        );
        reg.unregister(id1);
        assert!(!reg.is_syncing(now));
        reg.unregister(id_in);
    }

    #[test]
    fn build_locator_from_side_branch_advances_headers_past_fork_point() {
        let dir = tempfile::tempdir().unwrap();
        let chain_local = ChainState::open(
            dir.path().join("local.redb"),
            torsor_consensus::ChainParams::devnet(),
        )
        .unwrap();
        let chain_peer = ChainState::open(
            dir.path().join("peer.redb"),
            torsor_consensus::ChainParams::devnet(),
        )
        .unwrap();
        let mut local = SharedChainEngine::new(chain_local);
        let mut peer = SharedChainEngine::new(chain_peer);

        let base_ts = local.chain.params().genesis_block.header.timestamp + 60;
        // Local has active tip at height 6 on branch A.
        let mut ts_a = base_ts;
        for _ in 1..=6 {
            let b = local
                .chain
                .mine_next_block(sha3_384(b"branch-a"), vec![], ts_a)
                .unwrap();
            local.admit_block(&b, ts_a).unwrap();
            ts_a += 60;
        }

        // Peer mines 8 blocks on competing branch B; local receives first 4 blocks of B as side branch.
        let mut ts_b = base_ts + 1;
        let mut peer_blocks = Vec::new();
        for _ in 1..=8 {
            let b = peer
                .chain
                .mine_next_block(sha3_384(b"branch-b"), vec![], ts_b)
                .unwrap();
            peer.admit_block(&b, ts_b).unwrap();
            peer_blocks.push((b, ts_b));
            ts_b += 60;
        }
        for (b, ts) in peer_blocks.iter().take(4) {
            let status = local.admit_block(b, *ts).unwrap();
            assert!(matches!(status, BlockAcceptStatus::StoredSideBranch { .. }));
        }

        let side_tip = peer_blocks[3].0.block_hash();
        let locator = local.build_locator_from(side_tip).unwrap();
        assert_eq!(locator[0], side_tip);
        assert_eq!(locator.last(), Some(&local.genesis_hash()));

        // Peer MUST advance from height 5..=8 rather than replaying 1..=4!
        let next_headers = peer.headers_after_locator(&locator, Hash384::ZERO).unwrap();
        assert_eq!(next_headers.len(), 4);
        assert_eq!(next_headers[0].block_hash(), peer_blocks[4].0.block_hash());
        assert_eq!(next_headers[3].block_hash(), peer_blocks[7].0.block_hash());
    }
}
