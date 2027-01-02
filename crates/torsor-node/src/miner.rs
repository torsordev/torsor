use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use torsor_consensus::{BlockAcceptStatus, MAX_FUTURE_BLOCK_TIME_SECS, U384, compact_to_target};
use torsor_core::{Block, Transaction};
use torsor_crypto::Hash384;
use torsor_p2p::{P2pNode, SharedChainEngine};

use crate::current_unix_timestamp;
use crate::error::{NodeError, Result};

/// Upper bound on concurrent CPU mining worker threads per node.
pub const MAX_MINER_THREADS: usize = 64;
const WATCHER_POLL_INTERVAL: Duration = Duration::from_millis(50);
const TEMPLATE_REFRESH_INTERVAL: Duration = Duration::from_secs(15);
const RETRY_SLEEP_ON_ERROR: Duration = Duration::from_millis(250);
const HASHES_PER_STOP_CHECK: u64 = 1_024;

/// Configuration for the continuous multi-thread SHA3-384 CPU miner.
#[derive(Debug, Clone)]
pub struct MinerConfig {
    /// P2MR SHA3-384 commitment receiving block subsidies and transaction fees.
    pub reward_script_hash: Hash384,
    /// Number of parallel hashing worker threads (`1..=MAX_MINER_THREADS`).
    pub threads: usize,
    /// Allow fast devnet tests to advance timestamps without waiting on wall-clock drift.
    pub allow_future_for_tests: bool,
    /// Print one summary line per mined block to stdout (ignores broken-pipe EPIPE).
    pub log_blocks: bool,
}

/// Handle controlling a running background multi-thread CPU miner.
/// Dropping the handle automatically signals shutdown and joins the coordinator thread.
pub struct MinerHandle {
    stop: Arc<AtomicBool>,
    coordinator: Option<JoinHandle<()>>,
}

impl MinerHandle {
    /// Signal all mining worker threads to stop and wait cleanly for termination.
    pub fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.coordinator.take()
            && handle.join().is_err()
        {
            eprintln!("[torsor-miner] warning: miner coordinator thread panicked during shutdown");
        }
    }
}

impl Drop for MinerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

enum TemplateSnapshotError {
    Poisoned,
    ClockSkewFuture { timestamp: u64, max_allowed: u64 },
    Transient(String),
}

struct MinedTemplate {
    block: Block,
    target: U384,
    next_height: u64,
    tip_gen: u64,
}

/// Spawn a continuous multi-thread double-SHA3-384 CPU miner integrated with `SharedChainEngine`
/// and `P2pNode`. Uses lock-free `tip_generation` change detection to immediately abort stale
/// block templates when a competing block updates the tip, and broadcasts found blocks as Compact Blocks.
pub fn spawn_cpu_miner(
    engine: Arc<Mutex<SharedChainEngine>>,
    p2p: Arc<P2pNode>,
    config: MinerConfig,
) -> Result<MinerHandle> {
    if config.threads == 0 || config.threads > MAX_MINER_THREADS {
        return Err(NodeError::InvalidMinerThreads {
            actual: config.threads,
            max: MAX_MINER_THREADS,
        });
    }

    let tip_generation = {
        let eng = engine
            .lock()
            .map_err(|_| NodeError::Rpc("chain engine mutex poisoned".into()))?;
        eng.tip_generation()
    };

    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);
    let coordinator = thread::Builder::new()
        .name("torsor-miner-coord".into())
        .spawn(move || miner_coordinator_loop(engine, p2p, tip_generation, config, stop_c))?;

    Ok(MinerHandle {
        stop,
        coordinator: Some(coordinator),
    })
}

fn miner_coordinator_loop(
    engine: Arc<Mutex<SharedChainEngine>>,
    p2p: Arc<P2pNode>,
    tip_generation: Arc<AtomicU64>,
    config: MinerConfig,
    stop: Arc<AtomicBool>,
) {
    let mut paused_for_sync = false;
    while !stop.load(Ordering::Acquire) {
        if p2p.is_syncing() {
            if !paused_for_sync {
                paused_for_sync = true;
                if config.log_blocks {
                    let _ = writeln!(
                        std::io::stdout(),
                        "[torsor-miner] pausing CPU mining while syncing with peers (IBD)..."
                    );
                }
            }
            thread::sleep(WATCHER_POLL_INTERVAL);
            continue;
        }
        if paused_for_sync {
            paused_for_sync = false;
            if config.log_blocks {
                let _ = writeln!(
                    std::io::stdout(),
                    "[torsor-miner] sync complete; resuming CPU mining."
                );
            }
        }

        let template = match snapshot_block_template(
            &engine,
            &tip_generation,
            config.reward_script_hash,
            config.allow_future_for_tests,
        ) {
            Ok(t) => t,
            Err(TemplateSnapshotError::Poisoned) => {
                eprintln!("[torsor-miner] stopping: chain engine mutex poisoned");
                break;
            }
            Err(TemplateSnapshotError::ClockSkewFuture {
                timestamp,
                max_allowed,
            }) => {
                eprintln!(
                    "[torsor-miner] waiting: template timestamp {timestamp} exceeds local clock +2h limit ({max_allowed}); check system clock"
                );
                thread::sleep(Duration::from_secs(1));
                continue;
            }
            Err(TemplateSnapshotError::Transient(msg)) => {
                eprintln!("[torsor-miner] template build failed ({msg}); retrying");
                thread::sleep(RETRY_SLEEP_ON_ERROR);
                continue;
            }
        };

        let Some(base_nonce) = random_base_nonce() else {
            eprintln!("[torsor-miner] OS CSPRNG failed; retrying");
            thread::sleep(RETRY_SLEEP_ON_ERROR);
            continue;
        };

        let Some(winning_nonce) = search_template_parallel(
            &template.block,
            template.target,
            template.tip_gen,
            base_nonce,
            config.threads,
            &tip_generation,
            &p2p,
            &stop,
        ) else {
            continue;
        };

        let mut mined_block = template.block;
        mined_block.header.nonce = winning_nonce;
        let admit_now = if config.allow_future_for_tests {
            current_unix_timestamp().max(mined_block.header.timestamp)
        } else {
            current_unix_timestamp()
        };

        let admit_status = {
            let Ok(mut eng) = engine.lock() else {
                eprintln!("[torsor-miner] stopping: chain engine mutex poisoned");
                break;
            };
            eng.admit_block(&mined_block, admit_now)
        };

        match admit_status {
            Ok(BlockAcceptStatus::ExtendedTip { .. } | BlockAcceptStatus::Reorganized { .. }) => {
                if config.log_blocks {
                    let _ = writeln!(
                        std::io::stdout(),
                        "mined block #{} hash={} txs={} bits={:#010x}",
                        template.next_height,
                        mined_block.block_hash(),
                        mined_block.transactions.len(),
                        mined_block.header.bits
                    );
                }
                if let Err(err) = p2p.broadcast_block(&mined_block) {
                    eprintln!("[torsor-miner] warning: failed to broadcast block: {err}");
                }
            }
            Ok(BlockAcceptStatus::StoredSideBranch { .. }) => {}
            Err(err) => {
                eprintln!("[torsor-miner] block admission skipped ({err}); refreshing template");
                thread::sleep(RETRY_SLEEP_ON_ERROR);
            }
        }
    }
}

fn snapshot_block_template(
    engine: &Arc<Mutex<SharedChainEngine>>,
    tip_generation: &AtomicU64,
    reward_script_hash: Hash384,
    allow_future_for_tests: bool,
) -> std::result::Result<MinedTemplate, TemplateSnapshotError> {
    let eng = engine.lock().map_err(|_| TemplateSnapshotError::Poisoned)?;
    let tip_gen = tip_generation.load(Ordering::Acquire);
    let (_, tip_height, _) = eng
        .chain
        .tip_info()
        .map_err(|e| TemplateSnapshotError::Transient(e.to_string()))?;
    let next_height = tip_height
        .checked_add(1)
        .ok_or_else(|| TemplateSnapshotError::Transient("tip height overflow".into()))?;
    let dummy_cb_size = Transaction::coinbase(next_height, 0, reward_script_hash).serialized_size();
    let txs = eng.mempool.select_for_block(dummy_cb_size);
    let now = current_unix_timestamp();
    let block = eng
        .chain
        .build_block_template(reward_script_hash, txs, now)
        .map_err(|e| TemplateSnapshotError::Transient(e.to_string()))?;

    if !allow_future_for_tests {
        let max_allowed = now.saturating_add(MAX_FUTURE_BLOCK_TIME_SECS);
        if block.header.timestamp > max_allowed {
            return Err(TemplateSnapshotError::ClockSkewFuture {
                timestamp: block.header.timestamp,
                max_allowed,
            });
        }
    }

    let target = compact_to_target(block.header.bits)
        .map_err(|e| TemplateSnapshotError::Transient(e.to_string()))?;

    Ok(MinedTemplate {
        block,
        target,
        next_height,
        tip_gen,
    })
}

#[allow(clippy::too_many_arguments)]
fn search_template_parallel(
    template: &Block,
    target: U384,
    template_tip_gen: u64,
    base_nonce: u64,
    threads: usize,
    tip_generation: &AtomicU64,
    p2p: &P2pNode,
    stop: &AtomicBool,
) -> Option<u64> {
    let template_stop = AtomicBool::new(false);
    let found_nonce: Mutex<Option<u64>> = Mutex::new(None);
    let started_at = Instant::now();

    thread::scope(|scope| {
        let mut spawned = 0usize;
        for tid in 0..threads {
            let mut hdr = template.header;
            let step = threads as u64;
            let start_nonce = base_nonce.wrapping_add(tid as u64);
            let stop_ref = stop;
            let tstop_ref = &template_stop;
            let found_ref = &found_nonce;

            let res = thread::Builder::new()
                .name(format!("torsor-miner-{tid}"))
                .spawn_scoped(scope, move || {
                    let mut nonce = start_nonce;
                    let mut iters: u64 = 0;
                    loop {
                        if iters.is_multiple_of(HASHES_PER_STOP_CHECK)
                            && (stop_ref.load(Ordering::Acquire)
                                || tstop_ref.load(Ordering::Acquire))
                        {
                            break;
                        }
                        hdr.nonce = nonce;
                        if U384::from_be_bytes(hdr.block_hash().as_bytes()) <= target {
                            if let Ok(mut slot) = found_ref.lock()
                                && slot.is_none()
                            {
                                *slot = Some(nonce);
                            }
                            tstop_ref.store(true, Ordering::Release);
                            break;
                        }
                        nonce = nonce.wrapping_add(step);
                        iters = iters.wrapping_add(1);
                    }
                });
            if res.is_ok() {
                spawned += 1;
            } else {
                eprintln!("[torsor-miner] warning: failed to spawn worker thread {tid}");
            }
        }

        if spawned == 0 {
            template_stop.store(true, Ordering::Release);
            return;
        }

        // Lock-free watcher for shutdown, competing tip updates, or periodic template refresh.
        while !stop.load(Ordering::Acquire) && !template_stop.load(Ordering::Acquire) {
            thread::sleep(WATCHER_POLL_INTERVAL);
            if stop.load(Ordering::Acquire) || template_stop.load(Ordering::Acquire) {
                break;
            }
            if started_at.elapsed() >= TEMPLATE_REFRESH_INTERVAL
                || tip_generation.load(Ordering::Acquire) != template_tip_gen
                || p2p.is_syncing()
            {
                template_stop.store(true, Ordering::Release);
                break;
            }
        }
        template_stop.store(true, Ordering::Release);
    });

    found_nonce.into_inner().ok().flatten()
}

fn random_base_nonce() -> Option<u64> {
    let mut bytes = [0u8; 8];
    getrandom::getrandom(&mut bytes).ok()?;
    Some(u64::from_le_bytes(bytes))
}
