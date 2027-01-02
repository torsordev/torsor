//! Reproducible multi-thread Fair Launch Genesis block miner for Torsor.
//!
//! Usage:
//!   cargo run --release --example mine_genesis -p torsor-consensus -- \
//!     --timestamp 1799085600 \
//!     --bits 0x2d7fffff \
//!     --tag "Torsor Mainnet Genesis | BTC #<height> <btc_block_hash>"

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::Instant;

use torsor_consensus::{
    INITIAL_SUBSIDY, MAINNET_GENESIS_TAG, MAINNET_GENESIS_TIMESTAMP, MAINNET_INITIAL_BITS, U384,
    compact_to_target,
};
use torsor_core::{BLOCK_VERSION_V1, Block, BlockHeader, Transaction};
use torsor_crypto::{Hash384, sha3_384};

fn parse_u32_auto(raw: &str) -> Result<u32, String> {
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).map_err(|e| format!("invalid hex u32 '{raw}': {e}"))
    } else {
        raw.parse::<u32>()
            .map_err(|e| format!("invalid decimal u32 '{raw}': {e}"))
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut timestamp: u64 = MAINNET_GENESIS_TIMESTAMP;
    let mut bits: u32 = MAINNET_INITIAL_BITS;
    let mut tag = String::from_utf8_lossy(MAINNET_GENESIS_TAG).into_owned();
    let mut threads = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, 64);

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--timestamp" => {
                timestamp = args
                    .next()
                    .ok_or("missing value for --timestamp")?
                    .parse()?;
            }
            "--bits" => {
                bits = parse_u32_auto(&args.next().ok_or("missing value for --bits")?)?;
            }
            "--tag" => {
                tag = args.next().ok_or("missing value for --tag")?;
            }
            "--threads" => {
                threads = args
                    .next()
                    .ok_or("missing value for --threads")?
                    .parse::<usize>()?
                    .clamp(1, 64);
            }
            other => {
                return Err(format!(
                    "unknown argument '{other}' (expected --timestamp, --bits, --tag, --threads)"
                )
                .into());
            }
        }
    }

    let target = compact_to_target(bits)?;
    let burn_script_hash = sha3_384(tag.as_bytes());
    let coinbase = Transaction::coinbase(0, INITIAL_SUBSIDY, burn_script_hash);
    let transactions = vec![coinbase];
    let base_header = BlockHeader {
        version: BLOCK_VERSION_V1,
        prev_block_hash: Hash384::ZERO,
        merkle_root: Block::compute_merkle_root(&transactions),
        witness_root: Block::compute_witness_root(&transactions),
        timestamp,
        bits,
        nonce: 0,
    };

    eprintln!(
        "Mining Torsor Genesis (timestamp={timestamp}, bits={bits:#010x}, threads={threads})..."
    );
    let started = Instant::now();
    let found = Arc::new(AtomicBool::new(false));
    let winning_nonce = Arc::new(AtomicU64::new(0));
    let total_hashes = Arc::new(AtomicU64::new(0));

    thread::scope(|scope| {
        for tid in 0..threads {
            let found_c = Arc::clone(&found);
            let win_c = Arc::clone(&winning_nonce);
            let hashes_c = Arc::clone(&total_hashes);
            let mut hdr = base_header;
            let step = threads as u64;
            scope.spawn(move || {
                let mut nonce = tid as u64;
                let mut local: u64 = 0;
                loop {
                    if local.is_multiple_of(4_096) && found_c.load(Ordering::Acquire) {
                        hashes_c.fetch_add(local, Ordering::Relaxed);
                        break;
                    }
                    hdr.nonce = nonce;
                    if U384::from_be_bytes(hdr.block_hash().as_bytes()) <= target {
                        if !found_c.swap(true, Ordering::AcqRel) {
                            win_c.store(nonce, Ordering::Release);
                        }
                        hashes_c.fetch_add(local + 1, Ordering::Relaxed);
                        break;
                    }
                    nonce = nonce.wrapping_add(step);
                    local = local.saturating_add(1);
                }
            });
        }
    });

    let nonce = winning_nonce.load(Ordering::Acquire);
    let mut final_hdr = base_header;
    final_hdr.nonce = nonce;
    let hash = final_hdr.block_hash();
    let elapsed = started.elapsed().as_secs_f64();
    let hashes = total_hashes.load(Ordering::Relaxed);

    println!("pub const MAINNET_GENESIS_TIMESTAMP: u64 = {timestamp};");
    println!("pub const MAINNET_INITIAL_BITS: u32 = {bits:#010x};");
    println!("pub const MAINNET_GENESIS_TAG: &[u8] = b{tag:?};");
    println!("pub const MAINNET_GENESIS_NONCE: u64 = {nonce};");
    println!(
        "pub const MAINNET_GENESIS_HASH_HEX: &str = \"{}\";",
        hash.to_hex()
    );
    eprintln!(
        "Found in {:.2}s ({hashes} hashes, {:.0} H/s)",
        elapsed,
        hashes as f64 / elapsed.max(1e-6)
    );
    Ok(())
}
