use torsor_core::{BLOCK_VERSION_V1, Block, BlockHeader, QBITS_PER_TORS, Transaction};
use torsor_crypto::{Hash384, Network, sha3_384};

use crate::pow::hash_meets_target;

/// Initial block reward: 50 TORS (`5,000,000,000 qbits`).
pub const INITIAL_SUBSIDY: u64 = 50 * QBITS_PER_TORS;
/// Maximum allowed forward timestamp drift relative to local node clock (2 hours).
pub const MAX_FUTURE_BLOCK_TIME_SECS: u64 = 2 * 60 * 60;

/// Consensus parameters per Torsor network (ADR-0002).
#[derive(Debug, Clone)]
pub struct ChainParams {
    pub network: Network,
    pub target_spacing_secs: u64,
    pub asert_half_life_secs: i64,
    pub halving_interval: u64,
    pub coinbase_maturity: u64,
    pub max_target_bits: u32,
    pub genesis_block: Block,
}

impl ChainParams {
    /// Mainnet consensus parameters (21M TORS, 10-min blocks, 2-day ASERT half-life, 100-block maturity).
    pub fn mainnet() -> Self {
        let max_target_bits = 0x2f_0fffff; // ~12 leading zero bits minimum floor
        let genesis_block = build_genesis_block(
            1_767_000_000,
            max_target_bits,
            b"Torsor Mainnet Genesis - Homogeneous NIST Level 3 PQC",
        );
        Self {
            network: Network::Mainnet,
            target_spacing_secs: 600,
            asert_half_life_secs: 172_800,
            halving_interval: 210_000,
            coinbase_maturity: 100,
            max_target_bits,
            genesis_block,
        }
    }

    /// Public testnet parameters (same schedule as mainnet, easier minimum PoW ceiling).
    pub fn testnet() -> Self {
        let max_target_bits = 0x30_0fffff; // ~4 leading zero bits floor
        let genesis_block = build_genesis_block(
            1_767_000_100,
            max_target_bits,
            b"Torsor Testnet Genesis - Homogeneous NIST Level 3 PQC",
        );
        Self {
            network: Network::Testnet,
            target_spacing_secs: 600,
            asert_half_life_secs: 172_800,
            halving_interval: 210_000,
            coinbase_maturity: 100,
            max_target_bits,
            genesis_block,
        }
    }

    /// Local devnet / regtest parameters for fast CPU mining and integration tests.
    pub fn devnet() -> Self {
        let max_target_bits = 0x30_7fffff; // 1 leading zero bit — mines in ~2 hashes on CPU
        let genesis_block =
            build_genesis_block(1_767_000_200, max_target_bits, b"Torsor Devnet Genesis");
        Self {
            network: Network::Devnet,
            target_spacing_secs: 60,
            asert_half_life_secs: 3_600,
            halving_interval: 150,
            coinbase_maturity: 5,
            max_target_bits,
            genesis_block,
        }
    }

    /// Compute the exact block subsidy in qbits for `height` (Bitcoin halving schedule).
    pub const fn block_subsidy(&self, height: u64) -> u64 {
        if self.halving_interval == 0 {
            return 0;
        }
        let halvings = height / self.halving_interval;
        if halvings >= 64 {
            return 0;
        }
        INITIAL_SUBSIDY >> halvings
    }
}

fn build_genesis_block(timestamp: u64, bits: u32, tag: &[u8]) -> Block {
    let burn_script_hash = sha3_384(tag);
    let coinbase = Transaction::coinbase(0, INITIAL_SUBSIDY, burn_script_hash);
    let transactions = vec![coinbase];
    let mut header = BlockHeader {
        version: BLOCK_VERSION_V1,
        prev_block_hash: Hash384::ZERO,
        merkle_root: Block::compute_merkle_root(&transactions),
        witness_root: Block::compute_witness_root(&transactions),
        timestamp,
        bits,
        nonce: 0,
    };
    while !hash_meets_target(&header.block_hash(), bits).unwrap_or(false) {
        header.nonce = header.nonce.wrapping_add(1);
    }
    Block {
        header,
        transactions,
    }
}
