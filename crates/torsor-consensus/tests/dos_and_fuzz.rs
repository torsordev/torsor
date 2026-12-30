use tempfile::tempdir;
use torsor_consensus::{
    AsertParams, ChainParams, ChainState, ConsensusError, U384, block_work, calculate_asert_bits,
    compact_to_target, hash_meets_target, target_to_compact,
};
use torsor_core::script::OP_CHECKSLHDSA;
use torsor_core::{
    BLOCK_VERSION_V1, Block, BlockHeader, MAX_BLOCK_BYTES, MAX_BLOCK_SIGOPS, OutPoint,
    QBITS_PER_TORS, SIGOP_COST_SLHDSA192S, TX_VERSION_V1, Transaction, TxIn, TxOut, TxWitness,
};
use torsor_crypto::sha3_384;

struct Rng(u64);
impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

#[test]
fn slhdsa_stuffed_block_is_rejected_statically_before_utxo_or_crypto_verification() {
    let dir = tempdir().unwrap();
    let params = ChainParams::devnet();
    let chain = ChainState::open(dir.path().join("dos.redb"), params.clone()).unwrap();
    let (tip_hash, tip_height, _) = chain.tip_info().unwrap();
    let next_height = tip_height + 1;
    let bits = chain.next_difficulty_bits(&tip_hash).unwrap();
    let now = params.genesis_block.header.timestamp + 60;

    // Craft a compact block (< 30 KB, well under MAX_BLOCK_BYTES = 8 MB) carrying
    // `MAX_BLOCK_SIGOPS / SIGOP_COST_SLHDSA192S + 1` SLH-DSA-192s opcodes whose inputs reference
    // non-existent UTXOs. Returning BlockSigopsExceeded (NOT MissingUtxo) deterministically proves
    // static pre-crypto rejection inside validate_block_structure.
    let slh_sigs_needed = (MAX_BLOCK_SIGOPS / SIGOP_COST_SLHDSA192S) + 1;
    let expected_sigops = slh_sigs_needed * SIGOP_COST_SLHDSA192S;
    assert!(expected_sigops > MAX_BLOCK_SIGOPS);

    let coinbase = Transaction::coinbase(
        next_height,
        params.block_subsidy(next_height),
        sha3_384(b"miner"),
    );
    let mut transactions = Vec::with_capacity(1 + slh_sigs_needed as usize);
    transactions.push(coinbase);

    for i in 0..slh_sigs_needed {
        let tx = Transaction {
            version: TX_VERSION_V1,
            inputs: vec![TxIn {
                prevout: OutPoint::new(sha3_384(&i.to_le_bytes()), 0),
                sequence: 0xffff_ffff,
            }],
            outputs: vec![TxOut {
                value: QBITS_PER_TORS,
                script_hash: sha3_384(b"dest"),
            }],
            witnesses: vec![TxWitness {
                stack: vec![vec![0u8; 48], vec![0u8; 48]],
                redeem_script: vec![OP_CHECKSLHDSA],
            }],
            lock_time: 0,
        };
        transactions.push(tx);
    }

    let mut header = BlockHeader {
        version: BLOCK_VERSION_V1,
        prev_block_hash: tip_hash,
        merkle_root: Block::compute_merkle_root(&transactions),
        witness_root: Block::compute_witness_root(&transactions),
        timestamp: now,
        bits,
        nonce: 0,
    };
    while !hash_meets_target(&header.block_hash(), bits).unwrap() {
        header.nonce = header.nonce.wrapping_add(1);
    }
    let attack_block = Block {
        header,
        transactions,
    };
    assert!(
        attack_block.serialized_size() < MAX_BLOCK_BYTES,
        "attack block must fit comfortably under 8 MB byte cap to isolate sigops DoS check"
    );

    let err = chain.submit_block(&attack_block, now).unwrap_err();
    assert!(
        matches!(
            err,
            ConsensusError::BlockSigopsExceeded { actual, max }
                if actual == expected_sigops && max == MAX_BLOCK_SIGOPS
        ),
        "expected static BlockSigopsExceeded({expected_sigops} > {MAX_BLOCK_SIGOPS}), got {err:?}"
    );
}

#[test]
fn fuzz_compact_bits_and_asert_difficulty_invariants() {
    let mut rng = Rng(0x2026_1229_a5e7_0001);

    // 1. Explicit adversarial compact bits must fail cleanly without panic
    for bad_bits in [0u32, 0x01_000000, 0x30_800000, 0x31_010000, u32::MAX] {
        assert!(compact_to_target(bad_bits).is_err());
    }

    // 2. Fuzz 5,000 arbitrary compact bit encodings (round-trip & positive work)
    for _ in 0..5_000 {
        let bits = rng.next_u64() as u32;
        if let Ok(target) = compact_to_target(bits) {
            let recompact = target_to_compact(target);
            let target2 = compact_to_target(recompact).expect("re-compacted target must be valid");
            assert_eq!(target, target2);
            let work = block_work(bits).expect("valid target must yield positive work");
            assert!(work > U384::ZERO);
        }
    }

    // 3. Fuzz 3,000 ASERT evaluations across mainnet/testnet/devnet targets (including 0x30_*)
    let anchor_parent_time = 1_767_000_000u64;
    let devnet_max_bits = ChainParams::devnet().max_target_bits;
    let devnet_max_target = compact_to_target(devnet_max_bits).unwrap();
    let testnet_max_bits = ChainParams::testnet().max_target_bits;
    let testnet_max_target = compact_to_target(testnet_max_bits).unwrap();
    let mainnet_max_bits = ChainParams::mainnet().max_target_bits;
    let mainnet_max_target = compact_to_target(mainnet_max_bits).unwrap();

    for i in 0..3_000u64 {
        let (anchor_bits, max_bits, max_target) = if i % 4 == 0 {
            (devnet_max_bits, devnet_max_bits, devnet_max_target)
        } else if i % 4 == 1 {
            (testnet_max_bits, testnet_max_bits, testnet_max_target)
        } else {
            let exp = 0x10u32 + (rng.next_u64() % 0x20) as u32;
            let mant = 0x01_0000u32 + (rng.next_u64() % 0x0e_ffff) as u32;
            (
                ((exp << 24) | mant).min(mainnet_max_bits),
                mainnet_max_bits,
                mainnet_max_target,
            )
        };

        let anchor_height = rng.next_u64() % 1_000_000;
        let eval_height = if i % 100 == 0 {
            u64::MAX
        } else {
            anchor_height.saturating_add(rng.next_u64() % 500_000)
        };
        let eval_time = match i % 100 {
            1 => 0,
            2 => u64::MAX,
            _ => {
                let time_offset = (rng.next_u64() % 400_000_000) as i64 - 50_000_000;
                (anchor_parent_time as i128 + time_offset as i128).max(0) as u64
            }
        };

        let next_bits = calculate_asert_bits(AsertParams {
            anchor_bits,
            anchor_height,
            anchor_parent_time,
            eval_height,
            eval_time,
            target_spacing_secs: 600,
            half_life_secs: 172_800,
            max_target_bits: max_bits,
        })
        .expect("all valid ASERT parameter sets must produce a difficulty target");

        let next_target = compact_to_target(next_bits).expect("ASERT output must be valid");
        assert!(
            next_target <= max_target,
            "ASERT target must never exceed max_target_bits ceiling"
        );
        assert!(next_target > U384::ZERO);
    }
}
