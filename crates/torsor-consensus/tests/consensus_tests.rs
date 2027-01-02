use tempfile::tempdir;
use torsor_consensus::{
    AsertParams, BlockAcceptStatus, ChainParams, ChainState, ConsensusError, U384, block_work,
    calculate_asert_bits, compact_to_target, hash_meets_target, target_to_compact,
};
use torsor_core::{
    BLOCK_VERSION_V1, Block, BlockHeader, CoreError, MAX_MONEY, OutPoint, QBITS_PER_TORS,
    ScriptBuilder, SignInputParams, TX_VERSION_V1, Transaction, TxIn, TxOut, TxWitness,
    script_commitment,
};
use torsor_crypto::{
    DerivationPath, MasterSeed, Network, SigHashType, SlhDsa192sSecretKey, sha3_384,
};

#[test]
fn bitcoin_emission_schedule_caps_strictly_below_21m_tors() {
    let params = ChainParams::mainnet();
    assert_eq!(params.block_subsidy(0), 50 * QBITS_PER_TORS);
    assert_eq!(params.block_subsidy(209_999), 50 * QBITS_PER_TORS);
    assert_eq!(params.block_subsidy(210_000), 25 * QBITS_PER_TORS);
    assert_eq!(params.block_subsidy(420_000), 12_5000_0000);

    let mut total_supply: u64 = 0;
    for halving in 0..40u64 {
        let subsidy = params.block_subsidy(halving * params.halving_interval);
        total_supply = total_supply.saturating_add(subsidy * params.halving_interval);
    }
    assert!(total_supply <= MAX_MONEY);
    assert_eq!(total_supply, 2_099_999_997_690_000);
}

#[test]
fn mainnet_genesis_uses_precomputed_anti_instamine_constants() {
    use torsor_consensus::{
        MAINNET_GENESIS_HASH_HEX, MAINNET_GENESIS_NONCE, MAINNET_GENESIS_TIMESTAMP,
        MAINNET_INITIAL_BITS, MAINNET_MAX_TARGET_BITS,
    };

    let params = ChainParams::mainnet();
    let hdr = params.genesis_block.header;
    assert_eq!(hdr.timestamp, MAINNET_GENESIS_TIMESTAMP);
    assert_eq!(hdr.bits, MAINNET_INITIAL_BITS);
    assert_eq!(hdr.nonce, MAINNET_GENESIS_NONCE);
    assert_eq!(params.max_target_bits, MAINNET_MAX_TARGET_BITS);
    assert_eq!(hdr.block_hash().to_hex(), MAINNET_GENESIS_HASH_HEX);
    assert!(hash_meets_target(&hdr.block_hash(), hdr.bits).unwrap());
    assert!(
        compact_to_target(MAINNET_INITIAL_BITS).unwrap()
            < compact_to_target(MAINNET_MAX_TARGET_BITS).unwrap(),
        "initial Mainnet launch difficulty must be strictly tighter than emergency floor"
    );

    // Exercise Mainnet ASERT across fast burst, +1 half-life slow, and +6 half-life floor clamp.
    let anchor_parent_time = hdr.timestamp - params.target_spacing_secs;
    let anchor_target = compact_to_target(MAINNET_INITIAL_BITS).unwrap();
    let fast_bits = calculate_asert_bits(AsertParams {
        anchor_bits: MAINNET_INITIAL_BITS,
        anchor_height: 0,
        anchor_parent_time,
        eval_height: 100,
        eval_time: hdr.timestamp + 100,
        target_spacing_secs: params.target_spacing_secs as i64,
        half_life_secs: params.asert_half_life_secs,
        max_target_bits: MAINNET_MAX_TARGET_BITS,
    })
    .unwrap();
    assert!(compact_to_target(fast_bits).unwrap() < anchor_target);

    let slow_1hl = calculate_asert_bits(AsertParams {
        anchor_bits: MAINNET_INITIAL_BITS,
        anchor_height: 0,
        anchor_parent_time,
        eval_height: 1,
        eval_time: hdr.timestamp
            + params.target_spacing_secs
            + (params.asert_half_life_secs as u64),
        target_spacing_secs: params.target_spacing_secs as i64,
        half_life_secs: params.asert_half_life_secs,
        max_target_bits: MAINNET_MAX_TARGET_BITS,
    })
    .unwrap();
    assert!(compact_to_target(slow_1hl).unwrap() > anchor_target);
    assert!(
        compact_to_target(slow_1hl).unwrap() < compact_to_target(MAINNET_MAX_TARGET_BITS).unwrap()
    );

    let clamped_floor = calculate_asert_bits(AsertParams {
        anchor_bits: MAINNET_INITIAL_BITS,
        anchor_height: 0,
        anchor_parent_time,
        eval_height: 1,
        eval_time: hdr.timestamp
            + params.target_spacing_secs
            + 6 * (params.asert_half_life_secs as u64),
        target_spacing_secs: params.target_spacing_secs as i64,
        half_life_secs: params.asert_half_life_secs,
        max_target_bits: MAINNET_MAX_TARGET_BITS,
    })
    .unwrap();
    assert_eq!(clamped_floor, MAINNET_MAX_TARGET_BITS);
}

#[test]
fn asert_448bit_does_not_saturate_on_mainnet_testnet_or_devnet_genesis_bits() {
    // Regression test for CRITICAL #1: steady on-time blocks MUST preserve exact genesis bits
    // on ALL three networks (previously 383/380/372-bit targets saturated U384::MAX!).
    for params in [
        ChainParams::mainnet(),
        ChainParams::testnet(),
        ChainParams::devnet(),
    ] {
        let g = params.genesis_block.header;
        let anchor_parent_time = g.timestamp - params.target_spacing_secs;
        let on_time_bits = calculate_asert_bits(AsertParams {
            anchor_bits: g.bits,
            anchor_height: 0,
            anchor_parent_time,
            eval_height: 1,
            eval_time: g.timestamp + params.target_spacing_secs,
            target_spacing_secs: params.target_spacing_secs as i64,
            half_life_secs: params.asert_half_life_secs,
            max_target_bits: params.max_target_bits,
        })
        .unwrap();
        assert_eq!(
            on_time_bits, g.bits,
            "on-time block 2 must keep exact anchor bits on {:?}",
            params.network
        );
    }
}

#[test]
fn u384_compact_bits_and_asert_adjust_monotonically() {
    let max_bits = 0x30_0fffff;
    let anchor_bits = 0x2e_0fffff;
    let anchor_target = compact_to_target(anchor_bits).unwrap();
    assert_eq!(target_to_compact(anchor_target), anchor_bits);
    assert!(block_work(anchor_bits).unwrap() > block_work(max_bits).unwrap());

    assert!(compact_to_target(0x30_800000).is_err());
    assert!(compact_to_target(0x31_0fffff).is_err());
    assert!(compact_to_target(0).is_err());

    let anchor_parent_time = 1_767_000_000u64;
    let target_spacing = 600i64;
    let half_life = 172_800i64;

    // Invalid half_life / target_spacing must return error, never panic
    assert!(
        calculate_asert_bits(AsertParams {
            anchor_bits,
            anchor_height: 0,
            anchor_parent_time,
            eval_height: 1,
            eval_time: anchor_parent_time + 1200,
            target_spacing_secs: 600,
            half_life_secs: 0,
            max_target_bits: max_bits,
        })
        .is_err()
    );

    // Steady block arrival: 10 blocks in 6000s -> identical bits
    let steady = calculate_asert_bits(AsertParams {
        anchor_bits,
        anchor_height: 0,
        anchor_parent_time,
        eval_height: 9,
        eval_time: anchor_parent_time + 6_000,
        target_spacing_secs: target_spacing,
        half_life_secs: half_life,
        max_target_bits: max_bits,
    })
    .unwrap();
    assert_eq!(steady, anchor_bits);

    // Faster blocks -> tighter target
    let fast = calculate_asert_bits(AsertParams {
        anchor_bits,
        anchor_height: 0,
        anchor_parent_time,
        eval_height: 9,
        eval_time: anchor_parent_time + 1_000,
        target_spacing_secs: target_spacing,
        half_life_secs: half_life,
        max_target_bits: max_bits,
    })
    .unwrap();
    assert!(compact_to_target(fast).unwrap() < anchor_target);

    // Slower by 1 full half-life -> target roughly doubles
    let slow = calculate_asert_bits(AsertParams {
        anchor_bits,
        anchor_height: 0,
        anchor_parent_time,
        eval_height: 9,
        eval_time: anchor_parent_time + 6_000 + (half_life as u64),
        target_spacing_secs: target_spacing,
        half_life_secs: half_life,
        max_target_bits: max_bits,
    })
    .unwrap();
    let slow_target = compact_to_target(slow).unwrap();
    let expected_double = anchor_target.saturating_mul_u64(2);
    let diff = if slow_target >= expected_double {
        slow_target.checked_sub(expected_double).unwrap()
    } else {
        expected_double.checked_sub(slow_target).unwrap()
    };
    assert!(diff < (anchor_target >> 8));

    // Extreme delay clamps strictly to max_target_bits
    let clamped = calculate_asert_bits(AsertParams {
        anchor_bits,
        anchor_height: 0,
        anchor_parent_time,
        eval_height: 9,
        eval_time: anchor_parent_time + 10_000_000,
        target_spacing_secs: target_spacing,
        half_life_secs: half_life,
        max_target_bits: max_bits,
    })
    .unwrap();
    assert_eq!(clamped, max_bits);
    assert!(U384::ONE > U384::ZERO);
}

#[test]
fn devnet_mine_spend_mldsa_and_slhdsa_maturity_reorg_and_pruning() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("chain.redb");
    let params = ChainParams::devnet();
    let chain = ChainState::open(&db_path, params.clone()).unwrap();
    drop(chain);

    // Opening the same DB with a different network must fail with GenesisMismatch
    assert!(matches!(
        ChainState::open(&db_path, ChainParams::testnet()),
        Err(ConsensusError::GenesisMismatch { .. })
    ));

    let chain = ChainState::open(&db_path, params.clone()).unwrap();

    let master = MasterSeed::from_bytes([0x22u8; 32]);
    let (miner_pk, miner_sk) = master
        .derive_mldsa65_keypair(DerivationPath::new(Network::Devnet, 0, 0, 0))
        .unwrap();
    let miner_redeem = ScriptBuilder::p2mldsa65(&miner_pk);
    let miner_hash = script_commitment(&miner_redeem);

    let (vault_pk, vault_sk) = SlhDsa192sSecretKey::from_seed(&[0x77u8; 72]);
    let vault_redeem = ScriptBuilder::p2slhdsa192s(&vault_pk);
    let vault_hash = script_commitment(&vault_redeem);

    let (bob_pk, _bob_sk) = master
        .derive_mldsa65_keypair(DerivationPath::new(Network::Devnet, 0, 0, 1))
        .unwrap();
    let bob_hash = script_commitment(&ScriptBuilder::p2mldsa65(&bob_pk));

    let mut now = params.genesis_block.header.timestamp + 60;

    // Mine block 1 paying coinbase to miner
    let b1 = chain.mine_next_block(miner_hash, vec![], now).unwrap();
    let b1_cb_txid = b1.transactions[0].txid();
    assert!(matches!(
        chain.submit_block(&b1, now).unwrap(),
        BlockAcceptStatus::ExtendedTip { height: 1, .. }
    ));

    // Spending coinbase from height 1 at height 2 (< maturity=5) MUST fail
    let spend_cb = Transaction {
        version: TX_VERSION_V1,
        inputs: vec![TxIn {
            prevout: OutPoint::new(b1_cb_txid, 0),
            sequence: 0xffff_ffff,
        }],
        outputs: vec![TxOut {
            value: 49 * QBITS_PER_TORS,
            script_hash: vault_hash,
        }],
        witnesses: vec![TxWitness::default()],
        lock_time: 0,
    }
    .with_mldsa65_signature(
        &miner_pk,
        &miner_sk,
        SignInputParams {
            input_index: 0,
            redeem_script: miner_redeem.clone(),
            spent_value: 50 * QBITS_PER_TORS,
            sighash_type: SigHashType::All,
            network: Network::Devnet,
        },
    )
    .unwrap();

    let bad_b2 = mine_custom_block(
        &chain,
        b1.block_hash(),
        2,
        miner_hash,
        vec![spend_cb.clone()],
        now + 60,
        QBITS_PER_TORS,
    );
    assert!(matches!(
        chain.submit_block(&bad_b2, now + 60),
        Err(ConsensusError::Core(CoreError::ImmatureCoinbase { .. }))
    ));

    // Mine blocks 2..=5 so height-1 coinbase matures at height 6
    for _ in 2..=5 {
        now += 60;
        let blk = chain.mine_next_block(miner_hash, vec![], now).unwrap();
        chain.submit_block(&blk, now).unwrap();
    }
    let (fork_anchor_hash, fork_anchor_height, _) = chain.tip_info().unwrap();
    assert_eq!(fork_anchor_height, 5);

    // Block 6 (Branch A): INTRA-BLOCK parent -> child chain (ML-DSA -> SLH-DSA vault -> Bob)!
    // This explicitly tests CRITICAL #2: unwinding this block on reorg MUST NOT resurrect vault_op!
    let vault_txid = spend_cb.txid();
    let vault_op = OutPoint::new(vault_txid, 0);
    let spend_vault_tx = Transaction {
        version: TX_VERSION_V1,
        inputs: vec![TxIn {
            prevout: vault_op,
            sequence: 0xffff_ffff,
        }],
        outputs: vec![TxOut {
            value: 48 * QBITS_PER_TORS,
            script_hash: bob_hash,
        }],
        witnesses: vec![TxWitness::default()],
        lock_time: 0,
    }
    .with_slhdsa192s_signature(
        &vault_pk,
        &vault_sk,
        SignInputParams {
            input_index: 0,
            redeem_script: vault_redeem,
            spent_value: 49 * QBITS_PER_TORS,
            sighash_type: SigHashType::All,
            network: Network::Devnet,
        },
    )
    .unwrap();
    let bob_a_op = OutPoint::new(spend_vault_tx.txid(), 0);

    now += 60;
    let b6_a = chain
        .mine_next_block(miner_hash, vec![spend_cb, spend_vault_tx], now)
        .unwrap();
    assert_eq!(b6_a.transactions.len(), 3);
    assert_eq!(b6_a.transactions[0].outputs[0].value, 52 * QBITS_PER_TORS); // 50 subsidy + 2 fees
    chain.submit_block(&b6_a, now).unwrap();
    assert!(chain.store().get_utxo(&bob_a_op).unwrap().is_some());
    assert!(chain.store().get_utxo(&vault_op).unwrap().is_none());

    // Competing Branch B (2 blocks: 6B, 7B) triggers REORG unwinding intra-block parent->child block 6A!
    let alt_spend = Transaction {
        version: TX_VERSION_V1,
        inputs: vec![TxIn {
            prevout: OutPoint::new(b1_cb_txid, 0),
            sequence: 0xffff_ffff,
        }],
        outputs: vec![TxOut {
            value: 49 * QBITS_PER_TORS,
            script_hash: bob_hash,
        }],
        witnesses: vec![TxWitness::default()],
        lock_time: 0,
    }
    .with_mldsa65_signature(
        &miner_pk,
        &miner_sk,
        SignInputParams {
            input_index: 0,
            redeem_script: miner_redeem,
            spent_value: 50 * QBITS_PER_TORS,
            sighash_type: SigHashType::All,
            network: Network::Devnet,
        },
    )
    .unwrap();
    let bob_b_op = OutPoint::new(alt_spend.txid(), 0);

    let b6_b = mine_custom_block(
        &chain,
        fork_anchor_hash,
        6,
        bob_hash,
        vec![alt_spend],
        now + 10,
        QBITS_PER_TORS,
    );
    assert!(matches!(
        chain.submit_block(&b6_b, now + 10).unwrap(),
        BlockAcceptStatus::StoredSideBranch { height: 6, .. }
    ));

    let b7_b = mine_custom_block(&chain, b6_b.block_hash(), 7, bob_hash, vec![], now + 70, 0);
    let status = chain.submit_block(&b7_b, now + 70).unwrap();
    assert!(matches!(
        status,
        BlockAcceptStatus::Reorganized {
            new_height: 7,
            reorg_depth: 1,
            ..
        }
    ));

    // CRITICAL #2 check: neither bob_a_op NOR intermediate vault_op may exist after reorg!
    assert!(chain.store().get_utxo(&bob_a_op).unwrap().is_none());
    assert!(
        chain.store().get_utxo(&vault_op).unwrap().is_none(),
        "intra-block intermediate output MUST NOT resurrect on reorg unwind!"
    );
    assert!(chain.store().get_utxo(&bob_b_op).unwrap().is_some());

    // Prune blocks keeping only the last 3 heights (5, 6, 7); 1..=4 + stale side blocks below cutoff pruned
    let pruned = chain.store().prune_blocks(3).unwrap();
    assert!(pruned >= 4);
    assert!(chain.store().get_block(&b1.block_hash()).unwrap().is_none());
    assert!(
        chain
            .store()
            .get_header(&b1.block_hash())
            .unwrap()
            .unwrap()
            .pruned
    );
    assert!(chain.store().get_utxo(&bob_b_op).unwrap().is_some());
}

#[test]
fn excessive_coinbase_reward_and_invalid_heavier_fork_are_rejected() {
    let dir = tempdir().unwrap();
    let params = ChainParams::devnet();
    let chain = ChainState::open(dir.path().join("chain.redb"), params.clone()).unwrap();
    let (genesis_hash, _, _) = chain.tip_info().unwrap();
    let now = params.genesis_block.header.timestamp + 60;

    // 1. Greedy coinbase rejected
    let bad = mine_custom_block(
        &chain,
        genesis_hash,
        1,
        sha3_384(b"greedy-miner"),
        vec![],
        now,
        1,
    );
    assert!(matches!(
        chain.submit_block(&bad, now),
        Err(ConsensusError::ExcessiveCoinbaseReward { .. })
    ));

    // 2. Honest block 1 extends tip
    let b1 = chain
        .mine_next_block(sha3_384(b"honest-miner"), vec![], now)
        .unwrap();
    chain.submit_block(&b1, now).unwrap();

    // 3. Heavier competing fork with missing UTXO must fail & mark invalid without corrupting main chain
    let fork_b1 = mine_custom_block(
        &chain,
        genesis_hash,
        1,
        sha3_384(b"attacker"),
        vec![],
        now + 1,
        0,
    );
    chain.submit_block(&fork_b1, now + 1).unwrap();

    let bogus_tx = Transaction {
        version: TX_VERSION_V1,
        inputs: vec![TxIn {
            prevout: OutPoint::new(sha3_384(b"does-not-exist"), 0),
            sequence: 0,
        }],
        outputs: vec![TxOut {
            value: QBITS_PER_TORS,
            script_hash: sha3_384(b"stolen"),
        }],
        witnesses: vec![TxWitness::default()],
        lock_time: 0,
    };
    let fork_b2_invalid = mine_custom_block(
        &chain,
        fork_b1.block_hash(),
        2,
        sha3_384(b"attacker"),
        vec![bogus_tx],
        now + 61,
        0,
    );
    assert!(matches!(
        chain.submit_block(&fork_b2_invalid, now + 61),
        Err(ConsensusError::Core(CoreError::MissingUtxo))
    ));
    // Re-submitting or extending the marked invalid block is rejected immediately
    assert!(matches!(
        chain.submit_block(&fork_b2_invalid, now + 61),
        Err(ConsensusError::InvalidAncestor(_))
    ));

    let (tip_hash, tip_height, _) = chain.tip_info().unwrap();
    assert_eq!(tip_height, 1);
    assert_eq!(tip_hash, b1.block_hash());
}

#[test]
fn utxo_scan_page_computes_exact_untruncated_totals_when_limited() {
    let dir = tempdir().unwrap();
    let params = ChainParams::devnet(); // coinbase_maturity = 5
    let chain = ChainState::open(dir.path().join("scan_totals.redb"), params.clone()).unwrap();

    let miner = sha3_384(b"scan-totals-miner");
    let mut now = params.genesis_block.header.timestamp + 60;
    for _ in 1..=8 {
        let blk = chain.mine_next_block(miner, vec![], now).unwrap();
        chain.submit_block(&blk, now).unwrap();
        now += 60;
    }

    let (_, tip_h, _) = chain.tip_info().unwrap();
    assert_eq!(tip_h, 8);

    // At height 8 with maturity 5: heights 1, 2, 3 are mature (3 * 50 = 150 TORS),
    // heights 4, 5, 6, 7, 8 are immature (5 * 50 = 250 TORS).
    let mut targets = std::collections::HashSet::new();
    targets.insert(miner);
    let page = chain
        .store()
        .scan_utxos_for_scripts_with_totals(&targets, tip_h, params.coinbase_maturity, 2)
        .unwrap();

    assert!(page.truncated);
    assert_eq!(page.utxos.len(), 2);
    assert_eq!(page.total_utxo_count, 8);
    assert_eq!(page.spendable_qbits, 150 * QBITS_PER_TORS);
    assert_eq!(page.immature_qbits, 250 * QBITS_PER_TORS);

    // Unbounded limit yields identical totals with truncated = false.
    let full = chain
        .store()
        .scan_utxos_for_scripts_with_totals(&targets, tip_h, params.coinbase_maturity, 100)
        .unwrap();
    assert!(!full.truncated);
    assert_eq!(full.utxos.len(), 8);
    assert_eq!(full.total_utxo_count, 8);
    assert_eq!(full.spendable_qbits, 150 * QBITS_PER_TORS);
    assert_eq!(full.immature_qbits, 250 * QBITS_PER_TORS);

    // limit = 0 still computes exact O(1) totals while returning zero concrete UTXOs.
    let zero_lim = chain
        .store()
        .scan_utxos_for_scripts_with_totals(&targets, tip_h, params.coinbase_maturity, 0)
        .unwrap();
    assert!(zero_lim.truncated);
    assert!(zero_lim.utxos.is_empty());
    assert_eq!(zero_lim.total_utxo_count, 8);
    assert_eq!(zero_lim.spendable_qbits, 150 * QBITS_PER_TORS);
    assert_eq!(zero_lim.immature_qbits, 250 * QBITS_PER_TORS);

    // Empty target set returns zeroed page without scanning.
    let empty_targets = std::collections::HashSet::new();
    let empty_page = chain
        .store()
        .scan_utxos_for_scripts_with_totals(&empty_targets, tip_h, params.coinbase_maturity, 10)
        .unwrap();
    assert!(!empty_page.truncated);
    assert_eq!(empty_page.total_utxo_count, 0);
}

fn mine_custom_block(
    chain: &ChainState,
    prev_hash: torsor_crypto::Hash384,
    height: u64,
    coinbase_script_hash: torsor_crypto::Hash384,
    extra_txs: Vec<Transaction>,
    timestamp: u64,
    claimed_fees: u64,
) -> Block {
    let bits = chain.next_difficulty_bits(&prev_hash).unwrap();
    let reward = chain.params().block_subsidy(height) + claimed_fees;
    let mut transactions = vec![Transaction::coinbase(height, reward, coinbase_script_hash)];
    transactions.extend(extra_txs);
    let mut header = BlockHeader {
        version: BLOCK_VERSION_V1,
        prev_block_hash: prev_hash,
        merkle_root: Block::compute_merkle_root(&transactions),
        witness_root: Block::compute_witness_root(&transactions),
        timestamp,
        bits,
        nonce: 0,
    };
    while !hash_meets_target(&header.block_hash(), bits).unwrap() {
        header.nonce = header.nonce.wrapping_add(1);
    }
    Block {
        header,
        transactions,
    }
}
