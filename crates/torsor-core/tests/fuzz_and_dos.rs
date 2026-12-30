use std::collections::HashMap;

use torsor_core::script::{
    OP_CHECKLOCKTIMEVERIFY, OP_CHECKMLDSA, OP_CHECKSLHDSA, OP_DROP, OP_DUP, OP_EQUAL,
    OP_EQUALVERIFY, OP_SHA3_384, OP_TRUE,
};
use torsor_core::{
    BLOCK_HEADER_LEN, Block, BlockHeader, CoreError, LOCKTIME_TIMESTAMP_THRESHOLD, MAX_SCRIPT_OPS,
    Mempool, MempoolConfig, OutPoint, QBITS_PER_TORS, ScriptBuilder, ScriptExecContext,
    SighashProvider, SignInputParams, TX_VERSION_V1, Transaction, TxIn, TxOut, TxVerifyContext,
    TxWitness, UtxoEntry, count_script_sigops, execute_p2mr_script, script_commitment,
};
use torsor_crypto::{Hash384, MLDSA65_SEED_LEN, MlDsa65SecretKey, Network, SigHashType, sha3_384};

/// Fast deterministic PRNG (`SplitMix64`) for reproducible zero-dependency fuzzing.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn fill_bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let v = self.next_u64().to_le_bytes();
            let take = (len - out.len()).min(8);
            out.extend_from_slice(&v[..take]);
        }
        out
    }
}

struct DummySighash;
impl SighashProvider for DummySighash {
    fn sighash(&self, _sighash_type: SigHashType) -> torsor_core::Result<Hash384> {
        Ok(sha3_384(b"fuzz-sighash"))
    }
}

#[test]
fn fuzz_transaction_and_block_deserialization_never_panics() {
    let mut rng = Rng::new(0x51a7_2026_b700_0001u64);

    // 1. Seed a real canonical transaction to apply bit-flips and truncations.
    let (pk, sk) = MlDsa65SecretKey::from_seed(&[0x42u8; MLDSA65_SEED_LEN]);
    let redeem = ScriptBuilder::p2mldsa65(&pk);
    let script_hash = script_commitment(&redeem);
    let tx = Transaction {
        version: TX_VERSION_V1,
        inputs: vec![TxIn {
            prevout: OutPoint::new(sha3_384(b"seed-utxo"), 0),
            sequence: 0xffff_fffe,
        }],
        outputs: vec![TxOut {
            value: 10 * QBITS_PER_TORS,
            script_hash,
        }],
        witnesses: vec![TxWitness::default()],
        lock_time: 10,
    }
    .with_mldsa65_signature(
        &pk,
        &sk,
        SignInputParams {
            input_index: 0,
            redeem_script: redeem,
            spent_value: 11 * QBITS_PER_TORS,
            sighash_type: SigHashType::All,
            network: Network::Devnet,
        },
    )
    .unwrap();
    let valid_tx_bytes = tx.serialize_with_witness();

    // 2. 6,000 random + pathological length-prefixed buffers (including Block tx_count offset 168)
    for i in 0..6_000u64 {
        let len = match i % 10 {
            0 => 0,
            1 => (rng.next_u64() % 16) as usize,
            2 => (rng.next_u64() % 256) as usize,
            _ => (rng.next_u64() % 1_024) as usize,
        };
        let mut buf = rng.fill_bytes(len);
        if i % 7 == 0 && buf.len() >= 13 {
            buf[4] = 0xff;
            buf[5..13].copy_from_slice(&u64::MAX.to_le_bytes());
        }
        if i % 11 == 0 && buf.len() >= BLOCK_HEADER_LEN + 9 {
            buf[BLOCK_HEADER_LEN] = 0xff;
            buf[BLOCK_HEADER_LEN + 1..BLOCK_HEADER_LEN + 9]
                .copy_from_slice(&u64::MAX.to_le_bytes());
        }
        let _ = Transaction::deserialize_with_witness(&buf);
        let _ = BlockHeader::deserialize_canonical(&buf);
        let _ = Block::deserialize_canonical(&buf);
    }

    // 3. 2,000 bit-flips and truncations of a valid serialized transaction (canonical round-trip!)
    for i in 0..2_000usize {
        if i % 3 == 0 {
            let cut = (rng.next_u64() as usize) % valid_tx_bytes.len();
            assert!(Transaction::deserialize_with_witness(&valid_tx_bytes[..cut]).is_err());
        } else {
            let mut mutated = valid_tx_bytes.clone();
            let pos = (rng.next_u64() as usize) % mutated.len();
            let bit = 1u8 << (rng.next_u64() % 8);
            mutated[pos] ^= bit;
            if let Ok(decoded) = Transaction::deserialize_with_witness(&mutated) {
                let reencoded = decoded.serialize_with_witness();
                assert_eq!(
                    reencoded, mutated,
                    "accepted serialization must be strictly canonical"
                );
                let decoded2 = Transaction::deserialize_with_witness(&reencoded)
                    .expect("re-encoded tx must always parse");
                assert_eq!(decoded, decoded2);
            }
        }
    }
}

#[test]
fn fuzz_script_vm_never_panics_and_enforces_dos_caps() {
    let mut rng = Rng::new(0xdead_beef_cafe_1925);

    let run_script = |script: &[u8], witness: &[Vec<u8>], tx_lock: u64, seq: u32| {
        let ctx = ScriptExecContext {
            expected_script_hash: script_commitment(script),
            redeem_script: script,
            initial_stack: witness,
            tx_lock_time: tx_lock,
            input_sequence: seq,
            network: Network::Devnet,
        };
        execute_p2mr_script(&ctx, &DummySighash)
    };

    // 1. Targeted DoS bomb: OP_DUP loop exceeding MAX_TOTAL_STACK_BYTES (65,536 B) within MAX_SCRIPT_SIZE
    let big_push = vec![0xaa; 9_000];
    let mut dup_script = ScriptBuilder::new().push_data(&big_push).unwrap();
    for _ in 0..8 {
        dup_script = dup_script.push_opcode(OP_DUP);
    }
    let dup_bytes = dup_script.build();
    let err = run_script(&dup_bytes, &[], 100, 0).unwrap_err();
    assert!(
        matches!(err, CoreError::ScriptBudgetExceeded(_)),
        "expected stack memory budget violation, got {err:?}"
    );

    // 2. Targeted DoS bomb: OP_SHA3_384 hashing bomb exceeding MAX_SCRIPT_HASH_BYTES (32,768 B)
    let hash_chunk = vec![0xbb; 8_000];
    let mut hash_script = ScriptBuilder::new().push_data(&hash_chunk).unwrap();
    for _ in 0..5 {
        hash_script = hash_script
            .push_opcode(OP_DUP)
            .push_opcode(OP_SHA3_384)
            .push_opcode(OP_DROP);
    }
    hash_script = hash_script.push_opcode(OP_DROP).push_opcode(OP_TRUE);
    let hash_bytes = hash_script.build();
    let err = run_script(&hash_bytes, &[], 100, 0).unwrap_err();
    assert!(
        matches!(err, CoreError::ScriptBudgetExceeded(_)),
        "expected script hash byte budget violation, got {err:?}"
    );

    // 3. Targeted DoS bomb: exceeding MAX_SCRIPT_OPS
    let mut op_script = vec![OP_TRUE];
    for _ in 0..(MAX_SCRIPT_OPS + 5) {
        op_script.push(OP_DUP);
        op_script.push(OP_DROP);
    }
    let err = run_script(&op_script, &[], 100, 0).unwrap_err();
    assert!(matches!(err, CoreError::ScriptBudgetExceeded(_)));

    // 4. CLTV boundary edge cases: height domain, timestamp domain, cross-domain, and final sequence
    let cltv_100 = ScriptBuilder::new()
        .push_u64(100)
        .push_opcode(OP_CHECKLOCKTIMEVERIFY)
        .push_opcode(OP_DROP)
        .push_opcode(OP_TRUE)
        .build();
    assert!(matches!(
        run_script(&cltv_100, &[], 100, u32::MAX),
        Err(CoreError::NonFinalSequenceRequired)
    ));
    assert!(matches!(
        run_script(&cltv_100, &[], LOCKTIME_TIMESTAMP_THRESHOLD, 0),
        Err(CoreError::TimelockTypeMismatch)
    ));
    assert!(run_script(&cltv_100, &[], 100, 0).is_ok());

    for lock_val in [
        0u64,
        100,
        LOCKTIME_TIMESTAMP_THRESHOLD - 1,
        LOCKTIME_TIMESTAMP_THRESHOLD,
        u64::MAX,
    ] {
        let cltv_script = ScriptBuilder::new()
            .push_u64(lock_val)
            .push_opcode(OP_CHECKLOCKTIMEVERIFY)
            .push_opcode(OP_DROP)
            .push_opcode(OP_TRUE)
            .build();
        let res = run_script(&cltv_script, &[], 100, 0);
        if lock_val <= 100 {
            assert!(res.is_ok(), "CLTV <= tx_lock_time must pass");
        } else {
            assert!(
                res.is_err(),
                "CLTV > tx_lock_time or cross-domain must fail"
            );
        }
    }

    // 5. 4,000 random opcode/witness fuzz inputs + cross-check with static count_script_sigops
    let op_palette = [
        0x00,
        0x01,
        0x4c,
        0x4d,
        OP_TRUE,
        OP_DROP,
        OP_DUP,
        OP_EQUAL,
        OP_EQUALVERIFY,
        OP_SHA3_384,
        OP_CHECKMLDSA,
        OP_CHECKSLHDSA,
        OP_CHECKLOCKTIMEVERIFY,
        0xff,
    ];
    for i in 0..4_000usize {
        let script_len = (rng.next_u64() % 128) as usize;
        let script = if i % 2 == 0 {
            rng.fill_bytes(script_len)
        } else {
            (0..script_len)
                .map(|_| op_palette[(rng.next_u64() as usize) % op_palette.len()])
                .collect()
        };
        let static_res = count_script_sigops(&script);
        let stack_depth = (rng.next_u64() % 4) as usize;
        let witness: Vec<Vec<u8>> = (0..stack_depth)
            .map(|_| {
                let item_len = (rng.next_u64() % 64) as usize;
                rng.fill_bytes(item_len)
            })
            .collect();
        let exec_res = run_script(&script, &witness, 100, 0);
        if let Ok(exec_sigops) = exec_res {
            assert_eq!(
                *static_res
                    .as_ref()
                    .expect("valid executed script must pass static sigops"),
                exec_sigops,
                "static and dynamic sigops must match"
            );
        } else if static_res.is_err() {
            // Statically invalid script properly failed execution.
        }
    }
}

#[test]
fn mempool_spam_flood_evicts_low_fee_txs_and_caps_memory() {
    let (pk, sk) = MlDsa65SecretKey::from_seed(&[0x77u8; MLDSA65_SEED_LEN]);
    let redeem = ScriptBuilder::p2mldsa65(&pk);
    let script_hash = script_commitment(&redeem);

    // Tight mempool ceiling: ~3 ML-DSA-65 txs (~5.4 KB each -> cap 20 KB)
    let mut mempool = Mempool::new(MempoolConfig {
        max_bytes: 20_000,
        min_fee_per_kw: 1_000,
        max_ancestors: 4,
        coinbase_maturity: 5,
    });

    let mut utxos = HashMap::new();
    let ctx = TxVerifyContext {
        network: Network::Devnet,
        current_height: 20,
        block_mtp: 1_767_000_000,
        coinbase_maturity: 5,
    };

    let mut all_txids = Vec::with_capacity(12);
    for i in 0..12u64 {
        let op = OutPoint::new(sha3_384(&i.to_le_bytes()), 0);
        let input_val = 10 * QBITS_PER_TORS;
        let fee = 10_000 * (i + 1);
        utxos.insert(
            op,
            UtxoEntry {
                output: TxOut {
                    value: input_val,
                    script_hash,
                },
                height: 1,
                is_coinbase: false,
            },
        );
        let tx = Transaction {
            version: TX_VERSION_V1,
            inputs: vec![TxIn {
                prevout: op,
                sequence: 0xffff_ffff,
            }],
            outputs: vec![TxOut {
                value: input_val - fee,
                script_hash,
            }],
            witnesses: vec![TxWitness::default()],
            lock_time: 0,
        }
        .with_mldsa65_signature(
            &pk,
            &sk,
            SignInputParams {
                input_index: 0,
                redeem_script: redeem.clone(),
                spent_value: input_val,
                sighash_type: SigHashType::All,
                network: Network::Devnet,
            },
        )
        .unwrap();
        let txid = tx.txid();
        mempool
            .insert(tx, ctx, |outpoint| Ok(utxos.get(outpoint).cloned()))
            .expect("higher-fee tx must be admitted and evict lowest-fee spam");
        assert!(
            mempool.total_bytes() <= 20_000,
            "mempool exceeded max_bytes under spam flood: {}",
            mempool.total_bytes()
        );
        all_txids.push(txid);
    }

    assert_eq!(mempool.len(), 3, "mempool must hold exact 3 surviving txs");
    for low in &all_txids[0..9] {
        assert!(
            mempool.get(low).is_none(),
            "lower-fee spam tx must have been evicted"
        );
    }
    for hi in &all_txids[9..12] {
        assert!(
            mempool.get(hi).is_some(),
            "highest-fee tx must survive spam flood eviction"
        );
    }

    // Post-saturation low-fee spam MUST be rejected with MempoolFull without evicting survivors
    let spam_op = OutPoint::new(sha3_384(b"post-sat-spam"), 0);
    utxos.insert(
        spam_op,
        UtxoEntry {
            output: TxOut {
                value: 10 * QBITS_PER_TORS,
                script_hash,
            },
            height: 1,
            is_coinbase: false,
        },
    );
    let low_spam = Transaction {
        version: TX_VERSION_V1,
        inputs: vec![TxIn {
            prevout: spam_op,
            sequence: 0xffff_ffff,
        }],
        outputs: vec![TxOut {
            value: 10 * QBITS_PER_TORS - 10_000,
            script_hash,
        }],
        witnesses: vec![TxWitness::default()],
        lock_time: 0,
    }
    .with_mldsa65_signature(
        &pk,
        &sk,
        SignInputParams {
            input_index: 0,
            redeem_script: redeem,
            spent_value: 10 * QBITS_PER_TORS,
            sighash_type: SigHashType::All,
            network: Network::Devnet,
        },
    )
    .unwrap();
    let spam_err = mempool
        .insert(low_spam, ctx, |outpoint| Ok(utxos.get(outpoint).cloned()))
        .unwrap_err();
    assert!(matches!(spam_err, CoreError::MempoolFull));
    assert_eq!(mempool.len(), 3);
}
