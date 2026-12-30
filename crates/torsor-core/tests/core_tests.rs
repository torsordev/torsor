use std::collections::HashMap;

use torsor_core::{
    BLOCK_HEADER_LEN, BLOCK_VERSION_V1, Block, BlockHeader, CoreError, MAX_MONEY, Mempool,
    MempoolConfig, OutPoint, QBITS_PER_TORS, SIGOP_COST_MLDSA65, SIGOP_COST_SLHDSA192S,
    ScriptBuilder, SignInputParams, TX_VERSION_V1, Transaction, TxIn, TxOut, TxVerifyContext,
    TxWitness, UtxoEntry, count_script_sigops, script_commitment,
};
use torsor_crypto::{
    Hash384, MlDsa65SecretKey, Network, SigHashType, SlhDsa192sSecretKey, sha3_384,
};

fn verify_ctx(network: Network, current_height: u64) -> TxVerifyContext {
    TxVerifyContext {
        network,
        current_height,
        block_mtp: 1_767_000_000,
        coinbase_maturity: 100,
    }
}

#[test]
fn canonical_tx_serialization_rejects_non_minimal_varints_and_separates_txid_wtxid() {
    let (pk, sk) = MlDsa65SecretKey::from_seed(&[0x07u8; 32]);
    let redeem = ScriptBuilder::p2mldsa65(&pk);
    let script_hash = script_commitment(&redeem);

    let unsigned = Transaction {
        version: TX_VERSION_V1,
        inputs: vec![TxIn {
            prevout: OutPoint::new(sha3_384(b"prev-tx"), 0),
            sequence: 0xffff_ffff,
        }],
        outputs: vec![TxOut {
            value: 49 * QBITS_PER_TORS,
            script_hash,
        }],
        witnesses: vec![TxWitness::default()],
        lock_time: 0,
    };

    let signed = unsigned
        .with_mldsa65_signature(
            &pk,
            &sk,
            SignInputParams {
                input_index: 0,
                redeem_script: redeem,
                spent_value: 50 * QBITS_PER_TORS,
                sighash_type: SigHashType::All,
                network: Network::Devnet,
            },
        )
        .expect("signing must succeed");

    // Non-malleability: txid MUST NOT change when witness is attached; wtxid MUST change.
    assert_eq!(unsigned.txid(), signed.txid());
    assert_ne!(unsigned.wtxid(), signed.wtxid());

    let encoded = signed.serialize_with_witness();
    assert!(encoded.len() > 5_200 && encoded.len() < 6_000);
    let decoded = Transaction::deserialize_with_witness(&encoded).expect("decode must succeed");
    assert_eq!(decoded, signed);

    let mut with_trailing = encoded.clone();
    with_trailing.push(0x00);
    assert!(matches!(
        Transaction::deserialize_with_witness(&with_trailing),
        Err(CoreError::TrailingBytes(1))
    ));

    let mut bad_varint = Vec::new();
    bad_varint.extend_from_slice(&TX_VERSION_V1.to_le_bytes());
    bad_varint.extend_from_slice(&[0xfd, 0x01, 0x00]); // non-minimal encoding of 1
    assert!(matches!(
        Transaction::deserialize_with_witness(&bad_varint),
        Err(CoreError::NonMinimalVarInt)
    ));
}

#[test]
fn mldsa65_and_slhdsa192s_scripts_enforce_bip65_finality_and_cltv() {
    let (m_pk, m_sk) = MlDsa65SecretKey::from_seed(&[0x12u8; 32]);
    let m_redeem = ScriptBuilder::p2mldsa65(&m_pk);
    let m_hash = script_commitment(&m_redeem);
    assert_eq!(count_script_sigops(&m_redeem).unwrap(), SIGOP_COST_MLDSA65);

    let (s_pk, s_sk) = SlhDsa192sSecretKey::from_seed(&[0x34u8; 72]);
    let unlock_height = 500u64;
    let s_redeem = ScriptBuilder::timelocked_p2slhdsa192s(&s_pk, unlock_height);
    let s_hash = script_commitment(&s_redeem);
    assert_eq!(
        count_script_sigops(&s_redeem).unwrap(),
        SIGOP_COST_SLHDSA192S
    );

    let op1 = OutPoint::new(sha3_384(b"coin-1"), 0);
    let op2 = OutPoint::new(sha3_384(b"coin-2"), 0);
    let mut utxos = HashMap::new();
    utxos.insert(
        op1,
        UtxoEntry {
            output: TxOut {
                value: 10 * QBITS_PER_TORS,
                script_hash: m_hash,
            },
            height: 1,
            is_coinbase: false,
        },
    );
    utxos.insert(
        op2,
        UtxoEntry {
            output: TxOut {
                value: 20 * QBITS_PER_TORS,
                script_hash: s_hash,
            },
            height: 1,
            is_coinbase: false,
        },
    );

    let sign_both = |base: Transaction| {
        base.with_mldsa65_signature(
            &m_pk,
            &m_sk,
            SignInputParams {
                input_index: 0,
                redeem_script: m_redeem.clone(),
                spent_value: 10 * QBITS_PER_TORS,
                sighash_type: SigHashType::All,
                network: Network::Mainnet,
            },
        )
        .unwrap()
        .with_slhdsa192s_signature(
            &s_pk,
            &s_sk,
            SignInputParams {
                input_index: 1,
                redeem_script: s_redeem.clone(),
                spent_value: 20 * QBITS_PER_TORS,
                sighash_type: SigHashType::All,
                network: Network::Mainnet,
            },
        )
        .unwrap()
    };

    // 1. CLTV bypass attempt: tx.lock_time == 500 while current_height == 10 MUST fail finality!
    let premature_tx = sign_both(Transaction {
        version: TX_VERSION_V1,
        inputs: vec![
            TxIn {
                prevout: op1,
                sequence: 0,
            },
            TxIn {
                prevout: op2,
                sequence: 0,
            },
        ],
        outputs: vec![TxOut {
            value: 29 * QBITS_PER_TORS,
            script_hash: m_hash,
        }],
        witnesses: vec![TxWitness::default(), TxWitness::default()],
        lock_time: 500,
    });
    assert!(matches!(
        premature_tx.verify_scripts(verify_ctx(Network::Mainnet, 10), |op| Ok(utxos
            .get(op)
            .cloned())),
        Err(CoreError::TransactionNotFinal {
            lock_time: 500,
            current_height: 10,
            ..
        })
    ));

    // 2. CLTV with final sequence (u32::MAX) MUST fail NonFinalSequenceRequired!
    let final_seq_tx = sign_both(Transaction {
        version: TX_VERSION_V1,
        inputs: vec![
            TxIn {
                prevout: op1,
                sequence: u32::MAX,
            },
            TxIn {
                prevout: op2,
                sequence: u32::MAX,
            },
        ],
        outputs: vec![TxOut {
            value: 29 * QBITS_PER_TORS,
            script_hash: m_hash,
        }],
        witnesses: vec![TxWitness::default(), TxWitness::default()],
        lock_time: 500,
    });
    assert!(matches!(
        final_seq_tx.verify_scripts(verify_ctx(Network::Mainnet, 600), |op| Ok(utxos
            .get(op)
            .cloned())),
        Err(CoreError::NonFinalSequenceRequired)
    ));

    // 3. Valid at height >= 500 with non-final sequence!
    let (fee, sigops) = premature_tx
        .verify_scripts(verify_ctx(Network::Mainnet, 600), |op| {
            Ok(utxos.get(op).cloned())
        })
        .expect("ML-DSA-65 + timelocked SLH-DSA-192s must verify once height >= 500");
    assert_eq!(fee, QBITS_PER_TORS);
    assert_eq!(sigops, SIGOP_COST_MLDSA65 + SIGOP_COST_SLHDSA192S);

    // 4. Cross-network replay must fail
    assert!(
        premature_tx
            .verify_scripts(verify_ctx(Network::Testnet, 600), |op| Ok(utxos
                .get(op)
                .cloned()))
            .is_err()
    );
}

#[test]
fn script_vm_blocks_sha3_and_dup_dos_attacks() {
    // Craft a redeem script repeating OP_DUP OP_SHA3_384 OP_DROP 10 times over a 16 KB witness item (> 32 KB hash budget!)
    let mut script = Vec::new();
    for _ in 0..10 {
        script.push(torsor_core::script::OP_DUP);
        script.push(torsor_core::script::OP_SHA3_384);
        script.push(torsor_core::script::OP_DROP);
    }
    script.push(torsor_core::script::OP_DROP);
    script.push(torsor_core::script::OP_TRUE);

    let s_hash = script_commitment(&script);
    let op = OutPoint::new(sha3_384(b"dos-utxo"), 0);
    let mut utxos = HashMap::new();
    utxos.insert(
        op,
        UtxoEntry {
            output: TxOut {
                value: QBITS_PER_TORS,
                script_hash: s_hash,
            },
            height: 1,
            is_coinbase: false,
        },
    );

    let dos_tx = Transaction {
        version: TX_VERSION_V1,
        inputs: vec![TxIn {
            prevout: op,
            sequence: u32::MAX,
        }],
        outputs: vec![TxOut {
            value: QBITS_PER_TORS - 1_000,
            script_hash: s_hash,
        }],
        witnesses: vec![TxWitness {
            stack: vec![vec![0xABu8; 16_000]],
            redeem_script: script,
        }],
        lock_time: 0,
    };

    assert!(matches!(
        dos_tx.verify_scripts(verify_ctx(Network::Devnet, 10), |o| Ok(utxos
            .get(o)
            .cloned())),
        Err(CoreError::ScriptBudgetExceeded(_))
    ));
}

#[test]
fn mempool_enforces_fee_floor_atomic_eviction_and_preserves_unconfirmed_children() {
    let (pk, sk) = MlDsa65SecretKey::from_seed(&[0x55u8; 32]);
    let redeem = ScriptBuilder::p2mldsa65(&pk);
    let script_hash = script_commitment(&redeem);

    let op_a = OutPoint::new(sha3_384(b"utxo-a"), 0);
    let op_b = OutPoint::new(sha3_384(b"utxo-b"), 0);
    let mut utxos = HashMap::new();
    for op in [op_a, op_b] {
        utxos.insert(
            op,
            UtxoEntry {
                output: TxOut {
                    value: 10 * QBITS_PER_TORS,
                    script_hash,
                },
                height: 1,
                is_coinbase: false,
            },
        );
    }

    let make_tx = |op: OutPoint, input_val: u64, fee: u64, seq: u32| {
        Transaction {
            version: TX_VERSION_V1,
            inputs: vec![TxIn {
                prevout: op,
                sequence: seq,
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
        .unwrap()
    };

    let ctx = verify_ctx(Network::Devnet, 200);
    let mut pool = Mempool::new(MempoolConfig {
        min_fee_per_kw: 1_000,
        max_bytes: 12_000, // fits 2 ML-DSA-65 txs (~5.4 KB each = ~10.8 KB)
        max_ancestors: 5,
        coinbase_maturity: 100,
    });

    // Zero-fee tx rejected
    let zero_fee = make_tx(op_a, 10 * QBITS_PER_TORS, 0, 0);
    assert!(matches!(
        pool.insert(zero_fee, ctx, |op| Ok(utxos.get(op).cloned())),
        Err(CoreError::FeeTooLow { .. })
    ));

    // Insert parent tx and child tx spending parent's output
    let parent_tx = make_tx(op_a, 10 * QBITS_PER_TORS, 20_000, 0);
    let parent_id = pool
        .insert(parent_tx.clone(), ctx, |op| Ok(utxos.get(op).cloned()))
        .unwrap();
    let child_tx = make_tx(
        OutPoint::new(parent_id, 0),
        10 * QBITS_PER_TORS - 20_000,
        25_000,
        0,
    );
    let child_id = pool
        .insert(child_tx, ctx, |op| Ok(utxos.get(op).cloned()))
        .unwrap();
    assert_eq!(pool.len(), 2);

    // Low-fee tx on op_b fails MempoolFull WITHOUT evicting parent or child (atomic!)
    let low_b = make_tx(op_b, 10 * QBITS_PER_TORS, 10_000, 0);
    assert!(matches!(
        pool.insert(low_b, ctx, |op| Ok(utxos.get(op).cloned())),
        Err(CoreError::MempoolFull)
    ));
    assert_eq!(pool.len(), 2);

    // Confirming ONLY parent_tx in a block MUST preserve valid unconfirmed child_tx!
    pool.remove_confirmed(&[parent_tx]);
    assert!(pool.get(&parent_id).is_none());
    assert!(
        pool.get(&child_id).is_some(),
        "valid unconfirmed child must survive parent block confirmation"
    );
}

#[test]
fn block_header_is_exact_168_bytes_and_roundtrips() {
    let cb = Transaction::coinbase(0, 50 * QBITS_PER_TORS, sha3_384(b"genesis-out"));
    let txs = vec![cb];
    let header = BlockHeader {
        version: BLOCK_VERSION_V1,
        prev_block_hash: Hash384::ZERO,
        merkle_root: Block::compute_merkle_root(&txs),
        witness_root: Block::compute_witness_root(&txs),
        timestamp: 1_767_000_000,
        bits: 0x30_7fffff,
        nonce: 42,
    };
    let raw = header.serialize_canonical();
    assert_eq!(raw.len(), BLOCK_HEADER_LEN);
    assert_eq!(BlockHeader::deserialize_canonical(&raw).unwrap(), header);

    let block = Block {
        header,
        transactions: txs,
    };
    let encoded = block.serialize_canonical();
    let decoded = Block::deserialize_canonical(&encoded).unwrap();
    assert_eq!(decoded, block);
    assert_eq!(MAX_MONEY, 2_100_000_000_000_000);
}
