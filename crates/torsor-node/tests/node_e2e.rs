use std::fs;

use tempfile::tempdir;
use torsor_core::QBITS_PER_TORS;
use torsor_crypto::Network;
use torsor_node::{LocalNode, LocalWallet, NodeError};

#[test]
fn end_to_end_encrypted_wallet_aad_mining_mldsa_slhdsa_and_pruning() {
    let dir = tempdir().unwrap();
    let mut node = LocalNode::open(dir.path().join("node"), Network::Devnet).unwrap();

    let alice_path = dir.path().join("alice.wallet.json");
    let bob_path = dir.path().join("bob.wallet.json");

    let alice = LocalWallet::create(&alice_path, Network::Devnet, "alice-strong-pass").unwrap();
    let mut bob = LocalWallet::create(&bob_path, Network::Devnet, "bob-strong-pass").unwrap();

    // 1. Wrong passphrase must fail decryption cleanly
    assert!(matches!(
        LocalWallet::open(&alice_path, "wrong-pass"),
        Err(NodeError::WalletCryptoFailed)
    ));

    // 2. Tampering with plaintext metadata (e.g. resetting next_receive_index or switching network)
    //    MUST fail AES-256-GCM AAD authentication! (Regression test for M-4)
    let orig_json = fs::read_to_string(&alice_path).unwrap();
    let tampered = orig_json.replace("\"Devnet\"", "\"Mainnet\"");
    assert_ne!(orig_json, tampered);
    let tampered_path = dir.path().join("tampered.wallet.json");
    fs::write(&tampered_path, &tampered).unwrap();
    assert!(matches!(
        LocalWallet::open(&tampered_path, "alice-strong-pass"),
        Err(NodeError::WalletCryptoFailed)
    ));

    // Re-open genuine Alice wallet
    drop(alice);
    let mut alice = LocalWallet::open(&alice_path, "alice-strong-pass").unwrap();

    // Mine 6 devnet blocks to Alice using fresh single-use addresses
    let mut ts = node.chain().params().genesis_block.header.timestamp + 60;
    for _ in 0..6 {
        let (_addr, hash) = alice.next_receive_address().unwrap();
        node.mine_one_block(hash, Some(ts)).unwrap();
        ts += 60;
    }

    let (_, height, _) = node.chain().tip_info().unwrap();
    assert_eq!(height, 6);
    let maturity = node.chain().params().coinbase_maturity; // 5 on devnet

    let alice_bal = alice
        .balance(node.chain().store(), height, maturity)
        .unwrap();
    assert_eq!(alice_bal.spendable_qbits, 50 * QBITS_PER_TORS);
    assert_eq!(alice_bal.immature_qbits, 250 * QBITS_PER_TORS);

    // Alice sends 20 TORS to Bob's SLH-DSA-SHA2-192s vault address with 50,000 qbits fee
    let (bob_vault_addr, _) = bob.next_vault_address().unwrap();
    let fee = 50_000u64;
    let tx_to_bob = alice
        .build_and_sign_transfer(
            node.chain().store(),
            height + 1,
            maturity,
            &bob_vault_addr,
            20 * QBITS_PER_TORS,
            fee,
        )
        .unwrap();
    let txid = node.submit_tx(tx_to_bob).unwrap();
    assert_eq!(node.mempool().len(), 1);
    assert!(node.mempool().get(&txid).is_some());

    // Mine block 7 to confirm transfer
    let (_miner_addr, miner_hash) = alice.next_receive_address().unwrap();
    let (b7, _) = node.mine_one_block(miner_hash, Some(ts)).unwrap();
    assert_eq!(b7.transactions.len(), 2);
    assert!(node.mempool().is_empty());

    // Bob holds 20 TORS in his SLH-DSA-SHA2-192s vault
    let (_, h7, _) = node.chain().tip_info().unwrap();
    let bob_bal = bob.balance(node.chain().store(), h7, maturity).unwrap();
    assert_eq!(bob_bal.spendable_qbits, 20 * QBITS_PER_TORS);
    assert_eq!(bob_bal.immature_qbits, 0);

    // Bob spends 10 TORS from his SLH-DSA-SHA2-192s vault back to Alice
    let (alice_fresh_addr, _) = alice.next_receive_address().unwrap();
    let tx_from_vault = bob
        .build_and_sign_transfer(
            node.chain().store(),
            h7 + 1,
            maturity,
            &alice_fresh_addr,
            10 * QBITS_PER_TORS,
            100_000,
        )
        .unwrap();
    node.submit_tx(tx_from_vault).unwrap();

    ts += 60;
    let (_, h8_miner) = alice.next_receive_address().unwrap();
    let (b8, _) = node.mine_one_block(h8_miner, Some(ts)).unwrap();
    assert_eq!(b8.transactions.len(), 2);

    // Prune older blocks and verify balances remain intact
    let pruned = node.chain().store().prune_blocks(3).unwrap();
    assert!(pruned >= 4);
    let (_, h8, _) = node.chain().tip_info().unwrap();
    let bob_after = bob.balance(node.chain().store(), h8, maturity).unwrap();
    assert_eq!(bob_after.spendable_qbits, 10 * QBITS_PER_TORS - 100_000);

    // 3. Paper recovery backup & gap-limit restore test:
    //    Export Bob's 24 words, destroy bob.wallet.json, restore to a fresh path,
    //    rediscover Bob's vault + change UTXOs via sync_indices_from_store, and spend!
    let bob_words = bob.recovery_phrase();
    assert_eq!(bob_words.split_whitespace().count(), 24);
    drop(bob);
    fs::remove_file(&bob_path).unwrap();

    let bob_restored_path = dir.path().join("bob-restored.wallet.json");
    let mut bob_restored = LocalWallet::restore_from_phrase(
        &bob_restored_path,
        Network::Devnet,
        "bob-new-passphrase",
        &bob_words,
        0,
        0,
        0,
    )
    .unwrap();
    let discovered = bob_restored
        .sync_indices_from_store(node.chain().store(), 10, 10, 4)
        .unwrap();
    assert!(discovered >= 1);
    let restored_bal = bob_restored
        .balance(node.chain().store(), h8, maturity)
        .unwrap();
    assert_eq!(restored_bal.spendable_qbits, bob_after.spendable_qbits);

    // Restored wallet MUST be able to sign and spend recovered funds!
    let (alice_final, _) = alice.next_receive_address().unwrap();
    let tx_recovered = bob_restored
        .build_and_sign_transfer(
            node.chain().store(),
            h8 + 1,
            maturity,
            &alice_final,
            5 * QBITS_PER_TORS,
            25_000,
        )
        .unwrap();
    node.submit_tx(tx_recovered).unwrap();
}

#[tokio::test]
async fn live_rpc_client_queries_balance_restores_and_broadcasts_without_stopping_node() {
    use std::sync::{Arc, Mutex};

    use torsor_consensus::{ChainParams, ChainState};
    use torsor_gateway::{ChallengeConfig, GatewayConfig, serve_gateway};
    use torsor_node::NodeRpcClient;
    use torsor_p2p::SharedChainEngine;

    // 1. Non-loopback plaintext HTTP must be rejected by default
    assert!(NodeRpcClient::new("http://198.51.100.10:8080", false).is_err());
    assert!(NodeRpcClient::new("http://198.51.100.10:8080", true).is_ok());
    assert!(NodeRpcClient::new("http://127.0.0.1:8080", false).is_ok());
    assert!(NodeRpcClient::new("http://[::1]:8080", false).is_ok());

    let dir = tempdir().unwrap();
    let chain = ChainState::open(dir.path().join("live.redb"), ChainParams::devnet()).unwrap();
    let mut alice =
        LocalWallet::create(dir.path().join("alice.json"), Network::Devnet, "alice-pass").unwrap();
    let mut bob =
        LocalWallet::create(dir.path().join("bob.json"), Network::Devnet, "bob-pass").unwrap();

    // Pre-mine 6 blocks so Alice has 50 mature TORS + 250 immature TORS
    let mut ts = chain.params().genesis_block.header.timestamp + 60;
    for _ in 0..6 {
        let (_addr, hash) = alice.next_receive_address().unwrap();
        let blk = chain.mine_next_block(hash, vec![], ts).unwrap();
        chain.submit_block(&blk, ts).unwrap();
        ts += 60;
    }

    // Start live gateway holding chain.redb lock continuously
    let engine = Arc::new(Mutex::new(SharedChainEngine::new(chain)));
    let gw_cfg = GatewayConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        challenge: ChallengeConfig {
            memory_kib: 1_024,
            iterations: 1,
            base_leading_zero_bits: 2,
            max_leading_zero_bits: 8,
            load_step_requests: 50,
        },
        enable_faucet: true,
        enable_mining_rpc: false,
        portal_dir: None,
        rate_limit_per_min: 120,
    };
    let (addr, handle) = serve_gateway(Arc::clone(&engine), None, gw_cfg)
        .await
        .unwrap();

    let client = NodeRpcClient::new(&format!("http://{addr}"), false).unwrap();

    // 2. Live status query
    let st = client.status().await.unwrap();
    assert_eq!(st.tip_height, 6);
    assert_eq!(st.mempool_txs, 0);

    // 3. Live wallet balance query via POST /api/v1/utxos/batch while server holds redb lock!
    //    Verify both O(1) batch_balance (with duplicate addresses deduped!) and batch_utxos_for_spend.
    let alice_addrs = alice.derived_addresses().unwrap();
    let mut doubled_addrs = alice_addrs.clone();
    doubled_addrs.extend_from_slice(&alice_addrs);
    let (bal_h, bal_mat, rpc_bal) = client
        .batch_balance(Network::Devnet, &doubled_addrs)
        .await
        .unwrap();
    assert_eq!(bal_h, 6);
    assert_eq!(bal_mat, 5);
    assert_eq!(rpc_bal.spendable_qbits, 50 * QBITS_PER_TORS);
    assert_eq!(rpc_bal.immature_qbits, 250 * QBITS_PER_TORS);
    assert_eq!(rpc_bal.utxo_count, 6);

    let (tip_h, maturity, truncated, utxos) = client
        .batch_utxos_for_spend(Network::Devnet, &alice_addrs)
        .await
        .unwrap();
    assert!(!truncated);
    let bal = alice.balance_from_utxos(&utxos, tip_h, maturity).unwrap();
    assert_eq!(bal.spendable_qbits, 50 * QBITS_PER_TORS);
    assert_eq!(bal.immature_qbits, 250 * QBITS_PER_TORS);

    // 4. Live RPC wallet restore + scan + commit_new + reopen from disk!
    let alice_words = alice.recovery_phrase();
    let alice_restored_path = dir.path().join("alice-live-restored.json");
    let mut alice_restored = LocalWallet::from_phrase_in_memory(
        &alice_restored_path,
        Network::Devnet,
        "alice-restored-pass",
        &alice_words,
    )
    .unwrap();
    let candidates = alice_restored.derived_addresses_up_to(12, 6, 2).unwrap();
    let (scan_h, scan_mat, scan_utxos) = client
        .batch_utxos(Network::Devnet, &candidates)
        .await
        .unwrap();
    let (found, scan_bal) = alice_restored
        .sync_indices_in_memory(&scan_utxos, 12, 6, 2, scan_h, scan_mat)
        .unwrap();
    assert_eq!(found, 6);
    assert_eq!(scan_bal.spendable_qbits, 50 * QBITS_PER_TORS);
    assert_eq!(scan_bal.immature_qbits, 250 * QBITS_PER_TORS);
    alice_restored.commit_new().unwrap();
    // Second commit_new to same path MUST fail with WalletAlreadyExists (anti-TOCTOU overwrite!)
    assert!(matches!(
        alice_restored.commit_new(),
        Err(NodeError::WalletAlreadyExists(_))
    ));
    let mut alice_reopened =
        LocalWallet::open(&alice_restored_path, "alice-restored-pass").unwrap();

    // 5. Local offline signing from restored wallet + live Argon2id solve + broadcast into running server!
    let (bob_addr, _) = bob.next_receive_address().unwrap();
    let tx = alice_reopened
        .build_and_sign_transfer_from_utxos(
            &utxos,
            tip_h + 1,
            maturity,
            &bob_addr,
            7 * QBITS_PER_TORS,
            10_000,
        )
        .unwrap();
    let submit = client.broadcast_tx(&tx).await.unwrap();
    assert_eq!(submit.status, "admitted");
    assert_eq!(submit.txid, tx.txid().to_hex());

    // 6. Confirm running server's mempool now holds Alice's signed PQC tx!
    let st_after = client.status().await.unwrap();
    assert_eq!(st_after.mempool_txs, 1);
    assert!(st_after.mempool_bytes > 5_000);

    handle.abort();
    let _ = handle.await;
}

#[tokio::test]
async fn continuous_multithread_cpu_miner_mines_broadcasts_and_stops_cleanly() {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use tokio::time::sleep;
    use torsor_consensus::{ChainParams, ChainState};
    use torsor_crypto::sha3_384;
    use torsor_node::{MAX_MINER_THREADS, MinerConfig, spawn_cpu_miner};
    use torsor_p2p::{P2pConfig, P2pNode, SharedChainEngine};

    let dir = tempdir().unwrap();
    let eng_miner = Arc::new(Mutex::new(SharedChainEngine::new(
        ChainState::open(dir.path().join("miner.redb"), ChainParams::devnet()).unwrap(),
    )));
    let eng_follower = Arc::new(Mutex::new(SharedChainEngine::new(
        ChainState::open(dir.path().join("follower.redb"), ChainParams::devnet()).unwrap(),
    )));

    let p2p_cfg = || P2pConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        tor_socks5_proxy: None,
        allow_future_timestamps_for_tests: true,
        allow_local_gossip_for_tests: false,
    };

    let node_miner = Arc::new(
        P2pNode::start(Arc::clone(&eng_miner), p2p_cfg())
            .await
            .unwrap(),
    );
    let node_follower = Arc::new(
        P2pNode::start(Arc::clone(&eng_follower), p2p_cfg())
            .await
            .unwrap(),
    );
    node_follower
        .connect_peer(&node_miner.local_addr.to_string())
        .await
        .unwrap();

    // Wait until handshake completes before mining
    for _ in 0..40 {
        if node_miner.peer_count() >= 1 && node_follower.peer_count() >= 1 {
            break;
        }
        sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(node_miner.peer_count(), 1);

    let reward_hash = sha3_384(b"continuous-cpu-miner-reward");

    // 1. Validate thread count bounds (0 and > MAX_MINER_THREADS rejected)
    assert!(matches!(
        spawn_cpu_miner(
            Arc::clone(&eng_miner),
            Arc::clone(&node_miner),
            MinerConfig {
                reward_script_hash: reward_hash,
                threads: 0,
                allow_future_for_tests: true,
                log_blocks: false,
            },
        ),
        Err(NodeError::InvalidMinerThreads { actual: 0, .. })
    ));
    assert!(matches!(
        spawn_cpu_miner(
            Arc::clone(&eng_miner),
            Arc::clone(&node_miner),
            MinerConfig {
                reward_script_hash: reward_hash,
                threads: MAX_MINER_THREADS + 1,
                allow_future_for_tests: true,
                log_blocks: false,
            },
        ),
        Err(NodeError::InvalidMinerThreads { .. })
    ));

    // 2. Launch continuous 2-thread CPU miner and verify follower syncs >= 3 mined blocks via P2P
    let mut miner = spawn_cpu_miner(
        Arc::clone(&eng_miner),
        Arc::clone(&node_miner),
        MinerConfig {
            reward_script_hash: reward_hash,
            threads: 2,
            allow_future_for_tests: true,
            log_blocks: false,
        },
    )
    .unwrap();

    for _ in 0..160 {
        if eng_follower.lock().unwrap().chain.tip_info().unwrap().1 >= 3 {
            break;
        }
        sleep(Duration::from_millis(25)).await;
    }

    // 3. Shut down miner cleanly and verify no additional blocks are mined afterward
    miner.shutdown();
    let miner_h_after_stop = eng_miner.lock().unwrap().chain.tip_info().unwrap().1;
    assert!(
        miner_h_after_stop >= 3,
        "2-thread devnet CPU miner should mine >= 3 blocks, got {miner_h_after_stop}"
    );
    sleep(Duration::from_millis(150)).await;
    assert_eq!(
        eng_miner.lock().unwrap().chain.tip_info().unwrap().1,
        miner_h_after_stop,
        "stopped miner must not continue appending blocks"
    );

    // Wait briefly for follower to catch up to the exact final mined tip
    for _ in 0..80 {
        if eng_follower.lock().unwrap().chain.tip_info().unwrap().1 >= miner_h_after_stop {
            break;
        }
        sleep(Duration::from_millis(25)).await;
    }
    let (miner_tip, miner_h, _) = eng_miner.lock().unwrap().chain.tip_info().unwrap();
    let (follower_tip, follower_h, _) = eng_follower.lock().unwrap().chain.tip_info().unwrap();
    assert_eq!(follower_h, miner_h);
    assert_eq!(follower_tip, miner_tip);

    // Verify coinbase paid to configured reward_script_hash
    let tip_block = eng_follower
        .lock()
        .unwrap()
        .chain
        .store()
        .get_block(&follower_tip)
        .unwrap()
        .unwrap();
    assert_eq!(
        tip_block.transactions[0].outputs[0].script_hash,
        reward_hash
    );

    node_miner.shutdown();
    node_follower.shutdown();
}

#[tokio::test]
async fn cpu_miner_pauses_during_ibd_and_resumes_on_canonical_tip() {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use tokio::net::TcpListener;
    use tokio::sync::oneshot;
    use tokio::time::sleep;
    use torsor_consensus::{ChainParams, ChainState};
    use torsor_crypto::sha3_384;
    use torsor_gateway::{ChallengeConfig, GatewayConfig, serve_gateway};
    use torsor_node::{MinerConfig, NodeRpcClient, spawn_cpu_miner};
    use torsor_p2p::wire::{
        MAX_HANDSHAKE_FRAME_BYTES, MAX_P2P_FRAME_BYTES, P2P_PROTOCOL_VERSION, WireMessage,
        read_frame, write_frame,
    };
    use torsor_p2p::{P2pConfig, P2pNode, PqcTlsIdentity, SharedChainEngine};

    let dir = tempdir().unwrap();
    let seed_chain = ChainState::open(dir.path().join("seed.redb"), ChainParams::devnet()).unwrap();
    let genesis_hash = seed_chain.params().genesis_block.block_hash();
    let miner_chain =
        ChainState::open(dir.path().join("miner.redb"), ChainParams::devnet()).unwrap();
    let eng_seed = Arc::new(Mutex::new(SharedChainEngine::new(seed_chain)));
    let eng_miner = Arc::new(Mutex::new(SharedChainEngine::new(miner_chain)));

    let node_miner = Arc::new(
        P2pNode::start(
            Arc::clone(&eng_miner),
            P2pConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                tor_socks5_proxy: None,
                allow_future_timestamps_for_tests: true,
                allow_local_gossip_for_tests: false,
            },
        )
        .await
        .unwrap(),
    );

    let (gw_addr, gw_handle) = serve_gateway(
        Arc::clone(&eng_miner),
        Some(Arc::clone(&node_miner)),
        GatewayConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            challenge: ChallengeConfig::default(),
            enable_faucet: false,
            enable_mining_rpc: false,
            portal_dir: None,
            rate_limit_per_min: 120,
        },
    )
    .await
    .unwrap();
    let rpc = NodeRpcClient::new(&format!("http://{gw_addr}"), false).unwrap();

    // 1. Deterministic IBD pause proof: controlled outbound peer announces tip_height=500 and
    //    holds back its Headers reply while the CPU miner is running -> ZERO blocks may be mined
    //    while is_syncing() == true, and /api/v1/status MUST report syncing: true.
    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let (release_headers_tx, release_headers_rx) = oneshot::channel::<()>();
    let mock_task = tokio::spawn(async move {
        let id = PqcTlsIdentity::generate().unwrap();
        let (tcp, _) = mock_listener.accept().await.unwrap();
        let mut tls = id.acceptor().accept(tcp).await.unwrap();
        let _peer_ver = read_frame(
            &mut tls,
            Network::Devnet,
            MAX_HANDSHAKE_FRAME_BYTES,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        write_frame(
            &mut tls,
            Network::Devnet,
            &WireMessage::Version {
                protocol_version: P2P_PROTOCOL_VERSION,
                network: Network::Devnet,
                genesis_hash,
                tip_height: 500,
                session_nonce: 0x1122_3344_5566_7788,
                user_agent: "mock-ibd-peer/0.1".into(),
            },
        )
        .await
        .unwrap();
        write_frame(&mut tls, Network::Devnet, &WireMessage::VerAck)
            .await
            .unwrap();
        let _peer_verack = read_frame(
            &mut tls,
            Network::Devnet,
            MAX_HANDSHAKE_FRAME_BYTES,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        // Wait for the test harness to verify mining remained paused at height 0, then reply
        // Headers([]) so is_syncing() clears immediately.
        let _ = release_headers_rx.await;
        // Drain GetAddr / GetHeaders before replying empty Headers.
        for _ in 0..2 {
            let msg = read_frame(
                &mut tls,
                Network::Devnet,
                MAX_P2P_FRAME_BYTES,
                Duration::from_secs(5),
            )
            .await
            .unwrap();
            if matches!(msg, WireMessage::GetHeaders { .. }) {
                break;
            }
        }
        write_frame(&mut tls, Network::Devnet, &WireMessage::Headers(vec![]))
            .await
            .unwrap();
        sleep(Duration::from_millis(100)).await;
    });

    node_miner
        .connect_peer(&mock_addr.to_string())
        .await
        .unwrap();
    for _ in 0..80 {
        if node_miner.is_syncing() {
            break;
        }
        sleep(Duration::from_millis(25)).await;
    }
    assert!(
        node_miner.is_syncing(),
        "outbound peer advertising tip_height=500 must activate is_syncing()"
    );
    let st_syncing = rpc.status().await.unwrap();
    assert!(
        st_syncing.syncing,
        "GET /api/v1/status must expose syncing=true during active IBD"
    );

    let miner_reward = sha3_384(b"ibd-miner-reward");
    let mut miner = spawn_cpu_miner(
        Arc::clone(&eng_miner),
        Arc::clone(&node_miner),
        MinerConfig {
            reward_script_hash: miner_reward,
            threads: 2,
            allow_future_for_tests: true,
            log_blocks: false,
        },
    )
    .unwrap();

    // Hold for 300ms while syncing=true: 2-thread devnet miner would normally mine dozens of blocks,
    // so height remaining 0 deterministically proves CPU mining is paused!
    sleep(Duration::from_millis(300)).await;
    assert_eq!(
        eng_miner.lock().unwrap().chain.tip_info().unwrap().1,
        0,
        "CPU miner MUST NOT mine blocks while is_syncing() is true"
    );

    // Release empty Headers([]) from mock peer -> is_syncing() clears and miner resumes immediately.
    let _ = release_headers_tx.send(());
    let _ = mock_task.await;
    for _ in 0..80 {
        if !node_miner.is_syncing() && eng_miner.lock().unwrap().chain.tip_info().unwrap().1 >= 1 {
            break;
        }
        sleep(Duration::from_millis(25)).await;
    }
    assert!(!node_miner.is_syncing());
    assert!(
        eng_miner.lock().unwrap().chain.tip_info().unwrap().1 >= 1,
        "CPU miner must resume mining once Headers([]) clears is_syncing()"
    );

    // 2. End-to-end IBD convergence: seed pre-mines 60 canonical blocks (#1..#60); miner syncs,
    //    reorgs onto #60, mines canonical #61..#63+ on top, and propagates to seed.
    let seed_reward = sha3_384(b"ibd-seed-reward");
    let mut ts = eng_seed
        .lock()
        .unwrap()
        .chain
        .params()
        .genesis_block
        .header
        .timestamp
        + 60;
    for _ in 1..=60 {
        let mut eng = eng_seed.lock().unwrap();
        let b = eng.chain.mine_next_block(seed_reward, vec![], ts).unwrap();
        eng.admit_block(&b, ts).unwrap();
        ts += 60;
    }
    let seed_tip_60 = eng_seed.lock().unwrap().chain.tip_info().unwrap().0;

    let node_seed = Arc::new(
        P2pNode::start(
            Arc::clone(&eng_seed),
            P2pConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                tor_socks5_proxy: None,
                allow_future_timestamps_for_tests: true,
                allow_local_gossip_for_tests: false,
            },
        )
        .await
        .unwrap(),
    );
    node_miner
        .connect_peer(&node_seed.local_addr.to_string())
        .await
        .unwrap();

    for _ in 0..300 {
        if eng_seed.lock().unwrap().chain.tip_info().unwrap().1 >= 63 {
            break;
        }
        sleep(Duration::from_millis(50)).await;
    }
    miner.shutdown();

    let seed_h = eng_seed.lock().unwrap().chain.tip_info().unwrap().1;
    assert!(
        seed_h >= 63,
        "miner should finish IBD to #60 and propagate mined blocks #61..#63+ to seed (got {seed_h})"
    );
    let miner_hash_at_60 = eng_miner
        .lock()
        .unwrap()
        .chain
        .store()
        .get_block_hash_at_height(60)
        .unwrap();
    assert_eq!(
        miner_hash_at_60,
        Some(seed_tip_60),
        "miner must build on top of seed's exact canonical block #60"
    );

    let hash_61 = eng_seed
        .lock()
        .unwrap()
        .chain
        .store()
        .get_block_hash_at_height(61)
        .unwrap()
        .unwrap();
    let blk_61 = eng_seed
        .lock()
        .unwrap()
        .chain
        .store()
        .get_block(&hash_61)
        .unwrap()
        .unwrap();
    assert_eq!(blk_61.transactions[0].outputs[0].script_hash, miner_reward);

    // 3. Verify /api/v1/status exposes `syncing: false` once caught up.
    let st = rpc.status().await.unwrap();
    assert!(!st.syncing);
    assert!(st.tip_height >= 63);

    gw_handle.abort();
    node_miner.shutdown();
    node_seed.shutdown();
}
