use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::NamedGroup;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::sleep;
use torsor_consensus::{ChainParams, ChainState};
use torsor_core::{
    OutPoint, QBITS_PER_TORS, ScriptBuilder, SignInputParams, TX_VERSION_V1, Transaction, TxIn,
    TxOut, TxWitness, script_commitment,
};
use torsor_crypto::{DerivationPath, MasterSeed, Network, SigHashType, sha3_384};
use torsor_p2p::{
    CompactBlock, P2pConfig, P2pNode, PeerEndpoint, PqcTlsIdentity, ReconstructOutcome,
    SharedChainEngine, connect_via_socks5, verify_negotiated_pqc,
};

#[tokio::test]
async fn tls13_enforces_x25519mlkem768_and_rejects_classical_only_downgrade() {
    let server_id = PqcTlsIdentity::generate().unwrap();
    let client_id = PqcTlsIdentity::generate().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    // 1. PQC client MUST negotiate X25519MLKEM768
    let srv_acc = server_id.acceptor();
    let server_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let tls = srv_acc.accept(tcp).await.unwrap();
        let kx = tls.get_ref().1.negotiated_key_exchange_group();
        verify_negotiated_pqc(kx).expect("server must negotiate X25519MLKEM768");
        assert_eq!(kx.unwrap().name(), NamedGroup::X25519MLKEM768);
        tls
    });

    let tcp = TcpStream::connect(addr).await.unwrap();
    let client_tls = client_id
        .connector()
        .connect(PqcTlsIdentity::peer_server_name(), tcp)
        .await
        .unwrap();
    let client_kx = client_tls.get_ref().1.negotiated_key_exchange_group();
    assert_eq!(client_kx.unwrap().name(), NamedGroup::X25519MLKEM768);
    let _ = server_task.await.unwrap();

    // 2. Classical-only client (X25519 only) MUST be rejected by server (zero downgrade!)
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let srv_acc2 = server_id.acceptor();
    let srv_reject = tokio::spawn(async move {
        let (tcp, _) = listener2.accept().await.unwrap();
        srv_acc2.accept(tcp).await.is_err()
    });

    let mut classical_provider = rustls::crypto::aws_lc_rs::default_provider();
    classical_provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
    let classical_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(classical_provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    let classical_connector = tokio_rustls::TlsConnector::from(Arc::new(classical_cfg));
    let tcp2 = TcpStream::connect(addr2).await.unwrap();
    assert!(
        classical_connector
            .connect(PqcTlsIdentity::peer_server_name(), tcp2)
            .await
            .is_err(),
        "classical-only client must fail handshake against PQC-only server"
    );
    assert!(srv_reject.await.unwrap());
}

#[tokio::test]
async fn tor_socks5_connector_sends_domain_atyp_for_onion_endpoints() {
    let ep =
        PeerEndpoint::parse("tors7examplev3onionaddressxxxxxxxxxxxxxxxxxxxxxxxxxx.onion:18444")
            .unwrap();
    assert!(matches!(ep, PeerEndpoint::Onion { port: 18444, .. }));
    assert!(matches!(
        PeerEndpoint::parse("tors7example.onion.:18444").unwrap(),
        PeerEndpoint::Onion { port: 18444, .. }
    ));
    assert!(PeerEndpoint::parse("[tors7example.onion]:18444").is_err());
    assert!(matches!(
        PeerEndpoint::parse("torsor-seed:18444").unwrap(),
        PeerEndpoint::Hostname { port: 18444, .. }
    ));
    assert!(PeerEndpoint::parse("missing-port").is_err());

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let onion = "tors7examplev3onionaddressxxxxxxxxxxxxxxxxxxxxxxxxxx.onion";

    let proxy_task = tokio::spawn(async move {
        let (mut sock, _) = proxy.accept().await.unwrap();
        // Verify greeting
        let mut greeting = [0u8; 3];
        sock.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [0x05, 0x01, 0x00]);
        sock.write_all(&[0x05, 0x00]).await.unwrap();

        // Verify CONNECT with ATYP=0x03 (domain)
        let mut req_hdr = [0u8; 5];
        sock.read_exact(&mut req_hdr).await.unwrap();
        assert_eq!(req_hdr[0..4], [0x05, 0x01, 0x00, 0x03]);
        let host_len = req_hdr[4] as usize;
        let mut host = vec![0u8; host_len];
        sock.read_exact(&mut host).await.unwrap();
        assert_eq!(String::from_utf8(host).unwrap(), onion);
        let mut port_be = [0u8; 2];
        sock.read_exact(&mut port_be).await.unwrap();
        assert_eq!(u16::from_be_bytes(port_be), 18444);

        // Reply success (IPv4 0.0.0.0:0)
        sock.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();

        // Echo 4 bytes over tunneled stream
        let mut ping = [0u8; 4];
        sock.read_exact(&mut ping).await.unwrap();
        assert_eq!(&ping, b"TRSP");
        sock.write_all(b"PONG").await.unwrap();
    });

    let mut tunneled = connect_via_socks5(proxy_addr, onion, 18444).await.unwrap();
    tunneled.write_all(b"TRSP").await.unwrap();
    let mut pong = [0u8; 4];
    tunneled.read_exact(&mut pong).await.unwrap();
    assert_eq!(&pong, b"PONG");
    proxy_task.await.unwrap();
}

#[test]
fn compact_block_dramatically_shrinks_mldsa65_block_and_handles_missing_tx() {
    let dir = tempdir().unwrap();
    let params = ChainParams::devnet();
    let chain = ChainState::open(dir.path().join("cb.redb"), params.clone()).unwrap();

    let master = MasterSeed::from_bytes([0x33u8; 32]);
    let (pk, sk) = master
        .derive_mldsa65_keypair(DerivationPath::new(Network::Devnet, 0, 0, 0))
        .unwrap();
    let redeem = ScriptBuilder::p2mldsa65(&pk);
    let h = script_commitment(&redeem);

    let mut ts = params.genesis_block.header.timestamp + 60;
    let b1 = chain.mine_next_block(h, vec![], ts).unwrap();
    let b1_cb = b1.transactions[0].txid();
    chain.submit_block(&b1, ts).unwrap();
    for _ in 2..=5 {
        ts += 60;
        let b = chain.mine_next_block(h, vec![], ts).unwrap();
        chain.submit_block(&b, ts).unwrap();
    }

    let spend = Transaction {
        version: TX_VERSION_V1,
        inputs: vec![TxIn {
            prevout: OutPoint::new(b1_cb, 0),
            sequence: u32::MAX,
        }],
        outputs: vec![TxOut {
            value: 49 * QBITS_PER_TORS,
            script_hash: sha3_384(b"dest"),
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
            spent_value: 50 * QBITS_PER_TORS,
            sighash_type: SigHashType::All,
            network: Network::Devnet,
        },
    )
    .unwrap();

    ts += 60;
    let full_block = chain.mine_next_block(h, vec![spend.clone()], ts).unwrap();
    let full_size = full_block.serialized_size();
    let compact = CompactBlock::from_block(&full_block, 12345).unwrap();
    let compact_wire_size = torsor_p2p::WireMessage::CompactBlock(Box::new(compact.clone()))
        .encode()
        .len();
    assert!(
        compact_wire_size * 10 < full_size,
        "CompactBlock ({compact_wire_size} B) must be >10x smaller than full ML-DSA block ({full_size} B)"
    );

    // 1. With tx in mempool -> instant Complete reconstruction!
    match compact.reconstruct([&spend]).unwrap() {
        ReconstructOutcome::Complete(rebuilt) => assert_eq!(rebuilt, full_block),
        ReconstructOutcome::Missing { .. } => panic!("expected instant complete reconstruction"),
    }

    // 2. Empty mempool -> requests exact missing index [1] and finishes cleanly
    match compact.reconstruct(std::iter::empty()).unwrap() {
        ReconstructOutcome::Missing {
            partial,
            missing_indices,
        } => {
            assert_eq!(missing_indices, vec![1]);
            let rebuilt = partial.finish(vec![spend]).unwrap();
            assert_eq!(rebuilt, full_block);
        }
        ReconstructOutcome::Complete(_) => panic!("expected missing index [1]"),
    }
}

#[tokio::test]
async fn three_node_pqc_p2p_ibd_tx_relay_compact_block_and_reorg() {
    let dir = tempdir().unwrap();

    let make_node = |name: &str| {
        let chain = ChainState::open(
            dir.path().join(format!("{name}.redb")),
            ChainParams::devnet(),
        )
        .unwrap();
        Arc::new(Mutex::new(SharedChainEngine::new(chain)))
    };

    let eng_a = make_node("node_a");
    let eng_b = make_node("node_b");
    let eng_c = make_node("node_c");

    let cfg = || P2pConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        tor_socks5_proxy: None,
        allow_future_timestamps_for_tests: true,
        allow_local_gossip_for_tests: false,
    };

    let node_a = P2pNode::start(Arc::clone(&eng_a), cfg()).await.unwrap();
    let node_b = P2pNode::start(Arc::clone(&eng_b), cfg()).await.unwrap();
    let node_c = P2pNode::start(Arc::clone(&eng_c), cfg()).await.unwrap();

    let master = MasterSeed::from_bytes([0x44u8; 32]);
    let (alice_pk, alice_sk) = master
        .derive_mldsa65_keypair(DerivationPath::new(Network::Devnet, 0, 0, 0))
        .unwrap();
    let alice_redeem = ScriptBuilder::p2mldsa65(&alice_pk);
    let alice_hash = script_commitment(&alice_redeem);

    // 1. Node A mines 6 devnet blocks locally before connecting
    let mut ts = eng_a
        .lock()
        .unwrap()
        .chain
        .params()
        .genesis_block
        .header
        .timestamp
        + 60;
    let mut b1_cb_txid = torsor_crypto::Hash384::ZERO;
    for h in 1..=6 {
        let blk = {
            let mut eng = eng_a.lock().unwrap();
            let b = eng.chain.mine_next_block(alice_hash, vec![], ts).unwrap();
            if h == 1 {
                b1_cb_txid = b.transactions[0].txid();
            }
            eng.admit_block(&b, ts).unwrap();
            b
        };
        let _ = blk;
        ts += 60;
    }

    // 2. Verify wrong pinned PeerId is REJECTED, while exact PeerId pinning succeeds!
    let wrong_pin = format!("{}@{}", sha3_384(b"wrong-peer"), node_a.local_addr);
    assert!(node_b.connect_peer(&wrong_pin).await.is_err());

    let pinned_a = format!("{}@{}", node_a.peer_id, node_a.local_addr);
    node_b.connect_peer(&pinned_a).await.unwrap();
    node_c.connect_peer(&pinned_a).await.unwrap();

    wait_for_height(&eng_b, 6).await;
    wait_for_height(&eng_c, 6).await;
    assert_eq!(
        eng_a.lock().unwrap().chain.tip_info().unwrap().0,
        eng_b.lock().unwrap().chain.tip_info().unwrap().0
    );

    // 3. Disconnect C (simulating a network partition) while A and B stay connected
    node_c.shutdown();
    let node_c = P2pNode::start(Arc::clone(&eng_c), cfg()).await.unwrap();

    // 4. Node A admits a signed ML-DSA-65 tx and relays InvTx -> Node B receives it in mempool!
    let tx = Transaction {
        version: TX_VERSION_V1,
        inputs: vec![TxIn {
            prevout: OutPoint::new(b1_cb_txid, 0),
            sequence: u32::MAX,
        }],
        outputs: vec![TxOut {
            value: 49 * QBITS_PER_TORS,
            script_hash: sha3_384(b"bob-p2p-dest"),
        }],
        witnesses: vec![TxWitness::default()],
        lock_time: 0,
    }
    .with_mldsa65_signature(
        &alice_pk,
        &alice_sk,
        SignInputParams {
            input_index: 0,
            redeem_script: alice_redeem,
            spent_value: 50 * QBITS_PER_TORS,
            sighash_type: SigHashType::All,
            network: Network::Devnet,
        },
    )
    .unwrap();
    let txid = tx.txid();
    eng_a.lock().unwrap().admit_transaction(tx).unwrap();
    node_a.broadcast_txid(txid);

    // Wait for tx to reach Node B's mempool over P2P
    for _ in 0..40 {
        if eng_b.lock().unwrap().mempool.get(&txid).is_some() {
            break;
        }
        sleep(Duration::from_millis(50)).await;
    }
    assert!(
        eng_b.lock().unwrap().mempool.get(&txid).is_some(),
        "Node B must receive relayed ML-DSA-65 tx in mempool"
    );

    // 5. Node A mines Block 7 (including tx) and broadcasts CompactBlock -> Node B reaches height 7!
    let b7 = {
        let mut eng = eng_a.lock().unwrap();
        let txs = eng.mempool.select_for_block(256);
        let b = eng.chain.mine_next_block(alice_hash, txs, ts).unwrap();
        assert_eq!(b.transactions.len(), 2);
        eng.admit_block(&b, ts).unwrap();
        b
    };
    node_a.broadcast_block(&b7).unwrap();
    wait_for_height(&eng_b, 7).await;
    assert!(eng_b.lock().unwrap().mempool.is_empty());

    // 6. Partitioned Node C mines 3 competing blocks (heights 7, 8, 9 -> strictly heavier!)
    let mut ts_c = ts + 10;
    for _ in 7..=9 {
        let mut eng = eng_c.lock().unwrap();
        let b = eng
            .chain
            .mine_next_block(sha3_384(b"miner-c"), vec![], ts_c)
            .unwrap();
        eng.admit_block(&b, ts_c).unwrap();
        ts_c += 60;
    }
    let c_tip_hash = eng_c.lock().unwrap().chain.tip_info().unwrap().0;

    // 7. Reconnect C -> A: A and B MUST automatically reorganize onto C's heavier chain at height 9!
    node_a
        .connect_peer(&node_c.local_addr.to_string())
        .await
        .unwrap();
    wait_for_height(&eng_a, 9).await;
    wait_for_height(&eng_b, 9).await;

    assert_eq!(
        eng_a.lock().unwrap().chain.tip_info().unwrap().0,
        c_tip_hash
    );
    assert_eq!(
        eng_b.lock().unwrap().chain.tip_info().unwrap().0,
        c_tip_hash
    );

    node_a.shutdown();
    node_b.shutdown();
    node_c.shutdown();
}

async fn wait_for_height(engine: &Arc<Mutex<SharedChainEngine>>, target: u64) {
    for _ in 0..80 {
        let h = engine.lock().unwrap().chain.tip_info().unwrap().1;
        if h >= target {
            return;
        }
        sleep(Duration::from_millis(50)).await;
    }
    let actual = engine.lock().unwrap().chain.tip_info().unwrap().1;
    panic!("timed out waiting for height {target}, stuck at {actual}");
}

#[tokio::test]
async fn p2p_getaddr_gossip_discovery_and_seed_auto_reconnect() {
    let dir = tempdir().unwrap();

    let make_engine = |name: &str| {
        let chain = ChainState::open(
            dir.path().join(format!("{name}.redb")),
            ChainParams::devnet(),
        )
        .unwrap();
        Arc::new(Mutex::new(SharedChainEngine::new(chain)))
    };

    let cfg = |listen: &str| P2pConfig {
        listen_addr: listen.parse().unwrap(),
        tor_socks5_proxy: None,
        allow_future_timestamps_for_tests: true,
        allow_local_gossip_for_tests: true,
    };

    let eng_a = make_engine("disc_a");
    let eng_b = make_engine("disc_b");
    let eng_c = make_engine("disc_c");

    let node_a = Arc::new(
        P2pNode::start(Arc::clone(&eng_a), cfg("127.0.0.1:0"))
            .await
            .unwrap(),
    );
    let node_b = Arc::new(
        P2pNode::start(Arc::clone(&eng_b), cfg("127.0.0.1:0"))
            .await
            .unwrap(),
    );
    let node_c = Arc::new(
        P2pNode::start(Arc::clone(&eng_c), cfg("127.0.0.1:0"))
            .await
            .unwrap(),
    );

    // 1. Node B advertises its listening address to Node A via Addr upon connecting.
    let addr_a = node_a.local_addr;
    let addr_b_str = node_b.local_addr.to_string();
    node_b.set_external_addr(&addr_b_str).unwrap();
    node_b.connect_peer(&addr_a.to_string()).await.unwrap();

    for _ in 0..60 {
        if node_a.known_peer_count() >= 1 {
            break;
        }
        sleep(Duration::from_millis(50)).await;
    }
    assert!(
        node_a.known_peer_count() >= 1,
        "Node A must learn Node B's external address via Addr gossip"
    );

    // 2. Node C ONLY knows Node A's seed address; its peer manager MUST discover Node B
    //    via GetAddr/Addr from Node A and automatically connect to Node B!
    node_c
        .start_peer_manager(vec![addr_a.to_string()], Duration::from_millis(80))
        .unwrap();

    for _ in 0..80 {
        if node_c.peer_count() >= 2 && node_b.peer_count() >= 2 {
            break;
        }
        sleep(Duration::from_millis(50)).await;
    }
    assert!(
        node_c.peer_count() >= 2 && node_b.peer_count() >= 2,
        "Node C must auto-discover and connect to Node B via Node A's Addr reply (C={}, B={})",
        node_c.peer_count(),
        node_b.peer_count()
    );

    // 3. Simulate seed A + peer B crash/restart: Node C loses all peers, then A restarts on the
    //    same port with a newly mined block -> Node C MUST auto-reconnect and sync to height 1!
    node_a.shutdown();
    node_b.shutdown();
    drop(node_a);
    drop(node_b);

    for _ in 0..60 {
        if node_c.peer_count() == 0 {
            break;
        }
        sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(node_c.peer_count(), 0);

    // Mine block #1 on A's chain while offline, then restart A on the same socket address.
    {
        let mut eng = eng_a.lock().unwrap();
        let ts = eng.chain.params().genesis_block.header.timestamp + 60;
        let b1 = eng
            .chain
            .mine_next_block(sha3_384(b"seed-reborn-miner"), vec![], ts)
            .unwrap();
        eng.admit_block(&b1, ts).unwrap();
    }

    // Allow listener task to release socket cleanly before rebinding exact same port.
    sleep(Duration::from_millis(100)).await;
    let node_a_reborn = Arc::new(
        P2pNode::start(Arc::clone(&eng_a), cfg(&addr_a.to_string()))
            .await
            .unwrap(),
    );

    // Wait up to 8s (covers 2s short-session/dial backoff) for automatic reconnect + IBD sync!
    for _ in 0..160 {
        if eng_c.lock().unwrap().chain.tip_info().unwrap().1 >= 1 {
            break;
        }
        sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        eng_c.lock().unwrap().chain.tip_info().unwrap().1,
        1,
        "Node C must automatically reconnect to restarted seed A and sync block #1"
    );

    node_c.shutdown();
    node_a_reborn.shutdown();
}

#[tokio::test]
async fn multi_batch_ibd_100_blocks_and_deep_reorg_over_32_blocks() {
    let dir = tempdir().unwrap();

    let make_engine = |name: &str| {
        let chain = ChainState::open(
            dir.path().join(format!("{name}.redb")),
            ChainParams::devnet(),
        )
        .unwrap();
        Arc::new(Mutex::new(SharedChainEngine::new(chain)))
    };

    let cfg = || P2pConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        tor_socks5_proxy: None,
        allow_future_timestamps_for_tests: true,
        allow_local_gossip_for_tests: false,
    };

    let eng_seed = make_engine("ibd_seed");
    let eng_sync = make_engine("ibd_sync");
    let eng_fork = make_engine("ibd_fork");

    // 1. Seed mines 100 blocks (> 3 * MAX_GETBLOCKS_COUNT = 96) locally.
    let mut ts = eng_seed
        .lock()
        .unwrap()
        .chain
        .params()
        .genesis_block
        .header
        .timestamp
        + 60;
    let seed_miner = sha3_384(b"seed-ibd-100");
    for _ in 1..=100 {
        let mut eng = eng_seed.lock().unwrap();
        let b = eng.chain.mine_next_block(seed_miner, vec![], ts).unwrap();
        eng.admit_block(&b, ts).unwrap();
        ts += 60;
    }
    let seed_tip = eng_seed.lock().unwrap().chain.tip_info().unwrap().0;

    let node_seed = P2pNode::start(Arc::clone(&eng_seed), cfg()).await.unwrap();
    let node_sync = P2pNode::start(Arc::clone(&eng_sync), cfg()).await.unwrap();

    // 2. Fresh node syncs all 100 blocks from #0 using queued + pipelined IBD.
    node_sync
        .connect_peer(&node_seed.local_addr.to_string())
        .await
        .unwrap();
    for _ in 0..300 {
        let tip = eng_sync.lock().unwrap().chain.tip_info().unwrap();
        if tip.1 >= 100 && tip.0 == seed_tip && !node_sync.is_syncing() {
            break;
        }
        sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(eng_sync.lock().unwrap().chain.tip_info().unwrap().1, 100);
    assert_eq!(
        eng_sync.lock().unwrap().chain.tip_info().unwrap().0,
        seed_tip
    );
    assert!(
        !node_sync.is_syncing(),
        "synced node must clear is_syncing() once final IBD block is admitted"
    );

    // 3. Competing fork node mines 40 blocks on a lighter fork, then connects to 100-block seed:
    //    depth 40 > MAX_GETBLOCKS_COUNT (32) proves queued side-branch draining never stalls!
    let mut ts_f = eng_fork
        .lock()
        .unwrap()
        .chain
        .params()
        .genesis_block
        .header
        .timestamp
        + 61;
    let fork_miner = sha3_384(b"fork-reorg-40");
    for _ in 1..=40 {
        let mut eng = eng_fork.lock().unwrap();
        let b = eng.chain.mine_next_block(fork_miner, vec![], ts_f).unwrap();
        eng.admit_block(&b, ts_f).unwrap();
        ts_f += 60;
    }

    let node_fork = P2pNode::start(Arc::clone(&eng_fork), cfg()).await.unwrap();
    node_fork
        .connect_peer(&node_seed.local_addr.to_string())
        .await
        .unwrap();
    for _ in 0..300 {
        let tip = eng_fork.lock().unwrap().chain.tip_info().unwrap();
        if tip.0 == seed_tip && !node_fork.is_syncing() {
            break;
        }
        sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(eng_fork.lock().unwrap().chain.tip_info().unwrap().1, 100);
    assert_eq!(
        eng_fork.lock().unwrap().chain.tip_info().unwrap().0,
        seed_tip
    );
    assert!(
        !node_fork.is_syncing(),
        "reorged node must clear is_syncing() after converging onto heavier chain"
    );

    node_seed.shutdown();
    node_sync.shutdown();
    node_fork.shutdown();
}

#[tokio::test]
async fn inbound_fake_high_version_cannot_stall_mining_via_syncing() {
    use torsor_p2p::wire::{
        MAX_HANDSHAKE_FRAME_BYTES, P2P_PROTOCOL_VERSION, WireMessage, read_frame, write_frame,
    };

    let dir = tempdir().unwrap();
    let chain = ChainState::open(dir.path().join("victim.redb"), ChainParams::devnet()).unwrap();
    let genesis_hash = chain.params().genesis_block.block_hash();
    let eng = Arc::new(Mutex::new(SharedChainEngine::new(chain)));

    // Pre-mine 5 PoW-valid headers anchored on genesis to test unsolicited inbound Headers DoS.
    let attack_chain =
        ChainState::open(dir.path().join("attacker.redb"), ChainParams::devnet()).unwrap();
    let mut ts = attack_chain.params().genesis_block.header.timestamp + 60;
    let mut attack_headers = Vec::new();
    for _ in 1..=5 {
        let b = attack_chain
            .mine_next_block(sha3_384(b"evil-inbound-header"), vec![], ts)
            .unwrap();
        attack_chain.submit_block(&b, ts).unwrap();
        attack_headers.push(b.header);
        ts += 60;
    }

    let victim = P2pNode::start(
        Arc::clone(&eng),
        P2pConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            tor_socks5_proxy: None,
            allow_future_timestamps_for_tests: true,
            allow_local_gossip_for_tests: false,
        },
    )
    .await
    .unwrap();
    assert!(!victim.is_syncing());

    // Malicious inbound peer dials victim over valid TLS 1.3 X25519MLKEM768 and lies about tip_height.
    let attacker_id = PqcTlsIdentity::generate().unwrap();
    let tcp = TcpStream::connect(victim.local_addr).await.unwrap();
    let mut tls = attacker_id
        .connector()
        .connect(PqcTlsIdentity::peer_server_name(), tcp)
        .await
        .unwrap();

    let fake_ver = WireMessage::Version {
        protocol_version: P2P_PROTOCOL_VERSION,
        network: Network::Devnet,
        genesis_hash,
        tip_height: u64::MAX,
        session_nonce: 0xdead_beef_cafe_babe,
        user_agent: "evil-peer/0.1".into(),
    };
    write_frame(&mut tls, Network::Devnet, &fake_ver)
        .await
        .unwrap();
    let _peer_ver = read_frame(
        &mut tls,
        Network::Devnet,
        MAX_HANDSHAKE_FRAME_BYTES,
        Duration::from_secs(5),
    )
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
    write_frame(&mut tls, Network::Devnet, &WireMessage::VerAck)
        .await
        .unwrap();

    for _ in 0..40 {
        if victim.peer_count() == 1 {
            break;
        }
        sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(victim.peer_count(), 1);
    assert!(
        !victim.is_syncing(),
        "unauthenticated inbound peer claiming tip_height=u64::MAX must NOT pause mining via is_syncing()"
    );

    // Even when the inbound peer sends 5 unsolicited PoW-valid heavier headers and withholds
    // the block bodies, victim MUST NOT pause local CPU mining via is_syncing().
    write_frame(
        &mut tls,
        Network::Devnet,
        &WireMessage::Headers(attack_headers),
    )
    .await
    .unwrap();
    sleep(Duration::from_millis(150)).await;
    assert!(
        !victim.is_syncing(),
        "unsolicited PoW-valid inbound Headers withholding block bodies must NOT halt local mining"
    );

    drop(tls);
    victim.shutdown();
}

#[test]
fn peer_book_sync_stall_demotes_tried_and_enforces_exponential_backoff() {
    use std::time::Instant;
    use torsor_p2p::PeerBook;

    let mut book = PeerBook::default();
    let onion = "e2pw5n65ukxqtb7r3atjidqywypzmitj6vx47irer7iyex4zzxjiv7qd.onion:18444";
    assert!(!book.has_dialable_seed(false));
    book.add_seed(onion).unwrap();
    assert!(
        !book.has_dialable_seed(false),
        ".onion seed is not dialable without Tor proxy"
    );
    assert!(
        book.has_dialable_seed(true),
        ".onion seed must be reported dialable when Tor proxy is active"
    );

    let peer = "127.0.0.1:18445";
    assert_eq!(book.ingest_addrs(&[peer.to_string()], true, 16), 1);
    assert!(book.try_begin_dial(peer));
    book.mark_dial_succeeded(peer, true);
    assert_eq!(book.tried_count(), 1);

    let now = Instant::now();
    book.mark_sync_stalled(peer, now);
    assert_eq!(
        book.tried_count(),
        0,
        "non-seed peer stalling IBD must be demoted out of tried bucket"
    );
    // Must remain backed off past the old 2s reconnect interval (>= 32s cooldown).
    assert!(
        book.next_dial_candidates(now + Duration::from_secs(15), false)
            .iter()
            .all(|(k, _)| k != peer),
        "sync-stalled peer must not be redialed inside exponential backoff window"
    );

    // Verify all built-in Testnet and Mainnet default seeds pass strict Tor v3 validation.
    for (net, expected_port) in [(Network::Testnet, 18_444u16), (Network::Mainnet, 8_444u16)] {
        let seeds = torsor_p2p::default_seed_peers(net);
        assert!(
            !seeds.is_empty(),
            "{net:?} must ship with at least one built-in Tor v3 seed"
        );
        for &spec in seeds {
            let parsed = PeerEndpoint::parse_target(spec).unwrap();
            match parsed.endpoint {
                PeerEndpoint::Onion { host, port } => {
                    assert!(
                        torsor_p2p::is_valid_tor_v3_onion(&host),
                        "invalid Tor v3 seed host for {net:?}: {host}"
                    );
                    assert_eq!(port, expected_port);
                }
                other => panic!("expected Tor v3 onion seed for {net:?}, got {other:?}"),
            }
        }
    }
}
