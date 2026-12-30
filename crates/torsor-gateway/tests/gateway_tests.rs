use std::sync::{Arc, Mutex};

use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use torsor_consensus::{ChainParams, ChainState};
use torsor_crypto::{Address, Network, double_sha3_384, sha3_384};
use torsor_gateway::{
    BlockTemplateResponse, ChallengeConfig, ChallengeManager, GatewayConfig, GatewayError,
    SubmitBlockResponse, serve_gateway, solve_challenge,
};
use torsor_p2p::{P2pConfig, P2pNode, SharedChainEngine};

#[test]
fn argon2id_matches_web_portal_noble_hashes_byte_for_byte() {
    let salt: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    let digest = torsor_gateway::compute_argon2id_digest(
        "000102030405060708090a0b0c0d0e0f",
        &salt,
        42,
        1_024,
        1,
    )
    .unwrap();
    assert_eq!(
        hex::encode(digest),
        "b9bf138e0c2450b98f47c11927a2bb24fafb9979e27a0ae0cd1fa1f12e227267",
        "Rust Argon2id must match browser @noble/hashes/esm/argon2.js byte-for-byte"
    );
}

#[test]
fn argon2id_challenge_mac_tamper_replay_and_adaptive_escalation() {
    let mut mgr = ChallengeManager::new(ChallengeConfig {
        memory_kib: 1_024,
        iterations: 1,
        base_leading_zero_bits: 2,
        max_leading_zero_bits: 8,
        load_step_requests: 3,
    })
    .unwrap();

    let now = 1_767_000_000u64;
    let tok = mgr.issue("faucet", now).unwrap();
    assert_eq!(tok.leading_zero_bits, 2);

    // 1. Tampering with leading_zero_bits must fail HMAC verification
    let mut tampered = tok.clone();
    tampered.leading_zero_bits = 0;
    assert!(matches!(
        mgr.verify_and_consume(&tampered, 0, "faucet", now),
        Err(GatewayError::InvalidChallenge(_))
    ));

    // 2. Wrong scope must fail
    assert!(matches!(
        mgr.verify_and_consume(&tok, 0, "tx", now),
        Err(GatewayError::InvalidChallenge(_))
    ));

    // 3. Valid solution succeeds once
    let nonce = solve_challenge(&tok).unwrap();
    mgr.verify_and_consume(&tok, nonce, "faucet", now + 10)
        .expect("valid Argon2id solution must verify");

    // 4. Replaying the same solved token must fail!
    assert!(matches!(
        mgr.verify_and_consume(&tok, nonce, "faucet", now + 11),
        Err(GatewayError::ChallengeReplayed)
    ));

    // 5. Flood simulation: issuing >= load_step_requests dynamically escalates difficulty!
    let _ = mgr.issue("faucet", now + 12).unwrap();
    let _ = mgr.issue("faucet", now + 13).unwrap();
    let escalated = mgr.issue("faucet", now + 14).unwrap();
    assert!(
        escalated.leading_zero_bits > tok.leading_zero_bits,
        "difficulty must adapt upward under load (was {}, now {})",
        tok.leading_zero_bits,
        escalated.leading_zero_bits
    );
}

#[tokio::test]
async fn gateway_http_blocks_unsolved_faucet_and_pays_valid_argon2id_request() {
    let dir = tempdir().unwrap();
    let chain = ChainState::open(dir.path().join("gw.redb"), ChainParams::devnet()).unwrap();
    let engine = Arc::new(Mutex::new(SharedChainEngine::new(chain)));

    let cfg = GatewayConfig {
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
        rate_limit_per_min: 100,
    };

    let (addr, handle) = serve_gateway(Arc::clone(&engine), None, cfg).await.unwrap();

    // 1. GET /api/v1/status + verify HTTP security headers and absence of wildcard CORS
    let (status_code, status_headers, status_body) =
        http_request_full(addr, "GET", "/api/v1/status", None).await;
    assert_eq!(status_code, 200);
    assert!(status_body.contains("\"network\":\"Devnet\""));
    assert!(status_body.contains("\"faucet_enabled\":true"));
    let lower_hdrs = status_headers.to_ascii_lowercase();
    assert!(lower_hdrs.contains("x-frame-options: deny"));
    assert!(lower_hdrs.contains("x-content-type-options: nosniff"));
    assert!(lower_hdrs.contains("frame-ancestors 'none'"));
    assert!(!lower_hdrs.contains("access-control-allow-origin: *"));

    // 2. Request a faucet challenge
    let (ch_code, ch_body) = http_request(
        addr,
        "POST",
        "/api/v1/challenge",
        Some(r#"{"scope":"faucet"}"#),
    )
    .await;
    assert_eq!(ch_code, 200);
    let token: torsor_gateway::ChallengeToken = serde_json::from_str(&ch_body).unwrap();

    let recipient = Address::from_script_hash(Network::Devnet, sha3_384(b"alice-faucet-script"))
        .encode()
        .unwrap();

    // 3. Submit tampered challenge (0 bits) -> rejected 403!
    let mut bad_tok = token.clone();
    bad_tok.leading_zero_bits = 0;
    let bad_req = serde_json::json!({
        "address": recipient,
        "challenge": bad_tok,
        "nonce": 0
    })
    .to_string();
    let (bad_code, _) = http_request(addr, "POST", "/api/v1/faucet", Some(&bad_req)).await;
    assert_eq!(bad_code, 403);

    // 4. Solve Argon2id challenge and claim faucet -> 200 OK + mines block 1!
    let nonce = solve_challenge(&token).unwrap();
    let ok_req = serde_json::json!({
        "address": recipient,
        "challenge": token,
        "nonce": nonce
    })
    .to_string();
    let (ok_code, ok_body) = http_request(addr, "POST", "/api/v1/faucet", Some(&ok_req)).await;
    assert_eq!(ok_code, 200, "faucet failed: {ok_body}");
    assert!(ok_body.contains("\"block_height\":1"));

    // 5. Replay same solved challenge -> 403 Forbidden!
    let (replay_code, _) = http_request(addr, "POST", "/api/v1/faucet", Some(&ok_req)).await;
    assert_eq!(replay_code, 403);

    // 6. Query address UTXOs via explorer endpoint -> confirms 50 TORS coinbase UTXO!
    let utxo_path = format!("/api/v1/address/{recipient}/utxos");
    let (u_code, u_body) = http_request(addr, "GET", &utxo_path, None).await;
    assert_eq!(u_code, 200);
    assert!(u_body.contains("\"immature_qbits\":5000000000"));

    handle.abort();
}

#[tokio::test]
async fn faucet_is_strictly_disabled_on_mainnet_even_if_enabled_in_config() {
    let dir = tempdir().unwrap();
    let chain = ChainState::open(dir.path().join("main.redb"), ChainParams::mainnet()).unwrap();
    let engine = Arc::new(Mutex::new(SharedChainEngine::new(chain)));

    let cfg = GatewayConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        enable_faucet: true, // MUST be overridden to false on Mainnet!
        ..GatewayConfig::default()
    };
    let (addr, handle) = serve_gateway(engine, None, cfg).await.unwrap();
    let (code, body) = http_request(addr, "GET", "/api/v1/status", None).await;
    assert_eq!(code, 200);
    assert!(body.contains("\"faucet_enabled\":false"));
    // Mining RPC MUST be disabled by default (403 on both template and submit BEFORE reading body!)
    let (m_code, _) = http_request(
        addr,
        "POST",
        "/api/v1/mining/template",
        Some(r#"{"payout_address":"tors1invalid"}"#),
    )
    .await;
    assert_eq!(m_code, 403);
    let (ms_code, _) = http_request(
        addr,
        "POST",
        "/api/v1/mining/submit",
        Some(r#"{"block_hex":"00"}"#),
    )
    .await;
    assert_eq!(ms_code, 403);
    handle.abort();
    let _ = handle.await;
}

#[tokio::test]
async fn pool_mining_rpc_template_submit_broadcasts_over_p2p_and_blocks_proxy_headers() {
    use std::time::Duration;
    use tokio::time::sleep;

    let dir = tempdir().unwrap();
    let eng_pool = Arc::new(Mutex::new(SharedChainEngine::new(
        ChainState::open(dir.path().join("pool.redb"), ChainParams::devnet()).unwrap(),
    )));
    let eng_peer = Arc::new(Mutex::new(SharedChainEngine::new(
        ChainState::open(dir.path().join("peer.redb"), ChainParams::devnet()).unwrap(),
    )));

    let p2p_cfg = || P2pConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        tor_socks5_proxy: None,
        allow_future_timestamps_for_tests: true,
        allow_local_gossip_for_tests: false,
    };
    let node_pool = Arc::new(
        P2pNode::start(Arc::clone(&eng_pool), p2p_cfg())
            .await
            .unwrap(),
    );
    let node_peer = Arc::new(
        P2pNode::start(Arc::clone(&eng_peer), p2p_cfg())
            .await
            .unwrap(),
    );
    node_peer
        .connect_peer(&node_pool.local_addr.to_string())
        .await
        .unwrap();
    for _ in 0..40 {
        if node_pool.peer_count() >= 1 && node_peer.peer_count() >= 1 {
            break;
        }
        sleep(Duration::from_millis(25)).await;
    }
    assert!(
        node_pool.peer_count() >= 1 && node_peer.peer_count() >= 1,
        "P2P pool and follower nodes must complete handshake"
    );

    let gw_cfg = GatewayConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        enable_faucet: false,
        enable_mining_rpc: true,
        ..GatewayConfig::default()
    };
    let (addr, handle) = serve_gateway(Arc::clone(&eng_pool), Some(Arc::clone(&node_pool)), gw_cfg)
        .await
        .unwrap();

    let payout_hash = sha3_384(b"stratum-pool-payout");
    let payout_addr = Address::from_script_hash(Network::Devnet, payout_hash)
        .encode()
        .unwrap();
    let tpl_body = serde_json::json!({ "payout_address": payout_addr }).to_string();

    // 1. Proxy forwarding & static Via marker headers MUST be rejected with 403 BEFORE body parse
    for (hdr_name, hdr_val) in [
        ("X-Forwarded-For", "198.51.100.5"),
        ("Via", "1.1 torsor-proxy"),
    ] {
        for path in ["/api/v1/mining/template", "/api/v1/mining/submit"] {
            let mut proxied = TcpStream::connect(addr).await.unwrap();
            let raw_req = format!(
                "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{hdr_name}: {hdr_val}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{tpl_body}",
                tpl_body.len()
            );
            proxied.write_all(raw_req.as_bytes()).await.unwrap();
            let mut proxied_resp = Vec::new();
            proxied.read_to_end(&mut proxied_resp).await.unwrap();
            assert!(
                String::from_utf8_lossy(&proxied_resp).starts_with("HTTP/1.1 403"),
                "mining RPC {path} must reject {hdr_name} proxied requests"
            );
        }
    }

    // 1b. Body limit isolation: >64 KiB on /template returns 413, while >64 KiB on /submit passes body layer (400)
    let oversize_pad = "a".repeat(70 * 1024);
    let tpl_oversize = format!(r#"{{"payout_address":"{oversize_pad}"}}"#);
    let (tpl_413, _) =
        http_request(addr, "POST", "/api/v1/mining/template", Some(&tpl_oversize)).await;
    assert_eq!(
        tpl_413, 413,
        "/mining/template must remain capped at 64 KiB"
    );
    let sub_large = format!(r#"{{"block_hex":"{oversize_pad}"}}"#);
    let (sub_code, _) = http_request(addr, "POST", "/api/v1/mining/submit", Some(&sub_large)).await;
    assert_eq!(
        sub_code, 400,
        "/mining/submit must allow >64 KiB bodies and reject invalid header/PoW with 400"
    );

    // 2. Wrong network payout address -> 400 Bad Request
    let mainnet_payout = Address::from_script_hash(Network::Mainnet, payout_hash)
        .encode()
        .unwrap();
    let (wrong_net_code, _) = http_request(
        addr,
        "POST",
        "/api/v1/mining/template",
        Some(&serde_json::json!({ "payout_address": mainnet_payout }).to_string()),
    )
    .await;
    assert_eq!(wrong_net_code, 400);

    // 3. Fetch consensus-valid block template (getblocktemplate)
    let (t_code, t_json) =
        http_request(addr, "POST", "/api/v1/mining/template", Some(&tpl_body)).await;
    assert_eq!(t_code, 200, "template failed: {t_json}");
    let tpl: BlockTemplateResponse = serde_json::from_str(&t_json).unwrap();
    assert_eq!(tpl.height, 1);
    assert_eq!(tpl.reward_qbits, 5_000_000_000);
    assert_eq!(tpl.header_hex.len(), 168 * 2);
    assert_eq!(tpl.target_hex.len(), 48 * 2);

    // 4. Solve PoW externally like a Stratum worker by updating nonce at bytes [160..168]
    let mut header_bytes = hex::decode(&tpl.header_hex).unwrap();
    let target_bytes = hex::decode(&tpl.target_hex).unwrap();
    let mut block_bytes = hex::decode(&tpl.block_hex).unwrap();

    // First find a guaranteed-invalid nonce and assert bad-PoW rejection (400) unconditionally
    let mut bad_block = block_bytes.clone();
    let mut bad_nonce = u64::MAX;
    while double_sha3_384(&bad_block[..168]).as_bytes().as_slice() <= target_bytes.as_slice() {
        bad_nonce = bad_nonce.wrapping_sub(1);
        bad_block[160..168].copy_from_slice(&bad_nonce.to_le_bytes());
    }
    let bad_sub = serde_json::json!({ "block_hex": hex::encode(&bad_block) }).to_string();
    let (bad_code, _) = http_request(addr, "POST", "/api/v1/mining/submit", Some(&bad_sub)).await;
    assert_eq!(bad_code, 400);

    let mut winning_nonce: Option<u64> = None;
    for candidate in 0..100_000u64 {
        header_bytes[160..168].copy_from_slice(&candidate.to_le_bytes());
        let h = double_sha3_384(&header_bytes);
        if h.as_bytes().as_slice() <= target_bytes.as_slice() {
            winning_nonce = Some(candidate);
            break;
        }
    }
    let winning_nonce = winning_nonce.expect("devnet target must solve within 100k hashes");
    block_bytes[160..168].copy_from_slice(&winning_nonce.to_le_bytes());

    // 5. Submit solved block (submitblock) -> admitted & broadcast over P2P Compact Blocks!
    let sub_body = serde_json::json!({ "block_hex": hex::encode(&block_bytes) }).to_string();
    let (s_code, s_json) =
        http_request(addr, "POST", "/api/v1/mining/submit", Some(&sub_body)).await;
    assert_eq!(s_code, 200, "submitblock failed: {s_json}");
    let sub: SubmitBlockResponse = serde_json::from_str(&s_json).unwrap();
    assert_eq!(sub.status, "accepted_tip");
    assert_eq!(sub.height, 1);

    // 6. Verify connected P2P follower node received and accepted the pool-mined block!
    for _ in 0..80 {
        if eng_peer.lock().unwrap().chain.tip_info().unwrap().1 >= 1 {
            break;
        }
        sleep(Duration::from_millis(25)).await;
    }
    let (peer_tip, peer_h, _) = eng_peer.lock().unwrap().chain.tip_info().unwrap();
    assert_eq!(peer_h, 1);
    assert_eq!(peer_tip.to_hex(), sub.block_hash);

    handle.abort();
    let _ = handle.await;
    node_pool.shutdown();
    node_peer.shutdown();
}

async fn http_request(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    json_body: Option<&str>,
) -> (u16, String) {
    let (code, _headers, body) = http_request_full(addr, method, path, json_body).await;
    (code, body)
}

async fn http_request_full(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    json_body: Option<&str>,
) -> (u16, String, String) {
    let mut sock = TcpStream::connect(addr).await.unwrap();
    let req = match json_body {
        Some(body) => format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
        None => format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"),
    };
    sock.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    sock.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8(raw).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    let status_code: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status_code, head.to_string(), body.to_string())
}
