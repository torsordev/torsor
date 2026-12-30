use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use torsor_consensus::{ChainParams, ChainState};
use torsor_crypto::{Address, Network, sha3_384};
use torsor_gateway::{
    ChallengeConfig, ChallengeToken, GatewayConfig, serve_gateway, solve_challenge,
};
use torsor_p2p::SharedChainEngine;

async fn http_req(addr: SocketAddr, method: &str, path: &str, body: Option<&str>) -> (u16, String) {
    let mut stream = timeout(Duration::from_secs(5), TcpStream::connect(addr))
        .await
        .expect("connect timeout")
        .unwrap();
    let req = match body {
        Some(b) => format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
            b.len()
        ),
        None => format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"),
    };
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    timeout(Duration::from_secs(5), stream.read_to_end(&mut raw))
        .await
        .expect("read timeout")
        .unwrap();
    let text = String::from_utf8_lossy(&raw);
    let (hdr, body_str) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let code: u16 = hdr
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (code, body_str.to_string())
}

#[tokio::test]
async fn bot_flood_escalates_argon2id_difficulty_trips_rate_limits_and_blocks_forgeries() {
    let dir = tempdir().unwrap();
    let chain = ChainState::open(dir.path().join("flood.redb"), ChainParams::devnet()).unwrap();
    let engine = Arc::new(Mutex::new(SharedChainEngine::new(chain)));

    let portal_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("apps")
        .join("web-portal");

    let cfg = GatewayConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        challenge: ChallengeConfig {
            memory_kib: 1_024,
            iterations: 1,
            base_leading_zero_bits: 2,
            max_leading_zero_bits: 8,
            load_step_requests: 4,
        },
        enable_faucet: true,
        enable_mining_rpc: false,
        portal_dir: Some(portal_dir),
        rate_limit_per_min: 120,
    };

    let (addr, handle) = serve_gateway(Arc::clone(&engine), None, cfg).await.unwrap();
    let target_addr = Address::from_script_hash(Network::Devnet, sha3_384(b"bot-addr"))
        .encode()
        .unwrap();

    // 1. Verify portal exact allowlist blocks raw/percent-encoded traversals & non-allowlisted files
    for blocked in [
        "/package.json",
        "/test-argon2-compat.mjs",
        "/lib/noble-hashes/LICENSE",
        "/lib/noble-hashes/../../package.json",
        "/lib/noble-hashes/%2e%2e/%2e%2e/package.json",
        "/node_modules/@noble/hashes/esm/argon2.js",
    ] {
        let (code, _) = http_req(addr, "GET", blocked, None).await;
        assert_eq!(code, 404, "blocked asset path must return 404: {blocked}");
    }
    let (idx_code, idx_body) = http_req(addr, "GET", "/index.html", None).await;
    assert_eq!(idx_code, 200);
    assert!(idx_body.contains("Torsor Protocol Explorer"));
    let (a2_code, a2_body) = http_req(addr, "GET", "/lib/noble-hashes/argon2.js", None).await;
    assert_eq!(a2_code, 200);
    assert!(a2_body.contains("export const argon2id"));

    // 2. Automated bot burst requesting challenges: difficulty MUST escalate and rate limit MUST trip (429)
    let mut observed_bits = Vec::new();
    let mut challenge_rate_limited = 0usize;
    let mut sample_tokens = Vec::new();

    for _ in 0..36 {
        let (code, body) = http_req(
            addr,
            "POST",
            "/api/v1/challenge",
            Some(r#"{"scope":"faucet"}"#),
        )
        .await;
        if code == 200 {
            let tok: ChallengeToken = serde_json::from_str(&body).unwrap();
            observed_bits.push(tok.leading_zero_bits);
            if sample_tokens.len() < 2 {
                sample_tokens.push(tok);
            }
        } else if code == 429 {
            challenge_rate_limited += 1;
        } else {
            panic!("unexpected status {code} during challenge flood: {body}");
        }
    }

    assert!(observed_bits.len() >= 10);
    assert!(
        *observed_bits.last().unwrap() > observed_bits[0],
        "Argon2id difficulty must escalate under bot flood (start={}, peak={})",
        observed_bits[0],
        observed_bits.last().unwrap()
    );
    assert!(
        challenge_rate_limited > 0,
        "per-endpoint challenge rate limiter must return HTTP 429 under bot flood"
    );

    // 3. Forged HMAC faucet burst must fail with 403 and then trip faucet rate limit (429)
    let mut forged = sample_tokens[0].clone();
    forged.leading_zero_bits = 0;
    let forged_payload = serde_json::json!({
        "address": target_addr,
        "challenge": forged,
        "nonce": 0,
    })
    .to_string();

    let mut faucet_forbidden = 0usize;
    let mut faucet_rate_limited = 0usize;
    for _ in 0..14 {
        let (code, body) = http_req(addr, "POST", "/api/v1/faucet", Some(&forged_payload)).await;
        match code {
            403 => {
                assert!(
                    body.contains("challenge"),
                    "expected challenge error: {body}"
                );
                faucet_forbidden += 1;
            }
            429 => faucet_rate_limited += 1,
            other => panic!("unexpected faucet status under bot attack: {other}"),
        }
    }
    assert!(faucet_forbidden >= 5);
    assert!(
        faucet_rate_limited > 0,
        "faucet rate limiter must return HTTP 429 under bot attack"
    );

    // 4. Verify bots mined ZERO blocks
    let (_, tip_height, _) = engine.lock().unwrap().chain.tip_info().unwrap();
    assert_eq!(tip_height, 0, "bots must not mine a single faucet block");

    // 5. On a clean gateway: verify single-use salt consumption on wrong nonce AND legitimate solve + replay rejection
    let cfg_clean = GatewayConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        challenge: ChallengeConfig {
            memory_kib: 1_024,
            iterations: 1,
            base_leading_zero_bits: 4,
            max_leading_zero_bits: 8,
            load_step_requests: 20,
        },
        enable_faucet: true,
        enable_mining_rpc: false,
        portal_dir: None,
        rate_limit_per_min: 120,
    };
    let (addr2, handle2) = serve_gateway(Arc::clone(&engine), None, cfg_clean)
        .await
        .unwrap();

    // 5a. Wrong nonce burns the single-use salt so retrying even with the VALID nonce is rejected as replay!
    let (_, tok_burn_body) = http_req(
        addr2,
        "POST",
        "/api/v1/challenge",
        Some(r#"{"scope":"faucet"}"#),
    )
    .await;
    let tok_burn: ChallengeToken = serde_json::from_str(&tok_burn_body).unwrap();
    let valid_burn_nonce = solve_challenge(&tok_burn).unwrap();
    let salt_bytes: [u8; 16] = hex::decode(&tok_burn.salt_hex).unwrap().try_into().unwrap();
    let mut wrong_nonce = valid_burn_nonce.wrapping_add(1);
    while torsor_gateway::count_leading_zero_bits(
        &torsor_gateway::compute_argon2id_digest(
            &tok_burn.salt_hex,
            &salt_bytes,
            wrong_nonce,
            tok_burn.memory_kib,
            tok_burn.iterations,
        )
        .unwrap(),
    ) >= tok_burn.leading_zero_bits
    {
        wrong_nonce = wrong_nonce.wrapping_add(1);
    }
    let bad_nonce_payload = serde_json::json!({
        "address": target_addr,
        "challenge": tok_burn,
        "nonce": wrong_nonce,
    })
    .to_string();
    let (bad_code, bad_body) =
        http_req(addr2, "POST", "/api/v1/faucet", Some(&bad_nonce_payload)).await;
    assert_eq!(bad_code, 403);
    assert!(
        bad_body.contains("failed"),
        "expected invalid PoW: {bad_body}"
    );

    let retry_valid_payload = serde_json::json!({
        "address": target_addr,
        "challenge": tok_burn,
        "nonce": valid_burn_nonce,
    })
    .to_string();
    let (burned_code, burned_body) =
        http_req(addr2, "POST", "/api/v1/faucet", Some(&retry_valid_payload)).await;
    assert_eq!(burned_code, 403);
    assert!(
        burned_body.contains("consumed") || burned_body.contains("replay"),
        "salt must be burned on first attempt (anti-retry DoS): {burned_body}"
    );

    // 5b. Legitimate client solving a fresh challenge succeeds once and cannot replay
    let (c_code, c_body) = http_req(
        addr2,
        "POST",
        "/api/v1/challenge",
        Some(r#"{"scope":"faucet"}"#),
    )
    .await;
    assert_eq!(c_code, 200);
    let legit_tok: ChallengeToken = serde_json::from_str(&c_body).unwrap();
    let nonce = solve_challenge(&legit_tok).unwrap();
    let legit_payload = serde_json::json!({
        "address": target_addr,
        "challenge": legit_tok,
        "nonce": nonce,
    })
    .to_string();

    let (ok_code, _) = http_req(addr2, "POST", "/api/v1/faucet", Some(&legit_payload)).await;
    assert_eq!(ok_code, 200, "legitimate solved Argon2id request must pass");
    let (replay_code, replay_body) =
        http_req(addr2, "POST", "/api/v1/faucet", Some(&legit_payload)).await;
    assert_eq!(replay_code, 403, "replayed token must be rejected");
    assert!(
        replay_body.contains("consumed") || replay_body.contains("replay"),
        "expected replay error body: {replay_body}"
    );

    let (_, tip_height_after, _) = engine.lock().unwrap().chain.tip_info().unwrap();
    assert_eq!(tip_height_after, 1);

    // 6. Verify POST /api/v1/utxos/batch validation bounds & happy path
    let (empty_code, _) = http_req(
        addr2,
        "POST",
        "/api/v1/utxos/batch",
        Some(r#"{"addresses":[]}"#),
    )
    .await;
    assert_eq!(empty_code, 400);
    let too_many: Vec<&str> = (0..65).map(|_| target_addr.as_str()).collect();
    let too_many_body = serde_json::json!({ "addresses": too_many }).to_string();
    let (over_code, _) = http_req(addr2, "POST", "/api/v1/utxos/batch", Some(&too_many_body)).await;
    assert_eq!(over_code, 400);
    let ok_batch_body = serde_json::json!({ "addresses": [target_addr] }).to_string();
    let (batch_code, batch_resp) =
        http_req(addr2, "POST", "/api/v1/utxos/batch", Some(&ok_batch_body)).await;
    assert_eq!(batch_code, 200);
    assert!(batch_resp.contains("\"tip_height\":1"));
    assert!(batch_resp.contains("\"coinbase_maturity\":5"));

    handle.abort();
    handle2.abort();
    let _ = handle.await;
    let _ = handle2.await;
}

#[tokio::test]
async fn mainnet_gateway_hard_disables_faucet_and_faucet_challenges_even_when_flag_true() {
    let dir = tempdir().unwrap();
    let chain = ChainState::open(dir.path().join("main.redb"), ChainParams::mainnet()).unwrap();
    let engine = Arc::new(Mutex::new(SharedChainEngine::new(chain)));

    let cfg = GatewayConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        challenge: ChallengeConfig::default(),
        enable_faucet: true, // MUST be overridden to false on Mainnet!
        enable_mining_rpc: false,
        portal_dir: None,
        rate_limit_per_min: 60,
    };
    let (addr, handle) = serve_gateway(Arc::clone(&engine), None, cfg).await.unwrap();

    let (st_code, st_body) = http_req(addr, "GET", "/api/v1/status", None).await;
    assert_eq!(st_code, 200);
    assert!(st_body.contains("\"network\":\"Mainnet\""));
    assert!(st_body.contains("\"faucet_enabled\":false"));

    // 1. /api/v1/challenge for scope="faucet" must be rejected with FaucetDisabled (403)
    let (ch_code, ch_body) = http_req(
        addr,
        "POST",
        "/api/v1/challenge",
        Some(r#"{"scope":"faucet"}"#),
    )
    .await;
    assert_eq!(ch_code, 403);
    assert!(
        ch_body.contains("faucet is disabled"),
        "expected explicit FaucetDisabled body on challenge endpoint, got: {ch_body}"
    );

    // 2. /api/v1/challenge for scope="tx" still works on Mainnet
    let (tx_ch_code, tx_ch_body) =
        http_req(addr, "POST", "/api/v1/challenge", Some(r#"{"scope":"tx"}"#)).await;
    assert_eq!(tx_ch_code, 200);
    let tx_tok: ChallengeToken = serde_json::from_str(&tx_ch_body).unwrap();

    // 3. /api/v1/faucet must explicitly return FaucetDisabled BEFORE checking challenge
    let mainnet_addr = Address::from_script_hash(Network::Mainnet, sha3_384(b"main-addr"))
        .encode()
        .unwrap();
    let payload = serde_json::json!({
        "address": mainnet_addr,
        "challenge": tx_tok,
        "nonce": 0,
    })
    .to_string();
    let (f_code, f_body) = http_req(addr, "POST", "/api/v1/faucet", Some(&payload)).await;
    assert_eq!(f_code, 403);
    assert!(
        f_body.contains("faucet is disabled"),
        "expected explicit FaucetDisabled body (not wrong-nonce 403!), got: {f_body}"
    );

    let (_, tip_height, _) = engine.lock().unwrap().chain.tip_info().unwrap();
    assert_eq!(tip_height, 0);

    handle.abort();
    let _ = handle.await;
}
