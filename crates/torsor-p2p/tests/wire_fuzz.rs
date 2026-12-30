use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use tokio::io::AsyncWriteExt;
use torsor_core::{BLOCK_VERSION_V1, Block, BlockHeader, QBITS_PER_TORS, Transaction};
use torsor_crypto::{Hash384, Network, sha3_384};
use torsor_p2p::compact::CompactBlock;
use torsor_p2p::wire::{
    MAX_HANDSHAKE_FRAME_BYTES, MAX_P2P_FRAME_BYTES, P2P_PROTOCOL_VERSION, WireMessage,
    network_magic, read_frame, write_frame,
};
use torsor_p2p::{
    MAX_PER_NETGROUP, P2pError, PeerBook, PeerEndpoint, canonicalize_gossip_endpoint,
    default_seed_peers, encode_tor_v3_onion, is_valid_gossip_endpoint, is_valid_tor_v3_onion,
};

struct Rng(u64);
impl Rng {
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

fn sample_block() -> Block {
    let cb = Transaction::coinbase(1, 50 * QBITS_PER_TORS, sha3_384(b"cb"));
    let txs = vec![cb];
    let header = BlockHeader {
        version: BLOCK_VERSION_V1,
        prev_block_hash: sha3_384(b"prev"),
        merkle_root: Block::compute_merkle_root(&txs),
        witness_root: Block::compute_witness_root(&txs),
        timestamp: 1_767_000_060,
        bits: 0x30_7fffff,
        nonce: 7,
    };
    Block {
        header,
        transactions: txs,
    }
}

#[test]
fn fuzz_p2p_wire_decode_all_variants_and_peer_target_parsing() {
    let mut rng = Rng(0x9290_feed_face_b00c);
    let blk = sample_block();
    let cb = CompactBlock::from_block(&blk, 42).unwrap();
    let tx = blk.transactions[0].clone();

    // 1. Round-trip ALL 16 WireMessage variants + byte-mutation + truncation fuzzing
    let v3_onion = format!("{}:18444", encode_tor_v3_onion(&[0x42u8; 32]));
    let samples = vec![
        WireMessage::Version {
            protocol_version: P2P_PROTOCOL_VERSION,
            network: Network::Devnet,
            genesis_hash: sha3_384(b"genesis"),
            tip_height: 42,
            session_nonce: 0xdead_beef_cafe_babe,
            user_agent: "torsor/0.1.0".into(),
        },
        WireMessage::VerAck,
        WireMessage::Ping(123_456),
        WireMessage::Pong(654_321),
        WireMessage::GetHeaders {
            locator: vec![sha3_384(b"a"), sha3_384(b"b")],
            stop_hash: Hash384::ZERO,
        },
        WireMessage::Headers(vec![blk.header]),
        WireMessage::GetBlocks(vec![sha3_384(b"blk")]),
        WireMessage::Block(Box::new(blk.clone())),
        WireMessage::CompactBlock(Box::new(cb)),
        WireMessage::GetBlockTxn {
            block_hash: blk.block_hash(),
            indices: vec![0, 1, 2],
        },
        WireMessage::BlockTxn {
            block_hash: blk.block_hash(),
            txs: vec![tx.clone()],
        },
        WireMessage::InvTx(vec![tx.txid()]),
        WireMessage::GetTx(vec![tx.txid()]),
        WireMessage::Tx(Box::new(tx)),
        WireMessage::GetAddr,
        WireMessage::Addr(vec![v3_onion, "127.0.0.1:18444".into()]),
    ];

    for msg in &samples {
        let enc = msg.encode();
        assert_eq!(WireMessage::decode(&enc).unwrap(), *msg);
        // Trailing byte must always be rejected
        let mut with_extra = enc.clone();
        with_extra.push(0x00);
        assert!(WireMessage::decode(&with_extra).is_err());
        // Prefix truncations must always be rejected
        if enc.len() > 1 {
            assert!(WireMessage::decode(&enc[..enc.len() - 1]).is_err());
        }
        // Single-byte mutations must never panic
        for pos in 0..enc.len() {
            let mut mutated = enc.clone();
            mutated[pos] ^= 0xff;
            let _ = WireMessage::decode(&mutated);
        }
    }

    // 2. 8,000 random/pathological wire frames across tags 0x00..=0xff
    for i in 0..8_000u64 {
        let len = (rng.next_u64() % 512) as usize;
        let mut buf = rng.fill_bytes(len);
        if !buf.is_empty() && i % 2 == 0 {
            buf[0] = ((i % 18) as u8).saturating_add(1);
        }
        // Inject huge varint counts at multiple offsets (1, 49, 177) to verify bounded allocation
        for off in [1usize, 49, 177] {
            if buf.len() >= off + 9 && i % 5 == 0 {
                buf[off] = 0xff;
                buf[off + 1..off + 9].copy_from_slice(&u64::MAX.to_le_bytes());
            }
        }
        let _ = WireMessage::decode(&buf);
    }

    // 3. Explicit RFC 7686 .onion normalization & strict rejection of malformed targets
    let onion_trimmed = PeerEndpoint::parse_target("FOO.ONION...:18444").unwrap();
    assert_eq!(
        onion_trimmed.endpoint,
        PeerEndpoint::Onion {
            host: "foo.onion".into(),
            port: 18444,
        }
    );
    let invalid_targets = [
        "",
        ":",
        "@",
        "badhex@127.0.0.1:18444",
        "[foo.onion]:18444",
        "foo.onion:99999",
        "foo\nbar.onion:18444",
        "foo bar:18444",
        &format!("{}.onion:18444", "a".repeat(260)),
    ];
    for bad in invalid_targets {
        assert!(
            PeerEndpoint::parse_target(bad).is_err(),
            "malformed peer target must be rejected: {bad:?}"
        );
    }
}

#[tokio::test]
async fn wire_frame_reader_blocks_pre_handshake_oversize_zero_magic_and_oom_headers() {
    let magic = network_magic(Network::Devnet);

    // 1. Pre-handshake frame larger than MAX_HANDSHAKE_FRAME_BYTES -> FrameTooLarge
    let (mut writer, mut reader) = tokio::io::duplex(8_192);
    writer.write_all(&magic).await.unwrap();
    writer
        .write_all(&((MAX_HANDSHAKE_FRAME_BYTES as u32) + 1).to_le_bytes())
        .await
        .unwrap();
    drop(writer);
    let err = read_frame(
        &mut reader,
        Network::Devnet,
        MAX_HANDSHAKE_FRAME_BYTES,
        Duration::from_secs(2),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, P2pError::FrameTooLarge { .. }));

    // 2. Zero-length frame -> FrameTooLarge
    let (mut w_zero, mut r_zero) = tokio::io::duplex(64);
    w_zero.write_all(&magic).await.unwrap();
    w_zero.write_all(&0u32.to_le_bytes()).await.unwrap();
    drop(w_zero);
    assert!(matches!(
        read_frame(
            &mut r_zero,
            Network::Devnet,
            MAX_HANDSHAKE_FRAME_BYTES,
            Duration::from_secs(2),
        )
        .await,
        Err(P2pError::FrameTooLarge { actual: 0, .. })
    ));

    // 3. Wrong network magic -> InvalidMagic
    let (mut w_bad, mut r_bad) = tokio::io::duplex(64);
    w_bad.write_all(b"XXXX").await.unwrap();
    w_bad.write_all(&10u32.to_le_bytes()).await.unwrap();
    drop(w_bad);
    assert!(matches!(
        read_frame(
            &mut r_bad,
            Network::Devnet,
            MAX_HANDSHAKE_FRAME_BYTES,
            Duration::from_secs(2),
        )
        .await,
        Err(P2pError::InvalidMagic)
    ));

    // 4. Anti-OOM fake 8 MB header followed by EOF after 16 bytes -> clean Disconnected
    let (mut writer2, mut reader2) = tokio::io::duplex(1_024);
    writer2.write_all(&magic).await.unwrap();
    writer2
        .write_all(&8_000_000u32.to_le_bytes())
        .await
        .unwrap();
    writer2.write_all(&[0xaa; 16]).await.unwrap();
    drop(writer2);
    let err2 = read_frame(
        &mut reader2,
        Network::Devnet,
        MAX_P2P_FRAME_BYTES,
        Duration::from_secs(2),
    )
    .await
    .unwrap_err();
    assert!(matches!(err2, P2pError::Disconnected));

    // 5. Valid frame round-trip over duplex stream
    let (mut writer3, mut reader3) = tokio::io::duplex(1_024);
    write_frame(&mut writer3, Network::Devnet, &WireMessage::Ping(99))
        .await
        .unwrap();
    let msg = read_frame(
        &mut reader3,
        Network::Devnet,
        MAX_HANDSHAKE_FRAME_BYTES,
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    assert_eq!(msg, WireMessage::Ping(99));
}

#[test]
fn peer_book_enforces_ssrf_filtering_tor_v3_and_exponential_backoff() {
    let valid_onion_host = encode_tor_v3_onion(&[0x11u8; 32]);
    assert!(is_valid_tor_v3_onion(&valid_onion_host));
    // Tampered checksum / fake 56-char all-'a' onion MUST fail rend-spec-v3 validation
    assert!(!is_valid_tor_v3_onion(&format!("{}.onion", "a".repeat(56))));

    let valid_onion = format!("{valid_onion_host}:18444");
    let uppercase_onion = format!("{}...:18444", valid_onion_host.to_ascii_uppercase());
    let public_v4 = format!("{}:18444", Ipv4Addr::new(9, 9, 9, 9));
    let public_v6 = format!(
        "[{}]:18444",
        Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)
    );
    let pinned_public = format!("{}@{}", sha3_384(b"peer"), public_v4);

    // Non-routable / SSRF / DNS / malformed / IPv6-special / bad-checksum endpoints MUST be rejected
    let rejected = vec![
        format!("{}:18444", Ipv4Addr::LOCALHOST),
        format!("{}:18444", Ipv4Addr::UNSPECIFIED),
        format!("{}:18444", Ipv4Addr::new(0, 1, 2, 3)),
        format!("{}:18444", Ipv4Addr::new(10, 0, 0, 1)),
        format!("{}:18444", Ipv4Addr::new(172, 16, 0, 1)),
        format!("{}:18444", Ipv4Addr::new(192, 168, 1, 1)),
        format!("{}:18444", Ipv4Addr::new(192, 88, 99, 1)),
        format!("{}:80", Ipv4Addr::new(169, 254, 169, 254)),
        format!("{}:18444", Ipv4Addr::new(100, 64, 0, 1)),
        format!("{}:18444", Ipv4Addr::new(198, 51, 100, 10)),
        format!("{}:18444", Ipv4Addr::new(240, 0, 0, 1)),
        format!("[{}]:18444", Ipv6Addr::LOCALHOST),
        format!("[{}]:18444", Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
        format!("[{}]:18444", Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1)),
        format!("[{}]:18444", Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
        format!(
            "[{}]:18444",
            Ipv6Addr::new(0, 0, 0, 0, 0xffff, 0, 0x7f00, 1)
        ), // ::ffff:0:127.0.0.1
        format!(
            "[{}]:18444",
            Ipv6Addr::new(0x2002, 0x7f00, 1, 0, 0, 0, 0, 1)
        ), // 6to4
        format!("[{}]:18444", Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 1)), // Teredo
        format!("[{}]:18444", Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 1)), // RFC 9637 doc
        format!(
            "[{}%1]:18444",
            Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)
        ),
        format!("{}:0", Ipv4Addr::new(9, 9, 9, 9)),
        "localhost:18444".to_string(),
        "example.com:18444".to_string(),
        "shortv2address.onion:18444".to_string(),
        format!("{}.onion:18444", "a".repeat(56)), // invalid rend-spec-v3 checksum
        pinned_public,
    ];
    for bad in &rejected {
        assert!(
            !is_valid_gossip_endpoint(bad, false),
            "gossip endpoint must be rejected: {bad}"
        );
    }

    // Valid public IPv4, IPv6, and canonicalized Tor v3 .onion MUST be accepted
    assert_eq!(
        canonicalize_gossip_endpoint(&uppercase_onion, false).as_deref(),
        Some(valid_onion.as_str())
    );
    assert!(is_valid_gossip_endpoint(&public_v4, false));
    assert!(is_valid_gossip_endpoint(&public_v6, false));

    // Built-in Testnet default seed(s) MUST pass strict rend-spec-v3 & SSRF validation
    let testnet_seeds = default_seed_peers(Network::Testnet);
    assert!(!testnet_seeds.is_empty());
    for seed in testnet_seeds {
        assert!(
            is_valid_gossip_endpoint(seed, false),
            "default Testnet seed failed strict validation: {seed}"
        );
    }

    let mut book = PeerBook::default();
    // Clearnet external_addr MUST be rejected when tor_proxy is required
    assert!(book.set_external_addr(&public_v4, false, true).is_err());
    // Valid Tor v3 external_addr succeeds even when tor_proxy is required
    let ext_onion = format!("{}:18444", encode_tor_v3_onion(&[0x99u8; 32]));
    book.set_external_addr(&ext_onion, false, true).unwrap();

    let added = book.ingest_addrs(
        &[
            uppercase_onion,
            valid_onion.clone(), // duplicate after canonicalization
            public_v4.clone(),
            format!("{}:18444", Ipv4Addr::new(10, 0, 0, 1)), // rejected private IP
        ],
        false,
        32,
    );
    assert_eq!(added, 2);
    assert_eq!(book.known_count(), 2);

    // Anti-eclipse netgroup bucketing: flooding 20 ports on one /16 caps at MAX_PER_NETGROUP
    let mut flood = Vec::new();
    for p in 20_000u16..20_020 {
        flood.push(format!("{}:{p}", Ipv4Addr::new(8, 8, 8, 8)));
    }
    let flood_added = book.ingest_addrs(&flood, false, 32);
    assert_eq!(flood_added, MAX_PER_NETGROUP);

    // Clearnet node skips .onion in dial candidates; Tor node includes it
    let t0 = Instant::now();
    let clearnet_cands = book.next_dial_candidates(t0, false);
    assert!(!clearnet_cands.iter().any(|(k, _)| k == &valid_onion));
    assert!(clearnet_cands.iter().any(|(k, _)| k == &public_v4));
    let tor_cands = book.next_dial_candidates(t0, true);
    assert!(tor_cands.iter().any(|(k, _)| k == &valid_onion));

    // Exponential backoff defers retry after failure, promotes to `tried` on success,
    // and applies cooldown on short-lived disconnect (anti-hot-loop).
    assert!(book.try_begin_dial(&public_v4));
    assert!(!book.try_begin_dial(&public_v4));
    book.mark_dial_failed(&public_v4, t0);
    assert!(
        !book
            .next_dial_candidates(t0 + Duration::from_secs(1), false)
            .iter()
            .any(|(k, _)| k == &public_v4)
    );
    assert!(
        book.next_dial_candidates(t0 + Duration::from_secs(3), false)
            .iter()
            .any(|(k, _)| k == &public_v4)
    );

    assert!(book.try_begin_dial(&public_v4));
    book.mark_dial_succeeded(&public_v4, false);
    assert_eq!(book.active_outbound_count(), 1);
    assert_eq!(book.tried_count(), 1);

    // Short session (< 30s) enforces 2s cooldown before redial
    book.mark_disconnected(&public_v4, Duration::from_secs(1), t0);
    assert_eq!(book.active_outbound_count(), 0);
    assert!(
        !book
            .next_dial_candidates(t0 + Duration::from_secs(1), false)
            .iter()
            .any(|(k, _)| k == &public_v4)
    );
    assert!(
        book.next_dial_candidates(t0 + Duration::from_secs(3), false)
            .iter()
            .any(|(k, _)| k == &public_v4)
    );
}
