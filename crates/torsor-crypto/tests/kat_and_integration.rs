use torsor_crypto::{
    Address, CryptoError, DerivationPath, HASH384_LEN, Hash384, MLDSA65_PK_LEN, MLDSA65_SIG_LEN,
    MLDSA65_SK_LEN, MasterSeed, MlDsa65PublicKey, MlDsa65SecretKey, MlDsa65Signature, Network,
    SLHDSA192S_PK_LEN, SLHDSA192S_SIG_LEN, SLHDSA192S_SK_LEN, SigHashType, SlhDsa192sPublicKey,
    SlhDsa192sSecretKey, SlhDsa192sSignature, double_sha3_384, merkle_root, sha3_384,
};

#[test]
fn sha3_384_matches_official_nist_fips_202_kat_vectors() {
    // Official NIST FIPS 202 / CSRC SHA3-384 test vectors:
    // Empty message ""
    let empty_expected = "0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2ac3713831264adb47fb6bd1e058d5f004";
    assert_eq!(sha3_384(b"").to_hex(), empty_expected);

    // "abc"
    let abc_expected = "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25";
    assert_eq!(sha3_384(b"abc").to_hex(), abc_expected);

    // Double hash is deterministic and distinct from single hash
    let d = double_sha3_384(b"abc");
    assert_ne!(d, sha3_384(b"abc"));
    assert_eq!(d, sha3_384(sha3_384(b"abc").as_bytes()));
}

#[test]
fn merkle_root_prevents_cve_2012_2459_duplicate_tail_malleability() {
    let a = sha3_384(b"tx-a");
    let b = sha3_384(b"tx-b");
    let c = sha3_384(b"tx-c");

    let root_3 = merkle_root(&[a, b, c]);
    let root_4_dup = merkle_root(&[a, b, c, c]);

    assert_ne!(
        root_3, root_4_dup,
        "odd-length Merkle tree must not collide with duplicated-tail even tree"
    );
    assert_eq!(merkle_root(&[]), Hash384::ZERO);
    assert_ne!(merkle_root(&[a]), a);
}

#[test]
fn bech32m_address_round_trip_and_length_bounds() {
    let script_hash = sha3_384(b"p2mr-script-commitment");
    for (network, expected_prefix, expected_len) in [
        (Network::Mainnet, "tors1q", 89),
        (Network::Testnet, "ttors1q", 90),
        (Network::Devnet, "dtors1q", 90),
    ] {
        let addr = Address::from_script_hash(network, script_hash);
        let encoded = addr.encode().expect("address encoding must succeed");
        assert!(
            encoded.starts_with(expected_prefix),
            "expected prefix {expected_prefix}, got {encoded}"
        );
        assert_eq!(encoded.len(), expected_len);
        assert!(encoded.len() <= 90, "Bech32m must stay within 90 chars");

        let decoded = Address::decode(&encoded).expect("address decoding must succeed");
        assert_eq!(decoded, addr);
        assert_eq!(decoded.script_hash(), script_hash);
    }

    // Tampered character must fail checksum verification
    let valid = Address::from_script_hash(Network::Mainnet, script_hash)
        .encode()
        .unwrap();
    let mut tampered = valid.into_bytes();
    let last = tampered.len() - 1;
    tampered[last] = if tampered[last] == b'q' { b'p' } else { b'q' };
    let tampered_str = String::from_utf8(tampered).unwrap();
    assert!(Address::decode(&tampered_str).is_err());
}

#[test]
fn mldsa65_sizes_roundtrip_and_domain_separation() {
    assert_eq!(MLDSA65_PK_LEN, 1_952);
    assert_eq!(MLDSA65_SK_LEN, 4_032);
    assert_eq!(MLDSA65_SIG_LEN, 3_309);

    let seed = [0x42u8; 32];
    let (pk1, sk1) = MlDsa65SecretKey::from_seed(&seed);
    let (pk2, _sk2) = MlDsa65SecretKey::from_seed(&seed);
    assert_eq!(pk1, pk2, "deterministic seed keygen must be reproducible");

    let msg = b"torsor-sighash-digest-v1";
    let sig = sk1
        .sign(msg, Network::Mainnet, SigHashType::All)
        .expect("ML-DSA-65 signing must succeed");
    assert_eq!(sig.as_bytes().len(), MLDSA65_SIG_LEN);

    // Valid on exact (network, sighash)
    assert!(pk1.verify(msg, &sig, Network::Mainnet, SigHashType::All));

    // Must FAIL cross-network replay (domain separation)
    assert!(!pk1.verify(msg, &sig, Network::Testnet, SigHashType::All));
    assert!(!pk1.verify(msg, &sig, Network::Devnet, SigHashType::All));

    // Must FAIL cross-sighash replay
    assert!(!pk1.verify(msg, &sig, Network::Mainnet, SigHashType::None));
    assert!(!pk1.verify(msg, &sig, Network::Mainnet, SigHashType::AllAnyoneCanPay));

    // Must FAIL on altered message
    assert!(!pk1.verify(b"tampered", &sig, Network::Mainnet, SigHashType::All));

    // Roundtrip serialization
    let pk_rt = MlDsa65PublicKey::from_bytes(pk1.as_bytes()).unwrap();
    let sig_rt = MlDsa65Signature::from_bytes(sig.as_bytes()).unwrap();
    assert!(pk_rt.verify(msg, &sig_rt, Network::Mainnet, SigHashType::All));
    assert!(matches!(
        MlDsa65PublicKey::from_bytes(&[0u8; 10]),
        Err(CryptoError::InvalidLength { .. })
    ));
}

#[test]
fn slhdsa192s_sizes_roundtrip_and_domain_separation() {
    assert_eq!(SLHDSA192S_PK_LEN, 48);
    assert_eq!(SLHDSA192S_SK_LEN, 96);
    assert_eq!(SLHDSA192S_SIG_LEN, 16_224);

    let seed = [0x99u8; 72];
    let (pk1, sk1) = SlhDsa192sSecretKey::from_seed(&seed);
    let (pk2, _sk2) = SlhDsa192sSecretKey::from_seed(&seed);
    assert_eq!(pk1, pk2, "deterministic SLH-DSA seed keygen must match");

    let msg = b"torsor-vault-sighash-digest";
    let sig = sk1
        .sign(msg, Network::Mainnet, SigHashType::All)
        .expect("SLH-DSA-SHA2-192s signing must succeed");
    assert_eq!(sig.as_bytes().len(), SLHDSA192S_SIG_LEN);

    assert!(pk1.verify(msg, &sig, Network::Mainnet, SigHashType::All));
    assert!(!pk1.verify(msg, &sig, Network::Testnet, SigHashType::All));
    assert!(!pk1.verify(msg, &sig, Network::Mainnet, SigHashType::Single));
    assert!(!pk1.verify(b"wrong-msg", &sig, Network::Mainnet, SigHashType::All));

    let pk_rt = SlhDsa192sPublicKey::from_bytes(pk1.as_bytes()).unwrap();
    let sig_rt = SlhDsa192sSignature::from_bytes(sig.as_bytes()).unwrap();
    assert!(pk_rt.verify(msg, &sig_rt, Network::Mainnet, SigHashType::All));
}

#[test]
fn hardened_hd_derivation_is_deterministic_and_isolated_by_path_and_network() {
    let master = MasterSeed::from_bytes([0x11u8; 32]);

    let p0 = DerivationPath::new(Network::Mainnet, 0, 0, 0);
    let p1 = p0.next_index().unwrap();
    let p_testnet = DerivationPath::new(Network::Testnet, 0, 0, 0);

    let (pk_a, _sk_a) = master.derive_mldsa65_keypair(p0).unwrap();
    let (pk_a_again, _) = master.derive_mldsa65_keypair(p0).unwrap();
    let (pk_b, _) = master.derive_mldsa65_keypair(p1).unwrap();
    let (pk_t, _) = master.derive_mldsa65_keypair(p_testnet).unwrap();

    assert_eq!(pk_a, pk_a_again);
    assert_ne!(pk_a, pk_b);
    assert_ne!(pk_a, pk_t);

    // Ensure Hash384 length invariant
    assert_eq!(HASH384_LEN, 48);

    // SLH-DSA derivation isolation
    let (spk_a, _) = master.derive_slhdsa192s_keypair(p0).unwrap();
    let (spk_b, _) = master.derive_slhdsa192s_keypair(p1).unwrap();
    assert_ne!(spk_a, spk_b);
}

#[test]
fn recovery_phrase_wordlist_invariants_roundtrip_and_checksum_validation() {
    use torsor_crypto::{
        CryptoError, MNEMONIC_WORD_COUNT, WORDLIST, WORDLIST_LEN, decode_recovery_phrase,
        encode_recovery_phrase,
    };

    // 1. Wordlist must be exact power-of-two 2048, strictly sorted, unique, lowercase ASCII 3..=8 chars
    assert_eq!(WORDLIST.len(), WORDLIST_LEN);
    assert_eq!(WORDLIST_LEN, 2048);
    for (idx, word) in WORDLIST.iter().enumerate() {
        assert!(
            (3..=8).contains(&word.len()) && word.bytes().all(|b| b.is_ascii_lowercase()),
            "invalid wordlist entry at {idx}: {word}"
        );
        if idx > 0 {
            assert!(
                WORDLIST[idx - 1] < *word,
                "wordlist not strictly sorted/unique at {idx}: {} >= {}",
                WORDLIST[idx - 1],
                word
            );
        }
    }

    // 2. Round-trip across edge seeds and random OS entropy
    let random_master = MasterSeed::generate().unwrap();
    for seed_bytes in [
        [0x00u8; 32],
        [0xffu8; 32],
        [0x5au8; 32],
        *random_master.as_bytes(),
    ] {
        let master = MasterSeed::from_bytes(seed_bytes);
        let phrase = master.to_recovery_phrase();
        let parts: Vec<&str> = phrase.split_whitespace().collect();
        assert_eq!(parts.len(), MNEMONIC_WORD_COUNT);

        // Case & whitespace normalization must recover identical seed + identical ML-DSA keys
        let noisy = format!(
            "  {}\n\t{}  ",
            parts[..12].join("   ").to_uppercase(),
            parts[12..].join("\n")
        );
        let restored = MasterSeed::from_recovery_phrase(&noisy).unwrap();
        assert_eq!(restored.as_bytes(), master.as_bytes());
        let p0 = DerivationPath::new(Network::Mainnet, 0, 0, 0);
        let (pk1, _) = master.derive_mldsa65_keypair(p0).unwrap();
        let (pk2, _) = restored.derive_mldsa65_keypair(p0).unwrap();
        assert_eq!(pk1, pk2);

        // Corrupting the last word's checksum bit MUST fail checksum verification
        let mut bad_parts = parts.clone();
        let last_idx = WORDLIST.binary_search(&bad_parts[23]).unwrap();
        bad_parts[23] = WORDLIST[last_idx ^ 1];
        let bad_phrase = bad_parts.join(" ");
        assert_eq!(
            decode_recovery_phrase(&bad_phrase).unwrap_err(),
            CryptoError::InvalidMnemonicChecksum
        );
    }

    // 3. Reject wrong word count, empty, >24 words, non-ASCII, >16 chars & unknown words without echoing
    let sample = encode_recovery_phrase(&[0x33u8; 32]);
    let short = sample
        .split_whitespace()
        .take(23)
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(
        decode_recovery_phrase(&short).unwrap_err(),
        CryptoError::InvalidMnemonicWordCount { actual: 23 }
    );
    assert_eq!(
        decode_recovery_phrase("").unwrap_err(),
        CryptoError::InvalidMnemonicWordCount { actual: 0 }
    );
    let long = format!("{} abandon", sample.as_str());
    assert_eq!(
        decode_recovery_phrase(&long).unwrap_err(),
        CryptoError::InvalidMnemonicWordCount { actual: 25 }
    );
    let mut unknown: Vec<&str> = sample.split_whitespace().collect();
    unknown[4] = "notawordxyz";
    let err = decode_recovery_phrase(&unknown.join(" ")).unwrap_err();
    assert_eq!(err, CryptoError::UnknownMnemonicWord { position: 5 });
    assert!(!err.to_string().contains("notawordxyz"));

    unknown[4] = "café";
    assert_eq!(
        decode_recovery_phrase(&unknown.join(" ")).unwrap_err(),
        CryptoError::UnknownMnemonicWord { position: 5 }
    );
    unknown[4] = "aaaaaaaaaaaaaaaaa";
    assert_eq!(
        decode_recovery_phrase(&unknown.join(" ")).unwrap_err(),
        CryptoError::UnknownMnemonicWord { position: 5 }
    );
}
