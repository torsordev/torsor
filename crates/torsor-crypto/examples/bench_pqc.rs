use std::hint::black_box;
use std::time::{Duration, Instant};

use torsor_crypto::{
    MLDSA65_SEED_LEN, MlDsa65SecretKey, Network, SLHDSA192S_SEED_LEN, SigHashType,
    SlhDsa192sSecretKey, double_sha3_384, sha3_384,
};

/// Mirrors `torsor_core::BLOCK_HEADER_LEN` (168 B) and `torsor_core::MAX_BLOCK_SIGOPS` (4,000).
const BLOCK_HEADER_LEN_REF: usize = 168;
const MAX_BLOCK_SIGOPS_REF: f64 = 4_000.0;
const CONSERVATIVE_SLHDSA_SIGOP_COST: f64 = 40.0;

fn measure_us<F: FnMut()>(warmup: usize, iters: usize, mut f: F) -> (f64, f64, f64) {
    assert!(iters > 0, "benchmark iterations must be > 0");
    for _ in 0..warmup {
        f();
    }
    let mut samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let start = Instant::now();
        f();
        samples.push(start.elapsed());
    }
    samples.sort_unstable();
    let total: Duration = samples.iter().copied().sum();
    let mean_us = (total.as_secs_f64() * 1_000_000.0) / (iters as f64);
    let median_us = samples[iters / 2].as_secs_f64() * 1_000_000.0;
    let p95_idx = ((iters - 1) * 95) / 100;
    let p95_us = samples[p95_idx].as_secs_f64() * 1_000_000.0;
    (mean_us, median_us, p95_us)
}

fn main() {
    let msg = sha3_384(b"Torsor Phase 5 PQC benchmark message");
    let mut header_bytes = [0x42u8; BLOCK_HEADER_LEN_REF];

    println!("=== Torsor Phase 5 Release PQC Benchmarks (NIST Level 3) ===");

    // 1. Double SHA3-384 PoW header hashing (with warmup)
    for i in 0..1_000u64 {
        header_bytes[160..168].copy_from_slice(&i.to_le_bytes());
        black_box(double_sha3_384(black_box(&header_bytes)));
    }
    let pow_iters = 50_000usize;
    let start = Instant::now();
    for i in 0..pow_iters {
        header_bytes[160..168].copy_from_slice(&(i as u64).to_le_bytes());
        black_box(double_sha3_384(black_box(&header_bytes)));
    }
    let pow_elapsed = start.elapsed().as_secs_f64().max(1e-9);
    let pow_rate = (pow_iters as f64) / pow_elapsed;
    let pow_us = (pow_elapsed * 1_000_000.0) / (pow_iters as f64);
    println!("double_sha3_384 (168B header): {pow_us:.3} us/op ({pow_rate:.0} H/s single-thread)");

    // 2. ML-DSA-65 (FIPS 204)
    let ml_seed = [0x11u8; MLDSA65_SEED_LEN];
    let (ml_kg_mean, ml_kg_med, ml_kg_p95) = measure_us(10, 200, || {
        let _ = black_box(MlDsa65SecretKey::from_seed(black_box(&ml_seed)));
    });
    let (ml_pk, ml_sk) = MlDsa65SecretKey::from_seed(&ml_seed);
    let (ml_sign_mean, ml_sign_med, ml_sign_p95) = measure_us(10, 200, || {
        let sig = ml_sk
            .sign(
                black_box(msg.as_bytes()),
                Network::Mainnet,
                SigHashType::All,
            )
            .expect("ml-dsa-65 sign");
        black_box(sig);
    });
    let ml_sig = ml_sk
        .sign(msg.as_bytes(), Network::Mainnet, SigHashType::All)
        .expect("ml-dsa-65 sign");
    let (ml_ver_mean, ml_ver_med, ml_ver_p95) = measure_us(50, 1_000, || {
        let ok = ml_pk.verify(
            black_box(msg.as_bytes()),
            black_box(&ml_sig),
            Network::Mainnet,
            SigHashType::All,
        );
        assert!(ok);
    });

    println!(
        "ML-DSA-65    keygen: mean={ml_kg_mean:.1} us | med={ml_kg_med:.1} us | p95={ml_kg_p95:.1} us"
    );
    println!(
        "ML-DSA-65    sign  : mean={ml_sign_mean:.1} us | med={ml_sign_med:.1} us | p95={ml_sign_p95:.1} us"
    );
    println!(
        "ML-DSA-65    verify: mean={ml_ver_mean:.1} us | med={ml_ver_med:.1} us | p95={ml_ver_p95:.1} us"
    );

    // 3. SLH-DSA-SHA2-192s (FIPS 205)
    let slh_seed = [0x22u8; SLHDSA192S_SEED_LEN];
    let (slh_kg_mean, slh_kg_med, slh_kg_p95) = measure_us(1, 5, || {
        let _ = black_box(SlhDsa192sSecretKey::from_seed(black_box(&slh_seed)));
    });
    let (slh_pk, slh_sk) = SlhDsa192sSecretKey::from_seed(&slh_seed);
    let (slh_sign_mean, slh_sign_med, slh_sign_p95) = measure_us(1, 3, || {
        let sig = slh_sk
            .sign(
                black_box(msg.as_bytes()),
                Network::Mainnet,
                SigHashType::All,
            )
            .expect("slh-dsa-192s sign");
        black_box(sig);
    });
    let slh_sig = slh_sk
        .sign(msg.as_bytes(), Network::Mainnet, SigHashType::All)
        .expect("slh-dsa-192s sign");
    let (slh_ver_mean, slh_ver_med, slh_ver_p95) = measure_us(10, 200, || {
        let ok = slh_pk.verify(
            black_box(msg.as_bytes()),
            black_box(&slh_sig),
            Network::Mainnet,
            SigHashType::All,
        );
        assert!(ok);
    });

    println!(
        "SLH-DSA-192s keygen: mean={slh_kg_mean:.1} us | med={slh_kg_med:.1} us | p95={slh_kg_p95:.1} us"
    );
    println!(
        "SLH-DSA-192s sign  : mean={slh_sign_mean:.1} us | med={slh_sign_med:.1} us | p95={slh_sign_p95:.1} us"
    );
    println!(
        "SLH-DSA-192s verify: mean={slh_ver_mean:.1} us | med={slh_ver_med:.1} us | p95={slh_ver_p95:.1} us"
    );

    // 4. Calibration summary (guarded against sub-nanosecond division edge cases)
    let verify_ratio = slh_ver_med / ml_ver_med.max(1e-6);
    let worst_ml_4000_ms = (MAX_BLOCK_SIGOPS_REF * ml_ver_med) / 1_000.0;
    let max_slh_sigs = (MAX_BLOCK_SIGOPS_REF / CONSERVATIVE_SLHDSA_SIGOP_COST).floor();
    let worst_slh_conservative_ms = (max_slh_sigs * slh_ver_med) / 1_000.0;
    let worst_slh_p95_ms = (max_slh_sigs * slh_ver_p95) / 1_000.0;

    println!();
    println!("=== Calibration Summary ===");
    println!("Empirical verify ratio (SLH-DSA-192s / ML-DSA-65): {verify_ratio:.2}x");
    println!("Worst-case 4,000 ML-DSA-65 sigs (single-thread)  : {worst_ml_4000_ms:.1} ms");
    println!(
        "Conservative SLH-DSA-192s block @ cost={} ({} sigs): {worst_slh_conservative_ms:.1} ms median | {worst_slh_p95_ms:.1} ms p95",
        CONSERVATIVE_SLHDSA_SIGOP_COST as u64, max_slh_sigs as u64
    );
}
