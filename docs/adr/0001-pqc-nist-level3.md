# ADR-0001: Homogenous NIST Level 3 Post-Quantum Cryptography

- **Status**: Accepted
- **Date**: 2026-12-29

## Context

Torsor is a Bitcoin-style UTXO protocol engineered to resist both classical and cryptographically relevant quantum adversaries (Shor's and Grover's algorithms) without relying on vulnerable elliptic-curve fallbacks.

## Decision

Standardize every cryptographic primitive in Torsor on **NIST Post-Quantum Category 3** (and FIPS 202):

1. **Primary Transaction Signatures — ML-DSA-65 (NIST FIPS 204)**
   - Public key: `1,952 bytes`
   - Signature: `3,309 bytes`
   - Seed: `32 bytes`
   - Fast verification (~0.1 ms), compact relative to hash-based alternatives.
2. **Conservative Vault / Backup Signatures — SLH-DSA-SHA2-192s (NIST FIPS 205)**
   - Public key: `48 bytes`
   - Signature: `16,224 bytes`
   - Hash-only security assumption (zero lattice assumptions), matching Category 3.
3. **Hashing, Merkle Trees & Addresses — SHA3-384 (NIST FIPS 202)**
   - Digest: `48 bytes` (no truncation such as `HASH160`).
   - 192-bit preimage resistance under Grover, 128-bit collision bound under BHT.
   - Fits natively in Bech32m (`tors1...`: 88 characters, within the 90-char limit).
4. **Domain Separation**
   - Every ML-DSA-65 and SLH-DSA-SHA2-192s signature uses the native FIPS 204/205 context byte string `Torsor:<network_id>:<sighash_type>` to prevent cross-network and cross-protocol replay.
5. **P2P & Transport Encryption (Phase 3)**
   - Standard audited `tokio-rustls` + `aws-lc-rs` strictly locked to TLS 1.3 hybrid PQC (`X25519MLKEM768`, FIPS 203) and 256-bit AEAD suites, with optional `PeerId` pinning (`SHA3-384(cert_der)`) and Tor SOCKS5 `.onion` tunneling. No custom cryptographic handshake.
6. **CPU DoS Weighting (`sigops`)**
   - Blocks enforce both a byte weight limit (`8 MB`) and a CPU verification budget (`MAX_BLOCK_SIGOPS = 4,000`), enforced statically in `validate_block_structure` **before** signature execution.
   - **Phase 5 Release Benchmarks** (`cargo run --release --offline -p torsor-crypto --example bench_pqc`, 64-bit ARMv8 SHA2-accelerated CPU, single-thread):
     | Primitive | Keygen (med / p95) | Sign (med / p95) | Verify (med / p95) | Sigop Cost | Max / Block |
     | :--- | ---: | ---: | ---: | ---: | ---: |
     | `double_sha3_384` (168 B header) | — | — | `1.10 us` (`~912 kH/s`) | — | — |
     | `ML-DSA-65` (FIPS 204) | `195.7 / 231.2 us` | `366.2 / 1,145.5 us` | `107.4 / 125.4 us` | `1` | `4,000` (~1,480 by 8 MB cap) |
     | `SLH-DSA-SHA2-192s` (FIPS 205) | `147.7 / 149.6 ms` | `1,545.3 / 1,554.7 ms` | `1,116.0 / 1,216.6 us` | `40` | `100` (~1.62 MB) |
   - **Empirical cross-architecture validation (`Intel Xeon Gold 6152 @ 2.10GHz`, Linux x86_64, `sha_ni` ABSENT)**:
     | Primitive | Keygen (med / p95) | Sign (med / p95) | Verify (med / p95) | Sigop Cost | Max / Block |
     | :--- | ---: | ---: | ---: | ---: | ---: |
     | `double_sha3_384` (168 B header) | — | — | `1.94 us` (`~516 kH/s`) | — | — |
     | `ML-DSA-65` (FIPS 204) | `459.7 / 597.3 us` | `919.6 / 2,338.0 us` | `263.8 / 308.0 us` | `1` | `4,000` (~1,480 by 8 MB cap) |
     | `SLH-DSA-SHA2-192s` (FIPS 205) | `366.2 / 374.5 ms` | `3,699.0 / 3,699.0 ms` | `3,145.5 / 3,642.7 us` | `40` | `100` (~1.62 MB) |
   - Empirical verify ratio is `10.39x` on SHA2-accelerated ARMv8 and **`11.93x`** on non-SHA-NI x86_64 (`Intel Xeon Gold 6152`). At `SIGOP_COST_SLHDSA192S = 40` (`100` vault spends/block), worst-case full-block verification stays at **`314.5 ms` median / `364.3 ms` p95** on a single non-SHA-NI x86_64 core (and `111.6 ms` on ARMv8), confirming `SIGOP_COST_SLHDSA192S = 40` as safe and well-calibrated for Mainnet.

## Consequences

- **Positive**: Zero quantum-vulnerable primitives in consensus or signatures; uniform Category 3 security margin; addresses never expose raw public keys prior to spending (BIP 360-inspired P2MR model).
- **Trade-off**: Typical 1-in/2-out `ML-DSA-65` transactions weigh ~5.4 KB (~20x Bitcoin classic), limiting throughput to ~2.4 tx/s at 8 MB / 10 min and requiring native block pruning.
