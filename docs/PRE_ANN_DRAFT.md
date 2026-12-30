# [PRE-ANN] Torsor (TORS) — Native Post-Quantum UTXO PoW Protocol (NIST Category 3 · Fair Launch · 0% Premine)

> *Draft announcement template for BitcoinTalk (`Announcements (Altcoins)`), Reddit, Hacker News (`Show HN`), and mining / post-quantum communities. Fill in `<REPO_URL>`, `<ARCHIVE_SHA256>`, and `<LAUNCH_DATE_UTC>` only after publishing from an isolated pseudonymous account.*

---

## Title
`[PRE-ANN] Torsor (TORS) — 100% Post-Quantum Bitcoin-Pure PoW (SHA3-384 · ML-DSA-65 · SLH-DSA-192s · TLS ML-KEM) | 0% Premine | Fair Launch`

---

## Body

### What is Torsor?
**Torsor** is an independent, permissionless UTXO blockchain written from scratch in Rust around **homogeneous NIST Category 3 Post-Quantum Cryptography** (`SHA3-384`: 192-bit quantum preimage / 128-bit BHT quantum collision security; `ML-DSA-65` & `SLH-DSA-192s` NIST Level 3 signatures; `X25519MLKEM768` hybrid TLS 1.3) with **Bitcoin-pure monetary policy** and **zero premine**.

There is no ECDSA/secp256k1 legacy layer, no classical-only TLS fallback, no premine, no founder/dev fee, no ICO, and no VC allocation.

---

### Core Technical Specifications

- **Monetary Policy**: `21,000,000 TORS` max supply (`1 TORS = 10^8 qbits`), `50 TORS` initial block reward, halving every `210,000` blocks, `100`-block coinbase maturity.
- **Consensus & PoW**: Double **`SHA3-384`** (FIPS 202, full 384-bit target, zero truncation; CPU-accessible at launch and intentionally GPU/ASIC-friendly long-term per `ADR-0002`, not memory-hard) over a canonical 168-byte header · `10 min` target block time · Lossless 448-bit integer **ASERT** difficulty adjustment per block (`half-life = 2 days`).
- **Two Native PQC Signature Tiers (`SHA3-384(redeem_script)` commitments + Bech32m `tors1...`)**:
  - **Everyday spends**: **`ML-DSA-65`** (NIST FIPS 204 — `1,952 B` pk, `3,309 B` sig, `sigop = 1`)
  - **Cold-storage vaults**: **`SLH-DSA-SHA2-192s`** (NIST FIPS 205 — stateless hash-based fallback if lattice assumptions ever weaken: `48 B` pk, `16,224 B` sig, `sigop = 40`)
- **Block & CPU DoS Caps**: `8 MB` max block size · `4,000` weighted `sigops`/block (`<= 100` SLH-DSA spends/block, statically enforced before UTXO/crypto verification).
- **Post-Quantum P2P Layer**:
  - TLS 1.3 strictly locked to hybrid **`X25519MLKEM768`** (NIST FIPS 203) — classical-only clients are rejected.
  - BIP-152-adapted **Compact Blocks** (>10x wire size reduction on PQC witnesses).
  - Eclipse-resistant `GetAddr`/`Addr` peer discovery (netgroup bucketing, SSRF filtering, `rend-spec-v3` Tor v3 checksum verification) + native SOCKS5 `.onion` routing.
- **Encrypted Native HD Wallet**: Hardened-only `HKDF-SHA3-384` derivation, `Argon2id` + `AES-256-GCM` (full metadata AAD), and 24-word `TORS-Mnemonic-v1` paper recovery.
- **Mining Support Ready on Day 1**:
  - Built-in multi-thread CPU miner (`torsor-cli serve --mine-to ... --mine-threads N`) with lock-free stale-template preemption.
  - Loopback-only **Pool Mining RPC** (`POST /api/v1/mining/template` & `/api/v1/mining/submit`) ready for Stratum pool integration.

---

### Verification & Current Benchmarks

The full workspace compiles cleanly with **42/42 automated unit, randomized/property, DoS, and multi-node P2P integration tests passing** and zero `clippy -D warnings` issues (internally reviewed; independent external audit & community review invited before Mainnet).

Single-thread `--release` benchmarks:
- **ARMv8 (SHA2-accelerated)**:
  - `double_sha3_384` (168 B header): `1.10 us` (`~912 kH/s` per thread)
  - `ML-DSA-65` verify: `107.4 us` median (`125.4 us` p95)
  - `SLH-DSA-SHA2-192s` verify: `1,116.0 us` median (`1,216.6 us` p95 — `10.39x` ratio)
- **Linux x86_64 non-SHA-NI (`Intel Xeon Gold 6152 @ 2.10GHz`, `sha_ni` absent)**:
  - `double_sha3_384` (168 B header): `1.94 us` (`~516 kH/s` per thread)
  - `ML-DSA-65` verify: `263.8 us` median (`308.0 us` p95)
  - `SLH-DSA-SHA2-192s` verify: `3,145.5 us` median (`3,642.7 us` p95 — `11.93x` ratio; worst-case 100-spend block = `314.5 ms` med / `364.3 ms` p95)

---

### Fair Launch Roadmap (Mainnet Not Yet Launched)

1. **Now — Community Audit & x86_64 Benchmark Calibration**
   - Source code: `<REPO_URL>`
   - Clean release tarball SHA-256: `<ARCHIVE_SHA256>`
   - Looking for:
     - Independent code & consensus reviewers (inspect `crates/torsor-crypto`, `torsor-core`, `torsor-consensus`, `torsor-p2p`).
     - **x86_64 (non-SHA-NI) benchmark reports**: run `cargo run --release --example bench_pqc -p torsor-crypto` and post your CPU model + output so we can confirm `SIGOP_COST_SLHDSA192S = 40` before freezing Mainnet consensus.
     - Early **mining pool operators** and **community seed operators** (see `docs/POOL_MINING_API.md` and `deploy/testnet/README.md`).
2. **Public Testnet** (built-in Tor v3 seed `e2pw5n65ukxqtb7r3atjidqywypzmitj6vx47irer7iyex4zzxjiv7qd.onion:18444` auto-connects over `--tor-proxy`):
   ```bash
   cargo build --release --locked --bin torsor-cli
   ./target/release/torsor-cli --network testnet --wallet ./w.json --passphrase-stdin wallet init
   ./target/release/torsor-cli --network testnet --wallet ./w.json --passphrase-stdin wallet new-address
   ./target/release/torsor-cli --network testnet --data-dir ./testnet-data serve \
     --tor-proxy 127.0.0.1:9050 --mine-to ttors1... --mine-threads 4
   ```
3. **Verifiable Fair-Launch Mainnet (`<LAUNCH_DATE_UTC>`)**
   - Mainnet Genesis will commit to a freshly mined Bitcoin block hash announced shortly before launch time — mathematically proving zero secret premining.
   - 0% premine, 0% dev tax, public seeds published in advance.

---

### Links
- Source Repository: `<REPO_URL>`
- Architecture Decisions (`ADR 0001`–`0004`): `<REPO_URL>/docs/adr/`
- Pool Mining RPC Spec: `<REPO_URL>/docs/POOL_MINING_API.md`
- Test & Security Audit History: `<REPO_URL>/docs/TEST_HISTORY.md`
