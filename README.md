# Torsor (TORS) — Native Post-Quantum UTXO Blockchain (NIST Category 3)

[![CI](https://github.com/torsordev/torsor/actions/workflows/ci.yml/badge.svg)](https://github.com/torsordev/torsor/actions/workflows/ci.yml) · **[Public Testnet Mining Guide (Beginners & Experts)](https://torsordev.github.io/torsor/)**

**Torsor (`TORS`)** is a Bitcoin-inspired, permissionless Proof-of-Work UTXO blockchain built from scratch in Rust with **homogeneous NIST Category 3 Post-Quantum Cryptography** across every layer — consensus, signatures, HD wallets, and peer-to-peer transport.

- **0% Premine · 0% Founder/Dev Tax · 0% ICO/Presale** — 100% Proof-of-Work fair launch.
- **No classical ECDSA/secp256k1, no classical-only TLS fallback, no hash truncation.**

> **Project Status — Mainnet Fair Launch: `2027-01-04 18:00 UTC`**  
> Public Testnet is live (`v0.1.2-testnet`, `50/50` CI tests passing, internally reviewed across multiple security passes; independent third-party review & community benchmarks invited). **Mainnet Fair Launch is scheduled for Monday, January 4, 2027 at `18:00 UTC`** — the final Mainnet Genesis block (`v1.0.0`) will commit to a freshly mined Bitcoin block hash announced at `17:50 UTC` to mathematically prove 0% secret premining. Built-in Mainnet Tor v3 seed: `7ex2kyqgvvbql6a4mvqyx46u6vybfmtlzbzcji4sonb2eiv3ftvklvid.onion:8444`.

---

## Protocol Specifications

| Parameter | Specification |
| :--- | :--- |
| **Supply & Emission** | `21,000,000 TORS` hard cap (`1 TORS = 10^8 qbits`), `50 TORS/block`, halving every `210,000` blocks |
| **Block Time & Difficulty** | `600s` (10 min) target · Lossless 448-bit integer **ASERT** per-block adjustment (`half-life = 2 days`) |
| **Proof-of-Work** | Double **`SHA3-384`** (FIPS 202, full 384-bit target, zero truncation; GPU/ASIC-friendly per ADR-0002) over 168-byte header |
| **Standard Signatures** | **`ML-DSA-65`** (NIST FIPS 204) · `pk = 1,952 B`, `sig = 3,309 B` (`sigop cost = 1`) |
| **Cold-Storage Vaults** | **`SLH-DSA-SHA2-192s`** (NIST FIPS 205, stateless hash-based) · `pk = 48 B`, `sig = 16,224 B` (`sigop cost = 40`) |
| **Block Limits** | `8,000,000 B` max serialized block · `4,000` CPU `sigops` cap (`100` SLH-DSA spends max/block) |
| **Addresses** | Single-script `SHA3-384(redeem_script)` commitments (BIP-360-inspired P2MR) encoded in Bech32m (`tors1...` / `ttors1...` / `dtors1...`) |
| **P2P Transport** | TLS 1.3 strictly locked to hybrid **`X25519MLKEM768`** (NIST FIPS 203), Compact Blocks, Tor v3 SOCKS5 |
| **HD Wallet & Backup** | Hardened-only `HKDF-SHA3-384` derivation, `Argon2id` + `AES-256-GCM` (AAD), 24-word `TORS-Mnemonic-v1` |
| **Anti-Spam Boundary** | Permissionless fee-market consensus on-chain; peripheral `Argon2id` Web Worker gateway (zero CAPTCHAs/CDNs) |

### Measured Release Benchmarks (Single-Thread)
Run `cargo run --release --example bench_pqc -p torsor-crypto` on your own hardware to verify:

| Primitive | ARMv8 SHA2-Accel (verify med / p95) | x86_64 Non-SHA-NI Xeon Gold 6152 (verify med / p95) |
| :--- | ---: | ---: |
| `double_sha3_384` (168 B header) | `1.10 us` (`~912 kH/s` / thread) | `1.94 us` (`~516 kH/s` / thread) |
| `ML-DSA-65` (FIPS 204) | `107.4 / 125.4 us` | `263.8 / 308.0 us` |
| `SLH-DSA-SHA2-192s` (FIPS 205) | `1,116.0 / 1,216.6 us` (`10.39x`) | `3,145.5 / 3,642.7 us` (`11.93x`) |

At `SIGOP_COST_SLHDSA192S = 40` (100 vault spends/block), worst-case full-block verification is **`314.5 ms` median / `364.3 ms` p95** on a single non-SHA-NI x86_64 core.

---

## Quick Start for Miners & Node Operators (60 Seconds)

### 1. Build `torsor-cli` from Source
```bash
cargo build --release --locked --bin torsor-cli
```

### 2. Initialize an Encrypted PQC Wallet & Save Your 24 Recovery Words
```bash
umask 0077
./target/release/torsor-cli --network testnet --wallet ./wallet.json --passphrase-stdin wallet init
# Write down the 24 TORS-Mnemonic-v1 words offline on paper, then derive a payout address:
./target/release/torsor-cli --network testnet --wallet ./wallet.json --passphrase-stdin wallet new-address
# Optional long-term hash-based SLH-DSA-192s vault address:
./target/release/torsor-cli --network testnet --wallet ./wallet.json --passphrase-stdin wallet new-address --vault
```

### 3. Run a Full Node & Solo CPU Miner (with Optional Tor v3 Routing)
```bash
# Built-in Testnet Tor v3 seed (`e2pw5n65ukxqtb7r3atjidqywypzmitj6vx47irer7iyex4zzxjiv7qd.onion:18444`)
# is dialed automatically when --tor-proxy is set (you may also pass extra --connect peers).
./target/release/torsor-cli \
  --network testnet \
  --data-dir ./testnet-data \
  serve \
  --p2p-listen 127.0.0.1:18444 \
  --http-listen 127.0.0.1:8080 \
  --portal-dir ./apps/web-portal \
  --tor-proxy 127.0.0.1:9050 \
  --mine-to ttors1... \
  --mine-threads 4
```

### 4. Check Balance or Send Funds Without Stopping Your Node
```bash
./target/release/torsor-cli --network testnet --wallet ./wallet.json \
  --node-url http://127.0.0.1:8080 --passphrase-stdin wallet balance

./target/release/torsor-cli --network testnet --wallet ./wallet.json \
  --node-url http://127.0.0.1:8080 --passphrase-stdin send \
  --to ttors1... --amount-qbits 500000000 --fee-qbits 10000
```

### Local Solo Devnet Sandbox (Explorer + Argon2id Faucet on `127.0.0.1:8080`)
```bash
./target/release/torsor-cli --data-dir ./devnet-data --network devnet serve \
  --p2p-listen 127.0.0.1:18444 \
  --http-listen 127.0.0.1:8080 \
  --portal-dir ./apps/web-portal \
  --enable-faucet
```

---

## Mining Pool Integration (`getblocktemplate` / `submitblock`)
Pool operators can run a **dedicated local loopback node** with `--enable-mining-rpc` (must not be co-located with `--portal-dir`, `--enable-faucet`, a Tor portal `HiddenServicePort`, or a public reverse proxy) exposing:
- `POST /api/v1/mining/template` — returns a consensus-valid block template, 168-byte `header_hex` (little-endian `nonce` at bytes `160..168`), full 384-bit `target_hex`, and canonical `block_hex`.
- `POST /api/v1/mining/submit` — validates PoW, admits the solved block, and broadcasts it over P2P Compact Blocks.

See `docs/POOL_MINING_API.md` for full JSON schemas and Stratum integration details.

---

## Workspace Architecture
- `crates/torsor-crypto`: FIPS 202/204/205 primitives, Bech32m addresses, hardened-only HD KDF, `TORS-Mnemonic-v1`.
- `crates/torsor-core`: UTXO model, canonical serialization, `txid`/`wtxid`, metered PQC script VM, BIP-65 CLTV, mempool policy.
- `crates/torsor-consensus`: Block validation, `sigops` accounting, `SHA3-384` PoW, 448-bit ASERT difficulty, atomic `redb` storage with per-tx undo/reorgs & pruning.
- `crates/torsor-p2p`: TLS 1.3 locked to `X25519MLKEM768`, headers-first IBD, Compact Blocks, eclipse-resistant `GetAddr`/`Addr` discovery (`rend-spec-v3` Tor v3 checksum + netgroup bucketing), Tor SOCKS5 connector.
- `crates/torsor-gateway`: Peripheral HTTP Explorer API, adaptive `Argon2id` anti-bot challenges, bounded devnet/testnet faucet, loopback-only pool mining RPC.
- `crates/torsor-node`: `torsor-cli` full node (`serve`), multi-thread CPU miner, live RPC client, encrypted native HD PQC wallet.
- `apps/web-portal`: Self-contained Block Explorer and `Argon2id` Web Worker Faucet (zero external CDNs).
- `deploy/testnet`: Hardened `systemd`, Tor v3 Onion Service, Nginx TLS 1.3, and Caddy templates.

## Documentation & Verification
- `docs/PLAN.md` & `docs/adr/`: Formal ADRs (`0001`–`0004`) covering NIST Level 3 parameters, 21M emission/ASERT, HD serialization, and anti-bot boundaries.
- `docs/POOL_MINING_API.md`: External miner & Stratum pool RPC reference.
- `docs/LAUNCH_CHECKLIST.md` & `docs/TEST_HISTORY.md`: Launch checklist, benchmarks, fuzzing & security audit history.
- `deploy/testnet/README.md`: Turnkey Linux + Tor v3 deployment guide.
- `./scripts/build-release.sh`, `./scripts/check-hygiene.sh`, `./scripts/export-clean-source.sh`: Reproducible stripped builds, privacy/hygiene audits, and clean source exports.
