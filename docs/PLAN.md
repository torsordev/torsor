# Architecture & Implementation Plan (v2) — Torsor Protocol

> [!IMPORTANT]
> This plan defines **Torsor (`TORS`)**: a decentralized, Bitcoin-inspired Proof-of-Work protocol (UTXO model, `21,000,000 TORS` hard cap), **100% post-quantum at NIST Category 3** with zero classical cryptographic fallback or central authority, paired with **economic and cryptographic anti-bot protection** on the mempool and peripheral HTTP gateway.

---

## 1. Architectural Principles & Honest Security Boundary

To avoid cryptographic contradictions or false security claims, Torsor enforces four strict principles:

1. **End-to-end NIST Category 3 post-quantum consistency**: no primitive vulnerable to Shor's algorithm (ECDSA, Ed25519, RSA, classical WebAuthn/FIDO2, RSA/class-group VDFs, elliptic-curve Groth16/Plonk) is used anywhere in the protocol.
2. **Strictly permissionless consensus (Bitcoin model)**: the UTXO core never checks human identity on-chain (any on-chain humanity gate would require a centralized issuer or federation). On-chain anti-spam relies on a **weighted fee market** (serialized bytes + signature verification CPU cost) and zero free relay.
3. **Targeted peripheral anti-bot protection (`torsor-gateway`)**: public HTTP endpoints exposed to free abuse (`devnet`/`testnet` faucet, heavy explorer queries) are protected by **client-side memory-hard Proof-of-Work (`Argon2id` Web Worker)** with adaptive difficulty and strict rate limits, with zero third-party CAPTCHAs or CDNs.
4. **Incremental delivery (MVP first)**: ship a working local UTXO + PQC + solo miner core first (Phases 0–2), then add P2P networking, the anti-bot gateway, fuzzing/benchmarks, and hardened deployment templates.

---

## 2. System Architecture

```mermaid
flowchart TD
    Peers["Remote P2P Peers"] <-->|"TLS 1.3 X25519MLKEM768 + Compact Blocks + Tor v3"| P2P["Network Layer (torsor-p2p)"]
    CLI["Native Encrypted Wallet (torsor-cli — Mainnet Keys)"] -->|"Local RPC / Offline"| Node["Full Node (torsor-node)"]
    Web["Web Explorer & Faucet (apps/web-portal — Devnet/Testnet)"] -->|"HTTPS + Argon2id Challenge"| GW["Anti-Bot Gateway (torsor-gateway)"]
    GW -->|"Filtered & Rate-Limited Queries"| Node
    P2P <-->|"Tx & Blocks (Permissionless)"| Mempool["Mempool (Fee/Weight + Eviction Policy)"]
    Node <--> Mempool
    Mempool --> Core["UTXO Core & PQC Script VM (torsor-core)"]
    Core --> Consensus["PoW Consensus & 448-bit ASERT (torsor-consensus)"]
    Core <--> Storage["Atomic Storage, Undo & Pruning (redb)"]
    Crypto["NIST Category 3 PQC + HD KDF (torsor-crypto)"] -.-> Core
    Crypto -.-> CLI
```

> [!NOTE]
> Unlike a centralized web service, consensus transactions flow permissionlessly through `torsor-p2p` or `torsor-cli` into the mempool. `torsor-gateway` is an optional peripheral facade protecting public explorer/faucet HTTP routes against scraping and free-resource abuse.

---

## 3. Cryptographic & Protocol Specification

### 3.1 Homogeneous Post-Quantum Primitives (NIST Category 3)

| Role in Torsor | NIST Standard | Selected Parameter | Key / Output Sizes | Rationale |
| :--- | :--- | :--- | :--- | :--- |
| **Everyday signatures** | **FIPS 204 (ML-DSA)** | `ML-DSA-65` | PK `1,952 B`, Sig `3,309 B`, Seed `32 B` | NIST Category 3 lattice standard; fast verification (~0.1–0.3 ms). |
| **Cold-storage vaults** | **FIPS 205 (SLH-DSA)** | `SLH-DSA-SHA2-192s` | PK `48 B`, Sig `16,224 B` | Stateless hash-based Category 3 hedge if lattice assumptions weaken. |
| **P2P Transport** | **FIPS 203 (ML-KEM)** | TLS 1.3 hybrid `X25519MLKEM768` (`rustls` + `aws-lc-rs`) | KEM PK `1,184 B`, CT `1,088 B` | **Zero custom handshake**: standard audited TLS 1.3 locked strictly to hybrid ML-KEM. |
| **Hashing, Merkle & Addresses** | **FIPS 202 (SHA-3)** | `SHA3-384` (no truncation) | Digest `48 B` | 192-bit quantum preimage (Grover), 128-bit quantum collision (BHT); fits BIP-350 Bech32m (`89–90` chars `<= 90`). |

### 3.2 UTXO Model, Scripts & Protocol Safety
- **Addresses `tors1...` / `ttors1...` / `dtors1...` (Bech32m, `89–90` chars `<= 90`)**: encode `SHA3-384(redeem_script)` commitments (`Pay-to-Merkle-Root`, zero exposed key-path, inspired by BIP-360). No `HASH160` truncation.
- **`txid` / `wtxid` separation & canonical serialization**: PQC witnesses (`WitnessPqc`) are segregated from `txid` calculation to eliminate transaction malleability; non-minimal varints are rejected.
- **Cryptographic domain separation**: every `ML-DSA-65` / `SLH-DSA-192s` signature binds the native FIPS 204/205 context string (`TORS:<network_id>:<sighash_type>`) to prevent cross-network and cross-sighash replay.
- **No on-chain commit-reveal**: unnecessary when signatures themselves are post-quantum, avoiding doubled chain size and confirmation latency.
- **Minimal metered opcodes**: `OP_CHECKMLDSA`, `OP_CHECKSLHDSA`, `OP_SHA3_384`, `OP_EQUALVERIFY`, `OP_CHECKLOCKTIMEVERIFY` (BIP-65).
- **Hardened-only PQC HD wallet**: because BIP-32 non-hardened derivation does not apply to lattice/hash-based keys, Torsor derives keys via hardened-only `HKDF-SHA3-384` (`master_seed -> HKDF-SHA3-384(path) -> 32B/96B keygen seed`) backed by a 24-word `TORS-Mnemonic-v1` recovery phrase.

### 3.3 Block Sizing, Monetary Policy & Consensus
- **Emission (Bitcoin schedule)**: strict hard cap of **`21,000,000 TORS`** (`1 TORS = 10^8 qbits`), **`50 TORS/block`** initial reward, halving every **`210,000`** blocks, **`10 min`** target block spacing, **`100`-block** coinbase maturity, **0% premine**.
- **Block & CPU DoS caps**:
  - A typical 1-in / 2-out `ML-DSA-65` transaction is ~5.4 KB;
  - Max serialized block size: **`8,000,000 B`**;
  - **Dual static limits**: serialized byte cap **and** weighted CPU `sigops` cap (**`4,000`** per block: `ML-DSA-65 = 1`, `SLH-DSA-192s = 40`, capping blocks at `<= 100` SLH-DSA spends, checked statically before UTXO/crypto verification);
  - **Native pruning**: configurable pruning of old raw block and undo payloads to bound disk usage.
- **PoW & Difficulty Adjustment**:
  - **Proof-of-Work**: double **`SHA3-384`** (FIPS 202, full 384-bit target) over a canonical 168-byte header — microsecond O(1) header validation, zero extra crypto dependency, intentionally GPU/ASIC-friendly long-term (ADR-0002);
  - **Per-block difficulty adjustment**: lossless 448-bit integer **ASERT** (`half-life = 2 days`) so sudden hashrate swings cannot stall the chain.
- **Reorg safety**: atomic UTXO state transitions in `redb` with per-tx undo records for clean chainwork-driven reorganizations.

---

## 4. Anti-Bot Layer & Client Security Model

1. **Mempool policy (`torsor-core`)**: minimum fee floor per weighted byte/sigop, bounded mempool memory with lowest-feerate eviction, and unconfirmed ancestor chain limits.
2. **Peripheral HTTP gateway (`torsor-gateway`)**:
   - Adaptive client-side **`Argon2id`** memory-hard PoW challenges (Web Worker, zero external CDNs) for free/expensive routes (`devnet`/`testnet` faucet, raw tx relay);
   - Strict body limits, IP/session rate limiting, and explicit `CSP` / `X-Frame-Options` / `nosniff` security headers;
   - Opt-in loopback-only Pool Mining RPC (`--enable-mining-rpc`), strictly forbidden from co-locating with public portals, faucets, or reverse proxies.
3. **Wallet security separation**:
   - **Mainnet / real funds**: local encrypted native HD wallet (`torsor-cli`, `Argon2id` + `HKDF-SHA3-384` + `AES-256-GCM` with full metadata AAD) — never hosted on a web server;
   - **Web portal (`apps/web-portal`)**: explicitly scoped as a `devnet`/`testnet` explorer and faucet with a clear security boundary notice.

---

## 5. Workspace Layout & Release Hygiene

```text
torsor/
├── Cargo.toml                  # Rust workspace manifest
├── Dockerfile                  # Reproducible, path-stripped release build container
├── docker-compose.yml          # Local 3-node devnet over TLS 1.3 X25519MLKEM768
├── scripts/
│   ├── build-release.sh        # Path-stripped, symbol-stripped release build
│   ├── check-hygiene.sh        # Pre-publish privacy, metadata & binary leak audit
│   ├── export-clean-source.sh  # Anonymous uid/gid=0, xattr-free source archive exporter
│   └── git-commit-utc.sh       # Strict UTC (+0000) commit helper
├── docs/
│   ├── adr/                    # ADR 0001–0004 (PQC, consensus, HD wallet, anti-bot)
│   ├── POOL_MINING_API.md      # Loopback getblocktemplate/submitblock RPC reference
│   ├── TEST_HISTORY.md         # Automated tests, benchmarks & security audit log
│   └── index.html              # Static GitHub Pages Testnet mining guide
├── deploy/testnet/             # Hardened systemd, Tor v3, Nginx TLS 1.3 & Caddy templates
├── crates/
│   ├── torsor-crypto/          # SHA3-384, ML-DSA-65, SLH-DSA-192s, Bech32m, HD HKDF, Mnemonic
│   ├── torsor-core/            # UTXO, canonical codec, txid/wtxid, script VM, mempool
│   ├── torsor-consensus/       # Block validation, sigops, 448-bit ASERT, PoW, redb undo/pruning
│   ├── torsor-p2p/             # TLS 1.3 X25519MLKEM768, Compact Blocks, GetAddr/Addr, Tor SOCKS5
│   ├── torsor-gateway/         # Peripheral explorer API, Argon2id challenges, faucet, pool RPC
│   └── torsor-node/            # Full node, multi-thread CPU miner, RPC client & torsor-cli
└── apps/
    └── web-portal/             # Self-contained Explorer & Argon2id Web Worker Faucet (zero CDNs)
```

---

## 6. Phased Roadmap

- **Phase 0 — Hygiene & ADRs (`docs/adr/0001`–`0004`)**: Complete.
- **Phase 1 — Cryptography (`torsor-crypto`)**: NIST KATs, Bech32m, hardened-only HD KDF, `TORS-Mnemonic-v1` — Complete.
- **Phase 2 — Core, Consensus & CLI (`torsor-core`, `torsor-consensus`, `torsor-node`)**: UTXO, script VM, 448-bit ASERT, atomic `redb` undo/pruning, encrypted CLI wallet — Complete.
- **Phase 3 — Post-Quantum P2P (`torsor-p2p`)**: TLS 1.3 `X25519MLKEM768`, headers-first IBD, Compact Blocks, eclipse-resistant `GetAddr`/`Addr`, native Tor v3 SOCKS5 — Complete.
- **Phase 4 — Gateway & Portal (`torsor-gateway`, `apps/web-portal`)**: Explorer API, adaptive `Argon2id` challenges, bounded faucet, loopback-only Pool Mining RPC — Complete.
- **Phase 5 — Benchmarks, Fuzzing & Audits**: `bench_pqc` calibrated on ARMv8 and non-SHA-NI x86_64 (`Xeon Gold 6152`), randomized/DoS tests, `42/42` automated Rust tests + cross-language Argon2id test passing — Complete (external community review ongoing).
- **Phase 6 — Public Testnet & Fair-Launch Mainnet**:
  - **Public Testnet**: Live via built-in Tor v3 seed (`e2pw5n65ukxqtb7r3atjidqywypzmitj6vx47irer7iyex4zzxjiv7qd.onion:18444`).
  - **Mainnet Gate**: Independent community code review, broader x86_64/ARM `bench_pqc` verification, community seeds/pools, and a Fair Launch Genesis date announced `>= 14` days in advance committing to a freshly mined Bitcoin block hash.
