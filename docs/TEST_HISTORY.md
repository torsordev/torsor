# Torsor — Test, Benchmark & Security Audit History

This document records all automated tests, fuzzing campaigns, release benchmarks, live devnet scenarios, specialist security/code audits, and privacy/hygiene verifications executed across the Torsor protocol workspace prior to source export.

---

## 1. Automated Test Matrix Summary

All workspace checks pass **100% offline** (vendored Rust crates in `vendor/` + browser-native vendored `@noble/hashes` ESM modules in `apps/web-portal/lib/noble-hashes/`):

- **Formatting**: `cargo fmt --all --check` — **PASS**
- **Static Analysis**: `cargo clippy --workspace --all-targets --offline -- -D warnings` — **PASS (0 warnings)**
- **Cross-Language Crypto Check**: `node apps/web-portal/test-argon2-compat.mjs` — **PASS**
- **Automated Rust Suite**: **50 / 50 tests PASS**

| Crate / Target | Test Suite | Tests | Verified Scope |
| :--- | :--- | ---: | :--- |
| `torsor-crypto` | `tests/kat_and_integration.rs` | 7 | NIST FIPS 202 `SHA3-384` KATs; CVE-2012-2459 Merkle malleability defense; Bech32m `tors1`/`ttors1`/`dtors1` bounds; `ML-DSA-65` (FIPS 204) & `SLH-DSA-SHA2-192s` (FIPS 205) sizes & cross-network/sighash domain separation; hardened-only `HKDF-SHA3-384` HD isolation; 2,048-word `TORS-Mnemonic-v1` dictionary invariants, round-trip, `SHA3-384` checksum rejection & zero secret echo on error. |
| `torsor-core` | `tests/core_tests.rs` | 5 | Canonical serialization & non-minimal CompactSize rejection; `txid`/`wtxid` non-malleability split; 168-byte header round-trip; `ML-DSA-65` & `SLH-DSA-192s` scripts + BIP-65 CLTV finality; VM `OP_DUP`/`OP_SHA3_384` DoS blocks; mempool fee floor, atomic eviction & child preservation. |
| `torsor-core` | `tests/fuzz_and_dos.rs` | 3 | 6,000 random/pathological `u64::MAX` varint buffers + 2,000 bit-flip/truncation canonical round-trips on `Transaction`/`BlockHeader`/`Block`; 4,000 random VM scripts cross-checked with `count_script_sigops` + targeted stack/hash/op bombs + CLTV edge cases (`u32::MAX` sequence, domain mismatch); mempool spam flood eviction & `MempoolFull` retention. |
| `torsor-consensus` | `tests/consensus_tests.rs` | 6 | Bitcoin 21,000,000 TORS halving cap (`2,099,999,997,690,000 qbits`); 448-bit ASERT non-saturation on `Mainnet`/`Testnet`/`Devnet` genesis bits; monotonic `U384` compact bits & ASERT; excessive coinbase & invalid heavier fork rejection; full devnet mining, `ML-DSA-65`/`SLH-DSA-192s` spending, maturity, atomic `TxUndo` reorg & pruning; O(1) untruncated MVCC `scan_utxos_at_tip_for_scripts_with_totals` totals when page-limited. |
| `torsor-consensus` | `tests/dos_and_fuzz.rs` | 2 | Static rejection (`BlockSigopsExceeded` prior to UTXO/crypto verification) of an `SLH-DSA-192s`-stuffed block (`101 * 40 = 4,040 > 4,000`); 5,000 random compact-bits round-trips + 3,000 ASERT fuzz evaluations across `0x10..0x30` targets, `eval_height = u64::MAX`, and `eval_time = 0 / u64::MAX`. |
| `torsor-p2p` | `src/engine.rs` (unit) | 2 | `PendingBlockQueue` deduplication & cap enforcement; `PeerRegistry` outbound-only `is_syncing()` state, inbound non-interference & bounded `bootstrap_grace_until` expiry. |
| `torsor-p2p` | `tests/p2p_tests.rs` | 8 | TLS 1.3 `X25519MLKEM768` enforcement & classical-only `X25519` downgrade rejection; Tor SOCKS5 `ATYP=0x03` tunneling & RFC 7686 `.onion` trailing-dot protection; Compact Blocks size reduction & missing-tx reconstruction; 3-node PQC P2P IBD, tx relay, Compact Blocks & reorg; 3-node `GetAddr`/`Addr` gossip discovery & automatic seed reconnect; 100-block pipelined IBD + 40-block deep reorg; inbound fake `Version`/unsolicited `Headers` anti-mining-halt DoS; `PeerBook::mark_sync_stalled` demotion & exponential backoff. |
| `torsor-p2p` | `tests/wire_fuzz.rs` | 3 | All 16 `WireMessage` variants (including `Version.session_nonce`, `GetAddr`, `Addr`) round-trip + byte-mutation + truncation + trailing-byte fuzzing + 8,000 random frames with multi-offset `u64::MAX` varints; adversarial `PeerEndpoint::parse_target` checks; pre-handshake oversize, zero-length, invalid magic & fake 8 MB anti-OOM frame reader checks; `PeerBook` RFC 6890 IPv4/IPv6 SSRF + Tor v3 `rend-spec-v3` checksum + anti-eclipse netgroup bucketing + clearnet-over-Tor rejection + exponential & short-session backoff. |
| `torsor-gateway` | `tests/gateway_tests.rs` | 5 | Byte-for-byte Rust vs JS `@noble/hashes` Argon2id match (`b9bf138e0c2450b98f47c11927a2bb24fafb9979e27a0ae0cd1fa1f12e227267`); HMAC-SHA3-384 tamper, scope, replay & adaptive escalation; HTTP security headers & solved faucet payout; Mainnet faucet hard-disable + default-off mining RPC (`403`); loopback-only Pool Mining RPC (`POST /api/v1/mining/template` & `/submit`), proxy-header (`X-Forwarded-For`, `Via`) pre-body rejection, `64 KiB` vs `16 MB` body-limit isolation, bad-PoW rejection, external PoW solve & P2P Compact Block relay. |
| `torsor-gateway` | `tests/load_and_resilience.rs` | 2 | Exact 12-path portal asset allowlist & raw/`%2e%2e` path traversal blocking; automated bot flood escalating Argon2id difficulty & tripping HTTP 429 rate limits (`0` blocks mined by bots); single-use salt consumption even on failed nonce (anti-retry DoS); `POST /api/v1/utxos/batch` bounds (`0`, `65`, valid); Mainnet hard-disable on both `/api/v1/challenge` (`scope: "faucet"`) and `/api/v1/faucet`. |
| `torsor-node` | `src/rpc_client.rs` (unit) | 3 | Chunked HTTP decoder overflow (`usize::MAX`, `usize::MAX - 1`), `+` sign, missing final CRLF & multi-chunk tests; URL validation (`port == 0`, bracketed non-IPv6, non-loopback plaintext HTTP rejection), `+200` status / conflicting `Transfer-Encoding` + `Content-Length` rejection, and remote Argon2id cap rejection; untruncated `batch_balance` summary validation, `MAX_MONEY` checks & legacy fallback. |
| `torsor-node` | `tests/node_e2e.rs` | 4 | Encrypted wallet wrong-passphrase & AAD metadata tampering rejection, devnet mining, `ML-DSA-65` & `SLH-DSA-192s` vault round-trip, pruning, 24-word backup -> wallet deletion -> restore + store scan + spend; live `NodeRpcClient` status, `POST /api/v1/utxos/batch`, live 24-word restore + scan + anti-TOCTOU `commit_new` double-write guard + offline signing + Argon2id broadcast into running server mempool; continuous 2-thread CPU miner (`spawn_cpu_miner`) thread-bound validation, P2P Compact Block sync to follower node & clean shutdown; deterministic IBD miner pause (`syncing=true`, 0 blocks mined during hold), instant `Headers([])` resume, and 60-block canonical seed convergence. |

---

## 2. Phase 5 Release Benchmarks (`torsor-crypto/examples/bench_pqc.rs`)

Executed offline in `--release` profile (64-bit ARMv8 SHA2-accelerated CPU, single-thread):

| Primitive | Keygen (med / p95) | Sign (med / p95) | Verify (med / p95) | Sigop Cost | Block Cap |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `double_sha3_384` (168 B header) | — | — | `1.10 us` (`~912 kH/s`) | — | — |
| `ML-DSA-65` (FIPS 204) | `195.7 / 231.2 us` | `366.2 / 1,145.5 us` | `107.4 / 125.4 us` | `1` | `4,000` (`~1,480` by 8 MB cap) |
| `SLH-DSA-SHA2-192s` (FIPS 205) | `147.7 / 149.6 ms` | `1,545.3 / 1,554.7 ms` | `1,116.0 / 1,216.6 us` | `40` | `100` (`~1.62 MB`) |

- **Calibration outcome**:
  - **ARMv8 (SHA2-accelerated)**: empirical verify ratio `10.39x` (`111.6 ms` med / `121.7 ms` p95 for 100 SLH-DSA spends).
  - **Linux x86_64 non-SHA-NI (`Intel Xeon Gold 6152 @ 2.10GHz`, `sha_ni` absent)**: `double_sha3_384 = 1.94 us (~516 kH/s)`, `ML-DSA-65 verify = 263.8 / 308.0 us`, `SLH-DSA-192s verify = 3,145.5 / 3,642.7 us` (`11.93x` ratio; 100 SLH-DSA spends @ `SIGOP_COST_SLHDSA192S = 40` = **`314.5 ms` median / `364.3 ms` p95**). Confirms `SIGOP_COST_SLHDSA192S = 40` as empirically safe on non-SHA-NI server CPUs.

---

## 3. Live Local Devnet End-to-End Scenarios Verified

All interactive scenarios were executed against the compiled stripped release binary (`target/release/torsor-cli`) on loopback only (`127.0.0.1:18444` P2P + `127.0.0.1:8080` HTTP):

1. **Browser Anti-Bot Faucet & Explorer (`http://127.0.0.1:8080`)**:
   - Diagnosed and fixed a real browser Web Worker ESM bug (`@noble/hashes/esm/utils.js` bare specifier `'@noble/hashes/crypto'`) by vendoring 7 browser-native ESM modules into `apps/web-portal/lib/noble-hashes/` behind an exact 12-path gateway allowlist.
   - Solved live `Argon2id` Web Worker challenge in browser -> mined Block `#1` (`50.00000000 TORS`, 307 B) -> verified immature coinbase UTXO in Explorer.
2. **Coinbase Maturation & `ML-DSA-65` -> `SLH-DSA-192s` Vault Transfer**:
   - Derived fresh `SLH-DSA-SHA2-192s` vault address (`--vault`), mined 5 maturation blocks (`#2..#6`), confirmed `50.00000000 TORS` transitioned from `immature` to `spendable`, and transferred `12.50000000 TORS` (+ `10,000 qbits` fee) confirmed in Block `#7` (`2 tx`, `5,813 bytes`, exact `~5.5 KB` `ML-DSA-65` tx weight).
3. **Two Independent Encrypted Wallets (Alice -> Bob)**:
   - Created two separate encrypted HD wallets (`wallet-alice`, `wallet-bob`), funded Alice via browser faucet, transferred `5.00000000 TORS` from Alice to Bob, and verified Bob's spendable `5.00000000 TORS` UTXO live in the browser explorer.
4. **Live RPC (`--node-url`) + 24-Word Restore Without Stopping `serve`**:
   - Exported Bob's 24-word `TORS-Mnemonic-v1` recovery phrase (`wallet show-recovery`), restored it with a new passphrase via `--node-url http://127.0.0.1:8080 ... wallet restore --scan` (rediscovered `1 UTXO, 5.00000000 TORS` at height `14` while `serve` stayed running).
   - Signed `1.00000000 TORS` locally from the restored wallet (`ML-DSA-65`), solved the gateway `Argon2id` challenge automatically in `torsor-cli`, and broadcast directly into the live server mempool (`status=admitted`, `mempool: 1 tx (5506 bytes)`).
5. **Live Cross-Machine Testnet Over Public Tor v3 (`macOS ARMv8` ↔ `Debian 12 Linux x86_64`)**:
   - Deployed clean source archive on a fresh hardened Debian 12 x86_64 VPS (`Intel Xeon Gold 6152`, `systemd-analyze security = 2.8 OK`, UFW closed on all P2P/HTTP ports, Tor v3 Onion Service `e2pw5n65ukxqtb7r3atjidqywypzmitj6vx47irer7iyex4zzxjiv7qd.onion:18444`).
   - Verified automatic zero-config discovery via `default_seed_peers(Network::Testnet)` (handshake completed in `3s` over Tor v3 TLS 1.3 `X25519MLKEM768`), bidirectional IBD & 2-thread CPU mining up to height `#87` (converging to identical `tip_hash` across both machines in `4s` after optimizing `in_flight_blocks` IBD batch tracking), and automatic Tor v3 reconnection in `8s` with zero state loss after `systemctl restart torsor-testnet`.

---

## 4. Specialist Security & Code Audits (Summary of Remediated Findings)

Six dedicated multi-perspective review passes (`rust-reviewer` + `security-reviewer`) were executed across Paliers 1–3, the usability upgrade, the adoption/deployment bricks, and the pool mining RPC API; **all CRITICAL and HIGH findings were remediated and regression-tested**:

| Phase | Key Findings Discovered & Fixed |
| :--- | :--- |
| **Palier 1 (Crypto, Core, Consensus, Wallet)** | Lossless 448-bit `U448` ASERT math (fixed 384-bit target saturation); per-transaction `TxUndo` in reverse tx order (fixed intra-block phantom UTXO resurrection on reorg); strict BIP-65 `OP_CHECKLOCKTIMEVERIFY` finality & domain enforcement; Script VM CPU/hash/stack-memory caps; atomic mempool package eviction & child preservation; wallet per-save HKDF subkey + full metadata AAD + `0o600` `create_new` persistence. |
| **Palier 2 (P2P, Gateway, Web Portal)** | `GetBlockTxn` duplicate-index OOM amplification defense; pre-Argon2id single-use salt consumption + `spawn_blocking` `Semaphore(8)` DoS defense; bounded P2P inbound slots (`64`), 4 KiB pre-handshake cap & 64 KiB incremental frame reads; IPv6 `/64` rate-limit normalization & per-endpoint limiters; strict HTTP security headers & zero wildcard CORS; Tor RFC 7686 `.onion` leak defense & `PeerId` pinning; faucet wall-clock timestamp alignment. |
| **Palier 3 (Fuzzing, Benchmarks, Privacy Scripts)** | `SighashCache` eliminating `O(inputs * outputs)` SHA3-384 amplification; static pre-validation & pre-allocation stack checks in `execute_p2mr_script`; conservative `SIGOP_COST_SLHDSA192S = 40` retention pending non-SHA-NI x86_64 benchmarks; browser Web Worker concurrency lock & `AbortController` timeouts; `check-hygiene.sh` SIGPIPE-free binary scanning + per-token IPv4/IPv6 checks; `build-release.sh` reverse `--remap-path-prefix` precedence fix; `export-clean-source.sh` direct macOS `bsdtar --no-xattrs --no-mac-metadata` probing + verified zero `LIBARCHIVE.xattr` headers. |
| **Usability Upgrade (24-Word Backup & Live RPC)** | Chunked HTTP `usize` overflow (`size + 2`) & strict HTTP/1.1 framing hardening; client-side Argon2id challenge caps + bounded solver attempts; post-connect `peer_addr().ip().is_loopback()` check against DNS/hosts bypass; multi-chunk `tip_height` snapshot retry; bounded `list_utxos_for_scripts_limited` + UTXO scan semaphore + `Cache-Control: no-store`; non-clobbering atomic `hard_link` wallet creation + scan-before-commit restore; bounded `Zeroizing<String>` stdin/file reads. |
| **Adoption Bricks & Testnet Deployment Kit** | Lock-free bounded faucet PoW (`250,000` hashes outside `engine.lock()`, `503` on high ASERT difficulty, faucet default-off on Testnet); eclipse-resistant `PeerBook` (`tried`/`new` split, `/16` IPv4 / `/32` IPv6 / `.onion` netgroup cap `4`, canonical endpoint keys preserving `PeerId@` pins, independent backoff, short-session cooldown, `rend-spec-v3` Tor v3 `SHA3-256` checksum, full IPv6 `2000::/3` allowlist & `scope_id` rejection); per-IP inbound cap (`4`, loopback-exempt for Tor) + 10s handshake timeout; `Version.session_nonce` self-connection rejection; Tor outbound `Addr` privacy & clearnet `external_addr` refusal; inbound-only single-reply `GetAddr`; `CompactBlock` consensus-difficulty pre-check + cumulative byte/sigops caps + 32 MiB global budget; all P2P `engine.lock()` calls offloaded to `spawn_blocking` + heap-allocated 64 KiB read chunks + reorg mempool UTXO pruning; lock-free `tip_generation` miner preemption, precomputed `U384` target, EPIPE-safe logging, `SIGTERM` graceful shutdown, and hardened `deploy/testnet/` (`systemd`, Tor stream isolation + IntroDoS, Nginx `64k`/`1m` `/api/v1/tx` split & `/address/.../utxos` throttling). |
| **Pool Mining RPC & Public Launch Kit** | Pre-body `mining_rpc_guard` route middleware (`403`/`429` before Axum buffers 16 MB + `64 KiB` fallback cap when disabled + `to_canonical().is_loopback()` + `Via`/`X-Forwarded-*` rejection); `OwnedSemaphorePermit` moved inside `spawn_blocking` against client-abort bypass; zero-copy `block_hex` handling + early buffer drops + 336-hex header-only `max_target_bits` & PoW pre-check before 8 MB block decode; `engine.lock()` released before block serialization/hex encoding & `p2p.broadcast_block` offloaded inside `spawn_blocking`; internal storage errors mapped cleanly to `500` instead of leaking in `400`; CLI forbids combining `--enable-mining-rpc` with non-loopback `--http-listen`, `--portal-dir`, or `--enable-faucet`; Nginx/Caddy inject `Via: 1.1 torsor-proxy` and block `^/+api/+v1/+mining(/|$)` case-insensitively; corrected `POOL_MINING_API.md` `witness_root` spec (actual coinbase `wtxid`, not zeroed). |
| **Phase 2 Polish (IBD Miner Pause, Portal Auto-Refresh & SHA-Pinned CI/Release)** | Outbound-only `PeerRegistry::is_syncing()` preventing unauthenticated inbound `Version`/`Headers` mining-halt DoS & premature bootstrap-grace cancellation; `PeerBook::mark_sync_stalled()` demoting stalling peers with `>= 32s` backoff; `spawn_blocking` PoW/work validation, `is_marked_invalid` anchor check, bounded `verified_header_works`, `Headers([])` reply on caught-up `GetHeaders`, and never discarding already-solved PoW blocks in `miner.rs`; visibility-aware 5s portal auto-refresh with `priority: "low"`, HTTP 429 exponential backoff, and `<meta>` CSP alignment; SHA-pinned GitHub Actions CI + immutable multi-platform Release workflows (`linux-x86_64`, `linux-aarch64`, `macos-arm64` + `SHA256SUMS.txt` + post-pack hygiene verification) and strict `--ci` hygiene mode. |

---

## 5. Privacy, Hygiene & Clean Export Verification

- **Local Git history**: removed prior to export (recommended workflow: create a single neutral-date UTC initial commit from the clean archive in an isolated publishing environment).
- **`./scripts/check-hygiene.sh`**: **PASS** — verified zero OS usernames, full names, hostnames, parent/volume paths, local OS home/volume/toolchain paths, MAC addresses, non-loopback IPv4/IPv6 addresses, `.DS_Store`/`._*` AppleDouble files, wallets, or `.env` files across source files and `target/release/torsor-cli`.
- **`./scripts/export-clean-source.sh`**: **PASS** — verified `uid=0/gid=0`, empty owner/group names, zero `LIBARCHIVE.xattr`/`SCHILY.xattr` PAX headers, `gzip -n` (no embedded filename/timestamp), and exclusion of `.git`, `target`, `vendor`, `node_modules`, `devnet-data`, wallets, and OS metadata.
