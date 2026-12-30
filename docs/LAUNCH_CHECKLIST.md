# Torsor Launch Checklist & Operational Runbook (Phase 6)

This document defines the staged rollout criteria from **Devnet (0 EUR)** to **Public Testnet** and **Mainnet** while enforcing cryptographic integrity (homogeneous NIST Category 3 PQC) and creator/operator privacy hygiene.

---

## 1. Local Devnet Verification (0 EUR)

### Single-Node Stack (CLI + P2P + Anti-Bot Gateway + Web Portal)
```bash
# 1. Build path-stripped, symbol-stripped offline release binary + run full privacy audit
./scripts/build-release.sh

# 2. Initialize encrypted native HD wallet interactively (passphrase never stored in shell history)
read -rs -p "Wallet passphrase: " TORSOR_PASS; echo
printf '%s\n' "$TORSOR_PASS" | ./target/release/torsor-cli \
  --data-dir ./devnet-data --network devnet --passphrase-stdin wallet init

# 3. Derive a fresh single-use ML-DSA-65 address (or add --vault for SLH-DSA-192s)
printf '%s\n' "$TORSOR_PASS" | ./target/release/torsor-cli \
  --data-dir ./devnet-data --network devnet --passphrase-stdin wallet new-address
unset TORSOR_PASS

# 4. Run full devnet node + TLS 1.3 X25519MLKEM768 P2P + Explorer & Argon2id Faucet
./target/release/torsor-cli \
  --data-dir ./devnet-data \
  --network devnet \
  serve \
  --p2p-listen 127.0.0.1:18444 \
  --http-listen 127.0.0.1:8080 \
  --portal-dir ./apps/web-portal \
  --enable-faucet
```

### Multi-Node Devnet (3 Nodes via Docker Compose)
```bash
docker compose up --build
```
- `torsor-seed` exposes the local portal on `http://127.0.0.1:8080` and P2P on `127.0.0.1:18444` (loopback-only).
- `torsor-peer-1` and `torsor-peer-2` sync with `torsor-seed` over TLS 1.3 strictly restricted to `X25519MLKEM768` + 256-bit suites with Compact Blocks.

---

## 2. Pre-Publish Privacy & Hygiene Gate (Mandatory)

Before committing, tagging, archiving, or publishing ANY source code or release binary:

- [ ] Run `./scripts/check-hygiene.sh` and confirm **PASS** (zero OS username, full name, hostname, local OS home/volume/toolchain paths, parent directories, MAC addresses, non-loopback IPv4/IPv6 addresses, OS metadata files, wallets, keys, or `.env` files).
- [ ] Commit exclusively via `./scripts/git-commit-utc.sh "<type>: <description>"` so every author/committer timestamp is strictly UTC (`+0000`) and personal GPG/SSH auto-signing remains disabled (`commit.gpgsign=false`, `tag.gpgsign=false`).
- [ ] Never distribute `target/debug/` or unstripped binaries. Build release artifacts via `./scripts/build-release.sh` (offline path-stripped) or `Dockerfile` (pin base image digests before public release), and verify binary strings pass `check-hygiene.sh`.
- [ ] Export clean source tarballs exclusively via `git archive` or `./scripts/export-clean-source.sh` (owner `0:0`, verified zero xattr PAX headers, `gzip -n`).
- [ ] Operational network isolation (outside code): publish code only from an isolated network (Tor/VPN/dedicated VM) using a dedicated pseudonymous forge account and dedicated SSH key.

---

## 3. Public Testnet Rollout (`ttors1...`)

- [ ] Freeze testnet genesis block parameters in `crates/torsor-consensus/src/params.rs` with a verifiable public fair-launch timestamp (zero pre-mine, genesis coinbase provably unspendable burn hash).
- [ ] Publish source + SHA3-384 checksums of release binaries built from pinned Docker digests.
- [ ] Run initial seed nodes behind **Tor v3 Onion Services** (`--tor-proxy 127.0.0.1:9050`) and publish pinned peer endpoints in `<96-hex-peer-id>@<v3-onion>.onion:18444` format so peers verify exact TLS identities without leaking operator IPs.
- [ ] **Reverse Proxy Rate-Limiting Requirement**: `torsor-gateway` keys its internal rate limiters on socket peer IP (`ConnectInfo<SocketAddr>`) and deliberately ignores untrusted `X-Forwarded-For` headers. When deploying `torsor-gateway` behind an HTTPS reverse proxy (Nginx/Caddy/HAProxy), enforce per-client-IP rate limiting at the reverse proxy layer and raise `torsor-gateway`'s internal loopback ceiling accordingly so one abusive client cannot exhaust a shared loopback bucket for all users.
- [ ] Verify multi-week testnet stability:
  - Headers-first IBD from height `0` across multiple independent nodes.
  - ASERT difficulty tracking across hashrate spikes and drops.
  - Deep chain reorganizations and `--prune` node operation.
  - Mixed `ML-DSA-65` and `SLH-DSA-SHA2-192s` vault spends under `MAX_BLOCK_SIGOPS = 4,000` (`SIGOP_COST_SLHDSA192S = 40`, max 100 vault spends/block).
  - Run `bench_pqc` on non-SHA-NI x86_64 hardware before considering any adjustment to `SIGOP_COST_SLHDSA192S`.

---

## 4. Mainnet Launch Prerequisites (`tors1...`)

Mainnet genesis MUST NOT be frozen until ALL of the following gates pass:

- [ ] **Independent External Audits**: Full cryptographic, consensus, P2P, and Rust memory/DoS audit by an independent security team, with all CRITICAL and HIGH findings resolved and regression-tested.
- [ ] **Dependency Vulnerability Audit**: Run `cargo audit` (offline advisory DB) and `npm audit` on `apps/web-portal` before every public release.
- [ ] **TLS 1.3 Post-Quantum Leaf Certificates**: Track upstream `rustls`/`rcgen` standardization of FIPS 204 `ML-DSA` X.509 certificates to upgrade leaf authentication alongside the existing FIPS 203 `X25519MLKEM768` key exchange and `PeerId` pinning.
- [ ] **Faucet Hard-Disabled**: Confirmed at code level (`faucet_enabled = false` unconditionally on `Network::Mainnet`, returning HTTP `403` on both `/api/v1/challenge` for `"scope":"faucet"` and `/api/v1/faucet`).
- [ ] **Wallet Custody Boundary**: Mainnet funds MUST use the native offline encrypted `torsor-cli` wallet (or hardware/air-gapped signer) — never the web portal.
- [ ] **Fair Launch**: Pre-announce launch time and genesis mining rules publicly in advance; zero pre-mine, zero dev tax, zero admin keys, zero protocol kill-switch.

---

## 5. Quality Verification Gate

Every release candidate MUST pass all checks with zero warnings:
```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --offline
node apps/web-portal/test-argon2-compat.mjs
./scripts/build-release.sh
./scripts/check-hygiene.sh
```
