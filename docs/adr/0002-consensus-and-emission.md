# ADR-0002: Consensus, Proof-of-Work & Monetary Policy

- **Status**: Accepted
- **Date**: 2026-12-29

## Context

Torsor aims for maximum long-term protocol security, simplicity, and minimal attack surface in the spirit of Bitcoin, while avoiding early-chain difficulty stalls common on newly launched Proof-of-Work networks.

## Decision

1. **Monetary Policy (Bitcoin Schedule)**
   - Maximum supply: **21,000,000 TORS** (`1 TORS = 100,000,000 qbits`, total `2,100,000,000,000,000 qbits`).
   - Initial block subsidy: **50 TORS** (`5,000,000,000 qbits`).
   - Halving interval: every **210,000 blocks** (~4 years at 10-minute target blocks).
   - Coinbase maturity: **100 blocks** before newly mined outputs can be spent.
2. **Proof-of-Work — Double `SHA3-384`**
   - Header hash: `SHA3-384(SHA3-384(serialized_header))` compared against a 384-bit target (`compact_bits` encoding).
   - O(1) microsecond verification eliminates P2P header-flooding DoS vectors and keeps Initial Block Download fast alongside larger post-quantum witnesses.
   - Reuses the single audited hash primitive already present in `torsor-crypto`.
3. **Per-Block Difficulty Adjustment — ASERT (Exponentially Weighted)**
   - Replaces Bitcoin's 2,016-block retarget window with an integer-arithmetic per-block **ASERT** algorithm (`target_spacing = 600s`, `half_life = 2 days = 172,800s` on mainnet; faster half-life on devnet/regtest).
   - Prevents multi-week chain freezes if early hashrate drops abruptly.
4. **Fork Choice & Reorganizations**
   - Canonical chain is the valid chain with the highest cumulative proof-of-work (`U256`/`U384` chainwork).
   - UTXO transitions are atomic in `redb` with persisted undo records to guarantee safe rollback on reorgs.

## Consequences

- **Positive**: Simple, deterministic, fast-to-verify PoW; smooth difficulty tracking; predictable scarce issuance.
- **Trade-off**: GPU/ASIC hardware can eventually outperform consumer CPUs; accepted in favor of verification speed, simplicity, and long-term resistance to rented cloud CPU 51% attacks.
