# ADR-0003: Hardened-Only PQC HD Wallet & Canonical Transaction Serialization

- **Status**: Accepted
- **Date**: 2026-12-29

## Context

Two Bitcoin standards do not transfer directly to lattice/hash-based post-quantum cryptography:
1. **BIP-32 non-hardened public key derivation** relies on elliptic-curve homomorphism and is impossible with ML-DSA or SLH-DSA.
2. **Legacy transaction hashing** suffers from transaction malleability when signatures are included in `txid`.

## Decision

1. **Hardened-Only Deterministic Derivation (`TORS-HD-v1`)**
   - Wallet recovery relies on a single `32-byte` (256-bit) master seed (or 24-word mnemonic mapped via standard PBKDF2/HKDF).
   - Child key seeds are derived strictly via **HKDF-SHA3-384**:
     `child_seed = HKDF-Expand(PRK = HKDF-Extract(salt = "TORS-HD-v1", IKM = master_seed), info = scheme_id || network_id || account || change || index, L = 32)` (or `72 bytes` for `SLH-DSA-SHA2-192s` = `3 * 24 bytes`).
   - Child keypairs are generated deterministically from `child_seed` using FIPS 204/205 seed-based KeyGen.
   - Addresses are strictly single-use: every receive and change output advances the index.
2. **Canonical Binary Serialization & `txid` / `wtxid` Split**
   - Fixed little-endian integer encoding and canonical minimal varints (rejecting non-minimal encodings at parse time).
   - `txid = SHA3-384(serialize_without_witness(tx))` — immune to witness malleability and used by outpoints (`TxOutRef`).
   - `wtxid = SHA3-384(serialize_with_witness(tx))` — committed in the block's witness Merkle root.
3. **Local Wallet Security Boundary**
   - Real mainnet keys are managed solely by the local native wallet (`torsor-cli`) encrypted at rest with `Argon2id` + `AES-256-GCM`.
   - Any browser/WASM wallet is explicitly restricted to `devnet` / `testnet` demonstration.

## Consequences

- **Positive**: Single backup restores unlimited single-use PQC addresses; zero transaction malleability; deterministic cross-platform serialization.
- **Trade-off**: Watch-only wallets cannot derive fresh receiving addresses without pre-generated address pools (hardened-only constraint inherent to lattice/hash-based keys).
