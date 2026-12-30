# ADR-0004: Anti-Bot & Anti-AI Security Boundary

- **Status**: Accepted
- **Date**: 2026-12-29

## Context

In a permissionless Bitcoin-style protocol, enforcing "human-only" identity checks on-chain requires either a centralized issuer or a quantum-vulnerable PKI (e.g., WebAuthn/FIDO2 ECDSA certificates). Blending those into consensus compromises both decentralization and post-quantum soundness.

## Decision

Draw a strict architectural boundary between **consensus** and **peripheral services**:

1. **On-Chain & P2P Layer (Permissionless Economic Defense)**
   - No identity opcodes or centralized attestors in consensus.
   - Automated spam and mempool flooding are countered economically via mandatory minimum fee rates per combined byte-weight and CPU `sigops`, strict mempool memory caps with lowest-feerate eviction, and ancestor chain limits.
   - Zero-fee transactions are not relayed by default.
2. **Web / API Gateway & Faucet (`torsor-gateway`, Phase 4)**
   - Free or resource-intensive public endpoints (devnet/testnet faucet, heavy indexer queries) require client-side memory-hard **`Argon2id` Proof-of-Work challenges** solved in WASM.
   - Challenge difficulty scales dynamically under request spikes, paired with TLS PQC session quotas and strict timeouts.

## Consequences

- **Positive**: Preserves 100% permissionless Bitcoin semantics and 100% post-quantum cryptographic soundness; provides effective, zero-central-PKI anti-bot protection where free resources exist.
- **Trade-off**: Does not prevent an autonomous AI agent with funds from paying fees and broadcasting valid transactions directly on the P2P network—an intentional, explicit consequence of permissionless design.
