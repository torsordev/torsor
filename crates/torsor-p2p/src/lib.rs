//! Torsor P2P networking layer:
//! - Audited TLS 1.3 strictly locked to **NIST FIPS 203 `X25519MLKEM768`** (zero classical downgrade)
//! - Headers-first IBD synchronization and automatic fork/reorg resolution
//! - BIP-152-adapted **Compact Blocks** avoiding re-transmission of 5.4 KB–16.2 KB PQC witnesses
//! - Pure-Rust Tor SOCKS5 (`.onion`) outbound connector preventing local DNS leaks

pub mod compact;
pub mod discovery;
mod engine;
pub mod error;
pub mod node;
pub mod tls;
pub mod tor;
pub mod wire;

pub use compact::{
    CompactBlock, PartiallyReconstructedBlock, PrefilledTx, ReconstructOutcome, ShortTxId,
    compute_short_txid,
};
pub use discovery::{
    MAX_ADDR_MSGS_PER_PEER, MAX_GETADDR_PER_PEER, MAX_KNOWN_PEERS, MAX_NEW_ADDRS_PER_PEER,
    MAX_NEW_PEERS, MAX_OUTBOUND_PEERS, MAX_PER_NETGROUP, MAX_TRIED_PEERS, PeerBook,
    canonical_endpoint_key, canonicalize_gossip_endpoint, default_seed_peers, encode_tor_v3_onion,
    is_valid_gossip_endpoint, is_valid_tor_v3_onion,
};
pub use engine::SharedChainEngine;
pub use error::{P2pError, Result};
pub use node::{P2pConfig, P2pNode};
pub use tls::{PqcTlsIdentity, pqc_only_crypto_provider, verify_negotiated_pqc};
pub use tor::{ParsedPeerTarget, PeerEndpoint, connect_via_socks5};
pub use wire::{
    MAX_ADDR_PER_MSG, MAX_ADDR_STR_LEN, P2P_PROTOCOL_VERSION, WireMessage, network_magic,
};
