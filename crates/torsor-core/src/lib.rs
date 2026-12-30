//! Torsor Core: UTXO model, canonical serialization, `txid`/`wtxid` separation,
//! P2MR post-quantum script VM, blocks, and permissionless economic mempool policy.

pub mod block;
pub mod codec;
pub mod error;
pub mod mempool;
pub mod script;
pub mod tx;

pub use block::{
    BLOCK_HEADER_LEN, BLOCK_VERSION_V1, Block, BlockHeader, MAX_BLOCK_BYTES, MAX_BLOCK_SIGOPS,
    MAX_BLOCK_TX_COUNT,
};
pub use codec::{CanonReader, CanonWriter, varint_len};
pub use error::{CoreError, Result};
pub use mempool::{Mempool, MempoolConfig, MempoolEntry};
pub use script::{
    LOCKTIME_TIMESTAMP_THRESHOLD, MAX_ELEMENT_SIZE, MAX_SCRIPT_HASH_BYTES, MAX_SCRIPT_OPS,
    MAX_SCRIPT_SIZE, MAX_STACK_ITEMS, MAX_TOTAL_STACK_BYTES, SIGOP_COST_MLDSA65,
    SIGOP_COST_SLHDSA192S, ScriptBuilder, ScriptExecContext, SighashProvider, count_script_sigops,
    execute_p2mr_script, script_commitment,
};
pub use tx::{
    MAX_MONEY, MAX_TX_BYTES, OutPoint, QBITS_PER_TORS, SIGOP_WEIGHT_FACTOR, SignInputParams,
    TX_VERSION_V1, Transaction, TxIn, TxOut, TxVerifyContext, TxWitness, UtxoEntry,
};
