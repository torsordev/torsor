//! Torsor local node, mempool coordinator, devnet miner, and encrypted native PQC HD wallet.

pub mod error;
pub mod miner;
pub mod rpc_client;
pub mod wallet;
mod wallet_io;

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use torsor_consensus::{BlockAcceptStatus, ChainParams, ChainState};
use torsor_core::{Block, CoreError, Mempool, MempoolConfig, Transaction, TxVerifyContext};
use torsor_crypto::{Hash384, Network};

pub use error::{NodeError, Result};
pub use miner::{MAX_MINER_THREADS, MinerConfig, MinerHandle, spawn_cpu_miner};
pub use rpc_client::NodeRpcClient;
pub use wallet::{LocalWallet, WalletBalance, WalletCoin};

/// Single-node local Torsor runtime coordinating `ChainState` and economic anti-spam `Mempool`.
pub struct LocalNode {
    chain: ChainState,
    mempool: Mempool,
}

impl LocalNode {
    pub fn open<P: AsRef<Path>>(data_dir: P, network: Network) -> Result<Self> {
        std::fs::create_dir_all(data_dir.as_ref())?;
        let params = match network {
            Network::Mainnet => ChainParams::mainnet(),
            Network::Testnet => ChainParams::testnet(),
            Network::Devnet => ChainParams::devnet(),
        };
        let coinbase_maturity = params.coinbase_maturity;
        let chain = ChainState::open(data_dir.as_ref().join("chain.redb"), params)?;
        let mempool = Mempool::new(MempoolConfig {
            coinbase_maturity,
            ..MempoolConfig::default()
        });
        Ok(Self { chain, mempool })
    }

    pub fn chain(&self) -> &ChainState {
        &self.chain
    }

    pub fn mempool(&self) -> &Mempool {
        &self.mempool
    }

    /// Validate and insert a signed transaction into the local mempool, propagating storage errors.
    pub fn submit_tx(&mut self, tx: Transaction) -> Result<Hash384> {
        let (tip_hash, height, _) = self.chain.tip_info()?;
        let mtp = self.chain.median_time_past(&tip_hash)?;
        let store = self.chain.store();
        let verify_ctx = TxVerifyContext {
            network: self.chain.params().network,
            current_height: height + 1,
            block_mtp: mtp,
            coinbase_maturity: self.chain.params().coinbase_maturity,
        };
        let txid = self.mempool.insert(tx, verify_ctx, |op| {
            store
                .get_utxo(op)
                .map_err(|e| CoreError::StorageLookupFailed(e.to_string()))
        })?;
        Ok(txid)
    }

    /// Mine one block containing pending mempool transactions and connect it to the chain.
    pub fn mine_one_block(
        &mut self,
        coinbase_script_hash: Hash384,
        timestamp_override: Option<u64>,
    ) -> Result<(Block, BlockAcceptStatus)> {
        let now = timestamp_override.unwrap_or_else(current_unix_timestamp);
        let (_, tip_height, _) = self.chain.tip_info()?;
        let dummy_cb_size =
            Transaction::coinbase(tip_height + 1, 0, coinbase_script_hash).serialized_size();
        let txs = self.mempool.select_for_block(dummy_cb_size);
        let block = self.chain.mine_next_block(coinbase_script_hash, txs, now)?;
        let status = self
            .chain
            .submit_block(&block, now.max(block.header.timestamp))?;
        self.mempool.remove_confirmed(&block.transactions);
        Ok((block, status))
    }
}

pub fn current_unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_767_000_000)
}
