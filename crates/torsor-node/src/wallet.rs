use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use torsor_consensus::ChainStore;
use torsor_core::{
    OutPoint, ScriptBuilder, SignInputParams, TX_VERSION_V1, Transaction, TxIn, TxOut, TxWitness,
    UtxoEntry, script_commitment,
};
use torsor_crypto::{
    Address, DerivationPath, Hash384, KeyScheme, MasterSeed, Network, SigHashType,
};
use zeroize::Zeroizing;

use crate::error::{NodeError, Result};
use crate::wallet_io::{
    KDF_SALT_LEN, decrypt_seed, derive_encryption_key, load_wallet_file, persist_wallet_file,
};

/// Maximum safe standard ML-DSA-65 receive/change scan depth (prevents CLI CPU/RAM exhaustion).
pub const MAX_STANDARD_SCAN_GAP: u32 = 10_000;
/// Maximum safe SLH-DSA-SHA2-192s vault scan depth (~148 ms/key in release).
pub const MAX_VAULT_SCAN_GAP: u32 = 1_000;

/// Discovered wallet UTXO paired with the derivation coordinates needed to spend it.
#[derive(Debug, Clone)]
pub struct WalletCoin {
    pub outpoint: OutPoint,
    pub entry: UtxoEntry,
    pub scheme: KeyScheme,
    pub path: DerivationPath,
    pub redeem_script: Vec<u8>,
}

/// Balance summary separating mature spendable qbits from immature coinbase outputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalletBalance {
    pub spendable_qbits: u64,
    pub immature_qbits: u64,
    pub utxo_count: usize,
}

#[derive(Debug, Clone)]
struct DerivedScriptMeta {
    scheme: KeyScheme,
    path: DerivationPath,
    redeem_script: Vec<u8>,
}

/// Native local Torsor hardened-only HD PQC wallet.
pub struct LocalWallet {
    path: PathBuf,
    network: Network,
    master_seed: MasterSeed,
    kdf_salt: [u8; KDF_SALT_LEN],
    passphrase_key: Zeroizing<[u8; 32]>,
    next_receive_index: u32,
    next_change_index: u32,
    next_vault_index: u32,
}

impl LocalWallet {
    /// Create and atomically persist a brand-new encrypted wallet at `path` (never overwrites).
    pub fn create<P: AsRef<Path>>(path: P, network: Network, passphrase: &str) -> Result<Self> {
        let master_seed = MasterSeed::generate()?;
        let wallet = Self::build_new_in_memory(path, network, passphrase, master_seed, 0, 0, 0)?;
        wallet.commit_new()?;
        Ok(wallet)
    }

    /// Construct a restored wallet in memory from a 24-word `TORS-Mnemonic-v1` phrase without
    /// writing to disk yet (allows running `--scan` first so failed scans never leave a partial file).
    pub fn from_phrase_in_memory<P: AsRef<Path>>(
        path: P,
        network: Network,
        passphrase: &str,
        phrase: &str,
    ) -> Result<Self> {
        let master_seed = MasterSeed::from_recovery_phrase(phrase)?;
        Self::build_new_in_memory(path, network, passphrase, master_seed, 0, 0, 0)
    }

    /// Restore and atomically persist an encrypted HD wallet at `path` from a 24-word phrase.
    pub fn restore_from_phrase<P: AsRef<Path>>(
        path: P,
        network: Network,
        passphrase: &str,
        phrase: &str,
        initial_receive_index: u32,
        initial_change_index: u32,
        initial_vault_index: u32,
    ) -> Result<Self> {
        let master_seed = MasterSeed::from_recovery_phrase(phrase)?;
        let wallet = Self::build_new_in_memory(
            path,
            network,
            passphrase,
            master_seed,
            initial_receive_index,
            initial_change_index,
            initial_vault_index,
        )?;
        wallet.commit_new()?;
        Ok(wallet)
    }

    fn build_new_in_memory<P: AsRef<Path>>(
        path: P,
        network: Network,
        passphrase: &str,
        master_seed: MasterSeed,
        next_receive_index: u32,
        next_change_index: u32,
        next_vault_index: u32,
    ) -> Result<Self> {
        if passphrase.is_empty() {
            return Err(NodeError::EmptyPassphrase);
        }
        let path_buf = path.as_ref().to_path_buf();
        if path_buf.exists() {
            return Err(NodeError::WalletAlreadyExists(
                path_buf.display().to_string(),
            ));
        }

        let mut kdf_salt = [0u8; KDF_SALT_LEN];
        getrandom::getrandom(&mut kdf_salt).map_err(|_| NodeError::WalletCryptoFailed)?;
        let passphrase_key = derive_encryption_key(passphrase, &kdf_salt)?;

        Ok(Self {
            path: path_buf,
            network,
            master_seed,
            kdf_salt,
            passphrase_key,
            next_receive_index,
            next_change_index,
            next_vault_index,
        })
    }

    /// Persist a newly constructed/restored wallet atomically without clobbering existing files.
    pub fn commit_new(&self) -> Result<()> {
        persist_wallet_file(
            &self.path,
            self.network,
            self.master_seed.as_bytes(),
            &self.kdf_salt,
            &self.passphrase_key,
            self.next_receive_index,
            self.next_change_index,
            self.next_vault_index,
            false,
        )
    }

    /// Open and decrypt an existing wallet file at `path`, authenticating all metadata via GCM AAD.
    pub fn open<P: AsRef<Path>>(path: P, passphrase: &str) -> Result<Self> {
        if passphrase.is_empty() {
            return Err(NodeError::EmptyPassphrase);
        }
        let disk = load_wallet_file(path.as_ref())?;
        let mat = decrypt_seed(&disk, passphrase)?;

        Ok(Self {
            path: path.as_ref().to_path_buf(),
            network: disk.network,
            master_seed: MasterSeed::from_bytes(*mat.seed),
            kdf_salt: mat.kdf_salt,
            passphrase_key: mat.passphrase_key,
            next_receive_index: disk.next_receive_index,
            next_change_index: disk.next_change_index,
            next_vault_index: disk.next_vault_index,
        })
    }

    pub const fn network(&self) -> Network {
        self.network
    }

    /// Return this wallet's 24-word `TORS-Mnemonic-v1` paper recovery phrase (`Zeroizing` on drop).
    pub fn recovery_phrase(&self) -> Zeroizing<String> {
        self.master_seed.to_recovery_phrase()
    }

    /// Derive and atomically persist a fresh single-use ML-DSA-65 receiving address (`change = 0`).
    pub fn next_receive_address(&mut self) -> Result<(Address, Hash384)> {
        let idx = self.next_receive_index;
        let next = idx.checked_add(1).ok_or(NodeError::IndexOverflow)?;
        let path = DerivationPath::new(self.network, 0, 0, idx);
        let (pk, _sk) = self.master_seed.derive_mldsa65_keypair(path)?;
        let script_hash = script_commitment(&ScriptBuilder::p2mldsa65(&pk));
        self.next_receive_index = next;
        if let Err(err) = self.save() {
            self.next_receive_index = idx;
            return Err(err);
        }
        Ok((
            Address::from_script_hash(self.network, script_hash),
            script_hash,
        ))
    }

    /// Derive and atomically persist a fresh single-use ML-DSA-65 change address (`change = 1`).
    pub fn next_change_address(&mut self) -> Result<(Address, Hash384)> {
        let idx = self.next_change_index;
        let next = idx.checked_add(1).ok_or(NodeError::IndexOverflow)?;
        let path = DerivationPath::new(self.network, 0, 1, idx);
        let (pk, _sk) = self.master_seed.derive_mldsa65_keypair(path)?;
        let script_hash = script_commitment(&ScriptBuilder::p2mldsa65(&pk));
        self.next_change_index = next;
        if let Err(err) = self.save() {
            self.next_change_index = idx;
            return Err(err);
        }
        Ok((
            Address::from_script_hash(self.network, script_hash),
            script_hash,
        ))
    }

    /// Derive and atomically persist a fresh single-use SLH-DSA-SHA2-192s vault address (`account = 1`).
    pub fn next_vault_address(&mut self) -> Result<(Address, Hash384)> {
        let idx = self.next_vault_index;
        let next = idx.checked_add(1).ok_or(NodeError::IndexOverflow)?;
        let path = DerivationPath::new(self.network, 1, 0, idx);
        let (pk, _sk) = self.master_seed.derive_slhdsa192s_keypair(path)?;
        let script_hash = script_commitment(&ScriptBuilder::p2slhdsa192s(&pk));
        self.next_vault_index = next;
        if let Err(err) = self.save() {
            self.next_vault_index = idx;
            return Err(err);
        }
        Ok((
            Address::from_script_hash(self.network, script_hash),
            script_hash,
        ))
    }

    fn derive_script_map(
        &self,
        receive_count: u32,
        change_count: u32,
        vault_count: u32,
    ) -> Result<HashMap<Hash384, DerivedScriptMeta>> {
        let mut script_map: HashMap<Hash384, DerivedScriptMeta> = HashMap::new();

        for idx in 0..receive_count {
            let path = DerivationPath::new(self.network, 0, 0, idx);
            let (pk, _sk) = self.master_seed.derive_mldsa65_keypair(path)?;
            let redeem_script = ScriptBuilder::p2mldsa65(&pk);
            script_map.insert(
                script_commitment(&redeem_script),
                DerivedScriptMeta {
                    scheme: KeyScheme::MlDsa65,
                    path,
                    redeem_script,
                },
            );
        }
        for idx in 0..change_count {
            let path = DerivationPath::new(self.network, 0, 1, idx);
            let (pk, _sk) = self.master_seed.derive_mldsa65_keypair(path)?;
            let redeem_script = ScriptBuilder::p2mldsa65(&pk);
            script_map.insert(
                script_commitment(&redeem_script),
                DerivedScriptMeta {
                    scheme: KeyScheme::MlDsa65,
                    path,
                    redeem_script,
                },
            );
        }
        for idx in 0..vault_count {
            let path = DerivationPath::new(self.network, 1, 0, idx);
            let (pk, _sk) = self.master_seed.derive_slhdsa192s_keypair(path)?;
            let redeem_script = ScriptBuilder::p2slhdsa192s(&pk);
            script_map.insert(
                script_commitment(&redeem_script),
                DerivedScriptMeta {
                    scheme: KeyScheme::SlhDsaSha2192s,
                    path,
                    redeem_script,
                },
            );
        }
        Ok(script_map)
    }

    /// Return all currently derived receive, change, and vault addresses (for live RPC queries).
    pub fn derived_addresses(&self) -> Result<Vec<Address>> {
        let map = self.derive_script_map(
            self.next_receive_index,
            self.next_change_index,
            self.next_vault_index,
        )?;
        Ok(map
            .into_keys()
            .map(|h| Address::from_script_hash(self.network, h))
            .collect())
    }

    /// Return candidate addresses up to bounded scan limits (for restore UTXO discovery).
    pub fn derived_addresses_up_to(
        &self,
        receive_count: u32,
        change_count: u32,
        vault_count: u32,
    ) -> Result<Vec<Address>> {
        validate_scan_limits(receive_count, change_count, vault_count)?;
        let map = self.derive_script_map(receive_count, change_count, vault_count)?;
        Ok(map
            .into_keys()
            .map(|h| Address::from_script_hash(self.network, h))
            .collect())
    }

    /// Match a list of UTXOs against derived keys.
    pub fn match_coins(&self, utxos: &[(OutPoint, UtxoEntry)]) -> Result<Vec<WalletCoin>> {
        let script_map = self.derive_script_map(
            self.next_receive_index,
            self.next_change_index,
            self.next_vault_index,
        )?;
        Ok(match_utxos_with_map(&script_map, utxos))
    }

    /// Advance derivation indices in memory (without saving yet) past the highest active UTXO found
    /// within bounded scan limits, and return `(matched_count, balance)`.
    /// Used before `commit_new()` so failed restores never leave partial wallet files on disk.
    pub fn sync_indices_in_memory(
        &mut self,
        utxos: &[(OutPoint, UtxoEntry)],
        receive_limit: u32,
        change_limit: u32,
        vault_limit: u32,
        current_height: u64,
        coinbase_maturity: u64,
    ) -> Result<(usize, WalletBalance)> {
        validate_scan_limits(receive_limit, change_limit, vault_limit)?;
        let r_lim = receive_limit.max(self.next_receive_index);
        let c_lim = change_limit.max(self.next_change_index);
        let v_lim = vault_limit.max(self.next_vault_index);
        let script_map = self.derive_script_map(r_lim, c_lim, v_lim)?;
        self.apply_discovered_indices(&script_map, utxos, current_height, coinbase_maturity)
    }

    /// Advance derivation indices and persist atomically if any index increased.
    pub fn sync_indices_from_utxos(
        &mut self,
        utxos: &[(OutPoint, UtxoEntry)],
        receive_limit: u32,
        change_limit: u32,
        vault_limit: u32,
    ) -> Result<usize> {
        let prev = (
            self.next_receive_index,
            self.next_change_index,
            self.next_vault_index,
        );
        let (matched, _) =
            self.sync_indices_in_memory(utxos, receive_limit, change_limit, vault_limit, 0, 0)?;
        if (
            self.next_receive_index,
            self.next_change_index,
            self.next_vault_index,
        ) != prev
            && let Err(err) = self.save()
        {
            (
                self.next_receive_index,
                self.next_change_index,
                self.next_vault_index,
            ) = prev;
            return Err(err);
        }
        Ok(matched)
    }

    /// Single-derivation local `redb` UTXO discovery (returns `(matched_count, balance)`).
    /// When `persist` is true, atomically saves updated indices; when false, keeps them in memory
    /// for callers that will call `commit_new()`.
    #[allow(clippy::too_many_arguments)]
    pub fn scan_store_once(
        &mut self,
        store: &ChainStore,
        receive_limit: u32,
        change_limit: u32,
        vault_limit: u32,
        current_height: u64,
        coinbase_maturity: u64,
        persist: bool,
    ) -> Result<(usize, WalletBalance)> {
        validate_scan_limits(receive_limit, change_limit, vault_limit)?;
        let r_lim = receive_limit.max(self.next_receive_index);
        let c_lim = change_limit.max(self.next_change_index);
        let v_lim = vault_limit.max(self.next_vault_index);
        let script_map = self.derive_script_map(r_lim, c_lim, v_lim)?;
        let target_set: HashSet<Hash384> = script_map.keys().copied().collect();
        let utxos = store.list_utxos_for_scripts(&target_set)?;

        let prev = (
            self.next_receive_index,
            self.next_change_index,
            self.next_vault_index,
        );
        let out =
            self.apply_discovered_indices(&script_map, &utxos, current_height, coinbase_maturity)?;
        if persist
            && (
                self.next_receive_index,
                self.next_change_index,
                self.next_vault_index,
            ) != prev
            && let Err(err) = self.save()
        {
            (
                self.next_receive_index,
                self.next_change_index,
                self.next_vault_index,
            ) = prev;
            return Err(err);
        }
        Ok(out)
    }

    /// Convenience wrapper advancing and persisting indices from local `redb`.
    pub fn sync_indices_from_store(
        &mut self,
        store: &ChainStore,
        receive_limit: u32,
        change_limit: u32,
        vault_limit: u32,
    ) -> Result<usize> {
        let (matched, _) =
            self.scan_store_once(store, receive_limit, change_limit, vault_limit, 0, 0, true)?;
        Ok(matched)
    }

    fn apply_discovered_indices(
        &mut self,
        script_map: &HashMap<Hash384, DerivedScriptMeta>,
        utxos: &[(OutPoint, UtxoEntry)],
        current_height: u64,
        coinbase_maturity: u64,
    ) -> Result<(usize, WalletBalance)> {
        let coins = match_utxos_with_map(script_map, utxos);
        for coin in &coins {
            let next_idx = coin
                .path
                .index
                .checked_add(1)
                .ok_or(NodeError::IndexOverflow)?;
            match coin.scheme {
                KeyScheme::SlhDsaSha2192s => {
                    self.next_vault_index = self.next_vault_index.max(next_idx);
                }
                KeyScheme::MlDsa65 if coin.path.change == 1 => {
                    self.next_change_index = self.next_change_index.max(next_idx);
                }
                KeyScheme::MlDsa65 => {
                    self.next_receive_index = self.next_receive_index.max(next_idx);
                }
            }
        }
        let bal = summarize_coins(&coins, current_height, coinbase_maturity);
        Ok((coins.len(), bal))
    }

    /// Scan all derived receive, change, and vault addresses in a SINGLE UTXO table pass.
    pub fn list_coins(&self, store: &ChainStore) -> Result<Vec<WalletCoin>> {
        let script_map = self.derive_script_map(
            self.next_receive_index,
            self.next_change_index,
            self.next_vault_index,
        )?;
        let target_set: HashSet<Hash384> = script_map.keys().copied().collect();
        let utxos = store.list_utxos_for_scripts(&target_set)?;
        Ok(match_utxos_with_map(&script_map, &utxos))
    }

    /// Compute spendable vs immature balances from a pre-fetched UTXO slice (offline or RPC mode).
    pub fn balance_from_utxos(
        &self,
        utxos: &[(OutPoint, UtxoEntry)],
        current_height: u64,
        coinbase_maturity: u64,
    ) -> Result<WalletBalance> {
        let coins = self.match_coins(utxos)?;
        Ok(summarize_coins(&coins, current_height, coinbase_maturity))
    }

    /// Compute spendable vs immature balances at `current_height`.
    pub fn balance(
        &self,
        store: &ChainStore,
        current_height: u64,
        coinbase_maturity: u64,
    ) -> Result<WalletBalance> {
        let coins = self.list_coins(store)?;
        Ok(summarize_coins(&coins, current_height, coinbase_maturity))
    }

    /// Select mature coins from local `ChainStore`, sign all inputs, and return the canonical tx.
    pub fn build_and_sign_transfer(
        &mut self,
        store: &ChainStore,
        next_block_height: u64,
        coinbase_maturity: u64,
        recipient: &Address,
        amount_qbits: u64,
        fee_qbits: u64,
    ) -> Result<Transaction> {
        let all_coins = self.list_coins(store)?;
        self.sign_transfer_from_coins(
            all_coins,
            next_block_height,
            coinbase_maturity,
            recipient,
            amount_qbits,
            fee_qbits,
        )
    }

    /// Select mature coins from pre-fetched UTXOs (e.g. live gateway RPC), sign locally, and return tx.
    pub fn build_and_sign_transfer_from_utxos(
        &mut self,
        utxos: &[(OutPoint, UtxoEntry)],
        next_block_height: u64,
        coinbase_maturity: u64,
        recipient: &Address,
        amount_qbits: u64,
        fee_qbits: u64,
    ) -> Result<Transaction> {
        let all_coins = self.match_coins(utxos)?;
        self.sign_transfer_from_coins(
            all_coins,
            next_block_height,
            coinbase_maturity,
            recipient,
            amount_qbits,
            fee_qbits,
        )
    }

    fn sign_transfer_from_coins(
        &mut self,
        all_coins: Vec<WalletCoin>,
        next_block_height: u64,
        coinbase_maturity: u64,
        recipient: &Address,
        amount_qbits: u64,
        fee_qbits: u64,
    ) -> Result<Transaction> {
        if recipient.network() != self.network {
            return Err(NodeError::NetworkMismatch {
                expected: self.network,
                actual: recipient.network(),
            });
        }
        let required = amount_qbits
            .checked_add(fee_qbits)
            .ok_or(NodeError::AmountOverflow)?;

        let (selected, input_sum) =
            select_mature_coins(all_coins, next_block_height, coinbase_maturity, required)?;

        let mut outputs = vec![TxOut {
            value: amount_qbits,
            script_hash: recipient.script_hash(),
        }];
        let change = input_sum - required;
        let used_change_index = if change > 0 {
            let idx = self.next_change_index;
            let next = idx.checked_add(1).ok_or(NodeError::IndexOverflow)?;
            let change_path = DerivationPath::new(self.network, 0, 1, idx);
            let (pk, _sk) = self.master_seed.derive_mldsa65_keypair(change_path)?;
            let change_hash = script_commitment(&ScriptBuilder::p2mldsa65(&pk));
            outputs.push(TxOut {
                value: change,
                script_hash: change_hash,
            });
            Some(next)
        } else {
            None
        };

        let inputs: Vec<TxIn> = selected
            .iter()
            .map(|c| TxIn {
                prevout: c.outpoint,
                sequence: 0xffff_ffff,
            })
            .collect();
        let witnesses = vec![TxWitness::default(); inputs.len()];

        let mut tx = Transaction {
            version: TX_VERSION_V1,
            inputs,
            outputs,
            witnesses,
            lock_time: 0,
        };

        for (idx, coin) in selected.into_iter().enumerate() {
            let sign_params = SignInputParams {
                input_index: idx,
                redeem_script: coin.redeem_script,
                spent_value: coin.entry.output.value,
                sighash_type: SigHashType::All,
                network: self.network,
            };
            tx = match coin.scheme {
                KeyScheme::MlDsa65 => {
                    let (pk, sk) = self.master_seed.derive_mldsa65_keypair(coin.path)?;
                    tx.with_mldsa65_signature(&pk, &sk, sign_params)?
                }
                KeyScheme::SlhDsaSha2192s => {
                    let (pk, sk) = self.master_seed.derive_slhdsa192s_keypair(coin.path)?;
                    tx.with_slhdsa192s_signature(&pk, &sk, sign_params)?
                }
            };
        }

        if let Some(next_idx) = used_change_index {
            let prev = self.next_change_index;
            self.next_change_index = next_idx;
            if let Err(err) = self.save() {
                self.next_change_index = prev;
                return Err(err);
            }
        }

        Ok(tx)
    }

    fn save(&self) -> Result<()> {
        persist_wallet_file(
            &self.path,
            self.network,
            self.master_seed.as_bytes(),
            &self.kdf_salt,
            &self.passphrase_key,
            self.next_receive_index,
            self.next_change_index,
            self.next_vault_index,
            true,
        )
    }
}

fn validate_scan_limits(receive: u32, change: u32, vault: u32) -> Result<()> {
    if receive > MAX_STANDARD_SCAN_GAP
        || change > MAX_STANDARD_SCAN_GAP
        || vault > MAX_VAULT_SCAN_GAP
    {
        return Err(NodeError::ScanLimitExceeded {
            max_std: MAX_STANDARD_SCAN_GAP,
            max_vault: MAX_VAULT_SCAN_GAP,
        });
    }
    Ok(())
}

fn match_utxos_with_map(
    script_map: &HashMap<Hash384, DerivedScriptMeta>,
    utxos: &[(OutPoint, UtxoEntry)],
) -> Vec<WalletCoin> {
    let mut coins = Vec::new();
    for (outpoint, entry) in utxos {
        if let Some(meta) = script_map.get(&entry.output.script_hash) {
            coins.push(WalletCoin {
                outpoint: *outpoint,
                entry: entry.clone(),
                scheme: meta.scheme,
                path: meta.path,
                redeem_script: meta.redeem_script.clone(),
            });
        }
    }
    coins
}

fn select_mature_coins(
    all_coins: Vec<WalletCoin>,
    next_block_height: u64,
    coinbase_maturity: u64,
    required: u64,
) -> Result<(Vec<WalletCoin>, u64)> {
    let mut mature_coins: Vec<WalletCoin> = all_coins
        .into_iter()
        .filter(|c| {
            !c.entry.is_coinbase
                || next_block_height >= c.entry.height.saturating_add(coinbase_maturity)
        })
        .collect();
    mature_coins.sort_by(|a, b| {
        let a_vault = matches!(a.scheme, KeyScheme::SlhDsaSha2192s);
        let b_vault = matches!(b.scheme, KeyScheme::SlhDsaSha2192s);
        a_vault
            .cmp(&b_vault)
            .then_with(|| b.entry.output.value.cmp(&a.entry.output.value))
    });

    let mut selected = Vec::new();
    let mut input_sum: u64 = 0;
    for coin in mature_coins {
        input_sum = input_sum
            .checked_add(coin.entry.output.value)
            .ok_or(NodeError::AmountOverflow)?;
        selected.push(coin);
        if input_sum >= required {
            return Ok((selected, input_sum));
        }
    }
    Err(NodeError::InsufficientFunds {
        available: input_sum,
        required,
    })
}

fn summarize_coins(
    coins: &[WalletCoin],
    current_height: u64,
    coinbase_maturity: u64,
) -> WalletBalance {
    let mut spendable_qbits: u64 = 0;
    let mut immature_qbits: u64 = 0;

    for coin in coins {
        let mature = !coin.entry.is_coinbase
            || current_height >= coin.entry.height.saturating_add(coinbase_maturity);
        if mature {
            spendable_qbits = spendable_qbits.saturating_add(coin.entry.output.value);
        } else {
            immature_qbits = immature_qbits.saturating_add(coin.entry.output.value);
        }
    }

    WalletBalance {
        spendable_qbits,
        immature_qbits,
        utxo_count: coins.len(),
    }
}
