use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use torsor_crypto::{
    Hash384, MlDsa65PublicKey, MlDsa65SecretKey, Network, SigHashType, SlhDsa192sPublicKey,
    SlhDsa192sSecretKey, sha3_384,
};

use crate::codec::{CanonReader, CanonWriter};
use crate::error::{CoreError, Result};
use crate::script::{
    LOCKTIME_TIMESTAMP_THRESHOLD, MAX_ELEMENT_SIZE, MAX_SCRIPT_SIZE, MAX_STACK_ITEMS,
    ScriptExecContext, SighashProvider, count_script_sigops, execute_p2mr_script,
};

/// Base indivisible monetary unit (`1 TORS = 100_000_000 qbits`).
pub const QBITS_PER_TORS: u64 = 100_000_000;
/// Maximum total supply: 21,000,000 TORS (`2_100_000_000_000_000 qbits`).
pub const MAX_MONEY: u64 = 21_000_000 * QBITS_PER_TORS;
/// Maximum serialized byte length of a single transaction.
pub const MAX_TX_BYTES: usize = 400_000;
/// Maximum inputs or outputs per transaction (DoS protection).
pub const MAX_TX_IO_COUNT: usize = 4_096;
/// Virtual byte equivalent added per CPU `sigop` unit when computing fee weight.
pub const SIGOP_WEIGHT_FACTOR: u64 = 500;
/// Current canonical transaction version.
pub const TX_VERSION_V1: u32 = 1;

/// Reference to a specific unspent output (`txid`, `vout`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct OutPoint {
    pub txid: Hash384,
    pub vout: u32,
}

impl OutPoint {
    pub const COINBASE: Self = Self {
        txid: Hash384::ZERO,
        vout: u32::MAX,
    };

    pub const fn new(txid: Hash384, vout: u32) -> Self {
        Self { txid, vout }
    }

    pub const fn is_coinbase(&self) -> bool {
        self.vout == u32::MAX && self.is_zero_txid()
    }

    const fn is_zero_txid(&self) -> bool {
        let bytes = self.txid.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] != 0 {
                return false;
            }
            i += 1;
        }
        true
    }
}

/// Input spending a previous UTXO.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxIn {
    pub prevout: OutPoint,
    pub sequence: u32,
}

/// Output locking `value` qbits to a 48-byte P2MR script commitment hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxOut {
    pub value: u64,
    pub script_hash: Hash384,
}

/// Segregated post-quantum witness authorizing a single transaction input.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TxWitness {
    pub stack: Vec<Vec<u8>>,
    pub redeem_script: Vec<u8>,
}

/// Unspent transaction output tracked in the UTXO set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UtxoEntry {
    pub output: TxOut,
    pub height: u64,
    pub is_coinbase: bool,
}

/// Parameters required to sign a single transaction input.
#[derive(Debug, Clone)]
pub struct SignInputParams {
    pub input_index: usize,
    pub redeem_script: Vec<u8>,
    pub spent_value: u64,
    pub sighash_type: SigHashType,
    pub network: Network,
}

/// Verification context for checking transaction finality, coinbase maturity, and scripts.
#[derive(Debug, Clone, Copy)]
pub struct TxVerifyContext {
    pub network: Network,
    pub current_height: u64,
    pub block_mtp: u64,
    pub coinbase_maturity: u64,
}

/// Immutable Torsor UTXO transaction with segregated post-quantum witnesses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transaction {
    pub version: u32,
    pub inputs: Vec<TxIn>,
    pub outputs: Vec<TxOut>,
    pub witnesses: Vec<TxWitness>,
    pub lock_time: u64,
}

impl Transaction {
    /// Construct a coinbase transaction rewarding `value` to `script_hash`.
    /// Commits `height` in `sequence` and `lock_time` so coinbase `txid`s are unique per height.
    pub fn coinbase(height: u64, value: u64, script_hash: Hash384) -> Self {
        Self {
            version: TX_VERSION_V1,
            inputs: vec![TxIn {
                prevout: OutPoint::COINBASE,
                sequence: (height & 0xffff_ffff) as u32,
            }],
            outputs: vec![TxOut { value, script_hash }],
            witnesses: vec![TxWitness {
                stack: vec![height.to_le_bytes().to_vec()],
                redeem_script: Vec::new(),
            }],
            lock_time: height,
        }
    }

    pub fn is_coinbase(&self) -> bool {
        self.inputs.len() == 1 && self.inputs[0].prevout.is_coinbase()
    }

    /// Check BIP-65 transaction locktime finality at `(current_height, block_mtp)`.
    ///
    /// If `lock_time == 0` or every input has `sequence == u32::MAX`, the transaction is final.
    /// Otherwise `lock_time` is compared against `current_height` (`< 500_000_000`) or `block_mtp`.
    pub fn check_finality(&self, current_height: u64, block_mtp: u64) -> Result<()> {
        if self.lock_time == 0 || self.inputs.iter().all(|i| i.sequence == u32::MAX) {
            return Ok(());
        }
        let threshold = if self.lock_time < LOCKTIME_TIMESTAMP_THRESHOLD {
            current_height
        } else {
            block_mtp
        };
        if self.lock_time > threshold {
            return Err(CoreError::TransactionNotFinal {
                lock_time: self.lock_time,
                current_height,
                block_mtp,
            });
        }
        Ok(())
    }

    /// Canonical serialization excluding witnesses (defines non-malleable `txid`).
    pub fn serialize_without_witness(&self) -> Vec<u8> {
        let mut w = CanonWriter::new();
        self.write_base(&mut w);
        w.into_bytes()
    }

    /// Canonical serialization including witnesses (defines `wtxid` and wire format).
    pub fn serialize_with_witness(&self) -> Vec<u8> {
        let mut w = CanonWriter::new();
        self.write_with_witness_to(&mut w);
        w.into_bytes()
    }

    pub(crate) fn write_with_witness_to(&self, w: &mut CanonWriter) {
        self.write_base(w);
        w.write_varint(self.witnesses.len() as u64);
        for wit in &self.witnesses {
            w.write_varint(wit.stack.len() as u64);
            for item in &wit.stack {
                w.write_bytes(item);
            }
            w.write_bytes(&wit.redeem_script);
        }
    }

    fn write_base(&self, w: &mut CanonWriter) {
        w.write_u32(self.version);
        w.write_varint(self.inputs.len() as u64);
        for input in &self.inputs {
            w.write_hash(&input.prevout.txid);
            w.write_u32(input.prevout.vout);
            w.write_u32(input.sequence);
        }
        w.write_varint(self.outputs.len() as u64);
        for output in &self.outputs {
            w.write_u64(output.value);
            w.write_hash(&output.script_hash);
        }
        w.write_u64(self.lock_time);
    }

    /// Decode a full transaction (with witness) enforcing canonical serialization and bounds.
    pub fn deserialize_with_witness(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_TX_BYTES {
            return Err(CoreError::TxTooLarge {
                actual: bytes.len(),
                max: MAX_TX_BYTES,
            });
        }
        let mut r = CanonReader::new(bytes);
        let tx = Self::read_with_witness(&mut r)?;
        r.ensure_finished()?;
        Ok(tx)
    }

    pub(crate) fn read_with_witness(r: &mut CanonReader<'_>) -> Result<Self> {
        let start_rem = r.remaining();
        let version = r.read_u32("tx.version")?;
        let inputs = read_inputs(r)?;
        let outputs = read_outputs(r)?;
        let lock_time = r.read_u64("tx.lock_time")?;
        let witnesses = read_witnesses(r, inputs.len())?;

        let consumed = start_rem.saturating_sub(r.remaining());
        if consumed > MAX_TX_BYTES {
            return Err(CoreError::TxTooLarge {
                actual: consumed,
                max: MAX_TX_BYTES,
            });
        }
        Ok(Self {
            version,
            inputs,
            outputs,
            witnesses,
            lock_time,
        })
    }

    /// Non-malleable transaction ID (`SHA3-384` of base transaction without witnesses).
    pub fn txid(&self) -> Hash384 {
        sha3_384(&self.serialize_without_witness())
    }

    /// Witness transaction ID (`SHA3-384` of full serialized transaction including witnesses).
    pub fn wtxid(&self) -> Hash384 {
        sha3_384(&self.serialize_with_witness())
    }

    /// Serialized byte size including witness data.
    pub fn serialized_size(&self) -> usize {
        self.serialize_with_witness().len()
    }

    /// Total static CPU `sigops` cost across all input redeem scripts.
    pub fn static_sigops(&self) -> Result<u64> {
        if self.is_coinbase() {
            return Ok(0);
        }
        let mut total: u64 = 0;
        for wit in &self.witnesses {
            let cost = count_script_sigops(&wit.redeem_script)?;
            total = total.checked_add(cost).ok_or(CoreError::ValueOverflow)?;
        }
        Ok(total)
    }

    /// Combined economic weight (`bytes + sigops * SIGOP_WEIGHT_FACTOR`) for fee market pricing.
    pub fn weight_units(&self) -> Result<u64> {
        let bytes = self.serialized_size() as u64;
        let sigops = self.static_sigops()?;
        let cpu_weight = sigops
            .checked_mul(SIGOP_WEIGHT_FACTOR)
            .ok_or(CoreError::ValueOverflow)?;
        bytes
            .checked_add(cpu_weight)
            .ok_or(CoreError::ValueOverflow)
    }

    /// Sum of all output values, failing on overflow or exceeding `MAX_MONEY`.
    pub fn total_output_value(&self) -> Result<u64> {
        let mut sum: u64 = 0;
        for out in &self.outputs {
            if out.value > MAX_MONEY {
                return Err(CoreError::ValueOverflow);
            }
            sum = sum.checked_add(out.value).ok_or(CoreError::ValueOverflow)?;
            if sum > MAX_MONEY {
                return Err(CoreError::ValueOverflow);
            }
        }
        Ok(sum)
    }

    /// Context-free structural validation (does not require UTXO lookup).
    pub fn check_basic_structure(&self) -> Result<()> {
        if self.version != TX_VERSION_V1 {
            return Err(CoreError::ScriptFailed("unsupported transaction version"));
        }
        if self.inputs.is_empty() {
            return Err(CoreError::EmptyInputs);
        }
        if self.outputs.is_empty() {
            return Err(CoreError::EmptyOutputs);
        }
        if self.inputs.len() > MAX_TX_IO_COUNT {
            return Err(CoreError::OversizedPayload {
                actual: self.inputs.len(),
                max: MAX_TX_IO_COUNT,
            });
        }
        if self.outputs.len() > MAX_TX_IO_COUNT {
            return Err(CoreError::OversizedPayload {
                actual: self.outputs.len(),
                max: MAX_TX_IO_COUNT,
            });
        }
        if self.witnesses.len() != self.inputs.len() {
            return Err(CoreError::WitnessCountMismatch {
                inputs: self.inputs.len(),
                witnesses: self.witnesses.len(),
            });
        }
        let size = self.serialized_size();
        if size > MAX_TX_BYTES {
            return Err(CoreError::TxTooLarge {
                actual: size,
                max: MAX_TX_BYTES,
            });
        }
        let _ = self.total_output_value()?;

        let mut seen = HashSet::with_capacity(self.inputs.len());
        for input in &self.inputs {
            if !seen.insert(input.prevout) {
                return Err(CoreError::DuplicateInput);
            }
        }
        Ok(())
    }

    /// BIP-143-style sighash digest committing to spent UTXO value, redeem script, and network.
    pub fn sighash_digest(
        &self,
        input_index: usize,
        redeem_script: &[u8],
        spent_value: u64,
        sighash_type: SigHashType,
        network: Network,
    ) -> Result<Hash384> {
        let inp = self
            .inputs
            .get(input_index)
            .ok_or(CoreError::InvalidInputIndex {
                index: input_index,
                len: self.inputs.len(),
            })?;

        let hash_prevouts = compute_hash_prevouts(&self.inputs, sighash_type);
        let hash_sequences = compute_hash_sequences(&self.inputs, sighash_type);
        let hash_outputs = compute_hash_outputs(&self.outputs, input_index, sighash_type)?;

        Ok(self.assemble_sighash(
            inp,
            redeem_script,
            spent_value,
            sighash_type,
            network,
            &hash_prevouts,
            &hash_sequences,
            &hash_outputs,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn assemble_sighash(
        &self,
        inp: &TxIn,
        redeem_script: &[u8],
        spent_value: u64,
        sighash_type: SigHashType,
        network: Network,
        hash_prevouts: &Hash384,
        hash_sequences: &Hash384,
        hash_outputs: &Hash384,
    ) -> Hash384 {
        let mut preimage = CanonWriter::new();
        preimage.write_bytes(b"TORS-SIGHASH-v1");
        preimage.write_u8(network as u8);
        preimage.write_u32(self.version);
        preimage.write_hash(hash_prevouts);
        preimage.write_hash(hash_sequences);
        preimage.write_hash(&inp.prevout.txid);
        preimage.write_u32(inp.prevout.vout);
        preimage.write_bytes(redeem_script);
        preimage.write_u64(spent_value);
        preimage.write_u32(inp.sequence);
        preimage.write_hash(hash_outputs);
        preimage.write_u64(self.lock_time);
        preimage.write_u8(sighash_type.as_byte());

        sha3_384(&preimage.into_bytes())
    }

    /// Return a new transaction with `params.input_index` signed by an ML-DSA-65 secret key.
    pub fn with_mldsa65_signature(
        &self,
        pk: &MlDsa65PublicKey,
        sk: &MlDsa65SecretKey,
        params: SignInputParams,
    ) -> Result<Self> {
        let digest = self.sighash_digest(
            params.input_index,
            &params.redeem_script,
            params.spent_value,
            params.sighash_type,
            params.network,
        )?;
        let sig = sk.sign(digest.as_bytes(), params.network, params.sighash_type)?;
        self.attach_pqc_witness(
            params.input_index,
            sig.as_bytes(),
            pk.as_bytes(),
            params.sighash_type,
            params.redeem_script,
        )
    }

    /// Return a new transaction with `params.input_index` signed by an SLH-DSA-SHA2-192s vault key.
    pub fn with_slhdsa192s_signature(
        &self,
        pk: &SlhDsa192sPublicKey,
        sk: &SlhDsa192sSecretKey,
        params: SignInputParams,
    ) -> Result<Self> {
        let digest = self.sighash_digest(
            params.input_index,
            &params.redeem_script,
            params.spent_value,
            params.sighash_type,
            params.network,
        )?;
        let sig = sk.sign(digest.as_bytes(), params.network, params.sighash_type)?;
        self.attach_pqc_witness(
            params.input_index,
            sig.as_bytes(),
            pk.as_bytes(),
            params.sighash_type,
            params.redeem_script,
        )
    }

    fn attach_pqc_witness(
        &self,
        input_index: usize,
        sig_bytes: &[u8],
        pk_bytes: &[u8],
        sighash_type: SigHashType,
        redeem_script: Vec<u8>,
    ) -> Result<Self> {
        if input_index >= self.inputs.len() {
            return Err(CoreError::InvalidInputIndex {
                index: input_index,
                len: self.inputs.len(),
            });
        }
        let mut sig_tagged = Vec::with_capacity(sig_bytes.len() + 1);
        sig_tagged.extend_from_slice(sig_bytes);
        sig_tagged.push(sighash_type.as_byte());

        let mut cloned = self.clone();
        if cloned.witnesses.len() != cloned.inputs.len() {
            cloned
                .witnesses
                .resize_with(cloned.inputs.len(), TxWitness::default);
        }
        cloned.witnesses[input_index] = TxWitness {
            stack: vec![sig_tagged, pk_bytes.to_vec()],
            redeem_script,
        };
        Ok(cloned)
    }

    /// Verify finality, coinbase maturity, UTXO balances, and all P2MR input scripts.
    /// Propagates storage lookup errors distinctly from missing UTXOs.
    /// Returns `(fee_paid, total_sigops_executed)`.
    pub fn verify_scripts<F>(&self, ctx: TxVerifyContext, mut lookup_utxo: F) -> Result<(u64, u64)>
    where
        F: FnMut(&OutPoint) -> Result<Option<UtxoEntry>>,
    {
        self.check_basic_structure()?;
        if self.is_coinbase() {
            return Ok((0, 0));
        }

        // Pre-validate static sigops and script bounds before doing any PQC signature math.
        let _ = self.static_sigops()?;

        // Enforce BIP-65 transaction finality BEFORE executing CLTV opcodes!
        self.check_finality(ctx.current_height, ctx.block_mtp)?;

        let sighash_cache = SighashCache::new(self);
        let mut input_sum: u64 = 0;
        let mut total_sigops: u64 = 0;

        for (idx, input) in self.inputs.iter().enumerate() {
            let utxo = lookup_utxo(&input.prevout)?.ok_or(CoreError::MissingUtxo)?;
            if utxo.is_coinbase
                && ctx.current_height < utxo.height.saturating_add(ctx.coinbase_maturity)
            {
                return Err(CoreError::ImmatureCoinbase {
                    created_height: utxo.height,
                    current_height: ctx.current_height,
                });
            }
            input_sum = input_sum
                .checked_add(utxo.output.value)
                .ok_or(CoreError::ValueOverflow)?;
            if input_sum > MAX_MONEY {
                return Err(CoreError::ValueOverflow);
            }

            let wit = &self.witnesses[idx];
            let provider = TxSighashContext {
                tx: self,
                cache: &sighash_cache,
                input_index: idx,
                redeem_script: &wit.redeem_script,
                spent_value: utxo.output.value,
                network: ctx.network,
            };
            let exec_ctx = ScriptExecContext {
                expected_script_hash: utxo.output.script_hash,
                redeem_script: &wit.redeem_script,
                initial_stack: &wit.stack,
                tx_lock_time: self.lock_time,
                input_sequence: input.sequence,
                network: ctx.network,
            };
            let sigops = execute_p2mr_script(&exec_ctx, &provider)?;
            total_sigops = total_sigops
                .checked_add(sigops)
                .ok_or(CoreError::ValueOverflow)?;
        }

        let output_sum = self.total_output_value()?;
        if input_sum < output_sum {
            return Err(CoreError::InsufficientInputValue {
                input_sum,
                output_sum,
            });
        }
        Ok((input_sum - output_sum, total_sigops))
    }
}

fn read_inputs(r: &mut CanonReader<'_>) -> Result<Vec<TxIn>> {
    let count = usize::try_from(r.read_varint("tx.in_count")?).map_err(|_| {
        CoreError::OversizedPayload {
            actual: usize::MAX,
            max: MAX_TX_IO_COUNT,
        }
    })?;
    if count > MAX_TX_IO_COUNT {
        return Err(CoreError::OversizedPayload {
            actual: count,
            max: MAX_TX_IO_COUNT,
        });
    }
    let mut inputs = Vec::with_capacity(count);
    for _ in 0..count {
        let txid = r.read_hash("txin.txid")?;
        let vout = r.read_u32("txin.vout")?;
        let sequence = r.read_u32("txin.sequence")?;
        inputs.push(TxIn {
            prevout: OutPoint::new(txid, vout),
            sequence,
        });
    }
    Ok(inputs)
}

fn read_outputs(r: &mut CanonReader<'_>) -> Result<Vec<TxOut>> {
    let count = usize::try_from(r.read_varint("tx.out_count")?).map_err(|_| {
        CoreError::OversizedPayload {
            actual: usize::MAX,
            max: MAX_TX_IO_COUNT,
        }
    })?;
    if count > MAX_TX_IO_COUNT {
        return Err(CoreError::OversizedPayload {
            actual: count,
            max: MAX_TX_IO_COUNT,
        });
    }
    let mut outputs = Vec::with_capacity(count);
    for _ in 0..count {
        let value = r.read_u64("txout.value")?;
        let script_hash = r.read_hash("txout.script_hash")?;
        outputs.push(TxOut { value, script_hash });
    }
    Ok(outputs)
}

fn read_witnesses(r: &mut CanonReader<'_>, expected_len: usize) -> Result<Vec<TxWitness>> {
    let wit_count = usize::try_from(r.read_varint("tx.wit_count")?).map_err(|_| {
        CoreError::OversizedPayload {
            actual: usize::MAX,
            max: MAX_TX_IO_COUNT,
        }
    })?;
    if wit_count != expected_len {
        return Err(CoreError::WitnessCountMismatch {
            inputs: expected_len,
            witnesses: wit_count,
        });
    }
    let mut witnesses = Vec::with_capacity(wit_count);
    for _ in 0..wit_count {
        let stack_len = usize::try_from(r.read_varint("wit.stack_len")?)
            .map_err(|_| CoreError::StackOverflow)?;
        if stack_len > MAX_STACK_ITEMS {
            return Err(CoreError::StackOverflow);
        }
        let mut stack = Vec::with_capacity(stack_len);
        for _ in 0..stack_len {
            stack.push(r.read_bytes_bounded(MAX_ELEMENT_SIZE, "wit.stack_item")?);
        }
        let redeem_script = r.read_bytes_bounded(MAX_SCRIPT_SIZE, "wit.redeem_script")?;
        witnesses.push(TxWitness {
            stack,
            redeem_script,
        });
    }
    Ok(witnesses)
}

fn compute_hash_prevouts(inputs: &[TxIn], sighash_type: SigHashType) -> Hash384 {
    if matches!(sighash_type, SigHashType::AllAnyoneCanPay) {
        return Hash384::ZERO;
    }
    let mut w = CanonWriter::new();
    for inp in inputs {
        w.write_hash(&inp.prevout.txid);
        w.write_u32(inp.prevout.vout);
    }
    sha3_384(&w.into_bytes())
}

fn compute_hash_sequences(inputs: &[TxIn], sighash_type: SigHashType) -> Hash384 {
    if matches!(
        sighash_type,
        SigHashType::AllAnyoneCanPay | SigHashType::None | SigHashType::Single
    ) {
        return Hash384::ZERO;
    }
    let mut w = CanonWriter::new();
    for inp in inputs {
        w.write_u32(inp.sequence);
    }
    sha3_384(&w.into_bytes())
}

fn compute_hash_outputs(
    outputs: &[TxOut],
    input_index: usize,
    sighash_type: SigHashType,
) -> Result<Hash384> {
    match sighash_type {
        SigHashType::All | SigHashType::AllAnyoneCanPay => {
            let mut w = CanonWriter::new();
            for out in outputs {
                w.write_u64(out.value);
                w.write_hash(&out.script_hash);
            }
            Ok(sha3_384(&w.into_bytes()))
        }
        SigHashType::Single => {
            let out = outputs
                .get(input_index)
                .ok_or(CoreError::MissingSingleOutput {
                    index: input_index,
                    len: outputs.len(),
                })?;
            let mut w = CanonWriter::new();
            w.write_u64(out.value);
            w.write_hash(&out.script_hash);
            Ok(sha3_384(&w.into_bytes()))
        }
        SigHashType::None => Ok(Hash384::ZERO),
    }
}

/// Precomputed BIP-143-style per-transaction hash components to prevent quadratic
/// `O(inputs * outputs)` SHA3-384 hashing amplification during multi-input validation.
struct SighashCache {
    hash_prevouts: Hash384,
    hash_sequences: Hash384,
    hash_all_outputs: Hash384,
}

impl SighashCache {
    fn new(tx: &Transaction) -> Self {
        let hash_prevouts = compute_hash_prevouts(&tx.inputs, SigHashType::All);
        let hash_sequences = compute_hash_sequences(&tx.inputs, SigHashType::All);
        let hash_all_outputs =
            compute_hash_outputs(&tx.outputs, 0, SigHashType::All).unwrap_or(Hash384::ZERO);
        Self {
            hash_prevouts,
            hash_sequences,
            hash_all_outputs,
        }
    }
}

struct TxSighashContext<'a> {
    tx: &'a Transaction,
    cache: &'a SighashCache,
    input_index: usize,
    redeem_script: &'a [u8],
    spent_value: u64,
    network: Network,
}

impl SighashProvider for TxSighashContext<'_> {
    fn sighash(&self, sighash_type: SigHashType) -> Result<Hash384> {
        let inp = self
            .tx
            .inputs
            .get(self.input_index)
            .ok_or(CoreError::InvalidInputIndex {
                index: self.input_index,
                len: self.tx.inputs.len(),
            })?;
        let hash_prevouts = if matches!(sighash_type, SigHashType::AllAnyoneCanPay) {
            Hash384::ZERO
        } else {
            self.cache.hash_prevouts
        };
        let hash_sequences = if matches!(
            sighash_type,
            SigHashType::AllAnyoneCanPay | SigHashType::None | SigHashType::Single
        ) {
            Hash384::ZERO
        } else {
            self.cache.hash_sequences
        };
        let hash_outputs = match sighash_type {
            SigHashType::All | SigHashType::AllAnyoneCanPay => self.cache.hash_all_outputs,
            SigHashType::Single | SigHashType::None => {
                compute_hash_outputs(&self.tx.outputs, self.input_index, sighash_type)?
            }
        };
        Ok(self.tx.assemble_sighash(
            inp,
            self.redeem_script,
            self.spent_value,
            sighash_type,
            self.network,
            &hash_prevouts,
            &hash_sequences,
            &hash_outputs,
        ))
    }
}
