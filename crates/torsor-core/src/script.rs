use torsor_crypto::{
    HASH384_LEN, Hash384, MlDsa65PublicKey, MlDsa65Signature, Network, SigHashType,
    SlhDsa192sPublicKey, SlhDsa192sSignature, sha3_384,
};

use crate::error::{CoreError, Result};

/// Maximum allowed redeem script length in bytes.
pub const MAX_SCRIPT_SIZE: usize = 10_000;
/// Maximum stack depth during script execution.
pub const MAX_STACK_ITEMS: usize = 64;
/// Maximum stack element size (accommodates 16,224-byte SLH-DSA-SHA2-192s signatures + sighash).
pub const MAX_ELEMENT_SIZE: usize = 20_000;
/// Maximum non-push opcodes executed per input (anti-DoS CPU bound).
pub const MAX_SCRIPT_OPS: usize = 200;
/// Maximum cumulative bytes hashed by `OP_SHA3_384` per input (anti-DoS hashing bound).
pub const MAX_SCRIPT_HASH_BYTES: usize = 32_768;
/// Maximum cumulative memory bytes allocated on stack simultaneously (anti-DoS `OP_DUP` bound).
pub const MAX_TOTAL_STACK_BYTES: usize = 65_536;
/// BIP-65 threshold separating block-height locktimes (`< threshold`) from Unix timestamps (`>= threshold`).
pub const LOCKTIME_TIMESTAMP_THRESHOLD: u64 = 500_000_000;

/// CPU verification weight units (`sigops`) per signature opcode (ADR-0001).
/// Phase 5 release benchmarks on 64-bit ARMv8 SHA2-accelerated hardware measured `ML-DSA-65`
/// verify at 107.4 us (p95: 125.4 us) vs `SLH-DSA-SHA2-192s` verify at 1,116.0 us (p95: 1,216.6 us),
/// a 10.39x ratio. Keeping the conservative weight `40` (max 100 vault spends/block: 111.6 ms on
/// SHA2-accelerated CPUs and < 450 ms even on 4x slower non-SHA-NI x86_64 CPUs) prevents
/// asymmetric CPU DoS until cross-architecture non-SHA-NI benchmarks are recorded.
pub const SIGOP_COST_MLDSA65: u64 = 1;
pub const SIGOP_COST_SLHDSA192S: u64 = 40;

pub const OP_FALSE: u8 = 0x00;
pub const OP_PUSHDATA1: u8 = 0x4c;
pub const OP_PUSHDATA2: u8 = 0x4d;
pub const OP_TRUE: u8 = 0x51;
pub const OP_DROP: u8 = 0x75;
pub const OP_DUP: u8 = 0x76;
pub const OP_EQUAL: u8 = 0x87;
pub const OP_EQUALVERIFY: u8 = 0x88;
pub const OP_SHA3_384: u8 = 0xa9;
pub const OP_CHECKMLDSA: u8 = 0xac;
pub const OP_CHECKSLHDSA: u8 = 0xad;
pub const OP_CHECKLOCKTIMEVERIFY: u8 = 0xb1;

/// Helper builder for standard Torsor P2MR redeem scripts (never exposes raw pubkey on-chain).
pub struct ScriptBuilder {
    bytes: Vec<u8>,
}

impl ScriptBuilder {
    pub fn new() -> Self {
        Self { bytes: Vec::new() }
    }

    pub fn push_opcode(mut self, op: u8) -> Self {
        self.bytes.push(op);
        self
    }

    /// Push canonical data element (`len <= MAX_ELEMENT_SIZE`).
    pub fn push_data(mut self, data: &[u8]) -> Result<Self> {
        let len = data.len();
        if len > MAX_ELEMENT_SIZE {
            return Err(CoreError::OversizedPayload {
                actual: len,
                max: MAX_ELEMENT_SIZE,
            });
        }
        if len == 0 {
            self.bytes.push(OP_FALSE);
        } else if len <= 0x4b {
            self.bytes.push(len as u8);
            self.bytes.extend_from_slice(data);
        } else if len <= 0xff {
            self.bytes.push(OP_PUSHDATA1);
            self.bytes.push(len as u8);
            self.bytes.extend_from_slice(data);
        } else {
            self.bytes.push(OP_PUSHDATA2);
            self.bytes.extend_from_slice(&(len as u16).to_le_bytes());
            self.bytes.extend_from_slice(data);
        }
        Ok(self)
    }

    pub fn push_u64(self, value: u64) -> Self {
        self.push_data(&value.to_le_bytes())
            .expect("8 bytes always fits MAX_ELEMENT_SIZE")
    }

    pub fn build(self) -> Vec<u8> {
        self.bytes
    }

    /// Standard ML-DSA-65 P2PKH-inside-P2MR redeem script (~52 bytes).
    /// Witness stack required: `[sig || sighash_byte, raw_mldsa65_pk]`.
    pub fn p2mldsa65(pk: &MlDsa65PublicKey) -> Vec<u8> {
        let pk_hash = sha3_384(pk.as_bytes());
        Self::new()
            .push_opcode(OP_DUP)
            .push_opcode(OP_SHA3_384)
            .push_data(pk_hash.as_bytes())
            .expect("48 bytes always fits")
            .push_opcode(OP_EQUALVERIFY)
            .push_opcode(OP_CHECKMLDSA)
            .build()
    }

    /// Standard conservative SLH-DSA-SHA2-192s vault redeem script (~52 bytes).
    /// Witness stack required: `[sig || sighash_byte, raw_slhdsa192s_pk]`.
    pub fn p2slhdsa192s(pk: &SlhDsa192sPublicKey) -> Vec<u8> {
        let pk_hash = sha3_384(pk.as_bytes());
        Self::new()
            .push_opcode(OP_DUP)
            .push_opcode(OP_SHA3_384)
            .push_data(pk_hash.as_bytes())
            .expect("48 bytes always fits")
            .push_opcode(OP_EQUALVERIFY)
            .push_opcode(OP_CHECKSLHDSA)
            .build()
    }

    /// Timelocked SLH-DSA-SHA2-192s cold vault script requiring BIP-65 locktime >= `unlock_at`.
    pub fn timelocked_p2slhdsa192s(pk: &SlhDsa192sPublicKey, unlock_at: u64) -> Vec<u8> {
        let pk_hash = sha3_384(pk.as_bytes());
        Self::new()
            .push_u64(unlock_at)
            .push_opcode(OP_CHECKLOCKTIMEVERIFY)
            .push_opcode(OP_DROP)
            .push_opcode(OP_DUP)
            .push_opcode(OP_SHA3_384)
            .push_data(pk_hash.as_bytes())
            .expect("48 bytes always fits")
            .push_opcode(OP_EQUALVERIFY)
            .push_opcode(OP_CHECKSLHDSA)
            .build()
    }
}

impl Default for ScriptBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// Compute the P2MR commitment hash (`SHA3-384(redeem_script)`) embedded in a `TxOut` / `Address`.
pub fn script_commitment(redeem_script: &[u8]) -> Hash384 {
    sha3_384(redeem_script)
}

/// Decoded instruction yielded by `next_instruction`.
enum Instruction<'a> {
    Push(&'a [u8]),
    Op(u8),
}

fn next_instruction<'a>(script: &'a [u8], pc: &mut usize) -> Result<Instruction<'a>> {
    let op = *script
        .get(*pc)
        .ok_or(CoreError::UnexpectedEof("script opcode"))?;
    *pc += 1;
    match op {
        OP_FALSE => Ok(Instruction::Push(&[])),
        0x01..=0x4b => {
            let len = op as usize;
            let end = pc
                .checked_add(len)
                .filter(|&e| e <= script.len())
                .ok_or(CoreError::UnexpectedEof("script push"))?;
            let slice = &script[*pc..end];
            *pc = end;
            Ok(Instruction::Push(slice))
        }
        OP_PUSHDATA1 => {
            let len = *script
                .get(*pc)
                .ok_or(CoreError::UnexpectedEof("OP_PUSHDATA1 len"))?
                as usize;
            *pc += 1;
            if len <= 0x4b {
                return Err(CoreError::ScriptFailed("non-minimal OP_PUSHDATA1"));
            }
            let end = pc
                .checked_add(len)
                .filter(|&e| e <= script.len())
                .ok_or(CoreError::UnexpectedEof("OP_PUSHDATA1 data"))?;
            let slice = &script[*pc..end];
            *pc = end;
            Ok(Instruction::Push(slice))
        }
        OP_PUSHDATA2 => {
            let len_end = pc
                .checked_add(2)
                .filter(|&e| e <= script.len())
                .ok_or(CoreError::UnexpectedEof("OP_PUSHDATA2 len"))?;
            let len = u16::from_le_bytes([script[*pc], script[*pc + 1]]) as usize;
            *pc = len_end;
            if len <= 0xff {
                return Err(CoreError::ScriptFailed("non-minimal OP_PUSHDATA2"));
            }
            let end = pc
                .checked_add(len)
                .filter(|&e| e <= script.len())
                .ok_or(CoreError::UnexpectedEof("OP_PUSHDATA2 data"))?;
            let slice = &script[*pc..end];
            *pc = end;
            Ok(Instruction::Push(slice))
        }
        other => Ok(Instruction::Op(other)),
    }
}

/// Statically count the CPU `sigops` cost and validate opcode limits of a redeem script.
pub fn count_script_sigops(script: &[u8]) -> Result<u64> {
    if script.len() > MAX_SCRIPT_SIZE {
        return Err(CoreError::OversizedPayload {
            actual: script.len(),
            max: MAX_SCRIPT_SIZE,
        });
    }
    let mut pc = 0usize;
    let mut ops_count = 0usize;
    let mut sigops: u64 = 0;

    while pc < script.len() {
        match next_instruction(script, &mut pc)? {
            Instruction::Push(_) => {}
            Instruction::Op(op) => {
                ops_count += 1;
                if ops_count > MAX_SCRIPT_OPS {
                    return Err(CoreError::ScriptBudgetExceeded("exceeded MAX_SCRIPT_OPS"));
                }
                match op {
                    OP_CHECKMLDSA => {
                        sigops = sigops
                            .checked_add(SIGOP_COST_MLDSA65)
                            .ok_or(CoreError::ValueOverflow)?;
                    }
                    OP_CHECKSLHDSA => {
                        sigops = sigops
                            .checked_add(SIGOP_COST_SLHDSA192S)
                            .ok_or(CoreError::ValueOverflow)?;
                    }
                    OP_TRUE
                    | OP_DROP
                    | OP_DUP
                    | OP_EQUAL
                    | OP_EQUALVERIFY
                    | OP_SHA3_384
                    | OP_CHECKLOCKTIMEVERIFY => {}
                    other => return Err(CoreError::InvalidOpcode(other)),
                }
            }
        }
    }

    Ok(sigops)
}

/// Callback providing the BIP-143-style sighash digest for a given `SigHashType`.
pub trait SighashProvider {
    fn sighash(&self, sighash_type: SigHashType) -> Result<Hash384>;
}

/// Execution context passed into the metered P2MR script VM.
pub struct ScriptExecContext<'a> {
    pub expected_script_hash: Hash384,
    pub redeem_script: &'a [u8],
    pub initial_stack: &'a [Vec<u8>],
    pub tx_lock_time: u64,
    pub input_sequence: u32,
    pub network: Network,
}

/// Execute a P2MR redeem script enforcing hash commitment, static opcode/budget validation,
/// BIP-65 CLTV rules, metered CPU/memory anti-DoS budgets, and clean-stack semantics.
///
/// Note for direct callers: `OP_CHECKLOCKTIMEVERIFY` checks `tx_lock_time >= required`; callers
/// outside `Transaction::verify_scripts` must also enforce BIP-65 finality against chain height/MTP.
pub fn execute_p2mr_script<P: SighashProvider>(
    ctx: &ScriptExecContext<'_>,
    sighash_provider: &P,
) -> Result<u64> {
    // Reject oversized scripts, malformed pushes, unknown opcodes, or excessive op counts
    // statically BEFORE verifying any expensive PQC signatures.
    let _ = count_script_sigops(ctx.redeem_script)?;
    if script_commitment(ctx.redeem_script) != ctx.expected_script_hash {
        return Err(CoreError::ScriptHashMismatch);
    }

    let mut stack = MeteredStack::from_initial(ctx.initial_stack)?;
    let mut pc = 0usize;
    let mut ops_count = 0usize;
    let mut hashed_bytes = 0usize;
    let mut sigops_used: u64 = 0;

    while pc < ctx.redeem_script.len() {
        match next_instruction(ctx.redeem_script, &mut pc)? {
            Instruction::Push(data) => stack.push_slice(data)?,
            Instruction::Op(op) => {
                ops_count += 1;
                if ops_count > MAX_SCRIPT_OPS {
                    return Err(CoreError::ScriptBudgetExceeded("exceeded MAX_SCRIPT_OPS"));
                }
                exec_opcode(
                    op,
                    &mut stack,
                    &mut hashed_bytes,
                    &mut sigops_used,
                    ctx,
                    sighash_provider,
                )?;
            }
        }
    }

    // Clean-stack rule: exactly one truthy value must remain.
    if stack.items.len() != 1 || !is_truthy(&stack.items[0]) {
        return Err(CoreError::ScriptFailed(
            "script evaluated to false or dirty stack",
        ));
    }

    Ok(sigops_used)
}

fn exec_opcode<P: SighashProvider>(
    op: u8,
    stack: &mut MeteredStack,
    hashed_bytes: &mut usize,
    sigops_used: &mut u64,
    ctx: &ScriptExecContext<'_>,
    sighash_provider: &P,
) -> Result<()> {
    match op {
        OP_TRUE => stack.push(vec![1u8]),
        OP_DROP => {
            let _ = stack.pop()?;
            Ok(())
        }
        OP_DUP => stack.dup_top(),
        OP_EQUAL => {
            let b = stack.pop()?;
            let a = stack.pop()?;
            stack.push(if a == b { vec![1u8] } else { Vec::new() })
        }
        OP_EQUALVERIFY => {
            let b = stack.pop()?;
            let a = stack.pop()?;
            if a != b {
                return Err(CoreError::ScriptFailed("OP_EQUALVERIFY failed"));
            }
            Ok(())
        }
        OP_SHA3_384 => {
            let top = stack.pop()?;
            *hashed_bytes = hashed_bytes
                .checked_add(top.len())
                .ok_or(CoreError::ScriptBudgetExceeded("hash byte overflow"))?;
            if *hashed_bytes > MAX_SCRIPT_HASH_BYTES {
                return Err(CoreError::ScriptBudgetExceeded(
                    "exceeded MAX_SCRIPT_HASH_BYTES",
                ));
            }
            let digest = sha3_384(&top);
            debug_assert_eq!(digest.as_bytes().len(), HASH384_LEN);
            stack.push(digest.as_bytes().to_vec())
        }
        OP_CHECKLOCKTIMEVERIFY => check_cltv(stack.peek()?, ctx.tx_lock_time, ctx.input_sequence),
        OP_CHECKMLDSA => {
            *sigops_used = sigops_used
                .checked_add(SIGOP_COST_MLDSA65)
                .ok_or(CoreError::ValueOverflow)?;
            let pk_bytes = stack.pop()?;
            let sig_tagged = stack.pop()?;
            let valid =
                verify_mldsa_stack_item(&pk_bytes, &sig_tagged, ctx.network, sighash_provider)?;
            stack.push(if valid { vec![1u8] } else { Vec::new() })
        }
        OP_CHECKSLHDSA => {
            *sigops_used = sigops_used
                .checked_add(SIGOP_COST_SLHDSA192S)
                .ok_or(CoreError::ValueOverflow)?;
            let pk_bytes = stack.pop()?;
            let sig_tagged = stack.pop()?;
            let valid =
                verify_slhdsa_stack_item(&pk_bytes, &sig_tagged, ctx.network, sighash_provider)?;
            stack.push(if valid { vec![1u8] } else { Vec::new() })
        }
        other => Err(CoreError::InvalidOpcode(other)),
    }
}

/// BIP-65 `OP_CHECKLOCKTIMEVERIFY` validation:
/// 1. Input sequence must be non-final (`!= u32::MAX`) so tx `lock_time` is active;
/// 2. Required locktime and `tx_lock_time` must be in the same domain (both height or both timestamp);
/// 3. `tx_lock_time >= required`.
fn check_cltv(top: &[u8], tx_lock_time: u64, input_sequence: u32) -> Result<()> {
    if input_sequence == u32::MAX {
        return Err(CoreError::NonFinalSequenceRequired);
    }
    let required_bytes: [u8; 8] = top
        .try_into()
        .map_err(|_| CoreError::ScriptFailed("CLTV requires 8-byte u64"))?;
    let required = u64::from_le_bytes(required_bytes);

    let req_is_time = required >= LOCKTIME_TIMESTAMP_THRESHOLD;
    let tx_is_time = tx_lock_time >= LOCKTIME_TIMESTAMP_THRESHOLD;
    if req_is_time != tx_is_time {
        return Err(CoreError::TimelockTypeMismatch);
    }
    if tx_lock_time < required {
        return Err(CoreError::TimelockNotSatisfied {
            required,
            actual: tx_lock_time,
        });
    }
    Ok(())
}

struct MeteredStack {
    items: Vec<Vec<u8>>,
    total_bytes: usize,
}

impl MeteredStack {
    fn from_initial(initial: &[Vec<u8>]) -> Result<Self> {
        if initial.len() > MAX_STACK_ITEMS {
            return Err(CoreError::StackOverflow);
        }
        let mut s = Self {
            items: Vec::with_capacity(initial.len()),
            total_bytes: 0,
        };
        for item in initial {
            s.push_slice(item)?;
        }
        Ok(s)
    }

    fn check_push_budget(&self, len: usize) -> Result<usize> {
        if len > MAX_ELEMENT_SIZE {
            return Err(CoreError::OversizedPayload {
                actual: len,
                max: MAX_ELEMENT_SIZE,
            });
        }
        if self.items.len() >= MAX_STACK_ITEMS {
            return Err(CoreError::StackOverflow);
        }
        let next_bytes = self
            .total_bytes
            .checked_add(len)
            .ok_or(CoreError::ScriptBudgetExceeded("stack memory overflow"))?;
        if next_bytes > MAX_TOTAL_STACK_BYTES {
            return Err(CoreError::ScriptBudgetExceeded(
                "exceeded MAX_TOTAL_STACK_BYTES",
            ));
        }
        Ok(next_bytes)
    }

    fn push_slice(&mut self, data: &[u8]) -> Result<()> {
        let next_bytes = self.check_push_budget(data.len())?;
        self.total_bytes = next_bytes;
        self.items.push(data.to_vec());
        Ok(())
    }

    fn dup_top(&mut self) -> Result<()> {
        let len = self.items.last().ok_or(CoreError::StackUnderflow)?.len();
        let next_bytes = self.check_push_budget(len)?;
        let copy = self.items.last().ok_or(CoreError::StackUnderflow)?.clone();
        self.total_bytes = next_bytes;
        self.items.push(copy);
        Ok(())
    }

    fn push(&mut self, item: Vec<u8>) -> Result<()> {
        let next_bytes = self.check_push_budget(item.len())?;
        self.total_bytes = next_bytes;
        self.items.push(item);
        Ok(())
    }

    fn pop(&mut self) -> Result<Vec<u8>> {
        let item = self.items.pop().ok_or(CoreError::StackUnderflow)?;
        self.total_bytes = self.total_bytes.saturating_sub(item.len());
        Ok(item)
    }

    fn peek(&self) -> Result<&[u8]> {
        self.items
            .last()
            .map(Vec::as_slice)
            .ok_or(CoreError::StackUnderflow)
    }
}

/// Strict minimal-boolean check (`[1u8]`) preventing witness malleability on truthy stack leaves.
fn is_truthy(item: &[u8]) -> bool {
    item == [1u8]
}

fn split_sig_and_sighash(tagged: &[u8]) -> Result<(&[u8], SigHashType)> {
    let (&last, sig_bytes) = tagged
        .split_last()
        .ok_or(CoreError::ScriptFailed("empty signature"))?;
    let sighash_type = SigHashType::from_byte(last)?;
    Ok((sig_bytes, sighash_type))
}

fn verify_mldsa_stack_item<P: SighashProvider>(
    pk_bytes: &[u8],
    sig_tagged: &[u8],
    network: Network,
    sighash_provider: &P,
) -> Result<bool> {
    let (sig_bytes, sighash_type) = split_sig_and_sighash(sig_tagged)?;
    let pk = MlDsa65PublicKey::from_bytes(pk_bytes)?;
    let sig = MlDsa65Signature::from_bytes(sig_bytes)?;
    let digest = sighash_provider.sighash(sighash_type)?;
    Ok(pk.verify(digest.as_bytes(), &sig, network, sighash_type))
}

fn verify_slhdsa_stack_item<P: SighashProvider>(
    pk_bytes: &[u8],
    sig_tagged: &[u8],
    network: Network,
    sighash_provider: &P,
) -> Result<bool> {
    let (sig_bytes, sighash_type) = split_sig_and_sighash(sig_tagged)?;
    let pk = SlhDsa192sPublicKey::from_bytes(pk_bytes)?;
    let sig = SlhDsa192sSignature::from_bytes(sig_bytes)?;
    let digest = sighash_provider.sighash(sighash_type)?;
    Ok(pk.verify(digest.as_bytes(), &sig, network, sighash_type))
}
