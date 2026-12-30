use core::cmp::Ordering;
use core::ops::{Shl, Shr};

use serde::{Deserialize, Serialize};
use torsor_crypto::{HASH384_LEN, Hash384};

use crate::error::{ConsensusError, Result};

/// Fixed-size 384-bit unsigned integer stored as 6 little-endian `u64` limbs.
/// Used for exact PoW target comparisons, ASERT arithmetic, and cumulative chainwork.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct U384(pub [u64; 6]);

impl U384 {
    pub const ZERO: Self = Self([0; 6]);
    pub const ONE: Self = Self([1, 0, 0, 0, 0, 0]);
    pub const MAX: Self = Self([u64::MAX; 6]);

    pub const fn from_u64(v: u64) -> Self {
        Self([v, 0, 0, 0, 0, 0])
    }

    /// Interpret a 48-byte big-endian array (such as `Hash384`) as a 384-bit unsigned integer.
    pub fn from_be_bytes(bytes: &[u8; HASH384_LEN]) -> Self {
        let mut limbs = [0u64; 6];
        for (i, limb) in limbs.iter_mut().enumerate() {
            let offset = (5 - i) * 8;
            *limb = u64::from_be_bytes([
                bytes[offset],
                bytes[offset + 1],
                bytes[offset + 2],
                bytes[offset + 3],
                bytes[offset + 4],
                bytes[offset + 5],
                bytes[offset + 6],
                bytes[offset + 7],
            ]);
        }
        Self(limbs)
    }

    /// Encode as a 48-byte big-endian array.
    pub fn to_be_bytes(self) -> [u8; HASH384_LEN] {
        let mut out = [0u8; HASH384_LEN];
        for (i, limb) in self.0.iter().enumerate() {
            let offset = (5 - i) * 8;
            out[offset..offset + 8].copy_from_slice(&limb.to_be_bytes());
        }
        out
    }

    pub const fn is_zero(self) -> bool {
        self.0[0] == 0
            && self.0[1] == 0
            && self.0[2] == 0
            && self.0[3] == 0
            && self.0[4] == 0
            && self.0[5] == 0
    }

    pub fn bit_len(self) -> u32 {
        for i in (0..6).rev() {
            if self.0[i] != 0 {
                return (i as u32) * 64 + (64 - self.0[i].leading_zeros());
            }
        }
        0
    }

    pub fn bit(self, idx: u32) -> bool {
        if idx >= 384 {
            return false;
        }
        let limb = (idx / 64) as usize;
        let offset = idx % 64;
        ((self.0[limb] >> offset) & 1) == 1
    }

    pub fn set_bit(mut self, idx: u32) -> Self {
        if idx < 384 {
            let limb = (idx / 64) as usize;
            let offset = idx % 64;
            self.0[limb] |= 1u64 << offset;
        }
        self
    }

    pub fn bitwise_not(self) -> Self {
        Self([
            !self.0[0], !self.0[1], !self.0[2], !self.0[3], !self.0[4], !self.0[5],
        ])
    }

    pub fn saturating_add(self, rhs: Self) -> Self {
        let mut out = [0u64; 6];
        let mut carry = 0u128;
        for (i, slot) in out.iter_mut().enumerate() {
            let sum = u128::from(self.0[i]) + u128::from(rhs.0[i]) + carry;
            *slot = sum as u64;
            carry = sum >> 64;
        }
        if carry != 0 { Self::MAX } else { Self(out) }
    }

    pub fn checked_sub(self, rhs: Self) -> Option<Self> {
        let mut out = [0u64; 6];
        let mut borrow = 0i128;
        for (i, slot) in out.iter_mut().enumerate() {
            let diff = i128::from(self.0[i]) - i128::from(rhs.0[i]) - borrow;
            if diff < 0 {
                *slot = (diff + (1i128 << 64)) as u64;
                borrow = 1;
            } else {
                *slot = diff as u64;
                borrow = 0;
            }
        }
        if borrow != 0 { None } else { Some(Self(out)) }
    }

    /// Exact multiplication by a `u64` scalar, saturating at `U384::MAX`.
    pub fn saturating_mul_u64(self, rhs: u64) -> Self {
        let mut out = [0u64; 6];
        let mut carry = 0u128;
        for (i, slot) in out.iter_mut().enumerate() {
            let prod = u128::from(self.0[i]) * u128::from(rhs) + carry;
            *slot = prod as u64;
            carry = prod >> 64;
        }
        if carry != 0 { Self::MAX } else { Self(out) }
    }

    /// Exact integer division `self / rhs` via binary long division (384 steps max).
    pub fn checked_div(self, rhs: Self) -> Option<Self> {
        if rhs.is_zero() {
            return None;
        }
        if self < rhs {
            return Some(Self::ZERO);
        }
        let mut quotient = Self::ZERO;
        let mut remainder = Self::ZERO;
        for bit_idx in (0..self.bit_len()).rev() {
            remainder = remainder << 1;
            if self.bit(bit_idx) {
                remainder.0[0] |= 1;
            }
            if let Some(sub) = remainder.checked_sub(rhs) {
                remainder = sub;
                quotient = quotient.set_bit(bit_idx);
            }
        }
        Some(quotient)
    }
}

impl Shl<u32> for U384 {
    type Output = Self;

    fn shl(self, shift: u32) -> Self::Output {
        if shift >= 384 {
            return Self::ZERO;
        }
        let limb_shift = (shift / 64) as usize;
        let bit_shift = shift % 64;
        let mut out = [0u64; 6];
        for (i, slot) in out.iter_mut().enumerate().skip(limb_shift) {
            let src = i - limb_shift;
            *slot = self.0[src] << bit_shift;
            if bit_shift > 0 && src > 0 {
                *slot |= self.0[src - 1] >> (64 - bit_shift);
            }
        }
        Self(out)
    }
}

impl Shr<u32> for U384 {
    type Output = Self;

    fn shr(self, shift: u32) -> Self::Output {
        if shift >= 384 {
            return Self::ZERO;
        }
        let limb_shift = (shift / 64) as usize;
        let bit_shift = shift % 64;
        let mut out = [0u64; 6];
        for (i, slot) in out.iter_mut().enumerate().take(6 - limb_shift) {
            let src = i + limb_shift;
            *slot = self.0[src] >> bit_shift;
            if bit_shift > 0 && src + 1 < 6 {
                *slot |= self.0[src + 1] << (64 - bit_shift);
            }
        }
        Self(out)
    }
}

impl Ord for U384 {
    fn cmp(&self, other: &Self) -> Ordering {
        for i in (0..6).rev() {
            match self.0[i].cmp(&other.0[i]) {
                Ordering::Equal => continue,
                non_eq => return non_eq,
            }
        }
        Ordering::Equal
    }
}

impl PartialOrd for U384 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// 448-bit unsigned intermediate integer (7 little-endian `u64` limbs) used exclusively
/// during ASERT `anchor_target * factor` multiplication so 384-bit targets never saturate
/// prior to the `>> 16` fixed-point normalization shift (fixes CRITICAL #1).
#[derive(Debug, Clone, Copy)]
struct U448([u64; 7]);

impl U448 {
    /// Lossless widening product `U384 * u64 -> U448` (max 384 + 64 = 448 bits).
    fn mul_u384_by_u64(a: U384, b: u64) -> Self {
        let mut out = [0u64; 7];
        let mut carry = 0u128;
        for (i, slot) in out.iter_mut().enumerate().take(6) {
            let prod = u128::from(a.0[i]) * u128::from(b) + carry;
            *slot = prod as u64;
            carry = prod >> 64;
        }
        out[6] = carry as u64;
        Self(out)
    }

    fn bit_len(self) -> u32 {
        for i in (0..7).rev() {
            if self.0[i] != 0 {
                return (i as u32) * 64 + (64 - self.0[i].leading_zeros());
            }
        }
        0
    }

    fn shr(self, shift: u32) -> Self {
        if shift >= 448 {
            return Self([0; 7]);
        }
        let limb_shift = (shift / 64) as usize;
        let bit_shift = shift % 64;
        let mut out = [0u64; 7];
        for (i, slot) in out.iter_mut().enumerate().take(7 - limb_shift) {
            let src = i + limb_shift;
            *slot = self.0[src] >> bit_shift;
            if bit_shift > 0 && src + 1 < 7 {
                *slot |= self.0[src + 1] << (64 - bit_shift);
            }
        }
        Self(out)
    }

    fn shl_clamped(self, shift: u32, clamp_max: U384) -> U384 {
        let bits = self.bit_len();
        if bits == 0 {
            return U384::ZERO;
        }
        if bits.saturating_add(shift) > 384 {
            return clamp_max;
        }
        let limb_shift = (shift / 64) as usize;
        let bit_shift = shift % 64;
        let mut out = [0u64; 6];
        for (i, slot) in out.iter_mut().enumerate().skip(limb_shift) {
            let src = i - limb_shift;
            *slot = self.0[src] << bit_shift;
            if bit_shift > 0 && src > 0 {
                *slot |= self.0[src - 1] >> (64 - bit_shift);
            }
        }
        let val = U384(out);
        if val > clamp_max { clamp_max } else { val }
    }

    fn into_u384_clamped(self, clamp_max: U384) -> U384 {
        if self.0[6] != 0 {
            return clamp_max;
        }
        let val = U384([
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5],
        ]);
        if val > clamp_max { clamp_max } else { val }
    }
}

/// Decode compact 384-bit difficulty `bits` (`[exponent: 8][mantissa: 24]`).
/// Rejects zero, negative sign bit (`0x0080_0000`), or exponent > 48.
pub fn compact_to_target(bits: u32) -> Result<U384> {
    let exponent = bits >> 24;
    let mantissa = bits & 0x00ff_ffff;
    if mantissa == 0 || (mantissa & 0x0080_0000) != 0 || exponent == 0 || exponent > 48 {
        return Err(ConsensusError::InvalidCompactBits(bits));
    }
    let val = U384::from_u64(u64::from(mantissa));
    if exponent <= 3 {
        let shifted = val >> (8 * (3 - exponent));
        if shifted.is_zero() {
            return Err(ConsensusError::InvalidCompactBits(bits));
        }
        Ok(shifted)
    } else {
        Ok(val << (8 * (exponent - 3)))
    }
}

/// Encode a positive 384-bit target into compact `bits` representation.
pub fn target_to_compact(target: U384) -> u32 {
    if target.is_zero() {
        return 0;
    }
    let byte_len = target.bit_len().div_ceil(8);
    let mut exponent = byte_len;
    let mut mantissa = if exponent <= 3 {
        (target.0[0] << (8 * (3 - exponent))) as u32
    } else {
        (target >> (8 * (exponent - 3))).0[0] as u32
    };
    mantissa &= 0x00ff_ffff;
    if (mantissa & 0x0080_0000) != 0 {
        mantissa >>= 8;
        exponent += 1;
    }
    if exponent > 48 {
        return 0x30_7fffff;
    }
    (exponent << 24) | mantissa
}

/// Check whether a double-SHA3-384 block hash meets the compact PoW difficulty target.
pub fn hash_meets_target(block_hash: &Hash384, bits: u32) -> Result<bool> {
    let target = compact_to_target(bits)?;
    let hash_int = U384::from_be_bytes(block_hash.as_bytes());
    Ok(hash_int <= target)
}

/// Compute exact expected proof-of-work (`2^384 / (target + 1)`) contributed by a block.
pub fn block_work(bits: u32) -> Result<U384> {
    let target = compact_to_target(bits)?;
    if target == U384::MAX {
        return Ok(U384::ONE);
    }
    let denom = target.saturating_add(U384::ONE);
    let quot = target
        .bitwise_not()
        .checked_div(denom)
        .unwrap_or(U384::ZERO);
    Ok(quot.saturating_add(U384::ONE))
}

/// Inputs to the per-block integer ASERT difficulty calculation.
#[derive(Debug, Clone, Copy)]
pub struct AsertParams {
    pub anchor_bits: u32,
    pub anchor_height: u64,
    pub anchor_parent_time: u64,
    pub eval_height: u64,
    pub eval_time: u64,
    pub target_spacing_secs: i64,
    pub half_life_secs: i64,
    pub max_target_bits: u32,
}

/// Per-block integer-only **ASERT** difficulty adjustment (`aserti3-2d` generalized to 384 bits).
///
/// Uses lossless 448-bit intermediate multiplication (`U448`) so targets up to 383 bits
/// (e.g., devnet `0x30_7fffff`, testnet `0x30_0fffff`, mainnet `0x2f_0fffff`) never saturate
/// before fixed-point normalization. Zero floating-point operations.
pub fn calculate_asert_bits(p: AsertParams) -> Result<u32> {
    if p.half_life_secs <= 0 {
        return Err(ConsensusError::InvalidAsertParam(
            "half_life_secs must be > 0",
        ));
    }
    if p.target_spacing_secs <= 0 {
        return Err(ConsensusError::InvalidAsertParam(
            "target_spacing_secs must be > 0",
        ));
    }

    let anchor_target = compact_to_target(p.anchor_bits)?;
    let max_target = compact_to_target(p.max_target_bits)?;

    let time_diff = i128::from(p.eval_time) - i128::from(p.anchor_parent_time);
    let height_diff = i128::from(p.eval_height) - i128::from(p.anchor_height);

    // Fixed-point exponent with 16 fractional bits (`RADIX = 65536`), floor-divided for exactness.
    let ideal_time = i128::from(p.target_spacing_secs) * (height_diff + 1);
    let numerator = (time_diff - ideal_time) * 65_536;
    let exponent = numerator.div_euclid(i128::from(p.half_life_secs));

    // Arithmetic right shift splits into floor integer `shifts` and `frac in [0, 65535]`.
    let shifts = exponent >> 16;
    let frac = (exponent - (shifts << 16)) as u128;

    // Audited cubic polynomial approximation of `2^(frac / 65536)` scaled by 2^16.
    let f2 = frac * frac;
    let f3 = f2 * frac;
    let factor: u64 = 65_536
        + (((195_766_423_245_049u128 * frac
            + 971_821_376u128 * f2
            + 5_127u128 * f3
            + (1u128 << 47))
            >> 48) as u64);

    // Lossless 448-bit multiply prevents saturation for near-384-bit targets.
    let wide = U448::mul_u384_by_u64(anchor_target, factor);
    let net_shift = shifts - 16;

    let mut next_target = if net_shift < 0 {
        let right = (-net_shift).min(448) as u32;
        wide.shr(right).into_u384_clamped(max_target)
    } else if net_shift > 0 {
        let left = net_shift.min(448) as u32;
        wide.shl_clamped(left, max_target)
    } else {
        wide.into_u384_clamped(max_target)
    };

    if next_target.is_zero() {
        next_target = U384::ONE;
    }

    Ok(target_to_compact(next_target))
}
