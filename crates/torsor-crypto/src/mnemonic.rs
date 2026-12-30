use std::cmp::Ordering;

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::{CryptoError, Result};
use crate::hash::sha3_384;
use crate::wordlist::{WORDLIST, WORDLIST_LEN};

/// Number of recovery words in a `TORS-Mnemonic-v1` phrase (`256-bit seed + 8-bit SHA3-384 checksum`).
pub const MNEMONIC_WORD_COUNT: usize = 24;
const MNEMONIC_CHECKSUM_DOMAIN: &[u8; 17] = b"TORS-MNEMONIC-v1\0";

fn mnemonic_checksum_byte(seed: &[u8; 32]) -> u8 {
    let mut preimage = Zeroizing::new([0u8; MNEMONIC_CHECKSUM_DOMAIN.len() + 32]);
    preimage[..MNEMONIC_CHECKSUM_DOMAIN.len()].copy_from_slice(MNEMONIC_CHECKSUM_DOMAIN);
    preimage[MNEMONIC_CHECKSUM_DOMAIN.len()..].copy_from_slice(seed);
    let digest = sha3_384(&*preimage);
    digest.as_bytes()[0]
}

fn cmp_ascii_lower(dict_word: &str, input: &str) -> Ordering {
    for (&db, &ib) in dict_word.as_bytes().iter().zip(input.as_bytes().iter()) {
        let ord = db.cmp(&ib.to_ascii_lowercase());
        if ord != Ordering::Equal {
            return ord;
        }
    }
    dict_word.len().cmp(&input.len())
}

/// Encode a 256-bit `MasterSeed` into a 24-word `TORS-Mnemonic-v1` paper recovery phrase
/// protected by an 8-bit domain-separated `SHA3-384` checksum (`Zeroizing` on drop).
///
/// Writes directly into a single preallocated `Zeroizing<String>` (no intermediate `Vec<&str>`).
pub fn encode_recovery_phrase(seed: &[u8; 32]) -> Zeroizing<String> {
    let mut packed = Zeroizing::new([0u8; 33]);
    packed[..32].copy_from_slice(seed);
    packed[32] = mnemonic_checksum_byte(seed);

    let mut out = Zeroizing::new(String::with_capacity(MNEMONIC_WORD_COUNT * 9));
    for word_idx in 0..MNEMONIC_WORD_COUNT {
        let bit_start = word_idx * 11;
        let mut val: u16 = 0;
        for bit_offset in 0..11 {
            let bit_pos = bit_start + bit_offset;
            let byte = packed[bit_pos / 8];
            let bit = (byte >> (7 - (bit_pos % 8))) & 1;
            val = (val << 1) | u16::from(bit);
        }
        debug_assert!((val as usize) < WORDLIST_LEN);
        if word_idx > 0 {
            out.push(' ');
        }
        out.push_str(WORDLIST[val as usize]);
    }
    out
}

/// Decode and validate a 24-word `TORS-Mnemonic-v1` recovery phrase into a 256-bit seed.
/// Normalizes ASCII case and whitespace without heap-allocating word copies;
/// never echoes secret words in error messages.
pub fn decode_recovery_phrase(phrase: &str) -> Result<Zeroizing<[u8; 32]>> {
    let mut words = [""; MNEMONIC_WORD_COUNT];
    let mut count = 0usize;
    for tok in phrase.split_whitespace() {
        if count < MNEMONIC_WORD_COUNT {
            words[count] = tok;
        }
        count = count.saturating_add(1);
    }
    if count != MNEMONIC_WORD_COUNT {
        return Err(CryptoError::InvalidMnemonicWordCount { actual: count });
    }

    let mut packed = Zeroizing::new([0u8; 33]);
    for (word_idx, raw) in words.iter().enumerate() {
        if !raw.is_ascii() || raw.len() > 16 {
            return Err(CryptoError::UnknownMnemonicWord {
                position: word_idx + 1,
            });
        }
        let idx = WORDLIST
            .binary_search_by(|dict| cmp_ascii_lower(dict, raw))
            .map_err(|_| CryptoError::UnknownMnemonicWord {
                position: word_idx + 1,
            })?;
        let val = idx as u16;
        let bit_start = word_idx * 11;
        for bit_offset in 0..11 {
            let bit = ((val >> (10 - bit_offset)) & 1) as u8;
            let bit_pos = bit_start + bit_offset;
            packed[bit_pos / 8] |= bit << (7 - (bit_pos % 8));
        }
    }

    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&packed[..32]);
    let expected = mnemonic_checksum_byte(&seed);
    if !bool::from(packed[32].ct_eq(&expected)) {
        return Err(CryptoError::InvalidMnemonicChecksum);
    }
    Ok(seed)
}
