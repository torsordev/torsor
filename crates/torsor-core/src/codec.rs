use torsor_crypto::{HASH384_LEN, Hash384};

use crate::error::{CoreError, Result};

/// Canonical little-endian binary writer (enforces minimal CompactSize varints).
#[derive(Debug, Default, Clone)]
pub struct CanonWriter {
    buf: Vec<u8>,
}

impl CanonWriter {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    pub fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn write_u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_hash(&mut self, hash: &Hash384) {
        self.buf.extend_from_slice(hash.as_bytes());
    }

    pub fn write_raw(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Write Bitcoin-style CompactSize varint using minimal canonical representation.
    pub fn write_varint(&mut self, v: u64) {
        if v < 0xfd {
            self.write_u8(v as u8);
        } else if v <= 0xffff {
            self.write_u8(0xfd);
            self.write_u16(v as u16);
        } else if v <= 0xffff_ffff {
            self.write_u8(0xfe);
            self.write_u32(v as u32);
        } else {
            self.write_u8(0xff);
            self.write_u64(v);
        }
    }

    pub fn write_bytes(&mut self, bytes: &[u8]) {
        self.write_varint(bytes.len() as u64);
        self.buf.extend_from_slice(bytes);
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }
}

/// Exact serialized byte length of a canonical CompactSize varint.
pub const fn varint_len(v: u64) -> usize {
    if v < 0xfd {
        1
    } else if v <= 0xffff {
        3
    } else if v <= 0xffff_ffff {
        5
    } else {
        9
    }
}

/// Canonical little-endian binary reader enforcing bounds and minimal encodings.
#[derive(Debug, Clone)]
pub struct CanonReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> CanonReader<'a> {
    pub const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub const fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    pub fn ensure_finished(&self) -> Result<()> {
        if self.remaining() == 0 {
            Ok(())
        } else {
            Err(CoreError::TrailingBytes(self.remaining()))
        }
    }

    fn take(&mut self, n: usize, ctx: &'static str) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(CoreError::UnexpectedEof(ctx))?;
        if end > self.data.len() {
            return Err(CoreError::UnexpectedEof(ctx));
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    pub fn read_u8(&mut self, ctx: &'static str) -> Result<u8> {
        Ok(self.take(1, ctx)?[0])
    }

    pub fn read_u16(&mut self, ctx: &'static str) -> Result<u16> {
        let slice = self.take(2, ctx)?;
        Ok(u16::from_le_bytes([slice[0], slice[1]]))
    }

    pub fn read_u32(&mut self, ctx: &'static str) -> Result<u32> {
        let slice = self.take(4, ctx)?;
        Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    pub fn read_u64(&mut self, ctx: &'static str) -> Result<u64> {
        let slice = self.take(8, ctx)?;
        Ok(u64::from_le_bytes([
            slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
        ]))
    }

    pub fn read_hash(&mut self, ctx: &'static str) -> Result<Hash384> {
        let slice = self.take(HASH384_LEN, ctx)?;
        Ok(Hash384::from_slice(slice)?)
    }

    /// Read a minimal CompactSize varint, rejecting non-canonical encodings.
    pub fn read_varint(&mut self, ctx: &'static str) -> Result<u64> {
        let first = self.read_u8(ctx)?;
        match first {
            0x00..=0xfc => Ok(u64::from(first)),
            0xfd => {
                let v = u64::from(self.read_u16(ctx)?);
                if v < 0xfd {
                    return Err(CoreError::NonMinimalVarInt);
                }
                Ok(v)
            }
            0xfe => {
                let v = u64::from(self.read_u32(ctx)?);
                if v <= 0xffff {
                    return Err(CoreError::NonMinimalVarInt);
                }
                Ok(v)
            }
            0xff => {
                let v = self.read_u64(ctx)?;
                if v <= 0xffff_ffff {
                    return Err(CoreError::NonMinimalVarInt);
                }
                Ok(v)
            }
        }
    }

    /// Read a length-prefixed byte vector enforcing a strict maximum size bound.
    pub fn read_bytes_bounded(&mut self, max_len: usize, ctx: &'static str) -> Result<Vec<u8>> {
        let len_u64 = self.read_varint(ctx)?;
        let len = usize::try_from(len_u64).map_err(|_| CoreError::OversizedPayload {
            actual: usize::MAX,
            max: max_len,
        })?;
        if len > max_len {
            return Err(CoreError::OversizedPayload {
                actual: len,
                max: max_len,
            });
        }
        Ok(self.take(len, ctx)?.to_vec())
    }
}
