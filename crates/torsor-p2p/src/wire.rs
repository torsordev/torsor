use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;
use torsor_core::{
    BLOCK_HEADER_LEN, Block, BlockHeader, CanonReader, CanonWriter, MAX_BLOCK_BYTES, MAX_TX_BYTES,
    Transaction,
};
use torsor_crypto::{Hash384, Network};

use crate::compact::{CompactBlock, PrefilledTx, ShortTxId};
use crate::error::{P2pError, Result};

pub const P2P_PROTOCOL_VERSION: u32 = 1;
pub const MAX_P2P_FRAME_BYTES: usize = MAX_BLOCK_BYTES + 256 * 1024;
/// Strict small frame cap enforced prior to Version/VerAck handshake (anti-OOM).
pub const MAX_HANDSHAKE_FRAME_BYTES: usize = 4_096;
pub const MAX_LOCATOR_HASHES: usize = 64;
pub const MAX_HEADERS_PER_MSG: usize = 2_000;
pub const MAX_GETBLOCKS_COUNT: usize = 32;
pub const MAX_INV_TX_COUNT: usize = 512;
pub const MAX_GET_TX_COUNT: usize = 64;
pub const MAX_USER_AGENT_LEN: usize = 64;
pub const MAX_ADDR_PER_MSG: usize = 32;
pub const MAX_ADDR_STR_LEN: usize = 192;
pub const IO_TIMEOUT: Duration = Duration::from_secs(30);
pub const IDLE_HEADER_TIMEOUT: Duration = Duration::from_secs(120);

pub const fn network_magic(network: Network) -> [u8; 4] {
    match network {
        Network::Mainnet => *b"TRSM",
        Network::Testnet => *b"TRST",
        Network::Devnet => *b"TRSD",
    }
}

/// Canonical Torsor P2P wire protocol messages exchanged over TLS 1.3 `X25519MLKEM768`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireMessage {
    Version {
        protocol_version: u32,
        network: Network,
        genesis_hash: Hash384,
        tip_height: u64,
        session_nonce: u64,
        user_agent: String,
    },
    VerAck,
    Ping(u64),
    Pong(u64),
    GetHeaders {
        locator: Vec<Hash384>,
        stop_hash: Hash384,
    },
    Headers(Vec<BlockHeader>),
    GetBlocks(Vec<Hash384>),
    Block(Box<Block>),
    CompactBlock(Box<CompactBlock>),
    GetBlockTxn {
        block_hash: Hash384,
        indices: Vec<u32>,
    },
    BlockTxn {
        block_hash: Hash384,
        txs: Vec<Transaction>,
    },
    InvTx(Vec<Hash384>),
    GetTx(Vec<Hash384>),
    Tx(Box<Transaction>),
    GetAddr,
    Addr(Vec<String>),
}

impl WireMessage {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = CanonWriter::new();
        match self {
            Self::Version {
                protocol_version,
                network,
                genesis_hash,
                tip_height,
                session_nonce,
                user_agent,
            } => {
                w.write_u8(0x01);
                w.write_u32(*protocol_version);
                w.write_u8(*network as u8);
                w.write_hash(genesis_hash);
                w.write_u64(*tip_height);
                w.write_u64(*session_nonce);
                let mut ua_end = user_agent.len().min(MAX_USER_AGENT_LEN);
                while ua_end > 0 && !user_agent.is_char_boundary(ua_end) {
                    ua_end -= 1;
                }
                w.write_bytes(&user_agent.as_bytes()[..ua_end]);
            }
            Self::VerAck => w.write_u8(0x02),
            Self::Ping(n) => {
                w.write_u8(0x03);
                w.write_u64(*n);
            }
            Self::Pong(n) => {
                w.write_u8(0x04);
                w.write_u64(*n);
            }
            Self::GetHeaders { locator, stop_hash } => {
                w.write_u8(0x05);
                w.write_varint(locator.len() as u64);
                for h in locator {
                    w.write_hash(h);
                }
                w.write_hash(stop_hash);
            }
            Self::Headers(headers) => {
                w.write_u8(0x06);
                w.write_varint(headers.len() as u64);
                for hdr in headers {
                    w.write_raw(&hdr.serialize_canonical());
                }
            }
            Self::GetBlocks(hashes) => {
                w.write_u8(0x07);
                w.write_varint(hashes.len() as u64);
                for h in hashes {
                    w.write_hash(h);
                }
            }
            Self::Block(block) => {
                w.write_u8(0x08);
                w.write_bytes(&block.serialize_canonical());
            }
            Self::CompactBlock(cb) => {
                w.write_u8(0x09);
                w.write_raw(&cb.header.serialize_canonical());
                w.write_u64(cb.nonce);
                w.write_varint(cb.short_ids.len() as u64);
                for sid in &cb.short_ids {
                    w.write_raw(sid);
                }
                w.write_varint(cb.prefilled_txs.len() as u64);
                for pre in &cb.prefilled_txs {
                    w.write_u32(pre.index);
                    w.write_bytes(&pre.tx.serialize_with_witness());
                }
            }
            Self::GetBlockTxn {
                block_hash,
                indices,
            } => {
                w.write_u8(0x0a);
                w.write_hash(block_hash);
                w.write_varint(indices.len() as u64);
                for &idx in indices {
                    w.write_u32(idx);
                }
            }
            Self::BlockTxn { block_hash, txs } => {
                w.write_u8(0x0b);
                w.write_hash(block_hash);
                w.write_varint(txs.len() as u64);
                for tx in txs {
                    w.write_bytes(&tx.serialize_with_witness());
                }
            }
            Self::InvTx(txids) => {
                w.write_u8(0x0c);
                w.write_varint(txids.len() as u64);
                for id in txids {
                    w.write_hash(id);
                }
            }
            Self::GetTx(txids) => {
                w.write_u8(0x0d);
                w.write_varint(txids.len() as u64);
                for id in txids {
                    w.write_hash(id);
                }
            }
            Self::Tx(tx) => {
                w.write_u8(0x0e);
                w.write_bytes(&tx.serialize_with_witness());
            }
            Self::GetAddr => w.write_u8(0x0f),
            Self::Addr(addrs) => {
                w.write_u8(0x10);
                // Skip oversized strings instead of silently truncating ports/hostnames.
                let valid: Vec<&str> = addrs
                    .iter()
                    .map(String::as_str)
                    .filter(|s| !s.is_empty() && s.len() <= MAX_ADDR_STR_LEN)
                    .take(MAX_ADDR_PER_MSG)
                    .collect();
                w.write_varint(valid.len() as u64);
                for addr in valid {
                    w.write_bytes(addr.as_bytes());
                }
            }
        }
        w.into_bytes()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = CanonReader::new(bytes);
        let tag = r.read_u8("p2p.tag")?;
        let msg = match tag {
            0x01 => {
                let protocol_version = r.read_u32("ver.proto")?;
                let net_byte = r.read_u8("ver.net")?;
                let network = match net_byte {
                    0x01 => Network::Mainnet,
                    0x02 => Network::Testnet,
                    0x03 => Network::Devnet,
                    _ => {
                        return Err(P2pError::Protocol(format!(
                            "invalid network byte {net_byte}"
                        )));
                    }
                };
                let genesis_hash = r.read_hash("ver.genesis")?;
                let tip_height = r.read_u64("ver.height")?;
                let session_nonce = r.read_u64("ver.nonce")?;
                let ua_bytes = r.read_bytes_bounded(MAX_USER_AGENT_LEN, "ver.ua")?;
                let user_agent = String::from_utf8(ua_bytes)
                    .map_err(|_| P2pError::Protocol("non-utf8 user_agent".into()))?;
                Self::Version {
                    protocol_version,
                    network,
                    genesis_hash,
                    tip_height,
                    session_nonce,
                    user_agent,
                }
            }
            0x02 => Self::VerAck,
            0x03 => Self::Ping(r.read_u64("ping")?),
            0x04 => Self::Pong(r.read_u64("pong")?),
            0x05 => {
                let count = read_bounded_count(&mut r, MAX_LOCATOR_HASHES, "getheaders.len")?;
                let mut locator = Vec::with_capacity(count);
                for _ in 0..count {
                    locator.push(r.read_hash("getheaders.hash")?);
                }
                let stop_hash = r.read_hash("getheaders.stop")?;
                Self::GetHeaders { locator, stop_hash }
            }
            0x06 => {
                let count = read_bounded_count(&mut r, MAX_HEADERS_PER_MSG, "headers.len")?;
                let mut headers = Vec::with_capacity(count);
                for _ in 0..count {
                    let mut raw = [0u8; BLOCK_HEADER_LEN];
                    for slot in &mut raw {
                        *slot = r.read_u8("header.byte")?;
                    }
                    headers.push(BlockHeader::deserialize_canonical(&raw)?);
                }
                Self::Headers(headers)
            }
            0x07 => {
                let count = read_bounded_count(&mut r, MAX_GETBLOCKS_COUNT, "getblocks.len")?;
                let mut hashes = Vec::with_capacity(count);
                for _ in 0..count {
                    hashes.push(r.read_hash("getblocks.hash")?);
                }
                Self::GetBlocks(hashes)
            }
            0x08 => {
                let raw = r.read_bytes_bounded(MAX_BLOCK_BYTES, "block.bytes")?;
                Self::Block(Box::new(Block::deserialize_canonical(&raw)?))
            }
            0x09 => {
                let mut hdr_raw = [0u8; BLOCK_HEADER_LEN];
                for slot in &mut hdr_raw {
                    *slot = r.read_u8("cb.header")?;
                }
                let header = BlockHeader::deserialize_canonical(&hdr_raw)?;
                let nonce = r.read_u64("cb.nonce")?;
                let sid_count = read_bounded_count(&mut r, 100_000, "cb.sids")?;
                let mut short_ids = Vec::with_capacity(sid_count.min(4096));
                for _ in 0..sid_count {
                    let mut sid: ShortTxId = [0u8; 6];
                    for slot in &mut sid {
                        *slot = r.read_u8("cb.sid")?;
                    }
                    short_ids.push(sid);
                }
                let pre_count = read_bounded_count(&mut r, 1024, "cb.prefilled")?;
                let mut prefilled_txs = Vec::with_capacity(pre_count);
                for _ in 0..pre_count {
                    let index = r.read_u32("cb.pre.idx")?;
                    let tx_raw = r.read_bytes_bounded(MAX_TX_BYTES, "cb.pre.tx")?;
                    let tx = Transaction::deserialize_with_witness(&tx_raw)?;
                    prefilled_txs.push(PrefilledTx { index, tx });
                }
                Self::CompactBlock(Box::new(CompactBlock {
                    header,
                    nonce,
                    short_ids,
                    prefilled_txs,
                }))
            }
            0x0a => {
                let block_hash = r.read_hash("getblktxn.hash")?;
                let count = read_bounded_count(&mut r, 100_000, "getblktxn.len")?;
                let mut indices = Vec::with_capacity(count.min(4096));
                for _ in 0..count {
                    indices.push(r.read_u32("getblktxn.idx")?);
                }
                Self::GetBlockTxn {
                    block_hash,
                    indices,
                }
            }
            0x0b => {
                let block_hash = r.read_hash("blktxn.hash")?;
                let count = read_bounded_count(&mut r, 100_000, "blktxn.len")?;
                let mut txs = Vec::with_capacity(count.min(4096));
                for _ in 0..count {
                    let tx_raw = r.read_bytes_bounded(MAX_TX_BYTES, "blktxn.tx")?;
                    txs.push(Transaction::deserialize_with_witness(&tx_raw)?);
                }
                Self::BlockTxn { block_hash, txs }
            }
            0x0c => {
                let count = read_bounded_count(&mut r, MAX_INV_TX_COUNT, "invtx.len")?;
                let mut txids = Vec::with_capacity(count);
                for _ in 0..count {
                    txids.push(r.read_hash("invtx.id")?);
                }
                Self::InvTx(txids)
            }
            0x0d => {
                let count = read_bounded_count(&mut r, MAX_GET_TX_COUNT, "gettx.len")?;
                let mut txids = Vec::with_capacity(count);
                for _ in 0..count {
                    txids.push(r.read_hash("gettx.id")?);
                }
                Self::GetTx(txids)
            }
            0x0e => {
                let tx_raw = r.read_bytes_bounded(MAX_TX_BYTES, "tx.bytes")?;
                Self::Tx(Box::new(Transaction::deserialize_with_witness(&tx_raw)?))
            }
            0x0f => Self::GetAddr,
            0x10 => {
                let count = read_bounded_count(&mut r, MAX_ADDR_PER_MSG, "addr.len")?;
                let mut addrs = Vec::with_capacity(count);
                for _ in 0..count {
                    let raw = r.read_bytes_bounded(MAX_ADDR_STR_LEN, "addr.item")?;
                    let s = String::from_utf8(raw)
                        .map_err(|_| P2pError::Protocol("non-utf8 peer addr".into()))?;
                    addrs.push(s);
                }
                Self::Addr(addrs)
            }
            other => {
                return Err(P2pError::Protocol(format!(
                    "unknown P2P msg tag 0x{other:02x}"
                )));
            }
        };
        r.ensure_finished()?;
        Ok(msg)
    }
}

fn read_bounded_count(r: &mut CanonReader<'_>, max: usize, ctx: &'static str) -> Result<usize> {
    let n = usize::try_from(r.read_varint(ctx)?).map_err(|_| P2pError::FrameTooLarge {
        actual: usize::MAX,
        max,
    })?;
    if n > max {
        return Err(P2pError::FrameTooLarge { actual: n, max });
    }
    Ok(n)
}

/// Write a magic-prefixed, length-framed P2P message with timeout protection.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    network: Network,
    msg: &WireMessage,
) -> Result<()> {
    let payload = msg.encode();
    if payload.len() > MAX_P2P_FRAME_BYTES {
        return Err(P2pError::FrameTooLarge {
            actual: payload.len(),
            max: MAX_P2P_FRAME_BYTES,
        });
    }
    let magic = network_magic(network);
    let len_bytes = (payload.len() as u32).to_le_bytes();
    timeout(IO_TIMEOUT, async {
        writer.write_all(&magic).await?;
        writer.write_all(&len_bytes).await?;
        writer.write_all(&payload).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| P2pError::Protocol("write timeout".into()))??;
    Ok(())
}

/// Read a magic-prefixed, length-framed P2P message with strict header/payload timeouts
/// and incremental chunked allocation (prevents upfront 8 MB OOM on fake length headers).
pub async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    network: Network,
    max_frame_bytes: usize,
    header_timeout: Duration,
) -> Result<WireMessage> {
    let mut header = [0u8; 8];
    let read_hdr = timeout(header_timeout, reader.read_exact(&mut header))
        .await
        .map_err(|_| P2pError::Protocol("read header timeout".into()))?;
    match read_hdr {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(P2pError::Disconnected);
        }
        Err(e) => return Err(P2pError::Io(e)),
    }
    if header[0..4] != network_magic(network) {
        return Err(P2pError::InvalidMagic);
    }
    let len = u32::from_le_bytes([header[4], header[5], header[6], header[7]]) as usize;
    if len == 0 || len > max_frame_bytes {
        return Err(P2pError::FrameTooLarge {
            actual: len,
            max: max_frame_bytes,
        });
    }

    // Read incrementally in 64 KiB heap chunks so an attacker claiming 8 MB without sending bytes
    // only allocates at most 64 KiB before timing out, without bloating async future stack frames.
    const CHUNK_SIZE: usize = 64 * 1024;
    let first_chunk = len.min(CHUNK_SIZE);
    let mut payload = Vec::with_capacity(first_chunk);
    let mut chunk = vec![0u8; first_chunk];
    let mut remaining = len;
    timeout(IO_TIMEOUT, async {
        while remaining > 0 {
            let want = remaining.min(chunk.len());
            let n = reader.read(&mut chunk[..want]).await?;
            if n == 0 {
                return Err(P2pError::Disconnected);
            }
            payload.extend_from_slice(&chunk[..n]);
            remaining -= n;
        }
        Ok::<(), P2pError>(())
    })
    .await
    .map_err(|_| P2pError::Protocol("read payload timeout".into()))??;

    WireMessage::decode(&payload)
}
