# Torsor Pool Mining RPC API (`getblocktemplate` & `submitblock`)

Torsor includes a lightweight, loopback-only JSON HTTP interface enabling external CPU/GPU miners and **Stratum mining pools** to fetch consensus-valid block templates and submit solved blocks directly into a local full node (which immediately relays accepted blocks over TLS 1.3 `X25519MLKEM768` Compact Blocks).

---

## 1. Enabling Mining RPC Safely

Mining RPC is **disabled by default**. Enable it only on a loopback-bound node dedicated to your local miner or pool backend:

```bash
torsor-cli \
  --network testnet \
  --data-dir ./pool-node-data \
  serve \
  --p2p-listen 127.0.0.1:18444 \
  --http-listen 127.0.0.1:8080 \
  --tor-proxy 127.0.0.1:9050 \
  --connect <seed-v3-address>.onion:18444 \
  --enable-mining-rpc
```

### Enforced Security Guardrails
1. **Opt-in & dedicated-node enforcement**: `torsor-cli serve --enable-mining-rpc` requires a loopback `--http-listen` (`127.0.0.1` / `::1`) and refuses to start if combined with `--portal-dir` or `--enable-faucet`. **Never** expose a `--enable-mining-rpc` port behind a Tor `HiddenServicePort` or any public reverse proxy.
2. **Pre-body middleware enforcement**: disabled, non-loopback, or proxied requests are rejected (`403 Forbidden`) **before** Axum reads or buffers any request body bytes.
3. **Proxy-marker rejection**: rejects any request containing `X-Forwarded-For`, `Forwarded`, `X-Real-IP`, `Via`, `CF-Connecting-IP`, `True-Client-IP`, `X-Forwarded-Host`, or `X-Forwarded-Proto`. Both `deploy/testnet/nginx-torsor-gateway.conf` and `Caddyfile.example` inject `Via: 1.1 torsor-proxy` and block `/api/v1/mining` case-insensitively.
4. **Concurrency, body & rate limits**: bounded to `2` concurrent blocking consensus ops (`503 Service Unavailable` if busy or if local clock lags chain MTP by >2h), `120` requests/min per loopback address (shared across `/template` and `/submit`, `429 Too Many Requests`), `64 KiB` max body on `/template`, and `16,004,096` bytes (`8,000,000 B` raw block hex + wrapper) on `/submit`.

---

## 2. `POST /api/v1/mining/template` (`getblocktemplate`)

Build a consensus-valid block template extending the current active tip with fee-prioritized mempool transactions.

### Request
```json
{
  "payout_address": "ttors1q..."
}
```

### Response (`200 OK`)
```json
{
  "network": "Testnet",
  "height": 42,
  "prev_block_hash": "96-hex-char SHA3-384 hash",
  "merkle_root": "96-hex-char SHA3-384 txid Merkle root",
  "witness_root": "96-hex-char SHA3-384 wtxid Merkle root",
  "timestamp": 1767100000,
  "bits": "0x2f00ffff",
  "target_hex": "96-hex-char big-endian U384 PoW target",
  "reward_qbits": 5000000000,
  "tx_count": 3,
  "header_hex": "336-hex-char exact 168-byte canonical header (nonce=0)",
  "block_hex": "canonical serialized block hex (nonce=0)"
}
```

### Canonical 168-Byte Header Layout & PoW Rule
| Byte Offset | Size | Field | Encoding |
| :--- | ---: | :--- | :--- |
| `0..4` | 4 B | `version` | `u32` little-endian (`1`) |
| `4..52` | 48 B | `prev_block_hash` | raw 48-byte `SHA3-384` |
| `52..100` | 48 B | `merkle_root` | raw 48-byte `SHA3-384` |
| `100..148` | 48 B | `witness_root` | raw 48-byte `SHA3-384` |
| `148..156` | 8 B | `timestamp` | `u64` little-endian (Unix seconds) |
| `156..160` | 4 B | `bits` | `u32` little-endian compact target |
| `160..168` | 8 B | `nonce` | `u64` little-endian |

**Proof-of-Work validity**:
```text
block_hash = SHA3-384(SHA3-384(header_168_bytes))
valid iff block_hash (as 48-byte big-endian unsigned integer) <= target_hex
```

- **Simple external miner / single-payout pool**: keep `block_hex` untouched, iterate `nonce` at bytes `160..168` in `header_hex`, patch bytes `160..168` in `block_hex` upon finding a valid hash, and call `POST /api/v1/mining/submit`.
- **Multi-payout / extranonce Stratum pool**: deserialize `block_hex`, modify `transactions[0]` (coinbase outputs / extra nonce while keeping `version == 1`, `is_coinbase() == true`, `coinbase.lock_time == height`, `<= MAX_TX_IO_COUNT`, total output `<= reward_qbits`, and total block size `<= 8,000,000` bytes), recompute:
  - `merkle_root`: domain-separated `SHA3-384` Merkle tree (`0x00`/`0x01`/`0x02`) over all `tx.txid()` values, and
  - `witness_root`: domain-separated `SHA3-384` Merkle tree over **all `tx.wtxid()` values including the coinbase's actual `wtxid`** (**do NOT zero `transactions[0]`**, unlike Bitcoin BIP-141),
  then serialize canonically and submit.

---

## 3. `POST /api/v1/mining/submit` (`submitblock`)

Submit a solved canonical block (up to `8,000,000` bytes raw / `16,000,000` hex chars; HTTP body cap `16,004,096` bytes). Header PoW and network maximum-target bounds are verified on the first 336 hex chars **before** decoding the full block or acquiring consensus locks; if the block extends the tip or triggers a heavier reorg, the node immediately broadcasts it to all P2P peers as a Compact Block.

### Request
```json
{
  "block_hex": "<canonical block hex>"
}
```

### Response (`200 OK`)
```json
{
  "status": "accepted_tip",
  "block_hash": "96-hex-char SHA3-384 block hash",
  "height": 42
}
```
Possible `status` values: `accepted_tip`, `reorganized`, `side_branch`.  
Invalid PoW, malformed encoding, or consensus rule violations return `400 Bad Request`; disabled/non-loopback/proxied calls return `403 Forbidden`; rate-limit exceeded returns `429 Too Many Requests`; busy semaphore returns `503 Service Unavailable`.

---

## 4. Recommended Polling Cadence
Poll lightweight `GET /api/v1/status` every `1–2s` on loopback and fetch a fresh `POST /api/v1/mining/template` whenever `tip_hash` changes (or every ~15s to refresh mempool transactions). Avoid polling `/template` every second under full blocks.
