use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::time::Duration;

use serde::de::DeserializeOwned;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use torsor_core::{OutPoint, Transaction, TxOut, UtxoEntry};
use torsor_crypto::{Address, Hash384, Network};
use torsor_gateway::{
    BatchUtxosResponse, ChallengeToken, StatusResponse, SubmitTxResponse, solve_challenge_bounded,
};

use crate::error::{NodeError, Result};

const HTTP_IO_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_HTTP_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_ERROR_BODY_DISPLAY: usize = 512;
const BATCH_CHUNK_SIZE: usize = 64;
const MAX_SNAPSHOT_RETRIES: usize = 3;
const MAX_CLIENT_ARGON2_MEMORY_KIB: u32 = 65_536;
const MAX_CLIENT_ARGON2_ITERS: u32 = 8;
const MAX_CLIENT_ARGON2_ZERO_BITS: u8 = 16;
const MAX_CLIENT_SOLVE_ATTEMPTS: u64 = 250_000;

/// Bounded HTTP/1.1 client for talking to a live `torsor-cli serve` gateway (`--node-url`)
/// so wallets can inspect balances, restore via UTXO scan, and broadcast locally signed
/// transactions without stopping the running node or exposing private keys.
#[derive(Debug, Clone)]
pub struct NodeRpcClient {
    host_header: String,
    allow_insecure_remote_http: bool,
}

impl NodeRpcClient {
    /// Parse `http://<host>:<port>` (or `http://[::1]:<port>`).
    /// Rejects non-loopback plaintext HTTP unless `allow_insecure_remote_http` is true.
    pub fn new(base_url: &str, allow_insecure_remote_http: bool) -> Result<Self> {
        let trimmed = base_url.trim_ascii().trim_end_matches('/');
        let rest = trimmed.strip_prefix("http://").ok_or_else(|| {
            NodeError::Rpc(
                "node-url must start with 'http://' (use local loopback or SSH/Tor tunnel)".into(),
            )
        })?;
        if !rest.is_ascii()
            || rest.contains('/')
            || rest.contains('?')
            || rest.contains('#')
            || rest.contains('@')
            || rest.bytes().any(|b| b.is_ascii_control() || b == b' ')
        {
            return Err(NodeError::Rpc(
                "node-url must be a clean ASCII http://<host>:<port> origin".into(),
            ));
        }

        let (host, port, host_header) = if let Some(after_bracket) = rest.strip_prefix('[') {
            let (v6_host, port_part) = after_bracket
                .split_once("]:")
                .ok_or_else(|| NodeError::Rpc("invalid IPv6 bracketed host:port".into()))?;
            let ip: Ipv6Addr = v6_host.parse().map_err(|_| {
                NodeError::Rpc("bracketed host must be a valid IPv6 literal".into())
            })?;
            let port = parse_nonzero_port(port_part)?;
            (ip.to_string(), port, format!("[{ip}]:{port}"))
        } else {
            let (h, port_part) = rest
                .rsplit_once(':')
                .ok_or_else(|| NodeError::Rpc("node-url must include explicit :port".into()))?;
            if h.is_empty() || h.contains(':') || h.contains('[') || h.contains(']') {
                return Err(NodeError::Rpc("invalid host in node-url".into()));
            }
            let port = parse_nonzero_port(port_part)?;
            (h.to_string(), port, format!("{h}:{port}"))
        };

        let _ = port;
        if !allow_insecure_remote_http && !is_loopback_host(&host) {
            return Err(NodeError::Rpc(
                "refusing plaintext HTTP to non-loopback host (pass --allow-insecure-remote-http or tunnel over SSH/Tor)".into(),
            ));
        }

        Ok(Self {
            host_header,
            allow_insecure_remote_http,
        })
    }

    /// Fetch live node status (`GET /api/v1/status`).
    pub async fn status(&self) -> Result<StatusResponse> {
        self.request_json("GET", "/api/v1/status", None).await
    }

    /// Fetch deduplicated UTXOs across arbitrary wallet addresses using `POST /api/v1/utxos/batch`.
    /// Retries if `tip_height` shifts across multi-chunk queries to prevent torn snapshots.
    /// Returns `(tip_height, coinbase_maturity, utxos)`.
    pub async fn batch_utxos(
        &self,
        expected_network: Network,
        addresses: &[Address],
    ) -> Result<(u64, u64, Vec<(OutPoint, UtxoEntry)>)> {
        let min_maturity = default_maturity(expected_network);
        if addresses.is_empty() {
            let st = self.status().await?;
            verify_network_label(&st.network, expected_network)?;
            return Ok((st.tip_height, min_maturity, Vec::new()));
        }

        for _attempt in 0..MAX_SNAPSHOT_RETRIES {
            let mut snapshot_height: Option<u64> = None;
            let mut maturity: u64 = min_maturity;
            let mut dedup: HashMap<OutPoint, UtxoEntry> = HashMap::new();
            let mut height_changed = false;

            for chunk in addresses.chunks(BATCH_CHUNK_SIZE) {
                let encoded: Vec<String> = chunk
                    .iter()
                    .map(|a| a.encode())
                    .collect::<torsor_crypto::Result<Vec<_>>>()?;
                let body = serde_json::json!({ "addresses": encoded }).to_string();
                let resp: BatchUtxosResponse = self
                    .request_json("POST", "/api/v1/utxos/batch", Some(&body))
                    .await?;
                verify_network_label(&resp.network, expected_network)?;
                if resp.coinbase_maturity < min_maturity {
                    return Err(NodeError::Rpc(format!(
                        "gateway reported invalid coinbase_maturity {} (expected >= {min_maturity})",
                        resp.coinbase_maturity
                    )));
                }
                if let Some(prev_h) = snapshot_height {
                    if resp.tip_height != prev_h {
                        height_changed = true;
                        break;
                    }
                } else {
                    snapshot_height = Some(resp.tip_height);
                }
                maturity = resp.coinbase_maturity;
                if resp.truncated {
                    return Err(NodeError::Rpc(
                        "gateway truncated batch UTXO response (>1000 UTXOs); use smaller scan range or local chain.redb".into(),
                    ));
                }
                for item in resp.utxos {
                    let txid = Hash384::from_hex(&item.txid)
                        .map_err(|e| NodeError::Rpc(format!("invalid txid from gateway: {e}")))?;
                    let script_hash = Hash384::from_hex(&item.script_hash).map_err(|e| {
                        NodeError::Rpc(format!("invalid script_hash from gateway: {e}"))
                    })?;
                    let op = OutPoint::new(txid, item.vout);
                    dedup.insert(
                        op,
                        UtxoEntry {
                            output: TxOut {
                                value: item.value_qbits,
                                script_hash,
                            },
                            height: item.height,
                            is_coinbase: item.is_coinbase,
                        },
                    );
                }
            }

            if !height_changed {
                return Ok((
                    snapshot_height.unwrap_or(0),
                    maturity,
                    dedup.into_iter().collect(),
                ));
            }
        }

        Err(NodeError::Rpc(
            "tip_height changed repeatedly across multi-chunk UTXO scan; retry request".into(),
        ))
    }

    /// Request a fresh `"tx"` Argon2id challenge, validate safe client bounds, solve locally,
    /// and broadcast `tx` via `POST /api/v1/tx`.
    pub async fn broadcast_tx(&self, tx: &Transaction) -> Result<SubmitTxResponse> {
        let challenge: ChallengeToken = self
            .request_json("POST", "/api/v1/challenge", Some(r#"{"scope":"tx"}"#))
            .await?;
        validate_remote_challenge(&challenge)?;

        let token_for_solve = challenge.clone();
        let nonce = tokio::task::spawn_blocking(move || {
            solve_challenge_bounded(&token_for_solve, MAX_CLIENT_SOLVE_ATTEMPTS)
        })
        .await
        .map_err(|_| NodeError::Rpc("Argon2id solver task panicked".into()))?
        .map_err(|e| NodeError::Rpc(format!("failed to solve gateway challenge: {e}")))?;

        let expected_txid = tx.txid().to_hex();
        let tx_hex = hex::encode(tx.serialize_with_witness());
        let payload = serde_json::json!({
            "tx_hex": tx_hex,
            "challenge": challenge,
            "nonce": nonce,
        })
        .to_string();

        let resp: SubmitTxResponse = self
            .request_json("POST", "/api/v1/tx", Some(&payload))
            .await?;
        if resp.status == "admitted" && resp.txid != expected_txid {
            return Err(NodeError::Rpc(
                "gateway returned mismatched txid for admitted transaction".into(),
            ));
        }
        Ok(resp)
    }

    async fn request_json<T: DeserializeOwned>(
        &self,
        method: &str,
        path: &str,
        json_body: Option<&str>,
    ) -> Result<T> {
        let mut stream = timeout(HTTP_IO_TIMEOUT, TcpStream::connect(&self.host_header))
            .await
            .map_err(|_| NodeError::Rpc("connection timed out".into()))??;

        // Verify resolved peer IP post-connect so poisoned /etc/hosts or DNS cannot bypass loopback check.
        if !self.allow_insecure_remote_http && !stream.peer_addr()?.ip().is_loopback() {
            return Err(NodeError::Rpc(
                "resolved peer address is not loopback; refusing plaintext HTTP".into(),
            ));
        }

        let req = match json_body {
            Some(body) => format!(
                "{method} {path} HTTP/1.1\r\nHost: {}\r\nAccept-Encoding: identity\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                self.host_header,
                body.len()
            ),
            None => format!(
                "{method} {path} HTTP/1.1\r\nHost: {}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
                self.host_header
            ),
        };
        timeout(HTTP_IO_TIMEOUT, stream.write_all(req.as_bytes()))
            .await
            .map_err(|_| NodeError::Rpc("write timed out".into()))??;

        let (status_code, body_bytes) = read_http_response(&mut stream).await?;

        if !(200..300).contains(&status_code) {
            let clean = sanitize_error_body(&body_bytes);
            return Err(NodeError::Rpc(format!(
                "gateway returned HTTP {status_code}: {clean}"
            )));
        }

        serde_json::from_slice(&body_bytes)
            .map_err(|e| NodeError::Rpc(format!("invalid JSON from gateway: {e}")))
    }
}

async fn read_http_response(stream: &mut TcpStream) -> Result<(u16, Vec<u8>)> {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 8 * 1024];
    let mut header_end: Option<usize> = None;
    let mut expected_content_len: Option<usize> = None;

    timeout(HTTP_IO_TIMEOUT, async {
        loop {
            if let (Some(h_end), Some(cl)) = (header_end, expected_content_len)
                && raw.len().saturating_sub(h_end + 4) >= cl
            {
                break;
            }
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            if raw.len().saturating_add(n) > MAX_HTTP_RESPONSE_BYTES {
                return Err(NodeError::Rpc("HTTP response exceeded 4 MiB cap".into()));
            }
            raw.extend_from_slice(&chunk[..n]);
            if header_end.is_none()
                && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
            {
                header_end = Some(pos);
                let head = std::str::from_utf8(&raw[..pos])
                    .map_err(|_| NodeError::Rpc("non-UTF8 HTTP response headers".into()))?;
                let (_, framing) = parse_http_headers(head)?;
                if let HttpFraming::ContentLength(cl) = framing {
                    if cl > MAX_HTTP_RESPONSE_BYTES {
                        return Err(NodeError::Rpc("Content-Length exceeded 4 MiB cap".into()));
                    }
                    expected_content_len = Some(cl);
                }
            }
        }
        Ok::<(), NodeError>(())
    })
    .await
    .map_err(|_| NodeError::Rpc("read timed out".into()))??;

    let sep_pos = header_end
        .ok_or_else(|| NodeError::Rpc("malformed HTTP response (missing header end)".into()))?;
    let head_str = std::str::from_utf8(&raw[..sep_pos])
        .map_err(|_| NodeError::Rpc("non-UTF8 HTTP response headers".into()))?;
    let (status_code, framing) = parse_http_headers(head_str)?;
    let raw_body = &raw[sep_pos + 4..];

    let body_bytes = match framing {
        HttpFraming::Chunked => decode_chunked_body(raw_body)?,
        HttpFraming::ContentLength(cl) => {
            if raw_body.len() < cl {
                return Err(NodeError::Rpc(
                    "truncated HTTP response body (shorter than Content-Length)".into(),
                ));
            }
            raw_body[..cl].to_vec()
        }
        HttpFraming::CloseDelimited => raw_body.to_vec(),
    };

    Ok((status_code, body_bytes))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HttpFraming {
    Chunked,
    ContentLength(usize),
    CloseDelimited,
}

fn parse_http_headers(head: &str) -> Result<(u16, HttpFraming)> {
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| NodeError::Rpc("empty HTTP response".into()))?;
    let mut parts = status_line.splitn(3, ' ');
    let version = parts
        .next()
        .ok_or_else(|| NodeError::Rpc("missing HTTP version".into()))?;
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(NodeError::Rpc("unsupported HTTP response version".into()));
    }
    let code_str = parts
        .next()
        .ok_or_else(|| NodeError::Rpc("missing HTTP status code".into()))?;
    if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(NodeError::Rpc("malformed HTTP status code".into()));
    }
    let status_code: u16 = code_str
        .parse()
        .map_err(|_| NodeError::Rpc("invalid HTTP status code".into()))?;

    let mut is_chunked = false;
    let mut content_len: Option<usize> = None;

    for line in lines {
        if line.contains('\n') || line.contains('\r') {
            return Err(NodeError::Rpc("invalid bare CR/LF in HTTP header".into()));
        }
        let Some((name, val)) = line.split_once(':') else {
            return Err(NodeError::Rpc("malformed HTTP header line".into()));
        };
        if name.eq_ignore_ascii_case("transfer-encoding") {
            let tokens: Vec<String> = val
                .split(',')
                .map(|t| t.trim_ascii().to_ascii_lowercase())
                .filter(|t| !t.is_empty())
                .collect();
            if tokens.as_slice() != ["chunked"] {
                return Err(NodeError::Rpc(
                    "unsupported Transfer-Encoding in gateway response".into(),
                ));
            }
            is_chunked = true;
        } else if name.eq_ignore_ascii_case("content-length") {
            let s = val.trim_ascii();
            if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                return Err(NodeError::Rpc("malformed Content-Length header".into()));
            }
            let parsed: usize = s
                .parse()
                .map_err(|_| NodeError::Rpc("Content-Length overflow".into()))?;
            if let Some(prev) = content_len
                && prev != parsed
            {
                return Err(NodeError::Rpc(
                    "conflicting duplicate Content-Length headers".into(),
                ));
            }
            content_len = Some(parsed);
        }
    }

    if is_chunked && content_len.is_some() {
        return Err(NodeError::Rpc(
            "conflicting Transfer-Encoding and Content-Length headers".into(),
        ));
    }

    let framing = if is_chunked {
        HttpFraming::Chunked
    } else if let Some(cl) = content_len {
        HttpFraming::ContentLength(cl)
    } else {
        HttpFraming::CloseDelimited
    };
    Ok((status_code, framing))
}

fn validate_remote_challenge(tok: &ChallengeToken) -> Result<()> {
    if tok.scope != "tx" {
        return Err(NodeError::Rpc(
            "gateway returned challenge for wrong scope".into(),
        ));
    }
    if tok.memory_kib < 64 || tok.memory_kib > MAX_CLIENT_ARGON2_MEMORY_KIB {
        return Err(NodeError::Rpc(format!(
            "gateway challenge memory_kib {} exceeds safe client cap ({MAX_CLIENT_ARGON2_MEMORY_KIB})",
            tok.memory_kib
        )));
    }
    if tok.iterations == 0 || tok.iterations > MAX_CLIENT_ARGON2_ITERS {
        return Err(NodeError::Rpc(format!(
            "gateway challenge iterations {} exceeds safe client cap ({MAX_CLIENT_ARGON2_ITERS})",
            tok.iterations
        )));
    }
    if tok.leading_zero_bits > MAX_CLIENT_ARGON2_ZERO_BITS {
        return Err(NodeError::Rpc(format!(
            "gateway challenge difficulty {} bits exceeds safe client cap ({MAX_CLIENT_ARGON2_ZERO_BITS})",
            tok.leading_zero_bits
        )));
    }
    if tok.salt_hex.len() != 32
        || !tok
            .salt_hex
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(NodeError::Rpc(
            "gateway returned non-canonical challenge salt".into(),
        ));
    }
    Ok(())
}

fn parse_nonzero_port(port_str: &str) -> Result<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(NodeError::Rpc("invalid port in node-url".into()));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| NodeError::Rpc("invalid port in node-url".into()))?;
    if port == 0 {
        return Err(NodeError::Rpc("port must be non-zero in node-url".into()));
    }
    Ok(port)
}

fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn verify_network_label(actual: &str, expected: Network) -> Result<()> {
    let expected_str = format!("{expected:?}");
    if !actual.eq_ignore_ascii_case(&expected_str) {
        return Err(NodeError::Rpc(format!(
            "node runs network '{actual}', expected '{expected_str}'"
        )));
    }
    Ok(())
}

const fn default_maturity(network: Network) -> u64 {
    match network {
        Network::Devnet => 5,
        Network::Testnet | Network::Mainnet => 100,
    }
}

fn sanitize_error_body(bytes: &[u8]) -> String {
    let raw = String::from_utf8_lossy(bytes);
    let mut out = String::with_capacity(raw.len().min(MAX_ERROR_BODY_DISPLAY));
    for ch in raw.chars() {
        if out.len() >= MAX_ERROR_BODY_DISPLAY {
            out.push_str("...");
            break;
        }
        if ch.is_control() {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out
}

fn decode_chunked_body(mut input: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let crlf = input
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| NodeError::Rpc("malformed chunked size line".into()))?;
        let size_str = std::str::from_utf8(&input[..crlf])
            .map_err(|_| NodeError::Rpc("non-UTF8 chunk size".into()))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim_ascii();
        if size_str.is_empty() || !size_str.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(NodeError::Rpc("invalid hex chunk size".into()));
        }
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|_| NodeError::Rpc("chunk size overflow".into()))?;
        input = &input[crlf + 2..];
        if size == 0 {
            if !input.ends_with(b"\r\n") && input != b"\r\n" {
                return Err(NodeError::Rpc(
                    "missing terminating CRLF after final zero chunk".into(),
                ));
            }
            break;
        }
        if size > MAX_HTTP_RESPONSE_BYTES {
            return Err(NodeError::Rpc("chunk size exceeded 4 MiB cap".into()));
        }
        let next_total = out
            .len()
            .checked_add(size)
            .ok_or_else(|| NodeError::Rpc("chunked response length overflow".into()))?;
        if next_total > MAX_HTTP_RESPONSE_BYTES {
            return Err(NodeError::Rpc("chunked response exceeded 4 MiB cap".into()));
        }
        let needed = size
            .checked_add(2)
            .ok_or_else(|| NodeError::Rpc("chunk framing length overflow".into()))?;
        if input.len() < needed || &input[size..needed] != b"\r\n" {
            return Err(NodeError::Rpc("truncated chunked body".into()));
        }
        out.extend_from_slice(&input[..size]);
        input = &input[needed..];
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunked_decoder_rejects_overflow_plus_sign_and_missing_terminator() {
        // CRITICAL #1 regression: usize::MAX and usize::MAX - 1 must fail cleanly without overflow/panic!
        let max_hex = format!("{:x}\r\nabcd\r\n0\r\n\r\n", usize::MAX);
        assert!(decode_chunked_body(max_hex.as_bytes()).is_err());
        let near_max_hex = format!("{:x}\r\nabcd\r\n0\r\n\r\n", usize::MAX - 1);
        assert!(decode_chunked_body(near_max_hex.as_bytes()).is_err());
        // Leading '+' must be rejected
        assert!(decode_chunked_body(b"+4\r\ntest\r\n0\r\n\r\n").is_err());
        // Missing final CRLF must be rejected
        assert!(decode_chunked_body(b"4\r\ntest\r\n0\r\n").is_err());
        // Valid multi-chunk round-trip
        assert!(decode_chunked_body(b"4\r\n{\"a\"\r\n:3}\r\n0\r\n\r\n").is_err());
        assert_eq!(
            decode_chunked_body(b"4\r\n{\"a\"\r\n3\r\n:1}\r\n0\r\n\r\n").unwrap(),
            b"{\"a\":1}"
        );
    }

    #[test]
    fn url_headers_and_challenge_bounds_validation() {
        assert!(NodeRpcClient::new("http://127.0.0.1:0", false).is_err());
        assert!(NodeRpcClient::new("http://[127.0.0.1]:8080", false).is_err());
        assert!(NodeRpcClient::new("http://127.0.0.1:8080/path", false).is_err());
        assert!(NodeRpcClient::new("http://198.51.100.1:8080", false).is_err());
        assert!(NodeRpcClient::new("http://[::1]:8080", false).is_ok());

        // Reject '+200' status code and conflicting CL + TE
        assert!(parse_http_headers("HTTP/1.1 +200 OK").is_err());
        assert!(
            parse_http_headers(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 2"
            )
            .is_err()
        );
        assert!(parse_http_headers("HTTP/1.1 200 OK\r\nTransfer-Encoding: xchunked").is_err());

        // Malicious remote Argon2id token must be rejected client-side
        let evil = ChallengeToken {
            scope: "tx".into(),
            salt_hex: "00".repeat(16),
            expires_at: 999,
            memory_kib: 1_000_000,
            iterations: 1,
            leading_zero_bits: 2,
            mac_hex: "00".repeat(48),
        };
        assert!(validate_remote_challenge(&evil).is_err());
        let evil_bits = ChallengeToken {
            memory_kib: 1_024,
            leading_zero_bits: 255,
            ..evil
        };
        assert!(validate_remote_challenge(&evil_bits).is_err());
    }
}
