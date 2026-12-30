use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use torsor_crypto::Hash384;

use crate::error::{P2pError, Result};

const SOCKS5_TIMEOUT: Duration = Duration::from_secs(20);

/// Parsed P2P peer target supporting optional `PeerId` pinning (`<96-hex-peer-id>@<endpoint>`),
/// direct IP:port, clearnet/Docker hostname:port, or privacy-preserving `.onion:port`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPeerTarget {
    pub pinned_peer_id: Option<Hash384>,
    pub endpoint: PeerEndpoint,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerEndpoint {
    Direct(SocketAddr),
    Hostname { host: String, port: u16 },
    Onion { host: String, port: u16 },
}

impl PeerEndpoint {
    /// Parse `[<peer_id_hex>@]<host>:<port>` rejecting malformed or bracketed `.onion` strings
    /// and stripping trailing FQDN dots so `foo.onion.` can never leak to local DNS (RFC 7686).
    pub fn parse_target(spec: &str) -> Result<ParsedPeerTarget> {
        let (pinned_peer_id, addr) = match spec.split_once('@') {
            Some((id_hex, rest)) => {
                let id = Hash384::from_hex(id_hex)
                    .map_err(|_| P2pError::Protocol("invalid pinned PeerId hex".into()))?;
                (Some(id), rest)
            }
            None => (None, spec),
        };
        Ok(ParsedPeerTarget {
            pinned_peer_id,
            endpoint: Self::parse(addr)?,
        })
    }

    pub fn parse(addr: &str) -> Result<Self> {
        if let Ok(sock) = addr.parse::<SocketAddr>() {
            return Ok(Self::Direct(sock));
        }
        let (raw_host, port_str) = addr
            .rsplit_once(':')
            .ok_or_else(|| P2pError::Socks5(format!("missing port in endpoint '{addr}'")))?;
        let port: u16 = port_str
            .parse()
            .map_err(|_| P2pError::Socks5(format!("invalid port in endpoint '{addr}'")))?;

        // Strip trailing FQDN dots and reject brackets/whitespace/control chars to prevent RFC 7686 leaks.
        let host = raw_host.trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty()
            || host.len() > 255
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        {
            return Err(P2pError::Socks5(format!(
                "invalid hostname characters in '{raw_host}'"
            )));
        }

        if host.ends_with(".onion") || host == "onion" {
            return Ok(Self::Onion { host, port });
        }
        Ok(Self::Hostname { host, port })
    }

    /// Return `(host_string, port)` suitable for SOCKS5 ATYP=0x03 domain tunneling.
    pub fn host_and_port(&self) -> (String, u16) {
        match self {
            Self::Direct(sock) => (sock.ip().to_string(), sock.port()),
            Self::Hostname { host, port } | Self::Onion { host, port } => (host.clone(), *port),
        }
    }
}

/// Establish an outbound TCP stream through a local Tor SOCKS5 proxy (RFC 1928) with strict timeout
/// using `ATYP = 0x03` (domain resolution delegated to Tor — zero local DNS leaks).
pub async fn connect_via_socks5(
    proxy_addr: SocketAddr,
    target_host: &str,
    target_port: u16,
) -> Result<TcpStream> {
    if target_host.is_empty() || target_host.len() > 255 {
        return Err(P2pError::Socks5(
            "target host length must be 1..=255".into(),
        ));
    }

    timeout(SOCKS5_TIMEOUT, async {
        let mut stream = TcpStream::connect(proxy_addr).await?;

        // 1. Greeting: SOCKS5 (0x05), 1 auth method, NO AUTHENTICATION REQUIRED (0x00)
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
        let mut method_reply = [0u8; 2];
        stream.read_exact(&mut method_reply).await?;
        if method_reply != [0x05, 0x00] {
            return Err(P2pError::Socks5(format!(
                "proxy rejected no-auth greeting: {method_reply:?}"
            )));
        }

        // 2. CONNECT request: VER=5, CMD=1 (CONNECT), RSV=0, ATYP=3 (DOMAINNAME)
        let host_bytes = target_host.as_bytes();
        let mut req = Vec::with_capacity(7 + host_bytes.len());
        req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host_bytes.len() as u8]);
        req.extend_from_slice(host_bytes);
        req.extend_from_slice(&target_port.to_be_bytes());
        stream.write_all(&req).await?;

        // 3. Parse reply header: [VER, REP, RSV, ATYP]
        let mut hdr = [0u8; 4];
        stream.read_exact(&mut hdr).await?;
        if hdr[0] != 0x05 {
            return Err(P2pError::Socks5("invalid SOCKS version in reply".into()));
        }
        if hdr[1] != 0x00 {
            return Err(P2pError::Socks5(format!(
                "SOCKS5 CONNECT failed with reply code 0x{:02x}",
                hdr[1]
            )));
        }

        match hdr[3] {
            0x01 => {
                let mut skip = [0u8; 4 + 2];
                stream.read_exact(&mut skip).await?;
            }
            0x04 => {
                let mut skip = [0u8; 16 + 2];
                stream.read_exact(&mut skip).await?;
            }
            0x03 => {
                let mut len_buf = [0u8; 1];
                stream.read_exact(&mut len_buf).await?;
                let mut skip = vec![0u8; usize::from(len_buf[0]) + 2];
                stream.read_exact(&mut skip).await?;
            }
            other => {
                return Err(P2pError::Socks5(format!(
                    "unknown SOCKS5 ATYP 0x{other:02x}"
                )));
            }
        }

        Ok(stream)
    })
    .await
    .map_err(|_| P2pError::Socks5("SOCKS5 handshake timed out".into()))?
}
