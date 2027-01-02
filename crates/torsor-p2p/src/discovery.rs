use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sha3::{Digest, Sha3_256};
use torsor_crypto::Network;

use crate::error::{P2pError, Result};
use crate::tor::PeerEndpoint;
use crate::wire::{MAX_ADDR_PER_MSG, MAX_ADDR_STR_LEN};

/// Maximum verified (`tried`) peers retained in memory (protected from untrusted gossip eviction).
pub const MAX_TRIED_PEERS: usize = 256;
/// Maximum unverified (`new`) gossiped peers retained in memory.
pub const MAX_NEW_PEERS: usize = 768;
/// Total bounded peer capacity across `tried` + `new` tables.
pub const MAX_KNOWN_PEERS: usize = MAX_TRIED_PEERS + MAX_NEW_PEERS;
/// Maximum entries per IPv4 `/16`, IPv6 `/32`, or `.onion` prefix bucket in `new` (anti-eclipse).
pub const MAX_PER_NETGROUP: usize = 4;
/// Maximum simultaneous automatic outbound P2P connections maintained by the peer manager.
pub const MAX_OUTBOUND_PEERS: usize = 8;
/// Maximum `GetAddr` responses served per inbound peer connection (anti-amplification).
pub const MAX_GETADDR_PER_PEER: u8 = 1;
/// Maximum `Addr` frames accepted per peer connection (anti-eclipse churn).
pub const MAX_ADDR_MSGS_PER_PEER: u8 = 4;
/// Maximum total newly ingested endpoints accepted from a single peer connection.
pub const MAX_NEW_ADDRS_PER_PEER: usize = 32;
/// Minimum uptime before a clean disconnect clears reconnect backoff (anti-hot-loop).
const MIN_HEALTHY_SESSION_SECS: u64 = 30;
const BASE_BACKOFF_SECS: u64 = 2;
const MAX_BACKOFF_SECS: u64 = 120;
const MAX_BACKOFF_ENTRIES: usize = 2_048;

/// Built-in default seed endpoints per network.
/// Testnet and Mainnet ship with dedicated, independent Tor v3 bootstrap seeds.
pub const fn default_seed_peers(network: Network) -> &'static [&'static str] {
    match network {
        Network::Devnet => &[],
        Network::Testnet => {
            &["e2pw5n65ukxqtb7r3atjidqywypzmitj6vx47irer7iyex4zzxjiv7qd.onion:18444"]
        }
        Network::Mainnet => {
            &["7ex2kyqgvvbql6a4mvqyx46u6vybfmtlzbzcji4sonb2eiv3ftvklvid.onion:8444"]
        }
    }
}

/// Encode a 32-byte Ed25519 public key into a canonical Tor v3 `<56-base32>.onion` hostname
/// per `rend-spec-v3` (`base32(PUBKEY || SHA3-256(".onion checksum" || PUBKEY || 0x03)[..2] || 0x03)`).
pub fn encode_tor_v3_onion(pubkey: &[u8; 32]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut hasher = Sha3_256::new();
    hasher.update(b".onion checksum");
    hasher.update(pubkey);
    hasher.update([0x03u8]);
    let digest = hasher.finalize();

    let mut raw = [0u8; 35];
    raw[..32].copy_from_slice(pubkey);
    raw[32] = digest[0];
    raw[33] = digest[1];
    raw[34] = 0x03;

    let mut out = String::with_capacity(62);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for byte in raw {
        acc = (acc << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((acc >> bits) & 0x1f) as usize;
            out.push(ALPHABET[idx] as char);
        }
    }
    out.push_str(".onion");
    out
}

/// Verify strict Tor v3 `.onion` hostname format, version byte (`0x03`), and `SHA3-256` checksum.
pub fn is_valid_tor_v3_onion(host: &str) -> bool {
    let Some(label) = host.strip_suffix(".onion") else {
        return false;
    };
    if label.len() != 56 {
        return false;
    }

    let mut raw = [0u8; 35];
    let mut out_idx = 0usize;
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for b in label.bytes() {
        let val = match b {
            b'a'..=b'z' => u32::from(b - b'a'),
            b'2'..=b'7' => u32::from(b - b'2' + 26),
            _ => return false,
        };
        acc = (acc << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            if out_idx >= raw.len() {
                return false;
            }
            raw[out_idx] = ((acc >> bits) & 0xff) as u8;
            out_idx += 1;
        }
    }
    if out_idx != 35 || bits != 0 || raw[34] != 0x03 {
        return false;
    }

    let mut hasher = Sha3_256::new();
    hasher.update(b".onion checksum");
    hasher.update(&raw[..32]);
    hasher.update([0x03u8]);
    let digest = hasher.finalize();
    raw[32] == digest[0] && raw[33] == digest[1]
}

/// Compute canonical `(endpoint_key, is_onion)` from any valid peer target string
/// (stripping any optional `PeerId@` prefix, trailing FQDN dots, and normalizing case/IPv6).
pub fn canonical_endpoint_key(spec: &str) -> Result<String> {
    let parsed = PeerEndpoint::parse_target(spec)?;
    match parsed.endpoint {
        PeerEndpoint::Direct(sock) => {
            if sock.port() == 0 {
                return Err(P2pError::Protocol("peer port must be non-zero".into()));
            }
            if let SocketAddr::V6(v6) = sock
                && v6.scope_id() != 0
            {
                return Err(P2pError::Protocol(
                    "IPv6 scope_id zone identifiers are not permitted".into(),
                ));
            }
            Ok(sock.to_string())
        }
        PeerEndpoint::Hostname { host, port } | PeerEndpoint::Onion { host, port } => {
            if port == 0 {
                return Err(P2pError::Protocol("peer port must be non-zero".into()));
            }
            Ok(format!("{host}:{port}"))
        }
    }
}

/// Validate and canonicalize an untrusted gossiped peer endpoint.
///
/// Security policy (aligned with Bitcoin BIP-155):
/// - Rejects pinned `PeerId@` prefixes (pinning is local operator configuration only).
/// - Rejects arbitrary DNS hostnames (prevents DNS-rebinding SSRF, cloud IMDS SSRF, and passive DNS leaks).
/// - Rejects IPv6 `scope_id` zone identifiers and all non-globally-routable IPv4/IPv6 prefixes.
/// - Validates Tor v3 `.onion` addresses against `rend-spec-v3` version `0x03` + `SHA3-256` checksum.
pub fn canonicalize_gossip_endpoint(spec: &str, allow_local_for_tests: bool) -> Option<String> {
    if spec.is_empty() || spec.len() > MAX_ADDR_STR_LEN {
        return None;
    }
    let parsed = PeerEndpoint::parse_target(spec).ok()?;
    if parsed.pinned_peer_id.is_some() {
        return None;
    }
    match parsed.endpoint {
        PeerEndpoint::Direct(sock) => {
            if sock.port() == 0 {
                return None;
            }
            if let SocketAddr::V6(v6) = sock
                && v6.scope_id() != 0
            {
                return None;
            }
            if allow_local_for_tests || is_globally_routable_ip(sock.ip()) {
                Some(sock.to_string())
            } else {
                None
            }
        }
        PeerEndpoint::Onion { host, port } => {
            if port != 0 && is_valid_tor_v3_onion(&host) {
                Some(format!("{host}:{port}"))
            } else {
                None
            }
        }
        PeerEndpoint::Hostname { .. } => None,
    }
}

/// Boolean convenience wrapper over [`canonicalize_gossip_endpoint`].
pub fn is_valid_gossip_endpoint(spec: &str, allow_local_for_tests: bool) -> bool {
    canonicalize_gossip_endpoint(spec, allow_local_for_tests).is_some()
}

fn is_globally_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => is_public_ipv6(v6),
    }
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    let is_this_network = o[0] == 0;
    let is_cgnat = o[0] == 100 && (64..=127).contains(&o[1]);
    let is_ietf_protocol = o[0] == 192 && o[1] == 0 && o[2] == 0;
    let is_6to4_relay = o[0] == 192 && o[1] == 88 && o[2] == 99;
    let is_benchmark = o[0] == 198 && (o[1] == 18 || o[1] == 19);
    let is_reserved = o[0] >= 240;
    !(is_this_network
        || ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || is_cgnat
        || is_ietf_protocol
        || is_6to4_relay
        || is_benchmark
        || is_reserved)
}

/// Positive allowlist for globally routable IPv6 unicast (`2000::/3`), explicitly carving out
/// Teredo, 6to4, benchmarking, ORCHID/ORCHIDv2, and RFC 3849 / RFC 9637 documentation prefixes.
/// Automatically rejects unspecified, loopback, IPv4-compatible/mapped/translated, NAT64,
/// discard, ULA, link-local, site-local, and multicast ranges.
fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    // Must reside inside IANA Global Unicast block 2000::/3
    if (s[0] & 0xe000) != 0x2000 {
        return false;
    }
    let is_teredo = s[0] == 0x2001 && s[1] == 0x0000;
    let is_benchmark = s[0] == 0x2001 && s[1] == 0x0002 && s[2] == 0x0000;
    let is_orchid = s[0] == 0x2001 && (s[1] & 0xfff0) == 0x0010;
    let is_orchid_v2 = s[0] == 0x2001 && (s[1] & 0xfff0) == 0x0020;
    let is_doc_3849 = s[0] == 0x2001 && s[1] == 0x0db8;
    let is_6to4 = s[0] == 0x2002;
    let is_doc_9637 = s[0] == 0x3fff && (s[1] & 0xf000) == 0x0000;
    !(is_teredo
        || is_benchmark
        || is_orchid
        || is_orchid_v2
        || is_doc_3849
        || is_6to4
        || is_doc_9637)
}

fn netgroup_key(canonical: &str) -> String {
    match PeerEndpoint::parse(canonical) {
        Ok(PeerEndpoint::Direct(SocketAddr::V4(v4))) => {
            let o = v4.ip().octets();
            format!("v4:{}.{}", o[0], o[1])
        }
        Ok(PeerEndpoint::Direct(SocketAddr::V6(v6))) => {
            let s = v6.ip().segments();
            format!("v6:{:x}:{:x}", s[0], s[1])
        }
        Ok(PeerEndpoint::Onion { host, .. }) => {
            let prefix = host.get(..4).unwrap_or(&host);
            format!("onion:{prefix}")
        }
        _ => format!("other:{canonical}"),
    }
}

fn shuffle_in_place<T>(slice: &mut [T]) {
    if slice.len() <= 1 {
        return;
    }
    let mut seed = [0u8; 8];
    let _ = getrandom::getrandom(&mut seed);
    let mut state = u64::from_le_bytes(seed) | 1;
    for i in (1..slice.len()).rev() {
        // SplitMix64 step seeded from OS CSPRNG
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        let j = ((z ^ (z >> 31)) as usize) % (i + 1);
        slice.swap(i, j);
    }
}

/// Eclipse-resistant, canonically keyed P2P address book separating operator `seeds`,
/// verified `tried` peers, netgroup-bucketed unverified `new` peers, active outbound sessions,
/// self-endpoint blocklist, and independent per-peer exponential backoff.
#[derive(Debug, Default)]
pub struct PeerBook {
    /// Canonical endpoint key -> original operator target spec (preserving any `PeerId@` pin).
    seeds: HashMap<String, String>,
    seed_order: Vec<String>,
    /// Verified peers that completed at least one handshake (protected from gossip eviction).
    tried_queue: VecDeque<String>,
    tried_set: HashSet<String>,
    /// Unverified gossiped peers, bucketed by netgroup (`/16` IPv4, `/32` IPv6, `.onion` prefix).
    new_queue: VecDeque<String>,
    new_set: HashSet<String>,
    new_netgroup_counts: HashMap<String, usize>,
    /// Canonical endpoint keys of active or in-flight outbound sessions.
    active_outbound: HashSet<String>,
    in_flight_dials: HashSet<String>,
    /// Independent exponential backoff table (never wiped by `new_queue` FIFO eviction).
    backoff: HashMap<String, (u32, Instant)>,
    /// Known self endpoints (local listen addr, external addr, or detected via `Version.nonce`).
    self_endpoints: HashSet<String>,
    external_addr: Option<String>,
}

impl PeerBook {
    pub fn set_local_addr(&mut self, addr: SocketAddr) {
        self.self_endpoints.insert(addr.to_string());
    }

    pub fn mark_self_endpoint(&mut self, spec: &str) {
        if let Ok(key) = canonical_endpoint_key(spec) {
            self.self_endpoints.insert(key.clone());
            self.remove_from_new(&key);
            self.tried_set.remove(&key);
            self.tried_queue.retain(|k| k != &key);
        }
    }

    pub fn set_external_addr(
        &mut self,
        spec: &str,
        allow_local_for_tests: bool,
        require_onion_only: bool,
    ) -> Result<()> {
        let Some(canonical) = canonicalize_gossip_endpoint(spec, allow_local_for_tests) else {
            return Err(P2pError::Protocol(format!(
                "invalid external peer address '{spec}' (must be a public IP:port or valid Tor v3 .onion:port)"
            )));
        };
        if require_onion_only
            && !allow_local_for_tests
            && !matches!(
                PeerEndpoint::parse(&canonical),
                Ok(PeerEndpoint::Onion { .. })
            )
        {
            return Err(P2pError::Protocol(
                "clearnet --external-addr is forbidden when --tor-proxy is active (use a Tor v3 .onion:port)"
                    .into(),
            ));
        }
        self.self_endpoints.insert(canonical.clone());
        self.external_addr = Some(canonical);
        Ok(())
    }

    pub fn external_addr(&self) -> Option<String> {
        self.external_addr.clone()
    }

    pub fn add_seed(&mut self, spec: &str) -> Result<()> {
        let key = canonical_endpoint_key(spec)?;
        if !self.seeds.contains_key(&key) {
            self.seed_order.push(key.clone());
        }
        self.seeds.insert(key, spec.to_string());
        Ok(())
    }

    /// Resolve a target spec to its canonical key and effective dial spec
    /// (preserving operator `PeerId@` pin if the canonical endpoint is a configured seed).
    pub fn resolve_dial_spec(&self, spec: &str) -> Result<(String, String)> {
        let key = canonical_endpoint_key(spec)?;
        if let Some(seed_spec) = self.seeds.get(&key) {
            Ok((key, seed_spec.clone()))
        } else {
            Ok((key, spec.to_string()))
        }
    }

    /// Ingest gossiped `Addr` entries up to `budget` (and `MAX_ADDR_PER_MSG`) with strict SSRF,
    /// Tor v3 checksum, and per-netgroup anti-eclipse bucketing.
    pub fn ingest_addrs(
        &mut self,
        addrs: &[String],
        allow_local_for_tests: bool,
        budget: usize,
    ) -> usize {
        let mut added = 0usize;
        for raw in addrs.iter().take(MAX_ADDR_PER_MSG) {
            if added >= budget {
                break;
            }
            let Some(canonical) = canonicalize_gossip_endpoint(raw, allow_local_for_tests) else {
                continue;
            };
            if self.self_endpoints.contains(&canonical)
                || self.seeds.contains_key(&canonical)
                || self.tried_set.contains(&canonical)
                || self.new_set.contains(&canonical)
            {
                continue;
            }
            let ng = netgroup_key(&canonical);
            let ng_count = self.new_netgroup_counts.get(&ng).copied().unwrap_or(0);
            if !allow_local_for_tests && ng_count >= MAX_PER_NETGROUP {
                continue;
            }
            if self.new_queue.len() >= MAX_NEW_PEERS
                && let Some(evicted) = self.new_queue.pop_front()
            {
                self.new_set.remove(&evicted);
                let ev_ng = netgroup_key(&evicted);
                if let Some(c) = self.new_netgroup_counts.get_mut(&ev_ng) {
                    *c = c.saturating_sub(1);
                    if *c == 0 {
                        self.new_netgroup_counts.remove(&ev_ng);
                    }
                }
                // Intentionally DO NOT remove `backoff` on FIFO eviction (prevents backoff reset!).
            }
            self.new_queue.push_back(canonical.clone());
            self.new_set.insert(canonical);
            *self.new_netgroup_counts.entry(ng).or_insert(0) += 1;
            added += 1;
        }
        added
    }

    /// Select up to `MAX_ADDR_PER_MSG` shuffled canonical endpoints to advertise in response
    /// to an inbound `GetAddr`. Prefers `external_addr` + verified `tried` peers, falls back to
    /// `new` peers, and NEVER leaks operator-configured `seeds`.
    pub fn select_for_reply(&self, allow_local_for_tests: bool) -> Vec<String> {
        let mut out = Vec::with_capacity(MAX_ADDR_PER_MSG);
        let mut seen = HashSet::new();
        if let Some(ext) = &self.external_addr
            && seen.insert(ext.clone())
        {
            out.push(ext.clone());
        }

        let mut tried: Vec<String> = self.tried_queue.iter().cloned().collect();
        shuffle_in_place(&mut tried);
        let mut fresh: Vec<String> = self.new_queue.iter().cloned().collect();
        shuffle_in_place(&mut fresh);

        for canonical in tried.into_iter().chain(fresh) {
            if out.len() >= MAX_ADDR_PER_MSG {
                break;
            }
            if is_valid_gossip_endpoint(&canonical, allow_local_for_tests)
                && seen.insert(canonical.clone())
            {
                out.push(canonical);
            }
        }
        out
    }

    pub fn known_count(&self) -> usize {
        self.tried_set.len() + self.new_set.len()
    }

    pub fn tried_count(&self) -> usize {
        self.tried_set.len()
    }

    pub fn active_outbound_count(&self) -> usize {
        self.active_outbound.len()
    }

    /// Returns `true` if at least one registered seed (default or operator-added) can be dialed
    /// under the current Tor proxy setting.
    pub fn has_dialable_seed(&self, has_tor_proxy: bool) -> bool {
        self.seeds.values().any(|dial_spec| {
            has_tor_proxy
                || PeerEndpoint::parse_target(dial_spec)
                    .map(|p| !matches!(p.endpoint, PeerEndpoint::Onion { .. }))
                    .unwrap_or(false)
        })
    }

    pub fn try_begin_dial(&mut self, canonical_key: &str) -> bool {
        if self.self_endpoints.contains(canonical_key)
            || self.active_outbound.contains(canonical_key)
            || self.in_flight_dials.contains(canonical_key)
        {
            return false;
        }
        self.in_flight_dials.insert(canonical_key.to_string())
    }

    pub fn mark_dial_succeeded(&mut self, canonical_key: &str, allow_local_for_tests: bool) {
        self.in_flight_dials.remove(canonical_key);
        self.active_outbound.insert(canonical_key.to_string());
        self.backoff.remove(canonical_key);

        // Promote verified non-seed gossip endpoints from `new` into `tried`.
        if !self.seeds.contains_key(canonical_key)
            && !self.self_endpoints.contains(canonical_key)
            && is_valid_gossip_endpoint(canonical_key, allow_local_for_tests)
        {
            self.remove_from_new(canonical_key);
            if !self.tried_set.contains(canonical_key) {
                if self.tried_queue.len() >= MAX_TRIED_PEERS
                    && let Some(evicted) = self.tried_queue.pop_front()
                {
                    self.tried_set.remove(&evicted);
                }
                self.tried_queue.push_back(canonical_key.to_string());
                self.tried_set.insert(canonical_key.to_string());
            }
        }
    }

    pub fn mark_dial_failed(&mut self, canonical_key: &str, now: Instant) {
        self.in_flight_dials.remove(canonical_key);
        let failures = self
            .backoff
            .get(canonical_key)
            .map(|(f, _)| f.saturating_add(1))
            .unwrap_or(1);
        let shift = failures.saturating_sub(1).min(6);
        let delay = (BASE_BACKOFF_SECS << shift).min(MAX_BACKOFF_SECS);
        self.prune_backoff(now);
        self.backoff.insert(
            canonical_key.to_string(),
            (failures, now + Duration::from_secs(delay)),
        );
    }

    pub fn mark_disconnected(&mut self, canonical_key: &str, uptime: Duration, now: Instant) {
        self.active_outbound.remove(canonical_key);
        self.in_flight_dials.remove(canonical_key);
        // Apply base reconnect cooldown when a peer disconnects shortly after handshake (anti-hot-loop).
        if uptime < Duration::from_secs(MIN_HEALTHY_SESSION_SECS) {
            self.prune_backoff(now);
            self.backoff.insert(
                canonical_key.to_string(),
                (1, now + Duration::from_secs(BASE_BACKOFF_SECS)),
            );
        }
    }

    /// Penalize an outbound peer that stalled during IBD (silent after claiming a higher tip in
    /// `Version` or timed out serving `GetBlocks`): demotes non-seed peers out of `tried` and
    /// applies escalating exponential backoff (prevents 2s reconnect mining-halt hot-loops).
    pub fn mark_sync_stalled(&mut self, canonical_key: &str, now: Instant) {
        self.active_outbound.remove(canonical_key);
        self.in_flight_dials.remove(canonical_key);
        if !self.seeds.contains_key(canonical_key) && self.tried_set.remove(canonical_key) {
            self.tried_queue.retain(|k| k != canonical_key);
        }
        let prev_failures = self
            .backoff
            .get(canonical_key)
            .map(|(f, _)| *f)
            .unwrap_or(0);
        // Start sync-stall penalty at >= 32s (shift=4) and double up to MAX_BACKOFF_SECS.
        let failures = prev_failures.max(4).saturating_add(1);
        let shift = failures.saturating_sub(1).min(9);
        let delay = (BASE_BACKOFF_SECS << shift).min(MAX_BACKOFF_SECS);
        self.prune_backoff(now);
        self.backoff.insert(
            canonical_key.to_string(),
            (failures, now + Duration::from_secs(delay)),
        );
    }

    /// Return eligible disconnected seeds + shuffled `tried`/`new` peers whose backoff timer has
    /// expired, bounded by `MAX_OUTBOUND_PEERS`. Skips `.onion` peers when `has_tor_proxy` is false.
    /// Returns `(canonical_key, effective_dial_spec)` pairs (preserving seed `PeerId@` pins).
    pub fn next_dial_candidates(&self, now: Instant, has_tor_proxy: bool) -> Vec<(String, String)> {
        let current = self.active_outbound.len() + self.in_flight_dials.len();
        if current >= MAX_OUTBOUND_PEERS {
            return Vec::new();
        }
        let slots = MAX_OUTBOUND_PEERS - current;
        let mut out = Vec::with_capacity(slots);
        let mut seen = HashSet::new();

        let mut tried: Vec<String> = self.tried_queue.iter().cloned().collect();
        shuffle_in_place(&mut tried);
        let mut fresh: Vec<String> = self.new_queue.iter().cloned().collect();
        shuffle_in_place(&mut fresh);

        let ordered_keys = self.seed_order.iter().cloned().chain(tried).chain(fresh);

        for key in ordered_keys {
            if out.len() >= slots {
                break;
            }
            if !seen.insert(key.clone())
                || self.active_outbound.contains(&key)
                || self.in_flight_dials.contains(&key)
                || self.self_endpoints.contains(&key)
            {
                continue;
            }
            let dial_spec = self.seeds.get(&key).cloned().unwrap_or_else(|| key.clone());
            if !has_tor_proxy
                && let Ok(parsed) = PeerEndpoint::parse_target(&dial_spec)
                && matches!(parsed.endpoint, PeerEndpoint::Onion { .. })
            {
                continue;
            }
            if let Some((_, retry_at)) = self.backoff.get(&key)
                && *retry_at > now
            {
                continue;
            }
            out.push((key, dial_spec));
        }
        out
    }

    fn remove_from_new(&mut self, key: &str) {
        if self.new_set.remove(key) {
            self.new_queue.retain(|k| k != key);
            let ng = netgroup_key(key);
            if let Some(c) = self.new_netgroup_counts.get_mut(&ng) {
                *c = c.saturating_sub(1);
                if *c == 0 {
                    self.new_netgroup_counts.remove(&ng);
                }
            }
        }
    }

    fn prune_backoff(&mut self, now: Instant) {
        if self.backoff.len() >= MAX_BACKOFF_ENTRIES / 2 {
            self.backoff.retain(|_, (_, retry_at)| *retry_at > now);
        }
        if self.backoff.len() >= MAX_BACKOFF_ENTRIES
            && let Some(earliest_key) = self
                .backoff
                .iter()
                .min_by_key(|(_, (_, retry_at))| *retry_at)
                .map(|(k, _)| k.clone())
        {
            self.backoff.remove(&earliest_key);
        }
    }
}

/// RAII guard keeping `PeerBook`'s `in_flight_dials` and `active_outbound` consistent
/// regardless of how an outbound peer session terminates.
pub(crate) struct OutboundSessionGuard {
    peer_book: Arc<Mutex<PeerBook>>,
    canonical_key: String,
    connected_at: Option<Instant>,
    sync_stalled: bool,
}

impl OutboundSessionGuard {
    pub(crate) fn new(peer_book: Arc<Mutex<PeerBook>>, canonical_key: String) -> Self {
        Self {
            peer_book,
            canonical_key,
            connected_at: None,
            sync_stalled: false,
        }
    }

    pub(crate) fn canonical_key(&self) -> &str {
        &self.canonical_key
    }

    pub(crate) fn mark_connected(&mut self, allow_local_for_tests: bool) {
        self.connected_at = Some(Instant::now());
        if let Ok(mut book) = self.peer_book.lock() {
            book.mark_dial_succeeded(&self.canonical_key, allow_local_for_tests);
        }
    }

    pub(crate) fn mark_sync_stalled(&mut self) {
        self.sync_stalled = true;
    }
}

impl Drop for OutboundSessionGuard {
    fn drop(&mut self) {
        let now = Instant::now();
        if let Ok(mut book) = self.peer_book.lock() {
            if self.sync_stalled {
                book.mark_sync_stalled(&self.canonical_key, now);
            } else if let Some(started) = self.connected_at {
                book.mark_disconnected(&self.canonical_key, now.duration_since(started), now);
            } else {
                book.mark_dial_failed(&self.canonical_key, now);
            }
        }
    }
}
