use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use argon2::{Algorithm, Argon2, Params, Version};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha3::Sha3_384;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::{GatewayError, Result};

type HmacSha3_384 = Hmac<Sha3_384>;

const CHALLENGE_TTL_SECS: u64 = 120;
const WINDOW_SECS: u64 = 60;
const MAX_USED_SALTS_CACHE: usize = 50_000;
const MAX_RECENT_ISSUANCES: usize = 10_000;
const MAX_RATE_BUCKETS: usize = 10_000;

/// Configuration for the adaptive Argon2id anti-bot Proof-of-Work challenge engine (ADR-0004).
#[derive(Debug, Clone, Copy)]
pub struct ChallengeConfig {
    /// Argon2id memory parameter in KiB (e.g. 4096 KiB = 4 MiB for smooth browser Web Worker UX).
    pub memory_kib: u32,
    /// Argon2id time cost (passes).
    pub iterations: u32,
    /// Baseline required leading zero bits on the 32-byte Argon2id output.
    pub base_leading_zero_bits: u8,
    /// Maximum adaptive difficulty cap (prevents unsolvable challenges).
    pub max_leading_zero_bits: u8,
    /// Requests per 60s window that trigger each +1 bit difficulty escalation.
    pub load_step_requests: usize,
}

impl Default for ChallengeConfig {
    fn default() -> Self {
        Self {
            memory_kib: 4_096,
            iterations: 1,
            base_leading_zero_bits: 3,
            max_leading_zero_bits: 12,
            load_step_requests: 30,
        }
    }
}

/// Stateless HMAC-SHA3-384-authenticated Argon2id PoW challenge issued by `torsor-gateway`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChallengeToken {
    pub scope: String,
    pub salt_hex: String,
    pub memory_kib: u32,
    pub iterations: u32,
    pub leading_zero_bits: u8,
    pub expires_at: u64,
    pub mac_hex: String,
}

/// Verified parameters extracted under lock so Argon2id can run lock-free on `spawn_blocking`.
#[derive(Debug, Clone)]
pub struct ReservedChallenge {
    pub salt_hex: String,
    pub salt: [u8; 16],
    pub memory_kib: u32,
    pub iterations: u32,
    pub leading_zero_bits: u8,
}

/// Manages adaptive difficulty, HMAC-SHA3-384 signing, and O(1) FIFO single-use replay tracking.
/// Fails closed if the active unexpired replay cache reaches `MAX_USED_SALTS_CACHE`.
pub struct ChallengeManager {
    config: ChallengeConfig,
    mac_secret: Zeroizing<[u8; 32]>,
    recent_issuances: VecDeque<u64>,
    used_salts: HashSet<[u8; 16]>,
    used_expiry_queue: VecDeque<(u64, [u8; 16])>,
}

impl ChallengeManager {
    pub fn new(config: ChallengeConfig) -> Result<Self> {
        let mut secret = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(secret.as_mut())
            .map_err(|e| GatewayError::Internal(format!("rng failed: {e}")))?;
        Ok(Self {
            config,
            mac_secret: secret,
            recent_issuances: VecDeque::new(),
            used_salts: HashSet::new(),
            used_expiry_queue: VecDeque::new(),
        })
    }

    /// Current adaptive difficulty (`leading_zero_bits`) given rolling 60-second issuance load.
    pub fn current_difficulty(&mut self, now_unix: u64) -> u8 {
        self.prune_window(now_unix);
        let step = self.config.load_step_requests.max(1);
        let extra = (self.recent_issuances.len() / step).min(16) as u8;
        self.config
            .base_leading_zero_bits
            .saturating_add(extra)
            .min(self.config.max_leading_zero_bits)
    }

    /// Issue a fresh HMAC-authenticated challenge for `scope` (`"faucet"` or `"tx"`).
    pub fn issue(&mut self, scope: &str, now_unix: u64) -> Result<ChallengeToken> {
        if scope != "faucet" && scope != "tx" {
            return Err(GatewayError::BadRequest(format!(
                "unsupported challenge scope '{scope}'"
            )));
        }
        let leading_zero_bits = self.current_difficulty(now_unix);
        if self.recent_issuances.len() >= MAX_RECENT_ISSUANCES {
            self.recent_issuances.pop_front();
        }
        self.recent_issuances.push_back(now_unix);

        let mut salt = [0u8; 16];
        getrandom::getrandom(&mut salt)
            .map_err(|e| GatewayError::Internal(format!("rng failed: {e}")))?;
        let salt_hex = hex::encode(salt);
        let expires_at = now_unix.saturating_add(CHALLENGE_TTL_SECS);
        let mac = self.compute_mac(
            scope,
            &salt,
            self.config.memory_kib,
            self.config.iterations,
            leading_zero_bits,
            expires_at,
        )?;

        Ok(ChallengeToken {
            scope: scope.to_string(),
            salt_hex,
            memory_kib: self.config.memory_kib,
            iterations: self.config.iterations,
            leading_zero_bits,
            expires_at,
            mac_hex: hex::encode(mac),
        })
    }

    /// Fast lock-held pre-verification (microseconds): checks scope, expiry, canonical lowercase
    /// `salt_hex`, constant-time HMAC-SHA3-384, and atomically consumes the salt **before**
    /// Argon2id runs (prevents asymmetric failed-nonce Argon2id DoS and token replay!).
    pub fn pre_verify_and_consume(
        &mut self,
        token: &ChallengeToken,
        expected_scope: &str,
        now_unix: u64,
    ) -> Result<ReservedChallenge> {
        if token.scope != expected_scope {
            return Err(GatewayError::InvalidChallenge(
                "challenge scope mismatch".into(),
            ));
        }
        if now_unix > token.expires_at {
            return Err(GatewayError::ChallengeExpired);
        }

        let salt_bytes = hex::decode(&token.salt_hex)
            .map_err(|_| GatewayError::InvalidChallenge("invalid salt hex".into()))?;
        let salt: [u8; 16] = salt_bytes
            .try_into()
            .map_err(|_| GatewayError::InvalidChallenge("salt must be 16 bytes".into()))?;
        // Enforce canonical lowercase hex so password string `{salt_hex}:{nonce}` cannot vary.
        if token.salt_hex != hex::encode(salt) {
            return Err(GatewayError::InvalidChallenge(
                "salt_hex must be canonical lowercase hex".into(),
            ));
        }

        let provided_mac = hex::decode(&token.mac_hex)
            .map_err(|_| GatewayError::InvalidChallenge("invalid mac hex".into()))?;
        let expected_mac = self.compute_mac(
            &token.scope,
            &salt,
            token.memory_kib,
            token.iterations,
            token.leading_zero_bits,
            token.expires_at,
        )?;
        if provided_mac.len() != expected_mac.len()
            || !bool::from(provided_mac.ct_eq(&expected_mac))
        {
            return Err(GatewayError::InvalidChallenge(
                "invalid challenge MAC".into(),
            ));
        }

        self.prune_expired_salts(now_unix);
        if self.used_salts.contains(&salt) {
            return Err(GatewayError::ChallengeReplayed);
        }
        // Fail closed rather than evicting unexpired salts (prevents replay under flood!).
        if self.used_salts.len() >= MAX_USED_SALTS_CACHE {
            return Err(GatewayError::RateLimited);
        }

        // Consume single-use salt immediately so one MAC token can trigger Argon2id at most ONCE.
        self.used_salts.insert(salt);
        self.used_expiry_queue.push_back((token.expires_at, salt));

        Ok(ReservedChallenge {
            salt_hex: token.salt_hex.clone(),
            salt,
            memory_kib: token.memory_kib,
            iterations: token.iterations,
            leading_zero_bits: token.leading_zero_bits,
        })
    }

    /// Synchronous convenience combining `pre_verify_and_consume` + Argon2id verification (for unit tests).
    pub fn verify_and_consume(
        &mut self,
        token: &ChallengeToken,
        nonce: u64,
        expected_scope: &str,
        now_unix: u64,
    ) -> Result<()> {
        let reserved = self.pre_verify_and_consume(token, expected_scope, now_unix)?;
        verify_reserved_argon2id(&reserved, nonce)
    }

    fn compute_mac(
        &self,
        scope: &str,
        salt: &[u8; 16],
        memory_kib: u32,
        iterations: u32,
        leading_zero_bits: u8,
        expires_at: u64,
    ) -> Result<[u8; 48]> {
        let mut mac = HmacSha3_384::new_from_slice(self.mac_secret.as_ref())
            .map_err(|_| GatewayError::Internal("hmac init failed".into()))?;
        mac.update(b"TORS-POW-v1");
        mac.update(&(scope.len() as u16).to_le_bytes());
        mac.update(scope.as_bytes());
        mac.update(salt);
        mac.update(&memory_kib.to_le_bytes());
        mac.update(&iterations.to_le_bytes());
        mac.update(&[leading_zero_bits]);
        mac.update(&expires_at.to_le_bytes());
        let bytes = mac.finalize().into_bytes();
        let mut out = [0u8; 48];
        out.copy_from_slice(&bytes);
        Ok(out)
    }

    fn prune_window(&mut self, now_unix: u64) {
        let cutoff = now_unix.saturating_sub(WINDOW_SECS);
        while let Some(&front) = self.recent_issuances.front() {
            if front < cutoff {
                self.recent_issuances.pop_front();
            } else {
                break;
            }
        }
    }

    /// O(1) amortized FIFO expiry pruning (monotonic TTL because all challenges share CHALLENGE_TTL_SECS).
    fn prune_expired_salts(&mut self, now_unix: u64) {
        while let Some(&(exp, salt)) = self.used_expiry_queue.front() {
            if exp < now_unix {
                self.used_expiry_queue.pop_front();
                self.used_salts.remove(&salt);
            } else {
                break;
            }
        }
    }
}

/// Lock-free Argon2id PoW verification intended to run inside `tokio::task::spawn_blocking`.
pub fn verify_reserved_argon2id(reserved: &ReservedChallenge, nonce: u64) -> Result<()> {
    let digest = compute_argon2id_digest(
        &reserved.salt_hex,
        &reserved.salt,
        nonce,
        reserved.memory_kib,
        reserved.iterations,
    )?;
    if count_leading_zero_bits(&digest) < reserved.leading_zero_bits {
        return Err(GatewayError::InvalidChallenge(
            "Argon2id solution does not meet leading-zero target".into(),
        ));
    }
    Ok(())
}

/// Default safety cap on client-side Argon2id solver attempts (`1,048,576`).
pub const DEFAULT_MAX_SOLVE_ATTEMPTS: u64 = 1 << 20;

/// Solve an Argon2id challenge deterministically with safe client-side parameter & attempt bounds
/// (prevents a malicious remote gateway from forcing multi-GiB OOM or an infinite CPU loop).
pub fn solve_challenge_bounded(token: &ChallengeToken, max_attempts: u64) -> Result<u64> {
    if token.memory_kib < 64 || token.memory_kib > 65_536 {
        return Err(GatewayError::InvalidChallenge(
            "challenge memory_kib outside safe client bounds (64..=65536)".into(),
        ));
    }
    if token.iterations == 0 || token.iterations > 10 {
        return Err(GatewayError::InvalidChallenge(
            "challenge iterations outside safe client bounds (1..=10)".into(),
        ));
    }
    if token.leading_zero_bits > 20 {
        return Err(GatewayError::InvalidChallenge(
            "challenge leading_zero_bits exceeds safe client bound (20)".into(),
        ));
    }
    if token.salt_hex.len() != 32
        || !token
            .salt_hex
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(GatewayError::InvalidChallenge(
            "invalid canonical lowercase 32-hex salt".into(),
        ));
    }
    let salt_bytes = hex::decode(&token.salt_hex)
        .map_err(|_| GatewayError::InvalidChallenge("invalid salt hex".into()))?;
    let salt: [u8; 16] = salt_bytes
        .try_into()
        .map_err(|_| GatewayError::InvalidChallenge("salt must be 16 bytes".into()))?;

    for nonce in 0..max_attempts {
        let digest = compute_argon2id_digest(
            &token.salt_hex,
            &salt,
            nonce,
            token.memory_kib,
            token.iterations,
        )?;
        if count_leading_zero_bits(&digest) >= token.leading_zero_bits {
            return Ok(nonce);
        }
    }
    Err(GatewayError::InvalidChallenge(format!(
        "exceeded max Argon2id solve attempts ({max_attempts})"
    )))
}

/// Solve an Argon2id challenge deterministically (matches browser `@noble/hashes/esm/argon2.js`).
pub fn solve_challenge(token: &ChallengeToken) -> Result<u64> {
    solve_challenge_bounded(token, DEFAULT_MAX_SOLVE_ATTEMPTS)
}

/// Compute 32-byte RFC 9106 Argon2id (`p=1`, `v=0x13`) digest over `"{salt_hex}:{nonce}"`.
pub fn compute_argon2id_digest(
    salt_hex: &str,
    salt: &[u8; 16],
    nonce: u64,
    memory_kib: u32,
    iterations: u32,
) -> Result<[u8; 32]> {
    let params = Params::new(memory_kib, iterations, 1, Some(32))
        .map_err(|_| GatewayError::InvalidChallenge("invalid Argon2id params".into()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let password = format!("{salt_hex}:{nonce}");
    let mut out = [0u8; 32];
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut out)
        .map_err(|_| GatewayError::InvalidChallenge("Argon2id computation failed".into()))?;
    Ok(out)
}

pub fn count_leading_zero_bits(bytes: &[u8]) -> u8 {
    let mut total: u8 = 0;
    for &b in bytes {
        let lz = b.leading_zeros() as u8;
        total = total.saturating_add(lz);
        if b != 0 {
            break;
        }
    }
    total
}

/// Normalize client IP for rate limiting: exact IPv4, or `/64` prefix for IPv6 (prevents subnet bypass).
pub fn normalize_client_ip(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            format!(
                "{:x}:{:x}:{:x}:{:x}::/64",
                segs[0], segs[1], segs[2], segs[3]
            )
        }
    }
}

/// Bounded sliding-window rate limiter with FIFO eviction (never wipes all buckets globally!).
pub struct RateLimiter {
    max_per_window: usize,
    window_secs: u64,
    buckets: HashMap<String, VecDeque<u64>>,
    insertion_order: VecDeque<String>,
}

impl RateLimiter {
    pub fn new(max_per_window: usize, window_secs: u64) -> Self {
        Self {
            max_per_window,
            window_secs,
            buckets: HashMap::new(),
            insertion_order: VecDeque::new(),
        }
    }

    pub fn check_and_record(&mut self, ip: IpAddr, now_unix: u64) -> Result<()> {
        let key = normalize_client_ip(ip);
        let cutoff = now_unix.saturating_sub(self.window_secs);

        if !self.buckets.contains_key(&key) {
            // Evict oldest buckets incrementally instead of wiping all clients.
            while self.buckets.len() >= MAX_RATE_BUCKETS {
                if let Some(oldest_key) = self.insertion_order.pop_front() {
                    self.buckets.remove(&oldest_key);
                } else {
                    break;
                }
            }
            self.insertion_order.push_back(key.clone());
        }

        let q = self.buckets.entry(key).or_default();
        while let Some(&front) = q.front() {
            if front < cutoff {
                q.pop_front();
            } else {
                break;
            }
        }
        if q.len() >= self.max_per_window {
            return Err(GatewayError::RateLimited);
        }
        q.push_back(now_unix);
        Ok(())
    }
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_767_000_000)
}
