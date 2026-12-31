# Torsor Testnet — Turnkey Deployment Guide

This directory contains everything needed to run a hardened **Torsor Testnet** node (P2P over TLS 1.3 `X25519MLKEM768`, eclipse-resistant `GetAddr`/`Addr` discovery, auto-reconnect, built-in multi-thread CPU miner, Tor v3 Onion Service, and optional HTTPS gateway) without exposing your personal machine or IP address.

---

## 1. Join the Public Testnet in 60 Seconds (Local Machine or VPS)

### Step A — Verify archive integrity and build `torsor-cli`
```bash
# Verify the published SHA-256 checksum first:
sha256sum torsor-source-clean.tar.gz

tar -xzf torsor-source-clean.tar.gz && cd torsor-src
cargo build --release --locked --bin torsor-cli
```

### Step B — Create an offline Testnet wallet and save your 24 recovery words
```bash
umask 0077
./target/release/torsor-cli --network testnet --wallet ./testnet-wallet.json --passphrase-stdin wallet init
# Write down the 24 TORS-Mnemonic-v1 words offline on paper, then derive a receiving address:
./target/release/torsor-cli --network testnet --wallet ./testnet-wallet.json --passphrase-stdin wallet new-address
# -> ttors1q... (ML-DSA-65, 90 chars)
```

### Step C — Start your Testnet node (with optional CPU mining)
The built-in Testnet Tor v3 seed (`e2pw5n65ukxqtb7r3atjidqywypzmitj6vx47irer7iyex4zzxjiv7qd.onion:18444`) is dialed automatically whenever `--tor-proxy` is set; you may also pass extra `--connect` peers:

```bash
umask 0077
./target/release/torsor-cli \
  --network testnet \
  --data-dir ./testnet-data \
  serve \
  --p2p-listen 127.0.0.1:18444 \
  --http-listen 127.0.0.1:8080 \
  --portal-dir ./apps/web-portal \
  --tor-proxy 127.0.0.1:9050 \
  --mine-to ttors1... \
  --mine-threads 2
```

- **Eclipse-resistant auto-discovery**: once connected to a seed, the node exchanges `GetAddr`/`Addr` (SSRF-filtered IPv4/IPv6 + `rend-spec-v3` Tor v3 checksum verification + netgroup-bucketed `tried`/`new` tables) and maintains up to 8 outbound connections with exponential backoff (`2s -> 120s`).
- **Continuous CPU mining**: `--mine-to ttors1... --mine-threads N` (`1..=64`) hashes double `SHA3-384`, preempts stale templates lock-free via `tip_generation`, and relays found blocks as **Compact Blocks**.
- **Live wallet without stopping the node**: query balances or send TORS from a second terminal using `--node-url http://127.0.0.1:8080`.

---

## 2. Deploy a Hardened Community Seed on Linux VPS (Debian / Ubuntu)

### Operational security & role isolation
- Use a dedicated SSH Ed25519 key (`ssh-keygen -t ed25519 -C ""`), disable password and root SSH logins (`PasswordAuthentication no`, `PermitRootLogin no`), and rate-limit or protect SSH (`ufw limit 22/tcp` + `fail2ban`).
- **Never place** a `wallet.json` file or 24-word recovery phrase on a VPS: pass only an offline-derived public `ttors1...` address to `--mine-to`.
- **Keep roles isolated**: do **not** co-locate a public clearnet HTTPS faucet (`--enable-faucet`) on the same VPS as a private `.onion` P2P seed (timing correlation between faucet blocks and clearnet requests could link the VPS IP to the `.onion` seed). The faucet is **disabled by default** in `testnet.env.example` and bounded to `250,000` lock-free PoW hashes (`HTTP 503` if ASERT difficulty rises).

### System installation
```bash
# 1. Create an unprivileged system user and install the binary + allowlisted portal assets
sudo useradd --system --home-dir /var/lib/torsor-testnet --shell /usr/sbin/nologin torsor
sudo install -m 0755 ./target/release/torsor-cli /usr/local/bin/torsor-cli
sudo mkdir -p /opt/torsor/apps/web-portal/lib/noble-hashes /etc/torsor
sudo cp ./apps/web-portal/{index.html,styles.css,app.js,argon2.worker.js} /opt/torsor/apps/web-portal/
sudo cp ./apps/web-portal/lib/noble-hashes/{argon2.js,blake2.js,_blake.js,_md.js,_u64.js,utils.js,crypto.js,LICENSE} \
  /opt/torsor/apps/web-portal/lib/noble-hashes/

# 2. Install and configure Tor v3 (P2P Onion Service on 127.0.0.1:18444)
sudo apt-get update && sudo apt-get install -y tor ufw
# Ensure /etc/tor/torrc includes torrc.d (or copy the config directly into /etc/tor/torrc)
sudo cp ./deploy/testnet/torrc.example /etc/tor/torrc.d/torsor-testnet.conf
sudo -u debian-tor tor --verify-config
sudo systemctl enable --now tor && sudo systemctl restart tor
for i in $(seq 1 15); do
  [ -f /var/lib/tor/torsor-testnet-p2p/hostname ] && break
  sleep 1
done
sudo cat /var/lib/tor/torsor-testnet-p2p/hostname
# -> record your <56-char>.onion address (and back up hs_ed25519_secret_key encrypted offline)

# 3. Configure /etc/torsor/testnet.env (mandatory — service fails closed if missing)
sudo cp ./deploy/testnet/testnet.env.example /etc/torsor/testnet.env
sudo chown root:torsor /etc/torsor/testnet.env
sudo chmod 0640 /etc/torsor/testnet.env
# Edit /etc/torsor/testnet.env to set --external-addr <your-v3-address>.onion:18444

# 4. Enable the hardened systemd service (handles SIGTERM cleanly)
sudo cp ./deploy/testnet/torsor-testnet.service /etc/systemd/system/torsor-testnet.service
sudo systemctl daemon-reload
sudo systemctl enable --now torsor-testnet
sudo systemd-analyze security torsor-testnet.service
sudo journalctl -u torsor-testnet -f
```

### Optional Tor-only BPF loopback jail (recommended for private `.onion` seeds)
To make it physically impossible for `torsor-cli` to emit any clearnet packet at the Linux kernel cgroup level, add `/etc/systemd/system/torsor-testnet.service.d/10-hardening.conf`:

```ini
[Service]
IPAddressDeny=any
IPAddressAllow=localhost
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources @mount @module @reboot @swap @clock @raw-io @debug @cpu-emulation @obsolete
DevicePolicy=closed
RestrictRealtime=true
```

### Minimal firewall (`ufw`)
```bash
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw limit 22/tcp       # Rate-limited key-only SSH
# Open 80/443 ONLY on a dedicated public explorer node (never on a private Tor-only seed)
# NEVER expose 8080/tcp, 9050/tcp, or 18444/tcp on a Tor-only seed
sudo ufw enable
sudo systemctl enable --now ufw
```

### Optional Public HTTPS Reverse Proxy
- **Nginx (recommended)**: adapt `deploy/testnet/nginx-torsor-gateway.conf` (TLS 1.3 only, `access_log off`, `error_log /dev/null`, `64k` default body cap with `1m` exclusively on `/api/v1/tx`, strict `limit_req_zone` on `/api/v1/challenge`, `/api/v1/faucet`, `/api/v1/tx`, `/api/v1/utxos/batch`, and `/api/v1/address/.../utxos`, explicit `403` on `/api/v1/mining`).
- **Caddy (read-only explorer only)**: adapt `deploy/testnet/Caddyfile.example` (do not enable a public faucet behind stock Caddy without per-IP rate limiting).
- **Tor-only portal (zero domain name)**: uncomment the second `HiddenServiceDir` block in `torrc.example` to serve the explorer directly over `.onion`.

---

## 3. Hardware Benchmark Calibration (`bench_pqc`)

Help verify `SIGOP_COST_SLHDSA192S = 40` (`docs/adr/0001-pqc-nist-level3.md`) on diverse non-SHA-NI x86_64, ARM, and RISC-V CPUs prior to Mainnet freeze:

```bash
cargo run --release --locked --example bench_pqc -p torsor-crypto
```
