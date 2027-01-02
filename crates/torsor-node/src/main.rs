use std::fs::File;
use std::io::{BufRead, Read};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use clap::{Parser, Subcommand, ValueEnum};
use torsor_consensus::{ChainParams, ChainState};
use torsor_core::QBITS_PER_TORS;
use torsor_crypto::{Address, Network};
use torsor_gateway::{ChallengeConfig, GatewayConfig, serve_gateway};
use torsor_node::{
    LocalNode, LocalWallet, MAX_MINER_THREADS, MinerConfig, NodeError, NodeRpcClient,
    spawn_cpu_miner,
};
use torsor_p2p::{
    P2pConfig, P2pNode, SharedChainEngine, canonical_endpoint_key, is_valid_gossip_endpoint,
};
use zeroize::Zeroizing;

const MAX_STDIN_SECRET_BYTES: u64 = 4_096;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliNetwork {
    Devnet,
    Testnet,
    Mainnet,
}

impl From<CliNetwork> for Network {
    fn from(n: CliNetwork) -> Self {
        match n {
            CliNetwork::Devnet => Network::Devnet,
            CliNetwork::Testnet => Network::Testnet,
            CliNetwork::Mainnet => Network::Mainnet,
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "torsor-cli",
    about = "Torsor native post-quantum node, devnet miner, and encrypted HD wallet"
)]
struct Cli {
    /// Directory storing chain.redb (and default wallet.json)
    #[arg(long, default_value = "./devnet-data")]
    data_dir: PathBuf,

    /// Optional wallet file path (defaults to <data-dir>/wallet.json)
    #[arg(long)]
    wallet: Option<PathBuf>,

    /// Optional running node gateway URL (e.g. http://127.0.0.1:8080) for status, wallet balance/restore --scan, and send
    #[arg(long)]
    node_url: Option<String>,

    /// Allow plaintext HTTP to a non-loopback --node-url (not recommended; prefer SSH/Tor tunnel)
    #[arg(long, default_value_t = false)]
    allow_insecure_remote_http: bool,

    /// Network selector
    #[arg(long, value_enum, default_value_t = CliNetwork::Devnet)]
    network: CliNetwork,

    /// Read wallet passphrase from stdin instead of TORSOR_WALLET_PASS env variable
    #[arg(long, default_value_t = false)]
    passphrase_stdin: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Display current blockchain status (tip height, hash, mempool/pruned state)
    Status,
    /// Wallet operations (encrypted with Argon2id + AES-256-GCM + 24-word SHA3-384 backup)
    Wallet {
        #[command(subcommand)]
        action: WalletAction,
    },
    /// Mine blocks on local devnet paying rewards to fresh single-use wallet addresses
    Mine {
        #[arg(long, default_value_t = 1)]
        blocks: u32,
    },
    /// Build, sign locally, and broadcast a transfer (works offline with --mine/--raw-only or live with --node-url)
    Send {
        #[arg(long)]
        to: String,
        #[arg(long)]
        amount_qbits: u64,
        #[arg(long, default_value_t = 10_000)]
        fee_qbits: u64,
        #[arg(long, default_value_t = false)]
        mine: bool,
        /// Sign and print raw canonical transaction hex without submitting or mining
        #[arg(long, default_value_t = false)]
        raw_only: bool,
    },
    /// Prune raw block & undo payloads older than `keep_recent` blocks
    Prune {
        #[arg(long, default_value_t = 288)]
        keep_recent: u64,
    },
    /// Run full Torsor node with TLS 1.3 X25519MLKEM768 P2P, anti-bot HTTP gateway, and optional portal
    Serve {
        /// P2P TCP listen address (defaults: 127.0.0.1:8444 mainnet, 18444 testnet, 28444 devnet)
        #[arg(long)]
        p2p_listen: Option<SocketAddr>,
        /// HTTP gateway listen address (/api/v1/* + static portal)
        #[arg(long, default_value = "127.0.0.1:8080")]
        http_listen: SocketAddr,
        /// Outbound peer endpoints to connect (ip:port or <v3>.onion:port); repeatable
        #[arg(long)]
        connect: Vec<String>,
        /// Optional local Tor SOCKS5 proxy address (e.g. 127.0.0.1:9050) for .onion peers
        #[arg(long)]
        tor_proxy: Option<SocketAddr>,
        /// Optional static directory for the web explorer/faucet portal
        #[arg(long)]
        portal_dir: Option<PathBuf>,
        /// Enable devnet/testnet Argon2id-protected faucet (always disabled on Mainnet)
        #[arg(long, default_value_t = false)]
        enable_faucet: bool,
        /// Enable loopback-only pool mining RPC (/api/v1/mining/template & /api/v1/mining/submit)
        #[arg(long, default_value_t = false)]
        enable_mining_rpc: bool,
        /// Optional reachable P2P external address (public IP:port or Tor v3 .onion:port) to advertise via Addr
        #[arg(long)]
        external_addr: Option<String>,
        /// Peer discovery / reconnect manager interval in seconds (1..=3600)
        #[arg(long, default_value_t = 15)]
        reconnect_interval_secs: u64,
        /// Optional Torsor Bech32m address enabling continuous background CPU mining
        #[arg(long)]
        mine_to: Option<String>,
        /// Number of CPU mining worker threads when --mine-to is set (1..=64)
        #[arg(long, default_value_t = 1)]
        mine_threads: usize,
    },
}

#[derive(Debug, Subcommand)]
enum WalletAction {
    /// Create a new encrypted HD PQC wallet and display its 24-word paper recovery phrase
    Init {
        /// Suppress printing the 24-word recovery phrase on stdout
        #[arg(long, default_value_t = false)]
        quiet_recovery: bool,
    },
    /// Display the 24-word paper recovery phrase of an existing wallet
    ShowRecovery,
    /// Restore an encrypted HD wallet from a 24-word recovery phrase (read from stdin or --words-file).
    /// Note: --scan discovers currently UNSPENT UTXOs up to fixed scan limits (spent history is not indexed).
    Restore {
        /// Optional regular file containing the 24 recovery words (delete securely after restoring)
        #[arg(long)]
        words_file: Option<PathBuf>,
        /// Scan unspent UTXOs (via --node-url or local chain.redb) before saving wallet.json
        #[arg(long, default_value_t = false)]
        scan: bool,
        /// Fixed number of ML-DSA-65 receive addresses to probe when --scan is enabled (max 10,000)
        #[arg(long, default_value_t = 20)]
        receive_gap: u32,
        /// Fixed number of ML-DSA-65 change addresses to probe when --scan is enabled (max 10,000)
        #[arg(long, default_value_t = 20)]
        change_gap: u32,
        /// Fixed number of SLH-DSA-192s vault addresses to probe when --scan is enabled (max 1,000)
        #[arg(long, default_value_t = 4)]
        vault_gap: u32,
    },
    /// Derive a fresh single-use receiving address (ML-DSA-65 default, or SLH-DSA-192s vault)
    NewAddress {
        #[arg(long, default_value_t = false)]
        vault: bool,
    },
    /// Show spendable and immature balances (works offline or live via --node-url)
    Balance,
}

struct SendArgs<'a> {
    data_dir: &'a Path,
    wallet_path: &'a Path,
    network: Network,
    pass: &'a str,
    rpc: Option<&'a NodeRpcClient>,
    to: &'a str,
    amount_qbits: u64,
    fee_qbits: u64,
    mine: bool,
    raw_only: bool,
}

struct ServeArgs<'a> {
    data_dir: &'a Path,
    network: Network,
    p2p_listen: SocketAddr,
    http_listen: SocketAddr,
    connect: Vec<String>,
    tor_proxy: Option<SocketAddr>,
    portal_dir: Option<PathBuf>,
    enable_faucet: bool,
    enable_mining_rpc: bool,
    external_addr: Option<String>,
    reconnect_interval_secs: u64,
    mine_to: Option<String>,
    mine_threads: usize,
}

fn main() {
    if let Err(err) = run() {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let network: Network = cli.network.into();
    let wallet_path = cli
        .wallet
        .unwrap_or_else(|| cli.data_dir.join("wallet.json"));
    let rpc = match &cli.node_url {
        Some(url) => Some(NodeRpcClient::new(url, cli.allow_insecure_remote_http)?),
        None => None,
    };

    match cli.command {
        Commands::Status => cmd_status(&cli.data_dir, network, rpc.as_ref()),
        Commands::Wallet { action } => cmd_wallet(
            &cli.data_dir,
            &wallet_path,
            network,
            cli.passphrase_stdin,
            rpc.as_ref(),
            action,
        ),
        Commands::Mine { blocks } => {
            reject_node_url(rpc.as_ref(), "mine")?;
            let pass = read_passphrase(cli.passphrase_stdin)?;
            cmd_mine(&cli.data_dir, &wallet_path, network, &pass, blocks)
        }
        Commands::Send {
            to,
            amount_qbits,
            fee_qbits,
            mine,
            raw_only,
        } => {
            let pass = read_passphrase(cli.passphrase_stdin)?;
            cmd_send(SendArgs {
                data_dir: &cli.data_dir,
                wallet_path: &wallet_path,
                network,
                pass: &pass,
                rpc: rpc.as_ref(),
                to: &to,
                amount_qbits,
                fee_qbits,
                mine,
                raw_only,
            })
        }
        Commands::Prune { keep_recent } => {
            reject_node_url(rpc.as_ref(), "prune")?;
            let node = LocalNode::open(&cli.data_dir, network)?;
            let count = node.chain().store().prune_blocks(keep_recent)?;
            println!("pruned {count} historical blocks");
            Ok(())
        }
        Commands::Serve {
            p2p_listen,
            http_listen,
            connect,
            tor_proxy,
            portal_dir,
            enable_faucet,
            enable_mining_rpc,
            external_addr,
            reconnect_interval_secs,
            mine_to,
            mine_threads,
        } => {
            reject_node_url(rpc.as_ref(), "serve")?;
            let effective_p2p_listen = p2p_listen.unwrap_or_else(|| default_p2p_listen(network));
            cmd_serve(ServeArgs {
                data_dir: &cli.data_dir,
                network,
                p2p_listen: effective_p2p_listen,
                http_listen,
                connect,
                tor_proxy,
                portal_dir,
                enable_faucet,
                enable_mining_rpc,
                external_addr,
                reconnect_interval_secs,
                mine_to,
                mine_threads,
            })
        }
    }
}

fn default_p2p_listen(network: Network) -> SocketAddr {
    let port = match network {
        Network::Mainnet => 8_444,
        Network::Testnet => 18_444,
        Network::Devnet => 28_444,
    };
    SocketAddr::from(([127, 0, 0, 1], port))
}

fn reject_node_url(
    rpc: Option<&NodeRpcClient>,
    cmd: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    if rpc.is_some() {
        return Err(format!("`{cmd}` does not use --node-url; omit --node-url").into());
    }
    Ok(())
}

fn run_async<F, T>(fut: F) -> Result<T, Box<dyn std::error::Error>>
where
    F: std::future::Future<Output = Result<T, NodeError>>,
{
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    Ok(rt.block_on(fut)?)
}

fn cmd_serve(args: ServeArgs<'_>) -> Result<(), Box<dyn std::error::Error>> {
    // Validate ALL CLI arguments before opening chain.redb or binding TCP sockets.
    if args.reconnect_interval_secs == 0 || args.reconnect_interval_secs > 3_600 {
        return Err("--reconnect-interval-secs must be between 1 and 3600".into());
    }
    if args.tor_proxy.is_some() && args.reconnect_interval_secs < 5 {
        eprintln!(
            "warning: --reconnect-interval-secs {} is aggressive over Tor; consider >= 15s",
            args.reconnect_interval_secs
        );
    }
    if args.enable_mining_rpc {
        if !args.http_listen.ip().to_canonical().is_loopback() {
            return Err(
                "--enable-mining-rpc requires a loopback --http-listen address (127.0.0.1 or ::1)"
                    .into(),
            );
        }
        if args.enable_faucet || args.portal_dir.is_some() {
            return Err(
                "--enable-mining-rpc must run on a dedicated local pool node (do not combine with --portal-dir or --enable-faucet)"
                    .into(),
            );
        }
    }
    if args.mine_threads == 0 || args.mine_threads > MAX_MINER_THREADS {
        return Err(NodeError::InvalidMinerThreads {
            actual: args.mine_threads,
            max: MAX_MINER_THREADS,
        }
        .into());
    }
    for seed in &args.connect {
        canonical_endpoint_key(seed)?;
    }
    if let Some(ext) = &args.external_addr {
        if !is_valid_gossip_endpoint(ext, false) {
            return Err(format!(
                "invalid --external-addr '{ext}' (must be a globally routable IP:port or valid Tor v3 .onion:port)"
            )
            .into());
        }
        if args.tor_proxy.is_some() && !ext.to_ascii_lowercase().contains(".onion:") {
            return Err(
                "clearnet --external-addr is forbidden when --tor-proxy is set (use a Tor v3 .onion:port)"
                    .into(),
            );
        }
    }
    let mine_target = match &args.mine_to {
        Some(raw) => {
            if let Ok(avail) = std::thread::available_parallelism()
                && args.mine_threads > avail.get()
            {
                eprintln!(
                    "warning: --mine-threads {} exceeds detected CPU cores ({}); consider leaving headroom for P2P/HTTP",
                    args.mine_threads,
                    avail.get()
                );
            }
            let addr = Address::decode(raw)?;
            if addr.network() != args.network {
                return Err(NodeError::NetworkMismatch {
                    expected: args.network,
                    actual: addr.network(),
                }
                .into());
            }
            Some((raw.clone(), addr.script_hash()))
        }
        None => None,
    };

    std::fs::create_dir_all(args.data_dir)?;
    let params = match args.network {
        Network::Mainnet => ChainParams::mainnet(),
        Network::Testnet => ChainParams::testnet(),
        Network::Devnet => ChainParams::devnet(),
    };
    let chain = ChainState::open(args.data_dir.join("chain.redb"), params)?;
    let engine = Arc::new(Mutex::new(SharedChainEngine::new(chain)));

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    rt.block_on(async move {
        let p2p = Arc::new(
            P2pNode::start(
                Arc::clone(&engine),
                P2pConfig {
                    listen_addr: args.p2p_listen,
                    tor_socks5_proxy: args.tor_proxy,
                    allow_future_timestamps_for_tests: false,
                    allow_local_gossip_for_tests: false,
                },
            )
            .await?,
        );
        if let Some(ext) = &args.external_addr {
            p2p.set_external_addr(ext)?;
            println!("Torsor P2P external address configured: {ext}");
        }
        println!(
            "Torsor P2P (TLS 1.3 X25519MLKEM768) listening on {} (peer_id={})",
            p2p.local_addr, p2p.peer_id
        );

        p2p.start_peer_manager(
            args.connect,
            Duration::from_secs(args.reconnect_interval_secs),
        )?;

        let mut miner_handle = match mine_target {
            Some((addr_str, script_hash)) => {
                let handle = spawn_cpu_miner(
                    Arc::clone(&engine),
                    Arc::clone(&p2p),
                    MinerConfig {
                        reward_script_hash: script_hash,
                        threads: args.mine_threads,
                        allow_future_for_tests: false,
                        log_blocks: true,
                    },
                )?;
                println!(
                    "Torsor CPU miner started ({} thread(s)) -> {addr_str}",
                    args.mine_threads
                );
                Some(handle)
            }
            None => None,
        };

        let gw_cfg = GatewayConfig {
            listen_addr: args.http_listen,
            challenge: ChallengeConfig::default(),
            enable_faucet: args.enable_faucet,
            enable_mining_rpc: args.enable_mining_rpc,
            portal_dir: args.portal_dir,
            rate_limit_per_min: 120,
        };
        let (gw_addr, gw_handle) =
            serve_gateway(Arc::clone(&engine), Some(Arc::clone(&p2p)), gw_cfg).await?;
        println!("Torsor HTTP Gateway listening on http://{gw_addr}");
        if args.enable_mining_rpc {
            println!("Torsor Pool Mining RPC enabled (loopback-only): POST /api/v1/mining/{{template,submit}}");
        }
        println!("Press Ctrl+C (or send SIGTERM) to shut down cleanly.");

        wait_for_shutdown_signal().await?;
        if let Some(mut miner) = miner_handle.take() {
            let _ = tokio::task::spawn_blocking(move || miner.shutdown()).await;
        }
        p2p.shutdown();
        gw_handle.abort();
        let _ = gw_handle.await;
        Ok::<(), Box<dyn std::error::Error>>(())
    })
}

async fn wait_for_shutdown_signal() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate())?;
        tokio::select! {
            res = tokio::signal::ctrl_c() => res,
            _ = sigterm.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await
    }
}

fn cmd_status(
    data_dir: &Path,
    network: Network,
    rpc: Option<&NodeRpcClient>,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(client) = rpc {
        let st = run_async(client.status())?;
        println!("network:      {}", st.network);
        println!("tip_height:   {}", st.tip_height);
        println!("tip_hash:     {}", st.tip_hash);
        println!("difficulty:   {}", st.difficulty_bits);
        println!(
            "mempool:      {} tx ({} bytes)",
            st.mempool_txs, st.mempool_bytes
        );
        println!("peers:        {}", st.peer_count);
        println!("syncing:      {}", st.syncing);
        return Ok(());
    }
    let node = LocalNode::open(data_dir, network)?;
    let (tip_hash, tip_height, chainwork) = node.chain().tip_info()?;
    let pruned_below = node.chain().store().pruned_below()?;
    println!("network:      {network:?}");
    println!("tip_height:   {tip_height}");
    println!("tip_hash:     {tip_hash}");
    println!("chainwork:    {:?}", chainwork.0);
    println!("pruned_below: {pruned_below}");
    Ok(())
}

fn cmd_wallet(
    data_dir: &Path,
    wallet_path: &Path,
    network: Network,
    passphrase_stdin: bool,
    rpc: Option<&NodeRpcClient>,
    action: WalletAction,
) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        WalletAction::Init { quiet_recovery } => {
            reject_node_url(rpc, "wallet init")?;
            let pass = read_passphrase(passphrase_stdin)?;
            let w = LocalWallet::create(wallet_path, network, &pass)?;
            println!(
                "Initialized encrypted PQC HD wallet ({network:?}) at {}",
                wallet_path.display()
            );
            if !quiet_recovery {
                let words = w.recovery_phrase();
                println!(
                    "--- TORS-Mnemonic-v1 (24 recovery words — write offline on paper, NEVER share) ---"
                );
                println!("{}", words.as_str());
                println!(
                    "--------------------------------------------------------------------------------"
                );
            }
            Ok(())
        }
        WalletAction::ShowRecovery => {
            reject_node_url(rpc, "wallet show-recovery")?;
            let pass = read_passphrase(passphrase_stdin)?;
            let w = open_matching_wallet(wallet_path, network, &pass)?;
            let words = w.recovery_phrase();
            println!("{}", words.as_str());
            Ok(())
        }
        WalletAction::Restore {
            words_file,
            scan,
            receive_gap,
            change_gap,
            vault_gap,
        } => {
            if !scan {
                reject_node_url(rpc, "wallet restore (without --scan)")?;
            }
            cmd_wallet_restore(
                data_dir,
                wallet_path,
                network,
                passphrase_stdin,
                rpc,
                words_file.as_deref(),
                scan,
                receive_gap,
                change_gap,
                vault_gap,
            )
        }
        WalletAction::NewAddress { vault } => {
            reject_node_url(rpc, "wallet new-address")?;
            let pass = read_passphrase(passphrase_stdin)?;
            let mut w = open_matching_wallet(wallet_path, network, &pass)?;
            let (addr, _) = if vault {
                w.next_vault_address()?
            } else {
                w.next_receive_address()?
            };
            let scheme = if vault {
                "SLH-DSA-SHA2-192s"
            } else {
                "ML-DSA-65"
            };
            println!("{addr} ({scheme})");
            Ok(())
        }
        WalletAction::Balance => {
            let pass = read_passphrase(passphrase_stdin)?;
            let w = open_matching_wallet(wallet_path, network, &pass)?;
            let bal = if let Some(client) = rpc {
                let addrs = w.derived_addresses()?;
                let (_, _, bal) = run_async(client.batch_balance(network, &addrs))?;
                bal
            } else {
                let node = LocalNode::open(data_dir, network)?;
                let (_, height, _) = node.chain().tip_info()?;
                w.balance(
                    node.chain().store(),
                    height,
                    node.chain().params().coinbase_maturity,
                )?
            };
            println!(
                "spendable: {} TORS ({} qbits)",
                format_tors(bal.spendable_qbits),
                bal.spendable_qbits
            );
            println!(
                "immature:  {} TORS ({} qbits)",
                format_tors(bal.immature_qbits),
                bal.immature_qbits
            );
            println!("utxos:     {}", bal.utxo_count);
            Ok(())
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn cmd_wallet_restore(
    data_dir: &Path,
    wallet_path: &Path,
    network: Network,
    passphrase_stdin: bool,
    rpc: Option<&NodeRpcClient>,
    words_file: Option<&Path>,
    scan: bool,
    receive_gap: u32,
    change_gap: u32,
    vault_gap: u32,
) -> Result<(), Box<dyn std::error::Error>> {
    let (pass, phrase) = read_passphrase_and_words(passphrase_stdin, words_file)?;
    // Construct in memory FIRST so failed --scan never leaves a half-restored (0,0,0) wallet.json!
    let mut w = LocalWallet::from_phrase_in_memory(wallet_path, network, &pass, &phrase)?;

    let scan_summary = if scan {
        if let Some(client) = rpc {
            let candidates = w.derived_addresses_up_to(receive_gap, change_gap, vault_gap)?;
            let (tip_h, maturity, utxos) = run_async(client.batch_utxos(network, &candidates))?;
            let (found, bal) = w.sync_indices_in_memory(
                &utxos,
                receive_gap,
                change_gap,
                vault_gap,
                tip_h,
                maturity,
            )?;
            Some(format!(
                "scanned live node (height {tip_h}): discovered {found} UTXO(s), spendable {} TORS, immature {} TORS",
                format_tors(bal.spendable_qbits),
                format_tors(bal.immature_qbits),
            ))
        } else {
            let node = LocalNode::open(data_dir, network)?;
            let (_, height, _) = node.chain().tip_info()?;
            let maturity = node.chain().params().coinbase_maturity;
            let (found, bal) = w.scan_store_once(
                node.chain().store(),
                receive_gap,
                change_gap,
                vault_gap,
                height,
                maturity,
                false,
            )?;
            Some(format!(
                "scanned local chain (height {height}): discovered {found} UTXO(s), spendable {} TORS, immature {} TORS",
                format_tors(bal.spendable_qbits),
                format_tors(bal.immature_qbits),
            ))
        }
    } else {
        None
    };

    w.commit_new()?;
    println!(
        "Restored encrypted PQC HD wallet ({network:?}) at {}",
        wallet_path.display()
    );
    if let Some(line) = scan_summary {
        println!("{line}");
    }
    Ok(())
}

fn cmd_mine(
    data_dir: &Path,
    wallet_path: &Path,
    network: Network,
    pass: &str,
    blocks: u32,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut node = LocalNode::open(data_dir, network)?;
    let mut w = open_matching_wallet(wallet_path, network, pass)?;
    for _ in 0..blocks {
        let (addr, script_hash) = w.next_receive_address()?;
        let (blk, status) = node.mine_one_block(script_hash, None)?;
        println!("mined {} -> {} ({:?})", blk.block_hash(), addr, status);
    }
    Ok(())
}

fn cmd_send(args: SendArgs<'_>) -> Result<(), Box<dyn std::error::Error>> {
    if args.mine && args.raw_only {
        return Err("cannot combine --mine with --raw-only".into());
    }
    let mut w = open_matching_wallet(args.wallet_path, args.network, args.pass)?;
    let recipient = Address::decode(args.to)?;
    if recipient.network() != args.network {
        return Err(NodeError::NetworkMismatch {
            expected: args.network,
            actual: recipient.network(),
        }
        .into());
    }

    if let Some(client) = args.rpc {
        if args.mine {
            return Err(
                "cannot use --mine together with --node-url (mine via node or faucet)".into(),
            );
        }
        let addrs = w.derived_addresses()?;
        let (tip_h, maturity, truncated, utxos) =
            run_async(client.batch_utxos_for_spend(args.network, &addrs))?;
        let next_h = tip_h
            .checked_add(1)
            .ok_or("node tip height overflowed u64")?;
        let tx = match w.build_and_sign_transfer_from_utxos(
            &utxos,
            next_h,
            maturity,
            &recipient,
            args.amount_qbits,
            args.fee_qbits,
        ) {
            Ok(tx) => tx,
            Err(NodeError::InsufficientFunds {
                required,
                available,
            }) if truncated => {
                return Err(format!(
                    "insufficient spendable funds in returned {} UTXOs (required {required} qbits, available {available} qbits; gateway truncated >1000 UTXOs — stop node and use local --data-dir)",
                    utxos.len()
                )
                .into());
            }
            Err(err) => return Err(err.into()),
        };
        if args.raw_only {
            eprintln!("signed offline: txid={}", tx.txid());
            println!("{}", hex::encode(tx.serialize_with_witness()));
            return Ok(());
        }
        let resp = run_async(client.broadcast_tx(&tx))?;
        println!(
            "broadcast to live node: status={} txid={}",
            resp.status,
            if resp.txid.is_empty() {
                tx.txid().to_hex()
            } else {
                resp.txid
            }
        );
        return Ok(());
    }

    let mut node = LocalNode::open(args.data_dir, args.network)?;
    let (_, height, _) = node.chain().tip_info()?;
    let next_h = height.checked_add(1).ok_or("chain height overflowed u64")?;
    let tx = w.build_and_sign_transfer(
        node.chain().store(),
        next_h,
        node.chain().params().coinbase_maturity,
        &recipient,
        args.amount_qbits,
        args.fee_qbits,
    )?;
    if args.raw_only {
        eprintln!("signed offline: txid={}", tx.txid());
        println!("{}", hex::encode(tx.serialize_with_witness()));
        return Ok(());
    }
    let txid = node.submit_tx(tx)?;
    println!("accepted into mempool: txid={txid}");
    if args.mine {
        let (_addr, script_hash) = w.next_receive_address()?;
        let (blk, _) = node.mine_one_block(script_hash, None)?;
        println!("confirmed in block {}", blk.block_hash());
    }
    Ok(())
}

fn open_matching_wallet(
    wallet_path: &Path,
    expected_network: Network,
    pass: &str,
) -> Result<LocalWallet, NodeError> {
    let w = LocalWallet::open(wallet_path, pass)?;
    if w.network() != expected_network {
        return Err(NodeError::NetworkMismatch {
            expected: expected_network,
            actual: w.network(),
        });
    }
    Ok(w)
}

fn format_tors(qbits: u64) -> String {
    let whole = qbits / QBITS_PER_TORS;
    let frac = qbits % QBITS_PER_TORS;
    format!("{whole}.{frac:08}")
}

fn trim_end_newlines_in_place(buf: &mut Zeroizing<String>) {
    while buf.ends_with('\n') || buf.ends_with('\r') {
        buf.pop();
    }
}

fn read_bounded_stdin_string() -> Result<Zeroizing<String>, Box<dyn std::error::Error>> {
    let mut buf = Zeroizing::new(String::new());
    std::io::stdin()
        .take(MAX_STDIN_SECRET_BYTES + 1)
        .read_to_string(&mut buf)?;
    if (buf.len() as u64) > MAX_STDIN_SECRET_BYTES {
        return Err("stdin secret input exceeded 4 KiB safety limit".into());
    }
    Ok(buf)
}

fn read_passphrase(from_stdin: bool) -> Result<Zeroizing<String>, Box<dyn std::error::Error>> {
    if from_stdin {
        let mut buf = read_bounded_stdin_string()?;
        trim_end_newlines_in_place(&mut buf);
        if buf.is_empty() {
            return Err("empty passphrase read from stdin".into());
        }
        return Ok(buf);
    }
    let val = std::env::var("TORSOR_WALLET_PASS").map_err(|_| {
        "provide passphrase via --passphrase-stdin (recommended) or TORSOR_WALLET_PASS env variable"
    })?;
    Ok(Zeroizing::new(val))
}

fn read_words_from_file(path: &Path) -> Result<Zeroizing<String>, Box<dyn std::error::Error>> {
    let file = File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > MAX_STDIN_SECRET_BYTES {
        return Err("words-file must be a regular file <= 4 KiB".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            eprintln!(
                "warning: words-file has group/world permissions; chmod 600 and delete after restore"
            );
        }
    }
    let mut buf = Zeroizing::new(String::new());
    file.take(MAX_STDIN_SECRET_BYTES + 1)
        .read_to_string(&mut buf)?;
    if (buf.len() as u64) > MAX_STDIN_SECRET_BYTES {
        return Err("words-file exceeded 4 KiB safety limit".into());
    }
    trim_end_newlines_in_place(&mut buf);
    if buf.trim().is_empty() {
        return Err("recovery words file is empty".into());
    }
    Ok(buf)
}

fn read_passphrase_and_words(
    passphrase_stdin: bool,
    words_file: Option<&Path>,
) -> Result<(Zeroizing<String>, Zeroizing<String>), Box<dyn std::error::Error>> {
    if let Some(wf) = words_file {
        let pass = read_passphrase(passphrase_stdin)?;
        let words = read_words_from_file(wf)?;
        return Ok((pass, words));
    }

    if passphrase_stdin {
        // Line 1 = new wallet passphrase; remaining bounded stdin (1 or multiple lines) = 24 recovery words
        let stdin = std::io::stdin();
        let mut handle = stdin.lock().take(MAX_STDIN_SECRET_BYTES + 1);
        let mut pass = Zeroizing::new(String::new());
        let n_pass = handle.read_line(&mut pass)?;
        if n_pass == 0 {
            return Err(
                "expected line 1 (passphrase) and line 2 (24 recovery words) on stdin".into(),
            );
        }
        trim_end_newlines_in_place(&mut pass);
        let mut words = Zeroizing::new(String::new());
        handle.read_to_string(&mut words)?;
        if ((n_pass + words.len()) as u64) > MAX_STDIN_SECRET_BYTES {
            return Err("stdin secret input exceeded 4 KiB safety limit".into());
        }
        if pass.is_empty() || words.trim().is_empty() {
            return Err("passphrase and 24 recovery words must both be non-empty".into());
        }
        return Ok((pass, words));
    }

    let pass = read_passphrase(false)?;
    let words = read_bounded_stdin_string()?;
    if words.trim().is_empty() {
        return Err("expected 24 recovery words on stdin".into());
    }
    Ok((pass, words))
}
