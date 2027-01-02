(() => {
  "use strict";

  const I18N = {
    en: {
      page_title: "Mine Torsor (TORS) — Post-Quantum PoW Testnet Guide",
      skip_link: "Skip to main content",
      nav_repo: "Source code",
      nav_release: "v0.1.2-testnet",
      nav_pool: "Pool RPC",
      hero_status: "Mainnet Fair Launch: 2027-01-04 18:00 UTC (0% premine) — Testnet live now",
      hero_title: "Mine a post-quantum Bitcoin-style chain from your CPU",
      hero_lead:
        "Torsor (TORS) is an open-source Proof-of-Work UTXO blockchain written from scratch in Rust around NIST Category 3 post-quantum cryptography: double SHA3-384, ML-DSA-65, SLH-DSA-192s vaults, and TLS 1.3 X25519MLKEM768 over Tor v3.",
      switcher_caption: "Choose your level:",
      tab_noobs_title: "Beginners (Noobs)",
      tab_noobs_sub: "Plain explanation and 5-step CPU setup",
      tab_expert_title: "Experts & Operators",
      tab_expert_sub: "Consensus specs, benchmarks, Pool RPC, VPS",
      facts_title: "Testnet coordinates",
      fact_seed: "Built-in Tor v3 Seed (auto-dialed)",
      fact_sha: "v0.1.2-testnet source archive SHA-256",
      fact_supply: "Monetary rules",
      fact_supply_val: "21,000,000 TORS cap, 50 TORS/block, 100-block maturity, 0% premine",
      fact_mainnet_seed: "Mainnet Tor v3 Seed (launches 2027-01-04 18:00 UTC)",
      fact_notice: "Fair Launch schedule",
      fact_notice_val:
        "Testnet coins (ttors1...) have zero value. Mainnet Fair Launch: 2027-01-04 18:00 UTC (final Genesis anchored to a live Bitcoin block at 17:50 UTC in v1.0.0).",
      btn_copy: "Copy",
      btn_copied: "Copied",
      announce_copied: "Copied to clipboard.",
      announce_lang: "Language switched to English.",
      noob_why_title: "What is Torsor in plain language?",
      noob_why_p1:
        "Most cryptocurrencies today, including Bitcoin, protect wallets with 1980s–90s math that a future large-scale quantum computer could break. Rather than patching an old network, Torsor starts fresh with the new NIST-standardized post-quantum locks everywhere—from your wallet keys to the encrypted connections between nodes.",
      noob_card1_t: "Everyday lock (ML-DSA-65)",
      noob_card1_p:
        "Fast post-quantum signatures for regular spending and mining payouts. Every address begins with ttors1 on Testnet (tors1 on Mainnet).",
      noob_card2_t: "Cold-storage vault (SLH-DSA-192s)",
      noob_card2_p:
        "A separate hash-based lock built on different math. Even if lattice cryptography ever weakened decades from now, vault savings stay safe.",
      noob_card3_t: "No special hardware needed",
      noob_card3_p:
        "Any Linux or macOS computer can mine on Testnet in 5 minutes using its regular CPU, with zero cost and zero financial risk.",
      noob_step1_title: "Step 1: Install Rust and Tor",
      noob_step1_intro:
        "Because the public Testnet seed runs over Tor v3 to protect node privacy, you need two free tools installed once: Rust (to compile the program from public source) and Tor (to reach the seed).",
      os_torbrowser: "Tor Browser shortcut",
      os_mac_desc: "Open the Terminal app and run these commands (installs Rust and starts Tor on port 9050):",
      os_linux_desc: "Install Git, C build tools, Tor (port 9050), and Rust:",
      os_tb_desc:
        "Do not want to install a background Tor daemon? Open Tor Browser and keep it running while mining. Tor Browser provides a local SOCKS5 proxy on port 9150 instead of 9050—the mining command below updates automatically when this tab is selected.",
      os_tb_label: "Install Rust only (keep Tor Browser open)",
      noob_step2_title: "Step 2: Download and compile torsor-cli",
      noob_step2_desc:
        "Clone the public repository and compile the release binary. The first build takes 1 to 3 minutes while Rust compiles every cryptographic library from source.",
      noob_precompiled_note:
        "On Linux (x86_64 or aarch64), you can also download pre-compiled binaries + SHA256SUMS.txt directly from the v0.1.2-testnet GitHub Release.",
      noob_step3_title: "Step 3: Create your encrypted wallet and receiving address",
      noob_step3_desc:
        "Replace ChooseATestPassword with your own password. The first command creates an encrypted local wallet file and prints 24 recovery words; the second prints your public ttors1... payout address.",
      noob_vault_note:
        "Want a hash-based cold-storage vault address (SLH-DSA-192s)? Append --vault to the wallet new-address command.",
      noob_step4_title: "Step 4: Start your node and mine blocks",
      noob_step4_desc:
        "Paste your ttors1... address below to build your exact command locally (nothing leaves your browser). Your node automatically dials the built-in Tor v3 seed.",
      builder_addr_label: "Your ttors1... payout address",
      builder_addr_hint: "90-character Testnet address printed in Step 3",
      builder_threads_label: "CPU threads",
      builder_threads_hint: "1 = quiet, 2–4 = faster",
      builder_port_label: "Tor SOCKS5 port",
      builder_port_hint: "9050 daemon / 9150 Tor Browser",
      noob_mine_label: "Start node + CPU miner",
      noob_stop_note:
        "Leave this terminal open while mining. Press Ctrl + C at any time to stop cleanly without losing blocks or wallet data.",
      noob_step5_title: "Step 5: Watch your blocks and check your balance",
      noob_watch_1:
        "Open http://127.0.0.1:8080 in your browser to see live block height, P2P ML-KEM peer count, and paste your ttors1... address into the UTXO inspector.",
      noob_watch_2:
        "Wait 10 to 20 seconds for the first Tor v3 circuit: peer count moves from 0 to 1 or more and mined blocks sync across the network.",
      noob_watch_3: "Check your wallet balance from a second terminal (inside the torsor folder) without stopping the miner:",
      noob_maturity_note:
        "Just like Bitcoin, each mined block reward (50 TORS) stays immature for 100 subsequent blocks before becoming spendable.",
      faq_title: "Troubleshooting & beginner FAQ",
      faq1_q: "Peer count stays at 0—what should I check?",
      faq1_a:
        "Wait 20–30 seconds for the first Tor v3 onion circuit to establish. If it stays at 0, verify Tor is running (brew services list on macOS, systemctl status tor on Linux), or open Tor Browser and switch the proxy port from 9050 to 9150.",
      faq2_q: "My balance shows immature coins and 0 spendable",
      faq2_a:
        "This is expected consensus behavior. Coinbase rewards require 100 confirmation blocks on top of your mined block before they unlock for spending.",
      faq3_q: "Build fails with missing cmake or C compiler errors",
      faq3_a:
        "On Ubuntu/Debian run: sudo apt install -y build-essential cmake pkg-config. On macOS install Command Line Tools with: xcode-select --install.",
      faq4_q: "How do I check my balance if I mined more than 1,000 blocks?",
      faq4_a:
        "Live wallet balance --node-url http://127.0.0.1:8080 computes exact untruncated totals in O(1) memory even past 1,000 mined blocks. For full offline UTXO inspection or recovery scans over 1,000+ UTXOs, stop the miner with Ctrl + C and pass --data-dir ./testnet-data instead of --node-url.",
      faq5_q: "How do I recover my wallet if I lose the JSON file?",
      faq5_a:
        "Save your 24 recovery words into a temporary file (chmod 600 words.txt), run torsor-cli --network testnet --wallet ./restored.json --node-url http://127.0.0.1:8080 --passphrase-stdin wallet restore --words-file ./words.txt --scan, then securely delete words.txt.",
      exp_fast_title: "Fast-path build, solo mining & benchmark",
      exp_fast_desc:
        "All workspace crates compile deterministically with --locked. The built-in Testnet Tor v3 seed is dialed automatically by default_seed_peers(Network::Testnet) whenever --tor-proxy is set; pass repeatable --connect flags for additional clearnet or onion peers.",
      exp_spec_title: "Consensus & cryptographic parameters",
      spec_caption: "Torsor homogeneous NIST Category 3 protocol specification",
      col_param: "Parameter",
      col_spec: "Specification",
      col_notes: "Consensus / DoS notes",
      spec_pow_n:
        "Full 384-bit target, zero truncation, 168-byte header (LE 8-byte nonce at bytes 160..168). GPU/ASIC-friendly per ADR-0002.",
      spec_daa_n: "Per-block adjustment, 600s target spacing, 2-day half-life, lossless fixed-point arithmetic.",
      spec_sup_n:
        "1 TORS = 10^8 qbits, 50 TORS initial reward, 210,000-block halving, 100-block coinbase maturity, 0% premine.",
      spec_ml_n: "pk = 1,952 B, sig = 3,309 B, sigop cost = 1. Network + sighash domain context TORS:<net>:<sighash>.",
      spec_slh_n: "pk = 48 B, sig = 16,224 B, sigop cost = 40. Stateless hash-based hedge against future lattice breaks.",
      spec_cap_n: "Max 100 SLH-DSA spends/block, enforced statically before UTXO lookup or signature verification.",
      spec_addr_n:
        "tors1... (89 chars), ttors1... / dtors1... (90 chars, all <= 90 BIP-350 bound). Pubkey revealed only at spend time.",
      spec_p2p_n:
        "FIPS 203 hybrid mandatory (classical downgrade rejected), Compact Blocks, netgroup-bucketed GetAddr/Addr, Tor v3 SOCKS5.",
      exp_bench_title: "Measured release benchmarks (single-thread)",
      exp_bench_desc:
        "Run cargo run --release --example bench_pqc -p torsor-crypto and report non-SHA-NI x86_64 or RISC-V timings on GitHub Issues before Mainnet consensus freeze.",
      bench_caption: "Single-thread --release verification and hashing benchmarks",
      col_prim: "Primitive",
      bench_wc: "Worst-case 100-vault block",
      exp_pool_title: "Pool Mining RPC (Stratum integration)",
      exp_pool_desc:
        "Pool operators can enable loopback-only block template and submission endpoints via --enable-mining-rpc. The node refuses to start if combined with non-loopback --http-listen, --portal-dir, or --enable-faucet, and rejects requests carrying proxy headers (X-Forwarded-*, Via, Forwarded).",
      exp_pool_note:
        "Important for Stratum coinbase builders: Torsor's witness_root commits to the actual coinbase wtxid (NOT a zeroed 48-byte placeholder). Full JSON schema:",
      exp_vps_title: "Hardened community seed (Linux + Tor v3 + BPF loopback jail)",
      exp_vps_desc:
        "Turnkey systemd, Tor v3 Equi-X PoW, Nginx TLS 1.3, and Caddy templates ship in deploy/testnet/. Never store wallet files or 24-word mnemonics on a VPS—pass only a public ttors1... address derived offline if enabling mining. For Tor-only seeds, lock the process at the kernel cgroup level so clearnet packets are physically blocked:",
      footer_copy:
        "Torsor (TORS) — Open-source NIST Category 3 post-quantum UTXO protocol. Zero analytics, zero cookies, zero external CDNs.",
      footer_tests: "Test history",
      footer_deploy: "Deploy kit",
    },
    fr: {
      page_title: "Miner Torsor (TORS) — Guide Testnet Post-Quantique",
      skip_link: "Aller au contenu principal",
      nav_repo: "Code source",
      nav_release: "v0.1.2-testnet",
      nav_pool: "RPC Pool",
      hero_status: "Lancement Mainnet : 4 janv. 2027 à 18h00 UTC (0 % pré-minage) — Testnet actif",
      hero_title: "Minez une blockchain post-quantique façon Bitcoin depuis votre CPU",
      hero_lead:
        "Torsor (TORS) est une blockchain UTXO Proof-of-Work libre écrite de zéro en Rust autour de la cryptographie post-quantique NIST Catégorie 3 : double SHA3-384, ML-DSA-65, coffres-forts SLH-DSA-192s et TLS 1.3 X25519MLKEM768 sur Tor v3.",
      switcher_caption: "Choisissez votre niveau :",
      tab_noobs_title: "Débutants (Noobs)",
      tab_noobs_sub: "Explication simple et minage CPU en 5 étapes",
      tab_expert_title: "Experts & Opérateurs",
      tab_expert_sub: "Specs consensus, benchmarks, Pool RPC, VPS",
      facts_title: "Coordonnées du Testnet",
      fact_seed: "Seed Tor v3 intégré (connexion auto)",
      fact_sha: "SHA-256 de l'archive source v0.1.2-testnet",
      fact_supply: "Règles monétaires",
      fact_supply_val: "21 000 000 TORS max, 50 TORS/bloc, maturité 100 blocs, 0 % pré-minage",
      fact_mainnet_seed: "Seed Tor v3 Mainnet (lancement 4 janv. 2027 18h00 UTC)",
      fact_notice: "Calendrier Fair Launch",
      fact_notice_val:
        "Les pièces Testnet (ttors1...) n'ont aucune valeur financière. Fair Launch Mainnet : 4 janv. 2027 à 18h00 UTC (Genesis final ancré sur un bloc Bitcoin en direct à 17h50 UTC dans v1.0.0).",
      btn_copy: "Copier",
      btn_copied: "Copié",
      announce_copied: "Copié dans le presse-papiers.",
      announce_lang: "Langue basculée en français.",
      noob_why_title: "C'est quoi Torsor sans jargon ?",
      noob_why_p1:
        "La plupart des cryptomonnaies actuelles, dont Bitcoin, protègent les portefeuilles avec des mathématiques des années 1980–90 qu'un futur ordinateur quantique puissant pourrait casser. Plutôt que de rafistoler un ancien réseau, Torsor repart de zéro avec les nouveaux cadenas post-quantiques officiels du NIST partout — des clés de portefeuille jusqu'aux tunnels chiffrés entre nœuds.",
      noob_card1_t: "Cadenas du quotidien (ML-DSA-65)",
      noob_card1_p:
        "Signatures post-quantiques rapides pour les paiements courants et les récompenses de minage. Chaque adresse commence par ttors1 sur Testnet (tors1 sur Mainnet).",
      noob_card2_t: "Coffre-fort longue durée (SLH-DSA-192s)",
      noob_card2_p:
        "Un second cadenas basé uniquement sur le hachage. Même si la cryptographie sur réseaux faiblissait dans 20 ans, vos fonds en coffre-fort restent protégés.",
      noob_card3_t: "Aucun matériel spécial requis",
      noob_card3_p:
        "N'importe quel ordinateur macOS ou Linux peut miner sur le Testnet en 5 minutes avec son simple processeur (CPU), gratuitement et sans risque financier.",
      noob_step1_title: "Étape 1 : Installer Rust et Tor",
      noob_step1_intro:
        "Comme le Seed Testnet public fonctionne sur Tor v3 pour préserver la confidentialité des nœuds, installez une seule fois deux outils gratuits : Rust (pour compiler le logiciel depuis les sources publiques) et Tor (pour joindre le Seed).",
      os_torbrowser: "Astuce Tor Browser",
      os_mac_desc: "Ouvrez le Terminal et lancez ces commandes (installe Rust et démarre Tor sur le port 9050) :",
      os_linux_desc: "Installez Git, les outils de compilation C, Tor (port 9050) et Rust :",
      os_tb_desc:
        "Vous ne voulez pas installer de service Tor en arrière-plan ? Ouvrez simplement Tor Browser et laissez-le ouvert pendant que vous minez. Tor Browser fournit un proxy SOCKS5 sur le port 9150 au lieu de 9050 — la commande de minage ci-dessous s'adapte automatiquement.",
      os_tb_label: "Installer Rust uniquement (laisser Tor Browser ouvert)",
      noob_step2_title: "Étape 2 : Télécharger et compiler torsor-cli",
      noob_step2_desc:
        "Clonez le dépôt public et compilez le binaire optimisé. La première compilation prend 1 à 3 minutes pendant que Rust assemble chaque bibliothèque cryptographique depuis les sources.",
      noob_precompiled_note:
        "Sur Linux (x86_64 ou aarch64), vous pouvez aussi télécharger directement les binaires précompilés + SHA256SUMS.txt sur la Release GitHub v0.1.2-testnet.",
      noob_step3_title: "Étape 3 : Créer votre portefeuille chiffré et votre adresse",
      noob_step3_desc:
        "Remplacez ChooseATestPassword par votre propre mot de passe. La première commande crée un portefeuille chiffré local et affiche 24 mots de récupération ; la seconde génère votre adresse publique ttors1....",
      noob_vault_note:
        "Envie d'une adresse coffre-fort (SLH-DSA-192s) ? Ajoutez simplement --vault à la fin de la commande wallet new-address.",
      noob_step4_title: "Étape 4 : Lancer votre nœud et miner des blocs",
      noob_step4_desc:
        "Collez votre adresse ttors1... ci-dessous pour générer votre commande exacte localement (rien ne quitte votre navigateur). Votre nœud se connecte automatiquement au Seed Tor v3 intégré.",
      builder_addr_label: "Votre adresse ttors1... de récompense",
      builder_addr_hint: "Adresse Testnet de 90 caractères obtenue à l'étape 3",
      builder_threads_label: "Threads CPU",
      builder_threads_hint: "1 = silencieux, 2–4 = plus rapide",
      builder_port_label: "Port Tor SOCKS5",
      builder_port_hint: "9050 daemon / 9150 Tor Browser",
      noob_mine_label: "Démarrer le nœud + mineur CPU",
      noob_stop_note:
        "Laissez ce Terminal ouvert pendant le minage. Appuyez sur Ctrl + C à tout moment pour arrêter proprement sans perdre vos blocs ni votre portefeuille.",
      noob_step5_title: "Étape 5 : Suivre vos blocs et vérifier votre solde",
      noob_watch_1:
        "Ouvrez http://127.0.0.1:8080 dans votre navigateur pour voir la hauteur des blocs en direct, le nombre de pairs P2P ML-KEM, et inspecter votre adresse ttors1....",
      noob_watch_2:
        "Patientez 10 à 20 secondes pour le premier circuit Tor v3 : le nombre de pairs passe à 1 ou plus et vos blocs se synchronisent sur le réseau.",
      noob_watch_3: "Consultez votre solde depuis un 2e Terminal (dans le dossier torsor) sans arrêter le mineur :",
      noob_maturity_note:
        "Comme sur Bitcoin, chaque récompense de bloc miné (50 TORS) reste immature pendant 100 blocs suivants avant de devenir dépensable.",
      faq_title: "Dépannage & FAQ débutants",
      faq1_q: "Le compteur de pairs P2P reste à 0, que vérifier ?",
      faq1_a:
        "Attendez 20 à 30 secondes pour l'établissement du premier circuit Tor v3. Si cela reste à 0, vérifiez que Tor tourne (brew services list sur macOS, systemctl status tor sur Linux), ou ouvrez Tor Browser et passez le port proxy de 9050 à 9150.",
      faq2_q: "Mon solde affiche des pièces immatures et 0 dépensable",
      faq2_a:
        "C'est le comportement normal du consensus. Les récompenses coinbase exigent 100 blocs de confirmation par-dessus votre bloc avant d'être débloquées.",
      faq3_q: "La compilation échoue (cmake ou compilateur C manquant)",
      faq3_a:
        "Sur Ubuntu/Debian lancez : sudo apt install -y build-essential cmake pkg-config. Sur macOS installez les outils Xcode : xcode-select --install.",
      faq4_q: "Comment voir mon solde après plus de 1 000 blocs minés ?",
      faq4_a:
        "La commande live wallet balance --node-url http://127.0.0.1:8080 calcule les totaux exacts en mémoire O(1), même au-delà de 1 000 blocs minés. Pour un scan complet ou une restauration au-delà de 1 000 UTXO, arrêtez le mineur (Ctrl + C) et utilisez --data-dir ./testnet-data à la place de --node-url.",
      faq5_q: "Comment restaurer mon portefeuille si je perds le fichier JSON ?",
      faq5_a:
        "Enregistrez vos 24 mots dans un fichier temporaire (chmod 600 mots.txt), lancez torsor-cli --network testnet --wallet ./restored.json --node-url http://127.0.0.1:8080 --passphrase-stdin wallet restore --words-file ./mots.txt --scan, puis supprimez mots.txt.",
      exp_fast_title: "Compilation rapide, minage solo & benchmark",
      exp_fast_desc:
        "Tous les crates se compilent de façon déterministe avec --locked. Le Seed Tor v3 Testnet est contacté automatiquement via default_seed_peers(Network::Testnet) dès que --tor-proxy est activé ; ajoutez --connect (répétable) pour d'autres pairs clearnet ou onion.",
      exp_spec_title: "Paramètres de consensus & cryptographie",
      spec_caption: "Spécification protocolaire Torsor homogène NIST Catégorie 3",
      col_param: "Paramètre",
      col_spec: "Spécification",
      col_notes: "Notes consensus / anti-DoS",
      spec_pow_n:
        "Cible 384 bits complète sans troncature, en-tête 168 octets (nonce 8 o little-endian aux octets 160..168). Compatible GPU/ASIC (ADR-0002).",
      spec_daa_n: "Ajustement par bloc, cible 600 s, demi-vie 2 jours, arithmétique entière 448 bits sans perte.",
      spec_sup_n:
        "1 TORS = 10^8 qbits, récompense initiale 50 TORS, halving tous les 210 000 blocs, maturité 100 blocs, 0 % pré-minage.",
      spec_ml_n: "pk = 1 952 o, sig = 3 309 o, coût sigop = 1. Contexte de domaine réseau + sighash TORS:<net>:<sighash>.",
      spec_slh_n:
        "pk = 48 o, sig = 16 224 o, coût sigop = 40. Filet de sécurité sans état basé sur le hachage en cas de faille sur les réseaux.",
      spec_cap_n: "Max 100 dépenses SLH-DSA par bloc, vérifié statiquement avant tout accès UTXO ou vérification crypto.",
      spec_addr_n:
        "tors1... (89 car.), ttors1... / dtors1... (90 car., tous <= 90 limite BIP-350). Clé publique révélée uniquement à la dépense.",
      spec_p2p_n:
        "Hybride FIPS 203 obligatoire (repli classique rejeté), Compact Blocks, GetAddr/Addr anti-éclipse par netgroup, Tor v3 SOCKS5.",
      exp_bench_title: "Benchmarks mesurés en release (mono-thread)",
      exp_bench_desc:
        "Lancez cargo run --release --example bench_pqc -p torsor-crypto et partagez vos mesures x86_64 non-SHA-NI ou RISC-V dans les Issues GitHub avant le gel du consensus Mainnet.",
      bench_caption: "Mesures mono-thread --release de vérification et de hachage",
      col_prim: "Primitive",
      bench_wc: "Pire cas : bloc 100 coffres-forts",
      exp_pool_title: "RPC Pool Mining (intégration Stratum)",
      exp_pool_desc:
        "Les opérateurs de pools activent les endpoints locaux de gabarit et soumission de bloc via --enable-mining-rpc. Le nœud refuse de démarrer si combiné à un --http-listen non-loopback, --portal-dir ou --enable-faucet, et rejette toute requête portant des en-têtes proxy (X-Forwarded-*, Via, Forwarded).",
      exp_pool_note:
        "Point clé pour les constructeurs coinbase Stratum : witness_root dans Torsor engage le vrai wtxid de la coinbase (PAS un bloc nul de 48 octets). Schéma JSON complet :",
      exp_vps_title: "Seed communautaire durci (Linux + Tor v3 + cage BPF loopback)",
      exp_vps_desc:
        "Des modèles clé en main systemd, Tor v3 Equi-X PoW, Nginx TLS 1.3 et Caddy sont fournis dans deploy/testnet/. Ne placez jamais de fichier wallet ni de 24 mots sur un VPS — passez uniquement une adresse publique ttors1... dérivée hors-ligne. Pour un Seed 100 % Tor, verrouillez le processus au niveau cgroup noyau afin de rendre toute fuite clearnet physiquement impossible :",
      footer_copy:
        "Torsor (TORS) — Protocole UTXO post-quantique libre NIST Catégorie 3. Zéro traceur, zéro cookie, zéro CDN externe.",
      footer_tests: "Historique des tests",
      footer_deploy: "Kit déploiement",
    },
  };

  let currentLang = "en";
  const announcer = document.getElementById("live-announcer");

  function announce(msg) {
    if (!announcer) return;
    announcer.textContent = "";
    window.setTimeout(() => {
      announcer.textContent = msg;
    }, 30);
  }

  function applyLanguage(lang) {
    const dict = I18N[lang];
    if (!dict) return;
    currentLang = lang;
    document.documentElement.lang = lang;
    document.title = dict.page_title;

    for (const el of document.querySelectorAll("[data-i18n]")) {
      const key = el.getAttribute("data-i18n");
      if (key && Object.prototype.hasOwnProperty.call(dict, key)) {
        el.textContent = dict[key];
      }
    }

    for (const btn of document.querySelectorAll(".lang-btn")) {
      btn.setAttribute("aria-pressed", btn.dataset.lang === lang ? "true" : "false");
    }

    announce(dict.announce_lang);
  }

  function initTablist(tablistEl, onSelect) {
    const tabs = Array.from(tablistEl.querySelectorAll('[role="tab"]'));
    const panels = tabs
      .map((tab) => document.getElementById(tab.dataset.target || ""))
      .filter(Boolean);

    function selectTab(selected, moveFocus) {
      tabs.forEach((tab, idx) => {
        const active = tab === selected;
        tab.setAttribute("aria-selected", active ? "true" : "false");
        tab.tabIndex = active ? 0 : -1;
        const panel = panels[idx];
        if (panel) {
          if (active) {
            panel.removeAttribute("hidden");
          } else {
            panel.hidden = "until-found";
          }
        }
      });
      if (moveFocus) {
        selected.focus();
      }
      if (typeof onSelect === "function") {
        onSelect(selected);
      }
    }

    tablistEl.addEventListener("click", (ev) => {
      const btn = ev.target.closest('[role="tab"]');
      if (btn && tabs.includes(btn)) {
        selectTab(btn, false);
      }
    });

    tablistEl.addEventListener("keydown", (ev) => {
      const currentIdx = tabs.indexOf(document.activeElement);
      if (currentIdx === -1) return;
      let nextIdx = -1;
      if (ev.key === "ArrowRight") nextIdx = (currentIdx + 1) % tabs.length;
      else if (ev.key === "ArrowLeft") nextIdx = (currentIdx - 1 + tabs.length) % tabs.length;
      else if (ev.key === "Home") nextIdx = 0;
      else if (ev.key === "End") nextIdx = tabs.length - 1;
      if (nextIdx !== -1) {
        ev.preventDefault();
        selectTab(tabs[nextIdx], true);
      }
    });

    panels.forEach((panel, idx) => {
      panel.addEventListener("beforematch", () => {
        selectTab(tabs[idx], false);
      });
    });

    return { tabs, selectTab };
  }

  // Track tabs (Noobs / Expert) with hash deep-linking (#noobs / #expert)
  const trackList = document.querySelector('[data-tablist="track"]');
  if (trackList) {
    const trackCtrl = initTablist(trackList, (selected) => {
      const hash = selected.id === "tab-expert" ? "#expert" : "#noobs";
      if (window.location.hash !== hash) {
        history.replaceState(null, "", hash);
      }
    });
    if (window.location.hash === "#expert") {
      const expBtn = document.getElementById("tab-expert");
      if (expBtn) trackCtrl.selectTab(expBtn, false);
    }
  }

  // OS sub-tabs + local command builder
  const addrInput = document.getElementById("input-addr");
  const threadsInput = document.getElementById("input-threads");
  const portInput = document.getElementById("input-port");
  const mineCodeEl = document.getElementById("cmd-noob-mine");

  function sanitizeShellToken(raw, fallback) {
    const trimmed = (raw || "").trim();
    if (!trimmed) return fallback;
    // Allow strictly safe Bech32m ASCII characters
    return /^[a-z0-9]{10,95}$/i.test(trimmed) ? trimmed : fallback;
  }

  function updateMineCommand() {
    if (!mineCodeEl) return;
    const addr = sanitizeShellToken(addrInput ? addrInput.value : "", "ttors1<PASTE_YOUR_ADDRESS>");
    const threadsRaw = parseInt(threadsInput ? threadsInput.value : "2", 10);
    const threads = Number.isFinite(threadsRaw) ? Math.min(64, Math.max(1, threadsRaw)) : 2;
    const portRaw = parseInt(portInput ? portInput.value : "9050", 10);
    const port = Number.isFinite(portRaw) ? Math.min(65535, Math.max(1, portRaw)) : 9050;

    mineCodeEl.textContent = [
      "./target/release/torsor-cli \\",
      "  --network testnet \\",
      "  --data-dir ./testnet-data \\",
      "  serve \\",
      `  --tor-proxy 127.0.0.1:${port} \\`,
      "  --portal-dir ./apps/web-portal \\",
      `  --mine-to ${addr} \\`,
      `  --mine-threads ${threads}`,
    ].join("\n");
  }

  const osList = document.querySelector('[data-tablist="os"]');
  if (osList) {
    initTablist(osList, (selected) => {
      if (!portInput) return;
      if (selected.dataset.os === "torbrowser") {
        portInput.value = "9150";
      } else {
        portInput.value = "9050";
      }
      updateMineCommand();
    });
  }

  [addrInput, threadsInput, portInput].forEach((el) => {
    if (el) el.addEventListener("input", updateMineCommand);
  });
  updateMineCommand();

  // Language switcher buttons + optional ?lang=fr / ?lang=en deep link
  function syncLangQuery(lang) {
    const url = new URL(window.location.href);
    if (lang === "en") {
      url.searchParams.delete("lang");
    } else {
      url.searchParams.set("lang", lang);
    }
    history.replaceState(null, "", url.pathname + url.search + url.hash);
  }

  for (const btn of document.querySelectorAll(".lang-btn")) {
    btn.addEventListener("click", () => {
      const lang = btn.dataset.lang;
      if (lang && lang !== currentLang) {
        applyLanguage(lang);
        syncLangQuery(lang);
      }
    });
  }

  const initialLang = new URLSearchParams(window.location.search).get("lang");
  if (initialLang && Object.prototype.hasOwnProperty.call(I18N, initialLang) && initialLang !== "en") {
    applyLanguage(initialLang);
  }

  // Clipboard copy buttons with fallback
  async function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return;
    }
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.insetInlineStart = "-9999px";
    document.body.appendChild(ta);
    ta.select();
    document.execCommand("copy");
    document.body.removeChild(ta);
  }

  for (const btn of document.querySelectorAll("[data-copy-target]")) {
    btn.addEventListener("click", async () => {
      const target = document.getElementById(btn.dataset.copyTarget || "");
      if (!target) return;
      const text = target.textContent || "";
      try {
        await copyText(text);
        const dict = I18N[currentLang];
        btn.textContent = dict.btn_copied;
        announce(dict.announce_copied);
        window.setTimeout(() => {
          btn.textContent = I18N[currentLang].btn_copy;
        }, 1600);
      } catch {
        // Clipboard permission denied; user can still select text directly
      }
    });
  }
})();
