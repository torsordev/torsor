# Plan d'architecture et d'implémentation (v2) — Protocole Torsor

> [!IMPORTANT]
> Ce plan révisé (**Option 1 — Pragmatique & cryptographiquement cohérente**) définit **Torsor** : un protocole décentralisé de type Bitcoin (modèle UTXO, 21 000 000 TORS), **100 % post-quantique au niveau de sécurité NIST 3**, sans autorité centrale ni compromis cryptographique classique, couplé à une défense **anti-IA / anti-bots économique et cryptographique** sur le mempool et la passerelle Web/API.

---

## 1. Principes d'Architecture & Périmètre Honnête

Pour éviter toute contradiction cryptographique ou fausse promesse de sécurité, Torsor s'appuie sur quatre règles strictes :

1. **Cohérence post-quantique bout-en-bout (NIST Catégorie 3)** : aucune primitive vulnérable à l'algorithme de Shor (ECDSA, Ed25519, RSA, WebAuthn/FIDO2 classique, VDF sur groupes RSA/classes, Groth16/Plonk sur courbes elliptiques) n'entre dans le protocole de sécurité.
2. **Consensus strictement *permissionless* (modèle Bitcoin)** : le cœur UTXO ne contrôle pas l'identité humaine des signataires (toute vérification d'humanité on-chain nécessiterait une autorité ou fédération centrale). La défense contre le spam automatisé/IA repose on-chain sur le **marché de frais pondéré** (octets + coût CPU de vérification) et l'absence de relais gratuit.
3. **Défense anti-IA / anti-bots ciblée sur la périphérie (`torsor-gateway`)** : les points d'entrée publics exposés aux abus gratuits (faucet `devnet`/`testnet`, requêtes API coûteuses, indexeur) sont protégés par des **défis Proof-of-Work mémoire côté client (`Argon2id` en WASM)** à difficulté adaptative et des quotas cryptographiques par session, sans tiers centralisé.
4. **Approche incrémentale (MVP d'abord)** : livrer d'abord un noyau UTXO + PQC + mineur local testable à 0 € (Phases 0 à 2), avant d'ajouter la couche P2P, la passerelle Web et les optimisations réseau.

---

## 2. Architecture Générale du Système

```mermaid
flowchart TD
    Peers["Pairs P2P distants"] <-->|"libp2p + TLS 1.3 Hybride PQC / Compact Blocks"| P2P["Couche Réseau (torsor-p2p)"]
    CLI["Portefeuille Natif (torsor-cli — Clés Mainnet)"] -->|"RPC local"| Node["Nœud Complet (torsor-node)"]
    Web["Portail Web & Explorateur (apps/web-portal — Devnet/Testnet)"] -->|"HTTPS + Puzzle Argon2id"| GW["Passerelle Anti-Bot (torsor-gateway)"]
    GW -->|"Requêtes filtrées & rate-limitées"| Node
    P2P <-->|"Tx & Blocs (Permissionless)"| Mempool["Mempool (Frais/Poids + Politique d'éviction)"]
    Node <--> Mempool
    Mempool --> Core["Noyau UTXO & Scripts PQC (torsor-core)"]
    Core --> Consensus["Consensus PoW & Difficulté ASERT (torsor-consensus)"]
    Core <--> Storage["Stockage Atomique & Élagage (redb)"]
    Crypto["Primitives NIST PQC + HD KDF (torsor-crypto)"] -.-> Core
    Crypto -.-> CLI
    Crypto -.-> Web
```

> [!NOTE]
> Contrairement à une architecture Web centralisée, les transactions arrivent directement via `torsor-p2p` ou `torsor-cli` dans le mempool. La passerelle `torsor-gateway` est une façade périphérique optionnelle qui protège uniquement les services Web/API publics contre le scraping et les abus gratuits.

---

## 3. Spécification Cryptographique & Protocole

### 3.1 Primitives Post-Quantiques Homogènes (NIST Niveau 3)

| Usage dans Torsor | Standard NIST | Paramètre retenu | Tailles clés / sorties | Justification |
| :--- | :--- | :--- | :--- | :--- |
| **Signatures courantes** | **FIPS 204 (ML-DSA)** | `ML-DSA-65` | PK `1 952 o`, Sig `3 309 o`, Seed `32 o` | Standard NIST Catégorie 3 ; vérification rapide (~0,1 ms). |
| **Coffre-fort / Backup** | **FIPS 205 (SLH-DSA)** | `SLH-DSA-SHA2-192s` | PK `48 o`, Sig `16 224 o` | Sécurité purement basée sur le hachage, alignée sur la Catégorie 3 (cohérent avec `ML-DSA-65`). |
| **Transport P2P & API** | **FIPS 203 (ML-KEM)** | TLS 1.3 hybride `X25519MLKEM768` (via `rustls` / `libp2p`) | KEM PK `1 184 o`, CT `1 088 o` | **Zéro handshake maison** : réutilisation d'une pile TLS/Noise auditée et hybride (résistante aux bugs d'implémentation et au quantique). |
| **Hachage, Merkle & Adresses** | **FIPS 202 (SHA-3)** | `SHA3-384` (aucune troncature) | Digest `48 o` | 192 bits préimage face à Grover, 128 bits collisions face à BHT ; compatible Bech32m natif (88 caractères $\le$ 90). |

### 3.2 Modèle UTXO, Scripts & Sécurité Protocole
- **Adresses `tors1...` (Bech32m, 88 caractères)** : encodent le hachage `SHA3-384` du script/arbre de Merkle (`Pay-to-Merkle-Root`, sans *key-path* exposé, inspiré de BIP 360). Aucune troncature de type `HASH160`.
- **Séparation `txid` / `wtxid` & sérialisation canonique** : les témoins PQC (`WitnessPqc`) sont exclus du calcul du `txid` (modèle SegWit) afin d'éliminer toute malléabilité de transaction.
- **Séparation de domaine cryptographique** : chaque signature `ML-DSA-65` / `SLH-DSA-192s` utilise le champ contexte natif FIPS 204/205 (`Torsor:<network_id>:<sighash_type>`) pour empêcher tout rejeu entre `devnet`, `testnet` et `mainnet`.
- **Pas de *commit-reveal* on-chain** : inutile face au quantique puisque les signatures elles-mêmes sont post-quantiques, ce qui évite de doubler la taille de la chaîne et la latence de confirmation.
- **Opcodes minimalistes** : `OP_CHECKMLDSA`, `OP_CHECKSLHDSA`, `OP_SHA3_384`, `OP_EQUALVERIFY`, `OP_CHECKLOCKTIMEVERIFY` (pas d'opcode d'identité centralisé).
- **Dérivation de portefeuille HD PQC (*Hardened-Only*)** : BIP-32 étant incompatible avec les clés à réseaux euclidiens, Torsor définit une dérivation déterministe durcie (`master_seed -> HKDF-SHA3-384(path) -> seed_32o -> ML-DSA-65 KeyGen`) permettant une phrase de récupération unique avec adresses strictement à usage unique.

### 3.3 Dimensionnement, Politique Monétaire & Consensus
- **Émission (modèle Bitcoin)** : plafond strict à **21 000 000 TORS** ($1 \text{ Torsor} = 10^8$ sous-unités), **50 TORS/bloc**, *halving* tous les **210 000 blocs**, temps de bloc cible **10 minutes** (maturité *coinbase* : **100 blocs**).
- **Budget de bloc & protection DoS CPU** :
  - Une transaction 1-in / 2-out en `ML-DSA-65` pèse **~5,4 Ko** ;
  - Plafond de bloc : **8 Mo** ($\approx 1\,480$ tx/bloc soit **~2,4 tx/s** max, croissance max **~420 Go/an** en blocs pleins) ;
  - **Double limite obligatoire** : limite d'octets **ET** limite d'unités CPU (*sigops*), où `SLH-DSA-192s` consomme un budget CPU pondéré (calibré par benchmark) afin d'interdire les blocs DoS lents à valider ;
  - **Élagage (*pruning*) natif** : suppression configurable des anciens blocs/témoins après validation pour maintenir une empreinte disque raisonnable sur un nœud complet.
- **PoW & Ajustement de difficulté** :
  - **PoW retenu : `SHA3-384` double-hash** (esprit Bitcoin pur, standard NIST FIPS 202) — vérification en microsecondes (O(1)), zéro dépendance cryptographique supplémentaire, protection native contre le flood d'en-têtes P2P et meilleure résilience long terme face à la location de puissance cloud générique ;
  - **Ajustement par bloc (algorithme ASERT ou LWMA)** au lieu de 2 016 blocs, afin d'éviter le blocage de la chaîne lors des variations de hashrate au démarrage.
- **Gestion des réorganisations (*reorgs*)** : transitions d'état UTXO atomiques dans `redb` avec journal d'annulation (*undo data*) pour basculer proprement vers la chaîne au plus grand travail cumulé.

---

## 4. Couche Anti-Bots & Sécurité des Clients

1. **Politique Mempool anti-spam (`torsor-core`)** : frais minimums par unité de poids/CPU, limite stricte de taille mempool avec éviction des transactions les moins rentables, et plafond de chaînes d'ancêtres non confirmés.
2. **Passerelle API anti-bots (`torsor-gateway`)** :
   - Défis **Proof-of-Work mémoire `Argon2id`** exécutés côté client (WASM) pour les endpoints coûteux ou gratuits (faucet `devnet`/`testnet`, requêtes lourdes d'explorateur) ;
   - Difficulté dynamique augmentant automatiquement en cas de pic de requêtes ;
   - Rate-limiting par préfixe/session TLS PQC et timeouts stricts.
3. **Modèle de sécurité des portefeuilles** :
   - **Mainnet / fonds réels** : portefeuille **natif local (`torsor-cli`)** avec stockage chiffré sur disque (dérivation `Argon2id` + `AES-256-GCM`) — jamais exposé à un serveur Web ;
   - **Portail Web (`apps/web-portal`)** : positionné explicitement comme **explorateur de blocs + portefeuille `devnet`/`testnet`** (avec bannière claire sur les risques XSS/CDN inhérents à tout wallet Web).

---

## 5. Structure du Dépôt & Hygiène Pseudonyme Réaliste

```text
Torsor/
├── .cargo/
│   └── config.toml             # --remap-path-prefix (source + $CARGO_HOME)
├── Cargo.toml                  # Workspace Rust (métadonnées neutres)
├── Dockerfile                  # Build déterministe et reproductible
├── docker-compose.yml          # Devnet local multi-nœuds (0 €)
├── scripts/
│   └── check-hygiene.sh        # Audit pré-push (Git, chemins dans binaires, métadonnées)
├── docs/
│   └── adr/                    # ADR 0001 à 0004 (paramètres, consensus, anti-bot, wallet HD)
├── crates/
│   ├── torsor-crypto/             # ML-DSA-65, SLH-DSA-192s, SHA3-384, Bech32m, HD HKDF, WASM
│   ├── torsor-core/               # UTXO, sérialisation canonique, txid/wtxid, scripts, mempool
│   ├── torsor-consensus/          # Validation blocs, sigops CPU, ASERT/LWMA, PoW, undo/reorgs
│   ├── torsor-p2p/                # libp2p + TLS 1.3 hybride PQC, Compact Blocks, option Tor
│   ├── torsor-gateway/            # API REST/WS + défis Argon2id adaptatifs & rate-limiting
│   └── torsor-node/               # Nœud complet, RPC local, pruning, mineur devnet & torsor-cli
└── apps/
    └── web-portal/             # TypeScript + WASM (Explorateur & Wallet devnet/testnet)
```

### Hygiène de Publication & Limites à Connaître
- **Mesures automatisées** : `git config` strictement local (pseudonyme + e-mail dédié/`noreply`), commits `TZ=UTC`, `--remap-path-prefix` couvrant le dépôt **et** le répertoire Cargo/registry, compilation dans le `Dockerfile` reproductible, vérification `strings` via `scripts/check-hygiene.sh`, et zéro clé/privilège admin dans le protocole.
- **Limites hors code (discipline opérateur)** : `TZ=UTC` ne masque ni l'heure réelle ni l'IP enregistrées par la forge lors d'un `git push` (pousser uniquement via un réseau neutre/Tor avec un compte et une clé SSH dédiés), et la rédaction publique doit éviter les indices stylométriques personnels.

---

## 6. Feuille de Route Incrémentale (MVP d'abord)

### Palier 1 — MVP Local Fonctionnel (0 €, prioritaire)

#### Phase 0 — Hygiène & Décisions d'Architecture (ADR)
- Initialiser le dépôt Git local (config pseudonyme), `.cargo/config.toml`, `Dockerfile` reproductible et `scripts/check-hygiene.sh`.
- Rédiger les ADR dans `docs/adr/` :
  - `0001-pqc-nist-level3.md` : `ML-DSA-65`, `SLH-DSA-SHA2-192s`, `SHA3-384`, séparation de domaine et budget *sigops*.
  - `0002-consensus-and-emission.md` : 21 M Torsor, 10 min/bloc, ajustement ASERT/LWMA, maturité coinbase (100 blocs), PoW **`SHA3-384` double-hash**.
  - `0003-hd-wallet-and-serialization.md` : dérivation *hardened-only* `HKDF-SHA3-384`, format canonique et `txid`/`wtxid`.
  - `0004-anti-bot-boundary.md` : frontière stricte entre consensus *permissionless* et protection `Argon2id` de `torsor-gateway`.

#### Phase 1 — Noyau Cryptographique (`torsor-crypto`)
- Intégrer les implémentations FIPS 202/204/205 (RustCrypto / bindings audités `oqs`).
- Implémenter adresses `tors1...` (Bech32m sur `SHA3-384`), dérivation HD durcie, et séparation de domaine.
- Valider 100 % des vecteurs officiels **NIST KAT** et compiler la cible `wasm32`.

#### Phase 2 — Cœur UTXO, Consensus & CLI (`torsor-core`, `torsor-consensus`, `torsor-node`)
- Implémenter sérialisation canonique, `txid`/`wtxid`, interpréteur de scripts minimaliste, pondération octets + *sigops* CPU, politique mempool et persistance atomique avec *undo/reorgs* et *pruning* dans `redb`.
- Implémenter ASERT/LWMA, mineur local `devnet`/`regtest` et portefeuille natif `torsor-cli`.
- **Livrable MVP** : créer un portefeuille HD PQC, miner des blocs en local, signer et confirmer des transactions `ML-DSA-65` et `SLH-DSA-192s`, et tester une réorganisation de chaîne (couverture $\ge 80\%$).

---

### Palier 2 — Réseau P2P, Passerelle Anti-Bot & Portail Web

#### Phase 3 — Réseau Pair-à-Pair (`torsor-p2p`)
- Intégrer **`libp2p`** avec transport standard **TLS 1.3 hybride PQC (`X25519MLKEM768`)** (aucun handshake maison).
- Implémenter la synchronisation initiale (IBD *headers-first*), la propagation mempool et les **Compact Blocks**.
- Ajouter le support optionnel **Tor (`.onion`)** pour les nœuds d'amorçage (en documentant l'impact latence sur le minage avec des blocs de 8 Mo).
- Tests d'intégration multi-nœuds (3 à 5 nœuds locaux synchronisés + tests de partition réseau et *reorg*).

#### Phase 4 — Passerelle Anti-Bot & Portail Web (`torsor-gateway`, `apps/web-portal`)
- Implémenter `torsor-gateway` : API REST/WebSocket avec défis `Argon2id` adaptatifs (pour faucet et requêtes lourdes) et rate-limiting.
- Construire `apps/web-portal` en TypeScript + WASM : explorateur de blocs/UTXO en temps réel, faucet `devnet`/`testnet` et portefeuille de démonstration (avertissement clair non-mainnet).

---

### Palier 3 — Durcissement & Mise en Production

#### Phase 5 — Benchmarks, Fuzzing & Simulation de Charge
- Mesurer le coût CPU réel `ML-DSA-65` vs `SLH-DSA-192s` pour calibrer définitivement le plafond *sigops* par bloc.
- Exécuter `cargo-fuzz` sur la désérialisation, les scripts, le consensus et le parsing réseau.
- Simuler des attaques : flood mempool, blocs remplis de `SLH-DSA`, pic de requêtes bots sur `torsor-gateway`.

#### Phase 6 — Déploiement (`devnet` → `testnet` → `mainnet`)
- **Devnet (0 €)** : stack multi-nœuds + portail via `docker-compose.yml`.
- **Testnet / Lancement décentralisé** : publication open-source reproductible (`Dockerfile`) + bloc génésis daté (*fair launch*, zéro pré-minage), amorçage communautaire ou seed nodes `.onion`.
- **Pré-requis Mainnet** : audit cryptographique et protocole indépendant obligatoire avant le gel du génésis `mainnet`.

---

## 7. Critères de Validation Finale
- [ ] Conformité complète aux vecteurs NIST KAT (`SHA3-384`, `ML-DSA-65`, `SLH-DSA-SHA2-192s`, `ML-KEM-768` via pile TLS hybride).
- [ ] MVP Phase 2 validé : transactions UTXO `ML-DSA-65` et `SLH-DSA-192s`, dérivation HD durcie, ajustement ASERT, *reorgs* et *pruning* testés ($\ge 80\%$ de couverture).
- [ ] Limite CPU *sigops* calibrée et validée contre un bloc saturé de signatures `SLH-DSA-192s`.
- [ ] Réseau multi-nœuds `libp2p` (TLS 1.3 PQC) + Compact Blocks synchronisé avec succès en `devnet`.
- [ ] `torsor-gateway` résiste à une simulation de charge automatisée grâce aux défis `Argon2id` adaptatifs.
- [ ] `scripts/check-hygiene.sh` validé sur le dépôt et les binaires Docker (aucun chemin local ni identité personnelle).
