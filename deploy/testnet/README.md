# Torsor Testnet — Kit de Déploiement Clé en Main

Ce dossier contient tout le nécessaire pour lancer un nœud **Torsor Testnet** sécurisé (P2P TLS 1.3 `X25519MLKEM768`, découverte `GetAddr`/`Addr` anti-éclipse, reconnexion automatique, mineur CPU multi-thread, Tor v3 Onion Service et passerelle HTTPS) sans exposer votre machine personnelle.

---

## 1. Rejoindre le Testnet en 60 secondes (poste local ou VPS)

### Étape A — Vérifier l'intégrité et compiler le binaire depuis l'archive propre
```bash
# Vérifiez d'abord l'empreinte SHA-256 publiée (et signature si fournie) :
sha256sum torsor-source-clean.tar.gz

tar -xzf torsor-source-clean.tar.gz && cd torsor-src
cargo build --release --locked --bin torsor-cli
```

### Étape B — Créer un portefeuille Testnet (hors-ligne) et noter les 24 mots
```bash
umask 0077
./target/release/torsor-cli --network testnet --wallet ./testnet-wallet.json --passphrase-stdin wallet init
# Sauvegardez les 24 mots sur papier, puis générez une adresse de réception :
./target/release/torsor-cli --network testnet --wallet ./testnet-wallet.json --passphrase-stdin wallet new-address
# -> ttors1q... (ML-DSA-65)
```

### Étape C — Lancer votre nœud Testnet (avec minage CPU optionnel)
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
  --connect <seed-v3-address>.onion:18444 \
  --mine-to ttors1... \
  --mine-threads 2
```

- **Découverte automatique anti-éclipse** : dès la connexion au premier seed, le nœud échange `GetAddr`/`Addr` (filtré anti-SSRF IPv4/IPv6 + validation checksum Tor v3 `rend-spec-v3` + tables `tried`/`new` partitionnées par netgroup) et maintient jusqu'à 8 connexions sortantes avec backoff exponentiel (`2s → 120s`).
- **Minage CPU continu** : `--mine-to ttors1... --mine-threads N` (`1..=64`) mine en double `SHA3-384`, détecte sans verrou (`tip_generation`) tout bloc concurrent pour interrompre le template obsolète, et propage les blocs trouvés en **Compact Blocks**.
- **Portefeuille sans couper le nœud** : interrogez votre solde ou envoyez des TORS depuis un autre terminal avec `--node-url http://127.0.0.1:8080`.

---

## 2. Déployer un Nœud Seed / Portail Public sur VPS Linux (Debian/Ubuntu)

### Pré-requis hygiène & séparation des rôles (anonymat)
- Utilisez un hébergeur sans KYC acceptant Monero (XMR) ou Lightning/Bitcoin via Tor Browser.
- Générez une **paire de clés SSH dédiée** uniquement à ce VPS (`ssh-keygen -t ed25519 -C ""`), désactivez l'authentification par mot de passe (`PasswordAuthentication no`, `PermitRootLogin no`) et connectez-vous via Tor (`torsocks ssh ...`).
- **Ne placez jamais** de `wallet.json` ou de phrase de 24 mots sur le VPS : passez uniquement une adresse publique `ttors1...` dérivée hors-ligne dans `--mine-to`.
- **Séparez vos rôles** : n'hébergez **pas** un portail HTTPS clearnet avec `--enable-faucet` sur le même VPS qu'un seed P2P `.onion` privé (la corrélation temporelle des blocs faucet permettrait de relier l'IP clearnet du VPS à l'adresse `.onion`). Le faucet est **désactivé par défaut** dans `testnet.env.example` et borné à `250 000` hashes hors verrou global (`503` si la difficulté ASERT monte).

### Installation système
```bash
# 1. Créer l'utilisateur non-privilégié et installer binaire + fichiers statiques allowlistés du portail
sudo useradd --system --home-dir /var/lib/torsor-testnet --shell /usr/sbin/nologin torsor
sudo install -m 0755 ./target/release/torsor-cli /usr/local/bin/torsor-cli
sudo mkdir -p /opt/torsor/apps/web-portal/lib/noble-hashes /etc/torsor
sudo cp ./apps/web-portal/{index.html,styles.css,app.js,argon2.worker.js} /opt/torsor/apps/web-portal/
sudo cp ./apps/web-portal/lib/noble-hashes/{argon2.js,blake2.js,_blake.js,_md.js,_u64.js,utils.js,crypto.js,LICENSE} \
  /opt/torsor/apps/web-portal/lib/noble-hashes/

# 2. Installer et configurer Tor v3 (Onion Service P2P sur 127.0.0.1:18444)
sudo apt-get update && sudo apt-get install -y tor ufw
# Vérifiez que /etc/tor/torrc inclut torrc.d (ou ajoutez le contenu directement dans /etc/tor/torrc)
sudo cp ./deploy/testnet/torrc.example /etc/tor/torrc.d/torsor-testnet.conf
sudo systemctl enable --now tor && sudo systemctl restart tor
# Attendez quelques secondes la génération des clés Ed25519 de l'Onion Service :
for i in $(seq 1 15); do
  [ -f /var/lib/tor/torsor-testnet-p2p/hostname ] && break
  sleep 1
done
sudo cat /var/lib/tor/torsor-testnet-p2p/hostname
# -> notez votre adresse <56-caractères>.onion

# 3. Configurer /etc/torsor/testnet.env (obligatoire — le service échoue volontairement s'il manque)
sudo cp ./deploy/testnet/testnet.env.example /etc/torsor/testnet.env
sudo chown root:torsor /etc/torsor/testnet.env
sudo chmod 0640 /etc/torsor/testnet.env
# Éditez /etc/torsor/testnet.env pour renseigner --external-addr <votre-adresse>.onion:18444

# 4. Activer le service systemd durci (gère SIGTERM proprement)
sudo cp ./deploy/testnet/torsor-testnet.service /etc/systemd/system/torsor-testnet.service
sudo systemctl daemon-reload
sudo systemctl enable --now torsor-testnet
sudo systemd-analyze security torsor-testnet.service
sudo journalctl -u torsor-testnet -f
```

### Pare-feu minimal (`ufw`)
```bash
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow 22/tcp       # SSH durci (clés uniquement ; ou mieux : SSH via Tor Onion Service)
sudo ufw allow 80/tcp       # Uniquement si vous exposez un portail HTTPS public
sudo ufw allow 443/tcp      # Uniquement si vous exposez un portail HTTPS public
# Ne JAMAIS ouvrir 8080/tcp ni 9050/tcp vers l'extérieur (boucle locale uniquement)
sudo ufw enable
```

### Proxy HTTPS public (optionnel — Nginx recommandé)
- **Nginx (recommandé)** : adaptez `deploy/testnet/nginx-torsor-gateway.conf` (TLS 1.3 uniquement, `access_log off`, `error_log /dev/null`, `client_max_body_size 64k` par défaut et `1m` exclusivement sur `/api/v1/tx`, `limit_req_zone` strict sur `/api/v1/challenge`, `/api/v1/faucet`, `/api/v1/tx`, `/api/v1/utxos/batch` et `/api/v1/address/.../utxos`).
- **Caddy (explorateur lecture seule uniquement)** : adaptez `deploy/testnet/Caddyfile.example` (sans faucet public, car Caddy standard n'inclut pas de rate-limiting par IP).
- **100 % Tor (zéro nom de domaine)** : décommentez le second bloc `HiddenServiceDir` dans `torrc.example` pour exposer l'explorateur directement en `.onion`.

---

## 3. Calibration obligatoire avant gel Mainnet (VPS x86_64 sans SHA-NI)

Avant de lancer le Mainnet public, exécutez le benchmark cryptographique sur un CPU x86_64 standard (sans extension matérielle SHA-NI) afin de vérifier le budget `SIGOP_COST_SLHDSA192S = 40` documenté dans `docs/adr/0001-pqc-nist-level3.md` :

```bash
cargo run --release --example bench_pqc -p torsor-crypto
```
