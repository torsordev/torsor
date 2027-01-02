#!/usr/bin/env bash
set -euo pipefail

# Export a clean, xattr-free, anonymous-owner source archive:
# - Strips .git, target, vendor, node_modules, wallets, keys, DBs, OS metadata, and macOS xattrs
# - Normalizes tar header uid/gid/uname/gname to 0/0 (never embeds OS username or group!)
# - Writes atomically and verifies zero sensitive entries AND zero LIBARCHIVE/SCHILY xattr headers

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
OUT_DIR="$REPO_ROOT/dist"
OUT_FILE="$OUT_DIR/torsor-source-clean.tar.gz"

if [ "${1:-}" = "--ci" ]; then
  "$REPO_ROOT/scripts/check-hygiene.sh" --ci
else
  "$REPO_ROOT/scripts/check-hygiene.sh"
fi

mkdir -p "$OUT_DIR"
TMP_OUT="$(mktemp "$OUT_DIR/.torsor-export.XXXXXX.tar.gz")"
trap 'rm -f "$TMP_OUT"' EXIT

export COPYFILE_DISABLE=1
export TZ=UTC
export LC_ALL=C

EXCLUDES=(
  --exclude='.git'
  --exclude='.cargo'
  --exclude='target'
  --exclude='vendor'
  --exclude='node_modules'
  --exclude='dist'
  --exclude='data'
  --exclude='devnet-data'
  --exclude='.DS_Store'
  --exclude='._*'
  --exclude='.AppleDouble'
  --exclude='.LSOverride'
  --exclude='.Spotlight-V100'
  --exclude='.Trashes'
  --exclude='.fseventsd'
  --exclude='Thumbs.db'
  --exclude='desktop.ini'
  --exclude='.vscode'
  --exclude='.idea'
  --exclude='*.swp'
  --exclude='*.rs.bk'
  --exclude='Cargo.lock.bak'
  --exclude='*.redb'
  --exclude='*.redb.bak'
  --exclude='*.db'
  --exclude='*.db-wal'
  --exclude='*.db-shm'
  --exclude='*.sqlite*'
  --exclude='*.log'
  --exclude='*.pcap'
  --exclude='*.pcapng'
  --exclude='wallet.json'
  --exclude='*.wallet.json'
  --exclude='*.wallet'
  --exclude='*.wallet.tmp*'
  --exclude='.torsor-wallet-*.tmp'
  --exclude='*.seed'
  --exclude='*.mnemonic'
  --exclude='*.pem'
  --exclude='*.key'
  --exclude='.env'
  --exclude='.env.*'
  --exclude='.envrc'
)

if tar --version 2>&1 | grep -qi 'GNU tar'; then
  tar \
    --sort=name \
    --no-xattrs \
    --owner=0 --group=0 --numeric-owner \
    --mtime='@1704067200' \
    --transform='s,^\.,torsor-src,' \
    "${EXCLUDES[@]}" \
    -C "$REPO_ROOT" \
    -cf - . | gzip -n > "$TMP_OUT"
else
  # BSD tar (macOS): probe xattr/mac-metadata flags directly (bsdtar --help omits them!).
  BSD_EXTRA=()
  if tar --no-xattrs -cf /dev/null -T /dev/null 2>/dev/null; then
    BSD_EXTRA+=(--no-xattrs)
  fi
  if tar --no-mac-metadata -cf /dev/null -T /dev/null 2>/dev/null; then
    BSD_EXTRA+=(--no-mac-metadata)
  fi
  tar ${BSD_EXTRA[@]+"${BSD_EXTRA[@]}"} \
    --uid 0 --gid 0 --uname "" --gname "" \
    -s '/^\./torsor-src/' \
    "${EXCLUDES[@]}" \
    -C "$REPO_ROOT" \
    -cf - . | gzip -n > "$TMP_OUT"
fi

# Verify archive entries WITHOUT -q (prevents SIGPIPE false-negatives under pipefail)
BAD_ENTRIES="$(tar -tzf "$TMP_OUT" | grep -E '(\.DS_Store|/\._|\.AppleDouble|Thumbs\.db|/\.git/|wallet\.json|\.wallet|\.seed|\.mnemonic|\.redb|\.db($|-wal$|-shm$)|\.sqlite|\.pem$|\.key$|/\.env|/target/|/node_modules/)' || true)"
if [ -n "$BAD_ENTRIES" ]; then
  echo "[FAIL] Unexpected sensitive/metadata entries found in archive:"
  echo "$BAD_ENTRIES"
  exit 1
fi

# Verify ZERO POSIX PAX xattr headers (`<len> LIBARCHIVE.xattr.<key>=` / `<len> SCHILY.xattr.<key>=`) leaked
XATTR_HITS="$(gzip -dc "$TMP_OUT" | grep -aEo '[0-9]+ (LIBARCHIVE|SCHILY)\.xattr\.[A-Za-z0-9._-]+=' || true)"
if [ -n "$XATTR_HITS" ]; then
  echo "[FAIL] Extended attribute (xattr) headers found inside archive!"
  exit 1
fi

mv "$TMP_OUT" "$OUT_FILE"
trap - EXIT

echo "[export] Created clean archive: $OUT_FILE"
echo "[OK]   Archive verified clean (anonymous uid=0/gid=0, zero xattrs, zero wallets/metadata)."
