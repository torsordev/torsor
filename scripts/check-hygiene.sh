#!/usr/bin/env bash
set -euo pipefail

# Pre-commit / pre-publish privacy & hygiene audit for Torsor.
# Dynamically checks against runtime machine identifiers (never hardcoded in repo):
# - Git local identity, disabled GPG/SSH auto-signing, UTC commits & annotated tags, clean remotes
# - Zero tracked wallets, keys, DBs, .env, or macOS metadata (.DS_Store / ._* AppleDouble)
# - Zero MAC addresses (generic regex + active host interface MACs)
# - Zero non-loopback/non-doc IPv4 & IPv6 addresses (per-token scan + active host IPs)
# - Zero username, full name, hostname, home path, repo/volume/parent path leaks in files
# - Zero path/identity/toolchain/MAC/IP strings embedded in compiled target/release binaries

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
CI_MODE=0
if [ "$#" -gt 1 ]; then
  echo "[FAIL] Usage: $0 [--ci]" >&2
  exit 2
elif [ "$#" -eq 1 ]; then
  if [ "$1" = "--ci" ]; then
    CI_MODE=1
  else
    echo "[FAIL] Unknown argument: $1 (expected --ci)" >&2
    exit 2
  fi
fi
LOCAL_USER="$(whoami 2>/dev/null || true)"
LOCAL_FULLNAME="$(id -F 2>/dev/null || true)"
LOCAL_HOST="$(hostname -s 2>/dev/null || true)"
LOCAL_HOST_FQDN="$(hostname 2>/dev/null || true)"
LOCAL_HOME="${HOME:-}"
FAIL=0

echo "[hygiene] Auditing git metadata, source files, macOS metadata, and release binaries..."

# 1. Git hygiene
if git -C "$REPO_ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  if [ "$CI_MODE" -eq 0 ]; then
    GIT_NAME="$(git -C "$REPO_ROOT" config --local --get user.name || true)"
    GIT_EMAIL="$(git -C "$REPO_ROOT" config --local --get user.email || true)"
    GIT_GPGSIGN="$(git -C "$REPO_ROOT" config --local --get commit.gpgsign || true)"
    GIT_TAGSIGN="$(git -C "$REPO_ROOT" config --local --get tag.gpgsign || true)"
    GIT_SIGNKEY="$(git -C "$REPO_ROOT" config --local --get user.signingkey || true)"

    if [ -z "$GIT_NAME" ] || [ -z "$GIT_EMAIL" ]; then
      echo "[FAIL] Local git user.name or user.email is not set (risk of leaking global git config)."
      FAIL=1
    else
      echo "[OK]   Local git identity: $GIT_NAME <$GIT_EMAIL>"
    fi

    if [ "$GIT_GPGSIGN" != "false" ] || [ "$GIT_TAGSIGN" != "false" ] || [ -n "$GIT_SIGNKEY" ]; then
      echo "[FAIL] Set local git commit.gpgsign=false and tag.gpgsign=false (and unset user.signingkey) to prevent personal key signing."
      FAIL=1
    else
      echo "[OK]   Local git commit/tag GPG/SSH auto-signing disabled."
    fi

    if [ -n "$LOCAL_USER" ] && [ "${#LOCAL_USER}" -ge 3 ] && { printf '%s\n' "$GIT_NAME" | grep -qiF -- "$LOCAL_USER" || printf '%s\n' "$GIT_EMAIL" | grep -qiF -- "$LOCAL_USER"; }; then
      echo "[FAIL] Local git identity matches current OS username."
      FAIL=1
    fi
    if [ -n "$LOCAL_FULLNAME" ] && [ "${#LOCAL_FULLNAME}" -ge 3 ] && { printf '%s\n' "$GIT_NAME" | grep -qiF -- "$LOCAL_FULLNAME" || printf '%s\n' "$GIT_EMAIL" | grep -qiF -- "$LOCAL_FULLNAME"; }; then
      echo "[FAIL] Local git identity matches current OS full name."
      FAIL=1
    fi
  fi

  # Check no sensitive runtime wallet/key/db/env or OS metadata files are tracked in git
  TRACKED_SENSITIVE="$(git -C "$REPO_ROOT" ls-files \
    ':(glob)**/wallet.json' ':(glob)**/*.wallet.json' ':(glob)**/*.wallet' \
    ':(glob)**/*.wallet.tmp*' ':(glob)**/.torsor-wallet-*.tmp' ':(glob)**/*.seed' \
    ':(glob)**/*.mnemonic' ':(glob)**/*.pem' ':(glob)**/*.key' \
    ':(glob)**/*.redb' ':(glob)**/*.db' ':(glob)**/.env' ':(glob)**/.env.*' \
    ':(glob)**/.DS_Store' ':(glob)**/._*' ':(glob)**/.AppleDouble' ':(glob)**/Thumbs.db' \
    ':(glob)**/*.rs.bk' ':(glob)**/Cargo.lock.bak' || true)"
  if [ -n "$TRACKED_SENSITIVE" ]; then
    echo "[FAIL] Sensitive or OS metadata files are tracked in git:"
    echo "$TRACKED_SENSITIVE"
    FAIL=1
  fi

  # Check remotes do not leak local user
  if [ "$CI_MODE" -eq 0 ]; then
    REMOTES="$(git -C "$REPO_ROOT" remote -v 2>/dev/null || true)"
    if [ -n "$REMOTES" ] && [ -n "$LOCAL_USER" ] && [ "${#LOCAL_USER}" -ge 3 ] && printf '%s\n' "$REMOTES" | grep -qiF -- "$LOCAL_USER"; then
      echo "[FAIL] Git remote URL matches current OS username."
      FAIL=1
    fi
  fi

  if git -C "$REPO_ROOT" rev-parse --verify HEAD >/dev/null 2>&1; then
    NON_UTC="$(git -C "$REPO_ROOT" log --all --format='%H %ai | %ci' | grep -vE ' \+0000 \| .* \+0000$' || true)"
    if [ -n "$NON_UTC" ]; then
      echo "[FAIL] Found commits with non-UTC author or committer timezone:"
      echo "$NON_UTC"
      FAIL=1
    else
      echo "[OK]   All git commits use UTC (+0000) for both author and committer."
    fi

    NON_UTC_TAGS="$(git -C "$REPO_ROOT" for-each-ref refs/tags --format='%(refname:short) %(taggerdate:iso8601)' | grep -E ' [+-][0-9]{4}$' | grep -vE ' \+0000$' || true)"
    if [ -n "$NON_UTC_TAGS" ]; then
      echo "[FAIL] Found annotated git tags with non-UTC timezone:"
      echo "$NON_UTC_TAGS"
      FAIL=1
    fi

    if [ "$CI_MODE" -eq 0 ] && [ -n "$LOCAL_USER" ] && [ "${#LOCAL_USER}" -ge 4 ]; then
      LEAKED_HISTORY="$(git -C "$REPO_ROOT" log --all --format='%an %ae %cn %ce %s' | grep -iF -- "$LOCAL_USER" || true)"
      if [ -n "$LEAKED_HISTORY" ]; then
        echo "[FAIL] Git commit metadata contains current OS username [REDACTED]."
        FAIL=1
      fi
    fi
  fi
fi

# 2. Check for macOS/Windows OS metadata files in project tree
OS_META="$(find "$REPO_ROOT" \
  \( -path "$REPO_ROOT/.git" -o -path "$REPO_ROOT/target" -o -path "$REPO_ROOT/vendor" -o -path "$REPO_ROOT/apps/web-portal/node_modules" -o -path "$REPO_ROOT/dist" \) -prune -o \
  \( -name '.DS_Store' -o -name '._*' -o -name '.AppleDouble' -o -name '.LSOverride' -o -name 'Thumbs.db' -o -name '.Spotlight-V100' -o -name '.Trashes' -o -name '.fseventsd' \) -print 2>/dev/null || true)"
if [ -n "$OS_META" ]; then
  echo "[FAIL] Found OS metadata files in workspace (delete before committing/archiving):"
  echo "$OS_META"
  FAIL=1
else
  echo "[OK]   No .DS_Store, ._* AppleDouble, or OS metadata files in project tree."
fi

# 3. Build dynamic runtime pattern list (NEVER hardcoded; never echoed on failure)
PATTERNS=()
add_pat() {
  local val="$1"
  if [ -n "$val" ] && [ "${#val}" -ge 4 ] && [ "$val" != "/" ]; then
    PATTERNS+=("$val")
  fi
}

add_pat "$LOCAL_HOME"
add_pat "$REPO_ROOT"
if [ -n "$LOCAL_USER" ]; then
  add_pat "/Users/$LOCAL_USER"
  add_pat "/home/$LOCAL_USER"
  if [ "$CI_MODE" -eq 0 ]; then
    add_pat "$LOCAL_USER"
  fi
fi
if [ "$CI_MODE" -eq 0 ]; then
  add_pat "$LOCAL_FULLNAME"
  add_pat "$LOCAL_HOST"
  add_pat "$LOCAL_HOST_FQDN"

  # Add every parent path segment above the repository directory (volume name, parent folders)
  PARENT_PATH="$(dirname "$REPO_ROOT")"
  IFS='/' read -r -a PARENT_SEGS <<< "$PARENT_PATH"
  for seg in ${PARENT_SEGS[@]+"${PARENT_SEGS[@]}"}; do
    case "$seg" in
      ""|"Users"|"Volumes"|"home"|"root"|"tmp"|"var"|"opt"|"usr"|"src"|"work"|"workspace"|"projects"|"code"|"dev"|"torsor"|"TORSOR") ;;
      *) add_pat "$seg" ;;
    esac
  done
  case "$REPO_ROOT" in
    /Volumes/*)
      VOL_REST="${REPO_ROOT#/Volumes/}"
      VOL_NAME="${VOL_REST%%/*}"
      add_pat "/Volumes/$VOL_NAME"
      add_pat "$VOL_NAME"
      ;;
  esac
fi

# Dynamically collect host MAC addresses and non-loopback interface IPs (in memory only)
IFACE_DUMP=""
if command -v ifconfig >/dev/null 2>&1; then
  IFACE_DUMP="$(ifconfig 2>/dev/null || true)"
elif command -v ip >/dev/null 2>&1; then
  IFACE_DUMP="$(ip addr 2>/dev/null || true)"
fi

if [ -n "$IFACE_DUMP" ]; then
  while IFS= read -r mac; do
    add_pat "$mac"
  done < <(printf '%s\n' "$IFACE_DUMP" | grep -oE '([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}' | sort -u || true)

  while IFS= read -r ip4; do
    case "$ip4" in
      127.*|0.0.0.0) ;;
      *) add_pat "$ip4" ;;
    esac
  done < <(printf '%s\n' "$IFACE_DUMP" | grep -Eo 'inet ([0-9]{1,3}\.){3}[0-9]{1,3}' | awk '{print $2}' | sort -u || true)

  while IFS= read -r ip6; do
    ip6_clean="${ip6%%%*}"
    ip6_clean="${ip6_clean%%/*}"
    case "$ip6_clean" in
      ::1|::) ;;
      *) add_pat "$ip6_clean" ;;
    esac
  done < <(printf '%s\n' "$IFACE_DUMP" | grep -Eo 'inet6 [0-9a-fA-F:]+([/%][a-zA-Z0-9]+)?' | awk '{print $2}' | sort -u || true)
fi

# 4. Scan project text files for dynamic machine/user/MAC/IP patterns
for pat in ${PATTERNS[@]+"${PATTERNS[@]}"}; do
  MATCH_FILES="$(grep -rliF \
    --exclude-dir=.git --exclude-dir=target --exclude-dir=vendor --exclude-dir=node_modules --exclude-dir=dist \
    -- "$pat" "$REPO_ROOT" || true)"
  if [ -n "$MATCH_FILES" ]; then
    echo "[FAIL] Found local machine/identity leak [REDACTED] in:"
    echo "$MATCH_FILES"
    FAIL=1
  fi
done

# 5. Generic regex scan for ANY MAC address in project text files
MAC_MATCHES="$(grep -rnE \
  --exclude-dir=.git --exclude-dir=target --exclude-dir=vendor --exclude-dir=node_modules --exclude-dir=dist \
  -- '(^|[^0-9a-fA-F])([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}([^0-9a-fA-F]|$)' "$REPO_ROOT" || true)"
if [ -n "$MAC_MATCHES" ]; then
  echo "[FAIL] Found MAC-address-like pattern in project files:"
  echo "$MAC_MATCHES"
  FAIL=1
else
  echo "[OK]   Zero MAC address patterns in project files."
fi

# 6. Per-token IPv4 scan (never drops a line just because 127.0.0.1 is also on that line)
NON_LOCAL_IP4="$(grep -rnEo \
  --exclude-dir=.git --exclude-dir=target --exclude-dir=vendor --exclude-dir=node_modules --exclude-dir=dist \
  --exclude='Cargo.lock' --exclude='package-lock.json' --exclude='check-hygiene.sh' \
  -- '([0-9]{1,3}\.){3}[0-9]{1,3}' "$REPO_ROOT" \
  | grep -vE ':(127\.[0-9]+\.[0-9]+\.[0-9]+|0\.0\.0\.0|192\.0\.2\.[0-9]+|198\.51\.100\.[0-9]+|203\.0\.113\.[0-9]+)$' || true)"
if [ -n "$NON_LOCAL_IP4" ]; then
  echo "[FAIL] Found non-loopback IPv4 address in project files:"
  echo "$NON_LOCAL_IP4"
  FAIL=1
else
  echo "[OK]   Zero non-loopback IPv4 addresses in project files."
fi

# 7. Generic IPv6 scan (link-local, ULA, or multi-group global IPv6; excludes ::1 and RFC 3849 2001:db8::)
NON_LOCAL_IP6="$(grep -rnEo \
  --exclude-dir=.git --exclude-dir=target --exclude-dir=vendor --exclude-dir=node_modules --exclude-dir=dist \
  --exclude='Cargo.lock' --exclude='package-lock.json' --exclude='check-hygiene.sh' \
  -- '([0-9a-fA-F]{1,4}:){3,7}[0-9a-fA-F]{1,4}|(fe80|fc00|fd[0-9a-fA-F]{2}):[0-9a-fA-F:]+' "$REPO_ROOT" \
  | grep -viE ':(2001:db8:|::1$|::$)' || true)"
if [ -n "$NON_LOCAL_IP6" ]; then
  echo "[FAIL] Found non-loopback IPv6 address in project files:"
  echo "$NON_LOCAL_IP6"
  FAIL=1
else
  echo "[OK]   Zero non-loopback IPv6 addresses in project files."
fi

# 8. Case-insensitive scan for local OS/toolchain path prefixes outside hygiene/build scripts
PATH_LEAKS="$(grep -rniE \
  --exclude-dir=.git --exclude-dir=target --exclude-dir=vendor --exclude-dir=node_modules --exclude-dir=dist \
  --exclude='check-hygiene.sh' --exclude='build-release.sh' \
  -- '(/Users/|/Volumes/|/opt/homebrew|/Cellar/|C:\\Users\\)' "$REPO_ROOT" || true)"
if [ -n "$PATH_LEAKS" ]; then
  echo "[FAIL] Found local OS/toolchain path prefix in project files:"
  echo "$PATH_LEAKS"
  FAIL=1
else
  echo "[OK]   Zero local OS/toolchain path prefixes in project files."
fi

# 9. Scan compiled release binaries if present (write strings to temp file to avoid SIGPIPE under pipefail)
if [ -d "$REPO_ROOT/target/release" ] && command -v strings >/dev/null 2>&1; then
  TMP_STRINGS="$(mktemp "${TMPDIR:-/tmp}/torsor-hygiene-strings.XXXXXX")"
  trap 'rm -f "$TMP_STRINGS"' EXIT
  BIN_PATTERNS=()
  for pat in ${PATTERNS[@]+"${PATTERNS[@]}"}; do
    BIN_PATTERNS+=("$pat")
  done
  if [ -n "${CARGO_HOME:-}" ] && [ "${#CARGO_HOME}" -ge 4 ] && [ "$CARGO_HOME" != "/" ]; then
    BIN_PATTERNS+=("$CARGO_HOME")
  fi
  if [ -n "${RUSTUP_HOME:-}" ] && [ "${#RUSTUP_HOME}" -ge 4 ] && [ "$RUSTUP_HOME" != "/" ]; then
    BIN_PATTERNS+=("$RUSTUP_HOME")
  fi
  BIN_COUNT=0
  while IFS= read -r bin; do
    [ -x "$bin" ] || continue
    BIN_COUNT=$((BIN_COUNT + 1))
    strings -a "$bin" > "$TMP_STRINGS" 2>/dev/null || strings - "$bin" > "$TMP_STRINGS" 2>/dev/null || strings "$bin" > "$TMP_STRINGS"
    BIN_NAME="$(basename "$bin")"
    for pat in ${BIN_PATTERNS[@]+"${BIN_PATTERNS[@]}"}; do
      if grep -qiF -- "$pat" "$TMP_STRINGS"; then
        echo "[FAIL] Release binary '$BIN_NAME' contains local machine/path identifier [REDACTED]. Rebuild via ./scripts/build-release.sh or Dockerfile."
        FAIL=1
        break
      fi
    done
    if grep -qiE '(/users/|/home/|/volumes/|/opt/homebrew|/cellar/|c:\\users\\)' "$TMP_STRINGS"; then
      echo "[FAIL] Release binary '$BIN_NAME' contains local OS/toolchain path strings. Rebuild via ./scripts/build-release.sh or Dockerfile."
      FAIL=1
    fi
    if grep -qE '(^|[^0-9a-fA-F])([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}([^0-9a-fA-F]|$)' "$TMP_STRINGS"; then
      echo "[FAIL] Release binary '$BIN_NAME' contains a MAC-address-like string."
      FAIL=1
    fi
  done < <(find "$REPO_ROOT/target/release" -maxdepth 1 -type f ! -name "*.d" ! -name "*.rlib" ! -name "*.rmeta")
  rm -f "$TMP_STRINGS"
  if [ "$BIN_COUNT" -gt 0 ] && [ "$FAIL" -eq 0 ]; then
    echo "[OK]   Scanned $BIN_COUNT release binary(ies): zero local paths, user, host, toolchain, or MAC traces."
  fi
fi

if [ "$FAIL" -ne 0 ]; then
  echo "[hygiene] FAILED — resolve all issues before committing or publishing."
  exit 1
fi

echo "[hygiene] PASS — zero personal identity, MAC, IP, wallet, macOS metadata, or path leaks detected."
