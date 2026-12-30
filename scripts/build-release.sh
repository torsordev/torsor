#!/usr/bin/env bash
set -euo pipefail

# Offline, path-stripped, symbol-stripped release build for Torsor.
# Uses CARGO_ENCODED_RUSTFLAGS (0x1f-separated) so workspace paths containing spaces
# are remapped reliably without leaving local paths, volume names, or usernames in binaries.
# Note: rustc evaluates --remap-path-prefix in REVERSE order (last match wins), so
# generic prefixes MUST come first and specific prefixes MUST come last!

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
RUSTC_SYSROOT="$(rustc --print sysroot)"
LOCAL_HOME="${HOME:-}"

export TZ=UTC
export LC_ALL=C
export SOURCE_DATE_EPOCH=1704067200
export CARGO_INCREMENTAL=0

SEP=$'\x1f'
FLAGS=(
  "--remap-path-prefix=/Users=/users"
  "--remap-path-prefix=/Volumes=/volumes"
  "--remap-path-prefix=/usr/local=/toolchain"
  "--remap-path-prefix=/opt/homebrew=/toolchain"
)
if [ -n "$LOCAL_HOME" ] && [ "$LOCAL_HOME" != "/" ]; then
  FLAGS+=("--remap-path-prefix=${LOCAL_HOME}=/builder")
fi
if [ -n "${CARGO_HOME:-}" ] && [ "${CARGO_HOME}" != "/" ]; then
  FLAGS+=("--remap-path-prefix=${CARGO_HOME}=/cargo-home")
fi
if [ -n "${RUSTUP_HOME:-}" ] && [ "${RUSTUP_HOME}" != "/" ]; then
  FLAGS+=("--remap-path-prefix=${RUSTUP_HOME}=/rustup-home")
fi
FLAGS+=(
  "--remap-path-prefix=${RUSTC_SYSROOT}=/rust-sysroot"
  "--remap-path-prefix=${REPO_ROOT}=/torsor"
  "--remap-path-prefix=${REPO_ROOT}/vendor=/vendor"
  "-C"
  "strip=symbols"
  "-C"
  "debuginfo=0"
)

ENCODED=""
for f in "${FLAGS[@]}"; do
  if [ -z "$ENCODED" ]; then
    ENCODED="$f"
  else
    ENCODED="${ENCODED}${SEP}${f}"
  fi
done
unset RUSTFLAGS
export CARGO_ENCODED_RUSTFLAGS="$ENCODED"

echo "[build-release] Building offline, path-stripped release workspace..."
(
  cd "$REPO_ROOT"
  cargo build --release --offline --locked --workspace
)

echo "[build-release] Verifying binary & repository hygiene..."
"$REPO_ROOT/scripts/check-hygiene.sh"
