#!/usr/bin/env bash
set -euo pipefail

# Privacy-safe git commit helper:
# 1. Runs full hygiene audit BEFORE committing.
# 2. Clears author/committer/date/email environment overrides and rejects signing/date flags.
# 3. Forces UTC (+0000) timestamps with GPG/SSH auto-signing disabled.
# 4. Re-runs hygiene audit AFTER committing to verify commit message and timestamps.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"

if [ "$#" -lt 1 ]; then
  echo "Usage: $0 \"<conventional commit message>\" [extra git commit args...]" >&2
  exit 1
fi

MSG="$1"
shift

for arg in "$@"; do
  case "$arg" in
    -S|--gpg-sign|--gpg-sign=*|--date|--date=*|--author|--author=*)
      echo "[FAIL] Flag '$arg' is disallowed by git-commit-utc.sh (risk of identity/timezone leak)." >&2
      exit 1
      ;;
  esac
done

"$REPO_ROOT/scripts/check-hygiene.sh"

unset GIT_AUTHOR_NAME GIT_AUTHOR_EMAIL GIT_AUTHOR_DATE
unset GIT_COMMITTER_NAME GIT_COMMITTER_EMAIL GIT_COMMITTER_DATE
unset EMAIL

TZ=UTC git -C "$REPO_ROOT" \
  -c commit.gpgsign=false \
  -c tag.gpgsign=false \
  commit -m "$MSG" "$@"

"$REPO_ROOT/scripts/check-hygiene.sh"
