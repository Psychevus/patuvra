#!/usr/bin/env bash
# Check a downloaded release: the signature on SHA256SUMS by a release key, then every file against it.
#   tools/release/verify.sh DIR [SIGNERS]
# SIGNERS: an allowed-signers file of release keys (default: release-signers of this checkout; on an installed
# server /etc/paas/release_signers). Needs ssh-keygen (OpenSSH 8.1 or newer) and sha256sum. docs/release-keys.md.
set -euo pipefail
DIR=${1:?usage: verify.sh DIR [SIGNERS]}
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
SIGNERS=${2:-$HERE/release-signers}
[[ -f $DIR/SHA256SUMS && -f $DIR/SHA256SUMS.sig ]] || { echo "verify: $DIR needs SHA256SUMS and SHA256SUMS.sig" >&2; exit 1; }
grep -qvE '^[[:space:]]*(#|$)' "$SIGNERS" 2>/dev/null || { echo "verify: no release key in $SIGNERS" >&2; exit 1; }
# Which key signed it: try each principal the signers file names (normally one: patuvra-release)
ok=""
while read -r principal; do
  if ssh-keygen -Y verify -f "$SIGNERS" -I "$principal" -n patuvra-release -s "$DIR/SHA256SUMS.sig" < "$DIR/SHA256SUMS" >/dev/null 2>&1; then
    ok=$principal; break
  fi
done < <(grep -vE '^[[:space:]]*(#|$)' "$SIGNERS" | awk '{print $1}' | tr ',' '\n' | sort -u)
[[ -n $ok ]] || { echo "verify: SHA256SUMS is NOT signed by a key in $SIGNERS" >&2; exit 1; }
echo "signature: good, by $ok"
(cd "$DIR" && sha256sum -c --strict SHA256SUMS)
echo "release in $DIR: verified"
