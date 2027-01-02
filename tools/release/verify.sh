#!/usr/bin/env bash
# Check a downloaded release: the signature on SHA256SUMS by a release key, then every file against it, then the signed
# envelope of the provenance (tools/release/dsse.py; since 0.28, and then it has to be there).
#   tools/release/verify.sh DIR [SIGNERS]
# SIGNERS: an allowed-signers file of release keys (default: release-signers of this checkout; on an installed
# server /etc/paas/release_signers). Needs ssh-keygen (OpenSSH 8.1 or newer), sha256sum and Python 3. docs/release-keys.md.
set -euo pipefail
DIR=${1:?usage: verify.sh DIR [SIGNERS]}
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
SIGNERS=${2:-$HERE/release-signers}
[[ -f $DIR/SHA256SUMS && -f $DIR/SHA256SUMS.sig ]] || { echo "verify: $DIR needs SHA256SUMS and SHA256SUMS.sig" >&2; exit 1; }
grep -qvE '^[[:space:]]*(#|$)' "$SIGNERS" 2>/dev/null || { echo "verify: no release key in $SIGNERS" >&2; exit 1; }
# When the release was made: its provenance (which SHA256SUMS lists, so it is checked below with the rest) names
# the time. A signature carries no time of its own, and ssh-keygen judges a key's valid-before against the time it
# is given: without it, a key retired by a rotation (docs/release-keys.md) no longer verified the releases it had
# signed before its end. A key removed from SIGNERS verifies nothing, whatever the time.
at="" said=""
for prov in "$DIR"/patuvra-*.provenance.json; do
  [[ -f $prov ]] && awk -v n="${prov##*/}" '$2 == n && $1 ~ /^[0-9a-f]+$/ && length($1) == 64 { f = 1 } END { exit !f }' \
    "$DIR/SHA256SUMS" || continue
  said=$prov
  at=$(sed -n 's/.*"startedOn": "\([0-9]\{4\}\)-\([0-9][0-9]\)-\([0-9][0-9]\)T\([0-9][0-9]\):\([0-9][0-9]\):\([0-9][0-9]\)Z".*/\1\2\3\4\5\6Z/p' "$prov" | head -1)
  break
done
[[ $at =~ ^[0-9]{14}Z$ ]] || at=""
# Which key signed it: try each principal the signers file names (normally one: patuvra-release)
ok=""
while read -r principal; do
  if ssh-keygen -Y verify -f "$SIGNERS" -I "$principal" -n patuvra-release ${at:+-Overify-time=$at} \
       -s "$DIR/SHA256SUMS.sig" < "$DIR/SHA256SUMS" >/dev/null 2>&1; then
    ok=$principal; break
  fi
done < <(grep -vE '^[[:space:]]*(#|$)' "$SIGNERS" | awk '{print $1}' | tr ',' '\n' | sort -u)
[[ -n $ok ]] || { echo "verify: SHA256SUMS is NOT signed by a key in $SIGNERS${at:+ that was valid when the release was made ($at)}" >&2; exit 1; }
echo "signature: good, by $ok${at:+, with a key valid when the release was made ($at)}"
(cd "$DIR" && sha256sum -c --strict SHA256SUMS)
if [[ -n $said ]]; then
  PY=""; for c in python3 python py; do "$c" -c 'import sys; sys.exit(sys.version_info < (3, 9))' >/dev/null 2>&1 && { PY=$c; break; }; done
  [[ -n $PY ]] || { echo "verify: Python 3 is missing: the provenance's envelope was not looked at" >&2; exit 1; }
  if envelope=$("$PY" -I "$HERE/tools/release/dsse.py" announced "$said" | tr -d '\r') && [[ -n $envelope ]]; then
    [[ $envelope =~ ^[A-Za-z0-9][A-Za-z0-9._+-]*$ && -f $DIR/$envelope ]] || { echo "verify: the provenance names a signed envelope that is not here ($envelope)" >&2; exit 1; }
    "$PY" -I "$HERE/tools/release/dsse.py" check "$DIR/$envelope" "$said" --signers "$SIGNERS" ${at:+--at "$at"} || { echo "verify: the provenance's envelope is NOT good" >&2; exit 1; }
  fi
fi
echo "release in $DIR: verified"
