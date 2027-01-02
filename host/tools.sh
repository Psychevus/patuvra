#!/usr/bin/env bash
# The programs that come from outside the distribution, pinned by version and SHA-256: restic and age. Sourced by
# host/bootstrap.sh; `host/tools.sh fetch` (run by an upgrade before its first change) only downloads.
# Each version stays in $LIB/tools/<name>-<version>: going back to an earlier release needs no network (up to 0.25 the
# earlier release's installer downloaded its own version, in the middle of going back: UPG-10).
#
# restic: upstream release (Ubuntu's 0.16.4 has restore bugs fixed in 0.20.0; ADR-0006).
# age: upstream release, for post-quantum (ML-KEM-768 + X25519) recipients; Ubuntu's 1.1.1 has none. Its digest was
# verified in a disposable VM with the release's Sigsum proof and GitHub's asset digest (tools/age/verify-release.sh;
# docs/crypto.md). /usr/bin/age (the distribution's package) is left untouched.
RESTIC_VERSION="0.20.0"
RESTIC_SHA256="0ccd9fa7885074a24603b051e01bf9bd8b5e45d6a1791e9d9887e9e9372107f7"   # verified: GPG CF8F18F2...D3F7A907
RESTIC_SHA256_ARM64="1188daded239bccb5952a01d2ad33e77a0d3dc34f9d9fc1e7fdda618d44938ef"   # the same signed list
AGE_VERSION="1.3.2"
AGE_SHA256="cbe24006683f8eb669266162894b9a522a1af52f2665fbc63a4bb032ed26ac10"   # age-v1.3.2-linux-amd64.tar.gz
AGE_SHA256_ARM64="6b8dc4333c53a5a57c9e5834e3a48f92605d7154014cd07269ff3327db5d37f4"   # age-v1.3.2-linux-arm64.tar.gz, by its Sigsum proof
BIN=${PAAS_BIN:-/usr/local/bin}
declare -F os_arch >/dev/null || . "$(dirname "${BASH_SOURCE[0]}")/os.sh"

runs_restic() { "$1" version 2>/dev/null | grep -q "restic $2 "; }
runs_age()    { "$1" --version 2>/dev/null | grep -qx "v$2"; }

fetch_tools() {   # the pinned versions are in $LIB/tools afterwards; what this host runs already is not downloaded again
  local t d arch; arch=$(os_arch)
  local restic=$RESTIC_SHA256 age=$AGE_SHA256
  [[ $arch != arm64 ]] || { restic=$RESTIC_SHA256_ARM64; age=$AGE_SHA256_ARM64; }
  (umask 022; mkdir -p "$LIB/tools") || return 1
  d=$LIB/tools/restic-$RESTIC_VERSION
  if ! runs_restic "$d/restic" "$RESTIC_VERSION"; then
    t=$(mktemp -d "$LIB/tools/.new.XXXXXX") || return 1
    if runs_restic "$BIN/restic" "$RESTIC_VERSION"; then cp "$BIN/restic" "$t/restic"
    else
      curl -fsSL -o "$t/r.bz2" "https://github.com/restic/restic/releases/download/v${RESTIC_VERSION}/restic_${RESTIC_VERSION}_linux_${arch}.bz2" \
        && echo "$restic  $t/r.bz2" | sha256sum -c - >/dev/null && bunzip2 -c "$t/r.bz2" > "$t/restic" && rm -f "$t/r.bz2"
    fi && chmod 0755 "$t" "$t/restic" && runs_restic "$t/restic" "$RESTIC_VERSION" && rm -rf "$d" && mv -T "$t" "$d" \
      || { rm -rf "$t"; echo "restic $RESTIC_VERSION could not be fetched" >&2; return 1; }
  fi
  d=$LIB/tools/age-$AGE_VERSION
  if ! runs_age "$d/age" "$AGE_VERSION"; then
    t=$(mktemp -d "$LIB/tools/.new.XXXXXX") || return 1
    if runs_age "$BIN/age" "$AGE_VERSION" && [[ -x $BIN/age-keygen && -x $BIN/age-inspect ]]; then
      cp "$BIN/age" "$BIN/age-keygen" "$BIN/age-inspect" "$t/"
    else
      curl -fsSL -o "$t/a.tgz" "https://github.com/FiloSottile/age/releases/download/v${AGE_VERSION}/age-v${AGE_VERSION}-linux-${arch}.tar.gz" \
        && echo "$age  $t/a.tgz" | sha256sum -c - >/dev/null \
        && tar -C "$t" --strip-components=1 --no-same-owner -xzf "$t/a.tgz" age/age age/age-keygen age/age-inspect age/LICENSE && rm -f "$t/a.tgz"
    fi && chmod 0755 "$t" "$t"/age* && runs_age "$t/age" "$AGE_VERSION" && rm -rf "$d" && mv -T "$t" "$d" \
      || { rm -rf "$t"; echo "age $AGE_VERSION could not be fetched" >&2; return 1; }
  fi
}

forget_tools() {  # the two newest versions of each stay
  local n
  for n in restic age; do
    find "$LIB/tools" -mindepth 1 -maxdepth 1 -type d -name "$n-*" -printf '%T@ %p\n' | sort -rn | cut -d' ' -f2- | tail -n +3 \
      | while IFS= read -r d; do rm -rf "$d"; done
  done
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  set -euo pipefail
  [[ ${1:-} == fetch && -n ${LIB:-} ]] || { echo "usage: LIB=DIR host/tools.sh fetch" >&2; exit 2; }
  fetch_tools
fi
