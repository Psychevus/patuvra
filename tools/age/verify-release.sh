#!/usr/bin/env bash
# Verify an upstream age release the way its maintainers document it (SIGSUM.md), in a DISPOSABLE environment
# (the PoC VM), and print the digests to pin in host/age.lock. Production never runs this: it only downloads the
# pinned file and compares the sha256 (host/install-age.sh).
#   tools/age/verify-release.sh v1.3.2 [linux-amd64 windows-amd64 ...]
# Three independent checks per artifact:
#   1. the sha256 GitHub records for the release asset (API "digest");
#   2. the Sigsum proof: signed by age's release key AND logged in a public append-only log, cosigned by
#      witnesses (policy sigsum-generic-2025-1), verified with sigsum-verify (fetched through the Go checksum DB);
#   3. the release key itself: identical in SIGSUM.md at v1.3.0, at the release tag and on main.
set -euo pipefail
V=${1:?version, e.g. v1.3.2}; shift; PLATS=("${@:-linux-amd64}")
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT; cd "$W"
KEYS='ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIM1WpnEswJLPzvXJDiswowy48U+G+G1kmgwUE2eaRHZG
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAz2WM5CyPLqiNjk7CLl4roDXwKhQ0QExXLebukZEZFS'
printf '%s\n' "$KEYS" > age-sigsum-key.pub
for ref in v1.3.0 "$V" main; do
  got=$(curl -fsSL "https://raw.githubusercontent.com/FiloSottile/age/$ref/SIGSUM.md" | grep '^ssh-ed25519' || true)
  [[ $got == "$KEYS" ]] || { echo "release key differs in SIGSUM.md at $ref" >&2; exit 1; }
done
echo "release key: identical at v1.3.0, $V and main"
GOV=go1.27.4; GOSUM=7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840   # go.dev/dl JSON
if ! command -v sigsum-verify >/dev/null; then
  if [[ ! -x /opt/go/bin/go ]]; then
    curl -fsSLo go.tgz "https://go.dev/dl/$GOV.linux-amd64.tar.gz"
    echo "$GOSUM  go.tgz" | sha256sum -c --quiet && tar -C /opt -xzf go.tgz
  fi
  GOBIN=/usr/local/bin GOFLAGS=-mod=mod /opt/go/bin/go install sigsum.org/sigsum-go/cmd/sigsum-verify@v0.13.1
fi
api=$(curl -fsSL "https://api.github.com/repos/FiloSottile/age/releases/tags/$V")
for p in "${PLATS[@]}"; do
  ext=tar.gz; [[ $p == windows-* ]] && ext=zip
  f="age-$V-$p.$ext"
  curl -fsSLO "https://github.com/FiloSottile/age/releases/download/$V/$f"
  curl -fsSLO "https://github.com/FiloSottile/age/releases/download/$V/$f.proof"
  want=$(jq -r --arg n "$f" '.assets[] | select(.name == $n) | .digest' <<<"$api" | sed 's/^sha256://')
  have=$(sha256sum "$f" | cut -c1-64)
  [[ $want == "$have" ]] || { echo "$f: GitHub digest $want != $have" >&2; exit 1; }
  sigsum-verify -k age-sigsum-key.pub -P sigsum-generic-2025-1 "$f.proof" < "$f"
  echo "verified $f sha256=$have (GitHub digest + Sigsum proof)"
done
