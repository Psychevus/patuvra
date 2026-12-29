#!/usr/bin/env bash
# Patuvra in one command: fetch the newest signed release, verify it, and run its installer.
#
#   curl -fsSL https://psychevus.com/patuvra/get.sh | sudo bash -s -- --domain example.com
#
# Prefer to read it first (recommended for anything you run as root):
#
#   curl -fsSLO https://psychevus.com/patuvra/get.sh && less get.sh && sudo bash get.sh --domain example.com
#
# Options of its own (everything else goes to install.sh unchanged, see docs/install.md):
#   --dir DIR         where the checkout lives (default /opt/patuvra; an existing checkout there is reused)
#   --version vX.Y.Z  a given release instead of the newest
#   --unsigned        skip the signature check (only for a release you vouch for yourself)
#   --allow-older     install a release older than the one this copy of get.sh comes from (on purpose only)
#   --repo URL        another copy of the repository (a mirror or a fork); its tags must still verify
#
# What it does: installs git if missing, clones the repository, picks the newest release tag (vX.Y.Z), verifies
# the tag's SSH signature against the release keys written below (the same keys as `release-signers` in the
# repository), checks that the signed tag names itself and its release's version, and that the release is not older
# than the one this copy comes from, checks the tag out and runs `./install.sh` from it. Nothing else is downloaded
# or run. The whole script is one function called on the last line, so a download cut off half-way runs nothing.
set -euo pipefail
export LC_ALL=C.UTF-8 PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"; unset LANGUAGE CDPATH; umask 022      # the same for whoever calls (host/os.sh)
for v in ${!DOCKER_@} ${!COMPOSE_@}; do [[ $v == DOCKER_CONFIG ]] || unset "$v"; done; export DOCKER_CONTEXT=default

main() {
  # Set at publication (docs/publishing.md): the public repository and the release keys, one allowed-signers line
  # each. tests/unit/test_publication.py keeps them equal to pctl/product.py and release-signers.
  local REPO="https://github.com/Psychevus/patuvra"
  local SIGNERS
  SIGNERS=$(cat <<'KEYS'
patuvra-release ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOnsxekh/tWLi66zEto1fW/LUgifiGhLq2EDlREGsv0l
KEYS
)
  # the release this copy of get.sh comes from: a repository or mirror whose newer tags were removed, or whose tag
  # names were moved onto older signed tags, cannot hand out an older release with the bugs a newer one fixed
  local FLOOR="v0.27.0"
  local DIR=/opt/patuvra VERSION="" UNSIGNED=0 OLDER=0
  local -a PASS=()
  say()  { printf '%s\n' "$*"; }
  step() { printf '\n==> %s\n' "$*"; }
  die()  { printf 'get.sh: %s\n' "$*" >&2; exit 1; }

  while (($#)); do
    case $1 in
      --dir) [[ $# -ge 2 ]] || die "--dir needs a value"; DIR=$2; shift ;;
      --version) [[ $# -ge 2 ]] || die "--version needs a value"; VERSION=$2; shift ;;
      --unsigned) UNSIGNED=1 ;;
      --allow-older) OLDER=1 ;;
      --repo) [[ $# -ge 2 ]] || die "--repo needs a value"; REPO=$2; shift ;;
      -h|--help) sed -n '2,20p' "${BASH_SOURCE[0]:-/dev/null}" 2>/dev/null | sed -E 's/^# ?//' || true
                 say "Options of install.sh: docs/install.md"; exit 0 ;;
      *) PASS+=("$1") ;;
    esac
    shift
  done

  [[ $(id -u) -eq 0 ]] || die "run as root (sudo bash get.sh ...)"
  [[ -n $REPO ]] || die "no repository is set in this copy of get.sh: pass --repo URL"
  [[ $REPO =~ ^https://[A-Za-z0-9.-]+/[A-Za-z0-9._/-]+$ ]] || die "--repo must be an https:// URL: $REPO"
  [[ -z $VERSION || $VERSION =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "--version must look like v1.2.3: $VERSION"
  if ((!UNSIGNED)) && ! grep -qE '^[^#[:space:]]+[[:space:]]+(ssh-|sk-ssh-|ecdsa-)' <<<"$SIGNERS"; then
    die "this copy of get.sh lists no release key, so no release can be verified.
         Use a copy from the project's website, or pass --unsigned if you vouch for the release yourself"
  fi

  step "Getting git"
  if ! command -v git >/dev/null; then
    command -v apt-get >/dev/null || die "git is missing and this is not an apt system (Ubuntu 24.04 or Debian 12)"
    local said="" n
    for ((n = 0; n < 60; n++)); do      # a new server often fetches its first updates by itself at this moment, and has apt's locks
      said=$({ export DEBIAN_FRONTEND=noninteractive; apt-get update -qq && apt-get install -y -qq git ca-certificates; } 2>&1 >/dev/null) && break
      [[ $said == *"Could not get lock"* ]] || break
      ((n)) || say "  ...   the system's own update has the package manager: waiting for it, ten minutes at most"
      sleep 10
    done
    hash -r; command -v git >/dev/null || die "git could not be installed: ${said:-apt-get does not say why}"
  fi
  say "  ok    $(git --version)"

  step "Fetching $REPO"
  if [[ -d $DIR/.git ]]; then
    # a clone that was never checked out (an earlier run refused its release) has nothing of its own to keep
    if [[ -n $(git -C "$DIR" ls-files 2>/dev/null | head -1) ]]; then
      [[ -z $(git -C "$DIR" status --porcelain --untracked-files=no) ]] || die "$DIR has local changes: commit or remove them first"
    fi
    git -C "$DIR" fetch -q --tags --force "$REPO" || die "could not fetch $REPO"
  else
    [[ ! -e $DIR || -z $(ls -A "$DIR" 2>/dev/null) ]] || die "$DIR exists and is not a checkout: pick another with --dir"
    git clone -q --no-checkout "$REPO" "$DIR" || die "could not clone $REPO"
  fi
  if [[ -z $VERSION ]]; then
    VERSION=$(git -C "$DIR" tag -l 'v[0-9]*.[0-9]*.[0-9]*' --sort=-v:refname | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | head -1 || true)
    [[ -n $VERSION ]] || die "the repository has no release tags (vX.Y.Z)"
  fi
  git -C "$DIR" rev-parse -q --verify "refs/tags/$VERSION" >/dev/null || die "no release $VERSION in $REPO"
  say "  ok    release $VERSION"

  step "Verifying $VERSION"
  if ((UNSIGNED)); then
    say "  warn  --unsigned: $VERSION is NOT verified; you vouch for it yourself"
  else
    local keys; keys=$(mktemp)
    printf '%s\n' "$SIGNERS" > "$keys"
    if ! git -C "$DIR" -c gpg.format=ssh -c gpg.ssh.program=ssh-keygen -c "gpg.ssh.allowedSignersFile=$keys" \
         verify-tag "$VERSION" >/dev/null 2>&1; then
      rm -f "$keys"
      die "the signature of $VERSION does not verify against the release keys: refusing it (nothing was installed)"
    fi
    rm -f "$keys"
    local named have
    named=$(git -C "$DIR" cat-file tag "refs/tags/$VERSION" 2>/dev/null | sed -n 's/^tag //p' | head -1)
    [[ $named == "$VERSION" ]] || die "$VERSION points at the signed tag of ${named:-something else}, not its own: refusing it (nothing was installed)"
    have=$(git -C "$DIR" show "refs/tags/$VERSION:pctl/pctl.py" 2>/dev/null | sed -n 's/^VERSION = "\([^"]*\)".*/\1/p' | head -1)
    [[ $have == "${VERSION#v}" ]] || die "$VERSION holds version ${have:-unknown}, not ${VERSION#v}: refusing it (nothing was installed)"
    say "  ok    $VERSION is signed by a Patuvra release key"
  fi
  if [[ $VERSION != "$FLOOR" && $(printf '%s\n%s\n' "${VERSION#v}" "${FLOOR#v}" | sort -V | head -1) == "${VERSION#v}" ]]; then
    ((OLDER)) || die "$VERSION is older than $FLOOR, the release this get.sh comes from: refusing it (nothing was installed).
         Pass --allow-older to install an older release on purpose"
    say "  warn  --allow-older: $VERSION is older than $FLOOR"
  fi

  git -C "$DIR" -c advice.detachedHead=false checkout -q "refs/tags/$VERSION"
  [[ -x $DIR/install.sh ]] || die "$VERSION has no install.sh"
  cd "$DIR"
  # a server that has the platform is upgraded, with an upgrade's checks and its way back; until 0.25 the new release was
  # installed over it without either
  if [[ -x /usr/local/sbin/pctl && -f /etc/paas/platform.toml ]]; then
    step "The platform is installed here: upgrading it to $VERSION"
    local -a UP=(--upgrade --to "$VERSION")
    [[ " ${PASS[*]:-} " != *" --yes "* && " ${PASS[*]:-} " != *" -y "* ]] || UP+=(--yes)
    if ((UNSIGNED)); then UP+=(--unsigned); fi
    if ((OLDER)); then UP+=(--allow-older); fi
    exec ./install.sh "${UP[@]}"
  fi
  step "Running install.sh from $DIR"
  exec ./install.sh "${PASS[@]}"
}

main "$@"
