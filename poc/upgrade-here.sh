#!/usr/bin/env bash
# The upgrade suite (poc/upgrade-test-guest.sh) on this very machine, for one that is thrown away afterwards: a CI runner,
# or a container that runs systemd. The release gate runs it in a fresh VM; this needs no KVM, so every change gets it
# (UPG-19 of the reassessment of 0.25.0).
#
#   sudo PAAS_THROWAWAY=yes poc/upgrade-here.sh [PREVIOUS-TAG]      default: the newest release before this version
#   PAAS_FULL_DISK=no      without the case that fills the disk: a hosted runner that cannot write its own log ends the job
set -euo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
[[ ${PAAS_THROWAWAY:-} == yes ]] || { echo "this installs the platform here, upgrades it, kills upgrades and changes the firewall: PAAS_THROWAWAY=yes says this machine is thrown away afterwards" >&2; exit 2; }
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 2; }
[[ ! -e /etc/paas && ! -e /var/lib/paas ]] || { echo "the platform is, or was, installed here: this is no throwaway machine" >&2; exit 2; }
git config --global --add safe.directory "$HERE"
this=$(sed -n 's/^VERSION = "\([^"]*\)".*/\1/p' "$HERE/pctl/pctl.py" | head -1)
prev=${1:-$(git -C "$HERE" tag -l 'v[0-9]*' --sort=-v:refname | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | grep -vx "v$this" \
  | while read -r t; do [[ $(printf '%s\n' "${t#v}" "$this" | sort -V | head -1) != "${t#v}" ]] || { echo "$t"; break; }; done)}
[[ -n $prev ]] || { echo "no release tag before $this in this checkout (git fetch --tags)" >&2; exit 2; }
echo "from $prev to $this"
# what a hosted runner has and a server that gets the platform does not
export DEBIAN_FRONTEND=noninteractive
command -v podman >/dev/null && apt-get remove -y -qq podman >/dev/null
systemctl stop docker.socket docker.service 2>/dev/null || true      # up to 0.26 a server that had Docker was refused for its bridge
ip link delete docker0 2>/dev/null || true
mkdir -p /run/sshd; ssh-keygen -A >/dev/null; systemctl start ssh.service      # nobody logs in to a runner, but to a server
command -v jq >/dev/null || { apt-get update -qq; apt-get install -y -qq jq >/dev/null; }
rm -rf /opt/platform /opt/previous; mkdir -p /opt/platform /opt/previous
tar -C "$HERE" --exclude=./.git -cf - . | tar -C /opt/platform --no-same-owner -xf -      # root's, as in the gate's VM
git -C "$HERE" archive "$prev" | tar -C /opt/previous -xf -
unset SUDO_UID      # up to 0.25 an installation by an account without a role ended half way (R14-366): GitHub's runner is one
exec bash /opt/platform/poc/upgrade-test-guest.sh
