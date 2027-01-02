#!/usr/bin/env bash
# Checkpoint before a potentially disruptive operation (ADR-0009). Root, on the host.
#   host/checkpoint.sh LABEL     create one; prints its directory
#   host/checkpoint.sh list      newest last
# A checkpoint holds:
#   * an etckeeper commit of /etc (diff later with: git -C /etc diff <commit>)
#   * host/backup-config.sh output (/etc tarball, packages, firewall, units, sysctl, sockets, mounts)
#   * Patuvra state (/var/lib/paas without backup data) and the installed control plane, without age, restic and Python's bytecode
#   * Docker inventory with image digests
#   * the platform repo HEAD, and a manifest with restore steps
# Each checkpoint is about 10 MB. The newest 50 are kept; older checkpoint directories (*-cp-*)
# are removed. Other backups are never touched.
set -euo pipefail
export LC_ALL=C.UTF-8 PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"; unset LANGUAGE CDPATH; umask 022      # the same for whoever calls (host/os.sh)
for v in ${!DOCKER_@} ${!COMPOSE_@}; do [[ $v == DOCKER_CONFIG ]] || unset "$v"; done; export DOCKER_CONTEXT=default
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
REPO_DIR=$(cd "$(dirname "$0")/.." && pwd)
ROOT=/root/backups
KEEP=${CHECKPOINT_KEEP:-50}

case ${1:-} in
  ""|-h|--help) sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
  list) ls -1d "$ROOT"/*-cp-* 2>/dev/null | while read -r d; do
          printf '%s  %s\n' "$(basename "$d")" "$(sed -n 's/^etc commit: //p' "$d/MANIFEST.md" 2>/dev/null)"; done
        exit 0 ;;
esac
label=$(tr -c 'A-Za-z0-9._-' '-' <<<"$1" | sed 's/-*$//' | cut -c1-48)
[[ -n $label ]] || { echo "label required" >&2; exit 2; }

etc_commit="none (etckeeper not installed)"
if command -v etckeeper >/dev/null && [[ -d /etc/.git ]]; then
  etckeeper commit -m "checkpoint: $label" >/dev/null 2>&1 || true      # no-op when nothing changed
  etc_commit=$(git -C /etc rev-parse --short HEAD)
fi

B=$("$REPO_DIR/host/backup-config.sh" "cp-$label")
tar -C / --exclude=var/lib/paas/backup -czf "$B/paas-state.tar.gz" var/lib/paas 2>/dev/null || true
tar -C / --exclude=usr/local/lib/patuvra/tools --exclude=__pycache__ -czf "$B/control-plane.tar.gz" usr/local/lib/patuvra usr/local/share/patuvra 2>/dev/null || true
if command -v docker >/dev/null; then
  { echo "## containers"; docker ps -a --format '{{.Names}}\t{{.Image}}\t{{.Status}}'
    echo "## images"; docker images --digests --format '{{.Repository}}:{{.Tag}}\t{{.Digest}}\t{{.ID}}'
    echo "## networks"; docker network ls --format '{{.Name}}\t{{.Driver}}'; } > "$B/docker.txt" 2>&1 || true
fi
repo_head=$(git -C "$REPO_DIR" rev-parse --short HEAD 2>/dev/null || echo none)
git -C "$REPO_DIR" status --short > "$B/repo-status.txt" 2>/dev/null || true

cat > "$B/MANIFEST.md" <<EOF
# Checkpoint $label
created: $(date -u +%FT%TZ)
etc commit: $etc_commit
platform repo: $repo_head (uncommitted files: $(grep -c . "$B/repo-status.txt" || true))
pctl: $(pctl version 2>/dev/null || echo n/a)

## Restore (pick what the failed operation touched)
* one /etc file:     git -C /etc show $etc_commit:<path relative to /etc> > /etc/<path>
* all of /etc diff:  git -C /etc diff $etc_commit        (review, then checkout the paths you need)
* /etc from tarball: tar -xzf etc.tar.gz -C /tmp/restore && compare before copying back
* keys (keys.list): age -d -i /etc/paas/keys/host.agekey keys.host.age | tar -xz -C /tmp/restore
                    (or keys.owner.age with the owner's vault identity, on the owner's computer)
* control plane:     tar -xzf control-plane.tar.gz -C /   (then: systemctl daemon-reload; age and restic are not in it: ./install.sh --upgrade)
                    (nor is Python's bytecode, which is made of the modules: pctl doctor says so and names the command)
* Patuvra state:     systemctl stop 'paas-*.timer'; tar -xzf paas-state.tar.gz -C /; pctl reconcile
* firewall:          compare ufw-status.txt / iptables.rules with the live rules
EOF
(cd "$B" && rm -f SHA256SUMS && sha256sum -- * > .sums && mv .sums SHA256SUMS)

ls -1d "$ROOT"/*-cp-* 2>/dev/null | head -n -"$KEEP" | while read -r old; do rm -rf -- "$old"; done
echo "$B"
