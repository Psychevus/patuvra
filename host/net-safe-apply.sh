#!/usr/bin/env bash
# Change the network configuration of a remote server without betting the only way in on it. Root, on the host.
#   host/net-safe-apply.sh NEW.yaml [--target /etc/netplan/NAME.yaml] [--rollback-after SECONDS] [--check]
#   --check: validate and show what would be verified, change nothing
#
# 1. Validates NEW.yaml: `netplan generate` into a scratch root (nothing in /etc or /run is touched).
# 2. Takes a checkpoint (host/checkpoint.sh) and keeps a copy of the current file.
# 3. Arms an independent rollback: a transient systemd timer owned by PID 1, not by this shell or the SSH
#    session, that puts the old file back and re-applies it after SECONDS (default 300) unless disarmed.
#    If this session dies, the network breaks or the checks below hang, the server heals itself.
# 4. Applies in a transient systemd unit (the apply finishes even if the session drops mid-way).
# 5. Verifies every family the new file configures: address present, default route, gateway answers,
#    DNS answers, outbound HTTPS works; and that sshd still listens. Then compares with the old state.
# 6. Disarms the rollback only when every check passed; on a failed check it rolls back immediately.
# The interface name is read from the file, never assumed. Works for IPv4-only files too.
set -euo pipefail
export LC_ALL=C.UTF-8 PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"; unset LANGUAGE CDPATH; umask 022      # the same for whoever calls (host/os.sh)
for v in ${!DOCKER_@} ${!COMPOSE_@}; do [[ $v == DOCKER_CONFIG ]] || unset "$v"; done; export DOCKER_CONTEXT=default
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
NEW=${1:?usage: net-safe-apply.sh NEW.yaml [--target FILE] [--rollback-after SECONDS]}; shift
TARGET=""; AFTER=300; CHECK=0
while [[ $# -gt 0 ]]; do case $1 in --target) TARGET=$2; shift 2 ;; --rollback-after) AFTER=$2; shift 2 ;; --check) CHECK=1; shift ;; *) echo "unknown $1" >&2; exit 2 ;; esac; done
[[ -n $TARGET ]] || TARGET=/etc/netplan/$(basename "$NEW" | sed 's/\.new$//')
[[ $TARGET == /etc/netplan/*.yaml ]] || { echo "target must be /etc/netplan/*.yaml (got $TARGET)" >&2; exit 2; }
REPO=$(cd "$(dirname "$0")/.." && pwd)
# the copy the rollback timer puts back, and the log, live where only root writes: up to 0.21.0 they were in
# /var/lib/paas/net-changes, so the console broker could replace before.yaml in the 300 s before root installed it
# into /etc/netplan, or plant links at the predictable names root then wrote through
NET_KEEP=${PAAS_NET_KEEP:-/var/lib/paas-net-changes}
[[ -L $NET_KEEP ]] && { echo "$NET_KEEP is a symbolic link: refusing it" >&2; exit 1; }
install -d -m 700 "$NET_KEEP" && chmod 700 "$NET_KEEP"
STAMP=$(date -u +%Y%m%dT%H%M%SZ); KEEP=$NET_KEEP/$STAMP
mkdir -m 700 "$KEEP" || { echo "$KEEP exists already: run it again in a second" >&2; exit 1; }
log() { printf '%s %s\n' "$(date -u +%T)" "$*" | tee -a "$KEEP/log"; }

# --- 1. validate
scratch=$(mktemp -d); trap 'rm -rf "$scratch"' EXIT
install -d "$scratch/etc/netplan"; for f in /etc/netplan/*.yaml; do [[ $f == "$TARGET" ]] || install -m 600 "$f" "$scratch/etc/netplan/"; done
install -m 600 "$NEW" "$scratch/etc/netplan/$(basename "$TARGET")"
netplan generate --root-dir "$scratch" || { log "FAIL: netplan rejects the new configuration"; exit 1; }
iface=$(ls "$scratch/run/systemd/network/" | sed -n 's/^10-netplan-\(.*\)\.network$/\1/p' | xargs)   # from the generated units, never assumed
gen=$(cat "$scratch"/run/systemd/network/10-netplan-*.network)
want4=$(sed -n 's/^Address=\([0-9.]*\)\/.*/\1/p' <<<"$gen" | head -1)
want6=$(sed -n 's/^Address=\([0-9a-fA-F:]*:[0-9a-fA-F:]*\)\/.*/\1/p' <<<"$gen" | head -1)
gw4=$(awk '/^\[Route\]/{d="";g=""} /^Destination=/{d=$0} /^Gateway=/{g=$0; if (d=="Destination=0.0.0.0/0") print substr(g,9)}' <<<"$gen" | head -1)
gw6=$(awk '/^\[Route\]/{d="";g=""} /^Destination=/{d=$0} /^Gateway=/{g=$0; if (d=="Destination=::/0") print substr(g,9)}' <<<"$gen" | head -1)
log "validated: interface(s) ${iface:-?}; IPv4 ${want4:-none} via ${gw4:-none}; IPv6 ${want6:-none} via ${gw6:-none}"
[[ -n $want4 || -n $want6 ]] || { log "FAIL: the new file configures no address"; exit 1; }
if [[ $CHECK == 1 ]]; then diff -u "$TARGET" "$NEW" | tee -a "$KEEP/log" || true; log "check only: nothing changed"; exit 0; fi

# --- 2. checkpoint + copies
"$REPO/host/checkpoint.sh" "net-$STAMP" >/dev/null 2>&1 && log "checkpoint net-$STAMP" || log "WARN: checkpoint failed (continuing: the copy below is enough to roll back)"
install -m 600 "$TARGET" "$KEEP/before.yaml"; install -m 600 "$NEW" "$KEEP/after.yaml"
ip -j addr > "$KEEP/addr-before.json"; { ip -4 route; ip -6 route; } > "$KEEP/routes-before.txt"

# --- 3. independent rollback (owned by PID 1)
unit=paas-net-rollback-$STAMP
systemd-run --quiet --unit="$unit" --on-active="$AFTER" --timer-property=AccuracySec=1s \
  /bin/sh -c "install -m 600 '$KEEP/before.yaml' '$TARGET' && netplan apply && logger -t paas-net 'rolled back $STAMP'"
log "rollback armed: $unit.timer fires in ${AFTER}s unless disarmed (systemctl stop $unit.timer)"
rollback_now() { log "ROLLING BACK: $*"; systemctl start "$unit.service"; sleep 3; ip -br addr show "${iface%% *}" | tee -a "$KEEP/log"; exit 1; }

# --- 4. apply (detached from this session)
install -m 600 "$NEW" "$TARGET"
systemd-run --quiet --unit="paas-net-apply-$STAMP" --wait --collect netplan apply || rollback_now "netplan apply failed"
log "applied"; sleep 4

# --- 5. verify
fails=0; chk() { local what=$1; shift; if "$@" >/dev/null 2>&1; then log "  ok   $what"; else log "  FAIL $what"; fails=$((fails+1)); fi; }
for _ in 1 2 3 4 5; do [[ $(ip -6 neigh show "$gw6" 2>/dev/null) == *REACHABLE* ]] && break; [[ -z $gw6 ]] && break; ping -6 -c1 -W1 "$gw6" >/dev/null 2>&1 || sleep 1; done
if [[ -n $want4 ]]; then
  chk "IPv4 address $want4 present" sh -c "ip -4 addr | grep -q 'inet $want4/'"
  chk "IPv4 default route" sh -c "ip -4 route show default | grep -q ."
  [[ -n $gw4 ]] && chk "IPv4 gateway answers" ping -4 -c 2 -W 2 "$gw4"
  chk "IPv4 outbound HTTPS" curl -4 -sS -o /dev/null -m 8 https://www.cloudflare.com/
fi
if [[ -n $want6 ]]; then
  chk "IPv6 address $want6 present" sh -c "ip -6 addr | grep -qi 'inet6 $want6/'"
  chk "IPv6 default route" sh -c "ip -6 route show default | grep -q ."
  [[ -n $gw6 ]] && chk "IPv6 gateway answers" ping -6 -c 2 -W 2 "$gw6"
  chk "IPv6 source address is $want6" sh -c "ip -6 route get 2606:4700:4700::1111 | grep -qi 'src $want6'"
  chk "IPv6 outbound HTTPS" curl -6 -sS -o /dev/null -m 8 https://www.cloudflare.com/
fi
chk "DNS resolves" getent hosts www.cloudflare.com
. "$(dirname "${BASH_SOURCE[0]}")/ssh-ports.sh"
for p in $(ssh_ports); do chk "sshd still listening on $p" listening_on "$p"; done
ip -j addr > "$KEEP/addr-after.json"; { ip -4 route; ip -6 route; } > "$KEEP/routes-after.txt"
diff "$KEEP/routes-before.txt" "$KEEP/routes-after.txt" > "$KEEP/routes.diff" || true
[[ $fails -eq 0 ]] || rollback_now "$fails check(s) failed"

# --- 6. disarm
systemctl stop "$unit.timer" && log "rollback disarmed; change kept. Record: $KEEP"
command -v etckeeper >/dev/null && etckeeper commit "network: $(basename "$TARGET") changed by net-safe-apply ($STAMP)" >/dev/null 2>&1 || true
