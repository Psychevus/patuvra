#!/usr/bin/env bash
# V-SOAK on the host: a disposable VM of its own, the acceptance VM's seed, then tools/soak/soak.py for 72 hours
# inside it, as a transient unit of the guest (the SSH session may end). Never on a server with real apps.
#   poc/soak.sh start [--hours 72]    fresh VM, bootstrap with timers on, seed, start the soak
#   poc/soak.sh status                the soak's unit in the guest and the size of its records so far
#   poc/soak.sh collect OUT           copy the guest's results to OUT and judge them (exit 1 when a criterion fails)
#   poc/soak.sh destroy               remove the VM (poc/vm/destroy.sh)
# Its own directory, unit, port and firewall table, so the release gate's VMs are never touched.
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PAAS_POC_DIR=${PAAS_POC_DIR:-/var/lib/paas-soak}
export PAAS_POC_UNIT=${PAAS_POC_UNIT:-paas-soak-vm}
export PAAS_POC_SSH_PORT=${PAAS_POC_SSH_PORT:-47224}      # never 2222 (the PoC VM) or 2223 (a build VM's forward)
export PAAS_POC_TABLE=${PAAS_POC_TABLE:-paas_soak}
export PAAS_POC_MEM_MB=${PAAS_POC_MEM_MB:-4096}
export PAAS_POC_CPUS=${PAAS_POC_CPUS:-2}
export PAAS_POC_OS=${PAAS_POC_OS:-ubuntu2404}
. "$(dirname "${BASH_SOURCE[0]}")/vm/image.sh"      # IMG
if [[ -z ${PAAS_POC_IMAGES:-} && -f /var/lib/paas-poc/images/$IMG ]]; then export PAAS_POC_IMAGES=/var/lib/paas-poc/images; fi
D=$PAAS_POC_DIR
export POC_SSH_CONFIG=$D/ssh/config
S="ssh -F $D/ssh/config poc"
cmd=${1:-}; shift || true
case $cmd in
  start)
    HOURS=72; [[ ${1:-} == --hours ]] && HOURS=$2
    systemctl stop "$PAAS_POC_UNIT" 2>/dev/null || true
    rm -f "$D/vm/disk.qcow2" "$D/ssh/known_hosts"
    "$REPO/poc/vm/ssh-config.sh"
    "$REPO/poc/vm/create.sh" >/dev/null
    for _ in $(seq 1 60); do $S 'cloud-init status --wait >/dev/null 2>&1 && true' 2>/dev/null && break; sleep 5; done
    "$REPO/poc/sync.sh" >/dev/null
    $S "cd /opt/platform && sudo PAAS_MODE=poc PAAS_MANAGE_UFW=1 PAAS_ENABLE_TIMERS=1 PAAS_ENABLE_CONSOLE=1 host/bootstrap.sh" | tail -1
    $S 'sudo bash /opt/platform/poc/seed.sh' | tail -1
    $S "sudo systemd-run --unit=paas-soak --description='V-SOAK (tools/soak/soak.py)' -p Nice=5 -p Restart=on-failure -p RestartSec=30 \
        /usr/bin/python3 -I /opt/platform/tools/soak/soak.py run --out /root/soak --hours $HOURS --commit '$(git -C "$REPO" describe --always --dirty --abbrev=40 --exclude='*' 2>/dev/null || true)'"
    echo "soak started for $HOURS h in $PAAS_POC_UNIT: poc/soak.sh status; after it ends, poc/soak.sh collect DIR" ;;
  status)
    $S 'sudo systemctl status --no-pager -n 3 paas-soak; sudo python3 -I /opt/platform/tools/soak/soak.py status /root/soak' ;;
  collect)
    OUT=${1:?collect OUT}; install -d -m 0700 "$OUT"
    $S 'sudo tar -C /root -czf - soak' | tar -C "$OUT" -xzf -
    python3 -I "$REPO/tools/soak/soak.py" judge "$OUT/soak" --write ;;
  destroy)
    "$REPO/poc/vm/destroy.sh" ;;
  *) sed -n 2,8p "$0" >&2; exit 2 ;;
esac
