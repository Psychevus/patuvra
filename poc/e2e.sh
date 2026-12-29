#!/usr/bin/env bash
# Full reproducibility run on the host: fresh VM disk -> bootstrap -> seed -> acceptance tests.
# Production is untouched; everything happens inside the nested PoC VM.
#   E2E_AUTOMATION=1 poc/e2e.sh   timers + console on from bootstrap (as on production since 0.3.1)
#   E2E_CONSOLE=1 poc/e2e.sh      the console only (the release gate: T35, T37 and T40 test its broker)
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
D=${PAAS_POC_DIR:-/var/lib/paas-poc}
S="ssh -F $D/ssh/config poc"
export POC_SSH_CONFIG=$D/ssh/config
t() { date +%s; }
T0=$(t)
systemctl stop "${PAAS_POC_UNIT:-paas-poc-vm}" 2>/dev/null || true
rm -f "$D/vm/disk.qcow2" "$D/ssh/known_hosts"
"$REPO/poc/vm/create.sh" >/dev/null
for _ in $(seq 1 60); do $S 'cloud-init status --wait >/dev/null 2>&1 && true' 2>/dev/null && break; sleep 5; done
T1=$(t)
"$REPO/poc/sync.sh" >/dev/null
AUTO="PAAS_ENABLE_TIMERS=${E2E_AUTOMATION:-0} PAAS_ENABLE_CONSOLE=${E2E_CONSOLE:-${E2E_AUTOMATION:-0}}"
$S "cd /opt/platform && sudo PAAS_MODE=poc PAAS_MANAGE_UFW=1 $AUTO host/bootstrap.sh" | tail -1
T2=$(t)
$S 'sudo bash /opt/platform/poc/seed.sh' | tail -1
T3=$(t)
set +e
$S 'sudo bash /opt/platform/tests/acceptance/run.sh'
rc=$?
T4=$(t)
if [[ ${E2E_AUTOMATION:-0} == 1 ]]; then   # timers must be back and every job must run cleanly after the suite
  sleep 75; $S 'sudo pctl status | sed -n 2p'
  $S 'sudo pctl --json status' | python3 -I -c 'import json, sys
for j in json.load(sys.stdin)["automation"]["jobs"]: print(j["name"], j.get("result"), j.get("last_run"))'
fi
echo "timings: vm_boot=$((T1 - T0))s bootstrap=$((T2 - T1))s seed=$((T3 - T2))s tests=$((T4 - T3))s total=$((T4 - T0))s"
exit $rc
