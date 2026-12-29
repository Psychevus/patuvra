#!/usr/bin/env bash
# Takes the power away from an installed server in the middle of its deploys, three times, and looks at what comes back
# (run on the host by poc/install-test.sh --upgrade-from, after the upgrade test's guest script). The virtual machine is
# killed, not shut down: whatever was not on its disk is gone, as when a real server loses power, so this is what proves
# that the platform's records are written through to the disk (the unit tests cannot: a killed program loses nothing).
# The guest's half is poc/crash-guest.py (load, after).
set -uo pipefail
D=${PAAS_POC_DIR:?the test VM directory} UNIT=${PAAS_POC_UNIT:?the test VM unit}
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
[[ $UNIT == *install-test* || $UNIT == *poc* ]] || { echo "$UNIT is not a test VM" >&2; exit 2; }
S="ssh -F $D/ssh/config poc"
fails=0 without=""
$S 'sudo test -s /var/lib/paas/apps/hello/production/active.json' || without="there is no app to deploy (see the upgrade test before this)"
for cut in 1 2 3; do
  t0=$(date +%s) out=$D/logs/power-cut-$cut.log
  if [[ -n $without ]]; then echo "not run: $without"; false; else
    $S 'sudo rm -f /var/lib/paas-test/power-cut.json; sudo systemctl reset-failed crash-load 2>/dev/null
        sudo systemd-run -q --unit=crash-load python3 -I /opt/platform/poc/crash-guest.py load'
    for _ in $(seq 60); do $S 'sudo test -s /var/lib/paas-test/power-cut.json' && break; sleep 2; done     # one release has ended
    sleep $((20 + cut * 7))                # some releases later, and not at the same place each time
    load=$($S 'systemctl is-active crash-load; sudo cat /var/lib/paas-test/power-cut.json; sudo journalctl -u crash-load -o cat -n 40' 2>&1)
    printf -- '-- the load just before (it must run, with a release that ended):\n%s\n' "$load"
    echo "-- the power goes $(date -u +%H:%M:%S)"
    systemctl kill -s KILL "$UNIT"
    for _ in $(seq 50); do systemctl is-active -q "$UNIT" || break; sleep 0.2; done
    systemctl reset-failed "$UNIT" 2>/dev/null
    "$HERE/vm/create.sh" >/dev/null
    for _ in $(seq 120); do $S true 2>/dev/null && break; sleep 1; done
    echo "-- the power is back $(date -u +%H:%M:%S)"
    if [[ $load == active$'\n{'* ]]; then $S 'sudo python3 -I /opt/platform/poc/crash-guest.py after'
    else echo "the load had stopped, or no release had ended, before the power went: this says nothing about the power cut"; false; fi
  fi > "$out" 2>&1; rc=$?
  if [[ $rc == 0 ]]; then printf 'ok    the power went away in the middle of a deploy, time %d: everything that had ended is there (%ss)\n' "$cut" "$(($(date +%s) - t0))"
  else printf 'FAIL  the power went away in the middle of a deploy, time %d (%ss)\n' "$cut" "$(($(date +%s) - t0))"; tail -n 30 "$out" | sed 's/^/        | /'; fails=$((fails + 1)); fi
done
exit $((fails > 0))
