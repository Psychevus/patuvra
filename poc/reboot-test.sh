#!/usr/bin/env bash
# Reboot-recovery test (run on the host after poc/e2e.sh). Reboots the PoC VM with all timers
# enabled and measures time until every app serves again with its secrets.
set -uo pipefail
# PAAS_POC_DIR: the test VM's directory (poc/release-gate.sh passes the install-test VM's). Never a live build VM.
D=${PAAS_POC_DIR:-/var/lib/paas-poc}
port=$(awk '$1 == "Port" {print $2}' "$D/ssh/config" 2>/dev/null)
[[ -n $port && $port != 2223 ]] || { echo "no test VM in $D (or it is the build VM's port 2223)" >&2; exit 2; }
# on a host that runs the platform itself, 2222 may belong to its own VMs: only a dedicated test VM's port
[[ $port != 2222 || ! -d /etc/paas ]] || { echo "port 2222 on a host with an installation: pass PAAS_POC_DIR of the test VM" >&2; exit 2; }
S="ssh -F $D/ssh/config poc"
# the VM's JSON is read here, with python3: a fresh Debian 12 has no jq
json() { python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(json.dumps(eval(sys.argv[1], {"d": d})))' "$1"; }
secrets() { $S 'curl -s -H "Host: hello.poc.test" http://127.0.0.1:8080/' | json 'd["secrets"]'; }
$S 'sudo systemctl enable --now paas-reconcile.timer paas-watchdog.timer paas-metrics.timer paas-audit.timer >/dev/null 2>&1; sudo pctl --json status' \
  | json '["%(app)s/%(env)s@%(release)s" % a for a in d["apps"]]'
before=$(secrets)
$S 'sudo systemctl reboot' >/dev/null 2>&1 || true
t0=$(date +%s%3N); sleep 5
until $S 'true' 2>/dev/null; do sleep 1; done; t_ssh=$(date +%s%3N)
until $S 'for h in hello hello-staging other; do [ "$(curl -s -o /dev/null -w %{http_code} -m 2 -H "Host: $h.poc.test" http://127.0.0.1:8080/healthz)" = 200 ] || exit 1; done' 2>/dev/null; do
  (( $(date +%s%3N) - t0 > 300000 )) && { echo "FAIL: not serving after 300 s"; exit 1; }; sleep 0.5; done
t_serve=$(date +%s%3N)
after=$(secrets)
$S 'echo "kernel_boot_to_now=$(cut -d. -f1 /proc/uptime)s"; systemd-analyze | head -1
  echo "paas-boot: $(systemctl is-active paas-boot) | timers: $(systemctl list-timers "paas-*" --no-legend | wc -l)"
  sudo journalctl -b -u docker --no-pager -o cat | grep -m1 -E "restored|secrets-restore" ; sudo journalctl -b --no-pager -o cat | grep -m1 "\"restored\"" | cut -c1-160'
$S 'sudo pctl drift' | json '{"ok": d["ok"], "issues": d["issues"]}'; $S 'sudo pctl audit' | json '{"ok": d["ok"], "findings": [f["kind"] for f in d["findings"]]}'
echo "ssh after $((t_ssh - t0)) ms, all apps serving after $((t_serve - t0)) ms (from reboot command)"
[[ $before == "$after" && $after == *API_TOKEN* ]] && echo "PASS reboot: secrets restored ($after)" || { echo "FAIL reboot: secrets before=$before after=$after"; exit 1; }
