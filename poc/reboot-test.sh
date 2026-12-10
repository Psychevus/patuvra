#!/usr/bin/env bash
# Reboot-recovery test (run on the host after poc/e2e.sh). Reboots the PoC VM with all timers
# enabled and measures time until every app serves again with its secrets.
set -uo pipefail
S="ssh -F /var/lib/paas-poc/ssh/config poc"
$S 'sudo systemctl enable --now paas-reconcile.timer paas-watchdog.timer paas-metrics.timer paas-audit.timer >/dev/null 2>&1; sudo pctl --json status | jq -c "[.apps[] | .app+\"/\"+.env+\"@\"+.release]"'
before=$($S 'curl -s -H "Host: hello.poc.test" http://127.0.0.1:8080/ | jq -c .secrets')
$S 'sudo systemctl reboot' >/dev/null 2>&1 || true
t0=$(date +%s%3N); sleep 5
until $S 'true' 2>/dev/null; do sleep 1; done; t_ssh=$(date +%s%3N)
until $S 'for h in hello hello-staging other; do [ "$(curl -s -o /dev/null -w %{http_code} -m 2 -H "Host: $h.poc.test" http://127.0.0.1:8080/healthz)" = 200 ] || exit 1; done' 2>/dev/null; do
  (( $(date +%s%3N) - t0 > 300000 )) && { echo "FAIL: not serving after 300 s"; exit 1; }; sleep 0.5; done
t_serve=$(date +%s%3N)
after=$($S 'curl -s -H "Host: hello.poc.test" http://127.0.0.1:8080/ | jq -c .secrets')
$S 'echo "kernel_boot_to_now=$(cut -d. -f1 /proc/uptime)s"; systemd-analyze | head -1
  echo "paas-boot: $(systemctl is-active paas-boot) | timers: $(systemctl list-timers "paas-*" --no-legend | wc -l)"
  sudo journalctl -b -u docker --no-pager -o cat | grep -m1 -E "restored|secrets-restore" ; sudo journalctl -b --no-pager -o cat | grep -m1 "\"restored\"" | cut -c1-160
  sudo pctl drift | jq -c "{ok, issues}"; sudo pctl audit | jq -c "{ok, findings: [.findings[].kind]}"'
echo "ssh after $((t_ssh - t0)) ms, all apps serving after $((t_serve - t0)) ms (from reboot command)"
[[ $before == "$after" && $after == *API_TOKEN* ]] && echo "PASS reboot: secrets restored ($after)" || { echo "FAIL reboot: secrets before=$before after=$after"; exit 1; }
