#!/usr/bin/env bash
# Background automation against live workloads, WITHOUT calling the jobs by hand: the systemd timers
# must notice and act on their own. Runs in the PoC VM as root, with E2E_AUTOMATION=1 timers enabled.
# Prints one JSON line per scenario and a summary; exit 0 only if all pass.
set -uo pipefail
PROXY=http://127.0.0.1:8080; STATE=/root/state; fails=0
code() { curl -s -m 5 -o /dev/null -w '%{http_code}' -H "Host: $1" "$PROXY$2"; }
ms() { date +%s%3N; }
report() { echo "{\"scenario\":\"$1\",\"ok\":$2,\"detail\":\"$3\"}"; [[ $2 == true ]] || fails=$((fails+1)); }
for t in reconcile watchdog metrics; do systemctl is-active -q paas-$t.timer || systemctl start paas-$t.timer; done

# 1. watchdog timer heals an app that turned unhealthy (no manual pctl call)
curl -s -m 5 -o /dev/null -H 'Host: hello-staging.poc.test' "$PROXY/sick"
t0=$(ms); healed=false
for _ in $(seq 1 120); do
  st=$(docker ps --filter label=paas.app=hello --filter label=paas.env=staging --format '{{.Status}}' | head -1)
  [[ $st == *"(healthy)"* && $(code hello-staging.poc.test /healthz) == 200 && $(( $(ms) - t0 )) -gt 20000 ]] && { healed=true; break; }
  sleep 1
done
n=$(journalctl -u paas-watchdog.service --since "@$((t0/1000))" -o cat | grep -c 'hello' || true)
report watchdog-heals-unhealthy "$healed" "healthy again after $(( ($(ms) - t0) / 1000 )) s; watchdog runs acting on hello: $n (no manual pctl call)"

# 2. reconcile timer applies a signed commit pushed to the state repo (no manual reconcile)
cd "$STATE" && git pull -q
before=$(jq -r .release /var/lib/paas/apps/other/production/active.json)
sed -i 's/^memory = .*/memory = "136m"/' apps/other/paas.toml 2>/dev/null || true
grep -q '^memory = "136m"' apps/other/paas.toml || sed -i '/^\[defaults\]/a memory = "136m"' apps/other/paas.toml
git commit -qam "other: 136m (timer test)" && git push -q
t0=$(ms); applied=false
for _ in $(seq 1 150); do
  now=$(jq -r .release /var/lib/paas/apps/other/production/active.json)
  [[ $now != "$before" ]] && { applied=true; break; }; sleep 1
done
why=""; [[ $applied == true ]] || why="; still $before; the timer's last word: $(journalctl -u paas-reconcile.service --since "@$((t0/1000))" -o cat --no-pager 2>/dev/null | grep -viE '^(Starting|Started|Finished|Deactivated|Consumed)' | tail -2 | tr '\n"' ' ' | cut -c1-300)"
report reconcile-timer-applies-commit "$applied" "new release live $(( ($(ms) - t0) / 1000 )) s after the push (timer period 60 s)$why"

# 3. an interrupted deploy (pctl killed mid-switch) is recovered by the next timer run
git pull -q; sed -i 's/^memory = "136m"/memory = "144m"/' apps/other/paas.toml; git commit -qam "other: 144m (crash test)" && git push -q
systemctl stop paas-reconcile.timer
( pctl reconcile >/dev/null 2>&1 & echo $! > /tmp/rc.pid; wait ) &
for _ in $(seq 1 100); do [[ -f /var/lib/paas/apps/other/production/deploy.json ]] && break; sleep 0.1; done
kill -9 "$(cat /tmp/rc.pid)" 2>/dev/null; sleep 0.5
journal=$( [[ -f /var/lib/paas/apps/other/production/deploy.json ]] && echo present || echo absent)
systemctl start paas-reconcile.timer
t0=$(ms); recovered=false
for _ in $(seq 1 150); do
  [[ ! -f /var/lib/paas/apps/other/production/deploy.json && $(code other.poc.test /healthz) == 200 ]] && \
    [[ $(docker ps -q --filter label=paas.app=other --filter label=paas.env=production | wc -l) == 1 ]] && { recovered=true; break; }
  sleep 1
done
report interrupted-deploy-recovered-by-timer "$recovered" "journal after kill: $journal; consistent again in $(( ($(ms) - t0) / 1000 )) s; serving $(code other.poc.test /healthz)"

# 4. manual operations while timers fire: they serialise on the lock, nothing errors. A unit counts when it failed
# during these operations: one the earlier suites on this VM left failed is named, not counted
failed_paas() { systemctl list-units --failed --no-legend --plain 'paas-*' | awk '{print $1}' | sort; }
before_failed=$(failed_paas | tr '\n' ' ')
t_ops=$(date +%s)
errs=0; said=""
op() { local out; out=$("$@" 2>&1) || { errs=$((errs+1)); [[ -n $said ]] || said="$* -> $(tail -1 <<<"$out" | tr '\n"' ' ' | cut -c1-200)"; }; }
# a rollback by a person stands until they end it (0.26): without the resume the second one has nowhere to go.
# `other`, whose releases are the two of this suite: the browser's leaves `hello` on one that says it cannot be undone
for i in 1 2 3; do op pctl rollback other production; sleep 7; op pctl resume other production; op pctl reconcile; done
new_failed=""
for u in $(failed_paas); do
  since=$(systemctl show -p InactiveEnterTimestampMonotonic --value "$u" 2>/dev/null)
  entered=$(( $(date +%s) - ( $(cut -d. -f1 /proc/uptime) - ${since:-0} / 1000000 ) ))
  [[ " $before_failed " != *" $u "* || $entered -ge $t_ops ]] && new_failed+="$u "
done
f=$(wc -w <<<"$new_failed")
report manual-ops-during-timers "$([[ $errs == 0 && $f == 0 ]] && echo true || echo false)" "manual errors=$errs${said:+ (first: $said)}, units failed meanwhile=$f ${new_failed:+($new_failed)}${before_failed:+; failed before: $before_failed}"

echo "{\"summary\":\"$([[ $fails == 0 ]] && echo ALL PASSED || echo "$fails FAILED")\"}"
exit $((fails > 0))
