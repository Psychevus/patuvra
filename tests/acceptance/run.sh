#!/usr/bin/env bash
# Acceptance tests for the lean PaaS proof of concept.
# Run inside the PoC VM as root after host/bootstrap.sh and poc/seed.sh:
#     bash /opt/platform/tests/acceptance/run.sh            # all tests
#     bash /opt/platform/tests/acceptance/run.sh T04 T05    # selected tests
# Results: /var/lib/paas-test/results.jsonl (one JSON object per test).
set -uo pipefail
P=${PAAS_REPO:-/opt/platform}
OUT=/var/lib/paas-test; mkdir -p "$OUT"; RES=$OUT/results.jsonl
. /root/poc-images.env
PROXY=http://127.0.0.1:8080
STATE=/root/state
LG="python3 $P/tests/tools/loadgen.py"
FAILS=0
PROFILE=${PAAS_TEST_PROFILE:-poc}   # poc = isolated VM; production = synthetic workloads on the real host
command -v jq >/dev/null || apt-get install -y -qq jq >/dev/null
# The seeded canary secrets live on tmpfs only (poc/seed.sh). After a host reboot they are re-derived from
# the encrypted secrets file - the source of truth - so leak tests never run against a missing canary file.
if [[ ! -s /run/poc/canaries && -f /root/.poc/recovery.agekey && -f $STATE/apps/hello/secrets.production.env.age ]]; then
  ( umask 077; install -d -m 0700 /run/poc
    age -d -i /root/.poc/recovery.agekey "$STATE/apps/hello/secrets.production.env.age" 2>/dev/null | python3 -I -c '
import re, sys
vals = dict(l.rstrip("\n").split("=", 1) for l in sys.stdin if "=" in l)
print(vals.get("API_TOKEN", "")); m = re.search(r"://[^:/]+:([^@]+)@", vals.get("DATABASE_URL", "")); print(m.group(1) if m else "")
' > /run/poc/canaries )
  echo "canaries re-derived from the encrypted secrets (tmpfs copy was lost, e.g. by a reboot)"
fi
[[ $(grep -c . /run/poc/canaries 2>/dev/null) == 2 ]] || { echo "canary secrets unavailable: leak tests would be meaningless" >&2; exit 2; }

ms()   { date +%s%3N; }
rec()  { jq -nc --arg t "$1" --arg r "$2" --arg d "$3" '{ts:(now|todate),test:$t,result:$r,detail:$d}' >> "$RES"; }
pass() { echo "PASS $1 - $2"; rec "$1" pass "$2"; }
fail() { echo "FAIL $1 - $2"; rec "$1" fail "$2"; FAILS=$((FAILS + 1)); }
# a test that cannot run here says so: SKIP is never counted as a pass (tools/release/evidence.py refuses it in the gate)
skip() { echo "SKIP $1 - $2"; rec "$1" skip "$2"; }
check(){ local t=$1 d=$2; shift 2; if "$@"; then pass "$t" "$d"; else fail "$t" "$d"; fi; }
get()  { curl -s -m 5 -H "Host: $1" "$PROXY$2"; }
code() { curl -s -m 5 -o /dev/null -w '%{http_code}' -H "Host: $1" "$PROXY$2"; }
ver()  { get "$1" / | jq -r '.version // "none"' 2>/dev/null; }
# until_ok SECONDS 'shell condition' - the condition string is re-evaluated on every iteration
until_ok() { local t=$1 cond=$2; local end=$((SECONDS + t)); until eval "$cond" >/dev/null 2>&1; do ((SECONDS >= end)) && return 1; sleep 0.25; done; }
cname(){ docker ps --filter "label=paas.app=$1" --filter "label=paas.env=$2" --format '{{.Names}}' | head -1; }
cid()  { docker ps --no-trunc --filter "label=paas.app=$1" --filter "label=paas.env=$2" --format '{{.ID}}' | head -1; }
dx()   { docker exec "$(cname "$1" "$2")" python -c "$3" 2>&1; }
active_rel() { jq -r .release "/var/lib/paas/apps/$1/$2/active.json"; }
set_image() { sed -i -E "s|^(    image: ).*|\1$2|" "$STATE/apps/$1/compose.yaml"; }
commit() { local msg=$1; shift; (cd "$STATE" && "$@" && git add -A && git commit -q -m "$msg" && git push -q origin main); }
py_probe='import socket,sys
try:
    socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=2).close(); print("REACHABLE")
except Exception as e: print("BLOCKED", type(e).__name__)'
# a person's rollback holds until a person ends it (0.26): what `pctl reconcile` alone did up to 0.25
forward() { pctl resume "$1" "$2" >/dev/null 2>&1; pctl reconcile >/dev/null 2>&1; }
probe(){ docker exec "$(cname "$1" "$2")" python -c "$py_probe" "$3" "$4" 2>&1 | tail -1; }

SEL=("$@")
run() { local t=$1; if ((${#SEL[@]} == 0)) || [[ " ${SEL[*]} " == *" $t "* ]]; then echo "--- $t"; "$t"; fi; }

# ------------------------------------------------------------------------------ tests
T01() { local o; local -x PAAS_TIMERS_HELD=1         # this suite holds the timers: the bootstrap would start them again (0.26)
  if [[ $PROFILE == production ]]; then o=$(cd $P && PAAS_MODE=production PAAS_MANAGE_UFW=0 PAAS_ENABLE_TIMERS=0 host/bootstrap.sh 2>&1)
  else o=$(cd $P && PAAS_MODE=poc PAAS_MANAGE_UFW=1 host/bootstrap.sh 2>&1); fi
  grep '^\[bootstrap\] changed:' <<<"$o" || true      # what changed, in the log (gate 0.23.0 r1 kept only the last line)
  check T01 "bootstrap re-run is idempotent: $(tail -1 <<<"$o")" grep -q "changed=0" <<<"$(tail -1 <<<"$o")"; }

T02() { local t0 t1 rc; t0=$(ms); pctl reconcile > "$OUT/t02.json"; rc=$?; t1=$(ms)
  check T02 "reconcile from signed Git commit deployed hello/production, hello/staging, other/production in $((t1 - t0)) ms" \
    test "$rc" = 0 -a "$(ver hello.poc.test)" = v1 -a "$(ver hello-staging.poc.test)" = v1 -a "$(ver other.poc.test)" = v1; }

T03() { local tok dbpw want_tok want_db got
  tok=$(sed -n 1p /run/poc/canaries); dbpw=$(sed -n 2p /run/poc/canaries)
  want_tok=$(printf %s "$tok" | sha256sum | cut -c1-12)
  want_db=$(printf %s "postgres://app:$dbpw@db.internal:5432/app" | sha256sum | cut -c1-12)
  got=$(get hello.poc.test / | jq -c .secrets)
  local st; st=$(get hello-staging.poc.test / | jq -c .secrets)
  check T03 "secrets delivered as files to production only (prod=$got staging=$st)" \
    test "$got" = "{\"API_TOKEN\":\"$want_tok\",\"DATABASE_URL\":\"$want_db\"}" -a "$st" = "{}"; }

T04() { $LG "$PROXY/" hello.poc.test 25 8 "$OUT/t04.json" >/dev/null & local lg=$!
  sleep 4; commit "hello -> v2" set_image hello "$V2"; local t0; t0=$(ms); pctl reconcile >/dev/null; local t1; t1=$(ms); wait $lg
  local e r; e=$(jq .errors "$OUT/t04.json"); r=$(jq '.releases|length' "$OUT/t04.json")
  check T04 "blue/green v1->v2 under load: $(jq -c '{requests,errors,rps,p95_ms,max_ms}' "$OUT/t04.json"), $r releases served, deploy $((t1 - t0)) ms" \
    test "$e" = 0 -a "$r" = 2 -a "$(ver hello.poc.test)" = v2; }

T05() { $LG "$PROXY/" hello.poc.test 20 8 "$OUT/t05.json" >/dev/null & local lg=$!
  sleep 3; commit "hello -> v3 (fails health)" set_image hello "$V3"
  local t0 rc t1; t0=$(ms); pctl reconcile >/dev/null 2>&1; rc=$?; t1=$(ms); wait $lg
  # hello keeps files in a volume the release that serves uses too: such a release is not tried again by itself
  local again; again=$(pctl reconcile 2>/dev/null | jq -r '.waiting[]' | grep -c "failed at health: it is not tried again by itself (it writes to a volume")
  local class; class=$(pctl --json explain hello production | jq -r '.state + ":" + (.failure.class // "none")')
  check T05 "unhealthy v3 rejected in $((t1 - t0)) ms (rc=$rc), v2 kept serving: $(jq -c '{requests,errors}' "$OUT/t05.json"); retry suppressed=$again; explain=$class" \
    test "$rc" != 0 -a "$(jq .errors "$OUT/t05.json")" = 0 -a "$(ver hello.poc.test)" = v2 -a "$again" -ge 1 -a "${class%%:*}" = rejected -a "${class#*:}" != none -a "${class#*:}" != unknown; }

T06() { $LG "$PROXY/" hello.poc.test 15 8 "$OUT/t06.json" >/dev/null & local lg=$!
  sleep 2; local t0 t1; t0=$(ms); pctl rollback hello production >/dev/null; t1=$(ms); wait $lg
  local v; v=$(ver hello.poc.test)
  commit "hello -> v2 (the release that was left)" set_image hello "$V2"; pctl reconcile >/dev/null 2>&1; pctl reconcile >/dev/null 2>&1
  local held; held=$(ver hello.poc.test); forward hello production
  check T06 "rollback to previous immutable release ($v) in $((t1 - t0)) ms with $(jq .errors "$OUT/t06.json") errors; it holds over two reconciles ($held); after pctl resume: $(ver hello.poc.test)" \
    test "$v" = v1 -a "$(jq .errors "$OUT/t06.json")" = 0 -a "$held" = v1 -a "$(ver hello.poc.test)" = v2; }

T07() { (cd "$STATE" && set_image hello "$V1" && git add -A && git -c commit.gpgsign=false commit -q -m "UNSIGNED change" && git push -q origin main)
  pctl reconcile >/dev/null 2>&1
  local v; v=$(ver hello.poc.test)
  local ev; ev=$(grep -c '"stage": "signature"' /var/lib/paas/events.jsonl)
  commit "restore v2 (signed)" set_image hello "$V2"; pctl reconcile >/dev/null 2>&1
  check T07 "unsigned commit refused (still $v, signature events=$ev); signed commit accepted again" \
    test "$v" = v2 -a "$ev" -ge 1 -a "$(ver hello.poc.test)" = v2; }

T08() { commit "other: privileged + public port" sed -i '/user: "10001:10001"/a\    privileged: true\n    ports: ["9000:8080"]' "$STATE/apps/other/compose.yaml"
  local before; before=$(active_rel other production)
  local out; out=$(pctl reconcile 2>&1); local rc=$?
  local after; after=$(active_rel other production)
  commit "other: revert" sed -i '/privileged: true/d; /ports: \["9000:8080"\]/d' "$STATE/apps/other/compose.yaml"
  pctl reconcile >/dev/null 2>&1
  local blocked; blocked=$(grep -c "'privileged' is not allowed" <<<"$out")
  check T08 "policy blocked privileged+ports change (rc=$rc, violations reported=$blocked, release unchanged=$([[ $before == "$after" ]] && echo yes)), app still serving $(code other.poc.test /)" \
    bash -c "[[ $rc != 0 && $before == $after && $blocked -ge 1 ]]"; }

T09() { local oc oip sip gw a b c d e f
  oc=$(cname other production); oip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$oc" | awk '{print $1}')
  sip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$(cname hello staging)" | awk '{print $1}')
  gw=$(docker network inspect paas.hello.production -f '{{(index .IPAM.Config 0).Gateway}}')
  a=$(probe hello production "$oc" 8080); b=$(probe hello production "$oip" 8080)
  c=$(probe hello production "$sip" 8080); d=$(probe hello production "$gw" 22)
  e=$(probe hello production 1.1.1.1 443)
  f=$(docker exec "$(cname hello production)" python -c "import urllib.request as u
r=u.Request('http://paas-edge-caddy-1:8080/', headers={'Host':'ops.poc.test'})
try: print(u.urlopen(r, timeout=3).status)
except Exception as x: print(getattr(x,'code',x))" 2>&1 | tail -1)
  # the containers->host ufw rule (A3) is applied on both profiles since 2026-12-01; a host without it
  # (PAAS_EXPECT_HOST_REACHABLE=1) reports the known gap instead
  local want_d=BLOCKED; [[ ${PAAS_EXPECT_HOST_REACHABLE:-0} == 1 ]] && want_d=REACHABLE
  # the proxy listens on no Docker network since 0.6 (unix-socket front door): apps cannot reach it at all
  check T09 "isolation: other by name=$a, other by IP=$b, same-app staging=$c, host sshd via gateway=$d (expected $want_d on $PROFILE), internet egress=$e, proxy from an app container=$f" \
    bash -c "[[ '$a' == BLOCKED* && '$b' == BLOCKED* && '$c' == BLOCKED* && '$d' == $want_d* && '$e' == REACHABLE && '$f' == *'Connection refused'* ]]"; }

T10() { local id cg mem cpu pids threads
  id=$(cid hello production); cg=/sys/fs/cgroup/system.slice/docker-$id.scope
  mem=$(cat "$cg/memory.max"); cpu=$(cat "$cg/cpu.max"); pids=$(cat "$cg/pids.max")
  threads=$(dx hello production 'import threading,time
n=0
try:
    for i in range(1000):
        threading.Thread(target=time.sleep, args=(3,), daemon=True).start(); n+=1
except RuntimeError: pass
print(n)' | tail -1)
  # what the watchdog has counted of it (R14-76): it compares with its last look, so it looks once before and once after
  local ooms='[._mem.past["hello/production (web)"].kills[]?[1]] | add // 0' told0; pctl watchdog >/dev/null 2>&1; told0=$(jq "$ooms" /var/lib/paas/watchdog.json)
  $LG "$PROXY/" other.poc.test 20 4 "$OUT/t10.json" >/dev/null & local lg=$!
  sleep 2; local rc0; rc0=$(docker inspect -f '{{.RestartCount}}' "$(cname hello production)")
  get hello.poc.test "/mem?mb=100" >/dev/null; get hello.poc.test "/mem?mb=100" >/dev/null
  local t0; t0=$(ms); sleep 1
  until_ok 30 '[ "$(code hello.poc.test /healthz)" = 200 ]'; local t1; t1=$(ms); wait $lg
  local rc1 oom; rc1=$(docker inspect -f '{{.RestartCount}}' "$(cname hello production)")
  oom=$(journalctl -k --since "-2 min" --no-pager | grep -c "Memory cgroup out of memory")
  pctl watchdog >/dev/null 2>&1; local told; told=$(( $(jq "$ooms" /var/lib/paas/watchdog.json) - told0 ))
  grep -q '"container.out_of_memory".*"hello"' /var/lib/paas/events.jsonl || told=0
  # and a unit of the server that is no container, as the platform's own are
  systemd-run -q --wait --collect --unit=t10-memory -p MemoryMax=30M -p MemorySwapMax=0 python3 -c 'b"x" * (200 << 20)' >/dev/null 2>&1
  journalctl --sync; pctl watchdog >/dev/null 2>&1; local unit; unit=$(jq '[._mem.past["t10-memory.service"].kills[]?[1]] | add // 0' /var/lib/paas/watchdog.json)
  check T10 "limits mem=$mem cpu='$cpu' pids=$pids, threads capped at $threads; 200MB alloc OOM-killed (kernel oom=$oom, restarts $rc0->$rc1, told=$told, a unit=$unit), recovered in $((t1 - t0)) ms; neighbour 'other' $(jq -c '{requests,errors,p95_ms}' "$OUT/t10.json")" \
    bash -c "[[ $mem == 134217728 && '$cpu' == '50000 100000' && $pids == 128 && $threads -lt 128 && $oom -ge 1 && $rc1 -gt $rc0 && $told -ge 1 && $unit -ge 1 && $(jq .errors "$OUT/t10.json") == 0 ]]"; }

T11() { local rc0; rc0=$(docker inspect -f '{{.RestartCount}}' "$(cname hello production)")
  get hello.poc.test /crash >/dev/null; local t0; t0=$(ms); sleep 0.3
  until_ok 30 '[ "$(code hello.poc.test /healthz)" = 200 ]'; local t1; t1=$(ms)
  local rc1; rc1=$(docker inspect -f '{{.RestartCount}}' "$(cname hello production)")
  check T11 "process crash -> restarted by runtime policy, serving again in $((t1 - t0)) ms (restarts $rc0->$rc1)" test "$rc1" -gt "$rc0"; }

T12() { get hello.poc.test /sick >/dev/null
  until_ok 90 '[ "$(docker inspect -f {{.State.Health.Status}} "$(cname hello production)")" = unhealthy ]'
  local t0; t0=$(ms); local w; w=$(pctl watchdog | jq -c .actions)
  until_ok 40 '[ "$(docker inspect -f {{.State.Health.Status}} "$(cname hello production)")" = healthy ]'; local t1; t1=$(ms)
  check T12 "unhealthy container detected and restarted by watchdog $w, healthy again in $((t1 - t0)) ms" grep -q restarted <<<"$w"; }

T13() { local bad; bad=$(active_rel hello production)
  for i in 1 2 3 4; do get hello.poc.test /crash >/dev/null; sleep 0.5; until_ok 30 '[ "$(code hello.poc.test /healthz)" = 200 ]'; done
  local w; w=$(pctl watchdog | jq -c .actions)
  local v; v=$(ver hello.poc.test); pctl reconcile >/dev/null 2>&1; local v2; v2=$(ver hello.poc.test)
  local marked; marked=$([[ -f /var/lib/paas/apps/hello/production/failed/$bad ]] && echo yes || echo no)
  pctl reconcile --retry-failed >/dev/null 2>&1; rm -f "/var/lib/paas/apps/hello/production/failed/$bad"
  check T13 "crash-loop ($w) -> automatic rollback to $v; reconcile did not re-apply bad release (still $v2, marked failed=$marked); restored $(ver hello.poc.test)" \
    bash -c "[[ $v == v1 && $v2 == v1 && $marked == yes ]]"; }

T14() { local base rogue loop
  base=$(pctl audit | jq -c '{ok, findings: [.findings[] | .kind]}')
  docker run -d --name rogue -p 0.0.0.0:9999:8080 "$V1" >/dev/null 2>&1
  docker run -d --name implicit -p 9998:8080 "$V1" >/dev/null 2>&1
  rogue=$(pctl audit | jq -c '[.findings[] | select(.detail|test("rogue|implicit")) | .kind + ":" + .detail]')
  loop=$(docker port implicit 8080/tcp | head -1)
  docker rm -f rogue implicit >/dev/null
  check T14 "audit clean=$base; injected rogue container flagged $rogue; implicit -p bound to $loop (daemon default 127.0.0.1)" \
    bash -c "[[ '$base' == *'\"ok\":true'* && '$rogue' == *public_port*rogue* && '$loop' == 127.0.0.1:* ]]"; }

T15() { local hits=0 where="" n src
  # canaries are read with -f from tmpfs, never placed on a command line (would self-match /proc)
  for src in "git --git-dir=/srv/git/state.git log --all -p" "grep -rIaF -f /run/poc/canaries /var/lib/paas /etc/paas" \
             "journalctl --no-pager -o cat" "docker inspect \$(docker ps -aq)" "cat /proc/[0-9]*/cmdline /proc/[0-9]*/environ" \
             "pctl --json status; pctl releases hello production; pctl plan; pctl drift; pctl audit"; do
    n=$(bash -c "$src" 2>/dev/null | grep -aFc -f /run/poc/canaries); if ((n > 0)); then hits=$((hits + n)); where="$where [$src]"; fi
  done
  local ctl; ctl=$(grep -rlaF -f /run/poc/canaries /run/paas/secrets | wc -l)
  local perm; perm=$(stat -c '%a %u' /run/paas/secrets/hello-production-*/API_TOKEN | head -1)
  check T15 "canary secrets found in git/state/etc/journal/inspect/proc/pctl output: $hits$where; positive control on tmpfs: $ctl file(s), mode/owner '$perm'" \
    bash -c "[[ $hits == 0 && $ctl -ge 1 && '$perm' == '400 110001' ]]"; }

T16() { docker inspect poc-rest >/dev/null 2>&1 || docker run -d --name poc-rest --restart unless-stopped -p 127.0.0.1:8000:8000 \
    --label paas.platform=true -e DISABLE_AUTHENTICATION=1 -e OPTIONS="--append-only" -v poc-rest:/data \
    docker.io/restic/rest-server@sha256:5922067eb6f1ed8a632bc56101677ab4968a3b88a28806423e95ebb5eeecdebb >/dev/null
  [[ -f /etc/paas/keys/restic.pass ]] || (umask 077; head -c 32 /dev/urandom | base64 > /etc/paas/keys/restic.pass)
  printf 'RESTIC_REPOSITORY=rest:http://127.0.0.1:8000/paas\nRESTIC_PASSWORD_FILE=/etc/paas/keys/restic.pass\nRESTIC_CACHE_DIR=/var/cache/restic\n' > /etc/paas/backup.env; chmod 600 /etc/paas/backup.env
  until_ok 20 'curl -fs -o /dev/null http://127.0.0.1:8000/'
  for f in a b c; do get hello.poc.test "/write?name=$f&kb=256" >/dev/null; done
  local before; before=$(get hello.poc.test /files | jq -c .)
  local t0 b t1; t0=$(ms); b=$(pctl backup run | jq -c '{snapshot,files,bytes,seconds}'); t1=$(ms)
  local rt; rt=$(pctl backup restore-test | jq -c .)
  local vf; vf=$(pctl backup verify | jq -r .ok)
  local mp; mp=$(docker volume inspect paas.hello.production.data -f '{{.Mountpoint}}')
  rm -f "$mp"/a "$mp"/b "$mp"/c; local lost; lost=$(get hello.poc.test /files | jq -c .)
  (set -a; . /etc/paas/backup.env; restic restore latest --tag paas --include "$mp" --target / -q)
  local after; after=$(get hello.poc.test /files | jq -c .)
  local n0 n1 ao fo locks
  n0=$( (set -a; . /etc/paas/backup.env; restic snapshots --tag paas --json) | jq length)
  # restic's whole answer first, then grep: a reader that leaves early (grep -m1) kills restic with SIGPIPE
  # while it holds the exclusive lock of forget, and that lock then blocks every later restic command
  fo=$( (set -a; . /etc/paas/backup.env; restic forget latest --tag paas 2>&1) || true)
  ao=$(grep -m1 -oE '403 Forbidden|denied' <<<"$fo")
  n1=$( (set -a; . /etc/paas/backup.env; restic snapshots --tag paas --json) | jq length)
  locks=$( (set -a; . /etc/paas/backup.env; restic list locks --no-lock) | wc -l)
  check T16 "backup $b in $((t1 - t0)) ms; restore-test $rt; verify=$vf; data loss $lost -> restored identical=$([[ $before == "$after" ]] && echo yes); delete with backup credential: '$ao', snapshots ${n0:-none} -> ${n1:-none}, locks left $locks" \
    bash -c "[[ '$before' == '$after' && '$lost' == '{}' && $vf == true && '$rt' == *'\"ok\":true'* && '$ao' == '403 Forbidden' && '$n0' -ge 1 && '$n0' == '$n1' && $locks == 0 ]]"; }

T17() { # registry outage: rollback still works (images local); new image fails cleanly
  # production never builds: v4 comes from the loopback registry (pushed by the VM-built seed)
  if [[ $PROFILE == production ]]; then docker pull -q 127.0.0.1:5000/testapp:v4 >/dev/null
  else docker build -q -t 127.0.0.1:5000/testapp:v4 --build-arg APP_VERSION=v4 $P/poc/testapp >/dev/null; fi
  docker push -q 127.0.0.1:5000/testapp:v4 >/dev/null
  local V4; V4=$(docker inspect --format '{{index .RepoDigests 0}}' 127.0.0.1:5000/testapp:v4)
  docker image rm -f 127.0.0.1:5000/testapp:v4 "$V4" >/dev/null 2>&1
  docker stop poc-registry >/dev/null
  local rb; pctl rollback hello production >/dev/null 2>&1; rb=$(ver hello.poc.test)
  forward hello production         # desired v2 again: images local -> works without registry
  commit "hello -> v4 (registry down)" set_image hello "$V4"
  # --retry-failed: on a host that ran the suite before, this same release is already marked failed and
  # would be skipped; the test must exercise the pull failure every time
  pctl reconcile --retry-failed >/dev/null 2>&1; local rc=$?; local v; v=$(ver hello.poc.test)
  local stage; stage=$(tail -1 /var/lib/paas/apps/hello/production/history.jsonl | jq -r '.stage // .result')
  docker start poc-registry >/dev/null; commit "hello -> v2" set_image hello "$V2"; pctl reconcile >/dev/null 2>&1
  # Git remote outage
  mv /srv/git/state.git /srv/git/state.git.off; local gout; gout=$(pctl reconcile 2>/dev/null); local grc=$?; local gv; gv=$(ver hello.poc.test)
  local gsync; gsync=$(jq -r '[.failed[] | select(startswith("sync:"))] | length' <<<"$gout")
  mv /srv/git/state.git.off /srv/git/state.git
  check T17 "registry down: rollback ok ($rb), new image failed at '$stage' (rc=$rc) while $v kept serving; git remote down: reconcile reported sync failure ($gsync, rc=$grc) and kept serving $gv" \
    bash -c "[[ $rb == v1 && $rc != 0 && $v == v2 && $stage == pull && $gsync == 1 && $gv == v2 ]]"; }

T18() { docker stop "$(cname hello production)" >/dev/null
  local d; d=$(pctl drift | jq -c .issues)
  pctl watchdog >/dev/null; until_ok 30 '[ "$(code hello.poc.test /healthz)" = 200 ]'
  local d2; d2=$(pctl drift | jq -r .ok)
  docker run -d --name stray "$V1" >/dev/null; local a; a=$(pctl audit | jq -c '[.findings[]|select(.kind=="unmanaged_container")|.detail]'); docker rm -f stray >/dev/null
  check T18 "drift detected $d -> healed by watchdog, drift ok=$d2; unmanaged container flagged $a" \
    bash -c "[[ '$d' == *'0/1 containers running'* && $d2 == true && '$a' == *stray* ]]"; }

T19() { commit "preview pr-7" bash -c "mkdir -p apps/hello/previews && printf 'expires = \"%s\"\n[images]\nweb = \"%s\"\n' '$(date -u -d '+1 day' +%Y-%m-%dT%H:%M:%SZ)' '$V1' > apps/hello/previews/pr-7.toml"
  local t0 t1; t0=$(ms); pctl reconcile >/dev/null 2>&1; t1=$(ms)
  # a preview answers only to its pass (the cookie the opening link sets); without it the edge refuses
  local pv mem sec pass shut body; pass=$(cat /var/lib/paas/apps/hello/pr-7/preview-pass 2>/dev/null)
  shut=$(code pr-7--hello.poc.test /)
  body=$(curl -s -m 5 -H "Host: pr-7--hello.poc.test" -H "Cookie: paas_preview=$pass" "$PROXY/")
  pv=$(jq -r '.version // "none"' <<<"$body" 2>/dev/null); sec=$(jq -c .secrets <<<"$body" 2>/dev/null)
  mem=$(cat /sys/fs/cgroup/system.slice/docker-$(cid hello pr-7).scope/memory.max)
  commit "close pr-7" git rm -q apps/hello/previews/pr-7.toml
  pctl reconcile >/dev/null 2>&1
  local gone; gone=$( (docker network inspect paas.hello.pr-7 >/dev/null 2>&1 || echo net-gone); (docker volume inspect paas.hello.pr-7.data >/dev/null 2>&1 || echo vol-gone); echo "route=$(code pr-7--hello.poc.test /)")
  check T19 "preview pr-7 up in $((t1 - t0)) ms serving ${pv:-nothing} with its pass, $shut without (mem.max=$mem, secrets=$sec); on close: $(echo $gone)" \
    bash -c "[[ '$pv' == v1 && '$shut' != 200 && '$mem' == 100663296 && '$sec' == '{}' && '$(echo $gone)' == 'net-gone vol-gone route=404' ]]"; }

T20() { local out; out=$(printf '%s\n' \
    '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}' \
    '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
    '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
    '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"platform_status","arguments":{}}}' \
    '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"rollback","arguments":{"app":"hello","env":"production","confirm":"hello/production"}}}' \
    '{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"deploy_plan","arguments":{}}}' | pctl mcp)
  local n st rb leak ctxt; n=$(sed -n 2p <<<"$out" | jq '.result.tools|length'); st=$(sed -n 3p <<<"$out" | jq -r '.result.isError')
  ctxt=$(sed -n 2p <<<"$out" | jq -r '[.result.tools[].name] | (index("platform_context") != null and index("readiness") != null and index("recovery_posture") != null and index("situation") != null)')
  rb=$(sed -n 4p <<<"$out" | jq -r '.result.content[0].text' | jq -r .error | cut -c1-40)
  leak=$(grep -cF -f /run/poc/canaries <<<"$out")
  local plan; plan=$(sed -n 5p <<<"$out" | jq -r '.result | if .isError then "error" else (.content[0].text | fromjson | .items | length) end')
  check T20 "MCP: $n tools (context tools present: $ctxt), status isError=$st, deploy plan of $plan environments, mutation without operator flag refused ('$rb'), canary leaks=$leak" \
    bash -c "[[ $n == 17 && $ctxt == true && $st == false && '$plan' =~ ^[1-9][0-9]*$ && '$rb' == mutations* && $leak == 0 ]]"; }

T21() { pctl dashboard >/dev/null; pctl edge up >/dev/null 2>&1
  local lo; lo=$(get ops.poc.test / | grep -c "Platform status")
  check T21 "ops dashboard served through the front door ($lo match); app containers cannot reach the proxy (T09)" test "$lo" -ge 1; }

T22() { $LG "$PROXY/" hello.poc.test 20 8 "$OUT/t22.json" >/dev/null & local lg=$!
  sleep 3; local t0 t1; t0=$(ms); systemctl restart docker; t1=$(ms); wait $lg
  local sec; sec=$(get hello.poc.test / | jq -c .secrets)
  check T22 "dockerd restart ($((t1 - t0)) ms) with live-restore: $(jq -c '{requests,errors,max_ms}' "$OUT/t22.json"); secrets intact $sec" \
    bash -c "[[ $(jq .errors "$OUT/t22.json") == 0 && '$sec' == *API_TOKEN* ]]"; }

T23() { # performance + overhead baseline (informational; VM is nested, numbers are relative)
  local ip; ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$(cname hello production)" | awk '{print $1}')
  $LG "$PROXY/" hello.poc.test 15 16 "$OUT/t23-proxy.json" >/dev/null
  $LG "http://$ip:8080/" x 15 16 "$OUT/t23-direct.json" >/dev/null
  local t0 t1; t0=$(ms); pctl reconcile >/dev/null 2>&1; t1=$(ms)
  local rss; rss=$(ps -eo rss,comm --no-headers | awk '$2 ~ /^(dockerd|containerd|containerd-shim|caddy|python3?)$/ {a[$2]+=$1} END{for(k in a) printf "%s=%.0fMB ", k, a[k]/1024}')
  local idle; idle=$(vmstat 1 6 | tail -5 | awk '{s+=$15} END{print s/NR}')
  pass T23 "proxy $(jq -c '{rps,p50_ms,p99_ms,errors}' "$OUT/t23-proxy.json") vs direct $(jq -c '{rps,p50_ms,p99_ms,errors}' "$OUT/t23-direct.json"); no-op reconcile $((t1 - t0)) ms; RSS $rss; idle CPU ${idle}%"; }

T24() { # regression tests for every finding of the independent security review
  local A=/root/attack; rm -rf "$A"; mkdir -p "$A/apps"
  local ok=0 total=0 failed=""
  local HC='    healthcheck: {test: ["CMD", "true"]}'
  mk() { # mk NAME EXPECT COMPOSE_EXTRA_SERVICE_LINES [TOML_EXTRA] [TOP_EXTRA]
    local n=$1 expect=$2 svc=$3 paas=${4:-} top=${5:-}
    mkdir -p "$A/apps/$n"
    printf 'services:\n  web:\n    image: %s\n    user: "%s"\n%s\n%s\n%s\n' "$V1" "${MKUSER:-10001:10001}" "$HC" "$svc" "$top" > "$A/apps/$n/compose.yaml"
    printf 'name = "%s"\nroute_service = "web"\nport = 8080\nhealth_path = "/healthz"\n%s\n[env.production]\nhosts = ["%s.poc.test"]\n' "$n" "$paas" "$n" > "$A/apps/$n/paas.toml"
    total=$((total + 1))
    local out; out=$(pctl validate "$n" --repo "$A" 2>&1)
    if [[ $? != 0 && $out == *"$expect"* ]]; then ok=$((ok + 1)); else failed="$failed $n"; fi; }
  mk volfrom   "'volumes_from' is not allowed"      '    volumes_from: ["container:paas-edge-caddy-1"]'
  mk envfile   "'env_file' is not allowed"          '    env_file: /etc/paas/backup.env'
  mk interp    "variable interpolation"             '    environment: {X: $HOME}'
  mk apparmor  "'security_opt' is not allowed"      '    security_opt: ["apparmor=runc"]'
  mk ulimits   "ulimits.rtprio is not allowed"      '    ulimits: {rtprio: 99}'
  mk hook      "'post_start' is not allowed"        '    post_start: [{command: ["id"], privileged: true}]'
  mk secpath   "secrets file must be named"         ''  $'[defaults]\nsecrets = "../hello/secrets.production.env.age"'
  mk spoof     "label 'paas.managed' is reserved"   '    labels: {paas.managed: "true"}'
  mk zeromem   "outside allowed range"              ''  $'[defaults]\nmemory = "0m"'
  mk drvopts   "are not allowed (plain named"       '    volumes: [data:/data]' '' $'volumes:\n  data:\n    driver_opts: {type: none, o: bind, device: /}'
  mk alias     "aliases in 'paas_app' are not"      $'    networks:\n      paas_app:\n        aliases: ["hello-production-x-web-1"]' '' $'networks:\n  paas_app: {}'
  mk fixedip   "network attachment options"         $'    networks:\n      default:\n        ipv4_address: 172.30.0.5'
  MKUSER=0 mk rootuid "uid 0 is reserved"            ''
  mk evilhost  "outside the allowed domains"        ''  $'[env.staging]\nhosts = ["login.bank.com"]'
  mk flowext   "'extends' is not allowed"           '    extends: {file: /dev/zero, service: web}'
  mkdir -p "$A/apps/svcname"; cp "$A/apps/zeromem/compose.yaml" "$A/apps/svcname/"; sed 's/zeromem/svcname/; /memory/d' "$A/apps/zeromem/paas.toml" > "$A/apps/svcname/paas.toml"
  sed -i 's/^  web:/  hello-production-0123456789ab-web-1:/' "$A/apps/svcname/compose.yaml"
  sed -i 's/route_service = "web"/route_service = "hello-production-0123456789ab-web-1"/' "$A/apps/svcname/paas.toml"
  out=$(pctl validate svcname --repo "$A" 2>&1); [[ $out == *"service names must match"* ]] && ok=$((ok + 1)) || failed="$failed svcname2"; total=$((total + 1))
  mkdir -p "$A/apps/dotenv"; cp "$A/apps/zeromem/compose.yaml" "$A/apps/dotenv/"; sed 's/zeromem/dotenv/; /memory/d' "$A/apps/zeromem/paas.toml" > "$A/apps/dotenv/paas.toml"
  echo "API_KEY=plaintext" > "$A/apps/dotenv/.env"; total=$((total + 1))
  out=$(pctl validate dotenv --repo "$A" 2>&1); [[ $out == *"plaintext env files are not allowed"* ]] && ok=$((ok + 1)) || failed="$failed dotenv"
  mkdir -p "$A/apps/symlink"; cp "$A/apps/zeromem/compose.yaml" "$A/apps/symlink/"; sed 's/zeromem/symlink/; /memory/d' "$A/apps/zeromem/paas.toml" > "$A/apps/symlink/paas.toml"
  ln -s /etc/paas "$A/apps/symlink/link"; total=$((total + 1))
  out=$(pctl validate symlink --repo "$A" 2>&1); [[ $out == *"symlinks are not allowed"* ]] && ok=$((ok + 1)) || failed="$failed symlink"
  mkdir -p "$A/apps/badenv"; printf 'services:\n  web:\n    image: %s\n    user: "1"\n' "$V1" > "$A/apps/badenv/compose.yaml"
  printf 'name = "badenv"\nroute_service = "web"\nport = 8080\nhealth_path = "/h"\n[env."shop-production"]\nhosts = ["x.poc.test"]\n' > "$A/apps/badenv/paas.toml"
  total=$((total + 1)); out=$(pctl validate badenv --repo "$A" 2>&1); [[ $out == *"invalid environment name"* ]] && ok=$((ok + 1)) || failed="$failed badenv"
  # deploy-time attacks through the real GitOps path
  local hrel; hrel=$(active_rel hello production)
  commit "evil app: hijack hello host + copied secrets" bash -c "mkdir -p apps/evil && sed 's/APP_NAME: other/APP_NAME: evil/' apps/other/compose.yaml > apps/evil/compose.yaml && cp apps/hello/secrets.production.env.age apps/evil/secrets.staging.env.age && printf 'name = \"evil\"\nroute_service = \"web\"\nport = 8080\nhealth_path = \"/healthz\"\n[env.production]\nhosts = [\"hello.poc.test\"]\n[env.staging]\nhosts = [\"evil-staging.poc.test\"]\nsecrets = \"secrets.staging.env.age\"\n' > apps/evil/paas.toml"
  local rout; rout=$(pctl reconcile --retry-failed 2>&1)   # re-attempt even if a previous run marked it failed
  local hijack scope served
  hijack=$(grep -c "already owned by hello/production" <<<"$rout"); scope=$(grep -c "secrets scope mismatch" <<<"$rout")
  served=$(curl -s -D - -o /dev/null -H "Host: hello.poc.test" "$PROXY/" | grep -i x-paas-release | tr -d '\r' | awk '{print $2}')
  commit "remove evil" git rm -rq apps/evil; pctl reconcile >/dev/null 2>&1
  total=$((total + 2)); [[ $hijack -ge 1 && $served == "$hrel" ]] && ok=$((ok + 1)) || failed="$failed hijack($hijack,$served)"; [[ $scope -ge 1 ]] && ok=$((ok + 1)) || failed="$failed scope"
  local mcp; mcp=$(printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rollback","arguments":{"app":"hello","env":"production","to":"/etc","confirm":"hello/production"}}}' | PAAS_MCP_ALLOW_MUTATIONS=1 pctl mcp | jq -r '.result.content[0].text')
  total=$((total + 1)); [[ $mcp == *"not a previously active release"* || $mcp == *"invalid release id"* ]] && ok=$((ok + 1)) || failed="$failed mcp-path"
  local head; head=$(git -C "$STATE" rev-parse HEAD)
  git -C "$STATE" push -q -f origin "HEAD~3:main"; local fout; fout=$(pctl reconcile 2>&1)
  git -C "$STATE" push -q -f origin "$head:main"; pctl reconcile >/dev/null 2>&1
  total=$((total + 1)); [[ $fout == *"does not descend from last applied"* ]] && ok=$((ok + 1)) || failed="$failed force-push"
  check T24 "security-review regressions blocked: $ok/$total${failed:+ (not blocked:$failed)}" test "$ok" = "$total"; }

T25() { # reload race with persistent client connections (how cloudflared talks to Caddy)
  # Caddy ignores a /load with an unchanged config, so force real reloads (must-revalidate)
  local s=/run/paas/caddy-admin/admin.sock since n; since=$(date '+%F %T')
  KEEPALIVE=1 $LG "$PROXY/" hello.poc.test 25 8 "$OUT/t25.json" >/dev/null & local lg=$!
  sleep 2; for i in $(seq 1 10); do curl -s -o /dev/null --unix-socket $s -X POST -H 'Content-Type: application/json' \
    -H 'Cache-Control: must-revalidate' --data-binary @/var/lib/paas/caddy/caddy.json http://localhost/load; sleep 1.5; done; wait $lg
  n=$(journalctl -o cat CONTAINER_TAG=paas/edge/caddy --since "$since" | grep -c '"server running"')
  pass T25 "$n real proxy reloads under keep-alive load: $(jq -c '{requests,errors,resets,statuses,p99_ms,max_ms}' "$OUT/t25.json") (informational; Go clients such as cloudflared retry idempotent requests on such resets)"; }

T26() { # authorization boundaries for the AI-agent account (enforced by the OS + pctl roles)
  local A=patuvra-agent r=() x
  x=$(sudo -u $A sudo -n pctl status >/dev/null 2>&1; echo $?); r+=("status=$x")
  x=$(sudo -u $A sudo -n pctl rollback hello production >/dev/null 2>&1; echo $?); r+=("rollback=$x")
  x=$(sudo -u $A sudo -n pctl secrets-restore >/dev/null 2>&1; echo $?); r+=("secrets-restore=$x")
  x=$(sudo -u $A cat /etc/paas/keys/host.agekey >/dev/null 2>&1; echo $?); r+=("read-age-key=$x")
  x=$(sudo -u $A ls /var/lib/paas/apps >/dev/null 2>&1; echo $?); r+=("read-state=$x")
  x=$(sudo -u $A docker ps >/dev/null 2>&1; echo $?); r+=("docker=$x")
  x=$(sudo -u $A sudo -n -E pctl status >/dev/null 2>&1; echo $?); r+=("sudo-E=$x")
  x=$(sudo -u $A sudo -n /bin/bash -c true >/dev/null 2>&1; echo $?); r+=("sudo-bash=$x")
  local y; y=$(printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rollback","arguments":{"app":"hello","env":"production","confirm":"hello/production"}}}' \
      | sudo -u $A sudo -n pctl mcp 2>/dev/null | jq -r '.result.content[0].text' | jq -r '.error' | cut -c1-30)
  check T26 "agent account: ${r[*]} mcp-rollback='$y'" bash -c "[[ '${r[*]}' == 'status=0 rollback=77 secrets-restore=77 read-age-key=1 read-state=2 docker=1 sudo-E=1 sudo-bash=1' && '$y' == 'rollback needs the deploy role'* ]]"; }

T27() { # crash consistency: SIGKILL pctl at each deploy phase, then let recovery converge
  local res=() p
  for p in after-start after-switching after-switch after-commit; do
    local cur want; cur=$(active_rel hello production)
    [[ $(get hello.poc.test / | jq -r .version) == v2 ]] && want=$V1 || want=$V2
    commit "fault $p" set_image hello "$want"
    PAAS_FAULT=$p pctl reconcile >/dev/null 2>&1
    local j; j=$(ls /var/lib/paas/apps/hello/production/deploy.json 2>/dev/null | wc -l)
    # R10-6: killed before its routes and recovered while the proxy is down: no evidence, so the switch is undone,
    # and the proxy the watchdog starts serves the release active.json names (0.22.0 committed it and served 502)
    [[ $p == after-switching ]] && docker stop paas-edge-caddy-1 >/dev/null 2>&1
    pctl watchdog >/dev/null 2>&1
    local after j2 served n; after=$(active_rel hello production)
    j2=$(ls /var/lib/paas/apps/hello/production/deploy.json 2>/dev/null | wc -l)
    for _ in $(seq 15); do
      served=$(curl -s -D - -o /dev/null -H "Host: hello.poc.test" "$PROXY/healthz" | grep -i x-paas-release | tr -d '\r' | awk '{print $2}')
      [[ -n $served ]] && break; sleep 1
    done
    n=$(docker ps --filter label=paas.app=hello --filter label=paas.env=production -q | wc -l)
    res+=("$p:journal=$j->$j2,changed=$([[ $after != "$cur" ]] && echo yes || echo no),consistent=$([[ $served == "$after" ]] && echo yes || echo no),containers=$n")
    pctl reconcile >/dev/null 2>&1
  done
  check T27 "${res[*]}" bash -c "[[ '${res[*]}' == 'after-start:journal=1->0,changed=no,consistent=yes,containers=1 after-switching:journal=1->0,changed=no,consistent=yes,containers=1 after-switch:journal=1->0,changed=yes,consistent=yes,containers=1 after-commit:journal=1->0,changed=yes,consistent=yes,containers=1' ]]"; }

T28() { # corrupt / torn state files must not stop the platform
  printf '{"release": "torn' >> /var/lib/paas/apps/hello/production/history.jsonl; printf 'garbage{\n' >> /var/lib/paas/events.jsonl
  local a b c d tb; a=$(pctl status >/dev/null 2>&1; echo $?); b=$(pctl reconcile >/dev/null 2>&1; echo $?)
  c=$(pctl rollback hello production --dry-run >/dev/null 2>&1; echo $?); d=$(pctl --json doctor >/dev/null 2>&1; echo $?)
  local e; e=$( (pctl watchdog && pctl metrics collect && pctl dashboard) >/dev/null 2>&1; echo $?)   # timer jobs (audit: findings exit 2)
  tb=$( (pctl status; pctl reconcile; pctl --json events; pctl dashboard; pctl audit) 2>&1 | grep -c Traceback)
  check T28 "torn history/events lines: status=$a reconcile=$b rollback-dry-run=$c doctor=$d timer-jobs=$e tracebacks=$tb" bash -c "[[ $a == 0 && $b == 0 && $c == 0 && $d != 2 && $e == 0 && $tb == 0 ]]"; }

T29() { # concurrency: mutations serialise on the lock; reads stay available; traffic unaffected
  # (for clients that retry an idempotent request once after a connection reset, like cloudflared;
  #  raw resets from the proxy reloads of the two switches are reported as "resets")
  RETRY_RESETS=1 $LG "$PROXY/" hello.poc.test 25 4 "$OUT/t29.json" >/dev/null & local lg=$!
  sleep 1; pctl rollback hello production >/dev/null 2>&1 & local a=$!
  pctl reconcile >/dev/null 2>&1 & local b=$!
  pctl watchdog >/dev/null 2>&1 & local c=$!
  local st; st=$(pctl --json status >/dev/null 2>&1; echo $?)
  wait $a $b $c; wait $lg
  forward hello production
  local n dr; n=$(docker ps --filter label=paas.app=hello --filter label=paas.env=production -q | wc -l); dr=$(pctl drift | jq -r .ok)
  check T29 "rollback+reconcile+watchdog in parallel under load: $(jq -c '{requests,errors,resets}' "$OUT/t29.json"), status during=$st, containers after=$n, drift=$dr" \
    bash -c "[[ $(jq .errors "$OUT/t29.json") == 0 && $st == 0 && $n == 1 && $dr == true ]]"; }

T30() { # a tenant's hostile files must not break or subvert backups
  local mp; mp=$(docker volume inspect paas.hello.production.data -f '{{.Mountpoint}}')
  truncate -s 1G "$mp/sparse.bin"; ln -sf /etc/shadow "$mp/shadow-link"; mkfifo "$mp/fifo" 2>/dev/null
  local b rt; b=$(timeout 300 pctl backup run 2>/dev/null | jq -c '{snapshot: (.snapshot // "none")[0:12], files}'); rt=$(timeout 300 pctl backup restore-test | jq -c '{ok,checked,mismatched}')
  local man; man=$(jq -r 'to_entries[] | select(.key|test("sparse|shadow|fifo")) | .key + "=" + (.value|tostring|.[0:16])' /var/lib/paas/backup/manifest.json | sed 's|.*/||' | tr '\n' ' ')
  rm -f "$mp/sparse.bin" "$mp/shadow-link" "$mp/fifo"
  check T30 "sparse 1G + symlink to /etc/shadow + fifo in a volume: backup $b, manifest: $man, restore-test $rt" \
    bash -c "[[ '$rt' == *'\"ok\":true'* && '$man' == *'sparse.bin=size:'* && '$man' != *shadow* && '$man' != *fifo* && '$b' != *none* ]]"; }

T31() { # console API security (loopback server on a test port)
  pctl serve --port 7071 --idle 120 >/dev/null 2>&1 & local srv=$!; sleep 1.5
  local R W U=http://127.0.0.1:7071
  R=$(pctl console --role read --port 7071 | grep -o 'k=[A-Za-z0-9_-]*' | cut -c3-); W=$(pctl console --role deploy --port 7071 | grep -o 'k=[A-Za-z0-9_-]*' | cut -c3-)
  c(){ curl -s -o /dev/null -w '%{http_code}' "$@"; }
  local r=()
  r+=("static=$(c $U/)") r+=("csp=$(curl -sI $U/ | grep -ci "content-security-policy: default-src 'none'")")
  r+=("noauth=$(c $U/api/overview)") r+=("read=$(c -H "Authorization: Bearer $R" $U/api/overview)")
  r+=("rebind=$(c -H "Authorization: Bearer $R" -H 'Host: evil.example:7071' $U/api/overview)")
  r+=("tunnelport=$(c -H "Authorization: Bearer $R" -H 'Host: 127.0.0.1:17070' $U/api/overview)")
  r+=("readpost=$(c -X POST -H "Authorization: Bearer $R" -H 'Content-Type: application/json' -d '{"app":"hello","env":"production","confirm":"hello/production"}' $U/api/rollback)")
  r+=("csrf=$(c -X POST -H "Authorization: Bearer $W" -H 'Origin: https://evil.example' -H 'Content-Type: application/json' -d '{}' $U/api/rollback)")
  r+=("formpost=$(c -X POST -H "Authorization: Bearer $W" -H 'Content-Type: application/x-www-form-urlencoded' -d 'a=b' $U/api/rollback)")
  r+=("badtarget=$(c -H "Authorization: Bearer $R" "$U/api/app?app=../etc&env=x")")
  local leak; leak=$(for e in overview "app?app=hello&env=production" events doctor; do curl -s -H "Authorization: Bearer $R" "$U/api/$e"; done | grep -aFc -f /run/poc/canaries)
  r+=("leaks=$leak")
  local rb; rb=$(curl -s -X POST -H "Authorization: Bearer $W" -H 'Content-Type: application/json' -H "Origin: $U" -d '{"app":"hello","env":"production","confirm":"hello/production"}' $U/api/rollback | jq -r '.result // .error')
  r+=("rollback=$rb")
  kill $srv 2>/dev/null; forward hello production
  check T31 "${r[*]}" bash -c "[[ '${r[*]}' == 'static=200 csp=1 noauth=401 read=200 rebind=421 tunnelport=200 readpost=403 csrf=403 formpost=415 badtarget=400 leaks=0 rollback=deployed' ]]"; }

T35() { # privilege-separated console (review BR-07): the real socket, the front's identity and limits
  if ! systemctl is-enabled -q paas-console.socket 2>/dev/null; then skip T35 "console not enabled on this host"; return; fi
  local R code pid user cap tok dsock broker
  # the vault's signing key, as `pctl vault connect` makes it, before the broker below starts (R10-8: its unit hides it)
  [[ -e /etc/paas/keys/vault_sign ]] || { ssh-keygen -q -t ed25519 -N '' -C 'vault manifest signing key' \
    -f /etc/paas/keys/vault_sign && chmod 0400 /etc/paas/keys/vault_sign; }
  # what the broker's view must leave out though nobody named it (A-BROKER-UID step 2, R11-7): a key added to
  # /etc/paas/keys later, a file beside the build VM's SSH key and a listening socket beside its QEMU monitor
  local made_ssh="" made_run="" made_build="" lpid
  # the build tree exists only once a build has run: made here, it is taken away again at the end, or T39 finds a
  # directory with no broker entries that no apply ever saw (0.24.0 gate r1, the first gate that ran T35)
  [[ -d /var/lib/paas-build ]] || made_build=1
  [[ -d /var/lib/paas-build/ssh ]] || { install -d -m 0700 /var/lib/paas-build/ssh; made_ssh=1; }
  [[ -d /var/lib/paas-build/run ]] || { install -d -m 0700 /var/lib/paas-build/run; made_run=1; }
  echo t35-canary > /etc/paas/keys/t35-canary; chmod 0600 /etc/paas/keys/t35-canary
  echo t35-canary > /var/lib/paas-build/ssh/t35-canary; chmod 0600 /var/lib/paas-build/ssh/t35-canary
  rm -f /var/lib/paas-build/run/t35.sock
  python3 -I -c 'import socket,time; s=socket.socket(socket.AF_UNIX); s.bind("/var/lib/paas-build/run/t35.sock"); s.listen(8); time.sleep(900)' &
  lpid=$!
  systemctl stop paas-console-broker.service 2>/dev/null || true      # socket-activated: the next request starts it
  R=$(pctl console --role read | grep -o 'k=[A-Za-z0-9_-]*' | cut -c3-)
  code=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $R" http://127.0.0.1:7070/api/overview)
  pid=$(systemctl show -p MainPID --value paas-console.service); user=$(ps -o user= -p "$pid" | xargs)
  cap=$(awk '/^CapEff/{print $2}' /proc/"$pid"/status)
  # inside the front's own mount namespace, as its user: no token store, no Docker socket
  tok=$(nsenter -t "$pid" -m setpriv --reuid=paas-console --regid=paas-console --clear-groups cat /run/paas/console/tokens.json >/dev/null 2>&1 && echo READABLE || echo blocked)
  dsock=$(nsenter -t "$pid" -m setpriv --reuid=paas-console --regid=paas-console --clear-groups test -w /var/run/docker.sock && echo WRITABLE || echo blocked)
  broker=$(setpriv --reuid=nobody --regid=nogroup --clear-groups python3 -I -c 'import socket; s=socket.socket(socket.AF_UNIX); s.connect("/run/paas-console/broker.sock"); print("CONNECTED")' 2>&1 | grep -o 'CONNECTED\|PermissionError' | head -1; true)
  [[ -n $broker ]] || broker=other   # (pipefail: the refused connect makes python exit 1)
  # tunnel-only listener: a loopback Host is refused there (Access is mandatory), and only group paas-tunnel may open it
  local tun tunother
  tun=$(curl -s -o /dev/null -w '%{http_code}' --unix-socket /run/paas-console-public/http.sock -H "Authorization: Bearer $R" http://127.0.0.1:7070/api/overview)
  tunother=$(setpriv --reuid=nobody --regid=nogroup --clear-groups python3 -I -c 'import socket; s=socket.socket(socket.AF_UNIX); s.connect("/run/paas-console-public/http.sock"); print("CONNECTED")' 2>&1 | grep -o 'CONNECTED\|PermissionError' | head -1; true)
  # a rollback through the real broker runs as root's own unit, started through host control (rootcall.py)
  local W rb bu
  W=$(pctl console --role deploy | grep -o 'k=[A-Za-z0-9_-]*' | cut -c3-)
  rb=$(curl -s -X POST -H "Authorization: Bearer $W" -H 'Content-Type: application/json' -H 'Origin: http://127.0.0.1:7070' \
       -d '{"app":"hello","env":"production","confirm":"hello/production"}' http://127.0.0.1:7070/api/rollback | jq -r '.result // .error')
  bu=$(journalctl -q --no-pager --since "-10 min" -u 'paas-bridge-rollback-*' 2>/dev/null | grep -c . || true)
  forward hello production
  # so does a backup check (restic reads the repository as root, not in the broker)
  local A bv bvu
  A=$(pctl console --role admin | grep -o 'k=[A-Za-z0-9_-]*' | cut -c3-)
  bv=$(curl -s -X POST -H "Authorization: Bearer $A" -H 'Content-Type: application/json' -H 'Origin: http://127.0.0.1:7070' \
       -d '{"action":"verify"}' http://127.0.0.1:7070/api/backup | jq -r '.ok // .error')
  bvu=$(journalctl -q --no-pager --since "-10 min" -u 'paas-bridge-backup-verify-*' 2>/dev/null | grep -c . || true)
  # an app's settings change (its review and its commit) runs in root's units too; a stale base is refused there,
  # so nothing is committed (A-CONSOLIDATE step 3)
  local sp sa su
  sp=$(curl -s -X POST -H "Authorization: Bearer $A" -H 'Content-Type: application/json' -H 'Origin: http://127.0.0.1:7070' \
       -d '{"app":"hello","env":"production","changes":{"memory":"96m"}}' http://127.0.0.1:7070/api/app/settings/propose | jq -r '.base // .error')
  sa=$(curl -s -X POST -H "Authorization: Bearer $A" -H 'Content-Type: application/json' -H 'Origin: http://127.0.0.1:7070' \
       -d '{"app":"hello","env":"production","changes":{"memory":"96m"},"base":"'"$(printf '0%.0s' {1..64})"'"}' \
       http://127.0.0.1:7070/api/app/settings/apply | jq -r '.error // "committed"')
  su=$(journalctl -q --no-pager --since "-10 min" -u 'paas-bridge-settings-*' 2>/dev/null | grep -c . || true)
  # and the running broker cannot read the backups' password or credentials (R10-5), the vault's signing key (R10-8),
  # the state repository's signing key (A-CONSOLIDATE step 3) or the host's age identity (A-BROKER-UID): lines it
  # sees of them
  # and the build tree, read-only to it since 0.23 (R11-3): a file it creates there
  # and (step 2, R11-7) the host's secrets outside the platform's keys, a key nobody listed, the build VM's SSH key
  # directory and QEMU monitor (a socket that answers from the host's own view); what it still needs: the deploy keys
  # writable, the integration store's recipient readable, and in /etc/paas/keys nothing but the unit's list
  local bpid hid bw sec mon monhost dep rcp extra
  local listed=" deploy host.recipient integrations.agekey integrations.recipient state-signing.pub tunnel users vault_sign.pub weblogin.json "
  bpid=$(systemctl show -p MainPID --value paas-console-broker.service 2>/dev/null)
  monhost=$(python3 -I -c 'import socket; s=socket.socket(socket.AF_UNIX); s.connect("/var/lib/paas-build/run/t35.sock"); print("CONNECTED")' 2>/dev/null || echo refused)
  if [[ ${bpid:-0} -gt 0 ]]; then hid=$(nsenter -t "$bpid" -m cat /etc/paas/backup.env /etc/paas/keys/restic.pass /etc/paas/keys/vault_sign /etc/paas/keys/state-signing /etc/paas/keys/host.agekey 2>/dev/null | grep -c . || true)
    [[ -d /var/lib/paas-build ]] || install -d -m 0711 /var/lib/paas-build     # what builds would use: it must exist to say
    bw=$(nsenter -t "$bpid" -m touch /var/lib/paas-build/.t35-broker 2>/dev/null && echo WRITABLE || echo read-only)
    rm -f /var/lib/paas-build/.t35-broker
    sec=$(nsenter -t "$bpid" -m cat /etc/shadow /etc/gshadow /etc/ssh/ssh_host_ed25519_key /etc/paas/keys/t35-canary \
          /var/lib/paas-build/ssh/t35-canary 2>/dev/null | grep -c . || true)
    mon=$(nsenter -t "$bpid" -m python3 -I -c 'import socket; s=socket.socket(socket.AF_UNIX); s.connect("/var/lib/paas-build/run/t35.sock"); print("CONNECTED")' 2>&1 | grep -o 'CONNECTED\|[A-Za-z]*Error' | head -1; true)
    dep=$(nsenter -t "$bpid" -m touch /etc/paas/keys/deploy/.t35-broker 2>/dev/null && echo writable || echo READ-ONLY)
    rm -f /etc/paas/keys/deploy/.t35-broker
    rcp=$(nsenter -t "$bpid" -m cat /etc/paas/keys/integrations.recipient 2>/dev/null | grep -c '^age1' || true)
    extra=$(nsenter -t "$bpid" -m ls -A /etc/paas/keys 2>/dev/null | while read -r n; do [[ $listed == *" $n "* ]] || echo "$n"; done | xargs)
  else hid=nobroker; bw=nobroker; sec=nobroker; mon=nobroker; dep=nobroker; rcp=nobroker; extra=nobroker; fi
  kill "$lpid" 2>/dev/null; wait "$lpid" 2>/dev/null
  rm -f /etc/paas/keys/t35-canary /var/lib/paas-build/ssh/t35-canary /var/lib/paas-build/run/t35.sock
  [[ -z $made_ssh ]] || rmdir /var/lib/paas-build/ssh 2>/dev/null
  [[ -z $made_run ]] || rmdir /var/lib/paas-build/run 2>/dev/null
  [[ -z $made_build ]] || rmdir /var/lib/paas-build 2>/dev/null
  check T35 "console via front: api=$code; front runs as $user with CapEff=$cap; token store $tok, docker.sock $dsock; broker from another user: $broker; tunnel socket with a loopback Host: $tun, from another user: ${tunother:-other}; rollback through the broker: $rb, its root unit logged ${bu:-0} lines; backup check through the broker: $bv, its root unit logged ${bvu:-0} lines; settings review: ${sp:0:16}, apply on a stale base: $sa, their root units logged ${su:-0} lines; backup credentials, vault key, state signing key and host age identity the broker sees: ${hid:-?} lines; the build tree to the broker: ${bw:-?}; password hashes, SSH host key, an unlisted key and the build VM's key the broker sees: ${sec:-?} lines; the build VM's monitor from the broker: ${mon:-?} (from the host: $monhost); the deploy keys to the broker: ${dep:-?}; the store's recipient: ${rcp:-?} line(s); in its keys directory beyond the list: ${extra:-nothing}" \
    t35_ok; }
# T35's verdict, read from T35's own variables (bash's dynamic scope): never through `bash -c "[[ ... ]]"`, where a
# value with a quote in it (an error such as "the app's settings changed") broke the expression (0.24.0 gate r1)
t35_ok() {
  [[ $code == 200 && $user == paas-console && $cap == 0000000000000000 && $tok == blocked && $dsock == blocked &&
     $broker == PermissionError && $tun == 421 && ${tunother:-other} == PermissionError && $rb == deployed &&
     ${bu:-0} -gt 0 && $bv == true && ${bvu:-0} -gt 0 && $sp =~ ^[0-9a-f]{64}$ && $sa != committed && ${su:-0} -gt 0 &&
     ${hid:-?} == 0 && ${bw:-?} == read-only && ${sec:-?} == 0 && $monhost == CONNECTED && -n $mon &&
     $mon != CONNECTED && $mon != nobroker && ${dep:-?} == writable && ${rcp:-?} == 1 && -z $extra ]]
}

T36() { # stateful services: provision, bind through Git, isolate, explain, back up, prove the restore
  local r=() PG VK ip vip url curl x s
  # independent of earlier interrupted runs: remove any leftovers first
  for s in t36pg t36vk; do docker rm -f paas-svc-$s >/dev/null 2>&1; docker network rm paas-svc-$s >/dev/null 2>&1
    docker volume rm paas-svc-$s-data >/dev/null 2>&1; rm -rf /var/lib/paas/services/$s /etc/paas/services/$s; done
  pctl service create postgres t36pg --memory 160m >/dev/null 2>&1; pctl service create valkey t36vk --memory 48m >/dev/null 2>&1
  r+=("created=$(pctl service list 2>/dev/null | grep -c t36)")
  commit "dbapp: bound to t36pg + t36vk" bash -c "mkdir -p apps/dbapp && sed 's/APP_NAME: other/APP_NAME: dbapp/' apps/other/compose.yaml > apps/dbapp/compose.yaml && printf 'name = \"dbapp\"\nroute_service = \"web\"\nport = 8080\nhealth_path = \"/healthz\"\n[env.production]\nhosts = [\"dbapp.poc.test\"]\n[bindings.DATABASE_URL]\nservice = \"t36pg\"\nkind = \"postgres\"\nchecks = [\"SELECT count(*) = 20000 FROM orders\"]\n[bindings.CACHE_URL]\nservice = \"t36vk\"\n' > apps/dbapp/paas.toml"
  pctl reconcile >/dev/null 2>&1
  local proj; proj=$(jq -r .project /var/lib/paas/apps/dbapp/production/active.json 2>/dev/null)
  url=$(cat "/run/paas/secrets/$proj/DATABASE_URL" 2>/dev/null); curl=$(cat "/run/paas/secrets/$proj/CACHE_URL" 2>/dev/null)
  PG=$(docker inspect -f '{{.Config.Image}}' paas-svc-t36pg); VK=$(docker inspect -f '{{.Config.Image}}' paas-svc-t36vk)
  ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' paas-svc-t36pg)
  psqlc(){ docker run --rm -i --network paas-svc-t36pg --user 70 --entrypoint psql "$PG" -X -q -At "$@" 2>&1; }
  r+=("bound=$([[ $url == postgres://dbapp_production:* && $curl == redis://dbapp_production:* ]] && echo yes || echo no)")
  psqlc "$url" -c "CREATE TABLE orders(id int, note text); INSERT INTO orders SELECT g, md5(g::text) FROM generate_series(1,20000) g;" >/dev/null
  for _ in $(seq 30); do psqlc "$url" -c "SELECT count(*) FROM orders WHERE note = 'x'" >/dev/null; done
  # isolation: no superuser over the network, no other database, no other app, no published port
  # (outputs are captured first: under pipefail a refused command would fail the whole pipeline)
  x=$(psqlc "postgres://postgres:x@$ip:5432/postgres" -c 'select 1'); r+=("superuser=$([[ $x == *'pg_hba.conf rejects'* ]] && echo refused || echo ALLOWED)")
  x=$(psqlc "${url%/*}/postgres?sslmode=disable" -c 'select 1'); r+=("otherdb=$([[ $x == *'permission denied for database'* ]] && echo refused || echo ALLOWED)")
  x=$(docker exec "$(cname other production)" python -c "$py_probe" "$ip" 5432 2>&1 | tail -1); r+=("other-app=${x%% *}")
  r+=("published=$(docker port paas-svc-t36pg | wc -l)")
  for i in $(seq 1 200); do echo "SET k$i v$i"; done | docker run --rm -i --network paas-svc-t36vk --entrypoint valkey-cli "$VK" -u "$curl" >/dev/null 2>&1
  x=$(docker run --rm --network paas-svc-t36vk --entrypoint valkey-cli "$VK" -u "$curl" FLUSHALL 2>&1); r+=("flushall=$([[ $x == *NOPERM* ]] && echo refused || echo ALLOWED)")
  # intelligence: 30 full scans of a 20k-row table with no index must be explained
  sleep 2; r+=("index-hint=$(pctl --json service show t36pg | jq -r '[.findings[].title] | map(select(test("Missing index"))) | length')")
  # consistent backup + isolated restore drill (the live service is untouched)
  pctl service backup t36pg >/dev/null 2>&1; pctl service backup t36vk >/dev/null 2>&1
  local d1 d2; d1=$(pctl --json service drill t36pg 2>/dev/null); d2=$(pctl --json service drill t36vk 2>/dev/null)
  r+=("drill-pg=$(jq -r '"\(.ok) \(.checks[0].rows_restored)/\(.checks[0].rows) rows \(.seconds)s"' <<<"$d1" | tr ' ' '_')")
  r+=("drill-vk=$(jq -r '"\(.ok) \(.checks[0].keys_restored)/\(.checks[0].keys_expected) keys \(.seconds)s"' <<<"$d2" | tr ' ' '_')")
  # the proof chain: exact content, schema, sequences, roles, the app's own login and its declared check
  r+=("proved-pg=$(jq -r '.proved | join(",")' <<<"$d1")" "proved-vk=$(jq -r '.proved | join(",")' <<<"$d2")")
  # tamper: same row count, different content -> the drill fails (exit 3) and names the table
  local M=/var/lib/paas/services/t36pg/backups.jsonl; cp "$M" "$M.t36"
  python3 -I - "$M" <<'PYT'
import json, sys
f = sys.argv[1]; lines = open(f).read().splitlines(); m = json.loads(lines[-1])
fp = m["items"][0]["fingerprint"]["data"]; n, h = fp["public.orders"].split(":"); fp["public.orders"] = f"{n}:{int(h) + 1}"
lines[-1] = json.dumps(m); open(f, "w").write("\n".join(lines) + "\n")
PYT
  local d3 rc3; d3=$(pctl --json service drill t36pg 2>/dev/null); rc3=$?; mv "$M.t36" "$M"
  r+=("tamper=rc${rc3}_$(jq -r '[.checks[] | select(.database) | .different_tables[]?] | join(",")' <<<"$d3")")
  # single writer: a second container on the data volume blocks any (re)start of the service
  docker run -d --name t36-intruder -v paas-svc-t36pg-data:/x --entrypoint sleep "$PG" 60 >/dev/null
  x=$(pctl service start t36pg 2>&1); r+=("second-writer=$([[ $x == *'second writer'* ]] && echo refused || echo ALLOWED)"); docker rm -f t36-intruder >/dev/null
  # deletion protection: refused while bound; purge only with a fresh backup
  x=$(pctl service delete t36pg --confirm t36pg 2>&1); r+=("delete-bound=$([[ $x == *'still bound'* ]] && echo refused || echo ALLOWED)")
  commit "remove dbapp" git rm -rq apps/dbapp; pctl reconcile >/dev/null 2>&1
  pctl destroy dbapp production --yes >/dev/null 2>&1      # removal from Git leaves an orphan running (by design)
  pctl service delete t36pg --confirm t36pg --purge >/dev/null 2>&1; pctl service delete t36vk --confirm t36vk --purge >/dev/null 2>&1
  r+=("cleaned=$(( $(docker volume ls -q | grep -c 'paas-svc-t36') + $(ls -d /etc/paas/services/t36* 2>/dev/null | wc -l) ))")
  check T36 "${r[*]}" bash -c "[[ '${r[*]}' == 'created=2 bound=yes superuser=refused otherdb=refused other-app=BLOCKED published=0 flushall=refused index-hint=1 '* && '${r[*]}' == *'drill-pg=true_20000/20000'* && '${r[*]}' == *'drill-vk=true_200/200'* && '${r[*]}' == *'proved-pg=restored,bytes,content,schema,sequences,roles,app-login,app-checks proved-vk=restored,bytes,counts tamper=rc3_public.orders'* && '${r[*]}' == *'second-writer=refused delete-bound=refused cleaned=0' ]]"; }

T32() { # AI agents request, humans confirm (out-of-band)
  local before; before=$(active_rel hello production)
  local req; req=$(printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rollback","arguments":{"app":"hello","env":"production","confirm":"hello/production"}}}' \
    | PAAS_MCP_ALLOW_MUTATIONS=1 pctl mcp | jq -r '.result.content[0].text')
  local id status mid listed after again; id=$(jq -r .id <<<"$req"); status=$(jq -r .status <<<"$req"); mid=$(active_rel hello production)
  listed=$(pctl --json actions | jq length)
  pctl confirm "$id" >/dev/null 2>&1; after=$(active_rel hello production)
  again=$(pctl confirm "$id" >/dev/null 2>&1; echo $?)
  forward hello production
  check T32 "MCP rollback -> $status (unchanged until confirmed: $([[ $mid == "$before" ]] && echo yes)), pending listed=$listed, human confirm -> changed=$([[ $after != "$before" ]] && echo yes), replay rc=$again" \
    bash -c "[[ $status == awaiting-human-confirmation && $mid == $before && $after != $before && $listed -ge 1 && $again != 0 ]]"; }

T33() { # CLI reliability + intelligence
  local h u j d e dr df sg it iv
  h=$(pctl --help >/dev/null 2>&1; echo $?); u=$(pctl frobnicate >/dev/null 2>&1; echo $?)
  j=$(pctl --json status | jq -e .apps >/dev/null && echo ok); local dout drc; dout=$(pctl --json doctor 2>/dev/null); drc=$?   # exit != 0 exactly when high/critical findings exist
  d=$(jq -e --argjson rc "$drc" 'type=="array" and (([.[] | select(.severity=="high" or .severity=="critical")] | length > 0) == ($rc != 0))' <<<"$dout" >/dev/null && echo ok)
  e=$(pctl --json explain hello production | jq -r '.state + ":" + (.failure.class // "none")')      # of now: a failure only while it stands (T05)
  local st1; st1=$(active_rel hello production); pctl rollback hello production --dry-run >/dev/null 2>&1
  dr=$([[ $(active_rel hello production) == "$st1" ]] && echo yes)
  df=$(pctl --json diff hello production | jq -r '.changes|length')
  sg=$(pctl --json signals hello production --minutes 180 | jq -r '.releases|length')
  local tmp; tmp=$(sudo -u patuvra-agent mktemp -d)
  sudo -u patuvra-agent bash -c "cd $tmp && printf '{\"dependencies\":{\"next\":\"15\"}}' > package.json && printf \"export default { output: 'standalone' }\" > next.config.mjs"
  it=$(sudo -u patuvra-agent pctl --json init "$tmp" --name demo --write 2>/dev/null | jq -r '.framework + ":" + (.files|length|tostring)')
  sed -i "s|ghcr.io/OWNER/demo@sha256:0*|127.0.0.1:5000/testapp@${V1##*@}|; s/demo.example.com/demo.poc.test/; s/demo-staging.example.com/demo-staging.poc.test/" "$tmp/patuvra/apps/demo/compose.yaml" "$tmp/patuvra/apps/demo/paas.toml"
  iv=$(pctl validate demo --repo "$tmp/patuvra" >/dev/null 2>&1; echo $?)
  rm -rf "$tmp"
  check T33 "help=$h unknown=$u json=$j doctor=$d explain=$e dryrun-unchanged=$dr diff-changes=$df signals-releases=$sg init=$it generated-manifest-valid=$iv" \
    bash -c "[[ '$e' =~ ^(serving|held|deploying|order|approval):none$ || '$e' =~ ^(rejected|retrying|blocked):[a-z_]+$ ]] && [[ $e != *:unknown && $h == 0 && $u == 2 && $j == ok && $d == ok && $dr == yes && $sg -ge 1 && $it == nextjs:5 && $iv == 0 ]]"; }

T34() { # zero-reload release switches: a rollback and a roll-forward swap per-route files, never reload
  # the proxy; keep-alive clients (like cloudflared) and new connections see no resets and no 502s
  local since n r1 r2 lv; since=$(date '+%F %T')
  lv=$(docker inspect -f '{{range .Mounts}}{{.Destination}} {{end}}' paas-edge-caddy-1 | grep -cw /srv/live)
  KEEPALIVE=1 $LG "$PROXY/" hello.poc.test 20 8 "$OUT/t34k.json" >/dev/null & local lk=$!
  $LG "$PROXY/" hello.poc.test 20 4 "$OUT/t34n.json" >/dev/null & local ln=$!
  sleep 2; r1=$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: hello.poc.test' "$PROXY/")
  pctl rollback hello production >/dev/null 2>&1; sleep 3; forward hello production; wait $lk $ln
  n=$(journalctl -o cat CONTAINER_TAG=paas/edge/caddy --since "$since" | grep -c '"server running"')
  check T34 "live routing=$lv; 2 release switches under load -> proxy reloads=$n; keep-alive $(jq -c '{requests,errors,resets}' "$OUT/t34k.json"); new connections $(jq -c '{requests,errors,resets}' "$OUT/t34n.json")" \
    bash -c "[[ $lv == 1 && $n == 0 && $(jq '.errors + (.resets // 0)' "$OUT/t34k.json") == 0 && $(jq '.errors + (.resets // 0)' "$OUT/t34n.json") == 0 ]]"; }

T37() { # the broker believes the kernel, not the front: a front that lies about where a request came from gets nothing
  if ! systemctl is-enabled -q paas-console.socket 2>/dev/null; then skip T37 "console not enabled on this host"; return; fi
  systemctl start paas-console-broker.socket >/dev/null 2>&1
  local probe='import json, socket, sys
def ask(marker, fds):
    s = socket.socket(socket.AF_UNIX); s.settimeout(10); s.connect("/run/paas-console/broker.sock")
    socket.send_fds(s, [marker], fds) if fds else s.sendall(marker)
    req = {"method": "POST", "path": "/api/session/access", "query": {}, "headers": {"Host": "127.0.0.1:7070"},
           "cf": False, "body": "", "via": "wg", "peer": "10.66.0.2"}
    d = json.dumps(req).encode(); s.sendall(len(d).to_bytes(4, "big") + d)
    buf = b""
    while True:
        c = s.recv(65536)
        if not c: break
        buf += c
    return json.loads(buf[4:]) if len(buf) > 4 else {"code": "closed"}
a, b = socket.socketpair()
for name, marker, fds in (("nofd", b"-", []), ("ownsocket", b"F", [a.fileno()])):
    r = ask(marker, fds); print(name + "=" + str(r.get("code")) + ("_unverifiable" if "not verifiable" in str(r.get("body")) else ""))'
  local out; out=$(setpriv --reuid=paas-console --regid=paas-console --clear-groups python3 -I -c "$probe" 2>&1 | tr '\n' ' '; true)
  check T37 "as the front's user, claiming an admin device over WireGuard: $out" \
    bash -c "[[ '$out' == *'nofd=403_unverifiable'* && '$out' == *'ownsocket=403_unverifiable'* ]]"; }

T38() { # a rollback is held when the database changed since the target release ran (docs/rollback.md)
  local r=() s=t38pg url proj PG r1 r2 x
  docker rm -f paas-svc-$s >/dev/null 2>&1; docker network rm paas-svc-$s >/dev/null 2>&1
  docker volume rm paas-svc-$s-data >/dev/null 2>&1; rm -rf /var/lib/paas/services/$s /etc/paas/services/$s
  pctl service create postgres $s --memory 160m >/dev/null 2>&1
  commit "t38: bound to t38pg" bash -c "mkdir -p apps/t38 && sed 's/APP_NAME: other/APP_NAME: t38/' apps/other/compose.yaml > apps/t38/compose.yaml && printf 'name = \"t38\"\nroute_service = \"web\"\nport = 8080\nhealth_path = \"/healthz\"\n[env.production]\nhosts = [\"t38.poc.test\"]\n[bindings.DATABASE_URL]\nservice = \"$s\"\nkind = \"postgres\"\n' > apps/t38/paas.toml"
  pctl reconcile >/dev/null 2>&1; r1=$(active_rel t38 production)
  proj=$(jq -r .project /var/lib/paas/apps/t38/production/active.json 2>/dev/null); url=$(cat "/run/paas/secrets/$proj/DATABASE_URL" 2>/dev/null)
  PG=$(docker inspect -f '{{.Config.Image}}' paas-svc-$s)
  r+=("recorded=$(jq -r --arg r "$r1" 'select(.release == $r and .result == "active" and .data != null) | .data | keys | join(",")' /var/lib/paas/apps/t38/production/history.jsonl 2>/dev/null | tail -1)")
  # the next release ships a migration: a new table and a ledger row, as a migration tool would leave them
  docker run --rm -i --network paas-svc-$s --user 70 --entrypoint psql "$PG" -X -q -At "$url" \
    -c "CREATE TABLE widgets(id int primary key); CREATE TABLE schema_migrations(version text primary key); INSERT INTO schema_migrations VALUES ('20261211_widgets');" >/dev/null 2>&1
  commit "t38: second release" sed -i 's/APP_NAME: t38/APP_NAME: t38-two/' apps/t38/compose.yaml
  pctl reconcile >/dev/null 2>&1; r2=$(active_rel t38 production)
  r+=("released=$([[ -n $r1 && -n $r2 && $r1 != "$r2" ]] && echo yes || echo no)")
  x=$(pctl rollback t38 production --dry-run 2>&1); r+=("dryrun=$([[ $x == *'CHANGED since that release ran'* ]] && echo warns || echo silent)")
  x=$(pctl rollback t38 production 2>&1); r+=("plain=$([[ $x == *'--schema-changed-ok'* && $(active_rel t38 production) == "$r2" ]] && echo held || echo NOT_HELD)")
  r+=("event=$(grep -c '"rollback.schema"' /var/lib/paas/events.jsonl)")
  pctl rollback t38 production --schema-changed-ok >/dev/null 2>&1; r+=("decided=$([[ $(active_rel t38 production) == "$r1" ]] && echo back || echo stayed)")
  commit "remove t38" git rm -rq apps/t38; pctl reconcile >/dev/null 2>&1
  pctl destroy t38 production --yes >/dev/null 2>&1
  pctl service backup $s >/dev/null 2>&1                    # a purge needs a fresh backup (deletion protection)
  pctl service delete $s --confirm $s --purge >/dev/null 2>&1
  r+=("cleaned=$(( $(docker volume ls -q | grep -c "paas-svc-$s") + $(ls -d /etc/paas/services/$s 2>/dev/null | wc -l) ))")
  check T38 "${r[*]}" bash -c "[[ '${r[*]}' == 'recorded=DATABASE_URL released=yes dryrun=warns plain=held event='[1-9]*' decided=back cleaned=0' ]]"; }

# Background timers would act on the platform while these tests break it on purpose: pause the
# active ones for the run (and let a job already running finish), then start them again on exit.
PAUSED=$(systemctl list-units 'paas-*.timer' --state=active --plain --no-legend 2>/dev/null | awk '{print $1}' | xargs)
resume_timers() { [[ -n $PAUSED ]] && systemctl start $PAUSED && echo "timers resumed: $PAUSED"; }
if [[ -n $PAUSED ]]; then
  systemctl stop $PAUSED; echo "timers paused for the run: $PAUSED"
  for _ in $(seq 120); do systemctl show -p ActiveState --value paas-reconcile.service paas-watchdog.service paas-metrics.service paas-backup.service paas-audit.service paas-image-gc.service paas-proof.service | grep -q activating || break; sleep 1; done
  trap resume_timers EXIT; trap 'exit 130' INT TERM
fi

T39() { # the console broker's own user reaches root's files where pctl broker-access gives it, nothing else (A-BROKER-UID step 3)
  local r=() miss sec
  if ! id paas-broker >/dev/null 2>&1; then fail T39 "no user paas-broker"; return; fi
  local B=(setpriv --reuid=paas-broker --regid=paas-broker --init-groups)
  pctl reconcile >/dev/null 2>&1
  local ba; ba=$(pctl --json broker-access check 2>/dev/null)
  miss=$(jq -r '.missing | length' <<<"$ba")
  [[ $miss == 0 ]] || jq -c '.missing[:5]' <<<"$ba"        # which paths, in the log (gate 0.23.0 r1 kept only the count)
  r+=("missing=${miss:-?}")
  # what Bridge reads and writes of root's state, as the broker's user (umask 0077 and 0600 modes on root's side)
  r+=("events=$("${B[@]}" sh -c 'tail -c 100 /var/lib/paas/events.jsonl >/dev/null 2>&1 && echo read || echo no')")
  # in a subshell: a failed redirection on the special builtin `:` ends sh itself, before `|| echo no` (dash; release
  # gate 0.23.0 r1 printed nothing for a refused write)
  r+=("append=$("${B[@]}" sh -c '(: >> /var/lib/paas/events.jsonl) 2>/dev/null && echo yes || echo no')")
  r+=("active=$("${B[@]}" sh -c 'cat /var/lib/paas/apps/hello/production/active.json >/dev/null 2>&1 && echo read || echo no')")
  r+=("lock=$("${B[@]}" sh -c 'exec 3<>/run/paas/pctl.lock 2>/dev/null && echo opened || echo no')")
  r+=("toml=$("${B[@]}" sh -c 'cat /etc/paas/platform.toml >/dev/null 2>&1 && echo read || echo no')")
  # the proxy's route files: read (Bridge's route view), never written (R11-11 made them read-only, not kept out)
  r+=("routes=$("${B[@]}" sh -c 'ls /var/lib/paas/caddy/live >/dev/null 2>&1 && echo read || echo no')")
  r+=("routewrite=$("${B[@]}" sh -c '(: > /var/lib/paas/caddy/live/.t39) 2>/dev/null && echo YES || echo no')")
  rm -f /var/lib/paas/caddy/live/.t39
  # and what it is not given: the host's age identity, an app's secrets, the proxy's admin API, root's own repositories
  sec=$(ls /run/paas/secrets/hello-production-*/API_TOKEN 2>/dev/null | head -1)
  r+=("agekey=$("${B[@]}" sh -c 'cat /etc/paas/keys/host.agekey >/dev/null 2>&1 && echo READ || echo no')")
  r+=("secret=$([[ -n $sec ]] && { "${B[@]}" cat "$sec" >/dev/null 2>&1 && echo READ || echo no; } || echo missing)")
  r+=("proxyadmin=$("${B[@]}" sh -c 'ls /run/paas/caddy-admin >/dev/null 2>&1 && echo READ || echo no')")
  r+=("git=$("${B[@]}" sh -c 'ls /var/lib/paas-git >/dev/null 2>&1 && echo READ || echo no')")
  check T39 "${r[*]}" bash -c "[[ '${r[*]}' == 'missing=0 events=read append=yes active=read lock=opened toml=read routes=read routewrite=no agekey=no secret=no proxyadmin=no git=no' ]]"; }

T40() { # the console broker runs as its own user with no capability; host control and the Docker guard open to its
  # group only; an app's logs reach Bridge through host control, redacted by root (A-BROKER-UID step 3b)
  if ! systemctl is-enabled -q paas-console.socket 2>/dev/null; then skip T40 "console not enabled on this host"; return; fi
  local r=() R pid tok lines
  systemctl stop paas-console-broker.service 2>/dev/null || true      # socket-activated: the next request starts it
  R=$(pctl console --role read | grep -o 'k=[A-Za-z0-9_-]*' | cut -c3-)
  r+=("api=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $R" http://127.0.0.1:7070/api/overview)")
  pid=$(systemctl show -p MainPID --value paas-console-broker.service)
  r+=("user=$(ps -o user= -p "$pid" 2>/dev/null | xargs)")
  r+=("capeff=$(awk '/^CapEff/{print $2}' /proc/"$pid"/status 2>/dev/null)")
  r+=("capbnd=$(awk '/^CapBnd/{print $2}' /proc/"$pid"/status 2>/dev/null)")
  r+=("hostctl=$(stat -c '%U:%G:%a' /run/paas-hostctl/ctl.sock 2>/dev/null)")
  r+=("guard=$(stat -c '%U:%G:%a' /run/paas-guard/docker.sock 2>/dev/null)")
  # another user (not in the group) reaches neither socket
  r+=("other=$(setpriv --reuid=nobody --regid=nogroup --clear-groups python3 -I -c 'import socket
n = 0
for p in ("/run/paas-hostctl/ctl.sock", "/run/paas-guard/docker.sock"):
    try:
        s = socket.socket(socket.AF_UNIX); s.connect(p); n += 1
    except OSError:
        pass
print(n)' 2>/dev/null)")
  # a line in hello's container log that holds its API token (journald's native protocol, the container's own tag):
  # Bridge shows the line, never the token
  tok=$(sed -n 1p /run/poc/canaries)
  python3 -I -c 'import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
s.sendto(("CONTAINER_TAG=paas/hello/production/web\nMESSAGE=t40 token=" + sys.argv[1] + "\n").encode(), "/run/systemd/journal/socket")' "$tok"
  sleep 1
  lines=$(curl -s -H "Authorization: Bearer $R" 'http://127.0.0.1:7070/api/logs?app=hello&env=production&n=50' | jq -r '.lines[]?' 2>/dev/null)
  r+=("logline=$(grep -c 't40 token=' <<<"$lines")")
  r+=("leak=$(grep -cF "$tok" <<<"$lines")")
  # the proxy's access log, which Bridge's traffic view folds: its user reads it (mode 0640 and its ACL)
  r+=("edgelog=$(setpriv --reuid=paas-broker --regid=paas-broker --init-groups sh -c 'head -c 1 /var/log/paas-edge/access.log >/dev/null 2>&1 && echo read || echo no')")
  check T40 "${r[*]}" bash -c "[[ '${r[*]}' == 'api=200 user=paas-broker capeff=0000000000000000 capbnd=0000000000000000 hostctl=root:paas-broker:660 guard=root:paas-broker:660 other=0 logline=1 leak=0 edgelog=read' ]]"; }

T41() { # root's units have a home of their own: settings left in the state tree, which was their HOME up to 0.22.0, are
  # read by no tool root runs (R11-14: ufw, a Python program, loaded a .pth from it as root). The console broker, who
  # could write there up to 0.25, cannot any more (R14-39); what it left before that is still there.
  local r=() mark=/run/poc/t41 plant
  install -d -m 0700 "$mark"
  plant='import os, sys
m, s = sys.argv[1], "/var/lib/paas"
target = m + "/pth"
for d in ("/.curlrc", "/.popt", "/.local"):
    try:
        os.mkdir(s + d + ".try"); os.rmdir(s + d + ".try"); print("wrote", end="")
    except PermissionError:
        print("refused", end=" ")
if os.geteuid():
    sys.exit()
for minor in range(8, 16):
    d = f"{s}/.local/lib/python3.{minor}/site-packages"
    os.makedirs(d, exist_ok=True)
    open(f"{d}/zz-t41.pth", "w").write(f"import os; open({target!r}, \"w\").close()\n")
open(f"{s}/.curlrc", "w").write(f"trace-ascii = \"{m}/curlrc\"\n")
open(f"{s}/.popt", "w").write(f"rsync alias --numeric-ids --numeric-ids --log-file={m}/popt\n")'
  r+=("broker=$(setpriv --reuid=paas-broker --regid=paas-broker --init-groups python3 -I -c "$plant" "$mark" 2>&1 | xargs -n1 | sort -u | xargs)")
  python3 -I -c "$plant" "$mark" >/dev/null 2>&1; chown -R paas-broker:paas-broker /var/lib/paas/.local /var/lib/paas/.curlrc /var/lib/paas/.popt
  r+=("planted=$(stat -c %U /var/lib/paas/.local /var/lib/paas/.curlrc /var/lib/paas/.popt 2>/dev/null | sort -u | xargs)")
  systemctl start paas-audit.service 2>/dev/null       # oneshot: returns when `pctl audit` (it runs ufw status) is done
  r+=("ran=$(ls "$mark" | xargs)")
  r+=("home=$(stat -c '%U:%a' /var/lib/paas-home 2>/dev/null)")
  r+=("$(systemctl show -p Environment --value paas-audit.service | grep -o 'HOME=[^ ]*')")
  r+=("doctor=$(pctl --json doctor 2>/dev/null | jq '[.[] | select(.subject == "root-home")] | length')")
  rm -rf /var/lib/paas/.local /var/lib/paas/.curlrc /var/lib/paas/.popt "$mark"
  check T41 "${r[*]}" bash -c "[[ '${r[*]}' == 'broker=refused planted=paas-broker ran= home=root:700 HOME=/var/lib/paas-home doctor=1' ]]"; }

T42() { # root's minutely samples are in its own directory: a link at the state tree's old name is not followed (R11-23:
  # sqlite opened state/metrics.db by name and made a database wherever a link pointed). The broker cannot leave one any
  # more (R14-39); one it left on an earlier version is as harmless.
  local r=() mark=/run/poc/t42
  install -d -m 0700 "$mark"
  rm -f /var/lib/paas/metrics.db
  r+=("broker=$(setpriv --reuid=paas-broker --regid=paas-broker --init-groups ln -s "$mark/made.db" /var/lib/paas/metrics.db 2>/dev/null \
      && echo wrote || echo refused)")
  ln -sf "$mark/made.db" /var/lib/paas/metrics.db; chown -h paas-broker:paas-broker /var/lib/paas/metrics.db
  r+=("linked=$(stat -c %U /var/lib/paas/metrics.db 2>/dev/null)")
  systemctl start paas-metrics.service 2>/dev/null     # oneshot: returns when the collection is done
  r+=("made=$([[ -e $mark/made.db ]] && echo yes || echo no)")
  r+=("dir=$(stat -c '%U:%a' /var/lib/paas-metrics 2>/dev/null)" "db=$(stat -c '%U:%a' /var/lib/paas-metrics/metrics.db 2>/dev/null)")
  r+=("read=$(setpriv --reuid=paas-broker --regid=paas-broker --init-groups python3 -I -c 'import sqlite3
c = sqlite3.connect("file:/var/lib/paas-metrics/metrics.db?mode=ro", uri=True)
print("ok" if c.execute("SELECT count(*) FROM samples").fetchone()[0] > 0 else "empty")' 2>/dev/null || echo refused)")
  r+=("write=$( (setpriv --reuid=paas-broker --regid=paas-broker --init-groups touch /var/lib/paas-metrics/t42) 2>/dev/null \
      && echo allowed || echo refused)")
  rm -f /var/lib/paas/metrics.db /var/lib/paas-metrics/t42; rm -rf "$mark"
  check T42 "${r[*]}" bash -c "[[ '${r[*]}' == 'broker=refused linked=paas-broker made=no dir=root:750 db=root:640 read=ok write=refused' ]]"; }

T43() { # images no release needs leave the registry; what the running releases use stays (B-GC, pctl image-gc);
  # the registry's API refuses deletes (R11-27).
  # Only the test's own repository is a candidate (--repository), so the other tests' images are never touched.
  # Images of their own (V1 plus a label: a new config, so a new manifest, no network): 0.24.0 gate round 1 tagged V1
  # itself, and an image a running container uses keeps every name it has (t43@ too), so nothing was a candidate.
  local r=() t=127.0.0.1:5000/t43 before after
  printf 'FROM %s\nLABEL paas.test=t43-a\n' "$V1" | docker build -q -t "$t:a" - >/dev/null 2>&1
  docker push -q "$t:a" >/dev/null 2>&1
  local a; a=$(docker inspect --format '{{index .RepoDigests 0}}' "$t:a" | grep -o 'sha256:[0-9a-f]*' | head -1)
  pctl image-gc --apply --grace-days 0 --repository t43 >/dev/null 2>&1     # first seen: the newest, kept
  printf 'FROM %s\nLABEL paas.test=t43-b\n' "$V1" | docker build -q -t "$t:b" - >/dev/null 2>&1
  docker push -q "$t:b" >/dev/null 2>&1
  # installed (the gate's guests run with timers off: PAAS_ENABLE_TIMERS=0, so "enabled" is the install test's)
  r+=("timer=$(systemctl cat paas-image-gc.timer >/dev/null 2>&1 && echo installed)")
  # the registry's API refuses a delete from any client (R11-27): only root's collection removes, in the storage
  local b; b=$(docker inspect --format '{{index .RepoDigests 0}}' "$t:b" | grep -o 'sha256:[0-9a-f]*' | head -1)
  r+=("api_delete=$(curl -s -o /dev/null -w '%{http_code}' -X DELETE "http://127.0.0.1:5000/v2/t43/manifests/$b")")
  r+=("plan=$(pctl --json image-gc --grace-days 0 --repository t43 2>/dev/null | jq -r '[.remove[].repo] | join(",")')")
  pctl image-gc --apply --grace-days 0 --repository t43 >/dev/null 2>&1; r+=("rc=$?")
  r+=("removed=$(curl -s -o /dev/null -w '%{http_code}' -H 'Accept: application/vnd.docker.distribution.manifest.v2+json' \
      -H 'Accept: application/vnd.oci.image.manifest.v1+json' "http://127.0.0.1:5000/v2/t43/manifests/$a")")
  local live=0 gone=0 ref       # the seeded app's images: the same manifest as t43:a, in their own repository
  for ref in "$V1" "$V2"; do
    curl -fs -o /dev/null -H 'Accept: application/vnd.docker.distribution.manifest.v2+json' \
      -H 'Accept: application/vnd.oci.image.manifest.v1+json' "http://127.0.0.1:5000/v2/testapp/manifests/${ref##*@}" \
      && live=$((live + 1)) || gone=$((gone + 1))
  done
  r+=("kept=$live/$((live + gone))")
  r+=("record=$(pctl --json doctor 2>/dev/null | jq '[.[] | select(.subject == "image-gc")] | length')")
  docker image rm "$t:a" "$t:b" >/dev/null 2>&1
  check T43 "${r[*]}" bash -c "[[ '${r[*]}' == 'timer=installed api_delete=405 plan=t43 rc=0 removed=404 kept=2/2 record=0' ]]"; }

# answers everybody at once: small ones at /, 1 MB at /big, written as it is read; what is sent to /sink nobody takes
CROWD_APP='import asyncio,socket
B=b"x"*16384
async def serve(r,w):
    for b in (socket.SO_SNDBUF,socket.SO_RCVBUF): w.get_extra_info("socket").setsockopt(socket.SOL_SOCKET,b,65536)
    w.transport.set_write_buffer_limits(0)
    try:
        while True:
            q=(await r.readuntil(b"\r\n\r\n")).split(b"\r\n")[0]; n=64 if b" /big" in q else 0
            if b" /sink" in q: await asyncio.sleep(30)
            w.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n"%(n*len(B) or 2)+(b"" if n else b"ok"))
            for _ in range(n):
                w.write(B); await w.drain()
            await w.drain()
    except Exception: pass
    finally: w.close()
async def main():
    async with await asyncio.start_server(serve,"0.0.0.0",8080,backlog=4096,limit=8192) as s: await s.serve_forever()
asyncio.run(main())'

most() { cat "/sys/fs/cgroup/system.slice/$1/memory.peak" 2>/dev/null | awk '{printf "%dM", $1 / 1048576}'; }     # what the kernel counted for it at most, sockets too
T44() { # the relay and the proxy hold the connections they let in: 2,500 clients that ask all the time, then 2,500 that do not read a
  # large answer, then 2,500 that send one which the app does not take (R14-75: up to 0.25 a thousand clients had the proxy killed
  # for its memory, and every app was gone with it; R14-93: the relay in front of it, and the ingress of direct HTTPS)
  local r=() c=paas-edge-caddy-1 rc0 nr0 ni0 a b d e="" app
  app=$(CROWD_APP=$CROWD_APP python3 - "$STATE/apps/other/compose.yaml" <<'PY'
import os, re, sys
text = open(sys.argv[1]).read()
image = re.search(r"image: (\S+)", text).group(1)
code = "".join("        " + line + "\n" for line in os.environ["CROWD_APP"].splitlines())
print(re.sub(r"(?m)^( *)image: .*$", lambda m: f"{m[1]}image: {image}\n{m[1]}command:\n{m[1]}  - python3\n{m[1]}  - -c\n{m[1]}  - |\n" + code.rstrip("\n"), text, count=1)
      .replace("APP_NAME: other", "APP_NAME: t44"))
PY
)
  commit "t44: an app many can ask at once" bash -c "mkdir -p apps/t44 && printf '%s\n' \"\$1\" > apps/t44/compose.yaml && printf 'name = \"t44\"\nroute_service = \"web\"\nport = 8080\nhealth_path = \"/healthz\"\n[env.production]\nhosts = [\"t44.poc.test\"]\nmemory = \"512m\"\n' > apps/t44/paas.toml" - "$app"
  pctl reconcile >/dev/null 2>&1; r+=("up=$(code t44.poc.test /)")
  rc0=$(docker inspect -f '{{.RestartCount}}' $c); nr0=$(systemctl show paas-edge-relay.service -p NRestarts --value)
  a=$(ulimit -n 8192; python3 "$P/tests/tools/crowd.py" 20 2500 t44.poc.test 8080 /)
  r+=("busy=$(jq -r 'if .most > 1500 and .answers["200"] > 1000 then "held" else (. | tojson) end' <<<"$a")")
  b=$(ulimit -n 8192; python3 "$P/tests/tools/crowd.py" 20 2500 t44.poc.test 8080 /big slow)
  r+=("slow=$(jq -r 'if .most > 1500 then "held" else (. | tojson) end' <<<"$b")")
  d=$(ulimit -n 8192; python3 "$P/tests/tools/crowd.py" 20 2500 t44.poc.test 8080 /sink upload)
  r+=("upload=$(jq -r 'if .most > 1500 then "held" else (. | tojson) end' <<<"$d")")
  if [[ $PROFILE != production ]]; then                    # it opens ports 80 and 443
    pctl ingress --apply --ca internal >/dev/null 2>&1; ni0=$(systemctl show paas-ingress.service -p NRestarts --value)
    until_ok 30 '[ "$(curl -sk -m 5 -o /dev/null -w "%{http_code}" --resolve t44.poc.test:443:127.0.0.1 https://t44.poc.test/)" = 200 ]'
    e=$(ulimit -n 8192; python3 "$P/tests/tools/crowd.py" 25 2500 t44.poc.test 443 /big slow tls)
    r+=("https=$(jq -r 'if .most > 1500 then "held" else (. | tojson) end' <<<"$e")/$(( $(systemctl show paas-ingress.service -p NRestarts --value) - ni0 ))")
  fi
  r+=("restarts=$(( $(docker inspect -f '{{.RestartCount}}' $c) - rc0 ))/$(( $(systemctl show paas-edge-relay.service -p NRestarts --value) - nr0 ))")
  r+=("after=$(until_ok 5 '[ "$(code hello.poc.test /healthz)" = 200 ]' && echo served || echo gone)")
  local peaks="at most: relay $(most paas-edge-relay.service), proxy $(most "docker-$(docker inspect -f '{{.Id}}' $c).scope"), ingress $(most paas-ingress.service)"
  [[ $PROFILE == production ]] || pctl ingress --off >/dev/null 2>&1
  commit "remove t44" git rm -rq apps/t44; pctl reconcile >/dev/null 2>&1; pctl destroy t44 production --yes >/dev/null 2>&1
  check T44 "${r[*]} (${a:-no answer}; slow: ${b:-no answer}; upload: ${d:-no answer}; https: ${e:-not tried}; $peaks)" \
    bash -c "[[ '${r[*]}' == 'up=200 busy=held slow=held upload=held'?(' https=held/0')' restarts=0/0 after=served' ]]"; }

T45() { # the proxy comes back with every app behind it: removed, out of an app's network, there but silent (up to 0.25
  # the first two left every app down with a proxy that `pctl status` said runs, and the third was nobody's business)
  local r=() c=paas-edge-caddy-1 n0; n0=$(wc -l < /var/lib/paas/events.jsonl)
  docker rm -f $c >/dev/null 2>&1; pctl watchdog >/dev/null 2>&1
  r+=("removed=$(until_ok 10 '[ "$(code hello.poc.test /healthz)" = 200 ]' && echo served || echo gone)")
  docker network disconnect "$(docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{println $k}}{{end}}' $c | grep '^paas\.hello\.production' | head -1)" $c
  pctl watchdog >/dev/null 2>&1
  r+=("cut_off=$(until_ok 10 '[ "$(code hello.poc.test /healthz)" = 200 ]' && echo served || echo gone)")
  kill -STOP "$(docker inspect -f '{{.State.Pid}}' $c)"
  until_ok 90 '[ "$(docker inspect -f "{{.State.Health.Status}}" paas-edge-caddy-1)" = unhealthy ]'; r+=("silent=$(pctl --json status | jq -r .proxy)")
  pctl watchdog >/dev/null 2>&1; pctl watchdog >/dev/null 2>&1
  r+=("again=$(until_ok 15 '[ "$(code hello.poc.test /healthz)" = 200 ]' && echo served || echo gone)")
  r+=("said=$(tail -n +$((n0 + 1)) /var/lib/paas/events.jsonl | jq -rs '[.[] | select(.event | startswith("edge.")) | .event[5:]] | join(",")')")
  check T45 "${r[*]}" bash -c "[[ '${r[*]}' == 'removed=served cut_off=served silent=false again=served said=started,joined,started' ]]"; }

T46() { # one commit gives a public name to another app (R14-224): somebody answers on it all the time. Up to 0.26 it was 404 until the
  # next pass where the new owner comes first by its own name, as here, with "deploy failed" to every channel; and a swap was refused.
  # The proxy reads its configuration anew for each move, which can cost a new connection its first request (docs/architecture.md): as in T29,
  # a client asks again once, and how often it had to is in the answer
  local r=() n0 out who='jq -r ".app // empty"' lg
  hosts_of() { sed -i -E "0,/^hosts = .*/s//hosts = [$2]/" "$STATE/apps/$1/paas.toml"; }       # production comes first in both files
  moves() { n0=$(wc -l < /var/lib/paas/events.jsonl); commit "$1" bash -c true || true; out=$(pctl reconcile 2>/dev/null)
    r+=("$2=$(jq -r '[(.deployed | join("+")), (.failed + .standing | length)] | join("/")' <<<"$out" | sed 's#/production##g')"
        "told=$(tail -n +$((n0 + 1)) /var/lib/paas/events.jsonl | jq -rs '[.[] | select(.event == "deploy.failed")] | length')"); }
  hosts_of other '"other.poc.test", "moves.poc.test"'; moves "other answers on a second name" two
  RETRY_RESETS=1 $LG "$PROXY/" moves.poc.test 25 4 "$OUT/t46.json" >/dev/null & lg=$!
  sleep 1; hosts_of hello '"hello.poc.test", "moves.poc.test"'; hosts_of other '"other.poc.test"'; moves "the name goes to hello" given
  r+=("by=$(get moves.poc.test / | eval "$who")"); wait $lg; r+=("lost=$(jq -r .errors "$OUT/t46.json")" "releases=$(jq -r '.releases | length' "$OUT/t46.json")")
  # its new owner goes back to a release from before it had the name, and answers on it all the same: up to 0.26 that was 404 (R14-230)
  pctl rollback hello production >/dev/null 2>&1; r+=("back=$?/$(get moves.poc.test / | eval "$who"),$(get hello.poc.test / | eval "$who")"); forward hello production
  # the app that gave it away goes back to its release from before: it answers on what it has left, and the name stays (R14-226)
  pctl rollback other production >/dev/null 2>&1; r+=("undone=$?/$(get moves.poc.test / | eval "$who"),$(get other.poc.test / | eval "$who")"); forward other production
  # hello goes first, and answers on the name it gives away until other is live (R14-229)
  RETRY_RESETS=1 $LG "$PROXY/" moves.poc.test 25 4 "$OUT/t46m.json" >/dev/null & lg=$!; RETRY_RESETS=1 $LG "$PROXY/" other.poc.test 25 4 "$OUT/t46o.json" >/dev/null & lg="$lg $!"
  sleep 1; hosts_of hello '"hello.poc.test", "other.poc.test"'; hosts_of other '"moves.poc.test"'; moves "they swap" swapped
  # shellcheck disable=SC2086 # two numbers
  r+=("by=$(get other.poc.test / | eval "$who"),$(get moves.poc.test / | eval "$who")"); wait $lg; r+=("lost=$(jq -rs 'map(.errors) | join("+")' "$OUT"/t46[mo].json)")
  hosts_of hello '"hello.poc.test"'; hosts_of other '"other.poc.test"'; moves "as before" back; r+=("by=$(get other.poc.test / | eval "$who")")
  check T46 "${r[*]} asked-again=$(jq -s 'map(.resets) | add' "$OUT"/t46.json "$OUT"/t46[mo].json)" test "${r[*]}" = "two=other/0 told=0 given=hello+other/0 told=0 by=hello lost=0 releases=2 back=0/hello,hello undone=0/hello,other swapped=hello+other/0 told=0 by=hello,other lost=0+0 back=other+hello/0 told=0 by=other"; }

T47() { # who may open an app belongs to the environment, as Git says (R14-232): up to 0.26 going back to a release from before an app was
  # closed opened it to everybody, until the next deploy
  local r=() w pass on=$OUT/t47.on toml=$STATE/apps/hello/paas.toml
  ask() { curl -s -m 5 -o /dev/null -w '%{http_code}\n' -H 'Host: hello.poc.test' ${1:+-H "Cookie: paas_preview=$1"} "$PROXY/healthz"; }
  asks() { while [[ -e $on ]]; do ask; sleep 0.05; done > "$OUT/t47.codes"; }
  door() { sed -i '/^private = true$/d' "$toml"; [[ $1 == open ]] || sed -i '0,/^\[env.production\]$/s//[env.production]\nprivate = true/' "$toml"; }
  door shut; commit "hello is for who has its pass" true; forward hello production; pass=$(< /var/lib/paas/apps/hello/production/preview-pass)
  r+=("shut=$(ask)/$(ask "$pass")"); touch "$on"; asks & w=$!
  pctl rollback hello production >/dev/null 2>&1; r+=("back=$?/$(ask "$pass")"); pctl watchdog >/dev/null 2>&1; pctl reconcile >/dev/null 2>&1; sleep 1
  rm -f "$on"; wait $w; r+=("strangers=$(sort -u "$OUT/t47.codes" | paste -sd,)" "said=$(pctl --json status | jq -r '.apps[] | select(.app == "hello" and .env == "production") | .private')")
  door open; commit "everybody opens hello again" true; pctl reconcile >/dev/null 2>&1; r+=("open=$(ask)")
  check T47 "${r[*]}" test "${r[*]}" = "shut=401/200 back=0/200 strangers=401 said=true open=200"; }

for t in T01 T02 T03 T04 T05 T06 T07 T08 T09 T10 T11 T12 T13 T14 T15 T16 T17 T18 T19 T20 T21 T22 T23 T24 T25 T26 T27 T28 T29 T30 T31 T32 T33 T34 T35 T36 T37 T38 T39 T40 T41 T42 T43 T44 T45 T46 T47; do run "$t"; done
echo "=== $( [[ $FAILS == 0 ]] && echo ALL PASSED || echo "$FAILS FAILED") ==="
exit $((FAILS > 0))
