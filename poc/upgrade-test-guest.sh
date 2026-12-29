#!/usr/bin/env bash
# Upgrade from the previous release to this tree, inside a fresh VM (poc/install-test.sh --upgrade-from copies
# this tree to /opt/platform and the previous release's tree to /opt/previous, then runs this as root).
# What an operator lives through: an installation of the previous release with an app and a database full of
# data, an upgrade that fails and has to go back to it by itself, the upgrade while visitors keep arriving, the days
# after it (poc/day2-guest.py), an upgrade that is killed half way with nobody there, and going back without a network.
# Every step is recorded; the result is $OUT/result.json (poc/release-gate.sh reads it).
set -uo pipefail
P=${PAAS_REPO:-/opt/platform}
PREV_TREE=${PAAS_PREVIOUS:-/opt/previous}
DOMAIN=upgrade-test.example
REG=127.0.0.1:5000
OUT=/var/lib/paas-test/upgrade; mkdir -p "$OUT"
REL=/root/rel
FAILS=0; N=0; STEPS=(); WITHOUT=""       # WITHOUT: what the steps that are left would work on, and is not there
export DEBIAN_FRONTEND=noninteractive

step() {   # step "name" function...
  local name=$1; shift
  N=$((N + 1)); local log t0 rc; log=$(printf '%s/%02d.log' "$OUT" "$N"); t0=$(date +%s)
  if [[ -n $WITHOUT ]]; then echo "not run: $WITHOUT" >"$log"; rc=1
  else : >"$log"; ( set -euo pipefail; "$@" ) >>"$log" 2>&1; rc=$?; fi
  local secs=$(($(date +%s) - t0))
  if [[ $rc == 0 ]]; then printf 'ok    %2d  %s (%ss)\n' "$N" "$name" "$secs"
  else printf 'FAIL  %2d  %s (%ss)\n' "$N" "$name" "$secs"; tail -n 30 "$log" | sed 's/^/        | /'; FAILS=$((FAILS + 1)); fi
  STEPS+=("$(python3 -I -c 'import json,sys; print(json.dumps({"name": sys.argv[1], "ok": sys.argv[2] == "0", "seconds": int(sys.argv[3])}))' "$name" "$rc" "$secs")")
}
json() { python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1], {"d": d}))' "$1"; }
wait_for() { local n=$1; shift; for _ in $(seq 1 "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; "$@"; }
version_in() { sed -n 's/^VERSION = "\([^"]*\)".*/\1/p' "$1/pctl/pctl.py" | head -1; }
installed() { pctl --json version | json "d['version'] + ' ' + str((d.get('installed') or {}).get('release'))"; }
PREV=$(version_in "$PREV_TREE"); CUR=$(version_in "$P"); NEXT="${CUR%.*}.$(( ${CUR##*.} + 1 ))"   # a later release to fail
etc_digest() { (cd /etc/paas && find . -type f -print0 | sort -z | xargs -0 sha256sum) | sha256sum | cut -c1-16; }
pg() { docker run --rm -i --network paas-svc-upg --user 70 --entrypoint psql "$(docker inspect -f '{{.Config.Image}}' paas-svc-upg)" -X -q -At "$(cat "/run/paas/secrets/$(json "d['project']" </var/lib/paas/apps/dbapp/production/active.json)/DATABASE_URL")" "$@"; }
rows() { pg -c "SELECT count(*) || ':' || md5(string_agg(id || ':' || note, ',' ORDER BY id)) FROM orders"; }

# ------------------------------------------------------------ a repository with both releases, signed
release_repo() {
  [[ -n $PREV && -n $CUR && $PREV != "$CUR" ]] || { echo "versions: previous '$PREV', this tree '$CUR'"; return 1; }
  # a checkout needs it before the installer brings it, and Debian's cloud image has none (docs/install.md)
  command -v git >/dev/null || { wait_for 60 apt-get update -qq; wait_for 60 apt-get install -y -qq --no-install-recommends git; }
  rm -rf "$REL" /root/release-key*; mkdir -p "$REL"; cd "$REL"
  ssh-keygen -q -t ed25519 -N '' -C release -f /root/release-key
  git init -q -b main; git config user.name "Release Test"; git config user.email release@upgrade-test.invalid
  git config gpg.format ssh; git config user.signingkey /root/release-key
  rel() {   # rel TREE VERSION [CHANGE]: the tree as it is, with only the test key trusted
    find "$REL" -mindepth 1 -maxdepth 1 ! -name .git -exec rm -rf {} +
    tar -C "$1" --exclude=./.git -cf - . | tar -C "$REL" -xf -      # the tree without its own .git, if any
    sed -i "s/^VERSION = \"[^\"]*\"/VERSION = \"$2\"/" pctl/pctl.py
    { grep '^#' release-signers 2>/dev/null; echo "release@upgrade-test $(cut -d' ' -f1,2 /root/release-key.pub)"; } > release-signers.new
    mv release-signers.new release-signers
    ${3:-true}
    git add -A; git commit -q -m "release $2"; git tag -s "v$2" -m "release $2"
  }
  next_release() {   # what a later release may change: a module, a new module, a unit, a file in /etc/paas (UPG-12)
    echo "# next" >> pctl/notify.py; echo '"""next"""' > pctl/nextonly.py; echo "# next" >> host/systemd/paas-metrics.timer
    echo 'echo next > /etc/paas/next-marker' >> host/bootstrap.sh
    printf '[Unit]\nDescription=next only\n[Timer]\nOnCalendar=yearly\nUnit=paas-metrics.service\n' > host/systemd/paas-nextonly.timer
  }
  rel "$PREV_TREE" "$PREV"; rel "$P" "$CUR"; rel "$P" "$NEXT" next_release
  git checkout -q "v$PREV"
}

# ------------------------------------------------------------ the previous release, in use
install_previous() {
  cd "$REL"; ./install.sh --domain "$DOMAIN" --name "Upgrade Test" --yes
  pctl setup --apply
  ./install.sh --finish
  [[ $(installed) == "$PREV v$PREV" ]] || { installed; return 1; }
}
apps_in_use() {   # a web app and an app bound to a PostgreSQL service holding 20,000 rows
  docker build -q -t "$REG/testapp:v1" --build-arg APP_VERSION=v1 "$P/poc/testapp" >/dev/null
  docker push -q "$REG/testapp:v1" >/dev/null
  local image; image=$(docker inspect --format '{{index .RepoDigests 0}}' "$REG/testapp:v1")
  pctl service create postgres upg --memory 160m
  rm -rf /root/state; git clone -q /srv/git/state.git /root/state; cd /root/state
  git config user.name "Upgrade Test"; git config user.email upgrade-test@example.invalid
  git config gpg.format ssh; git config user.signingkey /etc/paas/keys/state-signing; git config commit.gpgsign true
  mkdir -p apps
  for a in hello dbapp; do
    cp -r "$P/examples/state/apps/other" "apps/$a"
    sed -i "s|__IMAGE__|$image|; s/APP_NAME: other/APP_NAME: $a/" "apps/$a/compose.yaml"
    sed -i "s|^name = \"other\"|name = \"$a\"|; s|other.poc.test|$a.$DOMAIN|" "apps/$a/paas.toml"
  done
  printf '[bindings.DATABASE_URL]\nservice = "upg"\nkind = "postgres"\n' >> apps/dbapp/paas.toml
  git add -A; git commit -q -m "two apps"; git push -q origin main
  pctl reconcile || true
  for a in hello dbapp; do wait_for 120 curl -fsS -H "Host: $a.$DOMAIN" http://127.0.0.1:8080/ || { pctl status; return 1; }; done
  pg -c "CREATE TABLE orders(id int primary key, note text); INSERT INTO orders SELECT g, md5(g::text) FROM generate_series(1,20000) g;"
  rows | tee "$OUT/rows.before"
  pctl --json status | json 'sorted(a["app"] + "/" + a["env"] for a in d["apps"])' | tee "$OUT/apps.before"
  pctl --json status | json '[a["app"] + "@" + a["release"][:12] for a in d["apps"]]' > "$OUT/releases.before"
  # as a server has it that builds in containers (pctl/builder.py, ctr_ready): its bridge has a name of its own, and the
  # preflight took it for somebody else's network and refused every upgrade
  docker network create --driver bridge --label paas.platform=true --label paas.role=build \
    --opt com.docker.network.bridge.name=paasbuild0 --opt com.docker.network.bridge.enable_icc=false paas-build
  # as its owner may have it: lines of their own in Docker's settings. Up to 0.26 every upgrade and every way back put the platform's own
  # file in the place of that one, and with `data-root` on a larger disk all apps and databases were away (R14-309)
  python3 -I - <<'PY'
import json
f = "/etc/docker/daemon.json"
d = json.load(open(f))
json.dump({**d, "data-root": "/var/lib/docker", "max-concurrent-downloads": 4}, open(f, "w"), indent=1)
PY
  systemctl reset-failed docker; systemctl restart docker     # its unit refuses a fourth start within a minute, and the installation had three
  docker_since > "$OUT/docker.since"
  for a in hello dbapp; do wait_for 120 curl -fsS -H "Host: $a.$DOMAIN" http://127.0.0.1:8080/ || { pctl status; return 1; }; done
}
docker_since() { systemctl show -p ActiveEnterTimestamp --value docker; }
owners_docker() {     # what the owner wrote is there, beside all that the platform needs, and Docker was not started again for it
  python3 -I - <<'PY'
import json, sys
d = json.load(open("/etc/docker/daemon.json"))
sys.exit(0 if (d.get("data-root"), d.get("max-concurrent-downloads"), d.get("live-restore")) == ("/var/lib/docker", 4, True) else f"/etc/docker/daemon.json has {d}")
PY
  [[ $(docker_since) == "$(cat "$OUT/docker.since")" ]] || { echo "Docker was started again"; return 1; }
  echo "the owner's own Docker settings are as they were"
}

# ------------------------------------------------------------ the upgrade, while visitors keep arriving
LOAD=/root/load.py
write_load() {
  cat > "$LOAD" <<'PY'
import http.client, json, os, sys, threading, time
stop, out, hosts = sys.argv[1], sys.argv[2], sys.argv[3:]
res = {h: {"requests": 0, "errors": 0, "kinds": {}} for h in hosts}
lock = threading.Lock()
def probe(h):
    while not os.path.exists(stop):
        ok, kind = False, ""
        try:
            c = http.client.HTTPConnection("127.0.0.1", 8080, timeout=5)
            c.request("GET", "/", headers={"Host": h}); r = c.getresponse(); r.read(); c.close()
            ok, kind = r.status == 200, str(r.status)
        except Exception as e:
            kind = type(e).__name__
        with lock:
            res[h]["requests"] += 1
            if not ok:
                res[h]["errors"] += 1; res[h]["kinds"][kind] = res[h]["kinds"].get(kind, 0) + 1
        time.sleep(0.02)
ts = [threading.Thread(target=probe, args=(h,)) for h in hosts for _ in range(2)]
for t in ts: t.start()
for t in ts: t.join()
json.dump(res, open(out, "w"))
PY
}
under_load() {   # under_load OUTFILE command...: run the command while both apps are asked continuously
  local out=$1; shift; rm -f /root/load.stop
  python3 -I "$LOAD" /root/load.stop "$out" "hello.$DOMAIN" "dbapp.$DOMAIN" & local lp=$!
  sleep 2; local rc=0; "$@" || rc=$?; sleep 3; touch /root/load.stop; wait "$lp"
  cat "$out"; echo; return $rc
}
failed_units() { systemctl list-units --failed --plain --no-legend 'paas-*' 2>/dev/null | awk '{print $1}' | sort; }
upgrade_under_load() {
  write_load; etc_digest > "$OUT/etc.before"; failed_units > "$OUT/failed.before"; date -u +%s > "$OUT/upgrade.started"
  pctl --json doctor > "$OUT/doctor.before.json" || true      # what the previous release reports, for doctor_after
  cd "$REL"; under_load "$OUT/load-upgrade.json" ./install.sh --upgrade --to "v$CUR" --yes
  [[ $(installed) == "$CUR v$CUR" ]] || { installed; return 1; }
  python3 -I -c 'import json,sys; r=json.load(open(sys.argv[1])); bad={h:v for h,v in r.items() if v["errors"] or not v["requests"]}; print(bad or "no failed request"); sys.exit(1 if bad else 0)' "$OUT/load-upgrade.json"
}
nothing_lost() {
  local now; now=$(rows); echo "rows before $(cat "$OUT/rows.before"), after $now"; [[ $now == "$(cat "$OUT/rows.before")" ]]
  local apps; apps=$(pctl --json status | json 'sorted(a["app"] + "/" + a["env"] for a in d["apps"])')
  echo "apps before $(cat "$OUT/apps.before"), after $apps"; [[ $apps == "$(cat "$OUT/apps.before")" ]]
  echo "releases before $(cat "$OUT/releases.before"), after $(pctl --json status | json '[a["app"] + "@" + a["release"][:12] for a in d["apps"]]') (reported, not judged)"
  pctl service list | grep -q upg
  grep -q '"upgrade.succeeded"' /var/lib/paas/events.jsonl
  owners_docker
}
timers_back() {   # the timers held while the control plane was replaced run again; no platform unit failed meanwhile
  local t new                                                                                         # (R9-9)
  for t in reconcile watchdog jobs; do systemctl is-active -q "paas-$t.timer" || { echo "paas-$t.timer is not active"; return 1; }; done
  new=$(comm -13 "$OUT/failed.before" <(failed_units))
  [[ -z $new ]] || { echo "failed during the upgrade: $new"; systemctl status $new --no-pager -n 30 || true; return 1; }
  echo "timers active; no platform unit failed (before: $(wc -l < "$OUT/failed.before"))"
}
# the network probe's findings measure the guest's path out (0.24.0 gate round 1: full-size IPv6 packets lost on the
# gate VM's user-mode network after the upgrade, not before): an upgrade does not change it. Reported, not judged
NET_PROBE='(Full-size IPv[0-9] packets do not pass|Outbound HTTPS over IPv[0-9] fails|No IPv[0-9] resolver answers|IPv[0-9] traffic leaves from a non-global address)'
new_findings() {   # findings of medium or more after the upgrade that the previous release did not report
  pctl --json doctor > "$OUT/doctor.after.json" 2>/dev/null || true
  python3 -I - "$OUT/doctor.before.json" "$OUT/doctor.after.json" "^$NET_PROBE\$" <<'PY'
import json, sys
def load(p):
    try:
        d = json.load(open(p))
    except (OSError, ValueError):
        return None
    return d if isinstance(d, list) else None
before, after = load(sys.argv[1]), load(sys.argv[2])
if after is None:
    print("pctl --json doctor gave no list of findings"); sys.exit()
seen = {(f.get("severity"), f.get("title")) for f in before or []}
import re
NET = re.compile(sys.argv[3])
for f in after:
    if f.get("severity") in ("medium", "high", "critical") and (f.get("severity"), f.get("title")) not in seen:
        if NET.match(str(f.get("title"))):
            print(f"(network, not judged) [{f.get('severity')}] {f.get('title')}", file=sys.stderr)
            continue
        if (f.get("severity"), f.get("title")) == ("high", "Backups are not configured"):
            continue                                              # true of this guest, and asked for (doctor_after)
        print(f"[{f.get('severity')}] {f.get('title')}: {'; '.join(map(str, f.get('observations') or []))[:300]}")
PY
}
doctor_after() {   # nothing high or critical but what is true of this guest, nothing new of medium or more, Bridge answers
  local d code new high
  d=$(pctl doctor || true); echo "$d"
  # this guest's database exists nowhere else, which is high since 0.26 (it was medium). The first doctor after the upgrade has
  # to say so: it judges by its own rules, not by the answers the previous release left on the server (R14-227)
  high=$(grep -E '^\[(high|critical)\]' <<<"$d" | grep -vE "^\[[a-z]+\] $NET_PROBE  " || true)
  if [[ $(wc -l <<<"$high") != 1 || $high != "[high] Backups are not configured"* ]]; then
    echo "doctor reports as high or critical, where only the missing backup is: ${high:-nothing}"; return 1
  fi
  # what the upgrade itself left: after its upgrade to 0.23.0 the live server showed two medium findings this step
  # did not fail on (R11-46: the broker's access to the state tree, the proxy's configuration). The watchdog (30 s)
  # converges the proxy's, and the doctor's drift is cached for 120 s: one still there after 4 minutes is the upgrade's
  for _ in $(seq 1 16); do new=$(new_findings); [[ -n $new ]] || break; sleep 15; done
  [[ -z $new ]] || { echo "new since the upgrade, still there after 4 minutes:"; echo "$new"; return 1; }
  echo "nothing of medium or more that the previous release did not report"
  systemctl is-enabled -q paas-console.socket || { echo "paas-console.socket not enabled: Bridge not asked"; return 0; }
  code=$(curl -s -o /dev/null -m 10 -w '%{http_code}' http://127.0.0.1:7070/ || true); echo "Bridge: GET / -> $code"
  [[ $code =~ ^(200|302|401)$ ]] || { journalctl -u paas-console.service -n 30 --no-pager || true; return 1; }
  # Bridge's front answers without its broker reaching systemd: after the upgrade from 0.22 to 0.23.0 the live server's
  # broker could not reach host control by its path (0.22's 0700 directory, R11-47), which neither check above saw.
  # Asked as the broker's own user, by the path it uses
  if getent passwd paas-broker >/dev/null && [[ -S /run/paas-hostctl/ctl.sock ]]; then
    setpriv --reuid=paas-broker --regid=paas-broker --init-groups python3 -I -c 'import socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(5); s.connect(sys.argv[1])' /run/paas-hostctl/ctl.sock \
      || { ls -ld /run/paas-hostctl /run/paas-hostctl/ctl.sock; echo "the console broker cannot reach host control"; return 1; }
    echo "the console broker reaches host control"
  fi
}
deploy_after() {   # the new version deploys, and records the database for a later rollback
  cd /root/state; git pull -q
  sed -i 's/APP_NAME: dbapp/APP_NAME: dbapp-two/' apps/dbapp/compose.yaml
  git commit -qam "dbapp: after the upgrade"; git push -q origin main
  pctl reconcile || true
  wait_for 120 bash -c "curl -fsS -H 'Host: dbapp.$DOMAIN' http://127.0.0.1:8080/ | grep -q dbapp-two"
  tail -n 5 /var/lib/paas/apps/dbapp/production/history.jsonl | grep -q '"data"'
  pctl rollback dbapp production --dry-run   # the release from before the upgrade: nothing recorded, so not held
}

# ------------------------------------------------------------ as fast as the release before it: one server, within the hour
speed() {   # speed WHEN: five deploys, and what the timers cost at rest, by the tools of the install test (docs/benchmarks.md)
  local to="$OUT/speed.$1"; mkdir -p "$to"
  python3 -I "$P/tools/bench/deploy_latency.py" --state /root/state --app hello --host "hello.$DOMAIN" --registry "$REG" \
    --testapp "$P/poc/testapp" --runs 5 --label "upgrade test" --out "$to/deploy-latency.json" >/dev/null
  python3 -I "$P/tools/bench/routine.py" --runs 5 --label "upgrade test" --out "$to/routine.json" >/dev/null
}
as_fast_as_before() {   # whatever else the machine does only adds to a time: one that is longer is measured again before it is believed
  local n
  for n in 1 2 3; do
    speed after
    python3 -I "$P/tools/bench/regress.py" --before "$OUT"/speed.before/*.json --now "$OUT"/speed.after/*.json && return 0
    echo "(count $n of 3)"
  done
  return 1
}

# ------------------------------------------------------------ a failed upgrade goes back by itself; one that was cut off
installed_from() {   # installed_from VERSION: what runs is that release's, file by file, not only its number (UPG-12)
  local f lib; lib=$(dirname "$(readlink -f /usr/local/sbin/pctl)")
  [[ $(installed) == "$1 v$1" ]] || { installed; return 1; }
  git -C "$REL" diff --quiet "v$1" -- || { echo "the checkout is not v$1"; return 1; }
  for f in "$REL"/pctl/*.py; do cmp "$f" "$lib/${f##*/}" || return 1; done
  for f in "$REL"/host/systemd/paas-*; do cmp "$f" "/etc/systemd/system/${f##*/}" || return 1; done
}
went_back() {        # went_back VERSION ETC-DIGEST LOAD-RESULT: that release again, its configuration, no failed request, the data
  installed_from "$1" || return 1
  [[ $(etc_digest) == "$2" ]] || { echo "/etc/paas differs after going back"; return 1; }
  [[ ! -e /var/lib/paas-upgrades/unfinished.json ]] || { echo "the upgrade is still recorded as unfinished"; return 1; }
  systemctl is-active -q paas-reconcile.timer || { echo "paas-reconcile.timer is not active"; return 1; }
  python3 -I -c 'import json,sys; r=json.load(open(sys.argv[1])); bad={h:v for h,v in r.items() if v["errors"] or not v["requests"]}; print(bad or "no failed request"); sys.exit(1 if bad else 0)' "$3"
  [[ $(rows) == "$(cat "$OUT/rows.before")" ]]
}
failed_upgrade_goes_back() {   # from the previous release to this tree: modules, units and users differ
  local before rc=0; before=$(etc_digest); write_load; cd "$REL"
  under_load "$OUT/load-failed.json" env PAAS_UPGRADE_FAULT=health ./install.sh --upgrade --to "v$CUR" --yes || rc=$?
  [[ $rc == 1 ]] || { echo "exit $rc, expected 1 (went back)"; return 1; }
  ls /var/lib/paas-upgrades/*.failed.tgz
  grep -q '"upgrade.rolled_back"' /var/lib/paas/events.jsonl
  went_back "$PREV" "$before" "$OUT/load-failed.json"
  owners_docker
}
day2() { python3 -I "$P/poc/day2-guest.py" "$1"; }     # what happens after the first day; each case removes what it made
crash() { python3 -I "$P/poc/crash-guest.py" "$1"; }   # pctl killed half way, a full disk; the power is cut by poc/power-cut.sh
killed() {           # killed PLACE: an upgrade to NEXT that is killed there, and nobody runs anything after it (UPG-01)
  local rc=0 i; cd "$REL"
  PAAS_UPGRADE_FAULT="kill-at-$1" ./install.sh --upgrade --to "v$NEXT" --yes || rc=$?
  [[ $rc != 0 ]] || { echo "it was not killed"; return 1; }
  for i in $(seq 120); do [[ -e /var/lib/paas-upgrades/unfinished.json || -e /etc/systemd/system/paas-upgrade-resume.service ]] || break; sleep 1; done
  [[ ! -e /var/lib/paas-upgrades/unfinished.json ]] || { echo "nothing took it up"; systemctl status paas-upgrade-resume.service --no-pager; return 1; }
  echo "taken up and settled $i s after it was killed"; tail -n 5 /var/lib/paas-upgrades/resume.log
  [[ ! -e /etc/systemd/system/paas-upgrade-resume.service ]] || { echo "its unit is still installed"; return 1; }
}
killed_goes_back() {   # before the later release was in place: the release from before, its configuration, the data
  local before; before=$(etc_digest)
  under_load "$OUT/load-killed.json" killed checked-out
  [[ ! -e /etc/paas/next-marker ]] || { echo "the later release's file is still in /etc/paas"; return 1; }
  went_back "$CUR" "$before" "$OUT/load-killed.json"
}
killed_ends() {        # with it in place and judged by nobody: it is tested, and stays
  killed installed; installed_from "$NEXT"
  [[ -e /etc/paas/next-marker && -e /etc/systemd/system/paas-nextonly.timer ]]
  local t; for t in reconcile watchdog jobs; do systemctl is-active -q "paas-$t.timer" || { echo "paas-$t.timer is not active"; return 1; }; done
  [[ $(rows) == "$(cat "$OUT/rows.before")" ]]
}
bridge_api() {         # one read of Bridge's API, which its broker answers; the page alone needs no broker (UPG-06)
  local k; k=$(pctl console --role read 2>/dev/null | grep -o 'k=[A-Za-z0-9_-]*' | cut -c3-)
  curl -s -o /dev/null -m 30 -w '%{http_code}' -H "Authorization: Bearer $k" http://127.0.0.1:7070/api/overview
}
rollback_offline() {   # one command, with nothing to download from, while someone has Bridge open
  local n rc=0; cd "$REL"
  for n in iptables ip6tables; do "$n" -I OUTPUT ! -o lo -p tcp --dport 443 -j REJECT; done
  ( while [[ ! -e /root/poll.stop ]]; do bridge_api; echo; sleep 0.3; done ) > "$OUT/bridge-poll" 2>&1 & local pp=$!
  ./install.sh --rollback --yes || rc=$?
  sleep 3; touch /root/poll.stop; wait "$pp" || true; rm -f /root/poll.stop
  for n in iptables ip6tables; do "$n" -D OUTPUT ! -o lo -p tcp --dport 443 -j REJECT; done
  [[ $rc == 0 ]] || return 1
  installed_from "$CUR"
  [[ ! -e /etc/systemd/system/paas-nextonly.timer ]] || { echo "the later release's timer is still installed (UPG-17)"; return 1; }
  echo "Bridge while it went back: $(sort "$OUT/bridge-poll" | uniq -c | xargs)"
  [[ $(bridge_api) == 200 ]] || { echo "Bridge's API answers $(bridge_api)"; return 1; }
  new=$(comm -13 "$OUT/failed.before" <(failed_units)); [[ -z $new ]] || { echo "failed: $new"; return 1; }
  [[ $(rows) == "$(cat "$OUT/rows.before")" ]]
}

step "repository with the previous release ($PREV) and this one ($CUR), signed" release_repo
step "the previous release, installed and set up"                         install_previous
step "apps in use: a web app and one with a database of 20,000 rows"     apps_in_use
[[ $FAILS == 0 ]] || WITHOUT="there is no installation with its apps to upgrade (see the steps before)"
step "how fast the previous release is on this server (measured)"             speed before
step "a failed upgrade goes back to the previous release: files, /etc/paas, apps, data" failed_upgrade_goes_back
step "upgrade to this tree while visitors keep arriving: no failed request" upgrade_under_load
step "nothing lost: data, apps, releases, services"                       nothing_lost
step "timers run again; no platform unit failed during the upgrade"        timers_back
step "doctor after the upgrade: nothing high or critical, nothing new"     doctor_after
step "a deploy after the upgrade records the database"                    deploy_after
step "deploys and timers no slower than with the previous release"        as_fast_as_before
step "a person's rollback holds until they end it"                         day2 rollback
step "an image staging rejected never reaches production"                  day2 order
step "a crash loop waits for a person when the data cannot be compared"    day2 data
step "a release that declares its data's version goes back only where it can" day2 epochs
step "the way back tried on a copy says beforehand that it does not work"       day2 rehearsal
step "a manifest that cannot be read keeps its previews"                   day2 previews
step "a backup that lost a part says so"                                   day2 backup
step "SQLite files an app is writing are whole in the backup; old snapshots go"     day2 writers
step "after a point-in-time replace the next backup is whole"              day2 pitr
step "a data service on an older engine moves to this release's"          day2 engine
step "pctl killed at eight points of a release switch: no lost request"     crash deploys
step "pctl killed while a canary starts, is promoted, retreats"            crash canary
step "pctl killed while a preview is taken away: nothing of it stays"       crash removal
step "pctl killed while a lost database is put back: the same command ends it" crash restore
step "pctl killed while a database service is made, proved, recovered: no half of it stays" crash services
step "pctl killed while a new environment is copied: it starts on a whole copy"     crash seed
step "a migration that loses its pctl, or Docker, goes on and runs once"      crash commands
if [[ ${PAAS_FULL_DISK:-yes} == no ]]; then echo "not run: the case that fills the disk (PAAS_FULL_DISK=no); the release gate runs it in a VM"
else
  step "a full disk: the old release serves on, the new one comes with room"  crash disk
fi
step "a Docker that does not answer: every command says so, the next run goes on"  crash silent
step "an upgrade that was killed half way goes back by itself"            killed_goes_back
step "an upgrade that was killed with the release in place ends by itself" killed_ends
step "back to the release before: one command, no network, Bridge in use"  rollback_offline

# the platform's journal since the upgrade began, for whoever reads a failed step (gate r1 had none to read)
journalctl --no-pager -o short-iso -u 'paas-*' --since "@$(cat "$OUT/upgrade.started" 2>/dev/null || echo 0)" 2>/dev/null \
  | tail -n 5000 > "$OUT/journal-paas.txt" || true
python3 -I - "$OUT/result.json" "$PREV" "$CUR" "${STEPS[@]}" <<'PY'
import json, sys
out, prev, cur, *steps = sys.argv[1:]
steps = [json.loads(s) for s in steps]
json.dump({"suite": "upgrade", "from": prev, "to": cur, "total": len(steps), "passed": sum(s["ok"] for s in steps),
           "ok": bool(steps) and all(s["ok"] for s in steps), "steps": steps}, open(out, "w"), indent=1)
PY
echo
echo "upgrade test: $((N - FAILS)) of $N steps passed ($PREV -> $CUR); logs in $OUT"
exit $((FAILS > 0))
