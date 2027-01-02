#!/usr/bin/env bash
# A server is lost with everything on it, and comes back on another machine from two things that were kept elsewhere: the
# recovery kit and a copy of the backup repository (DR-03, DR-05, DR-10, DR-15, DR-16, DR-17).
# Runs as root inside a fresh VM (poc/install-test.sh --lost-server) or a lab container:
#   poc/lost-server-guest.sh            all of it on this one machine: in use, lost (uninstalled, data deleted, the
#                                       platform's users and Docker's id range given other numbers), new, restored
#   poc/lost-server-guest.sh fill DIR   only the first half; DIR gets what is kept elsewhere
#   poc/lost-server-guest.sh back DIR   only the second half, on another machine
# The restored server is exported then (`pctl export`), lost again, and made a third time from the kit and the export alone.
# Every step is recorded; the result is $OUT/result.json (poc/release-gate.sh reads it).
set -uo pipefail
P=${PAAS_REPO:-/opt/platform}
DOMAIN=lost.example
REG=127.0.0.1:5000
WHAT=${1:-all}; KEPT=${2:-/srv/elsewhere}
OUT=/srv/lost-server-test; mkdir -p "$OUT"              # not under /var/lib/paas-*: the purge takes all of that
FAILS=0; N=0; STEPS=()
export DEBIAN_FRONTEND=noninteractive

step() {   # step "name" function...
  local name=$1; shift
  N=$((N + 1)); local log t0 rc; log=$(printf '%s/%02d.log' "$OUT" "$N"); t0=$(date +%s)
  : >"$log"
  ( set -euo pipefail; "$@" ) >>"$log" 2>&1; rc=$?
  local secs=$(($(date +%s) - t0))
  if [[ $rc == 0 ]]; then printf 'ok    %2d  %s (%ss)\n' "$N" "$name" "$secs"
  else printf 'FAIL  %2d  %s (%ss)\n' "$N" "$name" "$secs"; tail -n 30 "$log" | sed 's/^/        | /'; FAILS=$((FAILS + 1)); fi
  STEPS+=("$(python3 -I -c 'import json,sys; print(json.dumps({"name": sys.argv[1], "ok": sys.argv[2] == "0", "seconds": int(sys.argv[3])}))' "$name" "$rc" "$secs")")
}
json() { python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1], {"d": d}))' "$1"; }     # a fresh Debian has no jq
wait_for() { local n=$1; shift; for _ in $(seq 1 "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; "$@"; }
get() { curl -fsS -m 20 -H "Host: $1.$DOMAIN" "http://127.0.0.1:8080$2"; }

# ------------------------------------------------------------ the server, in use
install_it() {
  cd "$P"; ./install.sh --domain "$DOMAIN" --name "Lost Server" --yes
  pctl setup --apply; ./install.sh --finish
  # the repository is a directory here, as a disk or an SFTP server elsewhere would be
  mkdir -p "$KEPT/repository"
  (umask 077; printf 'RESTIC_REPOSITORY=%s\nRESTIC_PASSWORD_FILE=/etc/paas/keys/restic.pass\n' "$KEPT/repository" > /etc/paas/backup.env
    [[ -s /etc/paas/keys/restic.pass ]] || openssl rand -base64 32 > /etc/paas/keys/restic.pass)
}
clone_state() {
  rm -rf /root/state; git clone -q /srv/git/state.git /root/state; cd /root/state
  git config user.name "Lost Server"; git config user.email lost-server@example.invalid
  git config gpg.format ssh; git config user.signingkey /etc/paas/keys/state-signing; git config commit.gpgsign true
}
image() {   # image TAG: built on this server, as `build = "server"` does; no other registry has it
  docker build -q -t "$REG/testapp:$1" --build-arg APP_VERSION="$1" "$P/poc/testapp" >/dev/null
  docker push -q "$REG/testapp:$1" >/dev/null
  docker inspect --format '{{index .RepoDigests 0}}' "$REG/testapp:$1"
}
another_program() {   # it keeps its own database, with a rollback journal, in the directory an app was given: written everywhere, all the time
  install -d -m 755 /srv/media; head -c 300000 /dev/urandom > /srv/media/a.jpg
  cat > /root/another-program.py <<'PY'
import random, sqlite3, time
con = sqlite3.connect("/srv/media/index.db", timeout=30)
con.execute("CREATE TABLE IF NOT EXISTS entries(id INTEGER PRIMARY KEY, debit INT, credit INT, pad BLOB)")
with con:
    con.executemany("INSERT INTO entries(debit, credit, pad) VALUES(0, 0, randomblob(4000))", [()] * 10000)
while True:
    with con:
        for side in ("debit", "credit"):
            con.execute(f"UPDATE entries SET {side} = {side} + 1 WHERE id = ?", (random.randint(1, 10000),))
    time.sleep(0.02)
PY
  systemd-run -q --collect --unit another-program python3 -I /root/another-program.py
  wait_for 30 python3 -I -c 'import sqlite3; assert sqlite3.connect("/srv/media/index.db").execute("SELECT sum(debit) FROM entries").fetchone()[0] > 9'
}
whole() {   # whole FILE: the database is one, and no commit is there by half
  python3 -I -c 'import sqlite3, sys
c = sqlite3.connect(sys.argv[1]); got = c.execute("PRAGMA integrity_check").fetchone()[0], *c.execute("SELECT count(*), sum(debit) = sum(credit) FROM entries").fetchone()
print(sys.argv[1], got); sys.exit(0 if got[0] == "ok" and got[1] > 200 and got[2] == 1 else 1)' "$1"
}
in_use() {   # an app that never stops writing SQLite, one bound to PostgreSQL with a release command, a cache, a stopped database
  local v1; v1=$(image v1)
  another_program
  printf '\n[host_dirs.media]\npath = "/srv/media"\ngrants = ["notes/production:ro"]\n' >> /etc/paas/platform.toml
  pctl service create postgres orders --memory 200m
  pctl service create valkey cache --memory 64m
  pctl service create postgres archive --memory 200m
  docker exec paas-svc-archive psql -X -q -U postgres -c 'CREATE TABLE old(n int); INSERT INTO old SELECT generate_series(1,1234)'
  pctl service stop archive
  clone_state; mkdir -p apps
  cp -r "$P/examples/state/apps/hello" apps/notes; rm -f apps/notes/secrets.*; cp -r "$P/examples/state/apps/other" apps/shop
  sed -i "s|__IMAGE__|$v1|; s/APP_NAME: hello/APP_NAME: notes\n      SQLITE_LOOP: \"1\"/" apps/notes/compose.yaml
  sed -i "s|__IMAGE__|$v1|; s/APP_NAME: other/APP_NAME: shop/" apps/shop/compose.yaml
  python3 -I - <<PY
import re
f = "apps/notes/paas.toml"; s = open(f).read()
s = s.split("[env.staging]")[0] + s[s.index("[backup]"):s.index("# What a release")]
s = s.replace('name = "hello"', 'name = "notes"').replace("hello.poc.test", "notes.$DOMAIN").replace('secrets = "secrets.production.env.age"\n', 'host_dirs = { media = "/srv/media" }\n')
open(f, "w").write(s)
f = "apps/shop/paas.toml"; s = open(f).read().replace('name = "other"', 'name = "shop"').replace("other.poc.test", "shop.$DOMAIN")
s += '\n[bindings.DATABASE_URL]\nservice = "orders"\nkind = "postgres"\n\n[release]\ncommand = ["python", "-c", "print(1)"]\n'
open(f, "w").write(s)
PY
  git add -A; git commit -q -m "two apps"; git push -q origin main; pctl reconcile || true
  for a in notes shop; do wait_for 120 get "$a" /; done
  pg -c "CREATE TABLE orders(id int primary key, note text); INSERT INTO orders SELECT g, md5(g::text) FROM generate_series(1,20000) g;"
  docker exec paas-svc-cache sh -c 'for i in $(seq 1 300); do echo "SET k$i v$i"; done | valkey-cli --user default -a "$(cat /run/secrets/* 2>/dev/null | head -1)" --no-auth-warning' >/dev/null 2>&1 || true
  get notes "/write?name=photo.bin&kb=2048" >/dev/null
  local v                                                              # two releases of this schema: a rollback has a way back
  for n in v2 v3; do
    v=$(image $n); sed -i "s|image: .*|image: $v|" apps/shop/compose.yaml
    git add -A; git commit -q -m "shop $n"; git push -q origin main; pctl reconcile
    [[ $(get shop / | json 'd["version"]') == "$n" ]]
  done
}
pg() { docker run --rm -i --network paas-svc-orders --user 70 --entrypoint psql "$(docker inspect -f '{{.Config.Image}}' paas-svc-orders)" -X -q -At "$(cat "/run/paas/secrets/$(json 'd["project"]' < /var/lib/paas/apps/shop/production/active.json)/DATABASE_URL")" "$@"; }
rows() { pg -c "SELECT count(*) || ':' || md5(string_agg(id || ':' || note, ',' ORDER BY id)) FROM orders"; }
facts() {   # what must be the same afterwards, one fact a line
  echo "releases $(pctl --json status | json 'sorted((a["app"], a["env"], a["release"]) for a in d["apps"])')"
  echo "previous $(json 'd["previous"]' < /var/lib/paas/apps/shop/production/active.json)"
  echo "orders $(rows)"
  echo "files $(get notes /files)"
  echo "media $(sha256sum < /srv/media/a.jpg)"
  echo "steps $(python3 -I -c 'import collections, json, sys
print(sorted(collections.Counter(r["release"] for r in map(json.loads, sys.stdin) if r.get("phase") == "done").items()))' < /var/lib/paas-ledger/shop/production.jsonl)"
  echo "services $(pctl --json service list | json 'sorted((s["name"], s["kind"], bool(s.get("stopped"))) for s in d)')"
  echo "state $(git -C /srv/git/state.git rev-parse HEAD)"
  echo "keys $(cd /etc/paas/keys && find . -type f ! -path './standby/*' ! -path './tls/*' ! -name 'weblogin*' | sort | xargs sha256sum | sha256sum | cut -c1-16)"
}
backed_up() {   # while the app writes
  facts > "$KEPT/facts"
  date +%s.%N > "$KEPT/before-backup"
  pctl --json backup run | tee "$OUT/backup.json"
  [[ $(json 'd["status"]' < "$OUT/backup.json") == ok ]]
  pctl recovery list | grep complete
  pctl --json backup restore-test | tee "$OUT/restore-test.json" | json 'd["ok"], d["sqlite_checked"], d["sqlite_damaged"]' | grep -x '(True, 2, \[\])'
  echo "in motion while it was copied: $(json 'd.get("in_motion")' < "$OUT/backup.json")"
}
kit() {   # it counts once somebody opened it and typed its code
  age-keygen -o "$KEPT/owner.key" 2>/dev/null
  pctl recovery-kit --to "$(sed -n 's/^# public key: //p' "$KEPT/owner.key")" --out /root/kit.age
  [[ $(pctl --json backup status | json 'd["keys_escrowed"], d["kit_unconfirmed"]') == "(False, True)" ]]
  mv /root/kit.age "$KEPT/kit.age"
  age -d -i "$KEPT/owner.key" "$KEPT/kit.age" > "$KEPT/kit.tgz"
  pctl recovery-kit --confirm "$(tar -xzOf "$KEPT/kit.tgz" RECOVERY.md | sed -n 's/.*--confirm //p' | head -1)"
  [[ $(pctl --json backup status | json 'd["keys_escrowed"]') == True ]]
}

# ------------------------------------------------------------ lost, and another machine
lost() {
  get notes /sqlite | tee "$KEPT/sqlite.at-the-end"          # what it had when it was lost: later than any backup
  cd "$P"; host/uninstall.sh --purge-data --confirm "$(hostname)"
  systemctl stop another-program || true; rm -rf /srv/git /srv/media /root/state /root/kit*
  ! command -v docker >/dev/null || [[ -z $(docker ps -aq) && -z $(docker volume ls -q | grep -E '^(paas|patuvra)') ]]     # gone with it
  for u in $(getent passwd | cut -d: -f1 | grep '^paas-'); do userdel "$u"; done
  for g in $(getent group | cut -d: -f1 | grep '^paas-'); do groupdel "$g"; done
  for i in 1 2 3 4 5; do useradd -r "other$i" 2>/dev/null || true; done                        # the next free numbers are others
  if grep -q '^dockremap:' /etc/subuid; then
    sed -i 's/^dockremap:.*/dockremap:700000:65536/' /etc/subuid /etc/subgid
    ! systemctl is-active -q docker || systemctl restart docker
  fi
}
lost_again() { lost; new_server; }
new_server() {   # on Ubuntu its first setup was done too, before somebody thought of the restore: a state repository and a history of its own
  cd "$P"; ./install.sh --domain new.example --name "New Server" --yes
  if (. /etc/os-release; [[ $ID == ubuntu ]]); then pctl setup --apply; ./install.sh --finish; fi
}
the_plan() {   # says what it would do, and does nothing. The new server's own timers write their first records in these minutes: they wait
  local before timers; mapfile -t timers < <(systemctl list-units --plain --no-legend --state=active 'paas-*.timer' | cut -d' ' -f1)
  # shellcheck disable=SC2064
  trap "systemctl start ${timers[*]}" EXIT
  systemctl stop "${timers[@]}"; wait_for 60 at_rest
  before=$(find /etc/paas /var/lib/paas -type f | sort)
  pctl recovery restore --kit "$KEPT/kit.tgz" --repository "$KEPT/repository" | tee "$OUT/plan"
  grep -q 'Nothing was changed' "$OUT/plan"; grep -q 'orders' "$OUT/plan"; grep -q 'notes' "$OUT/plan"
  diff <(echo "$before") <(find /etc/paas /var/lib/paas -type f | sort)
}
at_rest() { [[ -z $(systemctl list-units --plain --no-legend --state=activating 'paas-*.service') ]]; }
cut_off() {   # killed in the middle: what changes this server refuses, and the same command goes on
  date +%s > "$OUT/restore.started"
  pctl --json recovery restore --kit "$KEPT/kit.tgz" --repository "$KEPT/repository" --yes > "$OUT/cut.json" 2> "$OUT/cut.err" & local pid=$!
  for _ in $(seq 1 600); do [[ $(json '"state" in d["done"]' < /var/lib/paas-recovery/restore.json) == True ]] 2>/dev/null && break; sleep 0.1; done
  kill -9 "$pid"; wait "$pid" 2>/dev/null || true
  json '(d["status"], d["done"])' < /var/lib/paas-recovery/restore.json | tee "$OUT/cut.at"; grep -q "'state'" "$OUT/cut.at"
  if pctl reconcile; then echo "a reconcile ran on half of the state"; return 1; fi
}
restored() {
  pctl --json recovery restore --yes | tee "$OUT/restore.json"
  json '(d["ok"], d["resumed"], d["restored"])' < "$OUT/restore.json" | grep -x "(True, True, 'complete')"
  echo "seconds from the first try to serving: $(( $(date +%s) - $(cat "$OUT/restore.started") ))" | tee "$OUT/seconds"
  for a in notes shop; do wait_for 60 get "$a" /; done
}
nothing_lost() { facts > "$OUT/facts.after"; diff "$KEPT/facts" "$OUT/facts.after"; }
sqlite_whole() {   # every commit up to the moment the backup began, no half of one, and the app goes on writing
  whole /srv/media/index.db
  get notes /sqlite | tee "$OUT/sqlite.after"
  json '(d["check"], d["balanced"])' < "$OUT/sqlite.after" | grep -x "('ok', True)"
  local con; con=$(docker ps -q --filter label=paas.app=notes)
  docker exec "$con" python -c "
import sqlite3; c = sqlite3.connect('/data/ledger.db')
print(c.execute('SELECT count(*) FROM entries WHERE ts < $(cat "$KEPT/before-backup")').fetchone()[0], c.execute('SELECT max(b.ts - a.ts) FROM entries a JOIN entries b ON b.id = a.id + 1 WHERE b.ts < $(cat "$KEPT/before-backup")').fetchone()[0])" | tee "$OUT/sqlite.gap"
  python3 -I -c 'import sys; n, gap = open(sys.argv[1]).read().split(); sys.exit(0 if int(n) > 200 and float(gap) < 20 else 1)' "$OUT/sqlite.gap"
}
numbers_fit() {   # the platform's users and Docker's ids are this machine's
  pctl broker-access check
  # the lost server's volumes lay below its own ids: that backup is still the platform's, and proven here
  pctl --json backup restore-test | json 'd["ok"], d.get("foreign_paths")' | grep -x '(True, None)'
  # Docker's id range has no names; everything else has an owner here, and nothing is in the lost server's range any more
  local base bad; base=$(sed -n 's/^dockremap:\([0-9]*\):.*/\1/p' /etc/subuid | head -1)
  bad=$({ find /etc/paas /var/lib/paas /var/lib/paas-ledger -nouser -printf '%U %p\n'; find /etc/paas /var/lib/paas /var/lib/paas-ledger -nogroup -printf '%G %p\n'; } \
    | awk -v b="${base:-4000000000}" '$1 < b || $1 >= b + 65536' | head -5)
  echo "without an owner: ${bad:-none}"; [[ -z $bad ]]
  [[ $(pctl --json service list | json '[s["name"] for s in d if s.get("stopped")]') == "['archive']" ]]
  pctl service start archive; wait_for 60 docker exec paas-svc-archive pg_isready -q -U postgres
  [[ $(docker exec paas-svc-archive psql -X -qAt -U postgres -c 'SELECT count(*) FROM old') == 1234 ]]
}
one_app() {   # an app's files as they were on the lost server, whose Docker kept them in another place, into a directory of their own
  local vol=paas.notes.production.data point d=/root/back/paas.notes.production.data live
  point=$(json 'd["point"]' < "$OUT/restore.json"); live=$(docker volume inspect -f '{{.Mountpoint}}' "$vol")
  pctl recovery files --from "$point" | tee "$OUT/files.of"; grep -x "  $vol" "$OUT/files.of"; grep -x "  /srv/media" "$OUT/files.of"
  pctl --json recovery files notes/production/data --from "$point" --to /root/back | tee "$OUT/files.json"
  json 'd["point"], d["sqlite"], sorted(d.get("as_read") or [])' < "$OUT/files.json" | grep -x "('$point', 1, \[\])"
  whole "$d/ledger.db"; cmp "$d/photo.bin" "$live/photo.bin"; [[ ! -e $d/ledger.db-wal ]]
  [[ "$(stat -c '%u %g %a' "$d" "$d/ledger.db")" == "$(stat -c '%u %g %a' "$live" "$live/ledger.db")" && $(stat -c %a /root/back) == 700 ]]
  pctl recovery files /srv/media --to /root/back-media | grep "^  /root/back-media/media$"; whole /root/back-media/media/index.db
  rm -r /root/back /root/back-media
}
goes_on() {   # it is a working server: a rollback to an image only the lost server had, a deploy, a backup, no timer left off
  pctl rollback shop production; [[ $(get shop / | json 'd["version"]') == v2 ]]
  pctl resume shop production; pctl reconcile; [[ $(get shop / | json 'd["version"]') == v3 ]]
  clone_state; local v4; v4=$(image v4); sed -i "s|image: .*|image: $v4|" apps/shop/compose.yaml
  git add -A; git commit -q -m "shop v4, on the new server"; git push -q origin main; pctl reconcile; [[ $(get shop / | json 'd["version"]') == v4 ]]
  [[ $(rows) == "$(sed -n 's/^orders //p' "$KEPT/facts")" ]]
  sed -i "s|^RESTIC_REPOSITORY=.*|RESTIC_REPOSITORY=$KEPT/repository|" /etc/paas/backup.env
  pctl --json backup run | json 'd["status"]' | grep -x ok
  systemctl is-active paas-reconcile.timer paas-backup.timer paas-watchdog.timer paas-jobs.timer
  [[ -z $(systemctl list-units --failed --plain --no-legend 'paas-*') ]]
  if pctl recovery restore --yes; then echo "a second restore ran over a server in use"; return 1; fi
}
gone_and_back() {   # later an app's volume is not there any more, and the registry has lost its images: what the answers advise brings both back
  local vol=paas.notes.production.data at photo reg ref
  at=$(docker volume inspect -f '{{.Mountpoint}}' "$vol"); at=${at%/_data}; photo=$(sha256sum < "$at/_data/photo.bin")
  reg=$(docker volume inspect -f '{{.Mountpoint}}' paas-registry)
  # a pass that began before would be the one that is waited for below, and it has seen nothing of this
  systemctl stop paas-watchdog.timer; wait_for 60 bash -c '[[ $(systemctl show -p ActiveState --value paas-watchdog.service) == inactive ]]'
  docker stop "$(docker ps -q --filter label=paas.app=notes)" paas-registry
  mv "$at" "${at%/volumes/*}/lost.notes"; mv "$reg/docker" "$reg/lost"; systemctl restart docker       # it looks for its volumes when it starts
  systemctl start paas-watchdog.service; systemctl start paas-watchdog.timer
  pctl doctor > "$OUT/doctor.gone" || true; grep "pctl recovery files notes/production/data --put-back" "$OUT/doctor.gone"
  ref=$(git -C /root/state show HEAD~1:apps/shop/compose.yaml | sed -n 's|^ *image: [^/]*/testapp@||p')            # of the release before
  wait_for 60 curl -fsS -o /dev/null "http://$REG/v2/"
  if in_registry "$ref"; then echo "it is still there"; return 1; fi
  pctl recovery files notes/production/data --put-back
  pctl --json recovery images | tee "$OUT/images.back"; [[ $(json '(d["nowhere"], len(d["images"]) > 1)' < "$OUT/images.back") == "({}, True)" ]]
  in_registry "$ref"
  wait_for 60 get notes /
  [[ $(sha256sum < "$(docker volume inspect -f '{{.Mountpoint}}' "$vol")/photo.bin") == "$photo" ]]
  get notes /sqlite | json '(d["check"], d["balanced"])' | grep -x "('ok', True)"
  pctl --json backup run | json 'd["status"]' | grep -x ok
}
in_registry() {   # in_registry DIGEST: this server's registry gives the image, and each layer is what its name says
  python3 -I - "$REG" "$1" <<'PY'
import hashlib, json, sys, urllib.request
reg, ref = sys.argv[1:]
def get(what, name):
    r = urllib.request.Request(f"http://{reg}/v2/testapp/{what}/{name}", headers={"Accept": "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"})
    body = urllib.request.urlopen(r, timeout=20).read()
    assert "sha256:" + hashlib.sha256(body).hexdigest() == name, name
    return body
m = json.loads(get("manifests", ref))
for x in (m["config"], *m["layers"]):
    get("blobs", x["digest"])
print(ref, "whole,", len(m["layers"]), "layers")
PY
}

exported() {   # all of it in open formats while its apps go on: what the owner takes along who leaves, and what a new server is made of without a backup
  pctl service stop archive; rm -rf "$KEPT/export"
  facts > "$KEPT/facts.export"
  pctl --json export --to "$KEPT/export" | tee "$OUT/export.json"
  json 'd["ok"], d["failed"], 0 <= d["paused_s"] < 11' < "$OUT/export.json" | grep -x '(True, \[\], True)'
  json 'd["moments"]["volumes/paas.notes.production.data.tar"]' < "$KEPT/export/manifest.json" | tee "$OUT/export.moment"; grep -q "'at'" "$OUT/export.moment"
  [[ -z $(docker ps -q --filter status=paused) ]]; get notes / >/dev/null
  pctl export --check "$KEPT/export"
  # read with nothing of this platform: tar, and the file of an app that writes all the time is whole
  mkdir -p "$OUT/by-hand"; tar -xf "$KEPT/export/volumes/paas.notes.production.data.tar" -C "$OUT/by-hand"; whole "$OUT/by-hand/ledger.db"; rm -r "$OUT/by-hand"
  ! grep -rqa "AGE-SECRET-KEY" "$KEPT/export"
}
from_the_export() {   # with the kit and without the backups; a file that was changed on the way is found before anything of it is used
  mv "$KEPT/repository" "$KEPT/repository.away"
  local db="$KEPT/export/services/orders/roles.sql"
  cp -p "$db" "$OUT/roles.sql"; echo "ALTER ROLE postgres PASSWORD 'mine';" >> "$db"
  if pctl recovery restore --kit "$KEPT/kit.tgz" --repository "export:$KEPT/export" > "$OUT/changed" 2>&1; then echo "it took a changed export"; return 1; fi
  grep "services/orders/roles.sql is not what was written" "$OUT/changed"
  cp -p "$OUT/roles.sql" "$db"
  pctl recovery restore --kit "$KEPT/kit.tgz" --repository "export:$KEPT/export" | tee "$OUT/export.plan"; grep -q 'Nothing was changed' "$OUT/export.plan"
  pctl --json recovery restore --kit "$KEPT/kit.tgz" --repository "export:$KEPT/export" --yes | tee "$OUT/export.restore"
  json '(d["ok"], d["restored"])' < "$OUT/export.restore" | grep -x "(True, 'complete')"
  for a in notes shop; do wait_for 60 get "$a" /; done
  facts > "$OUT/facts.from-export"; diff "$KEPT/facts.export" "$OUT/facts.from-export"
  get notes /sqlite | json '(d["check"], d["balanced"])' | grep -x "('ok', True)"
  pctl service start archive; wait_for 60 docker exec paas-svc-archive pg_isready -q -U postgres
  [[ $(docker exec paas-svc-archive psql -X -qAt -U postgres -c 'SELECT count(*) FROM old') == 1234 ]]
  pctl broker-access check
  # the export is no backup of this server: the next one is made, and it is the old repository's
  mv "$KEPT/repository.away" "$KEPT/repository"
  pctl --json backup run | json 'd["status"]' | grep -x ok
  pctl rollback shop production; pctl resume shop production; pctl reconcile
}

if [[ $WHAT == all || $WHAT == fill ]]; then
  step "the platform is installed and set up" install_it
  step "in use: SQLite, PostgreSQL, a cache, a stopped database, images built here" in_use
  step "backed up while the app writes" backed_up
  step "the recovery kit counts after its code came back" kit
fi
if [[ $WHAT == all ]]; then
  step "the server is lost" lost
fi
if [[ $WHAT == all || $WHAT == back ]]; then
  step "another machine: the platform and nothing else" new_server
  step "the plan says what comes back and changes nothing" the_plan
  step "a restore that is cut off: nothing else changes the server" cut_off
  step "the same command goes on to the end" restored
  step "releases, rows, files, keys and release commands are the same" nothing_lost
  step "the SQLite file that was being written is whole" sqlite_whole
  step "users and ids are this machine's; the stopped database starts" numbers_fit
  step "one app's files out of the lost server's backup, beside what it has now" one_app
  step "rollback, deploy and backup work on the new server" goes_on
  step "what it loses later comes back from its backups: an app's volume, the images of its registry" gone_and_back
  step "everything is exported while the apps write, and stands for itself" exported
  step "the server is lost again, and another machine is set up" lost_again
  step "another server from the export alone" from_the_export
fi
printf '{"suite": "lost-server", "ok": %s, "steps": [%s]}\n' "$([[ $FAILS == 0 ]] && echo true || echo false)" "$(IFS=,; echo "${STEPS[*]}")" > "$OUT/result.json"
echo "$((N - FAILS)) of $N steps passed"
exit $((FAILS > 0))
