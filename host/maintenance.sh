#!/usr/bin/env bash
# Platform maintenance window (patch policy: docs/runbooks/patching.md). Root, on the host.
#   host/maintenance.sh status            pending updates, reboot state, last window
#   host/maintenance.sh docker [--if-pending]
#        Docker CE / containerd upgrade with verification: record versions -> pause platform timers ->
#        upgrade (while probing the front door and every route) -> wait for dockerd -> every app container
#        back and healthy, routes answering, drift clean, no failed request -> resume timers -> record the
#        result in /var/lib/paas/maintenance.json (doctor reads it).
set -uo pipefail
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
PKGS=(docker-ce docker-ce-cli docker-ce-rootless-extras containerd.io docker-buildx-plugin docker-compose-plugin)
OUT=/var/lib/paas/maintenance.json
pending() { apt-get -s -o Debug::NoLocking=1 install --only-upgrade "${PKGS[@]}" 2>/dev/null | awk '/^Inst /{print $2" "$4}' | tr -d '(' ; }
record() { python3 -I - "$OUT" "$@" <<'PY'
# /var/lib/paas is the console broker's to write: the old result is read without following a link or blocking on a
# FIFO, and the new one goes to a fresh name, then a rename. 0.21.0 wrote through "<path>.tmp", so a link there made
# this weekly root job overwrite any file (R9-4)
import json, os, stat, sys, tempfile, time
path, kind, ok, detail = sys.argv[1:5]
d = {}
try:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if stat.S_ISREG(st.st_mode) and st.st_size < 1 << 20:
            d = json.loads(f.read() or b"{}")
except (OSError, ValueError, RecursionError):
    d = {}
d = d if isinstance(d, dict) else {}
d[kind] = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "ok": ok == "true", "detail": detail}
fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".maintenance.")
with os.fdopen(fd, "w") as f:
    f.write(json.dumps(d, indent=1))
os.chmod(tmp, 0o644)
os.replace(tmp, path)
PY
}
case ${1:-status} in
  status)
    apt-get update -qq >/dev/null 2>&1 || true
    echo "docker packages pending: $(pending | xargs || true)"
    echo "other upgradable: $(apt list --upgradable 2>/dev/null | grep -vcE 'Listing|docker|containerd' || true)"
    [[ -f /var/run/reboot-required ]] && echo "reboot required since $(stat -c %y /var/run/reboot-required | cut -d. -f1): $(xargs < /var/run/reboot-required.pkgs 2>/dev/null)" || echo "no reboot required"
    [[ -f $OUT ]] && cat "$OUT" ;;
  docker)
    apt-get update -qq >/dev/null 2>&1 || true
    todo=$(pending)
    if [[ -z $todo ]]; then echo "docker: up to date ($(docker version -f '{{.Server.Version}}'))"; [[ ${2:-} == --if-pending ]] && record docker true "up to date"; exit 0; fi
    before=$(docker version -f '{{.Server.Version}}' 2>/dev/null)
    want=$(docker ps -q --filter label=paas.managed=true | sort); n_before=$(wc -l <<<"$want")
    active=$(systemctl list-units 'paas-*.timer' --state=active --plain --no-legend | awk '{print $1}' | xargs)
    echo "docker: $before -> upgrading: $(xargs <<<"$todo")"; [[ -n $active ]] && systemctl stop $active
    # measure what users see during the window: front door + every routed host, 5 requests/s each
    # routes.json is the broker's to write: read without following a link or waiting on a FIFO (R9-4)
    hosts=$(python3 -I -c 'import json, os, stat, sys
fd = os.open(sys.argv[1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK); st = os.fstat(fd)
r = json.loads(os.read(fd, 1 << 20)) if stat.S_ISREG(st.st_mode) and st.st_size < 1 << 20 else {}
print(" ".join(v["hosts"][0] for v in r.values() if v.get("hosts")))' /var/lib/paas/routes.json 2>/dev/null || true)
    probe_log=$(mktemp); ( end=$((SECONDS + 600)); while [[ ! -e $probe_log.stop ]] && ((SECONDS < end)); do
        for h in "" $hosts; do path=/; [[ -z $h ]] && path=/__paas/health
          curl -s -o /dev/null -m 5 -w "%{http_code} %{time_total}\n" ${h:+-H "Host: $h"} "http://127.0.0.1:8080$path" >> "$probe_log"
        done; sleep 0.2; done ) &
    probe_pid=$!
    for _ in $(seq 60); do systemctl is-active -q paas-reconcile.service paas-watchdog.service || break; sleep 1; done
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --only-upgrade -o Dpkg::Options::=--force-confold "${PKGS[@]}" >/dev/null 2>&1; rc=$?
    for _ in $(seq 120); do docker info >/dev/null 2>&1 && break; sleep 1; done
    sleep 5
    after=$(docker version -f '{{.Server.Version}}' 2>/dev/null)
    back=$(docker ps -q --filter label=paas.managed=true | wc -l)
    unhealthy=$(docker ps --filter label=paas.managed=true --filter health=unhealthy -q | wc -l)
    drift=$(pctl drift >/dev/null 2>&1 && echo clean || echo DRIFT)
    touch "$probe_log.stop"; wait "$probe_pid" 2>/dev/null
    probe=$(awk '{n++; if ($1 == "000" || $1 >= 500) e++; if ($2 > m) m = $2} END {printf "%d/%d failed, slowest %.2fs", e, n, m}' "$probe_log")
    rm -f "$probe_log" "$probe_log.stop"
    [[ -n $active ]] && systemctl start $active
    ok=$([[ $rc == 0 && $back -ge $n_before && $unhealthy == 0 && $drift == clean && $probe == 0/* ]] && echo true || echo false)
    detail="docker $before -> $after; containers $n_before -> $back; unhealthy $unhealthy; drift $drift; requests during the window: $probe; apt rc $rc"
    record docker "$ok" "$detail"; echo "$detail"; [[ $ok == true ]] ;;
  *) sed -n 2,8p "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
