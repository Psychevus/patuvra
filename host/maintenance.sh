#!/usr/bin/env bash
# Platform maintenance window (patch policy: docs/runbooks/patching.md). Root, on the host.
#   host/maintenance.sh status            pending updates, reboot state, last window
#   host/maintenance.sh docker [--if-pending]
#        Docker CE / containerd upgrade with verification: hold the platform's timers -> wait until what they
#        had started, and any deploy, has ended -> upgrade with pctl's lock held, so that nothing begins to use
#        Docker meanwhile (and while probing the front door and every route) -> wait for dockerd -> every
#        container of the platform back and healthy, routes answering, drift clean, no failed request -> start
#        the timers -> record the result in /var/lib/paas/maintenance.json (doctor reads it).
#   host/maintenance.sh resume            start the timers a window left off (paas-maintenance.service runs it when
#        its window was killed)
set -uo pipefail
export LC_ALL=C.UTF-8 PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"; unset LANGUAGE CDPATH; umask 022      # the same for whoever calls (host/os.sh)
for v in ${!DOCKER_@} ${!COMPOSE_@}; do [[ $v == DOCKER_CONFIG ]] || unset "$v"; done; export DOCKER_CONTEXT=default
[[ $EUID -eq 0 || -n ${PAAS_HELD:-} ]] || { echo "run as root" >&2; exit 1; }
# those that are here, of Docker's own packages and of Ubuntu's: apt answers nothing at all when it does not know one of the names
mapfile -t PKGS < <(dpkg-query -W -f '${Package} ${db:Status-Status}\n' docker-ce docker-ce-cli docker-ce-rootless-extras containerd.io docker-buildx-plugin \
  docker-compose-plugin docker.io containerd runc docker-buildx docker-compose-v2 2>/dev/null | awk '$2 == "installed" {print $1}')
OUT=${PAAS_STATE:-/var/lib/paas}/maintenance.json
LOCKS=${PAAS_RUN:-/run/paas}
HELD=${PAAS_HELD:-/run/paas-maintenance.held}        # what this window stopped: root's own, and gone after a reboot, which starts them
DRAIN=${PAAS_MAINTENANCE_DRAIN:-600}                 # seconds a backup or a deploy that runs already may take to end
PAUSE=${PAAS_MAINTENANCE_PAUSE:-60}                  # seconds between two tries to read what there is
# What there is of Docker that is newer goes to $todo. When apt cannot tell, this ends with 1 and $why says why: up to 0.26 a list of sources that apt
# refuses, or a repository that does not answer, was an empty answer, and the window wrote down "up to date" week after week (R14-313)
ask() {
  local tries=$1 said="" out try from
  why=""; todo=""
  ((${#PKGS[@]})) || { why="Docker was not installed from a package"; return 1; }
  for ((try = 1; try <= tries; try++)); do
    said=$(apt-get update -qq -o APT::Update::Error-Mode=any 2>&1) && { said=""; break; }
    ((try == tries)) || sleep "$PAUSE"
  done
  if ! out=$(apt-get -s -o Debug::NoLocking=1 install --only-upgrade "${PKGS[@]}" 2>&1); then why=$(first "$out"); return 1; fi
  # an upgrade of the system switches off every repository that is not the distribution's, and then nothing is ever newer
  from=$(apt-cache policy "${PKGS[@]}" 2>/dev/null | grep -oE '(https?|file|cdrom|mirror[+a-z]*):/[^ ]+' | sort -u || true)
  [[ -n $from ]] || { why="none of apt's sources has ${PKGS[0]}"; return 1; }
  said=$(grep -E '^[EW]: ' <<<"$said" | grep -F "$from" || true)      # a source that has nothing to do with Docker may fail
  [[ -z $said ]] || { why=$(first "$said"); return 1; }
  todo=$(awk '/^Inst /{print $2" "$4}' <<<"$out" | tr -d '(')
}
first() { local x; x=$(grep -m 1 -E '^[EW]: ' <<<"$1" || head -n 1 <<<"$1"); echo "${x:0:300}"; }
record() { python3 -I - "$OUT" "$@" <<'PY'
# /var/lib/paas is the console broker's to write: the old result is read without following a link or blocking on a
# FIFO, and the new one goes to a fresh name, then a rename. 0.21.0 wrote through "<path>.tmp", so a link there made
# this weekly root job overwrite any file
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
resume() {
  [[ -f $HELD ]] || return 0
  # shellcheck disable=SC2046
  systemctl start $(<"$HELD"); rm -f -- "${HELD:?}"
}
hold() {     # every timer and trigger that runs, and what a window that was killed had stopped
  local all; all=$({ systemctl list-units --type=timer,path --state=active --plain --no-legend 'paas-*.timer' 'paas-*.path' 2>/dev/null | awk '{print $1}'
    [[ ! -f $HELD ]] || xargs -n1 <"$HELD"; } | grep . | grep -v '^paas-maintenance' | sort -u | xargs || true)
  [[ -n $all ]] || return 0
  echo "$all" >"$HELD"
  # shellcheck disable=SC2086
  systemctl stop $all
}
drained() {   # what they had started has ended, and pctl's lock is ours (fd 9); else: $busy. `systemctl is-active` says no of a
  # job that is running ("activating"): up to 0.25 this waited for nothing, and Docker was replaced under a deploy or a dump
  local t n triggers="" lock=""; [[ ! -f $HELD ]] || triggers=$(for t in $(<"$HELD"); do systemctl show -p Triggers --value "$t" 2>/dev/null; done | xargs)
  [[ ! -f $LOCKS/pctl.lock || -L $LOCKS/pctl.lock ]] || { exec 9<"$LOCKS/pctl.lock"; lock=1; }
  for ((n = 0; n <= DRAIN; n++)); do
    busy=$(for t in $triggers; do [[ $(systemctl show -p ActiveState --value "$t" 2>/dev/null) != activating ]] || echo "$t"; done | xargs)
    [[ -n $busy || -z $lock ]] || flock -n 9 || busy="a pctl command that changes something"
    [[ -n $busy ]] || return 0
    sleep 1
  done
  return 1
}
ours() { { docker ps "$@" --filter label=paas.managed=true --format '{{.Names}} {{.Label "paas.job"}}'
  docker ps "$@" --filter label=paas.platform=true --format '{{.Names}} {{.Label "paas.job"}}'; } 2>/dev/null | awk 'NF == 1' | sort -u; }
case ${1:-status} in
  resume) resume ;;
  status)
    if ask 1; then echo "docker packages pending: $([[ -z $todo ]] && echo none || xargs <<<"$todo")"; else echo "docker packages pending: not known: $why"; fi
    echo "other upgradable: $(apt list --upgradable 2>/dev/null | grep -vcE 'Listing|docker|containerd' || true)"
    [[ -f /var/run/reboot-required ]] && echo "reboot required since $(stat -c %y /var/run/reboot-required | cut -d. -f1): $(xargs < /var/run/reboot-required.pkgs 2>/dev/null)" || echo "no reboot required"
    [[ ! -f $OUT ]] || cat "$OUT" ;;
  docker)
    if ! ask 3; then record docker false "not looked for: $why"; echo "docker: apt cannot say whether there is a newer one: $why" >&2; exit 1; fi
    if [[ -z $todo ]]; then echo "docker: up to date ($(docker version -f '{{.Server.Version}}'))"; [[ ${2:-} == --if-pending ]] && record docker true "up to date"; exit 0; fi
    before=$(docker version -f '{{.Server.Version}}' 2>/dev/null)
    trap resume EXIT; trap 'exit 130' INT; trap 'exit 143' TERM      # however it ends, unless it is killed: then the unit does it
    hold
    if ! drained; then
      detail="not started: $busy still ran after $((DRAIN / 60)) minutes; docker stays at $before until the next window"
      record docker false "$detail"; echo "$detail" >&2; exit 1
    fi
    want=$(ours); n_before=$(grep -c . <<<"$want")
    echo "docker: $before -> upgrading: $(xargs <<<"$todo")"
    # measure what users see during the window: front door + every routed host, 5 requests/s each
    # routes.json is the broker's to write: read without following a link or waiting on a FIFO
    hosts=$(python3 -I -c 'import json, os, stat, sys
fd = os.open(sys.argv[1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK); st = os.fstat(fd)
r = json.loads(os.read(fd, 1 << 20)) if stat.S_ISREG(st.st_mode) and st.st_size < 1 << 20 else {}
print(" ".join(v["hosts"][0] for v in r.values() if v.get("hosts")))' /var/lib/paas/routes.json 2>/dev/null || true)
    probe_log=$(mktemp); ( end=$((SECONDS + 600)); while [[ ! -e $probe_log.stop ]] && ((SECONDS < end)); do
        for h in "" $hosts; do path=/; [[ -z $h ]] && path=/__paas/health
          curl -s -o /dev/null -m 5 -w "%{http_code} %{time_total}\n" ${h:+-H "Host: $h"} "http://127.0.0.1:8080$path" >> "$probe_log"
        done; sleep 0.2; done ) 9<&- &
    probe_pid=$!
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --only-upgrade -o DPkg::Lock::Timeout=300 -o Dpkg::Options::=--force-confold "${PKGS[@]}" >/dev/null 2>&1 9<&-; rc=$?
    for _ in $(seq 120); do docker info >/dev/null 2>&1 && break; sleep 1; done
    for _ in $(seq 24); do      # those that Docker had to start again need their time
      sleep 5; gone=$(comm -23 <(echo "$want") <(ours) | xargs); unhealthy=$(ours --filter health=unhealthy | grep -c .)
      [[ -n $gone || $unhealthy != 0 ]] || break
    done
    after=$(docker version -f '{{.Server.Version}}' 2>/dev/null)
    back=$((n_before - $(wc -w <<<"$gone")))
    exec 9<&-
    drift=$(pctl drift >/dev/null 2>&1 && echo clean || echo DRIFT)
    touch "$probe_log.stop"; wait "$probe_pid" 2>/dev/null
    probe=$(awk '{n++; if ($1 == "000" || $1 >= 500) e++; if ($2 > m) m = $2} END {printf "%d/%d failed, slowest %.2fs", e, n, m}' "$probe_log")
    rm -f "$probe_log" "$probe_log.stop"
    resume
    ok=$([[ $rc == 0 && -z $gone && $unhealthy == 0 && $drift == clean && $probe == 0/* ]] && echo true || echo false)
    detail="docker $before -> $after; containers $n_before -> $back${gone:+ (not back: $gone)}; unhealthy $unhealthy; drift $drift; requests during the window: $probe; apt rc $rc"
    record docker "$ok" "$detail"; echo "$detail"; [[ $ok == true ]] ;;
  *) sed -n 2,8p "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
