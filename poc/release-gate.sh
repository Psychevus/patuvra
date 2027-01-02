#!/usr/bin/env bash
# The release gate: every test that needs real machines, on fresh VMs, against this exact tree, with one evidence
# file at the end (docs/release-gate.md). A release is published only with that file (tools/release/evidence.py
# check, run by PAAS_RELEASE=1 tests/unit/test_publication.py).
#
#   sudo poc/release-gate.sh --previous TREE     TREE: the previous release's files (a directory or a .tar.gz,
#                                                e.g. git archive v0.16.4 | gzip > prev.tgz)
#   sudo poc/release-gate.sh --previous TREE --only upgrade     one group again (ubuntu, debian,
#                                                upgrade, upgrade-debian, lost-server or lost-server-debian)
#   sudo poc/release-gate.sh --previous TREE --ways-later     begin although a way from an older release
#                                                (release/upgrades.json) has no evidence of this tree yet
#
# Groups, each on its own fresh VM (poc/install-test.sh; SSH 127.0.0.1:47222, never the ports of a live build VM):
#   ubuntu   install test, acceptance suite, fault matrix, reboot, realistic tests on the acceptance VM (Ubuntu 24.04)
#   debian   install test, acceptance suite, fault matrix, reboot          (Debian 12)
# The install test runs every realistic test tests/realistic/manifest.json places on the host as a step of its own;
# their results (realistic.jsonl, from the guest and from the acceptance VM) are sealed with the evidence, and
# tools/release/evidence.py refuses evidence in which one of them did not pass.
#   upgrade  the previous release in use, upgraded under load; a failed upgrade goes back (Ubuntu 24.04)
#   upgrade-debian  the same on Debian 12: another Python, systemd and Docker packaging under the same steps
#   lost-server     a server in use is lost with everything on it and comes back from its recovery kit and its backups;
#                   lost-server-debian: the same on Debian 12
# Before each group it waits while a build of this host's own apps runs (the build VM needs the memory) and gives
# up after an hour. Results: /var/log/paas-release-gate/<version>-<digest>/ and release/evidence/<version>.json.
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
EVPY="$REPO/tools/release/evidence.py"
PREV="" ONLY="" LATER=""
while (($#)); do case $1 in
  --previous) [[ $# -ge 2 && -e $2 ]] || { echo "--previous needs the previous release's tree" >&2; exit 2; }; PREV=$(realpath "$2"); shift ;;
  --only) [[ $# -ge 2 ]] || { echo "--only needs a group (see the top of this file)" >&2; exit 2; }; ONLY=$2; shift ;;
  --ways-later) LATER=1 ;;
  *) echo "unknown option: $1" >&2; exit 2 ;;
esac; shift; done
[[ $EUID == 0 ]] || { echo "run as root" >&2; exit 1; }
[[ -e /dev/kvm ]] || { echo "/dev/kvm missing: the gate needs a host with (nested) KVM" >&2; exit 1; }
[[ -n $PREV || $ONLY == ubuntu || $ONLY == debian ]] || { echo "--previous is needed for the upgrade test" >&2; exit 2; }
if [[ -d $REPO/.git ]] && [[ -n $(git -C "$REPO" status --porcelain --untracked-files=no) ]]; then
  echo "the tree has uncommitted changes: the evidence would not match any commit" >&2; exit 1
fi
# against the previous release's register (R11-65): HEAD is not in this exported tree, and would be this very register
python3 -I "$REPO/tools/register.py" check ${PREV:+--previous-tree "$PREV"} || {
  echo "the engineering register has problems (tools/register.py check)" >&2; exit 1; }
# the seal asks for the older ways of this very tree too, seven hours from now: what it will miss is said before the first machine starts
python3 -I "$REPO/tools/release/upgrades.py" check "$REPO" || {
  echo "the evidence will be refused without them: go these ways again with this tree (docs/release-gate.md, 'Running it')" >&2
  [[ -n $ONLY || -n $LATER ]] || { echo "nothing was started; --ways-later begins all the same" >&2; exit 1; }
}
VERSION=$(sed -n 's/^VERSION = "\([^"]*\)".*/\1/p' "$REPO/pctl/pctl.py" | head -1)
DIGEST=$(python3 -I "$EVPY" digest "$REPO")
EV=/var/log/paas-release-gate/$VERSION-${DIGEST:0:12}
install -d -m 0700 "$EV"
echo "release gate for $VERSION (tree ${DIGEST:0:12}); results in $EV"

export PAAS_POC_DIR=/var/lib/paas-install-test PAAS_POC_UNIT=paas-install-test-vm PAAS_POC_SSH_PORT=47222
# the acceptance suite's console tests (T35, T37, T40) need the console: before 0.24 the gate bootstrapped without it
# and those tests passed as "skipped" (now SKIP, which the evidence refuses)
export E2E_CONSOLE=1

quiet_host() {   # wait while this host builds its own apps: the build VM needs the memory
  local waited=0
  while systemctl is-active -q paas-build-vm 2>/dev/null || [[ -n $(ls -A /var/lib/paas-build/queue 2>/dev/null) ]]; do
    ((waited == 0)) && echo "  a build of this host's apps is running or queued: waiting"
    sleep 30; waited=$((waited + 30))
    ((waited < 3600)) || { echo "  still building after an hour: stopping the gate" >&2; exit 1; }
  done
}
rec() {   # rec SUITE RC LOGFILE
  python3 -I "$EVPY" record --suite "$1" --rc "$2" --log "$3" > "$EV/$1.json"
  python3 -I -c 'import json,sys; r=json.load(open(sys.argv[1])); print("  %-18s %-6s %d passed, %d failed" % (r["suite"], "ok" if r["ok"] else "FAILED", r["passed"], r["failed"]))' "$EV/$1.json"
}
part() {  # part LOG FROM-MARKER TO-MARKER: the lines between two section markers of poc/install-test.sh
  awk -v a="$2" -v b="$3" 'index($0, a) == 1 {on = 1; next} b != "" && index($0, b) == 1 {on = 0} on' "$1"
}
newest() {   # newest NAME SINCE: the newest copy of NAME in this run's VM logs written after SINCE (no older run's)
  find "$EV/vm-logs" -name "$1" -newer "$2" -printf '%T@ %p\n' 2>/dev/null | sort -n | tail -1 | cut -d' ' -f2-
}
guest() {   # guest NAME MACHINE SINCE: what the machine ran (poc/guest-versions.py), as the evidence names it
  local f; f=$(newest "guest-$1.json" "$3"); install -d -m 0700 "$EV/guests"; rm -f "$EV/guests/$2.json"
  if [[ -s $f ]]; then cp "$f" "$EV/guests/$2.json"; else echo "  $2: what it ran on was not recorded"; fi
}
taken() {   # taken TGZ PATH-IN-IT FILE WHAT: one file of the guest's results, or a line that says it is not there
  # (up to 0.27 a file that was not there was left out in silence, and so was what it would have measured: E-01)
  rm -f "$3"
  if [[ -n $1 ]] && tar -xzf "$1" -O "$2" > "$3" 2>/dev/null && [[ -s $3 ]]; then return 0; fi
  rm -f "$3"; echo "  $4: not in the guest's results (${2}); the evidence will be refused without it"
}
rc_of() { local f=$1; [[ -s $f ]] || { echo 1; return; }; grep -qE '^(FAIL|=== [0-9]+ FAILED)' "$f" && echo 1 || echo 0; }

group() {   # group NAME OS-SUFFIX ARGS...
  local name=$1 os=$2; shift 2
  [[ -z $ONLY || $ONLY == "$name" ]] || return 0
  quiet_host
  echo "== $name: poc/install-test.sh $* =="
  local log="$EV/$name.log" rc since="$EV/.started-$name"; : > "$since"
  set +e; PAAS_TEST_LOGS="$EV/vm-logs" "$REPO/poc/install-test.sh" "$@" 2>&1 | tee "$log"; rc=${PIPESTATUS[0]}; set -e
  if [[ $name == upgrade* || $name == lost-server* ]]; then guest "${name%-debian}" "$name" "$since"; rec "$name" "$rc" "$log"; return 0; fi
  guest install "install-$os" "$since"; guest acceptance "acceptance-$os" "$since"
  awk '/^== acceptance suite/{exit} {print}' "$log" > "$EV/install-$os.log"
  part "$log" "== acceptance suite" "== fault matrix" > "$EV/acceptance-$os.log"
  rec "install-$os" "$(rc_of "$EV/install-$os.log")" "$EV/install-$os.log"
  local tgz; tgz=$(newest install-test.tgz "$since")        # the footprint, as measured
  install -d -m 0700 "$EV/measure"
  # what each machine has to measure is asked by release/gate-suites.json ("measurements"); the two lists are one
  local f; for f in footprint footprint-bridge routine startup deploy-latency guard pitr unit-memory; do  # P-MEM-1, P-BENCH, units
    taken "$tgz" "install/$f.json" "$EV/measure/$f-$os.json" "$f-$os"
  done
  install -d -m 0700 "$EV/realistic"          # what each realistic test found, on the installed host
  taken "$tgz" install/realistic.jsonl "$EV/realistic/host-$os.jsonl" "realistic host-$os"
  rec "acceptance-$os" "$(rc_of "$EV/acceptance-$os.log")" "$EV/acceptance-$os.log"
  part "$log" "== fault matrix" "== reboot" > "$EV/faults-$os.log"; rec "faults-$os" "$(rc_of "$EV/faults-$os.log")" "$EV/faults-$os.log"
  part "$log" "== reboot" "== realistic tests" > "$EV/reboot-$os.log"; rec "reboot-$os" "$(rc_of "$EV/reboot-$os.log")" "$EV/reboot-$os.log"
  if [[ $name == ubuntu ]]; then
    part "$log" "== realistic tests" "" > "$EV/realistic-$os.log"
    rec "realistic-$os" "$(rc_of "$EV/realistic-$os.log")" "$EV/realistic-$os.log"
    local rt; rt=$(newest realistic.tgz "$since")         # ... and on the acceptance VM
    taken "$rt" realistic/realistic.jsonl "$EV/realistic/poc-$os.jsonl" "realistic poc-$os"
  fi
  # the run's exit code has the last word: when it failed outside any counted step, no record of the group passes
  if [[ $rc != 0 ]]; then
    echo "  poc/install-test.sh exited $rc"
    python3 -I - "$rc" "$EV"/*-"$os".json <<'PY'
import json, sys
rc, files = sys.argv[1], sys.argv[2:]
recs = [(f, json.load(open(f))) for f in files]
if all(r["ok"] for _, r in recs):
    for f, r in recs:
        r.update(ok=False, failures=r["failures"] + [f"poc/install-test.sh exited {rc}"])
        json.dump(r, open(f, "w"))
PY
  fi
}

group ubuntu ubuntu --faults --realistic --compare-with "$PREV"
PAAS_POC_OS=debian12 group debian debian --faults --compare-with "$PREV"
group upgrade - --upgrade-from "$PREV"
PAAS_POC_OS=debian12 group upgrade-debian - --upgrade-from "$PREV"
group lost-server - --lost-server
PAAS_POC_OS=debian12 group lost-server-debian - --lost-server

shopt -s nullglob; recs=(); meas=()
for f in "$EV"/*.json; do [[ ${f##*/} == evidence.json ]] || recs+=("$f"); done      # an earlier seal is not a suite
for m in "$EV"/measure/*.json; do meas+=(--measure "$m"); done
for m in "$EV"/realistic/*.jsonl; do meas+=(--realistic "$m"); done
for m in "$EV"/guests/*.json; do meas+=(--guest "$m"); done; shopt -u nullglob
install -d "$REPO/release/evidence"
rc=0; python3 -I "$EVPY" seal --version "$VERSION" --root "$REPO" --out "$REPO/release/evidence/$VERSION.json" \
  --logs "$EV" "${meas[@]}" "${recs[@]}" || rc=$?
cp "$REPO/release/evidence/$VERSION.json" "$EV/evidence.json"
echo "evidence: $REPO/release/evidence/$VERSION.json and the suites' logs in $REPO/release/evidence/$VERSION/ (commit both with the release)"
exit $rc
