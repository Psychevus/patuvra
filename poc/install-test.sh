#!/usr/bin/env bash
# Clean-system install test, run on a host with nested KVM. It boots its own throwaway Ubuntu 24.04 VM
# (separate from the PoC VM and from the build VM: own directory, unit, SSH port and firewall table), copies
# this tree into it and runs poc/install-test-guest.sh there: installer, guided setup, first app, direct
# HTTPS with a private CA, uninstall. Nothing outside the VM's directory and its transient unit is changed
# on the host.
#   poc/install-test.sh               full run, VM destroyed at the end
#   poc/install-test.sh --keep        leave the VM running afterwards (ssh -F $D/ssh/config poc)
#   poc/install-test.sh --reuse       run against the VM that is already there (no fresh disk)
#   poc/install-test.sh --acceptance  afterwards run the acceptance suite (poc/e2e.sh) in the same sandbox
#   poc/install-test.sh --browser     and after that Bridge's browser journeys (tests/browser, implies --acceptance)
#   poc/install-test.sh --destroy     only remove the VM and its directory
#   poc/install-test.sh --faults      after the acceptance suite: the fault matrix and a reboot (implies --acceptance)
#   poc/install-test.sh --realistic   after all of that: the realistic tests tests/realistic/manifest.json places on the
#                                     acceptance VM (poc/realistic.sh, then run_gate.py --all poc; implies --acceptance)
#   poc/install-test.sh --compare-with TREE   the previous release's files as well, whose commands are timed beside this tree's
#   poc/install-test.sh --upgrade-from TREE   instead of the install test: the previous release (TREE: a directory or
#                                     a .tar.gz of that release's files) installed and in use, upgraded to this tree
#                                     (poc/upgrade-test-guest.sh), then the machine loses its power (poc/power-cut.sh).
#                                     PAAS_UPGRADE_PART=path: the way there and back alone, from an older release (release/upgrades.json)
#   poc/install-test.sh --lost-server a server in use is lost with everything on it, and comes back from its recovery kit
#                                     and its backup repository (poc/lost-server-guest.sh)
#   poc/install-test.sh --guest SCRIPT [--carry PATH:NAME]...   run another script of this tree in the VM (as root), with
#                                     PATH (a file or a directory of this host) as /srv/carried/NAME in it; /srv/*-test of
#                                     the VM comes back in the logs (poc/backup-drill.sh)
# PAAS_POC_OS=debian12 runs the same test on Debian 12 instead of Ubuntu 24.04.
# INSTALL_TEST_ONLY and INSTALL_TEST_KEEP are passed through to the guest script. Logs (and screenshots of the
# browser journeys) are copied to $PAAS_TEST_LOGS (default /var/log/paas-install-test) before the VM is removed.
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PAAS_POC_DIR=${PAAS_POC_DIR:-/var/lib/paas-install-test}
export PAAS_POC_UNIT=${PAAS_POC_UNIT:-paas-install-test-vm}
# 2222 is the PoC VM and 2223 the build VM of an installation (build_vm_ssh_port): never take either, a build
# that cannot bind its forward fails.
export PAAS_POC_SSH_PORT=${PAAS_POC_SSH_PORT:-47222}
export PAAS_POC_TABLE=${PAAS_POC_TABLE:-paas_installtest}
export PAAS_POC_MEM_MB=${PAAS_POC_MEM_MB:-4096}
export PAAS_POC_CPUS=${PAAS_POC_CPUS:-2}
D=$PAAS_POC_DIR
export PAAS_POC_OS=${PAAS_POC_OS:-ubuntu2404}   # or debian12 (poc/vm/create.sh)
. "$(dirname "${BASH_SOURCE[0]}")/vm/image.sh"      # IMG
# Reuse an already verified cloud image instead of downloading it again.
if [[ -z ${PAAS_POC_IMAGES:-} && -f /var/lib/paas-poc/images/$IMG ]]; then export PAAS_POC_IMAGES=/var/lib/paas-poc/images; fi
KEEP=0 REUSE=0 ACCEPT=0 DESTROY=0 BROWSER=0 FAULTS=0 REALISTIC=0 FROM="" LAST="" GUEST="" CARRY=()
while (($#)); do case $1 in
  --keep) KEEP=1 ;; --reuse) REUSE=1 ;; --acceptance) ACCEPT=1 ;; --destroy) DESTROY=1 ;; --browser) ACCEPT=1 BROWSER=1 ;;
  --faults) ACCEPT=1 FAULTS=1 ;;
  --realistic) ACCEPT=1 REALISTIC=1 ;;
  --upgrade-from) [[ $# -ge 2 && -e $2 ]] || { echo "--upgrade-from needs the previous release's tree" >&2; exit 2; }; FROM=$(realpath "$2"); shift ;;
  --compare-with) [[ $# -ge 2 && -e $2 ]] || { echo "--compare-with needs the previous release's tree" >&2; exit 2; }; LAST=$(realpath "$2"); shift ;;
  --lost-server) GUEST=poc/lost-server-guest.sh ;;
  --guest) [[ $# -ge 2 && $2 =~ ^[A-Za-z0-9_/-]+(\.[a-z]+)?$ && -f $REPO/$2 ]] || { echo "--guest needs a script of this tree" >&2; exit 2; }; GUEST=$2; shift ;;
  --carry) [[ $# -ge 2 && $2 =~ ^(.+):([A-Za-z0-9_.-]+)$ && -e ${BASH_REMATCH[1]} ]] || { echo "--carry needs PATH:NAME, and PATH must be there" >&2; exit 2; }
    CARRY+=("$2"); shift ;;
  *) echo "unknown option: $1" >&2; exit 2 ;;
esac; shift; done
[[ -z $GUEST || ( $ACCEPT == 0 && -z $FROM ) ]] || { echo "--guest and --lost-server run on their own" >&2; exit 2; }
[[ -z $LAST || ( -z $FROM && -z $GUEST ) ]] || { echo "--compare-with goes with the installation test alone" >&2; exit 2; }
[[ -z $FROM || $ACCEPT == 0 ]] || { echo "--upgrade-from runs on its own (not with --acceptance, --faults or --browser)" >&2; exit 2; }
[[ $EUID == 0 ]] || { echo "run as root" >&2; exit 1; }
LOGS=${PAAS_TEST_LOGS:-/var/log/paas-install-test}
destroy() {
  if [[ -d $D/logs ]]; then          # the evidence outlives the VM
    install -d -m 0700 "$LOGS"; cp -a "$D/logs" "$LOGS/$(date -u +%Y%m%dT%H%M%SZ)"; echo "logs kept in $LOGS"
  fi
  systemctl stop "$PAAS_POC_UNIT" 2>/dev/null || true
  systemctl reset-failed "$PAAS_POC_UNIT" 2>/dev/null || true
  nft delete table inet "$PAAS_POC_TABLE" 2>/dev/null || true
  [[ $D == /var/lib/paas-* && $D != /var/lib/paas-poc && $D != /var/lib/paas-build ]] && rm -rf "$D"
  echo "removed $PAAS_POC_UNIT and $D"
}
if [[ $DESTROY == 1 ]]; then destroy; exit 0; fi

# Preflight: refuse to start when the host cannot spare the resources.
[[ -e /dev/kvm ]] || { echo "/dev/kvm missing: this host cannot run the test VM" >&2; exit 1; }
avail=$(awk '/^MemAvailable:/ {print int($2 / 1024)}' /proc/meminfo)
need=$((PAAS_POC_MEM_MB + 1536))
(( avail >= need )) || { echo "not enough free memory: ${avail} MB available, ${need} MB needed (set PAAS_POC_MEM_MB lower)" >&2; exit 1; }
free=$(df -Pm /var/lib | awk 'NR == 2 {print $4}')
(( free >= 25000 )) || { echo "not enough free disk under /var/lib: ${free} MB, 25000 MB needed" >&2; exit 1; }
[[ $PAAS_POC_SSH_PORT != 2222 && $PAAS_POC_SSH_PORT != 2223 ]] || { echo "port $PAAS_POC_SSH_PORT belongs to the PoC or build VM; choose another" >&2; exit 1; }
if ! systemctl is-active -q "$PAAS_POC_UNIT" && ss -Hltn "sport = :$PAAS_POC_SSH_PORT" | grep -q .; then
  echo "port $PAAS_POC_SSH_PORT is in use (set PAAS_POC_SSH_PORT)" >&2; exit 1
fi
echo "host: ${avail} MB memory available, ${free} MB disk free; VM $PAAS_POC_OS, ${PAAS_POC_MEM_MB} MB, ${PAAS_POC_CPUS} vCPU, ssh 127.0.0.1:$PAAS_POC_SSH_PORT"

S="ssh -F $D/ssh/config poc"
guest_versions() {   # guest_versions NAME [NOTED]: what the machine runs, for the evidence ($D/logs/guest-NAME.json); NOTED: what its suite noted
  local image=${PAAS_POC_IMAGES:-$D/images}/$IMG sum
  sum=$(sha256sum "$image" | cut -d' ' -f1)
  $S "sudo python3 -I /opt/platform/poc/guest-versions.py --image $IMG --image-sha256 $sum --noted '${2:-}'" > "$D/logs/guest-$1.json" || true
}
write_ssh_config() {
  install -d -m 0700 "$D" "$D/ssh"
  cat > "$D/ssh/config" <<EOF
Host poc
  HostName 127.0.0.1
  Port $PAAS_POC_SSH_PORT
  User poc
  IdentityFile $D/ssh/poc_ed25519
  IdentitiesOnly yes
  UserKnownHostsFile $D/ssh/known_hosts
  StrictHostKeyChecking accept-new
  LogLevel ERROR
  ConnectTimeout 8
  ServerAliveInterval 30
EOF
}
if [[ $REUSE == 0 ]]; then
  systemctl stop "$PAAS_POC_UNIT" 2>/dev/null || true
  systemctl reset-failed "$PAAS_POC_UNIT" 2>/dev/null || true
  rm -f "$D/vm/disk.qcow2" "$D/ssh/known_hosts"
fi
write_ssh_config
[[ $KEEP == 1 || $ACCEPT == 1 ]] || trap destroy EXIT
T0=$(date +%s)
"$REPO/poc/vm/create.sh" >/dev/null
up=0
for _ in $(seq 1 60); do
  if $S 'cloud-init status --wait >/dev/null 2>&1; true' 2>/dev/null; then up=1; break; fi
  sleep 5
done
[[ $up == 1 ]] || { echo "the VM did not come up; last console lines:" >&2; tail -n 20 "$D/vm/console.log" >&2 || true; exit 1; }
T1=$(date +%s)
POC_SSH_CONFIG=$D/ssh/config "$REPO/poc/sync.sh"
install -d -m 0700 "$D/logs"
previous_tree() {   # previous_tree TREE: the previous release's files, as published (a directory, e.g. a git archive, or its .tar.gz), to /opt/previous
  if [[ -d $1 ]]; then tar -C "$1" --exclude=.git -czf - .; else cat "$1"; fi \
    | $S 'sudo rm -rf /opt/previous && sudo mkdir -p /opt/previous && sudo tar -xzf - -C /opt/previous && sudo chown -R root:root /opt/previous'
}
set +e
if [[ -n $FROM ]]; then
  previous_tree "$FROM"
  [[ "${PAAS_UPGRADE_PART:-all}${PAAS_UPGRADE_AS:-}" =~ ^[a-z0-9.]+$ ]] || { echo "PAAS_UPGRADE_PART is all or path, PAAS_UPGRADE_AS a version" >&2; exit 2; }
  $S "sudo PAAS_UPGRADE_PART=${PAAS_UPGRADE_PART:-all} PAAS_UPGRADE_AS=${PAAS_UPGRADE_AS:-} bash /opt/platform/poc/upgrade-test-guest.sh"
  rc=$?
  # the machine is killed in the middle of its deploys, and comes back; not for one of the older ways (release/upgrades.json)
  [[ ${PAAS_UPGRADE_PART:-all} == path ]] || "$REPO/poc/power-cut.sh" || rc=1
  $S 'sudo tar -C /var/lib/paas-test -czf - upgrade 2>/dev/null' > "$D/logs/upgrade-test.tgz" 2>/dev/null || true
  guest_versions upgrade
elif [[ -n $GUEST ]]; then
  rc=0
  for c in ${CARRY[@]+"${CARRY[@]}"}; do      # straight into the VM: a repository can be as large as this disk has room for once
    src=$(realpath "${c%:*}"); to=${c##*:}
    tar -C "$(dirname "$src")" --transform "s|^$(basename "$src" | sed 's/[].[*^$\\|]/\\&/g')|$to|" -cf - "$(basename "$src")" \
      | $S 'sudo install -d -m 0700 /srv/carried && sudo tar -xf - -C /srv/carried'
    [[ "${PIPESTATUS[*]}" == "0 0" ]] || { echo "could not carry ${c%:*} into the VM" >&2; rc=1; }
  done
  [[ $rc == 0 ]] && { $S "sudo bash /opt/platform/$GUEST"; rc=$?; }
  $S 'cd /srv && sudo tar -czf - *-test 2>/dev/null' > "$D/logs/guest-test.tgz" 2>/dev/null || true
  guest_versions lost-server
else
  if [[ -n $LAST ]] && ! previous_tree "$LAST"; then echo "the previous release's files did not reach the VM" >&2; rc=1
  else $S "sudo INSTALL_TEST_ONLY='${INSTALL_TEST_ONLY:-}' INSTALL_TEST_KEEP='${INSTALL_TEST_KEEP:-}' bash /opt/platform/poc/install-test-guest.sh"; rc=$?; fi
  $S 'sudo tar -C /srv --transform "s|^install-test|install|" -czf - install-test' > "$D/logs/install-test.tgz" || rc=1    # no results, no proof
  guest_versions install /srv/install-test/ran-on.json      # its last steps take Docker away
fi
set -e
T2=$(date +%s)
echo "timings: vm_boot=$((T1 - T0))s test=$((T2 - T1))s; guest logs in $D/logs"
if [[ $ACCEPT == 1 ]]; then
  echo "== acceptance suite (fresh disk, same sandbox) =="
  set +e
  "$REPO/poc/e2e.sh"; rc2=$?
  guest_versions acceptance
  if [[ $BROWSER == 1 ]]; then
    echo "== browser journeys (Bridge, real data, axe) =="
    $S 'sudo bash /opt/platform/tests/browser/setup-vm.sh >/dev/null 2>&1; sudo /opt/uitest/bin/python /opt/platform/tests/browser/console_e2e.py' \
      | tee "$D/logs/browser.log"; rc3=${PIPESTATUS[0]}
    # "is it you?": a real passkey in the guest's Chromium, against the broker of this tree (needs nothing installed)
    $S 'sudo /opt/uitest/bin/python -B /opt/platform/tests/browser/stepup_e2e.py' | tee "$D/logs/browser-stepup.log"; rcs=${PIPESTATUS[0]}
    [[ $rc3 == 0 ]] && rc3=$rcs
    $S 'sudo tar -C /var/lib/paas-test -czf - ui 2>/dev/null' > "$D/logs/browser-shots.tgz" 2>/dev/null || true
    [[ $rc2 == 0 ]] && rc2=$rc3
  fi
  if [[ $FAULTS == 1 ]]; then
    echo "== fault matrix (seeded apps, after the acceptance suite) =="
    $S 'sudo python3 -I /opt/platform/tests/reliability/matrix.py --out /var/lib/paas-test/faults'; rc4=$?
    $S 'sudo tar -C /var/lib/paas-test -czf - faults 2>/dev/null' > "$D/logs/faults.tgz" 2>/dev/null || true
    echo "== reboot =="
    PAAS_POC_DIR=$D "$REPO/poc/reboot-test.sh"; rc5=$?
    [[ $rc2 == 0 ]] && rc2=$rc4; [[ $rc2 == 0 ]] && rc2=$rc5
  fi
  if [[ $REALISTIC == 1 ]]; then
    echo "== realistic tests on the acceptance VM =="
    # the browser launch, the release switch under live traffic and the timers (poc/realistic.sh), then the rest;
    # each prints its ok/FAIL line and adds its result to /var/lib/paas-test/realistic/realistic.jsonl on the VM
    PAAS_POC_DIR=$D EVIDENCE_DIR=$D/logs/realistic "$REPO/poc/realistic.sh"; rc6=$?
    $S 'sudo python3 -I /opt/platform/tests/realistic/run_gate.py --needs poc && sudo python3 -I /opt/platform/tests/realistic/run_gate.py --all poc'; rc7=$?
    $S 'sudo tar -C /var/lib/paas-test -czf - realistic 2>/dev/null' > "$D/logs/realistic.tgz" 2>/dev/null || true
    [[ $rc6 == 0 ]] && rc6=$rc7; [[ $rc2 == 0 ]] && rc2=$rc6
  fi
  set -e
  [[ $rc == 0 ]] && rc=$rc2
  [[ $KEEP == 1 ]] || destroy
fi
exit $rc
