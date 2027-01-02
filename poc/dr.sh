#!/usr/bin/env bash
# X-STANDBY-PREP on one host: two disposable VMs (a primary and its standby) joined by a private link, Patuvra on
# both, and tools/dr/dr.py driving a takeover between them from the host. This checks the harness, never the
# platform's numbers: two VMs on one host share its disks, CPUs and clock (X-STANDBY-2HOST needs two real servers,
# docs/dr-test.md). Never on a server with real apps' data at stake beyond its own VMs.
#   poc/dr.sh start [--lease SECONDS]   fresh VMs; on the primary: bootstrap, seed, a PostgreSQL service "main"
#                                       with point-in-time recovery and the harness's table; the standby paired,
#                                       shipped to and warm (timers on both)
#   poc/dr.sh trial SCENARIO OUT [--fence none|lease] [--warmup S] [--promote-after S] [--no-force]
#                                       one trial into OUT: crash (the primary's VM killed), partition (its link to
#                                       the standby cut, the VM still up and taking writes) or pause (the VM stopped,
#                                       resumed after the promotion); `start` again before the next trial
#   poc/dr.sh judge OUT...              tools/dr/dr.py judge
#   poc/dr.sh destroy                   both VMs (poc/vm/destroy.sh for each) and the link
# Its own directory (/var/lib/paas-dr), units (paas-dr-primary-vm, paas-dr-standby-vm), SSH ports (47231, 47232)
# and firewall tables, so the release gate's and the soak's VMs are never touched. Ubuntu guests only (netplan).
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BASE=${PAAS_DR_DIR:-/var/lib/paas-dr}
LINK=$BASE/link.sock
P_IP=192.168.231.1 S_IP=192.168.231.2
. "$REPO/poc/vm/image.sh"      # IMG
if [[ -z ${PAAS_POC_IMAGES:-} && -f /var/lib/paas-poc/images/$IMG ]]; then export PAAS_POC_IMAGES=/var/lib/paas-poc/images; fi

role() {            # role primary|standby: the environment poc/vm/*.sh read for that VM (call in a subshell)
  local n=1 mac=52:54:00:dd:00:01 side="server=off,reconnect=1"
  [[ $1 == standby ]] && { n=2; mac=52:54:00:dd:00:02; side="server=on"; }
  export PAAS_POC_DIR=$BASE/$1 PAAS_POC_UNIT=paas-dr-$1-vm PAAS_POC_SSH_PORT=$((47230 + n)) PAAS_POC_TABLE=paas_dr_$1
  export PAAS_POC_MEM_MB=${PAAS_POC_MEM_MB:-3072} PAAS_POC_CPUS=${PAAS_POC_CPUS:-2} PAAS_POC_OS=ubuntu2404
  export PAAS_POC_HOSTNAME=dr-$1 POC_SSH_CONFIG=$BASE/$1/ssh/config
  # the standby listens (it outlives the primary's crash); the primary connects, and again after a restart
  export PAAS_POC_QEMU_EXTRA="-netdev stream,id=n1,$side,addr.type=unix,addr.path=$LINK -device virtio-net-pci,netdev=n1,mac=$mac"
}
on() { local r=$1; shift; ssh -F "$BASE/$r/ssh/config" poc "$@"; }
hmp() {             # hmp ROLE COMMAND: one command on the VM's monitor (set_link n1 off, stop, cont)
  python3 -I -c 'import socket, sys, time
s = socket.socket(socket.AF_UNIX); s.settimeout(10); s.connect(sys.argv[1]); time.sleep(0.3); s.recv(65536)
s.sendall(sys.argv[2].encode() + b"\n"); time.sleep(0.5); print(s.recv(65536).decode(errors="replace").strip()[-200:])' \
    "$BASE/$1/vm/monitor.sock" "$2"
}
netplan_link() {    # netplan_link ROLE IP: the private link's address, kept across reboots
  local mac=52:54:00:dd:00:01; [[ $1 == standby ]] && mac=52:54:00:dd:00:02
  on "$1" "sudo tee /etc/netplan/60-drlink.yaml >/dev/null && sudo chmod 600 /etc/netplan/60-drlink.yaml && sudo netplan apply" <<EOF
network:
  version: 2
  ethernets:
    drlink:
      match: {macaddress: "$mac"}
      set-name: drlink
      addresses: [$2/24]
EOF
}

cmd=${1:-}; shift || true
case $cmd in
  start)
    LEASE=; [[ ${1:-} == --lease ]] && LEASE=$2
    for r in primary standby; do ( role $r; systemctl stop "$PAAS_POC_UNIT" 2>/dev/null || true
      systemctl reset-failed "$PAAS_POC_UNIT" 2>/dev/null || true; rm -f "$PAAS_POC_DIR/vm/disk.qcow2" "$PAAS_POC_DIR/ssh/known_hosts" ); done
    install -d -m 0700 "$BASE"; rm -f "$LINK"
    for r in standby primary; do ( role $r; "$REPO/poc/vm/ssh-config.sh"; "$REPO/poc/vm/create.sh" >/dev/null ); done
    for r in standby primary; do
      up=0; for _ in $(seq 1 60); do on $r 'cloud-init status --wait >/dev/null 2>&1; true' 2>/dev/null && { up=1; break; }; sleep 5; done
      [[ $up == 1 ]] || { echo "the $r VM did not come up" >&2; tail -n 20 "$BASE/$r/vm/console.log" >&2; exit 1; }
    done
    netplan_link primary $P_IP; netplan_link standby $S_IP
    on primary "ping -c 3 -W 2 $S_IP >/dev/null" || { echo "the private link does not carry traffic" >&2; exit 1; }
    for r in primary standby; do
      ( role $r; "$REPO/poc/sync.sh" >/dev/null )
      on $r "cd /opt/platform && sudo PAAS_MODE=poc PAAS_ENABLE_TIMERS=1 host/bootstrap.sh" | tail -1
      on $r 'sudo install -m 0755 /opt/platform/tools/dr/server/dr-write.sh /usr/local/sbin/dr-write &&
             sudo install -m 0755 /opt/platform/tools/dr/server/dr-read.sh /usr/local/sbin/dr-read'
    done
    on primary 'sudo bash /opt/platform/poc/seed.sh' | tail -1
    # the seed's registry is poc-registry, which the standby does not ship (a standalone server's paas-registry is
    # shipped every 15 minutes): its images once, so that the standby can start the apps it takes over
    RI=$(sed -n 's/^REGISTRY_IMAGE=//p' "$REPO/poc/seed.sh")
    on standby 'sudo docker volume create poc-registry >/dev/null'
    src=$(on primary "sudo docker volume inspect -f '{{.Mountpoint}}' poc-registry")
    dst=$(on standby "sudo docker volume inspect -f '{{.Mountpoint}}' poc-registry")
    on primary "sudo tar -C '$src' -cf - ." | on standby "sudo tar -C '$dst' -xf -"
    on standby "sudo docker run -d --name poc-registry --restart unless-stopped -p 127.0.0.1:5000:5000 \
      --label paas.platform=true -e REGISTRY_STORAGE_DELETE_ENABLED=false -v poc-registry:/var/lib/registry $RI >/dev/null"
    on primary 'set -e; sudo pctl service create postgres main >/dev/null; sudo pctl service pitr main on >/dev/null
                sudo sh /opt/platform/tools/dr/server/dr-setup.sh main'
    key=$(on primary "sudo pctl --json standby pair $S_IP" | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["public_key"])')
    on standby "sudo pctl standby accept --primary-key '$key' --from $P_IP" | tail -1
    [[ -n $LEASE ]] && on primary "sudo pctl standby lease $LEASE" | tail -1
    on primary 'sudo pctl standby ship --force' | tail -2
    for _ in $(seq 1 60); do      # the warm timer builds the recovering engine within a minute or two
      st=$(on standby 'sudo pctl --json standby status' 2>/dev/null || true)
      python3 -I -c 'import json, sys; d = json.loads(sys.argv[1]); s = (d.get("standby") or {}).get("services") or {}
sys.exit(0 if (s.get("main") or {}).get("in_recovery") else 1)' "$st" 2>/dev/null && { echo "ready: main replaying on the standby"; exit 0; }
      sleep 10
    done
    echo "the standby's engine for main is not replaying after 10 minutes:" >&2; echo "$st" >&2; exit 1 ;;
  trial)
    SCEN=${1:?trial crash|partition|pause OUT}; OUT=${2:?trial SCENARIO OUT}; shift 2
    FENCE=none WARM=300 AFTER=0 FORCE='"--force", "--reason", "poc/dr.sh made the failure itself"'
    while [[ $# -gt 0 ]]; do case $1 in
      --fence) FENCE=$2; shift 2 ;; --warmup) WARM=$2; shift 2 ;; --promote-after) AFTER=$2; shift 2 ;;
      --no-force) FORCE=; shift ;; *) echo "unknown $1" >&2; exit 2 ;; esac; done
    case $SCEN in
      crash)     FAIL="[\"systemctl\", \"kill\", \"-s\", \"KILL\", \"paas-dr-primary-vm.service\"]"; RESUME=null; WATCH=30 ;;
      partition) FAIL="[\"$0\", \"hmp\", \"primary\", \"set_link n1 off\"]"; RESUME=null; WATCH=180 ;;
      pause)     FAIL="[\"$0\", \"hmp\", \"primary\", \"stop\"]"; WATCH=180
                 RESUME="{\"cmd\": [\"$0\", \"hmp\", \"primary\", \"cont\"], \"timeout\": 30}" ;;
      *) echo "SCENARIO: crash, partition or pause" >&2; exit 2 ;;
    esac
    ssh_() { printf '"ssh", "-F", "%s", "-o", "ConnectTimeout=3", "-o", "ServerAliveInterval=2", "-o", "ServerAliveCountMax=2", "poc"' "$BASE/$1/ssh/config"; }
    install -d -m 0700 "$BASE/trials"; CFG=$BASE/trials/$(basename "$OUT").json
    cat > "$CFG" <<EOF
{"name": "$(basename "$OUT")", "scenario": "$SCEN", "fence": "$FENCE", "mode": "token",
 "interval": 0.5, "warmup": $WARM, "promote_after": $AFTER, "timeout": 1800, "watch_old": $WATCH,
 "primary": {"write": {"cmd": [$(ssh_ primary), "sudo", "/usr/local/sbin/dr-write", "{token}"], "timeout": 5}},
 "standby": {"write": {"cmd": [$(ssh_ standby), "sudo", "/usr/local/sbin/dr-write", "{token}"], "timeout": 5},
             "read": {"cmd": [$(ssh_ standby), "sudo", "/usr/local/sbin/dr-read"], "timeout": 120},
             "serve": {"cmd": [$(ssh_ standby), "curl", "-fsS", "-m", "4", "-o", "/dev/null", "-H", "Host: hello.poc.test",
                               "http://127.0.0.1:8080/healthz"], "timeout": 6}},
 "hooks": {"before": {"cmd": [$(ssh_ standby), "sudo", "pctl", "--json", "standby", "status"], "timeout": 120},
           "fail": {"cmd": $FAIL, "timeout": 60},
           "promote": {"cmd": [$(ssh_ standby), "sudo", "pctl", "standby", "promote", "--confirm", "PROMOTE"${FORCE:+, $FORCE}],
                       "timeout": 1800},
           "resume": $RESUME},
 "targets": {"rpo_seconds": 150, "rto_seconds": 900}}
EOF
    python3 -I "$REPO/tools/dr/dr.py" run "$CFG" --out "$OUT"
    python3 -I "$REPO/tools/dr/dr.py" judge "$OUT" | tee "$OUT/verdict.json" ;;
  hmp)
    hmp "$1" "$2" ;;
  judge)
    python3 -I "$REPO/tools/dr/dr.py" judge "$@" ;;
  destroy)
    for r in primary standby; do ( role $r; "$REPO/poc/vm/destroy.sh" ) || true; done; rm -f "$LINK" ;;
  *) sed -n 2,16p "$0" >&2; exit 2 ;;
esac
