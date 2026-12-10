#!/usr/bin/env bash
# Keep the PoC/build VM away from the host's private side.
#
# QEMU's user-mode network (slirp) opens the guest's connections as sockets of the QEMU process on the host. Without
# this table the guest reaches everything the host reaches: services on the host's 127.0.0.1 (through 10.0.2.2), the
# host's own addresses, and every Docker network, internal ones included (Docker's isolation rules filter forwarded
# traffic, not the host's own). Build steps run third-party code (package install scripts), so that matters.
#
# The table matches only sockets of the VM's unit and drops their NEW connections to host-local addresses and private
# ranges. Replies on connections the host opened (ssh to 127.0.0.1:2222) pass. The guest keeps the internet (package
# mirrors, registries, public DNS).
#
#   poc/vm/isolate.sh                       load (again) for the running unit; run after every VM start
#   poc/vm/isolate.sh allow IP:PORT [MIN]   let the guest reach one private address for MIN minutes (default 60),
#                                           e.g. a data plane's gateway for a build that prerenders from it
#   poc/vm/isolate.sh status
#   poc/vm/isolate.sh remove                drop the table (poc/vm/destroy.sh)
#
# The rule holds the unit's cgroup id from load time: a restarted VM needs this script again (create.sh runs it).
set -euo pipefail
UNIT=${PAAS_POC_UNIT:-paas-poc-vm}.service
CG="system.slice/$UNIT"
T=${PAAS_POC_TABLE:-paas_buildvm}
case "${1:-apply}" in
  apply)
    [[ -d /sys/fs/cgroup/$CG ]] || { echo "$UNIT is not running" >&2; exit 1; }
    nft -f - <<EOF
table inet $T
delete table inet $T
table inet $T {
  set allow4 { type ipv4_addr . inet_service; flags timeout; }
  chain output {
    type filter hook output priority filter - 5; policy accept;
    socket cgroupv2 level 2 "$CG" jump vm
  }
  chain vm {
    ct state established,related accept
    ip daddr . tcp dport @allow4 accept
    fib daddr type local counter drop
    ip daddr { 10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16 } counter drop
    ip6 daddr { ::1, fc00::/7, fe80::/10 } counter drop
  }
}
EOF
    echo "isolated: $UNIT";;
  allow)
    [[ ${2:-} =~ ^([0-9]{1,3}(\.[0-9]{1,3}){3}):([0-9]{1,5})$ ]] || { echo "usage: $0 allow IP:PORT [MINUTES]" >&2; exit 2; }
    ip=${BASH_REMATCH[1]} port=${BASH_REMATCH[3]} m=${3:-60}
    [[ $m =~ ^[0-9]+$ ]] && (( m >= 1 && m <= 720 )) || { echo "MINUTES: 1-720" >&2; exit 2; }
    nft add element inet $T allow4 "{ $ip . $port timeout ${m}m }"
    echo "allowed $ip:$port for $m minutes";;
  status) nft list table inet $T;;
  remove) nft delete table inet $T 2>/dev/null || true; echo "removed";;
  *) echo "usage: $0 [apply | allow IP:PORT [MINUTES] | status | remove]" >&2; exit 2;;
esac
