#!/usr/bin/env bash
# Rehearse the provider-side disk-bus migration (emulated IDE -> virtio-blk) and its rollback in the
# PoC VM, with the platform running real (synthetic) workloads and automation on.
#   poc/virtio-rehearsal.sh       # root on the host; recreates the PoC VM disk
# 1. fresh VM on i440fx + PIIX IDE (like production) -> bootstrap, seed, timers + console on, deploy
# 2. host/virtio-check.sh pre  (must be READY)
# 3. clean shutdown -> boot the SAME disk on virtio-blk -> host/virtio-check.sh post, traffic, doctor
# 4. rollback: clean shutdown -> boot on IDE again -> check again
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
REPO_DIR=$(cd "$(dirname "$0")/.." && pwd)
D=/var/lib/paas-poc; S="ssh -F $D/ssh/config -o ConnectTimeout=5 poc"
boot() { PAAS_POC_DISK_BUS=$1 "$REPO_DIR/poc/vm/create.sh" >/dev/null; for _ in $(seq 1 90); do $S true 2>/dev/null && break; sleep 2; done
         $S 'for i in $(seq 1 90); do systemctl is-active -q paas-boot.service docker 2>/dev/null && break; sleep 2; done; true'; }
halt() { $S 'sudo systemctl poweroff' 2>/dev/null || true; for _ in $(seq 1 60); do systemctl is-active -q paas-poc-vm || break; sleep 1; done
         systemctl stop paas-poc-vm 2>/dev/null || true; }
probe() { $S 'printf "bus=%s model=%s " "$(lsblk -dno NAME $(findmnt -no SOURCE / | sed "s/[0-9]*$//"))" "$(lsblk -dno MODEL $(findmnt -no SOURCE / | sed "s/[0-9]*$//") | xargs)";
              sudo pctl status | sed -n 2p | tr -s " "; c=0; for i in $(seq 1 50); do curl -s -o /dev/null -w "%{http_code}\n" -H "Host: hello.poc.test" http://127.0.0.1:8080/ ; done | grep -c 200 | xargs printf "  requests_200=%s/50\n";
              sudo pctl status | grep -c healthy | xargs printf "  lines with a healthy app: %s\n"; sudo pctl drift >/dev/null && echo "  drift: none" || echo "  DRIFT"'; }
T0=$(date +%s)
echo "== 1. fresh VM on emulated IDE"
systemctl stop paas-poc-vm 2>/dev/null || true; rm -f "$D/vm/disk.qcow2" "$D/ssh/known_hosts"
boot ide; $S 'cloud-init status --wait >/dev/null 2>&1 || true'
"$REPO_DIR/poc/sync.sh" >/dev/null
$S 'cd /opt/platform && sudo PAAS_MODE=poc PAAS_MANAGE_UFW=1 PAAS_ENABLE_TIMERS=1 PAAS_ENABLE_CONSOLE=1 host/bootstrap.sh | tail -1; sudo bash poc/seed.sh | tail -1; sudo pctl reconcile >/dev/null; sudo apt-get -qq install -y fio >/dev/null 2>&1 || true'
probe
echo "== 2. preflight"
$S 'sudo /opt/platform/host/virtio-check.sh pre'
echo "== 3. switch to virtio-blk"
halt; boot virtio; probe
$S 'sudo /opt/platform/host/virtio-check.sh post' || echo "(expected on a VM whose grub-pc points at the IDE disk id)"
echo "== 3b. documented post-migration fix: point grub-pc at the virtio disk, re-check"
$S 'echo "grub-pc grub-pc/install_devices multiselect /dev/vda" | sudo debconf-set-selections && sudo DEBIAN_FRONTEND=noninteractive dpkg-reconfigure -f noninteractive grub-pc >/dev/null 2>&1; sudo /opt/platform/host/virtio-check.sh post' | grep -E 'grub|result|disk\]'
echo "== 3c. reboot on virtio after the fix (GRUB was reinstalled to the virtio disk)"
halt; boot virtio; probe
echo "== 4. rollback to IDE"
halt; boot ide; probe
$S 'sudo /opt/platform/host/virtio-check.sh post' | grep -E 'root filesystem|result' || true
halt
echo "rehearsal finished in $(( $(date +%s) - T0 )) s"
