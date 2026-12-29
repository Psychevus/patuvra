#!/usr/bin/env bash
# Disk-bus migration check (emulated IDE -> virtio-blk), read-only. Root, on the host.
#   host/virtio-check.sh pre     before the provider switches the bus: is the system bus-independent?
#   host/virtio-check.sh post    after the switch: did everything come back, and how fast is the disk now?
# Exit 0 = ready / healthy, 1 = a blocking problem (printed as FAIL). WARN lines are advisory.
set -uo pipefail
export LC_ALL=C.UTF-8 PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"; unset LANGUAGE CDPATH; umask 022      # the same for whoever calls (host/os.sh)
for v in ${!DOCKER_@} ${!COMPOSE_@}; do [[ $v == DOCKER_CONFIG ]] || unset "$v"; done; export DOCKER_CONTEXT=default
mode=${1:-pre}; fails=0
ok()   { printf '  ok    %s\n' "$*"; }
warn() { printf '  WARN  %s\n' "$*"; }
fail() { printf '  FAIL  %s\n' "$*"; fails=$((fails + 1)); }
json() { python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1], {"d": d}))' "$1"; }     # a fresh Debian has no jq
root_src=$(findmnt -no SOURCE /); root_dev=/dev/$(lsblk -no PKNAME "$root_src" 2>/dev/null | head -1)
echo "Disk-bus check ($mode) - $(date -u +%FT%TZ)"
echo "  root filesystem $root_src on $root_dev ($(lsblk -dno MODEL,TRAN "$root_dev" 2>/dev/null | xargs), driver $(basename "$(readlink -f /sys/block/${root_dev#/dev/}/device/driver 2>/dev/null)" 2>/dev/null))"

echo "[boot path]"
active=$(grep -vE '^\s*#|^\s*$' /etc/fstab)
if grep -qE '^\s*/dev/(sd|hd|vd)[a-z]' <<<"$active"; then fail "fstab mounts by device name: $(grep -E '^\s*/dev/(sd|hd|vd)' <<<"$active" | awk '{print $1" -> "$2}' | xargs)"
else ok "fstab mounts by LABEL/UUID/path only"; fi
grep -qE 'root=(UUID|LABEL|PARTUUID)=' /proc/cmdline && ok "kernel finds root by $(grep -oE 'root=[A-Z]+' /proc/cmdline | cut -d= -f2)" \
  || fail "kernel root= is a device name: $(grep -oE 'root=[^ ]+' /proc/cmdline)"
grep -qE 'root=(UUID|LABEL|PARTUUID)=' /boot/grub/grub.cfg 2>/dev/null && ok "grub.cfg uses root=UUID/LABEL" || warn "grub.cfg root= not UUID/LABEL (check before rebooting)"
cfg=/boot/config-$(uname -r)
if grep -q '^CONFIG_VIRTIO_BLK=y' "$cfg"; then ok "virtio_blk built into the running kernel"
elif [[ $(lsinitramfs "/boot/initrd.img-$(uname -r)" 2>/dev/null) == *virtio_blk* ]]; then ok "virtio_blk in the initramfs"
else fail "virtio_blk neither built in nor in the initramfs"; fi
for k in /boot/config-*; do v=${k#/boot/config-}; grep -q '^CONFIG_VIRTIO_BLK=y' "$k" || warn "kernel $v: virtio_blk not built in"; done
if [[ -d /sys/firmware/efi ]]; then ok "UEFI boot (no MBR device to update)"
else
  dev=$(debconf-show grub-pc 2>/dev/null | sed -n 's/^\* grub-pc\/install_devices: //p')
  if [[ -z $dev ]]; then warn "grub-pc install device is empty: MBR GRUB is never refreshed on upgrades (works today; set it to the virtio disk after the move)"
  elif [[ $dev == *ata-* || $dev == /dev/sd* ]]; then
    if [[ $mode == pre ]]; then warn "grub-pc install device is $dev: it disappears after the move -> run 'dpkg-reconfigure grub-pc' afterwards"
    else fail "grub-pc install device $dev no longer exists (the next grub-pc update would fail). Fix: echo 'grub-pc grub-pc/install_devices multiselect $root_dev' | debconf-set-selections && dpkg-reconfigure -f noninteractive grub-pc"; fi
  else ok "grub-pc install device: $dev"; fi
fi
refs=$(grep -rlsE '^[^#]*/dev/(sd|hd)[a-z]' /etc 2>/dev/null | grep -v '/\.git/' | xargs)
[[ -z $refs ]] && ok "no active /dev/sdX or /dev/hdX references in /etc" || warn "active /dev/sdX references: $refs"

echo "[network]"
nic=$(ls /sys/class/net | grep -E '^(eth|en)' | head -1)
ok "$nic driver $(basename "$(readlink -f /sys/class/net/$nic/device/driver)") (the disk bus change does not touch it)"
grep -q 'net.ifnames=0' /proc/cmdline && ok "net.ifnames=0: interface name stays $nic" || warn "predictable NIC names in use: a PCI slot change could rename $nic"

echo "[platform]"
systemctl is-enabled -q paas-boot.service && ok "paas-boot.service restores the platform at boot" || warn "paas-boot.service not enabled"
dr=$(docker info -f '{{.LiveRestoreEnabled}} {{.Driver}}' 2>/dev/null); ok "docker live-restore/driver: $dr"
if [[ $mode == post ]]; then
  timeout 180 systemctl is-system-running --wait >/dev/null 2>&1 || true
  [[ ${root_dev} == /dev/vd* ]] && ok "root disk is now virtio ($root_dev)" || fail "root disk is still $root_dev"
  swapon --show=NAME --noheadings | grep -q . && ok "swap active: $(swapon --show=NAME --noheadings | xargs)" || warn "no swap active"
  systemctl is-system-running --quiet && ok "systemd: running" || warn "systemd: $(systemctl is-system-running) ($(systemctl --failed --no-legend | awk '{print $2}' | xargs))"
  dmesg --level=err,crit,alert,emerg 2>/dev/null | grep -iE 'blk|virtio|ata|ext4|I/O' | head -3 | while read -r l; do warn "dmesg: $l"; done
  pctl drift >/dev/null 2>&1 && ok "pctl drift: clean" || fail "pctl drift reports issues"
  n=$(pctl --json status 2>/dev/null | json 'sum(c.get("health") == "healthy" for a in d["apps"] for c in a["containers"])'); ok "healthy app containers: $n"
  pctl status 2>/dev/null | sed -n 2p | sed 's/^/  info  /'
fi
if command -v fio >/dev/null; then
  f=/var/tmp/.virtio-check.fio
  r=$(fio --name=r --filename=$f --size=256M --rw=randread --bs=4k --iodepth=32 --ioengine=libaio --direct=1 --runtime=10 --time_based --output-format=json 2>/dev/null | json 'int(d["jobs"][0]["read"]["iops"])')
  s=$(fio --name=s --filename=$f --size=256M --rw=randwrite --bs=4k --iodepth=1 --ioengine=libaio --direct=1 --fsync=1 --runtime=10 --time_based --output-format=json 2>/dev/null | json 'round(d["jobs"][0]["sync"]["lat_ns"]["mean"] / 1e6, 2)')
  rm -f "$f"; echo "[disk] 4k random read QD32: ${r} IOPS   fsync latency: ${s} ms   (IDE baseline on this host: ~7300 IOPS, ~3.1 ms)"
else echo "[disk] fio not installed: skipping the benchmark"; fi
echo "result: $([[ $fails == 0 ]] && echo "READY/HEALTHY" || echo "$fails blocking problem(s)")"
exit $((fails > 0))
