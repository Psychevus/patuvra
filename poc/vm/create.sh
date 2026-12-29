#!/usr/bin/env bash
# Create the isolated PoC VM on the host (nested KVM, user-mode networking). SSH is forwarded to
# 127.0.0.1:2222 only. The one host firewall change is poc/vm/isolate.sh: a table scoped to this VM's
# unit that keeps the guest off the host's private side (loopback services, Docker networks). Transient
# unit: it does not survive a host reboot. Remove everything with poc/vm/destroy.sh.
# A second, independent VM (poc/install-test.sh): PAAS_POC_DIR, PAAS_POC_UNIT, PAAS_POC_SSH_PORT, PAAS_POC_TABLE,
# PAAS_POC_MEM_MB, PAAS_POC_CPUS and PAAS_POC_IMAGES (a directory that already holds the verified cloud image).
# PAAS_POC_OS=ubuntu2404 (default) or debian12 picks the guest system. PAAS_POC_HOSTNAME names the guest (paas-poc);
# PAAS_POC_QEMU_EXTRA adds QEMU arguments (split on spaces), e.g. a second network device (poc/dr.sh's private link).
set -euo pipefail
D=${PAAS_POC_DIR:-/var/lib/paas-poc}
UNIT=${PAAS_POC_UNIT:-paas-poc-vm}
PORT=${PAAS_POC_SSH_PORT:-2222}
MEM=${PAAS_POC_MEM_MB:-4096}
CPUS=${PAAS_POC_CPUS:-4}
IMAGES=${PAAS_POC_IMAGES:-$D/images}
OS=${PAAS_POC_OS:-ubuntu2404}
case $OS in
  ubuntu2404) B=https://cloud-images.ubuntu.com/releases/24.04/release; IMG=ubuntu-24.04-server-cloudimg-amd64.img ;;
  debian12)   B=https://cloud.debian.org/images/cloud/bookworm/latest; IMG=debian-12-generic-amd64.qcow2 ;;
  *) echo "PAAS_POC_OS must be ubuntu2404 or debian12" >&2; exit 2 ;;
esac
[[ -e /dev/kvm ]] || { echo "/dev/kvm missing (nested virtualization unavailable)" >&2; exit 1; }
command -v qemu-system-x86_64 >/dev/null || apt-get install -y --no-install-recommends qemu-system-x86 qemu-utils cloud-image-utils
install -d -m 0700 "$D" "$D/vm" "$D/ssh"
[[ -d $IMAGES ]] || install -d -m 0700 "$IMAGES"
cd "$IMAGES"
if [[ ! -f $IMG && $OS == ubuntu2404 ]]; then
  curl -fsSLO "$B/SHA256SUMS"; curl -fsSLO "$B/SHA256SUMS.gpg"; curl -fsSLO "$B/$IMG"
  gpgv --keyring /usr/share/keyrings/ubuntu-cloudimage-keyring.gpg SHA256SUMS.gpg SHA256SUMS
  grep " \*\?$IMG\$" SHA256SUMS | sha256sum -c -
elif [[ ! -f $IMG ]]; then
  # Debian publishes no signature for its current cloud images, only checksums over HTTPS (cloud.debian.org,
  # DNSSEC-signed): both files come over HTTPS only, and the digest that was used is kept beside the image.
  curl -fsSL --proto =https -o SHA512SUMS.debian12 "$B/SHA512SUMS"; curl -fsSL --proto =https -o "$IMG.part" "$B/$IMG"
  want=$(awk -v f="$IMG" '$2 == f || $2 == "*" f { print $1 }' SHA512SUMS.debian12)
  [[ -n $want && $(sha512sum "$IMG.part" | cut -d' ' -f1) == "$want" ]] || { rm -f "$IMG.part"; echo "$IMG does not match SHA512SUMS" >&2; exit 1; }
  mv "$IMG.part" "$IMG"; echo "$want  $IMG" > "$IMG.sha512"
fi
[[ -f $D/ssh/poc_ed25519 ]] || ssh-keygen -q -t ed25519 -N '' -C paas-poc-ephemeral -f "$D/ssh/poc_ed25519"
[[ -f $D/vm/disk.qcow2 ]] || qemu-img create -q -f qcow2 -F qcow2 -b "$IMAGES/$IMG" "$D/vm/disk.qcow2" 40G      # sparse: a server for a second installation beside what the first one left
cat > "$D/vm/user-data" <<EOF
#cloud-config
hostname: ${PAAS_POC_HOSTNAME:-paas-poc}
users:
  - name: poc
    groups: [sudo]
    sudo: "ALL=(ALL) NOPASSWD:ALL"
    shell: /bin/bash
    lock_passwd: true
    ssh_authorized_keys: ["$(cat "$D/ssh/poc_ed25519.pub")"]
ssh_pwauth: false
package_update: false
growpart: {mode: auto, devices: ['/']}
EOF
printf 'instance-id: paas-poc-001\nlocal-hostname: %s\n' "${PAAS_POC_HOSTNAME:-paas-poc}" > "$D/vm/meta-data"
cloud-localds "$D/vm/seed.iso" "$D/vm/user-data" "$D/vm/meta-data"
systemctl is-active -q "$UNIT" && { echo "already running"; exit 0; }
# PAAS_POC_DISK_BUS=ide boots the disk the way the production VPS sees it today (i440fx + PIIX IDE,
# "QEMU HARDDISK" on /dev/sda); the default is virtio-blk (/dev/vda). Used by poc/virtio-rehearsal.sh.
read -ra EXTRA_ARGS <<< "${PAAS_POC_QEMU_EXTRA:-}"
BUS=${PAAS_POC_DISK_BUS:-virtio}; MACHINE=${PAAS_POC_MACHINE:-$([[ $BUS == ide ]] && echo pc || echo q35)}
# QEMU offers the guest IPv6 whether this host has any or not. A guest with an address that leads nowhere is a broken server,
# which is what its doctor then says.
V6=on; ip -6 route get 2606:4700:4700::1111 >/dev/null 2>&1 || V6=off
systemd-run --unit="$UNIT" --description="PaaS PoC test VM (transient)" -p MemoryMax=$((MEM + 1024))M -p CPUWeight=50 \
  /usr/bin/qemu-system-x86_64 -name "$UNIT" -machine "$MACHINE,accel=kvm" -cpu host -smp "$CPUS" -m "$MEM" \
  -drive "file=$D/vm/disk.qcow2,if=$BUS,cache=none,aio=native" \
  -drive "file=$D/vm/seed.iso,if=virtio,format=raw,readonly=on" \
  -netdev user,id=n0,ipv6=$V6,hostfwd=tcp:127.0.0.1:$PORT-:22 -device virtio-net-pci,netdev=n0 \
  -display none -serial "file:$D/vm/console.log" -monitor "unix:$D/vm/monitor.sock,server,nowait" "${EXTRA_ARGS[@]}"
PAAS_POC_UNIT=$UNIT "$(dirname "$0")/isolate.sh"
