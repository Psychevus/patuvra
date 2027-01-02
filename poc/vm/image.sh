# shellcheck shell=bash disable=SC2034
# Sourced: the system and the processor of a test VM. Without emulation a guest has its host's processor, so an ARM64 host runs the gate for ARM64.
#   PAAS_POC_OS     ubuntu2404 (default) or debian12
#   IMG, BASE_URL   the cloud image and where it is
#   QEMU, QEMU_PACKAGES, QEMU_MACHINE, QEMU_FIRMWARE   what the VM is started with (pctl/machine.py has the same for the build VM)
#   guest_net PORT   QEMU's -netdev for the guest's one network card, SSH on 127.0.0.1:PORT
declare -F os_arch >/dev/null || . "$(dirname "${BASH_SOURCE[0]}")/../../host/os.sh"
PAAS_POC_ARCH=$(os_arch)
case $PAAS_POC_ARCH in
  amd64) QEMU=/usr/bin/qemu-system-x86_64 QEMU_PACKAGES=(qemu-system-x86) QEMU_MACHINE=q35 QEMU_FIRMWARE=() ;;
  arm64) QEMU=/usr/bin/qemu-system-aarch64 QEMU_PACKAGES=(qemu-system-arm qemu-efi-aarch64) QEMU_MACHINE=virt,gic-version=max
         QEMU_FIRMWARE=(-bios /usr/share/qemu-efi-aarch64/QEMU_EFI.fd) ;;
  *) echo "no test VM for the processor $PAAS_POC_ARCH" >&2; exit 2 ;;
esac
case ${PAAS_POC_OS:-ubuntu2404} in
  ubuntu2404) BASE_URL=https://cloud-images.ubuntu.com/releases/24.04/release IMG=ubuntu-24.04-server-cloudimg-$PAAS_POC_ARCH.img ;;
  debian12)   BASE_URL=https://cloud.debian.org/images/cloud/bookworm/latest IMG=debian-12-generic-$PAAS_POC_ARCH.qcow2 ;;
  *) echo "PAAS_POC_OS must be ubuntu2404 or debian12" >&2; exit 2 ;;
esac
# The same network on every host. Up to gate round 1 of 0.28.0 the guest got IPv6 where the host has it, asked for with `ipv6=on`: QEMU takes that alone for
# "and no IPv4", which is what SSH comes through (R15-121). And it is half an IPv6: QEMU carries no ping beyond the host, which the guest's doctor then names.
guest_net() { echo "user,id=n0,ipv4=on,ipv6=off,hostfwd=tcp:127.0.0.1:$1-:22"; }
