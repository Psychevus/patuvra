#!/usr/bin/env bash
# Remove the PoC VM and all its files from the host. Optionally remove QEMU tooling.
set -euo pipefail
D=${PAAS_POC_DIR:-/var/lib/paas-poc}
[[ $D == /var/lib/paas-* && $D != */ ]] || { echo "refusing to remove $D" >&2; exit 2; }
systemctl stop "${PAAS_POC_UNIT:-paas-poc-vm}" 2>/dev/null || true
nft delete table inet "${PAAS_POC_TABLE:-paas_buildvm}" 2>/dev/null || true
rm -rf "$D"
if [[ ${1:-} == --purge-tools ]]; then
  . "$(dirname "$0")/image.sh"; apt-get purge -y "${QEMU_PACKAGES[@]}" qemu-utils cloud-image-utils && apt-get autoremove -y
fi
echo "PoC VM removed"
