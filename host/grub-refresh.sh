#!/usr/bin/env bash
# Supervised GRUB refresh for a BIOS machine whose GPT disk has no BIOS boot partition and whose GRUB
# core image sits in unpartitioned space before the first partition (a common provider image layout).
# Runbook: docs/runbooks/grub-boot.md. Rehearsed by tests/vm/grub-rehearsal.sh on a byte-level replica.
#
#   check                              facts and the exact plan; changes nothing
#   backup [DIR]                       saves sectors 0..4095 (MBR, primary GPT, core image), the backup GPT,
#                                      /boot/grub and GRUB's debconf answers (default /root/backups/grub-STAMP)
#   apply --approved --console-ready [--backup DIR]
#                                      OWNER APPROVAL ONLY, with the provider's console (VNC) open:
#                                      1. marks sectors 2048..4095 as a BIOS boot partition (table entry only,
#                                         the kernel is not asked to re-read the mounted disk)
#                                      2. sets grub-pc/install_devices to the disk, so updates reach it again
#                                      3. grub-install --target=i386-pc DISK (core image into that partition)
#                                      4. update-grub, then verify
#   verify                             the boot code points into the BIOS boot partition and /boot/grub
#                                      matches the installed package (run before rebooting)
#   rollback DIR                       writes back exactly what backup saved (also usable from rescue mode)
#
# Nothing here touches sectors >= 4096 (the filesystem starts there); every write is preceded by a backup.
# From the provider's rescue system: mount the installed root (e.g. /mnt) and set GRUB_DEVICE=/dev/sdX
# GRUB_TARGET_ROOT=/mnt; debconf is then changed inside that root, never the rescue system's.
# A backup is matched to its disk by the GPT disk identifier, so a different device name is fine.
# Rehearsal-only: GRUB_REHEARSAL=1 (loop device, no debconf), GRUB_BOOT_DIR.
set -euo pipefail
export LC_ALL=C.UTF-8 PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"; unset LANGUAGE CDPATH; umask 022      # the same for whoever calls (host/os.sh)
for v in ${!DOCKER_@} ${!COMPOSE_@}; do [[ $v == DOCKER_CONFIG ]] || unset "$v"; done; export DOCKER_CONTEXT=default
BIOS_BOOT=21686148-6449-6E6F-744E-656564454649
HERE=$(cd "$(dirname "$0")" && pwd)
die() { echo "error: $*" >&2; exit 1; }
say() { echo "==> $*"; }
[[ $EUID -eq 0 ]] || die "run as root"

root_disk() { local src; src=$(findmnt -no SOURCE /); echo "/dev/$(lsblk -no PKNAME "$src" | head -1)"; }
DEV=${GRUB_DEVICE:-$(root_disk)}
ROOT=${GRUB_TARGET_ROOT:-/}
BOOT=${GRUB_BOOT_DIR:-${ROOT%/}/boot}
REH=${GRUB_REHEARSAL:-0}
[[ -b $DEV ]] || die "$DEV is not a block device"
[[ $REH == 1 && $DEV != /dev/loop* ]] && die "rehearsal mode only works on a loop device"
[[ $REH != 1 && $DEV == /dev/loop* ]] && die "loop devices are for the rehearsal (GRUB_REHEARSAL=1)"

in_root() { if [[ $ROOT == / ]]; then "$@"; else chroot "$ROOT" "$@"; fi; }
disk_id() { sfdisk --disk-id "$DEV"; }
core_lba() { od -An -t u8 -j 92 -N 8 "$DEV" | tr -d ' '; }
table() { sfdisk -d "$DEV" | sed "s#$DEV#DISK#g"; }      # device-independent (rescue systems name disks differently)
mbr_has_grub() { head -c 512 "$DEV" | grep -aq GRUB; }
parts() { sfdisk -J "$DEV" | python3 -c 'import json,sys; t=json.load(sys.stdin)["partitiontable"]
print(t["label"]); [print(p["node"], p["start"], p["size"], p["type"]) for p in t.get("partitions", [])]'; }

preflight() {  # every condition the plan relies on; prints the facts
  [[ $REH == 1 || ! -d /sys/firmware/efi ]] || die "this machine boots with UEFI: this procedure is for BIOS only"
  local out label; out=$(parts); label=$(head -1 <<<"$out")
  [[ $label == gpt ]] || die "partition table is $label, not gpt: not this procedure"
  grep -qi " $BIOS_BOOT\$" <<<"$out" && { say "a BIOS boot partition already exists: nothing to add"; return 2; }
  mbr_has_grub || die "the MBR holds no GRUB boot code: not this procedure"
  local lba; lba=$(core_lba)
  [[ $lba == 2048 ]] || die "boot code points to sector $lba, not 2048: not the layout this procedure was rehearsed on"
  local node start size type
  while read -r node start size type; do
    (( start + size <= 2048 || start >= 4096 )) || die "$node overlaps sectors 2048..4095"
  done < <(tail -n +2 <<<"$out")
  say "disk $DEV: GPT, no BIOS boot partition, GRUB core image at sector 2048, sectors 2048..4095 unpartitioned"
  return 0
}

cmd_check() {
  local rc=0; preflight || rc=$?
  PYTHONPATH="$HERE/../pctl" python3 -c "import bootpath,json,sys; f=bootpath.facts(sys.argv[1]); \
print(json.dumps({k: f.get(k) for k in ('firmware','table','core_lba','core_location','grub_pc_package','install_devices','boot_modules_match_package','boot_modules_date')}))" "$DEV" || true
  (( rc == 2 )) && return 0
  cat <<EOF
plan (apply, only with the owner's approval and the provider's console open):
  1. sfdisk --append: partition type BIOS boot at sectors 2048..4095 (table entry only; no data written)
  2. debconf: grub-pc/install_devices = $DEV
  3. grub-install --target=i386-pc $DEV     (writes the MBR boot code and the core image into that partition)
  4. update-grub; $0 verify
  5. reboot while watching the console; expected: GRUB menu, then the kernel within ~15 s
rollback: $0 rollback DIR  (from the running system or the provider's rescue mode)
EOF
}

cmd_backup() {
  local dir=${1:-/root/backups/grub-$(date -u +%Y%m%dT%H%M%SZ)} total
  mkdir -p "$dir"; chmod 700 "$dir"
  total=$(blockdev --getsz "$DEV")
  dd if="$DEV" of="$dir/head.bin" bs=512 count=4096 status=none
  dd if="$DEV" of="$dir/tail.bin" bs=512 skip=$((total - 33)) count=33 status=none
  table > "$dir/table.sfdisk"
  tar -C "$BOOT" -czf "$dir/boot-grub.tgz" grub
  [[ $REH == 1 ]] || in_root debconf-show grub-pc > "$dir/debconf.txt" 2>/dev/null || true
  printf 'device=%s\ndisk_id=%s\nsectors=%s\ncore_lba=%s\ntaken=%s\n' "$DEV" "$(disk_id)" "$total" "$(core_lba)" \
    "$(date -u +%FT%TZ)" > "$dir/meta"
  (cd "$dir" && sha256sum head.bin tail.bin table.sfdisk boot-grub.tgz meta > SHA256SUMS)
  say "backup: $dir ($(du -sh "$dir" | cut -f1)); copy it off the server before applying"
  echo "$dir"
}

backup_ok() {  # DIR belongs to this disk and is intact
  local dir=$1
  [[ -f $dir/SHA256SUMS ]] || die "$dir: no SHA256SUMS"
  (cd "$dir" && sha256sum -c --quiet SHA256SUMS) || die "$dir: checksum mismatch"
  grep -qx "disk_id=$(disk_id)" "$dir/meta" || die "$dir was taken from another disk (GPT disk identifier differs)"
  grep -qx "sectors=$(blockdev --getsz "$DEV")" "$dir/meta" || die "$dir: disk size changed since the backup"
}

cmd_verify() {
  local out; out=$(parts)
  grep -qi " $BIOS_BOOT\$" <<<"$out" || die "no BIOS boot partition"
  local s n; read -r s n < <(awk -v t="$BIOS_BOOT" 'toupper($4)==t {print $2, $3}' <<<"$out")
  local lba; lba=$(core_lba)
  (( lba >= s && lba < s + n )) || die "boot code points to sector $lba, outside the BIOS boot partition ($s..$((s + n - 1)))"
  cmp -s "$BOOT/grub/i386-pc/normal.mod" "${ROOT%/}/usr/lib/grub/i386-pc/normal.mod" || die "$BOOT/grub modules differ from the installed package"
  [[ $REH == 1 ]] || in_root grub-probe -t fs /boot/grub >/dev/null || die "grub-probe cannot read $BOOT/grub"
  say "verified: boot code -> sector $lba inside the BIOS boot partition; modules match grub-pc $(in_root dpkg-query -W -f='${Version}' grub-pc 2>/dev/null)"
}

cmd_apply() {
  local approved="" console="" bdir="" a
  while (( $# )); do case $1 in
    --approved) approved=1 ;; --console-ready) console=1 ;;
    --backup) bdir=${2:?}; shift ;; *) die "unknown option $1" ;; esac; shift; done
  [[ -n $approved ]] || die "apply changes the boot path: only with the owner's approval (--approved)"
  [[ -n $console ]] || die "open the provider's console (VNC) first, then add --console-ready"
  [[ $ROOT == / ]] || die "apply runs on the booted system only; from a rescue system, use rollback"
  local rc=0; preflight || rc=$?
  (( rc == 2 )) && { cmd_verify; return 0; }
  [[ -n $bdir ]] || bdir=$(cmd_backup | tail -1)
  backup_ok "$bdir"
  say "1/4 BIOS boot partition at 2048..4095 (table only)"
  printf 'start=2048, size=2048, type=%s, name="bios_grub"\n' "$BIOS_BOOT" \
    | sfdisk --append --no-reread --no-tell-kernel --wipe never --wipe-partitions never -q "$DEV"
  if [[ $REH != 1 ]]; then
    say "2/4 grub-pc/install_devices = $DEV"
    printf 'grub-pc grub-pc/install_devices multiselect %s\ngrub-pc grub-pc/install_devices_empty boolean false\n' "$DEV" \
      | in_root debconf-set-selections
  fi
  say "3/4 grub-install"
  grub-install --target=i386-pc --boot-directory="$BOOT" "$DEV"
  if [[ $REH != 1 ]]; then say "4/4 update-grub"; in_root update-grub; fi
  cmd_verify
  say "done. Reboot only while watching the console; rollback: $0 rollback $bdir"
}

cmd_rollback() {
  local dir=${1:?usage: $0 rollback DIR} total
  backup_ok "$dir"; total=$(blockdev --getsz "$DEV")
  dd if="$dir/head.bin" of="$DEV" bs=512 count=4096 conv=notrunc,fsync status=none
  dd if="$dir/tail.bin" of="$DEV" bs=512 seek=$((total - 33)) count=33 conv=notrunc,fsync status=none
  rm -rf "$BOOT/grub/i386-pc"; tar -C "$BOOT" -xzf "$dir/boot-grub.tgz"
  if [[ $REH != 1 ]]; then
    printf 'grub-pc grub-pc/install_devices multiselect \ngrub-pc grub-pc/install_devices_empty boolean true\n' \
      | in_root debconf-set-selections
  fi
  diff -q <(table) "$dir/table.sfdisk" >/dev/null || die "partition table differs from the backup after rollback"
  [[ $(core_lba) == $(sed -n 's/^core_lba=//p' "$dir/meta") ]] || die "boot code pointer differs from the backup"
  say "rolled back: sectors 0..4095, backup GPT, $BOOT/grub and debconf are as backed up"
}

case ${1:-} in
  check)    cmd_check ;;
  backup)   cmd_backup "${2:-}" >/dev/null; ;;
  apply)    shift; cmd_apply "$@" ;;
  verify)   cmd_verify ;;
  rollback) cmd_rollback "${2:-}" ;;
  *) sed -n '2,26p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
