#!/usr/bin/env bash
# Rehearsal of host/grub-refresh.sh on a byte-level replica of the production boot layout, inside the
# PoC VM (never on production): GPT, one Linux partition at sector 4096, GRUB's core image left at sector
# 2048 in unpartitioned space, no BIOS boot partition. The replica is booted with QEMU (SeaBIOS) before
# the procedure, after it, and after the rollback; GRUB prints a marker and powers off.
# Run in the VM as root: bash /opt/platform/tests/vm/grub-rehearsal.sh
set -uo pipefail
R=/opt/platform/host/grub-refresh.sh
LINUX=0FC63DAF-8483-4772-8E79-3D69D8477DE4; BIOS_BOOT=21686148-6449-6E6F-744E-656564454649
pass=0; fail=0
ok() { if eval "$2" >/dev/null 2>&1; then echo "PASS  $1"; pass=$((pass+1)); else echo "FAIL  $1"; fail=$((fail+1)); fi; }
no() { if eval "$2" >/dev/null 2>&1; then echo "FAIL  $1"; fail=$((fail+1)); else echo "PASS  $1"; pass=$((pass+1)); fi; }
command -v qemu-system-x86_64 >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq qemu-system-x86 >/dev/null
W=$(mktemp -d /var/tmp/grubreh.XXXXXX); IMG=$W/disk.img; M=$W/mnt; mkdir -p "$M"
LOOP=""
OTHER=""
cleanup() { mountpoint -q "$M" && umount "$M"; [[ -n $LOOP ]] && losetup -d "$LOOP" 2>/dev/null
            [[ -n $OTHER ]] && losetup -d "$OTHER" 2>/dev/null; rm -rf "$W"; }
trap cleanup EXIT
attach() { LOOP=$(losetup --show -fP "$IMG"); [[ $LOOP == /dev/loop* ]] || exit 1; udevadm settle; }
detach() { mountpoint -q "$M" && umount "$M"; sync; losetup -d "$LOOP"; LOOP=""; }
mnt() { mount "${LOOP}p1" "$M"; }
boots() { timeout 120 qemu-system-x86_64 -machine accel=tcg -m 256 -display none -no-reboot -nodefaults -serial stdio \
            -drive file="$IMG",format=raw,if=virtio </dev/null 2>&1 | tr -d '\r' | grep -q REPLICA-BOOT-OK; }
env_r() { GRUB_REHEARSAL=1 GRUB_DEVICE=$LOOP GRUB_BOOT_DIR=$M/boot "$@"; }

echo "--- build the replica (as the provider's image builder left it)"
truncate -s 512M "$IMG"
printf 'label: gpt\nstart=4096, type=%s, name="primary"\n' $LINUX | sfdisk -q "$IMG"
attach; mkfs.ext4 -q -L replica "${LOOP}p1"; mnt; mkdir -p "$M/boot/grub"
# the builder's way: a temporary BIOS boot partition, grub-install, then the entry removed again
printf 'start=2048, size=2048, type=%s\n' $BIOS_BOOT | sfdisk -q --append --no-reread --no-tell-kernel "$LOOP"
grub-install --target=i386-pc --boot-directory="$M/boot" "$LOOP" >/dev/null 2>&1
cat > "$M/boot/grub/grub.cfg" <<'CFG'
serial --unit=0 --speed=115200
terminal_input serial
terminal_output serial
echo "REPLICA-BOOT-OK"
halt
CFG
sfdisk -q --delete --no-reread --no-tell-kernel "$LOOP" 2
ok "replica: one partition at 4096, no BIOS boot partition" "[[ \$(sfdisk -J $LOOP | python3 -c 'import json,sys; p=json.load(sys.stdin)[\"partitiontable\"][\"partitions\"]; print(len(p), p[0][\"start\"])') == '1 4096' ]]"
ok "replica: boot code points to sector 2048" "[[ \$(od -An -t u8 -j 92 -N 8 $LOOP | tr -d ' ') == 2048 ]]"
cp "$M/boot/grub/grub.cfg" "$W/grub.cfg.marker"; detach
ok "replica boots (baseline)" "boots"

attach; mnt
echo "--- the problem, reproduced"
no "plain grub-install refuses on this layout" "grub-install --target=i386-pc --boot-directory=$M/boot $LOOP"
ok "check: reports the layout and the plan" "env_r $R check > $W/check.out && grep -q 'sectors 2048..4095 unpartitioned' $W/check.out"
echo "--- procedure"
FS0=$(blkid -o value -s UUID "${LOOP}p1"); sfdisk -d "$LOOP" | grep '^/' | sed "s#$LOOP#DISK#g" > "$W/p1.before"
BK=$W/backup
ok "backup" "env_r $R backup $BK && test -s $BK/head.bin && test -s $BK/tail.bin"
no "apply refuses without --approved" "env_r $R apply --console-ready --backup $BK"
no "apply refuses without --console-ready" "env_r $R apply --approved --backup $BK"
no "apply refuses a damaged backup" "cp -r $BK $W/bad && echo x >> $W/bad/head.bin && env_r $R apply --approved --console-ready --backup $W/bad"
no "  ...and changed nothing" "sfdisk -d $LOOP | grep -qi $BIOS_BOOT"
LOOP_BEFORE=$LOOP
ok "apply --approved --console-ready" "env_r $R apply --approved --console-ready --backup $BK"
ok "verify: boot code inside the new BIOS boot partition" "env_r $R verify"
# as on the mounted production disk: the kernel was never told about the new entry, GRUB read the GPT itself
ok "the kernel was not asked to re-read the disk (no ${LOOP}p2 node)" "[[ ! -e \${LOOP}p2 ]]"
ok "the filesystem partition is unchanged (start, size, UUID)" "sfdisk -d \$LOOP | grep '^/' | grep -vi $BIOS_BOOT | sed \"s#\$LOOP#DISK#g\" | diff - $W/p1.before && [[ \$(blkid -o value -s UUID \${LOOP}p1) == $FS0 ]]"
ok "apply again is a no-op (already has a BIOS boot partition)" "env_r $R apply --approved --console-ready --backup $BK"
cp "$W/grub.cfg.marker" "$M/boot/grub/grub.cfg"   # grub-install keeps grub.cfg; the marker config stays
detach
ok "filesystem is clean after apply (e2fsck -fn)" "attach && e2fsck -fn \${LOOP}p1 && detach"
ok "boots after apply" "boots"

echo "--- rollback, as from a rescue system: another device name, the root mounted elsewhere"
truncate -s 2M "$W/other.img"; printf 'label: gpt\n' | sfdisk -q "$W/other.img"
OTHER=$(losetup --show -f "$W/other.img")   # takes the old loop name
no "rollback refuses a backup taken from another disk" "GRUB_REHEARSAL=1 GRUB_DEVICE=$OTHER GRUB_BOOT_DIR=$W/none $R rollback $BK"
L0=$LOOP_BEFORE; attach; M=$W/rescue-mnt; mkdir -p "$M"; mnt
ok "the replica now has another device name ($L0 -> $LOOP)" "[[ $LOOP != $L0 ]]"
ok "rollback" "env_r $R rollback $BK"
ok "table identical to before" "diff <(sfdisk -d \$LOOP | sed \"s#\$LOOP#DISK#g\") $BK/table.sfdisk"
ok "boot code points to sector 2048 again" "[[ \$(od -An -t u8 -j 92 -N 8 $LOOP | tr -d ' ') == 2048 ]]"
detach
losetup -d "$OTHER"; OTHER=""
ok "boots after rollback" "boots"
echo "RESULT: $pass passed, $fail failed"
(( fail == 0 ))
