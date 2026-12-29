# Runbook: the bootloader that updates never reach (BIOS + GPT, no BIOS boot partition)

`pctl doctor` says "Bootloader: boots, but updates do not reach it". This page is for that finding and for nothing else.
The tool is `/usr/local/lib/patuvra/current/host/grub-refresh.sh` (root), and `tests/vm/grub-rehearsal.sh` rehearses it on
a byte-level replica of such a disk: booted before the change, after it, and after going back.

## What the finding means
Some providers build their images this way. The server has all of it, or `check` (below) refuses:

| Fact | Value |
|---|---|
| Firmware | BIOS (no `/sys/firmware/efi`) |
| Disk | `/dev/vda`, GPT, one partition (`vda1`, ext4) starting at sector 4096 |
| GRUB boot code | in the MBR; it loads GRUB's core image from sector 2048 |
| Sectors 34..4095 | **not in any partition**. `sfdisk -F` and `parted print free` list them as free space |
| `grub-pc/install_devices` | empty, so package updates never run `grub-install` |
| `/boot/grub/i386-pc` | from the day the image was built, older than the installed package `grub-pc` |

The provider's image builder installed GRUB once through a temporary BIOS boot partition and then
removed the partition entry. The core image stayed at sector 2048. That is why a plain
`grub-install /dev/vda` refuses ("this GPT partition label contains no BIOS Boot Partition"), and
why the image clears `install_devices`.

## What follows from it
* **It boots.** The core image and the modules in `/boot/grub` come from the same build, so they are
  consistent. `update-grub` only rewrites `grub.cfg` and is safe. Kernel updates are unaffected.
* **GRUB itself is frozen** at the image build. With BIOS boot and no Secure Boot this is a moderate
  concern, not an emergency.
* **The core image lives in space that tools call free.** A partitioning tool asked for "the first free
  space" may start a new partition at sector 2048. Formatting it would erase the core image, and the
  machine would not boot again. Nothing does that by itself. It is a trap for a
  future change by hand, which is why the doctor names it.
* Running `grub-install --force` would embed using blocklists. That is fragile; do not do it.

## Choice
1. **Leave it** (default). It boots, `pctl doctor` keeps one low-severity finding, and nobody creates
   partitions on this disk by hand.
2. **Correct it** in a planned window with the KVM console (provider control panel) open. Takes about 10 minutes plus one
   supervised reboot. A natural moment is the next reboot that is needed anyway, for a kernel update.

## Correction
What changes: one GPT entry is added over sectors 2048..4095, which already hold the core image, so
no data is written into the filesystem. `install_devices` is set to `/dev/vda`. `grub-install` writes
a current core image into that partition and refreshes `/boot/grub`. Nothing touches sector 4096 or
beyond. The kernel is not asked to re-read the mounted disk: GRUB reads the GPT itself (the rehearsal
asserts this).

1. Open the server's console (KVM, VNC) in the provider's control panel. Log in as root with the password to
   prove the console works. Keep it open.
2. Read-only check:
   ```bash
   sudo /usr/local/lib/patuvra/current/host/grub-refresh.sh check
   ```
   Expected: the table above and the plan. Any `error:` means stop; the layout is not the rehearsed one.
3. Backup, then copy it off the server:
   ```bash
   sudo /usr/local/lib/patuvra/current/host/grub-refresh.sh backup /root/backups/grub-pre
   scp -r root@<server>:/root/backups/grub-pre ./      # on your computer
   ```
   The backup holds sectors 0..4095, the backup GPT (last 33 sectors), the partition table, `/boot/grub`,
   GRUB's debconf answers and SHA-256 sums. It is matched to the disk by its GPT disk identifier.
4. Apply:
   ```bash
   sudo /usr/local/lib/patuvra/current/host/grub-refresh.sh apply --approved --console-ready --backup /root/backups/grub-pre
   ```
   It ends with `verified: boot code -> sector 2048 inside the BIOS boot partition; modules match
   grub-pc 2.12-…`. If it does not, run the rollback in step 6 now, before any reboot.
5. Reboot while watching the console:
   ```bash
   systemctl reboot
   ```
   Expected on the console: the GRUB menu (or a brief pause), then the kernel within about 15 s, then a
   login prompt. Then confirm `ssh` works and that `pctl doctor` no longer shows the bootloader finding.
6. Rollback, if anything looks wrong before the reboot:
   ```bash
   sudo /usr/local/lib/patuvra/current/host/grub-refresh.sh rollback /root/backups/grub-pre
   ```
   It restores sectors 0..4095, the backup GPT, `/boot/grub` and the debconf answers, then checks the
   table and the boot pointer against the backup.

## If it does not boot
1. On the console, `grub rescue>` or a hang after "Booting from Hard Disk" means the boot code is
   damaged. Restart the server into the provider's **rescue mode** from the control panel; it gives you a login for that system.
2. In the rescue system:
   ```bash
   lsblk                                 # the VPS disk, often /dev/sdb or /dev/vdb in rescue
   mount /dev/sdb1 /mnt                  # the installed root
   GRUB_DEVICE=/dev/sdb GRUB_TARGET_ROOT=/mnt \
     /mnt/usr/local/lib/patuvra/current/host/grub-refresh.sh rollback /mnt/root/backups/grub-pre
   umount /mnt
   ```
   The backup is matched by GPT disk identifier, so the different device name does not matter. Debconf
   is restored inside `/mnt`, not in the rescue system. The rehearsal proves this path under a changed
   device name.
3. Leave rescue mode in the control panel and reboot. The machine is back to the image's GRUB.

## Not this procedure
`check` refuses, and you must not improvise, when: the machine boots with UEFI; the disk is not GPT;
there is already a BIOS boot partition (`verify` only); the boot code points somewhere other than
sector 2048; or any partition overlaps 2048..4095.
