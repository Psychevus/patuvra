"""Can this machine boot? Facts about the boot path, read without changing anything.

A provider's image often installs GRUB once and leaves the package unable to refresh it: on BIOS with a
GPT disk and no BIOS boot partition, `grub-install` refuses to embed, so images clear
grub-pc/install_devices and updates stop reaching the boot code. The machine keeps booting the image's
GRUB (core image and /boot/grub modules from the same build, so they match), while the package moves on.
This module says which situation the host is in; host/grub-refresh.sh is the supervised correction.

Stdlib only. Root is needed to read the disk; without it the facts say so.
"""
from __future__ import annotations

import json
import os
import struct
import subprocess
import time
import safefs  # noqa: E402 - pctl's own module: reads below the broker's trees
from product import host_script  # noqa: E402

BIOS_BOOT = "21686148-6449-6E6F-744E-656564454649"
ESP = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B"


def _run(cmd: list[str]) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""


def core_location(table: dict, mbr_grub: bool, core_lba: int | None) -> str:
    """Where boot.img points GRUB's core image: a BIOS boot partition (the robust layout), the gap after
    an MBR table, unpartitioned space on GPT (works, but a partitioning tool may treat it as free), or
    inside a filesystem partition (blocklists: breaks when the file moves)."""
    if not mbr_grub or core_lba is None:
        return "none"
    parts = table.get("partitions", [])
    for p in parts:
        if p["start"] <= core_lba < p["start"] + p["size"]:
            return "bios_boot_partition" if p.get("type", "").upper() == BIOS_BOOT else "inside_partition"
    if table.get("label") == "dos":
        return "post_mbr_gap"
    return "unpartitioned_gpt"


def debconf_devices(text: str) -> dict:
    out = {"install_devices": None, "install_devices_empty": None}
    for line in text.splitlines():
        line = line.strip().lstrip("* ").strip()
        if line.startswith("grub-pc/install_devices:"):
            out["install_devices"] = [d for d in line.split(":", 1)[1].replace(",", " ").split() if d]
        elif line.startswith("grub-pc/install_devices_empty:"):
            out["install_devices_empty"] = line.split(":", 1)[1].strip() == "true"
    return out


def facts(disk: str | None = None) -> dict:
    f: dict = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
               "firmware": "uefi" if os.path.isdir("/sys/firmware/efi") else "bios"}
    if disk is None:
        import hostprofile
        name = hostprofile.backing_disk("/")
        disk = f"/dev/{name}" if name else None
    f["disk"] = disk
    if not disk:
        return {**f, "readable": False}
    try:
        table = json.loads(_run(["sfdisk", "-J", disk]) or "{}").get("partitiontable", {})
        with safefs.ropen(disk, "rb") as fh:
            mbr = fh.read(512)
    except (OSError, ValueError):
        return {**f, "readable": False}
    mbr_grub = b"GRUB" in mbr
    core_lba = struct.unpack_from("<Q", mbr, 0x5C)[0] if mbr_grub else None
    parts = [{"node": p.get("node"), "start": int(p["start"]), "size": int(p["size"]), "type": p.get("type", "")}
             for p in table.get("partitions", [])]
    table = {"label": table.get("label"), "partitions": parts}
    pkg = _run(["dpkg-query", "-W", "-f=${Version}", "grub-pc"]).strip() or None
    boot_mod, pkg_mod = "/boot/grub/i386-pc/normal.mod", "/usr/lib/grub/i386-pc/normal.mod"
    match = None
    if os.path.exists(boot_mod) and os.path.exists(pkg_mod):
        with safefs.ropen(boot_mod, "rb") as a, safefs.ropen(pkg_mod, "rb") as b:
            match = a.read() == b.read()
    return {**f, "readable": True, "table": table["label"], "partitions": len(parts),
            "bios_boot_partition": any(p["type"].upper() == BIOS_BOOT for p in parts),
            "esp": any(p["type"].upper() == ESP for p in parts),
            "mbr_grub": mbr_grub, "core_lba": core_lba, "core_location": core_location(table, mbr_grub, core_lba),
            "grub_pc_package": pkg, **debconf_devices(_run(["debconf-show", "grub-pc"])),
            "boot_modules_match_package": match,
            "boot_modules_date": time.strftime("%Y-%m-%d", time.gmtime(os.path.getmtime(boot_mod))) if os.path.exists(boot_mod) else None}


def findings(f: dict) -> list[dict]:
    """One finding for the boot path, with every observation in it (never several alarms for one cause)."""
    if not f.get("readable") or f.get("firmware") != "bios" or not f.get("mbr_grub"):
        return []
    obs, sev = [], None
    devs = f.get("install_devices") or []
    missing = [d for d in devs if not os.path.exists(d)]
    if missing:
        sev = "medium"
        obs.append(f"grub-pc is set to install to {', '.join(missing)}, which no longer exists (renamed disk after a "
                   "bus change?): the next GRUB update will stop and ask, or fail")
    if not devs and f.get("boot_modules_match_package") is False:
        sev = sev or "low"
        obs.append(f"boots GRUB from the image build ({f.get('boot_modules_date')}); package {f.get('grub_pc_package')} is "
                   "installed but never written to the disk, because grub-pc/install_devices is empty")
    if f.get("table") == "gpt" and not f.get("bios_boot_partition"):
        sev = sev or "low"
        where = {"unpartitioned_gpt": f"in unpartitioned space at sector {f.get('core_lba')} (a partitioning tool may "
                                      "treat it as free)",
                 "inside_partition": "inside a filesystem partition (blocklists: moving the file breaks boot)"}
        obs.append(f"GPT disk without a BIOS boot partition: GRUB's core image is {where.get(f['core_location'], f['core_location'])}; "
                   "a plain `grub-install` refuses here, and `--force` would make it fragile")
    if not obs:
        return []
    return [{"severity": sev, "kind": "boot_path", "title": "Bootloader: boots, but updates do not reach it",
             "detail": "; ".join(obs),
             "next": "leave it as is (it boots); to refresh it, follow docs/runbooks/grub-boot.md with the provider's "
                     "console open; " + host_script("grub-refresh.sh check") + " says what it would change"}]


if __name__ == "__main__":
    import sys
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    fx = facts(sys.argv[1] if len(sys.argv) > 1 else None)
    print(json.dumps({"facts": fx, "findings": findings(fx)}, indent=2))
