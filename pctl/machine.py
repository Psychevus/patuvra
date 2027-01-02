"""The processor of this server, in the words of everybody who asks for it (imports nothing of the platform).

Up to 0.27 thirty places said "amd64", each for itself: what a build is made for, which manifest of an image is taken, which archive of restic. What
differs between processors stands here, and host/os.sh (`os_arch`) says the same for the shell. An image pinned by the digest of an index serves both; what
is pinned by the digest of one file has a digest for each, and tools/release/machines.py asks the registries and the projects whether that is still so.

TRIED is what the release gate has run on. Anything else is prepared and not promised (docs/install.md, "ARM64").
"""
from __future__ import annotations

import os
from typing import NamedTuple

NAMES = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}      # as the kernel says it -> as Docker, Go and the distributions do
TRIED = ("amd64",)


class Qemu(NamedTuple):
    """What a virtual machine of this processor is started with."""
    program: str
    machine: str
    packages: str
    serial: str                         # the guest's name for its console
    firmware: str | None = None         # ARM has no BIOS inside QEMU: the file with its UEFI


QEMU = {"amd64": Qemu("/usr/bin/qemu-system-x86_64", "q35", "qemu-system-x86", "ttyS0"),
        "arm64": Qemu("/usr/bin/qemu-system-aarch64", "virt,gic-version=max", "qemu-system-arm qemu-efi-aarch64", "ttyAMA0",
                      "/usr/share/qemu-efi-aarch64/QEMU_EFI.fd")}


def of(kernel: str) -> str:
    """What images call this processor. One nobody knows keeps its own name: then no image is for it, and each refusal names it."""
    return NAMES.get(kernel, kernel)


ARCH = of(os.uname().machine)


def platform() -> str:
    return f"linux/{ARCH}"


def is_ours(config) -> bool:
    """A manifest's `platform`, or an image's config: for this server's processor?"""
    return isinstance(config, dict) and (config.get("os"), config.get("architecture")) == ("linux", ARCH)


def named(config) -> str:
    return f"{config.get('os')}/{config.get('architecture')}" if isinstance(config, dict) else "of no platform"


def why_not(arch: str = "") -> str | None:
    """What an owner should know of this processor: None for one that the release gate runs on."""
    arch = arch or ARCH
    return None if arch in TRIED else f"no release has been tried on this server's processor ({arch}): the release gate runs on {', '.join(TRIED)}"
