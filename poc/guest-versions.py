#!/usr/bin/env python3
"""What a machine of the release gate ran on, as one JSON object (sealed with the evidence, tools/release/evidence.py):
the system image and its digest, the kernel, Docker with containerd and runc, Compose, Python, systemd. Docker is
installed unpinned from its own repository and Debian's image is the newest one, so without this nobody could say later
on what a release was proved. No name and no address of the machine is in it.

    sudo python3 -I poc/guest-versions.py --image FILE --image-sha256 HEX      (poc/install-test.sh, in the guest)

The install test ends with a server that Docker was removed from again: it notes its machine before that
(poc/install-test-guest.sh), and --noted FILE takes what the suite ran on from there."""
import argparse
import json
import platform
import subprocess


def says(*cmd: str) -> str:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return r.stdout.strip() if r.returncode == 0 else ""


def system() -> str:
    try:
        with open("/etc/os-release") as f:
            have = dict(line.rstrip("\n").split("=", 1) for line in f if "=" in line)
    except OSError:
        return ""
    name, more = have.get("PRETTY_NAME", "").strip('"'), says("cat", "/etc/debian_version")
    return f"{name} ({more})" if name.startswith("Debian") and more else name


def machine(image: str, sha256: str, noted: str = "") -> dict:
    """What is here now, and before it what the suite noted while it ran."""
    try:
        with open(noted) as f:
            before = json.load(f)
    except (OSError, ValueError):
        before = {}
    try:
        server = json.loads(says("docker", "version", "--format", "{{json .Server}}") or "{}")
    except ValueError:
        server = {}
    parts = {c.get("Name"): c.get("Version") for c in server.get("Components") or []}
    now = {"os": system(), "kernel": platform.release(), "machine": platform.machine(), "docker": server.get("Version", ""),
            "containerd": parts.get("containerd", ""), "runc": parts.get("runc", ""),
            "compose": says("docker", "compose", "version", "--short"), "python": platform.python_version(),
            "systemd": (says("systemctl", "--version").splitlines() or [""])[0]}
    return {k: before.get(k) or v for k, v in now.items()} | {"image": image, "image_sha256": sha256}


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--image", default="")
    ap.add_argument("--image-sha256", default="")
    ap.add_argument("--noted", default="", help="what an earlier call wrote on this machine")
    a = ap.parse_args()
    print(json.dumps(machine(a.image, a.image_sha256, a.noted)))
