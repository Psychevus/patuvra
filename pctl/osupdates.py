"""Whether the system under the platform gets its security updates: what apt and its daily run say (docs/runbooks/patching.md).

They come by themselves, and when they stop nobody hears of it: the distribution's daily job asks apt first whether it can read its lists, and ends
without a word, and with success, when it cannot. One source that apt refuses is enough, and an installation could bring it (R14-313).

    facts(was)              read-only, as root, once an hour (hostfacts.host_watch): the settings, the timers, how old everything is, what apt says
    seen_since(said, now)   from when on this server has to have them
    findings(f, now)        at most one finding, for what stands in the way first
    other_release()         a finding when somebody took the system to a release that the platform does not know (R14-337)
"""
from __future__ import annotations

import contextlib
import email.utils
import fcntl
import hashlib
import re
import struct
import subprocess
import time
from pathlib import Path

import safefs

TOOL, LISTS, STAMPS = Path("/usr/bin/unattended-upgrade"), Path("/var/lib/apt/lists"), Path("/var/lib/apt/periodic")
LOCKS = (Path("/var/lib/dpkg/lock-frontend"), Path("/var/lib/dpkg/lock"))
READS = (Path("/etc/apt"), LISTS, Path("/var/lib/dpkg/status"))         # all that apt answers from
MACHINE = Path("/etc/machine-id")
TIMERS = {"apt-daily.timer": "looks for them", "apt-daily-upgrade.timer": "installs them"}
SETTINGS = {"on": "APT::Periodic::Enable", "lists": "APT::Periodic::Update-Package-Lists", "install": "APT::Periodic::Unattended-Upgrade"}
LATE = 10 * 86400               # an archive writes its security lists anew within a week, news or not, and they are read once a day
RUNBOOK = 'docs/runbooks/patching.md, "When the system\'s own updates stop"'
RELEASE, SYSTEMS = Path("/etc/os-release"), {"ubuntu": ("24.04",), "debian": ("12",)}        # as host/os.sh has them, which the installer goes by


def _run(cmd: list[str]) -> tuple[int, str]:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=120,
                           env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "HOME": "/nonexistent"})
    except (OSError, subprocess.SubprocessError):
        return -1, ""
    return r.returncode, r.stdout + r.stderr


def _busy() -> bool:
    """Packages are being installed at this moment: what apt says of itself then is about that. Asked without taking the lock."""
    for f in LOCKS:
        with contextlib.suppress(OSError), f.open("rb") as fh:
            held = fcntl.fcntl(fh, fcntl.F_GETLK, struct.pack("hhqqi4x", fcntl.F_RDLCK, 0, 0, 0, 0))
            if struct.unpack("hhqqi4x", held)[0] != fcntl.F_UNLCK:
                return True
    return False


def _newest_list() -> float | None:
    """When the archive wrote the newest list of security updates that is here. (The lists of a mirror that is not kept up are old as well.)"""
    out = []
    for f in LISTS.glob("*-security_*Release"):
        with contextlib.suppress(TypeError, ValueError, OSError):
            with safefs.ropen(f, "rb") as fh:
                said = re.search(r"^Date: (.+)$", fh.read(4096).decode("latin-1"), re.M)
            out.append(email.utils.parsedate_to_datetime(said[1]).timestamp() if said else f.stat().st_mtime)
    return max(out, default=None)


def _goes_by() -> str:
    """The settings and sources, the lists, the packages that are here, in one word: while that is the same, so is apt's answer."""
    h = hashlib.sha256()
    for f in (f for top in READS for f in sorted([top, *top.rglob("*")])):
        with contextlib.suppress(OSError):
            st = f.stat()
            h.update(f"{f} {st.st_mtime_ns} {st.st_size}\n".encode())
    return h.hexdigest()[:16]


def facts(was: dict | None = None) -> dict:
    """`was`: what the last look wrote down. Two questions to apt every hour, a second of processor time and more, had the same answer nearly always
    (R14-340): they are asked again when what it goes by has changed, and while it refuses."""
    if not Path("/usr/bin/apt-get").exists():
        return {}
    _, said = _run(["apt-config", "shell", *(x for kv in SETTINGS.items() for x in kv)])
    conf = dict(re.findall(r"^(\w+)='([^']*)'$", said, re.M))
    off = [f'{name} is "0"' if conf.get(k) == "0" else f"{name} is not set" for k, name in SETTINGS.items()
           if conf.get(k, "1" if k == "on" else "0") == "0"]
    if not TOOL.exists():
        off.insert(0, "the package unattended-upgrades is not installed")
    rc, said = _run(["systemctl", "show", "-p", "Id,ActiveState,UnitFileState", *TIMERS])
    for unit in (dict(ln.split("=", 1) for ln in part.splitlines() if "=" in ln) for part in said.split("\n\n")) if rc == 0 else ():
        if unit.get("Id") in TIMERS and unit.get("ActiveState") != "active":
            how = unit.get("UnitFileState")
            off.append(f"{unit['Id']}, which {TIMERS[unit['Id']]}, is {how if how in ('masked', 'disabled') else 'stopped'}")
    f = {"off": off, "refused": None, "lists": _newest_list(), "installed": None, "waiting": None, "asked": None}
    with contextlib.suppress(OSError):
        f["installed"] = (STAMPS / "upgrade-stamp").stat().st_mtime
    if not _busy():
        now = _goes_by()
        known = was if was and was.get("asked") == now else {}
        rc, said = (0, "") if known else _run(["apt-get", "check", "-qq", "-o", "Debug::NoLocking=1"])
        if rc > 0 and not _busy():
            f["refused"] = next((ln for ln in said.splitlines() if ln.startswith("E: ")), said.strip() or f"apt-get check ended with {rc}")[:300]
        elif rc == 0:
            f["asked"], f["waiting"] = now, known.get("waiting") if off else None
            if off and f["waiting"] is None:
                _, said = _run(["apt-get", "-qq", "-s", "-o", "Debug::NoLocking=1", "upgrade"])
                f["waiting"] = len(re.findall(r"^Inst .*(?:-security|Debian-Security)", said, re.M))
    return f


def other_release() -> list[dict]:
    """Ubuntu offers its next release at every login. What runs goes on after it, but this release of the platform was not tried there, and its own
    next upgrade stops at the first check: a server that gets no fix of the platform any more has to say so."""
    try:
        with safefs.ropen(RELEASE) as f:
            said = dict(ln.strip().split("=", 1) for ln in f.read().splitlines() if "=" in ln)
    except (OSError, ValueError):
        return []
    name, version = (said.get(k, "").strip("\"'") for k in ("ID", "VERSION_ID"))
    if not name or version in SYSTEMS.get(name, ()):
        return []
    known = " and ".join(f"{k.capitalize()} {v}" for k, vs in SYSTEMS.items() for v in vs)
    then = 'What to do: docs/install.md, "Supported systems"'
    return [{"severity": "medium", "kind": "os_release", "title": f"This release of the platform does not know the system: {name.capitalize()} {version or '(no version)'}",
             "detail": f"It is made for {known} and tried on them only, and its next upgrade stops at the first check here. {then}", "next": then,
             "do": "grep PRETTY_NAME /etc/os-release"}]


def seen_since(said, now: float) -> float:
    """When this server was first looked at, which the caller keeps (`said`). What a restore or a takeover brought along is the old server's: no
    machine was looked at before it got a name of its own, at its first start. One that is ahead of the clock counts from now."""
    born = 0.0
    with contextlib.suppress(OSError):
        born = MACHINE.stat().st_mtime
    return min(now, max(said if isinstance(said, (int, float)) else now, born))


def findings(f: dict, now: float, since: float | None = None) -> list[dict]:
    """`since`: seen_since(). A new server has nothing to show for its first days."""
    def say(severity: str, title: str, detail: str, do: str, then: str) -> list[dict]:
        return [{"severity": severity, "kind": "os_updates", "title": title, "detail": f"{detail}. {then}: {RUNBOOK}", "next": then, "do": do}]

    def age(k: str) -> int | None:
        t = f.get(k) or since
        return int((now - t) / 86400) if t is not None and now - t > LATE else None

    def day(t: float | None) -> str:
        return time.strftime("%Y-%m-%d", time.gmtime(t)) if t else "none"
    if not f:
        return []
    if f.get("refused"):
        return say("high", "No security update of the system can be installed: apt refuses to work", f"{f['refused']}. The daily run ends without a word then",
                   "sudo apt-get check", "What it may be")
    if f.get("off"):
        n = f.get("waiting")
        return say("medium" if n else "low", "The system's security updates are switched off",
                   "; ".join(f["off"]) + (f". {n} security update{' waits' if n == 1 else 's wait'}" if n else ""),
                   "apt-config dump | grep Periodic", "How to switch them on")
    if age("lists") is not None:
        return say("high", f"No security update of the system was looked up for {age('lists')} days", f"the newest list on this server: {day(f.get('lists'))}",
                   "sudo apt-get update", "What it may be")
    if age("installed") is not None:
        return say("high", f"The system's security updates were not installed for {age('installed')} days",
                   f"the last run that ended well: {day(f.get('installed'))}",
                   "sudo unattended-upgrade --dry-run --debug", "What it may be")
    return []


if __name__ == "__main__":
    import json
    x = facts()
    print(json.dumps({"facts": x, "findings": findings(x, time.time())}, indent=2))
