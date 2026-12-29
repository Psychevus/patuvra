"""The apps' way out: the kernel hands on what a container sends only while `net.ipv4.ip_forward` is on.

Docker switches it on when it starts, and never looks again. The usual guides for a hardened server switch it off, the newer ones also what
each new network gets (`net.ipv4.conf.default.forwarding`), and `sysctl --system` makes that count on a server that runs. From then on no app
reached anything outside, no payment, no mail, while the front door and every health check looked well, and nobody was told (R14-325).

The watchdog switches on again what was switched off, at once, as each start of Docker does for the first of them. The owner's files stay as
they are: the doctor names the line.

Another line of such guides, `user.max_user_namespaces = 0`, lets no container start any more, because each has a range of users of its own here
(R14-327). Docker never changes that one, and neither does the platform: the check before an installation and the doctor say it."""
from __future__ import annotations

import contextlib
import json
import os
import re
from pathlib import Path

import clock
import dockerdown
import issues
import safefs

USERS = Path("/proc/sys/user/max_user_namespaces")
IPV4, STATE, HOUR, DAY = Path("/proc/sys/net/ipv4"), "forwarding.json", 3600, 86400
NETWORK = re.compile(r"docker0|paasbuild0|br-[0-9a-f]{12}")                    # Docker's own; an owner's other interfaces are the owner's
SWITCHES = {"net.ipv4.ip_forward": "no app reaches anything outside then, until Docker is started again",
            "net.ipv4.conf.default.forwarding": "no network that Docker makes after that hands anything on, so no new release reaches anything outside"}
ALIKE = {"net.ipv4.conf.all.forwarding": "net.ipv4.ip_forward"}                # one switch with two names
FOLDERS = ("/etc/sysctl.d", "/run/sysctl.d", "/usr/local/lib/sysctl.d", "/usr/lib/sysctl.d")          # of two files with one name the first counts
LAST, UFWS = "/etc/sysctl.conf", "/etc/ufw/sysctl.conf"                        # the second at each `ufw reload`, whatever the others say


def left() -> bool:
    """To the owner, who told Docker to leave the switch alone; or this is no server of the platform, whose installer writes that file."""
    conf = dockerdown.settings()
    return not conf or conf.get("ip-forward") is False


def back(p, ctx) -> list[str]:
    """For the watchdog's list of what it did, and before a start of the server starts anything."""
    if left():
        return []
    done = []
    names = [f"conf/{n}/forwarding" for n in sorted(os.listdir(IPV4 / "conf")) if NETWORK.fullmatch(n)]
    for name in ("ip_forward", "conf/default/forwarding", *names):
        with contextlib.suppress(FileNotFoundError):                           # a network that goes at this moment
            if safefs.read_text(IPV4 / name).strip() == "0":
                (IPV4 / name).write_text("1\n")                                # the first brings all the others back with it
                done.append("net.ipv4." + name.replace("/", "."))
    if not done:
        return []
    f, now = ctx.state / STATE, p.now()
    told = (p.read_json(f, {}) or {}).get("told")
    if not clock.within(told, HOUR, now):                                      # one that does it all the time is told once an hour
        told = now
        ctx.event("host.forwarding_off", switches=done, files=sorted(set(says_off().values())),
                  detail=f"{_named(done)} was 0: apps did not reach anything outside. It is on again")
    p.write_atomic(f, json.dumps({"at": now, "when": p.iso(), "told": told, "switches": done}))
    return [f"network: {_named(done)} was 0, and apps reached nothing outside; switched on again"]


def _named(done: list[str]) -> str:
    nets = len([n for n in done if n not in SWITCHES])                         # one for each app and more, at a start of the server
    return " and ".join([*(n for n in done if n in SWITCHES), *([f"that of {nets} of Docker's networks"] if nets else [])])


def says_off() -> dict[str, str]:
    """Which file of this server switches which of them off: the last word on it counts."""
    files: dict[str, Path] = {}
    for d in FOLDERS:
        for f in Path(d).glob("*.conf"):
            files.setdefault(f.name, f)
    return _words([*(files[n] for n in sorted(files)), Path(LAST)]) | _words([Path(UFWS)])


def _words(files: list[Path]) -> dict[str, str]:
    out: dict[str, str] = {}
    for f in files:
        with contextlib.suppress(OSError, ValueError):
            for line in safefs.read_text(f).splitlines():
                name, _, value = line.partition("=")
                name = name.strip().lstrip("-").strip().replace("/", ".")      # "-": sysctl's word for "no error when it is not there"
                name = ALIKE.get(name, name)
                if name in SWITCHES:
                    out.pop(name, None)
                    if value.strip() == "0":
                        out[name] = str(f)
    return out


def findings(p, ctx) -> list[dict]:
    """For the doctor: the lines of such a guide that stop the apps, or will."""
    return _users() + _forwards(p, ctx)


def _users() -> list[dict]:
    with contextlib.suppress(OSError):
        if safefs.read_text(USERS).strip() == "0":
            return [issues.finding(
                "critical", "This server lets no container start",
                ["user.max_user_namespaces is 0, and every container has a range of users of its own here",
                 "what runs goes on until it is started again: at a crash, a release or a start of the server"],
                [{"text": "It comes from a guide for servers without containers", "confidence": "high"}],
                [issues.act("grep -rn max_user_namespaces /etc/sysctl.conf /etc/sysctl.d", "safe", "the line to take out"),
                 issues.act("sysctl -w user.max_user_namespaces=15000", "changes-state", "until the next start of the server, from which on the kernel's own number counts")])]
    return []


def _forwards(p, ctx) -> list[dict]:
    """The line that takes the apps' way out, before it does and after."""
    said, was = says_off(), p.read_json(ctx.state / STATE, {}) or {}
    lately = clock.within(was.get("at"), DAY, p.now())
    if left() or not (said or lately):
        return []
    where = " ".join(sorted(set(said.values()))) or "-r /etc"
    return [issues.finding(
        "medium" if lately else "low", "A setting of this server takes the apps' way out",
        [*(f"{f} switches {name} off for each `sysctl --system`: {SWITCHES[name]}" for name, f in said.items()),
         *([f"{_named(was.get('switches') or [])} was 0 at {was.get('when')}; the platform switched it on again"] if lately else [])],
        [{"text": "It comes from a guide for servers without containers", "confidence": "high"}],
        [issues.act(f"grep -n forward {where}", "safe", "the line to take out, or to set to 1")])]
