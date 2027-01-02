"""How long the platform waits when it asks Docker something. A leaf, like resticcmd: pctl.run asks here.

A daemon that is gone refuses at once. One that hangs takes the connection and never answers, and until 0.26 every
question to it (`docker ps`, an inspect) waited its 15 minutes: `pctl status` and the doctor said nothing, and a reconcile
held the platform's lock meanwhile. What changes something (run, stop, pull, exec) keeps its own time."""
from __future__ import annotations

import contextlib
import subprocess

import unittime

FIRST, AGAIN = 60, 5         # seconds for a question; and for the next ones while the last had no answer
OTHERS = 900                 # any other command that names no time of its own
ASKS = {("ps",), ("inspect",), ("version",), ("info",), ("images",), ("stats",), ("container", "inspect"), ("container", "ls"),
        ("image", "inspect"), ("image", "ls"), ("network", "inspect"), ("network", "ls"), ("volume", "inspect"), ("volume", "ls")}
_silent = False              # the last question of this process had no answer


NoAnswer = subprocess.TimeoutExpired          # any program that did not end in its time; Silent: Docker, asked a question


class Silent(NoAnswer):
    """Docker did not answer a question: what was asked is not known, and never "there is none"."""

    def __str__(self) -> str:
        return f"Docker did not answer `{' '.join(map(str, self.cmd[:3]))}` within {self.timeout:g} s"


def question(cmd: list) -> bool:
    return cmd[:1] == ["docker"] and (tuple(cmd[1:2]) in ASKS or tuple(cmd[1:3]) in ASKS)


@contextlib.contextmanager
def patience(cmd: list, timeout: float | None = None):
    """`with patience(cmd, timeout) as limit:` around the command: the seconds it may take."""
    global _silent
    if not question(cmd):
        unittime.allow(timeout or 0)               # one that names a long time has it, whatever the limit of its unit is
        yield timeout or OTHERS
        return
    try:
        yield min(timeout or FIRST, AGAIN) if _silent else timeout or FIRST
    except subprocess.TimeoutExpired as e:
        _silent = True
        raise Silent(e.cmd, e.timeout) from None
    _silent = False


def or_down(run, cmd: list, **kw) -> subprocess.CompletedProcess:
    """run(cmd, check=False) for a caller that knows what to do without Docker: no answer looks to it like a daemon that is down."""
    try:
        return run(cmd, check=False, **kw)
    except Silent as e:
        return subprocess.CompletedProcess(cmd, 124, "", str(e))


def answers(c: dict) -> bool:
    """Whether this container (as `docker inspect` gives it) is well: requests go to it."""
    st = c["State"]
    return bool(st["Running"]) and not st.get("Restarting") and not st.get("Paused") and (st.get("Health") or {}).get("Status", "none") in ("healthy", "none")
