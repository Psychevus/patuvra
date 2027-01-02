"""The time limit of the unit this command runs in, and asking systemd for more of it. A leaf, like dockerask.

A timer's unit has a limit (`TimeoutStartSec=30min` for the pass that deploys what Git says), so that one that hangs does not keep the
platform's lock for ever. But what such a pass carries out has limits of its own: a release command up to an hour, the copy of a volume for a
new environment as long, the dump of a database as long as rows come, and all of that for every app that changed. Until 0.26 systemd ended the
pass after its half hour, in the middle of a migration (R14-338). So whoever begins something long asks for its time first, and the unit's limit
ends what does nothing any more. PAAS_NOTIFY_SOCKET is systemd's NOTIFY_SOCKET under a name of ours (entry.py): what pctl starts is not to speak
to the unit."""
from __future__ import annotations

import contextlib
import os
import socket
import time

LONG = 300                   # seconds: what takes less than this asks for nothing
AFTER = 1800                 # and what comes after it has so long: the start of the release, the next app
EVERY = 60                   # seconds from one time to the next that `going_on` asks
_asked = float("-inf")


def allow(seconds: float = LONG, word: bytes = b"") -> None:
    """The unit may go on for so long from now, and AFTER (or another `word` of sd_notify(3)). Nothing happens outside a unit, and in one that has no `NotifyAccess=main`."""
    if (to := os.environ.get("PAAS_NOTIFY_SOCKET")) and seconds >= LONG:
        with contextlib.suppress(OSError), socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.sendto(word or b"EXTEND_TIMEOUT_USEC=%d" % ((seconds + AFTER) * 1_000_000), "\0" + to[1:] if to.startswith("@") else to)


def ready() -> None:
    """This service (`Type=notify`) does from now on what it is there for. Whoever starts its unit waits for this."""
    allow(word=b"READY=1")


def going_on() -> None:
    """Said again and again by something that has no limit of its own while it gets on: a stream."""
    global _asked
    if time.monotonic() >= _asked + EVERY:
        _asked = time.monotonic()
        allow()
