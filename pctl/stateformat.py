"""The format of the platform's state (/var/lib/paas, /etc/paas, the Git state repository), as one number.

FORMAT is what this release writes; MIN_READER the oldest format number a release must know to read it right. Until 0.25
nothing on a server said either: that every release could be taken back was so by habit, and the first one that has to
change a file an older one reads had no way to stop that older one from reading, or writing over, what it does not
understand (UPG-18 of the reassessment of 0.25.0).

The record is /var/lib/paas-upgrades/format.json, in a directory only root writes and reads. It is written when a
release has passed the upgrade's checks, or by an installation by hand, and never lowered:

    {"format": 1, "min_reader": 1, "version": "0.26.0", "ts": "..."}

pctl refuses to work for root when min_reader is above its own FORMAT; `version` and `doctor` still answer. The upgrade
refuses an older target the same way before it changes anything, and says beforehand when there will be no way back.

To change a file in a way an older release reads wrong: raise FORMAT and MIN_READER here, keep writing the old form
until `written()` says the new format is recorded (the upgrade has passed by then), and say so in the CHANGELOG. A
change an older release ignores (a new key, a new file) needs neither.

Run by the installer and the upgrade: python3 -I pctl/stateformat.py record|check [DIR]
"""
from __future__ import annotations

import json
import os
import re
import stat
import sys
import tempfile
import time

FORMAT = 1
MIN_READER = 1
RECORD = "/var/lib/paas-upgrades/format.json"


def read(path: str = RECORD) -> dict:
    """The record; {} when there is none (0.25 and older wrote none) or when it is not root's own file."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return {}
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid not in (0, os.geteuid()) or st.st_size > 1 << 16:
            return {}
        d = json.loads(os.read(fd, 1 << 16))
    except (OSError, ValueError):
        return {}
    finally:
        os.close(fd)
    return {k: v for k, v in d.items() if k not in ("format", "min_reader") or type(v) is int} if isinstance(d, dict) else {}


def written(path: str = RECORD) -> int:
    """The format recorded for this server's state: what may be written now."""
    return read(path).get("format", 1)


def refusal(path: str = RECORD) -> str | None:
    """Why this release must not touch the state; None when it may."""
    d = read(path)
    need = d.get("min_reader", 1)
    if need <= FORMAT:
        return None
    return (f"the platform's state is in format {d.get('format', need)}, written by {d.get('version') or 'a newer release'}, "
            f"and this release knows formats up to {FORMAT}: it would read it wrong")


def record(path: str = RECORD, version: str = "") -> dict:
    """This release's numbers, or what is there already where that is higher."""
    old = read(path)
    new = {"format": max(FORMAT, old.get("format", 1)), "min_reader": max(MIN_READER, old.get("min_reader", 1)),
           "version": version if FORMAT >= old.get("format", 1) else old.get("version", "")}
    if {k: old.get(k) for k in new} == new:
        return old
    new["ts"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    d = os.path.dirname(path)
    os.makedirs(d, mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".format.")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(new, f, indent=1)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise
    return new


def main(argv: list[str]) -> int:
    if not argv or argv[0] not in ("record", "check"):
        print("usage: stateformat.py record|check [DIR]", file=sys.stderr)
        return 2
    path = os.path.join(argv[1], "format.json") if len(argv) > 1 else RECORD
    if argv[0] == "record":
        with open(os.path.join(os.path.dirname(os.path.realpath(__file__)), "pctl.py"), encoding="utf-8") as f:
            m = re.search(r'^VERSION = "([^"]+)"', f.read(), re.M)
        record(path, m[1] if m else "")
    if why := refusal(path):
        print(why, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
