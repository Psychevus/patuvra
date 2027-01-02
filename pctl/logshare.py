"""Where a container of the platform writes its lines (docs/adr/0010-each-container-its-own-log-share.md): one that stays into a file of its own,
which the log relay reads into the journal; one that ends at once into the journal itself. logrelay.py is the relay."""
from __future__ import annotations

UNIT = "paas-logs.service"
LABEL = "paas.log-tag"
FILE = {"driver": "local", "options": {"max-size": "10m", "max-file": "3"}}             # 30 MB of its own; Docker compresses what is full
BURST, WINDOW = 20000, 30                             # lines, seconds: each container's own. The journal took so many of all of them together
MARK = "0d4a3f8c5a6b4c0e9d1f7e2b6c8a9054"            # MESSAGE_ID of the line that says how many are missing


def once(tag: str) -> dict:
    """The `logging` of one that ends at once: its file is gone with it, before the relay was through."""
    return {"driver": "journald", "options": {"tag": tag, "labels": "paas.app,paas.env,paas.release"}}


def flags(tag: str) -> list[str]:
    """docker run's arguments for one that stays."""
    return ["--log-driver", FILE["driver"], *(x for k, v in FILE["options"].items() for x in ("--log-opt", f"{k}={v}")), "--label", f"{LABEL}={tag}"]
