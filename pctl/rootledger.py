"""Where root keeps what it alone may write: which release commands ran, what was backed up, where images come from (docs/jobs.md, "Release command")."""
from __future__ import annotations

import os
from pathlib import Path


def mirror_dir(ctx) -> Path:
    """/var/lib/paas -> /var/lib/paas-ledger: beside the state tree, outside the broker's ReadWritePaths."""
    conf = getattr(ctx, "p", None) or {}
    if conf.get("ledger_dir"):
        return Path(conf["ledger_dir"])
    st = Path(ctx.state)
    return st.with_name(st.name + "-ledger")


def make_ledger(ctx, *names: str) -> Path:
    """The ledger's directory, or one in it, each made for root alone. `mkdir(mode=0o700, parents=True)` gives its mode to the
    last one only: the ledger itself then had the umask's, and jobs._own_dir refused it to every release command."""
    d = mirror_dir(ctx)
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    for n in names:
        d /= n
        d.mkdir(mode=0o700, exist_ok=True)
    return d


def writes_mirror() -> bool:
    """Only processes outside the broker's sandbox write the mirror (inside it the directory is read-only)."""
    return os.environ.get("PAAS_SANDBOXED") != "1"
