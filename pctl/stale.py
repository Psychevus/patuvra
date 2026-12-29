"""Root's note that the apps of a data service may hold what is no longer true: its address, or its private certificate authority. An app reads
both when it starts. Written by what changes them (svcrestore.py, supabase.py), read by the watchdog, which starts those apps again
(restarts.Late), and by the answers that say so. In root's own directory: a broker taken over must not make apps start over and over."""
from __future__ import annotations

import contextlib
import json

import jobs
import safefs

NAME = "restart-apps-of-"


def ask(p, ctx, service: str, why: str) -> None:
    """Before the change it is for: a process that is killed in between costs a restart too many, never one too few."""
    jobs.make_ledger(ctx)
    p.write_atomic(_note(ctx, service), json.dumps({"ts": p.iso(), "at": p.now(), "why": why}))


def asked(ctx) -> dict[str, dict]:
    """{service: note}. A note that cannot be read counts from when it was written."""
    out = {}
    with contextlib.suppress(OSError):
        for f in jobs.mirror_dir(ctx).glob(NAME + "*.json"):
            rec = None
            with contextlib.suppress(OSError, ValueError):
                rec = safefs.load_json(f)
            if not (isinstance(rec, dict) and isinstance(rec.get("at"), (int, float))):
                rec = {"at": f.stat().st_mtime, "why": "the address or the certificate"}
            out[f.stem.removeprefix(NAME)] = rec
    return out


def over(ctx, service: str) -> None:
    with contextlib.suppress(OSError):
        _note(ctx, service).unlink()


def _note(ctx, service: str):
    return jobs.mirror_dir(ctx) / f"{NAME}{service}.json"
