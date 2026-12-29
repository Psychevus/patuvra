"""The apps' SQLite files on their way to a warm standby (standby.py).

rsync copies a volume while its app goes on writing. Of fifteen such copies of a database written fifty times a second
fourteen could not be opened (rollback journal), and one with a write-ahead log. So after the copy of an app's volume or
granted directory, each SQLite file that was written meanwhile travels once more, as SQLite itself copies it
(sqlitecopy.py), to a folder of its own beside the volumes:

    sqlite/STREAM/files.json       {folder: path below the volume}
    sqlite/STREAM/FOLDER/db        the copy, which takes the plain file's place in a takeover

In a database nobody wrote meanwhile the plain copy is whole, so one that lies still costs nothing, however large.
"""
from __future__ import annotations

import contextlib
import json
import os
import re
from pathlib import Path

import livecopy
import safefs
import sqlitecopy

INDEX = "files.json"
FOLDER = re.compile(r"[0-9a-f]{32}")


def after(p, ctx, stream: str, seen: livecopy.Meanwhile, had: dict, send) -> tuple[dict, str]:
    """({folder: path} that the standby holds now, what went wrong). `had`: the same from the last time. `send` takes a
    stream and says what went wrong with it."""
    import jobs
    stage = jobs.make_ledger(ctx) / sqlitecopy.SHIPPING
    got = seen.copy(p, stage)
    try:
        def rel(x: dict) -> str:
            return os.path.relpath(x["path"], seen.base)
        here = {Path(c["copy"]).parent.name: rel(c) for c in got["copies"]}
        bad = {rel(x): x["error"] for x in got["failed"]}
        kept = {k: v for k, v in had.items() if v in bad}         # whole, and older: better than what was read while it was written
        if had or here:
            p.write_atomic(stage / INDEX, json.dumps({**kept, **here}))
            if (err := send({"name": f"sqlite/{stream}", "src": str(stage), "delete": True, "protect": [f"/{k}/" for k in kept]})):
                return had, err
        return {**kept, **here}, "; ".join(f"{k} was written while it was copied, and SQLite could not copy it: {v}" for k, v in list(bad.items())[:3])
    finally:
        sqlitecopy.discard(stage)


def into(incoming: Path, stream: str, base: str) -> dict:
    """In a takeover, once the plain files are at `base`: {"taken": how many copies took their place, "as_read": {path: why not}}."""
    d, out = incoming / "sqlite" / stream, {"taken": 0, "as_read": {}}
    try:
        files = safefs.load_json(d / INDEX)
        if not isinstance(files, dict):
            raise ValueError("it is not a list of files")
    except FileNotFoundError:
        return out
    except (OSError, ValueError) as e:
        return {**out, "as_read": {"*": f"the list of the whole copies cannot be read: {e}"[:300]}}
    for folder, rel in files.items():
        if not FOLDER.fullmatch(folder) or not isinstance(rel, str):
            continue
        try:
            with contextlib.suppress(FileNotFoundError):          # its directory was gone when the files were read
                sqlitecopy.put_back(d / folder / sqlitecopy.COPY, base, rel)
                out["taken"] += 1
        except OSError as e:
            out["as_read"][rel] = str(e)[:300]
    return out
