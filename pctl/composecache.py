"""What Docker Compose made of a compose.yaml, kept for whoever asks next (10.3 of the reassessment of 0.25.0).

Every reconcile, once a minute, asks for the desired state of every environment, and each answer took a process of
`docker compose config`: 60 ms, three seconds of every minute with 50 environments, for files that had not changed. The
answer depends on two things only, because the parser gets a copy of that one file and no variables (pctl.sandboxed): the
text and the Compose program. So it is kept under the hash of both, below /run: a restart forgets it.

Root's processes only. The directory is root's own: the console broker, which may be taken over, parses for
itself and never writes here. An entry that cannot be read is no entry: the file is parsed again."""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import shutil
import tempfile
import time
from pathlib import Path

import safefs

VERSION = 1                                  # of what is kept; a change of the options `docker compose config` gets is a new one
MOST = 1000                                  # entries: every release of every app on a large server; then the older half goes
LEFT = 3600                                  # seconds after which a parser's directory belongs to a command that was killed
PLUGINS = tuple(Path(d) / "docker/cli-plugins/docker-compose" for d in ("/usr/local/lib", "/usr/local/libexec", "/usr/lib", "/usr/libexec"))


def key(text: str) -> str | None:
    """The name of what `text` becomes with the Compose that is installed; None when there is none to be seen."""
    tools = []
    for f in PLUGINS:
        with contextlib.suppress(OSError):
            st = f.stat()
            tools.append([str(f), st.st_size, st.st_mtime_ns, st.st_ino])
    return hashlib.sha256(json.dumps([VERSION, tools, text]).encode()).hexdigest() if tools else None


def read(base: Path, text: str) -> dict | None:
    k = key(text)
    with contextlib.suppress(OSError, ValueError):
        d = safefs.load_json(base / "kept" / f"{k}.json") if k else None
        return d if isinstance(d, dict) else None
    return None


def keep(base: Path, text: str, data: dict) -> None:
    """Best effort: a full /run costs the next command its 60 ms and nothing else."""
    k = key(text)
    if not k:
        return
    with contextlib.suppress(OSError):
        d = base / "kept"
        d.mkdir(mode=0o700, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=d)
        try:
            with os.fdopen(fd, "w") as f:
                json.dump(data, f)
            os.replace(tmp, d / f"{k}.json")
        except OSError:
            os.unlink(tmp)
            raise
        sweep(base)


def sweep(base: Path, now: float | None = None) -> None:
    """The older half of too many entries, and what parsers that were killed left behind."""
    now = time.time() if now is None else now
    kept = [(f.stat().st_mtime, f) for f in (base / "kept").iterdir()]
    if len(kept) > MOST:
        for _, f in sorted(kept)[:len(kept) // 2]:
            f.unlink(missing_ok=True)
    for d in base.glob("tmp*"):
        with contextlib.suppress(OSError):
            if not d.is_symlink() and d.is_dir() and now - d.stat().st_mtime > LEFT:
                shutil.rmtree(d, ignore_errors=True)
