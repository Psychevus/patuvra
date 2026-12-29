"""What an error that nobody expected says, and to whom.

Up to 0.26 Bridge answered "internal error (see journal)" and the journal had only the error's class: with one state file
its user could not read, whole pages were an internal error and neither place named the file. The journal gets the class,
the file, and where in the code it came up; the person who asked gets what they can act on. Never a traceback, and never the
text of an error that is not about a file: it may quote what was sent.
"""
from __future__ import annotations

import errno
import sqlite3
import traceback

UNIT = "paas-console-broker"


def about(e: BaseException) -> str:
    """The file an error is about, and what is wrong with it; "" when it is about something else."""
    if isinstance(e, OSError) and e.filename:
        return f"{str(e.filename)[:200]}: {e.strerror or type(e).__name__}"
    return str(e)[:200] if isinstance(e, sqlite3.Error) else ""


def place(e: BaseException) -> str:
    """Where it came up: the innermost file and line, for a line that has no room for the trace."""
    last = (traceback.extract_tb(e.__traceback__, limit=-1) or [None])[0]
    return f"{last.filename.rsplit('/', 1)[-1]}:{last.lineno} ({last.name})" if last else ""


def answer(p, msg: str, e: BaseException, unit: str = UNIT, **kv) -> dict:
    """Writes the error to the journal and returns what the person is told: {"error", "hint"}."""
    what = about(e)
    p.log("error", msg, **kv, error=type(e).__name__, **({"about": what} if what else {}),
          trace="".join(traceback.format_tb(e.__traceback__, limit=-10))[-3000:])
    if isinstance(e, OSError) and e.errno in (errno.EACCES, errno.EPERM) and what:
        return {"error": f"{p.PRODUCT['console']} may not read or change a file it needs: {p.redact(what)}",
                "hint": "On the server: sudo pctl broker-access apply"}
    if what:
        return {"error": f"a file could not be used: {p.redact(what)}", "hint": "On the server: sudo pctl doctor"}
    return {"error": "internal error (see journal)", "hint": f"On the server: sudo journalctl -u {unit} -n 50"}
