"""The terminal a command was typed into can go away while it works: an SSH connection breaks, a window is closed, a pipe's
reader ends.

The kernel then hangs up on the command and on everything it started (SIGHUP), which ended all of them on the spot, and what is
written there afterwards is an error. Up to 0.26's own tests that was enough to leave a database down, whose restore had put its
data aside, or a takeover half done, until somebody came back and typed the same command again. What has begun to change the server,
which is whoever holds one of its locks (turns.hold), goes on to its end now, as an upgrade always did. What only reads ends as before,
and so does what still waits for its turn. Ctrl-C and SIGTERM stop all of them."""
from __future__ import annotations

import contextlib
import errno
import os
import signal
import sys


@contextlib.contextmanager
def may_go():
    """While this lasts, a lost terminal ends neither this process nor what it starts: a child inherits that a signal is ignored."""
    try:
        was = signal.signal(signal.SIGHUP, signal.SIG_IGN)
    except ValueError:                             # only the main thread may say it, and has said it for a command
        yield
        return
    try:
        yield
    finally:
        signal.signal(signal.SIGHUP, signal.SIG_DFL if was is None else was)


def say(text: str, stream=None) -> None:
    """`text` for whoever reads there; without a stream a line of the log, for which no work ends whatever is wrong. Once nobody reads,
    it goes nowhere, and so does all that follows, a child's words too."""
    try:
        print(text, file=stream or sys.stderr, flush=True)
    except OSError as e:
        if e.errno in (errno.EPIPE, errno.EIO):
            with contextlib.suppress(OSError, ValueError), open(os.devnull, "wb") as nowhere:
                os.dup2(nowhere.fileno(), (stream or sys.stderr).fileno())
        elif stream:
            raise
