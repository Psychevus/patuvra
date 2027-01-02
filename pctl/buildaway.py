"""Builds on another machine (docs/remote-builds.md): this server's end of the link.

A build takes memory and processors from the apps beside it. With `pctl build remote HOST` the builds of this server run on a machine
of their own, isolated there exactly as here (that machine's builder.py). The link is SSH, with a key that does one thing on the
other side (buildserve.py) and that side's host key pinned:

    to it      one line of JSON: what is to be built. After its "go" the tar of the source, a recipe's files and the build variables. The
               pipe stays open then: its end tells the other side that nobody waits for this build any more
    from it    one line of JSON, and after it the image as an OCI archive; the log of the build on stderr, as it is written

Everything that decides stays here: which commit is built, the deploy keys, the registry, and what is taken into it. The archive is
read like one of this server's own build VM (builder.import_image): each blob against its digest, the labels and the processor
against what was asked for. What a build machine cannot be stopped from is building something else than the source says, as nobody
can who builds: it has to be trusted like this server.
"""
from __future__ import annotations

import contextlib
import json
import os
import shutil
import signal
import subprocess
import threading
from pathlib import Path

import machine
import safefs
import sshpair

V = 1
LINK = "away.pid"                    # in the build directory while a build runs there: the ssh that holds it
LINE_MAX = 1 << 16                   # one line of the protocol
CHUNK = 1 << 20
HELLO_S = 40                         # for "can you build now?", with the time a sleeping disk takes
MARGIN_S = 1800                      # for the source on its way there and the image on its way back
KEEP_FREE = 2 << 30                  # of this server's disk, whatever the size of what comes


class Away(Exception):
    """It cannot build now, and may later: what was asked for goes on waiting. `lost`: the build had begun."""
    def __init__(self, why: str, lost: bool = False):
        super().__init__(why)
        self.lost = lost


class Refused(Exception):
    """It said no, or the build failed there. `phase`: where."""
    def __init__(self, why: str, phase: str | None = None):
        super().__init__(why)
        self.phase = phase


def etc_dir(ctx) -> Path:
    return Path(str(ctx.p.get("age_identity") or "/etc/paas/keys/host.agekey")).parent.parent


def conf_path(ctx) -> Path:
    return etc_dir(ctx) / "build-away.json"


def key_dir(ctx) -> Path:
    return etc_dir(ctx) / "keys" / "build"


def conf(ctx) -> dict | None:
    """Where this server's builds run when not here. A file that cannot be read is no "here": the builds would begin on a server that was
    relieved of them."""
    try:
        c = safefs.load_json(conf_path(ctx))
        return {"host": str(c["host"]), "port": int(c["port"]), "fingerprint": str(c["fingerprint"])}
    except FileNotFoundError:
        return None
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise Refused(f"{conf_path(ctx)} cannot be read ({type(e).__name__}): pctl build remote HOST writes it anew, pctl build remote --off builds here again") from e


def ssh(ctx, c: dict) -> list[str]:
    return sshpair.argv(key_dir(ctx), "known_hosts", c["host"], c["port"])


def wire(job: dict, minutes: int) -> dict:
    """What the other machine needs to know of a build, and nothing else: no address of the repository, no names of environments."""
    c = job["cfg"]
    return {"app": job["app"], "commit": job["commit"], "tree": job["tree"], "recipe": bool(job.get("recipe")), "minutes": minutes,
            "cfg": {"dockerfile": c["dockerfile"], "context": c["context"], "check_target": c.get("check_target"), "build_env": bool(c.get("build_env")),
                    "source_url": c["source_url"]}}


def _line(f, c: dict) -> dict:
    raw = f.readline(LINE_MAX)
    try:
        got = json.loads(raw)
    except ValueError:
        if raw:
            raise Refused(f"{c['host']} answered with something else than its part of this protocol (is the same version installed there?): {raw[:120]!r}") from None
        raise Away("") from None                                         # the end of the pipe: Link says why
    if not isinstance(got, dict):
        raise Refused(f"{c['host']} answered {raw[:120]!r}")
    if got.get("wait"):
        raise Away(str(got["wait"])[:300])
    if got.get("refused"):
        raise Refused(str(got["refused"])[:600], got.get("phase") and str(got["phase"])[:60])
    return got


def stop(ctx, root: Path) -> None:
    """`pctl build stop`: the link ends, and with it the build on the other side."""
    with contextlib.suppress(OSError, ValueError):
        pid = int(safefs.read_text(root / LINK))
        (root / LINK).unlink()                                               # says to build() that somebody wanted it
        if str(key_dir(ctx)).encode() in Path(f"/proc/{pid}/cmdline").read_bytes():
            os.kill(pid, signal.SIGTERM)


class Link:
    """One command on the other machine."""
    def __init__(self, ctx, c: dict, log, seconds: float):
        self.c, self.log, self.began, self.over = c, log, False, False
        self.p = subprocess.Popen(ssh(ctx, c), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE if log is None else log)
        self.timer = threading.Timer(seconds, self._late)
        self.timer.daemon = True
        self.timer.start()

    def _late(self) -> None:
        self.over = True
        self.p.kill()

    def say(self, what: dict) -> None:
        self.p.stdin.write(json.dumps(what).encode() + b"\n")
        self.p.stdin.flush()

    def hear(self) -> dict:
        return _line(self.p.stdout, self.c)

    def __enter__(self) -> Link:
        return self

    def __exit__(self, kind, e, tb) -> None:
        with contextlib.suppress(OSError):
            self.p.stdin.close()
        try:
            code = self.p.wait(10)
        except subprocess.TimeoutExpired:
            self.p.kill()
            code = self.p.wait()
        self.timer.cancel()
        said = b"" if self.log is not None or kind is None else self.p.stderr.read(4000)
        for f in (self.p.stdout, self.p.stderr):
            if f:
                f.close()
        if self.over:
            raise Away(f"{self.c['host']} did not answer in time", lost=self.began) from e
        if isinstance(e, BrokenPipeError) or isinstance(e, Away) and not str(e):
            why = " ".join(said.decode("utf-8", "replace").split())[-300:]
            raise Away(f"the connection to {self.c['host']} was lost while it built" if self.began else
                       f"{self.c['host']} does not answer" + (f": {why}" if why else f" (ssh ended with {code})"), lost=self.began) from e


def hello(ctx, c: dict) -> dict:
    """What that machine is, and that it can begin a build now. Away: not now, and why. Refused: not at all."""
    with Link(ctx, c, None, HELLO_S) as link:
        link.say({"v": V, "do": "hello", "platform": machine.platform()})
        return link.hear()


def build(ctx, c: dict, job: dict, minutes: int, src: Path, img, log, step, root: Path) -> dict:
    """The image of `job` into the open file `img`; what that machine says of it. `src`: the tar that the build gets. `root`: the build directory."""
    mark = root / LINK
    try:
        return _build(ctx, c, job, minutes, src, img, log, step, root)
    except Away as e:
        if e.lost and not mark.exists():
            raise Refused("it was stopped (pctl build stop)") from e
        raise
    finally:
        mark.unlink(missing_ok=True)


def _build(ctx, c: dict, job: dict, minutes: int, src: Path, img, log, step, root: Path) -> dict:
    with Link(ctx, c, log, 2 * minutes * 60 + MARGIN_S) as link:
        with src.open("rb") as f:
            size = os.fstat(f.fileno()).st_size
            link.say({"v": V, "do": "build", "platform": machine.platform(), "size": size, "job": wire(job, minutes)})
            went = link.hear()
            safefs.write_atomic(root / LINK, str(link.p.pid), {root})
            link.began = True
            step("sending the source")
            try:
                shutil.copyfileobj(f, link.p.stdin, CHUNK)
                link.p.stdin.flush()
            except BrokenPipeError:
                link.hear()                                                  # it says why it takes no more
                raise
        step("the build on " + c["host"])
        got = link.hear()
        step("bringing the image in")
        left = got.get("size")
        if not isinstance(left, int) or left <= 0:
            raise Refused(f"{c['host']} sent no image")
        room = os.fstatvfs(img.fileno())
        if left > room.f_bavail * room.f_frsize - KEEP_FREE:
            raise Refused(f"the image is {left / 1e9:.1f} GB on its way, and this server's disk has no room for it")
        while left:
            b = link.p.stdout.read(min(CHUNK, left))
            if not b:
                raise Away("")
            img.write(b)
            left -= len(b)
    return {"isolation": str(went.get("isolation"))[:20], "base": went.get("base"), "steps": {str(k)[:20]: float(v) for k, v in list((got.get("steps") or {}).items())[:12]}}
