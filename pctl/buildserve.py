"""Builds for another server (docs/remote-builds.md): the machine that has the memory and the processors for them.

`accept` lets one server's key start `pctl build serve` here, and nothing else (sshd's forced command, from that server's address
only). `serve` is that command: it says whether a build can begin now, takes the source, builds it with this machine's own builder
(builder.py: its VM or its container, its limits, its firewall, a cache of its own for each app of each server) and sends the image
back. It keeps no key of the other server, nothing of the source, and has no way to it.

The other server is not trusted here either: what it asks for is checked field by field, a build of its has the limits this machine
has for its own, and it learns nothing about the others. When its end of the pipe closes, nobody waits for the build and it ends.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import select
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import buildaway
import builder as bd
import clock
import machine
import safefs
import sshpair

MARK = "paas-build-for"
AUTHORIZED = sshpair.AUTHORIZED
SOURCE_MAX = 8 << 30
MINUTES = (5, 180)                   # as build_timeout in a paas.toml
SILENCE = 120                        # seconds without a byte of what was announced
KEEP_DAYS = 90                       # of `served`: a cache that is older is gone by builder's own rule


# --------------------------------------------------------------------------------------------------- the two ends are made known to each other
@contextlib.contextmanager
def _pairing():
    try:
        yield
    except sshpair.Wrong as e:
        raise bd.BuildError(str(e)) from e


def remote(p, ctx, host: str, port: int = 22, fingerprint: str | None = None) -> dict:
    """`pctl build remote HOST`: first what to do on that machine; with its fingerprint, the builds of this server go there."""
    kd = buildaway.key_dir(ctx)
    with _pairing():
        host = sshpair.host(host)
        sshpair.port(port)
        pub = sshpair.own_key(p, kd, MARK)
        line, fp = sshpair.scanned(p, host, port)
    c = {"host": host, "port": port, "fingerprint": fp}
    if fingerprint is None:
        return {**c, "state": "not used yet", "on_the_other": f"sudo pctl build accept --key '{pub}' --from {sshpair.seen_as(c) or sshpair.NAT}",
                "then": f"pctl build remote {host}{'' if port == 22 else f' --port {port}'} --fingerprint SHA256:... with what that command prints"}
    with _pairing():
        sshpair.same(host, fp, fingerprint)
    p.write_atomic(kd / "known_hosts", line + "\n", mode=0o600)
    said = buildaway.hello(ctx, c)
    p.write_atomic(buildaway.conf_path(ctx), json.dumps({**c, "since": p.iso()}, indent=1) + "\n", mode=0o644)       # Bridge says where builds run
    ctx.event("build.remote", host=host, port=port, fingerprint=fp)
    return {**c, "state": "used", **{k: said.get(k) for k in ("version", "isolation", "platform", "memory_mb")}}


def look(ctx) -> dict | None:
    """Where this server's builds run, and what is to be said of that machine now."""
    if not (c := buildaway.conf(ctx)):
        return None
    try:
        return {**c, "state": "answers", **{k: v for k, v in buildaway.hello(ctx, c).items() if k in ("version", "isolation", "memory_mb")}}
    except (buildaway.Away, buildaway.Refused) as e:
        return {**c, "state": str(e)}


def off(ctx) -> dict:
    c = buildaway.conf_path(ctx)
    was = c.exists()
    c.unlink(missing_ok=True)
    if was:
        ctx.event("build.remote_off")
    return {"state": "off", "was": was, "keys": str(buildaway.key_dir(ctx))}


def accept(p, ctx, key: str, from_addr: str, authorized: Path = AUTHORIZED, log=print) -> dict:
    """`pctl build accept`: this machine builds for the server that has this key, once it has shown that it can build at all."""
    with _pairing():
        k, src = sshpair.key(key, "pctl build remote"), sshpair.host(from_addr, "--from: ")
    P = bd.Paths(ctx)
    P.make()
    with bd.worker_lock(P, wait=True):
        if why := bd.ready(p, ctx, P, log):
            raise bd.BuildError(f"this machine cannot build: {why}")
    who = sshpair.who(k)
    fp = sshpair.let_in(p, k, src, f"build serve {who}", MARK, authorized)
    ctx.event("build.accept", source=src, who=who)
    return {"who": who, "from": src, "host_key_fingerprint": fp, "isolation": bd.isolation(ctx)}


def refuse(p, ctx, authorized: Path = AUTHORIZED) -> dict:
    n = sshpair.shut_out(p, MARK, authorized)
    if n:
        ctx.event("build.accept_off", servers=n)
    return {"removed": n}


# --------------------------------------------------------------------------------------------------- a build for another server
def checked(job, who: str) -> dict:
    """The job as builder.py takes it, made of what was asked for and nothing else. ValueError says what is wrong with it."""
    def need(ok, what: str) -> None:
        if not ok:
            raise ValueError(f"what was sent as the build's {what} is none")
    need(isinstance(job, dict) and isinstance(job.get("cfg"), dict), "request")
    c, app = job["cfg"], job.get("app")
    need(isinstance(app, str) and bd.QUEUE_RE.match(app) and "--" not in app, "app")
    for k in ("commit", "tree"):
        need(isinstance(job.get(k), str) and bd.HEX40.fullmatch(job[k]), k)
    for k in ("dockerfile", "context"):
        need(isinstance(c.get(k), str) and (bd.REL_PATH.match(c[k]) or k == "context" and c[k] == "."), k)
    need(c.get("check_target") is None or isinstance(c["check_target"], str) and bd.TARGET_RE.match(c["check_target"]), "check_target")
    url = c.get("source_url")
    need(isinstance(url, str) and len(url) <= 500 and url.isprintable(), "source")
    minutes = job.get("minutes")
    need(isinstance(minutes, int) and not isinstance(minutes, bool) and MINUTES[0] <= minutes <= MINUTES[1], "time limit")
    mine = f"{app[:40].rstrip('-')}-{hashlib.sha256(f'{who}/{app}'.encode()).hexdigest()[:12]}"          # its cache: no other server's, and none of this one's
    return {"app": mine, "commit": job["commit"], "tree": job["tree"], "recipe": bool(job.get("recipe")), "served": who, "minutes": minutes,
            "cfg": {"dockerfile": c["dockerfile"], "context": c["context"], "check_target": c.get("check_target"), "build_env": bool(c.get("build_env")),
                    "source_url": url}}


class Pipe:
    """The other server at the other end. `inp`: the descriptor its bytes come from; a server that is gone without a word sends none for SILENCE."""
    def __init__(self, inp: int, out, err):
        self.inp, self.out, self.err, self.gone, self.over = inp, out, err, threading.Event(), threading.Event()

    def take(self, n: int) -> bytes:
        return os.read(self.inp, n) if select.select([self.inp], [], [], SILENCE)[0] else b""

    def line(self) -> bytes:
        got = b""
        while len(got) < buildaway.LINE_MAX and (b := self.take(1)) and b != b"\n":
            got += b
        return got

    def say(self, **what) -> None:
        self.out.write(json.dumps(what).encode() + b"\n")
        self.out.flush()

    def watch(self, stop) -> None:
        """Nothing more is to come from it: when the pipe ends all the same, the build does. Again and again, because one step of it can end as
        the next begins."""
        def look() -> None:
            with contextlib.suppress(OSError):
                os.read(self.inp, 1)
            self.gone.set()
            while not self.over.wait(1):
                with contextlib.suppress(OSError, subprocess.SubprocessError, bd.BuildError):          # tried again in a second
                    stop()
        threading.Thread(target=look, daemon=True).start()

    def follow(self, f: Path) -> threading.Thread:
        """The build's log as it grows."""
        def go() -> None:
            with contextlib.suppress(OSError, ValueError), safefs.ropen(f, "rb") as log:
                while True:
                    last = self.over.is_set()
                    while b := log.read(1 << 16):
                        self.err.write(b)
                        self.err.flush()
                    if last:
                        return
                    self.over.wait(0.3)
        t = threading.Thread(target=go, daemon=True)
        t.start()
        return t


def serve(p, ctx, who: str, inp=None, out=None, err=None) -> int:
    pipe = Pipe(sys.stdin.fileno() if inp is None else inp, out or sys.stdout.buffer, err or sys.stderr.buffer)
    P = bd.Paths(ctx)
    bd.leftovers(P)                                      # makes the directories too
    try:
        try:
            asked = json.loads(pipe.line())
        except ValueError:
            raise ValueError("this key is for `pctl build remote` of another server, and starts nothing else") from None
        if not isinstance(asked, dict) or asked.get("v") != buildaway.V:
            raise ValueError(f"this machine has {p.PRODUCT['name']} {p.VERSION}, which does not know what was asked: both servers need the same version")
        if asked.get("platform") != machine.platform():
            raise ValueError(f"this machine builds for {machine.platform()}, and the server that asks is {str(asked.get('platform'))[:40]}")
        job = checked(asked.get("job"), who) if asked.get("do") == "build" else None
        size = asked.get("size")
        if job and not (isinstance(size, int) and 0 < size <= SOURCE_MAX):
            raise ValueError("what was sent as the size of the source is none")
    except ValueError as e:
        pipe.say(refused=str(e)[:600])
        return 1
    with bd.worker_lock(P, wait=False) as got:
        why = "" if got else "another build runs there"
        if got:
            why = bd.ready(p, ctx, P, lambda s: None) or next(iter((bd.not_now(p, ctx, P, None) or ("", "", ""))[2:]), "")
        if not why and job and size > shutil.disk_usage(P.root).free - bd.disk_reserve(ctx):
            why = f"its disk has no room for a source of {size / 1e9:.1f} GB"
        if why:
            pipe.say(wait=why)
            return 0
        mode = bd.isolation(ctx)
        base = bd._read(P.ctr_meta if mode == "container" else P.base_meta, {}).get("created")
        if not job:
            pipe.say(ready=True, version=p.VERSION, isolation=mode, platform=machine.platform(), memory_mb=bd.memory_needed(ctx) - bd.opt(ctx, "build_memory_reserve_mb"),
                     host=socket.gethostname())
            return 0
        pipe.say(go=True, isolation=mode, base=base)
        return _built(p, ctx, P, pipe, job, size, mode)


def _taken(pipe: Pipe, f, left: int) -> bool:
    while left:
        b = pipe.take(min(buildaway.CHUNK, left))
        if not b:
            return False
        f.write(b)
        left -= len(b)
    return True


def _built(p, ctx, P: bd.Paths, pipe: Pipe, job: dict, size: int, mode: str) -> int:
    t0, app, name = time.time(), job["app"], f"served-{job['served']}-{os.getpid()}"
    src, img, logf = (P.tmp / f"{name}.{x}" for x in ("src.tar", "oci.tar", "log"))
    steps: dict[str, float] = {}
    phase, state, why = "sending the source", "failed", ""
    timeout = job["minutes"] * 60

    def step(what: str, t: float, then: str) -> None:
        nonlocal phase
        steps[what], phase = round(time.time() - t, 1), then
    try:
        try:
            with safefs.fopen(src, "wb", bd._TREES) as f:
                if not _taken(pipe, f, size):
                    state = "given up"
                    return 1
        except OSError as e:
            why = f"the source could not be kept there: {e.strerror or e}"
            pipe.say(refused=why, phase=phase)
            return 1
        with safefs.fopen(logf, "wb", bd._TREES) as log:
            pipe.watch(bd.ctr_stop if mode == "container" else lambda: bd._halt(ctx, P, graceful=False))
            follower = pipe.follow(logf)
            try:
                (bd._container_build if mode == "container" else bd._vm_build)(ctx, P, job, src, img, log, timeout, step)
                state = "ok"
            except subprocess.TimeoutExpired:
                why = f"the build took longer than {job['minutes']} minutes (build_timeout)"
            except (bd.BuildError, OSError, ValueError, subprocess.SubprocessError) as e:
                why = bd._short(str(e))
            except Exception as e:  # noqa: BLE001 - the server that asked is told; without an answer it would take the machine for lost
                why = bd._short(f"{type(e).__name__}: {e}")
            finally:
                bd.ended(ctx, P, mode, log)
                log.flush()
                pipe.over.set()
                follower.join(60)
        if pipe.gone.is_set():
            state = "given up"
        elif state == "ok":
            with safefs.ropen(img, "rb") as f:
                pipe.say(ok=True, size=os.fstat(f.fileno()).st_size, steps=steps)
                shutil.copyfileobj(f, pipe.out, buildaway.CHUNK)
                pipe.out.flush()
        else:
            pipe.say(refused=why or "the build failed", phase=phase)
        return 0 if state == "ok" else 1
    except BrokenPipeError:
        state = "given up"
        return 1
    finally:
        pipe.over.set()
        for f in (src, img, logf):
            f.unlink(missing_ok=True)
        _remember(P, app, job["served"])
        ctx.event("build.served", who=job["served"], app=app, commit=job["commit"][:12], state=state, seconds=round(time.time() - t0), **({"reason": why[:200]} if why else {}))
        bd.tidy_caches(p, ctx, locked=True)


def _remember(P: bd.Paths, app: str, who: str) -> None:
    got = {k: v for k, v in bd.served(P).items() if clock.within(v.get("t") or 0, KEEP_DAYS * 86400)}
    bd._write(P.root / bd.SERVED, {**got, app: {"from": who, "t": time.time()}})
