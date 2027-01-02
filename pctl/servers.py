"""Several servers in one Bridge (docs/servers.md): the end of the server whose Bridge shows the others.

Every server goes on by itself: its own state, its own Git, its own accounts and records. This one asks. A question goes over an SSH link that
both sides know each other on (sshpair.py: a key of its own here, the other machine's host key pinned, one command there), and what may be asked
is the other side's to say: it gave this server's name and its role when it took the key (serverlink.py).

What a server said last is kept in the state tree, with the time: Bridge's broker has no way to another server, it reads that. A server that does
not answer is said to be so, with what was last known of it; it is never shown as if that were now. Nothing it sends is trusted: see `clean`.
"""
from __future__ import annotations

import concurrent.futures
import contextlib
import json
import re
import subprocess
import sys
import threading
from pathlib import Path

import clock
import safefs
import sshpair

V = 1
NAME_RE = re.compile(r"[a-z][a-z0-9-]{0,30}")
MARK = "paas-servers"
MOST = 40                            # servers in one Bridge
SAID_MAX = 2 << 20                   # bytes of one answer
LOOK_S, ACT_S = 40, 1140             # seconds for "how are you" and for a change, which may build; root's unit for it here has 1200
EVERY = 300                          # how old an answer is when the minute's timer asks again
AWAY = 900                           # so long without an answer is something to tell a person
ACTS = ("deploy", "approve", "rollback", "restart")


class Away(Exception):
    """It gave no answer: what it did with the question, if anything, is not known here."""


def etc_dir(ctx) -> Path:
    return Path(str(ctx.p.get("age_identity") or "/etc/paas/keys/host.agekey")).parent.parent


def conf_path(ctx) -> Path:
    return etc_dir(ctx) / "servers.json"


def key_dir(ctx) -> Path:
    return etc_dir(ctx) / "keys" / "servers"


def conf(p, ctx) -> dict[str, dict]:
    """{name: {host, port, fingerprint, added}}. A file that cannot be read is not "none": that would be shown as a server that was never there."""
    try:
        return {str(n): {"host": str(c["host"]), "port": int(c["port"]), "fingerprint": str(c["fingerprint"]), "added": str(c.get("added") or "")}
                for n, c in safefs.load_json(conf_path(ctx))["servers"].items() if NAME_RE.fullmatch(str(n))}
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        raise p.PctlError(f"{conf_path(ctx)} cannot be read ({type(e).__name__}: {e})", hint="put it back from a backup, or take it away and add the servers again") from e


def one(p, ctx, name: str) -> dict:
    if c := conf(p, ctx).get(name):
        return c
    raise p.PctlError(f"this server knows no server {str(name)[:40]!r}", hint="pctl servers lists them; pctl servers add NAME HOST")


def _keep(p, ctx, all_: dict) -> None:
    p.write_atomic(conf_path(ctx), json.dumps({"servers": all_}, indent=1) + "\n", mode=0o644)       # names and public keys' prints: Bridge shows them


def record_path(ctx, name: str) -> Path:
    return ctx.state / "servers" / f"{name}.json"


# -------------------------------------------------------------------------------------------------------------------- one question
def ask(ctx, name: str, c: dict, what: dict, seconds: float, tell=None) -> dict:
    """What that server answers: its envelope, {"ok": ...}. `tell`: takes the lines it writes while it works."""
    proc = subprocess.Popen(sshpair.argv(key_dir(ctx), f"{name}.known", c["host"], c["port"]), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    last: list[str] = []
    late = threading.Event()

    def listen() -> None:
        for raw in iter(lambda: proc.stderr.readline(4000), b""):
            line = plain(raw.decode("utf-8", "replace").rstrip("\n"), 600)
            last[:] = [*last[-4:], line]
            if tell:
                tell(line)

    def give_up() -> None:
        late.set()
        proc.kill()
    ear, timer = threading.Thread(target=listen, daemon=True), threading.Timer(seconds, give_up)
    timer.daemon = True
    ear.start()
    timer.start()
    try:
        with contextlib.suppress(BrokenPipeError):
            proc.stdin.write(json.dumps({"v": V, **what}).encode() + b"\n")
            proc.stdin.close()
        raw = proc.stdout.read(SAID_MAX + 1)
        if len(raw) > SAID_MAX:
            proc.kill()
        code = proc.wait()
    finally:
        timer.cancel()
        with contextlib.suppress(OSError):
            proc.kill()
        proc.wait()
        ear.join(5)
        for f in (proc.stdin, proc.stdout, proc.stderr):
            with contextlib.suppress(OSError):
                f.close()
    if late.is_set():
        raise Away(f"{name} did not answer within {seconds:g} seconds")
    try:
        got = json.loads(raw) if len(raw) <= SAID_MAX else None
    except (ValueError, RecursionError):
        got = None
    if isinstance(got, dict) and "ok" in got:
        return got
    if raw:
        raise Away(f"{name} answered with something else than its part of this (is a version of the same generation installed there?)")
    raise Away(f"{name} does not answer: " + (" ".join(last)[-300:] or f"ssh ended with {code}"))


def plain(s: str, most: int) -> str:
    return "".join(c for c in s if c.isprintable())[:most]


def clean(v, depth: int = 0):
    """What came from another machine, as this one takes it: of a size, without control characters, nothing nested for ever."""
    if v is None or isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return v if -1e18 < v < 1e18 else None
    if isinstance(v, str):
        return plain(v, 400)
    if depth > 6:
        return None
    if isinstance(v, list):
        return [clean(x, depth + 1) for x in v[:600]]
    if isinstance(v, dict):
        return {plain(str(k), 60): clean(x, depth + 1) for k, x in list(v.items())[:60]}
    return None


RID_RE = re.compile(r"[0-9a-f]{12,64}")
SEVERITIES = ("critical", "high", "medium", "low", "info")


def _named(p, r: dict) -> bool:
    try:
        return isinstance(r.get("app"), str) and isinstance(r.get("env"), str) and p.validate_target(r["app"], r["env"]) is None
    except p.PctlError:
        return False


def shaped(p, said) -> dict:
    """An answer to "how are you" as everybody after this may use it: rows of apps and environments that are names, numbers that are numbers."""
    d = clean(said) if isinstance(said, dict) else {}
    text = lambda v: v if isinstance(v, str) else ""                                     # noqa: E731
    number = lambda v: v if isinstance(v, (int, float)) and not isinstance(v, bool) else None      # noqa: E731
    release = lambda v: v if isinstance(v, str) and RID_RE.fullmatch(v) else None        # noqa: E731

    def rows(k: str) -> list[dict]:
        return [r for r in (d.get(k) if isinstance(d.get(k), list) else []) if isinstance(r, dict) and _named(p, r)]

    apps = []
    for r in rows("apps"):
        waits = r.get("waits") if isinstance(r.get("waits"), dict) and release(r["waits"].get("release")) else None
        apps.append({**{k: r[k] for k in ("app", "env")}, **{k: text(r.get(k)) for k in ("since", "source", "note", "back_why", "back_next")}, "release": release(r.get("release")),
                     "back": release(r.get("back")), "hosts": [h for h in r.get("hosts") or [] if isinstance(h, str) and p.HOST_RE.match(h)] if isinstance(r.get("hosts"), list) else [],
                     "private": r.get("private") is True, "healthy": number(r.get("healthy")) or 0, "of": number(r.get("of")) or 0, "restarts": number(r.get("restarts")) or 0,
                     "waits": waits and {"release": waits["release"], "reasons": [text(x) for x in waits.get("reasons") or []][:10] if isinstance(waits.get("reasons"), list) else []}})
    host = d.get("host") if isinstance(d.get("host"), dict) else {}
    bridge = text(d.get("bridge")).lower()
    return {"name": text(d.get("name")), "version": text(d.get("version")), "role": d["role"] if d.get("role") in ("read", "deploy") else "read", "ts": text(d.get("ts")),
            "bridge": bridge if p.HOST_RE.match(bridge) else None, "apps": apps, "host": {k: number(host.get(k)) for k in ("mem_total", "mem_available", "disk_total", "disk_free")},
            "docker": d.get("docker") is not False, "proxy": d.get("proxy") is not False, "waiting": text(d.get("waiting")),
            "not_serving": [{**{k: r[k] for k in ("app", "env")}, **{k: text(r.get(k)) for k in ("said", "next")}} for r in rows("not_serving")],
            "findings": [{"severity": f["severity"], "title": f["title"]} for f in (d.get("findings") if isinstance(d.get("findings"), list) else [])
                         if isinstance(f, dict) and f.get("severity") in SEVERITIES and isinstance(f.get("title"), str)][:30],
            "findings_total": number(d.get("findings_total")) or 0}


# ------------------------------------------------------------------------------------------------------------ how the others are
def _look(p, ctx, name: str, c: dict) -> dict:
    was = kept(ctx, name)
    now = p.iso()
    try:
        got = ask(ctx, name, c, {"do": "look"}, LOOK_S)
        if not got["ok"]:
            raise Away(f"{name} said: {plain(str(got.get('error')), 300)}")
        rec = {"at": now, "asked": now, "said": shaped(p, got.get("result"))}
    except (Away, OSError) as e:
        rec = {**was, "asked": now, "failed": plain(str(e), 400), "since": was.get("since") if was.get("failed") else now}
    f = record_path(ctx, name)
    p.ensure_dir(f.parent, 0o755)
    p.write_atomic(f, json.dumps(rec))
    return {"name": name, **c, **rec}


def look(p, ctx, only: str | None = None) -> list[dict]:
    """As root: every server is asked, all at once, and what it said is kept. One that does not answer takes nobody's time but its own."""
    all_ = {only: one(p, ctx, only)} if only else conf(p, ctx)
    with contextlib.suppress(OSError):
        for f in (ctx.state / "servers").glob("*.json"):
            if f.stem not in conf(p, ctx):
                f.unlink()
    if not all_:
        return []
    with concurrent.futures.ThreadPoolExecutor(min(len(all_), 10)) as pool:
        return list(pool.map(lambda x: _look(p, ctx, *x), sorted(all_.items())))


def look_when_due(p, ctx) -> None:
    """From the minute's timer."""
    if any(not clock.within(kept(ctx, n).get("asked"), EVERY, p.now()) for n in conf(p, ctx)):
        look(p, ctx)


def kept(ctx, name: str) -> dict:
    try:
        rec = safefs.load_json(record_path(ctx, name), SAID_MAX + 65536)
        return rec if isinstance(rec, dict) else {}
    except (OSError, ValueError):
        return {}


def known(p, ctx) -> list[dict]:
    """Every server with what it said last, from the state tree: for Bridge, and for the doctor."""
    return [{"name": n, "host": c["host"], "port": c["port"], **kept(ctx, n)} for n, c in sorted(conf(p, ctx).items())]


# ------------------------------------------------------------------------------------------------------------ a change over there
def act(p, ctx, name: str, do: str, app: str, env: str, who: str, release: str | None = None, schema_changed_ok: bool = False, tell=None) -> dict:
    """Asks that server for a change, and waits. It decides by its own state and its own rules, under its own lock, and writes down who asked."""
    if do not in ACTS:
        raise p.PctlError(f"{do!r} is none of {', '.join(ACTS)}")
    p.validate_target(app, env)
    c = one(p, ctx, name)
    by = who.split(":", 1)[-1]
    say = tell or (lambda s: print(f"{name}: {s}", file=sys.stderr, flush=True))
    try:
        got = ask(ctx, name, c, {"do": do, "app": app, "env": env, "release": release, "schema_changed_ok": bool(schema_changed_ok), "by": by}, ACT_S, tell=say)
    except (Away, OSError) as e:
        ctx.event("server.lost", server=name, action=do, app=app, env=env, by=who, reason=str(e)[:300])
        raise p.PctlError(f"{e}. Whether {name} did it is not known here", hint=f"look before you ask again: pctl servers, and on {name}: pctl releases {app} {env}") from e
    ctx.event("server.asked", server=name, action=do, app=app, env=env, by=who, ok=bool(got["ok"]), **({} if got["ok"] else {"error": plain(str(got.get("error")), 300)}))
    with contextlib.suppress(p.PctlError):
        _look(p, ctx, name, c)
    if got["ok"]:
        return {"server": name, "result": clean(got.get("result"))}
    error, hint = plain(str(got.get("error") or "it did not say why"), 600), got.get("hint") and plain(str(got["hint"]), 400)
    if got.get("busy"):
        raise BlockingIOError(f"{name}: {error}")
    if isinstance(got.get("schema"), dict):
        raise p.RollbackHeld(f"{name}: {error}", clean(got["schema"]), hint=hint)
    raise p.PctlError(f"{name}: {error}", hint=hint)


# ------------------------------------------------------------------------------------------------------------ made known to each other
def add(p, ctx, name: str, host: str, port: int = 22, fingerprint: str | None = None) -> dict:
    """`pctl servers add NAME HOST`: first what to do on that server; with its fingerprint, it is one of this Bridge's."""
    import product
    name = str(name or "")
    if not NAME_RE.fullmatch(name):
        raise p.PctlError("the server's name: small letters, digits and dashes, beginning with a letter, at most 31 characters")
    all_ = conf(p, ctx)
    if name not in all_ and len(all_) >= MOST:
        raise p.PctlError(f"one Bridge shows {MOST} other servers at most")
    kd = key_dir(ctx)
    try:
        host = sshpair.host(host)
        sshpair.port(port)
        pub = sshpair.own_key(p, kd, MARK)
        line, fp = sshpair.scanned(p, host, port)
        if fingerprint is not None:
            sshpair.same(host, fp, fingerprint)
    except sshpair.Wrong as e:
        raise p.PctlError(str(e)) from e
    c = {"host": host, "port": port, "fingerprint": fp}
    if fingerprint is None:
        me = (re.search(r"[a-z][a-z0-9-]{0,30}", product.instance(ctx.p)["id"].lower()) or ["bridge"])[0]
        return {"name": name, **c, "state": "not added yet",
                "on_the_other": f"sudo pctl servers accept {me} --key '{pub}' --from {sshpair.seen_as(c) or sshpair.NAT} --role deploy",
                "then": f"pctl servers add {name} {host}{'' if port == 22 else f' --port {port}'} --fingerprint SHA256:... with what that command prints"}
    if twice := next((n for n, x in all_.items() if n != name and x["fingerprint"] == fp), None):
        raise p.PctlError(f"{host} is the server {twice} already", hint=f"pctl servers remove {twice} first, to give it another name")
    known_ = kd / f"{name}.known"
    was = safefs.read_text(known_) if known_.exists() else None
    p.write_atomic(known_, line + "\n", mode=0o600)
    try:
        got = ask(ctx, name, c, {"do": "look"}, LOOK_S)
        if not got["ok"]:
            raise Away(f"{name} said: {plain(str(got.get('error')), 300)}")
    except Away as e:
        known_.unlink() if was is None else p.write_atomic(known_, was, mode=0o600)
        raise p.PctlError(f"{e}. It was not added") from e
    _keep(p, ctx, {**all_, name: {**c, "added": p.iso()}})
    ctx.event("server.added", server=name, host=host, port=port, fingerprint=fp)
    rec = _look(p, ctx, name, c)
    return {**rec, "state": "added", "role": (rec.get("said") or {}).get("role")}


def remove(p, ctx, name: str) -> dict:
    c = one(p, ctx, name)
    _keep(p, ctx, {n: x for n, x in conf(p, ctx).items() if n != name})
    (key_dir(ctx) / f"{name}.known").unlink(missing_ok=True)
    record_path(ctx, name).unlink(missing_ok=True)
    ctx.event("server.removed", server=name, host=c["host"])
    return {"removed": name, "host": c["host"]}
