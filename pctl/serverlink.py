"""This server in another one's Bridge (docs/servers.md): the end that answers.

`accept NAME --role read|deploy` lets the server that has that key ask here how this one is, and with `deploy` for four changes: a deploy, a
release's yes, a way back, a restart. sshd's forced command names who asks and what it may, so neither is the other side's to say. A change is
the command a person types here: the same rules, the same lock, the same records, with the other server and its person as the one who asked.
"""
from __future__ import annotations

import contextlib
import json
import os
import re
import select
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import rootcall
import servers
import sshpair

AUTHORIZED = sshpair.AUTHORIZED
LINE_MAX = 4096
WAIT = 30                            # seconds for whatever else changes this server
SILENCE = 30                         # seconds for the question, which is one line
FINDINGS = 30
BY_RE = re.compile(r"[A-Za-z0-9_.@+-]{1,80}")


def _name(p, said) -> str:
    if not servers.NAME_RE.fullmatch(str(said or "")):
        raise p.PctlError("the other server's name: small letters, digits and dashes, beginning with a letter, at most 31 characters")
    return said


def accept(p, ctx, name: str, key: str, from_addr: str, role: str, authorized: Path = AUTHORIZED) -> dict:
    name = _name(p, name)
    if role not in ("read", "deploy"):
        raise p.PctlError("--role: read (it sees how this server is) or deploy (it also deploys, goes back and restarts here)")
    try:
        k, src = sshpair.key(key, "pctl servers add"), sshpair.host(from_addr, "--from: ")
        fp = sshpair.let_in(p, k, src, f"servers serve {name} {role}", servers.MARK, authorized, instead_of=f"servers serve {name} ")
    except sshpair.Wrong as e:
        raise p.PctlError(str(e)) from e
    ctx.event("server.let_in", server=name, source=src, role=role)
    return {"name": name, "from": src, "role": role, "host_key_fingerprint": fp}


def refuse(p, ctx, name: str | None, authorized: Path = AUTHORIZED) -> dict:
    n = sshpair.shut_out(p, servers.MARK, authorized, f"servers serve {_name(p, name)} " if name else "servers serve ")
    if n:
        ctx.event("server.shut_out", server=name or "all", servers=n)
    return {"removed": n}


def accepted(authorized: Path = AUTHORIZED) -> list[dict]:
    """The servers whose Bridge may ask here."""
    out = []
    for line in sshpair.lines(authorized):
        m = re.match(r'restrict,from="([^"]{1,253})",command="[^" ]{1,200} servers serve ([a-z0-9-]{1,31}) (read|deploy)" ', line)
        if m and sshpair.ours(line, servers.MARK):
            out.append({"name": m[2], "from": m[1], "role": m[3]})
    return out


# ------------------------------------------------------------------------------------------------------------- how this one is
def summary(p, ctx, role: str) -> dict:
    import holds
    import product
    import standbycare
    import standbyrole
    st = p.status(ctx)
    findings = p.doctor_findings(ctx, st=st, cap=p.capacity(ctx, st), fast=True)
    pair = standbycare.role(p, ctx)
    apps = []
    for a in st["apps"]:
        cs = a.get("containers") or []
        waits, back = holds.pending(p, ctx, a["app"], a["env"]), holds.way_back(p, ctx, a["app"], a["env"])
        apps.append({**{k: a.get(k) for k in ("app", "env", "release", "since", "source", "private")}, "hosts": a.get("hosts") or [],
                     "healthy": sum(c.get("state") == "running" and c.get("health") in (None, "", "healthy") for c in cs), "of": len(cs), "restarts": sum(c.get("restarts") or 0 for c in cs),
                     "waits": waits and {"release": waits["release"], "reasons": waits["reasons"]}, "note": (a.get("waiting") or {}).get("why") or "",
                     "back": back["release"], "back_why": back.get("why"), "back_next": back.get("next")})
    return {"name": product.instance(ctx.p)["name"], "version": p.VERSION, "role": role, "ts": st["ts"], "bridge": _bridge(p, ctx), "apps": apps, "host": st["host"], "docker": st.get("docker"),
            "proxy": st.get("proxy"), "not_serving": [{k: r.get(k) for k in ("app", "env", "said", "next")} for r in st.get("not_serving") or []],
            "findings": [{"severity": f["severity"], "title": f["title"]} for f in findings[:FINDINGS]], "findings_total": len(findings),
            "waiting": standbyrole.headline(pair.get("standby") or {}) if pair.get("waiting") else ""}


def _bridge(p, ctx) -> str | None:
    """The name Bridge answers on for a browser anywhere: one behind Cloudflare Access, or that of the web sign-in."""
    import weblogin
    with contextlib.suppress(OSError, ValueError, KeyError, TypeError):
        edge = (p.edge_state(ctx).get("console") or {}).get("console_hosts") or ctx.p.get("console_hosts") or []
        return next(iter(edge), None) or weblogin.host(weblogin.load())
    return None


# ------------------------------------------------------------------------------------------------------------- what it is asked
def serve(p, ctx, name: str, role: str, commands: dict, inp: int = 0, out: int = 1) -> int:
    """What sshd starts here for that server: one question on the way in, one answer on the way out. `commands`: the CLI's own functions."""
    if not servers.NAME_RE.fullmatch(name) or role not in ("read", "deploy"):
        raise p.PctlError("pctl servers serve is what sshd starts for another server (pctl servers accept)")
    answer = os.dup(out)
    with _own_ends(role == "deploy"):                                   # who may only look is told no more than the answer
        got = _answer(p, ctx, name, role, _line(inp), commands)
        with contextlib.suppress(OSError):                              # it is gone: what was done is in this server's own records
            _all(answer, json.dumps(got, default=str).encode() + b"\n")
    os.close(answer)
    return 0 if got["ok"] else 1


def _all(fd: int, data: bytes) -> None:
    while data:
        data = data[os.write(fd, data):]


@contextlib.contextmanager
def _own_ends(tell: bool):
    """Whatever this or a program of it writes goes to the other server while that is there, and to nowhere once it is not: a deploy that has
    begun goes on to its end. Without this its next line would end it, half way."""
    there = os.dup(2)
    was = os.dup(1)
    r, w = os.pipe()

    def pass_on() -> None:
        gone = not tell
        while b := os.read(r, 65536):
            if not gone:
                try:
                    _all(there, b)
                except OSError:
                    gone = True
    t = threading.Thread(target=pass_on, daemon=True)
    t.start()
    sys.stdout.flush()
    sys.stderr.flush()
    os.dup2(w, 1)
    os.dup2(w, 2)
    os.close(w)
    try:
        yield
    finally:
        for f in (sys.stdout, sys.stderr):
            with contextlib.suppress(OSError):
                f.flush()
        os.dup2(was, 1)
        os.dup2(there, 2)                                               # the last writers of that pipe: `pass_on` reads its end
        t.join(5)
        for fd in (was, *(() if t.is_alive() else (r, there))):          # a program it left behind may still write there
            os.close(fd)


def _line(fd: int) -> bytes:
    got = b""
    while len(got) < LINE_MAX and select.select([fd], [], [], SILENCE)[0] and (b := os.read(fd, 1)) and b != b"\n":
        got += b
    return got


def _answer(p, ctx, name: str, role: str, raw: bytes, commands: dict) -> dict:
    try:
        q = json.loads(raw)
    except ValueError:
        return {"ok": False, "error": "this key is for `pctl servers` of another server, and starts nothing else"}
    if not isinstance(q, dict) or q.get("v") != servers.V:
        return {"ok": False, "error": f"this server has {p.PRODUCT['name']} {p.VERSION}, which does not know what was asked", "hint": "both servers need a version of the same generation"}
    do = q.get("do")
    try:
        if do == "look":
            return {"ok": True, "result": summary(p, ctx, role)}
        if do not in servers.ACTS or do not in commands:
            return {"ok": False, "error": "that is nothing another server can ask for here"}
        if role != "deploy":
            return {"ok": False, "error": f"{name} may only look at this server",
                    "hint": "on this server: pctl servers accept again, with --role deploy"}
        return _change(p, ctx, name, do, q, commands[do])
    except (p.PctlError, OSError, ValueError) as e:
        return {"ok": False, "error": str(e)[:600], "hint": getattr(e, "hint", None)}
    except Exception as e:  # noqa: BLE001 - the server that asked is told; the journal here has where it was
        import unexpected
        return {"ok": False, **unexpected.answer(p, "a question of another server failed", e, server=name, do=str(do)[:20])}


def _turn(p, ctx) -> None:
    """The platform's own passes take the lock for seconds, again and again: those are waited for. A deploy of somebody else is said."""
    end = time.monotonic() + WAIT
    while True:
        try:
            with p.locked(ctx, blocking=False):
                return
        except BlockingIOError:
            if time.monotonic() >= end:
                raise
        time.sleep(0.5)


def _change(p, ctx, name: str, do: str, q: dict, command) -> dict:
    app, env, release, by = (q.get(k) for k in ("app", "env", "release", "by"))
    if not (isinstance(app, str) and isinstance(env, str)):
        raise ValueError("an app and an environment are needed")
    p.validate_target(app, env)
    if release is not None and not (isinstance(release, str) and servers.RID_RE.fullmatch(release)):
        raise ValueError("that is no release")
    if do == "approve" and not release:
        raise ValueError("the release that is approved is needed")
    who = f"server:{name}/{by if isinstance(by, str) and BY_RE.fullmatch(by) else 'unknown'}"
    ctx.actor = who
    words = [app, env, *([release] if release else [])]
    rec = {"action": f"{do} for another server", "words": words, "asserted_by": who, "unit": None}
    rootcall.record(ctx, {"phase": "asked", **rec})                     # durable before the change, as for Bridge's own; an OSError is the answer
    said: list = []
    out = {"ok": False, "error": "it stopped before it answered"}
    try:
        _turn(p, ctx)
        command(ctx, SimpleNamespace(app=app, env=env, release=release, to=release, schema_changed_ok=q.get("schema_changed_ok") is True, dry_run=False, approve=False),
                lambda obj, text=None: said.append(obj))
        out = {"ok": True, "result": said[-1] if said else None}
    except BlockingIOError:
        out = {"ok": False, "busy": True, "error": "another operation is in progress there - retry in a moment"}
    except p.RollbackHeld as e:
        out = {"ok": False, "error": str(e), "hint": e.hint, "schema": e.check}
    except (p.PctlError, ValueError) as e:
        out = {"ok": False, "error": str(e), "hint": getattr(e, "hint", None)}
    finally:
        rootcall.audit(ctx, f"{do} for another server", words, who, out, via="ssh")
        with contextlib.suppress(OSError):
            rootcall.record(ctx, {"phase": "answered", **rec, "ok": bool(out["ok"]), "error": None if out["ok"] else str(out["error"])[:200]})
    return out
