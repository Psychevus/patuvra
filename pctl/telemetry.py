"""Sending what this server knows to a collector of the owner's (`pctl telemetry`, docs/telemetry.md), in OpenTelemetry's form (otlp.py): each event,
each deploy, and each request that the front door answered for an app.

Off until an address is set, and then nothing of this is even imported. The minute's run reads what the event log and the access log have since the
last time and sends it. How far it came is written down only after the receiver took a batch: an address that is away for an hour costs nothing but
time, and what is sent twice carries the same ids. What was never sent, because the logs were turned over meanwhile, and what the receiver refused is
counted, and the doctor names it."""
from __future__ import annotations

import contextlib
import glob
import gzip
import ipaddress
import json
import os
import re
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

import clock
import issues
import notify
import otlp
import safefs
from product import PRODUCT

STATE, HEADERS = "telemetry.json", "otlp-headers"
ACCESS_LOG = "/var/log/paas-edge/access.log"
PASS_S, REACHED_S = 10.0, 5                          # of one minute's run; to reach the address (and twice that for its answer)
BATCH, BYTES = 1000, 2 << 20                          # lines read for one request
APART = (60, 120, 300, 900)                           # seconds until it is asked again, after the first, second ... failure
AGAIN = (408, 429, 502, 503, 504)                     # what OTLP says to send again; anything else would be refused again
UNSET = (301, 302, 303, 307, 308, 401, 403, 404, 405)      # the address or its key is not right: nothing of the batch is to blame
LARGE, CUTS = (400, 413), 60                          # answers that a smaller request may not get (OpenTelemetry's own collector says 400 to one that is too large);
                                                      # and how many of them in one run, before the next ones count as refused whole
LATE_S = 900
KINDS = {"events": "logs", "deploys": "traces", "requests": "traces"}
NAME, SAID = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,100}"), re.compile(r"[\x21-\x7e](?:[\x20-\x7e]{0,4000}[\x21-\x7e])?")


class TelemetryError(Exception):
    pass


def check_url(url: str) -> str:
    """https anywhere; plain http to this machine, or to a private address."""
    url = url.strip().rstrip("/")
    u = urllib.parse.urlsplit(url)
    if re.search(r"/v1/(traces|logs|metrics)$", u.path):
        raise TelemetryError("give the address without /v1/traces: this server adds it, and /v1/logs")
    with contextlib.suppress(ValueError):
        near = u.hostname == "localhost" or ipaddress.ip_address(u.hostname or "").is_private
        if u.scheme == "http" and near and not u.query and not u.username:
            return url
    if u.scheme != "https" or not u.hostname or u.query or u.username:
        raise TelemetryError("the address must be https://… (plain http only to this machine or to a private address), without a query and without a password in it")
    return url


def share(said) -> float:
    """all, errors, none, or a share like 0.1. Errors are sent whatever the share."""
    if said in (None, "", "all"):
        return 1.0
    if said == "errors":
        return 0.0
    try:
        n = float(said)
    except (TypeError, ValueError):
        n = -1
    if not 0 < n <= 1 or isinstance(said, bool):
        raise TelemetryError("requests: all, errors, none, or a share between 0 and 1 (0.1 sends one in ten, and every error)")
    return n


def settings(conf: dict) -> dict | None:
    """From platform.toml; None when there is no address."""
    if not conf.get("otlp_url"):
        return None
    asked = conf.get("otlp_requests") or "all"
    return {"url": str(conf["otlp_url"]).rstrip("/"), "requests": None if asked == "none" else share(asked), "asked": asked, "events": conf.get("otlp_events", True) is not False}


def headers_file(p):
    return p.CONF_PATH.parent / "keys" / HEADERS


def parse_headers(text: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        name, colon, said = (x.strip() for x in line.partition(":"))
        if not colon or not NAME.fullmatch(name) or not SAID.fullmatch(said):
            raise TelemetryError("headers are lines like `Authorization: Bearer …`, one for each")
        if name.lower() in ("content-type", "content-encoding", "content-length", "host", "user-agent"):
            raise TelemetryError(f"{name} is set by this server")
        out[name] = said
    return out


def headers(p) -> dict[str, str]:
    try:
        return parse_headers(safefs.read_text(headers_file(p)))
    except FileNotFoundError:
        return {}


def read(ctx) -> dict:
    """How far it came. A damaged record begins anew at the end of the logs, and says that something was left out."""
    try:
        d = safefs.load_json(ctx.state / STATE, limit=65536)
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        d = None
    return d if isinstance(d, dict) and isinstance(d.get("at", {}), dict) else {"lost": {"why": "the record of what was sent could not be read"}}


def _files(path: str) -> list[tuple[int, str]]:
    """(inode, name), the oldest first: what the log was before it was turned over, and the log."""
    stem, ext = os.path.splitext(path)
    out = []
    for f in [*glob.glob(glob.escape(stem) + "-*" + ext), path + ".1", path]:
        with contextlib.suppress(OSError):
            st = os.stat(f)
            out.append((f == path, st.st_mtime, st.st_ino, f))
    return [(ino, f) for _, _, ino, f in sorted(out)]


def _end(path: str) -> dict:
    try:
        st = os.stat(path)
    except OSError:
        return {"ino": 0, "off": 0}
    return {"ino": st.st_ino, "off": st.st_size}


def _path(ctx, kind: str) -> str:
    return ACCESS_LOG if kind == "requests" else str(ctx.state / "events.jsonl")


def _begin(ctx, conf: dict, at: dict, now: float) -> dict:
    """How far each kind that is sent came; one that was not sent so far begins with what is new now."""
    on = [k for k in KINDS if (conf["events"] if k != "requests" else conf["requests"] is not None)]
    return {k: at.get(k) or {**_end(_path(ctx, k)), "ts": now} for k in on}


def _batch(path: str, cur: dict, most: int) -> tuple[list[tuple[int, int, bytes]], dict, bool]:
    """The next whole lines with where each stands, the place after them, and whether some before them are gone for good."""
    files, gone = _files(path), False
    first = next((i for i, (ino, _) in enumerate(files) if ino == cur["ino"]), None)
    if first is None:
        first, cur, gone = 0, {"ino": files[0][0] if files else 0, "off": 0}, bool(cur["ino"])           # no inode: there was no log yet
    for ino, f in files[first:]:
        off, out, size = cur["off"] if ino == cur["ino"] else 0, [], 0
        with contextlib.suppress(FileNotFoundError), safefs.ropen(f, "rb") as h:
            if os.fstat(h.fileno()).st_size < off:                                                       # cut short by somebody: what is in it now is new
                off, gone = 0, True
            h.seek(off)
            for raw in h:
                if not raw.endswith(b"\n") or len(out) >= most or size + len(raw) > BYTES and out:
                    break
                out.append((ino, off, raw))
                off, size = off + len(raw), size + len(raw)
        if out:
            return out, {"ino": ino, "off": off}, gone
        cur = {"ino": ino, "off": off}
    return [], cur, gone


def _events(lines, kind: str, learn) -> tuple[dict, list[float]]:
    groups, times = {}, []
    for ino, off, raw in lines:
        try:
            ev = json.loads(raw)
            t = clock.epoch(ev.get("ts")) if isinstance(ev, dict) else None
        except ValueError:
            continue                                                                                     # a torn line: readers leave it out everywhere
        if t is None:
            continue
        times.append(t)
        if kind == "deploys":
            item, service = otlp.deploy(ev, t), str(ev.get("app"))
        else:
            told = ev.get("event") in notify.EVENTS
            title, text, prio = notify.message(ev) if told else ("", "", None)
            item, service = otlp.record(ev, t, prio, f"{title}: {text}" if told else "", ino, off), str(ev.get("app") or PRODUCT["id"])
        if item:
            if ev.get("app") and ev.get("env"):
                learn(str(ev["app"]), str(ev["env"]))
            groups.setdefault((service, ev.get("env") if ev.get("app") else None), []).append(item)
    return groups, times


def _requests(p, ctx, lines, part: float, learn) -> tuple[dict, list[float]]:
    import routing
    names = {str(h).lower(): tuple(key.split("/", 1)) for key, r in (p.routes_table(ctx) or {}).items() for h in r.get("hosts") or []}
    groups, times = {}, []
    for ino, off, raw in lines:
        if b'"http.log.access' not in raw:
            continue
        try:
            rec = json.loads(raw)
            span = otlp.request(rec, routing.AGAIN, ino, off)
        except (ValueError, TypeError, AttributeError):
            continue
        if not span:
            continue
        times.append(rec["ts"])
        host = next((a["value"]["stringValue"] for a in span["attributes"] if a["key"] == "server.address"), "").lower()
        who = names.get(host) or names.get("*." + host.partition(".")[2])
        if who and (otlp.failed(span) or otlp.kept(span["traceId"], part)):            # to a name that no app has: somebody trying doors
            learn(*who)
            groups.setdefault((f"{who[0]}-edge", who[1]), []).append(span)
    return groups, times


def _said(p, item: dict) -> str:
    """A span or a record as it leaves: without what is known to be a secret, or looks like one. One at a time, and read again, because a shape that
    begins in one text and ends in another (a private key's first line here, its last there) takes with it what is between them."""
    said = p.redact(json.dumps(item, ensure_ascii=False))
    try:
        json.loads(said)
        return said
    except ValueError:
        return json.dumps(_each(p.redact, item), ensure_ascii=False)


def _each(redact, v):
    return {k: _each(redact, x) for k, x in v.items()} if isinstance(v, dict) else [_each(redact, x) for x in v] if isinstance(v, list) else redact(v) if isinstance(v, str) else v


def _post(p, conf: dict, signal: str, groups: dict, timeout: float = REACHED_S) -> dict:
    """`took`: all, or all but `refused`; else `later` (with `wait`), `unset` or `never`, and why."""
    said = otlp.body(signal, {k: [_said(p, x) for x in v] for k, v in groups.items()}, socket.gethostname(), PRODUCT["id"], p.VERSION)
    req = urllib.request.Request(f"{conf['url']}/v1/{signal}", data=gzip.compress(said.encode(), 5), method="POST",
                                 headers={"User-Agent": f"{PRODUCT['id']}-otlp", "Content-Type": "application/json", "Content-Encoding": "gzip", **conf.get("headers", {})})
    try:
        with notify.opener().open(req, timeout=timeout) as r:
            answer = r.read(1 << 16)
        with contextlib.suppress(ValueError):
            n, why = otlp.rejected(signal, json.loads(answer))
            return {"did": "took", "refused": n, "why": why}
        return {"did": "took", "refused": 0, "why": ""}
    except urllib.error.HTTPError as e:
        why = p.redact(f"{e.code} {e.reason} {e.read(300).decode('utf-8', 'replace')}".strip())[:300]
        wait = e.headers.get("Retry-After") or ""
        return {"did": "later" if e.code in AGAIN else "unset" if e.code in UNSET else "never", "code": e.code, "why": why,
                "wait": min(int(wait), 3600) if re.fullmatch(r"\d{1,6}", wait) else 0}
    except (OSError, ValueError, notify.http.client.HTTPException) as e:
        return {"did": "later", "why": p.redact(str(getattr(e, "reason", e)))[:300] or type(e).__name__, "wait": 0}


def run(p, ctx, *, seconds: float = PASS_S) -> dict | None:
    """The minute's part: everything new, in batches, until the time is up or the address does not take one."""
    conf, st, now = settings(ctx.p), read(ctx), p.now()
    if not conf:
        return None
    if clock.within(st.get("tried"), st.get("wait") or 0, now):
        return st
    conf["headers"], end = headers(p), time.monotonic() + seconds
    sent = st.setdefault("sent", {})
    st["at"] = at = _begin(ctx, conf, st.get("at") or {}, now)
    st.setdefault("since", now)
    trouble, seen = None, set()

    def learn(app: str, env: str) -> None:                                    # what of an app's secrets must not be in what is sent
        if (app, env) not in seen:
            seen.add((app, env))
            p.load_redactions(ctx, app, env)
    cuts = 0
    for kind in at:
        path, most = _path(ctx, kind), BATCH
        while time.monotonic() < end and not trouble:
            lines, after, gone = _batch(path, at[kind], most)
            groups, times = _requests(p, ctx, lines, conf["requests"], learn) if kind == "requests" else _events(lines, kind, learn)
            if gone:
                st["lost"] = {"kind": kind, "at": now, "from": at[kind].get("ts"), "to": times[0] if times else None, "why": "the log was turned over before it could be sent"}
            n = sum(map(len, groups.values()))
            got = _post(p, conf, KINDS[kind], groups) if n else {"did": "took", "refused": 0}
            cuts += got["did"] == "never"
            if got["did"] == "never" and got["code"] in LARGE and len(lines) > 1 and cuts < CUTS:
                most = max(1, len(lines) // 4)
                continue
            if got["did"] in ("later", "unset"):
                trouble = got
                break
            bad = n if got["did"] == "never" else min(n, got["refused"])
            if bad:
                st["refused"] = {"kind": kind, "at": now, "n": bad + (st.get("refused") or {}).get("n", 0), "why": got["why"]}
            sent[kind] = sent.get(kind, 0) + n - bad
            at[kind] = {**after, "ts": times[-1] if times else at[kind].get("ts") if lines else now}
            if not lines:
                break
            most = BATCH if cuts >= CUTS else most if bad else min(BATCH, most * 2)
    if trouble:
        had = st.get("failing") or {"since": now, "times": 0}
        st["failing"] = {**had, "times": had["times"] + 1, "why": trouble["why"], "unset": trouble["did"] == "unset"}
        st["wait"] = max(trouble["wait"], APART[min(had["times"], len(APART) - 1)]) - 5              # not one minute's run more, for a second
    else:
        st.pop("failing", None)
        st["wait"], st["ok"] = 0, now
    st["tried"] = now
    p.write_atomic(ctx.state / STATE, json.dumps(st))
    return st


def configure(p, ctx, args, who: str) -> None:
    """What `pctl telemetry` was asked to change. The front door is told when requests begin or cease to take a trace with them."""
    want: dict = {}
    if args.off:
        want = {"otlp_url": "", "otlp_requests": "", "otlp_events": True, "otlp_traceparent": True}
    if args.set:
        want["otlp_url"] = check_url(args.set)
    elif not args.off and not ctx.p.get("otlp_url"):
        raise TelemetryError("no address is set: pctl telemetry --set URL")
    if args.requests:
        want["otlp_requests"] = args.requests if args.requests in ("all", "errors", "none") else share(args.requests)
    for key, said in (("otlp_events", args.events), ("otlp_traceparent", args.traceparent)):
        if said:
            want[key] = said == "on"
    keys = parse_headers(_given(args.headers)) if args.headers else None
    with p.locked(ctx):
        text, changed = notify.edit_platform(safefs.read_text(p.CONF_PATH), {k: v for k, v in want.items() if k in ctx.p or v not in ("", True)})
        before = otlp.traced(ctx.p)
        if keys is not None:
            p.write_atomic(headers_file(p), "".join(f"{k}: {v}\n" for k, v in keys.items()), mode=0o600)
        if changed:
            p.write_atomic(p.CONF_PATH, text, mode=p.CONF_PATH.stat().st_mode & 0o777)
            ctx.p.update(want)
        if args.off or "otlp_url" in changed:
            (ctx.state / STATE).unlink(missing_ok=True)
            if keys is None:
                headers_file(p).unlink(missing_ok=True)                             # it was the key for the address before
        if conf := settings(ctx.p):                                                 # from now on, and what waited may be taken now
            st, now = read(ctx), p.now()
            p.write_atomic(ctx.state / STATE, json.dumps({**st, "since": st.get("since") or now, "at": _begin(ctx, conf, st.get("at") or {}, now), "wait": 0}))
        if otlp.traced(ctx.p) != before:
            p.apply_routes(ctx, p.routes_table(ctx))
        ctx.event("telemetry.configured", address=ctx.p.get("otlp_url") or "off", by=who, changed=[*changed, *(["headers"] if keys is not None else [])])


def _given(name: str) -> str:
    try:
        return sys.stdin.read(1 << 16) if name == "-" else safefs.read_text(name)
    except (OSError, ValueError) as e:
        raise TelemetryError(f"{name}: {e}") from None


def test(p, ctx) -> dict:
    """What the address answers to one record and one span."""
    conf = {**settings(ctx.p), "headers": headers(p)}
    now, out = p.now(), {}
    ev = {"ts": p.iso(), "event": "telemetry.test"}
    groups = {"logs": otlp.record(ev, now, "low", "This server's telemetry reaches you.", "test", now),
              "traces": {"traceId": otlp.made(32, "test", now), "spanId": otlp.made(16, "test", now), "name": "telemetry.test", "kind": otlp.INTERNAL,
                         "startTimeUnixNano": otlp.nano(now - 0.001), "endTimeUnixNano": otlp.nano(now), "attributes": []}}
    for signal, item in groups.items():
        got = _post(p, conf, signal, {(PRODUCT["id"], None): [item]}, notify.UNHURRIED_S)
        out[signal] = {"ok": got["did"] == "took" and not got["refused"], "error": got["why"] or None}
    return out


def status(p, ctx) -> dict:
    conf, st = settings(ctx.p), read(ctx)
    if not conf:
        return {"configured": False}
    names = None
    with contextlib.suppress(PermissionError, TelemetryError):
        names = sorted(headers(p))
    return {"configured": True, "address": conf["url"], "requests": conf["asked"], "events": conf["events"], "traceparent": otlp.traced(ctx.p), "headers": names,
            "since": p.iso(st["since"]) if st.get("since") else None, "sent": {k: (st.get("sent") or {}).get(k, 0) for k in KINDS}, "up_to": {k: p.iso(v["ts"]) for k, v in (st.get("at") or {}).items() if v.get("ts")},
            "last_ok": p.iso(st["ok"]) if st.get("ok") else None, "failing": {**st["failing"], "since": p.iso(st["failing"]["since"])} if st.get("failing") else None,
            "refused": {**st["refused"], "at": p.iso(st["refused"]["at"])} if st.get("refused") else None,
            "lost": {**st["lost"], **{k: p.iso(st["lost"][k]) for k in ("at", "from", "to") if st["lost"].get(k)}} if st.get("lost") else None}


def human(r: dict) -> str:
    if not r["configured"]:
        return "telemetry: off (pctl telemetry --set URL; docs/telemetry.md)"
    what = {"all": "every request", "errors": "requests that failed", "none": "no requests"}.get(str(r["requests"]), f"a share of {r['requests']} of the requests, and all that failed")
    out = [f"telemetry: to {r['address']}" + (f", with {', '.join(r['headers'])}" if r["headers"] else ""),
           f"  sends {what}{', events and deploys' if r['events'] else ''}" + ("; apps get a traceparent" if r["traceparent"] else ""),
           "  taken so far: " + ", ".join(f"{n:,} {k}" for k, n in r["sent"].items())]
    if r["failing"]:
        out.append(f"  NOT TAKEN since {r['failing']['since']} ({r['failing']['times']} times): {r['failing']['why']}. Nothing is lost while the logs have it")
    if r["refused"]:
        out.append(f"  refused for good: {r['refused']['n']:,}, the last time at {r['refused']['at']}: {r['refused']['why']}")
    if r["lost"]:
        out.append(f"  not sent: {r['lost'].get('kind', 'something')} from {r['lost'].get('from', '?')} to {r['lost'].get('to', '?')}: {r['lost']['why']}")
    for signal, x in (r.get("test") or {}).items():
        out.append(f"  test, {signal}: " + ("taken" if x["ok"] else f"NOT TAKEN: {x['error']}"))
    return "\n".join(out)


def findings(p, ctx) -> list[dict]:
    if not ctx.p.get("otlp_url"):
        return []
    try:
        settings(ctx.p)
    except TelemetryError as e:
        return [issues.finding("medium", "Nothing is sent to your collector: a setting is not one", [str(e)], [], [issues.act("pctl telemetry --set URL --requests all", "changes-state", "write the settings anew")],
                               subject="platform:telemetry")]
    st, now, out = read(ctx), p.now(), []
    bad = st.get("failing")
    if bad and not clock.within(bad.get("since"), LATE_S, now):
        out.append(issues.finding(
            "medium", "Your collector takes nothing from this server", [f"{ctx.p['otlp_url']}: {bad.get('why')} (since {p.iso(bad['since'])})",
                                                                        "it is asked again and goes on where it stopped, as long as the logs reach back: 80 MB of requests"], [],
            [issues.act("pctl telemetry --test", "safe", "what it answers now"), issues.act(f"pctl telemetry --set {ctx.p['otlp_url']} --headers FILE", "changes-state", "when its key has changed")]
            if bad.get("unset") else [issues.act("pctl telemetry --test", "safe", "what it answers now")], subject="platform:telemetry"))
    behind = [k for k, v in (st.get("at") or {}).items() if not bad and v.get("ts") and st.get("ok") and st["ok"] - v["ts"] > LATE_S and k == "requests"]
    if behind:
        out.append(issues.finding("low", "Your collector gets the requests later and later", [f"it has them up to {p.iso(st['at']['requests']['ts'])}: more come than are taken in {PASS_S:.0f} seconds of each minute"], [],
                                  [issues.act("pctl telemetry --requests 0.1", "changes-state", "one in ten, and every error")], subject="platform:telemetry"))
    for key, title in (("refused", "Your collector refuses some of what it is sent"), ("lost", "Some requests or events never reached your collector")):
        x = st.get(key)
        if x and clock.within(x.get("at"), clock.DAY, now):
            out.append(issues.finding("low", title, [f"{x.get('kind')}: {x.get('why')}" + (f"; {x['n']:,} in all" if x.get("n") else f"; from {p.iso(x['from'])} to {p.iso(x['to'])}" if x.get("from") and x.get("to") else "")],
                                      [], [issues.act("pctl telemetry", "safe", "how it stands")], subject="platform:telemetry"))
    return out
