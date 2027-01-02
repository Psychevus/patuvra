"""What each app used, hour by hour, for whoever sends a bill (docs/usage.md): `pctl usage`, Bridge, `/api/v1/usage`, and an address that takes it.

Off until it is turned on. Then every minute's look at the server adds to the hours that are open: the CPU time that the kernel counted for each container,
the memory it held, the requests that the front door answered under the app's names and the bytes of the answers, and the size of its volumes and of
the databases that it alone uses, measured once a day. An hour that is over is written down once and does not change any more. What was not measured is
not guessed: `minutes` says how much of the hour somebody looked, and a server that stood still counts nothing.

Each finished hour goes to `usage_url` as CloudEvents, one for each environment, signed as the Standard Webhooks specification says. An hour is sent
again until the address takes it, for as long as it needs; every event keeps its id, so whoever counts by the id counts nothing twice."""
from __future__ import annotations

import base64
import binascii
import calendar
import contextlib
import csv
import datetime as dt
import hashlib
import hmac
import io
import json
import re
import secrets
import time
import urllib.error
import urllib.request
from pathlib import Path

import clock
import issues
import notify
import safefs
from product import PRODUCT, instance

DIR, OPEN, SENT, SECRET = "usage", "open.json", "sent.json", "usage-secret"
GAP = 180                               # seconds between two looks that still count as having looked all the time
LATE = 2                                # minutes until a minute's requests are all in the log
KEEP_MONTHS = 14
SIZE_EVERY, SIZE_S = 24 * 3600, 20      # a volume is measured so often, for so many seconds at the most
PASS_S, REACHED_S = 10.0, 5
EVENTS = 100                            # in one request
APART = (60, 300, 900, 3600)            # seconds until it is tried again, after the first, second ... time
OVERLAP = 24 * 3600                     # seconds in which both secrets sign, after a new one was made
LATE_S = 3600
GIB = 1 << 30
SUMS = ("minutes", "cpu_seconds", "memory_gib_hours", "storage_gib_hours", "requests", "response_bytes")
BY = {"month": 7, "day": 10, "hour": 13}
CGROUPS = ("/sys/fs/cgroup/system.slice/docker-{}.scope", "/sys/fs/cgroup/docker/{}")


class UsageError(Exception):
    pass


def on(conf: dict) -> bool:
    return conf.get("usage") is True


def _dir(ctx) -> Path:
    return ctx.state / DIR


def _iso(hour: int) -> str:
    return dt.datetime.fromtimestamp(hour * 3600, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ------------------------------------------------------------------------------------------------- counting
def tick(p, ctx) -> None:
    """The minute's part. While the clock may be far ahead nothing is written: an hour of next year, once closed, would hold every hour until then."""
    if clock.doubt(p, ctx):
        return
    p.ensure_dir(_dir(ctx), 0o700)
    with p.flocked(_dir(ctx) / ".lock"):
        o, now = _read_open(p, ctx), p.now()
        _finish(p, ctx, o)                               # what a power cut left between the two writes below
        with contextlib.suppress(p.PctlError, p.subprocess.SubprocessError):        # Docker does not answer: nobody looked, and what goes on is counted afterwards
            keys = _containers(p, o, p.containers(["paas.app"], all_=False, jobs=True), now)
            _size(p, ctx, o, keys, now)
        _requests(p, ctx, o, now)
        due = [h for h in o["hours"] if (int(h) + 1) * 60 <= o["minute"] + 1 and int(h) < now // 3600]
        o["closing"] = sorted(due, key=int)
        p.write_atomic(_dir(ctx) / OPEN, json.dumps(o))
        if due:
            _finish(p, ctx, o)
            p.write_atomic(_dir(ctx) / OPEN, json.dumps(o))
            _forget(ctx, now)


def _read_open(p, ctx) -> dict:
    f = _dir(ctx) / OPEN
    try:
        o = safefs.load_json(f, limit=8 << 20)
        if isinstance(o, dict) and isinstance(o["hours"], dict) and isinstance(o["cpu"], dict):
            return o
        raise ValueError("not what is written there")
    except FileNotFoundError:
        pass
    except (OSError, ValueError, KeyError) as e:
        import setaside
        setaside.away(p, ctx, f, str(e))
    return {"at": 0, "minute": None, "closed": 0, "cpu": {}, "hours": {}, "sizes": {}, "closing": []}


def _row(o: dict, hour: int, key: str) -> dict:
    """An hour that is written down stays as it is, also when the clock was set back: what comes late belongs to the first one that is open."""
    return o["hours"].setdefault(str(max(hour, o["closed"] + 1)), {}).setdefault(key, {"s": 0, "cpu": 0, "mem": 0, "size": 0, "size_s": 0, "n": 0, "bytes": 0})


def _containers(p, o: dict, cs: list[dict], now: float) -> set[str]:
    """All that run for an environment: the release that serves, one that some visitors try, the one before it, a job."""
    past = now - o["at"]
    whole, cpu, held = past if 0 < past <= GAP else 0, {}, {}
    for c in cs:
        lab = (c.get("Config") or {}).get("Labels") or {}
        if not lab.get("paas.env"):
            continue
        key = f"{lab['paas.app']}/{lab['paas.env']}"
        row = _row(o, int(now // 3600), key)
        held[key] = held.get(key, 0) + _held(p, c["Id"])
        used, was = (p.cgroup_cpu(c["Id"]) or {}).get("usage_usec"), o["cpu"].get(c["Id"])
        if used is None:
            cpu |= {c["Id"]: was} if was is not None else {}
            continue
        cpu[c["Id"]] = used
        if was is not None:
            row["cpu"] += used - was if used >= was else used            # less than before: it was started again, and counts from nothing
        elif o["at"] and (clock.epoch((c.get("State") or {}).get("StartedAt")) or 0) > o["at"] - 5:
            row["cpu"] += used                                           # it came since the last look
    for key, n in held.items():
        row = _row(o, int(now // 3600), key)
        row["s"] += whole
        row["mem"] += n * whole
        size = (o["sizes"].get(key) or {}).get("bytes")
        if size is not None:
            row["size"] += size * whole
            row["size_s"] += whole
    o["cpu"], o["at"] = cpu, now
    return set(held)


def _held(p, cid: str) -> int:
    """What the container holds, as `docker stats` says it: without files that the kernel keeps for it as long as nobody needs the room."""
    n = p.cgroup_memory(cid) or 0
    for at in CGROUPS:
        with contextlib.suppress(OSError, ValueError):
            stat = dict(x.split() for x in safefs.read_text(Path(at.format(cid), "memory.stat")).splitlines())
            return max(0, n - int(stat.get("inactive_file", 0)))
    return n


def _requests(p, ctx, o: dict, now: float) -> None:
    last = int(now // 60) - LATE
    if o["minute"] is None or o["minute"] > last + 1440:                 # it begins now; or the clock was far ahead
        o["minute"] = last
    first = max(o["minute"] + 1, last - 1438)                            # a day of minutes is what the counter keeps
    if first > last:
        return
    store = p.signals_store(ctx, minutes=min(int(now // 60) - first + 1, 1440))
    names = {str(h).lower(): key for key, r in (p.routes_table(ctx) or {}).items() for h in r.get("hosts") or []}
    whose = lambda host: names.get(host.lower()) or names.get("*." + host.lower().partition(".")[2])  # noqa: E731
    for minute in range(first, last + 1):
        for key, v in (store.get("m", {}).get(str(minute)) or {}).items():
            if who := whose(key.split("|", 1)[0]):
                _row(o, minute // 60, who)["n"] += v[0]
        for host, n in (store.get("b", {}).get(str(minute)) or {}).items():
            if who := whose(host):
                _row(o, minute // 60, who)["bytes"] += n
    o["minute"] = last


def _size(p, ctx, o: dict, keys: set[str], now: float) -> None:
    """One environment at a time, the one that waits longest: its volumes, and the services that nobody else uses."""
    o["sizes"] = sizes = {k: x for k, x in o["sizes"].items() if k in keys}
    due = sorted((sizes.get(k, {}).get("at", 0), k) for k in keys if not clock.within(sizes.get(k, {}).get("at"), SIZE_EVERY, now))
    if not due:
        return
    key = due[0][1]
    was = sizes.get(key, {}).get("bytes")
    sizes[key] = {"at": now, "bytes": was, "why": "it took too long"}
    with contextlib.suppress(OSError, ValueError, LookupError, p.PctlError, p.subprocess.SubprocessError):
        sizes[key] = {"at": now, "bytes": _measured(p, ctx, key)}


def _measured(p, ctx, key: str) -> int:
    import removal
    import services
    names = removal.volumes(p, *key.split("/", 1))
    for svc in services.all_services(ctx):
        if services.bound_apps(ctx, svc["name"], p) == [key]:
            names += services.volumes_of(p, svc["name"])
    if not names:
        return 0
    at = p.run(["docker", "volume", "inspect", "--format", "{{.Mountpoint}}", *sorted(set(names))]).stdout.split()
    said = p.run(["ionice", "-c3", "nice", "-n19", "timeout", str(SIZE_S), "du", "-sxc", "--block-size=1", *at], timeout=SIZE_S + 10).stdout
    return int(said.strip().splitlines()[-1].split()[0])


def _finish(p, ctx, o: dict) -> None:
    """Hours that are over, each in one line: twice after a power cut, and then the same."""
    for h in o.get("closing") or []:
        if rows := _rows(ctx, o["hours"].pop(h, {})):
            p.append_jsonl(_dir(ctx) / f"{_iso(int(h))[:7]}.jsonl", {"hour": _iso(int(h)), "rows": rows})
        o["closed"] = max(o["closed"], int(h))
    o["closing"] = []


def _rows(ctx, hours: dict) -> list[dict]:
    import orgs
    import users
    import weblogin
    db = users.load(legacy=weblogin.load())
    out = []
    for key, r in sorted(hours.items()):
        app, env = key.split("/", 1)
        oid = orgs.owner(db, app)
        out.append({"app": app, "env": env, "org": oid, "customer": (orgs.of(db)[oid].get("customer") or None) if oid else None,
                    "minutes": round(r["s"] / 60), "cpu_seconds": round(r["cpu"] / 1e6, 3), "memory_gib_hours": round(r["mem"] / GIB / 3600, 6),
                    "storage_gib_hours": round(r["size"] / GIB / 3600, 6) if r["size_s"] else None, "requests": r["n"], "response_bytes": r["bytes"]})
    return [r for r in out if r["minutes"] or r["cpu_seconds"] or r["requests"]]


def _forget(ctx, now: float) -> None:
    t = dt.datetime.fromtimestamp(now, dt.timezone.utc)
    first = t.year * 12 + t.month - 1 - KEEP_MONTHS
    for f in _dir(ctx).glob("????-??.jsonl"):
        y, _, m = f.stem.partition("-")
        if y.isdigit() and m.isdigit() and int(y) * 12 + int(m) - 1 < first:
            f.unlink(missing_ok=True)


# ------------------------------------------------------------------------------------------------- reading
def span(month: str | None, since: str | None, until: str | None, now: float) -> tuple[str, str]:
    """[from, to) as the hours are written. A month, or days and hours in UTC; without any, this month."""
    if month and (since or until):
        raise UsageError("a month, or since and until")
    if not since and not until:
        month = month or _iso(int(now // 3600))[:7]
        if not re.fullmatch(r"\d{4}-(0[1-9]|1[0-2])", month) or month < "1971":
            raise UsageError(f"{month[:20]!r} is no month: write 2026-12")
        y, m = int(month[:4]), int(month[5:])
        return f"{month}-01T00:00:00Z", _iso(int(calendar.timegm((y, m, calendar.monthrange(y, m)[1], 23, 0, 0)) // 3600) + 1)

    def one(said: str) -> str:
        with contextlib.suppress(ValueError):
            t = dt.datetime.fromisoformat(said.replace("Z", "+00:00"))
            t = t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)
            return _iso(int(t.timestamp() // 3600))
        raise UsageError(f"{said[:30]!r} is no time: write 2026-12-30 or 2026-12-30T14:00")
    return one(since) if since else "", one(until) if until else "9999"


def hours(ctx, first: str, end: str):
    """(hour, rows) of the hours that are over, oldest first. An hour that a power cut had written twice is one."""
    for f in sorted(_dir(ctx).glob("????-??.jsonl")):
        if not first[:7] <= f.stem <= end[:7]:
            continue
        got: dict[str, list] = {}
        with contextlib.suppress(FileNotFoundError), safefs.ropen(f, "rb") as h:
            for line in h:
                with contextlib.suppress(ValueError, TypeError, KeyError):
                    d = json.loads(line)
                    if first <= d["hour"] < end:
                        got[d["hour"]] = [r for r in d["rows"] if isinstance(r, dict)]
        yield from sorted(got.items())


def summed(ctx, first: str, end: str, by: str = "month", *, app: str | None = None, env: str | None = None, org: str | None = None, only=None) -> dict:
    """`only`: the apps that whoever asks may see."""
    out: dict[tuple, dict] = {}
    last = None
    for hour, rows in hours(ctx, first, end):
        last = hour
        for r in rows:
            if app and r["app"] != app or env and r["env"] != env or org and r.get("org") != org or only is not None and r["app"] not in only:
                continue
            key = hour[:BY[by]], r.get("org") or "", r["app"], r["env"]
            t = out.setdefault(key, {"period": key[0], "org": r.get("org"), "customer": r.get("customer"), "app": r["app"], "env": r["env"], **dict.fromkeys(SUMS, 0), "storage_gib_hours": None})
            t["customer"] = r.get("customer")
            for k in SUMS:
                if r.get(k) is not None:
                    t[k] = round((t[k] or 0) + r[k], 6)
    return {"from": first or None, "to": None if end == "9999" else end, "counted_to": last and _iso(int(clock.epoch(last) // 3600) + 1), "rows": [out[k] for k in sorted(out)]}


def asked(p, ctx, q: dict, apps: dict | None) -> dict:
    """For Bridge and the versioned API. `apps`: those that whoever asks is limited to; what they used is theirs to see, and who pays for it is not."""
    first, end = span(q.get("month") or None, q.get("since") or None, q.get("until") or None, p.now())
    if q.get("by") and q["by"] not in BY:
        raise UsageError("by: hour, day or month")
    got = {**summed(ctx, first, end, q.get("by") or "month", org=q.get("org") or None, only=apps or None), "on": on(ctx.p)}
    if apps:
        for r in got["rows"]:
            del r["customer"]
        return got
    return {**got, **status(p, ctx)}


COLUMNS = ("period", "org", "customer", "app", "env", *SUMS)


def as_csv(got: dict) -> str:
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\n")
    w.writerow(COLUMNS)
    for r in got["rows"]:
        w.writerow(["" if r[k] is None else "'" + r[k] if isinstance(r[k], str) and r[k][:1] in "=+-@" else r[k] for k in COLUMNS])        # a sheet does not run it
    return out.getvalue().rstrip("\n")


def human(got: dict) -> str:
    if not got["rows"]:
        return "nothing was counted in that time"
    n = lambda v: "-" if v is None else f"{v:,.2f}" if isinstance(v, float) else f"{v:,}"  # noqa: E731
    rows = [("PERIOD", "ORGANIZATION", "APP", "HOURS SEEN", "CPU HOURS", "MEMORY GIB-H", "STORAGE GIB-H", "REQUESTS", "SENT GB")] + [
        (r["period"].replace("T", " "), r["org"] or "-", f"{r['app']}/{r['env']}", n(r["minutes"] / 60), n(r["cpu_seconds"] / 3600), n(float(r["memory_gib_hours"])),
         n(None if r["storage_gib_hours"] is None else float(r["storage_gib_hours"])), n(r["requests"]), n(r["response_bytes"] / 1e9)) for r in got["rows"]]
    wide = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
    return "\n".join("  ".join(c.ljust(w) if i < 3 else c.rjust(w) for i, (c, w) in enumerate(zip(r, wide, strict=True))).rstrip() for r in rows) + f"\ncounted to {got['counted_to'] or 'nothing yet'} (UTC)"


# ------------------------------------------------------------------------------------------------- sending
def _secret_file(p) -> Path:
    return p.CONF_PATH.parent / "keys" / SECRET


def signing(p, now: float) -> tuple[str, list[str]]:
    """The server's own mark in the ids of its events; and the secret, for a day after a new one was made with the one before it."""
    try:
        d = safefs.load_json(_secret_file(p), limit=4096)
        return str(d["server"]), [d["secret"], *([d["before"]] if d.get("before") and clock.within(d.get("changed"), OVERLAP, now) else [])]
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise UsageError(f"the secret that signs what is sent cannot be read ({e}): pctl usage --new-secret") from None


def new_secret(p, now: float) -> str:
    try:
        server, (before, *_) = signing(p, now)
    except UsageError:
        server, before = secrets.token_hex(6), None                      # names are not enough: two servers may have one name and one billing
    said = "whsec_" + base64.b64encode(secrets.token_bytes(32)).decode()
    p.write_atomic(_secret_file(p), json.dumps({"server": server, "secret": said, "before": before, "changed": now}), mode=0o600)
    return said


def signature(keys: list[str], mid: str, at: int, body: bytes) -> str:
    """Standard Webhooks: HMAC-SHA256 over `id.timestamp.body`, one for each secret."""
    out = []
    for k in keys:
        try:
            raw = base64.b64decode(k.removeprefix("whsec_"), validate=True)
        except (binascii.Error, ValueError):
            raise UsageError("the secret that signs what is sent is damaged: pctl usage --new-secret") from None
        out.append("v1," + base64.b64encode(hmac.new(raw, f"{mid}.{at}.".encode() + body, hashlib.sha256).digest()).decode())
    return " ".join(out)


def events(conf: dict, server: str, hour: str, rows: list[dict]) -> list[dict]:
    me = instance(conf)["id"]
    end = _iso(int(clock.epoch(hour) // 3600) + 1)
    return [{"specversion": "1.0", "id": f"{server}/{hour}/{r['app']}/{r['env']}", "source": f"/{PRODUCT['id']}/{me}", "type": f"{PRODUCT['id']}.usage.hour",
             "subject": r.get("customer") or r.get("org") or r["app"], "time": end, "datacontenttype": "application/json",
             "data": {"from": hour, "to": end, "organization": r.get("org"), **{k: r.get(k) for k in ("customer", "app", "env", *SUMS)}}} for r in rows]


def _post(p, conf: dict, evs: list[dict], keys: list[str], timeout: float = REACHED_S) -> str | None:
    """None when it was taken; else why not."""
    body = json.dumps(evs, sort_keys=True, separators=(",", ":")).encode()
    mid, at = "msg_" + hashlib.sha256("\n".join(e["id"] for e in evs).encode()).hexdigest()[:32], int(time.time())
    req = urllib.request.Request(conf["usage_url"], data=body, method="POST", headers={
        "User-Agent": f"{PRODUCT['id']}-usage", "Content-Type": "application/cloudevents-batch+json; charset=utf-8", "Webhook-Id": mid, "Webhook-Timestamp": str(at),
        "Webhook-Signature": signature(keys, mid, at, body)})
    try:
        with notify.opener().open(req, timeout=timeout) as r:
            r.read(1 << 12)
        return None
    except urllib.error.HTTPError as e:
        return p.redact(f"{e.code} {e.reason} {e.read(300).decode('utf-8', 'replace')}".strip())[:300]
    except (OSError, ValueError, notify.http.client.HTTPException) as e:
        return p.redact(str(getattr(e, "reason", e)))[:300] or type(e).__name__


def _sent(ctx) -> dict:
    try:
        d = safefs.load_json(_dir(ctx) / SENT, limit=65536)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def send(p, ctx, seconds: float = PASS_S) -> None:
    """What the address has not taken yet, oldest first. Nothing is left out because it was refused: a bill needs it, and the owner is told."""
    if not on(ctx.p) or not ctx.p.get("usage_url"):
        return
    st, now, end = _sent(ctx), p.now(), time.monotonic() + seconds
    if clock.within(st.get("tried"), st.get("wait") or 0, now):
        return
    was = [dict(st)]

    def noted() -> bool:
        """False: somebody asked for older hours again, or named another address, while this one was asked. That stands, and the next pass goes by it."""
        with p.flocked(_dir(ctx) / ".lock"):
            if _sent(ctx) != was[0]:
                return False
            p.write_atomic(_dir(ctx) / SENT, json.dumps(st))
        was[0] = json.loads(json.dumps(st))
        return True
    if not st.get("up_to"):                                              # the record is gone: all there is once more, the ids are the same
        st["up_to"] = "0"
    why = None
    for hour, rows in hours(ctx, st["up_to"], "9999"):
        if hour <= st["up_to"]:
            continue
        if time.monotonic() > end:
            break
        try:
            server, keys = signing(p, now)
            evs = events(ctx.p, server, hour, rows)
            why = next((w for i in range(0, len(evs), EVENTS) if (w := _post(p, ctx.p, evs[i:i + EVENTS], keys))), None)
        except UsageError as e:
            why = str(e)
        if why:
            break
        st.update(up_to=hour, ok=now)
        st.pop("failing", None)
        if not noted():
            return
    if why:
        had = st.get("failing") or {"since": now, "times": 0}
        st["failing"] = {**had, "times": had["times"] + 1, "why": why}
        st["wait"] = APART[min(had["times"], len(APART) - 1)] - 5
    elif not st.get("failing"):
        st["wait"] = 0
    if why or st.get("tried") is None or st.get("ok") == now:
        st["tried"] = now
        noted()


def configure(p, ctx, args, who: str) -> dict:
    """What `pctl usage` was asked to change. A secret is shown once, when it is made."""
    want, made, now = {}, None, p.now()
    if args.off:
        want = {"usage": False, "usage_url": ""}
    elif args.on or args.url:
        want = {"usage": True}
    if args.url:
        try:
            want["usage_url"] = "" if args.url == "none" else notify.check_url(args.url)
        except notify.NotifyError as e:
            raise UsageError(str(e)) from None
    if args.new_secret and not (want.get("usage_url") or ctx.p.get("usage_url")):
        raise UsageError("nothing is sent anywhere: pctl usage --url https://…")
    p.ensure_dir(_dir(ctx), 0o700)
    with p.locked(ctx), p.flocked(_dir(ctx) / ".lock"):
        text, changed = notify.edit_platform(safefs.read_text(p.CONF_PATH), {k: v for k, v in want.items() if k in ctx.p or v not in ("", False)})
        first = want.get("usage_url") and not _secret_file(p).exists()
        if args.new_secret or first:
            made = new_secret(p, now)
        if changed:
            p.write_atomic(p.CONF_PATH, text, mode=p.CONF_PATH.stat().st_mode & 0o777)
            ctx.p.update(want)
        if "usage_url" in changed:                                       # the new address gets what comes from now on; --resend gives it the rest
            p.write_atomic(_dir(ctx) / SENT, json.dumps({"up_to": _iso(int(now // 3600) - 1), "tried": None}))
        if args.off:
            (_dir(ctx) / OPEN).unlink(missing_ok=True)                   # the hour that was open has no end; the finished ones stay
    ctx.event("usage.configured", on=on(ctx.p), address=notify.shown(ctx.p.get("usage_url") or "") or None, by=who, changed=[*changed, *(["secret"] if made else [])])
    return {"secret": made}


def resend(p, ctx, since: str) -> dict:
    """The hours from then on once more. Whoever counts by the id counts them once."""
    if not on(ctx.p) or not ctx.p.get("usage_url"):
        raise UsageError("nothing is sent anywhere: pctl usage --url https://…")
    first = span(None, since, None, p.now())[0]
    with p.flocked(_dir(ctx) / ".lock"):
        p.write_atomic(_dir(ctx) / SENT, json.dumps({"up_to": _iso(int(clock.epoch(first) // 3600) - 1), "tried": None}))
    return {"from": first, "hours": sum(1 for _ in hours(ctx, first, "9999"))}


def test(p, ctx) -> dict:
    if not ctx.p.get("usage_url"):
        raise UsageError("nothing is sent anywhere: pctl usage --url https://…")
    server, keys = signing(p, p.now())
    ev = events(ctx.p, server, _iso(int(p.now() // 3600) - 1), [{"app": "test", "env": "test", **dict.fromkeys(SUMS, 0)}])
    ev[0].update(type=f"{PRODUCT['id']}.usage.test")
    why = _post(p, ctx.p, ev, keys, notify.UNHURRIED_S)
    return {"ok": why is None, "error": why}


def status(p, ctx) -> dict:
    """Also for somebody who may read the settings and not the state."""
    st = _sent(ctx)
    url = ctx.p.get("usage_url")
    return {"on": on(ctx.p), "address": notify.shown(url) if url else None, "sent_to": _iso(int(clock.epoch(st["up_to"]) // 3600) + 1) if url and clock.epoch(st.get("up_to")) else None,
            "failing": {**st["failing"], "since": p.iso(st["failing"]["since"])} if url and st.get("failing") else None}


def said(s: dict) -> str:
    if not s["on"]:
        return "usage: not counted (pctl usage --on; docs/usage.md)"
    out = "usage: counted by the hour" + (f"; finished hours go to {s['address']}" + (f", which has them to {s['sent_to']}" if s["sent_to"] else "") if s["address"] else "")
    if s["failing"]:
        out += f"\n  NOT TAKEN since {s['failing']['since']} ({s['failing']['times']} times): {s['failing']['why']}. Nothing is lost: it is sent until it is taken"
    return out


def findings(p, ctx) -> list[dict]:
    bad = _sent(ctx).get("failing") if on(ctx.p) and ctx.p.get("usage_url") else None
    if not bad or clock.within(bad.get("since"), LATE_S, p.now()):
        return []
    return [issues.finding("high", "Your billing does not take what the apps used", [f"{notify.shown(ctx.p['usage_url'])}: {bad.get('why')} (since {p.iso(bad['since'])}, {bad.get('times')} times)",
                                                                                   f"every finished hour is kept for {KEEP_MONTHS} months and sent until it is taken"], [],
                           [issues.act("pctl usage --test", "safe", "what it answers now")], subject="platform:usage")]
