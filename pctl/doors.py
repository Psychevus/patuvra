"""The two services through which the internet reaches this server: the Cloudflare Tunnel's connector and direct HTTPS.

systemd starts either of them again for as long as it takes, so one that cannot work is never "failed", and a connector
that runs without a single connection to Cloudflare is even "active". Every public address was gone in both cases, and
neither the doctor nor a message said so. The watchdog looks once a minute, whether Docker answers or not."""
from __future__ import annotations

import json
import re

import clock
import issues

PASSES, AGAIN = 3, 6 * 3600                    # looks in a row, a minute apart: a restart or an upgrade is not an outage
STATE = "doors.json"
READY = "http://127.0.0.1:20241/ready"          # cloudflared's own: 200 with a connection to Cloudflare, 503 without one
STATE_OF_IT = "http://127.0.0.1:20241/diag/tunnel"      # ... and each connection's protocol and the address of Cloudflare's edge it goes to
UNITS = {"tunnel": "paas-tunnel.service", "https": "paas-ingress.service"}
NAMES = {"tunnel": "the Cloudflare Tunnel", "https": "direct HTTPS"}
HELP = re.compile(r"^\s*See '|https?://|\bPlease try\b|^\S+ ERR\s{2,}|^\s*$")       # advice around an error, not the error
BAD = re.compile(r"\bERR\b|error|fail|invalid|not valid|refused|denied|could not|cannot", re.I)


def _show(p) -> dict[str, dict]:
    """What systemd says of each: {door: {ActiveState: ...}}."""
    r = p.run(["systemctl", "show", "-p", "Id,UnitFileState,ActiveState,SubState,NRestarts", *UNITS.values()], check=False, timeout=15)
    by = {}
    for block in (r.stdout or "").split("\n\n"):
        d = dict(line.partition("=")[::2] for line in block.splitlines())
        by[d.get("Id", "")] = d
    return {door: by.get(unit) or {} for door, unit in UNITS.items()}


def connections() -> int | None:
    """How many connections to Cloudflare the connector has; None when it does not say."""
    import urllib.error
    import urllib.request
    try:
        try:
            r = urllib.request.build_opener(urllib.request.ProxyHandler({})).open(READY, timeout=3)
        except urllib.error.HTTPError as e:                   # 503 with the same answer
            r = e
        with r:
            return int(json.loads(r.read(4096))["readyConnections"])
    except (OSError, ValueError, KeyError, TypeError):
        return None


def tunnel_connections() -> list[dict]:
    """[{"protocol": "quic" | "http2", "address"}], one for each address the connector is connected to; [] when it does not say."""
    import ipaddress
    import urllib.request
    out = []
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(STATE_OF_IT, timeout=3) as r:
            for c in json.loads(r.read(65536)).get("connections") or []:
                row = {"protocol": "quic" if c.get("protocol") == 1 else "http2", "address": str(ipaddress.ip_address(str(c.get("edgeAddress"))))}
                if c.get("isConnected") is True and row not in out:         # Go leaves zero values out: no "protocol" is 0, HTTP/2
                    out.append(row)
    except (OSError, ValueError, AttributeError, TypeError):
        return []
    return out[:8]


def last_words(p, door: str) -> str:
    """The last line in which the program itself names an error. -r: with --since, systemd 252 takes -n from the beginning."""
    if p.in_broker():                                   # may not read a unit's journal
        return ""
    r = p.run(["journalctl", "-q", "-r", "-o", "cat", "-n", "60", "-u", UNITS[door], "--since", "-15min",
               "_COMM=" + ("cloudflared" if door == "tunnel" else "caddy")], check=False, timeout=20)
    lines = [x for x in (r.stdout or "").splitlines() if not HELP.search(x) and BAD.search(x)]
    return re.sub(r"^[0-9T:.-]+Z ERR ", "", p.redact(lines[0]).strip())[:300] if lines else ""


def tunnel(p) -> tuple[bool | None, str]:
    """(it carries requests, in words): what `pctl domain` answers. None: it runs, and does not say yet."""
    d = _show(p)["tunnel"]
    runs = d.get("ActiveState") == "active"
    n = connections() if runs else 0
    if n == 0:
        why = "runs, without a connection to Cloudflare" if runs else f"does not run ({d.get('SubState') or 'unknown'})"
        return False, why + (f": {w}" if (w := last_words(p, "tunnel")) else "")
    return (None, "active") if n is None else (True, f"active, {n} connection{'s' if n != 1 else ''} to Cloudflare")


def _well(door: str, d: dict, rec: dict) -> str:
    """Nothing, or what is wrong. One that systemd started again since the last look did not run in between."""
    if d.get("ActiveState") != "active":
        return "it does not run" if d.get("ActiveState") in ("inactive", "failed") else "it does not stay up: systemd starts it again and again"
    was, now = rec.get("restarts"), d.get("NRestarts")
    if str(was).isdigit() and str(now).isdigit() and int(now) > int(was):
        return "it does not stay up: systemd starts it again and again"
    return "it runs, and has no connection to Cloudflare" if door == "tunnel" and connections() == 0 else ""


def _set_up(p, ctx) -> dict[str, bool]:
    """The doors this server has the settings of, whether they are switched on or not."""
    return {"tunnel": p.TUNNEL_TOKEN.is_file(), "https": bool(ctx.p.get("direct_https"))}


def watch(p, ctx) -> list[str]:
    """One look at each door this server has: one that is switched on (`systemctl enable`) is meant to be open. One that has
    its settings here and is off is noted for the doctor: a removal and a new installation, and a restore, leave it so."""
    f, now = ctx.state / STATE, p.now()
    state, out = p.read_json(f, {}) or {}, []
    if p.fenced_now(ctx):                     # a fenced primary serves nobody on purpose
        return []
    ours = _set_up(p, ctx)
    for door, d in _show(p).items():
        rec = state.get(door) if isinstance(state.get(door), dict) else {}
        if d.get("UnitFileState") != "enabled":
            state.pop(door, None)
            if ours[door] and d.get("ActiveState") != "active":
                rec = rec if rec.get("off") else {}
                state[door] = {"off": True, "passes": int(rec.get("passes") or 0) + 1, "since": rec.get("since") or p.iso()}
            continue
        rec = {} if rec.get("off") else rec
        why = _well(door, d, rec)
        rec["restarts"] = d.get("NRestarts")
        if not why:
            if rec.pop("told", None):
                ctx.event("door.open", service=NAMES[door], since=rec.get("since"))
                out.append(f"{NAMES[door]}: open again")
            state[door] = {"restarts": rec["restarts"]}
            continue
        rec.update(passes=int(rec.get("passes") or 0) + 1, since=rec.get("since") or p.iso(), why=why, said=last_words(p, door))
        if rec["passes"] >= PASSES and not clock.within(rec.get("told"), AGAIN, now):
            rec["told"] = now
            ctx.event("door.closed", service=NAMES[door], since=rec["since"], error=why + (f": {rec['said']}" if rec["said"] else ""),
                      then=f"journalctl -u {UNITS[door]} -n 50")
        out.append(f"{NAMES[door]}: {why}")
        state[door] = rec
    p.write_atomic(f, json.dumps(state))
    return out


def closed(p, ctx, door: str) -> dict | None:
    """The watchdog's record of a door that has been shut for several looks."""
    rec = (p.read_json(ctx.state / STATE, {}) or {}).get(door)
    return rec if isinstance(rec, dict) and int(rec.get("passes") or 0) >= PASSES else None


def _off(p, ctx, door: str, since) -> dict:
    """A door with its settings here that nobody switched on. With the other one open it may well be meant so."""
    other = next(d for d in UNITS if d != door)
    rec = (p.read_json(ctx.state / STATE, {}) or {}).get(other)
    open_ = isinstance(rec, dict) and not rec.get("passes")
    on, away = (("systemctl enable --now paas-tunnel.service", "rm /etc/paas/keys/tunnel/token") if door == "tunnel"
                else ("pctl ingress --apply", "pctl ingress --off"))
    return issues.finding(
        "low" if open_ else "high", f"{NAMES[door][0].upper()}{NAMES[door][1:]} is set up here and switched off",
        [f"{UNITS[door]} is not enabled, since {since} or before: nothing starts it",
         f"{NAMES[other]} is open" if open_ else "no visitor from the internet reaches an app through this server"],
        [{"text": "The platform was removed and installed again, or restored here, and this was not switched on again", "confidence": "medium"}],
        [issues.act(on, "changes-state", "opens it again"), issues.act(away, "changes-state", "when this server is not to have it any more")],
        subject=f"door-{door}")


def findings(p, ctx) -> list[dict]:
    out = []
    for door, unit in UNITS.items():
        rec = closed(p, ctx, door)
        if not rec:
            continue
        if rec.get("off"):
            out.append(_off(p, ctx, door, rec.get("since")))
            continue
        what = ("no public address that Cloudflare sends to this server is answered" if door == "tunnel"
                else "nobody answers on ports 80 and 443 of this server")
        out.append(issues.finding(
            "critical", f"{NAMES[door][0].upper()}{NAMES[door][1:]} does not work: the public addresses are down",
            [f"{unit}: {rec.get('why')}, since {rec.get('since')}", *([f"it says: {rec['said']}"] if rec.get("said") else []), what],
            [{"text": _guess(door, str(rec.get("said") or "")), "confidence": "medium"}],
            [issues.act(f"journalctl -u {unit} -n 50", "safe", "what it says itself"),
             issues.act("pctl net --probe", "safe", "whether this server reaches the internet"),
             issues.act("pctl domain apply" if door == "tunnel" and "token" in str(rec.get("said")).lower() else f"systemctl restart {unit}",
                        "changes-state", "fetches the tunnel's token again" if door == "tunnel" and "token" in str(rec.get("said")).lower()
                        else "when that is mended: it does not wait for its next try")], subject=f"door-{door}"))
    return out


def _guess(door: str, said: str) -> str:
    s = said.lower()
    if door == "https":
        return "Another program holds port 80 or 443, or its settings are damaged" if "in use" in s else "Its settings or its certificates are damaged"
    if "token" in s or "unauthorized" in s:
        return "The tunnel was deleted in Cloudflare, or its token was replaced there"
    if "lookup" in s or "no such host" in s:
        return "This server cannot resolve names"
    return "This server does not reach Cloudflare (port 7844, UDP or TCP, outwards), or the tunnel was deleted there"

