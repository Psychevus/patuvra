"""Whether the proxy gets through to each app. Asked once a minute from where the proxy stands, with a connection and nothing sent.

Docker asks a container for its health from the inside. What lies between the proxy and the app is in no health check: the firewall, the
networks, the addresses. Three times every visitor got 502 from apps that Docker, `pctl status` and the doctor called healthy, and only a
check from outside told of it, where one is set up (R14-222, R14-243, R14-244). What is known to do that is put right without a word from
here (cutoff, transitions, fwrules). This one does not know the reason; it says that nobody gets through."""
from __future__ import annotations

import contextlib
import errno
import ipaddress
import json
import sys
from pathlib import Path

import clock
import issues
import safefs

EVERY, WAIT = 50, 3                     # seconds between two looks (a pass of the watchdog is every 30), and for one connection
PASSES, AGAIN = 3, 6 * 3600             # looks in a row before it is told, and seconds before it is told once more
STATE, REFUSED = "reach.json", errno.ECONNREFUSED
SAID = {"refused": "its containers run, and nothing takes a connection at the port that the proxy asks for",
        "stuck": "its containers run, and its program takes no more connections, not from the inside either",
        "silent": "its containers run, and what the proxy sends to them does not arrive",
        "nowhere": "its containers run, and the proxy has no address of them"}
WHY = {"refused": "Its program does not listen at that port any more, or only for itself (127.0.0.1)",             # it is the app's own doing
       "stuck": "Its program hangs, or all of it is busy: what comes in waits for nothing. Its health check asks for something else"}
RULES = "iptables -S DOCKER-USER; nft list chains | grep -E '^table|hook forward'"
_TRY = """
import errno, json, select, socket, sys, time
left, got, poll = {}, {}, select.poll()
for a in json.load(sys.stdin):
    s = socket.socket()
    s.setblocking(False)
    e = s.connect_ex((a.rsplit(":", 1)[0], int(a.rsplit(":", 1)[1])))
    if e not in (0, errno.EINPROGRESS):
        got[a] = e
        continue
    left[s.fileno()] = a, s
    poll.register(s, select.POLLOUT)
end = time.monotonic() + float(sys.argv[1])
while left and (t := end - time.monotonic()) > 0:
    for fd, _ in poll.poll(t * 1000):
        poll.unregister(fd)
        a, s = left.pop(fd)
        got[a] = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
print(json.dumps(got))
"""


def doors(p, ctx) -> list[tuple[str, str, list[str], list[str]]]:
    """(who, its release, the labels of its containers, what the proxy dials for it): each environment with a name, each plane with one."""
    out = []
    for key, r in p.routes_table(ctx).items():
        app, env = key.split("/", 1)
        rel = (ctx.active(app, env) or {}).get("release")
        if r.get("hosts") and rel:
            live = p.read_text(ctx.state / "caddy" / "live" / f"{p.live_name(key)}.up")
            out.append((key, rel, [f"paas.app={app}", f"paas.env={env}", f"paas.release={rel}"], p.upstreams((live or r.get("upstream") or "").strip())))
    return out + [(f"service {r['service']}", "", [f"paas.service-name={r['service']}"], [r["upstream"]]) for r in p.plane_routes(ctx) if not r["stopped"]]


def stands(p, ctx) -> int:
    """The process in whose network the proxy stands; 0 when it does not run."""
    return int((next(iter(p.inspect([ctx.p["proxy_container"]])), {}).get("State") or {}).get("Pid") or 0)


def answers(p, ctx, addresses: list[str], inside: int | None = None) -> dict[str, int] | None:
    """{address: 0 for one that took the connection, else the error}; one that said nothing at all is not in it. None: not known. Asked from
    where the proxy stands, or from within the network of the container whose process is `inside`."""
    pid = inside or stands(p, ctx)
    if not pid:
        return None                                             # the proxy does not run: edgekeep has that
    r = p.run(["nsenter", f"--net=/proc/{int(pid)}/ns/net", "--", sys.executable, "-I", "-S", "-c", _TRY, str(WAIT)],
              check=False, timeout=60, input=json.dumps(addresses))
    try:
        got = json.loads(r.stdout) if r.returncode == 0 else None
    except ValueError:
        return None
    return got if isinstance(got, dict) else None


def outside(error: str) -> bool:
    """A release that failed because nothing got through to it, which is this server's doing and not its own."""
    return SAID["silent"] in error or SAID["nowhere"] in error


def at(p, ctx, spec: dict) -> list[str]:
    """What the proxy will dial for this release: the address of each copy, or its name where it has none now."""
    key = f"{spec['app']}/{spec['env']}"
    return p.upstreams(p.with_addresses(ctx, {key: {"upstream": p.upstream_for(spec), "release": spec["release"]}})[key]["upstream"])


def _how(p, got: dict, ups: list[str]) -> str:
    """How nobody gets a connection to any of them (a key of SAID), or "" when one takes it."""
    if any(got.get(a) == 0 for a in ups):
        return ""
    return "refused" if REFUSED in map(got.get, ups) else "silent" if any(p.IPV4_DIAL_RE.match(a) for a in ups) else "nowhere"


def _whose(p, ctx, how: str, ups: list[str], cs: list[dict]) -> str:
    """The same question from inside its own containers, where nothing stands in between. A program that takes the connection there is cut off
    on the way, also where a rule refuses it (REJECT). One that does not is to blame itself: a queue that is full of connections it never
    took looks from outside like a firewall that drops them."""
    got: dict | None = None
    for c in cs if how in ("refused", "silent") else ():
        here = {n.get("IPAddress") for n in (c["NetworkSettings"]["Networks"] or {}).values()}
        mine = [a for a in ups if a.rsplit(":", 1)[0] in here]
        if mine and c["State"].get("Pid") and (said := answers(p, ctx, mine, c["State"]["Pid"])) is not None:
            got = {**(got or {}), **said}
    if got is None:
        return how
    return "silent" if 0 in got.values() else "refused" if REFUSED in got.values() else "stuck"


def why_not(p, ctx, spec: dict) -> str:
    """Of a release that is about to serve and is healthy inside: why the proxy gets no connection to it, or "" when it does or nobody can say."""
    ups = at(p, ctx, spec)
    got = answers(p, ctx, [a for a in ups if p.IPV4_DIAL_RE.match(a)])
    if got is None or not (how := _how(p, got, ups)):
        return ""
    cs = p.containers([f"paas.app={spec['app']}", f"paas.env={spec['env']}", f"paas.release={spec['release']}"])
    how, port = _whose(p, ctx, how, ups, cs), ups[0].rsplit(":", 1)[1]
    there = sorted(_listens(cs, (spec.get("meta") or {}).get("route_service")), key=lambda x: not x.endswith(":" + port))[:6] if how == "refused" else []
    return f"{SAID[how]} (port {port}{'; inside listens ' + ', '.join(there) if there else ''})"            # history keeps 400 letters


def _listens(cs: list[dict], service: str | None) -> list[str]:
    return sorted({x for c in cs if c["Config"]["Labels"].get("com.docker.compose.service") == service for x in listens(c)})


def listens(c: dict) -> set[str]:
    """Where the programs of this container listen, as the kernel lists it: 127.0.0.1:8080 is for nobody outside, *:3000 is another port."""
    out: set[str] = set()
    for table in ("tcp", "tcp6"):
        with contextlib.suppress(OSError):                      # it ended meanwhile, or this kernel has no IPv6
            out |= _sockets(safefs.read_text(Path(f"/proc/{int(c['State']['Pid'])}/net/{table}")))
    return out


def elsewhere(c: dict, port: int) -> str:
    """Where the programs of this container listen, when none does at `port`; else ""."""
    there = sorted(listens(c)) if c["State"].get("Pid") else []
    return "" if any(x.endswith(f":{port}") for x in there) else ", ".join(there[:4])


def _sockets(table: str) -> set[str]:
    """The listening ones of /proc/PID/net/tcp or tcp6; without the name server that Docker puts into each container. [::]:3000 takes IPv4 too,
    unless its program said that it shall not: that is not shown."""
    out = set()
    for f in (line.split() for line in table.splitlines()[1:]):
        if len(f) > 3 and f[3] == "0A":
            ip, port = f[1].split(":")                          # words of four bytes, each the wrong way round
            at = ipaddress.ip_address(b"".join(bytes.fromhex(ip[i:i + 8])[::-1] for i in range(0, len(ip), 8)))
            if str(at) != "127.0.0.11":
                out.add(f"{f'[{at}]' if at.version == 6 else '*' if at.is_unspecified else at}:{int(port, 16)}")
    return out


def _well(cs: list[dict]) -> bool:
    """Its containers run, and none is called unhealthy or still starting: what is wrong inside has its own words."""
    return bool(cs) and all(c["State"]["Running"] and not c["State"].get("Restarting")
                            and (c["State"].get("Health") or {}).get("Status") not in ("unhealthy", "starting") for c in cs)


def watch(p, ctx) -> list[str]:
    """For the watchdog's list. Holds no lock: a look may take some seconds."""
    f, now = ctx.state / STATE, p.now()
    state = p.read_json(f, {}) or {}
    if clock.within(state.get("at"), EVERY, now) or p.fenced_now(ctx):
        return []
    there = doors(p, ctx)
    got = answers(p, ctx, sorted({a for *_, ups in there for a in ups if p.IPV4_DIAL_RE.match(a)})) if there else {}
    if got is None:
        return []
    was, cut, new, out = state.get("cut") or {}, {}, [], []
    for key, rel, labels, ups in there:
        if not ups or not (how := _how(p, got, ups)) or not _well(cs := p.containers(labels)):
            continue
        how = _whose(p, ctx, how, ups, cs)
        rec = was.get(key) if (was.get(key) or {}).get("release") == rel else {}
        rec = cut[key] = {"release": rel, "since": rec.get("since") or p.iso(), "passes": int(rec.get("passes") or 0) + 1, "told": rec.get("told"), "how": how}
        out.append(f"{key}: {SAID[how]}")
        if rec["passes"] >= PASSES and not clock.within(rec["told"], AGAIN, now):
            rec["told"] = now
            new.append(key)
    if new:
        ctx.event("app.unreached", **_whom(new), since=min(cut[k]["since"] for k in new), error=SAID[cut[new[0]]["how"]], next="pctl doctor")
    if back := [k for k, r in was.items() if r.get("told") and k not in cut and k in {d[0] for d in there}]:
        ctx.event("app.reached", **_whom(back), since=min(str(was[k].get("since")) for k in back))
    p.write_atomic(f, json.dumps({"at": now, "cut": cut}))
    return out


def _whom(keys: list[str]) -> dict:
    """An event is of one environment or service, or names those that it is about."""
    if len(keys) > 1:
        return {"apps": keys[:20], "count": len(keys)}
    return {"service": keys[0][8:]} if keys[0].startswith("service ") else dict(zip(("app", "env"), keys[0].split("/", 1)))


def known(p, ctx) -> dict[str, dict]:
    """{who: record} of those that nobody gets through to, seen often enough to say so."""
    cut = (p.read_json(ctx.state / STATE, {}) or {}).get("cut") or {}
    return {k: r for k, r in cut.items() if isinstance(r, dict) and int(r.get("passes") or 0) >= PASSES}


def findings(p, ctx) -> list[dict]:
    """For the doctor. Several that nothing arrives at have one reason, and it is in none of them."""
    cut = known(p, ctx)
    cut_off = sorted(k for k, r in cut.items() if r.get("how") not in WHY)
    fw = [issues.act(RULES, "safe", "a DROP or REJECT among the first, or `policy drop` in a table that is not Docker's (`ip filter`): that chain needs "
                                    "`ct state established,related accept` and `iifname \"br-*\" accept`")]
    out = []
    if len(cut_off) > 1:
        out.append(issues.finding(
            "critical", f"Nobody gets through to {len(cut_off)} apps, though their containers run",
            [f"{', '.join(cut_off[:8])}{' ...' if len(cut_off) > 8 else ''}, since {min(str(cut[k].get('since')) for k in cut_off)}: every visitor gets 502",
             "the watchdog opens a connection to each from where the proxy stands, once a minute"],
            [{"text": "A firewall beside Docker's own rules drops what the proxy sends: a chain for forwarded packets that ends in a drop", "confidence": "high"}], fw))
    for key in sorted(k for k in cut if len(cut_off) < 2 or k not in cut_off):
        how = str(cut[key].get("how"))
        own = [issues.act(f"pctl service show {key[8:]}", "safe", "what each part of it says")] if key.startswith("service ") else [
            issues.act(f"pctl logs {key.replace('/', ' ')} -n 100", "safe", "what it said when it started"),
            issues.act(f"pctl restart {key.replace('/', ' ')}", "changes-state", "starts it again in new containers")]
        out.append(issues.finding(
            "critical", f"Nobody gets through to {key}, though its containers run", [f"since {cut[key].get('since')}: {SAID.get(how, how)}; every visitor gets 502"],
            [{"text": WHY[how], "confidence": "high"} if how in WHY else {"text": "A rule of the firewall drops what the proxy sends to it", "confidence": "medium"}],
            own if how in WHY else fw + own, subject=key))
    return out
