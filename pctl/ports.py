"""A TCP port of this server for an app: `[env.<env>.ports.<name>]` in paas.toml (docs/ports.md; the rules: portrule.py; who hands the connections on:
portrelay.py, as paas-ports.service).

A port has three owners who all have to say yes: the server's (`app_ports` in platform.toml says which ports apps may ask for), the firewall's (`pctl ports
--apply` opens them, from root's own shell: what the timers start cannot write in /etc) and the app's (its paas.toml says who may connect).

Root writes TARGETS: which port leads to which addresses now. It is written again whenever a release goes live and with everything else that goes by the
addresses of containers (transitions.refresh_live), and the relay goes by it with the next connection."""
from __future__ import annotations

import contextlib
import json
import pwd
import re
import socket
import subprocess
import time
from pathlib import Path

import clock
import dockerask
import issues
import portrule
import safefs
import ufwrules

UNIT, ACCOUNT = "paas-ports.service", "paas-ports"
TARGETS = "ports.json"                                   # in /run/paas-port-targets, root's: read by the relay before each connection
SHOWN = "ports.json"                                     # in /run/paas: what `status` says, for Bridge, which may not ask the firewall
STALE, LOOKS = 120, 3600
COMMENT = "paas app port"                                # on the firewall's lines that are ours to take away
WAIT = 20                                                # seconds that a new release has to take a connection on each of its ports
STATES = {"open": "open", "refused": "CLOSED", "other": "CLOSED", "down": "CLOSED", "taken": "CLOSED", "shut": "SHUT IN THE FIREWALL", "nobody": "open, but the app has no healthy container for it"}


def of(envc: dict) -> dict:
    said = envc.get("ports")
    return said if isinstance(said, dict) else {}


def own(ctx) -> set[int]:
    """What this server needs itself: SSH's port, which the installer writes down, and those of direct HTTPS."""
    return {int(x) for x in ctx.p["allowed_public_ports"]} | ({80, 443} if ctx.p.get("direct_https") else set())


def violations(ctx, paas: dict, envc: dict, services: dict, once: set[str]) -> list[str]:
    if "ports" in (paas.get("defaults") or {}) or envc.get("preview") and "ports" in envc:
        return ["ports belongs to one environment, since a port of this server has one owner: [env.<environment>.ports.<name>], not [defaults] and not a preview"]
    return portrule.violations(envc.get("ports"), services, once, paas["route_service"], ctx.policy["app_ports"], own(ctx))


# ------------------------------------------------------------------------------------------- whose a port is
def _asked(conf: dict) -> set:
    return {x.get("port") for x in of(conf).values() if isinstance(x, dict)}


def _live(p, ctx) -> dict[str, dict]:
    """The releases that serve and have a port: {app/env: its specification}."""
    out = {}
    for app, env in p.all_active(ctx):
        act = ctx.active(app, env)
        spec = p.stored_spec(ctx, app, env, act["release"]) if act else None
        if spec and of(spec["env_config"]):
            out[f"{app}/{env}"] = {**spec, "_since": str(act.get("since") or "")}
    return out


def refusals(p, ctx, app: str, env: str, envc: dict, repo=None, alone: bool = False) -> list[str]:
    """Why these ports cannot be APP/ENV's: Git gives one of them to somebody else as well, or somebody runs with it whom Git does not ask for (any more).
    `repo`: where the app's files under review are; `alone`: every other app's too."""
    mine = _asked(envc)
    if not mine:
        return []
    import hostclaims
    repos = {} if alone else {a: ctx.repo for a in p.list_apps(ctx.repo)}
    if repo:
        repos.update({a: repo for a in p.list_apps(repo)})
    git, key = hostclaims.asked(p, ctx, repos, _asked), f"{app}/{env}"
    held = {n: f"{k}, which runs and which Git does not ask for now" for k, spec in ({} if alone else _live(p, ctx)).items() if k not in git and k != key for n in _asked(spec["env_config"])}
    held.update({n: k for k, ports in git.items() if k != key for n in ports})
    return [f"port {n} already belongs to {held[n]}: a port has one owner" for n in sorted(x for x in mine if x in held)]


def _owners(p, ctx, live: dict[str, dict]) -> dict[int, str]:
    """{port: who has it}. Of two that run with one port it is the one that Git gives it to: it moves in one commit, and the other one goes on without it."""
    by: dict[int, list] = {}
    for key, spec in live.items():
        for n in _asked(spec["env_config"]):
            by.setdefault(n, []).append(key)
    git = {}
    if any(len(keys) > 1 for keys in by.values()):
        import hostclaims
        with contextlib.suppress(p.PctlError, OSError):
            git = hostclaims.asked(p, ctx, {a: ctx.repo for a in p.list_apps(ctx.repo)}, _asked)
    return {n: min(keys, key=lambda k: (n not in git.get(k, ()), live[k]["_since"], k)) for n, keys in by.items()}


# ------------------------------------------------------------------------------------------- where it leads
def addresses(p, spec: dict, service: str, cs: list[dict]) -> list[str]:
    """Of the containers of this release that run `service`, in the environment's own networks: those that are well, or, if none is, those that run."""
    front, mine = p.app_net_names(spec["app"], spec["env"]), f"{spec['project']}_"
    out: dict[bool, list] = {True: [], False: []}
    for c in cs:
        lb, st = c["Config"].get("Labels") or {}, c["State"]
        if (lb.get("paas.app"), lb.get("paas.env"), lb.get("paas.release"), lb.get("paas.service")) != (spec["app"], spec["env"], spec["release"], service) or not st.get("Running"):
            continue
        nets = c["NetworkSettings"]["Networks"] or {}
        at = next((ip for n in [*front, *(x for x in sorted(nets) if x.startswith(mine) or x.lstrip("0123456789-_").startswith(mine))] if (ip := (nets.get(n) or {}).get("IPAddress"))), None)
        if at:
            out[dockerask.answers(c)].append(at)
    return sorted(out[True] or out[False])


def ready(p, ctx, spec: dict) -> str:
    """Whether a release takes connections on its ports, before anybody is sent there: "", or what is wrong. Its health check asks for something else."""
    mine = [portrule.one(k, x, spec["meta"]["route_service"]) for k, x in of(spec["env_config"]).items()]
    left, end, why = list(mine), time.monotonic() + WAIT, ""
    while left:
        cs = p.containers([f"paas.app={spec['app']}", f"paas.env={spec['env']}", f"paas.release={spec['release']}"])
        for x in list(left):
            ats = addresses(p, spec, x["service"], cs)
            bad = [e for a in ats if (e := _takes(a, x["to"]))]
            if ats and not bad:
                left.remove(x)
            else:
                why = f"ports.{x['name']}: nothing in {x['service']} takes a connection on port {x['to']}" + (f" ({bad[0]})" if bad else ", because it does not run")
        if left:
            if time.monotonic() >= end:
                return why
            time.sleep(1)
    return ""


def _takes(address: str, port: int) -> str:
    try:
        socket.create_connection((address, port), timeout=3).close()
        return ""
    except OSError as e:
        return "no answer" if isinstance(e, TimeoutError) else e.strerror or type(e).__name__


# ------------------------------------------------------------------------------------------- what the relay goes by
def _dir(ctx) -> Path:
    return ctx.run.with_name(ctx.run.name + "-port-targets")


def _allowed(p, ctx, n: int) -> str:
    """Why this port may not be open now, whatever it was when the release went live."""
    try:
        if n in own(ctx):
            return "this server needs it itself"
        return "" if portrule.within(n, portrule.ranges(ctx.policy["app_ports"])) else "app_ports in /etc/paas/platform.toml does not have it"
    except ValueError as e:
        return str(e)


def keep(p, ctx) -> None:
    """Every port leads to the release that serves now, and to nobody else's."""
    if not (_dir(ctx) / TARGETS).exists() and not _live(p, ctx):
        return
    try:
        d = _dir(ctx)
        p.ensure_dir(d, 0o755)
        with p.flocked(d / "lock"):                      # one after the other: who began before a release went live would write the old one
            live = _live(p, ctx)
            want = _wanted(p, ctx, live)
            text = json.dumps({"ports": want}, indent=1)
            if p.read_text(d / TARGETS) != text:
                p.write_atomic(d / TARGETS, text, mode=0o644)
            _around(p, bool(want))
            if live:
                p.write_atomic(ctx.run / SHOWN, json.dumps({"at": p.now(), "rows": _rows(p, ctx, live, want, _shut(p, ctx, sorted(x["port"] for x in want)))}), mode=0o660)
            else:
                (d / TARGETS).unlink(missing_ok=True)
                (ctx.run / SHOWN).unlink(missing_ok=True)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, p.PctlError) as e:
        p.log("warn", "the ports that apps have were not looked at", error=f"{type(e).__name__}: {e}"[:200])


def _wanted(p, ctx, live: dict[str, dict]) -> list[dict]:
    owners, was = _owners(p, ctx, live), {}
    with contextlib.suppress(OSError, ValueError, KeyError, TypeError):
        was = {(x["port"], x["release"]): x["to"] for x in safefs.load_json(_dir(ctx) / TARGETS)["ports"]}
    try:
        cs = p.containers(["paas.managed=true"]) if live else []
    except p.PctlError:                                  # Docker does not answer; the containers go on meanwhile, where they are
        cs = None
    out = []
    for key, spec in sorted(live.items()):
        for k, said in of(spec["env_config"]).items():
            x = portrule.one(k, said, spec["meta"]["route_service"])
            if owners[x["port"]] != key or _allowed(p, ctx, x["port"]):
                continue
            to = was.get((x["port"], spec["release"]), []) if cs is None else [[a, x["to"]] for a in addresses(p, spec, x["service"], cs)]
            out.append({"port": x["port"], "app": spec["app"], "env": spec["env"], "release": spec["release"], "from": x["from"], "proxy_protocol": x["proxy_protocol"], "to": to})
    return sorted(out, key=lambda x: x["port"])


def _around(p, wanted: bool) -> None:
    """The relay runs while somebody needs it."""
    runs = p.run(["systemctl", "is-active", UNIT], check=False).stdout.strip() == "active"
    if wanted != runs:
        if wanted:
            p.run(["systemctl", "reset-failed", UNIT], check=False)
        p.run(["systemctl", "start" if wanted else "stop", UNIT], check=False, timeout=60)


# ------------------------------------------------------------------------------------------- the firewall
def _shut(p, ctx, ports: list[int], again: bool = False) -> list[int]:
    """Those that this server's firewall lets nobody through to. ufw takes a third of a second to say it, so it is asked once an hour, for new ports, and
    by whoever looks at them."""
    f = _dir(ctx) / "firewall.json"
    was = p.read_json(f, {}) or {}
    if not ports or not again and was.get("ports") == ports and clock.within(was.get("at"), LOOKS, p.now()):
        return was.get("shut", []) if ports else []
    fw = ufwrules.read(p.run(ufwrules.ASK, check=False).stdout)
    shut = [n for n in ports if fw["active"] and not ufwrules.lets_some_in(fw, n)]
    p.write_atomic(f, json.dumps({"at": p.now(), "ports": ports, "shut": shut}))
    return shut


def _word(low: int, high: int) -> str:
    return f"{low}/tcp" if low == high else f"{low}:{high}/tcp"


def _listening(p) -> dict[int, str]:
    """{port: the program that listens on it}, but for the relay's own."""
    try:
        relay = pwd.getpwnam(ACCOUNT).pw_uid
    except KeyError:
        relay = None
    out = {}
    for line in p.run(["ss", "-Htlnpe"]).stdout.splitlines():
        parts, uid, name = line.split(), re.search(r"\buid:(\d+)", line), re.search(r'users:\(\("([^"]+)"', line)
        port = parts[3].rpartition(":")[2] if len(parts) > 3 else ""
        if port.isdigit() and (relay is None or not uid or int(uid[1]) != relay):
            out[int(port)] = name[1] if name else "unknown"
    return out


def apply(p, ctx, who: str) -> dict:
    """The firewall lets through what `app_ports` names, and what it named before no more. A port on which another program listens stays as it is: it would
    show that program to everybody."""
    if not p.can_read_firewall():
        raise p.PctlError("the firewall is root's: run this in root's own shell on the server")
    try:
        want = portrule.ranges(ctx.policy["app_ports"])
    except ValueError as e:
        raise p.PctlError(str(e), hint="/etc/paas/platform.toml, [policy]") from e
    if bad := sorted(n for n in own(ctx) if portrule.within(n, want)):
        raise p.PctlError(f"app_ports names {', '.join(map(str, bad))}, which this server needs itself", hint="/etc/paas/platform.toml, [policy]")
    if there := {n: who for n, who in _listening(p).items() if portrule.within(n, want)}:
        raise p.PctlError("another program listens there already: " + ", ".join(f"{n} ({who})" for n, who in sorted(there.items())) +
                          "; take the port out of app_ports, or stop the program", hint="ss -tlnp")
    fw = ufwrules.read(p.run(ufwrules.ASK, check=False).stdout)
    done: dict = {"active": fw["active"], "app_ports": [_word(*r) for r in want], "opened": [], "closed": []}
    if fw["active"]:
        for r in sorted({r["to"] for r in fw["rules"] if r["comment"] == COMMENT} - set(done["app_ports"])):
            p.run(["ufw", "delete", "allow", r])
            done["closed"].append(r)
        for low, high in want:
            if not all(ufwrules.lets_some_in(fw, n) for n in range(low, high + 1)):
                p.run(["ufw", "allow", _word(low, high), "comment", COMMENT])
                done["opened"].append(_word(low, high))
    if done["opened"] or done["closed"]:
        ctx.event("ports.firewall", opened=done["opened"], closed=done["closed"], by=who)
    (_dir(ctx) / "firewall.json").unlink(missing_ok=True)
    keep(p, ctx)
    return done


def told(done: dict) -> str:
    if not done["app_ports"] and not done["closed"]:
        return "no port is for apps to ask for on this server: name them in app_ports under [policy] in /etc/paas/platform.toml (docs/ports.md)"
    out = [f"apps may ask for: {', '.join(done['app_ports']) or 'no port any more'}"]
    if not done["active"]:
        return "\n".join([*out, "ufw is not active on this server, so nothing here keeps a port shut; a firewall of your provider's may"])
    out += [f"{what} in this server's firewall: {', '.join(done[k])}" for k, what in (("opened", "opened"), ("closed", "closed")) if done[k]]
    return "\n".join(out if len(out) > 1 else [*out, "the firewall lets them through already"]) + "\nA firewall of your provider's in front of the server has to do so as well."


# ------------------------------------------------------------------------------------------- what is said about them
def _seen(p, ctx) -> dict:
    """What the relay wrote last. It is a program that strangers talk to: what does not look right is not there."""
    d, out = p.read_json(ctx.run.with_name(ctx.run.name + "-ports") / "seen.json", {}), {"fresh": False, "error": None, "ports": {}}
    try:
        out["fresh"] = clock.within(d.get("at"), STALE, p.now())
        out["error"] = str(d["error"])[:200] if d.get("error") else None
        for n, x in (d.get("ports") or {}).items():
            out["ports"][int(n)] = {"open": x["open"] is True, "error": str(x["error"])[:100] if x["error"] else None, **{k: int(x[k]) for k in ("now", "total", "unserved", "full")},
                                    "refused": [(str(portrule.ipaddress.ip_address(a)), int(times), float(last)) for a, times, last in x["refused"]]}
    except (KeyError, TypeError, ValueError, AttributeError) as e:
        p.log("warn", f"what {UNIT} wrote is not understood", error=type(e).__name__)
    return out


def _rows(p, ctx, live: dict[str, dict], want: list[dict], shut: list[int]) -> list[dict]:
    seen, leads, owners, out = _seen(p, ctx), {(x["port"], x["app"], x["env"]): x for x in want}, _owners(p, ctx, live), []
    for key, spec in sorted(live.items()):
        for k, said in of(spec["env_config"]).items():
            x = portrule.one(k, said, spec["meta"]["route_service"])
            n, mine = x["port"], leads.get((x["port"], spec["app"], spec["env"]))
            at = seen["ports"].get(n) if mine else None
            state, why = "open", ""
            if why := _allowed(p, ctx, n):
                state = "refused"
            elif owners[n] != key:
                state, why = "other", f"{owners[n]} has this port now"
            elif not seen["fresh"] or at is None:
                state, why = "down", f"{UNIT} does not run"
            elif not at["open"]:
                state, why = "taken", at["error"] or "it is not open yet"
            elif n in shut:
                state, why = "shut", f"pctl ports --apply opens it (a line of your own does as well: ufw allow from NETWORK to any port {n} proto tcp)"
            elif not (mine or {}).get("to"):
                state = "nobody"
            out.append({"app": spec["app"], "env": spec["env"], **x, "state": state, "why": why, "connections": at["now"] if at else 0, "total": at["total"] if at else 0,
                        "unserved": at["unserved"] if at else 0, "full": at["full"] if at else 0,
                        "refused": [{"address": a, "times": t, "last": p.iso(last)} for a, t, last in sorted(at["refused"], key=lambda r: -r[2])] if at else []})
    return out


def status(p, ctx, app: str | None = None, env: str | None = None) -> list[dict]:
    """Of each port that an app here has: whether it is open, to whom, and who was turned away in the last week."""
    if p.can_read_firewall():
        live = _live(p, ctx)
        want = _wanted(p, ctx, live)
        rows = _rows(p, ctx, live, want, _shut(p, ctx, sorted(x["port"] for x in want), again=True)) if live else []
    else:
        rows = (p.read_json(ctx.run / SHOWN, {}) or {}).get("rows") or []
    return [r for r in rows if app in (None, r["app"]) and env in (None, r["env"])]


def human(rows: list[dict]) -> str:
    if not rows:
        return "no app here has a TCP port of its own ([env.production.ports.NAME] in paas.toml; docs/ports.md)"
    out = []
    for r in rows:
        out.append(f"{r['app']}/{r['env']} {r['name']}: port {r['port']} -> {r['service']}:{r['to']}  {STATES[r['state']]}" + (f": {r['why']}" if r["why"] else ""))
        who = r["from"] if isinstance(r["from"], list) else ["anyone"]
        out.append(f"  from {', '.join(who[:6])}{f' and {len(who) - 6} more' if len(who) > 6 else ''}; {r['connections']} connections now, {r['total']} since {UNIT} started"
                   + (f"; the app is told who connects (PROXY {r['proxy_protocol']})" if r["proxy_protocol"] else ""))
        if r["unserved"]:
            out.append(f"  {r['unserved']} found nobody: no container of the app took them")
        if r["full"]:
            out.append(f"  {r['full']} were turned away because there were too many at once")
        if r["refused"]:
            out.append("  turned away in the last week, not in `from`: " + ", ".join(f"{x['address']} ({x['times']} times, last {x['last']})" for x in r["refused"][:5])
                       + (f" and {len(r['refused']) - 5} more (--json)" if len(r["refused"]) > 5 else ""))
    return "\n".join(out)


def findings(p, ctx) -> list[dict]:
    """For the doctor."""
    out = []
    for r in status(p, ctx):
        key, subject = f"{r['app']}/{r['env']}", f"app:{r['app']}/{r['env']}"
        if r["state"] in ("open", "nobody"):             # an app without a healthy container has a finding of its own
            continue
        do = {"shut": issues.act("pctl ports --apply", "changes-state", "opens in the firewall what app_ports names"),
              "down": issues.act(f"systemctl status {UNIT}", "safe", "why it does not run"),
              "taken": issues.act(f"ss -tlnp 'sport = :{r['port']}'", "safe", "which program that is"),
              "refused": issues.act("pctl ports", "safe", "add the port to app_ports in /etc/paas/platform.toml, or take it out of the app's paas.toml"),
              "other": issues.act("pctl ports", "safe", "take the port out of one of the two")}[r["state"]]
        out.append(issues.finding("high", f"nobody can connect to port {r['port']} of {key}", [f"ports.{r['name']}: {r['why']}"], [], [do], subject=subject))
    return out


def open_now(ctx) -> set[int]:
    """For the audit: these are open on purpose."""
    try:
        return {int(x["port"]) for x in safefs.load_json(_dir(ctx) / TARGETS)["ports"]}
    except (OSError, ValueError, KeyError, TypeError):
        return set()
