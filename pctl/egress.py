"""An app that may go to some places only: `egress = ["api.stripe.com:443", ...]` in paas.toml (docs/egress.md; the rules: egressrule.py; the name server:
egressdns.py).

The rules are in the kernel before the first container of such a release starts, and before Docker starts the ones that are there when the server does
(paas-registry-fence.service): they go by the interfaces of the environment's networks, whose names are ours to choose. A release whose rules cannot be
loaded does not start. While two releases of an environment run, both lists count; a minute after the older one is gone, only the list of the other.

What root knows of it is in RECORD, which nobody else writes; rules.json in /run/paas-egress is the copy that the name server reads."""
from __future__ import annotations

import contextlib
import grp
import json
import os
import re
import subprocess
from pathlib import Path

import clock
import composefile
import egressrule
import issues
import rootledger
import safefs
import ufwrules

RECORD, UNIT, ACCOUNT = "egress.json", "paas-names.service", "paas-names"
SHOWN = "egress.json"                                 # in /run/paas: what `status` says, for Bridge, which reads neither of the other two
CONTAINERS = "172.30.0.0/16"                          # where Docker takes the apps' networks from (host/bootstrap.sh)
STALE = 120


def listed(envc: dict) -> list[str] | None:
    said = envc.get("egress")
    return said if isinstance(said, list) else None


def options(said, name: str, closed: bool) -> dict:
    """For Compose: a network of the app's own file, whose interface is to have the name that the rules go by."""
    if not isinstance(said, list) or closed:
        return {}
    return {"driver_opts": {"com.docker.network.bridge.name": egressrule.link(name)}}


def _links(p, spec: dict) -> list[str]:
    nets = {"default": None, **(spec["compose"].get("networks") or {})}
    own = [composefile.network(spec["project"], n, False) for n, said in nets.items() if not (said or {}).get("internal")]
    return sorted(map(egressrule.link, [p.net_name(spec["app"], spec["env"], spec["env_config"]["egress"]), *own]))


def network(p, ctx, spec: dict) -> None:
    """The environment's own network, with the proxy in it; and what limits it, first."""
    app, env, said = spec["app"], spec["env"], spec["env_config"].get("egress", "open")
    name = p.net_name(app, env, said)
    if isinstance(said, list):
        admit(p, ctx, spec)
    p.ensure_network(ctx, name, {"paas.app": app, "paas.env": env}, internal=said == "none", link=egressrule.link(name) if isinstance(said, list) else None)


def _dir(ctx) -> Path:
    """/run/paas -> /run/paas-egress: root's, and readable for the name server's account alone. Who can read the lock can hold it."""
    return ctx.run.with_name(ctx.run.name + "-egress")


def _seen(p, ctx) -> dict:
    """What the name server wrote last. It is a program that strangers talk to: what does not look right is not there."""
    d = p.read_json(ctx.run.with_name(ctx.run.name + "-names") / "seen.json", {})
    out = {"fresh": False, "envs": {}}
    try:
        out["fresh"] = clock.within(d.get("at"), STALE, p.now())
        for key, e in (d.get("envs") or {}).items():
            out["envs"][key] = {"names": [(_plain(n), int(x["times"]), float(x["last"])) for n, x in e["names"].items()],
                                "refused": [(_plain(a), _plain(proto), int(port), float(last)) for a, proto, port, last in e["refused"]],
                                "named": [(_plain(n), _plain(a), _plain(proto), int(port)) for n, a, proto, port in e["named"]]}
    except (KeyError, TypeError, ValueError, AttributeError) as e:
        p.log("warn", "what the name server for apps with an egress list wrote is not understood", error=type(e).__name__)
    return out


def _record(ctx) -> dict:
    try:
        return safefs.load_json(rootledger.mirror_dir(ctx) / RECORD, limit=8 << 20)["envs"]
    except FileNotFoundError:
        return {}


def _write(p, ctx, envs: dict) -> None:
    p.write_atomic(rootledger.make_ledger(ctx) / RECORD, json.dumps({"envs": envs}, indent=1), mode=0o600)


def _its_own() -> dict:
    """For the name server to read: root's, with its group. No setgid bit on the directory instead: the timers' units may not set one."""
    with contextlib.suppress(KeyError):
        return {"uid": 0, "gid": grp.getgrnam(ACCOUNT).gr_gid} if os.geteuid() == 0 else {}
    return {}


@contextlib.contextmanager
def _held(p, ctx):
    """Root and the name server change the table one after the other."""
    d = _dir(ctx)
    p.ensure_dir(d, 0o750, **_its_own())
    with p.flocked(d / "lock"):
        safefs.set_file(d / "lock", 0o640, **_its_own())
        yield


def admit(p, ctx, spec: dict) -> None:
    """The rules of this release are in force when this returns. It raises when they cannot be: the release is not started then."""
    key, envc = f"{spec['app']}/{spec['env']}", spec["env_config"]
    with _held(p, ctx):
        envs = _record(ctx)
        envs.setdefault(key, {})[spec["release"]] = {"to": envc["egress"], "links": _links(p, spec), "try": envc.get("egress_try") is True, "by": _process(os.getpid())}
        _write(p, ctx, envs)
        why = _load(p, ctx, envs, again=True)
        runs = _around(p, True)                       # in here: a pass that has just seen the last list go would stop it again
    if why:
        raise p.PctlError(f"{key} may go to some places only, and that cannot be enforced on this server now: {why}")
    if any(egressrule.parse(x).name for x in envc["egress"]) and (shut := _shut_out(p) if runs else f"{UNIT}, which answers for them, does not start (journalctl -u {UNIT})"):
        raise p.PctlError(f"{key} may go to some names only, and would find none of them: {shut}")


def merged(envs: dict) -> dict[str, dict]:
    """{app/env: what counts now}: of all its releases that are there."""
    return {key: {"to": list(dict.fromkeys(x for r in rel.values() for x in r["to"])), "links": sorted({x for r in rel.values() for x in r["links"]}),
                  "try": any(r["try"] for r in rel.values())} for key, rel in sorted(envs.items()) if rel}


def _missing(want: dict, have: dict) -> list[str]:
    """Whose rules are not in the kernel, or not whole."""
    return [k for k, e in want.items() if not (h := have.get(egressrule.ident(k))) or not h["whole"] or h["links"] != e["links"]]


def _in_kernel(p) -> dict:
    r = p.run(["nft", "-j", "list", "table", "inet", egressrule.TABLE], check=False, timeout=30)
    return egressrule.held(r.stdout) if r.returncode == 0 else {}


def _load(p, ctx, envs: dict, again: bool) -> str | None:
    """None: what counts is loaded. Else why not."""
    f, want = _dir(ctx) / "rules.json", merged(envs)
    was = p.read_json(f, {}) or {}
    if not again and not want and was.get("envs") == want and not was.get("error"):
        return None
    try:
        have = _in_kernel(p)
        if not again and was.get("envs") == want and not was.get("error") and not _missing(want, have):
            return None
        r = p.run(["nft", "-f", "-"], input=egressrule.script(want, have), check=False, timeout=30)
        why = p.redact((r.stderr or "nft does not say why").strip()[-200:]) if r.returncode else None
    except (OSError, ValueError, subprocess.SubprocessError) as e:
        why = type(e).__name__
    new = f.with_name("rules.new")                       # readable for the name server before it has its name
    p.write_atomic(new, json.dumps({"envs": want, "error": why}))
    safefs.set_file(new, 0o640, **_its_own())
    os.replace(new, f)
    return why


def _process(pid: int) -> list | None:
    """The process, and when it began: a number comes back. None: there is none."""
    try:
        return [pid, int(safefs.read_text(Path(f"/proc/{pid}/stat")).rsplit(")", 1)[1].split()[19])]
    except (OSError, ValueError, IndexError):
        return None


def _there(p, ctx, envs: dict) -> dict:
    """Without the releases that are gone: no container, not the one that serves, not the one of a deploy that was cut off, and whoever let it in is
    no longer at work (it may be about to start it)."""
    left, found = {}, {str(((c.get("Config") or {}).get("Labels") or {}).get("paas.release")) for c in p.containers(["paas.managed=true"], jobs=True)}
    for key, rel in envs.items():
        app, env = key.split("/", 1)
        mine = found | {(d or {}).get("release") for d in (ctx.active(app, env), p.read_json(ctx.env_dir(app, env) / p.JOURNAL, {}))}
        if keep := {rid: r for rid, r in rel.items() if rid in mine or r["by"] and _process(r["by"][0]) == r["by"]}:
            left[key] = keep
    return left


def keep(p, ctx, docker: bool = True, again: bool = False) -> bool:
    """What of it is for releases that are gone goes too. `docker` False: at the start of the server, before Docker. `again`: the kernel may have lost the
    rules. False: they are not in force, which is an event, and a finding of the audit."""
    if not (rootledger.mirror_dir(ctx) / RECORD).exists():
        return True
    try:
        with _held(p, ctx):
            envs = _record(ctx)
            if docker and (left := _there(p, ctx, envs)) != envs:
                _write(p, ctx, left)
                envs = left
            before = (p.read_json(_dir(ctx) / "rules.json", {}) or {}).get("error")
            why = _load(p, ctx, envs, again)
            if docker:
                _around(p, bool(envs), wait=not again)
                _show(p, ctx, bool(envs))
                if not envs:
                    (rootledger.mirror_dir(ctx) / RECORD).unlink(missing_ok=True)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, p.PctlError) as e:
        p.log("warn", "what limits where some apps may go was not looked at", error=type(e).__name__)
        return False
    if why and why != before:
        ctx.event("egress.not_enforced", error=why, next="pctl egress")
    return not why


def forget(p, ctx, app: str, env: str) -> None:
    """The environment is removed."""
    if (rootledger.mirror_dir(ctx) / RECORD).exists():
        with _held(p, ctx):
            envs = _record(ctx)
            if envs.pop(f"{app}/{env}", None):
                _write(p, ctx, envs)
                _load(p, ctx, envs, again=True)


def _around(p, wanted: bool, wait: bool = True) -> bool:
    """The name server runs while an app needs it. False: it does not run. Without `wait` it is only asked for: its unit starts after the fence's, so the
    fence would wait here for a unit that waits for it (R15-86)."""
    runs = p.run(["systemctl", "is-active", UNIT], check=False).stdout.strip() == "active"
    if wanted != runs:
        if wanted:
            p.run(["systemctl", "reset-failed", UNIT], check=False)            # else one that failed a few times is not tried any more
        runs = p.run(["systemctl", *(["enable", "--now"] if wanted else ["disable", "--now"]), *([] if wait else ["--no-block"]), UNIT], check=False, timeout=60).returncode == 0 and wanted
    return runs


OPENS = ["ufw", "insert", "1", "allow", "in", "from", CONTAINERS, "to", egressrule.SERVER, "port", str(egressrule.PORT)]


def _shut_out(p) -> str | None:
    """Why the questions do not reach the name server: containers reach nothing of this server, and the line that lets these through is missing. The
    installer writes it (host/bootstrap.sh); the timers' units cannot, /etc is read-only for them."""
    fw = ufwrules.read(p.run(ufwrules.ASK, check=False).stdout)
    if not fw["active"]:
        return None
    says = next((r["action"] for r in fw["rules"] if r["family"] == "4" and r["direction"] == "IN" and r["from"] in (CONTAINERS, "Anywhere")
                 and (r["to"] == "Anywhere" or r["to"].startswith(f"{egressrule.SERVER} {egressrule.PORT}"))), None if fw["default"] == "allow" else "DENY")
    return None if says in (None, "ALLOW") else f"this server's firewall keeps the questions of containers from {UNIT}. Fix: {' '.join(OPENS)}"


def _show(p, ctx, wanted: bool) -> None:
    if wanted:
        p.write_atomic(ctx.run / SHOWN, json.dumps({"at": p.now(), "rows": _rows(p, ctx)}), mode=0o660)
    else:
        (ctx.run / SHOWN).unlink(missing_ok=True)


def _rows(p, ctx) -> list[dict]:
    rules, seen = p.read_json(_dir(ctx) / "rules.json", {}) or {}, _seen(p, ctx)
    out = []
    for key, e in (rules.get("envs") or {}).items():
        app, env = key.split("/", 1)
        mine = seen["envs"].get(key) or {"names": [], "refused": [], "named": []}
        refused = [{"to": n, "times": t, "last": p.iso(last)} for n, t, last in mine["names"]]
        refused += [{"to": f"{a}:{port}" + ("" if proto == "tcp" else f"/{proto}"), "times": None, "last": p.iso(last)} for a, proto, port, last in mine["refused"]]
        out.append({"app": app, "env": env, "to": e["to"], "try": e["try"], "enforced": not rules.get("error"), "error": rules.get("error"),
                    "names_answered": seen["fresh"], "open": [{"name": n, "address": a, "port": port, "proto": proto} for n, a, proto, port in mine["named"]],
                    "refused": sorted(refused, key=lambda x: x["last"], reverse=True)})
    return out


def status(p, ctx, app: str | None = None, env: str | None = None) -> list[dict]:
    """Of each environment with a list: what is in it, which addresses its names have now, and what was refused in the last week."""
    rows = _rows(p, ctx) if os.access(_dir(ctx), os.R_OK) else (p.read_json(ctx.run / SHOWN, {}) or {}).get("rows") or []
    return [r for r in rows if app in (None, r["app"]) and env in (None, r["env"])]


def _plain(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.*> -]", "?", str(name))[:160]


def human(rows: list[dict]) -> str:
    if not rows:
        return 'no app here has a list of places it may go to (egress = ["api.example.com:443"] in paas.toml; docs/egress.md)'
    out = []
    for r in rows:
        out.append(f"{r['app']}/{r['env']}: " + ("NOT ENFORCED: " + str(r["error"]) if not r["enforced"] else "refuses nothing yet, only notes it (egress_try)" if r["try"] else "goes to these places only"))
        if not r["names_answered"]:
            out.append(f"  names are NOT ANSWERED: {UNIT} does not run (systemctl status {UNIT})")
        for x in r["to"]:
            d = egressrule.parse(x)
            now = sorted({o["address"] for o in r["open"] if any(d == y for y in egressrule.of_name(o["name"], [d])) and o["port"] == d.low and o["proto"] == d.proto})
            out.append(f"  {x}" + (f"  ({', '.join(now[:4])}{f' and {len(now) - 4} more' if len(now) > 4 else ''})" if now else ""))
        if r["refused"]:
            out.append("  " + ("would be refused" if r["try"] else "refused") + " in the last week:")
            out += [f"    {x['to']}  last {x['last']}" + (f", {x['times']} times" if x["times"] else "") for x in r["refused"][:20]]
            if len(r["refused"]) > 20:
                out.append(f"    and {len(r['refused']) - 20} more (--json)")
    return "\n".join(out)


def findings(p, ctx) -> list[dict]:
    """For the doctor."""
    out, now = [], p.now()
    for r in status(p, ctx):
        key, subject = f"{r['app']}/{r['env']}", f"app:{r['app']}/{r['env']}"
        if not r["enforced"]:
            out.append(issues.finding("high", f"{key} may go to some places only, and that is not enforced", [str(r["error"])],
                                      [{"text": "nft or its kernel modules are missing, or another program's rules are in the way", "confidence": "medium"}],
                                      [issues.act("pctl registry-fence apply", "changes-state", "loads the rules again")], subject=subject))
        if not r["names_answered"]:
            out.append(issues.finding("high", f"{key} finds no new name: the name server for apps with a list does not run", [f"{UNIT} has not looked at its rules for {STALE} seconds"], [],
                                      [issues.act(f"systemctl status {UNIT}", "safe", "why"), issues.act(f"systemctl restart {UNIT}", "changes-state", "starts it again")], subject=subject))
        lately = [x for x in r["refused"] if clock.within(clock.epoch(x["last"]), clock.DAY, now)]
        if lately:
            out.append(issues.finding("low", f"{key} {'would be' if r['try'] else 'was'} refused {len(lately)} place{'s' if len(lately) > 1 else ''} in the last day",
                                      [", ".join(x["to"] for x in lately[:8])], [{"text": "the app needs a place that is not in its list, or something in it goes where it should not", "confidence": "medium"}],
                                      [issues.act(f"pctl egress {r['app']} {r['env']}", "safe", "all of them; what it needs goes into `egress` in its paas.toml")], subject=subject))
    return out


def finding(p, ctx) -> dict | None:
    """For `pctl audit`, which is root's and looks into the kernel."""
    try:
        want = merged(_record(ctx))
        bad, shut = (_missing(want, _in_kernel(p)), _shut_out(p)) if want else ([], None)
    except (OSError, ValueError, KeyError, TypeError) as e:
        return {"severity": "high", "kind": "egress_open", "detail": f"what limits where some apps may go could not be read ({type(e).__name__})"}
    if shut and not bad:
        return {"severity": "high", "kind": "egress_names", "detail": f"apps with an egress list find no name: {shut}"}
    return {"severity": "high", "kind": "egress_open", "detail": f"{', '.join(bad)}: may go to some places only (egress in paas.toml), and the rules for it are not in the "
                                                                 "kernel, so it goes anywhere. Fix: pctl registry-fence apply"} if bad else None
