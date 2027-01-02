"""The list of what an upgrade asks of this server: `pctl upgrade-list` (R15-42; U-04 of the review of 0.27.0).

upgradepoints.py has the points and the rule of how a list goes on; here each is looked at on this server, app by app. The upgrade shows it before it asks
(`--from X.Y.Z --look`, run from the release that is about to be installed: it writes nothing), root's hourly audit goes on with it afterwards, and the doctor names what is
left of it. Values of variables are never shown: a row names the variable.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import upgradepoints as points
from newrelease import LIST as FILE
from newrelease import asked as record

CAME_FROM = Path("/var/lib/paas-upgrades/previous.json")        # host/upgrade.sh
CALLERS = ("/etc/crontab", "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly", "/var/spool/cron", "/etc/systemd/system", "/usr/local/bin", "/usr/local/sbin", "/root/bin")


def running(p, ctx) -> list[tuple[str, dict]]:
    out = []
    for app, env in p.all_active(ctx):
        spec = p.stored_spec(ctx, app, env, (ctx.active(app, env) or {}).get("release", "-"))
        if spec:
            out.append((f"{app}/{env}", spec))
    return out


def _health_path(p, ctx) -> list:
    import routing
    specs = dict(running(p, ctx))
    out = []
    for key, r in sorted(p.routes_table(ctx).items()):
        if not r.get("hosts") or key not in specs:
            continue
        path = str((specs[key].get("meta") or {}).get("health_path") or "/")
        status, served = p.probe(ctx, r["hosts"][0], path, timeout=5, gate=r.get("gate"))
        if not status or served != r.get("release"):
            out.append((key, "unknown", f"{path}: no answer of the app's own to judge by" + (f" (status {status})" if status else "")))
        else:
            out.append((key, "done" if routing.answers(status) else "open", f"{path} answers {status}"))
    return out


def _health_check(p, ctx) -> list:
    out = []
    for key, spec in running(p, ctx):
        svc = (spec.get("meta") or {}).get("route_service")
        hc = ((spec.get("compose") or {}).get("services") or {}).get(svc, {}).get("healthcheck") or {}
        if svc and hc:
            off = bool(hc.get("disable")) or hc.get("test") in ("NONE", ["NONE"])
            out.append((key, "open" if off else "done", f"{svc}: its health check is switched off" if off else f"{svc} has one"))
    return out


HOST = re.compile(r"(?:://(?:[^/@\s]*@)?|^)([A-Za-z0-9][A-Za-z0-9_.-]*)(?=[:/]|$)")


def _of_others(cs: list[dict]) -> list[tuple[str, str, str]]:
    """(app/env, variable, whose) for every variable that names a container of another app: its name, its address, or a name in a network that only the other one has."""
    who, names, own = {}, {}, {}
    for c in cs:
        labels = (c.get("Config") or {}).get("Labels") or {}
        app = labels.get("paas.app")
        if not app:
            continue
        key = f"{app}/{labels.get('paas.env')}"
        who[c.get("Id")] = key
        nets = ((c.get("NetworkSettings") or {}).get("Networks") or {}).values()
        mine = {str(c.get("Name") or "").lstrip("/"), *(n.get("IPAddress") for n in nets), *(a for n in nets for a in n.get("Aliases") or [])} - {"", None}
        own.setdefault(app, set()).update(mine)
        for n in mine:
            names.setdefault(n, set()).add(key)
    out = set()
    for c in cs:
        key = who.get(c.get("Id"))
        for line in (c.get("Config") or {}).get("Env") or [] if key else []:
            var, _, value = str(line).partition("=")
            for host in HOST.findall(value) if "://" in value or ":" in value else []:
                if host in names and host not in own[key.split("/")[0]]:
                    out.add((key, var, min(names[host])))
    return sorted(out)


def _neighbours(p, ctx) -> list:
    cs = p.containers(["paas.managed=true"], all_=False)
    out: dict[str, list[str]] = {}
    for key, var, whose in _of_others(cs):
        out.setdefault(key, []).append(f"{var} names a container of {whose}")
    return [(key, "open", "; ".join(v[:4])) for key, v in sorted(out.items())] or [("all apps", "done", "no variable names a container of another app")]


def _ship(p, ctx) -> list:
    import uploads
    old = set(uploads.unsaid(ctx))
    return [(app, "open" if app in old else "done", "its newest image came without a statement of its job" if app in old else "its job says which image it is") for app in sorted(old | _said(ctx))]


def _said(ctx) -> set[str]:
    import safefs
    out = set()
    for f in (ctx.state / "autodeploy").glob("*.json"):
        rec = safefs.load_json(f)
        if isinstance(rec, dict) and rec.get("image_said") is True:
            out.add(f.stem)
    return out


def _kit(p, ctx) -> list:
    import recoverykit
    kit = p.backup_ledger_data(ctx).get("kit") or {}
    s = recoverykit.state(kit, p.recovery_key_digests(ctx))
    why = "none was made" if not kit else "it was made of other keys than the ones in use" if not s["current"] else "nobody has typed its code yet" if not s["confirmed"] else "current and confirmed"
    return [("this server", "done" if s["escrowed"] else "open", why)]


def _crash_loops(p, ctx) -> list:
    import attention
    return [(key, "open", why) for key, why in attention.blind(p, ctx)]


def _fence(p, ctx) -> list:
    import fencing
    if not fencing.fence_conf(ctx):
        return []
    why = fencing.proves_nothing(ctx)
    return [("this server", "open" if why else "done", why or "it has one")]


def _db_jobs(p, ctx, at: Path = Path("/usr/local/sbin/paas-db-jobs")) -> list:
    """Whoever wants scheduled SQL copies this program there by hand: the one of up to 0.27 stays when the platform goes on, and with it what it lets an app do."""
    import safefs
    if not at.is_file():
        return []
    ok = re.search(r'^RIGHTS = "', safefs.read_text(at, errors="replace"), re.M)
    return [("this server", "done" if ok else "open", f"{at} is this release's or a later one" if ok else f"{at} is from before 0.28: an app that writes its own jobs can become superuser through it")]


def _logs(p, ctx) -> list:
    import logrelay
    old: dict[str, bool] = {}
    for c in p.containers(["paas.managed=true"], all_=False):
        labels = (c.get("Config") or {}).get("Labels") or {}
        if labels.get("paas.app"):
            key = f"{labels['paas.app']}/{labels.get('paas.env')}"
            old[key] = old.get(key, False) or ((c.get("HostConfig") or {}).get("LogConfig") or {}).get("Type") != logrelay.FILE["driver"]
    return [(k, "later" if v else "done", "until then its lines go straight into the journal, as before" if v else "it does") for k, v in sorted(old.items())]


def _alert_rules(p, ctx) -> list:
    return [("your Prometheus", "look", f"metrics_textfile_dir = {ctx.p['metrics_textfile_dir']}")] if ctx.p.get("metrics_textfile_dir") else []


def _scripts(p, ctx) -> list:
    return [("your scripts", "look", "this server cannot know what calls pctl from elsewhere")]


def _own_paths(p, ctx, places=CALLERS) -> list:
    import safefs
    home = re.escape(f"/usr/local/lib/{p.PRODUCT['id']}/")
    old = re.compile(home + r"(?!current\b|releases\b)[\w.-]")
    hits = []
    for place in map(Path, places):
        for f in [place] if place.is_file() else sorted(x for x in place.glob("*") if x.is_file()) if place.is_dir() else []:
            if f.is_symlink() or f.name.startswith("paas-") or f.stat().st_size > 1 << 20:      # the platform's own units, and what is no script
                continue
            if old.search(safefs.read_text(f, errors="replace")):
                hits.append(str(f))
    return [(f, "open", "it runs a file of the platform by the path it had up to 0.25") for f in hits[:20]] or [("this server", "done", "nothing in cron, in the units and in /usr/local does")]


LOOKS = {"logs": _logs, "fence": _fence, "db-jobs": _db_jobs, "health-path": _health_path, "health-check": _health_check, "neighbours": _neighbours, "scripts": _scripts, "alert-rules": _alert_rules, "ship": _ship,
         "kit": _kit, "crash-loops": _crash_loops, "own-paths": _own_paths}


def look(p, ctx, frm: str | None) -> list[tuple[str, str, str, str]]:
    out = []
    for point, *_ in points.asked(frm, p.VERSION):
        try:
            out += [(point, *row) for row in LOOKS[point](p, ctx)]
        except Exception as e:      # noqa: BLE001 - one that cannot be looked at is a row that says so, and the others are looked at
            out.append((point, "this server", "unknown", f"could not be looked at: {type(e).__name__}: {str(e)[:160]}"))
    return out


def came_from(p) -> str | None:
    d = p.read_json(CAME_FROM, {})
    v = d.get("from_version") if isinstance(d, dict) else None
    return v if points.number(v) else None


def make(p, ctx, frm: str | None = None, keep: bool = True) -> dict:
    """The list as it is now. `frm`: the release this server comes from, where the upgrade's own record does not say it yet. keep=False writes nothing."""
    was = record(p, ctx)
    began = points.start(was, frm or came_from(p))
    if began is None:
        return {"from": None, "to": p.VERSION, "rows": []}               # it was never upgraded: nothing changed under anybody
    at = p.iso()
    d = {"from": began, "to": p.VERSION, "looked": at, "rows": points.merge(was.get("rows") or [], look(p, ctx, began), at)}
    if keep:
        p.write_atomic(ctx.state / FILE, json.dumps(d, indent=1))
    return d


def tick(p, ctx) -> None:
    """Root's hourly audit: a first look after an upgrade, by whichever installer it was made, and another as long as something is left."""
    was = record(p, ctx)
    if was.get("to") != p.VERSION or points.waiting(was.get("rows")) or any(isinstance(r, dict) and r.get("state") == "later" for r in was.get("rows") or []):
        make(p, ctx)


def done(p, ctx, point: str, subject: str | None, who: str) -> dict:
    d = make(p, ctx)
    rows, why = points.say_done(d["rows"], point, subject, who, p.iso())
    if why:
        raise p.PctlError(why, hint="pctl upgrade-list")
    d["rows"] = rows
    p.write_atomic(ctx.state / FILE, json.dumps(d, indent=1))
    ctx.event("upgrade_list.done", point=point, subject=subject, by=who)
    return d


MARK = {"done": "✓", "open": "✗", "later": "…", "look": "?", "unknown": "?"}


def words(d: dict) -> str:
    if d["from"] is None:
        return "This server was never upgraded: there is nothing of an upgrade to do."
    of = {x[0]: x for x in points.POINTS}
    out = [f"From {d['from']} to {d['to']}: what it asks of this server"]
    for point in [x[0] for x in points.POINTS]:
        rows = [r for r in d["rows"] if r["point"] == point]
        if not rows:
            continue
        _id, since, holds, do, doc = of[point]
        out += ["", f"{point}  ({since})  {holds}"]
        out += [f"  {MARK.get(r['state'], '?')} {r['state']:<7} {r['subject']}: {r['detail']}" + (f"  (done {str(r['done'])[:10]}" + (f", said {r['by']}" if r.get("by") else "") + ")" if r.get("done") else "") for r in rows]
        if any(r["state"] != "done" for r in rows):
            out.append(f"    to do: {do}  ({doc})")
            if any(r["state"] in ("look", "unknown") for r in rows):
                out.append(f"    when it is done: pctl upgrade-list --done {point}")
    left = points.waiting(d["rows"])
    return "\n".join([*out, "", f"{len(left)} left" if left else "Nothing is left."])
