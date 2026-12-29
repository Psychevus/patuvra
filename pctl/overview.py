"""`pctl status`, its numbers over time, and the platform's own timers: which run, which are paused, and by whom."""
from __future__ import annotations

import contextlib
import datetime as dt
import json
import os
import shutil
import subprocess
from pathlib import Path

import safefs


def parse_unit_show(text: str) -> dict[str, dict]:
    """`systemctl show` output (blank-line separated blocks of KEY=VALUE) -> {unit id: props}."""
    units: dict[str, dict] = {}
    for block in text.strip().split("\n\n"):
        props = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
        if props.get("Id"):
            units[props["Id"]] = props
    return units


def unit_time(pctl, v: str | None) -> str | None:
    """'Wed 2026-12-02 08:21:24 UTC' (systemctl show under TZ=UTC) -> ISO; empty or 'n/a' -> None."""
    with contextlib.suppress(ValueError, IndexError, AttributeError):
        return pctl.iso(dt.datetime.strptime(v.split(" ", 1)[1], "%Y-%m-%d %H:%M:%S UTC")
                   .replace(tzinfo=dt.timezone.utc).timestamp())
    return None


def automation_state(pctl, units: dict[str, dict], timers: list[dict] | None = None,
                     paused: dict[str, dict] | None = None) -> dict:
    """Pure: unit properties (+ `list-timers --output=json` rows for the next elapse, + the owner's
    recorded pauses) -> the background jobs' state, for status, doctor and the console."""
    nxt = {t.get("unit"): t.get("next") for t in timers or []}
    paused = paused or {}
    jobs = []
    for name in pctl.AUTOMATION_JOBS:
        t, s = units.get(f"paas-{name}.timer", {}), units.get(f"paas-{name}.service", {})
        n = nxt.get(f"paas-{name}.timer")
        jobs.append({"name": name, "enabled": t.get("UnitFileState") == "enabled",
                     "active": t.get("ActiveState") == "active", "running": s.get("ActiveState") == "activating",
                     "last_run": unit_time(pctl, t.get("LastTriggerUSec")),
                     "next_run": pctl.iso(n / 1e6) if isinstance(n, int) and n > 0 else None,
                     "result": s.get("Result") or None, "failed": s.get("ActiveState") == "failed",
                     "paused": paused.get(name)})
    want = [j for j in jobs if not j["paused"]]          # a recorded pause is a decision, not a fault
    on = sum(j["active"] for j in want)
    sock = units.get("paas-console.socket", {})
    return {"mode": "off" if on == 0 else "on" if on == len(want) else "partial", "jobs": jobs,
            "console": {"enabled": sock.get("UnitFileState") == "enabled", "listening": sock.get("ActiveState") == "active"}}


def automation(pctl, ctx) -> dict:
    names = [f"paas-{n}.{k}" for n in pctl.AUTOMATION_JOBS for k in ("timer", "service")] + ["paas-console.socket"]
    env = {**os.environ, "TZ": "UTC", "LC_ALL": "C"}
    try:
        p = pctl.run(["systemctl", "show", "-p", "Id,UnitFileState,ActiveState,Result,LastTriggerUSec", *names],
                check=False, env=env, timeout=10)
        t = pctl.run(["systemctl", "list-timers", "--all", "--output=json", "paas-*.timer"], check=False, env=env, timeout=10)
    except (OSError, subprocess.SubprocessError):
        p = None
    if p is None or p.returncode != 0:
        return {"mode": "unknown", "jobs": [], "console": {}}
    timers = []
    with contextlib.suppress(json.JSONDecodeError):
        timers = json.loads(t.stdout) if t.returncode == 0 else []
    out = automation_state(pctl, parse_unit_show(p.stdout), timers if isinstance(timers, list) else [], automation_paused(pctl, ctx))
    rr = Path("/var/run/reboot-required")
    if rr.exists():
        with contextlib.suppress(OSError):
            out["reboot_required"] = {"since": pctl.iso(rr.stat().st_mtime),
                                      "packages": (pctl.read_text(Path("/var/run/reboot-required.pkgs")) or "").split()[:8]}
    out["maintenance"] = pctl.read_json(ctx.state / "maintenance.json", {}) or {}
    return out


def automation_paused(pctl, ctx) -> dict[str, dict]:
    data = pctl.read_json(ctx.state / "automation.json", {}) or {}
    paused = data.get("paused") if isinstance(data, dict) else None
    return {k: v for k, v in (paused or {}).items() if k in pctl.AUTOMATION_JOBS and isinstance(v, dict)}


def automation_set(pctl, ctx, job: str, pause: bool, reason: str = "") -> dict:
    """Owner decision to pause or resume one background job. The pause is recorded with its reason
    (status, doctor and Bridge show it) and bootstrap never re-enables a paused timer."""
    if job not in pctl.AUTOMATION_JOBS:
        raise pctl.PctlError(f"unknown job {job!r} (one of: {', '.join(pctl.AUTOMATION_JOBS)})")
    path = ctx.state / "automation.json"
    data = pctl.read_json(path, {}) or {}
    paused = data.setdefault("paused", {})
    unit = f"paas-{job}.timer"
    # autodeploy also starts the moment an upload lands (paas-autodeploy.path): a pause holds both
    units = [unit, "paas-autodeploy.path"] if job == "autodeploy" else [unit]
    if pause:
        reason = " ".join((reason or "").split())[:200]
        if not reason:
            raise pctl.PctlError("a reason is required: it is shown in status, doctor and Bridge")
        paused[job] = {"since": pctl.iso(), "reason": reason, "by": pctl.caller()[1]}
        pctl.write_atomic(path, json.dumps(data, indent=1))          # record first: bootstrap reads it
        pctl.run(["systemctl", "disable", "--now", *units])
        ctx.event("automation.paused", job=job, reason=reason)
    else:
        pctl.run(["systemctl", "enable", "--now", *units])
        paused.pop(job, None)
        pctl.write_atomic(path, json.dumps(data, indent=1))
        ctx.event("automation.resumed", job=job)
    return pctl.automation(ctx)


def status(pctl, ctx) -> dict:
    docker = pctl.docker_answers()[0]                       # down or silent: what is known without it is still said
    import edgekeep
    proxy_up = docker and edgekeep.answers(pctl, ctx)
    out = {"ts": pctl.iso(), "docker": docker, "proxy": proxy_up, "switching": "live" if proxy_up and pctl.live_routing(ctx) else "reload",
           "automation": pctl.automation(ctx), "apps": []}
    import envstate
    import lostdata
    if away := lostdata.why(pctl, ctx, docker):
        out["away"] = away                                  # why nothing runs
    import holds
    import reach
    active = [(app, env, act) for app, env in pctl.all_active(ctx) if (act := ctx.active(app, env))]   # gone since listed: skipped
    last = pctl.read_json(ctx.state / "last_reconcile.json", {})
    waits = last.get("decisions") if isinstance(last, dict) else None
    waits = waits if isinstance(waits, dict) else {}
    routes, cut = (pctl.routes_table(ctx), reach.known(pctl, ctx)) if active else ({}, {})
    by_release: dict = {}
    for c in pctl.containers(["paas.app"]) if active and docker else []:    # one docker ps + inspect for every app (was two per app)
        lab = c["Config"].get("Labels") or {}
        by_release.setdefault((lab.get("paas.app"), lab.get("paas.env"), lab.get("paas.release")), []).append(c)
    for app, env, act in active:
        cs = by_release.get((app, env, act["release"]), [])
        out["apps"].append({
            "app": app, "env": env, "release": act["release"], "since": act["since"], "source": act.get("source"),
            "hosts": routes.get(f"{app}/{env}", {}).get("hosts", []), "private": bool(routes.get(f"{app}/{env}", {}).get("gate")),
            "containers": [{
                "name": c["Name"].lstrip("/"), "state": c["State"]["Status"],
                "health": (c["State"].get("Health") or {}).get("Status"),
                "restarts": c.get("RestartCount", 0),
                **({"exit": c["State"].get("ExitCode")} if c["State"]["Status"] in ("restarting", "exited") else {}),
                "memory": pctl.cgroup_memory(c["Id"]),
                "cpu": pctl.cgroup_cpu(c["Id"]),
                "healthcheck": pctl.healthcheck_cost(c),
            } for c in cs],
            "pending": holds.pending(pctl, ctx, app, env),
            "waiting": holds.shown(pctl, ctx, app, env, act, last),
            **({"unreached": {"since": cut[k].get("since"), "why": reach.SAID.get(cut[k].get("how"), "")}} if (k := f"{app}/{env}") in cut else {}),
            **({} if docker else {"unknown": "Docker does not answer"}),        # no containers seen is not none running
        })
    out["not_serving"] = [envstate.of(pctl, ctx, a, e, d, known=False) for a, e, d in envstate.absent(pctl, ctx, waits)]
    mem = {l.split(":")[0]: int(l.split()[1]) * 1024 for l in safefs.read_text(Path("/proc/meminfo")).splitlines()[:8]}
    out["host"] = {"mem_total": mem.get("MemTotal"), "mem_available": mem.get("MemAvailable"),
                   "load": os.getloadavg(), "disk_free": shutil.disk_usage("/").free,
                   "disk_total": shutil.disk_usage("/").total,
                   "committed_app_memory": pctl.committed_memory(ctx),
                   "memory_budget": pctl.parse_size(ctx.p["memory_budget"])}
    return out


def capacity(pctl, ctx, st: dict | None = None) -> dict:
    import samples
    dbp = samples.db_path(ctx)
    out = {"ts": pctl.iso(), "forecast": {}}
    st = st or pctl.status(ctx)
    out["memory"] = {"budget": st["host"]["memory_budget"], "committed": st["host"]["committed_app_memory"],
                     "available_now": st["host"]["mem_available"]}
    if dbp.exists():
        with contextlib.closing(samples.open_ro(ctx)) as db:
            for key, total in (("mem_used", st["host"]["mem_total"]), ("disk_used", shutil.disk_usage("/").total)):
                out["forecast"][key] = samples.growth(db, key, total, pctl.now())
    return out


def dashboard(pctl, ctx) -> Path:
    st = pctl.status(ctx)
    dr = pctl.drift_cached(ctx, 300)      # the minutely dashboard must stay cheap (was ~0.85 s CPU/run)
    events = pctl.read_events(ctx, 15)          # tolerant: a torn or corrupt line must not stop the page
    esc = lambda s: str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    rows = "".join(
        f"<tr><td>{esc(a['app'])}</td><td>{esc(a['env'])}</td><td><code>{esc(a['release'])}</code></td>"
        f"<td>{esc(', '.join(a['hosts']))}</td>"
        f"<td>{esc(' '.join((c['health'] or c['state']) for c in a['containers']))}</td>"
        f"<td>{esc(pctl.fmt_bytes(sum(c['memory'] or 0 for c in a['containers'])))}</td></tr>"
        for a in st["apps"])
    ev = "".join(f"<li><code>{esc(e.get('ts', '?'))}</code> {esc(e.get('event', '?'))} {esc(e.get('app', ''))}/{esc(e.get('env', ''))}</li>"
                 for e in reversed(events))
    h = st["host"]
    html = f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Platform status</title>
<style>:root{{--bg:#fff;--fg:#1a1a1a;--mut:#666;--line:#e5e5e5;--ok:#137333;--bad:#b3261e}}
@media (prefers-color-scheme:dark){{:root{{--bg:#141414;--fg:#eee;--mut:#999;--line:#2a2a2a;--ok:#81c995;--bad:#f28b82}}}}
body{{background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,sans-serif;margin:0 auto;max-width:960px;padding:16px}}
table{{border-collapse:collapse;width:100%}}td,th{{border-bottom:1px solid var(--line);padding:6px 8px;text-align:left}}
.k{{color:var(--mut)}}.ok{{color:var(--ok)}}.bad{{color:var(--bad)}}code{{font-size:12px}}</style></head><body>
<h1>Platform status</h1><p class="k">generated {esc(st['ts'])} &middot; proxy <b class="{'ok' if st['proxy'] else 'bad'}">{'up' if st['proxy'] else 'down'}</b>
&middot; drift <b class="{'ok' if dr['ok'] else 'bad'}">{'none' if dr['ok'] else len(dr['issues'])}</b></p>
<p>RAM available {esc(pctl.fmt_bytes(h['mem_available']))} / {esc(pctl.fmt_bytes(h['mem_total']))} &middot; app budget committed
{esc(pctl.fmt_bytes(h['committed_app_memory']))} / {esc(pctl.fmt_bytes(h['memory_budget']))} &middot; disk free {esc(pctl.fmt_bytes(h['disk_free']))}</p>
<table><tr><th>app</th><th>env</th><th>release</th><th>hosts</th><th>health</th><th>memory</th></tr>{rows}</table>
<h2>Recent events</h2><ul>{ev}</ul><h2>Drift</h2><ul>{''.join(f'<li>{esc(i)}</li>' for i in dr['issues']) or '<li>none</li>'}</ul>
</body></html>"""
    out = ctx.state / "www" / "index.html"
    pctl.write_atomic(out, html, mode=0o644)
    return out
