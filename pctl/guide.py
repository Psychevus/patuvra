"""Getting started (`pctl guide`): what is set up on this server, and the one next step.

A new installation has several things to settle: where desired state lives, how visitors arrive, how the
owner signs in, automation, a first app, backups. Each has its own command and its own facts; this module
asks those commands for their facts and puts them in the order a newcomer needs. It changes nothing.
Readiness (`pctl readiness`) stays the stricter list: what production still lacks. A server that waits to take over
from another one (docs/standby.md) has nothing to set up: its guide says what it waits for.
"""
from __future__ import annotations

from pathlib import Path

import backuprun


def _safe(fn, fallback: dict) -> dict:
    """A fact that cannot be read (a role without access, a tool that is missing) is unknown, not an error: the step it is
    about says so (`unknown_steps`), where it used to say that the thing was not set up."""
    try:
        return fn()
    except Exception as e:          # noqa: BLE001 - every source has its own failure types
        return {**fallback, "unknown": str(e)[:160] or type(e).__name__}


def unknown_steps(steps: list, facts: dict) -> None:
    """`facts` names the source each step was judged from. A step that is done all the same (another source showed it) stays."""
    for s in steps:
        why = (facts.get(s["id"]) or {}).get("unknown")
        if why and not s["done"]:
            s.update(unknown=True, detail=f"not known: {why}",
                     next=["sudo pctl guide                # root can read what this could not",
                           "sudo pctl broker-access apply  # and this lets the console read it again"])


INSTALL_RECORD = Path("/var/lib/paas/install.json")      # written by install.sh: where it ran from


def finish_command(pctl) -> str:
    """The exact command that switches automation on, from the checkout this server was installed from."""
    rec = _safe(lambda: {"in": pctl.read_json(INSTALL_RECORD, {})}, {}).get("in")
    where = rec.get("checkout") if isinstance(rec, dict) else None
    if isinstance(where, str) and where.startswith("/") and "\n" not in where:
        import shlex
        return f"cd {shlex.quote(where)} && sudo ./install.sh --finish"
    return "sudo ./install.sh --finish   # in the directory you installed from"


def _when(run) -> str:
    return str((run.get("ts") or run.get("at") or "recorded") if isinstance(run, dict) else run)[:40]


def steps(pctl, ctx, conf_path: Path) -> dict:
    import ingress
    import standalone
    import standbycare
    import standbyrole
    import trial
    import weblogin
    pair = _safe(lambda: standbycare.role(pctl, ctx), {})
    if pair.get("waiting"):
        s = pair.get("standby") or {}
        return _judged(standbyrole.steps(s), standby={"headline": standbyrole.headline(s), "ended": bool(s.get("ended"))})
    active = lambda unit: pctl.run(["systemctl", "is-active", unit], check=False).stdout.strip()     # noqa: E731
    enabled = lambda unit: pctl.run(["systemctl", "is-enabled", unit], check=False).stdout.strip()   # noqa: E731
    console = pctl.PRODUCT["console"]

    sa = _safe(lambda: standalone.plan(pctl, ctx, conf_path), {"applicable": True, "steps": [], "todo": 1})
    state_done = not sa.get("applicable", True) or sa.get("todo") == 0
    ing = _safe(lambda: ingress.plan(pctl, ctx), {"ready": False, "facts": {}})
    tunnel = active("paas-tunnel.service") == "active"
    direct = bool(ing.get("ready"))
    web = _safe(lambda: {"ready": weblogin.ready(weblogin.load()), "host": weblogin.host(weblogin.load())}, {"ready": False, "host": None})
    published = bool((ing.get("facts") or {}).get("console")) or (tunnel and web["ready"])
    timers = enabled("paas-reconcile.timer") == "enabled"
    live = _safe(lambda: {"n": len(pctl.all_active(ctx))}, {"n": 0})
    apps = live["n"]
    bk = _safe(lambda: pctl.backup_status(ctx), {"configured": False})
    whole = backuprun.complete(bk.get("last_run"))
    told = _safe(lambda: {"url": ctx.notify_conf().get("notify_url")}, {"url": ctx.p.get("notify_url")})
    notified = bool(told["url"])
    domain = ctx.p.get("domain") or "example.com"
    import onboarding
    builds = _safe(lambda: onboarding.server_builds(ctx), {"ok": False, "why": "unknown"})

    out = [
        {"id": "state", "title": "Desired state has a home and a signing key",
         "done": state_done,
         "detail": (sa.get("reason") or "a state repository, its signing key and an image registry on this server") if state_done else
                   f"{sa.get('todo')} of {len(sa.get('steps') or []) or 4} parts are missing",
         "next": ["sudo pctl setup            # shows the plan and what it means", "sudo pctl setup --apply"],
         "or": "keep the repository and your signing key off the server (docs/repositories.md)"},
        {"id": "visitors", "title": "Visitors can reach your apps over HTTPS",
         "done": tunnel or direct,
         "detail": "through the Cloudflare Tunnel" + (" and direct HTTPS" if direct else "") if tunnel else
                   "direct HTTPS on ports 80 and 443 of this server" if direct else "no path from the internet yet",
         "next": ["sudo pctl ingress          # shows the plan and what it means", "sudo pctl ingress --apply"],
         "or": f"use a Cloudflare Tunnel instead, with no open ports ({console} > Integrations > Platform domain)"},
        {"id": "automation", "title": "The server follows desired state by itself",
         "done": timers, "needs": "state",
         "detail": "reconcile, watchdog, backups and audits run on their timers" if timers else "timers are off",
         "next": [finish_command(pctl)]},
        {"id": "app", "title": "A first app is running",
         "done": apps > 0, "needs": "state",
         "detail": f"{apps} app environment{'s' if apps != 1 else ''} active" if apps else "nothing deployed yet",
         "next": ["ssh -L 7070:127.0.0.1:7070 root@<this server>   # on your computer, keep it open",
                  f"pctl console                                   # on the server: prints a one-time link to {console}",
                  f"# in {console}: Launch, paste your repository's address, follow the five steps",
                  "# built on this server from GitHub, GitLab, Gitea or any Git host; no Dockerfile needed for common stacks"
                  if builds.get("ok") else f"# builds: GitHub Actions (this server cannot build: {builds.get('why')}; docs/autodeploy.md)",
                  f"# or start with a ready-made app: {console} > Launch > Ready-made apps (Uptime Kuma, Gitea)"]},
        {"id": "signin", "title": f"{console} opens in a browser without the SSH forward", "optional": True,
         "done": published,
         "detail": f"published at https://{web['host']}" if published and web.get("host") else
                   "published" if published else "reachable over the SSH forward only (always available)",
         "next": [f"sudo pctl access web host --host bridge.{domain}", "sudo pctl access web setup     # a password and a one-time code",
                  "sudo pctl ingress --apply --console"],
         "or": "private access for your own devices over WireGuard (pctl access, docs/access.md)"},
        {"id": "backups", "title": "Backups are configured and have run",
         "done": bool(bk.get("configured")) and bool(whole),
         "detail": ("configured; last complete run " + str(_when(whole))) if bk.get("configured") and whole
                   else "configured; no run stored everything yet (pctl doctor names what failed)" if bk.get("configured") and bk.get("last_run")
                   else "configured, no run recorded yet" if bk.get("configured") else "not configured",
         "next": ["pctl readiness             # lists what backups still need, each with its next action",
                  "# guide: docs/runbooks/backup-restore.md"]},
        {"id": "notify", "title": "You hear about failures without looking", "optional": True,
         "done": notified,
         "detail": "failed deploys, crash loops, failed backups, releases waiting for you and serious problems are sent to you"
                   if notified else "nothing tells you when a deploy fails or an app keeps crashing",
         "next": ["sudo pctl notify --set https://ntfy.sh/<a long random topic>   # or a Slack, Mattermost or Discord webhook",
                  "pctl notify --test",
                  "sudo pctl notify --alive https://hc-ping.com/<your check>   # tells you when this whole server is down"]},
    ]
    if trial.address_in(domain):
        out.insert(4, {"id": "domain", "title": "The server has a domain of its own", "done": False, "needs": "app",
                       "detail": f"on trial: {domain} is a name of a public DNS service, made of this server's address",
                       "next": ["sudo pctl setup --domain example.com            # yours: shows what changes and whether its DNS leads here",
                                "sudo pctl setup --domain example.com --apply"]})
    unknown_steps(out, {"state": sa, "visitors": ing, "app": live, "signin": web, "backups": bk, "notify": told})
    return _judged(out, server_builds=builds)


def _judged(out: list[dict], **more) -> dict:
    by_id = {s["id"]: s for s in out}
    for s in out:
        s["waiting"] = bool(s.get("needs")) and not by_id[s["needs"]]["done"] and not s["done"]
    todo = [s for s in out if not s["done"] and not s.get("optional")]
    nxt = next((s for s in todo if not s["waiting"]), None)
    return {"schema": "paas.guide/v1", "steps": out, "next": nxt["id"] if nxt else None, **more,
            "done": sum(1 for s in out if s["done"]), "total": len(out), "ready": not todo}


def human(g: dict, product: str) -> str:
    waits = g.get("standby")
    lines = [waits["headline"] if waits else f"Getting started with {product}: {g['done']} of {g['total']} in place", ""]
    if waits and not waits["ended"]:
        lines.insert(1, "Nothing is set up on it: apps, databases and settings are made on the other server and come here by themselves.")
    for i, s in enumerate(g["steps"], 1):
        mark = "x" if s["done"] else "-" if s.get("optional") else " "
        lines.append(f" [{mark}] {i}. {s['title']}" + (" (optional)" if s.get("optional") and not s["done"] else ""))
        lines.append(f"        {s['detail']}")
    nxt = next((s for s in g["steps"] if s["id"] == g["next"]), None)
    if nxt:
        lines += ["", f"Next: {nxt['title']}"] + [f"    {c}" for c in nxt["next"]]
        if nxt.get("or"):
            lines.append(f"  or: {nxt['or']}")
        later = [s for s in g["steps"] if s.get("optional") and not s["done"]]
        if later:
            lines += ["", "Whenever you like: " + later[0]["title"]] + [f"    {c}" for c in later[0]["next"]]
    elif waits:
        lines += ["", "What a takeover would do: pctl standby promote --plan. To use this server for itself: sudo pctl standby unpair."]
    else:
        lines += ["", "Everything a new installation needs is in place. `pctl readiness` lists what production still lacks."]
        later = [s for s in g["steps"] if s.get("optional") and not s["done"]]
        if later:
            lines += ["", "Optional: " + later[0]["title"]] + [f"    {c}" for c in later[0]["next"]]
    return "\n".join(lines)
