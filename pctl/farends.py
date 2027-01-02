"""Whom this server talks to, for the question which key exchange they agree on (keyexchange.py, `pctl crypto`): the tunnel's edge, the
ingress, the backups' target, providers, the standby, the build machine and other servers.

It knows all of these parts, so only commands use it: `pctl crypto`, and `pctl metrics collect` once a day, for Bridge."""
from __future__ import annotations

import json
import time
from pathlib import Path

import keyexchange as kx
import tlsprobe

EVERY = 86400 - 3600                   # asked once a day
CALLED = {"telegram": "api.telegram.org", "cloudflare": "api.cloudflare.com", "github": "api.github.com"}      # integration: whom it calls


def _ssh_ends(p, ctx) -> list[tuple[str, list[str], str, int]]:
    import buildaway
    import servers
    import sshpair
    import standby
    out = []
    if c := standby.load_conf(ctx):
        out.append(("the standby", [*standby.ssh_command(ctx, c), f"root@{c['host']}"], c["host"], int(c["port"])))
    if c := buildaway.conf(ctx):
        out.append(("the build machine", buildaway.ssh(ctx, c), c["host"], c["port"]))
    for name, c in servers.conf(p, ctx).items():
        out.append((f"server {name}", sshpair.argv(servers.key_dir(ctx), f"{name}.known", c["host"], c["port"]), c["host"], c["port"]))
    return out


def _providers(ctx) -> list[str]:
    """Those whose calls this server is set up to make."""
    import integrations
    return [host for pid, host in CALLED.items() if (integrations.state_dir(ctx) / f"{pid}.json").is_file()]


def _certified(names: list[str]) -> str | None:
    """The first of these names the ingress has a certificate for already: a question for another one would have it order one."""
    import glob
    import ingress
    have = {Path(d).name for d in glob.glob(f"{ingress.STORE}/certificates/*/*")}
    return next((n for n in names if n in have), None)


def measure(p, ctx, target: dict | None) -> dict:
    """Everything at once, each answer within a few seconds: {"t", "tunnel", "https", "backup", "outbound", "ssh"}. A channel this server
    does not have is absent."""
    import concurrent.futures

    import doors
    import ingress
    jobs: dict = {}
    conns = doors.tunnel_connections()
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        if conns:
            jobs["tunnel"] = pool.submit(kx.tunnel, conns)
        if ctx.p.get("direct_https"):
            at = str((ctx.p.get("direct_https_bind") or ["127.0.0.1"])[0])
            if name := _certified(ingress.routed_hosts(p, ctx)):
                jobs["https"] = pool.submit(kx.https, at, 443, name=name)
        if (target or {}).get("where") == "off-server":
            jobs["backup"] = pool.submit(kx.backup, p, target, str(Path(ctx.p["age_identity"]).parent))
        offer = kx.own_offer()
        asked = _providers(ctx) if set(offer) & set(tlsprobe.HYBRID) else []
        calls = {h: pool.submit(kx.https, h, 443, tuple(offer)) for h in asked}
        try:
            ends = [(end[0], pool.submit(kx.over_ssh, p, *end)) for end in _ssh_ends(p, ctx)]
            unread = []
        except p.PctlError as e:                                          # a settings file that cannot be read is no "none"
            ends, unread = [], [{"what": "the settings", "error": str(e)[:200]}]

        def said(job, **row) -> dict:
            try:
                return job.result()
            except (OSError, ValueError, KeyError, p.PctlError) as e:     # one question that could not be asked hides no other
                return {**row, "error": f"{type(e).__name__}: {e}"[:200]}
        out: dict = {k: said(j) for k, j in jobs.items() if k != "tunnel"}
        if "tunnel" in jobs:
            out["tunnel"] = jobs["tunnel"].result()
        out["outbound"] = {"offer": offer, "answers": [said(c, host=h) for h, c in calls.items()]}
        out["ssh"] = unread + [said(e, what=what) for what, e in ends]
    return {"t": time.time(), **out}


def record(p, ctx, force: bool = False) -> bool:
    path = Path(ctx.state) / kx.RECORD
    if not force and (was := kx.recorded(ctx.state)) and p.now() - was["t"] < EVERY:
        return False
    p.ensure_dir(path.parent, 0o755)
    p.write_atomic(path, json.dumps(measure(p, ctx, p.backup_facts(ctx).get("target"))))
    return True
