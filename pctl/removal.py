"""An environment ends: `pctl destroy`, a preview whose pull request is closed or whose time is over.

What it leaves and what it does not is one list here. The same files in Git later are a new start: nothing that was said,
held, approved or tried for the old one counts for it. Up to 0.25 the markers of failed releases, a canary's record and the
release command's "done" stayed: an app put back into Git was not deployed, or without its migrations on an empty database.
Kept on purpose: the history and, for a regular environment, its stored releases (docs/environments.md); a line in the history says
where the old one ended, and a rollback that names no release goes back no further (holds.target)."""
from __future__ import annotations

import contextlib
import json
import re
import shutil

import egress
import issues
import ports

OF_THE_OLD_ONE = ("pending.json", "retry.json", "reported.json", "rollback-stuck.json", "desired-state-failed", "scale.json")
"""Files of the environment's directory that speak of the environment that ended."""
LEFT = "removal-unfinished"
"""There from before the first thing goes until the last one is gone, with what stayed. Up to 0.25 a removal that was cut
off (a kill, lost power) had taken the environment's record first: nothing came back to its volumes, databases and
networks, and nothing named them (NEW-9)."""


def _cut_off(p, ctx) -> list[tuple[str, str, dict]]:
    base = ctx.state / "apps"
    found = sorted(base.glob(f"*/*/{LEFT}")) if base.is_dir() else []
    return [(f.parent.parent.name, f.parent.name, p.read_json(f, {}) or {}) for f in found
            if not ctx.active(f.parent.parent.name, f.parent.name)]


def unfinished(p, ctx) -> list[tuple[str, str]]:
    """Previews that ended and left something: reconcile goes on with them. A regular environment waits for a person:
    whoever stopped `destroy --purge-volumes` half way may have meant to."""
    return [(a, e) for a, e, _ in _cut_off(p, ctx) if p.PREVIEW_RE.match(e)]


def findings(p, ctx) -> list[dict]:
    out = []
    for app, env, rec in _cut_off(p, ctx):
        if p.PREVIEW_RE.match(env):
            continue                                # reconcile tries again on every pass and says what fails
        left = [str(x) for x in rec.get("left") or []]
        cmd = f"pctl destroy {app} {env}" + (" --purge-volumes" if rec.get("purge_volumes") else "")
        out.append(issues.finding(
            "medium", f"The removal of {app}/{env} did not end",
            [f"{cmd} began {rec.get('ts') or 'at a time nobody wrote down'} and "
             + (f"left {'; '.join(left[:5])}" if left else "was cut off: some of its networks, secrets or data can still be there")],
            [], [issues.act(cmd, "destructive" if rec.get("purge_volumes") else "changes-state", "ends it"),
                 issues.act(f"pctl deploy {app} {env}", "changes-state", "or keeps the environment, if its files are still in Git")],
            subject=f"{app}/{env}"))
    return out


def networks(p, ctx, keep: set, app: str = "", env: str = "") -> list[str]:
    """The networks Compose made for releases that are not there any more; `keep`: the projects that are. Every release
    has its own, the server has 256 at most, and until 0.25 the last one of every environment that ended stayed.
    Only of environments this installation knows; one that a container still uses is refused by Docker."""
    gone = []
    r = p.run(["docker", "network", "ls", "--format", '{{.Name}}\t{{.Label "com.docker.compose.project"}}'], check=False)
    for line in r.stdout.splitlines():
        name, _, project = line.partition("\t")
        m = re.fullmatch(r"(.+)-[0-9a-f]{12}", project.strip())
        if not m or project.strip() in keep:
            continue
        known = m[1] == f"{app}-{env}" if app else any(
            (ctx.state / "apps" / m[1][:i] / m[1][i + 1:]).is_dir() for i, c in enumerate(m[1]) if c == "-" and i)
        if known and p.run(["docker", "network", "rm", name], check=False).returncode == 0:
            gone.append(name)
    return gone


def _ended(p, ctx, app: str, env: str) -> None:
    """The last line of the old one's history. A full disk does not keep an environment from being removed."""
    import holds
    last = (ctx.history(app, env) or [{}])[-1]
    if last.get("release") and last.get("result") != holds.ENDED:
        rid = (ctx.active(app, env) or {}).get("release") or last["release"]
        try:
            p.record(ctx, {"app": app, "env": env, "release": rid, "project": None}, holds.ENDED)
        except OSError as e:
            p.log("warn", "the end of an environment is not in its history", app=app, env=env, error=str(e)[:160])


def _forget(p, ctx, app: str, env: str) -> None:
    import canary
    import failures
    import holds
    _ended(p, ctx, app, env)
    edir = ctx.env_dir(app, env)
    with contextlib.suppress(FileNotFoundError):
        (edir / "active.json").unlink()
    p.journal_clear(ctx, app, env)
    holds.resume(p, ctx, app, env)                   # nothing runs here any more: nothing is left to hold
    failures.forget(ctx, app, env)
    for name in OF_THE_OLD_ONE:
        (edir / name).unlink(missing_ok=True)
    canary.forget(ctx, app, env)
    given = edir / "approvals"
    for f in given.iterdir() if given.is_dir() and not given.is_symlink() else []:
        if not f.is_dir() or f.is_symlink():
            f.unlink(missing_ok=True)


def volumes(p, app: str, env: str) -> list[str]:
    return p.run(["docker", "volume", "ls", "-q", "--filter", f"label=paas.app={app}", "--filter", f"label=paas.env={env}"]).stdout.split()


def _volumes(p, app: str, env: str) -> tuple[list[str], list[str]]:
    """(removed, what stayed and why)"""
    gone, stay = [], []
    for v in volumes(p, app, env):
        r = p.run(["docker", "volume", "rm", v], check=False)
        if r.returncode:
            stay.append(f"{v} ({(r.stderr or r.stdout or '').strip()[-160:]})")
        else:
            gone.append(v)
    return gone, stay


def asked_for(p, ctx, app: str, env: str) -> str:
    """What a removal does not change: while Git asks for the environment, the next reconcile starts it again, with empty volumes
    when they were deleted. Up to 0.26 the answer was "destroyed", and a minute later it was back."""
    try:
        paas = p.load_paas(ctx.repo, app)
        if p.PREVIEW_RE.match(env):
            asked, where = env in p.list_previews(ctx.repo, app), f"apps/{app}/previews"
        else:
            asked, where = env in paas["env"] and p.env_config(ctx, paas, env).get("enabled", True), f"apps/{app}"
    except (p.PctlError, OSError, KeyError, ValueError):
        return ""
    return f"Git still asks for {app}/{env}: the next reconcile starts it again. To end it for good, take it out of {where} in the state repository first" \
        if asked else ""


def destroy(p, ctx, app: str, env: str, purge_volumes: bool = False) -> None:
    p.validate_target(app, env)
    import epochs
    import rehearse
    import imagegc
    import jobs
    import services
    edir, preview = ctx.env_dir(app, env), bool(p.PREVIEW_RE.match(env))
    begun = {"ts": p.iso(), "purge_volumes": purge_volumes}
    if edir.is_dir():
        p.write_atomic(edir / LEFT, json.dumps(begun))
    for c in p.containers([f"paas.app={app}", f"paas.env={env}"], jobs=True):
        p.run(["docker", "rm", "-f", *(["-v"] if purge_volumes else []), c["Id"]], check=False)      # -v: those Docker made for a path the image declares
    in_volumes = purge_volumes and epochs.ends_with_its_volumes(p, ctx, app, env)
    _forget(p, ctx, app, env)
    if p.container_running(ctx.p["proxy_container"]):
        p.apply_routes(ctx, p.routes_from_state(ctx))
    for net in p.app_net_names(app, env):
        p.run(["docker", "network", "disconnect", "-f", net, ctx.p["proxy_container"]], check=False)
        p.run(["docker", "network", "rm", net], check=False)
    networks(p, ctx, set(), app, env)
    egress.forget(p, ctx, app, env)
    ports.keep(p, ctx)
    gone, stay = _volumes(p, app, env) if purge_volumes else ([], [])
    own = re.compile(rf"^{re.escape(app)}-{re.escape(env)}-[0-9a-f]{{12}}$")  # exact: never another app's dirs
    secrets = ctx.run / "secrets"
    for d in secrets.iterdir() if secrets.exists() else []:
        if own.match(d.name) and not d.is_symlink():
            shutil.rmtree(d, ignore_errors=True)
    imagegc.forget(p, ctx, app, env)              # root no longer keeps its images for it
    dropped = []
    if preview:
        # a preview leaves nothing behind: its databases and role go with it, and its pass stops opening anything;
        # its stored releases go too, so image-gc can collect what only they named
        (edir / "preview-pass").unlink(missing_ok=True)
        rbase = edir / "releases"
        if rbase.is_dir() and not rbase.is_symlink():
            shutil.rmtree(rbase, ignore_errors=True)
        try:
            dropped = services.drop_env_databases(p, ctx, app, env)
        except Exception as e:  # noqa: BLE001 - a stopped database service, as a rule
            stay.append(f"the databases it had ({str(e)[:160]})")
    if not stay and (in_volumes or preview and dropped):
        for mod in (epochs, rehearse):       # its data is gone, and with it the epoch it was at and what was tried on copies
            mod.path(ctx, app, env).unlink(missing_ok=True)
    if gone or dropped:
        jobs.data_deleted(p, ctx, app, env, ask=not preview)
    ctx.event("destroyed", app=app, env=env, purge_volumes=purge_volumes, **({"databases": dropped} if dropped else {}),
              **({"left": stay} if stay else {}))
    if not stay:
        (edir / LEFT).unlink(missing_ok=True)
    else:                 # up to 0.25 "purged" was said of a volume Docker had refused to remove, and of a database
        p.write_atomic(edir / LEFT, json.dumps({**begun, "left": stay}))
        raise p.PctlError(f"{app}/{env} is gone, but not all of its data: {'; '.join(stay[:5])}",
                          hint=f"stop what uses it, then once more: pctl destroy {app} {env} --purge-volumes")
