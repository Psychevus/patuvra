"""An app as two files, `compose.yaml` and `paas.toml`: reviewed, committed and taken away as a whole (docs/api-v1.md). For programs that hold an app's
files themselves: the Terraform provider, a script. Root's side; the broker asks for it through rootcall.py.

Only where this server signs its own state repository. What the two files name besides (an environment's sealed secrets, a data service) is there already
or the review says that it is missing: no secret passes through here."""
from __future__ import annotations

import difflib
import hashlib
import json
import tempfile
import tomllib
from pathlib import Path

import desired
import hostclaims
import ports
import safefs
from appsettings import SettingsError, commit_and_reconcile, write_mode
from product import PRODUCT

FILES = ("compose.yaml", "paas.toml")
NEW = "new"                            # the `base` of an app that is not there


def read(p, ctx, app: str) -> dict[str, str]:
    """The files as Git has them now; empty for an app that is not there."""
    if app not in p.list_apps(ctx.repo):
        return {}
    p.load_paas(ctx.repo, app)         # its name, links: as a deploy checks them
    with desired.reading(p, ctx.repo):
        return {f: safefs.read_text(ctx.repo / "apps" / app / f) for f in FILES if (ctx.repo / "apps" / app / f).is_file()}


def base_of(files: dict[str, str]) -> str:
    """What a change was reviewed against: one value for both files."""
    return hashlib.sha256(json.dumps({f: _sha(t) for f, t in files.items()}, sort_keys=True).encode()).hexdigest() if files else NEW


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def environments(text: str) -> list[str]:
    try:
        return sorted(e for e in tomllib.loads(text).get("env") or {} if e != "preview")
    except (ValueError, AttributeError):
        return []


def current(p, ctx, app: str) -> dict:
    p.validate_target(app, "production")
    files = read(p, ctx, app)
    return {"app": app, "exists": bool(files), "files": files, "base": base_of(files), "mode": write_mode(p, ctx), "environments": environments(files.get("paas.toml", ""))}


def propose(p, ctx, app: str, files: dict) -> dict:
    p.validate_target(app, "production")
    if set(files) != set(FILES) or not all(isinstance(t, str) and t.strip() for t in files.values()):
        raise SettingsError(f"both files are needed, with their whole text: {' and '.join(FILES)}")
    now = read(p, ctx, app)
    changed = [f for f in FILES if now.get(f) != files[f]]
    errors, envs = [], {}
    with tempfile.TemporaryDirectory(prefix="paas-app-") as tmp:
        repo = Path(tmp)
        if now:
            desired.copied(p, ctx, app, repo)
        (repo / "apps" / app).mkdir(parents=True, exist_ok=True)
        for f, text in files.items():
            (repo / "apps" / app / f).write_text(text)
        try:
            paas = p.load_paas(repo, app)
            for env in sorted(e for e in paas["env"] if e != "preview"):
                spec = p.build_spec(ctx, app, env, repo=repo)
                bad = [*map(str, spec.get("violations") or []), *hostclaims.refusals(p, ctx, app, env, spec["env_config"].get("hosts"), repo),
                       *ports.refusals(p, ctx, app, env, spec["env_config"], repo)]
                errors += [f"{env}: {x}" for x in bad]
                live = ctx.active(app, env) or {}
                envs[env] = {"release": spec["release"], "live": live.get("release"), "redeploys": live.get("release") != spec["release"],
                             "hosts": list(spec["env_config"].get("hosts") or []), "enabled": spec["env_config"].get("enabled", True) is not False,
                             "memory": p.services_memory(spec["compose"], spec["env_config"])}
            if not envs:
                errors.append("paas.toml has no [env.<name>]: nothing would run")
        except p.PctlError as e:
            errors.append(str(e))
        except Exception as e:  # noqa: BLE001 - whatever the text of the files does to the validator is an answer about the files
            errors.append(f"validator error: {type(e).__name__}: {str(e)[:120]}")
    leaves = [e for e in environments(now.get("paas.toml", "")) if e not in envs]
    diff = "".join("".join(difflib.unified_diff(now.get(f, "").splitlines(keepends=True), files[f].splitlines(keepends=True), f"a/apps/{app}/{f}" if f in now else "/dev/null",
                                                f"b/apps/{app}/{f}")) for f in changed)
    risks = [{"level": "medium", "text": f"{app}/{e} is in Git no more, and goes on running until it is ended (`end`)"} for e in leaves if ctx.active(app, e)]
    return {"app": app, "new": not now, "base": base_of(now), "changed": changed, "nothing": not changed, "diff": diff, "environments": envs, "leaves": leaves,
            "validation": {"ok": not errors, "errors": errors[:20]}, "risks": risks, "mode": write_mode(p, ctx)}


def _may(pr: dict) -> None:
    if pr["mode"] != "local-commit":
        raise SettingsError("this server does not sign the state repository itself: commit the files to your state repository and sign the commit")


def apply(p, ctx, app: str, files: dict, base: str, end: list, who: str) -> dict:
    """Commit both files, signed, and start reconcile. `end`: environments that this change takes out of paas.toml and whose containers go too; their data stays."""
    pr = propose(p, ctx, app, files)
    _may(pr)
    if not pr["validation"]["ok"]:
        raise SettingsError("fix these first: " + "; ".join(pr["validation"]["errors"][:3]))
    if base != pr["base"]:
        raise SettingsError(f"{app} is not what was reviewed any more: read it again (base {pr['base']})")
    if not all(isinstance(e, str) for e in end) or (wrong := sorted(set(end) - set(pr["leaves"]))):
        raise SettingsError(f"`end` names what this change does not take out of paas.toml: {', '.join(map(str, wrong if all(isinstance(e, str) for e in end) else end))}")
    out = {"app": app, "commit": None, "unit": None, "since": p.iso(), "environments": pr["environments"], "ended": [], "base": base_of(files)}
    if not pr["nothing"]:
        now = read(p, ctx, app)
        out["commit"], out["unit"] = commit_and_reconcile(
            p, ctx, {f"apps/{app}/{f}": files[f] for f in pr["changed"]}, [(f"apps/{app}/{f}", _sha(now[f]) if f in now else None) for f in FILES],
            f"{app}: {'added' if pr['new'] else ' and '.join(pr['changed'])} via {PRODUCT['console']}'s API by {who}", f"files of {app}", f"paas-settings-{app}")
        ctx.event("app.files_changed", app=app, new=pr["new"], files=pr["changed"], commit=out["commit"][:12], by=who)
    out["ended"] = _end(p, ctx, app, sorted(end))
    return out


def remove(p, ctx, app: str, confirm: str, who: str) -> dict:
    """The app leaves Git, then its environments end. Volumes, databases and backups stay."""
    p.validate_target(app, "production")
    if confirm != app:
        raise SettingsError("`confirm` must be the app's name")
    now = read(p, ctx, app)
    envs = sorted(e for a, e in p.all_active(ctx) if a == app)
    if not now and not envs:
        return {"app": app, "commit": None, "ended": [], "nothing": True}
    _may({"mode": write_mode(p, ctx)})
    out = {"app": app, "commit": None}
    if now:
        out["commit"], out["unit"] = commit_and_reconcile(p, ctx, {f"apps/{app}": None}, [(f"apps/{app}/{f}", _sha(t)) for f, t in now.items()],
                                                          f"{app}: taken out via {PRODUCT['console']}'s API by {who}", f"end of {app}", f"paas-settings-{app}")
        ctx.event("app.removed", app=app, commit=out["commit"][:12], by=who)
    return {**out, "ended": _end(p, ctx, app, envs)}


def _end(p, ctx, app: str, envs: list[str]) -> list[dict]:
    import removal
    out = []
    for env in envs:
        with p.locked(ctx):                                  # after the reconcile that the commit began, or before it: both end the same
            desired.newest(p, ctx)                           # so that nothing starts it again
            if ctx.active(app, env):
                p.destroy(ctx, app, env, False)
        out.append({"env": env, "volumes_kept": removal.volumes(p, app, env)})
    return out
