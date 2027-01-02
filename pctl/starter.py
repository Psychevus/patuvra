"""The first files of a project, and what a deploy would change."""
from __future__ import annotations

import contextlib
import json
import os
from pathlib import Path

import ownimage
import repocode
import safefs


def known(p, ctx, app: str, env: str | None = None) -> None:
    """A name that is neither on this server nor in the commit that was read last is a slip of the hand, and is answered as one:
    "nothing was held back" and "destroyed" were answers to it. What an environment left behind counts as being there."""
    import desired
    base = ctx.env_dir(app, env or "any").parent
    try:
        here = [x.name for x in base.iterdir() if x.is_dir()] if base.is_dir() else []
        if env in here or (not env and here):
            return
        named = desired.there(p, ctx, app)
        if named and (not env or p.PREVIEW_RE.match(env)):
            return
        git = list(p.load_paas(ctx.repo, app).get("env") or {}) if named else []
    except (p.PctlError, OSError, ValueError):       # not known: the command says what is wrong with the file
        return
    if env in git:
        return
    if env:
        label = ["--filter", f"label=paas.app={app}", "--filter", f"label=paas.env={env}"]
        if p.run(["docker", "ps", "-aq", *label], check=False).stdout.strip() or p.run(["docker", "volume", "ls", "-q", *label], check=False).stdout.strip():
            return
    if have := sorted({*here, *git}):
        raise p.PctlError(f"{app} has no environment {env!r}: it has {', '.join(have)}")
    raise desired.absent(p, ctx, f"no app {app!r}, neither on this server nor", "pctl status lists what is here, pctl plan what Git asks for")


def cmd_plan_data(p, ctx, app: str | None, env: str | None, by_hand: bool = False) -> dict:
    """What reconcile would do; by_hand: what `pctl deploy` would, which no hold, order or earlier failure stops."""
    import holds
    import knownkeys
    items, warned, not_there = [], [], []
    for a, e, pv in p.desired_targets(ctx, ctx.repo, not_there):
        if (app and a != app) or (env and e != env):
            continue
        with contextlib.suppress(p.PctlError, OSError, ValueError):
            warned += [f"{a}: {w}" for w in knownkeys.of_env(p.load_paas(ctx.repo, a), e if pv is None else "preview")]
        try:
            spec = p.build_spec(ctx, a, e)
            act = ctx.active(a, e)
            dec = holds.decision(p, ctx, a, e, spec)              # what reconcile will do, by the same function
            if dec["action"] != "deploy" and not (by_hand and dec["kind"] in ("held", "order", "failed", "backoff", "handover")):
                rel = spec["release"] if dec["kind"] != "off" else act["release"] if act else None
                items.append({"app": a, "env": e, "action": "none", "release": rel, "serving": dec["serving"],
                              **({"skipped": dec["why"]} if dec["why"] else {}), **({"next": dec["next"]} if dec["next"] else {})})
                continue
            aspec = p.load_release(ctx, a, e, act["release"]) if act else None
            items.append({"app": a, "env": e, "action": "deploy", "from": act["release"] if act else None,
                          "release": spec["release"], "risk": p.assess_risk(ctx, spec, aspec),
                          # its canary runs, or a person has to approve it: deploy() is asked for it and starts nothing new
                          **({"note": dec["why"], "next": dec["next"]} if dec["why"] and dec["action"] == "deploy" else {})})
        except p.PctlError as err:
            items.append({"app": a, "env": e, "action": "error", "error": str(err)})
    for said in not_there:                       # "app: why its file cannot be read", or "app/pr-7: why it gets no place"
        a, _, e = (where := said.partition(": "))[0].partition("/")
        if (not app or a == app) and (not env or not e or e == env):
            items.append({"app": a, "env": e, "action": "none", "skipped": where[2]} if e else
                         {"app": a, "env": env, "action": "error", "error": where[2]})
    return {"ts": p.iso(), "items": items, **({"warnings": list(dict.fromkeys(warned))} if warned else {})}


def situation_brief(p, ctx, max_age: float = 900, refresh_after: float | None = None) -> dict:
    """Computed only where every fact is readable (root that can drop privileges and read the firewall);
    elsewhere, the cache a privileged run wrote (the broker's rule, see CHANGELOG.md 0.9.1).
    refresh_after: recompute only when the cache is older (the metrics timer runs every minute)."""
    import situation
    me = p
    if os.geteuid() == 0 and p.can_drop_privileges() and p.can_read_firewall():
        if refresh_after is not None:
            c = situation.cached(me, ctx, refresh_after)
            if not c.get("pending"):
                return c
        return situation.refresh(me, ctx)
    return situation.cached(me, ctx, max_age)


def explain(p, ctx, app: str, env: str) -> dict:
    """What stands between Git and what serves, from the state of now (envstate.py), then the failure behind it."""
    import envstate
    p.validate_target(app, env)
    d = envstate.now(p, ctx, app, env)
    f = d["failure"]
    return {**d, "message": f"{app}/{env}: {d['said']}",
            **({k: f[k] for k in ("release", "result", "ts", "stage")} if f else {"release": d["wants"]})}


def _data(name: str, a: dict) -> tuple[list[str], str]:
    """(the project's release command, for the recipe to keep its program in the image; what paas.toml says of it and of the databases that this server
    can run), from the analysis that the launch wizard uses. What waits for something is there to be switched on (R14-356)."""
    import migrate
    import onboarding
    run = migrate.argv(a["release"]) if a["release"] else []
    lines = ["[release]                                # runs once per new release, before it starts (docs/jobs.md)",
             f"command = {json.dumps(run, ensure_ascii=False)}"] if run else onboarding.switched_off(a)
    text = "\n".join([*lines, *([""] if lines else []), *onboarding.bound_later(name, a["env"])]).rstrip("\n")
    return run, f"\n{text}\n" if text else ""


def init_project(p, src: Path, name: str, write: bool) -> dict:
    """Generate platform manifests for a repository. Runs as the invoking (non-root) user."""
    import intel
    if not p.NAME_RE.match(name):
        raise p.PctlError(f"invalid app name {name!r}", hint="lowercase letters, digits and '-', starting with a letter")
    import onboarding
    import recipes
    try:
        det = intel.detect_framework(src)
    except ValueError as e:
        raise p.PctlError(f"{src}/package.json cannot be read: {e}", hint="correct it, then run pctl init again") from None
    tdir = p.LIB_DIR.parent / "templates"
    port, hp = det["port"], det["health_path"]
    own = (src / "Dockerfile").exists()
    plan, written = None, {}
    runs, data = _data(name, onboarding.analyze(src))
    if not own:                    # the recipe a server build would use, written into the repository to keep
        try:
            plan = recipes.plan(recipes.DirTree(src), runs=[runs] if runs else ())
        except recipes.RecipeError as e:
            raise p.PctlError(f"no Dockerfile in {src}, and {e}", hint="add a Dockerfile, then run pctl init again")
        port, hp, det = plan["port"], plan["health_path"], intel.by_recipe(det, plan)
        written = {k: v for k, v in recipes.eject(plan).items() if not (k == ".dockerignore" and (src / k).exists())}
    last = {} if plan else ownimage.last_stage(safefs.read_text(src / "Dockerfile", errors="replace"))
    if own:
        tree = recipes.DirTree(src)
        route = repocode.health_route((f, tree.read(f) or "") for f in sorted(tree.files()) if repocode.reads(f))
        port, hp = (ownimage.listens(last, tree.read) or (port,))[0], route[0] if route else hp
    probe = "\n".join(ownimage.as_yaml(recipes.healthcheck(plan, port, hp) if plan else ownimage.health_test(last, port, hp)))
    dirs = [*(["/app/.next/cache:size=256m"] if det["framework"] == "nextjs" else []), *(f"{d}:size=64m" for d in ownimage.scratch_dirs(last))]
    tmpfs = "\n    tmpfs: " + json.dumps([f"{d},uid=10001,gid=10001" for d in dirs]) if dirs else ""
    compose = f"""# {p.PRODUCT['name']} app manifest for {name} ({det['framework']}). Runs locally with `docker compose up` too.
services:
  web:
    image: ghcr.io/OWNER/{name}@sha256:0000000000000000000000000000000000000000000000000000000000000000  # CI fills this in
    user: "10001:10001"{tmpfs}
    environment:
      NODE_ENV: production
    healthcheck:
{probe}
      interval: 15s
      start_interval: 1s
      start_period: 10s
      timeout: {ownimage.TIMEOUT + 1}s
      retries: 3
"""
    paas = f"""name = "{name}"
route_service = "web"
port = {port}
health_path = "{hp}"

[defaults]
memory = "{det['memory']}"
cpus = 1.0
wait_timeout = 60

[env.production]
hosts = ["{name}.example.com"]          # your domain
# secrets = "secrets.production.env.age"   # `pctl secrets set {name} production KEY` on the server makes the file and this line
# secrets_env = {{ STRIPE_KEY = "STRIPE_KEY" }}   # variable = secret, for code that reads its environment (files in /run/secrets always)

[env.staging]
hosts = ["{name}-staging.example.com"]

[env.preview]                            # pull-request previews: pr-<n>--{name}.<domain>
memory = "{det['memory']}"
{data}"""
    files = {f"{p.PRODUCT['id']}/apps/{name}/compose.yaml": compose, f"{p.PRODUCT['id']}/apps/{name}/paas.toml": paas,
             f".github/workflows/{p.PRODUCT['id']}-deploy.yml": safefs.read_text(tdir / "github" / "deploy.yml").replace("my-app", name)}
    files.update(written)
    if write:
        for rel, content in files.items():
            dst = src / rel
            if dst.exists():
                raise p.PctlError(f"{dst} already exists; refusing to overwrite")
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text(content)
    return {**det, "port": port, "health_path": hp, "name": name, "files": sorted(files), "written": write,
            **({"recipe": plan["label"], "evidence": plan["evidence"], "warnings": plan.get("warnings", [])} if plan else
               {"warnings": [*det.get("warnings", []), add]} if (add := ownimage.lacks(last)) else {})}
