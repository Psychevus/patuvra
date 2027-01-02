"""From an app's files at one commit to a release: what it is made of, and what the platform adds to it."""
from __future__ import annotations

import os
import re
from pathlib import Path

import appsecrets
import composefile
import copycount
import egress
import egressrule
import logshare
import newvolumes
import safefs

VARIABLE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}\Z")          # Ghost has `url`; upper case alone up to 0.26
MAX_VARIABLES, MAX_VARIABLE_BYTES = 64, 4096
# Host directories (platform.toml [host_dirs.NAME] + paas.toml [env.<env>].host_dirs): an app environment mounts a
# directory of this host only when both sides say so. The signed state names what the app wants (NAME = target in
# the container); the host's own platform.toml grants it (path, and "app/env:rw|ro" per app environment), so a
# change to the state repository alone can never reach a host path. Two apps may share one directory (a site writes
# its media, a file server reads them). Compose bind mounts stay forbidden: the platform renders these.
HOST_DIR_TARGETS = ("/srv/", "/data/", "/mnt/")


HOST_DIR_FORBIDDEN = ("/bin", "/boot", "/dev", "/etc", "/lib", "/proc", "/root", "/run", "/sbin", "/sys", "/usr",
                      "/var/lib/docker", "/var/lib/paas", "/var/run")


def may_be_given(path) -> bool:
    """Whether a directory of the server is one an app may be given at all: never the system's own."""
    return (isinstance(path, str) and path.startswith("/") and os.path.normpath(path) == path and path != "/"
            and not any(path == f or path.startswith(f + "/") for f in HOST_DIR_FORBIDDEN))


def host_dir_mounts(p, ctx, app: str, env: str, envc: dict) -> tuple[list[dict], list[str]]:
    """The bind mounts an app environment's route service gets, and the violations that refuse the release."""
    want = envc.get("host_dirs") or {}
    if not want:
        return [], []
    if not isinstance(want, dict):
        return [], ["host_dirs must be a table of NAME = \"/target\""]
    if envc.get("preview"):
        return [], ["previews never mount host directories"]
    grants, out, bad = ctx.conf.get("host_dirs") or {}, [], []
    targets = set()
    for name, target in sorted(want.items()):
        where = f"host_dirs.{name}"
        g = grants.get(name) if p.VOL_RE.match(str(name)) else None
        if not isinstance(g, dict):
            bad.append(f"{where}: not granted on this host (platform.toml [host_dirs.{name}])")
            continue
        mode = None
        for item in g.get("grants") or []:
            who, _, m = str(item).rpartition(":")
            if who == f"{app}/{env}":
                mode = m
        if mode not in ("rw", "ro"):
            bad.append(f"{where}: platform.toml grants it to no \"{app}/{env}:rw\" or \":ro\"")
            continue
        path = g.get("path")
        if not may_be_given(path):
            bad.append(f"{where}: path {path!r} is not an allowed host directory")
            continue
        if os.path.realpath(path) != path or not Path(path).is_dir():
            bad.append(f"{where}: {path} is not a directory on this host (or it is reached through a symlink)")
            continue
        if (not isinstance(target, str) or os.path.normpath(target) != target or not target.startswith(HOST_DIR_TARGETS)
                or target in targets):
            bad.append(f"{where}: target {target!r} must be a distinct path under {', '.join(HOST_DIR_TARGETS)}")
            continue
        targets.add(target)
        out.append({"type": "bind", "source": path, "target": target, "read_only": mode == "ro",
                    "bind": {"create_host_path": False}})
    return out, bad


def host_dir_paths(ctx) -> list[str]:
    """Granted host directories (backed up with the platform's state)."""
    out = []
    for g in (ctx.conf.get("host_dirs") or {}).values():
        path = g.get("path") if isinstance(g, dict) else None
        if isinstance(path, str) and path.startswith("/") and os.path.normpath(path) == path and Path(path).is_dir():
            out.append(path)
    return sorted(set(out))


def seed_source(p, paas: dict, envc: dict, env: str, preview: bool) -> tuple[str | None, list[str]]:
    """[env.<env>] seed = "<other env>": the environment's new databases and volumes start as copies of that
    environment's (once, when they are created; never over existing data). Taken out of the environment config."""
    seed = envc.pop("seed", None)
    if seed is None:
        return None, []
    if preview:
        return None, ["seed: a preview starts from [env.preview.bindings.NAME] seed, not from an environment key"]
    if not isinstance(seed, str) or not p.ENV_RE.match(seed) or seed == "preview":
        return None, [f"seed must name another environment of this app, not {seed!r}"]
    if seed == env:
        return None, ["seed names this environment itself"]
    if seed not in (paas.get("env") or {}):
        return None, [f"seed: this app has no environment {seed!r}"]
    return seed, []


def build_spec(p, ctx, app: str, env: str, *, repo: Path | None = None) -> dict:
    """Resolve desired state for app/env from the repo into a self-contained spec."""
    repo = repo or ctx.repo
    p.validate_target(app, env)
    return p.of_one_commit(repo, app, lambda: _build_spec(p, ctx, app, env, repo))


def _build_spec(p, ctx, app: str, env: str, repo: Path) -> dict:
    paas = p.load_paas(repo, app)
    preview = p.list_previews(repo, app).get(env) if p.PREVIEW_RE.match(env) else None     # a preview's file is no business of production
    if p.PREVIEW_RE.match(env) and preview is None:
        raise p.PctlError(f"{app}: no preview {env!r}")
    envc = p.env_config(ctx, paas, env, preview)
    envc["_env"] = env
    compose = p.normalize_compose(repo / "apps" / app)
    if preview:
        for svc, ref in (preview.get("images") or {}).items():
            if svc not in compose["services"]:
                raise p.PctlError(f"preview {env}: unknown service {svc!r}")
            compose["services"][svc]["image"] = ref
    secrets_ct = None
    if envc.get("secrets") == f"secrets.{env}.env.age":   # any other value is a policy violation
        adir = repo / "apps" / app
        sp = p.under(adir, adir / envc["secrets"])
        if not sp.is_file():
            raise p.PctlError(f"{app}/{env}: secrets file {envc['secrets']} missing")
        secrets_ct = safefs.read_bytes(sp)
    meta = {k: paas[k] for k in ("route_service", "port", "health_path")}
    if paas.get("watch_path"):
        meta["watch_path"] = paas["watch_path"]
    meta["backup_volumes"] = paas.get("backup", {}).get("volumes", [])
    import services as _svc
    env_seed, seed_violations = seed_source(p, paas, envc, env, bool(preview))
    if env_seed:        # only when declared: releases of environments without it keep their ids
        meta["seed"] = env_seed
    raw_bindings, bind_violations = _svc.effective_bindings(paas, envc)
    bind_violations += seed_violations
    bindings, more = _svc.parse_bindings(raw_bindings, app, env, bool(preview), env_seed=env_seed)
    bind_violations += more
    if bindings:        # only when declared: existing releases keep their ids (no needless redeploys)
        meta["bindings"] = bindings
    import jobs as _jobs
    env_jobs, job_violations = _jobs.check(paas, compose, env) if not preview else ({}, [])
    bind_violations += job_violations
    if env_jobs:        # only when declared, like bindings: releases without jobs keep their ids
        meta["jobs"] = env_jobs
    release_step, step_violations = _jobs.check_release(paas, compose, env, bool(preview))
    bind_violations += step_violations
    if release_step:    # only when declared
        meta["release_step"] = release_step
    import datastate as _ds
    import epochs as _ep
    import rehearse as _reh
    for table, reader in (("migration", _ds), ("data", _ep), ("rehearsal", _reh)):
        declared, more = reader.check_declaration(paas)
        bind_violations += more
        if declared:    # only when declared: releases without the table keep their ids
            meta[table] = declared
    mounts, dir_violations = host_dir_mounts(p, ctx, app, env, envc)
    own = composefile.places(compose["services"].get(paas["route_service"]) or {})
    bind_violations += dir_violations + [f"host_dirs: compose.yaml mounts something at {m['target']} already" for m in mounts if m["target"] in own]
    if mounts:          # resolved here, so a changed grant (path, rw/ro) is a new release
        meta["host_dirs"] = mounts
    identity = {
        "render": p.RENDER_VERSION, "app": app, "env": env, "compose": compose, "env_config": envc,
        "meta": meta, "secrets_sha256": p.sha256_hex(secrets_ct) if secrets_ct else None,
    }
    rid = p.sha256_hex(p.canonical(identity))
    return {**identity, "release": rid, "project": f"{app}-{env}-{rid[:12]}",
            "_secrets_ct": secrets_ct, "violations": p.check_policy(ctx, app, paas, envc, compose) + bind_violations}


def render_override(p, ctx, spec: dict) -> dict:
    app, env, rid, project = spec["app"], spec["env"], spec["release"], spec["project"]
    envc, compose, meta = spec["env_config"], spec["compose"], spec["meta"]
    net = p.net_name(app, env, envc.get("egress", "open"))
    secret_keys = spec.get("_secret_keys", [])
    services, once = {}, composefile.once(compose)
    for name, s in compose.get("services", {}).items():
        svc_nets = {k: {**(val or {}), **({"aliases": also} if (also := composefile.names(s, k)) else {})} for k, val in (s.get("networks") or {"default": {}}).items()}
        if name == meta["route_service"]:
            svc_nets["paas_app"] = {}
        o = {
            "labels": {"paas.managed": "true", "paas.app": app, "paas.env": env,
                       "paas.release": rid, "paas.service": name, **({"paas.once": "true"} if name in once else {}),
                       logshare.LABEL: f"paas/{app}/{env}/{name}"},
            "logging": logshare.once(f"paas/{app}/{env}/{name}") if name in once else logshare.FILE,
            "security_opt": ["no-new-privileges:true"],
            "cap_drop": ["ALL"],
            # tiny init as PID 1: forwards SIGTERM and reaps zombies. Without it, runtimes
            # running as PID 1 (Node.js, Python) ignore SIGTERM and every stop waits for
            # the full timeout (measured: +15 s per deploy in the PoC).
            "init": True if s.get("init") is None else bool(s.get("init")),
            # the app's own stop_grace_period (bounded by policy, max 120 s) lets long streams and
            # WebSockets finish on the old release after the switch; default 10 s
            "stop_grace_period": f"{stop_seconds(p, s)}s",
            # release identity for release-aware apps (not part of the release id: rendered afterwards)
            "environment": {**env_variables(p, spec, name), **compat_environment(spec),
                            **p.app_environment(ctx, rid, app, env)},   # neutral names: a contract with apps
            "read_only": bool(envc["read_only"]),
            # up to 0.26 in any case: an app whose file says `tmpfs: /tmp`, the usual companion of a read-only root, or keeps a volume
            # there could not be deployed, and one that asks for more room got 64 MB (R14-253)
            **({} if composefile.TMP in composefile.places(s) else {"tmpfs": [f"{composefile.TMP}:{composefile.TMP_SIZE}"]}),
            "mem_limit": envc["memory"],
            "memswap_limit": envc["memory"],
            "cpus": float(envc["cpus"]),
            "pids_limit": int(envc["pids"]),
            # what an app has written and a slow reader has not taken yet waits in the app's own memory, up to 4 MB for each
            # connection: a few hundred slow readers of one large file were enough to have the app killed. Its writes wait
            # at 128 KB now (measured with 600 of them: 452 MB before, 118 MB after, one reader as fast as before).
            "sysctls": {"net.ipv4.tcp_notsent_lowat": "131072"},
            # unless-stopped: dockerd restores containers on start; secrets are re-materialised
            # by `pctl secrets-restore` in docker.service ExecStartPre (see ADR-0004).
            # A part that ends was started again for ever up to 0.26, and the web that waits for its end never was (R14-255)
            "restart": "no" if name in once else "unless-stopped",
            "networks": svc_nets, **composefile.called(s),
        }
        if egress.listed(envc) is not None:
            o["dns"] = [egressrule.SERVER]                    # the one that knows the list
        if name in envc["secrets_for"] and secret_keys:
            o["secrets"] = [{"source": k, "target": k} for k in secret_keys]
        at = newvolumes.mounts(spec, name) + ([dict(m) for m in meta.get("host_dirs") or []] if name == meta["route_service"] else [])   # granted ones: host_dir_mounts
        if at:
            o["volumes"] = at
        if name == meta["route_service"] and (n := copycount.now(p, spec)) > 1:
            o["scale"] = n                                        # every `compose up` (deploy, restore, boot) runs N
        for sname in sorted({b["service"] for b in (meta.get("bindings") or {}).values()}):
            o["networks"][f"paas_svc_{sname}"] = {}          # the service's internal network: no egress, no host port
        hosts = bound_plane_hosts(ctx, meta)
        if hosts:
            o["extra_hosts"] = hosts                           # a plane's public name resolves to the plane, inside
        files = []
        if p.env_bindings(meta) and not envc.get("secrets_env") or \
                envc.get("secrets_env") and name in envc["secrets_for"] and spec.get("_binding_env"):
            # values live in a root-only file on tmpfs, read by compose at `up`; never in this override,
            # which persists on disk for as long as the release does (Docker keeps its own copy in the
            # container's config only while the container exists). With secrets_env it holds the app's secrets too,
            # so only the services that receive the secrets read it.
            files.append(appsecrets.env_file(p, ctx, project, spec.get("_binding_env") or {}))
        if own := (spec.get("_own_env") or {}).get(name):         # what this service alone gets (secrets_env: web.NAME = "KEY"): the last file counts
            files.append(appsecrets.env_file(p, ctx, project, own, name))
        if files:
            o["env_file"] = files
        services[name] = o
    volumes = {}
    for vname in compose.get("volumes", {}) or {}:
        volumes[vname] = {"name": p.vol_name(app, env, vname), "external": True}
    out = {"services": services,
           "networks": {"paas_app": {"name": net, "external": True}}}
    for sname in sorted({b["service"] for b in (meta.get("bindings") or {}).values()}):
        out["networks"][f"paas_svc_{sname}"] = {"name": f"paas-svc-{sname}", "external": True}
    own, sealed = {"default": None, **(compose.get("networks") or {})}, envc.get("egress") == "none"
    for n, said in own.items():
        # compose also attaches every service to the project's own networks ("default" at least): in a sealed environment those
        # must not route out either, or the seal is decorative (found on the first sealed deploy: 1.1.1.1:443 connected)
        o = {**(said or {}), "internal": True} if sealed else egress.options(envc.get("egress"), f"{project}_{n}", bool((said or {}).get("internal")))
        if meta.get("bindings") and (name := composefile.network(project, n, sealed or bool((said or {}).get("internal")))) != f"{project}_{n}":
            o["name"] = name                               # its parts find each other there, before they look in the data service's
        if o:
            out["networks"][n] = o
    if volumes:
        out["volumes"] = volumes
    if secret_keys:
        out["secrets"] = {k: {"file": str(ctx.run / "secrets" / project / k)} for k in secret_keys}
    return out


def bound_plane_hosts(ctx, meta: dict) -> list[str]:
    out = []
    for b in (meta.get("bindings") or {}).values():
        if b.get("kind") == "supabase":
            import services as _svc
            import supabase as _sb
            svc = _svc.load(ctx, b["service"])
            out += _sb.bound_hosts(svc) if svc else []
    return sorted(set(out))


def stop_seconds(p, svc: dict) -> int:
    v = svc.get("stop_grace_period")
    if v in (None, ""):
        return 10
    try:
        return max(1, min(p.MAX_STOP_SECONDS, int(p.duration_seconds(v))))
    except (p.PctlError, ValueError, TypeError):
        return 10


def release_stop_timeout(p, spec: dict | None) -> int:
    services = ((spec or {}).get("compose") or {}).get("services") or {}
    return max([stop_seconds(p, s) for s in services.values()] or [10])


def app_environment(p, ctx, rid: str, app: str, env: str) -> dict:
    """Release identity for release-aware apps. PAAS_* is the interface; the names injected before 0.5.1
    are kept as aliases (platform.toml legacy_app_env = true, the default until 1.0) so apps written
    against them keep working; docs/interfaces.md has the migration."""
    out = {"PAAS_RELEASE": rid, "PAAS_APP": app, "PAAS_ENV": env}
    if ctx.p.get("legacy_app_env", True):
        out.update(dict(zip(p.LEGACY_APP_ENV, (rid, app, env))))
    return out


COMPAT_NAMES = ("VERCEL", "VERCEL_ENV", "VERCEL_URL", "VERCEL_GIT_COMMIT_SHA", "VERCEL_REGION")


def variable_violations(p, variables) -> list[str]:
    """[env.<env>.variables]: plain settings an environment gives its app (APP_ENV = "preview"). Names the platform
    sets itself (PAAS_*, the release aliases, the compat names) are refused, so a manifest cannot change what the
    platform says about a release; values are short single-line strings. Secrets never belong here: they are in the
    state repository and the rendered override in clear (secrets.<env>.env.age is for those)."""
    if variables is None:
        return []
    if not isinstance(variables, dict):
        return ["variables must be a table of NAME = \"value\""]
    v = []
    if len(variables) > MAX_VARIABLES:
        v.append(f"variables: at most {MAX_VARIABLES} (found {len(variables)})")
    for k, val in variables.items():
        if not VARIABLE_RE.match(str(k)):
            v.append(f"variable {k!r}: names are letters, digits and '_' ({VARIABLE_RE.pattern})")
        elif k.startswith("PAAS_") or k in p.LEGACY_APP_ENV or k in COMPAT_NAMES:
            v.append(f"variable {k!r} is set by the platform")
        elif not isinstance(val, str):
            v.append(f"variable {k!r}: the value must be a string (quote numbers and booleans)")
        elif len(val.encode()) > MAX_VARIABLE_BYTES or any(c in val for c in "\n\r\0"):
            v.append(f"variable {k!r}: one line of at most {MAX_VARIABLE_BYTES} bytes")
    return v


def env_variables(p, spec: dict, service: str) -> dict:
    """The plain variables a service receives: the environment's [variables], for the services that receive its
    secrets (the route service unless secrets_for says otherwise). A name that is also a secret or a binding is
    refused at render (two sources for one value would hide which one the app sees)."""
    envc = spec["env_config"]
    out = dict(envc.get("variables") or {})
    if not out or service not in (envc.get("secrets_for") or [spec["meta"]["route_service"]]):
        return {}
    clash = sorted(set(out) & (set(spec.get("_secret_keys") or []) | set((spec["meta"].get("bindings") or {}))))
    if clash:
        raise p.PctlError(f"{spec['app']}/{spec['env']}: {', '.join(clash)} is both a variable and a secret or binding")
    return out


def compat_environment(spec: dict) -> dict:
    """The runtime contract an app may have with the platform it came from, supplied on purpose and only when
    declared (`compat = "vercel"`). Apps written for Vercel gate security on VERCEL_ENV: without it, production
    code paths (console host checks, tenant-host surfaces, canonical redirects) silently switch off. VERCEL itself
    is NOT set: libraries read it to call Vercel-only endpoints that do not exist here."""
    envc = spec.get("env_config") or {}
    if envc.get("compat") != "vercel":
        return {}
    hosts = envc.get("hosts") or []
    return {"VERCEL_ENV": "production" if spec["env"] == "production" else "preview",
            "VERCEL_URL": hosts[0] if hosts else "",
            "VERCEL_GIT_COMMIT_SHA": spec["release"],        # the deployed release (what is running), documented
            "VERCEL_REGION": "self-hosted"}


def upstream_for(p, spec: dict) -> str:
    """The routed containers, comma-separated when the environment runs replicas (upstreams())."""
    n = copycount.now(p, spec)
    return ",".join(f"{spec['project']}-{spec['meta']['route_service']}-{i}:{spec['meta']['port']}" for i in range(1, n + 1))


def upstreams(up: str) -> list[str]:
    return [u for u in str(up or "").split(",") if u]


def is_private(envc: dict) -> bool:
    """Served only to browsers holding the environment's pass: every preview, and an environment whose paas.toml
    says `private = true` (an app not ready for the public yet: its first admin account is not claimed, a staging copy)."""
    return bool(envc.get("preview") or envc.get("private") is True)


def route_gate(p, ctx, spec: dict, private: bool | None = None) -> dict:
    """A private environment's route carries its pass: the edge serves it only to browsers that hold it (render_caddy).
    `private`: how a rollback left the environment, where the release itself says otherwise (hostclaims.as_it_was)."""
    shut = is_private(spec["env_config"]) if private is None else private
    return {"gate": p.preview_pass(ctx, spec["app"], spec["env"])} if shut else {}
