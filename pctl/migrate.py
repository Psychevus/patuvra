"""Bring an app over from another platform: read its deploy file and say what it becomes here (docs/migrate.md).

Read, never executed: fly.toml (Fly.io), render.yaml (Render Blueprint), app.json with a Procfile (Heroku, Dokku),
config/deploy.yml (Kamal), railway.json or railway.toml (Railway), netlify.toml (Netlify, static sites). The files are
untrusted input: TOML through tomllib, YAML through yamlsub (a strict subset), JSON with a size limit.

The result is a plan that onboarding (Bridge > Launch, `pctl convert`) merges into the files it proposes, with three
lists a person reads before anything is written:

  mapped       what carries over as it is (port, health check, start, build and release commands, workers, cron,
               plain variables, domains, memory, volumes, databases);
  changed      what carries over differently (how many copies run, a deploy strategy, a buildpack becomes a recipe,
               a database becomes one of this server's services);
  unsupported  what has no equivalent here and is left out (regions, autoscaling, edge functions, ...).

Secrets never come from these files: only their names, so the person sets the values here.
"""
from __future__ import annotations

import json
import re
import shlex
from pathlib import Path

import dbmigrate
import machine
import startcmd
import yamlsub
import safefs  # noqa: E402 - pctl's own module: reads below the broker's trees

LIMIT = 256 * 1024
SOURCES = (("fly.toml", "fly", "Fly.io"), ("render.yaml", "render", "Render"), ("render.yml", "render", "Render"),
           ("config/deploy.yml", "kamal", "Kamal"), ("railway.json", "railway", "Railway"),
           ("railway.toml", "railway", "Railway"), ("app.json", "heroku", "Heroku / Dokku"),
           ("Procfile", "heroku", "Heroku / Dokku"), ("netlify.toml", "netlify", "Netlify"))
VAR_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
JOB_RE = re.compile(r"[^a-z0-9-]+")
SHELL_CHARS = re.compile(r"[|&;<>$`*?(){}\[\]~\\\n]|&&|\|\|")
SECRET_RE = re.compile(r"(SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE|CREDENTIAL|API_KEY|APIKEY|_KEY$|^KEY_|DSN|SALT|"
                       r"MASTER_KEY|_URL$|_URI$|WEBHOOK|SMTP_PASS)", re.I)
PLAIN_URL_RE = re.compile(r"^(PUBLIC_|NEXT_PUBLIC_|VITE_|APP_|SITE_|BASE_|FRONTEND_|CALLBACK_)|_(PUBLIC|BASE|SITE)_URL$", re.I)
# Render and Heroku plan names to a memory size (their published sizes, December 2026)
PLAN_MEMORY = {"free": "512m", "starter": "512m", "standard": "2048m", "pro": "4096m", "pro plus": "8192m",
               "pro max": "16384m", "pro ultra": "32768m", "basic": "512m", "eco": "512m", "standard-1x": "512m",
               "standard-2x": "1024m", "performance-m": "2560m", "performance-l": "14336m", "private-s": "1024m",
               "private-m": "2560m"}
STRATEGY = {"canary": "canary", "bluegreen": "blue-green", "rolling": "blue-green", "immediate": "recreate"}
DB_ADDONS = (("heroku-postgresql", "postgres", "DATABASE_URL"), ("heroku-redis", "valkey", "REDIS_URL"),
             ("rediscloud", "valkey", "REDISCLOUD_URL"), ("dokku-postgres", "postgres", "DATABASE_URL"),
             ("dokku-redis", "valkey", "REDIS_URL"), ("dokku-mysql", "mariadb", "DATABASE_URL"), ("dokku-mariadb", "mariadb", "DATABASE_URL"),
             ("jawsdb", "mariadb", "JAWSDB_URL"), ("jawsdb-maria", "mariadb", "JAWSDB_MARIA_URL"), ("cleardb", "mariadb", "CLEARDB_DATABASE_URL"))
DB_IMAGES = (("postgres", "postgres"), ("postgis", "postgres"), ("timescale", "postgres"), ("redis", "valkey"),
             ("valkey", "valkey"), ("mysql", "mariadb"), ("mariadb", "mariadb"), ("percona", "mariadb"))


class MigrateError(Exception):
    pass


# ---------------------------------------------------------------------------------------------- helpers
def _read(root: Path, rel: str) -> str | None:
    p = root / rel
    if not p.is_file() or p.is_symlink():
        return None
    if p.stat().st_size > LIMIT:
        raise MigrateError(f"{rel}: larger than {LIMIT // 1024} KB")
    return safefs.read_text(p, errors="replace")


def argv(cmd) -> list[str] | None:
    """A command as the argument list the platform runs. Words only: split like a shell would, without one. Anything a
    shell would interpret (&&, pipes, $VARS, globs) keeps its meaning by running `sh -c` inside the app's own image."""
    if cmd is None:
        return None
    if isinstance(cmd, list):
        return [str(x) for x in cmd if str(x)] or None
    cmd = str(cmd).strip()
    if not cmd:
        return None
    if SHELL_CHARS.search(cmd) or startcmd.ASSIGNMENT.match(cmd):             # NAME=value in front is the shell's as well: up to 0.26 it was "not found"
        return ["sh", "-c", startcmd.with_exec(cmd)]                         # the program gets the stop signal then: up to 0.26 only the shell did
    try:
        return shlex.split(cmd) or None
    except ValueError:
        return ["sh", "-c", cmd]


def memory(v) -> str | None:
    """'1gb', '512MB', 1024 (MB), '2 GB', '0.5' (GB) -> '1024m' / '512m', as paas.toml writes sizes."""
    if v is None or isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        mb = float(v) if v >= 32 else float(v) * 1024
    else:
        m = re.fullmatch(r"\s*([0-9]+(?:\.[0-9]+)?)\s*([kmgt]i?b?|)\s*", str(v).lower())
        if not m:
            return None
        n, unit = float(m.group(1)), m.group(2)[:1]
        mb = n * {"k": 1 / 1024, "m": 1, "g": 1024, "t": 1024 * 1024, "": 1 if n >= 32 else 1024}[unit]
    mb = int(round(mb))
    if mb < 32:
        return None
    return f"{mb}m"                      # what onboarding accepts (2 to 5 digits and m or g)


def is_secret(name: str, value=None) -> bool:
    if PLAIN_URL_RE.search(name):
        return False
    return bool(SECRET_RE.search(name))


def job_name(s: str) -> str:
    n = JOB_RE.sub("-", str(s).lower()).strip("-")[:31]
    return n if n and n[0].isalpha() else f"job-{n}"[:31]


def _host(h) -> str | None:
    h = str(h or "").strip().lower().rstrip(".")
    h = re.sub(r"^https?://", "", h).split("/")[0]
    return h if re.fullmatch(r"(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", h) else None


def _plan(kind: str, label: str, source: str) -> dict:
    return {"kind": kind, "label": label, "source": source, "port": None, "health_path": None, "memory": None,
            "cpus": None, "start": None, "build_command": None, "output": None, "context": None, "dockerfile": None,
            "env": {}, "secrets": [], "workers": {}, "release": None, "jobs": {}, "hosts": [], "volumes": [],
            "databases": [], "replicas": None, "strategy": None, "mapped": [], "changed": [], "unsupported": []}


class _Read(dict):
    """A table of the file that remembers what was asked of it: what nobody asked for is named at the end (_rest)."""
    def __init__(self, d: dict):
        super().__init__({k: _noted(v) for k, v in d.items()})
        self.asked: set = set()

    def get(self, k, default=None):
        self.asked.add(k)
        return super().get(k, default)

    def __getitem__(self, k):
        self.asked.add(k)
        return super().__getitem__(k)

    def items(self):
        self.asked.update(self)
        return super().items()

    def values(self):
        self.asked.update(self)
        return super().values()


def _noted(v):
    return _Read(v) if isinstance(v, dict) else [_noted(x) for x in v] if isinstance(v, list) else v


# says nothing about how the app runs, or is said in other words above
SAYS_NOTHING = re.compile(r"^(service|image|registry)$|(^|\.)(\$schema|app|name|version|description|keywords|website|repository|logo|owner|type|ssl|"
                          r"force_https|ports|protocol)$")


def _unread(v, said: str, at: str = "") -> list[str]:
    if isinstance(v, list):
        return [x for i, e in enumerate(v, 1) for x in _unread(e, said, f"{at}[{i}]")]
    if not isinstance(v, _Read):
        return []
    if not v.asked:                                          # looked at, and either named above or passed over
        return [] if not at or re.split(r"[.\[]", at.split("[")[0])[-1] in said else [at]
    out = []
    for k in v:
        here = f"{at}.{k}" if at else str(k)
        out += _unread(dict.__getitem__(v, k), said, here) if k in v.asked else [] if SAYS_NOTHING.search(here) else [here]
    return out


def _rest(pl: dict, d) -> dict:
    """Whatever else the file says is named: a disk that was read as nothing was left out without a word."""
    if left := _unread(d, " ".join(pl["unsupported"] + pl["changed"])):
        pl["unsupported"].append("not read here: " + ", ".join(left[:15]) + (f" and {len(left) - 15} more" if len(left) > 15 else ""))
    return pl


def _env(pl: dict, name: str, value, where: str) -> None:
    name = str(name)
    if not VAR_RE.match(name):
        pl["unsupported"].append(f"{where}: {name!r} is not a variable name this platform accepts (A-Z, 0-9, _)")
        return
    if value is None or is_secret(name, value) or "\n" in str(value) or "$" in str(value) or len(str(value)) > 512:
        if name not in pl["secrets"]:
            pl["secrets"].append(name)
    else:
        pl["env"][name] = str(value) if not isinstance(value, bool) else ("true" if value else "false")


def _port(pl: dict, v, where: str) -> None:
    try:
        p = int(v)
    except (TypeError, ValueError):
        return
    if 1 <= p <= 65535:
        pl["port"] = p
        pl["mapped"].append(f"port {p} ({where})")


def _health(pl: dict, path, where: str) -> None:
    path = str(path or "")
    if re.fullmatch(r"/[A-Za-z0-9/_.~-]{0,120}", path):
        pl["health_path"] = path
        pl["mapped"].append(f"health check {path} ({where})")


def _replicas(pl: dict, n, where: str) -> None:
    try:
        n = int(n)
    except (TypeError, ValueError):
        return
    if n > 1:
        pl["replicas"] = min(n, 8)
        pl["changed"].append(f"{where}: {n} copies; here {min(n, 8)} copies of the web service behind the proxy "
                             f"(replicas = {min(n, 8)}), on this one server")


def _db(pl: dict, kind: str, var: str, name: str, where: str) -> None:
    if any(d["var"] == var for d in pl["databases"]):
        return
    pl["databases"].append({"kind": kind, "var": var, "name": re.sub(r"[^a-z0-9-]", "-", name.lower())[:31] or kind})
    if var in pl["secrets"]:
        pl["secrets"].remove(var)
    pl["env"].pop(var, None)
    pl["changed"].append(f"{where}: {'MySQL' if kind == 'mariadb' else dbmigrate.SERVED[kind]} becomes a {kind} service on this "
                         f"server, bound as {var} (its own database and role per environment, in backups and drills)")


# ------------------------------------------------------------------------------------------------- Fly.io
def from_fly(text: str) -> dict:
    import tomllib
    try:
        d = _noted(tomllib.loads(text))
    except tomllib.TOMLDecodeError as e:
        raise MigrateError(f"fly.toml: {e}") from None
    pl = _plan("fly", "Fly.io", "fly.toml")
    build = d.get("build") or {}
    if build.get("image"):
        pl["unsupported"].append(f"build.image {build['image']}: a prebuilt image; here the repository is built "
                                 "(or use Launch > Compose file for an image)")
    if build.get("dockerfile"):
        pl["dockerfile"] = str(build["dockerfile"])
        pl["mapped"].append(f"Dockerfile {pl['dockerfile']}")
    if build.get("builder") or build.get("buildpacks"):
        pl["changed"].append("buildpacks: built with this platform's recipe for the stack instead (or your Dockerfile)")
    dep = d.get("deploy") or {}
    if dep.get("release_command"):
        pl["release"] = str(dep["release_command"])
        pl["mapped"].append(f"release command: {pl['release']}")
    if dep.get("strategy"):
        s = STRATEGY.get(str(dep["strategy"]).lower())
        if s:
            pl["strategy"] = s
            pl["changed"].append(f"deploy strategy {dep['strategy']} -> {s}")
    for k, v in (d.get("env") or {}).items():
        _env(pl, k, v, "[env]")
    procs = {str(k): str(v) for k, v in (d.get("processes") or {}).items()}
    hs = d.get("http_service") or {}
    svcs = d.get("services") or []
    web_proc = None
    if hs:
        _port(pl, hs.get("internal_port"), "http_service.internal_port")
        web_proc = (hs.get("processes") or [None])[0]
        for c in hs.get("checks") or []:
            if c.get("path"):
                _health(pl, c["path"], "http_service.checks")
                break
        n = hs.get("min_machines_running")
        if hs.get("auto_stop_machines") not in (None, False, "off"):
            pl["unsupported"].append("auto_stop_machines: machines stopping when idle; here the app keeps running")
        if n:
            _replicas(pl, n, "http_service.min_machines_running")
    elif svcs:
        s0 = svcs[0]
        _port(pl, s0.get("internal_port"), "services.internal_port")
        web_proc = (s0.get("processes") or [None])[0]
        for c in s0.get("http_checks") or []:
            if c.get("path"):
                _health(pl, c["path"], "services.http_checks")
                break
        if len(svcs) > 1:
            pl["unsupported"].append(f"{len(svcs) - 1} more [[services]]: one routed service per app here; give the "
                                     "others an app of their own")
    for c in (d.get("checks") or {}).values() if isinstance(d.get("checks"), dict) else []:
        if isinstance(c, dict) and c.get("path") and not pl["health_path"]:
            _health(pl, c["path"], "[checks]")
    if procs:
        web_proc = web_proc or ("app" if "app" in procs else next(iter(procs)))
        if web_proc in procs:
            pl["start"] = procs[web_proc]
            pl["mapped"].append(f"start command (process {web_proc}): {pl['start']}")
        for name, cmd in procs.items():
            if name != web_proc:
                pl["workers"][job_name(name).replace("-", "_")] = cmd
                pl["mapped"].append(f"process {name} -> worker service: {cmd}")
    vm = d.get("vm") or d.get("compute") or []
    vm = vm[0] if isinstance(vm, list) and vm else vm if isinstance(vm, dict) else {}
    mem = memory(vm.get("memory") or vm.get("memory_mb"))
    if not mem and vm.get("size"):
        mem = {"shared-cpu-1x": "256m", "shared-cpu-2x": "512m", "shared-cpu-4x": "1024m", "shared-cpu-8x": "2048m",
               "performance-1x": "2048m", "performance-2x": "4096m"}.get(str(vm["size"]))
    if mem:
        pl["memory"] = mem
        pl["mapped"].append(f"memory {mem}")
    if vm.get("cpus"):
        pl["cpus"] = float(vm["cpus"])
    mounts = d.get("mounts") or []                     # [[mounts]], or [mounts], which flyctl takes as well
    for m in [mounts] if isinstance(mounts, dict) else mounts:
        if isinstance(m, dict) and m.get("source") and m.get("destination"):
            pl["volumes"].append({"name": re.sub(r"[^a-z0-9_-]", "_", str(m["source"]).lower())[:31], "path": str(m["destination"])})
            pl["mapped"].append(f"volume {m['source']} at {m['destination']}")
    if d.get("primary_region"):
        pl["unsupported"].append(f"primary_region {d['primary_region']}: the app runs on this server")
    if d.get("statics"):
        pl["unsupported"].append("[[statics]]: files served by Fly's proxy; serve them from the app")
    pl["secrets_note"] = "Fly secrets are not in fly.toml: `fly secrets list` shows their names; set each here"
    return _rest(pl, d)


# ------------------------------------------------------------------------------------------------- Render
def from_render(text: str, name: str = "render.yaml") -> dict:
    try:
        d = _noted(yamlsub.loads(text))
    except yamlsub.YamlError as e:
        raise MigrateError(f"{name}: {e}") from None
    if not isinstance(d, dict):
        raise MigrateError(f"{name}: a Blueprint (services: ...) was expected")
    pl = _plan("render", "Render", name)
    services = [s for s in d.get("services") or [] if isinstance(s, dict)]
    webs = [s for s in services if s.get("type") in ("web", "static")]
    if not webs:
        raise MigrateError(f"{name}: no web service")
    w = webs[0]
    if len(webs) > 1:
        pl["unsupported"].append(f"{len(webs) - 1} more web service(s) ({', '.join(str(s.get('name')) for s in webs[1:])}): "
                                 "import each as its own app")
    pl["mapped"].append(f"web service {w.get('name')}")
    if w.get("type") == "static" or w.get("runtime") == "static" or w.get("env") == "static":
        pl["output"] = str(w.get("staticPublishPath") or "public")
        pl["mapped"].append(f"static site from {pl['output']}")
    for key, field in (("buildCommand", "build_command"), ("startCommand", "start"), ("preDeployCommand", "release")):
        if w.get(key):
            pl[field] = str(w[key])
            pl["mapped"].append(f"{key}: {w[key]}")
    if w.get("rootDir"):
        pl["context"] = str(w["rootDir"]).strip("/") or None
    if w.get("dockerfilePath"):
        pl["dockerfile"] = str(w["dockerfilePath"]).lstrip("./") or "Dockerfile"
    _health(pl, w.get("healthCheckPath"), "healthCheckPath")
    if w.get("numInstances"):
        _replicas(pl, w["numInstances"], "numInstances")
    if w.get("scaling"):
        pl["unsupported"].append("scaling (autoscaling): a fixed number of copies here")
    if w.get("plan") and str(w["plan"]).lower() in PLAN_MEMORY:
        pl["memory"] = PLAN_MEMORY[str(w["plan"]).lower()]
        pl["mapped"].append(f"plan {w['plan']} -> memory {pl['memory']}")
    if w.get("region"):
        pl["unsupported"].append(f"region {w['region']}: the app runs on this server")
    for h in w.get("domains") or []:
        if _host(h):
            pl["hosts"].append(_host(h))
    if pl["hosts"]:
        pl["mapped"].append(f"domains {', '.join(pl['hosts'])}")
    disk = w.get("disk")
    if isinstance(disk, dict) and disk.get("mountPath"):
        pl["volumes"].append({"name": re.sub(r"[^a-z0-9_-]", "_", str(disk.get("name") or "data").lower())[:31],
                              "path": str(disk["mountPath"])})
        pl["mapped"].append(f"disk {disk.get('name')} at {disk['mountPath']}")
    dbs = {str(x.get("name")): "postgres" for x in d.get("databases") or [] if isinstance(x, dict)}
    for s in services:
        if s.get("type") in ("redis", "keyvalue"):
            dbs[str(s.get("name"))] = "valkey"

    def env_list(svc, where):
        for ev in svc.get("envVars") or []:
            if not isinstance(ev, dict) or "key" not in ev:
                if isinstance(ev, dict) and ev.get("fromGroup"):
                    pl["unsupported"].append(f"{where}: env group {ev['fromGroup']}: set its variables here")
                continue
            k = str(ev["key"])
            src = ev.get("fromDatabase") or ev.get("fromService")
            if isinstance(src, dict) and str(src.get("name")) in dbs:
                _db(pl, dbs[str(src["name"])], k, str(src["name"]), where)
            elif ev.get("generateValue") or ev.get("sync") is False or src:
                _env(pl, k, None, where)
            else:
                _env(pl, k, ev.get("value"), where)
    env_list(w, f"service {w.get('name')}")
    for s in services:
        if s is w:
            continue
        t = s.get("type")
        if t in ("worker", "pserv") and s.get("startCommand"):
            pl["workers"][job_name(s.get("name") or "worker").replace("-", "_")] = str(s["startCommand"])
            pl["mapped"].append(f"{t} {s.get('name')} -> worker service: {s['startCommand']}")
            env_list(s, f"service {s.get('name')}")
        elif t == "cron" and s.get("schedule") and s.get("startCommand"):
            pl["jobs"][job_name(s.get("name") or "cron")] = {"schedule": str(s["schedule"]), "command": str(s["startCommand"])}
            pl["mapped"].append(f"cron {s.get('name')} ({s['schedule']}, UTC) -> scheduled job")
            env_list(s, f"service {s.get('name')}")
    if d.get("envVarGroups"):
        pl["unsupported"].append("envVarGroups: shared variable groups; set the variables on the app here")
    if d.get("previews") or w.get("previews"):
        pl["changed"].append("previews: pull-request previews here (GitHub, built on this server)")
    return _rest(pl, d)


# ---------------------------------------------------------------------------------------- Heroku / Dokku
def procfile(text: str) -> dict:
    out = {}
    for line in text.splitlines():
        m = re.match(r"^\s*([A-Za-z0-9_-]+)\s*:\s*(.+?)\s*$", line)
        if m and not line.lstrip().startswith("#"):
            out[m.group(1)] = m.group(2)
    return out


def from_heroku(app_json: str | None, proc: str | None) -> dict:
    pl = _plan("heroku", "Heroku / Dokku", "app.json" if app_json else "Procfile")
    d = {}
    if app_json:
        try:
            d = _noted(json.loads(app_json))
        except ValueError as e:
            raise MigrateError(f"app.json: {e}") from None
        if not isinstance(d, dict):
            raise MigrateError("app.json: an object was expected")
    procs = procfile(proc) if proc else {}
    if proc:
        pl["source"] = "app.json + Procfile" if app_json else "Procfile"
    if "web" in procs:
        pl["start"] = procs["web"]
        pl["mapped"].append(f"web: {procs['web']}")
    if "release" in procs:
        pl["release"] = procs["release"]
        pl["mapped"].append(f"release: {procs['release']}")
    for k, v in procs.items():
        if k not in ("web", "release"):
            pl["workers"][job_name(k).replace("-", "_")] = v
            pl["mapped"].append(f"{k} -> worker service: {v}")
    for k, v in (d.get("env") or {}).items():
        if isinstance(v, dict):
            secret = v.get("generator") == "secret" or (v.get("required") and "value" not in v)
            _env(pl, k, None if secret else v.get("value"), "app.json env")
        else:
            _env(pl, k, v, "app.json env")
    for a in d.get("addons") or []:
        plan_ = a.get("plan") if isinstance(a, dict) else str(a)
        base = str(plan_ or "").split(":")[0]
        for addon, kind, var in DB_ADDONS:
            if base == addon:
                as_ = (a.get("as") + "_URL") if isinstance(a, dict) and a.get("as") else var
                _db(pl, kind, as_, base.split("-")[-1], f"addon {plan_}")
                break
        else:
            pl["unsupported"].append(f"addon {plan_}: no equivalent here; run it as a service or keep the provider")
    form = d.get("formation") or {}
    web = form.get("web") if isinstance(form, dict) else None
    if isinstance(web, dict):
        if web.get("quantity"):
            _replicas(pl, web["quantity"], "formation.web.quantity")
        size = str(web.get("size") or "").lower()
        if size in PLAN_MEMORY:
            pl["memory"] = PLAN_MEMORY[size]
            pl["mapped"].append(f"dyno {size} -> memory {pl['memory']}")
    if d.get("buildpacks"):
        pl["changed"].append("buildpacks: built with this platform's recipe for the stack instead (or your Dockerfile)")
    for c in d.get("cron") or []:               # Dokku's app.json cron
        if isinstance(c, dict) and c.get("command") and c.get("schedule"):
            n = job_name(str(c["command"]).split()[-1] if c["command"] else "cron")
            while n in pl["jobs"]:
                n = job_name(n + "-x")
            pl["jobs"][n] = {"schedule": str(c["schedule"]), "command": str(c["command"])}
            pl["mapped"].append(f"cron {c['schedule']}: {c['command']}")
    hc = (d.get("healthchecks") or {}).get("web") if isinstance(d.get("healthchecks"), dict) else None
    for c in hc or []:
        if isinstance(c, dict) and c.get("path"):
            _health(pl, c["path"], "healthchecks.web")
            break
    scripts = d.get("scripts") or {}
    if scripts.get("postdeploy"):
        pl["unsupported"].append(f"scripts.postdeploy ({scripts['postdeploy']}): a one-time setup; run it once with "
                                 "pctl jobs or by hand after the first deploy")
    if d.get("stack"):
        pl["unsupported"].append(f"stack {d['stack']}: images come from the recipe or your Dockerfile")
    if not pl["start"] and not pl["workers"] and not d:
        raise MigrateError("Procfile: no process types")
    return _rest(pl, d)


# -------------------------------------------------------------------------------------------------- Kamal
def from_kamal(text: str) -> dict:
    if "<%" in text:
        erb = True
        text = re.sub(r"<%=?.*?(?:%>|$)", lambda m: "ERB" if m[0].endswith("%>") else m[0], text, flags=re.M)
    else:
        erb = False
    try:
        d = _noted(yamlsub.loads(text))
    except yamlsub.YamlError as e:
        raise MigrateError(f"config/deploy.yml: {e}") from None
    if not isinstance(d, dict):
        raise MigrateError("config/deploy.yml: a Kamal configuration was expected")
    pl = _plan("kamal", "Kamal", "config/deploy.yml")
    if erb:
        pl["unsupported"].append("ERB (<%= ... %>): not evaluated; those values are left out")
    servers = d.get("servers")
    if isinstance(servers, dict):
        for role, conf in servers.items():
            hosts = conf if isinstance(conf, list) else (conf or {}).get("hosts", []) if isinstance(conf, dict) else []
            if role == "web":
                if len(hosts) > 1:
                    _replicas(pl, len(hosts), f"servers.web ({len(hosts)} hosts)")
                if isinstance(conf, dict) and conf.get("cmd"):
                    pl["start"] = str(conf["cmd"])
                    pl["mapped"].append(f"web cmd: {conf['cmd']}")
                continue
            cmd = conf.get("cmd") if isinstance(conf, dict) else None
            if cmd:
                pl["workers"][job_name(role).replace("-", "_")] = str(cmd)
                pl["mapped"].append(f"role {role} -> worker service: {cmd}")
            else:
                pl["unsupported"].append(f"role {role}: no cmd; give it one to run it as a worker")
    elif isinstance(servers, list) and len(servers) > 1:
        _replicas(pl, len(servers), f"servers ({len(servers)} hosts)")
    proxy = d.get("proxy") or {}
    if isinstance(proxy, dict):
        for h in ([proxy.get("host")] if proxy.get("host") else []) + list(proxy.get("hosts") or []):
            if _host(h):
                pl["hosts"].append(_host(h))
        if pl["hosts"]:
            pl["mapped"].append(f"hosts {', '.join(pl['hosts'])} (TLS here as well)")
        if proxy.get("app_port"):
            _port(pl, proxy["app_port"], "proxy.app_port")
        hc = proxy.get("healthcheck") or {}
        if isinstance(hc, dict) and hc.get("path"):
            _health(pl, hc["path"], "proxy.healthcheck.path")
    if not pl["port"]:
        pl["changed"].append("no proxy.app_port (Kamal's default is 80): the port comes from the app here; apps built "
                             "from a recipe listen on $PORT, 1024 or higher")
    env = d.get("env") or {}
    if isinstance(env, dict):
        clear = env.get("clear") if ("clear" in env or "secret" in env) else env
        for k, v in (clear or {}).items() if isinstance(clear, dict) else []:
            _env(pl, k, v if v != "ERB" else None, "env.clear")
        for k in env.get("secret") or []:
            _env(pl, str(k).split(":")[0], None, "env.secret")
        if env.get("tags"):
            pl["unsupported"].append("env.tags: per-host variables; set them per environment here")
    for v in d.get("volumes") or []:
        src, _, dst = str(v).partition(":")
        if src.startswith("/") or src.startswith("."):
            pl["unsupported"].append(f"volume {v}: a host path; here volumes are named and backed up (it becomes one)")
            src = Path(src).name or "data"
        if dst:
            pl["volumes"].append({"name": re.sub(r"[^a-z0-9_-]", "_", src.lower())[:31] or "data", "path": dst.split(":")[0]})
            pl["mapped"].append(f"volume {src} at {dst.split(':')[0]}")
    b = d.get("builder") or {}
    if isinstance(b, dict):
        if b.get("dockerfile"):
            pl["dockerfile"] = str(b["dockerfile"]).lstrip("./")
        if b.get("context") and str(b["context"]) not in (".", "./"):
            pl["context"] = str(b["context"]).strip("./") or None
        if b.get("remote") or b.get("arch") not in (None, machine.ARCH, [machine.ARCH]):
            pl["unsupported"].append("builder.remote / arch: builds run on this server")
    for name_, acc in (d.get("accessories") or {}).items():
        img = str((acc or {}).get("image") or "").split("/")[-1].split(":")[0]
        kind = next((k for prefix, k in DB_IMAGES if img.startswith(prefix)), None)
        if kind:
            _db(pl, kind, "REDIS_URL" if kind == "valkey" else "DATABASE_URL", str(name_), f"accessory {name_}")
        else:
            pl["unsupported"].append(f"accessory {name_} ({img or 'unknown image'}): import it with Launch > Compose file")
    pl["release_note"] = "Kamal hooks (.kamal/hooks/pre-deploy): if one migrates, put the command in [release]"
    return _rest(pl, d)


# ------------------------------------------------------------------------------------------------ Railway
def from_railway(text: str, name: str) -> dict:
    if name.endswith(".toml"):
        import tomllib
        try:
            d = _noted(tomllib.loads(text))
        except tomllib.TOMLDecodeError as e:
            raise MigrateError(f"{name}: {e}") from None
    else:
        try:
            d = _noted(json.loads(text))
        except ValueError as e:
            raise MigrateError(f"{name}: {e}") from None
    pl = _plan("railway", "Railway", name)
    b, dep = d.get("build") or {}, d.get("deploy") or {}
    if b.get("buildCommand"):
        pl["build_command"] = str(b["buildCommand"])
        pl["mapped"].append(f"buildCommand: {b['buildCommand']}")
    if b.get("dockerfilePath"):
        pl["dockerfile"] = str(b["dockerfilePath"]).lstrip("./")
    if str(b.get("builder") or "").upper() in ("NIXPACKS", "RAILPACK", "HEROKU", "PAKETO"):
        pl["changed"].append(f"builder {b['builder']}: built with this platform's recipe for the stack instead")
    if dep.get("startCommand"):
        pl["start"] = str(dep["startCommand"])
        pl["mapped"].append(f"startCommand: {dep['startCommand']}")
    pre = dep.get("preDeployCommand")
    if pre:
        pl["release"] = " && ".join(pre) if isinstance(pre, list) else str(pre)
        pl["mapped"].append(f"preDeployCommand: {pl['release']}")
    _health(pl, dep.get("healthcheckPath"), "healthcheckPath")
    if dep.get("numReplicas"):
        _replicas(pl, dep["numReplicas"], "numReplicas")
    if dep.get("cronSchedule"):
        pl["jobs"]["main"] = {"schedule": str(dep["cronSchedule"]), "command": pl["start"] or ""}
        pl["changed"].append("cronSchedule: the whole service is a cron run; here it is a scheduled job of the app")
    if dep.get("multiRegionConfig") or dep.get("region"):
        pl["unsupported"].append("region, multiRegionConfig: the app runs on this server")
    if dep.get("sleepApplication"):
        pl["unsupported"].append("sleepApplication: the app keeps running")
    pl["secrets_note"] = "Railway variables are not in this file: copy their names and values from the dashboard"
    return _rest(pl, d)


# ------------------------------------------------------------------------------------------------ Netlify
def from_netlify(text: str) -> dict:
    import tomllib
    try:
        d = _noted(tomllib.loads(text))
    except tomllib.TOMLDecodeError as e:
        raise MigrateError(f"netlify.toml: {e}") from None
    pl = _plan("netlify", "Netlify", "netlify.toml")
    b = d.get("build") or {}
    if b.get("command"):
        pl["build_command"] = str(b["command"])
        pl["mapped"].append(f"build command: {b['command']}")
    if b.get("publish"):
        pl["output"] = str(b["publish"]).strip("/") or None
        pl["mapped"].append(f"publish directory {b['publish']} (a static site, served by Caddy)")
    if b.get("base"):
        pl["context"] = str(b["base"]).strip("/") or None
    for k, v in (b.get("environment") or {}).items():
        _env(pl, k, v, "build.environment")
    if d.get("redirects"):
        pl["unsupported"].append(f"{len(d['redirects'])} [[redirects]]: write them into the app (the static recipe "
                                 "serves index.html for unknown paths)")
    if d.get("headers"):
        pl["unsupported"].append("[[headers]]: set them in the app")
    if d.get("functions") or b.get("functions") or d.get("edge_functions"):
        pl["unsupported"].append("functions / edge functions: run that code as a server (an app of its own)")
    if d.get("plugins"):
        pl["unsupported"].append("build plugins: not run here")
    return _rest(pl, d)


# ------------------------------------------------------------------------------------------------- detect
def found(root: Path) -> list[str]:
    return [rel for rel, _, _ in SOURCES if (root / rel).is_file() and not (root / rel).is_symlink()]


def read_dir(root: Path, prefer: str | None = None) -> dict | None:
    """The plan for the first deploy file found (or the one named by `prefer`, a kind), None when there is none."""
    have = found(root)
    order = [s for s in SOURCES if s[0] in have]
    if prefer:
        order = [s for s in order if s[1] == prefer]
        if not order:
            raise MigrateError(f"no {prefer} deploy file in the repository")
    if not order:
        return None
    rel, kind, _ = order[0]
    try:
        pl = _plan_of(root, rel, kind)
    except (AttributeError, TypeError, ValueError, KeyError, IndexError) as e:      # `build = "x"` where a table belongs
        raise MigrateError(f"{rel}: not the form its platform documents ({type(e).__name__}: {str(e)[:120]})") from None
    pl["also_found"] = [r for r in have if r != rel and not (kind == "heroku" and r in ("app.json", "Procfile"))]
    return pl


def _plan_of(root: Path, rel: str, kind: str) -> dict:
    if kind == "fly":
        pl = from_fly(_read(root, rel))
    elif kind == "render":
        pl = from_render(_read(root, rel), rel)
    elif kind == "kamal":
        pl = from_kamal(_read(root, rel))
    elif kind == "railway":
        pl = from_railway(_read(root, rel), rel)
    elif kind == "netlify":
        pl = from_netlify(_read(root, rel))
    else:
        pl = from_heroku(_read(root, "app.json"), _read(root, "Procfile"))
    return pl


# ------------------------------------------------------------------------------------ into the proposal
def _toml_str(v: str) -> str:
    return json.dumps(str(v), ensure_ascii=False)


def _toml_list(xs) -> str:
    return "[" + ", ".join(_toml_str(x) for x in xs) + "]"


def decorate(files: dict, pl: dict, name: str, build_here: bool, services: dict | None = None) -> tuple[dict, list[dict]]:
    """Merge a plan into onboarding's proposed compose.yaml and paas.toml. Returns (files, risk items)."""
    services = services or {}
    risks = []
    cpath, ppath = f"apps/{name}/compose.yaml", f"apps/{name}/paas.toml"
    compose, paas = files[cpath], files[ppath]
    lines = compose.rstrip("\n").split("\n")
    web_start = lines.index("  web:")
    web_block = []
    for ln in lines[web_start + 1:]:
        if ln.startswith("    ") or not ln.strip():
            web_block.append(ln)
        else:
            break
    head = [ln for ln in web_block if ln.split(":")[0].strip() in ("image", "user", "read_only", "tmpfs")]
    env_block, in_env = [], False
    for ln in web_block:
        if ln == "    environment:":
            in_env = True
            env_block.append(ln)
            continue
        if in_env and ln.startswith("      "):
            env_block.append(ln)
        elif in_env:
            in_env = False
    vol_lines = [f"      - {v['name']}:{v['path']}" for v in pl["volumes"]]
    if vol_lines:
        lines[web_start + 1 + len(web_block):web_start + 1 + len(web_block)] = ["    volumes:", *vol_lines]
    for wname, cmd in pl["workers"].items():
        a = argv(cmd)
        if not a or wname == "web":
            continue
        lines += [f"  {wname}:", *head, *env_block, f"    command: {json.dumps(a)}", "    healthcheck:",
                  "      disable: true", *(["    volumes:", *vol_lines] if vol_lines else []),
                  "    stop_grace_period: 15s"]
    if pl["volumes"]:
        lines += ["volumes:", *[f"  {v['name']}: {{}}" for v in pl["volumes"]]]
    compose = "\n".join(lines) + "\n"
    extra = []
    if pl["volumes"]:
        paas = re.sub(r"(?m)^\[defaults\]\n", "[defaults]\nstrategy = \"recreate\"   # data in a volume: one copy at a time\n", paas, count=1)
        extra += ["[backup]", f"volumes = {_toml_list(v['name'] for v in pl['volumes'])}", ""]
        risks.append({"level": "medium", "text": "the app keeps data in a volume, which starts empty here: copy the data "
                      "over before switching DNS (volumes are in the nightly backups)"})
    elif pl["strategy"] in ("canary", "recreate"):
        paas = re.sub(r"(?m)^\[defaults\]\n", f"[defaults]\nstrategy = \"{pl['strategy']}\"\n", paas, count=1)
    if pl.get("replicas"):
        paas = re.sub(r"(?m)^\[defaults\]\n", f"[defaults]\nreplicas = {pl['replicas']}\n", paas, count=1)
    if pl["release"]:
        a = argv(pl["release"])
        extra += ["[release]   # runs once per new release, before it starts (docs/jobs.md)", f"command = {json.dumps(a)}", ""]
    for jname, j in pl["jobs"].items():
        a = argv(j["command"])
        if a:
            extra += [f"[jobs.{jname}]", f"schedule = {_toml_str(j['schedule'])}", f"command = {json.dumps(a)}", ""]
    for db in pl["databases"]:
        svc = next((n for n, k in services.items() if k == db["kind"]), None)
        if svc:
            extra += [f"[bindings.{db['var']}]", f'service = "{svc}"', f'kind = "{db["kind"]}"', 'inject = "env"',
                      *(['scheme = "postgresql"'] if db["kind"] == "postgres" else []), ""]
        else:
            risks.append({"level": "high", "text": f"{db['var']} needs a {db['kind']} service on this server: create it "
                          f"first (`pctl service create {db['kind']} {db['name']}`), then launch again; its data comes "
                          f"over with pctl service import or a dump"})
    if build_here and "[autodeploy]" in paas:
        ad = []
        if pl["workers"]:
            ad.append(f"also = {_toml_list(w for w in pl['workers'] if w != 'web')}   # workers run the same image")
        rec = {k: pl[k] for k in ("start", "build_command", "output") if pl.get(k)}
        if ad:
            paas = paas.replace("build = \"server\"\n", "build = \"server\"\n" + "\n".join(ad) + "\n", 1)
        if rec and "dockerfile = " not in paas:
            extra += ["[autodeploy.recipe]   # from " + pl["source"],
                      *[f"{k} = {_toml_str(v)}" for k, v in rec.items()], ""]
    elif pl["workers"]:
        risks.append({"level": "medium", "text": "workers run the same image as web: CI must pin the digest in each "
                      "service (or build on this server, where `also` does it)"})
    if extra:
        paas = paas.rstrip("\n") + "\n\n" + "\n".join(extra)
    if pl["secrets"]:
        risks.append({"level": "info", "text": f"secrets from {pl['label']} to set here: {', '.join(pl['secrets'][:8])}"
                      + (" ..." if len(pl["secrets"]) > 8 else "")})
    if pl.get("secrets_note"):
        risks.append({"level": "info", "text": pl["secrets_note"]})
    for u in pl["unsupported"]:
        risks.append({"level": "low", "text": f"not carried over: {u}"})
    for c in pl["changed"]:
        risks.append({"level": "info", "text": f"changed: {c}"})
    return {**files, cpath: compose, ppath: paas}, risks


def human(pl: dict) -> str:
    out = [f"from {pl['label']} ({pl['source']})"]
    out += [f"  mapped:      {m}" for m in pl["mapped"]]
    out += [f"  changed:     {c}" for c in pl["changed"]]
    if pl["env"]:
        out.append(f"  variables:   {', '.join(pl['env'])}")
    out += [f"  left out:    {u}" for u in pl["unsupported"]]
    if pl["secrets"]:
        out.append(f"  secrets:     {', '.join(pl['secrets'])} (names only: set the values here)")
    for k in ("secrets_note", "release_note"):
        if pl.get(k):
            out.append(f"  note:        {pl[k]}")
    if pl.get("also_found"):
        out.append(f"  also found:  {', '.join(pl['also_found'])} (pass --from to use another)")
    return "\n".join(out)
