"""Import an app that comes with a Docker Compose file (Bridge > Launch > Compose file, `pctl import`).

The file is untrusted input. Docker Compose itself reads it, as 'nobody' with no network (pctl.sandboxed), with every
${VARIABLE} replaced by a marker, so the result shows exactly where each variable lands. From that the import builds
an app this platform runs like any other: one compose.yaml under its policy and one paas.toml.

What changes, and is shown before anything is written:
  * each image is copied into this server's registry and pinned by digest (images.copy); `build:` is not imported;
  * services run as a numeric non-root user (the image's own, else one of their own), with no capabilities;
  * published ports go: the proxy routes https://<host> to one service and port, everything else stays inside the app;
  * folders from the project become named volumes (they start empty); single files and the Docker socket refuse;
  * variables that hold secrets become encrypted secrets, given to the services as the same environment variables
    (paas.toml secrets_env); plain ones are written into compose.yaml;
  * apps with data in volumes deploy one copy at a time (strategy = "recreate") and start private.
"""
from __future__ import annotations

import json
import re
import secrets as _secrets
import tempfile
from pathlib import Path
from words import plural, size_text
import safefs

LIMIT = 64 * 1024
MARK = "__paasvar_{}__"
MARK_RE = re.compile(r"__paasvar_([A-Za-z_][A-Za-z0-9_]{0,63})__")
VAR_RE = re.compile(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]{0,63})(?:(:?[-?+=])([^}]*))?\}|([A-Za-z_][A-Za-z0-9_]{0,63}))")
SECRET_KEY_RE = re.compile(r"^[A-Z_][A-Z0-9_]{0,63}\Z")
ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}\Z")
VOL_RE = re.compile(r"^[a-z][a-z0-9_-]{0,30}\Z")
FILE_EXT = re.compile(r"\.(conf|cfg|cnf|ini|json|ya?ml|toml|js|mjs|ts|php|py|rb|sh|xml|env|txt|pem|crt|key|lua|sql|html?|properties)\Z", re.I)
WEB_PORTS = (80, 8080, 3000, 8000, 5000, 2368, 8888, 9000, 4000, 8081, 3001, 443, 8443)
# kept as they are (the platform's policy checks them again)
KEEP = {"image", "user", "environment", "command", "entrypoint", "working_dir", "healthcheck", "volumes", "tmpfs",
        "depends_on", "init", "stop_grace_period", "stop_signal", "tty", "stdin_open"}
# the platform does these itself, or they have no meaning here: dropped, named in the notes
HANDLED = {"restart": "restarts", "container_name": "container names", "logging": "logs (journald)", "ports": None,
           "expose": None, "networks": None, "deploy": "limits (memory and CPUs from paas.toml)",
           "mem_limit": "limits", "memswap_limit": "limits", "mem_reservation": "limits", "cpus": "limits",
           "cpu_shares": "limits", "cpu_quota": "limits", "cpuset": "limits", "pids_limit": "limits", "labels": "labels",
           "pull_policy": "pulls (images come from this server's registry)", "platform": "the platform (linux/amd64)",
           "hostname": "host names", "domainname": "host names", "dns": "DNS", "dns_search": "DNS", "extra_hosts": "host entries",
           "profiles": "profiles", "scale": "scaling", "oom_score_adj": "memory pressure", "shm_size": "shared memory",
           "ulimits": "limits", "read_only": "the root filesystem (paas.toml read_only)", "annotations": "labels",
           "build": None, "env_file": None, "secrets": None, "configs": None, "attach": None, "develop": None,
           "post_start": None, "pre_stop": None, "stop_grace_period": None, "healthcheck": None}
# never given to an app on this platform
REFUSED = {"privileged": "full access to this server", "cap_add": "extra kernel capabilities",
           "network_mode": "another network stack", "pid": "the host's processes", "ipc": "the host's shared memory",
           "devices": "host devices", "device_cgroup_rules": "host devices", "userns_mode": "the host user namespace",
           "security_opt": "a weaker security profile", "sysctls": "kernel settings", "volumes_from": "another container's files",
           "cgroup": "the host's cgroup", "cgroup_parent": "another cgroup", "runtime": "another container runtime",
           "group_add": "extra groups", "uts": "the host's name", "links": "legacy links", "external_links": "legacy links",
           "gpus": "GPUs", "isolation": "another isolation", "storage_opt": "storage options", "mac_address": "a fixed MAC"}


class ImportError_(Exception):
    pass


# ------------------------------------------------------------------------------------------ reading the file
def variables(text: str) -> dict:
    """Every ${VAR} of the file: its default (${VAR:-x}) and whether the file requires it (${VAR:?msg})."""
    out: dict[str, dict] = {}
    for m in VAR_RE.finditer(text.replace("$$", "")):
        name = m.group(1) or m.group(4)
        v = out.setdefault(name, {"default": None, "required": False})
        if m.group(2) in (":-", "-", ":=", "="):
            v["default"] = v["default"] if v["default"] is not None else m.group(3)
        elif m.group(2) in (":?", "?"):
            v["required"] = True
    return out


def parse(pctl, text: str) -> tuple[dict, dict]:
    """(the Compose model as JSON with a marker where each variable lands, the variables). Docker Compose reads it."""
    if not isinstance(text, str) or not text.strip():
        raise ImportError_("the Compose file is empty")
    if len(text.encode()) > LIMIT:
        raise ImportError_(f"the Compose file is larger than {LIMIT // 1024} KB")
    if re.search(r"^\s*(include|extends)\s*:", text, re.M):
        raise ImportError_("the file uses include or extends, which need other files: paste one self-contained Compose file")
    vars_ = variables(text)
    with tempfile.TemporaryDirectory(prefix="paas-import-") as d:
        (Path(d) / "compose.yaml").write_text(text)
        try:
            out = pctl.sandboxed(["docker", "compose", "-p", "paasimport", "-f", "compose.yaml", "config", "--format", "json",
                                  "--no-env-resolution"], Path(d), extra_env={k: MARK.format(k) for k in vars_})
        except pctl.PctlError as e:
            raise ImportError_("Docker Compose cannot read this file: " + _compose_error(str(e))) from e
    try:
        data = json.loads(out)
    except ValueError as e:
        raise ImportError_("Docker Compose gave no model for this file") from e
    if not isinstance(data, dict) or not isinstance(data.get("services"), dict) or not data["services"]:
        raise ImportError_("the file defines no services")
    return data, vars_


def _compose_error(text: str) -> str:
    lines = [l for l in text.splitlines() if l.strip() and "level=warning" not in l]
    return (lines[-1] if lines else text)[:300]


# ------------------------------------------------------------------------------------------ helpers
def service_name(name: str, taken: set) -> str:
    # "my-db" becomes "mydb", not "my_db": other services reach it by this name, and some clients refuse '_' in host names
    base = re.sub(r"[^a-z0-9_]", "", name.lower()).strip("_") or "svc"
    if not base[0].isalpha():
        base = "s_" + base
    base = base[:28]
    out, i = base, 2
    while out in taken:
        out, i = f"{base[:26]}_{i}", i + 1
    taken.add(out)
    return out


def volume_name(name: str, taken: set) -> str:
    base = re.sub(r"[^a-z0-9_-]", "_", name.lower()).strip("_-") or "data"
    if not base[0].isalpha():
        base = "v_" + base
    base = base[:28]
    out, i = base, 2
    while out in taken:
        out, i = f"{base[:26]}_{i}", i + 1
    taken.add(out)
    return out


def secret_key(name: str) -> str:
    k = re.sub(r"[^A-Z0-9_]", "_", name.upper())[:64]
    return k if SECRET_KEY_RE.match(k) else ("S_" + k)[:64]


MORE_SECRET_RE = re.compile(r"(PASS|PWD|_PW)$|PASS_|_PASS|SALT|SIGNING|ENCRYPT|AUTH_KEY|ACCESS_KEY|LICENSE_KEY", re.I)


def is_secret(name: str) -> bool:
    import onboarding
    return bool(onboarding.SECRET_RE.search(name) or MORE_SECRET_RE.search(name)) and not onboarding.NOT_SECRET_RE.search(name)


def _seconds(v) -> float | None:
    if v in (None, ""):
        return None
    if isinstance(v, (int, float)):
        return float(v) / 1e9 if v > 10000 else float(v)       # compose JSON gives nanoseconds for some versions
    total, found = 0.0, False
    for num, unit in re.findall(r"([0-9.]+)(h|ms|m|s|us|ns)", str(v)):
        total += float(num) * {"h": 3600, "m": 60, "s": 1, "ms": .001, "us": 1e-6, "ns": 1e-9}[unit]
        found = True
    return total if found else None


def _yaml(value, indent: int = 0) -> list[str]:
    """Block-style YAML for the generated compose.yaml; every scalar is a JSON string or number (valid YAML)."""
    pad = "  " * indent
    out = []
    if isinstance(value, dict):
        for k, v in value.items():
            key = k if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]*", k) else json.dumps(k)
            if isinstance(v, (dict, list)) and v:
                out.append(f"{pad}{key}:")
                out += _yaml(v, indent + 1)
            else:
                out.append(f"{pad}{key}: {_scalar(v)}")
    elif isinstance(value, list):
        for v in value:
            if isinstance(v, dict) and v:
                first, *rest = _yaml(v, indent + 1)
                out.append(f"{pad}- {first.strip()}")
                out += rest
            else:
                out.append(f"{pad}- {_scalar(v)}")
    return out


def _scalar(v) -> str:
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return json.dumps(v)
    if isinstance(v, (dict, list)):
        return "{}" if isinstance(v, dict) else "[]"
    return json.dumps(str(v))


# ------------------------------------------------------------------------------------------ the plan
def plan(pctl, ctx, data: dict, vars_: dict, opts: dict, images: dict | None = None) -> dict:
    """What the import makes of a parsed file: services, findings, variables, and the two files. Writes nothing.

    opts: name, environments, hosts {env: [..]}, route, port, health_path, memory, values {VAR: value},
          kinds {VAR: "secret"|"config"}, private (default true).
    images: {service: images.resolve(...) result, plus "local" and "user" once copied} when known."""
    import images as img
    images = images or {}
    name = str(opts.get("name") or "").strip()
    if not pctl.NAME_RE.match(name):
        raise ImportError_("app name: lowercase letters, digits and '-', starting with a letter (max 31)")
    findings: list[dict] = []

    def note(level, text, service=None):
        findings.append({"level": level, "service": service, "text": text})

    src = data["services"]
    taken: set = set()
    rename = {old: service_name(old, taken) for old in src}
    for old, new in rename.items():
        if old != new:
            note("info", f"service {old!r} is called {new!r} here (service names are letters and digits); "
                         f"other services that reached it as {old!r} now reach {new!r}", new)

    # variables: secret or plain, and their values
    values = {k: v for k, v in (opts.get("values") or {}).items() if isinstance(v, str)}
    kinds = opts.get("kinds") or {}
    var_rows = {}
    for vname, v in sorted(vars_.items()):
        kind = kinds.get(vname) if kinds.get(vname) in ("secret", "config") else ("secret" if is_secret(vname) else "config")
        val = values.get(vname)
        if val is None and kind == "config":
            val = v["default"]
        var_rows[vname] = {"name": vname, "kind": kind, "default": v["default"], "required": v["required"],
                           "value": val if kind == "config" else None, "set": val not in (None, ""), "used_by": []}

    # a variable that lands in a secret-looking setting (POSTGRES_PASSWORD: ${PGPASS}) is a secret everywhere,
    # unless the owner said it is plain: otherwise it would be written into compose.yaml elsewhere
    for s_ in src.values():
        for k, raw in (s_.get("environment") or {}).items():
            if raw is not None and is_secret(k):
                for u_ in MARK_RE.findall(str(raw)):
                    if u_ in var_rows and kinds.get(u_) != "config" and var_rows[u_]["kind"] != "secret":
                        var_rows[u_].update(kind="secret", value=None, set=bool(values.get(u_)))

    def fill(text: str) -> str:
        return MARK_RE.sub(lambda m: (values.get(m.group(1)) if values.get(m.group(1)) is not None
                                      else (var_rows.get(m.group(1)) or {}).get("value") or "").replace("$", "$$"), text)

    # the service that answers the web, and its port
    def ports(s):
        return [int(p["target"]) for p in s.get("ports") or [] if isinstance(p, dict) and str(p.get("target", "")).isdigit()]

    def exposed(s):
        return [int(str(p).split("/")[0]) for p in s.get("expose") or [] if str(p).split("/")[0].isdigit()]
    route_old = next((o for o, n in rename.items() if opts.get("route") in (o, n)), None)
    if not route_old:
        scored = sorted(src, key=lambda o: (not ports(src[o]), not any(p in WEB_PORTS for p in ports(src[o]) + exposed(src[o])),
                                            not exposed(src[o]), list(src).index(o)))
        route_old = scored[0]
    rs = src[route_old]
    cand = ports(rs) + exposed(rs) + [int(p.split("/")[0]) for p in (images.get(rename[route_old], {}).get("config") or {}).get("ports", [])
                                      if p.split("/")[0].isdigit()]
    port = int(opts.get("port") or next((p for p in cand if p in WEB_PORTS), cand[0] if cand else 0))
    if not 1 <= port <= 65535:
        note("block", f"which port of {rename[route_old]!r} serves the web? It publishes none: choose one")
        port = 8080
    route = rename[route_old]

    # environment variables delivered as secrets: ENV_NAME -> SECRET_KEY, and each secret's value template
    secrets_env: dict[str, str] = {}
    secret_values: dict[str, str] = {}
    secret_rows: dict[str, dict] = {}
    receivers: list[str] = []
    services: dict[str, dict] = {}
    volumes: dict[str, dict] = {}
    vtaken: set = set()
    vmap = {}
    for vol in data.get("volumes") or {}:
        vmap[vol] = volume_name(vol, vtaken)
    summary = []
    handled_all: set = set()
    for old, s in src.items():
        new = rename[old]
        out: dict = {}
        refused = sorted(k for k in s if k in REFUSED and s[k] not in (None, False, [], {}, ""))
        for k in refused:
            if k == "network_mode" and str(s[k]).startswith("service:"):
                note("block", f"shares the network of {s[k][8:]!r} (network_mode): not supported; let them talk over the app network", new)
            else:
                note("block", f"{k}: needs {REFUSED[k]}, which no app gets here", new)
        handled_all.update(HANDLED[k] for k in s if k in HANDLED and HANDLED[k] and s[k] not in (None, [], {}, ""))
        unknown = sorted(k for k in s if k not in KEEP and k not in HANDLED and k not in REFUSED and not k.startswith("x-")
                         and s[k] not in (None, [], {}, ""))
        if unknown:
            note("warn", "not imported: " + ", ".join(unknown), new)
        if s.get("build") and not s.get("image"):
            note("block", "builds from source (build:) and names no image: put the app in a Git repository and launch it "
                          "from there, or name a published image", new)
        elif s.get("build"):
            note("info", f"has build: and image {s['image']}: the published image is imported", new)
        if s.get("env_file"):
            note("warn", "reads an env file (env_file): those values are not in the paste; add them as variables below", new)
        if s.get("secrets") or s.get("configs"):
            note("block", "uses Compose secrets or configs (files next to the Compose file): set those values as variables "
                          "in the file instead", new)
        ref = str(s.get("image") or "")
        try:
            parsed = img.parse_ref(ref) if ref else None
        except img.ImageError as e:
            parsed = None
            note("block", str(e), new)
        info = images.get(new) or {}
        out["image"] = info.get("local") or f"{img.REGISTRY}/import/{name}/{new}@{pctl.UNBUILT}"
        # the user: the file's, when it is a numeric non-root one; else the image's own (known once copied)
        u = str(s.get("user") or "")
        uid = u.split(":")[0]
        if uid.isdigit() and int(uid) != 0 and int(uid) not in pctl.RESERVED_UIDS:
            out["user"] = u if ":" in u else f"{u}:{u}"
            who = f"the file's user {u}"
        elif info.get("user"):
            out["user"], who = info["user"], info.get("user_why") or "its image's user"
        else:
            out["user"], who = "10001:10001", "decided when the image is copied (its own user when it has one)"
        if u and not (uid.isdigit() and int(uid) != 0):
            note("info", f"user {u!r} in the file: runs as {out['user']} here (numeric, non-root)", new)
        # environment: plain values stay, variables are filled in, secrets go to the secrets file
        env_out = {}
        for k, raw in (s.get("environment") or {}).items():
            if raw is None:                                        # `- NAME` with no value: taken from the shell
                if k not in var_rows:
                    kind = kinds.get(k) if kinds.get(k) in ("secret", "config") else ("secret" if is_secret(k) else "config")
                    var_rows[k] = {"name": k, "kind": kind, "default": None, "required": False,
                                   "value": values.get(k) if kind == "config" else None, "set": bool(values.get(k)), "used_by": []}
                v = MARK.format(k)
            else:
                v = str(raw)
            used = [u_ for u_ in MARK_RE.findall(v) if u_ in var_rows]
            for u_ in used:
                var_rows[u_]["used_by"].append(f"{new}.{k}")
            secret_used = [u_ for u_ in used if var_rows[u_]["kind"] == "secret"]
            if secret_used or (not used and is_secret(k) and v and not v.startswith("/")):
                if not ENV_NAME_RE.match(k):
                    note("block", f"environment {k!r} holds a secret but is not a valid variable name", new)
                    continue
                whole = len(used) == 1 and v == MARK.format(used[0])
                key = secret_key(used[0]) if whole else secret_key(k)
                template = v if used else v.replace("$$", "$")
                if key in secret_values and secret_values[key] != template:
                    key = secret_key(f"{new}_{k}")
                secret_values[key] = template
                if secrets_env.get(k, key) != key:
                    note("block", f"{k} gets two different secret values in two services: rename one", new)
                secrets_env[k] = key
                row = secret_rows.setdefault(key, {"key": key, "from": [], "vars": sorted(set(used)), "literal": not used})
                row["from"].append(f"{new}.{k}")
                if new not in receivers:
                    receivers.append(new)
                if not used:
                    note("warn", f"{k} is written in the file as plain text and looks like a secret: it is moved to "
                                 f"the encrypted secrets (change it after the import)", new)
                continue
            env_out[k] = fill(v)
        if env_out:
            out["environment"] = dict(sorted(env_out.items()))
        for key_ in ("command", "entrypoint"):
            if s.get(key_) not in (None, [], ""):
                val = s[key_]
                out[key_] = [fill(str(x)) for x in val] if isinstance(val, list) else fill(str(val))
        if s.get("working_dir"):
            out["working_dir"] = s["working_dir"]
        # storage
        mounts, tmpfs = [], []
        for m in s.get("volumes") or []:
            if not isinstance(m, dict):
                continue
            target, typ, source = str(m.get("target") or ""), m.get("type"), str(m.get("source") or "")
            if typ == "tmpfs":
                tmpfs.append(f"{target}:size=64m")
                continue
            if typ == "volume" and source:
                vol = vmap.setdefault(source, volume_name(source, vtaken))
                mounts.append({"type": "volume", "source": vol, "target": target, **({"read_only": True} if m.get("read_only") else {})})
                volumes[vol] = {}
                continue
            if typ == "volume":                                   # anonymous: kept across releases as a named volume
                vol = volume_name(f"{new}_{Path(target).name or 'data'}", vtaken)
                mounts.append({"type": "volume", "source": vol, "target": target})
                volumes[vol] = {}
                continue
            if source.endswith("docker.sock") or target.endswith("docker.sock"):
                note("block", "mounts the Docker socket: that is control of this whole server, never given to an app", new)
                continue
            if target in ("/etc/localtime", "/etc/timezone"):
                note("info", f"mounts the host's {target}: not imported; set TZ as a variable for a time zone", new)
                continue
            if FILE_EXT.search(target) or FILE_EXT.search(source):
                note("block", f"mounts the file {Path(source).name} at {target}: files next to the Compose file are not "
                              f"imported. Build them into an image, or set the values as variables", new)
                continue
            vol = volume_name(f"{new}_{Path(target).name or 'data'}", vtaken)
            mounts.append({"type": "volume", "source": vol, "target": target, **({"read_only": True} if m.get("read_only") else {})})
            volumes[vol] = {}
            note("warn", f"the folder {Path(source).name or source} mounted at {target} becomes the named volume {vol!r}; "
                         f"it starts empty (copy existing data in after the import)", new)
        covered = {m["target"] for m in mounts} | {t.split(":")[0] for t in tmpfs}
        for target in (info.get("config") or {}).get("volumes") or []:   # VOLUME in the image: kept across releases too
            if target not in covered and not any(target.startswith(c.rstrip("/") + "/") for c in covered):
                vol = volume_name(f"{new}_{Path(target).name or 'data'}", vtaken)
                mounts.append({"type": "volume", "source": vol, "target": target})
                volumes[vol] = {}
        if mounts:
            out["volumes"] = mounts
        if tmpfs:
            out["tmpfs"] = tmpfs
        # health
        hc = s.get("healthcheck") or {}
        if hc.get("test") and not hc.get("disable"):
            h = {"test": [fill(str(x)) for x in hc["test"]] if isinstance(hc["test"], list) else fill(str(hc["test"]))}
            for k_, lo, hi in (("interval", 5, 300), ("timeout", .5, 30), ("start_period", 0, 300), ("start_interval", .5, 10)):
                sec = _seconds(hc.get(k_))
                if sec is not None:
                    h[k_] = f"{max(lo, min(hi, sec)):g}s"
            if hc.get("retries"):
                h["retries"] = max(1, min(10, int(hc["retries"])))
            out["healthcheck"] = h
        elif new == route:
            ih = (info.get("config") or {}).get("healthcheck") or {}
            if ih.get("Test") and ih["Test"][0] in ("CMD", "CMD-SHELL"):
                out["healthcheck"] = {"test": [str(x).replace("$", "$$") for x in ih["Test"]], "interval": "30s", "timeout": "5s", "start_period": "60s",
                                      "start_interval": "2s", "retries": 3}
            else:
                test = probe_test(info.get("probe"), port)
                out["healthcheck"] = {"test": test or ["CMD-SHELL", generic_probe(port)], "interval": "30s", "timeout": "5s",
                                      "start_period": "60s", "start_interval": "2s", "retries": 3}
                if test is None and (info.get("probe") or {}).get("shell") is False:
                    note("block", "its image has no shell, curl or wget, so no health check can run inside it: add a "
                                  "healthcheck to the file that uses the app's own program (for example "
                                  '["CMD", "/app", "healthcheck"])', new)
                else:
                    note("warn", f"no health check in the file or the image: a generic one asks port {port}; replace it with "
                                 f"the app's own health URL when it has one", new)
        if s.get("depends_on"):
            dep = s["depends_on"]
            names = dep if isinstance(dep, list) else list(dep)
            conds = {} if isinstance(dep, list) else dep
            out["depends_on"] = {rename.get(d, d): {"condition": (conds.get(d) or {}).get("condition", "service_started")}
                                 for d in names if d in rename}
        for k_ in ("init", "stop_signal", "tty", "stdin_open"):
            if s.get(k_) not in (None, ""):
                out[k_] = s[k_]
        sg = _seconds(s.get("stop_grace_period"))
        if sg:
            out["stop_grace_period"] = f"{min(120, max(1, int(sg)))}s"
        services[new] = out
        published = [p for p in s.get("ports") or [] if isinstance(p, dict)]
        if published and new != route:
            note("info", ("published port " if len(published) == 1 else "published ports ") + ", ".join(str(p.get("target")) for p in published)
                 + ": reachable by the other services of this app only", new)
        elif published and new == route:
            note("info", f"serves the web: https://<host> goes to port {port} (the published host port is not used)", new)
        summary.append({"service": new, "was": old, "image": parsed["display"] if parsed else ref, "user": out["user"],
                        "user_why": who, "volumes": [f"{m['source']}:{m['target']}" for m in mounts],
                        "ports": ports(s) + exposed(s), "route": new == route, "local": info.get("local"),
                        "digest": info.get("digest"), "size": info.get("size")})
    # hostnames of renamed services, inside plain values of the others
    for old, new in rename.items():
        if old != new:
            pat = re.compile(rf"(?<![A-Za-z0-9_.-]){re.escape(old)}(?![A-Za-z0-9_-])")
            for svc in services.values():
                for k in list((svc.get("environment") or {})):
                    svc["environment"][k] = pat.sub(new, svc["environment"][k])
            for key in secret_values:
                secret_values[key] = pat.sub(new, secret_values[key])
    if handled_all:
        note("info", "the platform handles these itself: " + ", ".join(sorted(handled_all)))
    if len(services) > 12:
        note("block", "more than 12 services: split the app")

    # paas.toml
    envs = [e for e in (opts.get("environments") or ["production"]) if e in ("production", "staging")] or ["production"]
    domain = ctx.p.get("domain") or "example.com"
    hosts = {e: [h.strip().lower() for h in (opts.get("hosts") or {}).get(e, []) if h.strip()]
             or [f"{name}.{domain}" if e == "production" else f"{name}-{e}.{domain}"] for e in envs}
    for e, hs in hosts.items():
        for h_ in hs:
            if not pctl.HOST_RE.match(h_):
                raise ImportError_(f"{h_!r} is not a valid host name")
    mem = str(opts.get("memory") or suggested_memory(src))
    if not re.fullmatch(r"[0-9]{2,5}[mg]", mem):
        raise ImportError_("memory: a size like 512m or 1g")
    hp = str(opts.get("health_path") or "/")
    if not re.fullmatch(r"/[A-Za-z0-9/_.~-]{0,120}", hp):
        raise ImportError_("health path: a URL path like /health")
    stateful = bool(volumes)
    private = opts.get("private", True) is not False
    q = json.dumps
    paas = [f'name = "{name}"', f'route_service = "{route}"', f"port = {port}", f'health_path = "{hp}"',
            f"# imported from a Docker Compose file: {plural(len(services), 'service')}, images copied into this server's registry", "",
            "[defaults]", f'memory = "{mem}"   # for each service', "cpus = 1.0",
            *(['strategy = "recreate"   # data in volumes: one copy at a time'] if stateful else []),
            "read_only = false   # imported images may write outside their volumes; set true once you know they do not",
            "wait_timeout = 240", "drain_seconds = 5"]
    if secrets_env:
        paas += [f"secrets_for = {q(receivers)}",
                 "secrets_env = { " + ", ".join(f"{k if re.fullmatch(r'[A-Za-z0-9_-]+', k) else q(k)} = {q(v)}"
                                                for k, v in sorted(secrets_env.items())) + " }"]
    paas.append("")
    for e in envs:
        paas += [f"[env.{e}]", f"hosts = {q(hosts[e])}"]
        if secret_values:
            paas.append(f'secrets = "secrets.{e}.env.age"   # {", ".join(sorted(secret_values)[:6])}')
        if private:
            paas.append("private = true   # only browsers opened from Bridge reach it; delete this line to publish it")
        paas.append("")
    if volumes:
        paas += ["[backup]", f"volumes = {q(sorted(volumes))}", ""]
    compose = {"services": services}
    if volumes:
        compose["volumes"] = {v: {} for v in sorted(volumes)}
    compose_text = "\n".join([f"# {name}: imported from a Docker Compose file (edit freely; Git is the source of truth)",
                              *_yaml(compose)]) + "\n"
    files = {f"apps/{name}/compose.yaml": compose_text, f"apps/{name}/paas.toml": "\n".join(paas)}

    # secrets: values come from the variables (or the text of the file); an unset one is generated at import
    secret_list = []
    for key, template in sorted(secret_values.items()):
        unset = [v for v in MARK_RE.findall(template) if not values.get(v)]
        secret_list.append({"key": key, "env": sorted(k for k, s_ in secrets_env.items() if s_ == key),
                            "from": secret_rows[key]["from"], "vars": secret_rows[key]["vars"],
                            "generated": bool(unset), "unset": unset})
    for v in var_rows.values():
        if v["kind"] == "secret" and v["default"] and not v["set"] and v["used_by"]:
            note("info", f"{v['name']}: the file's default is not used for a secret; a new random value is generated")
        if v["kind"] == "config" and v["required"] and not v["set"]:
            note("block", f"the file requires {v['name']} (${{{v['name']}:?}}): give it a value")
        elif v["kind"] == "config" and not v["set"] and v["used_by"]:
            note("warn", f"{v['name']} has no value: it is empty in " + ", ".join(v["used_by"][:3]))
    return {"name": name, "route": route, "port": port, "health_path": hp, "memory": mem, "environments": envs, "hosts": hosts,
            "services": summary, "findings": findings, "variables": list(var_rows.values()), "secrets": secret_list,
            "files": files, "stateful": stateful, "private": private, "secrets_env": secrets_env,
            "blocked": any(f["level"] == "block" for f in findings), "_secret_templates": secret_values}


def probe_test(probe: dict | None, port: int) -> list | None:
    """A health check for an image without a shell (exec form, from what the copy found in its layers); None: use
    the generic shell probe (a shell is there, or nothing is known yet), or no probe can run at all."""
    if not probe or probe.get("shell"):
        return None
    url = f"http://127.0.0.1:{port}/"
    if probe.get("curl"):
        return ["CMD", probe["curl"], "-s", "-o", "/dev/null", url]
    if probe.get("wget"):
        return ["CMD", *probe["wget"].split(), "-q", "-O", "/dev/null", url]
    return None


def generic_probe(port: int) -> str:
    """A health probe that works with whatever the image has: curl, wget, nc, or bash."""
    url = f"http://127.0.0.1:{port}/"
    return (f"curl -s -o /dev/null {url} || wget -q -O /dev/null {url} || nc -z 127.0.0.1 {port} "
            f"|| bash -c '</dev/tcp/127.0.0.1/{port}'")


def suggested_memory(src: dict) -> str:
    """The largest limit the file gives one service, else 512m (each service gets this much here)."""
    best = 0
    for s in src.values():
        for v in (s.get("mem_limit"), ((s.get("deploy") or {}).get("resources") or {}).get("limits", {}).get("memory")):
            if v:
                try:
                    best = max(best, int(v) if str(v).isdigit() else _size(str(v)))
                except ValueError:
                    pass
    if not best:
        return "512m"
    mib = max(128, min(8192, -(-best // (1 << 20))))
    return f"{mib}m"


def _size(v: str) -> int:
    m = re.fullmatch(r"([0-9.]+)\s*([kmg]?)i?b?", v.strip().lower())
    if not m:
        raise ValueError(v)
    return int(float(m.group(1)) * {"": 1, "k": 1 << 10, "m": 1 << 20, "g": 1 << 30}[m.group(2)])


def secret_file_values(pl: dict, values: dict) -> dict:
    """The values that go into the encrypted secrets file: variables filled in, unset ones generated (once per variable)."""
    made: dict = {}
    out = {}
    for key, template in pl["_secret_templates"].items():
        def sub(m):
            v = m.group(1)
            if values.get(v):
                return values[v]
            made.setdefault(v, _secrets.token_urlsafe(24))
            return made[v]
        out[key] = MARK_RE.sub(sub, template)
        if any(c in out[key] for c in "'\n\r\0"):
            raise ImportError_(f"the value of {key} contains a quote or a line break, which cannot be delivered safely")
    return out


# ------------------------------------------------------------------------------------------ review, import
def propose(pctl, ctx, text: str, opts: dict, images: dict | None = None) -> dict:
    """The review: the plan, the platform's own validator on the two files, memory, and how it reaches production."""
    data, vars_ = parse(pctl, text)
    if not str(opts.get("name") or "").strip():
        opts = {**opts, "name": default_name(pctl, ctx, text, data)}
    pl = plan(pctl, ctx, data, vars_, opts, images)
    pl["validation"] = validate(pctl, ctx, pl)
    st = pctl.status(ctx)
    budget, committed = st["host"]["memory_budget"], st["host"]["committed_app_memory"]
    copies = 1 if pl["stateful"] else 2
    need = pctl.parse_size(pl["memory"]) * len(pl["services"]) * len(pl["environments"]) * copies
    pl["capacity"] = {"need": need, "free": budget - committed, "budget": budget, "fits": committed + need <= budget, "copies": copies}
    if not pl["capacity"]["fits"]:
        pl["findings"].append({"level": "block", "service": None, "text": f"needs {pctl.fmt_bytes(need)} of memory "
                               f"({size_text(pl['memory'])} for each of {plural(len(pl['services']), 'service')}) but only "
                               f"{pctl.fmt_bytes(max(0, budget - committed))} of the budget is free: lower memory, or raise the budget"})
        pl["blocked"] = True
    pl["mode"] = write_mode(pctl, ctx)
    return pl


def default_name(pctl, ctx, text: str, data: dict) -> str:
    """A name when none is given: the file's own `name:`, else the service that publishes a port, else the first;
    a free one (an existing app is never replaced)."""
    m = re.search(r"(?m)^name:\s*[\"']?([A-Za-z][A-Za-z0-9_.-]*)", text)
    svcs = list(data.get("services") or {})
    web = [n for n, s in (data.get("services") or {}).items() if s.get("ports")]
    raw = (m.group(1) if m else (web or svcs or ["app"])[0]).lower()
    base = re.sub(r"-+", "-", re.sub(r"[^a-z0-9-]", "-", raw)).strip("-").lstrip("0123456789-")[:27].rstrip("-") or "app"
    name, n = base, 2
    while (ctx.repo / "apps" / name).exists() and n < 100:
        name, n = f"{base}-{n}", n + 1
    return name


def public(pl: dict) -> dict:
    return {k: v for k, v in pl.items() if not k.startswith("_")}


def write_mode(pctl, ctx) -> str:
    go = pctl.gitops_status(ctx)
    if go["repo"]["kind"] == "remote":
        return "pull-request"
    if any(s.get("private_key_on_host") for s in go["signers"]) and ctx.p.get("onboarding_local_commit"):
        return "local-commit"
    return "manual"


def validate(pctl, ctx, pl: dict) -> dict:
    """The platform's validator on a scratch copy of the files (secrets files do not exist yet)."""
    valid = {"ok": True, "errors": []}
    with tempfile.TemporaryDirectory(prefix="paas-import-check-") as tmp:
        repo = Path(tmp)
        for rel, content in pl["files"].items():
            (repo / rel).parent.mkdir(parents=True, exist_ok=True)
            (repo / rel).write_text("\n".join(l for l in content.splitlines() if not l.startswith("secrets = ")) + "\n")
        try:
            for e in pl["environments"]:
                spec = pctl.build_spec(ctx, pl["name"], e, repo=repo)
                valid["errors"] += [f"{e}: {v}" for v in spec.get("violations", [])]
        except pctl.PctlError as ex:
            valid["errors"].append(str(ex))
        except Exception as ex:   # noqa: BLE001 - the validator must never take the review down
            valid["errors"].append(f"validator error: {type(ex).__name__}: {str(ex)[:160]}")
    valid["ok"] = not valid["errors"]
    return valid


def jobs_dir(ctx) -> Path:
    d = ctx.state / "imports"
    d.mkdir(parents=True, exist_ok=True, mode=safefs.shared_mode(d, 0o700, True, acl_of=d.parent, default=True))
    return d


def status(ctx, name: str) -> dict:
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,30}", name or ""):
        raise ImportError_("invalid app name")
    f = jobs_dir(ctx) / f"{name}.status.json"
    try:
        return safefs.load_json(f)
    except (OSError, ValueError):
        return {"app": name, "state": "none"}


def _status(ctx, name: str, **rec) -> dict:
    import time
    f = jobs_dir(ctx) / f"{name}.status.json"
    cur = {}
    try:                                   # the state tree: bounded, no FIFO, no link followed on write (R9-5)
        cur = safefs.load_json(f, 1 << 20)
        cur = cur if isinstance(cur, dict) else {}
    except (OSError, ValueError, RecursionError):
        pass
    cur.update(rec, app=name, t=time.time())
    safefs.replace_in_dir(f, json.dumps(cur))
    return cur


def apply(pctl, ctx, text: str, opts: dict, who: str, start=True) -> dict:
    """Start the import (local-commit mode): check everything again, encrypt the secrets for the state repository, save
    the job (root-only) and run `pctl import finish NAME` as its own unit: copy the images, pin them, commit, deploy."""
    import secrets as _s
    pl = propose(pctl, ctx, text, opts)
    if pl["mode"] != "local-commit":
        raise ImportError_("importing from Bridge needs this server's own state repository and signer (standalone setup); "
                           "elsewhere run `sudo pctl import compose FILE --name NAME --out DIR` and commit the files it writes")
    if pl["blocked"]:
        raise ImportError_("resolve these first: " + "; ".join(f["text"] for f in pl["findings"] if f["level"] == "block")[:600])
    if not pl["validation"]["ok"]:
        raise ImportError_("the platform's validator refuses the result: " + "; ".join(pl["validation"]["errors"][:3]))
    if pctl.gitops_status(ctx)["reconcile_paused"]:
        raise ImportError_("automatic reconcile is paused by the owner; resume it first (pctl automation resume reconcile)")
    cur = status(ctx, pl["name"])
    if cur.get("state") in ("fetching", "committing") and cur.get("unit"):
        raise ImportError_(f"an import of {pl['name']} is already running")
    if (ctx.repo / "apps" / pl["name"]).exists():
        raise ImportError_(f"an app named {pl['name']!r} already exists")
    values = secret_file_values(pl, opts.get("values") or {})
    for v in values.values():
        if len(v) >= 6:
            pctl._KNOWN_SECRETS.add(v)
    sealed = {}
    if values:
        import base64
        for e in pl["environments"]:
            ct = seal(pctl, ctx, pl["name"], e, values)
            if ct is None:
                raise ImportError_("the state repository has no keys/recipients.txt with age recipients")
            sealed[e] = base64.b64encode(ct).decode()
    job = {"text": text, "opts": {**{k: v for k, v in opts.items() if k != "values"}, "name": pl["name"]},
           "config_values": {k: v for k, v in (opts.get("values") or {}).items()
                             if any(r["name"] == k and r["kind"] == "config" for r in pl["variables"])},
           "sealed": sealed, "who": who, "generated": sorted({v for s_ in pl["secrets"] for v in s_["unset"]})}
    safefs.replace_in_dir(jobs_dir(ctx) / f"{pl['name']}.job.json", json.dumps(job))     # no link followed (R9-5)
    unit = f"paas-import-{pl['name']}-{_s.token_hex(3)}"
    rec = _status(ctx, pl["name"], state="fetching", unit=unit, since=pctl.iso(), env=pl["environments"][0], commit=None,
                  error=None, images=[{"service": x["service"], "image": x["image"], "state": "waiting"} for x in pl["services"]])
    if start:
        try:
            pctl.run(["systemd-run", f"--unit={unit}", "--collect", "--quiet", "--description", f"import {pl['name']}",
                      "/usr/local/sbin/pctl" if Path("/usr/local/sbin/pctl").exists() else "pctl", "import", "finish", pl["name"]])
        except Exception as ex:   # noqa: BLE001
            _status(ctx, pl["name"], state="failed", error=f"could not start the import: {str(ex)[:200]}")
            raise ImportError_(f"could not start the import: {ex}") from ex
    ctx.event("import.started", app=pl["name"], services=len(pl["services"]), by=who)
    return {**rec, "hosts": pl["hosts"]}


def copy_images(pctl, ctx, data: dict, name: str, rename: dict | None = None, on_progress=None, resolve=None, copy=None) -> dict:
    """Resolve and copy every service's image; answer {service: info + local + user}."""
    import images as img
    resolve, copy = resolve or img.resolve, copy or img.copy
    taken: set = set()
    rename = rename or {old: service_name(old, taken) for old in data["services"]}
    out = {}
    for old, s in data["services"].items():
        new = rename[old]
        if on_progress:
            on_progress(new, "resolving", None)
        info = resolve(str(s.get("image") or ""))
        if on_progress:
            on_progress(new, "copying", info)
        got = copy(info, f"import/{name}/{new}",
                   progress=(lambda done, total, i, n, new=new: on_progress(new, f"copying {done * 100 // max(total, 1)}%", None))
                   if on_progress else None)
        want = str(s.get("user") or "")
        cfg = dict(info["config"])
        if want and not want.split(":")[0].isdigit():       # the file names a user: look it up in the image
            cfg["user"] = want
        user, why = img.run_as({**info, "config": cfg}, got.get("passwd") or {}, set(pctl.RESERVED_UIDS), 10001)
        out[new] = {**info, "local": got["image"], "user": user, "user_why": why, "probe": got.get("probe")}
        if on_progress:
            on_progress(new, "ready", out[new])
    return out


def finish(pctl, ctx, name: str) -> dict:
    """The import unit: copy the images, pin them, commit the app signed, then reconcile deploys it."""
    import base64
    jf = jobs_dir(ctx) / f"{name}.job.json"
    try:
        job = safefs.load_json(jf)
    except (OSError, ValueError) as e:
        raise ImportError_(f"no import job for {name}") from e
    rows = {r["service"]: r for r in status(ctx, name).get("images") or []}

    def progress(svc, state, info):
        if svc in rows:
            rows[svc]["state"] = state
            if info and info.get("digest"):
                rows[svc].update(digest=info["digest"], size=info.get("size"))
            if info and info.get("user"):
                rows[svc].update(user=info["user"], user_why=info.get("user_why"))
        _status(ctx, name, images=list(rows.values()))
    try:
        data, vars_ = parse(pctl, job["text"])
        taken: set = set()
        rename = {old: service_name(old, taken) for old in data["services"]}
        imgs = copy_images(pctl, ctx, data, name, rename, progress)
        opts = {**job["opts"], "values": job.get("config_values") or {}}
        pl = plan(pctl, ctx, data, vars_, opts, imgs)
        pl["validation"] = validate(pctl, ctx, pl)
        if pl["blocked"] or not pl["validation"]["ok"]:
            raise ImportError_("; ".join([f["text"] for f in pl["findings"] if f["level"] == "block"] + pl["validation"]["errors"])[:600])
        _status(ctx, name, state="committing")
        go = pctl.gitops_status(ctx)
        key = next(s["private_key_on_host"] for s in go["signers"] if s.get("private_key_on_host"))
        principal = next(s["principal"] for s in go["signers"] if s.get("private_key_on_host"))
        with tempfile.TemporaryDirectory(prefix="paas-import-") as tmp:
            wd = Path(tmp) / "state"
            pctl.git(ctx, "clone", "--quiet", "--branch", ctx.p["repo_branch"], ctx.p["repo_url"], str(wd))
            if (wd / "apps" / name).exists():
                raise ImportError_(f"an app named {name!r} already exists in the state repository")
            for rel, content in pl["files"].items():
                (wd / rel).parent.mkdir(parents=True, exist_ok=True)
                if rel.endswith("paas.toml") and not job.get("sealed"):
                    content = "\n".join(l for l in content.splitlines() if not l.startswith("secrets = ")) + "\n"
                (wd / rel).write_text(content)
            for e, ct in (job.get("sealed") or {}).items():
                (wd / "apps" / name / f"secrets.{e}.env.age").write_bytes(base64.b64decode(ct))
            pctl.git(ctx, "-C", str(wd), "add", "-A")
            pctl.git(ctx, "-C", str(wd), "-c", "user.name=Bridge import", "-c", f"user.email={principal}", "-c", "gpg.format=ssh",
                     "-c", f"user.signingkey={key}", "commit", "-q", "-S", "-m",
                     f"import {name}: {plural(len(pl['services']), 'service')} from a Docker Compose file via Bridge by {job.get('who', 'admin')}")
            sha = pctl.git(ctx, "-C", str(wd), "rev-parse", "HEAD").stdout.strip()
            pctl.git(ctx, "-C", str(wd), "push", "--quiet", "origin", f"HEAD:{ctx.p['repo_branch']}")
        rec = _status(ctx, name, state="deploying", commit=sha)
        jf.unlink(missing_ok=True)
        ctx.event("import.committed", app=name, commit=sha[:12], services=len(pl["services"]))
        pctl.run(["pctl" if not Path("/usr/local/sbin/pctl").exists() else "/usr/local/sbin/pctl", "reconcile"], check=False, timeout=1800)
        return rec
    except Exception as ex:
        msg = str(getattr(ex, "reason", None) or ex)[:400]
        _status(ctx, name, state="failed", error=msg)
        ctx.event("import.failed", app=name, error=msg)
        raise


def seal(pctl, ctx, name: str, env: str, values: dict) -> bytes | None:
    """The secrets file of one environment, encrypted to the state repository's recipients (None: no recipients)."""
    import subprocess
    recips = [l.strip() for l in (pctl.read_text(ctx.repo / "keys" / "recipients.txt") or "").splitlines()
              if l.strip() and not l.startswith("#")]
    if not recips:
        return None
    pctl.native_age_recipients(recips)
    data = (f"PAAS_SCOPE={name}/{env}\n" + "".join(f"{k}={v}\n" for k, v in sorted(values.items()))).encode()
    p = subprocess.run(["age", *sum((["-r", r] for r in recips), []), "-a"], input=data, capture_output=True, timeout=30)
    if p.returncode != 0:
        raise ImportError_("encrypting the secrets failed")
    return p.stdout


def write_out(pctl, ctx, text: str, opts: dict, out: Path) -> dict:
    """For a state repository this server does not commit to: copy the images here, then write the app's files into
    `out` for the owner to commit and sign. Secrets are encrypted to keys/recipients.txt when this server has it."""
    data, vars_ = parse(pctl, text)
    name = str(opts.get("name") or "").strip() or default_name(pctl, ctx, text, data)
    if not pctl.NAME_RE.match(name):
        raise ImportError_("--name: lowercase letters, digits and '-', starting with a letter")
    opts = {**opts, "name": name}
    imgs = copy_images(pctl, ctx, data, name)
    pl = plan(pctl, ctx, data, vars_, opts, imgs)
    pl["validation"] = validate(pctl, ctx, pl)
    if pl["blocked"] or not pl["validation"]["ok"]:
        raise ImportError_("; ".join([f["text"] for f in pl["findings"] if f["level"] == "block"] + pl["validation"]["errors"])[:600])
    out.mkdir(parents=True, exist_ok=True)
    for rel, content in pl["files"].items():
        (out / Path(rel).name).write_text(content if pl["secrets"] else
                                          "\n".join(l for l in content.splitlines() if not l.startswith("secrets = ")) + "\n")
    lines = [human(pl), "", f"wrote {out}/compose.yaml and {out}/paas.toml (images pinned, copied into this server's registry)"]
    if pl["secrets"]:
        values = secret_file_values(pl, opts.get("values") or {})
        for e in pl["environments"]:
            ct = seal(pctl, ctx, name, e, values)
            if ct:
                (out / f"secrets.{e}.env.age").write_bytes(ct)
                lines.append(f"wrote {out}/secrets.{e}.env.age (encrypted to keys/recipients.txt)")
            else:
                f = out / f"secrets.{e}.env"
                f.write_text(f"PAAS_SCOPE={name}/{e}\n" + "".join(f"{k}={v}\n" for k, v in sorted(values.items())))
                f.chmod(0o600)
                lines.append(f"wrote {f} IN PLAIN TEXT: encrypt it with age to your recipients as secrets.{e}.env.age, then delete it "
                             "(the platform refuses plain .env files in an app)")
    lines.append(f"next: copy them to apps/{name}/ in your state repository, commit signed, push")
    return {**public(pl), "out": str(out), "text": "\n".join(lines)}


def human(pl: dict) -> str:
    lines = [f"{pl['name']}: {plural(len(pl['services']), 'service')}, the web on {pl['route']}:{pl['port']}, "
             f"{size_text(pl['memory'])} each" + (", data in volumes (one copy at a time)" if pl["stateful"] else "")]
    for x in pl["services"]:
        lines.append(f"  {x['service']:<14} {x['image']}  user {x['user']}" + (f"  volumes {', '.join(x['volumes'])}" if x["volumes"] else ""))
    for f in pl["findings"]:
        lines.append(f"  {dict(block='BLOCK', warn='note ', info='     ')[f['level']]} {(f['service'] + ': ') if f['service'] else ''}{f['text']}")
    for v in pl["variables"]:
        lines.append(f"  variable {v['name']} ({v['kind']}): " + ("set" if v["set"] else "generated at import" if v["kind"] == "secret" else
                                                                   f"default {v['default']!r}" if v["default"] is not None else "empty"))
    if pl.get("validation") and not pl["validation"]["ok"]:
        lines += ["  validator:"] + [f"    {e}" for e in pl["validation"]["errors"]]
    return "\n".join(lines)
