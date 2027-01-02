"""An app's own files, paas.toml and compose.yaml: read, brought into one form, and held against this server's policy."""
from __future__ import annotations

import contextlib
import json
import os
import re
import secrets as _secrets
import shutil
import tempfile
from pathlib import Path

import composefile
import copycount
import egressrule
import imagetrust
import safefs

# What the watchdog may do on its own when a crash loop calls for a rollback and the database can be compared only in
# part (docs/rollback.md, "Integrity first, or availability first"): "integrity" (default) holds unless the database is known to be as the older
# release last saw it; "availability" also goes ahead when it cannot be compared. A known change always waits.
RECOVERY_MODES = ("integrity", "availability")
# Allow-lists: anything not listed is rejected.
SERVICE_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,30}\Z")   # no '-': can never equal a container name
SERVICE_KEYS = {"image", "user", "environment", "command", "entrypoint", "working_dir", "healthcheck",
                "volumes", "tmpfs", "networks", "depends_on", "expose", "init", "stop_grace_period",
                "stop_signal", "labels", "read_only", "hostname", "tty", "stdin_open", "ulimits"}
OPEN_FILES = (1024, 524288)                    # `ulimits: { nofile: N }`: a database that wants more than the usual 1,024; Docker itself has no more to give
ALIAS_RE = re.compile(r"^[A-Za-z0-9_]([A-Za-z0-9_.-]{0,251}[A-Za-z0-9_])?\Z")
HEALTH_KEYS = {"test", "interval", "timeout", "retries", "start_period", "start_interval", "disable"}
NETWORK_KEYS = {"driver", "internal", "ipam"}
PREVIEW_KEYS = {"images", "expires", "memory", "cpus"}
BOUNDS = {"pids": (16, 4096), "drain_seconds": (0, 60), "wait_timeout": (5, 600)}
RESERVED_LABELS = {"bridge", "status", "docs", "api", "ops", "www"}
STATEFUL_IMAGE_RE = re.compile(r"^(postgres|postgis|timescaledb|mysql|mariadb|percona|mongo|mongodb|redis|valkey|keydb|"
                               r"clickhouse(-server)?|elasticsearch|opensearch|rabbitmq|nats|minio|etcd|cassandra|neo4j|couchdb|"
                               r"influxdb|questdb|meilisearch|typesense|qdrant|weaviate)$")
MIN_MEMORY, MIN_CPUS = "16m", 0.05
WAY = {"ports": " (the web comes in by `hosts` in paas.toml, another protocol by [env.<env>.ports.<name>])"}      # what to do instead
RAW_FORBIDDEN = re.compile(r"""["']?\b(include|extends|env_file|label_file|volumes_from)\b["']?\s*:""")
SANDBOX_ROOT = Path("/run/paas-parse")       # root's: nothing else may write it
COMPAT = ("vercel",)


def list_apps(p, repo: Path) -> list[str]:
    import desired
    with desired.reading(p, repo):
        base = repo / "apps"
        if not base.is_dir():
            return []
        return sorted(d.name for d in base.iterdir() if (d / "paas.toml").is_file())


def load_paas(p, repo: Path, app: str) -> dict:
    if not p.NAME_RE.match(app or ""):
        raise p.PctlError(f"invalid app name {app!r}")
    import desired
    with desired.reading(p, repo):
        return _load_paas(p, repo, app)


def _load_paas(p, repo: Path, app: str) -> dict:
    import desired
    import knownkeys
    adir = repo / "apps" / app
    path = adir / "paas.toml"
    if not path.is_file():
        raise p.PctlError(f"unknown app {app!r} (no {path})")
    if adir.is_symlink() or (repo / "apps").is_symlink():
        raise p.PctlError(f"{app}: the app directory must not be a symlink")
    for f in adir.rglob("*"):  # symlinks could pull files from outside the app dir
        if f.name == ".env" or f.name.endswith(".env"):
            raise p.PctlError(f"{app}: plaintext env files are not allowed ({f.relative_to(adir)}); use encrypted secrets")
        if f.is_symlink():
            raise p.PctlError(f"{app}: symlinks are not allowed in the app directory ({f.relative_to(adir)})")
    paas = desired.table(p, path, app)
    for key in ("name", "route_service", "port", "health_path"):
        if key not in paas:
            raise p.PctlError(f"{app}: paas.toml missing {key!r}")
    if (wrong := knownkeys.misshapen(paas)) or paas["name"] != app:
        raise p.PctlError(f"{app}: paas.toml: {wrong}" if wrong else f"{app}: name must match the directory name")
    paas.setdefault("env", {})
    paas.setdefault("defaults", {})
    for env in paas["env"]:
        if env != "preview" and not p.ENV_RE.match(env):
            raise p.PctlError(f"{app}: invalid environment name {env!r} (must match {p.ENV_RE.pattern})")
    if not isinstance(paas["port"], int) or not 1 <= paas["port"] <= 65535:
        raise p.PctlError(f"{app}: invalid port")
    if not str(paas["health_path"]).startswith("/"):
        raise p.PctlError(f"{app}: health_path must start with '/'")
    if "watch_path" in paas and not p.WATCH_PATH_RE.fullmatch(str(paas["watch_path"])):
        raise p.PctlError(f"{app}: watch_path must be a path like /logo.svg (what a visitor fetches; checked from outside)")
    return paas


def list_previews(p, repo: Path, app: str) -> dict[str, dict]:
    import desired
    pdir, out = repo / "apps" / app / "previews", {}
    with desired.reading(p, repo):
        for f in sorted(pdir.glob("*.toml")) if pdir.is_dir() else ():
            if not p.PREVIEW_RE.match(f.stem):
                continue
            pv = desired.table(p, f, f"{app}/{f.stem}")
            extra = set(pv) - PREVIEW_KEYS
            if extra:  # previews may not choose hosts, secrets or strategies
                raise p.PctlError(f"{app}/{f.stem}: preview keys not allowed: {sorted(extra)}")
            out[f.stem] = pv
    return out


def preview_domain(ctx) -> str:
    """The domain preview hosts live under (pr-<n>--<app>.<domain>): platform.preview_domain when the platform's own
    domain is not public (a test name, or a zone the tunnel does not serve), else the platform domain."""
    return str(ctx.p.get("preview_domain") or ctx.p["domain"]).lower()


def preview_pass(p, ctx, app: str, env: str) -> str:
    """The secret that opens one preview: Bridge hands it out as a link, the edge then sets it as a cookie
    for that preview host alone and serves the preview only to requests that carry it. Root-only on disk; a new one
    for each preview, removed with it."""
    f = ctx.env_dir(app, env) / "preview-pass"
    with contextlib.suppress(OSError):
        v = safefs.read_text(f).strip()
        if p.PREVIEW_PASS_RE.match(v):
            return v
    if p.in_broker():
        raise p.PctlError(f"{app}/{env} has no pass yet: the next reconcile makes it")
    v = _secrets.token_urlsafe(32)
    p.write_atomic(f, v, mode=0o600)
    return v


def preview_link(p, ctx, app: str, env: str) -> str:
    """A link that opens a live private environment (a preview, or `private = true`) in the browser: it sets the
    pass cookie, then shows the app. Asked of the front door as it is, since after a rollback neither the names nor who may
    open them are always what the live release says."""
    import serving
    door = serving.last_route(p, ctx, app, env)
    if not door.get("gate"):
        raise p.PctlError(f"{app}/{env} is not a live private environment (a preview, or private = true)")
    return f"https://{door['hosts'][0]}{p.PREVIEW_PASS_PATH}{preview_pass(p, ctx, app, env)}"


def env_config(p, ctx, paas: dict, env: str, preview: dict | None = None) -> dict:
    conf = {**p.ENV_DEFAULTS, **paas.get("defaults", {})}
    if preview is not None:
        conf.update(paas["env"].get("preview", {}))
        conf.update({k: v for k, v in preview.items() if k in ("memory", "cpus")})
        conf["hosts"] = [f"{env}--{paas['name']}.{preview_domain(ctx)}"]
        conf["preview"] = True
        conf["secrets"] = None          # previews never receive secrets
        conf["secrets_for"] = None
    else:
        if env not in paas["env"] or env == "preview":
            raise p.PctlError(f"{paas['name']}: no environment {env!r}")
        conf.update(paas["env"][env])
        conf["preview"] = False
    if not conf.get("secrets_for"):
        conf["secrets_for"] = [paas["route_service"]]
    if "secrets_env" in conf:
        import knownkeys
        conf["secrets_env"] = knownkeys.variables_of(conf["secrets_env"])
    return conf


def normalize_compose(p, app_path: Path) -> dict:
    raw = safefs.read_text(app_path / "compose.yaml")
    if "$" in raw.replace("$$", ""):        # '$$' is a literal dollar; any other '$' would interpolate
        raise p.PctlError(f"{app_path.name}: variable interpolation ('$') is not allowed in compose.yaml (use '$$')")
    m = RAW_FORBIDDEN.search(raw)
    if m:
        raise p.PctlError(f"{app_path.name}: '{m.group(1)}' is not allowed in compose.yaml")
    import composecache
    own = os.geteuid() == 0 and not p.in_broker() and not os.environ.get("PAAS_SANDBOX_DIR")
    data = composecache.read(SANDBOX_ROOT, raw) if own else None
    if data is None:
        data = json.loads(p.sandboxed(["docker", "compose", "-p", "paasnorm", "-f", "compose.yaml", "config", "--format", "json",
                                     "--no-interpolate", "--no-env-resolution"], app_path, text=raw))
        if own:
            composecache.keep(SANDBOX_ROOT, raw, data)
    data.pop("name", None)
    # drop auto-generated resource names so the per-release project name decides them;
    # explicit names are kept and rejected by policy (they could cross app boundaries)
    for section in ("networks", "volumes"):
        for _key, val in (data.get(section) or {}).items():
            if isinstance(val, dict) and str(val.get("name", "")).startswith("paasnorm_"):
                val.pop("name")
    return data


CAP_SETGID, CAP_SETUID, CAP_NET_ADMIN = 6, 7, 12


def _has_caps(p, bits: tuple[int, ...], proc_status: str | None = None) -> bool:
    with contextlib.suppress(OSError, ValueError, IndexError):
        text = safefs.read_text(Path("/proc/self/status")) if proc_status is None else proc_status
        for line in text.splitlines():
            if line.startswith("CapEff:"):
                eff = int(line.split()[1], 16)
                return all(eff >> bit & 1 for bit in bits)
    return False                                    # unknown: assume it cannot


def can_drop_privileges(p, euid: int | None = None, proc_status: str | None = None) -> bool:
    """True when this process can build the 'nobody' sandbox below: not root (nothing to drop), or root that
    still holds CAP_SETUID and CAP_SETGID. The hardened Bridge broker is root without them, on purpose."""
    if (os.geteuid() if euid is None else euid) != 0:
        return True
    return _has_caps(p, (CAP_SETGID, CAP_SETUID), proc_status)


def can_read_firewall(p, euid: int | None = None, proc_status: str | None = None) -> bool:
    """`ufw status` needs root with CAP_NET_ADMIN. Without it ufw prints nothing, which must never be read
    as 'firewall inactive' (nor every bound socket as reachable)."""
    return (os.geteuid() if euid is None else euid) == 0 and _has_caps(p, (CAP_NET_ADMIN,), proc_status)


SANDBOX_BROKER = Path("/run/paas-sandbox")    # the broker's parses (its unit's own directory)


def _sandbox_work(p) -> Path:
    """A fresh directory for one parse: below PAAS_SANDBOX_DIR when set, the broker's own directory in the broker,
    root's own (a real directory, root's, 0711) as root, else a private temporary one."""
    if os.environ.get("PAAS_SANDBOX_DIR"):
        base = Path(os.environ["PAAS_SANDBOX_DIR"])
    elif p.in_broker():
        base = SANDBOX_BROKER
    elif os.geteuid() == 0:
        base = SANDBOX_ROOT
    else:
        return Path(tempfile.mkdtemp(prefix="paas-sandbox-"))
    with contextlib.suppress(FileExistsError):
        os.mkdir(base, 0o711)
    try:
        fd = os.open(base, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as e:                       # a link (ELOOP) or a file there: refused, never followed
        raise p.PctlError(f"sandboxed: {base} is not a directory ({e.strerror}); refusing to parse there",
                        hint=f"remove {base} (it is made again on the next parse)") from e
    try:
        if os.fstat(fd).st_uid != os.geteuid():
            raise p.PctlError(f"sandboxed: {base} is not this user's own directory; refusing to parse there",
                            hint=f"remove {base} (it is made again on the next parse)")
        os.fchmod(fd, 0o711)
    finally:
        os.close(fd)
    return Path(tempfile.mkdtemp(dir=base))


def sandboxed(p, cmd: list[str], src: Path, extra_env: dict | None = None, text: str | None = None) -> str:
    """Run an untrusted-input parser as 'nobody' in a memory/CPU/time-capped scope on a tmpfs
    copy of the app directory (compose must not be able to read host files as root).
    extra_env: what the variables of an imported Compose file are (composeimport.parse). They go into the `.env` that Compose reads: the file
    chooses their names, and in the environment of what root starts here a LD_PRELOAD would be one of the loader's.
    text: the compose.yaml the caller has read and checked; the file may be another one by now."""
    for k, val in (extra_env or {}).items():
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", k) or not re.fullmatch(r"[A-Za-z0-9_./:~@+-]{0,200}", str(val)):
            raise p.PctlError(f"sandboxed: refusing the variable {k[:40]!r}")
    # own root, traversable by 'nobody'; /run/paas itself stays 0700
    # root (every installed use) parses under /run; any other user (a developer, the tests) in a fresh private
    # temporary directory, never under a predictable name in a shared /tmp. Root's directory is its own: up to 0.22
    # root parsed in /run/paas-sandbox, which the broker's unit lets it write, so a broker taken over could swap the
    # compose.yaml root's parser read (a deploy of a Compose file nobody signed) or leave links root wrote and
    # chmodded through. The broker parses in its own.
    work = _sandbox_work(p)
    try:
        safefs.ensure_dir(work, 0o755)
        given = {f.name: safefs.read_bounded(f, 4 << 20) if text is None or f.name != "compose.yaml" else text.encode()
                 for f in src.iterdir() if f.is_file() and not f.is_symlink() and f.name in ("compose.yaml", "paas.toml")}
        if extra_env:
            given[".env"] = "".join(f"{k}={val}\n" for k, val in extra_env.items()).encode()
        for name, data in given.items():
            # a fresh name in a fresh directory: an entry already there is someone else's (refused, not followed)
            fd = os.open(work / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            try:
                view = memoryview(data)
                while view:
                    view = view[os.write(fd, view):]
                os.fchmod(fd, 0o644)                  # for the parser, once it is whole
            finally:
                os.close(fd)
        env = {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "DOCKER_CONFIG": str(work / ".docker")}
        wrap: list[str] = []
        if p.in_broker() or (os.geteuid() == 0 and not p.can_drop_privileges()):
            # The Bridge broker may not switch users itself (its own user since A-BROKER-UID step 3b, root without
            # CAP_SETUID before): PID 1 does it, a transient unit runs the parser as nobody with no network and no
            # new privileges. Never rendered as root, and never as the broker's user, who may write the state.
            if not shutil.which("systemd-run"):
                raise p.PctlError("cannot render untrusted input here: this process may not switch to 'nobody' "
                                "and systemd-run is missing; never rendered as root or as the broker")
            wrap = ["systemd-run", "--wait", "--pipe", "--quiet", "--collect", "--service-type=exec",
                    "-p", "User=65534", "-p", "Group=65534", "-p", "NoNewPrivileges=yes", "-p", "PrivateNetwork=yes",
                    "-p", "PrivateTmp=yes", "-p", "ProtectSystem=full", "-p", "ProtectHome=yes",
                    "-p", "MemoryMax=256M", "-p", "TasksMax=64", "-p", "CPUQuota=100%", "-p", "RuntimeMaxSec=60",
                    f"--working-directory={work}", *(f"--setenv={k}={v}" for k, v in env.items()), "--"]
            return p.run(wrap + cmd, cwd=work, env={**os.environ, **env}, timeout=70).stdout
        if os.geteuid() == 0 and shutil.which("systemd-run") and shutil.which("setpriv"):
            wrap = ["systemd-run", "--scope", "--quiet", "--collect", "-p", "MemoryMax=256M", "-p", "TasksMax=64",
                    "-p", "CPUQuota=100%", "setpriv", "--reuid=65534", "--regid=65534", "--clear-groups",
                    "--no-new-privs", "--"]
        return p.run(wrap + cmd, cwd=work, env=env, timeout=60).stdout
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _bounded(v: list, label: str, value, lo, hi) -> None:
    try:
        x = float(value)
    except (TypeError, ValueError):
        v.append(f"{label} must be a number")
        return
    if not lo <= x <= hi:
        v.append(f"{label}={value} outside allowed range {lo}..{hi}")


def _alias_violations(where: str, name: str, net: str, aliases: list, services: dict) -> list[str]:
    """Further names of a service. They hold in the app's own networks, which no other app is in: not where the platform puts it beside others
    (its own names for those begin with `paas_`: releasespec.render_override), and none is the name of another part."""
    out = []
    if aliases and net.startswith("paas_"):
        out.append(f"{where}: aliases in {net!r} are not allowed: names of that kind are the platform's own networks")
    for a in map(str, aliases):
        if not ALIAS_RE.match(a):
            out.append(f"{where}: {a[:60]!r} is no name for an alias (letters, digits, '.', '-', '_')")
        elif a != name and a in services:
            out.append(f"{where}: its alias {a!r} is the name of another service")
    return out


def _ulimit_violations(where: str, limits) -> list[str]:
    out = [f"{where}: ulimits.{k} is not allowed (nofile only)" for k in sorted(set(limits or {}) - {"nofile"})]
    files, (least, most) = (limits or {}).get("nofile"), OPEN_FILES
    for n in files.values() if isinstance(files, dict) else [] if files is None else [files]:
        if not isinstance(n, int) or not least <= n <= most:
            out.append(f"{where}: ulimits.nofile must be a number from {least} to {most}, not {n!r}")
    if not out and isinstance(files, dict) and files.get("soft", least) > files.get("hard", most):
        out.append(f"{where}: ulimits.nofile: soft is more than hard")
    return out


def check_policy(p, ctx, app: str, paas: dict, envc: dict, compose: dict) -> list[str]:
    """Return policy violations (empty list == compliant). Allow-list based: unknown keys fail."""
    pol = ctx.policy
    v: list[str] = []
    for key in compose:
        if key not in ("services", "volumes", "networks") and not key.startswith("x-"):
            v.append(f"top-level {key!r} is not allowed")
    services = compose.get("services", {})
    if paas["route_service"] not in services:
        v.append(f"route_service {paas['route_service']!r} not defined in compose.yaml")
    elif paas["route_service"] in composefile.once(compose):
        v.append(f"another service waits for the end of {paas['route_service']!r} (service_completed_successfully): it answers the visitors, and does not end")
    for key, val in (compose.get("networks") or {}).items():
        val = val or {}
        for k in set(val) - NETWORK_KEYS:
            v.append(f"network {key!r}: {k!r} is not allowed")
        if val.get("driver") not in (None, "bridge"):
            v.append(f"network {key!r}: driver {val.get('driver')!r} not allowed")
        if any(x not in (None, {}, [], "default") for x in (val.get("ipam") or {}).values()):
            v.append(f"network {key!r}: custom ipam is not allowed")
    for key, val in (compose.get("volumes") or {}).items():
        if not p.VOL_RE.match(key):
            v.append(f"volume name {key!r} must match {p.VOL_RE.pattern}")
        if val:  # driver/driver_opts could bind host paths; external/name could cross apps
            v.append(f"volume {key!r}: options {sorted(val)} are not allowed (plain named volumes only)")
    declared_vols = set(compose.get("volumes") or {})
    declared_nets = set(compose.get("networks") or {}) | {"default"}
    regs = tuple(pol["allowed_registries"])
    secret_uids = set()
    for name, s in services.items():
        where = f"service {name}"
        if not SERVICE_NAME_RE.match(name):
            v.append(f"{where}: service names must match {SERVICE_NAME_RE.pattern} (no '-')")
        if name in envc["secrets_for"] and not envc.get("secrets_env"):   # files: readable by one uid only
            secret_uids.add(str(s.get("user", "")).split(":")[0])
        for k in set(s) - SERVICE_KEYS:
            v.append(f"{where}: {k!r} is not allowed{WAY.get(k, '')}")
        img = str(s.get("image", ""))
        if not re.fullmatch(r"[a-z0-9.:/_-]+@sha256:[0-9a-f]{64}", img):
            v.append(f"{where}: image must be pinned by digest (@sha256:...)")
        if not img.startswith(regs):
            v.append(f"{where}: registry not allowed ({img.split('/')[0]})")
        elif why := imagetrust.why_not(ctx, app, img):
            v.append(f"{where}: its image {why}")
        uid = str(s.get("user", "")).split(":")[0]
        if not uid.isdigit():
            v.append(f"{where}: 'user' must be a numeric non-root uid")
        elif int(uid) in p.RESERVED_UIDS:
            v.append(f"{where}: uid {uid} is reserved")
        for lk in (s.get("labels") or {}):
            if lk.startswith(("paas.", "com.docker.")):
                v.append(f"{where}: label {lk!r} is reserved")
        for vol in s.get("volumes") or []:
            if vol.get("type") != "volume" or vol.get("source") not in declared_vols:
                v.append(f"{where}: only declared named volumes may be mounted ({vol.get('type')}:{vol.get('source')})")
            if set(vol) - {"type", "source", "target", "read_only", "volume"}:
                v.append(f"{where}: volume mount options {sorted(set(vol) - {'type', 'source', 'target', 'read_only', 'volume'})} not allowed")
        for net, att in (s.get("networks") or {}).items():
            if net not in declared_nets:
                v.append(f"{where}: unknown network {net!r}")
            if set(att or {}) - {"aliases"}:        # a fixed address, a priority
                v.append(f"{where}: network attachment options {sorted(set(att) - {'aliases'})} not allowed")
            v += _alias_violations(where, name, net, (att or {}).get("aliases") or [], services)
        v += _ulimit_violations(where, s.get("ulimits"))
        for k in set(s.get("healthcheck") or {}) - HEALTH_KEYS:
            v.append(f"{where}: healthcheck option {k!r} not allowed")
        hc_ = s.get("healthcheck") or {}
        for key_, lo, hi in (("start_interval", 0.5, 10), ("start_period", 0, 300), ("timeout", 0.5, 30), ("interval", 5, 300)):
            if hc_.get(key_) is not None and key_ != "interval" and not lo <= p.duration_seconds(hc_[key_]) <= hi:
                v.append(f"{where}: healthcheck {key_} {hc_[key_]} outside {lo}..{hi}s")
        if hc_.get("retries") is not None and not 1 <= int(hc_["retries"]) <= 10:
            v.append(f"{where}: healthcheck retries must be 1..10")
        iv = hc_.get("interval")
        if iv and p.duration_seconds(iv) < 5:
            # measured: 2 s checks on 3 apps cost 9.3% CPU vs 1.7% at 15 s;
            # use start_interval for fast detection during startup instead
            v.append(f"{where}: healthcheck interval {iv} < 5s (use interval >= 5s plus start_interval)")
        if pol["require_healthcheck"] and name == paas["route_service"]:
            hc = s.get("healthcheck") or {}
            if not hc.get("test") or hc.get("disable") or hc["test"] in ("NONE", ["NONE"]):
                v.append(f"{where}: routed service needs a healthcheck")
    if len(secret_uids) > 1:
        v.append(f"services receiving secrets must share one uid (found {sorted(secret_uids)})")
    # resource bounds: 0 / negative would mean "unlimited" in Docker
    try:
        mem = p.parse_size(envc["memory"])
        if mem < p.parse_size(MIN_MEMORY) or mem > p.parse_size(pol["max_memory"]):
            v.append(f"memory {envc['memory']} outside allowed range {MIN_MEMORY}..{pol['max_memory']}")
    except p.PctlError as e:
        v.append(str(e))
    _bounded(v, "cpus", envc["cpus"], MIN_CPUS, float(pol["max_cpus"]))
    for key, (lo, hi) in BOUNDS.items():
        _bounded(v, key, envc[key], lo, hi)
    if envc["strategy"] not in ("blue-green", "recreate", "canary"):
        v.append(f"unknown strategy {envc['strategy']!r}")
    import canary as _canary
    v += _canary.violations(envc)
    if envc.get("compat") is not None and envc.get("compat") not in COMPAT:
        v.append(f"compat must be one of {', '.join(COMPAT)}, not {envc['compat']!r}")
    if envc.get("recovery", "integrity") not in RECOVERY_MODES:
        v.append(f"recovery must be one of {', '.join(RECOVERY_MODES)}, not {envc['recovery']!r}")
    v += egressrule.violations(envc.get("egress", "open"))
    if "egress_try" in envc and not (isinstance(envc["egress_try"], bool) and isinstance(envc.get("egress"), list)):
        v.append("egress_try is true or false, beside a list of destinations in `egress`")
    import ports
    v += ports.violations(ctx, paas, envc, services, composefile.once(compose))
    v += p.variable_violations(envc.get("variables"))
    v += secrets_env_violations(p, envc.get("secrets_env"), envc["secrets_for"])
    for name, s in compose.get("services", {}).items():
        sg = s.get("stop_grace_period")
        if sg not in (None, ""):
            try:
                if p.duration_seconds(sg) > p.MAX_STOP_SECONDS:
                    v.append(f"service {name}: stop_grace_period {sg} above {p.MAX_STOP_SECONDS}s")
            except p.PctlError as e:
                v.append(f"service {name}: {e}")
        img = str(s.get("image", "")).split("@")[0].rsplit("/", 1)[-1].split(":")[0]
        named = [m.split(":")[0] for m in (s.get("volumes") or []) if isinstance(m, str) and not m.startswith(("/", ".")) and ":" in m] + \
                [m.get("source") for m in (s.get("volumes") or []) if isinstance(m, dict) and m.get("type") == "volume" and m.get("source")]
        if envc["strategy"] in ("blue-green", "canary") and named and STATEFUL_IMAGE_RE.match(img):
            v.append(f"service {name}: {img} keeps data in volume {named[0]!r}; during a blue/green switch two "
                     f"copies would run on the same data (corruption). Use strategy = \"recreate\" for this app, or a managed "
                     f"database (Neon/Supabase in Integrations)")
    domains = [d.lower() for d in (ctx.p.get("allowed_domains") or [ctx.p["domain"]])]
    own = str(ctx.p["domain"]).lower()        # the platform's own domain: its apex and reserved labels stay the platform's
    for h in envc.get("hosts", []):
        h = str(h)
        wild = h.startswith("*.")             # one leading wildcard label: tenant subdomains (*.example.com)
        base = h[2:] if wild else h
        if not p.HOST_RE.match(base):
            v.append(f"invalid host {h!r}")
        elif not any(base == d or base.endswith("." + d) for d in domains):
            v.append(f"host {h!r} is outside the allowed domains {domains}")
        elif wild and (base == own or own.endswith("." + base)):
            v.append(f"host {h!r} would cover the platform's own hosts (bridge, status, ...): not allowed")
        elif not wild and not envc.get("preview") and ("--" in h.split(".")[0] or h.split(".")[0] in RESERVED_LABELS and
                                                       h == f"{h.split('.')[0]}.{own}"):
            v.append(f"host {h!r} uses a reserved name (previews use '--'; bridge/status/docs/api/ops are the platform's)")
        elif h == own or h in {x.lower() for x in ctx.p.get("console_hosts", [])}:
            v.append(f"host {h!r} is reserved for the platform")
    if "private" in envc and not isinstance(envc["private"], bool):
        v.append("private must be true or false")
    v += replicas_violations(envc, compose, paas)
    import objectives
    v += objectives.violations(envc)
    sec = envc.get("secrets")
    if sec and not envc.get("preview") and sec != f"secrets.{envc.get('_env', '')}.env.age":
        v.append(f"secrets file must be named 'secrets.<env>.env.age' in the app directory (got {sec!r})")
    return v


ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}\Z")


def secrets_env_violations(p, m, receivers=()) -> list[str]:
    if m is None or m == {}:              # {}: this environment gives none, whatever [defaults] says
        return []
    if not isinstance(m, dict):
        return ["secrets_env must be a table: { ENV_NAME = \"SECRET_KEY\" }"]
    out = []
    for k, val in m.items():
        service, dot, name = str(k).rpartition(".")
        if dot and service not in receivers:
            out.append(f"secrets_env.{k}: {service!r} is no service that gets the secrets (secrets_for = {json.dumps(list(receivers))})")
        if not ENV_NAME_RE.match(name):
            out.append(f"secrets_env: {name!r} is not a valid environment variable name")
        if not isinstance(val, str) or not p.SECRET_KEY_RE.match(val):
            out.append(f"secrets_env.{k}: {val!r} is not a secret name (A-Z, 0-9, _)")
    return out


MAX_REPLICAS = 8


def replicas(envc: dict) -> int:
    """How many copies of the routed service run (paas.toml `replicas`, default 1). Not in ENV_DEFAULTS: apps that do
    not set it keep their release ids."""
    n = envc.get("replicas", 1)
    return n if isinstance(n, int) and not isinstance(n, bool) and 1 <= n <= MAX_REPLICAS else 1


def scaling_violations(envc: dict) -> list[str]:
    out, n, most = [], envc.get("replicas", 1), envc.get("replicas_max")
    if most is None:
        return ["scale_* settings need replicas_max"] if any(k in envc for k in ("scale_cpu", "scale_requests", "scale_down_after")) else []
    if isinstance(most, bool) or not isinstance(most, int) or not 2 <= most <= MAX_REPLICAS or isinstance(n, int) and most <= n:
        out.append(f"replicas_max must be a whole number from 2 to {MAX_REPLICAS}, more than replicas")
    for key, least, top, what in (("scale_cpu", 10, 95, "percent of a copy's cpus"), ("scale_requests", 0, 100_000, "requests a second for one copy"),
                                  ("scale_down_after", 60, 86400, "seconds")):
        v = envc.get(key, least)
        if isinstance(v, bool) or not isinstance(v, int) or not least <= v <= top:
            out.append(f"{key} must be a whole number from {least} to {top} ({what})")
    return out


def replicas_violations(envc: dict, compose: dict | None = None, paas: dict | None = None) -> list[str]:
    if bad := scaling_violations(envc):
        return bad
    if "replicas" not in envc and "replicas_max" not in envc:
        return []
    n = envc.get("replicas", 1)
    if isinstance(n, bool) or not isinstance(n, int) or not 1 <= n <= MAX_REPLICAS:
        return [f"replicas must be a whole number from 1 to {MAX_REPLICAS}"]
    n = envc.get("replicas_max", n)
    if n > 1 and envc.get("preview"):
        return ["replicas: a preview runs one copy"]
    if n > 1 and envc.get("strategy") == "recreate":
        return ["replicas with strategy = \"recreate\": copies of an app that keeps its data in a volume would write "
                "it at the same time; use blue-green (the default) or one copy"]
    route = (paas or {}).get("route_service")
    vols = ((compose or {}).get("services") or {}).get(route, {}).get("volumes") if route else None
    if n > 1 and vols:
        return [f"replicas: {route} mounts a volume, which the copies would share and write at once; keep data in a "
                "bound database, or run one copy"]
    return []


def _lasting(compose: dict) -> int:
    return max(1, len(compose.get("services") or {}) - len(composefile.once(compose)))


def expected_containers(p, spec: dict) -> int:
    """Containers a release runs: one for each service that goes on, and every copy of the routed service."""
    return _lasting(spec.get("compose") or {}) + copycount.now(p, spec) - 1


def services_memory(p, compose: dict, envc: dict, copies: int | None = None) -> int:
    """What is set aside for it. A part that ends has its room before the one that waits for it needs any."""
    return p.parse_size(envc["memory"]) * (_lasting(compose) + (copies or p.replicas(envc)) - 1)
