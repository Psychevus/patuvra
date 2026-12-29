#!/usr/bin/python3 -I
"""pctl - single-host GitOps control plane for the lean PaaS.

One small, dependency-free program (Python 3.12 stdlib only) that owns the whole
deployment loop: desired state from Git -> policy checks -> content-addressed
release -> health-gated blue/green switch on Caddy -> history -> rollback.

This file is the platform as every other module sees it (`p`): the server's settings and trees (Ctx), files and
commands, Docker, and a name for each thing the platform does. The work behind most names is in a module of its own;
the function here hands itself over and says which (`import routing; return routing.apply_routes(_SELF, ...)`), so
there is one place to replace a step in a test, and modules need not import each other.

Design rationale: docs/architecture.md and docs/adr/. Keep this file boring.
"""
from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import errno
import fcntl
import hashlib
import http.client
import json
import os
import re
import stat
import socket
import subprocess
import sys
import time
from pathlib import Path

VERSION = "0.27.0"
RENDER_VERSION = 2  # bump when override rendering changes semantics (2: init, stop_grace_period, 12-hex projects)
CONF_PATH = Path(os.environ.get("PAAS_CONF", "/etc/paas/platform.toml"))

DEFAULT_CONF = {
    "platform": {
        "domain": "example.test",
        "state_dir": "/var/lib/paas",
        "run_dir": "/run/paas",
        "repo_url": "",
        "repo_branch": "main",
        "repo_dir": "",                       # empty: <git_dir>/repo. Never below the state or run tree
        "git_dir": "",                        # root's own repositories; empty: beside state_dir (/var/lib/paas-git)
        "require_signed_commits": False,
        "accept_verified_merges": False,     # forge merges whose content is proven (commit_trust)
        "onboarding_local_commit": False,    # standalone setup and the test VM: Bridge may commit+sign launches with the host signer
        "onboarding_local_paths": [],        # test VM only: directories Bridge may analyse as a source
        "allowed_signers": "/etc/paas/allowed_signers",
        "age_identity": "/etc/paas/keys/host.agekey",
        "memory_budget": "6g",
        "edge_project": "paas-edge",
        "edge_compose": "/etc/paas/edge/compose.yaml",
        "edge_network": "paas-edge",
        "proxy_container": "paas-edge-caddy-1",
        "proxy_url": "http://127.0.0.1:8080",
        "edge_log_drop_headers": [],         # request headers never written to the access log (a secret the CDN adds)
        "notify_url": "", "alive_url": "",
        "notify_format": "",
        "auto_rollback_window": 1800,
        "keep_releases": 5,
        "release_check": True,               # once a day: does the platform's repository have a newer release (newrelease.py)?
        "release_repository": "",            # another repository to ask than the public one, a mirror for example
        "image_gc": True,                    # paas-image-gc.timer removes images no release needs (pctl image-gc)
        "image_gc_grace_days": 7,            # never an image first seen less than this many days ago
        "docker_restart_after": 5,           # minutes a Docker daemon may leave every question unanswered; 0: never restarted
        "allowed_public_ports": [22],
        "direct_https": False,               # TLS on 80/443 of this server instead of (or beside) the tunnel: pctl ingress
        "direct_https_bind": [],             # addresses the ingress listens on; empty = every interface
        "direct_https_console": False,       # Bridge at the web sign-in host through the ingress (pctl ingress --apply --console)
        "acme_email": "",                    # contact the certificate authority may use (optional)
        "acme_ca": "",                       # ACME directory URL; empty = Let's Encrypt, "internal" = the proxy's own CA
        "backup_env": "/etc/paas/backup.env",
        "backup_images": True,               # the images built on this server, of the serving and the previous releases
        "backup_keep_days": 8,               # what a repository without monthly epochs keeps (pctl/retention.py); 0: all
        "backup_keep_weeks": 5,
        "backup_keep_months": 12,
    },
    "policy": {
        "allowed_registries": ["ghcr.io/"],
        "max_memory": "2g",
        "max_cpus": 4.0,
        "allowed_cap_add": [],
        "require_healthcheck": True,
        "auto_apply_max_risk": 4,
    },
}

# Not in ENV_DEFAULTS, so apps that do not declare them keep their release ids:
#   egress = "none"   the app reaches its bound services and is reached by the edge; nothing else (default "open")
#   compat = "vercel" the runtime variables an app written for Vercel reads (compat_environment)
#   variables = { NAME = "value" }   plain settings (never secrets: they live in the state repository and the rendered
#                     override) for the services that receive the app's secrets (env_variables)
#   secrets_env = { ENV_NAME = "SECRET_KEY" }   secrets that the services receiving them also get as environment
#                     variables (images that read only their environment: Compose import). The values reach Docker
#                     through a root-only file on tmpfs, like env bindings; anyone who may run `docker inspect` sees them
ENV_DEFAULTS = {
    "memory": "256m",
    "cpus": 1.0,
    "pids": 256,
    "strategy": "blue-green",  # or "recreate" for singletons / stateful
    "drain_seconds": 3,
    "wait_timeout": 90,
    "read_only": True,
    "hosts": [],
    "secrets": None,
    "secrets_for": None,
    "enabled": True,
}

NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,30}\Z")          # app names
ENV_RE = re.compile(r"^[a-z][a-z0-9]{0,15}\Z")              # environment names (no separators)
PREVIEW_RE = re.compile(r"^pr-[0-9]{1,6}\Z")               # preview environments
VOL_RE = re.compile(r"^[a-z][a-z0-9_-]{0,30}\Z")
# full sha256 for new releases (approvals cannot be collided); 16-hex ids from 0.1.x stay loadable for upgrades
RID_RE = re.compile(r"^[0-9a-f]{16}(?:[0-9a-f]{48})?\Z")
HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\Z")
# container root; 10100 = Caddy; 70/10079 = stateful services (postgres, valkey); 100 and 10201-10204 = the
# Supabase-compatible data plane (engine, auth, rest, gateway, tls): an app never shares a uid with them
RESERVED_UIDS = {0, 10100, 70, 10079, 100, 10201, 10202, 10203, 10204, 10205, 10206, 10207}
SECRET_KEY_RE = re.compile(r"^[A-Z_][A-Z0-9_]{0,63}$")
AGE_RECIPIENT_RE = re.compile(r"^age1[02-9ac-hj-np-z]{58}\Z")
SIZE_RE = re.compile(r"^(\d+(?:\.\d+)?)\s*([kmg]?)i?b?$", re.I)


def native_age_recipients(recips: list[str]) -> str:
    """Only native age keys, X25519 or ML-KEM-768 + X25519 (checksum, length and key structure verified,
    never a plugin: that blocks the plugin-name injection class, GHSA-32gq-x56h-299c), all of one kind
    because age refuses to mix them. Returns the mode ("post-quantum hybrid" or "classical")."""
    import vault_restore as vr
    if not recips:
        raise PctlError("no age recipients")
    try:
        for r in recips:
            if vr.parse_recipient(r)["type"] not in ("x25519", "mlkem768x25519"):
                raise PctlError("only native age recipients (age1... or age1pq1...) are accepted here")
        return vr.recipient_mode(recips)
    except vr.VaultError as e:
        raise PctlError(str(e))


class PctlError(Exception):
    def __init__(self, msg: str, hint: str | None = None):
        super().__init__(msg)
        self.hint = hint


class DeployFailed(PctlError):
    """A deploy that ended, whose failure its own event and history record already tell (reconcile says nothing more)."""
    kind = "error"


class Blocked(DeployFailed):
    """What Git asks for is against this server's policy: nothing was started, and nothing will be until it changes."""
    kind = "blocked"


class Fenced(PctlError):
    """This server gave up its role to a standby: it deploys nothing (standby.py tells it, with its own finding)."""
    kind = "fenced"


LIB_DIR = Path(os.path.realpath(__file__)).parent
sys.path.insert(0, str(LIB_DIR))
from product import PRODUCT, LEGACY_APP_ENV, instance as instance_identity   # noqa: E402, F401  (asked for as `p.PRODUCT`)
import gittrust   # noqa: E402  (R8-11: where root may run git)
import dockerask  # noqa: E402
import engineapi  # noqa: E402  (10.3: the timers' questions to Docker without a process each)
import resticcmd  # noqa: E402
import terminal   # noqa: E402
from redaction import KNOWN as _KNOWN_SECRETS, redact   # noqa: E402
import safefs   # noqa: E402  (writes below trees others can write)
from words import tail_text   # noqa: E402
if str(LIB_DIR) not in sys.path:  # sibling modules (intel, console) live next to the real file
    sys.path.insert(0, str(LIB_DIR))


# ---------------------------------------------------------------- what every module uses: time, sizes, commands, files

def now() -> float:
    return time.time()


def parse_iso(ts: str) -> float:
    return dt.datetime.fromisoformat(str(ts).replace("Z", "+00:00")).timestamp()


def iso(ts: float | None = None) -> str:
    return dt.datetime.fromtimestamp(ts or now(), dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode()
    return hashlib.sha256(data).hexdigest()


def parse_size(value) -> int:
    if isinstance(value, (int, float)):
        return int(value)
    m = SIZE_RE.match(str(value).strip())
    if not m:
        raise PctlError(f"invalid size: {value!r}")
    num, unit = float(m.group(1)), m.group(2).lower()
    return int(num * {"": 1, "k": 1024, "m": 1024**2, "g": 1024**3}[unit])


def duration_seconds(value) -> float:
    """Compose duration ("1m30s", "500ms", "15s") -> seconds."""
    if isinstance(value, (int, float)):
        return float(value) / 1e9 if value > 1e6 else float(value)  # compose JSON may use ns ints
    total, units = 0.0, {"h": 3600, "m": 60, "s": 1, "ms": 0.001, "us": 1e-6, "µs": 1e-6, "ns": 1e-9}
    for num, unit in re.findall(r"(\d{1,20}(?:\.\d{1,20})?)(ms|us|µs|ns|h|m|s)", str(value)):
        total += float(num) * units[unit]
    return total


def fmt_bytes(n: float) -> str:
    """1024-based, written the way Bridge writes it: 576 MB, 1.5 GB (no "MiB", no ".0")."""
    for unit in ("B", "KB", "MB", "GB"):
        if abs(n) < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f}".removesuffix(".0") + f" {unit}"
        n /= 1024
    return f"{n:.1f} GB"


def log(level: str, msg: str, /, **kv) -> None:  # positional-only: kv may contain "level"/"msg"
    rec = {"ts": iso(), "level": level, "msg": msg, **kv}
    terminal.say(redact(json.dumps(rec, default=str)))


def _source_url(path: str) -> str:
    """A hosted source's postgresql:// URL from a file ('-': stdin), registered for redaction (URL and password)."""
    if path == "-":
        import getpass
        url = getpass.getpass("source postgresql:// URL (not shown): ") if sys.stdin.isatty() else sys.stdin.readline()
    else:
        url = safefs.read_text(Path(path))
    _KNOWN_SECRETS.add(url.strip())
    with contextlib.suppress(Exception):
        import supabase as _sb
        _KNOWN_SECRETS.add(_sb.parse_pg_url(url)["PGPASSWORD"])
    return url


def _smtp_password(path: str) -> str:
    """A mail relay password from a file ('-': asked without echo, or one line from a pipe), registered for redaction."""
    if path == "-":
        import getpass
        pw = getpass.getpass("SMTP password (not shown): ") if sys.stdin.isatty() else sys.stdin.readline()
    else:
        pw = safefs.read_text(Path(path))
    if pw.strip():
        _KNOWN_SECRETS.add(pw.strip())
    return pw.strip()


def run(cmd: list[str], *, check: bool = True, input: str | bytes | None = None, cwd=None,
        timeout: float | None = None, env: dict | None = None, binary: bool = False) -> subprocess.CompletedProcess:
    cmd = resticcmd.argv(cmd, env)
    with dockerask.patience(cmd, timeout) as limit:
        p = engineapi.answer(cmd, limit) if input is None and env is None and not binary else None
        p = p or subprocess.run(cmd, input=input, capture_output=True, text=not binary, cwd=cwd, timeout=limit, env=env)
    if check and p.returncode != 0:
        err = p.stderr if not binary else p.stderr.decode(errors="replace")
        raise PctlError(f"command failed ({p.returncode}): {' '.join(cmd[:4])}...: {tail_text(redact(err), 800)}")
    return p


def net_name(app: str, env: str, egress: str = "open") -> str:
    # "." cannot appear in app/env/volume names, so these names are unambiguous. A sealed environment
    # (egress = "none") lives on its own Docker *internal* network: no route out, no DNS forwarding; the edge proxy
    # joins it like any app network. Docker cannot change that flag in place, so switching mode gives the new
    # release the other network: blue/green stays zero-downtime.
    return f"paas.{app}.{env}" + (".sealed" if egress == "none" else "")


def app_net_names(app: str, env: str) -> tuple[str, str]:
    return net_name(app, env), net_name(app, env, "none")


def vol_name(app: str, env: str, vol: str) -> str:
    return f"paas.{app}.{env}.{vol}"


def validate_target(app: str, env: str) -> None:
    if not NAME_RE.match(app or ""):
        raise PctlError(f"invalid app name {app!r}")
    if not (ENV_RE.match(env or "") or PREVIEW_RE.match(env or "")):
        raise PctlError(f"invalid environment name {env!r}")


def under(root: Path, path: Path) -> Path:
    """Resolve path and require it to stay inside root (no traversal/symlink escape)."""
    link_free(path)                     # and no link at all inside a tree another process may write
    rp, rr = path.resolve(), root.resolve()
    if rp != rr and rr not in rp.parents:
        raise PctlError(f"path escapes {root}: {path}")
    return rp


# ---- writes into trees another process may change ----
# The broker (Bridge's root half, sandboxed by systemd) may write the state and run directories. A process outside its
# sandbox (reconcile, watchdog, boot, jobs: root with every right) that follows a symbolic link the broker left there
# would write wherever the link points, /etc included. Ctx registers both trees; every write below them first checks
# that no part of the path under the tree is a link. Inside the broker's own sandbox the check costs nothing it needs.
_UNTRUSTED_TREES: set[Path] = safefs.UNTRUSTED     # the same set: safefs.ensure_dir and set_file use it


def link_free(path: Path) -> None:
    """Refuse a path that goes through a symbolic link below a registered tree (a missing tail is fine)."""
    path = Path(os.path.abspath(path))
    for tree in _UNTRUSTED_TREES:
        if path != tree and tree not in path.parents:
            continue
        cur = tree
        if cur.is_symlink():
            raise PctlError(f"refusing to write through a symbolic link: {cur}")
        for part in path.relative_to(tree).parts:
            cur = cur / part
            try:
                st = os.lstat(cur)
            except FileNotFoundError:
                break
            if stat.S_ISLNK(st.st_mode):
                raise PctlError(f"refusing to write through a symbolic link: {cur}")


def write_atomic(path: Path, data: str | bytes, mode: int = 0o600, uid: int | None = None) -> None:
    """Crash-safe replace: temp file + fsync + fchmod/fchown on the fd + rename + dir fsync. Below a registered tree the
    directory is reached step by step without following a link (safefs, R8-12: no check-then-open race)."""
    try:
        safefs.write_atomic(Path(path), data, _UNTRUSTED_TREES, mode=mode, uid=uid)
    except safefs.LinkRefused as e:
        raise PctlError(e.strerror) from e
    share_with_broker(path)


def share_with_broker(path) -> None:
    """A file root wrote below /etc/paas keeps the console broker's read entry where its plan gives one:
    platform.toml above all, which the broker reads at every start."""
    if os.geteuid() != 0:
        return
    import brokeraccess
    p = os.path.abspath(path)
    if not p.startswith(str(brokeraccess.ETC) + "/"):
        return
    try:
        brokeraccess.share(p)
    except OSError as e:          # a filesystem without ACLs: `pctl broker-access check` says what the broker lacks
        log("warn", "the console broker's entry was not set", path=p, error=str(e)[:160])


def ensure_dir(path: Path, mode: int, uid: int | None = None, gid: int | None = None, private: bool = False,
               expect_uid: int | None = None) -> None:
    """mkdir -p, chown and chmod of a directory without following a link below a registered tree (safefs.ensure_dir):
    up to 0.23 root did `mkdir(); os.chmod(d)` by name there, and a link the broker left at d had root chmod (and
    chown) its target, /usr or /etc as well as anything else."""
    try:
        safefs.ensure_dir(Path(path), mode, uid=uid, gid=gid, private=private, expect_uid=expect_uid)
    except safefs.LinkRefused as e:
        raise PctlError(e.strerror) from e


def read_json(path: Path, default=None, values: int = safefs.JSON_VALUES_MAX):
    """A JSON file's value, or `default` when it is missing, torn, or not one root should parse: a FIFO, a device,
    too large, too deep, or one whose parse could make more than `values` values (60 MiB of "{}," planted in
    the state tree cost root 1.4 GB). Most of root's records are a few kilobytes; a store that is legitimately large
    passes its own budget."""
    try:
        raw = safefs.read_bounded(path)
        if safefs.json_values_over(raw, values):
            raise safefs.Unreadable(errno.EFBIG, f"{path}: could make more than {values} values")
        return json.loads(raw.decode())
    except FileNotFoundError:
        return default
    except (ValueError, UnicodeDecodeError, IsADirectoryError, RecursionError, safefs.Unreadable) as e:
        # torn or corrupt, or not a file root should read (a FIFO, a device, too large, too deep): never crash or hang readers
        log("warn", "unreadable state file ignored", path=str(path), error=type(e).__name__)
        return default


def open_lock(path: Path) -> int:
    """A lock file's descriptor (O_RDWR | O_CREAT, 0600) for flock. Below a broker tree it is opened as safefs opens
    files: a link, a FIFO or a hard link there is refused. Up to 0.21.0 root opened its locks by name with
    open(path, "a") (and autodeploy with "w"): a link made root create, or truncate, any file it can write, a FIFO
    made it wait for ever."""
    try:
        return safefs.open_file(Path(path), os.O_RDWR | os.O_CREAT, 0o600, _UNTRUSTED_TREES)
    except safefs.LinkRefused as e:
        raise PctlError(e.strerror) from e


@contextlib.contextmanager
def flocked(path: Path, blocking: bool = True):
    """flock(LOCK_EX) on open_lock(path) for the duration; BlockingIOError when not blocking and held."""
    fd = open_lock(path)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB))
        yield fd
    finally:
        os.close(fd)


def append_jsonl(path: Path, rec: dict) -> None:
    line = (redact(json.dumps(rec, default=str)) + "\n").encode()
    try:
        fd = safefs.open_file(Path(path), os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600, _UNTRUSTED_TREES)
    except safefs.LinkRefused as e:
        raise PctlError(e.strerror) from e
    try:
        os.write(fd, line)  # one write per record: no interleaving between processes
        os.fsync(fd)
    finally:
        os.close(fd)


def parse_dotenv(data: bytes) -> dict[str, str]:
    out: dict[str, str] = {}
    for n, raw in enumerate(data.decode().splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise PctlError(f"secrets line {n}: expected KEY=VALUE")
        key, val = line.split("=", 1)
        key, val = key.strip(), val.strip()
        if not SECRET_KEY_RE.match(key):
            raise PctlError(f"secrets line {n}: invalid key name")
        if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
            val = val[1:-1]
        out[key] = val
    return out


# ---------------------------------------------------------------------------------- one server: its settings and trees

class Ctx:
    def __init__(self, conf_path: Path = CONF_PATH):
        import turns
        self.conf_path, self.conf_was = conf_path, turns.version(conf_path)      # as it was before it is read: turns.fresh
        conf = json.loads(json.dumps(DEFAULT_CONF))
        if conf_path.exists():
            import desired
            user = desired.settings(_SELF, conf_path)
            for section, values in user.items():
                if not isinstance(values, dict):
                    raise PctlError(f"{conf_path}: {section} stands above every table: settings go under [platform] or [policy]")
                conf.setdefault(section, {}).update(values)
        self.conf = conf
        self.p = p = conf["platform"]
        self.policy = conf["policy"]
        self.state = Path(p["state_dir"])
        self.run = Path(p["run_dir"])
        self.build_root = Path(str(p.get("build_dir") or "/var/lib/paas-build"))
        trees = {Path(os.path.abspath(x)) for x in (self.state, self.run, self.build_root)}
        # git runs what a repository's config names, so root's repositories live where the broker cannot write
        home = Path(os.path.abspath(str(p.get("git_dir") or (str(self.state).rstrip("/") + "-git"))))
        if any(home == t or t in home.parents for t in trees):
            home = Path(str(self.state).rstrip("/") + "-git")
        self.git_home = home
        repo = Path(os.path.abspath(str(p.get("repo_dir") or (home / "repo"))))
        self.repo_ignored: Path | None = None             # a repo_dir below a broker tree is not used (doctor says so)
        if any(repo == t or t in repo.parents for t in trees):
            self.repo_ignored, repo = repo, home / "repo"
        self.repo = repo
        self.etc_dir = Path(os.path.abspath(str(p.get("age_identity") or "/etc/paas/keys/host.agekey"))).parent.parent
        # root opens the samples' database by name (sqlite follows a link): it lies where the broker only reads
        mdir = Path(os.path.abspath(str(p.get("metrics_dir") or (str(self.state).rstrip("/") + "-metrics"))))
        if any(mdir == t or t in mdir.parents or mdir in t.parents for t in trees):
            mdir = Path(str(self.state).rstrip("/") + "-metrics")
        self.metrics_dir = mdir
        import brokeraccess                    # the trees the broker's own user shares with root
        if os.environ.get("PAAS_SANDBOXED") != "1":
            # and the /etc/paas directories it writes (its unit's ReadWritePaths and BindPaths): root follows no link there
            _UNTRUSTED_TREES.update(trees | brokeraccess.shared_trees(self))
        safefs.SHARED.update(brokeraccess.shared_trees(self))
        safefs.READABLE.update(brokeraccess.readable_trees(self))
        safefs.EXCLUDED.update(brokeraccess.excluded(self))
        if os.environ.get("PAAS_SANDBOXED") != "1":
            brokeraccess.ensure_root(self.run, make=True)    # a tmpfs, empty after a boot: what is made below inherits the entries
        self._remap: int | None | bool = False
        self.actor: str | None = None          # who triggered mutations (audit trail)
        self._notify_ig: tuple[float, dict] | None = None
        self.progress = None                   # optional callback(stage, detail) for CLI output

    # paths
    def env_dir(self, app: str, env: str) -> Path:
        if any("/" in str(x) or str(x) in ("", ".", "..") for x in (app, env)):     # whoever asks: a name is one directory
            raise PctlError(f"invalid app or environment name {str(app)[:40]!r}, {str(env)[:40]!r}")
        return self.state / "apps" / app / env

    def release_dir(self, app: str, env: str, rid: str) -> Path:
        return self.env_dir(app, env) / "releases" / rid

    def active(self, app: str, env: str) -> dict | None:
        return __import__("serving").active(_SELF, self, app, env)

    def history(self, app: str, env: str, strict: bool = False) -> list[dict]:
        """The environment's release records. strict=True raises safefs.Unreadable when the file is there but cannot
        be read, instead of returning [] (a decision that needs "never active" must not get it from a bad file)."""
        path = self.env_dir(app, env) / "history.jsonl"
        if not path.exists():
            return []
        out = []
        # root cuts it back at 1 MB (rotate_history): what is past HISTORY_TAIL or HISTORY_LINES root never wrote
        for line in read_lines(path, strict=strict, tail=HISTORY_TAIL, max_lines=HISTORY_LINES):
            with contextlib.suppress(ValueError, RecursionError):  # a torn line (power loss) is skipped, not fatal
                if line.strip() and isinstance(rec := json.loads(line), dict):
                    out.append(rec)
        return out

    def event(self, kind: str, /, **kv) -> None:  # positional-only: findings carry a "kind" key
        import auditlog, unsent                  # noqa: E401  run: one id for every event of this process (§18 correlation)
        rec = {"ts": iso(), "event": kind, "run": auditlog.RUN, **({"actor": self.actor} if self.actor else {}), **kv}
        ev = self.state / "events.jsonl"
        with contextlib.suppress(OSError):  # bounded audit trail: 5 MB and one generation before it
            __import__("brokeraccess").turn(ev, not in_broker())
        try:
            append_jsonl(ev, rec)
        finally:                                # a disk that takes nothing more is what the owner has to hear of
            with contextlib.suppress(Exception):    # the copy a broker cannot rewrite: journald adds the sender (docs/audit.md)
                auditlog.send(json.loads(redact(json.dumps(rec, default=str))))
            log("info" if not kind.endswith("failed") else "error", kind, **kv)
            unsent.tell(self, rec, instance_identity(self.p).get("name"), redact, log)

    def notify_conf(self) -> dict:
        """Where notifications go: platform.toml (`pctl notify --set`) first, else the address connected in Bridge
        (Integrations > Notifications, kept encrypted like every credential), else, on a standby, the primary's. {}: none."""
        if self.p.get("notify_url"):
            return {"notify_url": self.p["notify_url"], "notify_format": self.p.get("notify_format") or "",
                    "notify_source": "platform.toml"}
        try:
            import integrations as ig
            f = ig.SECRET_DIR / "notify.age"
            mtime = f.stat().st_mtime
        except (OSError, ImportError):          # not connected, or not readable by this user
            return __import__("standbycare").primarys_address()
        if not self._notify_ig or self._notify_ig[0] != mtime:
            conf: dict = {}
            with contextlib.suppress(Exception):
                cfg = ig.load_secret(self, "notify") or {}
                if cfg.get("url"):
                    _KNOWN_SECRETS.add(cfg["url"])                                  # never printed in a log line
                    conf = {"notify_url": cfg["url"], "notify_format": cfg.get("format") or "", "notify_source": "Bridge"}
            self._notify_ig = (mtime, conf)
        return self._notify_ig[1]

    # docker userns-remap awareness: container uid N -> host uid base+N.
    # Derived from daemon.json + /etc/subuid (no docker call) so it also works
    # in docker.service ExecStartPre, before the daemon is up.
    def remap_base(self) -> int | None:
        if self._remap is False:
            base = None
            daemon = read_json(Path(os.environ.get("PAAS_DOCKER_DAEMON_JSON", "/etc/docker/daemon.json")), {}) or {}
            user = daemon.get("userns-remap")
            if user:
                user = "dockremap" if user == "default" else user.split(":")[0]
                for line in safefs.read_text(Path("/etc/subuid")).splitlines():
                    name, start, _count = line.split(":")
                    if name == user:
                        base = int(start)
                        break
                if base is None:
                    raise PctlError(f"userns-remap user {user!r} missing from /etc/subuid")
            self._remap = base
        return self._remap  # type: ignore[return-value]

    def host_uid(self, container_uid: int) -> int:
        base = self.remap_base()
        return container_uid + (base or 0)


@contextlib.contextmanager
def locked(ctx: Ctx, name: str = "pctl", blocking: bool = True):
    if os.path.lexists(f"{ctx.state}-recovery/unfinished") and not getattr(ctx, "restoring", False):   # hostrestore.py
        raise PctlError("this server is being restored, or its restore was cut off: nothing is changed before it is whole",
                        hint="pctl recovery restore --yes   (it goes on where it stopped)")
    ctx.run.mkdir(parents=True, exist_ok=True)
    lock = ctx.run / f"{name}.lock"
    import turns
    with turns.hold(lock, safefs.shared_mode(lock, 0o600, acl_of=ctx.run, default=True), blocking, log, lambda: turns.fresh(ctx)) as turn:
        yield turn


# ------------------------------------------------------------------------------------- an app's own files: manifest.py

def list_apps(repo: Path) -> list[str]:
    import manifest
    return manifest.list_apps(_SELF, repo)


def load_paas(repo: Path, app: str) -> dict:
    import manifest
    return manifest.load_paas(_SELF, repo, app)


def list_previews(repo: Path, app: str) -> dict[str, dict]:
    import manifest
    return manifest.list_previews(_SELF, repo, app)


def preview_domain(ctx: Ctx) -> str:
    import manifest
    return manifest.preview_domain(ctx)


PREVIEW_PASS_RE = re.compile(r"^[A-Za-z0-9_-]{43}\Z")


def preview_pass(ctx: Ctx, app: str, env: str) -> str:
    import manifest
    return manifest.preview_pass(_SELF, ctx, app, env)


def preview_link(ctx: Ctx, app: str, env: str) -> str:
    import manifest
    return manifest.preview_link(_SELF, ctx, app, env)


def env_config(ctx: Ctx, paas: dict, env: str, preview: dict | None = None) -> dict:
    import manifest
    return manifest.env_config(_SELF, ctx, paas, env, preview)


def normalize_compose(app_path: Path) -> dict:
    import manifest
    return manifest.normalize_compose(_SELF, app_path)


def can_drop_privileges(euid: int | None = None, proc_status: str | None = None) -> bool:
    import manifest
    return manifest.can_drop_privileges(_SELF, euid, proc_status)


def can_read_firewall(euid: int | None = None, proc_status: str | None = None) -> bool:
    import manifest
    return manifest.can_read_firewall(_SELF, euid, proc_status)


def sandboxed(cmd: list[str], src: Path, extra_env: dict | None = None, text: str | None = None) -> str:
    import manifest
    return manifest.sandboxed(_SELF, cmd, src, extra_env, text)


def check_policy(ctx: Ctx, app: str, paas: dict, envc: dict, compose: dict) -> list[str]:
    import manifest
    return manifest.check_policy(_SELF, ctx, app, paas, envc, compose)


def replicas(envc: dict) -> int:
    import manifest
    return manifest.replicas(envc)


def expected_containers(spec: dict) -> int:
    import manifest
    return manifest.expected_containers(_SELF, spec)


def services_memory(compose: dict, envc: dict) -> int:
    import manifest
    return manifest.services_memory(_SELF, compose, envc)


# ----------------------------------------------------------------------------- from files to a release: releasespec.py

def host_dir_mounts(ctx: Ctx, app: str, env: str, envc: dict) -> tuple[list[dict], list[str]]:
    import releasespec
    return releasespec.host_dir_mounts(_SELF, ctx, app, env, envc)


def host_dir_paths(ctx: Ctx) -> list[str]:
    import releasespec
    return releasespec.host_dir_paths(ctx)


def build_spec(ctx: Ctx, app: str, env: str, *, repo: Path | None = None) -> dict:
    import releasespec
    return releasespec.build_spec(_SELF, ctx, app, env, repo=repo)


def render_override(ctx: Ctx, spec: dict) -> dict:
    import releasespec
    return releasespec.render_override(_SELF, ctx, spec)


MAX_STOP_SECONDS = 120


def release_stop_timeout(spec: dict | None) -> int:
    import releasespec
    return releasespec.release_stop_timeout(_SELF, spec)


def app_environment(ctx: Ctx, rid: str, app: str, env: str) -> dict:
    import releasespec
    return releasespec.app_environment(_SELF, ctx, rid, app, env)


def variable_violations(variables) -> list[str]:
    import releasespec
    return releasespec.variable_violations(_SELF, variables)


def upstream_for(spec: dict) -> str:
    import releasespec
    return releasespec.upstream_for(_SELF, spec)


def upstreams(up: str) -> list[str]:
    import releasespec
    return releasespec.upstreams(up)


def is_private(envc: dict) -> bool:
    import releasespec
    return releasespec.is_private(envc)


def route_gate(ctx: Ctx, spec: dict, private: bool | None = None) -> dict:
    import releasespec
    return releasespec.route_gate(_SELF, ctx, spec, private)


# ------------------------------------------------------------------------------------------------------- appsecrets.py

def decrypt_secrets(ctx: Ctx, ciphertext: bytes, scope: str) -> dict[str, str]:
    import appsecrets
    return appsecrets.decrypt_secrets(_SELF, ctx, ciphertext, scope)


def load_redactions(ctx: Ctx, app: str, env: str) -> None:
    import appsecrets
    return appsecrets.load_redactions(_SELF, ctx, app, env)


def tmpfs_redactions(ctx: Ctx, project: str) -> int:
    import appsecrets
    return appsecrets.tmpfs_redactions(_SELF, ctx, project)


def env_bindings(meta: dict | None) -> list[str]:
    import appsecrets
    return appsecrets.env_bindings(meta)


def materialize_secrets(ctx: Ctx, spec: dict, bound: tuple[dict, dict] | None = None) -> list[str]:
    import appsecrets
    return appsecrets.materialize_secrets(_SELF, ctx, spec, bound)


def secrets_restore(ctx: Ctx) -> dict:
    import appsecrets
    return appsecrets.secrets_restore(_SELF, ctx)


def remove_secrets(ctx: Ctx, project: str) -> None:
    import appsecrets
    return appsecrets.remove_secrets(ctx, project)


# -------------------------------------------------------------------------------------------------------------- Docker

def compose_cmd(project: str, rdir: Path, *args: str, extra: tuple | list = ()) -> list[str]:
    """`docker compose` on a release's files. Outside the broker's sandbox (root, the real Docker socket) every file
    Compose reads must lie in a private root-only staging directory (stage_release), never in a tree another process
    may write: 0.20 still let root's job runner and release command read a per-run override from /run/paas/jobs, which
    the broker can replace between pctl writing it and Compose reading it (a polling thread won 10
    races of 10), and root's teardown ran `compose down` on the state tree's compose.json, whose pre_stop hooks
    Compose runs privileged. This check makes such a call fail instead of working."""
    files = [rdir / "compose.json", rdir / "override.json", *[Path(x) for x in extra]]
    if os.environ.get("PAAS_SANDBOXED") != "1":
        _require_private_stage(rdir, files)
    return ["docker", "compose", "-p", project, "--project-directory", str(rdir),
            *[x for fp in files for x in ("-f", str(fp))], *args]


def _require_private_stage(rdir: Path, files: list[Path]) -> None:
    for d in (Path(rdir).parent, Path(rdir)):
        try:
            st = os.lstat(d)
        except OSError:
            raise PctlError(f"{d}: Compose files must come from a private staging directory (stage_release)") from None
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
            raise PctlError(f"{d} is not a private staging directory of this user: refusing to give its files to "
                            "Compose as root (stage_release)")
    for fp in files:
        if Path(fp).parent != Path(rdir):
            raise PctlError(f"{fp}: every file Compose reads must be in the staging directory {rdir}")


def inspect(ids: list[str]) -> list[dict]:
    """What Docker says of these. One that ended since it was listed is left out; any other error is one."""
    r = run(["docker", "inspect", *ids], check=False) if ids else None
    said = [x for x in r.stderr.splitlines() if x.strip()] if r and r.returncode else []
    if r and r.returncode and not (said and all("no such object" in x.lower() for x in said)):
        raise PctlError(f"docker inspect failed ({r.returncode}): {tail_text(redact(r.stderr), 800)}")
    return json.loads(r.stdout) if r else []


def containers(label_filters: list[str], all_: bool = True, jobs: bool = False) -> list[dict]:
    """Containers with these labels. A scheduled job's container (label paas.job, jobs.py) carries its release's
    labels too and is not one of its services, and a part that does one thing and ends (paas.once, composefile.once) is over
    then: both are left out unless jobs=True, so health, counts, revival and drift only look at what goes on running."""
    cmd = ["docker", "ps", "-q", "--no-trunc"] + (["-a"] if all_ else [])
    for f in label_filters:
        cmd += ["--filter", f"label={f}"]
    ids = run(cmd).stdout.split()
    out = inspect(ids)
    return out if jobs else [c for c in out if not {"paas.job", "paas.once"} & set((c.get("Config") or {}).get("Labels") or {})]


def _check_owner(kind: str, name: str, existing: dict, labels: dict) -> None:
    have = existing.get("Labels") or {}
    if any(have.get(k) != v for k, v in labels.items()):
        raise PctlError(f"{kind} {name} exists but belongs to {have.get('paas.app')}/{have.get('paas.env')}; refusing to reuse")


def ensure_network(ctx: Ctx, name: str, labels: dict, internal: bool = False) -> None:
    p = run(["docker", "network", "inspect", name], check=False)
    if p.returncode == 0 and bool(json.loads(p.stdout)[0].get("Internal")) != internal:
        raise PctlError(f"network {name} exists with internal={not internal}; refusing to attach a release to it")
    if p.returncode != 0:
        cmd = ["docker", "network", "create", "--driver", "bridge"] + (["--internal"] if internal else [])
        for k, v in labels.items():
            cmd += ["--label", f"{k}={v}"]
        run(cmd + [name])
    else:
        _check_owner("network", name, json.loads(p.stdout)[0], labels)
    proxy = ctx.p["proxy_container"]
    if name != ctx.p["edge_network"] and container_running(proxy):
        nets = inspect([proxy])[0]["NetworkSettings"]["Networks"]
        if name not in nets:
            run(["docker", "network", "connect", name, proxy])


UNIT_PEAKS = "footprint/unit-peaks.json"


def own_unit_cgroup(proc_cgroup: str | None = None) -> tuple[str, str] | None:
    """(unit, cgroup path) when this process runs in one of the platform's own service units (a timer's run)."""
    text = proc_cgroup
    if text is None:
        with contextlib.suppress(OSError):
            text = safefs.read_text(Path("/proc/self/cgroup"))
    for line in (text or "").splitlines():
        if line.startswith("0::/"):
            path = line[3:].strip()
            unit = path.rsplit("/", 1)[-1]
            if re.fullmatch(r"paas-[a-z0-9-]{1,60}\.service", unit):
                return unit[:-8], path
    return None


def record_unit_peak(ctx: "Ctx", proc_cgroup: str | None = None, root: str = "/sys/fs/cgroup") -> dict | None:
    """At the end of a timer's run: the peak memory of its whole unit so far (cgroup v2 memory.peak, every process of
    the run, children such as restic included), kept per unit for the footprint evidence. systemd forgets a oneshot
    unit's accounting when it stops, and only newer versions log it."""
    own = own_unit_cgroup(proc_cgroup)
    if not own:
        return None
    unit, path = own
    try:
        peak = int(safefs.read_text(Path(root, path.lstrip("/"), "memory.peak")).split()[0])
    except (OSError, ValueError, IndexError):
        return None
    f = ctx.state / UNIT_PEAKS
    data = read_json(f, {}) or {}
    prev = data.get(unit) or {}
    data[unit] = {"last_mb": round(peak / 1048576, 1), "ts": iso(),
                  "max_mb": round(max(peak / 1048576, float(prev.get("max_mb") or 0)), 1)}
    with contextlib.suppress(OSError):
        f.parent.mkdir(parents=True, exist_ok=True)
        write_atomic(f, json.dumps(data, indent=1, sort_keys=True))
    return data[unit]


def ensure_volume(name: str, labels: dict) -> bool:
    """True when the volume was created now (empty), False when it already existed for the same app environment."""
    p = run(["docker", "volume", "inspect", name], check=False)
    if p.returncode != 0:
        cmd = ["docker", "volume", "create"]
        for k, v in labels.items():
            cmd += ["--label", f"{k}={v}"]
        run(cmd + [name])
        return True
    owner = {k: v for k, v in labels.items() if k in ("paas.app", "paas.env")}
    _check_owner("volume", name, json.loads(p.stdout)[0], owner)
    return False


def tree_bytes(root: str) -> int:
    """Disk space a directory tree takes (allocated blocks, symlinks not followed, one file system)."""
    total, dev = 0, os.lstat(root).st_dev
    for base, dirs, files in os.walk(root):
        for n in dirs + files:
            with contextlib.suppress(OSError):
                st = os.lstat(os.path.join(base, n))
                if st.st_dev != dev:
                    continue
                total += st.st_blocks * 512
        dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(base, d))]
    return total


def container_running(name: str) -> bool:
    p = run(["docker", "inspect", "-f", "{{.State.Running}}", name], check=False)
    return p.returncode == 0 and p.stdout.strip() == "true"


def docker_answers() -> tuple[bool, str]:
    """(does the daemon answer, what it said instead)."""
    try:
        r = run(["docker", "version", "--format", "{{.Server.Version}}"], check=False, timeout=20)
    except (OSError, subprocess.SubprocessError) as e:
        return False, str(e)[:300]
    return r.returncode == 0, tail_text(redact(r.stderr), 300)


def cgroup_memory(container_id: str) -> int | None:
    for base in (f"/sys/fs/cgroup/system.slice/docker-{container_id}.scope",
                 f"/sys/fs/cgroup/docker/{container_id}"):
        with contextlib.suppress(OSError, ValueError):
            return int(safefs.read_text(Path(base, "memory.current")))
    return None


INTERPRETERS = ("python", "node", "ruby", "php", "java", "perl", "deno", "bun")


def healthcheck_cost(inspected: dict) -> dict | None:
    """What a container's healthcheck starts, and how often. Each run executes inside the app's own
    cgroup, so an interpreter started every few seconds is paid from the app's CPU quota (measured on
    production with no traffic: 1.5 % stalled at 0.5 CPU, 4.7 % at 0.25 CPU)."""
    hc = (inspected.get("Config") or {}).get("Healthcheck") or {}
    test = hc.get("Test") or []
    if not test or test[0] not in ("CMD", "CMD-SHELL"):
        return None
    cmd = " ".join(test[1:])
    runs = next((w for w in INTERPRETERS if re.search(rf"(^|[\s/]){w}[0-9.]*(\s|$)", cmd)), None)
    return {"interpreter": runs, "every_s": round((hc.get("Interval") or 30_000_000_000) / 1e9)}


def cgroup_cpu(container_id: str) -> dict | None:
    """CPU quota and the kernel's throttling counters (cumulative since the container started).
    nr_periods counts 100 ms periods in which the container wanted CPU; nr_throttled those in which it
    hit its quota and every thread waited for the next period."""
    for base in (f"/sys/fs/cgroup/system.slice/docker-{container_id}.scope",
                 f"/sys/fs/cgroup/docker/{container_id}"):
        with contextlib.suppress(OSError, ValueError):
            st = dict(line.split() for line in safefs.read_text(Path(base, "cpu.stat")).splitlines())
            quota, period = (safefs.read_text(Path(base, "cpu.max")).split() + ["100000"])[:2]
            return {"periods": int(st.get("nr_periods", 0)), "throttled": int(st.get("nr_throttled", 0)),
                    "throttled_usec": int(st.get("throttled_usec", 0)), "usage_usec": int(st.get("usage_usec", 0)),
                    "limit_cpus": None if quota == "max" else round(int(quota) / int(period), 2)}
    return None


# ----------------------------------------------------------------------------------------------- the proxy: routing.py

class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float = 10):
        super().__init__("localhost", timeout=timeout)
        self.unix_path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.unix_path)


LIVE_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,30}\.([a-z][a-z0-9]{0,15}|pr-[0-9]{1,6})$")  # NAME_RE . ENV_RE|PREVIEW_RE


def live_name(key: str) -> str:
    import routing
    return routing.live_name(_SELF, key)


EDGE_ACCESS_LOG = Path("/var/log/paas-edge/access.log")   # written by the proxy itself (mounted at /var/log/edge)


# Previews are private: the edge serves one only to a browser holding its pass (a cookie for that host alone), which
# Bridge hands out as an opening link. pr-<n>--<app> hosts are siblings of the platform's other names, so the
# cookie has no Domain attribute: no other host ever receives it.
PREVIEW_PASS_PATH = "/__paas/preview/"
PREVIEW_COOKIE = "paas_preview"


def render_caddy(ctx: Ctx, routes: dict, live: bool = False) -> dict:
    import routing
    return routing.render_caddy(_SELF, ctx, routes, live)


def live_routing(ctx: Ctx) -> bool:
    import routing
    return routing.live_routing(_SELF, ctx)


@contextlib.contextmanager
def live_lock(ctx: Ctx):
    """Serialises writers of the live route files (switches vs the address refresher)."""
    d = ctx.state / "caddy" / "live"
    with flocked(d / ".lock"):                 # opens (and makes) the directories without following a link
        yield


def _write_live(ctx: Ctx, routes: dict) -> list[str]:
    import routing
    return routing._write_live(_SELF, ctx, routes)


def live_values(route: dict) -> list[tuple[str, str]]:
    import routing
    return routing.live_values(_SELF, route)


def apply_routes(ctx: Ctx, routes: dict) -> None:
    import routing
    return routing.apply_routes(_SELF, ctx, routes)


def restore_routes(ctx: Ctx, app: str, env: str, why: str) -> str | None:
    import routing
    return routing.restore_routes(_SELF, ctx, app, env, why)

def routes_table(ctx: Ctx) -> dict:
    import routing
    return routing.routes_table(_SELF, ctx)


def plane_routes(ctx: Ctx) -> list[dict]:
    import routing
    return routing.plane_routes(ctx)


def publish_planes(ctx: Ctx) -> list[str]:
    import routing
    return routing.publish_planes(_SELF, ctx)


def probe_canary(ctx: Ctx, host: str, path: str, timeout: float = 5) -> tuple[int, str]:
    import routing
    return routing.probe_canary(_SELF, ctx, host, path, timeout)


def probe(ctx: Ctx, host: str, path: str, timeout: float = 5, gate: str | None = None,
          cookie: str | None = None) -> tuple[int, str]:
    import routing
    return routing.probe(_SELF, ctx, host, path, timeout, gate, cookie)


# --------------------------------------------------------------------------------------- what a deploy risks and needs

def assess_risk(ctx: Ctx, spec: dict, active_spec: dict | None) -> dict:
    score, reasons = 0, []
    if spec["violations"]:
        return {"score": 99, "level": "blocked", "reasons": spec["violations"]}
    if active_spec is None:
        score += 2; reasons.append("new app/environment")
    else:
        old, new = active_spec["compose"]["services"], spec["compose"]["services"]
        if set(old) != set(new):
            score += 2; reasons.append(active_spec.get("_unreadable") or "services added/removed")
        changed_imgs = [s for s in new if s in old and old[s].get("image") != new[s].get("image")]
        if changed_imgs:
            score += 1; reasons.append(f"image change: {', '.join(changed_imgs)}")
        if any(old[s].get("environment") != new[s].get("environment") for s in new if s in old):
            score += 1; reasons.append("environment variables changed")
        if active_spec.get("secrets_sha256") != spec.get("secrets_sha256"):
            score += 1; reasons.append("secrets changed")
        oe, ne = active_spec["env_config"], spec["env_config"]
        for points, why in __import__("hostclaims").risks(_SELF, ctx, spec, active_spec):
            score += points; reasons.append(why)
        if parse_size(ne["memory"]) > parse_size(oe["memory"]) or float(ne["cpus"]) > float(oe["cpus"]):
            score += 1; reasons.append("resource limits increased")
        if ne["strategy"] == "recreate" or oe["strategy"] == "recreate":
            score += 1; reasons.append("recreate strategy (brief downtime)")
    if not spec["env_config"].get("preview") and spec["env"] == "production":
        score += 1; reasons.append("production environment")
    import datastate
    kind, need_approval = datastate.declared(spec), False
    if kind in datastate.HARD and active_spec is not None:
        # the running release keeps serving while the release command runs (and during the switch): a person decides
        import canary as _canary
        if _canary.settings(spec["env_config"]) is not None:
            return {"score": 99, "level": "blocked", "reasons": reasons + [
                f"declares {datastate.a(kind)} migration under a canary: the previous release serves most requests on the same "
                "database while the canary runs, and a canary's point is a retreat this migration does not allow "
                "(deploy it without canary, with approval: docs/rollback.md, \"Migration declarations\")"]}
        need_approval = True
        score += 5; reasons.append(f"declares {datastate.a(kind)} migration: the running release serves on the database while it "
                                   "runs, and going back needs a person" + (" and possibly a restore (take a backup "
                                   "first)" if kind == "irreversible" else ""))
    import canary as _can
    import epochs
    seen = epochs.admission(_SELF, ctx, spec, active_spec, _can.settings(spec["env_config"]) is not None)
    if seen and seen.get("blocked"):
        return {"score": 99, "level": "blocked", "reasons": reasons + [seen["blocked"]]}
    import rehearse
    for why in filter(None, ((seen or {}).get("reason"), rehearse.admission(_SELF, ctx, spec, active_spec))):
        need_approval = True
        score += 5; reasons.append(why)
    cap = capacity_check(ctx, spec, active_spec)
    if not cap["ok"]:
        return {"score": 99, "level": "blocked", "reasons": reasons + [cap["reason"]], "capacity": cap}
    if cap["headroom_pct"] < 15:
        score += 3; reasons.append(f"low memory headroom after deploy ({cap['headroom_pct']:.0f}%)")
    level = "low" if score <= 2 else "medium" if score <= 4 else "high"
    return {"score": score, "level": level, "reasons": reasons, "capacity": cap,
            **({"approval_required": True} if need_approval else {})}


def committed_memory(ctx: Ctx, exclude: tuple[str, str] | None = None) -> int:
    import services as _svc
    total = sum(parse_size(s["memory"]) for s in _svc.all_services(ctx) if not s.get("stopped"))  # stopped: nothing reserved
    for app, env in all_active(ctx):
        if exclude and (app, env) == exclude:
            continue
        act = ctx.active(app, env)
        if not act:          # removed concurrently (destroy/gc) since all_active() listed it
            continue
        spec = stored_spec(ctx, app, env, act["release"])
        if spec:
            total += services_memory(spec["compose"], spec["env_config"])
    import canary as _canary                     # a canary runs beside its previous release
    for app, env, st in (_canary.all_running(_SELF, ctx) if ctx is not None else []):
        if exclude and (app, env) == exclude:
            continue
        spec = stored_spec(ctx, app, env, st["release"])
        if spec:
            total += services_memory(spec["compose"], spec["env_config"])
    return total


def capacity_check(ctx: Ctx, spec: dict, active_spec: dict | None) -> dict:
    budget = parse_size(ctx.p["memory_budget"])
    others = committed_memory(ctx, exclude=(spec["app"], spec["env"]))
    new = services_memory(spec["compose"], spec["env_config"])
    old = services_memory(active_spec["compose"], active_spec["env_config"]) if active_spec else 0
    transient = others + new + (old if spec["env_config"]["strategy"] in ("blue-green", "canary") else 0)
    steady = others + new
    ok = transient <= budget
    reason = "" if ok else f"memory admission denied: peak {fmt_bytes(transient)} > budget {fmt_bytes(budget)}"
    if ok and spec["env_config"].get("preview"):  # previews share their own budget: a PR never starves production
        pbudget = parse_size(ctx.p.get("preview_budget", "1536m"))
        pused = 0
        for a, e in all_active(ctx):
            if PREVIEW_RE.match(e) and (a, e) != (spec["app"], spec["env"]):
                act_ = ctx.active(a, e)
                ps = stored_spec(ctx, a, e, act_["release"]) if act_ else None
                pused += services_memory(ps["compose"], ps["env_config"]) if ps else 0
        if pused + new > pbudget:
            ok, reason = False, f"preview budget exhausted: {fmt_bytes(pused + new)} > {fmt_bytes(pbudget)}"
    return {"ok": ok, "budget": budget, "steady": steady, "transient_peak": transient,
            "headroom_pct": 100 * (budget - steady) / budget, "reason": reason}


def all_active(ctx: Ctx) -> list[tuple[str, str]]:
    out = []
    base = ctx.state / "apps"
    if base.is_dir():
        for a in sorted(base.iterdir()):
            for e in sorted(a.iterdir()) if a.is_dir() else []:
                if (e / "active.json").exists():
                    out.append((a.name, e.name))
    return out


# ------------------------------------------------------------------------- releases as they are kept: storedrelease.py

def persist_release(ctx: Ctx, spec: dict, override: dict) -> Path:
    import storedrelease
    return storedrelease.persist_release(_SELF, ctx, spec, override)


# ---- what a process outside the broker's sandbox runs ----
def exec_root(ctx: Ctx) -> Path:
    import storedrelease
    return storedrelease.exec_root(ctx)


def _private_dir(d: Path) -> None:
    import storedrelease
    return storedrelease._private_dir(_SELF, d)


def stage_release(ctx: Ctx, spec: dict, override: dict | None = None) -> Path:
    import storedrelease
    return storedrelease.stage_release(_SELF, ctx, spec, override)


def stage_files(ctx: Ctx, project: str, compose: dict, override: dict) -> Path:
    import storedrelease
    return storedrelease.stage_files(_SELF, ctx, project, compose, override)


def stage_extra(ctx: Ctx, xdir: Path, name: str, body: dict) -> Path:
    import storedrelease
    return storedrelease.stage_extra(_SELF, ctx, xdir, name, body)


def unstage_release(ctx: Ctx, project: str) -> None:
    import storedrelease
    return storedrelease.unstage_release(ctx, project)


# ---- what root takes from a stored release ----


def id_of(spec: dict) -> str:
    import storedrelease
    return storedrelease.id_of(_SELF, spec)


def legacy_releases_path(ctx: Ctx) -> Path:
    import storedrelease
    return storedrelease.legacy_releases_path(ctx)


def stored_release_problems(ctx: Ctx, app: str, env: str, rid: str, spec: dict, ct: bytes | None) -> list[str]:
    import storedrelease
    return storedrelease.stored_release_problems(_SELF, ctx, app, env, rid, spec, ct)


def release_integrity(ctx: Ctx) -> dict:
    import storedrelease
    return storedrelease.release_integrity(_SELF, ctx)


def seal_legacy(ctx: Ctx, again: bool = False) -> dict:
    import storedrelease
    return storedrelease.seal_legacy(_SELF, ctx, again)


def stored_spec(ctx: Ctx, app: str, env: str, rid: str) -> dict | None:
    import storedrelease
    return storedrelease.stored_spec(_SELF, ctx, app, env, rid)


def load_release(ctx: Ctx, app: str, env: str, rid: str) -> dict:
    import storedrelease
    return storedrelease.load_release(_SELF, ctx, app, env, rid)


def rotate_history(path: Path, max_bytes: int = 1_000_000, keep_lines: int = 1000, keep=None) -> None:
    import storedrelease
    return storedrelease.rotate_history(_SELF, path, max_bytes, keep_lines, keep)


def tail_lines(path: Path, limit: int = 1_000_000, max_lines: int = 20_000) -> list[str]:
    import storedrelease
    return storedrelease.tail_lines(_SELF, path, limit, max_lines)


def record(ctx: Ctx, spec: dict, result: str, **kv) -> None:
    import storedrelease
    return storedrelease.record(_SELF, ctx, spec, result, **kv)


def once_per(ctx: Ctx, app: str, env: str, key: str, window: int = 3600) -> bool:
    import storedrelease
    return storedrelease.once_per(_SELF, ctx, app, env, key, window)


# ---- what happens to a release (transitions.py) ----
JOURNAL = "deploy.json"      # beside an environment's records while a deploy is at work


def journal(ctx: Ctx, app: str, env: str, **data) -> None:
    import transitions
    return transitions.journal(_SELF, ctx, app, env, **data)


def journal_clear(ctx: Ctx, app: str, env: str) -> None:
    import transitions
    return transitions.journal_clear(_SELF, ctx, app, env)


def routes_from_state(ctx: Ctx, override: dict | None = None) -> dict:
    import transitions
    return transitions.routes_from_state(_SELF, ctx, override)


IPV4_DIAL_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}:\d{1,5}$")


def with_addresses(ctx: Ctx, routes: dict) -> dict:
    import transitions
    return transitions.with_addresses(_SELF, ctx, routes)


def refresh_live(ctx: Ctx) -> list[str]:
    import transitions
    return transitions.refresh_live(_SELF, ctx)


def teardown(ctx: Ctx, app: str, env: str, rid: str, project: str | None = None) -> None:
    import transitions
    return transitions.teardown(_SELF, ctx, app, env, rid, project)


EVIDENCE_KEPT = "evidence-kept.json"


def stop_release(ctx: Ctx, app: str, env: str, rid: str) -> None:
    import transitions
    return transitions.stop_release(_SELF, ctx, app, env, rid)


def tmpfs_lost(ctx: Ctx, c: dict) -> bool:
    import transitions
    return transitions.tmpfs_lost(ctx, c)


def release_healthy(app: str, env: str, rid: str, expected: int) -> bool:
    import transitions
    return transitions.release_healthy(_SELF, app, env, rid, expected)


def recover(ctx: Ctx) -> list[str]:
    import transitions
    return transitions.recover(_SELF, ctx)


def converge_routes(ctx: Ctx) -> list[str]:
    import transitions
    return transitions.converge_routes(_SELF, ctx)


def gc(ctx: Ctx) -> list[str]:
    import transitions
    return transitions.gc(_SELF, ctx)


def note_retry(ctx: Ctx, app: str, env: str, rid: str) -> float:
    import transitions
    return transitions.note_retry(_SELF, ctx, app, env, rid)


def retry_due(ctx: Ctx, app: str, env: str, rid: str) -> bool:
    import transitions
    return transitions.retry_due(_SELF, ctx, app, env, rid)


def supersede_canary(ctx: Ctx, app: str, env: str, rid: str, running: dict) -> str | None:
    import transitions
    return transitions.supersede_canary(_SELF, ctx, app, env, rid, running)


def deploy(ctx: Ctx, spec: dict, *, source: str, approve: bool = False, reason: str = "deploy", ahead=None) -> str:
    import transitions
    return transitions.deploy(_SELF, ctx, spec, source=source, approve=approve, reason=reason, ahead=ahead)


def prune_releases(ctx: Ctx, app: str, env: str) -> None:
    import transitions
    return transitions.prune_releases(_SELF, ctx, app, env)


def resolve_rid(ctx: Ctx, app: str, env: str, ref: str) -> str:
    import transitions
    return transitions.resolve_rid(_SELF, ctx, app, env, ref)


class RollbackHeld(PctlError):
    """A rollback that would put older code on a database schema it never ran with (datastate.py)."""

    def __init__(self, msg: str, check: dict, hint: str | None = None):
        super().__init__(msg, hint=hint)
        self.check = check


def schema_check(ctx: Ctx, app: str, env: str, spec: dict) -> dict:
    import transitions
    return transitions.schema_check(_SELF, ctx, app, env, spec)


def releases_left(ctx: Ctx, app: str, env: str, target: str) -> list[dict | None]:
    import transitions
    return transitions.releases_left(_SELF, ctx, app, env, target)


def kinds_left(ctx: Ctx, app: str, env: str, target: str) -> list[str]:
    import transitions
    return transitions.kinds_left(_SELF, ctx, app, env, target)


def active_spec_env(ctx: Ctx, app: str, env: str) -> dict:
    import transitions
    return transitions.active_spec_env(_SELF, ctx, app, env)


def rollback(ctx: Ctx, app: str, env: str, to: str | None = None, reason: str = "manual",
             schema_changed_ok: bool = False) -> str:
    import transitions
    return transitions.rollback(_SELF, ctx, app, env, to, reason, schema_changed_ok)


def destroy(ctx: Ctx, app: str, env: str, purge_volumes: bool = False) -> None:
    import transitions
    return transitions.destroy(_SELF, ctx, app, env, purge_volumes)


# -------------------------------------------- the desired state: signers.py, hostfacts.py, publicname.py, reconcile.py

def git(ctx: Ctx, *args: str, check: bool = True, timeout: int = 300) -> subprocess.CompletedProcess:
    import signers
    return signers.git(_SELF, ctx, *args, check=check, timeout=timeout)


def ssh_signed_by_allowed(ctx: Ctx, repo: Path, rev: str) -> str | None:
    import signers
    return signers.ssh_signed_by_allowed(_SELF, ctx, repo, rev)


def commit_trust(ctx: Ctx, repo: Path, rev: str, last: str = "", depth: int = 0) -> dict:
    import signers
    return signers.commit_trust(_SELF, ctx, repo, rev, last, depth)


def signer_key_facts(ctx: Ctx) -> dict:
    import signers
    return signers.signer_key_facts(_SELF, ctx)


def gitops_status(ctx: Ctx) -> dict:
    import signers
    return signers.gitops_status(_SELF, ctx)


WATCH_PATH_RE = re.compile(r"/[A-Za-z0-9._~/%-]{0,255}")


def external_watch(ctx: Ctx, max_age: int = 600, force: bool = False) -> dict:
    import hostfacts
    return hostfacts.external_watch(_SELF, ctx, max_age, force)


def network_intel(ctx: Ctx, max_age: int = 600, force: bool = False, probe: bool = True, probe_age: int = 3600) -> dict:
    import hostfacts
    return hostfacts.network_intel(_SELF, ctx, max_age, force, probe, probe_age)


def other_workloads() -> list[dict]:
    import hostfacts
    return hostfacts.other_workloads(_SELF)


def host_changes(old: dict, new: dict) -> list[str]:
    import hostfacts
    return hostfacts.host_changes(old, new)


def host_profile(ctx: Ctx, measure: bool = False) -> dict | None:
    import hostfacts
    return hostfacts.host_profile(_SELF, ctx, measure)


def host_pg_hints(ctx: Ctx) -> dict:
    import hostfacts
    return hostfacts.host_pg_hints(_SELF, ctx)


def host_watch(ctx: Ctx) -> list[dict]:
    import hostfacts
    return hostfacts.host_watch(_SELF, ctx)


def request_path(ctx: Ctx) -> dict:
    import hostfacts
    return hostfacts.request_path(_SELF, ctx)


def crypto_posture(ctx: Ctx) -> dict:
    import hostfacts
    return hostfacts.crypto_posture(_SELF, ctx)


def readiness(ctx: Ctx) -> dict:
    import hostfacts
    return hostfacts.readiness(_SELF, ctx)


EDGE_STATE = "integrations/edge-domain.json"        # until 0.25 beside the state tree's other records
TUNNEL_TOKEN = Path("/etc/paas/keys/tunnel/token")      # ReadWritePaths for the console (review BR-20)


def edge_state(ctx: Ctx) -> dict:
    st = read_json(ctx.state / EDGE_STATE, {}) or read_json(ctx.state / "edge-domain.json", {}) or {}
    return {} if set(st) == {"domain", "verify"} and st["domain"] != ctx.p.get("edge_domain") else st   # up to 0.26 a mere look at a name was kept


def vault_action(ctx: Ctx, args, who: str) -> dict:
    import publicname
    return publicname.vault_action(_SELF, ctx, args, who)


def vault_human(action: str, r: dict) -> str | None:
    import publicname
    return publicname.vault_human(_SELF, action, r)


def access_action(ctx: Ctx, args, who: str) -> dict:
    import publicname
    return publicname.access_action(_SELF, ctx, args, who)


def domain_action(ctx: Ctx, action: str, domain: str | None, emails: list[str], who: str) -> dict:
    import publicname
    return publicname.domain_action(_SELF, ctx, action, domain, emails, who)


def read_text(p: Path) -> str | None:
    with contextlib.suppress(OSError, UnicodeDecodeError):
        return safefs.read_bounded(p).decode()
    return None


LINES_MAX = 100_000      # more than any record file root keeps (its largest, the ledger, compacts at 4 MiB)
HISTORY_TAIL, HISTORY_LINES = 4 << 20, 20_000    # a release history: root cuts it back at 1 MB
EVENTS_TAIL = 8 << 20    # the events: root moves the file aside at 5 MB


def read_lines(p: Path, strict: bool = False, tail: int | None = None, max_lines: int = LINES_MAX) -> list[str]:
    """A JSON-lines file's newest lines, at most `max_lines`; [] when it is missing or not a file root should read
    (bounded, non-blocking). With `tail`, only the file's last `tail` bytes are read. strict=True raises
    safefs.Unreadable for a file that is there but cannot be read (too large, a FIFO, a directory) or that holds more
    than `max_lines` lines (more than root ever keeps there: dropping the oldest could change a decision), for callers
    that must not take "unreadable" for "empty" (the release-command ledger). The lines are found from the
    file's end, so their number, not the file's, is what reading costs."""
    try:
        if tail and not strict:
            data = safefs.read_tail(p, tail, _UNTRUSTED_TREES)
        else:
            data = safefs.read_bounded(p)
        if strict and data.count(b"\n") > max_lines:
            raise safefs.Unreadable(errno.EFBIG, f"more than {max_lines} lines, more than root keeps there")
    except FileNotFoundError:
        return []
    except (safefs.Unreadable, safefs.LinkRefused, IsADirectoryError) as e:
        if strict:
            raise safefs.Unreadable(e.errno, f"{p}: {e.strerror or type(e).__name__}") from e
        log("warn", "unreadable state file ignored", path=str(p), error=type(e).__name__)
        return []
    return [b.decode("utf-8", "replace") for b in safefs.last_lines(data, max_lines)]


def sync_repo(ctx: Ctx) -> str:
    import desired
    return desired.sync_repo(_SELF, ctx)


def applied_floor(ctx: Ctx) -> Path:
    """Where root records the commit it last applied: below its git home, which the broker cannot write. The first
    run after an upgrade from 0.20 adopts the state tree's copy once (what 0.20 itself would have trusted)."""
    if gittrust.sandboxed():
        return ctx.state / "last_commit"
    floor = ctx.git_home / "last_commit"
    if not floor.exists():
        old = read_text(ctx.state / "last_commit")
        if old and re.fullmatch(r"[0-9a-f]{40}\s*", old):
            try:
                gittrust.ensure_home(ctx)
            except gittrust.GitTrustError as e:
                raise PctlError(str(e)) from e
            write_atomic(floor, old.strip() + " adopted\n")   # a floor, not proof: its signature is checked once
    return floor


def desired_targets(ctx: Ctx, repo: Path, errors: list | None = None) -> list[tuple[str, str, dict | None]]:
    """What Git asks for, in the order reconcile visits it: an app's environments in their delivery order (staging
    before production), then its previews. One broken app manifest must not stop GitOps for the others.
    The preview limit refuses new previews; one that is live keeps its place (the first five by name stayed,
    so a file for pr-10 took the place of a running pr-9, and its volumes with it)."""
    import holds
    out = []
    max_prev = int(ctx.policy.get("max_previews_per_app", 5))
    for app in list_apps(repo):
        try:
            paas = load_paas(repo, app)
            out += [(app, env, None) for env in holds.in_order(paas)]
            previews = list_previews(repo, app)
            ended = [n for n, pv in previews.items() if preview_expired(pv)]        # passed on: reconcile removes them
            live = [n for n in previews if n not in ended and ctx.active(app, n)]
            new = sorted((n for n in previews if n not in (*ended, *live)), key=lambda n: (len(n), n), reverse=True)
            room = max(0, max_prev - len(live))                                     # the newest pull requests first
            for name in sorted({*ended, *live, *new[:room]}):
                out.append((app, name, previews[name]))
            for name in new[room:]:
                if errors is not None:
                    errors.append(f"{app}/{name}: not deployed: {max_prev} previews are the limit (max_previews_per_app "
                                  f"in policy.toml), and {len(live) + room} have a place; it is deployed when one ends")
        except Exception as e:
            if errors is not None:
                errors.append(f"{app}: {str(e).removeprefix(f'{app}: ')}")
            log("error", "app manifest unreadable", app=app, error=str(e)[:200])
    return out


def preview_expired(pv: dict) -> bool:
    exp = pv.get("expires")
    if not exp:
        return False
    try:
        if isinstance(exp, dt.datetime):
            t = exp if exp.tzinfo else exp.replace(tzinfo=dt.timezone.utc)
        elif isinstance(exp, dt.date):  # TOML bare date: expires at the end of that day
            t = dt.datetime.combine(exp, dt.time.max, dt.timezone.utc)
        else:
            t = dt.datetime.fromisoformat(str(exp).replace("Z", "+00:00"))
            t = t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)
    except (TypeError, ValueError):
        return True  # unparseable expiry: treat as expired rather than running forever
    return t < dt.datetime.now(dt.timezone.utc)


def desired_state_failed(ctx: Ctx, app: str, env: str, commit: str | None, e: Exception) -> None:
    import desired
    desired.cannot_build(_SELF, ctx, app, env, commit, e)


UNBUILT = "sha256:" + "0" * 64      # the image digest of an app whose first image is still to be built (Launch wizard)


def awaits_first_image(spec: dict) -> bool:
    """A service still names the not-yet-built digest: nothing can be pulled. Autodeploy (or CI) pins the real one;
    until then the environment waits instead of failing a deploy every few minutes."""
    return any(str((svc or {}).get("image", "")).endswith("@" + UNBUILT)
               for svc in (spec.get("compose") or {}).get("services", {}).values())


def reconcile(ctx: Ctx, *, retry_failed: bool = False, turn=None) -> dict:
    import desired
    return desired.reconcile(_SELF, ctx, retry_failed=retry_failed, turn=turn)


# ---------------------------------------------------------------------------------------------------------- healing.py

def watchdog(ctx: Ctx) -> dict:
    import healing
    return healing.watchdog(_SELF, ctx)


# --------------------------------------------------------------------------------------------------------- exposure.py

def managed_public(ctx: Ctx) -> set[tuple[str, int]]:
    import exposure
    return exposure.managed_public(ctx)


def audit(ctx: Ctx, emit: bool = True) -> dict:
    import exposure
    return exposure.audit(_SELF, ctx, emit)


def drift(ctx: Ctx) -> dict:
    import exposure
    return exposure.drift(_SELF, ctx)


# --------------------------------------------------------------------------------------------------------- overview.py

AUTOMATION_JOBS = ("reconcile", "watchdog", "metrics", "backup", "audit", "maintenance", "vault", "autodeploy", "jobs",
                   "image-gc", "proof")


def automation(ctx: Ctx) -> dict:
    import overview
    return overview.automation(_SELF, ctx)


def automation_paused(ctx: Ctx) -> dict[str, dict]:
    import overview
    return overview.automation_paused(_SELF, ctx)


def automation_set(ctx: Ctx, job: str, pause: bool, reason: str = "") -> dict:
    import overview
    return overview.automation_set(_SELF, ctx, job, pause, reason)


def status(ctx: Ctx) -> dict:
    import overview
    return overview.status(_SELF, ctx)


def capacity(ctx: Ctx, st: dict | None = None) -> dict:
    import overview
    return overview.capacity(_SELF, ctx, st)


def dashboard(ctx: Ctx) -> Path:
    import overview
    return overview.dashboard(_SELF, ctx)


# ------------------------------------------------------------------------------ backupstate.py; the runs: backuprun.py

def backup_env(ctx: Ctx) -> dict:
    import backupstate
    return backupstate.backup_env(_SELF, ctx)


def backup_repository(vals: dict, when: dt.datetime | None = None) -> str:
    import backupstate
    return backupstate.backup_repository(vals, when)


def lock_rules(start: dt.date, months: int, lock_days: int) -> dict:
    import backupstate
    return backupstate.lock_rules(_SELF, start, months, lock_days)


def recovery_overview(ctx: Ctx) -> dict:
    import backupstate
    return backupstate.recovery_overview(_SELF, ctx)


def _snapshots(ctx: Ctx) -> list[dict]:
    import backupstate
    return backupstate._snapshots(_SELF, ctx)


def try_build_config(app: str, paas: dict, dockerfile: str | None) -> dict:
    import backupstate
    return backupstate.try_build_config(_SELF, app, paas, dockerfile)


def backup_run(ctx: Ctx) -> dict:
    import backupstate
    return backupstate.backup_run(_SELF, ctx)


def backup_verify(ctx: Ctx, timeout: int = 7200, whole: bool = False) -> dict:
    import backupstate
    return backupstate.backup_verify(_SELF, ctx, timeout, whole)


def backup_ledger_data(ctx: Ctx, take_over: bool = False) -> dict:
    import backupstate
    return backupstate.backup_ledger_data(_SELF, ctx, take_over)


def backup_record(ctx: Ctx) -> dict:
    import backupstate
    return backupstate.backup_record(_SELF, ctx)


def backups_judged(ctx: Ctx) -> dict:
    import backupstate
    return backupstate.backups_judged(_SELF, ctx)


def backup_lock_check(ctx: Ctx) -> dict | None:
    import backupstate
    return backupstate.backup_lock_check(_SELF, ctx)


def backup_note(ctx: Ctx, kind: str, **fields) -> None:
    import backupstate
    return backupstate.backup_note(_SELF, ctx, kind, **fields)


def backup_target(repo: str, monthly: bool = False) -> dict:
    import backupstate
    return backupstate.backup_target(repo, monthly)


def offsite_status(ctx: Ctx) -> dict | None:
    import backupstate
    return backupstate.offsite_status(_SELF, ctx)


def offsite_copy(ctx: Ctx, max_age_h: float = 36) -> dict | None:
    import backupstate
    return backupstate.offsite_copy(_SELF, ctx, max_age_h)


def backup_status(ctx: Ctx) -> dict:
    import backupstate
    return backupstate.backup_status(_SELF, ctx)


def recovery_key_digests(ctx: Ctx) -> dict:
    import backupstate
    return backupstate.recovery_key_digests(ctx)


def in_broker() -> bool:
    import backupstate
    return backupstate.in_broker()


def key_present(key: Path | str) -> bool:
    import backupstate
    return backupstate.key_present(_SELF, key)


def backup_facts(ctx: Ctx) -> dict:
    import backupstate
    return backupstate.backup_facts(_SELF, ctx)


def record_backup_facts(ctx: Ctx) -> dict:
    import backupstate
    return backupstate.record_backup_facts(_SELF, ctx)


def kit_bytes(ctx: Ctx, readme: str | None = None) -> tuple[bytes, str]:
    import backupstate
    return backupstate.kit_bytes(_SELF, ctx, readme)


def recovery_kit(ctx: Ctx, to: str | None, passphrase: bool, out: Path | None, drill: bool = False) -> dict:
    import backupstate
    return backupstate.recovery_kit(_SELF, ctx, to, passphrase, out, drill)


MANIFEST_TAG = "manifest-sha256-"


def backup_restore_test(ctx: Ctx) -> dict:
    import backupstate
    return backupstate.backup_restore_test(_SELF, ctx)


# ------------------------------------------------------------------------------------- the server's start: hostboot.py

def edge_up(ctx: Ctx, server=None) -> None:
    import hostboot
    return hostboot.edge_up(_SELF, ctx, server)


def _sha256(path: Path) -> str:
    import hostboot
    return hostboot._sha256(_SELF, path)


def tunnel_binary(ctx: Ctx) -> dict:
    import hostboot
    return hostboot.tunnel_binary(_SELF, ctx)


def ingress_binary(ctx: Ctx) -> dict:
    import hostboot
    return hostboot.ingress_binary(_SELF, ctx)


def fenced_now(ctx: Ctx, renew=None) -> dict | None:
    import hostboot
    return hostboot.fenced_now(_SELF, ctx, renew)


def fence_registry(ctx: Ctx) -> bool:
    import hostboot
    return hostboot.fence_registry(_SELF, ctx)


def boot(ctx: Ctx) -> dict:
    import hostboot
    return hostboot.boot(_SELF, ctx)


def boot_convergence(ctx: Ctx, wait: float = 90, down: tuple = ()) -> dict:
    import hostboot
    return hostboot.boot_convergence(_SELF, ctx, wait, down)


# ------------------------------------------------------------------------------------------------------- readmodels.py
# Used by the CLI, the console API and MCP. Read-only; expensive checks are cached on tmpfs.

def fault(point: str) -> None:
    import readmodels
    return readmodels.fault(_SELF, point)


def step(ctx: Ctx, stage: str, detail: str = "") -> None:
    import readmodels
    return readmodels.step(ctx, stage, detail)


def cached(ctx: Ctx, key: str, ttl: float, fn, stale: float = 0):
    import readmodels
    return readmodels.cached(_SELF, ctx, key, ttl, fn, stale)


def audit_cached(ctx: Ctx, ttl: float) -> dict:
    import readmodels
    return readmodels.audit_cached(_SELF, ctx, ttl)


def drift_cached(ctx: Ctx, ttl: float) -> dict:
    import readmodels
    return readmodels.drift_cached(_SELF, ctx, ttl)


def cached_only(ctx: Ctx, key: str, max_age: float):
    import readmodels
    return readmodels.cached_only(_SELF, ctx, key, max_age)


def read_events(ctx: Ctx, n: int = 200) -> list[dict]:
    import readmodels
    return readmodels.read_events(_SELF, ctx, n)


def app_journal(ctx: Ctx, app: str, env: str, service: str | None, n: int, fmt: str = "short-iso") -> str:
    import readmodels
    return readmodels.app_journal(_SELF, ctx, app, env, service, n, fmt)


def journal_redactor(ctx: Ctx):
    import readmodels
    return readmodels.journal_redactor(_SELF, ctx)


def read_logs(ctx: Ctx, app: str, env: str, service: str | None, n: int) -> list[str]:
    import readmodels
    return readmodels.read_logs(_SELF, ctx, app, env, service, n)


def public_release(spec: dict) -> dict:
    import readmodels
    return readmodels.public_release(spec)


def backup_age_h(ctx: Ctx) -> float | None:
    import readmodels
    return readmodels.backup_age_h(_SELF, ctx)


def alert_findings(ctx: Ctx, findings: list[dict], at: float | None = None) -> dict:
    import readmodels
    return readmodels.alert_findings(_SELF, ctx, findings, at)


def environment_report(ctx: Ctx) -> dict:
    import readmodels
    return readmodels.environment_report(_SELF, ctx)


def home_settings_left(ctx: Ctx) -> list[str]:
    import readmodels
    return readmodels.home_settings_left(ctx)


def doctor_findings(ctx: Ctx, st: dict | None = None, cap: dict | None = None, fast: bool = False) -> list[dict]:
    import readmodels
    return readmodels.doctor_findings(_SELF, ctx, st, cap, fast)


def signals_store(ctx: Ctx, minutes: int) -> dict:
    import readmodels
    return readmodels.signals_store(_SELF, ctx, minutes)


def signals_data(ctx: Ctx, app: str, env: str, minutes: int = 60) -> dict:
    import readmodels
    return readmodels.signals_data(_SELF, ctx, app, env, minutes)


def traffic_data(ctx: Ctx, minutes: int = 30) -> dict:
    import readmodels
    return readmodels.traffic_data(_SELF, ctx, minutes)


def approve(ctx: Ctx, app: str, env: str, rid: str) -> str:
    import readmodels
    return readmodels.approve(_SELF, ctx, app, env, rid)


# -------------------------------------------------------------------------------------------------------- confirmed.py
ACTION_TTL = 900


def request_action(ctx: Ctx, kind: str, app: str, env: str, to: str | None, by: str) -> dict:
    import confirmed
    return confirmed.request_action(_SELF, ctx, kind, app, env, to, by)


def confirm_action(ctx: Ctx, aid: str) -> dict:
    import confirmed
    return confirmed.confirm_action(_SELF, ctx, aid)


def list_actions(ctx: Ctx) -> list[dict]:
    import confirmed
    return confirmed.list_actions(_SELF, ctx)


# ------------------------------------------------------------------------------------------ who may run what: roles.py
# Roles and the table of who may run what are in roles.py (re-exported here: pctl.caller, pctl.required_role, ...).
from roles import ROLES, GROUP_ROLE, CMD_ROLE, ACTION_ROLE, MCP_ROLE, required_role, caller, own_user_may   # noqa: E402,F401


# -------------------------------------------------------------------------------------------- the command line: cli.py

def cmd_plan_data(ctx: Ctx, app: str | None, env: str | None, by_hand: bool = False) -> dict:
    import starter
    return starter.cmd_plan_data(_SELF, ctx, app, env, by_hand)


def situation_brief(ctx: Ctx, max_age: float = 900, refresh_after: float | None = None) -> dict:
    import starter
    return starter.situation_brief(_SELF, ctx, max_age, refresh_after)


def explain(ctx: Ctx, app: str, env: str) -> dict:
    import starter
    return starter.explain(_SELF, ctx, app, env)


def init_project(src: Path, name: str, write: bool) -> dict:
    import starter
    return starter.init_project(_SELF, src, name, write)


# The command line itself (arguments, help texts, dispatch) is cli.py. These names stay here for everything that
# calls pctl.py (the installed /usr/local/sbin/pctl, tests, older tools).
class _ThisModule:
    """This module as cli.py and the modules it calls see it: these very globals, also when a second copy of
    pctl.py was loaded under the same name (tests do), where sys.modules would name the other copy."""
    __slots__ = ()

    def __getattr__(self, name):
        try:
            return _GLOBALS[name]
        except KeyError:
            raise AttributeError(name) from None

    def __setattr__(self, name, value):
        _GLOBALS[name] = value


_GLOBALS = globals()
_SELF = _ThisModule()      # this module for the modules it hands itself to (also when loaded under no name: tests)


def _cli():
    import cli
    cli.bind(_ThisModule())
    return cli


def main(argv: list[str] | None = None) -> int:
    return _cli().main(argv)


def build_parser() -> argparse.ArgumentParser:
    return _cli().build_parser()


def __getattr__(name: str):
    if name in ("HELP", "EXAMPLES"):
        return getattr(_cli(), name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


if __name__ == "__main__":       # a checkout: python3 pctl/pctl.py ... (installed, /usr/local/sbin/pctl is pctl/entry.py)
    sys.modules.setdefault("pctl", sys.modules[__name__])     # `import pctl` in this run: this module, not a second copy
    sys.exit(main())
