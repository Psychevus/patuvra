"""Builds on this server: push-to-deploy with no CI service in the loop.

An app whose [autodeploy] table says `build = "server"` is built here, on push, the way hosted platforms build. The
host already reads each branch head itself (read-only deploy key, autodeploy.py). For a head with no image it queues
a build, and the build worker (paas-build.service) runs it:

    git archive of exactly that commit ─► throwaway VM: fresh system disk, the app's own cache disk ─► BuildKit
    ─► OCI archive back over SSH ─► each blob checked against its digest ─► loopback registry
    ─► autodeploy checks the image again (tree, repository, commit, processor) ─► the normal deploy

The VM:
  * A KVM guest, started for one build and stopped after it, run by an unprivileged user in its own systemd unit with
    a memory ceiling and a low CPU and I/O weight, so serving traffic keeps priority over a build.
  * Its system disk is a new copy-on-write layer over a prepared base each time, so nothing a build leaves behind
    reaches the next one. Only BuildKit's layer cache persists, on a disk of that app's own: one app's build never
    touches another app's cache.
  * It has the internet (package registries) but not the host's private side: no loopback services, no Docker
    networks, no private ranges. An nftables table scoped to the VM's unit holds that, loaded before the guest runs.
  * It never holds a key. The deploy key stays on the host (the source goes in as a tar of one commit), the image
    comes back as a file, and the only values it gets are the app's browser-visible build variables (build_env).

The base is Ubuntu's cloud image (checked against Ubuntu's signed checksums) with Docker and Buildx from Ubuntu's
archive. `pctl build setup` prepares it, and the worker prepares it again when it is older than build_base_max_days
(default 30), so security updates reach the builder.

Builds can run on another machine as well, over a pinned SSH link (docs/remote-builds.md): buildaway.py is this server's
end of it, buildserve.py that machine's, and what isolates the build there is this module.

A host without hardware virtualization can opt in to a container instead (platform.toml build_isolation =
"container", then `pctl build setup`): rootless BuildKit, pinned by digest, in a throwaway container inside Docker's
remapped user namespace, on a network of its own with the same firewall rules. It shares the host's kernel, so it is
weaker than the VM; docs/autodeploy.md says exactly how.

Records: /var/lib/paas-build/records/<app>.json (newest first), logs in /var/lib/paas-build/logs/<app>/.
"""
from __future__ import annotations

import contextlib
import datetime
import fcntl
import hashlib
import io
import ipaddress
import json
import os
import pwd
import re
import shlex
import shutil
import socket
import stat
import subprocess
import tarfile
import time
from pathlib import Path
from words import plural
import brokeraccess
import buildaway
import buildcache
import buildwhy
import clock
import desired
import leftout
import machine
import making
import safefs
import unittime

# the build tree is written by others (the build VM's user owns run/ and cache/; the console broker wrote all of
# it up to 0.23): every write of the worker below it goes through safefs, and its tools' outputs through _fresh
_TREES: set[Path] = set()

ROOT = "/var/lib/paas-build"
UNIT = "paas-build-vm"
WORKER_UNIT = "paas-build.service"
TABLE = "paas_buildhost"
USER = "paas-build"
MAC = "52:54:00:5a:b1:1d"
CLOUD = "https://cloud-images.ubuntu.com/releases/24.04/release"
CLOUD_IMG = f"ubuntu-24.04-server-cloudimg-{machine.ARCH}.img"
KEYRING = "/usr/share/keyrings/ubuntu-cloudimage-keyring.gpg"
QEMU = machine.QEMU.get(machine.ARCH, machine.QEMU["amd64"])
LOCAL_REGISTRY = "127.0.0.1:5000"
HEX40 = re.compile(r"^[0-9a-f]{40}$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
REL_PATH = re.compile(r"^(?!/)(?!.*(?:^|/)\.\.(?:/|$))[A-Za-z0-9._/@+-]{1,200}$")
RECIPE_DIR = "recipe"             # in the build's work folder, beside src/: a recipe's Dockerfile and files
RECIPE_CTX = "recipe"             # the named build context its Dockerfile copies from (recipes.RECIPE)
TARGET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$")
ENV_NAME = re.compile(r"^[A-Z][A-Z0-9_]*$")
QUEUE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}(?:--pr-[0-9]{1,6})?\Z")     # app, or app--pr-N for a preview
FETCH_REF_RE = re.compile(r"^refs/pull/[0-9]{1,6}/head\Z")
RECORDS_KEPT = 20
LOG_MAX = 20 * 1024 * 1024
DEFAULTS = {"build_vm_memory_mb": 4096, "build_vm_cpus": 4, "build_vm_ssh_port": 2223, "build_cache_gb": 40,
            "build_cache_keep_gb": 12, "build_memory_reserve_mb": 1024, "build_base_max_days": 30,
            "build_timeout_min": 30, "build_container_memory_mb": 3072, "build_container_cpus": 2,
            "build_disk_reserve_gb": 5}

# The container alternative (build_isolation = "container"), for hosts without /dev/kvm. Rootless BuildKit, pinned by
# digest (the same on Docker Hub and its mirrors); a newer one comes with an upgrade of this software, never by itself.
ISOLATIONS = ("vm", "container")
BUILDKIT_IMAGE = ("docker.io/moby/buildkit:v0.35.1-rootless"
                  "@sha256:7d02292556e66feea6d2d89b7ec143503b57e4f59a4efc6b7ece8547e4d3e5be")
IMAGE_PIN_RE = re.compile(r"^[a-z0-9][a-z0-9._/:-]{0,200}@sha256:[0-9a-f]{64}\Z")
# The build VM's own network inside QEMU (guest .15, QEMU's gateway to this host's loopback .2, its DNS .3). A
# documentation range (RFC 5737) that no real network uses: with QEMU's default 10.0.2.0/24 the guest's own address
# could be this host's too (a host that is itself a QEMU guest), and a build would reach itself instead of being
# stopped by the firewall when it tried this host's address (install test round 14).
VM_NET = "192.0.2.0/24"
VM_GW = "192.0.2.2"
CTR = "paas-build"                    # the build container's name (one build at a time) and its network's
CTR_BRIDGE = "paasbuild0"             # the network's bridge, which the firewall table names
CTR_TABLE = "paas_buildnet"
CTR_WORK = "/home/user/.local/tmp"    # an anonymous volume: the source, removed with the container
CTR_CACHE = "/home/user/.local/share/buildkit"
CTR_VOLUME = "paas-build-cache-"      # + app: that app's BuildKit cache, a named volume
APPARMOR = "paas-build"
APPARMOR_FILE = Path("/etc/apparmor.d/paas-build")
APPARMOR_SYS = Path("/sys/kernel/security/apparmor")
# BuildKit's own user (uid 1000 in the image) gets ids for the build's files from inside Docker's remapped range:
# 0..65534 inside a build, all of them mapped (65534 is nobody), none of them the host's.
CTR_SUBID = "user:1:999\nuser:1001:64535\n"
# What the container needs that Docker's defaults withhold, and nothing else. The hourly audit accepts exactly these
# on this container (pctl.py, weakened_confinement).
CTR_SECURITY = ("no-new-privileges=false", "seccomp=unconfined", "systempaths=unconfined")
# BuildKit's client keeps a registry-token seed in its Docker config folder, which must be writable (the root is not):
# a tmpfs only BuildKit's user reads. buildctl-daemonless.sh waits about two seconds for its daemon by default, too
# short for a busy host: about a minute.
CTR_ENV = ("DOCKER_CONFIG=/run/user/1000/docker", "BUILDCTL_CONNECT_RETRIES_MAX=70")
# What `pctl build setup` builds to prove that builds work: pull a small pinned image through the build network and
# run one step in it. The step prints PROBE_SAYS only if it really ran (the log shows the command unexpanded).
PROBE_IMAGE = ("docker.io/library/busybox:1.37.0"
               "@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec")
PROBE_SAYS = "paas-probe-42"


class BuildError(Exception):
    pass


def opt(ctx, key: str) -> int:
    try:
        return int(ctx.p.get(key, DEFAULTS[key]))
    except (TypeError, ValueError):
        return DEFAULTS[key]


class Paths:
    def __init__(self, ctx):
        r = Path(str(ctx.p.get("build_dir") or ROOT))
        _TREES.add(Path(os.path.abspath(r)))
        self.root, self.images, self.base, self.base_meta = r, r / "images", r / "base.qcow2", r / "base.json"
        self.ssh, self.cache, self.run, self.queue = r / "ssh", r / "cache", r / "run", r / "queue"
        self.records, self.logs, self.tmp = r / "records", r / "logs", r / "tmp"
        self.key, self.host_key, self.known = self.ssh / "id_ed25519", self.ssh / "host_ed25519", self.ssh / "known_hosts"
        self.disk, self.qmp, self.console = self.run / "disk.qcow2", self.run / "qmp.sock", self.run / "console.log"
        self.ctr, self.ctr_meta = r / "container", r / "container.json"
        self.subid = self.ctr / "subid"

    def make(self) -> None:
        """The directories Bridge reads, when they are not there yet, with what its own user needs to read them."""
        new = [d for d in (self.root, self.queue, self.records, self.logs) if not d.is_dir()]
        for d in new:
            d.mkdir(mode=0o700, parents=True, exist_ok=True)
        if new:
            brokeraccess.share_build(self.root, new)


def isolation(ctx) -> str:
    """How builds are isolated: "vm" (the default, a KVM guest) or "container" (an explicit opt-in)."""
    v = str(ctx.p.get("build_isolation") or "vm")
    if v not in ISOLATIONS:
        raise BuildError(f'build_isolation in platform.toml is "vm" (the default) or "container", got {v!r}')
    return v


# ------------------------------------------------------------------------------------------------- helpers
def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _read(path: Path, default):
    with contextlib.suppress(OSError, ValueError):
        return safefs.load_json(path)
    return default


def _write(path: Path, data, mode: int = 0o600) -> None:
    safefs.write_atomic(path, json.dumps(data, indent=1), _TREES, mode=mode)


def _docker_direct() -> dict:
    """The BuildKit container needs what the Docker guard's floor refuses (unconfined seccomp and system paths inside
    Docker's remapped user namespace): every docker call of the build worker goes to dockerd itself. Fixed code
    decides that, never data; the broker cannot reach this path (its unit sees only the guard)."""
    import dockerguard
    return dockerguard.direct_env()


def _run(args: list[str], *, timeout: int = 600, check: bool = True, **kw) -> subprocess.CompletedProcess:
    if args and args[0] == "docker" and "env" not in kw:
        kw["env"] = _docker_direct()
    p = subprocess.run(args, capture_output=True, text=True, timeout=timeout, **kw)
    if check and p.returncode != 0:
        raise BuildError(f"{Path(args[0]).name} {args[1] if len(args) > 1 else ''} failed: "
                         f"{(p.stderr or p.stdout).strip()[-400:]}")
    return p


BUILDERS = ("auto", "dockerfile", "recipe")


def validate(app: str, raw: dict, paas: dict | None = None) -> dict:
    """The build keys of an [autodeploy] table (autodeploy.validate calls this for build = "server").

    builder = "auto" (the default) builds the repository's own Dockerfile when the commit has one at the context and a
    recipe when it has none; "dockerfile" and "recipe" pick one. An explicit dockerfile key means "dockerfile". The
    recipe listens on the app's port (paas.toml `port`); [autodeploy.recipe] may set start, build_command, output,
    main and compiler (recipes.OVERRIDES)."""
    import recipes
    context = str(raw.get("context", "."))
    builder = str(raw.get("builder", "dockerfile" if "dockerfile" in raw else "auto"))
    if builder not in BUILDERS:
        raise BuildError(f"{app}: autodeploy builder must be one of {', '.join(BUILDERS)}")
    if "dockerfile" in raw and builder == "recipe":
        raise BuildError(f"{app}: autodeploy builder = \"recipe\" writes its own Dockerfile: drop the dockerfile key")
    dockerfile = str(raw["dockerfile"]) if "dockerfile" in raw else \
        ("Dockerfile" if context == "." else f"{context}/Dockerfile")
    for name, v in (("dockerfile", dockerfile), ("context", context)):
        if v != "." and not REL_PATH.match(v):
            raise BuildError(f"{app}: autodeploy {name} must be a path inside the repository, got {v!r}")
    target = raw.get("check_target")
    if target is not None and not (isinstance(target, str) and TARGET_RE.match(target)):
        raise BuildError(f"{app}: autodeploy check_target must name a Dockerfile stage")
    if target is not None and builder == "recipe":
        raise BuildError(f"{app}: autodeploy check_target names a stage of your own Dockerfile; a recipe has none")
    ov = raw.get("recipe", {})
    if not isinstance(ov, dict):
        raise BuildError(f"{app}: [autodeploy.recipe] must be a table")
    extra = set(ov) - (recipes.OVERRIDES - {"port"})
    if extra:
        raise BuildError(f"{app}: [autodeploy.recipe] unknown keys {sorted(extra)} (it takes "
                         f"{', '.join(sorted(recipes.OVERRIDES - {'port'}))}; the port is paas.toml's port)")
    if ov and builder == "dockerfile":
        raise BuildError(f"{app}: [autodeploy.recipe] needs builder = \"auto\" or \"recipe\"")
    port = (paas or {}).get("port")
    ov = {**ov, **({"port": port} if isinstance(port, int) and not isinstance(port, bool) else {})}
    try:
        ov = recipes.check_overrides(ov)
    except recipes.RecipeError as e:
        raise BuildError(f"{app}: [autodeploy.recipe] {e}" if "port" not in str(e) else
                         f"{app}: a recipe runs the app as an ordinary user, so paas.toml port must be 1024 or "
                         f"higher (it is {port})") from e
    t = raw.get("build_timeout", DEFAULTS["build_timeout_min"])
    if not isinstance(t, int) or isinstance(t, bool) or not 5 <= t <= 180:
        raise BuildError(f"{app}: autodeploy build_timeout is minutes, 5 to 180")
    return {"builder": builder, "dockerfile": dockerfile, "context": context, "check_target": target,
            "recipe": ov, "build_timeout": t}


def dotenv(env: dict) -> str:
    """The build variables as the file the build sources (`set -a; . /run/secrets/buildenv`), single-quoted."""
    out = []
    for k, v in sorted(env.items()):
        if not (isinstance(k, str) and ENV_NAME.match(k)) or not isinstance(v, str) or any(c in v for c in "\n\r\0'"):
            raise BuildError(f"build variable {k!r} cannot be written safely")
        out.append(f"{k}='{v}'\n")
    return "".join(out)


def _ctxdir(c: dict) -> str:
    return "src" if c["context"] == "." else f"src/{c['context']}"


def build_command(job: dict, *, target: str | None = None) -> str:
    """The buildx command run in the guest, in /work (the source in src/, a recipe's files in recipe/). Every value
    is quoted; paths were validated."""
    c = job["cfg"]
    if job.get("recipe"):                       # the generated Dockerfile, and its files as the named context
        args = ["docker", "buildx", "build", "--progress=plain", "--platform", machine.platform(),
                "-f", f"{RECIPE_DIR}/Dockerfile", "--build-context", f"{RECIPE_CTX}=/work/{RECIPE_DIR}"]
    else:
        args = ["docker", "buildx", "build", "--progress=plain", "--platform", machine.platform(),
                "-f", f"src/{c['dockerfile']}"]
    args += ["--build-arg", f"REVISION={job['commit']}"]
    if c.get("build_env"):
        args += ["--secret", "id=buildenv,src=/work/buildenv"]
    if target:
        return shlex.join(args + ["--target", target, "--output", "type=cacheonly", _ctxdir(c)])
    args += ["--provenance=false", "--sbom=false",
             "--label", f"paas.tree={job['tree']}",
             "--label", f"org.opencontainers.image.source={c['source_url']}",
             "--label", f"org.opencontainers.image.revision={job['commit']}",
             "--output", "type=oci,dest=/work/image.tar,compression=zstd,compression-level=3,force-compression=true",
             _ctxdir(c)]
    return shlex.join(args)


# --------------------------------------------------------------------------------------------- records
def records(ctx, app: str) -> list[dict]:
    return _read(Paths(ctx).records / f"{app}.json", [])


def forget_failures(ctx, apps: set[str]) -> None:
    """A build that failed answers for its commit until the next push. Launched again under the name of an app that was removed, with other settings, the
    same commit is tried once more (R14-363); images that are there are used again."""
    P = Paths(ctx)
    for f in sorted(P.records.glob("*.json")) if P.records.is_dir() else ():
        if f.stem not in apps and (recs := _read(f, [])) and len(good := [r for r in recs if r.get("state") == "ok"]) < len(recs):
            _write(f, good)


def _save_record(P: Paths, app: str, rec: dict) -> None:
    P.make()
    recs = [rec, *[r for r in _read(P.records / f"{app}.json", []) if r.get("id") != rec.get("id")]][:RECORDS_KEPT]
    _write(P.records / f"{app}.json", recs)
    keep = {r.get("log") for r in recs}
    d = P.logs / app
    if d.is_dir():
        for f in d.iterdir():
            if str(f) not in keep:
                f.unlink(missing_ok=True)


def _queue_file(P: "Paths", key: str) -> Path:
    if not QUEUE_RE.match(key):
        raise BuildError(f"invalid build queue name {key!r}")
    return P.queue / f"{key}.json"


def queued(ctx, app: str, queue: str | None = None) -> dict | None:
    """The waiting or running request of an app's branch, or of one of its previews (queue = app--pr-N)."""
    return _read(_queue_file(Paths(ctx), queue or app), None)


def request(ctx, app: str, cfg: dict, commit: str, tree: str, *, subject: str = "", kick: bool = True,
            queue: str | None = None, fetch_ref: str | None = None) -> dict:
    """Queue a build of one commit. One request per app (and per preview): a newer head replaces an older one still
    waiting. A preview names its queue (app--pr-N) and the ref to fetch (refs/pull/N/head)."""
    P = Paths(ctx)
    P.make()
    key = queue or app
    if key != app:                                       # a preview: app--pr-N, built from refs/pull/N/head
        m = re.fullmatch(re.escape(app) + r"--pr-([0-9]{1,6})", key)
        if not m or fetch_ref != f"refs/pull/{m.group(1)}/head":
            raise BuildError(f"invalid preview build {key!r} from {fetch_ref!r}")
    elif fetch_ref is not None:
        raise BuildError("only a preview build names a pull request ref")
    old = queued(ctx, app, key) or {}
    if old.get("commit") == commit:
        job = old
    else:
        job = {"app": app, "commit": commit, "tree": tree, "subject": subject[:120], "t": time.time(), "at": _now(),
               "cfg": job_cfg(cfg)}
        if key != app:
            job.update(queue=key, fetch_ref=fetch_ref, preview=key.split("--", 1)[1])
        _write(_queue_file(P, key), job)
    if kick:
        kick_worker()
    return job


JOB_KEYS = ("repo", "git", "repo_name", "branch", "github", "source_url", "builder", "dockerfile", "context", "check_target", "recipe",
            "build_timeout", "build_env", "envs", "runs")


def job_cfg(cfg: dict) -> dict:
    return {k: cfg.get(k) for k in JOB_KEYS}


def with_runs(pctl, ctx, app: str, cfg: dict) -> dict:
    """The settings of a build with `runs`: what the app's files have this image run beside its own start, which is its release command, jobs, and
    the command of a service of compose.yaml. A recipe keeps in the image what they need (recipes.plan); a Dockerfile says itself what is there.
    Files that cannot be read are named where they are deployed, and stop no build."""
    if cfg.get("builder") == "dockerfile":
        return cfg
    try:
        with desired.reading(pctl, ctx.repo):          # both of one commit
            paas, services = pctl.load_paas(ctx.repo, app), pctl.normalize_compose(ctx.repo / "apps" / app).get("services") or {}
    except (pctl.PctlError, OSError):
        return cfg
    ad, routed = paas.get("autodeploy") or {}, str(paas.get("route_service"))
    here = [str(ad.get("service") or routed), *(str(x) for x in ad.get("also") or [])]
    tables = [t for t in (paas.get("release"), *(paas.get("jobs") or {}).values()) if isinstance(t, dict)]
    runs = [t.get("command") for t in tables if str(t.get("service") or routed) in here] + [(services.get(name) or {}).get("command") for name in here]
    return {**cfg, "runs": [c for c in runs if c]}


def lacks(rec: dict, cfg: dict) -> bool:
    """Was this image made by a recipe before the app's files had it run one of these commands? It is built anew then: what the command needs may be
    missing in it. An image that 0.26 built says nothing about that, and stays."""
    return bool(rec.get("recipe")) and rec.get("runs") is not None and any(c not in rec["runs"] for c in cfg.get("runs") or [])


def outgrown(ctx, app: str, cfg: dict, commit: str) -> bool:
    """The same of the newest build of a commit that was brought in already."""
    last = next((r for r in records(ctx, app) if r.get("sha") == commit and not r.get("preview")), None) if cfg.get("runs") else None
    return bool(last) and lacks(last, cfg)


def kick_worker() -> None:
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        subprocess.run(["systemctl", "start", "--no-block", WORKER_UNIT], capture_output=True, timeout=20)


def place(ctx) -> str:
    """Where a build of this server runs, in a sentence."""
    with contextlib.suppress(BuildError):
        return (elsewhere(ctx) or {}).get("host") or "this server"
    return "this server"


def lookup(ctx, app: str, cfg: dict, commit: str, tree: str, *, subject: str = "", retry: bool = False,
           dry_run: bool = False, registry=None, queue: str | None = None,
           fetch_ref: str | None = None) -> tuple[dict | None, str, str]:
    """(build record, wait state, why) for a branch head: a finished build of this commit or of the same tree, else
    the state of its build, queued here when there is none yet. A preview passes its queue and ref (request)."""
    job = queued(ctx, app, queue)
    if job and job.get("commit") == commit:
        if not dry_run:
            kick_worker()                     # idempotent: a worker that stopped (memory, reboot) starts again
        if job.get("started"):
            return None, "building", f"building {commit[:12]} on {place(ctx)} since {job.get('started_at')}: " \
                                     f"pctl build log {app}"
        return None, "waiting-for-build", f"{commit[:12]} is queued for a build on {place(ctx)}" + \
            (f" ({job['note']})" if job.get("note") else "")
    recs = records(ctx, app)
    reg = registry
    for r in [x for x in recs if x.get("sha") == commit] + [x for x in recs if x.get("tree") == tree]:
        if r.get("state") != "ok" or lacks(r, cfg):
            continue
        with contextlib.suppress(Exception):
            if reg is None:
                import intake
                reg = intake.Registry(LOCAL_REGISTRY)
            reg.get_manifest(app, r["digest"])              # still in the registry
            return r, "", ""
    last = next((r for r in recs if r.get("sha") == commit), None)
    if last and last.get("state") == "failed" and not retry and not lacks(last, cfg):
        return None, "build-failed", (f"the build of {commit[:12]} failed: {last.get('detail')}. Log: pctl build log "
                                      f"{app}. Push a fix, or build it again: pctl autodeploy run {app} --retry")
    if dry_run:
        return None, "waiting-for-build", f"would queue a build of {commit[:12]} on {place(ctx)}"
    request(ctx, app, cfg, commit, tree, subject=subject, queue=queue, fetch_ref=fetch_ref)
    return None, "waiting-for-build", f"{commit[:12]} is queued for a build on {place(ctx)}"


# ------------------------------------------------------------------------------------------------- the VM
def _ssh(ctx, P: Paths) -> list[str]:
    return ["ssh", "-F", "/dev/null", "-i", str(P.key), "-p", str(opt(ctx, "build_vm_ssh_port")),
            "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes",
            "-o", f"UserKnownHostsFile={P.known}", "-o", "GlobalKnownHostsFile=/dev/null", "-o", "ConnectTimeout=5",
            "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=4", "-o", "LogLevel=ERROR", "build@127.0.0.1"]


def guest(ctx, P: Paths, command: str, *, timeout: int = 600, stdin=None, stdout=None, log=None,
          check: bool = True) -> subprocess.CompletedProcess:
    """Run one shell command in the guest. With log, its output goes to the build log as it runs."""
    if log is not None:
        log.write(f"\n==> {command}\n".encode())
        log.flush()
        p = subprocess.run(_ssh(ctx, P) + [command], stdin=stdin or subprocess.DEVNULL, stdout=stdout or log,
                           stderr=log, timeout=timeout)
    else:
        p = subprocess.run(_ssh(ctx, P) + [command], stdin=stdin or subprocess.DEVNULL,
                           stdout=stdout or subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    if check and p.returncode != 0:
        err = (p.stderr or b"").decode(errors="replace").strip()[-300:] if log is None else ""
        raise BuildError(f"`{command[:80]}` failed in the build VM (exit {p.returncode}){': ' + err if err else ''}")
    return p


def vm_active() -> bool:
    return subprocess.run(["systemctl", "is-active", "--quiet", UNIT], timeout=20).returncode == 0


def vm_resolvers() -> list[str]:
    """Where the build VM's lookups go. QEMU's user network answers the guest's DNS (192.0.2.3) by asking the servers
    in the host's /etc/resolv.conf: often systemd-resolved's stub on 127.0.0.53, sometimes a provider resolver on a
    private address. Both would fall under the drops below, so these, port 53 only, are the one exception."""
    out = []
    for f in ("/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"):
        with contextlib.suppress(OSError):
            for ln in safefs.read_text(Path(f)).splitlines():
                parts = ln.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    with contextlib.suppress(ValueError):
                        a = str(ipaddress.ip_address(parts[1].split("%")[0]))
                        if a not in out:
                            out.append(a)
    return out


def nft_rules(dns: list[str] | None = None) -> str:
    cg = f"system.slice/{UNIT}.service"
    dns = vm_resolvers() if dns is None else dns
    v4 = [a for a in dns if ":" not in a]
    v6 = [a for a in dns if ":" in a]
    allow = "".join(f'    {fam} daddr {{ {", ".join(addrs)} }} meta l4proto {{ tcp, udp }} th dport 53 accept\n'
                    for fam, addrs in (("ip", v4), ("ip6", v6)) if addrs)
    return f"""table inet {TABLE}
delete table inet {TABLE}
table inet {TABLE} {{
  chain output {{
    type filter hook output priority filter - 5; policy accept;
    socket cgroupv2 level 2 "{cg}" jump vm
  }}
  chain vm {{
    ct state established,related accept
{allow}    fib daddr type local counter drop
    ip daddr {{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16 }} counter drop
    ip6 daddr {{ ::1, fc00::/7, fe80::/10, fec0::/10 }} counter drop
  }}
}}
"""


def qemu_args(ctx, P: Paths, *, disk: Path, cache: Path | None, seed: Path | None) -> list[str]:
    port = opt(ctx, "build_vm_ssh_port")
    a = [QEMU.program, "-name", "paas-build", "-machine", f"{QEMU.machine},accel=kvm", "-cpu", "host", "-smp", str(opt(ctx, "build_vm_cpus")),
         "-m", str(opt(ctx, "build_vm_memory_mb")), "-S", "-nodefaults", "-no-user-config", "-display", "none",
         "-drive", f"file={disk},if=none,id=sys,format=qcow2,cache=unsafe,discard=unmap",
         "-device", "virtio-blk-pci,drive=sys,bootindex=0"]               # boot this, never the cache disk
    if QEMU.firmware:
        a += ["-bios", QEMU.firmware]
    if cache:                                     # the serial names it in the guest: /dev/disk/by-id/virtio-paascache
        a += ["-drive", f"file={cache},if=none,id=cache,format=qcow2,cache=writeback,discard=unmap",
              "-device", "virtio-blk-pci,drive=cache,serial=paascache"]
    if seed:
        a += ["-drive", f"file={seed},if=virtio,format=raw,readonly=on"]
    a += ["-netdev", f"user,id=n0,net={VM_NET},hostfwd=tcp:127.0.0.1:{port}-:22", "-device", f"virtio-net-pci,netdev=n0,mac={MAC}",
          "-device", "virtio-rng-pci", "-serial", f"file:{P.console}", "-qmp", f"unix:{P.qmp},server=on,wait=off"]
    return a


def unit_args(ctx, P: Paths) -> list[str]:
    mem = opt(ctx, "build_vm_memory_mb")
    props = {"User": USER, "Group": USER, "SupplementaryGroups": "kvm", "MemoryMax": f"{mem + 768}M",
             "CPUWeight": "20", "IOWeight": "20", "Nice": "10", "NoNewPrivileges": "yes", "ProtectSystem": "strict",
             "ProtectHome": "yes", "PrivateTmp": "yes", "ReadWritePaths": f"{P.run} {P.cache}",
             "DevicePolicy": "closed", "DeviceAllow": "/dev/kvm rw", "CapabilityBoundingSet": "",
             "RestrictAddressFamilies": "AF_UNIX AF_INET AF_INET6", "ProtectKernelTunables": "yes",
             "ProtectKernelModules": "yes", "ProtectControlGroups": "yes", "RestrictNamespaces": "yes",
             "LockPersonality": "yes", "KillMode": "mixed", "TimeoutStopSec": "30"}
    out = ["systemd-run", f"--unit={UNIT}", "--collect", "--quiet",
           "--description=PaaS build VM (one build, then stopped)"]
    for k, v in props.items():
        out += ["-p", f"{k}={v}"]
    return out


def _qmp(P: Paths, *commands: str) -> None:
    deadline = time.time() + 15
    while not P.qmp.exists():
        if time.time() > deadline or not vm_active():
            raise BuildError(f"the build VM did not start: {unit_error()}")
        time.sleep(0.2)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(15)
    try:
        while True:
            try:
                s.connect(str(P.qmp))
                break
            except (ConnectionRefusedError, FileNotFoundError):
                if time.time() > deadline or not vm_active():
                    raise BuildError(f"the build VM did not start: {unit_error()}") from None
                time.sleep(0.2)
        f = s.makefile("rwb")

        def line() -> dict:                                       # QEMU's monitor: one JSON object a line
            raw = f.readline(QMP_LINE_MAX)
            if not raw.endswith(b"\n"):
                raise BuildError("QEMU's monitor closed, or sent a line longer than it ever does")
            try:
                r = safefs.loads(raw, "a QEMU monitor line")
            except ValueError as e:
                raise BuildError(f"QEMU's monitor sent something other than JSON: {e}") from None
            return r if isinstance(r, dict) else {}
        line()                                                    # greeting
        for c in ("qmp_capabilities", *commands):
            f.write(json.dumps({"execute": c}).encode() + b"\n")
            f.flush()
            while True:
                r = line()
                if "return" in r or "error" in r:
                    break
            if "error" in r:
                raise BuildError(f"QEMU refused {c}: {r['error']}")
    finally:
        s.close()


def unit_error() -> str:
    """QEMU's own complaint, from the journal of the VM's unit."""
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        out = subprocess.run(["journalctl", "-u", UNIT, "-n", "5", "-o", "cat", "--no-pager"], capture_output=True,
                             text=True, timeout=20).stdout
        lines = [ln for ln in out.splitlines() if "qemu" in ln.lower()]
        if lines:
            return _short(lines[-1])
    return "see journalctl -u " + UNIT


def console_text(P: Paths, limit: int) -> str:
    """The end of the guest's console log, which the build user's qemu writes: read without following a link (a link
    there made root read, and show in an error, any file it pointed to)."""
    with contextlib.suppress(OSError):
        return safefs.read_tail(P.console, limit, _TREES).decode(errors="replace")
    return ""


def console_tail(P: Paths, n: int = 600) -> str:
    text = console_text(P, max(4 * n, 4096))
    return text[-n:].replace("\n", " | ") if text else "(no console output)"


def vm_start(ctx, P: Paths, *, disk: Path, cache: Path | None = None, seed: Path | None = None) -> None:
    """Start the guest paused, close it off from the host's private side, then let it run."""
    _halt(ctx, P, graceful=False)
    P.qmp.unlink(missing_ok=True)
    P.console.unlink(missing_ok=True)
    _run(unit_args(ctx, P) + ["--"] + qemu_args(ctx, P, disk=disk, cache=cache, seed=seed), timeout=60)
    try:
        deadline = time.time() + 15
        while not Path(f"/sys/fs/cgroup/system.slice/{UNIT}.service").is_dir():
            if time.time() > deadline:
                raise BuildError("the build VM's unit has no cgroup")
            time.sleep(0.1)
        _run(["nft", "-f", "-"], input=nft_rules(), timeout=30)
        _qmp(P, "cont")
    except Exception:
        vm_stop(ctx, P, graceful=False)
        raise


def wait_ssh(ctx, P: Paths, timeout: int = 180) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if not vm_active():
            raise BuildError(f"the build VM stopped while booting: {console_tail(P)}")
        with contextlib.suppress(subprocess.SubprocessError, BuildError):
            if guest(ctx, P, "true", timeout=15, check=False).returncode == 0:
                return
        time.sleep(2)
    raise BuildError(f"the build VM did not answer on SSH within {timeout}s: {console_tail(P)}")


def wait_docker(ctx, P: Paths, timeout: int = 120) -> None:
    """sshd answers before Docker is up: wait for the daemon (and the cache disk under it) before building."""
    p = guest(ctx, P, f"timeout {timeout} sh -c 'until docker info >/dev/null 2>&1; do sleep 1; done'",
              timeout=timeout + 20, check=False)
    if p.returncode != 0:
        st = guest(ctx, P, "systemctl --no-pager --lines=5 status paas-cache docker 2>&1 | tail -20", timeout=30,
                   check=False).stdout.decode(errors="replace")
        raise BuildError(f"Docker did not start in the build VM within {timeout}s: {_short(st)}")


def vm_stop(ctx, P: Paths, *, graceful: bool = True) -> None:
    """Stop the guest (cleanly first: its cache disk is flushed) and drop its system disk."""
    _halt(ctx, P, graceful=graceful)
    P.disk.unlink(missing_ok=True)
    P.qmp.unlink(missing_ok=True)


def _halt(ctx, P: Paths, *, graceful: bool) -> None:
    if vm_active():
        if graceful:
            with contextlib.suppress(Exception):
                guest(ctx, P, "sudo -n systemctl poweroff", timeout=15, check=False)
            deadline = time.time() + 40
            while vm_active() and time.time() < deadline:
                time.sleep(1)
        if vm_active():
            subprocess.run(["systemctl", "stop", UNIT], capture_output=True, timeout=60)
    subprocess.run(["nft", "delete", "table", "inet", TABLE], capture_output=True, timeout=30)


def mem_available_mb() -> int:
    with contextlib.suppress(OSError, ValueError):
        for line in safefs.read_text(Path("/proc/meminfo")).splitlines():
            if line.startswith("MemAvailable:"):
                return int(line.split()[1]) // 1024
    return 0


# --------------------------------------------------------------------------------------------- the base
def _ensure_user() -> int:
    try:
        return pwd.getpwnam(USER).pw_uid
    except KeyError:
        _run(["useradd", "--system", "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin",
              "--groups", "kvm", USER])
        return pwd.getpwnam(USER).pw_uid


@contextlib.contextmanager
def _fresh(P: Paths):
    """A directory only root can write, on the build tree's filesystem. A tool writes its output there by name; the
    file then moves into place by rename, which replaces whatever entry has that name, a link included, and follows
    none. Root's tools wrote their outputs (keys, downloads, disks) by name in directories others write: the build
    VM's user owns run/ and cache/, and up to 0.23 the console broker wrote the whole tree, so a link left at the name
    made root create or truncate another file and hand it to the build user (a residual of R8-12)."""
    import tempfile
    d = Path(tempfile.mkdtemp(prefix=".make-", dir=P.root))
    try:
        yield d
    finally:
        shutil.rmtree(d, ignore_errors=True)


def _place(src: Path, dest: Path, mode: int, uid: int | None = None, gid: int | None = None) -> None:
    """Owner and mode set on the file itself (opened without following a link), then renamed onto dest."""
    fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise BuildError(f"{src.name} is not a regular file")
        if uid is not None:
            os.fchown(fd, uid, gid if gid is not None else -1)
        os.fchmod(fd, mode)
    finally:
        os.close(fd)
    os.replace(src, dest)


def _layout(P: Paths) -> None:
    uid = _ensure_user()
    gid = pwd.getpwnam(USER).pw_gid
    P.make()
    os.chmod(P.root, 0o711)
    for d in (P.images, P.ssh, P.queue, P.records, P.logs, P.tmp):
        d.mkdir(exist_ok=True)
        # the records and logs keep the broker's read (as in setup_container): a plain 0700 set their ACL's mask to
        # nothing, so Bridge lost its build history until `pctl broker-access apply`
        os.chmod(d, safefs.shared_mode(d, 0o700, is_dir=True))
    for d in (P.run, P.cache):
        d.mkdir(exist_ok=True)
        os.chown(d, uid, gid)
        os.chmod(d, 0o700)
    for k, comment in ((P.key, "paas-build-client"), (P.host_key, "paas-build-guest")):
        if not all(x.is_file() and not x.is_symlink() for x in (k, k.with_suffix(".pub"))):
            with _fresh(P) as d:
                _run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", str(d / "key")])
                _place(d / "key.pub", k.with_suffix(".pub"), 0o644)
                _place(d / "key", k, 0o600)


def _cloud_image(P: Paths, log) -> Path:
    img = P.images / CLOUD_IMG
    sums, sig = P.images / "SHA256SUMS", P.images / "SHA256SUMS.gpg"
    poc = Path("/var/lib/paas-poc/images")
    for f, dest in ((CLOUD_IMG, img), ("SHA256SUMS", sums), ("SHA256SUMS.gpg", sig)):
        if dest.is_file() and not dest.is_symlink():
            continue
        with _fresh(P) as d:
            if (poc / f).is_file():
                shutil.copyfile(poc / f, d / f)
            else:
                log(f"downloading {f}")
                _run(["curl", "-q", "-fsSL", "--proto", "=https", "-o", str(d / f), f"{CLOUD}/{f}"], timeout=1800)
            _place(d / f, dest, 0o600)
    _run(["gpgv", "--keyring", KEYRING, str(sig), str(sums)], timeout=60)
    want = next((ln.split()[0] for ln in safefs.read_text(sums).splitlines() if ln.split()[-1].lstrip("*") == CLOUD_IMG), "")
    h = hashlib.sha256()
    with img.open("rb") as f:
        while chunk := f.read(8 * 1024 * 1024):
            h.update(chunk)
    if not want or h.hexdigest() != want:
        img.unlink(missing_ok=True)
        raise BuildError("the Ubuntu cloud image does not match Ubuntu's signed checksum: removed, run setup again")
    return img


def user_data(P: Paths) -> str:
    pub = safefs.read_text(P.key.with_suffix(".pub")).strip()
    hk = safefs.read_text(P.host_key).strip().splitlines()
    hpub = safefs.read_text(P.host_key.with_suffix(".pub")).strip()
    cache_sh = """#!/bin/sh
# The app's build cache disk (serial paascache), when the VM has one: formatted on first use, then Docker's and
# containerd's state live on it. Without it (preparing the base) Docker keeps its state on the system disk.
set -eu
DEV=/dev/disk/by-id/virtio-paascache
udevadm settle -t 15 || true
[ -e "$DEV" ] || exit 0
blkid "$DEV" >/dev/null 2>&1 || mkfs.ext4 -q -L paas-cache -m 0 -E lazy_itable_init=1,lazy_journal_init=1 "$DEV"
mkdir -p /cache
mountpoint -q /cache || mount -o noatime,discard "$DEV" /cache
for d in docker containerd; do
  mkdir -p "/cache/$d" "/var/lib/$d"
  mountpoint -q "/var/lib/$d" || mount --bind "/cache/$d" "/var/lib/$d"
done
"""
    unit = """[Unit]
Description=PaaS build cache disk
Before=containerd.service docker.service
After=systemd-udevd.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/paas-cache

[Install]
RequiredBy=containerd.service docker.service
"""
    netplan = ("network:\n  version: 2\n  ethernets:\n    eth:\n      match: {driver: virtio_net}\n      dhcp4: true\n"
               "      dhcp4-overrides: {use-dns: false}\n      nameservers: {addresses: [1.1.1.1, 9.9.9.9]}\n")

    def block(text: str, n: int) -> str:
        return "\n".join(" " * n + ln for ln in text.rstrip("\n").split("\n"))

    return f"""#cloud-config
hostname: paas-build
users:
  - name: build
    sudo: "ALL=(ALL) NOPASSWD:ALL"
    shell: /bin/bash
    lock_passwd: true
    ssh_authorized_keys: [{json.dumps(pub)}]
disable_root: true
ssh_pwauth: false
ssh_deletekeys: true
ssh_genkeytypes: []
ssh_keys:
  ed25519_private: |
{block(chr(10).join(hk), 4)}
  ed25519_public: {json.dumps(hpub)}
package_update: true
package_upgrade: true
packages: [docker.io, docker-buildx]
write_files:
  - path: /etc/docker/daemon.json
    content: |
      {{"features": {{"containerd-snapshotter": true}}, "log-driver": "local"}}
  - path: /usr/local/sbin/paas-cache
    permissions: "0755"
    content: |
{block(cache_sh, 6)}
  - path: /etc/systemd/system/paas-cache.service
    content: |
{block(unit, 6)}
  - path: /etc/netplan/60-paas.yaml
    permissions: "0600"
    content: |
{block(netplan, 6)}
  - path: /etc/ssh/sshd_config.d/60-paas.conf
    content: |
      PasswordAuthentication no
      KbdInteractiveAuthentication no
      PermitRootLogin no
      AllowUsers build
runcmd:
  - [usermod, -aG, docker, build]
  - [systemctl, daemon-reload]
  - [systemctl, enable, paas-cache.service]
  - [sh, -c, "systemctl disable --now apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service motd-news.timer 2>/dev/null || true"]
  - [sh, -c, "DEBIAN_FRONTEND=noninteractive apt-get purge -y snapd lxd-installer >/dev/null 2>&1 || true"]
  - [sh, -c, "rm -f /etc/netplan/50-cloud-init.yaml && apt-get clean && rm -rf /var/lib/apt/lists/*"]
  - [touch, /etc/cloud/cloud-init.disabled]
  - [sh, -c, "docker version --format 'docker {{{{.Server.Version}}}}' && docker buildx version && echo PAAS-BASE-READY > /dev/{QEMU.serial}"]
power_state:
  mode: poweroff
  timeout: 120
  condition: true
"""


def setup(pctl, ctx, *, refresh: bool = False, log=print, locked: bool = False) -> dict:
    """Prepare (or with refresh, prepare again) the base disk the build VM starts from; with build_isolation =
    "container", prepare and check container builds instead. locked: the caller holds the worker lock already."""
    P = Paths(ctx)
    if isolation(ctx) == "container":
        return setup_container(ctx, P, log=log, locked=locked)
    off = container_off(P, log)                      # container builds were switched off: nothing of them stays
    note = "container builds switched off and removed; " if off else ""
    for tool in (QEMU.program, *filter(None, [QEMU.firmware]), "/usr/bin/qemu-img", "/usr/bin/cloud-localds", "/usr/bin/gpgv"):
        if not Path(tool).exists():
            raise BuildError(f"{note}{tool} is missing: apt-get install {QEMU.packages} qemu-utils cloud-image-utils "
                             f"gpgv")
    if not Path(KEYRING).exists():
        raise BuildError(f"{note}{KEYRING} (the key Ubuntu signs its cloud images with) is missing: apt-get install "
                         f"ubuntu-cloudimage-keyring on Ubuntu, ubuntu-keyring on Debian")
    if not Path("/dev/kvm").exists():
        raise BuildError(f"{note}/dev/kvm is missing: this host cannot run the build VM (no hardware virtualization)")
    _layout(P)
    kind, key = safefs.read_text(P.host_key.with_suffix(".pub")).split()[:2]
    safefs.write_atomic(P.known, f"[127.0.0.1]:{opt(ctx, 'build_vm_ssh_port')} {kind} {key}\n", _TREES, mode=0o644)
    if P.base.exists() and not refresh:
        return {"base": str(P.base), **_read(P.base_meta, {}), "prepared": False}
    with contextlib.nullcontext(True) if locked else worker_lock(P, wait=True):
        img = _cloud_image(P, log)
        prep, seed = P.run / "prep.qcow2", P.run / "seed.iso"
        uid, gid = pwd.getpwnam(USER).pw_uid, pwd.getpwnam(USER).pw_gid
        with _fresh(P) as work:                         # root's own: it holds the guest's host key for a moment
            _run(["qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", str(img), str(work / "prep"), "20G"])
            safefs.write_atomic(work / "user-data", user_data(P), ())
            safefs.write_atomic(work / "meta-data", "instance-id: paas-build-base\nlocal-hostname: paas-build\n", ())
            _run(["cloud-localds", str(work / "seed"), str(work / "user-data"), str(work / "meta-data")])
            _place(work / "prep", prep, 0o600, uid, gid)
            _place(work / "seed", seed, 0o600, uid, gid)
        os.chmod(img, 0o644)
        os.chmod(P.images, 0o711)
        log("preparing the base: Ubuntu updates, Docker and Buildx (a few minutes)")
        t0 = time.time()
        vm_start(ctx, P, disk=prep, seed=seed)
        while vm_active():
            if time.time() - t0 > 1800:
                vm_stop(ctx, P, graceful=False)
                raise BuildError(f"preparing the base took over 30 minutes: {console_tail(P)}")
            time.sleep(3)
        vm_stop(ctx, P, graceful=False)
        seed.unlink(missing_ok=True)
        if "PAAS-BASE-READY" not in console_text(P, 1 << 20):
            prep.unlink(missing_ok=True)
            raise BuildError(f"the base was not prepared: {console_tail(P, 1500)}")
        if prep.is_symlink() or not prep.is_file():     # the build user's directory: its own disk, nothing else
            raise BuildError("the prepared disk is not a regular file")
        with _fresh(P) as d:                            # qcow2 only: never another file read as a raw disk
            _run(["qemu-img", "convert", "-q", "-f", "qcow2", "-O", "qcow2", str(prep), str(d / "base")], timeout=1800)
            _place(d / "base", P.base, 0o640, 0, gid)
        prep.unlink(missing_ok=True)
        meta = {"created": _now(), "t": time.time(), "image": CLOUD_IMG, "seconds": round(time.time() - t0)}
        try:                                       # boot it once, the way a build does, and record what it runs
            _overlay(P)
            vm_start(ctx, P, disk=P.disk)
            wait_ssh(ctx, P)
            wait_docker(ctx, P)
            out = guest(ctx, P, "docker version --format '{{.Server.Version}}' && docker buildx version && "
                                "(. /etc/os-release && echo $PRETTY_NAME)", timeout=60).stdout.decode().split("\n")
            meta.update(docker=out[0].strip(), buildx=out[1].strip(), os=out[2].strip())
        finally:
            vm_stop(ctx, P)
        _write(P.base_meta, meta)
        log(f"base ready: {meta.get('os')}, Docker {meta.get('docker')}, {meta.get('buildx')}")
        return {"base": str(P.base), **meta, "prepared": True}


def _overlay(P: Paths) -> None:
    pw = pwd.getpwnam(USER)
    with _fresh(P) as d:
        _run(["qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", str(P.base), str(d / "disk")])
        _place(d / "disk", P.disk, 0o600, pw.pw_uid, pw.pw_gid)


def _cache_disk(ctx, P: Paths, app: str) -> Path:
    f = P.cache / f"{app}.qcow2"
    if f.is_symlink() or not f.is_file():
        pw = pwd.getpwnam(USER)
        with _fresh(P) as d:
            _run(["qemu-img", "create", "-q", "-f", "qcow2", str(d / "cache"), f"{opt(ctx, 'build_cache_gb')}G"])
            _place(d / "cache", f, 0o600, pw.pw_uid, pw.pw_gid)
    return f


# ------------------------------------------------------------------------------- the container (opt-in)
APPARMOR_PROFILE = f"""abi <abi/4.0>,
include <tunables/global>

# The build container (platform.toml build_isolation = "container", pctl/builder.py). Unconfined, the way
# --security-opt apparmor=unconfined would run it, plus the one permission rootless BuildKit needs: Ubuntu 23.10 and
# later withhold user namespaces from unconfined programs (kernel.apparmor_restrict_unprivileged_userns). Installed by
# `pctl build setup` only while container builds are switched on, and removed when they are switched off.
profile {APPARMOR} flags=(unconfined) {{
  userns,

  include if exists <local/{APPARMOR}>
}}
"""


def buildkit_image(ctx) -> str:
    img = str(ctx.p.get("build_container_image") or BUILDKIT_IMAGE)
    if not IMAGE_PIN_RE.match(img):
        raise BuildError(f"build_container_image must be pinned by digest (name@sha256:...), got {img!r}")
    return img


def probe_image(ctx) -> str:
    img = str(ctx.p.get("build_container_probe_image") or PROBE_IMAGE)
    if not IMAGE_PIN_RE.match(img):
        raise BuildError(f"build_container_probe_image must be pinned by digest (name@sha256:...), got {img!r}")
    return img


def cache_volume(app: str) -> str:
    if not QUEUE_RE.match(app) or "--" in app:
        raise BuildError(f"invalid app name {app!r}")
    return CTR_VOLUME + app


def memory_needed(ctx) -> int:
    """MemAvailable a build waits for: the VM's (or the container's ceiling) plus the reserve kept for the apps."""
    key = "build_container_memory_mb" if isolation(ctx) == "container" else "build_vm_memory_mb"
    return opt(ctx, key) + opt(ctx, "build_memory_reserve_mb")


def resolvers() -> list[str]:
    """The DNS servers Docker forwards a container's lookups to (systemd-resolved's upstreams when it runs)."""
    for f in ("/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"):
        try:
            lines = safefs.read_text(Path(f)).splitlines()
        except OSError:
            continue
        out = []
        for ln in lines:
            parts = ln.split()
            if len(parts) >= 2 and parts[0] == "nameserver":
                with contextlib.suppress(ValueError):
                    a = ipaddress.ip_address(parts[1].split("%")[0])
                    if not a.is_loopback and str(a) not in out:
                        out.append(str(a))
        return out
    return []


def ctr_nft_rules(dns: list[str]) -> str:
    """The build network's firewall: no connection to the host itself (any of its addresses), none to private ranges
    (Docker networks, the provider's private side, metadata services), none into the network. DNS to the resolvers
    Docker forwards to is the one exception, port 53 only. Everything else on the internet stays reachable."""
    v4 = [a for a in dns if ":" not in a]
    v6 = [a for a in dns if ":" in a]
    allow = "".join(f'    iifname "{CTR_BRIDGE}" {fam} daddr {{ {", ".join(addrs)} }} meta l4proto {{ tcp, udp }} '
                    f'th dport 53 accept\n' for fam, addrs in (("ip", v4), ("ip6", v6)) if addrs)
    return f"""table inet {CTR_TABLE}
delete table inet {CTR_TABLE}
table inet {CTR_TABLE} {{
  chain input {{
    type filter hook input priority filter - 5; policy accept;
    iifname "{CTR_BRIDGE}" ct state established,related accept
    iifname "{CTR_BRIDGE}" counter drop
  }}
  chain forward {{
    type filter hook forward priority filter - 5; policy accept;
    oifname "{CTR_BRIDGE}" ct state established,related accept
    oifname "{CTR_BRIDGE}" counter drop
    iifname "{CTR_BRIDGE}" ct state established,related accept
{allow}    iifname "{CTR_BRIDGE}" ip daddr {{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/3 }} counter drop
    iifname "{CTR_BRIDGE}" ip6 daddr {{ ::/127, ::ffff:0:0/96, 64:ff9b:1::/48, fc00::/7, fe80::/10, ff00::/8 }} counter drop
  }}
}}
"""


def apparmor_enabled() -> bool:
    with contextlib.suppress(OSError):
        return safefs.read_text(Path("/sys/module/apparmor/parameters/enabled")).strip() == "Y" and APPARMOR_SYS.is_dir()
    return False


def apparmor_loaded() -> bool:
    with contextlib.suppress(OSError):
        return any(ln.split(" (")[0] == APPARMOR for ln in safefs.read_text(APPARMOR_SYS / "profiles").splitlines())
    return False


def userns_restricted() -> bool:
    """Ubuntu 23.10 and later: AppArmor withholds user namespaces from unconfined programs. Debian 12 has no such
    switch (AppArmor 3), so there the container runs unconfined, which is what the profile amounts to."""
    with contextlib.suppress(OSError):
        return safefs.read_text(Path("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")).strip() == "1"
    return False


def apparmor_profile_needed() -> bool:
    return apparmor_enabled() and userns_restricted()


def apparmor_option() -> str:
    if not apparmor_profile_needed():
        return "apparmor=unconfined"
    if not apparmor_loaded():
        raise BuildError(f"the AppArmor profile {APPARMOR} is not loaded: run `sudo pctl build setup` once "
                         f"(container builds, docs/autodeploy.md)")
    return f"apparmor={APPARMOR}"


def install_apparmor(log) -> None:
    """Root, outside the worker's sandbox (pctl build setup): the profile file, loaded now and at every boot."""
    if not shutil.which("apparmor_parser"):
        raise BuildError("AppArmor is on but apparmor_parser is missing: apt-get install apparmor")
    if not APPARMOR_FILE.exists() or safefs.read_text(APPARMOR_FILE) != APPARMOR_PROFILE:
        APPARMOR_FILE.write_text(APPARMOR_PROFILE)
        os.chmod(APPARMOR_FILE, 0o644)
    _run(["apparmor_parser", "--replace", "--write-cache", str(APPARMOR_FILE)], timeout=120)
    log(f"AppArmor profile {APPARMOR} loaded ({APPARMOR_FILE})")


def remove_apparmor(log) -> bool:
    """Back to the VM: the profile goes, so nothing of the container mode stays behind."""
    if not APPARMOR_FILE.exists():
        return False
    if apparmor_loaded() and shutil.which("apparmor_parser"):
        _run(["apparmor_parser", "--remove", str(APPARMOR_FILE)], timeout=120, check=False)
    APPARMOR_FILE.unlink(missing_ok=True)
    log(f"AppArmor profile {APPARMOR} removed (builds use the VM)")
    return True


def container_off(P: Paths, log) -> list[str]:
    """Back to the VM (pctl build setup with build_isolation unset): the profile, the firewall table, the network, the
    cache volumes and the record of the setup go. Returns what was removed."""
    gone = []
    with contextlib.suppress(OSError, BuildError):
        if remove_apparmor(log):
            gone.append(f"AppArmor profile {APPARMOR}")
    if not P.ctr_meta.exists() and not shutil.which("docker"):
        return gone
    with contextlib.suppress(OSError, subprocess.SubprocessError, BuildError):
        if _run(["nft", "delete", "table", "inet", CTR_TABLE], timeout=30, check=False).returncode == 0:
            gone.append(f"firewall table {CTR_TABLE}")
        ctr_stop()
        if _run(["docker", "network", "rm", CTR], timeout=60, check=False).returncode == 0:
            gone.append(f"network {CTR}")
        vols = [v for v in _run(["docker", "volume", "ls", "-q", "--filter", f"name=^{CTR_VOLUME}"], timeout=60,
                                check=False).stdout.split() if v.startswith(CTR_VOLUME)]
        if vols:
            _run(["docker", "volume", "rm", "--force", *vols], timeout=300, check=False)
            gone.append(plural(len(vols), "build cache volume"))
    if P.ctr_meta.exists():
        P.ctr_meta.unlink(missing_ok=True)
        gone.append("container setup record")
    if gone:
        log("container builds off: removed " + ", ".join(gone))
    return gone


def docker_userns() -> bool:
    p = _run(["docker", "info", "--format", "{{json .SecurityOptions}}"], timeout=60, check=False)
    return p.returncode == 0 and "name=userns" in p.stdout


def ctr_active() -> bool:
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        return bool(_run(["docker", "ps", "-q", "--filter", f"name=^{CTR}$"], timeout=30, check=False).stdout.strip())
    return False


def ctr_stop() -> None:
    """The build container and its source volume, if one is left (killed, timed out): -v takes the volume too."""
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        _run(["docker", "rm", "--force", "--volumes", CTR], timeout=120, check=False)


def ctr_ready(ctx, P: Paths, log=None) -> tuple[str, str]:
    """Made before every container build, each part only when missing: the pinned BuildKit image, the build network
    and its firewall table, the id map. Returns (image, AppArmor option)."""
    if not docker_userns():
        raise BuildError("container builds need Docker's user namespace remapping (userns-remap in "
                         "/etc/docker/daemon.json, as the installer sets it): without it a build's ids are the host's")
    aa = apparmor_option()
    image = buildkit_image(ctx)
    if _run(["docker", "image", "inspect", "--format", "{{.Id}}", image], timeout=60, check=False).returncode != 0:
        if log:
            log(f"pulling {image}")
        _run(["docker", "pull", "--quiet", image], timeout=1800)
    net = _run(["docker", "network", "inspect", "--format",
                '{{index .Options "com.docker.network.bridge.name"}}', CTR], timeout=60, check=False)
    if net.returncode != 0:
        _run(["docker", "network", "create", "--driver", "bridge", "--label", "paas.platform=true",
              "--label", "paas.role=build", "--opt", f"com.docker.network.bridge.name={CTR_BRIDGE}",
              "--opt", "com.docker.network.bridge.enable_icc=false", CTR], timeout=60)
    elif net.stdout.strip() != CTR_BRIDGE:
        raise BuildError(f"the Docker network {CTR} exists with another bridge ({net.stdout.strip() or 'default'}), so "
                         f"the build firewall would not cover it: docker network rm {CTR}")
    _run(["nft", "-f", "-"], input=ctr_nft_rules(resolvers()), timeout=30)
    P.ctr.mkdir(parents=True, exist_ok=True)
    os.chmod(P.ctr, 0o755)
    if not P.subid.exists() or safefs.read_text(P.subid) != CTR_SUBID:
        safefs.write_atomic(P.subid, CTR_SUBID, _TREES, mode=0o644)
    return image, aa


def ctr_args(ctx, P: Paths, app: str | None, image: str, aa: str, script: str) -> list[str]:
    """docker run for one build step. Docker's remapped user namespace holds all of it: BuildKit's user (uid 1000) and
    the ids of the build's own processes, nested in their own namespaces, are unprivileged ids on the host. Read-only
    root, no capability but the two its id-mapping helpers carry, its own network, a memory, CPU and process ceiling.
    The source comes in on stdin; the image leaves on stdout."""
    mem = opt(ctx, "build_container_memory_mb")
    cache = (f"type=volume,src={cache_volume(app)},dst={CTR_CACHE}" if app else f"type=volume,dst={CTR_CACHE}")
    a = ["docker", "run", "--rm", "--interactive", "--name", CTR, "--label", "paas.platform=true",
         "--label", "paas.role=build", "--label", f"paas.build={app or '-'}", "--log-driver", "none",
         "--network", CTR, "--read-only", "--user", "1000:1000", "--cap-drop", "ALL", "--cap-add", "SETUID",
         "--cap-add", "SETGID", "--security-opt", aa]
    for o in CTR_SECURITY:
        a += ["--security-opt", o]
    for e in CTR_ENV:
        a += ["--env", e]
    a += ["--memory", f"{mem}m", "--memory-swap", f"{mem}m", "--cpus", str(opt(ctx, "build_container_cpus")),
          "--cpu-shares", "256", "--pids-limit", "4096", "--oom-score-adj", "500",
          "--tmpfs", "/tmp:mode=1777,size=256m", "--tmpfs", "/run/user/1000:uid=1000,gid=1000,mode=0700,size=64m",
          "--mount", cache, "--mount", f"type=volume,dst={CTR_WORK}",
          "--mount", f"type=bind,src={P.subid},dst=/etc/subuid,readonly",
          "--mount", f"type=bind,src={P.subid},dst=/etc/subgid,readonly",
          "--entrypoint", "/bin/sh", image, "-c", script]
    return a


def ctr_command(job: dict, *, target: str | None = None, keep_mb: int | None = None) -> str:
    """The script the container runs: unpack the source from stdin, then rootless BuildKit; the image (OCI, zstd) to
    stdout, the log to stderr. Every value is quoted; paths were validated."""
    c, w = job["cfg"], CTR_WORK
    df = Path(RECIPE_DIR) / "Dockerfile" if job.get("recipe") else Path("src") / c["dockerfile"]
    args = ["buildctl-daemonless.sh", "build", "--progress=plain", "--frontend=dockerfile.v0",
            "--local", f"context={w}/{_ctxdir(c)}", "--local", f"dockerfile={w}/{df.parent}",
            "--opt", f"filename={df.name}", "--opt", f"platform={machine.platform()}",
            "--opt", f"build-arg:REVISION={job['commit']}"]
    if job.get("recipe"):
        args += ["--local", f"{RECIPE_CTX}={w}/{RECIPE_DIR}", "--opt", f"context:{RECIPE_CTX}=local:{RECIPE_CTX}"]
    if c.get("build_env"):
        args += ["--secret", f"id=buildenv,src={w}/buildenv"]
    if target:                                   # no output: the stage builds into the cache only
        args += ["--opt", f"target={target}"]
    else:
        args += ["--opt", f"label:paas.tree={job['tree']}",
                 "--opt", f"label:org.opencontainers.image.source={c['source_url']}",
                 "--opt", f"label:org.opencontainers.image.revision={job['commit']}",
                 "--output", "type=oci,dest=-,compression=zstd,compression-level=3,force-compression=true"]
    out = f"set -eu; cd {w}; tar -xf -; " + shlex.join(args) + (" >&2" if target else "")
    if keep_mb:                                  # pruned after a failed build too: failing builds only ever added to it
        out += f" || rc=$?; echo '{TIDYING}' >&2; " + shlex.join(["buildctl-daemonless.sh", "prune", "--keep-storage", str(int(keep_mb))]) + \
            " >&2 || true; exit ${rc:-0}"
    return out


def ctr_probe_command(probe: str) -> str:
    """setup's test, a real build but a tiny one: BuildKit starts, pulls `probe` from its registry through the build
    network and runs one step in it. Everything goes to stdout."""
    d = "/tmp/probe"
    dockerfile = f"FROM {probe}\nRUN echo {PROBE_SAYS[:-2]}$((6*7))\n"
    return (f"set -eu; buildkitd --version; mkdir {d}; printf %s {shlex.quote(dockerfile)} >{d}/Dockerfile; "
            + shlex.join(["buildctl-daemonless.sh", "build", "--progress=plain", "--frontend=dockerfile.v0",
                          "--no-cache", "--local", f"context={d}", "--local", f"dockerfile={d}",
                          "--opt", f"platform={machine.platform()}"]) + " 2>&1")


TIDYING = "==> tidying the cache of this app"           # in the log: what comes after it is not why a build failed


def _said(log, start: int) -> str:
    """The end of what went into the log from there on, without the tidying after the build."""
    with contextlib.suppress(OSError), open(f"/proc/self/fd/{log.fileno()}", "rb") as f:       # opened by its descriptor (safefs), the log has no name to read it by
        f.seek(start)
        return f.read().decode(errors="replace").split(f"\n{TIDYING}\n")[0][-4000:]
    return ""


def _ctr_run(ctx, P: Paths, app: str | None, image: str, aa: str, script: str, *, stdin, stdout, log,
             timeout: int) -> None:
    log.write(f"\n==> container: {script}\n".encode())
    log.flush()
    start, soon = log.tell(), time.monotonic() + making.STILL
    ctr_stop()                                                   # a leftover of a killed build
    try:
        while True:
            p = subprocess.run(ctr_args(ctx, P, app, image, aa, script), stdin=stdin, stdout=stdout, stderr=log,
                               timeout=timeout, env=_docker_direct())
            if p.returncode != 125 or not making.gives_way(_run, CTR, _said(log, start), soon):             # 125: Docker never started it, and nothing was read or written
                break
            start = log.tell()
    finally:
        ctr_stop()
    if p.returncode != 0:
        last = next((ln for ln in reversed([ln.strip() for ln in _said(log, start).splitlines()]) if ln and not ln.startswith("#")), "")
        raise BuildError(f"the build container exited with {p.returncode}" + (f": {last}" if last else ""))


def setup_container(ctx, P: Paths, *, log=print, locked: bool = False) -> dict:
    """Everything container builds need, checked by one tiny build (setup is not done until a build can pull and
    run)."""
    P.make()
    for d in (P.root, P.queue, P.records, P.logs, P.tmp):
        d.mkdir(parents=True, exist_ok=True)       # records, logs and the queue stay readable to the broker's user
        os.chmod(d, 0o711 if d == P.root else safefs.shared_mode(d, 0o700, is_dir=True))
    if apparmor_profile_needed() and not apparmor_loaded():
        install_apparmor(log)
    elif not apparmor_profile_needed():
        with contextlib.suppress(OSError, BuildError):
            remove_apparmor(log)          # an older setup on a host that no longer restricts user namespaces
    with contextlib.nullcontext(True) if locked else worker_lock(P, wait=True):
        image, aa = ctr_ready(ctx, P, log)
        probe = probe_image(ctx)
        ctr_stop()
        try:
            p = _run(ctr_args(ctx, P, None, image, aa, ctr_probe_command(probe)), timeout=300, check=False,
                     stdin=subprocess.DEVNULL)
        finally:
            ctr_stop()
        out = (p.stdout or "") + (p.stderr or "")
        if p.returncode != 0 or PROBE_SAYS not in out:
            lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
            last = next((ln for ln in reversed(lines) if not ln.startswith("#")), lines[-1] if lines else "")
            hint = (" (BuildKit did not start)" if "could not connect to" in out
                    else f" (could not pull {probe.split('@')[0]}: can this server reach that registry?)"
                    if "load metadata for" in out and "ERROR" in out else "")
            raise BuildError(f"the test build in the build container failed{hint}: " + _short(last[-600:]))
        version = next((w for w in p.stdout.split() if re.fullmatch(r"v\d+\.\d+\.\d+\S*", w)), "")
        meta = {"isolation": "container", "created": _now(), "t": time.time(), "image": image, "buildkit": version,
                "apparmor": aa, "dns": resolvers()}
        _write(P.ctr_meta, meta)
        log(f"container builds ready: rootless BuildKit {version}, {aa}, network {CTR} ({CTR_BRIDGE}) behind the "
            f"{CTR_TABLE} firewall table; a test build pulled {probe.split('@')[0]} and ran a step in it")
        return {**meta, "prepared": True}


# ------------------------------------------------------------------------------------------- the image
# what the build VM's archive may hold, so that importing it costs root what an image costs: buildkit writes
# one index of a few hundred bytes, an index or two below it, and a few entries per layer
ARCHIVE_MEMBERS_MAX, INDEX_MAX, MANIFESTS_MAX = 100_000, 1 << 20, 256
QMP_LINE_MAX = 1 << 20                  # QEMU's monitor answers in lines of a few hundred bytes


def import_image(tar: Path, app: str, tag: str, reg, tmpdir: Path) -> tuple[str, bytes, int]:
    """Copy the image for this server's processor out of an OCI archive into the registry, each blob checked against its digest.
    Returns (manifest digest, config bytes, image size)."""
    import intake
    with tarfile.open(tar) as tf:
        files = {}
        for n, m in enumerate(tf):                       # the build VM wrote it: its size of everything is bounded
            if n >= ARCHIVE_MEMBERS_MAX:
                raise BuildError(f"the build's archive has more than {ARCHIVE_MEMBERS_MAX} entries")
            if m.isfile():
                files[m.name.removeprefix("./")] = m

        def read(digest: str, limit: int = 64 * 1024 * 1024) -> bytes:
            m = files.get(f"blobs/sha256/{digest[7:]}") if DIGEST_RE.match(digest) else None
            if not m or m.size > limit:
                raise BuildError(f"the archive has no usable blob {digest[:19]}")
            data = tf.extractfile(m).read()
            if "sha256:" + hashlib.sha256(data).hexdigest() != digest:
                raise BuildError(f"blob {digest[:19]} does not match its digest")
            return data

        if "index.json" not in files:
            raise BuildError("the build produced no OCI archive")
        if files["index.json"].size > INDEX_MAX:
            raise BuildError(f"the build's index.json is larger than {INDEX_MAX} bytes")

        named = 0

        def manifests(raw: bytes) -> list:
            nonlocal named
            try:
                doc = safefs.loads(raw, "an image index")
            except ValueError as e:
                raise BuildError(f"the build's archive has an unreadable index: {e}") from None
            got = doc.get("manifests") if isinstance(doc, dict) else None
            got = [d for d in got if isinstance(d, dict)] if isinstance(got, list) else []
            named += len(got)
            if named > MANIFESTS_MAX:                    # an index naming indexes naming ...: R11-15
                raise BuildError(f"the build's archive names more than {MANIFESTS_MAX} manifests")
            return got

        todo, manifest, mdigest = manifests(tf.extractfile(files["index.json"]).read()), b"", ""
        while todo:
            d = todo.pop(0)
            mt, p = d.get("mediaType", ""), d.get("platform") or {}
            if mt in ("application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json"):
                todo.extend(manifests(read(str(d.get("digest")), INDEX_MAX)))
                continue
            if (d.get("annotations") or {}).get("vnd.docker.reference.type") == "attestation-manifest":
                continue
            if p and not machine.is_ours(p):
                continue
            manifest, mdigest = read(d["digest"]), d["digest"]
            break
        if not manifest:
            raise BuildError(f"no {machine.platform()} image in the build's archive")
        m, blobs = intake.parse_manifest(manifest.decode())
        config = read(m["config"]["digest"])
        with intake.registry_lock(root=True):              # what has() found stays until the manifest (image-gc)
            return _push(tf, files, reg, app, tag, manifest, mdigest, m, blobs, config, tmpdir)


def _push(tf, files, reg, app, tag, manifest, mdigest, m, blobs, config, tmpdir) -> tuple[str, bytes, int]:
    """import_image's pushes, under the registry lock: each blob the registry lacks, then the manifest."""
    for b in blobs:
        if reg.has(app, b["digest"]):
            continue
        mem = files.get(f"blobs/sha256/{b['digest'][7:]}")
        if not mem or mem.size != b["size"]:
            raise BuildError(f"the archive's blob {b['digest'][:19]} is missing or has the wrong size")
        out = tmpdir / b["digest"][7:]
        h = hashlib.sha256()
        src = tf.extractfile(mem)
        with safefs.fopen(out, "wb", _TREES) as f:
            while chunk := src.read(4 * 1024 * 1024):
                h.update(chunk)
                f.write(chunk)
        try:
            if "sha256:" + h.hexdigest() != b["digest"]:
                raise BuildError(f"blob {b['digest'][:19]} does not match its digest")
            reg.push_blob(app, b["digest"], out)
        finally:
            out.unlink(missing_ok=True)
    got = reg.put_manifest(app, tag, manifest, m["mediaType"])
    if got and got != mdigest:
        raise BuildError(f"the registry stored {got[:19]}, expected {mdigest[:19]}")
    return mdigest, config, sum(b["size"] for b in blobs)


def check_config(config: bytes, job: dict) -> None:
    c = json.loads(config)
    if not machine.is_ours(c):
        raise BuildError(f"the image is {machine.named(c)}, not {machine.platform()}")
    labels = (c.get("config") or {}).get("Labels") or {}
    want = {"paas.tree": job["tree"], "org.opencontainers.image.revision": job["commit"],
            "org.opencontainers.image.source": job["cfg"]["source_url"]}
    for k, v in want.items():
        if labels.get(k) != v:
            raise BuildError(f"the image's label {k} is {labels.get(k)!r}, expected {v!r}")


# ------------------------------------------------------------------------------------------------ a build
def source_tar(ctx, app: str, job: dict, dest: Path) -> dict | None:
    """The commit's files as a tar under src/, from the host's own fetch (the deploy key never leaves the host). With
    no Dockerfile to build (builder auto or recipe), a recipe's files go in under recipe/ and its plan comes back."""
    import autodeploy as ad
    return ad.whole(ctx, app, lambda: _source_tar(ctx, app, job, dest))


def _source_tar(ctx, app: str, job: dict, dest: Path) -> dict | None:
    import autodeploy as ad
    import recipes
    cache = ad.src_cache(ctx, app)
    have = subprocess.run(["git", "-C", str(cache), "cat-file", "-e", f"{job['commit']}^{{commit}}"],
                          capture_output=True, env=ad._git_env(ctx), timeout=30).returncode == 0
    if not have:
        theirs, ours = (f"refs/heads/{job.get('ref') or job['cfg']['branch']}", job.get("ref") or job["cfg"]["branch"])
        if job.get("fetch_ref"):                         # a preview: the pull request's head, as GitHub keeps it
            theirs, ours = str(job["fetch_ref"]), str(job.get("queue") or "")
            if not FETCH_REF_RE.match(theirs) or not QUEUE_RE.match(ours):
                raise BuildError(f"invalid preview request {job.get('queue')!r} {job.get('fetch_ref')!r}")
        ad.cache_of(ctx, app).fetch(job["cfg"]["repo"], f"+{theirs}:refs/build/{ours}", job["cfg"].get("git"))
    got = ad._git(ctx, "-C", str(cache), "rev-parse", f"{job['commit']}^{{tree}}").strip()
    if got != job["tree"]:
        raise BuildError(f"commit {job['commit'][:12]} has tree {got[:12]}, expected {job['tree'][:12]}")
    c = job["cfg"]
    builder = c.get("builder") or "dockerfile"            # a job queued before recipes existed named a Dockerfile
    df = c["dockerfile"]
    own = builder != "recipe" and bool(ad._git(ctx, "-C", str(cache), "ls-tree", "--full-tree", "--name-only", job["commit"], "--", df))
    if builder == "dockerfile" and not own:
        raise BuildError(f"there is no {df} in {job['commit'][:12]}: add it, set dockerfile in [autodeploy], or "
                         f"drop both to let a recipe build it (builder = \"auto\")")
    plan = None
    if not own:
        if c.get("check_target"):
            raise BuildError(f"check_target {c['check_target']!r} names a stage of {df}, which this commit does not "
                             f"have; a recipe has no such stage")
        try:
            plan = recipes.plan(recipes.GitTree(cache, job["commit"], ad._git_env(ctx)), c["context"],
                                c.get("recipe") or {}, c.get("runs") or ())
        except recipes.RecipeError as e:
            raise BuildError(f"no Dockerfile at {df}, and {e}") from e
    rules = cache / "info" / "attributes"             # they count for more than the commit's own: export-ignore is for who downloads an archive, and
    rules.parent.mkdir(exist_ok=True)                 # up to 0.26 those files were missing here, the Dockerfile and the tests of the check stage too
    safefs.write_atomic(rules, "* -export-ignore\n", safefs.UNTRUSTED)
    with safefs.fopen(dest, "wb", _TREES) as out:     # git's own -o would follow a link the broker left
        ad._git(ctx, "-C", str(cache), "archive", "--format=tar", "--prefix=src/", job["commit"], timeout=300,
                out=out)
    if plan:
        with os.fdopen(safefs.open_file(dest, os.O_RDWR, 0o600, _TREES), "r+b") as fo, \
                tarfile.open(fileobj=fo, mode="a") as tf:
            for name, text in sorted(plan["files"].items()):
                data = text.encode()
                ti = tarfile.TarInfo(f"{RECIPE_DIR}/{name}")
                ti.size, ti.mode, ti.mtime = len(data), 0o644, 0
                tf.addfile(ti, io.BytesIO(data))
    return plan


def recipe_summary(plan: dict) -> dict:
    """What a build record keeps of a recipe: enough for Bridge to say how the app was built."""
    import recipes
    return {"label": plan["label"], "stack": plan["stack"], "framework": plan["framework"], "port": plan["port"],
            "evidence": plan["evidence"][:8], "warnings": plan.get("warnings", [])[:8],
            "images": recipes.images(plan)}


def _with_env(ctx, job: dict, src: Path, log) -> None:
    """The build variables as one more file of the source's tar."""
    import autodeploy as ad
    if not job["cfg"].get("build_env"):
        return
    env = ad.build_env_of(ctx, job["app"], {"envs": job["cfg"]["envs"]})["env"]
    log.write(f"build variables: {', '.join(sorted(env)) or 'none'}\n".encode())
    data = dotenv(env).encode()
    with os.fdopen(safefs.open_file(src, os.O_RDWR, 0o600, _TREES), "r+b") as fo, \
            tarfile.open(fileobj=fo, mode="a") as tf:
        ti = tarfile.TarInfo("buildenv")
        ti.size, ti.mode, ti.mtime = len(data), 0o600, int(time.time())
        tf.addfile(ti, io.BytesIO(data))


def _away_build(ctx, away: dict, job: dict, src: Path, img: Path, log, minutes: int, step, rec: dict) -> None:
    """On the machine that this server's builds were given to: the source there, the image back."""
    t = time.time()
    _with_env(ctx, job, src, log)
    log.flush()
    with safefs.fopen(img, "wb", _TREES) as f:
        got = buildaway.build(ctx, away, job, minutes, src, f, log, lambda then: step("", 0, then), Paths(ctx).root)
    rec.update(isolation=got["isolation"], base=got["base"])
    for name, s in got["steps"].items():
        step(name, time.time() - s, "bringing the image in")
    step("link", t + sum(got["steps"].values()), "bringing the image in")          # the way there and back


def _vm_build(ctx, P: Paths, job: dict, src: Path, img: Path, log, timeout: int, step) -> None:
    """Start a fresh VM, send the source, build, bring the OCI archive back to img."""
    import autodeploy as ad
    app = job["app"]
    t = time.time()
    _overlay(P)
    vm_start(ctx, P, disk=P.disk, cache=_cache_disk(ctx, P, app))
    wait_ssh(ctx, P)
    wait_docker(ctx, P)
    step("vm", t, "sending the source")
    t = time.time()
    guest(ctx, P, "sudo -n rm -rf /work && sudo -n install -d -o build -g build -m 0700 /work", timeout=60, log=log)
    with src.open("rb") as f:                         # src/ the commit, recipe/ a recipe's files when there is one
        guest(ctx, P, "tar -x -C /work --no-same-owner", stdin=f, timeout=300, log=log)
    if job["cfg"].get("build_env") and not job.get("served"):         # one that is built for another server has them in its source
        env = ad.build_env_of(ctx, app, {"envs": job["cfg"]["envs"]})["env"]
        log.write(f"build variables: {', '.join(sorted(env)) or 'none'}\n".encode())
        r, w = os.pipe()
        os.write(w, dotenv(env).encode())
        os.close(w)
        with os.fdopen(r, "rb") as f:
            guest(ctx, P, "umask 077 && cat > /work/buildenv", stdin=f, timeout=60, log=log)
    step("upload", t, "the check stage" if job["cfg"].get("check_target") else "the Dockerfile build")
    if job["cfg"].get("check_target"):
        t = time.time()
        guest(ctx, P, f"cd /work && {build_command(job, target=job['cfg']['check_target'])}",
              timeout=timeout, log=log)
        step("checks", t, "the Dockerfile build")
    t = time.time()
    guest(ctx, P, f"cd /work && {build_command(job)}", timeout=timeout, log=log)
    step("build", t, "bringing the image in")
    t = time.time()
    with safefs.fopen(img, "wb", _TREES) as f:
        guest(ctx, P, "cat /work/image.tar", stdout=f, timeout=900, log=log)
    os.chmod(img, 0o600)


def _container_build(ctx, P: Paths, job: dict, src: Path, img: Path, log, timeout: int, step) -> None:
    """The opt-in alternative to the VM: each step a throwaway container, the source on stdin, the image on stdout."""
    app = job["app"]
    t = time.time()
    image, aa = ctr_ready(ctx, P)
    log.write(f"rootless BuildKit {image.rsplit('@', 1)[0].rsplit(':', 1)[-1]}, {aa}, network {CTR}\n".encode())
    if not job.get("served"):
        _with_env(ctx, job, src, log)
    step("container", t, "the check stage" if job["cfg"].get("check_target") else "the Dockerfile build")
    if job["cfg"].get("check_target"):
        t = time.time()
        with src.open("rb") as f:
            _ctr_run(ctx, P, app, image, aa, ctr_command(job, target=job["cfg"]["check_target"]), stdin=f,
                     stdout=log, log=log, timeout=timeout)
        step("checks", t, "the Dockerfile build")
    t = time.time()
    with os.fdopen(safefs.open_file(src, os.O_RDONLY, 0, _TREES), "rb") as f, safefs.fopen(img, "wb", _TREES) as out:
        os.chmod(img, 0o600)
        _ctr_run(ctx, P, app, image, aa, ctr_command(job, keep_mb=cache_keep(ctx) // 10 ** 6),
                 stdin=f, stdout=out, log=log, timeout=timeout)
    step("build", t, "bringing the image in")


def leftovers(P: Paths) -> None:
    """What a build or a setup that was killed left behind goes, and the directories are there."""
    for old in [*P.tmp.glob("*"), *P.root.glob(".make-*")]:
        with contextlib.suppress(OSError):
            if time.time() - old.lstat().st_mtime > 3600:
                shutil.rmtree(old) if old.is_dir() and not old.is_symlink() else old.unlink()
    P.make()
    P.tmp.mkdir(mode=0o700, exist_ok=True)            # a server whose builds run elsewhere was never prepared for them


def elsewhere(ctx) -> dict | None:
    """The machine that this server's builds were given to (`pctl build remote`)."""
    try:
        return buildaway.conf(ctx)
    except buildaway.Refused as e:
        raise BuildError(str(e)) from e


def build(pctl, ctx, job: dict, log_print=None, away: dict | None = None) -> dict:
    """One build, start to finish, in a fresh VM, or on the machine `away`. Never raises: the record says what happened."""
    import autodeploy as ad
    import intake
    import recipes
    P = Paths(ctx)
    app, commit = job["app"], job["commit"]
    rid = f"{commit[:12]}-{int(time.time())}"
    leftovers(P)
    (P.logs / app).mkdir(parents=True, exist_ok=True)
    logf = P.logs / app / f"{rid}.log"
    mode = "away" if away else isolation(ctx)
    rec = {"id": rid, "sha": commit, "tree": job["tree"], "subject": job.get("subject", ""), "state": "building",
           "at": _now(), "t": time.time(), "log": str(logf), **({"on": away["host"]} if away else {
               "isolation": mode, "base": _read(P.ctr_meta if mode == "container" else P.base_meta, {}).get("created")})}
    if job.get("preview"):
        rec["preview"] = job["preview"]
    steps: dict[str, float] = {}
    t0 = time.time()
    src = P.tmp / f"{rid}.src.tar"
    img = P.tmp / f"{rid}.oci.tar"
    timeout = int(job["cfg"].get("build_timeout") or opt(ctx, "build_timeout_min")) * 60
    unittime.allow(2 * timeout + (buildaway.MARGIN_S if away else 0))        # the check stage and the build have it each, and so has the next in the queue: four hours for all of them cut one off

    phase = "fetching the source"

    def step(name: str, t: float, then: str) -> None:
        nonlocal phase
        phase = then
        if not name:
            return
        steps[name] = round(time.time() - t, 1)
        if log_print:
            log_print(f"  {name}: {steps[name]}s")

    with safefs.fopen(logf, "ab", _TREES) as log:
        # 0600 with the read the logs' tree gives the broker's user (an ACL's mask is these group bits): up to 0.23.0 a
        # plain chmod 0600 here set the mask to nothing, so Bridge could not show any build log made after an upgrade
        # had set its entries (found on the live server)
        os.fchmod(log.fileno(), safefs.shared_mode(logf, 0o600, acl_of=log.fileno()))
        log.write(f"build of {app} {commit} (tree {job['tree']}) from {job['cfg'].get('repo_name') or job['cfg']['github']}, {rec['at']}"
                  f"{' in a container (build_isolation)' if mode == 'container' else ' on ' + away['host'] if away else ''}\n".encode())
        try:
            t = time.time()
            plan = source_tar(ctx, app, job, src)
            if gone := leftout.of(["git", "-C", str(ad.src_cache(ctx, app))], ad._git_env(ctx), commit):
                rec["left_out"] = gone
                log.write(("".join(f"Note: {x} (docs/autodeploy.md)\n" for x in gone) + "\n").encode())
            if plan:
                job = {**job, "recipe": recipe_summary(plan)}
                rec.update(recipe=job["recipe"], runs=job["cfg"].get("runs") or [])
                log.write(("\n" + recipes.describe(plan) + "\n\n--- the Dockerfile it wrote ---\n"
                           + plan["files"]["Dockerfile"] + "--- end ---\n\n").encode())
            step("source", t, f"asking {away['host']}" if away else "starting the build container" if mode == "container" else "starting the build VM")
            need = memory_needed(ctx)
            if not away and mem_available_mb() < need:
                raise BuildError(f"not enough free memory to start the build {mode.replace('vm', 'VM')} "
                                 f"({mem_available_mb()} MiB available, {need} MiB needed); it is tried again on the "
                                 f"next push or retry")
            if away:
                _away_build(ctx, away, job, src, img, log, timeout // 60, step, rec)
            elif mode == "container":
                _container_build(ctx, P, job, src, img, log, timeout, step)
            else:
                _vm_build(ctx, P, job, src, img, log, timeout, step)
            t = time.time()
            os.chmod(img, 0o600)
            work = P.tmp / f"{rid}.blobs"
            work.mkdir(mode=0o700, exist_ok=True)
            try:
                digest, config, size = import_image(img, app, f"build-{commit[:12]}", intake.Registry(LOCAL_REGISTRY), work)
            finally:
                shutil.rmtree(work, ignore_errors=True)
            check_config(config, job)
            step("import", t, "tidying the build cache")
            rec.update(state="ok", digest=digest, image=f"{LOCAL_REGISTRY}/{app}@{digest}", size=size,
                       detail=f"built in {round(time.time() - t0)}s")
            log.write(f"\n==> image {digest} ({size / 1e6:.0f} MB), {rec['detail']}\n".encode())
        except buildaway.Away as e:
            tries = int(job.get("tries") or 0) + e.lost
            rec.update(state="failed" if tries >= LOST_MAX else "waiting", detail=_short(str(e)) + (f", {LOST_MAX} times" if tries >= LOST_MAX else ""), tries=tries)
        except buildaway.Refused as e:
            phase = e.phase or phase
            rec.update(state="failed", detail=_short(str(e)))
        except subprocess.TimeoutExpired:
            rec.update(state="failed", detail=f"the build took longer than {timeout // 60} minutes (build_timeout)")
        except (BuildError, ad.AutodeployError, OSError, ValueError, subprocess.SubprocessError, tarfile.TarError) as e:
            rec.update(state="failed", detail=_short(str(e)))
        except Exception as e:  # noqa: BLE001 - recorded; the worker goes on with the next app
            rec.update(state="failed", detail=_short(f"{type(e).__name__}: {e}"))
        finally:
            if rec["state"] == "failed":
                if phase in ("the check stage", "the Dockerfile build"):     # BuildKit's own words say more
                    rec["detail"] = _detail_from_log(logf, bool(rec.get("recipe"))) or rec["detail"]
                note = f" ({'; '.join(rec['left_out'])[:200]})" if rec.get("left_out") and phase.startswith("the ") else ""
                rec["detail"] = f"{phase}: {rec['detail']}"[:300 - len(note)] + note
                rec["phase"] = phase
                log.write(f"\n==> failed: {rec['detail']}\n".encode())
            if not away:
                ended(ctx, P, mode, log)
            src.unlink(missing_ok=True)
            img.unlink(missing_ok=True)
        rec.update(seconds=round(time.time() - t0), steps=steps)
    if rec["state"] == "waiting":                   # it is asked for again: a try that did not begin is no build
        if not rec["tries"]:
            logf.unlink(missing_ok=True)
        return rec
    _truncate(logf)
    _save_record(P, app, rec)
    return rec


def ended(ctx, P: Paths, mode: str, log) -> None:
    """After a build in this server's VM or container, however it went."""
    if mode == "vm" and vm_active():          # a container pruned its cache before it ended
        # A failed build leaves its layers too: up to 0.25 only a build that worked was followed by this, so an
        # app that failed again and again filled its whole cache disk.
        with contextlib.suppress(Exception):
            guest(ctx, P, f"docker buildx prune -f --keep-storage {round(cache_keep(ctx) / 1e6)}mb "
                          ">/dev/null; df -h /cache 2>/dev/null | tail -1", timeout=300, log=log)
    with contextlib.suppress(Exception):
        ctr_stop() if mode == "container" else vm_stop(ctx, P)


def _short(s: str) -> str:
    return " ".join(s.split())[:300]


def _detail_from_log(logf: Path, recipe: bool) -> str:
    """What the log says of the end: the reason and what to do about it where it is a known one, else BuildKit's first error line."""
    with contextlib.suppress(OSError):
        text = safefs.read_text(logf, errors="replace")
        line = next((ln for ln in text.splitlines() if ln.startswith(("ERROR: ", "error: "))), "")
        return _short(buildwhy.says(text, recipe) or line)
    return ""


def _truncate(logf: Path) -> None:
    with contextlib.suppress(OSError):
        if logf.stat().st_size > LOG_MAX:
            with safefs.ropen(logf, "rb") as f:      # its head and its tail, never the whole of a runaway log
                head = f.read(LOG_MAX // 4)
                f.seek(-(LOG_MAX // 2), os.SEEK_END)
                tail = f.read()
            safefs.write_atomic(logf, head + b"\n[... cut ...]\n" + tail, _TREES)


# ----------------------------------------------------------------------------------------------- the worker
@contextlib.contextmanager
def worker_lock(P: Paths, wait: bool):
    P.make()
    with safefs.fopen(P.root / "worker.lock", "w", _TREES) as lk:
        try:
            fcntl.flock(lk, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
        except BlockingIOError:
            yield False
            return
        yield True


def pending(P: Paths) -> list[tuple[Path, dict]]:
    """The queued requests in the order they are built: the apps' branches (what ships) before previews, each group
    oldest first."""
    jobs = ((f, _read(f, None)) for f in P.queue.glob("*.json") if QUEUE_RE.match(f.stem))
    return sorted(((f, j) for f, j in jobs if j), key=lambda fj: (bool(fj[1].get("preview")), fj[1].get("t") or 0))


LOST_MAX = 3                     # a build whose machine was lost each time is given up: it may be what takes that machine down
HELD = "build-waiting.json"      # in the state tree: why nothing is built here now, and since when (attention.held_builds)
SETUP_RETRY = 600                # seconds until a setup that failed is tried again by itself


def _held(pctl, ctx, why: str | None, **kv) -> None:
    f = ctx.state / HELD
    if not why:
        f.unlink(missing_ok=True)
        return
    was = pctl.read_json(f, None) or {}
    pctl.write_atomic(f, json.dumps({"since": was.get("since") or _now(), "why": why, **kv}))


def _prepared(pctl, ctx, P: Paths, log) -> str:
    """"" when this server can build; else why it cannot. That was told in the journal alone, every minute, while each push read
    "queued" (up to 0.26): it stands with every waiting request now, is one event, and is tried again after ten minutes."""
    container = isolation(ctx) == "container"
    if (P.ctr_meta if container else P.base).exists():
        return ""
    was = pctl.read_json(ctx.state / HELD, None) or {}
    why = str(was.get("why") or "") if was.get("setup") and clock.within(was.get("tried") or 0, SETUP_RETRY) else ""
    if not why:
        try:
            setup(pctl, ctx, log=log, locked=True)
            return ""
        except BuildError as e:
            why = _short(str(e))
            if why != was.get("why"):
                ctx.event("build.setup_failed", reason=why[:200])
            _held(pctl, ctx, why, setup=True, tried=time.time())
    for qf, job in pending(P):
        if job.get("note") != why[:200]:
            _write(qf, {**job, "note": why[:200]})
    return why


def not_now(pctl, ctx, P: Paths, away: dict | None) -> tuple[str, str, str] | None:
    """What a build has to wait for: (as its request says it, as the worker answers, as the doctor says it). None: it can begin."""
    if away:
        try:
            buildaway.hello(ctx, away)
        except (buildaway.Away, buildaway.Refused) as e:
            return f"waiting for the build machine: {e}", f"build machine: {e}", f"builds run on {away['host']}: {e}"
    elif mem_available_mb() < (need := memory_needed(ctx)):
        return (f"waiting for {need} MiB of free memory", f"memory: {mem_available_mb()} MiB available, {need} MiB needed",
                f"a build needs {need} MiB of free memory, and this server does not have that now")
    if shutil.disk_usage(P.root).free < disk_reserve(ctx):
        tidy_caches(pctl, ctx, locked=True)                      # what the caches hold is the first thing to give back
        free = shutil.disk_usage(P.root).free
        if free < disk_reserve(ctx):
            note = f"{free / 1e9:.1f} GB of the disk free, {disk_reserve(ctx) / 1e9:.0f} GB needed"
            return f"waiting for free disk space: {note}", f"disk: {note}", f"a build needs free disk space: {note}"
    return None


def ready(pctl, ctx, P: Paths, log) -> str:
    """This server can build, with a base that has the updates of the last weeks: "" or why not."""
    was_ready = isolation(ctx) == "vm" and P.base.exists()
    if why := _prepared(pctl, ctx, P, log):
        return why
    if was_ready and not clock.within(_read(P.base_meta, {}).get("t") or 0, opt(ctx, "build_base_max_days") * 86400):
        try:
            setup(pctl, ctx, refresh=True, log=log, locked=True)
        except Exception as e:  # noqa: BLE001 - the old base still builds; say so and go on
            ctx.event("build.base_refresh_failed", reason=_short(str(e))[:200])
    return ""


def work(pctl, ctx, log=None) -> dict:
    """Build every queued request one at a time, the apps' branches before previews, oldest first; then hand over to
    autodeploy."""
    P = Paths(ctx)
    out = {"built": []}
    with worker_lock(P, wait=False) as got:
        if not got:
            return {"skipped": "a build is already running"}
        try:
            try:
                away = elsewhere(ctx)
            except BuildError as e:
                _held(pctl, ctx, str(e))
                return {**out, "waiting": str(e)}
            if not away and (why := ready(pctl, ctx, P, log or (lambda s: None))):
                return {**out, "waiting": why}
            while True:
                jobs = pending(P)
                if not jobs:
                    _held(pctl, ctx, None)
                    break
                qf, job = jobs[0]
                if lacking := not_now(pctl, ctx, P, away):
                    _write(qf, {**job, "note": lacking[0][:300]})
                    out["waiting"] = lacking[1]
                    _held(pctl, ctx, lacking[2])
                    break                                       # the next autodeploy run starts the worker again
                _held(pctl, ctx, None)
                _write(qf, {**job, "started": time.time(), "started_at": _now(), "note": None})
                ctx.event("build.started", app=job["app"], commit=job["commit"][:12],
                          **({"preview": job["preview"]} if job.get("preview") else {}))
                rec = build(pctl, ctx, job, log_print=log, away=away)
                cur = _read(qf, None) or {}
                if rec["state"] == "waiting":
                    if cur.get("commit") == job["commit"]:          # else a newer push took its place
                        _write(qf, {**job, "note": f"waiting for the build machine: {rec['detail']}"[:300], "tries": rec["tries"]})
                    out["waiting"] = f"build machine: {rec['detail']}"
                    _held(pctl, ctx, f"builds run on {away['host']}: {rec['detail']}")
                    break
                tidy_caches(pctl, ctx, locked=True)
                ctx.event("build.finished" if rec["state"] == "ok" else "build.failed", app=job["app"],
                          commit=job["commit"][:12], seconds=rec.get("seconds"), reason=rec.get("detail", "")[:200],
                          **({"preview": job["preview"]} if job.get("preview") else {}))
                cur = _read(qf, None)
                if cur and cur.get("commit") == job["commit"]:
                    qf.unlink(missing_ok=True)
                out["built"].append({k: rec.get(k) for k in ("sha", "state", "seconds", "detail")} | {"app": job["app"]})
                with contextlib.suppress(OSError, subprocess.SubprocessError):
                    subprocess.run(["systemctl", "start", "--no-block", "paas-autodeploy.service"], capture_output=True,
                                   timeout=20)
        finally:
            with contextlib.suppress(Exception):
                stop(ctx)
    return out


def run_once(pctl, ctx, app: str, cfg: dict, ref: str, log=print) -> dict:
    """Build one branch of an app now, in the foreground, without deploying it: to try a branch (a pull request)
    before it is merged. A later push whose content is the same tree deploys this image without a new build."""
    import autodeploy as ad
    if not ad.BRANCH_RE.match(ref) or ".." in ref:
        raise BuildError(f"invalid branch {ref!r}")
    out = ad._git(ctx, "ls-remote", "--", cfg["repo"], f"refs/heads/{ref}", remote=cfg.get("git"))
    commit = out.split()[0] if out.strip() else ""
    if not HEX40.match(commit):
        raise BuildError(f"branch {ref} not found in {cfg.get('repo_name') or cfg['github']}")
    ad.cache_of(ctx, app).at_once()
    tree, subject, _ = ad.head_of(ctx, app, cfg, f"refs/heads/{ref}", f"refs/build/{ref}", commit, f"branch {ref}")
    job = {"app": app, "commit": commit, "tree": tree, "subject": subject, "ref": ref, "t": time.time(), "at": _now(),
           "cfg": job_cfg(cfg)}
    P = Paths(ctx)
    log(f"building {app} {ref} at {commit[:12]} ({subject})")
    with worker_lock(P, wait=True):
        if away := elsewhere(ctx):
            try:
                buildaway.hello(ctx, away)
            except (buildaway.Away, buildaway.Refused) as e:
                raise BuildError(f"builds run on {away['host']}: {e}") from e
        elif not (P.ctr_meta if isolation(ctx) == "container" else P.base).exists():
            setup(pctl, ctx, log=log, locked=True)
        rec = build(pctl, ctx, job, log_print=log, away=away)
        tidy_caches(pctl, ctx, locked=True)
    log(f"{rec['state']}: {rec.get('detail')}  (log: pctl build log {app} {commit[:12]})")
    return rec


def recipe_for(ctx, app: str, cfg: dict, ref: str | None = None) -> dict:
    """What a server build of a branch head would build, without building it: the repository's own Dockerfile, or
    the recipe and the files it writes (`pctl build recipe`, Bridge). Reads files; runs nothing from the repository."""
    import autodeploy as ad
    ref = ref or cfg["branch"]
    if not ad.BRANCH_RE.match(ref) or ".." in ref:
        raise BuildError(f"invalid branch {ref!r}")
    out = ad._git(ctx, "ls-remote", "--", cfg["repo"], f"refs/heads/{ref}", remote=cfg.get("git"))
    commit = out.split()[0] if out.strip() else ""
    if not HEX40.match(commit):
        raise BuildError(f"branch {ref} not found in {cfg.get('repo_name') or cfg['github']}")
    ad.cache_of(ctx, app).at_once()
    return ad.whole(ctx, app, lambda: _recipe_for(ctx, app, cfg, ref, commit))


def _recipe_for(ctx, app: str, cfg: dict, ref: str, commit: str) -> dict:
    import autodeploy as ad
    import recipes
    cache = ad.cache_of(ctx, app).fetch(cfg["repo"], f"+refs/heads/{ref}:refs/build/{ref}", cfg.get("git"))
    tree = recipes.GitTree(cache, commit, ad._git_env(ctx))
    builder = cfg.get("builder") or "dockerfile"
    base = {"app": app, "ref": ref, "commit": commit, "builder": builder}
    if builder != "recipe" and tree.has(cfg["dockerfile"]):
        return {**base, "uses": "dockerfile", "dockerfile": cfg["dockerfile"]}
    if builder == "dockerfile":
        raise BuildError(f"there is no {cfg['dockerfile']} in {ref} ({commit[:12]})")
    try:
        plan = recipes.plan(tree, cfg["context"], cfg.get("recipe") or {}, cfg.get("runs") or ())
    except recipes.RecipeError as e:
        raise BuildError(f"no Dockerfile at {cfg['dockerfile']}, and {e}") from e
    return {**base, "uses": "recipe", **recipe_summary(plan), "health_path": plan["health_path"],
            "files": plan["files"], "eject": recipes.eject(plan),
            "healthcheck": recipes.healthcheck(plan, plan["port"], plan["health_path"])}


def human_recipe(r: dict) -> str:
    if r["uses"] == "dockerfile":
        return f"{r['app']} {r['ref']} ({r['commit'][:12]}): built from the repository's own {r['dockerfile']}."
    out = [f"{r['app']} {r['ref']} ({r['commit'][:12]}): no Dockerfile, built with the {r['label']} recipe.",
           "Read from: " + "; ".join(r["evidence"]) + ".", f"Listens on port {r['port']}."]
    out += [f"Note: {w}" for w in r["warnings"]]
    out += ["Base images, pinned by digest:", *[f"  {i}" for i in r["images"]], ""]
    for name, text in r["files"].items():
        out += [f"--- {name} ---", text.rstrip("\n"), ""]
    out.append(f"To keep these files in the repository instead: pctl build recipe {r['app']} --eject DIR, "
               f"then commit them; the build uses your Dockerfile from then on.")
    return "\n".join(out)


def write_eject(r: dict, dest: Path) -> list[str]:
    """Write a recipe's files as they would sit in the repository, into a new folder."""
    if r["uses"] != "recipe":
        raise BuildError("this app already builds from its own Dockerfile: there is nothing to eject")
    if dest.exists() and any(dest.iterdir()):
        raise BuildError(f"{dest} is not empty: eject writes into a new or empty folder")
    dest.mkdir(parents=True, exist_ok=True)
    out = []
    for name, text in r["eject"].items():
        f = dest / name
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)
        out.append(str(f))
    return out


# ------------------------------------------------------------------------------------------------- status
def stop(ctx) -> None:
    """Stop a running build: on another machine, in the VM or the container."""
    buildaway.stop(ctx, Paths(ctx).root)
    vm_stop(ctx, Paths(ctx))
    ctr_stop()


def _volume_mb(app: str) -> int:
    with contextlib.suppress(OSError, subprocess.SubprocessError, ValueError, BuildError):
        mp = _run(["docker", "volume", "inspect", "--format", "{{.Mountpoint}}", cache_volume(app)], timeout=30,
                  check=False).stdout.strip()
        if mp:
            return round(int(_run(["du", "-sk", mp], timeout=60).stdout.split()[0]) * 1024 / 1e6)
    return 0


def status(pctl, ctx, apps: list[str]) -> dict:
    P = Paths(ctx)
    mode = isolation(ctx)
    try:
        on, wrong = buildaway.conf(ctx), None
    except buildaway.Refused as e:
        on, wrong = None, str(e)
    meta = _read(P.ctr_meta if mode == "container" else P.base_meta, {})
    rows = []
    for app in apps:
        recs = records(ctx, app)
        if mode == "container":
            cache = _volume_mb(app)
        else:
            f = P.cache / f"{app}.qcow2"
            cache = round(f.stat().st_blocks * 512 / 1e6) if f.exists() else 0
        rows.append({"app": app, "queued": queued(ctx, app), "last": recs[0] if recs else None, "cache_mb": cache})
    running = ctr_active() if mode == "container" else vm_active()
    return {"isolation": mode, "on": on, **({"wrong": wrong} if wrong else {}), "base": meta or None, "running": running,
            "vm_running": running if mode == "vm" else False, "memory_available_mb": mem_available_mb(),
            "memory_needed_mb": memory_needed(ctx), "vm_memory_mb": opt(ctx, "build_vm_memory_mb"),
            "cache_cap_mb": round(buildcache.cap(ctx.p, shutil.disk_usage(_there(P.root)).total) / 1e6),
            "apps": rows}


def human(st: dict) -> str:
    b = st.get("base")
    if st.get("isolation") == "container":
        base = (f"containers (build_isolation): rootless BuildKit {b.get('buildkit')}, {b.get('apparmor')}, checked "
                f"{b.get('created')}" if b else "containers (build_isolation), not set up yet: sudo pctl build setup")
        what = "container"
    else:
        base = (f"base {b.get('created')} ({b.get('os')}, Docker {b.get('docker')})" if b
                else "base not prepared yet (pctl build setup, or the first build prepares it)")
        what = "VM"
    need = st.get("memory_needed_mb", st.get("vm_memory_mb"))
    lines = [f"builder: {base}; {what} {'running' if st.get('running', st.get('vm_running')) else 'stopped'}; "
             f"{st['memory_available_mb']} MiB free, a build waits for {need} MiB"]
    if st.get("wrong"):
        lines = [f"builder: {st['wrong']}"]
    elif on := st.get("on"):
        lines = [f"builder: {on['host']}, over SSH (pctl build remote says how it is now; --off builds here again)"]
    for r in st["apps"]:
        q, last = r.get("queued"), r.get("last")
        if q and q.get("started"):
            now = f"building {q['commit'][:12]} since {q.get('started_at')}"
        elif q:
            now = f"queued {q['commit'][:12]}" + (f" ({q['note']})" if q.get("note") else "")
        else:
            now = "idle"
        lines.append(f"  {r['app']:<12} {now}; cache {r['cache_mb']} MB")
        if last:
            lines.append(f"  {'':<12} last build {last['sha'][:12]}: {last['state']} at {last['at']} "
                         f"({last.get('seconds')}s) {last.get('detail') or ''}")
    if st.get("cache_cap_mb"):
        lines.append(f"  build caches of these apps: {sum(r['cache_mb'] for r in st['apps'])} MB; all of them together "
                     f"stay under {st['cache_cap_mb']} MB (pctl build cache)")
    return "\n".join(lines)


def read_log(ctx, app: str, sha: str | None = None) -> str:
    recs = records(ctx, app)
    r = next((x for x in recs if not sha or x.get("sha", "").startswith(sha) or x.get("id") == sha), None)
    if not r:
        raise BuildError(f"no build of {app}" + (f" matching {sha}" if sha else ""))
    with contextlib.suppress(OSError):
        return safefs.read_text(Path(r["log"]), errors="replace")
    return f"(the log of {r['id']} is gone)"


# --------------------------------------------------------------------------------- the build caches of all apps together
def _there(p: Path) -> Path:
    while not p.exists() and p != p.parent:
        p = p.parent
    return p


def cache_keep(ctx) -> int:
    """Bytes one app's cache is pruned to after its build (buildcache.keep_bytes)."""
    return buildcache.keep_bytes(ctx.p, shutil.disk_usage(_there(Paths(ctx).root)).total, opt(ctx, "build_cache_keep_gb"))


def disk_reserve(ctx) -> int:
    """Bytes that must be free before a build starts: a disk a build fills is the one the databases write to."""
    return max(0, opt(ctx, "build_disk_reserve_gb")) * buildcache.GB


def _cache_volumes() -> list[dict]:
    """The container builds' cache volumes with their sizes. Raises when Docker does not answer."""
    r = _run(["docker", "volume", "ls", "-q", "--filter", f"name=^{CTR_VOLUME}"], timeout=60)
    names = [n for n in r.stdout.split() if n.startswith(CTR_VOLUME)]
    if not names:
        return []
    out = []
    for v in json.loads(_run(["docker", "volume", "inspect", *names], timeout=60).stdout):
        size = int(_run(["du", "-sk", v["Mountpoint"]], timeout=300).stdout.split()[0]) * 1024
        out.append({"app": v["Name"][len(CTR_VOLUME):], "kind": "volume", "name": v["Name"], "bytes": size,
                    "used": _epoch(v.get("CreatedAt"))})
    return out


def _epoch(s: str | None) -> float:
    with contextlib.suppress(TypeError, ValueError):
        return datetime.datetime.fromisoformat(str(s).replace("Z", "+00:00")).timestamp()
    return 0.0


SERVED = "served.json"           # beside the records: the caches of builds for other servers, whose apps this one does not know (buildserve.py)


def served(P: Paths) -> dict[str, dict]:
    got = _read(P.root / SERVED, {})
    return {str(k): v for k, v in got.items() if isinstance(v, dict)} if isinstance(got, dict) else {}


def caches(ctx) -> dict:
    """{"caches": [{app, kind, name, bytes, used}], "unread": why or None}. `used` is when the app was last built."""
    P = Paths(ctx)
    out, unread = [], None
    for f in sorted(P.cache.glob("*.qcow2")) if P.cache.is_dir() else []:
        with contextlib.suppress(OSError):
            st = f.lstat()
            out.append({"app": f.name[:-len(".qcow2")], "kind": "disk", "name": str(f), "bytes": st.st_blocks * 512,
                        "used": st.st_mtime})
    if isolation(ctx) == "container" or P.ctr_meta.exists():
        try:
            out += _cache_volumes()
        except (OSError, ValueError, KeyError, IndexError, subprocess.SubprocessError, BuildError) as e:
            unread = f"the cache volumes could not be read: {str(e)[:160]}"
    others = served(P)
    for c in out:
        if c["app"] in others:
            c["used"] = max(c["used"], float(others[c["app"]].get("t") or 0))
        elif QUEUE_RE.match(c["app"]):
            c["used"] = max([c["used"], *(float(r.get("t") or 0) for r in records(ctx, c["app"])[:1])])
    return {"caches": out, "unread": unread}


def cache_plan(pctl, ctx, *, now: float | None = None) -> dict:
    """What `pctl build cache` shows: every cache, the cap, and what would go."""
    P = Paths(ctx)
    got = caches(ctx)
    du = shutil.disk_usage(_there(P.root))
    apps, why = None, None
    try:
        apps = {*pctl.list_apps(ctx.repo), *served(P)}
    except (pctl.PctlError, OSError) as e:
        why = f"the apps could not be read, so none counts as gone: {str(e)[:160]}"
    limit = buildcache.cap(ctx.p, du.total)
    gone = buildcache.choose(got["caches"], apps=apps, cap=limit, now=now or time.time(), free=du.free,
                             want_free=max(int(buildcache.FREE_SHARE * du.total), disk_reserve(ctx)),
                             max_days=buildcache.number(ctx.p, "build_cache_max_days", buildcache.MAX_DAYS))
    return {"caches": got["caches"], "total_bytes": sum(c["bytes"] for c in got["caches"]), "cap_bytes": limit,
            "disk_free_bytes": du.free, "remove": gone, "unread": [w for w in (got["unread"], why) if w]}


def _drop_cache(P, c: dict) -> str | None:
    """Remove one cache; the reason when that did not work."""
    try:
        if c["kind"] == "disk":
            f = Path(c["name"])
            if f.parent != P.cache:
                return "not in the cache folder"
            f.unlink(missing_ok=True)
        else:
            r = _run(["docker", "volume", "rm", c["name"]], timeout=300, check=False)
            if r.returncode:
                return (r.stderr or r.stdout or "").strip()[:200] or "docker volume rm failed"
    except (OSError, subprocess.SubprocessError, BuildError) as e:
        return str(e)[:200]
    return None


def cache_enforce(pctl, ctx, *, locked: bool = False, now: float | None = None) -> dict:
    """Apply the rules. Without the build lock (`locked`) it takes it, and leaves everything while a build runs."""
    P = Paths(ctx)
    if not P.root.is_dir():
        return {"removed": [], "failed": [], "freed_bytes": 0}
    with contextlib.nullcontext(True) if locked else worker_lock(P, wait=False) as got:
        if not got:
            return {"removed": [], "failed": [], "freed_bytes": 0, "skipped": "a build is running"}
        p = cache_plan(pctl, ctx, now=now)
        out: dict = {"removed": [], "failed": [], "freed_bytes": 0, "cap_bytes": p["cap_bytes"], "unread": p["unread"]}
        for c in p["remove"]:
            bad = _drop_cache(P, c)
            row = {k: c[k] for k in ("app", "kind", "bytes", "rule", "why")}
            if bad:
                out["failed"].append({**row, "error": bad})
                ctx.event("build.cache_not_removed", app=c["app"], reason=bad)
            else:
                out["removed"].append(row)
                out["freed_bytes"] += c["bytes"]
                ctx.event("build.cache_removed", app=c["app"], freed_mb=round(c["bytes"] / 1e6), reason=c["why"])
        return out


def tidy_caches(pctl, ctx, locked: bool = False) -> dict:
    """The rules after a build (`locked`: under its lock) and in the daily image-gc, neither of which fails because
    of them."""
    try:
        return cache_enforce(pctl, ctx, locked=locked)
    except Exception as e:  # noqa: BLE001 - said, and tried again after the next build and the next day
        why = _short(f"{type(e).__name__}: {e}")[:200]
        ctx.event("build.cache_not_removed", reason=why)
        return {"removed": [], "failed": [], "freed_bytes": 0, "error": why}


def reset_cache(ctx, app: str) -> dict:
    """Throw an app's build cache away (the VM's cache disk, and the container's volume if there is one)."""
    P = Paths(ctx)
    with worker_lock(P, wait=True):
        f = P.cache / f"{app}.qcow2"
        size = f.stat().st_blocks * 512 if f.exists() else 0
        f.unlink(missing_ok=True)
        vol = _volume_mb(app)
        if vol or isolation(ctx) == "container":
            with contextlib.suppress(OSError, subprocess.SubprocessError):
                _run(["docker", "volume", "rm", "--force", cache_volume(app)], timeout=120, check=False)
    return {"app": app, "freed_mb": round(size / 1e6) + vol}
