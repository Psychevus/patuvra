"""Onboarding engine (stdlib only): understand a repository, propose a deployment, explain why.

Everything here is static analysis. Repository code is never executed, built or installed on the
host: files are read with size limits, symlinks are never followed, and a clone lives in a private
temporary directory that is removed afterwards. Builds run in CI (GitHub Actions) or in this server's build VM or container.

analyze(root)            -> what the app is, with file:line evidence for every claim
propose(analysis, opts)  -> manifests (compose.yaml, paas.toml, Dockerfile if missing, CI workflow),
                            policy validation, sizing against the host budget, a risk read-out and
                            the path to production given the platform's GitOps trust configuration
"""
from __future__ import annotations

import contextlib
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import time

from product import PRODUCT

P = PRODUCT["name"]
from pathlib import Path
import appsecrets
import dbmigrate
import hostclaims
import ownimage
import repocode
import repokind
import startcmd
from words import SIZE_RE, plural
import safefs  # noqa: E402 - pctl's own module: reads below the broker's trees

NOT_SOURCES = {".git", "node_modules", ".next", "vendor", "venv", ".venv", "__pycache__", "coverage", ".turbo", ".vercel", "target", ".cache"}
# Finished pages: nothing of the code is looked for in them, but a site may be all that is there. A clone without them said of a repository that has its
# page in public/ that nothing can be built, and the build of the same commit served it (R14-362).
FINISHED = {"dist", "build", "out", "public", "static"}
SKIP_DIRS = NOT_SOURCES | FINISHED
MAX_FILES, MAX_BYTES = 4000, 512 * 1024
# Which tool installs an app's packages, and how, is read from its lockfile: many are larger than MAX_BYTES, and a clone leaves them out.
LOCKFILES = ("package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb", "uv.lock", "poetry.lock", "Cargo.lock")
LOCK_MAX, LOCKS = 16 << 20, 4

SECRET_RE = re.compile(r"(SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE|CREDENTIAL|API_KEY|APIKEY|_KEY$|^KEY_|DSN|"
                       r"^(DATABASE|POSTGRES|PG|MYSQL|DB|REDIS|MONGO(DB)?|SUPABASE_DB|NEON)\w*_(URL|URI)$|SMTP_PASS|WEBHOOK)", re.I)
NOT_SECRET_RE = re.compile(r"_(DIR|PATH|FILE|ENABLED|TTL|TIMEOUT|COUNT|SIZE|MODE|NAME|HEADER|PREFIX|URL_PATH)$")
PUBLIC_PREFIX = ("NEXT_PUBLIC_", "VITE_", "PUBLIC_", "REACT_APP_", "NUXT_PUBLIC_", "EXPO_PUBLIC_")
PLATFORM_VARS = {"PORT", "HOSTNAME", "HOST", "NODE_ENV", "PWD", "HOME", "PATH", "TZ", "CI", "NEXT_RUNTIME", "NEXT_PHASE",
                 "NEXT_TELEMETRY_DISABLED", "PAAS_RELEASE", "PAAS_APP", "PAAS_ENV"}
try:                                       # names injected by earlier releases (still provided as aliases)
    from product import LEGACY_APP_ENV
    PLATFORM_VARS |= set(LEGACY_APP_ENV)
except ImportError:
    pass

FRAMEWORK_LABEL = {"nextjs": "Next.js", "node": "Node.js server", "mcp-node": "MCP server (Node)", "mcp-python": "MCP server (Python)",
                   "python-fastapi": "FastAPI", "python-flask": "Flask", "python-django": "Django", "python": "Python", "go": "Go", "rust": "Rust",
                   "static": "Static site", "dockerfile": "Container (own Dockerfile)", "unknown": "Unknown"}


class SourceError(Exception):
    pass


# ----------------------------------------------------------------------------- sources
CGNAT = ipaddress.ip_network("100.64.0.0/10")


def _public_addr(host: str) -> str | None:
    """A public IPv4/IPv6 address for host, or None if ANY answer is non-public (review BR-10)."""
    try:
        infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        return None
    addrs = []
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified
                or (ip.version == 4 and ip in CGNAT)):
            return None
        addrs.append(str(ip))
    return next((a for a in addrs if ":" not in a), addrs[0] if addrs else None)


def _public_host(host: str) -> bool:
    return _public_addr(host) is not None


def fetch_public_repo(url: str, ref: str = "", workdir: Path | None = None) -> Path:
    """Shallow, blob-limited clone of a PUBLIC https repository into a private temp dir. No hooks, no
    symlinks, no submodules, no credentials, and only public addresses (no SSRF into this host)."""
    import gitrepo
    try:
        rp = gitrepo.parse(url)
    except gitrepo.RepoError as e:
        raise SourceError(str(e)) from e
    if rp["transport"] != "https" or rp["port"] not in (None, 443):
        raise SourceError("use an https URL like https://github.com/owner/repo (a private repository: its SSH address)")
    addr = _public_addr(rp["host"])
    if not addr:
        raise SourceError("that host does not resolve to a public address")
    env = {"GIT_ALLOW_PROTOCOL": "https"}
    pin = f"{rp['host']}:443:{'[' + addr + ']' if ':' in addr else addr}"
    return _clone(rp["url"], ref, workdir, env, ["-c", "http.followRedirects=false", "-c", f"http.curloptResolve={pin}",
                                                 "-c", "protocol.https.allow=always"])


def fetch_private_repo(ctx, app: str, url: str, ref: str = "", workdir: Path | None = None) -> Path:
    """The same clone over SSH with the app's own deploy key, from a host whose key this server trusts."""
    import gitrepo
    try:
        rp = gitrepo.parse(url)
        if rp["transport"] != "ssh":
            raise SourceError("an SSH address like git@host:owner/repo.git")
        gitrepo.ready(ctx, rp)
    except gitrepo.RepoError as e:
        raise SourceError(str(e)) from e
    key = gitrepo.key_path(ctx, app)
    if not key.exists():
        raise SourceError(f"{app} has no deploy key yet: make it first, then add it to the repository")
    return _clone(rp["url"], ref, workdir, {"GIT_ALLOW_PROTOCOL": "ssh", "GIT_SSH_COMMAND": gitrepo.git_ssh(ctx, key)},
                  ["-c", "protocol.ssh.allow=always"], explain=lambda e: gitrepo.explain(e, rp))


def _clone(url: str, ref: str, workdir: Path | None, extra_env: dict, extra_cfg: list[str], explain=None) -> Path:
    if ref and not re.fullmatch(r"[\w./-]{1,100}", ref):
        raise SourceError("invalid branch or tag")
    base = Path(tempfile.mkdtemp(prefix="paas-import-", dir=str(workdir) if workdir else None))
    os.chmod(base, 0o700)
    dst = base / "src"
    env = {"PATH": "/usr/bin:/bin", "HOME": str(base), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
           "GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C", **extra_env}
    base_cfg = ["git", "-c", "core.symlinks=false", "-c", "core.hooksPath=/dev/null", "-c", "submodule.recurse=false",
                "-c", "protocol.allow=never", "-c", "credential.helper=", *extra_cfg]
    # no checkout: list the tree and materialise only small files (review BR-06: a blob filter does not
    # stop a checkout from downloading every file, so the disk could be filled)
    cmd = base_cfg + ["clone", "--quiet", "--depth", "1", "--filter=blob:limit=512k", "--no-checkout",
                      "--no-tags", "--single-branch"] + (["--branch", ref] if ref else []) + ["--", url, str(dst)]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=90, env=env)
    except subprocess.TimeoutExpired:
        shutil.rmtree(base, ignore_errors=True)
        raise SourceError("the repository took too long to fetch (90 s)")
    if p.returncode != 0:
        shutil.rmtree(base, ignore_errors=True)
        err = p.stderr.strip()
        raise SourceError("could not clone: " + (explain(err) if explain else (err.splitlines() or ["unknown error"])[-1][:200]))
    try:
        _materialise(base_cfg, dst, env)
    except Exception as e:
        shutil.rmtree(base, ignore_errors=True)
        if isinstance(e, (subprocess.SubprocessError, OSError, ValueError, IndexError)):
            raise SourceError(f"could not read what was fetched: {str(e)[:200]}") from e
        raise
    return dst


def _materialise(git_cfg: list[str], dst: Path, env: dict, max_file: int = 512 * 1024, budget: int = 40 * 1024 * 1024,
                 max_files: int = MAX_FILES) -> None:
    """Write regular files <= max_file from HEAD into dst, at most `budget` bytes in total, those near the top first: in the order of the
    alphabet a large repository was full before its package.json, and finished pages after all sources. Symlinks, submodules and anything outside the tree are never written;
    paths are checked component by component."""
    git = [*git_cfg, "-C", str(dst)]

    def ask(*args: str) -> bytes:
        r = subprocess.run([*git, *args], capture_output=True, timeout=60, env=env)
        if r.returncode != 0:
            raise SourceError("could not list the repository")
        return r.stdout
    # The sizes of what was fetched. `ls-tree -l` asks for the size of every file, and git fetches each one it lacks for that, whole and by itself: up
    # to 0.26 a repository with a few hundred photos ended here after a minute with "internal error" (R14-345)
    sizes = {sha: int(size) for sha, size in map(bytes.split, ask("cat-file", "--batch-all-objects", "--batch-check=%(objectname) %(objectsize)").splitlines())}
    total, files, large, taken = 0, [], [], 0
    for entry in ask("ls-tree", "-r", "-z", "HEAD").split(b"\0"):
        if not entry:
            continue
        meta, _, path = entry.partition(b"\t")
        mode, typ, sha = meta.split()
        if typ != b"blob" or mode not in (b"100644", b"100755"):
            continue
        rel = path.decode("utf-8", "replace")
        parts = rel.split("/")
        if any(p in ("", ".", "..") for p in parts) or parts[0] == ".git" or any(p in NOT_SOURCES for p in parts[:-1]):
            continue
        if sizes.get(sha, max_file + 1) <= max_file:
            files.append((any(p in FINISHED for p in parts[:-1]), len(parts), parts, sha))
        elif parts[-1] in LOCKFILES and len(parts) <= 3:
            large.append((len(parts), parts, sha.decode()))
    for _, parts, sha in sorted(large)[:LOCKS]:
        out = dst.joinpath(*parts)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(_lockfile(git, env, sha))
    with subprocess.Popen([*git, "cat-file", "--batch"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env) as cat:
        for *_, parts, sha in sorted(files):              # one at a time: together they may be larger than what Bridge may hold
            if taken >= max_files:
                break
            if total + sizes[sha] > budget:
                continue
            total, taken = total + sizes[sha], taken + 1
            cat.stdin.write(sha + b"\n")
            cat.stdin.flush()
            size = int(cat.stdout.readline().split()[2])
            out = dst.joinpath(*parts)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(cat.stdout.read(size + 1)[:size])


def _lockfile(git: list[str], env: dict, sha: str) -> bytes:
    """A lockfile that the clone left out, which git fetches when it is asked for it. Empty where that fails or it is larger than any: its name
    still says which tool installs. Git holds neither more than LOCK_MAX of it on the disk nor all of it in memory."""
    cmd = ["timeout", "-k", "5", "60", "prlimit", f"--fsize={LOCK_MAX}", *git, "-c", "core.bigFileThreshold=4m", "cat-file", "blob", sha]
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env) as p:
        text = p.stdout.read(LOCK_MAX + 1)
        if len(text) > LOCK_MAX:
            p.kill()
            return b""
    return text if p.returncode == 0 else b""


def _env(root: Path) -> dict:
    """For git in a fresh clone."""
    return {"PATH": "/usr/bin:/bin", "HOME": str(root), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "LC_ALL": "C"}


def left_out(root: Path) -> list[str]:
    """What a build on this server would not have of a fresh clone's repository."""
    import leftout
    return leftout.of(["git", "-C", str(root)], _env(root), "HEAD")


def clone_branch(root: Path) -> str | None:
    """The branch a fresh clone checked out (its default branch, or the one asked for); None for a tag."""
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        p = subprocess.run(["git", "-C", str(root), "symbolic-ref", "-q", "HEAD"], capture_output=True, text=True,
                           timeout=10, env=_env(root))
        ref = p.stdout.strip()
        if p.returncode == 0 and ref.startswith("refs/heads/") and re.fullmatch(r"[\w./-]{1,100}", ref[11:]):
            return ref[11:]
    return None


def build_source(url: str, branch: str | None, sub: str, docker: dict, recipe: dict | None = None,
                 app: str | None = None) -> dict | None:
    """What a build on this server needs from the analysis: a repository on any Git host (public over https, or
    private over SSH with the app's deploy key), a branch, and either a Dockerfile or a recipe that fits."""
    import gitrepo
    try:
        rp = gitrepo.parse(url)
    except gitrepo.RepoError:
        return None
    own = bool((docker or {}).get("present"))
    if not branch or rp["transport"] == "ssh-alias" or not (own or (recipe and not recipe.get("error"))):
        return None
    out = {"repo": rp["url"], "branch": branch, "context": sub or ".", "forge": rp["forge"], "name": rp["name"],
           "github": rp["github"], **({"key_app": app} if rp["transport"] == "ssh" else {})}
    if own:
        return {**out, "builder": "dockerfile", "dockerfile": f"{sub}/Dockerfile" if sub else "Dockerfile"}
    return {**out, "builder": "recipe", "recipe": recipe["label"]}


def _imported(root: Path) -> tuple[dict | None, str]:
    """(another platform's deploy file, whose settings win over guesses (migrate.py), why one could not be read)"""
    import migrate
    try:
        return migrate.read_dir(root), ""
    except Exception as e:                # noqa: BLE001 - a broken foreign file is a finding, never a failed analysis
        return None, str(e)[:200] or type(e).__name__


def recipe_of(root: Path, imported: dict | None = None) -> dict:
    """The recipe a repository without a Dockerfile is built with, as the analysis shows it (or why none fits)."""
    import recipes
    try:
        plan = recipes.plan(recipes.DirTree(root))
    except (recipes.RecipeError, OSError, ValueError) as e:
        return {"error": str(e)}
    if imported and "Procfile" in imported["source"]:        # its other lines become [release] and workers here (migrate.decorate)
        plan["warnings"] = [w for w in plan.get("warnings", []) if not w.startswith(recipes.ALSO_IN_PROCFILE)]
    return {"label": plan["label"], "stack": plan["stack"], "framework": plan["framework"], "port": plan["port"],
            "health_path": plan["health_path"], "probe": plan["probe"], "evidence": plan["evidence"],
            "warnings": plan.get("warnings", []), "images": recipes.images(plan), "database": plan.get("database") or [],
            "dockerfile": plan["files"]["Dockerfile"]}


def server_builds(ctx) -> dict:
    """Can this host build images itself (docs/autodeploy.md)? The throwaway build VM needs KVM and enough memory;
    a host without KVM can opt in to builds in a hardened container (build_isolation = "container"), and any host can give
    them to another machine (`pctl build remote`)."""
    import builder
    try:
        away = builder.elsewhere(ctx)
    except builder.BuildError as e:
        return {"ok": False, "why": str(e), "isolation": None}
    if away:
        return {"ok": True, "isolation": "away", "on": away["host"], "why": f"its images are built on {away['host']}"}
    total = 0
    with contextlib.suppress(OSError, ValueError):
        total = next(int(l.split()[1]) // 1024 for l in safefs.read_text(Path("/proc/meminfo")).splitlines() if l.startswith("MemTotal:"))
    try:
        mode = builder.isolation(ctx)
    except builder.BuildError as e:
        return {"ok": False, "why": str(e), "isolation": None}
    need = builder.memory_needed(ctx)
    if mode == "container":
        if total < need:
            return {"ok": False, "isolation": mode,
                    "why": f"a build container needs {need} MiB and this server has {total} MiB "
                           f"(build_container_memory_mb in platform.toml can be lowered)"}
        return {"ok": True, "isolation": mode,
                "why": f"a throwaway hardened container with up to {builder.opt(ctx, 'build_container_memory_mb')} "
                       f"MiB, started per build (build_isolation = \"container\": weaker than the build VM)"}
    kvm = Path("/dev/kvm").exists() or Path("/sys/class/misc/kvm").exists()   # the sandboxed broker sees /sys only
    if not kvm:
        return {"ok": False, "isolation": mode,
                "why": "this server has no hardware virtualization (/dev/kvm) for the build VM; builds in a hardened "
                       "container can be switched on instead (build_isolation = \"container\" in platform.toml, "
                       "weaker isolation: docs/autodeploy.md)"}
    if total < need:
        return {"ok": False, "isolation": mode,
                "why": f"the build VM needs {need} MiB and this server has {total} MiB "
                       f"(build_vm_memory_mb in platform.toml can be lowered, for example to 2048)"}
    return {"ok": True, "isolation": mode,
            "why": f"a throwaway VM with {builder.opt(ctx, 'build_vm_memory_mb')} MiB, started per build"}


def cleanup(src: Path) -> None:
    base = src.parent
    if base.name.startswith("paas-import-"):
        shutil.rmtree(base, ignore_errors=True)


# ------------------------------------------------------------------------------ helpers
def _read(path: Path, limit: int = MAX_BYTES) -> str:
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
            return ""
        return safefs.read_text(path, errors="replace")
    except OSError:
        return ""


def _walk(root: Path):
    n = 0
    for dirpath, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not d.startswith("."))
        for f in sorted(files):
            n += 1
            if n > MAX_FILES:
                return
            yield Path(dirpath) / f


def _rel(root: Path, p: Path) -> str:
    return str(p.relative_to(root))


def _code(root: Path):
    """(path in the repository, text) of what says something about the app: its code, and a few files of its build."""
    for p in _walk(root):
        if repocode.reads(rel := _rel(root, p)):
            yield rel, _read(p)


def _json(path: Path) -> dict:
    try:
        v = json.loads(_read(path) or "{}")
        return v if isinstance(v, dict) else {}
    except ValueError:
        return {}


# ------------------------------------------------------------------------------ analysis
def discover_env(root: Path, packages: str = "") -> list[dict]:
    found: dict[str, dict] = {}

    def add(name, where, default=None, source="code"):
        v = found.setdefault(name, {"name": name, "where": [], "default": None, "sources": set()})
        if len(v["where"]) < 3 and where not in v["where"]:
            v["where"].append(where)
        if default not in (None, "") and v["default"] is None:
            v["default"] = default
        v["sources"].add(source)
    for rel, text in _code(root):
        for name, line in repocode.variables(rel, text):
            add(name, f"{rel}:{line}")
    for name in (".env.example", ".env.sample", ".env.template", ".env.local.example", "example.env"):
        for i, line in enumerate(_read(root / name).splitlines(), 1):
            m = re.match(r"^\s*(?:export\s+)?([A-Z][A-Z0-9_]{1,63})\s*=\s*(.*)$", line)
            if m:
                val = m.group(2).strip().strip("'\"")
                safe_default = val if val and not SECRET_RE.search(m.group(1)) and len(val) <= 80 else None
                add(m.group(1), f"{name}:{i}", safe_default, "example")
    out = []
    for v in found.values():
        n = v["name"]
        if n in PLATFORM_VARS:
            kind, why = "platform", f"provided by {P}"
        elif n.startswith(PUBLIC_PREFIX):
            kind, why = "build-public", "inlined into the bundle at BUILD time: set it in CI, it is visible to every visitor"
        elif SECRET_RE.search(n) and not NOT_SECRET_RE.search(n):
            kind, why = "secret", "looks like a credential: stored encrypted; the app gets it as this variable, and as a file in /run/secrets"
        else:
            kind, why = "config", "plain configuration"
        here = dbmigrate.served_here(n, packages)
        hint = (f"a {dbmigrate.SERVED[here]}{' or MySQL' if here == 'mariadb' else ''} address: this server can run {'it' if here == 'valkey' else 'the database'} "
                "(create it under Data, then choose it when you launch), or paste another one") if here else None
        out.append({"name": n, "kind": kind, "why": why, "where": v["where"], "default": v["default"],
                    "only_in_example": v["sources"] == {"example"}, "hint": hint, "service": here})
    order = {"secret": 0, "config": 1, "build-public": 2, "platform": 3}
    return sorted(out, key=lambda e: (order[e["kind"]], e["name"]))


def dockerfile_review(text: str, read=lambda name: None) -> dict:
    res = {"present": bool(text), "user": None, "expose": None, "healthcheck": False, "issues": [], "good": [],
           "last": ownimage.last_stage(text)}
    if not text:
        return res
    res["expose"], res["port_said"] = ownimage.listens(res["last"], read) or (None, None)
    args = {m.group(1): m.group(2) for m in re.finditer(r"(?im)^ARG\s+([A-Za-z_][A-Za-z0-9_]*)=(\S+)", text)}
    stages, seen = set(), set()
    for line in text.splitlines():
        s = line.strip()
        if re.match(r"(?i)^FROM\s+(\S+)", s):
            img = re.match(r"(?i)^FROM\s+(?:--platform=\S+\s+)?(\S+)", s).group(1)
            img = re.sub(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?", lambda m_: args.get(m_.group(1), m_.group(0)), img)
            m_as = re.search(r"(?i)\sAS\s+(\S+)", s)
            if m_as:
                stages.add(m_as.group(1).lower())
            if img.lower() in stages or img in seen or img == "scratch":
                continue
            seen.add(img)
            if "@sha256:" in img:
                res["good"].append(f"base image pinned by digest ({img.split('@')[0]})")
            elif ":" not in img.split("/")[-1] or img.endswith(":latest"):
                res["issues"].append(f"base image {img} is not pinned (use a version tag or a digest)")
        m = re.match(r"(?i)^USER\s+(\S+)", s)
        if m:
            res["user"] = m.group(1)
        if re.match(r"(?i)^HEALTHCHECK\s", s):
            res["healthcheck"] = True
    if not res["user"] or res["user"] in ("root", "0", "0:0"):
        res["issues"].append(f"runs as root: {P} runs it as uid 10001 anyway, so files it writes must be writable by that uid")
    else:
        res["good"].append(f"runs as {res['user']}")
    if res["healthcheck"]:
        res["good"].append("has a HEALTHCHECK")
    return res


def _migrations(root: Path, pkg: dict, deps: dict, py: str, docker: dict, fits: dict | None) -> list[dict]:
    """What brings the app's database up to date (dbmigrate.found), and who does it already: `itself` is the app's own start, or its program."""
    import recipes
    tree, scripts = recipes.DirTree(root), repokind.table(pkg.get("scripts"))
    found = list(fits["database"]) if fits else []
    if not found:
        names = [n for n in ("alembic", "flask-migrate", "django", *dbmigrate.SERVER_DRIVERS) if re.search(rf"(?<![\w-]){re.escape(n)}(?![\w-])", py, re.I)]
        found = dbmigrate.found(tree, deps, scripts, names)
    if found and not found[0]["itself"]:
        said = dbmigrate.in_an_image(tree, (docker.get("last") or {}).get("cmd") or "", deps, scripts) if docker["present"] else ""
        found[0]["itself"] = said or next((f"{rel}, {m.group().strip()}" for rel, text in _code(root) if (m := dbmigrate.IN_CODE.search(text))), "")
    return found


def by_npx(command: str) -> str:
    """The same command in an image that has the project's packages and does not look for programs among them."""
    return f"npx {command}" if command.split(" ")[0] in ("prisma", "drizzle-kit", "knex", "sequelize", "tsx") else command


def switched_off(a: dict) -> list[str]:
    """[release] for an app whose migrations nothing runs yet, as lines that its owner switches on when it has its database, or when the image has the
    program (R14-356)."""
    import migrate
    has = next((m for m in a["migrations"] or [] if m["command"] and not m["itself"]), None)
    if not has:
        return []
    own = a["dockerfile"]["present"]
    return [f"# [release]   # {has['tool']}: nothing runs the migrations in {has['dir']}/ until these two lines are switched on (docs/jobs.md)"
            + ("; the image has to bring the program" if own else ""),
            f"# command = {json.dumps(migrate.argv(by_npx(has['command']) if own else has['command']), ensure_ascii=False)}"]


def addresses(env: list[dict]) -> list[dict]:
    """The variables of analyze that hold the whole address of a database or a cache, where a service on this server can be that."""
    return [v for v in env if v.get("service") in dbmigrate.SERVED and re.search(r"_(?:URL|URI|DSN)(?:_|$)", v["name"])]


def binds(service: str, kind: str) -> list[str]:
    """What stands under [bindings.NAME] for code that reads its address from a variable."""
    return [f'service = "{service}"', 'inject = "env"   # as a variable, which the code reads',
            *(['scheme = "postgresql"   # how the address begins: SQLAlchemy takes no postgres://'] if kind == "postgres" else [])]


def bound_later(app: str, env: list[dict]) -> list[str]:
    """[bindings.NAME] for each of these addresses, as lines to switch on once the service is there: whoever launches an app before its database has
    nothing else that says where it goes (R14-356)."""
    out = []
    for v in addresses(env):
        service = f"{app[:25]}-{'cache' if v['service'] == 'valkey' else 'db'}"
        out += [f"# [bindings.{v['name']}]   # {dbmigrate.SERVED[v['service']]} on this server: `{PRODUCT['cli']} service create {v['service']} {service}`, then switch "
                f"these lines on (docs/services.md)", *(f"# {ln}" for ln in binds(service, v["service"])), ""]
    return out


def _release(imported: dict | None, migrations: list[dict], env: list[dict], fits: dict | None) -> str:
    """The release command that the wizard starts from: the imported deploy file's, or for an app that a recipe builds the project's own, "" where
    nothing has to run and where no variable names a database to run it on."""
    if imported and imported["release"]:
        return startcmd.line_of(imported["release"])
    m = next((m for m in migrations if m["command"] and not m["itself"]), None) if fits else None
    return m["command"] if m and any(dbmigrate.ADDRESS.search(e["name"]) for e in env) else ""


def analyze(root: Path) -> dict:
    import intel
    try:
        det = intel.detect_framework(root)
    except (ValueError, OSError) as e:
        det = {"framework": "unknown", "port": 8080, "memory": "256m", "health_path": "/",
               "evidence": [f"could not read the project files: {type(e).__name__}"], "warnings": []}
    docker = dockerfile_review(_read(root / "Dockerfile"), lambda name: _read(root / name))
    imported, unread = _imported(root)
    recipe = None if docker["present"] else recipe_of(root, imported)
    fits = recipe if recipe and not recipe.get("error") else None
    det = intel.by_recipe(det, fits)
    pkg = _json(root / "package.json")
    deps = {**repokind.table(pkg.get("dependencies")), **repokind.table(pkg.get("devDependencies"))}
    py = _read(root / "requirements.txt") + _read(root / "pyproject.toml")
    claims: list[dict] = []

    def claim(kind, text, evidence, detail=None):
        claims.append({"kind": kind, "text": text, "evidence": evidence, "detail": detail})

    fw = det["framework"]
    label = fits["label"].split(" (")[0] if fits and not fw.startswith("mcp") else FRAMEWORK_LABEL.get(fw, fw)
    claim("framework", label + (f" {deps.get('next', '').lstrip('^~')}" if fw == "nextjs" else ""), det.get("evidence", []))
    pm = next((n for f, n in (("pnpm-lock.yaml", "pnpm"), ("yarn.lock", "yarn"), ("bun.lockb", "bun"), ("bun.lock", "bun"),
                              ("package-lock.json", "npm")) if (root / f).is_file()), "npm" if pkg else None)
    if pm:
        claim("tooling", f"builds with {pm}", [f"{pm} lockfile" if pm != "npm" or (root / 'package-lock.json').is_file() else "package.json"])
    node = repokind.table(pkg.get("engines")).get("node") or _read(root / ".nvmrc").strip() or None
    # app router / output modes (Next.js)
    nxt = {}
    if fw == "nextjs":
        cfg = next((root / n for n in ("next.config.ts", "next.config.mjs", "next.config.js") if (root / n).is_file()), None)
        ctext = _read(cfg) if cfg else ""
        nxt = {"app_router": (root / "app").is_dir() or (root / "src" / "app").is_dir(),
               "pages_router": (root / "pages").is_dir() or (root / "src" / "pages").is_dir(),
               "standalone": bool(re.search(r"output\s*:\s*['\"]standalone['\"]", ctext)),
               "static_export": bool(re.search(r"output\s*:\s*['\"]export['\"]", ctext)),
               "images": "sharp" in deps or "next/image" in "".join(_read(p)[:20000] for p in list(_walk(root))[:400] if p.suffix in (".tsx", ".jsx"))}
        if nxt["static_export"]:
            claim("runtime", "static export: no server needed", [f"{cfg.name}: output 'export'"])
    # health endpoint
    route = repocode.health_route(_code(root))
    health = route[0] if route else det["health_path"]
    if route:
        claim("health", f"health endpoint {health}", [route[1]])
    else:
        claim("health", f"no health endpoint found: {P} will probe {health}", [],
              "add a fast route that does not touch the database, so a slow DB never blocks a release")
    # long-lived connections
    longlived = []
    for name in ("ws", "socket.io", "@socket.io/redis-adapter", "graphql-ws", "@trpc/server"):
        if name in deps:
            longlived.append(f"package.json: {name}")
    streams = []
    for rel, txt in _code(root):
        if re.search(r"text/event-stream|new ReadableStream|StreamingTextResponse|renderToReadableStream|websocket", txt, re.I):
            streams.append(rel)
            if len(streams) >= 3:
                break
    if longlived or streams:
        claim("connections", "long-lived connections (WebSockets or streaming)", longlived + streams,
              "drain time set to 30 s so open streams can finish on the old release during a switch")
    # data
    db = []
    for name in ("pg", "postgres", "@neondatabase/serverless", "@supabase/supabase-js", "prisma", "@prisma/client", "drizzle-orm",
                 "kysely", "typeorm", "sequelize", "mongoose", "mysql2", "redis", "ioredis"):
        if name in deps:
            db.append(f"package.json: {name}")
    for name in ("psycopg", "psycopg2", "asyncpg", "sqlalchemy", "django", "redis", "pymongo"):
        if re.search(rf"\b{name}\b", py, re.I):
            db.append(f"python: {name}")
    migrations = _migrations(root, pkg, deps, py, docker, fits)
    if db:
        claim("data", "uses a database: " + ", ".join(sorted({x.split(": ")[1] for x in db})[:4]), db)
    for m in migrations:
        claim("migrations", f"{m['tool']}: {plural(m['files'], 'migration file')} in {m['dir']}/" if m["files"] else f"{m['tool']} migrates the database", [m["dir"]],
              (f"the app does it itself when it starts ({m['itself']}); " if m["itself"] else f"`{m['command']}` runs them; " if m["command"] else "")
              + "keep each migration backward compatible (expand, then contract) so the previous release keeps working during the switch and after a rollback")
    env = discover_env(root, "\n".join((*deps, py, *(_read(root / f) for f in ("go.mod", "Cargo.toml", "Gemfile")), "\n".join(
        re.findall(r'\bprovider\s{0,9}=\s{0,9}"(\w{1,20})"', _read(root / "prisma" / "schema.prisma"))))))
    pub = [e["name"] for e in env if e["kind"] == "build-public"]
    if pub:
        claim("env", plural(len(pub), "build-time public variable"), [", ".join(pub[:5])],
              "values are baked into the JavaScript bundle: set them in CI, never put secrets there")
    if docker["present"]:
        claim("build", "builds with your Dockerfile", ["Dockerfile"] + docker["good"][:2],
              "; ".join(docker["issues"]) or None)
        claim("port", *((f"listens on port {docker['expose']}", [docker["port_said"]]) if docker["expose"] else
                        (f"the Dockerfile names no port: {P} expects the app on {det['port']}", [], "another one goes under Advanced")))
    elif not fits:
        claim("build", "no Dockerfile, and no recipe fits", [], recipe["error"])
    else:
        claim("build", f"no Dockerfile needed: built with the {fits['label']} recipe", fits["evidence"][:4], "; ".join(fits["warnings"]) or None)
        if not any(c["kind"] == "health" and c["evidence"] for c in claims):
            health = fits["health_path"]                  # no health route of its own: the recipe probes the page
            claims[:] = [c for c in claims if c["kind"] != "health"]
            claim("health", f"no health endpoint found: {P} will probe {health}", [],
                  "add a fast route that does not touch the database, so a slow DB never blocks a release")
    port = docker.get("expose") or (fits["port"] if fits else det["port"])
    sizing = size_recommendation(fw, nxt, bool(longlived or streams), bool(db))
    if unread:
        claim("imported", "a deploy file from another platform could not be read", [], unread)
    if imported:
        claim("imported", f"settings from {imported['label']} ({imported['source']})", imported["mapped"][:6],
              "; ".join(imported["unsupported"][:3]) or None)
        if imported["port"]:                                # where that platform sent its visitors: proven, EXPOSE is a note
            port = imported["port"]
            claims[:] = [c for c in claims if c["kind"] != "port"]
            claim("port", f"listens on port {port}", [imported["source"]])
        if imported["health_path"]:
            health = imported["health_path"]
            claims[:] = [c for c in claims if c["kind"] != "health"]
            claim("health", f"health endpoint {health}", [imported["source"]])
        if imported["memory"]:
            sizing = {**sizing, "memory": imported["memory"]}
        if imported["cpus"]:
            sizing = {**sizing, "cpus": imported["cpus"]}
        names = {e["name"] for e in env}
        for k in imported["secrets"]:
            if k not in names:
                env.append({"name": k, "kind": "secret", "why": f"a secret on {imported['label']}: set its value here",
                            "where": [imported["source"]], "default": None, "only_in_example": False, "hint": None})
        for k, v in imported["env"].items():
            hit = next((e for e in env if e["name"] == k), None)
            if hit is None:
                env.append({"name": k, "kind": "config", "why": f"plain setting from {imported['source']}",
                            "where": [imported["source"]], "default": v, "only_in_example": False, "hint": None})
            elif hit["kind"] == "config":
                hit["default"] = v
        if imported["release"] and not migrations:
            migrations.append({"tool": imported["label"], "dir": imported["source"], "files": 0, "command": startcmd.line_of(imported["release"]), "itself": ""})
    return {"framework": fw, "label": label, "port": port, "health_path": health,
            "package_manager": pm, "node": node, "nextjs": nxt, "claims": claims, "env": env,
            "database": db, "migrations": migrations, "release": _release(imported, migrations, env, fits), "long_lived": bool(longlived or streams),
            "dockerfile": docker, "recipe": recipe, "sizing": sizing, "warnings": det.get("warnings", []),
            "db_portability": db_portability(root), "platform_contract": platform_contract(root),
            **({"imported": imported} if imported else {})}


# Provider-specific capabilities an app may depend on. Each pattern: (capability, regex, why it matters).
# "Do not assume plain PostgreSQL can replace Supabase": this proves or disproves it from the code itself.
PORTABILITY_SIGNS = [
    ("supabase-client", r"@supabase/supabase-js|from\s+['\"]@supabase/|createClient\(\s*process\.env\.(NEXT_PUBLIC_)?SUPABASE",
     "talks to Supabase's HTTP APIs (PostgREST, Auth, Storage), not only to Postgres"),
    ("supabase-auth", r"\.auth\.(signIn|signUp|getUser|getSession|onAuthStateChange|admin\.)|@supabase/(auth-helpers|ssr)|/auth/v1/",
     "users and sessions live in Supabase Auth (auth.users); plain Postgres has no equivalent"),
    ("row-level-security", r"auth\.uid\(\)|auth\.jwt\(\)|CREATE\s+POLICY|ENABLE\s+ROW\s+LEVEL\s+SECURITY",
     "tenant isolation is enforced by RLS policies tied to Supabase JWTs; it must be re-created, not just copied"),
    ("supabase-storage", r"\.storage\s*\.from\(|storage\.objects|storage\.buckets",
     "files live in Supabase Storage (S3-backed), outside the database"),
    ("supabase-realtime", r"\.channel\(|postgres_changes|supabase_realtime",
     "live updates come from Supabase Realtime (logical replication + websockets)"),
    ("edge-functions", r"supabase/functions/|functions\.invoke\(",
     "server code runs as Supabase Edge Functions (Deno)"),
    ("postgrest-rpc", r"\.rpc\(\s*['\"]|/rest/v1/rpc/", "SQL functions are called through PostgREST RPC"),
    ("postgrest-http", r"/rest/v1/(?!rpc/)", "tables are read and written through PostgREST (Supabase Data API) over HTTP, "
     "not the PostgreSQL protocol: a replacement needs PostgREST and its JWT roles in front of the database"),
    ("db-scheduler", r"\bpg_cron\b|cron\.schedule\(", "jobs run inside the database (pg_cron, Supabase Cron): a replacement "
     "needs the extension or an external scheduler"),
    ("neon-serverless", r"@neondatabase/serverless|neon\(process\.env", "uses Neon's HTTP/websocket driver"),
    ("plain-sql", r"from\s+['\"](pg|postgres|@prisma/client|drizzle-orm[^'\"]*|kysely|knex|typeorm|sequelize)['\"]|DATABASE_URL",
     "plain PostgreSQL protocol through a driver or ORM: portable"),
]
SCAN_EXT = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".sql", ".py", ".go", ".rb", ".toml", ".json"}


def db_portability(root: Path, limit_files: int = 4000, limit_bytes: int = 30 << 20) -> dict:
    """Which external-database capabilities does the code use, with file:line evidence, and can the data
    move to a native Postgres service as-is? Static reading only, bounded in files and bytes."""
    found: dict[str, list[str]] = {}
    pats = [(cap, re.compile(rx, re.I)) for cap, rx, _ in PORTABILITY_SIGNS]
    seen = bytes_read = 0
    for f in sorted(root.rglob("*")):
        rel = f.relative_to(root)
        if seen >= limit_files or bytes_read >= limit_bytes:
            break
        if f.is_symlink() or not f.is_file() or f.suffix not in SCAN_EXT or any(
                part in SKIP_DIRS for part in rel.parts[:-1]):
            continue
        if f.name in ("package-lock.json", "pnpm-lock.yaml", "yarn.lock"):
            continue
        seen += 1
        try:
            text = safefs.read_text(f, errors="replace")[:500_000]
        except OSError:
            continue
        bytes_read += len(text)
        for n, line in enumerate(text.splitlines(), 1):
            for cap, rx in pats:
                if rx.search(line) and len(found.setdefault(cap, [])) < 5:
                    found[cap].append(f"{rel}:{n}")
    why = {cap: w for cap, _, w in PORTABILITY_SIGNS}
    specific = [c for c in found if c not in ("plain-sql",)]
    hard = [c for c in specific if c in ("supabase-storage", "supabase-realtime", "edge-functions")]
    plane = [c for c in specific if c in ("supabase-auth", "row-level-security", "postgrest-rpc", "postgrest-http",
                                          "db-scheduler")]
    if plane and not hard:
        verdict = ("supabase-plane", "Move the app and the data: a Supabase-compatible data plane on this server provides "
                   "what the code uses (" + ", ".join(plane) + "): Auth with MFA, the Data API, RLS on auth.uid(), pg_cron. "
                   "pctl service create supabase, then pctl service import proves the copy.")
    elif hard:
        verdict = ("keep-external", "Move the app, keep the database where it is: it depends on provider services "
                   "(" + ", ".join(hard) + ") that plain PostgreSQL does not provide. Moving them is a separate project.")
    elif specific:
        verdict = ("portable-with-changes", "The data is portable, but the code calls provider APIs (" + ", ".join(specific)
                   + "); switch those calls to the PostgreSQL protocol before moving the database.")
    elif "plain-sql" in found:
        verdict = ("portable", "Plain PostgreSQL through a driver or ORM: a native service can host it after a "
                   "drill-verified import (pg_dump in, rows checked, then switch the binding).")
    else:
        verdict = ("no-database", "No database access found in the code.")
    return {"verdict": verdict[0], "explanation": verdict[1], "scanned_files": seen,
            "capabilities": [{"capability": c, "why": why[c], "evidence": found[c]} for c in found]}


# The runtime contract an app has with the platform it came from: variables it reads and APIs it calls. Lines that
# compare the platform's environment name to "production" gate behaviour (often security) on that platform alone.
CONTRACT_SIGNS = [
    ("vercel-env", re.compile(r"\bVERCEL_(ENV|URL|REGION|GIT_[A-Z_]+|PROJECT_PRODUCTION_URL|BRANCH_URL|DEPLOYMENT_ID|OIDC_TOKEN)\b")),
    ("vercel-api", re.compile(r"api\.vercel\.com")),
    ("vercel-packages", re.compile(r"""from\s+["']@vercel/|require\(["']@vercel/""")),
]
GATE_RE = re.compile(r"VERCEL_ENV\s*[!=]==?\s*[\"']production[\"']|[\"']production[\"']\s*[!=]==?\s*[^;]*VERCEL_ENV")


def platform_contract(root: Path, limit_files: int = 4000, limit_bytes: int = 30 << 20) -> dict:
    """What would silently change off the old platform: variables read, APIs called, and production gates."""
    found: dict[str, list[str]] = {}
    gates: list[str] = []
    seen = bytes_read = 0
    for f in sorted(root.rglob("*")):
        rel = f.relative_to(root)
        if seen >= limit_files or bytes_read >= limit_bytes:
            break
        if f.is_symlink() or not f.is_file() or f.suffix not in SCAN_EXT or any(
                part in SKIP_DIRS for part in rel.parts[:-1]) \
                or re.search(r"\.(test|spec)\.[jt]sx?$", f.name):
            continue
        seen += 1
        try:
            text = safefs.read_text(f, errors="replace")[:500_000]
        except OSError:
            continue
        bytes_read += len(text)
        for n, line in enumerate(text.splitlines(), 1):
            for cap, rx in CONTRACT_SIGNS:
                if rx.search(line) and len(found.setdefault(cap, [])) < 8:
                    found[cap].append(f"{rel}:{n}")
            if GATE_RE.search(line) and len(gates) < 20:
                gates.append(f"{rel}:{n}")
    advice = []
    if found.get("vercel-env"):
        advice.append('declare compat = "vercel" per environment: VERCEL_ENV (production|preview), VERCEL_URL, '
                      "VERCEL_GIT_COMMIT_SHA (the release id) and VERCEL_REGION are then supplied on purpose")
    if gates:
        advice.append(f"{plural(len(gates), 'line')} switch behaviour on VERCEL_ENV == 'production'; without compat they take the "
                      "non-production path in production. Read each one: they are often security checks")
    if found.get("vercel-api"):
        advice.append("the code calls Vercel's REST API: that feature has no equivalent here until it is replaced")
    return {"signals": [{"signal": c, "evidence": e} for c, e in found.items()], "production_gates": gates,
            "advice": advice, "scanned_files": seen}


def size_recommendation(fw: str, nxt: dict, longlived: bool, db: bool) -> dict:
    base = {"nextjs": 320, "node": 160, "mcp-node": 128, "mcp-python": 128, "python-fastapi": 192, "python-flask": 160,
            "python-django": 256, "python": 256, "go": 64, "rust": 64, "static": 32, "dockerfile": 256, "unknown": 256}.get(fw, 256)
    why = [f"{FRAMEWORK_LABEL.get(fw, fw)} baseline {base} MiB"]
    if nxt.get("static_export"):
        base, why = 32, ["static export: served as files"]
    if nxt.get("images"):
        base += 96; why.append("+96 MiB image optimisation (sharp)")
    if longlived:
        base += 32; why.append("+32 MiB connection buffers")
    if db:
        base += 32; why.append("+32 MiB connection pool")
    mem = int(-(-base * 1.25 // 32) * 32)        # 25 % headroom, rounded up to 32 MiB
    why.append("+25 % headroom")
    return {"memory": f"{mem}m", "memory_mib": mem, "cpus": 1.0 if fw != "static" else 0.25, "why": why}


# ------------------------------------------------------------------------------ proposal
def propose(pctl, ctx, analysis: dict, opts: dict) -> dict:
    """Manifests + validation + sizing + risk + the path to production. Writes nothing."""
    one = _Proposal(pctl, ctx, analysis, opts)
    files, imported_risks = one.files()
    valid = one.validation(files)
    capacity = one.capacity()
    risks = [*one.risks(), *imported_risks]
    if not capacity["fits"]:
        risks.append({"level": "high", "text": f"needs {pctl.fmt_bytes(capacity['need'])} during switches but only "
                                               f"{pctl.fmt_bytes(capacity['free'])} of the memory budget is free"})
    level = next((lv for lv in ("high", "medium") if any(r["level"] == lv for r in risks)), "low")
    return {"name": one.name, "environments": one.envs, "hosts": one.hosts, "memory": one.mem, "files": files, "validation": valid,
            "capacity": capacity, "risk": {"level": level, "items": risks}, "secrets_required": one.secrets, "path": one.path(),
            "release_needs": one.release_needs() if one.release and not one.imp else [],
            "can_run_here": one.served,
            **one.build_and_hint()}


class _Proposal:
    """What the wizard proposes for one analysis and the owner's choices (propose)."""

    def __init__(self, pctl, ctx, analysis: dict, opts: dict) -> None:
        self.pctl, self.ctx, self.analysis, self.opts = pctl, ctx, analysis, opts
        self.name = name = (opts.get("name") or "").strip()
        if not pctl.NAME_RE.match(name):
            raise pctl.PctlError("app name: lowercase letters, digits and '-', starting with a letter (max 31)")
        self.envs = [e for e in (opts.get("environments") or ["production"]) if e in ("production", "staging", "preview")]
        self.domain = ctx.p.get("domain") or "example.com"
        self.catalog = bool(analysis.get("catalog"))
        self.imp: dict | None = analysis.get("imported") if not self.catalog else None
        self.hosts = {e: self.hosts_of(e) for e in self.envs}
        for h in (h for hs in self.hosts.values() for h in hs):
            if not pctl.HOST_RE.match(h):
                raise pctl.PctlError(f"{h!r} is not a valid hostname")
        self.mem = str(opts.get("memory") or analysis["sizing"]["memory"])
        self.checked_choices()
        self.src: dict | None = analysis.get("build_source")
        self.builds: dict | None = None
        self.here = self.built_here()                    # autodeploy builds the branch here and pins the digest
        self.port = int(opts.get("port") or analysis["port"])
        self.hp = opts.get("health_path") or analysis["health_path"]
        self.recipe: dict = (analysis.get("recipe") or {}) if self.here and self.src.get("builder") == "recipe" else {}
        if self.recipe and self.port < 1024:
            raise pctl.PctlError("port: an app built from a recipe runs as an ordinary user, so its port is 1024 or higher")
        self.served = self.served_here()
        bound = {v["name"] for v in self.served if v["chosen"]}
        self.has_address = any(dbmigrate.ADDRESS.search(k) for k in bound)
        named = [e["name"] for e in analysis["env"] if e["kind"] == "secret" and e["name"] not in bound]
        self.without = [k for k in named if k in (opts.get("without") or [])]        # a person said the app starts without them
        self.secrets = [k for k in named if k not in self.without]
        self.release = self.release_command()
        if self.imp:
            self.imp = {**self.imp, "release": self.release or None}

    # ---- the choices

    def release_command(self) -> str:
        """What each new release runs once, before it starts: what the owner wrote ("" for nothing), what the imported deploy file says, or the
        project's own way to bring its database up to date, where the recipe keeps the tool in the image and the database has an address."""
        given = self.opts.get("release")
        if given is not None:
            if len(str(given)) > 500 or re.search(r"[\x00-\x1f\x7f]", str(given)):
                raise self.pctl.PctlError("release command: one line of at most 500 characters")
            return str(given).strip()
        left_out = any(dbmigrate.ADDRESS.search(k) for k in self.without) and not self.has_address and not self.release_needs()
        fits = self.imp and self.imp["release"] or self.recipe and not left_out
        return self.analysis.get("release") or "" if fits else ""

    def served_here(self) -> list[dict]:
        """Each secret that a service on this server can be the address of, with the services there are and the one that the owner chose ({variable:
        service} in opts["bind"]). The databases of an imported deploy file have their own way (migrate.decorate)."""
        import services
        given = self.opts.get("bind")
        given = {k: v for k, v in given.items() if v} if isinstance(given, dict) else {}
        out = []
        if not (self.imp or {}).get("databases"):
            have = [s for s in services.all_services(self.ctx) if not s.get("stopped")]
            out = [{"name": v["name"], "kind": v["service"], "label": dbmigrate.SERVED[v["service"]], "chosen": given.get(v["name"]),
                    "services": [s["name"] for s in have if s.get("kind") == v["service"]]} for v in addresses(self.analysis["env"]) if v["kind"] == "secret"]
        for name, service in given.items():
            if not any(v["name"] == name and service in v["services"] for v in out):
                raise self.pctl.PctlError(f"{str(name)[:60]}: this server has no service {str(service)[:40]!r} that can be behind it (Data shows what there is)")
        return out

    def release_needs(self) -> list[str]:
        """The secrets of which the migrations need one: each names a database, and none is bound to a service of this server."""
        return [] if self.has_address else [k for k in self.secrets if dbmigrate.ADDRESS.search(k)]

    def hosts_of(self, env: str) -> list[str]:
        given = [h.strip().lower() for h in (self.opts.get("hosts") or {}).get(env, []) if h.strip()]
        if given or env == "preview":
            return given
        if env == "production":
            return (self.imp or {}).get("hosts") or [f"{self.name}.{self.domain}"]
        return [f"{self.name}-{env}.{self.domain}"]

    def checked_choices(self) -> None:
        opts, error = self.opts, self.pctl.PctlError
        if not SIZE_RE.match(self.mem):              # up to 0.26 "1g" was refused, which Bridge offers (R14-277)
            raise error("memory: a size like 512m or 1g")
        if opts.get("image") and not re.fullmatch(r"[a-z0-9][a-z0-9._:/-]{0,200}@sha256:[0-9a-f]{64}", str(opts["image"])):
            raise error("image: registry/name@sha256:<64 hex> (pinned by digest)")
        if not re.fullmatch(r"/[A-Za-z0-9/_.~-]{0,120}", str(opts.get("health_path") or self.analysis["health_path"])):
            raise error("health path: a URL path like /api/health")
        if bad := [e["name"] for e in self.analysis["env"] if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", str(e["name"]))]:
            raise error(f"{str(bad[0])[:40]!r} is not the name of a variable")         # both go into files as they are
        if opts.get("port") and not 1 <= int(opts["port"]) <= 65535:
            raise error("port: 1..65535")

    def built_here(self) -> bool:
        src, opts = self.src, self.opts
        if src and src.get("key_app") and self.name != src["key_app"]:
            raise self.pctl.PctlError(f"the deploy key was made for {src['key_app']}: keep that name (or start again with "
                                      f"the new one, which makes a new key)")
        if not src or opts.get("image") or self.catalog:
            return False
        self.builds = server_builds(self.ctx)
        return self.builds["ok"] and opts.get("build", "server") == "server"

    # ---- the files

    def files(self) -> tuple[dict[str, str], list[dict]]:
        """({path: text}, what an imported deploy file brings with it that is worth knowing)."""
        compose, paas = self.reviewed() if self.catalog else (self.compose_yaml(), self.paas_toml())
        files = {f"apps/{self.name}/compose.yaml": compose, f"apps/{self.name}/paas.toml": paas}
        if not self.imp:
            return files, []
        import migrate                          # workers, release command, cron, volumes, databases, replicas
        import services
        have = {sv["name"]: sv.get("kind") for sv in services.all_services(self.ctx)}
        return migrate.decorate(files, self.imp, self.name, self.here, have)

    def reviewed(self) -> tuple[str, str]:
        """A ready-made app: its own reviewed service definition, from this server's registry."""
        import catalog
        e = self.analysis["catalog"] = catalog.entry(str(self.analysis["catalog"].get("id")))   # the reviewed file, not the stored copy
        first = next((hs[0] for hs in self.hosts.values() if hs), f"{self.name}.{self.domain}")
        return (catalog.compose(e, self.name, catalog.local_image(e), first),
                catalog.paas_toml(e, self.name, [x for x in self.envs if x != "preview"], self.hosts, self.mem,
                                  self.opts.get("private", True) is not False))

    def image(self) -> str:
        if self.here:
            return f"127.0.0.1:5000/{self.name}@{self.pctl.UNBUILT}"
        owner = re.sub(r"[^a-z0-9-]", "", (self.opts.get("owner") or "your-github-user").lower()) or "your-github-user"
        return self.opts.get("image") or f"ghcr.io/{owner}/{self.name}@{self.pctl.UNBUILT}"       # CI pins the real digest

    def runs_node(self) -> bool:
        return self.recipe.get("stack") == "node" if self.recipe else self.analysis["framework"] in ("nextjs", "node", "mcp-node")

    def health_test(self) -> list[str]:
        """A recipe's image has its own way to ask, also where CI builds it (`pctl init` writes the recipe down)."""
        recipe = self.recipe or {} if self.own_image() else self.recipe or self.analysis.get("recipe") or {}
        if recipe.get("probe"):
            import recipes
            return recipes.healthcheck(recipe, self.port, self.hp)
        return ownimage.health_test(self.analysis["dockerfile"].get("last") or {}, self.port, self.hp)

    def own_image(self) -> bool:
        return bool(self.analysis["dockerfile"].get("present") or self.opts.get("image"))

    def env_lines(self) -> list[str]:
        """Plain configuration: the repository's defaults, and what the owner typed over them."""
        env = self.analysis["env"]
        chosen = {**{e["name"]: e["default"] for e in env if e["kind"] == "config" and e["default"] is not None},
                  **{k: v for k, v in (self.opts.get("env") or {}).items() if v not in (None, "")}}
        known = {e["name"]: e["kind"] for e in env}
        out = []
        for k, v in sorted(chosen.items()):
            if k in ("PORT", "NODE_ENV" if self.runs_node() else "PYTHONUNBUFFERED"):
                continue                       # written by compose_yaml: once only (Compose refuses a duplicate key)
            if not re.fullmatch(r"[A-Z][A-Z0-9_]{1,63}", k) or not isinstance(v, str) or len(v) > 512 or "\n" in v or "$" in v:
                raise self.pctl.PctlError(f"environment {k}: invalid name or value (no '$', no newlines, max 512 chars)")
            if known.get(k) == "secret" or SECRET_RE.search(k):
                raise self.pctl.PctlError(f"{k} looks like a secret: set it as a secret, not as plain configuration")
            out.append(f"      {k}: {json.dumps(v)}")
        return out

    def compose_yaml(self) -> str:
        analysis, long = self.analysis, self.analysis["long_lived"]
        env_lines, last = self.env_lines(), analysis["dockerfile"].get("last") or {}
        tmpfs = ['"/tmp:size=64m,uid=10001,gid=10001"', *(['"/app/.next/cache:size=256m,uid=10001,gid=10001"'] if analysis["framework"] == "nextjs" else []),
                 *(f'"{d}:size=64m,uid=10001,gid=10001"' for d in ownimage.scratch_dirs(last))]
        stack = ["      NODE_ENV: production"] if self.runs_node() else \
            ["      PYTHONUNBUFFERED: \"1\""] if (self.recipe.get("stack") == "python" if self.recipe else True) else []
        return "\n".join([
            f"# {self.name}: {analysis['label']} - generated by {P} onboarding (edit freely; Git is the source of truth)",
            "services:", "  web:", f"    image: {self.image()}", '    user: "10001:10001"', "    read_only: true",
            f"    tmpfs: [{', '.join(tmpfs)}]",
            "    environment:", f"      PORT: \"{self.port}\"", *stack, *env_lines,
            "    healthcheck:", *ownimage.as_yaml(self.health_test()), "      interval: 15s", "      start_interval: 1s",
            "      start_period: 20s", f"      timeout: {ownimage.TIMEOUT + 1}s", "      retries: 3",
            f"    stop_grace_period: {'35s' if long else '15s'}", ""])

    def paas_toml(self) -> str:
        secrets = self.secrets
        lines = [f'name = "{self.name}"', 'route_service = "web"', f"port = {self.port}", f'health_path = "{self.hp}"', "",
                 "[defaults]", f'memory = "{self.mem}"', f"cpus = {self.analysis['sizing']['cpus']}", "wait_timeout = 90",
                 f"drain_seconds = {30 if self.analysis['long_lived'] else 3}", ""]
        for e in self.envs:
            lines += [f"[env.{e}]", f"hosts = {json.dumps(self.hosts[e])}",
                      *([f'secrets = "secrets.{e}.env.age"', "secrets_env = { " + ", ".join(f'{k} = "{k}"' for k in secrets)
                         + " }   # the code reads them as variables"] if secrets and e != "preview" else []), ""]
        if self.release and not self.imp:                         # with an imported deploy file: migrate.decorate writes it
            import migrate
            lines += ["[release]   # runs once per new release, before it starts (docs/jobs.md)",
                      f"command = {json.dumps(migrate.argv(self.release), ensure_ascii=False)}", ""]
        elif not self.imp and self.opts.get("release") is None and (off := switched_off(self.analysis)):       # "" is an owner's word: nothing
            lines += [*off, ""]
        for v in (v for v in self.served if v["chosen"]):
            lines += [f"[bindings.{v['name']}]   # {v['label']} on this server: the app gets an account of its own there (docs/services.md)",
                      *binds(v["chosen"], v["kind"]), ""]
        without = [v["name"] for v in self.served if v["name"] in self.without]
        paas = "\n".join([*lines, *bound_later(self.name, [e for e in self.analysis["env"] if e["name"] in without])])
        return paas + self.autodeploy(paas) if self.here else paas

    def autodeploy(self, before: str) -> str:
        """The [autodeploy] section, judged by autodeploy itself with the file it goes into."""
        import autodeploy
        import tomllib
        src = self.src
        text = "\n".join(["[autodeploy]   # every push to this branch is built on this server and deployed",
                          f'repo = "{src["repo"]}"', f'branch = "{src["branch"]}"', 'build = "server"',
                          *([f'dockerfile = "{src["dockerfile"]}"'] if src.get("dockerfile") else
                            [f'# no Dockerfile: built with the {src.get("recipe")} recipe '
                             f'(`{PRODUCT["cli"]} build recipe {self.name}` shows the Dockerfile it writes)']),
                          f'context = "{src["context"]}"',
                          *(["previews = true   # each pull request gets its own preview"] if "preview" in self.envs else []), ""])
        try:
            doc = tomllib.loads(before + text)
            autodeploy.validate(self.name, doc["autodeploy"], doc)
        except Exception as ex:                          # noqa: BLE001 - a wizard bug must read as one, not as a 500
            raise self.pctl.PctlError(f"the build settings are not valid: {ex}") from ex
        return text

    # ---- what would become of them

    def validation(self, files: dict[str, str]) -> dict:
        """Policy validation with the real validator, against a scratch copy of the state layout."""
        errors: list[str] = []
        with tempfile.TemporaryDirectory(prefix="paas-propose-") as tmp:
            repo = Path(tmp)
            for rel, content in files.items():
                (repo / rel).parent.mkdir(parents=True, exist_ok=True)
                # secrets files do not exist yet: validate structure and policy without them
                (repo / rel).write_text("\n".join(l for l in content.splitlines() if not l.startswith(("secrets = ", "secrets_env = "))) + "\n")
            try:
                for e in (e for e in self.envs if e != "preview"):
                    spec = self.pctl.build_spec(self.ctx, self.name, e, repo=repo)
                    errors += [f"{e}: {v}" for v in (*spec.get("violations", []), *hostclaims.refusals(
                        self.pctl, self.ctx, self.name, e, self.hosts[e], repo=repo))]
            except self.pctl.PctlError as ex:
                errors = [str(ex)]
            except Exception as ex:   # the validator must never take the wizard down
                errors = [f"validator error: {type(ex).__name__}: {str(ex)[:120]}"]
        return {"ok": not errors, "errors": errors}

    def capacity(self) -> dict:
        """Sizing against the host's budget."""
        host = self.pctl.status(self.ctx)["host"]
        budget, committed, imp = host["memory_budget"], host["committed_app_memory"], self.imp
        copies = 1 if self.catalog else 2      # blue/green: old + new run together; a ready-made app recreates (one copy)
        per_env = 1 + (len(imp["workers"]) + max(0, (imp.get("replicas") or 1) - 1) if imp else 0)   # workers, copies
        need = self.pctl.parse_size(self.mem) * per_env * sum(1 for e in self.envs if e != "preview") * copies
        return {"need": need, "free": budget - committed, "budget": budget, "fits": committed + need <= budget, "copies": copies}

    def risks(self) -> list[dict]:
        """What the owner should know before they say yes (deterministic)."""
        analysis, out = self.analysis, []
        if self.secrets:
            out.append({"level": "info", "text": f"{plural(len(self.secrets), 'secret')} to set before the first deploy, or to leave out on purpose: "
                        + ", ".join(self.secrets[:5])})
        if said := self.of_migrations():
            out.append({"level": "medium", "text": said})
        if analysis["long_lived"]:
            out.append({"level": "info", "text": "long-lived connections: drain set to 30 s; WebSocket clients should reconnect on close code 1001"})
        out += [{"level": "low", "text": i} for i in analysis["dockerfile"]["issues"] or []]
        if self.own_image() and (add := ownimage.lacks(analysis["dockerfile"].get("last") or {})):
            out.append({"level": "high", "text": add})
        pub = [e["name"] for e in analysis["env"] if e["kind"] == "build-public"]
        if pub:
            out.append({"level": "medium", "text": f"build-time public variables ({', '.join(pub[:4])}) are baked in when the image is built: "
                        + ("add them to the app's secrets, set build_env = true under [autodeploy] and push again"
                           if self.here else "they must be set in CI") + "; changing them needs a rebuild"})
        out += self.build_risks()
        out += [{"level": "low", "text": f"recipe: {w}"} for w in self.recipe.get("warnings", [])]
        return out + (self.catalog_risks() if self.catalog else [])

    def of_migrations(self) -> str:
        """Who brings the database up to date. Up to 0.26 this said that migrations run before traffic switches, also where nothing ran them (R14-356)."""
        known = [m for m in self.analysis["migrations"] or [] if self.release or m["itself"] or m["files"] or m["command"]]
        compatible = "keep migrations backward compatible (the previous release keeps serving during the switch and after a rollback)"
        if self.release:
            bring = "" if self.recipe or self.imp else "; the image has to bring that program"
            return f"`{self.release[:120]}` runs once for each new release, before it starts ([release] in paas.toml){bring}: {compatible}"
        if not known:
            return ""
        m = known[0]
        if m["itself"]:
            return f"the app brings its database up to date by itself when it starts ({m['itself'][:120]}): {compatible}"
        way = f" (`{by_npx(m['command'][:120])}`; the image has to bring that program)" if m["command"] and not self.recipe else f" (`{m['command'][:120]}`)" if m["command"] else ""
        return (f"{m['tool']}: {plural(m['files'], 'migration file')} in {m['dir']}/, and nothing here runs them unless the app does when it starts: "
                f"name the command under Advanced{way}, or as command under [release] in paas.toml (docs/jobs.md); {compatible}")

    def build_risks(self) -> list[dict]:
        """Where the image comes from, when that is not simply CI."""
        src, builds, analysis, image = self.src, self.builds, self.analysis, self.opts.get("image")
        if self.here:
            return [{"level": "info", "text": f"built on this server from every push to {src['branch']} (no CI needed); "
                     + ("each build runs in a throwaway hardened container, which shares this server's kernel: weaker "
                        "than the build VM (docs/autodeploy.md)" if builds.get("isolation") == "container" else
                        "the first build also prepares the build VM, allow 10 to 15 minutes")},
                    *({"level": "medium", "text": f"{x} (docs/autodeploy.md)"} for x in analysis.get("left_out") or [])]
        if src and not src.get("github") and not image:
            return [{"level": "high", "text": f"{src['name']} is not on GitHub, so it can only be built on this "
                     f"server ({builds['why'] if builds and not builds['ok'] else 'chosen: CI'}); CI images are "
                     "accepted with GitHub's identity tokens only"}]
        if src and builds and not builds["ok"] and not image:
            return [{"level": "medium", "text": f"this server cannot build images ({builds['why']}): "
                     f"GitHub Actions builds them instead ({PRODUCT['cli']} init adds the workflow)"}]
        if src is None and not image and not self.catalog and not analysis["dockerfile"].get("present"):
            why = (analysis.get("recipe") or {}).get("error")
            return [{"level": "medium", "text": (f"no Dockerfile, and {why}: add a Dockerfile" if why else
                     f"no Dockerfile in the repository yet: `{PRODUCT['cli']} init` in it writes the recipe's Dockerfile; "
                     "commit it, then CI builds the app")}]
        return []

    def catalog_risks(self) -> list[dict]:
        import catalog
        e, out = self.analysis["catalog"], []
        if not catalog.present(e):
            out.append({"level": "high", "text": f"the image is not on this server yet: fetch it first "
                                                 f"(Bridge > Launch > Ready-made apps, or pctl catalog fetch {e['id']})"})
        return [*out, {"level": "info", "text": "starts private: only a browser opened from Bridge reaches it"
                       if self.opts.get("private", True) is not False else "public as soon as it is live: claim its admin account at once"},
                {"level": "info", "text": f"first step: {e['first_step']}"}]

    def path(self) -> dict:
        """The path to production depends on GitOps trust, never on this wizard."""
        go = self.pctl.gitops_status(self.ctx)
        built = (f"this server builds {self.src['branch']} in a throwaway "
                 f"{'container' if self.builds.get('isolation') == 'container' else 'VM'} and pins its digest" if self.here else
                 "the image is already pinned (fetched into this server's registry)" if self.catalog else
                 "the image is already pinned by its digest" if self.opts.get("image") else "CI builds the image and pins its digest")
        if go["repo"]["kind"] == "remote":
            return {"mode": "pull-request", "steps": ["Commit these files to your state repository (a pull request you review)",
                                                      built, f"{P} verifies the signature and deploys"]}
        if any(s.get("signing_key") for s in go["signers"]) and self.ctx.p.get("onboarding_local_commit"):
            return {"mode": "local-commit", "steps": [f"{P} commits these files to this server's state repository and signs them with its own key",
                                                      *([built] if self.here else []),
                                                      "reconcile verifies the signature and deploys", "you watch it go live here"]}
        return {"mode": "manual", "steps": ["Copy these files into your state repository and sign the commit with your key",
                                            f"or let {P} commit and sign them from now on: sudo {PRODUCT['cli']} setup shows how",
                                            "reconcile verifies the signature and deploys"
                                            + (" (paused by the owner right now)" if go["reconcile_paused"] else "")]}

    def build_and_hint(self) -> dict:
        src, builds, name = self.src, self.builds, self.name
        if self.here:
            build = {"where": "server", **src}
        elif builds and not builds["ok"]:
            build = {"where": "ci", "why": builds["why"]}
        else:
            build = {"where": "image" if self.opts.get("image") else "ci"}
        hint = (f"No CI needed: {name} runs the reviewed image from this server's registry" if self.catalog else
                f"No CI needed: this server builds {src['repo']} ({src['branch']}) on every push" if self.here else
                f"A newer image is a new digest in apps/{name}/compose.yaml" if self.opts.get("image") else
                f".github/workflows/{PRODUCT['id']}-deploy.yml (from `{PRODUCT['cli']} init`) builds {name} and pins the digest")
        return {"build": build, "workflow_hint": hint}


# ------------------------------------------------------------------------- launch
def apply(pctl, ctx, analysis: dict, opts: dict, secret_values: dict, who: str) -> dict:
    """Commit the proposal to the LOCAL state repository, signed with this server's own key (`pctl setup`), then start
    reconcile in the background. Only in 'local-commit' mode. A server whose state repository is elsewhere does not
    sign: there the proposal goes into a pull request or a commit the owner signs."""
    import secrets as _secrets
    pr = propose(pctl, ctx, analysis, opts)
    if pr["path"]["mode"] != "local-commit":
        raise pctl.PctlError("launching from Bridge needs a state repository and a signing key on this server (sudo pctl setup); "
                             "here, copy the files into your state repository and sign the commit")
    if not pr["validation"]["ok"]:
        raise pctl.PctlError("fix the policy findings first: " + "; ".join(pr["validation"]["errors"][:3]))
    if analysis.get("catalog"):
        import catalog
        if not catalog.present(analysis["catalog"]):
            raise pctl.PctlError(f"fetch the image first: pctl catalog fetch {analysis['catalog']['id']}")
    go = pctl.gitops_status(ctx)
    if go["reconcile_paused"]:
        raise pctl.PctlError("automatic reconcile is paused by the owner; resume it first (pctl automation resume reconcile)")
    missing = [s for s in pr["secrets_required"] if not str(secret_values.get(s, "")).strip()]
    if missing:
        raise pctl.PctlError(f"set these secrets, or say that the app starts without them: {', '.join(missing)}")
    for k, v in secret_values.items():
        if not re.fullmatch(r"[A-Z][A-Z0-9_]{1,63}", k) or re.search(r"[\r\n\x0b\x0c\x85\u2028\u2029]", str(v)) or len(str(v)) > 4096:
            raise pctl.PctlError(f"secret {k}: invalid name or value")
        if len(str(v)) >= 6:
            pctl._KNOWN_SECRETS.add(str(v))
    key = next(s["signing_key"] for s in go["signers"] if s.get("signing_key"))
    principal = next(s["principal"] for s in go["signers"] if s.get("signing_key"))
    name, envs = pr["name"], [e for e in pr["environments"] if e != "preview"]
    with tempfile.TemporaryDirectory(prefix="paas-launch-") as tmp:
        wd = Path(tmp) / "state"
        pctl.git(ctx, "clone", "--quiet", "--branch", ctx.p["repo_branch"], ctx.p["repo_url"], str(wd))
        if (wd / "apps" / name).exists():
            raise pctl.PctlError(f"an app named {name!r} already exists in the state repository")
        for rel, content in pr["files"].items():
            dst = wd / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            if rel.endswith("paas.toml") and not pr["secrets_required"]:
                content = "\n".join(l for l in content.splitlines() if not l.startswith(("secrets = ", "secrets_env = "))) + "\n"
            dst.write_text(content)
        recips = [l.strip() for l in _read(wd / "keys" / "recipients.txt").splitlines() if l.strip() and not l.startswith("#")]
        if pr["secrets_required"]:
            if not recips:
                raise pctl.PctlError("the state repository has no keys/recipients.txt with age recipients")
            pctl.native_age_recipients(recips)
            for e in envs:
                data = appsecrets.dotenv(pctl, f"{name}/{e}", {k: str(secret_values[k]) for k in pr["secrets_required"]})
                p = subprocess.run(["age", *sum((["-r", r] for r in recips), []), "-o", str(wd / "apps" / name / f"secrets.{e}.env.age")],
                                   input=data, capture_output=True, timeout=30)
                if p.returncode != 0:
                    raise pctl.PctlError("encrypting the secrets failed")
        pctl.git(ctx, "-C", str(wd), "add", "-A")
        pctl.git(ctx, "-C", str(wd), "-c", f"user.name={P} {PRODUCT['console']}", "-c", f"user.email={principal}", "-c", "gpg.format=ssh",
                 "-c", f"user.signingkey={key}", "commit", "-q", "-S", "-m",
                 f"launch {name}: {analysis.get('label', analysis['framework'])} ({', '.join(envs)}) via Bridge by {who}")
        sha = pctl.git(ctx, "-C", str(wd), "rev-parse", "HEAD").stdout.strip()
        pctl.git(ctx, "-C", str(wd), "push", "--quiet", "origin", f"HEAD:{ctx.p['repo_branch']}")
    unit = f"paas-launch-{name}-{_secrets.token_hex(3)}"
    pctl.run(["systemd-run", f"--unit={unit}", "--collect", "--quiet", "--description", f"{P} launch {name}",
              shutil.which("pctl") or "/usr/local/sbin/pctl", "reconcile"])
    ctx.event("onboarding.launched", app=name, env=envs[0], commit=sha[:12], by=who)
    return {"app": name, "env": envs[0], "commit": sha, "unit": unit, "hosts": pr["hosts"], "since": pctl.iso()}


def _of_this_change(pctl, ctx, rec: dict, commit: str) -> bool:
    """Whether a deploy in the history already had this commit. One of the change before may have ended in the same second as this one was made, or later: up to
    0.27 its success was then told as this one's, and a deploy that failed looked like one that had worked."""
    made_of = re.fullmatch(r"git:([0-9a-f]{7,40})", str(rec.get("source") or ""))
    return not made_of or commit.startswith(made_of[1]) or not (ctx.repo / ".git").exists() \
        or pctl.git(ctx, "-C", str(ctx.repo), "merge-base", "--is-ancestor", commit, made_of[1], check=False).returncode == 0


def progress(pctl, ctx, app: str, env: str, commit: str, unit: str, since: str) -> dict:
    """Live launch progress from facts on the host: the reconcile unit, the applied commit, the deploy
    journal, the containers, the release history and finally an HTTP probe through the proxy."""
    import holds
    pctl.validate_target(app, env)
    if not re.fullmatch(r"[0-9a-f]{7,40}", commit or "") or not re.fullmatch(r"paas-(launch|settings|import)-[a-z0-9-]{1,48}", unit or ""):
        raise pctl.PctlError("invalid launch reference")
    ustate = pctl.run(["systemctl", "show", "-p", "ActiveState,Result", "--value", f"{unit}.service"], check=False).stdout.split()
    applied = (pctl.read_text(ctx.state / "last_commit") or "").strip()
    # the launch commit counts as verified once reconcile applied it or a later commit (autodeploy pins the image)
    reached = applied == commit or (bool(re.fullmatch(r"[0-9a-f]{40}", applied)) and (ctx.repo / ".git").exists() and
                                    pctl.git(ctx, "-C", str(ctx.repo), "merge-base", "--is-ancestor", commit, applied,
                                             check=False).returncode == 0)
    ad = None                                         # built on this server: the autodeploy record of the app
    with contextlib.suppress(Exception):
        if (pctl.load_paas(ctx.repo, app).get("autodeploy") or {}).get("build") == "server":
            import autodeploy
            ad = autodeploy.load_record(ctx, app)
    last = next((r for r in reversed(ctx.history(app, env)) if r.get("ts", "") >= since and _of_this_change(pctl, ctx, r, commit)), None)
    jr = pctl.read_json(ctx.env_dir(app, env) / "deploy.json") or {}
    st = pctl.status(ctx)
    cur = next((a for a in st["apps"] if a["app"] == app and a["env"] == env), None)
    events = [e for e in pctl.read_events(ctx, 200) if e.get("ts", "") >= since and e.get("app") == app]
    failed = last and last.get("result") in ("failed", "blocked")
    sig_failed = any(e.get("event") == "deploy.failed" and e.get("stage") == "signature" for e in pctl.read_events(ctx, 50) if e.get("ts", "") >= since)
    live = bool(last and last.get("result") == "active")
    probe = None
    if live and cur and cur.get("hosts"):
        t0 = time.monotonic()
        gate = (pctl.routes_table(ctx).get(f"{app}/{env}") or {}).get("gate")       # a private app: with its pass, as Bridge does
        status, served = pctl.probe(ctx, cur["hosts"][0], "/", gate=gate)           # as a deploy asks: the pass goes to no other address
        probe = {"status": status, "ms": int((time.monotonic() - t0) * 1000), "release": served, "host": cur["hosts"][0]}
    ok_probe = bool(probe and 200 <= probe.get("status", 0) < 500 and probe.get("release") == (last or {}).get("release"))

    def stage(sid, label, done, active=False, bad=False, detail=None):
        return {"id": sid, "label": label, "state": "failed" if bad else "done" if done else "active" if active else "waiting", "detail": detail}
    cont = (cur or {}).get("containers") or []
    healthy = any(c.get("health") == "healthy" for c in cont)
    pend = holds.pending(pctl, ctx, app, env) if not live else None
    build_failed = ad is not None and ad.get("state") == "build-failed" and not cont and not live
    built = ad is not None and (bool(cont) or live or bool(ad.get("digest")) and ad.get("state") not in ("waiting-for-build", "building"))
    stages = [
        stage("commit", "Signed commit pushed to the state repository", True, detail=commit[:12]),
        stage("verify", "Signature verified by reconcile", reached, active=not reached and not sig_failed, bad=sig_failed),
    ] + ([stage("build", "Built on this server", built, active=reached and not built and not build_failed, bad=build_failed,
                detail=str(ad.get("detail") or ad.get("state") or "waiting for the next autodeploy run")[:160])] if ad is not None else []) + ([stage("approval", f"Waiting for approval: launch risk {pend['risk']['level']}", False, active=True,
                detail="; ".join(pend["risk"].get("reasons", [])))] if pend else []) + [
        stage("start", "Image pulled, container started", bool(cont) or live, active=reached and (ad is None or built) and not cont and not failed,
              bad=bool(failed and not cont)),
        stage("health", "Health check passing", healthy or live, active=bool(cont) and not healthy and not failed, bad=bool(failed)),
        stage("switch", "Traffic switched atomically", live, active=jr.get("phase") == "switching"),
        stage("probe", "Answering on its hostname", ok_probe, active=live and not ok_probe,
              detail=f"HTTP {probe['status']} in {probe.get('ms', '?')} ms on {probe['host']}" if probe and probe.get("status") else None),
    ]
    out = {"stages": stages, "unit": {"state": ustate[0] if ustate else "unknown", "result": ustate[1] if len(ustate) > 1 else None},
           "release": (last or {}).get("release"), "result": (last or {}).get("result"), "probe": probe,
           "done": ok_probe or bool(failed) or sig_failed or build_failed, "events": events[-8:],
           "pending": {"release": pend["release"], "risk": pend["risk"]} if pend else None}
    if failed:                                                  # as `pctl explain` says it
        import diagnose
        import envstate
        out["diagnosis"] = diagnose.of_record(last, app, env, envstate.port_of(pctl, ctx, app, env, str(last.get("release") or "")))
    elif build_failed:
        out["diagnosis"] = {"title": "The build failed", "explanation": str(ad.get("detail") or "the Dockerfile did not build")[:400],
                            "actions": [f"pctl build log {app}", f"push a fix, or: pctl autodeploy run {app} --retry"]}
    return out
