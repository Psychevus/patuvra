"""Onboarding engine (stdlib only): understand a repository, propose a deployment, explain why.

Everything here is static analysis. Repository code is never executed, built or installed on the
host: files are read with size limits, symlinks are never followed, and a clone lives in a private
temporary directory that is removed afterwards. Builds run in CI (GitHub Actions) or in the test VM.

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

from product import PRODUCT

P = PRODUCT["name"]
from pathlib import Path
from words import plural
import safefs  # noqa: E402 - pctl's own module: reads below the broker's trees (R11-12)

SKIP_DIRS = {".git", "node_modules", ".next", "dist", "build", "out", "vendor", "venv", ".venv", "__pycache__",
             "coverage", ".turbo", ".vercel", "target", ".cache", "public", "static"}
CODE_EXT = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".py", ".go", ".rb", ".svelte", ".vue", ".astro"}
MAX_FILES, MAX_BYTES = 4000, 512 * 1024

ENV_PATTERNS = [
    re.compile(r"process\.env\.([A-Z][A-Z0-9_]{1,63})\b"),
    re.compile(r"process\.env\[\s*['\"]([A-Z][A-Z0-9_]{1,63})['\"]\s*\]"),
    re.compile(r"import\.meta\.env\.([A-Z][A-Z0-9_]{1,63})\b"),
    re.compile(r"Deno\.env\.get\(\s*['\"]([A-Z][A-Z0-9_]{1,63})['\"]"),
    re.compile(r"os\.environ(?:\.get)?[\[(]\s*['\"]([A-Z][A-Z0-9_]{1,63})['\"]"),
    re.compile(r"os\.getenv\(\s*['\"]([A-Z][A-Z0-9_]{1,63})['\"]"),
    re.compile(r"os\.(?:Getenv|LookupEnv)\(\s*\"([A-Z][A-Z0-9_]{1,63})\""),
    re.compile(r"ENV\[\s*['\"]([A-Z][A-Z0-9_]{1,63})['\"]\s*\]"),
]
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
                   "python-fastapi": "FastAPI", "python-flask": "Flask", "python-django": "Django", "go": "Go",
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
    except Exception:
        shutil.rmtree(base, ignore_errors=True)
        raise
    return dst


def _materialise(git_cfg: list[str], dst: Path, env: dict, max_file: int = 512 * 1024, budget: int = 40 * 1024 * 1024,
                 max_files: int = MAX_FILES) -> None:
    """Write regular files <= max_file from HEAD into dst, at most `budget` bytes in total. Symlinks,
    submodules and anything outside the tree are never written; paths are checked component by component."""
    ls = subprocess.run(git_cfg + ["-C", str(dst), "ls-tree", "-r", "-l", "-z", "HEAD"], capture_output=True, timeout=60, env=env)
    if ls.returncode != 0:
        raise SourceError("could not list the repository")
    total, n = 0, 0
    for entry in ls.stdout.split(b"\0"):
        if not entry:
            continue
        meta, _, path = entry.partition(b"\t")
        mode, typ, sha, size = meta.split()
        if typ != b"blob" or mode not in (b"100644", b"100755") or size == b"-" or int(size) > max_file:
            continue
        rel = path.decode("utf-8", "replace")
        parts = rel.split("/")
        if any(p in ("", ".", "..") for p in parts) or parts[0] == ".git" or any(p in SKIP_DIRS for p in parts[:-1]):
            continue
        if total + int(size) > budget or n >= max_files:
            break
        blob = subprocess.run(git_cfg + ["-C", str(dst), "cat-file", "blob", sha.decode()], capture_output=True, timeout=60, env=env)
        if blob.returncode != 0:
            continue
        out = dst.joinpath(*parts)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(blob.stdout[:max_file])
        total += int(size); n += 1


def clone_branch(root: Path) -> str | None:
    """The branch a fresh clone checked out (its default branch, or the one asked for); None for a tag."""
    env = {"PATH": "/usr/bin:/bin", "HOME": str(root), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "LC_ALL": "C"}
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        p = subprocess.run(["git", "-C", str(root), "symbolic-ref", "-q", "HEAD"], capture_output=True, text=True,
                           timeout=10, env=env)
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


def recipe_of(root: Path) -> dict:
    """The recipe a repository without a Dockerfile is built with, as the analysis shows it (or why none fits)."""
    import recipes
    try:
        plan = recipes.plan(recipes.DirTree(root))
    except (recipes.RecipeError, OSError, ValueError) as e:
        return {"error": str(e)}
    return {"label": plan["label"], "stack": plan["stack"], "framework": plan["framework"], "port": plan["port"],
            "health_path": plan["health_path"], "probe": plan["probe"], "evidence": plan["evidence"],
            "warnings": plan.get("warnings", []), "images": recipes.images(plan),
            "dockerfile": plan["files"]["Dockerfile"]}


def server_builds(ctx) -> dict:
    """Can this host build images itself (docs/autodeploy.md)? The throwaway build VM needs KVM and enough memory;
    a host without KVM can opt in to builds in a hardened container (build_isolation = "container")."""
    import builder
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


def _json(path: Path) -> dict:
    try:
        v = json.loads(_read(path) or "{}")
        return v if isinstance(v, dict) else {}
    except ValueError:
        return {}


# ------------------------------------------------------------------------------ analysis
def discover_env(root: Path) -> list[dict]:
    found: dict[str, dict] = {}

    def add(name, where, default=None, source="code"):
        v = found.setdefault(name, {"name": name, "where": [], "default": None, "sources": set()})
        if len(v["where"]) < 3 and where not in v["where"]:
            v["where"].append(where)
        if default not in (None, "") and v["default"] is None:
            v["default"] = default
        v["sources"].add(source)
    for p in _walk(root):
        if p.suffix in CODE_EXT:
            for i, line in enumerate(_read(p).splitlines(), 1):
                for rx in ENV_PATTERNS:
                    for m in rx.finditer(line):
                        add(m.group(1), f"{_rel(root, p)}:{i}")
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
            kind, why = "secret", "looks like a credential: stored encrypted, delivered as a file in /run/secrets"
        else:
            kind, why = "config", "plain configuration"
        hint = None
        if re.search(r"DATABASE_URL|POSTGRES|PG_?URL|PGHOST", n):
            hint = "a Postgres connection: Neon or Supabase can provide it (Integrations)"
        elif "REDIS" in n:
            hint = "needs a Redis service (add one to compose.yaml)"
        out.append({"name": n, "kind": kind, "why": why, "where": v["where"], "default": v["default"],
                    "only_in_example": v["sources"] == {"example"}, "hint": hint})
    order = {"secret": 0, "config": 1, "build-public": 2, "platform": 3}
    return sorted(out, key=lambda e: (order[e["kind"]], e["name"]))


def dockerfile_review(text: str) -> dict:
    res = {"present": bool(text), "user": None, "expose": None, "healthcheck": False, "issues": [], "good": []}
    if not text:
        return res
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
        m = re.match(r"(?i)^EXPOSE\s+(\d+)", s)
        if m:
            res["expose"] = int(m.group(1))
        if re.match(r"(?i)^HEALTHCHECK\s", s):
            res["healthcheck"] = True
    if not res["user"] or res["user"] in ("root", "0", "0:0"):
        res["issues"].append(f"runs as root: {P} runs it as uid 10001 anyway, so files it writes must be writable by that uid")
    else:
        res["good"].append(f"runs as {res['user']}")
    if res["healthcheck"]:
        res["good"].append("has a HEALTHCHECK")
    return res


def analyze(root: Path) -> dict:
    import intel
    try:
        det = intel.detect_framework(root)
    except (ValueError, OSError) as e:
        det = {"framework": "unknown", "port": 8080, "memory": "256m", "health_path": "/healthz",
               "evidence": [f"could not read the project files: {type(e).__name__}"], "warnings": []}
    pkg = _json(root / "package.json")
    deps = {**(pkg.get("dependencies") or {}), **(pkg.get("devDependencies") or {})}
    py = _read(root / "requirements.txt") + _read(root / "pyproject.toml")
    claims: list[dict] = []

    def claim(kind, text, evidence, detail=None):
        claims.append({"kind": kind, "text": text, "evidence": evidence, "detail": detail})

    fw = det["framework"]
    claim("framework", f"{FRAMEWORK_LABEL.get(fw, fw)}" + (f" {deps.get('next', '').lstrip('^~')}" if fw == "nextjs" else ""),
          det.get("evidence", []))
    pm = next((n for f, n in (("pnpm-lock.yaml", "pnpm"), ("yarn.lock", "yarn"), ("bun.lockb", "bun"), ("bun.lock", "bun"),
                              ("package-lock.json", "npm")) if (root / f).is_file()), "npm" if pkg else None)
    if pm:
        claim("tooling", f"builds with {pm}", [f"{pm} lockfile" if pm != "npm" or (root / 'package-lock.json').is_file() else "package.json"])
    node = (pkg.get("engines") or {}).get("node") or _read(root / ".nvmrc").strip() or None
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
    health = det.get("health_path", "/healthz")
    for cand, path in (("app/api/health/route.ts", "/api/health"), ("app/api/healthz/route.ts", "/api/healthz"),
                       ("src/app/api/health/route.ts", "/api/health"), ("src/app/api/healthz/route.ts", "/api/healthz"),
                       ("pages/api/health.ts", "/api/health"), ("pages/api/health.js", "/api/health")):
        if (root / cand).is_file():
            health = path
            claim("health", f"health endpoint {path}", [cand])
            break
    else:
        for p in _walk(root):
            if p.suffix in CODE_EXT:
                txt = _read(p)
                m = re.search(r"""['"](/(?:api/)?health[z]?)['"]""", txt)
                if m:
                    health = m.group(1)
                    line = txt[:m.start()].count("\n") + 1
                    claim("health", f"health endpoint {health}", [f"{_rel(root, p)}:{line}"])
                    break
        else:
            claim("health", f"no health endpoint found: {P} will probe {health}", [],
                  "add a fast route that does not touch the database, so a slow DB never blocks a release")
    # long-lived connections
    longlived = []
    for name in ("ws", "socket.io", "@socket.io/redis-adapter", "graphql-ws", "@trpc/server"):
        if name in deps:
            longlived.append(f"package.json: {name}")
    streams = []
    for p in _walk(root):
        if p.suffix in CODE_EXT:
            txt = _read(p)
            if re.search(r"text/event-stream|new ReadableStream|StreamingTextResponse|renderToReadableStream|websocket", txt, re.I):
                streams.append(_rel(root, p))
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
    migrations = []
    for d, tool, cmd in (("prisma/migrations", "Prisma", "npx prisma migrate deploy"), ("drizzle", "Drizzle", "npx drizzle-kit migrate"),
                         ("migrations", "SQL", None), ("alembic", "Alembic", "alembic upgrade head"),
                         ("db/migrate", "Rails", "bin/rails db:migrate")):
        if (root / d).is_dir():
            n = sum(1 for _ in (root / d).rglob("*") if _.is_file())
            migrations.append({"tool": tool, "dir": d, "files": n, "command": cmd})
    if db:
        claim("data", "uses a database: " + ", ".join(sorted({x.split(": ")[1] for x in db})[:4]), db)
    for m in migrations:
        claim("migrations", f"{m['tool']}: {plural(m['files'], 'migration file')} in {m['dir']}/", [m["dir"]],
              "run them before traffic switches; keep each migration backward compatible (expand, then contract) "
              "so the previous release keeps working during the switch and after a rollback")
    env = discover_env(root)
    pub = [e["name"] for e in env if e["kind"] == "build-public"]
    if pub:
        claim("env", plural(len(pub), "build-time public variable"), [", ".join(pub[:5])],
              "values are baked into the JavaScript bundle: set them in CI, never put secrets there")
    docker = dockerfile_review(_read(root / "Dockerfile"))
    recipe = None
    if docker["present"]:
        claim("build", "builds with your Dockerfile", ["Dockerfile"] + docker["good"][:2],
              "; ".join(docker["issues"]) or None)
    else:
        recipe = recipe_of(root)
        if recipe.get("error"):
            claim("build", "no Dockerfile, and no recipe fits", [], recipe["error"])
        else:
            claim("build", f"no Dockerfile needed: built with the {recipe['label']} recipe", recipe["evidence"][:4],
                  "; ".join(recipe["warnings"]) or None)
            if not any(c["kind"] == "health" and c["evidence"] for c in claims):
                health = recipe["health_path"]            # no health route of its own: the recipe probes the page
                claims[:] = [c for c in claims if c["kind"] != "health"]
                claim("health", f"no health endpoint found: {P} will probe {health}", [],
                      "add a fast route that does not touch the database, so a slow DB never blocks a release")
    port = docker.get("expose") or (recipe["port"] if recipe and not recipe.get("error") else det["port"])
    sizing = size_recommendation(fw, nxt, bool(longlived or streams), bool(db))
    imported = None                       # another platform's deploy file (migrate.py): its settings win over guesses
    try:
        import migrate
        imported = migrate.read_dir(root)
    except Exception as e:                # noqa: BLE001 - a broken foreign file is a finding, never a failed analysis
        claim("imported", "a deploy file from another platform could not be read", [], str(e)[:200])
    if imported:
        claim("imported", f"settings from {imported['label']} ({imported['source']})", imported["mapped"][:6],
              "; ".join(imported["unsupported"][:3]) or None)
        if imported["port"] and not docker.get("expose"):
            port = imported["port"]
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
            migrations.append({"tool": imported["label"], "dir": imported["source"], "files": 0, "command": imported["release"]})
    return {"framework": fw, "label": FRAMEWORK_LABEL.get(fw, fw), "port": port, "health_path": health,
            "package_manager": pm, "node": node, "nextjs": nxt, "claims": claims, "env": env,
            "database": db, "migrations": migrations, "long_lived": bool(longlived or streams),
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
                part in ("node_modules", ".next", ".git", "dist", "build", "vendor") for part in rel.parts):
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
                part in ("node_modules", ".next", ".git", "dist", "build", "vendor") for part in rel.parts) \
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
            "python-django": 256, "go": 64, "static": 32, "dockerfile": 256, "unknown": 256}.get(fw, 256)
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
    name = (opts.get("name") or "").strip()
    if not pctl.NAME_RE.match(name):
        raise pctl.PctlError("app name: lowercase letters, digits and '-', starting with a letter (max 31)")
    envs = [e for e in (opts.get("environments") or ["production"]) if e in ("production", "staging", "preview")]
    domain = ctx.p.get("domain") or "example.com"
    imp = analysis.get("imported") if not analysis.get("catalog") else None
    hosts = {e: [h.strip().lower() for h in (opts.get("hosts") or {}).get(e, []) if h.strip()] or
             ((imp or {}).get("hosts") if e == "production" and (imp or {}).get("hosts") else None) or
             ([f"{name}.{domain}"] if e == "production" else [f"{name}-{e}.{domain}"] if e != "preview" else [])
             for e in envs}
    for e, hs in hosts.items():
        for h_ in hs:
            if not pctl.HOST_RE.match(h_):
                raise pctl.PctlError(f"{h_!r} is not a valid hostname")
    mem = str(opts.get("memory") or analysis["sizing"]["memory"])
    if not re.fullmatch(r"[0-9]{2,5}[mg]", mem):
        raise pctl.PctlError("memory: a size like 512m or 1g")
    if opts.get("image") and not re.fullmatch(r"[a-z0-9][a-z0-9._:/-]{0,200}@sha256:[0-9a-f]{64}", str(opts["image"])):
        raise pctl.PctlError("image: registry/name@sha256:<64 hex> (pinned by digest)")
    if opts.get("health_path") and not re.fullmatch(r"/[A-Za-z0-9/_.~-]{0,120}", str(opts["health_path"])):
        raise pctl.PctlError("health path: a URL path like /api/health")
    if opts.get("port") and not 1 <= int(opts["port"]) <= 65535:
        raise pctl.PctlError("port: 1..65535")
    mem_bytes = pctl.parse_size(mem)
    owner = re.sub(r"[^a-z0-9-]", "", (opts.get("owner") or "your-github-user").lower()) or "your-github-user"
    image = opts.get("image") or f"ghcr.io/{owner}/{name}@{pctl.UNBUILT}"       # CI pins the real digest
    src, builds = analysis.get("build_source"), None
    if src and src.get("key_app") and name != src["key_app"]:
        raise pctl.PctlError(f"the deploy key was made for {src['key_app']}: keep that name (or start again with "
                             f"the new one, which makes a new key)")
    if src and not opts.get("image") and not analysis.get("catalog"):
        builds = server_builds(ctx)
        build_here = builds["ok"] and opts.get("build", "server") == "server"
    else:
        build_here = False
    if build_here:                                       # autodeploy builds the branch here and pins the digest
        image = f"127.0.0.1:5000/{name}@{pctl.UNBUILT}"
    fw, port, hp = analysis["framework"], int(opts.get("port") or analysis["port"]), opts.get("health_path") or analysis["health_path"]
    node_like = fw in ("nextjs", "node", "mcp-node")
    recipe = (analysis.get("recipe") or {}) if build_here and src.get("builder") == "recipe" else {}
    if recipe and port < 1024:
        raise pctl.PctlError("port: an app built from a recipe runs as an ordinary user, so its port is 1024 or higher")
    probe = (json.dumps(__import__("recipes").healthcheck(recipe, port, hp)) if recipe else
             f'["CMD", "node", "-e", "fetch(\'http://127.0.0.1:{port}{hp}\').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"]'
             if node_like else
             f'["CMD", "python", "-c", "import urllib.request; urllib.request.urlopen(\'http://127.0.0.1:{port}{hp}\', timeout=3)"]'
             if fw.startswith(("python", "mcp-python")) else
             f'["CMD", "/bin/healthcheck", "http://127.0.0.1:{port}{hp}"]')
    env_lines, chosen = [], {**{e["name"]: e["default"] for e in analysis["env"] if e["kind"] == "config" and e["default"] is not None},
                             **{k: v for k, v in (opts.get("env") or {}).items() if v not in (None, "")}}
    known = {e["name"]: e["kind"] for e in analysis["env"]}
    fixed_env = {"PORT", "NODE_ENV" if (recipe.get("stack") == "node" if recipe else node_like) else "PYTHONUNBUFFERED"}
    for k, v in sorted(chosen.items()):
        if k in fixed_env:                 # written by the template below: once only (Compose refuses a duplicate key)
            continue
        if not re.fullmatch(r"[A-Z][A-Z0-9_]{1,63}", k) or not isinstance(v, str) or len(v) > 512 or "\n" in v or "$" in v:
            raise pctl.PctlError(f"environment {k}: invalid name or value (no '$', no newlines, max 512 chars)")
        if known.get(k) == "secret" or SECRET_RE.search(k):
            raise pctl.PctlError(f"{k} looks like a secret: set it as a secret, not as plain configuration")
        env_lines.append(f"      {k}: {json.dumps(v)}")
    tmpfs = ['"/tmp:size=64m,uid=10001,gid=10001"'] + (['"/app/.next/cache:size=256m,uid=10001,gid=10001"'] if fw == "nextjs" else [])
    compose = "\n".join([x for x in [
        f"# {name}: {analysis['label']} - generated by {P} onboarding (edit freely; Git is the source of truth)",
        "services:", "  web:", f"    image: {image}", '    user: "10001:10001"', "    read_only: true",
        f"    tmpfs: [{', '.join(tmpfs)}]",
        "    environment:", f"      PORT: \"{port}\"",
        "      NODE_ENV: production" if (recipe.get("stack") == "node" if recipe else node_like) else
        "      PYTHONUNBUFFERED: \"1\"" if (recipe.get("stack") == "python" if recipe else True) else None,
        *env_lines,
        "    healthcheck:", f"      test: {probe}", "      interval: 15s", "      start_interval: 1s", "      start_period: 20s",
        "      timeout: 3s", "      retries: 3",
        f"    stop_grace_period: {'35s' if analysis['long_lived'] else '15s'}", ""] if x is not None])
    secrets = [e["name"] for e in analysis["env"] if e["kind"] == "secret"]
    paas = "\n".join([f'name = "{name}"', 'route_service = "web"', f"port = {port}", f'health_path = "{hp}"', "",
                      "[defaults]", f'memory = "{mem}"', f"cpus = {analysis['sizing']['cpus']}", "wait_timeout = 90",
                      f"drain_seconds = {30 if analysis['long_lived'] else 3}", ""]
                     + sum(([f"[env.{e}]", f"hosts = {json.dumps(hosts[e])}"] +
                            ([f'secrets = "secrets.{e}.env.age"   # {", ".join(secrets[:6])}'] if secrets and e != "preview" else []) + [""]
                            for e in envs), []))
    if build_here:
        paas += "\n".join(["[autodeploy]   # every push to this branch is built on this server and deployed",
                            f'repo = "{src["repo"]}"', f'branch = "{src["branch"]}"', 'build = "server"',
                            *([f'dockerfile = "{src["dockerfile"]}"'] if src.get("dockerfile") else
                              [f'# no Dockerfile: built with the {src.get("recipe")} recipe '
                               f'(`{PRODUCT["cli"]} build recipe {name}` shows the Dockerfile it writes)']),
                            f'context = "{src["context"]}"']
                           + (["previews = true   # each pull request gets its own preview"] if "preview" in envs else []) + [""])
        import autodeploy
        import tomllib
        try:
            doc = tomllib.loads(paas)
            autodeploy.validate(name, doc["autodeploy"], doc)
        except Exception as ex:                          # noqa: BLE001 - a wizard bug must read as one, not as a 500
            raise pctl.PctlError(f"the build settings are not valid: {ex}") from ex
    if analysis.get("catalog"):            # a ready-made app: its own reviewed service definition, from this server's registry
        import catalog
        e = analysis["catalog"] = catalog.entry(str(analysis["catalog"].get("id")))   # the reviewed file, not the stored copy
        image = catalog.local_image(e)
        first = next((hs[0] for hs in hosts.values() if hs), f"{name}.{domain}")
        compose = catalog.compose(e, name, image, first)
        paas = catalog.paas_toml(e, name, [x for x in envs if x != "preview"], hosts, mem, opts.get("private", True) is not False)
    files = {f"apps/{name}/compose.yaml": compose, f"apps/{name}/paas.toml": paas}
    imported_risks = []
    if imp:                                # workers, release command, cron, volumes, databases, replicas (migrate.py)
        import migrate
        import services as _services
        have = {sv["name"]: sv.get("kind") for sv in _services.all_services(ctx)}
        files, imported_risks = migrate.decorate(files, imp, name, build_here, have)
    # policy validation with the real validator, against a scratch copy of the state layout
    valid = {"ok": True, "errors": []}
    with tempfile.TemporaryDirectory(prefix="paas-propose-") as tmp:
        repo = Path(tmp)
        for rel, content in files.items():
            (repo / rel).parent.mkdir(parents=True, exist_ok=True)
            # secrets files do not exist yet: validate structure and policy without them
            (repo / rel).write_text("\n".join(l for l in content.splitlines() if not l.startswith("secrets = ")) + "\n")
        try:
            for e in envs:
                if e != "preview":
                    spec = pctl.build_spec(ctx, name, e, repo=repo)
                    valid["errors"] += [f"{e}: {v}" for v in spec.get("violations", [])]
            valid["ok"] = not valid["errors"]
        except pctl.PctlError as ex:
            valid = {"ok": False, "errors": [str(ex)]}
        except Exception as ex:   # the validator must never take the wizard down
            valid = {"ok": False, "errors": [f"validator error: {type(ex).__name__}: {str(ex)[:120]}"]}
    # sizing against the host budget
    st = pctl.status(ctx)
    budget, committed = st["host"]["memory_budget"], st["host"]["committed_app_memory"]
    copies = 1 if analysis.get("catalog") else 2      # blue/green: old + new run together; a ready-made app recreates (one copy)
    per_env = 1 + (len(imp["workers"]) + max(0, (imp.get("replicas") or 1) - 1) if imp else 0)   # workers, copies
    need = mem_bytes * per_env * sum(1 for e in envs if e != "preview") * copies
    fits = committed + need <= budget
    # risk read-out (deterministic)
    risks = []
    if secrets:
        risks.append({"level": "info", "text": f"{plural(len(secrets), 'secret')} must be set before the first deploy: {', '.join(secrets[:5])}"})
    if analysis["migrations"]:
        risks.append({"level": "medium", "text": "database migrations run before traffic switches: keep them backward compatible "
                      "(the previous release keeps serving during the switch and after a rollback)"})
    if analysis["long_lived"]:
        risks.append({"level": "info", "text": "long-lived connections: drain set to 30 s; WebSocket clients should reconnect on close code 1001"})
    if analysis["dockerfile"]["issues"]:
        risks += [{"level": "low", "text": i} for i in analysis["dockerfile"]["issues"]]
    pub = [e["name"] for e in analysis["env"] if e["kind"] == "build-public"]
    if pub:
        risks.append({"level": "medium", "text": f"build-time public variables ({', '.join(pub[:4])}) are baked in when the image is built: "
                      + ("add them to the app's secrets, set build_env = true under [autodeploy] and push again"
                         if build_here else "they must be set in CI") + "; changing them needs a rebuild"})
    if build_here:
        ctr = builds.get("isolation") == "container"
        risks.append({"level": "info", "text": f"built on this server from every push to {src['branch']} (no CI needed); "
                      + ("each build runs in a throwaway hardened container, which shares this server's kernel: weaker "
                         "than the build VM (docs/autodeploy.md)" if ctr else
                         "the first build also prepares the build VM, allow 10 to 15 minutes")})
    elif src and not src.get("github") and not opts.get("image"):
        risks.append({"level": "high", "text": f"{src['name']} is not on GitHub, so it can only be built on this "
                      f"server ({builds['why'] if builds and not builds['ok'] else 'chosen: CI'}); CI images are "
                      "accepted with GitHub's identity tokens only"})
    elif src and builds and not builds["ok"] and not opts.get("image"):
        risks.append({"level": "medium", "text": f"this server cannot build images ({builds['why']}): "
                      f"GitHub Actions builds them instead ({PRODUCT['cli']} init adds the workflow)"})
    elif analysis.get("build_source") is None and not opts.get("image") and not analysis.get("catalog") \
            and not analysis["dockerfile"].get("present"):
        why = (analysis.get("recipe") or {}).get("error")
        risks.append({"level": "medium", "text": (f"no Dockerfile, and {why}: add a Dockerfile" if why else
                      f"no Dockerfile in the repository yet: `{PRODUCT['cli']} init` in it writes the recipe's Dockerfile; "
                      "commit it, then CI builds the app")})
    if recipe:
        risks += [{"level": "low", "text": f"recipe: {w}"} for w in recipe.get("warnings", [])]
    if analysis.get("catalog"):
        e = analysis["catalog"]
        if not catalog.present(e):
            risks.append({"level": "high", "text": f"the image is not on this server yet: fetch it first "
                                                   f"(Bridge > Launch > Ready-made apps, or pctl catalog fetch {e['id']})"})
        risks.append({"level": "info", "text": "starts private: only a browser opened from Bridge reaches it"
                      if opts.get("private", True) is not False else "public as soon as it is live: claim its admin account at once"})
        risks.append({"level": "info", "text": f"first step: {e['first_step']}"})
    risks += imported_risks
    if not fits:
        risks.append({"level": "high", "text": f"needs {pctl.fmt_bytes(need)} during switches but only {pctl.fmt_bytes(budget - committed)} of the memory budget is free"})
    level = "high" if any(r["level"] == "high" for r in risks) else "medium" if any(r["level"] == "medium" for r in risks) else "low"
    # the path to production depends on GitOps trust (never on this wizard)
    go = pctl.gitops_status(ctx)
    host_signer = any(s.get("private_key_on_host") for s in go["signers"])
    built = (f"this server builds {src['branch']} in a throwaway "
             f"{'container' if builds.get('isolation') == 'container' else 'VM'} and pins its digest" if build_here else
             "the image is already pinned (fetched into this server's registry)" if analysis.get("catalog") else
             "CI builds the image and pins its digest")
    if go["repo"]["kind"] == "remote":
        path = {"mode": "pull-request", "steps": ["Commit these files to your state repository (a pull request you review)",
                                                  built, f"{P} verifies the signature and deploys"]}
    elif host_signer and ctx.p.get("onboarding_local_commit"):
        path = {"mode": "local-commit", "steps": [f"{P} commits these files to the local state repository with the test signer",
                                                  *([built] if build_here else []),
                                                  "reconcile verifies the signature and deploys", "you watch it go live here"]}
    else:
        path = {"mode": "manual", "steps": ["Copy these files into your state repository and sign the commit with your key",
                                            f"or connect GitHub so {P} can prepare the pull request",
                                            "reconcile verifies the signature and deploys"
                                            + (" (paused by the owner right now)" if go["reconcile_paused"] else "")]}
    return {"name": name, "environments": envs, "hosts": hosts, "memory": mem, "files": files, "validation": valid,
            "capacity": {"need": need, "free": budget - committed, "budget": budget, "fits": fits, "copies": copies},
            "risk": {"level": level, "items": risks}, "secrets_required": secrets, "path": path,
            "build": ({"where": "server", **src} if build_here else {"where": "ci", "why": builds["why"]} if builds and not builds["ok"]
                      else {"where": "image" if opts.get("image") else "ci"}),
            "workflow_hint": (f"No CI needed: {name} runs the reviewed image from this server's registry" if analysis.get("catalog") else
                              f"No CI needed: this server builds {src['repo']} ({src['branch']}) on every push" if build_here else
                              f".github/workflows/{PRODUCT['id']}-deploy.yml (from `{PRODUCT['cli']} init`) builds {name} and pins the digest")}


# ------------------------------------------------------------------------- launch (test VM)
def apply(pctl, ctx, analysis: dict, opts: dict, secret_values: dict, who: str) -> dict:
    """Commit the proposal to the LOCAL state repository, signed with the host's test signer, then start
    reconcile in the background. Only in 'local-commit' mode (test VM). Production never signs on the
    host: there the proposal goes into a pull request or a commit the owner signs."""
    import secrets as _secrets
    pr = propose(pctl, ctx, analysis, opts)
    if pr["path"]["mode"] != "local-commit":
        raise pctl.PctlError("launching from Bridge needs a local state repository and a host signer (the test VM); "
                             "on this platform copy the files into your state repository and sign the commit")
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
        raise pctl.PctlError(f"set these secrets first: {', '.join(missing)}")
    for k, v in secret_values.items():
        if not re.fullmatch(r"[A-Z][A-Z0-9_]{1,63}", k) or re.search(r"[\r\n\x0b\x0c\x85\u2028\u2029]", str(v)) or len(str(v)) > 4096:
            raise pctl.PctlError(f"secret {k}: invalid name or value")
        if len(str(v)) >= 6:
            pctl._KNOWN_SECRETS.add(str(v))
    key = next(s["private_key_on_host"] for s in go["signers"] if s.get("private_key_on_host"))
    principal = next(s["principal"] for s in go["signers"] if s.get("private_key_on_host"))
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
                content = "\n".join(l for l in content.splitlines() if not l.startswith("secrets = ")) + "\n"
            dst.write_text(content)
        recips = [l.strip() for l in _read(wd / "keys" / "recipients.txt").splitlines() if l.strip() and not l.startswith("#")]
        if pr["secrets_required"]:
            if not recips:
                raise pctl.PctlError("the state repository has no keys/recipients.txt with age recipients")
            pctl.native_age_recipients(recips)
            for e in envs:
                data = (f"PAAS_SCOPE={name}/{e}\n" + "".join(f"{k}={secret_values[k]}\n" for k in pr["secrets_required"])).encode()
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


def progress(pctl, ctx, app: str, env: str, commit: str, unit: str, since: str) -> dict:
    """Live launch progress from facts on the host: the reconcile unit, the applied commit, the deploy
    journal, the containers, the release history and finally an HTTP probe through the proxy."""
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
    hist = [r for r in ctx.history(app, env) if r.get("ts", "") >= since]
    last = hist[-1] if hist else None
    jr = pctl.read_json(ctx.env_dir(app, env) / "deploy.json") or {}
    st = pctl.status(ctx)
    cur = next((a for a in st["apps"] if a["app"] == app and a["env"] == env), None)
    events = [e for e in pctl.read_events(ctx, 200) if e.get("ts", "") >= since and e.get("app") == app]
    failed = last and last.get("result") in ("failed", "blocked")
    sig_failed = any(e.get("event") == "deploy.failed" and e.get("stage") == "signature" for e in pctl.read_events(ctx, 50) if e.get("ts", "") >= since)
    live = bool(last and last.get("result") == "active")
    probe = None
    if live and cur and cur.get("hosts"):
        import time, urllib.request
        t0 = time.time()
        try:
            gate = (pctl.routes_table(ctx).get(f"{app}/{env}") or {}).get("gate")   # a private app: carry its pass, as Bridge does
            hdr = {"Host": cur["hosts"][0], "User-Agent": "paas-verify", **({"Cookie": f"{pctl.PREVIEW_COOKIE}={gate}"} if gate else {})}
            req = urllib.request.Request(ctx.p["proxy_url"] + "/", headers=hdr)
            with urllib.request.urlopen(req, timeout=5) as r:
                probe = {"status": r.status, "ms": int((time.time() - t0) * 1000), "release": r.headers.get("X-Paas-Release"), "host": cur["hosts"][0]}
        except urllib.error.HTTPError as e:
            probe = {"status": e.code, "ms": int((time.time() - t0) * 1000), "release": e.headers.get("X-Paas-Release"), "host": cur["hosts"][0]}
        except Exception as e:
            probe = {"status": 0, "error": type(e).__name__, "host": cur["hosts"][0]}
    ok_probe = bool(probe and 200 <= probe.get("status", 0) < 500 and probe.get("release") == (last or {}).get("release"))

    def stage(sid, label, done, active=False, bad=False, detail=None):
        return {"id": sid, "label": label, "state": "failed" if bad else "done" if done else "active" if active else "waiting", "detail": detail}
    cont = (cur or {}).get("containers") or []
    healthy = any(c.get("health") == "healthy" for c in cont)
    pend = pctl.read_json(ctx.env_dir(app, env) / "pending.json") if not live else None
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
    if failed:
        import intel
        text = " ".join(str(last.get(k, "")) for k in ("stage", "reasons", "logs", "error"))
        out["diagnosis"] = intel.classify_failure(text, app, env)
    elif build_failed:
        out["diagnosis"] = {"title": "The build failed", "explanation": str(ad.get("detail") or "the Dockerfile did not build")[:400],
                            "actions": [f"pctl build log {app}", f"push a fix, or: pctl autodeploy run {app} --retry"]}
    return out
