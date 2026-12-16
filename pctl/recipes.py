"""Builds without a Dockerfile: read a repository, write the Dockerfile it needs (stdlib only).

A repository with no Dockerfile is built from a recipe. The recipe is chosen by reading files, never by running
them: package.json and its lockfile, pyproject.toml, go.mod, Cargo.toml, a Procfile, index.html. What comes out is
an ordinary Dockerfile, shown in the build log and in Bridge, that anyone can read, check and copy into the
repository to take over. Nothing is hidden in a build tool.

    plan(tree, context, overrides) -> {"stack", "framework", "label", "port", "health_path",
                                       "files": {"Dockerfile": ..., "Caddyfile"?: ...}, "evidence", "warnings"}

What every recipe does:
  * every base image is pinned by digest (IMAGES); a newer one comes with an upgrade of this software, never by
    itself (`tools/recipes/pins.py` resolves them);
  * dependencies are installed from the lockfile with the package manager's frozen mode, into a stage of their own,
    with BuildKit cache mounts, so a code change does not reinstall them;
  * the app's browser-visible build variables reach the build step only (`--secret id=buildenv`, autodeploy
    build_env), never a layer;
  * the runtime stage holds what the app runs, not the build tools, and runs as uid 10001 with files it cannot
    change;
  * it listens on 0.0.0.0 and the port the recipe names (PORT is set, so the app can read it).

Overrides, in [autodeploy] (all optional): `start` (the command that runs the app), `build_command`, `output`
(the folder a static site is built into), `port`.
"""
from __future__ import annotations

import json
import re
import shlex
import subprocess
import tomllib
from pathlib import Path, PurePosixPath

from product import PRODUCT
import safefs  # noqa: E402 - pctl's own module: reads below the broker's trees (R11-12)

# ------------------------------------------------------------------------------------------- base images
# Resolved from these tags by tools/recipes/pins.py; the digest is of the multi-platform index.
IMAGES = {
    "node:22": "docker.io/library/node:22-trixie-slim@sha256:8aab0e10f343ab58893adc2250a47ec2bd1d3bf0d255e2d971a3045abbaea4e1",
    "node:24": "docker.io/library/node:24-trixie-slim@sha256:dba4ec110a0d6a2f5c030319586a231e634325e344b80577e25f9cbf303aa6f7",
    "node:26": "docker.io/library/node:26-trixie-slim@sha256:d1bc497dd8ceb2b022365a924f667bca16d1cfe64079911ede70f426a8346818",
    "bun:1": "docker.io/oven/bun:1-slim@sha256:b780593f3e10918cbdaec3d5a08d52224b9198069a65eb47812085c2ec007643",
    "python:3.12": "docker.io/library/python:3.12-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016",
    "python:3.13": "docker.io/library/python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7",
    "python:3.14": "docker.io/library/python:3.14-slim-trixie@sha256:38252129834048ebaf378a26f982717f92dc6328708291e8638eb3d9c5940e58",
    "python:3.15": "docker.io/library/python:3.15-slim-trixie@sha256:41ffdbb4535cfbbf0217721cee1e491b961b3e72f2bd53b5504317a11f3ad381",
    "golang:1.25": "docker.io/library/golang:1.25-trixie@sha256:2c4c60ef415fbfa5e90300722293bef36c5e63fae17570ce18f580af933dbd73",
    "golang:1.26": "docker.io/library/golang:1.26-trixie@sha256:6528405cc3bc8f204383389e66fe5f3c4e436d1a1a02f154a8ea2d133fe34163",
    "golang:1.27": "docker.io/library/golang:1.27-trixie@sha256:ca6998586c00a2d9337f4ba25f3548ca39a5973b3f15e3d8353ed46fbb330fa2",
    "rust:1": "docker.io/library/rust:1-slim-trixie@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578",
    "static": "gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5",
    "cc": "gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd",
    # the edge proxy's own image (edge/compose.yaml): one Caddy, one supply chain
    "caddy": "docker.io/library/caddy:2-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0",
}
NODE = (22, 24, 26)            # maintained lines; the default is the newest one most packages support
NODE_DEFAULT = 24
PYTHON = (12, 13, 14, 15)      # 3.x
PYTHON_DEFAULT = 13
GO = (25, 26, 27)              # 1.x
# Tools installed at a fixed version where a project does not bring its own.
PINS = {"gunicorn": "27.0.1", "uvicorn": "0.56.0", "poetry": "2.5.3", "poetry-plugin-export": "1.10.2",
        "corepack": "0.37.0"}          # Node 25 and later no longer bundle corepack
# uv for projects with uv.lock: the wheel from PyPI, checked against its hash (linux/amd64, the platform builds target)
UV = ("0.13.14", "85c4e2d5f0523ada5960ac12795462083e0b5a28a32498637563704d7bff4632")

RECIPE = "recipe"               # the named build context that holds the generated files, beside the app's own
EJECT_DIR = f".{PRODUCT['id']}"  # where `pctl build recipe --eject` puts those files in a repository
UID = "10001:10001"
MADE = f"built by {PRODUCT['name']}'s recipe, because the repository has no Dockerfile."
MAX_READ = 512 * 1024
MAX_FILES = 50000
NAME_RE = re.compile(r"^[A-Za-z0-9._@/+-]{1,200}$")


class RecipeError(Exception):
    pass


# A container health check needs a program inside the image. Go and Rust images have no shell and no curl, so the
# recipe builds this probe beside the app: GET the URL, healthy when the answer is below 400. Same as `HEALTH`.
HC_GO = """package main

import (
\t"net/http"
\t"os"
\t"time"
)

func main() {
\turl := "http://127.0.0.1:8080/"
\tif len(os.Args) > 1 {
\t\turl = os.Args[1]
\t}
\tc := &http.Client{Timeout: 3 * time.Second}
\tr, err := c.Get(url)
\tif err != nil {
\t\tos.Exit(1)
\t}
\tr.Body.Close()
\tif r.StatusCode >= 400 {
\t\tos.Exit(1)
\t}
}
"""
HC_RS = """use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

fn main() {
    let url = std::env::args().nth(1).unwrap_or_else(|| "http://127.0.0.1:8080/".into());
    let rest = url.trim_start_matches("http://");
    let (addr, path) = match rest.find('/') { Some(i) => (&rest[..i], &rest[i..]), None => (rest, "/") };
    let ok = (|| -> std::io::Result<bool> {
        let mut s = TcpStream::connect(addr)?;
        s.set_read_timeout(Some(Duration::from_secs(3)))?;
        write!(s, "GET {} HTTP/1.0\\r\\nHost: {}\\r\\n\\r\\n", path, addr)?;
        let mut head = [0u8; 12];
        s.read_exact(&mut head)?;
        let code: u32 = std::str::from_utf8(&head[9..12]).unwrap_or("599").parse().unwrap_or(599);
        Ok(code < 400)
    })().unwrap_or(false);
    std::process::exit(if ok { 0 } else { 1 });
}
"""
# The health check each kind of image can run ({url} is the app's health URL).
HEALTH = {
    "node": ["CMD", "node", "-e", "fetch('{url}').then(r=>process.exit(r.status<400?0:1)).catch(()=>process.exit(1))"],
    "bun": ["CMD", "bun", "-e", "fetch('{url}').then(r=>process.exit(r.status<400?0:1)).catch(()=>process.exit(1))"],
    "python": ["CMD", "python", "-c", "import sys,urllib.request\ntry: urllib.request.urlopen('{url}', timeout=3)\n"
               "except urllib.error.HTTPError as e: sys.exit(e.code >= 400)\nexcept Exception: sys.exit(1)"],
    "caddy": ["CMD", "wget", "-q", "-T", "3", "-O", "/dev/null", "{url}"],
    "binary": ["CMD", "/bin/healthcheck", "{url}"],
}


def healthcheck(p: dict, port: int, path: str) -> list[str]:
    """The compose health check for a plan's image."""
    url = f"http://127.0.0.1:{port}{path or '/'}"
    return [x.replace("{url}", url) for x in HEALTH[p["probe"]]]


# ------------------------------------------------------------------------------------------------ trees
class Tree:
    """A read-only view of a source tree. Subclasses list files and read one; nothing is ever executed."""

    def __init__(self, files: dict[str, int]):
        self._files = files                 # path -> size (regular files only: no symlinks, no submodules)

    def files(self) -> dict[str, int]:
        return self._files

    def has(self, path: str) -> bool:
        return path in self._files

    def read(self, path: str, limit: int = MAX_READ) -> str | None:
        if path not in self._files or self._files[path] > limit:
            return None
        raw = self._read(path)
        return None if raw is None else raw.decode("utf-8", "replace")

    def _read(self, path: str) -> bytes | None:
        raise NotImplementedError

    def sub(self, prefix: str) -> "Tree":
        prefix = prefix.strip("/")
        if prefix in ("", "."):
            return self
        p = prefix + "/"
        return _SubTree(self, p, {k[len(p):]: v for k, v in self._files.items() if k.startswith(p)})


class _SubTree(Tree):
    def __init__(self, parent: Tree, prefix: str, files: dict[str, int]):
        super().__init__(files)
        self.parent, self.prefix = parent, prefix

    def _read(self, path: str) -> bytes | None:
        return self.parent._read(self.prefix + path)


class DictTree(Tree):
    def __init__(self, contents: dict[str, str | bytes]):
        self.contents = {k: v.encode() if isinstance(v, str) else v for k, v in contents.items()}
        super().__init__({k: len(v) for k, v in self.contents.items()})

    def _read(self, path: str) -> bytes | None:
        return self.contents.get(path)


class DirTree(Tree):
    """A checked-out tree (onboarding's analysis clone, tests). Symlinks are skipped, never followed."""
    SKIP = {".git", "node_modules", ".venv", "venv", "__pycache__", "target", ".next", ".nuxt", ".svelte-kit"}

    def __init__(self, root: Path):
        import os
        self.root = Path(root)
        files: dict[str, int] = {}
        for dirpath, dirs, names in os.walk(self.root, followlinks=False):
            dirs[:] = [d for d in dirs if d not in self.SKIP and not Path(dirpath, d).is_symlink()]
            for n in names:
                p = Path(dirpath, n)
                if p.is_symlink() or not p.is_file():
                    continue
                files[p.relative_to(self.root).as_posix()] = p.stat().st_size
                if len(files) >= MAX_FILES:
                    break
        super().__init__(files)

    def _read(self, path: str) -> bytes | None:
        p = self.root / path
        if p.is_symlink() or not p.is_file():
            return None
        return safefs.read_bytes(p)


class GitTree(Tree):
    """One commit of a bare repository on this host (the build's own fetch). Blobs are read with git cat-file."""

    def __init__(self, git_dir: Path, commit: str, env: dict | None = None):
        self.git_dir, self.commit, self.env = Path(git_dir), commit, env
        out = self._git("ls-tree", "-r", "-l", "-z", "--full-tree", commit).decode("utf-8", "replace")
        files: dict[str, int] = {}
        self._sha: dict[str, str] = {}
        for rec in out.split("\0"):
            if not rec:
                continue
            meta, _, path = rec.partition("\t")
            mode, kind, sha, size = meta.split()
            if kind != "blob" or mode not in ("100644", "100755") or not size.isdigit():
                continue                          # symlinks (120000) and submodules are never read
            files[path] = int(size)
            self._sha[path] = sha
            if len(files) >= MAX_FILES:
                break
        super().__init__(files)

    def _git(self, *args: str) -> bytes:
        p = subprocess.run(["git", "-C", str(self.git_dir), *args], capture_output=True, env=self.env, timeout=60)
        if p.returncode != 0:
            raise RecipeError(f"git {args[0]} failed: {p.stderr.decode('utf-8', 'replace').strip()[-200:]}")
        return p.stdout

    def _read(self, path: str) -> bytes | None:
        sha = self._sha.get(path)
        return self._git("cat-file", "blob", sha) if sha else None


# --------------------------------------------------------------------------------------------- helpers
def _json(tree: Tree, path: str) -> dict:
    try:
        d = json.loads(tree.read(path) or "{}")
    except ValueError:
        raise RecipeError(f"{path} is not valid JSON")
    return d if isinstance(d, dict) else {}


def _toml(tree: Tree, path: str) -> dict:
    try:
        return tomllib.loads(tree.read(path) or "")
    except tomllib.TOMLDecodeError:
        raise RecipeError(f"{path} is not valid TOML")


def _major(spec: str, lines: tuple[int, ...], default: int, python: bool = False) -> tuple[int, str | None]:
    """The maintained line for a version requirement such as "20.x", ">=18", "^22.3", ">=3.11,<3.14", "~=3.12".
    Node lines are majors, Python lines are 3.x minors. Inside the range: the default if it fits, else the newest
    line nearest to it; no line inside: the closest one above it, with a warning."""
    spec = (spec or "").strip()
    if not spec:
        return default, None
    low, high = 0, 10 ** 6
    for part in re.split(r"\s*(?:\|\||,)\s*|\s+(?=[<>=~^])", spec):
        m = re.match(r"^(>=|>|<=|<|\^|~=|~|===|==|=|v)?\s*(\d+)(?:\.(\d+|x|\*))?(?:\.(\d+|x|\*))?", part.strip())
        if not m:
            continue
        op = m.group(1) or ""
        a = int(m.group(2))
        b = int(m.group(3)) if (m.group(3) or "").isdigit() else None
        c = int(m.group(4)) if (m.group(4) or "").isdigit() else None
        if python:
            if a != 3:
                continue
            n, below_exact = (b if b is not None else 0), (c or 0) == 0
        else:
            n, below_exact = a, (b or 0) == 0 and (c or 0) == 0
        if op == ">=":
            low = max(low, n)
        elif op == ">":
            low = max(low, n + (1 if (not python and b is None) else 0))
        elif op == "<":
            high = min(high, n - 1 if below_exact else n)
        elif op == "<=":
            high = min(high, n)
        elif op in ("^", "~=") and python:         # ^3.11 and ~=3.11: 3.11 up to (not including) 4
            low = max(low, n)
        else:                                       # ^22, ~22.3, =22, ==3.12, v22, ~3.11 (poetry: 3.11.x)
            low, high = max(low, n), min(high, n)
    inside = [x for x in lines if low <= x <= high]
    if inside:
        return min(inside, key=lambda x: (abs(x - default), -x)), None     # the default, else the nearest line
    above = [x for x in lines if x >= low]
    pick = min(above) if above else max(lines)
    return pick, f"asks for {spec!r}, which no maintained line matches: built with {pick}"


def _q(s: str) -> str:
    return json.dumps(s)


def _shell_cmd(cmd: str) -> str:
    """CMD for a shell command (a Procfile line, a start script): `exec` so the app is PID 1 and gets SIGTERM."""
    return f'CMD ["/bin/sh", "-c", {_q("exec " + cmd)}]'


def _buildenv(cmd: str) -> str:
    """A build step that sees the app's browser-visible variables (autodeploy build_env), if the build has them."""
    return ("RUN --mount=type=secret,id=buildenv,required=false "
            f"if [ -f /run/secrets/buildenv ]; then set -a; . /run/secrets/buildenv; set +a; fi; {cmd}")


def _procfile(tree: Tree) -> tuple[str | None, str | None]:
    text = tree.read("Procfile")
    for line in (text or "").splitlines():
        m = re.match(r"^\s*web\s*:\s*(.+?)\s*$", line)
        if m:
            return m.group(1), "Procfile: web"
    return None, None


def _header(label: str, evidence: list[str]) -> str:
    lines = [f"# {label}: {MADE}",
             "# Read from: " + "; ".join(evidence[:6]) + ".",
             f"# To take it over: {PRODUCT['cli']} build recipe <app> --eject <folder> writes it and the files beside it."]
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------------------------- caddy
def caddyfile(port: int, spa: bool) -> str:
    """The static site server: the edge's own Caddy, no admin API, nothing written to disk."""
    fallback = "try_files {path} /index.html" if spa else "try_files {path} {path}.html {path}/index.html"
    return f"""{{
\tadmin off
\tpersist_config off
\tauto_https off
\tlog {{
\t\toutput stderr
\t\tlevel WARN
\t}}
}}

:{port} {{
\troot * /srv
\tencode zstd gzip
\theader -Server
\t@hashed path_regexp hashed (^/(assets|_astro|_next/static|_nuxt|static)/|\\.[0-9a-f]{{8,}}\\.(js|css|woff2?|png|jpe?g|svg|webp|avif)$)
\theader @hashed Cache-Control "public, max-age=31536000, immutable"
\theader ?Cache-Control "public, max-age=0, must-revalidate"
\t{fallback}
\tfile_server
\thandle_errors {{
\t\t@notfound expression {{err.status_code}} == 404
\t\thandle @notfound {{
\t\t\trewrite * /404.html
\t\t\tfile_server
\t\t}}
\t}}
}}
"""


def _static_runtime(src_stage: str, out_dir: str, port: int) -> str:
    """The runtime stage of a static site: the built folder of `src_stage`, served by Caddy."""
    return (f"FROM {IMAGES['caddy']} AS runtime\n"
            f"COPY --from={RECIPE} Caddyfile /etc/caddy/Caddyfile\n"
            f"COPY --from={src_stage} /app/{out_dir.strip('/')}/ /srv/\n"
            f"ENV XDG_CONFIG_HOME=/tmp XDG_DATA_HOME=/tmp PORT={port}\n"
            f"USER {UID}\nEXPOSE {port}\n"
            'CMD ["caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]\n')


# ----------------------------------------------------------------------------------------------- node
LOCKS = (("pnpm-lock.yaml", "pnpm"), ("bun.lock", "bun"), ("bun.lockb", "bun"), ("yarn.lock", "yarn"),
         ("package-lock.json", "npm"), ("npm-shrinkwrap.json", "npm"))


def _pm(tree: Tree, pkg: dict) -> tuple[str, str | None, str | None]:
    """(package manager, its pinned version from packageManager, the lockfile)"""
    declared = str(pkg.get("packageManager") or "")
    m = re.match(r"^(npm|pnpm|yarn|bun)@(\d+\.\d+\.\d+[\w.+-]*)", declared)
    lock = next(((f, n) for f, n in LOCKS if tree.has(f)), None)
    if m:
        return m.group(1), m.group(2), lock[0] if lock and lock[1] == m.group(1) else None
    if lock:
        return lock[1], None, lock[0]
    return "npm", None, None


def _install(pm: str, version: str | None, lock: str | None, tree: Tree, prod: bool = False,
             node: int = NODE_DEFAULT) -> tuple[str, list[str]]:
    """The install step for a package manager, frozen to the lockfile, and the files it needs."""
    files = ["package.json"] + ([lock] if lock else [])
    for extra in (".npmrc", ".yarnrc.yml", ".yarnrc", "pnpm-workspace.yaml", "bunfig.toml", ".pnpmfile.cjs"):
        if tree.has(extra):
            files.append(extra)
    if tree.has(".yarnrc.yml"):
        for p in tree.files():
            if p.startswith(".yarn/releases/") or p.startswith(".yarn/plugins/") or p.startswith(".yarn/patches/"):
                files.append(p)
    for p in tree.files():                                  # patch-package and pnpm patches run at install time
        if p.startswith("patches/") and p.endswith(".patch"):
            files.append(p)
    corepack = ""
    if pm in ("pnpm", "yarn"):
        corepack = (f"npm install -g corepack@{PINS['corepack']} --no-audit --no-fund >/dev/null && " if node >= 25 else "") \
            + f"corepack enable {pm} && "
    if pm == "pnpm":
        cmd = f"{corepack}pnpm install --frozen-lockfile" + (" --prod" if prod else "")
        cache = "/root/.local/share/pnpm/store"
    elif pm == "yarn":
        berry = tree.has(".yarnrc.yml") or (version or "1").split(".")[0] not in ("1", "0")
        if berry:
            cmd = f"{corepack}yarn install --immutable"
            cache = "/root/.yarn/berry/cache"
        else:
            cmd = f"{corepack}yarn install --frozen-lockfile --non-interactive" + (" --production" if prod else "")
            cache = "/usr/local/share/.cache/yarn"
    elif pm == "bun":
        cmd = "bun install --frozen-lockfile" + (" --production" if prod else "")
        cache = "/root/.bun/install/cache"
    else:
        cmd = ("npm ci" if lock else "npm install") + " --no-audit --no-fund" + (" --omit=dev" if prod else "")
        cache = "/root/.npm"
    if prod:
        cmd += " && mkdir -p node_modules"     # an app whose dependencies are all dev-only still has the folder
    # sharing=locked: two stages installing at once (deps, prod-deps) must not share a cache mid-write
    return f"RUN --mount=type=cache,target={cache},sharing=locked {cmd}", sorted(set(files), key=files.index)


def _run_script(pm: str, script: str) -> str:
    return {"npm": f"npm run {script}", "pnpm": f"pnpm run {script}", "yarn": f"yarn run {script}",
            "bun": f"bun run {script}"}[pm]


def _copy(files: list[str]) -> str:
    """COPY of named files, keeping their folders (a JSON array, so odd names are safe)."""
    lines, plain = [], [f for f in files if "/" not in f]
    if plain:
        lines.append("COPY " + json.dumps([*plain, "./"]))
    for f in [f for f in files if "/" in f]:
        lines.append("COPY " + json.dumps([f, f]))
    return "\n".join(lines)


def _angular_out(tree: Tree) -> str | None:
    cfg = _json(tree, "angular.json") if tree.has("angular.json") else {}
    for proj in (cfg.get("projects") or {}).values():
        opts = ((proj.get("architect") or {}).get("build") or {}).get("options") or {}
        out = opts.get("outputPath")
        if isinstance(out, dict):
            out = out.get("base")
        if isinstance(out, str) and NAME_RE.match(out):
            builder_ = str(((proj.get("architect") or {}).get("build") or {}).get("builder") or "")
            return out.rstrip("/") + ("/browser" if "application" in builder_ else "")
    return None


def _node(tree: Tree, ov: dict) -> dict:
    pkg = _json(tree, "package.json")
    deps = {**(pkg.get("dependencies") or {}), **(pkg.get("devDependencies") or {})}
    prod_deps = pkg.get("dependencies") or {}
    scripts = {k: str(v) for k, v in (pkg.get("scripts") or {}).items() if isinstance(v, str)}
    ev, warn = ["package.json"], []
    pm, pm_version, lock = _pm(tree, pkg)
    if lock:
        ev.append(lock)
    else:
        warn.append(f"no lockfile: dependencies are resolved fresh on every build; commit the lockfile of {pm} "
                    "so builds are repeatable")
    if pm in ("pnpm", "yarn") and pm_version:
        ev.append(f"packageManager {pm}@{pm_version}")
    spec = str((pkg.get("engines") or {}).get("node") or "")
    vfile = next((f for f in (".nvmrc", ".node-version") if tree.has(f)), None)
    if not spec and vfile:
        spec = (tree.read(vfile) or "").strip().lstrip("v")
        if spec in ("lts/*", "lts", "node", "latest"):
            spec = ""
    major, why = _major(spec, NODE, NODE_DEFAULT)
    if why:
        warn.append(f"Node {why}")
    ev.append(f"Node {major}" + (f" ({'engines.node' if (pkg.get('engines') or {}).get('node') else vfile})"
                                 if spec else " (no version named: the default)"))
    base = IMAGES["bun:1"] if pm == "bun" else IMAGES[f"node:{major}"]
    run_js = "bun" if pm == "bun" else "node"
    port = int(ov.get("port") or 3000)
    build_script = ov.get("build_command") or (_run_script(pm, "build") if "build" in scripts else None)
    install, inst_files = _install(pm, pm_version, lock, tree, node=major)
    prod_install, _ = _install(pm, pm_version, lock, tree, prod=True, node=major)
    pm_env = "ENV COREPACK_ENABLE_DOWNLOAD_PROMPT=0 NEXT_TELEMETRY_DISABLED=1 ASTRO_TELEMETRY_DISABLED=1 " \
             "NUXT_TELEMETRY_DISABLED=1 CI=1\n"

    deps_stage = f"FROM {base} AS deps\nWORKDIR /app\n{pm_env}{_copy(inst_files)}\n{install}\n"
    build_stage = (f"FROM deps AS build\nCOPY . .\n" +
                   (_buildenv(f"NODE_ENV=production {build_script}") + "\n" if build_script else ""))

    def runtime(copy: str, cmd: str, env: str = "") -> str:
        return (f"FROM {base} AS runtime\nWORKDIR /app\n"
                f"ENV NODE_ENV=production PORT={port} HOSTNAME=0.0.0.0 HOST=0.0.0.0 NEXT_TELEMETRY_DISABLED=1{env}\n"
                f"{copy}USER {UID}\nEXPOSE {port}\n{cmd}\n")

    def static(out: str, spa: bool, label: str, framework: str) -> dict:
        if not build_script:
            raise RecipeError(f"{label}: package.json has no build script to produce {out}/")
        sport = int(ov.get("port") or 8080)
        df = deps_stage + "\n" + build_stage + "\n" + _static_runtime("build", ov.get("output") or out, sport)
        return {"stack": "static", "framework": framework, "label": f"{label} (static, served by Caddy)",
                "port": sport, "health_path": "/", "dockerfile": df, "caddy": caddyfile(sport, spa), "probe": "caddy",
                "evidence": ev, "warnings": warn}

    start_override = ov.get("start") or _procfile(tree)[0]
    if ov.get("start"):
        ev.append("start from [autodeploy]")
    elif start_override:
        ev.append("Procfile: web")

    def with_modules(cmd: str, label: str, framework: str, extra_copy: str = "") -> dict:
        """Run from the built tree with production dependencies only."""
        df = (deps_stage + "\n" + build_stage + "\n" +
              "FROM build AS app\nRUN rm -rf node_modules\n\n" +      # the dev dependencies stay behind
              f"FROM {base} AS prod-deps\nWORKDIR /app\n{pm_env}{_copy(inst_files)}\n{prod_install}\n\n" +
              runtime("COPY --from=app /app ./\nCOPY --from=prod-deps /app/node_modules ./node_modules\n" + extra_copy,
                      cmd, " PATH=/app/node_modules/.bin:$PATH"))
        return {"stack": "node", "probe": "bun" if pm == "bun" else "node", "framework": framework, "label": label, "port": port, "health_path": "/",
                "dockerfile": df, "evidence": ev, "warnings": warn}

    if start_override:
        return with_modules(_shell_cmd(start_override), "Node.js (start command given)", "node")

    nxt_cfg = next((f for f in ("next.config.ts", "next.config.mjs", "next.config.js", "next.config.cjs")
                    if tree.has(f)), None)
    if "next" in deps:
        ctext = tree.read(nxt_cfg) if nxt_cfg else ""
        ev.append(f"next {deps['next']}")
        if re.search(r"output\s*:\s*['\"]export['\"]", ctext or ""):
            ev.append(f"{nxt_cfg}: output 'export'")
            return static("out", False, "Next.js", "nextjs")
        if re.search(r"output\s*:\s*['\"]standalone['\"]", ctext or ""):
            ev.append(f"{nxt_cfg}: output 'standalone'")
            df = (deps_stage + "\n" + build_stage + "RUN mkdir -p public\n\n" +
                  runtime("COPY --from=build /app/.next/standalone ./\n"
                          "COPY --from=build /app/.next/static ./.next/static\n"
                          "COPY --from=build /app/public ./public\n", f'CMD ["{run_js}", "server.js"]'))
            return {"stack": "node", "probe": "bun" if pm == "bun" else "node", "framework": "nextjs", "label": "Next.js (standalone server)", "port": port,
                    "health_path": "/", "dockerfile": df, "evidence": ev, "warnings": warn}
        warn.append("Next.js without output: 'standalone' ships every production dependency; add "
                    "output: 'standalone' to next.config for an image a fraction of the size")
        return with_modules('CMD ["next", "start"]', "Next.js", "nextjs")
    if "nuxt" in deps:
        ev.append(f"nuxt {deps['nuxt']}")
        if re.search(r"\bnux[ti]\s+generate\b", scripts.get("build", "")):
            return static(".output/public", False, "Nuxt (generated)", "nuxt")
        df = (deps_stage + "\n" + build_stage + "\n" +
              runtime("COPY --from=build /app/.output ./.output\n", f'CMD ["{run_js}", ".output/server/index.mjs"]',
                      f" NITRO_PORT={port} NITRO_HOST=0.0.0.0"))
        return {"stack": "node", "probe": "bun" if pm == "bun" else "node", "framework": "nuxt", "label": "Nuxt (Nitro server)", "port": port, "health_path": "/",
                "dockerfile": df, "evidence": ev, "warnings": warn}
    if "@sveltejs/kit" in deps:
        ev.append(f"@sveltejs/kit {deps['@sveltejs/kit']}")
        if "@sveltejs/adapter-node" in deps:
            ev.append("@sveltejs/adapter-node")
            df = (deps_stage + "\n" + build_stage + "\n" +
                  f"FROM {base} AS prod-deps\nWORKDIR /app\n{pm_env}{_copy(inst_files)}\n{prod_install}\n\n" +
                  runtime("COPY --from=build /app/build ./build\nCOPY --from=build /app/package.json ./\n"
                          "COPY --from=prod-deps /app/node_modules ./node_modules\n", f'CMD ["{run_js}", "build"]'))
            return {"stack": "node", "probe": "bun" if pm == "bun" else "node", "framework": "sveltekit", "label": "SvelteKit (Node adapter)", "port": port,
                    "health_path": "/", "dockerfile": df, "evidence": ev, "warnings": warn}
        if "@sveltejs/adapter-static" in deps:
            ev.append("@sveltejs/adapter-static")
            return static("build", True, "SvelteKit", "sveltekit")
        raise RecipeError("SvelteKit needs an adapter that runs on a server: add @sveltejs/adapter-node "
                          "(or @sveltejs/adapter-static for a static site) to svelte.config")
    for serve, binary, label in (("@react-router/serve", "react-router-serve", "React Router"),
                                 ("@remix-run/serve", "remix-serve", "Remix")):
        if serve in deps:
            ev.append(serve)
            start = scripts.get("start") or f"{binary} ./build/server/index.js"
            return with_modules(_shell_cmd(start), f"{label} (server)", "remix")
    if "astro" in deps:
        ev.append(f"astro {deps['astro']}")
        if "@astrojs/node" in deps:
            ev.append("@astrojs/node")
            return with_modules(f'CMD ["{run_js}", "dist/server/entry.mjs"]', "Astro (Node adapter)", "astro")
        return static("dist", False, "Astro", "astro")
    if "@nestjs/core" in deps:
        ev.append(f"@nestjs/core {deps['@nestjs/core']}")
        if not build_script:
            raise RecipeError("NestJS: package.json has no build script")
        return with_modules(f'CMD ["{run_js}", "dist/main"]', "NestJS", "nestjs")
    if "@angular/core" in deps and "@angular/ssr" not in deps:
        ev.append(f"@angular/core {deps['@angular/core']}")
        out = _angular_out(tree) or "dist"
        return static(out, True, "Angular", "angular")
    if "react-scripts" in deps:
        ev.append("react-scripts")
        return static("build", True, "Create React App", "cra")
    server_dep = next((d for d in ("express", "fastify", "hono", "koa", "@hapi/hapi", "@modelcontextprotocol/sdk",
                                   "socket.io", "elysia") if d in prod_deps), None)
    dev_server = re.search(r"^\s*(vite|serve|http-server|live-server|parcel)\b", scripts.get("start", ""))
    if "start" in scripts and (server_dep or not dev_server):
        ev.append(f"scripts.start: {scripts['start'][:60]}")
        return with_modules(_shell_cmd(scripts["start"]), f"Node.js ({pm} start)", "node")
    if "vite" in deps:
        ev.append(f"vite {deps['vite']}")
        out = ov.get("output") or "dist"
        cfg_text = "".join(tree.read(f) or "" for f in ("vite.config.ts", "vite.config.js", "vite.config.mjs"))
        m = re.search(r"outDir\s*:\s*['\"]([\w./-]+)['\"]", cfg_text)
        if m and not ov.get("output"):
            out = m.group(1)
        return static(out.strip("./") or "dist", True, "Vite", "vite")
    main = str(pkg.get("main") or "")
    entry = next((f for f in ([main] if main else []) + ["server.js", "index.js", "app.js", "src/index.js",
                                                         "server.mjs", "index.mjs"] if f and tree.has(f)), None)
    if entry:
        ev.append(f"entry {entry}")
        return with_modules(f"CMD [{_q(run_js)}, {_q(entry)}]", "Node.js", "node")
    raise RecipeError("a Node.js project, but nothing says how to start it: add a \"start\" script to package.json, "
                      "or set start in [autodeploy]")


# --------------------------------------------------------------------------------------------- python
def _py_modules(tree: Tree, pattern: str) -> list[tuple[str, str]]:
    """(module path, variable) of top-level assignments like `app = FastAPI(`, shallowest file first."""
    out = []
    rx = re.compile(rf"^([A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*[\w.\[\]]+\s*)?=\s*{pattern}\(", re.M)
    for path in sorted((p for p in tree.files() if p.endswith(".py") and p.count("/") <= 3
                        and not re.search(r"(^|/)(tests?|venv|\.venv|site-packages|migrations)/", p)),
                       key=lambda p: (p.count("/"), p not in ("main.py", "app.py", "app/main.py", "src/main.py"), p)):
        text = tree.read(path, 256 * 1024) or ""
        m = rx.search(text)
        if m:
            mod = path[:-3].replace("/", ".")
            if mod.endswith(".__init__"):
                mod = mod[: -len(".__init__")]
            if mod.startswith("src.") and tree.has("pyproject.toml"):
                mod = mod[4:]
            out.append((mod, m.group(1)))
    return out


def _python(tree: Tree, ov: dict) -> dict:
    ev, warn = [], []
    pyproject = _toml(tree, "pyproject.toml") if tree.has("pyproject.toml") else {}
    req = tree.read("requirements.txt") or ""
    project = pyproject.get("project") or {}
    poetry = ((pyproject.get("tool") or {}).get("poetry") or {})
    dep_text = (req + "\n" + "\n".join(str(d) for d in project.get("dependencies") or []) + "\n" +
                "\n".join(str(k) for k in (poetry.get("dependencies") or {}))).lower()

    def has_dep(name: str) -> bool:
        return re.search(rf"(^|[\s\"'\[,]){re.escape(name)}\b", dep_text, re.M) is not None

    spec = ""
    for f in (".python-version", "runtime.txt"):
        if tree.has(f):
            spec = (tree.read(f) or "").strip().replace("python-", "")
            ev.append(f)
            break
    if not spec:
        spec = str(project.get("requires-python") or (poetry.get("dependencies") or {}).get("python") or "")
        if spec:
            ev.append("requires-python")
    if spec and re.fullmatch(r"3\.\d+(\.\d+)?", spec):
        spec = "==" + ".".join(spec.split(".")[:2])
    minor, why = _major(spec, PYTHON, PYTHON_DEFAULT, python=True)
    if why:
        warn.append(f"Python {why}")
    base = IMAGES[f"python:3.{minor}"]
    ev.append(f"Python 3.{minor}")
    port = int(ov.get("port") or 8000)
    env = ("ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1 "
           "PIP_ROOT_USER_ACTION=ignore VIRTUAL_ENV=/opt/venv PATH=/opt/venv/bin:$PATH\n")
    extra = []                                  # servers the app does not list itself, at a pinned version

    if tree.has("uv.lock"):
        ev.append("uv.lock")
        install = (f"RUN python -m venv /opt/uv && echo 'uv=={UV[0]} --hash=sha256:{UV[1]}' > /tmp/uv.txt && "
                   "/opt/uv/bin/pip install --no-cache-dir --require-hashes -r /tmp/uv.txt && "
                   "ln -s /opt/uv/bin/uv /usr/local/bin/uv\n"
                   "ENV UV_PROJECT_ENVIRONMENT=/opt/venv UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never\n"
                   + _copy(["pyproject.toml", "uv.lock"]) + "\n"
                   "RUN --mount=type=cache,target=/root/.cache/uv,sharing=locked uv sync --locked --no-dev --no-install-project\n"
                   "COPY . .\n"
                   "RUN --mount=type=cache,target=/root/.cache/uv,sharing=locked uv sync --locked --no-dev --no-editable\n")
        pip = "uv pip install --python /opt/venv/bin/python"
    elif tree.has("poetry.lock"):
        ev.append("poetry.lock")
        install = (f"RUN python -m venv /opt/venv /opt/poetry && /opt/poetry/bin/pip install --no-cache-dir "
                   f"poetry=={PINS['poetry']} poetry-plugin-export=={PINS['poetry-plugin-export']}\n"
                   + _copy(["pyproject.toml", "poetry.lock"]) + "\n"
                   "RUN /opt/poetry/bin/poetry export --only main --format requirements.txt --output /tmp/req.txt && "
                   "pip install --no-cache-dir --require-hashes -r /tmp/req.txt\n"
                   "COPY . .\n")
        pip = "pip install --no-cache-dir"
    elif tree.has("requirements.txt"):
        ev.append("requirements.txt")
        local = re.search(r"^\s*(-e\s|-r\s|-c\s|\.|file:)", req, re.M)    # refers to files in the repository
        install = ("RUN python -m venv /opt/venv\n" + ("COPY . .\n" if local else _copy(["requirements.txt"]) + "\n") +
                   "RUN --mount=type=cache,target=/root/.cache/pip,sharing=locked pip install -r requirements.txt\n" +
                   ("" if local else "COPY . .\n"))
        pip = "pip install"
    elif project:
        ev.append("pyproject.toml [project]")
        install = ("RUN python -m venv /opt/venv\nCOPY . .\n"
                   "RUN --mount=type=cache,target=/root/.cache/pip,sharing=locked pip install .\n")
        pip = "pip install"
    else:
        raise RecipeError("a Python project without requirements.txt, pyproject.toml dependencies, uv.lock or "
                          "poetry.lock: list the dependencies in one of them")

    start, label, framework = ov.get("start"), None, "python"
    if start:
        ev.append("start from [autodeploy]")
    if not start:
        start, why_ = _procfile(tree)
        if start:
            ev.append(why_)
    collect = ""
    if not start and (tree.has("manage.py") or has_dep("django")):
        manage = tree.read("manage.py") or ""
        m = re.search(r"DJANGO_SETTINGS_MODULE['\"]\s*,\s*['\"]([\w.]+)\.settings", manage)
        pkg_ = m.group(1) if m else next((p.rsplit("/", 1)[0].replace("/", ".") for p in sorted(tree.files())
                                           if p.endswith("/wsgi.py") and p.count("/") <= 2), None)
        if not pkg_:
            raise RecipeError("Django: could not find the project's wsgi module (manage.py names the settings)")
        if not has_dep("gunicorn"):
            extra.append(f"gunicorn=={PINS['gunicorn']}")
        start = f"gunicorn {pkg_}.wsgi:application --bind 0.0.0.0:$PORT --workers ${{WEB_CONCURRENCY:-2}} " \
                "--access-logfile -"
        label, framework = "Django (gunicorn)", "django"
        ev.append(f"Django, {pkg_}.wsgi")
        settings = tree.read(pkg_.replace(".", "/") + "/settings.py") or ""
        if "STATIC_ROOT" in settings:
            collect = ("RUN SECRET_KEY=collectstatic-only DJANGO_SECRET_KEY=collectstatic-only "
                       "python manage.py collectstatic --noinput || echo 'collectstatic did not run: static files "
                       "come from the app itself (set STATIC_ROOT and what settings need at build time)'\n")
            ev.append("STATIC_ROOT: collectstatic at build")
    if not start and has_dep("fastapi"):
        mods = _py_modules(tree, r"FastAPI")
        if not mods:
            raise RecipeError("FastAPI: no `app = FastAPI(...)` found; set start in [autodeploy]")
        if not has_dep("uvicorn") and "fastapi[standard]" not in dep_text:
            extra.append(f"uvicorn=={PINS['uvicorn']}")
        mod, var = mods[0]
        start = f"uvicorn {mod}:{var} --host 0.0.0.0 --port $PORT --proxy-headers --forwarded-allow-ips '*'"
        label, framework = "FastAPI (uvicorn)", "fastapi"
        ev.append(f"FastAPI app {mod}:{var}")
    if not start and has_dep("flask"):
        mods = _py_modules(tree, r"Flask")
        if not mods:
            raise RecipeError("Flask: no `app = Flask(...)` found; set start in [autodeploy]")
        if not has_dep("gunicorn"):
            extra.append(f"gunicorn=={PINS['gunicorn']}")
        mod, var = mods[0]
        start = f"gunicorn {mod}:{var} --bind 0.0.0.0:$PORT --workers ${{WEB_CONCURRENCY:-2}} --access-logfile -"
        label, framework = "Flask (gunicorn)", "flask"
        ev.append(f"Flask app {mod}:{var}")
    if not start:
        entry = next((f for f in ("main.py", "app.py", "server.py") if tree.has(f)), None)
        if not entry:
            raise RecipeError("a Python project, but nothing says how to start it: add a Procfile with a web: line, "
                              "or set start in [autodeploy]")
        start = f"python {entry}"
        ev.append(entry)
        warn.append(f"started with `python {entry}`: it must listen on 0.0.0.0 and the port in $PORT")
    extra_step = f"RUN {pip} {' '.join(extra)}\n" if extra else ""
    df = (f"FROM {base} AS build\nWORKDIR /app\n{env}{install}{extra_step}{collect}\n"
          f"FROM {base} AS runtime\nWORKDIR /app\n{env}ENV PORT={port}\n"
          "COPY --from=build /opt/venv /opt/venv\nCOPY --from=build /app ./\n"
          f"USER {UID}\nEXPOSE {port}\n{_shell_cmd(start)}\n")
    return {"stack": "python", "framework": framework, "label": label or "Python", "port": port, "health_path": "/",
            "dockerfile": df, "probe": "python", "evidence": ev, "warnings": warn}


# ------------------------------------------------------------------------------------------------- go
def _go(tree: Tree, ov: dict) -> dict:
    mod = tree.read("go.mod") or ""
    ev, warn = ["go.mod"], []
    m = re.search(r"^go\s+1\.(\d+)", mod, re.M)
    want = int(m.group(1)) if m else GO[-1]
    minor = max(GO)                     # a newer Go builds older modules; GOTOOLCHAIN=local, so it never downloads one
    if want > max(GO):
        warn.append(f"go.mod asks for Go 1.{want}, newer than this recipe's 1.{max(GO)}")
    ev.append(f"Go 1.{minor}" + (f" (go.mod: 1.{want})" if m else ""))
    if ov.get("start"):
        raise RecipeError("Go: the recipe builds one binary; name its package with main (for example ./cmd/server) "
                          "instead of start")
    main = ov.get("main")
    if not main:
        mains = sorted({(p.rsplit("/", 1)[0] if "/" in p else ".") for p in tree.files()
                        if p.endswith(".go") and not p.endswith("_test.go") and not p.startswith(("vendor/", "testdata/"))
                        and re.search(r"^package\s+main\b", tree.read(p, 256 * 1024) or "", re.M)})
        if "." in mains:
            main = "."
        elif len(mains) == 1:
            main = "./" + mains[0]
        elif not mains:
            raise RecipeError("Go: no package main found (a .go file that starts with `package main`); set main in "
                              "[autodeploy], for example main = \"./cmd/server\"")
        else:
            name = (re.search(r"^module\s+(\S+)", mod, re.M) or [None, ""])[1].rsplit("/", 1)[-1]
            pick = [d for d in mains if d.endswith("/" + name) or d.endswith("/server") or d.endswith("/api")]
            if len(pick) == 1:
                main = "./" + pick[0]
            else:
                raise RecipeError("Go: more than one main package (" + ", ".join(mains[:5]) + "): set main in "
                                  "[autodeploy], for example main = \"./cmd/server\"")
    if not re.fullmatch(r"\.(/[A-Za-z0-9._-]+)*", main):
        raise RecipeError(f"Go: main must be a package path such as ./cmd/server, got {main!r}")
    ev.append(f"main package {main}")
    cgo = "github.com/mattn/go-sqlite3" in mod
    port = int(ov.get("port") or 8080)
    runtime = IMAGES["cc"] if cgo else IMAGES["static"]
    if cgo:
        warn.append("uses cgo (go-sqlite3): built with CGO_ENABLED=1 on a glibc runtime")
    df = (f"FROM {IMAGES[f'golang:1.{minor}']} AS build\nWORKDIR /src\nENV GOTOOLCHAIN=local GOFLAGS=-mod=readonly\n"
          + _copy(["go.mod"] + (["go.sum"] if tree.has("go.sum") else [])) + "\n"
          "RUN --mount=type=cache,target=/go/pkg/mod,sharing=locked go mod download\nCOPY . .\n"
          f"RUN --mount=type=cache,target=/go/pkg/mod,sharing=locked --mount=type=cache,target=/root/.cache/go-build,sharing=locked "
          f"CGO_ENABLED={1 if cgo else 0} go build -trimpath -ldflags='-s -w' -o /out/app {main}\n"
          f"COPY --from={RECIPE} healthcheck.go /hc/main.go\n"
          "RUN cd /hc && go mod init healthcheck >/dev/null 2>&1 && GOFLAGS= CGO_ENABLED=0 "
          "go build -trimpath -ldflags='-s -w' -o /out/healthcheck .\n\n"
          f"FROM {runtime} AS runtime\nCOPY --from=build /out/app /app\n"
          f"COPY --from=build /out/healthcheck /bin/healthcheck\nENV PORT={port}\n"
          f"USER {UID}\nEXPOSE {port}\nENTRYPOINT [\"/app\"]\n")
    return {"stack": "go", "framework": "go", "label": "Go", "port": port, "health_path": "/", "dockerfile": df,
            "probe": "binary", "hc_source": ("healthcheck.go", HC_GO),
            "evidence": ev, "warnings": warn + ["the binary must listen on 0.0.0.0 and the port in $PORT"]}


# ----------------------------------------------------------------------------------------------- rust
def _rust(tree: Tree, ov: dict) -> dict:
    cargo = _toml(tree, "Cargo.toml")
    if "workspace" in cargo and "package" not in cargo:
        raise RecipeError("a Cargo workspace: set context in [autodeploy] to the crate that serves")
    bins = [b.get("name") for b in cargo.get("bin") or [] if isinstance(b, dict) and b.get("name")]
    name = ov.get("main") or (bins[0] if len(bins) == 1 else (cargo.get("package") or {}).get("name"))
    if not name or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", str(name)):
        raise RecipeError("Rust: could not tell which binary to run: set main in [autodeploy] to its name")
    ev = ["Cargo.toml", f"binary {name}"] + (["Cargo.lock"] if tree.has("Cargo.lock") else [])
    port = int(ov.get("port") or 8080)
    locked = " --locked" if tree.has("Cargo.lock") else ""
    df = (f"FROM {IMAGES['rust:1']} AS build\nWORKDIR /src\nCOPY . .\n"
          "RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked --mount=type=cache,target=/src/target,sharing=locked "
          f"cargo build --release{locked} --bin {name} && cp target/release/{name} /out-app\n"
          f"COPY --from={RECIPE} healthcheck.rs /hc.rs\nRUN rustc -C opt-level=2 -o /out-hc /hc.rs\n\n"
          f"FROM {IMAGES['cc']} AS runtime\nCOPY --from=build /out-app /app\n"
          f"COPY --from=build /out-hc /bin/healthcheck\nENV PORT={port}\n"
          f"USER {UID}\nEXPOSE {port}\nENTRYPOINT [\"/app\"]\n")
    return {"stack": "rust", "framework": "rust", "label": "Rust", "port": port, "health_path": "/", "dockerfile": df,
            "probe": "binary", "hc_source": ("healthcheck.rs", HC_RS), "evidence": ev, "warnings": ([] if locked else ["no Cargo.lock: dependencies resolve fresh on every build"])
            + ["the binary must listen on 0.0.0.0 and the port in $PORT"]}


# -------------------------------------------------------------------------------------------- static
def _static(tree: Tree, ov: dict) -> dict:
    root = ov.get("output") or next((d for d in (".", "public", "site", "www", "docs")
                                     if tree.has("index.html" if d == "." else f"{d}/index.html")), None)
    if not root:
        raise RecipeError("no index.html")
    src = "" if root == "." else root.strip("/")
    port = int(ov.get("port") or 8080)
    df = (f"FROM {IMAGES['caddy']} AS runtime\nCOPY --from={RECIPE} Caddyfile /etc/caddy/Caddyfile\n"
          f"COPY {(src + '/') if src else '.'} /srv/\n"
          f"ENV XDG_CONFIG_HOME=/tmp XDG_DATA_HOME=/tmp PORT={port}\nUSER {UID}\nEXPOSE {port}\n"
          'CMD ["caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]\n')
    return {"stack": "static", "framework": "static", "label": "Static site (served by Caddy)", "port": port,
            "health_path": "/", "dockerfile": df, "caddy": caddyfile(port, False), "probe": "caddy",
            "evidence": [f"{src + '/' if src else ''}index.html"], "warnings": []}


# ----------------------------------------------------------------------------------------------- plan
OVERRIDES = {"start", "build_command", "output", "port", "main"}


def check_overrides(ov: dict) -> dict:
    """The recipe keys of an [autodeploy] table, checked (builder.validate calls this)."""
    out = {}
    for k, v in (ov or {}).items():
        if k not in OVERRIDES:
            continue
        if k == "port":
            if not isinstance(v, int) or isinstance(v, bool) or not 1024 <= v <= 65535:
                raise RecipeError("port must be a number from 1024 to 65535")
        elif not isinstance(v, str) or not v.strip() or len(v) > 500 or any(c in v for c in "\n\r\0"):
            raise RecipeError(f"{k} must be one line of text")
        elif k in ("output", "main") and (".." in v.split("/") or v.startswith("/") or not NAME_RE.match(v)):
            raise RecipeError(f"{k} must be a path inside the repository")
        out[k] = v.strip() if isinstance(v, str) else v
    return out


def plan(tree: Tree, context: str = ".", overrides: dict | None = None) -> dict:
    """Which recipe fits, and the files it writes. Raises RecipeError with what to add when none fits."""
    ov = check_overrides(overrides or {})
    t = tree.sub(context)
    if not t.files():
        raise RecipeError(f"the folder {context!r} is empty in this commit")
    if t.has("package.json"):
        p = _node(t, ov)
    elif any(t.has(f) for f in ("pyproject.toml", "requirements.txt", "uv.lock", "poetry.lock", "manage.py")):
        p = _python(t, ov)
    elif t.has("go.mod"):
        p = _go(t, ov)
    elif t.has("Cargo.toml"):
        p = _rust(t, ov)
    elif any(t.has(f) for f in ("index.html", "public/index.html", "site/index.html", "www/index.html",
                                "docs/index.html")) or ov.get("output"):
        p = _static(t, ov)
    else:
        found = sorted(f for f in t.files() if "/" not in f)[:8]
        raise RecipeError("no recipe fits: there is no Dockerfile, package.json, pyproject.toml, requirements.txt, "
                          "go.mod, Cargo.toml or index.html" + (f" (top level: {', '.join(found)})" if found else ""))
    head = _header(p["label"], p["evidence"])
    files = {"Dockerfile": head + "\n" + p.pop("dockerfile")}
    if p.get("caddy"):
        files["Caddyfile"] = p.pop("caddy")
    if p.get("hc_source"):
        name, text = p.pop("hc_source")
        files[name] = text
    ignore = t.read(".dockerignore") or ""
    files["Dockerfile.dockerignore"] = ignore.rstrip("\n") + "\n" if ignore else DEFAULT_IGNORE
    p["files"] = files
    return p


DEFAULT_IGNORE = ".git\nnode_modules\n.venv\n__pycache__\ntarget\n.next\n.nuxt\n.svelte-kit\n.env\n.env.*\n"


def eject(p: dict) -> dict[str, str]:
    """The plan's files as they would sit in a repository: the Dockerfile at the top, the rest in EJECT_DIR."""
    out = {}
    for name, text in p["files"].items():
        if name == "Dockerfile":
            text = text.replace(f"COPY --from={RECIPE} ", f"COPY {EJECT_DIR}/")
            text = text.replace(MADE, f"written by {PRODUCT['name']}'s recipe. It is yours now: edit it freely.")
            text = re.sub(r"^# To take it over.*\n", "", text, flags=re.M)
            out["Dockerfile"] = text
        elif name == "Dockerfile.dockerignore":
            out[".dockerignore"] = text
        else:
            out[f"{EJECT_DIR}/{name}"] = text
    return out


def describe(p: dict) -> str:
    """One paragraph for a build log or a terminal."""
    lines = [f"No Dockerfile in the repository: built with the {p['label']} recipe.",
             "Read from: " + "; ".join(p["evidence"]) + "."]
    lines += [f"Note: {w}" for w in p.get("warnings", [])]
    return "\n".join(lines)


def images(p: dict) -> list[str]:
    """The pinned base images a plan pulls."""
    return sorted({ref for ref in IMAGES.values() if any(ref in text for text in p["files"].values())})
