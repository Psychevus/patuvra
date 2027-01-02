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

Overrides, in [autodeploy.recipe] (all optional): `start` (the command that runs the app), `build_command`, `output`
(the folder a static site is built into), `main` (Go, Rust); the port is paas.toml's.

What a folder is that has the marks of more than one kind of app: repokind.py. The recipe of a Node.js project: nodeapp.py. What a start
command runs: startcmd.py.
"""
from __future__ import annotations

import json
import posixpath
import re
import subprocess
import sys
import tomllib
from pathlib import Path

from product import PRODUCT
import dbmigrate
import nodeapp
import pywheels
import repokind
import safefs  # noqa: E402 - pctl's own module: reads below the broker's trees
import startcmd

# ------------------------------------------------------------------------------------------- base images
# Resolved from these tags by tools/recipes/pins.py; the digest is of the multi-platform index.
IMAGES = {
    "node:22": "docker.io/library/node:22-trixie-slim@sha256:45721e27b64d8e502e2f73c1662ecc4ec1e21da6c750402cbff7b508b4e42298",
    "node:24": "docker.io/library/node:24-trixie-slim@sha256:fc3d17e5f2086c620cceb5410af6a7b1e44e6e3079865fbd991101784c896fe6",
    "node:26": "docker.io/library/node:26-trixie-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e",
    "bun:1": "docker.io/oven/bun:1-slim@sha256:87bb0c95059d336a4f0eeb75385e4035a6027e7323ac0d91587c2fa83e44123d",
    "python:3.11": "docker.io/library/python:3.11-slim-trixie@sha256:460ebf263e489b10d56154d7e3f4380623a3dbbb28c1c71d49a0a9766864801d",
    "python:3.12": "docker.io/library/python:3.12-slim-trixie@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76",
    "python:3.13": "docker.io/library/python:3.13-slim-trixie@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f",
    "python:3.14": "docker.io/library/python:3.14-slim-trixie@sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0",
    "python:3.15": "docker.io/library/python:3.15-slim-trixie@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a",
    "golang:1.25": "docker.io/library/golang:1.25-trixie@sha256:2c4c60ef415fbfa5e90300722293bef36c5e63fae17570ce18f580af933dbd73",
    "golang:1.26": "docker.io/library/golang:1.26-trixie@sha256:b2c8c53becd3d01a624909c470eb30447fd04bbdd6785b24dfc6ec9842f73045",
    "golang:1.27": "docker.io/library/golang:1.27-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50",
    # the same Debian and versions, with a compiler, the usual headers and git: for a build that needs them, never for what runs
    "python:3.11 full": "docker.io/library/python:3.11-trixie@sha256:451ded09f0f625f8e484ce55d0652460361878e613687bd20609d83e1f3d888e",
    "python:3.12 full": "docker.io/library/python:3.12-trixie@sha256:6a5147c10864953ec4f0bfb231392018cf6eef451f6226a1355f8009864d4a31",
    "python:3.13 full": "docker.io/library/python:3.13-trixie@sha256:c755b9da2bbf247d2ee0b9ea65436657f28b6e16fe086a8f5a3db99eea1d46de",
    "python:3.14 full": "docker.io/library/python:3.14-trixie@sha256:1a2244eb9c1f40330594e20bc12c862ec8c3aba4ad6f8d027305f24e5330f561",
    "python:3.15 full": "docker.io/library/python:3.15-trixie@sha256:75ff2c421ef26d5a83ea3bfa5296d8fb66942745325809744f930547dc74067d",
    "node:22 full": "docker.io/library/node:22-trixie@sha256:797b650165d4bcb42a5b09cf1322cd75269a46d9aa4c7dcfae4442f30b0380ea",
    "node:24 full": "docker.io/library/node:24-trixie@sha256:d1ad65ef0c4244223de9fb5fb5752cf756231585484fd1de67e1d66e156ca4c5",
    "node:26 full": "docker.io/library/node:26-trixie@sha256:92161bd46fb90ae229ff170d73c37f231bb152f52d2264b72b8ac5d00c760f21",
    "rust:1": "docker.io/library/rust:1-slim-trixie@sha256:80ef3a39857119e38e07dec5b547e64e0834a0454a94786fd3b4addf82d18f97",
    "static": "gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5",
    "cc": "gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd",
    # the edge proxy's own image (edge/compose.yaml): one Caddy, one supply chain
    "caddy": "docker.io/library/caddy:2-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0",
}
NODE = (22, 24, 26)            # maintained lines; the default is the newest one most packages support
NODE_DEFAULT = 24
PYTHON = pywheels.LINES        # 3.x
PYTHON_DEFAULT = 13
GO = (25, 26, 27)              # 1.x
# Tools installed at a fixed version where a project does not bring its own.
PINS = {"gunicorn": "27.0.1", "uvicorn": "0.58.0", "poetry": "2.5.4", "poetry-plugin-export": "1.10.2",
        "corepack": "0.37.0",          # Node 25 and later no longer bundle corepack
        # pnpm for a project that does not name its own, by the version its lockfile is written in (nodeapp.pnpm_for)
        "pnpm-lock 5": "7.33.7", "pnpm-lock 6": "8.15.9", "pnpm-lock 9": "10.34.11", "pnpm-lock 9, newest": "12.31.0"}
# uv for projects with uv.lock: the wheel from PyPI, checked against its hash: one for each processor, so that a recipe taken into a repository
# (--eject) builds on both
UV = ("0.14.0", "db600d1278ae358b79cad74f956e1e147a9d234303dbf67c2749bb9f0446bb66",      # amd64
      "48006965143d897c13ea391911db5611305bddbfb87cd3703ee5ffe72515a471")                # arm64

RECIPE = "recipe"               # the named build context that holds the generated files, beside the app's own
EJECT_DIR = f".{PRODUCT['id']}"  # where `pctl build recipe --eject` puts those files in a repository
UID = "10001:10001"
MADE = f"built by {PRODUCT['name']}'s recipe, because the repository has no Dockerfile."
MAX_READ = 512 * 1024
MAX_FILES = 50000
NAME_RE = re.compile(r"^[A-Za-z0-9._@/+-]{1,200}$")


class RecipeError(Exception):
    pass


class NothingStartsIt(RecipeError):
    """The files are of that language, and none of them is a program that serves."""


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
    spec = " ".join((spec or "").split())
    if not spec:
        return default, None
    low, high = 0, 10 ** 6
    for part in re.split(r" ?(?:\|\||,) ?| (?=[<>=~^])", spec):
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


def _shell_word(s: str) -> str:
    return s if re.fullmatch(r"[\w@%+=:,./-]+", s) else "'" + s.replace("'", "'\\''") + "'"


def _shell_cmd(cmd: str) -> str:
    """CMD for a shell command (a Procfile line, a start script): the app is PID 1 and gets SIGTERM."""
    return f'CMD ["/bin/sh", "-c", {_q(startcmd.with_exec(cmd))}]'


def _buildenv(cmd: str) -> str:
    """A build step that sees the app's browser-visible variables (autodeploy build_env), if the build has them."""
    return ("RUN --mount=type=secret,id=buildenv,required=false "
            f"if [ -f /run/secrets/buildenv ]; then set -a; . /run/secrets/buildenv; set +a; fi; {cmd}")


def _copy(files: list[str]) -> str:
    """COPY of named files, keeping their folders (a JSON array, so odd names are safe)."""
    lines, plain = [], [f for f in files if "/" not in f]
    if plain:
        lines.append("COPY " + json.dumps([*plain, "./"]))
    for f in [f for f in files if "/" in f]:
        lines.append("COPY " + json.dumps([f, f]))
    return "\n".join(lines)


def _procfile(tree: Tree) -> dict[str, str]:
    """{process type: its command}"""
    found = (re.match(r"^\s*([\w-]+)\s*:\s*(\S.*?)\s*$", line) for line in (tree.read("Procfile") or "").splitlines())
    return {m.group(1): m.group(2) for m in reversed([m for m in found if m])}


def _header(label: str, evidence: list[str]) -> str:
    lines = [f"# {label}: {MADE}",
             "# Read from: " + "; ".join(evidence[:6]) + ".",
             f"# To take it over: {PRODUCT['cli']} build recipe <app> --eject <folder> writes it and the files beside it."]
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------------------------- caddy
def caddyfile(port: int, spa: bool) -> str:
    """The static site server: the edge's own Caddy, no admin API, nothing written to disk. A folder of a repository has more in it than pages:
    files that begin with a dot (.htpasswd, .env) and programs whose source would be handed out as text are not there for a visitor (R14-346)."""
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
\t@private {{
\t\tpath_regexp (?i)/\\.[^/]|\\.({"|".join(repokind.PROGRAMS)})$
\t\tnot path /.well-known/*
\t}}
\terror @private 404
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


def _static_runtime(src_stage: str, folder: str, port: int) -> str:
    """The runtime stage of a static site: that folder of `src_stage`, served by Caddy."""
    return (f"FROM {IMAGES['caddy']} AS runtime\n"
            f"COPY --from={RECIPE} Caddyfile /etc/caddy/Caddyfile\n"
            f"COPY --from={src_stage} {folder} /srv/\n"
            f"ENV XDG_CONFIG_HOME=/tmp XDG_DATA_HOME=/tmp PORT={port}\n"
            f"USER {UID}\nEXPOSE {port}\n"
            'CMD ["caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]\n')


# --------------------------------------------------------------------------------------------- python
def _py_app(tree: Tree, cls: str) -> tuple[str, str, bool] | None:
    """(module path, name, is it a function that makes the app) of the app that a server is given, shallowest file first: `app = Flask(...)`, else
    `app = create_app()` with a function of the project's own, else that function alone where it asks for nothing (Flask's own tutorial)."""
    read = {p: tree.read(p, 256 * 1024) or "" for p in sorted(
        (p for p in tree.files() if p.endswith(".py") and p.count("/") <= 3 and not re.search(r"(^|/)(tests?|venv|\.venv|site-packages|migrations)/", p)),
        key=lambda p: (p.count("/"), p not in ("main.py", "app.py", "app/main.py", "src/main.py"), p))}
    makes = {p: re.findall(r"^def ([A-Za-z_]\w*)\(([^()]*)\)", t, re.M) for p, t in read.items() if re.search(rf"\b{cls}\(", t)}
    own = {name for functions in makes.values() for name, _ in functions}

    def module(path: str) -> str:
        mod = path[:-3].replace("/", ".").removesuffix(".__init__")
        return mod[4:] if mod.startswith("src.") and tree.has("pyproject.toml") else mod

    for made_by in ({cls}, own):
        for path, text in read.items():
            for name, maker in re.findall(r"^([A-Za-z_]\w*)[ \t]*(?::[ \t]*[\w.\[\]]+[ \t]*)?=[ \t]*(?:\w+\.)?([A-Za-z_]\w*)\(", text, re.M):
                if maker in made_by:
                    return module(path), name, False
    for path, functions in makes.items():
        for name, given in functions:
            if re.fullmatch(r"(?:create|make|get|build)_(?:app|application)", name) and all("=" in a or a.strip()[:1] in ("*", "") for a in given.split(",")):
                return module(path), name, True
    return None


def _py_install(tree: Tree, project: dict, req: str, given: bool, ev: list[str]) -> tuple[str, str]:
    """(the steps that install the app's dependencies and bring its files, the command that installs one package more)"""
    if tree.has("uv.lock"):
        ev.append("uv.lock")
        return (f"RUN python -m venv /opt/uv && echo 'uv=={UV[0]} {' '.join(f'--hash=sha256:{h}' for h in UV[1:])}' > /tmp/uv.txt && "
                "/opt/uv/bin/pip install --no-cache-dir --require-hashes -r /tmp/uv.txt && "
                "ln -s /opt/uv/bin/uv /usr/local/bin/uv\n"
                "ENV UV_PROJECT_ENVIRONMENT=/opt/venv UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never\n"
                + _copy(["pyproject.toml", "uv.lock"]) + "\n"
                "RUN --mount=type=cache,target=/root/.cache/uv,sharing=locked uv sync --locked --no-dev --no-install-project\n"
                "COPY . .\n"
                "RUN --mount=type=cache,target=/root/.cache/uv,sharing=locked uv sync --locked --no-dev --no-editable\n",
                "uv pip install --python /opt/venv/bin/python")
    if tree.has("poetry.lock"):
        ev.append("poetry.lock")
        return (f"RUN python -m venv /opt/venv /opt/poetry && /opt/poetry/bin/pip install --no-cache-dir "
                f"poetry=={PINS['poetry']} poetry-plugin-export=={PINS['poetry-plugin-export']}\n"
                + _copy(["pyproject.toml", "poetry.lock"]) + "\n"
                "RUN /opt/poetry/bin/poetry export --only main --format requirements.txt --output /tmp/req.txt && "
                "pip install --no-cache-dir --require-hashes -r /tmp/req.txt\n"
                "COPY . .\n", "pip install --no-cache-dir")
    if tree.has("requirements.txt"):
        ev.append("requirements.txt")
        local = re.search(r"^[ \t]*(-e\s|-r\s|-c\s|\.|file:)", req, re.M)    # refers to files in the repository
        return ("RUN python -m venv /opt/venv\n" + ("COPY . .\n" if local else _copy(["requirements.txt"]) + "\n") +
                "RUN --mount=type=cache,target=/root/.cache/pip,sharing=locked pip install -r requirements.txt\n" +
                ("" if local else "COPY . .\n"), "pip install")
    if project:
        ev.append("pyproject.toml [project]")
        return ("RUN python -m venv /opt/venv\nCOPY . .\n"
                "RUN --mount=type=cache,target=/root/.cache/pip,sharing=locked pip install .\n", "pip install")
    if given:
        return "RUN python -m venv /opt/venv\nCOPY . .\n", "pip install"
    raise RecipeError("a Python project without requirements.txt, pyproject.toml dependencies, uv.lock or "
                      "poetry.lock: list the dependencies in one of them")


def _py_start(tree: Tree, has_dep, dep_text: str, ev: list[str], warn: list[str]) -> tuple[str, str, str, list[str], str]:
    """(start command, label, framework, servers the app does not list itself, a step at the end of the build), read from the app's own files."""
    if tree.has("manage.py") or has_dep("django"):
        manage = tree.read("manage.py") or ""
        m = re.search(r"DJANGO_SETTINGS_MODULE['\"]\s*,\s*['\"]([\w.]+)\.settings", manage)
        pkg_ = m.group(1) if m else next((p.rsplit("/", 1)[0].replace("/", ".") for p in sorted(tree.files())
                                           if p.endswith("/wsgi.py") and p.count("/") <= 2), None)
        if not pkg_:
            raise RecipeError("Django: could not find the project's wsgi module (manage.py names the settings)")
        ev.append(f"Django, {pkg_}.wsgi")
        settings, collect = tree.read(pkg_.replace(".", "/") + "/settings.py") or "", ""
        if "STATIC_ROOT" in settings:
            collect = ("RUN SECRET_KEY=collectstatic-only DJANGO_SECRET_KEY=collectstatic-only "
                       "python manage.py collectstatic --noinput || echo 'collectstatic did not run: static files "
                       "come from the app itself (set STATIC_ROOT and what settings need at build time)'\n")
            ev.append("STATIC_ROOT: collectstatic at build")
        return (f"gunicorn {pkg_}.wsgi:application --bind 0.0.0.0:$PORT --workers ${{WEB_CONCURRENCY:-2}} --access-logfile -",
                "Django (gunicorn)", "django", [] if has_dep("gunicorn") else ["gunicorn"], collect)
    if has_dep("fastapi"):
        app = _py_app(tree, "FastAPI")
        if not app:
            raise RecipeError("FastAPI: no `app = FastAPI(...)` found; set start in [autodeploy.recipe]")
        ev.append(f"FastAPI app {app[0]}:{app[1]}")
        return (f"uvicorn {'--factory ' if app[2] else ''}{app[0]}:{app[1]} --host 0.0.0.0 --port $PORT --proxy-headers --forwarded-allow-ips '*'", "FastAPI (uvicorn)", "fastapi",
                [] if has_dep("uvicorn") or "fastapi[standard]" in dep_text else ["uvicorn"], "")
    if has_dep("flask"):
        app = _py_app(tree, "Flask")
        if not app:
            raise RecipeError("Flask: no `app = Flask(...)` found; set start in [autodeploy.recipe]")
        ev.append(f"Flask app {app[0]}:{app[1]}")
        name = _shell_word(f"{app[0]}:{app[1]}()") if app[2] else f"{app[0]}:{app[1]}"
        return (f"gunicorn {name} --bind 0.0.0.0:$PORT --workers ${{WEB_CONCURRENCY:-2}} --access-logfile -", "Flask (gunicorn)", "flask",
                [] if has_dep("gunicorn") else ["gunicorn"], "")
    if has_dep("streamlit"):                     # its pages are run by its own program: `python app.py` ends at once
        page = next((p for p in ("streamlit_app.py", "app.py", "main.py", "Home.py", *sorted(p for p in tree.files() if p.endswith(".py") and p.count("/") <= 1))
                     if re.search(r"^[ \t]*(?:import|from) streamlit\b", tree.read(p) or "", re.M)), None)
        if not page:
            raise RecipeError("Streamlit: no file that imports it found; set start in [autodeploy.recipe], for example \"streamlit run app.py\"")
        ev.append(f"Streamlit page {page}")
        return f"streamlit run {_shell_word(page)}", "Streamlit", "streamlit", [], ""
    entry = next((f for f in ("main.py", "app.py", "server.py") if tree.has(f)), None)
    if not entry:
        raise NothingStartsIt("a Python project, but nothing says how to start it: add a Procfile with a web: line, "
                              "or set start in [autodeploy.recipe]")
    ev.append(entry)
    warn.append(f"started with `python {entry}`: it must listen on 0.0.0.0 and the port in $PORT")
    return f"python {entry}", "Python", "python", [], ""


# What these servers go by where a command names no address and port. Without it they answer nobody but the container itself, or on their own port.
PY_ENV = (("streamlit", "STREAMLIT_SERVER_ADDRESS=0.0.0.0 STREAMLIT_SERVER_PORT={port} STREAMLIT_SERVER_HEADLESS=true STREAMLIT_BROWSER_GATHER_USAGE_STATS=false"),
          ("gradio", "GRADIO_SERVER_NAME=0.0.0.0 GRADIO_SERVER_PORT={port}"), ("flask", "FLASK_RUN_HOST=0.0.0.0 FLASK_RUN_PORT={port}"),
          ("uvicorn", "UVICORN_HOST=0.0.0.0 UVICORN_PORT={port}"), ("fastapi", "UVICORN_HOST=0.0.0.0 UVICORN_PORT={port}"))


def _required(tree: Tree, path: str = "requirements.txt", seen: tuple[str, ...] = ()) -> str:
    """The text of a requirements file with those that it takes in (`-r requirements/prod.txt`)."""
    text, here = tree.read(path) or "", path.rpartition("/")[0]
    if path in seen or len(seen) > 8:
        return ""
    for name in re.findall(r"^[ \t]*(?:-r|--requirement)[ =\t]+(\S+)", text, re.M):
        inner = posixpath.normpath(posixpath.join(here, name))
        text += "\n" + _required(tree, inner, (*seen, path))
    return text


def _py_pins(lock: str, dep_text: str) -> dict[str, str]:
    """The packages that the project names, each with the version it is fixed to, "" where it is not: from its lockfile (uv.lock, poetry.lock), if any."""
    locked = re.findall(r'^\[\[package\]\]\nname = "([^"\n]+)"\nversion = "([^"\n]+)"', lock, re.M)
    if locked:
        return {pywheels.name_of(name): version for name, version in locked}
    named = re.findall(r"^[ \t]*([a-z0-9][a-z0-9._-]*)[ \t]*(\[[^\]\n]*\])?[ \t]*(?:===?[ \t]*([0-9][\w.]*))?", dep_text, re.M)
    out = {pywheels.name_of(name): version for name, _, version in named}
    out.update({f"psycopg-{x}": version for name, extra, version in named if name == "psycopg" for x in re.findall(r"\w+", extra) if x in ("binary", "c")})
    return out


def _py_version(spec: str, pins: dict[str, str], ev: list[str], warn: list[str]) -> tuple[int, list[str]]:
    """(Python 3.x, the packages that have to be compiled for it). Where the project leaves a choice it is the one its pins are ready made for."""
    first, why = _major(spec, PYTHON, PYTHON_DEFAULT, python=True)
    if why:
        warn.append(f"Python {why}")
    minor = pywheels.fitting(pins, {_major(spec, PYTHON, d, python=True)[0] for d in PYTHON}, first)
    older = pywheels.missing(pins, first)
    ev.append(f"Python 3.{minor}" + (f" ({older[0]} is not ready made for 3.{first})" if minor != first else ""))
    missing = pywheels.missing(pins, minor)
    if missing:
        warn.append(f"{', '.join(missing[:3])}{' and more' if len(missing) > 3 else ''}: not ready made for Python 3.{minor}, so compiled in the build. "
                    "Where that fails, take a newer version of the package or name an older Python in .python-version")
    return minor, missing + sorted(pywheels.COMPILED & set(pins))


NATIVE = "/opt/venv/lib/native"
# A lockfile often has the SSH address of a public repository, and a build has no key: the same repository without one.
GIT_BY_HTTPS = ("RUN for h in github.com gitlab.com bitbucket.org; do for a in \"ssh://git@$h/\" \"git@$h:\"; do "
                "git config --system --add \"url.https://$h/.insteadOf\" \"$a\"; done; done\n")


def bring_libraries(packages: str, into: str) -> str:
    """The step that takes along what a package compiled here links to and the small image that runs it does not have (the stage `slim`): libpq for
    psycopg2 and pg-native, libmariadb for mysqlclient."""
    return (f"RUN --mount=type=bind,from=slim,target=/slim mkdir -p {into} && find {packages} -type f \\( -name '*.so*' -o -name '*.node' \\) -exec ldd {{}} + 2>/dev/null "
            f"| awk '$3 ~ \"^/\" && index($3, \"{packages}/\") != 1 {{print $3}}' | sort -u | while read -r f; do "
            f"[ -e \"/slim$f\" ] || cp -L \"$f\" {into}/; done\n")


def _python(tree: Tree, ov: dict, start: str, said: str) -> dict:
    ev, warn = [], []
    pyproject = _toml(tree, "pyproject.toml") if tree.has("pyproject.toml") else {}
    req = tree.read("requirements.txt") or ""
    project = pyproject.get("project") or {}
    poetry = ((pyproject.get("tool") or {}).get("poetry") or {})
    dep_text = (_required(tree) + "\n" + "\n".join(str(d) for d in project.get("dependencies") or []) + "\n" +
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
    lock = next((tree.read(f, nodeapp.LOCK_READ) or "" for f in ("uv.lock", "poetry.lock") if tree.has(f)), "")
    pins = _py_pins(lock, dep_text)
    minor, compiled = _py_version(spec, pins, ev, warn)
    base, port = IMAGES[f"python:3.{minor}"], int(ov.get("port") or 8000)
    tools = bool(ov.get("compiler") or compiled or re.search(r'^source = \{ git = |^type = "git"' if lock else r"\bgit\+", lock or dep_text, re.M))
    if tools:
        ev.append("a compiler and git for the build" + (f": {', '.join(p.split()[0] for p in compiled[:3])}" if compiled else ""))
    env = ("ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1 "
           "PIP_ROOT_USER_ACTION=ignore VIRTUAL_ENV=/opt/venv PATH=/opt/venv/bin:$PATH\n")
    install, pip = _py_install(tree, project, req, bool(start), ev)
    if start:
        ev.append(said)
        start = startcmd.spelled_out(start, {}, ())             # `poetry run` and `uv run`: the environment is the image's own
        label, framework, collect = "Python", "python", ""
        extra = [s for s in ("gunicorn", "uvicorn") if any(c.program == s for c in startcmd.commands(start) or []) and not has_dep(s)
                 and not (s == "uvicorn" and "fastapi[standard]" in dep_text)]
    else:
        start, label, framework, extra, collect = _py_start(tree, has_dep, dep_text, ev, warn)
    stages, install = _with_assets(tree, install, ev, warn)
    extra_step = f"RUN {pip} {' '.join(f'{s}=={PINS[s]}' for s in extra)}\n" if extra else ""
    served = sorted({text.format(port=port) for name, text in PY_ENV if has_dep(name)})
    database = dbmigrate.found(tree, names=pins, start=start)
    server = re.search(r"\b(?:gunicorn|uvicorn|hypercorn|waitress-serve)\b([^&|;]*)", start)
    app = server and re.search(r"\s'?([\w.]+:[\w.]+(?:\(\))?)", server[1])
    if app and any(d["tool"] == "Flask-Migrate" for d in database) and not tree.has(".flaskenv"):
        served.append(f'FLASK_APP="{app[1]}"')                  # `flask db upgrade` looks for the app by itself in app.py and wsgi.py only
    if tools:
        stages += f"FROM {base} AS slim\n\n"
        served.append(f"LD_LIBRARY_PATH={NATIVE}")
    df = (f"{stages}FROM {IMAGES[f'python:3.{minor} full'] if tools else base} AS build\nWORKDIR /app\n{env}{GIT_BY_HTTPS if tools else ''}"
          f"{install}{extra_step}{collect}"
          f"{bring_libraries('/opt/venv', NATIVE) if tools else ''}\n"
          f"FROM {base} AS runtime\nWORKDIR /app\n{env}ENV PORT={port} HOST=0.0.0.0 HOME=/tmp{''.join(' ' + s for s in served)}\n"
          "COPY --from=build /opt/venv /opt/venv\nCOPY --from=build /app ./\n"
          f"USER {UID}\nEXPOSE {port}\n{_shell_cmd(start)}\n")
    return {"stack": "python", "framework": framework, "label": label, "port": port, "health_path": "/",
            "dockerfile": df, "probe": "python", "evidence": ev, "warnings": warn, "database": database}


def _with_assets(tree: Tree, steps: str, ev: list[str], warn: list[str]) -> tuple[str, str]:
    """(stages that build the pages' styles and scripts with package.json, the steps with the repository as those stages leave it)"""
    made = nodeapp.assets(sys.modules[__name__], tree)
    if not made:
        return "", steps
    ev += made[1]
    warn += made[2]
    return made[0], steps.replace("COPY . .\n", "COPY --from=assets /app ./\n", 1)


# ------------------------------------------------------------------------------------------------- go
def _beside_binary(sources: str) -> str:
    """The step that sets aside what a program finds in the folder it is started in: templates, pages, migrations, its settings. Up to 0.26 the
    image had the binary alone, and a program that reads its templates at its start ended there (R14-352)."""
    return ("RUN mkdir /out-files && tar -cf - --exclude=.git --exclude=node_modules --exclude=./vendor --exclude=./target "
            f"--exclude='*.{sources}' . | tar -xf - -C /out-files\n")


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
        raise RecipeError("Go: the recipe builds one binary; name its package with main in [autodeploy.recipe] (for example ./cmd/server) "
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
            raise NothingStartsIt("Go: no package main found (a .go file that starts with `package main`); set main in "
                                  "[autodeploy.recipe], for example main = \"./cmd/server\"")
        else:
            name = (re.search(r"^module\s+(\S+)", mod, re.M) or [None, ""])[1].rsplit("/", 1)[-1]
            pick = [d for d in mains if d.endswith("/" + name) or d.endswith("/server") or d.endswith("/api")]
            if len(pick) == 1:
                main = "./" + pick[0]
            else:
                raise RecipeError("Go: more than one main package (" + ", ".join(mains[:5]) + "): set main in "
                                  "[autodeploy.recipe], for example main = \"./cmd/server\"")
    if not re.fullmatch(r"\.(/[A-Za-z0-9._-]+)*", main):
        raise RecipeError(f"Go: main must be a package path such as ./cmd/server, got {main!r}")
    ev.append(f"main package {main}")
    cgo = "github.com/mattn/go-sqlite3" in mod
    port = int(ov.get("port") or 8080)
    runtime = IMAGES["cc"] if cgo else IMAGES["static"]
    if cgo:
        warn.append("uses cgo (go-sqlite3): built with CGO_ENABLED=1 on a glibc runtime")
    stages, source = _with_assets(tree, "COPY . .\n", ev, warn)
    df = (f"{stages}FROM {IMAGES[f'golang:1.{minor}']} AS build\nWORKDIR /src\nENV GOTOOLCHAIN=local GOFLAGS=-mod=readonly\n"
          + _copy(["go.mod"] + (["go.sum"] if tree.has("go.sum") else [])) + "\n"
          f"RUN --mount=type=cache,target=/go/pkg/mod,sharing=locked go mod download\n{source}"
          f"RUN --mount=type=cache,target=/go/pkg/mod,sharing=locked --mount=type=cache,target=/root/.cache/go-build,sharing=locked "
          f"CGO_ENABLED={1 if cgo else 0} go build -trimpath -ldflags='-s -w' -o /out/app {main}\n"
          f"{_beside_binary('go')}COPY --from={RECIPE} healthcheck.go /hc/main.go\n"
          "RUN cd /hc && go mod init healthcheck >/dev/null 2>&1 && GOFLAGS= CGO_ENABLED=0 "
          "go build -trimpath -ldflags='-s -w' -o /out/healthcheck .\n\n"
          f"FROM {runtime} AS runtime\nWORKDIR /srv\nCOPY --from=build /out-files ./\nCOPY --from=build /out/app /app\n"
          f"COPY --from=build /out/healthcheck /bin/healthcheck\nENV PORT={port}\n"
          f"USER {UID}\nEXPOSE {port}\nENTRYPOINT [\"/app\"]\n")
    return {"stack": "go", "framework": "go", "label": "Go", "port": port, "health_path": "/", "dockerfile": df,
            "probe": "binary", "hc_source": ("healthcheck.go", HC_GO),
            "evidence": ev, "warnings": warn + ["the binary must listen on 0.0.0.0 and the port in $PORT"]}


# ----------------------------------------------------------------------------------------------- rust
def _rust(tree: Tree, ov: dict) -> dict:
    cargo = _toml(tree, "Cargo.toml")
    if "workspace" in cargo and "package" not in cargo:
        raise RecipeError("a Cargo workspace: set context under [autodeploy] to the crate that serves")
    bins = [b.get("name") for b in cargo.get("bin") or [] if isinstance(b, dict) and b.get("name")]
    name = ov.get("main") or (bins[0] if len(bins) == 1 else (cargo.get("package") or {}).get("name"))
    if not name or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", str(name)):
        raise RecipeError("Rust: could not tell which binary to run: set main in [autodeploy.recipe] to its name")
    ev = ["Cargo.toml", f"binary {name}"] + (["Cargo.lock"] if tree.has("Cargo.lock") else [])
    warn = [] if tree.has("Cargo.lock") else ["no Cargo.lock: dependencies resolve fresh on every build"]
    port = int(ov.get("port") or 8080)
    locked = " --locked" if tree.has("Cargo.lock") else ""
    stages, source = _with_assets(tree, "COPY . .\n", ev, warn)
    df = (f"{stages}FROM {IMAGES['rust:1']} AS build\nWORKDIR /src\n{source}"
          "RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked --mount=type=cache,target=/src/target,sharing=locked "
          f"cargo build --release{locked} --bin {name} && cp target/release/{name} /out-app\n"
          f"{_beside_binary('rs')}COPY --from={RECIPE} healthcheck.rs /hc.rs\nRUN rustc -C opt-level=2 -o /out-hc /hc.rs\n\n"
          f"FROM {IMAGES['cc']} AS runtime\nWORKDIR /srv\nCOPY --from=build /out-files ./\nCOPY --from=build /out-app /app\n"
          f"COPY --from=build /out-hc /bin/healthcheck\nENV PORT={port}\n"
          f"USER {UID}\nEXPOSE {port}\nENTRYPOINT [\"/app\"]\n")
    return {"stack": "rust", "framework": "rust", "label": "Rust", "port": port, "health_path": "/", "dockerfile": df,
            "probe": "binary", "hc_source": ("healthcheck.rs", HC_RS), "evidence": ev,
            "warnings": warn + ["the binary must listen on 0.0.0.0 and the port in $PORT"]}


# -------------------------------------------------------------------------------------------- static
def _static(tree: Tree, ov: dict) -> dict:
    root = ov.get("output") or next((p.rpartition("/")[0] or "." for p in repokind.PAGES if tree.has(p)), None)
    if not root:
        raise RecipeError("no index.html")
    src = "" if root == "." else root.strip("/")
    page, warn = f"{src}/index.html" if src else "index.html", []
    why, programs = repokind.unfinished(tree, page), repokind.programs_in(tree, src)
    if why and why.startswith("it begins"):
        raise RecipeError(f"{page} is what a page is made from, not the page: {why}, and a site generator has to finish it. Add a Dockerfile that runs "
                          "it, or commit the finished pages and set output in [autodeploy.recipe] to their folder")
    if why:
        warn.append(f"{page} looks like a template: {why}. It is served as it is")
    if programs:
        warn.append(f"nothing runs {', '.join(programs[:3])}{' and more' if len(programs) > 3 else ''} here: this is a site of files. "
                    "Such an address answers 404, so that nobody reads the source")
    port = int(ov.get("port") or 8080)
    df = (f"FROM {IMAGES['caddy']} AS runtime\nCOPY --from={RECIPE} Caddyfile /etc/caddy/Caddyfile\n"
          f"COPY {(src + '/') if src else '.'} /srv/\n"
          f"ENV XDG_CONFIG_HOME=/tmp XDG_DATA_HOME=/tmp PORT={port}\nUSER {UID}\nEXPOSE {port}\n"
          'CMD ["caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]\n')
    return {"stack": "static", "framework": "static", "label": "Static site (served by Caddy)", "port": port,
            "health_path": "/", "dockerfile": df, "caddy": caddyfile(port, False), "probe": "caddy",
            "evidence": [page], "warnings": warn}


# ----------------------------------------------------------------------------------------------- plan
OVERRIDES = {"start", "build_command", "output", "port", "main", "compiler"}


def check_overrides(ov: dict) -> dict:
    """The recipe keys of an [autodeploy] table, checked (builder.validate calls this)."""
    out = {}
    for k, v in (ov or {}).items():
        if k not in OVERRIDES:
            continue
        if k == "port":
            if not isinstance(v, int) or isinstance(v, bool) or not 1024 <= v <= 65535:
                raise RecipeError("port must be a number from 1024 to 65535")
        elif k == "compiler":
            if not isinstance(v, bool):
                raise RecipeError("compiler must be true or false")
        elif not isinstance(v, str) or not v.strip() or len(v) > 500 or any(c in v for c in "\n\r\0"):
            raise RecipeError(f"{k} must be one line of text")
        elif k in ("output", "main") and (".." in v.split("/") or v.startswith("/") or not NAME_RE.match(v)):
            raise RecipeError(f"{k} must be a path inside the repository")
        out[k] = v.strip() if isinstance(v, str) else v
    return out


def plan(tree: Tree, context: str = ".", overrides: dict | None = None, runs=()) -> dict:
    """Which recipe fits, and the files it writes. Raises RecipeError with what to add when none fits. `runs`: what else the image is started with
    (a release command, jobs, workers), each as it stands in the app's files: the image keeps what they need."""
    ov = check_overrides(overrides or {})
    t = tree.sub(context)
    if not t.files():
        raise RecipeError(f"the folder {context!r} is empty in this commit")
    p = _recipe(t, ov, runs)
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


ALSO_IN_PROCFILE = "the Procfile also names "


def _recipe(t: Tree, ov: dict, runs=()) -> dict:
    """The recipe of one folder. What it is started with decides first, then what its files say of it (repokind.py)."""
    procs = _procfile(t)
    start, said = (ov["start"], "start from [autodeploy.recipe]") if ov.get("start") else (procs.get("web", ""), "Procfile: web")
    speaks = startcmd.language(start) if start else None
    if speaks and speaks != "python":
        raise RecipeError(f"the start command ({start[:80]}) runs {speaks}, and no recipe builds that: add a Dockerfile")
    kind, marks = repokind.other(t), [lang for lang, files in repokind.LANGUAGES if any(t.has(f) for f in files)]
    p, node = None, nodeapp.App(sys.modules[__name__], t, ov, start, said, runs) if t.has("package.json") and not speaks else None
    if node:
        why = repokind.node_app(t, node.pkg, _json(t, "angular.json") if t.has("angular.json") else {}, start) if kind or marks else "package.json"
        p = node.plan() if why else None
        if p and (kind or marks):
            p["warnings"].append(_beside(why, kind, marks))
    if p is None:
        page = t.has("index.html") and not (node and "vite" in node.deps)         # Vite's index.html is a source, and its pages go to the app beside it
        p = _by_language(t, ov, start, said, kind, ["python"] if speaks else marks, page)
    if p is None and node:
        p = node.pages(next((f for f in repokind.PAGES if t.has(f)), None))
        if p is None and not (any(t.has(f) for f in repokind.PAGES) or ov.get("output")):
            raise RecipeError(node.nothing() + _elsewhere(t))
    p = p or _files(t, ov)
    others = [f"{k} ({v[:60]})" for k, v in procs.items() if k != "web"]
    if others:
        p["warnings"].append(f"{ALSO_IN_PROCFILE}{', '.join(others[:3])}: nothing here runs that. What prepares a release goes into command under "
                             "[release] in paas.toml; a worker is a service of its own in compose.yaml")
    return p


def _by_language(t: Tree, ov: dict, start: str, said: str, kind: tuple[str, str] | None, marks: list[str], page: bool) -> dict | None:
    """The recipe of the first of these languages, or None where the folder is a site and only has some of its files."""
    try:
        if "python" in marks:
            return _python(t, ov, start, said)
        if "go" in marks:                            # a Hugo site has a go.mod for its themes
            return _go(t, ov)
        if "rust" in marks:
            return _rust(t, ov)
    except NothingStartsIt as e:
        if not kind and not page:
            raise RecipeError(str(e) + _elsewhere(t))
    if kind and not (page or (kind[0].endswith("site") and (ov.get("output") or any(t.has(f) for f in repokind.PAGES)))):
        raise RecipeError(repokind.refusal(kind))
    if kind and kind[1] in ("artisan", "bin/rails", "config/application.rb", "mix.exs"):
        raise RecipeError(repokind.refusal(kind))
    return None


def _files(t: Tree, ov: dict) -> dict:
    """A folder of finished pages, or what to add where there is none."""
    if any(t.has(f) for f in repokind.PAGES) or ov.get("output"):
        p, kind = _static(t, ov), repokind.other(t)
        if kind:
            p["warnings"].append(f"the folder is also {kind[0]} ({kind[1]}), and nothing here builds or runs that: its files are served as they lie there")
        return p
    found = sorted(f for f in t.files() if "/" not in f)[:8]
    raise RecipeError("no recipe fits: there is no Dockerfile, package.json, pyproject.toml, requirements.txt, "
                      "go.mod, Cargo.toml or index.html" + (f" (top level: {', '.join(found)})" if found else "") + _elsewhere(t))


def _elsewhere(t: Tree) -> str:
    """Where a repository of several apps keeps them."""
    below = repokind.folders(t)
    return f". There is something to build in {', '.join(below[:5])}: set context under [autodeploy] to the one to serve" if below else ""


def _beside(why: str, kind: tuple[str, str] | None, marks: list[str]) -> str:
    """What is said where package.json was taken in a folder that has the marks of another language too."""
    what = f"{kind[0]} ({kind[1]})" if kind else {"python": "Python", "go": "Go", "rust": "Rust"}[marks[0]] + " code"
    told = f"the folder also has {what}, and this recipe neither installs nor runs any of it: it goes by package.json ({why})"
    return told + ("" if kind or marks[0] != "python" else ". To run the Python program instead, set start in [autodeploy.recipe] (gunicorn, uvicorn or python ...)")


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
