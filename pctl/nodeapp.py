"""The recipe of a Node.js project (recipes.py): its package manager and that one's version, what its install needs, and what comes out: a server
or a folder of finished files. Reads package.json, the lockfile and the configuration beside them; runs nothing.

Where the image's node_modules come from. A plain project installs twice, side by side: everything for the build, and what the app runs with for the
image. A project whose own install does more (`postinstall: prisma generate`, `prepare: husky`, workspaces) installs once, with the repository
there, and its package manager takes the development packages away after the build: what the build wrote into node_modules stays. Up to 0.26
there was only the first way: the install of such a project failed, or its app ended at its start for want of the generated code (R14-348)."""
from __future__ import annotations

import posixpath
import re

import buildwhy
import dbmigrate
import repokind
import startcmd

LOCKS = (("pnpm-lock.yaml", "pnpm"), ("bun.lock", "bun"), ("bun.lockb", "bun"), ("yarn.lock", "yarn"),
         ("package-lock.json", "npm"), ("npm-shrinkwrap.json", "npm"))
LOCK_READ = 32 << 20
LIBRARIES = "/app/node_modules/.native"          # of packages that were compiled in the build (recipes.bring_libraries)
# What `install` runs of the project itself, beside the scripts of its packages.
OWN_SCRIPTS = ("preinstall", "install", "postinstall", "prepublish", "preprepare", "prepare", "postprepare")
# ... and which of it needs nothing but package.json and the patches, which are there before the rest of the repository.
NEEDS_NO_FILE = re.compile(r"(?:npx )?(?:husky(?: install)?|patch-package|only-allow [a-z]+)(?: \|\| (?:true|exit 0|:))?")
GENERATED = ("@prisma/client", "@zenstackhq/runtime")          # their code is written into node_modules by the build
# Yarn 1 takes the development packages out by installing anew, and puts back each file of a package that was changed since: a patch, for one.
CHANGES_NO_PACKAGE = {"husky", "only-allow", "lefthook", "simple-git-hooks", "is-ci", "prisma", "zenstack", "tsc", "true", "exit", ":"}
ENV = "ENV COREPACK_ENABLE_DOWNLOAD_PROMPT=0 NEXT_TELEMETRY_DISABLED=1 ASTRO_TELEMETRY_DISABLED=1 NUXT_TELEMETRY_DISABLED=1 CI=1"
ONE_PAGE = ("react", "react-dom", "vue", "preact", "svelte", "solid-js", "ember-source")
IN_A_BROWSER = re.compile(r"\b(?:document|window)\s*[.\[]")
SERVER_FILES = ("server.js", "index.js", "app.js", "src/index.js", "server.mjs", "index.mjs")
OUTPUT = "set output in [autodeploy.recipe] to the folder that it writes"
# What a file takes in before its own first line, a package or another file: import and require at the beginning of a line.
TAKES_IN = re.compile(r"^(?:(?:im|ex)port\s(?!type\b)(?:[^'\"\n]{1,200}\sfrom\b)?|\}\s*from\b|(?:(?:const|let|var)\s[^=\n]{1,200}=\s*)?(?:require|await import)\()"
                      r"\s*['\"]([@.\w][\w@./-]{0,200})['\"]", re.M)
RUN_A_FILE = {"node", "bun", "tsx", "ts-node", "ts-node-esm", "ts-node-dev"}
SETTINGS_OF = {"prisma": ("prisma.config", ".config/prisma"), "drizzle-kit": ("drizzle.config",), "knex": ("knexfile",), "sequelize": (".sequelizerc",)}
PRISMA_CONFIG = re.compile(r"(?:[\w.@-]{1,60}/){0,3}(?:prisma\.config|\.config/prisma)\.[cm]?[jt]s")


def manager(tree, pkg: dict) -> tuple[str, str | None, str | None]:
    """(package manager, its version from packageManager, the lockfile)"""
    m = re.match(r"^(npm|pnpm|yarn|bun)@(\d+\.\d+\.\d+[\w.+-]*)", str(pkg.get("packageManager") or ""))
    lock = next(((f, n) for f, n in LOCKS if tree.has(f)), None)
    if m:
        return m.group(1), m.group(2), lock[0] if lock and lock[1] == m.group(1) else None
    if lock:
        return lock[1], None, lock[0]
    return "bun" if startcmd.managers(repokind.table(pkg.get("scripts")).get("start", "")) & {"bun", "bunx"} else "npm", None, None


def pnpm_for(tree, pkg: dict, pins: dict) -> tuple[str, bool]:
    """(the pnpm for a project that names none, may the packages it installs run their scripts). Each pnpm reads the lockfiles of its own time only,
    and from version 10 on it runs no script of a package that nobody allowed: a project that says nothing about that was made with one that did."""
    text = tree.read("pnpm-lock.yaml", LOCK_READ) or ""
    m = re.match(r"(?:---\s+)?lockfileVersion:\s*'?(\d+)", text)
    line = int(m.group(1)) if m else 9
    if line < 9:
        return pins["pnpm-lock 5" if line < 6 else "pnpm-lock 6"], False
    space = tree.read("pnpm-workspace.yaml") or ""
    if "\n---" in text or re.search(r"^allowBuilds\s*:", space, re.M):
        return pins["pnpm-lock 9, newest"], not re.search(r"^(allowBuilds|onlyBuiltDependencies|dangerouslyAllowAllBuilds)\s*:", space, re.M)
    own = pkg.get("pnpm") if isinstance(pkg.get("pnpm"), dict) else {}
    keys = ("onlyBuiltDependencies", "neverBuiltDependencies", "ignoredBuiltDependencies", "onlyBuiltDependenciesFile", "dangerouslyAllowAllBuilds")
    return pins["pnpm-lock 9"], not any(k in own or re.search(rf"^{k}\s*:", space, re.M) for k in keys)


def _installs(text: str) -> bool:
    """Does one of these commands install packages: `npm --prefix client ci`, `yarn` alone?"""
    for command in re.split(r"[&|;]+", text):
        words = command.split()
        at = next((i for i, w in enumerate(words) if w in ("npm", "pnpm", "yarn", "bun")), None)
        if at is None:
            continue
        if {"install", "ci", "i"} & {*words[at + 1:]} or (words[at] == "yarn" and (len(words) == at + 1 or words[at + 1:-1] == ["--cwd"])):
            return True
    return False


class App:
    """One project, read once. `r` is the module recipes: its base images, its pins and its Caddy."""

    def __init__(self, r, tree, ov: dict, start: str = "", start_from: str = "", runs=()) -> None:
        self.r, self.tree, self.ov = r, tree, ov
        pkg = self.pkg = r._json(tree, "package.json")
        self.prod, self.scripts = repokind.table(pkg.get("dependencies")), repokind.table(pkg.get("scripts"))
        self.shipped = {**self.prod, **repokind.table(pkg.get("optionalDependencies"))}
        self.deps = {**self.prod, **repokind.table(pkg.get("devDependencies"))}
        self.ev, self.warn = ["package.json"], []
        self.pm, self.pm_version, self.lock = manager(tree, pkg)
        self.pnpm, self.scripts_run = pnpm_for(tree, pkg, r.PINS) if self.pm == "pnpm" and not self.pm_version else ("", False)
        # Yarn 2 and later keep no node_modules unless told to, and only what they start themselves finds its packages then
        self.linker = " YARN_NODE_LINKER=node-modules" if self.berry() and not re.search(r"^nodeLinker\s*:\s*['\"]?(?:node-modules|pnpm)\b", self.yarnrc(), re.M) else ""
        self.env = ENV + self.linker + self._asked_by_prisma() + "\n"
        self.node = self._version()
        self.base = r.IMAGES["bun:1"] if self.pm == "bun" else r.IMAGES[f"node:{self.node}"]
        self.tools = self._needs_tools()
        self.maker = r.IMAGES[f"node:{self.node} full"] if self.tools else self.base       # what installs and builds
        self.git = r.GIT_BY_HTTPS if self.tools else ""
        self.js = "bun" if self.pm == "bun" else "node"
        self.port = int(ov.get("port") or 3000)
        self.given = start
        self.reads: list[str] = []                   # packages that its server takes in by itself
        if start:
            self.ev.append(start_from)
        named = next((s for s in ("build", "heroku-postbuild") if s in self.scripts), None)
        self.build_script = ov.get("build_command") or (self.run(named) if named else None)
        self.moved = "" if ov.get("build_command") or not named else self._without_database(named)
        # what else the image is started with (a release command, a job, a worker), as it is called and as what that runs
        self.runs = [(line, startcmd.spelled_out(line, self.scripts, self.deps)) for line in map(startcmd.line_of, runs)]

    def _version(self) -> int:
        r, tree = self.r, self.tree
        if self.lock:
            self.ev.append(self.lock)
        else:
            self.warn.append(f"no lockfile: dependencies are resolved fresh on every build; commit the lockfile of {self.pm} so builds are repeatable")
        if self.pm in ("pnpm", "yarn") and self.pm_version:
            self.ev.append(f"packageManager {self.pm}@{self.pm_version}")
        elif self.pm == "yarn" and "\n__metadata:" in "\n" + (tree.read("yarn.lock", LOCK_READ) or "") and not re.search(r"^yarnPath\s*:", self.yarnrc(), re.M):
            say = "yarn.lock was written by Yarn 2 or later, and nothing says by which one: run `yarn set version stable` and commit what it changes"
            if not self.berry():                     # Yarn 1 refuses that file
                raise r.RecipeError(say)
            self.warn.append(f"{say}. Until then Yarn 1 installs whatever version of each package is newest")
        elif self.pnpm:
            self.ev.append(f"pnpm {self.pnpm} (package.json names none: the one for this lockfile)")
        engines = repokind.table(self.pkg.get("engines")).get("node", "")
        spec, vfile = engines, next((f for f in (".nvmrc", ".node-version") if tree.has(f)), None)
        if not spec and vfile:
            spec = (tree.read(vfile) or "").strip().lstrip("v")
            spec = "" if spec in ("lts/*", "lts", "node", "latest") else spec
        major, why = r._major(spec, r.NODE, r.NODE_DEFAULT)
        if why:
            self.warn.append(f"Node {why}")
        self.ev.append(f"Node {major}" + (f" ({'engines.node' if engines else vfile})" if spec else " (no version named: the default)"))
        return major

    def _asked_by_prisma(self) -> str:
        """`prisma generate` writes code and reads no database, and yet it ends at env("DATABASE_URL") in prisma.config.ts where that is not set. A
        build is given none of the app's secrets: what the file asks for has a value there that leads nowhere (R14-356)."""
        asks = {name: f for f in self.tree.files() if PRISMA_CONFIG.fullmatch(f) for name in re.findall(r"\benv\(\s*['\"]([A-Z][A-Z0-9_]{1,60})['\"]\s*\)", self.tree.read(f) or "")}
        if not asks:
            return ""
        self.ev.append(f"{next(iter(asks.values()))}: the build has a stand-in for {', '.join(sorted(asks))}")
        return "".join(f" {name}={buildwhy.stand_in(name)}" for name in sorted(asks))

    def _without_database(self, named: str) -> str:
        """What the build script would do to a database, taken out of it: a build here has none to reach, and the script ended there (R14-356)."""
        lines = [startcmd.spelled_out(self.scripts[s], self.scripts, self.deps, all_of_it=False) for s in (f"pre{named}", named, f"post{named}") if s in self.scripts]
        parts = [dbmigrate.without(line) for line in lines]
        moved = " && ".join(those for _, those in parts if those)
        if moved:
            self.build_script = " && ".join(rest for rest, _ in parts if rest) or None
            self.warn.append(f"the build script's `{moved[:120]}` is not run in the build, which has no database: its place is command under [release] in paas.toml")
        return moved

    def _needs_tools(self) -> bool:
        """Does the install ask for what the small image has not: git, for a package from Git, or a compiler, where the owner says so? npm fetches a
        package on GitHub, GitLab and Bitbucket as an archive, the others call git for it."""
        lock = (self.tree.read(self.lock, LOCK_READ) or "") if self.lock else " ".join(self.deps.values())
        from_git = re.search(r"\bgit\+(?:ssh|https?)://" + (r"(?:git@)?(?!github\.com/|gitlab\.com/|bitbucket\.org/|git@)" if self.pm == "npm" else "") + r"|\bgit://|\btype: git\b", lock)
        if not from_git and not self.ov.get("compiler"):
            return False
        if self.pm == "bun":
            self.warn.append("Bun's image has neither git nor a compiler: a package that needs one of them cannot be installed. Use npm, or add a Dockerfile")
            return False
        self.ev.append("a compiler and git for the build")
        return True

    # ---- installing

    def run(self, script: str) -> str:
        return f"{self.pm} run {script}"

    def own_scripts(self) -> list[str]:
        return [self.scripts[k].strip() for k in OWN_SCRIPTS if k in self.scripts]

    def workspaces(self) -> bool:
        return bool(self.pkg.get("workspaces")) or bool(re.search(r"^packages\s*:", self.tree.read("pnpm-workspace.yaml") or "", re.M))

    def whole(self) -> bool:
        """Does the install need the repository, and not package.json and the lockfile alone?"""
        local = any(v.startswith(("file:", "link:", "portal:", "./", "../")) for v in (*self.deps.values(), *self.shipped.values()))
        return self.workspaces() or local or any(not NEEDS_NO_FILE.fullmatch(s) for s in self.own_scripts())

    def files(self) -> list[str]:
        """What the install reads, where it reads package.json, the lockfile and the package manager's own settings only."""
        tree, out = self.tree, ["package.json"] + ([self.lock] if self.lock else [])
        out += [f for f in (".npmrc", ".yarnrc.yml", ".yarnrc", "pnpm-workspace.yaml", "bunfig.toml", ".pnpmfile.cjs") if tree.has(f)]
        if tree.has(".yarnrc.yml"):
            out += [p for p in tree.files() if p.startswith((".yarn/releases/", ".yarn/plugins/", ".yarn/patches/"))]
        return out + [p for p in tree.files() if p.startswith("patches/") and p.endswith(".patch")]    # patch-package and pnpm patches run at install time

    def yarnrc(self) -> str:
        return self.tree.read(".yarnrc.yml") or ""

    def berry(self) -> bool:
        return self.pm == "yarn" and (self.tree.has(".yarnrc.yml") or (self.pm_version or "1").split(".")[0] not in ("1", "0"))

    def corepack(self) -> str:
        if self.pm not in ("pnpm", "yarn"):
            return ""
        get = f"npm install -g corepack@{self.r.PINS['corepack']} --no-audit --no-fund >/dev/null && " if self.node >= 25 else ""
        return f"{get}corepack enable {self.pm} && " + (f"corepack prepare pnpm@{self.pnpm} --activate && " if self.pnpm else "")

    def _cached(self, cmd: str) -> str:
        cache = {"pnpm": "/root/.local/share/pnpm/store", "bun": "/root/.bun/install/cache", "npm": "/root/.npm"}.get(
            self.pm, "/root/.yarn/berry/cache" if self.berry() else "/usr/local/share/.cache/yarn")
        # sharing=locked: two stages installing at once (deps, prod-deps) must not share a cache mid-write
        return f"RUN --mount=type=cache,target={cache},sharing=locked {cmd}"

    def install(self, prod: bool = False) -> str:
        """The install step, frozen to the lockfile."""
        if self.pm == "pnpm":
            cmd = "pnpm install --frozen-lockfile" + (" --prod" if prod else "") + (" --config.dangerouslyAllowAllBuilds=true" if self.scripts_run else "")
        elif self.berry():
            cmd = "yarn install --immutable"
        elif self.pm == "yarn":
            cmd = "yarn install --frozen-lockfile --non-interactive" + (" --production" if prod else "")
        elif self.pm == "bun":
            cmd = "bun install" + (" --frozen-lockfile" if self.lock else "") + (" --production" if prod else "")
        else:
            cmd = ("npm ci" if self.lock else "npm install") + " --no-audit --no-fund" + (" --omit=dev" if prod else "")
        # an app whose dependencies are all dev-only still has the folder
        return self._cached(self.corepack() + cmd + (" && mkdir -p node_modules" if prod else ""))

    def prune(self) -> str | None:
        """The step that takes the development packages out of a finished tree, or None where the package manager has none that does it."""
        if self.berry() or self.pm == "bun" or (self.pm == "pnpm" and self.workspaces()):
            return None
        if self.pm == "yarn":
            own = [startcmd.commands(startcmd.spelled_out(s, self.scripts, self.deps, all_of_it=False)) for s in self.own_scripts()]
            if any(line is None or any(not c.tool or c.tool[0] not in CHANGES_NO_PACKAGE for c in line) for line in own):
                return None
        return self._cached({"npm": "npm prune --omit=dev --no-audit --no-fund", "pnpm": "pnpm prune --prod --ignore-scripts",
                             "yarn": "yarn install --production --frozen-lockfile --ignore-scripts --non-interactive --prefer-offline"}[self.pm])

    # ---- stages

    def building(self, deps: str = "deps", build: str = "build") -> str:
        """The stages up to the finished build."""
        text = startcmd.spelled_out(self.build_script or "", self.scripts, self.deps, all_of_it=False)
        # `cd client && npm install && npm run build`: with NODE_ENV=production that install would leave out what builds the client
        env = "npm_config_include=dev YARN_PRODUCTION=false " if _installs(text) else ""
        env = f"NODE_ENV=production {env}"
        if self.build_script and not re.fullmatch(r"(?:npm|pnpm|yarn|bun|npx|bunx)\b[^&|;]*", self.build_script):      # `tsc -p . && copyfiles`: for each of them, and found
            env = f"export {env}PATH=/app/node_modules/.bin:$PATH && "
        step = self.r._buildenv(env + self.build_script) + "\n" if self.build_script else ""
        whole = self.whole()
        copy = "COPY . ." if whole else self.r._copy(self.files())
        slim = f"FROM {self.base} AS slim\n\n" if self.tools and deps == "deps" else ""        # what bring_libraries compares with
        return (f"{slim}FROM {self.maker} AS {deps}\nWORKDIR /app\n{self.env}{self.git}{copy}\n{self.install()}\n\n"
                f"FROM {deps} AS {build}\n" + ("" if whole else "COPY . .\n") + step)

    def modules(self, line: str) -> tuple[str, str, str]:
        """(the stages that end with what the app runs with, the stage that has the app, the one that has its node_modules)."""
        need = [n for n in [*startcmd.needed(self.follow(line), self.deps), *self._read_by(line), *self.reads] if n not in self.shipped]
        bring = self.r.bring_libraries("/app/node_modules", LIBRARIES) if self.tools else ""
        if need:
            self.warn.append(f"the start command needs {', '.join(need[:3])} of the development dependencies, so the image keeps all of them: "
                             "under dependencies in package.json it would be smaller")
        for written, does in self.runs:
            more = [n for n in [*startcmd.needed(self.follow(does), self.deps), *self._read_by(does)] if n not in self.shipped and n not in need]
            if more:
                self.warn.append(f"`{written[:80]}` needs {', '.join(more[:3])} of the development dependencies, so the image keeps all of them: "
                                 "under dependencies in package.json it would be smaller")
                need += more
        if need or self.own_scripts() or self.whole() or any(g in self.deps for g in GENERATED):
            steps = ("" if need else (self.prune() or "")) + ("\n" if bring else "") + bring.rstrip("\n")
            return (f"FROM build AS app\n{steps.strip()}\n\n", "app", "app") if steps.strip() else ("", "build", "build")
        return ("FROM build AS app\nRUN rm -rf node_modules\n\n"                                       # the dev dependencies stay behind
                f"FROM {self.maker} AS prod-deps\nWORKDIR /app\n{self.env}{self.git}{self.r._copy(self.files())}\n{self.install(prod=True)}\n{bring}\n", "app", "prod-deps")

    def _file(self, name: str) -> str:
        """The file of the repository that node, or what runs TypeScript, takes for this name; "" when there is none."""
        path = posixpath.normpath(name)
        names = [path, *(path + end for end in (".ts", ".js", ".mjs", ".cjs", ".tsx", ".mts", "/index.ts", "/index.js", "/index.mjs"))]
        return next((p for p in names + ([path[:-2] + "ts"] if path.endswith("js") else []) if self.tree.has(p)), "")     # './client.js' in TypeScript is client.ts

    def _read_by(self, line: str) -> list[str]:
        """The packages that the files take in which `line` starts, and those which these take in: `require("ts-node/register")` in index.js, dotenv in
        prisma.config.ts for `prisma migrate deploy`."""
        names: list[str] = []
        for c in startcmd.commands(line) or []:
            tool = c.tool[0].rsplit("/", 1)[-1] if c.tool else ""
            names += [next((w for w in c.tool[1:] if not w.startswith("-") and self._file(w)), "")] if tool in RUN_A_FILE else SETTINGS_OF.get(tool, ())
        todo, seen, out = [self._file(n) for n in names if n], set(), []
        while todo and len(seen) < 60:
            path = todo.pop(0)
            if not path or path in seen:
                continue
            seen.add(path)
            for m in TAKES_IN.findall(self.tree.read(path) or ""):
                if m.startswith("."):
                    todo.append(self._file(posixpath.join(posixpath.dirname(path), m)))
                else:
                    out.append("/".join(m.split("/")[:2 if m.startswith("@") else 1]))
        return list(dict.fromkeys(n for n in out if n in self.deps))

    def runtime(self, copy: str, cmd: str, env: str = "") -> str:
        # HOME: npm, npx and others keep files there, and uid 10001 has no home of its own
        return (f"FROM {self.base} AS runtime\nWORKDIR /app\n"
                f"ENV NODE_ENV=production PORT={self.port} HOSTNAME=0.0.0.0 HOST=0.0.0.0 HOME=/tmp NEXT_TELEMETRY_DISABLED=1{env}\n"
                f"{copy}USER {self.r.UID}\nEXPOSE {self.port}\n{cmd}\n")

    def server(self, label: str, framework: str, stages: str, line: str = "") -> dict:
        return {"stack": "node", "probe": self.js, "framework": framework, "label": label, "port": self.port, "health_path": "/",
                "dockerfile": stages, "evidence": self.ev, "warnings": self.warn,
                "database": dbmigrate.found(self.tree, self.deps, self.scripts, build=startcmd.spelled_out(self.moved, self.scripts, self.deps), start=line)}

    def static(self, out: str, spa: bool, label: str, framework: str) -> dict:
        out = (self.ov.get("output") or out).strip("/")
        if not self.build_script:
            raise self.r.RecipeError(f"{label}: package.json has no build script to produce {out}/")
        port = int(self.ov.get("port") or 8080)
        found = (f"RUN [ -d {out} ] || {{ echo \"the build wrote no folder {out}/ (there is: $(ls -d */ | tr '\\n' ' ')): {OUTPUT}\" >&2; exit 1; }}\n")
        return {"stack": "static", "framework": framework, "label": f"{label} (static, served by Caddy)", "port": port, "health_path": "/",
                "dockerfile": self.building() + found + "\n" + self.r._static_runtime("build", f"/app/{out}/", port), "caddy": self.r.caddyfile(port, spa),
                "probe": "caddy", "evidence": self.ev, "warnings": self.warn}

    def whole_tree(self) -> bool:
        """Does one of `runs` want what a framework's finished output leaves out: the program of a package, or a file of the repository?"""
        return any(startcmd.needed(self.follow(does), self.deps) or any(self._file(w) for c in startcmd.commands(does) or [] for w in c.words) for _, does in self.runs)

    def with_modules(self, cmd: str, line: str, label: str, framework: str, env: str = "", then: str = "") -> dict:
        """Run from the built tree, without the development packages. `line` is what `cmd` runs, as a shell would be told; `then` ends the build."""
        stages, app, modules = self.modules(line)
        copy = f"COPY --from={app} /app ./\n" + (f"COPY --from={modules} /app/node_modules ./node_modules\n" if modules != app else "")
        env += " PATH=/app/node_modules/.bin:$PATH" + (f" LD_LIBRARY_PATH={LIBRARIES}" if self.tools else "")
        called = {m for text in (line, *(written for written, _ in self.runs)) for m in startcmd.managers(text)}
        if self.pm in called - self.there():                                  # the package manager itself is called: the image needs the one that installed
            copy += f"RUN {self.corepack()}" + ("true\n" if self.pnpm else "corepack install\n")
            env += " COREPACK_HOME=/opt/corepack COREPACK_ENABLE_DOWNLOAD_PROMPT=0" + self.linker
        return self.server(label, framework, self.building() + then + "\n" + stages + self.runtime(copy, cmd, env), line)

    def follow(self, line: str) -> str:
        """The line, and what it runs in other packages of the repository, as one text to be judged: is that for development, what does it need?"""
        for place, script in startcmd.in_a_package(line):
            for path in sorted(p for p in self.tree.files() if p.endswith("/package.json") and p.count("/") <= 4):
                pkg = self.r._json(self.tree, path)
                if place in (path.rpartition("/")[0], pkg.get("name")):
                    scripts = repokind.table(pkg.get("scripts"))
                    line += " ; " + startcmd.spelled_out(scripts.get(script, ""), scripts, self.deps)
                    self.deps.update({k: v for k, v in repokind.table(pkg.get("devDependencies")).items() if k not in self.deps})
                    self.shipped.update(repokind.table(pkg.get("dependencies")))
                    break
        return line.removesuffix(" ; ")

    def there(self) -> set[str]:
        """The package managers that the base image has."""
        return {"bun", "bunx"} if self.pm == "bun" else {"npm", "npx"} | ({"yarn"} if self.node < 25 and not self.berry() else set())

    def command(self, written: str) -> tuple[str, str]:
        """(CMD, what it runs) of a command that somebody wrote: word for word where the image has all that it names, else spelled out. What only
        builds has been done by then: its folder cannot be written to in a running app."""
        full = startcmd.spelled_out(written, self.scripts, self.deps, all_of_it=False)
        serve, build = startcmd.without_building(full, self.scripts.get("build"))
        if build:
            self.build_script = self.build_script or build
            written = full = serve
        if startcmd.managers(full) <= self.there() and all(n in self.shipped for n in startcmd.needed(full, self.deps)):
            return self.r._shell_cmd(written), written
        line = startcmd.spelled_out(written, self.scripts, self.deps)
        return self.r._shell_cmd(line), line

    def says_more(self, own: str) -> None:
        """The framework's own server is started here (`own`: how that looks). A start script that does something else is named, since nobody runs it."""
        line = startcmd.spelled_out(self.scripts.get("start", ""), self.scripts, self.deps)
        parts = startcmd.commands(line) or []
        if line and not startcmd.for_development(line) and not (len(parts) == 1 and re.match(own, " ".join(parts[0].words))):
            self.warn.append(f"package.json's start script is not used ({line[:120]}): the image starts the framework's own server. If the app needs that "
                             "script, set start in [autodeploy.recipe]; a database migration belongs in command under [release]")

    # ---- which kind it is

    def plan(self) -> dict | None:
        """The recipe, or None where nothing says how to start the project (`nothing` says that)."""
        if self.given:
            return self.with_modules(*self.command(self.given), "Node.js (start command given)", "node")
        return self.framework() or self.own_start() or self.site() or self.entry()

    def framework(self) -> dict | None:
        deps, ev = self.deps, self.ev
        if "next" in deps:
            return self.next()
        if "nuxt" in deps:
            return self.nuxt()
        if "@sveltejs/kit" in deps:
            return self.sveltekit()
        for serve, binary, label in (("@react-router/serve", "react-router-serve", "React Router"), ("@remix-run/serve", "remix-serve", "Remix")):
            if serve in deps:
                ev.append(serve)
                return self.with_modules(*self.command(self.scripts.get("start") or f"{binary} ./build/server/index.js"), f"{label} (server)", "remix")
        if "astro" in deps:
            ev.append(f"astro {deps['astro']}")
            if "@astrojs/node" in deps:
                ev.append("@astrojs/node")
                self.says_more(r"node \S*dist/server/entry\.mjs|astro preview")
                return self.with_modules(f'CMD ["{self.js}", "dist/server/entry.mjs"]', "node dist/server/entry.mjs", "Astro (Node adapter)", "astro")
            return self.static("dist", False, "Astro", "astro")
        if "@nestjs/core" in deps:
            return self.nest()
        if "@angular/core" in deps:
            ssr = next((v for k, v in self.scripts.items() if k.startswith("serve:ssr")), None) if "@angular/ssr" in deps else None
            if "@angular/ssr" not in deps or ssr:
                ev.append(f"@angular/core {deps['@angular/core']}")
            if ssr:
                return self.with_modules(*self.command(ssr), "Angular (server)", "angular")
            if "@angular/ssr" not in deps:
                angular = self.r._json(self.tree, "angular.json") if self.tree.has("angular.json") else {}
                return self.static(repokind.angular_folder(self.tree, angular), True, "Angular", "angular")
        if "react-scripts" in deps:
            ev.append("react-scripts")
            return self.static("build", True, "Create React App", "cra")
        return None

    def next(self) -> dict:
        ev = self.ev
        cfg = next((f for f in ("next.config.ts", "next.config.mjs", "next.config.js", "next.config.cjs") if self.tree.has(f)), None)
        text = (self.tree.read(cfg) if cfg else "") or ""
        ev.append(f"next {self.deps['next']}")
        if re.search(r"output\s*:\s*['\"]export['\"]", text):
            ev.append(f"{cfg}: output 'export'")
            return self.static("out", False, "Next.js", "nextjs")
        self.says_more(r"next start|node \S*\.next/standalone/server\.js")
        if re.search(r"output\s*:\s*['\"]standalone['\"]", text):
            ev.append(f"{cfg}: output 'standalone'")
            if self.whole_tree():                    # the server that the build wrote, with the repository and its packages around it
                return self.with_modules(f'CMD ["{self.js}", ".next/standalone/server.js"]', "node .next/standalone/server.js", "Next.js (standalone server)", "nextjs",
                                         then="RUN mkdir -p public && cp -r public .next/standalone/ && cp -r .next/static .next/standalone/.next/\n")
            return self.server("Next.js (standalone server)", "nextjs", self.building() + "RUN mkdir -p public\n\n" + self.runtime(
                "COPY --from=build /app/.next/standalone ./\nCOPY --from=build /app/.next/static ./.next/static\nCOPY --from=build /app/public ./public\n",
                f'CMD ["{self.js}", "server.js"]'))
        self.warn.append("Next.js without output: 'standalone' ships every production dependency; add "
                         "output: 'standalone' to next.config for an image a fraction of the size")
        old = re.match(r"\D*(\d+)", self.deps["next"])
        if cfg == "next.config.ts" and old and int(old.group(1)) < 16 and "typescript" in self.deps and "typescript" not in self.shipped:
            self.reads.append("typescript")                      # `next start` reads the settings again, and installs the compiler where it is missing
        return self.with_modules('CMD ["next", "start"]', "next start", "Next.js", "nextjs")

    def nuxt(self) -> dict:
        self.ev.append(f"nuxt {self.deps['nuxt']}")
        if re.search(r"\bnux[ti]\s+generate\b", self.scripts.get("build", "")):
            return self.static(".output/public", False, "Nuxt (generated)", "nuxt")
        self.says_more(r"nux[ti] (?:start|preview)|node \S*\.output/server/index\.mjs")
        if self.whole_tree():
            return self.with_modules(f'CMD ["{self.js}", ".output/server/index.mjs"]', "node .output/server/index.mjs", "Nuxt (Nitro server)", "nuxt",
                                     f" NITRO_PORT={self.port} NITRO_HOST=0.0.0.0")
        return self.server("Nuxt (Nitro server)", "nuxt", self.building() + "\n" + self.runtime(
            "COPY --from=build /app/.output ./.output\n", f'CMD ["{self.js}", ".output/server/index.mjs"]', f" NITRO_PORT={self.port} NITRO_HOST=0.0.0.0"))

    def sveltekit(self) -> dict:
        self.ev.append(f"@sveltejs/kit {self.deps['@sveltejs/kit']}")
        if "@sveltejs/adapter-node" in self.deps:
            self.ev.append("@sveltejs/adapter-node")
            self.says_more(r"node \S*build(?:/index\.js)?$|vite preview")
            if self.whole_tree():
                return self.with_modules(f'CMD ["{self.js}", "build"]', "node build", "SvelteKit (Node adapter)", "sveltekit")
            stages, _, modules = self.modules("node build")
            return self.server("SvelteKit (Node adapter)", "sveltekit", self.building() + "\n" + stages.removeprefix(
                "FROM build AS app\nRUN rm -rf node_modules\n\n") + self.runtime(
                f"COPY --from=build /app/build ./build\nCOPY --from=build /app/package.json ./\nCOPY --from={modules} /app/node_modules ./node_modules\n",
                f'CMD ["{self.js}", "build"]'))
        if "@sveltejs/adapter-static" in self.deps:
            self.ev.append("@sveltejs/adapter-static")
            return self.static("build", True, "SvelteKit", "sveltekit")
        raise self.r.RecipeError("SvelteKit needs an adapter that runs on a server: add @sveltejs/adapter-node (or @sveltejs/adapter-static for a "
                                 "static site) to svelte.config")

    def nest(self) -> dict:
        self.ev.append(f"@nestjs/core {self.deps['@nestjs/core']}")
        if not self.build_script:
            own = self.own_start()
            if own:
                return own
            raise self.r.RecipeError("NestJS: package.json has no build script")
        given = startcmd.spelled_out(self.scripts.get("start:prod", ""), self.scripts, self.deps)
        m = re.fullmatch(r"node (dist/[\w./-]*main)(?:\.js)?", given)                  # dist/src/main, where tsconfig takes in files beside src
        main = m.group(1) if m else "dist/main"
        if given and not m:
            self.warn.append(f"package.json's start:prod is not used ({given[:120]}): the image starts `node {main}`. If the app needs that script, set start in "
                             "[autodeploy.recipe]; a database migration belongs in command under [release]")
        return self.with_modules(f'CMD ["{self.js}", "{main}"]', f"node {main}", "NestJS", "nestjs")

    def own_start(self) -> dict | None:
        """package.json's start script, where it is what serves the visitors."""
        script = self.scripts.get("start", "")
        line = self.follow(startcmd.spelled_out(script, self.scripts, self.deps))
        if not line or startcmd.for_development(line) or (startcmd.served_folder(line) and not any(d in self.prod for d in repokind.SERVERS)):
            return None
        self.ev.append(f"scripts.start: {script[:60]}")
        cmd, line = self.command(script)
        before = startcmd.spelled_out(self.scripts.get("prestart", ""), self.scripts, self.deps)
        if before:
            _, build = startcmd.without_building(before + " && start", self.scripts.get("build"))
            if build == before:
                self.build_script = self.build_script or self.run("prestart")
            else:
                self.warn.append(f"package.json's prestart is not run ({before[:120]}): the image starts what start says")
        return self.with_modules(cmd, line, f"Node.js ({self.pm} start)", "node")

    def site(self) -> dict | None:
        """A folder of finished pages: Vite's, that of another tool, or the one that the start script hands out."""
        deps, scripts = self.deps, self.scripts
        if "vite" in deps:
            self.ev.append(f"vite {deps['vite']}")
            return self.static(repokind.vite_folder(self.tree), True, "Vite", "vite")
        tool = repokind.site_tool(self.tree, deps)
        if tool:
            package, name, _, spa, build = tool
            self.ev.append(f"{package} {deps[package]}")
            if not self.build_script:                # "docs:build": "vitepress build docs"
                word = re.escape(build.split()[0] if build else package)
                named = next((k for k, v in scripts.items() if re.search(rf"\b{word}\b", v) and re.search(r"build|generate|production", f"{k} {v}")), None)
                self.build_script = self.run(named) if named else build and ("bunx " if self.pm == "bun" else "npx ") + build
            return self.static(repokind.site_folder(self.tree, tool, scripts), spa, name, package.strip("@").split("/")[0])
        served = startcmd.served_folder(startcmd.spelled_out(scripts.get("start", ""), scripts, deps))
        if served and served[0] and self.build_script:
            self.ev.append(f"scripts.start: {scripts['start'][:60]}")
            return self.static(served[0], served[1], "Built site", "static")
        return None

    def entry(self) -> dict | None:
        """No start script: the folder that the settings name, or the file that package.json calls main, or one with a usual name."""
        page = self.tree.has("index.html")
        if self.ov.get("output") and self.build_script:
            self.ev.append("output from [autodeploy.recipe]")
            return self.static(self.ov["output"], any(d in self.deps for d in ONE_PAGE), "Built site", "static")
        main, server = str(self.pkg.get("main") or ""), any(d in self.prod for d in repokind.SERVERS)
        found = next((f for f in [main, *SERVER_FILES] if f and self.tree.has(f)
                      and not (page and not server and IN_A_BROWSER.search(self.tree.read(f) or ""))), None)       # the script of the page beside it
        if not found and server and self.build_script and re.fullmatch(r"(?:\./)?(?:dist|build|out|lib)/[\w./-]+\.[cm]?js", main):
            found = main                             # what the build writes
        if not found:
            return None
        self.ev.append(f"entry {found}")
        return self.with_modules(f"CMD [{self.r._q(self.js)}, {self.r._q(found)}]", f"node {found}", "Node.js", "node")

    def pages(self, page: str | None) -> dict | None:
        """A site that lies finished in the repository but for what its build script adds (a stylesheet of Tailwind's). Where the build writes pages
        of its own, those are served."""
        if not page or not self.build_script or repokind.unfinished(self.tree, page):
            return None
        own, port = page.rpartition("/")[0] or ".", int(self.ov.get("port") or 8080)
        self.ev.append(page)
        step = (f"RUN rm -rf node_modules && for d in dist build out _site {own}; do [ ! -f $d/index.html ] || break; done && "
                "echo \"the pages are in $d/\" && cp -a $d /site\n")
        return {"stack": "static", "framework": "static", "label": "Built site (static, served by Caddy)", "port": port, "health_path": "/",
                "dockerfile": self.building() + step + "\n" + self.r._static_runtime("build", "/site/", port), "caddy": self.r.caddyfile(port, False),
                "probe": "caddy", "evidence": self.ev, "warnings": self.warn}

    def nothing(self) -> str:
        """Why there is no recipe for the project, and what would make one."""
        start = self.scripts.get("start", "")
        why, there = "a Node.js project, but nothing says how to start it", "add a \"start\" script to package.json, or set start in [autodeploy.recipe]"
        if start and startcmd.for_development(self.follow(startcmd.spelled_out(start, self.scripts, self.deps))):
            why = f"a Node.js project whose start script ({start[:80]}) is a server for the person who writes it"
            there = "name the command that serves visitors with start in [autodeploy.recipe]"
        if self.workspaces():
            parts = [p.rpartition("/")[0] for p in sorted(self.tree.files()) if p.endswith("/package.json") and p.count("/") <= 3
                     and "start" in repokind.table(self.r._json(self.tree, p).get("scripts"))]
            say = {"npm": "npm run start --workspace {}", "yarn": "yarn --cwd {} start", "pnpm": "pnpm --dir {} start", "bun": "bun run --cwd {} start"}[self.pm]
            if parts:
                return (f"{why}: it is a workspace of several packages ({', '.join(parts[:5])}). Name the one to run with start in [autodeploy.recipe], "
                        f"for example start = \"{say.format(parts[0])}\"")
        return f"{why}: {there}; for a site of finished files add a \"build\" script and {OUTPUT}"


def assets(r, tree) -> tuple[str, list[str], list[str]] | None:
    """(stages that end with `assets`, evidence, warnings): what package.json's build script makes of the repository, for an app in another language
    whose pages use it (Tailwind, Vite). None where there is no such script, or it belongs to that language."""
    if not tree.has("package.json"):
        return None
    app = App(r, tree, {})
    script = startcmd.spelled_out(app.scripts.get("build", ""), app.scripts, app.deps)
    if not script or startcmd.language(script):
        return None
    return app.building("assets-deps", "assets") + "RUN rm -rf node_modules\n\n", [f"package.json: {script[:60]}"], app.warn
