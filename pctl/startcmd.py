"""A start command as people write it: package.json's `start`, a Procfile's `web:` line, start in [autodeploy.recipe]. What it runs, and the
line that runs it with the app as the container's first process, so that it gets the stop signal (text in, text out; nothing is run).

Up to 0.26 every such line got `exec` before its first word: of "migrate && serve" only the first part ran, and "NAME=value serve" was
"not found" (R14-347)."""
from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field

ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
# Words sh acts on itself: there is no program to hand the process to.
OF_THE_SHELL = {"cd", "export", "set", "unset", ".", "source", "exit", "wait", "trap", "eval", "exec", ":", "read", "return", "umask"}
MORE_THAN_A_COMMAND = {"if", "while", "until", "for", "case", "{", "!", "function"}
# Programs whose package has another name. Any other program is looked for under its own (or as the last part of @scope/name).
PACKAGE_OF = {"tsc": "typescript", "babel-node": "@babel/node", "run-s": "npm-run-all", "run-p": "npm-run-all", "dotenv": "dotenv-cli",
              "nest": "@nestjs/cli", "ng": "@angular/cli", "tsnd": "ts-node-dev", "ts-node-esm": "ts-node", "pm2-runtime": "pm2",
              "sequelize": "sequelize-cli", "vue-cli-service": "@vue/cli-service", "remix-serve": "@remix-run/serve",
              "react-router-serve": "@react-router/serve", "swc": "@swc/cli", "webpack-dev-server": "webpack-dev-server"}
MODULE_FLAGS = ("-r", "--require", "--import", "--loader", "--experimental-loader")
PYTHON = {"python", "python3", "gunicorn", "uvicorn", "hypercorn", "daphne", "waitress-serve", "flask", "django-admin", "streamlit", "celery",
          "fastapi", "granian", "uwsgi", "poetry", "uv", "pipenv", "chainlit", "panel", "gradio", "litestar", "sanic"}
OTHERS = {"php": "PHP", "composer": "PHP", "heroku-php-apache2": "PHP", "heroku-php-nginx": "PHP", "bundle": "Ruby", "rails": "Ruby",
          "puma": "Ruby", "rackup": "Ruby", "ruby": "Ruby", "java": "Java", "mix": "Elixir", "dotnet": ".NET", "hugo": "Hugo", "jekyll": "Jekyll"}
MANAGERS = ("npm", "npx", "pnpm", "yarn", "bun", "bunx")
# Programs that turn sources into what runs. In an image that is a step of the build: the running app may not write beside its code.
BUILDS = {"tsc", "tsup", "tsdown", "tspc", "esbuild", "rollup", "webpack", "rspack", "babel", "swc", "ncc", "unbuild", "vite", "next", "nest", "remix",
          "react-router", "astro", "nuxt", "nuxi", "rimraf"}
# What takes a value of its own in the servers that only hand out a folder; every other word without a dash is the folder.
FOLDER_SERVERS = {"serve": {"-l", "--listen", "-p", "-c", "--config", "--ssl-cert", "--ssl-key", "--ssl-pass"},
                  "http-server": {"-p", "--port", "-a", "-e", "--ext", "-c", "-t", "-T", "-P", "--proxy", "-C", "--cert", "-K", "--key"}}


@dataclass
class Command:
    """One plain command of a line: what joins it to the one before, where its program begins, its NAME=value words and its own words."""
    joined: str
    start: int = 0                                   # of its first word, NAME=value included
    at: int = 0                                      # of its program
    end: int = 0
    env: list[str] = field(default_factory=list)
    words: list[str] = field(default_factory=list)
    takes_over: bool = False                         # `exec app`: the words are those of app

    @property
    def program(self) -> str:
        return self.words[0].rsplit("/", 1)[-1] if self.words else ""

    @property
    def tool(self) -> list[str]:
        """The words without a package manager's in front of them: `npx prisma migrate deploy` runs prisma."""
        w = self.words
        if w[:1] in (["npx"], ["bunx"]) or w[:2] in (["pnpm", "exec"], ["yarn", "exec"], ["npm", "exec"]):
            i = next((i for i, x in enumerate(w[1 if w[0] in ("npx", "bunx") else 2:], 1 if w[0] in ("npx", "bunx") else 2) if not x.startswith("-")), len(w))
            return w[i:]
        return w


def _word_end(line: str, i: int) -> int | None:
    """Where the word that begins at `i` ends, as sh cuts it; None where sh would do more with it than take it."""
    n = len(line)
    while i < n and not line[i].isspace():
        c = line[i]
        if c == "'":
            i = line.find("'", i + 1)
            if i < 0:
                return None
        elif c == '"':
            i += 1
            while i < n and line[i] != '"':
                if line[i] == "`" or line.startswith("$(", i):
                    return None
                i += 2 if line[i] == "\\" else 1
            if i >= n:
                return None
        elif c == "\\":
            i += 1
        elif c in "`()" or line.startswith("$(", i):
            return None
        elif c in ";|" or (c == "&" and line[i - 1] not in "<>"):          # 2>&1 is one word
            return i
        i += 1
    return min(i, n)


def commands(line: str) -> list[Command] | None:
    """The plain commands of a line in their order, or None when the line is more than that: a group, a loop, a command in a command."""
    out, i, n = [Command("")], 0, len(line)
    while i < n:
        if line[i].isspace():
            i += 1
            continue
        joint = next((o for o in ("&&", "||", ";", "|", "&") if line.startswith(o, i)), None)
        if joint:
            if not out[-1].words and not out[-1].env:
                return None
            out.append(Command(joint))
            i += len(joint)
            continue
        end = _word_end(line, i)
        if end is None:
            return None
        cmd, raw = out[-1], line[i:end]
        if not cmd.words and not cmd.env:
            cmd.start = i
        if not cmd.words and ASSIGNMENT.match(raw):
            cmd.env.append(raw)
        else:
            if cmd.words == ["exec"] and not raw.startswith("-"):
                cmd.words, cmd.takes_over = [], True
            if not cmd.words:
                cmd.at = i
            try:
                cmd.words.append("".join(shlex.split(raw)))
            except ValueError:
                return None
        cmd.end = i = end
    if not out[-1].words and not out[-1].env and out[-1].joined == ";":
        out.pop()                                    # "app;" is "app"
    if any(not c.words and not c.env for c in out) or any(c.words[:1] and c.words[0] in MORE_THAN_A_COMMAND for c in out):
        return None
    return out


def line_of(command) -> str:
    """A command as paas.toml and compose.yaml have it, a list of words or a line, as the line that a shell would be told."""
    if isinstance(command, str):
        return command
    w = [str(x) for x in command or []]
    return w[2] if len(w) > 2 and w[0].rsplit("/", 1)[-1] in ("sh", "bash", "dash", "ash") and re.fullmatch(r"-[a-z]*c", w[1]) else shlex.join(w)


def with_exec(line: str) -> str:
    """The same line, its last command in the shell's place: the app is process 1 then and gets the stop signal. What runs beside another or
    in a loop needs the shell, and is left as it is."""
    parts = commands(line)
    if not parts or any(c.joined not in ("", "&&", ";") for c in parts):
        return line
    last = parts[-1]
    if not last.words or last.takes_over or last.words[0] in OF_THE_SHELL:
        return line
    return f"{line[:last.at]}exec {line[last.at:]}"


def package_of(program: str, packages) -> str | None:
    """Which of these packages brings the program of that name."""
    if program in ("node", *MANAGERS):
        return None
    known = PACKAGE_OF.get(program)                   # first: the package dotenv is there without its program, which dotenv-cli brings
    if known in packages or program in packages:
        return known if known in packages else program
    return next((p for p in packages if p.endswith("/" + program) and not p.startswith("@types/")), None)


def _script_called(c: Command, scripts: dict) -> str | None:
    """`npm run X`, `yarn X`, `pnpm X`, `node --run X`: X, when that is all the command does and X is a script with nothing before or after it."""
    w = c.words
    if c.env or len(w) < 2:
        return None
    if w[0] in ("npm", "pnpm", "yarn", "bun") and w[1] in ("run", "run-script") and len(w) == 3:
        name = w[2]
    elif w[0] == "node" and w[1] == "--run" and len(w) == 3:
        name = w[2]
    elif w[0] in ("pnpm", "yarn") and len(w) == 2 or w in (["npm", "start"], ["bun", "start"]):
        name = w[1]
    else:
        return None
    return name if name in scripts and f"pre{name}" not in scripts and f"post{name}" not in scripts else None


def _for_node(path: str) -> bool:
    """A file that node runs itself: server.js, ./bin/www."""
    name = path.rsplit("/", 1)[-1]
    return not path.startswith("-") and ("." not in name or name.endswith((".js", ".cjs", ".mjs")))


def spelled_out(line: str, scripts: dict, packages, all_of_it: bool = True) -> str:
    """The line without what only helps a person type it: `npm run X` becomes the script's own text, `cross-env A=b app` is `A=b app`, `npx app`
    is `app` where a package of the project brings it, `nodemon app.js` is `node app.js` (nobody edits the files of an image). With
    `all_of_it` false the scripts only: what the line runs, program by program."""
    for _ in range(12):
        parts = commands(line)
        if not parts:
            return line
        new = line
        for c in reversed(parts):
            if not c.words:
                continue
            name = _script_called(c, scripts)
            inner = commands(scripts[name]) if name else None
            if inner and all(x.joined in ("", "&&") for x in inner):
                new = new[:c.start] + scripts[name].strip() + new[c.end:]
                continue
            rest = new[c.at:c.end]
            if not all_of_it:
                continue
            if c.words[0] in ("cross-env", "cross-env-shell") and len(c.words) > 1:
                rest = re.sub(r"^\S+\s+", "", rest)
            elif c.words[0] in ("npx", "bunx") and len(c.words) > 1:
                tool = next((x for x in c.words[1:] if not x.startswith("-")), "")        # "@scope/name" is a package, its program has another name
                if "/" not in tool and package_of(tool, packages) and c.words[1:c.words.index(tool)] in ([], ["--yes"], ["-y"], ["--no-install"], ["--no"]):
                    rest = rest[rest.index(tool, len(c.words[0])):]
            elif c.words[0] == "nodemon" and len(c.words) > 1 and _for_node(c.words[1]):
                rest = "node" + rest[len("nodemon"):]
            elif c.words[0] in ("uv", "poetry", "pipenv") and c.words[1:2] == ["run"] and c.words[2:] and not c.words[2].startswith("-"):
                rest = re.sub(r"^\S+\s+\S+\s+", "", rest)          # its environment is the image's own
            new = new[:c.at] + rest + new[c.end:]
        if new == line or len(new) > 4000:
            return line
        line = new
    return line


def without_building(line: str, build: str | None) -> tuple[str, str]:
    """(the line without what an image does once, when it is built; those commands). They are the ones before the last that are the project's
    own build script, `build`, or that call a compiler: `tsc && node dist/index.js`."""
    parts = commands(line)
    if not parts or any(c.joined not in ("", "&&") for c in parts):
        return line, ""
    whole = (build or "").strip()
    if whole and line.startswith(whole) and line[len(whole):].lstrip().startswith("&&"):
        return line[len(whole):].lstrip()[2:].lstrip(), whole
    cut = 0
    while cut < len(parts) - 1 and _builds(parts[cut]):
        cut += 1
    cut = cut if any(c.tool[0] != "rimraf" for c in parts[:cut]) else 0
    return (line[parts[cut].start:], line[:parts[cut - 1].end]) if cut else (line, "")


def _builds(c: Command) -> bool:
    w = [x for x in c.tool if x]
    if not w or w[0].rsplit("/", 1)[-1] not in BUILDS or _develops(w[0].rsplit("/", 1)[-1], w[1:]):
        return False
    return w[0] not in ("vite", "next", "nest", "remix", "react-router", "astro", "nuxt", "nuxi") or w[1:2] == ["build"]


def needed(line: str, packages) -> list[str]:
    """The packages among these whose program, or whose module before the app's first line, the start needs."""
    out = []
    for c in commands(line) or []:
        names, modules = [c.program] if c.words else [], []
        if c.tool and c.tool != c.words:
            names.append(c.tool[0].rsplit("/", 1)[-1])
        if c.program in ("node", "bun"):
            for i, w in enumerate(c.words[1:], 1):
                flag, _, value = w.partition("=")
                if flag in MODULE_FLAGS:
                    module = value or (c.words[i + 1] if i + 1 < len(c.words) else "")
                    if module and not module.startswith((".", "/")):
                        modules.append("/".join(module.split("/")[:2 if module.startswith("@") else 1]))
        if "--" in c.words[1:-1]:                                             # dotenv -e .env -- app
            names.append(c.words[c.words.index("--", 1) + 1].rsplit("/", 1)[-1])
        out += [p for p in [*(package_of(n, packages) for n in names), *(m for m in modules if m in packages)] if p and p not in out]
    return out


# How a package manager is told which package of the repository a script is run in: by its folder or by its name.
ELSEWHERE = ("--prefix", "--cwd", "-C", "--dir", "-w", "--workspace", "--filter", "-F", "workspace")


def in_a_package(line: str) -> list[tuple[str, str]]:
    """(folder or name, script) of what the line runs in another package of the repository: `npm start -w apps/web`, `cd api && npm start`."""
    out, here = [], ""
    for c in commands(line) or []:
        w = c.words
        if w[:1] == ["cd"] and len(w) == 2:
            here = w[1]
        if not w or w[0] not in ("npm", "pnpm", "yarn", "bun"):
            continue
        rest, place, i = [], here, 1
        while i < len(w):
            flag, _, value = w[i].partition("=")
            if flag in ELSEWHERE and (value or i + 1 < len(w)):
                place = value or w[i + 1]
                i += 1 if value else 2
                continue
            if not w[i].startswith("-") and w[i] not in ("run", "run-script"):
                rest.append(w[i])
            i += 1
        if place and rest:
            out.append((place.removeprefix("./").strip("/"), rest[0]))
    return out


def managers(line: str) -> set[str]:
    """The package managers the start itself calls: they have to be in the image."""
    return {c.words[0] for c in commands(line) or [] if c.words and c.words[0] in MANAGERS}


def of_node(line: str, packages) -> bool:
    """Does the line run Node.js, or a program that a package of the project brings?"""
    return any(c.program in ("node", *MANAGERS) or package_of(c.program, packages) for c in commands(line) or [] if c.words)


def language(line: str) -> str | None:
    """What the line is written for: "python", the name of another language, or None (Node.js, a script, a program of the project's own)."""
    for c in commands(line) or []:
        if c.program in PYTHON or re.fullmatch(r"python3\.\d+", c.program):
            return "python"
        if c.program in OTHERS:
            return OTHERS[c.program]
    return None


def for_development(line: str) -> bool:
    """A server that builds while somebody edits: it wants to write beside the sources, and answers nobody but this machine."""
    return any(_develops(c.tool[0].rsplit("/", 1)[-1], c.tool[1:]) for c in commands(line) or [] if c.tool)


def served_folder(line: str) -> tuple[str, bool] | None:
    """(folder, is every address the first page) of a line whose last command only hands out the files of a folder: the site's own server here
    does that. ("", True) is Vite's preview: the folder that Vite writes."""
    parts = commands(line)
    w = parts[-1].tool if parts else []
    if w[:2] == ["vite", "preview"]:
        return "", True
    takes = FOLDER_SERVERS.get(w[0].rsplit("/", 1)[-1]) if w else None
    if takes is None:
        return None
    folder = next((a for before, a in zip(w, w[1:]) if not a.startswith("-") and before not in takes), "")
    return folder.strip("/").removeprefix("./") or ".", "-s" in w or "--single" in w


def _develops(program: str, args: list[str]) -> bool:
    if program in ("yarn", "pnpm") and args and args[0] != "run":             # `yarn vite`
        return _develops(args[0].rsplit("/", 1)[-1], args[1:])
    first = next((a for a in args if not a.startswith("-")), "")
    if program in ("live-server", "lite-server", "browser-sync", "webpack-dev-server", "start-storybook", "wmr", "budo"):
        return True
    if program in ("webpack", "rspack", "webpack-cli"):
        return first in ("serve", "server", "s", "watch", "w", "dev") or "--watch" in args or "-w" in args
    if program == "eleventy":
        return "--serve" in args or "--watch" in args
    if program in ("tsc", "tsup", "rollup", "esbuild"):
        return any(a in ("-w", "--watch") or a.startswith("--watch=") for a in args)
    if program in ("parcel", "vite"):
        return first not in ("build", "preview")
    words = {"gatsby": ("develop", "dev"), "docusaurus": ("start",), "vue-cli-service": ("serve",), "ng": ("serve", "s", "dev"), "ember": ("serve", "s", "server"),
             "hexo": ("server", "s"), "vitepress": ("dev",), "vuepress": ("dev",), "vuepress-vite": ("dev",), "vuepress-webpack": ("dev",), "astro": ("dev",),
             "next": ("dev",), "nuxt": ("dev",), "nuxi": ("dev",), "rsbuild": ("dev",), "react-scripts": ("start",), "craco": ("start",), "wp-scripts": ("start",),
             "storybook": ("dev",), "snowpack": ("dev",), "umi": ("dev",), "stencil": ("start", "dev"), "expo": ("start",), "react-native": ("start",),
             "nx": ("serve",), "remix": ("dev",), "react-router": ("dev",), "gridsome": ("develop",)}.get(program)
    return bool(words) and first in words
