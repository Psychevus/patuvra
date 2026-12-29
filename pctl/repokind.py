"""What a repository is, where its files allow more than one answer (recipes.py). A package.json is the app's own, or it brings the styles and
scripts of an app in another language; a start script serves visitors, or is there for the person who writes the pages; an index.html is a
page, or the template of one. Reads names and small files of a recipes.Tree; runs nothing.

Up to 0.26 package.json always won and any index.html was a site: Laravel became "Vite", a Django app a Node.js image without Python, and a
Jekyll site went live with {% for post in site.posts %} on its first page (R14-346)."""
from __future__ import annotations

import re

import startcmd

# Frameworks with a server of their own: the app, whatever else lies beside it.
SERVED = ("next", "nuxt", "@sveltejs/kit", "@react-router/serve", "@remix-run/serve", "@nestjs/core", "@astrojs/node")
SERVERS = ("express", "fastify", "hono", "koa", "@hapi/hapi", "@modelcontextprotocol/sdk", "socket.io", "elysia")
PAGES_ONLY = ("@angular/core", "react-scripts", "astro")                       # frameworks that write a folder of pages
# Tools that write a folder of finished pages: package, name, that folder, is it one page that changes itself, the tool's own build.
SITE_TOOLS = (
    ("gatsby", "Gatsby", "public", False, "gatsby build"),
    ("@docusaurus/core", "Docusaurus", "build", False, "docusaurus build"),
    ("@11ty/eleventy", "Eleventy", "_site", False, "eleventy"),
    ("hexo", "Hexo", "public", False, "hexo generate"),
    ("vuepress", "VuePress", ".vuepress/dist", False, "vuepress build"),
    ("vitepress", "VitePress", ".vitepress/dist", False, "vitepress build"),
    ("@vue/cli-service", "Vue CLI", "dist", True, "vue-cli-service build"),
    ("ember-cli", "Ember", "dist", True, "ember build --environment=production"),
    ("@rsbuild/core", "Rsbuild", "dist", True, "rsbuild build"),
    ("parcel", "Parcel", "dist", True, None),
    ("webpack", "webpack", "dist", True, "webpack --mode production"),
)
BUNDLERS = ("parcel", "webpack")                     # in the projects of every language: a site only where there is a page to begin with
PAGES = ("index.html", "public/index.html", "site/index.html", "www/index.html", "docs/index.html")            # a site as it lies there
SOURCES = ("index.html", "src/index.html", "public/index.html", "app/index.html", "client/index.html", "frontend/index.html", "web/index.html")
LANGUAGES = (("python", ("pyproject.toml", "requirements.txt", "uv.lock", "poetry.lock", "manage.py")), ("go", ("go.mod",)), ("rust", ("Cargo.toml",)))
FOR_THE_BUILD = ("dist", "build", "out", "www", "public", "docs", "browser")   # where a front end of its own writes to
# What a server of files would hand out as text though it is a program, with whatever password stands in it.
PROGRAMS = ("php", "phtml", "php3", "php4", "php5", "php7", "php8", "phps", "inc", "asp", "aspx", "ashx", "asmx", "jsp", "jspx", "cfm", "cgi")


def table(value) -> dict[str, str]:
    """A part of package.json that has to be a table of texts, whatever somebody wrote there."""
    return {str(k): v for k, v in value.items() if isinstance(v, str)} if isinstance(value, dict) else {}


def _folder(tree, *names: str) -> bool:
    return any(p.startswith(tuple(n + "/" for n in names)) for p in tree.files())


def other(tree) -> tuple[str, str] | None:
    """An app or a site that no recipe here builds: what it is, and the file that says so."""
    has = tree.has
    if has("artisan"):
        return "a Laravel (PHP) application", "artisan"
    # beside an index.html every web server shows that one first (DirectoryIndex), so it is a site with a program in it
    php = next((f for f in ("wp-config-sample.php", "index.php", "public/index.php", "web/index.php")
                if has(f) and not has(f.replace("index.php", "index.html"))), None)
    if php:
        return "a PHP application", php
    rails = next((f for f in ("bin/rails", "config/application.rb") if has(f)), None)
    if rails:
        return "a Ruby on Rails application", rails
    for f, name in (("config.ru", "a Ruby application"), ("mix.exs", "an Elixir application"), ("pom.xml", "a Java application"),
                    ("build.gradle", "a Java or Kotlin application"), ("build.gradle.kts", "a Java or Kotlin application"), ("mkdocs.yml", "a MkDocs site")):
        if has(f):
            return name, f
    net = next((p for p in sorted(tree.files()) if p.count("/") <= 2 and p.endswith((".sln", ".slnx", ".csproj", ".fsproj"))), None)
    if net:
        return "a .NET application", net
    hugo = next((f for f in ("hugo.toml", "hugo.yaml", "hugo.yml", "hugo.json", "config/_default/hugo.toml", "config/_default/hugo.yaml") if has(f)), None) \
        or next((f for f in ("config.toml", "config.yaml", "config.yml", "config.json") if has(f) and _folder(tree, "content")
                 and _folder(tree, "archetypes", "layouts", "themes")), None)
    if hugo:
        return "a Hugo site", hugo
    gems = tree.read("Gemfile") or ""
    if has("_config.yml") and (_folder(tree, "_layouts", "_posts", "_includes") or re.search(r"jekyll|github-pages", gems)
                               or re.search(r"^(?:remote_theme|theme|permalink|kramdown|markdown)\s*:", tree.read("_config.yml") or "", re.M)):
        return "a Jekyll site", "_config.yml"
    return ("a Ruby project", "Gemfile") if gems else ("a PHP project", "composer.json") if has("composer.json") else None


def refusal(kind: tuple[str, str]) -> str:
    """What a repository of that kind needs instead of a recipe."""
    what, mark = kind
    if what.endswith("site"):
        return (f"this is {what} ({mark}), and no recipe builds one: add a Dockerfile that builds the pages, or commit the finished pages and set "
                "output in [autodeploy.recipe] to their folder")
    return f"this is {what} ({mark}), and no recipe builds one: add a Dockerfile"


def unfinished(tree, page: str) -> str | None:
    """A page that a site generator still has to finish: what in it says so. ("---" as its first line opens the page's settings.)"""
    text = (tree.read(page) or "").lstrip("\ufeff")
    if re.match(r"---[ \t]*\r?\n", text):
        return "it begins with a block of settings (---)"
    tag = re.search(r"\{%-? (?:for|if|include|extends|block|assign|layout) [^%]{0,60}%\}", text)
    return f"it has {tag.group(0)}" if tag else None


def folders(tree) -> list[str]:
    """The folders of a repository of several apps that have something to build: one of them is the context."""
    marks = {"Dockerfile", "package.json", "requirements.txt", "pyproject.toml", "go.mod", "Cargo.toml", "index.html"}
    found = {p.rsplit("/", 1)[0] for p in tree.files() if 1 <= p.count("/") <= 2 and p.rsplit("/", 1)[1] in marks}
    return sorted(d for d in found if not any(d.startswith(o + "/") for o in found) and not d.startswith((".", "test", "example", "docs", "node_modules")))


def programs_in(tree, root: str) -> list[str]:
    """Files below a site's folder that a web server of their own would run."""
    under = root.strip("/") + "/" if root.strip("./") else ""
    return sorted(p for p in tree.files() if p.startswith(under) and "." in p.rsplit("/", 1)[-1] and p.rsplit(".", 1)[-1].lower() in PROGRAMS)


def site_tool(tree, deps: dict) -> tuple | None:
    """The tool of SITE_TOOLS that writes this project's pages."""
    page = any(tree.has(p) for p in SOURCES) or "html-webpack-plugin" in deps
    return next((t for t in SITE_TOOLS if t[0] in deps and (page or t[0] not in BUNDLERS)), None)


def site_folder(tree, tool: tuple, scripts: dict) -> str:
    """Where that tool writes, as its configuration or its build script says it."""
    package, _, out, _, _ = tool
    if package in ("vuepress", "vitepress"):
        m = next((m for s in scripts.values() if (m := re.search(rf"\b{package}(?:-vite|-webpack)? build(?: +([\w./-]+))?", s))), None)
        docs = m.group(1).strip("./") if m and m.group(1) else ""
        return f"{docs}/{out}" if docs else out
    files, name = {"@11ty/eleventy": (("eleventy.config.js", "eleventy.config.mjs", "eleventy.config.cjs", "eleventy.config.ts", ".eleventy.js"), "output"),
                   "@vue/cli-service": (("vue.config.js", "vue.config.cjs", "vue.config.mjs"), "outputDir"),
                   "webpack": (("webpack.config.js", "webpack.config.cjs", "webpack.config.mjs", "webpack.config.ts", "webpack.prod.js", "webpack.common.js"), "path"),
                   }.get(package, ((), ""))
    for f in files:
        m = re.search(rf"\b{name}\s*:\s*(?:path\.(?:resolve|join)\(\s*__dirname\s*,\s*)?['\"]([\w./-]+)['\"]", tree.read(f) or "")
        if m and m.group(1).strip("./"):
            return m.group(1).strip("./")
    m = re.search(r"--output[= ]([\w./-]+)", scripts.get("build", "")) if package == "@11ty/eleventy" else None
    return m.group(1).strip("./") if m and m.group(1).strip("./") else out


def vite_folder(tree) -> str:
    """Vite's outDir, or its own default."""
    text = "".join(tree.read(f) or "" for f in ("vite.config.ts", "vite.config.js", "vite.config.mjs"))
    m = re.search(r"outDir\s*:\s*['\"]([\w./-]+)['\"]", text)
    return (m.group(1) if m else "").strip("./") or "dist"


def angular_folder(tree, cfg: dict) -> str:
    """Where Angular writes the pages, by angular.json."""
    for proj in (cfg.get("projects") or {}).values() if isinstance(cfg.get("projects"), dict) else ():
        build = proj
        for key in ("architect", "build"):
            build = build.get(key) if isinstance(build, dict) else None
        options = build.get("options") if isinstance(build, dict) else None
        out = options.get("outputPath") if isinstance(options, dict) else None
        out = out.get("base") if isinstance(out, dict) else out
        if isinstance(out, str) and re.fullmatch(r"[A-Za-z0-9._@/+-]{1,200}", out):
            return out.rstrip("/") + ("/browser" if "application" in str(build.get("builder") or "") else "")
    return "dist"


def page_of_its_own(tree) -> bool:
    """A Vite project that is a site has its page beside its sources. One that writes assets for another server (Laravel, Django, Rails) has none."""
    return any(p.endswith("index.html") and p.count("/") <= 2 and not p.startswith(("public/", "static/", "dist/", "docs/", "test")) and "templates/" not in p
               for p in tree.files())


def _program_beside(tree) -> bool:
    """Is there a program in another language here, and not only a script or two of it?"""
    if tree.has("manage.py") or tree.has("src/main.rs") or re.search(r"^\[\[bin\]\]", tree.read("Cargo.toml") or "", re.M):
        return True
    asked = "".join(tree.read(f) or "" for f in ("requirements.txt", "pyproject.toml")).lower()
    if re.search(r"^[ \t\"']*(?:django|flask|fastapi|starlette|streamlit|gradio|dash|aiohttp|tornado|sanic|litestar|quart|bottle)\b", asked, re.M):
        return True
    return any(p.endswith(".go") and not p.endswith("_test.go") and re.search(r"^package\s+main\b", tree.read(p, 256 * 1024) or "", re.M)
               for p in tree.files() if tree.has("go.mod") and p.count("/") <= 2)


def node_app(tree, pkg: dict, angular: dict, start: str) -> str | None:
    """Why package.json is the app's own where the folder has the marks of another language too: "next", "its start script". None when its
    packages are there for the app in that language. `start` is the command of the settings or of the Procfile, "" where there is none; one in
    another language never comes here (recipes._recipe)."""
    prod, scripts = table(pkg.get("dependencies")), table(pkg.get("scripts"))
    deps = {**prod, **table(pkg.get("devDependencies"))}
    if start and startcmd.of_node(start, deps):
        return "the start command"
    known = next((d for d in SERVED if d in deps), None) or next((d for d in SERVERS if d in prod), None)
    if known:
        return known
    line = startcmd.spelled_out(scripts.get("start", ""), scripts, deps)
    if line and startcmd.language(line) is None and not startcmd.for_development(line) and not startcmd.served_folder(line) \
            and not any(tree.has(f) for f in ("manage.py", "artisan", "bin/rails", "mix.exs")):       # what `npm start` does there is for the person who writes it
        return "its start script"
    # a front end whose pages go into the other app's own folders (target/classes/static, wwwroot, priv/static) belongs to that app
    if "vite" in deps and page_of_its_own(tree):
        return "vite" if vite_folder(tree).split("/")[0] in FOR_THE_BUILD else None
    pages = next((d for d in PAGES_ONLY if d in deps), None)
    if pages:
        return pages if pages != "@angular/core" or angular_folder(tree, angular).split("/")[0] in FOR_THE_BUILD else None
    tool = site_tool(tree, deps)
    return tool[0] if tool and not _program_beside(tree) else None
