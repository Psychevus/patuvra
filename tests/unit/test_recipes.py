"""Builds without a Dockerfile (recipes.py): which recipe a repository gets, the Dockerfile it writes, the versions
it picks, the overrides it takes and the files `--eject` hands over. Only files are read here: nothing is built (the
real builds are tests/realistic/recipe_builds.py)."""
import importlib.util
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import recipes as r  # noqa: E402

PIN = re.compile(r"^FROM (\S+?)(?: AS \S+)?$", re.M)


def pkg(**kw) -> str:
    return json.dumps({"name": "app", "private": True, **kw})


def plan(files: dict, context: str = ".", **ov) -> dict:
    return r.plan(r.DictTree(files), context, ov)


def dockerfile(p: dict) -> str:
    return p["files"]["Dockerfile"]


class EveryRecipe(unittest.TestCase):
    """What holds for any recipe: pinned images, a numeric non-root user, no secrets in layers, its port."""
    REPOS = {
        "next": {"package.json": pkg(scripts={"build": "next build", "start": "next start"}, dependencies={"next": "15.5.4"}),
                 "package-lock.json": "{}", "next.config.mjs": "export default { output: 'standalone' };"},
        "vite": {"package.json": pkg(scripts={"build": "vite build"}, devDependencies={"vite": "^7"}),
                 "pnpm-lock.yaml": "", "index.html": "<div id=app>"},
        "express": {"package.json": pkg(scripts={"start": "node server.js"}, dependencies={"express": "5"}),
                    "yarn.lock": "", "server.js": ""},
        "nuxt": {"package.json": pkg(scripts={"build": "nuxt build"}, dependencies={"nuxt": "^4"}), "package-lock.json": "{}"},
        "django": {"requirements.txt": "Django==5.2\n", "manage.py": "", "shop/settings.py": "", "shop/wsgi.py": ""},
        "fastapi": {"pyproject.toml": '[project]\nname="a"\nversion="1"\ndependencies=["fastapi"]\n', "uv.lock": "",
                    "app/main.py": "from fastapi import FastAPI\napp = FastAPI()\n"},
        "flask": {"pyproject.toml": '[tool.poetry]\npackage-mode=false\n[tool.poetry.dependencies]\nflask="^3"\n',
                  "poetry.lock": "", "app.py": "from flask import Flask\napp = Flask(__name__)\n"},
        "go": {"go.mod": "module example.com/x\n\ngo 1.26\n", "main.go": "package main\nfunc main() {}\n"},
        "rust": {"Cargo.toml": '[package]\nname = "srv"\nversion = "0.1.0"\n', "Cargo.lock": "", "src/main.rs": "fn main() {}"},
        "static": {"index.html": "<!doctype html>"},
        "own install": {"package.json": pkg(scripts={"start": "node s.js", "postinstall": "prisma generate"}, dependencies={"@prisma/client": "6"}, devDependencies={"prisma": "6"}),
                        "pnpm-lock.yaml": "lockfileVersion: '9.0'\n", "s.js": ""},
        "workspace": {"package.json": pkg(scripts={"start": "yarn workspace api start"}, workspaces=["api"]), "yarn.lock": "",
                      "api/package.json": pkg(scripts={"start": "node s.js"}, dependencies={"express": "5"})},
        "django with styles": {"requirements.txt": "Django==5.2\n", "manage.py": "", "shop/wsgi.py": "", "package-lock.json": "{}",
                               "package.json": pkg(scripts={"build": "tailwindcss -o static/a.css"}, devDependencies={"@tailwindcss/cli": "4"})},
        "go with styles": {"go.mod": "module example.com/x\n\ngo 1.26\n", "main.go": "package main\nfunc main() {}\n", "package-lock.json": "{}",
                           "package.json": pkg(scripts={"build": "vite build"}, devDependencies={"vite": "7"})},
        "site with styles": {"public/index.html": "<!doctype html>", "package-lock.json": "{}",
                             "package.json": pkg(scripts={"build": "tailwindcss -o public/a.css"}, devDependencies={"@tailwindcss/cli": "4"})},
        "streamlit": {"requirements.txt": "streamlit\n", "app.py": "import streamlit as st\nst.title('x')\n"},
    }

    def test_images_are_pinned_by_digest(self):
        for name, files in self.REPOS.items():
            p = plan(files)
            for ref in PIN.findall(dockerfile(p)):
                with self.subTest(repo=name, image=ref):
                    if ref in ("assets-deps", "assets", "deps", "build", "app", "prod-deps", "runtime"):
                        continue
                    self.assertRegex(ref, r"@sha256:[0-9a-f]{64}$")
                    self.assertIn(ref, r.IMAGES.values())
            self.assertEqual(r.images(p), sorted({x for x in PIN.findall(dockerfile(p)) if "@sha256:" in x}))

    def test_the_app_runs_as_a_numeric_ordinary_user_on_its_port(self):
        for name, files in self.REPOS.items():
            p = plan(files)
            df = dockerfile(p)
            with self.subTest(repo=name):
                runtime = df[df.rindex("\nFROM "):]
                self.assertIn(f"USER {r.UID}", runtime)
                self.assertIn(f"EXPOSE {p['port']}", runtime)
                self.assertGreaterEqual(p["port"], 1024)
                self.assertIn(p["probe"], r.HEALTH)

    def test_build_variables_reach_the_build_step_only(self):
        for name, files in self.REPOS.items():
            df = dockerfile(plan(files))
            with self.subTest(repo=name):
                self.assertNotRegex(df, r"(?m)^(ARG|ENV) [A-Z_]*(SECRET|TOKEN|PASSWORD|KEY)")
                for line in df.splitlines():
                    if "buildenv" in line:
                        self.assertTrue(line.startswith("RUN --mount=type=secret,id=buildenv,required=false "))

    def test_the_port_follows_the_app(self):
        for name, files in self.REPOS.items():
            p = plan(files, port=9000)
            with self.subTest(repo=name):
                self.assertEqual(p["port"], 9000)
                self.assertIn("EXPOSE 9000", dockerfile(p))
                self.assertIn(":9000", r.healthcheck(p, 9000, "/up")[-1] if p["probe"] != "python" else
                              r.healthcheck(p, 9000, "/up")[-1])

    def test_the_generated_files_come_from_the_named_context(self):
        for name, files in self.REPOS.items():
            p = plan(files)
            for ref in re.findall(r"COPY --from=recipe (\S+)", dockerfile(p)):
                with self.subTest(repo=name, file=ref):
                    self.assertIn(ref, p["files"])
            self.assertIn("Dockerfile.dockerignore", p["files"])


class Node(unittest.TestCase):
    def test_package_manager_from_the_lockfile_and_frozen(self):
        for lock, needle in (("package-lock.json", "npm ci"), ("pnpm-lock.yaml", "pnpm install --frozen-lockfile"),
                             ("yarn.lock", "yarn install --frozen-lockfile"), ("bun.lock", "bun install --frozen-lockfile")):
            with self.subTest(lock=lock):
                p = plan({"package.json": pkg(scripts={"start": "node a.js"}), lock: "", "a.js": ""})
                self.assertIn(needle, dockerfile(p))
                self.assertIn(lock, p["evidence"])

    def test_no_lockfile_is_built_but_warned(self):
        p = plan({"package.json": pkg(scripts={"start": "node index.js"}), "index.js": ""})
        self.assertTrue(any("no lockfile" in w for w in p["warnings"]))

    def test_node_version_from_engines_or_nvmrc(self):
        cases = [({"engines": {"node": "22.x"}}, None, 22), ({"engines": {"node": ">=20"}}, None, 24),
                 ({}, "v26.1.0\n", 26), ({}, "lts/*\n", 24), ({"engines": {"node": "^18"}}, None, 22)]
        for extra, nvmrc, want in cases:
            files = {"package.json": pkg(scripts={"start": "node a.js"}, **extra), "package-lock.json": "{}"}
            if nvmrc:
                files[".nvmrc"] = nvmrc
            with self.subTest(extra=extra, nvmrc=nvmrc):
                self.assertIn(r.IMAGES[f"node:{want}"], dockerfile(plan(files)))

    def test_frameworks(self):
        cases = [
            ({"next": "15"}, {"build": "next build"}, {"next.config.ts": "export default {output: 'standalone'}"},
             "Next.js (standalone server)", '"server.js"'),
            ({"next": "15"}, {"build": "next build"}, {"next.config.js": "module.exports = {output: 'export'}"},
             "Next.js (static, served by Caddy)", "caddy"),
            ({"nuxt": "4"}, {"build": "nuxt build"}, {}, "Nuxt (Nitro server)", ".output/server/index.mjs"),
            ({"nuxt": "4"}, {"build": "nuxt build", "generate": "nuxt generate"}, {"nuxt.config.ts": "ssr: false"},
             None, None),
            ({"@sveltejs/kit": "2", "@sveltejs/adapter-node": "5"}, {"build": "vite build"},
             {"svelte.config.js": "import adapter from '@sveltejs/adapter-node'"}, "SvelteKit (Node adapter)", '"build"'),
            ({"astro": "5"}, {"build": "astro build"}, {}, "Astro (static, served by Caddy)", "caddy"),
            ({"@nestjs/core": "11"}, {"build": "nest build"}, {}, "NestJS", "dist/main"),
            ({"react-scripts": "5"}, {"build": "react-scripts build"}, {}, "Create React App (static, served by Caddy)",
             "caddy"),
        ]
        for deps, scripts, extra, label, needle in cases:
            files = {"package.json": pkg(scripts=scripts, dependencies=deps), "package-lock.json": "{}", **extra}
            with self.subTest(label=label or deps):
                p = plan(files)
                if label:
                    self.assertEqual(p["label"], label)
                    self.assertIn(needle, dockerfile(p))

    def test_a_dev_server_is_never_the_start_command(self):
        with self.assertRaises(r.RecipeError):
            plan({"package.json": pkg(scripts={"start": "vite"}, devDependencies={"vite": "7"}), "package-lock.json": "{}"})

    def test_production_image_leaves_dev_dependencies_behind(self):
        df = dockerfile(plan({"package.json": pkg(scripts={"start": "node server.js"}), "package-lock.json": "{}"}))
        self.assertIn("FROM build AS app\nRUN rm -rf node_modules", df)
        self.assertIn("COPY --from=app /app ./", df)
        self.assertIn("npm ci --no-audit --no-fund --omit=dev", df)

    def test_start_and_build_overrides(self):
        p = plan({"package.json": pkg(scripts={"build": "vite build"}), "package-lock.json": "{}"},
                 start="node dist/server.js --trace", build_command="npm run build:prod")
        df = dockerfile(p)
        self.assertIn('CMD ["/bin/sh", "-c", "exec node dist/server.js --trace"]', df)
        self.assertIn("npm run build:prod", df)
        self.assertIn("start from [autodeploy.recipe]", p["evidence"])

    def test_procfile_web_line(self):
        p = plan({"package.json": pkg(), "package-lock.json": "{}", "Procfile": "web: node web.js\nworker: node w.js\n"})
        self.assertIn("exec node web.js", dockerfile(p))


class Python(unittest.TestCase):
    def test_installers(self):
        cases = [({"uv.lock": "", "pyproject.toml": '[project]\nname="a"\nversion="1"\n'}, "uv sync --locked --no-dev"),
                 ({"poetry.lock": "", "pyproject.toml": '[tool.poetry]\nname="a"\n'}, "--require-hashes"),
                 ({"requirements.txt": "requests==2.32\n"}, "pip install"),
                 ({"pyproject.toml": '[project]\nname="a"\nversion="1"\n'}, "pip install")]
        for files, needle in cases:
            files = {**files, "main.py": ""}
            with self.subTest(files=sorted(files)):
                self.assertIn(needle, dockerfile(plan(files)))

    def test_uv_is_installed_from_a_pinned_hash(self):
        df = dockerfile(plan({"uv.lock": "", "pyproject.toml": '[project]\nname="a"\nversion="1"\n', "main.py": ""}))
        self.assertIn(f"uv=={r.UV[0]} --hash=sha256:{r.UV[1]} --hash=sha256:{r.UV[2]}", df)

    def test_version_from_python_version_or_requires_python(self):
        for files, want in (({".python-version": "3.12.4\n"}, 12), ({"runtime.txt": "python-3.14.0"}, 14),
                            ({"pyproject.toml": '[project]\nname="a"\nversion="1"\nrequires-python=">=3.14"\n'}, 14),
                            ({}, 13)):
            files = {"requirements.txt": "", "main.py": "", **files}
            with self.subTest(files=sorted(files)):
                self.assertIn(r.IMAGES[f"python:3.{want}"], dockerfile(plan(files)))

    def test_servers(self):
        cases = [
            ({"requirements.txt": "Django==5.2\n", "manage.py": "", "site1/wsgi.py": ""}, "gunicorn site1.wsgi:application"),
            ({"requirements.txt": "fastapi\n", "src/api.py": "from fastapi import FastAPI\nserver = FastAPI()\n"},
             "uvicorn src.api:server"),
            ({"requirements.txt": "flask\n", "web.py": "from flask import Flask\napp = Flask(__name__)\n"},
             "gunicorn web:app"),
        ]
        for files, needle in cases:
            with self.subTest(needle=needle):
                df = dockerfile(plan(files))
                self.assertIn(needle, df)
                self.assertIn("$PORT", df)

    def test_gunicorn_is_added_pinned_when_missing(self):
        df = dockerfile(plan({"requirements.txt": "flask\n", "app.py": "from flask import Flask\napp = Flask(__name__)\n"}))
        self.assertIn(f"gunicorn=={r.PINS['gunicorn']}", df)

    def test_the_projects_own_gunicorn_stays(self):
        """Also where another file of requirements names it. Up to 0.26 ours was installed over it."""
        app = {"app.py": "from flask import Flask\napp = Flask(__name__)\n"}
        for files in ({"requirements.txt": "flask\ngunicorn==22.0.0\n"}, {"requirements.txt": "-r requirements/prod.txt\n", "requirements/prod.txt": "-r base.txt\ngunicorn==22.0.0\n",
                      "requirements/base.txt": "flask\n-r prod.txt\n"}):
            df = dockerfile(plan({**app, **files}))
            self.assertIn("gunicorn app:app", df)
            self.assertNotIn("gunicorn==", df)
        self.assertNotIn("gunicorn==", dockerfile(plan({"requirements.txt": "flask\ngunicorn==22.0.0\n", **app, "Procfile": "web: gunicorn app:app\n"})))

    def test_a_given_command_brings_the_server_it_names(self):
        app = {"requirements.txt": "flask\n", "app.py": "from flask import Flask\napp = Flask(__name__)\n"}
        self.assertIn(f"RUN pip install gunicorn=={r.PINS['gunicorn']}\n", dockerfile(plan({**app, "Procfile": "web: gunicorn app:app\n"})))
        self.assertIn(f"uvicorn=={r.PINS['uvicorn']}", dockerfile(plan(app, start="python x.py && uvicorn app:asgi")))
        self.assertNotIn("pip install uvicorn", dockerfile(plan({**app, "requirements.txt": "fastapi[standard]\n"}, start="uvicorn app:asgi")))
        self.assertNotIn("gunicorn", dockerfile(plan(app, start="python app.py")))

    def test_commands_with_a_tool_that_the_image_has_not(self):
        app = {"pyproject.toml": '[project]\nname="a"\nversion="1"\ndependencies=["flask","gunicorn"]\n', "uv.lock": "", "app.py": ""}
        for line in ("uv run gunicorn app:app", "poetry run gunicorn app:app", "pipenv run gunicorn app:app", "gunicorn app:app"):
            self.assertIn('CMD ["/bin/sh", "-c", "exec gunicorn app:app"]', dockerfile(plan({**app, "Procfile": f"web: {line}\n"})))

    def test_pages_of_streamlit_and_servers_of_gradio(self):
        p = plan({"requirements.txt": "streamlit==1.52\n", "pages/one.py": "import streamlit as st\n", "my app.py": "import os\nimport streamlit as st\n"})
        self.assertEqual((p["label"], p["framework"]), ("Streamlit", "streamlit"))
        df = dockerfile(p)
        self.assertIn("exec streamlit run 'my app.py'", df)
        self.assertIn("STREAMLIT_SERVER_ADDRESS=0.0.0.0 STREAMLIT_SERVER_PORT=8000 STREAMLIT_SERVER_HEADLESS=true", df)
        self.assertIn("GRADIO_SERVER_NAME=0.0.0.0 GRADIO_SERVER_PORT=8000", dockerfile(plan({"requirements.txt": "gradio\n", "app.py": "import gradio\n"})))
        self.assertIn("FLASK_RUN_PORT=9000", dockerfile(plan({"requirements.txt": "flask\n", "app.py": ""}, start="flask run", port=9000)))
        self.assertEqual(dockerfile(plan({"requirements.txt": "fastapi\nuvicorn\n", "app.py": "app = FastAPI()\n"})).count("UVICORN_PORT="), 1)
        with self.assertRaisesRegex(r.RecipeError, "Streamlit: no file that imports it"):
            plan({"requirements.txt": "streamlit\n", "app.py": "print(1)\n"})

    def test_an_app_that_a_function_makes(self):
        """`app = create_app()`, and Flask's own tutorial, which has the function alone. Up to 0.26 both were refused (R14-354)."""
        made = "from flask import Flask\n\n\ndef create_app(settings=None, *more):\n    app = Flask(__name__)\n    return app\n"
        for files, needle in (({"flaskr/__init__.py": made}, "exec gunicorn 'flaskr:create_app()' --bind"),
                              ({"flaskr/__init__.py": made, "wsgi.py": "from flaskr import create_app\n\napp = create_app({'a': 1})\n"}, "exec gunicorn wsgi:app --bind"),
                              ({"shop/__init__.py": made, "run.py": "import shop\napplication: object = shop.create_app()\n"}, "exec gunicorn run:application --bind")):
            with self.subTest(needle=needle):
                self.assertIn(needle, dockerfile(plan({"requirements.txt": "flask\n", **files})))
        api = "from fastapi import FastAPI\n\ndef get_application() -> FastAPI:\n    return FastAPI()\n"
        self.assertIn("exec uvicorn app.main:app --host", dockerfile(plan({"requirements.txt": "fastapi\n", "app/main.py": api + "\napp = get_application()\n"})))
        self.assertIn("exec uvicorn --factory app.main:get_application --host", dockerfile(plan({"requirements.txt": "fastapi\n", "app/main.py": api})))
        for text in (made.replace("settings=None", "settings"), made.replace("create_app", "helper"), "from flask import Flask\nx = 1\n", "def create_app():\n    pass\n"):
            with self.assertRaisesRegex(r.RecipeError, "no `app = Flask"):              # it asks for something, is called otherwise, or makes no app
                plan({"requirements.txt": "flask\n", "app.py": text})
        self.assertIn("exec gunicorn main:app", dockerfile(plan({"requirements.txt": "flask\n", "a.py": made, "main.py": "from flask import Flask\napp = Flask('x')\n"})))

    def test_what_brings_its_database_up_to_date(self):
        """R14-356. `flask db upgrade` finds an app of its own in app.py and wsgi.py only: elsewhere the image says where it is."""
        made = "from flask import Flask\n\n\ndef create_app():\n    return Flask(__name__)\n"
        flask = {"requirements.txt": "flask==3.1.2\nflask-migrate==4.1.0\npsycopg2-binary==2.9.11\n", "migrations/env.py": "", "migrations/versions/a1_init.py": "x"}
        for files, names in (({"notes/__init__.py": made}, 'FLASK_APP="notes:create_app()"'), ({"app.py": "from flask import Flask\napp = Flask('x')\n"}, 'FLASK_APP="app:app"'),
                             ({"notes/__init__.py": made, ".flaskenv": "FLASK_APP=notes"}, "")):
            p = plan({**flask, **files})
            self.assertEqual([(d["tool"], d["command"]) for d in p["database"]], [("Flask-Migrate", "flask db upgrade")])
            self.assertIn(f" {names}\n", dockerfile(p)) if names else self.assertNotIn("FLASK_APP", dockerfile(p))
        api = {"main.py": "from fastapi import FastAPI\napp = FastAPI()\n", "alembic.ini": "[alembic]\n", "alembic/env.py": "", "alembic/versions/a1_init.py": "x"}
        p = plan({"requirements.txt": "fastapi\nalembic\n", **api})
        self.assertEqual((p["database"][0]["command"], "FLASK_APP" in dockerfile(p)), ("alembic upgrade head", False))
        self.assertEqual(plan({"requirements.txt": "fastapi\nalembic\n", **api}, start="alembic upgrade head && uvicorn main:app")["database"][0]["itself"], "alembic upgrade head")
        self.assertEqual(plan({"requirements.txt": "fastapi\n", "main.py": api["main.py"]})["database"], [])

    def test_what_else_it_is_started_with_changes_no_python_image(self):
        files = {"requirements.txt": "fastapi\ncelery\n", "main.py": "from fastapi import FastAPI\napp = FastAPI()\n"}
        self.assertEqual(r.plan(r.DictTree(files), ".", {}, [["celery", "-A", "work", "worker"], "alembic upgrade head"])["files"], plan(files)["files"])

    def test_home_can_be_written_to(self):
        self.assertRegex(dockerfile(plan({"requirements.txt": "", "main.py": ""})), r"(?m)^ENV PORT=8000 HOST=0\.0\.0\.0 HOME=/tmp$")


class CompiledAndStatic(unittest.TestCase):
    def test_go_builds_a_static_binary_with_a_health_probe(self):
        p = plan({"go.mod": "module x\n\ngo 1.26\n", "cmd/server/main.go": "package main\nfunc main() {}\n"})
        df = dockerfile(p)
        self.assertIn("./cmd/server", df)
        self.assertIn("CGO_ENABLED=0", df)
        self.assertIn(r.IMAGES["static"], df)
        self.assertIn("healthcheck.go", p["files"])
        self.assertEqual(r.healthcheck(p, 8080, "/up")[:2], ["CMD", "/bin/healthcheck"])

    def test_a_binary_starts_beside_the_files_of_its_repository(self):
        """Templates, pages and migrations that it reads when it runs: up to 0.26 the image had the binary alone (R14-352)."""
        for files, sources in (({"go.mod": "module x\n", "main.go": "package main\n"}, "*.go"), ({"Cargo.toml": '[package]\nname = "a"\n', "Cargo.lock": ""}, "*.rs")):
            build, _, run = dockerfile(plan({**files, "templates/a.html": ""})).partition(" AS runtime\n")
            self.assertRegex(build, rf"tar -cf - --exclude=\.git --exclude=node_modules --exclude=\./vendor --exclude=\./target --exclude='{re.escape(sources)}' \. ")
            self.assertTrue(run.startswith("WORKDIR /srv\nCOPY --from=build /out-files ./\nCOPY --from=build /out"), run)      # /srv: uid 10001 can read there
            self.assertIn('ENTRYPOINT ["/app"]', run)

    def test_go_sqlite_needs_cgo_and_glibc(self):
        p = plan({"go.mod": "module x\n\ngo 1.26\nrequire github.com/mattn/go-sqlite3 v1.14.0\n",
                  "main.go": "package main\n"})
        self.assertIn("CGO_ENABLED=1", dockerfile(p))
        self.assertIn(r.IMAGES["cc"], dockerfile(p))

    def test_rust_builds_the_named_binary_locked(self):
        p = plan({"Cargo.toml": '[package]\nname = "srv"\nversion = "0.1.0"\n', "Cargo.lock": "", "src/main.rs": ""})
        self.assertIn("cargo build --release --locked --bin srv", dockerfile(p))

    def test_static_site_folder_and_spa(self):
        for files, root in (({"index.html": ""}, "."), ({"public/index.html": ""}, "public"),
                            ({"site/index.html": "", "site/404.html": ""}, "site")):
            with self.subTest(root=root):
                p = plan(files)
                self.assertEqual(p["stack"], "static")
                self.assertIn("Caddyfile", p["files"])
                self.assertIn("admin off", p["files"]["Caddyfile"])

    def test_caddyfile_has_no_admin_api_and_caches_hashed_assets_only(self):
        c = r.caddyfile(8080, spa=True)
        self.assertIn("admin off", c)
        self.assertIn("auto_https off", c)
        self.assertIn("immutable", c)
        self.assertIn("try_files {path} /index.html", c)
        self.assertNotIn("try_files {path} /index.html", r.caddyfile(8080, spa=False))


class Choice(unittest.TestCase):
    def test_nothing_fits_says_what_to_add(self):
        with self.assertRaisesRegex(r.RecipeError, "package.json, pyproject.toml"):
            plan({"README.md": "x", "data.csv": "1"})
        with self.assertRaisesRegex(r.RecipeError, "empty"):
            plan({"a/x.txt": "1"}, context="b")

    def test_context_is_a_sub_folder(self):
        p = plan({"web/package.json": pkg(scripts={"build": "vite build"}, devDependencies={"vite": "7"}),
                  "web/package-lock.json": "{}", "web/index.html": "",
                  "api/go.mod": "module x\n"}, context="web")
        self.assertEqual(p["stack"], "static")
        self.assertEqual(plan({"api/go.mod": "module x\n", "api/main.go": "package main\n"}, context="api")["stack"], "go")
        with self.assertRaisesRegex(r.RecipeError, "no package main"):
            plan({"go.mod": "module x\n", "lib.go": "package lib\n"})

    def test_overrides_are_checked(self):
        for ov in ({"port": 80}, {"port": "3000"}, {"port": True}, {"start": "a\nb"}, {"output": "../x"},
                   {"output": "/etc"}, {"main": "a b"}, {"start": ""}):
            with self.subTest(ov=ov), self.assertRaises(r.RecipeError):
                r.check_overrides(ov)
        self.assertEqual(r.check_overrides({"start": " node a.js ", "unknown": 1}), {"start": "node a.js"})

    def test_version_ranges(self):
        cases = [("", 24), ("24", 24), (">=20", 24), (">=25", 26), ("^22.1", 22), ("~26.0", 26), ("20.x", 22),
                 ("<23", 22), ("22 || 24", 24), ("*", 24)]
        for spec, want in cases:
            with self.subTest(spec=spec):
                self.assertEqual(r._major(spec, r.NODE, r.NODE_DEFAULT)[0], want)
        for spec, want in (("~=3.11", 13), (">=3.14", 14), ("==3.12.*", 12), (">=3.9,<3.13", 12), ("^3.15", 15)):
            with self.subTest(spec=spec):
                self.assertEqual(r._major(spec, r.PYTHON, r.PYTHON_DEFAULT, python=True)[0], want)


class Trees(unittest.TestCase):
    def test_git_tree_reads_blobs_and_never_follows_links(self):
        with tempfile.TemporaryDirectory() as d:
            env = {"PATH": "/usr/bin:/bin", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1", "HOME": d}
            w = Path(d) / "w"
            (w / "src").mkdir(parents=True)
            (w / "package.json").write_text(pkg(scripts={"start": "node a.js"}))
            (w / "src" / "a.js").write_text("x")
            (w / "secret").symlink_to("/etc/hostname")
            for a in (["init", "-q", "-b", "main"], ["add", "-A"],
                      ["-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "x"]):
                subprocess.run(["git", "-C", str(w), *a], check=True, env=env)
            commit = subprocess.run(["git", "-C", str(w), "rev-parse", "HEAD"], capture_output=True, text=True,
                                    env=env).stdout.strip()
            t = r.GitTree(w / ".git", commit, env)
            self.assertEqual(sorted(t.files()), ["package.json", "src/a.js"])
            self.assertIsNone(t.read("secret"))
            self.assertEqual(t.read("src/a.js"), "x")
            self.assertEqual(r.plan(t)["stack"], "node")

    def test_dir_tree_skips_links_and_installed_dependencies(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "node_modules" / "x").mkdir(parents=True)
            (root / "node_modules" / "x" / "package.json").write_text("{}")
            (root / "index.html").write_text("<p>")
            (root / "link.html").symlink_to(root / "index.html")
            self.assertEqual(sorted(r.DirTree(root).files()), ["index.html"])

    def test_large_files_are_not_read(self):
        t = r.DictTree({"package.json": "x" * (r.MAX_READ + 1)})
        self.assertIsNone(t.read("package.json"))


class Eject(unittest.TestCase):
    def test_eject_hands_over_a_dockerfile_that_builds_without_patuvra(self):
        p = plan({"index.html": ""})
        files = r.eject(p)
        self.assertEqual(sorted(files), [".dockerignore", ".patuvra/Caddyfile", "Dockerfile"])
        self.assertNotIn("--from=recipe", files["Dockerfile"])
        self.assertIn("COPY .patuvra/Caddyfile", files["Dockerfile"])
        self.assertIn("It is yours now", files["Dockerfile"])
        self.assertNotIn("To take it over", files["Dockerfile"])

    def test_the_repositorys_dockerignore_is_kept(self):
        p = plan({"index.html": "", ".dockerignore": "secrets/\n"})
        self.assertEqual(p["files"]["Dockerfile.dockerignore"], "secrets/\n")
        self.assertIn(".env", plan({"index.html": ""})["files"]["Dockerfile.dockerignore"])


class WhatIsBehind(unittest.TestCase):
    """tools/recipes/pins.py, which compares the pins with what PyPI, npm and the registries have."""

    def setUp(self):
        spec = importlib.util.spec_from_file_location("recipe_pins", ROOT / "tools/recipes/pins.py")
        self.tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.tool)

    def test_it_looks_at_every_tool(self):
        text = (ROOT / "pctl/recipes.py").read_text()
        self.assertEqual({m[1]: m[2] for m in self.tool.tools(text)}, r.PINS)
        self.assertEqual({m["key"] for m in self.tool.REF.finditer(text)}, set(r.IMAGES))

    def test_a_pnpm_is_compared_with_its_own_major(self):
        there = {"versions": dict.fromkeys(("7.33.7", "8.15.9", "8.15.10", "8.16.0-rc.1", "12.31.0"), {})}
        with mock.patch.object(self.tool, "_get", lambda url, headers=None, method="GET": ({}, json.dumps(there).encode())):
            self.assertEqual(self.tool.newest("pnpm-lock 6", "8.15.9"), "8.15.10")


if __name__ == "__main__":
    unittest.main()
