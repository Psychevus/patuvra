"""Small apps the way people write them, for recipe_builds.py: with install scripts of their own, start scripts that name development tools, packages
that lie in the repository, lockfiles of older package managers, styles that another language's app takes from npm, sites that a generator makes,
and Python programs with a server of their own. The first of them were made after 11 of 16 did not build or not start (R14-347 to R14-350).

Every sample: `files`; `tool`, the command that writes its lockfile; `expect`, the recipe's label. Then what it answers: `pages` {path: text},
`hidden` [paths that nobody may read], `env` for the running container, `settings` as in [autodeploy.recipe].

STORED are apps with a PostgreSQL database whose tables their own tool makes: `release` is the command that has to be proposed for it, run once in the
finished image before the app starts, `url` the variable that has the database's address, `runs` what else is started from the image (R14-356)."""
from __future__ import annotations

import json

SAY = "patuvra-recipe-ok"
NPM = ["npm", "install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"]
PNPM = ["pnpm", "install", "--lockfile-only", "--ignore-scripts"]
YARN = ["yarn", "install", "--ignore-scripts", "--non-interactive"]
YARN4 = ["npx", "-y", "@yarnpkg/cli-dist@4.19.0", "install", "--mode=update-lockfile"]
EXPRESS = {"express": "5.1.0"}
LISTEN = "app.listen(process.env.PORT, '0.0.0.0');\n"
GIT_SERVER = f"const app = require('express')();\napp.get('/', (q, r) => r.send(require('ms')('2 days') === 172800000 ? '{SAY}' : ''));\n{LISTEN}"
SERVER = f"const app = require('express')();\napp.get('/', (q, r) => r.send('{SAY}'));\n{LISTEN}"


def package(scripts: dict | None = None, deps: dict | None = None, dev: dict | None = None, **more) -> str:
    return json.dumps({"name": "sample", "private": True, "scripts": scripts or {}, "dependencies": deps or {}, "devDependencies": dev or {}, **more}, indent=2) + "\n"


def says(what: str) -> str:
    """An Express server that answers with this expression."""
    return SERVER.replace(f"'{SAY}'", what)


SCHEMA = ("generator client {\n  provider = \"prisma-client-js\"\n}\n\ndatasource db {\n  provider = \"sqlite\"\n  url      = env(\"DATABASE_URL\")\n}\n\n"
          "model Note {\n  id Int @id @default(autoincrement())\n  text String\n}\n")
PRISMA = {"prisma/schema.prisma": SCHEMA, "index.js": "const { PrismaClient, Prisma } = require('@prisma/client');\nnew PrismaClient();\n"
          + says(f"Object.keys(Prisma.ModelName) == 'Note' ? '{SAY}' : 'no models'")}
MS_PATCH = ("diff --git a/node_modules/ms/index.js b/node_modules/ms/index.js\n--- a/node_modules/ms/index.js\n+++ b/node_modules/ms/index.js\n@@ -1,3 +1,4 @@\n"
            f"+module.exports.said = '{SAY}';\n /**\n  * Helpers.\n  */\n")
PAGE = f"<!doctype html><html><head><title>t</title></head><body><p>{SAY}</p></body></html>\n"
CSS_IN = "@import 'tailwindcss';\n.said { color: rebeccapurple; }\n"
TAILWIND = {"@tailwindcss/cli": "4.1.13", "tailwindcss": "4.1.13"}
DJANGO = {
    "manage.py": "import os, sys\nif __name__ == '__main__':\n    os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'shop.settings')\n"
                 "    from django.core.management import execute_from_command_line\n    execute_from_command_line(sys.argv)\n",
    "shop/__init__.py": "",
    "shop/settings.py": "from pathlib import Path\nBASE_DIR = Path(__file__).resolve().parent.parent\nSECRET_KEY = 'x'\nDEBUG = False\nALLOWED_HOSTS = ['*']\n"
                        "ROOT_URLCONF = 'shop.urls'\nINSTALLED_APPS = ['django.contrib.staticfiles']\nMIDDLEWARE = ['whitenoise.middleware.WhiteNoiseMiddleware']\n"
                        "TEMPLATES = [{'BACKEND': 'django.template.backends.django.DjangoTemplates', 'DIRS': [BASE_DIR / 'templates']}]\n"
                        "STATIC_URL = '/static/'\nSTATICFILES_DIRS = [BASE_DIR / 'static']\nSTATIC_ROOT = BASE_DIR / 'staticfiles'\nDATABASES = {}\n",
    "shop/urls.py": "from django.shortcuts import render\nfrom django.urls import path\nurlpatterns = [path('', lambda r: render(r, 'index.html'))]\n",
    "shop/wsgi.py": "import os\nos.environ.setdefault('DJANGO_SETTINGS_MODULE', 'shop.settings')\nfrom django.core.wsgi import get_wsgi_application\n"
                    "application = get_wsgi_application()\n",
    "templates/index.html": "{% load static %}<!doctype html><link rel=stylesheet href=\"{% static 'app.css' %}\"><p>" + SAY + "</p>\n",
}

NODE = {
    # what the install runs of the project itself
    "husky": {"tool": NPM, "files": {"package.json": package({"start": "node index.js", "prepare": "husky"}, EXPRESS, {"husky": "9.1.7"}), "index.js": SERVER},
              "expect": "Node.js (npm start)"},
    "husky-yarn": {"tool": YARN, "files": {"package.json": package({"start": "node index.js", "prepare": "husky"}, EXPRESS, {"husky": "9.1.7"}), "index.js": SERVER},
                   "expect": "Node.js (yarn start)"},
    "prisma-postinstall": {"tool": NPM, "files": {**PRISMA, "package.json": package({"start": "node index.js", "postinstall": "prisma generate"},
                                                                                    {**EXPRESS, "@prisma/client": "6.19.0"}, {"prisma": "6.19.0"})},
                           "env": {"DATABASE_URL": "file:/tmp/x.db"}, "expect": "Node.js (npm start)"},
    "prisma-build": {"tool": PNPM, "files": {**PRISMA, "package.json": package({"start": "node index.js", "build": "prisma generate"},
                                                                               {**EXPRESS, "@prisma/client": "6.19.0"}, {"prisma": "6.19.0"})},
                     "env": {"DATABASE_URL": "file:/tmp/x.db"}, "expect": "Node.js (pnpm start)"},
    "patched": {"tool": NPM, "files": {"package.json": package({"start": "node index.js", "postinstall": "patch-package"}, {**EXPRESS, "ms": "2.1.3"}, {"patch-package": "8.0.0"}),
                                       "patches/ms+2.1.3.patch": MS_PATCH, "index.js": says("require('ms/index.js').said || require('fs').readFileSync('node_modules/ms/index.js', 'utf8')"
                                                                                           ".includes('patuvra') ? '" + SAY + "' : 'not patched'")},
                "expect": "Node.js (npm start)"},
    "patched-yarn": {"tool": YARN, "files": {"package.json": package({"start": "node index.js", "postinstall": "patch-package"}, {**EXPRESS, "ms": "2.1.3"},
                                                                     {"patch-package": "8.0.0", "postinstall-postinstall": "2.1.0"}),
                                             "patches/ms+2.1.3.patch": MS_PATCH, "index.js": says("require('fs').readFileSync('node_modules/ms/index.js', 'utf8')"
                                                                                                 ".includes('patuvra') ? '" + SAY + "' : 'not patched'")},
                     "expect": "Node.js (yarn start)"},
    "patched-pnpm": {"tool": PNPM, "files": {"package.json": package({"start": "node index.js"}, {**EXPRESS, "ms": "2.1.3"},
                                                                     pnpm={"patchedDependencies": {"ms@2.1.3": "patches/ms" "@2.1.3.patch"}}),
                                             "patches/ms" "@2.1.3.patch": MS_PATCH.replace("node_modules/ms/", ""),
                                             "index.js": says("require('fs').readFileSync('node_modules/ms/index.js', 'utf8').includes('patuvra') ? '" + SAY + "' : 'not patched'")},
                     "expect": "Node.js (pnpm start)"},
    "native-yarn": {"tool": YARN, "files": {"package.json": package({"start": "node index.js", "prepare": "husky"}, {**EXPRESS, "better-sqlite3": "12.4.1"}, {"husky": "9.1.7"}),
                                            "index.js": "const db = new (require('better-sqlite3'))(':memory:');\n" + says(f"db.prepare(\"select '{SAY}' as x\").get().x")},
                    "expect": "Node.js (yarn start)"},
    # what comes from Git, and what has no ready binary for this Node: each package manager asks for other programs
    "git-npm": {"tool": NPM, "files": {"package.json": package({"start": "node index.js"}, {**EXPRESS, "ms": "github:vercel/ms#2.1.3"}), "index.js": GIT_SERVER}, "expect": "Node.js (npm start)"},
    "git-yarn": {"tool": YARN, "files": {"package.json": package({"start": "node index.js"}, {**EXPRESS, "ms": "git+https://github.com/vercel/ms.git#2.1.3"}), "index.js": GIT_SERVER},
                 "expect": "Node.js (yarn start)"},
    "git-pnpm": {"tool": PNPM, "files": {"package.json": package({"start": "node index.js"}, {**EXPRESS, "ms": "git+https://github.com/vercel/ms.git#2.1.3"}, packageManager="pnpm@10.34.10"),
                                         "index.js": GIT_SERVER}, "expect": "Node.js (pnpm start)"},
    "no-ready-binary": {"tool": NPM, "files": {"package.json": package({"start": "node index.js"}, {**EXPRESS, "unix-dgram": "2.0.6"}),
                                               "index.js": "const u = require('unix-dgram');\n" + says(f"typeof u.createSocket === 'function' ? '{SAY}' : ''")},
                        "settings": {"compiler": True}, "expect": "Node.js (npm start)"},
    "links-to-libpq": {"tool": YARN, "files": {"package.json": package({"start": "node index.js"}, {**EXPRESS, "pg-native": "3.5.2"}),
                                               "index.js": "const P = require('pg-native');\n" + says(f"typeof P === 'function' ? '{SAY}' : ''")},
                       "settings": {"compiler": True}, "expect": "Node.js (yarn start)"},
    # what the start script names
    "nodemon": {"tool": NPM, "files": {"package.json": package({"start": "nodemon index.js"}, EXPRESS, {"nodemon": "3.1.10"}), "index.js": SERVER}, "expect": "Node.js (npm start)"},
    "cross-env": {"tool": NPM, "files": {"package.json": package({"start": "cross-env SAID=" + SAY + " node index.js"}, EXPRESS, {"cross-env": "10.0.0"}),
                                         "index.js": says("process.env.SAID")}, "expect": "Node.js (npm start)"},
    "tsx": {"tool": NPM, "files": {"package.json": package({"start": "npx tsx src/index.ts"}, EXPRESS, {"tsx": "4.20.5"}),
                                   "src/index.ts": SERVER.replace("const app", "const said: string = 'x';\nconst app")}, "expect": "Node.js (npm start)"},
    "tsc-and-node": {"tool": YARN, "files": {"package.json": package({"start": "tsc && node dist/index.js"}, EXPRESS, {"typescript": "5.9.2", "@types/node": "24.5.2"}),
                                             "tsconfig.json": json.dumps({"compilerOptions": {"outDir": "dist", "module": "commonjs", "target": "es2022", "types": ["node"]}, "include": ["src"]}),
                                             "src/index.ts": SERVER.replace("const app", "const said: string = 'x';\nconst app")}, "expect": "Node.js (yarn start)"},
    "scripts-in-scripts": {"tool": NPM, "files": {"package.json": package({"start": "npm run migrate && npm run serve", "migrate": "node migrate.js", "serve": "node index.js"}, EXPRESS),
                                                  "migrate.js": "require('fs').writeFileSync('/tmp/migrated', '" + SAY + "');\n", "index.js": says("require('fs').readFileSync('/tmp/migrated', 'utf8')")},
                           "expect": "Node.js (npm start)"},
    "next-config-ts": {"tool": NPM, "files": {
        "package.json": package({"dev": "next dev", "build": "next build", "start": "next start"}, {"next": "16.5.3", "react": "19.2.3", "react-dom": "19.2.3"},
                                {"typescript": "5.9.2", "@types/node": "24.5.2", "@types/react": "19.1.13"}),
        "next.config.ts": "import type { NextConfig } from 'next';\n\nconst nextConfig: NextConfig = { poweredByHeader: false };\n\nexport default nextConfig;\n",
        "tsconfig.json": json.dumps({"compilerOptions": {"target": "ES2022", "lib": ["dom", "esnext"], "strict": True, "noEmit": True, "module": "esnext", "moduleResolution": "bundler",
                                                         "jsx": "react-jsx", "esModuleInterop": True, "skipLibCheck": True, "isolatedModules": True}, "include": ["**/*.ts", "**/*.tsx"]}),
        "app/layout.tsx": "export default function L({ children }: { children: React.ReactNode }) { return <html><body>{children}</body></html>; }\n",
        "app/page.tsx": f"export const dynamic = 'force-dynamic';\nexport default function P() {{ return <p>{SAY}</p>; }}\n"}, "expect": "Next.js"},
    "next-15-config-ts": {"tool": NPM, "files": {
        "package.json": package({"dev": "next dev", "build": "next build", "start": "next start"}, {"next": "15.5.12", "react": "19.2.3", "react-dom": "19.2.3"},
                                {"typescript": "5.9.2", "@types/node": "24.5.2", "@types/react": "19.1.13"}),
        "next.config.ts": "import type { NextConfig } from 'next';\n\nconst nextConfig: NextConfig = { poweredByHeader: false };\n\nexport default nextConfig;\n",
        "app/layout.tsx": "export default function L({ children }: { children: React.ReactNode }) { return <html><body>{children}</body></html>; }\n",
        "app/page.tsx": f"export const dynamic = 'force-dynamic';\nexport default function P() {{ return <p>{SAY}</p>; }}\n"}, "expect": "Next.js"},
    # packages that lie in the repository
    "npm-workspaces": {"tool": NPM, "files": {
        "package.json": package({"start": "npm start --workspace api"}, workspaces=["packages/*"]),
        "packages/api/package.json": json.dumps({"name": "api", "version": "1.0.0", "scripts": {"start": "node index.js"}, "dependencies": {**EXPRESS, "shared": "1.0.0"}}),
        "packages/api/index.js": says("require('shared')"), "packages/shared/package.json": json.dumps({"name": "shared", "version": "1.0.0", "main": "i.js"}),
        "packages/shared/i.js": f"module.exports = '{SAY}';\n"}, "expect": "Node.js (npm start)"},
    "yarn-workspaces": {"tool": YARN, "files": {
        "package.json": package({"start": "yarn workspace api start"}, workspaces=["packages/*"]),
        "packages/api/package.json": json.dumps({"name": "api", "version": "1.0.0", "scripts": {"start": "node index.js"}, "dependencies": {**EXPRESS, "shared": "1.0.0"}}),
        "packages/api/index.js": says("require('shared')"), "packages/shared/package.json": json.dumps({"name": "shared", "version": "1.0.0", "main": "i.js"}),
        "packages/shared/i.js": f"module.exports = '{SAY}';\n"}, "expect": "Node.js (yarn start)"},
    "pnpm-workspaces": {"tool": PNPM, "files": {
        "package.json": package({"start": "pnpm --filter api start"}), "pnpm-workspace.yaml": "packages:\n  - 'packages/*'\n",
        "packages/api/package.json": json.dumps({"name": "api", "version": "1.0.0", "scripts": {"start": "node index.js"}, "dependencies": {**EXPRESS, "shared": "workspace:*"}}),
        "packages/api/index.js": says("require('shared')"), "packages/shared/package.json": json.dumps({"name": "shared", "version": "1.0.0", "main": "i.js"}),
        "packages/shared/i.js": f"module.exports = '{SAY}';\n"}, "expect": "Node.js (pnpm start)"},
    "file-dependency": {"tool": NPM, "files": {"package.json": package({"start": "node index.js"}, {**EXPRESS, "mine": "file:./lib/mine"}), "index.js": says("require('mine')"),
                                               "lib/mine/package.json": json.dumps({"name": "mine", "version": "1.0.0", "main": "i.js"}), "lib/mine/i.js": f"module.exports = '{SAY}';\n"},
                        "expect": "Node.js (npm start)"},
    "client-and-server": {"tool": NPM, "files": {
        "package.json": package({"start": "node index.js", "heroku-postbuild": "cd client && npm install && npm run build"}, EXPRESS),
        "index.js": f"const express = require('express');\nconst app = express();\napp.use(express.static('client/dist'));\n{LISTEN}",
        "client/package.json": json.dumps({"name": "client", "private": True, "type": "module", "scripts": {"build": "vite build"}, "devDependencies": {"vite": "7.1.5"}}),
        "client/index.html": PAGE}, "expect": "Node.js (npm start)"},
    # the package manager of another time, or another kind
    "pnpm-8": {"tool": ["npx", "-y", "pnpm@8.15.9", "install", "--lockfile-only", "--ignore-scripts"],
               "files": {"package.json": package({"start": "node index.js"}, EXPRESS), "index.js": SERVER}, "expect": "Node.js (pnpm start)"},
    "pnpm-native": {"tool": PNPM, "files": {"package.json": package({"start": "node index.js"}, {**EXPRESS, "better-sqlite3": "12.4.1"}),
                                            "index.js": "const db = new (require('better-sqlite3'))(':memory:');\n" + says(f"db.prepare(\"select '{SAY}' as x\").get().x")},
                    "expect": "Node.js (pnpm start)"},
    "yarn-4": {"tool": YARN4, "files": {"package.json": package({"start": "node index.js"}, EXPRESS, packageManager="yarn@4.19.0"), "index.js": SERVER, "yarn.lock": "",
                                        ".yarnrc.yml": "nodeLinker: node-modules\n"}, "expect": "Node.js (yarn start)"},
    "yarn-4-pnp": {"tool": YARN4, "files": {"package.json": package({"start": "node index.js"}, EXPRESS, packageManager="yarn@4.19.0"), "index.js": SERVER, "yarn.lock": ""},
                   "expect": "Node.js (yarn start)"},
    "bun": {"tool": ["bun", "install", "--ignore-scripts"], "files": {"package.json": package({"start": "bun run src/index.ts"}, {"hono": "4.9.8"}, type="module"),
                                                                     "src/index.ts": "import { Hono } from 'hono';\nconst app = new Hono();\n"
                                                                     f"app.get('/', (c) => c.text('{SAY}'));\nexport default {{ port: Number(process.env.PORT), fetch: app.fetch }};\n"},
            "expect": "Node.js (bun start)"},
}

OTHER = {
    # an app in another language that takes its styles from npm
    "django-tailwind": {"tool": NPM, "files": {**DJANGO, "requirements.txt": "Django==5.2.7\nwhitenoise==6.11.0\ngunicorn==22.0.0\n", "assets/in.css": CSS_IN,
                                               "package.json": package({"build": "tailwindcss -i assets/in.css -o static/app.css --minify"}, dev=TAILWIND)},
                        "pages": {"/": SAY, "/static/app.css": "#639"}, "expect": "Django (gunicorn)"},
    "go-tailwind": {"tool": NPM, "files": {
        "go.mod": "module example.com/hello\n\ngo 1.24\n", "web/in.css": CSS_IN,
        "main.go": "package main\n\nimport (\n\t\"embed\"\n\t\"net/http\"\n\t\"os\"\n)\n\n//go:embed static/app.css\nvar files embed.FS\n\nfunc main() {\n"
                   "\thttp.Handle(\"/static/\", http.FileServerFS(files))\n"
                   f"\thttp.HandleFunc(\"/{{$}}\", func(w http.ResponseWriter, r *http.Request) {{ w.Write([]byte(\"{SAY}\")) }})\n"
                   "\thttp.ListenAndServe(\"0.0.0.0:\"+os.Getenv(\"PORT\"), nil)\n}\n",
        "package.json": package({"build": "tailwindcss -i web/in.css -o static/app.css"}, dev=TAILWIND)}, "pages": {"/": SAY, "/static/app.css": "rebeccapurple"}, "expect": "Go"},
    "go-templates": {"files": {
        "go.mod": "module example.com/hello\n\ngo 1.24\n", "templates/page.html": "{{define \"page\"}}<p>{{.}}</p>{{end}}\n", "static/app.css": "body { color: rebeccapurple }\n",
        "main.go": "package main\n\nimport (\n\t\"html/template\"\n\t\"net/http\"\n\t\"os\"\n)\n\nfunc main() {\n"
                   "\tpages := template.Must(template.ParseGlob(\"templates/*.html\"))\n"
                   "\thttp.Handle(\"/static/\", http.FileServer(http.Dir(\".\")))\n"
                   f"\thttp.HandleFunc(\"/{{$}}\", func(w http.ResponseWriter, r *http.Request) {{ pages.ExecuteTemplate(w, \"page\", \"{SAY}\") }})\n"
                   "\thttp.ListenAndServe(\"0.0.0.0:\"+os.Getenv(\"PORT\"), nil)\n}\n"}, "pages": {"/": SAY, "/static/app.css": "rebeccapurple"}, "expect": "Go"},
    "rust-templates": {"files": {
        "Cargo.toml": "[package]\nname = \"hello\"\nversion = \"0.1.0\"\nedition = \"2021\"\n", "Cargo.lock": "version = 3\n\n[[package]]\nname = \"hello\"\nversion = \"0.1.0\"\n",
        "templates/page.html": f"<p>{SAY}</p>\n",
        "src/main.rs": "use std::io::{Read, Write};\n\nfn main() {\n    let page = std::fs::read_to_string(\"templates/page.html\").expect(\"no template\");\n"
                       "    let l = std::net::TcpListener::bind((\"0.0.0.0\", std::env::var(\"PORT\").unwrap().parse().unwrap())).unwrap();\n"
                       "    for s in l.incoming() {\n        let mut s = s.unwrap();\n        let mut b = [0; 1024];\n        let _ = s.read(&mut b);\n"
                       "        let _ = write!(s, \"HTTP/1.1 200 OK\\r\\nContent-Type: text/html\\r\\nContent-Length: {}\\r\\nConnection: close\\r\\n\\r\\n{}\", page.len(), page);\n    }\n}\n"},
        "expect": "Rust"},
    "flask-procfile": {"tool": NPM, "files": {
        "requirements.txt": "-r requirements/prod.txt\n", "requirements/prod.txt": "flask==3.1.2\ngunicorn==22.0.0\n", "Procfile": "release: python migrate.py\nweb: gunicorn web:app\n",
        "web.py": "import gunicorn\nfrom flask import Flask\napp = Flask(__name__)\n\n" + f"@app.get('/')\ndef root():\n    return '{SAY}' if gunicorn.__version__ == '22.0.0' else gunicorn.__version__\n",
        "assets/in.css": CSS_IN, "package.json": package({"build": "tailwindcss -i assets/in.css -o static/app.css"}, dev=TAILWIND)},
        "pages": {"/": SAY, "/static/app.css": "rebeccapurple"}, "expect": "Python"},
    # what has to be compiled, what comes from Git, and a requirements.txt of two years ago without a word about the Python it is for
    "compiled": {"files": {
        "requirements.txt": "flask==3.1.2\ngunicorn==23.0.0\npsycopg2==2.9.10\nmysqlclient==2.2.7\nitsdangerous @ git+https://github.com/pallets/itsdangerous@2.2.0\n",
        "app.py": "import MySQLdb, itsdangerous, psycopg2\nfrom flask import Flask\napp = Flask(__name__)\n\n\n" "@app.get('/')\ndef root():\n"
                  f"    return '{SAY}' if psycopg2.__libpq_version__ and MySQLdb.get_client_info() else ''\n"}, "expect": "Flask (gunicorn)"},
    "old-pins": {"files": {
        "requirements.txt": "Flask==3.0.0\ngunicorn==21.2.0\npsycopg2-binary==2.9.9\ngreenlet==3.0.1\npandas==2.1.3\nnumpy==1.26.2\n",
        "app.py": "import greenlet, numpy, pandas, psycopg2\nfrom flask import Flask\napp = Flask(__name__)\n\n\n" "@app.get('/')\ndef root():\n"
                  f"    return '{SAY}' if pandas.Series([1, 2]).sum() == 3 else ''\n"}, "expect": "Flask (gunicorn)"},
    "fastapi-factory": {"files": {
        "runtime.txt": "python-3.11.9\n", "requirements.txt": "fastapi==0.104.1\npydantic==2.5.2\n", "app/__init__.py": "",
        "app/main.py": "import sys\nfrom fastapi import FastAPI\nfrom fastapi.responses import PlainTextResponse\n\n\ndef get_application() -> FastAPI:\n    made = FastAPI()\n\n"
                       "    @made.get('/', response_class=PlainTextResponse)\n    def root():\n"
                       f"        return '{SAY}' if sys.version_info[:2] == (3, 11) else sys.version\n\n    return made\n\n\napp = get_application()\n"}, "expect": "FastAPI (uvicorn)"},
    "flask-tutorial": {"files": {
        "pyproject.toml": "[project]\nname = \"flaskr\"\nversion = \"1.0.0\"\ndescription = \"The tutorial's blog\"\ndependencies = [\"flask\"]\n\n"
                          "[build-system]\nrequires = [\"flit_core<4\"]\nbuild-backend = \"flit_core.buildapi\"\n",
        "flaskr/templates/index.html": f"<p>{SAY}</p>\n",
        "flaskr/__init__.py": "from flask import Flask, render_template\n\n\ndef create_app(test_config=None):\n    app = Flask(__name__, instance_relative_config=True)\n\n"
                              "    @app.route('/')\n    def index():\n        return render_template('index.html')\n\n    return app\n"}, "expect": "Flask (gunicorn)"},
    "poetry-old-pins": {"tool": ["poetry", "lock"], "files": {
        "pyproject.toml": "[tool.poetry]\nname = \"site\"\nversion = \"0.1.0\"\ndescription = \"\"\nauthors = []\npackage-mode = false\n\n[tool.poetry.dependencies]\n"
                          "python = \"^3.10\"\nflask = \"3.0.0\"\npsycopg2-binary = \"2.9.9\"\n\n[build-system]\nrequires = [\"poetry-core\"]\nbuild-backend = \"poetry.core.masonry.api\"\n",
        "app.py": "import psycopg2\nfrom flask import Flask\napp = Flask(__name__)\n\n\n" "@app.get('/')\ndef root():\n" + f"    return '{SAY}'\n"}, "expect": "Flask (gunicorn)"},
    # Python programs with a server of their own
    "uv-run": {"tool": ["uv", "lock"], "files": {
        "pyproject.toml": "[project]\nname = \"f\"\nversion = \"0.1.0\"\nrequires-python = \">=3.12\"\ndependencies = [\"flask==3.1.2\", \"gunicorn==23.0.0\"]\n",
        "Procfile": "web: uv run gunicorn web:app\n", "web.py": "from flask import Flask\napp = Flask(__name__)\n\n" f"@app.get('/')\ndef root():\n    return '{SAY}'\n"}, "expect": "Python"},
    "streamlit": {"tool": None, "files": {"requirements.txt": "streamlit==1.52.2\n", "app.py": f"import streamlit as st\n\nst.title('{SAY}')\n"},
                  "pages": {"/": "Streamlit", "/_stcore/health": "ok"}, "expect": "Streamlit"},
    "gradio": {"tool": None, "files": {"requirements.txt": "gradio==5.49.1\n", "app.py": f"import gradio as gr\n\nwith gr.Blocks(title='{SAY}') as demo:\n    gr.Markdown('hello')\n\ndemo.launch()\n"},
               "expect": "Python"},
}

SITES = {
    "eleventy": {"tool": NPM, "files": {"package.json": package({"start": "eleventy --serve", "build": "eleventy"}, dev={"@11ty/eleventy": "3.1.2"}), "index.md": f"# {SAY}\n", "about.md": "# about\n"},
                 "pages": {"/": SAY, "/about/": "about"}, "expect": "Eleventy (static, served by Caddy)"},
    "vitepress": {"tool": NPM, "files": {"package.json": package({"docs:dev": "vitepress dev docs", "docs:build": "vitepress build docs"}, dev={"vitepress": "1.6.4", "vue": "3.5.22"}),
                                         "docs/" "index.md": f"# {SAY}\n", "docs/" "guide.md": "# the guide\n", "docs/.vitepress/config.mjs": "export default { title: 't', cleanUrls: true };\n"},
                  "pages": {"/": SAY, "/guide": "the guide"}, "expect": "VitePress (static, served by Caddy)"},
    "webpack": {"tool": NPM, "files": {
        "package.json": package({"start": "webpack serve", "build": "webpack --mode production"}, dev={"webpack": "5.101.3", "webpack-cli": "6.0.1", "webpack-dev-server": "5.2.2", "html-webpack-plugin": "5.6.4"}),
        "webpack.config.js": "const H = require('html-webpack-plugin');\nmodule.exports = { entry: './src/index.js', plugins: [new H({ title: '" + SAY + "' })] };\n",
        "src/index.js": "document.body.append('x');\n"}, "pages": {"/": SAY, "/some/client/route": SAY}, "expect": "webpack (static, served by Caddy)"},
    # Parcel is not here: 2.16.4 with nothing but itself ends with "Undefined dialect json specified", wherever it is built (December 2026)
    "page-with-tailwind": {"tool": NPM, "files": {"package.json": package({"build": "tailwindcss -i src/in.css -o public/app.css"}, dev=TAILWIND), "src/in.css": CSS_IN, "public/index.html": PAGE},
                           "pages": {"/": SAY, "/app.css": "rebeccapurple"}, "expect": "Built site (static, served by Caddy)"},
    "page-with-programs": {"tool": None, "files": {"index.html": PAGE, "about.html": "<p>about</p>\n", "contact.php": "<?php $password = 'hunter2';\n", "admin/Config.INC": "password=hunter2\n",
                                                   ".env": "PASSWORD=hunter2\n", ".htpasswd": "a:hunter2\n", ".well-known/security.txt": "Contact: mailto:x\n", "img/.keep": ""},
                           "pages": {"/": SAY, "/about": "about", "/.well-known/security.txt": "Contact"},
                           "hidden": ["/contact.php", "/contact.PHP", "/admin/Config.INC", "/.env", "/%2eenv", "//.env", "/.well-known/../.env", "/img/.keep", "/.htpasswd", "/contact.php/x"],
                           "expect": "Static site (served by Caddy)"},
}

PG = {"pg": "8.16.3"}
NOTE = "create table note (id serial primary key, text text not null);\n"
SAID = f"insert into note (text) values ('{SAY}');\n"
READS = "const { Pool } = require('pg');\nconst db = new Pool({ connectionString: process.env.DATABASE_URL });\n"
FROM_PG = READS + SERVER.replace(f"(q, r) => r.send('{SAY}')", "async (q, r) => r.send((await db.query('select text from note')).rows[0].text)")
PRISMA_PG = {"prisma/migrations/migration_lock.toml": "provider = \"postgresql\"\n",
             "prisma/migrations/20260101000000_init/migration.sql": NOTE.replace("note", '"Note"') + SAID.replace("note", '"Note"'),
             "prisma/schema.prisma": SCHEMA.replace("sqlite", "postgresql")}
NEXT = {"next": "16.5.3", "react": "19.2.3", "react-dom": "19.2.3"}
LAYOUT = "export default function L({ children }) { return <html><body>{children}</body></html>; }\n"
DRIZZLE = {"drizzle.config.ts": "import { defineConfig } from 'drizzle-kit';\nexport default defineConfig({ schema: './lib/schema.ts', out: './lib/migrations', dialect: 'postgresql',\n"
                                "  dbCredentials: { url: process.env.POSTGRES_URL! } });\n",
           "lib/schema.ts": "import { pgTable, serial, text } from 'drizzle-orm/pg-core';\nexport const note = pgTable('note', { id: serial('id').primaryKey(), text: text('text').notNull() });\n",
           "lib/migrations/0000_init.sql": NOTE + "--> statement-breakpoint\n" + SAID,
           "lib/migrations/meta/_journal.json": json.dumps({"version": "7", "dialect": "postgresql", "entries": [
               {"idx": 0, "version": "7", "when": 1767225600000, "tag": "0000_init", "breakpoints": True}]})}
DRIZZLE_PAGE = ("import { drizzle } from 'drizzle-orm/node-postgres';\nimport { note } from '../lib/schema';\nexport const dynamic = 'force-dynamic';\n"
                "export default async function P() { const db = drizzle(process.env.POSTGRES_URL!); return <p>{(await db.select().from(note))[0].text}</p>; }\n")
MIGRATE_TS = ("import { drizzle } from 'drizzle-orm/node-postgres';\nimport { migrate } from 'drizzle-orm/node-postgres/migrator';\n"
              "const db = drizzle(process.env.POSTGRES_URL!);\nmigrate(db, { migrationsFolder: './lib/migrations' }).then(() => { console.log('done'); process.exit(0); },\n"
              "  (e) => { console.error(e); process.exit(1); });\n")
TYPES = {"typescript": "5.9.3", "@types/node": "24.10.1", "@types/react": "19.2.7"}
ALEMBIC_ENV = ("import os\nfrom alembic import context\nfrom sqlalchemy import create_engine\nurl = os.environ['DATABASE_URL'].replace('postgresql://', 'postgresql+psycopg://')\n"
               "with create_engine(url).connect() as c:\n    context.configure(connection=c)\n    with context.begin_transaction():\n        context.run_migrations()\n")
VERSION = ("from alembic import op\nrevision = 'a1'\ndown_revision = None\n\n\ndef upgrade():\n    op.execute(\"" + NOTE.strip() + "\")\n"
           "    op.execute(\"" + SAID.strip() + "\")\n\n\ndef downgrade():\n    op.execute('drop table note')\n")

STORED = {
    # the build script that such a project has on Vercel: a build here reaches no database, and the script ended there
    "next-prisma": {"tool": NPM, "url": "DATABASE_URL", "release": "prisma migrate deploy", "files": {
        **PRISMA_PG, "package.json": package({"build": "prisma generate && prisma migrate deploy && next build", "start": "next start"}, {**NEXT, "@prisma/client": "6.19.0"}, {"prisma": "6.19.0"}),
        "next.config.mjs": "export default { output: 'standalone' };\n", "app/layout.jsx": LAYOUT,
        "app/page.jsx": "import { PrismaClient } from '@prisma/client';\nconst db = new PrismaClient();\nexport const dynamic = 'force-dynamic';\n"
                        "export default async function P() { return <p>{(await db.note.findFirst()).text}</p>; }\n"}, "expect": "Next.js (standalone server)"},
    "prisma-7": {"tool": NPM, "url": "DATABASE_URL", "release": "prisma migrate deploy", "files": {
        **PRISMA_PG, "package.json": package({"build": "prisma generate && tsc", "start": "node dist/index.js"},
                                             {**EXPRESS, "@prisma/client": "7.10.1", "@prisma/adapter-pg": "7.10.1", "dotenv": "17.2.3"},
                                             {"prisma": "7.10.1", "typescript": "5.9.3", "@types/node": "24.10.1", "@types/express": "5.0.6"}, type="module"),
        "prisma/schema.prisma": "generator client {\n  provider = \"prisma-client\"\n  output   = \"../src/generated/prisma\"\n}\n\ndatasource db {\n  provider = \"postgresql\"\n}\n\n"
                                "model Note {\n  id Int @id @default(autoincrement())\n  text String\n}\n",
        "prisma.config.ts": "import 'dotenv/config';\nimport { defineConfig, env } from 'prisma/config';\n"
                            "export default defineConfig({ schema: 'prisma/schema.prisma', migrations: { path: 'prisma/migrations' }, datasource: { url: env('DATABASE_URL') } });\n",
        "tsconfig.json": json.dumps({"compilerOptions": {"target": "es2023", "module": "nodenext", "moduleResolution": "nodenext", "outDir": "dist", "rootDir": "src", "strict": True,
                                                         "skipLibCheck": True}, "include": ["src"]}),
        "src/index.ts": "import express from 'express';\nimport { PrismaPg } from '@prisma/adapter-pg';\nimport { PrismaClient } from './generated/prisma/client.js';\n"
                        "const db = new PrismaClient({ adapter: new PrismaPg({ connectionString: process.env.DATABASE_URL! }) });\nconst app = express();\n"
                        "app.get('/', async (q, r) => { r.send((await db.note.findFirst())!.text); });\napp.listen(Number(process.env.PORT), '0.0.0.0');\n"}, "expect": "Node.js (npm start)"},
    "next-drizzle": {"tool": PNPM, "url": "POSTGRES_URL", "release": "drizzle-kit migrate", "files": {
        **DRIZZLE, "package.json": package({"build": "next build", "start": "next start", "db:migrate": "drizzle-kit migrate"}, {**NEXT, **PG, "drizzle-orm": "0.45.4"},
                                           {**TYPES, "drizzle-kit": "0.31.11"}), "app/layout.jsx": LAYOUT, "app/page.tsx": DRIZZLE_PAGE}, "expect": "Next.js"},
    "next-own-script": {"tool": NPM, "url": "POSTGRES_URL", "release": "tsx lib/migrate", "files": {
        **DRIZZLE, "lib/migrate.ts": MIGRATE_TS, "next.config.mjs": "export default { output: 'standalone' };\n", "app/layout.jsx": LAYOUT, "app/page.tsx": DRIZZLE_PAGE,
        "package.json": package({"build": "tsx lib/migrate && next build", "start": "next start"}, {**NEXT, **PG, "drizzle-orm": "0.45.4"},
                                {**TYPES, "drizzle-kit": "0.31.11", "tsx": "4.21.0"})}, "expect": "Next.js (standalone server)"},
    "knex": {"tool": YARN, "url": "DATABASE_URL", "release": "knex migrate:latest", "runs": [["npm", "run", "work"]], "files": {
        "package.json": package({"start": "node index.js", "work": "tsx work.ts"}, {**EXPRESS, **PG, "knex": "3.1.0"}, {"tsx": "4.21.0"}), "index.js": FROM_PG,
        "work.ts": "const said: string = 'worked';\nconsole.log(said);\n",
        "knexfile.js": "module.exports = { client: 'pg', connection: process.env.DATABASE_URL };\n",
        "migrations/20260101000000_init.js": f"exports.up = (k) => k.raw(`{NOTE}{SAID}`);\nexports.down = (k) => k.schema.dropTable('note');\n"}, "expect": "Node.js (yarn start)"},
    "sequelize": {"tool": NPM, "url": "DATABASE_URL", "release": "sequelize db:migrate", "files": {
        "package.json": package({"start": "node index.js"}, {**EXPRESS, **PG, "sequelize": "6.37.7"}, {"sequelize-cli": "6.6.3"}), "index.js": FROM_PG,
        "config/config.json": json.dumps({"production": {"use_env_variable": "DATABASE_URL", "dialect": "postgres"}}),
        "migrations/20260101000000-init.js": "module.exports = { up: async (q) => { " + "".join(f"await q.sequelize.query(`{x.strip()}`); " for x in (NOTE, SAID))
                                             + "}, down: (q) => q.dropTable('note') };\n"}, "expect": "Node.js (npm start)"},
    "flask-migrate": {"tool": None, "url": "DATABASE_URL", "release": "flask db upgrade", "files": {
        "requirements.txt": "flask==3.1.2\nflask-sqlalchemy==3.1.1\nflask-migrate==4.1.0\nsqlalchemy==2.0.44\npsycopg2-binary==2.9.11\n",
        "notes/__init__.py": "import os\nfrom flask import Flask\nfrom flask_migrate import Migrate\nfrom flask_sqlalchemy import SQLAlchemy\ndb = SQLAlchemy()\n\n\n"
                             "def create_app():\n    app = Flask(__name__)\n    app.config['SQLALCHEMY_DATABASE_URI'] = os.environ['DATABASE_URL']\n    db.init_app(app)\n"
                             "    Migrate(app, db)\n    app.route('/')(lambda: db.session.execute(db.text('select text from note')).scalar())\n    return app\n",
        "migrations/alembic.ini": "[alembic]\n", "migrations/env.py": ALEMBIC_ENV.replace("+psycopg", "+psycopg2"), "migrations/versions/a1_init.py": VERSION}, "expect": "Flask (gunicorn)"},
    "alembic": {"tool": None, "url": "DATABASE_URL", "release": "alembic upgrade head", "files": {
        "requirements.txt": "fastapi==0.121.0\nsqlalchemy==2.0.44\nalembic==1.17.1\npsycopg[binary]==3.2.12\n",
        "main.py": "import os\nfrom fastapi import FastAPI\nfrom sqlalchemy import create_engine, text\napp = FastAPI()\n"
                   "db = create_engine(os.environ['DATABASE_URL'].replace('postgresql://', 'postgresql+psycopg://'))\n\n\n" "@app.get('/')\ndef note():\n"
                   "    with db.connect() as c:\n        return c.execute(text('select text from note')).scalar()\n",
        "alembic.ini": "[alembic]\nscript_location = alembic\n", "alembic/env.py": ALEMBIC_ENV, "alembic/versions/a1_init.py": VERSION}, "expect": "FastAPI (uvicorn)"},
    "django-postgres": {"tool": None, "url": "DATABASE_URL", "release": "python manage.py migrate --noinput", "files": {
        **DJANGO, "requirements.txt": "django==5.2.8\nwhitenoise==6.11.0\ndj-database-url==3.0.1\npsycopg[binary]==3.2.12\n", "static/app.css": "p { color: teal }\n",
        "shop/settings.py": DJANGO["shop/settings.py"].replace("DATABASES = {}", "import dj_database_url\nDATABASES = {'default': dj_database_url.config()}")
                            .replace("['django.contrib.staticfiles']", "['django.contrib.staticfiles', 'notes']"),
        "shop/urls.py": "from django.http import HttpResponse\nfrom django.urls import path\nfrom notes.models import Note\nurlpatterns = [path('', lambda r: HttpResponse(Note.objects.first().text))]\n",
        "notes/__init__.py": "", "notes/migrations/__init__.py": "",
        "notes/models.py": "from django.db import models\n\n\nclass Note(models.Model):\n    text = models.TextField()\n\n    class Meta:\n        db_table = 'note'\n",
        "notes/migrations/0001_initial.py": "from django.db import migrations, models\n\n\nclass Migration(migrations.Migration):\n    initial = True\n    operations = [migrations.CreateModel(\n"
                                            "        name='Note', fields=[('id', models.AutoField(primary_key=True)), ('text', models.TextField())], options={'db_table': 'note'}),\n"
                                            f"        migrations.RunSQL(\"{SAID.strip()}\")]\n"}, "expect": "Django (gunicorn)"},
}

APPS: dict[str, dict] = {**NODE, **OTHER, **SITES, **STORED}
