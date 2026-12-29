"""What kind of app a repository is taken for, by the launch wizard and by `pctl init`, and what of the server that gives it (R14-353)."""
import importlib.util
import json
import re
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
spec = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pctl)
import intel  # noqa: E402
import onboarding  # noqa: E402
import ownimage  # noqa: E402
import recipes  # noqa: E402
import starter  # noqa: E402


def node(scripts: dict, deps: dict, dev: dict | None = None) -> dict:
    return {"package.json": json.dumps({"scripts": scripts, "dependencies": deps, "devDependencies": dev or {}}), "package-lock.json": "{}"}


VITE = {"vite": "7"}
SERVERS = {
    "SvelteKit": (node({"build": "vite build"}, {"@sveltejs/kit": "2"}, {**VITE, "@sveltejs/adapter-node": "5"}), "node", 3000),
    "React Router": (node({"build": "react-router build", "start": "react-router-serve ./build/server/index.js"}, {"@react-router/serve": "7", "react-router": "7"}, VITE), "node", 3000),
    "Express with a page that Vite makes": ({**node({"build": "vite build", "start": "node server.js"}, {"express": "5"}, VITE), "index.html": "<div>", "server.js": ""}, "node", 3000),
    "Next.js": (node({"build": "next build"}, {"next": "16"}), "nextjs", 3000),
    "Flask": ({"requirements.txt": "flask\n", "app.py": "from flask import Flask\napp = Flask('x')\n"}, "python-flask", 8000),
    "Flask with a page": ({"requirements.txt": "flask\n", "app.py": "from flask import Flask\napp = Flask('x')\n", "index.html": "<p>"}, "python-flask", 8000),
    "Go with a page": ({"go.mod": "module example.com/x\n\ngo 1.26\n", "main.go": "package main\nfunc main() {}\n", "index.html": "<p>"}, "go", 8080),
    "Rust": ({"Cargo.toml": '[package]\nname = "srv"\nversion = "0.1.0"\n', "Cargo.lock": "", "src/main.rs": "fn main() {}"}, "rust", 8080),
}
SITES = {"Vite": {**node({"build": "vite build"}, {}, VITE), "index.html": "<div>"}, "a folder": {"index.html": "<p>"}}


class Kind(unittest.TestCase):
    def folder(self, files: dict) -> Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        for rel, text in files.items():
            (Path(tmp.name) / rel).parent.mkdir(parents=True, exist_ok=True)
            (Path(tmp.name) / rel).write_text(text)
        return Path(tmp.name)

    def test_a_server_is_no_site_because_vite_builds_a_part_of_it(self):
        for name, (files, kind, port) in SERVERS.items():
            with self.subTest(name):
                root = self.folder(files)
                det = intel.by_recipe(intel.detect_framework(root), recipes.plan(recipes.DirTree(root)))
                self.assertEqual((det["framework"], det["memory"]), (kind, intel.MEMORY[kind]))
                a = onboarding.analyze(root)
                self.assertEqual((a["framework"], a["port"]), (kind, port))
                self.assertGreaterEqual(a["sizing"]["memory_mib"], 96 if kind in ("go", "rust") else 192)
                self.assertEqual(a["sizing"]["cpus"], 1.0)
                starter.init_project(pctl, root, "shop", True)
                paas = tomllib.loads((root / pctl.PRODUCT["id"] / "apps/shop/paas.toml").read_text())
                self.assertEqual((paas["defaults"]["memory"], paas["port"]), (intel.MEMORY[kind], port))

    def test_a_site_stays_one(self):
        for name, files in SITES.items():
            with self.subTest(name):
                root = self.folder(files)
                det = intel.detect_framework(root)
                self.assertEqual((intel.by_recipe(det, recipes.plan(recipes.DirTree(root))), det["memory"]), (det, "48m"))
                a = onboarding.analyze(root)
                self.assertEqual((a["framework"], a["sizing"]["cpus"]), ("static", 0.25))

    def test_an_image_of_its_own_says_what_it_is(self):
        """.NET with a page that Vite builds: its Dockerfile starts a program."""
        page = {"index.html": "<div>", **node({"build": "vite build"}, {}, VITE)}
        for text, kind in (("FROM node:24 AS b\nRUN npm run build\nFROM nginx:1.29\nCOPY --from=b /app/dist /usr/share/nginx/html\n", "static"), ("FROM caddy:2\nCOPY . /srv\n", "static"),
                           ("FROM nginxinc/nginx-unprivileged:1\nCOPY . /srv\n", "static"),
                           ("FROM mcr.microsoft.com/dotnet/aspnet:10.0\nCOPY . .\nENTRYPOINT [\"dotnet\", \"shop.dll\"]\n", "dockerfile"), ("FROM nginx-proxy-manager:2\n", "dockerfile")):
            with self.subTest(text):
                self.assertEqual(intel.detect_framework(self.folder({**page, "Dockerfile": text}))["framework"], kind)
                self.assertEqual(ownimage.serves_files(ownimage.last_stage(text)), kind == "static")

    def test_a_tool_for_assistants_is_what_its_package_says(self):
        det = {"framework": "mcp-node", "port": 8080, "memory": "128m"}
        self.assertIs(intel.by_recipe(det, {"stack": "node", "framework": "node", "port": 3000, "evidence": []}), det)
        self.assertIs(intel.by_recipe(det, None), det)

    def test_what_pctl_init_says_of_the_databases(self):
        """The code reads both addresses; the migrations are Prisma's."""
        app = node({"start": "node index.js"}, {"express": "5", "@prisma/client": "6"}, {"prisma": "6"})
        read = {"index.js": "new PrismaClient(process.env.DATABASE_URL); connect(process.env.REDIS_URL)\n", "prisma/migrations/001_init/migration.sql": "create table t (id int);\n"}
        for files, off in (({**app, **read}, False), ({**app, **read, "Dockerfile": "FROM node:24-slim\nCMD [\"node\", \"index.js\"]\n"}, True)):
            root = self.folder(files)
            starter.init_project(pctl, root, "shop", True)
            text = (root / pctl.PRODUCT["id"] / "apps/shop/paas.toml").read_text()
            self.assertEqual("release" not in tomllib.loads(text), off, text)
            self.assertNotIn("bindings", tomllib.loads(text))
            on = tomllib.loads(re.sub(r"(?m)^# (?=\[|service|inject|command)", "", text))
            self.assertEqual(on["release"], {"command": [*(["npx"] if off else []), "prisma", "migrate", "deploy"]})
            self.assertEqual({k: v["service"] for k, v in on["bindings"].items()}, {"DATABASE_URL": "shop-db", "REDIS_URL": "shop-cache"})

    def test_a_package_json_that_is_none(self):
        for text in ("[]", '{"dependencies": []}', '{"dependencies": {"next": 5}}', "null"):
            self.assertIn(intel.detect_framework(self.folder({"package.json": text}))["framework"], ("node", "unknown", "nextjs"), text)
        root = self.folder({"package.json": "{"})
        self.assertEqual(onboarding.analyze(root)["framework"], "unknown")
        with self.assertRaisesRegex(pctl.PctlError, "package.json cannot be read: Expecting property name"):
            starter.init_project(pctl, root, "shop", False)


if __name__ == "__main__":
    unittest.main()
