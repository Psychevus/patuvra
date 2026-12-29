"""The recipe of a Node.js project (nodeapp.py): the package manager and its version, where node_modules comes from, and the command it is started with.
Each expectation was seen on a real build (tests/realistic/recipe_builds.py builds them). R14-347 and R14-348."""
import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import nodeapp as n  # noqa: E402
import recipes as r  # noqa: E402

LOCK = {"npm": "package-lock.json", "yarn": "yarn.lock", "pnpm": "pnpm-lock.yaml", "bun": "bun.lock"}


def repo(scripts=None, deps=None, dev=None, pm="npm", lock="", files=None, **kw) -> dict:
    return {"package.json": json.dumps({"private": True, "scripts": scripts or {}, "dependencies": deps or {}, "devDependencies": dev or {}, **kw}),
            LOCK[pm]: lock or ("lockfileVersion: '9.0'\n" if pm == "pnpm" else "{}"), **(files or {})}


def plan(files: dict, runs=(), **ov) -> dict:
    return r.plan(r.DictTree(files), ".", ov, runs)


def dockerfile(p: dict) -> str:
    return p["files"]["Dockerfile"]


def stages(p: dict) -> dict:
    """{stage: its lines}"""
    out, name = {}, ""
    for line in dockerfile(p).splitlines():
        if m := re.match(r"FROM \S+ AS (\S+)", line):
            name = m.group(1)
        if name and line:
            out.setdefault(name, []).append(line)
    return out


def shell(p: dict) -> str:
    """What the image's command tells the shell."""
    words = json.loads(re.search(r"^CMD (.*)$", dockerfile(p), re.M).group(1))
    return words[2] if words[:2] == ["/bin/sh", "-c"] else " ".join(words)


class TheCommand(unittest.TestCase):
    """It is process 1, it names nothing that the image has not, and it writes nothing."""

    def test_word_for_word_where_the_image_has_it_all(self):
        for start, deps, want in (("node server.js", {}, "exec node server.js"), ("NODE_ENV=production node a.js", {}, "NODE_ENV=production exec node a.js"),
                                  ("npm run serve", {}, "exec npm run serve"), ("next start -p 3000", {"next": "15"}, None), ("sirv public", {"sirv-cli": "3"}, "exec sirv public"),
                                  ("prisma migrate deploy && node a.js", {"prisma": "6"}, "prisma migrate deploy && exec node a.js")):
            p = plan(repo({"start": start, "serve": "node b.js"}, deps))
            self.assertEqual(shell(p), want or "next start", start)

    def test_what_is_not_there_is_spelled_out(self):
        for start, dev, want in (("cross-env NODE_ENV=production node a.js", {"cross-env": "7"}, "NODE_ENV=production exec node a.js"),
                                 ("nodemon server.js", {"nodemon": "3"}, "exec node server.js"), ("npm run serve", {"nodemon": "3"}, "exec node b.js")):
            p = plan(repo({"start": start, "serve": "nodemon b.js"}, {"express": "5"}, dev))
            self.assertEqual(shell(p), want)
            self.assertIn("npm ci --no-audit --no-fund --omit=dev", dockerfile(p), "nothing of the development packages is needed")
            self.assertEqual([w for w in p["warnings"] if "development" in w], [])

    def test_a_start_that_needs_a_development_package_keeps_them(self):
        for start, dev, name in (("npx tsx src/server.ts", {"tsx": "4"}, "tsx"), ("ts-node src/server.ts", {"ts-node": "10"}, "ts-node"), ("prisma migrate deploy && node a.js", {"prisma": "6"}, "prisma"),
                                 ("node -r dotenv/config a.js", {"dotenv": "17"}, "dotenv"), ("npm run it", {"tsx": "4"}, "tsx")):
            with self.subTest(start=start):
                p = plan(repo({"start": start, "it": "tsx x.ts"}, {"express": "5"}, dev))
                self.assertNotIn("omit=dev", dockerfile(p))
                self.assertNotIn("prune", dockerfile(p))
                self.assertIn("COPY --from=build /app ./", dockerfile(p))
                self.assertIn(f"needs {name} of the development dependencies", " ".join(p["warnings"]))
                self.assertNotIn("npx", shell(p))

    def test_a_file_that_loads_a_development_package_first(self):
        p = plan(repo({"start": "node index.js"}, {"express": "5"}, {"ts-node": "10"}, files={"index.js": "require('ts-node/register')\nrequire('./src/server')\n"}))
        self.assertIn("needs ts-node of the development dependencies", " ".join(p["warnings"]))
        p = plan(repo({"start": "node index.js"}, {"express": "5"}, {"jest": "30"}, files={"index.js": "// require('jest')\nconst e = require('express')\n"}))
        self.assertIn("--omit=dev", dockerfile(p))

    def test_what_builds_in_the_start_script_builds_in_the_image(self):
        p = plan(repo({"start": "tsc && node dist/index.js"}, {"express": "5"}, {"typescript": "5"}))
        self.assertEqual(shell(p), "exec node dist/index.js")
        self.assertIn("export NODE_ENV=production PATH=/app/node_modules/.bin:$PATH && tsc\n", dockerfile(p), "nobody else puts it into PATH")
        p = plan(repo({"start": "npm run build && node dist/index.js", "build": "tsc"}, {"express": "5"}, {"typescript": "5"}))
        self.assertEqual(shell(p), "exec node dist/index.js")
        self.assertIn("NODE_ENV=production npm run build\n", dockerfile(p))
        self.assertIn("--omit=dev", dockerfile(p))
        p = plan(repo({"start": "node dist/index.js", "prestart": "tsc"}, {"express": "5"}, {"typescript": "5"}))
        self.assertIn("NODE_ENV=production npm run prestart\n", dockerfile(p))
        self.assertNotIn("prestart is not run", " ".join(p["warnings"]))

    def test_a_prestart_that_does_something_else_is_named(self):
        p = plan(repo({"start": "node a.js", "prestart": "node seed.js"}, {"express": "5"}))
        self.assertIn("package.json's prestart is not run (node seed.js)", " ".join(p["warnings"]))

    def test_a_framework_whose_start_script_does_more(self):
        p = plan(repo({"start": "prisma migrate deploy && next start", "build": "next build"}, {"next": "15"}))
        self.assertIn("start script is not used (prisma migrate deploy && next start)", " ".join(p["warnings"]))
        for start in ("next start", "next start -p 3000", "node .next/standalone/server.js", "next dev", ""):
            p = plan(repo({"start": start, "build": "next build"}, {"next": "15"}))
            self.assertNotIn("is not used", " ".join(p["warnings"]), start)

    def test_the_settings_and_the_procfile(self):
        base = repo({"start": "node a.js"}, {"express": "5"})
        self.assertEqual(shell(plan(base, start="node b.js --x")), "exec node b.js --x")
        p = plan({**base, "Procfile": "web: node c.js\n"})
        self.assertEqual((shell(p), "Procfile: web" in p["evidence"]), ("exec node c.js", True))
        self.assertEqual(shell(plan({**base, "Procfile": "web: node c.js\n"}, start="node b.js")), "exec node b.js", "the settings count for more")
        p = plan(repo({"build": "node make.js", "start": "vite"}, {"express": "5"}, files={"Procfile": "web: npm run api\n"}))
        self.assertEqual(shell(p), "exec npm run api")

    def test_a_server_for_development_is_no_start(self):
        for start in ("webpack serve", "nx serve api", "expo start", "ng serve"):
            with self.assertRaises(r.RecipeError) as e:
                plan(repo({"start": start}, {"express": "5"}))
            self.assertIn(f"whose start script ({start}) is a server for the person who writes it: name the command that serves visitors with start in "
                          "[autodeploy.recipe]", str(e.exception))

    def test_home_can_be_written_to(self):
        self.assertRegex(dockerfile(plan(repo({"start": "node a.js"}))), r"(?m)^ENV .* HOME=/tmp\b")


class WhereNodeModulesComesFrom(unittest.TestCase):
    def test_a_plain_project_installs_twice(self):
        p = plan(repo({"start": "node a.js", "build": "tsc"}, {"express": "5"}, {"typescript": "5"}))
        s = stages(p)
        self.assertEqual(list(s), ["deps", "build", "app", "prod-deps", "runtime"])
        self.assertIn('COPY ["package.json", "package-lock.json", "./"]', s["deps"])
        self.assertIn("COPY . .", s["build"])
        self.assertIn("--omit=dev && mkdir -p node_modules", "\n".join(s["prod-deps"]), "a project may have development packages alone, and the folder is copied")

    def test_scripts_of_its_own_install_once_and_prune(self):
        for pm, script, step in (("npm", "prisma generate", "npm prune --omit=dev --no-audit --no-fund"), ("pnpm", "prisma generate", "pnpm prune --prod --ignore-scripts"),
                                 ("yarn", "prisma generate && husky || true", "yarn install --production --frozen-lockfile --ignore-scripts --non-interactive --prefer-offline")):
            with self.subTest(pm=pm):
                p = plan(repo({"start": "node a.js", "postinstall": script}, {"express": "5"}, {"prisma": "6"}, pm=pm))
                s = stages(p)
                self.assertEqual(list(s), ["deps", "build", "app", "runtime"])
                self.assertIn("COPY . .", s["deps"])
                self.assertNotIn("COPY . .", s["build"])
                self.assertTrue(s["app"][-1].endswith(step), s["app"])
                self.assertEqual([ln for ln in s["runtime"] if ln.startswith("COPY")], ["COPY --from=app /app ./"])

    def test_scripts_that_need_no_file_keep_the_cache_of_the_install(self):
        for script in ("husky", "husky install", "husky || true", "npx husky install", "patch-package", "npx only-allow pnpm"):
            s = stages(plan(repo({"start": "node a.js", "prepare": script}, {"express": "5"}, {"husky": "9"}, files={"patches/a+1.0.0.patch": ""})))
            self.assertIn('COPY ["package.json", "package-lock.json", "./"]', s["deps"], script)
            self.assertIn('COPY ["patches/a+1.0.0.patch", "patches/a+1.0.0.patch"]', s["deps"], script)
            self.assertEqual(list(s), ["deps", "build", "app", "runtime"], script)

    def test_generated_code_stays(self):
        for name in ("@prisma/client", "@zenstackhq/runtime"):
            s = stages(plan(repo({"start": "node a.js", "build": "prisma generate && tsc"}, {"express": "5", name: "6"}, {"prisma": "6"})))
            self.assertNotIn("prod-deps", s)
            self.assertIn("npm prune --omit=dev", s["app"][-1])

    def test_packages_that_lie_in_the_repository(self):
        for more in ({"workspaces": ["packages/*"]}, {"deps": {"own": "file:./lib/own"}}, {"deps": {"own": "link:../own"}}, {"deps": {"own": "./own"}}):
            s = stages(plan(repo({"start": "node a.js"}, **more)))
            self.assertIn("COPY . .", s["deps"], more)
            self.assertNotIn("prod-deps", s)
        s = stages(plan(repo({"start": "node a.js"}, pm="pnpm", files={"pnpm-workspace.yaml": "packages:\n  - 'apps/*'\n"})))
        self.assertEqual(list(s), ["deps", "build", "runtime"], "pnpm prunes no workspace")
        s = stages(plan(repo({"start": "node a.js"}, pm="pnpm", files={"pnpm-workspace.yaml": "onlyBuiltDependencies:\n  - esbuild\n"})))
        self.assertIn("prod-deps", s, "a file of settings is no workspace")

    def test_yarn_1_would_take_a_patch_back(self):
        """Its production install puts every changed file of a package back. Seen on a real build: the app ran without its patch."""
        for script in ("patch-package", "husky && patch-package", "node fix.js", "npm run fix"):
            s = stages(plan(repo({"start": "node a.js", "postinstall": script}, {"express": "5"}, pm="yarn")))
            self.assertEqual(list(s), ["deps", "build", "runtime"], script)
            s = stages(plan(repo({"start": "node a.js", "postinstall": script}, {"express": "5"})))
            self.assertIn("npm prune --omit=dev", s["app"][-1], script)

    def test_managers_that_cannot_prune_keep_everything(self):
        for pm, more in (("bun", {}), ("yarn", {"packageManager": "yarn@4.9.2"})):
            s = stages(plan(repo({"start": "node a.js", "postinstall": "node x.js"}, pm=pm, **more)))
            self.assertEqual(list(s), ["deps", "build", "runtime"])

    def test_a_build_that_installs_in_other_folders(self):
        p = plan(repo({"start": "node a.js", "build": "cd client && npm install && npm run build"}, {"express": "5"}))
        self.assertIn("NODE_ENV=production npm_config_include=dev YARN_PRODUCTION=false npm run build", dockerfile(p))
        p = plan(repo({"start": "node a.js", "heroku-postbuild": "npm install --prefix client && npm run build --prefix client"}, {"express": "5"}))
        self.assertIn("NODE_ENV=production npm_config_include=dev YARN_PRODUCTION=false npm run heroku-postbuild", dockerfile(p))
        p = plan(repo({"start": "node a.js", "build": "tsc"}, {"express": "5"}))
        self.assertIn("NODE_ENV=production npm run build", dockerfile(p))

    def test_which_commands_install(self):
        for text, does in (("npm ci", True), ("npm --prefix client install", True), ("cd client && yarn && yarn build", True), ("yarn --cwd client", True), ("pnpm i", True),
                           ("npm run build", False), ("yarn build", False), ("yarn --cwd client build", False), ("echo install; vite build", False), ("", False)):
            with self.subTest(text):
                self.assertEqual(n._installs(text), does)


class WhatTheInstallAsksFor(unittest.TestCase):
    """Git and a compiler are in the image that builds, where something asks for them, and never in the one that runs (R14-354)."""

    def images(self, p: dict) -> dict:
        return {name: image for image, name in re.findall(r"^FROM (\S+) AS (\S+)$", dockerfile(p), re.M)}

    def test_a_package_from_git(self):
        yarn = 'ms@git+https://example.com/ms.git:\n  resolved "git+https://example.com/ms.git#1"\n'
        pnpm = "lockfileVersion: '9.0'\n\n  ms@git+x:\n    resolution: {commit: 1, repo: https://example.com/ms.git, type: git}\n"
        for pm, lock, asks in (("yarn", yarn, True), ("pnpm", pnpm, True), ("yarn", yarn.replace("git+https", "https"), False), ("pnpm", "lockfileVersion: '9.0'\n", False),
                               ("npm", '"resolved": "git+ssh://git@github.com/vercel/ms.git#1"', False), ("npm", '"resolved": "git+https://gitlab.com/a/ms.git#1"', False),
                               ("npm", '"resolved": "git+ssh://git@git.example.com/a/ms.git#1"', True), ("npm", '"resolved": "git+https://example.com/github.com/ms.git#1"', True),
                               ("npm", '"resolved": "git://example.com/ms.git#1"', True), ("yarn", "legit://x digit+https://x\n", False)):
            with self.subTest(pm=pm, lock=lock):
                images = self.images(plan(repo({"start": "node a.js"}, pm=pm, lock=lock)))
                self.assertEqual((images["deps"], images["prod-deps"]), (r.IMAGES["node:24 full" if asks else "node:24"],) * 2)
                self.assertEqual(images["runtime"], r.IMAGES["node:24"])
                self.assertEqual(dockerfile(plan(repo({"start": "node a.js"}, pm=pm, lock=lock))).count(r.GIT_BY_HTTPS), 2 * asks)
        self.assertEqual(self.images(plan({"package.json": repo({"start": "node a.js"}, {"ms": "git+https://github.com/vercel/ms.git"})["package.json"], "yarn.lock": ""}))["deps"],
                         r.IMAGES["node:24"])                                        # the lockfile says what is fetched

    def test_the_owner_asks_for_a_compiler(self):
        for scripts, last in (({}, "prod-deps"), ({"postinstall": "node x.js"}, "app")):
            p = plan(repo({"start": "node a.js", **scripts}, {"pg-native": "3"}), compiler=True)
            self.assertEqual(self.images(p)["runtime"], r.IMAGES["node:24"])
            self.assertIn(f"from=slim,target=/slim mkdir -p {n.LIBRARIES} && find /app/node_modules ", stages(p)[last][-1])
            self.assertIn(f" LD_LIBRARY_PATH={n.LIBRARIES}\n", dockerfile(p))
        kept = plan(repo({"start": "nodemon a.js"}, dev={"nodemon": "3"}), compiler=True)
        self.assertEqual([len(stages(kept)["app"]), stages(kept)["app"][0]], [2, "FROM build AS app"])
        self.assertNotIn("LD_LIBRARY_PATH", dockerfile(plan(repo({"start": "node a.js"}), compiler=False)))

    def test_bun_has_neither(self):
        p = plan(repo({"start": "node a.js"}, pm="bun"), compiler=True)
        self.assertEqual(self.images(p)["deps"], r.IMAGES["bun:1"])
        self.assertRegex(" ".join(p["warnings"]), "Bun's image has neither git nor a compiler")

    def test_styles_for_another_language(self):
        p = plan({"requirements.txt": "flask\npsycopg2\n", "app.py": "from flask import Flask\napp = Flask('x')\n",
                  **repo({"build": "x"}, dev={"x": "git+https://example.com/x.git"}, lock='"resolved": "git+https://example.com/x.git"')})
        self.assertEqual(dockerfile(p).count(" AS slim\n"), 1)                      # two stages of one name are an error
        self.assertEqual(self.images(p)["slim"], r.IMAGES["python:3.13"])


class ItsPackageManager(unittest.TestCase):
    def test_the_pnpm_of_the_lockfile(self):
        for head, extra, want, scripts in (("lockfileVersion: 5.4\n", {}, r.PINS["pnpm-lock 5"], False), ("lockfileVersion: '6.0'\n", {}, r.PINS["pnpm-lock 6"], False),
                                           ("lockfileVersion: '9.0'\n", {}, r.PINS["pnpm-lock 9"], True), ("lockfileVersion: '9.0'\n\n---\nlockfileVersion: '9.0'\n", {}, r.PINS["pnpm-lock 9, newest"], True),
                                           ("lockfileVersion: '9.0'\n", {"pnpm-workspace.yaml": "allowBuilds:\n  esbuild: true\n"}, r.PINS["pnpm-lock 9, newest"], False),
                                           ("lockfileVersion: '9.0'\n", {"pnpm-workspace.yaml": "onlyBuiltDependencies:\n  - esbuild\n"}, r.PINS["pnpm-lock 9"], False),
                                           ("", {}, r.PINS["pnpm-lock 9"], True)):
            with self.subTest(head=head, extra=extra):
                files = repo({"start": "node a.js"}, pm="pnpm", lock=head or "x: 1\n", files=extra)
                self.assertEqual(n.pnpm_for(r.DictTree(files), json.loads(files["package.json"]), r.PINS), (want, scripts))
                df = dockerfile(plan(files))
                self.assertIn(f"corepack prepare pnpm@{want} --activate", df)
                self.assertEqual("--config.dangerouslyAllowAllBuilds=true" in df, scripts)

    def test_a_list_in_package_json_counts(self):
        files = repo({"start": "node a.js"}, pm="pnpm", pnpm={"onlyBuiltDependencies": ["esbuild"]})
        self.assertNotIn("dangerously", dockerfile(plan(files)))

    def test_the_one_that_package_json_names(self):
        df = dockerfile(plan(repo({"start": "node a.js"}, pm="pnpm", packageManager="pnpm@9.12.3+sha512.abc", lock="lockfileVersion: '6.0'\n")))
        self.assertIn("corepack enable pnpm && pnpm install --frozen-lockfile\n", df)
        self.assertNotIn("corepack prepare", df)

    def test_yarn_4_makes_a_node_modules(self):
        for rc, want in ((None, True), ("nodeLinker: pnp\n", True), ("nodeLinker: node-modules\n", False), ("nodeLinker: 'pnpm'\n", False)):
            files = repo({"start": "node a.js"}, {"express": "5"}, pm="yarn", packageManager="yarn@4.9.2", files={".yarnrc.yml": rc} if rc else {})
            df = dockerfile(plan(files))
            self.assertEqual(df.count("CI=1 YARN_NODE_LINKER=node-modules\n"), 2 if want else 0, rc)
            self.assertIn("yarn install --immutable\n", df)
        self.assertNotIn("YARN_NODE_LINKER", dockerfile(plan(repo({"start": "node a.js"}, pm="yarn"))))

    def test_a_lockfile_of_yarn_4_that_no_version_stands_beside(self):
        lock = "# This file is generated by running \"yarn install\"\n\n__metadata:\n  version: 8\n"
        with self.assertRaisesRegex(r.RecipeError, "yarn.lock was written by Yarn 2 or later, and nothing says by which one: run `yarn set version stable`"):
            plan(repo({"start": "node a.js"}, pm="yarn", lock=lock))
        p = plan(repo({"start": "node a.js"}, pm="yarn", lock=lock, files={".yarnrc.yml": "enableTelemetry: false\n"}))
        self.assertIn("Until then Yarn 1 installs whatever version", " ".join(p["warnings"]))
        p = plan(repo({"start": "node a.js"}, pm="yarn", lock=lock, files={".yarnrc.yml": "yarnPath: .yarn/releases/yarn-3.8.7.cjs\n", ".yarn/releases/yarn-3.8.7.cjs": ""}))
        self.assertEqual(p["warnings"], [])
        self.assertIn('COPY [".yarn/releases/yarn-3.8.7.cjs", ".yarn/releases/yarn-3.8.7.cjs"]', dockerfile(p))

    def test_a_start_that_calls_it_finds_it(self):
        workspace = {"pnpm-workspace.yaml": "packages:\n  - 'apps/*'\n", "apps/web/package.json": json.dumps({"name": "web", "scripts": {"start": "node s.js"}})}
        s = stages(plan(repo({"start": "pnpm --filter web start"}, pm="pnpm", files=workspace)))
        runtime = "\n".join(s["runtime"])
        self.assertIn(f"RUN corepack enable pnpm && corepack prepare pnpm@{r.PINS['pnpm-lock 9']} --activate && true", runtime)
        self.assertIn("COREPACK_HOME=/opt/corepack", runtime)
        s = stages(plan(repo({"start": "pnpm --filter web start"}, pm="pnpm", files=workspace, packageManager="pnpm@10.1.0")))
        self.assertIn("RUN corepack enable pnpm && corepack install", "\n".join(s["runtime"]))
        self.assertNotIn("corepack", "\n".join(stages(plan(repo({"start": "node a.js"}, pm="pnpm")))["runtime"]))
        self.assertNotIn("corepack", "\n".join(stages(plan(repo({"start": "npm run a -w b"}, workspaces=["b"])))["runtime"]))

    def test_node_26_brings_neither_yarn_nor_corepack(self):
        files = repo({"start": "yarn --cwd api start"}, pm="yarn", engines={"node": ">=26"}, files={"api/package.json": json.dumps({"scripts": {"start": "node x.js"}})}, workspaces=["api"])
        self.assertIn(f"npm install -g corepack@{r.PINS['corepack']} --no-audit --no-fund >/dev/null && corepack enable yarn && ", "\n".join(stages(plan(files))["runtime"]))

    def test_bun(self):
        p = plan(repo({"start": "bun run src/index.ts"}, {"elysia": "1"}, pm="bun"))
        self.assertIn("bun install --frozen-lockfile", dockerfile(p))
        self.assertEqual(shell(p), "exec bun run src/index.ts")
        files = repo({"start": "bun src/index.ts"}, {"hono": "4"})
        del files["package-lock.json"]
        self.assertIn("bun install", dockerfile(plan(files)), "a project without a lockfile that starts with bun")


class Frameworks(unittest.TestCase):
    def test_next_before_16_reads_its_settings_in_typescript_when_it_starts(self):
        """`next start` installs the compiler where it is missing, and a running app can write nothing: vercel/commerce ended there (R14-348)."""
        def of(version, files=None, **kw):
            return plan(repo({"build": "next build", "start": "next start"}, {"next": version}, {"typescript": "5"}, files={"next.config.ts": "export default {}", **(files or {})}, **kw))
        kept = of("15.5.12")
        self.assertIn("COPY --from=build /app ./", dockerfile(kept))
        self.assertRegex(" ".join(kept["warnings"]), "the start command needs typescript of the development dependencies")
        self.assertIn("AS prod-deps", dockerfile(of("^16.0.0")))
        self.assertIn("AS prod-deps", dockerfile(plan(repo({"build": "next build"}, {"next": "15.5.12"}, {"typescript": "5"}, files={"next.config.mjs": ""}))))
        self.assertNotIn("AS app", dockerfile(of("15.5.12", {"next.config.ts": "export default { output: 'standalone' }"})))

    def test_nest(self):
        nest = {"@nestjs/core": "11"}
        for prod, main in (("node dist/main", "dist/main"), ("node dist/src/main.js", "dist/src/main"), ("", "dist/main"), ("node dist/apps/api/main", "dist/apps/api/main")):
            p = plan(repo({"start": "nest start", "build": "nest build", "start:prod": prod}, nest))
            self.assertEqual(shell(p), f"node {main}")
        p = plan(repo({"start": "nest start", "build": "nest build", "start:prod": "typeorm migration:run && node dist/main"}, nest))
        self.assertIn("start:prod is not used (typeorm migration:run && node dist/main)", " ".join(p["warnings"]))
        p = plan(repo({"start": "node index.js"}, nest, {"ts-node": "8"}, files={"index.js": "require('ts-node/register');\nrequire('./src/main');\n"}))
        self.assertEqual((shell(p), p["label"]), ("exec node index.js", "Node.js (npm start)"))
        with self.assertRaisesRegex(r.RecipeError, "NestJS: package.json has no build script"):
            plan(repo({"start": "nest serve --watch && x serve", "start:dev": "nest start"}, {**nest}, {"nx": "20"}) | {"package.json": json.dumps({"dependencies": nest, "scripts": {}})})

    def test_angular(self):
        ng = {"@angular/core": "20"}
        self.assertEqual(plan(repo({"start": "ng serve", "build": "ng build"}, ng))["label"], "Angular (static, served by Caddy)")
        p = plan(repo({"start": "ng serve", "build": "ng build", "serve:ssr:shop": "node dist/shop/server/server.mjs"}, {**ng, "@angular/ssr": "20", "express": "5"}))
        self.assertEqual((p["label"], shell(p)), ("Angular (server)", "exec node dist/shop/server/server.mjs"))

    def test_react_router_and_remix(self):
        p = plan(repo({"start": "react-router-serve ./build/server/index.js", "build": "react-router build"}, {"@react-router/serve": "7", "react": "19"}, {"vite": "7"}))
        self.assertEqual(shell(p), "exec react-router-serve ./build/server/index.js")
        p = plan(repo({"build": "remix vite:build"}, {"@remix-run/serve": "2"}, {"vite": "5"}))
        self.assertEqual(shell(p), "exec remix-serve ./build/server/index.js")

    def test_a_server_with_vite_in_its_build_stays_a_server(self):
        p = plan(repo({"start": "node server.js", "build": "vite build"}, {"express": "5"}, {"vite": "7"}, files={"index.html": "<div id=root>"}))
        self.assertEqual((p["stack"], shell(p)), ("node", "exec node server.js"))

    def test_finished_files_that_node_hands_out_are_a_site(self):
        p = plan(repo({"start": "vite preview --host", "build": "vite build"}, {}, {"vite": "7"}))
        self.assertEqual(p["label"], "Vite (static, served by Caddy)")

    def test_the_folder_is_looked_at_in_the_build(self):
        df = dockerfile(plan(repo({"build": "vite build"}, {}, {"vite": "7"}, files={"index.html": "x", "vite.config.ts": "build: { outDir: 'www' }"})))
        self.assertIn("RUN [ -d www ] || { echo \"the build wrote no folder www/", df)
        self.assertIn("set output in [autodeploy.recipe] to the folder that it writes", df)

    def test_an_entry_without_a_start_script(self):
        self.assertEqual(shell(plan(repo(deps={"express": "5"}, main="src/app.js", files={"src/app.js": ""}))), "node src/app.js")
        self.assertEqual(shell(plan(repo({"build": "tsc"}, {"express": "5"}, main="dist/server.js"))), "node dist/server.js")
        for files in ({"index.html": "<script src=index.js>", "index.js": "document.body.append(1)"},):
            self.assertEqual(plan(repo(files=files))["stack"], "static")
        with self.assertRaisesRegex(r.RecipeError, "nothing says how to start it"):
            plan(repo({"build": "tsc"}, main="dist/lib.js"))

    def test_a_workspace_names_its_packages(self):
        files = repo({"build": "turbo build"}, workspaces=["apps/*"], files={f"apps/{a}/package.json": json.dumps({"name": a, "scripts": {"start": "node x.js"}}) for a in ("api", "web")})
        with self.assertRaises(r.RecipeError) as e:
            plan(files)
        self.assertIn("it is a workspace of several packages (apps/api, apps/web). Name the one to run with start in [autodeploy.recipe], for example "
                      'start = "npm run start --workspace apps/api"', str(e.exception))
        p = plan(files, start="npm run start --workspace apps/api")
        self.assertEqual(shell(p), "exec npm run start --workspace apps/api")
        self.assertIn("npm prune --omit=dev", dockerfile(p))


class ForAnotherLanguage(unittest.TestCase):
    def test_assets(self):
        tree = r.DictTree(repo({"build": "npm run css", "css": "tailwindcss -i a.css -o b.css"}, dev={"@tailwindcss/cli": "4"}))
        text, evidence, _ = n.assets(r, tree)
        self.assertRegex(text, r"(?s)^FROM \S+ AS assets-deps\n.*FROM assets-deps AS assets\nCOPY \. \.\nRUN [^\n]*NODE_ENV=production npm run build\nRUN rm -rf node_modules\n\n$")
        self.assertEqual(evidence, ["package.json: tailwindcss -i a.css -o b.css"])
        self.assertIsNone(n.assets(r, r.DictTree({"go.mod": ""})))
        self.assertIsNone(n.assets(r, r.DictTree(repo({"start": "x"}))))
        self.assertIsNone(n.assets(r, r.DictTree(repo({"build": "python setup.py"}))))


PRISMA = {"prisma/schema.prisma": "", "prisma/migrations/20260101_init/migration.sql": "create table a (b int);"}
DEPLOY = ["prisma", "migrate", "deploy"]


class WhatElseItIsStartedWith(unittest.TestCase):
    """A release command, a job or a worker runs in the same image: what it needs stays there (R14-356)."""

    def test_a_development_package_that_it_runs_stays(self):
        for run, dev in ((DEPLOY, {"prisma": "6"}), (["npm", "run", "migrate"], {"prisma": "6"}), (["sh", "-c", "A=b exec tsx work.ts"], {"tsx": "4"}), ("knex migrate:latest", {"knex": "3"}),
                         (["node", "--import", "tsx", "work.ts"], {"tsx": "4"}), (["node", "work.js"], {"pino-pretty": "13"}), (["tsx", "work"], {"pino-pretty": "13"})):
            with self.subTest(run=run):
                files = repo({"start": "node a.js", "migrate": "prisma migrate deploy"}, {"express": "5", "tsx" if run[0] == "tsx" else "x": "1"}, dev,
                             files={"work.js": "import x from './lib/log.js'\n", "work.ts": "import {\n  log\n} from './lib/log.js'\n", "lib/log.ts": "import pretty from 'pino-pretty'\n"})
                p = plan(files, [run])
                self.assertNotIn("omit=dev", dockerfile(p))
                self.assertEqual([w for w in p["warnings"] if "development dependencies" in w and w.startswith("`")], p["warnings"])
                self.assertIn("omit=dev", dockerfile(plan(files)), "without it the image has what the app needs, and no more")

    def test_a_package_of_the_app_changes_nothing(self):
        files = repo({"start": "node a.js"}, {"prisma": "6", "tsx": "4", "pg": "8"}, {"vitest": "4"},
                     files={"work.ts": "import pg from 'pg'\nimport type { T } from 'vitest'\n  const late = require('vitest')\nimport fs from 'node:fs'\n"})
        for run in (DEPLOY, ["tsx", "work.ts"], ["node", "dist/work.js"]):
            self.assertEqual(plan(files, [run])["files"], plan(files)["files"], run)

    def test_the_settings_that_a_tool_reads(self):
        files = repo({"start": "node a.js"}, {"prisma": "7"}, {"dotenv": "17"}, files={**PRISMA, "prisma.config.ts": "import 'dotenv/config';\nexport default {}\n"})
        self.assertIn("omit=dev", dockerfile(plan(files)))
        p = plan(files, [DEPLOY])
        self.assertNotIn("omit=dev", dockerfile(p))
        self.assertIn("`prisma migrate deploy` needs dotenv of the development dependencies", p["warnings"][0])

    def test_a_package_manager_that_it_calls(self):
        for pm, run, has in (("pnpm", ["pnpm", "run", "work"], "corepack enable pnpm"), ("pnpm", ["npm", "run", "work"], ""), ("npm", ["npm", "run", "work"], ""), ("yarn", ["yarn", "work"], "")):
            p = plan(repo({"start": "node a.js", "work": "node b.js"}, {"express": "5"}, pm=pm), [run])
            self.assertEqual("corepack" in "\n".join(stages(p)["runtime"]), bool(has), (pm, run))

    def test_a_frameworks_finished_output_has_no_program_and_no_file_of_the_repository(self):
        for name, deps, dev, extra, start, small in (
                ("Next.js", {"next": "16"}, {}, {"next.config.js": "module.exports = {output: 'standalone'}"}, ".next/standalone/server.js", "server.js"),
                ("Nuxt", {"nuxt": "4"}, {}, {}, ".output/server/index.mjs", ".output/server/index.mjs"),
                ("SvelteKit", {"@sveltejs/kit": "2"}, {"@sveltejs/adapter-node": "5"}, {}, "build", "build")):
            files = repo({"build": "x build"}, deps, {**dev, "prisma": "6"}, files={**extra, **PRISMA, "scripts/clean.js": ""})
            with self.subTest(name=name):
                p = plan(files)
                self.assertNotIn("/app ./", dockerfile(p))
                self.assertEqual(shell(p), f"node {small}")
                for run in (DEPLOY, ["node", "scripts/clean.js"], ["node", "scripts/clean"]):
                    p = plan(files, [run])
                    self.assertRegex("\n".join(stages(p)["runtime"]), r"COPY --from=(app|build) /app \./")
                    self.assertEqual(shell(p), f"node {start}")
                self.assertEqual(plan(files, [["node", "-e", "1"], ["sh", "-c", "exit 0"]])["files"], plan(files)["files"])
        text = dockerfile(plan(repo({"build": "next build"}, {"next": "16"}, {"prisma": "6"}, files={"next.config.js": "module.exports = {output: 'standalone'}"}), [DEPLOY]))
        self.assertIn("cp -r public .next/standalone/ && cp -r .next/static .next/standalone/.next/", text)


class ItsDatabase(unittest.TestCase):
    def test_a_build_reaches_none(self):
        for scripts, build, moved in (
                ({"build": "prisma generate && prisma migrate deploy && next build"}, "prisma generate && next build", "prisma migrate deploy"),
                ({"build": "next build", "postbuild": "prisma migrate deploy"}, "next build", "prisma migrate deploy"),
                ({"prebuild": "prisma generate", "build": "tsx lib/db/migrate && next build"}, "prisma generate && next build", "tsx lib/db/migrate"),
                ({"build": "npm run migrate && next build", "migrate": "prisma migrate deploy"}, "next build", "prisma migrate deploy"),
                ({"build": "prisma migrate deploy"}, "", "prisma migrate deploy")):
            with self.subTest(scripts=scripts):
                p = plan(repo(scripts, {"next": "16"}, {"prisma": "6", "tsx": "4"}, files=PRISMA))
                step = next((line for line in stages(p)["build"] if "NODE_ENV=production" in line), "")
                self.assertTrue(step.endswith(f" {build}") if build else not step, step)
                self.assertNotIn("migrate", dockerfile(p))
                self.assertEqual(p["database"][0]["command"], moved)
                self.assertEqual(len([w for w in p["warnings"] if f"`{moved}` is not run in the build" in w]), 1)

    def test_what_the_owner_set_or_a_script_does_otherwise_stays(self):
        for scripts, ov in (({"build": "prisma migrate deploy && next build"}, {"build_command": "prisma migrate deploy && next build"}),
                            ({"build": "prisma migrate deploy || true; next build"}, {}), ({"build": "prisma generate && next build"}, {})):
            p = plan(repo(scripts, {"next": "16"}, {"prisma": "6"}, files=PRISMA), **ov)
            self.assertIn(ov.get("build_command", "npm run build"), dockerfile(p))
            self.assertEqual([w for w in p["warnings"] if "not run in the build" in w], [])

    def test_what_the_project_has(self):
        p = plan(repo({"start": "prisma migrate deploy && node a.js"}, {"prisma": "6"}, files=PRISMA))
        self.assertEqual(p["database"], [{"tool": "Prisma", "dir": "prisma/migrations", "files": 1, "command": "prisma migrate deploy", "itself": "prisma migrate deploy"}])
        self.assertEqual(plan(repo({"start": "node a.js"}, {"pg": "8"}))["database"], [])

    def test_settings_of_prisma_that_ask_for_its_address(self):
        text = "import { env } from 'prisma/config';\nexport default { datasource: { url: env('DATABASE_URL'), shadowDatabaseUrl: env( \"SHADOW_DATABASE_URL\" ) } }\n"
        for path in ("prisma.config.ts", "packages/db/prisma.config.mts", ".config/prisma.ts"):
            p = plan(repo({"build": "prisma generate", "start": "node a.js", "postinstall": "prisma generate"}, {"express": "5"}, {"prisma": "7"}, files={path: text}))
            lines = stages(p)
            env = next(line for line in lines["deps"] if line.startswith("ENV "))
            self.assertIn(" DATABASE_URL=postgresql://none.invalid/none SHADOW_DATABASE_URL=postgresql://none.invalid/none", env)
            self.assertNotIn("none.invalid", "\n".join(lines["runtime"]))
            self.assertIn(f"{path}: the build has a stand-in for DATABASE_URL, SHADOW_DATABASE_URL", p["evidence"])
        for path, text in (("prisma.config.ts", "export default { datasource: { url: process.env.DATABASE_URL } }"), ("src/config.ts", text)):
            self.assertNotIn("none.invalid", dockerfile(plan(repo({"build": "prisma generate", "start": "node a.js"}, {"express": "5"}, {"prisma": "7"}, files={path: text}))))


if __name__ == "__main__":
    unittest.main()
