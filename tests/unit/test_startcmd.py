"""Start commands as people write them (startcmd.py): what a line runs, and the line that runs it as process 1. Where sh is the judge, sh is asked."""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import startcmd as s  # noqa: E402

PACKAGES = {"cross-env": "7", "nodemon": "3", "tsx": "4", "prisma": "6", "typescript": "5", "@nestjs/cli": "11", "dotenv": "17", "dotenv-cli": "8",
            "@types/node": "24", "@11ty/eleventy": "3", "next": "15"}


class Reading(unittest.TestCase):
    def words(self, line):
        return [(c.joined, c.env, c.words) for c in s.commands(line)]

    def test_plain_commands_and_what_joins_them(self):
        self.assertEqual(self.words("node index.js"), [("", [], ["node", "index.js"])])
        self.assertEqual(self.words("a 'b c' && X=1 Y=\"2 3\" d; e | f & g || h"),
                         [("", [], ["a", "b c"]), ("&&", ["X=1", 'Y="2 3"'], ["d"]), (";", [], ["e"]), ("|", [], ["f"]), ("&", [], ["g"]), ("||", [], ["h"])])

    def test_words_as_sh_cuts_them(self):
        for line in ("node  a.js   --x", "a b\\ c 'd  e' \"f \\\" g\"", "gunicorn app:create\\(\\) -b :80", "a 2>&1 b", "a x=1 'it'\"'\"'s'", "echo a\\;b \"c;d\" 'e&&f'"):
            with self.subTest(line=line):
                out = subprocess.run(["sh", "-c", f'printf "%s\\n" {line.split(None, 1)[1]}'], capture_output=True, text=True).stdout
                want = [w for w in out.splitlines()]
                got = [w for w in s.commands(line)[0].words[1:] if w != "2>&1"]
                self.assertEqual(got, want)

    def test_more_than_plain_commands_is_left_alone(self):
        for line in ("if [ -f x ]; then a; fi", "for i in 1 2; do a; done", "(a; b)", "a `b`", "a $(b)", 'a "$(b)"', 'a "`b`"', "while true; do a; done",
                     "a 'b", 'a "b', "&& a", "a && && b", "a &&", "f() { a; }", "! a", "{ a; }"):
            with self.subTest(line=line):
                self.assertIsNone(s.commands(line))
                self.assertEqual(s.with_exec(line), line)
                self.assertEqual(s.spelled_out(line, {}, {}), line)
                self.assertEqual((s.needed(line, PACKAGES), s.language(line), s.for_development(line), s.served_folder(line), s.managers(line)), ([], None, False, None, set()))

    def test_exec_is_the_program_behind_it(self):
        for line, words, env in (("exec node a.js", ["node", "a.js"], []), ("A=b exec tsx w.ts", ["tsx", "w.ts"], ["A=b"]), ("exec -a x node", ["exec", "-a", "x", "node"], []), ("exec", ["exec"], [])):
            c = s.commands(line)[0]
            self.assertEqual((c.words, c.env, c.takes_over), (words, env, words[0] != "exec"), line)
            self.assertEqual(s.with_exec(line), line, "one is enough")
        self.assertEqual(s.spelled_out("cd x && exec npm run it", {"it": "node a.js"}, {}), "cd x && node a.js")
        self.assertEqual(s.spelled_out("exec nodemon a.js", {}, {}), "exec node a.js")
        self.assertEqual((s.needed("exec tsx a.ts", {"tsx": "4"}), s.managers("exec yarn start"), s.language("exec gunicorn a:b")), (["tsx"], {"yarn"}, "python"))

    def test_a_line_that_ends_in_a_semicolon(self):
        self.assertEqual(self.words("node a.js;"), [("", [], ["node", "a.js"])])
        self.assertEqual(s.with_exec("node a.js;"), "exec node a.js;")


class AsProcessOne(unittest.TestCase):
    """Every line is run by sh: what it printed before is printed still, and the last program has sh's own process."""

    CASES = (("app", True), ("one && app", True), ("one; app", True), ("NAME=value app", True), ("cd sub && app", True), ("A=1 B=2 app x y", True),
             ("one && NAME=v app", True), ("./bin/app", True), ("one || app", False), ("app | cat", False), ("one & app", False), ("exec app", True),
             ("export NAME=v && app", True), ("export NAME=v; app", True))

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(subprocess.run, ["rm", "-r", str(self.d)])
        (self.d / "bin").mkdir()
        (self.d / "sub").mkdir()
        for name, text in (("one", "echo one"), ("app", 'echo "app pid=$$ name=$NAME in=${PWD##*/} $*"')):
            f = self.d / "bin" / name
            f.write_text(f"#!/bin/sh\n{text}\n")
            f.chmod(0o755)

    def run_line(self, line):
        p = subprocess.Popen(["sh", "-c", line], cwd=self.d, env={"PATH": f"{self.d}/bin:{os.environ['PATH']}"}, stdout=subprocess.PIPE, text=True)
        out = p.communicate(timeout=20)[0]
        return p.pid, p.returncode, out

    def test_what_sh_makes_of_it(self):
        for line, first in self.CASES:
            with self.subTest(line=line):
                pid, code, out = self.run_line(s.with_exec(line))
                self.assertEqual(code, 0)
                before = self.run_line(line)[2]
                strip = lambda text: [" ".join(w for w in ln.split() if not w.startswith("pid=")) for ln in text.splitlines()]  # noqa: E731
                as_said = sorted if " & " in line else list             # two at the same moment have no order
                self.assertEqual(as_said(strip(out)), as_said(strip(before)))
                if first and "app" in out:
                    self.assertIn(f"pid={pid} ", out)

    def test_where_exec_goes(self):
        for line, want in (("node a", "exec node a"), ("a && b", "a && exec b"), ("X=1 b", "X=1 exec b"), ("cd x && b", "cd x && exec b"), ("exec b", "exec b"),
                           ("cd x", "cd x"), ("a || b", "a || b"), ("a & b", "a & b"), ("X=1", "X=1"), ("a; b;", "a; exec b;"), ("a &&  X=1  b c", "a &&  X=1  exec b c")):
            self.assertEqual(s.with_exec(line), want)


class SpelledOut(unittest.TestCase):
    SCRIPTS = {"build": "tsc", "serve": "node dist/index.js", "prod": "npm run serve", "migrate": "prisma migrate deploy", "start": "npm run migrate && npm run serve",
               "hooked": "node h.js", "prehooked": "echo", "loop": "npm run loop", "either": "a || b", "both": "a && b", "run": "node run.js", "posted": "x", "postposted": "y"}

    def out(self, line, **kw):
        return s.spelled_out(line, self.SCRIPTS, PACKAGES, **kw)

    def test_scripts_become_their_own_text(self):
        for line, want in (("npm run serve", "node dist/index.js"), ("npm run-script serve", "node dist/index.js"), ("npm start", "prisma migrate deploy && node dist/index.js"),
                           ("yarn start", "prisma migrate deploy && node dist/index.js"), ("pnpm serve", "node dist/index.js"), ("bun run serve", "node dist/index.js"),
                           ("npm run prod", "node dist/index.js"), ("node --run serve", "node dist/index.js"), ("a && npm run both && c", "a && a && b && c"),
                           ("npm run hooked", "npm run hooked"), ("npm run posted", "npm run posted"), ("npm run serve -- --port 1", "npm run serve -- --port 1"),
                           ("npm run either", "npm run either"), ("X=1 npm run serve", "X=1 npm run serve"), ("npm run nowhere", "npm run nowhere"),
                           ("npm test", "npm test"), ("yarn add", "yarn add")):
            with self.subTest(line=line):
                self.assertEqual(self.out(line), want)

    def test_a_script_that_calls_itself_ends(self):
        self.assertIn("npm run loop", self.out("npm run loop"))

    def test_what_only_helps_a_person_is_left_out(self):
        for line, want in (("cross-env NODE_ENV=production node a.js", "NODE_ENV=production node a.js"), ("cross-env-shell A=1 node a", "A=1 node a"),
                           ("nodemon server.js", "node server.js"), ("nodemon ./bin/www", "node ./bin/www"), ("nodemon src/index.ts", "nodemon src/index.ts"),
                           ("nodemon --exec tsx a.ts", "nodemon --exec tsx a.ts"), ("nodemon", "nodemon"), ("npx tsx a.ts", "tsx a.ts"), ("npx --yes tsx a.ts", "tsx a.ts"),
                           ("npx serve dist", "npx serve dist"), ("npx @scope/tool x", "npx @scope/tool x"), ("bunx prisma migrate deploy && b", "prisma migrate deploy && b"),
                           ("uv run gunicorn a:b", "gunicorn a:b"), ("poetry run python x.py", "python x.py"), ("pipenv run x", "x"), ("uv run --frozen x", "uv run --frozen x"),
                           ("X=1 npx tsx a", "X=1 tsx a"), ("nodemon server.mjs --x", "node server.mjs --x")):
            with self.subTest(line=line):
                self.assertEqual(self.out(line), want)

    def test_the_scripts_only(self):
        self.assertEqual(self.out("npm start", all_of_it=False), "prisma migrate deploy && node dist/index.js")
        for line in ("cross-env A=1 node a", "npx tsx a", "nodemon a.js", "uv run x"):
            self.assertEqual(self.out(line, all_of_it=False), line)

    def test_a_line_that_would_grow_without_end_stays(self):
        scripts = {"a": "npm run b && npm run b", "b": "npm run a && npm run a"}
        self.assertLessEqual(len(s.spelled_out("npm run a", scripts, {})), 4000)


class WhatItNeeds(unittest.TestCase):
    def test_programs_and_modules(self):
        for line, want in (("node a.js", []), ("tsx a.ts", ["tsx"]), ("npx prisma migrate deploy && node a", ["prisma"]), ("tsc && node a", ["typescript"]),
                           ("nest start", ["@nestjs/cli"]), ("eleventy", ["@11ty/eleventy"]), ("node -r dotenv/config a.js", ["dotenv"]),
                           ("node --import tsx a.ts", ["tsx"]), ("node --import=tsx/esm a.ts", ["tsx"]), ("node -r ./own.js a", []), ("dotenv -e .env -- tsx a", ["dotenv-cli", "tsx"]),
                           ("unknown x", []), ("./node_modules/.bin/tsx a", ["tsx"]), ("pnpm exec tsx a", ["tsx"]), ("cross-env A=1 node a", ["cross-env"]), ("npm run x", [])):
            with self.subTest(line=line):
                self.assertEqual(s.needed(line, PACKAGES), want)

    def test_node_is_no_package(self):
        self.assertIsNone(s.package_of("node", {"@types/node": "24", "@x/node": "1"}))
        self.assertIsNone(s.package_of("express", {"@types/express": "5"}))

    def test_what_builds_is_told_from_what_serves(self):
        for line, build, want in (("tsc && node d", None, ("node d", "tsc")), ("rimraf d && tsc -p . && node d", None, ("node d", "rimraf d && tsc -p .")),
                                  ("next build && next start", None, ("next start", "next build")), ("npm run x && node d", None, ("npm run x && node d", "")),
                                  ("make all && node d", "make all", ("node d", "make all")), ("tsc; node d", None, ("tsc; node d", "")), ("tsc", "tsc", ("tsc", "")),
                                  ("rimraf d && node x", None, ("rimraf d && node x", "")), ("vite && node x", None, ("vite && node x", "")),
                                  ("tsc -w && node x", None, ("tsc -w && node x", "")), ("prisma generate && node x", None, ("prisma generate && node x", "")),
                                  ("npx tsc && node x", None, ("node x", "npx tsc")), ("node d", "node d", ("node d", ""))):
            with self.subTest(line=line):
                self.assertEqual(s.without_building(line, build), want)

    def test_scripts_of_other_packages(self):
        for line, want in (("npm start -w apps/web", [("apps/web", "start")]), ("npm run start --prefix ./api", [("api", "start")]), ("cd api && npm start", [("api", "start")]),
                           ("yarn --cwd web start", [("web", "start")]), ("pnpm --filter web run start", [("web", "start")]), ("yarn workspace @x/api serve", [("@x/api", "serve")]),
                           ("npm run a --workspace=b", [("b", "a")]), ("npm start", []), ("cd a && node b", []), ("pnpm -C a b", [("a", "b")]), ("npm --prefix", [])):
            with self.subTest(line=line):
                self.assertEqual(s.in_a_package(line), want)


class WhatKind(unittest.TestCase):
    def test_language(self):
        for line, want in (("gunicorn a:b", "python"), ("python3.12 x.py", "python"), ("python manage.py migrate && gunicorn a", "python"), ("node a", None), ("./start.sh", None),
                           ("php artisan serve", "PHP"), ("heroku-php-apache2 web/", "PHP"), ("bundle exec puma", "Ruby"), ("java -jar x.jar", "Java"), ("mix phx.server", "Elixir"),
                           ("dotnet x.dll", ".NET"), ("X=1 /usr/bin/python3 a", "python"), ("npm start", None), ("streamlit run a.py", "python")):
            with self.subTest(line=line):
                self.assertEqual(s.language(line), want)

    def test_node_or_a_program_of_the_project(self):
        for line, want in (("node a", True), ("npm start", True), ("tsx a", True), ("bin/server", False), ("./start.sh", False), ("cd x && node y", True), ("gunicorn x", False)):
            self.assertEqual(s.of_node(line, PACKAGES), want, line)

    def test_servers_for_development(self):
        yes = ("vite", "vite --host", "npx vite", "yarn vite", "pnpm exec vite", "webpack serve --open", "webpack --watch", "webpack-dev-server", "gatsby develop", "eleventy --serve",
               "docusaurus start", "ng serve", "next dev", "astro dev", "parcel index.html", "vue-cli-service serve", "hexo server", "vitepress dev docs", "expo start", "nx serve api",
               "react-scripts start", "live-server", "tsc -w", "npx --yes gatsby develop", "a && vite", "wp-scripts start", "ember serve", "rollup -c --watch")
        no = ("node a", "vite build", "vite preview", "webpack --mode production", "gatsby build", "gatsby serve", "eleventy", "docusaurus serve", "next start", "astro preview",
              "parcel build index.html", "hexo generate", "vitepress build docs", "tsc", "npm start", "yarn run x", "yarn dev", "serve dist", "nodemon a.js", "react-scripts build")
        for line in yes:
            self.assertTrue(s.for_development(line), line)
        for line in no:
            self.assertFalse(s.for_development(line), line)

    def test_servers_of_a_folder(self):
        for line, want in (("serve -s build -l 3000", ("build", True)), ("serve", (".", False)), ("npx serve --single ./dist/", ("dist", True)), ("http-server ./public -p 8080", ("public", False)),
                           ("http-server -p 8080 dist", ("dist", False)), ("vite preview --host", ("", True)), ("sirv public", None), ("npm run build && serve dist", ("dist", False)),
                           ("node a", None), ("serve dist && node a", None), ("serve -C build", ("build", False)), ("http-server -C cert.pem build", ("build", False))):
            with self.subTest(line=line):
                self.assertEqual(s.served_folder(line), want)

    def test_package_managers_in_the_line(self):
        self.assertEqual(s.managers("pnpm migrate && npx x && node y"), {"pnpm", "npx"})
        self.assertEqual(s.managers("node y"), set())


if __name__ == "__main__":
    unittest.main()
