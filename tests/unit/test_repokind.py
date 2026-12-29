"""What a repository is (repokind.py, recipes.plan): apps in other languages with a package.json for their styles, sites that a generator still has
to finish, programs in a folder of files. R14-346: up to 0.26 package.json always won and any index.html was a site."""
import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import recipes as r  # noqa: E402
import repokind as k  # noqa: E402

VITE = {"package.json": json.dumps({"private": True, "scripts": {"dev": "vite", "build": "vite build"}, "devDependencies": {"vite": "^7"}}), "package-lock.json": "{}"}
TAILWIND = {"package.json": json.dumps({"private": True, "scripts": {"build": "tailwindcss -i in.css -o static/out.css"}, "devDependencies": {"@tailwindcss/cli": "4"}}),
            "package-lock.json": "{}"}
DJANGO = {"requirements.txt": "Django==5.2\ngunicorn==23\n", "manage.py": "os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'shop.settings')", "shop/settings.py": "",
          "shop/wsgi.py": "", "templates/index.html": "{% extends 'base.html' %}"}
GO = {"go.mod": "module example.com/x\n\ngo 1.26\n", "main.go": "package main\nfunc main() {}\n"}
RUST = {"Cargo.toml": '[package]\nname = "srv"\nversion = "0.1.0"\n', "Cargo.lock": "", "src/main.rs": "fn main() {}"}
PAGE = "<!doctype html><title>x</title><p>hello</p>"


def package(scripts=None, deps=None, dev=None, **kw) -> dict:
    return {"package.json": json.dumps({"private": True, "scripts": scripts or {}, "dependencies": deps or {}, "devDependencies": dev or {}, **kw}), "package-lock.json": "{}"}


def plan(files: dict, **ov) -> dict:
    return r.plan(r.DictTree(files), ".", ov)


def label(files: dict, **ov) -> str:
    try:
        return plan(files, **ov)["label"]
    except r.RecipeError as e:
        return f"refused: {e}"


class OtherLanguages(unittest.TestCase):
    """package.json brings the styles of an app in another language."""

    def test_what_no_recipe_builds_is_named_and_refused(self):
        for name, files, says in (
                ("laravel", {**VITE, "artisan": "", "composer.json": "{}", "public/index.php": "<?php"}, "a Laravel (PHP) application (artisan)"),
                ("rails", {**TAILWIND, "bin/rails": "", "Gemfile": "gem 'rails'", "public/index.html": PAGE}, "a Ruby on Rails application (bin/rails)"),
                ("phoenix", {**package(deps={"phoenix_html": "file:../deps"}), "mix.exs": ""}, "an Elixir application (mix.exs)"),
                ("wordpress theme", {**package({"start": "wp-scripts start"}, dev={"@wordpress/scripts": "30"}), "index.php": "<?php", "style.css": ""}, "a PHP application (index.php)"),
                ("dotnet", {**package({"build": "esbuild a.js"}), "Shop.sln": "", "src/Shop/Shop.csproj": ""}, "a .NET application (Shop.sln)"),
                ("java", {"pom.xml": "<project/>", "src/main/java/A.java": ""}, "a Java application (pom.xml)"),
                ("jhipster", {**package({"build": "ng build"}, {"@angular/core": "20"}), "pom.xml": "",
                              "angular.json": json.dumps({"projects": {"a": {"architect": {"build": {"options": {"outputPath": "target/classes/static/"}}}}}})}, "a Java application (pom.xml)"),
                ("vite into wwwroot", {**VITE, "index.html": PAGE, "vite.config.ts": "export default {build: {outDir: 'wwwroot'}}", "Shop.csproj": ""}, "a .NET application (Shop.csproj)"),
                ("php", {"composer.json": "{}", "src/A.php": "<?php"}, "a PHP project (composer.json)"), ("ruby", {"Gemfile": "gem 'sinatra'", "app.rb": ""}, "a Ruby project (Gemfile)"),
                ("rack", {"config.ru": "", "Gemfile": ""}, "a Ruby application (config.ru)"), ("gradle", {"build.gradle.kts": ""}, "a Java or Kotlin application (build.gradle.kts)")):
            with self.subTest(name=name):
                got = label(files)
                self.assertTrue(got.startswith(f"refused: this is {says}, and no recipe builds one: add a Dockerfile"), got)

    def test_a_start_line_in_such_a_language(self):
        for line, says in (("heroku-php-apache2 public/", "PHP"), ("bundle exec puma", "Ruby"), ("java -jar target/x.jar", "Java")):
            self.assertIn(f"runs {says}, and no recipe builds that: add a Dockerfile", label({**TAILWIND, "Procfile": f"web: {line}\n"}))

    def test_python_with_its_styles(self):
        for files in ({**TAILWIND, **DJANGO}, {**VITE, **DJANGO}, {**package({"start": "node watch.js", "build": "node b.js"}), **DJANGO}):
            p = plan(files)
            self.assertEqual((p["stack"], p["label"]), ("python", "Django (gunicorn)"))
            df = p["files"]["Dockerfile"]
            self.assertLess(df.index("AS assets-deps"), df.index("AS assets\n"))
            self.assertLess(df.index("npm run build"), df.index("COPY --from=assets /app ./"))
            self.assertIn("RUN rm -rf node_modules", df)
            build = df[df.index("AS build\n"):df.index("AS runtime\n")]
            self.assertNotIn("COPY . .", build)
            self.assertEqual(r.images(p), sorted({r.IMAGES["node:24"], r.IMAGES["python:3.13"]}))

    def test_a_procfile_decides(self):
        flask = {"requirements.txt": "flask\ngunicorn\n", "app.py": "from flask import Flask\napp = Flask(__name__)\n"}
        p = plan({**package({"start": "node x.js"}, {"express": "5"}), **flask, "Procfile": "release: flask db upgrade\nweb: gunicorn app:app\nworker: celery -A app worker\n"})
        self.assertEqual(p["stack"], "python")
        self.assertIn('exec gunicorn app:app"]', p["files"]["Dockerfile"])
        note = next(w for w in p["warnings"] if "Procfile" in w)
        self.assertIn("release (flask db upgrade)", note)
        self.assertIn("worker (celery -A app worker)", note)
        self.assertEqual(plan({**package({"start": "node x.js"}), **flask, "Procfile": "web: npm start\n"})["stack"], "node")
        self.assertEqual(plan({**package({"build": "x"}), **GO, "Procfile": "web: bin/x\n"})["stack"], "go")

    def test_go_and_rust_with_their_styles(self):
        for files, stack in (({**TAILWIND, **GO}, "go"), ({**TAILWIND, **RUST}, "rust"), ({**VITE, **GO}, "go"), ({**package(dev={"vitepress": "1"}), **RUST}, "rust")):
            p = plan(files)
            self.assertEqual(p["stack"], stack)
            built = "build" in json.loads(files["package.json"]).get("scripts", {})
            self.assertEqual("COPY --from=assets /app ./" in p["files"]["Dockerfile"], built)
            self.assertEqual("COPY . .\n" in p["files"]["Dockerfile"][p["files"]["Dockerfile"].index("AS build\n"):], not built)

    def test_a_node_app_stays_one_whatever_lies_beside_it(self):
        for name, files in (("next and python", {**package({"build": "next build"}, {"next": "15"}), "requirements.txt": "pandas\n"}),
                            ("express and django", {**package({"start": "node s.js"}, {"express": "5"}), **DJANGO}),
                            ("start script and requirements", {**package({"start": "node s.js"}), "requirements.txt": "requests\n"}),
                            ("start script and go", {**package({"start": "node s.js"}), **GO}), ("nest and java", {**package({"build": "nest build"}, {"@nestjs/core": "11"}), "pom.xml": ""}),
                            ("node start line", {**package({}, {}), "requirements.txt": "x\n", "Procfile": "web: node s.js\n"})):
            with self.subTest(name=name):
                p = plan(files)
                self.assertEqual(p["stack"], "node")
                self.assertTrue(any("neither installs nor runs any of it" in w for w in p["warnings"]), p["warnings"])

    def test_pages_beside_another_program_stay_pages_and_say_so(self):
        p = plan({**package({"build": "react-scripts build", "start": "react-scripts start"}, {"react-scripts": "5"}), "requirements.txt": "flask\n", "app.py": "app = Flask(__name__)"})
        self.assertEqual(p["label"], "Create React App (static, served by Caddy)")
        self.assertIn("To run the Python program instead, set start in [autodeploy.recipe]", " ".join(p["warnings"]))
        with_start = plan({**package({"build": "react-scripts build"}, {"react-scripts": "5"}), "requirements.txt": "flask\n", "app.py": ""}, start="gunicorn app:app")
        self.assertEqual(with_start["stack"], "python")
        self.assertIn("npm run build", with_start["files"]["Dockerfile"])

    def test_a_start_script_for_the_person_who_writes_the_styles_is_not_the_app(self):
        for start in ("webpack serve", "http-server static", "tsc --watch"):
            with self.subTest(start=start):
                files = {**package({"start": start, "build": "node styles.js"}, dev={"webpack": "5", "http-server": "14", "typescript": "5"}), "requirements.txt": "flask\n", "app.py": "from flask import Flask\napp = Flask('x')\n"}
                self.assertEqual(plan(files)["label"], "Flask (gunicorn)")

    def test_nothing_beside_it_means_nothing_is_said(self):
        for files in (package({"start": "node s.js"}), {**VITE, "index.html": PAGE}):
            self.assertFalse(any("the folder also has" in w for w in plan(files)["warnings"]))


class Sites(unittest.TestCase):
    def test_a_site_that_a_generator_has_to_finish(self):
        for name, files, says in (
                ("jekyll", {"_config.yml": "title: x", "_layouts/default.html": "{{ content }}", "index.html": "---\nlayout: default\n---\n{% for p in site.posts %}"}, "it begins with a block of settings"),
                ("jekyll with a page in markdown", {"_config.yml": "remote_theme: x/y\n", "index.md": "# hi"}, "this is a Jekyll site (_config.yml)"),
                ("jekyll by its gems", {"_config.yml": "title: x", "Gemfile": 'gem "github-pages"', "index.md": ""}, "this is a Jekyll site (_config.yml)"),
                ("hugo", {**package({"build": "hugo"}, dev={"postcss": "8"}), "hugo.toml": "", "content/a.md": ""}, "this is a Hugo site (hugo.toml)"),
                ("hugo with modules", {"hugo.yaml": "", "go.mod": "module x\n", "content/a.md": ""}, "this is a Hugo site (hugo.yaml)"),
                ("old hugo", {"config.toml": "", "content/a.md": "", "layouts/index.html": "{{ .Title }}"}, "this is a Hugo site (config.toml)"),
                ("mkdocs", {"mkdocs.yml": "", "requirements.txt": "mkdocs\n", "docs/" "index.md": ""}, "this is a MkDocs site (mkdocs.yml)")):
            with self.subTest(name=name):
                self.assertIn(says, label(files))
                self.assertIn("output in [autodeploy.recipe]", label(files))

    def test_finished_pages_of_such_a_site_are_served(self):
        self.assertEqual(label({"hugo.toml": "", "content/a.md": "", "public/index.html": PAGE}), "Static site (served by Caddy)")
        self.assertEqual(label({"_config.yml": "theme: x", "_site/index.html": PAGE}, output="_site"), "Static site (served by Caddy)")
        p = plan({"_config.yml": "theme: x", "index.html": PAGE})
        self.assertIn("a Jekyll site (_config.yml)", " ".join(p["warnings"]))

    def test_a_page_with_a_templates_tags_is_served_and_named(self):
        p = plan({"index.html": "<p>{% include 'x.html' %}</p>"})
        self.assertIn("{% include 'x.html' %}", " ".join(p["warnings"]))
        self.assertEqual(plan({"index.html": "<p>100 %} {% </p>\n---\nx"})["warnings"], [])

    def test_a_site_with_programs_in_it(self):
        p = plan({"index.html": PAGE, "contact.php": "<?php $password = 'x';", "lib/db.INC": "", "img/a.png": ""})
        self.assertEqual(p["label"], "Static site (served by Caddy)")
        self.assertIn("nothing runs contact.php, lib/db.INC here", " ".join(p["warnings"]))
        self.assertEqual(plan({"index.html": PAGE, "docs/x.php": "", "public/index.html": PAGE}, output="public")["warnings"], [])

    def test_the_pages_beside_an_index_php_stay_a_site(self):
        p = plan({"index.html": PAGE, "index.php": "<?php"})                     # DirectoryIndex: index.html comes first
        self.assertEqual((p["label"], [w for w in p["warnings"] if "PHP application" in w]), ("Static site (served by Caddy)", []))
        self.assertIn("a PHP application", label({"index.php": "<?php", "docs/index.html": PAGE}))

    def test_what_is_not_there_for_visitors(self):
        text = r.caddyfile(8080, False)
        private = re.compile(re.search(r"path_regexp (\(\?i\)\S+)", text).group(1))
        for path in ("/.git/config", "/.env", "/a/.htpasswd", "/contact.php", "/a/B.PHP", "/x.aspx", "/lib/db.inc", "//.env"):
            self.assertRegex(path, private)
        for path in ("/", "/index.html", "/a.b/c.js", "/php/", "/file.php.txt", "/a..b", "/graphics", "/x.incx"):
            self.assertNotRegex(path, private)
        self.assertIn("not path /.well-known/*", text)
        self.assertIn("error @private 404", text)

    def test_tools_that_write_a_site(self):
        for name, pkg, extra, want, out, spa in (
                ("gatsby", package({"start": "gatsby develop", "build": "gatsby build"}, {"gatsby": "5"}), {}, "Gatsby", "public", False),
                ("docusaurus", package({"start": "docusaurus start", "build": "docusaurus build"}, {"@docusaurus/core": "3"}), {}, "Docusaurus", "build", False),
                ("eleventy", package({"start": "eleventy --serve", "build": "eleventy"}, {}, {"@11ty/eleventy": "3"}), {}, "Eleventy", "_site", False),
                ("eleventy elsewhere", package({"build": "eleventy"}, {}, {"@11ty/eleventy": "3"}), {".eleventy.js": "return {dir: {input: 'src', output: 'dist'}}"}, "Eleventy", "dist", False),
                ("eleventy by its command", package({"build": "eleventy --output=www"}, {}, {"@11ty/eleventy": "3"}), {}, "Eleventy", "www", False),
                ("hexo", package({}, {"hexo": "7"}), {}, "Hexo", "public", False),
                ("vitepress", package({"docs:build": "vitepress build docs"}, {}, {"vitepress": "1"}), {}, "VitePress", "docs/.vitepress/dist", False),
                ("vuepress", package({"build": "vuepress build src"}, {}, {"vuepress": "2"}), {}, "VuePress", "src/.vuepress/dist", False),
                ("vue cli", package({"serve": "vue-cli-service serve", "build": "vue-cli-service build"}, {"vue": "3"}, {"@vue/cli-service": "5"}), {"public/index.html": "<%= x %>"}, "Vue CLI", "dist", True),
                ("vue cli elsewhere", package({"build": "vue-cli-service build"}, {"vue": "3"}, {"@vue/cli-service": "5"}), {"vue.config.js": "outputDir: 'out/web'"}, "Vue CLI", "out/web", True),
                ("webpack", package({"start": "webpack serve", "build": "webpack"}, {}, {"webpack": "5", "html-webpack-plugin": "5"}), {"webpack.config.js": "output: { path: path.resolve(__dirname, 'www') }"},
                 "webpack", "www", True),
                ("parcel", package({"start": "parcel src/index.html", "build": "parcel build src/index.html"}, {}, {"parcel": "2"}), {"src/index.html": PAGE}, "Parcel", "dist", True)):
            with self.subTest(name=name):
                p = plan({**pkg, **extra})
                self.assertEqual(p["label"], f"{want} (static, served by Caddy)")
                self.assertIn(f"COPY --from=build /app/{out}/ /srv/", p["files"]["Dockerfile"])
                self.assertIn(f"RUN [ -d {out} ] ||", p["files"]["Dockerfile"])
                self.assertEqual("try_files {path} /index.html" in p["files"]["Caddyfile"], spa)

    def test_the_build_of_a_tool_without_a_build_script(self):
        for pkg, want in ((package({}, {"hexo": "7"}), "npx hexo generate"), (package({"docs:build": "vitepress build docs", "docs:dev": "vitepress dev docs"}, {}, {"vitepress": "1"}), "npm run docs:build"),
                          (package({"generate": "hexo generate", "server": "hexo server"}, {"hexo": "7"}), "npm run generate")):
            self.assertIn(f"NODE_ENV=production {want}\n", plan(pkg)["files"]["Dockerfile"])

    def test_a_bundler_without_a_page_is_no_site(self):
        self.assertIn("refused: ", label(package({"start": "webpack serve", "build": "webpack"}, {}, {"webpack": "5"})))

    def test_gatsbys_own_server_and_docs_beside_a_server_stay(self):
        self.assertEqual(plan(package({"start": "gatsby serve", "build": "gatsby build"}, {"gatsby": "5"}))["stack"], "node")
        self.assertEqual(plan(package({"start": "node s.js", "docs:build": "vitepress build docs"}, {"express": "5"}, {"vitepress": "1"}))["label"], "Node.js (npm start)")

    def test_a_site_with_tools_for_its_author(self):
        self.assertEqual(label({**package({"lint": "prettier -c ."}, dev={"prettier": "3"}), "index.html": PAGE, "app.js": "document.title = 'x'"}), "Static site (served by Caddy)")
        self.assertEqual(plan({**package(), "index.html": PAGE, "server.js": "require('http')"})["stack"], "node")

    def test_a_site_whose_script_writes_its_styles(self):
        p = plan({**package({"build": "tailwindcss -i src/in.css -o public/out.css"}, dev={"@tailwindcss/cli": "4"}), "public/index.html": PAGE})
        self.assertEqual(p["label"], "Built site (static, served by Caddy)")
        df = p["files"]["Dockerfile"]
        self.assertIn("for d in dist build out _site public; do", df)
        self.assertIn("COPY --from=build /site/ /srv/", df)
        self.assertLess(df.index("npm run build"), df.index("rm -rf node_modules"))
        self.assertNotIn("Built site", label({**package({"build": "tailwindcss -i src/in.css -o public/out.css"}, dev={"@tailwindcss/cli": "4"}), "public/index.html": "---\ntitle: x\n---\n<p>x</p>"}))

    def test_a_folder_that_the_start_script_hands_out(self):
        for start, out, spa in (("serve -s www -l 3000", "www", True), ("npx http-server ./public2", "public2", False)):
            p = plan(package({"start": start, "build": "node make.js"}, {"serve": "14"}))
            self.assertIn(f"COPY --from=build /app/{out}/ /srv/", p["files"]["Dockerfile"])
            self.assertEqual("try_files {path} /index.html" in p["files"]["Caddyfile"], spa)
        self.assertEqual(plan(package({"start": "serve -s www"}, {"serve": "14", "express": "5"}))["stack"], "node")

    def test_output_in_the_settings(self):
        self.assertIn("/app/out/web/ /srv/", plan(package({"build": "node make.js"}, {"react": "19"}), output="out/web")["files"]["Dockerfile"])
        self.assertIn("{path} /index.html", plan(package({"build": "node make.js"}, {"react": "19"}), output="out")["files"]["Caddyfile"])
        self.assertIn("{path}/index.html", plan(package({"build": "node make.js"}), output="out")["files"]["Caddyfile"])


class Elsewhere(unittest.TestCase):
    def test_a_repository_of_several_apps_says_where_they_are(self):
        web = {f"frontend/{a}": b for a, b in VITE.items()}
        for files in ({**web, "backend/requirements.txt": "x", "README.md": ""}, {**web, "backend/Dockerfile": "", **package(dev={"husky": "9"})},
                      {**web, "backend/go.mod": "", "pyproject.toml": "[project]\nname='x'\ndependencies=['ruff']\n"}):
            self.assertIn("There is something to build in backend, frontend: set context under [autodeploy] to the one to serve", label(files))
        parts = label({"shop/package.json": "{}", "shop/ui/package.json": "{}", "shop/api/go.mod": "", "blog/index.html": PAGE})
        self.assertIn("There is something to build in blog, shop: set context", parts, "not the parts of one app")
        self.assertNotIn("There is something", label({"README.md": "", "examples/a/package.json": "{}", "docs/" "index.md": "", ".github/x/package.json": "{}"}))

    def test_a_static_site_with_a_script_or_two(self):
        self.assertEqual(label({"index.html": PAGE, "requirements.txt": "requests\n", "scripts/fetch.py": ""}), "Static site (served by Caddy)")
        self.assertIn("nothing says how to start it", label({"requirements.txt": "requests\n", "docs/index.html": PAGE}))


class OddFiles(unittest.TestCase):
    def test_tables_that_are_none(self):
        self.assertEqual(k.table(["node >= 0.8"]), {})
        self.assertEqual(k.table({"a": 1, "b": "2", "c": None}), {"b": "2"})
        for odd in ([], "x", 3, {"start": ["a"]}, None, {"start": {"a": 1}}):
            with self.subTest(odd=odd):
                files = {"package.json": json.dumps({"scripts": odd, "dependencies": odd, "devDependencies": odd, "engines": odd, "workspaces": None, "pnpm": odd, "main": odd}), "a.json": ""}
                self.assertIn("nothing says how to start it", label(files))
        self.assertIn("nothing says how to start it", label({"package.json": "[]"}))
        self.assertEqual(k.angular_folder(r.DictTree({}), {"projects": {"a": 3, "b": {"architect": []}, "c": {"architect": {"build": {"options": {"outputPath": "x/y"}}}}}}), "x/y")


if __name__ == "__main__":
    unittest.main()
