"""Bringing an app over from another platform (pctl/migrate.py, pctl/yamlsub.py, docs/migrate.md): each deploy file
read into a plan, the plan merged into onboarding's proposal, and the strict YAML subset those files are read with."""
import json
import os
import shutil
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ROOT_WITHOUT_SYSTEMD = os.geteuid() == 0 and bool(shutil.which("systemd-run")) and not Path("/run/systemd/system").is_dir()
sys.path.insert(0, str(ROOT / "pctl"))
import autodeploy  # noqa: E402
import jobs  # noqa: E402
import migrate as mg  # noqa: E402
import onboarding as ob  # noqa: E402
import manifest  # noqa: E402
import pctl  # noqa: E402
import yamlsub  # noqa: E402

FLY = """
app = "shop"
primary_region = "fra"
[build]
  dockerfile = "Dockerfile"
[deploy]
  release_command = "bin/rails db:migrate"
  strategy = "canary"
[env]
  RAILS_ENV = "production"
  RAILS_LOG_TO_STDOUT = "1"
[processes]
  app = "bin/rails server -b 0.0.0.0 -p 3000"
  worker = "bundle exec sidekiq"
[http_service]
  internal_port = 3000
  force_https = true
  auto_stop_machines = "stop"
  min_machines_running = 2
  processes = ["app"]
  [[http_service.checks]]
    path = "/up"
    interval = "10s"
[[mounts]]
  source = "storage"
  destination = "/rails/storage"
[[vm]]
  memory = "1gb"
  cpus = 2
"""

RENDER = """
services:
  - type: web
    name: shop
    runtime: node
    plan: standard
    buildCommand: npm ci && npm run build
    startCommand: node dist/server.js
    preDeployCommand: npx prisma migrate deploy
    healthCheckPath: /healthz
    numInstances: 3
    region: frankfurt
    domains: [shop.example.com]
    envVars:
      - key: NODE_ENV
        value: production
      - key: DATABASE_URL
        fromDatabase:
          name: shopdb
          property: connectionString
      - key: SESSION_SECRET
        generateValue: true
      - key: STRIPE_KEY
        sync: false
      - fromGroup: shared
  - type: worker
    name: mailer
    startCommand: node dist/mailer.js
  - type: cron
    name: nightly report
    schedule: "0 3 * * *"
    startCommand: node dist/report.js --all
  - type: keyvalue
    name: cache
databases:
  - name: shopdb
"""

APP_JSON = json.dumps({
    "name": "shop", "env": {"NODE_ENV": {"value": "production"}, "SECRET_KEY_BASE": {"generator": "secret"},
                            "STRIPE_API_KEY": {"required": True}, "LOG_LEVEL": "info"},
    "addons": ["heroku-postgresql:essential-0", {"plan": "heroku-redis:mini"}, "papertrail"],
    "formation": {"web": {"quantity": 2, "size": "standard-2x"}},
    "buildpacks": [{"url": "heroku/nodejs"}], "scripts": {"postdeploy": "npm run seed"},
    "cron": [{"command": "node jobs/cleanup.js", "schedule": "*/15 * * * *"}]})
PROCFILE = "web: node server.js\nrelease: npx prisma migrate deploy\nworker: node worker.js\n# comment\n"

KAMAL = """
service: shop
image: acme/shop
servers:
  web:
    - 192.0.2.10
    - 192.0.2.11
  jobs:
    hosts:
      - 192.0.2.12
    cmd: bin/jobs
proxy:
  ssl: true
  host: shop.example.com
  app_port: 3000
  healthcheck:
    path: /up
env:
  clear:
    RAILS_LOG_TO_STDOUT: "1"
    DB_HOST: <%= ENV["DB"] %>
  secret:
    - RAILS_MASTER_KEY
volumes:
  - "shop_storage:/rails/storage"
  - "/srv/uploads:/rails/public/uploads"
accessories:
  db:
    image: postgres:16
  search:
    image: getmeili/meilisearch:v1
"""


class Formats(unittest.TestCase):
    def test_fly(self):
        pl = mg.from_fly(FLY)
        self.assertEqual((pl["port"], pl["health_path"], pl["memory"], pl["cpus"]), (3000, "/up", "1024m", 2.0))
        self.assertEqual(pl["start"], "bin/rails server -b 0.0.0.0 -p 3000")
        self.assertEqual(pl["workers"], {"worker": "bundle exec sidekiq"})
        self.assertEqual(pl["release"], "bin/rails db:migrate")
        self.assertEqual((pl["strategy"], pl["replicas"]), ("canary", 2))
        self.assertEqual(pl["volumes"], [{"name": "storage", "path": "/rails/storage"}])
        self.assertEqual(pl["env"], {"RAILS_ENV": "production", "RAILS_LOG_TO_STDOUT": "1"})
        self.assertTrue(any("auto_stop" in u for u in pl["unsupported"]))
        self.assertTrue(any("primary_region" in u for u in pl["unsupported"]))
        one = mg.from_fly(FLY.replace("[[mounts]]", "[mounts]"))               # the form with one table: up to 0.26 no word of the disk
        self.assertEqual((one["volumes"], one["mapped"]), (pl["volumes"], pl["mapped"]))
        self.assertTrue(pl["volumes"])

    def test_nothing_in_the_file_is_left_out_without_a_word(self):
        said = lambda pl: next((u for u in pl["unsupported"] if u.startswith("not read here: ")), "")  # noqa: E731
        got = said(mg.from_fly('app = "x"\nswap_size_mb = 512\n[mounts]\nsource = "d"\ndestination = "/d"\ninitial_size = "10gb"\n[http_service]\n'
                                    'internal_port = 8080\nforce_https = true\n[[services]]\ninternal_port = 9000\n[[statics]]\nguest_path = "/a"\n'))
        self.assertEqual(got, "not read here: swap_size_mb, mounts.initial_size, services[1]")
        got = said(mg.from_render("services:\n  - type: web\n    name: a\n    startCommand: x\n    disk:\n      name: d\n      mountPath: /d\n      sizeGB: 5\n"
                                       "  - type: pserv\n    name: search\n    image:\n      url: x\n    disk:\n      mountPath: /q\n"))
        self.assertEqual(got, "not read here: services[1].disk.sizeGB, services[2].image, services[2].disk")
        self.assertEqual(said(mg.from_kamal(KAMAL)), "")
        self.assertIn("variables:   RAILS_ENV, RAILS_LOG_TO_STDOUT", mg.human(mg.from_fly(FLY)))

    def test_a_file_of_another_form_is_a_sentence(self):
        for name, text in (("fly.toml", 'build = "x"\n'), ("fly.toml", 'processes = ["a"]\n'), ("railway.json", "[]"), ("netlify.toml", "build = 3\n"),
                           ("app.json", '{"env": ["A"]}')):
            with self.subTest(name), tempfile.TemporaryDirectory() as d:
                (Path(d) / name).write_text(text)
                with self.assertRaisesRegex(mg.MigrateError, f"{name}: not the form"):
                    mg.read_dir(Path(d))

    def test_render(self):
        pl = mg.from_render(RENDER)
        self.assertEqual((pl["start"], pl["build_command"], pl["release"]),
                         ("node dist/server.js", "npm ci && npm run build", "npx prisma migrate deploy"))
        self.assertEqual((pl["health_path"], pl["replicas"], pl["memory"], pl["hosts"]), ("/healthz", 3, "2048m", ["shop.example.com"]))
        self.assertEqual(pl["workers"], {"mailer": "node dist/mailer.js"})
        self.assertEqual(pl["jobs"], {"nightly-report": {"schedule": "0 3 * * *", "command": "node dist/report.js --all"}})
        self.assertEqual(pl["databases"], [{"kind": "postgres", "var": "DATABASE_URL", "name": "shopdb"}])
        self.assertEqual(sorted(pl["secrets"]), ["SESSION_SECRET", "STRIPE_KEY"])
        self.assertEqual(pl["env"], {"NODE_ENV": "production"})
        self.assertTrue(any("shared" in u for u in pl["unsupported"]))

    def test_heroku_and_dokku(self):
        pl = mg.from_heroku(APP_JSON, PROCFILE)
        self.assertEqual((pl["start"], pl["release"], pl["workers"]),
                         ("node server.js", "npx prisma migrate deploy", {"worker": "node worker.js"}))
        self.assertEqual(sorted(pl["secrets"]), ["SECRET_KEY_BASE", "STRIPE_API_KEY"])
        self.assertEqual(pl["env"], {"NODE_ENV": "production", "LOG_LEVEL": "info"})
        self.assertEqual([(d["kind"], d["var"]) for d in pl["databases"]], [("postgres", "DATABASE_URL"), ("valkey", "REDIS_URL")])
        self.assertEqual((pl["replicas"], pl["memory"]), (2, "1024m"))
        self.assertEqual(list(pl["jobs"].values()), [{"schedule": "*/15 * * * *", "command": "node jobs/cleanup.js"}])
        self.assertTrue(any("papertrail" in u for u in pl["unsupported"]))
        self.assertTrue(any("postdeploy" in u for u in pl["unsupported"]))
        self.assertEqual(mg.from_heroku(None, "web: gunicorn app:app\n")["start"], "gunicorn app:app")
        with self.assertRaises(mg.MigrateError):
            mg.from_heroku(None, "# nothing\n")

    def test_kamal(self):
        pl = mg.from_kamal(KAMAL)
        self.assertEqual((pl["port"], pl["health_path"], pl["hosts"], pl["replicas"]), (3000, "/up", ["shop.example.com"], 2))
        self.assertEqual(pl["workers"], {"jobs": "bin/jobs"})
        self.assertEqual(sorted(pl["secrets"]), ["DB_HOST", "RAILS_MASTER_KEY"])         # ERB: not evaluated, set here
        self.assertEqual(pl["env"].get("RAILS_LOG_TO_STDOUT"), "1")
        self.assertEqual([v["name"] for v in pl["volumes"]], ["shop_storage", "uploads"])
        self.assertEqual(pl["databases"], [{"kind": "postgres", "var": "DATABASE_URL", "name": "db"}])
        self.assertTrue(any("ERB" in u for u in pl["unsupported"]))
        self.assertTrue(any("host path" in u for u in pl["unsupported"]))
        self.assertTrue(any("meilisearch" in u for u in pl["unsupported"]))

    def test_railway_and_netlify(self):
        pl = mg.from_railway(json.dumps({"build": {"builder": "NIXPACKS", "buildCommand": "npm run build"},
                                         "deploy": {"startCommand": "npm start", "preDeployCommand": ["npm run migrate"],
                                                    "healthcheckPath": "/health", "numReplicas": 2}}), "railway.json")
        self.assertEqual((pl["start"], pl["release"], pl["health_path"], pl["replicas"]), ("npm start", "npm run migrate", "/health", 2))
        pl = mg.from_railway('[deploy]\nstartCommand = "python main.py"\ncronSchedule = "*/5 * * * *"\n', "railway.toml")
        self.assertEqual(pl["jobs"]["main"], {"schedule": "*/5 * * * *", "command": "python main.py"})
        pl = mg.from_netlify('[build]\ncommand = "npm run build"\npublish = "dist/"\nbase = "site"\n'
                             '[build.environment]\nNODE_VERSION = "22"\n[[redirects]]\nfrom = "/a"\nto = "/b"\n')
        self.assertEqual((pl["build_command"], pl["output"], pl["context"], pl["env"]), ("npm run build", "dist", "site", {"NODE_VERSION": "22"}))
        self.assertTrue(any("redirects" in u for u in pl["unsupported"]))

    def test_helpers(self):
        self.assertEqual(mg.argv("node dist/server.js --port 3000"), ["node", "dist/server.js", "--port", "3000"])
        self.assertEqual(mg.argv("npm ci && npm run build"), ["sh", "-c", "npm ci && exec npm run build"])
        self.assertEqual(mg.argv("echo $HOME"), ["sh", "-c", "exec echo $HOME"])
        self.assertEqual(mg.argv("RAILS_ENV=production rake db:migrate"), ["sh", "-c", "RAILS_ENV=production exec rake db:migrate"])
        self.assertEqual(mg.argv(["a", "b"]), ["a", "b"])
        self.assertIsNone(mg.argv("  "))
        for v, want in (("1gb", "1024m"), ("512MB", "512m"), (1024, "1024m"), ("2 GB", "2048m"), (0.5, "512m"), ("1.5g", "1536m"), ("x", None)):
            self.assertEqual(mg.memory(v), want, v)
        self.assertTrue(mg.is_secret("DATABASE_URL"))
        self.assertFalse(mg.is_secret("PUBLIC_SITE_URL"))
        self.assertFalse(mg.is_secret("LOG_LEVEL"))

    def test_broken_files_are_refused_with_the_reason(self):
        with self.assertRaisesRegex(mg.MigrateError, "fly.toml"):
            mg.from_fly("app = ")
        with self.assertRaisesRegex(mg.MigrateError, "anchors"):
            mg.from_render("services:\n  - &a {type: web}\n")
        with self.assertRaisesRegex(mg.MigrateError, "no web service"):
            mg.from_render("services:\n  - type: worker\n    name: w\n")

    def test_detection_order_and_prefer(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            (root / "Procfile").write_text("web: node a.js\n")
            (root / "fly.toml").write_text(FLY)
            pl = mg.read_dir(root)
            self.assertEqual((pl["kind"], pl["also_found"]), ("fly", ["Procfile"]))
            self.assertEqual(mg.read_dir(root, "heroku")["start"], "node a.js")
            with self.assertRaises(mg.MigrateError):
                mg.read_dir(root, "kamal")
            (root / "fly.toml").unlink()
            (root / "Procfile").unlink()
            self.assertIsNone(mg.read_dir(root))


NODE = {"package.json": json.dumps({"name": "shop", "scripts": {"start": "node server.js", "build": "echo ok"},
                                    "dependencies": {"express": "4.21.0", "pg": "8"}}),
        "package-lock.json": "{}", "server.js": "require('express')().get('/healthz',(q,r)=>r.send('ok')).listen(process.env.PORT)\n"}


class IntoTheProposal(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "repo"
        for rel, content in {**NODE, "Procfile": PROCFILE, "app.json": APP_JSON}.items():
            (self.root / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.root / rel).write_text(content)
        conf = Path(self.tmp.name) / "p.toml"
        conf.write_text(f'[platform]\nstate_dir = "{self.tmp.name}/state"\nrun_dir = "{self.tmp.name}/run"\ndomain = "example.net"\n'
                        'memory_budget = "8g"\n[policy]\nallowed_registries = ["127.0.0.1:5000/", "ghcr.io/acme/"]\n')
        self.ctx = pctl.Ctx(conf)
        self.orig = pctl.status, ob.server_builds
        pctl.status = lambda c: {"host": {"memory_budget": 8 << 30, "committed_app_memory": 0}, "apps": []}
        ob.server_builds = lambda ctx: {"ok": True, "why": "a throwaway VM"}

    def tearDown(self):
        pctl.status, ob.server_builds = self.orig
        self.tmp.cleanup()

    def proposal(self):
        a = ob.analyze(self.root)
        a["build_source"] = ob.build_source("https://github.com/Acme/shop", "main", "", a["dockerfile"], a["recipe"])
        return a, ob.propose(pctl, self.ctx, a, {"name": "shop"})

    def test_the_analysis_says_where_settings_came_from(self):
        a = ob.analyze(self.root)
        self.assertEqual(a["imported"]["kind"], "heroku")
        claim = next(c for c in a["claims"] if c["kind"] == "imported")
        self.assertIn("Heroku", claim["text"])
        self.assertEqual(a["sizing"]["memory"], "1024m")
        kinds = {e["name"]: e["kind"] for e in a["env"]}
        self.assertEqual((kinds["SECRET_KEY_BASE"], kinds["STRIPE_API_KEY"], kinds["LOG_LEVEL"]), ("secret", "secret", "config"))

    def test_merged_files(self):
        a, pr = self.proposal()
        compose = yamlsub.loads(pr["files"]["apps/shop/compose.yaml"])
        paas = tomllib.loads(pr["files"]["apps/shop/paas.toml"])
        self.assertEqual(compose["services"]["worker"]["command"], ["node", "worker.js"])
        self.assertEqual(compose["services"]["worker"]["image"], compose["services"]["web"]["image"])
        self.assertEqual(compose["services"]["worker"]["healthcheck"], {"disable": True})
        self.assertEqual(paas["release"]["command"], ["npx", "prisma", "migrate", "deploy"])
        self.assertEqual(paas["defaults"]["replicas"], 2)
        self.assertEqual(paas["autodeploy"]["also"], ["worker"])
        self.assertEqual(paas["autodeploy"]["recipe"]["start"], "node server.js")
        job = next(iter(paas["jobs"].values()))
        self.assertEqual((job["schedule"], job["command"]), ("*/15 * * * *", ["node", "jobs/cleanup.js"]))
        # the platform's own validators accept what was written
        self.assertEqual(autodeploy.validate("shop", paas["autodeploy"], paas)["also"], ["worker"])
        self.assertEqual(jobs.check(paas, compose, "production")[1], [])
        self.assertEqual(jobs.check_release(paas, compose, "production", False)[1], [])
        self.assertEqual(manifest.replicas_violations({"replicas": paas["defaults"]["replicas"]}, compose, paas), [])
        texts = " | ".join(r["text"] for r in pr["risk"]["items"])
        self.assertIn("DATABASE_URL needs a postgres service", texts)     # none on this server yet
        self.assertIn("not carried over: addon papertrail", texts)
        self.assertIn("SECRET_KEY_BASE", texts)
        self.assertEqual(pr["capacity"]["need"], pctl.parse_size("1024m") * 3 * 2)   # web x2 + worker, blue/green

    def test_a_bound_service_is_used_when_it_exists(self):
        import services
        orig = services.all_services
        services.all_services = lambda ctx: [{"name": "main", "kind": "postgres"}]
        try:
            _, pr = self.proposal()
        finally:
            services.all_services = orig
        paas = tomllib.loads(pr["files"]["apps/shop/paas.toml"])
        self.assertEqual(paas["bindings"]["DATABASE_URL"], {"service": "main", "kind": "postgres", "inject": "env", "scheme": "postgresql"})

    @unittest.skipIf(ROOT_WITHOUT_SYSTEMD, "root without systemd as init (run as a normal user, or on a systemd host)")
    def test_the_policy_accepts_the_merged_proposal(self):
        (self.root / "app.json").write_text(json.dumps({**json.loads(APP_JSON), "addons": []}))
        _, pr = self.proposal()
        self.assertTrue(pr["validation"]["ok"], pr["validation"])


class Yaml(unittest.TestCase):
    def test_subset(self):
        doc = yamlsub.loads("a: |\n  x\n  y\nb: >-\n  f\n  g\nc: 'it''s'\nd: \"q\\\"\\u00e9\"\ne: [1, 2.5, true, null, {k: v}]\n"
                            "f:\n- x\n- y: 1\n  z: 2\ng: ~\nh: \"#x\" # c\n")
        self.assertEqual(doc, {"a": "x\ny\n", "b": "f g", "c": "it's", "d": 'q"é', "e": [1, 2.5, True, None, {"k": "v"}],
                               "f": ["x", {"y": 1, "z": 2}], "g": None, "h": "#x"})
        self.assertEqual(yamlsub.loads(RENDER)["services"][0]["envVars"][1]["fromDatabase"]["name"], "shopdb")

    def test_refused(self):
        for bad in ("a: &x 1\nb: *x\n", "a: !!python/object:os.system x\n", "<<: {a: 1}\n", "a: 1\na: 2\n", "? a\n: b\n",
                    "a: 1\n---\nb: 2\n", "a:\n\tb: 1\n", "a: [1, 2\n", "[" * 100 + "]" * 100, "x" * (yamlsub.LIMIT + 1)):
            with self.subTest(bad=bad[:30]), self.assertRaises(yamlsub.YamlError):
                yamlsub.loads(bad)


if __name__ == "__main__":
    unittest.main()
