"""Onboarding engine: static analysis of a synthetic repository (no network, no code execution)."""
import importlib.util
import json
import subprocess
import os
import re
import shutil
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
# As root, policy rendering drops privileges through a systemd scope: that needs systemd as init (not a plain container).
ROOT_WITHOUT_SYSTEMD = os.geteuid() == 0 and bool(shutil.which("systemd-run")) and not Path("/run/systemd/system").is_dir()
sys.path.insert(0, str(ROOT / "pctl"))
spec = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pctl)
import onboarding as ob  # noqa: E402
import services  # noqa: E402

FILES = {
    "package.json": json.dumps({"dependencies": {"next": "15.1.0", "react": "19.0.0", "pg": "8.13.1", "ws": "8.18.0", "sharp": "0.33.5"},
                                "engines": {"node": ">=22"}}),
    "pnpm-lock.yaml": "lockfileVersion: '9.0'\n",
    "next.config.mjs": "export default { output: 'standalone' }\n",
    "app/page.tsx": "export default function P() { return <p>{process.env.NEXT_PUBLIC_SITE_NAME}</p> }\n",
    "app/api/healthz/route.ts": "export function GET() { return Response.json({ ok: true }) }\n",
    "app/api/stream/route.ts": "export function GET() { return new Response(new ReadableStream({})) }\n",
    "lib/db.ts": "const url = process.env.DATABASE_URL\nconst k = process.env['STRIPE_SECRET_KEY']\nconst n = process.env.LOG_LEVEL ?? 'info'\nconst p = process.env.PORT\n",
    "prisma/migrations/001_init/migration.sql": "create table t (id int);\n",
    ".env.example": "DATABASE_URL=postgres://user:pass@localhost/db\nLOG_LEVEL=info\nFEATURE_FLAGS=beta,search\n",
    "Dockerfile": "FROM node:latest\nEXPOSE 3000\nCMD [\"node\", \"server.js\"]\n",
    "node_modules/evil/index.js": "process.env.SHOULD_NOT_BE_FOUND\n",
}


class TestOnboarding(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "repo"
        for rel, content in FILES.items():
            (self.root / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.root / rel).write_text(content)
        (self.root / "secret-link").symlink_to("/etc/shadow")

    def tearDown(self):
        self.tmp.cleanup()

    def test_analysis_explains_itself(self):
        a = ob.analyze(self.root)
        self.assertEqual((a["framework"], a["port"], a["health_path"], a["package_manager"]), ("nextjs", 3000, "/api/healthz", "pnpm"))
        env = {e["name"]: e for e in a["env"]}
        self.assertNotIn("SHOULD_NOT_BE_FOUND", env)                         # node_modules skipped
        self.assertEqual(env["DATABASE_URL"]["kind"], "secret")
        self.assertIsNone(env["DATABASE_URL"]["default"])                    # never copy a secret-looking default
        self.assertEqual(env["STRIPE_SECRET_KEY"]["kind"], "secret")
        self.assertEqual(env["NEXT_PUBLIC_SITE_NAME"]["kind"], "build-public")
        self.assertEqual(env["PORT"]["kind"], "platform")
        self.assertEqual((env["LOG_LEVEL"]["kind"], env["LOG_LEVEL"]["default"]), ("config", "info"))
        self.assertTrue(env["FEATURE_FLAGS"]["only_in_example"])
        self.assertEqual(env["DATABASE_URL"]["where"][0], "lib/db.ts:1")    # evidence with file:line
        kinds = {c["kind"] for c in a["claims"]}
        self.assertTrue({"framework", "health", "connections", "data", "migrations", "env", "build"} <= kinds)
        self.assertTrue(a["long_lived"])
        self.assertIn("base image node:latest is not pinned (use a version tag or a digest)", a["dockerfile"]["issues"])
        self.assertTrue(any("runs as root" in i for i in a["dockerfile"]["issues"]))
        self.assertEqual(a["sizing"]["memory"], "608m")                      # 320+96+32+32 = 480 * 1.25 -> 608

    @unittest.skipIf(ROOT_WITHOUT_SYSTEMD, "root without systemd as init (run as a normal user, or on a systemd host)")
    def test_proposal_is_validated_sized_and_honest_about_the_path(self):
        conf = Path(self.tmp.name) / "p.toml"
        conf.write_text(f'[platform]\nstate_dir = "{self.tmp.name}/state"\nrun_dir = "{self.tmp.name}/run"\ndomain = "example.net"\n'
                        'memory_budget = "1g"\n[policy]\nallowed_registries = ["ghcr.io/acme/"]\n')
        ctx = pctl.Ctx(conf)
        orig = pctl.status
        pctl.status = lambda c: {"host": {"memory_budget": 1 << 30, "committed_app_memory": 256 << 20}, "apps": []}
        try:
            pr = ob.propose(pctl, ctx, ob.analyze(self.root), {"name": "shop", "owner": "acme", "environments": ["production", "staging"]})
        finally:
            pctl.status = orig
        self.assertTrue(pr["validation"]["ok"], pr["validation"])
        self.assertEqual(pr["hosts"], {"production": ["shop.example.net"], "staging": ["shop-staging.example.net"]})
        self.assertIn("drain_seconds = 30", pr["files"]["apps/shop/paas.toml"])
        import tomllib
        production = tomllib.loads(pr["files"]["apps/shop/paas.toml"])["env"]["production"]
        self.assertEqual(production["secrets"], "secrets.production.env.age")
        self.assertEqual(production["secrets_env"], {"DATABASE_URL": "DATABASE_URL", "STRIPE_SECRET_KEY": "STRIPE_SECRET_KEY"})   # the code reads variables
        self.assertIn('LOG_LEVEL: "info"', pr["files"]["apps/shop/compose.yaml"])
        self.assertNotIn("DATABASE_URL", pr["files"]["apps/shop/compose.yaml"])     # secrets never in compose
        self.assertFalse(pr["capacity"]["fits"])                             # 2 envs x 2 (blue/green) x 608m > 768m free
        self.assertEqual(pr["risk"]["level"], "high")
        self.assertEqual(pr["path"]["mode"], "manual")
        self.assertEqual(sorted(pr["secrets_required"]), ["DATABASE_URL", "STRIPE_SECRET_KEY"])
        with self.assertRaises(pctl.PctlError):
            ob.propose(pctl, ctx, ob.analyze(self.root), {"name": "Bad Name"})

    def test_the_path_to_production_says_who_commits_and_where_the_image_comes_from(self):
        """It said "CI builds the image and pins its digest" about an image somebody had named by its digest."""
        conf = Path(self.tmp.name) / "own.toml"                              # the defaults make /run/paas on the machine that runs this
        conf.write_text(f'[platform]\nstate_dir = "{self.tmp.name}/state"\nrun_dir = "{self.tmp.name}/run"\n')
        ctx, analysis = pctl.Ctx(conf), ob.analyze(self.root)
        image = "ghcr.io/acme/shop@sha256:" + "a" * 64
        for kind, signers, mode in (("remote", [], "pull-request"), ("local path", [], "manual")):
            with mock.patch.object(pctl, "gitops_status", lambda c, kind=kind, signers=signers: {"repo": {"kind": kind}, "signers": signers, "reconcile_paused": False}):
                for named, step, hint in ((None, "CI builds the image and pins its digest", "patuvra-deploy.yml"),
                                          (image, "the image is already pinned by its digest", "apps/shop/compose.yaml")):
                    one = ob._Proposal(pctl, ctx, analysis, {"name": "shop", **({"image": named} if named else {})})
                    path = one.path()
                    self.assertEqual(path["mode"], mode)
                    self.assertIn(hint, one.build_and_hint()["workflow_hint"])
                    if mode == "pull-request":
                        self.assertEqual(path["steps"][1], step)

    def test_public_repo_fetch_refuses_internal_targets(self):
        for url in ("http://github.com/a/b", "https://127.0.0.1/a/b", "https://localhost/a/b", "file:///etc", "https://github.com/a"):
            with self.assertRaises(ob.SourceError):
                ob.fetch_public_repo(url)


class Progress(unittest.TestCase):
    """What Bridge says while an app is launched, and once it is live or failed."""

    def said(self, last: dict, probe=(200, "r" * 64), gate="") -> dict:
        import types
        self.asked = []
        with tempfile.TemporaryDirectory() as td:
            state = Path(td)
            (state / "last_commit").write_text("c" * 40 + "\n")
            ctx = types.SimpleNamespace(state=state, repo=state, env_dir=lambda a, e: state, history=lambda a, e: [{"ts": "2026-12-25T01:00:00Z", **last}])
            live = {"app": "shop", "env": "production", "hosts": ["shop.example.com"], "containers": [{"health": "healthy"}]}
            with mock.patch.multiple(pctl, run=lambda *a, **k: mock.Mock(stdout="inactive\nsuccess\n"), load_paas=lambda *a: {}, status=lambda ctx: {"apps": [live]},
                                     read_events=lambda *a: [], routes_table=lambda ctx: {"shop/production": {"gate": gate}}, stored_spec=lambda *a: None,
                                     probe=lambda ctx, *a, **k: self.asked.append((a, k)) or probe), mock.patch("holds.pending", return_value=None):
                return ob.progress(pctl, ctx, "shop", "production", "c" * 40, "paas-launch-shop", "2026-12-25T00:00:00Z")

    def test_live_when_it_answers_through_the_front_door(self):
        """It is asked as a deploy asks it. Up to 0.26 this followed any redirect of the app, with the pass of a private environment in the request."""
        got = self.said({"result": "active", "release": "r" * 64}, gate="pass")
        self.assertEqual(self.asked, [(("shop.example.com", "/"), {"gate": "pass"})])
        self.assertEqual((got["done"], got["probe"]["status"], got["probe"]["host"], [s["state"] for s in got["stages"]]), (True, 200, "shop.example.com", ["done"] * 6))
        for answer in ((200, "x" * 64), (502, ""), (0, "")):
            with self.subTest(answer):
                got = self.said({"result": "active", "release": "r" * 64}, probe=answer)
                self.assertEqual((got["done"], got["stages"][-1]["state"]), (False, "active"))

    def test_the_deploy_of_the_change_before_is_not_this_ones(self):
        """Seen in the lab: two changes within a second. The second one failed, and the API said that it was active, by the record of the first."""
        import types
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            git = lambda *a: subprocess.run(["git", "-C", td, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", *a], capture_output=True, text=True, check=True).stdout.strip()  # noqa: E731
            git("init", "-q")
            shas = []
            for n in "123":
                git("commit", "-q", "--allow-empty", "-m", n)
                shas.append(git("rev-parse", "HEAD"))
            ctx = types.SimpleNamespace(repo=repo)
            with mock.patch.object(pctl, "git", lambda ctx, *a, check=True: subprocess.run(["git", *a], capture_output=True, text=True, check=check)):
                mine = lambda source: ob._of_this_change(pctl, ctx, {"source": source}, shas[1])  # noqa: E731
                self.assertEqual([mine(f"git:{s[:12]}") for s in shas], [False, True, True], "the one before, this one, a later one that has it")
                self.assertEqual([mine(x) for x in ("cli", "autodeploy:" + shas[0][:12], None, "git:" + "f" * 12)], [True, True, True, False])
            at = "2026-12-25T00:00:00Z"
            rows = [{"ts": at, "result": "active", "release": "a" * 64, "source": f"git:{shas[0][:12]}"}]
            (repo / "last_commit").write_text(shas[0] + "\n")
            ctx = types.SimpleNamespace(state=repo, repo=repo, env_dir=lambda a, e: repo, history=lambda a, e: rows)
            with mock.patch.multiple(pctl, git=lambda ctx, *a, check=True: subprocess.run(["git", *a], capture_output=True, text=True, check=check), run=lambda *a, **k: mock.Mock(stdout="activating\n"),
                                     load_paas=lambda *a: {}, status=lambda ctx: {"apps": []}, read_events=lambda *a: [], stored_spec=lambda *a: None), mock.patch("holds.pending", return_value=None):
                got = ob.progress(pctl, ctx, "shop", "production", shas[1], "paas-launch-shop", at)
                self.assertEqual((got["done"], got["result"]), (False, None))
                rows.append({"ts": at, "result": "failed", "release": "b" * 64, "source": f"git:{shas[1][:12]}", "stage": "health", "error": "x"})
                got = ob.progress(pctl, ctx, "shop", "production", shas[1], "paas-launch-shop", at)
                self.assertEqual((got["done"], got["result"], got["release"]), (True, "failed", "b" * 64))

    def test_a_failed_one_is_explained_as_pctl_explain_does(self):
        """Up to 0.26 by the first pattern that matched the whole text, Compose's own lines included."""
        import diagnose
        last = {"result": "failed", "release": "r" * 64, "stage": "health", "error": "container shop-production-web-1 exited (1)",
                "logs": "web-1  | npm error timed out once, tried again\nweb-1  | Error: Cannot find module 'express'"}
        got = self.said(last)
        self.assertEqual((got["done"], got["diagnosis"]), (True, diagnose.of_record({"ts": "2026-12-25T01:00:00Z", **last}, "shop", "production")))
        self.assertIn("express", json.dumps(got["diagnosis"]))
        self.assertEqual(self.asked, [])


if __name__ == "__main__":
    unittest.main()


class DbPortability(unittest.TestCase):
    def mk(self, files: dict) -> Path:
        d = Path(tempfile.mkdtemp())
        for rel, text in files.items():
            (d / rel).parent.mkdir(parents=True, exist_ok=True)
            (d / rel).write_text(text)
        return d

    def test_storage_or_realtime_still_keep_the_database_external(self):
        d = self.mk({"app/up.ts": "await supabase.storage.from('docs').upload(p, f)\n",
                     "app/login.ts": "await supabase.auth.signInWithPassword({ email })\n"})
        self.assertEqual(ob.db_portability(d)["verdict"], "keep-external")

    def test_platform_contract_finds_production_gates(self):
        d = self.mk({"src/access.ts": "if (env.VERCEL_ENV !== \"production\") return true;\n",
                     "src/site.ts": "const u = process.env.VERCEL_URL;\n",
                     "src/access.test.ts": "env.VERCEL_ENV === 'production'\n",          # tests are not the contract
                     "src/dom.ts": "const API = 'https://api.vercel.com';\n"})
        r = ob.platform_contract(d)
        self.assertEqual(r["production_gates"], ["src/access.ts:1"])
        self.assertEqual({x["signal"] for x in r["signals"]}, {"vercel-env", "vercel-api"})
        self.assertTrue(any('compat = "vercel"' in a for a in r["advice"]))

    def test_supabase_auth_and_rls_mean_a_supabase_plane(self):
        d = self.mk({"lib/db.ts": "import { createClient } from '@supabase/supabase-js'\n",
                     "app/login.ts": "await supabase.auth.signInWithPassword({ email })\n",
                     "supabase/migrations/1.sql": "create policy p on cases using (auth.uid() = owner);\n",
                     "node_modules/x/index.js": "supabase.storage.from('x')\n"})   # dependencies are never read
        r = ob.db_portability(d)
        caps = {c["capability"]: c["evidence"] for c in r["capabilities"]}
        self.assertEqual(r["verdict"], "supabase-plane")      # Auth, Data API, RLS, pg_cron are provided here
        self.assertEqual(caps["supabase-auth"], ["app/login.ts:1"])
        self.assertIn("supabase/migrations/1.sql:1", caps["row-level-security"])
        self.assertNotIn("supabase-storage", caps)

    def test_direct_http_to_auth_and_data_api_is_found_without_supabase_js(self):
        # a real app's shape: no client library, fetch() straight to GoTrue and PostgREST, pg_cron in a migration
        d = self.mk({"src/auth.ts": "return fetch(new URL(`/auth/v1/${path}`, origin))\n",
                     "src/leads.ts": "fetch(`${base}/rest/v1/rpc/claim_slot`)\nfetch(`${base}/rest/v1/workflow_leads`)\n",
                     "infra/1.sql": "perform cron.schedule('cleanup', '0 3 * * 0', $$select 1$$);\n"})
        r = ob.db_portability(d)
        caps = {c["capability"]: c["evidence"] for c in r["capabilities"]}
        self.assertEqual(r["verdict"], "supabase-plane")
        self.assertEqual(caps["supabase-auth"], ["src/auth.ts:1"])
        self.assertEqual((caps["postgrest-rpc"], caps["postgrest-http"]), (["src/leads.ts:1"], ["src/leads.ts:2"]))
        self.assertEqual(caps["db-scheduler"], ["infra/1.sql:1"])

    def test_plain_orm_is_portable(self):
        d = self.mk({"src/db.ts": "import { PrismaClient } from '@prisma/client'\nconst url = process.env.DATABASE_URL\n"})
        self.assertEqual(ob.db_portability(d)["verdict"], "portable")

    def test_rpc_only_is_portable_with_changes(self):
        d = self.mk({"src/a.ts": "import { createClient } from '@supabase/supabase-js'\nawait db.rpc('stats')\n"})
        self.assertEqual(ob.db_portability(d)["verdict"], "supabase-plane")     # the plane serves RPC as-is


class BuildOnThisServer(unittest.TestCase):
    """A public GitHub repository with a Dockerfile: the wizard proposes a build on this server on every push."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "repo"
        for rel, content in FILES.items():
            (self.root / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.root / rel).write_text(content)
        conf = Path(self.tmp.name) / "p.toml"
        conf.write_text(f'[platform]\nstate_dir = "{self.tmp.name}/state"\nrun_dir = "{self.tmp.name}/run"\ndomain = "example.net"\n'
                        'memory_budget = "4g"\n[policy]\nallowed_registries = ["127.0.0.1:5000/", "ghcr.io/acme/"]\n')
        self.ctx = pctl.Ctx(conf)
        self.orig = pctl.status, ob.server_builds
        pctl.status = lambda c: {"host": {"memory_budget": 4 << 30, "committed_app_memory": 0}, "apps": []}

    def tearDown(self):
        pctl.status, ob.server_builds = self.orig
        self.tmp.cleanup()

    def analysis(self):
        a = ob.analyze(self.root)
        a["build_source"] = ob.build_source("https://github.com/Acme/shop", "main", "", a["dockerfile"])
        return a

    def test_build_source_needs_a_repository_a_branch_and_a_dockerfile_or_a_recipe(self):
        d = {"present": True}
        gh = {"forge": "github", "name": "Acme/shop", "github": "Acme/shop"}
        self.assertEqual(ob.build_source("https://github.com/Acme/shop.git", "trunk", "apps/web", d),
                         {"repo": "https://github.com/Acme/shop.git", "branch": "trunk", "dockerfile": "apps/web/Dockerfile",
                          "context": "apps/web", "builder": "dockerfile", **gh})
        recipe = {"label": "Vite (static, served by Caddy)"}
        self.assertEqual(ob.build_source("https://github.com/Acme/shop", "main", "", {"present": False}, recipe),
                         {"repo": "https://github.com/Acme/shop.git", "branch": "main", "context": ".", "builder": "recipe",
                          "recipe": "Vite (static, served by Caddy)", **gh})
        lab = ob.build_source("https://gitlab.com/acme/web/shop", "main", "", d)
        self.assertEqual((lab["forge"], lab["name"], lab["github"]), ("gitlab", "gitlab.com/acme/web/shop", None))
        private = ob.build_source("git@gitlab.com:acme/shop.git", "main", "", d, app="shop")
        self.assertEqual((private["repo"], private["key_app"]), ("git@gitlab.com:acme/shop.git", "shop"))
        self.assertNotIn("key_app", lab)
        self.assertIsNone(ob.build_source("https://github.com/Acme/shop", "main", "", {"present": False}, {"error": "x"}))
        self.assertIsNone(ob.build_source("github-acme:Acme/shop.git", "main", "", d))  # root's own ssh alias: not from Bridge
        self.assertIsNone(ob.build_source("https://github.com/Acme/shop", None, "", d))        # a tag: nothing to follow
        self.assertIsNone(ob.build_source("https://github.com/Acme/shop", "main", "", {"present": False}))

    def test_the_branch_of_a_clone(self):
        src = Path(self.tmp.name) / "g"
        src.mkdir()
        env = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null"}
        run = lambda *a: __import__("subprocess").run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *a], cwd=src, check=True,
                                                      capture_output=True, env=env)
        run("init", "-q", "-b", "trunk")
        run("commit", "-q", "--allow-empty", "-m", "x")
        self.assertEqual(ob.clone_branch(src), "trunk")
        run("checkout", "-q", "--detach")
        self.assertIsNone(ob.clone_branch(src))

    def test_server_builds_says_why_not(self):
        r = ob.server_builds(types_ns(p={"build_vm_memory_mb": 10 ** 7}))
        self.assertFalse(r["ok"])
        self.assertTrue("virtualization" in r["why"] or "build_vm_memory_mb" in r["why"], r["why"])
        if "virtualization" in r["why"]:                      # and names the opt-in, with what it costs
            self.assertIn('build_isolation = "container"', r["why"])
            self.assertIn("weaker", r["why"])

    def test_server_builds_in_a_container_only_when_switched_on(self):
        r = ob.server_builds(types_ns(p={"build_isolation": "container", "build_container_memory_mb": 512,
                                         "build_memory_reserve_mb": 0}))
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["isolation"], "container")
        self.assertIn("weaker than the build VM", r["why"])
        r = ob.server_builds(types_ns(p={"build_isolation": "container", "build_container_memory_mb": 10 ** 7}))
        self.assertFalse(r["ok"])
        self.assertIn("build_container_memory_mb", r["why"])
        r = ob.server_builds(types_ns(p={"build_isolation": "chroot"}))
        self.assertFalse(r["ok"])
        self.assertIn("build_isolation", r["why"])

    @unittest.skipIf(ROOT_WITHOUT_SYSTEMD, "root without systemd as init (run as a normal user, or on a systemd host)")
    def test_proposal_builds_here_and_passes_the_policy(self):
        ob.server_builds = lambda ctx: {"ok": True, "why": "a throwaway VM"}
        pr = ob.propose(pctl, self.ctx, self.analysis(), {"name": "shop", "environments": ["production", "preview"]})
        self.assertTrue(pr["validation"]["ok"], pr["validation"])
        compose, paas = pr["files"]["apps/shop/compose.yaml"], pr["files"]["apps/shop/paas.toml"]
        self.assertIn(f"image: 127.0.0.1:5000/shop@{pctl.UNBUILT}", compose)
        for line in ('repo = "https://github.com/Acme/shop.git"', 'branch = "main"', 'build = "server"', "previews = true"):
            self.assertIn(line, paas)
        self.assertEqual(pr["build"]["where"], "server")
        self.assertIn("No CI needed", pr["workflow_hint"])
        self.assertTrue(any("built on this server" in r["text"] for r in pr["risk"]["items"]))
        import autodeploy, tomllib
        doc = tomllib.loads(paas)
        self.assertEqual(autodeploy.validate("shop", doc["autodeploy"], doc)["source"], "server")

    def test_without_a_dockerfile_the_recipe_is_shown_with_its_evidence(self):
        (self.root / "Dockerfile").unlink()
        a = ob.analyze(self.root)
        self.assertEqual(a["recipe"]["label"], "Next.js (standalone server)")
        self.assertEqual(a["port"], 3000)
        self.assertIn("FROM docker.io/library/node:24-trixie-slim@sha256:", a["recipe"]["dockerfile"])
        build = next(c for c in a["claims"] if c["kind"] == "build")
        self.assertIn("built with the Next.js (standalone server) recipe", build["text"])
        self.assertIn("pnpm-lock.yaml", build["evidence"])
        self.assertEqual(ob.build_source("https://github.com/Acme/shop", "main", "", a["dockerfile"], a["recipe"])["builder"],
                         "recipe")

    def test_no_dockerfile_and_nothing_to_build_says_why(self):
        empty = Path(self.tmp.name) / "empty"
        empty.mkdir()
        (empty / "notes.txt").write_text("x")
        a = ob.analyze(empty)
        self.assertIn("no recipe fits", a["recipe"]["error"])
        self.assertIsNone(ob.build_source("https://github.com/Acme/shop", "main", "", a["dockerfile"], a["recipe"]))

    @unittest.skipIf(ROOT_WITHOUT_SYSTEMD, "root without systemd as init (run as a normal user, or on a systemd host)")
    def test_proposal_without_a_dockerfile_builds_the_recipe(self):
        (self.root / "Dockerfile").unlink()
        ob.server_builds = lambda ctx: {"ok": True, "why": "a throwaway VM"}
        a = ob.analyze(self.root)
        a["build_source"] = ob.build_source("https://github.com/Acme/shop", "main", "", a["dockerfile"], a["recipe"])
        pr = ob.propose(pctl, self.ctx, a, {"name": "shop"})
        self.assertTrue(pr["validation"]["ok"], pr["validation"])
        paas, compose = pr["files"]["apps/shop/paas.toml"], pr["files"]["apps/shop/compose.yaml"]
        self.assertNotIn("dockerfile =", paas)
        self.assertIn("built with the Next.js (standalone server) recipe", paas)
        self.assertIn('test: ["CMD", "node", "-e"', compose)
        import autodeploy, tomllib
        doc = tomllib.loads(paas)
        cfg = autodeploy.validate("shop", doc["autodeploy"], doc)
        self.assertEqual((cfg["builder"], cfg["recipe"]), ("auto", {"port": 3000}))

    @unittest.skipIf(ROOT_WITHOUT_SYSTEMD, "root without systemd as init (run as a normal user, or on a systemd host)")
    def test_without_the_build_vm_ci_builds_and_the_reason_is_shown(self):
        ob.server_builds = lambda ctx: {"ok": False, "why": "this server has no hardware virtualization"}
        pr = ob.propose(pctl, self.ctx, self.analysis(), {"name": "shop", "owner": "acme"})
        self.assertNotIn("[autodeploy]", pr["files"]["apps/shop/paas.toml"])
        self.assertIn(f"ghcr.io/acme/shop@{pctl.UNBUILT}", pr["files"]["apps/shop/compose.yaml"])
        self.assertEqual(pr["build"], {"where": "ci", "why": "this server has no hardware virtualization"})
        self.assertTrue(any("cannot build images" in r["text"] for r in pr["risk"]["items"]))
        ob.server_builds = lambda ctx: {"ok": True, "why": "x"}
        pr = ob.propose(pctl, self.ctx, self.analysis(), {"name": "shop", "owner": "acme", "build": "ci"})   # chosen
        self.assertNotIn("[autodeploy]", pr["files"]["apps/shop/paas.toml"])


class ItsOwnDockerfile(unittest.TestCase):
    """A repository with a Dockerfile of its own, in whatever language: the first launch of such an app never became healthy up to 0.26,
    because the check named a program that only recipes put into an image, and its secrets were files the code never looked for."""

    GO = {"go.mod": "module example.com/shop\n\ngo 1.25\n", "main.go": 'package main\n\nfunc main() { key := os.Getenv("STRIPE_KEY"); http.ListenAndServe(":8080", nil) }\n',
          "Dockerfile": "FROM golang:1.25-alpine AS build\nCOPY . .\nRUN go build -o /app .\nFROM alpine:3.22\nCOPY --from=build /app /app\nUSER 10001\nEXPOSE 8080\nCMD [\"/app\"]\n"}

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        conf = Path(self.tmp.name) / "p.toml"
        conf.write_text(f'[platform]\nstate_dir = "{self.tmp.name}/state"\nrun_dir = "{self.tmp.name}/run"\ndomain = "example.net"\n'
                        'memory_budget = "4g"\n[policy]\nallowed_registries = ["ghcr.io/acme/"]\n')
        self.ctx = pctl.Ctx(conf)
        for p in (mock.patch.object(pctl, "status", lambda c: {"host": {"memory_budget": 4 << 30, "committed_app_memory": 0}, "apps": []}),
                  mock.patch.object(ob, "server_builds", lambda ctx: {"ok": False, "why": "no virtualization"})):
            p.start()
            self.addCleanup(p.stop)

    def proposal(self, files: dict, **opts) -> tuple[dict, dict]:
        import yamlsub
        root = Path(self.tmp.name) / "repo"
        for rel, content in files.items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(content)
        pr = ob.propose(pctl, self.ctx, ob.analyze(root), {"name": "shop", "owner": "acme", **opts})
        return pr, yamlsub.loads(pr["files"]["apps/shop/compose.yaml"])["services"]["web"]

    def test_every_size_that_bridge_offers_is_taken(self):
        """1 GB and 2 GB stand in the lists of a launch and of an import, and were answered with "memory: a size like 512m or 1g" (R14-277)."""
        import re
        import composeimport
        from test_composeimport import Ctx
        js = (ROOT / "console/pages.js").read_text()
        lists = [re.findall(r'"([^"]+)"', x) for x in re.findall(r'\[((?:"\d+[mg]", ?)+"\d+[mg]")\]', js)]
        self.assertGreaterEqual(len(lists), 3, "where Bridge offers sizes")
        web = {"services": {"web": {"image": "a:1", "ports": [{"target": 80}]}}, "volumes": {}}
        with mock.patch.object(pctl, "build_spec", side_effect=pctl.PctlError("not asked here")):
            ways = (lambda size: ob.propose(pctl, self.ctx, ob.analyze(root), {"name": "shop", "owner": "acme", "memory": size})["files"]["apps/shop/paas.toml"],
                    lambda size: composeimport.plan(pctl, Ctx(), web, {}, {"name": "shop", "memory": size})["files"]["apps/shop/paas.toml"])
            root = Path(self.tmp.name) / "repo"
            root.mkdir()
            (root / "Dockerfile").write_text("FROM nginx:1\nEXPOSE 80\n")
            for way in ways:
                for size in sorted({x for xs in lists for x in xs}):
                    with self.subTest(size):
                        self.assertIn(f'memory = "{size}"', way(size))
                for bad in ("lots", "1t", "0m", "5", "1.5g", "0g", "1g\n", "512"):
                    with self.subTest(bad), self.assertRaisesRegex((pctl.PctlError, composeimport.ImportError_), "memory: a size like"):
                        way(bad)

    @unittest.skipIf(ROOT_WITHOUT_SYSTEMD, "root without systemd as init (run as a normal user, or on a systemd host)")
    def test_a_go_image(self):
        import tomllib
        pr, web = self.proposal(self.GO)
        self.assertTrue(pr["validation"]["ok"], pr["validation"])
        self.assertEqual(web["environment"]["PORT"], "8080")
        self.assertEqual(web["healthcheck"]["test"][0], "CMD-SHELL")
        self.assertIn("wget", web["healthcheck"]["test"][1])
        self.assertNotIn("/bin/healthcheck", pr["files"]["apps/shop/compose.yaml"])
        self.assertEqual(tomllib.loads(pr["files"]["apps/shop/paas.toml"])["env"]["production"]["secrets_env"], {"STRIPE_KEY": "STRIPE_KEY"})
        self.assertFalse([r for r in pr["risk"]["items"] if "no shell" in r["text"]])

    def test_a_scratch_image_says_what_to_add_first(self):
        text = self.GO["Dockerfile"].replace("FROM alpine:3.22", "FROM scratch")
        pr, web = self.proposal({**self.GO, "Dockerfile": text})
        item = next(r for r in pr["risk"]["items"] if "no shell" in r["text"])
        self.assertEqual((item["level"], pr["risk"]["level"]), ("high", "high"))
        line = item["text"].split(": ")[-1]
        pr, web = self.proposal({**self.GO, "Dockerfile": text + line + "\n"})            # done as it says
        self.assertFalse([r for r in pr["risk"]["items"] if "no shell" in r["text"]])
        self.assertEqual(web["healthcheck"]["test"][:2], ["CMD", "/bin/wget"])

    def test_a_site_behind_nginx_can_write_where_nginx_writes(self):
        pr, web = self.proposal({"index.html": "<h1>x</h1>\n", "Dockerfile": "FROM nginx:1.29-alpine\nCOPY . /usr/share/nginx/html\nEXPOSE 8080\n"})
        self.assertEqual([t.split(":")[0] for t in web["tmpfs"]], ["/tmp", "/var/cache/nginx", "/run"])
        self.assertTrue(web["read_only"])

    def test_a_page_built_with_node_and_served_by_nginx_is_asked_where_nginx_listens(self):
        """The commonest Dockerfile of a React or Vue site names no port: 3000 was asked, where the build's own server would be."""
        site = {"package.json": json.dumps({"dependencies": {"react": "19"}, "scripts": {"build": "vite build"}}),
                "Dockerfile": "FROM node:24-alpine AS build\nCOPY . .\nRUN npm ci && npm run build\nFROM nginx:1.29-alpine\nCOPY --from=build /dist /usr/share/nginx/html\n"}
        pr, web = self.proposal(site)
        self.assertEqual(web["environment"]["PORT"], "80")
        self.assertIn('port = 80\n', pr["files"]["apps/shop/paas.toml"])
        claim = next(c for c in ob.analyze(Path(self.tmp.name) / "repo")["claims"] if c["kind"] == "port")
        self.assertEqual((claim["text"], claim["evidence"]), ("listens on port 80", ["Dockerfile: FROM nginx:1.29-alpine, which listens there"]))
        pr, web = self.proposal({**site, "nginx.conf": "server {\n  listen 8080;\n}\n", "Dockerfile": site["Dockerfile"] + "COPY nginx.conf /etc/nginx/conf.d/default.conf\n"})
        self.assertEqual(web["environment"]["PORT"], "8080")

    def test_the_port_another_platform_sent_its_visitors_to_is_the_port(self):
        """EXPOSE is a note; what Fly's proxy was told is where the app answered."""
        _, web = self.proposal({"fly.toml": 'app = "shop"\n[http_service]\ninternal_port = 4000\n', "Dockerfile": "FROM node:24-alpine\nEXPOSE 3000\n"})
        self.assertEqual(web["environment"]["PORT"], "4000")
        self.assertEqual([c["text"] for c in ob.analyze(Path(self.tmp.name) / "repo")["claims"] if c["kind"] == "port"], ["listens on port 4000"])

    def test_a_dockerfile_that_names_no_port_says_what_is_expected(self):
        pr, web = self.proposal({"package.json": FILES["package.json"], "Dockerfile": "FROM node:24-alpine\nCMD [\"npm\", \"start\"]\n"})
        claim = next(c for c in ob.analyze(Path(self.tmp.name) / "repo")["claims"] if c["kind"] == "port")
        self.assertIn("names no port", claim["text"])
        self.assertIn(web["environment"]["PORT"], claim["text"])

    def test_node_in_the_repository_is_not_node_in_the_image(self):
        """package.json builds the assets of a PHP site: the image has no node to ask with."""
        pr, web = self.proposal({"package.json": json.dumps({"dependencies": {"express": "5"}, "scripts": {"build": "vite build", "start": "node x"}}),
                                 "Dockerfile": "FROM node:24 AS assets\nRUN npm ci\nFROM php:8.4-apache\nCOPY --from=assets /x /var/www/html\nEXPOSE 80\n"})
        self.assertIn("/dev/tcp/127.0.0.1/80", web["healthcheck"]["test"][1])
        self.assertIn("/run:size=64m,uid=10001,gid=10001", web["tmpfs"])

    def test_an_image_that_was_built_elsewhere_is_asked_the_same_way(self):
        _, web = self.proposal({"package.json": FILES["package.json"]}, image="ghcr.io/acme/shop@sha256:" + "a" * 64)
        self.assertEqual(web["healthcheck"]["test"][0], "CMD-SHELL")

    def test_without_a_health_route_the_page_every_site_has_is_asked(self):
        """/healthz was asked of every app up to 0.26, also where the code has no such route: 404, never healthy."""
        express = {"package.json": json.dumps({"dependencies": {"express": "5"}, "scripts": {"start": "node s.js"}}),
                   "Dockerfile": "FROM node:24-alpine\nCOPY . .\nEXPOSE 3000\nCMD [\"node\", \"s.js\"]\n"}
        pr, web = self.proposal({**express, "s.js": "app.get('/', (q, r) => r.send('hi'))"})
        self.assertIn('health_path = "/"', pr["files"]["apps/shop/paas.toml"])
        self.assertIn("http://127.0.0.1:3000/'", web["healthcheck"]["test"][1])
        pr, web = self.proposal({**express, "s.js": "app.get('/livez', (q, r) => r.send('ok'))"})
        self.assertIn('health_path = "/livez"', pr["files"]["apps/shop/paas.toml"])

    def test_a_secret_may_be_left_out_on_purpose(self):
        """Code reads more than one server needs (a token of a script, a second provider): each had to be given something."""
        import tomllib
        files = {**self.GO, "tool.go": 'package main\n\nvar t = os.Getenv("SENTRY_AUTH_TOKEN")\n'}
        pr, _ = self.proposal(files)
        self.assertEqual(sorted(pr["secrets_required"]), ["SENTRY_AUTH_TOKEN", "STRIPE_KEY"])
        pr, _ = self.proposal(files, without=["SENTRY_AUTH_TOKEN", "NOT_THERE"])
        self.assertEqual(pr["secrets_required"], ["STRIPE_KEY"])
        self.assertEqual(tomllib.loads(pr["files"]["apps/shop/paas.toml"])["env"]["production"]["secrets_env"], {"STRIPE_KEY": "STRIPE_KEY"})
        pr, _ = self.proposal(files, without=["SENTRY_AUTH_TOKEN", "STRIPE_KEY"])
        self.assertNotIn("secrets", pr["files"]["apps/shop/paas.toml"])

    def test_what_the_parser_said_is_checked_before_it_goes_into_a_file(self):
        """Root takes the analysis from Bridge: a path or a name with a line break would be lines of paas.toml."""
        root = Path(self.tmp.name) / "r2"
        for rel, content in self.GO.items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(content)
        good = ob.analyze(root)
        for bad in ({"health_path": '/"\nprivate = false\n#'}, {"env": [{"name": "A = 1 }\n[env.x", "kind": "secret"}]}):
            with self.assertRaises(pctl.PctlError):
                ob.propose(pctl, self.ctx, {**good, **bad}, {"name": "shop", "owner": "acme"})

    def test_init_writes_a_check_the_image_can_run(self):
        import starter
        import yamlsub
        src = Path(self.tmp.name) / "src"
        src.mkdir()
        (src / "config").mkdir()
        (src / "config" / "routes.rb").write_text('get "up" => "rails/health#show"\n')
        (src / "Dockerfile").write_text("FROM ruby:3.4-slim\nEXPOSE 9292\nCMD [\"rackup\"]\n")
        self.assertEqual(starter.init_project(pctl, src, "shop", True)["health_path"], "/up")
        web = yamlsub.loads((src / pctl.PRODUCT["id"] / "apps" / "shop" / "compose.yaml").read_text())["services"]["web"]
        self.assertIn("/dev/tcp/127.0.0.1/9292", web["healthcheck"]["test"][1])
        self.assertNotIn("tmpfs", web)
        (src / "Dockerfile").write_text("FROM scratch\nCOPY app /app\nEXPOSE 8080\n")
        self.assertIn("COPY --from=busybox", " ".join(starter.init_project(pctl, src, "shop", False)["warnings"]))


class WhoRunsTheMigrations(unittest.TestCase):
    """Up to 0.26 the wizard said that migrations run before traffic switches, and nothing ran them (R14-356)."""

    PRISMA = {"prisma/schema.prisma": 'datasource db {\n  provider = "postgresql"\n  url = env("DATABASE_URL")\n}\n', "prisma/migrations/001_init/migration.sql": "create table t (id int);\n"}
    IMAGE = {"Dockerfile": "FROM node:24-slim\nWORKDIR /app\nCOPY . .\nRUN npm ci\nUSER 1000\nEXPOSE 3000\nCMD [\"node\", \"index.js\"]\n"}

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        conf = Path(self.tmp.name) / "p.toml"
        conf.write_text(f'[platform]\nstate_dir = "{self.tmp.name}/state"\nrun_dir = "{self.tmp.name}/run"\ndomain = "example.net"\n'
                        'memory_budget = "4g"\n[policy]\nallowed_registries = ["127.0.0.1:5000/", "ghcr.io/acme/"]\n')
        self.ctx, self.n = pctl.Ctx(conf), 0
        for p in (mock.patch.object(pctl, "status", lambda c: {"host": {"memory_budget": 4 << 30, "committed_app_memory": 0}, "apps": []}),
                  mock.patch.object(ob, "server_builds", lambda ctx: {"ok": True, "why": "a throwaway VM"})):
            p.start()
            self.addCleanup(p.stop)

    def app(self, start="node index.js", **more) -> dict:
        return {"package.json": json.dumps({"scripts": {"start": start}, "dependencies": {"express": "5", "@prisma/client": "6"}, "devDependencies": {"prisma": "6"}}),
                "package-lock.json": "{}", "index.js": "require('express')().listen(process.env.PORT)\n", **more}

    def proposal(self, files: dict, **opts) -> tuple[dict, dict, str]:
        """(the analysis, paas.toml, what the risks say of the database's changes)"""
        a, pr = self.whole(files, **opts)
        said = [r["text"] for r in pr["risk"]["items"] if "migrat" in r["text"] or "database up to date" in r["text"]]
        self.assertFalse([x for x in said if "before traffic switches" in x])
        return a, tomllib.loads(pr["files"]["apps/shop/paas.toml"]), " | ".join(said)

    def whole(self, files: dict, **opts) -> tuple[dict, dict]:
        self.n += 1
        root = Path(self.tmp.name) / f"repo{self.n}"
        for rel, content in files.items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(content)
        a = ob.analyze(root)
        a["build_source"] = ob.build_source("https://github.com/Acme/shop", "main", "", a["dockerfile"], a["recipe"])
        pr = ob.propose(pctl, self.ctx, a, {"name": "shop", **opts})
        if not ROOT_WITHOUT_SYSTEMD:
            self.assertTrue(pr["validation"]["ok"], pr["validation"])
        return a, pr

    def test_an_app_that_a_recipe_builds_gets_the_command(self):
        a, paas, said = self.proposal(self.app(**self.PRISMA))
        self.assertEqual((a["release"], paas["release"]), ("prisma migrate deploy", {"command": ["prisma", "migrate", "deploy"]}))
        self.assertIn("`prisma migrate deploy` runs once for each new release, before it starts ([release] in paas.toml): keep migrations backward compatible", said)

    def test_no_command_without_a_database_to_run_it_on(self):
        files = self.app(**{**self.PRISMA, "prisma/schema.prisma": 'datasource db {\n  provider = "sqlite"\n  url = "file:./a.db"\n}\n'})
        a, paas, said = self.proposal(files)
        self.assertEqual((a["release"], paas.get("release")), ("", None))
        self.assertIn("Prisma: 1 migration file in prisma/migrations/, and nothing here runs them", said)
        a, paas, said = self.proposal(self.app(**self.PRISMA), without=["DATABASE_URL"])
        self.assertIsNone(paas.get("release"), "its address was left out on purpose")

    def test_for_a_database_that_comes_later_the_lines_are_there(self):
        """Launched without DATABASE_URL, given a database a week later: the command would have been gone, and nothing would have said so."""
        def written(files, **opts):
            return self.whole(files, **opts)[1]["files"]["apps/shop/paas.toml"]
        text = written(self.app(**self.PRISMA), without=["DATABASE_URL"])
        self.assertIn("# [release]   # Prisma: nothing runs the migrations in prisma/migrations/ until these two lines are switched on (docs/jobs.md)\n", text)
        on = tomllib.loads(text.replace("# [release]", "[release]").replace("# command", "command"))
        self.assertEqual((on["release"], on["env"]["production"]["hosts"]), ({"command": ["prisma", "migrate", "deploy"]}, ["shop.example.net"]))
        self.assertIn('# command = ["npx", "prisma", "migrate", "deploy"]', written(self.app(**self.PRISMA, **self.IMAGE)))
        for said in ({"release": ""}, {"release": "node a.js"}, {}):
            self.assertNotIn("# [release]", written(self.app(**self.PRISMA), **said), said)
        self.assertNotIn("# [release]", written(self.app(), without=["DATABASE_URL"]))

    CACHED = {"cache.js": "createClient({url: process.env.REDIS_URL}); connect(process.env.POSTGRES_PASSWORD, process.env.API_TOKEN)\n"}

    def test_and_the_lines_that_give_it_that_database(self):
        a, pr = self.whole(self.app(**self.PRISMA, **self.CACHED), without=["DATABASE_URL", "REDIS_URL", "POSTGRES_PASSWORD", "API_TOKEN"])
        text = pr["files"]["apps/shop/paas.toml"]
        self.assertIn("# [bindings.DATABASE_URL]   # PostgreSQL on this server: `pctl service create postgres shop-db`, then switch these lines on (docs/services.md)\n", text)
        self.assertNotIn("bindings", tomllib.loads(text))
        on = tomllib.loads(re.sub(r"(?m)^# (?=\[|service|inject|scheme|command)", "", text))
        self.assertEqual(on["bindings"], {"DATABASE_URL": {"service": "shop-db", "inject": "env", "scheme": "postgresql"}, "REDIS_URL": {"service": "shop-cache", "inject": "env"}})
        self.assertEqual((on["release"]["command"], on["autodeploy"]["branch"] if "autodeploy" in on else "main"), (["prisma", "migrate", "deploy"], "main"))
        for svc in on["bindings"].values():
            self.assertRegex(svc["service"], services.NAME_RE)

    def service(self, name: str, kind: str, **more) -> None:
        there = [*services.all_services(self.ctx), {"name": name, "kind": kind, **more}]
        p = mock.patch.object(services, "all_services", lambda ctx: there)
        p.start()
        self.addCleanup(p.stop)

    def test_the_page_says_which_of_them_this_server_can_run(self):
        files = self.app(**self.PRISMA, **self.CACHED)
        self.service("main", "postgres")
        self.service("old", "postgres", stopped={"ts": "2026-12-01T00:00:00Z"})
        self.service("plane", "supabase")
        a, pr = self.whole(files)
        self.assertEqual(pr["can_run_here"], [{"name": "DATABASE_URL", "kind": "postgres", "label": "PostgreSQL", "chosen": None, "services": ["main"]},
                                              {"name": "REDIS_URL", "kind": "valkey", "label": "Redis", "chosen": None, "services": []}])
        self.assertNotIn("[bindings", pr["files"]["apps/shop/paas.toml"], "it is launched with both of them")
        self.assertEqual(pr["secrets_required"], ["API_TOKEN", "DATABASE_URL", "POSTGRES_PASSWORD", "REDIS_URL"])
        self.assertIn("(create it under Data, then choose it when you launch)", next(e for e in a["env"] if e["name"] == "DATABASE_URL")["hint"])

    def test_a_database_that_is_there_is_bound_at_once(self):
        """Nobody can paste the address of a database on this server: no command shows it."""
        self.service("main", "postgres")
        a, pr = self.whole(self.app(**self.PRISMA, **self.CACHED), bind={"DATABASE_URL": "main", "REDIS_URL": ""}, without=["DATABASE_URL", "REDIS_URL"], environments=["production", "staging"])
        text = pr["files"]["apps/shop/paas.toml"]
        paas = tomllib.loads(text)
        self.assertEqual((paas["bindings"], paas["release"]["command"]), ({"DATABASE_URL": {"service": "main", "inject": "env", "scheme": "postgresql"}}, ["prisma", "migrate", "deploy"]))
        self.assertEqual((pr["secrets_required"], pr["release_needs"]), (["API_TOKEN", "POSTGRES_PASSWORD"], []))
        self.assertNotIn("DATABASE_URL", paas["env"]["production"]["secrets_env"])
        self.assertEqual([v["chosen"] for v in pr["can_run_here"]], ["main", None])
        self.assertEqual(re.findall(r"^# \[bindings\.(\w+)", text, re.M), ["REDIS_URL"])
        found, bad = services.parse_bindings(paas["bindings"], "shop", "staging", False)
        self.assertEqual((found["DATABASE_URL"]["database"], bad), ("shop_staging", []))

    def test_one_address_is_enough_for_the_migrations(self):
        """The code reads the password of a database too, or names a second one: left out, and the migrations still run on the one it has."""
        self.service("main", "postgres")
        files = self.app(**self.PRISMA, **{"db.js": "connect(process.env.DATABASE_REPLICA_URL, process.env.POSTGRES_PASSWORD)\n"})
        self.assertEqual(self.whole(files)[1]["release_needs"], ["DATABASE_REPLICA_URL", "DATABASE_URL", "POSTGRES_PASSWORD"])
        rest = ["DATABASE_REPLICA_URL", "POSTGRES_PASSWORD"]
        for opts, runs in (({"without": rest}, True), ({"without": rest, "bind": {"DATABASE_URL": "main"}}, True), ({"without": [*rest, "DATABASE_URL"]}, False)):
            pr = self.whole(files, **opts)[1]
            self.assertEqual("release" in tomllib.loads(pr["files"]["apps/shop/paas.toml"]), runs, opts)

    def test_only_what_is_there_can_be_chosen(self):
        self.service("main", "postgres")
        self.service("quick", "valkey")
        self.service("old", "postgres", stopped={"ts": "2026-12-01T00:00:00Z"})
        files = self.app(**self.PRISMA, **self.CACHED)
        for bind in ({"DATABASE_URL": "gone"}, {"DATABASE_URL": "quick"}, {"DATABASE_URL": "old"}, {"API_TOKEN": "main"}, {"POSTGRES_PASSWORD": "main"}, {"NEVER_READ": "main"}, {"DATABASE_URL": ["main"]}):
            with self.subTest(bind=bind), self.assertRaisesRegex(pctl.PctlError, "this server has no service .* that can be behind it"):
                self.whole(files, bind=bind)
        for bind in (None, [], "main", {}, {"DATABASE_URL": ""}):
            self.assertNotIn("bindings", tomllib.loads(self.whole(files, bind=bind)[1]["files"]["apps/shop/paas.toml"]), bind)

    def test_an_app_that_speaks_mysql_is_offered_mariadb(self):
        for more in ({"package.json": '{"scripts": {"start": "node index.js"}, "dependencies": {"mysql2": "3"}}'},
                     {**self.PRISMA, "prisma/schema.prisma": 'datasource db {\n  provider = "mysql"\n  url = env("DATABASE_URL")\n}\n'}):
            a, pr = self.whole({**self.app(), "db.js": "connect(process.env.DATABASE_URL)\n", **more}, without=["DATABASE_URL"])
            address = next(e for e in a["env"] if e["name"] == "DATABASE_URL")
            self.assertEqual((address["service"], [(x["kind"], x["label"], x["services"]) for x in pr["can_run_here"]]), ("mariadb", [("mariadb", "MariaDB", [])]))
            self.assertTrue(address["hint"].startswith("a MariaDB or MySQL address: this server can run the database"), address["hint"])
            paas = pr["files"]["apps/shop/paas.toml"]
            self.assertIn("# [bindings.DATABASE_URL]   # MariaDB on this server: `pctl service create mariadb shop-db`", paas)
            self.assertNotIn("postgresql", paas)
            with mock.patch.object(services, "all_services", lambda ctx: [{"name": "shop-db", "kind": "mariadb"}]):
                bound = tomllib.loads(self.whole({**self.app(), "db.js": "connect(process.env.DATABASE_URL)\n", **more}, bind={"DATABASE_URL": "shop-db"})[1]["files"]["apps/shop/paas.toml"])
            self.assertEqual(bound["bindings"]["DATABASE_URL"], {"service": "shop-db", "inject": "env"})

    def test_the_page_knows_which_secret_the_migrations_need(self):
        def needs(files, **opts):
            return self.whole(files, **opts)[1]["release_needs"]
        self.assertEqual(needs(self.app(**self.PRISMA)), ["DATABASE_URL"])
        self.assertEqual(needs(self.app(**self.PRISMA), without=["DATABASE_URL"]), [])
        self.assertEqual(needs(self.app()), [])

    def test_the_owner_has_the_last_word(self):
        self.assertIsNone(self.proposal(self.app(**self.PRISMA), release="")[1].get("release"))
        for given, want in (("node migrate.js --now", ["node", "migrate.js", "--now"]), ("A=b prisma migrate deploy", ["sh", "-c", "A=b exec prisma migrate deploy"]), ("  prisma db push ", ["prisma", "db", "push"])):
            _, paas, said = self.proposal(self.app(**self.PRISMA), release=given)
            self.assertEqual(paas["release"], {"command": want})
            self.assertIn(f"`{given.strip()}` runs once", said)
        for bad in ("a\nb", "x" * 501, "a\0"):
            with self.assertRaisesRegex(pctl.PctlError, "release command: one line of at most 500 characters"):
                self.proposal(self.app(**self.PRISMA), release=bad)

    def test_an_image_of_its_own_is_not_told_what_to_run(self):
        a, paas, said = self.proposal(self.app(**self.PRISMA, **self.IMAGE))
        self.assertIsNone(paas.get("release"), "nobody knows whether the image has the program")
        self.assertIn("nothing here runs them unless the app does when it starts: name the command under Advanced (`npx prisma migrate deploy`; the image has to bring that program)", said)
        _, paas, said = self.proposal(self.app(**self.PRISMA, **self.IMAGE), release="npx prisma migrate deploy")
        self.assertEqual(paas["release"], {"command": ["npx", "prisma", "migrate", "deploy"]})
        self.assertIn("; the image has to bring that program: keep migrations", said)

    def test_an_app_that_does_it_by_itself(self):
        script = {"start.sh": "#!/bin/sh\nset -e\nnpx prisma migrate deploy\nexec node index.js\n", "Dockerfile": self.IMAGE["Dockerfile"].replace('"node", "index.js"', '"./start.sh"')}
        rust = {"Cargo.toml": '[package]\nname = "a"\nversion = "0.1.0"\n[dependencies]\naxum = "0.8"\nsqlx = "0.8"\n', "Cargo.lock": 'version = 4\n[[package]]\nname = "a"\nversion = "0.1.0"\n',
                "src/main.rs": 'fn main() { let u = std::env::var("DATABASE_URL"); sqlx::migrate!().run(&db); }\n', "migrations/1_a.sql": "x\n"}
        for files, by in ((self.app(start="prisma migrate deploy && node index.js", **self.PRISMA), "prisma migrate deploy"), (self.app(**self.PRISMA, **script), "npx prisma migrate deploy"),
                          (rust, "src/main.rs, sqlx::migrate!")):
            with self.subTest(by=by):
                _, paas, said = self.proposal(files)
                self.assertIsNone(paas.get("release"))
                self.assertIn(f"the app brings its database up to date by itself when it starts ({by}): keep migrations", said)

    def test_a_deploy_file_of_another_platform_says_it(self):
        a, paas, said = self.proposal(self.app(**self.PRISMA, Procfile="web: node index.js\nrelease: npx prisma migrate deploy && node seed.js\nworker: node work.js\n"))
        self.assertEqual(paas["release"]["command"], ["sh", "-c", "npx prisma migrate deploy && exec node seed.js"])
        self.assertEqual(paas.get("workers") is not None or "worker" in json.dumps(paas), True)
        self.assertIn("runs once for each new release", said)
        self.assertEqual([w for w in a["recipe"]["warnings"] if "nothing here runs that" in w], [])

    def test_init_writes_it_down(self):
        import starter
        import tomllib

        def init(name, files):
            root = Path(self.tmp.name) / name
            for rel, content in files.items():
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).write_text(content)
            starter.init_project(pctl, root, "shop", True)
            return (root / "Dockerfile").read_text(), (root / f"{pctl.PRODUCT['id']}/apps/shop/paas.toml").read_text()

        image, paas = init("i1", self.app(**self.PRISMA))
        self.assertEqual(tomllib.loads(paas)["release"], {"command": ["prisma", "migrate", "deploy"]})
        self.assertNotIn("omit=dev", image, "its program is one of the development packages")
        for name, files, line in (("i2", self.app(**self.PRISMA, **self.IMAGE), '# command = ["npx", "prisma", "migrate", "deploy"]'),
                                  ("i3", self.app(**{**self.PRISMA, "prisma/schema.prisma": 'datasource db {\n  provider = "sqlite"\n}\n'}), '# command = ["prisma", "migrate", "deploy"]')):
            image, paas = init(name, files)
            self.assertIn(f"nothing runs the migrations in prisma/migrations/ until these two lines are switched on (docs/jobs.md){'; the image has to bring the program' if name == 'i2' else ''}\n{line}\n", paas)
            self.assertNotIn("release", tomllib.loads(paas))
            self.assertEqual(tomllib.loads(paas.replace("# [release]", "[release]").replace("# command", "command"))["release"]["command"][-3:], ["prisma", "migrate", "deploy"])
        self.assertNotIn("[release]", init("i4", self.app())[1])

    def test_an_app_without_one_is_told_nothing(self):
        _, paas, said = self.proposal(self.app())
        self.assertEqual((paas.get("release"), said), (None, ""))


class WaitsForItsFirstImage(unittest.TestCase):
    def test_the_unbuilt_digest_is_recognised(self):
        spec = {"compose": {"services": {"web": {"image": f"127.0.0.1:5000/shop@{pctl.UNBUILT}"}}}}
        self.assertTrue(pctl.awaits_first_image(spec))
        spec["compose"]["services"]["web"]["image"] = "127.0.0.1:5000/shop@sha256:" + "1" * 64
        self.assertFalse(pctl.awaits_first_image(spec))


def types_ns(**kw):
    import types
    return types.SimpleNamespace(**kw)
