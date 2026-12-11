"""Onboarding engine: static analysis of a synthetic repository (no network, no code execution)."""
import importlib.util
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
# As root, policy rendering drops privileges through a systemd scope: that needs systemd as init (not a plain container).
ROOT_WITHOUT_SYSTEMD = os.geteuid() == 0 and bool(shutil.which("systemd-run")) and not Path("/run/systemd/system").is_dir()
sys.path.insert(0, str(ROOT / "pctl"))
spec = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pctl)
import onboarding as ob  # noqa: E402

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
        ctx = pctl.Ctx(Path(self.tmp.name) / "none.toml")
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
        self.assertIn('secrets = "secrets.production.env.age"', pr["files"]["apps/shop/paas.toml"])
        self.assertIn('LOG_LEVEL: "info"', pr["files"]["apps/shop/compose.yaml"])
        self.assertNotIn("DATABASE_URL", pr["files"]["apps/shop/compose.yaml"])     # secrets never in compose
        self.assertFalse(pr["capacity"]["fits"])                             # 2 envs x 2 (blue/green) x 608m > 768m free
        self.assertEqual(pr["risk"]["level"], "high")
        self.assertEqual(pr["path"]["mode"], "manual")
        self.assertEqual(sorted(pr["secrets_required"]), ["DATABASE_URL", "STRIPE_SECRET_KEY"])
        with self.assertRaises(pctl.PctlError):
            ob.propose(pctl, ctx, ob.analyze(self.root), {"name": "Bad Name"})

    def test_public_repo_fetch_refuses_internal_targets(self):
        for url in ("http://github.com/a/b", "https://127.0.0.1/a/b", "https://localhost/a/b", "file:///etc", "https://github.com/a"):
            with self.assertRaises(ob.SourceError):
                ob.fetch_public_repo(url)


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


class WaitsForItsFirstImage(unittest.TestCase):
    def test_the_unbuilt_digest_is_recognised(self):
        spec = {"compose": {"services": {"web": {"image": f"127.0.0.1:5000/shop@{pctl.UNBUILT}"}}}}
        self.assertTrue(pctl.awaits_first_image(spec))
        spec["compose"]["services"]["web"]["image"] = "127.0.0.1:5000/shop@sha256:" + "1" * 64
        self.assertFalse(pctl.awaits_first_image(spec))


def types_ns(**kw):
    import types
    return types.SimpleNamespace(**kw)
