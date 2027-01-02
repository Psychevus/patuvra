"""Push-to-deploy: config, the compose edit, GHCR lookups, image checks, the per-app state machine across
environments (staging before production, approvals, failures, retries), GitHub deployment reports and the signed
state commit. Nothing leaves the machine: GitHub, GHCR and Docker are fakes, and git runs on local repositories."""
import fcntl
import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
spec = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pctl)
import autodeploy as ad  # noqa: E402

PAAS = {"name": "shop", "route_service": "web", "port": 3000, "health_path": "/",
        "env": {"staging": {}, "production": {}}}
GOOD = {"repo": "github-shop:Acme/shop.git", "image": "ghcr.io/acme/shop"}
TREE = "a" * 40
COMMIT = "c" * 40
DIGEST = "sha256:" + "d" * 64
LOCAL = "127.0.0.1:5000/shop@sha256:" + "e" * 64

COMPOSE = """# shop: comments stay
services:
  web:
    image: 127.0.0.1:5000/shop@sha256:0000   # pinned
    user: "10001:10001"
    healthcheck:
      # the image line of another service must not change
      test: ["CMD", "node", "-e", "image: not-a-key"]
  worker:
    image: 127.0.0.1:5000/worker@sha256:1111
volumes:
  data: {}
"""


def git(*args, cwd=None):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@test", *args], cwd=cwd, check=True,
                          capture_output=True, text=True, env={**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null"}).stdout


class Config(unittest.TestCase):
    def test_defaults_and_derived_fields(self):
        c = ad.validate("shop", GOOD, PAAS)
        self.assertEqual((c["branch"], c["service"], c["envs"]), ("main", "web", ["staging", "production"]))
        self.assertEqual((c["github"], c["source_url"]), ("Acme/shop", "https://github.com/Acme/shop"))
        c = ad.validate("shop", {**GOOD, "envs": ["production"], "branch": "release/v2", "service": "api"}, PAAS)
        self.assertEqual((c["envs"], c["branch"], c["service"]), (["production"], "release/v2", "api"))

    def test_a_public_repository_needs_no_key(self):
        for repo in ("https://github.com/Acme/shop.git", "https://github.com/Acme/shop"):
            c = ad.validate("shop", {"repo": repo, "build": "server"}, PAAS)
            self.assertEqual((c["github"], c["source_url"], c["source"]), ("Acme/shop", "https://github.com/Acme/shop", "server"))

    def test_preview_is_never_a_target(self):
        paas = {**PAAS, "env": {"preview": {}, "production": {}}}
        self.assertEqual(ad.validate("shop", GOOD, paas)["envs"], ["production"])
        with self.assertRaises(ad.AutodeployError):
            ad.validate("shop", {**GOOD, "envs": ["preview"]}, paas)

    def test_switched_off_env_is_never_a_target(self):
        paas = {**PAAS, "env": {"staging": {"enabled": False}, "production": {}}}
        self.assertEqual(ad.validate("shop", GOOD, paas)["envs"], ["production"])        # left out by default
        with self.assertRaisesRegex(ad.AutodeployError, "enabled = false"):
            ad.validate("shop", {**GOOD, "envs": ["staging", "production"]}, paas)    # named: refused, not skipped

    def test_rejects(self):
        bad = [{**GOOD, "repo": "-oProxyCommand=x:Acme/shop.git"}, {**GOOD, "repo": "http://github.com/Acme/shop.git"},
               {**GOOD, "repo": "https://gitlab.com/Acme/shop.git"}, {**GOOD, "repo": "https://user@github.com/Acme/shop.git"},
               {**GOOD, "repo": "https://github.com/Acme/shop.git?x=1"}, {**GOOD, "repo": "https://github.com/Acme"},
               {**GOOD, "repo": "https://github.com.evil.test/Acme/shop.git"}, {**GOOD, "repo": "https://github.com/-x/shop.git"},
               {**GOOD, "repo": "ext::sh -c x"}, {**GOOD, "image": "ghcr.io/Acme/shop"},
               {**GOOD, "image": "ghcr.io/acme/shop:latest"}, {**GOOD, "image": "docker.io/acme/shop"},
               {**GOOD, "branch": "-x"}, {**GOOD, "branch": "a..b"}, {**GOOD, "envs": ["dev"]},
               {**GOOD, "envs": ["staging", "staging"]}, {**GOOD, "envs": []}, {**GOOD, "service": "a b"},
               {**GOOD, "token": "x"}]
        for raw in bad:
            with self.subTest(raw=raw), self.assertRaises(ad.AutodeployError):
                ad.validate("shop", raw, PAAS)

    def test_not_part_of_the_release_identity(self):
        with tempfile.TemporaryDirectory() as t:
            repo = Path(t)
            (repo / "apps" / "shop").mkdir(parents=True)
            (repo / "apps" / "shop" / "paas.toml").write_text(
                'name = "shop"\nroute_service = "web"\nport = 3000\nhealth_path = "/"\n[env.production]\n'
                '[autodeploy]\nrepo = "github-shop:Acme/shop.git"\nimage = "ghcr.io/acme/shop"\n')
            paas = pctl.load_paas(repo, "shop")
            self.assertNotIn("autodeploy", pctl.env_config(types.SimpleNamespace(p={"domain": "x.test"}), paas, "production"))


class ComposeEdit(unittest.TestCase):
    def test_only_the_service_image_changes(self):
        out = ad.set_image(COMPOSE, "web", LOCAL)
        self.assertIn(f"    image: {LOCAL}   # pinned\n", out)
        self.assertEqual([l for l in out.splitlines() if l != f"    image: {LOCAL}   # pinned"],
                         [l for l in COMPOSE.splitlines() if "shop@sha256:0000" not in l])
        out = ad.set_image(COMPOSE, "worker", LOCAL)
        self.assertIn(f"  worker:\n    image: {LOCAL}\n", out)
        self.assertIn("shop@sha256:0000", out)

    def test_also_services_run_the_same_image(self):
        out = ad.set_image(COMPOSE, "web", LOCAL, ["worker"])
        self.assertEqual(out.count(f"image: {LOCAL}"), 2)
        with self.assertRaises(ad.AutodeployError):
            ad.set_image(COMPOSE, "web", LOCAL, ["worker", "db"])           # every listed service must be there
        c = ad.validate("shop", {**GOOD, "also": ["worker"]}, PAAS)
        self.assertEqual(c["also"], ["worker"])
        self.assertNotIn("also", ad.validate("shop", GOOD, PAAS))           # unchanged config for everyone else
        for bad in (["web"], ["a b"], "worker", ["w", "w"], [f"w{i}" for i in range(9)]):
            with self.subTest(bad=bad), self.assertRaises(ad.AutodeployError):
                ad.validate("shop", {**GOOD, "also": bad}, PAAS)
        toml = ad.preview_toml("shop", {**c, "github": "Acme/shop"}, {"pr": 4, "commit": "a" * 40, "expires": "x"}, "img@sha256:1")
        self.assertIn('images = { "web" = "img@sha256:1", "worker" = "img@sha256:1" }', toml)

    def test_missing_or_ambiguous(self):
        with self.assertRaises(ad.AutodeployError):
            ad.set_image(COMPOSE, "db", LOCAL)
        with self.assertRaises(ad.AutodeployError):
            ad.set_image(COMPOSE.replace('    user: "10001:10001"', "    image: other"), "web", LOCAL)
        with self.assertRaises(ad.AutodeployError):          # an image under another top-level key is not a service
            ad.set_image("x-anchors:\n  web:\n    image: a\n", "web", LOCAL)


class Registry(unittest.TestCase):
    def test_token_anonymous_and_with_credentials(self):
        seen = []

        def http(method, url, headers):
            seen.append(headers)
            return 200, {}, b'{"token": "t1"}'
        self.assertEqual(ad.ghcr_token(None, "acme/shop", http), "t1")
        self.assertNotIn("Authorization", seen[-1])
        ad.ghcr_token({"username": "bot", "token": "p"}, "acme/shop", http)
        self.assertTrue(seen[-1]["Authorization"].startswith("Basic "))
        with self.assertRaises(ad.AutodeployError):
            ad.ghcr_token(None, "acme/shop", lambda *a: (401, {}, b""))

    def test_digest(self):
        ok = lambda *a: (200, {"docker-content-digest": DIGEST}, b"")
        self.assertEqual(ad.ghcr_digest("ghcr.io/acme/shop", "tree-x", "t", ok), DIGEST)
        self.assertIsNone(ad.ghcr_digest("ghcr.io/acme/shop", "tree-x", "t", lambda *a: (404, {}, b"")))
        for bad in ((403, {}, b""), (500, {}, b""), (200, {"docker-content-digest": "sha256:zz"}, b"")):
            with self.subTest(bad=bad), self.assertRaises(ad.AutodeployError):
                ad.ghcr_digest("ghcr.io/acme/shop", "tree-x", "t", lambda *a, b=bad: b)

    def test_labels(self):
        cfg = ad.validate("shop", GOOD, PAAS)
        good = {ad.TREE_LABEL: TREE, ad.SOURCE_LABEL: "https://github.com/acme/Shop.git/", ad.REVISION_LABEL: COMMIT}
        self.assertEqual(ad.check_labels(good, TREE, cfg), COMMIT)
        self.assertEqual(ad.check_labels({**good, ad.REVISION_LABEL: "x"}, TREE, cfg), "")
        for bad in ({**good, ad.TREE_LABEL: "b" * 40}, {**good, ad.SOURCE_LABEL: "https://github.com/evil/shop"}, {}):
            with self.subTest(bad=bad), self.assertRaises(ad.AutodeployError):
                ad.check_labels(bad, TREE, cfg)


class BringIn(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp())
        self.ctx = types.SimpleNamespace(run=self.t, policy={})
        self.cfg = ad.validate("shop", GOOD, PAAS)
        self.calls = []

    def tearDown(self):
        subprocess.run(["rm", "-rf", str(self.t)])

    def docker(self, arch="amd64", labels=None):
        labels = labels if labels is not None else {ad.TREE_LABEL: TREE, ad.SOURCE_LABEL: "https://github.com/Acme/shop",
                                                    ad.REVISION_LABEL: COMMIT}

        def run(args, env=None):
            cfgdir = Path(env["DOCKER_CONFIG"])
            self.calls.append((args, (cfgdir / "config.json").exists() and oct((cfgdir / "config.json").stat().st_mode & 0o777)))
            if args[0] == "image":
                return json.dumps([{"Os": "linux", "Architecture": arch, "Config": {"Labels": labels}}])
            if args[0] == "push":
                return f"tree-aaaaaaaaaaaa: digest: sha256:{'e' * 64} size: 1234\n"
            return ""
        return run

    def test_copies_by_digest_and_cleans_the_credential(self):
        ref, named = ad.bring_in(self.ctx, "shop", self.cfg, DIGEST, TREE, {"username": "bot", "token": "p"}, self.docker())
        self.assertEqual((ref, named), (LOCAL, COMMIT))
        self.assertEqual(self.calls[0][0], ["pull", "--quiet", "--platform", "linux/amd64", f"ghcr.io/acme/shop@{DIGEST}"])
        self.assertEqual(self.calls[0][1], "0o600")
        self.assertEqual(self.calls[2][0], ["tag", f"ghcr.io/acme/shop@{DIGEST}", "127.0.0.1:5000/shop:tree-aaaaaaaaaaaa"])
        self.assertEqual(list(self.t.iterdir()), [])                    # the temporary docker config is gone

    def test_refuses_wrong_platform_or_labels(self):
        with self.assertRaises(ad.AutodeployError):
            ad.bring_in(self.ctx, "shop", self.cfg, DIGEST, TREE, None, self.docker(arch="arm64"))
        with self.assertRaises(ad.AutodeployError):
            ad.bring_in(self.ctx, "shop", self.cfg, DIGEST, TREE, None, self.docker(labels={ad.TREE_LABEL: "b" * 40}))
        self.assertFalse(any(c[0][0] == "push" for c in self.calls))
        self.assertEqual(list(self.t.iterdir()), [])


class Decide(unittest.TestCase):
    def test_matrix(self):
        live = {"commit": COMMIT, "digest": DIGEST, "image": LOCAL, "state": "live"}
        self.assertEqual(ad.decide(live, COMMIT, None), "wait")
        self.assertEqual(ad.decide({}, COMMIT, DIGEST), "deploy")
        self.assertEqual(ad.decide({**live, "digest": "sha256:" + "f" * 64}, COMMIT, DIGEST), "deploy")
        self.assertEqual(ad.decide({**live, "image": None}, COMMIT, DIGEST), "deploy")
        self.assertEqual(ad.decide(live, "b" * 40, DIGEST), "same")
        self.assertEqual(ad.decide({**live, "state": "awaiting-approval"}, "b" * 40, DIGEST), "resume")
        self.assertEqual(ad.decide({**live, "state": "failed"}, COMMIT, DIGEST), "resume")
        self.assertEqual(ad.decide({**live, "state": "failed"}, COMMIT, DIGEST, retry=True), "deploy")


class Git(unittest.TestCase):
    def test_head_and_tree_from_a_repository(self):
        with tempfile.TemporaryDirectory() as t:
            src = Path(t) / "src"
            src.mkdir()
            git("init", "-q", "-b", "main", cwd=src)
            (src / "a.txt").write_text("1")
            git("add", ".", cwd=src)
            git("commit", "-q", "-m", "first change", cwd=src)
            head = git("rev-parse", "HEAD", cwd=src).strip()
            tree = git("rev-parse", "HEAD^{tree}", cwd=src).strip()
            ctx = types.SimpleNamespace(state=Path(t) / "state", p={})
            cfg = {"repo": str(src), "branch": "main", "github": "Acme/shop"}
            self.assertEqual(ad.branch_head(ctx, cfg), head)
            self.assertEqual(ad.tree_of(ctx, "shop", cfg, head), (tree, "first change"))
            git("commit", "-q", "--allow-empty", "-m", "release", cwd=src)           # same content, new commit
            head2 = git("rev-parse", "HEAD", cwd=src).strip()
            self.assertEqual(ad.tree_of(ctx, "shop", cfg, head2)[0], tree)
            with self.assertRaises(ad.AutodeployError):
                ad.tree_of(ctx, "shop", cfg, head)                                   # moved since ls-remote
            with self.assertRaises(ad.AutodeployError):
                ad.branch_head(ctx, {**cfg, "branch": "nope"})

    def test_a_server_that_never_answers_is_asked_once_in_a_run(self):
        """Each app that lives there cost the run two minutes, and its previews two more; those that live elsewhere waited
        behind them (R14-70)."""
        self.addCleanup(ad.SILENT.clear)
        real, ctx = ad._git, types.SimpleNamespace(state=Path("/nonexistent"), p={})
        with socket.create_server(("127.0.0.1", 0)) as s, \
                mock.patch.object(ad, "_git", lambda *a, **k: real(*a, **{**k, "timeout": 1})):
            url = f"https://127.0.0.1:{s.getsockname()[1]}/acme/shop.git"
            cfg = {"repo": url, "branch": "main", "github": "Acme/shop", "git": {"transport": "https", "host": "git.example.com"}}
            began = time.monotonic()
            for _ in range(4):
                with self.assertRaisesRegex(ad.AutodeployError, "^git.example.com does not answer; the next run asks again$"):
                    ad.branch_head(ctx, cfg)
            with self.assertRaisesRegex(ad.AutodeployError, "git.example.com does not answer"):
                ad.remote_refs(ctx, cfg)
            self.assertLess(time.monotonic() - began, 4.5, "one second for the first, and nothing for the four after it")
            with self.assertRaisesRegex(ad.AutodeployError, "git ls-remote did not end within 1 seconds"):
                ad.branch_head(ctx, {**cfg, "git": {"transport": "https", "host": ""}})            # another server is asked

    def test_a_fetch_that_took_too_long_silences_nobody(self):
        self.addCleanup(ad.SILENT.clear)
        with mock.patch.object(ad.subprocess, "run", side_effect=subprocess.TimeoutExpired(["git"], 300)), \
                self.assertRaisesRegex(ad.AutodeployError, "git fetch did not end within 300 seconds"):
            ad._git(types.SimpleNamespace(state=Path("/nonexistent"), p={}), "-C", "/", "fetch", "--", "https://git.example.com/a", timeout=300,
                    remote={"transport": "https", "host": "git.example.com"})
        self.assertEqual(ad.SILENT, {})


class P:
    """The pctl module with the deploy machinery replaced by recorders."""
    PctlError = pctl.PctlError

    def __init__(self, results):
        self.results, self.deploys, self.synced = results, [], 0

    def __getattr__(self, name):
        return getattr(pctl, name)

    def sync_repo(self, ctx):
        # reconcile checks out the same working tree under pctl's lock: a sync outside it collides on index.lock
        fd = os.open(ctx.run / "pctl.lock", os.O_RDWR)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            pass
        else:
            raise AssertionError("the state repository was synced without pctl's lock")
        finally:
            os.close(fd)
        self.synced += 1

    def build_spec(self, ctx, app, env):
        return {"app": app, "env": env, "release": f"{len(env):x}{len(self.deploys):063d}", "env_config": {"hosts": [f"{env}.x"]}}

    def recover(self, ctx):
        return []

    def deploy(self, ctx, spec, *, source, approve=False, reason="", ahead=None):
        # the deploy runs under pctl's lock, so the watchdog's recovery cannot tear it down mid-health-check
        fd = os.open(ctx.run / "pctl.lock", os.O_RDWR)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            pass
        else:
            raise AssertionError("deploy ran without pctl's lock")
        finally:
            os.close(fd)
        self.waits = ahead.limit                            # for an image: other apps' pushes wait for this run
        self.deploys.append((spec["env"], spec["release"], source))
        res = self.results.get(spec["env"], "deployed")
        if isinstance(res, Exception):
            raise res
        if res == "awaiting-approval":
            p = ctx.env_dir(spec["app"], spec["env"]) / "pending.json"
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(json.dumps({"release": spec["release"], "risk": {"reasons": ["production", "memory headroom 10%"]}}))
        else:
            ctx.actives[(spec["app"], spec["env"])] = spec["release"]
        return res


class Flow(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp())
        self.events = []
        self.ctx = types.SimpleNamespace(state=self.t / "state", run=self.t / "run", p={"build_dir": str(self.t / "builds")}, repo=self.t / "repo", actives={}, conf_path=self.t / "none",
                                         conf_was=None)
        self.ctx.env_dir = lambda app, env: self.ctx.state / "apps" / app / env
        self.ctx.active = lambda app, env: ({"release": self.ctx.actives[(app, env)]} if (app, env) in self.ctx.actives else None)
        self.ctx.event = lambda kind, **kv: self.events.append(kind)
        self.cfg = ad.validate("shop", GOOD, PAAS)
        self.head = {"commit": COMMIT, "tree": TREE, "digest": DIGEST}
        self.brought = []
        orig = {k: getattr(ad, k) for k in ("branch_head", "tree_of", "ghcr_token", "ghcr_digest", "bring_in",
                                             "commit_state", "_creds", "report")}
        self.addCleanup(lambda: [setattr(ad, k, v) for k, v in orig.items()])
        ad.branch_head = lambda ctx, cfg: self.head["commit"]
        ad.tree_of = lambda ctx, app, cfg, commit: (self.head["tree"], "subject")
        ad.ghcr_token = lambda creds, path: "tok"
        ad.ghcr_digest = lambda image, tag, token: self.head["digest"] if tag == f"tree-{self.head['tree']}" else None
        ad.bring_in = lambda ctx, app, cfg, digest, tree, creds: (self.brought.append(digest) or LOCAL, COMMIT)
        ad.commit_state = lambda pctl_, ctx, app, service, ref, msg, also=(): "f" * 40
        ad._creds = lambda ctx: None
        ad.report = lambda *a, **k: None

    def tearDown(self):
        subprocess.run(["rm", "-rf", str(self.t)])

    def check(self, p, **kw):
        return ad.check_app(p, self.ctx, "shop", self.cfg, **kw)

    def test_waits_for_the_build_then_staging_then_production_after_approval(self):
        p = P({"production": "awaiting-approval"})
        self.head["digest"] = None
        r = self.check(p)
        self.assertEqual((r["state"], r["envs"]), ("waiting-for-build", {"staging": {"state": "queued"}, "production": {"state": "queued"}}))
        updated = r["updated"]
        self.assertEqual(self.check(p)["updated"], updated)                  # nothing rewritten while it waits
        self.head["digest"] = DIGEST
        r = self.check(p)
        self.assertEqual(r["state"], "awaiting-approval")
        self.assertEqual([d[0] for d in p.deploys], ["staging", "production"])
        self.assertEqual((p.deploys[0][2], p.waits), (f"autodeploy:{COMMIT[:12]}", 300))
        self.assertEqual((r["envs"]["staging"]["state"], r["envs"]["production"]["state"]), ("live", "awaiting-approval"))
        self.assertIn("memory headroom 10%", r["detail"])
        self.assertEqual(self.brought, [DIGEST])
        self.assertEqual(self.check(p)["state"], "awaiting-approval")           # no approval yet: no second deploy
        self.assertEqual(len(p.deploys), 2)
        rid = r["envs"]["production"]["release"]
        appr = self.ctx.env_dir("shop", "production") / "approvals" / rid
        appr.parent.mkdir(parents=True)
        appr.write_text("x")
        p.results["production"] = "deployed"
        p.build_spec = lambda ctx, app, env: {"app": app, "env": env, "release": rid}
        r = self.check(p)
        self.assertEqual((r["state"], r["envs"]["production"]["state"]), ("live", "live"))
        self.assertEqual([d[0] for d in p.deploys], ["staging", "production", "production"])
        self.assertEqual(self.brought, [DIGEST])                                 # the image was copied once
        self.assertIn("autodeploy.awaiting_approval", self.events)
        self.assertEqual(self.check(p)["updated"], r["updated"])                 # done: nothing more to do

    def test_approved_elsewhere_counts(self):
        p = P({"production": "awaiting-approval"})
        r = self.check(p)
        self.ctx.actives[("shop", "production")] = r["envs"]["production"]["release"]   # pctl deploy / reconcile ran it
        r = self.check(p)
        self.assertEqual(r["state"], "live")
        self.assertEqual(len(p.deploys), 2)

    def test_staging_failure_stops_production_and_is_not_retried_by_itself(self):
        p = P({"staging": pctl.PctlError("shop/staging: release failed at health; previous release keeps serving")})
        r = self.check(p)
        self.assertEqual((r["state"], r["envs"]["staging"]["state"], r["envs"]["production"]["state"]),
                         ("failed", "failed", "queued"))
        self.assertEqual([d[0] for d in p.deploys], ["staging"])
        self.assertIn("autodeploy.failed", self.events)
        self.check(p)
        self.assertEqual(len(p.deploys), 1)
        p.results["staging"] = "deployed"
        r = self.check(p, retry=True)
        self.assertEqual(r["state"], "live")
        self.assertEqual([d[0] for d in p.deploys], ["staging", "staging", "production"])

    def test_new_commit_same_content_reuses_the_image(self):
        p = P({})
        self.assertEqual(self.check(p)["state"], "live")
        self.head["commit"] = "b" * 40
        r = self.check(p)
        self.assertEqual((r["state"], r["commit"]), ("live", "b" * 40))
        self.assertIn("same content", r["detail"])
        self.assertEqual((len(p.deploys), self.brought), (2, [DIGEST]))

    def test_an_app_that_was_removed_and_launched_again_starts(self):
        """Its files wait for the first image, and the record of the app that had the name said "this image is already in", for good (R14-363)."""
        p, unbuilt, folder = P({}), "a@" + pctl.UNBUILT, self.ctx.repo / "apps/shop"
        self.assertEqual(self.check(p)["state"], "live")
        folder.mkdir(parents=True, exist_ok=True)
        for compose, again in (({"web": {"image": LOCAL}, "db": {"image": unbuilt}}, 0), ({"web": {"image": LOCAL}}, 0), ({"web": {"image": unbuilt}}, 1), (None, 0)):
            with self.subTest(compose=compose), mock.patch.object(pctl, "normalize_compose", lambda path, compose=compose: {"services": compose} if compose else 1 / 0):
                (folder / "compose.yaml").write_text(json.dumps(compose)) if compose else (folder / "compose.yaml").unlink()
                before = len(self.brought), len(p.deploys)
                self.assertEqual(self.check(p)["state"], "live")
                self.assertEqual((len(self.brought) - before[0], len(p.deploys) - before[1]), (again, 2 * again))

    def test_a_command_that_came_later_builds_the_same_commit_anew(self):
        """[release] command was added, and the recipe's image may not have what it needs (R14-356)."""
        p, run = P({}), ["prisma", "migrate", "deploy"]
        self.cfg = {**ad.validate("shop", {"repo": GOOD["repo"], "build": "server"}, PAAS)}
        entry = {"id": "1", "digest": DIGEST, "seconds": 3}
        with mock.patch.object(ad, "bring_in_server", lambda ctx, app, cfg, e, tree: (self.brought.append(e["digest"]) or LOCAL, COMMIT)):
            runs, asked = [], []
            lacks = lambda cfg: run in cfg["runs"] and entry["id"] == "1"  # noqa: E731
            fake = types.SimpleNamespace(with_runs=lambda pctl_, ctx, app, cfg: {**cfg, "runs": runs}, outgrown=lambda ctx, app, cfg, commit: lacks(cfg),
                                         lookup=lambda ctx, app, cfg, commit, tree, **k: asked.append(cfg["runs"]) or ((None, "waiting-for-build", "queued") if lacks(cfg) else (entry, "", "")))
            with mock.patch.object(ad, "_builder", lambda: fake):
                self.assertEqual(self.check(p)["state"], "live")
                self.check(p)
                self.assertEqual(asked, [[]], "nothing new: nobody asks for a build")
                runs = [run]
                self.assertEqual([self.check(p)["state"] for _ in range(2)], ["waiting-for-build"] * 2)
                self.assertEqual((asked, self.brought), ([[], [run], [run]], [DIGEST]))
                entry.update(id="2", digest="sha256:" + "9" * 64)                             # built: the same commit, another image
                self.assertEqual((self.check(p)["state"], self.brought), ("live", [DIGEST, "sha256:" + "9" * 64]))
                self.check(p)
                self.assertEqual(len(asked), 4, "and that is all")

    def test_a_retry_copies_an_image_that_the_registry_lost(self):
        """A server put back from backups without images: `--retry` is what the restore advises."""
        p = P({})
        self.assertEqual(self.check(p)["state"], "live")
        for has, times in ((True, 1), (None, 2)):
            with mock.patch.object(ad, "in_registry", lambda reg, app, digest, has=has: has if (app, digest) == ("shop", LOCAL.split("@")[1]) else 1 / 0):
                self.check(p)                                                        # by itself it asks nobody
                self.assertEqual(self.check(p, retry=True)["state"], "live")
            self.assertEqual(len(self.brought), times)
        with mock.patch.object(ad, "in_registry", side_effect=OSError("connection refused")):
            self.check(p, retry=True)
        self.assertEqual(len(self.brought), 2)

    def test_a_failed_copy_is_recorded(self):
        def boom(*a):
            raise ad.AutodeployError("docker pull failed: denied")
        ad.bring_in = boom
        p = P({})
        r = self.check(p)
        self.assertEqual((r["state"], r["detail"]), ("failed", "docker pull failed: denied"))
        self.assertEqual(p.deploys, [])

    def test_dry_run_changes_nothing(self):
        p = P({})
        r = self.check(p, dry_run=True)
        self.assertEqual(r["state"], "would-deploy")
        self.assertEqual((p.deploys, self.brought, ad.load_record(self.ctx, "shop")), ([], [], {}))

    def test_a_repository_that_was_too_slow_is_asked_for_at_once_when_a_person_retries(self):
        """It rests by itself meanwhile (srccache.py): a try fetches all of it, and other apps' pushes wait for it."""
        slow = self.t / "state-git" / "src" / "shop.slow"
        slow.parent.mkdir(parents=True)
        slow.write_text("300")
        self.check(P({}))
        self.assertGreater(slow.stat().st_mtime, 0)
        self.check(P({}), retry=True)
        self.assertEqual(slow.stat().st_mtime, 0)

    def test_run_forgets_the_source_of_apps_that_are_gone_only_when_it_knows_which_are_there(self):
        p, old = P({}), self.t / "state-git" / "src" / "old.git"
        p.list_apps, p.load_paas = (lambda repo: ["shop"]), (lambda repo, app: {**PAAS, "autodeploy": GOOD})
        old.mkdir(parents=True)
        ad.run(p, self.ctx, dry_run=True)
        with mock.patch.object(p, "sync_repo", side_effect=pctl.PctlError("Git does not answer"), create=True):
            ad.run(p, self.ctx)
        self.assertTrue(old.exists())
        ad.run(p, self.ctx)
        self.assertFalse(old.exists())
        self.assertIn("autodeploy.source_removed", self.events)

    def test_run_isolates_apps_and_records_errors(self):
        p = P({})
        p.list_apps = lambda repo: ["shop", "bad", "plain"]
        p.load_paas = lambda repo, app: ({**PAAS, "autodeploy": GOOD} if app == "shop" else
                                         {**PAAS, "autodeploy": {"repo": "x"}} if app == "bad" else PAAS)
        out = ad.run(p, self.ctx)
        self.assertEqual([(t["app"], t["state"]) for t in out["targets"]], [("shop", "live"), ("bad", "config-error")])
        ad.branch_head = lambda ctx, cfg: (_ for _ in ()).throw(ad.AutodeployError("git ls-remote failed: timeout"))
        out = ad.run(p, self.ctx)
        self.assertEqual(out["targets"][0]["state"], "error")
        self.assertEqual(ad.load_record(self.ctx, "shop")["error"], "git ls-remote failed: timeout")
        self.assertEqual(self.events.count("autodeploy.error"), 1)
        ad.run(p, self.ctx)
        self.assertEqual(self.events.count("autodeploy.error"), 1)                 # the same error is reported once


class Report(unittest.TestCase):
    def test_posts_each_state_once(self):
        t = Path(tempfile.mkdtemp())
        self.addCleanup(subprocess.run, ["rm", "-rf", str(t)])
        ctx = types.SimpleNamespace(state=t)
        calls = []

        def http(method, url, headers=None, body=None):
            calls.append((method, url.split("api.github.com")[1], body))
            if url.endswith("/installation"):
                return 200, {"id": 7}
            if url.endswith("/access_tokens"):
                return 201, {"token": "inst"}
            if url.endswith("/deployments"):
                return 201, {"id": 99}
            return 201, {}
        fake = types.SimpleNamespace(load_secret=lambda ctx, pid: {"app_id": "1"}, jget=http,
                                     github_jwt=lambda cfg: "jwt")
        sys.modules["integrations"], old = fake, sys.modules.get("integrations")
        self.addCleanup(lambda: sys.modules.__setitem__("integrations", old) if old else sys.modules.pop("integrations"))
        p = P({})
        cfg = ad.validate("shop", GOOD, PAAS)
        rec = {"app": "shop", "commit": COMMIT, "envs": {"staging": {"state": "live"}, "production": {"state": "awaiting-approval",
               "detail": "risk gate"}}}
        ad.report(p, ctx, cfg, rec, http=http)
        posts = [c for c in calls if c[0] == "POST" and "/statuses" in c[1]]
        self.assertEqual(sorted(c[2]["state"] for c in posts), ["pending", "success"])
        live = next(c for c in posts if c[2]["state"] == "success")
        self.assertEqual(live[2]["environment_url"], "https://staging.x")
        dep = next(c for c in calls if c[1] == "/repos/Acme/shop/deployments" and c[2]["environment"] == "production")
        self.assertEqual((dep[2]["ref"], dep[2]["production_environment"], dep[2]["auto_merge"]), (COMMIT, True, False))
        n = len(calls)
        ad.report(p, ctx, cfg, rec, http=http)
        self.assertEqual(len(calls), n)                                          # nothing new: no API call at all
        rec["envs"]["production"] = {"state": "live"}
        ad.report(p, ctx, cfg, rec, http=http)
        self.assertEqual([c[1] for c in calls[n:] if "/deployments" in c[1]], ["/repos/Acme/shop/deployments/99/statuses"])

    def test_without_github_nothing_happens(self):
        fake = types.SimpleNamespace(load_secret=lambda ctx, pid: None)
        sys.modules["integrations"], old = fake, sys.modules.get("integrations")
        self.addCleanup(lambda: sys.modules.__setitem__("integrations", old) if old else sys.modules.pop("integrations"))
        ad.report(P({}), types.SimpleNamespace(state=Path("/nonexistent")), ad.validate("shop", GOOD, PAAS),
                  {"app": "shop", "commit": COMMIT, "envs": {"production": {"state": "live"}}},
                  http=lambda *a: self.fail("no call expected"))


class StateCommit(unittest.TestCase):
    @unittest.skipUnless(shutil.which("ssh-keygen"), "needs ssh-keygen")
    def test_signed_commit_with_only_the_image_changed(self):
        t = Path(tempfile.mkdtemp())
        self.addCleanup(subprocess.run, ["rm", "-rf", str(t)])
        origin = t / "state.git"
        git("init", "-q", "--bare", "-b", "main", str(origin))
        seed = t / "seed"
        git("clone", "-q", str(origin), str(seed))
        (seed / "apps" / "shop").mkdir(parents=True)
        (seed / "apps" / "shop" / "compose.yaml").write_text(COMPOSE)
        git("add", ".", cwd=seed)
        git("commit", "-q", "-m", "seed", cwd=seed)
        git("push", "-q", "origin", "HEAD:main", cwd=seed)
        key = t / "signing"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "ci", "-f", str(key)], check=True)
        signers = t / "allowed_signers"
        signers.write_text(f"ci@test {key.with_suffix('.pub').read_text().split()[0]} {key.with_suffix('.pub').read_text().split()[1]}\n")
        ctx = types.SimpleNamespace(state=t / "st", run=t / "run", p={"repo_branch": "main", "repo_url": str(origin)})
        ctx.state.mkdir()
        ctx.run.mkdir()
        p = P({})
        p.gitops_status = lambda ctx: {"signers": [{"principal": "ci@test", "private_key_on_host": str(key), "signing_key": str(key)}]}
        sha = ad.commit_state(p, ctx, "shop", "web", LOCAL, "shop: deploy\n\nAutodeploy-Commit: x\n")
        self.assertRegex(sha, r"^[0-9a-f]{40}$")
        check = t / "check"
        git("clone", "-q", str(origin), str(check))
        self.assertEqual((check / "apps" / "shop" / "compose.yaml").read_text(), ad.set_image(COMPOSE, "web", LOCAL))
        self.assertEqual(git("rev-parse", "HEAD", cwd=check).strip(), sha)
        v = subprocess.run(["git", "-c", "gpg.format=ssh", "-c", f"gpg.ssh.allowedSignersFile={signers}", "verify-commit", sha],
                           cwd=check, capture_output=True, text=True,     # the developer's own git config must not decide this
                           env={**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"})
        self.assertEqual(v.returncode, 0, v.stderr)
        self.assertIsNone(ad.commit_state(p, ctx, "shop", "web", LOCAL, "again"))     # already there: no commit
        self.assertEqual([x.name for x in ctx.run.iterdir()], [])   # root clones nothing into the broker's run tree (R8-11)



class RetryFromTheConsole(unittest.TestCase):
    """A retry asked for in the console is a file the next autodeploy run takes, once."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = Path(self.tmp.name)
        self.ctx = types.SimpleNamespace(state=t, events=[])
        self.ctx.event = lambda name, **kw: self.ctx.events.append((name, kw))
        self.p = types.SimpleNamespace(NAME_RE=pctl.NAME_RE, PctlError=pctl.PctlError, iso=lambda: "2026-12-08T00:00:00Z",
                                       write_atomic=lambda path, text: Path(path).write_text(text))
        self.real = ad.configs
        ad.configs = lambda p, ctx: [("web", {"branch": "main"})]

    def tearDown(self):
        ad.configs = self.real
        self.tmp.cleanup()

    def test_a_request_is_taken_once(self):
        out = ad.request_retry(self.p, self.ctx, "web", "console:0123abcd")
        self.assertTrue(out["requested"])
        self.assertEqual(self.ctx.events, [("autodeploy.retry_requested", {"app": "web", "actor": "console:0123abcd"})])
        self.assertEqual(ad.take_retries(self.ctx), {"web"})
        self.assertEqual(ad.take_retries(self.ctx), set())

    def test_only_connected_apps_and_valid_names(self):
        with self.assertRaises(pctl.PctlError):
            ad.request_retry(self.p, self.ctx, "other", "console:0123abcd")
        with self.assertRaises(pctl.PctlError):
            ad.request_retry(self.p, self.ctx, "../web", "console:0123abcd")
        self.assertEqual(ad.take_retries(self.ctx), set())

if __name__ == "__main__":
    unittest.main()
