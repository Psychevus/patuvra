"""Pull request previews: which pull requests get one, the build queue of each preview, the file autodeploy writes to
the state repository, the cycle that brings previews in line with GitHub (new, expired, over the limit, merged or
closed), the private gate on the edge, the preview's own database (a copy of another environment's, owned by the
preview's role) and the Bridge route that opens a preview. Nothing leaves the machine: git, GitHub and Docker are
not touched."""
import importlib.util
import io
import os
import json
import re
import sys
import tempfile
import time
import tomllib
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import relfix  # noqa: E402
spec = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pctl)
import hostfacts  # noqa: E402
import autodeploy as ad  # noqa: E402
import builder as bd  # noqa: E402
import console  # noqa: E402
import pgload  # noqa: E402
import services as svc  # noqa: E402

PAAS = {"name": "shop", "route_service": "web", "port": 3000, "health_path": "/",
        "env": {"production": {}, "preview": {"memory": "512m"}}}
SERVER = {"repo": "github-shop:Acme/shop.git", "build": "server", "previews": True}
COMMIT, TREE = "c" * 40, "a" * 40
IMAGE = "127.0.0.1:5000/shop@sha256:" + "e" * 64
PASS = "A" * 21 + "-_" + "b" * 20


def ctx_in(tmp: Path, **policy):
    return types.SimpleNamespace(p={"build_dir": str(tmp / "build")}, state=tmp / "state", run=tmp / "run",
                                 policy=policy, event=lambda *a, **k: None)


class Config(unittest.TestCase):
    def test_previews_are_opt_in_for_server_builds(self):
        self.assertTrue(ad.validate("shop", SERVER, PAAS)["previews"])
        self.assertFalse(ad.validate("shop", {**SERVER, "previews": False}, PAAS)["previews"])
        self.assertFalse(ad.validate("shop", {k: v for k, v in SERVER.items() if k != "previews"}, PAAS)["previews"])

    def test_rejects(self):
        no_preview_env = {**PAAS, "env": {"production": {}}}
        for raw, paas in (({"repo": SERVER["repo"], "previews": True}, PAAS),        # CI builds: no previews here
                          ({**SERVER, "previews": "yes"}, PAAS),
                          (SERVER, no_preview_env)):
            with self.subTest(raw=raw), self.assertRaises(ad.AutodeployError):
                ad.validate("shop", raw, paas)


class OpenPulls(unittest.TestCase):
    def test_open_same_repository_pull_requests_only(self):
        main, feat, fork = "1" * 40, "2" * 40, "3" * 40
        refs = {"refs/heads/main": main, "refs/heads/feature": feat,
                "refs/pull/7/head": feat, "refs/pull/7/merge": "9" * 40,       # open, from a branch here
                "refs/pull/8/head": fork, "refs/pull/8/merge": "8" * 40,       # open, from a fork
                "refs/pull/9/head": main,                                        # merged or closed: no merge ref
                "refs/pull/10/head": feat, "refs/pull/10/merge": "7" * 40,     # a second one from the same branch
                "refs/pull/x/head": feat, "refs/tags/v1": feat}
        self.assertEqual(ad.open_pulls(refs), {7: feat, 10: feat})
        self.assertEqual(ad.open_pulls({}), {})


class PreviewFile(unittest.TestCase):
    def test_written_file_is_a_valid_preview(self):
        cfg = ad.validate("shop", SERVER, PAAS)
        future = pctl.iso(time.time() + 3600)
        r = {"pr": 7, "commit": COMMIT, "subject": 'Fix "quotes" \\ and ünïcode\n# not a key = 1',
             "expires": future}
        text = ad.preview_toml("shop", cfg, r, IMAGE)
        self.assertTrue(text.isascii())
        parsed = tomllib.loads(text)
        self.assertEqual(parsed, {"expires": future, "images": {"web": IMAGE}})
        with tempfile.TemporaryDirectory() as t:
            d = Path(t) / "apps" / "shop" / "previews"
            d.mkdir(parents=True)
            (d / "pr-7.toml").write_text(text)
            self.assertEqual(pctl.list_previews(Path(t), "shop"), {"pr-7": parsed})
        self.assertFalse(pctl.preview_expired(parsed))
        self.assertTrue(pctl.preview_expired({**parsed, "expires": pctl.iso(time.time() - 60)}))


class Queue(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.ctx = ctx_in(Path(self.t.name))
        self._kick = bd.kick_worker
        bd.kick_worker = lambda: None
        self.cfg = ad.validate("shop", SERVER, PAAS)

    def tearDown(self):
        bd.kick_worker = self._kick
        self.t.cleanup()

    def test_a_preview_has_its_own_queue_and_ref(self):
        bd.request(self.ctx, "shop", self.cfg, COMMIT, TREE, queue="shop--pr-7", fetch_ref="refs/pull/7/head")
        q = bd.queued(self.ctx, "shop", "shop--pr-7")
        self.assertEqual((q["queue"], q["fetch_ref"], q["preview"], q["commit"]),
                         ("shop--pr-7", "refs/pull/7/head", "pr-7", COMMIT))
        self.assertIsNone(bd.queued(self.ctx, "shop"))                 # the branch's own request is separate
        self.assertTrue((bd.Paths(self.ctx).queue / "shop--pr-7.json").exists())

    def test_bad_queue_or_ref_is_refused(self):
        for kw in ({"queue": "shop--pr-7", "fetch_ref": "refs/heads/main"},
                   {"queue": "shop--pr-7", "fetch_ref": "refs/pull/7/head:refs/heads/main"},
                   {"queue": "../shop", "fetch_ref": "refs/pull/7/head"},
                   {"queue": "shop--pr-x", "fetch_ref": "refs/pull/7/head"},
                   {"queue": "shop--pr-8", "fetch_ref": "refs/pull/7/head"},      # another pull request's ref
                   {"queue": "other--pr-7", "fetch_ref": "refs/pull/7/head"},
                   {"fetch_ref": "refs/pull/7/head"}):
            with self.subTest(kw=kw), self.assertRaises(bd.BuildError):
                bd.request(self.ctx, "shop", self.cfg, COMMIT, TREE, **kw)

    def test_branches_are_built_before_previews(self):
        bd.request(self.ctx, "shop", self.cfg, COMMIT, TREE, queue="shop--pr-7", fetch_ref="refs/pull/7/head")
        time.sleep(0.01)
        bd.request(self.ctx, "shop", self.cfg, "d" * 40, "e" * 40)
        order = [f.stem for f, _ in bd.pending(bd.Paths(self.ctx))]
        self.assertEqual(order, ["shop", "shop--pr-7"])

    def test_preview_builds_never_stand_for_the_branch(self):
        self.assertEqual(ad.build_behind({}, [{"id": "p", "preview": "pr-7"}, {"id": "m"}])["id"], "m")
        self.assertIsNone(ad.build_behind({}, [{"id": "p", "preview": "pr-7"}]))


class Cycle(unittest.TestCase):
    """check_previews with GitHub, the builds and the deploys replaced: which previews are kept, made or removed."""

    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.ctx = ctx_in(Path(self.t.name), max_previews_per_app=1, preview_ttl_hours=72)
        self.cfg = ad.validate("shop", SERVER, PAAS)
        self.refs = {}
        self.age = {}                                       # pull request -> hours since its last commit
        self.removed, self.deployed = [], []
        self.saved = {k: getattr(ad, k) for k in ("remote_refs", "pull_head", "preview_one", "remove_preview")}
        ad.remote_refs = lambda ctx, cfg: dict(self.refs)
        ad.pull_head = lambda ctx, app, cfg, n, commit: (TREE, f"change {n}", int(time.time() - 3600 * self.age.get(n, 1)))

        def one(pctl_, ctx, app, cfg, env, r, dry_run=False, retry=False):
            self.deployed.append(env)
            return {**r, "state": "live"}
        ad.preview_one = one
        ad.remove_preview = lambda pctl_, ctx, app, env, why: self.removed.append((env, why)) or True

    def tearDown(self):
        for k, v in self.saved.items():
            setattr(ad, k, v)
        self.t.cleanup()

    def open(self, *numbers):
        self.refs = {"refs/heads/main": "1" * 40}
        for n in numbers:
            self.refs[f"refs/heads/b{n}"] = f"{n:040d}"
            self.refs[f"refs/pull/{n}/head"] = f"{n:040d}"
            self.refs[f"refs/pull/{n}/merge"] = "f" * 40

    def test_newest_first_within_the_limit(self):
        self.open(7, 10)
        recs = ad.check_previews(pctl, self.ctx, "shop", self.cfg)
        self.assertEqual((recs["pr-10"]["state"], recs["pr-7"]["state"]), ("live", "waiting"))
        self.assertEqual(self.deployed, ["pr-10"])
        self.assertEqual([e for e, _ in self.removed], ["pr-7"])      # never left running over the limit
        self.assertEqual(recs["pr-10"]["url"], "https://github.com/Acme/shop/pull/10")
        self.assertEqual(ad.load_previews(self.ctx, "shop"), recs)

    def test_no_commit_for_the_ttl_expires_it(self):
        self.open(7, 10)
        self.age[10] = 80
        recs = ad.check_previews(pctl, self.ctx, "shop", self.cfg)
        self.assertEqual((recs["pr-10"]["state"], recs["pr-7"]["state"]), ("expired", "live"))
        self.assertIn("72 hours", recs["pr-10"]["detail"])
        self.assertEqual([e for e, _ in self.removed], ["pr-10"])

    def test_same_head_is_not_fetched_again(self):
        self.open(7)
        ad.check_previews(pctl, self.ctx, "shop", self.cfg)
        ad.pull_head = lambda *a: self.fail("fetched again")
        self.assertEqual(ad.check_previews(pctl, self.ctx, "shop", self.cfg)["pr-7"]["state"], "live")

    def test_merged_or_closed_is_removed_and_forgotten(self):
        self.open(7)
        ad.check_previews(pctl, self.ctx, "shop", self.cfg)
        self.open()
        self.assertEqual(ad.check_previews(pctl, self.ctx, "shop", self.cfg), {})
        self.assertEqual(self.removed, [("pr-7", "the pull request was merged or closed")])

    def test_switched_off_removes_every_preview(self):
        self.open(7)
        ad.check_previews(pctl, self.ctx, "shop", self.cfg)
        off = ad.validate("shop", {**SERVER, "previews": False}, PAAS)
        self.assertEqual(ad.check_previews(pctl, self.ctx, "shop", off), {})
        self.assertEqual(self.removed, [("pr-7", "previews are switched off for the app")])

    def test_a_removal_that_fails_is_kept_for_the_next_run(self):
        self.open(7)
        ad.check_previews(pctl, self.ctx, "shop", self.cfg)
        self.open()

        def boom(*a):
            raise pctl.PctlError("docker is down")
        ad.remove_preview = boom
        recs = ad.check_previews(pctl, self.ctx, "shop", self.cfg)
        self.assertEqual(recs["pr-7"]["state"], "removing")
        self.assertIn("docker is down", recs["pr-7"]["detail"])

    def test_dry_run_changes_nothing(self):
        self.open(7)
        recs = ad.check_previews(pctl, self.ctx, "shop", self.cfg, dry_run=True)
        self.assertEqual(recs["pr-7"]["state"], "live")             # preview_one is the fake here
        self.assertEqual(ad.load_previews(self.ctx, "shop"), {})


class Gate(unittest.TestCase):
    def setUp(self):
        relfix.trust(self, pctl)
        self.tmp = tempfile.TemporaryDirectory()
        conf = Path(self.tmp.name) / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{self.tmp.name}/state"\nrun_dir = "{self.tmp.name}/run"\n'
                        'memory_budget = "1g"\ndomain = "poc.test"\npreview_domain = "Example.COM"\n')
        os.environ["PAAS_DOCKER_DAEMON_JSON"] = str(Path(self.tmp.name) / "nodaemon.json")
        self.ctx = pctl.Ctx(conf)

    def tearDown(self):
        self.tmp.cleanup()

    def routes(self, gate=PASS):
        cfg = pctl.render_caddy(self.ctx, {"shop/pr-7": {"hosts": ["pr-7--shop.example.com"], "upstream": "203.0.113.4:80",
                                                         "release": "r", "gate": gate},
                                           "shop/production": {"hosts": ["shop.example.com"],
                                                               "upstream": "203.0.113.5:80", "release": "p"}})
        return cfg, cfg["apps"]["http"]["servers"]["edge"]["routes"]

    def test_the_platforms_own_checks_carry_the_pass(self):
        # The first real preview (psychevus pr-201) failed at proxy-verify with 401: the deploy's check through the edge
        # had no pass. probe() now sends it as the cookie the edge matches on.
        import http.server
        import threading
        seen = []

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append((self.headers.get("Host"), self.headers.get("Cookie")))
                ok = self.headers.get("Cookie") == f"paas_preview={PASS}"
                self.send_response(200 if ok else 401)
                self.send_header("X-Paas-Release", "r" if ok else "")
                self.end_headers()

            def log_message(self, *a):
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            self.ctx.p["proxy_url"] = f"http://127.0.0.1:{srv.server_address[1]}"
            self.assertEqual(pctl.probe(self.ctx, "pr-7--shop.example.com", "/health", gate=PASS), (200, "r"))
            self.assertEqual(pctl.probe(self.ctx, "shop.example.com", "/health")[0], 401)
            self.assertEqual(seen, [("pr-7--shop.example.com", f"paas_preview={PASS}"), ("shop.example.com", None)])
        finally:
            srv.shutdown()
            srv.server_close()
        src = (Path(pctl.__file__).parent / "hostboot.py").read_text()
        self.assertIn('probe(ctx, r["hosts"][0], "/", timeout=3, gate=r.get("gate"))', src)

    def test_boot_counts_an_app_whose_root_answers_400(self):
        # A media server answers 400 on "/" through the edge: the edge still stamps its release, so after a
        # reboot it is serving. The boot check read the header from 2xx answers only and reported it as down.
        import http.server
        import threading

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                media = self.headers.get("Host") == "media.example.com"
                self.send_response(400 if media else 200)
                self.send_header("X-Paas-Release", "m1" if media else "s1")
                self.end_headers()

            def log_message(self, *a):
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        saved, events = pctl.routes_table, []
        try:
            self.ctx.p["proxy_url"] = f"http://127.0.0.1:{srv.server_address[1]}"
            self.assertEqual(pctl.probe(self.ctx, "media.example.com", "/"), (400, "m1"))
            pctl.routes_table = lambda ctx: {
                "media/production": {"hosts": ["media.example.com"], "release": "m1"},
                "shop/production": {"hosts": ["shop.example.com"], "release": "s1"},
                "gone/production": {"hosts": ["gone.example.com"], "release": "other"}}
            self.ctx.event = lambda ev, **kw: events.append((ev, kw))
            res = pctl.boot_convergence(self.ctx, wait=1.5)
            self.assertEqual((res["serving"], res["not_serving"]), (2, ["gone/production"]))
        finally:
            pctl.routes_table = saved
            srv.shutdown()
            srv.server_close()

    def test_only_the_pass_opens_a_preview(self):
        cfg, routes = self.routes()
        mine = [r for r in routes if r.get("match") and "pr-7--shop.example.com" in r["match"][0].get("host", [])]
        self.assertEqual(len(mine), 3)
        opener, proxy, locked = mine
        self.assertEqual(opener["match"][0]["path"], ["/__paas/preview/" + PASS])
        h = opener["handle"][0]
        self.assertEqual((h["status_code"], h["headers"]["Location"]), (303, ["/"]))
        cookie = h["headers"]["Set-Cookie"][0]
        self.assertTrue(cookie.startswith(f"paas_preview={PASS}; "))
        for part in ("HttpOnly", "Secure", "SameSite=Lax", "Path=/"):
            self.assertIn(part, cookie)
        self.assertNotIn("Domain", cookie)                          # that host alone
        self.assertEqual(h["headers"]["Referrer-Policy"], ["no-referrer"])
        self.assertEqual(proxy["match"][0]["header"], {"Cookie": [f"*paas_preview={PASS}*"]})
        self.assertEqual([part["handler"] for part in relfix.ways(proxy["handle"][-1])], ["reverse_proxy"] * 2)
        self.assertEqual(locked["handle"][0]["status_code"], 401)
        self.assertNotIn("header", locked["match"][0])
        prod = [r for r in routes if r.get("match") and "shop.example.com" in r["match"][0].get("host", [])]
        self.assertEqual(len(prod), 1)                              # production: no gate, no cookie match
        self.assertNotIn("header", prod[0]["match"][0])
        enc = cfg["logging"]["logs"]["access"]["encoder"]
        f = enc["fields"]["request>uri"]
        logged = re.sub(f["regexp"], f["value"], f"/__paas/preview/{PASS}?x=1")
        self.assertEqual(logged, "/__paas/preview/REDACTED?x=1")

    def test_a_malformed_pass_never_renders(self):
        for gate in ("", "short", PASS + "x", PASS[:-1] + "*", PASS[:-1] + chr(10)):
            with self.subTest(gate=gate), self.assertRaises(pctl.PctlError):
                self.routes(gate)

    def test_pass_and_host(self):
        p1 = pctl.preview_pass(self.ctx, "shop", "pr-7")
        self.assertRegex(p1, r"^[A-Za-z0-9_-]{43}$")
        self.assertEqual(pctl.preview_pass(self.ctx, "shop", "pr-7"), p1)       # stable while the preview lives
        f = self.ctx.env_dir("shop", "pr-7") / "preview-pass"
        self.assertEqual(f.stat().st_mode & 0o777, 0o600)
        self.assertNotEqual(pctl.preview_pass(self.ctx, "shop", "pr-8"), p1)
        self.assertEqual(pctl.preview_domain(self.ctx), "example.com")
        env = pctl.env_config(self.ctx, {**PAAS, "env": {"production": {}, "preview": {}}}, "pr-7", {"images": {}})
        self.assertEqual((env["hosts"], env["secrets"], env["preview"]), (["pr-7--shop.example.com"], None, True))
        with self.assertRaises(pctl.PctlError):
            pctl.preview_link(self.ctx, "shop", "production")
        with self.assertRaises(pctl.PctlError):
            pctl.preview_link(self.ctx, "shop", "pr-7")                          # not deployed


    def test_a_private_environment_is_gated_like_a_preview(self):
        envc = pctl.env_config(self.ctx, {**PAAS, "env": {"production": {"private": True}, "staging": {}}}, "production")
        self.assertTrue(pctl.is_private(envc))
        self.assertFalse(pctl.is_private(pctl.env_config(self.ctx, {**PAAS, "env": {"production": {}}}, "production")))
        self.assertFalse(pctl.is_private({"private": "yes"}))                  # only a real true
        gate = pctl.route_gate(self.ctx, {"app": "shop", "env": "production", "env_config": envc})["gate"]
        self.assertEqual(gate, pctl.preview_pass(self.ctx, "shop", "production"))
        # a live private environment opens from Bridge like a preview: on the name and with the pass that the front door has now
        door = self.ctx.state / "routes.json"

        def told(**r):
            door.write_text(json.dumps({"shop/production": {"hosts": ["shop.example.com", "www.example.com"], "upstream": "x:80", "release": "e" * 64, **r}}))
        told(gate=gate)
        self.assertEqual(pctl.preview_link(self.ctx, "shop", "production"), f"https://shop.example.com/__paas/preview/{gate}")
        told()
        with self.assertRaisesRegex(pctl.PctlError, "not a live private"):
            pctl.preview_link(self.ctx, "shop", "production")
        door.write_text("damaged")
        with self.assertRaisesRegex(pctl.PctlError, "not a live private"):
            pctl.preview_link(self.ctx, "shop", "production")


class Database(unittest.TestCase):
    def test_preview_bindings(self):
        out, bad = svc.parse_bindings({"DATABASE_URL": {"service": "db", "kind": "postgres", "seed": "production"}},
                                      "shop", "pr-7", True)
        self.assertEqual(bad, [])
        b = out["DATABASE_URL"]
        self.assertEqual((b["database"], b["role"], b["seed"]), ("shop_pr_7", "shop_pr_7", "shop_production"))
        self.assertTrue(svc.PREVIEW_DB_RE.search(b["database"]))
        self.assertFalse(svc.PREVIEW_DB_RE.search("shop_production"))

    def test_preview_binding_rules(self):
        for raw, env, preview in (({"service": "cache", "kind": "valkey"}, "pr-7", True),       # PostgreSQL only
                                  ({"service": "db", "kind": "postgres", "seed": "production"}, "production", False),
                                  ({"service": "db", "kind": "postgres", "seed": "../x"}, "pr-7", True),
                                  ({"service": "db", "kind": "postgres", "seed": 1}, "pr-7", True)):
            with self.subTest(raw=raw):
                out, bad = svc.parse_bindings({"DATABASE_URL": raw}, "shop", env, preview)
                self.assertTrue(bad)
                self.assertNotIn("seed", out.get("DATABASE_URL", {}))

    def test_the_copy_belongs_to_the_preview_role(self):
        dump = b"".join(ln + b"\n" for ln in (
            b"--", b"-- PostgreSQL database dump", b"--", b"\\restrict k3y", b"",
            b"SET statement_timeout = 0;", b"SELECT pg_catalog.set_config('search_path', '', false);",
            b"CREATE SCHEMA extensions;", b'CREATE SCHEMA "cron";',
            b"CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA extensions;",
            b"COMMENT ON EXTENSION pgcrypto IS 'x';", b"SET default_tablespace = '';",
            b"CREATE TABLE public.t (id integer);", b"COPY public.t (id) FROM stdin;", b"1", b"\\.",
            b"CREATE SCHEMA late;", b"SET x = 1;", b"\\unrestrict k3y"))
        rest = io.BytesIO(dump)
        first, settings, line = pgload.opening(rest)
        self.assertEqual([b" ".join(ln.split()[:3]) for ln in first if ln.strip() and not ln.startswith(b"--")], [b"CREATE SCHEMA extensions;", b'CREATE SCHEMA "cron";', b"CREATE EXTENSION IF", b"COMMENT ON EXTENSION"])
        self.assertEqual((line, settings[0]), (b"CREATE TABLE public.t (id integer);\n", b"\\restrict k3y\n"))
        self.assertIn(b"SET default_tablespace = '';\n", settings)
        self.assertIn(b"CREATE SCHEMA late;\n", rest.read(), "from there on the preview's role makes everything itself")

    def test_the_superuser_says_only_what_the_dump_begins_with(self):
        """An app's own words may look like anything: what comes after the first of them is not the superuser's to run."""
        for evil in (b"CREATE EXTENSION IF NOT EXISTS plpgsql; ALTER ROLE shop SUPERUSER;\n", b"SET x = 1; ALTER ROLE shop SUPERUSER;\n", b"SELECT set_config('a', f(), false);\n",
                     b"CREATE SCHEMA a CREATE TABLE b (c int);\n", b"COMMENT ON SCHEMA a IS 'x'; ALTER ROLE shop SUPERUSER;\n", b"COMMENT ON SCHEMA a IS 'x\n'; ALTER ROLE shop SUPERUSER;\n"):
            with self.subTest(evil):
                first, settings, line = pgload.opening(io.BytesIO(b"SET a = 0;\n" + evil + b"CREATE SCHEMA late;\n"))
                self.assertEqual((first, settings), ([], [b"SET a = 0;\n"]))
                self.assertTrue(line.startswith(evil), line)

    def test_copies_only_into_a_preview(self):
        with self.assertRaises(svc.ServiceError):
            svc.seed_copy(None, {"name": "db", "container": "c"}, "shop_production", "shop_staging", "shop_staging")


class Bridge(unittest.TestCase):
    def test_route_is_typed_and_needs_deploy(self):
        self.assertEqual(console.Broker.NEEDS["/api/preview-link"], "deploy")
        self.assertIsNone(console.check_body("/api/preview-link", {"app": "shop", "env": "pr-7"}))
        self.assertIsNotNone(console.check_body("/api/preview-link", {"app": "shop", "env": "pr-7", "to": "x"}))
        self.assertIsNotNone(console.check_body("/api/preview-link", {"app": "shop", "env": 7}))



class NotWatchedFromOutside(unittest.TestCase):
    def test_previews_are_not_watched_from_outside(self):
        real = pctl.routes_from_state
        pctl.routes_from_state = lambda ctx: {"shop/production": {"hosts": ["shop.example.com", "*.shop.example.com"]},
                                              "shop/pr-12": {"hosts": ["pr-12--shop.example.com"]},
                                              "shop/staging": {"hosts": ["staging.shop.example.com"]}}
        try:
            ctx = types.SimpleNamespace(p={"watch_hosts": ["old.example.org"]})
            self.assertEqual(hostfacts.watched_hosts(pctl, ctx), ["old.example.org", "shop.example.com", "staging.shop.example.com"])
        finally:
            pctl.routes_from_state = real

if __name__ == "__main__":
    unittest.main()
