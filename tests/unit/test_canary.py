"""Evidence-gated canaries (pctl/canary.py, docs/canary.md): the settings, the edge routes of a split, and the life
of a canary judged on the edge's own per-release signals (real intel.fold_requests / regression_verdict); Docker and
the proxy are replaced by recorders."""
import importlib.util
import json
import os
import re
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import relfix  # noqa: E402
spec_ = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec_)
spec_.loader.exec_module(pctl)
import canary  # noqa: E402
import intel  # noqa: E402
import setaside  # noqa: E402

OLD, NEW = "a" * 64, "b" * 64
HOST = "shop.example.com"


class Settings(unittest.TestCase):
    def test_good_and_bad_settings(self):
        ok = {"strategy": "canary", "hosts": [HOST], "canary_steps": [5, 25, 50], "canary_step_seconds": 120}
        self.assertEqual(canary.violations(ok), [])
        self.assertEqual(canary.violations({**ok, "canary_slo_error_rate": 0.01, "canary_slo_p95_ms": 300}), [])
        self.assertEqual(canary.settings(ok)["canary_min_requests"], 50)
        self.assertIsNone(canary.settings({"strategy": "blue-green"}))
        for bad, why in (({"canary_steps": [50, 10]}, "increasing"), ({"canary_steps": [0]}, "increasing"),
                         ({"canary_steps": [100]}, "increasing"), ({"canary_steps": []}, "increasing"),
                         ({"canary_steps": [10, 10]}, "increasing"), ({"canary_steps": [True]}, "increasing"),
                         ({"canary_step_seconds": 10}, "step_seconds"), ({"canary_min_requests": 1}, "min_requests"),
                         ({"canary_require_traffic": "yes"}, "require_traffic"), ({"hosts": []}, "public host"),
                         ({"private": True}, "private"), ({"canary_stepz": 1}, "unknown canary"),
                         ({"canary_slo_error_rate": 0}, "slo_error_rate"), ({"canary_slo_error_rate": 0.7}, "slo_error_rate"),
                         ({"canary_slo_error_rate": True}, "slo_error_rate"), ({"canary_slo_p95_ms": 5}, "slo_p95_ms"),
                         ({"canary_slo_p95_ms": "300"}, "slo_p95_ms"), ({"canary_slo_p95_ms": 300.5}, "slo_p95_ms")):
            with self.subTest(bad=bad):
                self.assertTrue(any(why in v for v in canary.violations({**ok, **bad})), canary.violations({**ok, **bad}))
        self.assertTrue(canary.violations({"strategy": "blue-green", "canary_steps": [10]}))

    def test_strategy_is_known_to_the_policy(self):
        self.assertNotIn("unknown strategy", " ".join(canary.violations({"strategy": "canary", "hosts": [HOST]})))


class TheName(unittest.TestCase):
    """The name under which the edge is asked for the canary, and whose requests are shared."""

    def asked(self, live: dict | None, hosts: list) -> str | None:
        p = types.SimpleNamespace(routes_from_state=lambda ctx: {"shop/prod": live} if live is not None else {})
        return canary.name_to_split(p, None, {"app": "shop", "env": "prod", "env_config": {"hosts": hosts}})

    def test_one_that_the_live_release_answers_everybody_on(self):                                           # R14-225, R14-232
        live = {"hosts": [HOST, "www.example.com"], "upstream": "u"}
        self.assertEqual(self.asked(live, ["new.example.com", "www.example.com", HOST]), "www.example.com")
        for why, now, hosts in (("no name in common", live, ["new.example.com"]), ("nothing serves", None, [HOST]), ("no name asked for", live, []),
                                ("it was private until now", {**live, "gate": "x" * 32}, [HOST])):
            with self.subTest(why):
                self.assertIsNone(self.asked(now, hosts))


class EdgeRoutes(unittest.TestCase):
    def test_split_is_weighted_sticky_and_labelled_by_who_served(self):
        r = {"hosts": [HOST], "upstream": "10.0.0.2:3000", "release": OLD,
             "canary": {"upstream": "10.0.0.3:3000", "release": NEW, "weight": 10, "secret": "s"}}
        forced, split = canary.caddy_routes(r, [HOST], {"response": {"set": {"X-Paas-Release": [OLD]}}})
        self.assertEqual(forced["match"][0]["header"], {"Cookie": ["*paas_canary=always*"]})
        for part in relfix.ways(forced["handle"][-1]):
            self.assertEqual(part["upstreams"], [{"dial": "10.0.0.3:3000"}])
            self.assertEqual(part["headers"]["response"]["set"]["X-Paas-Release"], [NEW])
        m, way = split["handle"]
        for part in relfix.ways(way):
            self.assertEqual(part["load_balancing"]["selection_policy"]["policy"], "cookie")
            self.assertNotIn("health_checks", part, "a canary that fails must be seen to fail")
        proxy, _ = relfix.ways(way)
        self.assertEqual(forced["handle"][0], m, "the proxy's own error answer names the release by it (routing._unreached)")
        self.assertEqual(m["handler"], "map")
        self.assertEqual({x["input"]: x["outputs"][0] for x in m["mappings"]}, {"10.0.0.2:3000": OLD, "10.0.0.3:3000": NEW})
        lb = proxy["load_balancing"]["selection_policy"]
        self.assertEqual((lb["policy"], lb["name"]), ("cookie", "paas_rel"))
        self.assertEqual(lb["fallback"], {"policy": "weighted_round_robin", "weights": [9, 1]})
        self.assertEqual(proxy["headers"]["response"]["set"]["X-Paas-Release"], ["{paas_served}"])
        self.assertEqual(split["match"], [{"host": [HOST]}])


class Ctx:
    def __init__(self, root: Path):
        self.state, self.run, self.events, self.actor, self.p = root / "state", root / "run", [], None, {}

    def env_dir(self, app, env):
        return self.state / "apps" / app / env

    def release_dir(self, app, env, rid):
        return self.env_dir(app, env) / "releases" / rid

    def active(self, app, env):
        return pctl.read_json(self.env_dir(app, env) / "active.json")

    def history(self, app, env, strict=False):
        f = self.env_dir(app, env) / "history.jsonl"
        return [json.loads(x) for x in f.read_text().splitlines()] if f.exists() else []

    def event(self, kind, **kv):
        self.events.append((kind, kv))


class Home(unittest.TestCase):
    def restore_routes(self, ctx):
        """pctl.restore_routes: put the edge back, and say what went wrong instead of raising."""
        try:
            self.p.apply_routes(ctx, self.p.routes_from_state(ctx))
            return None
        except Exception as e:  # noqa: BLE001
            return str(e)

    def setUp(self):
        relfix.trust(self, pctl)
        keeps = mock.patch.object(canary, "_keeps_copy", lambda: True); keeps.start(); self.addCleanup(keeps.stop)      # as root's pctl does, whoever runs this
        self.tmp = tempfile.TemporaryDirectory()
        self.ctx = Ctx(Path(self.tmp.name))
        self.t = 1_800_000_000.0
        self.reqs, self.healthy, self.calls = [], True, []
        for rid in (OLD, NEW):
            d = self.ctx.release_dir("shop", "prod", rid)
            d.mkdir(parents=True)
            (d / "spec.json").write_text(json.dumps(self.spec(rid)))
        (self.ctx.env_dir("shop", "prod") / "active.json").write_text(json.dumps({"release": OLD, "project": "p-old"}))
        self.p = types.SimpleNamespace(
            PREVIEW_RE=pctl.PREVIEW_RE,
            in_broker=lambda: False, PctlError=pctl.PctlError, all_active=pctl.all_active, parse_iso=pctl.parse_iso,
            read_json=pctl.read_json, write_atomic=pctl.write_atomic, record=pctl.record, iso=lambda ts=None: pctl.iso(ts or self.t),
            now=lambda: self.t, log=lambda *a, **k: None, redact=str, upstream_for=pctl.upstream_for,
            apply_routes=lambda ctx, routes: self.calls.append(("routes", json.dumps(routes, sort_keys=True))),
            routes_from_state=lambda ctx: canary.overlay(self.p, ctx, {"shop/prod": {"hosts": [HOST], "upstream": "u-old",
                                                                                      "release": OLD}}),
            with_addresses=lambda ctx, routes: routes,
            restore_routes=lambda ctx, app, env, why: self.restore_routes(ctx),
            probe_canary=lambda ctx, host, path: (200, NEW),
            release_healthy=lambda app, env, rid, n: self.healthy,
            teardown=lambda ctx, app, env, rid, project=None: self.calls.append(("teardown", rid)),
            stop_release=lambda ctx, app, env, rid: self.calls.append(("stop", rid)),
            load_release=lambda ctx, app, env, rid: self.spec(rid),
            stored_spec=lambda ctx, app, env, rid: pctl.read_json(ctx.release_dir(app, env, rid) / "spec.json"),
            prune_releases=lambda ctx, app, env: None,
            routes_table=lambda ctx: {"shop/prod": {"hosts": [HOST]}},
            signals_store=lambda ctx, minutes: intel.fold_requests({"m": {}}, self.reqs),
            RollbackHeld=pctl.RollbackHeld)

    def tearDown(self):
        self.tmp.cleanup()

    def spec(self, rid, **env):
        return {"app": "shop", "env": "prod", "release": rid, "project": f"p-{rid[:3]}",
                "env_config": {"strategy": "canary", "hosts": [HOST], "canary_steps": [10, 50],
                               "canary_step_seconds": 300, "canary_min_requests": 50, "drain_seconds": 0, **env},
                "compose": {"services": {"web": {}}}, "meta": {"route_service": "web", "port": 3000, "health_path": "/"}}

    def traffic(self, rid, n, errors=0, ms=40):
        for i in range(n):
            self.reqs.append({"host": HOST, "release": rid, "ts": self.t - 5, "status": 500 if i < errors else 200, "ms": ms})

    def start(self, **env):
        sp = self.spec(NEW, **env)
        return canary.start(self.p, self.ctx, sp, {"release": OLD}, source="git", reason="deploy", risk="low",
                            t0=self.t, secrets_n=1)

    def state(self):
        return canary.load(self.p, self.ctx, "shop", "prod")


class Life(Home):
    def test_a_damaged_record_is_read_from_the_copy_and_written_again(self):
        """R14-63: it was "no canary": the previous release came back at once, on a database it may not read."""
        self.start()
        f, was = canary.path(self.ctx, "shop", "prod"), self.state()
        for torn in (b"", b'{"release": "' + NEW.encode(), b"[]", b"{}", b"7", b"\xff"):
            with self.subTest(torn=torn[:14]):
                f.write_bytes(torn)
                self.assertEqual(self.state(), was)
                self.assertEqual(canary.all_running(self.p, self.ctx), [("shop", "prod", was)])
                self.assertEqual(canary.tick(self.p, self.ctx), [])
                self.assertEqual(json.loads(f.read_text()), was)
        self.assertNotIn("record.damaged", [k for k, _ in self.ctx.events])
        canary.abort(self.p, self.ctx, "shop", "prod", "enough", by="a person")
        self.assertEqual([x for x in Path(self.tmp.name).rglob("*canary*") if x.is_file()], [], "nothing stays that a later one would take for its own")

    def test_the_panel_does_not_ask_for_the_copy_that_only_root_may_read(self):
        """R15-112: every look at an environment was an access the kernel refused; what the panel says of a canary is the same without it."""
        self.start()
        was, asked, reading = self.state(), [], canary._reading
        with mock.patch.object(canary, "_reading", lambda f: asked.append(f) or reading(f)), mock.patch.dict(os.environ, {"PAAS_SANDBOXED": "1"}):
            self.assertEqual(self.state(), was)
            canary.path(self.ctx, "shop", "prod").write_text("{")
            self.assertEqual(self.state()["release"], NEW)                   # what the front door and the history say
        self.assertEqual(set(asked), {canary.path(self.ctx, "shop", "prod")})
        self.assertEqual(self.state(), was)                                   # root reads its own
        led, listed, glob = canary._copy(self.ctx, "shop", "prod").parent.parent, [], Path.glob       # nor lists it, for every app at once
        with mock.patch.object(Path, "glob", lambda d, *a, **kw: listed.append(d) or glob(d, *a, **kw)):
            with mock.patch.dict(os.environ, {"PAAS_SANDBOXED": "1"}):
                self.assertEqual([x[:2] for x in canary.all_running(self.p, self.ctx)], [("shop", "prod")])
            self.assertTrue(listed)
            self.assertNotIn(led, listed)
            canary.all_running(self.p, self.ctx)
            self.assertIn(led, listed)

    def test_with_both_damaged_and_no_word_of_it_the_canary_is_over_and_that_is_said(self):
        """Neither the front door nor the history knows of one. When either does, it goes on, held (test_canary_record, C-02)."""
        self.start()
        (self.ctx.env_dir("shop", "prod") / "history.jsonl").unlink()
        self.ctx.state.joinpath("routes.json").write_text(json.dumps({"shop/prod": {"hosts": [HOST], "upstream": "u-old", "release": OLD}}))
        f = canary.path(self.ctx, "shop", "prod")
        for x in [x for x in Path(self.tmp.name).rglob("*canary.json")]:
            x.write_bytes(b"")
        for _ in range(2):
            self.assertEqual(canary.tick(self.p, self.ctx), [])
        self.assertEqual([kw["record"] for k, kw in self.ctx.events if k == "record.damaged"], ["canary.json"])
        self.assertFalse(f.exists())
        self.assertEqual([x["title"] for x in setaside.findings(self.p, self.ctx)], ["A record of root's was damaged and put aside: canary.json"])

    def test_one_begun_before_the_copies_gets_one(self):
        self.start()
        copies = [x for x in Path(self.tmp.name).rglob("*canary.json") if x != canary.path(self.ctx, "shop", "prod")]
        self.assertEqual(len(copies), 1)
        copies[0].unlink()
        canary.tick(self.p, self.ctx)
        self.assertEqual(json.loads(copies[0].read_text()), self.state())

    def test_steps_up_on_good_evidence_then_promotes(self):
        self.assertEqual(self.start(), "canary")
        self.assertEqual(self.state()["weight"], 10)
        route = json.loads(self.calls[-1][1])["shop/prod"]
        self.assertEqual((route["canary"]["release"], route["canary"]["weight"]), (NEW, 10))
        self.assertEqual(self.ctx.events[-1][0], "deploy.canary_started")
        self.t += 60
        self.traffic(OLD, 200)
        self.traffic(NEW, 60)
        self.assertEqual(canary.tick(self.p, self.ctx), [])                     # good so far, step not over
        self.t += 300
        out = canary.tick(self.p, self.ctx)
        self.assertIn("now at 50%", out[0])
        self.assertEqual(self.state()["evidence"][0]["verdict"], "ok")
        self.t += 301
        self.traffic(OLD, 100)
        self.traffic(NEW, 100)
        out = canary.tick(self.p, self.ctx)
        self.assertIn("promoted", out[0])
        self.assertIsNone(self.state())
        self.assertEqual(self.ctx.active("shop", "prod")["release"], NEW)
        self.assertIn(("stop", OLD), self.calls)
        hist = [json.loads(x) for x in (self.ctx.env_dir("shop", "prod") / "history.jsonl").read_text().splitlines()]
        self.assertEqual(hist[-1]["result"], "active")
        self.assertEqual([e["weight"] for e in hist[-1]["canary"]], [10, 50])
        kinds = [k for k, _ in self.ctx.events]
        self.assertIn("deploy.canary_promoted", kinds)
        self.assertIn("deploy.succeeded", kinds)
        last = [json.loads(c[1]) for c in self.calls if c[0] == "routes"][-1]
        self.assertNotIn("canary", last["shop/prod"], "the edge still splits the traffic after the promotion")       # CN04
        self.assertLess(max(i for i, c in enumerate(self.calls) if c[0] == "routes"), self.calls.index(("stop", OLD)))
        self.assertEqual(self.ctx.active("shop", "prod")["previous"], OLD, "a rollback would have nowhere to go")    # CN15

    def test_an_answer_of_the_old_release_does_not_pass_for_the_canary(self):                                        # CN17
        self.p.probe_canary = lambda ctx, host, path: (200, OLD)
        with mock.patch.object(canary.time, "sleep"), mock.patch("reach.why_not", return_value="nothing takes a connection") as asked, \
                self.assertRaisesRegex(canary.CanaryError, r"does not reach the canary \(status=200: nothing takes a connection\)"):
            self.start()
        self.assertEqual(asked.call_args.args[2]["release"], NEW)
        self.assertIsNone(self.state())
        self.assertNotIn("canary", json.loads(self.calls[-1][1])["shop/prod"])
        self.assertNotIn("deploy.canary_started", [k for k, _ in self.ctx.events])

    def test_a_regression_retreats_at_once(self):
        self.start()
        self.t += 30
        self.traffic(OLD, 200)
        self.traffic(NEW, 60, errors=12)                                        # 20 % 5xx vs 0 %
        out = canary.tick(self.p, self.ctx)
        self.assertIn("regressed", out[0])
        self.assertIsNone(self.state())
        self.assertEqual(self.ctx.active("shop", "prod")["release"], OLD)      # never switched
        self.assertIn(("teardown", NEW), self.calls)
        self.assertTrue((self.ctx.env_dir("shop", "prod") / "failed" / NEW).exists())
        kinds = [k for k, _ in self.ctx.events]
        self.assertIn("deploy.canary_aborted", kinds)
        self.assertIn("deploy.failed", kinds)

    def test_slow_canary_retreats(self):
        self.start()
        self.t += 30
        self.traffic(OLD, 200, ms=40)
        self.traffic(NEW, 80, ms=900)
        self.assertIn("regressed", canary.tick(self.p, self.ctx)[0])

    # D-PROGRESSIVE: the release's own objective, absolute, judged with the same exact test as a regression
    def test_a_broken_objective_retreats_even_when_the_previous_release_is_as_bad(self):
        self.start(canary_slo_error_rate=0.01)
        self.t += 30
        self.traffic(OLD, 200, errors=10)                                       # 5 % on both: no regression
        self.traffic(NEW, 200, errors=10)
        out = canary.tick(self.p, self.ctx)
        self.assertIn("regressed", out[0])
        self.assertIn("objective broken: 5xx rate 5.0% (10 of 200) above the objective 1.00%", out[0])
        hist = [json.loads(x) for x in (self.ctx.env_dir("shop", "prod") / "history.jsonl").read_text().splitlines()]
        self.assertEqual(hist[-1]["canary"][-1]["objective"]["verdict"], "regression")
        self.assertRegex(hist[-1]["error"], "^objective broken: ")         # not "against the previous release", which was as bad
        self.assertNotIn("hist", hist[-1]["canary"][-1]["canary"])               # buckets stay out of the record

    def test_a_slow_tail_breaks_the_latency_objective(self):
        self.start(canary_slo_p95_ms=300)
        self.t += 30
        self.traffic(OLD, 200, ms=400)                                          # as slow as before: no regression
        self.traffic(NEW, 200, ms=400)
        self.assertIn("slower than the objective's p95 of 300 ms", canary.tick(self.p, self.ctx)[0])

    def test_within_the_objective_the_steps_go_on(self):
        self.start(canary_slo_error_rate=0.01, canary_slo_p95_ms=300)
        self.assertEqual(self.state()["slo"], {"error_rate": 0.01, "p95_ms": 300})
        self.t += 301
        self.traffic(OLD, 200, errors=2)
        self.traffic(NEW, 200, errors=2)                                        # 1 %: not shown to be above 1 %
        self.assertIn("now at 50%", canary.tick(self.p, self.ctx)[0])
        ev = self.state()["evidence"][0]
        self.assertEqual((ev["verdict"], ev["objective"]["verdict"]), ("ok", "ok"))

    def test_without_an_objective_nothing_changes(self):
        self.start()
        self.assertIsNone(self.state()["slo"])
        self.t += 30
        self.traffic(OLD, 200, errors=10)
        self.traffic(NEW, 200, errors=10)
        self.assertEqual(canary.tick(self.p, self.ctx), [])

    def test_unhealthy_canary_retreats(self):
        self.start()
        self.healthy = False
        self.assertIn("unhealthy", canary.tick(self.p, self.ctx)[0])
        self.assertIsNone(self.state())

    def test_one_that_is_unhealthy_for_the_servers_sake_waits(self):
        """R14-341: on a server without time no health check ends: neither a step nor a retreat."""
        self.start()
        self.t += 301
        self.traffic(OLD, 200)
        self.traffic(NEW, 200)
        self.healthy, asked = False, []
        self.p.containers = lambda filters: [filters]
        for left in (True, False):
            server = types.SimpleNamespace(leaves_all=lambda cs, n: asked.append((cs, n)) or left)
            out = canary.tick(self.p, self.ctx, server)
            self.assertEqual((bool(out), self.state() is None), (not left, not left))
        self.assertIn("unhealthy", out[0])
        self.assertEqual(asked, [([["paas.app=shop", "paas.env=prod", f"paas.release={NEW}"]], 1)] * 2)

    def test_thin_evidence_waits_then_passes_marked_thin(self):
        self.start()
        self.t += 301
        self.traffic(OLD, 5)
        self.traffic(NEW, 2)
        self.assertEqual(canary.tick(self.p, self.ctx), [])                     # waits for evidence
        self.t += 600
        out = canary.tick(self.p, self.ctx)
        self.assertIn("now at 50%", out[0])
        self.assertTrue(self.state()["evidence"][0]["thin"])

    def test_require_traffic_holds_until_there_is_evidence(self):
        self.start(canary_require_traffic=True)
        self.t += 3000
        self.assertEqual(canary.tick(self.p, self.ctx), [])
        self.assertEqual(self.state()["weight"], 10)

    def test_promote_and_abort_by_hand(self):
        self.start()
        st = self.state()
        out = canary.advance(self.p, self.ctx, "shop", "prod", st, {"verdict": "insufficient-data"}, by="owner", forced=True)
        self.assertIn("promoted", out)
        self.assertEqual(self.ctx.active("shop", "prod")["release"], NEW)
        with self.assertRaises(canary.CanaryError):
            canary.abort(self.p, self.ctx, "shop", "prod", "x", by="owner")

    def test_the_edge_gets_the_weight_of_the_step_that_begins(self):
        """Routes are made from what is saved: applied before it, every step would be served with the weight before."""
        self.start(canary_steps=[10, 50])
        self.calls.clear()
        canary.advance(self.p, self.ctx, "shop", "prod", self.state(), {"verdict": "ok"}, by="watchdog")
        self.assertEqual(self.state()["weight"], 50)
        self.assertEqual(json.loads(self.calls[-1][1])["shop/prod"]["canary"]["weight"], 50)

    def test_a_canary_the_edge_cannot_reach_leaves_nothing_behind(self):
        self.p.probe_canary = lambda ctx, host, path: (502, "")
        with mock.patch.object(canary.time, "sleep"), mock.patch("reach.why_not", return_value=""), \
                self.assertRaisesRegex(canary.CanaryError, r"\(status=502\)$"):
            self.start()
        self.assertIsNone(self.state())
        self.assertNotIn("canary", json.loads(self.calls[-1][1])["shop/prod"])

    def with_database(self, state):
        import datastate
        saved = datastate.measure
        datastate.measure = lambda p, ctx, spec: state
        self.addCleanup(setattr, datastate, "measure", saved)
        self.ctx.history = lambda app, env: [json.loads(x) for x in
                                            (self.ctx.env_dir(app, env) / "history.jsonl").read_text().splitlines()]
        for rid in (OLD, NEW):
            sp = self.spec(rid)
            sp["meta"]["bindings"] = {"db": {"service": "pg", "database": "shop_prod"}}
            (self.ctx.release_dir("shop", "prod", rid) / "spec.json").write_text(json.dumps(sp))
        self.p.load_release = lambda ctx, app, env, rid: json.loads(
            (self.ctx.release_dir(app, env, rid) / "spec.json").read_text())

    def test_a_promoted_canary_records_the_database_it_went_live_on(self):
        """0.19 audit: 0.18 recorded no schema for a promoted canary, so any later rollback to it was "unknown"."""
        db = {"db": {"service": "pg", "database": "shop_prod", "schema": "s2", "sections": {}, "ledgers": {}}}
        self.with_database(db)
        self.start()
        canary.advance(self.p, self.ctx, "shop", "prod", self.state(), {"verdict": "ok"}, by="owner", forced=True)
        hist = self.ctx.history("shop", "prod")
        self.assertEqual((hist[-1]["result"], hist[-1]["data"]), ("active", db))

    def changed_database(self):
        then = {"db": {"service": "pg", "database": "shop_prod", "schema": "s1", "sections": {"columns": [1, "a"]},
                       "ledgers": {}}}
        pctl.record(self.ctx, self.spec(OLD), "active", source="git", data=then)
        self.with_database({"db": {**then["db"], "schema": "s2", "sections": {"columns": [2, "b"]}}})
        self.start()
        self.calls.clear()

    def test_the_watchdog_holds_a_canary_whose_release_changed_the_database(self):
        """P0 canary review: 0.23 routed every request back to the previous release and removed the canary, then
        compared the database. With a migrated schema the older code served a schema it never ran on and the newer
        code was gone. The database is compared first; the watchdog does not retreat onto a changed schema (the
        rule rollbacks already had), it holds the canary as it is."""
        self.changed_database()
        with self.assertRaises(pctl.RollbackHeld) as cm:
            canary.abort(self.p, self.ctx, "shop", "prod", "regression", by="watchdog")
        self.assertEqual(cm.exception.check["state"], "changed")
        self.assertEqual(self.calls, [])                                  # no route changed, nothing removed
        st = self.state()
        self.assertEqual((st["weight"], st["held"]["state"]), (10, "changed"))
        self.assertFalse((self.ctx.env_dir("shop", "prod") / "failed" / NEW).exists())
        self.assertEqual([k for k, _ in self.ctx.events].count("deploy.canary_held"), 1)
        self.healthy = False                                              # a held canary is not judged again
        self.assertIsNone(canary.judge(self.p, self.ctx, "shop", "prod", self.state()))
        self.assertEqual([c[0] for c in self.calls], ["routes"])          # told again, as every half minute: the same split
        split = json.loads(self.calls[0][1])["shop/prod"]["canary"]
        self.assertEqual((split["release"], split["weight"], split["held"]), (NEW, 10, True))

    def test_the_watchdog_tick_reports_a_hold(self):
        self.changed_database()
        self.healthy = False
        out = canary.tick(self.p, self.ctx)
        self.assertIn("HELD", out[0])
        self.assertTrue(self.state()["held"])

    def test_a_person_may_retreat_onto_a_changed_schema_explicitly(self):
        self.changed_database()
        with self.assertRaises(pctl.RollbackHeld):                         # by hand too, without the flag
            canary.abort(self.p, self.ctx, "shop", "prod", "stopped", by="owner", automatic=False)
        out = canary.abort(self.p, self.ctx, "shop", "prod", "stopped", by="owner", automatic=False,
                           schema_changed_ok=True)
        self.assertEqual(out["database"]["state"], "changed")
        self.assertEqual([c[0] for c in self.calls], ["routes", "teardown"])
        ev = dict(self.ctx.events)["deploy.schema_changed"]
        self.assertEqual((ev["during"], ev["serving"], ev["accepted"]), ("canary", OLD, True))
        self.assertIn("schema_changed", self.ctx.history("shop", "prod")[-1])

    def test_FIX_a_newer_release_does_not_skip_the_retreat_rule(self):
        """R11-61 (independent review of 0.24.0): 0.24 let `superseded` skip the rule as "a step forward", but the step
        back to the previous release comes first and the newer release may never arrive. On a changed schema the
        canary is held as it is: nothing routed, nothing removed."""
        self.changed_database()
        with self.assertRaises(pctl.RollbackHeld):
            canary.abort(self.p, self.ctx, "shop", "prod", "superseded", by="reconcile", mark_failed=False,
                         superseded=True)
        self.assertEqual(self.state()["held"]["state"], "changed")
        self.assertEqual(self.calls, [])

    def test_the_failed_mark_is_written_before_the_routes_change(self):
        self.start()
        order = []
        real = self.p.apply_routes
        self.p.apply_routes = lambda ctx, routes: (order.append(
            (self.ctx.env_dir("shop", "prod") / "failed" / NEW).exists()), real(ctx, routes))
        canary.abort(self.p, self.ctx, "shop", "prod", "regression", by="watchdog")
        self.assertEqual(order, [True])

    def test_status(self):
        self.start()
        self.t += 60
        self.traffic(OLD, 60)
        self.traffic(NEW, 60)
        rows = canary.status(self.p, self.ctx)
        self.assertEqual((rows[0]["weight"], rows[0]["now"]["verdict"]), (10, "ok"))
        self.assertIn("at 10%", canary.human(rows))


if __name__ == "__main__":
    unittest.main()


class Progressive(Home):
    """D-PROGRESSIVE (R15-51): an objective for each step, a segment that always gets the canary, and a record of what each decision was made on."""
    BETA = {"header": "X-Beta", "value": "yes"}

    def told(self):
        return [json.loads(x) for x in (self.ctx.env_dir("shop", "prod") / "history.jsonl").read_text().splitlines()]

    def step(self, errors=0, seconds=301, n=200, ms=40):
        self.reqs.clear()
        self.t += seconds
        self.traffic(OLD, n, errors, ms)
        self.traffic(NEW, n, errors, ms)
        return " ".join(canary.tick(self.p, self.ctx))

    def test_each_step_has_an_objective_of_its_own(self):
        rules = [{"slo_error_rate": 0.1}, {"slo_error_rate": 0.01}]
        self.start(canary_slo_error_rate=0.05, canary_step_rules=rules)
        self.assertIn("now at 50%", self.step(errors=14))                           # 7 %: more than the release's own 5 %, less than this step's 10 %
        self.assertRegex(self.step(errors=14), "objective broken: 5xx rate 7.0% .* above the objective 1.00%.*retreated")
        self.assertIsNone(self.state())
        self.t += 5
        self.start(canary_slo_error_rate=0.01, canary_step_rules=[{}, {"slo_error_rate": 0.1}])
        self.assertIn("above the objective 1.00%", self.step(errors=14))             # a step without its own keeps the release's

    def test_each_step_has_a_length_and_an_amount_of_its_own(self):
        self.start(canary_step_rules=[{"seconds": 60, "min_requests": 500, "require_traffic": True}, {"seconds": 3600}])
        self.assertEqual(self.step(seconds=100), "")                                 # 200 requests are not 500
        self.assertEqual(self.step(seconds=9000), "", "and it keeps waiting")
        row = canary.status(self.p, self.ctx)[0]
        self.assertEqual((row["step_seconds"], row["now"]["verdict"]), (60, "insufficient-data"))
        self.assertIn("now at 50%", self.step(seconds=1, n=500))
        self.assertEqual(self.step(seconds=3000), "")
        self.assertIn("promoted", self.step(seconds=700))

    def test_a_segment_gets_the_canary_first_and_alone(self):
        self.start(canary_steps=[0, 50], canary_segment=self.BETA)
        self.assertEqual((self.state()["weight"], self.state()["segment"]), (0, self.BETA))
        routes = json.loads(next(r for k, r in reversed(self.calls) if k == "routes"))
        self.assertEqual(routes["shop/prod"]["canary"]["segment"], self.BETA)
        row = canary.status(self.p, self.ctx)
        self.assertIn("always the canary: the header X-Beta: yes", canary.human(row))
        self.assertIn("now at 50%", self.step())
        self.assertIn("promoted", self.step())
        self.assertEqual([s["weight"] for s in self.told()[-1]["canary"]], [0, 50])

    def test_the_front_door_sends_the_segment_there_and_at_a_step_of_nothing_nobody_else(self):
        for seg, match in ((self.BETA, {"header": {"X-Beta": ["yes"]}}),
                           ({"cookie": "beta", "value": "a.b"}, {"header_regexp": {"Cookie": {"pattern": r"(?:^|;)\s*beta=a\.b\s*(?:;|$)"}}})):
            r = {"hosts": [HOST], "upstream": "10.0.0.2:3000,10.0.0.4:3000", "release": OLD,
                 "canary": {"upstream": "10.0.0.3:3000", "release": NEW, "weight": 0, "secret": "s", "segment": seg}}
            forced, named, split = canary.caddy_routes(r, [HOST], {"response": {"set": {"X-Paas-Release": [OLD]}}})
            self.assertEqual(named["match"], [{"host": [HOST], **match}])
            self.assertEqual((named["handle"], named["terminal"]), (forced["handle"], True))
            for part in relfix.ways(split["handle"][-1]):
                self.assertNotIn("10.0.0.3:3000", json.dumps(part["upstreams"]))
            self.assertEqual(relfix.ways(split["handle"][-1])[0]["load_balancing"]["selection_policy"]["fallback"]["weights"], [1, 1])
        pattern = match["header_regexp"]["Cookie"]["pattern"]
        for cookies, is_one in (("beta=a.b", True), ("x=1; beta=a.b; y=2", True), ("beta=a.bc", False), ("xbeta=a.b", False), ("beta=aXb", False), ("x=beta=a.b", False)):
            self.assertEqual(bool(re.search(pattern, cookies)), is_one, cookies)

    def test_a_canary_whose_records_are_lost_keeps_its_segment(self):
        self.start(canary_steps=[0, 50], canary_segment=self.BETA, canary_step_rules=[{}, {"slo_p95_ms": 300}])
        self.ctx.state.joinpath("routes.json").write_text(next(r for k, r in reversed(self.calls) if k == "routes"))
        for f in [*Path(self.tmp.name).rglob("*canary.json")]:
            f.unlink()
        st = self.state()
        self.assertTrue(st["held"])
        self.assertEqual((st["weight"], st["segment"], len(st["steps"])), (0, self.BETA, 2), "nobody new gets it, and those who had it still do")

    def test_every_decision_says_what_it_was_made_on(self):
        self.start(canary_slo_error_rate=0.02, canary_slo_p95_ms=300)
        self.step(errors=2)
        self.step(errors=30)
        a, b = self.told()[-1]["canary"]
        self.assertEqual((a["decision"], a["by"], a["step"], a["seconds"]), ("on to 50%", "watchdog", 1, 301))
        self.assertEqual((b["decision"], b["by"], b["step"], b["verdict"]), ("taken back", "watchdog", 2, "regression"))
        t = b["test"]
        self.assertEqual((t["requests"], t["errors"]["new"], t["errors"]["old"], t["errors"]["fails_below"]), ({"new": 200, "old": 200, "least": 50}, 30, 30, 0.01))
        self.assertEqual((t["objective_errors"]["new"], t["objective_errors"]["of"], t["objective_errors"]["allowed_rate"]), (30, 200, 0.02))
        self.assertLess(t["objective_errors"]["p"], 0.001)
        self.assertEqual((t["objective_p95_ms"]["slower"], t["objective_p95_ms"]["than_ms"]), (0, 300))
        self.assertEqual(a["at"], "2027-01-15T08:05:01Z")
        rows = canary.past(self.p, self.ctx, "shop")
        self.assertEqual([(r["env"], r["result"], len(r["steps"])) for r in rows], [("prod", "taken back", 2)])
        self.assertIn("5xx against the objective: 30 of 200, allowed 2.00%", canary.told(rows))

    def test_a_promotion_by_hand_and_a_canary_that_is_held_say_so(self):
        self.start()
        self.t += 10
        st = self.state()
        canary.advance(self.p, self.ctx, "shop", "prod", st, canary.evidence(self.p, self.ctx, "shop", "prod", st), by="anna", forced=True)
        s = self.told()[-1]["canary"][-1]
        self.assertEqual((s["decision"], s["by"], s["verdict"], s["test"]["requests"]["new"]), ("promoted", "anna", "promoted by hand", 0))
        (self.ctx.env_dir("shop", "prod") / "active.json").write_text(json.dumps({"release": OLD, "project": "p-old"}))
        self.start()
        with mock.patch.object(canary, "schema_vs_previous", lambda *a: {"state": "changed", "changes": ["orders"]}):
            self.assertIn("HELD", self._bad())
        self.assertEqual([(s["decision"], s["verdict"]) for s in self.state()["evidence"]], [("held", "regression")])

    def _bad(self):
        self.reqs.clear()
        self.t += 30
        self.traffic(OLD, 200)
        self.traffic(NEW, 200, errors=60)
        return " ".join(canary.tick(self.p, self.ctx))

    def test_settings_that_cannot_be_meant_are_refused(self):
        good = {"strategy": "canary", "hosts": [HOST], "canary_steps": [0, 50], "canary_segment": self.BETA, "canary_step_rules": [{}, {"slo_p95_ms": 300, "seconds": 90}]}
        self.assertEqual(canary.violations(good), [])
        for more, say in (({"canary_segment": None}, "canary_steps"), ({"canary_steps": [0, 0]}, "canary_steps"), ({"canary_step_rules": [{}]}, "one table for each"),
                          ({"canary_step_rules": [{}, 7]}, "one table for each"), ({"canary_step_rules": {}}, "one table for each"), ({"canary_step_rules": [{"slo": 1}, {}]}, "step 1: unknown setting slo"),
                          ({"canary_step_rules": [{}, {"seconds": 5}]}, "step 2: canary_step_seconds"), ({"canary_step_rules": [{}, {"slo_error_rate": 1}]}, "step 2: canary_slo_error_rate"),
                          ({"canary_segment": {"header": "X-Beta"}}, "names one header"), ({"canary_segment": {"header": "X-Beta", "cookie": "b", "value": "1"}}, "names one header"),
                          ({"canary_segment": {"header": "X-Beta", "value": "*"}}, "a value of letters"), ({"canary_segment": {"header": "X-Beta", "value": "{env.HOME}"}}, "a value of letters"),
                          ({"canary_segment": {"header": "Host", "value": "x"}}, "has a meaning"), ({"canary_segment": {"header": "X-Paas-User", "value": "x"}}, "has a meaning"),
                          ({"canary_segment": {"cookie": "paas_canary", "value": "always"}}, "the platform's"), ({"canary_segment": {"cookie": "a b", "value": "1"}}, "takes a name")):
            with self.subTest(more):
                self.assertIn(say, " ".join(canary.violations({**good, **more})))


class Statistics(unittest.TestCase):
    """0.19: the 5xx comparison is an exact one-sided binomial test, run on thin windows too."""

    def v(self, k, n, k_old, n_old):
        return intel.regression_verdict({"requests": n, "errors_5xx": k, "p95_ms": 10},
                                        {"requests": n_old, "errors_5xx": k_old, "p95_ms": 10})["verdict"]

    def test_a_failing_canary_is_caught_however_little_traffic_it_had(self):
        self.assertEqual(self.v(10, 10, 0, 500), "regression")        # 0.18: "insufficient-data", then promoted thin
        self.assertEqual(self.v(4, 6, 0, 30), "regression")

    def test_noise_is_not_a_regression(self):
        self.assertEqual(self.v(1, 50, 0, 500), "ok")                 # 0.18: 2 % > 1 %: retreated on one bad request
        self.assertEqual(self.v(12, 1000, 10, 1000), "ok")
        self.assertEqual(self.v(0, 20, 0, 20), "insufficient-data")

    def test_a_real_rise_is_a_regression(self):
        self.assertEqual(self.v(5, 50, 0, 500), "regression")
        self.assertEqual(self.v(60, 1000, 10, 1000), "regression")

    def test_an_objective_needs_evidence_to_be_broken(self):
        slo = {"error_rate": 0.01}
        self.assertEqual(intel.slo_verdict({"requests": 100, "errors_5xx": 2}, slo)["verdict"], "ok")   # p = 0.26
        self.assertEqual(intel.slo_verdict({"requests": 100, "errors_5xx": 6}, slo)["verdict"], "regression")
        self.assertEqual(intel.slo_verdict({"requests": 10, "errors_5xx": 0}, slo)["verdict"], "insufficient-data")
        self.assertEqual(intel.slo_verdict({"requests": 10, "errors_5xx": 10}, slo)["verdict"], "regression")

    def test_latency_objective_counts_only_requests_certainly_slower(self):
        b = [0] * len(intel.LAT_EDGES)
        b[intel.LAT_EDGES.index(500)] = 7                                      # (300, 500] ms
        b[intel.LAT_EDGES.index(300)] = 5                                      # (200, 300] ms
        self.assertEqual(intel.slow_count(b, 300), 7)
        self.assertEqual(intel.slow_count(b, 200), 12)
        self.assertEqual(intel.slow_count(b, 250), 7)                          # the bucket holding 250 is not counted
        fast = {"requests": 100, "hist": [0] * len(intel.LAT_EDGES)}
        fast["hist"][intel.LAT_EDGES.index(50)] = 96
        fast["hist"][intel.LAT_EDGES.index(1000)] = 4                           # 4 % slower: within a p95 objective
        self.assertEqual(intel.slo_verdict(fast, {"p95_ms": 300})["verdict"], "ok")
        fast["hist"][intel.LAT_EDGES.index(50)], fast["hist"][intel.LAT_EDGES.index(1000)] = 85, 15
        self.assertEqual(intel.slo_verdict(fast, {"p95_ms": 300})["verdict"], "regression")

    def test_the_tail_is_exact(self):
        self.assertAlmostEqual(intel.binomial_tail(9, 10, 0.5), 11 / 1024)
        self.assertAlmostEqual(intel.binomial_tail(3, 10, 0.5), 1 - 56 / 1024)
        self.assertEqual(intel.binomial_tail(0, 5, 0.1), 1.0)
        self.assertEqual(intel.binomial_tail(6, 5, 0.1), 0.0)
