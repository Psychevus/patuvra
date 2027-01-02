"""What an upgrade asks of a server, as rows with an end (R15-42). Up to 0.27 it was prose in three changelogs and four guides, and nobody could say what of it was done."""
import json
import shutil
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import newrelease  # noqa: E402
import pctl  # noqa: E402
import upgradelist as ul  # noqa: E402
import upgradepoints as up  # noqa: E402

T1, T2, T3 = "2026-12-30T10:00:00Z", "2026-12-31T10:00:00Z", "2027-01-01T10:00:00Z"


class TheRule(unittest.TestCase):
    def test_only_what_is_new_to_this_server_is_asked(self):
        ids = lambda *a: {x[0] for x in up.asked(*a)}               # noqa: E731
        self.assertEqual(ids("0.27.0", "0.28.0"), {"logs", "fence", "db-jobs"})
        self.assertTrue(ids("0.25.0", "0.28.0") > ids("0.26.0", "0.28.0") > ids("0.27.0", "0.28.0"))
        self.assertIn("ship", ids("0.25.0", "0.28.0")); self.assertNotIn("ship", ids("0.26.0", "0.28.0"))
        self.assertNotIn("logs", ids("0.25.0", "0.27.0"))
        self.assertEqual(ids("0.28.0", "0.28.0"), set())
        self.assertEqual(ids("0.9.0", "0.28.0"), ids(None, "0.28.0"), "0.9 is before 0.26, and one nobody knows is asked everything")

    def test_a_row_keeps_when_it_began_and_when_it_ended(self):
        a = up.merge([], [("kit", "this server", "open", "none"), ("ship", "shop", "open", "old")], T1)
        self.assertEqual([(r["state"], r["since"], r.get("done")) for r in a], [("open", T1, None)] * 2)
        b = up.merge(a, [("kit", "this server", "done", "current"), ("ship", "shop", "open", "old")], T2)
        self.assertEqual([(r["state"], r["since"], r.get("done")) for r in b], [("done", T1, T2), ("open", T1, None)])
        c = up.merge(b, [("kit", "this server", "done", "current")], T3)
        self.assertEqual([(r["point"], r["since"], r["done"]) for r in c], [("kit", T1, T2)], "an app that is gone leaves no row")
        d = up.merge(c, [("kit", "this server", "open", "other keys")], T3)
        self.assertEqual((d[0]["state"], "done" in d[0]), ("open", False), "it is open again, whoever had it done")

    def test_what_a_person_said_stays_and_what_was_not_read_is_not_open_again(self):
        a = up.merge([], [("scripts", "your scripts", "look", "x"), ("kit", "this server", "done", "y")], T1)
        rows, why = up.say_done(a, "scripts", None, "sara", T2)
        self.assertIsNone(why)
        b = up.merge(rows, [("scripts", "your scripts", "look", "x"), ("kit", "this server", "unknown", "?")], T3)
        self.assertEqual([(r["state"], r.get("done"), r.get("by")) for r in b], [("done", T2, "sara"), ("done", T1, None)])
        self.assertEqual(up.waiting(b), [])
        self.assertEqual(up.merge([], [("kit", "this server", "unknown", "?")], T1)[0]["state"], "unknown", "never seen done is not done")

    def test_saying_so_does_not_end_what_is_seen_here(self):
        a = up.merge([], [("ship", "shop", "open", "old"), ("ship", "blog", "done", "new"), ("logs", "shop/production", "later", "x")], T1)
        for point, where in (("ship", None), ("ship", "shop"), ("logs", None)):
            rows, why = up.say_done(a, point, where, "sara", T2)
            self.assertIn("seen here as not done", why); self.assertEqual(rows, a)
        self.assertIn("no such row", up.say_done(a, "ship", "nobody", "sara", T2)[1])
        self.assertIn("no such row", up.say_done(a, "kit", None, "sara", T2)[1])
        rows, why = up.say_done(a, "ship", "blog", "sara", T2)
        self.assertIsNone(why); self.assertEqual(rows, a, "what is done already stays as it was")

    def test_what_was_left_goes_along_to_the_next_release(self):
        left = {"from": "0.25.0", "to": "0.27.0", "rows": [{"state": "open"}]}
        self.assertEqual(up.start(left, "0.27.0"), "0.25.0")
        self.assertEqual(up.start({**left, "rows": [{"state": "done"}, {"state": "later"}]}, "0.27.0"), "0.27.0")
        self.assertEqual(up.start(left, "0.22.0"), "0.22.0")
        self.assertEqual(up.start(left, None), "0.25.0")
        for junk in (None, [], {"from": "x", "rows": [{"state": "open"}]}, {"from": "0.25.0", "rows": [3]}):
            self.assertEqual(up.start(junk, "0.27.0"), "0.27.0")
        self.assertIsNone(up.start(None, None))

    def test_each_point_has_a_look_and_its_page_exists(self):
        self.assertEqual({x[0] for x in up.POINTS}, set(ul.LOOKS))
        self.assertEqual(len({x[0] for x in up.POINTS}), len(up.POINTS))
        for _id, since, *_rest, doc in up.POINTS:
            self.assertTrue(up.number(since), _id)
            self.assertTrue((ROOT / doc.partition(",")[0]).is_file(), doc)


def box(app, name, env=(), ip="172.20.0.2", aliases=(), log="journald", service=None):
    # as docker inspect says it of a real one: a part of an app says which (paas.service, releasespec.py), a data service has no app
    labels = {"paas.platform": "true", "paas.service-name": service} if service else {"paas.app": app, "paas.env": "production", "paas.managed": "true", "paas.service": "web"}
    return {"Id": f"id-{name}", "Name": f"/{name}", "HostConfig": {"LogConfig": {"Type": log}},
            "Config": {"Labels": labels, "Env": list(env)},
            "NetworkSettings": {"Networks": {"n": {"IPAddress": ip, "Aliases": list(aliases)}}}}


class OnThisServer(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp(prefix="paas-uplist-")); self.addCleanup(shutil.rmtree, self.t, True)
        conf = self.t / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{self.t}/state"\nrun_dir = "{self.t}/run"\nrepo_dir = "{self.t}/repo"\ndomain = "x.test"\n')
        self.ctx = pctl.Ctx(conf); self.ctx.state.mkdir(exist_ok=True)
        self.events = []; self.ctx.event = lambda kind, **k: self.events.append((kind, k))
        self.came = self.t / "previous.json"
        for name, value in (("CAME_FROM", self.came), ("LOOKS", dict.fromkeys(ul.LOOKS, lambda p, ctx: []))):
            m = mock.patch.object(ul, name, value); m.start(); self.addCleanup(m.stop)
        m = mock.patch.object(pctl, "VERSION", "0.28.0"); m.start(); self.addCleanup(m.stop)

    def rows(self, d):
        return [(r["point"], r["subject"], r["state"]) for r in d["rows"]]

    def test_a_server_that_was_never_upgraded_is_asked_nothing(self):
        d = ul.make(pctl, self.ctx)
        self.assertEqual((d["from"], d["rows"]), (None, []))
        self.assertFalse((self.ctx.state / ul.FILE).exists())
        self.assertIn("never upgraded", ul.words(d))

    def test_the_list_from_the_first_look_to_the_last(self):
        self.came.write_text(json.dumps({"from_version": "0.25.0"}))
        ul.LOOKS["ship"] = lambda p, ctx: [("shop", "open", "old")]
        ul.LOOKS["scripts"] = lambda p, ctx: [("your scripts", "look", "elsewhere")]
        ul.LOOKS["kit"] = lambda p, ctx: 1 / 0
        ul.make(pctl, self.ctx, "0.25.0", keep=False)
        self.assertFalse((self.ctx.state / ul.FILE).exists(), "the installer's look writes nothing")
        ul.tick(pctl, self.ctx)
        d = ul.record(pctl, self.ctx)
        self.assertEqual(self.rows(d), [("scripts", "your scripts", "look"), ("ship", "shop", "open"), ("kit", "this server", "unknown")])
        self.assertIn("ZeroDivisionError", d["rows"][2]["detail"])
        (f,) = newrelease.left(pctl, self.ctx)
        self.assertEqual((f["severity"], f["title"]), ("low", "The upgrade from 0.25.0 to 0.28.0 left 3 things to do or to look at"))
        self.assertIn("shop: the repository delivers with the ship.py that says which image it delivers: old", f["observations"])
        with self.assertRaises(pctl.PctlError):
            ul.done(pctl, self.ctx, "ship", None, "sara")
        ul.done(pctl, self.ctx, "scripts", None, "sara")
        self.assertEqual(self.events, [("upgrade_list.done", {"point": "scripts", "subject": None, "by": "sara"})])
        ul.LOOKS["ship"] = lambda p, ctx: [("shop", "done", "new")]
        ul.LOOKS["kit"] = lambda p, ctx: [("this server", "done", "current")]
        ul.tick(pctl, self.ctx)
        self.assertEqual(newrelease.left(pctl, self.ctx), [])
        text = ul.words(ul.record(pctl, self.ctx))
        self.assertIn("Nothing is left.", text); self.assertIn("said sara", text)
        ul.LOOKS["ship"] = lambda p, ctx: self.fail("with nothing left nobody looks again every hour")
        ul.tick(pctl, self.ctx)

    def test_a_way_that_stayed_open_is_said_first_and_loud(self):
        """The old program for scheduled SQL gives an app the superuser's rights: not one of many small things to look at."""
        self.came.write_text(json.dumps({"from_version": "0.25.0"}))
        for state, level in (("open", "high"), ("unknown", "low"), ("done", "low")):
            ul.LOOKS.update({"fence": lambda p, ctx: [("this server", "open", "none")], "db-jobs": lambda p, ctx, s=state: [("this server", s, "of 0.27")]})
            ul.tick(pctl, self.ctx)
            (f,) = newrelease.left(pctl, self.ctx)
            self.assertEqual((f["severity"], "scheduled SQL" in f["observations"][0]), (level, state != "done"), state)

    def test_the_words_say_what_to_do(self):
        ul.LOOKS["ship"] = lambda p, ctx: [("shop", "open", "old")]
        ul.LOOKS["alert-rules"] = lambda p, ctx: [("your Prometheus", "look", "x")]
        text = ul.words(ul.make(pctl, self.ctx, "0.25.0", keep=False))
        self.assertIn("✗ open    shop: old", text)
        self.assertIn("to do: cp templates/github/ship.py", text)
        self.assertIn("pctl upgrade-list --done alert-rules", text); self.assertNotIn("--done ship", text)
        self.assertIn("2 left", text)

    def test_a_list_of_another_release_is_no_finding(self):
        (self.ctx.state / ul.FILE).write_text(json.dumps({"from": "0.24.0", "to": "0.25.0", "rows": [{"point": "x", "subject": "y", "state": "open"}]}))
        self.assertEqual(newrelease.left(pctl, self.ctx), [])
        (self.ctx.state / ul.FILE).write_text("{not json")
        self.assertEqual(newrelease.left(pctl, self.ctx), [])


class Looks(unittest.TestCase):
    def test_a_variable_that_names_another_apps_container(self):
        cs = [box("shop", "shop-production-ab-web-1", ["API=http://blog-production-cd-web-1:3000/v1", "SELF=http://web:3000", "DB=postgres://u:s3cret@paas-svc-db:5432/x", "PUBLIC=https://blog.example.com/",
                                                       "PEER=172.20.0.9:80", "WORD=api", "PATH=/usr/bin:/bin"], aliases=["web"]),
              box("blog", "blog-production-cd-web-1", ["ADMIN=http://admin:1/"], ip="172.20.0.9", aliases=["web", "api"]),
              box("blog", "blog-production-cd-admin-1", aliases=["admin"], ip="172.20.0.10"),
              box("db", "paas-svc-db", service="db", ip="172.20.0.3")]
        out = ul._of_others(cs)
        self.assertEqual([(k, v) for k, v, _ in out], [("shop/production", "API"), ("shop/production", "PEER")])
        p = types.SimpleNamespace(containers=lambda *a, **k: cs)
        (row,) = ul._neighbours(p, None)
        self.assertEqual(row[:2], ("shop/production", "open"))
        self.assertNotIn("s3cret", json.dumps(row)); self.assertNotIn("3000", json.dumps(row))
        self.assertEqual(ul._neighbours(types.SimpleNamespace(containers=lambda *a, **k: cs[1:]), None)[0][1], "done")

    def test_an_app_writes_its_own_log_from_its_next_deploy_on(self):
        import logrelay
        cs = [box("shop", "a", log=logrelay.FILE["driver"]), box("shop", "b"), box("blog", "c", log=logrelay.FILE["driver"]), box("db", "d", service="db")]
        self.assertEqual([r[:2] for r in ul._logs(types.SimpleNamespace(containers=lambda *a, **k: cs), None)], [("blog/production", "done"), ("shop/production", "later")])

    def test_an_answer_of_the_app_is_judged_and_one_of_the_proxy_is_not(self):
        spec = {"meta": {"health_path": "/up"}}
        for said, state in (((200, "r1"), "done"), ((404, "r1"), "open"), ((401, "r1"), "done"), ((503, "r1"), "open"), ((401, ""), "unknown"), ((0, ""), "unknown"), ((200, "r0"), "unknown")):
            p = types.SimpleNamespace(probe=lambda ctx, host, path, timeout, gate, said=said: said if path == "/up" else (200, "r1"), all_active=lambda ctx: [("shop", "production")],
                                      stored_spec=lambda *a: spec, routes_table=lambda ctx: {"shop/production": {"hosts": ["shop.x"], "release": "r1"}, "gone/production": {"hosts": ["g.x"], "release": "r9"}})
            self.assertEqual([r[:2] for r in ul._health_path(p, types.SimpleNamespace(active=lambda *a: {"release": "r1"}))], [("shop/production", state)], said)

    def test_a_health_check_that_is_switched_off(self):
        for hc, want in (({"test": ["NONE"]}, "open"), ({"test": "NONE"}, "open"), ({"disable": True}, "open"), ({"test": ["CMD", "x"]}, "done"), (None, None)):
            p = types.SimpleNamespace(all_active=lambda ctx: [("shop", "production")], stored_spec=lambda *a, hc=hc: {"meta": {"route_service": "web"}, "compose": {"services": {"web": {"healthcheck": hc}}}})
            self.assertEqual([r[1] for r in ul._health_check(p, types.SimpleNamespace(active=lambda *a: {}))], [want] if want else [], hc)

    def test_a_script_that_runs_a_file_by_its_old_path(self):
        with tempfile.TemporaryDirectory() as t:
            d, home = Path(t), f"/usr/local/lib/{pctl.PRODUCT['id']}"
            (d / "old").write_text(f"#!/bin/sh\npython3 {home}/pctl.py status\n")
            (d / "new").write_text(f"#!/bin/sh\npython3 {home}/current/pctl/pctl.py status; ls {home}/releases/\n")
            (d / "paas-x.service").write_text(f"ExecStart={home}/pctl.py\n")
            (d / "link").symlink_to(d / "old")
            self.assertEqual([r[:2] for r in ul._own_paths(pctl, None, [t, f"{t}/none"])], [(f"{t}/old", "open")])
            (d / "old").unlink()
            self.assertEqual(ul._own_paths(pctl, None, [t])[0][1], "done")

    def test_the_program_for_scheduled_sql_that_nobody_replaces(self):
        """No installer put it there: the one that lets an app become superuser (R15-97) stays on a server that goes on to 0.28."""
        with tempfile.TemporaryDirectory() as t:
            at = Path(t, "paas-db-jobs")
            self.assertEqual(ul._db_jobs(pctl, None, at), [], "most servers have none")
            new = (Path(ul.__file__).resolve().parents[1] / "host/db-jobs/paas-db-jobs").read_text()
            at.write_text(new)
            self.assertEqual(ul._db_jobs(pctl, None, at)[0][:2], ("this server", "done"))
            at.write_text("\n".join(ln for ln in new.split("\n") if not ln.startswith("RIGHTS")))
            self.assertEqual(ul._db_jobs(pctl, None, at)[0][:2], ("this server", "open"))

    def test_the_recovery_kit(self):
        import recoverykit
        digests = {"a": "1"}
        for kit, state, why in (({}, "open", "none was made"), ({"digests": {"a": "2"}, "confirmed": T1}, "open", "other keys"), ({"digests": digests}, "open", "nobody has typed"),
                                ({"digests": digests, "confirmed": T1}, "done", "current")):
            p = types.SimpleNamespace(backup_ledger_data=lambda ctx, kit=kit: {"kit": kit}, recovery_key_digests=lambda ctx: digests)
            ((_, got, said),) = ul._kit(p, None)
            self.assertEqual(got, state, recoverykit.state(kit, digests)); self.assertIn(why, said)

    def test_what_a_repository_delivers_with(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t) / "autodeploy"; d.mkdir()
            for app, said in (("old", False), ("new", True), ("never", None)):
                (d / f"{app}.json").write_text(json.dumps({} if said is None else {"image_said": said}))
            self.assertEqual([r[:2] for r in ul._ship(None, types.SimpleNamespace(state=Path(t)))], [("new", "done"), ("old", "open")])
