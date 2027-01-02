"""A server that waits to take over from another one says so wherever a person looks, makes nothing of its own, and can stop being one.
Up to 0.26 its Bridge and `pctl guide` called it an empty new server ("Getting started 0 of 7", "Launch an app"), an app or a database made on
it was gone at the takeover, and no command ended a pair (release/evidence/review16/standby-role.txt)."""
import io
import json
import shutil
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "pctl"), str(Path(__file__).resolve().parent)]
import fencing  # noqa: E402
import guide  # noqa: E402
import intel  # noqa: E402
import pctl  # noqa: E402
import services  # noqa: E402
import standalone  # noqa: E402
import standby as sb  # noqa: E402
import standbycare as care  # noqa: E402
import standbyrole as sr  # noqa: E402
import unpair  # noqa: E402
from test_standby import KEY, heard  # noqa: E402
from test_standby_care import NOW, Base, done  # noqa: E402


def stands(**kw) -> dict:
    return {"heard": NOW - 12, "release": "0.27.0", "notified": True, "ended": False, "files": 2, "not_covered": [],
            "databases": {"main": {"follows": True, "until": "2026-12-23T10:01:00Z"}}, **kw}


class WhatItSays(unittest.TestCase):
    def test_the_headline_says_what_it_waits_for_and_how_fresh_that_is(self):
        for heard_at, want in ((NOW - 12, "heard from it 12 seconds ago."), (NOW - 299, "heard from it 5 minutes ago."),
                               (NOW - 720, "one. It heard from it last 12 minutes ago."), (NOW - 7200, "last 2 hours ago."),
                               (None, "Nothing has arrived from it yet.")):
            with self.subTest(heard=heard_at):
                said = sr.headline(stands(heard=heard_at), NOW)
                self.assertTrue(said.startswith("This server waits to take over from another one"), said)
                self.assertTrue(said.endswith(want), said)
        self.assertIn("has ended the pair", sr.headline(stands(ended=True), NOW))

    def test_the_steps_are_done_only_when_they_are(self):
        done_ = lambda **kw: [s["done"] for s in sr.steps(stands(**kw), NOW)]                     # noqa: E731
        self.assertEqual(done_(), [True, True, True])
        self.assertEqual(done_(heard=NOW - 301), [False, False, True], "what followed a silent server is not known to follow now")
        self.assertEqual(done_(heard=None, databases={}), [False, False, True])
        self.assertEqual(done_(databases={"main": {"follows": False}}), [True, False, True])
        self.assertEqual(done_(notified=False, databases={}), [True, True, False])
        self.assertEqual(done_(ended=True), [False, True, True])
        why = {s["id"]: s["detail"] for s in sr.steps(stands(databases={"main": {"follows": False}, "shop": {"follows": True}}), NOW)}
        self.assertEqual(why["follows"], "main does not follow; 2 volumes and directories")
        self.assertIn("point-in-time recovery", sr.steps(stands(databases={}), NOW)[1]["detail"])
        self.assertEqual(sr.steps(stands(ended=True), NOW)[0]["next"], ["sudo pctl standby unpair"])


class Pair(Base):
    """The files of a server that waits, where the program looks for them."""

    def setUp(self):
        super().setUp()
        self.p.units[care.TIMER] = "active"
        for m, x, v in ((sb, "INCOMING", self.inc), (sr, "INCOMING", self.inc), (services, "_exec", lambda *a, **k: "t\t2026-12-23T10:01:00Z\t0/5000000")):
            p = mock.patch.object(m, x, v)
            p.start()
            self.addCleanup(p.stop)


class Waits(Pair):

    def test_what_root_saw_is_what_bridge_says(self):
        self.ship("main")
        self.warm()
        care.tell_bridge(self.p, self.ctx)
        with mock.patch.object(self.p, "in_broker", lambda: True), mock.patch.object(Path, "is_dir", side_effect=PermissionError):
            got = care.role(self.p, self.ctx)
            self.assertTrue(sr.waits(self.p, self.ctx))
        self.assertAlmostEqual(got["standby"]["heard"], sr.time.time() - 10, delta=5)
        self.assertEqual((got["standby"]["databases"].keys(), got["standby"]["notified"]), ({"main": 1}.keys(), False))

    def test_only_a_server_that_waits_is_one(self):
        self.assertIn("puts that one's apps in the place of its own", sr.not_here(self.p, self.ctx, "apps"))
        sb.journal_path(self.inc).write_text(json.dumps({"status": "running", "done": []}))        # a takeover starts the apps
        self.assertIsNone(sr.not_here(self.p, self.ctx, "apps"))
        self.assertNotIn("standby", care.role(self.p, self.ctx))
        sb.journal_path(self.inc).unlink()
        shutil.rmtree(self.inc)
        self.assertIsNone(sr.not_here(self.p, self.ctx, "apps"))

    def test_nothing_of_its_own_is_made_on_it(self):
        ran = []
        with mock.patch.object(pctl, "run", lambda *a, **k: ran.append(a) or done()), mock.patch.object(services, "load", lambda c, n: None), \
                self.assertRaisesRegex(services.ServiceError, "main: this server waits to take over.*pctl standby unpair"):
            services.create(pctl, self.ctx, "postgres", "main")
        conf = self.t / "platform.toml"
        conf.write_text("[platform]\n")
        plan = standalone.plan(self.p, self.ctx, conf)
        self.assertFalse(plan["applicable"])
        with self.assertRaisesRegex(standalone.SetupError, "waits to take over"):
            standalone.apply(self.p, self.ctx, conf)
        self.assertEqual(ran, [])
        self.assertEqual(conf.read_text(), "[platform]\n")

    def test_its_guide_sets_nothing_up(self):
        self.ship("main")
        self.warm()
        g = guide.steps(self.p, self.ctx, self.t / "platform.toml")
        said = guide.human(g, "Product")
        self.assertEqual(([s["id"] for s in g["steps"]], g["next"], g["ready"]), (["hears", "follows", "notify"], None, True))
        self.assertTrue(said.startswith("This server waits to take over from another one"))
        self.assertNotIn("pctl setup", said)
        self.assertNotIn("Getting started", said)
        self.assertIn("pctl standby promote --plan", said)
        heard(self.inc, 900)
        g = guide.steps(self.p, self.ctx, self.t / "platform.toml")
        self.assertEqual((g["next"], g["ready"]), ("hears", False))
        self.assertIn("on the other server: it names what fails", guide.human(g, "Product"))

    def test_the_doctor_asks_nobody_to_finish_it(self):
        """Its jobs are off until the takeover: "installed, not set up yet ... pctl guide" stood in the doctor of every standby."""
        jobs = [{"name": n, "active": n == "watchdog", "enabled": n == "watchdog"} for n in ("reconcile", "backup", "watchdog")]
        self.assertEqual(intel._automation_mode({"mode": "standby", "jobs": jobs}), [])
        self.assertEqual([f["title"] for f in intel._automation_mode({"mode": "partial", "jobs": jobs})], ["This server is installed, not set up yet"])

    def test_bridge_shows_it_in_place_of_an_empty_server(self):
        import console
        pages = {n: {} for n in ("status", "capacity", "cached")}
        fake = types.SimpleNamespace(**{n: (lambda *a, _v=v, **k: _v) for n, v in pages.items()}, read_events=lambda c, n: [], doctor_findings=lambda *a, **k: [],
                                     list_apps=lambda r: [], read_json=lambda *a: (a + (None,))[1], VERSION="0.27.0", in_broker=lambda: False, PctlError=ValueError)
        fake.status = lambda c: {"host": {}, "proxy": True, "ts": "x", "apps": []}
        ctx = types.SimpleNamespace(repo=self.t / "none", state=self.ctx.state, p={"domain": "x.test", "require_signed_commits": True})
        api = console.Api(fake, None)
        api.ctx = lambda: ctx
        for role, there in (({"waiting": True, "standby": {**stands(), "heard": sr.time.time() - 12}}, True), ({"waiting": False, "fence": None}, False)):
            with mock.patch.object(care, "role", lambda p, c, _r=role: _r):
                got = api.overview({})
            self.assertEqual("standby" in got, there)
        with mock.patch.object(care, "role", lambda p, c: {"waiting": True}):                     # root has not written it yet
            self.assertIn("Nothing has arrived", api.overview({})["standby"]["headline"])


class Situation(unittest.TestCase):
    def test_a_standby_is_not_ready_for_a_first_app_and_misses_no_backup(self):
        import situation as S
        from test_situation import facts
        f = facts(apps=[], services=[], net={}, backup={"level": "none", "severity": "medium", "said": "No"}, standby={**stands(), "heard": 1_800_000_000 - 12})
        s = S.build(f, 1_800_000_000.0)
        self.assertEqual(s["headline"], "This server waits to take over from another one, and heard from it 12 seconds ago.")
        self.assertNotIn("backups-none", [t["id"] for t in s["next"]])
        proof = next(p for p in s["recover"] if p["id"] == "host-loss")
        self.assertIn("holds a copy", proof["verdict"])
        s = S.build({**f, "standby": None}, 1_800_000_000.0)
        self.assertTrue(s["headline"].startswith("Ready for a first app"))
        self.assertIn("backups-none", [t["id"] for t in s["next"]])


class Unpair(Pair):
    def setUp(self):
        super().setUp()
        self.auth = self.t / "authorized_keys"
        self.sent = []

    def beat(self, **answer):
        def say(p, ctx, ended=False):
            self.sent.append(ended)
            return {"heartbeat": True, **answer}
        return say

    def primary(self):
        shutil.rmtree(self.inc)                                  # this server is the one that ships
        sb.conf_path(self.ctx).parent.mkdir(parents=True, exist_ok=True)
        sb.conf_path(self.ctx).write_text(json.dumps({"host": "203.0.113.9", "port": 22, "lease_seconds": 600}))
        sb.key_dir(self.ctx).mkdir(parents=True)
        (sb.key_dir(self.ctx) / "id_ed25519").write_text("k")
        (self.ctx.state / "standby").mkdir()
        (self.ctx.state / "standby" / "ship.json").write_text("{}")
        fencing.renewed(self.p, self.ctx)

    def end(self, confirm="UNPAIR", **kw):
        return unpair.end(self.p, self.ctx, confirm, incoming=self.inc, authorized=self.auth, **kw)

    def test_a_server_in_no_pair_has_none_to_end(self):
        shutil.rmtree(self.inc)
        with self.assertRaisesRegex(sb.StandbyError, "in no pair$"):
            self.end()
        self.inc.mkdir()
        sb.journal_path(self.inc).write_text(json.dumps({"status": "done"}))
        with self.assertRaisesRegex(sb.StandbyError, "took over from the other one"):
            self.end()
        self.assertTrue(self.inc.is_dir())

    def test_it_is_typed(self):
        with self.assertRaisesRegex(sb.StandbyError, "would delete what it holds of the other one.*--confirm UNPAIR"):
            self.end("yes")
        self.primary()
        with self.assertRaisesRegex(sb.StandbyError, "would copy nothing to its standby any more.*--confirm UNPAIR"):
            self.end("", beat=self.beat())
        self.assertEqual((self.sent, sb.conf_path(self.ctx).exists()), ([], True))

    def test_the_primary_ships_no_more_and_says_so_to_the_standby(self):
        self.primary()
        self.assertTrue(fencing.lease_state(self.ctx)["on"])
        r = self.end(beat=self.beat())
        self.assertEqual(self.sent, [True])
        self.assertFalse(sb.conf_path(self.ctx).exists() or sb.key_dir(self.ctx).exists() or fencing.lease_path(self.ctx).exists())
        self.assertEqual((fencing.lease_state(self.ctx)["on"], sb.primary_status(self.p, self.ctx)), (False, {"paired": False, "findings": []}))
        self.assertIn("keys included: there sudo pctl standby unpair", r["note"])
        self.assertNotIn("did not answer", r["note"])
        self.assertEqual(self.ctx.events, [("standby.unpaired", {"role": "primary", "host": "203.0.113.9"})])

    def test_a_standby_that_does_not_answer_is_named(self):
        self.primary()
        self.assertIn("203.0.113.9 did not answer", self.end(beat=self.beat(heartbeat=False))["note"])
        with self.assertRaisesRegex(sb.StandbyError, "in no pair"):
            self.end()

    def test_a_server_that_was_replaced_or_is_fenced_stays_in_its_pair(self):
        self.primary()
        with self.assertRaisesRegex(sb.StandbyError, "it took over"):
            self.end(beat=self.beat(heartbeat=False, took_over=True))
        fencing.fenced_path(self.ctx).write_text(json.dumps({"why": "lease"}))
        with self.assertRaisesRegex(sb.StandbyError, "fenced.*unfence"):
            self.end(beat=self.beat())
        self.assertTrue(sb.conf_path(self.ctx).exists() and (sb.key_dir(self.ctx) / "id_ed25519").exists())

    def test_the_last_heartbeat_says_that_the_pair_is_ended(self):
        sent = []
        self.primary()
        sb.conf_path(self.ctx).write_text(json.dumps({"host": "203.0.113.9", "local_dir": str(self.t / "in")}))

        def run(argv, check=True, timeout=None):
            sent.append(json.loads((self.ctx.state / "standby" / "heartbeat" / "heartbeat.json").read_text()))
            return done()
        with mock.patch.object(self.p, "run", run), mock.patch.object(sb, "_public_hosts", lambda p, c: []):
            sb.beat(self.p, self.ctx)
            sb.beat(self.p, self.ctx, ended=True)
        self.assertEqual([x.get("ended") for x in sent], [None, True])

    # ---- the server that waits
    def full(self):
        """A standby with an engine, its archive and its key line beside the owner's."""
        self.ship("main")
        self.warm()
        self.auth.write_text(f'ssh-ed25519 {"B" * 68} me\nrestrict,from="203.0.113.10",command="rrsync -wo {self.inc}" {KEY}\n')
        (self.inc.parent / "images.json").write_text("{}")
        real = self.p.run

        def run(argv, check=True, timeout=None, **kw):
            if argv[:3] == ["docker", "volume", "ls"]:
                return done(out="paas-standby-main-archive\n" if "paas-standby-main-archive" in self.p.volumes else "")
            if argv[:3] == ["docker", "volume", "inspect"] and argv[3] in self.p.volumes:
                return done(out=json.dumps([{"Mountpoint": self.p.volumes[argv[3]], "Labels": {"paas.service-name": "main"}}]))
            return real(argv, check, timeout, **kw)
        return mock.patch.object(self.p, "run", run)

    def test_the_copy_goes_with_all_that_kept_it_warm(self):
        with self.full():
            self.assertEqual(set(self.p.volumes), {"paas-svc-main-data", "paas-standby-main-archive"})
            r = self.end()
        self.assertEqual((r["was"], r["databases"], self.p.volumes, self.p.containers), ("standby", ["main"], {}, set()))
        self.assertEqual(list(self.inc.parent.iterdir()), [])
        self.assertEqual(self.auth.read_text(), f'ssh-ed25519 {"B" * 68} me\n')
        self.assertEqual(self.auth.stat().st_mode & 0o777, 0o600)
        self.assertIn(["systemctl", "disable", "--now", care.TIMER], self.p.calls)
        self.assertFalse(sr.waits(self.p, self.ctx))
        self.assertEqual(self.ctx.events[-1], ("standby.unpaired", {"role": "standby"}))

    def test_a_copy_of_a_silent_server_may_be_the_newest_there_is(self):
        heard(self.inc, 1200)
        with self.full():
            heard(self.inc, 1200)
            with self.assertRaisesRegex(sb.StandbyError, "20 minutes ago.*may be the newest copy.*--force"):
                self.end()
            self.assertTrue((self.inc / "wal" / "main").is_dir() and "paas-svc-main-data" in self.p.volumes and KEY in self.auth.read_text())
            heard(self.inc, 1200, ended=True)                    # it said so itself: nothing is lost
            self.end()
        self.assertFalse(self.inc.exists())

    def test_force_goes_past_the_silence(self):
        with self.full():
            heard(self.inc, 1200)
            self.end(force=True)
        self.assertFalse(self.inc.exists())

    def test_cut_off_it_can_be_run_again(self):
        with self.full():
            real = shutil.rmtree

            def cut(path, *a, **k):
                if Path(path) == self.inc:
                    raise KeyboardInterrupt
                real(path, *a, **k)
            with mock.patch.object(shutil, "rmtree", cut), self.assertRaises(KeyboardInterrupt):
                self.end()
            self.assertTrue(sr.waits(self.p, self.ctx))
            self.assertEqual(self.end()["databases"], [])
        self.assertFalse(self.inc.exists())

    def test_a_database_that_is_no_copy_stays(self):
        with self.full():
            (Path(self.p.volumes["paas-svc-main-data"]) / sb.SIGNAL).unlink()               # its engine left recovery: a person promoted it by hand
            self.end()
        self.assertEqual(set(self.p.volumes), {"paas-svc-main-data"})

    def test_an_ended_pair_is_said_once_and_is_no_alarm(self):
        heard(self.inc, 1200, ended=True)
        care.watch_primary(self.p, self.ctx, self.inc, 1200)
        self.assertEqual(self.ctx.events, [])
        said = care.role(self.p, self.ctx)
        self.assertEqual([(f["severity"], f["title"]) for f in said["findings"]][:1], [("low", "The other server has ended this pair")])
        self.assertTrue(said["standby"]["ended"])


class Words(Pair):
    def test_the_commands_say_it_too(self):
        import cmd_apps
        out = io.StringIO()

        def emit(data, words=None):
            out.write((words() if callable(words) else words) + "\n")
        st = {"docker": True, "proxy": True, "host": {"committed_app_memory": 0, "memory_budget": 1, "mem_available": 1}, "apps": [], "automation": {}}
        with mock.patch.object(cmd_apps, "pctl", pctl), mock.patch.object(pctl, "status", lambda c: st), mock.patch.object(pctl, "readiness", lambda c: {"ready": 1, "total": 9, "items": []}):
            cmd_apps.cmd_status(self.ctx, types.SimpleNamespace(), emit, "admin", "cli")
            cmd_apps.cmd_readiness(self.ctx, types.SimpleNamespace(), emit, "admin", "cli")
        said = out.getvalue()
        self.assertIn("seconds ago (pctl standby status)\n", said)
        self.assertNotIn("pctl guide", said)
        self.assertIn("its readiness is what counts", said)


if __name__ == "__main__":
    unittest.main()
