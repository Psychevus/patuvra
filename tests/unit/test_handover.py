"""A planned move to the standby (pctl/handover.py, handnote.py; docs/standby.md, "A planned move").

Up to 0.27 a server that was to move to another provider was taken over from like one that had crashed: up to two minutes of a database's
writes were lost, a quarter of an hour of files, and a day of every database that nothing follows, although the old server was alive and
could have sent all of it. The two servers here are two folders with a real rsync between them; Docker is a table."""
from __future__ import annotations

import contextlib
import itertools
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "pctl"), str(Path(__file__).resolve().parent)]
import cmd_platform  # noqa: E402
import fencing  # noqa: E402
import handnote  # noqa: E402
import handover  # noqa: E402
import pctl  # noqa: E402
import services  # noqa: E402
import standby as sb  # noqa: E402
import standbycare as care  # noqa: E402
import standbystores  # noqa: E402
import succession  # noqa: E402
import test_standby as ts  # noqa: E402

setUpModule = ts.setUpModule
WORD = {"id": "0123456789abcdef", "at": "2026-12-31T05:00:00Z", "databases": {"main": {"until": "0/9000000", "system": "77", "timeline": 1}}, "volumes": {}, "tunnel": True}
CONTROL = """pg_control version number:            1700
Database system identifier:           77
Database cluster state:               {state}
Latest checkpoint location:           {at}
Latest checkpoint's REDO location:    {at}
Latest checkpoint's TimeLineID:       1
Bytes per WAL segment:                16777216
"""


class Old:
    """The old server as handover.py uses it: Docker as a table {name: {"labels", "up", "policy"}}, volumes as folders."""
    PctlError, VERSION = pctl.PctlError, "0.28.0"
    write_atomic, read_json, iso, ensure_dir = map(staticmethod, (pctl.write_atomic, pctl.read_json, pctl.iso, pctl.ensure_dir))
    vol_name = staticmethod(lambda app, env, v: f"paas.{app}.{env}.{v}")

    def __init__(self, t: Path) -> None:
        self.t, self.calls, self.held, self.state, self.at = t, [], [], "shut down", "0/9000028"
        self.tunnel, self.away, self.took_over, self.stubborn, self.undead, self.logs = "active", False, False, set(), set(), []
        self.cs = {"shop-web": {"labels": {"paas.app"}, "up": True, "policy": "unless-stopped"},
                   "paas-svc-main": {"labels": {"paas.stateful"}, "up": True, "policy": "unless-stopped"},
                   "paas-svc-orders": {"labels": {"paas.stateful"}, "up": True, "policy": "unless-stopped"}}
        self.vols = {}
        for v in ("paas-svc-main-data", "paas-svc-main-wal", "paas-svc-orders-data", "paas.shop.production.up", "paas.shop.production.cache"):
            (t / "vol" / v).mkdir(parents=True)
            (t / "vol" / v / "file").write_text(f"{v} while it serves")
            self.vols[v] = {"paas.service-name": v.split("-")[2]} if v.startswith("paas-svc") else {"paas.app": "shop"}
        (t / "vol/paas-svc-main-data/pg_wal/archive_status").mkdir(parents=True)

    def in_broker(self):
        return False

    def all_active(self, _ctx):
        return [("shop", "production")]

    def stored_spec(self, *_a):
        return {"compose": {"volumes": {"up": {}, "cache": {}}}}

    def routes_from_state(self, _ctx):
        return {}

    def log(self, level, msg, **kw):
        self.logs.append((msg, kw))

    @contextlib.contextmanager
    def locked(self, _ctx, name="pctl", blocking=True):
        if name == "backup" and "backup" in self.held:
            raise BlockingIOError
        self.held.append(name)
        try:
            yield
        finally:
            self.held.remove(name)

    def boot(self, _ctx):
        self.calls.append(["boot"])
        for c in self.cs.values():
            c["up"] = "paas.job" not in c["labels"]
        return {"started": ["shop/production"], "failed": []}

    def writes(self) -> None:
        """What serves here goes on writing; nothing does once it stopped."""
        if self.cs["shop-web"]["up"]:
            for v in self.vols:
                (self.t / "vol" / v / "file").write_text(f"{v} at step {len(self.calls)}")

    def run(self, argv, check=True, timeout=None, **_kw):
        self.calls.append(list(argv))
        rc, out, err = 0, "", ""
        if argv[0] == "rsync":
            if self.took_over:
                return subprocess.CompletedProcess(argv, 97, "", fencing.TOOK_OVER)
            if self.away:
                return subprocess.CompletedProcess(argv, 255, "", "ssh: connect to host")
            got = subprocess.run(argv, capture_output=True, text=True, timeout=60)
            self.writes()
            return got
        if argv[:2] == ["docker", "ps"]:
            want = [a.split("=", 1) for a in argv if a.startswith(("label=", "status="))]
            rows = [n for n, c in self.cs.items() if all((v in c["labels"]) if k == "label" else (v == "running") == c["up"] and v == "running" for k, v in want)
                    and (c["up"] or "-a" in argv or "-aq" in argv)]
            out = "\n".join(rows)
        elif argv[:2] in (["docker", "stop"], ["docker", "kill"]):
            for n in argv[2:]:
                if n in self.cs and not (n in self.stubborn and argv[1] == "stop") and n not in self.undead:
                    self.cs[n]["up"] = False
        elif argv[:2] == ["docker", "update"]:
            for n in argv[4:]:
                self.cs[n]["policy"] = argv[3]
        elif argv[:3] == ["docker", "volume", "inspect"]:
            rc = 0 if argv[-1] in self.vols else 1
            err = f"Error response from daemon: get {argv[-1]}: no such volume" if rc else ""
            out = "" if rc else json.dumps([{"Name": argv[-1], "Mountpoint": str(self.t / "vol" / argv[-1]), "Labels": self.vols[argv[-1]]}])
        elif argv[:2] == ["docker", "inspect"]:
            out = "\n".join(f"{n} {self.cs[n]['policy']}" for n in argv if n in self.cs)
        elif "pg_controldata" in argv:
            out = CONTROL.format(state=self.state, at=self.at)
        elif argv[:2] == ["systemctl", "show"]:
            out = self.tunnel
        elif argv[:2] in (["systemctl", "stop"], ["systemctl", "start"]) and argv[-1] == fencing.TUNNEL:
            self.tunnel = "inactive" if argv[1] == "stop" else "active"
        if check and rc:
            raise pctl.PctlError(err or "no")
        return subprocess.CompletedProcess(argv, rc, out, err)


class Pair(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.t, True)
        self.there, self.ctx = self.t / "in", ts.Ctx(self.t / "state")
        self.ctx.event = lambda kind, **kw: self.ctx.events.append((kind, kw))
        self.ctx.active = lambda app, env: {"release": "0" * 12}
        self.p = Old(self.t)
        for n, kind, more in (("main", "postgres", {"pitr": {"on": True}}), ("orders", "mariadb", {})):
            d = self.ctx.state / "services" / n
            d.mkdir(parents=True)
            ip = f"{services.SUBNET_BASE}.{7 + len(n)}"
            (d / "service.json").write_text(json.dumps({"name": n, "kind": kind, "volume": f"paas-svc-{n}-data", "container": f"paas-svc-{n}", "network": f"paas-svc-{n}",
                                                        "subnet": f"{ip}.0/24", "ip": f"{ip}.10", "memory": "256m", "cpus": 1, "image": f"{services.IMAGE_REPOS[kind]}:1@sha256:" + "1" * 64,
                                                        **more}))
        sb.conf_path(self.ctx).parent.mkdir(parents=True)
        sb.conf_path(self.ctx).write_text(json.dumps({"host": "new.example.org", "port": 22, "local_dir": str(self.there), "paired": "2026-12-30T00:00:00Z"}))
        (self.ctx.state / "standby").mkdir()
        (self.ctx.state / "standby/ship.json").write_text(json.dumps({"state": {"ok": True, "epoch": 1.0, "ts": "2026-12-30T00:00:00Z"}}))
        self.streams = [{"name": "wal/main", "src": str(self.t / "vol/paas-svc-main-wal"), "every": 60, "delete": True},
                        {"name": "volumes/paas.shop.production.up", "src": str(self.t / "vol/paas.shop.production.up"), "every": 900, "delete": True},
                        {"name": "state", "src": str(self.ctx.state), "every": 900, "delete": True, "exclude": ["/standby/"]}]
        self.now = time.monotonic
        self.time = types.SimpleNamespace(sleep=self.sleep, time=time.time, monotonic=lambda: self.now())
        for w in (mock.patch.object(sb, "streams", lambda p, ctx: [dict(s) for s in self.streams]), mock.patch.object(sb, "BEAT_EVERY", 3600),
                  mock.patch.object(handover, "time", self.time), mock.patch.object(fencing, "stamp", lambda: ("boot", 1.0))):
            w.start()
            self.addCleanup(w.stop)
        self.on_sleep = lambda: setattr(self.p, "took_over", True)              # the new server takes over while the old one asks

    def sleep(self, _s):
        self.on_sleep()

    def hurry(self, step: int) -> None:
        """Every look at the clock is `step` seconds later."""
        clock = itertools.count(0, step)
        self.now = lambda: float(next(clock))

    def heartbeat(self) -> dict:
        return json.loads((self.there / "heartbeat/heartbeat.json").read_text())

    def go(self, **kw) -> dict:
        return handover.run(self.p, self.ctx, "HAND-OVER", **kw)

    def serves(self) -> bool:
        return all(c["up"] and c["policy"] == "unless-stopped" for c in self.p.cs.values()) and not fencing.fenced_path(self.ctx).exists() and self.p.tunnel == "active"

    def stops(self) -> list:
        return [c for c in self.p.calls if c[:2] in (["docker", "stop"], ["docker", "kill"])]


class TheOldServer(Pair):
    def test_FIX_the_last_copy_holds_what_was_written_last_also_of_what_no_takeover_has(self):
        r = self.go()
        self.assertTrue(r["taken"] and r["told"], r)
        for v, where in (("paas-svc-main-wal", "wal/main"), ("paas.shop.production.up", "volumes/paas.shop.production.up"),
                         ("paas-svc-orders-data", "handed/volumes/paas-svc-orders-data"), ("paas.shop.production.cache", "handed/volumes/paas.shop.production.cache")):
            self.assertEqual((self.there / where / "file").read_text(), (self.t / "vol" / v / "file").read_text(), v)
            self.assertIn("at step", (self.there / where / "file").read_text(), "the app wrote it after the first copy")
        w = handnote.given(self.heartbeat())
        self.assertEqual(w["databases"], {"main": {"until": "0/9000000", "system": "77", "timeline": 1}})
        self.assertEqual(sorted(w["volumes"]), ["paas-svc-orders-data", "paas.shop.production.cache"])
        self.assertEqual(handnote.owners(w), {"orders"})
        self.assertTrue(w["tunnel"])

    def test_the_apps_stop_before_the_stores_and_all_of_it_before_the_last_copy(self):
        self.go()
        flat = [" ".join(c[:2] + c[-1:]) if c[0] != "rsync" else "rsync " + c[-1].split("/in/")[-1] for c in self.p.calls]
        app, store = flat.index("docker stop shop-web"), next(i for i, c in enumerate(self.p.calls) if c[:2] == ["docker", "stop"] and "paas-svc-main" in c)
        self.assertLess(app, store)
        self.assertIn("120", self.p.calls[store], "a store gets the time to close its files")
        self.assertNotIn("-t", self.p.calls[app], "an app the time it asks for itself")
        copies = [i for i, x in enumerate(flat) if x.startswith("rsync handed/")]
        self.assertTrue([i for i in copies if i < app] and [i for i in copies if i > store], "once while it serves, once when nothing writes")
        self.assertFalse([c for c in self.stops() if c[1] == "kill"])
        self.assertEqual([k for k, _ in self.ctx.events if k.startswith("standby.")], ["standby.handing_over", "standby.handed_over"], "and no alarm about a fence")

    def test_the_word_is_given_only_when_all_of_it_arrived(self):
        """Seen from the other side: no heartbeat with the word before the last file is there."""
        seen, real = [], sb.beat

        def beat(p, ctx, *a, **kw):
            r = real(p, ctx, *a, **kw)
            f = self.there / "handed/volumes/paas-svc-orders-data/file"
            seen.append((handnote.given(self.heartbeat()) is not None if r["heartbeat"] else None, f.exists() and f.read_text() == (self.t / "vol/paas-svc-orders-data/file").read_text(),
                         any(c["up"] for c in self.p.cs.values())))
            return r
        with mock.patch.object(sb, "beat", beat):
            self.go()
        self.assertEqual([x for x in seen if x[0]], [(True, True, False)])
        self.assertGreaterEqual(len([x for x in seen if x[0] is False]), 3)

    def test_nothing_is_fenced_or_stopped_without_the_word_typed_or_past_a_blocker(self):
        for why, change in (("Type HAND-OVER", lambda: None), ("nothing was ever copied", lambda: (self.ctx.state / "standby/ship.json").unlink()),
                            ("no standby is paired", lambda: sb.conf_path(self.ctx).unlink())):
            change()
            with self.assertRaisesRegex(sb.StandbyError, why):
                handover.run(self.p, self.ctx, "" if "Type" in why else "HAND-OVER")
        self.assertTrue(self.serves())
        self.assertEqual(self.stops(), [])

    def test_an_unfinished_restore_is_in_the_way(self):
        import svcrestore
        with mock.patch.object(svcrestore, "unfinished", lambda ctx, n: {"x": 1} if n == "orders" else None):
            self.assertIn("orders: a restore of it is not finished", handover.plan(self.p, self.ctx)["blockers"][0])

    def test_what_cannot_be_read_is_in_the_way_and_not_left_behind_in_silence(self):
        f = self.ctx.state / "services/orders/service.json"
        f.write_text(f.read_text().replace("mariadb", "oracle"))
        self.p.stored_spec = lambda *a: None
        got = handover.plan(self.p, self.ctx)["blockers"]
        self.assertIn("orders: its record cannot be used (service orders", got[0])
        self.assertIn("shop/production: what its release needs cannot be read", got[1])

    def test_a_docker_that_says_nothing_is_not_a_server_without_jobs_or_volumes(self):
        real = self.p.run
        for silent in (["docker", "ps"], ["docker", "volume"]):
            with self.subTest(silent), mock.patch.object(self.p, "run", lambda argv, **kw: subprocess.CompletedProcess(argv, 1, "", "Cannot connect to the Docker daemon")
                                                         if argv[:2] == silent else real(argv, **kw)), self.assertRaisesRegex(sb.StandbyError, "Docker does not say"):
                handover.plan(self.p, self.ctx)

    def test_a_server_that_is_fenced_already_has_nothing_to_hand_over(self):
        fencing.enforce(self.p, self.ctx, "the standby answered that it took over", "took-over")
        self.assertIn("this server is fenced (the standby answered that it took over)", handover.plan(self.p, self.ctx)["blockers"][0])

    def test_a_backup_that_runs_is_waited_for_by_a_person(self):
        self.p.held.append("backup")
        with self.assertRaisesRegex(sb.StandbyError, "a backup is running"):
            self.go()
        self.assertTrue(self.serves())
        self.assertEqual(self.p.held, ["backup"], "no lock is left behind")

    def test_a_job_comes_to_its_end_while_the_apps_still_serve(self):
        self.p.cs["job-1"] = {"labels": {"paas.app", "paas.job"}, "up": True, "policy": "no"}
        looks = []

        def step():
            if self.p.cs["job-1"]["up"]:
                looks.append((self.p.cs["shop-web"]["up"], fencing.fenced(self.ctx)["state"], fencing.check(self.p, self.ctx)["state"]))
                self.p.cs["job-1"]["up"] = len(looks) < 3
            else:
                self.p.took_over = True
        self.on_sleep = step
        self.go()
        self.assertEqual(looks, [(True, "requested", "requested")] * 3, "nothing new starts, and what runs is not killed")
        self.assertFalse([c for c in self.stops() if "job-1" in c])

    def test_the_standby_hears_of_this_server_while_a_job_comes_to_its_end(self):
        """It would call the silence a loss after five minutes, and offer the takeover."""
        self.p.cs["job-1"] = {"labels": {"paas.app", "paas.job"}, "up": True, "policy": "no"}
        beats, real = [], sb.beat

        def beat(p, ctx, *a, **kw):
            beats.append(self.p.cs["job-1"]["up"] and (fencing.fenced(self.ctx) or {}).get("state") == "requested")
            return real(p, ctx, *a, **kw)

        def step():
            if self.p.cs["job-1"]["up"]:
                end = time.monotonic() + 20
                while sum(beats) < 2 and time.monotonic() < end:
                    time.sleep(0.01)
                self.p.cs["job-1"]["up"] = False
            else:
                self.p.took_over = True
        self.on_sleep = step
        with mock.patch.object(sb, "BEAT_EVERY", 0.02), mock.patch.object(sb, "beat", beat):
            self.go()
        self.assertGreaterEqual(sum(beats), 2)

    def test_a_job_that_does_not_end_keeps_the_server_here(self):
        self.p.cs["job-1"] = {"labels": {"paas.app", "paas.job"}, "up": True, "policy": "no"}
        self.on_sleep = lambda: None
        self.hurry(100)
        with self.assertRaisesRegex(sb.StandbyError, "job-1 still runs after 10 minutes.*serves again"):
            self.go()
        self.assertFalse([c for c in self.stops() if "shop-web" in c])
        self.assertIsNone(handnote.given(self.heartbeat()))
        self.assertIsNone(fencing.fenced(self.ctx))

    def test_with_force_it_is_stopped_with_the_rest(self):
        self.p.cs["job-1"] = {"labels": {"paas.app", "paas.job"}, "up": True, "policy": "no"}
        self.assertTrue(self.go(force=True)["taken"])
        self.assertFalse(self.p.cs["job-1"]["up"])

    def goes_back(self, why: str):
        with self.assertRaisesRegex(sb.StandbyError, f"nothing was handed over: .*{why}.*serves again"):
            self.go()
        self.assertTrue(self.serves(), self.p.cs)
        self.assertIn(["boot"], self.p.calls)
        self.assertIsNone(handnote.record(handover._home(self.ctx)))
        self.assertIsNone(handnote.given(self.heartbeat()))
        self.assertIn("standby.hand_over_failed", [k for k, _ in self.ctx.events])
        self.assertFalse((self.there / "handed/volumes").exists(), "what came for this move is off the other server's disk")

    def test_an_engine_that_did_not_close_its_files_brings_it_back(self):
        self.p.state = "in production"
        self.goes_back("main: it did not stop cleanly .it says: in production")

    def test_a_segment_that_was_not_archived_brings_it_back(self):
        (self.t / "vol/paas-svc-main-data/pg_wal/archive_status/000000010000000000000008.ready").touch()
        self.goes_back("1 segment of its log did not get into its archive .000000010000000000000008")

    def test_a_copy_that_does_not_arrive_brings_it_back(self):
        real = sb._sent

        def sent(p, s, dest, ssh):
            return "no space left on device" if s["name"].startswith("handed/volumes/paas-svc") and not self.p.cs["paas-svc-orders"]["up"] else real(p, s, dest, ssh)
        with mock.patch.object(sb, "_sent", sent):
            self.goes_back("not everything arrived there: handed/volumes/paas-svc-orders-data")

    def test_with_the_link_cut_nobody_waits_for_every_copy_to_fail_in_its_turn(self):
        """Each one that does not get through takes fifteen seconds or more, and nobody is served meanwhile."""
        tried, real = [], sb._sent

        def sent(p, s, dest, ssh):
            if self.p.cs["paas-svc-orders"]["up"]:
                return real(p, s, dest, ssh)
            tried.append(s["name"])
            return "ssh: connect to host: Connection timed out"
        with mock.patch.object(sb, "_sent", sent):
            self.goes_back("not everything arrived there: ")
        self.assertEqual(len([n for n in tried if not n.startswith("heartbeat")]), 1, tried)

    def test_a_standby_that_does_not_answer_is_told_before_anything_is_copied_or_stopped(self):
        sent = mock.Mock(return_value="ssh: connect to host: Connection timed out")
        with mock.patch.object(sb, "_sent", sent), mock.patch.object(sb, "beat", lambda *a, **kw: {"heartbeat": False}), \
                self.assertRaisesRegex(sb.StandbyError, "the heartbeat .*Nothing was stopped here"):
            self.go()
        sent.assert_not_called()
        self.assertEqual((self.stops(), self.serves()), ([], True))

    def test_what_does_not_stop_is_killed_and_what_runs_on_brings_it_back(self):
        self.p.stubborn.add("shop-web")
        self.assertTrue(self.go()["taken"])
        self.assertIn("shop-web", next(c for c in self.stops() if c[1] == "kill"))

    def test_what_not_even_a_kill_ends_brings_it_back(self):
        self.p.undead.add("shop-web")
        self.goes_back("not everything here is seen to have stopped")

    def test_a_standby_that_took_over_long_ago_gets_no_copy(self):
        self.p.took_over = True
        with self.assertRaisesRegex(sb.StandbyError, "took over already"):
            self.go()

    def test_nothing_else_copies_backs_up_or_deploys_while_it_stops(self):
        held, real = [], handover._stop_all
        with mock.patch.object(handover, "_stop_all", lambda p, ctx: (held.extend(p.held), real(p, ctx))):
            self.go()
        self.assertEqual(sorted(held), ["backup", "pctl", "standby-ship"])

    def test_cut_off_right_after_the_word_was_written_it_stays_stopped(self):
        """The next minute's heartbeat may carry it, whatever became of this command."""
        real = handover._keep

        def keep(p, ctx, rec):
            real(p, ctx, rec)
            if rec["state"] == "handed":
                raise KeyboardInterrupt
        with mock.patch.object(handover, "_keep", keep), self.assertRaises(KeyboardInterrupt):
            self.go()
        self.assertFalse(self.serves())
        self.assertEqual(handnote.record(handover._home(self.ctx))["state"], "handed")

    def test_a_standby_that_did_not_wait_for_the_word_keeps_it_stopped(self):
        """Somebody typed a plain takeover there while this one was stopping: the last copy finds the door closed."""
        real = handover._stop_all

        def stop(p, ctx):
            real(p, ctx)
            self.p.took_over = True
        with mock.patch.object(handover, "_stop_all", stop), self.assertRaisesRegex(sb.StandbyError, "took over before everything was copied"):
            self.go()
        self.assertFalse(self.serves())
        self.assertNotIn(["boot"], self.p.calls)
        self.assertEqual(fencing.check(self.p, self.ctx)["cause"], "took-over")
        self.assertIsNone(handnote.record(handover._home(self.ctx)))

    def test_with_a_lease_the_heartbeats_of_the_move_renew_it(self):
        """A job took longer than the lease; then something failed. The server that serves again is not stopped by its own lease."""
        sb.conf_path(self.ctx).write_text(json.dumps(json.loads(sb.conf_path(self.ctx).read_text()) | {"lease_seconds": 300}))
        clock, real = [1000.0], handover._stop_all

        def stop(p, ctx):
            clock[0] += 1000                            # that long, and what the thread beside it sends every minute
            self.assertTrue(sb.beat(p, ctx)["heartbeat"])
            real(p, ctx)
        with mock.patch.multiple(fencing, _boottime=lambda: clock[0], stamp=lambda: (fencing._boot_id(), clock[0]), _boot_id=lambda: "this"), \
                mock.patch.object(handover, "_stop_all", stop):
            self.p.state = "in production"
            self.goes_back("main: it did not stop cleanly")
            self.assertIsNone(fencing.check(self.p, self.ctx))

    def test_ctrl_c_brings_it_back_too(self):
        with mock.patch.object(handover, "_stop_all", mock.Mock(side_effect=KeyboardInterrupt)), self.assertRaises(KeyboardInterrupt):
            self.go()
        self.assertTrue(self.serves())

    def test_after_the_word_nothing_starts_it_again(self):
        """The standby may have it: a heartbeat whose answer got lost is no reason to serve."""
        self.on_sleep = lambda: None
        self.hurry(100)
        real = sb.beat

        def beat(p, ctx, *a, **kw):
            self.p.away = handnote.word(handover._home(ctx)) is not None
            return real(p, ctx, *a, **kw)
        with mock.patch.object(sb, "beat", beat):
            r = self.go()
        self.assertEqual((r["told"], r["taken"]), (False, False))
        self.assertIn("whether it got the word is not known", r["note"])
        self.assertFalse(any(c["up"] for c in self.p.cs.values()))
        self.assertEqual(fencing.check(self.p, self.ctx)["state"], "confirmed")
        self.p.away = False
        n = len(self.p.calls)
        r = sb.ship(self.p, self.ctx, force=True)                    # the timer: only the word, nothing is copied over what is being used
        self.assertEqual((r["shipped"], r["heartbeat"]), ([], True))
        self.assertEqual(len([c for c in self.p.calls[n:] if c[0] == "rsync"]), 1)
        self.assertIsNotNone(handnote.given(self.heartbeat()))


class GoingBack(Pair):
    def setUp(self):
        super().setUp()
        self.on_sleep = lambda: None
        self.hurry(1000)
        self.assertFalse(self.go()["taken"])
        self.assertIsNotNone(handnote.given(self.heartbeat()))
        self.p.calls.clear()

    def undo(self, **kw):
        return handover.undo(self.p, self.ctx, "TAKE-BACK", **kw)

    def test_the_word_is_taken_back_twice_before_anything_starts(self):
        r = self.undo()
        beats = [i for i, c in enumerate(self.p.calls) if c[0] == "rsync" and c[-1].endswith("heartbeat/")]
        self.assertEqual(len([i for i in beats if i < self.p.calls.index(["boot"])]), 2)
        self.assertIsNone(handnote.given(self.heartbeat()))
        self.assertTrue(self.serves(), r)
        self.assertEqual(r["note"], "this server serves again")
        self.assertFalse((self.there / "handed/volumes").exists())
        self.assertIsNone(handnote.record(handover._home(self.ctx)))

    def test_a_standby_that_took_over_keeps_it_stopped(self):
        self.p.took_over = True
        with self.assertRaisesRegex(sb.StandbyError, "it serves now"):
            self.undo()
        self.assertFalse(any(c["up"] for c in self.p.cs.values()))
        self.assertNotIn(["boot"], self.p.calls)

    def test_one_that_takes_over_between_the_two_keeps_it_stopped(self):
        real, n = sb.beat, []

        def beat(*a, **kw):
            n.append(1)
            self.p.took_over = len(n) == 2
            return real(*a, **kw)
        with mock.patch.object(sb, "beat", beat), self.assertRaisesRegex(sb.StandbyError, "it serves now"):
            self.undo()
        self.assertFalse(any(c["up"] for c in self.p.cs.values()))

    def test_one_that_does_not_answer_may_take_over_with_what_it_has(self):
        self.p.away = True
        with self.assertRaisesRegex(sb.StandbyError, "may take over with what it was told.*--standby-is-gone"):
            self.undo()
        self.assertFalse(any(c["up"] for c in self.p.cs.values()))
        with self.assertRaisesRegex(fencing.FenceError, "hand-over --undo"):
            fencing.unfence(self.p, self.ctx, "UNFENCE")
        sb.conf_path(self.ctx).write_text(json.dumps(json.loads(sb.conf_path(self.ctx).read_text()) | {"lease_seconds": 300}))
        self.assertIn("serves again", self.undo(gone=True)["note"])
        self.assertTrue(self.serves())
        self.assertIsNone(fencing.check(self.p, self.ctx), "no lease that nobody renews stops it a minute later")

    def test_a_record_that_cannot_be_read_may_have_said_the_word(self):
        (handover._home(self.ctx) / handnote.RECORD).write_text("{half")
        self.p.away = True
        with self.assertRaisesRegex(sb.StandbyError, "may take over with what it was told"):
            self.undo()
        self.p.away = False
        self.assertIn("serves again", self.undo()["note"])

    def test_the_word_can_be_given_again_without_another_copy(self):
        self.p.away = True
        with contextlib.suppress(sb.StandbyError):
            self.undo()
        self.p.away = False
        sb.beat(self.p, self.ctx)
        self.assertIsNone(handnote.given(self.heartbeat()), "taken back: it says so no more")
        self.p.calls.clear()
        self.now, self.on_sleep = time.monotonic, lambda: setattr(self.p, "took_over", True)
        self.assertTrue(self.go()["taken"])
        self.assertIsNotNone(handnote.given(self.heartbeat()))
        self.assertEqual({c[-1].split("/")[-2] for c in self.p.calls if c[0] == "rsync"}, {"heartbeat"})

    def test_a_word_that_outlived_its_move_is_not_given_for_what_was_written_since(self):
        said = handnote.record(handover._home(self.ctx))
        self.undo()
        (handover._home(self.ctx) / handnote.RECORD).write_text(json.dumps({**said, "state": "back"}))     # the power went before it was deleted
        fencing.enforce(self.p, self.ctx, "not renewed for 700 s (lease 600 s)")                             # and a week later its lease ran out
        with self.assertRaisesRegex(sb.StandbyError, "this server is fenced .*lease 600 s"):
            self.go()
        self.assertIsNone(handnote.word(handover._home(self.ctx)))
        self.assertIsNone(handnote.given(self.heartbeat()))

    def test_what_the_doctor_says_of_it(self):
        self.assertIn("handed over to its standby, which has not taken over yet", sb.ship_findings({}, fencing.fenced(self.ctx))[0]["title"])
        self.assertIn("being handed over", sb.ship_findings({}, {"cause": "hand-over", "state": "requested", "at": "x"})[0]["title"])
        fencing.taken_over(self.p, self.ctx)
        self.assertIn("is fenced", sb.ship_findings({"heartbeat": {"took_over": True, "ts": "x"}}, fencing.fenced(self.ctx))[0]["title"])

    def test_wrong_word_and_nothing_to_take_back(self):
        with self.assertRaisesRegex(sb.StandbyError, "Type TAKE-BACK"):
            handover.undo(self.p, self.ctx, "yes")
        self.undo()
        with self.assertRaisesRegex(sb.StandbyError, "nothing was handed over"):
            self.undo()


class CutOff(Pair):
    """The run that hands over is gone in the middle: a power cut, a kill."""

    def begun(self, born=None) -> None:
        handover._keep(self.p, self.ctx, {"id": "0" * 16, "state": "stopping", "at": "x"})
        fencing.hold(self.p, self.ctx, handover.WHY)
        if born:
            rec = fencing.fenced(self.ctx)
            rec["stopping"]["born"] = born
            fencing._write(self.p, self.ctx, "fenced.json", rec)

    def test_while_it_lives_nothing_starts_and_nothing_is_killed(self):
        self.begun()
        self.assertEqual(fencing.check(self.p, self.ctx)["cause"], "hand-over")
        self.assertEqual(self.stops(), [])

    def test_gone_before_the_word_this_server_goes_on(self):
        self.begun(born="1")
        self.assertIsNone(fencing.check(self.p, self.ctx))
        self.assertFalse(fencing.fenced_path(self.ctx).exists())
        self.assertIsNone(handnote.record(handover._home(self.ctx)))
        self.assertEqual(self.ctx.events[-1][0], "standby.hand_over_failed")

    def test_after_a_restart_the_same_number_is_another_process(self):
        self.begun()
        with mock.patch.object(fencing, "_boot_id", lambda: "another boot"):
            self.assertIsNone(fencing.check(self.p, self.ctx))

    def test_gone_after_the_word_it_stays_stopped(self):
        self.begun(born="1")
        for rec in ({"id": "0" * 16, "state": "handed", "word": WORD}, None):
            f = handover._home(self.ctx) / handnote.RECORD
            f.write_text(json.dumps(rec) if rec else "{half")
            self.assertEqual(fencing.check(self.p, self.ctx)["state"], "confirmed", rec)
            self.assertFalse(any(c["up"] for c in self.p.cs.values()))


class TheWord(unittest.TestCase):
    def test_one_that_is_not_whole_is_none(self):
        self.assertEqual(handnote.given({"handed_over": WORD}), WORD)
        for bad in ({"id": "x"}, {"databases": None}, {"volumes": ["a"]}, {"databases": {"main": {"until": "soon"}}}, {"databases": {"../main": {"until": "0/1"}}},
                    {"volumes": {"../../etc": {}}}, {"volumes": {"a": None}}):
            self.assertIsNone(handnote.given({"handed_over": {**WORD, **bad}}), bad)
        self.assertIsNone(handnote.given(None))
        self.assertIsNone(handnote.given({"handed_over": "yes"}))

    def test_how_far_is_far_enough(self):
        want = WORD["databases"]["main"]
        self.assertEqual(handnote.position("1/2A000000"), (1 << 32) + 0x2A000000)
        self.assertIsNone(handnote.short_of(want, {"lsn": "0/9000000", "system": "77"}))
        self.assertIsNone(handnote.short_of(want, {"lsn": "1/0", "system": "77"}))
        self.assertIn("stands at 0/8FFFFFF", handnote.short_of(want, {"lsn": "0/8FFFFFF", "system": "77"}))
        self.assertIn("another database", handnote.short_of(want, {"lsn": "0/9000000", "system": "78"}))
        self.assertIn("does not say", handnote.short_of(want, {"lsn": None}))

    def test_waiting_for_it(self):
        beats, t = iter([None, {"epoch": 1}, {"handed_over": WORD}]), itertools.count()
        self.assertEqual(handnote.wait(lambda: next(beats), 10, now=lambda: next(t), sleep=lambda s: None), WORD)
        t = itertools.count()
        self.assertIsNone(handnote.wait(lambda: {}, 3, now=lambda: next(t), sleep=lambda s: None))


class New(ts.FakeSvc):
    """The recovering engine, with where it stands."""
    at = "0/9000000"

    def _exec(self, p, eng, sql, timeout=None):
        got = super()._exec(p, eng, sql, timeout)
        return got if "pg_promote" in sql else f"{got}\t{self.at}\t77\t1"


class Moves(ts.FakeP):
    """With volumes that are there once they are made."""

    def __init__(self, t: Path) -> None:
        super().__init__()
        self.t = t

    def run(self, argv, check=True, timeout=None):
        if argv[:3] == ["docker", "volume", "create"]:
            (self.t / "made" / argv[-1]).mkdir(parents=True)
            self.volumes[argv[-1]] = str(self.t / "made" / argv[-1])
        return super().run(argv, check, timeout)


class TheNewServer(unittest.TestCase):
    """test_standby's fixture, whose primary was heard from this moment."""

    def setUp(self):
        ts.ResumablePromote.setUp(self)
        shutil.rmtree(self.inc / "state/services/shop")
        (self.inc / "state/services/orders").mkdir()
        (self.inc / "state/services/orders/service.json").write_text(json.dumps({"name": "orders", "kind": "mariadb", "last_backup": {"ts": "2026-12-30T02:00:00Z"}}))
        vol = self.inc / "handed/volumes/paas-svc-orders-data"
        vol.mkdir(parents=True)
        (vol / "ibdata1").write_text("all of it")
        ts.heard(self.inc, 5)
        self.p, self.word = Moves(self.t), {**WORD, "volumes": {"paas-svc-orders-data": {"paas.service-name": "orders", "paas.stateful": "mariadb"}}}
        self.p.vol_name = Old.vol_name
        self.svc = New(self.p, ["main"])
        w = mock.patch.object(care, "strays", lambda r, wal: None)
        w.start()
        self.addCleanup(w.stop)

    def say(self, word) -> None:
        f = self.inc / "heartbeat/heartbeat.json"
        hb = json.loads(f.read_text())
        hb.pop("handed_over", None)
        f.write_text(json.dumps({**hb, **({"handed_over": word} if word else {})}))

    def plan(self, **kw):
        return sb.plan_promote(self.svc, self.p, self.ctx, self.inc, probe=False, etc=self.t / "etc", **kw)

    def go(self, **kw):
        return sb.promote(self.svc, self.p, self.ctx, "PROMOTE", incoming=self.inc, etc=self.t / "etc", start=False, probe=False, authorized=self.ak, **kw)

    def test_FIX_with_the_word_nobody_waits_for_silence_and_nothing_is_forced(self):
        self.assertIn("was heard from", self.plan()["blockers"][0])
        self.say(self.word)
        plan = self.plan()
        self.assertEqual((plan["blockers"], plan["overridden"], plan["fencing"], plan["required_silence"]), ([], [], "handed-over", 0))
        self.assertIn("nothing runs there any more", plan["fencing_means"])
        self.assertIn("restore volume paas-svc-orders-data", plan["steps"])

    def test_FIX_the_database_nothing_follows_comes_with_its_files_and_not_from_last_night(self):
        self.say(self.word)
        self.assertEqual(self.plan()["not_covered"], [])
        r = self.go()
        self.assertIn("handed:paas-svc-orders-data", r["done"])
        made = next(c for c in self.p.calls if c[:3] == ["docker", "volume", "create"] and c[-1] == "paas-svc-orders-data")
        self.assertIn("paas.stateful=mariadb", made)
        self.assertFalse([x for x in r["next"] if "service restore" in x])
        self.assertEqual({x["said"] for x in r["stores"]}, {standbystores.ALL})
        self.assertEqual(r["fencing"], "handed-over")
        self.assertIn("the old server stays stopped by itself", " ".join(r["next"]))

    def test_after_a_crash_what_came_for_an_earlier_move_is_not_used(self):
        """It got older since that move was taken back: last night's backup is the newer one, or the one that is whole."""
        ts.heard(self.inc, 900)
        r = self.go()
        self.assertFalse([x for x in r["done"] if x.startswith("handed:")])
        self.assertTrue([x for x in r["next"] if "service restore orders" in x])
        self.assertIn("orders: a MariaDB service is restored from its nightly backup", r["not_covered"])

    def test_what_the_word_speaks_of_and_is_not_here_stops_it(self):
        self.say({**self.word, "databases": {**WORD["databases"], "more": {"until": "0/1"}}, "volumes": {**self.word["volumes"], "gone": {}}})
        self.assertEqual([b.split(":")[0] for b in self.plan()["blockers"]], ["more", "gone"])

    def test_FIX_an_engine_that_has_not_all_of_it_is_not_promoted(self):
        self.say(self.word)
        self.svc.at = "0/8000000"
        with mock.patch.object(sb, "ENGINE_REPLAYS", 0), self.assertRaisesRegex(sb.StandbyError, "stands at 0/8000000, and the old server wrote until 0/9000000. Nothing of it was promoted"):
            self.go()
        self.assertTrue(self.svc.recovering["main"])
        self.svc.at = "0/9000000"
        self.assertFalse(self.go()["resumed"] is False)

    def test_an_engine_that_is_still_reading_the_last_of_the_log_gets_the_time(self):
        self.say(self.word)
        self.svc.at, looks = "0/8000000", []

        def later(_s):
            looks.append(self.svc.at)
            self.svc.at = "0/8800000" if len(looks) < 3 else "0/9000028"
        with mock.patch.object(sb, "time", types.SimpleNamespace(time=time.time, sleep=later, strftime=time.strftime, gmtime=time.gmtime, monotonic=time.monotonic)):
            self.assertIn("db:main", self.go()["done"])
        self.assertEqual(looks, ["0/8000000", "0/8800000", "0/8800000"])

    def test_a_fence_command_is_not_run_against_a_server_that_stopped_itself(self):
        self.say(self.word)
        (self.t / "etc").mkdir(exist_ok=True)
        (self.t / "etc/standby-fence.json").write_text(json.dumps({"command": ["/bin/false"], "check": None}))
        with mock.patch.object(fencing, "fence_other", mock.Mock(side_effect=AssertionError("asked"))):
            self.assertEqual(self.go()["fencing"], "handed-over")

    def test_a_word_taken_back_while_it_looked_moves_nothing(self):
        self.say(self.word)
        real, before = sb.revoke_primary, self.ak.read_text()

        def revoke(p, authorized):
            self.say(None)                       # the old server's heartbeat arrived in the last moment before the door closed
            return real(p, authorized)
        with mock.patch.object(sb, "revoke_primary", revoke), self.assertRaisesRegex(sb.StandbyError, "took its word back.*goes on following"):
            self.go()
        self.assertEqual(self.ak.read_text(), before, "the old server can write here again")
        self.assertTrue(sb.waiting(self.inc))
        self.assertTrue(self.svc.recovering["main"])
        self.assertIn(["systemctl", "enable", "--now", care.TIMER], self.p.calls)

    def test_the_tunnel_is_opened_by_itself_only_when_the_old_server_closed_its_end(self):
        log, doors = [], list(succession.DOORS.values())
        p = types.SimpleNamespace(run=lambda a, **kw: subprocess.CompletedProcess(a, 0, "", ""))
        self.assertEqual(succession.open_tunnel(p, doors, log), doors[1:])
        self.assertIn("the tunnel is open here", log[0])
        p.run = lambda a, **kw: subprocess.CompletedProcess(a, 3 if "is-active" in a else 0, "", "")
        self.assertEqual(succession.open_tunnel(p, doors, log), doors)
        p.run = mock.Mock(side_effect=AssertionError("a tunnel that neither server had"))
        self.assertEqual(succession.open_tunnel(p, doors[1:], []), doors[1:])

    def test_waiting_for_the_word_says_first_what_would_stop_it(self):
        with self.assertRaisesRegex(sb.StandbyError, "type PROMOTE"):
            sb.wait_for_word(self.svc, self.p, self.ctx, "", self.inc)
        self.assertEqual(sb.wait_for_word(self.svc, self.p, self.ctx, "PROMOTE", self.inc, wait=lambda read, limit: WORD), WORD)
        with self.assertRaisesRegex(sb.StandbyError, "did not hand over within 120 minutes"):
            sb.wait_for_word(self.svc, self.p, self.ctx, "PROMOTE", self.inc, wait=lambda read, limit: None)
        self.p.containers.clear()
        with self.assertRaisesRegex(sb.StandbyError, "main: no recovering engine"):
            sb.wait_for_word(self.svc, self.p, self.ctx, "PROMOTE", self.inc)

    def test_the_waiting_server_says_that_the_other_one_waits(self):
        self.say(self.word)
        ts.heard(self.inc, 4000)
        self.say(self.word)
        titles = [f["title"] for f in care.findings(sb.standby_status(self.svc, self.p, self.ctx, self.inc))]
        self.assertIn("The other server has handed over to this one, and waits", titles)
        self.assertNotIn("The primary is silent", titles)


class EveryOrder(unittest.TestCase):
    """The old server takes its word back while the new one takes over: every order of the steps of both. The old one asks twice, each time
    through the door (the key) and then with a file that lands later; the new one reads, closes the door, reads again. Both decisions
    are the program's own: handover.undo and _Promotion.takeover."""

    def one(self, order) -> tuple[bool, bool]:
        """(the old server serves again, the new one goes on)."""
        turn, world = {"old": threading.Semaphore(0), "new": threading.Semaphore(0)}, {"open": True, "word": True}
        done, out = {"old": threading.Semaphore(0), "new": threading.Semaphore(0)}, {}

        def step(who):
            done[who].release()
            turn[who].acquire()

        def beat(*_a, **_kw):
            step("old")
            if not world["open"]:
                return {"heartbeat": False, "took_over": True}
            step("old")
            world["word"] = False                       # no heartbeat of an undo carries it
            return {"heartbeat": True}

        def old():
            turn["old"].acquire()
            with mock.patch.object(handover, "_keep", lambda *a: None), contextlib.suppress(sb.StandbyError):
                handover.undo(types.SimpleNamespace(), types.SimpleNamespace(state="/x", event=lambda *a, **kw: None), "TAKE-BACK")
                out["serves"] = True
            done["old"].release()
            out["old over"] = True

        def new():
            turn["new"].acquire()
            if not world["word"]:
                done["new"].release()
                out["new over"] = True
                return
            step("new")
            j = {"handed_over": {"id": WORD["id"]}, "started": "x", "generation": 1}
            one = sb._Promotion.__new__(sb._Promotion)
            one.__dict__.update(p=types.SimpleNamespace(run=lambda *a, **kw: None, write_atomic=lambda f, *a, **kw: world.update(open=True) if f.name == "keys" else None), ctx=None, incoming=Path("/nowhere/in"),
                                j=j, done=[], who="x")
            one.step = lambda sid, fn, say=None: (fn(), one.done.append(sid))
            with contextlib.suppress(sb.StandbyError):
                one.takeover(Path("/nowhere/keys"))
                out["goes on"] = True
            done["new"].release()
            out["new over"] = True

        def revoke(*_a):
            world["open"] = False
            step("new")
        with mock.patch.object(sb, "beat", beat), mock.patch.object(sb, "revoke_primary", revoke), mock.patch.object(sb, "nothing_moved", lambda *a: world.update(open=True)), \
                mock.patch.object(sb, "heartbeat", lambda *a: {"handed_over": WORD} if world["word"] else {}), mock.patch.object(handover, "_starts", lambda *a: ""), \
                mock.patch.object(handnote, "record", lambda *a: {"state": "handed", "id": WORD["id"]}):
            threads = {"old": threading.Thread(target=old, daemon=True), "new": threading.Thread(target=new, daemon=True)}
            for t in threads.values():
                t.start()
            for who in [*order, *["old", "new"] * 6]:
                if not out.get(f"{who} over"):
                    turn[who].release()
                    done[who].acquire(timeout=10)
                    if not threads[who].is_alive() or out.get(f"{who} over"):
                        threads[who].join(10)
            for t in threads.values():
                t.join(10)
                self.assertFalse(t.is_alive(), order)
        return bool(out.get("serves")), bool(out.get("goes on"))

    def test_never_do_both_serve_and_each_can(self):
        seen = {}
        for order in sorted(set(itertools.permutations(["old"] * 5 + ["new"] * 3))):
            seen.setdefault(self.one(order), order)
        self.assertNotIn((True, True), seen, seen.get((True, True)))
        self.assertIn((True, False), seen)
        self.assertIn((False, True), seen)


class TheCommands(Pair):
    def cmd(self, **kw):
        args = types.SimpleNamespace(**{"action": "hand-over", "undo": False, "plan": False, "confirm": None, "force": False, "standby_is_gone": False, **kw})
        said = []
        for n in ("locked", "boot", "run", "all_active", "stored_spec", "routes_from_state", "log"):
            w = mock.patch.object(pctl, n, getattr(self.p, n))
            w.start()
            self.addCleanup(w.stop)
        with mock.patch.object(cmd_platform, "pctl", pctl), mock.patch.object(care, "tell_bridge", lambda *a: None):
            rc = cmd_platform.cmd_standby(self.ctx, args, lambda r, text: said.append(text), "admin", "me")
        return rc, said[0]

    def test_the_plan_changes_nothing_and_names_what_only_a_move_brings(self):
        rc, said = self.cmd(plan=True)
        self.assertEqual(rc, 0)
        self.assertIn("paas-svc-orders-data  (of orders)", said)
        self.assertIn("paas.shop.production.cache  (of shop/production)", said)
        self.assertNotIn("BLOCKED", said)
        self.assertTrue(self.serves())
        self.assertFalse([c for c in self.p.calls if c[0] == "rsync"])

    def test_the_whole_way_and_its_exit_code(self):
        self.assertEqual(self.cmd(confirm="HAND-OVER")[0], 0)
        self.p.took_over, self.on_sleep = False, lambda: None
        self.hurry(1000)
        rc, said = self.cmd(confirm="HAND-OVER")
        self.assertEqual(rc, 1, "nobody took over yet, and nobody is served")
        self.assertIn("--undo --confirm TAKE-BACK", said)
        self.assertEqual(self.cmd(undo=True, confirm="TAKE-BACK"), (0, "this server serves again"))


if __name__ == "__main__":
    unittest.main()
