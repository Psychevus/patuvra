"""A database whose files are damaged, while apps use it: another state in its place, and what was there kept beside it
(pctl/formerdata.py, `pctl service restore NAME --replace|--to|--kept`), and what the watchdog does with a restore that was cut off
(svcrevive.restores).

Found by damaging one on an installed server and doing what the guide says: every way it named was refused, the last one
because the way before it had been. Here a volume is a folder, so what each run leaves can be looked at; the engine is a
stand-in. The same runs against PostgreSQL are in tests/realistic/service_restore_e2e.py."""
import contextlib
import json
import os
import shutil
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "pctl"), str(Path(__file__).resolve().parent)]
import formerdata  # noqa: E402
import pctl  # noqa: E402
import pitr  # noqa: E402
import services  # noqa: E402
import supabase  # noqa: E402
import svcrestore  # noqa: E402
import svcrevive  # noqa: E402
from test_service_restore import VOL, Base, done  # noqa: E402

DAY = "2026-12-21T03:15:00Z"
SURE = {"replace": True, "confirm": "main"}


class Folders(Base):
    """Base, with volumes that are folders. `die_at`: the call of Docker (or the move of a file) at which the process ends."""

    def setUp(self):
        super().setUp()
        self.home, self.labels, self.free = self.t / "volumes", {}, 100 << 30
        self.running, self.die_at, self.calls, self.owners = {"paas-svc-main"}, None, 0, {}
        real_rename = os.rename
        for obj, name, new in ((os, "rename", lambda a, b: (self.tick(), real_rename(a, b))[1]),
                               (os, "chown", lambda f, u, g, **k: self.owners.__setitem__(str(f), (u, g))),
                               (shutil, "disk_usage", lambda m: mock.Mock(free=self.free)), (services, "init_data", self.init)):
            m = mock.patch.object(obj, name, new)
            m.start()
            self.addCleanup(m.stop)
        self.put(VOL, PG_VERSION="17", rows="damaged")
        self.backups({"ts": DAY})

    def tick(self):
        self.calls += 1
        if self.die_at == self.calls:
            raise SystemExit("killed")

    def put(self, volume, *labels, **files):
        d = self.home / volume
        d.mkdir(parents=True, exist_ok=True)
        self.labels.setdefault(volume, dict(x.split("=", 1) for x in labels))
        for n, text in files.items():
            (d / n).write_text(text)

    def held(self, volume=VOL):
        """What a volume holds, or None."""
        d = self.home / volume
        return {f.name: f.read_text() for f in d.iterdir()} if d.is_dir() else None

    def there(self):
        return sorted(d.name for d in self.home.iterdir())

    def init(self, p, svc, admin, acl=None):
        self.put(svc["volume"], PG_VERSION="17", rows="half of the backup")

    def load_pg(self, *a, **kw):
        out = super().load_pg(*a, **kw)
        self.put(VOL, rows="the backup's")
        return out

    def start(self, p, ctx, name, wait=90):
        self.tick()
        self.running.add("paas-svc-main")
        return super().start(p, ctx, name, wait)

    def run_(self, cmd, **kw):
        self.tick()
        self.ran.append(cmd)
        gone = done(rc=1, err="Error response from daemon: get x: no such volume")
        if cmd[:3] == ["docker", "volume", "inspect"]:
            d = self.home / cmd[-1]
            return gone if not d.is_dir() else done(str(d)) if "-f" in cmd else \
                done(json.dumps([{"Mountpoint": str(d), "Labels": {"paas.service-name": "main", **self.labels.get(cmd[-1], {})}}]))
        if cmd[:3] == ["docker", "volume", "create"]:
            self.put(cmd[-1], *[cmd[i + 1] for i, x in enumerate(cmd) if x == "--label"])
        elif cmd[:3] == ["docker", "volume", "rm"]:
            for v in cmd[3:]:
                if not v.startswith("-"):
                    shutil.rmtree(self.home / v)
        elif cmd[:3] == ["docker", "volume", "ls"]:
            want = [x.removeprefix("label=") for x in cmd if x.startswith("label=")]
            of = [(v, L) for v, L in self.labels.items() if (self.home / v).is_dir() and all(
                (w.split("=", 1)[0] in L and L[w.split("=", 1)[0]] == w.split("=", 1)[1]) if "=" in w else w in L for w in want)]
            return done("\n".join(f"{v}\t{L[formerdata.BEFORE]}\t{L[formerdata.OF]}" for v, L in of))
        elif cmd[:2] == ["docker", "stop"] or cmd[:3] == ["docker", "rm", "-f"]:
            self.running -= set(cmd[2:])
        elif cmd[:2] == ["docker", "inspect"]:
            return done("true") if cmd[-1] in self.running else done(rc=1)
        return done()

    def restore(self, name="main", **kw):
        at = {"n": 0}

        def moment(*a):                                 # each restore of this test a second later than the one before
            at["n"] += 1
            return f"2026-12-22T10:{len(self.events) % 60:02d}:{at['n'] % 60:02d}Z"
        with mock.patch.object(pctl, "iso", moment):
            return super().restore(name, **kw)


class Damaged(Folders):
    def test_what_it_would_do_is_said_first_and_nothing_is_touched(self):
        for kw, said in (({}, "its volume paas-svc-main-data exists, and a restore never writes over data by itself"), ({"replace": True}, "what it would do"),
                         ({"replace": True, "confirm": "mian"}, "what it would do")):
            with self.subTest(kw), self.assertRaises(services.ServiceError) as e:
                self.restore(**kw)
            self.assertIn(said, str(e.exception))
            self.assertIn(f"to its backup of {DAY}, without what was written after 2026-12-21T03:14:00Z:\n    "
                          "pctl service restore main --replace --confirm main\n", str(e.exception))
            self.assertIn("What main holds now is kept in a volume of its own, and --kept puts it back. shop/production cannot reach it meanwhile.",
                          str(e.exception))
        self.assertEqual((self.held(), self.running, svcrestore.unfinished(self.ctx, "main")), ({"PG_VERSION": "17", "rows": "damaged"}, {"paas-svc-main"}, None))

    def test_its_backup_takes_its_place_and_it_is_kept_under_another_name(self):
        res = self.restore(**SURE)
        kept, = res["kept"]
        self.assertRegex(kept, r"^paas-svc-main-data-before-[0-9]{8}t[0-9]{6}z$")
        self.assertEqual((self.held()["rows"], self.held(kept)), ("the backup's", {"PG_VERSION": "17", "rows": "damaged"}))
        self.assertEqual(self.labels[kept][formerdata.OF], VOL)
        self.assertEqual(self.owners[str(self.home / kept)], (os.stat(self.home / kept).st_uid, os.stat(self.home / kept).st_gid))
        calls = [" ".join(c) for c in self.ran]
        stop, make = calls.index("docker stop -t 120 paas-svc-main"), next(i for i, c in enumerate(calls) if c.startswith("docker volume create") and kept in c)
        self.assertLess(stop, make, "its files moved under a running engine")
        self.assertIn(f"to put it back: pctl service restore main --kept. Once nobody needs it: docker volume rm {kept}", res["next"])
        self.assertEqual((self.started[0], svcrestore.unfinished(self.ctx, "main")), ("main", None))
        f, = formerdata.findings(pctl, self.svc)
        self.assertEqual((f["severity"], f["observations"]), ("low", [kept]))
        self.assertTrue(f["action"].startswith(f"docker volume rm {kept}   "))

    def test_a_restore_that_fails_leaves_what_was_there_and_starts_it(self):
        for checks, why in (([{"database": "shop", "ok": False, "different_tables": ["public.orders"]}], "different tables: public.orders"),
                            (services.ServiceError("restic: no answer"), "restic: no answer")):
            with self.subTest(why):
                self.checks, self.started = checks, None
                with self.assertRaisesRegex(services.ServiceError, why + r".*\. What main held before is back in its place$"):
                    self.restore(**SURE)
                self.assertEqual((self.held(), self.there()), ({"PG_VERSION": "17", "rows": "damaged"}, [VOL]))
                self.assertEqual((self.started[0], svcrestore.unfinished(self.ctx, "main")), ("main", None))

    def test_killed_at_any_moment_nothing_is_lost_and_both_ways_lead_on(self):
        """At every call of Docker and every move of a file, in turn. The same command ends it; --kept goes back."""
        whole, moments, k = {"PG_VERSION": "17", "rows": "damaged"}, 0, 0
        while True:
            k += 1
            for way in (SURE, {"kept": True, "confirm": "main"}):
                shutil.rmtree(self.home)
                self.put(VOL, **whole)
                self.running = {"paas-svc-main"}
                self.calls, self.die_at = 0, k
                try:
                    with mock.patch.object(svcrestore, "_undo", side_effect=SystemExit("killed")):      # nothing cleans up
                        self.restore(**SURE)
                    ended = True
                except SystemExit:
                    ended = False
                self.die_at = None
                if ended:
                    self.assertGreater(moments, 20)
                    return
                note, both = svcrestore.unfinished(self.ctx, "main"), [self.held(v) or {} for v in self.there()]
                with self.subTest(at=k, way=way, after=(self.ran or [[]])[-1][:4]):
                    self.assertEqual(sum(d.get("rows") == "damaged" for d in both), 1, "the damaged data is not there, or twice")
                    if way is not SURE and (note is None or note.get("whole")):
                        if note:
                            with self.assertRaisesRegex(services.ServiceError, "has to come to its end first"):
                                self.restore(**way)
                            self.restore()
                        else:
                            with self.assertRaisesRegex(services.ServiceError, "nothing from before a restore is kept"):
                                self.restore(**way)
                        self.assertEqual(sum((self.held(v) or {}).get("rows") == "damaged" for v in self.there()), 1)
                        continue
                    res = self.restore(**way)
                    self.assertTrue(res["ok"])
                    self.assertIsNone(svcrestore.unfinished(self.ctx, "main"))
                    if way is SURE:
                        self.assertEqual((self.held()["rows"], len(self.there())), ("the backup's", 2))
                        self.assertEqual(self.held(next(v for v in self.there() if v != VOL)), whole)
                    else:
                        self.assertEqual((self.held(), self.there()), (whole, [VOL]))
            moments += 1

    def cut_off_at(self, k: int, what) -> bool:
        """`what`, from the beginning, gone at the k-th call of Docker or move of a file; nothing cleans up. False: it came to its end before."""
        self.calls, self.die_at = 0, k
        try:
            with mock.patch.object(svcrestore, "_undo", side_effect=SystemExit("killed")) if what == self.replace else contextlib.nullcontext():
                what()
            return False
        except SystemExit:
            return True
        finally:
            self.die_at = None

    def as_before(self, whole: dict) -> None:
        shutil.rmtree(self.home)
        self.put(VOL, **whole)
        self.running = {"paas-svc-main"}
        svcrestore.note_path(self.ctx, "main").unlink(missing_ok=True)

    def replace(self):
        self.restore(**SURE)

    def watchdog(self) -> list[str]:
        self.started = None
        return svcrevive.restores(pctl, self.ctx)

    def test_killed_at_any_moment_the_watchdog_ends_it(self):
        """Up to 0.26's own tests a connection that broke, or a power cut, in the middle of it left the service down until somebody came back."""
        whole, seen, k = {"PG_VERSION": "17", "rows": "damaged"}, set(), 0
        while True:
            k += 1
            self.as_before(whole)
            if not self.cut_off_at(k, self.replace):
                break
            note = svcrestore.unfinished(self.ctx, "main")
            self.events.clear()
            with self.subTest(at=k, after=(self.ran or [[]])[-1][:4]):
                said = self.watchdog()
                self.assertIsNone(svcrestore.unfinished(self.ctx, "main"))
                if note is None:                                    # nothing had moved yet
                    self.assertEqual((said, self.started, self.held()), ([], None, whole))
                    continue
                self.assertEqual(self.started[0], "main")
                kept = [self.held(v) for v in self.there() if v != VOL]
                if note.get("whole"):
                    self.assertRegex(said[0], "^service main: its restore of .* was cut off once its data was back: the rest is done")
                    self.assertEqual((self.held()["rows"], kept, self.events[-1][0]), ("the backup's", [whole], "service.restored"))
                else:
                    self.assertRegex(said[0], "^service main: its restore of .* was cut off: it holds what it held before$")
                    self.assertEqual((self.held(), kept), (whole, []))
                    self.assertEqual(self.events[-1], ("service.restore_undone", {
                        "service": "main", "backup": DAY, "by": "cli", "detail": f"it was to bring back its backup of {DAY}"}))
                seen.add(bool(note.get("whole")))
                self.assertEqual(self.watchdog(), [])
        self.assertEqual(seen, {True, False})

    def test_the_way_back_can_be_cut_off_too(self):
        """Half of what was aside is back in its place then: up to 0.26's own tests the next try removed it as the half of a restore."""
        whole, half = {"PG_VERSION": "17", "rows": "damaged"}, 0
        for k in range(1, 40):
            self.as_before(whole)
            if self.cut_off_at(k, self.replace) and (svcrestore.unfinished(self.ctx, "main") or {}).get("set_aside"):
                break
        for back in (self.watchdog, lambda: self.restore(kept=True, confirm="main")):
            for on in (self.watchdog, self.replace, lambda: self.restore(kept=True, confirm="main")):
                for j in range(1, 60):
                    self.as_before(whole)
                    self.cut_off_at(k, self.replace)
                    if not self.cut_off_at(j, back):
                        break
                    note = svcrestore.unfinished(self.ctx, "main")
                    if note is None:
                        continue
                    half += [len(self.held(v) or {}) for v in self.there()] == [1, 1]
                    with self.subTest(at=j, after=(self.ran or [[]])[-1][:4]):
                        on()
                        self.assertEqual([d for d in map(self.held, self.there()) if d["rows"] == "damaged"], [whole])
        self.assertGreater(half, 0, "it was never cut off between two files")

    def test_it_is_tried_three_times_an_hour_and_not_where_a_person_has_to_say(self):
        self.as_before({"PG_VERSION": "17", "rows": "damaged"})
        self.assertTrue(self.cut_off_at(20, self.replace))
        cut, now, tries = svcrestore.unfinished(self.ctx, "main"), [1e9], []
        self.assertTrue(cut["aside"])
        with mock.patch.object(pctl, "now", lambda: now[0]), mock.patch.object(svcrestore, "settle", side_effect=lambda *a: tries.append(1) or 1 / 0):
            for _ in range(5):
                now[0] += 60
                said = self.watchdog()
            self.assertEqual((len(tries), said), (3, []))
            now[0] += 3600
            self.assertRegex(self.watchdog()[0], "^service main: its restore was cut off and could not be ended: ")
        with mock.patch.object(svcrestore, "settle", side_effect=AssertionError("not this one")):
            for note in ({k: v for k, v in cut.items() if k not in ("aside", "set_aside")}, None):
                if note is None:
                    svcrestore.note_path(self.ctx, "main").write_text("{half")
                else:
                    svcrestore.write_note(pctl, self.ctx, "main", note)
                self.assertEqual(self.watchdog(), [])
            svcrestore.write_note(pctl, self.ctx, "main", cut)
            with mock.patch.object(pctl, "fenced_now", lambda ctx, renew=None: {"why": "its standby took over"}):
                self.assertEqual(self.watchdog(), [])
            with pctl.locked(self.ctx, "services"):                  # the restore itself, or somebody else at work
                self.assertEqual(self.watchdog(), [])
        self.assertEqual(svcrestore.unfinished(self.ctx, "main"), cut)

    def test_who_gives_the_command_again_after_the_watchdog_hears_that_it_is_back(self):
        """Its connection broke, it was killed, and a minute later somebody types it once more: "a restore never writes over data"."""
        self.as_before({"PG_VERSION": "17", "rows": "damaged"})
        with mock.patch.object(services, "start", side_effect=SystemExit("killed")), self.assertRaises(SystemExit):
            self.replace()
        self.watchdog()
        at = services.load(self.ctx, "main")["restored"]["ts"]
        for now, there in ((pctl.parse_iso(at) + 3600, True), (pctl.parse_iso(at) + 2 * 86400, False)):
            with self.subTest(there), mock.patch.object(pctl, "now", lambda now=now: now), self.assertRaises(services.ServiceError) as e:
                Base.restore(self)
            self.assertEqual(f"What it holds now is its backup of {DAY}, put back at {at}, and what was written since." in str(e.exception), there)
        self.assertIn("the end of its archive, put back at", svcrestore._which(services, pctl, self.ctx, services.load(self.ctx, "main") | {
            "restored": {"ts": pctl.iso(), "backup": "the end of its archive"}}, {"backup": DAY, "data_from": DAY}, None, None, True, False))

    def test_one_that_was_going_back_goes_on(self):
        """`--kept`, cut off at any moment: what it was to bring back is there, and what was to go is kept in its place."""
        whole, k, ended = {"PG_VERSION": "17", "rows": "damaged"}, 0, 0
        while True:
            k += 1
            self.as_before(whole)
            self.replace()
            if not self.cut_off_at(k, lambda: self.restore(kept=True, confirm="main")):
                break
            note = svcrestore.unfinished(self.ctx, "main")
            with self.subTest(at=k, after=(self.ran or [[]])[-1][:4]):
                self.assertEqual(len(self.watchdog()), 1 if note else 0)
                rows = [(self.held(v) or {}).get("rows") for v in self.there()]
                if note is None:                                    # it had not begun
                    self.assertEqual((rows, self.started), (["the backup's", "damaged"], None))
                    continue
                ended += 1
                self.assertEqual((self.held(), rows, self.started[0]), (whole, ["damaged", "the backup's"], "main"))
                self.assertIsNone(svcrestore.unfinished(self.ctx, "main"))
        self.assertGreater(ended, 10)

    def test_one_that_came_to_its_end_meanwhile_is_left_alone(self):
        self.as_before({"PG_VERSION": "17", "rows": "damaged"})
        self.assertTrue(self.cut_off_at(20, self.replace))
        real = pctl.locked

        @contextlib.contextmanager
        def locked(ctx, name="pctl", blocking=True):                # its own run had the locks until this moment
            with real(ctx, name, blocking):
                svcrestore.note_path(self.ctx, "main").unlink(missing_ok=True)
                yield
        with mock.patch.object(pctl, "locked", locked), mock.patch.object(svcrestore, "settle", side_effect=AssertionError("not this one")):
            self.assertEqual(self.watchdog(), [])
        self.assertIsNone(svcrestore.unfinished(self.ctx, "main"))

    def test_a_pass_of_the_watchdog_begins_with_it_and_without_the_platforms_lock(self):
        import cmd_apps
        said = []

        def restores(p, ctx):
            with p.locked(ctx, blocking=False):                      # the end of a restore takes it itself
                return ["service main: its restore"]
        for does, first in ((restores, ["a door", "service main: its restore"]), (mock.Mock(side_effect=RuntimeError("a fault in it")), ["a door"])):
            with mock.patch.object(cmd_apps, "pctl", pctl, create=True), mock.patch("doors.watch", return_value=["a door"]), \
                    mock.patch("doctor.docker_watch", return_value=None), mock.patch("unsent.again"), mock.patch("alive.ping"), \
                    mock.patch.object(pctl, "watchdog", return_value={"actions": ["the pass"]}), mock.patch.object(svcrevive, "restores", does):
                cmd_apps.cmd_watchdog(self.ctx, None, said.append, "admin", "root")
            self.assertEqual(said.pop(), {"actions": [*first, "the pass"]})

    def test_it_reaches_the_owner_and_the_story(self):
        import intel
        import notify
        ev = {"ts": DAY, "event": "service.restore_undone", "service": "main", "backup": DAY, "by": "cli", "detail": f"it was to bring back its backup of {DAY}"}
        self.assertTrue(notify.wanted("service.restore_undone"))
        self.assertEqual(notify.message(ev), ("A restore was cut off: the service holds what it held before",
                                              f"main - it was to bring back its backup of {DAY}", "high"))
        also = [{"ts": DAY, "event": "service.revived", "service": "main", "missing": ["x"], "ok": False}, *({"ts": DAY, "event": "service.restored", "service": "main", "by": by} for by in ("cli", "watchdog"))]
        self.assertEqual([s["title"] for s in intel.stories([ev, *also])],
                         ["Undid a restore of main that was cut off", "Could not start main again", "Ended a restore of main that was cut off"])

    def test_kept_changes_the_two_and_changes_them_back(self):
        self.restore(**SURE)
        with self.assertRaisesRegex(services.ServiceError, "What it holds now is kept in its place. To do it: pctl service restore main --kept --confirm main"):
            self.restore(kept=True)
        self.assertEqual(self.held()["rows"], "the backup's")
        for rows in ("damaged", "the backup's", "damaged"):
            res = self.restore(kept=True, confirm="main")
            self.assertEqual((self.held()["rows"], len(res["kept"]), len(self.there())), (rows, 1, 2))
        self.assertIn("what it held until", services.load(self.ctx, "main")["restored"]["backup"])

    def test_not_where_the_disk_has_no_room_for_both(self):
        self.free = formerdata.ROOM
        with self.assertRaisesRegex(services.ServiceError, f"no room for both.*docker rm -f paas-svc-main && docker volume rm {VOL} && pctl service restore main"):
            self.restore(**SURE)
        self.assertEqual((self.held()["rows"], self.running), ("damaged", {"paas-svc-main"}))

    def test_a_note_nobody_can_read_and_what_is_there_goes_aside(self):
        svcrestore.note_path(self.ctx, "main").parent.mkdir(parents=True, exist_ok=True)
        svcrestore.note_path(self.ctx, "main").write_text("{half")
        with self.assertRaisesRegex(services.ServiceError, "To start over, and keep what is in it beside: pctl service restore main --replace --confirm main"):
            self.restore()
        self.assertEqual(self.held(self.restore(**SURE)["kept"][0])["rows"], "damaged")

    def test_it_is_not_purged_while_something_is_kept(self):
        self.restore(**SURE)
        rec = services.load(self.ctx, "main")
        services.save(pctl, self.ctx, {**rec, "last_backup": {"ok": True, "ts": pctl.iso()}})
        with mock.patch.object(services, "bound_apps", lambda *a: []), mock.patch.object(services, "not_in_repository", lambda *a: None), \
                self.assertRaisesRegex(services.ServiceError, "is still kept, and it is in no backup. Once nobody needs it: docker volume rm paas-svc-main-data-before-"):
            services.delete(pctl, self.ctx, "main", "main", purge=True)
        self.assertEqual(self.held()["rows"], "the backup's")


class Planes(Folders):
    """A data plane's parts stand in front of its engine. Where the engine had been lost they ran on while its data came back: the data
    API met a database that did not know its password yet, took that for a reason to end, and was gone for seconds after the restore had
    been called done (R14-360). Seen in the release gate, where the first requests after a restore were answered 503."""

    PARTS = ("auth", "rest", "gw", "tls")

    def setUp(self):
        super().setUp()
        self.service("main", "supabase", components=list(self.PARTS))
        self.parts = {supabase.cname(self.svc, c) for c in self.PARTS}
        self.running |= self.parts
        self.seen = []
        for name, new in (("drill", self.drill), ("set_role_passwords", self.passwords), ("seal_root_key", lambda *a: None)):
            m = mock.patch.object(supabase, name, new)
            m.start()
            self.addCleanup(m.stop)

    def drill(self, S, p, ctx, svc, item, tag, env, vols=None, admin=None):
        self.running.add(tag)
        self.seen.append(("filled", tag, set(self.running)))
        self.put(VOL, rows="the backup's")
        return {"database": "postgres", "ok": True}

    def passwords(self, S, p, ctx, svc, container=None):
        self.seen.append(("passwords", container, set(self.running)))

    def start(self, p, ctx, name, wait=90):
        self.seen.append(("started", name, set(self.running)))
        return super().start(p, ctx, name, wait)

    def alone(self):
        """What is to be seen of a restore: nothing runs beside the engine that is filled, which knows its parts before it stops."""
        only = {"paas-restore-main"}
        return [("filled", "paas-restore-main", only), ("passwords", "paas-restore-main", only), ("started", "main", set())]

    def test_where_the_engine_was_lost_its_parts_wait_for_the_data(self):
        shutil.rmtree(self.home / VOL)
        self.running.discard("paas-svc-main")
        self.assertTrue(self.restore()["ok"])
        self.assertEqual((self.seen, self.held()["rows"]), (self.alone(), "the backup's"))

    def test_it_is_stopped_whole_before_its_files_move(self):
        kept = next(v for v in self.restore(**SURE)["kept"] if "-data-" in v)
        self.assertEqual((self.seen, self.held(kept)["rows"]), (self.alone(), "damaged"))
        calls = [" ".join(c) for c in self.ran]
        engine = calls.index("docker stop -t 120 paas-svc-main")
        for name in self.parts:
            self.assertLess(calls.index(f"docker stop -t 30 {name}"), engine, "a part went on without its engine")

    def test_and_on_the_way_back(self):
        self.restore(**SURE)
        self.running |= self.parts
        self.seen.clear()
        self.restore(kept=True, confirm="main")
        self.assertEqual((self.seen, self.held()["rows"]), ([("started", "main", set())], "damaged"))


class Stopped(Folders):
    """Up to 0.26 a service that no backup can be made of could not be stopped, and so not taken away either."""

    def test_with_its_name_typed_it_stops_under_its_apps_and_without_a_backup(self):
        with mock.patch.object(services, "backup", side_effect=services.ServiceError("the engine does not answer")), \
                mock.patch.object(pctl, "container_running", lambda c: True):
            with self.assertRaisesRegex(services.ServiceError, "in use by shop/production.*To stop it under them: pctl service stop main --confirm main"):
                services.stop(pctl, self.ctx, "main")
            with mock.patch.object(services, "bound_apps", lambda *a: []), \
                    self.assertRaisesRegex(services.ServiceError, "To stop it without one: .*If its data is damaged: pctl service restore main --replace"):
                services.stop(pctl, self.ctx, "main")
            self.assertEqual(self.running, {"paas-svc-main"})
            res = services.stop(pctl, self.ctx, "main", confirm="main")
        self.assertEqual((res["backup"], self.running), (None, set()))
        self.assertIn("stopped", services.load(self.ctx, "main"))

    def test_the_engines_own_words_are_in_the_finding(self):
        self.service("main", "postgres", version="17.12")
        log = ("2026-12-23 20:55:51 UTC [1] LOG:  starting\n2026-12-23 20:55:51 UTC [1] FATAL:  database files are incompatible with server\n"
               "2026-12-23 20:55:52 UTC [9] FATAL:  the database system is starting up\n")
        with mock.patch.object(pctl, "run", lambda *a, **k: done(err=log)):
            self.assertEqual(services.engine_says(pctl, "x"), "2026-12-23 20:55:51 UTC [1] FATAL:  database files are incompatible with server")
        with mock.patch.object(pctl, "run", lambda *a, **k: done("LOG:  ready")):
            self.assertIsNone(services.engine_says(pctl, "x"))
        real = self.run_

        def run_(cmd, **kw):
            return done(err=log) if cmd[:2] == ["docker", "logs"] else done("restarting unhealthy 9 x") if cmd[:2] == ["docker", "inspect"] else real(cmd, **kw)
        with mock.patch.object(pctl, "run", run_):
            f = services.health(pctl, self.ctx, "main")["findings"][0]
        self.assertIn("it says: 2026-12-23 20:55:51 UTC [1] FATAL:  database files are incompatible with server", f["observations"])
        self.assertIn("pctl service restore main", f["action"])


class OutOfItsArchive(Folders):
    """The whole engine as its archive has it: last night's backup is not the last that is known of it."""

    def setUp(self):
        super().setUp()
        self.service("main", "postgres", pitr={"on": True, "keep_days": 7})
        self.put("paas-svc-main-wal")
        self.end, self.asked, self.based, self.flushed = "2026-12-21T17:20:00Z", [], [], []
        self.got = {"base": "20261221T031400Z", "replayed_until": "2026-12-21T17:20:31Z", "span": {"to": self.end}}
        for obj, name, new in ((pitr, "spans", lambda root: [{"from": "2026-12-21T03:14:00Z", "to": self.end, "to_epoch": pitr.parse_time(self.end).timestamp()}] if self.end else []),
                               (pitr, "_archive_up_to", lambda S, p, svc, root, target: self.flushed.append(pitr.iso(target))),
                               (pitr, "recover", self.recover), (pitr, "base_backup", lambda *a: self.based.append(1) or {"id": "B"}),
                               (pitr, "reachable", self.reachable), (pitr, "set_aside", self.aside), (pitr, "init_volume", lambda *a: "paas-svc-main-wal"),
                               (services, "table_counts", self.read), (services, "_app_access", lambda *a: {"ok": True} if a[4] == "shop" else None),
                               (services, "_exec", lambda *a, **k: "shop\npostgres\n" if "pg_database" in a[2] else "")):
            m = mock.patch.object(obj, name, new)
            m.start()
            self.addCleanup(m.stop)

    def reachable(self, root, target):
        if pitr.iso(target) > "2026-12-21T17:20:00Z":
            raise pitr.PitrError(f"the archive ends at {self.end}")

    def aside(self, *a):
        self.moved = svcrestore.unfinished(self.ctx, "main")
        return "before-restore-20261222T100000Z"

    def recover(self, S, p, svc, folder, target, vol, labels, run, timeout, listen="", tail=None):
        self.asked.append((folder, target and pitr.iso(target), vol, listen, tail and self.held(tail)))
        if isinstance(self.got, Exception):
            raise self.got
        self.put(vol, *[x for x in labels if x != "--label"], PG_VERSION="17", rows="the archive's")
        return dict(self.got)

    def read(self, p, eng, db):
        if db == getattr(self, "torn", None):
            raise RuntimeError("invalid page in block 7 of relation base/16384/24576")
        return {"public.orders": 3}

    def test_it_asks_which_where_the_archive_has_more(self):
        both = ("to the end of its archive, with every write until 2026-12-21T17:20:00Z:\n    pctl service restore main --to latest{0}\n"
                f"  to its backup of {DAY}, without what was written after 2026-12-21T03:14:00Z:\n    pctl service restore main --from latest{{0}}\n")
        for kw, sure in (({}, " --replace --confirm main"), (SURE, " --replace --confirm main"), ("lost", "")):
            if kw == "lost":
                shutil.rmtree(self.home / VOL)
                kw = {}
            with self.subTest(kw, sure=sure), self.assertRaises(services.ServiceError) as e:
                self.restore(**kw)
            self.assertIn(both.format(sure), str(e.exception))
        self.assertEqual((self.asked, self.loaded, "is kept in a volume" in str(e.exception)), ([], [], False))
        self.end = "2026-12-21T03:13:00Z"                                    # it ends before the backup does: nothing to ask
        self.assertEqual((self.restore()["ok"], len(self.loaded)), (True, 1))

    def test_to_its_end_with_what_never_reached_it(self):
        res = self.restore(to="latest", **SURE)
        self.assertEqual(self.asked, [("", None, VOL, "127.0.0.1", {"PG_VERSION": "17", "rows": "damaged"})])
        self.assertEqual((self.held()["rows"], self.held(res["kept"][0])["rows"]), ("the archive's", "damaged"))
        self.assertEqual((res["to"], res["base"], res["replayed_until"]), ("latest", "20261221T031400Z", "2026-12-21T17:20:31Z"))
        self.assertIn("(2026-12-21T17:20:31Z)", res["backup"])
        self.assertEqual([(c["database"], c.get("rows_restored")) for c in res["checks"]], [("postgres", 3), ("shop", 3)])
        self.assertTrue(self.moved["whole"], "the archive went aside while the restore could still need it")
        self.assertEqual((res["archive"], self.based), ({"volume": "paas-svc-main-wal", "old_kept_as": "before-restore-20261222T100000Z", "base": "B"}, [1]))
        self.assertFalse(self.loaded)

    def test_what_ran_after_the_last_write_is_asked_about_and_nothing_before(self):
        seen = []
        with mock.patch("jobs.data_restored", lambda p, ctx, svc, since, who: seen.append(since) or []):
            self.restore(to="latest", **SURE)
            self.got["replayed_until"] = "2026-12-21T09:00:00Z"               # nobody wrote for hours: the archive's own end counts
            self.restore(to="latest", **SURE)
            self.restore(to="2026-12-21T12:00:00+03:30", **SURE)
        self.assertEqual(seen, ["2026-12-21T17:20:31Z", "2026-12-21T17:20:00Z", "2026-12-21T08:30:00Z"])

    def test_to_a_moment_also_in_an_archive_that_a_restore_put_aside(self):
        (self.home / "paas-svc-main-wal" / "before-restore-20261221T100000Z").mkdir()
        self.restore(to="2026-12-21T09:00:00Z", **SURE)
        self.restore(to="2026-12-21T11:00:00Z", **SURE)
        self.assertEqual([a[:2] for a in self.asked], [("before-restore-20261221T100000Z", "2026-12-21T09:00:00Z"), ("", "2026-12-21T11:00:00Z")])
        self.assertEqual(self.flushed, ["2026-12-21T11:00:00Z"], "what the engine holds is archived first: only the archive in use grows")

    def test_what_the_archive_cannot_give(self):
        for to, why in (("2026-12-21T18:00:00Z", "the archive ends at"), ("yesterday", "an ISO time with its zone")):
            with self.subTest(to), self.assertRaisesRegex(services.ServiceError, f"main: .*{why}"):
                self.restore(to=to, **SURE)
        self.end = None
        with self.assertRaisesRegex(services.ServiceError, "no finished base backup to start from"):
            self.restore(to="latest", **SURE)
        with self.assertRaisesRegex(services.ServiceError, "one of the two"):
            self.restore(to="latest", frm="latest", **SURE)
        self.service("main", "postgres")
        with self.assertRaisesRegex(services.ServiceError, "point-in-time recovery is not on, so it has no archive"):
            self.restore(to="latest", **SURE)
        self.assertEqual((self.asked, self.held()["rows"], self.running), ([], "damaged", {"paas-svc-main"}))

    def test_one_that_cannot_be_replayed_or_read_gives_back_what_was_there(self):
        for got, torn, why in ((pitr.PitrError("the recovery engine stopped: PANIC"), None, "its archive could not be replayed: .*PANIC. Its last backup: --from latest"),
                               (pctl.PctlError("tar: short read"), None, "tar: short read"),
                               (self.got, "shop", r"is not whole.*shop \(RuntimeError: invalid page in block 7.*an earlier moment \(--to\), a backup \(--from latest\)")):
            with self.subTest(why):
                self.got, self.torn = got, torn
                with self.assertRaisesRegex(services.ServiceError, why + ".* What main held before is back in its place$"):
                    self.restore(to="latest", **SURE)
                self.assertEqual((self.held()["rows"], self.there()), ("damaged", [VOL, "paas-svc-main-wal"]))
                self.assertFalse(hasattr(self, "moved"))

    def test_cut_off_the_same_command_goes_the_same_way(self):
        self.got, good = SystemExit("killed"), self.got
        with mock.patch.object(svcrestore, "_undo", side_effect=SystemExit("killed")), self.assertRaises(SystemExit), \
                mock.patch.object(pitr, "recover", side_effect=SystemExit("killed")):
            self.restore(to="latest", **SURE)
        self.got = good
        res = self.restore()                                                  # nothing said, and nothing asked: it was decided
        self.assertEqual((res["to"], self.asked[0][4]["rows"], self.held(res["kept"][0])["rows"]), ("latest", "damaged", "damaged"))

    def test_the_watchdog_does_not_wait_for_the_new_base_backup(self):
        """That of a large database takes hours, and nobody else is looked after while the watchdog waits."""
        with mock.patch.object(services, "start", side_effect=SystemExit("killed")), self.assertRaises(SystemExit):
            self.restore(to="latest", **SURE)
        self.assertTrue(svcrestore.unfinished(self.ctx, "main")["whole"])
        self.assertRegex(svcrevive.restores(pctl, self.ctx)[0], "was cut off once its data was back: the rest is done, it holds the end of its archive")
        self.assertEqual((self.based, svcrestore.unfinished(self.ctx, "main")), ([], None))
        unit, = [c for c in self.ran if c[0] == "systemd-run"]
        self.assertEqual((unit[1], unit[-4:]), ("--unit=paas-base-main", ["service", "pitr", "main", "base"]))
        self.restore(to="latest", **SURE)
        self.assertEqual((self.based, sum(c[0] == "systemd-run" for c in self.ran)), ([1], 1))

    def test_a_database_younger_than_the_moment_is_named(self):
        self.service("main", "postgres", pitr={"on": True, "keep_days": 7}, databases={"shop": {"role": "shop_production"}, "blog": {"role": "blog_production"}})
        self.got["unusable"] = ["the base backup 20261221T120000Z: tar: short read"]
        res = self.restore(to="latest", **SURE)
        self.assertTrue(res["ok"])
        self.assertIn("these databases are not in it, they are younger or a preview's: blog.", res["to_know"][0])
        self.assertEqual(res["to_know"][1], "the base backup 20261221T120000Z: tar: short read. It was left out, and nothing is missing for it")


class ByHand(Folders):
    """A database that no app is bound to: somebody made it, or works in `postgres`, which no backup of a release up to 0.25 has. A restore from
    a backup that lacks it said nothing of it."""

    def said(self, health, dbs, items=("shop",)):
        self.backups({"ts": "2026-12-22T08:00:00Z"}, {"ts": "2026-12-22T09:00:00Z", "items": [{"database": d, "snapshot": "b" * 64} for d in items]})
        real = self.run_
        with mock.patch.object(pctl, "run", lambda cmd, **kw: done(health) if "{{.State.Health.Status}}" in cmd else real(cmd, **kw)), \
                mock.patch.object(services, "databases_of", dbs):
            return self.restore(frm="2026-12-22T08:00:00Z", **SURE)

    def test_it_is_named_as_the_engine_or_the_last_backup_knows_it(self):
        res = self.said("healthy", lambda p, svc: (["postgres", "shop", "ledger"], []))
        self.assertTrue(res["ok"])
        self.assertIn("they are younger or a preview's: ledger, postgres. ", res["to_know"][0])
        self.assertIn("A backup of a release up to 0.25 has no `postgres`", res["to_know"][0])
        self.assertIn("are not in it, they are younger or a preview's: notes. An app's next deploy makes its own, empty",
                      self.said("unhealthy", None, ("shop", "notes"))["to_know"][0], "a sick engine is not asked")

    def test_one_that_does_not_answer_after_all_does_not_stop_the_restore(self):
        for broken in (pctl.PctlError("psql: FATAL"), subprocess.TimeoutExpired("docker", 60), ValueError("no number")):
            self.assertNotIn("to_know", self.said("healthy", mock.Mock(side_effect=broken)))


if __name__ == "__main__":
    unittest.main()
