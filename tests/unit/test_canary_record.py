"""What becomes of a canary whose record is lost, damaged, older than it should be, or half written (C-01 to C-04 of the review of
0.27.0; the rules are canarystate's). Up to 0.27 each of these sent every visitor to the previous release, also one that may not
read what the newer one had written, or stopped the route changes of every app on the server.

The files, the history and the failure marks are real ones; Docker and the proxy are test_canary.Life's."""
import itertools
import json
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import relfix  # noqa: E402
import test_canary as tc  # noqa: E402

NEW, OLD, canary, pctl = tc.NEW, tc.OLD, tc.canary, tc.pctl
KEY = "shop/prod"


class Cut(BaseException):
    """The power went: nothing after this ran, no `except Exception` either."""


class Kept(unittest.TestCase):
    def setUp(self):
        self.w = tc.Life("state")
        self.w.setUp()
        self.addCleanup(self.w.doCleanups)
        self.addCleanup(self.w.tearDown)
        self.p, self.ctx, self.calls = self.w.p, self.w.ctx, self.w.calls
        self.p.apply_routes = self.apply
        self.p.with_addresses = lambda ctx, routes: {k: {**r, "name": r["upstream"], "upstream": "10.0.0.9:3000"} for k, r in routes.items()}
        self.ctx.state.mkdir(exist_ok=True)
        clock = mock.patch.object(pctl, "now", lambda: self.w.t)      # the history has the canary's own time
        clock.start()
        self.addCleanup(clock.stop)
        if hasattr(canary, "_keeps_copy"):                       # as root does, whoever runs the tests
            m = mock.patch.object(canary, "_keeps_copy", lambda: True)
            m.start()
            self.addCleanup(m.stop)
        self.first, self.copy = canary.path(self.ctx, "shop", "prod"), canary._copy(self.ctx, "shop", "prod")

    def apply(self, ctx, routes):
        """routing.apply_routes: what the door was told is written down."""
        self.calls.append(("routes", json.dumps(routes, sort_keys=True)))
        pctl.write_atomic(ctx.state / "routes.json", json.dumps(routes))

    def door(self) -> dict:
        return json.loads((self.ctx.state / "routes.json").read_text())[KEY]

    def split(self) -> tuple:
        """(release, share) that a route change made now gives the canary; (None, 0): everybody goes to the previous release."""
        c = self.p.routes_from_state(self.ctx)[KEY].get("canary") or {}
        return c.get("release"), c.get("weight", 0)

    def held(self) -> bool:
        return bool((self.w.state() or {}).get("held"))

    def hold(self):
        """Its migration changed the database: the retreat is refused."""
        with mock.patch.object(canary, "schema_vs_previous", lambda *a: {"state": "changed", "changes": ["orders.total added"]}):
            with self.assertRaises(pctl.RollbackHeld):
                canary.abort(self.p, self.ctx, "shop", "prod", "regression", by="watchdog")
        canary.tick(self.p, self.ctx)                            # the next half minute: the door knows of it

    def told(self) -> list:
        return [k for k, _ in self.ctx.events if k in ("deploy.canary_record_lost", "record.damaged")]


class Lost(Kept):
    def test_FIX_C01_a_held_canary_whose_record_is_gone_stays_held(self):
        self.w.start()
        self.hold()
        was = self.w.state()
        self.first.unlink()
        self.assertEqual(self.split(), (NEW, 10))
        self.assertEqual(self.w.state(), was)
        canary.tick(self.p, self.ctx)
        self.assertEqual(json.loads(self.first.read_text()), was)
        self.assertEqual(self.told(), [], "nothing was lost")
        self.assertEqual(canary.all_running(self.p, self.ctx), [("shop", "prod", was)])       # gc() leaves its containers alone

    def test_FIX_C02_with_both_unreadable_the_split_stays_and_a_person_decides(self):
        for torn in (b"", b"{", b"\xff", b"[]", None):
            with self.subTest(torn=torn):
                self.doCleanups()
                self.setUp()
                self.w.start()
                self.hold()
                door = self.door()
                for f in (self.first, self.copy):
                    f.write_bytes(torn) if torn is not None else f.unlink()
                self.assertEqual(self.split(), (NEW, 10))
                self.assertEqual(self.w.state()["secret"], door["canary"]["secret"], "nobody changes sides")
                canary.tick(self.p, self.ctx)
                self.assertEqual((self.split(), self.held()), ((NEW, 10), True))
                self.assertEqual(self.door()["canary"]["secret"], door["canary"]["secret"])
                self.assertEqual(self.told().count("deploy.canary_record_lost"), 1)
                st = self.w.state()
                self.assertEqual((st["project"], st["previous"], st["steps"], st["held"]["kind"]), ("p-bbb", OLD, [10, 50], "record"))
                self.w.healthy = False
                self.assertEqual(canary.tick(self.p, self.ctx), [])                   # neither judged nor told again
                self.assertEqual(self.told().count("deploy.canary_record_lost"), 1)
                self.assertNotIn(("teardown", NEW), self.calls)
                self.assertIn("HELD", canary.human(canary.status(self.p, self.ctx)))

    def test_FIX_C02_a_person_ends_it_either_way(self):
        for way in ("promote", "abort"):
            with self.subTest(way=way):
                self.doCleanups()
                self.setUp()
                self.w.start()
                self.first.write_bytes(b"")
                self.copy.write_bytes(b"")
                canary.tick(self.p, self.ctx)
                if way == "abort":
                    canary.abort(self.p, self.ctx, "shop", "prod", "stopped", by="ada", automatic=False)
                    self.assertIn(("teardown", NEW), self.calls)
                else:
                    st = self.w.state()
                    with mock.patch("hostclaims.goes_live", self.goes_live), mock.patch("hostclaims.settled", lambda *a: ([], [], None)):
                        canary.advance(self.p, self.ctx, "shop", "prod", st, canary.evidence(self.p, self.ctx, "shop", "prod", st), by="ada", forced=True)
                    self.assertIn(("stop", OLD), self.calls)
                self.assertIsNone(self.w.state())
                self.assertNotIn("canary", self.door())
                self.assertEqual([f for f in (self.first, self.copy) if f.exists()], [])
                canary.tick(self.p, self.ctx)
                self.assertIsNone(self.w.state())

    def goes_live(self, p, ctx, spec, source, previous, *a):
        (ctx.env_dir("shop", "prod") / "active.json").write_text(json.dumps({"release": spec["release"], "project": spec["project"], "previous": previous}))

    def test_without_a_history_and_the_releases_files_the_doors_word_is_enough(self):
        self.w.start()
        (self.ctx.env_dir("shop", "prod") / "history.jsonl").write_text("")
        (self.ctx.release_dir("shop", "prod", NEW) / "spec.json").unlink()
        for f in (self.first, self.copy):
            f.write_bytes(b"")
        self.assertEqual((self.split(), self.held()), ((NEW, 10), True))
        self.assertEqual((self.w.state()["upstream"], self.w.state()["project"]), ("p-bbb-web-1:3000", f"shop-prod-{NEW[:12]}"))
        canary.tick(self.p, self.ctx)
        self.assertEqual((self.split(), self.held()), ((NEW, 10), True))

    def test_with_the_door_unreadable_too_the_history_says_what_ran(self):
        self.w.start()
        for f in (self.first, self.copy, self.ctx.state / "routes.json"):
            f.write_bytes(b"")
        self.assertEqual((self.split(), self.held()), ((NEW, 10), True))
        canary.tick(self.p, self.ctx)
        self.assertEqual((self.split(), self.held()), ((NEW, 10), True))

    def test_a_door_that_was_never_told_of_it_serves_as_it_did(self):
        """Nothing of the visitors' traffic was given to it: there is nothing to keep, and the doctor says what lies there."""
        import setaside
        self.w.start()
        self.apply(self.ctx, {KEY: {"hosts": [tc.HOST], "upstream": "u-old", "release": OLD}})
        self.first.write_bytes(b"")
        self.copy.write_bytes(b"")
        for _ in range(2):
            canary.tick(self.p, self.ctx)
        self.assertEqual(self.split(), (None, 0))
        self.assertEqual(self.told(), ["record.damaged"])
        self.assertEqual([x["title"] for x in setaside.findings(self.p, self.ctx)], ["A record of root's was damaged and put aside: canary.json"])
        self.assertFalse(self.copy.exists())

    def test_FIX_C03_a_record_with_a_field_missing_stops_no_route(self):
        self.w.start()
        self.hold()
        whole = self.w.state()
        for name in [None, *whole]:
            with self.subTest(without=name):
                less = {"release": NEW} if name is None else {k: v for k, v in whole.items() if k != name}
                self.first.write_text(json.dumps(less))
                self.assertEqual(self.split(), (NEW, 10))
                self.assertTrue(self.held())
                self.copy.write_text(json.dumps(less))
                self.assertEqual(self.split(), (NEW, 10))
                self.assertTrue(self.held())
                self.copy.write_text(json.dumps(whole))

    def test_FIX_C03_what_goes_wrong_with_one_app_leaves_the_others_alone(self):
        self.w.start()
        base = {KEY: {"hosts": [tc.HOST], "upstream": "u-old", "release": OLD}, "other/prod": {"hosts": ["o.example.com"], "upstream": "u-o", "release": OLD}}
        with mock.patch.object(self.p, "stored_spec", side_effect=RuntimeError("what nobody thought of")), \
                mock.patch.object(self.p, "with_addresses", side_effect=RuntimeError("what nobody thought of")):
            got = canary.overlay(self.p, self.ctx, json.loads(json.dumps(base)))
            self.assertEqual(got["other/prod"], base["other/prod"])
            self.assertEqual((got[KEY]["canary"]["release"], got[KEY]["canary"]["weight"]), (NEW, 10), "its share stays as the door has it")

    def test_FIX_C04_a_copy_from_before_the_hold_does_not_end_it(self):
        for legacy in (False, True):
            with self.subTest(legacy=legacy):
                self.doCleanups()
                self.setUp()
                self.w.start()
                before = json.loads(self.copy.read_text())
                if legacy:                                       # as 0.27 left it, with a hold it wrote to the first file alone
                    before = {k: v for k, v in before.items() if k not in ("v", "seq")}
                self.hold()
                self.copy.write_text(json.dumps(before))
                self.assertTrue(self.held())
                self.first.write_bytes(b"")
                self.assertEqual((self.split(), self.held()), ((NEW, 10), True))
                self.w.healthy = False
                canary.tick(self.p, self.ctx)
                self.assertEqual((self.split(), self.held()), ((NEW, 10), True))
                self.assertNotIn(("teardown", NEW), self.calls)
                self.assertEqual(json.loads(self.first.read_text()), json.loads(self.copy.read_text()))


class CutOff(Kept):
    """Every place at which the power can go while one of a canary's decisions is written down, and one more where the disk is full. The
    next pass finds the files as they were left."""
    def cut(self, n: int, act, error) -> int:
        """`act`, where the n-th thing that is written or removed fails. How many there were."""
        seen, write, unlink = [], pctl.write_atomic, Path.unlink

        def step(what, fn, a, kw):
            seen.append(what)
            if len(seen) == n:
                raise error
            return fn(*a, **kw)
        with mock.patch.object(self.p, "write_atomic", lambda *a, **kw: step("write", write, a, kw)), \
                mock.patch.object(Path, "unlink", lambda *a, **kw: step("unlink", unlink, a, kw)), \
                mock.patch.object(pctl, "write_atomic", lambda *a, **kw: step("write", write, a, kw)):
            try:
                act()
            except (Cut, OSError, pctl.RollbackHeld, canary.CanaryError):
                pass
        return len(seen)

    def each(self, before, act, holds):
        for error in (Cut(), OSError(28, "No space left on device")):
            n = done = 0
            while done >= n:                                     # until all of it is written
                n += 1
                with self.subTest(cut=f"{type(error).__name__} at {n}"):
                    self.doCleanups()
                    self.setUp()
                    before()
                    told = self.split()
                    done = self.cut(n, act, error)
                    holds(told)
                    canary.tick(self.p, self.ctx)
                    holds(told)
                    seen = self.split()
                    canary.tick(self.p, self.ctx)
                    self.assertEqual(self.split(), seen)
                    self.assertEqual(self.first.exists(), seen[0] is not None)
                    self.assertEqual(self.copy.exists(), seen[0] is not None)
                    self.assertEqual(bool(self.door().get("canary")), seen[0] is not None)
            self.assertGreater(n, 2)

    def test_FIX_a_hold(self):
        """Written or not, the split stays; once it was announced, it holds."""
        def act():
            with mock.patch.object(canary, "schema_vs_previous", lambda *a: {"state": "changed", "changes": ["orders.total"]}):
                canary.abort(self.p, self.ctx, "shop", "prod", "regression", by="watchdog")

        def holds(told):
            self.assertEqual(self.split(), told)
            if any(k == "deploy.canary_held" for k, _ in self.ctx.events):
                self.assertTrue(self.held())
        self.each(lambda: self.w.start(), act, holds)

    def test_FIX_a_retreat(self):
        """Up to 0.27 one cut off after its failure mark was judged as if nothing had been decided, and could be promoted."""
        def act():
            canary.abort(self.p, self.ctx, "shop", "prod", "regression", by="watchdog")

        def holds(told):
            marked = (self.ctx.env_dir("shop", "prod") / "failed" / NEW).exists()
            self.assertIn(self.split(), (told, (None, 0)))
            if marked and not self.first.exists():
                self.assertEqual(self.split(), (None, 0), "taken back: it does not return")
            self.ended = marked
        self.each(lambda: self.w.start(), act, holds)
        self.assertTrue(self.ended)

    def test_a_retreat_that_was_decided_is_finished(self):
        self.w.start()
        self.cut(2, lambda: canary.abort(self.p, self.ctx, "shop", "prod", "regression", by="watchdog"), Cut())
        self.assertTrue((self.ctx.env_dir("shop", "prod") / "failed" / NEW).exists())
        self.w.traffic(NEW, 200)
        self.w.traffic(OLD, 200)
        canary.tick(self.p, self.ctx)
        self.assertEqual(self.split(), (None, 0))
        self.assertLess(max(i for i, c in enumerate(self.calls) if c[0] == "routes"), self.calls.index(("teardown", NEW)), "nobody is sent to what goes")
        self.assertEqual([h["result"] for h in self.ctx.history("shop", "prod")], ["canary", "failed"])
        self.assertEqual([k for k, _ in self.ctx.events].count("deploy.canary_aborted"), 1)

    def test_a_file_of_before_that_is_put_back_brings_no_canary_back(self):
        """Its containers are gone: its share of the visitors would get errors. Superseded, no failure mark says so, only the history."""
        for marked in (True, False):
            with self.subTest(marked=marked):
                self.doCleanups()
                self.setUp()
                self.w.start()
                was = self.first.read_text()
                canary.abort(self.p, self.ctx, "shop", "prod", "regression", by="watchdog", mark_failed=marked)
                self.first.write_text(was)
                self.assertEqual(self.split(), (None, 0))
                canary.tick(self.p, self.ctx)
                self.assertFalse(self.first.exists())
                self.assertEqual([h["result"] for h in self.ctx.history("shop", "prod")], ["canary", "failed"], "not told twice")

    def test_FIX_a_promotion(self):
        """Once active.json names it, it serves everybody: up to 0.27 the watchdog judged it further, beside itself, and a regression
        then removed the containers of the release that served."""
        def goes_live(p, ctx, spec, source, previous, *a):
            pctl.write_atomic(ctx.env_dir("shop", "prod") / "active.json", json.dumps({"release": NEW, "project": spec["project"], "previous": previous}))

        def act():
            st = self.w.state()
            with mock.patch("hostclaims.goes_live", goes_live), mock.patch("hostclaims.settled", lambda *a: ([], [], None)):
                canary.promote(self.p, self.ctx, "shop", "prod", st, by="ada")

        def holds(told):
            live = self.ctx.active("shop", "prod")["release"]
            self.assertEqual(self.split(), (None, 0) if live == NEW else told)
            self.assertNotIn(("teardown", NEW), self.calls)
            if live == NEW:
                self.w.healthy = False                           # nothing of it is judged as a canary any more
        self.each(lambda: self.w.start(), act, holds)

    def test_a_promotion_cut_off_before_the_front_door_with_what_serves_unreadable(self):
        """The end itself is on the disk by then, and needs no other record to be believed."""
        self.w.start()
        with mock.patch("hostclaims.goes_live"), mock.patch("hostclaims.settled", lambda *a: ([], [], None)), \
                mock.patch.object(self.p, "apply_routes", side_effect=Cut()), self.assertRaises(Cut):
            canary.promote(self.p, self.ctx, "shop", "prod", self.w.state(), by="ada")
        (self.ctx.env_dir("shop", "prod") / "active.json").write_bytes(b"")
        self.assertEqual(self.split(), (None, 0))

    def test_what_is_written_first_outlives_the_environments_own_file(self):
        self.w.start()
        with mock.patch.object(canary, "schema_vs_previous", lambda *a: {"state": "changed", "changes": []}):
            self.cut(4, lambda: canary.abort(self.p, self.ctx, "shop", "prod", "regression", by="watchdog"), Cut())     # after both notes and the copy
        self.assertEqual([bool(json.loads(f.read_text()).get("held")) for f in (self.copy, self.first)], [True, False])
        self.first.unlink()
        self.assertTrue(self.held())

    def test_a_start(self):
        """Either it runs, at its first share, or it does not."""
        def holds(told):
            self.assertIn(self.split(), ((NEW, 10), (None, 0)))
        self.each(lambda: self.apply(self.ctx, self.p.routes_from_state(self.ctx)), lambda: self.w.start(), holds)

    def test_a_step(self):
        def act():
            canary.advance(self.p, self.ctx, "shop", "prod", self.w.state(), {"verdict": "ok"}, by="watchdog")

        def holds(told):
            self.assertIn(self.split(), ((NEW, 10), (NEW, 50)))
        self.each(lambda: self.w.start(), act, holds)

    def test_FIX_a_hold_counts_with_one_of_the_two_written(self):
        self.w.start()
        write = pctl.write_atomic
        for full in (self.first, self.copy):
            with self.subTest(full=full.name):
                self.doCleanups()
                self.setUp()
                self.w.start()
                full = self.first if full.name == "canary.json" else self.copy

                def room(f, *a, **kw):
                    if Path(f) == full:
                        raise OSError(28, "No space left on device")
                    return write(f, *a, **kw)
                with mock.patch.object(self.p, "write_atomic", room), \
                        mock.patch.object(canary, "schema_vs_previous", lambda *a: {"state": "changed", "changes": []}), \
                        self.assertRaises(pctl.RollbackHeld):
                    canary.abort(self.p, self.ctx, "shop", "prod", "regression", by="watchdog")
                self.assertTrue(self.held())


class OnePlace(Kept):
    """A2 of the review of 0.28.0: a hold that only one of the two files took, and that one is lost before the front door knows. The other
    one, from before the hold, was believed: 50 % at the next step, then everybody."""
    def away(self, f: Path, how: str, before: bytes) -> None:
        if how == "gone":
            f.unlink(missing_ok=True)
        else:
            f.write_bytes({"emptied": b"", "torn": before[:40]}[how])

    def refuse(self, full: Path, closed: bool):
        """No room for one of the two; or its whole directory takes nothing and gives nothing away."""
        write, unlink = pctl.write_atomic, Path.unlink

        def room(f, *a, **kw):
            if Path(f) == full or closed and Path(f).parent == full.parent:
                raise OSError(28, "No space left on device")
            return write(f, *a, **kw)

        def go(f, *a, **kw):
            if closed and f.parent == full.parent:
                raise OSError(30, "Read-only file system")
            return unlink(f, *a, **kw)
        return mock.patch.object(self.p, "write_atomic", room), mock.patch.object(Path, "unlink", go)

    cut, goes_live = CutOff.cut, Lost.goes_live

    def refused(self) -> None:
        with mock.patch.object(canary, "schema_vs_previous", lambda *a: {"state": "changed", "changes": ["orders.total added"]}), \
                self.assertRaises(pctl.RollbackHeld):
            canary.abort(self.p, self.ctx, "shop", "prod", "regression", by="watchdog")

    def healthy(self, rounds: int = 3) -> None:
        for _ in range(rounds):
            self.w.t += 301
            self.w.traffic(OLD, 200)
            self.w.traffic(NEW, 100)
            canary.tick(self.p, self.ctx)

    def stays(self) -> None:
        self.assertEqual((self.held(), self.split()), (True, (NEW, 10)))
        self.healthy()
        self.assertEqual((self.held(), self.split()), (True, (NEW, 10)))
        self.assertEqual(self.ctx.active("shop", "prod")["release"], OLD)
        self.assertTrue(self.door()["canary"]["held"])
        self.assertEqual(json.loads(self.first.read_text()), json.loads(self.copy.read_text()))

    def again(self, started=True) -> None:
        self.doCleanups()
        self.setUp()
        if started:
            self.w.start()

    def test_FIX_a_hold_that_one_of_them_took_is_not_lost_with_it(self):
        for full, closed, how in itertools.product(("first", "copy"), (False, True), ("gone", "emptied", "torn")):
            with self.subTest(full=full, closed=closed, how=how):
                self.again()
                full_f, has_it = (self.first, self.copy) if full == "first" else (self.copy, self.first)
                before = has_it.read_bytes()
                a, b = self.refuse(full_f, closed)
                with a, b:
                    self.refused()
                self.assertTrue(self.held())
                self.away(has_it, how, before)
                self.stays()

    def test_FIX_nor_with_a_file_of_before_put_in_its_place(self):
        """Both took it, the front door not yet: one is put back by hand, the other one lost."""
        for back in ("first", "copy"):
            with self.subTest(back=back):
                self.again()
                old, other = (self.first, self.copy) if back == "first" else (self.copy, self.first)
                before = old.read_bytes()
                self.refused()
                old.write_bytes(before)
                other.write_bytes(b"")
                self.stays()

    def test_FIX_nor_where_the_power_went_between_the_two(self):
        """Every cut in the writing of it, then either file lost: as soon as a file had it, it counts."""
        n = done = held = 0
        while done >= n:
            n += 1
            for lost in ("first", "copy"):
                with self.subTest(cut=n, lost=lost):
                    self.again()
                    done = self.cut(n, self.refused, Cut())
                    had = [f for f in (self.first, self.copy) if f.exists() and json.loads(f.read_text()).get("held")]
                    held += len(had) == 1
                    (self.first if lost == "first" else self.copy).unlink(missing_ok=True)
                    if had:
                        self.stays()
        self.assertGreater(held, 1)

    def test_FIX_nor_one_that_0_27_began(self):
        """Its records have no number, and it had written the first file first."""
        for full in ("first", "copy"):
            with self.subTest(full=full):
                self.again()
                for f in (self.first, self.copy):
                    f.write_text(json.dumps({k: v for k, v in json.loads(f.read_text()).items() if k not in ("v", "seq")}))
                    f.with_suffix(".both").unlink(missing_ok=True)
                full_f, has_it = (self.first, self.copy) if full == "first" else (self.copy, self.first)
                a, b = self.refuse(full_f, False)
                with a, b:
                    self.refused()
                has_it.unlink()
                self.stays()

    def test_what_both_had_goes_on_with_either(self):
        """The control: nothing was decided but what both files say. Also where the disk was full for the note of it, half a minute long."""
        for lost, full in itertools.product(("first", "copy"), (False, True)):
            with self.subTest(lost=lost, full=full):
                self.again(started=False)
                write = pctl.write_atomic

                def room(f, *a, full=full, **kw):
                    if full and str(f).endswith(".both"):
                        raise OSError(28, "No space left on device")
                    return write(f, *a, **kw)
                with mock.patch.object(self.p, "write_atomic", room):
                    self.w.start()
                canary.tick(self.p, self.ctx)
                (self.first if lost == "first" else self.copy).write_bytes(b"")
                self.assertEqual((self.held(), self.split()), (False, (NEW, 10)))
                self.healthy(1)
                self.assertEqual((self.held(), self.split()), (False, (NEW, 50)))
                (self.first if lost == "first" else self.copy).unlink()
                with mock.patch("hostclaims.goes_live", self.goes_live), mock.patch("hostclaims.settled", lambda *a: ([], [], None)):
                    self.healthy(1)
                self.assertEqual(self.ctx.active("shop", "prod")["release"], NEW)
                self.assertEqual([x.name for d in (self.first.parent, self.copy.parent) for x in d.iterdir() if x.name.endswith(".both")], [], "nothing of it stays")

    def test_a_person_ends_it_either_way(self):
        for act in ("promote", "abort"):
            with self.subTest(act=act):
                self.again()
                a, b = self.refuse(self.copy, False)
                with a, b:
                    self.refused()
                self.first.unlink()
                self.stays()
                with mock.patch("hostclaims.goes_live", self.goes_live), mock.patch("hostclaims.settled", lambda *a: ([], [], None)):
                    if act == "promote":
                        st = self.w.state()
                        canary.advance(self.p, self.ctx, "shop", "prod", st, canary.evidence(self.p, self.ctx, "shop", "prod", st), by="ada", forced=True)
                    else:
                        canary.abort(self.p, self.ctx, "shop", "prod", "stopped", by="ada", automatic=False)
                self.assertEqual((self.split(), self.ctx.active("shop", "prod")["release"]), ((None, 0), NEW if act == "promote" else OLD))
                self.healthy(1)
                self.assertEqual(self.split(), (None, 0), "it does not come back")


class Panel(Kept):
    @unittest.skipIf(os.geteuid() == 0 and not hasattr(os, "seteuid"), "needs another account")
    def test_what_is_not_the_panels_to_read_is_no_end(self):
        """root's ledger is closed to the broker: with the record there it shows the canary, without it nothing, and it raises nowhere."""
        self.w.start()
        st = self.w.state()
        with mock.patch.object(canary, "_reading", lambda f, real=canary._reading: ("hidden", None) if f == self.copy else real(f)):
            self.assertEqual(canary.load(self.p, self.ctx, "shop", "prod"), st)
            self.first.unlink()
            self.assertIsNone(canary.load(self.p, self.ctx, "shop", "prod"))


if __name__ == "__main__":
    unittest.main()
