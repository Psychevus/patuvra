"""Which of a canary's records counts (pctl/canarystate.py), and what is a record at all. C-01 to C-04 of the review of 0.27.0."""
import itertools
import json
import random
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import relfix  # noqa: E402
import canarystate as cs  # noqa: E402

OLD, NEW = "a" * 64, "b" * 64
HELD = {"at": "t", "by": "watchdog", "why": "the schema changed", "state": "changed", "changes": ["orders.total"]}
NO = (cs.ABSENT, None)
TORN = (cs.DAMAGED, "torn")


def rec(seq=1, **more):
    return relfix.canary_record(NEW, OLD, v=2, seq=seq, **more)


def legacy(**more):
    return relfix.canary_record(NEW, OLD, **more)


def live(st):
    return cs.LIVE, st


def told(seq=1, held=False, weight=10, **more):
    return {"release": NEW, "previous": OLD, "started": rec()["started"], "seq": seq, "held": held, "weight": weight, **more}


def never(st, own):
    return False


class Record(unittest.TestCase):
    def test_FIX_every_field_a_reader_takes_is_asked_for(self):
        """C-03: {"release": ...} alone was a canary; every route change of the server then ended in a KeyError."""
        whole = legacy()
        self.assertEqual(cs.wrong(whole), "")
        for name in whole:
            less = {k: v for k, v in whole.items() if k != name}
            self.assertEqual(bool(cs.wrong(less)), not cs.FIELDS.get(name, (0, True))[1], name)
        for name in cs.FIELDS:
            for bad in ({"x": 1}, [], "", -1, True, 1e400, float("nan"), "../x", [1, "2"]):
                if cs.FIELDS[name][0](bad):
                    self.assertIn(name, ("require_traffic", "slo", "source", "reason", "evidence", "secret", "project", "upstream", "held"), (name, bad))
                    continue
                self.assertIn(name, cs.wrong({**whole, name: bad}), (name, bad))
        self.assertIn("step", cs.wrong(legacy(step=2)))                    # two steps: 0 and 1
        self.assertIn("twice", cs.wrong(legacy() | {"release": OLD}))
        for x in (None, 7, "x", [whole]):
            self.assertTrue(cs.wrong(x))

    def test_the_records_of_earlier_releases_are_records(self):
        """0.20 to 0.27: no number, no objective (0.20), and one that was held."""
        for st in (legacy(), {k: v for k, v in legacy().items() if k != "slo"}, legacy(held=HELD), legacy(slo={"error_rate": 0.01}), legacy(t0=None, risk=None)):
            self.assertEqual(cs.read(st), (cs.LIVE, st))

    def test_the_end_is_no_canary_to_an_older_release(self):
        """0.27's reader: a dict with a string "release" in it."""
        end = cs.end(rec(4), "promoted", "t")
        self.assertEqual(cs.read(json.loads(json.dumps(end)))[0], cs.ENDED)
        self.assertNotIn("release", end)
        self.assertEqual(end["seq"], 5)

    def test_what_is_left_to_tell_of_one_that_was_taken_back(self):
        """R15-124: only of a whole record, for what it names is taken away."""
        end = json.loads(json.dumps(cs.end(rec(4), "slow", "t", {"by": "ada", "failed": False})))
        self.assertEqual(cs.read(end)[0], cs.ENDED)
        self.assertNotIn("release", end)
        self.assertEqual(cs.retreat(end), {"canary": rec(4), "by": "ada", "failed": False, "why": "slow"})
        for x in (None, "torn", {}, rec(4), {"ended": 1}, {"ended": {"back": 1}}, {"ended": {"back": {}}}, {"ended": {"back": {"canary": {"release": NEW}}}},
                  cs.end(rec(4), "promoted", "t")):
            self.assertIsNone(cs.retreat(x), x)


class Which(unittest.TestCase):
    def of(self, first, copy, door=None, over=never, beside=None):
        what, st = cs.resolve(first, copy, door, over, *([beside] if beside else []))
        return what, (st or {}).get("seq"), bool((st or {}).get("held")), (st or {}).get("weight")

    def test_one_that_runs(self):
        for first, copy in ((live(rec()), live(rec())), (live(rec()), (cs.HIDDEN, None))):
            self.assertEqual(self.of(first, copy, told())[0], cs.LIVE, (first, copy))
        for first, copy in ((live(rec()), NO), (live(rec()), TORN), (TORN, live(rec())), (NO, live(rec()))):       # both had it
            self.assertEqual(self.of(first, copy, told(), beside=cs.note(rec()))[0], cs.LIVE, (first, copy))
        self.assertEqual(cs.resolve(live(legacy()), NO, {k: v for k, v in told().items() if k not in ("seq", "held", "started")}, never)[0], cs.LIVE)
        self.assertEqual(self.of(NO, NO, {}), (cs.NONE, None, False, None))
        self.assertEqual(self.of(NO, NO, None), (cs.NONE, None, False, None))

    def test_FIX_a_record_that_is_gone_is_no_end(self):
        """C-01."""
        self.assertEqual(self.of(NO, live(rec(3, held=HELD)), told(3, True)), (cs.LIVE, 3, True, 10))
        self.assertEqual(self.of(NO, live(rec(3)), told(3), beside=cs.note(rec(3))), (cs.LIVE, 3, False, 10))

    def test_FIX_one_that_is_alone_may_be_from_before_the_hold(self):
        """A2 of the review of 0.28.0: nothing in it says so, and the door was not told yet. What nobody says is asked of a person."""
        for first, copy in ((live(rec(3)), NO), (live(rec(3)), TORN), (NO, live(rec(3))), (TORN, live(rec(3)))):
            for door in (told(3), None):
                for beside in (None, {"started": rec()["started"], "seq": 4}, {"started": 1, "seq": 3}, [], {"seq": 3}):
                    with self.subTest(first=first[0], copy=copy[0], door=door, beside=beside):
                        self.assertEqual(self.of(first, copy, door, beside=beside), (cs.DOUBT, 3, True, 10))
        self.assertEqual(self.of(live(rec(1)), NO, {})[0], cs.LIVE, "its start was cut off before anybody was sent to it")
        self.assertEqual(self.of(live(rec(2)), NO, {})[0], cs.DOUBT)

    def test_FIX_none_that_can_be_read(self):
        """C-02: the door serves the split, or nobody knows what it serves: it is made again, and held. The door was told of none: gone."""
        for a, b in itertools.product((TORN, NO), repeat=2):
            for door in (told(), None, {}):
                want = {(True, "told"): cs.LOST, (True, "none"): cs.GONE, (True, "unknown"): cs.LOST,
                        (False, "told"): cs.LOST, (False, "none"): cs.NONE, (False, "unknown"): cs.NONE}[
                            TORN in (a, b), "unknown" if door is None else "told" if door else "none"]
                self.assertEqual(self.of(a, b, door)[0], want, (a, b, door))
        self.assertEqual(self.of(NO, (cs.HIDDEN, None), told())[0], cs.NONE)               # the panel cannot tell: it says nothing
        self.assertEqual(self.of(TORN, TORN, told(), lambda st, own: True)[0], cs.ENDED)    # the other records say that it ended

    def test_FIX_the_stricter_of_two(self):
        """C-04: a copy from before the hold, whichever of the files it is, and whatever became of the other."""
        self.assertEqual(self.of(live(rec(2)), live(rec(3, held=HELD))), (cs.LIVE, 3, True, 10))        # cut off after the first write
        self.assertEqual(self.of(live(rec(3, held=HELD)), live(rec(2))), (cs.LIVE, 3, True, 10))
        self.assertEqual(self.of(live(legacy(held=HELD)), live(legacy()))[2], True)
        self.assertEqual(self.of(live(legacy()), live(legacy(held=HELD)))[2], True)
        self.assertEqual(self.of(TORN, live(rec(2)), told(3, True))[0::2], (cs.DOUBT, True))
        self.assertEqual(self.of(TORN, live(rec(2)), told(3, False, 50))[0::2], (cs.DOUBT, True))
        self.assertEqual(self.of(TORN, live(rec(2)), told(3, False, 50))[3], 50, "the share that was served stays")
        self.assertEqual(self.of(TORN, live(legacy()), told(0))[0::2], (cs.DOUBT, True), "0.27 wrote the copy last")
        self.assertEqual(self.of(NO, live(legacy()), {})[0::2], (cs.DOUBT, True))
        self.assertEqual(self.of(TORN, live(legacy(held=HELD)), None)[0::2], (cs.LIVE, True))

    def test_one_that_ended_does_not_come_back(self):
        end = cs.read(cs.end(rec(3), "promoted", "t"))
        for first in (live(rec(3)), live(rec(2)), TORN, NO):
            self.assertEqual(self.of(first, end, told(3))[0], cs.ENDED)
        later = rec(1, started=rec()["started"] + 60)
        self.assertEqual(self.of(live(later), end, told(3))[0], cs.LIVE, "another canary of the same release")
        self.assertEqual(self.of(NO, live(rec(3)), told(3), lambda st, own: not own)[0], cs.ENDED)

    def test_no_mix_of_the_three_loses_a_hold(self):
        """Every pair of files out of one life of a canary, each as it was at some time, torn or gone, and the door as it was told at any
        time: once the hold was in both files and the door knew of it, no reading steps the canary on or ends it."""
        r = random.Random(27)
        for _ in range(4000):
            n = r.randrange(2, 6)
            life = [rec(i, weight=10) for i in range(1, n)] + [rec(n, held=HELD)]
            a, b = (r.choice([live(s) for s in life] + [TORN, NO]) for _ in range(2))
            what, st = cs.resolve(a, b, told(n, True), never)
            self.assertIn(what, (cs.LIVE, cs.DOUBT, cs.LOST), (a, b))
            if st:
                self.assertTrue(st["held"], (a, b))
                self.assertEqual(st["weight"], 10)
                self.assertEqual(cs.wrong(st), "")


class Shares(unittest.TestCase):
    def test_FIX_small_weights(self):
        """N-07, measured with the real proxy: 90 and 10 are served as 89 visitors, 10 visitors, 1 visitor."""
        self.assertEqual(cs.shares(1, 1, 10), [9, 1])
        self.assertEqual(cs.shares(1, 1, 50), [1, 1])
        self.assertEqual(cs.shares(1, 1, 33), [67, 33])
        for stable, canary, percent in itertools.product((1, 2, 3), (1, 2, 3), range(1, 100)):
            w = cs.shares(stable, canary, percent)
            self.assertEqual(sum(w[stable:]) * 100, percent * sum(w), (stable, canary, percent))
            self.assertEqual((len(w), min(w) > 0), (stable + canary, True))


if __name__ == "__main__":
    unittest.main()
