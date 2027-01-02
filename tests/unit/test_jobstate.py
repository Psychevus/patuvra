"""What a scheduled job may not do again (pctl/jobstate.py): the rule alone, against a plain book of everything that happened."""
import json
import random
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import jobstate as js  # noqa: E402

BASE = 29_949_300                                    # 2026-12-11 03:00 UTC


def iso(m):
    import datetime as dt
    return dt.datetime.fromtimestamp(m * 60, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def rec(result, slot=None, run=None, at=None, **kw):
    return {"ts": iso(slot if at is None else at), "result": result, **({"run": run} if run else {}), "slot": iso(slot) if slot is not None else None, **kw}


class Rule(unittest.TestCase):
    def test_a_start_uses_its_slot_and_stays_open_until_it_ends(self):
        st = js.new()
        js.fold(st, rec("started", BASE, "0a0a0a0a", container="c"))
        self.assertTrue(js.used(st, BASE))
        self.assertEqual(st["open"]["0a0a0a0a"]["container"], "c")
        for end in js.RAN:
            one = js.parse(js.dump(st))
            js.fold(one, rec(end, BASE, "0a0a0a0a"))
            self.assertEqual((one["open"], js.used(one, BASE), js.retry(one, BASE + 5)), ({}, True, None), end)

    def test_only_one_that_never_started_gives_its_slot_back(self):
        st = js.new()
        js.fold(st, rec("started", BASE, "0a0a0a0a"))
        js.fold(st, rec("not_started", BASE, "0a0a0a0a"))
        self.assertFalse(js.used(st, BASE))
        self.assertEqual([js.retry(st, BASE + n) for n in (0, 1, 60, 61)], [None, BASE, BASE, None])
        ran = js.new()                               # and not one that another run had used before
        js.fold(ran, rec("ok", BASE, "0b0b0b0b"))
        js.fold(ran, rec("not_started", BASE))
        self.assertTrue(js.used(ran, BASE))
        self.assertIsNone(js.retry(ran, BASE + 1))

    def test_five_tries_and_their_distances(self):
        st, at, tried = js.new(), BASE, []
        js.fold(st, rec("not_started", BASE, at=BASE))
        for m in range(BASE, BASE + 200):
            if (slot := js.retry(st, m)) is not None:
                self.assertEqual(slot, BASE)
                tried.append(m - at)
                at = m
                js.fold(st, rec("not_started", BASE, at=m))
        self.assertEqual(tried, list(js.RETRY_AFTER))
        self.assertTrue(js.used(st, BASE), "after the last try its slot is used")

    def test_the_same_record_twice_counts_once(self):
        st = js.new()
        for _ in range(js.RETRY_MAX + 2):
            js.fold(st, rec("not_started", BASE, "0a0a0a0a"))
        self.assertFalse(js.used(st, BASE))
        self.assertEqual(len(st["tries"][str(BASE)]["ids"]), 1)

    def test_the_file_stays_small_and_forgets_to_the_safe_side(self):
        st = js.new()
        for n in range(20_000):                      # a job that runs every quarter of an hour, for more than half a year
            js.fold(st, rec("started", BASE + 15 * n, f"{n:08x}"))
            js.fold(st, rec("ok", BASE + 15 * n, f"{n:08x}"))
        self.assertLess(len(js.dump(st)), 20_000)
        self.assertTrue(all(js.used(st, BASE + 15 * n) for n in range(20_000)))
        self.assertFalse(js.used(st, BASE + 15 * 20_000))
        self.assertFalse(js.used(st, BASE + 15 * 19_999 - 1), "near the end each slot is told apart")
        self.assertTrue(js.used(st, BASE + 1), "far back what lies between counts as used")

    def test_what_is_not_whole_is_refused(self):
        st = js.new()
        js.fold(st, rec("started", BASE, "0a0a0a0a"))
        js.fold(st, rec("not_started", BASE + 1))
        good = json.loads(js.dump(st))
        self.assertEqual(js.parse(js.dump(st)), st)
        bad = [{**good, "v": 2}, {**good, "floor": None}, {**good, "floor": True}, {**good, "spans": [[5, 3]]}, {**good, "spans": [[1, 5], [4, 9]]},
               {**good, "spans": [[1]]}, {**good, "spans": "x"}, {**good, "open": []}, {**good, "open": {"x": {"run": "x"}}}, {**good, "last": "1"},
               {**good, "open": {"0a0a0a0a": {"run": "0b0b0b0b"}}}, {**good, "tries": {"x": {"ids": ["a"], "first": 1, "at": 1}}}, {**good, "host": 5},
               {**good, "tries": {"5": {"ids": [], "first": 1, "at": 1}}}, {**good, "tries": {"5": {"ids": ["a"], "first": "1", "at": 1}}}, [], None, 5]
        for b in [*map(json.dumps, bad), "", "{", "[" * 100_000, *(json.dumps({k: v for k, v in good.items() if k != d}) for d in good)]:
            with self.subTest(b[:60]), self.assertRaises(js.Damaged):
                js.parse(b)

    def test_a_history_alone_speaks_for_no_slot_it_does_not_name(self):
        lines = [json.dumps(rec("ok", BASE + n, f"{n:08x}")) for n in range(0, 100, 10)] + [json.dumps(rec("not_started", BASE + 91))]
        st, ended = js.replay(lines, BASE + 500, alone=True)
        self.assertEqual(len(ended), 10)
        self.assertEqual([js.used(st, BASE + m) for m in (-9999, 0, 5, 90, 91, 92)], [True, True, True, True, False, False])
        self.assertEqual(js.retry(st, BASE + 93), BASE + 91, "what never started is still tried again")
        self.assertEqual(js.parse(js.dump(st)), st)
        beside, _ = js.replay(lines, BASE + 500)
        self.assertFalse(js.used(beside, BASE + 5), "beside a kept state only what it names counts")
        end, _ = js.replay([*lines, '{"ts": "2026-1'], BASE + 500, alone=True)
        self.assertEqual([js.used(end, BASE + m) for m in (95, 500, 501)], [True, True, False], "its newest line is torn: up to now")
        self.assertEqual(js.replay([], BASE, alone=True)[0], js.new())
        ahead, _ = js.replay([*lines, json.dumps(rec("ok", BASE + 9000, "0f0f0f0f"))], BASE + 500, alone=True)
        self.assertEqual([js.used(ahead, BASE + m) for m in (95, 8999, 9000)], [False, False, True],
                         "a run of a clock that was ahead closes its own slot, not the weeks before it")

    def test_a_floor_takes_waiting_tries_with_it(self):
        st = js.new()
        js.fold(st, rec("not_started", BASE))
        js.raise_floor(st, BASE + 10)
        self.assertEqual((st["tries"], js.used(st, BASE), js.used(st, BASE + 11), js.retry(st, BASE + 2)), ({}, True, False, None))


class Book:
    """The oracle: everything that ever happened, kept for ever, and the rule said once more without ranges, floors or files."""

    def __init__(self):
        self.began, self.open, self.never = set(), {}, {}

    def may(self, slot):
        return slot not in self.began and len(self.never.get(slot, ())) < 5 and slot not in self.open.values()


class AgainstTheBook(unittest.TestCase):
    def test_a_random_life_never_gives_a_used_slot_away(self):
        """Clocks that jump, runs that end or never start, histories cut back and torn, states lost and merged: what the book calls used, the
        state calls used too. The other way round (a free slot that is refused) is the side on which it may err."""
        for seed in range(25):
            rnd, st, book, lines, now = random.Random(seed), js.new(), Book(), [], BASE
            for n in range(400):
                now += rnd.choice((1, 1, 1, 1, 15, 60, -30, -3000 if rnd.random() < .05 else 1))
                slot, run, what = now - rnd.choice((0, 0, 0, 1, 7, 40)), f"{seed:02x}{n:06x}", rnd.random()

                def note(r):
                    js.fold(st, r)
                    lines.append(json.dumps(r))
                if what < .55 and len(book.open) < 3 and not js.used(st, slot):
                    self.assertTrue(book.may(slot), (seed, n))
                    note(rec("started", slot, run, now))
                    book.open[run] = slot
                elif what < .85 and book.open:
                    run = rnd.choice(sorted(book.open))
                    slot, never = book.open.pop(run), rnd.random() < .4
                    note(rec("not_started" if never else rnd.choice(js.RAN), slot, run, now))
                    if never:
                        book.never.setdefault(slot, []).append(run)
                    else:
                        book.began.add(slot)
                elif what < .9 and not js.used(st, slot):
                    note(rec("not_started", slot, None, now))
                    book.never.setdefault(slot, []).append(n)
                elif what < .93:                               # cut back by its size, with a line torn now and then
                    del lines[:-120]
                    if lines and rnd.random() < .3:
                        lines[rnd.randrange(len(lines))] = '{"torn'
                elif what < .95 and not book.open and lines:   # an open run whose record is cut off is Docker's to tell (jobs.at_large)
                    made, _ = js.replay(lines, now, alone=True)
                    if all(js.used(made, s) for s in book.began if s > now):       # one that ran while the clock was ahead and whose record
                        st = made                                                  # is lost as well: nothing that is left can know it
                elif what < .98:
                    st = js.merge(js.parse(js.dump(st)), *js.replay(lines, now))
                    st = js.parse(js.dump(st))
                self.assertLessEqual(book.open.keys(), st["open"].keys(), (seed, n))
                for extra in st["open"].keys() - book.open.keys():     # the line of its end is torn: Docker knows no such container any more
                    note(rec("uncertain", js.minute_of(st["open"][extra]["slot"]), extra, now))
                for s in {*book.began, *book.open.values()}:
                    self.assertTrue(js.used(st, s), (seed, n, s))
                for m in (now, now + 1, now + 5):
                    if (again := js.retry(st, m)) is not None:
                        self.assertTrue(book.may(again), (seed, n))


if __name__ == "__main__":
    unittest.main()
