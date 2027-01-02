"""One app that writes too many log lines takes those of all others with it: journald sees one sender, Docker (R14-343).

Seen on a lab server: beside a container that wrote 20,000 lines a second another one kept 41 of its 200, and `pctl logs` showed them as if
that was all there was."""
import contextlib
import json
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import aside  # noqa: E402
import doctor  # noqa: E402
import loglost  # noqa: E402
import pctl  # noqa: E402
import readmodels  # noqa: E402
import samples  # noqa: E402

NOW = 1798224300.0
SYSTEM = "system" + "@"                       # with what follows it, it reads like an address of a person
NOISY, QUIET, DB = "CONTAINER_TAG=paas/shop/production/web", "CONTAINER_TAG=paas/blog/production/web", "CONTAINER_TAG=paas/svc/orders"


class Lost(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.t = Path(t.name)
        self.now, self.said, self.lines, self.asked = NOW, [], [(NOISY, 97), (QUIET, 3)], []
        self.ctx = types.SimpleNamespace(state=self.t)
        self.place = self.t / "journal"
        (self.place / "machine").mkdir(parents=True)
        for m in (mock.patch.object(pctl, "now", lambda: self.now), mock.patch.object(pctl, "run", self.run_), mock.patch.object(loglost, "PLACES", (self.place, self.t / "none")),
                  mock.patch.object(loglost, "UNITS", self.t / "units")):               # not this server's own, where the platform is installed
            m.start()
            self.addCleanup(m.stop)

    def run_(self, cmd, check=True, **kw):
        """journalctl, of journald's own words and of what containers wrote."""
        self.assertEqual(cmd[:6], ["journalctl", "-q", "-r", "--no-pager", "-o", "json"], "without -r Debian's gives other lines")
        self.asked.append(cmd[6:])
        if loglost.DROPPED in cmd:
            since = float(next(a for a in cmd if a.startswith("--since=@"))[9:])
            self.assertIn(loglost.PAST, cmd, "the relay's as well: two values of one field are either")
            out = [{**(msg if isinstance(msg, dict) else {"MESSAGE": msg}), "__REALTIME_TIMESTAMP": str(round(at * 1e6))} for at, msg in reversed(self.said) if at >= since]
        else:
            out = [{k: v, "__REALTIME_TIMESTAMP": "1"} for who, n in self.lines for k, _, v in [who.partition("=")] for _ in range(n)]
        return subprocess.CompletedProcess(cmd, 0, "\n".join(["not a line of json", *map(json.dumps, out)]) + "\n", "")

    def drop(self, at, n, unit="docker.service"):
        self.said.append((NOW + at, f"Suppressed {n} messages from {unit}"))

    def own(self, at, n, who=NOISY, unit="paas-logs.service"):
        """The relay's word on one container."""
        k, _, v = who.partition("=")
        self.said.append((NOW + at, {"MESSAGE": f"[{n} lines of this container are not in the journal]", "PAAS_DROPPED": str(n), k: v, "_SYSTEMD_UNIT": unit}))

    def look(self, at=0.0):
        self.now = NOW + at
        loglost.record(pctl, self.ctx)
        return loglost._record(pctl, self.ctx)["drops"]

    def file(self, at):
        (self.place / "machine" / f"{SYSTEM}c3640a465d444fb794984f20e9f9b555-000000000010e595-{round((NOW + at) * 1e6):016x}.journal").touch()


class Recorded(Lost):
    def test_what_was_dropped_and_who_wrote_most(self):
        self.drop(-40.25, 7568)
        self.drop(-10, 309199, "/system.slice/docker.service")               # as systemd 252 says it
        self.assertEqual(self.look(), [{"ts": NOW - 40.25, "n": 7568}, {"ts": NOW - 10, "n": 309199, "who": NOISY, "share": 0.97}])
        self.assertIn(f"--until=@{int(NOW - 10) + 1}", self.asked[1], "of the lines right before, not of those since")
        self.assertIn("_SYSTEMD_UNIT=docker.service", self.asked[1])

    def test_what_one_container_lost_of_its_own(self):
        """It is known who: nobody is guessed, and the lines before are not read."""
        self.own(-40, 180000)
        self.assertEqual(self.look(), [{"ts": NOW - 40, "n": 180000, "own": NOISY}])
        self.assertTrue(all(loglost.PAST in a for a in self.asked), self.asked)
        self.drop(5, 7568)
        self.own(6, 3, DB)
        self.assertEqual(self.look(60)[1:], [{"ts": NOW + 5, "n": 7568, "who": NOISY, "share": 0.97}, {"ts": NOW + 6, "n": 3, "own": DB}])

    def test_an_app_cannot_say_it_of_itself(self):
        """The field is the relay's; journald says which unit a record is from."""
        self.own(-10, 5, unit="docker.service")
        self.said.append((NOW - 9, {"PAAS_DROPPED": "many", "_SYSTEMD_UNIT": "paas-logs.service"}))
        self.assertEqual(self.look(), [])

    def test_each_is_counted_once(self):
        self.drop(-10.1236, 5)                       # the record has thousandths: before the time itself
        self.assertEqual(len(self.look()), 1)
        self.assertEqual(len(self.look(60)), 1)
        self.drop(70, 6)
        self.assertEqual([d["n"] for d in self.look(120)], [5, 6])
        self.assertEqual(len(self.look(86400 + 60)), 1, "a day later it is no news any more")

    def test_root_looks_every_minute(self):
        self.drop(-10, 5)
        with mock.patch.object(aside, "part", lambda p, ctx, name: contextlib.suppress(Exception)):       # the others need a whole server
            samples._records_for_bridge(pctl, self.ctx)
        self.assertEqual(len(loglost._record(pctl, self.ctx)["drops"]), 1)

    def test_so_many_at_most(self):
        with mock.patch.object(loglost, "KEPT", 3):
            for at in range(0, 300, 60):
                self.drop(at - 1, at + 1)
                self.look(at)
            self.assertEqual([d["n"] for d in self.look(300)], [121, 181, 241])

    def test_other_words_of_the_journal(self):
        self.drop(-10, 12, "paas-watchdog.service")
        self.said += [(NOW - 9, "Suppressed many messages from docker.service"), (NOW - 8, "Suppressed"), (NOW - 7, "Missed 282215 kernel messages")]
        self.assertEqual(self.look(), [])

    def test_a_quiet_server_writes_once_an_hour(self):
        self.look()
        f = self.t / loglost.RECORD
        with mock.patch.object(pctl, "write_atomic", side_effect=AssertionError("written")):
            self.look(60)
            self.look(3500)
        self.look(3700)
        self.assertEqual(json.loads(f.read_text())["looked"], NOW + 3700)

    def test_a_damaged_record(self):
        self.drop(-10, 5)
        for text in ("[]", '{"drops": 7}', '{"drops": [7, {"ts": 1}, {"n": 1}, {"ts": "x", "n": 1}, {"ts": null, "n": 2}], "looked": "yesterday", "begins": "x", "short": 7}'):
            with self.subTest(text=text):
                (self.t / loglost.RECORD).write_text(text)
                self.assertEqual(loglost.marked(pctl, self.ctx, ["2026-12-25T18:44:46+00:00 x"]), ["2026-12-25T18:44:46+00:00 x"])
                self.assertEqual(loglost.findings(pctl, self.ctx), [])
                self.assertEqual([d["n"] for d in self.look()], [5])


class Marked(Lost):
    LINES = ["2026-12-25T18:44:10+00:00 h t[1]: one", "    its second line", "2026-12-25T18:44:16+0000 h t[1]: two", "2026-12-25T18:44:50+00:00 h t[1]: three"]

    def marks(self, *drops, lines=None):
        """`at`: seconds after 18:44:00."""
        self.now = NOW + 600
        (self.t / loglost.RECORD).write_text(json.dumps({"drops": [{"ts": 1798224240.0 + at, "n": n} for at, n in drops]}))
        out = loglost.marked(pctl, self.ctx, lines or self.LINES)
        self.assertEqual([x for x in out if not x.startswith("-- ")], lines or self.LINES)
        return [(i, x.split("dropped ")[1].split(" lines")[0]) for i, x in enumerate(out) if x.startswith("-- lines may be missing here")]

    def test_between_the_lines_where_they_would_be(self):
        self.assertEqual(self.marks((15.4, 7568), (45.5, 309199)), [(2, "7,568"), (4, "309,199")])
        self.assertEqual(self.marks((20, 7568), (45.5, 309199)), [(3, "316,767")], "one line for all of them")

    def test_before_the_first_and_after_the_last(self):
        self.assertEqual(self.marks((5, 1)), [])
        self.assertEqual(self.marks((70, 1)), [(4, "1")], "its newest may be among those")

    def test_its_own_loss_is_in_its_own_log_already(self):
        self.own(-10, 5)
        self.look()
        self.assertEqual(loglost.marked(pctl, self.ctx, self.LINES), self.LINES)

    def test_what_has_no_time(self):
        self.assertEqual(self.marks((20, 1), lines=["-- a text of ours"[3:]]), [])
        self.assertEqual(loglost.marked(pctl, self.ctx, []), [])

    def test_it_names_nobody(self):
        """An account that may see one app reads this."""
        self.drop(-10, 5)
        self.look()
        self.assertNotIn("shop", "".join(loglost.marked(pctl, self.ctx, self.LINES)))

    def test_pctl_logs_and_bridge_show_it(self):
        self.drop(-10, 5)
        self.look()
        with mock.patch.object(readmodels, "app_journal", lambda *a, **k: "-- No entries --\n" + "\n".join(self.LINES)):
            out = pctl.read_logs(self.ctx, "blog", "production", None, 50)
        self.assertEqual((len(out), sum(x.startswith("-- lines may be missing") for x in out)), (5, 1))


class Told(Lost):
    def found(self):
        return [(f["subject"], f["severity"], f["title"], " ".join(f["observations"]), f["actions"][0]["command"]) for f in loglost.findings(pctl, self.ctx)]

    def test_the_app_is_named(self):
        self.drop(-10, 309199)
        self.look()
        (subject, severity, title, saw, cmd), = self.found()
        self.assertEqual((subject, severity, title), ("host:logs", "medium", "Log lines of the apps were dropped: shop/production/web writes too many"))
        self.assertIn("309,199 lines of all containers together", saw)
        self.assertIn("97% of the lines right before were from shop/production/web", saw)
        self.assertEqual(cmd, "pctl logs shop production --service web -n 50")
        r = types.SimpleNamespace(p=pctl, ctx=self.ctx, out=[])
        dict(doctor.CHECKS)["the logs"](r, None, None)
        self.assertEqual([f["title"] for f in r.out], [title])
        self.now = NOW + 86400
        self.assertEqual(self.found(), [])

    def test_one_that_writes_more_than_its_share(self):
        self.own(-50, 1000)
        self.own(-40, 180000)
        self.own(-10, 2000, DB)
        self.look()
        (subject, severity, title, saw, cmd), = self.found()
        self.assertEqual((subject, severity, title), ("host:logs-own", "low", "shop/production/web writes more log lines than are kept"))
        self.assertIn("shop/production/web: 181,000 lines, service orders: 2,000 lines in the last day, the last time at 2026-12-25T18:44:50Z", saw)
        self.assertIn("No other app lost any", saw)
        self.assertEqual(cmd, "pctl logs shop production --service web -n 50")
        self.drop(-5, 7)
        self.look()
        self.assertEqual([f[0] for f in self.found()], ["host:logs-own", "host:logs"], "each by itself")

    def test_a_relay_that_does_not_run(self):
        units = self.t / "units"
        units.mkdir()
        state = ["failed"]
        with mock.patch.object(loglost, "UNITS", units), mock.patch.object(pctl, "cached", lambda ctx, key, ttl, fn: fn()), \
                mock.patch.object(pctl, "run", lambda cmd, **k: subprocess.CompletedProcess(cmd, 3, state[0] + "\n", "")):
            self.assertEqual(self.found(), [], "a server that has none")
            (units / "paas-logs.service").touch()
            (subject, severity, title, _, cmd), = self.found()
            self.assertEqual((subject, severity, title, cmd), ("host:logs-relay", "medium", "The apps' log lines do not reach this server's journal", "systemctl start paas-logs.service"))
            for state[0] in ("active", "activating", ""):                    # "": Bridge's own user was not answered
                self.assertEqual(self.found(), [], state[0])

    def test_a_database_and_what_is_not_the_platforms(self):
        for who, name, cmd in ((DB, "service orders", "journalctl CONTAINER_TAG=paas/svc/orders -n 50"), ("CONTAINER_NAME=my own; box", "my own; box", "journalctl 'CONTAINER_NAME=my own; box' -n 50"),
                               ("CONTAINER_TAG=a/b/c", "a/b/c", "journalctl CONTAINER_TAG=a/b/c -n 50"),
                               ("X=y", "", "journalctl -n 200")):
            self.lines, self.said = [(who, 9)], []
            (self.t / loglost.RECORD).unlink(missing_ok=True)
            self.drop(-10, 5)
            self.look()
            got = self.found()[0]
            self.assertEqual((got[2], got[4]), ("Log lines of the apps were dropped" + (f": {name} writes too many" if name else ""), cmd))

    def test_nobody_is_blamed_where_all_write_much(self):
        self.lines = [(NOISY, 4), (QUIET, 3), (DB, 3)]
        self.drop(-10, 5)
        self.look()
        self.assertEqual(self.found()[0][2], "Log lines of the apps were dropped")

    def test_a_journal_that_holds_hours(self):
        """1 GB is a month on most servers, and an afternoon beside an app that writes much."""
        self.file(-9000)
        self.file(-4000)
        (self.place / "machine" / "system.journal").touch()
        (self.place / "machine" / f"{SYSTEM}00066375ea94e465-d7a69b20d45df907.journal~").touch()
        (self.place / "machine" / f"{SYSTEM}x-y-notahexnumber16c.journal").touch()
        self.look()
        self.assertEqual(self.found(), [], "a server that is hours old")
        for f in (self.place / "machine").glob(f"*{round((NOW - 9000) * 1e6):016x}*"):
            f.unlink()
        self.look(3700)
        (subject, severity, title, saw, cmd), = self.found()
        self.assertEqual((subject, severity, title), ("host:logs-short", "medium", "The logs of this server reach back a few hours only"))
        self.assertIn(f"nothing from before {pctl.iso(NOW - 4000)} is left", saw)
        self.assertIn("97% of the lines looked at were from shop/production/web", saw)
        self.assertEqual(cmd, "pctl logs shop production --service web -n 50")
        self.look(7400)
        self.assertEqual(len(self.found()), 1, "for a day")
        self.now = NOW + 3700 + 86401
        self.assertEqual(self.found(), [])

    def test_one_that_has_its_month_is_well(self):
        self.file(-31 * 86400)
        self.look()
        for f in (self.place / "machine").glob("system@*"):
            f.unlink()
        self.file(-29 * 86400)
        self.look(3700)
        self.assertEqual(self.found(), [])


if __name__ == "__main__":
    unittest.main()
