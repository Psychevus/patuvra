"""What a takeover has to know before it moves anything, and what it has to say of the data and the backups it brings
(the review of 0.27.0: H-01, H-03, H-04).

H-01  A fence command that ended with 0 and that nothing checked was taken for good enough: the promotion went on without
      --force, said "NOT confirmed", and two servers could write. A request is not an answer.
H-03  "At most about two minutes of writes" is true of a database whose log is replayed on the standby. A volume is a copy of up
      to a quarter of an hour ago, a Supabase plane comes from last night's backup, and what no backup takes comes up empty.
H-04  After a takeover Bridge showed the lost server's backups as this one's until the next hourly audit, and its newest
      snapshot counted as this server's backup."""
from __future__ import annotations

import contextlib
import json
import sys
import time
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "pctl"), str(Path(__file__).resolve().parent)]
import backupstate  # noqa: E402
import cmd_platform  # noqa: E402
import datasafety  # noqa: E402
import fencing  # noqa: E402
import intel  # noqa: E402
import pctl  # noqa: E402
import plainwords  # noqa: E402
import readmodels  # noqa: E402
import standby as sb  # noqa: E402
import standbycare as care  # noqa: E402
import standbyrole as role  # noqa: E402
import standbystores as stores  # noqa: E402
import test_standby as ts  # noqa: E402

NAMES = ["main", "shop"]
PROMOTE = sb.promote
setUpModule = ts.setUpModule


class Standby(unittest.TestCase):
    """The fixture of test_standby: a standby that heard its primary last a quarter of an hour ago."""
    def setUp(self):
        ts.ResumablePromote.setUp(self)
        for n in NAMES:
            f = self.inc / "state/services" / n / "service.json"
            f.write_text(json.dumps(json.loads(f.read_text()) | {"last_backup": {"ts": "2026-12-30T02:00:00Z", "ok": True}}))

    def go(self, p, svc=None, start=False, **kw):
        kw.setdefault("probe", False)
        return PROMOTE(svc or ts.FakeSvc(p, NAMES), p, self.ctx, "PROMOTE", incoming=self.inc, etc=self.t / "etc", start=start,
                          authorized=self.ak, **kw)

    def exe(self, name: str, body: str) -> str:
        f = self.t / name
        f.write_text("#!/bin/sh\n" + body + "\n")
        f.chmod(0o755)
        return str(f)

    def fence(self, check: str | None = None, command: str = "exit 0") -> None:
        for etc in (self.t / "etc", self.t / "own-etc"):              # where a promotion reads it, and where the status does
            etc.mkdir(exist_ok=True)
            (etc / "standby-fence.json").write_text(json.dumps({"command": [self.exe("off", f"touch {self.t}/asked\n{command}")],
                                                                "check": [self.exe("is-off", check)] if check else None}))

    def moved(self, p) -> list:
        """Everything that changes something outside the journal."""
        return [c for c in p.calls if c[0] in ("systemctl", "docker", "rsync") and not {"inspect", "show", "ps"} & set(c)]

    def status(self, p) -> dict:
        return sb.standby_status(ts.FakeSvc(p, NAMES), p, self.ctx, self.inc)

    def titles(self, p) -> list:
        return [f["title"] for f in self.status(p)["findings"]]


class NothingProved(Standby):
    def test_FIX_an_exit_of_0_that_nothing_checked_promotes_nothing(self):
        self.fence()
        p = ts.FakeP()
        with self.assertRaisesRegex(sb.StandbyError, "no check.*two servers that write.*--force --reason"):
            self.go(p)
        self.assertEqual(self.moved(p), [])
        self.assertFalse((self.t / "asked").exists(), "a promotion that cannot go on powers nobody off")
        self.assertIsNone(sb.promotion(self.inc))
        self.assertIn("paas-standby", self.ak.read_text())
        self.assertTrue(sb.waiting(self.inc), "this server follows the primary as before")

    def test_the_command_ends_with_1(self):
        """`pctl standby promote` turns it into the platform's own error, which every command ends with 1 for."""
        self.fence()
        p = ts.FakeP()
        args = types.SimpleNamespace(action="promote", plan=False, confirm="PROMOTE", force=False, reason="", host=None, when_handed_over=False)
        asked = []
        with mock.patch.object(sb, "promote", lambda *a, **kw: asked.append(kw) or self.go(p, **{k: kw[k] for k in ("force", "reason", "who")})), \
                mock.patch.object(pctl, "locked", lambda *a, **kw: contextlib.nullcontext()), mock.patch.object(cmd_platform, "pctl", pctl), \
                mock.patch.object(care, "tell_bridge", lambda *a: None):
            with self.assertRaisesRegex(pctl.PctlError, "no check"):
                cmd_platform.cmd_standby(self.ctx, args, print, "admin", "me")
            args.reason = "it is off"
            with self.assertRaisesRegex(pctl.PctlError, "give both"):
                cmd_platform.cmd_standby(self.ctx, args, print, "admin", "me")
            args.force, said = True, []
            with self.assertRaisesRegex(pctl.PctlError, "not complete"):             # nothing was booted here
                cmd_platform.cmd_standby(self.ctx, args, lambda r, text: said.append(text), "admin", "me")
        self.assertEqual([k["force"] for k in asked], [False, True])
        self.assertIn("went past, for it is off: the fence command has no check", said[0])
        self.assertIn("what came, and how old it is:\n  main: its log is replayed here", said[0])

    def test_a_check_that_vanished_since_the_plan_is_no_check(self):
        """The rule stands where the answer is read, not only where the plan is made."""
        self.fence(check="exit 0")
        p = ts.FakeP()
        with mock.patch.object(fencing, "fence_other", lambda *a: {"fenced": True, "outcome": "unconfirmed"}), \
                self.assertRaisesRegex(sb.StandbyError, "nothing was moved"):
            self.go(p)
        self.assertEqual(self.moved(p), [])
        self.assertIsNone(sb.promotion(self.inc))

    def test_the_plan_and_the_doctor_say_it_before_anybody_needs_it(self):
        self.fence()
        p = ts.FakeP()
        svc = ts.FakeSvc(p, NAMES)
        plan = sb.plan_promote(svc, p, self.ctx, self.inc, probe=False, etc=self.t / "etc")
        self.assertTrue(any("no check" in b for b in plan["blockers"]))
        self.assertIn("A takeover would stop at its fence command", self.titles(p))
        self.fence(check="exit 0")
        self.assertEqual(sb.plan_promote(svc, p, self.ctx, self.inc, probe=False, etc=self.t / "etc")["blockers"], [])
        self.assertNotIn("A takeover would stop at its fence command", self.titles(p))
        r = fencing.set_fence_command(p, self.ctx, [str(self.t / "off")])
        self.assertIn("a takeover stops at it", r["note"])
        self.assertNotIn("note", fencing.set_fence_command(p, self.ctx, [str(self.t / "off")], [str(self.t / "is-off")]))

    def test_a_server_without_a_fence_command_goes_the_way_it_always_went(self):
        p = ts.FakeP()
        r = self.go(p)
        self.assertEqual((r["fencing"], r["override"]), ("none", None))


class Confirmed(Standby):
    def test_FIX_the_check_is_asked_until_the_provider_is_done(self):
        """A server is off some seconds after the request for it: asked once, the check said "still on" and the takeover stopped."""
        self.fence(check=f"echo x >> {self.t}/n; test $(wc -l < {self.t}/n) -ge 3 || {{ echo still on; exit 4; }}")
        p = ts.FakeP()
        with mock.patch.object(fencing, "CHECK_EVERY", 0.01):
            r = self.go(p)
        self.assertEqual((r["fencing"], r["fence"]["outcome"], r["override"]), ("stonith", "confirmed", None))
        self.assertEqual((self.t / "n").read_text().count("x"), 3)

    def test_a_check_that_never_says_yes_ends_and_nothing_moved(self):
        self.fence(check="echo still on; exit 4")
        p = ts.FakeP()
        clock = [0.0]
        own = types.SimpleNamespace(**{**vars(time), "monotonic": lambda: clock[0], "sleep": lambda s: clock.__setitem__(0, clock[0] + s)})
        with mock.patch.object(fencing, "time", own):
            with self.assertRaisesRegex(sb.StandbyError, r"check exited 4, asked 37 time\(s\) in 180 s.*still on.*nothing was moved"):
                self.go(p)
        self.assertEqual(self.moved(p), [])


class SomebodyTakesTheRisk(Standby):
    def test_FIX_who_when_and_why_are_recorded_and_the_doctor_shows_them(self):
        self.fence()
        p = ts.FakeP()
        r = self.go(p, force=True, who="ops@host", reason="  power cut in\n hall 2, seen dark by the technician ")
        self.assertEqual(r["fencing"], "stonith-unconfirmed")
        o = r["override"]
        self.assertEqual((o["by"], o["reason"]), ("ops@host", "power cut in hall 2, seen dark by the technician"))
        self.assertTrue(pctl.parse_iso(o["at"]))
        self.assertTrue(any("nothing confirmed that the old primary stopped" in x for x in o["risks"]))
        ev = [kv for k, kv in self.ctx.events if k == "standby.unsafe_override"]
        self.assertEqual([(e["by"], e["reason"]) for e in ev], [("ops@host", o["reason"])])
        for state in ("data-promoted", "done"):
            j = json.loads(sb.journal_path(self.inc).read_text()) | {"status": state}
            got = [f for f in care.findings({"incoming": str(self.inc), "promotion": j}) if "nothing proved" in f["title"]]
            self.assertEqual([f["severity"] for f in got], ["high"], state)
            self.assertIn("ops@host", got[0]["observations"][0])
            self.assertIn("power cut in hall 2", got[0]["observations"][0])

    def test_no_reason_is_said_too(self):
        self.fence()
        r = self.go(ts.FakeP(), force=True)
        self.assertIsNone(r["override"]["reason"])
        self.assertIn("none was given", care.past_a_check({"override": r["override"], "fencing": r["fencing"]})[0]["observations"][0])
        self.assertEqual([kv["reason"] for k, kv in self.ctx.events if k == "standby.unsafe_override"], ["none was given"])

    def test_a_promotion_that_went_past_nothing_has_no_such_finding(self):
        self.fence(check="exit 0")
        self.go(ts.FakeP())
        self.assertEqual(care.past_a_check(sb.promotion(self.inc)), [])


class StoppedBeforeAnythingMoved(Standby):
    def stop(self):
        self.fence(command="exit 7", check="exit 0")
        p = ts.FakeP()
        with self.assertRaisesRegex(sb.StandbyError, "exited 7"):
            self.go(p)
        return p

    def test_FIX_the_standby_goes_on_following(self):
        """Up to 0.27 its journal stayed: nothing was kept warm any more, although nothing had been moved."""
        p = self.stop()
        self.assertTrue(sb.waiting(self.inc))
        self.assertNotIn("_promotion", sb.warm(ts.FakeSvc(p, NAMES), p, self.ctx, incoming=self.inc))
        self.assertIn("A takeover was asked for here and stopped before anything moved", self.titles(p))
        self.assertIn("standby.promotion_stopped", [k for k, _ in self.ctx.events])

    def test_FIX_the_next_try_asks_again_whether_the_primary_is_up(self):
        """It went on as a promotion that had begun, and those ask no more: a primary that was back was taken over."""
        p = self.stop()
        f = role.stopped_path(self.inc)
        f.write_text(json.dumps(json.loads(f.read_text()) | {"epoch": time.time() - 60}))
        ts.heard(self.inc, 5)
        self.fence(check="exit 0")
        with self.assertRaisesRegex(sb.StandbyError, "heard from 5 s ago"):
            self.go(p)
        self.assertNotIn("A takeover was asked for here and stopped before anything moved", self.titles(p), "it is heard from again: what was asked before is of no use now")

    def test_FIX_one_that_was_cut_off_while_it_asked_is_no_promotion(self):
        self.fence(check="exit 0")
        p = ts.FakeP()

        def killed(*_a):
            raise KeyboardInterrupt
        with mock.patch.object(fencing, "fence_other", killed), self.assertRaises(KeyboardInterrupt):
            self.go(p)
        self.assertEqual(sb.promotion(self.inc)["done"], [])
        ts.heard(self.inc, 5)
        with self.assertRaisesRegex(sb.StandbyError, "heard from 5 s ago"):
            self.go(p)                                       # nothing had begun, so the primary that is back is seen
        ts.heard(self.inc, 900)
        svc = ts.FakeSvc(p, NAMES)
        self.assertNotIn("_promotion", sb.warm(svc, p, self.ctx, incoming=self.inc), "the timer goes on by itself")
        self.assertIsNone(sb.promotion(self.inc))
        self.assertIn("cut off", json.loads(role.stopped_path(self.inc).read_text())["why"])
        r = self.go(p, svc)
        self.assertFalse(r["resumed"])
        self.assertFalse(role.stopped_path(self.inc).exists(), "it took over: nothing is left of the try before")

    def test_one_that_fenced_the_old_primary_is_only_ever_finished(self):
        self.fence(check="exit 0")
        p = ts.FakeP(fail_on=lambda a: a[:2] == ["systemctl", "disable"])
        with self.assertRaises(Exception):
            self.go(p)
        self.assertEqual(sb.promotion(self.inc)["done"], ["fence"])
        svc = ts.FakeSvc(p, NAMES)
        self.assertEqual(sb.warm(svc, p, self.ctx, incoming=self.inc)["_promotion"]["state"], "refused")
        (self.t / "asked").unlink()
        r = self.go(p, svc)
        self.assertTrue(r["resumed"])
        self.assertFalse((self.t / "asked").exists(), "asked once, confirmed once")

    def test_an_unreadable_journal_is_not_taken_for_one_that_began_nothing(self):
        self.assertTrue(role.begun({"status": "running", "unreadable": True, "done": []}))
        self.assertTrue(role.begun({"status": "data-promoted", "done": []}))
        self.assertFalse(role.begun({"status": "running", "done": []}))
        self.assertFalse(role.begun(None))


class WhatComesAndHowOld(Standby):
    def setUp(self):
        super().setUp()
        self.now = time.time()
        at = pctl.iso
        ts.heard(self.inc, 900, name="alpha", streams={
            "wal/main": {"ok": True, "ts": at(self.now - 930), "good": at(self.now - 930)},
            "wal/shop": {"ok": False, "ts": at(self.now - 905), "good": at(self.now - 7000)},
            "volumes/shop_uploads": {"ok": True, "ts": at(self.now - 1500)},
            "volumes/shop_empty": {"ok": False, "ts": at(self.now - 905)}})
        for v in ("shop_uploads", "shop_empty"):
            (self.inc / "volumes" / v).mkdir(parents=True)
        d = self.inc / "state/services/plane"
        d.mkdir()
        (d / "service.json").write_text(json.dumps({"name": "plane", "kind": "supabase", "last_backup": {"ts": "2026-12-30T02:00:00Z", "ok": True}}))
        (self.inc / "facts").mkdir()
        (self.inc / "facts/facts.json").write_text(json.dumps({"v": 1, "not_copied": ["shop: the volume shop_cache is in no backup and is not copied here"]}))

    def test_FIX_the_plan_names_every_store_with_its_source_and_age(self):
        p = ts.FakeP()
        plan = sb.plan_promote(ts.FakeSvc(p, NAMES), p, self.ctx, self.inc, probe=False, now=self.now)
        got = {r["store"]: (r["way"], r["age"] and round(r["age"], -1)) for r in plan["stores"]}
        self.assertEqual(got["main"], ("replayed", 930))
        self.assertEqual(got["shop"], ("replayed", 7000), "a copy that failed 5 minutes ago is no copy of 5 minutes ago")
        self.assertEqual(got["shop_uploads"], ("copied", 1500), "a primary before 0.28 says when it copied, not when the last good one was")
        self.assertEqual(got["shop_empty"], ("copied", None))
        self.assertEqual(got["shop_cache"], ("nothing", None))
        self.assertEqual(got["plane"][0], "backup")
        self.assertEqual(set(got), {"main", "shop", "shop_uploads", "shop_empty", "plane", "shop_cache"})

    def test_the_result_says_what_was_found_in_each(self):
        p, vols = ts.FakeP(), self.t / "vols"
        for v, files in (("shop_uploads", ("a", "b/c")), ("shop_empty", ())):
            (vols / v / "b").mkdir(parents=True)
            for f in files:
                (vols / v / f).write_text("x")
        p.volumes = {v: str(vols / v) for v in ("shop_uploads", "shop_empty")}
        r = self.go(p)
        rows = {x["store"]: x for x in r["stores"]}
        self.assertEqual((rows["shop_uploads"]["files"], rows["shop_empty"]["files"]), (2, 0))
        self.assertEqual(rows["main"]["last_write"], "2026-12-12T20:00:00Z")
        said = [stores.line(x) for x in r["stores"]]
        self.assertTrue(any("shop_empty" in x and "EMPTY" in x for x in said), said)
        self.assertEqual(sb.promotion(self.inc)["stores"], r["stores"], "it stands in the record, for whoever asks later")

    def test_each_way_is_said_in_words(self):
        def row(**kw):
            return {"store": "x", "kind": "files", "way": "copied", "as_of": "2026-12-30T10:00:00Z", "age": 1500, "said": "files changed after that", **kw}
        for r, words in ((row(), "a copy, as of 2026-12-30T10:00:00Z (25 min old). Files changed"),
                         (row(way="replayed", age=61), "its log is replayed here, as of 2026-12-30T10:00:00Z (61 s old)"),
                         (row(way="backup", age=40000), "from its backup, as of 2026-12-30T10:00:00Z (11 h old)"),
                         (row(as_of=None, age=None), "taken at a time nobody recorded"),
                         (row(way="nothing", as_of=None, said="in no backup"), "x: it comes up EMPTY (in no backup)"),
                         (row(files=0), "EMPTY: no file in it"), (row(files=3), "; 3 files")):
            self.assertIn(words, stores.line(r))

    def test_the_heartbeat_says_when_the_last_good_copy_was(self):
        """`ts` is of the last try, also of one that failed."""
        self.assertEqual(stores.stamp(1_800_000_000), "2027-01-15T08:00:00Z")
        self.assertIsNone(stores.stamp(None))
        self.assertIsNone(stores.taken({"a": {"ok": False, "ts": "2026-12-30T10:00:00Z"}}, "a"))
        self.assertEqual(stores.taken({"a": {"ok": False, "ts": "x", "good": "2026-12-30T09:00:00Z"}}, "a"), "2026-12-30T09:00:00Z")


class WhoseBackup(Standby):
    RUN = {"ts": "2026-12-30T02:10:00Z", "ok": True, "status": "ok", "snapshot": "abc"}
    KIT = {"ts": "2026-12-01T00:00:00Z", "digests": {"a": "1"}}

    def record(self, **more):
        f = self.ctx.state / backupstate.BACKUP_STATUS
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(json.dumps({"run": self.RUN, "kit": self.KIT, "restore_test": {"ts": "2026-12-28T03:00:00Z", "ok": True}, **more}))

    def after(self) -> dict:
        return json.loads((self.ctx.state / backupstate.BACKUP_STATUS).read_text())

    def test_FIX_the_record_that_came_along_is_the_other_servers(self):
        self.record()
        self.assertEqual(backupstate.from_a_copy(pctl, self.ctx, "alpha"), self.RUN)
        for d in (self.after(), json.loads(backupstate.backup_ledger(self.ctx).read_text())):        # what Bridge shows, and what root judges
            self.assertNotIn("run", d)
            self.assertNotIn("restore_test", d)
            self.assertEqual((d["inherited"]["from"], d["inherited"]["run"], d["kit"]), ("alpha", self.RUN, self.KIT))

    def test_one_that_had_taken_over_itself_and_made_none(self):
        self.record(run=None, inherited={"from": "alpha", "run": self.RUN})
        backupstate.from_a_copy(pctl, self.ctx, "beta")
        self.assertEqual((self.after()["inherited"]["from"], self.after()["inherited"]["run"]), ("alpha", self.RUN))

    def test_FIX_no_surface_counts_it_as_this_servers(self):
        self.record()
        backupstate.from_a_copy(pctl, self.ctx, "alpha")
        p = types.SimpleNamespace(backup_record=lambda ctx: self.after() | {"snapshots": {"newest": pctl.iso()}}, now=time.time)
        self.assertIsNone(readmodels.backup_age_h(p, self.ctx), "the newest snapshot in the repository is the lost server's")
        bk = {"configured": True, "target": {"where": "off-server"}, "last_run": None, "last_complete": None, "inherited": self.after()["inherited"]}
        bk["safety"] = datasafety.judge(bk, {"databases": 2})
        self.assertEqual((bk["safety"]["level"], bk["safety"]["safe"], bk["safety"]["severity"]), ("never", False, "high"))
        for said in (bk["safety"]["said"], plainwords.backups(bk), " ".join(intel._last_backup(bk, None)[0]["observations"])):
            self.assertIn("alpha", said)
            self.assertIn("2026-12-30T02:10:00Z", said)
        self.assertEqual([(f["severity"], f["title"]) for f in intel._last_backup(bk, None)], [("high", "No backup of this server's own since it took over")])

    def test_a_server_that_took_over_from_nobody_is_told_what_it_was_told(self):
        bk = {"configured": True, "target": {}, "last_complete": None}
        self.assertEqual(datasafety.judge(bk)["title"], "No successful backup recorded")
        self.assertEqual(intel._last_backup(bk, None)[0]["severity"], "medium")

    def test_its_first_complete_backup_ends_it_and_one_with_a_gap_does_not(self):
        self.record()
        backupstate.from_a_copy(pctl, self.ctx, "alpha")
        with mock.patch.object(pctl, "record_backup_facts", lambda ctx: None):
            backupstate.backup_note(pctl, self.ctx, "run", ok=False, status="partial")
            self.assertIn("inherited", self.after())
            backupstate.backup_note(pctl, self.ctx, "verify", ok=True)
            self.assertIn("inherited", self.after())
            backupstate.backup_note(pctl, self.ctx, "run", ok=True, status="ok")
        self.assertNotIn("inherited", self.after())

    def test_the_promotion_does_it_and_asks_for_a_backup_of_its_own(self):
        ts.heard(self.inc, 900, name="alpha")
        (self.inc / "state/backup").mkdir(parents=True)
        self.record()
        p = ts.FakeP()
        p.boot = lambda ctx: {"started": [], "failed": [], "recovered": []}
        r = self.go(p, start=True)
        self.assertEqual(self.after()["inherited"]["from"], "alpha")
        self.assertEqual(r["backups"], {"last_of_the_old_primary": self.RUN["ts"], "own": None})
        self.assertTrue(any(x.startswith("sudo pctl backup run") and self.RUN["ts"] in x for x in r["next"]), r["next"])
        self.assertIn(["systemctl", "start", "--no-block", "paas-audit.service"], p.calls)


if __name__ == "__main__":
    unittest.main()
