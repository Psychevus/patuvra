"""Backward rehearsal (pctl/rehearse.py, design 3 of the reassessment): the way back is tried on a copy of the data, and what it
showed counts for every way back afterwards. The copies, the engines and the network run against real ones in
poc/day2-guest.py (case "rehearsal"); here: what is compared, in which order things happen, and who is held by a verdict."""
import contextlib
import json
import os
import subprocess
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from lifecycle import APP, ENV, V1, V2, V3, Sim

import datastate
import fetching
import newvolumes
import pctl as _pctl
import rehearse
import setaside

ASSESS, RENDER = _pctl.assess_risk, _pctl.render_override      # the real ones: the simulator's say "low" and {} for every release


def ok(body, status=200):
    return {"status": status, "body": body if isinstance(body, str) else json.dumps(body)}


class Declaration(unittest.TestCase):
    def test_what_is_accepted(self):
        self.assertEqual(rehearse.check_declaration({}), (None, []))
        self.assertEqual(rehearse.check_declaration({"rehearsal": {}}), ({"paths": [], "ignore": [], "before_deploy": False}, []))
        got, bad = rehearse.check_declaration({"rehearsal": {"paths": ["/a?b=1", "/a?b=1", "/c"], "ignore": ["$.at", "$.items[*].age", "$[0].x-y"], "before_deploy": True}})
        self.assertEqual((got["paths"], got["before_deploy"], bad), (["/a?b=1", "/c"], True, []))

    def test_what_is_not(self):
        for raw, why in ((3, "table"), ({"path": ["/"]}, "table"), ({"paths": "/"}, "paths"), ({"paths": ["a"]}, "paths"), ({"paths": ["/a b"]}, "paths"),
                         ({"paths": ["/a\nHost: x"]}, "paths"), ({"paths": ["/a\n"]}, "paths"), ({"paths": ["/"] * 21}, "paths"), ({"ignore": ["at"]}, "ignore"),
                         ({"ignore": ["$"]}, "ignore"), ({"ignore": ["$.a b"]}, "ignore"), ({"before_deploy": 1}, "true or false")):
            with self.subTest(str(raw)):
                got, bad = rehearse.check_declaration({"rehearsal": raw})
                self.assertIsNone(got)
                self.assertIn(why, bad[0])

    def test_without_paths_it_asks_for_the_health_path_and_the_front_page(self):
        self.assertEqual(rehearse.settings({"meta": {"health_path": "/healthz"}})["paths"], ["/healthz", "/"])
        self.assertEqual(rehearse.settings({"meta": {"health_path": "/"}})["paths"], ["/"])


class Compare(unittest.TestCase):
    def same(self, a, b, c, ignore=()):
        return rehearse.compare(a, b, c, list(ignore))

    def test_text(self):
        self.assertEqual(self.same(ok("25"), ok("25"), ok("25")), {"compared": True, "same": True})
        r = self.same(ok("a\nEUR 25"), ok("a\nEUR 25"), ok("a\nEUR 2500"))
        self.assertEqual((r["same"], r["at"], r["today"], r["after"]), (False, "line 2", "EUR 25", "EUR 2500"))
        r = self.same(ok("a\nb"), ok("a\nb"), ok("a"))
        self.assertEqual((r["same"], r["today"], r["after"]), (False, "b", ""))
        self.assertFalse(self.same(ok("a"), ok("a"), ok("a\nb"))["same"])

    def test_a_line_that_moves_by_itself_says_nothing_and_one_that_stays_does(self):
        a, b = ok("at 10:01\nEUR 25"), ok("at 10:02\nEUR 25")
        self.assertEqual(self.same(a, b, ok("at 10:03\nEUR 25")), {"compared": True, "same": True, "part": True})
        self.assertEqual(self.same(a, b, ok("at 10:03\nEUR 2500"))["today"], "EUR 25")
        self.assertFalse(self.same(ok("1"), ok("2"), ok("3"))["compared"])
        self.assertFalse(self.same(ok("1\n\n"), ok("2\n\n"), ok("3\n\n"))["compared"])      # an empty line is no evidence

    def test_json(self):
        a, b = {"at": 1, "items": [{"n": 1, "age": 5}], "sum": 25}, {"at": 2, "items": [{"n": 1, "age": 5}], "sum": 25}
        self.assertEqual(self.same(ok(a), ok(b), ok({**a, "at": 9})), {"compared": True, "same": True, "part": True})
        r = self.same(ok(a), ok(b), ok({**a, "sum": 2500}))
        self.assertEqual((r["same"], r["at"], r["today"], r["after"]), (False, "$.sum", "25", "2500"))
        aged = {**a, "items": [{"n": 1, "age": 6}]}
        self.assertFalse(self.same(ok(a), ok(b), ok(aged))["same"])
        self.assertTrue(self.same(ok(a), ok(b), ok(aged), ["$.items[*].age"])["same"])
        self.assertTrue(self.same(ok(a), ok(b), ok(aged), ["$.items"])["same"])
        self.assertFalse(self.same(ok(a), ok(b), ok(aged), ["$.item"])["same"])              # not the beginning of a name
        self.assertFalse(self.same(ok(a), ok(b), ok(aged), ["$.items[1].age"])["same"])
        r = self.same(ok(a), ok(a), ok({k: v for k, v in a.items() if k != "sum"}))
        self.assertEqual((r["at"], r["after"]), ("$.sum", "nothing"))
        r = self.same(ok(a), ok(a), ok({**a, "error": "no such column"}))
        self.assertEqual((r["at"], r["today"]), ("$.error", "nothing"))
        self.assertEqual(self.same(ok(a), ok(a), ok("oops"))["after"], "oops")
        self.assertFalse(self.same(ok({"at": 1}), ok({"at": 2}), ok({"at": 3}))["compared"])
        self.assertFalse(self.same(ok([]), ok([]), ok([1]))["same"])                         # an empty list is an answer too

    def test_an_answer_that_is_none_today_is_not_compared_and_one_that_ends_is_a_difference(self):
        self.assertEqual(self.same(ok("", 401), ok("", 401), ok("", 401))["why"], "answers 401 today")
        self.assertFalse(self.same(ok("x"), ok("", 503), ok("x"))["compared"])
        self.assertFalse(self.same({"status": 0, "error": "no answer: refused"}, {"status": 0, "error": "x"}, ok("x"))["compared"])
        self.assertEqual((lambda r: (r["same"], r["today"], r["after"]))(self.same(ok("x"), ok("x"), ok("boom", 500))), (False, "200", "500"))
        self.assertEqual(self.same(ok("x"), ok("x"), {"status": 0, "error": "no answer: reset"})["after"], "no answer: reset")

    def test_the_verdict(self):
        no, yes, other = {"compared": False}, {"compared": True, "same": True}, {"compared": True, "same": False}
        self.assertEqual([rehearse.verdict(r) for r in ([no], [], [no, yes], [yes, other, no])], ["unknown", "unknown", "safe", "unsafe"])


class Fake:
    """A server on which a rehearsal runs: which release is up, and what each start and each request gives."""

    def __init__(self, starts, answers, command=0):
        self.starts, self.answers, self.command = list(starts), list(answers), command
        self.said, self.did, self.up = [], [], None
        self.PctlError = _pctl.PctlError

    def step(self, ctx, stage, text):
        self.said.append(text)

    def compose_cmd(self, project, d, *args):
        return ["docker", "compose", "-p", project, *args]

    def containers(self, labels, jobs=False):
        return []

    def run(self, cmd, **kw):
        rc, out = 0, ""
        if "up" in cmd:
            rc = self.starts.pop(0)
            self.did.append(f"up {self.up}" + (" failed" if rc else ""))
        elif "down" in cmd:
            self.did.append("down")
        elif "run" in cmd:
            rc = self.command
            self.did.append(f"command {self.up}")
        elif "logs" in cmd:
            out = "web-1  | ERROR: no such column: amount\n"
        return SimpleNamespace(returncode=rc, stdout=out, stderr="")

    fmt_bytes = staticmethod(_pctl.fmt_bytes)
    tail_text = staticmethod(_pctl.tail_text)
    redact = staticmethod(_pctl.redact)

    def exec_root(self, ctx):
        return Path("/nowhere")


class Acts(unittest.TestCase):
    """The order of a rehearsal, and what each way it can end is called."""

    def acts(self, starts=(0, 0, 0, 0), answers=("25", "25", "x", "25"), command=None, step=None, volumes=()):
        p, bodies = Fake(starts, answers, command or 0), list(answers)
        spec = lambda rid, meta=None: {"app": APP, "env": ENV, "release": rid, "compose": {"services": {"web": {"image": "x"}}},   # noqa: E731
                                       "env_config": {"wait_timeout": 5, "hosts": ["shop.example.com"]},
                                       "meta": {"route_service": "web", "port": 80, "health_path": "/", **(meta or {})}}

        class Stage(rehearse._Stage):
            network = copy_volume = lambda self, *a: "-".join(a[1:])

            def files(self, s, vols, urls):
                p.up = s["release"][0]
                return Path("/nowhere")

            def address(self, name):
                return "192.0.2.1"

        def get(ip, port, path, host):
            p.did.append("ask")
            b = bodies.pop(0)
            return b if isinstance(b, dict) else ok(b)
        new = spec(V2, {"release_step": {"service": "web", "command": ["migrate"], "timeout": 5}} if step else None)
        new["compose"] = {**new["compose"], "volumes": dict.fromkeys(volumes)}
        fill = mock.patch.object(newvolumes, "fill", side_effect=lambda q, ctx, s, names, labels: names and p.did.append((s["release"][0], names, labels)))
        with mock.patch.object(rehearse, "_get", get), fill:
            res = rehearse._acts(p, SimpleNamespace(), SimpleNamespace(), Stage(p, None, "t"), new, spec(V1))
        return res, p

    def test_the_old_one_twice_the_new_one_and_the_old_one_again(self):
        res, p = self.acts(step=True)
        self.assertEqual(p.did, ["up a", "ask", "down", "up a", "ask", "down", "command b", "up b", "ask", "down", "up a", "ask", "down"])
        self.assertEqual((res["verdict"], res["compared"], res["new"]), ("safe", 1, {"ok": True}))

    def test_a_volume_that_the_new_one_brings_belongs_to_its_user(self):
        """As it will for real (newvolumes): Docker gives root a folder that is empty in the image, and the copy of the new release could not write there."""
        res, p = self.acts(step=True, volumes=("data",))
        mine = ("b", {"data": "production-data"}, {rehearse.LABEL: "t"})
        self.assertEqual(p.did, ["up a", "ask", "down", "up a", "ask", "down", mine, "command b", mine, "up b", "ask", "down", "up a", "ask", "down"])

    def test_another_answer_is_unsafe(self):
        res, _ = self.acts(answers=("25", "25", "x", "2500"))
        self.assertEqual((res["verdict"], res["differences"]), ("unsafe", [{"path": "/", "at": "line 1", "today": "25", "after": "2500"}]))

    def test_an_old_release_that_no_longer_starts_is_unsafe_and_says_why(self):
        res, _ = self.acts(starts=(0, 0, 0, 1))
        self.assertEqual(res["verdict"], "unsafe")
        self.assertIn("no such column: amount", res["why"])

    def test_an_old_release_that_does_not_start_on_the_copy_at_all_proves_nothing(self):
        for starts in ((1,), (0, 1)):
            res, p = self.acts(starts=starts)
            self.assertEqual((res["verdict"], res["new"]), ("unknown", None))
            self.assertNotIn("up b", p.did)

    def test_a_new_release_that_fails_may_have_changed_the_data_all_the_same(self):
        for kw in ({"starts": (0, 0, 1, 0)}, {"starts": (0, 0, 0), "command": 1, "step": True}):
            res, p = self.acts(answers=("25", "25", "2500"), **kw)
            self.assertEqual((res["verdict"], res["new"]["ok"]), ("unsafe", False), kw)
            res, p = self.acts(answers=("25", "25", "25"), **kw)
            self.assertEqual(res["verdict"], "unknown", "that it changed nothing now is no proof for when it starts")
            self.assertIn("did not start on the copy", res["why"])

    def test_nothing_that_could_be_compared_is_not_known(self):
        res, _ = self.acts(answers=("1", "2", "x", "3"))
        self.assertEqual((res["verdict"], res["compared"]), ("unknown", 0))
        self.assertIn("/: every line", res["why"])


class Verdicts(Sim):
    """Who asks for a verdict, and who is held by one."""

    def setUp(self):
        super().setUp()
        self.pctl.capacity_check = lambda *a: {"ok": True, "headroom_pct": 50}
        self.pctl.assess_risk = ASSESS
        self.ran = []

    def rel(self, rid, meta=None):
        return self.release(rid, meta={"migration": {"kind": "none"}, **(meta or {})}, memory="256m", cpus=0.5)

    def verdict(self, verdict, release=V2, against=V1, **more):
        rehearse._keep(self.pctl, self.ctx, {"app": APP, "env": ENV, "release": release, "against": against, "ts": "2026-12-22T10:00:00Z", "verdict": verdict,
                                             "paths": 1, "compared": 1, "differences": [{"path": "/", "today": "25", "after": "2500"}] if verdict == "unsafe" else [], **more})

    def rehearses(self, verdict="unsafe", fails=None):
        def run(p, ctx, new, old, who="cli", within=None):
            self.ran.append((new["release"], old["release"]))
            self.within = within
            if fails:
                raise self.pctl.PctlError(fails)
            self.verdict(verdict, new["release"], old["release"])
        return mock.patch.object(rehearse, "run", run)

    def test_unsafe_holds_a_person_and_the_watchdog_and_the_word_of_the_app_does_not_help(self):
        for r in (V1, V2):
            self.rel(r)
        self.deploy(V1)
        self.deploy(V2)
        self.verdict("unsafe")
        with self.assertRaises(self.pctl.RollbackHeld) as e:
            self.rollback()
        self.assertIn("another answer to /", str(e.exception))
        self.assertNotIn("2500", str(e.exception) + json.dumps(self.events, default=str), "an answer is the app's data")
        self.assertIn("--schema-changed-ok", e.exception.hint)
        self.assertServes(V2)
        self.crash_loop(V2)
        self.watch(2)
        self.assertEqual(len(self.said("rollback.held")), 1)
        self.assertFalse(self.said("rollback.auto"))
        self.rollback(schema_changed_ok=True)
        self.assertServes(V1)

    def test_it_counts_for_every_release_in_between(self):
        for r in (V1, V2, V3):
            self.rel(r)
            self.deploy(r)
        self.verdict("unsafe")                              # V2 changed what V1 reads; V3 came after it
        with self.assertRaises(self.pctl.RollbackHeld):
            self.rollback(to=V1)
        self.rollback()                                     # to V2: nobody said anything about that way
        self.assertServes(V2)

    def test_verdicts_that_cannot_be_read_hold_a_way_back_and_no_deploy(self):
        """R14-63: they were "never tried", and the watchdog went back to a release that does not read the data."""
        for r in (V1, V2, V3):
            self.rel(r)
        self.deploy(V1)
        self.deploy(V2)
        self.assertEqual(setaside.findings(self.pctl, self.ctx), [])
        self.verdict("unsafe")
        f = rehearse.path(self.ctx, APP, ENV)
        for torn in ("", "[]", '{"runs": 7}', '{"runs": [{"rel'):
            with self.subTest(torn=torn):
                f.write_text(torn)
                with self.assertRaisesRegex(self.pctl.RollbackHeld, "tried on copies cannot be read"):
                    self.rollback()
                self.assertIn(f"{APP}/{ENV}", setaside.findings(self.pctl, self.ctx)[0]["title"])
        self.crash_loop(V2)
        self.watch(2)
        self.assertFalse(self.said("rollback.auto"))
        self.assertServes(V2)
        self.deploy(V3)
        self.assertServes(V3)
        self.verdict("safe", V3, V2)
        self.assertFalse(rehearse.lost(self.ctx, APP, ENV))
        self.assertEqual(f.with_name(f.name + ".damaged").read_text(), torn)
        self.assertEqual([x["title"] for x in setaside.findings(self.pctl, self.ctx)], [f"A record of root's was damaged and put aside: {f.name}"])

    def test_safe_loosens_nothing(self):
        self.release(V1, memory="256m", cpus=0.5)
        self.release(V2, memory="256m", cpus=0.5, meta={"migration": {"kind": "destructive"}})
        self.deploy(V1)
        self.verdict("safe")
        self.assertEqual(self.deploy(V2), "awaiting-approval")
        self.assertEqual(rehearse.judge(self.pctl, self.ctx, APP, ENV, {"state": "changed", "changes": ["x"]}, {"release": V1}, [{"release": V2}]),
                         {"state": "changed", "changes": ["x"]})

    def test_an_unsafe_one_waits_for_a_person_and_its_approval_ends_that(self):
        self.rel(V1)
        self.rel(V2)
        self.deploy(V1)
        self.verdict("unsafe")
        self.assertEqual(self.deploy(V2), "awaiting-approval")
        self.assertServes(V1)
        self.assertIn("another answer to /", " ".join(json.loads((self.edir / "pending.json").read_text())["risk"]["reasons"]))
        self.assertEqual(self.deploy(V2, approve=True), "deployed")

    def test_before_deploy_tries_once_and_holds_what_failed(self):
        self.rel(V1)
        self.rel(V2, {"rehearsal": {"paths": [], "ignore": [], "before_deploy": True}})
        with self.rehearses():
            self.deploy(V1)
            self.assertEqual(self.ran, [], "nothing serves yet: there is no way back to try")
            self.assertEqual(self.deploy(V2), "awaiting-approval")
            self.assertEqual(self.deploy(V2), "awaiting-approval")
        self.assertEqual(self.ran, [(V2, V1)])
        self.assertServes(V1)

    def test_before_deploy_goes_on_when_it_worked_when_it_is_not_known_and_when_it_could_not_be_held(self):
        for verdict, fails in (("safe", None), ("unknown", None), (None, "a rehearsal needs 2 GB of free memory")):
            with self.subTest(str(verdict)):
                self.rel(V1)
                self.rel(V2, {"rehearsal": {"paths": [], "ignore": [], "before_deploy": True}})
                self.deploy(V1)
                with self.rehearses(verdict, fails):
                    self.assertEqual(self.deploy(V2), "deployed")
                self.assertServes(V2)
                self.assertEqual(len(self.said("rehearsal.not_held")), 1 if fails else 0)
            self.doCleanups()
            self.setUp()

    def test_others_have_the_platforms_lock_meanwhile(self):
        """It copies the data and starts three instances, minutes in which no other app was deployed, rolled back or healed (R14-162)."""
        self.rel(V1)
        self.rel(V2, {"rehearsal": {"paths": [], "ignore": [], "before_deploy": True}})
        self.deploy(V1)
        free, gate, given = [], threading.Event(), []

        class Turn:
            @contextlib.contextmanager
            def aside(self):
                given.append("free")
                gate.set()
                yield
                given.append("held")
        ahead = fetching.Ahead(self.pctl, Turn())
        with self.rehearses("safe"):
            real = rehearse.run

            def run(*a, **k):
                gate.wait(10)
                free.append(list(given))
                return real(*a, **k)
            with mock.patch.object(rehearse, "run", run):
                self.assertEqual(self.deploy(V2, ahead=ahead), fetching.REHEARSING)
                self.assertServes(V1)
                self.assertFalse((self.edir / "journal.json").exists())
                ahead.wait(10)
                self.assertEqual(self.deploy(V2, ahead=ahead), "deployed")
        self.assertEqual((self.ran, free, given), ([(V2, V1)], [["free"]], ["free", "held"]))
        self.assertEqual(self.within, rehearse.WITHIN)
        self.assertServes(V2)

    def test_one_that_could_not_be_held_is_tried_once_in_a_run(self):
        self.rel(V1)
        self.rel(V2, {"rehearsal": {"paths": [], "ignore": [], "before_deploy": True}})
        self.deploy(V1)
        ahead = fetching.Ahead(self.pctl, SimpleNamespace(aside=contextlib.nullcontext))
        with self.rehearses(None, "a rehearsal needs 2 GB of free memory"):
            self.assertEqual(self.deploy(V2, ahead=ahead), fetching.REHEARSING)
            ahead.wait(10)
            self.assertEqual(self.deploy(V2, ahead=ahead), "deployed")
        self.assertEqual((len(self.ran), len(self.said("rehearsal.not_held"))), (1, 1))

    def test_a_person_who_approved_is_not_asked_to_wait_for_one(self):
        self.rel(V1)
        self.rel(V2, {"rehearsal": {"paths": [], "ignore": [], "before_deploy": True}})
        self.deploy(V1)
        with self.rehearses():
            self.assertEqual(self.deploy(V2, approve=True), "deployed")
        self.assertEqual(self.ran, [])

    def test_the_verdicts_go_with_the_data(self):
        self.rel(V1)
        self.deploy(V1)
        self.verdict("safe")
        self.assertTrue(rehearse.path(self.ctx, APP, ENV).is_file())
        self.assertEqual(os.stat(rehearse.path(self.ctx, APP, ENV)).st_mode & 0o777, 0o600)
        import epochs
        with mock.patch.object(epochs, "ends_with_its_volumes", lambda *a: True):
            self.pctl.destroy(self.ctx, APP, ENV, purge_volumes=True)
        self.assertFalse(rehearse.path(self.ctx, APP, ENV).exists())

    def test_the_words_of_a_dry_run(self):
        self.rel(V1)
        self.rel(V2)
        self.deploy(V1)
        self.deploy(V2)
        self.verdict("unsafe", differences=[], why="release aaaaaaaaaaaa does not start any more: no such column")
        said = datastate.said(self.pctl.schema_check(self.ctx, APP, ENV, self.spec_of(V1)))
        self.assertIn("no such column", said)
        self.assertIn("--schema-changed-ok", said)

    def test_a_person_who_asks_sees_the_answers(self):
        self.verdict("unsafe", seconds=9.1, copied=2**20, new={"ok": True}, not_compared=[{"path": "/me", "why": "answers 401 today"}])
        text = rehearse.human(rehearse.load(self.ctx, APP, ENV)[0])
        for word in ("GOING BACK DOES NOT WORK", "today              25", "after going back   2500", "/me  not compared: answers 401 today"):
            self.assertIn(word, text)

    def test_only_the_newest_verdict_of_a_pair_counts_and_only_twenty_are_kept(self):
        self.verdict("unsafe")
        self.verdict("safe")
        self.assertEqual(rehearse.last(self.ctx, APP, ENV, V2, V1)["verdict"], "safe")
        for _ in range(30):
            self.verdict("safe", V3)
        self.assertEqual(len(rehearse.load(self.ctx, APP, ENV)), rehearse.KEPT)

    def test_what_is_not_copied_is_not_rehearsed(self):
        import services
        spec = {"meta": {"host_dirs": [{"source": "/srv"}]}}
        self.assertIn("directory of this server", rehearse.not_covered(services, self.ctx, [spec]))
        bound = {"meta": {"bindings": {"DB": {"service": "plane"}}}}
        with mock.patch.object(services, "load", lambda ctx, n: {"kind": "supabase"}):
            self.assertIn("plane (supabase)", rehearse.not_covered(services, self.ctx, [bound]))
        with mock.patch.object(services, "load", lambda ctx, n: {"kind": "postgres"}):
            self.assertIsNone(rehearse.not_covered(services, self.ctx, [bound]))

    def test_the_pair_it_takes(self):
        self.rel(V1)
        with self.assertRaises(self.pctl.PctlError) as e:
            rehearse.pair(self.pctl, self.ctx, APP, ENV, None)
        self.assertIn("nothing serves", str(e.exception))
        self.deploy(V1)
        with mock.patch.object(self.pctl, "build_spec", lambda *a: self.spec_of(V1)), self.assertRaises(self.pctl.PctlError) as e:
            rehearse.pair(self.pctl, self.ctx, APP, ENV, None)
        self.assertIn("serves already", str(e.exception))
        bad = {**self.rel(V2), "violations": ["no healthcheck"]}
        with mock.patch.object(self.pctl, "build_spec", lambda *a: bad), self.assertRaises(self.pctl.Blocked):
            rehearse.pair(self.pctl, self.ctx, APP, ENV, None)


class Traces(Sim):
    """What a rehearsal makes, and how it goes."""

    def docker(self, *there):
        """Docker with these rehearsals' things; everything it is asked to remove is kept in self.gone."""
        self.gone = []
        kinds = {"ps": "c", "network": "n", "volume": "v"}

        def run(cmd, check=True, **kw):
            if "--filter" in cmd:
                want = cmd[cmd.index("--filter") + 1]
                ids = [f"{t}-{kinds[cmd[1]]}" for t in there if want in ("label=paas.rehearsal", f"label=paas.rehearsal={t}")]
                return subprocess.CompletedProcess(cmd, 0, "\n".join(ids), "")
            if "rm" in cmd:
                self.gone += [x for x in cmd[2:] if x.endswith(("-c", "-n", "-v")) and not x.startswith("-")]
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return mock.patch.object(self.pctl, "run", run)

    def left(self, tag):
        for base in (self.ctx.run / "secrets", self.pctl.exec_root(self.ctx)):
            (base / tag).mkdir(parents=True)
            base.chmod(0o700)

    def begun(self):
        import jobs
        jobs._own_dir(jobs.mirror_dir(self.ctx))
        rehearse._begun(self.ctx).write_text("{}")

    def test_gc_takes_what_a_killed_one_left_and_nothing_of_one_that_runs(self):
        a = rehearse.PREFIX + "0a"
        self.left(a)
        keep = set()
        with self.docker(a):
            self.assertEqual(rehearse.leftovers(self.pctl, self.ctx, keep), [], "no rehearsal was cut off: Docker is not even asked")
            self.begun()
            with rehearse._alone(self.pctl, self.ctx) as mine:
                self.assertTrue(mine)
                self.assertEqual(rehearse.leftovers(self.pctl, self.ctx, keep), [])
                self.assertEqual((keep, self.gone), ({a}, []))
                with rehearse._alone(self.pctl, self.ctx) as second:
                    self.assertFalse(second)
            got = rehearse.leftovers(self.pctl, self.ctx, set())
        self.assertEqual(self.gone, [f"{a}-c", f"{a}-n", f"{a}-v"])
        self.assertEqual(len(got), 5)
        self.assertFalse((self.ctx.run / "secrets" / a).exists() or (self.pctl.exec_root(self.ctx) / a).exists() or rehearse._begun(self.ctx).exists())

    def test_a_deploy_waits_for_another_rehearsal_and_not_for_ever(self):
        """Two apps that ask for one at the same time: the second went on without, as if it had been tried."""
        gone = threading.Event()

        def other():
            with rehearse._alone(self.pctl, self.ctx):
                started.set()
                gone.wait(10)
        started = threading.Event()
        t = threading.Thread(target=other)
        t.start()
        self.addCleanup(t.join)
        started.wait(10)
        with mock.patch.object(rehearse.time, "sleep", lambda s: gone.wait(0.01)):
            with rehearse._alone(self.pctl, self.ctx, time.monotonic() + 0.05) as mine:
                self.assertFalse(mine)
            threading.Timer(0.05, gone.set).start()
            with rehearse._alone(self.pctl, self.ctx, time.monotonic() + 10) as mine:
                self.assertTrue(mine)

    def test_one_that_a_deploy_waits_for_ends_in_time(self):
        asked = []
        p = SimpleNamespace(PctlError=self.pctl.PctlError, run=lambda argv, check=True, timeout=None: asked.append(timeout), ident="x")
        within = rehearse._Within(p, time.monotonic() + 100, 900)
        within.run(["cp"], timeout=3600)
        within.run(["docker"], check=False)
        within.run(["docker"], timeout=5)
        self.assertEqual((asked[0] <= 100, asked[1] <= 100, asked[2], within.ident), (True, True, 5, "x"))
        with self.assertRaisesRegex(self.pctl.PctlError, "longer than the 15 minutes"):
            rehearse._Within(p, time.monotonic() - 1, 900).run(["cp"])
        self.assertEqual(rehearse._Stage(p, None, "t").left(1800), 1800)
        self.assertLessEqual(rehearse._Stage(p, None, "t", time.monotonic() + 60).left(1800), 60)

    def test_a_sweep_of_one_leaves_the_others(self):
        a, b = rehearse.PREFIX + "0a", rehearse.PREFIX + "0b"
        for t in (a, b):
            self.left(t)
        keys = [self.ctx.run / "svc" / f"{t}_files" / "gateway" for t in (a, b)]          # a copied store's, in a directory of the engine's name
        for k in keys:
            k.mkdir(parents=True)
        with self.docker(a, b):
            rehearse.sweep(self.pctl, self.ctx, a)
        self.assertEqual([k.exists() for k in keys], [False, True])
        self.assertEqual(self.gone, [f"{a}-c", f"{a}-n", f"{a}-v"])
        self.assertTrue((self.ctx.run / "secrets" / b).is_dir())

    def test_whatever_happens_nothing_stays_and_a_verdict_is_only_kept_when_there_is_one(self):
        new, old = (self.release(r, memory="1k", cpus=0.5) for r in (V2, V1))
        for boom in (None, RuntimeError("disk"), KeyboardInterrupt()):
            with self.subTest(repr(boom)):
                seen = {}

                def acts(p, ctx, S, st, *a):
                    seen.update(tag=st.tag, begun=rehearse._begun(ctx).exists())
                    if boom:
                        raise boom
                    return {"verdict": "unsafe", "paths": 1, "compared": 1, "differences": [{"path": "/", "today": "secret 25", "after": "2500"}], "not_compared": [], "new": {"ok": True}}
                self.events.clear()
                with mock.patch.object(rehearse, "_acts", acts), mock.patch.object(rehearse, "sweep") as swept:
                    if boom:
                        with self.assertRaises(type(boom)):
                            rehearse.run(self.pctl, self.ctx, new, old)
                    else:
                        rehearse.run(self.pctl, self.ctx, new, old)
                self.assertTrue(seen["begun"])
                self.assertEqual([c.args[2:] for c in swept.call_args_list], [(), (seen["tag"],)])
                self.assertFalse(rehearse._begun(self.ctx).exists())
                self.assertEqual(len(rehearse.load(self.ctx, APP, ENV)), 1)
                told = self.said("rehearsal.unsafe")
                self.assertEqual(len(told), 0 if boom else 1)
                self.assertNotIn("25", json.dumps([t.get("differ") for t in told]))           # an app's data is in no event

    def test_no_room_no_rehearsal(self):
        new, old = (self.release(r, memory="1g", cpus=0.5) for r in (V2, V1))
        with mock.patch.object(rehearse, "_available", lambda: 2**30), mock.patch.object(rehearse, "_acts") as acts, self.assertRaises(self.pctl.PctlError) as e:
            rehearse.run(self.pctl, self.ctx, new, old)
        self.assertIn("free memory", str(e.exception))
        acts.assert_not_called()
        with mock.patch.object(rehearse.shutil, "disk_usage", lambda d: SimpleNamespace(free=100)), self.docker(), self.assertRaises(self.pctl.PctlError):
            rehearse._Stage(self.pctl, self.ctx, "t").room(81)


class Files(Sim):
    """The Compose files of a rehearsal: the release's own, on the copies, in the closed network, under no label of the platform's."""

    def test_nothing_of_production_is_in_them(self):
        p, ctx = self.pctl, self.ctx
        spec = self.release(V2, memory="256m", cpus=0.5)
        spec["compose"] = {"services": {"web": {"image": "x", "networks": {"front": {"aliases": ["www"]}}, "ports": ["80:80"], "volumes": [{"type": "volume", "source": "data", "target": "/data"}]},
                                        "worker": {"image": "y"}}, "volumes": {"data": {}}, "networks": {"front": {}}}
        spec["meta"].update(bindings={"DATABASE_URL": {"service": "db", "role": "shop_production", "database": "shop_production", "kind": "postgres",
                                                       "scheme": "postgresql"},
                                      "CACHE": {"service": "kv", "role": "shop_production", "database": "0", "kind": "valkey", "inject": "env"},
                                      "PRESS_URL": {"service": "my", "role": "shop_production", "database": "shop_production", "kind": "mariadb", "inject": "env",
                                                    "outputs": {"host": "DB_HOST", "password": "DB_PASSWORD"}}})
        given = {}

        def secrets(ctx_, s, bound=None):
            given.update(project=s["project"], bound=bound)
            s["_secret_keys"], s["_binding_env"] = ["DATABASE_URL"], bound[1]
        spec["env_config"].update(read_only=True, pids=100, secrets_for=["web"], replicas=2)
        kept = json.dumps(spec, default=str, sort_keys=True)
        st = rehearse._Stage(p, ctx, rehearse.PREFIX + "0a")
        with mock.patch.object(p, "materialize_secrets", secrets), mock.patch.object(p, "render_override", RENDER), mock.patch.object(p, "app_environment", lambda *a: {"PAAS_APP": APP}):
            d = st.files(spec, {"data": "copy_data"}, {"db": {"shop_production": ("postgres", "10.0.0.2", "a")}, "kv": {"shop_production": ("valkey", "10.0.0.3", "b")},
                                                          "my": {"shop_production": ("mariadb", "10.0.0.4", "c")}})
        self.assertEqual(json.dumps(spec, default=str, sort_keys=True), kept, "the stored release is not touched")
        self.assertEqual(given, {"project": st.tag, "bound": (
            {"DATABASE_URL": "postgresql://shop_production:a@10.0.0.2:5432/shop_production?sslmode=disable"},
            {"CACHE": "redis://shop_production:b@10.0.0.3:6379/0", "DB_HOST": "10.0.0.4", "DB_PASSWORD": "c"})}, "and each part an app asks for: without its password it did not start")
        comp, over = (json.loads((d / f).read_text()) for f in ("compose.json", "override.json"))
        self.assertEqual(os.stat(d).st_mode & 0o777, 0o700)
        self.assertEqual(comp["volumes"], {"data": {"name": "copy_data", "external": True}})
        self.assertEqual(comp["networks"], {"default": {"name": st.tag, "external": True}})
        self.assertEqual(comp["services"]["web"]["networks"], {"default": {"aliases": ["www"]}})
        self.assertNotIn("ports", comp["services"]["web"])
        self.assertNotIn("networks", over)
        self.assertNotIn("volumes", over)
        for s in over["services"].values():
            self.assertEqual((s["labels"], s["restart"], s["environment"]["PAAS_REHEARSAL"]), ({rehearse.LABEL: st.tag}, "no", "1"))
            self.assertFalse({"networks", "scale", "extra_hosts"} & set(s))
            self.assertEqual(s["cap_drop"], ["ALL"])
        text = json.dumps([comp, over])
        for word in (spec["project"], p.net_name(APP, ENV), p.vol_name(APP, ENV, "data"), "paas-svc-", "journald"):
            self.assertNotIn(word, text)


if __name__ == "__main__":
    unittest.main()
