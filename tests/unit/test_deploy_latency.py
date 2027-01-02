"""tools/bench/deploy_latency.py: what a deploy of the reference app costs, push to the new release answering; and
tools/bench/regress.py: is this release slower than the last one?"""
import contextlib
import importlib.util
import io
import json
import re
import shutil
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]


def tool(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / "bench" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


dl, regress = tool("deploy_latency"), tool("regress")
BUDGET = json.loads((ROOT / "release" / "routine-budget.json").read_text())


class DeployLatency(unittest.TestCase):
    def test_the_reference_apps_image_is_replaced_and_nothing_else(self):
        compose = (ROOT / "examples" / "state" / "apps" / "other" / "compose.yaml").read_text()
        out = dl.set_image(compose, "reg.test/testapp@sha256:" + "a" * 64)
        self.assertIn("    image: reg.test/testapp@sha256:" + "a" * 64 + "\n", out)
        self.assertEqual(out.replace("reg.test/testapp@sha256:" + "a" * 64, "__IMAGE__"), compose)

    def test_a_file_without_an_image_is_refused(self):
        with self.assertRaises(ValueError):
            dl.set_image("services:\n  web:\n    build: .\n", "x")

    def test_a_run_that_was_never_served_counts_as_not_completed(self):
        runs = [{"served_s": 4.0}, {"served_s": 6.0}, {"served_s": None}]
        doc = dl.summary(runs, "here")
        self.assertEqual((doc["completed"], doc["of"], doc["median_s"], doc["slowest_s"]), (2, 3, 5.0, 6.0))
        self.assertIsNone(dl.summary([{"served_s": None}], "here")["median_s"])

    def run_one(self, answers_after: float, ends_after: float | None, limit: float = 60.0) -> dict:
        """One run on a clock of its own: the edge answers with the new version, and the command ends, when told to."""
        now, ended = [100.0], []
        pushed = types.SimpleNamespace(at=None)

        class Deploy:
            returncode = None

            def __init__(self, cmd, **kw):
                self.began = now[0]

            def __enter__(self):
                return self

            def __exit__(self, *a):
                pass

            def poll(self):
                if ends_after is not None and now[0] - self.began >= ends_after:
                    self.returncode = 0
                return self.returncode

            def terminate(self):
                ended.append("terminated")
                self.returncode = -15

        def sh(*cmd, **kw):
            if cmd[:2] == ("git", "push"):
                pushed.at = now[0]
            return types.SimpleNamespace(stdout="reg.test/testapp@sha256:" + "a" * 64)
        state = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, state)
        (state / "apps" / "hello").mkdir(parents=True)
        (state / "apps" / "hello" / "compose.yaml").write_text("services:\n  web:\n    image: x\n")
        a = types.SimpleNamespace(registry="reg.test", testapp="t", state=str(state), app="hello", host="h", limit=limit)
        with mock.patch.object(dl, "sh", sh), mock.patch.object(dl.subprocess, "Popen", Deploy), \
                mock.patch.object(dl.time, "monotonic", lambda: now[0]), \
                mock.patch.object(dl.time, "sleep", lambda s: now.__setitem__(0, now[0] + s)), \
                mock.patch.object(dl, "version_served", lambda host, v: now[0] - pushed.at >= answers_after):
            return {**dl.one(a, 1), "ended": ended}

    def test_the_new_version_is_looked_for_while_the_command_still_runs(self):
        """Up to 0.26 the first look came after the old release had been stopped, about 1.5 s after it was served."""
        got = self.run_one(4.4, 6.0)
        self.assertAlmostEqual(got["served_s"], 4.4, delta=0.11)
        self.assertAlmostEqual(got["deploy_s"], 6.0, delta=0.11)
        self.assertEqual((got["done_s"], got["reconcile_rc"]), (got["deploy_s"], 0))
        late = self.run_one(7.0, 6.0)
        self.assertAlmostEqual(late["done_s"], 7.0, delta=0.11)
        self.assertEqual(late["done_s"], late["served_s"])

    def test_a_command_that_never_ends_is_stopped_and_a_version_never_served_is_said(self):
        got = self.run_one(4.0, None, limit=20)
        self.assertEqual((got["ended"], got["deploy_s"], got["done_s"]), (["terminated"], None, None))
        got = self.run_one(1e9, 3.0, limit=20)
        self.assertEqual((got["served_s"], got["done_s"], got["ended"]), (None, None, []))

    def test_the_median_has_a_budget(self):
        for served, ok in (([5.0, 5.2, 9.0], True), ([5.0, 6.1, 6.2], False), ([None], False)):
            with self.subTest(served):
                self.assertEqual(dl.judge(dl.summary([{"served_s": s} for s in served], "here"), BUDGET)["ok"], ok)

    def test_the_guard_and_a_restore_have_one_too(self):
        guard, pitr = tool("guard_overhead"), tool("pitr_restore")
        api = [{"measure": "api_ping", "overhead_median": 0.2}, {"measure": "api_list", "overhead_median": 0.9},
               {"measure": "cli_run", "overhead_median": 40.0}, {"machine": {}}]
        self.assertTrue(guard.judge(api, BUDGET)["ok"])
        self.assertEqual(guard.judge([*api, {"measure": "api_inspect", "overhead_median": 1.4}], BUDGET)["over"], ["api_inspect"])
        self.assertFalse(guard.judge([{"machine": {}}], BUDGET)["ok"], "nothing was measured")
        times = [{"case": "replay", "seconds": 2.0}, {"case": "base", "seconds": 29.0}, {"machine": {}}]
        self.assertTrue(pitr.judge(times, BUDGET)["ok"])
        self.assertFalse(pitr.judge([*times, {"case": "base", "seconds": 31.0}], BUDGET)["ok"])
        self.assertFalse(pitr.judge([], BUDGET)["ok"])


def measured(deploy=5.0, start=0.06, core=2.0, total=283.0, os_name="ubuntu 24.04", last=None) -> list[dict]:
    """One document of each tool, as a gate writes them. `last`: what the last release's files took for the start of a command, beside this one's."""
    trees = [{"pctl": {"version": {"cpu_s": s, "peak_rss_mb": 25.0}}} for s in (last, start) if s is not None]
    return [{**dl.summary([{"served_s": deploy}], f"one app, {os_name}")}, {"label": f"one app, {os_name}", "core_pct": core},
            {"label": os_name, "trees": trees}, {"label": f"at rest, {os_name}", "platform_total": {"median_mb": total}}]


class Regress(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.dir = Path(t.name)

    def files(self, name, docs) -> list[str]:
        out = []
        for i, d in enumerate(docs):
            out.append(self.dir / f"{name}{i}.json")
            out[-1].write_text(json.dumps(d))
        return list(map(str, out))

    def said(self, *args):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            rc = regress.main(list(args))
        return rc, out.getvalue()

    def install_test(self, now, before=None):
        """As the install test asks: against the evidence of the last release."""
        ev = self.dir / "evidence"
        ev.mkdir(exist_ok=True)
        (ev / "0.26.0.json").write_text(json.dumps({"measurements": measured() if before is None else before}))
        return self.said("--evidence", str(ev), "--version", "0.27.0", *self.files("now", now))

    def upgrade_test(self, now, before=None):
        """As the upgrade test asks: against what the last release took on the same server."""
        return self.said("--before", *self.files("before", measured() if before is None else before), "--now", *self.files("now", now))

    def test_as_before_and_a_little_worse_pass(self):
        for now in (measured(), measured(5.6, 0.068, 2.2, 300), measured(1.0, 0.01, 0.1, 20)):
            self.assertEqual(self.upgrade_test(now)[0], 0)
            self.assertEqual(self.install_test(now)[0], 0)

    def test_each_figure_that_grew_is_named(self):
        for kw, name in (({"deploy": 5.9}, "deploy, median"), ({"start": 0.08}, "start of a command, CPU"), ({"core": 2.6}, "timers at rest"), ({"total": 340}, "memory")):
            with self.subTest(kw):
                rc, out = self.upgrade_test(measured(**kw))
                worse = [ln for ln in out.splitlines() if "MORE THAN 15 % UP" in ln]
                self.assertEqual((rc, len(worse)), (1, 1), out)
                self.assertIn(name, worse[0])

    def test_a_machine_that_is_slower_today_is_no_slower_release(self):
        """R14-359. Gate round 5: a deploy of 6.2 s against 4.9 six days before, a start of 0.07 s against 0.06, on a machine that took a quarter longer for all."""
        rc, out = self.install_test(measured(6.22, 0.071, 2.6, last=0.070), before=measured(4.92, 0.060, 2.0))
        self.assertEqual(rc, 0, out)
        self.assertIn("deploy, median (one app, ubuntu 24.04): 6.22 s, 4.92 in 0.26.0.json, at another time: not judged here", out)
        self.assertIn("start of a command, CPU (ubuntu 24.04): 0.071 cpu_s, 0.07 before", out)

    def test_the_start_of_a_command_is_judged_by_the_last_release_beside_it(self):
        rc, out = self.install_test(measured(start=0.085, last=0.070), before=measured(start=0.085))
        self.assertEqual(rc, 1)
        self.assertIn("start of a command, CPU (ubuntu 24.04): 0.085 cpu_s, 0.07 before, MORE THAN 15 % UP", out)

    def test_memory_is_judged_by_the_evidence(self):
        rc, out = self.install_test(measured(total=340))
        self.assertEqual(rc, 1)
        self.assertIn("platform with engine, memory (at rest, ubuntu 24.04): 340 mb, 283.0 before, MORE THAN 15 % UP", out)

    def test_a_deploy_is_compared_until_the_command_was_over_and_until_it_answers(self):
        """0.25.0 and 0.26.0 wrote the former as the median: what it is called now must not hide a slower deploy."""
        def one(served, done):
            return [{**dl.summary([{"served_s": served, "done_s": done}], "one app, ubuntu 24.04")}, *measured()[1:]]
        for now, rc, worse in (((4.0, 5.2), 0, 0), ((4.0, 6.2), 1, 1), ((5.0, 5.2), 1, 1), ((5.0, 6.2), 1, 2)):
            with self.subTest(now):
                got = self.upgrade_test(one(*now), before=one(4.0, 5.0))
                self.assertEqual((got[0], got[1].count("MORE THAN")), (rc, worse))
        self.assertEqual(self.upgrade_test(one(4.0, 6.2), before=measured())[0], 1)

    def test_noise_on_a_small_figure_is_no_regression(self):
        self.assertEqual(self.upgrade_test(measured(start=0.029, core=0.7), before=measured(start=0.02, core=0.5))[0], 0)

    def test_a_figure_that_is_lost_on_the_way_is_no_pass(self):
        rc, out = self.upgrade_test([d for d in measured() if "core_pct" not in d])
        self.assertEqual(rc, 1)
        self.assertIn("timers at rest (one app, ubuntu 24.04): 2.0 pct before, NOT MEASURED NOW", out)

    def test_the_last_release_is_the_newest_one_before_this(self):
        ev = self.dir / "evidence"
        ev.mkdir()
        for v in ("0.9.0", "0.26.0", "0.27.0", "0.28.0", "notes"):
            (ev / f"{v}.json").write_text("{}")
        self.assertEqual(regress.previous(ev, "0.27.0").stem, "0.26.0")
        self.assertIsNone(regress.previous(ev, "0.9.0"))

    def test_nothing_to_compare_is_not_a_pass(self):
        self.assertEqual(self.said("--evidence", str(self.dir), "--version", "0.27.0", *self.files("none", [{}]))[0], 1)
        self.assertEqual(self.install_test(measured(os_name="debian 12"))[0], 1)
        self.assertEqual(self.install_test(measured(), before=[])[0], 1)
        self.assertEqual(self.install_test([{}])[0], 1)
        self.assertEqual(self.upgrade_test([{}], before=[{}])[0], 1)

    def test_one_way_of_asking_or_the_other(self):
        files = self.files("a", measured())
        for args in (files, ["--before", *files], ["--now", *files], ["--evidence", "x", "--version", "1.0.0", "--before", *files, "--now", *files, "--", *files]):
            with self.subTest(args[:1]), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                self.said(*args)

    def test_a_figure_that_is_new_is_said_and_passes(self):
        rc, out = self.install_test(measured(), before=[d for d in measured() if "core_pct" not in d])
        self.assertEqual(rc, 0)
        self.assertIn("timers at rest (one app, ubuntu 24.04): 2.0 pct, not measured before", out)

    def test_the_released_evidence_has_every_kind_of_figure(self):
        """What the tools write today must be found under the names the last release's evidence has."""
        got = regress.figures(json.loads((ROOT / "release" / "evidence" / "0.25.0.json").read_text())["measurements"])
        for name in ("deploy, median", "start of a command, CPU", "start of a command, memory", "platform with engine, memory"):
            self.assertEqual(len([k for k in got if k.startswith(name)]), 4 if name.startswith("platform") else 2, name)

    def test_the_gate_has_the_last_release_beside_this_one(self):
        """Without its files the start of a command would be compared with nothing, and without its figures nobody would compare a deploy."""
        gate = (ROOT / "poc" / "release-gate.sh").read_text()
        groups = re.findall(r"^(?:PAAS_POC_OS=\S+ )?group (\S+) \S+ (.*)$", gate, re.M)
        self.assertEqual({n: ('--compare-with "$PREV"' in a, '--upgrade-from "$PREV"' in a) for n, a in groups if not n.startswith("lost")},
                         {"ubuntu": (True, False), "debian": (True, False), "upgrade": (False, True), "upgrade-debian": (False, True)})
        up = (ROOT / "poc" / "upgrade-test-guest.sh").read_text()
        steps = re.findall(r'^ *step ".*"\s+(\S.*)$', up, re.M)      # some stand in an `if`: the way from an older release is a part of its own
        order = [steps.index(s) for s in ("apps_in_use", "speed before", "upgrade_under_load", "as_fast_as_before")]
        self.assertEqual(order, sorted(order))
