"""Review of 0.27.0, group E: what the release evidence's check accepted although it proves nothing.

It took evidence with no measurement in it, with a budget whose verdict was false, with a Debian that was an Ubuntu, with
one good result written down twice, with a suite's record that says of no suite it is, and it ended in a traceback where a
count was a text. Every test here starts from what the gate of 0.27.0 really measured, sealed as this tree would seal it."""
from __future__ import annotations

import contextlib
import copy
import importlib.util
import io
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "release"))
sys.path.insert(0, str(ROOT / "tests" / "unit"))
import evidence as ev  # noqa: E402
import evfix  # noqa: E402
import measured  # noqa: E402
from evfix import NAMES, SEALED  # noqa: E402

JUDGED = {"deploy-latency": ("budget",), "footprint": ("budget",), "footprint-bridge": ("budget",), "routine": ("budget",),
          "guard": ("lines", -1, "budget"), "pitr": ("lines", -1, "budget")}


def load(name: str, path: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def named(e: dict) -> dict:
    return {**copy.deepcopy(e), "measurements": evfix.measurements(), "format": 4, "attempts": {}}


class Case(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        """A tree that asks for what this one asks for, with the steps and checks 0.27.0 had."""
        t = tempfile.TemporaryDirectory()
        cls.addClassCleanup(t.cleanup)
        cls.root, cls.sealed = Path(t.name), named(SEALED)
        shutil.copytree(ROOT / "release/evidence/0.27.0", cls.root / ev.EVIDENCE_DIR / "0.27.0")
        for f in (measured.FOOTPRINT_BUDGET, measured.ROUTINE_BUDGET):
            shutil.copyfile(ROOT / f, cls.root / f)
        m = json.loads((ROOT / ev.SUITES_FILE).read_text())
        for name, s in m["suites"].items():
            s["steps"] = [ev.step_key(s["key"], x) for x in SEALED["suites"][name]["steps"]]
        cls.manifest = m
        (cls.root / ev.SUITES_FILE).write_text(json.dumps(m))
        tests = [{"name": r["test"], "where": place, "checks": r["checks"], **({} if r["checks"] else {"kind": "measurement"})}
                 for place, run in (("host", "host-ubuntu"), ("poc", "poc-ubuntu")) for r in SEALED["realistic"][run]]
        for t_ in tests:
            t_["checks"] = min([t_["checks"], *(r["checks"] for rs in SEALED["realistic"].values() for r in rs if r["test"] == t_["name"])])
        (cls.root / "tests/realistic").mkdir(parents=True)
        (cls.root / "tests/realistic/manifest.json").write_text(json.dumps({"tests": tests}))

    def setUp(self):
        self.e = copy.deepcopy(self.sealed)

    def wrong(self, e=None) -> list[str]:
        return ev.problems(self.e if e is None else e, "0.27.0", self.root, SEALED["digest"])

    def measurement(self, name: str) -> dict:
        return next(m for m in self.e["measurements"] if m["name"] == name)

    def verdict(self, name: str) -> dict:
        at = self.measurement(name)
        for k in JUDGED[re.sub("-(ubuntu|debian)$", "", name)]:
            at = at[k]
        return at


class TheWaysTheReleaseNames(Case):
    """R15-40. Which upgrades were tried is said on a page of the release: the seal holds it to what the gate did."""

    def ways(self, frm):
        f = self.root / ev.UPGRADES_FILE
        f.write_text(json.dumps({"to": "0.27.0", "systems": {"": {"os": "Ubuntu 24.04", "machine": "x86_64"}}, "from": frm})); self.addCleanup(f.unlink)
        return self.wrong()

    def test_CONTROL_the_way_the_gate_went(self):
        self.assertEqual(self.ways({"0.25.0": {"how": "gate"}}), [])

    def test_FIX_another_one(self):
        self.assertEqual([x.partition(":")[0] for x in self.ways({"0.26.0": {"how": "gate"}})], ["upgrade", "upgrade-debian"])

    def test_FIX_one_without_evidence(self):
        (said,) = self.ways({"0.25.0": {"how": "gate"}, "0.24.0": {"how": "way", "evidence": "release/evidence/none.json"}})
        self.assertIn("from 0.24.0 to 0.27.0", said)


class Measurements(Case):
    def test_CONTROL_what_the_gate_of_0_27_0_measured_is_accepted(self):
        self.assertEqual(self.wrong(), [])

    def test_FIX_each_measurement_that_is_missing_is_named(self):
        """E-01. Without any of them the evidence was accepted."""
        for name in NAMES:
            with self.subTest(name):
                e = {**self.sealed, "measurements": [m for m in self.sealed["measurements"] if m["name"] != name]}
                self.assertEqual(self.wrong(e), [f"{name}: was not measured"])
        self.assertEqual(len(self.wrong({**self.sealed, "measurements": []})), 16)
        self.assertEqual(self.wrong({**self.sealed, "measurements": None}), ["measurements is not a list"])

    def test_FIX_a_measurement_is_there_once_and_under_its_own_name(self):
        self.e["measurements"].append(self.e["measurements"][0])
        self.assertEqual(self.wrong(), ["deploy-latency-debian: measured twice in one evidence"])
        del self.e["measurements"][-1]["name"]                                       # one object: both have lost it
        self.assertEqual(self.wrong(), ["measurements[0]: does not say what it is (name)", "measurements[16]: does not say what it is (name)",
                                        "deploy-latency-debian: was not measured"])
        self.e = copy.deepcopy(self.sealed)
        self.measurement("guard-ubuntu")["name"] = "guard-arch"
        self.assertEqual(self.wrong(), ["measurements[7]: guard-arch is no measurement of the gate", "guard-ubuntu: was not measured"])

    def test_FIX_one_machines_figures_do_not_stand_for_the_others(self):
        a, b = self.measurement("footprint-debian"), self.measurement("footprint-ubuntu")
        a["name"], b["name"] = b["name"], a["name"]
        got = " | ".join(self.wrong())
        self.assertIn("footprint-debian: was taken on kernel 6.8.0-147-generic, and its machine ran 6.1.0-59-amd64", got)
        self.assertIn("footprint-ubuntu: says it is from 'fresh install, one app, at rest, debian 12', not from ubuntu 24.04", got)

    def test_FIX_the_state_a_footprint_is_about(self):
        self.measurement("footprint-bridge-debian")["state"] = "at-rest"
        self.assertEqual(self.wrong(), ["footprint-bridge-debian: was taken in the state at-rest, not bridge-open"])


class Budgets(Case):
    def test_FIX_a_verdict_of_false_is_no_pass(self):
        """E-02, as the review tried it."""
        for name in (n for n in NAMES if re.sub("-(ubuntu|debian)$", "", n) in JUDGED):
            with self.subTest(name):
                self.e = copy.deepcopy(self.sealed)
                self.verdict(name)["ok"] = False
                self.assertEqual(self.wrong(), [f"{name}: budget.ok says false, and the figures say true"])
                self.verdict(name)["ok"] = 1
                self.assertEqual(self.wrong(), [f"{name}: budget.ok is not a verdict (int 1)"])

    def over(self, name: str, change) -> str:
        self.e = copy.deepcopy(self.sealed)
        change(self.measurement(name))
        return " | ".join(self.wrong())

    def test_FIX_a_figure_over_its_limit_is_none_either_whatever_the_verdict_says(self):
        def runs(m):
            for r in m["runs"]:
                r["served_s"] = r["done_s"] = 7.5
            m["median_s"] = m["slowest_s"] = m["done_median_s"] = 7.5
        got = self.over("deploy-latency-ubuntu", runs)
        self.assertIn("deploy-latency-ubuntu: median_s is 7.5, over its limit of 6", got)
        self.assertIn("deploy-latency-ubuntu: budget.ok says true, and the figures say false", got)

        def platform(m):
            m["components"]["platform"]["median_mb"] = 180.0
        got = self.over("footprint-debian", platform)
        self.assertIn("footprint-debian: platform is 180.0, over its limit of 100", got)
        self.assertIn("footprint-debian: platform: its verdict was over 84.4, and 180.0 was measured", got)

        def bridge(m):
            m["units"]["paas-console-broker"] = 90.0                               # the sum nobody made again
        self.assertIn("footprint-bridge-ubuntu: bridge is ", self.over("footprint-bridge-ubuntu", bridge))

        def ping(m):
            m["lines"][0].update(guard_median=2.0, overhead_median=round(2.0 - m["lines"][0]["direct_median"], 3))
        self.assertIn("guard-debian: budget.over says [], and it is ['api_ping']", self.over("guard-debian", ping))

        def slow(m):
            m["lines"][2]["seconds"] = 61
        self.assertIn("pitr-ubuntu: slowest_s is 61, over its limit of 30", self.over("pitr-ubuntu", slow))

        def cpu(m):
            u = m["units"]["paas-watchdog"]
            u["cpu_s"] = u["costs"][0]["cpu_s"] = 0.6
        self.assertIn("routine-debian: core_pct is ", self.over("routine-debian", cpu))

        def cpu_and_share(m):
            cpu(m)
            m["core_pct"] = round(sum(100 * u["cpu_s"] / u["every_s"] for u in m["units"].values()), 2)
        self.assertIn("routine-debian: paas-watchdog cpu_s is 0.6, over its limit of 0.32", self.over("routine-debian", cpu_and_share))

    def test_FIX_a_figure_that_was_made_smaller_than_its_lines(self):
        for name, change, said in (
                ("deploy-latency-debian", lambda m: m.update(median_s=1.0), "median_s is 1.0, and the runs come to 3.98"),
                ("deploy-latency-debian", lambda m: m["runs"].pop(), "completed=5 of=5 with 4 run(s)"),
                ("deploy-latency-debian", lambda m: m["runs"][1].update(reconcile_rc=1), "ended with 1"),
                ("guard-debian", lambda m: m["lines"][0].update(overhead_median=0.001), "the two medians differ by 0.217"),
                ("guard-debian", lambda m: m["lines"].pop(1), "api_inspect was not measured"),
                ("pitr-debian", lambda m: m["lines"].pop(2), "no restore of 256 MiB from WAL"),
                ("pitr-debian", lambda m: m["lines"][0].update(rows_ok=False), "not every row came back"),
                ("routine-ubuntu", lambda m: m.update(core_pct=0.1), "and the timers come to"),
                ("routine-ubuntu", lambda m: m["units"]["paas-jobs"]["costs"][0].update(failed="exit 1"), "failed (exit 1)"),
                ("routine-ubuntu", lambda m: m["units"].pop("paas-audit"), "paas-audit cpu_s was not measured"),
                ("footprint-ubuntu", lambda m: m["units"].update({"paas-docker-guard": 0.0}), "nothing of it runs"),
                ("footprint-ubuntu", lambda m: m["timers_peak_mb"].update({"paas-jobs": None}), "timer:paas-jobs was not measured"),
                ("footprint-ubuntu", lambda m: m["components"]["platform"].update(median_mb=float("nan")), "platform.median_mb is not a measured number (float nan)"),
                ("routine-ubuntu", lambda m: m["start"].update(peak_mb=True), "start.peak_mb is not a measured number (bool True)"),
                ("startup-ubuntu", lambda m: m["trees"][-1]["pctl"]["version"].update(rc=[1]), "ended with [1]"),
                ("unit-memory-debian", lambda m: m.pop("why"), "no unit was measured, and why is not said")):
            with self.subTest(said):
                self.assertIn(said, self.over(name, change))

    def test_FIX_a_run_that_is_there_again_is_no_other_run(self):
        """A6 of the review of 0.28.0: five copies of the run in the middle have the same median, and were five deploys."""
        def copies(m):
            m["runs"] = [copy.deepcopy(next(r for r in m["runs"] if r["served_s"] == m["median_s"])) for _ in m["runs"]]
            m["slowest_s"], m["done_median_s"] = m["median_s"], m["runs"][0]["done_s"]

        def fewer(m):
            m["runs"] = sorted(m["runs"], key=lambda r: abs(r["served_s"] - m["median_s"]))[:3]
            m.update({"of": 3, "completed": 3, "slowest_s": max(r["served_s"] for r in m["runs"]), "done_median_s": sorted(r["done_s"] for r in m["runs"])[1]})
        for name, change, said in (
                ("deploy-latency-ubuntu", copies, "is there 5 times"),
                ("deploy-latency-ubuntu", lambda m: m["runs"][0].update(version=m["runs"][4]["version"]), "is there 2 times"),
                ("deploy-latency-ubuntu", lambda m: m["runs"][0].pop("version"), "does not say which one it is"),
                ("deploy-latency-ubuntu", lambda m: m["runs"][0].update(version=" "), "does not say which one it is"),
                ("deploy-latency-ubuntu", lambda m: m["runs"][0].update(version=7), "does not say which one it is"),
                ("deploy-latency-ubuntu", fewer, "3 deploys were timed, and 5 have to be"),
                ("guard-ubuntu", lambda m: m["lines"].insert(0, {**m["lines"][1], "guard_median": 9.0}), "the call api_inspect is there 2 times"),
                ("guard-ubuntu", lambda m: m["lines"][0].update(measure=None), "the call does not say which one it is"),
                ("pitr-ubuntu", lambda m: m["lines"].append({**m["lines"][0], "seconds": 0.1}), "is there 2 times"),
                ("pitr-ubuntu", lambda m: m["lines"][0].update(mib="64"), "mib is not a measured number"),
                ("startup-ubuntu", lambda m: m["trees"].append(copy.deepcopy(m["trees"][0])), "is there 2 times"),
                ("startup-ubuntu", lambda m: m["trees"][0].pop("tree"), "the tree does not say which one it is")):
            with self.subTest(name=name, said=said):
                self.assertIn(said, self.over(name, change))

    def test_FIX_the_times_of_a_deploy_belong_together(self):
        def line(**kw):
            return lambda m: m["runs"][1].update(kw)
        for change, said in ((line(done_s=-50), "done_s is not a measured number"), (line(done_s=float("inf")), "done_s is not a measured number"), (line(push_s=None), "push_s is not a measured number"),
                             (line(done_s=0.5), "that is no run"), (line(push_s=200.0), "that is no run"), (line(deploy_s=90.0), "that is no run"),
                             (lambda m: m.update(slowest_s=0), "slowest_s is 0, and the runs come to"), (lambda m: m.update(done_median_s=1.0), "done_median_s is 1.0, and the runs come to"),
                             (lambda m: m.pop("slowest_s"), "slowest_s is missing")):
            with self.subTest(said=said):
                self.assertIn(said, self.over("deploy-latency-ubuntu", change))

    def test_deploys_that_took_the_same_time_are_as_many_as_they_are(self):
        """The control: equal times are no copies, the version says whose they are."""
        def even(m):
            for r in m["runs"]:
                r.update({k: m["runs"][0][k] for k in ("push_s", "deploy_s", "served_s", "done_s")})
            tool = load("b_deploy", "tools/bench/deploy_latency.py")
            m.update(tool.summary(m["runs"], m["where"]))
            m["budget"] = tool.judge(m, json.loads((self.root / measured.ROUTINE_BUDGET).read_text()))
        even(self.measurement("deploy-latency-ubuntu"))
        self.assertEqual(self.wrong(), [])

    def test_FIX_a_verdict_by_another_limit(self):
        self.assertEqual(self.over("pitr-debian", lambda m: m["lines"][-1]["budget"].update(limit_s=300)),
                         "pitr-debian: slowest_s: its verdict was by a limit of 300, and this tree's is 30")
        self.assertIn("speaks of other figures", self.over("routine-debian", lambda m: m["budget"]["checks"].pop()))

    def test_the_tools_own_verdict_and_this_one_agree_on_what_was_measured(self):
        """Two calculations that do not know each other: tools/bench/*.py judge() and measured.py, on every figure moved
        across its limit too."""
        foot, rout = (json.loads((self.root / f).read_text()) for f in (measured.FOOTPRINT_BUDGET, measured.ROUTINE_BUDGET))
        tools = {"footprint": (load("b_foot", "tools/bench/footprint.py"), foot), "footprint-bridge": (load("b_foot", "tools/bench/footprint.py"), foot),
                 "deploy-latency": (load("b_deploy", "tools/bench/deploy_latency.py"), rout), "guard": (load("b_guard", "tools/bench/guard_overhead.py"), rout)}
        with contextlib.suppress(ImportError):                                      # `resource`: not on Windows
            tools["routine"] = load("b_routine", "tools/bench/routine.py"), rout
        limits, seen = measured.budgets(self.root), set()
        for part in (1.0, 1.7, 40.0):
            for name in NAMES:
                kind = re.sub("-(ubuntu|debian)$", "", name)
                if kind not in tools:
                    continue
                mod, budget = tools[kind]
                doc = grown(next(m for m in self.sealed["measurements"] if m["name"] == name), part)
                verdict = mod.judge(doc["lines"], budget) if kind == "guard" else mod.judge(doc, budget)
                if kind == "guard":
                    doc["lines"][-1]["budget"] = verdict
                else:
                    doc["budget"] = verdict
                got = measured.problems(self.manifest["measurements"][name], doc, limits)
                self.assertEqual(verdict["ok"], got == [], f"{name} x{part}: {verdict} {got}")
                self.assertFalse(any("verdict" in x or "says" in x for x in got), got)
                seen.add((kind, verdict["ok"]))
        self.assertLessEqual({(k, ok) for k in tools for ok in (True, False)}, seen)


def grown(doc: dict, part: float):
    """The same measurement on a slower and fatter platform: every figure times part, what is worked out of them again."""
    def scale(v, key=""):
        if isinstance(v, dict):
            return {k: scale(x, k) for k, x in v.items() if k != "budget"} | ({"budget": {}} if "budget" in v else {})
        if isinstance(v, list):
            return [scale(x, key) for x in v]
        keep = isinstance(v, bool) or not isinstance(v, (int, float)) or key in ("n", "of", "completed", "samples", "every_s", "rc", "reconcile_rc", "processes")
        return v if keep else round(v * part, 3)
    d = scale(doc)
    for x in d.get("lines") or []:
        if "overhead_median" in x:
            x["overhead_median"] = round(x["guard_median"] - x["direct_median"], 3)
    for x in d.get("runs") or []:
        x["done_s"] = round(max(x["served_s"], x["push_s"] + x["deploy_s"]), 3)
    if "done_median_s" in d:
        d["done_median_s"], d["slowest_s"] = sorted(x["done_s"] for x in d["runs"])[len(d["runs"]) // 2], max(x["served_s"] for x in d["runs"])
    if "core_pct" in d:
        d["core_pct"] = round(sum(100 * u["cpu_s"] / u["every_s"] for u in d["units"].values()), 2)
    if "bridge_mb" in d:
        d["bridge_mb"] = round(sum(d["units"].get(u, 0) for u in ("paas-console", "paas-console-broker", "paas-hostctl")), 1)
    return d


class Machines(Case):
    def test_FIX_a_debian_that_was_an_ubuntu(self):
        """E-03."""
        self.e["guests"]["install-debian"] = self.e["guests"]["install-ubuntu"]
        got = self.wrong()
        self.assertIn("install-debian: ran on Ubuntu 24.04.5 LTS, and has to run on Debian GNU/Linux 12", got)
        self.assertTrue(any(x.startswith("routine-debian: was taken on kernel 6.1.0-59-amd64, and its machine ran 6.8.0") for x in got), got)
        self.e = copy.deepcopy(self.sealed)
        self.e["guests"]["upgrade-debian"] = self.e["guests"]["upgrade"]                    # nothing was measured on that one
        self.assertEqual(self.wrong(), ["upgrade-debian: ran on Ubuntu 24.04.5 LTS, and has to run on Debian GNU/Linux 12"])

    def test_FIX_another_version_or_processor(self):
        for k, v, said in (("os", "Ubuntu 24.10", "ran on Ubuntu 24.10, and has to run on Ubuntu 24.04"),
                           ("os", "Ubuntu 24.045 LTS", "ran on Ubuntu 24.045 LTS, and has to run on Ubuntu 24.04"),
                           ("machine", "aarch64", "ran on a aarch64, and has to run on x86_64"),
                           ("machine", None, "ran on a processor nobody noted, and has to run on x86_64"),
                           ("os", ["Ubuntu 24.04"], "os is not a text"),
                           ("image_sha256", "not known", "image_sha256 is no digest of a system image (not known)")):
            with self.subTest(v):
                self.e = copy.deepcopy(self.sealed)
                self.e["guests"]["upgrade"][k] = v
                self.assertEqual(self.wrong(), [f"upgrade: {said}"])
        self.e = copy.deepcopy(self.sealed)
        self.e["guests"]["upgrade-arch"] = self.e["guests"]["upgrade"]
        self.assertEqual(self.wrong(), ["upgrade-arch: a machine the gate does not have"])


class OneResult(Case):
    def test_FIX_a_result_written_down_twice(self):
        """E-04, as the review tried it."""
        rs = self.e["realistic"]["host-debian"]
        rs.append(copy.deepcopy(rs[3]))
        self.assertEqual(self.wrong(), [f"realistic host-debian: {rs[3]['test']} has 2 results, and one counts (a try before it belongs under attempts)"])

    def test_a_second_try_says_so_and_the_first_is_kept_and_has_to_have_passed(self):
        r = {**SEALED["realistic"]["host-debian"][3], "attempt": 1}
        again = {**r, "attempt": 2, "ts": "2026-12-29T12:00:00Z"}
        final, before = ev.last_tries([r, again])
        self.assertEqual((final, before), ([again], [r]))
        self.e["realistic"]["host-debian"][3], self.e["attempts"] = again, {"host-debian": [r]}
        self.assertEqual(self.wrong(), [])
        self.e["attempts"] = {"host-debian": [{**r, "ok": False, "why": "1 of 9 failed"}]}
        self.assertEqual(self.wrong(), [f"realistic host-debian: {r['test']} failed (1 of 9 failed)"])       # passed the second time: not passed
        self.e["attempts"] = {}
        self.assertEqual(self.wrong(), [f"realistic host-debian: {r['test']} is try 2, and the tries before it are []"])

    def test_two_copies_are_no_tries(self):
        r = {"test": "a.py", "ok": True, "attempt": 1}
        for rs in ([r, dict(r)], [r, {**r, "attempt": 3}], [{"test": "a.py"}, {"test": "a.py"}], [{**r, "attempt": 2}, r]):
            self.assertEqual(ev.last_tries(rs), (rs, []))

    def test_the_runner_numbers_its_tries(self):
        rg = load("run_gate_numbers", "tests/realistic/run_gate.py")
        with tempfile.TemporaryDirectory() as t:
            for name in ("a.py", "b.py", "a.py"):
                rg.append(Path(t), {"test": name, "ok": True})
            with open(Path(t) / "realistic.jsonl", "a") as f:
                f.write('{"test": "a.p\n[1]\n')
            rg.append(Path(t), {"test": "a.py", "ok": True})
            lines = (Path(t) / "realistic.jsonl").read_text().splitlines()
        self.assertEqual([json.loads(lines[i])["attempt"] for i in (0, 1, 2, 5)], [1, 1, 2, 3])

    def test_FIX_a_run_and_a_test_the_gate_does_not_have(self):
        self.e["realistic"]["host-arch"] = []
        self.e["realistic"]["poc-ubuntu"].append(self.e["realistic"]["host-ubuntu"][0])
        self.assertEqual(self.wrong(), ["realistic host-arch: a run the gate does not have",
                                        f"realistic poc-ubuntu: {self.e['realistic']['host-ubuntu'][0]['test']} is no test of this place"])


class Fields(Case):
    def test_FIX_a_record_that_does_not_say_whose_it_is(self):
        """E-05."""
        del self.e["suites"]["install-debian"]["suite"]
        self.assertEqual(self.wrong(), ["install-debian: the record does not say of which suite it is (suite)"])

    def test_FIX_a_count_that_is_a_text_is_a_problem_with_its_address(self):
        """E-06: TypeError."""
        rs = self.e["realistic"]["host-debian"]
        good = dict(rs[0])
        for k, v, said in (("checks", "4", "checks is not a count (str 4)"), ("checks", True, "checks is not a count (bool True)"),
                           ("checks", -4, "checks is not a count (int -4)"), ("checks", 4.0, "checks is not a count (float 4.0)"),
                           ("lines", None, "lines is not a count (NoneType None)"), ("rc", False, "rc is not an exit code (bool False)"),
                           ("ok", "yes", "ok is not a verdict (str yes)"), ("failed", "", "failed is not a list of names"),
                           ("skipped", 0, "skipped is not a list of names"), ("attempt", "1", None)):
            with self.subTest(f"{k}={v!r}"):
                rs[0] = {**good, k: v}
                got = self.wrong()
                self.assertEqual(len(got), 1, got)
                self.assertTrue(got[0].startswith(f"realistic host-debian: {good['test']}"), got)
                if said:
                    self.assertEqual(got[0], f"realistic host-debian: {good['test']}: {said}")

    def test_FIX_no_field_of_any_shape_ends_in_a_traceback(self):
        """Every kind of place in the evidence, with every kind of value in it: a list of problems comes back, and where the
        value is one the gate asks for it is not empty."""
        small = copy.deepcopy(self.sealed)                      # one test, one place: the same kinds of fields, fewer of them
        for run in small["realistic"]:
            small["realistic"][run] = small["realistic"][run][:1]
        small["attempts"] = {"host-debian": [dict(small["realistic"]["host-debian"][0])]}
        for s in small["suites"].values():
            s["steps"] = s["steps"][:2]
        places, taken = [], set()

        def walk(v, path):
            kind = tuple("*" if isinstance(p, int) or path[i - 1:i] in (("suites",), ("guests",), ("realistic",), ("units",)) else p for i, p in enumerate(path))
            if path and kind not in taken:
                taken.add(kind)
                places.append(path)
            for k, x in (v.items() if isinstance(v, dict) else enumerate(v) if isinstance(v, list) else ()):
                walk(x, (*path, k))
        walk(small, ())
        self.assertGreater(len(places), 150)
        free = {"ts", "sealed", "host", "seconds", "why", "tail", "note", "what", "app"}
        for path in places:
            for odd in (None, "x", -1, True, 1.5, [], {}, [None], {"x": None}):
                e = copy.deepcopy({k: small[k] for k in small if k == path[0]}) | {k: small[k] for k in small if k != path[0]}
                at = e
                for p in path[:-1]:
                    at = at[p]
                at[path[-1]] = odd
                parts = [ev.guest_problems(e, self.manifest["guests"]), ev.measurement_problems(e, self.manifest, self.root), ev.realistic_problems(e, self.root)]
                if path[0] == "suites" or len(path) == 1:
                    parts.append(ev.problems(e, "0.27.0", self.root, SEALED["digest"]))
                self.assertTrue(all(isinstance(x, str) for p in parts for x in p), (path, odd))
                if path[-1] in ("format", "version", "digest", "suites", "guests", "measurements", "exit", "passed", "failures", "steps") and len(path) < 4 and not free & set(path):
                    self.assertTrue(parts[-1], (path, odd))
        self.assertEqual(ev.problems([], "0.27.0", self.root), ["the evidence is not an object (list)"])

    def test_FIX_a_name_twice_in_one_table_or_a_number_that_is_none(self):
        """json keeps the last of two and says nothing, and NaN is over no limit."""
        with tempfile.TemporaryDirectory() as t:
            f = Path(t) / ev.EVIDENCE_DIR / "1.0.0.json"
            f.parent.mkdir(parents=True)
            (Path(t) / "pctl").mkdir()
            (Path(t) / "pctl/pctl.py").write_text('VERSION = "1.0.0"\n')
            for text, said in (('{"suites": {"upgrade": 1, "upgrade": 2}}', "upgrade is in one table twice"), ('{"a": NaN}', "NaN is not a number"),
                               ('{"a": 1', "Expecting")):
                f.write_text(text)
                with contextlib.redirect_stdout(io.StringIO()) as out:
                    self.assertEqual(ev.main(["check", t]), 1)
                self.assertIn(said, out.getvalue())


class Formats(Case):
    def test_evidence_of_the_older_kind_does_not_prove_a_tree_that_asks_for_this_one(self):
        old = {k: v for k, v in SEALED.items()}
        self.assertEqual(self.wrong(old), ["evidence sealed by an evidence.py older than format 4 (no names of the measurements, budgets nobody "
                                           "judged again): run the gate again"])
        self.assertIn("knows them up to 4", " ".join(self.wrong({**self.sealed, "format": 9})))

    def test_CONTROL_the_sealed_evidence_of_0_27_0_still_proves_its_own_tree(self):
        """Its tree asks for format 3: released evidence is read by the rules it was made by, and never touched."""
        with tempfile.TemporaryDirectory() as t:
            shutil.copytree(self.root, t, dirs_exist_ok=True)
            m = {k: v for k, v in self.manifest.items() if k not in ("guests", "measurements")} | {"format": 1}
            (Path(t) / ev.SUITES_FILE).write_text(json.dumps(m))
            self.assertEqual(ev.problems(SEALED, "0.27.0", Path(t), SEALED["digest"]), [])

    def test_a_list_that_was_taken_out_of_the_tree_is_no_leave(self):
        for part in ("guests", "measurements"):
            with self.subTest(part), tempfile.TemporaryDirectory() as t:
                shutil.copytree(self.root, t, dirs_exist_ok=True)
                (Path(t) / ev.SUITES_FILE).write_text(json.dumps({k: v for k, v in self.manifest.items() if k != part}))
                self.assertIn(f"no {part}", " ".join(ev.problems(self.sealed, "0.27.0", Path(t), SEALED["digest"])))


class Gate(unittest.TestCase):
    """What the gate's script brings back, and what the seal makes of it."""
    SCRIPT = (ROOT / "poc/release-gate.sh").read_text()

    def test_the_script_fetches_what_the_manifest_asks_for(self):
        files = re.search(r"for f in ([a-z -]+); do", self.SCRIPT)[1].split()
        wants = json.loads((ROOT / ev.SUITES_FILE).read_text())["measurements"]
        self.assertEqual({f"{f}-{os}" for f in files for os in ("ubuntu", "debian")}, set(wants))
        inside = (ROOT / "poc/install-test-guest.sh").read_text()
        for f in files:
            self.assertIn(f'"$OUT/{f}.json"', inside, f"nothing on the machine writes {f}.json")

    @unittest.skipUnless(shutil.which("bash") and shutil.which("tar"), "needs bash and tar")
    def test_FIX_the_gate_says_what_it_could_not_bring_back(self):
        """E-01: `rm -f`, and not a word."""
        fn = re.search(r"^taken\(\) \{.*?^\}$", self.SCRIPT, re.M | re.S)[0]
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            (t / "install").mkdir()
            (t / "install/guard.json").write_text("{}")
            (t / "install/pitr.json").write_text("")
            subprocess.run(["tar", "-czf", t / "r.tgz", "-C", t, "install"], check=True)
            (t / "routine-ubuntu.json").write_text("of an earlier run")
            calls = "\n".join(f'taken "{tgz}" install/{f}.json {t}/{f}-ubuntu.json {f}-ubuntu'
                              for tgz, f in ((t / "r.tgz", "guard"), (t / "r.tgz", "pitr"), (t / "r.tgz", "routine"), ("", "startup")))
            r = subprocess.run(["bash", "-euo", "pipefail", "-c", fn + "\n" + calls], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual([x.split(":")[0].strip() for x in r.stdout.splitlines()], ["pitr-ubuntu", "routine-ubuntu", "startup-ubuntu"])
            self.assertEqual(sorted(p.name for p in t.glob("*-ubuntu.json")), ["guard-ubuntu.json"])

    def test_FIX_a_file_that_was_cut_off_refuses_the_evidence_by_name(self):
        with tempfile.TemporaryDirectory() as t, contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
            t = Path(t)
            root = t / "tree"
            for f in (ev.SUITES_FILE, measured.FOOTPRINT_BUDGET, measured.ROUTINE_BUDGET, "pctl/pctl.py", "tests/realistic/manifest.json"):
                (root / f).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(ROOT / f, root / f)
            args = []
            for flag, name in (("--measure", "guard-debian.json"), ("--guest", "upgrade.json"), ("--realistic", "host-debian.jsonl")):
                (t / name).write_text('{"cut": ')
                args += [flag, str(t / name)]
            (t / "upgrade-record.json").write_text(json.dumps(ev.record("upgrade", 0, "PASS a\n")))
            self.assertEqual(ev.main(["seal", "--version", "1.0.0", "--root", str(root), "--out", str(t / "e.json"), *args, str(t / "upgrade-record.json")]), 1)
        self.assertIn("guard-debian: what was brought back of it cannot be read", out.getvalue())
        self.assertIn("upgrade: not known of its machine: os", out.getvalue())
        self.assertIn("realistic host-debian: None is no test of this place", out.getvalue())


if __name__ == "__main__":
    unittest.main()
