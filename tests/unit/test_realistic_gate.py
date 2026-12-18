"""The realistic tests in the release gate (V-REALISTIC-GATE): tests/realistic/manifest.json gives every test a place
or the reason it has none, tests/realistic/run_gate.py judges each run, the gate's scripts run every placed test and
seal what it found, and tools/release/evidence.py refuses evidence in which one did not pass.
Run: python3 -m unittest discover -s tests/unit -v"""
import importlib.util
import json
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
REAL = ROOT / "tests" / "realistic"


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


rg = load("run_gate", REAL / "run_gate.py")
ev = load("evidence", ROOT / "tools" / "release" / "evidence.py")


class TheManifest(unittest.TestCase):
    def test_it_describes_this_directory(self):
        self.assertEqual(rg.problems(rg.manifest()), [])

    def test_a_new_test_without_a_place_is_found(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            for e in rg.manifest():
                (d / e["name"]).write_text("")
            (d / "new_e2e.py").write_text("")
            self.assertIn("new_e2e.py: in", " ".join(rg.problems(rg.manifest(), d, ROOT)))

    def test_a_test_left_out_must_say_why_and_what_covers_it(self):
        es = [e for e in rg.manifest() if e["where"] == "none"]
        self.assertTrue(es)
        bare = [{"name": es[0]["name"], "where": "none"}] + [e for e in rg.manifest() if e is not es[0]]
        self.assertIn("needs why_not and instead", " ".join(rg.problems(bare)))
        placed = [{**e, "why_not": "x" * 50} if e["where"] == "host" else e for e in rg.manifest()]
        self.assertIn("why_not says nothing", " ".join(rg.problems(placed)))

    def test_every_python_test_has_a_place_or_a_reason(self):
        names = {e["name"]: e for e in rg.manifest()}
        for f in REAL.glob("*.py"):
            if f.name != "run_gate.py":
                self.assertIn(f.name, names)

    def test_a_test_run_by_another_script_is_run_by_it(self):
        for e in rg.manifest():
            if "via" in e:
                self.assertIn(e["name"], (ROOT / e["via"]).read_text())
        bad = [{**e, "via": "poc/seed.sh"} if e.get("via") else e for e in rg.manifest()]
        self.assertIn("never runs it", " ".join(rg.problems(bad)))

    def test_the_places_are_the_ones_the_evidence_asks_for(self):
        self.assertEqual(set(ev.REALISTIC_RUNS), {p for p in rg.PLACES if p != "none"})


class Judge(unittest.TestCase):
    def test_a_clean_run(self):
        out = '{"check": "a", "ok": true}\nnoise\n{"check": "b", "ok": true}\n'
        self.assertEqual(rg.judge(0, out)["ok"], True)

    def test_ok_false_with_exit_0_is_a_failure(self):            # switch_test.py's convention, unjudged before 0.23
        r = rg.judge(0, '{"ok": false, "switch_s": 3.1}\n')
        self.assertFalse(r["ok"])
        self.assertIn("failed", r["why"])

    def test_a_skip_is_not_a_pass(self):
        for out in ('{"skipped": "restic is not installed"}\n', '{"sample": "next", "ok": null, "detail": "skipped"}\n'):
            r = rg.judge(0, out)
            self.assertFalse(r["ok"], out)
            self.assertIn("skipped", r["why"])

    def test_nothing_printed_is_not_a_pass(self):
        r = rg.judge(0, "all fine, trust me\n")
        self.assertFalse(r["ok"])
        self.assertIn("printed no JSON", r["why"])

    def test_the_exit_code_and_the_summary_count(self):
        self.assertFalse(rg.judge(1, '{"check": "a", "ok": true}\n')["ok"])
        self.assertFalse(rg.judge("timeout", '{"check": "a", "ok": true}\n')["ok"])
        self.assertFalse(rg.judge(0, '{"check": "a", "ok": true}\n{"summary": "1 FAILED"}\n')["ok"])

    def test_a_measurement_without_a_verdict_passes_when_it_answered(self):     # pq_tls_e2e.py
        self.assertTrue(rg.judge(0, '{"check": "caddy_pinned", "browser_group": "X25519MLKEM768"}\n')["ok"])


class Run(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = Path(self.tmp.name)
        self.patches = [mock.patch.object(rg, "HERE", self.d), mock.patch.object(rg, "REPO", self.d)]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()
        self.tmp.cleanup()

    def script(self, name: str, body: str) -> dict:
        (self.d / name).write_text(body)
        return {"name": name, "where": "host"}

    def test_args_reach_the_test_and_the_record_is_appended(self):
        e = {**self.script("t.py", "import json, sys\nprint(json.dumps({'check': 'argv', 'ok': sys.argv[1:] == "
                                   "[sys.argv[1], 'x']}))\n"), "args": ["{repo}"]}
        rec, _ = rg.run(e, ["x"])
        self.assertTrue(rec["ok"], rec)
        rg.append(self.d / "out", rec)
        rg.append(self.d / "out", rec)
        self.assertEqual(len((self.d / "out" / "realistic.jsonl").read_text().splitlines()), 2)
        self.assertRegex(rg.step_line(rec, 3), r"^ok\s+3  realistic: t\.py \(\d+s\)$")
        self.assertTrue(ev.STEP_OK.match(rg.step_line(rec)))

    def test_a_timeout_stops_the_test_and_what_it_started_and_after_still_runs(self):
        marker = self.d / "child-alive"
        e = {**self.script("slow.sh", f"(sleep 3; touch {marker}) &\nsleep 60\n"), "timeout": 1,
             "after": f"echo after > {self.d / 'after-ran'}"}
        t0 = time.monotonic()
        rec, _ = rg.run(e)
        self.assertLess(time.monotonic() - t0, 30)
        self.assertFalse(rec["ok"])
        self.assertEqual(rec["rc"], "timeout")
        self.assertTrue((self.d / "after-ran").exists())
        time.sleep(4)
        self.assertFalse(marker.exists(), "the test's child outlived its timeout")

    def test_a_failed_after_command_fails_the_test(self):        # the host was not put back: what follows is unfair
        e = {**self.script("t.sh", "echo '{\"check\": \"a\", \"ok\": true}'\n"), "after": "exit 3"}
        rec, _ = rg.run(e)
        self.assertFalse(rec["ok"])
        self.assertIn("after command failed", rec["why"])

    def test_a_failed_test_keeps_the_end_of_its_output(self):
        rec, _ = rg.run(self.script("t.sh", "echo '{\"check\": \"a\", \"ok\": false}'; echo why-it-failed\n"))
        self.assertFalse(rec["ok"])
        self.assertIn("why-it-failed", rec["tail"])
        self.assertTrue(ev.STEP_FAIL.match(rg.step_line(rec)))


class TheGateRunsThem(unittest.TestCase):
    def test_the_install_test_runs_every_host_test_as_a_step(self):
        g = (ROOT / "poc" / "install-test-guest.sh").read_text()
        self.assertIn('mapfile -t REALISTIC < <(cd "$P" && python3 -I tests/realistic/run_gate.py --list host)', g)
        self.assertRegex(g, r'for t in "\$\{REALISTIC\[@\]\}"; do step "realistic: \$t" realistic_one "\$t"; done')
        self.assertIn('--out "$OUT"', g)                        # $OUT/realistic.jsonl goes out in install-test.tgz
        self.assertIn("--needs host", g)
        self.assertNotIn("tests/realistic/docker_guard_e2e.py", g)     # one way to run them, not two
        self.assertLess(g.index('step "realistic: $t"'), g.index('step "unit tests on the installed host"'))

    def test_the_acceptance_vm_runs_the_poc_tests(self):
        it = (ROOT / "poc" / "install-test.sh").read_text()
        self.assertIn("--realistic) ACCEPT=1 REALISTIC=1", it)
        self.assertIn('echo "== realistic tests on the acceptance VM =="', it)
        self.assertIn("run_gate.py --all poc", it)
        self.assertIn("realistic.tgz", it)
        rs = (ROOT / "poc" / "realistic.sh").read_text()
        self.assertIn("D=${PAAS_POC_DIR:-/var/lib/paas-poc}", rs)
        for t in ("switch_test.py", "timers_live.sh"):
            self.assertRegex(rs, rf"\$RG --one {re.escape(t)}")

    def test_the_gate_seals_the_results(self):
        g = (ROOT / "poc" / "release-gate.sh").read_text()
        self.assertIn("group ubuntu ubuntu --faults --realistic", g)
        self.assertIn('"$EV/realistic/host-$os.jsonl"', g)
        self.assertIn('"$EV/realistic/poc-$os.jsonl"', g)
        self.assertIn('meas+=(--realistic "$m")', g)
        self.assertIn('rec "realistic-$os"', g)
        self.assertIn('part "$log" "== reboot" "== realistic tests"', g)
        self.assertIn("realistic-ubuntu", ev.REQUIRED)
        for run in (r for runs in ev.REALISTIC_RUNS.values() for r in runs):
            place, os_ = run.split("-")
            self.assertIn(os_, ("ubuntu", "debian"))
            if place == "poc":
                self.assertEqual(os_, "ubuntu")              # only the ubuntu group runs --realistic


class TheEvidence(unittest.TestCase):
    def passed(self) -> dict:
        tests = rg.manifest()
        return {run: [{"test": t["name"], "ok": True, "rc": 0, "lines": 3, "checks": 2, "failed": [], "skipped": []}
                      for t in tests if t["where"] == place]
                for place, runs in ev.REALISTIC_RUNS.items() for run in runs}

    def test_ok_is_judged_again_from_the_fields(self):
        """0.24: the sealed "ok" was taken at its word; a record that says ok with a failure or no output is refused."""
        for change in ({"rc": 1}, {"failed": ["x"]}, {"skipped": ["no restic"]}, {"lines": 0}):
            with self.subTest(change):
                got = self.passed()
                got["host-ubuntu"][0].update(change)
                self.assertTrue(ev.realistic_problems({"realistic": got}, ROOT))

    def test_a_test_with_no_check_is_not_a_verification(self):
        got = self.passed()
        for r in got["host-ubuntu"]:
            r["checks"] = 0
        bad = ev.realistic_problems({"realistic": got}, ROOT)
        self.assertTrue(any("made no check" in b for b in bad))
        self.assertFalse(any("pq_tls_e2e.py made no check" in b for b in bad))     # a measurement, by the manifest

    def test_every_placed_test_passed_everywhere(self):
        self.assertEqual(ev.realistic_problems({"realistic": self.passed()}, ROOT), [])

    def test_a_missing_or_failed_or_skipped_test_is_refused(self):
        got = self.passed()
        host = [t["name"] for t in rg.manifest() if t["where"] == "host"]
        got["host-debian"] = [r for r in got["host-debian"] if r["test"] != host[0]]
        got["host-ubuntu"].append({"test": host[1], "ok": False, "why": "skipped: restic is not installed"})
        got.pop("poc-ubuntu")
        bad = ev.realistic_problems({"realistic": got}, ROOT)
        text = " ".join(bad)
        self.assertIn(f"realistic host-debian: {host[0]} did not run", text)
        self.assertIn(f"realistic host-ubuntu: {host[1]} failed (skipped: restic", text)   # passed once, failed once
        self.assertEqual(sum("poc-ubuntu" in b for b in bad), len([t for t in rg.manifest() if t["where"] == "poc"]))
        self.assertEqual(ev.realistic_problems({}, ROOT)[:1], [f"realistic host-ubuntu: {host[0]} did not run"])

    def test_a_tree_before_the_manifest_asks_for_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(ev.realistic_problems({}, Path(d)), [])

    def test_seal_reads_each_run_by_its_file_name(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "pctl").mkdir()
            (d / "pctl" / "pctl.py").write_text('VERSION = "9.9.9"\n')
            (d / "host-ubuntu.jsonl").write_text('{"test": "a.py", "ok": true}\n\n{"test": "b.py", "ok": false}\n')
            (d / "s.json").write_text(json.dumps({"suite": "install-ubuntu", "ok": True}))
            out = d / "ev.json"
            with mock.patch.object(sys, "stdout"):
                ev.main(["seal", "--root", str(d), "--out", str(out), "--realistic", str(d / "host-ubuntu.jsonl"),
                         str(d / "s.json")])
            sealed = json.loads(out.read_text())
            self.assertEqual([r["test"] for r in sealed["realistic"]["host-ubuntu"]], ["a.py", "b.py"])


if __name__ == "__main__":
    unittest.main()
