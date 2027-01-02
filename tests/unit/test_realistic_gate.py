"""The realistic tests in the release gate (V-REALISTIC-GATE): tests/realistic/manifest.json gives every test a place
or the reason it has none, tests/realistic/run_gate.py judges each run, the gate's scripts run every placed test and
seal what it found, and tools/release/evidence.py refuses evidence in which one did not pass.
Run: python3 -m unittest discover -s tests/unit -v"""
import ast
import importlib.util
import json
import os
import re
import subprocess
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


sys.path.insert(0, str(REAL))
rg = load("run_gate", REAL / "run_gate.py")
ev = load("evidence", ROOT / "tools" / "release" / "evidence.py")


class Systemd:
    """A systemctl that knows timers and whether a run goes: `going` is how often it still says so."""

    def __init__(self, going: int = 0, timers: str = ""):
        self.before = (("going", str(going)), ("timers", timers), ("said", ""))

    def __enter__(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = Path(self.tmp.name)
        for name, text in self.before:
            (self.d / name).write_text(text)
        (self.d / "systemctl").write_text(f"""#!/bin/bash
cd {self.d}; verb=$1; shift
case $verb in
list-units) for t in $(<timers); do echo "$t loaded active waiting  it"; done;;
show) n=$(<going); echo "show ${{*:4}}" >> said; if ((n)); then echo activating; else echo inactive; fi; echo $((n ? n - 1 : 0)) > going;;
start) echo "start $*" >> said; for u; do [[ $u != *.timer || " $(<timers) " == *" $u "* ]] || echo "$(<timers) $u" > timers; done;;
stop) echo "stop $*" >> said; for u; do t=" $(<timers) "; echo "${{t/ $u / }}" > timers; done;;
esac
""")
        (self.d / "sleep").write_text("#!/bin/sh\n")
        for name in ("systemctl", "sleep"):
            os.chmod(self.d / name, 0o755)
        self.path = mock.patch.dict(os.environ, {"PATH": f"{self.d}:{os.environ['PATH']}"})
        self.path.start()
        return self

    def __exit__(self, *_):
        self.path.stop()
        self.tmp.cleanup()

    def timers(self) -> list[str]:
        return sorted((self.d / "timers").read_text().split())

    def said(self) -> list[str]:
        return (self.d / "said").read_text().splitlines()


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

    def test_no_check_names_what_it_shows_as_the_runner_names_a_skip(self):
        """The export's test showed what the export had left out under "skipped": eleven checks passed, and the gate's step was red."""
        for f in REAL.glob("*.py"):
            for n in ast.walk(ast.parse(f.read_text())):
                if isinstance(n, ast.Call) and getattr(n.func, "id", getattr(n.func, "attr", "")) == "check":
                    self.assertNotIn("skipped", [k.arg for k in n.keywords], f"{f.name}:{n.lineno}")

    def test_a_pass_that_a_test_starts_has_read_what_it_wrote(self):
        """`systemctl start` while the timer's own run goes joins that one, which had read Git a second before: "copied" was red once in three runs, and the
        answers for Bridge were not written anew in round 3 of 0.28's gate (R15-133). A test asks a_pass() for it, or holds the timer."""
        timed = {t.stem for t in (ROOT / "host" / "systemd").glob("paas-*.timer")}
        self.assertLessEqual({"paas-reconcile", "paas-metrics", "paas-watchdog"}, timed)
        for f in REAL.glob("*.py"):
            text = f.read_text()
            for unit in timed & set(re.findall(r'start(?:", "| )(paas-[a-z-]+)\.service', text)):
                self.assertTrue(re.search(rf'"stop", [^\n]*"{unit}\.timer"', text), f"{f.name}: {unit}")

    def test_a_pass_waits_for_the_one_that_goes_and_begins_its_own(self):
        import compose_import_e2e as ci
        with Systemd(going=2) as s:
            self.assertEqual(ci.a_pass("metrics"), 0)
            self.assertEqual(s.said(), ["show paas-metrics.service"] * 3 + ["start paas-metrics.service"])

    def test_the_installer_leaves_no_timer_running_that_was_held(self):
        """It starts every timer. The gate holds them for these tests: after this one all that followed ran beside them, in every round since 0.26 (R15-133)."""
        import hostile_install_e2e as hi
        with Systemd(going=1, timers="paas-jobs.timer paas-metrics.timer paas-watchdog.timer") as s:
            hi.as_before(set())
            self.assertEqual((s.timers(), s.said()[-1]), ([], "show paas-jobs.service paas-metrics.service paas-watchdog.service"))
        with Systemd(timers="paas-jobs.timer paas-metrics.timer") as s:                       # run by hand on a server whose timers run
            hi.as_before({"paas-metrics.timer", "paas-watchdog.timer"})
            self.assertEqual(s.timers(), ["paas-metrics.timer", "paas-watchdog.timer"])

    def test_the_gate_holds_the_timers_again_before_each_test(self):
        g = (ROOT / "poc" / "install-test-guest.sh").read_text()
        held, one = (re.search(rf"(?ms)^{n}\(\) \{{.*?^\}}", g).group() for n in ("timers_held", "realistic_one"))
        with Systemd(going=1, timers="paas-jobs.timer paas-metrics.timer") as s:
            run = ["bash", "-c", f'set -euo pipefail; python3() {{ echo "runs $4"; }}; P=/ OUT=/; {held}\n{one}\nrealistic_one x_e2e.py']
            out = subprocess.run(run, capture_output=True, text=True, timeout=60)
            self.assertEqual(out.stdout.splitlines(), ["NOTE: the test before left timers running, they are held again: paas-jobs.timer paas-metrics.timer", "runs x_e2e.py"], out.stderr)
            self.assertEqual(s.timers(), [])
            self.assertEqual(subprocess.run(run, capture_output=True, text=True, timeout=60).stdout, "runs x_e2e.py\n")

    def test_FIX_a_test_of_what_a_timer_does_has_that_timer(self):
        """The gate holds every timer, and two tests wait for what the server does by itself: with the timers really held (R15-133) nothing was counted, and no
        copy ever came. Neither touches the service or calls the command; each names its timer."""
        have = {e["name"]: e["timers"] for e in rg.manifest() if "timers" in e}
        self.assertEqual(have, {"org_e2e.py": ["paas-metrics.timer"], "autoscale_e2e.py": ["paas-watchdog.timer"]})
        for bad in ("paas-nothing.timer", "ssh.timer", "paas-watchdog.service", 7):
            entries = [{**e, "timers": [bad]} if e["name"] == "org_e2e.py" else e for e in rg.manifest()]
            self.assertEqual(rg.problems(entries), [f"org_e2e.py: {bad!r} is no timer of the platform"])

    def test_none_takes_the_first_name_of_an_image(self):
        """An import copies an image into the server's own registry, and that name of it comes first: a test that ran later on the same server
        was then refused by its own policy, which allows the registry it had asked for."""
        for f in REAL.glob("*.py"):
            self.assertNotRegex(f.read_text(), r"index \.RepoDigests 0|RepoDigests.\]\[0\]", f.name)

    def test_a_test_run_by_another_script_is_run_by_it(self):
        for e in rg.manifest():
            if "via" in e:
                self.assertIn(e["name"], (ROOT / e["via"]).read_text())
        bad = [{**e, "via": "poc/seed.sh"} if e.get("via") else e for e in rg.manifest()]
        self.assertIn("never runs it", " ".join(rg.problems(bad)))

    def test_the_places_are_the_ones_the_evidence_asks_for(self):
        self.assertEqual(set(ev.REALISTIC_RUNS), {p for p in rg.PLACES if p != "none"})


    def test_every_test_of_the_gate_says_how_many_checks_it_makes(self):
        """TST-07: one that returned early with a single good line passed."""
        for e in rg.manifest():
            if e["where"] != "none" and e.get("kind") != "measurement":
                self.assertGreater(e["checks"], 0, e["name"])
        bad = [{k: v for k, v in e.items() if k != "checks"} if e["name"] == "jobs_e2e.py" else e for e in rg.manifest()]
        self.assertEqual(rg.problems(bad), ["jobs_e2e.py: checks must say how many verdicts it gives at least"])


class Judge(unittest.TestCase):
    def test_fewer_checks_than_the_manifest_asks_is_a_failure(self):
        out = '{"check": "a", "ok": true}\n{"check": "b", "ok": true}\n'
        self.assertTrue(rg.judge(0, out, 2)["ok"])
        got = rg.judge(0, out, 3)
        self.assertEqual((got["ok"], got["why"]), (False, "2 of at least 3 checks"))

    def test_a_clean_run(self):
        out = '{"check": "a", "ok": true}\nnoise\n{"check": "b", "ok": true}\n'
        self.assertEqual(rg.judge(0, out)["ok"], True)

    def test_the_platforms_own_log_lines_are_not_verdicts(self):
        """`service.restored` carries an "ok" of its own: six of them counted as checks of service_restore_e2e.py."""
        event = '{"ts": "2026-12-22T09:47:16Z", "level": "info", "msg": "service.restored", "ok": true}\n'
        got = rg.judge(0, event + '{"check": "a", "ok": true}\n' + event)
        self.assertEqual((got["ok"], got["checks"], got["lines"]), (True, 1, 1))
        self.assertFalse(rg.judge(0, event)["ok"])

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

    def test_the_number_of_checks_comes_from_the_manifest(self):
        e = {**self.script("t.sh", "echo '{\"check\": \"a\", \"ok\": true}'\n"), "checks": 2}
        rec, _ = rg.run(e)
        self.assertEqual((rec["ok"], rec["checks"], rec["why"]), (False, 1, "1 of at least 2 checks"))

    def test_a_held_timer_runs_while_its_test_does(self):
        e = {**self.script("t.sh", "systemctl list-units | grep -q '^paas-metrics.timer' && ok=true || ok=false; echo \"{\\\"check\\\": \\\"on\\\", \\\"ok\\\": $ok}\"; exit $1\n"),
             "timers": ["paas-metrics.timer"]}
        for args, going in ((["0"], 2), (["1"], 0)):
            with self.subTest(args=args), Systemd(going=going) as s, mock.patch.object(rg.time, "sleep"):
                self.assertEqual((rg.run(e, args)[0]["ok"], s.timers()), (args == ["0"], []), "held again, also after a test that failed")
                self.assertEqual(s.said(), ["start paas-metrics.timer", "stop paas-metrics.timer", *["show paas-metrics.service"] * (going + 1)], "and its last run has ended")
        with Systemd(timers="paas-metrics.timer paas-jobs.timer") as s:                        # run by hand: nothing is held
            self.assertTrue(rg.run(e, ["0"])[0]["ok"])
            self.assertEqual((s.timers(), (s.d / "said").read_text()), (["paas-jobs.timer", "paas-metrics.timer"], ""))
        with Systemd() as s:
            rg.run(self.script("u.sh", "echo '{\"check\": \"a\", \"ok\": true}'\n"))
            self.assertEqual((s.d / "said").read_text(), "", "the others do not touch them")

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

    def test_the_gates_list_names_every_host_test(self):
        """Two were in the manifest and in no suite's list: only one of the two judges asked for them."""
        suites = json.loads((ROOT / "release" / "gate-suites.json").read_text())["suites"]
        for name in ("install-ubuntu", "install-debian"):
            listed = {x.removeprefix("realistic: ") for x in suites[name]["steps"] if x.startswith("realistic: ")}
            self.assertEqual(set(rg.listed("host")) - listed, set(), name)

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

    def test_what_runs_on_debian_asks_for_nothing_a_fresh_debian_lacks(self):
        """Ubuntu's image has jq, rsync and others; Debian's has not, and a round of four hours is a dear way to find out. The
        restore drill of the guide told every Debian server that it had no backup target. A script that looks for the tool
        itself (command -v) may use it, and a test what the manifest installs for it."""
        there_not = re.compile(r"(?:^|[|(;&\"'`]|\$\(|\b(?:sudo|then|do|else)\b)\s*(jq|sqlite3|strace|lsof|xxd|bc|unzip|dig|socat|nc|fio)(?: [^=]|[)|])", re.M)
        for used in ('x="$(jq -r .a f)"', "cat f | jq .", "  jq . f", 'y=$(echo "1/3" | bc)'):
            self.assertTrue(there_not.search(used), used)
        needs = {t["name"]: set(t.get("needs") or ()) for t in rg.manifest()}
        placed = [ROOT / "tests" / "realistic" / t for t in rg.listed("host")]
        shipped = [f for d, kinds in (("host", ("*.sh", "*.py")), ("guest", ("*.sh",)), ("poc", ("*.sh", "*.py")), ("poc/vm", ("*.sh",)),
                                      ("tests/reliability", ("*.py",)), ("tests/acceptance", ("*.sh",))) for k in kinds for f in (ROOT / d).glob(k)]
        self.assertGreater(len(shipped), 40)
        for f in [ROOT / "install.sh", *shipped, *placed]:
            text = f.read_text()
            code = "\n".join(x.split("  # ")[0] for x in text.splitlines() if not x.lstrip().startswith("#"))
            looked_for = set(re.findall(r"command -v (\w+)", text)) | {c for x in re.findall(r'for c in ([\w ]+); do command -v "\$c"', text) for c in x.split()}
            self.assertEqual(set(there_not.findall(code)) - looked_for - needs.get(f.name, set()), set(), f.relative_to(ROOT))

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


class WhatTheDoctorFoundBeforeAndAfter(unittest.TestCase):
    """hostile_install_e2e.py asks whether the traps left anything the doctor finds. In a round of the 0.27 gate an idle app beside ten
    minutes of installers reached 5 % at its CPU limit in between, and that was taken for a trace."""

    def test_time_and_load_are_no_trace(self):
        with mock.patch.object(sys, "path", [str(REAL), *sys.path]):
            hi = load("hostile_install", REAL / "hostile_install_e2e.py")
        row = lambda title, sev="low", subject="hello/production": {"severity": sev, "title": title, "subject": subject}  # noqa: E731
        before = [row("3 of 10 backups are old")]
        after = [row("4 of 11 backups are old"), row("hello/production keeps hitting its CPU limit: stalled 5 % of the last 21 min"),
                 row("Storage flushes are much slower than this host's profile", "medium", "platform")]
        self.assertEqual(hi.findings(after) - hi.findings(before), set())
        for new in (row("3 of 10 backups are old", "high"), row("3 of 10 backups are old", subject="shop/production"), row("Bridge cannot read 2 files")):
            self.assertEqual(len(hi.findings([*after, new]) - hi.findings(before)), 1, new)
        self.assertEqual(hi.findings([]), set())


class TheEvidence(unittest.TestCase):
    def passed(self) -> dict:
        tests = rg.manifest()
        return {run: [{"test": t["name"], "ok": True, "rc": 0, "lines": 3, "checks": t.get("checks", 0), "failed": [], "skipped": []}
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

    def test_a_test_that_made_fewer_checks_than_asked_is_refused(self):
        got = self.passed()
        rec = next(r for r in got["host-debian"] if r["test"] == "docker_guard_e2e.py")
        rec["checks"] = 1
        self.assertEqual(len(bad := ev.realistic_problems({"realistic": got}, ROOT)), 1)
        self.assertRegex(bad[0], r"^realistic host-debian: docker_guard_e2e\.py made 1 of the \d\d checks")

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
