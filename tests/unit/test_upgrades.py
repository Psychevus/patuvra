"""From which releases an upgrade was tried (R15-40): no way is named without its evidence, and none on another tree's."""
import copy
import importlib.util
import io
import contextlib
import json
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / "release" / f"{name}.py")
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    return m


upgrades = load("upgrades")
ON = {"": {"os": "Ubuntu 24.04", "machine": "x86_64"}, "Debian": {"os": "Debian GNU/Linux 12", "machine": "x86_64"}}
WAYS = {"to": "0.28.0", "systems": ON, "from": {"0.27.0": {"how": "gate"}, "0.25.0": {"how": "way", "evidence": "release/evidence/e/a.json"}}}
STEPS = ["repository with the previous release (0.25.0) and this one (0.28.0), signed", "the previous release, installed and set up", "apps in use: a web app",
         "a failed upgrade goes back to the previous release: files", "upgrade to this tree while visitors keep arriving", "nothing lost: data",
         "timers run again; no unit failed", "doctor after the upgrade: nothing high", "a deploy after the upgrade records", "what the upgrade asks of this server", "back to the release before: one command"]
RESULT = {"suite": "upgrade", "from": "0.25.0", "to": "0.28.0", "part": "path", "digest": "d" * 64, "day": "2026-12-30", "where": "a virtual machine", "os": "Ubuntu 24.04.5 LTS", "machine": "x86_64",
          "total": 11, "passed": 11, "ok": True, "steps": [{"id": i, "name": n, "ok": True, "seconds": 1} for i, n in zip(upgrades.STEPS, STEPS, strict=True)]}
SEALED = {"suites": {n: {"steps": ["repository with the previous release (0.27.0) and this one (0.28.0), signed"]} for n in upgrades.SUITES}}


class Ways(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory(); self.addCleanup(self.t.cleanup)
        self.root = Path(self.t.name)
        (self.root / "release/evidence/e").mkdir(parents=True); (self.root / "docs").mkdir()
        (self.root / "docs/upgrade.md").write_text(f"# Up\n\n{upgrades.BEGIN}\nold\n{upgrades.END}\n\nrest\n")
        self.put(WAYS, RESULT)

    def put(self, ways=None, result=None):
        if ways is not None:
            (self.root / upgrades.FILE).write_text(json.dumps(ways))
        if result is not None:
            (self.root / "release/evidence/e/a.json").write_text(json.dumps(result))

    def test_a_way_with_its_evidence(self):
        self.assertEqual(upgrades.problems(self.root, "d" * 64, SEALED), [])

    def test_what_is_no_evidence_of_it(self):
        def with_(**kw):
            return {**copy.deepcopy(RESULT), **kw}
        failed = with_(); failed["steps"][4]["ok"] = False
        half = with_(steps=RESULT["steps"][:6], total=6, passed=6)
        for r, says in ((with_(digest="e" * 64), "another tree"), (with_(**{"from": "0.24.0"}), "of the way from 0.24.0 to 0.28.0"), (with_(to="0.27.0"), "to 0.27.0"),
                        (with_(ok=False), "did not pass: it says so itself"), (failed, "did not pass: upgrade to this tree"), (half, "timers run again: did not run"),
                        (with_(steps=[]), "did not run"), (with_(steps="ok"), "did not run"), (with_(suite="install"), "no result of"), ([], "no result of")):
            with self.subTest(says):
                self.put(result=r)
                out = upgrades.problems(self.root, "d" * 64)
                self.assertEqual(len(out), 1)
                self.assertIn(says, out[0])
        (self.root / "release/evidence/e/a.json").unlink()
        self.assertIn("cannot be read", upgrades.problems(self.root, "d" * 64)[0])

    def test_FIX_a_result_is_of_its_system_and_each_step_of_its_own(self):
        """A7 of the review of 0.28.0: passed 0, an Ubuntu 16.04, no system at all, or one step with everything in its name was a way that was gone."""
        def with_(**kw):
            return {**copy.deepcopy(RESULT), **kw}
        steps = RESULT["steps"]
        for r, says in (
                (with_(passed=0), "passed is 0, and it has 11 steps"), (with_(passed="11"), "passed is 11, and it has 11 steps"), (with_(total=12), "total is 12"), (with_(total=None), "total is None"),
                (with_(passed=True, steps=steps[:1]), "passed is True"), (with_(os="Ubuntu 16.04"), "is of Ubuntu 16.04 on x86_64, not of Ubuntu 24.04 on x86_64"),
                (with_(os="Ubuntu 24.045"), "is of Ubuntu 24.045"), (with_(os="Ubuntu"), "is of Ubuntu on"), (with_(os=None), "is of a system nobody noted"), (with_(os=["Ubuntu 24.04"]), "is of ['Ubuntu"),
                (with_(machine="aarch64"), "on aarch64, not of"), (with_(machine=None), "on a processor nobody noted"), (with_(os="Debian GNU/Linux 12 (bookworm)"), "is of Debian GNU/Linux 12"),
                (with_(steps=[{"name": " ".join(STEPS), "ok": True}], total=1, passed=1), "nothing lost: did not run"),
                (with_(steps=[{"id": " ".join(upgrades.STEPS), "name": "x", "ok": True}], total=1, passed=1), "nothing lost: did not run"),
                (with_(steps=[*steps[:5], steps[4], *steps[6:]]), "upgrade_under_load: is there more than once"),
                (with_(steps=[*steps[:5], {**steps[5], "id": "other"}, *steps[6:]]), "nothing lost: did not run"),
                (with_(steps=[*steps[:5], {**steps[5], "id": 5}, *steps[6:]]), "nothing lost: did not run"),
                (with_(steps=[*steps, {**steps[3], "id": "again"}], total=12, passed=12), "is there more than once"),
                (with_(steps=[{**steps[0], "name": STEPS[0].replace("0.25.0", "0.24.0")}, *steps[1:]]), "its repository had 0.24.0 and 0.28.0")):
            with self.subTest(says=says):
                self.put(result=r)
                out = upgrades.problems(self.root, "d" * 64)
                self.assertEqual(len(out), 1)
                self.assertIn(says, out[0])

    def test_a_result_from_before_the_steps_had_ids(self):
        """Read by how the names begin; a step more than asked for is none too many."""
        old = {**copy.deepcopy(RESULT), "steps": [{"name": n, "ok": True, "seconds": 1} for n in [*STEPS, "deploys and timers no slower than before"]], "total": 12, "passed": 12}
        self.put(result=old)
        self.assertEqual(upgrades.problems(self.root, "d" * 64), [])
        old["steps"][5]["name"] = "was " + STEPS[5]
        self.put(result=old)
        self.assertIn("nothing lost: did not run", upgrades.problems(self.root, "d" * 64)[0])

    def test_the_gate_has_to_have_gone_the_way_the_page_names(self):
        other = copy.deepcopy(SEALED); other["suites"]["upgrade-debian"]["steps"][0] = "repository with the previous release (0.26.0) and this one (0.28.0), signed"
        self.assertIn("upgrade-debian: the gate went from 0.26.0 to 0.28.0", upgrades.problems(self.root, "d" * 64, other)[0])
        for broken in ({}, {"suites": []}, {"suites": {"upgrade": None}}, {"suites": {"upgrade": {"steps": []}}}):
            self.assertEqual(len(upgrades.problems(self.root, "d" * 64, broken)), 2, broken)

    def test_a_list_that_is_none(self):
        way = {"how": "way", "evidence": "x"}
        for bad in ([], {"to": "0.28.0", "from": {}}, {"to": "next", "from": WAYS["from"]}, {"to": "0.28.0", "from": {"0.28.0": {"how": "gate"}}},
                    {"to": "0.28.0", "from": {"0.27.0": {"how": "surely"}}}, {"to": "0.28.0", "from": {"0.27.0": way}}, {"to": "0.28.0", "from": {"0.27.0": {"how": "way"}}},
                    {"to": "0.28.0", "from": {"0.27.0": way, "0.25.0": {"how": "gate"}}}, {"to": "0.28.0", "from": {"0.27.0": {"how": "gate"}, "0.25.0": {"how": "gate"}}},
                    {"to": "0.28.0", "from": {"0.27.0": {"how": "gate", "evidence": "x"}}}, {"to": "0.28.0", "from": {"0.27.0": {"how": "gate", "also": {"Debian": "x"}}}},
                    *({"to": "0.28.0", "from": {"0.27.0": {"how": "gate"}, "0.25.0": {**way, "also": also}}} for also in (["x"], {"": "x"}, {"Debian": 1}, {"Debian 12": "x"}))):
            with self.subTest(bad=bad):
                self.put({"systems": ON, **bad} if isinstance(bad, dict) else bad)
                self.assertIn("cannot be read", upgrades.problems(self.root)[0])

    def test_the_systems_are_named_with_their_version_and_processor(self):
        also = {**WAYS["from"], "0.25.0": {**WAYS["from"]["0.25.0"], "also": {"Debian": "x"}}}
        for bad in (None, {}, [], {"Debian": ON["Debian"]}, {"": {"os": "Ubuntu 24.04"}}, {"": {"os": "", "machine": "x86_64"}}, {"": "Ubuntu"}, {"": ON[""]}):
            with self.subTest(bad=bad):
                self.put({**WAYS, "systems": bad, "from": also})
                self.assertIn("system", upgrades.problems(self.root)[0])

    def test_the_same_way_on_another_system(self):
        """The way from 0.25.0 was gone on Debian too, and the page could name one system only."""
        b, deb = "release/evidence/e/b.json", {**RESULT, "os": "Debian GNU/Linux 12 (bookworm)", "day": "2026-12-31"}
        self.put({**WAYS, "from": {**WAYS["from"], "0.25.0": {**WAYS["from"]["0.25.0"], "also": {"Debian": b}}}})
        self.assertIn(f"{b} cannot be read", upgrades.problems(self.root, "d" * 64)[0])
        new = self.root / "result.json"
        with contextlib.redirect_stdout(io.StringIO()):
            (self.root / b).write_text("{}")
            new.write_text(json.dumps(deb))
            self.assertEqual(upgrades.main(["add", str(new), str(self.root)]), 0)
        self.assertEqual(json.loads((self.root / b).read_text()), deb)
        self.assertEqual(json.loads((self.root / "release/evidence/e/a.json").read_text()), RESULT)       # the first one stays
        self.assertEqual(upgrades.problems(self.root, "d" * 64), [])
        self.assertIn(f"| there and back on Ubuntu 24.04 ([evidence](../release/evidence/e/a.json)) and on Debian 12 ([evidence](../{b})) |",
                      (self.root / "docs/upgrade.md").read_text())
        (self.root / b).write_text(json.dumps(RESULT))
        self.assertIn("is of Ubuntu 24.04.5 LTS on x86_64, not of Debian GNU/Linux 12 on x86_64", upgrades.problems(self.root, "d" * 64)[0])
        self.put(result=deb); (self.root / b).write_text(json.dumps({**deb, "digest": "e" * 64}))
        self.assertEqual([x.split(": ")[1].split(" ")[0] for x in upgrades.problems(self.root, "d" * 64)], ["release/evidence/e/a.json", b])

    def test_the_command(self):
        new = self.root / "result.json"
        self.put(result={})
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
            new.write_text(json.dumps({**RESULT, "ok": False}))
            self.assertEqual(upgrades.main(["add", str(new), str(self.root)]), 1)
            new.write_text(json.dumps({**RESULT, "from": "0.24.0"}))
            self.assertEqual(upgrades.main(["add", str(new), str(self.root)]), 1)
            self.assertEqual((self.root / "release/evidence/e/a.json").read_text(), "{}")
            new.write_text(json.dumps(RESULT))
            self.assertEqual(upgrades.main(["add", str(new), str(self.root)]), 0)
            self.assertEqual(upgrades.main(["check", str(self.root)]), 1)                  # this root's own digest is another one
        self.assertIn("is of another tree", out.getvalue())
        self.assertIn("does not name", err.getvalue())
        page = (self.root / "docs/upgrade.md").read_text()
        self.assertIn("| 0.27.0 | by the release gate", page)
        self.assertIn("| 0.25.0 | there and back on Ubuntu 24.04 ([evidence](../release/evidence/e/a.json)) |", page)
        self.assertIn("--to v0.25.0` first", page)
        self.assertNotIn("\nold\n", page); self.assertTrue(page.endswith("\n\nrest\n"))


    def test_the_same_way_on_another_day_leaves_the_page_as_it_is(self):
        """The page is part of the tree that the evidence names. With the day in it no way that was gone on another day was ever of this tree: each result
        that was added made it another one, and undid the seal of a gate that had passed."""
        b = "release/evidence/e/b.json"
        self.put({**WAYS, "from": {**WAYS["from"], "0.24.0": {"how": "way", "evidence": b}}})
        new, page = self.root / "result.json", self.root / "docs/upgrade.md"

        def add(r) -> str:
            new.write_text(json.dumps(r))
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(upgrades.main(["add", str(new), str(self.root)]), 0)
            return out.getvalue()
        was = page.read_text()
        self.assertIn(f"docs/upgrade.md waits for 1 more: {b}", add(RESULT))
        self.assertEqual(page.read_text(), was)
        older = {**RESULT, "from": "0.24.0", "steps": [{**s, "name": s["name"].replace("0.25.0", "0.24.0")} for s in RESULT["steps"]]}
        self.assertIn("is another one now", add(older))
        was = page.read_text()
        for r in (RESULT, older):
            self.assertNotIn("is another one now", add({**r, "day": "2027-01-14", "os": "Ubuntu 24.04.6 LTS", "where": "a container with systemd"}))
        self.assertEqual(page.read_text(), was)


class ThisTree(unittest.TestCase):
    def test_each_way_this_tree_names_was_gone(self):
        self.assertEqual(upgrades.problems(ROOT), [])

    def test_the_page_says_what_the_list_says(self):
        page = (ROOT / upgrades.PAGE).read_text()
        self.assertEqual(upgrades.put(page, upgrades.table(ROOT)), page, "tools/release/upgrades.py render")

    def test_the_steps_asked_for_are_the_ones_the_run_has(self):
        guest = (ROOT / "poc/upgrade-test-guest.sh").read_text()
        names = re.findall(r'^\s*(?:\[\[[^\n]*\]\] \|\| )?step "([^"]+)"', guest, re.M)
        self.assertEqual(len(names), len(set(names)))
        for i, begins in upgrades.STEPS.items():
            self.assertEqual(sum(n.startswith(begins) for n in names), 1, begins)
            self.assertRegex(guest, rf'(?m)^step "{re.escape(begins)}[^"]*" +{i}$')            # the id is the function and nothing else
        line = next(x for x in guest.splitlines() if "STEPS+=" in x)
        self.assertIn('"id": sys.argv[4]', line)

    def test_FIX_the_id_a_step_gets(self):
        """The function itself, run: what it was given belongs to the id, so that no two steps have the same."""
        guest = (ROOT / "poc/upgrade-test-guest.sh").read_text()
        body = guest[guest.index("step() {"):]
        body = body[:body.index("\n}\n") + 3]
        with tempfile.TemporaryDirectory() as t:
            r = subprocess.run(["bash", "-c", f'OUT={t} N=0 FAILS=0 WITHOUT= STEPS=()\n{body}\nno() {{ [[ $1 != b ]]; }}\nstep "one: a" no a; step "two: b" no b\nprintf "%s\\n" "${{STEPS[@]}}" > {t}/steps'],
                               capture_output=True, text=True, timeout=60)
            got = [json.loads(x) for x in (Path(t) / "steps").read_text().splitlines()]
        self.assertEqual([(s["id"], s["name"], s["ok"]) for s in got], [("no a", "one: a", True), ("no b", "two: b", False)], r.stderr)

    def test_each_system_is_the_gates_own(self):
        """Ubuntu and Debian as release/gate-suites.json asks for them: one list does not go on without the other."""
        guests = json.loads((ROOT / "release/gate-suites.json").read_text())["guests"]
        on = upgrades.ways(ROOT)["systems"]
        for name, guest in (("", "upgrade"), ("Debian", "upgrade-debian")):
            self.assertEqual(on[name], {k: guests[guest][k] for k in ("os", "machine")})

    def test_FIX_the_gate_asks_for_the_ways_before_its_first_machine(self):
        """A1 of the review of 0.28.0: the seal found out after seven hours that they were of another tree."""
        gate = (ROOT / "poc/release-gate.sh").read_text()
        begin = gate.index('python3 -I "$REPO/tools/release/upgrades.py" check')
        self.assertLess(begin, gate.index('install -d -m 0700 "$EV"'))
        self.assertLess(begin, gate.index("\ngroup ubuntu"))
        part = gate[begin:gate.index("\n}\n", begin) + 3]
        with tempfile.TemporaryDirectory() as t:
            tool = Path(t) / "tools/release/upgrades.py"
            tool.parent.mkdir(parents=True)
            for rc, only, later, goes in ((0, "", "", True), (1, "", "", False), (1, "upgrade", "", True), (1, "", "1", True)):
                with self.subTest(rc=rc, only=only, later=later):
                    tool.write_text(f"import sys\nprint('from 0.25.0: another tree' if {rc} else 'each with its evidence'); sys.exit({rc})\n")
                    r = subprocess.run(["bash", "-c", f"set -euo pipefail; REPO={t} ONLY={only} LATER={later}\n{part}echo goes on"], capture_output=True, text=True, timeout=60)
                    self.assertEqual((r.returncode, r.stdout.endswith("goes on\n")), (0, True) if goes else (1, False), r.stderr)
                    self.assertEqual("go these ways again" in r.stderr, bool(rc))
                    self.assertEqual("another tree" in r.stdout, bool(rc))

    def test_the_seal_asks_for_the_ways(self):
        evidence = load("evidence")
        with tempfile.TemporaryDirectory() as t:
            root = Path(t); (root / "release").mkdir()
            (root / upgrades.FILE).write_text(json.dumps(WAYS))
            out = evidence.way_problems(SEALED, root, "d" * 64)
        self.assertEqual(out, ["from 0.25.0 to 0.28.0: release/evidence/e/a.json cannot be read (FileNotFoundError)"])
