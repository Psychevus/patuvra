"""Independent review of 0.24.0 (2026-12-18): release evidence judged by its fields, all of them (R11-64).

0.24's suite_problems accepted a record that said skipped=1 with no skip named, and an installation suite reduced to
one passing step (the acceptance suites had a required list; no other suite had one). Now every suite's required
steps come from release/gate-suites.json, the counts must agree with the names, counts are integers (a bool is not),
a step that passed twice counts once, and a suite the gate does not run is named.
"""
from __future__ import annotations

import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "release"))
import evidence  # noqa: E402

E024 = json.loads((ROOT / "release" / "evidence" / "0.24.0.json").read_text())
# steps the gate has had since: evidence is judged by the lists of its own release, so 0.24.0's by these lists without them
SINCE_024 = {
    "what the upgrade asks of this server: a row for each app, done when it is",
    "notify: what could not be delivered arrives later", "image registry: stopped, removed or hung, it comes back",    # 0.27
    "checkpoint: the versions and files a way back needs",                                                           # 0.27
    "everything stopped and removed by hand: one pass of the watchdog makes it again",                               # 0.27
    "out of its network by hand, or with all of them lost: the watchdog brings every app back",                          # 0.27
    "Docker's firewall rules taken out: the watchdog brings them back, and no container stops",                          # 0.27
    "the apps' way out switched off by a hardening guide's settings: back within a pass, and told",
    "what it loses later comes back from its backups: an app's volume, the images of its registry",       # 0.27
    "a firewall that lets nobody through to the apps is told, and the end of it",                                        # 0.27
    "pctl restart: the release that serves, in new containers",                                                          # 0.27
    "realistic: log_share_e2e.py", "realistic: image_scan_e2e.py", "realistic: egress_e2e.py", "realistic: ports_e2e.py", "realistic: mariadb_e2e.py", "realistic: mariadb_rights_e2e.py", "realistic: pg_rights_e2e.py", "realistic: key_exchange_e2e.py", "realistic: valkey_pitr_e2e.py", "realistic: s3_e2e.py", "realistic: api_e2e.py", "realistic: laptop_e2e.py", "realistic: org_e2e.py", "realistic: autoscale_e2e.py",                                                                                 # 0.28
    "realistic: ci_upload_e2e.py", "realistic: accounts_e2e.py",                                                    # 0.26
    "realistic: hostile_units_e2e.py", "realistic: hostile_install_e2e.py",                                          # 0.27
    "realistic: compose_import_e2e.py", "realistic: sso_e2e.py", "realistic: forge_e2e.py", "realistic: host_dirs_e2e.py",   # 0.27
    "realistic: own_image_e2e.py", "realistic: services_apart_e2e.py", "realistic: comeup_e2e.py", "realistic: overload_e2e.py",   # 0.27
    "realistic: no_dockerfile_e2e.py",
    "realistic: release_life_e2e.py", "realistic: domain_e2e.py",                                                    # 0.27
    "realistic: service_restore_e2e.py", "realistic: supabase_plane_e2e.py",                                         # 0.26
    "T44", "T45",                                                                                                   # 0.26
    "T46", "T47",                                                                                                   # 0.27
    "installer again after uninstall, data kept", "uninstall with its data",                                        # 0.26
    "a failed upgrade goes back to the previous release: files, /etc/paas, apps, data",
    "a person's rollback holds until they end it", "an image staging rejected never reaches production",
    "a crash loop waits for a person when the data cannot be compared", "a manifest that cannot be read keeps its previews",
    "a backup that lost a part says so", "after a point-in-time replace the next backup is whole",
    "a data service on an older engine moves to this release's",
    "SQLite files an app is writing are whole in the backup; old snapshots go",
    "an upgrade that was killed half way goes back by itself", "an upgrade that was killed with the release in place ends by itself",
    "back to the release before: one command, no network, Bridge in use",
    "a release that declares its data's version goes back only where it can",
    "the way back tried on a copy says beforehand that it does not work",
    "pctl killed at eight points of a release switch: no lost request",
    "pctl killed while a canary starts, is promoted, retreats",
    "pctl killed while a preview is taken away: nothing of it stays",
    "pctl killed while a lost database is put back: the same command ends it",
    "pctl killed while a database service is made, proved, recovered: no half of it stays",
    "pctl killed while a new environment is copied: it starts on a whole copy",
    "a migration that loses its pctl, or Docker, goes on and runs once",
    "a full disk: the old release serves on, the new one comes with room",
    "a Docker that does not answer: every command says so, the next run goes on",
    "trial: no domain, one command, a first app over HTTPS", "trial: a domain of its own, then removed",
    "uninstall with its data, and Docker with nobody else on it",                                                   # 0.27
    "a server in use: the installer stops and says what it would hide or shut",
    "a server in use: installed beside an older Docker, apt goes on",
    "what the timers cost while nothing happens, within its budget",
    "docker guard: what it adds to a request, within its budget", "point-in-time restore of 320 MiB, within its budget",
    "not slower or larger than the last release", "how fast the previous release is on this server", "deploys and timers no slower than with the previous release",
    *(f"the power went away in the middle of a deploy, time {n}: everything that had ended is there" for n in (1, 2, 3))}


SEVEN = "integration center lists the capability map and seven providers"            # 0.27; nine before


class Semantics(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        t = tempfile.TemporaryDirectory()
        cls.addClassCleanup(t.cleanup)
        cls.root = Path(t.name)
        m = json.loads((ROOT / evidence.SUITES_FILE).read_text().replace(SEVEN, SEVEN.replace("seven", "nine")))
        for one in m["suites"].values():
            one["steps"] = [x for x in one["steps"] if x not in SINCE_024]
        for f in (evidence.SUITES_FILE, evidence.ACCEPTANCE_RUNNER):
            (cls.root / f).parent.mkdir(parents=True, exist_ok=True)
        (cls.root / evidence.SUITES_FILE).write_text(json.dumps(m))
        (cls.root / evidence.ACCEPTANCE_RUNNER).write_text((ROOT / evidence.ACCEPTANCE_RUNNER).read_text().replace(" T43 T44 T45 T46 T47;", " T43;"))

    def suite(self, name="install-ubuntu", **change):
        return evidence.suite_problems(name, {**E024["suites"][name], **change}, self.root)

    def test_the_sealed_0_24_0_evidence_still_passes(self):
        for name, s in E024["suites"].items():
            self.assertEqual(evidence.suite_problems(name, s, self.root), [], name)
            missing = set(evidence.suites_manifest(ROOT)["suites"].get(name, {}).get("steps") or []) & {*SINCE_024, SEVEN}
            self.assertEqual(bool(evidence.suite_problems(name, s)), bool(missing), f"{name}: a new step is required of a new release")

    def test_FIX_a_skip_count_with_no_skip_named(self):
        """The review's first mutation (observed.txt item 3)."""
        self.assertTrue(any("skipped=1 but 0" in x for x in self.suite(skipped=1, skips=[])))

    def test_FIX_an_installation_cut_to_one_step(self):
        """The review's second mutation."""
        v = E024["suites"]["install-ubuntu"]
        got = self.suite(passed=1, steps=v["steps"][:1])
        self.assertTrue(any("88 of 89 tests did not pass" in x for x in got), got)

    def test_FIX_every_required_suite_has_a_list(self):
        m = evidence.suites_manifest(ROOT)
        for name in evidence.REQUIRED:
            self.assertTrue(m["suites"].get(name, {}).get("steps"), name)
            for name_ in ("faults-ubuntu", "upgrade", "reboot-ubuntu", "realistic-ubuntu"):
                v = E024["suites"][name_]
                self.assertTrue(self.suite(name_, passed=len(v["steps"]) - 1, steps=v["steps"][1:]), name_)

    def test_FIX_a_bool_is_not_a_count(self):
        self.assertTrue(any("exit is not a count" in x for x in self.suite(exit=False)))
        self.assertTrue(any("failed is not a count" in x for x in self.suite(failed=False)))
        self.assertTrue(any("passed is not a count" in x for x in self.suite(passed=True)))
        self.assertTrue(any("skipped is not a count" in x for x in self.suite(skipped=-1)))

    def test_FIX_a_duplicate_step_does_not_count_twice(self):
        v = E024["suites"]["faults-ubuntu"]
        steps = v["steps"][:-1] + [v["steps"][0]]
        got = self.suite("faults-ubuntu", steps=steps)
        self.assertTrue(any("more than once" in x for x in got), got)
        self.assertTrue(any("1 of 12 tests did not pass" in x for x in got), got)

    def test_FIX_a_failure_count_with_no_failure_named(self):
        self.assertTrue(any("failed=0 but 1" in x for x in self.suite(failures=["T05"])))

    def test_FIX_a_record_for_another_suite(self):
        self.assertTrue(any("names another suite" in x for x in self.suite(suite="install-debian")))

    def test_FIX_an_unexpected_suite_is_named(self):
        ev = {**E024, "suites": {**E024["suites"], "made-up": E024["suites"]["reboot-ubuntu"]}}
        self.assertTrue(any("made-up: a suite the gate does not run" in x
                            for x in evidence.problems(ev, ev["version"], ROOT)))

    def test_FIX_an_unreadable_manifest_is_not_no_requirement(self):
        with tempfile.TemporaryDirectory() as t:
            (Path(t) / "release").mkdir()
            (Path(t) / evidence.SUITES_FILE).write_text("{not json")
            got = evidence.suite_problems("install-ubuntu", E024["suites"]["install-ubuntu"], Path(t))
            self.assertTrue(any("cannot be read" in x for x in got), got)

    def test_the_acceptance_list_is_the_runners_own(self):
        """gate-suites.json and tests/acceptance/run.sh cannot drift apart unnoticed."""
        run = (ROOT / evidence.ACCEPTANCE_RUNNER).read_text()
        runner = re.search(r"^for t in ((?:T\d+\s*)+); do run", run, re.M).group(1).split()
        m = evidence.suites_manifest(ROOT)
        for name in evidence.ACCEPTANCE_SUITES:
            self.assertEqual(m["suites"][name]["steps"], runner)

    def test_the_vm_suites_lists_are_the_scripts_own(self):
        """The same for the upgrade and installation guests: a step added to one of the two alone fails the gate late."""
        m = evidence.suites_manifest(ROOT)["suites"]
        for suite, script in (("upgrade", "poc/upgrade-test-guest.sh"), ("upgrade-debian", "poc/upgrade-test-guest.sh"),
                              ("install-ubuntu", "poc/install-test-guest.sh"), ("lost-server", "poc/lost-server-guest.sh"),
                              ("lost-server-debian", "poc/lost-server-guest.sh")):
            names = re.findall(r'^\s*step "([^"$]*(?:\$[^"]*)?)"', (ROOT / script).read_text(), re.M)
            if suite.startswith("upgrade"):               # what the host does to that guest from outside
                cut = (ROOT / "poc/power-cut.sh").read_text()
                times = re.search(r"for cut in ([\d ]+); do", cut)[1].split()
                names += [re.search(r"printf 'ok    ([^(]*) \(", cut)[1].replace("%d", n) for n in times]
            want = {evidence.step_key("name", re.sub(r"\(\$\w+\)", "", n)) for n in names if "$t" not in n}
            have = set(m[suite]["steps"])
            self.assertEqual(want - have, set(), f"{script}: not in {evidence.SUITES_FILE}")
            self.assertEqual({n for n in have - want if not n.startswith("realistic: ")}, set(), f"not in {script}")

    def test_the_realistic_lists_are_the_scripts_own(self):
        """A name of the browser's journey was changed in it alone: every step passed, and the gate's record was refused for
        one that nobody ran under its old name (round 2 of 0.27.0, seen after two hours)."""
        journey, runner = (ROOT / "tests/browser/console_e2e.py").read_text(), (ROOT / "poc/realistic.sh").read_text()
        shown = [re.sub(r"\{(\w+)\}", "\0", n) for n in re.findall(r"""\bcheck\(f?"((?:[^"\\]|\\.)*)\"""", journey)]
        shown += re.findall(r'^ *echo "ok +([^"]*)"$', runner, re.M) + [f"realistic: {f.name}" for f in (ROOT / "tests/realistic").iterdir()]
        known = [re.compile(".+".join(map(re.escape, evidence.step_key("before-dash", n).split("\0")))) for n in shown]
        steps = evidence.suites_manifest(ROOT)["suites"]["realistic-ubuntu"]["steps"]
        self.assertGreater(len(steps), 10)
        self.assertEqual([s for s in steps if not any(k.fullmatch(s) for k in known)], [], "wanted by the gate, and no test says it")

    def test_a_record_with_more_skips_than_it_keeps_names(self):
        """record() keeps 50 names; more than 50 skips is still judged (and refused as skips)."""
        got = self.suite(skipped=60, skips=[f"T{i}" for i in range(50)])
        self.assertFalse(any("but 50 skip" in x for x in got))
        self.assertTrue(any("skipped (a skip is not a pass" in x for x in got))


if __name__ == "__main__":
    unittest.main()
