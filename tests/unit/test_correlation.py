"""One id for everything one run did (§18 of the review after 0.24.0: correlation identifiers).

Up to 0.24.0 an event said what happened and to which app, but not which run wrote it: a Bridge action's
bridge.root_action event named its root unit ("unit"), and the deploy events that unit wrote did not, so the two
could be matched only by time. Every event now carries "run": in a root unit, the unit's invocation id (the one
bridge.root_action names and journald keeps), else a fresh id per process. `pctl events --run ID` lists one run."""
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import relfix  # noqa: E402
import pctl  # noqa: E402
import auditlog  # noqa: E402
import cmd_apps  # noqa: E402

INV = "0123456789abcdef0123456789abcdef"


class RunId(unittest.TestCase):
    def test_root_in_a_unit_takes_the_units_invocation_id(self):
        self.assertEqual(auditlog.run_id({"INVOCATION_ID": INV}, euid=0), INV)

    def test_anyone_else_cannot_choose_it(self):
        got = auditlog.run_id({"INVOCATION_ID": INV}, euid=1000)
        self.assertNotEqual(got, INV)
        self.assertRegex(got, r"\A[0-9a-f]{32}\Z")

    def test_a_malformed_invocation_id_is_not_taken(self):
        for bad in ("", "x" * 32, INV + "\n", INV.upper(), "../../etc"):
            self.assertNotEqual(auditlog.run_id({"INVOCATION_ID": bad}, euid=0), bad)

    def test_two_processes_outside_a_unit_differ(self):
        self.assertNotEqual(auditlog.run_id({}, euid=0), auditlog.run_id({}, euid=0))


class Events(unittest.TestCase):
    def setUp(self):
        relfix.trust(self, pctl)
        self.tmp = Path(tempfile.mkdtemp(prefix="paas-run-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        conf = self.tmp / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{self.tmp}/state"\nrun_dir = "{self.tmp}/run"\n'
                        f'repo_dir = "{self.tmp}/repo"\ndomain = "x.test"\nexec_dir = "{self.tmp}/exec"\n')
        self.ctx = pctl.Ctx(conf)
        self.ctx.state.mkdir(parents=True, exist_ok=True)

    def test_every_event_carries_the_run(self):
        self.ctx.event("deploy.started", app="shop", env="production", release="a" * 64)
        self.ctx.event("backup.succeeded")
        recs = [json.loads(x) for x in (self.ctx.state / "events.jsonl").read_text().splitlines()]
        self.assertEqual({r.get("run") for r in recs}, {auditlog.RUN}, recs)

    def test_the_list_shows_it_and_the_command_selects_it(self):
        line = cmd_apps._human("events", [{"ts": "t", "event": "deploy.started", "run": INV}])
        self.assertIn("run " + INV[:12], line)
        args = pctl.build_parser().parse_args(["events", "--run", INV[:12]])
        self.assertEqual(args.run, INV[:12])


if __name__ == "__main__":
    unittest.main()
