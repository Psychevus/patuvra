"""§14 of the 0.24 review's directive: no silent failure where the operation depends on what was suppressed.

The broad handlers in correctness-critical paths were reviewed (docs/error-handling.md lists them with their effect).
These are the ones whose suppressed result mattered:

- putting the edge back to the serving release after a failed switch (deploy, recovery of a "switching" journal, a
  canary that could not start): 0.24 suppressed it, and a failed deploy said "previous release keeps serving" while
  the edge could still send visitors to the release being taken away. Now `restore_routes` reports it: an urgent
  event, the error in the deploy's message and record.
- root's audit event for a Bridge request (now said on the unit's journal; root's durable record is R11-69);
- a point-in-time restore's per-database counts (a database that could not be counted was left out of the result);
- a promotion's first base backup (no recovery window on the new server, and nothing said it);
- a base backup's size that could not be read was recorded as 0 bytes.

tools/excepts.py keeps the count of silent broad handlers per module from growing (the warnings policy's twin).
"""
import json
import re
import subprocess
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(ROOT / "tests" / "unit"))

import jobs  # noqa: E402
import pctl  # noqa: E402
import test_release_step as trs  # noqa: E402


def refused(*a, **k):
    raise OSError("the proxy's admin endpoint refused the config")


class EdgeNotPutBack(unittest.TestCase):
    def setUp(self):
        self.d = trs.Deploy("run_cmd")
        self.d.setUp()
        self.addCleanup(self.d.doCleanups)
        self.addCleanup(self.d.tearDown)

    def deploy(self):
        d = self.d

        def step(p, ctx, spec, rdir, runner=None, on_start=None, on_told=None, on_end=None):
            res = {"outcome": "done", "ok": True, "exit": 0, "seconds": 0.1, "output": ""}
            if on_end:
                on_end(res)
            return res
        with mock.patch.multiple(pctl, assess_risk=lambda *a: {"level": "low", "score": 0, "reasons": []},
                                 materialize_secrets=lambda *a: [], render_override=lambda *a: {},
                                 persist_release=lambda *a: d.rdir, ensure_network=lambda *a, **k: None,
                                 ensure_volume=lambda *a, **k: None, run=d.run_cmd, refresh_live=lambda *a: [],
                                 routes_from_state=lambda *a, **k: {}, apply_routes=refused,
                                 teardown=lambda *a, **k: d.order.append("teardown"),
                                 prune_releases=lambda *a: None, journal=lambda *a, **k: None,
                                 journal_clear=lambda *a: None), \
                mock.patch.object(jobs, "run_release_step", step):
            return pctl.deploy(d.ctx, d.spec, source="test")

    def test_FIX_a_failed_deploy_does_not_claim_the_previous_release_serves_when_the_edge_was_not_put_back(self):
        with self.assertRaises(pctl.PctlError) as cm:
            self.deploy()
        self.assertNotIn("previous release keeps serving", str(cm.exception))
        self.assertIn("could not be put back", str(cm.exception))
        kinds = [k for k, _ in self.d.events]
        self.assertIn("edge.routes_not_restored", kinds)
        hist = self.d.ctx.env_dir("shop", "production") / "history.jsonl"
        rec = json.loads(hist.read_text().splitlines()[-1])
        self.assertEqual(rec["result"], "failed")
        self.assertIn("refused the config", rec["edge_not_restored"])

    def test_restore_routes_says_none_when_it_worked(self):
        with mock.patch.multiple(pctl, routes_from_state=lambda *a, **k: {}, apply_routes=lambda *a, **k: None):
            self.assertIsNone(pctl.restore_routes(self.d.ctx, "shop", "production", "test"))
        self.assertEqual(self.d.events, [])

    def test_FIX_no_caller_suppresses_putting_the_edge_back(self):
        for name in sorted(f.name for f in (ROOT / "pctl").glob("*.py")):
            lines = (ROOT / "pctl" / name).read_text().splitlines()
            for i, line in enumerate(lines):
                if "apply_routes(ctx, " in line and "routes_from_state(ctx))" in line and "suppress" in lines[i - 1]:
                    self.assertIn("a refresh", line, f"{name}:{i + 1} suppresses putting the edge back")


class RestoreCounts(unittest.TestCase):
    def test_FIX_a_database_that_could_not_be_counted_says_so(self):
        src = (ROOT / "pctl" / "pitr.py").read_text()
        i = src.index("counts = svcmod.table_counts(p, eng, db)")
        self.assertIn('res["databases"][db] = {"error":', src[i:i + 600])

    def test_FIX_a_promotion_says_when_its_first_base_backup_failed(self):
        import standby
        import pitr
        import succession
        t = standby._Promotion.__new__(standby._Promotion)
        t.ctx, t.log, t.there, t.j = None, [], {}, {}
        t.p = SimpleNamespace(boot=lambda ctx: {"started": ["shop/production"], "failed": []}, all_active=lambda ctx: [])
        t.svcmod = SimpleNamespace(all_services=lambda ctx: [{"name": n, "pitr": {"on": True}} for n in ("main", "side")])

        def base(svcmod, p, ctx, name):
            if name == "main":
                raise RuntimeError("no space left")
        with mock.patch.multiple(pitr, on=lambda rec: True, base_backup=base), mock.patch.object(succession, "switch_on", lambda p, there: []):
            self.assertEqual(t.boot()["failed"], [])
        self.assertEqual(t.log[1:3], ["first base backup of main FAILED (no space left): no recovery window here until "
                                     "`pctl service backup main` succeeds", "first base backup of side here"])


class Ratchet(unittest.TestCase):
    def test_silent_broad_handlers_do_not_grow(self):
        r = subprocess.run([sys.executable, "-I", str(ROOT / "tools" / "excepts.py"), "check"], capture_output=True,
                           text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    # what deploys, switches, fences, restores or removes: a silent handler there needs its reason in the documentation
    CRITICAL = {"backuprun", "canary", "desired", "epochs", "failures", "fencing", "handnote", "handover", "healing", "holds", "hostboot", "hostrestore",
                "imagegc", "jobs", "pitr", "recovery", "releasespec", "removal", "rollout", "rootcall", "routing", "safefs", "seeding",
                "services", "serving", "standby", "standbycare", "standbyrole", "succession", "svcrestore", "svcrevive", "svcupdate",
                "transitions", "unpair"}

    def test_the_documentation_names_every_silent_one_that_matters_and_no_other(self):
        sys.path.insert(0, str(ROOT / "tools"))
        self.addCleanup(sys.path.remove, str(ROOT / "tools"))
        import excepts
        self.assertEqual([m for m in sorted(self.CRITICAL) if not (ROOT / "pctl" / f"{m}.py").is_file()], [])
        found = excepts.inventory()
        text = (ROOT / "docs" / "error-handling.md").read_text()
        table = text.split("\n## Broad handlers kept", 1)[1]
        named = {(m, f.strip()) for m, fs in re.findall(r"^\| ([a-z_]+): ([a-z_, ]+) \|", table, re.M) for f in fs.split(",")}
        silent = {(r["module"].removesuffix(".py"), r["function"].rsplit(".", 1)[-1]) for r in found if r["silent"]}
        self.assertEqual(named, {(m, f) for m, f in silent if m in self.CRITICAL})
        self.assertEqual([int(n) for n in re.search(r"inventory: (\d+) broad handlers,\s+(\d+) of them silent", text).groups()],
                         [len(found), sum(r["silent"] for r in found)])


if __name__ == "__main__":
    unittest.main()
