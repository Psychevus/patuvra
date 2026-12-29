"""A scheduled job stopped because its release was retired (a deploy, teardown, GC) is recorded as interrupted,
not as a failure of the job (R9-3, B-GC). The real-Docker half is the "retire" case of tests/realistic/jobs_e2e.py.
Run: python3 -m unittest discover -s tests/unit -v"""
import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
spec = importlib.util.spec_from_file_location("pctl_retire", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pctl)
import jobs  # noqa: E402


def container(job="nightly", run="0a1b2c3d", running=True, release="r1"):
    return {"Id": "c" * 64, "Name": f"/paas-job-shop-production-{job}-{run}",
            "Config": {"Labels": {"paas.managed": "true", "paas.app": "shop", "paas.env": "production",
                                  "paas.release": release, "paas.job": job, "paas.job.run": run}},
            "State": {"Running": running, "ExitCode": 0}}


class Note(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        self.ctx = SimpleNamespace(env_dir=lambda a, e: base / a / e)
        self.jd = base / "shop" / "production" / "jobs"
        self.p = SimpleNamespace(write_atomic=lambda path, data: Path(path).write_text(data), iso=lambda: "now")

    def test_a_running_job_gets_a_note_its_runner_consumes_once(self):
        jobs.note_retiring(self.p, self.ctx, "shop", "production", container())
        self.assertTrue((self.jd / ".retiring-0a1b2c3d").exists())
        self.assertTrue(jobs._retired_note(self.ctx, "shop", "production", "0a1b2c3d"))
        self.assertFalse(jobs._retired_note(self.ctx, "shop", "production", "0a1b2c3d"))

    def test_no_note_for_release_commands_stopped_containers_or_odd_run_ids(self):
        for c in (container(job="release"), container(running=False), container(run="../../x"), container(run="")):
            jobs.note_retiring(self.p, self.ctx, "shop", "production", c)
        self.assertFalse(self.jd.exists() and any(self.jd.iterdir()))


NOTHING = SimpleNamespace(returncode=0, stdout="", stderr="")       # what Docker answers here


class GC(unittest.TestCase):
    def test_gc_notes_a_running_job_and_settles_a_release_command_before_removing_them(self):
        order = []
        cs = [container(), container(job="release", run="1111aaaa")]
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        (Path(tmp.name) / "apps/shop/production").mkdir(parents=True)       # an environment of this server
        ctx = SimpleNamespace(state=Path(tmp.name), run=Path(tmp.name) / "run", event=lambda *a, **k: None,
                              active=lambda a, e: None)
        with mock.patch.object(pctl, "all_active", return_value=[]), \
             mock.patch.object(pctl, "containers", return_value=cs), \
             mock.patch.object(pctl, "run", side_effect=lambda cmd, **kw: order.append(("run", cmd[:3])) or NOTHING), \
             mock.patch.object(jobs, "note_retiring", side_effect=lambda *a: order.append(("note", a[-1]["Name"]))), \
             mock.patch.object(jobs, "settle_before_removal", side_effect=lambda *a: order.append(("settle", a[-1]["Name"])) or True), \
             mock.patch.dict(sys.modules, {"canary": SimpleNamespace(all_running=lambda p, c: [])}):
            pctl.gc(ctx)
        names = [x for x in order if x[0] in ("note", "settle")]
        self.assertEqual([n[0] for n in names], ["note", "settle"])
        first_rm = order.index(("run", ["docker", "rm", "-f"]))
        self.assertLess(order.index(names[0]), first_rm)


class GCKeepsEvidence(unittest.TestCase):
    def test_gc_does_not_remove_a_release_command_container_it_could_not_settle(self):
        """P0 evidence review: GC removed the container whatever settle_before_removal managed to write."""
        order = []
        cs = [container(job="release", run="1111aaaa")]
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        (Path(tmp.name) / "apps/shop/production").mkdir(parents=True)       # an environment of this server
        ctx = SimpleNamespace(state=Path(tmp.name), run=Path(tmp.name) / "run", event=lambda *a, **k: None,
                              active=lambda a, e: None)
        with mock.patch.object(pctl, "all_active", return_value=[]), \
             mock.patch.object(pctl, "containers", return_value=cs), \
             mock.patch.object(pctl, "run", side_effect=lambda cmd, **kw: order.append(cmd[:3]) or NOTHING), \
             mock.patch.object(jobs, "settle_before_removal", return_value=False), \
             mock.patch.dict(sys.modules, {"canary": SimpleNamespace(all_running=lambda p, c: [])}):
            removed = pctl.gc(ctx)
        self.assertNotIn(["docker", "rm", "-f"], order)
        self.assertEqual(removed, [])


if __name__ == "__main__":
    unittest.main()
