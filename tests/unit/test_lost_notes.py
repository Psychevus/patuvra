"""Independent review of 0.24.0 (2026-12-18), findings on scheduled jobs and release commands: R11-59, R11-60.

R11-59  A retirement note lost to a failed write (ENOSPC and the like) let teardown or GC remove a job's container
        whose command had run; the runner found no container and no note, recorded the run "not_started"
        (retry_safe) and the slot ran a second time. Now: no note on disk, no removal; a container that is gone with
        nothing recording why is "uncertain"; "not_started" needs Docker to show the container made and never
        started, or Compose not run at all (the image is not on the host).
R11-60  A release command's container with no entry of its own in the ledger, whose witnesses could not be read,
        was removed by teardown and GC. It stays now.
"""
from __future__ import annotations

import errno
import os
import subprocess
import unittest
from unittest import mock

import test_jobs  # noqa: I001 - first: it puts pctl/ on the path
import test_release_step
import jobs

pctl = test_jobs.pctl                   # the module the job tests run against (loaded by test_jobs)
rpctl = test_release_step.pctl          # the one teardown and GC run as (imported by name)

FAILURES = {"ENOSPC": errno.ENOSPC, "EDQUOT": errno.EDQUOT, "EIO": errno.EIO, "EACCES": errno.EACCES,
            "EROFS": errno.EROFS}


def failing_note_writes(code: int, mod=None):
    mod = mod or pctl
    real = mod.write_atomic

    def write(path, *a, **kw):
        if os.path.basename(str(path)).startswith(".retiring-"):
            raise OSError(code, os.strerror(code))
        return real(path, *a, **kw)
    return mock.patch.object(mod, "write_atomic", write)


class RetirementNote(test_jobs.RunBase):
    def hist(self):
        return jobs.history(pctl, self.ctx, "shop", "production", "cleanup", 100)

    def retiring_runner(self, running: bool, honour: bool = True):
        """Teardown or GC retires the release while the job runs (running) or after its command exited 3 and before
        the runner looked. `honour`: the remover keeps the container when note_retiring says it may not go (the
        fixed teardown and GC); False is 0.24's remover, which removed it whatever happened to the note."""
        inner = self.runner(code=1 if running else 3)

        def runner(cmd, **kw):
            r = inner(cmd, **kw)
            if cmd[:2] == ["docker", "compose"]:
                name = cmd[cmd.index("--name") + 1]
                c = {"Config": {"Labels": {"paas.job": "cleanup", "paas.job.run": name.rsplit("-", 1)[1]}},
                     "State": {"Running": running}}
                may_go = jobs.note_retiring(pctl, self.ctx, "shop", "production", c)
                if running:
                    self.containers[name].update(Running=False, ExitCode=137)        # docker stop
                if may_go or not honour:
                    self.containers.pop(name, None)
                return subprocess.CompletedProcess(cmd, 137 if running else 3, "", "")
            return r
        return runner

    def test_FIX_a_lost_note_never_makes_a_run_that_ran_retry_safe(self):
        for name, code in FAILURES.items():
            for running in (True, False):
                with self.subTest(error=name, running=running):
                    self.tearDown()      # the fixture the framework or the last subtest set up: its patch and directory
                    self.setUp()         # a fresh one; the framework's tearDown closes the last
                    with failing_note_writes(code), mock.patch.object(pctl, "once_per", return_value=True):
                        rec = jobs.execute(pctl, self.ctx, "shop", "production", "cleanup", slot=100,
                                           runner=self.retiring_runner(running))
                    self.assertNotEqual(rec["result"], "not_started")
                    self.assertFalse(rec["retry_safe"])
                    # its exit code (137 from the stop, or the command's 3) is still there to read: it ran
                    self.assertIn(rec["result"], ("interrupted", "failed"))
                    self.assertEqual(rec["exit"], 137 if running else 3)
                    self.assertIsNone(jobs.retry_slot(pctl, self.ctx, "shop", "production", "cleanup", 101))
                    self.assertIn("job.evidence_kept", [k for k, _ in self.ctx.events])
                    again = jobs.execute(pctl, self.ctx, "shop", "production", "cleanup", slot=100,
                                         runner=self.runner())
                    self.assertEqual(again["result"], "skipped", "the slot never runs a second time")

    def test_FIX_note_retiring_says_whether_the_container_may_go(self):
        c = {"Config": {"Labels": {"paas.job": "cleanup", "paas.job.run": "0a0a0a0a"}}, "State": {"Running": True}}
        self.assertTrue(jobs.note_retiring(pctl, self.ctx, "shop", "production", c))
        with failing_note_writes(errno.ENOSPC):
            self.assertFalse(jobs.note_retiring(pctl, self.ctx, "shop", "production", c))
        with mock.patch.object(jobs, "_jdir", side_effect=OSError(errno.EIO, "I/O error")):
            self.assertFalse(jobs.note_retiring(pctl, self.ctx, "shop", "production", c))
        self.assertTrue(jobs.note_retiring(pctl, self.ctx, "shop", "production",
                                           {"Config": {"Labels": {"paas.app": "shop"}}}))       # not a job's

    def test_FIX_a_container_gone_with_nothing_recording_why_is_uncertain(self):
        """Removed outside the platform (or by 0.24's remover after a lost note): the image is on the host, Compose
        exited 1 and there is no container. 0.24 recorded not_started (retry_safe)."""
        with failing_note_writes(errno.ENOSPC), mock.patch.object(pctl, "once_per", return_value=True):
            rec = jobs.execute(pctl, self.ctx, "shop", "production", "cleanup", slot=100,
                               runner=self.retiring_runner(True, honour=False))
        self.assertEqual((rec["result"], rec["retry_safe"]), ("uncertain", False))
        self.assertIn("job.uncertain", [k for k, _ in self.ctx.events])
        self.assertIsNone(jobs.retry_slot(pctl, self.ctx, "shop", "production", "cleanup", 101))

    def test_FIX_compose_failing_with_its_image_on_the_host_is_not_never_started(self):
        rec = jobs.execute(pctl, self.ctx, "shop", "production", "cleanup", slot=100,
                           runner=self.runner(code=1, made=False, image=True))
        self.assertEqual((rec["result"], rec["retry_safe"]), ("uncertain", False))

    def test_an_unreadable_note_is_not_taken_for_no_note(self):
        real = os.lstat

        def lstat(path, *a, **kw):
            if os.path.basename(str(path)).startswith(".retiring-"):
                raise PermissionError(errno.EACCES, "Permission denied")
            return real(path, *a, **kw)
        with mock.patch.object(os, "lstat", lstat):
            rec = jobs.execute(pctl, self.ctx, "shop", "production", "cleanup", slot=100,
                               runner=self.runner(code=0, made=False, image=True))
        self.assertEqual((rec["result"], rec["retry_safe"]), ("uncertain", False))

    def test_an_image_not_on_the_host_is_affirmative_evidence_nothing_ran(self):
        rec = jobs.execute(pctl, self.ctx, "shop", "production", "cleanup", slot=100,
                           runner=self.runner(code=1, made=False))
        self.assertEqual((rec["result"], rec["retry_safe"]), ("not_started", True))
        self.assertEqual([c for c in self.calls if c[:2] == ["docker", "compose"]], [], "Compose is not run")
        self.assertEqual(jobs.retry_slot(pctl, self.ctx, "shop", "production", "cleanup", 101), 100)


class ReleaseCommandWitness(unittest.TestCase):
    """Driven through test_release_step.Deploy's fixture (a real teardown with Docker stubbed), not its tests."""

    def setUp(self):
        self.d = test_release_step.Deploy("run_cmd")
        self.d.setUp()
        self.addCleanup(self.d.tearDown)
        self.ctx, self.events, self.spec, self.retire = self.d.ctx, self.d.events, self.d.spec, self.d.retire

    def test_FIX_teardown_and_gc_keep_a_job_container_whose_note_cannot_be_written(self):
        c = {"Id": "cid-j1", "Name": "/paas-job-shop-production-cleanup-0a0a0a0a", "State": {"Running": True},
             "Config": {"Labels": {"paas.managed": "true", "paas.app": "shop", "paas.env": "production",
                                   "paas.release": "f" * 64, "paas.job": "cleanup", "paas.job.run": "0a0a0a0a"}}}
        for where in ("teardown", "gc"):
            with self.subTest(where=where):
                calls = []

                def run(cmd, check=True, timeout=None, **kw):
                    calls.append(cmd)
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                with failing_note_writes(errno.ENOSPC, rpctl), mock.patch.object(rpctl, "run", run), \
                        mock.patch.object(rpctl, "containers", side_effect=lambda f, jobs=False: [c]), \
                        mock.patch.object(rpctl, "stored_spec", return_value={}), \
                        mock.patch.object(rpctl, "all_active", return_value=[], create=True), \
                        mock.patch.object(rpctl, "once_per", return_value=True):
                    if where == "teardown":
                        rpctl.teardown(self.ctx, "shop", "production", "f" * 64)
                    else:
                        with mock.patch("canary.all_running", return_value=[]):
                            rpctl.gc(self.ctx)
                self.assertEqual([c for c in calls if c[1] == "rm"], [])


    def test_FIX_no_ledger_entry_and_unreadable_witnesses_keep_the_container(self):
        """The independent review's probe: no entry of the container's own in the ledger, the witnesses cannot be
        read. 0.24 requested its removal."""
        with mock.patch.object(jobs, "step_state", return_value=None), \
                mock.patch.object(jobs, "witness_summary", side_effect=jobs.WitnessUnreadable("not available")):
            calls = self.retire({"Running": False, "ExitCode": 0})
        self.assertEqual([c for c in calls if c[1] == "rm"], [])
        self.assertIn("teardown.evidence_kept", [k for k, _ in self.events])

    def test_its_own_recorded_outcome_lets_it_go_even_without_witnesses(self):
        st = {"phase": "done", "container": "paas-release-shop-production-r9", "release": self.spec["release"]}
        with mock.patch.object(jobs, "step_state", return_value=st), \
                mock.patch.object(jobs, "witness_summary", side_effect=jobs.WitnessUnreadable("not available")):
            calls = self.retire({"Running": False, "ExitCode": 0})
        self.assertIn(["docker", "rm", "-f", "-v", "cid-r9"], calls)

    def test_settle_before_removal_says_keep_for_every_unreadable_witness(self):
        c = {"Name": "/paas-release-shop-production-r9", "State": {"Running": False, "ExitCode": 0}}
        for err in (jobs.WitnessUnreadable("journal timed out"), jobs.WitnessUnreadable("permission denied")):
            with self.subTest(err=str(err)), mock.patch.object(jobs, "step_state", return_value=None), \
                    mock.patch.object(jobs, "witness_summary", side_effect=err):
                self.assertFalse(jobs.settle_before_removal(rpctl, self.ctx, "shop", "production",
                                                            self.spec["release"], c))


if __name__ == "__main__":
    unittest.main()
