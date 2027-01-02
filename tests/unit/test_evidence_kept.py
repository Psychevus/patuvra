"""E7 of the independent review of 0.24.0: a container kept because its outcome could not be written down (R11-59,
R11-60) must not be kept silently. Root lists it in state/evidence-kept.json; the doctor names it (high) once it has
been kept for ten minutes; the entry goes when a later teardown or GC removes the container."""
from __future__ import annotations

import errno
import subprocess
import unittest
from unittest import mock

import test_jobs  # noqa: F401,I001 - first: it puts pctl/ on the path
import test_release_step
import test_lost_notes as rev

rpctl = test_release_step.pctl
import attention  # noqa: E402
NAME = "paas-job-shop-production-cleanup-0a0a0a0a"


def job_container():
    return {"Id": "cid-j1", "Name": "/" + NAME, "State": {"Running": True},
            "Config": {"Labels": {"paas.managed": "true", "paas.app": "shop", "paas.env": "production",
                                  "paas.release": "f" * 64, "paas.job": "cleanup", "paas.job.run": "0a0a0a0a"}}}


class EvidenceKept(unittest.TestCase):
    def setUp(self):
        self.d = test_release_step.Deploy("run_cmd")
        self.d.setUp()
        self.addCleanup(self.d.tearDown)
        self.ctx = self.d.ctx
        (self.ctx.state / "apps/shop/production").mkdir(parents=True, exist_ok=True)      # an environment of this server

    def retire(self, where: str, note_fails: bool):
        c, calls = job_container(), []

        def run(cmd, check=True, timeout=None, **kw):
            calls.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, "", "")
        patches = [mock.patch.object(rpctl, "run", run),
                   mock.patch.object(rpctl, "containers", side_effect=lambda f, jobs=False: [c]),
                   mock.patch.object(rpctl, "stored_spec", return_value={}),
                   mock.patch.object(rpctl, "all_active", return_value=[], create=True),
                   mock.patch.object(rpctl, "once_per", return_value=True)]
        if note_fails:
            patches.append(rev.failing_note_writes(errno.ENOSPC, rpctl))
        with contextlib_exit(patches):
            if where == "teardown":
                rpctl.teardown(self.ctx, "shop", "production", "f" * 64)
            else:
                with mock.patch("canary.all_running", return_value=[]):
                    rpctl.gc(self.ctx)
        return calls

    def listed(self):
        return rpctl.read_json(self.ctx.state / rpctl.EVIDENCE_KEPT, {}) or {}

    def test_FIX_a_kept_container_is_listed_and_named_by_the_doctor_until_it_goes(self):
        for where in ("teardown", "gc"):
            with self.subTest(where=where):
                (self.ctx.state / rpctl.EVIDENCE_KEPT).unlink(missing_ok=True)
                calls = self.retire(where, note_fails=True)
                self.assertEqual([c for c in calls if c[1] == "rm"], [])
                it = self.listed().get(NAME)
                self.assertIsNotNone(it, "kept, so listed")
                self.assertEqual((it["app"], it["env"], it["kind"]), ("shop", "production", "scheduled job cleanup"))
                since = rpctl.parse_iso(it["since"])
                self.assertEqual(attention.evidence_kept_findings(rpctl, self.ctx, since + 60), [], "not yet: a GC retries")
                f = attention.evidence_kept_findings(rpctl, self.ctx, since + 601)
                self.assertEqual([(x["severity"], x["subject"]) for x in f], [("high", "evidence-kept")])
                self.assertIn(NAME, "\n".join(f[0]["observations"]))
                # the next pass can write the note: the container goes and so does the entry
                calls = self.retire(where, note_fails=False)
                self.assertIn(["docker", "rm", "-f", "-v", "cid-j1"], calls, "with the volumes that Docker made for it alone (R15-88)")
                self.assertNotIn(NAME, self.listed())
                self.assertEqual(attention.evidence_kept_findings(rpctl, self.ctx, since + 601), [])

    def test_kept_again_keeps_its_first_since(self):
        self.retire("gc", note_fails=True)
        first = self.listed()[NAME]["since"]
        with mock.patch.object(rpctl, "iso", return_value="2099-01-01T00:00:00Z"):
            self.retire("gc", note_fails=True)
        self.assertEqual(self.listed()[NAME]["since"], first)

    def test_a_list_that_cannot_be_written_does_not_stop_the_teardown(self):
        real = rpctl.write_atomic

        def write(path, *a, **kw):
            if str(path).endswith(rpctl.EVIDENCE_KEPT):
                raise OSError(errno.ENOSPC, "No space left on device")
            return real(path, *a, **kw)
        with mock.patch.object(rpctl, "write_atomic", write):
            calls = self.retire("teardown", note_fails=True)
        self.assertEqual([c for c in calls if c[1] == "rm"], [])

    def test_a_torn_list_is_no_finding_and_no_crash(self):
        self.ctx.state.mkdir(parents=True, exist_ok=True)
        (self.ctx.state / rpctl.EVIDENCE_KEPT).write_text("{not json")
        self.assertEqual(attention.evidence_kept_findings(rpctl, self.ctx), [])
        (self.ctx.state / rpctl.EVIDENCE_KEPT).write_text('{"x": 3, "y": {"since": "garbage"}}')
        self.assertEqual(attention.evidence_kept_findings(rpctl, self.ctx), [])


class contextlib_exit:
    def __init__(self, cms):
        self.cms = cms

    def __enter__(self):
        import contextlib
        self.stack = contextlib.ExitStack()
        for cm in self.cms:
            self.stack.enter_context(cm)
        return self

    def __exit__(self, *exc):
        return self.stack.__exit__(*exc)


if __name__ == "__main__":
    unittest.main()
