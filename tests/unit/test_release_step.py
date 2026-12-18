"""The release command inside a deploy (pctl.deploy, docs/jobs.md "Release command"): it runs after the images are on
the host and before anything starts; a failure tears the new release down, marks it failed (not retried by itself),
records the output, and nothing is started or switched. Docker, Caddy and the host are stubbed."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import jobs  # noqa: E402
import pctl  # noqa: E402


class Deploy(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = Path(self.tmp.name)
        conf = t / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{t}/state"\nrun_dir = "{t}/run"\nrepo_dir = "{t}/repo"\ndomain = "x.test"\n')
        self.ctx = pctl.Ctx(conf)
        self.events, self.order = [], []
        self.ctx.event = lambda kind, **kv: self.events.append((kind, kv))
        envc = {**pctl.ENV_DEFAULTS, "hosts": [], "_env": "production", "preview": False}
        meta = {"route_service": "web", "port": 8080, "health_path": "/", "backup_volumes": [],
                "release_step": {"command": ["rake", "db:migrate"], "service": "web", "timeout": 60}}
        identity = {"render": pctl.RENDER_VERSION, "app": "shop", "env": "production", "env_config": envc, "meta": meta,
                    "compose": {"services": {"web": {"image": "img@sha256:" + "1" * 64}}}, "secrets_sha256": None}
        rid = pctl.sha256_hex(pctl.canonical(identity))
        self.spec = {**identity, "release": rid, "project": f"shop-production-{rid[:12]}", "violations": []}
        self.rdir = Path(self.tmp.name) / "rdir"
        self.rdir.mkdir()
        self.containers = {}                          # docker inspect answers: name -> State

    def tearDown(self):
        self.tmp.cleanup()

    def run_cmd(self, cmd, check=True, timeout=None, **kw):
        if "up" in cmd:
            self.order.append("up")
        if cmd[:2] == ["docker", "inspect"]:
            st = self.containers.get(cmd[-1])
            return subprocess.CompletedProcess(cmd, 0 if st else 1, json.dumps(st) if st else "", "")
        if cmd[:3] == ["docker", "rm", "-f"]:
            self.containers.pop(cmd[-1], None)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    def deploy(self, step_result):
        def step(p, ctx, spec, rdir, runner=None, on_start=None, on_end=None):
            if on_start:
                on_start("r1", f"paas-release-shop-production-r1")
            self.order.append("release")
            res = {"outcome": "done" if step_result["ok"] else "failed", **step_result}
            if on_end:
                on_end(res)
            return res
        with mock.patch.multiple(pctl, assess_risk=lambda *a: {"level": "low", "score": 0, "reasons": []},
                                 materialize_secrets=lambda *a: [], render_override=lambda *a: {},
                                 persist_release=lambda *a: self.rdir, ensure_network=lambda *a, **k: None,
                                 ensure_volume=lambda *a, **k: None, run=self.run_cmd, refresh_live=lambda *a: [],
                                 routes_from_state=lambda *a, **k: {}, apply_routes=lambda *a, **k: None,
                                 teardown=lambda *a, **k: self.order.append("teardown"),
                                 prune_releases=lambda *a: None, journal=lambda *a, **k: None,
                                 journal_clear=lambda *a: None), \
                mock.patch.object(jobs, "run_release_step", step):
            return pctl.deploy(self.ctx, self.spec, source="test")

    def test_a_failed_release_command_starts_nothing(self):
        with self.assertRaisesRegex(pctl.PctlError, "release command"):
            self.deploy({"ok": False, "exit": 2, "seconds": 1.0, "output": "PG::UndefinedTable"})
        self.assertEqual(self.order, ["release", "teardown"])                    # never `compose up`
        edir = self.ctx.env_dir("shop", "production")
        self.assertTrue((edir / "failed" / self.spec["release"]).exists())       # not retried by itself
        self.assertIsNone(self.ctx.active("shop", "production"))
        kind, ev = self.events[-1]
        self.assertEqual((kind, ev["stage"]), ("deploy.failed", "release"))
        rec = json.loads((edir / "history.jsonl").read_text().splitlines()[-1])
        self.assertEqual((rec["result"], rec["stage"], rec["retryable"]), ("failed", "release", False))
        self.assertIn("PG::UndefinedTable", rec["logs"])

    def test_the_release_command_runs_before_anything_starts(self):
        self.assertEqual(self.deploy({"ok": True, "exit": 0, "seconds": 0.4, "output": ""}), "deployed")
        self.assertEqual(self.order, ["release", "up"])
        self.assertEqual(self.ctx.active("shop", "production")["release"], self.spec["release"])

    # ---- the ledger (0.19): at most one finished run per release; a run that was cut off waits for a person
    def again(self):
        """Deploy the same release once more, as a rollback or a re-deploy would (active.json removed)."""
        (self.ctx.env_dir("shop", "production") / "active.json").unlink()
        self.order.clear()
        return self.deploy({"ok": True, "exit": 0, "seconds": 0.1, "output": ""})

    def test_a_finished_command_is_not_run_again(self):
        self.deploy({"ok": True, "exit": 0, "seconds": 0.4, "output": ""})
        self.assertEqual(self.again(), "deployed")
        self.assertEqual(self.order, ["up"])                                     # skipped: it finished before
        led = jobs.step_state(pctl, self.ctx, "shop", "production", self.spec["release"])
        self.assertEqual(led["phase"], "done")

    def test_a_release_that_was_active_before_the_ledger_is_not_run_again(self):
        pctl.record(self.ctx, self.spec, "active", source="test")               # history from 0.18: no ledger entry
        self.assertEqual(self.deploy({"ok": True, "exit": 0, "seconds": 0.4, "output": ""}), "deployed")
        self.assertEqual(self.order, ["up"])

    def test_a_command_cut_off_half_way_holds_the_deploy_until_a_person_decides(self):
        jobs.step_mark(pctl, self.ctx, "shop", "production", self.spec["release"], "started", source="test")
        with self.assertRaisesRegex(pctl.PctlError, "held"):
            self.deploy({"ok": True, "exit": 0, "seconds": 0.4, "output": ""})
        self.assertEqual(self.order, ["teardown"])                               # nothing ran, nothing started
        self.assertEqual(self.events[-1][0], "deploy.release_step_interrupted")
        jobs.step_mark(pctl, self.ctx, "shop", "production", self.spec["release"], "resolved-rerun", by="ops")
        self.order.clear()
        self.assertEqual(self.deploy({"ok": True, "exit": 0, "seconds": 0.4, "output": ""}), "deployed")
        self.assertEqual(self.order, ["release", "up"])

    def test_a_command_marked_done_by_a_person_is_skipped(self):
        jobs.step_mark(pctl, self.ctx, "shop", "production", self.spec["release"], "started", source="test")
        jobs.step_mark(pctl, self.ctx, "shop", "production", self.spec["release"], "resolved-done", by="ops")
        self.assertEqual(self.deploy({"ok": True, "exit": 0, "seconds": 0.4, "output": ""}), "deployed")
        self.assertEqual(self.order, ["up"])

    def test_a_failed_command_runs_again_when_a_person_deploys_it_again(self):
        with self.assertRaises(pctl.PctlError):
            self.deploy({"ok": False, "exit": 2, "seconds": 1.0, "output": "x"})
        self.order.clear()
        self.assertEqual(self.deploy({"ok": True, "exit": 0, "seconds": 0.4, "output": ""}), "deployed")
        self.assertEqual(self.order, ["release", "up"])

    # ---- 0.20 (Review #7, R7-5): an execution identity, the container's own exit code, decisions under the lock
    def cut_off(self, container="paas-release-shop-production-r9"):
        jobs.step_mark(pctl, self.ctx, "shop", "production", self.spec["release"], "started", source="test",
                       run="r9", container=container)

    def test_the_ledger_names_the_run_and_its_container_before_it_starts(self):
        self.deploy({"ok": True, "exit": 0, "seconds": 0.4, "output": ""})
        rows = [json.loads(x) for x in jobs.ledger_path(self.ctx, "shop", "production").read_text().splitlines()]
        self.assertEqual([r["phase"] for r in rows], ["started", "done"])
        self.assertEqual((rows[0]["run"], rows[0]["container"], rows[1]["run"]),
                         ("r1", "paas-release-shop-production-r1", "r1"))

    def test_a_command_still_running_holds_and_cannot_be_decided(self):
        self.cut_off()
        self.containers["paas-release-shop-production-r9"] = {"Running": True, "ExitCode": 0}
        with self.assertRaisesRegex(pctl.PctlError, "still running"):
            self.deploy({"ok": True, "exit": 0, "seconds": 0.4, "output": ""})
        for action in ("rerun", "done"):
            with self.assertRaisesRegex(jobs.JobError, "still running"), mock.patch.object(pctl, "run", self.run_cmd):
                jobs.resolve_step(pctl, self.ctx, "shop", "production", None, action, "ops")

    def test_a_command_that_finished_after_pctl_died_is_recorded_done_from_its_exit_code(self):
        self.cut_off()
        self.containers["paas-release-shop-production-r9"] = {"Running": False, "ExitCode": 0}
        self.assertEqual(self.deploy({"ok": True, "exit": 0, "seconds": 0.4, "output": ""}), "deployed")
        self.assertEqual(self.order, ["up"])                                     # not run again
        st = jobs.step_state(pctl, self.ctx, "shop", "production", self.spec["release"])
        self.assertEqual((st["phase"], st["settled"]), ("done", "from the container's exit code"))
        self.assertNotIn("paas-release-shop-production-r9", self.containers)    # removed once read

    def test_a_killed_command_still_waits_for_a_person(self):
        for state in ({"Running": False, "ExitCode": 137}, {"Running": False, "ExitCode": 1, "OOMKilled": True}):
            with self.subTest(state):
                self.cut_off()
                self.containers["paas-release-shop-production-r9"] = state
                with self.assertRaisesRegex(pctl.PctlError, "stopped part way"):
                    self.deploy({"ok": True, "exit": 0, "seconds": 0.4, "output": ""})

    def retire(self, state, fail_mark=False):
        """pctl.teardown on a release whose command's container is `state`, with the ledger append failing when
        `fail_mark`; returns the docker calls made."""
        self.cut_off()
        name = "paas-release-shop-production-r9"
        c = {"Id": "cid-r9", "Name": "/" + name, "State": state,
             "Config": {"Labels": {"paas.job": "release", "paas.job.run": "r9"}}}
        calls = []

        def run(cmd, check=True, timeout=None, **kw):
            calls.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, "", "")
        real = pctl.append_jsonl

        def append(path, rec):
            if fail_mark and "release-step" in str(path) or fail_mark and str(path).endswith(".jsonl") and \
                    rec.get("phase") in ("done", "failed", "interrupted"):
                raise OSError(28, "No space left on device")
            return real(path, rec)
        with mock.patch.object(pctl, "containers", side_effect=lambda f, jobs=False: [c] if f[0].startswith("paas.app") else []), \
                mock.patch.object(pctl, "run", run), mock.patch.object(pctl, "append_jsonl", append), \
                mock.patch.object(jobs, "mirror_append", side_effect=OSError(28, "No space left on device")
                                  if fail_mark else (lambda *a: None)):
            pctl.teardown(self.ctx, "shop", "production", self.spec["release"])
        return [x for x in calls if x[0] == "docker"]

    def test_teardown_keeps_a_command_container_whose_outcome_cannot_be_written(self):
        """P0 evidence review: 0.23's settle_before_removal swallowed a failed ledger write and teardown removed the
        container anyway: the exit code (the only evidence of what a migration did) was gone, and the run looked as
        if it never reported back. The container is kept until its outcome is written."""
        calls = self.retire({"Running": False, "ExitCode": 0}, fail_mark=True)
        self.assertNotIn(["docker", "rm", "-f", "cid-r9"], calls)
        self.assertIn("teardown.evidence_kept", [k for k, _ in self.events])
        self.assertIn("release_step.evidence_kept", [k for k, _ in self.events])
        st = jobs.step_state(pctl, self.ctx, "shop", "production", self.spec["release"])
        self.assertEqual(st["phase"], "started")                                 # nothing pretended

    def test_teardown_removes_it_once_its_outcome_is_written(self):
        calls = self.retire({"Running": False, "ExitCode": 0})
        self.assertIn(["docker", "rm", "-f", "cid-r9"], calls)
        st = jobs.step_state(pctl, self.ctx, "shop", "production", self.spec["release"])
        self.assertEqual((st["phase"], st["exit"]), ("done", 0))

    def test_a_running_command_is_stopped_but_kept_when_its_interruption_cannot_be_written(self):
        calls = self.retire({"Running": True, "ExitCode": 0}, fail_mark=True)
        self.assertEqual([x[:2] for x in calls if x[1] in ("stop", "rm")], [["docker", "stop"]])

    def test_a_command_that_failed_on_its_own_is_recorded_failed(self):
        self.cut_off()
        self.containers["paas-release-shop-production-r9"] = {"Running": False, "ExitCode": 2}
        self.assertEqual(self.deploy({"ok": True, "exit": 0, "seconds": 0.4, "output": ""}), "deployed")
        self.assertEqual(self.order, ["release", "up"])                          # its own failure: like any failure

    def test_a_decision_meant_for_a_cut_off_run_cannot_land_on_the_next_one(self):
        self.cut_off(container=None)
        jobs.resolve_step(pctl, self.ctx, "shop", "production", None, "rerun", "ops")
        # the rerun has failed since; a second "done" typed for the first cut-off run finds nothing to decide
        jobs.step_mark(pctl, self.ctx, "shop", "production", self.spec["release"], "failed", exit=2)
        with self.assertRaisesRegex(jobs.JobError, "not cut off"):
            jobs.resolve_step(pctl, self.ctx, "shop", "production", self.spec["release"], "done", "ops")


if __name__ == "__main__":
    unittest.main()
