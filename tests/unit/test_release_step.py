"""The release command inside a deploy (pctl.deploy, docs/jobs.md "Release command"): it runs after the images are on
the host and before anything starts; a failure tears the new release down, marks it failed (not retried by itself),
records the output, and nothing is started or switched. Docker, Caddy and the host are stubbed."""
import contextlib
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
import rollout  # noqa: E402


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
        self.ends_with = {"ExitCode": 0}              # what a container that runs ends with, for whoever waits for it
        self.silent = False                           # Docker does not answer
        patch = mock.patch.multiple(jobs, DOCKER_BACK=-1, time=mock.Mock(wraps=jobs.time, sleep=lambda s: None))
        patch.start()
        self.addCleanup(patch.stop)

    def tearDown(self):
        self.tmp.cleanup()

    def anew(self):
        self.doCleanups()
        self.tearDown()
        self.setUp()

    def run_cmd(self, cmd, check=True, timeout=None, **kw):
        if "up" in cmd:
            self.order.append("up")
        if self.silent and cmd[0] == "docker" and "up" not in cmd:
            return subprocess.CompletedProcess(cmd, 1, "", "Cannot connect to the Docker daemon at unix:///var/run/docker.sock")
        if cmd[:2] == ["docker", "inspect"]:
            st = self.containers.get(cmd[-1])
            return subprocess.CompletedProcess(cmd, 0 if st else 1, json.dumps(st) if st else "", "" if st else f"Error: No such object: {cmd[-1]}")
        if cmd[:2] in (["docker", "wait"], ["docker", "stop"]):
            self.order.append(cmd[1])
            self.containers[cmd[-1]].update({"Running": False, **(self.ends_with if cmd[1] == "wait" else {"ExitCode": 143})})
        if cmd[:3] == ["docker", "rm", "-f"]:
            self.containers.pop(cmd[-1], None)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    def deploy(self, step_result):
        def step(p, ctx, spec, rdir, runner=None, on_start=None, on_told=None, on_end=None):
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
    def test_each_deploy_of_a_pass_has_its_own_time(self):
        with mock.patch.object(rollout.unittime, "allow", lambda s=0: self.order.append(("time", s))):
            self.deploy({"ok": True, "exit": 0, "seconds": 1.0, "output": "", "outcome": "done"})
        self.assertEqual((self.order[0], self.order.count(("time", 0))), (("time", 0), 1), self.order)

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
    def cut_off(self, container="paas-release-shop-production-r9", **kv):
        jobs.step_mark(pctl, self.ctx, "shop", "production", self.spec["release"], "started", source="test",
                       run="r9", container=container, **kv)

    def test_the_ledger_names_the_run_and_its_container_before_it_starts(self):
        self.deploy({"ok": True, "exit": 0, "seconds": 0.4, "output": ""})
        rows = [json.loads(x) for x in jobs.ledger_path(self.ctx, "shop", "production").read_text().splitlines()]
        self.assertEqual([r["phase"] for r in rows], ["started", "done"])
        self.assertEqual((rows[0]["run"], rows[0]["container"], rows[1]["run"]),
                         ("r1", "paas-release-shop-production-r1", "r1"))

    def test_a_command_still_running_cannot_be_decided(self):
        self.cut_off()
        self.containers["paas-release-shop-production-r9"] = {"Running": True, "ExitCode": 0}
        for action in ("rerun", "done"):
            with self.assertRaisesRegex(jobs.JobError, "still running"), mock.patch.object(pctl, "run", self.run_cmd):
                jobs.resolve_step(pctl, self.ctx, "shop", "production", None, action, "ops")
            self.silent = True                                                  # nor while Docker does not say whether it runs
            with self.assertRaisesRegex(jobs.JobError, "does not say whether"), mock.patch.object(pctl, "run", self.run_cmd):
                jobs.resolve_step(pctl, self.ctx, "shop", "production", None, action, "ops")
            self.silent = False

    def test_FIX_the_next_deploy_waits_for_a_command_that_runs_on_without_its_pctl(self):
        """R14-333: docs/jobs.md said so, and the next pass stopped the migration in the middle of its work."""
        went = {"ok": True, "exit": 0, "seconds": 0.4, "output": ""}
        for ends, order in (({"ExitCode": 0}, ["wait", "up"]), ({"ExitCode": 2}, ["wait", "release", "up"])):      # its own failure: like any
            with self.subTest(ends):
                self.anew()
                self.cut_off()
                self.containers["paas-release-shop-production-r9"] = {"Running": True, "ExitCode": 0}
                self.ends_with = ends
                self.assertEqual(self.deploy(went), "deployed")
                self.assertEqual(self.order, order)
                self.assertEqual(self.containers, {})

    def test_a_ledger_that_somebody_took_away_hides_none(self):
        self.cut_off()
        self.containers["paas-release-shop-production-r9"] = {"Running": True, "ExitCode": 0}
        ledger = jobs.ledger_path(self.ctx, "shop", "production")
        with mock.patch.object(pctl, "stored_spec", return_value=self.spec), mock.patch.object(pctl, "run", self.run_cmd):
            self.assertEqual(len(jobs.at_work(pctl, self.ctx, "shop", "production")), 1)          # of the two copies one is enough, and it is the same one
            for of in (ledger, jobs.mirror_path(self.ctx, "shop", "production")):
                kept = of.read_bytes()
                of.unlink()
                self.assertEqual([st["run"] for st in jobs.at_work(pctl, self.ctx, "shop", "production")], ["r9"], of)
                of.write_bytes(kept)

    def test_a_deploy_of_another_release_waits_for_it_too(self):
        other = "e" * 64
        jobs.step_mark(pctl, self.ctx, "shop", "production", other, "started", source="test", run="r8", container="paas-release-shop-production-r8")
        self.containers["paas-release-shop-production-r8"] = {"Running": True, "ExitCode": 0}
        self.ends_with = {"ExitCode": 3}
        self.assertEqual(self.deploy({"ok": True, "exit": 0, "seconds": 0.4, "output": ""}), "deployed")
        self.assertEqual(self.order, ["wait", "release", "up"])                  # never two of them at once
        self.assertEqual(jobs.step_state(pctl, self.ctx, "shop", "production", other)["phase"], "failed")

    def test_it_has_the_rest_of_its_time_and_no_more(self):
        self.cut_off()
        self.containers["paas-release-shop-production-r9"] = {"Running": True, "ExitCode": 0}
        with mock.patch.object(pctl, "stored_spec", return_value=self.spec), mock.patch.object(pctl, "run", self.run_cmd):
            now = pctl.now()
            with mock.patch.object(pctl, "now", return_value=now + 45):
                self.assertAlmostEqual(jobs.at_work(pctl, self.ctx, "shop", "production")[0]["left"], 15, delta=2)              # of 60 s
        with mock.patch.object(pctl, "stored_spec", return_value=self.spec), mock.patch.object(pctl, "now", return_value=now + 3000), \
                self.assertRaisesRegex(pctl.PctlError, "held because of its release command.*exit 124"):
            self.deploy({"ok": True, "exit": 0, "seconds": 0.4, "output": ""})
        self.assertEqual(self.order, ["stop", "teardown"])
        st = jobs.step_state(pctl, self.ctx, "shop", "production", self.spec["release"])
        self.assertEqual((st["phase"], st["timed_out"]), ("interrupted", True))

    def test_nothing_is_deployed_while_docker_does_not_say(self):
        self.cut_off()
        self.silent = True
        with self.assertRaisesRegex(pctl.PctlError, "Docker does not say whether the release command"):
            self.deploy({"ok": True, "exit": 0, "seconds": 0.4, "output": ""})
        self.assertEqual(self.order, [])
        self.assertEqual(jobs.step_state(pctl, self.ctx, "shop", "production", self.spec["release"])["phase"], "started")

    def test_FIX_a_command_that_never_started_is_not_taken_for_done(self):
        """R14-334: pctl was killed between the moment its container was made and the moment it started. Docker's record says "ExitCode": 0, the
        ledger said done, and the release went live without its migration."""
        self.cut_off()
        never = {"Status": "created", "Running": False, "ExitCode": 0, "StartedAt": "0001-01-01T00:00:00Z"}
        self.containers["paas-release-shop-production-r9"] = never
        self.assertEqual(self.deploy({"ok": True, "exit": 0, "seconds": 0.4, "output": ""}), "deployed")
        self.assertEqual(self.order, ["release", "up"])
        self.anew()
        self.retire(never)
        st = jobs.step_state(pctl, self.ctx, "shop", "production", self.spec["release"])
        self.assertEqual((st["phase"], st["settled"]), ("failed", jobs.NEVER_RAN))

    def test_FIX_a_command_that_was_stopped_part_way_is_never_run_again_by_itself(self):
        """R14-336: after Ctrl-C (130), after a power cut (Docker gives a container it did not see end the code 255), and whatever the command
        ended with once pctl was told to stop (a tool that ends its current migration well and leaves out the others)."""
        for code, told in ((130, False), (255, False), (1, True), (0, True)):
            for how in ("deploy", "teardown"):
                with self.subTest(code=code, told=told, how=how):
                    self.anew()
                    state = {"Status": "exited", "Running": False, "ExitCode": code, "StartedAt": "2026-12-25T16:07:52Z"}
                    self.cut_off(**({"told": True} if told else {}))
                    self.containers["paas-release-shop-production-r9"] = state
                    if how == "teardown":
                        self.retire(state, mark=False)
                        self.assertEqual(jobs.step_state(pctl, self.ctx, "shop", "production", self.spec["release"])["phase"], "interrupted")
                    with self.assertRaisesRegex(pctl.PctlError, "stopped part way"):
                        self.deploy({"ok": True, "exit": 0, "seconds": 0.4, "output": ""})
                    self.assertEqual(self.order, ["teardown"])

    @contextlib.contextmanager
    def pctl_is_gone(self):
        """In the middle of the release command, whose container works on: (the deploy's journal, the container's state)."""
        self.cut_off()
        state = self.containers["paas-release-shop-production-r9"] = {"Running": True, "ExitCode": 0}
        journal = self.ctx.env_dir("shop", "production") / pctl.JOURNAL
        journal.write_text(json.dumps({"release": self.spec["release"], "phase": "starting", "project": self.spec["project"], "previous": None}))
        with mock.patch.multiple(pctl, run=self.run_cmd, stored_spec=lambda *a: self.spec, restore_routes=lambda *a: None,
                                 teardown=lambda *a, **k: self.order.append("teardown")):
            yield journal, state

    def test_recovery_ends_a_command_whose_time_is_over(self):
        """One that hangs keeps its environment for as long as its time limit says (60 s here), not for ever."""
        with self.pctl_is_gone() as (journal, _):
            began = pctl.parse_iso(jobs.step_state(pctl, self.ctx, "shop", "production", self.spec["release"])["ts"])       # in whole seconds, and this one may be over by now
            for later, said in ((59, 0), (61, 1)):
                with mock.patch.object(pctl, "now", return_value=began + later):
                    self.assertEqual(len(pctl.recover(self.ctx)), said)
        self.assertEqual((self.order, journal.exists()), (["teardown"], False))

    def test_recovery_leaves_a_command_that_is_at_work(self):
        with self.pctl_is_gone() as (journal, state):
            self.assertEqual(pctl.recover(self.ctx), [])
            self.assertTrue(journal.exists())                                    # gc goes by it: the container stays
            self.silent = True
            self.assertEqual(pctl.recover(self.ctx), [])
            self.silent = False
            self.assertEqual(self.order, [])
            state.update(Running=False, ExitCode=0)
            self.assertIn("rolled back interrupted deploy", pctl.recover(self.ctx)[0])
        self.assertEqual(self.order, ["teardown"])
        self.assertFalse(journal.exists())

    def test_a_command_that_finished_after_pctl_died_is_recorded_done_from_its_exit_code(self):
        self.cut_off()
        self.containers["paas-release-shop-production-r9"] = {"Running": False, "ExitCode": 0}
        self.assertEqual(self.deploy({"ok": True, "exit": 0, "seconds": 0.4, "output": ""}), "deployed")
        self.assertEqual(self.order, ["up"])                                     # not run again
        st = jobs.step_state(pctl, self.ctx, "shop", "production", self.spec["release"])
        self.assertEqual((st["phase"], st["settled"]), ("done", "from the container's exit code"))
        self.assertNotIn("paas-release-shop-production-r9", self.containers)    # removed once read

    def test_a_killed_command_still_waits_for_a_person(self):
        for state in ({"Running": False, "ExitCode": 137}, {"Running": False, "ExitCode": 1, "OOMKilled": True},
                      {"Running": False, "ExitCode": 0, "OOMKilled": True}):      # a child of it died: J04
            with self.subTest(state):
                self.cut_off()
                self.containers["paas-release-shop-production-r9"] = state
                with self.assertRaisesRegex(pctl.PctlError, "stopped part way"):
                    self.deploy({"ok": True, "exit": 0, "seconds": 0.4, "output": ""})

    def retire(self, state, fail_mark=False, mark=True):
        """pctl.teardown on a release whose command's container is `state`, with the ledger append failing when
        `fail_mark`; returns the docker calls made."""
        if mark:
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
                mock.patch.object(jobs, "mirror_append", **({"side_effect": OSError(28, "No space left on device")}
                                                            if fail_mark else {"wraps": jobs.mirror_append})):
            pctl.teardown(self.ctx, "shop", "production", self.spec["release"])
        return [x for x in calls if x[0] == "docker"]

    def test_teardown_keeps_a_command_container_whose_outcome_cannot_be_written(self):
        """P0 evidence review: 0.23's settle_before_removal swallowed a failed ledger write and teardown removed the
        container anyway: the exit code (the only evidence of what a migration did) was gone, and the run looked as
        if it never reported back. The container is kept until its outcome is written."""
        calls = self.retire({"Running": False, "ExitCode": 0}, fail_mark=True)
        self.assertEqual([c for c in calls if c[1] == "rm"], [])
        self.assertIn("teardown.evidence_kept", [k for k, _ in self.events])
        self.assertIn("release_step.evidence_kept", [k for k, _ in self.events])
        st = jobs.step_state(pctl, self.ctx, "shop", "production", self.spec["release"])
        self.assertEqual(st["phase"], "started")                                 # nothing pretended

    def test_teardown_removes_it_once_its_outcome_is_written(self):
        calls = self.retire({"Running": False, "ExitCode": 0})
        self.assertIn(["docker", "rm", "-f", "-v", "cid-r9"], calls)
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
