"""The engine's order of steps: what is on disk, what runs and what a visitor gets at each of them, and what is left when
one fails. Each test stands for an error that no test noticed when tools/mutation/run.py put it into the code (TST-06 of the
reassessment of 0.25.0); the id of the mutant is in its name's comment."""
import json
import os
import shutil
import stat
import subprocess
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import asroot
import relfix
from lifecycle import APP, ENV, HOST, V1, V2, V3, V4, Sim, dm

KEY = f"{APP}/{ENV}"


def answer(out="", code=0, err=""):
    return subprocess.CompletedProcess([], code, out, err)


class Engine(Sim):
    def journal(self):
        return self.pctl.read_json(self.edir / self.pctl.JOURNAL)

    def at(self, part: str, look) -> list:
        """What `look()` says each time the engine is about to do the effect with `part` in its name."""
        got, inner = [], self.w.effect

        def effect(what):
            if part in what:
                got.append(look())
            return inner(what)
        self.w.effect = effect
        return got

    def running(self, rid: str) -> bool:
        return any(c["State"]["Running"] for c in self.w.containers.values() if c["Config"]["Labels"].get("paas.release") == rid)

    def extra(self, name: str, *, running=True, **labels) -> dict:
        """A container beside the release's own ones."""
        c = {"Id": self.w.new_id(), "Name": "/" + name, "RestartCount": 0, "State": {"Running": running, "Status": "running" if running else "exited"},
             "Config": {"Labels": {"paas.managed": "true", "paas.app": APP, "paas.env": ENV, **labels}},
             "NetworkSettings": {"Networks": {}}, "HostConfig": {"Mounts": []}}
        self.w.containers[c["Id"]] = c
        return c

    def did(self, *words) -> list[list[str]]:
        return [c for c in self.commands if all(w in c for w in words)]


class Deploying(Engine):
    def test_the_old_release_runs_until_active_json_names_the_new_one(self):                                   # D05
        self.deploy(V1)
        ran = self.at("active.json", lambda: (self.running(V1), self.running(V2)))
        self.deploy(V2)
        self.assertEqual(ran, [(True, True)])
        self.assertSettled(V2)

    def test_the_journal_says_committed_once_active_json_is_written(self):                                     # D03
        phases = []
        self.pctl.fault = lambda point: phases.append((point, (self.journal() or {}).get("phase"), self.active()))
        self.deploy(V1)
        self.assertEqual(phases, [("after-start", "starting", None), ("after-switching", "switching", None),
                                  ("after-switch", "switching", None), ("after-commit", "committed", V1)])

    def test_an_answer_of_another_release_is_no_proof_of_the_switch(self):                                     # D08
        self.deploy(V1)
        self.pctl.probe = lambda *a, **k: (200, V1)                       # the edge still sends requests to the old one
        with self.assertRaisesRegex(self.pctl.DeployFailed, "proxy-verify"):
            self.deploy(V2)
        self.assertSettled(V1)

    def test_one_that_answers_with_an_error_never_gets_a_visitor(self):
        """R14-278: healthy to Docker, by a check that asks for something else. Up to 0.26 it was asked after the switch: the visitors of an app that served
        well had its errors for eleven seconds, and at each of its three tries again."""
        self.deploy(V1)
        self.w.quality[V2] = "http500"
        self.forget()
        fault, points = self.pctl.fault, []
        self.pctl.fault = lambda point: (points.append((point, (self.journal() or {}).get("phase"))), fault(point))
        with self.assertRaisesRegex(self.pctl.DeployFailed, "failed at proxy-verify; previous release keeps serving; "):
            self.deploy(V2)
        self.assertSettled(V1)
        self.assertEqual(points, [("after-start", "starting")], "no switch had begun")
        live = [e for e, _ in self.seen if e == "proxy load" or e.startswith("write ") and "/caddy/" in e]
        self.assertEqual(live, [], self.seen)
        self.assertRegex(self.ctx.history(APP, ENV)[-1]["error"], r"\Aproxy verification failed \(status=500\)\Z")
        self.w.quality[V2] = "good"
        self.deploy(V2)
        self.assertServes(V2)

    def test_nor_a_share_of_them_as_a_canary(self):
        import canary
        self.deploy(V1)
        self.release(V2, strategy="canary", canary_steps=[50], hosts=[HOST])
        self.w.quality[V2] = "http500"
        with mock.patch.object(canary, "start", side_effect=AssertionError("a share of the traffic")), \
                self.assertRaisesRegex(self.pctl.DeployFailed, "failed at proxy-verify; previous release keeps serving; "):
            self.deploy(V2)
        self.assertSettled(V1)

    def test_it_is_asked_under_the_first_of_its_names_that_are_its_own(self):
        import routing
        asked = []
        self.release(V1, hosts=["one.example.com", HOST])
        with mock.patch.object(routing, "ready", side_effect=lambda p, ctx, spec, host, began: asked.append((spec["release"], host, began > 0)) or ""):
            self.deploy(V1)
            self.release(V2, hosts=[])
            self.deploy(V2)
            self.release(V3, hosts=["one.example.com", HOST])
            with mock.patch("hostclaims.settled", return_value=(["one.example.com"], [], [])):
                self.deploy(V3)
        self.assertEqual(asked, [(V1, "one.example.com", True), (V3, HOST, True)], "one without a name has no visitors")

    def test_docker_that_does_not_answer_is_not_the_releases_fault(self):
        import failures
        import routing
        self.deploy(V1)
        with mock.patch.object(routing, "ready", side_effect=self.pctl.PctlError("Docker does not answer")), \
                self.assertRaisesRegex(self.pctl.DeployFailed, "failed at proxy;"):
            self.deploy(V2)
        self.assertSettled(V1)
        self.assertIsNone(failures.marker(self.pctl, self.ctx, APP, ENV, V2))

    def test_a_firewall_without_dockers_rules_is_no_fault_of_the_release(self):
        """R14-251: nobody gets through to any app then. The release was counted as one that fails; one with a volume was never tried again."""
        import failures
        import fwrules
        with mock.patch.object(fwrules, "gone", return_value=["filter", "nat"]):
            with self.assertRaisesRegex(self.pctl.DeployFailed, r"at prepare \(will retry\): Docker's own rules are gone from this server's firewall \(filter, nat\)"):
                self.deploy(V1)
            self.assertEqual((self.did("up"), self.w.containers, failures.marker(self.pctl, self.ctx, APP, ENV, V1)), ([], {}, None))
            (self.ctx.state / fwrules.STATE).write_text('{"tables": ["filter"], "why": "live-restore is off"}')       # the watchdog leaves it to a person
            self.deploy(V1)
        self.assertServes(V1)

    def test_what_is_said_of_the_release_before_it(self):
        nobody = mock.patch.object(self.pctl, "probe", lambda *a, **k: (0, ""))
        with nobody, self.assertRaisesRegex(self.pctl.DeployFailed, "failed at proxy-verify; nothing serves here yet; "):
            self.deploy(V1)
        self.deploy(V2)
        with nobody, self.assertRaisesRegex(self.pctl.DeployFailed, "failed at proxy-verify; previous release keeps serving; "):
            self.deploy(V3)

    def test_new_volumes_get_their_owner_once_the_images_are_there_and_before_anything_runs(self):               # CI12
        import newvolumes
        with mock.patch.object(newvolumes, "hand_over", side_effect=lambda p, ctx, spec: [("data", "999:999", 3)] if not (
                self.running(V1) or self.did("up")) and self.did("image", "inspect") and spec["release"] == V1 else 1 / 0) as did:
            self.deploy(V1)
        self.assertEqual(did.call_count, 1)
        self.deploy(V2)
        with mock.patch.object(newvolumes, "hand_over", side_effect=self.pctl.PctlError("volume belongs to other/production")), \
                self.assertRaisesRegex(self.pctl.DeployFailed, "belongs to other"):
            self.deploy(V3)
        self.assertSettled(V2)

    def test_a_directory_the_app_cannot_use_is_a_line_of_the_deploy(self):
        import hostdirs
        said = []
        self.ctx.progress = lambda stage, detail: said.append((stage, detail))
        with mock.patch.object(hostdirs, "closed", return_value=[{"path": "/srv/media", "target": "/srv/m", "uid": 110001, "read_only": False}]):
            self.deploy(V1)
        self.assertIn(("host directory", "user 110001, as whom it runs on this server, may not write to /srv/media: chown 110001 /srv/media"), said)
        self.assertServes(V1)

    def test_a_fault_of_the_edge_is_not_the_releases(self):                                                    # D12, D10, D22
        import failures
        self.deploy(V1)
        load, tries = self.pctl.apply_routes, []

        def refuses_once(ctx, routes):
            tries.append(1)
            if len(tries) == 1:
                raise self.pctl.PctlError("proxy rejected config (400)")
            return load(ctx, routes)
        self.pctl.apply_routes = refuses_once
        with self.assertRaisesRegex(self.pctl.DeployFailed, "failed at proxy;"):
            self.deploy(V2)
        self.assertSettled(V1)
        self.assertIsNone(failures.marker(self.pctl, self.ctx, APP, ENV, V2))
        self.assertFalse(self.pctl.retry_due(self.ctx, APP, ENV, V2), "no wait before the next try")
        t = self.pctl.now() + 61
        with mock.patch.object(self.pctl, "now", lambda: t):
            self.assertTrue(self.pctl.retry_due(self.ctx, APP, ENV, V2))
            self.assertEqual(self.reconcile(V2)["deployed"], [KEY])

    def test_a_failed_release_leaves_nothing_running(self):                                                    # D10, D28
        self.deploy(V1)
        self.w.quality[V2] = "unhealthy"
        self.forget()
        with self.assertRaisesRegex(self.pctl.DeployFailed, "failed at health"):
            self.deploy(V2)
        self.assertSettled(V1)
        self.assertEqual([e for e, _ in self.seen if e == "proxy load"], [], "the edge was sent to a release Compose called unhealthy")

    def test_what_sets_itself_up_is_not_stopped_half_way(self):
        """A database that ends in the middle of its first setup never comes up again, under the next release neither (up to 0.26)."""
        import comeup
        self.deploy(V1)
        done, said, gone = [], [], self.pctl.teardown
        self.ctx.progress = lambda stage, detail: said.append((stage, detail))

        def waits(p, project, but, say=None):
            done.append(("waits", project, but))
            say("db may be setting itself up")
        waiting = mock.patch.object(comeup, "let_finish", side_effect=waits)
        taking = mock.patch.object(self.pctl, "teardown", side_effect=lambda *a, **k: done.append(("goes", a[4])) or gone(*a, **k))
        project = f"{APP}-{ENV}-{V2[:12]}"
        self.w.quality[V2] = "unhealthy"
        with waiting, taking, self.assertRaisesRegex(self.pctl.DeployFailed, "failed at health"):
            self.deploy(V2)
        self.assertEqual(done, [("waits", project, "web"), ("goes", project)])
        self.assertIn(("stop", "db may be setting itself up"), said)
        self.assertNotIn("service", self.ctx.history(APP, ENV)[-1])               # the error names the containers it is about
        done.clear()
        asks = mock.patch.object(self.pctl, "probe", lambda *a, **k: (0, ""))
        with waiting, taking, asks, mock.patch.object(self.pctl, "restore_routes", return_value="no space"), self.assertRaisesRegex(self.pctl.DeployFailed, "no space"):
            self.deploy(V3)
        self.assertEqual(done, [], "requests still go to it")
        last = self.ctx.history(APP, ENV)[-1]
        self.assertEqual((last["stage"], last["service"]), ("proxy-verify", "web"))

    def test_what_its_health_check_said_last_is_kept(self):                                                    # HC01..HC04
        """Its containers are gone afterwards: nobody can ask Docker any more why they never became healthy."""
        import diagnose
        import reach
        import rollout
        self.deploy(V1)
        self.w.quality[V2] = "unhealthy"
        real, log = self.pctl.containers, [{"ExitCode": 0, "Output": "before"}, {"ExitCode": 22, "Output": "  % Total\ncurl: (22) The requested URL returned error: 400\n\n"}]

        def with_log(*a, **k):
            got = real(*a, **k)
            for c in got:
                c["State"].get("Health", {})["Log"] = log
                c["State"]["Pid"] = 4000000000                          # nobody's
                c["Config"]["Labels"].setdefault("com.docker.compose.service", "web")
            return got
        self.pctl.containers = with_log
        with self.assertRaises(self.pctl.DeployFailed):
            self.deploy(V2)
        failed = [r for r in self.ctx.history(APP, ENV) if r["result"] == "failed"]
        said = "web: exit 22, curl: (22) The requested URL returned error: 400"
        self.assertEqual(([r["release"] for r in failed], failed[0]["health"]), ([V2], said))
        self.assertEqual(self.said("deploy.failed")[0]["health"], said)
        self.assertEqual(diagnose.of_record(failed[0], APP, ENV)["title"], "The app answers its health check with 400")
        port = self.spec_of(V2)["meta"]["port"]                       # and where it listens instead, if so (R14-285): pgAdmin takes 8080 without root
        for there, more in (({"*:81"}, f"; its program listens at *:81, not at port {port}"), ({"*:81", f"[::]:{port}"}, ""), (set(), "")):
            with mock.patch.object(reach, "listens", return_value=there), self.assertRaises(self.pctl.DeployFailed):
                self.deploy(V2)
            self.assertEqual(self.ctx.history(APP, ENV)[-1]["health"], said + more)
        log[-1]["Output"] = "curl: (7) Failed to connect: Connection refused"
        with mock.patch.object(reach, "listens", return_value={"*:81"}), self.assertRaises(self.pctl.DeployFailed):
            self.deploy(V2)
        self.assertEqual(diagnose.of_record(self.ctx.history(APP, ENV)[-1], APP, ENV)["title"], f"The app listens at another port than {port}")
        import comeup
        with mock.patch.object(comeup, "last_words", return_value="web-1  | java.lang.OutOfMemoryError: Java heap space"), self.assertRaises(self.pctl.DeployFailed):
            self.deploy(V2)
        self.assertIn("OutOfMemoryError", self.ctx.history(APP, ENV)[-1]["logs"])                            # what one said before it ended, when it has said more since
        self.pctl.containers = mock.Mock(side_effect=self.pctl.PctlError("docker inspect timed out"))        # Docker says nothing: neither do we
        self.assertEqual(rollout.Rollout(self.pctl, self.ctx, self.spec_of(V2), "test", False, "").asked_last(), "")

    def test_an_app_that_had_no_room_is_told_whether_that_was_the_disk(self):                                  # R14-287
        import diagnose
        self.deploy(V1)
        self.w.quality[V2] = "unhealthy"
        for said, bytes_, files, want, title in (("web-1  | OSError: [Errno 28] No space left on device\n", 10 << 20, 5000, {"disk_free": 40 << 30}, "One of the app's folders in memory is full"),
                                                 ("web-1  | OSError: [Errno 28] No space left on device\n", 10 << 20, 10, {"disk_free": 0}, "The server's disk is full"),
                                                 ("web-1  | OSError: [Errno 28] No space left on device\n", 1000, 5000, {"disk_free": 1000 << 12}, "The server's disk is full"),
                                                 ("web-1  | Error: no such table\n", 10 << 20, 5000, {}, None)):
            self.faults.clear()
            self.on("logs", code=0, out=said)
            disk = SimpleNamespace(f_bavail=bytes_, f_bfree=bytes_, f_blocks=100 << 20, f_frsize=4096, f_files=9 << 20, f_favail=files)
            with mock.patch("os.statvfs", return_value=disk), self.assertRaises(self.pctl.DeployFailed):
                self.deploy(V2)
            rec = self.ctx.history(APP, ENV)[-1]
            self.assertEqual({k: v for k, v in rec.items() if k == "disk_free"}, want)
            if title:
                self.assertEqual(diagnose.of_record(rec, APP, ENV)["title"], title)

    def test_an_image_that_cannot_be_pulled_waits_and_is_not_marked(self):                                     # D21, D22
        import failures
        self.deploy(V1)
        self.on("image", "inspect", err="No such image")
        self.on("pull", err="registry unreachable")
        with self.assertRaisesRegex(self.pctl.DeployFailed, "failed at pull"):
            self.deploy(V2)
        self.assertSettled(V1)
        self.assertIsNone(failures.marker(self.pctl, self.ctx, APP, ENV, V2))
        waits = []
        for _ in range(3):
            r = json.loads((self.edir / "retry.json").read_text())[V2]
            waits.append(round(r["next"] - self.pctl.now()))
            with self.assertRaises(self.pctl.DeployFailed):
                self.deploy(V2)
        self.assertEqual(waits, [60, 120, 240])
        self.assertFalse(self.w.secret_file(f"{APP}-{ENV}-{V2[:12]}").exists(), "its secrets stay on tmpfs")

    def test_recreate_stops_the_old_one_first_and_brings_it_back_when_the_new_one_fails(self):                 # D13, D31
        self.release(V1, "recreate")
        self.release(V2, "recreate")
        self.deploy(V1)
        beside = self.at("compose up", lambda: self.running(V1))
        self.w.quality[V2] = "unhealthy"
        with self.assertRaises(self.pctl.DeployFailed):
            self.deploy(V2)
        self.assertEqual(beside[0], False, "two releases write one volume")
        self.assertSettled(V1)
        self.assertEqual(self.said("deploy.failed")[-1]["restored"], V1)

    def test_a_fenced_server_deploys_nothing(self):                                                            # D14
        self.deploy(V1)
        self.pctl.fenced_now = lambda ctx, renew=None: {"why": "the standby took over"}
        self.forget()
        with self.assertRaisesRegex(self.pctl.Fenced, "the standby took over"):
            self.deploy(V2)
        self.assertEqual((self.seen, self.active()), ([], V1))

    def test_a_server_that_waits_to_take_over_deploys_nothing(self):
        import failures
        import standbyrole
        self.addCleanup(setattr, standbyrole, "waits", standbyrole.waits)
        standbyrole.waits = lambda p, ctx: True
        self.forget()
        with self.assertRaisesRegex(self.pctl.PctlError, "puts that one's apps in the place of its own"):
            self.deploy(V1)
        self.assertEqual((self.seen, self.active()), ([], None))
        self.assertIsNone(failures.marker(self.pctl, self.ctx, APP, ENV, V1), "the release is not at fault")

    def test_a_hostname_belongs_to_one_environment(self):                                                      # D15, D16
        self.deploy(V1)
        other = {**self.spec_of(V2), "app": "blog", "project": f"blog-{ENV}-{V2[:12]}"}

        def risk(ctx, spec, active):
            return {"level": "blocked" if spec["violations"] else "low", "score": 0, "reasons": spec["violations"]}
        self.pctl.assess_risk = risk
        self.forget()
        with self.assertRaisesRegex(self.pctl.Blocked, f"{HOST}.*already owned by {KEY}"):
            self.pctl.deploy(self.ctx, other, source="git:test")
        self.assertEqual([e for e, _ in self.seen if e.startswith(("compose", "proxy"))], [])
        self.assertServes(V1)

    def test_the_same_release_again_changes_nothing(self):                                                     # D26
        self.deploy(V1)
        self.forget()
        self.assertEqual(self.deploy(V1), "unchanged")
        self.assertEqual((self.commands, self.seen), ([], []))

    def test_the_old_release_is_given_its_time_to_finish_requests(self):                                       # D23
        self.release(V2, drain_seconds=7)
        self.deploy(V1)
        order = []
        self.pctl.time.sleep = lambda s: order.append(("sleep", s))
        stop = self.pctl.stop_release
        self.pctl.stop_release = lambda *a: (order.append(("stop", a[3])), stop(*a))
        self.deploy(V2)
        self.assertEqual(order, [("sleep", 7.0), ("stop", V1)])

    def test_what_waited_and_what_was_to_be_retried_is_forgotten_after_a_success(self):                        # D29
        self.deploy(V1)
        (self.edir / "pending.json").write_text(json.dumps({"release": V2}))
        (self.edir / "retry.json").write_text(json.dumps({V2: {"attempts": 3, "next": 0}}))
        self.deploy(V2)
        self.assertEqual([f for f in ("pending.json", "retry.json") if (self.edir / f).exists()], [])

    def test_the_database_it_went_live_on_is_recorded(self):                                                   # D25
        import datastate
        import services
        self.release(V1, meta={"bindings": {"DATABASE_URL": {"service": "main", "database": "shop"}}})
        db = {"main/shop": {"service": "main", "database": "shop", "schema": "s1"}}
        with mock.patch.object(services, "ensure_binding"), mock.patch.object(datastate, "measure", lambda *a: db), \
                mock.patch.object(datastate, "note") as note:
            self.deploy(V1)
        self.assertEqual(self.ctx.history(APP, ENV)[-1]["data"], db)
        self.assertEqual(note.call_args[0][-1], db)

    def test_old_releases_are_pruned_after_a_success(self):                                                    # D24
        self.ctx.p["keep_releases"] = 2
        for r in (V1, V2, V3):
            self.deploy(r)
            for d in (self.edir / "releases").iterdir():
                os.utime(d, (time.time() - 7200,) * 2)
        self.deploy(V4)
        self.assertEqual({d.name for d in (self.edir / "releases").iterdir()}, {V3, V4})


class ReleaseCommand(Engine):
    """A release that runs a command (migrations) before it starts; the command itself is jobs.py's and stands in here."""
    def setUp(self):
        super().setUp()
        import jobs
        self.deploy(V1)
        self.release(V2, meta={"release_step": {"command": ["migrate"], "timeout": 60}})
        self.out = {"ok": True, "exit": 0, "seconds": 1, "output": "done"}
        self.ran = []
        jobs.step_decision = lambda *a: ("run", "")
        jobs.tracked_step = lambda p, ctx, spec, xdir, source: (self.ran.append(spec["release"]), self.out)[1]

    def why(self):
        with self.assertRaises(self.pctl.DeployFailed) as c:
            self.deploy(V2)
        self.assertEqual([r for r in self.left_over(V1)], [], "started although its command did not end well")
        self.assertServes(V1)
        return str(c.exception)

    def test_one_that_was_stopped_part_way_waits_for_a_person(self):                                           # D19
        import failures
        self.out.update(ok=False, exit=137, outcome="interrupted", oom=True)
        self.assertRegex(self.why(), "held: its release command was stopped part way")
        self.assertIsNone(failures.marker(self.pctl, self.ctx, APP, ENV, V2))
        self.assertEqual(len(self.said("deploy.release_step_interrupted")), 1)

    def test_one_that_failed_is_never_run_again_by_itself(self):                                               # D20
        self.out.update(ok=False, exit=1)
        self.assertRegex(self.why(), r"failed at its release command \(exit 1\)")
        t = self.pctl.now() + 30 * 86400
        with mock.patch.object(self.pctl, "now", lambda: t):
            s = self.reconcile(V2)
        self.assertEqual((s["deployed"], self.ran), ([], [V2]))
        self.assertRegex(s["waiting"][0], "its release command failed")

    def test_one_that_did_what_it_had_said_it_would_not_is_reported(self):                                     # D27
        import datastate
        self.release(V2, meta={"release_step": {"command": ["migrate"]}, "migration": {"kind": "none"},
                               "bindings": {"DATABASE_URL": {"service": "main", "database": "shop"}}})
        with mock.patch("services.ensure_binding"), mock.patch.object(datastate, "note"), \
                mock.patch.object(datastate, "measure", side_effect=[{"n": 1}, {"n": 2}, {"n": 2}]), \
                mock.patch.object(datastate, "compare", lambda a, b: {"state": "same" if a == b else "changed", "changes": ["table orders: a column went"]}):
            self.deploy(V2)
        self.assertEqual(self.said("deploy.migration_contradicted")[0]["declared"], "none")
        self.assertEqual(self.ctx.history(APP, ENV)[-1]["contradicted"]["changes"], ["table orders: a column went"])


class Recovering(Engine):
    def cut_at(self, point: str, rid: str = V2) -> None:
        def fault(p):
            if p == point:
                raise SystemExit
        self.pctl.fault = fault
        with self.assertRaises(SystemExit):
            self.deploy(rid)
        self.pctl.fault = lambda p: None

    def recover(self) -> list[str]:
        return self.pctl.recover(self.ctx)

    def test_cut_off_between_active_json_and_the_journal(self):                                                # R01, R02
        self.deploy(V1)
        self.cut_at("after-commit")
        self.pctl.journal(self.ctx, APP, ENV, release=V2, project=f"{APP}-{ENV}-{V2[:12]}", previous=V1, phase="switching")
        self.pctl.probe = lambda *a, **k: (0, "")                                   # nothing answers: active.json decides
        self.assertRegex(self.recover()[0], "finished committed deploy")
        self.assertEqual((self.active(), self.left_over(V2), self.journal()), (V2, [], None))

    def test_a_whole_switch_is_completed_with_its_way_back(self):                                              # R10, R11, R06
        self.deploy(V1)
        self.cut_at("after-switch")
        self.assertRegex(self.recover()[0], "completed interrupted switch to healthy")
        self.assertSettled(V2)
        self.assertEqual(self.ctx.active(APP, ENV)["previous"], V1)
        self.assertEqual(self.ctx.history(APP, ENV)[-1]["reason"], "recovered after interruption")
        self.assertEqual(self.recover(), [], "a recovery that never ends")

    def test_the_edge_is_sent_to_what_active_json_says_afterwards(self):                                       # R08
        self.deploy(V1)
        self.cut_at("after-commit")
        (self.ctx.state / "caddy" / "live" / f"{self.pctl.live_name(KEY)}.rel").write_text(V1)
        self.recover()
        self.assertServes(V2)

    def test_a_switch_that_no_container_stands_behind_is_undone(self):                                         # R04, R05
        self.deploy(V1)
        self.cut_at("after-switch")
        self.container(V2)["State"] = {"Running": True, "Status": "running", "Health": {"Status": "unhealthy"}}
        self.assertRegex(self.recover()[0], "rolled back interrupted deploy")
        self.assertSettled(V1)

    def test_a_switch_the_edge_does_not_confirm_is_undone(self):                                               # R03, R13, R15
        def fails(*a, **k):
            raise OSError("no answer")
        for name, probe in (("another release", lambda *a, **k: (200, V1)), ("an error", lambda *a, **k: (500, V2)), ("no answer", fails)):
            with self.subTest(name):
                self.deploy(V1) if not self.active() else None
                self.cut_at("after-switch")
                was, self.pctl.probe = self.pctl.probe, probe
                try:
                    self.assertRegex(self.recover()[0], "rolled back interrupted deploy")
                finally:
                    self.pctl.probe = was
                self.assertSettled(V1)

    def test_the_edge_leaves_a_release_before_its_containers_go(self):                                         # R07
        self.deploy(V1)
        self.cut_at("after-switch")
        self.w.quality[V2] = "http500"
        self.forget()
        self.recover()
        self.assertEqual([(e, s) for e, s in self.seen if e.startswith(("stop", "rm")) and s[1] != V1], [])
        self.assertSettled(V1)

    def test_an_app_without_hosts_is_completed_by_its_health_alone(self):                                      # R14
        self.release(V1, hosts=[])
        self.release(V2, hosts=[])
        self.deploy(V1)
        self.cut_at("after-switch")
        self.assertRegex(self.recover()[0], "completed interrupted switch")
        self.assertEqual((self.active(), self.left_over(V2)), (V2, []))

    def test_one_environment_that_cannot_be_recovered_does_not_stop_the_others(self):                          # R12
        self.deploy(V1)
        self.cut_at("after-switch")
        bad = self.ctx.state / "apps" / "a-broken-one" / ENV
        bad.mkdir(parents=True)
        (bad / self.pctl.JOURNAL).write_text(json.dumps({"release": [1], "phase": "switching"}))
        self.recover()
        self.assertSettled(V2)

    def test_an_undone_deploy_that_had_migrated_is_said(self):                                                 # R09, R16
        import jobs
        for phase, said in (("started", True), ("done", True), ("interrupted", True), ("failed", False)):
            with self.subTest(phase):
                self.release(V1, meta={"bindings": {"DATABASE_URL": {"service": "main", "database": "shop"}}})
                self.release(V2, meta={"release_step": {"command": ["migrate"]}})
                with mock.patch("services.ensure_binding"), mock.patch("datastate.measure", return_value={}), mock.patch("datastate.note"):
                    self.deploy(V1) if not self.active() else None
                    with mock.patch.object(jobs, "step_decision", lambda *a: ("skip", "ran")):
                        self.cut_at("after-start")
                    self.forget()
                    with mock.patch.object(jobs, "step_state", lambda *a: {"phase": phase}):
                        got = self.recover()
                self.assertEqual("its release command had" in got[0], said, got)
                self.assertEqual(len(self.said("deploy.recovered_on_migration")), int(said))


class Names(Engine):
    """A release that asks for a name which is another app's, or was a moment ago (R14-224, R14-226), or is nobody's yet (R14-225)."""
    OTHER = "second.example.net"

    def git_gives(self, **apps) -> None:
        for app, hosts in apps.items():
            d = self.ctx.repo / "apps" / app
            d.mkdir(parents=True, exist_ok=True)
            (d / "paas.toml").write_text(f'name = "{app}"\nroute_service = "web"\nport = 8080\nhealth_path = "/"\n[env.{ENV}]\nhosts = {json.dumps(hosts)}\n')

    def blog(self, *hosts: str, rid: str = V3) -> str:
        """The other app goes live on these names."""
        other = {**self.spec_of(rid), "app": "blog", "project": f"blog-{ENV}-{rid[:12]}"}
        other["env_config"]["hosts"] = list(hosts)
        self.w.specs[other["project"]] = other
        return self.pctl.deploy(self.ctx, other, source="git:test")

    def owners(self) -> dict:
        return {k.split("/")[0]: r["hosts"] for k, r in self.pctl.routes_from_state(self.ctx).items()}

    def asked(self, name: str = "probe") -> list:
        """The names on which the edge is asked for the new release."""
        got, inner = [], getattr(self.pctl, name)
        setattr(self.pctl, name, lambda ctx, host, *a, **kw: (got.append(host), inner(ctx, host, *a, **kw))[1])
        return got

    def gave_it_away(self) -> None:
        """V1 had both names; since the commit that gave the first of them to the blog, V2 has one."""
        self.release(V1, hosts=[self.OTHER, HOST])
        self.git_gives(**{APP: [self.OTHER, HOST], "blog": []})
        self.deploy(V1)
        self.git_gives(**{APP: [HOST], "blog": [self.OTHER]})
        self.assertEqual(self.blog(self.OTHER), "deployed")
        self.deploy(V2)
        self.assertEqual(self.owners(), {APP: [HOST], "blog": [self.OTHER]})
        self.forget()

    def test_a_name_that_git_gives_to_another_app_changes_hands_with_the_switch(self):
        self.deploy(V1)
        self.git_gives(**{APP: [], "blog": [HOST]})
        self.forget()
        self.assertEqual(self.blog(HOST), "deployed")
        self.assertNoGap()
        self.assertEqual(self.w.served()[1], V3)
        self.assertEqual(self.owners(), {"blog": [HOST]})
        self.assertEqual(self.active(), V1, "the old owner's release is still the live one, without the name")

    def test_a_release_that_goes_back_leaves_the_name_and_is_asked_on_one_it_has(self):
        self.gave_it_away()
        asked = self.asked()
        self.assertEqual(self.rollback(to=V1), "deployed")
        self.assertEqual((self.owners(), set(asked)), ({APP: [HOST], "blog": [self.OTHER]}, {HOST}))
        self.assertEqual((self.said("deploy.succeeded")[-1]["without"], self.pctl.read_json(self.edir / "active.json")["without"]), ([self.OTHER], [self.OTHER]))
        self.assertServes(V1)

    def test_so_does_one_whose_switch_was_cut_off(self):
        for where in ("after-switching", "after-switch"):
            with self.subTest(where):
                self.gave_it_away() if self.active() != V2 else None
                spec = {**self.spec_of(V1), "violations": []}
                with mock.patch.object(self.pctl, "fault", side_effect=lambda at: (_ for _ in ()).throw(KeyboardInterrupt()) if at == where else None), \
                        self.assertRaises(KeyboardInterrupt):
                    self.pctl.deploy(self.ctx, spec, source="rollback:x", reason="rollback:manual")
                asked = self.asked()
                self.assertIn("completed interrupted switch", self.pctl.recover(self.ctx)[0])
                self.assertEqual((self.owners(), set(asked), self.pctl.read_json(self.edir / "active.json").get("without")),
                                 ({APP: [HOST], "blog": [self.OTHER]}, {HOST}, [self.OTHER]))
                self.assertEqual(self.active(), V1)
                self.deploy(V2)

    def test_one_that_has_all_of_its_names_says_nothing_of_it(self):
        self.deploy(V1)
        self.deploy(V2)
        self.assertNotIn("without", self.pctl.read_json(self.edir / "active.json"))
        self.assertNotIn("without", self.said("deploy.succeeded")[-1])

    def swapped_half_way(self) -> None:
        """V1 has HOST and the blog the other name; the commit swaps them, and the blog does not come up yet."""
        self.git_gives(**{APP: [HOST], "blog": [self.OTHER]})
        self.deploy(V1)
        self.blog(self.OTHER)
        self.release(V2, hosts=[self.OTHER])
        self.git_gives(**{APP: [self.OTHER], "blog": [HOST]})
        self.forget()

    def record(self) -> dict:
        return self.pctl.read_json(self.edir / "active.json")

    def test_the_first_of_two_that_swap_keeps_the_name_it_gives_away_until_the_other_is_live(self):              # R14-229
        self.swapped_half_way()
        asked, routes = self.asked(), self.asked("apply_routes")
        self.deploy(V2)
        self.assertNoGap()
        self.assertEqual((self.owners(), set(asked)), ({APP: [self.OTHER, HOST]}, {self.OTHER}))
        self.assertEqual([r[KEY]["hosts"] for r in routes], [[self.OTHER, HOST]])
        self.assertEqual((self.said("deploy.succeeded")[-1]["keeps"], self.record()["keeps"]), ([HOST], [HOST]))
        self.assertEqual(self.blog(HOST, rid=V4), "deployed")
        self.assertEqual((self.owners(), "keeps" in self.record()), ({APP: [self.OTHER], "blog": [HOST]}, False))
        self.assertNotIn("keeps", self.said("deploy.succeeded")[-1])

    def test_so_does_one_that_was_cut_off_meanwhile(self):
        for where in ("after-switching", "after-switch"):
            with self.subTest(where):
                self.swapped_half_way()
                with mock.patch.object(self.pctl, "fault", side_effect=lambda at: (_ for _ in ()).throw(KeyboardInterrupt()) if at == where else None), \
                        self.assertRaises(KeyboardInterrupt):
                    self.deploy(V2)
                routes = self.asked("apply_routes")
                self.assertIn("completed interrupted switch", self.pctl.recover(self.ctx)[0])
                self.assertEqual((self.owners(), self.record()["keeps"], {str(r[KEY]["hosts"]) for r in routes}),
                                 ({APP: [self.OTHER, HOST]}, [HOST], {str([self.OTHER, HOST])}))
                for d in (self.edir, self.ctx.env_dir("blog", ENV)):
                    shutil.rmtree(d)
                self.w.containers.clear()

    def test_and_a_canary_when_it_is_promoted(self):
        import canary
        self.git_gives(**{APP: [HOST, self.OTHER], "blog": []})
        self.release(V1, hosts=[HOST, self.OTHER])
        self.deploy(V1)
        self.release(V2, strategy="canary", canary_steps=[50], hosts=[HOST])
        self.pctl.probe_canary = lambda *a: (200, V2)
        self.assertEqual(self.deploy(V2), "canary")
        self.git_gives(**{APP: [HOST], "blog": [self.OTHER]})
        canary.promote(self.pctl, self.ctx, APP, ENV, canary.load(self.pctl, self.ctx, APP, ENV), by="operator")
        self.assertEqual((self.owners(), self.record()["keeps"], self.active()), ({APP: [HOST, self.OTHER]}, [self.OTHER], V2))
        self.assertEqual({k: self.record()[k] for k in ("release", "previous", "source")}, {"release": V2, "previous": V1, "source": "git:test"})

    def test_a_canary_is_asked_on_a_name_that_is_served_already(self):
        self.deploy(V1)
        self.release(V2, strategy="canary", canary_steps=[50], hosts=[self.OTHER, HOST])
        self.pctl.probe_canary = lambda ctx, host, *a: (200, V2) if host == HOST else (404, "")
        self.assertEqual(self.deploy(V2), "canary")
        self.assertEqual(self.owners(), {APP: [HOST]}, "the name it adds answers when it is promoted")

    def test_without_a_name_in_common_there_is_nothing_to_split(self):
        self.git_gives(**{APP: [self.OTHER]})
        for hosts in ([], [HOST]):
            with self.subTest(hosts):
                self.release(V1, hosts=hosts)
                self.deploy(V1)
                self.release(V2, strategy="canary", canary_steps=[50], hosts=[self.OTHER])
                self.assertEqual(self.deploy(V2), "deployed")
                self.assertEqual(self.owners(), {APP: [self.OTHER]})
                shutil.rmtree(self.edir)
                self.w.containers.clear()


class WhoMayOpenIt(Engine):
    """`private = true` belongs to the environment, not to a release (R14-232). Up to 0.26 an app that its owner had closed was
    open to everybody after a rollback, the watchdog's own as well, and the preview of the rollback said "identical"."""

    def setUp(self):
        super().setUp()
        self.doors = []                                          # for each configuration the edge was given: whether it is closed
        inner = self.pctl.apply_routes
        self.pctl.apply_routes = lambda ctx, routes: (self.doors.append(bool(routes[KEY].get("gate"))) if KEY in routes else None, inner(ctx, routes))[1]

    def record(self) -> dict:
        return self.pctl.read_json(self.edir / "active.json")

    def shut(self) -> bool:
        return bool(self.pctl.routes_from_state(self.ctx)[KEY].get("gate"))

    def closed_after(self, *rids: str) -> None:
        """Public, and then closed by its owner with V2."""
        self.release(V2, private=True)
        for rid in rids or (V1, V2):
            self.deploy(rid)
        self.assertEqual((self.shut(), "private" in self.record()), (True, False))
        self.doors.clear(), self.forget()

    def test_a_rollback_opens_a_private_app_to_nobody(self):
        for reason in ("manual", "watchdog"):
            with self.subTest(reason):
                self.closed_after()
                self.assertEqual(self.rollback(reason=reason), "deployed")
                self.assertServes(V1)
                self.assertEqual((self.shut(), set(self.doors), self.record()["private"]), (True, {True}, True))
                self.assertEqual(self.said("deploy.succeeded")[-1]["private"], True)
                self.pctl.converge_routes(self.ctx)
                self.assertEqual(set(self.doors), {True}, "and not later either")

    def test_nor_does_a_second_one_and_the_next_commit_decides(self):
        self.closed_after(V1, V3, V2)
        self.rollback()
        self.rollback()
        self.assertEqual((self.active(), self.shut(), set(self.doors)), (V1, True, {True}))
        self.deploy(V2)                                          # the release that says so itself
        self.assertEqual((self.shut(), "private" in self.record(), "private" in self.said("deploy.succeeded")[-1]), (True, False, False))
        self.rollback()
        self.assertEqual((self.active(), self.shut()), (V1, True))
        self.deploy(V4)                                          # and one that Git says is public
        self.assertEqual((self.shut(), "private" in self.record()), (False, False))

    def test_and_a_published_app_is_not_closed_by_one(self):
        self.release(V1, private=True)
        self.deploy(V1)
        self.deploy(V2)
        self.assertFalse(self.shut())
        self.doors.clear()
        self.rollback()
        self.assertEqual((self.active(), self.shut(), set(self.doors), self.record()["private"]), (V1, False, {False}, False))

    def test_a_rollback_among_releases_that_agree_says_nothing_of_it(self):
        self.release(V1, private=True)
        self.closed_after()
        self.rollback()
        self.assertEqual((self.shut(), "private" in self.record(), "private" in self.said("deploy.succeeded")[-1]), (True, False, False))

    def test_a_switch_back_that_was_cut_off_leaves_it_closed_whichever_way_it_ends(self):
        for where, healthy, serves in (("after-switching", True, V1), ("after-switch", True, V1), ("after-switch", False, V2)):
            with self.subTest(where, healthy=healthy):
                self.closed_after()
                with mock.patch.object(self.pctl, "fault", side_effect=lambda at: (_ for _ in ()).throw(KeyboardInterrupt()) if at == where else None), \
                        self.assertRaises(KeyboardInterrupt):
                    self.pctl.deploy(self.ctx, {**self.spec_of(V1), "violations": []}, source="rollback:x", reason="rollback:manual")
                with mock.patch.object(self.pctl, "release_healthy", return_value=healthy):
                    self.pctl.recover(self.ctx)
                self.assertEqual((self.active(), self.shut(), set(self.doors)), (serves, True, {True}))

    def test_when_git_asks_for_the_older_release_itself_it_is_what_that_one_says(self):
        self.closed_after()
        self.rollback()
        self.doors.clear(), self.forget()
        self.assertEqual(self.pctl.rollback(self.ctx, APP, ENV, to=V1), "unchanged")
        self.assertTrue(self.shut(), "it was not Git that asked")
        for _ in range(2):                                       # the commit that closed it is reverted: V1 is what Git asks for
            self.assertEqual(self.deploy(V1), "unchanged")
        self.assertEqual((self.shut(), self.doors, "private" in self.record()), (False, [False], False))
        self.assertEqual([(e["release"], e["app"], e["env"]) for e in self.said("env.public")], [(V1, APP, ENV)])
        self.assertEqual(self.said("env.private"), [])

    def test_a_damaged_record_opens_it_to_nobody_either(self):
        self.closed_after()
        self.rollback()
        (self.edir / "active.json").write_text("{")
        self.assertTrue(self.shut())
        import serving
        serving.heal(self.pctl, self.ctx)
        self.assertEqual((self.record()["release"], self.record()["private"], self.shut()), (V1, True, True))

    def test_one_without_a_public_name_keeps_the_answer(self):
        self.closed_after()
        self.release(V3, private=True, hosts=[])
        self.deploy(V3)
        self.rollback(to=V1)
        self.assertEqual((self.active(), self.shut()), (V1, True))

    def test_nor_is_it_forgotten_on_the_way_over_one_that_has_none(self):
        self.release(V3, hosts=[])
        self.closed_after(V1, V3, V2)
        self.rollback()
        self.assertEqual((self.active(), self.record()["private"], KEY in self.pctl.routes_from_state(self.ctx)), (V3, True, False))
        self.rollback()
        self.assertEqual((self.active(), self.shut(), set(self.doors)), (V1, True, {True}))

    def test_the_release_that_opens_a_private_app_has_no_visitors_to_share(self):
        """A canary's start asks the edge for the new release, and a closed door answered 401: it failed three times."""
        self.release(V1, private=True)
        self.deploy(V1)
        self.release(V2, strategy="canary", canary_steps=[50])
        self.pctl.probe_canary = lambda *a: (401, "")
        self.assertEqual(self.deploy(V2), "deployed")
        self.assertEqual((self.active(), self.shut()), (V2, False))

    def test_a_person_sees_what_stays_before_it_and_what_is_so_after_it(self):
        import cmd_apps
        import console
        import hostclaims
        import intel
        self.closed_after()
        self.pctl.automation = lambda ctx: {}
        said = []

        def asked(command, **args) -> tuple[dict, str]:
            args = SimpleNamespace(**{"app": APP, "env": ENV, "to": None, "dry_run": True, **args})
            with mock.patch.object(cmd_apps, "pctl", self.pctl, create=True):
                command(self.ctx, args, lambda d, text=None: said.append((d, text)), "admin", "root")
            return said.pop()
        d, text = asked(cmd_apps.cmd_rollback)
        self.assertEqual((d["from"], d["to"], d["summary"], d["stays"], d["refused"]), (V2, V1, {"image": 1}, ["it stays private"], []))
        self.assertEqual((text.splitlines()[0], text.splitlines()[2]), (f"{V2} -> {V1}: 1 change", "it stays private"))
        self.assertEqual(cmd_apps._human("diff", {**d, "changes": []}), f"{V2} -> {V1}: nothing changes")
        self.assertEqual(cmd_apps._human("diff", {"from": V2, "to": V1, "changes": []}), f"{V2} -> {V1}: identical")
        with mock.patch.object(self.pctl, "Ctx", lambda *a: self.ctx):
            api = console.Api(self.pctl, intel)
            two = {"app": APP, "env": ENV, "from": V2, "to": V1}
            self.assertEqual([(c["field"], c["before"], c["after"]) for c in api.diff(two)["changes"][1:]], [("private", True, False)])
            self.assertEqual({k: v for k, v in api.diff({**two, "back": "1"}).items() if k in d}, {k: v for k, v in d.items() if k != "schema"})
        with mock.patch.object(hostclaims, "settled", return_value=([], [], ["host(s) ['x'] already owned by blog/production"])):
            self.assertEqual(asked(cmd_apps.cmd_rollback)[1].splitlines()[-1], "refused now: host(s) ['x'] already owned by blog/production")
        self.assertEqual((self.active(), self.doors, self.said("deploy.started")), (V2, [], []), "it only looked")
        self.rollback()
        for shut in (True, False):
            st, text = asked(cmd_apps.cmd_status)
            self.assertEqual((st["apps"][0]["private"], "[private]" in text), (shut, shut))
            self.deploy(V4)

    def test_what_a_deploy_risks_says_who_may_open_it_from_then_on(self):
        import hostclaims
        opens, closes = (2, "it becomes public: everybody can open it"), (1, "it becomes private: only who holds its link opens it")

        def risks(rid: str, **env_config) -> list:
            spec = self.spec_of(rid)
            spec["env_config"].update(env_config)
            return hostclaims.risks(self.pctl, self.ctx, spec, self.spec_of(self.active()))
        self.release(V2, private=True)
        self.deploy(V1)
        self.assertEqual((risks(V3), risks(V2), risks(V2, hosts=["x.example.net"])), ([], [closes], [(2, "hostnames changed"), closes]))
        self.deploy(V2)
        self.assertEqual((risks(V3), risks(V3, private=True), risks(V3, hosts=[])), ([opens], [], [(2, "hostnames changed")]))
        self.rollback()                                          # V1 is a public release, in an app that is closed
        self.assertEqual((risks(V3), risks(V2)), ([opens], []))


class Retiring(Engine):
    def test_each_container_gets_the_time_it_asked_for(self):                                                  # T01, T06
        self.deploy(V1)
        self.pctl.release_stop_timeout = lambda spec: 45
        self.extra("shop-nightly", **{"paas.release": V1, "paas.job": "nightly"})
        import jobs
        jobs.note_retiring = lambda *a: True
        self.pctl.stop_release(self.ctx, APP, ENV, V1)
        stops = {self.commands[i][-1]: self.commands[i][3] for i, c in enumerate(self.commands) if c[:2] == ["docker", "stop"]}
        self.assertEqual(sorted(stops.values()), ["10", "45"])
        self.assertEqual(self.w.containers, {})

    def test_what_the_release_leaves_beside_its_containers_goes_too(self):                                     # T03, T04, T07
        self.deploy(V1)
        stray = self.extra("shop-by-hand", **{"paas.release": V1})                      # labels, but not of its project
        self.on("network", "ls", code=0, out="net1\nnet2\n")
        self.pctl.stop_release(self.ctx, APP, ENV, V1)
        self.assertNotIn(stray["Id"], self.w.containers)
        self.assertEqual([c[-1] for c in self.did("network", "rm")], ["net1", "net2"])
        self.assertFalse(self.w.secret_file(f"{APP}-{ENV}-{V1[:12]}").exists(), "plaintext secrets stay on tmpfs")

    def test_a_containers_exit_code_is_evidence_until_it_is_written_down(self):                                # T02, T05, T08, G03
        import jobs
        for job, fn in (("release", "settle_before_removal"), ("nightly", "note_retiring")):
            for way in ("teardown", "gc"):
                with self.subTest(job, way=way):
                    c = self.extra("shop-job", running=False, **{"paas.release": V3, "paas.job": job})
                    self.edir.mkdir(parents=True, exist_ok=True)

                    def go():
                        self.pctl.stop_release(self.ctx, APP, ENV, V3) if way == "teardown" else self.pctl.gc(self.ctx)
                    with mock.patch.object(jobs, fn, lambda *a: False):
                        go()
                    self.assertIn(c["Id"], self.w.containers, "removed before its outcome was recorded")
                    with mock.patch.object(jobs, fn, lambda *a: True):
                        go()
                    self.assertNotIn(c["Id"], self.w.containers)


class CollectingGarbage(Engine):
    def test_only_what_no_release_needs(self):                                                                 # G01, G02, G04..G07
        self.deploy(V1)
        for rid in (V2, V3, V4):
            self.w.compose_up(self.release(rid)["project"], False)
            self.pctl.materialize_secrets(self.ctx, self.spec_of(rid))
            self.w.compose_up(self.spec_of(rid)["project"], False)
        self.pctl.journal(self.ctx, APP, ENV, release=V2, project=self.spec_of(V2)["project"], phase="starting")
        self.canary.save(self.pctl, self.ctx, APP, ENV, relfix.canary_record(
            V3, V1, project=self.spec_of(V3)["project"], upstream=self.pctl.upstream_for(self.spec_of(V3))))
        gone = self.pctl.gc(self.ctx)
        self.assertEqual(self.left_over(""), [V1, V2, V3])
        self.assertEqual({d.name for d in (self.ctx.run / "secrets").iterdir()}, {self.spec_of(r)["project"] for r in (V1, V2, V3)})
        self.assertEqual(len(gone), 2)
        self.assertServes(V1)

    def test_nobody_is_sent_to_a_container_that_goes(self):                                                    # SV22, SV23, SV24
        """R14-69: a canary's retreat cut off after its record went. Its containers went with the next reconcile, and its share
        of the visitors got a 502 until the watchdog came."""
        self.release(V2, strategy="canary", canary_steps=[50])
        self.deploy(V1)
        self.pctl.probe_canary = lambda *a: (200, V2)
        self.assertEqual(self.deploy(V2), "canary")
        self.canary._end(self.pctl, self.ctx, APP, ENV, self.canary.load(self.pctl, self.ctx, APP, ENV), "a regression")
        self.assertIn(V2, self.w.proxy.config)
        job = self.extra("shop-job", running=False, **{"paas.release": V3, "paas.job": "nightly"})
        with mock.patch.object(self.pctl, "converge_routes", side_effect=self.pctl.PctlError("the proxy does not answer")):
            self.pctl.gc(self.ctx)
        self.assertTrue(self.running(V2), "the proxy still sends visitors there")
        self.assertTrue((self.ctx.run / "secrets" / self.spec_of(V2)["project"]).exists(), "it runs with these")
        self.assertNotIn(job["Id"], self.w.containers, "no visitor ever reaches a job")
        told = self.at("rm ", lambda: V2 in self.w.proxy.config)
        self.pctl.gc(self.ctx)
        self.assertEqual(told, [False])
        self.assertFalse(self.running(V2))
        self.assertServes(V1)

    def test_stored_releases(self):                                                                            # P01..P06
        for r in (V1, V2, V3, V4):
            self.deploy(r)
        rels = self.edir / "releases"

        def kept(keep, **age):
            for r in (V1, V2, V3, V4):
                (rels / r).mkdir(exist_ok=True)
                os.utime(rels / r, (time.time() - age.get(r[0], 7200),) * 2)
            self.ctx.p["keep_releases"] = keep
            self.pctl.prune_releases(self.ctx, APP, ENV)
            return "".join(sorted(d.name[0] for d in rels.iterdir()))
        self.assertEqual(kept(3), "bcd")                                    # the newest ones, as many as asked for
        self.assertEqual(kept(1), "cd")                                     # never fewer than the one before
        self.assertEqual(kept(2, a=60), "acd")                              # what was written a minute ago may be a deploy's
        self.pctl.write_atomic(self.edir / "pending.json", json.dumps({"release": V1}))
        self.assertEqual(kept(2), "acd")                                    # one that waits for an approval
        (self.edir / "pending.json").unlink()
        a = json.loads((self.edir / "active.json").read_text())
        self.pctl.write_atomic(self.edir / "active.json", json.dumps({**a, "previous": V1}))
        self.assertEqual(kept(2), "ad")                                     # the one before, whatever the history says


class GoingBack(Engine):
    def test_only_to_a_release_that_served(self):                                                              # B01, B02, B07
        import failures
        for r in (V1, V2, V3):
            self.deploy(r)
        self.w.quality[V4] = "unhealthy"
        with self.assertRaises(self.pctl.DeployFailed):
            self.deploy(V4)
        failures.forget(self.ctx, APP, ENV)
        self.w.quality[V4] = "good"
        with self.assertRaises(self.pctl.PctlError):
            self.rollback(to=V4)
        self.assertServes(V3)
        failures.mark(self.pctl, self.ctx, APP, ENV, V2, "serving", final="it crashed")
        self.rollback()
        self.assertSettled(V1)

    def test_the_one_before_is_the_one_before(self):                                                           # B07
        for r in (V1, V2, V3):
            self.deploy(r)
        self.rollback()
        self.assertSettled(V2)

    def test_what_todays_policy_refuses_does_not_come_back(self):                                              # B03
        self.deploy(V1)
        self.deploy(V2)
        load = self.pctl.load_release
        self.pctl.load_release = lambda *a: {**load(*a), "violations": ["privileged container"]}
        with self.assertRaisesRegex(self.pctl.PctlError, "violates current policy: privileged container"):
            self.rollback()
        self.assertServes(V2)

    def test_it_waits_for_nobodys_approval(self):                                                              # B05
        self.deploy(V1)
        self.deploy(V2)
        self.pctl.assess_risk = lambda *a: {"level": "high", "score": 99, "reasons": [], "approval_required": True}
        self.assertEqual(self.rollback(), "deployed")
        self.assertSettled(V1)

    def test_a_canary_retreats_first(self):                                                                    # B06, B04
        self.deploy(V1)
        self.canary.save(self.pctl, self.ctx, APP, ENV, relfix.canary_record(V2, V1, project="x"))
        for reason, automatic in (("manual", False), ("watchdog", True)):
            with mock.patch.object(self.canary, "abort") as abort:
                self.assertEqual(self.rollback(reason=reason), V1)
            self.assertEqual(abort.call_args[1]["automatic"], automatic)

    def test_the_watchdog_is_judged_as_nobody(self):                                                           # B04
        import datastate
        self.deploy(V1)
        self.deploy(V2)
        for reason, automatic in (("manual", False), ("watchdog", True)):
            with mock.patch.object(datastate, "admit_rollback", side_effect=self.pctl.RollbackHeld("held", {})) as admit:
                with self.assertRaises(self.pctl.RollbackHeld):
                    self.rollback(reason=reason)
            self.assertEqual(admit.call_args[1]["automatic"], automatic)

    def test_the_release_that_serves_counts_when_its_record_is_missing(self):                                  # B08
        self.deploy(V1)
        self.deploy(V2)
        h = self.edir / "history.jsonl"
        h.write_text("".join(x + "\n" for x in h.read_text().splitlines() if V2 not in x))
        self.assertEqual([s["release"] for s in self.pctl.releases_left(self.ctx, APP, ENV, V1)], [V2])


class Destroying(Engine):
    def test_what_an_app_wrote_where_nothing_is_mounted_is_not_deleted_with_its_old_release(self):
        """R15-88: a job's volumes without a name go with it; an app's may hold what somebody misses."""
        self.deploy(V1)
        self.forget()
        self.deploy(V2)
        gone = self.did("rm", "-f")
        self.assertTrue(gone and not any("-v" in c for c in gone), gone)

    def test_volumes_only_when_asked_and_only_this_environments(self):                                         # C11, C12
        for purge in (False, True):
            self.deploy(V1)
            self.forget()
            self.faults.append((lambda c: c[:3] == ["docker", "volume", "ls"],
                                lambda c: answer("v-prod\n" if f"label=paas.env={ENV}" in c else "v-prod\nv-other-env\n")))
            self.pctl.destroy(self.ctx, APP, ENV, purge_volumes=purge)
            self.assertEqual([c[-1] for c in self.did("volume", "rm")], ["v-prod"] if purge else [])
            self.assertEqual({"-v" in c for c in self.did("rm", "-f")}, {purge}, "nor one without a name, which an app may have written to, unless it is to go")
            self.assertEqual((self.w.containers, self.active()), ({}, None))

    def test_nothing_of_the_old_one_counts_for_the_new_one(self):
        """Found on a real engine with an app that was destroyed and put back with the same files: what it did was not said
        (reported.json), and a canary that had run with it kept its next release from being deployed."""
        import failures
        self.deploy(V1)
        failures.mark(self.pctl, self.ctx, APP, ENV, V2, "health")
        self.canary.save(self.pctl, self.ctx, APP, ENV, relfix.canary_record(V2, V1, project="x"))
        for f in ("pending.json", "retry.json", "reported.json", "rollback-stuck.json", "desired-state-failed"):
            (self.edir / f).write_text(json.dumps({V2: {"attempts": 9, "next": 1e12}}))
        self.ctx.env_dir(APP, ENV).joinpath("approvals").mkdir(exist_ok=True)
        (self.edir / "approvals" / V2).write_text("{}")
        self.pctl.destroy(self.ctx, APP, ENV)
        left = {str(f.relative_to(self.edir)) for f in self.edir.rglob("*") if f.is_file() and "releases/" not in str(f)}
        self.assertEqual(left, {"history.jsonl"})
        self.assertEqual(self.reconcile(V2)["deployed"], [KEY])
        self.assertSettled(V2)

    def test_a_rollback_goes_no_further_back_than_the_new_start(self):
        """R14-238, found by a random walk: of an app that was destroyed and put into Git again, the release "before" the first one was
        the old app's, for a person, for Bridge, and for the watchdog once the releases since then had failed."""
        import holds
        for rid in (V1, V2):
            self.deploy(rid)
        self.pctl.destroy(self.ctx, APP, ENV)
        self.pctl.destroy(self.ctx, APP, ENV)                                    # the same command again ends the same thing
        self.assertEqual([(r["release"], r["result"]) for r in self.ctx.history(APP, ENV)], [(V1, "active"), (V2, "active"), (V2, "destroyed")])
        self.deploy(V3)
        with self.assertRaisesRegex(self.pctl.PctlError, "since it was destroyed and put back"):
            self.rollback()
        self.deploy(V4)
        for bad in (V4, V3):                                                     # V4 crashes: back to V3; V3 crashes as well: a person
            self.crash_loop(bad)
            self.watch(2)
            self.assertServes(V3)
        (failed,) = self.said("rollback.failed")
        self.assertIn("no previous healthy release since it was destroyed and put back", failed["error"])
        self.assertIn(f"pctl rollback {APP} {ENV} --to {V2[:12]}", failed["hint"])
        got = holds.way_back(self.pctl, self.ctx, APP, ENV)
        self.assertEqual((got["release"], got["next"]), (None, failed["hint"]))
        with mock.patch.object(self.ctx, "release_dir", lambda *a: self.edir / "gone"):          # a preview keeps no files of its releases
            self.assertEqual(holds.way_back(self.pctl, self.ctx, APP, ENV)["next"], f"pctl releases {APP} {ENV}")
        self.assertEqual(self.rollback(to=V2), "deployed")                       # a person may, and from here on it was live since
        self.assertSettled(V2)
        self.w.quality[V1] = "good"
        self.deploy(V1)
        self.assertEqual(holds.target(self.pctl, self.ctx, APP, ENV), V2)

    def test_one_that_never_served_leaves_no_failure_behind(self):
        """What failed for it is forgotten, so its last line is not that failure any more."""
        import envstate
        self.w.quality[V1] = "unhealthy"
        self.git[(APP, ENV)] = V1
        with self.assertRaises(self.pctl.DeployFailed):
            self.deploy(V1)
        (self.ctx.repo / "apps" / APP).mkdir(parents=True, exist_ok=True)
        (self.ctx.repo / "apps" / APP / "paas.toml").write_text("")
        self.assertEqual([x[:2] for x in envstate.absent(self.pctl, self.ctx, {})], [(APP, ENV)])
        self.pctl.destroy(self.ctx, APP, ENV)
        self.assertEqual([r["result"] for r in self.ctx.history(APP, ENV)][-1:], ["destroyed"])
        self.assertEqual(envstate.absent(self.pctl, self.ctx, {}), [])

    def test_a_disk_that_takes_nothing_more_does_not_keep_it(self):
        self.deploy(V1)
        with mock.patch.object(self.pctl, "record", side_effect=OSError(28, "No space left on device")):
            self.pctl.destroy(self.ctx, APP, ENV)
        self.assertIsNone(self.active())

    def migrated(self, env: str) -> None:
        import jobs
        for rid, phases in ((V1, ("started", "done")), (V2, ("started", "failed"))):
            for ph in phases:
                jobs.step_mark(self.pctl, self.ctx, APP, env, rid, ph, run="r1")

    def decides(self, env: str, rid: str) -> tuple:
        import jobs
        return jobs.step_decision(self.pctl, self.ctx, APP, env, rid, [{"release": rid, "result": "active"}])

    def test_a_preview_that_comes_back_migrates_its_new_database(self):
        """A pull request closed and opened again asks for the same release: its database had been dropped with the preview,
        and the ledger said that the release's migrations were done, so it came back on an empty one."""
        self.migrated("pr-7")
        self.assertEqual(self.decides("pr-7", V1)[0], "skip")
        with mock.patch("services.drop_env_databases", lambda *a: ["main/shop_pr_7"]):
            self.pctl.destroy(self.ctx, APP, "pr-7", purge_volumes=True)
        self.assertEqual(self.decides("pr-7", V1)[0], "run")
        self.assertIn("its data was deleted", self.decides("pr-7", V1)[1])
        self.assertEqual(self.decides("pr-7", V2), ("run", "its last run failed"))
        import jobs
        for ph in ("started", "done"):
            jobs.step_mark(self.pctl, self.ctx, APP, "pr-7", V1, ph, run="r2")
        self.assertEqual(self.decides("pr-7", V1)[0], "skip")

    def test_an_environment_whose_volumes_were_deleted_asks_a_person(self):
        self.deploy(V1)
        self.migrated(ENV)
        self.pctl.destroy(self.ctx, APP, ENV)
        self.assertEqual(self.decides(ENV, V1)[0], "skip", "its data is all there")
        self.on("volume", "ls", code=0, out="paas.shop.production.data\n")
        self.pctl.destroy(self.ctx, APP, ENV, purge_volumes=True)
        d, why = self.decides(ENV, V1)
        self.assertEqual(d, "hold")
        self.assertIn("the data in its volumes was put back", why)

    def test_a_preview_whose_data_could_not_be_removed_is_come_back_to(self):
        self.reconcile(V1)
        (self.ctx.env_dir(APP, "pr-7")).mkdir(parents=True)
        (self.ctx.env_dir(APP, "pr-7") / "active.json").write_text(json.dumps({"release": V2, "since": "2026-12-22T00:00:00Z"}))
        with mock.patch("services.drop_env_databases", side_effect=RuntimeError("the service is stopped")):
            s = self.reconcile()
            self.assertIn("the databases it had (the service is stopped)", s["failed"][0])
            s = self.reconcile()
            self.assertEqual((len(s["failed"]), len(s["standing"])), (0, 1))
        self.assertEqual(self.reconcile()["removed"], [f"{APP}/pr-7"])
        self.assertEqual(self.reconcile()["removed"], [])


class CutOffRemoval(Engine):
    """Found by killing pctl on a real server: the environment's record went first, so nothing came back to its volume, its
    database and its networks, and nothing named them (NEW-9)."""
    PROJECT = f"{APP}-pr-7-{V2[:12]}"

    def setUp(self):
        super().setUp()
        self.reconcile(V1)
        self.left, self.until = set(), None
        self.faults += [(lambda c: True, self.counted), (lambda c: c[:2] == ["docker", "network"], self.network),
                        (lambda c: c[:2] == ["docker", "volume"], self.volume)]
        p = mock.patch("services.drop_env_databases", lambda *a: [self.left.discard("db") or "main/shop_pr_7"] if "db" in self.left else [])
        p.start()
        self.addCleanup(p.stop)

    def counted(self, cmd):
        if self.until is not None:
            self.until -= 1
            if self.until < 0:
                raise SystemExit("killed")

    def network(self, cmd):
        if cmd[2] == "rm":
            return answer(code=0 if cmd[-1] in self.left and not self.left.discard(cmd[-1]) else 1)
        if cmd[2] == "ls":
            return answer("".join(f"{n}\t{n.removesuffix('_default') if n.endswith('_default') else ''}\n" for n in sorted(self.left) if "." not in n)
                          + f"{self.spec_of(V1)['project']}_default\t{self.spec_of(V1)['project']}\nother-app-{V2[:12]}_default\tother-app-{V2[:12]}\n")

    def volume(self, cmd):
        if cmd[2] == "rm":
            self.left.discard(cmd[-1])
            return answer()
        return answer("".join(v + "\n" for v in self.left if v.endswith(".data")))

    def running(self, env: str) -> None:
        self.left = {f"paas.{APP}.{env}.data", f"{APP}-{env}-{V2[:12]}_default", "db"}
        d = self.ctx.env_dir(APP, env)
        d.mkdir(parents=True, exist_ok=True)
        (d / "active.json").write_text(json.dumps({"release": V2, "since": "2026-12-22T00:00:00Z"}))

    def killed(self, env: str, before: int) -> bool:
        """`destroy --purge-volumes`, killed before its docker command number `before`; False when it had ended by then."""
        self.until = before
        try:
            self.pctl.destroy(self.ctx, APP, env, purge_volumes=True)
        except SystemExit:
            return True
        finally:
            self.until = None
        return False

    def test_the_next_pass_ends_that_of_a_preview_wherever_it_stopped(self):
        n = 0
        while True:
            self.running("pr-7")
            cut = self.killed("pr-7", n)
            s = self.reconcile()
            self.assertEqual((self.left, s["failed"]), (set(), []), f"killed before its docker command number {n}")
            self.assertEqual(self.reconcile()["removed"], [], n)
            if not cut:
                break
            n += 1
        self.assertGreater(n, 5)
        self.assertServes(V1)
        self.assertEqual([c for c in self.did("network", "rm") if self.spec_of(V1)["project"] in c[-1] or "other-app" in c[-1]], [])

    def test_one_that_is_open_again_starts_without_the_old_data(self):
        self.running("pr-7")
        self.assertTrue(self.killed("pr-7", 6))
        (self.ctx.env_dir(APP, "pr-7") / "active.json").unlink(missing_ok=True)
        self.assertIn(f"paas.{APP}.pr-7.data", self.left)
        seen = []
        with mock.patch.object(self.pctl, "desired_targets", lambda *a: [(APP, "pr-7", {})]), \
                mock.patch.object(self.pctl, "deploy", lambda ctx, spec, **k: seen.append(set(self.left)) or "deployed"):
            self.git[(APP, "pr-7")] = V2
            with mock.patch("services.drop_env_databases", side_effect=RuntimeError("the service is stopped")):
                s = self.reconcile()
            self.assertEqual((seen, len(s["failed"])), ([], 1))
            self.assertIn("goes first", s["waiting"][0])
            self.reconcile()
        self.assertEqual(seen, [set()])

    def test_that_of_a_regular_environment_waits_for_a_person_and_is_named(self):
        import removal
        self.running("staging")
        self.assertTrue(self.killed("staging", 6))
        (self.ctx.env_dir(APP, "staging") / "active.json").unlink(missing_ok=True)
        self.assertEqual(self.reconcile()["removed"], [])
        self.assertIn(f"paas.{APP}.staging.data", self.left)
        f, = removal.findings(self.pctl, self.ctx)
        self.assertEqual((f["title"], f["actions"][0]["command"]),
                         (f"The removal of {APP}/staging did not end", f"pctl destroy {APP} staging --purge-volumes"))
        self.assertFalse(self.killed("staging", 99))
        self.assertEqual((self.left, removal.findings(self.pctl, self.ctx)), ({"db"}, []))   # a database is the owner's to drop

    def test_a_network_an_earlier_version_left_goes_too(self):
        self.running("pr-7")
        (self.ctx.env_dir(APP, "pr-7") / "active.json").unlink()                                    # as 0.25 left it
        self.assertIn(f"network:{self.PROJECT}_default", self.reconcile()["gc"])
        self.assertNotIn(f"{self.PROJECT}_default", self.left)


@asroot.asks
class DestroyTyped(Engine):
    def typed(self, *a, tty=False, says=""):
        import contextlib
        import io
        said = []
        with mock.patch.object(self.pctl, "Ctx", lambda *a: self.ctx), mock.patch("sys.stdin") as stdin, \
                mock.patch("builtins.input", lambda q: says), contextlib.redirect_stderr(io.StringIO()), \
                mock.patch.object(self.pctl, "log", lambda *a, **k: said.append(f"{a} {k}")), contextlib.redirect_stdout(io.StringIO()):
            stdin.isatty.return_value = tty
            return self.pctl.main(["destroy", APP, ENV, *a]) or 0, "".join(said)

    def test_nobody_there_to_ask_is_no_yes(self):
        self.deploy(V1)
        rc, err = self.typed("--purge-volumes")
        self.assertEqual((rc, self.active()), (1, V1))
        self.assertIn(f"pctl destroy {APP} {ENV} --purge-volumes --yes", err)
        self.assertEqual((self.typed(tty=True, says="shop")[0], self.active()), (1, V1))
        self.assertEqual((self.typed(tty=True, says=KEY)[0], self.active()), (0, None))
        self.deploy(V1)
        self.assertEqual((self.typed("--yes")[0], self.active()), (0, None))


class Reconciling(Engine):
    def test_a_broken_app_does_not_stop_the_others(self):                                                      # C06, C09, C14
        self.reconcile(V1)
        (self.ctx.repo / "apps" / "broken").mkdir()
        (self.ctx.repo / "apps" / "broken" / "paas.toml").write_text("name = ")
        (self.ctx.repo / "apps" / "a-first").mkdir()
        toml = (self.ctx.repo / "apps" / APP / "paas.toml").read_text()
        (self.ctx.repo / "apps" / "a-first" / "paas.toml").write_text(toml.replace(f'name = "{APP}"', 'name = "a-first"'))
        self.ctx.env_dir("a-first", ENV).mkdir(parents=True)                  # it runs, and its files cannot be read now
        (self.ctx.env_dir("a-first", ENV) / "active.json").write_text(json.dumps({"release": V3, "since": "2026-12-22T00:00:00Z"}))
        self.git[(APP, ENV)] = V2
        s = self.reconcile()
        self.assertEqual(s["deployed"], [KEY])
        self.assertEqual(sorted(x.split(":")[0] for x in s["failed"]), ["a-first/production", "broken"])
        self.assertEqual(s["orphans"], [])

    def test_a_preview_goes_with_its_file_or_its_time_and_nothing_else_does(self):                             # C04, C05
        self.reconcile(V1)
        gone = []
        with mock.patch.object(self.pctl, "destroy", lambda ctx, app, env, purge_volumes=False: gone.append((app, env, purge_volumes))), \
                mock.patch.object(self.pctl, "all_active", lambda ctx: [(APP, ENV), (APP, "pr-7"), (APP, "pr-8"), ("left", "production")]), \
                mock.patch.object(self.pctl, "desired_targets", lambda ctx, repo, errors=None: [(APP, ENV, None), (APP, "pr-7", {"old": True})]), \
                mock.patch.object(self.pctl, "preview_expired", lambda pv: pv["old"]):
            s = self.reconcile()
        self.assertEqual(gone, [(APP, "pr-7", True), (APP, "pr-8", True)])
        self.assertRegex(s["orphans"][0], "left/production")

    def test_git_that_cannot_be_reached_is_said_and_what_it_said_last_holds(self):                             # C10
        self.reconcile(V1)
        self.git[(APP, ENV)] = V2

        def down(ctx):
            raise self.pctl.PctlError("could not resolve host")
        with mock.patch.object(self.pctl, "sync_repo", down):
            real = self.pctl.sync_repo
            p, self.pctl.build_spec = self.pctl, lambda ctx, app, env, **k: self.spec_of(self.git[(app, env)])
            self.assertIs(p.sync_repo, real)
            s = p.reconcile(self.ctx)
        self.assertEqual((s["deployed"], s["failed"]), ([KEY], ["sync: could not resolve host"]))

    def test_an_interrupted_deploy_is_settled_first(self):                                                     # C01
        self.reconcile(V1)
        self.pctl.fault = lambda p: (_ for _ in ()).throw(SystemExit) if p == "after-switch" else None
        with self.assertRaises(SystemExit):
            self.deploy(V2)
        self.pctl.fault = lambda p: None
        s = self.reconcile(V2)
        self.assertEqual((len(s["recovered"]), s["deployed"]), (1, []))
        self.assertSettled(V2)


class Watching(Engine):
    def setUp(self):
        super().setUp()
        self.deploy(V1)
        self.forget()

    def test_a_fenced_server_revives_nothing(self):                                                            # W02
        self.w.containers.clear()
        self.pctl.fenced_now = lambda ctx, renew=None: {"why": "the standby took over"}
        self.assertRegex(self.watch()[0], "fenced")
        self.assertEqual((self.w.containers, self.seen), ({}, []))

    def test_missing_containers_come_back_with_their_secrets(self):                                            # W03, W15
        self.w.containers.clear()
        shutil.rmtree(self.ctx.run / "secrets")
        self.watch()
        self.assertServes(V1)

    def test_a_container_whose_secret_files_are_gone_comes_back(self):                                         # W04
        shutil.rmtree(self.ctx.run / "secrets")
        self.container(V1)["State"] = {"Running": False, "Status": "exited"}
        self.assertRegex(" ".join(self.watch()), "secret files were gone")
        self.assertServes(V1)

    def test_what_policy_refuses_is_not_revived(self):                                                         # W12
        self.w.containers.clear()
        load = self.pctl.load_release
        self.pctl.load_release = lambda *a: {**load(*a), "violations": ["privileged container"]}
        self.assertRegex(" ".join(self.watch()), "not revived: privileged container")
        self.assertEqual(self.w.containers, {})
        self.assertEqual(self.said("watchdog.revive_refused"), [], "one pass is no outage")
        self.watch(3)
        told = self.said("watchdog.revive_refused")
        self.assertEqual([(e["had"], e["expected"], e["error"]) for e in told], [(0, 1, "privileged container")])
        f = self.down()[0]
        self.assertEqual((f["severity"], f["title"], f["subject"]), ("critical", f"{KEY} is down and cannot be started", KEY))
        self.assertIn("privileged container", f["observations"][1])
        self.assertIn("rules", f["hypotheses"][0]["text"])
        self.pctl.load_release = load                                              # the rule is changed back
        self.watch()
        self.assertServes(V1)
        self.assertEqual((self.down(), self.said("watchdog.revived")[-1]["had"]), ([], 0))

    def down(self, containers=0, **more) -> list[dict]:
        import bringback
        return bringback.findings(self.pctl, self.ctx, [{"app": APP, "env": ENV, "release": V1, "containers": [{}] * containers, **more}])

    def test_what_docker_says_twice_is_told_once(self):
        """Beside the container's name, and at the end."""
        import bringback
        end = "Error response from daemon: No such image: x"
        self.assertEqual(bringback.once(f" Network n  Created \n Container c  Creating \n Container c  {end} \n\n{end}\n"), f"Network n  Created\nContainer c  Creating\n{end}")
        self.assertEqual((bringback.once("one\n\n"), bringback.once(""), len(bringback.once("\n".join(map(str, range(100, 200)))).splitlines())), ("one", "", 20))

    def test_somebody_waits_for_it(self):
        """What it needed is here again: not in a minute, and after a start of the server not in three."""
        import bringback
        self.assertEqual(bringback.look_now(self.pctl, KEY), f"the watchdog starts {KEY} with it now")
        self.assertEqual(len(self.did("systemctl", "start", "--no-block", "paas-watchdog.service")), 1)
        self.on("systemctl", "is-active", err="inactive")
        self.assertEqual(bringback.look_now(self.pctl, KEY), f"the watchdog is off here; {KEY} with it: pctl watchdog")
        self.assertEqual(len(self.did("systemctl", "start", "--no-block", "paas-watchdog.service")), 1)

    def test_a_start_that_fails_is_not_called_done(self):                                                      # BB01..BB06
        self.w.containers.clear()
        self.on("up", err="Error: something of it is not here")
        self.assertRegex(" ".join(self.watch()), "not revived: Error: something of it is not here")
        self.watch(3)
        self.assertEqual((len(self.said("watchdog.revive_failed")), self.said("watchdog.revived")), (1, []))
        self.assertEqual(self.did("pull", "--quiet"), [], "its image is here")
        f = self.down()[0]
        self.assertIn("something of it is not here", f["observations"][1])
        self.assertIn("0 of 1 containers since", f["observations"][0])
        import envstate
        told = envstate.now(self.pctl, self.ctx, APP, ENV)
        self.assertRegex(told["said"], "^is down since .* and cannot be started: Error: something of it is not here; ")
        self.assertEqual(told["next"], "pctl doctor")
        for what, got in {"it runs": self.down(1), "Docker does not answer": self.down(unknown="Docker does not answer"),
                          "another release serves": self.down(release=V2)}.items():
            self.assertEqual(got, [], what)
        later = self.pctl.now() + 7 * 3600
        with mock.patch.object(self.pctl, "now", lambda: later):
            self.watch()
        self.assertEqual(len(self.said("watchdog.revive_failed")), 2, "said again after six hours")
        shutil.rmtree(self.edir)                                                   # the environment is removed
        self.watch()
        self.assertEqual(self.down(), [])

    def test_an_error_on_the_way_is_told_too(self):                                                            # BB07
        self.w.containers.clear()
        self.pctl.materialize_secrets = lambda *a: 1 / 0
        self.watch(2)
        self.assertRegex(self.said("watchdog.revive_failed")[0]["error"], "ZeroDivisionError")

    def test_an_image_that_is_gone_is_fetched_again(self):                                                     # BB08, BB09, BB16
        import registrykeep
        self.w.containers.clear()
        self.on("image", "inspect", err="No such image")
        self.on("up", err="No such image: registry.x.test/shop")
        with mock.patch.object(registrykeep, "answers", lambda *a, **k: False):    # this server's own, which has nothing to do with it
            self.watch(3)
        self.assertEqual(len(self.did("pull", "--quiet")), 1, "a registry that does not answer must not hold up every pass")
        self.assertEqual(len(self.did("up")), 4, "started again after the pull")

    def test_an_image_that_goes_again_soon_after_is_fetched_again_at_once(self):
        """Ten minutes lie between two pulls that did not help, not between two that did: up to 0.26's own tests an app whose image was removed
        twice within them was down for the rest of them."""
        import registrykeep
        gone = [True]
        real = self.pctl.run

        def run(cmd, **kw):
            if cmd[:3] == ["docker", "image", "inspect"] or "up" in cmd:
                if gone[0]:
                    real(cmd, **kw)
                    return subprocess.CompletedProcess(cmd, 1, "", "No such image: registry.x.test/shop")
            if "pull" in cmd:
                gone[0] = False
            return real(cmd, **kw)
        with mock.patch.object(self.pctl, "run", run), mock.patch.object(registrykeep, "answers", lambda *a, **k: True):
            for n in (1, 2, 3):
                self.w.containers.clear()
                gone[0] = True
                self.assertRegex(" ".join(self.watch()), f"{KEY}: revived 1 missing")
                self.assertEqual(len(self.did("pull", "--quiet")), n)

    def test_an_image_of_the_servers_own_registry_waits_for_the_registry(self):                                # BB15
        """Both were removed by hand. A pull that was tried while the registry was away kept the app down for ten minutes after it was
        back (seen on an installed server)."""
        import registrykeep
        load, up = self.pctl.load_release, []
        self.pctl.load_release = lambda *a: (lambda r: [s.update(image="127.0.0.1:5000/shop@sha256:" + "a" * 64)
                                                        for s in r["compose"]["services"].values()] and r)(load(*a))
        self.w.containers.clear()
        self.on("image", "inspect", err="No such image")
        self.on("up", err="No such image: 127.0.0.1:5000/shop")
        with mock.patch.object(registrykeep, "answers", lambda *a, **k: bool(up)):
            self.watch(3)
            self.assertEqual(self.did("pull", "--quiet"), [], "there is nobody to ask")
            up.append(1)
            self.watch()
            self.assertEqual(len(self.did("pull", "--quiet")), 1, "in the first pass in which the registry answers")
            self.watch()
        self.assertEqual(len(self.did("pull", "--quiet")), 1)

    def test_an_unhealthy_container_is_restarted_and_a_healthy_one_is_left(self):                              # W14
        self.watch()
        self.assertEqual(self.did("docker", "restart"), [])
        self.container(V1)["State"]["Health"] = {"Status": "unhealthy"}
        self.watch()
        self.assertEqual([c[-1] for c in self.did("docker", "restart")], [f"{APP}-{ENV}-{V1[:12]}-web-1"])

    def test_one_that_docker_cannot_start_any_more_is_made_anew(self):
        """Every container was stopped and `docker network prune` took the networks: each of them has the number of one that is gone. "restarted", said
        three passes, then the release was taken back as one that crashes, and an app with a database stayed down."""
        def stopped():
            self.container(V1)["State"] = {"Running": False, "Status": "exited"}
            return self.container(V1)["Id"]
        self.faults.append((lambda c: c[:2] == ["docker", "restart"], lambda c: answer(code=1, err="network 2424c159 not found")))
        was = stopped()
        self.assertEqual(self.watch()[0], f"{KEY}: revived 1 missing container(s)")
        self.assertServes(V1)
        self.assertNotEqual(self.container(V1)["Id"], was)
        self.watch(4)
        self.assertEqual((self.said("watchdog.revived")[-1]["had"], len(self.did("docker", "restart")), self.said("rollback.auto")), (0, 1, []))
        beside = self.extra("beside", **{"paas.release": V1, "com.docker.compose.project": self.spec_of(V1)["project"]})
        beside["NetworkSettings"]["Networks"] = {f"{self.spec_of(V1)['project']}_default": {}}
        stopped()
        with mock.patch("bringback.bring_back", side_effect=lambda p, ctx, app, env, rel, had, expected, lost, down: f"{had} of {expected}") as again:
            self.assertEqual(self.watch()[0], "1 of 1")
        again.assert_called_once()
        self.assertIn(beside["Id"], self.w.containers, "one that runs is left alone")

    def test_a_restart_that_docker_refuses_is_not_called_done(self):
        self.container(V1)["State"]["Health"] = {"Status": "unhealthy"}
        self.faults.append((lambda c: c[:2] == ["docker", "restart"], lambda c: answer(code=1, err="tried to kill container, but did not receive an exit event")))
        self.assertRegex(self.watch()[0], "unhealthy, and Docker did not restart it: tried to kill container")
        self.assertEqual(self.did("docker", "rm"), [], "it runs")

    def test_one_that_was_disconnected_goes_back_into_its_networks(self):
        """`docker network disconnect`: healthy from the inside, and 502 for every visitor for ever."""
        net, name = self.pctl.net_name(APP, ENV), f"{APP}-{ENV}-{V1[:12]}-web-1"
        c, own = self.container(V1), f"{APP}-{ENV}-{V1[:12]}_default"
        del c["NetworkSettings"]["Networks"][own]
        self.assertEqual(self.watch(), [f"{name}: back in its network {own}"])
        self.assertEqual(self.did("network", "connect"), [["docker", "network", "connect", "--alias", "web", own, name]])
        c["NetworkSettings"]["Networks"] = {own: {"IPAddress": "10.8.0.2"}}
        self.forget()
        self.assertIn(f"{name}: back in its network {net}", self.watch())
        self.assertEqual([c[-2:] for c in self.did("network", "connect")], [[net, name]])
        self.assertEqual((self.said("network.rejoined"), self.did("docker", "restart")), ([{"container": name, "network": net, "app": APP, "env": ENV}], []))
        c["NetworkSettings"]["Networks"][net] = {"IPAddress": "10.9.0.9"}
        self.forget()
        c["Config"]["Labels"]["paas.service"] = "worker"                          # visitors do not go to this one
        del c["NetworkSettings"]["Networks"][net]
        self.watch()
        self.assertEqual(self.did("network", "connect"), [])
        self.on("network", "connect", err="Error response from daemon: no available IPv4 addresses")
        c["Config"]["Labels"]["paas.service"] = "web"
        self.assertIn(f"{name}: it is not in its network {net}: Error response from daemon: no available IPv4 addresses", self.watch())
        self.assertEqual(self.said("network.rejoined"), [])

    def test_one_whose_own_network_was_pruned_after_that_is_made_anew(self):
        """Compose makes the network, and only a container that it makes itself is in it."""
        c, own = self.container(V1), f"{APP}-{ENV}-{V1[:12]}_default"
        spec = self.spec_of(V1)
        spec["compose"]["services"]["worker"] = json.loads(json.dumps(spec["compose"]["services"]["web"]))
        del c["NetworkSettings"]["Networks"][own]
        self.on("network", "connect", err=f"Error response from daemon: network {own} not found")
        with mock.patch.object(self.pctl, "stored_spec", lambda *a: spec), mock.patch.object(self.pctl, "expected_containers", lambda spec: 1):
            self.assertEqual(self.watch()[:2], [f"{c['Name'][1:]}: its network {own} is gone; both are made anew", f"{KEY}: revived 1 missing container(s)"])
        self.assertServes(V1)
        self.assertNotEqual(self.container(V1)["Id"], c["Id"])

    def test_restarts_before_it_was_watched_do_not_count(self):                                                # W13, W05, W06
        self.container(V1)["RestartCount"] = 40
        self.assertEqual((self.watch(2), self.said("watchdog.giveup")), ([], []))
        self.crash_loop(V1)                                                        # five more within one pass: nowhere to go
        self.watch()
        self.assertEqual(len(self.said("watchdog.giveup")), 1)

    def test_a_crash_loop_goes_back_within_the_window_and_not_after_it(self):                                  # W05, W06, W07
        self.deploy(V2)
        a = json.loads((self.edir / "active.json").read_text())
        old = {**a, "since": self.pctl.iso(self.pctl.now() - int(self.ctx.p["auto_rollback_window"]) - 60)}
        (self.edir / "active.json").write_text(json.dumps(old))
        self.release(V1, meta={"migration": {"kind": "none"}})
        self.crash_loop(V2)
        self.watch()
        self.assertServes(V2)

    def test_the_other_duties(self):                                                                           # W01, W08, W11
        self.canary.tick = lambda *_: ["canary judged"]
        self.w.proxy.running = False
        self.pctl.journal(self.ctx, APP, ENV, release=V2, project="x", phase="starting")
        got = self.watch()
        self.assertIn("canary judged", got)
        self.assertIn("edge: started proxy", got)
        self.assertTrue(self.w.proxy.running)
        self.assertTrue(any("rolled back interrupted deploy" in x for x in got), got)

    def test_one_environment_that_cannot_be_read_does_not_stop_the_rest(self):                                 # W16
        bad = self.ctx.state / "apps" / "a-broken-one" / ENV
        bad.mkdir(parents=True)
        (bad / "active.json").write_text(json.dumps({"release": V3, "since": "no date"}))
        rdir = self.ctx.release_dir("a-broken-one", ENV, V3)
        rdir.mkdir(parents=True)
        (rdir / "spec.json").write_text(json.dumps({"app": "a-broken-one", "env": ENV, "release": V3, "compose": {"services": {}},
                                                    "env_config": {}, "meta": {}}))
        self.w.containers.clear()
        got = self.watch()
        self.assertTrue(any("watchdog error" in x for x in got), got)
        self.assertServes(V1)


class DockerElsewhere(Engine):
    """Docker began in an empty directory, because its disk was not there when the server started (R14-308): nothing of what serves is here,
    all of it lies unharmed on the disk, and whatever is made meanwhile is gone when that is back."""
    AWAY = {"since": "2026-12-25T09:00:00Z", "volumes": 2, "disks": ["/var/lib/docker"], "mounted": False}

    def setUp(self):
        super().setUp()
        self.reconcile(V1)
        self.forget()
        self.there = dict(self.w.containers)
        self.away(True)

    def away(self, yes: bool) -> None:
        import lostdata
        dm.services.docker_away = lambda p, ctx: self.AWAY if yes else None
        (self.ctx.state / lostdata.STATE).write_text(json.dumps({"id": "one", **({"away": self.AWAY} if yes else {})}))
        self.w.containers.clear()
        self.w.containers.update({} if yes else self.there)

    def test_the_watchdog_starts_nothing_and_says_it_once(self):
        with mock.patch.object(self.canary, "tick", side_effect=AssertionError("a canary is given up for it")), \
                mock.patch.object(self.pctl, "recover", side_effect=AssertionError("a deploy that was cut off is undone for it")), \
                mock.patch("edgekeep.keep", return_value=["edge: started"]), mock.patch("fwrules.back", side_effect=OSError("no nft")):
            told = self.watch()
        self.assertRegex(told[0], "/etc/fstab names a disk for /var/lib/docker, and it is not mounted")
        self.assertEqual(told[1:], ["firewall: watchdog error OSError: no nft", "edge: started"], "the proxy is kept: it answers the visitors")
        self.watch(3)
        self.assertEqual((self.events, self.w.containers), ([], {}))
        self.away(False)
        self.watch()
        self.assertServes(V1)

    def test_what_cannot_be_asked_keeps_nobody_down(self):
        def silent(p, ctx):
            raise OSError("no such directory")
        dm.services.docker_away = silent
        self.assertIn("Docker's directory: watchdog error OSError: no such directory", self.watch())
        self.assertServes(V1)

    def test_nothing_is_deployed_and_all_of_it_is_when_the_disk_is_back(self):
        self.away(False)
        self.reconcile(V2)
        self.there = dict(self.w.containers)
        self.away(True)
        self.forget()
        for deploy in (lambda: self.deploy(V3), self.rollback):
            with self.assertRaises(self.pctl.PctlError) as c:
                deploy()
            self.assertRegex(f"{c.exception} | {c.exception.hint}", r"it is not mounted\. Nothing is deployed until it is there again \| pctl doctor")
        self.assertEqual(({what for what, _ in self.seen} - {f"write state/apps/{APP}/{ENV}/hold.json"}, self.events), (set(), []))
        self.assertFalse((self.edir / "hold.json").exists(), "the release in place was not left")
        for _ in range(3):
            s = self.reconcile(V3)
            self.assertIn("nothing is deployed or removed until it is there again (pctl doctor)", s["skipped"])
            self.assertEqual((s["deployed"], s["failed"], s["standing"]), ([], [], []))
        self.assertEqual(self.events, [])
        self.assertFalse((self.edir / "retry.json").exists(), "it does not wait an hour afterwards")
        self.away(False)
        self.assertEqual(self.reconcile(V3)["deployed"], [KEY])
        self.assertServes(V3)

    def test_no_preview_is_removed(self):
        with mock.patch.object(self.pctl, "destroy", side_effect=AssertionError("its data lies on the disk")), \
                mock.patch.object(self.pctl, "all_active", lambda ctx: [(APP, ENV), (APP, "pr-7")]):
            self.assertEqual(self.reconcile()["removed"], [])

    def test_what_was_decided_is_still_said(self):
        f = self.ctx.state / "last_reconcile.json"
        f.write_text(json.dumps({"decisions": {KEY: {"kind": "held"}}}))
        self.reconcile()
        self.assertEqual(json.loads(f.read_text())["decisions"], {KEY: {"kind": "held"}})
        for damaged in ("{", "[]"):
            f.write_text(damaged)
            self.reconcile()
            self.assertEqual(json.loads(f.read_text())["decisions"], {})

    def test_a_person_who_asks(self):
        import autodeploy
        import envstate
        told = envstate.now(self.pctl, self.ctx, APP, ENV)
        self.assertRegex(told["said"], "^nothing of it runs: Docker's directory .*; its release is")
        self.assertEqual(told["next"], "pctl doctor")
        with mock.patch.object(autodeploy, "_sync", side_effect=AssertionError("a build would fail, and stay failed")):
            self.assertIn("nothing is built until it is there again", autodeploy.run(self.pctl, self.ctx)["skipped"])
        self.assertRegex(autodeploy.human(autodeploy.status(self.pctl, self.ctx)), "^autodeploy: waits \\(Docker's directory")


class VolumesGone(Engine):
    """A volume of the app that serves was removed by hand (R14-308)."""

    def gone(self, *names: str) -> None:
        self.on("volume", "ls", code=0, out="\n".join({f"paas.{APP}.{ENV}.{v}" for v in ("data", "cache")} - {f"paas.{APP}.{ENV}.{v}" for v in names}))

    def setUp(self):
        super().setUp()
        for rid in (V1, V2):
            self.release(rid, meta={"backup_volumes": ["data"]})["compose"]["volumes"] = {"data": {}, "cache": {}}
        self.deploy(V1)
        self.forget()

    def test_a_deploy_does_not_begin_on_an_empty_one(self):
        self.gone("data", "cache")
        with self.assertRaises(self.pctl.PctlError) as c:
            self.deploy(V2)
        self.assertIn(f"the volume {APP}/{ENV}/data is not on this server any more", str(c.exception))
        self.assertServes(V1)
        self.assertEqual([c for c in self.did("volume", "create")], [])
        self.assertIn("is not on this server any more", self.said("deploy.failed")[0]["error"])

    def test_one_that_no_backup_takes_is_made_new_and_the_owner_is_told(self):
        self.gone("cache")
        self.deploy(V2)
        self.assertServes(V2)
        self.assertEqual([e["volume"] for e in self.said("volume.lost")], ["cache"])

    def test_all_of_them_are_here(self):
        self.gone()
        self.deploy(V2)
        self.assertEqual(self.said("volume.lost"), [])


class Routing(Engine):
    def setUp(self):
        super().setUp()
        self.deploy(V1)
        self.live = self.ctx.state / "caddy" / "live"
        self.name = self.pctl.live_name(KEY)
        self.forget()

    def test_a_route_that_differs_is_put_right(self):                                                          # W09, X02, X03
        for what in ("another release", "no upstream file"):
            with self.subTest(what):
                if what == "another release":
                    (self.live / f"{self.name}.rel").write_text(V3)
                else:
                    (self.live / f"{self.name}.up").unlink()
                self.assertTrue(any(x.startswith("routes: ") for x in self.watch()))
                self.assertServes(V1)
                self.assertEqual(self.pctl.converge_routes(self.ctx), [])

    def test_a_configuration_of_another_version_is_rendered_again(self):                                       # X01
        f = self.ctx.state / "caddy" / "caddy.json"
        was = f.read_text()
        f.write_text("{}")
        self.assertRegex(self.pctl.converge_routes(self.ctx)[0], "rendered again")
        self.assertEqual((f.read_text(), self.w.proxy.config), (was, was))

    def test_the_files_say_what_the_proxy_took(self):                                                          # X04
        """R14-69: they were written first. Cut off before the proxy had it, or refused by it, the two differed for good, and a
        proxy that started again read what it had refused."""
        f, was = self.ctx.state / "caddy" / "caddy.json", self.w.proxy.config
        r = self.pctl.routes_from_state(self.ctx)
        r[KEY]["hosts"] = ["other.x.test"]
        with mock.patch.object(self.pctl.UnixHTTPConnection, "request", side_effect=ConnectionResetError("cut off")), \
             self.assertRaises(OSError):
            self.pctl.apply_routes(self.ctx, r)
        self.assertEqual((f.read_text(), self.w.proxy.config), (was, was))
        self.assertNotIn("other.x.test", (self.ctx.state / "routes.json").read_text())
        self.pctl.apply_routes(self.ctx, r)
        self.assertIn("other.x.test", f.read_text())

    def test_an_address_that_moved_is_followed(self):                                                          # W10
        net = next(iter(self.container(V1)["NetworkSettings"]["Networks"].values()))
        net["IPAddress"] = "10.9.0.77"
        self.assertTrue(any("10.9.0.77" in x for x in self.watch()))
        self.assertServes(V1)

    def test_an_address_is_never_written_over_a_switch(self):                                                  # X08
        net = next(iter(self.container(V1)["NetworkSettings"]["Networks"].values()))
        net["IPAddress"] = "10.9.0.77"
        inner = self.pctl.with_addresses

        def slow(ctx, routes):                         # while Docker is asked, a deploy moves the route
            out = inner(ctx, routes)
            (self.live / f"{self.name}.rel").write_text(V2)
            (self.live / f"{self.name}.up").write_text("10.9.0.99:8080")
            return out
        with mock.patch.object(self.pctl, "with_addresses", slow):
            self.assertEqual(self.pctl.refresh_live(self.ctx), [])
        self.assertEqual((self.live / f"{self.name}.up").read_text(), "10.9.0.99:8080")

    def test_the_files_a_configuration_reads_are_there_before_it(self):                                        # X04, X07, X09
        shutil.rmtree(self.live)
        order = []
        inner = self.w.effect
        self.w.effect = lambda what: (order.append(what), inner(what))[1]
        self.pctl.apply_routes(self.ctx, self.pctl.routes_from_state(self.ctx))
        names = [w.rsplit("/", 1)[-1] for w in order if w.startswith("write")] + ["load" for w in order if w == "proxy load"]
        want = [f"{self.name}.rel", f"{self.name}.up", "routes.json", "caddy.json", "load"]
        self.assertEqual([n for n in names if n in want], want)

    def test_a_configuration_the_proxy_refuses_is_a_failure(self):                                             # X05
        class Refuses(self.pctl.UnixHTTPConnection):
            def __init__(self, *a, **k):
                super().__init__(*a, **k)
                self.status = 400

            def read(self):
                return b"unknown directive"
        self.pctl.UnixHTTPConnection = Refuses
        with self.assertRaisesRegex(self.pctl.PctlError, r"proxy rejected config \(400\): unknown directive"):
            self.pctl.apply_routes(self.ctx, {})

    def test_a_route_that_ends_takes_its_files_with_it(self):                                                  # X06
        self.pctl.destroy(self.ctx, APP, ENV)
        self.assertEqual([f.name for f in self.live.glob("*.*") if not f.name.startswith(".")], [])

    def test_while_docker_is_down_a_known_address_stays(self):                                                 # X10
        was = (self.live / f"{self.name}.up").read_text()
        self.assertRegex(was, r"^10\.")
        self.on("docker", "inspect", "{{.Name}} {{json .NetworkSettings.Networks}}", err="Cannot connect to the Docker daemon")
        self.pctl.apply_routes(self.ctx, self.pctl.routes_from_state(self.ctx))
        self.assertEqual((self.live / f"{self.name}.up").read_text(), was)


class Durable(unittest.TestCase):
    """What has to be on the disk before the next step: the file's data, then its name."""
    def setUp(self):
        import tempfile
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)

    def calls(self, module, fn) -> list[str]:
        """fsync of a file, fsync of a directory and rename, in the order `fn` does them."""
        got, fsync, replace = [], os.fsync, os.replace

        def spy(fd):
            got.append("dir" if stat.S_ISDIR(os.fstat(fd).st_mode) else "file")
            return fsync(fd)
        with mock.patch.object(module.os, "fsync", spy), \
                mock.patch.object(module.os, "replace", lambda *a, **k: (got.append("rename"), replace(*a, **k))[1]):
            fn()
        return got

    def test_a_replaced_file(self):                                                                            # S01, S02
        import safefs
        self.assertEqual(self.calls(safefs, lambda: safefs.write_atomic(self.d / "x", "1", set())), ["file", "rename", "dir"])

    def test_a_record(self):                                                                                   # S06, S10
        import pctl
        self.assertEqual(self.calls(pctl, lambda: pctl.append_jsonl(self.d / "x", {"n": 1})), ["file"])
        pctl.append_jsonl(self.d / "x", {"n": 2})
        self.assertEqual([json.loads(x)["n"] for x in (self.d / "x").read_text().splitlines()], [1, 2])

    def test_the_release_commands_witness(self):                                                               # S07
        import jobs
        with mock.patch.object(jobs, "mirror_path", lambda ctx, app, env: self.d / "a" / "b" / "e.jsonl"), \
                mock.patch.object(jobs, "_own_dir", lambda d: d.mkdir(parents=True, exist_ok=True)):
            self.assertEqual(self.calls(jobs, lambda: jobs.mirror_append(None, "a", "e", {"n": 1})), ["file"])

    def test_the_journal_of_a_replaced_database(self):                                                         # S08, S09
        import pitr
        self.assertEqual(self.calls(pitr, lambda: pitr._create_journal(SimpleNamespace(), self.d / "j" / "x.json", {"n": 1})), ["file", "dir"])

    def test_a_write_that_fails_leaves_nothing_and_a_leftover_is_in_nobodys_way(self):                         # S04, S05
        import safefs
        safefs.write_atomic(self.d / "x", "old", set())
        with mock.patch.object(safefs.os, "fsync", side_effect=OSError(28, "No space left on device")), self.assertRaises(OSError):
            safefs.write_atomic(self.d / "x", "new", set())
        self.assertEqual([f.name for f in self.d.iterdir()], ["x"])
        self.assertEqual((self.d / "x").read_text(), "old")
        names = []
        real = os.replace
        with mock.patch.object(safefs.os, "replace", lambda a, b, **k: (names.append(a), real(a, b, **k))[1]):
            for i in range(2):
                safefs.write_atomic(self.d / "x", str(i), set())
        self.assertNotEqual(*names)


if __name__ == "__main__":
    unittest.main()
