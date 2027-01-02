"""A data service with no running container is started by the watchdog (R14-53, pctl/svcrevive.py).

An update, point-in-time recovery switched on or another setting makes the engine's container anew. Killed between the stop
and the start, the database stayed down: Docker leaves alone what was stopped on purpose, and nothing else looked."""
import contextlib
import unittest
from unittest import mock

from test_service_update import NEW, OLD, VERSION, Base, done, pctl, services

import making  # noqa: E402
import pitr  # noqa: E402
import svcrevive  # noqa: E402
import svcupdate  # noqa: E402


class Down(Base):
    def setUp(self):
        super().setUp()
        self.states, self.nets, self.answers, self.held, self.events = {}, {}, True, set(), []
        self.ctx.event = lambda kind, **kw: self.events.append((kind, kw))
        m = mock.patch.object(pctl, "locked", self.locked)
        m.start()
        self.addCleanup(m.stop)
        self.tried = {}

    @contextlib.contextmanager
    def locked(self, ctx, name="pctl", blocking=True):
        if name in self.held:
            self.assertFalse(blocking)
            raise BlockingIOError
        yield

    def run_(self, cmd, **kw):
        if cmd[:3] == ["docker", "ps", "-a"] and "--filter" not in cmd:
            return done("\n".join(f"{n}\t{s}\t{self.nets.get(n, 'paas-svc-main,paas-svc-two,paas-svc-plane')}" for n, s in self.states.items()), 0 if self.answers else 1)
        return super().run_(cmd, **kw)

    def start(self, p, ctx, name, wait=90):
        got = super().start(p, ctx, name, wait)
        self.states[got["container"]] = "running"
        return got

    def revive(self):
        self.did.clear()
        return svcrevive.revive(pctl, self.ctx, self.tried)


class Revive(Down):
    def test_gone_or_stopped_by_a_run_that_was_cut_off_it_starts(self):
        c = self.rec()["container"]
        for state in (None, "exited", "created", "dead"):
            self.states = {c: state} if state else {"another": "running"}
            self.tried.clear()
            self.assertEqual(self.revive(), [f"service main: started again ({c} did not run)"], state)
            self.assertEqual(self.did, ["start 17.10"])
            self.assertEqual(self.events.pop(), ("service.revived", {"service": "main", "missing": [c], "ok": True}))
            self.assertEqual(self.revive(), [])

    def test_one_that_starts_again_and_again_without_its_keys_gets_them(self):
        """R15-87: a server that started once under a release that knows no S3 service. Docker made an empty directory where its keys belong, the gateway ended
        at once, each time, and `restarting` was no reason to look."""
        import objectstore
        import supabase
        self.service("files", "s3", image=services.CATALOG["s3"]["image"], version="1.12.0", major=1)
        c, main = services.load(self.ctx, "files")["container"], self.rec()["container"]
        self.states, self.nets = {main: "running", c: "restarting"}, {c: "paas-svc-files"}
        there = [False]
        with mock.patch.object(objectstore, "fed", lambda ctx, svc: there[0]):
            self.assertEqual(self.revive(), [f"service files: started again ({c} had no keys)"])
            self.assertEqual(self.events.pop(), ("service.revived", {"service": "files", "missing": [c], "ok": True}))
            self.states[c], there[0] = "restarting", True
            self.assertEqual(self.revive(), [], "it has them: why it ends is another matter, and the doctor's")
        self.states[main], self.states[c] = "restarting", "running"
        self.assertEqual(self.revive(), [], "an engine that is given nothing in memory")
        plane = {"kind": "supabase", "name": "plane", "container": "x"}
        with mock.patch.object(supabase, "fed", return_value=False):
            self.assertEqual(svcrevive.unfed(self.ctx, plane, {"x": ("running", []), "gw": ("restarting", [])}, ["x", "gw", "auth"]), ["gw"])

    def test_an_app_that_starts_now_finds_it(self):
        """restarts.Late: an app started while its database is being put back fails, and is tried again only ten minutes later."""
        c, ready = self.rec()["container"], lambda name="main": svcrevive.ready(pctl, self.ctx, name)
        self.states = {c: "running"}
        self.assertIs(ready(), True)
        self.states = {c: "exited"}
        self.assertIs(ready(), False)
        self.states = {}
        self.assertIs(ready(), False)
        self.states, self.answers = {c: "running"}, False
        self.assertIs(ready(), False, "Docker did not say")
        self.answers = True
        making.begin(pctl, self.ctx, "create", "main", "service-main")
        self.assertIs(ready(), False, "it is being made, or put back (svcrestore keeps its note the same way)")
        self.assertIsNone(ready("nobody"))

    def test_one_that_runs_or_is_about_to_is_left_alone(self):
        for state in ("running", "restarting", "paused"):
            self.states = {self.rec()["container"]: state}
            self.assertEqual(self.revive(), [], state)
        self.states, self.answers = {}, False
        self.assertEqual(self.revive(), [], "no answer from Docker is no word that it is gone")
        self.assertEqual(self.did, [])

    def test_stopped_on_purpose_it_stays_stopped(self):
        services.save(pctl, self.ctx, {**self.rec(), "stopped": {"ts": "x", "by": "cli"}})
        self.assertEqual((self.revive(), self.did), ([], []))

    def test_one_that_is_being_deleted_is_not_brought_back(self):
        services.save(pctl, self.ctx, {**self.rec(), "purging": "2026-12-22T03:00:00Z"})
        self.assertEqual((self.revive(), self.did), ([], []))

    def test_someone_at_work_on_it_is_not_disturbed(self):
        for lock in ("services", "service-main"):
            self.held = {lock}
            self.assertEqual((self.revive(), self.did), ([], []), lock)
        self.assertEqual(self.tried, {}, "and it is no try")

    def test_what_was_done_while_it_waited_counts(self):
        real = self.locked

        @contextlib.contextmanager
        def locked(ctx, name="pctl", blocking=True):
            with real(ctx, name, blocking):
                if name == "service-main":
                    self.states[self.rec()["container"]] = "running"
                yield
        with mock.patch.object(pctl, "locked", locked):
            self.assertEqual((self.revive(), self.did), ([], []))

    def test_half_of_a_database_never_starts(self):
        import svcrestore
        with mock.patch.object(svcrestore, "unfinished", lambda ctx, name: {"whole": False}):
            self.assertEqual((self.revive(), self.did), ([], []))
        with mock.patch.object(making, "unfinished", lambda ctx, what, name: {} if what == "create" else None):
            self.assertEqual((self.revive(), self.did), ([], []))

    def test_one_that_does_not_come_up_is_tried_three_times_an_hour(self):
        self.bad = {"17.10": RuntimeError("not healthy")}
        now = [1000.0]
        with mock.patch.object(pctl, "now", lambda: now[0]):
            for _ in range(3):
                self.assertEqual(self.revive(), ["service main: did not start: not healthy"])
                self.assertFalse(self.events[-1][1]["ok"])
            self.assertEqual((self.revive(), self.did), ([], []))
            now[0] += 3601
            self.assertEqual(len(self.revive()), 1)

    def test_one_that_does_not_start_keeps_no_other_from_it(self):
        self.service("two", "valkey", version="8.1.12")
        self.bad = {"17.10": RuntimeError("no")}
        self.assertEqual([x.split(" (")[0] for x in self.revive()], ["service main: did not start: no", "service two: started again"])

    def test_a_part_of_a_supabase_plane_that_is_gone(self):
        self.service("plane", "supabase", version="17.6", components=["rest", "gw", "tls"])
        self.states = {self.rec()["container"]: "running", "paas-svc-plane": "running", "paas-svc-plane-rest": "running", "paas-svc-plane-tls": "running"}
        self.assertEqual(self.revive(), ["service plane: started again (paas-svc-plane-gw did not run)"])


    def test_one_that_was_disconnected_goes_back_to_its_address_and_is_not_restarted(self):
        """`docker network disconnect`: the engine is healthy, and no app reaches its database."""
        self.networks.add("paas-svc-main")
        c = self.rec()["container"]
        self.states, self.nets = {c: "running"}, {c: ""}
        self.assertEqual(self.revive(), [f"{c}: back in its network paas-svc-main"])
        self.assertIn(["docker", "network", "connect", "--ip", self.rec()["ip"], "paas-svc-main", c], self.ran)
        self.assertEqual((self.did, self.tried, self.events), ([], {}, [("network.rejoined", {"container": c, "network": "paas-svc-main", "service": "main"})]))
        self.nets = {c: "paas-svc-main"}
        self.assertEqual(self.revive(), [])
        self.nets, self.held = {c: ""}, {"service-main"}
        self.assertEqual(self.revive(), [], "somebody is at work on it")

    def test_one_that_docker_does_not_let_in_is_said_and_is_no_news(self):
        c, real = self.rec()["container"], self.run_
        self.networks.add("paas-svc-main")
        self.states, self.nets = {c: "running"}, {c: ""}
        with mock.patch.object(pctl, "run", lambda cmd, **kw: done(rc=1, err="Address already in use") if cmd[:3] == ["docker", "network", "connect"] else real(cmd, **kw)):
            self.assertEqual(self.revive(), [f"{c}: it is not in its network paas-svc-main: Address already in use"])
        self.assertEqual(self.events, [])

    def test_a_part_of_a_plane_that_was_disconnected(self):
        self.networks |= {"paas-svc-plane"}
        self.service("plane", "supabase", version="17.6", components=["rest"])
        self.states = {self.rec()["container"]: "running", "paas-svc-plane": "running", "paas-svc-plane-rest": "running"}
        self.nets = {"paas-svc-plane-rest": "bridge"}
        self.assertEqual(self.revive(), ["paas-svc-plane-rest: back in its network paas-svc-plane"])
        import supabase
        ip = supabase.component_ip(services.load(self.ctx, "plane"), "rest")
        self.assertIn(["docker", "network", "connect", "--ip", ip, "paas-svc-plane", "paas-svc-plane-rest"], self.ran)

    def test_docker_is_asked_once_for_all_of_them(self):
        self.service("two", "valkey", version="8.1.12")
        self.states = {"paas-svc-main": "running", "paas-svc-two": "running"}
        self.ran.clear()
        with mock.patch.object(pctl, "run", lambda cmd, **kw: self.ran.append(cmd) or self.run_(cmd, **kw)):
            self.assertEqual(self.revive(), [])
        self.assertEqual(len([c for c in self.ran if c[:2] == ["docker", "ps"]]), 1)


class TheCommandsThatWereCutOff(Down):
    def killed_at(self, step: str):
        """The update is gone when it asks Docker for `step`; the container is as that left it."""
        real = self.run_

        def run_(cmd, **kw):
            if cmd[:2] == ["docker", step]:
                raise KeyboardInterrupt
            return real(cmd, **kw)
        with mock.patch.object(pctl, "run", run_), self.assertRaises(KeyboardInterrupt):
            self.update()

    def test_an_update_killed_before_the_record_named_the_new_one(self):
        self.killed_at("rm")
        self.assertEqual(self.rec()["image"], OLD)
        self.runs = ""                                   # stopped and removed
        self.did.clear()
        r = self.update()
        self.assertEqual(self.did[0], "start 17.10", "its backup needs it")
        self.assertEqual((r["updated"], self.runs), (True, NEW))

    def test_an_update_killed_with_no_container_at_all_is_not_done(self):
        with mock.patch.object(services, "start", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.update()
        self.runs = ""
        self.assertTrue(svcupdate.plan(services, pctl, self.ctx, "main")["unfinished"], "it was said to run the new one")
        self.assertTrue(self.update()["updated"])
        self.runs = ""                                   # a later loss is no unfinished update
        self.assertFalse(svcupdate.plan(services, pctl, self.ctx, "main")["due"])
        self.assertEqual(self.rec()["version"], VERSION)

    def test_recovery_switched_off_and_cut_off_is_ended_by_the_same_command(self):
        services.save(pctl, self.ctx, {**self.rec(), "pitr": {"on": True, "keep_days": 7}})
        with mock.patch.object(pitr, "_recreate", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            pitr.disable(services, pctl, self.ctx, "main")
        made = []
        with mock.patch.object(pitr, "_recreate", lambda *a: made.append(1)):
            with mock.patch.object(pitr, "_compresses", lambda p, svc: True):
                self.assertFalse(pitr.disable(services, pctl, self.ctx, "main")["on"])
            self.assertEqual(made, [1])
            with mock.patch.object(pitr, "_compresses", lambda p, svc: False), self.assertRaisesRegex(pitr.PitrError, "is not on"):
                pitr.disable(services, pctl, self.ctx, "main")


class TheWatchdog(unittest.TestCase):
    def test_looks_at_the_services_and_keeps_when_it_tried(self):
        import test_boot_recovery as B
        t = B.TheWatchdog("test_restarts_a_stopped_container_whose_files_are_there")
        t.setUp()
        self.addCleanup(t.doCleanups)
        seen = []

        def revive(p, ctx, tried):
            seen.append(dict(tried))
            tried["main"] = [1.0]
            return ["service main: started again"]
        with mock.patch.object(svcrevive, "revive", revive):
            self.assertIn("service main: started again", B.pctl.watchdog(t.ctx)["actions"])
            B.pctl.watchdog(t.ctx)
        self.assertEqual(seen, [{}, {"main": [1.0]}])


if __name__ == "__main__":
    unittest.main()
