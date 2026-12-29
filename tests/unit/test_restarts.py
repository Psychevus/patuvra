"""`pctl restart APP ENV`, and the watchdog doing the same for the apps of a data service that has another address or certificate
(pctl/restarts.py). On an installed server: poc/install-test-guest.sh."""
import os
import subprocess
import time
import unittest
from unittest import mock

import lifecycle
from lifecycle import APP, ENV, V1, V2

import jobs
import restarts
import services
import stale
import svcrevive
import transitions
from pctl import Fenced, PctlError

KEY = f"{APP}/{ENV}"


def done(rc: int, err: str = "") -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess([], rc, "", err)


class ByHand(lifecycle.Sim):
    def ids(self) -> list[str]:
        return sorted(self.w.containers)

    def names(self) -> list[str]:
        return sorted(c["Name"].split("-", 3)[3] for c in self.w.containers.values())

    def again(self) -> dict:
        self.forget()
        return restarts.restart(self.pctl, self.ctx, APP, ENV)

    def test_the_release_that_serves_runs_in_new_containers(self):
        self.deploy(V1)
        was, wrote = self.ids(), self.edir / "active.json"
        before = wrote.read_text()
        out = self.again()
        self.assertEqual((out["release"], out["copies"]), (V1, 1))
        self.assertEqual((self.names(), set(was) & set(self.ids())), (["web-1"], set()))
        self.assertSettled(V1)
        self.assertEqual(wrote.read_text(), before, "it is no deploy")
        self.assertEqual([kv["by"] for kv in self.said("app.restarted")], ["cli"])

    def test_an_image_that_is_gone_is_fetched_first(self):
        """`docker system prune -a` takes it; the containers that ran went on, and none could be made in their place."""
        self.deploy(V1)
        was, here = self.ids(), []
        self.faults += [(lambda cmd: cmd[:3] == ["docker", "image", "inspect"] and not here, lambda cmd: done(1)),
                        (lambda cmd: cmd[:2] == ["docker", "pull"], lambda cmd: here.append(cmd[-1]) or done(0)),
                        (lambda cmd: cmd[:2] == ["docker", "compose"] and "up" in cmd and not here, lambda cmd: done(1, "No such image"))]
        self.again()
        self.assertEqual((len(here), set(was) & set(self.ids())), (1, set()))
        self.assertSettled(V1)

    def dialed(self) -> set[str]:
        live = self.ctx.state / "caddy" / "live" / self.pctl.live_name(KEY)
        return {u.split(":")[0] for i in (1, 2, 3) for u in [(live.parent / f"{live.name}.up{i}").read_text()]}

    def test_an_app_with_copies_answers_all_the_time(self):
        self.release(V1, replicas=3, drain_seconds=4)
        self.w.specs[f"{APP}-{ENV}-{V1[:12]}"]["compose"]["services"]["worker"] = {"image": "x"}
        self.deploy(V1)
        was, stopped = self.ids(), []

        def stops(cmd):
            its = next(c for c in self.w.containers.values() if c["Name"].lstrip("/") == cmd[2])
            stopped.append((its["NetworkSettings"]["Networks"][self.pctl.net_name(APP, ENV)]["IPAddress"] in self.dialed(), len(self.dialed()), self.sleeps[-1:]))
        self.faults.append((lambda cmd: cmd[:2] == ["docker", "stop"], stops))
        self.again()
        self.assertEqual(stopped, [(False, 2, [4.0])] * 3, "nobody is sent to it any more, and what it had was given its time")
        self.assertEqual((len(self.ids()), set(was) & set(self.ids())), (4, set()), "each of them is a new one")
        self.assertEqual(len(self.dialed()), 3)
        self.assertFalse((self.ctx.run / transitions.LEAVING).exists())
        up = [c for c in self.commands if c[:2] == ["docker", "compose"] and "up" in c]
        self.assertEqual([[w for w in c if w in ("--force-recreate", "--no-recreate", "--no-deps", "worker")] for c in up],
                         [["--force-recreate", "--no-deps", "worker"]] + [["--no-recreate"]] * 3)
        self.assertEqual([("stop" if c[1] == "stop" else "up") for c in self.commands if c[:2] == ["docker", "stop"] or c in up],
                         ["up"] + ["stop", "up"] * 3)
        self.assertServes(V1)

    def test_a_copy_that_does_not_come_up_leaves_the_others_as_they_are(self):
        self.release(V1, replicas=2)
        self.deploy(V1)
        was = set(self.ids())
        self.w.quality[V1] = "unhealthy"
        with self.assertRaisesRegex(PctlError, r"did not come up \(one copy; the others go on as they were\): unhealthy"):
            self.again()
        self.assertEqual(len(was & set(self.ids())), 1)
        failed, = self.said("app.restart_failed")
        self.assertEqual((failed["release"], failed["error"]), (V1, "unhealthy"))
        self.assertEqual(self.said("app.restarted"), [])

    def test_one_that_does_not_answer_is_the_first(self):
        """The other way round nobody would be left while the one that answers is started again."""
        self.release(V1, replicas=2)
        self.deploy(V1)
        hangs = next(c for c in self.w.containers.values() if c["Name"].endswith("-web-2"))
        hangs["State"]["Health"] = {"Status": "unhealthy"}
        self.again()
        self.assertEqual([c[2][-5:] for c in self.commands if c[:2] == ["docker", "stop"]], ["web-2", "web-1"])

    def test_what_it_does_not_start(self):
        with self.assertRaisesRegex(PctlError, "nothing serves there"):
            self.again()
        self.deploy(V1)
        was = self.ids()
        kept = self.pctl.load_release
        with mock.patch.object(self.pctl, "load_release", lambda *a: {**kept(*a), "violations": ["web: privileged is refused"]}), \
                self.assertRaisesRegex(PctlError, "rules do not allow its release any more, so it goes on as it is: web: privileged is refused"):
            self.again()
        with mock.patch.object(self.pctl, "fenced_now", lambda ctx, renew=None: {"why": "another server leads"}), self.assertRaisesRegex(Fenced, "another server leads"):
            self.again()
        import standbyrole
        with mock.patch.object(standbyrole, "not_here", lambda p, ctx, what: "this server waits"), self.assertRaisesRegex(PctlError, "this server waits"):
            self.again()
        self.assertEqual(self.ids(), was)


class OfAService(lifecycle.Sim):
    """An address or a certificate is read when an app starts. Until 0.27 the apps of a service that got another one failed until
    somebody made a commit for each of them."""

    def setUp(self):
        super().setUp()
        self.there, self.t = {"main": True}, 1_700_000_000.0
        for r in (V1, V2):
            self.release(r, meta={"bindings": {"DATABASE_URL": {"service": "main", "database": "shop"}}})
        for obj, name, new in ((svcrevive, "ready", lambda p, ctx, name: self.there.get(name)), (services, "ensure_binding", lambda *a: None),
                               (self.pctl, "now", lambda: self.t)):
            m = mock.patch.object(obj, name, new)
            m.start()
            self.addCleanup(m.stop)
        self.deploy(V1)
        self.made(-3600)

    def made(self, seconds: float) -> None:
        """All containers were made so many seconds from now."""
        for c in self.w.containers.values():
            c["Created"] = time.strftime("%Y-%m-%dT%H:%M:%S.123456789Z", time.gmtime(self.t + seconds))

    def ask(self, service: str = "main", why: str = "the address") -> None:
        stale.ask(self.pctl, self.ctx, service, why)

    def passes(self, n: int = 1) -> tuple[list[str], int]:
        """(what the watchdog did, how many times the app was started again)"""
        self.forget()
        return self.watch(n), len(self.said("app.restarted"))

    def test_it_is_started_again_once(self):
        was = set(self.w.containers)
        self.assertEqual(self.passes(), ([], 0))
        self.ask()
        did, n = self.passes()
        self.assertEqual((n, len(did)), (1, 1))
        self.assertRegex(did[0], f"^{KEY}: started again, the address of main is another now ")
        self.assertEqual(self.said("app.restarted")[0]["by"], "watchdog")
        self.assertFalse(was & set(self.w.containers))
        self.made(0)
        self.assertEqual(self.passes(3), ([], 0))
        self.assertEqual(stale.asked(self.ctx), {}, "the note goes when no app is left")
        self.assertSettled(V1)

    def test_one_whose_parts_find_another_app_is_started_again_once(self):
        """What svcfence.mixed_up says of containers of a release before 0.27 (R14-257), in the network of a service without any note."""
        import svcfence
        mixed = {KEY: ("main", ["web", "worker"])}
        with mock.patch.object(svcfence, "mixed_up", lambda containers: mixed if len(containers) == len(self.w.containers) else {}):
            self.assertEqual(self.passes(), ([], 0), "one part and no job: it asks for nobody")
            self.release(V2, meta={"bindings": {"DATABASE_URL": {"service": "main", "database": "shop"}},
                                   "jobs": [{"name": "nightly", "service": "web", "schedule": "0 3 * * *", "command": ["true"], "timeout": 60}]})
            self.deploy(V2)
            did, n = self.passes()
            self.assertEqual((n, len(did)), (1, 1))
            self.assertRegex(did[0], f"^{KEY}: started again, its parts asked for web, worker in the network of main first, where another app has that as well ")
            self.assertEqual(self.passes(3), ([], 0), "once for this release, whatever is said of it")
            self.made(-3600)
            self.ask()
            did, n = self.passes()
            self.assertEqual(n, 1, "for another reason all the same")
            self.assertNotIn("its parts asked", did[0])
            self.made(0)
            self.assertEqual(self.passes(3), ([], 0))
        self.assertEqual(self.passes(2), ([], 0))
        self.assertNotIn(KEY, self.pctl.read_json(self.ctx.state / "watchdog.json", {}).get("_again") or {})

    def test_its_database_is_made_ready_before_anything_stops(self):
        """As a deploy does: the password that the app is about to read is the one the engine has."""
        def ensure(p, ctx, b):
            self.commands.append(["binding", b["service"]])
        self.forget()
        with mock.patch.object(services, "ensure_binding", ensure):
            restarts.restart(self.pctl, self.ctx, APP, ENV)
        self.assertEqual([c for c in self.commands if c[0] == "binding" or "up" in c][0], ["binding", "main"])
        with mock.patch.object(services, "ensure_binding", side_effect=services.ServiceError("main does not run")), \
                self.assertRaisesRegex(PctlError, "main is not ready for it, so it goes on as it is: main does not run"):
            was = set(self.w.containers)
            restarts.restart(self.pctl, self.ctx, APP, ENV)
        self.assertEqual(set(self.w.containers), was)

    def test_one_that_was_started_since_is_left_alone(self):
        self.ask()
        self.made(+5)
        self.assertEqual(self.passes(), ([], 0))
        self.assertEqual(stale.asked(self.ctx), {})

    def test_an_app_of_another_service_is_left_alone(self):
        self.there["other"] = True
        self.ask("other")
        self.assertEqual(self.passes(), ([], 0))
        self.assertEqual(stale.asked(self.ctx), {})

    def test_not_before_the_service_is_there(self):
        self.there["main"] = False
        self.ask()
        self.assertEqual(self.passes(2), ([], 0))
        self.assertEqual(set(stale.asked(self.ctx)), {"main"})
        self.there["main"] = True
        self.assertEqual(self.passes()[1], 1)

    def test_a_service_that_was_deleted_is_waited_for_by_nobody(self):
        self.there = {}
        self.ask()
        self.assertEqual(self.passes(), ([], 0))
        self.assertEqual(stale.asked(self.ctx), {})

    def test_one_that_does_not_come_up_is_tried_every_ten_minutes_and_the_doctor_says_it(self):
        self.ask(why="the certificate")
        self.w.quality[V1] = "unhealthy"
        with mock.patch.object(self.pctl, "auto_rollback", create=True):
            did, _ = self.passes()
        self.assertIn(f"{KEY}: the certificate of main is another now, and it could not be started again: ", did[0])
        self.assertEqual(len(self.said("app.restart_failed")), 1)
        found, = restarts.findings(self.pctl, self.ctx)
        self.assertEqual((found["severity"], found["subject"], found["title"]), ("high", KEY, f"{KEY} runs with what is no longer true: the certificate of main is another now"))
        self.w.quality[V1] = "good"
        for c in self.w.containers.values():
            c["State"] = self.w.running_state(V1)
        self.made(-3600)
        self.t += 300
        self.assertEqual(self.passes()[1], 0)
        self.t += 301
        self.assertEqual(self.passes()[1], 1)
        self.assertEqual(restarts.findings(self.pctl, self.ctx), [])

    def test_a_clock_that_was_ahead_does_not_start_it_over_and_over(self):
        self.t += 86400
        self.ask()                                                    # by a clock that is a day ahead, and set right since
        self.t -= 86400
        self.assertEqual(self.passes(), (mock.ANY, 1))
        self.made(0)
        self.assertEqual(self.passes(5), ([], 0))
        self.assertEqual(stale.asked(self.ctx), {})

    def test_containers_of_a_clock_that_was_ahead_count_as_old(self):
        self.made(+86400)
        self.ask()
        self.assertEqual(self.passes()[1], 1)
        self.made(0)
        self.assertEqual(self.passes(3)[1], 0)

    def test_a_missing_container_is_brought_back_first_and_the_others_after_it(self):
        self.w.specs[f"{APP}-{ENV}-{V2[:12]}"]["compose"]["services"]["worker"] = {"image": "x"}
        self.deploy(V2)
        self.made(-3600)
        self.ask()
        self.w.containers = {k: c for k, c in self.w.containers.items() if "-worker-" not in c["Name"]}
        did, n = self.passes()
        self.assertEqual(n, 0)
        self.assertIn("revived 1 missing container(s)", did[0])
        self.assertEqual(set(stale.asked(self.ctx)), {"main"}, "its other container still has the address from before")
        self.assertEqual(self.passes()[1], 1)

    def test_a_note_that_cannot_be_read_counts_from_when_it_was_written(self):
        self.ask()
        f = jobs.mirror_dir(self.ctx) / "restart-apps-of-main.json"
        for text in ("", "{", "[]", '{"at": "yesterday"}'):
            f.write_text(text)
            os.utime(f, (self.t, self.t))
            self.assertEqual(stale.asked(self.ctx)["main"], {"at": self.t, "why": "the address or the certificate"}, text)
        self.assertEqual(self.passes()[1], 1)

    def test_no_other_one_is_begun_when_the_pass_has_taken_long(self):
        self.ask()
        with mock.patch.object(restarts, "PASS_S", -1):
            self.assertEqual(self.passes(), ([], 0))
        self.assertEqual(set(stale.asked(self.ctx)), {"main"})
        self.assertEqual(self.passes()[1], 1)


if __name__ == "__main__":
    unittest.main()
