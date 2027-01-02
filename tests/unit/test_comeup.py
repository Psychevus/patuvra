"""An app is waited for while one of its programs ends and is started again (pctl/comeup.py, R14-271), with a Docker and a Compose that live by the
clock of the test. With the real ones: tests/realistic/comeup_e2e.py."""
import datetime as dt
import json
import subprocess
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))

import comeup  # noqa: E402
import composeimport  # noqa: E402
import diagnose  # noqa: E402
import pctl  # noqa: E402


NOON = 1798200000.0


def iso(t):
    return dt.datetime.fromtimestamp(NOON + t, dt.timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "123Z")            # Docker writes nanoseconds


class Box:
    """One container. `ends(t)`: how long it runs when it is started at t, None: for ever. `listens(up_for)`, `healthy(up_for)` (None: it has no
    health check). Docker starts it again as the real one does: after 0.1 s, then twice as long each time, from anew once it ran for 10 s.
    `says(t)`: what its health check answers at that time, asked every `every` seconds: three times no is "unhealthy"."""

    def __init__(self, service, image="app", ends=lambda t: None, listens=lambda up: True, healthy=None, code=lambda t: 1, once=False, needs="", count=0,
                 says=None, every=5, ports=True, volume=False, uses=lambda up: 0.0, cpus=0.0, **labels):
        self.service, self.image, self.ends, self.listens, self.healthy, self.once = service, image, ends, listens, healthy, once
        self.codes = code if callable(code) else lambda t: code
        self.needs, self.count, self.labels, self.says, self.every, self.ports, self.volume = needs, count, labels, says, every, ports, volume
        self.uses, self.cpus = uses, cpus                                   # (up_for): seconds of a processor that it has used by then; how many it may have
        self.id, self.name = f"id-{service}", f"shop-{service}-1"
        self.state, self.t, self.delay, self.starts, self.sick, self.log = "created", 0.0, 0.1, 0, False, []
        self.checked, self.code = [], 0

    def start(self, t):
        self.state, self.t, self.starts, self.checked = "running", t, self.starts + 1, []
        self.end, self.code = None if (n := self.ends(t)) is None else t + n, self.codes(t)

    def at(self, now):
        """What has happened to it until now."""
        while True:
            if self.state == "running" and self.end is not None and self.end <= now:
                if self.once:
                    self.state = "exited"
                    continue
                self.delay = 0.1 if self.end - self.t >= 10 else self.delay
                self.state, self.again, self.count, self.delay = "restarting", self.end + self.delay, self.count + 1, min(60, self.delay * 2)
            elif self.state == "restarting" and self.again <= now:
                self.start(self.again)
            else:
                return self

    def health(self, now):
        if self.says is not None:
            while self.state == "running" and self.t + self.every * (len(self.checked) + 1) <= now:
                at = self.t + self.every * (len(self.checked) + 1)
                self.checked.append(bool(self.says(at)))
                self.log.append({"Start": iso(at), "ExitCode": 0 if self.checked[-1] else 1})
            status = "starting"
            for n, ok in enumerate(self.checked):
                status = "healthy" if ok else "unhealthy" if n >= 2 and not any(self.checked[n - 2:n]) else status
            return status if self.state == "running" else "unhealthy"
        if self.healthy is None:
            return None
        return "unhealthy" if self.state != "running" or self.sick else "healthy" if self.healthy(now - self.t) else "starting"

    def inspect(self, now):
        self.at(now)
        st = {"Status": self.state, "Running": self.state in ("running", "restarting"), "Restarting": self.state == "restarting", "Pid": id(self),
              "ExitCode": self.code if self.state != "running" and self.starts else 0,
              "StartedAt": iso(self.t) if self.starts else "0001-01-01T00:00:00Z"}
        if (h := self.health(now)) and self.starts:
            st["Health"] = {"Status": h, "Log": self.log[-5:]}
        return {"Id": self.id, "Name": "/" + self.name, "Image": self.image, "RestartCount": self.count, "State": st, "HostConfig": {"NanoCpus": int(self.cpus * 1e9)},
                "Mounts": [{"Type": "volume", "RW": True}] if self.volume else [], "Config": {**({"ExposedPorts": {"3306/tcp": {}}} if self.ports else {}), "Labels": {
            "com.docker.compose.project": "shop", "com.docker.compose.service": self.service, "com.docker.compose.oneoff": "False",
            "com.docker.compose.depends_on": self.needs, **({"paas.once": "true"} if self.once else {}), **self.labels}}}


class ComeUp(unittest.TestCase):
    def setUp(self):
        self.now, self.asked, self.restarted, self.said, self.logs, self.error = 0.0, [], [], [], [], ""
        clock = types.SimpleNamespace(monotonic=lambda: 70000 + self.now, time=lambda: NOON + self.now, sleep=self.sleep)
        self.used = comeup.cpu_seconds
        for x in (mock.patch.object(comeup, "time", clock), mock.patch.object(comeup.reach, "listens", self.listens), mock.patch.object(comeup, "cpu_seconds", self.uses)):
            x.start()
            self.addCleanup(x.stop)
        self.p = types.SimpleNamespace(run=self.run_, containers=self.containers, compose_cmd=lambda project, xdir, *a: ["compose", *a], PctlError=pctl.PctlError)

    def sleep(self, s):
        self.now += s

    def listens(self, c):
        b = next(b for b in self.boxes if b.id == c["Id"])
        got = b.listens(self.now - b.t) if b.state == "running" else False
        return got if isinstance(got, set) else {"*:3306"} if got else set()

    def uses(self, c):
        b = next(b for b in self.boxes if b.id == c["Id"])
        return b.uses(self.now - b.t) if b.state == "running" else 0.0

    def containers(self, labels, jobs=False):
        self.assertEqual((labels, jobs), (["com.docker.compose.project=shop"], True))
        return [b.inspect(self.now) for b in self.boxes if b.state != "gone"]

    def run_(self, cmd, check=True, timeout=None):
        if cmd[:2] == ["docker", "restart"]:
            b = next(b for b in self.boxes if b.name == cmd[2])
            self.restarted.append((b.service, round(self.now, 1)))
            b.count, b.delay = 0, 0.1
            b.start(self.now)
            return subprocess.CompletedProcess(cmd, 0, "", "")
        self.assertEqual(cmd[:6], ["compose", "up", "-d", "--wait", "--wait-timeout", cmd[5]])
        self.assertEqual((cmd[6:8], check, timeout), (["--pull", "never"], False, int(cmd[5]) + 120))
        self.asked.append((round(self.now, 1), int(cmd[5]), cmd[8:]))
        why = self.error or self.compose(self.now + int(cmd[5]))
        return subprocess.CompletedProcess(cmd, 1 if why else 0, "", why)

    def compose(self, end):
        """What `docker compose up --wait` does: starts one after the other as they wait for each other, and gives up at the first "unhealthy"."""
        by = {b.service: b for b in self.boxes}
        waiting = [b for b in self.boxes if b.state == "created" or b.once and b.state == "exited"]
        while self.now < end:
            for b in self.boxes:
                b.at(self.now)
            for b in list(waiting):
                ready = True
                for service, how in (x.split(":")[:2] for x in b.needs.split(",") if x):
                    d = by[service]
                    if how == "service_healthy" and d.starts and d.health(self.now) == "unhealthy":
                        return f"dependency failed to start: container {d.name} is unhealthy"
                    if d.once and d.state == "exited" and d not in waiting and d.code:
                        return f"service \"{service}\" didn't complete successfully: exit {d.code}"
                    ready &= d not in waiting and (d.health(self.now) == "healthy" if how == "service_healthy" else d.state == "exited" if d.once else True)
                if ready:
                    b.start(self.now)
                    waiting.remove(b)
            if bad := next((b for b in self.boxes if b.starts and b.health(self.now) == "unhealthy"), None):
                return f"container {bad.name} is unhealthy"
            if not waiting and all(b.state == "exited" if b.once else b.state == "running" and b.health(self.now) in (None, "healthy") for b in self.boxes):
                return ""
            self.now += 0.1
        return f"application not healthy after {end}s"

    def up(self, *boxes, wait=90, how=(), **kw):
        self.boxes = boxes
        r = comeup.up(self.p, "shop", Path("/run/x"), wait, *how, say=self.said.append, **kw)
        return r.returncode, r.stderr

    @staticmethod
    def until(ready, runs=1.0):
        """Ends after `runs` seconds as long as it was started before `ready`."""
        return lambda t: runs if t < ready else None

    def test_all_well_is_asked_once(self):
        self.assertEqual(self.up(Box("web", healthy=lambda up: up > 2), Box("db", "mysql"), how=("--remove-orphans",)), (0, ""))
        self.assertEqual((self.asked, self.said), ([(0.0, 90, ["--remove-orphans"])], []))

    def test_one_that_ends_until_its_database_is_there(self):
        for ready in (2, 9, 25, 80):
            with self.subTest(ready=ready):
                self.now, self.asked, self.said, self.restarted = 0.0, [], [], []
                web = Box("web", ends=self.until(ready), healthy=lambda up: up > 2)
                self.assertEqual(self.up(web, Box("db", "mysql", listens=lambda up, r=ready: up >= r)), (0, ""))
                self.assertEqual(len(self.asked), 1)
                self.assertLess(self.now, ready + 12)
                self.assertEqual(self.said[0], "web ended once: waiting until everything is there")
                self.assertRegex(self.said[1], r"\Aweb ended \d+ times before everything was there, and came up then\Z")

    def test_its_next_start_is_not_a_minute_away(self):
        """Docker waits twice as long before each start. After a database that took 40 seconds it would have been the window's end."""
        web = Box("web", ends=self.until(40), healthy=lambda up: up > 1)
        self.assertEqual(self.up(web, Box("db", "mysql", listens=lambda up: up >= 40), wait=60), (0, ""))
        self.assertEqual([s for s, _ in self.restarted], ["web"])
        self.assertLess(self.now, 45)

    def test_one_without_a_health_check_has_to_stay_up(self):
        """It runs for a second again and again: that it runs at the moment of a look says nothing."""
        web = Box("web", ends=self.until(3), healthy=lambda up: up > 1)
        self.assertEqual(self.up(web, Box("worker", "tool", ends=self.until(9), ports=False), Box("db", "mysql", listens=lambda up: up >= 9)), (0, ""))
        self.assertTrue(12 <= self.now < 20, self.now)

    def test_a_program_that_only_ends(self):
        rc, why = self.up(Box("web", ends=lambda t: 1.0, healthy=lambda up: True and up > 5, code=3))
        self.assertEqual((rc, why), (1, "container shop-web-1 exited (3) 6 times, and nothing else of the app was missing"))
        self.assertLess(self.now, 15)
        self.assertEqual(diagnose.classify_failure(why, "shop", "production", stage="health")["class"], "crash")
        self.assertEqual(self.restarted, [])

    def test_one_that_takes_long_to_end_does_not_get_six_tries(self):
        rc, why = self.up(Box("web", ends=lambda t: 12.0, healthy=lambda up: False), Box("cache", "redis"))
        self.assertEqual((rc, why), (1, "container shop-web-1 exited (1) 2 times, and nothing else of the app was missing"))
        self.assertLess(self.now, 27)

    def test_how_it_ended_is_said_when_it_was_seen(self):
        """Docker forgets the code when it starts the container again."""
        web = Box("web", ends=lambda t: 1.0, code=3)
        self.boxes = [web]
        look = comeup._Look(self.p, "shop", None)
        web.start(0)
        for now, said in ((1.12, "container shop-web-1 exited once"), (2.15, "container shop-web-1 exited (3) 2 times"), (2.5, "container shop-web-1 exited (3) 2 times")):
            self.now = now
            c = web.inspect(now)
            self.assertEqual(look.exited(c, look.ends(c)), said)
            self.assertEqual(diagnose.classify_failure(said, "shop", "production", stage="health")["class"], "crash")

    def test_two_of_one_image_have_the_same_fault(self):
        """A web and a worker whose release is broken do not wait for each other until the window ends."""
        for worker in ({"image": "app", "listens": lambda up: False}, {"image": "app", "ends": lambda t: 1.0, "listens": lambda up: False},
                       {"image": "other", "ends": lambda t: 1.2, "listens": lambda up: False}):
            with self.subTest(worker=worker["image"], ends="ends" in worker):
                self.now = 0.0
                rc, why = self.up(Box("web", ends=lambda t: 1.0, healthy=lambda up: False), Box("worker", **worker), Box("db", "mysql"))
                self.assertEqual(rc, 1)
                self.assertRegex(why, r"\Acontainer shop-(web|worker)-1 exited \(1\) [67] times, and nothing else of the app was missing( in the end)?\Z")
                self.assertLess(self.now, 15)

    def test_one_that_listens_nowhere_may_be_a_database_that_sets_itself_up(self):
        """For two minutes: after that it is one that never listens."""
        for listens in (lambda up: False, lambda up: {"127.0.0.1:27017"}, lambda up: {"[::1]:5432"}):
            with self.subTest(listens=listens(1)):
                self.now = 0.0
                rc, why = self.up(Box("web", ends=lambda t: 1.0, healthy=lambda up: False), Box("db", "mongo", listens=listens), wait=240)
                self.assertEqual(rc, 1)
                self.assertRegex(why, r"\Acontainer shop-web-1 exited \(1\) \d+ times, and nothing else of the app was missing in the end\Z")
                self.assertTrue(120 < self.now < 140, self.now)

    def test_a_health_check_of_the_database_says_when_it_is_there(self):
        """Whether it listens is not asked then: some do before they are ready."""
        web = Box("web", ends=self.until(20), healthy=lambda up: up > 1)
        self.assertEqual(self.up(web, Box("db", "mysql", healthy=lambda up: up > 20)), (0, ""))

    def test_a_check_that_fails_while_the_program_runs_is_the_end(self):
        web, db = Box("web", ends=self.until(30), healthy=lambda up: True), Box("db", "mysql", healthy=lambda up: False)
        real = self.sleep

        def later(s):
            real(s)
            db.sick = self.now > 5
        with mock.patch.object(comeup.time, "sleep", later):
            rc, why = self.up(web, db)
        self.assertEqual((rc, why), (1, "container shop-db-1 is unhealthy"))
        self.assertLess(self.now, 8)
        self.assertEqual(diagnose.classify_failure(why, "shop", "production", stage="health")["class"], "health_timeout")

    def test_what_waited_for_the_one_that_ended_is_started_then(self):
        """Compose gives up before it starts them. It is asked again once their turn has come, and makes nothing anew a second time."""
        api = Box("api", "api", ends=self.until(8), healthy=lambda up: up > 1)
        web = Box("web", needs="api:service_healthy:false,once:service_completed_successfully:false", healthy=lambda up: up > 1)
        once = Box("once", "tool", ends=lambda t: 0.5, once=True, code=0)
        db = Box("db", "mysql", listens=lambda up: up > 8)
        self.assertEqual(self.up(db, once, api, web, how=("--force-recreate", "--remove-orphans")), (0, ""))
        self.assertEqual([a[2] for a in self.asked], [["--force-recreate", "--remove-orphans"], ["--remove-orphans"]])
        self.assertEqual((web.starts, web.state), (1, "running"))
        self.assertEqual(self.asked[1][1], 90 - int(self.asked[1][0]))

    def test_a_part_that_ends_with_an_error_is_named(self):
        once = Box("migrate", "tool", ends=lambda t: 3.0, once=True, code=7)
        rc, why = self.up(Box("api", "api", ends=self.until(30), healthy=lambda up: True), once,
                          Box("web", needs="migrate:service_completed_successfully:false", healthy=lambda up: True))
        self.assertEqual((rc, why), (1, "service \"migrate\" didn't complete successfully: exit 7"))
        self.assertEqual(diagnose.classify_failure(why, "shop", "production", stage="health")["class"], "part_failed")

    def test_one_that_does_one_thing_is_run_again_when_it_came_too_early(self):
        """`depends_on: [db]` alone: Compose starts a `migrate` as soon as the database's container runs, and that one has first to set itself up. It may
        well be of the same image, for the client that is in there."""
        for image in ("tool", "mysql"):
            with self.subTest(image=image):
                self.now, self.asked, self.said = 0.0, [], []
                once = Box("migrate", image, ends=lambda t: 0.5, once=True, code=lambda t: 1 if t < 20 else 0, needs="db:service_started:false")
                web = Box("web", needs="migrate:service_completed_successfully:false", healthy=lambda up: up > 1)
                self.assertEqual(self.up(Box("db", "mysql", listens=lambda up: up > 20), once, web), (0, ""))
                self.assertEqual((once.starts, web.starts, len(self.asked)), (2, 1, 2))
                self.assertEqual(self.said, ["migrate failed: waiting until everything is there"])
                self.assertLess(self.now, 27)

    def test_and_not_for_ever(self):
        """Its own fault: it is told once the database is there, and at once when that was there before."""
        for ready, starts, at_most in ((20, 3, 26), (0, 1, 1)):
            with self.subTest(ready=ready):
                self.now, self.asked = 0.0, []
                once = Box("migrate", "tool", ends=lambda t: 0.5, once=True, code=3, needs="db:service_started:false")
                web = Box("web", needs="migrate:service_completed_successfully:false", healthy=lambda up: up > 1)
                rc, why = self.up(Box("db", "mysql", listens=lambda up, r=ready: up >= r), once, web)
                self.assertEqual((rc, why, once.starts, web.starts), (1, "service \"migrate\" didn't complete successfully: exit 3", starts, 0))
                self.assertLessEqual(self.now, at_most)

    def test_a_health_check_that_says_no_while_the_database_sets_itself_up(self):
        """It keeps running, and is asked again by Docker. "unhealthy" is a word for a later time."""
        for ready in (18, 41):
            with self.subTest(ready=ready):
                self.now, self.asked, self.said = 0.0, [], []
                web = Box("web", says=lambda t, r=ready: t > r + 1)
                self.assertEqual(self.up(web, Box("db", "mysql", listens=lambda up, r=ready: up >= r)), (0, ""))
                self.assertEqual((web.starts, len(self.asked)), (1, 1))
                self.assertEqual(self.said[0], "web did not answer its health check: waiting until everything is there")
                self.assertLess(self.now, ready + 8)

    def test_one_that_never_answers_is_told_once_it_was_asked_again(self):
        """Not at the first no after the database is there: it has a moment to notice."""
        for db, when in ((Box("db", "mysql", listens=lambda up: up >= 30), (40, 48)), (Box("db", "mysql"), (14, 16))):
            with self.subTest(when=when):
                self.now = 0.0
                self.assertEqual(self.up(Box("web", says=lambda t: False), db), (1, "container shop-web-1 is unhealthy"))
                self.assertTrue(when[0] <= self.now <= when[1], self.now)

    def test_a_chain_of_them(self):
        """The web needs the api, the api needs the database: each has its time once the one before it is there."""
        db = Box("db", "mysql", listens=lambda up: up >= 25)
        api = Box("api", "api", says=lambda t: t > 26, every=20)
        web = Box("web", says=lambda t: api.health(t) == "healthy", every=7)
        self.assertEqual(self.up(web, api, db), (0, ""))
        self.assertLess(self.now, 50)
        self.now = 0.0
        api = Box("api", "api", says=lambda t: t > 46, every=10)
        self.assertEqual(self.up(Box("web", says=lambda t: api.health(t) == "healthy", every=4.7), api, Box("db", "mysql", listens=lambda up: up >= 35)), (0, ""),
                         "the web says no at 47, and the api, sick since 30, is asked again at 50: that no does not count yet")
        for order in ((0, 1, 2), (2, 1, 0), (1, 0, 2)):
            with self.subTest("nobody else knows that the database is on its way", order=order):
                self.now = 0.0
                db = Box("db", "own", ports=False, listens=lambda up: up >= 25)
                api = Box("api", "api", says=lambda t: t > 26, every=20, needs="db:service_started:false")
                web = Box("web", says=lambda t, a=api: a.health(t) == "healthy", every=7, needs="api:service_started:false")
                self.assertEqual(self.up(*[(web, api, db)[i] for i in order]), (0, ""))

    def test_one_that_is_at_work_is_not_judged_by_its_health_check(self):
        """R14-290: Metabase makes its tables for minutes. Docker called it unhealthy, and stopped in the middle it found its own lock at every later start."""
        def busy(until, much=0.8, first=0.0):
            return lambda up: first + much * min(up, until)
        for web, db in ((busy(200), lambda up: 0.01 * up), (lambda up: 0.01 * up, busy(200)),              # the database makes them
                        (busy(200, 0.1), busy(200, 0.1))):
            self.now, self.asked, self.said = 0.0, [], []
            self.assertEqual(self.up(Box("web", says=lambda t: t > 203, every=15, uses=web), Box("db", "mysql", uses=db), wait=420), (0, ""))
            self.assertEqual((self.said[0], len(self.asked)), ("web did not answer its health check: waiting until everything is there", 1))
            self.assertEqual(self.said[1], "web did not answer its health check before everything was there, and came up then")
            self.assertTrue(203 < self.now < 212, self.now)
        for used, told in ((lambda up: min(up, 2.0), (45, 46)), (lambda up: min(up, 3.0), (55, 57)),       # its own start took that; the second has to be looked at
                           (busy(47), (58, 77)), (busy(100), (119, 137))):                                 # and one is asked again once it is done
            self.now = 0.0
            self.assertEqual(self.up(Box("web", says=lambda t: False, every=15, uses=used), Box("db", "mysql"), wait=420), (1, "container shop-web-1 is unhealthy"))
            self.assertTrue(told[0] <= self.now <= told[1], (told, self.now))
        for wait in (60, 300):
            self.now = 0.0
            rc, why = self.up(Box("web", says=lambda t: False, every=15, uses=busy(900)), Box("db", "mysql"), wait=wait)
            self.assertEqual((rc, why), (1, "container shop-web-1 was still at work when the time was over, and its health check did not succeed yet"))
            self.assertTrue(wait <= self.now <= wait + 1, self.now)
        rec = {"stage": "health", "error": why, "logs": "web-1  | ERROR middleware.log HEAD /api/health 503", "release": "a" * 64}
        for said, cause in (("web: exit 7, curl: (7) Connection refused", "still_starting"), ("web: exit 22, curl: (22) The requested URL returned error: 503", "still_starting"),
                            ("web: exit 22, curl: (22) The requested URL returned error: 404", "health_answer")):              # that one no time will change
            got = diagnose.of_record({**rec, "health": said}, "shop", "production")
            self.assertEqual((got["class"], got["confidence"]), (cause, "high"))
        got = diagnose.of_record(rec, "shop", "production")
        self.assertIn("wait_timeout in apps/shop/paas.toml", got["actions"][0])

    def test_one_that_may_have_little_of_a_processor(self):
        """A tenth of one, all of it used, is work; the same of a whole one is what an idle app takes for its health checks and its timers."""
        for cpus, told in ((0.1, ""), (1.0, "container shop-web-1 is unhealthy"), (0.0, "container shop-web-1 is unhealthy")):
            self.now = 0.0
            web = Box("web", says=lambda t: t > 100, every=15, cpus=cpus, uses=lambda up: 0.095 * min(up, 100))
            self.assertEqual(self.up(web, wait=240), (1 if told else 0, told))
            self.assertTrue(100 < self.now < 110 if not told else self.now < 60, self.now)

    def test_what_does_not_run_is_not_at_work(self):
        self.boxes = []
        self.assertIs(comeup._Look(self.p, "shop", None).at_work([]), False)

    def test_and_what_waits_for_it_is_started_then(self):
        api = Box("api", "api", says=lambda t: t > 90, every=10, uses=lambda up: 0.5 * min(up, 88))
        web = Box("web", needs="api:service_healthy:false", healthy=lambda up: up > 1)
        self.assertEqual(self.up(api, web, wait=240), (0, ""))
        self.assertEqual((len(self.asked), web.starts), (2, 1))

    def test_what_the_kernel_says_that_it_used(self):
        import tempfile
        with tempfile.TemporaryDirectory() as t, mock.patch.object(comeup, "CGROUPS", Path(t)):
            self.assertEqual(self.used({"Id": "abc"}), 0.0)
            for at in ("unified/docker/abc", "docker/abc", "system.slice/docker-abc.scope"):                # the last one is what a server of today has
                (Path(t) / at).mkdir(parents=True)
                (Path(t) / at / "cpu.stat").write_text(f"usage_usec {len(at)}500000\nuser_usec 7\nsystem_usec 1\n")
                self.assertEqual(self.used({"Id": "abc"}), len(at) + .5)
            (Path(t) / at / "cpu.stat").write_text("nr_periods 5\n")
            self.assertEqual(self.used({"Id": "abc"}), len("docker/abc") + .5)

    def test_two_that_are_sick_do_not_wait_for_each_other(self):
        rc, why = self.up(Box("web", says=lambda t: False), Box("api", "api", says=lambda t: False), Box("db", "mysql", listens=lambda up: up >= 20), wait=240)
        self.assertEqual((rc, why), (1, "container shop-web-1 is unhealthy; container shop-api-1 is unhealthy"))
        self.assertLess(self.now, 40)
        self.now = 0.0
        self.assertEqual(self.up(Box("web", says=lambda t: False), Box("api", "api", says=lambda t: False))[0], 1)
        self.assertLess(self.now, 17)

    def test_two_that_end_again_and_again_do_not_wait_for_each_other(self):
        """Firefly's own file: the web ended after seven seconds each time, a sidecar at once, which Docker starts less and less often. Between two of its
        starts it counted as on its way, and the whole window went by, four minutes."""
        for runs, most in ((7, 75), (4, 50), (.5, 25)):
            with self.subTest(runs=runs):
                self.now = 0.0
                web = Box("web", ends=lambda t, r=runs: r, healthy=lambda up: False, code=100)
                rc, why = self.up(web, Box("cron", "cron", ends=lambda t: .2, listens=lambda up: False, ports=False, code=99), Box("db", "mysql"), wait=240)
                self.assertEqual(rc, 1)
                self.assertRegex(why, r"\Acontainer shop-(web-1 exited \(100\)|cron-1 exited \(99\)) \d+ times, and nothing else of the app was missing( in the end)?\Z")
                self.assertLess(self.now, most)

    def test_one_that_nobody_needs_is_not_waited_for(self):
        """A sidecar that never listens: its image names no port, and no service names it. The fault of the web is told at once."""
        rc, why = self.up(Box("web", ends=lambda t: 1.0, healthy=lambda up: False), Box("cron", "cron", listens=lambda up: False, ports=False), wait=240)
        self.assertEqual((rc, why), (1, "container shop-web-1 exited (1) 6 times, and nothing else of the app was missing"))
        self.assertLess(self.now, 15)
        self.now = 0.0
        web = Box("web", ends=self.until(20), healthy=lambda up: up > 1, needs="api:service_started:false")
        self.assertEqual(self.up(web, Box("api", "own", listens=lambda up: up > 20, ports=False), wait=240), (0, ""))

    def test_what_an_app_with_an_error_may_be_waiting_for(self):
        """For routing.proven."""
        self.boxes = [Box("web"), Box("db", "mysql", listens=lambda up: up > 30), Box("cron", "cron", listens=lambda up: False, ports=False)]
        for b in self.boxes:
            b.start(0)
        coming, seen = comeup.missing(self.p, "shop", "web"), []
        for self.now in (5, 29, 31, 40):
            seen.append(coming())
        self.assertEqual(seen, [["db"], ["db"], [], []])
        self.now = 29
        self.assertEqual(comeup.missing(self.p, "shop", "db")(), [], "the web is there")

    def test_a_database_that_sets_itself_up_is_not_stopped_half_way(self):
        """The app failed for a reason of its own. Its database would never have come up again, under the next release neither."""
        def left(*boxes, but="web", at=5.0):
            self.boxes, self.now, self.said = boxes, 0.0, []
            for b in boxes:
                b.start(0)
            self.now = at
            comeup.let_finish(self.p, "shop", but, say=self.said.append)
            return round(self.now - at)

        def db(**kw):
            return Box("db", "mysql", **{"volume": True, "listens": lambda up: up > 30, **kw})
        web = {"volume": True, "listens": lambda up: False}
        self.assertEqual(left(Box("web", **web), db()), 26)
        self.assertEqual(self.said, ["db may be setting itself up for the first time: not stopped half way"])
        self.assertEqual(left(Box("web"), db(listens=lambda up: False)), 115, "two minutes since its start: then it is one that never listens")
        self.assertEqual(left(Box("web"), db(says=lambda t: t > 40)), 40, "its own health check says when it is ready")
        self.assertEqual((left(Box("web"), db(), at=40.0), self.said), (0, []))
        for nothing in (db(volume=False), db(ports=False), db(ends=lambda t: 1.0), db(once=True, ends=lambda t: 1.0), Box("db", "mysql", volume=True)):
            self.assertEqual(left(Box("web"), nothing), 0)
        self.p.containers = mock.Mock(side_effect=pctl.PctlError("Docker does not answer"))
        self.assertEqual(comeup.let_finish(self.p, "shop", "web"), None)

    def test_the_window_ends(self):
        """It is not longer than the app says, whatever is missing then."""
        web, db = Box("web", ends=lambda t: 1.0, healthy=lambda up: False), Box("db", "mysql", healthy=lambda up: False)
        rc, why = self.up(web, db, wait=30)
        self.assertEqual(rc, 1)
        self.assertRegex(why, r"\Acontainer shop-web-1 exited \(1\) \d+ times and did not stay up; "
                              r"container shop-db-1: its health check did not succeed in time\Z")
        self.assertTrue(30 <= self.now < 32, self.now)

    def test_who_it_was_is_told_too_when_compose_waited_until_the_end(self):
        """Compose says "application not healthy after 420s", of all of them together: Metabase had used a whole processor, or had run out of memory once."""
        waits, once = {"healthy": lambda up: False, "ports": False}, Box("web", ends=self.until(2, runs=2.95), healthy=lambda up: False)
        once.delay = .01                                                        # Compose looks twice a second, and Docker starts it again in between
        for box, why in ((Box("web", uses=lambda up: up * .6, **waits), "container shop-web-1 was still at work when the time was over, and its health check did not succeed yet"),
                         (Box("web", uses=lambda up: min(up, 9), **waits), "container shop-web-1: its health check did not succeed in time"),       # at first
                         (once, "container shop-web-1 exited once and did not stay up"),
                         (Box("web", healthy=lambda up: up > 29.95), "")):
            with self.subTest(why):
                self.now, self.asked, self.said = 0.0, [], []
                self.assertEqual(self.up(box, wait=30), (1 if why else 0, why))
                self.assertEqual((len(self.asked), self.said), (1, []))
                self.assertLess(self.now, 33)

    def test_FIX_a_name_that_docker_is_still_busy_with_is_waited_for(self):
        """R15-123: a run was killed while Compose asked for a container. Docker goes on making it, and until it is there Compose sees none."""
        said = 'Error response from daemon: Conflict. The container name "/shop-web-1" is already in use by container "' + "e0" * 32 + '". You have to remove'
        real = self.p.run

        def run(cmd, **kw):
            self.error = said if self.now < free else ""
            return real(cmd, **kw)
        self.p.run = run
        for free, want in ((3, (0, "")), (1000, (1, said))):
            self.now, self.asked = 0.0, []
            self.assertEqual(self.up(Box("web")), want)
            self.assertLess(self.now, 35, "somebody else has it: said after half a minute")
        self.error = ""

    def test_any_other_error_is_as_compose_says(self):
        self.error = "Error response from daemon: invalid mount config"
        self.assertEqual(self.up(Box("web")), (1, self.error))
        self.assertEqual((len(self.asked), self.said, self.now), (1, [], 0.0))
        self.assertEqual(self.up(Box("web"), wait=0), (1, self.error), "also when it took until the end of the time to say so")

    def test_what_was_before_does_not_count(self):
        """`pctl boot`, `pctl restart`: a container is weeks old, and was started again by Docker often."""
        db, web = Box("db", "mysql", count=40), Box("web", healthy=lambda up: up > 1, ends=self.until(3), count=7)
        db.start(0)
        web.start(0)
        web.at(1.05)
        self.now = 1.05
        self.assertEqual(web.state, "restarting")               # Docker started everything at once after the server's start
        web.again = 60                                          # and its next start is far away
        self.assertEqual(self.up(db, web), (0, ""))
        self.assertEqual(self.restarted[0][0], "web")
        self.assertLess(self.now, 8)
        self.now, self.restarted = 0.0, []
        web = Box("web", healthy=lambda up: False, ends=lambda t: 1.0, count=30)
        rc, why = self.up(web)
        self.assertEqual((rc, why), (1, "container shop-web-1 exited (1) 6 times, and nothing else of the app was missing"))

    def test_only_the_parts_it_is_about(self):
        """`pctl restart` of an app with copies starts the others first: a copy that is down is no reason to give up on them."""
        sick = Box("web", healthy=lambda up: False)
        sick.start(0)
        sick.sick = True
        worker = Box("worker", "tool", ends=self.until(2))
        self.compose = lambda end: "container shop-worker-1 is unhealthy"
        worker.start(0)
        worker.at(1.05)
        self.now = 1.05
        self.assertEqual(self.up(sick, worker, parts=["worker"]), (0, ""))
        self.assertEqual(self.up(sick, worker)[0], 1)

    def test_a_job_of_the_app_is_none_of_its_parts(self):
        job, run = Box("web", ends=lambda t: 1.0), Box("web", ends=lambda t: 1.0)
        job.labels, run.labels = {"paas.job": "nightly"}, {"com.docker.compose.oneoff": "True"}
        self.boxes = [job, run]
        self.assertEqual(comeup._Look(self.p, "shop", None).mine(), [])

    def test_containers_that_are_gone_have_not_come_up(self):
        web, db = Box("web", healthy=lambda up: up > 1, ends=self.until(6)), Box("db", "mysql", listens=lambda up: up > 6)
        real = self.sleep

        def later(s):
            real(s)
            if self.now > 3:
                db.state = "gone"
        with mock.patch.object(comeup.time, "sleep", later):
            rc, why = self.up(web, db, wait=20)
        self.assertEqual((rc, why), (1, "not all of its containers were started"))

    def test_the_words_of_docker_are_kept(self):
        """One that Docker cannot start is not waited for."""
        c = Box("web").inspect(0)
        c["State"].update(Status="exited", Running=False, ExitCode=127, Error="exec: \"serve\": executable file not found in $PATH")
        self.assertEqual(comeup._lost(c), "container shop-web-1 exited (127): exec: \"serve\": executable file not found in $PATH")
        self.assertEqual(comeup._may_start(Box("web", needs="").inspect(0), []), True)


class Wiring(unittest.TestCase):
    """Whoever starts an app waits for it in this way."""

    def test_nobody_else_waits_with_compose(self):
        users = {f.name for f in (ROOT / "pctl").glob("*.py") if '"--wait-timeout"' in f.read_text()}
        self.assertEqual(users, {"comeup.py", "hostboot.py"})                                           # hostboot: the proxy's own
        self.assertEqual((ROOT / "pctl" / "hostboot.py").read_text().count('"--wait-timeout"'), 1)

    def test_docker_s_answers_are_read_as_they_are(self):
        c = json.loads(json.dumps(Box("web", healthy=lambda up: True).inspect(0)))
        self.assertEqual((comeup._labels(c)["com.docker.compose.service"], comeup._restarts(c), comeup._created(c)), ("web", 0, True))
        self.assertEqual(comeup._restarts({}), 0)
        self.assertTrue(callable(pctl.containers))


class WhatItSaidBeforeItEnded(unittest.TestCase):
    P = "shop-production-1234"

    def words(self, why, *boxes):
        self.asked = []

        def run(cmd, check=True, **_):
            self.asked.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, "starting\n", "java.lang.OutOfMemoryError: Java heap space\n")
        got = [{"Id": n, "Name": f"/{self.P}-{n}", "State": {"Running": runs, "Status": "running" if runs else "exited", "StartedAt": f"start of {n}"}, "RestartCount": ends,
                "Config": {"Labels": {}}} for n, runs, ends in boxes]
        return comeup.last_words(types.SimpleNamespace(PctlError=RuntimeError, run=run, containers=lambda flt: got), self.P, why)

    def test_the_words_before_its_last_start_are_read(self):
        """Metabase: three minutes until its memory was full, and then 300 lines of its next start until the time was over."""
        why = f"container {self.P}-web-1 exited 1 time and did not stay up"
        self.assertEqual(self.words(why, ("web-1", True, 1), ("db-1", True, 2)), "web-1  | starting\nweb-1  | java.lang.OutOfMemoryError: Java heap space")
        self.assertEqual(self.asked, [["docker", "logs", "--until", "start of web-1", "--tail", "60", f"{self.P}-web-1"]])

    def test_only_of_one_that_the_error_says_has_ended_and_that_runs_again(self):
        """The end of the log has the words of one that has just ended. And what ended because its database was not there yet is not why another part failed."""
        for why, box in ((f"container {self.P}-web-1 exited (3) 2 times", ("web-1", False, 1)), (f"container {self.P}-web-1 exited 1 time", ("web-1", True, 0)),
                         (f"container {self.P}-web-1 is unhealthy", ("web-1", True, 1)), (f"container {self.P}-web-1 exited 1 time", ("web-10", True, 1))):
            self.assertEqual((self.words(why, box), self.asked), ("", []), why)


class WhatTheHealthCheckSaid(unittest.TestCase):
    """Found with the image of PrivateBin: an app that does not answer was told that its health check has no program, wherever bash is not in the image."""
    GENERIC = ["CMD-SHELL", composeimport.generic_probe(8080)]

    def said(self, code, output, test=None, status="unhealthy", log=True):
        entry = {"ExitCode": code, "Output": output}
        return comeup.last_answer({"State": {"Health": {"Status": status, "Log": [{"ExitCode": 1, "Output": "before"}, entry] if log else []}},
                                   "Config": {"Healthcheck": {"Test": test or self.GENERIC}}})

    def test_the_program_that_did_ask_is_the_one_that_counts(self):
        alpine = ("/bin/sh: line 0: curl: not found\nwget: can't connect to remote host (127.0.0.1): Connection refused\n/bin/sh: line 0: bash: not found\n")       # PrivateBin's
        self.assertEqual(self.said(127, alpine), (1, "wget: can't connect to remote host (127.0.0.1): Connection refused"))
        self.assertEqual(self.said(127, "sh: curl: not found\nwget: server returned error: HTTP/1.1 404 Not Found\nsh: bash: not found"),
                         (1, "wget: server returned error: HTTP/1.1 404 Not Found"))
        self.assertEqual(self.said(127, "/bin/sh: curl: not found\n/bin/sh: bash: not found"), (1, "no answer"))         # GNU's wget -q and nc -z say nothing

    def test_a_program_that_is_missing_is_named(self):
        none = "/bin/sh: 1: curl: not found\n/bin/sh: 1: wget: not found\n/bin/sh: 1: nc: not found\n/bin/sh: 1: bash: not found"
        self.assertEqual(self.said(127, none), (127, "/bin/sh: 1: bash: not found"))
        self.assertEqual(self.said(127, "/bin/sh: 1: curl: not found", ["CMD-SHELL", "curl -f http://localhost/"]), (127, "/bin/sh: 1: curl: not found"))
        self.assertEqual(self.said(126, "sh: /check: Permission denied", ["CMD-SHELL", "/check"]), (126, "sh: /check: Permission denied"))
        self.assertEqual(self.said(-1, 'exec: "/app/check": stat /app/check: no such file or directory', ["CMD", "/app/check"])[0], -1)

    def test_any_other_answer_is_told_as_it_is(self):
        self.assertEqual(self.said(1, "one\ntwo\n\n"), (1, "two"))
        self.assertEqual(self.said(22, "curl: (22) The requested URL returned error: 503"), (22, "curl: (22) The requested URL returned error: 503"))
        self.assertEqual(self.said(1, None), (1, ""))
        self.assertIsNone(self.said(0, "ok", status="healthy"))
        self.assertIsNone(self.said(0, "", log=False))
        self.assertIsNone(comeup.last_answer({"State": {}, "Config": {}}))


if __name__ == "__main__":
    unittest.main()
