"""The number of an app's copies follows its load between `replicas` and `replicas_max` (docs/replicas.md): the rule on its own and against a load that
changes, what is measured, and the whole of it on the simulated server: the watchdog, deploys, the memory budget, what is cut off half way."""
import json
import math
import random
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import builder  # noqa: E402
import capacity  # noqa: E402
import comeup  # noqa: E402
import copycount  # noqa: E402
import dockerask  # noqa: E402
import knownkeys  # noqa: E402
import lifecycle  # noqa: E402
import manifest  # noqa: E402
import scalerule as rule  # noqa: E402
import scaling  # noqa: E402
from lifecycle import APP, ENV, V1, V2  # noqa: E402

CPU = {"cpu": {"load": 0.0, "each": 0.7}}


def cpu(load):
    return {"cpu": {"load": load, "each": 0.7}}


class Rule(unittest.TestCase):
    def test_what_would_carry_it(self):
        for copies, load, want in ((1, 0.0, 1), (1, 0.6, 1), (1, 0.69, 1), (1, 0.76, 1), (1, 0.78, 2), (2, 1.4, 2), (2, 1.53, 2), (2, 1.55, 3), (4, 0.7, 1), (3, 2.0, 3), (3, 7.0, 10)):
            with self.subTest(copies=copies, load=load):
                self.assertEqual(rule.wanted(copies, cpu(load))[0], want)
        self.assertEqual(rule.wanted(1, {**cpu(0.1), "requests": {"load": 95.0, "each": 20.0}}), (5, "requests"))      # the measure that asks for the most
        self.assertEqual(rule.wanted(1, {**cpu(2.0), "requests": {"load": 1.0, "each": 20.0}}), (3, "cpu"))

    def run_(self, wants, copies=1, least=1, most=4, down=600, every=30):
        past, out, now = [], [], 0.0
        for w in wants:
            now += every
            copies, past = rule.decide(copies, least, most, w, past, now, down)
            out.append(copies)
        return out

    def test_up_when_two_looks_say_so_and_at_once_as_far_as_both(self):
        self.assertEqual(self.run_([1, 3, 1, 3, 3, 3]), [1, 1, 1, 1, 3, 3])
        self.assertEqual(self.run_([2, 4]), [1, 2])
        self.assertEqual(self.run_([9, 9]), [1, 4])                                            # never more than the most

    def test_down_only_after_the_whole_time_and_to_the_most_of_it(self):
        self.assertEqual(self.run_([1] * 20, copies=4)[-1], 4)
        self.assertEqual(self.run_([1] * 21, copies=4)[-1], 1)
        self.assertEqual(self.run_([1] * 10 + [3] + [1] * 10, copies=4)[-1], 3, "to what the highest look of that time asked for")
        self.assertEqual(self.run_([1] * 20 + [4] + [1] * 19, copies=4)[-1], 4)
        self.assertEqual(self.run_([1] * 60, copies=4, least=2)[-1], 2)                        # never fewer than the least
        self.assertEqual(self.run_([2] * 60, copies=2)[-1], 2)

    def test_down_after_a_whole_day_too(self):
        """Two looks a minute: with the last 400 of them remembered, an app that waits longer than that kept its copies for ever."""
        for down in (60, 600, 25_000, 86_400):
            copies, past, at, most = 3, [], 0.0, 0
            while copies == 3 and at < 2 * 86_400:
                at += 30
                copies, past = rule.decide(3, 1, 4, 1, past, at, down)
                most = max(most, len(past))
            self.assertEqual(copies, 1, down)
            self.assertTrue(down <= at <= down * 1.02 + 120, (down, at))
            self.assertLessEqual(most, 2 * rule.PARTS, down)

    def test_a_wave_in_a_long_time_is_not_forgotten(self):
        copies, past, at = 3, [], 0.0
        for want in [1] * 700 + [3] + [1] * 1430:          # for more than a day after it nothing goes, and it was one look of 2,131
            at += 60
            copies, past = rule.decide(copies, 1, 4, want, past, at, 86_400)
            self.assertEqual(copies, 3, at)

    def test_each_change_begins_the_time_anew(self):
        got = self.run_([1] * 10 + [3] + [1] * 40, copies=4)
        self.assertEqual((got.index(3), got.index(1)), (20, 41))

    def test_what_was_not_measured_decides_nothing(self):
        self.assertEqual(self.run_([None] * 100, copies=3), [3] * 100)
        self.assertEqual(self.run_([2, None, 2]), [1, 1, 2])
        self.assertEqual(self.run_([1] + [None] * 30, copies=3)[-1], 3, "one look and then none is no quiet time")

    def test_FIX_ten_blind_minutes_are_no_quiet_time(self):
        """A5 of the review of 0.28.0: a quiet look, nineteen that saw nothing, and a quiet one took three of four copies away."""
        self.assertEqual(self.run_([1] + [None] * 19 + [1], copies=4)[-1], 4)
        self.assertEqual(self.run_([1] + [None] * 19 + [1] * 20, copies=4)[-1], 4, "its time began with the first look after the pause")
        self.assertEqual(self.run_([1] + [None] * 19 + [1] * 21, copies=4)[-1], 1)
        self.assertEqual(self.run_([1] * 10 + [None] * 4 + [1] * 16, copies=4)[-1], 4)
        self.assertEqual(self.run_([1] * 10 + [None] * 3 + [1] * 8, copies=4)[-1], 1, "two minutes are a fifth of ten: that is a look or three that failed")
        self.assertEqual(self.run_([4] + [None] * 30 + [4], copies=2), [2] * 31 + [4], "more copies come as they came")
        self.assertEqual(self.run_([1, None, None, 1, None, None, 1], copies=2, down=60, every=30)[3], 1)     # 90 s are none for a time of 60 s either
        self.assertEqual(self.run_([1, None, None, None, 1], copies=2, down=60, every=30)[-1], 2)
        self.assertEqual([rule.blind(x) for x in (60, 450, 600, 1500, 86_400)], [90, 90, 120, 300, 300])

    def test_no_copy_goes_while_nobody_looked(self):
        """Any row of looks that saw something or nothing: when one goes, no pause within the time before was longer than it may be, and every look of it asked
        for no more than stay."""
        rng, gone = random.Random(28), 0
        for _ in range(400):
            copies, past, at, seen, blind, down = 4, [], 0.0, [], False, rng.choice((60, 300, 600, 1800))
            for _ in range(200):
                at += rng.choice((30, 30, 30, 45, 90))
                blind = rng.random() < (0.9 if blind else 0.08)
                want = None if blind else rng.choice((1, 1, 1, 1, 1, 1, 1, 2, 4))
                new, past = rule.decide(copies, 1, 4, want, past, at, down)
                seen += [(at, want)] if want is not None else []
                if new < copies:
                    gone += 1
                    inside = [s for s in seen if s[0] > at - down]
                    before = [s for s in seen if s[0] <= at - down][-1:]
                    self.assertTrue(before)
                    times = [s[0] for s in before + inside]
                    self.assertLessEqual(max(b - a for a, b in zip(times, times[1:])), rule.blind(down))
                    self.assertLessEqual(max(s[1] for s in inside), new)
                if new != copies:
                    seen = []
                copies = 4 if new == 1 else new                                # somebody else's wave
                past = [] if new == 1 else past
        self.assertGreater(gone, 100)

    def test_the_limits_come_first(self):
        self.assertEqual(rule.decide(5, 1, 3, None, [[1, 9]], 2.0, 600), (3, []))
        self.assertEqual(rule.decide(1, 2, 3, None, [], 2.0, 600), (2, []))

    def test_a_clock_that_began_anew_is_no_news(self):
        self.assertEqual(rule.decide(3, 1, 4, 1, [[90000.0, 1], [90030.0, 1]], 40.0, 600), (3, [[40.0, 1]]))
        self.assertEqual(rule.decide(3, 1, 4, 1, ["x", None, [1]], 40.0, 600)[0], 3)

    def test_against_a_load_that_changes(self):
        """An app whose copies share a random load, looked at every 30 seconds. It is never outside its limits; after two looks of steady load it carries what it
        can carry; it never goes up and down between two values of a steady load; and copies go only when the last ten minutes needed fewer."""
        rng = random.Random(52)
        for _ in range(300):
            least = rng.randint(1, 3)
            most, copies, past, now, load = rng.randint(least + 1, 8), least, [], 0.0, rng.uniform(0, 6)
            loads, seen = [], []
            for _ in range(150):
                now += 30
                if rng.random() < 0.05:
                    load = rng.uniform(0, 6)
                felt = min(load, copies)                                       # each copy has one processor
                want = None if rng.random() < 0.05 else rule.wanted(copies, cpu(felt))[0]
                new, past = rule.decide(copies, least, most, want, past, now, 600)
                self.assertTrue(least <= new <= most)
                seen.append(want or 0)
                if new < copies:
                    self.assertGreaterEqual(new, min(max(seen[-20:]), copies) if new > least else least)
                    self.assertLessEqual(max(min(x, most) for x in loads[-19:]) / 0.7 * 0.89, max(new, least) + 1e-9, "taken away while the load was there")
                loads.append(felt)
                copies = new
            for _ in range(60):
                now += 30
                copies, past = rule.decide(copies, least, most, rule.wanted(copies, cpu(min(load, copies)))[0], past, now, 600)
            steady = []
            for _ in range(100):
                now += 30
                copies, past = rule.decide(copies, least, most, rule.wanted(copies, cpu(min(load, copies)))[0], past, now, 600)
                steady.append(copies)
            self.assertEqual(len(set(steady)), 1, (least, most, load, steady))
            self.assertGreaterEqual(steady[0], min(most, math.ceil(load / 0.7 / 1.1 - 1e-9)))


class Settings(unittest.TestCase):
    def bad(self, **envc):
        return manifest.replicas_violations(envc, {"services": {"web": {}}}, {"route_service": "web"})

    def test_what_is_allowed(self):
        self.assertEqual(self.bad(replicas_max=4), [])
        self.assertEqual(self.bad(replicas=2, replicas_max=8, scale_cpu=50, scale_requests=0, scale_down_after=60), [])
        for envc in ({"replicas_max": 1}, {"replicas_max": 9}, {"replicas_max": True}, {"replicas_max": "4"}, {"replicas": 3, "replicas_max": 3}, {"replicas_max": 3, "scale_cpu": 5},
                     {"replicas_max": 3, "scale_cpu": 96}, {"replicas_max": 3, "scale_requests": -1}, {"replicas_max": 3, "scale_requests": 1.5}, {"replicas_max": 3, "scale_down_after": 10}):
            with self.subTest(envc=envc):
                self.assertTrue(self.bad(**envc))
        for key in ("scale_cpu", "scale_requests", "scale_down_after"):
            self.assertIn("replicas_max", self.bad(**{key: 60})[0])

    def test_the_same_apps_may_not_as_with_copies(self):
        self.assertIn("preview", self.bad(replicas_max=3, preview=True)[0])
        self.assertIn("recreate", self.bad(replicas_max=3, strategy="recreate")[0])
        self.assertIn("volume", manifest.replicas_violations({"replicas_max": 3}, {"services": {"web": {"volumes": ["d:/d"]}}}, {"route_service": "web"})[0])

    def test_they_are_known_and_change_no_other_release(self):
        for key in ("replicas_max", "scale_cpu", "scale_requests", "scale_down_after"):
            self.assertIn(key, knownkeys.ENV)
            self.assertNotIn(key, lifecycle.dm.pctl.ENV_DEFAULTS)


class Home(lifecycle.Sim):
    """One app of 256 MB and a processor a copy, from 1 to 4 copies; the processors its copies use are the test's to say."""
    MOST = 4

    def setUp(self):
        super().setUp()
        self.load, self.idle, self.free = 0.1, 0.6, 16000
        self.clock, self.used = 1000.0, {}
        self.ctx.p["memory_budget"] = "4g"
        for target, name, new in ((scaling.time, "monotonic", lambda: self.clock), (comeup, "cpu_seconds", lambda c: self.used.get(c["Id"], 0.0)),
                                  (builder, "mem_available_mb", lambda: self.free), (scaling, "_host", lambda: (int(self.clock * 400 * (1 - self.idle)), int(self.clock * 400)))):
            patch = mock.patch.object(target, name, new)
            patch.start()
            self.addCleanup(patch.stop)
        self.release(V1, **self.settings())
        self.deploy(V1)
        self.old()
        self.forget()

    def settings(self, **more):
        return {"replicas_max": self.MOST, "cpus": "1.0", "scale_down_after": 600, "strategy": "blue-green", **more}

    def old(self, *names):
        """The containers were started long ago."""
        for c in self.w.containers.values():
            if not names or c["Name"].rsplit("-", 2)[-1] in names:
                c["State"]["StartedAt"] = "2026-01-01T00:00:00Z"

    def names(self, rid=V1):
        return sorted(c["Name"].rsplit("-", 1)[1] for c in self.w.containers.values() if c["Config"]["Labels"]["paas.release"] == rid)

    def passes(self, n=1, load=None, old=True):
        self.load = self.load if load is None else load
        said = []
        for _ in range(n):
            self.clock += 30
            mine = [c for c in self.w.containers.values() if dockerask.answers(c)]
            for c in mine:
                self.used[c["Id"]] = self.used.get(c["Id"], 5.0) + 30 * min(1.0, self.load / len(mine))
            said += self.watch()
            if old:
                self.old()
        return said

    def record(self):
        return copycount.read(self.ctx, APP, ENV)

    def dialed(self):
        return set((self.ctx.state / "caddy" / "live" / f"{APP}.{ENV}.up").read_text().split(","))


class Server(Home):
    def test_more_when_the_load_asks_and_fewer_when_it_is_over(self):
        self.passes(4)
        self.assertEqual((self.names(), self.said("scale.up")), (["1"], []))
        asked, event = [], self.ctx.event
        self.ctx.event = lambda kind, **kv: (kind == "scale.up" and asked.append((kv["copies"], len(self.dialed()))), event(kind, **kv))
        said = self.passes(8, load=1.9)
        self.assertEqual(self.names(), ["1", "2", "3"], said)
        up = self.said("scale.up")
        self.assertEqual((up[0]["was"], up[-1]["copies"]), (1, 3))
        self.assertRegex(up[0]["why"], r"^1 processors in 1 copy, 0\.7 are meant for one$")
        self.assertEqual(asked, [(2, 2), (3, 3)], "each has its share at once")
        self.passes(15, load=0.2)
        self.assertEqual(self.names(), ["1", "2", "3"], "not before ten minutes of less load")
        self.passes(8)
        self.assertEqual(self.names(), ["1"])
        self.assertEqual([(e["was"], e["copies"]) for e in self.said("scale.down")], [(3, 1)])
        self.assertEqual(len(self.dialed()), 1)
        self.assertSettled(V1)
        self.assertNoGap()

    def slow_to_answer(self, seconds):
        """New containers answer their health check after so many looks."""
        run, late = self.pctl.run, []

        def started(args, **kw):
            had = set(self.w.containers)
            out = run(args, **kw)
            for c in [c for i, c in self.w.containers.items() if i not in had]:
                c["State"]["Health"] = {"Status": "starting"}
                late.append(c)
            return out

        def sleep(s):
            self.sleeps.append(s)
            if len(self.sleeps) >= seconds:
                for c in late:
                    c["State"]["Health"] = {"Status": "healthy"}
        for target, name, new in ((self.pctl, "run", started), (scaling.time, "sleep", sleep)):
            patch = mock.patch.object(target, name, new)
            patch.start()
            self.addCleanup(patch.stop)
        self.sleeps.clear()

    def test_a_new_copy_has_its_share_from_when_it_answers(self):
        """Seen on a real server: the front door was told of the copy a second after its start, when it did not answer yet, and then half a minute later."""
        self.slow_to_answer(5)
        asked, event = [], self.ctx.event
        self.ctx.event = lambda kind, **kv: (kind == "scale.up" and asked.append((kv["copies"], len(self.dialed()), len(self.sleeps))), event(kind, **kv))
        self.passes(4, load=1.9)
        self.assertEqual(asked[0], (2, 2, 5))

    def test_one_that_does_not_come_up_holds_nobody_up(self):
        self.slow_to_answer(10 ** 6)
        self.passes(3, load=1.9)
        self.assertEqual((len(self.said("scale.up")), len(self.sleeps), len(self.dialed())), (1, scaling.ANSWER, 1))

    def test_who_leaves_gets_no_request_before_it_is_stopped(self):
        self.passes(8, load=1.9)
        self.forget()
        told = []
        self.faults.append((lambda cmd: cmd[:2] == ["docker", "stop"], lambda cmd: told.append((cmd[2:], self.dialed(), list(self.sleeps)))))
        ip = {c["Name"].lstrip("/"): f"{c['NetworkSettings']['Networks'][self.pctl.net_name(APP, ENV)]['IPAddress']}:8080" for c in self.w.containers.values()}
        self.passes(24, load=0.2)
        (names, dialed, slept), = told
        self.assertEqual([n.rsplit("-", 1)[1] for n in names], ["3", "2"])
        self.assertEqual(dialed, {ip[f"{APP}-{ENV}-{V1[:12]}-web-1"]})
        self.assertIn(0.0, slept)                                                           # its drain_seconds

    def test_one_that_does_not_answer_goes_first(self):
        self.passes(8, load=1.9)
        self.container_n(1)["State"]["Health"] = {"Status": "unhealthy"}
        spec = {**self.pctl.stored_spec(self.ctx, APP, ENV, V1), "_copies": 1}
        two = self.container_n(2)["NetworkSettings"]["Networks"][self.pctl.net_name(APP, ENV)]["IPAddress"]
        scaling._write(self.pctl, self.ctx, APP, ENV, {**self.record(), "copies": 1})
        told = []
        self.faults.append((lambda cmd: cmd[:2] == ["docker", "stop"], lambda cmd: told.append(self.dialed())))
        scaling._over(self.pctl, self.ctx, spec, list(self.w.containers.values()))
        self.assertEqual(self.names(), ["2"])
        self.assertEqual((told, self.dialed()), ([{f"{two}:8080"}], {f"{two}:8080"}), "not a moment with the one that hangs")
        self.assertEqual(self.passes(3, load=0.1), [], "and the watchdog makes no other one for it")

    def container_n(self, n):
        return next(c for c in self.w.containers.values() if c["Name"].endswith(f"-web-{n}"))

    def test_a_new_container_does_not_count_before_its_first_minute(self):
        self.w.containers[next(iter(self.w.containers))]["State"]["StartedAt"] = self.pctl.iso()
        self.passes(6, load=1.0, old=False)
        self.assertEqual(self.names(), ["1"])
        self.assertIsNone(self.record()["wanted"])

    def test_unknown_is_not_none(self):
        self.passes(8, load=1.9)
        with mock.patch.object(comeup, "cpu_seconds", lambda c: 0.0):                       # the kernel's figures cannot be read
            self.passes(60)
        self.assertEqual(self.names(), ["1", "2", "3"])

    def test_only_as_many_as_the_memory_budget_has_room_for(self):
        self.ctx.p["memory_budget"] = "600m"
        self.passes(6, load=3.0)
        self.assertEqual(self.names(), ["1", "2"])
        said = self.said("scale.limited")
        self.assertEqual(len(said), 1)
        self.assertIn("no more", said[0]["why"].replace("room for no", "no"))
        f, = scaling.findings(self.pctl, self.ctx)
        self.assertEqual((f["severity"], f["subject"]), ("medium", f"{APP}/{ENV}"))
        self.ctx.p["memory_budget"] = "4g"
        self.passes(6)
        self.assertEqual(self.names(), ["1", "2", "3", "4"])
        self.passes(2, load=2.5)
        self.assertEqual(scaling.findings(self.pctl, self.ctx), [])

    def test_only_with_memory_and_processors_to_spare(self):
        self.free = 300
        self.passes(4, load=1.0)
        self.assertEqual(self.names(), ["1"])
        self.free, self.idle = 16000, 0.01
        self.passes(4)
        self.assertEqual(self.names(), ["1"])
        self.assertIn("processors of this server", self.record()["limited"])
        self.idle = 0.5
        self.passes(3)
        self.assertEqual(self.names(), ["1", "2"])

    def test_at_its_most(self):
        self.passes(14, load=4.0)
        self.assertEqual(len(self.names()), 4)
        self.assertEqual(self.record()["limited"], "replicas_max allows 4")
        self.assertEqual(len(self.said("scale.limited")), 1)
        self.passes(1, load=1.0)
        self.assertIsNone(self.record()["limited"])

    def test_a_smaller_budget_takes_them_back(self):
        self.passes(8, load=1.9)
        self.ctx.p["memory_budget"] = "520m"
        self.passes(1)
        self.assertEqual(self.names(), ["1", "2"])
        self.assertIn("memory_budget", self.said("scale.down")[0]["why"])

    def test_cut_off_after_the_number_was_written(self):
        rec = {"copies": 3}
        scaling._write(self.pctl, self.ctx, APP, ENV, rec)
        self.passes(1, load=1.9)
        self.assertEqual(self.names(), ["1", "2", "3"], "the watchdog brings what is missing")
        scaling._write(self.pctl, self.ctx, APP, ENV, {"copies": 1})
        self.passes(1)
        self.assertEqual(self.names(), ["1"], "and takes what is too many")

    def test_a_copy_that_docker_does_not_start(self):
        fault = (lambda cmd: cmd[:2] == ["docker", "compose"] and "--no-deps" in cmd, lambda cmd: lifecycle.subprocess.CompletedProcess(cmd, 1, "", "no space left on device"))
        self.faults.append(fault)
        said = self.passes(8, load=1.0)
        self.assertEqual(sum("did not start" in s for s in said), 1, "not at every look")
        self.assertEqual((self.names(), self.record()["copies"]), (["1"], 1))
        self.assertIn("no space left", self.record()["limited"])
        self.faults.remove(fault)
        with mock.patch.object(self.pctl, "now", (lambda real: lambda: real() + scaling.RETRY + 1)(self.pctl.now)):
            self.passes(2)
        self.assertEqual(self.names(), ["1", "2"])

    def test_nobody_writes_another_number_into_it(self):
        """The state tree is the panel's to write: a number outside the limits counts as the nearer one, and no other text of it counts."""
        for told, n in ((99, 4), (-3, 1), ("3", 1), (True, 1), (None, 1), ([], 1)):
            scaling._write(self.pctl, self.ctx, APP, ENV, {"copies": told})
            self.assertEqual(self.pctl.stored_spec(self.ctx, APP, ENV, V1)["_copies"], n, told)
        (self.ctx.env_dir(APP, ENV) / copycount.STATE).write_text("[broken")
        self.assertEqual(self.pctl.stored_spec(self.ctx, APP, ENV, V1)["_copies"], 1)

    def test_an_app_without_it_has_no_file_and_no_measuring(self):
        self.release(V2, strategy="blue-green")
        self.deploy(V2)
        self.passes(1)
        with mock.patch.object(scaling, "measure", side_effect=AssertionError("measured")):
            self.passes(2)
        self.assertFalse((self.ctx.env_dir(APP, ENV) / copycount.STATE).exists())
        self.assertNotIn("_copies", self.pctl.stored_spec(self.ctx, APP, ENV, V2))

    def test_FIX_one_measure_of_two_takes_no_copy_away(self):
        """With `scale_requests` set and the processors' figures unreadable, few requests took copies from an app that was at work; and the other way round."""
        self.release(V2, **self.settings(scale_requests=100))
        self.deploy(V2)
        self.old()
        self.passes(8, load=1.9)
        self.assertEqual(self.names(V2), ["1", "2", "3"])
        with mock.patch.object(comeup, "cpu_seconds", lambda c: 0.0):
            self.passes(60)
            self.assertEqual((self.names(V2), self.record()["wanted"]), (["1", "2", "3"], None))
        with mock.patch.object(self.pctl, "signals_store", side_effect=OSError("not to be read")):
            self.passes(60, load=0.1)
            self.assertEqual((self.names(V2), sorted(self.record()["measures"])), (["1", "2", "3"], ["cpu"]))
            self.passes(4, load=3.0)
            self.assertEqual(len(self.names(V2)), 4, "one of them is enough for more")
        self.passes(60, load=0.1)
        self.assertEqual(self.names(V2), ["1"])

    def test_while_a_canary_runs_nothing_is_changed(self):
        with mock.patch.object(self.canary, "load", lambda *a: {"release": V2}):
            self.passes(6, load=1.9)
        self.assertEqual(self.names(), ["1"])

    def test_requests(self):
        self.release(V2, **self.settings(scale_requests=10))
        self.deploy(V2)
        self.old()
        minute = int(self.pctl.now() // 60)
        store = {"m": {str(m): {f"{lifecycle.HOST}|{V2}": [1800] + [0] * 20, f"other.test|{V2}": [99999] + [0] * 20} for m in (minute - 1, minute)}}
        with mock.patch.object(self.pctl, "signals_store", lambda ctx, minutes: store), mock.patch.object(self.pctl, "now", lambda: (minute + 1) * 60 - 0.5):
            self.passes(4, load=0.1)
        self.assertEqual((self.record()["by"], self.record()["measures"]["requests"]["load"], self.record()["wanted"]), ("requests", 30.13, 4))
        self.assertEqual(len(self.names(V2)), 4)


class Deploys(Home):
    def more(self, load=1.9, n=8):
        self.passes(n, load=load)
        self.forget()

    def test_a_new_release_starts_with_as_many_as_run(self):
        self.more()
        self.release(V2, **self.settings())
        self.deploy(V2)
        self.assertEqual(self.names(V2), ["1", "2", "3"])
        self.assertEqual(self.names(V1), [])
        self.assertServes(V2)
        self.assertEqual(self.record()["copies"], 3)
        self.assertEqual(len(self.dialed()), 3)

    def test_with_as_many_as_fit_beside_those_that_run(self):
        self.more()
        self.ctx.p["memory_budget"] = "1300m"                # three run, and two more fit beside them
        self.release(V2, **self.settings())
        self.deploy(V2)
        self.assertEqual(self.names(V2), ["1", "2"])
        self.assertEqual(self.record()["copies"], 2)
        self.passes(4)
        self.assertEqual(len(self.names(V2)), 3, "and then as the load asks")

    def test_its_own_are_given_back_when_not_even_the_least_fit(self):
        self.more()
        self.ctx.p["memory_budget"] = "800m"
        self.release(V2, **self.settings())
        self.deploy(V2)
        self.assertEqual([(e["was"], e["copies"]) for e in self.said("scale.down")], [(3, 2)])
        self.assertEqual(self.names(V2), ["1"])
        self.assertServes(V2)
        self.assertNoGap()

    def test_another_apps_release_gets_the_room(self):
        self.more()
        p, spec = self.pctl, {**self.spec_of(V1), "app": "blog", "release": V2}
        spec["env_config"] = {"strategy": "blue-green", "memory": "256m", "hosts": []}
        self.ctx.p["memory_budget"] = "800m"
        cap = capacity.capacity_check(p, self.ctx, spec, None)
        self.assertTrue(cap["ok"], cap)
        scaling.make_room(p, self.ctx, spec, None)
        self.assertEqual(self.names(), ["1", "2"])
        self.assertIn("blog/", self.said("scale.down")[0]["why"])
        self.ctx.p["memory_budget"] = "500m"
        self.assertFalse(capacity.capacity_check(p, self.ctx, spec, None)["ok"], "below its own `replicas` nobody is asked to go")

    def test_a_release_with_other_limits(self):
        self.more()
        self.release(V2, **self.settings(replicas_max=2))
        self.deploy(V2)
        self.assertEqual(self.names(V2), ["1", "2"])
        self.release(lifecycle.V3, **self.settings(replicas=3, replicas_max=5))
        self.deploy(lifecycle.V3)
        self.assertEqual(self.names(lifecycle.V3), ["1", "2", "3"])

    def test_the_way_back_has_the_number_that_ran_last(self):
        self.more()
        self.release(V2, **self.settings())
        self.deploy(V2)
        self.rollback()
        self.assertServes(V1)
        self.assertEqual(self.names(V1), ["1", "2", "3"])

    def test_one_that_is_made_again_begins_anew(self):
        self.more()
        self.pctl.destroy(self.ctx, APP, ENV)
        self.deploy(V1)
        self.assertEqual(self.names(), ["1"])

    def test_the_memory_that_is_set_aside(self):
        self.more()
        one = self.pctl.parse_size("256m")
        self.assertEqual(self.pctl.committed_memory(self.ctx), 3 * one)
        self.assertEqual(self.pctl.committed_memory(self.ctx, least=True), one)


class Told(Home):
    def test_status_and_words(self):
        self.passes(8, load=1.9)
        r, = scaling.status(self.pctl, self.ctx)
        self.assertEqual((r["copies"], r["least"], r["most"], r["from"]), (3, 1, 4, 2))
        self.assertIn(f"{APP}/{ENV}: 3 copies, between 1 and 4", scaling.human([r]))
        self.assertEqual(scaling.status(self.pctl, self.ctx, "other"), [])
        self.assertIn("replicas_max", scaling.human([]))
        json.dumps(r)


if __name__ == "__main__":
    unittest.main()
