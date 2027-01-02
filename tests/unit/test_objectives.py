"""What an app promises its visitors (docs/objectives.md): the rule on its own and against traffic of many days, what is counted, and the whole of it on
the simulated server: said once, once more when it gets worse, and once when it is over."""
import json
import random
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import burnrule as rule  # noqa: E402
import intel  # noqa: E402
import knownkeys  # noqa: E402
import lifecycle  # noqa: E402
import manifest  # noqa: E402
import notify  # noqa: E402
import objectives  # noqa: E402
import openmetrics  # noqa: E402
from lifecycle import APP, ENV, V1  # noqa: E402

tail = intel.binomial_tail


def seen(**kw):
    """m60=(bad, all) and so on; what is not named had no requests."""
    return {m: kw.get(f"m{m}", (0, 0)) for m in rule.SPANS}


class Rule(unittest.TestCase):
    def test_the_three_speeds(self):
        for what, minutes in ((seen(m60=(150, 1000), m5=(15, 100)), 60), (seen(m360=(61, 1000), m30=(7, 100)), 360), (seen(m1440=(31, 1000), m120=(4, 100)), 1440)):
            got = rule.judge(what, 0.01, tail)
            self.assertEqual((got[0], got[1]["minutes"]), ("burning", minutes))
        self.assertEqual(rule.judge(seen(m60=(140, 1000), m5=(15, 100), m360=(60, 1000), m30=(7, 100), m1440=(30, 1000), m120=(4, 100)), 0.01, tail), ("fine", {}))

    def test_what_has_ended_is_none(self):
        self.assertEqual(rule.judge(seen(m60=(500, 1000), m5=(1, 100)), 0.01, tail)[0], "fine")
        self.assertEqual(rule.judge(seen(m60=(500, 1000), m5=(0, 0)), 0.01, tail)[0], "unknown", "nobody came: not known")

    def test_few_requests(self):
        self.assertEqual(rule.judge(seen(m60=(9, 9), m5=(1, 1)), 0.01, tail)[0], "fine", "fewer than ten say nothing")
        self.assertEqual(rule.judge(seen(m60=(2, 12), m5=(1, 1)), 0.01, tail)[0], "fine", "two of twelve can be chance")
        self.assertEqual(rule.judge(seen(m60=(4, 12), m5=(1, 1)), 0.01, tail)[0], "burning")

    def test_a_wide_objective_still_has_a_limit(self):
        for share in (0.05, 0.1, 0.3, 0.49):
            self.assertEqual(rule.judge(seen(m60=(1000, 1000), m5=(100, 100)), share, tail)[0], "burning", share)
            for times in (3.0, 6.0, 14.4):
                self.assertTrue(share < rule.limit(share, times) < 1)

    def test_how_much_of_it_is_used(self):
        for used, says in ((0.07, "7% of what is allowed"), (1.5, "150% of what is allowed"), (48.28, "48 times what is allowed")):
            self.assertIn(says, objectives.words("errors", {"goal": 0.01, "bad": 1, "of": 9, "used": used}))

    def test_how_soon(self):
        """As docs/objectives.md says it, after a day of 60 good requests a minute."""
        for fails, minute in ((1.0, 9), (0.1, 217), (1 / 30, 1297)):
            for t in range(1, 1441):
                now = {m: (min(t, m) * 60 * fails, m * 60) for m in rule.SPANS}
                if rule.judge(now, 0.01, lambda *a: 0)[0] == "burning":
                    break
            self.assertEqual(t, minute, fails)

    def test_what_is_said_when(self):
        said, was = [], {}
        slow, fast = ("burning", {"minutes": 360, "bad": 7, "of": 100, "times": 7.0}), ("burning", {"minutes": 60, "bad": 20, "of": 100, "times": 20.0})
        fine, unknown = ("fine", {}), ("unknown", {})
        for i, look in enumerate([fine, slow, slow, fast, slow, fine, unknown, fine] + [fine] * 14 + [slow, fine, fine]):
            was, word = rule.step(was, *look, i * 60.0)
            said.append(word)
        self.assertEqual([(i, w) for i, w in enumerate(said) if w], [(1, "breached"), (3, "worse")], "a look that knows nothing, or is bad again, begins the fifteen minutes anew")
        for i in range(25, 45):
            was, word = rule.step(was, "fine", {}, i * 60.0)
            said.append(word)
        self.assertEqual([(i, w) for i, w in enumerate(said) if w][2:], [(23 + 15, "met")])
        self.assertEqual(was, {})

    def test_an_app_that_keeps_it_exactly_is_never_called_out(self):
        """Forty days at the allowed share, busy and quiet; and one that fails for ten minutes is."""
        for per_minute, seed in ((60, 1), (3, 2), (0.2, 3)):
            rnd, sums, said = random.Random(seed), [(0, 0)], []
            for _ in range(20 * 1440):
                n = sum(rnd.random() < per_minute / 60 for _ in range(60)) if per_minute < 10 else per_minute
                bad = sum(rnd.random() < 0.01 for _ in range(n))
                sums.append((sums[-1][0] + bad, sums[-1][1] + n))
            for t in range(1, len(sums)):
                now = {m: tuple(a - b for a, b in zip(sums[t], sums[max(0, t - m)])) for m in rule.SPANS}
                if now[1440][0] and rule.judge(now, 0.01, tail)[0] == "burning":
                    said.append(t)
            self.assertEqual(said, [], f"{per_minute} a minute")


class Declared(unittest.TestCase):
    def test_what_may_be_declared(self):
        self.assertEqual(objectives.violations({}), [])
        self.assertEqual(objectives.violations({"slo_error_rate": 0.01, "slo_p95_ms": 800}), [])
        for bad in ({"slo_error_rate": 0}, {"slo_error_rate": 0.5}, {"slo_error_rate": True}, {"slo_error_rate": "1%"}, {"slo_p95_ms": 9}, {"slo_p95_ms": 0.8}, {"slo_p95_ms": 120001}):
            self.assertEqual((len(objectives.violations(bad)), objectives.goals(bad)), (1, {}), bad)
        self.assertEqual(objectives.goals({"slo_error_rate": 0.02, "slo_p95_ms": 500}), {"errors": 0.02, "speed": 500})

    def test_it_is_known_and_changes_no_other_release(self):
        for key in objectives.GOALS.values():
            self.assertIn(key, knownkeys.ENV)
            self.assertNotIn(key, lifecycle.dm.pctl.ENV_DEFAULTS)
        self.assertTrue({"objective.breached", "objective.met"} <= set(notify.EVENTS))


class Watched(lifecycle.Sim):
    HOST = "shop.test.example"

    def setUp(self):
        super().setUp()
        self.t, self.store, self.spans = 1_800_000_000.0, {"v": 2}, []
        self.told = []
        event = self.ctx.event
        self.ctx.event = lambda kind, **kv: (self.told.append((kind, kv)), event(kind, **kv))
        for name, new in (("now", lambda: self.t), ("signals_store", lambda ctx, minutes: (self.spans.append(minutes), self.store)[1])):
            patch = mock.patch.object(self.pctl, name, new)
            patch.start()
            self.addCleanup(patch.stop)

    def begin(self, **envc):
        self.release(V1, **envc)
        self.deploy(V1)
        self.host = next(iter(self.pctl.routes_table(self.ctx)[f"{APP}/{ENV}"]["hosts"]))
        self.told.clear()

    def minutes(self, n, ok=20, bad=0, slow=0, look=True, host=None, release="a" * 64):
        for _ in range(n):
            self.t += 60
            intel.fold_requests(self.store, [{"host": host or self.host, "release": release, "status": s, "ms": ms, "ts": self.t - 1}
                                             for s, ms, k in ((200, 40, ok), (502, 40, bad), (200, 900, slow)) for _ in range(k)])
            if look:
                objectives.look(self.pctl, self.ctx)
        return [(k, kv["objective"]) for k, kv in self.told if k.startswith("objective.")]

    def test_an_app_that_promises_nothing_is_not_looked_at(self):
        self.begin()
        self.minutes(3, bad=20)
        self.assertEqual((self.spans, self.told), ([], []))
        self.assertIsNone(objectives.row(self.pctl, self.ctx, self.pctl.stored_spec(self.ctx, APP, ENV, V1)))
        self.assertIn("no app has an objective", objectives.human(objectives.status(self.pctl, self.ctx)))

    def test_a_breach_from_its_beginning_to_its_end(self):
        self.begin(slo_error_rate=0.01, slo_p95_ms=800)
        self.assertEqual(self.minutes(60), [])
        self.assertEqual(self.minutes(3, ok=10, bad=10), [], "three minutes of it are not yet three times what a day may have")
        self.assertEqual(self.minutes(1, ok=10, bad=10), [("objective.breached", "errors")])
        self.assertIn("in the last day", self.told[-1][1]["why"])
        self.assertEqual(self.minutes(26, ok=10, bad=10), [("objective.breached", "errors")] * 2, "and once more when it goes at full speed")
        kv = self.told[-1][1]
        self.assertIn("in the last hour; 1 % may (slo_error_rate)", kv["why"])
        self.assertEqual((kv["app"], kv["env"], kv["minutes"]), (APP, ENV, 60))
        title, text, prio = notify.message({"event": "objective.breached", **kv})
        self.assertEqual((title, prio), ("An app does not keep its objective", "high"))
        self.assertIn("requests failed", text)
        (r,) = objectives.status(self.pctl, self.ctx)
        self.assertTrue(r["goals"]["errors"]["breached"] and not r["goals"]["speed"]["breached"] and r["current"])
        self.assertIn("BROKEN since", objectives.human([r]))
        self.assertEqual([f["severity"] for f in objectives.findings(self.pctl, self.ctx)], ["medium"])
        doc = openmetrics.Doc()
        openmetrics._up(self.pctl, self.ctx, doc, {"docker": True, "proxy": True, "apps": [{"app": APP, "env": ENV, "release": V1, "containers": []}]})
        text = doc.text()
        self.assertIn('objective="errors"} 1', text)
        self.assertIn('objective="speed"} 0', text)
        self.assertEqual(self.minutes(180)[2:], [("objective.met", "errors")], "not at the first good minute, and once")
        self.assertEqual(objectives.findings(self.pctl, self.ctx), [])
        self.t += objectives.OLD + 1
        self.assertFalse(objectives.status(self.pctl, self.ctx)[0]["current"])
        self.assertIn("which is too long ago", objectives.human(objectives.status(self.pctl, self.ctx)))

    def test_slow_answers_break_the_other_one(self):
        self.begin(slo_error_rate=0.01, slo_p95_ms=750)
        self.minutes(60)
        self.assertEqual(set(self.minutes(60, ok=0, slow=20)), {("objective.breached", "speed")})
        self.assertIn("took longer than 750 ms", self.told[-1][1]["why"])

    def test_it_is_said_again_once_a_day_and_not_about_another_promise(self):
        self.begin(slo_error_rate=0.01)
        self.assertEqual(self.minutes(1440 + 40, ok=3, bad=1), [("objective.breached", "errors")] * 2, "at its beginning, at full speed already, and a day later")
        rec = objectives.read(self.ctx, APP, ENV)
        rec["goals"]["errors"]["goal"] = 0.2                       # as if it had been another one until now
        self.pctl.write_atomic(self.ctx.env_dir(APP, ENV) / objectives.STATE, json.dumps(rec))
        self.assertEqual(self.minutes(1, ok=3, bad=1)[-1], ("objective.breached", "errors"))
        self.assertEqual(len(self.told), 3)

    def test_one_that_is_nearly_over_is_not_announced_again(self):
        self.begin(slo_error_rate=0.01)
        self.minutes(20, ok=10, bad=10)
        rec = objectives.read(self.ctx, APP, ENV)
        rec["goals"]["errors"]["breach"]["told"] = self.t - objectives.AGAIN - 60
        self.pctl.write_atomic(self.ctx.env_dir(APP, ENV) / objectives.STATE, json.dumps(rec))
        self.told.clear()
        with mock.patch.object(rule, "judge", lambda *a: ("fine", {})):
            self.assertEqual(self.minutes(3), [])
        self.assertEqual(self.minutes(1, ok=0, bad=20), [("objective.breached", "errors")], "when it goes on after all")

    def test_only_its_own_names_count_whichever_release_answered(self):
        self.begin(slo_error_rate=0.01)
        self.minutes(60, host="another.test.example", bad=20)
        self.assertEqual(self.told, [])
        self.minutes(30, ok=0, bad=10, release="b" * 64)
        self.assertEqual([kv["minutes"] for _, kv in self.told], [60])

    def test_a_record_that_somebody_wrote_into_decides_nothing(self):
        self.begin(slo_error_rate=0.01)
        path = self.ctx.env_dir(APP, ENV) / objectives.STATE
        for junk in ("[]", "{", '{"goals": []}', '{"goals": {"errors": 3}}', '{"goals": {"errors": {"goal": 0.01, "breach": {"since": "x"}}}}',
                     '{"goals": {"errors": {"goal": 0.01, "breach": {"since": 1, "minutes": 7, "bad": 1, "of": 1}}}}', '{"at": "x", "goals": {"errors": {"goal": 0.01, "breach": {"since": 1, "minutes": 60, "bad": 1, "of": 0}}}}'):
            path.write_text(junk)
            self.assertFalse(objectives.status(self.pctl, self.ctx)[0]["goals"]["errors"]["breached"], junk)
            self.assertEqual(self.minutes(1), [], junk)

    def test_the_record_goes_with_the_promise(self):
        self.begin(slo_error_rate=0.01)
        self.minutes(1)
        path = self.ctx.env_dir(APP, ENV) / objectives.STATE
        self.assertTrue(path.exists())
        with mock.patch.object(objectives, "goals", lambda envc: {}):
            objectives.look(self.pctl, self.ctx)
        self.assertFalse(path.exists())

    def test_a_release_with_a_bad_one_is_refused(self):
        spec = self.release(V1, slo_error_rate=0.01) or self.pctl.load_release(self.ctx, APP, ENV, V1)
        for envc, n in (({}, 0), ({"slo_error_rate": 7}, 1), ({"slo_error_rate": 7, "slo_p95_ms": 0}, 2)):
            v = manifest.check_policy(self.pctl, self.ctx, APP, {"route_service": "web", "port": 8080, "health_path": "/"}, {**self.pctl.ENV_DEFAULTS, "secrets_for": [], "hosts": [], **envc}, spec["compose"])
            self.assertEqual(len([x for x in v if x.startswith("slo_")]), n, v)


if __name__ == "__main__":
    unittest.main()
