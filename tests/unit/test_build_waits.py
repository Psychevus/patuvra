"""A push that waits for a build which does not start: why, and since when, is told where a person looks.

A server whose build setup failed tried it again every minute. "Queued for a build on this server" is what the status, Bridge
and the doctor said for as long as that took: the reason stood in the journal only. The same with too little memory or
disk for a build."""
import json
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import attention  # noqa: E402
import autodeploy as ad  # noqa: E402
import builder as bd  # noqa: E402
import pctl  # noqa: E402

COMMIT, TREE = "c" * 40, "d" * 40
CFG = {"source": "server", "branch": "main", "repo": "https://git.invalid/shop.git", "github": None, "envs": ["production"]}


class Waits(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp(prefix="build-waits-"))
        self.addCleanup(shutil.rmtree, self.t, True)
        (self.t / "platform.toml").write_text(
            f'[platform]\nstate_dir = "{self.t}/state"\nrun_dir = "{self.t}/run"\nrepo_dir = "{self.t}/repo"\ndomain = "x.test"\n'
            f'build_dir = "{self.t}/build"\nbuild_isolation = "container"\nbuild_disk_reserve_gb = 0\n')
        self.ctx = pctl.Ctx(self.t / "platform.toml")
        self.ctx.state.mkdir()
        self.events, self.setups, self.built, self.broken, self.free = [], [], [], "no route to the registry", 64000
        self.ctx.event = lambda kind, **k: self.events.append(kind)
        self.P = bd.Paths(self.ctx)
        self.enterContext(mock.patch.multiple(bd, setup_container=self.setup_, build=self.build_, stop=lambda ctx: None, kick_worker=lambda: None,
                                              mem_available_mb=lambda: self.free, tidy_caches=lambda *a, **k: None))
        self.enterContext(mock.patch.object(bd.brokeraccess, "share_build", lambda *a: None))
        self.enterContext(mock.patch.object(bd.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "", "")))
        self.enterContext(mock.patch.multiple(ad, branch_head=lambda *a: COMMIT, tree_of=lambda *a: (TREE, "x"), report=lambda *a: None))
        self.enterContext(mock.patch.object(pctl, "log"))

    def setup_(self, ctx, P, **k):
        self.setups.append(1)
        if self.broken:
            raise bd.BuildError(self.broken)
        P.ctr_meta.write_text("{}")

    def build_(self, pctl_, ctx, job, log_print=None, away=None):
        self.built.append(job["app"])
        self.assertFalse((ctx.state / bd.HELD).exists())                                          # nothing is said to wait while one runs
        return {"state": "ok", "sha": job["commit"]}

    def minute(self) -> dict:
        """What passes in one: autodeploy looks at the branch, the worker at the queue."""
        out = bd.work(pctl, self.ctx)
        self.rec = ad.check_app(pctl, self.ctx, "shop", CFG)
        return out

    def said(self, after: float) -> list[dict]:
        with mock.patch.object(pctl, "now", lambda: time.time() + after):
            return attention.held_builds(pctl, self.ctx)

    def held(self) -> dict:
        return json.loads((self.ctx.state / bd.HELD).read_text())

    def test_a_setup_that_fails_is_said_where_a_person_looks(self):
        self.minute()
        self.assertEqual((self.rec["state"], self.rec["detail"]), ("waiting-for-build", f"{COMMIT[:12]} is queued for a build on this server"))
        self.minute()
        self.assertIn("(no route to the registry)", self.rec["detail"])                         # up to 0.26: "queued", for ever
        self.assertEqual(self.said(60), [])                                                      # a minute is no news
        f, = self.said(attention.BUILD_WAITS + 60)
        self.assertEqual((f["severity"], f["observations"][0]), ("high", "waiting: shop"))
        self.assertIn("no route to the registry", f["observations"][1])
        self.assertEqual(f["actions"][0]["command"], "sudo pctl build setup")
        self.assertIn(f["title"], [x["title"] for x in self.all_findings()])

    def all_findings(self):
        with mock.patch.object(pctl, "now", lambda: time.time() + 3600):
            return attention.findings(pctl, self.ctx)

    def test_it_is_tried_again_after_ten_minutes_and_told_once(self):
        for _ in range(4):
            self.minute()
        self.assertEqual((len(self.setups), self.events), (1, ["build.setup_failed"]))
        since = self.held()["since"]
        self.later()
        self.minute()
        self.assertEqual((len(self.setups), self.events), (2, ["build.setup_failed"]))            # the same reason: no second alert
        self.assertEqual(self.held()["since"], since)
        self.broken = "another reason"
        self.later()
        self.minute()
        self.assertEqual(self.events, ["build.setup_failed"] * 2)
        self.assertIn("another reason", self.rec["detail"])

    def later(self) -> None:
        (self.ctx.state / bd.HELD).write_text(json.dumps({**self.held(), "tried": time.time() - bd.SETUP_RETRY - 1}))

    def test_a_push_that_comes_while_nothing_is_tried_is_told_too(self):
        self.minute()
        self.minute()
        bd.request(self.ctx, "blog", CFG, "e" * 40, TREE)
        bd.work(pctl, self.ctx)
        self.assertEqual(bd.queued(self.ctx, "blog")["note"], "no route to the registry")
        self.assertEqual(self.said(3600)[0]["observations"][0], "waiting: blog, shop")

    def test_it_ends_when_a_build_starts(self):
        self.minute()
        self.minute()
        self.broken = ""
        self.P.ctr_meta.write_text("{}")                                                         # an admin ran `pctl build setup`
        self.assertEqual(bd.work(pctl, self.ctx)["built"][0]["app"], "shop")
        self.assertEqual(self.said(3600), [])
        self.assertFalse((self.ctx.state / bd.HELD).exists())

    def test_too_little_memory_or_disk(self):
        self.P.make()
        self.P.ctr_meta.write_text("{}")
        self.free = 100
        self.minute()
        self.minute()
        f, = self.said(3600)
        self.assertRegex(f["observations"][1], r"a build needs \d+ MiB of free memory")
        self.assertEqual(f["actions"][0]["command"], "pctl build status")
        self.assertRegex(self.rec["detail"], r"waiting for \d+ MiB of free memory")
        self.free, self.ctx.p["build_disk_reserve_gb"] = 64000, 10 ** 9
        bd.work(pctl, self.ctx)
        self.assertIn("a build needs free disk space", self.said(3600)[0]["observations"][1])
        self.assertEqual(self.built, [])

    def test_what_waits_no_more_is_not_said(self):
        self.minute()
        self.minute()
        for f in self.P.queue.iterdir():                                                         # its app was removed
            f.unlink()
        self.assertEqual(self.said(3600), [])
        self.P.ctr_meta.write_text("{}")
        bd.work(pctl, self.ctx)
        self.assertFalse((self.ctx.state / bd.HELD).exists())

    def test_a_clock_that_was_ahead_hides_nothing(self):
        self.minute()
        self.minute()
        self.assertEqual(len(self.said(-3600)), 1)
        (self.ctx.state / bd.HELD).write_text('{"since": "?", "why": "x"}')
        self.assertEqual(len(self.said(0)), 1)

    def test_both_sides_mean_the_same_file(self):
        self.assertEqual(attention.HELD_BUILDS, bd.HELD)


if __name__ == "__main__":
    unittest.main()
