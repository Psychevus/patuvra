"""A Docker daemon that is there and never answers (R14-68): how long a question waits, and what is said without an answer."""
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "pctl"))

import dockerask  # noqa: E402
import pctl  # noqa: E402


class Patience(unittest.TestCase):
    def setUp(self):
        self.addCleanup(setattr, dockerask, "_silent", False)
        dockerask._silent = False

    def limit(self, *cmd, timeout=None):
        with dockerask.patience(list(cmd), timeout) as s:
            return s

    def test_a_question_is_not_waited_for_like_a_change(self):
        for q in (["ps", "-a"], ["inspect", "x"], ["volume", "ls", "-q"], ["network", "inspect", "n"], ["image", "inspect", "i"], ["info"]):
            self.assertEqual(self.limit("docker", *q), dockerask.FIRST, q)
        for c in (["run", "--rm", "x"], ["stop", "x"], ["pull", "-q", "x"], ["exec", "x", "ps"], ["volume", "create", "v"], ["network", "rm", "n"]):
            self.assertEqual(self.limit("docker", *c), dockerask.OTHERS, c)
            self.assertEqual(self.limit("docker", *c, timeout=30), 30, c)
        self.assertEqual(self.limit("restic", "snapshots"), dockerask.OTHERS)
        self.assertEqual(self.limit("docker", "version", timeout=20), 20)

    def test_after_one_without_an_answer_the_next_wait_less_until_one_is_answered(self):
        with self.assertRaises(dockerask.Silent), dockerask.patience(["docker", "ps", "-q"]):
            raise subprocess.TimeoutExpired(["docker", "ps", "-q"], 60)
        self.assertEqual(self.limit("docker", "stop", "x"), dockerask.OTHERS, "a change keeps its time, and says nothing about questions")
        with self.assertRaises(dockerask.Silent), dockerask.patience(["docker", "inspect", "x"]) as s:
            self.assertEqual(s, dockerask.AGAIN)
            raise subprocess.TimeoutExpired(["docker", "inspect", "x"], s)
        self.assertEqual(self.limit("docker", "ps"), dockerask.AGAIN)       # answered
        self.assertEqual(self.limit("docker", "ps"), dockerask.FIRST)

    def test_a_change_that_ran_out_of_time_is_not_a_silent_daemon(self):
        with self.assertRaises(subprocess.TimeoutExpired) as e, dockerask.patience(["docker", "pull", "x"]):
            raise subprocess.TimeoutExpired(["docker", "pull", "x"], 900)
        self.assertNotIsInstance(e.exception, dockerask.Silent)
        self.assertEqual(self.limit("docker", "ps"), dockerask.FIRST)


class Hung(unittest.TestCase):
    """`docker` on the PATH that takes the question and says nothing."""

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        docker = Path(t.name) / "docker"
        docker.write_text("#!/bin/sh\nexec sleep 60\n")
        docker.chmod(0o755)
        self.addCleanup(setattr, dockerask, "_silent", False)
        dockerask._silent = False
        for c in (mock.patch.dict("os.environ", {"PATH": f"{t.name}:/usr/bin:/bin"}), mock.patch.object(dockerask, "FIRST", 0.4),
                  mock.patch.object(dockerask, "AGAIN", 0.1)):
            c.start()
            self.addCleanup(c.stop)

    def test_run_ends_and_says_which_question(self):
        t0 = time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired) as e:
            pctl.container_running("web")
        self.assertRegex(str(e.exception), r"^Docker did not answer `docker inspect -f` within 0\.4 s$")
        self.assertLess(time.monotonic() - t0, 5)

    def test_status_and_the_routes_are_told_from_the_records(self):
        with tempfile.TemporaryDirectory() as td, mock.patch.object(pctl, "docker_answers", lambda: (False, "hangs")):
            conf = Path(td) / "platform.toml"
            conf.write_text(f'[platform]\nstate_dir = "{td}/state"\nrun_dir = "{td}/run"\nmemory_budget = "1g"\ndomain = "x.test"\n')
            ctx = pctl.Ctx(conf)
            st = pctl.status(ctx)
            self.assertEqual((st["docker"], st["proxy"], st["apps"]), (False, False, []))
            dockerask._silent = True                 # a question before this one had no answer: this one is not waited for long
            route = {"shop/production": {"hosts": ["shop.x.test"], "release": "a" * 64, "upstream": "shop-web-1:8080"}}
            self.assertEqual(pctl.with_addresses(ctx, route)["shop/production"]["upstream"], "shop-web-1:8080")


if __name__ == "__main__":
    unittest.main()
