"""A pass that takes longer than the limit of its unit, because what it carries out may (pctl/unittime.py, R14-338): what systemd is asked for,
and when. The gate has the same on a server, with a real unit (poc/crash-guest.py commands)."""
import os
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(ROOT / "tests" / "unit"))

import autodeploy  # noqa: E402
import builder  # noqa: E402
import dockerask  # noqa: E402
import pctl  # noqa: E402
import services  # noqa: E402
import standby  # noqa: E402
import turns  # noqa: E402
import unittime  # noqa: E402
from test_builder import ctx_in, job  # noqa: E402
from test_units import unit  # noqa: E402

HALF_AN_HOUR = 1800
EACH = 300 + HALF_AN_HOUR                    # a deploy, an app at the server's start, a minute of a stream


class Asked(unittest.TestCase):
    """The test is systemd: it has the socket that a unit names (entry.py hands its name on)."""

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.dir = Path(t.name)
        self.listen(str(self.dir / "notify"))
        p = mock.patch.object(unittime, "_asked", float("-inf"))
        p.start()
        self.addCleanup(p.stop)

    def listen(self, name: str) -> None:
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.addCleanup(self.s.close)
        self.s.bind("\0" + name[1:] if name.startswith("@") else name)
        p = mock.patch.dict(os.environ, {"PAAS_NOTIFY_SOCKET": name})
        p.start()
        self.addCleanup(p.stop)

    def told(self, wait: float = 0) -> list[int]:
        """The seconds it was asked for since the last look; `wait`: until there is a first."""
        self.s.settimeout(wait or 0.001)
        out = []
        while True:
            try:
                what, _, usec = self.s.recv(4096).decode().partition("=")
            except TimeoutError:
                return out
            self.assertEqual(what, "EXTEND_TIMEOUT_USEC")
            out.append(int(usec) // 1_000_000)
            self.s.settimeout(0.001)

    def test_what_is_long_has_its_time_and_half_an_hour_after_it(self):
        unittime.allow(3600)
        unittime.allow()
        unittime.allow(299)
        self.assertEqual(self.told(), [3600 + HALF_AN_HOUR, EACH])
        self.listen(f"@paas-test-{os.getpid()}")                    # systemd has had such a name too
        unittime.allow(600.5)
        self.assertEqual(self.told(), [600 + HALF_AN_HOUR])

    def test_where_nobody_listens_nothing_happens(self):
        for env in ({"PAAS_NOTIFY_SOCKET": str(self.dir / "gone")}, {"PAAS_NOTIFY_SOCKET": ""}):
            with mock.patch.dict(os.environ, env):
                unittime.allow(3600)
        with mock.patch.dict(os.environ):
            del os.environ["PAAS_NOTIFY_SOCKET"]                         # a person's shell
            unittime.allow(3600)
        self.assertEqual(self.told(), [])

    def test_a_command_that_names_a_long_time_has_it(self):
        pctl.run(["true"], timeout=3600)
        self.assertEqual(self.told(), [3600 + HALF_AN_HOUR])
        pctl.run(["true"], timeout=unittime.LONG)
        self.assertEqual(self.told(), [EACH])
        for short in ({"timeout": unittime.LONG - 1}, {}):
            pctl.run(["true"], **short)
        with dockerask.patience(["docker", "ps"], 3600):            # a question
            pass
        self.assertEqual(self.told(), [])

    def test_it_is_asked_before_the_command_begins(self):
        with mock.patch.object(pctl.subprocess, "run", side_effect=lambda *a, **kw: self.assertEqual(self.told(), [900 + HALF_AN_HOUR]) or mock.Mock(returncode=0)) as ran:
            pctl.run(["docker", "pull", "-q", "x"], timeout=900)
        ran.assert_called_once()

    def test_a_stream_goes_on_for_as_long_as_it_gets_on(self):
        rows = ["head", "-c", str(3 << 20), "/dev/zero"]             # read a MiB at a time
        end = [600 + HALF_AN_HOUR]                                  # the indexes come last
        with mock.patch.object(unittime, "EVERY", 0):
            self.assertEqual(services._pipe(rows, ["wc", "-c"], timeout=600)[1:], (3 << 20, b"3145728\n"))
        self.assertEqual(self.told(), [EACH] * 3 + end)
        with mock.patch.object(unittime, "_asked", float("-inf")):
            services._pipe(rows, ["wc", "-c"], timeout=600)
            self.assertEqual(self.told(), [EACH, *end], "once a minute is enough")

    def test_each_build_of_a_queue_has_its_own_time(self):
        """R14-339: one run of the unit builds them all, and its four hours were for all of them."""
        ctx = ctx_in(self.dir)
        with mock.patch.object(builder, "source_tar", side_effect=builder.BuildError("far enough")), \
                mock.patch.object(builder, "isolation", lambda c: "container"), mock.patch.object(builder, "ctr_stop"):
            for minutes in (180, 30):
                self.assertEqual(builder.build(pctl, ctx, job(build_timeout=minutes))["state"], "failed")
        self.assertEqual(self.told(), [2 * 180 * 60 + HALF_AN_HOUR, 2 * 30 * 60 + HALF_AN_HOUR], "the check stage and the build have it each")

    def test_what_is_started_past_pctls_own_run_has_it_too(self):
        """R14-339: two images of half an hour each were more than the pass that fetches them had."""
        ctx = ctx_in(self.dir)
        with mock.patch("subprocess.run", return_value=mock.Mock(returncode=0, stdout="", stderr=b"")):
            autodeploy._docker(["pull", "x"])
            autodeploy._git(ctx, "fetch", timeout=900)
            autodeploy._git(ctx, "ls-remote", timeout=45)
            self.assertEqual(self.told(), [1800 + HALF_AN_HOUR, 900 + HALF_AN_HOUR])
            standby._piped(["tar"], Path(__file__), 6 * 3600)
        self.assertEqual(self.told(), [6 * 3600 + HALF_AN_HOUR])

    def test_who_waits_for_the_lock_may_wait_and_has_its_own_time_after_that(self):
        def hold():
            return turns.hold(self.dir / "pctl.lock", 0o600, True, lambda *a, **kw: None)

        def second():
            with hold():
                pass
        with hold():
            self.assertEqual(self.told(), [], "nobody had it")
            t = threading.Thread(target=second)
            t.start()
            self.assertEqual(self.told(wait=10), [turns.HELD + HALF_AN_HOUR])
        t.join()
        self.assertEqual(self.told(), [EACH])


class Units(unittest.TestCase):
    def test_every_unit_with_work_that_can_be_long_listens(self):
        short = []
        for f in sorted((ROOT / "host" / "systemd").glob("paas-*.service")):
            c = unit(f)
            if c.get("Service", "Type", fallback="simple") != "oneshot" or not c.get("Service", "ExecStart").split()[0].endswith("/pctl"):
                continue
            if c.get("Service", "NotifyAccess", fallback="") != "main":
                short.append(f.name)
        self.assertEqual(short, ["paas-jobs.service", "paas-registry-fence.service"],         # they begin no long work: a minute or two in all
                         "a unit that carries out what has a limit of its own needs NotifyAccess=main")


if __name__ == "__main__":
    unittest.main()
