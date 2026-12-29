"""Room for container networks (pctl/netroom.py): counted from Docker's pools and its networks, said by the doctor before
the last one is taken, and waited for by a release that found none."""
import json
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(ROOT / "tests" / "unit"))

import diagnose  # noqa: E402
import netroom  # noqa: E402
from test_failures import KEY, V1, V2, Failed  # noqa: E402

POOLS = [{"base": "172.30.0.0/16", "size": 24}]
SAID = 'failed to create network shop_default: Error response from daemon: could not find an available, non-overlapping IPv4 address pool among the defaults to assign to the network'


class Room(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.daemon = Path(t.name) / "daemon.json"
        self.pools(POOLS)
        self.taken = [f"172.30.{i}.0/24" for i in range(10)]
        self.rc = 0
        real = netroom.pieces
        m = mock.patch.object(netroom, "pieces", lambda: real(str(self.daemon)))
        m.start()
        self.addCleanup(m.stop)
        self.p = types.SimpleNamespace(run=self.run_, cached=lambda ctx, key, ttl, fn: fn())

    def pools(self, v) -> None:
        self.daemon.write_text(json.dumps({"default-address-pools": v}))

    def run_(self, cmd, **k):
        out = "\n".join(f"n{i}" for i in range(len(self.taken))) if cmd[2] == "ls" else " \n".join(self.taken)
        return subprocess.CompletedProcess(cmd, self.rc if cmd[2] == "ls" else 1, out, "")

    def test_what_is_left_is_what_overlaps_nothing(self):
        self.assertEqual(netroom.left(self.p), (246, 256))
        self.taken += ["172.17.0.0/16", "fd00::/64", "172.30.200.0/22", ""]
        self.assertEqual(netroom.left(self.p), (242, 256))

    def test_not_known_is_not_none_left(self):
        for v in ([], None, [{"base": "x", "size": 24}], [{"base": "10.0.0.0/8", "size": 30}], "x", [{"base": "172.30.0.0/16"}]):
            with self.subTest(v):
                self.pools(v)
                self.assertIsNone(netroom.left(self.p))
        self.daemon.unlink()
        self.assertIsNone(netroom.left(self.p))
        self.pools(POOLS)
        self.rc = 1
        self.assertIsNone(netroom.left(self.p))
        self.assertEqual(netroom.findings(self.p, None), [])

    def test_the_doctor_says_that_docker_lost_them_all(self):
        self.taken = []
        found, = netroom.findings(self.p, None)
        self.assertEqual((found["severity"], found["actions"][0]["command"]), ("critical", "reboot"))
        self.assertRegex(found["title"], "lost its networks: no app can be reached")

    def test_the_doctor_says_so_in_time(self):
        self.assertEqual(netroom.findings(self.p, None), [])
        for n, severity in ((232, "medium"), (233, "medium"), (251, "high"), (255, "critical"), (256, "critical")):
            self.taken = [f"172.30.{i}.0/24" for i in range(n)]
            with self.subTest(n):
                got = netroom.findings(self.p, None)
                self.assertEqual([f["severity"] for f in got], [severity] if n > 232 else [])


class Release(Failed):
    def test_a_release_waits_for_a_network_and_no_try_is_counted(self):
        self.free = 0
        self.faults.append((lambda c: "up" in c and any(V2[:12] in w for w in c),
                            lambda c: None if self.free else subprocess.CompletedProcess(c, 1, "", SAID)))
        with mock.patch.object(netroom, "left", lambda p: (self.free, 256)):
            self.assertIn("no container network is left: it is tried again by itself once there is room", self.reconcile(V2)["failed"][0])
            for _ in range(40):
                self.later(120)
                self.assertIn("no container network is left", self.reconcile()["waiting"][0])
            self.assertEqual((self.tried(), self.marker()["tries"]), (1, 0))
            self.assertServes(V1)
            self.free = 5
            self.assertEqual(self.reconcile()["deployed"], [KEY])
        self.assertSettled(V2)

    def test_it_has_a_name_of_its_own(self):
        got = diagnose.classify_failure(f"deploy failed: {SAID}\ncontainer shop-web-1 exited (1)", "shop", "production", stage="health")
        self.assertEqual(got["class"], "networks")


if __name__ == "__main__":
    unittest.main()
