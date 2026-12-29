"""A directory of this server that was given to an app whose own user cannot use it is named (pctl/hostdirs.py)."""
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "pctl"))
import hostdirs  # noqa: E402

REMAP = 100000


class Closed(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name, "media")
        self.dir.mkdir()
        self.ctx = types.SimpleNamespace(host_uid=lambda n: REMAP + n, conf={"host_dirs": {"media": {}}},
                                         active=lambda a, e: {"release": "r1"})

    def spec(self, user="10001", read_only=False):
        return {"compose": {"services": {"web": {"user": user}}},
                "meta": {"route_service": "web", "host_dirs": [{"source": str(self.dir), "target": "/srv/media", "read_only": read_only}]}}

    def closed(self, mode: int, **kw):
        self.dir.chmod(mode)
        return [x["uid"] for x in hostdirs.closed(self.ctx, self.spec(**kw))]

    def test_who_may_write_and_who_may_read(self):
        with mock.patch.object(hostdirs.os, "stat", side_effect=lambda p: types.SimpleNamespace(
                st_uid=REMAP + 7, st_gid=REMAP + 8, st_mode=0o40000 | self.mode)):
            for self.mode, user, ro, want in ((0o755, "7", False, False), (0o755, "10001", False, True), (0o755, "10001", True, False),
                                              (0o750, "10001", True, True), (0o770, "10001:8", False, False), (0o750, "10001:8", False, True),
                                              (0o777, "10001", False, False), (0o077, "7", False, True), (0o700, "7:8", False, False)):
                got = hostdirs.closed(self.ctx, self.spec(user, ro))
                self.assertEqual([x["uid"] for x in got], [REMAP + int(user.split(":")[0])] if want else [], (oct(self.mode), user, ro))

    def test_what_is_not_known_is_not_judged(self):
        self.assertEqual(self.closed(0o700), [REMAP + 10001])
        self.assertEqual(self.closed(0o700, user=""), [], "the image's own user")
        self.assertEqual(self.closed(0o700, user="node"), [])
        with mock.patch.object(hostdirs.os, "listxattr", return_value=["system.posix_acl_access"]):
            self.assertEqual(self.closed(0o700), [], "an access list says more than the bits")
        self.dir.rmdir()
        self.assertEqual(hostdirs.closed(self.ctx, self.spec()), [], "its absence is refused elsewhere")

    def test_the_doctor_says_whose_it_has_to_be(self):
        p = types.SimpleNamespace(all_active=lambda c: [("shop", "production")], stored_spec=lambda *a: self.spec())
        f, = hostdirs.findings(p, self.ctx)
        self.assertEqual((f["severity"], f["subject"], f["actions"][0]["command"]), ("medium", "shop/production", f"chown {REMAP + 10001} {self.dir}"))
        self.assertIn(f"may not write to {self.dir}", f["observations"][0])
        p.stored_spec = lambda *a: self.spec(read_only=True)
        self.dir.chmod(0o700)
        self.assertEqual(hostdirs.findings(p, self.ctx)[0]["actions"][0]["command"], f"chmod o+rx {self.dir}")
        p.stored_spec = lambda *a: None                                      # a record that cannot be read is another finding
        self.assertEqual(hostdirs.findings(p, self.ctx), [])
        self.ctx.conf = {}
        p.all_active = None
        self.assertEqual(hostdirs.findings(p, self.ctx), [])


if __name__ == "__main__":
    unittest.main()
