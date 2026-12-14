"""Fencing for the warm standby (pctl/fencing.py, Review #8 R8-10): the lease the primary renews with every heartbeat,
what it does when the lease runs out, who may lift the fence, and the standby's fence command."""
from __future__ import annotations

import json
import shutil
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "pctl"))
import fencing  # noqa: E402
import pctl  # noqa: E402
import standby as sb  # noqa: E402


class P:
    def __init__(self):
        self.calls = []
        self.write_atomic, self.iso = pctl.write_atomic, pctl.iso

    def run(self, argv, check=True, timeout=None):
        self.calls.append(argv)
        out = ""
        if argv[:3] == ["docker", "ps", "-aq"]:
            out = {"label=paas.app": "aaa\nbbb", "label=paas.stateful": "ccc"}.get(argv[-1], "")
        return types.SimpleNamespace(returncode=0, stdout=out, stderr="")


class Lease(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.t, True)
        (self.t / "etc" / "keys").mkdir(parents=True)
        self.ctx = types.SimpleNamespace(p={"age_identity": str(self.t / "etc" / "keys" / "host.agekey")},
                                         state=self.t / "state", events=[])
        self.ctx.event = lambda kind, **kv: self.ctx.events.append((kind, kv))
        (self.t / "etc" / "standby.json").write_text(json.dumps({"host": "203.0.113.9", "port": 22}))
        self.p = P()
        self.clock = [1000.0]
        self.boot = ["boot-1"]
        for name, fn in (("_boottime", lambda: self.clock[0]), ("_boot_id", lambda: self.boot[0])):
            patcher = mock.patch.object(fencing, name, fn)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_off_by_default_and_bounded(self):
        self.assertEqual(fencing.lease_state(self.ctx), {"on": False})
        self.assertIsNone(fencing.check(self.p, self.ctx))
        with self.assertRaises(fencing.FenceError):
            fencing.set_lease(self.p, self.ctx, 30)

    def test_a_lease_not_renewed_in_time_stops_all_writers(self):
        fencing.set_lease(self.p, self.ctx, 600)
        self.assertTrue(fencing.lease_state(self.ctx)["valid"])
        self.clock[0] += 599
        self.assertIsNone(fencing.check(self.p, self.ctx))
        self.clock[0] += 2
        rec = fencing.check(self.p, self.ctx)
        self.assertIn("not renewed for 601 s", rec["why"])
        upd = [c for c in self.p.calls if c[:2] == ["docker", "update"]][0]
        kill = [c for c in self.p.calls if c[:2] == ["docker", "kill"]][0]
        self.assertEqual(upd[:4], ["docker", "update", "--restart", "no"])     # dockerd may not bring them back
        self.assertEqual(sorted(kill[2:]), ["aaa", "bbb", "ccc"])                # killed: a grace period is time to write
        self.clock[0] = 0                                                         # nothing undoes it by itself
        fencing.renewed(self.p, self.ctx)
        self.assertTrue(fencing.check(self.p, self.ctx))

    def test_a_renewal_from_an_earlier_boot_does_not_count(self):
        """Down for an unknown time: the lease must be renewed in this boot before anything writes."""
        fencing.set_lease(self.p, self.ctx, 600)
        self.boot[0] = "boot-2"
        self.clock[0] = 5.0
        st = fencing.lease_state(self.ctx)
        self.assertFalse(st["valid"])
        self.assertIn("before this server last started", st["why"])

    def test_the_lease_is_kept_where_the_broker_cannot_write(self):
        fencing.set_lease(self.p, self.ctx, 600)
        self.assertEqual(fencing.lease_path(self.ctx).parent, self.t / "etc" / "keys" / "standby")
        self.assertNotIn(str(self.ctx.state), str(fencing.lease_path(self.ctx)))

    def test_unfence_needs_the_standby_to_take_a_heartbeat(self):
        fencing.set_lease(self.p, self.ctx, 600)
        self.clock[0] += 10_000
        fencing.check(self.p, self.ctx)
        with self.assertRaisesRegex(fencing.FenceError, "type UNFENCE"):
            fencing.unfence(self.p, self.ctx, "yes")
        with self.assertRaisesRegex(fencing.FenceError, "may have been promoted"):
            fencing.unfence(self.p, self.ctx, "UNFENCE", ship=lambda: {"heartbeat": False})
        self.assertTrue(fencing.fenced(self.ctx))
        r = fencing.unfence(self.p, self.ctx, "UNFENCE", ship=lambda: {"heartbeat": True})
        self.assertFalse(r["fenced"])
        self.assertIsNone(fencing.check(self.p, self.ctx))

    def test_the_heartbeat_tells_the_standby_how_long_to_wait(self):
        self.assertEqual(fencing.required_silence({}, sb.STALE_HEARTBEAT), sb.STALE_HEARTBEAT)
        self.assertEqual(fencing.required_silence({"lease_seconds": 600}, sb.STALE_HEARTBEAT), 600 + fencing.LEASE_MARGIN)
        self.assertEqual(fencing.required_silence({"lease_seconds": 5}, sb.STALE_HEARTBEAT), sb.STALE_HEARTBEAT)


class FenceCommand(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.t, True)
        (self.t / "etc" / "keys").mkdir(parents=True)
        self.ctx = types.SimpleNamespace(p={"age_identity": str(self.t / "etc" / "keys" / "host.agekey")})
        self.p = P()

    def script(self, name, body):
        f = self.t / name
        f.write_text("#!/bin/sh\n" + body + "\n")
        f.chmod(0o755)
        return str(f)

    def test_only_an_absolute_executable(self):
        with self.assertRaises(fencing.FenceError):
            fencing.set_fence_command(self.p, self.ctx, ["poweroff-vps"])
        with self.assertRaises(fencing.FenceError):
            fencing.set_fence_command(self.p, self.ctx, [str(self.t / "missing")])

    def test_command_then_check_must_both_succeed(self):
        ok = self.script("off.sh", "echo off")
        bad = self.script("still-on.sh", "echo 'still running' >&2; exit 3")
        fencing.set_fence_command(self.p, self.ctx, [ok, "vps-1"], [bad])
        self.assertEqual(fencing.level(self.ctx, {}), "stonith")
        with self.assertRaisesRegex(fencing.FenceError, "check exited 3"):
            fencing.fence_other(self.p, self.ctx)
        fencing.set_fence_command(self.p, self.ctx, [ok, "vps-1"], [ok])
        self.assertTrue(fencing.fence_other(self.p, self.ctx)["fenced"])
        fencing.set_fence_command(self.p, self.ctx, [])
        self.assertEqual(fencing.level(self.ctx, {"lease_seconds": 600}), "lease")
        self.assertEqual(fencing.level(self.ctx, {}), "none")


if __name__ == "__main__":
    unittest.main()
