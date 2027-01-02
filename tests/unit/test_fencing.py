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
    """A Docker with state: containers by id with labels, a status and a restart policy. `ps_fails` makes every
    listing fail; `unkillable` ids stay running after a kill; `resurrect` ids come back after a kill unless their
    restart policy was turned off (what dockerd does at its own start)."""
    PctlError = RuntimeError

    def __init__(self):
        self.calls = []
        self.write_atomic, self.iso = pctl.write_atomic, pctl.iso
        self.c = {"aaa": {"label": "paas.app", "status": "running", "restart": "unless-stopped"},
                  "bbb": {"label": "paas.app", "status": "running", "restart": "unless-stopped"},
                  "ccc": {"label": "paas.stateful", "status": "running", "restart": "unless-stopped"},
                  "ddd": {"label": "other", "status": "running", "restart": "always"}}
        self.ps_fails = False
        self.unkillable: set[str] = set()

    def run(self, argv, check=True, timeout=None):
        self.calls.append(argv)
        out, rc = "", 0
        if argv[:3] == ["docker", "ps", "-aq"]:
            if self.ps_fails:
                return types.SimpleNamespace(returncode=1, stdout="", stderr="Cannot connect to the Docker daemon")
            filt = [argv[i + 1] for i, x in enumerate(argv) if x == "--filter"]
            want_label = [x.split("=", 1)[1] for x in filt if x.startswith("label=")]
            want_status = [x.split("=", 1)[1] for x in filt if x.startswith("status=")]
            out = "\n".join(i for i, c in sorted(self.c.items()) if all(c["label"] == w for w in want_label)
                            and all(c["status"] == w for w in want_status))
        elif argv[:4] == ["docker", "inspect", "--type", "container"]:
            known = [i for i in argv[6:] if i in self.c]
            out = "\n".join(f"{i} {self.c[i]['restart']}" for i in known)
            if len(known) != len(argv[6:]):
                return types.SimpleNamespace(returncode=1, stdout=out, stderr="Error: No such object")
        elif argv[:2] == ["docker", "update"]:
            for i in argv[4:]:
                self.c[i]["restart"] = argv[3]
        elif argv[:2] == ["docker", "kill"]:
            for i in argv[2:]:
                if i not in self.unkillable:
                    self.c[i]["status"] = "exited"
        return types.SimpleNamespace(returncode=rc, stdout=out, stderr="")

    def dockerd_restart(self):
        for c in self.c.values():
            if c["restart"] in ("always", "unless-stopped"):
                c["status"] = "running"

    def running(self):
        return sorted(i for i, c in self.c.items() if c["status"] == "running" and c["label"] != "other")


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
        self.assertEqual(rec["state"], "confirmed")
        upd = [c for c in self.p.calls if c[:2] == ["docker", "update"]][0]
        kill = [c for c in self.p.calls if c[:2] == ["docker", "kill"]][0]
        self.assertEqual(upd[:4], ["docker", "update", "--restart", "no"])     # dockerd may not bring them back
        self.assertEqual(sorted(kill[2:]), ["aaa", "bbb", "ccc"])                # killed: a grace period is time to write
        self.assertEqual(self.p.running(), [])
        self.assertEqual(self.p.c["ddd"]["status"], "running")                   # not the platform's: left alone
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
        """Nor where the timers cannot: /etc is read-only in every one of their units (ProtectSystem=full), and up to 0.26 the
        record was there, so a primary whose standby had taken over could not fence itself and went on serving."""
        home = self.ctx.state.with_name(self.ctx.state.name + "-standby")
        self.assertEqual(fencing.lease_path(self.ctx), home / "lease.json")
        self.assertEqual(home.stat().st_mode & 0o777, 0o700)

    def test_a_record_of_an_older_version_still_counts_and_goes_with_the_fence(self):
        old = self.t / "etc" / "keys" / "standby" / "fenced.json"
        old.parent.mkdir(parents=True, exist_ok=True)
        old.write_text(json.dumps({"state": "confirmed", "why": "lease expired"}))
        self.assertEqual(fencing.fenced(self.ctx)["why"], "lease expired")
        self.assertTrue(fencing.check(self.p, self.ctx))                 # enforced again, and written where a timer can
        self.assertEqual(fencing.fenced_path(self.ctx).parent.name, self.ctx.state.name + "-standby")
        fencing.unfence(self.p, self.ctx, "UNFENCE", ship=lambda: {"heartbeat": True})
        self.assertIsNone(fencing.fenced(self.ctx))
        self.assertFalse(old.exists())

    def test_a_fence_that_cannot_be_written_down_stops_everything_all_the_same(self):
        fencing.set_lease(self.p, self.ctx, 600)
        self.clock[0] += 10_000
        real = self.p.write_atomic

        def full(path, *a, **kw):
            if path.name == "fenced.json":
                raise OSError(30, "Read-only file system")
            return real(path, *a, **kw)
        with mock.patch.object(self.p, "write_atomic", full):
            rec = fencing.check(self.p, self.ctx)
        self.assertEqual(rec["state"], "attempted")
        self.assertIn("could not be written down", rec["error"])
        self.assertEqual(self.p.running(), [])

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

    def lifted(self) -> dict:
        return fencing.unfence(self.p, self.ctx, "UNFENCE", ship=lambda: {"heartbeat": True})

    def test_what_is_lifted_starts_again_by_itself_as_before(self):
        """The fence takes every restart policy: an app whose container then crashed would have stayed down for good."""
        self.p.c["bbb"]["restart"] = "always"
        self.p.c["eee"] = {"label": "paas.app", "status": "running", "restart": "no"}           # a command that runs once
        fencing.set_lease(self.p, self.ctx, 600)
        self.clock[0] += 10_000
        for _ in range(3):                                                                      # the last one finds "no" everywhere
            self.assertEqual(fencing.check(self.p, self.ctx)["state"], "confirmed")
            self.p.c.setdefault("fff", {"label": "paas.app", "status": "running", "restart": "unless-stopped"})     # started by hand
        self.assertEqual({i: c["restart"] for i, c in self.p.c.items()}, {"aaa": "no", "bbb": "no", "ccc": "no", "ddd": "always", "eee": "no", "fff": "no"})
        self.assertNotIn("restart policy", self.lifted()["note"])
        self.assertEqual({i: c["restart"] for i, c in self.p.c.items()},
                         {"aaa": "unless-stopped", "bbb": "always", "ccc": "unless-stopped", "ddd": "always", "eee": "no", "fff": "unless-stopped"})

    def test_one_that_did_not_get_its_policy_back_is_named(self):
        fencing.set_lease(self.p, self.ctx, 600)
        self.clock[0] += 10_000
        fencing.check(self.p, self.ctx)
        real = self.p.run

        def run(argv, **kw):
            if argv[:4] == ["docker", "update", "--restart", "unless-stopped"]:
                self.p.c["aaa"]["restart"] = "unless-stopped"                                    # the others are refused
                raise OSError("Docker went away")
            return real(argv, **kw)
        self.p.run = run
        self.assertRegex(self.lifted()["note"], r"2 container\(s\) did not get their restart policy back .* bbb ccc\)")
        self.assertIsNone(fencing.fenced(self.ctx), "the fence is lifted all the same")

    def test_the_heartbeat_tells_the_standby_how_long_to_wait(self):
        self.assertEqual(fencing.required_silence({}, sb.STALE_HEARTBEAT), sb.STALE_HEARTBEAT)
        self.assertEqual(fencing.required_silence({"lease_seconds": 600}, sb.STALE_HEARTBEAT), 600 + fencing.LEASE_MARGIN)
        self.assertEqual(fencing.required_silence({"lease_seconds": 5}, sb.STALE_HEARTBEAT), sb.STALE_HEARTBEAT)


class FenceStates(Lease):
    """P0 fencing review (0.24): a fence record is never more than what Docker was seen to do. 0.23 wrote the marker,
    listed containers with check=False, and recorded "fenced" even when Docker did not answer; every later check
    returned the marker without looking again."""

    def expire(self):
        fencing.set_lease(self.p, self.ctx, 600)
        self.clock[0] += 601

    def test_docker_not_answering_is_attempted_not_fenced_and_is_retried(self):
        self.p.ps_fails = True
        self.expire()
        rec = fencing.check(self.p, self.ctx)
        self.assertEqual(rec["state"], "attempted")
        self.assertIn("Cannot connect", rec["error"])
        self.assertIn("standby.fence_unconfirmed", [k for k, _ in self.ctx.events])
        self.assertNotIn("standby.fenced", [k for k, _ in self.ctx.events])
        self.p.ps_fails = False                                       # the next check (a minute later) does the work
        rec = fencing.check(self.p, self.ctx)
        self.assertEqual((rec["state"], self.p.running()), ("confirmed", []))
        self.assertEqual(rec["attempts"], 2)

    def test_one_that_docker_is_starting_again_is_killed_too(self):
        """Between two crashes a container is "restarting", not "running": it writes again a second later."""
        self.p.c["bbb"]["status"] = "restarting"
        self.expire()
        rec = fencing.check(self.p, self.ctx)
        self.assertEqual((rec["state"], self.p.c["bbb"]["status"]), ("confirmed", "exited"))

    def test_a_fence_record_that_cannot_be_read_is_a_fence(self):
        fencing.set_lease(self.p, self.ctx, 600)
        for text in ("", "[]", "{half"):
            with self.subTest(text):
                fencing.fenced_path(self.ctx).parent.mkdir(parents=True, exist_ok=True)
                fencing.fenced_path(self.ctx).write_text(text)
                self.p.c["aaa"].update(status="running", restart="always")
                self.assertEqual(fencing.check(self.p, self.ctx)["state"], "confirmed")
                self.assertEqual(self.p.running(), [])

    def test_a_container_that_survives_the_kill_is_failed_with_its_id(self):
        self.p.unkillable = {"bbb"}
        self.expire()
        rec = fencing.check(self.p, self.ctx)
        self.assertEqual((rec["state"], rec["running"]), ("failed", ["bbb"]))
        self.assertNotIn("confirmed_at", rec)

    def test_a_fenced_server_kills_again_what_came_back(self):
        """A container started after the fence (by hand, or by dockerd from a policy the update did not change) is
        killed by the next check; 0.23's check returned the marker and looked no further."""
        self.expire()
        self.assertEqual(fencing.check(self.p, self.ctx)["state"], "confirmed")
        self.p.c["aaa"]["status"] = "running"                         # `docker start` by someone
        rec = fencing.check(self.p, self.ctx)
        self.assertEqual((rec["state"], self.p.running()), ("confirmed", []))
        self.p.dockerd_restart()                                      # policies were set to no: nothing comes back
        self.assertEqual(self.p.running(), [])

    def test_the_decision_is_on_disk_before_docker_is_asked(self):
        self.expire()
        seen = []
        real = self.p.run

        def run(argv, **kw):
            seen.append((argv[:2], (fencing.fenced(self.ctx) or {}).get("state")))
            return real(argv, **kw)
        self.p.run = run
        fencing.check(self.p, self.ctx)
        self.assertEqual({state for _, state in seen[:2]}, {"requested"})
        self.assertIn(["docker", "ps"], [cmd for cmd, _ in seen])

    def test_an_unreadable_fence_record_still_fences(self):
        self.expire()
        fencing.check(self.p, self.ctx)
        fencing.fenced_path(self.ctx).write_text("{")
        self.p.c["aaa"]["status"] = "running"
        rec = fencing.check(self.p, self.ctx)
        self.assertTrue(rec)
        self.assertEqual(self.p.running(), [])

    def test_the_lease_starts_when_the_heartbeat_left(self):
        """The standby counts from the landing; a primary that renews after rsync returned (0.23) wrote on for as
        long as rsync took past the standby's deadline. A renewal is dated to the stamp taken before sending."""
        fencing.set_lease(self.p, self.ctx, 600)
        sent = fencing.stamp()
        self.clock[0] += 110                                          # rsync took 110 s to return
        fencing.renewed(self.p, self.ctx, sent=sent)
        self.clock[0] += 600 - 110 + 1                                 # 601 s after it left
        self.assertFalse(fencing.lease_state(self.ctx)["valid"])

    def test_a_stamp_from_an_earlier_boot_renews_nothing(self):
        fencing.set_lease(self.p, self.ctx, 600)
        sent = fencing.stamp()
        self.boot[0] = "boot-2"
        before = fencing.lease_path(self.ctx).read_text()
        fencing.renewed(self.p, self.ctx, sent=sent)
        self.assertEqual(fencing.lease_path(self.ctx).read_text(), before)


class FencedNow(unittest.TestCase):
    """pctl.fenced_now gates watchdog, boot and deploy. 0.23 caught every exception and answered None ("may write")."""

    def setUp(self):
        self.t = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.t, True)
        (self.t / "etc" / "keys").mkdir(parents=True)
        self.ctx = types.SimpleNamespace(p={"age_identity": str(self.t / "etc" / "keys" / "host.agekey")},
                                         state=self.t / "state", events=[])
        self.ctx.event = lambda kind, **kv: self.ctx.events.append((kind, kv))

    def test_no_standby_paired_is_not_fenced(self):
        self.assertIsNone(pctl.fenced_now(self.ctx))

    def test_an_unreadable_standby_configuration_does_not_write(self):
        (self.t / "etc" / "standby.json").write_text("{not json")
        rec = pctl.fenced_now(self.ctx)
        self.assertEqual(rec["state"], "unknown")
        self.assertIn("cannot be determined", rec["why"])

    def test_a_check_that_raises_does_not_write(self):
        (self.t / "etc" / "standby.json").write_text(json.dumps({"host": "203.0.113.9", "lease_seconds": 600}))
        with mock.patch.object(fencing, "check", side_effect=RuntimeError("boom")):
            rec = pctl.fenced_now(self.ctx)
        self.assertEqual(rec["state"], "unknown")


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
        with mock.patch.object(fencing, "CHECK_FOR", 0), self.assertRaisesRegex(fencing.FenceError, "check exited 3"):
            fencing.fence_other(self.p, self.ctx)
        fencing.set_fence_command(self.p, self.ctx, [ok, "vps-1"], [ok])
        self.assertEqual(fencing.fence_other(self.p, self.ctx)["outcome"], "confirmed")
        fencing.set_fence_command(self.p, self.ctx, [ok, "vps-1"])
        self.assertEqual(fencing.fence_other(self.p, self.ctx)["outcome"], "unconfirmed")   # nothing read the result
        fencing.set_fence_command(self.p, self.ctx, [])
        self.assertEqual(fencing.level(self.ctx, {"lease_seconds": 600}), "lease")
        self.assertEqual(fencing.level(self.ctx, {}), "none")


if __name__ == "__main__":
    unittest.main()
