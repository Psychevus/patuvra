"""The broker's own user reaches root's files through ACLs (A-BROKER-UID step 3, pctl/brokeraccess.py).

Run as root on a filesystem with POSIX ACLs (ext4, the gate VM's tmpfs): the checks act as a real other user
(setpriv to nobody:nogroup, whose group stands for paas-broker here) on files root wrote the way pctl writes them,
umask 0077 and 0600 modes included. Without root or ACLs the functional part is skipped and says why.
"""
import contextlib
import importlib.util
import io
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from contextlib import redirect_stdout
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import brokeraccess as ba  # noqa: E402
import safefs  # noqa: E402

NOBODY = 65534


def acl_ok(d: Path) -> bool:
    probe = d / ".acl-probe"                          # an ACL sets the mode's group bits: probe on a scratch entry
    probe.mkdir()
    try:
        os.setxattr(probe, ba.ACCESS, ba.access_acl(0o700, NOBODY, 5), follow_symlinks=False)
        return True
    except OSError:
        return False
    finally:
        probe.rmdir()


def as_other(*cmd: str) -> bool:
    """Run cmd as nobody:nogroup; True when it succeeded."""
    return subprocess.run(["setpriv", f"--reuid={NOBODY}", f"--regid={NOBODY}", "--clear-groups", *cmd],
                          capture_output=True).returncode == 0


class TheFormat(unittest.TestCase):
    def test_round_trip_in_the_kernels_order(self):
        es = [(ba.OTHER, 0, ba.UNDEFINED), (ba.NAMED_GROUP, 7, 900), (ba.USER_OBJ, 7, ba.UNDEFINED),
              (ba.MASK, 7, ba.UNDEFINED), (ba.GROUP_OBJ, 0, ba.UNDEFINED), (ba.NAMED_GROUP, 5, 100)]
        got = ba.decode(ba.encode(es))
        self.assertEqual([t for t, _p, _i in got], [ba.USER_OBJ, ba.GROUP_OBJ, ba.NAMED_GROUP, ba.NAMED_GROUP,
                                                    ba.MASK, ba.OTHER])
        self.assertEqual([i for t, _p, i in got if t == ba.NAMED_GROUP], [100, 900])
        with self.assertRaises(ValueError):
            ba.decode(b"\x01\x00\x00\x00")

    def test_an_existing_acl_keeps_its_own_entries(self):
        cur = [(ba.USER_OBJ, 6, ba.UNDEFINED), (ba.GROUP_OBJ, 4, ba.UNDEFINED), (ba.NAMED_GROUP, 4, 300),
               (ba.MASK, 6, ba.UNDEFINED), (ba.OTHER, 0, ba.UNDEFINED)]
        got = {(t, i): p for t, p, i in ba.decode(ba.access_acl(0o660, 900, 6, cur))}
        self.assertEqual(got[(ba.GROUP_OBJ, ba.UNDEFINED)], 4, "the owning group's entry, not the mask's bits")
        self.assertEqual(got[(ba.NAMED_GROUP, 300)], 4)
        self.assertEqual(got[(ba.NAMED_GROUP, 900)], 6)

    def test_safefs_widens_only_inside_a_shared_tree(self):
        with mock.patch.object(safefs, "SHARED", {Path("/var/lib/paas")}):
            self.assertEqual(safefs.widened("/var/lib/paas/x.json", 0o600), 0o660)
            self.assertEqual(safefs.widened("/var/lib/paas/k", 0o400), 0o440)
            self.assertEqual(safefs.widened("/var/lib/paas/d", 0o700, is_dir=True), 0o770)
            self.assertEqual(safefs.widened("/var/lib/paas/r.json", 0o644), 0o664)
            self.assertEqual(safefs.widened("/var/lib/paas-git/x", 0o600), 0o600)
            self.assertEqual(safefs.widened("/etc/paas/platform.toml", 0o600), 0o600)
        self.assertEqual(safefs.widened("/var/lib/paas/x.json", 0o600), 0o600, "nothing registered: as given")

    def test_without_an_acl_the_mode_is_as_given(self):
        """The group bits go to the owning group where no ACL holds them: a tree without ACLs keeps root's 0600."""
        with tempfile.TemporaryDirectory() as t:
            f = Path(t) / "x.json"
            with mock.patch.object(safefs, "SHARED", {Path(t)}):
                safefs.write_atomic(f, "{}", {Path(t)}, mode=0o600)
                self.assertEqual(stat.S_IMODE(f.stat().st_mode), 0o600)
                self.assertEqual(safefs.shared_mode(t, 0o700, is_dir=True), 0o700)
                self.assertEqual(safefs.shared_mode(f, 0o600, acl_of=t, default=True), 0o600)


class Widening(unittest.TestCase):
    def test_a_readable_tree_inside_a_shared_one_is_readable(self):
        shared, live = Path("/s"), Path("/s/caddy/live")
        with mock.patch.object(safefs, "SHARED", {shared}), mock.patch.object(safefs, "READABLE", {live}), \
                mock.patch.object(safefs, "EXCLUDED", set()):
            self.assertEqual(safefs.widened(live / "r.upstream", 0o600), 0o640, "read, not write")
            self.assertEqual(safefs.widened(live, 0o700, is_dir=True), 0o750)
            self.assertEqual(safefs.widened(shared / "x.json", 0o600), 0o660)


@unittest.skipUnless(os.geteuid() == 0 and shutil.which("setpriv"), "needs root and setpriv")
class AsAnotherUser(unittest.TestCase):
    def setUp(self):
        self.old_umask = os.umask(0o077)                  # pctl's own (cli.py)
        self.tmp = Path(tempfile.mkdtemp(dir="/var/tmp"))
        os.chmod(self.tmp, 0o711)
        if not acl_ok(self.tmp):
            self.skipTest(f"no POSIX ACLs on {self.tmp}")
        self.ctx = SimpleNamespace(state=self.tmp / "state", run=self.tmp / "run", build_root=self.tmp / "build",
                                   etc_dir=self.tmp / "etc")
        for d in (self.ctx.state / "apps" / "web" / "production", self.ctx.run, self.ctx.build_root / "records",
                  self.ctx.etc_dir / "keys" / "deploy", self.ctx.etc_dir / "integrations"):
            d.mkdir(parents=True)
        os.chmod(self.ctx.build_root, 0o711)
        (self.ctx.state / "events.jsonl").write_text("{}\n")
        (self.ctx.state / "apps" / "web" / "production" / "active.json").write_text("{}")
        (self.ctx.build_root / "records" / "b1.json").write_text("{}")
        (self.ctx.etc_dir / "platform.toml").write_text("[platform]\n")
        (self.ctx.etc_dir / "keys" / "integrations.agekey").write_text("AGE-SECRET-KEY-1X\n")
        (self.ctx.etc_dir / "secret.env").write_text("TOKEN=x\n")              # not in the plan
        self.outside = self.tmp / "outside"
        self.outside.write_text("root's\n")
        os.symlink(self.outside, self.ctx.state / "link")                     # never followed
        os.mkfifo(self.ctx.state / "fifo")
        # the host's own hostctl socket (gate guests have one) is not part of this tree
        for name, value in (("SOCKETS", ()), ("GUARD_SOCKET", self.tmp / "no-guard" / "docker.sock")):
            patch = mock.patch.object(ba, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        self.r = ba.apply(self.ctx, NOBODY)

    def tearDown(self):
        os.umask(self.old_umask)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_what_root_wrote_before_is_readable_and_the_writable_trees_writable(self):
        self.assertTrue(self.r["applied"] and self.r["changed"] > 0, self.r)
        s = self.ctx.state
        self.assertTrue(as_other("cat", str(s / "apps" / "web" / "production" / "active.json")))
        self.assertTrue(as_other("sh", "-c", f"echo '{{}}' >> {s / 'events.jsonl'}"), "append to root's events")
        self.assertTrue(as_other("touch", str(s / "apps" / "web" / "production" / "approvals")))
        self.assertTrue(as_other("cat", str(self.ctx.build_root / "records" / "b1.json")))
        self.assertFalse(as_other("touch", str(self.ctx.build_root / "records" / "x")), "the build tree is read-only")
        self.assertTrue(as_other("cat", str(self.ctx.etc_dir / "platform.toml")))
        self.assertTrue(as_other("cat", str(self.ctx.etc_dir / "keys" / "integrations.agekey")))
        self.assertTrue(as_other("touch", str(self.ctx.etc_dir / "keys" / "deploy" / "known_hosts")))
        self.assertFalse(as_other("cat", str(self.ctx.etc_dir / "secret.env")), "only what the plan names")
        self.assertFalse(as_other("ls", str(self.ctx.etc_dir)), "/etc/paas: traverse, not list")
        self.assertEqual(ba.check(self.ctx, NOBODY), [])

    def test_links_and_fifos_are_left_alone(self):
        self.assertEqual(ba._get(self.outside, ba.ACCESS), [], "a link's target got an entry")
        self.assertFalse(as_other("cat", str(self.outside)))

    def test_a_link_above_an_entry_is_not_followed(self):
        """state/caddy/live is an entry of its own (read-only): a broker that made state/caddy a link to a directory
        of root's must not have apply put its entry on what the link points to (R11-11)."""
        elsewhere = self.tmp / "elsewhere"
        (elsewhere / "live").mkdir(parents=True)
        (elsewhere / "live" / "route").write_text("root's\n")
        os.symlink(elsewhere, self.ctx.state / "caddy")
        ba.apply(self.ctx, NOBODY)
        for p in (elsewhere / "live", elsewhere / "live" / "route"):
            self.assertEqual(ba._get(p, ba.ACCESS), [], f"{p} got an entry through the link")

    def test_a_hard_link_is_left_alone_and_said(self):
        other = self.tmp / "other-file"
        other.write_text("root's\n")
        os.chmod(other, 0o600)
        os.link(other, self.ctx.state / "hard")
        r = ba.apply(self.ctx, NOBODY)
        self.assertEqual(ba._get(other, ba.ACCESS), [], "the file a hard link shares got the broker's entry")
        self.assertIn(f"{self.ctx.state / 'hard'} (more than one name)", r["left_alone"])
        self.assertFalse(as_other("cat", str(other)))

    def test_what_root_makes_afterwards_with_umask_0077_inherits(self):
        d = self.ctx.state / "apps" / "web" / "production" / "releases" / "r1"
        d.mkdir(parents=True)                                     # 0777 & ~umask: 0700 without the default entry
        (d / "plain").write_text("x")                             # 0666 & ~umask
        self.assertTrue(as_other("touch", str(d / "made-by-broker")))
        self.assertTrue(as_other("cat", str(d / "plain")))

    def test_safefs_writes_0600_that_the_broker_reads_only_with_the_tree_shared(self):
        f = self.ctx.state / "cache" / "x.json"
        with mock.patch.object(safefs, "SHARED", {self.ctx.state, self.ctx.run}):
            safefs.write_atomic(f, "{}", {self.ctx.state}, mode=0o600)
            fd = safefs.open_file(self.ctx.run / "pctl.lock", os.O_RDWR | os.O_CREAT, 0o600, {self.ctx.run})
            os.close(fd)
        self.assertTrue(as_other("cat", str(f)))
        self.assertTrue(as_other("sh", "-c", f"exec 3<>{self.ctx.run / 'pctl.lock'}"), "the broker opens root's lock")
        g = self.ctx.state / "cache" / "y.json"
        safefs.write_atomic(g, "{}", {self.ctx.state}, mode=0o600)        # unregistered: the mask shuts it out
        self.assertFalse(as_other("cat", str(g)))
        self.assertEqual([m["path"] for m in ba.check(self.ctx, NOBODY)], [str(g)], "check finds it")

    def test_a_chmod_0700_shuts_the_broker_out_and_check_says_where(self):
        d = self.ctx.state / "mcp"
        d.mkdir()
        os.chmod(d, 0o700)
        self.assertFalse(as_other("touch", str(d / "x")))
        self.assertIn(str(d), [m["path"] for m in ba.check(self.ctx, NOBODY)])
        ba.apply(self.ctx, NOBODY)
        self.assertTrue(as_other("touch", str(d / "x")), "apply puts it back")

    def test_the_run_tree_after_a_boot(self):
        shutil.rmtree(self.ctx.run)
        self.ctx.run.mkdir(mode=0o700)
        self.assertTrue(ba.ensure_root(self.ctx.run, NOBODY))
        self.assertFalse(ba.ensure_root(self.ctx.run, NOBODY), "cheap and idempotent")
        (self.ctx.run / "console").mkdir()
        self.assertTrue(as_other("touch", str(self.ctx.run / "console" / "tokens.json")))

    def test_others_get_nothing_new(self):
        d = self.ctx.state / "apps" / "new"
        d.mkdir()
        st = os.stat(d)
        self.assertEqual(stat.S_IMODE(st.st_mode) & 0o007, 0, "the default entry gives others nothing")


class HostControlAfterAnUpgrade(unittest.TestCase):
    """R11-47: systemd makes a socket's directory once per boot and leaves one that is there alone. 0.22's host control
    socket lived in a 0700 directory (the broker was root); the upgrade to 0.23.0 made the socket again for the broker's
    group, but /run/paas-hostctl stayed 0700, so the broker's user could not reach it by its path until the next boot:
    on the live server every systemctl, systemd-run and log read of Bridge failed with "permission denied", and the
    remote MCP's doctor, readiness, platform_context and drift_report answered "internal error". Fails on 7a618f8."""

    def setUp(self):
        import socket
        import threading
        if os.geteuid() != 0 or not shutil.which("setpriv"):
            self.skipTest("needs root and setpriv (the check acts as another user)")
        self.tmp = Path(tempfile.mkdtemp(dir="/var/tmp"))
        os.chmod(self.tmp, 0o711)
        self.ctx = SimpleNamespace(state=self.tmp / "state", run=self.tmp / "run", build_root=self.tmp / "build",
                                   etc_dir=self.tmp / "etc")
        for d in (self.ctx.state, self.ctx.run, self.ctx.build_root, self.ctx.etc_dir):
            d.mkdir()
        self.dir = self.tmp / "paas-hostctl"
        self.dir.mkdir(mode=0o700)                             # as 0.22's socket unit made it (DirectoryMode=0700)
        os.chmod(self.dir, 0o700)
        self.sock = self.dir / "ctl.sock"
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(str(self.sock))
        self.srv.listen(4)
        os.chown(self.sock, 0, NOBODY)                         # as 0.23's unit makes it: root, the broker's group, 0660
        os.chmod(self.sock, 0o660)
        threading.Thread(target=self._serve, daemon=True).start()
        self.patch = mock.patch.object(ba, "SOCKETS", (self.sock,), create=True)
        self.patch.start()

    def _serve(self):
        with contextlib.suppress(OSError):
            while True:
                c, _ = self.srv.accept()
                c.close()

    def tearDown(self):
        self.patch.stop()
        self.srv.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def connects(self) -> bool:
        return as_other(sys.executable, "-I", "-c", "import socket, sys; s = socket.socket(socket.AF_UNIX); "
                                                     "s.connect(sys.argv[1])", str(self.sock))

    def test_check_names_it_and_apply_opens_the_directory(self):
        self.assertFalse(self.connects(), "0.22's directory shuts the broker's group out")
        miss = [m for m in ba.check(self.ctx, NOBODY) if m["path"] == str(self.sock)]
        self.assertEqual([m["needs"] for m in miss], ["connect"], ba.check(self.ctx, NOBODY))
        self.assertIn(str(self.dir), miss[0]["why"])
        guard = self.tmp / "paas-guard"                        # the Docker guard's, kept 0700 from 0.22 the same way
        guard.mkdir(mode=0o700)
        os.chmod(guard, 0o700)
        with mock.patch.object(ba, "GUARD_SOCKET", guard / "docker.sock", create=True):
            ba.apply(self.ctx, NOBODY)
        self.assertEqual(stat.S_IMODE(os.stat(self.dir).st_mode), 0o711, "the socket unit's own DirectoryMode")
        self.assertEqual(stat.S_IMODE(os.stat(guard).st_mode), 0o711)
        self.assertTrue(self.connects())
        self.assertEqual([m for m in ba.check(self.ctx, NOBODY) if m["needs"] == "connect"], [])

    def test_the_doctor_calls_it_high(self):
        # the broker's group is the one this test acts as (GitHub's runner has no paas-broker group: public CI 0.24.0)
        with mock.patch.object(ba, "gid", lambda: NOBODY):
            ba.record(self.ctx, lambda p, data: Path(p).write_text(data), 1000.0, every=0)
        got = [f for f in ba.findings(self.ctx, 1000.0) if f["title"] == "Bridge cannot reach host control"]
        self.assertEqual([f["severity"] for f in got], ["high"], ba.findings(self.ctx, 1000.0))
        self.assertIn("pctl broker-access apply", got[0]["action"])

    def test_a_directory_not_roots_and_a_link_are_left_alone(self):
        os.chown(self.dir, 1234, 1234)
        ba.apply(self.ctx, NOBODY)
        self.assertEqual(stat.S_IMODE(os.stat(self.dir).st_mode), 0o700, "someone else's directory: only said")
        os.chown(self.dir, 0, 0)
        link = self.tmp / "hostctl-link"
        os.symlink(self.dir, link)
        with mock.patch.object(ba, "SOCKETS", (link / "ctl.sock",)):
            ba.apply(self.ctx, NOBODY)
        self.assertEqual(stat.S_IMODE(os.stat(self.dir).st_mode), 0o700, "never through a link")

    def test_pctl_broker_access_apply_writes_the_doctors_record_again(self):
        # the record is kept an hour: after the apply that set things right, the doctor went on naming them
        import pctl
        for name in ("SHARED", "READABLE", "UNTRUSTED", "EXCLUDED"):     # pctl's Ctx registers its trees there
            tree, saved = getattr(safefs, name), set(getattr(safefs, name))
            self.addCleanup(lambda t=tree, v=saved: (t.clear(), t.update(v)))
        calls = []
        # root itself, not "sudo by someone": under sudo pctl takes SUDO_UID's role (GitHub's runner: exit 77)
        env = mock.patch.dict(os.environ, {k: v for k, v in os.environ.items() if not k.startswith("SUDO_")}, clear=True)
        env.start()
        self.addCleanup(env.stop)
        with mock.patch.object(ba, "apply", lambda ctx: {"applied": True, "changed": 1, "unsupported": []}), \
                mock.patch.object(ba, "record", lambda *a, **k: calls.append(k)), redirect_stdout(io.StringIO()):
            self.assertEqual(pctl.main(["--json", "broker-access", "apply"]), 0)
        self.assertEqual(calls, [{"every": 0}])


if __name__ == "__main__":
    unittest.main()
