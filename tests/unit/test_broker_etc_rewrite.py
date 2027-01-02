"""What root writes below /etc/paas after bootstrap stays readable for the console broker where its plan says so (R11-31).

Since A-BROKER-UID step 3b the broker runs as its own user and reads /etc/paas through ACL entries that bootstrap's
`pctl broker-access apply` puts there. A file root replaces is a new inode without them, and a directory made later
has none to hand down. In 0.23.0's third gate round private access over WireGuard failed 4 of 9 checks: `pctl access
enable` had made /etc/paas/access and wireguard.json, the broker could not read them, so it knew neither the Bridge
name nor any device (421 on the tunnel, 403 "origin not verifiable"). Measured in the sandbox with the real paas-broker
user, the same holds for platform.toml after `pctl notify --set` or `pctl ingress --apply` (the broker reads it at
every start: Bridge down) and for web sign-in's weblogin.json. Every test here but the controls fails on 3b14e82.
"""
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import asroot  # noqa: E402
import brokeraccess as ba  # noqa: E402
import weblogin  # noqa: E402
import wgaccess  # noqa: E402

spec = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pctl)

NOBODY = 65534


def as_other(*cmd: str) -> bool:
    return subprocess.run(["setpriv", f"--reuid={NOBODY}", f"--regid={NOBODY}", "--clear-groups", *cmd],
                          capture_output=True).returncode == 0


@asroot.needed("it becomes another user")
@unittest.skipUnless(shutil.which("setpriv"), "needs setpriv")
class RewrittenAfterBootstrap(unittest.TestCase):
    def setUp(self):
        self.old_umask = os.umask(0o077)                  # pctl's own (cli.py)
        self.tmp = Path(tempfile.mkdtemp(dir="/var/tmp"))
        os.chmod(self.tmp, 0o711)
        self.etc = self.tmp / "etc"
        (self.etc / "keys").mkdir(parents=True)
        try:
            os.setxattr(self.etc, ba.ACCESS, ba.access_acl(0o700, NOBODY, 1), follow_symlinks=False)
        except OSError:
            shutil.rmtree(self.tmp, ignore_errors=True)
            self.skipTest("no POSIX ACLs here")
        (self.etc / "platform.toml").write_text("[platform]\n")
        (self.etc / "secret.env").write_text("TOKEN=x\n")                 # not in the plan
        self.ctx = types.SimpleNamespace(state=self.tmp / "state", run=self.tmp / "run", build_root=self.tmp / "build",
                                         etc_dir=self.etc)
        for d in (self.ctx.state, self.ctx.run, self.ctx.build_root):
            d.mkdir()
        ba.apply(self.ctx, NOBODY)                                          # bootstrap
        self.patches = [mock.patch.object(ba, "ETC", self.etc), mock.patch.object(ba, "gid", lambda: NOBODY)]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()
        os.umask(self.old_umask)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def reads(self, path: Path) -> bool:
        return as_other("cat", str(path))

    def test_the_control_bootstrap_gave_platform_toml_its_entry(self):
        self.assertTrue(self.reads(self.etc / "platform.toml"))
        self.assertFalse(self.reads(self.etc / "secret.env"))

    def test_platform_toml_rewritten_by_root_stays_readable(self):
        # pctl notify --set and pctl ingress --apply: write_atomic with the file's own mode (0600)
        pctl.write_atomic(self.etc / "platform.toml", '[platform]\nnotify_url = "https://hooks.example/x"\n', 0o600)
        self.assertTrue(self.reads(self.etc / "platform.toml"))
        self.assertEqual(oct((self.etc / "platform.toml").stat().st_mode & 0o007), "0o0")       # others: nothing

    def test_the_access_state_made_by_access_enable_is_readable(self):
        state = self.etc / "access" / "wireguard.json"
        wgaccess._write(state, '{"bridge_host": "bridge.example.test", "devices": {}}\n', 0o644)
        self.assertTrue(self.reads(state))
        wgaccess._write(state, '{"bridge_host": "bridge.example.test", "devices": {"phone": {}}}\n', 0o644)
        self.assertTrue(self.reads(state), "after a device is added")

    def test_web_sign_in_state_is_readable(self):
        weblogin.save({"enabled": True, "host": "sign-in.example.test"}, self.etc / "keys" / "weblogin.json")
        self.assertTrue(self.reads(self.etc / "keys" / "weblogin.json"))

    def test_the_control_nothing_outside_the_plan_is_shared(self):
        (self.etc / "keys" / "wg").mkdir()
        wgaccess._write(self.etc / "keys" / "wg" / "paas-wg.conf", "[Interface]\nPrivateKey = x\n", 0o600)
        pctl.write_atomic(self.etc / "secret.env", "TOKEN=y\n", 0o600)
        self.assertFalse(self.reads(self.etc / "keys" / "wg" / "paas-wg.conf"))
        self.assertFalse(self.reads(self.etc / "secret.env"))


class TheBroker(unittest.TestCase):
    def test_an_unreadable_access_state_turns_private_access_off_not_bridge(self):
        import console
        logged = []
        obj = types.SimpleNamespace(wgaccess=types.SimpleNamespace(load=mock.Mock(side_effect=PermissionError(13, "denied"))),
                                    pctl=types.SimpleNamespace(log=lambda *a, **k: logged.append(a)))
        self.assertEqual(console.Broker._wg_read(obj), {})
        self.assertTrue(logged)

    def test_access_enable_restarts_the_console_so_it_knows_the_bridge_name(self):
        ran = []
        args = types.SimpleNamespace(action="enable", host="bridge.example.test", net=None, port=None,
                                     endpoint_v4=None, endpoint_v6=None)
        ctx = types.SimpleNamespace(p={"edge_domain": ""}, event=lambda *a, **k: None)
        st = {"bridge_host": "bridge.example.test", "port": 51820}
        with mock.patch.object(wgaccess, "load", return_value={}), \
                mock.patch.object(wgaccess, "configure", return_value=st), \
                mock.patch.object(wgaccess, "enable", return_value=[]), \
                mock.patch.object(wgaccess, "public_endpoints", return_value={}), \
                mock.patch.object(pctl, "run", side_effect=lambda argv, **k: ran.append(argv)):
            pctl.access_action(ctx, args, "root")
        self.assertIn(["systemctl", "stop", "paas-console.service", "paas-console-broker.service"], ran)


if __name__ == "__main__":
    unittest.main()
