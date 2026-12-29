"""A script reads the exit code: what did not verify or was refused ends with 1, and a path mistyped on the command line
is a sentence, not a traceback. Run: python3 -m unittest discover -s tests/unit -v"""
import argparse
import errno
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace as NS
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "pctl"))
import cmd_platform
import ingress
import integrations
import pctl
import plainwords


class Codes(unittest.TestCase):
    def setUp(self):
        for m in (mock.patch.object(cmd_platform, "pctl", pctl, create=True), mock.patch.object(pctl, "caller", return_value=("admin", "root"))):
            m.start()
            self.addCleanup(m.stop)
        self.said = []

    def run_(self, fn, **a):
        args = argparse.Namespace(**{k: None for k in ("email", "ca", "console", "intake", "intake_host", "apply", "off", "check", "provider")} | a)
        return fn(NS(), args, lambda d, h=None: self.said.append(d), "admin", "root") or 0

    def test_a_vault_token_nobody_accepts_and_a_copy_that_does_not_verify(self):
        for action, res, code in (("connect", {"saved": False, "status": "invalid"}, 1), ("connect", {"status": "unreachable"}, 1),
                                  ("connect", {"saved": True, "status": "connected"}, 0), ("connect", {"saved": True, "status": "needs attention"}, 0),
                                  ("check", {"bad": ["v1"]}, 1), ("check", {"bad": []}, 0), ("push", {"files": 3}, 0)):
            with mock.patch.object(pctl, "vault_action", return_value=res):
                self.assertEqual(self.run_(cmd_platform.cmd_vault, action=action), code, (action, res))
        self.assertEqual(len(self.said), 7)                  # each said why, too

    def test_an_integration_the_provider_refuses(self):
        for status, code in (("connected", 0), ("needs attention", 1), ("invalid", 1), ("unreachable", 1)):
            with mock.patch.object(integrations, "check", return_value={"status": status}):
                self.assertEqual(self.run_(cmd_platform.cmd_integrations, action="check", provider="smtp"), code, status)
        for saved, code in ((True, 0), (False, 1)):
            with mock.patch.object(integrations, "connect", return_value={"saved": saved}), \
                    mock.patch.object(sys, "stdin", NS(isatty=lambda: False, read=lambda n: "{}")):
                self.assertEqual(self.run_(cmd_platform.cmd_integrations, action="connect", provider="smtp"), code, saved)

    def test_a_name_without_a_certificate(self):
        for ok, code in ((True, 0), (False, 1)):
            with mock.patch.object(ingress, "check", return_value={"ok": ok}), mock.patch.object(ingress, "human", return_value=""):
                self.assertEqual(self.run_(cmd_platform.cmd_ingress, check=True), code, ok)
        with mock.patch.object(ingress, "plan", return_value={}), mock.patch.object(ingress, "human", return_value=""):
            self.assertEqual(self.run_(cmd_platform.cmd_ingress), 0)      # a plan is not a check


class Typed(unittest.TestCase):
    def test_a_path_from_the_command_line_is_a_sentence_and_the_platforms_own_is_not(self):
        gone = FileNotFoundError(errno.ENOENT, "No such file", "/root/none")
        for argv in (["secrets", "encrypt", "--recipients", "/root/none"], ["x", "--file=/root/none"], ["x", "/root/../root/none"]):
            self.assertEqual(plainwords.typed(argv, gone), "/root/none: no such file or directory", argv)
        self.assertEqual(plainwords.typed(["x", "/d"], IsADirectoryError(errno.EISDIR, "", "/d")), "/d: it is a directory")
        self.assertIsNone(plainwords.typed(["status"], gone))
        self.assertIsNone(plainwords.typed(["x", "/root/none"], OSError(errno.EIO, "I/O error", "/root/none")))     # not the person's slip
        self.assertIsNone(plainwords.typed(["x", ""], FileNotFoundError(errno.ENOENT, "no name")))


if __name__ == "__main__":
    unittest.main()
