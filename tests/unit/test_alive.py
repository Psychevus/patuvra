"""The sign of life (pctl/alive.py, `pctl notify --alive`): called every five minutes after a pass that went through, and
its absence is what tells the owner. Run: python3 -m unittest discover -s tests/unit -v"""
import argparse
import http.server
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "pctl"))
import alive
import cmd_apps
import cmd_platform
import pctl


class Elsewhere(http.server.BaseHTTPRequestHandler):
    calls, answer = [], 200

    def do_GET(self):
        Elsewhere.calls.append(self.path)
        self.send_response(Elsewhere.answer)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *a):
        pass


class SignOfLife(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Elsewhere)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.url = f"http://127.0.0.1:{srv.server_address[1]}/ping/secret-check-id"
        self.conf = Path(t.name) / "platform.toml"
        self.conf.write_text(f'[platform]\nstate_dir = "{t.name}/state"\nrun_dir = "{t.name}/run"\nmemory_budget = "1g"\ndomain = "poc.test"\n')
        for m in (mock.patch.dict(os.environ, {"no_proxy": "127.0.0.1", "NO_PROXY": "127.0.0.1"}), mock.patch.object(pctl, "CONF_PATH", self.conf),
                  mock.patch.object(cmd_platform, "pctl", pctl, create=True), mock.patch.object(cmd_apps, "pctl", pctl, create=True)):
            m.start()
            self.addCleanup(m.stop)
        self.ctx = pctl.Ctx(self.conf)
        self.ctx.state.mkdir(parents=True, exist_ok=True)
        Elsewhere.calls, Elsewhere.answer, self.said = [], 200, []

    def notify(self, **a):
        args = argparse.Namespace(**{k: None for k in ("set", "second", "off", "test", "alive", "format")} | a)
        rc = cmd_platform.cmd_notify(self.ctx, args, lambda d, h=None: self.said.append((d, h)), "admin", "root") or 0
        return rc, self.said[-1][1]

    def ping(self, **kw):
        return alive.ping(self.ctx, pctl.redact, pctl.log, **kw)

    def test_it_is_called_when_set_then_every_five_minutes_and_never_when_off(self):
        self.assertIsNone(self.ping())
        rc, words = self.notify()
        self.assertIn("When this whole server is down, nobody is told", words)
        rc, words = self.notify(alive=self.url)
        self.assertEqual((rc, Elsewhere.calls), (0, ["/ping/secret-check-id"]))        # at once: the owner sees that it arrives
        self.assertRegex(words, r"Sign of life: every 5 minutes to http://127.0.0.1:\d+/…k-id \(HTTP 200\)")
        self.assertNotIn("secret-check", words + json.dumps(self.said[-1][0]))
        now = time.time()
        for i in range(1, 21):                                                         # twenty passes, one a minute, none on the dot
            self.ping(now=now + 60 * i + (i % 3) - 1)
        self.assertEqual(len(Elsewhere.calls), 5)
        self.assertEqual(self.notify(alive="off")[0], 0)
        self.assertIsNone(self.ping(now=now + 9000))
        self.assertEqual((len(Elsewhere.calls), (self.ctx.state / alive.STATE).exists()), (5, False))
        self.assertIn('alive_url = ""', self.conf.read_text())

    def test_an_address_that_does_not_take_it_is_said_and_a_wrong_one_refused(self):
        Elsewhere.answer = 404
        rc, words = self.notify(alive=self.url)
        self.assertEqual(rc, 1)
        self.assertIn("NOT ARRIVING: HTTP Error 404", words)
        Elsewhere.answer = 200
        self.assertTrue(self.ping(now=time.time() + 400)["ok"])
        with self.assertRaisesRegex(pctl.PctlError, "must be https"):
            self.notify(alive="http://hc-ping.com/x")
        with mock.patch.object(pctl, "log") as log:                                    # a day without network is one line, not 288
            Elsewhere.answer = 503
            for i in range(2, 12):
                self.ping(now=time.time() + 400 * i)
            self.assertEqual(log.call_count, 1)

    def test_only_a_pass_that_went_through_gives_it(self):
        def run(**kw):
            with mock.patch("doors.watch", return_value=[]), mock.patch.object(alive, "ping") as ping, \
                    mock.patch("doctor.docker_watch", return_value=kw.get("docker")), mock.patch.object(pctl, "watchdog", **kw["pass_"]):
                try:
                    cmd_apps.cmd_watchdog(self.ctx, None, lambda d: None, "admin", "root")
                except (pctl.PctlError, OSError):
                    pass
            return ping.call_count
        fine = {"return_value": {"actions": []}}
        self.assertEqual(run(pass_=fine), 1)
        self.assertEqual(run(pass_=fine, docker="it hangs"), 0)
        self.assertEqual(run(pass_={"side_effect": OSError(30, "Read-only file system")}), 0)


if __name__ == "__main__":
    unittest.main()
