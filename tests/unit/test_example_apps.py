"""The apps in examples/state, which the acceptance and upgrade tests deploy and people copy: what their health check says, and what it costs."""
import http.server
import json
import re
import socket
import subprocess
import sys
import threading
import unittest
from pathlib import Path

APPS = sorted((Path(__file__).resolve().parents[2] / "examples/state/apps").glob("*/compose.yaml"))


def check_of(f: Path, port: int) -> list[str]:
    [line] = re.findall(r"^      test: (\[.*\])$", f.read_text(), re.M)
    kind, python, *rest = json.loads(line)
    assert (kind, python) == ("CMD", "python"), line
    return [a.replace("8080", str(port)) for a in rest]


class HealthChecks(unittest.TestCase):
    def setUp(self):
        test = self
        self.says, self.asked = 200, []

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                test.asked.append(self.path)
                self.send_response(test.says)
                self.end_headers()
                self.wfile.write(b"x")

            def log_message(self, *a):
                pass
        self.srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, args=(0.02,), daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)

    def run_it(self, f: Path, port: int, *options: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, *options, *check_of(f, port)], capture_output=True, text=True, timeout=60)

    def test_it_says_what_the_app_says(self):
        self.assertEqual([f.parent.name for f in APPS], ["hello", "other"])
        for f in APPS:
            for self.says, well in ((200, True), (500, False), (503, False), (404, False)):
                self.assertEqual(self.run_it(f, self.srv.server_port).returncode == 0, well, (f, self.says))
            self.assertEqual(set(self.asked), {"/healthz"})
            with socket.socket() as nobody:                                # a port that is taken, and nobody listens
                nobody.bind(("127.0.0.1", 0))
                self.assertNotEqual(self.run_it(f, nobody.getsockname()[1]).returncode, 0, f)

    def test_it_does_not_start_half_the_library(self):
        """An image of Python has no compiled library: each check read and compiled urllib.request and what that needs, 0.6 s of processor time. With
        the quarter of a processor these apps have that was up to 3.4 s of the 3 it may take: on a slower day the app was called ill and restarted
        in the middle of an upgrade, and two visitors got 502 (R15-149)."""
        for f in APPS:
            r = self.run_it(f, self.srv.server_port, "-X", "importtime")
            self.assertEqual(r.returncode, 0, r.stderr[-300:])
            loaded = {x.rsplit("|", 1)[1].strip() for x in r.stderr.splitlines() if x.startswith("import time:")}
            self.assertIn("socket", loaded)
            self.assertFalse(loaded & {"urllib.request", "http.client", "email.parser", "ssl", "tempfile"}, f)


if __name__ == "__main__":
    unittest.main()
