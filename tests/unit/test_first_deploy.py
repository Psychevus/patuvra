"""tools/bench/first_deploy.py: how long a fresh server takes to its first app. The measurement itself is made on a server (release/evidence/review17/first_deploy*.json)."""
import http.server
import importlib.util
import ssl
import subprocess
import tempfile
import threading
import unittest
import warnings
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("first_deploy", ROOT / "tools/bench/first_deploy.py")
fd = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fd)


class FirstDeploy(unittest.TestCase):
    def test_each_step_has_its_time(self):
        self.assertEqual(fd.spans([(0.0, "a"), (2.04, "b"), (5.0, "c")], 9.96), [{"step": "a", "at_s": 0.0, "took_s": 2.0}, {"step": "b", "at_s": 2.0, "took_s": 3.0}, {"step": "c", "at_s": 5.0, "took_s": 5.0}])

    def test_it_asks_until_the_app_answers_and_says_when_it_never_did(self):
        clock, said = [100.0], iter([0, 502, 200])
        self.assertEqual(fd.until("a.example", 90.0, 60, ask=lambda name: next(said), now=lambda: clock[0], sleep=lambda s: clock.__setitem__(0, clock[0] + s)), 11.0)
        self.assertIsNone(fd.until("a.example", 90.0, 60, ask=lambda name: 502, now=lambda: clock[0], sleep=lambda s: clock.__setitem__(0, clock[0] + s)))

    def test_a_visitor_is_one_who_names_the_app(self):
        """The front door knows an app by the name in the handshake and in the request; without a server there is no answer."""
        names, asked = [], []

        class One(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                asked.append(self.headers["Host"])
                self.send_response(200 if self.headers["Host"] == "welcome.example" else 404)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *a):
                pass
        with tempfile.TemporaryDirectory() as td:
            subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-subj", "/CN=x", "-days", "2",
                            "-keyout", f"{td}/k", "-out", f"{td}/c"], check=True, capture_output=True)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(f"{td}/c", f"{td}/k")
        ctx.sni_callback = lambda s, name, c: names.append(name)
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), One)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.assertEqual([fd.answers(n, port=srv.server_port) for n in ("welcome.example", "other.example")], [200, 404])
        self.assertEqual((names, asked), (["welcome.example", "other.example"],) * 2)
        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), One) as gone:
            port = gone.server_port
        self.assertEqual(fd.answers("welcome.example", port=port), 0)

    def test_it_speaks_no_older_tls_than_a_visitor(self):
        made, real = [], ssl.create_default_context

        def old_one():                                 # as on a system whose settings still allow it
            made.append(real())
            made[-1].minimum_version = ssl.TLSVersion.TLSv1
            return made[-1]
        with mock.patch.object(fd.ssl, "create_default_context", old_one), warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            self.assertEqual(fd.answers("a.example", port=1), 0)
        self.assertEqual([c.minimum_version for c in made], [ssl.TLSVersion.TLSv1_2])


if __name__ == "__main__":
    unittest.main()
