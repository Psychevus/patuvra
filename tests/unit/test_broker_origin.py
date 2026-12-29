"""Where a request came from is the kernel's answer, not the front's (console.origin_of, broker_handler).

The unprivileged front parses HTTP from the internet. If it were taken over, it must not be able to say that a
request came from an admin's WireGuard device, or from SSH: it passes the visitor's connection itself and the
broker reads the listener and the peer address from the kernel.
"""
import importlib.util
import json
import os
import socket
import socketserver
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
spec = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pctl)
import console  # noqa: E402

WG_HOST, WG_IP, ADMIN_IP, STRANGER_IP = "wg.example.org", "127.0.0.2", "127.0.0.3", "127.0.0.4"


def listener(addr="127.0.0.1"):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((addr, 0))
    s.listen(4)
    return s


def visitor(lst, source=None):
    """A visitor's connection as the front holds it: the accepted end."""
    c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if source:
        c.bind((source, 0))
    c.connect(lst.getsockname())
    conn, _ = lst.accept()
    return c, conn


class Origins(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = self.tmp.name
        conf = Path(t) / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{t}/state"\nrun_dir = "{t}/run"\nrepo_dir = "{t}/repo"\n'
                        'memory_budget = "1g"\ndomain = "poc.test"\n')
        os.environ["PAAS_CONF"] = str(conf)
        os.environ["PAAS_DOCKER_DAEMON_JSON"] = str(Path(t) / "nodaemon.json")
        (Path(t) / "state").mkdir()
        self.real_ctx = pctl.Ctx
        pctl.Ctx = lambda path=None: self.real_ctx(conf)
        wg = {"net": "127.0.0.0/29", "host_ip": WG_IP, "bridge_host": WG_HOST,
              "devices": {"laptop": {"ip": ADMIN_IP, "role": "admin", "pubkey": "x" * 44}}}
        self.b = console.Broker(pctl, None, set(), wg_state=lambda: wg)
        self.path = str(Path(t) / "broker.sock")
        handler = console.broker_handler(self.b, pctl, {os.getuid()}, trusted_uids=frozenset())   # caller = the front
        self.srv = socketserver.ThreadingUnixStreamServer(self.path, handler)
        self.srv.daemon_threads = True
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.socks = []

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        for s in self.socks:
            s.close()
        pctl.Ctx = self.real_ctx
        os.environ.pop("PAAS_CONF", None)
        self.tmp.cleanup()

    def front(self, req, conn):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(10)
            s.connect(self.path)
            console._send_origin(s, conn)
            console._send_frame(s, req)
            resp = console._recv_frame(s, 1 << 20)
        return resp["code"], json.loads(resp["body"])

    def session(self, conn, via="wg", peer=ADMIN_IP):
        req = {"method": "POST", "path": "/api/session/access", "query": {}, "body": "{}", "via": via,
               "headers": {"Host": WG_HOST, "Content-Type": "application/json"}, **({"peer": peer} if peer else {})}
        return self.front(req, conn)

    def keep(self, *socks):
        self.socks += socks
        return socks[-1]

    def test_a_real_device_connection_opens_a_session(self):
        conn = self.keep(*visitor(self.keep(listener(WG_IP)), ADMIN_IP))
        code, out = self.session(conn)
        self.assertEqual((code, out.get("role")), (200, "admin"), out)

    def test_claiming_a_device_over_another_listener_opens_nothing(self):
        conn = self.keep(*visitor(self.keep(listener())))              # loopback, claimed as the admin's laptop
        code, out = self.session(conn)
        self.assertEqual(code, 403, out)
        self.assertNotIn("token", out)

    def test_claiming_another_peer_on_the_device_listener_opens_nothing(self):
        conn = self.keep(*visitor(self.keep(listener(WG_IP)), STRANGER_IP))
        code, out = self.session(conn, peer=ADMIN_IP)
        self.assertEqual(code, 403, out)
        self.assertIn("not registered", out["error"])

    def test_without_the_connection_nothing_is_answered(self):
        code, out = self.session(None)
        self.assertEqual(code, 403)
        self.assertIn("origin", out["error"])

    def test_the_tunnel_is_known_by_its_socket(self):
        path = str(Path(self.tmp.name) / "public.sock")
        lst = self.keep(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
        lst.bind(path)
        lst.listen(1)
        c = self.keep(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
        c.connect(path)
        conn = self.keep(lst.accept()[0])
        self.assertIsNone(console.origin_of(conn.fileno(), WG_IP))      # not the tunnel's own socket
        saved, console.PUBLIC_SOCKET = console.PUBLIC_SOCKET, path
        try:
            self.assertEqual(console.origin_of(conn.fileno(), WG_IP), ("tunnel", None))
            req = {"method": "GET", "path": "/api/session", "query": {}, "body": "", "via": "loopback",
                   "headers": {"Host": "127.0.0.1:7070"}}
            code, out = self.front(req, conn)                         # claimed loopback, arrived on the tunnel
            self.assertEqual(code, 421, out)
        finally:
            console.PUBLIC_SOCKET = saved

    def test_other_sockets_are_not_an_origin(self):
        a, b = socket.socketpair()
        self.keep(a, b)
        self.assertIsNone(console.origin_of(a.fileno(), WG_IP))
        conn = self.keep(*visitor(self.keep(listener())))
        self.assertEqual(console.origin_of(conn.fileno(), WG_IP), ("loopback", None))

    def test_the_front_passes_the_connection_end_to_end(self):
        tok = console.mint_token(self.b.run_dir, "read", 600)
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        threading.Thread(target=console.serve_front, kwargs={"port": port, "idle": 60, "broker_path": self.path,
                         "console_dir": ROOT / "console"}, daemon=True).start()
        import http.client
        import time
        for _ in range(50):
            try:
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                c.request("GET", "/api/session", headers={"Host": f"127.0.0.1:{port}", "Authorization": f"Bearer {tok}"})
                r = c.getresponse()
                break
            except ConnectionRefusedError:
                time.sleep(0.05)
        body = json.loads(r.read())
        self.assertEqual((r.status, body.get("role"), body.get("via")), (200, "read", "ssh"), body)

    def test_a_body_as_long_as_the_front_lets_through_reaches_the_broker(self):
        """A Compose file of 60 KB with many quotes, or in Persian, was a text inside a text on its way to the broker, twice to six times as long and over what
        that takes: "console back end unavailable - retry in a moment", each time again (up to 0.26)."""
        path = "/api/import/propose"
        most, each = console.BODY_MAX[path], console.LONG_FIELDS[(path, "text")]
        conn = self.keep(*visitor(self.keep(listener())))
        for what in ("x", '"', "\u067e", "\U0001f6a2"):
            text = what * min(each, (most - 40) // 2 // len(json.dumps(what, ensure_ascii=False)[1:-1].encode()))
            body = json.dumps({"text": text, "env": text}, ensure_ascii=False).encode()
            self.assertTrue(2 * each < len(body) <= most, len(body))
            req = {"method": "POST", "path": path, "query": {}, "body": body, "via": "loopback", "headers": {"Host": "127.0.0.1:7070", "Content-Type": "application/json"}}
            self.assertEqual(self.front(req, conn)[0], 401, what)                                       # read whole, and there is no session

    def test_a_frame_that_says_more_than_a_body_may_be_ends_the_connection(self):
        conn = self.keep(*visitor(self.keep(listener())))
        for raw in (max(console.BODY_MAX.values()) + 1, -1, "12", None, 1.5):
            head = json.dumps({"method": "POST", "path": "/api/session", "query": {}, "via": "loopback", "headers": {"Host": "127.0.0.1:7070"}, "raw": raw}).encode()
            with self.subTest(raw=raw), socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(10)
                s.connect(self.path)
                console._send_origin(s, conn)
                s.sendall(len(head).to_bytes(4, "big") + head)
                self.assertRaises((ConnectionError, ValueError), console._recv_frame, s, 1 << 20)
        self.assertEqual(self.front({"method": "GET", "path": "/api/session", "query": {}, "body": b"", "via": "loopback", "headers": {"Host": "127.0.0.1:7070"}}, conn)[0], 401)

    def test_an_answer_that_is_there_at_once_is_read(self):
        """A request without a body went in two pieces, and the second one had nothing in it. When the front did not run between the two, the broker
        had answered and closed: the page said "console back end unavailable" (R14-296)."""
        conn = self.keep(*visitor(self.keep(listener())))

        class Slow(socket.socket):
            def sendall(self, data, *flags):
                super().sendall(data, *flags)
                time.sleep(0.2)                     # as on a busy server: something else runs now

        for body in (b"", b"{}", ""):
            with self.subTest(body=body), Slow(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(10)
                s.connect(self.path)
                console._send_origin(s, conn)
                console._send_frame(s, {"method": "GET", "path": "/api/session", "query": {}, "body": body, "via": "loopback", "headers": {"Host": "127.0.0.1:7070"}})
                self.assertEqual(console._recv_frame(s, 1 << 20)["code"], 401)


if __name__ == "__main__":
    unittest.main()
