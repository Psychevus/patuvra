"""A client that sends its request one byte at a time keeps nobody else out: Bridge's front and the intake (R14-78).

The servers here are the real ones on a unix socket, as systemd hands it to them; only what is behind them is a stand-in."""
import contextlib
import json
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import arrivals  # noqa: E402
import console  # noqa: E402
import intake  # noqa: E402


class Slow(unittest.TestCase):
    def listen(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.at = str(Path(t.name) / "s")
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(self.at)
        s.listen(128)
        return s

    def run_server(self, srv):
        threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)

    def client(self, head: str, body: bytes = b"") -> socket.socket:
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(c.close)
        c.settimeout(5)
        c.connect(self.at)
        with contextlib.suppress(BrokenPipeError):            # it may be answered, and closed, before it has said anything
            c.sendall(head.replace("\n", "\r\n").encode() + body)
        return c

    def answer(self, c) -> str:
        out = b""
        with contextlib.suppress(ConnectionResetError):          # how a socket ends that was closed with something unread in it, after its answer
            while chunk := c.recv(65536):
                out += chunk
        return out.decode()

    def waits(self, c) -> bool:
        c.settimeout(0.05)
        try:
            c.recv(1)
        except TimeoutError:
            return True
        except OSError:
            pass
        return False


class Front(Slow):
    def setUp(self):
        self.asked = []
        four = arrivals.Arrivals(4)
        with mock.patch.object(arrivals, "Arrivals", lambda: four):
            handler = console._http_handler(lambda req, conn=None: (self.asked.append(req["body"]), (200, b"{}"))[1],
                                            lambda: {"allowed_hosts": ["bridge.x.test"]}, ROOT / "console", lambda: None, lambda *a: None, "tunnel")
        self.run_server(console._wrap(self.listen(), handler))

    def post(self, n: int, body: bytes) -> socket.socket:
        return self.client(f"POST /api/session/login HTTP/1.1\nHost: bridge.x.test\nContent-Length: {n}\n\n", body)

    def test_the_one_that_waited_longest_makes_room_and_a_whole_request_is_answered(self):
        slow = []
        for _ in range(4):
            slow.append(self.post(2000, b"x"))
            time.sleep(0.05)
        self.assertEqual([self.waits(c) for c in slow], [True] * 4)
        self.assertTrue(self.answer(self.post(2, b"{}")).startswith("HTTP/1.0 200"))
        self.assertEqual([self.waits(c) for c in slow], [False, True, True, True])
        self.assertEqual(self.asked, [b"{}"])                   # half a request is nobody's request

    def test_a_body_that_comes_in_pieces_is_whole(self):
        c = self.post(6, b"{\"a")
        time.sleep(0.2)
        c.sendall(b"\":1}"[:3])
        self.assertTrue(self.answer(c).startswith("HTTP/1.0 200"))
        self.assertEqual(self.asked, [b'{"a":1'])

    def test_a_body_that_ends_early_is_said(self):
        c = self.post(2000, b"{}")
        c.shutdown(socket.SHUT_WR)
        self.assertIn("408", self.answer(c).splitlines()[0])
        self.assertEqual(self.asked, [])

    def test_no_worker_left_is_one_line(self):
        """TasksMax: the thread does not start. Up to 0.25 that was a traceback in the journal for each client."""
        with mock.patch.object(threading.Thread, "start", side_effect=RuntimeError("can't start new thread")), \
                mock.patch.object(console.arrivals.Server, "handle_error") as crashed:
            head, _, body = self.answer(self.post(2, b"{}")).partition("\r\n\r\n")
        self.assertTrue(head.startswith("HTTP/1.0 503"), head)
        self.assertEqual((json.loads(body), f"Content-Length: {len(body)}" in head), ({"error": "busy; try again now"}, True))
        crashed.assert_not_called()


class Intake(Slow):
    def test_strangers_who_never_finish_leave_the_gate_to_the_others(self):
        self.run_server(intake._InheritedUnixServer(self.listen(), intake._handler(mock.Mock(identify=mock.Mock(
            side_effect=intake.Refused(401, "no token"))), lambda n: None, lambda o: None)))
        slow = [self.client(f"POST {intake.PREFIX}/begin HTTP/1.1\nHost: intake\nContent-Length: 2000\n\n", b"x")
                for _ in range(intake.INFLIGHT_MAX * 2)]
        time.sleep(0.3)
        got = self.answer(self.client(f"GET {intake.PREFIX}/health HTTP/1.1\nHost: intake\nConnection: close\n\n"))
        self.assertTrue(got.startswith("HTTP/1.1 200"), got[:80])
        self.assertLessEqual(sum(self.waits(c) for c in slow), intake.INFLIGHT_MAX // 2)


if __name__ == "__main__":
    unittest.main()
