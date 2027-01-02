"""The visitors of the upgrade test and the verdict on their answers (poc/upgrade-load.py), asked of a server that treats them badly (R15-150)."""
import importlib.util
import json
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location("upgrade_load", Path(__file__).resolve().parents[2] / "poc/upgrade-load.py")
load = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(load)
WELL = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"


class Visitors(unittest.TestCase):
    """A server whose nth request gets what `odd` says of n: bytes, or None for a connection that ends without one."""

    def run_it(self, odd: dict, until: int = 30) -> dict:
        dir_ = tempfile.TemporaryDirectory()
        self.addCleanup(dir_.cleanup)
        stop, out, door, n = Path(dir_.name, "stop"), Path(dir_.name, "out"), socket.create_server(("127.0.0.1", 0)), 0

        def serve():
            nonlocal n
            while True:
                try:
                    c = door.accept()[0]
                except OSError:
                    return
                with c:
                    c.recv(4096)
                    n += 1
                    if (answer := odd.get(n, WELL)) is not None:
                        c.sendall(answer)
                if n >= until:
                    stop.touch()
        t = threading.Thread(target=serve, daemon=True)
        t.start()
        load.ask(str(stop), str(out), ["a.test"], door.getsockname()[1])
        door.shutdown(socket.SHUT_RDWR)
        door.close()
        t.join(5)
        return json.loads(out.read_text())

    def reload(self, at: float) -> list[str]:
        return ["not JSON", json.dumps({"ts": at - 100, "msg": "servers shutting down with eternal grace period"}), json.dumps({"ts": at - 0.01, "msg": "load complete"}),
                json.dumps({"level": "info", "ts": at, "logger": "http", "msg": "servers shutting down with eternal grace period"})]

    def test_all_well(self):
        res = self.run_it({})
        self.assertGreaterEqual(res["a.test"]["requests"], 30)
        self.assertEqual(load.judge(res, []), (True, "no failed request"))

    def test_one_that_met_the_closing_server_is_good_at_the_moment_of_a_reload_only(self):
        res = self.run_it({7: None})
        [at] = res["a.test"]["again"]
        self.assertLess(abs(time.time() - at), 30)
        self.assertEqual((res["a.test"]["errors"], res["a.test"]["kinds"]), (0, {}))
        well, said = load.judge(res, self.reload(at - 0.3))
        self.assertTrue(well, said)
        self.assertIn(f"1 of {res['a.test']['requests']} met the proxy's closing server", said)
        for log in ([], self.reload(at - 2), self.reload(at + 2), [json.dumps({"ts": at, "msg": "load complete"})]):
            well, said = load.judge(res, log)
            self.assertFalse(well, log)
            self.assertIn(str(at), said)

    def test_what_fails_is_a_failure_also_at_a_reload(self):
        for what, odd, kind in (("the second answer counts", {7: None, 8: b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"}, "502"),
                                ("an answer that is none", {7: b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"}, "502"),
                                ("cut in the middle", {7: WELL[:-1]}, "IncompleteRead")):
            with self.subTest(what):
                res = self.run_it(odd)
                self.assertEqual((res["a.test"]["errors"], res["a.test"]["kinds"]), (1, {kind: 1}))
                well, said = load.judge(res, self.reload(time.time()))
                self.assertFalse(well)
                self.assertIn(kind, said)

    def test_cut_twice_is_a_failure(self):
        res = self.run_it({n: None for n in range(7, 20)})
        self.assertGreaterEqual(res["a.test"]["kinds"].get("RemoteDisconnected", 0), 1)
        self.assertFalse(load.judge(res, self.reload(time.time()))[0])

    def test_nobody_asked_is_no_proof(self):
        self.assertFalse(load.judge({}, [])[0])
        self.assertFalse(load.judge({"a.test": {"requests": 0, "errors": 0, "kinds": {}, "again": []}}, [])[0])


if __name__ == "__main__":
    unittest.main()
