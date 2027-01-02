"""Visitors who wait for an app while the front door gets a new configuration, asked of a real proxy (PAAS_TEST_CADDY=/path/to/caddy).

The part that waits (routing.PATIENCE) belongs to the configuration a request came in with, and the proxy ends its patience the moment
that configuration is replaced: seen in the scaler's load test, where twelve visitors got 502 at once when the second copy was routed."""
import contextlib
import http.client
import http.server
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from test_edge_reliability import Ctx, pctl, routing

import intel

CADDY = os.environ.get("PAAS_TEST_CADDY") or shutil.which("caddy")
OURS = "e" * 64


class _Unix(http.client.HTTPConnection):
    def __init__(self, path, timeout=30):
        super().__init__("localhost", timeout=timeout)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


class _App(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"for": self.headers.get_all("X-Forwarded-For"), "proto": self.headers["X-Forwarded-Proto"], "host": self.headers["Host"], "trace": self.headers.get_all("Traceparent"),
                           "body": self.sent().decode()}).encode()
        self.server.seen.append(self.path)
        if self.path == "/dies":                                   # took the request, and gives no answer
            self.close_connection = True
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    do_POST = do_GET

    def sent(self) -> bytes:
        if self.headers["Transfer-Encoding"] != "chunked":
            return self.rfile.read(int(self.headers["Content-Length"] or 0))
        out = b""
        while n := int(self.rfile.readline(), 16):
            out += self.rfile.read(n)
            self.rfile.readline()
        self.rfile.readline()
        return out

    def log_message(self, *a):
        pass


class Proxy(Ctx):
    """A real proxy with the configuration that render_caddy makes, and an app that may or may not be there. No test of its own."""

    def setUp(self):
        super().setUp()
        self.dir = tempfile.TemporaryDirectory(prefix="edge")      # its own: a socket's path may not be long
        self.addCleanup(self.dir.cleanup)
        self.sock, self.admin, self.log = f"{self.dir.name}/http.sock", f"{self.dir.name}/admin.sock", f"{self.dir.name}/access.log"
        p = mock.patch.object(routing, "EDGE_SOCKET_IN", self.sock)
        p.start()
        self.addCleanup(p.stop)
        self.hold()
        first = Path(self.dir.name, "first.json")
        first.write_text(json.dumps(self.config()))
        home = {**{k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")}, **dict.fromkeys(("HOME", "XDG_DATA_HOME", "XDG_CONFIG_HOME"), self.dir.name)}
        self.proxy = subprocess.Popen([CADDY, "run", "--config", str(first)], env=home, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(self.proxy.wait, 10)
        self.addCleanup(self.proxy.terminate)
        for _ in range(200):
            with contextlib.suppress(OSError):
                if self.ask("/__paas/health")[0] == 200:
                    return
            time.sleep(0.05)
        self.fail("the proxy did not start")

    def hold(self) -> None:
        """A port for the app, kept: nobody answers there until it comes, and nobody else gets it (two tests at once had been given the same one)."""
        self.place = socket.socket()
        self.addCleanup(self.place.close)
        self.place.bind(("127.0.0.1", 0))
        self.port = self.place.getsockname()[1]

    def config(self, *more: str) -> dict:
        r = {"upstream": f"127.0.0.1:{self.port}", "release": OURS}
        cfg = pctl.render_caddy(self.ctx, {"a/production": {**r, "hosts": ["a.poc.test"]}, **{f"{m}/production": {**r, "hosts": [f"{m}.poc.test"]} for m in more}})
        cfg["admin"]["listen"] = f"unix/{self.admin}"
        cfg["logging"]["logs"]["access"]["writer"]["filename"] = self.log
        del cfg["apps"]["http"]["servers"]["local"]                # a port of the machine; not needed here
        return cfg

    def load(self, *more: str) -> None:
        c = _Unix(self.admin)
        c.request("POST", "/load", json.dumps(self.config(*more)), {"Content-Type": "application/json"})
        r = c.getresponse()
        self.assertEqual(r.status, 200, r.read()[:300])
        c.close()

    def ask(self, path, method="GET", body=None, **headers) -> tuple[int, dict, bytes, float]:
        t, c = time.monotonic(), _Unix(self.sock)
        with contextlib.closing(c):
            c.request(method, path, body, encode_chunked="Transfer_Encoding" in headers, headers={"Host": "a.poc.test", "X-Forwarded-Proto": "https", **{k.replace("_", "-"): v for k, v in headers.items()}})
            r = c.getresponse()
            return r.status, dict(r.getheaders()), r.read(), time.monotonic() - t

    def meanwhile(self, asks: list[tuple]) -> list:
        """Each of `asks` in a thread of its own; their answers are in the list when `join` was called on all threads."""
        out, threads = [None] * len(asks), []
        for i, (args, kw) in enumerate(asks):
            def go(i=i, args=args, kw=kw):
                out[i] = self.ask(*args, **kw)
            threads.append(threading.Thread(target=go))
            threads[-1].start()
        self.addCleanup(lambda: [t.join(30) for t in threads])
        self.threads = threads
        return out

    def app(self) -> http.server.HTTPServer:
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", self.port), _App, bind_and_activate=False)
        srv.socket.close()
        srv.socket, srv.seen = self.place, []
        srv.server_activate()
        threading.Thread(target=srv.serve_forever, args=(0.05,), daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return srv

    def logged(self) -> list[dict]:
        return [x for x in map(json.loads, Path(self.log).read_text().splitlines()) if x["request"]["uri"] != "/__paas/health"]


@unittest.skipUnless(CADDY, "needs the proxy binary: PAAS_TEST_CADDY=/path/to/caddy")
class TestWhoWaitsIsHandedOver(Proxy):
    def two_changes(self) -> tuple[list, list, list]:
        """Three visitors wait, the configuration changes twice, then the app comes: their answers, what the app saw, and the access log's lines."""
        before = len(self.logged())
        self.hold()                                                # where no app is yet, also the second time
        self.load()
        time.sleep(0.2)                                            # what a connection made in the very instant of a reload can meet: docs/architecture.md
        got = self.meanwhile([(("/one",), {"Cf_Connecting_Ip": "198.51.100.7", "X_Forwarded_For": "104.17.3.4, 198.51.100.7"}),
                              (("/two", "POST", "x" * 70_000), {}), (("/three", "POST", iter([b"in ", b"pieces"])), {"Transfer_Encoding": "chunked"})])
        time.sleep(0.6)
        self.load("b")
        time.sleep(0.6)
        self.load("b", "c")                                        # and another one: the wait is handed on again
        time.sleep(0.6)
        srv = self.app()
        for t in self.threads:
            t.join(20)
        time.sleep(0.2)
        return got, sorted(srv.seen), self.logged()[before:]

    def test_the_app_comes_after_the_new_configuration(self):
        """A proxy that is just closing can still take one that is handed on, and ends it: a page is asked for once more then, what sends something is
        not (routing.handed_over). On a very busy machine that was one try in seven here, and the test was red (R15-148): such a one is told so with a
        502 that has the release's name, never reached the app, and it does not happen five times running."""
        for _ in range(5):
            got, seen, log = self.two_changes()
            told = {u for u, g in zip(("/one", "/two", "/three"), got) if g[0] != 200}
            if not told:
                break
            self.assertEqual({(g[0], g[1].get(routing.UNREACHED)) for g in got if g[0] != 200}, {(502, OURS)})
            self.assertEqual(seen, sorted({"/one", "/two", "/three"} - told), "who is told that nobody answered did not reach the app")
            self.assertEqual(sorted((x["request"]["uri"], x["status"]) for x in log), sorted((u, 502 if u in told else 200) for u in ("/one", "/two", "/three")))
        self.assertEqual([g[0] for g in got], [200] * 3, [(g[0], g[1], round(g[3], 2)) for g in got])
        self.assertTrue(all(1.7 < g[3] < 4 for g in got), "they waited for the app, and no longer")
        self.assertEqual(seen, ["/one", "/three", "/two"], "each reached the app once")
        one, two, three = (json.loads(g[2]) for g in got)
        self.assertEqual((one["for"], one["proto"], one["host"]), (["198.51.100.7"], "https", "a.poc.test"), "the app sees what it saw without the way round")
        self.assertEqual((two["body"], three["body"]), ("x" * 70_000, "in pieces"))
        self.assertEqual({g[1]["X-Paas-Release"] for g in got}, {OURS})
        self.assertEqual(sorted(x["request"]["uri"] for x in log), ["/one", "/three", "/two"], "one line for each visitor, not one for each part of the way")
        self.assertEqual({x["status"] for x in log}, {200})
        self.assertEqual({x["resp_headers"]["X-Paas-Release"][0] for x in log}, {OURS})

    def test_nobody_waits_twice(self):
        """Who has waited the whole time is told so then; and who says that he was handed on four times is not handed on again,
        whatever else he says there."""
        got = self.meanwhile([(("/alone",), {}), (("/loop",), {routing.AGAIN.replace("-", "_"): "1111"})])
        for t in self.threads:
            t.join(20)
        self.assertEqual([(g[0], g[1]["X-Paas-Unreached"]) for g in got], [(502, OURS)] * 2)
        self.assertTrue(all(4.9 < g[3] < 7 for g in got), [g[3] for g in got])
        got = self.meanwhile([(("/again",), {}), (("/loop2",), {routing.AGAIN.replace("-", "_"): "1111"}), (("/third",), {routing.AGAIN.replace("-", "_"): "x111"})])
        for names in (("b",), ("b", "c")):
            time.sleep(0.6)
            self.load(*names)
        for t in self.threads:
            t.join(20)
        self.assertEqual([(g[0], g[1]["X-Paas-Unreached"]) for g in got], [(502, OURS)] * 3)
        self.assertTrue(6 < got[0][3] < 8 and got[1][3] < 1 < got[2][3] < 2, [g[3] for g in got])
        time.sleep(0.2)
        self.assertEqual(sorted(x["request"]["uri"] for x in self.logged()), ["/again", "/alone", "/loop", "/loop2", "/third"])

    def test_what_reached_the_app_is_not_sent_again(self):
        srv = self.app()
        for n, form in enumerate((("POST", "a form"), ("GET",)), 1):
            got = self.ask("/dies", *form)
            time.sleep(0.3)                                        # a second one would be on its way when the answer is there
            self.assertEqual((got[0], got[1]["X-Paas-Unreached"], srv.seen), (502, OURS, ["/dies"] * n))


@unittest.skipUnless(CADDY, "needs the proxy binary: PAAS_TEST_CADDY=/path/to/caddy")
class TestTheOneBeforeWasJustClosing(Proxy):
    """The front door asks itself again in the very instant of a reload: a connection that the server from before still took ends without an answer.
    It showed itself once in 84 reloads under load, as a 502 without a name that no log had. Here it is so each time: the way to itself leads
    through a door that closes on the first `shut` who come."""

    def config(self, *more: str) -> dict:
        self.door = f"{self.dir.name}/door.sock"
        said = json.dumps(super().config(*more))
        mine = json.dumps({"dial": f"unix/{self.sock}"})
        self.assertEqual(said.count(mine), 1)
        return json.loads(said.replace(mine, json.dumps({"dial": f"unix/{self.door}"})))

    def closing(self, shut: int) -> list[str]:
        """The paths that came to the door."""
        came, door = [], socket.socket(socket.AF_UNIX)
        door.bind(self.door)
        door.listen(16)
        self.addCleanup(door.close)
        self.addCleanup(door.shutdown, socket.SHUT_RDWR)

        def on(c):
            with c, socket.socket(socket.AF_UNIX) as real:
                real.connect(self.sock)
                head = c.recv(1 << 16)
                came.append(head.split()[1].decode())
                if came.count(came[-1]) <= shut:
                    return
                real.sendall(head)
                while got := real.recv(1 << 16):
                    c.sendall(got)

        def go():
            with contextlib.suppress(OSError):
                while True:
                    threading.Thread(target=on, args=(door.accept()[0],), daemon=True).start()
        threading.Thread(target=go, daemon=True).start()
        return came

    def wait(self, shut: int, *asks) -> tuple[list, list, list]:
        came = self.closing(shut)
        got = self.meanwhile(list(asks))
        time.sleep(0.6)
        self.load("b")
        srv = self.app()
        for t in self.threads:
            t.join(20)
        time.sleep(0.2)
        return got, sorted(came), sorted(srv.seen)

    def test_a_page_is_asked_for_once_more_and_a_form_is_not(self):
        got, came, seen = self.wait(1, (("/page",), {}), (("/form", "POST", "x=1"), {}))
        self.assertEqual([g[0] for g in got], [200, 502])
        self.assertEqual((came, seen), (["/form", "/page", "/page"], ["/page"]))
        self.assertEqual(got[1][1]["X-Paas-Unreached"], OURS)
        self.assertEqual(sorted((x["request"]["uri"], x["status"]) for x in self.logged()), [("/form", 502), ("/page", 200)], "each has its line")

    def test_and_not_for_ever(self):
        got, came, seen = self.wait(9, (("/page",), {}))
        self.assertEqual((got[0][0], got[0][1]["X-Paas-Unreached"], came, seen), (502, OURS, ["/page"] * 2, []))
        self.assertEqual([(x["request"]["uri"], x["status"]) for x in self.logged()], [("/page", 502)])


@unittest.skipUnless(CADDY, "needs the proxy binary: PAAS_TEST_CADDY=/path/to/caddy")
class TestANewNumberOfCopies(TestWhoWaitsIsHandedOver):
    """The addresses are in files, which change before the configuration does: in between, the one from before goes on with them."""
    test_the_app_comes_after_the_new_configuration = test_nobody_waits_twice = test_what_reached_the_app_is_not_sent_again = None

    def config(self, *more: str) -> dict:
        live = self.ctx.state / "caddy" / "live"
        live.mkdir(parents=True, exist_ok=True)
        n = 1 + len(more)
        self.routes = {"a/production": {"hosts": ["a.poc.test"], "release": OURS, "upstream": ",".join([f"127.0.0.1:{self.port}"] * n)}}
        with mock.patch.object(routing, "LIVE_MOUNT", str(live)):
            cfg = pctl.render_caddy(self.ctx, self.routes, live=True)
        routing.write_live(pctl, self.ctx, self.routes)
        cfg["admin"]["listen"] = f"unix/{self.admin}"
        cfg["logging"]["logs"]["access"]["writer"]["filename"] = self.log
        del cfg["apps"]["http"]["servers"]["local"]
        return cfg

    def test_every_request_in_between_is_answered(self):
        srv = self.app()
        for more in (("second",), ("second", "third"), ()):
            self.config(*more)                                     # the files, and not yet the configuration
            got = [self.ask("/before") for _ in range(3)]
            self.load(*more)
            time.sleep(0.2)                                        # what a connection made in the very instant of a reload can meet: docs/architecture.md
            got += [self.ask("/after") for _ in range(3)]
            self.assertEqual([g[0] for g in got], [200] * 6, more)
            self.assertLess(max(g[3] for g in got), 1, "at once")
        self.assertEqual(len(srv.seen), 18)


@unittest.skipUnless(CADDY, "needs the proxy binary: PAAS_TEST_CADDY=/path/to/caddy")
class TestTheLogIsTurnedOver(Proxy):
    def config(self, *more: str) -> dict:
        cfg = super().config(*more)
        cfg["logging"]["logs"]["access"]["writer"]["roll_size_mb"] = 1
        return cfg

    def test_every_request_is_counted_once(self):
        """What came between two looks and stood at the end of the file before: it was packed at once, and nobody found it again (R15-58)."""
        self.app()
        store, cur, asked, long = {}, None, 0, "x" * 6000
        for burst in (60, 130, 5, 160, 5):                         # 1 MB is about 150 of these
            for _ in range(burst):
                self.assertEqual(self.ask("/" + long)[0], 200)
            asked += burst
            time.sleep(0.5)
            cur = intel.fold_files(store, self.log, cur, 0)
        self.assertGreaterEqual(len(list(Path(self.log).parent.glob("access-*"))), 2, "the log was turned over at least twice")
        self.assertEqual(sum(v[0] for row in store["m"].values() for v in row.values()), asked)


class TestRendered(Ctx):
    def test_only_a_wait_that_was_cut_off_is_handed_over(self):
        self.assertEqual(routing.PATIENCE["try_duration"], "5s", "routing.WAITED says the same in milliseconds")
        over = pctl.render_caddy(self.ctx, {}, live=True)["apps"]["http"]["servers"]["edge"]["errors"]["routes"][0]
        self.assertEqual(over["handle"][1]["routes"][0]["handle"][0]["upstreams"], [{"dial": "unix/" + routing.EDGE_SOCKET_IN}])
        (whole,), = (m["vars_regexp"].values() for m in over["match"][0]["not"] if "vars_regexp" in m)
        self.assertEqual([bool(re.search(whole["pattern"], s)) for s in ("0.4", "999.9", "4999.99", "5000", "5000.1", "12000.4", "500.1234")],
                         [False, False, False, True, True, True, False])


if __name__ == "__main__":
    unittest.main()
