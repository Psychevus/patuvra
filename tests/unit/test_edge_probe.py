"""The platform's own request through the edge (pctl/routing.py probe): what an app may answer, and where a redirect leads.

It followed every redirect to wherever the app named. An app whose first page sends to its own full address (WordPress does)
was looked up in public DNS, left the server, and its deploy failed with "proxy verification failed (status=0)"; one that sends
to a sign-in elsewhere had root ask that address, with the preview's pass in the request."""
import json
import os
import subprocess
import sys
import threading
import time
import types
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "pctl"))
import pctl as P  # noqa: E402
import comeup  # noqa: E402
import reach  # noqa: E402
import routing  # noqa: E402

HOST = "shop.example.com"


class Site(BaseHTTPRequestHandler):
    more, over = 0, threading.Event()               # so many bytes of a page never come

    def do_GET(self):
        self.server.seen.append((self.path, self.headers["Host"], self.headers.get("Cookie")))
        self.server.forwarded = {k[12:]: v for k, v in self.headers.items() if k.startswith("X-Forwarded-")}
        time.sleep(self.server.slow)
        code, to = self.server.pages.get(self.path, (404, None))
        page = to.encode() if to and to.startswith("<") else b""
        self.send_response(code)
        self.send_header("X-Paas-Release", self.server.name)
        if to and not page:
            self.send_header("Location", to)
        self.send_header("Content-Length", str(len(page) + (self.more if page else 0)))
        self.end_headers()
        if page:
            self.wfile.write(page)
            self.more and self.over.wait(5)

    def log_message(self, *a):
        pass


class Probe(unittest.TestCase):
    def serve(self, name, pages):
        s = ThreadingHTTPServer(("127.0.0.1", 0), Site)
        s.name, s.pages, s.seen, s.slow = name, pages, [], 0
        t = threading.Thread(target=s.serve_forever, kwargs={"poll_interval": .02}, daemon=True)
        t.start()
        self.addCleanup(t.join)
        self.addCleanup(s.server_close)
        self.addCleanup(s.shutdown)
        return s, f"http://127.0.0.1:{s.server_address[1]}"

    def ask(self, pages, path="/", **kw):
        self.edge, url = self.serve("r1", pages)
        return routing.probe(P, types.SimpleNamespace(p={"proxy_url": url + "/"}), HOST, path, 3, **kw)

    def test_its_own_full_address_is_followed_through_the_edge(self):
        for to in (f"http://{HOST}/wp-admin/install.php", f"https://{HOST.upper()}/wp-admin/install.php", "/wp-admin/install.php",
                   f"//{HOST}/wp-admin/install.php"):
            with self.subTest(to):
                self.assertEqual(self.ask({"/": (302, to), "/wp-admin/install.php": (200, None)}, gate="pass"), (200, "r1"))
                self.assertEqual(self.edge.seen, [(p, HOST, f"{P.PREVIEW_COOKIE}=pass") for p in ("/", "/wp-admin/install.php")])

    def test_the_query_goes_along(self):
        self.assertEqual(self.ask({"/": (302, f"https://{HOST}/a?next=%2Fb"), "/a?next=%2Fb": (200, None)}), (200, "r1"))

    def test_another_host_is_never_asked(self):
        other, url = self.serve("another", {"/": (200, None), "/login": (200, None)})
        for to in (url + "/login", url, url.replace("http://", "http://shop.example.com@")):
            with self.subTest(to):
                self.assertEqual(self.ask({"/": (302, to)}, gate="pass"), (302, "r1"))
        self.assertEqual(other.seen, [])

    def test_https_to_itself_is_an_answer_and_no_loop(self):
        self.assertEqual(self.ask({"/": (301, f"https://{HOST}/")}), (301, "r1"))
        self.assertEqual(len(self.edge.seen), 1)
        self.assertEqual(self.ask({"/": (302, "/a"), "/a": (302, "/")}), (302, "r1"))
        self.assertLess(len(self.edge.seen), 15)

    def test_what_counts_as_an_answer(self):
        self.assertEqual([routing.answers(s) for s in (0, 200, 204, 302, 399, 400, 401, 404, 500, 503)],
                         [False, True, True, True, True, False, True, False, False, False])
        self.assertEqual(self.ask({"/": (503, None)}), (503, "r1"))
        self.assertEqual(self.ask({"/": (302, f"http://{HOST}/gone")}), (404, "r1"))

    def test_a_page_that_refuses_and_sends_a_browser_to_its_sign_in(self):
        """R14-289, with the page of Jenkins 2.5 as it is."""
        jenkins = ("<html><head><meta http-equiv='refresh' content='1;url=/login?from=%2F'/><script id='redirect' data-redirect-url='/login?from=%2F' src='/static/a/scripts/"
                   "redirect.js'></script></head><body style='background-color:white; color:white;'>\nAuthentication required\n<!--\n-->\n\n</body></html>")
        self.assertEqual(self.ask({"/": (403, jenkins), "/login?from=%2F": (200, None)}, gate="pass"), (200, "r1"))
        self.assertEqual(self.edge.seen, [(p, HOST, f"{P.PREVIEW_COOKIE}=pass") for p in ("/", "/login?from=%2F")])
        other, url = self.serve("another", {"/login": (200, None)})
        for page, pages, want in (
                ('<META content="0; URL=https://shop.example.com/a?b=1&amp;c=2" HTTP-EQUIV=Refresh>', {"/a?b=1&c=2": (200, None)}, 200),
                ('<meta http-equiv="refresh" content="0;url=login">', {"/login": (401, None)}, 401), ('<meta http-equiv=refresh content="0;url=/a">', {"/a": (302, "/b"), "/b": (200, None)}, 200),
                (jenkins, {}, 403), (jenkins, {"/login?from=%2F": (500, None)}, 403),                    # nor is there a sign-in
                ('<meta http-equiv="refresh" content="0;url=/">', {}, 403), ('<meta http-equiv="refresh" content="5">', {"/5": (200, None)}, 403),
                (f'<meta http-equiv="refresh" content="0;url={url}/login">', {"/login": (200, None)}, 403),       # elsewhere: nobody asks there
                ('<meta name="twitter:url" content="url=/login">', {"/login": (200, None)}, 403), ("<html>Blocked host: shop.example.com</html>", {}, 403)):
            with self.subTest(page):
                self.assertEqual(self.ask({"/": (403, page), **pages}), (want, "r1"))
                self.assertLess(len(self.edge.seen), 5)
        self.assertEqual(other.seen, [])
        self.assertEqual(self.ask({"/": (403, '<meta http-equiv="refresh" content="0;url=http://[shop/login">')}), (403, "r1"))       # no address at all
        self.edge, url = self.serve("r1", {"/": (403, "<html><head>")})
        with mock.patch.object(Site, "more", 100):                                                        # and a page that does not come to its end
            self.assertEqual(routing.probe(P, types.SimpleNamespace(p={"proxy_url": url + "/"}), HOST, "/", .3), (403, "r1"))
            Site.over.set()
        for code in (400, 404, 500):                                                                      # what says these is not there, wherever it sends
            self.assertEqual(self.ask({"/": (code, jenkins), "/login?from=%2F": (200, None)}), (code, "r1"))

    def test_it_does_not_leave_by_the_way_that_http_proxy_names(self):
        """A server behind a company's proxy: `pctl deploy` and `pctl rollback` by hand asked that one for the app at 127.0.0.1, and every release failed."""
        there, url = self.serve("the company's", {"/": (200, None)})
        with mock.patch.dict(os.environ, {"http_proxy": url, "HTTP_PROXY": url, "all_proxy": url}):
            for k in ("no_proxy", "NO_PROXY"):
                os.environ.pop(k, None)
            self.assertEqual(self.ask({"/": (200, None)}), (200, "r1"))
        self.assertEqual(there.seen, [])

    def proven(self, *got, seconds=0.1, why="", parts=lambda now: [], wait=120, began=None, call=None):
        """routing.proven with these answers, one after the other and the last one again and again: (what it says, how often it asked, after how long).
        `parts(now)`: what of the app is still on its way. `call(spec, ask)`: another function than that."""
        got, now, asked, self.steps, self.looks = list(got), [0.0], [], [], []

        def ask():
            now[0] += seconds
            asked.append(got[0] if len(got) == 1 else got.pop(0))
            return asked[-1]

        def missing(p, project, service):
            self.looks.append((project, service))
            return lambda: parts(now[0])
        clock = types.SimpleNamespace(monotonic=lambda: now[0], sleep=lambda s: now.__setitem__(0, now[0] + s))
        sp = {"release": "r1", "project": "shop-production-r1", "meta": {"route_service": "web"}, "env_config": {"wait_timeout": str(wait)}}
        with mock.patch.object(routing, "time", clock), mock.patch.object(reach, "why_not", lambda p, ctx, spec: why), \
                mock.patch.object(comeup, "missing", missing), mock.patch.object(P, "step", lambda ctx, *words: self.steps.append(words)):
            return (call or (lambda sp, ask: routing.proven(P, None, sp, ask, began)))(sp, ask), len(asked), round(now[0])

    def test_a_release_proves_itself(self):
        self.assertEqual(self.proven((502, ""), (200, "r0"), (404, "r1"), (302, "r1"))[:2], ("", 4))
        self.assertEqual(self.proven((200, "r0")), ("status=200", 20, 12), "the edge still sends the requests to another one")
        self.assertEqual(self.proven((0, ""), seconds=5), ("status=0", 20, 110), "it takes connections and is slow: it gets its twenty tries")

    def test_one_that_takes_no_connection_is_given_up_soon_and_the_reason_is_named(self):
        """R14-251: an app that listens for itself alone took two minutes under the platform's lock, and its owner read "status=0"."""
        said, asked, took = self.proven((0, ""), seconds=5, why="nothing takes a connection")
        self.assertEqual((said, asked), ("status=0: nothing takes a connection", 4))
        self.assertLess(took, 25)
        self.assertEqual(self.proven((502, ""), why="nothing takes a connection"), ("status=502: nothing takes a connection", 20, 12))
        self.assertEqual(self.proven((0, ""), (0, ""), (0, ""), (200, "r1"), seconds=5, why="nothing takes a connection")[0], "", "it listens a little late")

    def test_an_error_while_its_database_sets_itself_up_is_not_counted(self):
        """R14-271: WordPress answers 500 until its database is there. Twenty tries were over after ten seconds."""
        first = (lambda now: ["db"] if now < 40 else [])
        said, _, took = self.proven(*[(500, "r1")] * 38, (302, "r1"), parts=first)
        self.assertEqual((said, self.looks), ("", [("shop-production-r1", "web")]))
        self.assertEqual(self.steps, [("switch", "it answers with status 500, and db is not ready yet: waiting for that")])
        self.assertTrue(35 < took < 45, took)
        said, _, took = self.proven((500, "r1"), parts=first)
        self.assertEqual(said, "status=500")
        self.assertTrue(48 < took < 55, "all is there, and it gets its twenty tries from then on: %s" % took)
        said, _, took = self.proven((503, "r1"), parts=lambda now: ["db", "search"], wait=60)
        self.assertEqual((said, self.steps[0][1]), ("status=503", "it answers with status 503, and db and search are not ready yet: waiting for that"))
        self.assertTrue(70 < took < 75, "no longer than the app may take to come up: %s" % took)

    def test_nothing_else_is_waited_for(self):
        """Its own 404 is no matter of the database; a 502 is the edge's; and another release's error says nothing of this one."""
        for got in ((404, "r1"), (502, ""), (500, "r0"), (200, "r0")):
            with self.subTest(got):
                self.assertEqual(self.proven(got, parts=lambda now: ["db"]), (f"status={got[0]}", 20, 12))
                self.assertEqual((self.steps, self.looks), ([], []))

    def ready(self, *got, began=0.0, **kw):
        def call(sp, ask):
            with mock.patch.object(routing, "behind", lambda p, ctx, spec, host: ask()):
                return routing.ready(P, None, sp, HOST, began)
        return self.proven(*got, call=call, **kw)

    def test_before_the_visitors_come_not_yet_is_waited_for(self):
        """Ghost listens at once and says 503 until it has set up its database, 18 seconds: every try of it was over after ten (R14-278)."""
        for status in (502, 503, 504):
            with self.subTest(status):
                self.assertEqual(self.ready(*[(status, "r1")] * 30, (200, "r1"))[0], "")
                self.assertEqual(self.steps, [("start", f"it is healthy and answers with status {status}, not yet: waiting for it (<= 120s)")])
        self.assertEqual(self.ready((503, "r1"), wait=60)[::2], ("status=503", 72), "as long as it may take to come up, and its twenty tries")
        self.ready((0, ""), *[(503, "r1")] * 5, (200, "r1"), seconds=3)
        self.assertEqual(len(self.steps), 1, "it is said once, and also where nobody answered at first")
        self.assertEqual(self.ready((503, "r1"), wait=60, began=-50.0)[::2], ("status=503", 23), "since its containers were started")
        self.assertEqual(self.ready((503, "r1"), wait=60, began=-70.0)[1:], (20, 12))

    def test_and_what_is_wrong_is_told_soon(self):
        """The platform's lock is held meanwhile. `ready` goes by the measure of `proven`."""
        for got in ((500, "r1"), (404, "r1"), (403, "r1"), (502, ""), (200, "r0")):
            with self.subTest(got):
                self.assertEqual(self.ready(got), (f"status={got[0]}", 20, 12))
                self.assertEqual(self.steps, [])
        self.assertEqual(self.ready((401, "r1")), ("", 1, 0))
        self.assertEqual(self.ready((0, ""), seconds=5, why="nothing takes a connection")[0], "status=0: nothing takes a connection")
        said, _, took = self.ready((500, "r1"), parts=lambda now: ["db"] if now < 40 else [])
        self.assertTrue(said == "status=500" and 48 < took < 55, took)
        self.assertEqual(self.proven((503, "r1")), ("status=503", 20, 12), "once the visitors are there they do not wait")

    def test_nobody_can_ask(self):
        """The proxy does not run: the deploy goes on, and asks through the edge as before."""
        self.assertEqual(self.ready(None), ("", 1, 0))
        self.assertEqual(self.ready((503, "r1"), None, (200, "r1"))[0], "", "for a moment")

    def behind(self, *ups, path="/", pid=4711, answer=None):
        """routing.behind with a program of its own, as in the proxy's network."""
        def run(cmd, **kw):
            self.assertEqual((cmd[:3], kw.pop("check")), (["nsenter", f"--net=/proc/{pid}/ns/net", "--"], False))
            return answer or subprocess.run(cmd[3:], capture_output=True, text=True, **kw)
        sp = {"app": "shop", "env": "production", "release": "r1", "meta": {"route_service": "web", "port": 8080, "health_path": path}}
        with mock.patch.object(reach, "stands", return_value=pid), mock.patch.object(reach, "at", return_value=[u.removeprefix("http://") for u in ups]), \
                mock.patch.object(P, "run", run), mock.patch.object(routing, "ASKED_FOR", 1):
            return routing.behind(P, None, sp, HOST)

    def test_it_is_asked_itself_as_the_proxy_asks(self):
        web, url = self.serve("", {"/": (302, f"https://{HOST}/up?x=1"), "/up?x=1": (204, None)})
        self.assertEqual(self.behind(url), (204, "r1"))
        self.assertEqual(web.seen, [("/", HOST, None), ("/up?x=1", HOST, None)])
        self.assertEqual(web.forwarded, {"Host": HOST, "Proto": "http", "For": "127.0.0.1"})
        with mock.patch.dict(os.environ, {"http_proxy": "http://127.0.0.1:9"}):
            self.assertEqual(self.behind(url, path="/up?x=1"), (204, "r1"))

    def test_with_copies_one_that_does_not_do_well_is_the_answer(self):
        good, bad = self.serve("", {"/": (200, None)})[1], self.serve("", {"/": (503, None)})[1]
        self.assertEqual(self.behind(good, good), (200, "r1"))
        self.assertEqual((self.behind(good, bad), self.behind(bad, good)), ((503, "r1"), (503, "r1")))
        slow, url = self.serve("", {"/": (200, None)})
        slow.slow = 1.6
        self.assertEqual(self.behind(good, url), (0, ""), "no answer in time")
        nobody, gone = self.serve("", {})
        nobody.shutdown()
        nobody.server_close()
        self.assertEqual(self.behind(good, gone), (502, ""), "what the proxy would say")

    def test_one_that_listens_a_little_late_is_waited_for_as_the_proxy_does(self):
        late, url = self.serve("", {"/": (200, None)})
        port = late.server_address[1]
        late.shutdown()
        late.server_close()
        new = []

        def again():
            time.sleep(0.5)
            new.append(ThreadingHTTPServer(("127.0.0.1", port), Site))
            new[0].name, new[0].pages, new[0].seen, new[0].slow = "", {"/": (200, None)}, [], 0
            new[0].serve_forever(poll_interval=.02)
        t = threading.Thread(target=again, daemon=True)
        t.start()
        got = self.behind(url)
        new[0].shutdown()
        new[0].server_close()
        t.join()
        self.assertEqual(got, (200, "r1"))

    def test_who_cannot_be_asked(self):
        self.assertIsNone(self.behind("10.0.0.1:80", pid=0))
        self.assertEqual(self.behind("10.0.0.1:80", "shop-production-r1-web-2:80"), (502, ""), "a copy that does not run has no address")
        for out, rc in (("", 0), ("[200]", 1), ("null", 0), ("[]", 0), ("{", 0)):
            with self.subTest(out=out, rc=rc):
                self.assertIsNone(self.behind("10.0.0.1:80", answer=subprocess.CompletedProcess([], rc, out, "")))
        with mock.patch.object(P, "inspect", return_value=[{"State": {"Pid": 77}}]):
            self.assertEqual(reach.stands(P, types.SimpleNamespace(p={"proxy_container": "caddy"})), 77)
        with mock.patch.object(P, "inspect", return_value=[]):
            self.assertEqual(reach.stands(P, types.SimpleNamespace(p={"proxy_container": "caddy"})), 0)

    def test_nobody_there(self):
        ctx = types.SimpleNamespace(p={"proxy_url": "http://127.0.0.1:1"})
        self.assertEqual(routing.probe(P, ctx, HOST, "/", 1), (0, ""))


if __name__ == "__main__":
    unittest.main()
