"""Whether the proxy gets through to each app (pctl/reach.py, R14-244): the connections with real sockets, the rest with a stand-in for them.
From inside the proxy's network on a server: poc/install-test-guest.sh."""
import contextlib
import json
import socket
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))

import loopport  # noqa: E402
import intel  # noqa: E402
import notify  # noqa: E402
import pctl  # noqa: E402
import reach  # noqa: E402
import situation  # noqa: E402

R1, R2 = "1" * 64, "2" * 64


class Connections(unittest.TestCase):
    def test_who_takes_one_who_refuses_and_who_says_nothing(self):
        here, full = socket.create_server(("127.0.0.1", 0)), socket.create_server(("127.0.0.1", 0), backlog=0)
        name = {k: "127.0.0.1:%d" % s.getsockname()[1] for k, s in (("here", here), ("full", full))}
        name["gone"] = f"127.0.0.1:{loopport.kept(self.addCleanup)}"
        waiting = []
        for _ in range(3):                                       # its queue is full: the next one gets no answer, as from a firewall that drops
            s = socket.socket()
            s.setblocking(False)
            s.connect_ex(full.getsockname())
            waiting.append(s)
        self.addCleanup(lambda: [s.close() for s in (here, full, *waiting)])
        r = subprocess.run([sys.executable, "-I", "-S", "-c", reach._TRY, "0.6"], input=json.dumps(list(name.values())), capture_output=True, text=True, timeout=30)
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        self.assertEqual(json.loads(r.stdout), {name["here"]: 0, name["gone"]: reach.REFUSED})
        r = subprocess.run([sys.executable, "-I", "-S", "-c", reach._TRY, "0.6"], input="[]", capture_output=True, text=True, timeout=30)
        self.assertEqual(json.loads(r.stdout), {})


class Watch(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.t = Path(t.name)
        self.now, self.events, self.asked = 1_800_000_000.0, [], []
        self.apps = {"shop/production": (R1, "10.9.0.2:80,10.9.0.3:80"), "blog/production": (R1, "10.9.0.9:3000")}
        self.planes, self.fence, self.proxy = [], None, {"Pid": 77, "Running": True}
        self.answer: dict | None = {}                            # what is not in it takes the connection
        self.inside: dict | None = {}                            # asked in its own container: one that refuses does so there too, a firewall does not stand there
        self.health: dict[str, str] = {}
        self.p = types.SimpleNamespace(
            run=self.run_, now=lambda: self.now, iso=lambda: f"t{int(self.now) % 1_800_000_000}", read_json=self.read, read_text=self.text,
            write_atomic=lambda f, s: f.write_text(s), upstreams=pctl.upstreams, IPV4_DIAL_RE=pctl.IPV4_DIAL_RE, live_name=pctl.live_name,
            routes_table=lambda ctx: {k: {"hosts": ["x"], "upstream": up} for k, (_, up) in self.apps.items()}, plane_routes=lambda ctx: self.planes,
            fenced_now=lambda ctx: self.fence, inspect=lambda names: [{"State": self.proxy}] if self.proxy else [], containers=self.containers)
        self.ctx = types.SimpleNamespace(state=self.t, p={"proxy_container": "edge"}, event=lambda kind, **k: self.events.append((kind, k)),
                                         active=lambda a, e: {"release": self.apps[f"{a}/{e}"][0]} if f"{a}/{e}" in self.apps else None)
        (self.t / "caddy" / "live").mkdir(parents=True)
        self.dialed = ""

    @staticmethod
    def read(f, default=None):
        return json.loads(f.read_text()) if f.exists() else default

    @staticmethod
    def text(f, default=None):
        return f.read_text() if f.exists() else default

    def containers(self, labels):
        """One for each address that the route names now; its process has the number 1000 + the last number of the address."""
        who = "/".join(x.split("=")[1] for x in labels if x.startswith(("paas.app=", "paas.env="))) or labels[0]
        ups = self.apps[who][1] if who in self.apps else self.dialed if who.startswith("blog") else self.planes[0]["upstream"]
        return [{"State": {"Running": True, "Pid": 1000 + int(ip.rsplit(".", 1)[1]) if "." in ip else 999, "Health": {"Status": self.health.get(who, "healthy")}},
                 "Config": {"Labels": {}}, "NetworkSettings": {"Networks": {"other": {"IPAddress": "10.8.0.1"}, "app": {"IPAddress": ip}}}}
                for ip in (u.rsplit(":", 1)[0] for u in ups.split(","))]

    def run_(self, cmd, check=True, input=None, timeout=None):
        pid, them = int(cmd[1].removeprefix("--net=/proc/").removesuffix("/ns/net")), json.loads(input)
        self.assertEqual((cmd[0], cmd[2], "-I" in cmd), ("nsenter", "--", True))
        if pid == 77:
            self.asked.append(them)
            answer, get = self.answer, lambda a: self.answer.get(a, 0)
        else:
            self.assertEqual([1000 + int(a.split(":")[0].rsplit(".", 1)[1]) for a in them], [pid], "each is asked for its own address")
            answer, get = self.inside, lambda a: self.inside.get(a, reach.REFUSED if self.answer.get(a) == reach.REFUSED else 0)
        if answer is None:
            return types.SimpleNamespace(returncode=1, stdout="", stderr=f"nsenter: cannot open /proc/{pid}/ns/net")
        return types.SimpleNamespace(returncode=0, stdout=json.dumps({a: get(a) for a in them if get(a) != "silent"}), stderr="")

    def looks(self, n: int, seconds: int = 60) -> list:
        out = []
        for _ in range(n):
            out.append(reach.watch(self.p, self.ctx))
            self.now += seconds
        return out

    def test_everybody_is_asked_once_a_minute_and_nothing_is_said(self):
        self.assertEqual(self.looks(4, 30), [[]] * 4)
        self.assertEqual(self.asked, [["10.9.0.2:80", "10.9.0.3:80", "10.9.0.9:3000"]] * 2)
        self.assertEqual((self.events, reach.findings(self.p, self.ctx), reach.known(self.p, self.ctx)), ([], [], {}))

    def test_what_the_proxy_dials_now_is_asked_not_what_the_route_began_with(self):
        (self.t / "caddy" / "live" / "blog.production.up").write_text("10.9.0.77:3000\n")
        self.looks(1)
        self.assertEqual(self.asked, [["10.9.0.2:80", "10.9.0.3:80", "10.9.0.77:3000"]])

    def test_one_that_does_not_listen_any_more(self):
        self.answer = {"10.9.0.9:3000": reach.REFUSED}
        self.assertEqual(self.looks(2), [["blog/production: its containers run, and nothing takes a connection at the port that the proxy asks for"]] * 2)
        self.assertEqual((self.events, reach.findings(self.p, self.ctx)), ([], []), "an app may take a minute for a start")
        self.looks(5)
        (kind, said), = self.events
        self.assertEqual((kind, said["app"], said["env"], said["since"]), ("app.unreached", "blog", "production", "t0"))
        self.assertEqual(notify.message({"event": kind, **said}), ("Nobody gets through to it, though it runs",
                         "blog/production - its containers run, and nothing takes a connection at the port that the proxy asks for", "urgent"))
        f, = reach.findings(self.p, self.ctx)
        self.assertEqual((f["severity"], f["subject"], f["title"]), ("critical", "blog/production", "Nobody gets through to blog/production, though its containers run"))
        self.assertEqual([a["command"] for a in f["actions"]], ["pctl logs blog production -n 100", "pctl restart blog production"])
        self.assertIn("does not listen", f["hypotheses"][0]["text"])
        self.now += 6 * 3600
        self.looks(2)
        self.assertEqual(len(self.events), 2, "and again every six hours")
        self.answer = {}
        self.assertEqual(self.looks(2), [[], []])
        self.assertEqual([k for k, _ in self.events], ["app.unreached", "app.unreached", "app.reached"])
        self.assertEqual(reach.findings(self.p, self.ctx), [])

    def test_several_at_once_are_one_message_about_the_firewall(self):
        self.answer = dict.fromkeys(["10.9.0.2:80", "10.9.0.3:80", "10.9.0.9:3000"], "silent")
        self.looks(3)
        (kind, said), = self.events
        self.assertEqual((kind, said["apps"], said["count"], "app" in said), ("app.unreached", ["shop/production", "blog/production"], 2, False))
        self.assertTrue(notify.message({"event": kind, **said})[1].startswith("shop/production, blog/production - its containers run"))
        f, = reach.findings(self.p, self.ctx)
        self.assertEqual((f["title"], f["actions"][0]["command"]), ("Nobody gets through to 2 apps, though their containers run", reach.RULES))
        self.assertIn("firewall", f["hypotheses"][0]["text"])
        ts = "2027-01-15T08:00:00Z"
        self.assertEqual(set(situation.onsets([{"ts": ts, "event": kind, **said}])), {"app:shop/production", "app:blog/production"})
        story, = intel.stories([{"ts": ts, "event": kind, **said}])
        self.assertEqual((story["title"], story["tone"], story["subject"]), ("Nobody got through to 2 apps", "bad", "platform"))
        self.answer = {}
        self.looks(1)
        kind, said = self.events[-1]
        self.assertEqual((kind, said["count"]), ("app.reached", 2))
        self.assertEqual(situation.onsets([{"ts": ts, "event": k, **s} for k, s in self.events]), {})
        self.assertEqual(intel.stories([{"ts": ts, "event": kind, **said}])[0]["title"], "Visitors get through to 2 apps again")

    def test_whose_doing_it_is_says_the_same_question_from_the_inside(self):
        """A queue full of connections that a program never took looks from outside like a firewall that drops them, and a rule that refuses
        (REJECT) like a program that is not there. Each of the two was told of the other's fault."""
        shop, blog = ["10.9.0.2:80", "10.9.0.3:80"], "10.9.0.9:3000"
        for outside, inside, how in (("silent", {blog: "silent"}, "stuck"), (reach.REFUSED, {blog: "silent"}, "stuck"), (reach.REFUSED, {blog: 0}, "silent"),
                                     ("silent", {blog: reach.REFUSED}, "refused"), ("silent", None, "silent"), (reach.REFUSED, None, "refused")):
            self.answer, self.inside, self.events = {blog: outside}, inside, []
            (self.t / reach.STATE).unlink(missing_ok=True)
            with self.subTest(outside=outside, inside=inside):
                self.assertEqual(self.looks(3), [[f"blog/production: {reach.SAID[how]}"]] * 3)
                f, = reach.findings(self.p, self.ctx)
                self.assertEqual("firewall" in f["hypotheses"][0]["text"], how == "silent")
                self.assertEqual(any(a["command"] == reach.RULES for a in f["actions"]), how == "silent")
        # one of two copies that takes a connection inside is enough: something keeps the proxy from it
        self.answer, self.inside = dict.fromkeys(shop, "silent"), {shop[0]: "silent"}
        self.assertEqual(self.looks(1), [[f"shop/production: {reach.SAID['silent']}"]])

    def test_two_with_a_fault_of_their_own_are_not_the_firewalls(self):
        self.apps["wiki/production"] = (R1, "10.9.0.20:80")
        self.answer = {"10.9.0.9:3000": reach.REFUSED, "10.9.0.20:80": "silent"}
        self.inside = {"10.9.0.20:80": "silent"}
        self.looks(3)
        self.assertEqual([(f["subject"], f["hypotheses"][0]["text"]) for f in reach.findings(self.p, self.ctx)],
                         [("blog/production", reach.WHY["refused"]), ("wiki/production", reach.WHY["stuck"])])
        self.answer.update(dict.fromkeys(("10.9.0.2:80", "10.9.0.3:80"), "silent"))               # and one that is cut off beside them
        self.looks(3)
        self.assertEqual([f["subject"] for f in reach.findings(self.p, self.ctx)], ["blog/production", "shop/production", "wiki/production"])
        self.inside = {}                                                                          # two of them: that is one reason
        self.looks(1)
        both, own = reach.findings(self.p, self.ctx)
        self.assertEqual((both["title"], own["subject"]), ("Nobody gets through to 2 apps, though their containers run", "blog/production"))
        self.assertIn("shop/production, wiki/production", both["observations"][0])

    def test_one_copy_that_answers_is_enough(self):
        self.answer = {"10.9.0.2:80": "silent"}
        self.assertEqual(self.looks(4), [[]] * 4)

    def test_without_an_address_nobody_is_asked(self):
        self.apps = {"shop/production": (R1, "shop-production-1-web-1:80")}
        self.assertEqual(self.looks(1), [["shop/production: its containers run, and the proxy has no address of them"]])
        self.assertEqual(self.asked, [[]])

    def test_what_is_wrong_inside_has_its_own_words(self):
        self.answer = {"10.9.0.9:3000": reach.REFUSED}
        for health in ("unhealthy", "starting"):
            self.health = {"blog/production": health}
            with self.subTest(health):
                self.assertEqual(self.looks(4), [[]] * 4)
        self.assertEqual(self.events, [])

    def test_another_release_begins_anew(self):
        self.answer = {"10.9.0.9:3000": reach.REFUSED}
        self.looks(2)
        self.apps["blog/production"] = (R2, "10.9.0.9:3000")
        self.looks(2)
        self.assertEqual(self.events, [])
        self.looks(1)
        self.assertEqual(len(self.events), 1)
        del self.apps["blog/production"]                          # removed: nobody waits for word of it
        self.looks(1)
        self.assertEqual(([k for k, _ in self.events], reach.known(self.p, self.ctx)), (["app.unreached"], {}))

    def test_a_look_or_two_that_failed_are_never_mentioned(self):
        self.answer = {"10.9.0.9:3000": reach.REFUSED}
        self.looks(2)
        self.answer = {}
        self.looks(3)
        self.assertEqual((self.events, reach.known(self.p, self.ctx)), ([], {}), "the end of what nobody was told of is no news either")

    def test_why_nobody_gets_through_to_a_release_that_is_about_to_serve(self):
        """R14-251. It has no route yet: its containers are looked up, and asked from where the proxy stands."""
        dialed = {"upstream": "new-web-1:3000,new-web-2:3000", "release": R2}
        self.p.upstream_for = lambda spec: dialed["upstream"]
        self.p.with_addresses = lambda ctx, routes: {k: {**r, "upstream": now} for k, r in routes.items() if r == dialed}
        ran = "its containers run, and "
        for now, answer, want in (("10.9.0.5:3000,10.9.0.6:3000", {"10.9.0.5:3000": reach.REFUSED}, ""),
                                  ("10.9.0.7:3000", {"10.9.0.7:3000": "silent"}, ran + "its program takes no more connections, not from the inside either (port 3000)"),
                                  ("10.9.0.5:3000,10.9.0.6:3000", dict.fromkeys(("10.9.0.5:3000", "10.9.0.6:3000"), reach.REFUSED),
                                   ran + "nothing takes a connection at the port that the proxy asks for (port 3000; inside listens 127.0.0.1:3000, *:80)"),
                                  ("10.9.0.5:3000", {"10.9.0.5:3000": "silent"}, ran + "what the proxy sends to them does not arrive (port 3000)"),
                                  ("new-web-1:3000", {}, ran + "the proxy has no address of them (port 3000)"), ("10.9.0.5:3000", None, "")):
            with self.subTest(now=now, answer=answer):
                self.answer, self.inside, self.dialed = answer, {"10.9.0.7:3000": "silent"}, now
                self.apps.pop("blog/production", None)
                with mock.patch.object(reach, "_listens", lambda cs, service: ["*:80", "127.0.0.1:3000"]):
                    self.assertEqual(reach.why_not(self.p, self.ctx, {"app": "blog", "env": "production", "release": R2}), want)

    def test_where_its_programs_listen(self):
        """What the kernel shows of a container's sockets; the app's own health check has connections there too, and Docker its name server."""
        tcp = ("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid\n"
               "   0: 0B00007F:8E6F 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0\n"
               "   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000 10001\n"
               "   2: 0100007F:1F90 0100007F:CE10 06 00000000:00000000 03:00000A50 00000000     0\n"
               "   3: 05001EAC:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000 10001\n"
               "   4: 00000000:2328 00000000:0000 0A 00000000:00000000 00:00000000 00000000 10001\n\n")
        tcp6 = ("  sl  local_address                         remote_address                        st\n"
                "   0: 00000000000000000000000001000000:0BB8 00000000000000000000000000000000:0000 0A\n"
                "   1: 00000000000000000000000000000000:1F91 00000000000000000000000000000000:0000 0A\n")
        web = lambda pid, part="web": {"State": {"Pid": pid}, "Config": {"Labels": {"com.docker.compose.service": part}}}  # noqa: E731
        cs = [web(11), web(12), web(13, "worker"), web(14)]
        files = {"/proc/11/net/tcp": tcp, "/proc/11/net/tcp6": tcp6, "/proc/12/net/tcp": tcp, "/proc/13/net/tcp": None}   # a worker is not asked

        def read(f):
            if str(f) not in files:
                raise FileNotFoundError(f)
            return files[str(f)]
        with mock.patch.object(reach.safefs, "read_text", read):
            self.assertEqual(reach._listens(cs, "web"), ["*:9000", "127.0.0.1:8080", "172.30.0.5:80", "[::1]:3000", "[::]:8081"])
            self.assertEqual([reach.elsewhere(web(11), port) for port in (9000, 8081, 80)], ["", "", ""])
            self.assertEqual(reach.elsewhere(web(11), 1), "*:9000, 127.0.0.1:8080, 172.30.0.5:80, [::1]:3000")
            self.assertEqual(reach.elsewhere(web(14), 80), "", "it listens nowhere, or has ended")

    def test_what_is_not_known_changes_nothing(self):
        self.answer = {"10.9.0.9:3000": reach.REFUSED}
        self.looks(2)
        for proxy, answer, fence in ((None, {}, None), ({"Pid": 0, "Running": False}, {}, None), ({"Pid": 77}, None, None), ({"Pid": 77}, {}, {"state": "fenced"})):
            self.proxy, self.answer, self.fence = proxy, answer, fence
            with self.subTest(proxy=proxy, answer=answer, fence=fence):
                self.assertEqual(self.looks(1), [[]])
        self.assertEqual(reach.known(self.p, self.ctx), {})
        self.proxy, self.answer, self.fence = {"Pid": 77}, {"10.9.0.9:3000": reach.REFUSED}, None
        self.looks(1)
        self.assertEqual(list(reach.known(self.p, self.ctx)), ["blog/production"], "the third look that says so")

    def test_the_watchdog_asks_after_its_pass_and_without_the_lock(self):
        import cmd_apps
        done, said, words = [], [], "shop/production: nobody gets through"

        @contextlib.contextmanager
        def locked(ctx, *a, **kw):
            done.append("lock")
            yield
            done.append("free")

        def broken(p, ctx):
            raise RuntimeError("a fault in it")
        for does, last in ((lambda p, ctx: done.append("asks") or [words], [words]), (broken, [])):
            with mock.patch.object(cmd_apps, "pctl", pctl, create=True), mock.patch("doors.watch", return_value=[]), \
                    mock.patch("doctor.docker_watch", return_value=None), mock.patch("unsent.again"), \
                    mock.patch("alive.ping") as ping, mock.patch("svcrevive.restores", return_value=[]), mock.patch.object(pctl, "locked", locked), \
                    mock.patch.object(pctl, "watchdog", lambda ctx: done.append("pass") or {"actions": ["did"]}), mock.patch.object(reach, "watch", does), \
                    mock.patch.object(pctl, "instance_identity", return_value={}), mock.patch.object(pctl, "log"), mock.patch("aside._root", return_value=False):
                cmd_apps.cmd_watchdog(self.ctx, None, said.append, "admin", "root")
            self.assertEqual(said.pop(), {"actions": ["did", *last]})
            self.assertEqual(ping.call_count, 1, "the server lives, whatever this look says")
        self.assertEqual(done, ["lock", "pass", "free", "asks", "lock", "pass", "free"])

    def test_a_plane_with_a_public_name(self):
        self.planes = [{"service": "main", "upstream": "10.9.1.2:8000", "stopped": False}, {"service": "old", "upstream": "10.9.1.3:8000", "stopped": True}]
        self.answer = {"10.9.1.2:8000": "silent", "10.9.1.3:8000": "silent"}
        self.looks(3)
        self.assertNotIn("10.9.1.3:8000", self.asked[0])
        (kind, said), = self.events
        self.assertEqual((kind, said["service"]), ("app.unreached", "main"))
        f, = reach.findings(self.p, self.ctx)
        self.assertEqual((f["title"], f["actions"][-1]["command"]), ("Nobody gets through to service main, though its containers run", "pctl service show main"))


if __name__ == "__main__":
    unittest.main()
