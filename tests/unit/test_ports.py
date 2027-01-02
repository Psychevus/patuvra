"""TCP ports of the server for apps (R15-61, docs/ports.md): what a table may say, the relay with real connections, and root's side of it."""
from __future__ import annotations

import asyncio
import collections
import contextlib
import hashlib
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "pctl"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import pctl  # noqa: E402
import doctor  # noqa: E402
import envclone  # noqa: E402
import exposure  # noqa: E402
import hostclaims  # noqa: E402
import knownkeys  # noqa: E402
import lifecycle  # noqa: E402
import loopport  # noqa: E402
import portrelay  # noqa: E402
import portrule as rule  # noqa: E402
import ports  # noqa: E402

MQTT = {"port": 8883, "to": 1883, "service": "broker", "from": ["203.0.113.0/24", "2001:db8:7::/48"]}
SERVICES = {"web": {}, "broker": {}, "migrate": {}}


def wrong(allowed=(8883, "25565-25570"), own=(22,), **tables) -> list[str]:
    return rule.violations(tables, SERVICES, {"migrate"}, "web", list(allowed), set(own))


class TheTable(unittest.TestCase):
    def test_what_is_right(self):
        self.assertEqual(wrong(mqtt=MQTT), [])
        self.assertEqual(wrong(game={"port": 25567, "from": "anyone"}, mqtt={**MQTT, "proxy_protocol": "v2"}), [])
        self.assertEqual(rule.violations(None, SERVICES, set(), "web", [], {22}), [])
        self.assertEqual(rule.one("game", {"port": 7, "from": "anyone"}, "web"), {"name": "game", "port": 7, "to": 7, "service": "web", "from": "anyone", "proxy_protocol": None})

    def test_what_is_wrong(self):
        for said, words in (({"port": 0}, "1 to 65535"), ({"port": "8883"}, "1 to 65535"), ({"port": True}, "1 to 65535"), ({"port": 22}, "this server needs itself"), ({"port": 8884}, "add it to app_ports under [policy]"),
                            ({"to": 70000}, "to is the port that the app listens on"), ({"service": "db"}, "no service 'db'"), ({"service": "migrate"}, "ends, so nobody can connect"),
                            ({"from": None}, "from is a list"), ({"from": []}, "from is a list"), ({"from": ["203.0.113.1/24"]}, "more bits than the network"), ({"from": ["example.com"]}, "neither an address nor a network"),
                            ({"from": ["0.0.0.0/0"]}, 'from = "anyone"'), ({"from": [7]}, "each entry is a text"), ({"from": ["10.0.0.1"] * 201}, "at most 200"), ({"proxy_protocol": "v3"}, '"v1" or "v2"'),
                            ({"udp": True}, "'udp' is not known here")):
            got = wrong(mqtt={**MQTT, **said})
            self.assertEqual(len(got), 1, (said, got))
            self.assertIn(words, got[0])
            self.assertTrue(got[0].startswith("ports.mqtt: "))
        self.assertIn("say who may connect", wrong(mqtt={k: x for k, x in MQTT.items() if k != "from"})[0])
        self.assertIn("a name has small letters", wrong(MQTT=MQTT)[0])
        self.assertIn("port 8883 is ports.a's already", wrong(a=MQTT, b=MQTT)[0])
        self.assertIn("written as tables", rule.violations([MQTT], SERVICES, set(), "web", [], set())[0])
        self.assertIn("written as tables", wrong(port=8883)[0])
        self.assertIn("at most 20", rule.violations({f"p{i}": {"port": 100 + i, "from": "anyone"} for i in range(21)}, SERVICES, set(), "web", ["100-200"], set())[0])

    def test_what_the_server_allows(self):
        self.assertEqual(rule.ranges([8883, "25565-25570", "1"]), [(1, 1), (8883, 8883), (25565, 25570)])
        self.assertEqual([rule.within(n, rule.ranges(["25565-25570"])) for n in (25564, 25565, 25570, 25571)], [False, True, True, False])
        for bad in ("8883", [0], ["9-8"], ["x"], [True], [65536], [None]):
            with self.assertRaises(ValueError):
                rule.ranges(bad)
        self.assertIn("the server's own settings: app_ports", wrong(allowed=["x"], mqtt=MQTT)[0])

    def test_who_may_connect(self):
        nets = rule.networks(MQTT["from"])
        self.assertEqual([rule.lets(nets, a) for a in ("203.0.113.9", "::ffff:203.0.113.9", "2001:db8:7::1", "104.16.114.1", "2001:db8:8::1", "::1", "nonsense", "")], [True, True, True, *[False] * 5])
        self.assertTrue(rule.lets(rule.networks("anyone"), "8.8.8.8"))

    def test_who_is_told_to_the_app(self):
        v4, v6 = (("203.0.113.9", 40000), ("192.0.2.1", 8883)), (("2001:db8::9", 40000), ("2001:db8::1", 8883))
        self.assertEqual(rule.header(None, *v4), b"")
        self.assertEqual(rule.header("v1", *v4), b"PROXY TCP4 203.0.113.9 192.0.2.1 40000 8883\r\n")
        self.assertEqual(rule.header("v1", *v6), b"PROXY TCP6 2001:db8::9 2001:db8::1 40000 8883\r\n")
        self.assertEqual(rule.header("v1", ("::ffff:203.0.113.9", 40000), v4[1]), rule.header("v1", *v4))
        # byte by byte, from the protocol's own document (section 2.2), not from the code
        self.assertEqual(rule.header("v2", *v4), bytes.fromhex("0d0a0d0a000d0a515549540a" "21" "11" "000c" "cb007109" "c0000201" "9c40" "22b3"))
        self.assertEqual(rule.header("v2", *v6), bytes.fromhex("0d0a0d0a000d0a515549540a" "21" "21" "0024" "20010db8000000000000000000000009" "20010db8000000000000000000000001" "9c40" "22b3"))
        self.assertEqual(len(rule.header("v2", v4[0], v6[1])), 16 + 36)

    def test_how_much_a_change_counts(self):
        shut, wide = {"mqtt": MQTT}, {"mqtt": {**MQTT, "from": "anyone"}}
        self.assertIsNone(rule.changed(shut, dict(shut)))
        self.assertIsNone(rule.changed(None, {}))
        self.assertEqual(rule.changed(shut, wide), (3, "everybody can connect to port 8883"))
        self.assertEqual(rule.changed(None, wide), (3, "everybody can connect to port 8883"))
        self.assertEqual((rule.changed(wide, shut), rule.changed(shut, None), rule.changed(wide, {"other": wide["mqtt"]})), ((2, "TCP ports changed"),) * 3)


# ---------------------------------------------------------------------------------------------------- the relay, with real connections
class App:
    """What stands behind a port. `how(connection)` runs for each one that comes."""

    def __init__(self, how, port: int = 0):
        self.s = socket.create_server(("127.0.0.1", port), backlog=2000)
        self.how, self.came, self.at = how, [], ["127.0.0.1", self.s.getsockname()[1]]
        self.th = threading.Thread(target=self.take, daemon=True)
        self.th.start()

    def take(self) -> None:
        with contextlib.suppress(OSError):
            while True:
                c, _ = self.s.accept()
                self.came.append(c)
                threading.Thread(target=self.one, args=(c,), daemon=True).start()

    def one(self, c) -> None:
        with contextlib.suppress(OSError):
            self.how(c)

    def close(self) -> None:
        with contextlib.suppress(OSError):
            self.s.shutdown(socket.SHUT_RDWR)
        self.th.join(10)
        self.s.close()
        for c in self.came:
            with contextlib.suppress(OSError):
                c.shutdown(socket.SHUT_RDWR)
            c.close()


def echo(c) -> None:
    while data := c.recv(65536):
        c.sendall(data)
    c.shutdown(socket.SHUT_WR)


def whole(s) -> bytes:
    out = b""
    while data := s.recv(65536):
        out += data
    return out


def says(name: bytes):
    def how(c):
        c.sendall(name)
        echo(c)
    return how


class Relay(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d, self.loop, self.apps = Path(t.name), asyncio.new_event_loop(), []
        self.addCleanup(self.loop.close)
        self.relay = portrelay.Relay(str(self.d / "ports.json"), str(self.d / "seen.json"), host4="127.0.0.1", host6=None)
        self.port = loopport.kept(self.addCleanup)

    def app(self, how=echo, port: int = 0) -> App:
        a = App(how, port)
        self.apps.append(a)
        self.addCleanup(a.close)
        return a

    def leads(self, *to: App, **more) -> None:
        self.write({"port": self.port, "app": "shop", "env": "production", "release": "a", "from": ["127.0.0.1"], "proxy_protocol": None, "to": [a.at for a in to], **more})

    def write(self, *rows: dict) -> None:
        f = self.d / "ports.new"
        f.write_text(json.dumps({"ports": list(rows)}))
        os.replace(f, self.d / "ports.json")
        if self.loop.is_running():
            asyncio.run_coroutine_threadsafe(self.relay.look(), self.loop).result(10)

    def start(self) -> None:
        self.stop, up = asyncio.Event(), threading.Event()
        th = threading.Thread(target=lambda: self.loop.run_until_complete(self.relay.run(self.stop, up.set)), daemon=True)
        th.start()

        def end():
            self.loop.call_soon_threadsafe(self.stop.set)
            th.join(10)

            async def rest():                             # connections that a test left open
                for p in self.relay.ports.values():
                    for c in list(p.now):
                        c.transport.abort()
                for t in asyncio.all_tasks() - {asyncio.current_task()}:
                    t.cancel()
                await asyncio.sleep(0.01)
            self.loop.run_until_complete(rest())
            self.loop.close()
        self.addCleanup(end)
        self.assertTrue(up.wait(10))

    def connect(self) -> socket.socket:
        s = socket.create_connection(("127.0.0.1", self.port), 10)
        self.addCleanup(s.close)
        return s

    def seen(self) -> dict:
        self.relay.say()
        return json.loads((self.d / "seen.json").read_text())["ports"][str(self.port)]

    def until(self, what, seconds: float = 10) -> None:
        end = time.monotonic() + seconds
        while not what():
            self.assertLess(time.monotonic(), end)
            time.sleep(0.01)

    def turned_away(self) -> bool:
        try:
            s = self.connect()
            s.sendall(b"x")
            s.recv(10)
            return False
        except (ConnectionResetError, BrokenPipeError):   # at any of the three: it is told at once
            return True

    def test_bytes_go_both_ways_until_each_side_has_ended(self):
        def answers_at_the_end(c):                        # as `nc` and many protocols do: all is asked, then all is answered
            data = whole(c)
            c.sendall(hashlib.sha256(data).hexdigest().encode() + data)
            c.close()
        self.leads(self.app(answers_at_the_end))
        self.start()
        data, s = os.urandom(20 << 20), self.connect()
        threading.Thread(target=lambda: (s.sendall(data), s.shutdown(socket.SHUT_WR)), daemon=True).start()
        got = whole(s)
        self.assertEqual((got[:64].decode(), hashlib.sha256(got[64:]).hexdigest()), (hashlib.sha256(data).hexdigest(),) * 2)
        s.close()
        self.until(lambda: self.seen()["now"] == 0)
        self.assertEqual((self.seen()["total"], dict(self.relay.ports[self.port].at), dict(self.relay.ports[self.port].by)), (1, {}, {}))

    def test_who_reads_slowly_gets_the_end_as_well(self):
        sent = []

        def answers(c):
            whole(c)
            while not any(x.transport.get_write_buffer_size() for x in list(self.relay.ports[self.port].now)):
                sent.append(c.send(b"a" * 4096))          # until some of it waits in the relay
                time.sleep(0.001)
            c.sendall(b"the end")
            c.close()
            sent.append(7)
        self.leads(self.app(answers))
        self.start()
        s = socket.socket()
        self.addCleanup(s.close)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        s.connect(("127.0.0.1", self.port))
        s.shutdown(socket.SHUT_WR)
        self.until(lambda: sent[-1:] == [7])
        time.sleep(0.3)                                   # the app has gone, and the relay knows
        got = whole(s)
        self.assertEqual((len(got), got[-7:]), (sum(sent), b"the end"))

    def test_an_app_that_speaks_first(self):
        self.leads(self.app(says(b"220 hello\r\n")))
        self.start()
        s = self.connect()
        self.assertEqual(s.recv(100), b"220 hello\r\n")
        s.sendall(b"QUIT")
        self.assertEqual(s.recv(100), b"QUIT")

    def test_who_is_not_in_the_list_does_not_reach_the_app(self):
        a = self.app(says(b"secret"))
        self.leads(a, **{"from": ["203.0.113.0/24"]})
        self.start()
        self.assertTrue(self.turned_away())
        self.assertTrue(self.turned_away())
        self.assertEqual(a.came, [])
        row = self.seen()
        self.assertEqual((row["refused"][0][:2], row["now"], row["total"]), (["127.0.0.1", 2], 0, 0))

    def test_the_app_is_told_who_connects(self):
        for version in ("v1", "v2"):
            self.leads(self.app(), proxy_protocol=version)
            if version == "v1":
                self.start()
            s = self.connect()
            s.sendall(b"hello")
            want = rule.header(version, s.getsockname(), s.getpeername()) + b"hello"
            got = b""
            while len(got) < len(want):
                got += s.recv(1000)
            self.assertEqual(got, want)

    def test_a_new_release_gets_the_new_connections_and_the_old_one_keeps_its_own(self):
        old, new = self.app(says(b"old")), self.app(says(b"new"))
        self.leads(old)
        self.start()
        first = self.connect()
        self.assertEqual(first.recv(10), b"old")
        self.leads(new, release="b")
        second = self.connect()
        self.assertEqual(second.recv(10), b"new")
        first.sendall(b"still here")
        self.assertEqual(first.recv(20), b"still here")
        old.close()                                       # it is stopped: whoever was still there sees the end
        self.assertEqual(whole(first), b"")

    def test_an_app_that_is_just_coming_back_is_waited_for(self):
        a = self.app()
        a.close()
        self.leads(a)
        self.start()
        s = self.connect()
        s.sendall(b"hello")
        time.sleep(0.6)
        self.app(says(b"back "), port=a.at[1])
        self.assertEqual(s.recv(5), b"back ")
        self.assertEqual(s.recv(5), b"hello")
        self.write({"port": self.port, "app": "shop", "env": "production", "release": "a", "from": "anyone", "proxy_protocol": None, "to": []})      # no container yet
        s = self.connect()
        time.sleep(0.4)
        self.leads(self.app(says(b"there")))
        self.assertEqual(s.recv(5), b"there")

    def test_who_waits_looks_for_the_app_themselves(self):
        """Whoever waits reads the list four times a second, and not only once a second as the ports are opened."""
        old = self.app()
        old.close()
        self.leads(old)
        self.start()
        s = self.connect()
        self.until(lambda: self.seen()["now"] == 1)

        async def not_now():
            pass
        with mock.patch.object(self.relay, "look", not_now), mock.patch.object(self, "loop", mock.Mock(is_running=lambda: False)):
            self.leads(self.app(says(b"there")))
            self.assertEqual(s.recv(5), b"there")

    def test_with_an_asyncio_that_reads_though_it_was_told_to_wait(self):
        """Debian 12's (Python 3.11.2): what connection_made() paused, it begins to read right after. Every port was of no use there."""
        with mock.patch.object(asyncio.selector_events._SelectorTransport, "_add_reader", lambda t, fd, what, *a: t._closing or t._loop._add_reader(fd, what, *a)):
            self.test_an_app_that_is_just_coming_back_is_waited_for()

    def test_an_app_that_does_not_come_back_is_not_waited_for_for_good(self):
        a = self.app()
        a.close()
        self.leads(a)
        with mock.patch.object(portrelay, "HOLD", 0.4):
            self.start()
            self.assertTrue(self.turned_away())
            self.assertEqual((self.seen()["unserved"], self.seen()["now"], dict(self.relay.ports[self.port].at)), (1, 0, {}))

    def test_copies_share_the_connections_and_one_that_is_gone_is_passed_over(self):
        a, b, gone = self.app(says(b"a")), self.app(says(b"b")), self.app()
        gone.close()
        self.leads(a, gone, b)
        self.start()
        held = [self.connect() for _ in range(6)]
        self.assertEqual(collections.Counter(s.recv(1) for s in held), {b"a": 3, b"b": 3})

    def test_who_is_taken_out_of_the_list_does_not_stay_connected(self):
        a = self.app()
        self.leads(a)
        self.start()
        s = self.connect()
        s.sendall(b"x")
        self.assertEqual(s.recv(1), b"x")
        self.leads(a, **{"from": ["203.0.113.0/24"]})
        with self.assertRaises(ConnectionResetError):
            s.recv(1)

    def test_a_port_that_goes_to_another_app_takes_nobody_along(self):
        self.leads(self.app())
        self.start()
        s = self.connect()
        s.sendall(b"x")
        self.assertEqual(s.recv(1), b"x")
        self.leads(self.app(says(b"other")), app="blog")
        with self.assertRaises(ConnectionResetError):
            s.recv(1)
        t = self.connect()
        self.assertEqual(t.recv(5), b"other")
        self.write()                                      # nobody has it any more
        with self.assertRaises(ConnectionResetError):
            t.recv(1)
        with self.assertRaises(ConnectionRefusedError):
            self.connect()

    def test_a_list_that_is_gone_is_an_empty_one(self):
        """Without an app with a port there is no list: what it opened before is closed."""
        self.leads(self.app())
        self.start()
        s = self.connect()
        s.sendall(b"x")
        self.assertEqual(s.recv(1), b"x")
        (self.d / "ports.json").unlink()
        with self.assertRaises(ConnectionResetError):     # at its next look, once a second
            s.recv(1)
        with self.assertRaises(ConnectionRefusedError):
            self.connect()

    def test_another_program_has_the_port(self):
        with socket.create_server(("127.0.0.1", self.port)):
            self.leads(self.app(says(b"now")))
            self.start()
            self.assertEqual((self.seen()["open"], self.seen()["error"]), (False, "another program has this port"))
        self.until(lambda: self.seen()["open"])           # tried again, once a second
        self.assertEqual(self.connect().recv(3), b"now")
        self.assertIsNone(self.seen()["error"])

    def test_too_many_at_once(self):
        self.leads(self.app())
        with mock.patch.object(portrelay, "SOURCE", 3):
            self.start()
            held = [self.connect() for _ in range(3)]
            for s in held:
                s.sendall(b"x")
                self.assertEqual(s.recv(1), b"x")
            self.assertTrue(self.turned_away())
            held[0].close()
            self.until(lambda: self.seen()["now"] == 2)
            s = self.connect()
            s.sendall(b"y")
            self.assertEqual((s.recv(1), self.seen()["full"]), (b"y", 1))
        for name in ("EACH", "ALL"):
            with mock.patch.object(portrelay, name, 3):
                self.assertTrue(self.turned_away(), name)

    def test_what_a_visitor_does_not_read_waits_at_the_app(self):
        sent = [0]

        def pours(c):
            c.settimeout(1.5)
            while True:
                sent[0] += c.send(b"x" * 65536)
        self.leads(self.app(pours))
        self.start()
        s = self.connect()
        self.until(lambda: sent[0] > 0)
        time.sleep(1)
        waits = [t.transport.get_write_buffer_size() for c in self.relay.ports[self.port].now for t in (c, c.other)]
        self.assertEqual(len(portrelay.Side().get_buffer(-1)), portrelay.ROOM)              # asyncio's own way reads 256 KB at once
        self.assertLessEqual(max(waits), 2 * portrelay.ROOM)       # one read more than ROOM at most, not what the app has to say: 2,000 of these have to fit
        self.assertLess(sent[0], 16 << 20)
        self.assertEqual(self.seen()["now"], 1)
        s.close()
        self.leads(self.app(lambda c: time.sleep(30)))    # and the other way round: an app that has stopped reading
        s = self.connect()
        s.settimeout(1)
        with self.assertRaises(TimeoutError):
            s.sendall(bytes(16 << 20))
        app = next(c.other for c in self.relay.ports[self.port].now if c.other).transport.get_extra_info("socket")
        self.assertGreaterEqual(app.getsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF), 3 << 16)       # with room for one segment of 64 KB it went at 3 to 25 MB/s, not at 790
        self.assertLessEqual(max(t.transport.get_write_buffer_size() for c in self.relay.ports[self.port].now if c.other for t in (c, c.other)), 2 * portrelay.ROOM)

    def test_one_side_alone_does_not_keep_its_place_for_good(self):
        def ends(c):
            c.sendall(b"bye")
            c.shutdown(socket.SHUT_WR)
            whole(c)
        self.leads(self.app(ends))
        with mock.patch.object(portrelay, "HALF", 1), mock.patch.object(portrelay, "SAY", 0.2):
            self.start()
            s = self.connect()
            self.assertEqual(whole(s), b"bye")            # and it does not close its own side
            self.until(lambda: self.seen()["now"] == 0)
            quiet = self.app()
            self.leads(quiet)
            s = self.connect()
            s.sendall(b"x")
            self.assertEqual(s.recv(1), b"x")
            time.sleep(2.3)                               # nobody has ended here: silence alone is no reason, and it has looked once a second
            s.sendall(b"y")
            self.assertEqual(s.recv(1), b"y")

    def test_a_list_that_cannot_be_read_changes_nothing(self):
        self.leads(self.app(says(b"on")))
        self.start()
        (self.d / "ports.json").write_text('{"ports": [{"port": 1, "from": "no', encoding="utf-8")
        asyncio.run_coroutine_threadsafe(self.relay.look(), self.loop).result(10)
        self.assertEqual(self.connect().recv(2), b"on")
        self.relay.say()
        self.assertIn("JSONDecodeError", json.loads((self.d / "seen.json").read_text())["error"])
        self.leads(self.app(says(b"on")), **{"from": ["nonsense"]})
        self.assertEqual(self.connect().recv(2), b"on")

    def test_one_line_with_ipv6_is_one_visitor(self):
        self.assertEqual({portrelay._whose(a) for a in ("2001:db8:1:2::1", "2001:db8:1:2:3:4:5:6")}, {"2001:db8:1:2::/64"})
        self.assertEqual(portrelay._whose("203.0.113.9"), "203.0.113.9")

    def test_the_addresses_it_keeps_of_strangers_have_an_end(self):
        p = portrelay.Port({"from": [], "nets": []})
        for i in range(portrelay.NOTED + 100):
            p.note(f"10.0.{i // 256}.{i % 256}", 1.0)
        p.note("10.0.1.0", 2.0)
        self.assertEqual((len(p.refused), p.refused["10.0.1.0"], "10.0.0.1" in p.refused), (portrelay.NOTED, (2, 2.0), False))

    def test_over_ipv6_as_well(self):
        self.relay.host6 = "::1"
        self.leads(self.app(), **{"from": ["::1"]})
        self.start()
        if not os.path.exists("/proc/net/if_inet6"):      # a machine without it: the port is open over IPv4 all the same
            self.assertTrue(self.seen()["open"])
            return self.assertTrue(self.turned_away())
        with socket.create_connection(("::1", self.port), 5) as s:
            s.sendall(b"six")
            self.assertEqual(s.recv(3), b"six")
        self.assertTrue(self.turned_away())

    def test_the_program_itself(self):
        """As systemd starts it: it says that it is ready once the port is open, and ends when it is told to."""
        self.leads(self.app(says(b"hi")), port=self.port)
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.bind(str(self.d / "notify"))
            s.settimeout(20)
            os.symlink(Path(portrelay.__file__).with_name("entry.py"), self.d / "paas-ports")
            pr = subprocess.Popen([sys.executable, "-I", str(self.d / "paas-ports"), "--targets", str(self.d / "ports.json"), "--seen", str(self.d / "seen.json")], env={"NOTIFY_SOCKET": str(self.d / "notify"), "PATH": os.environ["PATH"]})
            self.addCleanup(lambda: (pr.kill(), pr.wait()))
            self.assertEqual(s.recv(100), b"READY=1")
        self.assertEqual(self.connect().recv(2), b"hi")
        pr.terminate()
        self.assertEqual(pr.wait(10), 0)


# ---------------------------------------------------------------------------------------------------- root's side
UFW = "Status: active\nDefault: deny (incoming), allow (outgoing), deny (routed)\n\nTo                         Action      From\n22/tcp                     ALLOW IN    Anywhere\n"


class Root(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = Path(t.name)
        (self.d / "run").mkdir()
        self.containers, self.git, self.live, self.events, self.logs, self.cmds = [], {}, {}, [], [], []
        self.ufw, self.ss, self.running, self.clock, self.docker, self.root = UFW, "", False, 1.8e9, True, True
        self.ctx = types.SimpleNamespace(run=self.d / "run", state=self.d, repo=self.d / "repo", p={"allowed_public_ports": [22], "direct_https": False}, policy={"app_ports": [8883, "25565-25570"]},
                                         event=lambda kind, **k: self.events.append((kind, k)), active=lambda a, e: self.live.get(f"{a}/{e}", (None,))[0])
        self.p = types.SimpleNamespace(**{k: getattr(pctl, k) for k in ("PctlError", "flocked", "write_atomic", "read_json", "read_text", "ensure_dir", "app_net_names", "iso")}, run=self.run_, now=lambda: self.clock,
                                       log=lambda *a, **k: self.logs.append((a, k)), containers=self.there, can_read_firewall=lambda: self.root, all_active=lambda ctx: [tuple(k.split("/")) for k in self.live],
                                       stored_spec=lambda ctx, a, e, r: self.live[f"{a}/{e}"][1], list_apps=lambda repo: sorted({k.split("/")[0] for k in self.git}),
                                       load_paas=lambda repo, app: {"env": {k.split("/")[1]: x for k, x in self.git.items() if k.split("/")[0] == app}}, env_config=lambda ctx, paas, e: paas["env"][e])

    def run_(self, cmd, check=True, timeout=None):
        self.cmds.append(cmd)
        done = lambda rc=0, out="": subprocess.CompletedProcess(cmd, rc, out, "")  # noqa: E731
        if cmd[:2] == ["systemctl", "is-active"]:
            return done(0, "active\n" if self.running else "inactive\n")
        if cmd[0] == "systemctl":
            self.running = {"start": True, "stop": False}.get(cmd[1], self.running)
            return done()
        if cmd[:2] == ["ufw", "status"]:
            return done(0, self.ufw)
        if cmd[:2] == ["ufw", "allow"]:
            self.ufw += f"{cmd[2]:<27}ALLOW IN    Anywhere                   # {cmd[4]}\n"
            return done()
        if cmd[:3] == ["ufw", "delete", "allow"]:
            self.ufw = "".join(x for x in self.ufw.splitlines(True) if not x.startswith(cmd[3] + " "))
            return done()
        if cmd[0] == "ss":
            return done(0, self.ss)
        raise AssertionError(cmd)

    def there(self, labels, jobs=False):
        if not self.docker:
            raise pctl.PctlError("Docker does not answer")
        return self.containers

    def spec(self, rid="a" * 64, app="shop", **tables) -> dict:
        return {"app": app, "env": "production", "release": rid, "project": f"{app}-production-{rid[:12]}", "meta": {"route_service": "web"}, "env_config": {"ports": tables} if tables else {}, "compose": {"services": SERVICES}}

    def goes_live(self, spec: dict, since="2026-12-30T10:00:00Z", git=True) -> None:
        key = f"{spec['app']}/production"
        self.live[key] = ({"release": spec["release"], "since": since}, spec)
        if git:
            self.git[key] = spec["env_config"]

    def container(self, spec: dict, service: str, ip: str, well: bool = True, net: str = "") -> dict:
        c = {"Name": f"/{spec['project']}-{service}-1", "Config": {"Labels": {"paas.app": spec["app"], "paas.env": "production", "paas.release": spec["release"], "paas.service": service}},
             "State": {"Running": True, "Health": {"Status": "healthy" if well else "starting"}},
             "NetworkSettings": {"Networks": {net or (f"paas.{spec['app']}.production" if service == "web" else f"{spec['project']}_default"): {"IPAddress": ip}, "paas_svc_db": {"IPAddress": "172.31.9.9"}}}}
        self.containers.append(c)
        return c

    def targets(self) -> list[dict]:
        return json.loads((self.d / "run-port-targets" / "ports.json").read_text())["ports"]

    def relay_says(self, at=None, **by_port) -> None:
        (self.d / "run-ports").mkdir(exist_ok=True)
        row = {"open": True, "error": None, "now": 3, "total": 10, "unserved": 0, "full": 0, "refused": []}
        (self.d / "run-ports" / "seen.json").write_text(json.dumps({"at": self.clock if at is None else at, "error": None, "ports": {n[1:]: {**row, **x} for n, x in by_port.items()}}))

    def test_an_app_without_a_port_costs_nothing(self):
        self.goes_live(self.spec())
        ports.keep(self.p, self.ctx)
        self.assertEqual((self.cmds, sorted(x.name for x in self.d.iterdir())), ([], ["run"]))
        self.assertEqual(ports.refusals(self.p, self.ctx, "shop", "production", {}), [])

    def test_a_port_leads_to_the_containers_of_the_release_that_serves(self):
        spec = self.spec(mqtt=MQTT, game={"port": 25565, "from": "anyone", "proxy_protocol": "v2"})
        self.goes_live(spec)
        self.container(spec, "broker", "172.30.1.5")
        self.container(spec, "web", "172.30.0.7", well=False)
        self.container(spec, "web", "172.30.0.6")
        self.container(self.spec("b" * 64, mqtt=MQTT), "broker", "172.30.1.99")          # of a release that does not serve
        ports.keep(self.p, self.ctx)
        self.assertEqual([(x["port"], x["to"], x["from"], x["proxy_protocol"], x["app"]) for x in self.targets()],
                         [(8883, [["172.30.1.5", 1883]], MQTT["from"], None, "shop"), (25565, [["172.30.0.6", 25565]], "anyone", "v2", "shop")])
        self.assertEqual([c for c in self.cmds if c[0] == "systemctl"], [["systemctl", "is-active", "paas-ports.service"], ["systemctl", "reset-failed", "paas-ports.service"], ["systemctl", "start", "paas-ports.service"]])
        self.assertEqual(oct((self.d / "run-port-targets" / "ports.json").stat().st_mode & 0o777), "0o644")               # an account of its own reads it
        self.containers[-2]["State"]["Health"]["Status"] = "starting"                    # none is well: the one that may be is better than nobody
        ports.keep(self.p, self.ctx)
        self.assertEqual(self.targets()[1]["to"], [["172.30.0.6", 25565], ["172.30.0.7", 25565]])
        new = self.spec("b" * 64, mqtt=MQTT)
        self.goes_live(new)
        ports.keep(self.p, self.ctx)
        self.assertEqual([x["to"] for x in self.targets()], [[["172.30.1.99", 1883]]])
        self.live.clear()
        ports.keep(self.p, self.ctx)
        self.assertEqual((self.running, (self.d / "run-port-targets" / "ports.json").exists()), (False, False))

    def test_a_sealed_app_has_its_port_too(self):
        spec = self.spec(mqtt=MQTT)
        spec["env_config"]["egress"] = "none"
        self.goes_live(spec)
        self.container(spec, "broker", "172.30.1.5", net=f"0_{spec['project']}_default")
        ports.keep(self.p, self.ctx)
        self.assertEqual(self.targets()[0]["to"], [["172.30.1.5", 1883]])

    def test_while_docker_does_not_answer_everything_stays_where_it_is(self):
        spec = self.spec(mqtt=MQTT)
        self.goes_live(spec)
        self.container(spec, "broker", "172.30.1.5")
        ports.keep(self.p, self.ctx)
        was, self.docker = self.targets(), False
        ports.keep(self.p, self.ctx)
        self.assertEqual(self.targets(), was)
        self.ctx.policy["app_ports"] = []                 # the owner takes it back: that does not wait for Docker
        ports.keep(self.p, self.ctx)
        self.assertEqual(self.targets(), [])

    def test_a_port_that_the_server_takes_back_is_closed_though_the_app_still_asks(self):
        spec = self.spec(mqtt=MQTT)
        self.goes_live(spec)
        self.container(spec, "broker", "172.30.1.5")
        ports.keep(self.p, self.ctx)
        self.assertEqual(len(self.targets()), 1)
        for took in ({"policy": {"app_ports": []}}, {"p": {"allowed_public_ports": [22, 8883]}}, {"policy": {"app_ports": "all"}}):
            with mock.patch.multiple(self.ctx, **took):
                ports.keep(self.p, self.ctx)
                self.assertEqual(self.targets(), [], took)
                self.assertEqual(ports.status(self.p, self.ctx)[0]["state"], "refused")

    def test_a_port_has_one_owner(self):
        self.goes_live(self.spec(mqtt=MQTT))
        mine = {"ports": {"x": {"port": 8883, "from": "anyone"}}}
        self.assertEqual(ports.refusals(self.p, self.ctx, "blog", "production", mine), ["port 8883 already belongs to shop/production: a port has one owner"])
        self.assertEqual(ports.refusals(self.p, self.ctx, "shop", "production", mine), [])
        self.git["shop/production"] = {}                                                   # the commit that gives it to blog has taken it from shop, which still runs with it
        self.assertEqual(ports.refusals(self.p, self.ctx, "blog", "production", mine), [])
        del self.git["shop/production"]
        self.assertEqual(ports.refusals(self.p, self.ctx, "blog", "production", mine), ["port 8883 already belongs to shop/production, which runs and which Git does not ask for now: a port has one owner"])
        self.assertEqual(ports.refusals(self.p, self.ctx, "blog", "production", mine, alone=True), [])

    def test_a_port_that_moved_is_with_its_new_owner_at_once(self):
        old, new = self.spec(mqtt=MQTT), self.spec("b" * 64, app="blog", mqtt=MQTT)
        self.goes_live(old, "2026-12-30T11:00:00Z")
        self.git["shop/production"] = {}
        self.goes_live(new, "2026-12-30T12:00:00Z")
        self.container(old, "broker", "172.30.1.5")
        self.container(new, "broker", "172.30.2.5")
        ports.keep(self.p, self.ctx)
        self.assertEqual([(x["app"], x["to"]) for x in self.targets()], [("blog", [["172.30.2.5", 1883]])])
        self.relay_says(p8883={})
        self.assertEqual({r["app"]: r["state"] for r in ports.status(self.p, self.ctx)}, {"blog": "shut", "shop": "other"})
        self.git["shop/production"] = self.git["blog/production"]                           # both ask: who had it first keeps it
        ports.keep(self.p, self.ctx)
        self.assertEqual([x["app"] for x in self.targets()], ["shop"])

    def test_the_firewall_is_opened_by_hand_and_shut_again(self):
        done = ports.apply(self.p, self.ctx, "root")
        self.assertEqual((done["opened"], done["closed"]), (["8883/tcp", "25565:25570/tcp"], []))
        self.assertEqual([c for c in self.cmds if c[:2] == ["ufw", "allow"]][0], ["ufw", "allow", "8883/tcp", "comment", "paas app port"])
        self.assertEqual(self.events, [("ports.firewall", {"opened": ["8883/tcp", "25565:25570/tcp"], "closed": [], "by": "root"})])
        self.assertEqual((lambda d: (d["opened"], d["closed"]))(ports.apply(self.p, self.ctx, "root")), ([], []))
        self.assertIn("lets them through already", ports.told(ports.apply(self.p, self.ctx, "root")))
        self.ctx.policy["app_ports"] = ["25565-25570"]
        self.assertEqual((lambda d: (d["opened"], d["closed"]))(ports.apply(self.p, self.ctx, "root")), ([], ["8883/tcp"]))
        self.assertIn("22/tcp", self.ufw)                                                    # SSH's line is not ours
        self.ufw = "Status: inactive\n"
        self.assertIn("ufw is not active", ports.told(ports.apply(self.p, self.ctx, "root")))

    def test_what_is_not_opened(self):
        self.ss = 'LISTEN 0 128 0.0.0.0:25566 0.0.0.0:* users:(("redis",pid=7,fd=3)) uid:999 ino:1 sk:1\nLISTEN 0 128 127.0.0.1:5432 0.0.0.0:* users:(("postgres",pid=8,fd=3)) uid:998 ino:2 sk:2\n'
        with self.assertRaisesRegex(pctl.PctlError, r"another program listens there already: 25566 \(redis\)"):
            ports.apply(self.p, self.ctx, "root")
        with mock.patch.object(ports.pwd, "getpwnam", lambda n: types.SimpleNamespace(pw_uid=999)):        # that one is the relay
            self.assertEqual(ports.apply(self.p, self.ctx, "root")["opened"], ["8883/tcp", "25565:25570/tcp"])
        self.ctx.policy["app_ports"] = ["1-100"]
        with self.assertRaisesRegex(pctl.PctlError, "names 22, which this server needs itself"):
            ports.apply(self.p, self.ctx, "root")
        self.ctx.p["direct_https"] = True
        with self.assertRaisesRegex(pctl.PctlError, "names 22, 80, which"):
            ports.apply(self.p, self.ctx, "root")
        self.ctx.policy["app_ports"] = "8883"
        with self.assertRaisesRegex(pctl.PctlError, "app_ports is a list"):
            ports.apply(self.p, self.ctx, "root")
        self.root = False
        with self.assertRaisesRegex(pctl.PctlError, "the firewall is root's"):
            ports.apply(self.p, self.ctx, "root")

    def test_what_is_said_of_each(self):
        spec = self.spec(mqtt=MQTT)
        self.goes_live(spec)
        self.container(spec, "broker", "172.30.1.5")
        ports.keep(self.p, self.ctx)

        def state():
            r = ports.status(self.p, self.ctx)[0]
            return r["state"], r["why"]
        self.assertEqual(state(), ("down", "paas-ports.service does not run"))
        self.relay_says(p8883={"open": False, "error": "another program has this port"})
        self.assertEqual(state(), ("taken", "another program has this port"))
        self.relay_says(p8883={"refused": [["198.51.100.7", 14, self.clock - 60], ["198.51.100.8", 1, self.clock - 90]], "unserved": 2, "full": 1})
        self.assertEqual(state()[0], "shut")
        told = [f["title"] for f in ports.findings(self.p, self.ctx)]
        self.assertEqual(told, ["nobody can connect to port 8883 of shop/production"])
        self.assertEqual(ports.findings(self.p, self.ctx)[0]["actions"][0]["command"], "pctl ports --apply")
        ports.apply(self.p, self.ctx, "root")
        self.assertEqual((state(), ports.findings(self.p, self.ctx)), (("open", ""), []))
        words = ports.human(ports.status(self.p, self.ctx))
        for x in ("shop/production mqtt: port 8883 -> broker:1883  open", "3 connections now, 10 since", "198.51.100.7 (14 times", "2 found nobody", "1 were turned away because there were too many"):
            self.assertIn(x, words)
        self.assertLess(words.index("198.51.100.7"), words.index("198.51.100.8"))
        self.root = False                                                                    # Bridge's broker: what root wrote last
        self.assertEqual([r["state"] for r in ports.status(self.p, self.ctx, "shop", "production")], ["open"])
        self.assertEqual((ports.status(self.p, self.ctx, "blog"), ports.status(self.p, self.ctx, "shop", "staging")), ([], []))
        self.root = True
        self.containers.clear()
        self.assertEqual(state()[0], "nobody")
        self.relay_says(at=self.clock - 500, p8883={})
        self.assertEqual(state()[0], "down")
        self.assertIn("no app here has a TCP port", ports.human([]))

    def test_what_the_relay_writes_is_not_believed(self):
        spec = self.spec(mqtt=MQTT)
        self.goes_live(spec)
        ports.keep(self.p, self.ctx)
        for bad in ({"now": "x"}, {"refused": [["\x1b[31m", 1, 1]]}, {"refused": [["104.17.3.4", 1]]}):
            self.relay_says(p8883=bad)
            self.assertEqual(ports.status(self.p, self.ctx)[0]["state"], "down", bad)
        (self.d / "run-ports" / "seen.json").write_text("[]")
        self.assertEqual(ports.status(self.p, self.ctx)[0]["state"], "down")

    def test_the_firewall_is_asked_once_an_hour(self):
        self.goes_live(self.spec(mqtt=MQTT))
        asked = lambda: self.cmds.count(["ufw", "status", "verbose"])  # noqa: E731
        for _ in range(3):
            ports.keep(self.p, self.ctx)
        self.assertEqual(asked(), 1)
        self.clock += 3700
        ports.keep(self.p, self.ctx)
        self.assertEqual(asked(), 2)
        self.goes_live(self.spec(mqtt=MQTT, game={"port": 25565, "from": "anyone"}))
        ports.keep(self.p, self.ctx)
        self.assertEqual(asked(), 3)

    def test_the_audit_knows_these_ports(self):
        self.goes_live(self.spec(mqtt=MQTT))
        ports.keep(self.p, self.ctx)
        self.assertEqual(exposure.managed_public(self.ctx), {("tcp", 8883)})
        self.ctx.run = self.d / "none"
        self.assertEqual(exposure.managed_public(self.ctx), set())

    def test_a_release_takes_a_connection_on_its_port_before_anybody_is_sent_there(self):
        spec = self.spec(mqtt={**MQTT, "to": 0})
        app = App(echo)
        self.addCleanup(app.close)
        spec["env_config"]["ports"]["mqtt"]["to"] = app.at[1]
        with mock.patch.object(ports, "WAIT", 0), mock.patch.object(ports.time, "sleep", lambda s: None):
            self.assertEqual(ports.ready(self.p, self.ctx, spec), f"ports.mqtt: nothing in broker takes a connection on port {app.at[1]}, because it does not run")
            self.container(spec, "broker", "127.0.0.1")
            self.assertEqual(ports.ready(self.p, self.ctx, spec), "")
            app.close()
            self.assertEqual(ports.ready(self.p, self.ctx, spec), f"ports.mqtt: nothing in broker takes a connection on port {app.at[1]} (Connection refused)")
        self.assertEqual(ports.ready(self.p, self.ctx, self.spec()), "")

    def test_one_that_opens_its_port_late_is_waited_for(self):
        n = loopport.kept(self.addCleanup)
        spec, apps = self.spec(mqtt={**MQTT, "to": n}), []
        self.container(spec, "broker", "127.0.0.1")
        with mock.patch.object(ports.time, "sleep", lambda s: apps or apps.append(App(echo, n))):
            self.assertEqual(ports.ready(self.p, self.ctx, spec), "")
        apps[0].close()


class InAnApp(unittest.TestCase):
    def test_where_the_table_may_stand(self):
        ctx = types.SimpleNamespace(p={"allowed_public_ports": [22]}, policy={"app_ports": [8883]})
        ask = lambda paas, envc: ports.violations(ctx, {"route_service": "web", **paas}, envc, SERVICES, set())  # noqa: E731
        self.assertEqual(ask({}, {"ports": {"mqtt": MQTT}}), [])
        self.assertIn("belongs to one environment", ask({"defaults": {"ports": {"mqtt": MQTT}}}, {"ports": {"mqtt": MQTT}})[0])
        self.assertIn("belongs to one environment", ask({}, {"preview": True, "ports": {"mqtt": MQTT}})[0])
        self.assertIn("add it to app_ports", ask({}, {"ports": {"mqtt": {**MQTT, "port": 8884}}})[0])

    def test_both_keys_are_known(self):
        self.assertEqual(knownkeys.of_env({"env": {"production": {"hosts": ["a.example"], "ports": {"mqtt": MQTT}}}}, "production"), [])
        self.assertIn("app_ports", knownkeys.POLICY)
        self.assertEqual(pctl.DEFAULT_CONF["policy"]["app_ports"], [])

    def test_a_clone_comes_without_the_ports(self):
        text = 'name = "shop"\n\n[env.production]\nhosts = ["a.example"]\n\n[env.production.ports.mqtt]\nport = 8883\nfrom = "anyone"\n\n[env.production.variables]\nA = "1"\n'
        got = envclone.tomllib.loads(envclone.clone_text(text, "production", "staging", ["b.example"], False, "none", False))
        self.assertEqual((got["env"]["staging"], got["env"]["production"]["ports"]["mqtt"]["port"]), ({"hosts": ["b.example"], "variables": {"A": "1"}}, 8883))

    def test_everybody_may_connect_is_a_change_that_counts(self):
        spec = lambda who: {"app": "shop", "env": "production", "env_config": {"ports": {"mqtt": {**MQTT, "from": who}}}}  # noqa: E731
        p = types.SimpleNamespace(is_private=lambda envc: False)
        self.assertEqual(hostclaims.risks(p, None, spec("anyone"), spec(["10.0.0.1"])), [(3, "everybody can connect to port 8883")])
        self.assertEqual(hostclaims.risks(p, None, spec("anyone"), spec("anyone")), [])

    def test_the_doctor_asks(self):
        run = types.SimpleNamespace(p="p", ctx="ctx", out=[])
        with mock.patch.object(ports, "findings", lambda p, ctx: [(p, ctx)]):
            next(f for _, f in doctor.CHECKS if f.__name__ == "_ports")(run, None, None)
        self.assertEqual(run.out, [("p", "ctx")])


class ADeploy(lifecycle.Sim):
    """The whole way, with the platform's own deploy."""

    def test_the_port_goes_over_with_the_release_and_not_before(self):
        seen = []
        with mock.patch.object(ports, "keep", lambda p, ctx: seen.append(self.active())), mock.patch.object(ports, "ready", lambda p, ctx, spec: ""):
            self.release(lifecycle.V1)
            self.deploy(lifecycle.V1)
            self.assertIn(lifecycle.V1, seen)
            self.release(lifecycle.V2)
            seen.clear()
            with mock.patch.object(pctl, "stop_release", lambda ctx, app, env, rid: seen.append(("stopped", rid))):
                self.deploy(lifecycle.V2)
        self.assertLess(seen.index(lifecycle.V2), seen.index(("stopped", lifecycle.V1)))        # the old one is there until the new one has it

    def test_a_release_that_does_not_listen_does_not_go_live(self):
        self.release(lifecycle.V1)
        self.deploy(lifecycle.V1)
        self.release(lifecycle.V2)
        with mock.patch.object(ports, "ready", lambda p, ctx, spec: "ports.mqtt: nothing in web takes a connection on port 1883"), self.assertRaises(self.pctl.DeployFailed):
            self.deploy(lifecycle.V2)
        self.assertIn("nothing in web takes a connection on port 1883", self.said("deploy.failed")[-1]["error"])
        self.assertEqual(self.active(), lifecycle.V1)

    def test_a_port_of_somebody_else_is_refused_and_a_rollback_is_not(self):
        with mock.patch.object(ports, "refusals", lambda *a, **k: ["port 8883 already belongs to blog/production: a port has one owner"]):
            self.release(lifecycle.V1)
            self.pctl.assess_risk = lambda ctx, spec, active: {"level": "blocked", "score": 99, "reasons": spec["violations"]} if spec["violations"] else {"level": "low", "score": 0, "reasons": []}
            with self.assertRaisesRegex(self.pctl.Blocked, "already belongs to blog"):
                self.deploy(lifecycle.V1)
        self.deploy(lifecycle.V1)
        self.release(lifecycle.V2)
        self.deploy(lifecycle.V2)
        with mock.patch.object(ports, "refusals", lambda *a, **k: ["port 8883 already belongs to blog/production: a port has one owner"]):
            self.rollback()
        self.assertEqual(self.active(), lifecycle.V1)


if __name__ == "__main__":
    unittest.main()
