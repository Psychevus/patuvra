"""An app that may go to some places only (pctl/egressrule.py, egressdns.py, egress.py; docs/egress.md): what a list may hold, what the kernel is given
of it, that a name's address is open before the app hears it, and that no release of such an app starts without its rules. The kernel's own word on the
rules is asked in a network namespace where one can be made. With Docker and real connections: tests/realistic/egress_e2e.py.
Run: python3 -m unittest discover -s tests/unit -v"""
from __future__ import annotations

import contextlib
import errno
import gc
import ipaddress
import json
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
import warnings
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import egress  # noqa: E402
import egressdns  # noqa: E402
import egressrule as rule  # noqa: E402
import pctl  # noqa: E402

IN_ITS_OWN = ["unshare", "-n" if os.geteuid() == 0 else "-Urn"]
KERNEL = subprocess.run([*IN_ITS_OWN, "nft", "list", "ruleset"], capture_output=True).returncode == 0 if os.path.exists("/usr/sbin/nft") else False
STRIPE = ["api.stripe.com:443", "*.example.org:8000-8001", "104.16.216.0/24:443", "10.9.8.7:5432", "10.9.8.7:53/udp"]


def env(*to: str, links=("br-aaaaaaaaaaaa",), trying: bool = False) -> dict:
    return {"to": list(to), "links": list(links), "try": trying}


class TheList(unittest.TestCase):
    def test_what_an_entry_says(self):
        for said, want in (("api.stripe.com:443", ("api.stripe.com", None, 443, 443, "tcp")), ("API.Stripe.com.:443", ("api.stripe.com", None, 443, 443, "tcp")),
                           ("*.example.org:8000-8001/tcp", (".example.org", None, 8000, 8001, "tcp")), ("10.0.0.0/8:1-65535/udp", (None, "10.0.0.0/8", 1, 65535, "udp")),
                           ("104.17.3.4:53/udp", (None, "104.17.3.4/32", 53, 53, "udp")), ("_dmarc.xn--bcher-kva.example:1", ("_dmarc.xn--bcher-kva.example", None, 1, 1, "tcp"))):
            self.assertEqual(tuple(rule.parse(said)), want, said)

    def test_what_is_none(self):
        for said, why in (("api.stripe.com", "NAME:PORT"), ("api.stripe.com:0", "1 to 65535"), ("api.stripe.com:70000", "1 to 65535"), ("a.example:90-80", "smaller one"),
                          ("a.example:80/sctp", "NAME:PORT"), ("localhost:80", "no name with a domain"), ("*.com:443", "no name with a domain"), ("*:443", "no name with a domain"),
                          ("a*.example.com:443", "no name with a domain"), ("[2001:db8::1]:443", "IPv6"), ("2001:db8::1:443", "IPv6"), ("104.17.3.4/8:80", "host bits"), ("1.2.3:80", ""),
                          ("a.example:1-500", "at most 10 ports"), ("https://a.example:443", ""), (443, "NAME:PORT"), ("a.example:443; drop", ""), ("a.example\n:443", ""), ("a" * 400, "NAME:PORT")):
            with self.assertRaises(ValueError, msg=said) as e:
                rule.parse(said)
            self.assertIn(why, str(e.exception))

    def test_what_paas_toml_may_say(self):
        self.assertEqual([rule.violations(x) for x in ("open", "none", STRIPE)], [[], [], []])
        self.assertIn('write "none"', rule.violations([])[0])
        self.assertIn('must be "open", "none" or a list', rule.violations("closed")[0])
        self.assertIn("at most 100", rule.violations(["a.example:1"] * 101)[0])
        self.assertEqual(len(rule.violations(["a.example", "b.example:80", 7])), 2)

    def test_which_names_an_entry_covers(self):
        d = [rule.parse(x) for x in STRIPE]
        for name, n in (("api.stripe.com", 1), ("API.STRIPE.COM.", 1), ("x.api.stripe.com", 0), ("evilapi.stripe.com", 0), ("a.example.org", 1), ("a.b.example.org", 1), ("example.org", 0),
                        ("badexample.org", 0), ("104.16.216.1", 0), ('x"; } ; flush ruleset; #.example.org', 0), ("a\n.example.org", 0), ("a b.example.org", 0), ("ü.example.org", 0)):
            self.assertEqual(len(rule.of_name(name, d)), n, name)

    def test_what_a_name_may_stand_for(self):
        d = [rule.parse(x) for x in STRIPE]
        for a, want in (("104.16.216.34", True), ("8.8.8.8", True), ("127.0.0.1", False), ("169.254.169.254", False), ("172.30.0.1", False), ("10.9.8.6", False), ("10.9.8.7", True),
                        ("192.168.1.1", False), ("224.0.0.1", False), ("0.0.0.0", False), ("100.64.0.1", False)):
            self.assertEqual(rule.reachable(a, d), want, a)

    def test_the_interface_is_known_before_the_network(self):
        self.assertRegex(rule.link("paas.shop.production.limited"), r"^br-[0-9a-f]{12}$")
        self.assertNotEqual(rule.link("a"), rule.link("b"))


@unittest.skipUnless(KERNEL, "needs nft and a network namespace")
class TheKernel(unittest.TestCase):
    def rules(self, *scripts: str) -> dict:
        """What the kernel holds after these, one after the other."""
        r = subprocess.run([*IN_ITS_OWN, "sh", "-c", "for f; do nft -f \"$f\" || exit 1; done; nft -j list table inet paas_egress", "sh", *(self.file(s) for s in scripts)], capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        return rule.held(r.stdout)

    def file(self, text: str) -> str:
        with tempfile.NamedTemporaryFile("w", suffix=".nft", delete=False) as f:
            f.write(text)
        self.addCleanup(os.unlink, f.name)
        return f.name

    def test_it_takes_every_kind_of_entry_and_reads_back_whole(self):
        have = self.rules(rule.script({"shop/production": env(*STRIPE, *STRIPE), "b/x": env("0.0.0.0/0:1-65535/udp", links=("br-b", "br-c"), trying=True)}))
        self.assertEqual({k: (h["whole"], h["links"]) for k, h in have.items()}, {rule.ident("shop/production"): (True, ["br-aaaaaaaaaaaa"]), rule.ident("b/x"): (True, ["br-b", "br-c"])})

    def test_an_address_of_a_name_and_what_was_refused_outlive_a_new_table(self):
        envs, i = {"shop/production": env(*STRIPE)}, rule.ident("shop/production")
        learnt = rule.learn("shop/production", [("104.16.216.34", "tcp", 443), ("8.8.8.8", "tcp", 443)], "api.stripe.com")
        refused = f"add element inet paas_egress refused_{i} {{ 1.1.1.1 . tcp . 80 timeout 604800s expires 600000s }}\n"
        have = self.rules(rule.script(envs), learnt, learnt, refused)
        self.assertEqual(sorted(x[:4] for x in have[i]["named"]), [("104.16.216.34", "tcp", 443, "api.stripe.com"), ("8.8.8.8", "tcp", 443, "api.stripe.com")])
        self.assertTrue(all(rule.KEEP - 60 < x[4] <= rule.KEEP for x in have[i]["named"]))
        self.assertEqual([x[:3] for x in have[i]["refused"]], [("1.1.1.1", "tcp", 80)])
        self.assertAlmostEqual(have[i]["refused"][0][3], 4800, delta=30)
        again = self.rules(rule.script(envs, have))
        self.assertEqual([x[:4] for x in again[i]["named"]], [x[:4] for x in have[i]["named"]])
        self.assertAlmostEqual(again[i]["refused"][0][3], 4800, delta=60)
        less = self.rules(rule.script({"shop/production": env("other.example:443", "api.stripe.com:80")}, have))
        self.assertEqual(less[i]["named"], [])                         # that name no longer has this port, so neither have its addresses

    def test_without_an_app_there_is_no_table(self):
        r = subprocess.run([*IN_ITS_OWN, "sh", "-c", 'nft -f "$1" && nft -f "$2" && nft list ruleset', "sh", self.file(rule.script({"a/b": env(*STRIPE)})), self.file(rule.script({}))], capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "", ""))


TRAFFIC = r'''
import json, socket, subprocess, sys, time
sys.path.insert(0, sys.argv[1])
import egressrule as rule
def sh(*c, **k): return subprocess.run(c, check=True, capture_output=True, text=True, **k).stdout
def place(link, here, there):
    p = subprocess.Popen(["unshare", "-n", "sh", "-c", "echo up; exec sleep 60"], stdout=subprocess.PIPE)
    p.stdout.readline()
    inside = ["nsenter", "-t", str(p.pid), "-n"]
    sh("ip", "link", "add", link, "type", "veth", "peer", "name", "eth0", "netns", str(p.pid))
    sh("ip", "address", "add", here + "/24", "dev", link); sh("ip", "link", "set", link, "up")
    for c in (["ip", "address", "add", there + "/24", "dev", "eth0"], ["ip", "link", "set", "eth0", "up"], ["ip", "route", "add", "default", "via", here]): sh(*inside, *c)
    return p, inside
open("/proc/sys/net/ipv4/ip_forward", "w").write("1")
app, in_app = place("br-app", "10.1.0.1", "10.1.0.2")
out, in_out = place("eth9", "10.2.0.1", "10.2.0.2")
SERVE = """
import socket, sys, threading
def serve(p):
    s = socket.create_server(("0.0.0.0", p)); print("up", flush=True)
    while True:
        c, _ = s.accept(); threading.Thread(target=lambda c=c: [c.sendall(d) for d in iter(lambda: c.recv(99), b"")], daemon=True).start()
for p in (8000, 8001): threading.Thread(target=serve, args=(p,)).start()
"""
server = subprocess.Popen([*in_out, sys.executable, "-c", SERVE], stdout=subprocess.PIPE)
server.stdout.readline(); server.stdout.readline()
TALK = """
import socket, sys
s = socket.create_connection(("10.2.0.2", 8000), 5); s.sendall(b"one"); print(s.recv(9).decode(), flush=True)
sys.stdin.readline(); s.sendall(b"two"); print(s.recv(9).decode(), flush=True)
"""
GOES = """
import socket, sys, time
t = time.monotonic()
try: socket.create_connection(("10.2.0.2", int(sys.argv[1])), 5); print("in", end="")
except OSError as e: print(type(e).__name__, time.monotonic() - t < 1, end="")
"""
def goes(port, inside=in_app): return sh(*inside, sys.executable, "-c", GOES, str(port))
envs = {"a/b": {"links": ["br-app"], "to": ["db.example.com:8000"], "try": False}}
sh("nft", "-f", "-", input=rule.script(envs))
said = {"before": goes(8000)}
one = [("10.2.0.2", "tcp", 8000)]
sh("nft", "-f", "-", input=rule.learn("a/b", one, "db.example.com"))
said["told"], said["other port"] = goes(8000), goes(8001)
talk = subprocess.Popen([*in_app, sys.executable, "-c", TALK], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
said["open"] = [talk.stdout.readline().strip()]
had = rule.held(sh("nft", "-j", "list", "table", "inet", rule.TABLE))
had[rule.ident("a/b")]["named"] = []                                           # the address is forgotten, as after its day
sh("nft", "-f", "-", input=rule.script(envs, had))
said["new"] = goes(8000)
talk.stdin.write("\n"); talk.stdin.flush()
said["open"].append(talk.stdout.readline().strip())
said["refused"] = sorted(x[:3] for x in rule.held(sh("nft", "-j", "list", "table", "inet", rule.TABLE))[rule.ident("a/b")]["refused"])
envs["a/b"]["try"] = True
sh("nft", "-f", "-", input=rule.script(envs))
said["tried"] = goes(8001)
sh("nft", "-f", "-", input=rule.script({}))
said["without"] = goes(8001)
for p in (talk, server, app, out): p.kill()
print(json.dumps(said))
'''


@unittest.skipUnless(KERNEL, "needs nft and a network namespace")
class Traffic(unittest.TestCase):
    def test_what_goes_through(self):
        """Three network namespaces: the app's, this server's and the world's."""
        r = subprocess.run([*IN_ITS_OWN, sys.executable, "-c", TRAFFIC, str(ROOT / "pctl")], capture_output=True, text=True, timeout=50)
        self.assertEqual(r.returncode, 0, r.stderr[-1500:])
        no = "ConnectionRefusedError True"                                       # at once
        self.assertEqual(json.loads(r.stdout), {"before": no, "told": "in", "other port": no, "open": ["one", "two"], "new": no,
                                                "refused": [["10.2.0.2", "tcp", 8000], ["10.2.0.2", "tcp", 8001]], "tried": "in", "without": "in"})


class WhatNftSays(unittest.TestCase):
    def test_a_chain_without_its_end_is_not_whole(self):
        i = rule.ident("a/b")
        jump = {"rule": {"chain": "forward", "expr": [{"match": {"right": "br-1"}}, {"jump": {"target": f"to_{i}"}}]}}
        asked, other = ({"rule": {"chain": "names", "expr": [{"match": {}}, {k: {}}]}} for k in ("dnat", "accept"))
        for last, names, whole in (({"reject": {"type": "tcp reset"}}, asked, True), ({"accept": None}, asked, True), ({"counter": None}, asked, False), ({"reject": None}, other, False), ({"reject": None}, {}, False)):
            said = json.dumps({"nftables": [{"metainfo": {}}, names, jump, {"rule": {"chain": f"to_{i}", "expr": [{"accept": None}]}}, {"rule": {"chain": f"to_{i}", "expr": [last]}}]})
            self.assertEqual(rule.held(said)[i], {"named": [], "refused": [], "links": ["br-1"], "whole": whole})

    def test_another_shape_is_said(self):
        for said in ("", "{}", '{"nftables": [{"set": {"name": "named_x", "elem": [7]}}]}', '{"nftables": [{"rule": {"chain": "forward", "expr": []}}]}'):
            with self.assertRaises(ValueError):
                rule.held(said)


# ---------------------------------------------------------------------------------------------------- the name server
def query(name: str, kind: int = 1, edns: int = 0) -> bytes:
    q = b"\x12\x34\x01\0\0\1\0\0\0\0" + (b"\0\1" if edns else b"\0\0") + b"".join(bytes([len(x)]) + x.encode("latin-1") for x in name.split(".")) + b"\0" + struct.pack(">HH", kind, 1)
    return q + (b"\0\0\x29" + struct.pack(">H", edns) + b"\0" * 6 if edns else b"")


def records(q: bytes, *found: str, flags: bytes = b"\x81\x80") -> bytes:
    """An answer to `q`: addresses, and with "->name" an alias first."""
    end = egressdns.question(q)[2]
    out = b""
    for x in found:
        data = b"".join(bytes([len(w)]) + w.encode() for w in x[2:].split(".")) + b"\0" if x.startswith("->") else ipaddress.IPv4Address(x).packed
        out += b"\xc0\x0c" + struct.pack(">HHIH", 5 if x.startswith("->") else 1, 1, 60, len(data)) + data
    return q[:2] + flags + b"\0\1" + struct.pack(">H", len(found)) + b"\0\0\0\0" + q[12:end] + out


class Upstream:
    """A resolver on this machine. `says`: {name: answer(query) -> bytes | None}; it is asked over UDP, and over TCP when an answer says it was cut."""

    def __init__(self, test: unittest.TestCase, **says):
        self.says, self.asked = {k.replace("_", "."): v for k, v in says.items()}, []
        while True:                                                    # one number for both: another program may have one of them
            self.udp, self.tcp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM), socket.socket()
            try:
                self.udp.bind(("127.0.0.1", 0))
                self.port = self.udp.getsockname()[1]                  # loopport: closed only when another has the same number for TCP
                self.tcp.bind(("127.0.0.1", self.port))
                break
            except OSError:
                self.udp.close()
                self.tcp.close()
        self.tcp.listen(5)
        test.addCleanup(self.tcp.close)
        test.addCleanup(self.udp.close)
        threading.Thread(target=self._udp, daemon=True).start()
        threading.Thread(target=self._tcp, daemon=True).start()

    def _say(self, q: bytes, how: str) -> bytes | None:
        name, kind, _ = egressdns.question(q)
        self.asked.append((how, name, kind))
        f = self.says.get(name.lower())
        return f(q, how) if f else records(q, flags=b"\x81\x83")

    def _udp(self):
        with contextlib.suppress(OSError):
            while True:
                q, who = self.udp.recvfrom(4096)
                for a in [self._say(q, "udp")]:
                    for one in a if isinstance(a, list) else [a]:
                        if one is not None:
                            self.udp.sendto(one, who)

    def _tcp(self):
        with contextlib.suppress(OSError):
            while True:
                c, _ = self.tcp.accept()
                with c:
                    q = c.recv(4096)[2:]
                    a = self._say(q, "tcp")
                    c.sendall(struct.pack(">H", len(a)) + a)


class Names(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = Path(t.name)
        (self.d / "lock").touch()
        self.scripts, self.why, self.clock = [], None, 1_000_000.0
        self.up = Upstream(self, api_stripe_com=lambda q, how: records(q, "->stripe.cdn.example", "104.16.216.34", "104.16.216.35"), inside_example_org=lambda q, how: records(q, "127.0.0.1", "169.254.169.254", "8.8.4.4"),
                           db_example_org=lambda q, how: records(q, "10.9.8.7"))
        self.put({"shop/production": env(*STRIPE)})
        self.names = self.server()
        r = mock.patch.object(subprocess, "run", self.nft_lists)
        r.start()
        self.addCleanup(r.stop)
        self.listing = None

    def nft_lists(self, cmd, **k):
        self.assertEqual(cmd[:4], ["nft", "-j", "list", "table"])
        return types.SimpleNamespace(returncode=1 if self.listing is None else 0, stdout=self.listing, stderr="")

    def server(self, **k):
        return egressdns.Names(str(self.d / "rules.json"), str(self.d / "lock"), str(self.d / "seen.json"), servers=lambda: ["127.0.0.1"], nft=self.nft,
                               network_of=lambda link: ipaddress.ip_network({"br-aaaaaaaaaaaa": "127.0.0.0/24", "br-b": "127.0.1.0/24"}[link]), now=lambda: self.clock, port=self.up.port, **k)

    def nft(self, script: str) -> str | None:
        self.scripts.append(script)
        return self.why

    def put(self, envs: dict) -> None:
        (self.d / "new").write_text(json.dumps({"envs": envs, "error": None}))
        os.replace(self.d / "new", self.d / "rules.json")

    def code(self, a: bytes) -> int:
        return a[3] & 0x0F

    def ask(self, name: str, kind: int = 1, source: str = "127.0.0.9", **k) -> bytes | None:
        return self.names.reply(query(name, kind, **k), source)

    def test_the_kernel_knows_the_addresses_before_the_app(self):
        q = query("API.stripe.com")
        order = []
        with mock.patch.object(self.names, "nft", lambda s: order.append(s)):
            a = self.names.reply(q, "127.0.0.9")
        self.assertEqual(egressdns.addresses(a, egressdns.question(q)[2]), ["104.16.216.34", "104.16.216.35"])
        self.assertEqual(a[:2], q[:2])
        self.assertEqual(len(order), 1)
        self.assertEqual(re.findall(r"(\S+) \. tcp \. 443 timeout 86400s comment \"(\S+)\"", order[0]), [("104.16.216.34", "api.stripe.com"), ("104.16.216.35", "api.stripe.com")])
        self.assertIn(f"named_{rule.ident('shop/production')}", order[0])
        self.ask("api.stripe.com")
        self.assertEqual(self.scripts, [])                                                     # open for a day yet
        self.clock += rule.KEEP / 2 + 1
        self.ask("api.stripe.com")
        self.assertEqual(len(self.scripts), 1)

    def test_what_the_kernel_did_not_take_is_not_told(self):
        self.why = "Error: No such file or directory"
        with contextlib.redirect_stdout(open(os.devnull, "w")) as out:
            a = self.ask("api.stripe.com")
        out.close()
        self.assertEqual((self.code(a), a[6:8]), (egressdns.SERVFAIL, b"\0\0"))
        os.unlink(self.d / "lock")                                                             # nor without root's lock
        self.why = None
        self.assertEqual(self.code(self.ask("api.stripe.com")), egressdns.SERVFAIL)

    def test_another_name_does_not_exist_and_is_written_down(self):
        for n in ("evil.example", "secret-data.attacker.example", "stripe.com"):
            a = self.ask(n)
            self.assertEqual((self.code(a), a[6:8]), (egressdns.NXDOMAIN, b"\0\0"))
        self.ask("evil.example")
        self.assertEqual(self.up.asked, [])                                                    # a question carries data out as well as a connection
        self.names.keep()
        self.assertEqual({n: x["times"] for n, x in json.loads((self.d / "seen.json").read_text())["envs"]["shop/production"]["names"].items()},
                         {"secret-data.attacker.example": 1, "stripe.com": 1, "evil.example": 2})
        self.assertEqual(self.server().refused["shop/production"]["evil.example"], [2, self.clock])          # also after a restart
        self.assertEqual((self.d / "seen.json").stat().st_mode & 0o777, 0o600)                 # where an app wanted to go is for root to read

    def test_an_app_that_asks_without_end_fills_no_memory(self):
        for i in range(rule.REFUSED_MOST + 50):
            self.names.note("shop/production", f"n{i}.example")
        kept = list(self.names.refused["shop/production"])
        self.assertEqual((len(kept), kept[0], kept[-1]), (rule.REFUSED_MOST, "n50.example", f"n{rule.REFUSED_MOST + 49}.example"))

    def test_a_name_cannot_write_a_rule_or_a_line_on_a_terminal(self):
        for n in ('x"; }; flush ruleset; #.example.org', "a\nb.example.org", "\x1b[2J.example.org", "\xff.example.org"):
            self.assertEqual(self.code(self.ask(n)), egressdns.NXDOMAIN)
        self.names.keep()
        self.assertEqual([s for s in self.scripts if "flush" in s or "\x1b" in s], [])
        for n in json.loads((self.d / "seen.json").read_text())["envs"]["shop/production"]["names"]:
            self.assertRegex(n, r"^[a-z0-9_.*> ?-]+$")

    def test_a_name_opens_nothing_inside(self):
        a = self.ask("inside.example.org")
        self.assertEqual(self.code(a), egressdns.NOERROR)
        self.assertEqual(sorted(set(re.findall(r"[{,] (\d\S+) \.", self.scripts[0]))), ["8.8.4.4"])
        self.assertEqual(sorted(self.names.refused["shop/production"]), ["inside.example.org -> 127.0.0.1", "inside.example.org -> 169.254.169.254"])
        self.ask("db.example.org")                                                             # an address the list has by itself
        self.assertIn("10.9.8.7 . tcp . 8000", self.scripts[1])
        self.assertIn("10.9.8.7 . tcp . 8001", self.scripts[1])

    def test_addresses_by_other_ways_are_not_told(self):
        for kind in (egressdns.AAAA, egressdns.HTTPS, egressdns.SVCB):
            a = self.ask("api.stripe.com", kind)
            self.assertEqual((self.code(a), a[6:8]), (egressdns.NOERROR, b"\0\0"))
        self.assertEqual(self.up.asked, [])

    def test_only_an_app_with_a_list_is_answered(self):
        self.assertIsNone(self.ask("api.stripe.com", source="127.0.1.9"))
        self.put({"shop/production": env(*STRIPE), "b/x": env("b.example:1", links=("br-b",))})
        self.assertEqual(self.code(self.ask("api.stripe.com", source="127.0.1.9")), egressdns.NXDOMAIN)
        self.assertEqual(self.code(self.ask("api.stripe.com")), egressdns.NOERROR)

    def test_a_try_refuses_nothing_and_notes_it(self):
        self.put({"shop/production": env("api.stripe.com:443", trying=True)})
        self.up.says["evil.example"] = lambda q, how: records(q, "1.1.1.1")
        q = query("evil.example")
        self.assertEqual(egressdns.addresses(self.names.reply(q, "127.0.0.9"), egressdns.question(q)[2]), ["1.1.1.1"])
        self.assertIn("evil.example", self.names.refused["shop/production"])

    def test_the_list_is_followed_and_a_broken_one_changes_nothing(self):
        self.ask("api.stripe.com")
        self.put({"shop/production": env("other.example:443")})
        self.assertEqual(self.code(self.ask("api.stripe.com")), egressdns.NXDOMAIN)
        with contextlib.redirect_stdout(open(os.devnull, "w")) as out:
            (self.d / "rules.json").write_text("{")
            self.assertEqual(self.code(self.ask("api.stripe.com")), egressdns.NXDOMAIN)
            os.unlink(self.d / "rules.json")
            self.assertEqual(self.code(self.ask("api.stripe.com")), egressdns.NXDOMAIN)
        out.close()

    def test_a_new_table_is_told_the_addresses_again(self):
        self.ask("api.stripe.com")
        self.put({"shop/production": env(*STRIPE)})
        self.ask("api.stripe.com")
        self.assertEqual(len(self.scripts), 2)

    def test_root_that_loads_in_between_is_waited_for(self):
        import fcntl
        with open(self.d / "lock") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            got = []
            t = threading.Thread(target=lambda: got.append(self.ask("api.stripe.com")))
            t.start()
            until = time.monotonic() + 20
            while not self.up.asked and time.monotonic() < until:
                time.sleep(0.01)
            time.sleep(0.2)
            self.assertEqual((got, self.scripts), ([], []))
            self.put({"b/x": env("b.example:1", links=("br-b",))})                             # and what root loaded meanwhile counts
        with contextlib.redirect_stdout(open(os.devnull, "w")) as out:
            t.join(10)
        out.close()
        self.assertEqual((self.code(got[0]), self.scripts), (egressdns.SERVFAIL, []))

    def test_rules_that_another_program_took_out_are_loaded_again(self):
        i = rule.ident("shop/production")
        whole = json.dumps({"nftables": [{"rule": {"chain": "names", "expr": [{"dnat": {}}]}}, {"rule": {"chain": "forward", "expr": [{"match": {"right": "br-aaaaaaaaaaaa"}}, {"jump": {"target": f"to_{i}"}}]}},
                                         {"rule": {"chain": f"to_{i}", "expr": [{"reject": None}]}},
                                         {"set": {"name": f"refused_{i}", "elem": [{"elem": {"val": {"concat": ["1.1.1.1", "tcp", 80]}, "timeout": 604800, "expires": 604700}}]}}]})
        self.listing = whole
        self.names.keep()
        self.assertEqual(self.scripts, [])
        self.assertEqual(json.loads((self.d / "seen.json").read_text())["envs"]["shop/production"]["refused"], [["1.1.1.1", "tcp", 80, self.clock - 100]])
        with contextlib.redirect_stdout(open(os.devnull, "w")) as out:
            for self.listing in (None, "garbage", whole.replace("reject", "counter"), whole.replace("br-aaaaaaaaaaaa", "br-other")):
                self.names.keep()
        out.close()
        self.assertEqual([s.count("hook forward") for s in self.scripts], [1, 1, 1])            # what nft says that nobody understands is no reason to act

    def test_no_resolver_answers(self):
        self.up.says["api.stripe.com"] = lambda q, how: None
        real = egressdns.ask
        with mock.patch.object(egressdns, "ask", lambda *a, **k: real(*a, **k, wait=0.1)):
            self.assertEqual(self.code(self.ask("api.stripe.com")), egressdns.SERVFAIL)
        self.assertEqual(len(self.up.asked), egressdns.ROUNDS)

    def test_a_forged_answer_is_not_the_answer(self):
        def says(q, how):
            return [b"\0\0" + records(q, "104.18.6.6")[2:], records(q[:2] + query("other.example")[2:], "104.18.6.6"), q, records(q, "104.16.216.34")]
        self.up.says["api.stripe.com"] = says
        q = query("api.stripe.com")
        self.assertEqual(egressdns.addresses(self.names.reply(q, "127.0.0.9"), egressdns.question(q)[2]), ["104.16.216.34"])
        self.assertNotIn("104.18.6.6", "".join(self.scripts))

    def test_an_answer_that_was_cut_is_asked_again_over_tcp(self):
        many = [f"104.16.216.{i}" for i in range(1, 100)]
        self.up.says["api.stripe.com"] = lambda q, how: records(q, *many) if how == "tcp" else records(q, flags=b"\x83\x80")
        q = query("api.stripe.com")
        self.assertEqual(len(egressdns.addresses(self.names.reply(q, "127.0.0.9"), egressdns.question(q)[2])), 99)
        self.assertEqual(self.scripts[0].count("timeout"), 99)

    def test_one_app_does_not_take_all_the_places(self):
        self.names.busy["shop/production"] = egressdns.OF_ONE
        self.assertEqual(self.code(self.ask("api.stripe.com")), egressdns.SERVFAIL)
        self.names.busy.clear()
        self.assertEqual(self.code(self.ask("api.stripe.com")), egressdns.NOERROR)
        self.assertEqual(self.names.busy["shop/production"], 0)

    def test_what_is_no_question(self):
        good = query("api.stripe.com")
        for data in (b"", b"\0" * 11, good[:20], good[:12], good[:4] + b"\0\2" + good[6:], good[:12] + b"\xc0\x0c\0\1\0\1", good[:-2] + b"\0\3", good[:2] + b"\x28\0" + good[4:]):
            a = self.names.reply(data, "127.0.0.9")
            self.assertTrue(a is None or self.code(a) == egressdns.NOTIMP, data)
        self.assertIsNone(self.names.reply(good[:2] + b"\x81" + good[3:], "127.0.0.9"))          # an answer is not answered: two of these would never end
        self.assertEqual(self.up.asked, [])

    def test_it_says_that_it_answers_before_it_waits_for_root(self):
        """Root holds the lock while it starts the unit, and waits for that word: the other way round neither would go on."""
        order, at = [], self.d / "notify"
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.bind(str(at))
            s.settimeout(5)

            class Stop(Exception):
                pass

            def keep(names):
                order.append(s.recv(100))
                raise Stop
            with mock.patch.dict(os.environ, {"PAAS_NOTIFY_SOCKET": str(at)}), mock.patch.object(egressdns, "serve", lambda names: order.append("serves")), mock.patch.object(egressdns.Names, "keep", keep), \
                    mock.patch.object(egressdns.Names, "look", lambda names: order.append("looks")), mock.patch.object(subprocess, "run", lambda *a, **k: order.append(a[0][:3])), \
                    mock.patch.object(egressdns.signal, "signal", lambda *a: None), self.assertRaises(Stop):
                egressdns.main([])
        self.assertEqual(order, ["looks", "serves", ["ip", "address", "replace"], b"READY=1"])

    def test_a_port_that_is_taken_leaves_nothing_open(self):
        with socket.create_server(("127.0.0.1", 0)) as other, warnings.catch_warnings(record=True) as said:
            warnings.simplefilter("always")
            with self.assertRaises(OSError):
                egressdns.serve(self.names, "127.0.0.1", other.getsockname()[1])
            gc.collect()
        self.assertEqual([str(w.message) for w in said], [])

    def test_over_the_wire(self):
        for left in range(9, -1, -1):                   # the kernel gives a UDP port that is free; a program beside this one may have it for TCP
            try:
                udp, tcp = egressdns.serve(self.names, "127.0.0.1", 0)
                break
            except OSError as e:
                if e.errno != errno.EADDRINUSE or not left:
                    raise
        self.addCleanup(udp.close)
        self.addCleanup(tcp.close)
        many = [f"104.16.216.{i}" for i in range(1, 100)]
        self.up.says["api.stripe.com"] = lambda q, how: records(q, *many)
        at = udp.getsockname()
        self.assertEqual(at, tcp.getsockname())

        def over_udp(q: bytes) -> bytes:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(5)
                s.sendto(q, at)
                return s.recv(65535)
        self.assertEqual((over_udp(query("api.stripe.com"))[2] & 2, over_udp(query("api.stripe.com"))[6:8]), (2, b"\0\0"))       # cut: ask over TCP
        self.assertEqual(over_udp(query("api.stripe.com", edns=4096))[6:8], struct.pack(">H", 99))
        with socket.create_connection(at, 5) as s:
            for name, n in (("api.stripe.com", 99), ("evil.example", 0)):
                q = query(name)
                s.sendall(struct.pack(">H", len(q)) + q)
                a = egressdns._whole(s, struct.unpack(">H", egressdns._whole(s, 2))[0])
                self.assertEqual(struct.unpack(">H", a[6:8])[0], n)


class Resolvers(unittest.TestCase):
    def test_the_servers_own_and_never_itself(self):
        with tempfile.TemporaryDirectory() as t:
            a, b = Path(t, "a"), Path(t, "b")
            b.write_text("# x\nnameserver 169.254.53.53\nnameserver 1.1.1.1\nsearch x\nnameserver fe80::1%eth0\nnameserver 9.9.9.9\nnameserver 8.8.8.8\n")
            self.assertEqual(egressdns.resolvers((str(a), str(b))), ["1.1.1.1", "fe80::1", "9.9.9.9"])
            a.write_text("nameserver 104.19.2.2\n")
            self.assertEqual(egressdns.resolvers((str(a), str(b))), ["104.19.2.2"])
            self.assertEqual(egressdns.resolvers((str(Path(t, "c")),)), [])

    def test_the_network_behind_an_interface(self):
        self.assertEqual(egressdns._network_of("lo"), ipaddress.ip_network("127.0.0.0/8"))
        self.assertIsNone(egressdns._network_of("br-nosuchlink"))


# ---------------------------------------------------------------------------------------------------- root's side
class Root(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = Path(t.name)
        (self.d / "run").mkdir()
        (self.d / "state").mkdir()
        self.there, self.active, self.events, self.logs, self.cmds, self.scripts, self.nets = [], {}, [], [], [], [], []
        self.nft, self.listing, self.ufw, self.running, self.starts, self.clock = (0, ""), None, "Status: active\nDefault: deny (incoming), allow (outgoing), deny (routed)\n169.254.53.53 15353        ALLOW IN    172.30.0.0/16              # x\nAnywhere                   DENY IN     172.30.0.0/16              # containers -> host\n", False, True, time.time()
        self.ctx = types.SimpleNamespace(run=self.d / "run", state=self.d / "state", p={}, event=lambda kind, **k: self.events.append((kind, k)), env_dir=lambda a, e: self.d / "state" / "apps" / a / e,
                                         active=lambda a, e: self.active.get(f"{a}/{e}"))
        self.p = types.SimpleNamespace(**{k: getattr(pctl, k) for k in ("PctlError", "flocked", "write_atomic", "read_json", "ensure_dir", "net_name", "iso", "JOURNAL")}, run=self.run_, now=lambda: self.clock,
                                       redact=lambda s: s, log=lambda *a, **k: self.logs.append((a, k)), containers=lambda f, jobs: [{"Config": {"Labels": {"paas.release": r}}} for r in self.there],
                                       ensure_network=lambda ctx, name, labels, internal=False, link=None: self.nets.append((name, internal, link)))

    def run_(self, cmd, check=True, input=None, timeout=None):
        self.cmds.append(cmd)
        done = lambda rc=0, out="", err="": subprocess.CompletedProcess(cmd, rc, out, err)  # noqa: E731
        if cmd == ["nft", "-f", "-"]:
            self.scripts.append(input)
            if self.nft[0] == 0:
                self.listing = self.kernel(input)
            return done(self.nft[0], "", self.nft[1])
        if cmd[:3] == ["nft", "-j", "list"]:
            return done(1) if self.listing is None else done(0, self.listing)
        if cmd[:2] == ["systemctl", "is-active"]:
            return done(0 if self.running else 3, "active\n" if self.running else "inactive\n")
        if cmd[0] == "systemctl":
            self.running = cmd[1] == "enable" and self.starts if cmd[1] != "reset-failed" else self.running
            return done(0 if self.starts else 1)
        if cmd[:2] == ["ufw", "status"]:
            return done(0, self.ufw)
        raise AssertionError(cmd)

    @staticmethod
    def kernel(script: str) -> str | None:
        """What nft would list after this script, as far as it is looked at."""
        ways = re.findall(r"iifname \{ (.+?) \} jump to_(\w+)", script)
        rows = [{"chain": "forward", "expr": [{"match": {"right": {"set": json.loads(f"[{links}]")}}}, {"jump": {"target": f"to_{i}"}}]} for links, i in ways]
        rows += [{"chain": f"to_{i}", "expr": [{"reject": None}]} for _, i in ways]
        return json.dumps({"nftables": [{"rule": x} for x in [{"chain": "names", "expr": [{"dnat": {}}]}, *rows]]}) if ways else None

    def spec(self, rid: str = "a" * 64, said=("api.stripe.com:443",), networks=None, **envc) -> dict:
        return {"app": "shop", "env": "production", "release": rid, "project": f"shop-production-{rid[:12]}", "env_config": {"egress": list(said) if isinstance(said, tuple) else said, **envc}, "compose": {"networks": networks}}

    def ended(self) -> None:
        """Whoever let the releases in has ended: another process has its number now."""
        f = self.d / "state-ledger" / egress.RECORD
        f.write_text(re.sub(r'("by": \[\s*\d+,\s*)\d+', r"\g<1>1", f.read_text()))

    def rules(self) -> dict:
        return json.loads((self.d / "run-egress" / "rules.json").read_text())

    def test_the_rules_are_there_before_the_network(self):
        order = []
        self.p.ensure_network = lambda ctx, name, labels, internal, link: order.append((name, internal, link, len(self.scripts)))
        egress.network(self.p, self.ctx, self.spec(networks={"back": {"internal": True}, "more": None}))
        name = "paas.shop.production.limited"
        self.assertEqual(order, [(name, False, rule.link(name), 1)])
        links = sorted(map(rule.link, (name, "shop-production-aaaaaaaaaaaa_default", "shop-production-aaaaaaaaaaaa_more")))       # one that is closed anyway needs no rule
        self.assertEqual(self.rules(), {"envs": {"shop/production": {"to": ["api.stripe.com:443"], "links": links, "try": False}}, "error": None})
        self.assertEqual([c for c in self.cmds if c[0] == "systemctl"][1:], [["systemctl", "reset-failed", "paas-names.service"], ["systemctl", "enable", "--now", "paas-names.service"]])
        self.assertEqual({x.name: oct(x.stat().st_mode & 0o7777) for x in (self.d / "run-egress", *(self.d / "run-egress" / n for n in ("lock", "rules.json")))},
                         {"run-egress": "0o750", "lock": "0o640", "rules.json": "0o640"})          # no setgid: RestrictSUIDSGID=yes in the timers' units

    def test_the_unit_that_loads_the_fence_does_not_wait_for_the_name_server(self):
        """paas-names starts after that unit: to wait for it in there is to wait for oneself, until the unit's time is over (seen after going back a release and forward again)."""
        egress.network(self.p, self.ctx, self.spec())
        self.running, self.cmds = False, []
        self.assertTrue(egress.keep(self.p, self.ctx, docker=True, again=True))
        self.assertEqual([c for c in self.cmds if c[:2] == ["systemctl", "enable"]], [["systemctl", "enable", "--now", "--no-block", "paas-names.service"]])
        self.running, self.cmds = False, []
        self.assertTrue(egress.keep(self.p, self.ctx))                 # a pass has nothing that waits for it
        self.assertEqual([c for c in self.cmds if c[:2] == ["systemctl", "enable"]], [["systemctl", "enable", "--now", "paas-names.service"]])

    def test_an_app_without_a_list_costs_nothing(self):
        egress.network(self.p, self.ctx, self.spec(said="open"))
        egress.network(self.p, self.ctx, self.spec(said="none"))
        egress.network(self.p, self.ctx, {"app": "shop", "env": "production", "env_config": {}})
        self.assertTrue(egress.keep(self.p, self.ctx))
        self.assertEqual((self.nets, self.cmds), ([("paas.shop.production", False, None), ("paas.shop.production.sealed", True, None), ("paas.shop.production", False, None)], []))

    def test_no_release_starts_without_its_rules(self):
        self.nft = (1, "Error: Could not process rule: Operation not supported\n")
        with self.assertRaisesRegex(pctl.PctlError, "cannot be enforced on this server now: Error: Could not process rule"):
            egress.network(self.p, self.ctx, self.spec())
        self.assertEqual(self.nets, [])
        self.assertEqual(self.rules()["error"], "Error: Could not process rule: Operation not supported")

    def test_both_lists_count_while_two_releases_run(self):
        a, b = self.spec("a" * 64, ("api.stripe.com:443", "x.example:1")), self.spec("b" * 64, ("api.stripe.com:443", "y.example:2"))
        self.there = ["a" * 64]
        self.active["shop/production"] = {"release": "a" * 64}
        egress.admit(self.p, self.ctx, a)
        egress.admit(self.p, self.ctx, b)
        self.assertEqual(self.rules()["envs"]["shop/production"]["to"], ["api.stripe.com:443", "x.example:1", "y.example:2"])
        self.clock += 1e4
        egress.keep(self.p, self.ctx)
        self.assertEqual(len(self.rules()["envs"]["shop/production"]["links"]), 3)                  # the new one has no container yet; its deploy is at work
        self.active["shop/production"], self.there = {"release": "b" * 64}, ["b" * 64]
        self.ended()
        n = len(self.scripts)
        egress.keep(self.p, self.ctx)
        self.assertEqual((self.rules()["envs"]["shop/production"]["to"], len(self.scripts)), (["api.stripe.com:443", "y.example:2"], n + 1))
        egress.keep(self.p, self.ctx)
        self.assertEqual(len(self.scripts), n + 1)                                                  # nothing changed: nothing is loaded
        egress.keep(self.p, self.ctx, again=True)
        self.assertEqual(len(self.scripts), n + 2)

    def test_a_release_that_only_tries_its_list_is_not_refused_by_the_other_ones(self):
        egress.admit(self.p, self.ctx, self.spec("a" * 64))
        egress.admit(self.p, self.ctx, self.spec("b" * 64, egress_try=True))
        self.assertTrue(self.rules()["envs"]["shop/production"]["try"])

    def test_a_deploy_that_takes_long_keeps_its_rules(self):
        egress.admit(self.p, self.ctx, self.spec())
        e = self.ctx.env_dir("shop", "production")
        e.mkdir(parents=True)
        (e / pctl.JOURNAL).write_text(json.dumps({"release": "a" * 64, "phase": "starting"}))
        self.ended()
        egress.keep(self.p, self.ctx)
        self.assertIn("shop/production", self.rules()["envs"])
        (e / pctl.JOURNAL).unlink()
        self.active["shop/production"] = {"release": "a" * 64}                                       # stopped, and it will start again
        egress.keep(self.p, self.ctx)
        self.assertIn("shop/production", self.rules()["envs"])

    def test_after_the_last_one_everything_goes(self):
        egress.admit(self.p, self.ctx, self.spec())
        egress.keep(self.p, self.ctx)
        self.assertTrue((self.d / "run" / egress.SHOWN).exists())
        self.ended()
        self.assertTrue(egress.keep(self.p, self.ctx))
        self.assertEqual(self.scripts[-1], "table inet paas_egress\ndelete table inet paas_egress\n")
        self.assertIn(["systemctl", "disable", "--now", "paas-names.service"], self.cmds)
        self.assertEqual([x for x in (self.d / "state-ledger" / egress.RECORD, self.d / "run" / egress.SHOWN) if x.exists()], [])
        n = len(self.cmds)
        self.assertTrue(egress.keep(self.p, self.ctx))
        self.assertEqual(len(self.cmds), n)

    def test_names_that_nobody_would_answer_keep_a_release_from_starting(self):
        self.starts = False
        with self.assertRaisesRegex(pctl.PctlError, "paas-names.service, which answers for them, does not start"):
            egress.network(self.p, self.ctx, self.spec())
        self.assertEqual(self.nets, [])
        egress.network(self.p, self.ctx, self.spec(said=("10.0.0.0/8:22",)))                          # one without names needs nobody's answer
        self.assertEqual(len(self.nets), 1)

    def test_rules_that_are_gone_from_the_kernel_come_back(self):
        egress.admit(self.p, self.ctx, self.spec())
        n = len(self.scripts)
        for self.listing in (None, self.listing.replace("reject", "counter"), self.listing.replace("dnat", "accept"), self.listing.replace('"br-', '"no-')):
            self.assertTrue(egress.keep(self.p, self.ctx))
            n += 1
            self.assertEqual(len(self.scripts), n)
        egress.keep(self.p, self.ctx)
        self.assertEqual(len(self.scripts), n)

    def test_nobody_comes_in_between_the_look_and_what_follows_from_it(self):
        """A pass that saw the last list go, and a deploy that brings a new one in that moment: the pass stopped the name server under it."""
        import fcntl
        was, held = self.p.run, []

        def run(cmd, **k):
            if cmd[0] in ("systemctl", "nft"):
                with open(self.d / "run-egress" / "lock") as f:
                    try:
                        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        held.append(False)
                    except BlockingIOError:
                        held.append(True)
            return was(cmd, **k)
        self.p.run = run
        egress.admit(self.p, self.ctx, self.spec())
        self.ended()
        egress.keep(self.p, self.ctx)
        self.assertGreater(len(held), 7)
        self.assertEqual(set(held), {True})

    def test_an_environment_that_is_removed(self):
        egress.forget(self.p, self.ctx, "shop", "production")
        self.assertEqual(self.cmds, [])
        egress.admit(self.p, self.ctx, self.spec())
        egress.forget(self.p, self.ctx, "shop", "other")
        self.assertIn("shop/production", self.rules()["envs"])
        egress.forget(self.p, self.ctx, "shop", "production")
        self.assertEqual(self.rules()["envs"], {})

    def test_before_docker_starts_it_is_not_asked(self):
        egress.admit(self.p, self.ctx, self.spec())
        os.unlink(self.d / "run-egress" / "rules.json")                                             # a restart empties /run
        self.p.containers = lambda *a, **k: self.fail("Docker was asked")
        self.ended()
        self.cmds.clear()
        self.assertTrue(egress.keep(self.p, self.ctx, docker=False, again=True))
        self.assertIn("shop/production", self.rules()["envs"])
        self.assertEqual([c[0] for c in self.cmds], ["nft", "nft"])

    def test_rules_that_do_not_load_are_an_event_once_and_tried_again(self):
        egress.admit(self.p, self.ctx, self.spec())
        self.nft = (1, "Resource busy")
        self.assertEqual([egress.keep(self.p, self.ctx, again=True), egress.keep(self.p, self.ctx)], [False, False])
        self.assertEqual(self.events, [("egress.not_enforced", {"error": "Resource busy", "next": "pctl egress"})])
        self.nft = (0, "")
        self.assertTrue(egress.keep(self.p, self.ctx))
        self.assertIsNone(self.rules()["error"])

    def test_docker_that_does_not_answer_takes_no_rule_away(self):
        egress.admit(self.p, self.ctx, self.spec())
        def down(*a, **k):
            raise pctl.PctlError("Docker is down")
        self.p.containers = down
        self.ended()
        n = len(self.scripts)
        self.assertFalse(egress.keep(self.p, self.ctx))
        self.assertEqual((len(self.scripts), list(self.rules()["envs"])), (n, ["shop/production"]))

    def test_a_firewall_that_keeps_the_questions_away(self):
        ours, deny = "169.254.53.53 15353        ALLOW IN    172.30.0.0/16", "Anywhere                   DENY IN     172.30.0.0/16              # containers -> host"
        head = "Status: active\nDefault: deny (incoming), allow (outgoing)\n"
        for said, well in ((f"{head}{ours}\n{deny}\n", True), (f"{head}{deny}\n{ours}\n", False), (f"{head}{deny}\n", False), (head, False), (head.replace("deny (in", "allow (in"), True),
                           (f"{head}22/tcp                     ALLOW IN    Anywhere\n", False), (f"{head}Anywhere                   ALLOW IN    172.30.0.0/16\n{deny}\n", True),
                           (f"{head}Anywhere (v6)              ALLOW IN    Anywhere (v6)\n{deny}\n", False), ("Status: inactive\n", True)):
            self.ufw = said
            if well:
                egress.admit(self.p, self.ctx, self.spec())
                self.assertIsNone(egress.finding(self.p, self.ctx))
                continue
            with self.assertRaisesRegex(pctl.PctlError, "would find none of them: .* Fix: ufw insert 1 allow in from 172.30.0.0/16 to 169.254.53.53 port 15353", msg=said):
                egress.admit(self.p, self.ctx, self.spec())
            egress.admit(self.p, self.ctx, self.spec(said=("10.0.0.0/8:22",)))
            self.assertEqual(egress.finding(self.p, self.ctx)["kind"], "egress_names")

    # ------------------------------------------------------------------------------------------------ what the owner reads
    def seen(self, at=None, **e) -> None:
        d = self.d / "run-names"
        d.mkdir(exist_ok=True)
        (d / "seen.json").write_text(json.dumps({"at": self.clock if at is None else at, "envs": {"shop/production": {"names": {}, "refused": [], "named": [], **e}}}))

    def test_what_is_shown(self):
        egress.admit(self.p, self.ctx, self.spec(said=("api.stripe.com:443", "10.0.0.0/8:22")))
        self.seen(names={"evil.example": {"times": 3, "last": self.clock - 50}}, refused=[["1.1.1.1", "tcp", 80, self.clock - 40], ["1.1.1.1", "udp", 53, self.clock - 30]],
                  named=[["api.stripe.com", "104.16.216.34", "tcp", 443]])
        [r] = egress.status(self.p, self.ctx, "shop")
        self.assertEqual([(x["to"], x["times"]) for x in r["refused"]], [("1.1.1.1:53/udp", None), ("1.1.1.1:80", None), ("evil.example", 3)])
        self.assertEqual((r["enforced"], r["names_answered"], egress.status(self.p, self.ctx, "other"), egress.status(self.p, self.ctx, "shop", "staging")), (True, True, [], []))
        said = egress.human([r])
        for line in ("shop/production: goes to these places only", "  api.stripe.com:443  (104.16.216.34)", "  10.0.0.0/8:22", "  refused in the last week:", ", 3 times"):
            self.assertIn(line, said)
        f = egress.findings(self.p, self.ctx)
        self.assertEqual([(x["severity"], x["subject"]) for x in f], [("low", "app:shop/production")])
        self.assertIn("was refused 3 places in the last day", f[0]["title"])
        egress.keep(self.p, self.ctx)
        with mock.patch.object(egress.os, "access", lambda *a: False):                               # Bridge reads what root wrote for it
            self.assertEqual(egress.status(self.p, self.ctx, "shop"), [r])

    def test_what_is_wrong_is_said(self):
        egress.admit(self.p, self.ctx, self.spec(egress_try=True))
        self.seen(at=self.clock - 500)
        self.nft = (1, "no")
        egress.keep(self.p, self.ctx, again=True)
        self.assertEqual([x["severity"] for x in egress.findings(self.p, self.ctx)], ["high", "high"])
        said = egress.human(egress.status(self.p, self.ctx))
        self.assertIn("NOT ENFORCED: no", said)
        self.assertIn("names are NOT ANSWERED", said)
        self.nft = (0, "")
        egress.keep(self.p, self.ctx)
        self.assertIn("refuses nothing yet, only notes it", egress.human(egress.status(self.p, self.ctx)))
        self.assertIn("docs/egress.md", egress.human([]))

    def test_what_the_name_server_wrote_is_not_trusted(self):
        egress.admit(self.p, self.ctx, self.spec())
        self.seen(names={"\x1b[2J": {"times": 1, "last": self.clock}}, named=[["api.stripe.com\x1b", "\x1b[1m", "tcp", 443]], refused=[["\x07", "\x07", 1, self.clock]])
        self.assertNotRegex(egress.human(egress.status(self.p, self.ctx)), r"[\x00-\x09\x0b-\x1f]")
        for bad in ({"names": 7}, {"names": {"a": {}}}, {"refused": [["x"]]}, {"named": 1}):
            self.seen(**bad)
            self.assertEqual(egress.status(self.p, self.ctx)[0]["refused"], [])
        (self.d / "run-names" / "seen.json").write_text("[]")
        self.assertFalse(egress.status(self.p, self.ctx)[0]["names_answered"])

    def test_the_audit_looks_into_the_kernel(self):
        self.assertIsNone(egress.finding(self.p, self.ctx))
        egress.admit(self.p, self.ctx, self.spec())
        whole, links = self.listing, self.rules()["envs"]["shop/production"]["links"]
        self.assertIsNone(egress.finding(self.p, self.ctx))
        for self.listing in (None, whole.replace(links[0], "br-other"), whole.replace("reject", "counter")):
            f = egress.finding(self.p, self.ctx)
            self.assertEqual((f["severity"], f["kind"]), ("high", "egress_open"))
            self.assertIn("shop/production", f["detail"])
        self.listing = "?"
        self.assertIn("could not be read", egress.finding(self.p, self.ctx)["detail"])


class InARelease(unittest.TestCase):
    def test_the_old_list_goes_with_the_old_release(self):
        order = []
        with mock.patch.object(pctl, "stored_spec", lambda *a: {"project": "shop-1"}), mock.patch.object(pctl, "teardown", lambda *a: order.append(("containers", *a[1:]))), \
                mock.patch.object(egress, "keep", lambda p, ctx: order.append("rules")):
            pctl.stop_release(None, "shop", "production", "a" * 64)
        self.assertEqual(order, [("containers", "shop", "production", "a" * 64, "shop-1"), "rules"])

    def test_the_name_of_the_network(self):
        self.assertEqual([pctl.net_name("a", "x", e) for e in ("open", "none", ["b.example:1"])], ["paas.a.x", "paas.a.x.sealed", "paas.a.x.limited"])
        self.assertEqual(pctl.app_net_names("a", "x"), ("paas.a.x", "paas.a.x.sealed", "paas.a.x.limited"))

    def test_the_interface_is_given_to_docker(self):
        self.assertEqual(egress.options(["x"], "shop_default", False), {"driver_opts": {"com.docker.network.bridge.name": rule.link("shop_default")}})
        self.assertEqual([egress.options("open", "n", False), egress.options("none", "n", False), egress.options(["x"], "n", True)], [{}, {}, {}])


if __name__ == "__main__":
    unittest.main()
