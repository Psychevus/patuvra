"""quicprobe: the question about the key exchange over QUIC, as the Cloudflare Tunnel's connector asks it.

Held against RFC 9001's own examples (appendix A), against pyca/cryptography where it is installed, against a stand-in server
that loses, reorders, delays and forges packets, and against the real proxy (Caddy speaks QUIC) where its binary is available.
Run: python3 -m unittest discover -s tests/unit -v"""
import os
import random
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import loopport  # noqa: E402
import quicprobe as q  # noqa: E402
import tlsprobe as t  # noqa: E402

CADDY = os.environ.get("PAAS_TEST_CADDY") or shutil.which("caddy")
DCID = bytes.fromhex("8394c8f03e515708")                      # RFC 9001, appendix A
SERVER_INITIAL = bytes.fromhex(                               # A.3, whole
    "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a18"
    "39b3dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c27"
    "6456cbc42158407dd074ee")


def server_hello(group: int, size: int = 1120) -> bytes:
    exts = struct.pack("!HHH", 0x002B, 2, 0x0304) + struct.pack("!HHHH", 0x0033, 4 + size, group, size) + bytes(size)
    body = b"\x03\x03" + bytes(32) + b"\x00" + b"\x13\x01" + b"\x00" + struct.pack("!H", len(exts)) + exts
    return b"\x02" + len(body).to_bytes(3, "big") + body


def crypto(off: int, data: bytes) -> bytes:
    return b"\x06" + q._varint(off) + q._varint(len(data)) + data


class Edge:
    """A QUIC server as far as its first answer. `do(self, n, hello)` gives the datagrams for the n-th question."""

    def __init__(self, case, do=None, retry=False, deaf=0):
        self.do, self.retry, self.deaf = do, retry, deaf
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.scid, self.offers, self.sizes, self.last, self.tokens = b"\x77" * 9, [], [], b"", []
        self.pieces, self.keys, self.client = {}, b"", b""
        case.addCleanup(self.sock.close)
        threading.Thread(target=self.run, daemon=True).start()

    def packet(self, frames: bytes, number: int = 0) -> bytes:
        return q.seal(q.initial_keys(self.keys, "server"), self.client, self.scid, b"", number, frames)

    def run(self):
        asked = 0
        while True:
            try:
                data, who = self.sock.recvfrom(65536)
            except OSError:
                return
            self.sizes.append(len(data))
            pkt = q.packets(data)[0]
            if self.deaf:
                self.deaf -= 1
                continue
            n = pkt["at"] - 2                                    # the token is what stands before the length
            if self.retry and pkt["dcid"] != self.scid:
                self.client = pkt["scid"]
                self.sock.sendto(b"\xf0\x00\x00\x00\x01" + bytes([len(self.client)]) + self.client + bytes([len(self.scid)]) + self.scid
                                 + b"a token" + bytes(16), who)
                continue
            if self.retry:
                self.tokens.append(pkt["bytes"][n - 7:n])
            if pkt["dcid"] != self.keys and pkt["dcid"] != self.scid or not self.keys:
                self.keys, self.client, self.pieces = pkt["dcid"], pkt["scid"], {}
            frames = q.unseal(q.initial_keys(self.keys, "client"), pkt)
            if frames[:1] == b"\x1c":
                self.last = frames[:4]
                return
            q.read_frames(frames, self.pieces)
            whole = q.joined(self.pieces)
            if len(whole) >= 4 and len(whole) >= 4 + int.from_bytes(whole[1:4], "big"):
                asked += 1
                self.offers.append(t.offer_of(whole))
                self.session_id = whole[38]
                for d in self.do(self, asked):
                    self.sock.sendto(d, who)


def ask(edge: Edge, **kw) -> dict:
    return q.ask("127.0.0.1", edge.port, t.CLOUDFLARED, "quic.cftunnel.com", ("argotunnel",), t.CLOUDFLARED[:1], **{"timeout": 3.0, **kw})


class Rfc9001(unittest.TestCase):
    def test_the_keys_of_both_sides(self):
        self.assertEqual([k.hex() for k in q.initial_keys(DCID, "client")],
                         ["1f369613dd76d5467730efcbe3b1a22d", "fa044b2f42a3fd3b46fb255c", "9f50449e04a0e810283a1e9933adedd2"])
        self.assertEqual([k.hex() for k in q.initial_keys(DCID, "server")],
                         ["cf3a5331653c364c88f0f379b6067e37", "0ac1493ca1905853b0bba03e", "c206b8d9b9f0f37644430b490eeaa314"])

    def test_the_server_s_packet_is_opened_and_read(self):
        pkt, = q.packets(SERVER_INITIAL)
        pieces = {}
        self.assertIsNone(q.read_frames(q.unseal(q.initial_keys(DCID, "server"), pkt), pieces))
        a = t.parse_answer(0x16, q.joined(pieces))
        self.assertEqual((a["ok"], a["group"], a["version"]), (True, "X25519", "1.3"))

    def test_one_turned_bit_anywhere_and_it_is_not_opened(self):
        keys = q.initial_keys(DCID, "server")
        for at in range(17, len(SERVER_INITIAL), 9):
            bad = bytearray(SERVER_INITIAL)
            bad[at] ^= 0x10
            for pkt in q._whole(bytes(bad)):
                self.assertIsNone(q.unseal(keys, pkt), at)

    def test_against_pyca(self):
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except ImportError:
            self.skipTest("pyca/cryptography is not installed")
        r = random.Random(9001)
        for _ in range(60):
            key, iv, aad, data = r.randbytes(16), r.randbytes(12), r.randbytes(r.randrange(70)), r.randbytes(r.randrange(150))
            want = AESGCM(key).encrypt(iv, data, aad)
            self.assertEqual(b"".join(q._gcm(key, iv, aad, data, False)), want)
            self.assertEqual(q._gcm(key, iv, aad, want[:-16], True), (data, want[-16:]))


class Asking(unittest.TestCase):
    def test_the_connector_s_offer_and_the_answer(self):
        edge = Edge(self, lambda e, n: [e.packet(crypto(0, h[:700])), e.packet(crypto(700, h[700:]), 1)])
        h = server_hello(0x11EC)
        r = ask(edge)
        self.assertEqual((r["ok"], r["group"], r["hrr"]), (True, "X25519MLKEM768", False))
        self.assertEqual(edge.offers[0], {"groups": ["X25519MLKEM768", "secp256r1"], "shares": ["X25519MLKEM768"],
                                          "server_name": "quic.cftunnel.com", "alpn": ["argotunnel"]})
        self.assertTrue(all(n >= 1200 for n in edge.sizes), edge.sizes)      # RFC 9000 14.1: a server drops shorter ones
        self.assertEqual(edge.session_id, 0)                                 # RFC 9001 8.4: one is a protocol error

    def test_it_says_that_it_goes(self):
        edge = Edge(self, lambda e, n: [e.packet(crypto(0, server_hello(0x17, 65)))])
        self.assertEqual(ask(edge)["group"], "secp256r1")
        for _ in range(50):
            if edge.last:
                break
            time.sleep(0.02)
        self.assertEqual(edge.last, b"\x1c\0\0\0")

    def test_pieces_in_the_wrong_order_twice_and_with_another_s_between(self):
        h = server_hello(0x11EC)
        def do(e, n):
            foreign = q.seal(q.initial_keys(b"otherone", "server"), e.client, e.scid, b"", 5, crypto(0, server_hello(0x17, 65)))
            to_another = q.seal(q.initial_keys(e.keys, "server"), b"notyours", e.scid, b"", 5, crypto(0, server_hello(0x17, 65)))
            return [foreign, to_another, b"\xc3\x00", b"", os.urandom(60), e.packet(crypto(600, h[600:]), 2), e.packet(crypto(600, h[600:]), 2),
                    e.packet(b"\x02\x01\x00\x01\x00\x00\x00" + crypto(0, h[:600]), 1)]
        self.assertEqual(ask(Edge(self, do))["group"], "X25519MLKEM768")

    def test_a_lost_question_is_asked_again(self):
        edge = Edge(self, lambda e, n: [e.packet(crypto(0, server_hello(0x11EC)[:900])), e.packet(crypto(900, server_hello(0x11EC)[900:]), 1)], deaf=2)
        t0 = time.monotonic()
        self.assertEqual(ask(edge)["group"], "X25519MLKEM768")
        self.assertLess(time.monotonic() - t0, 2.5)

    def test_a_server_that_wants_the_address_proved(self):
        edge = Edge(self, lambda e, n: [e.packet(crypto(0, server_hello(0x17, 65)))], retry=True)
        self.assertEqual(ask(edge)["group"], "secp256r1")
        self.assertEqual(set(edge.tokens), {b"a token"})

    def test_a_refusal_is_named(self):
        for code, want in ((0x128, {"alert": "handshake_failure"}), (0x178, {"alert": "no_application_protocol"}),
                           (0x0A, {"error": "closed by the server (QUIC error 0xa)"})):
            r = ask(Edge(self, lambda e, n, code=code: [e.packet(b"\x1c" + q._varint(code) + b"\0\0")]))
            self.assertEqual({k: v for k, v in r.items() if k in ("alert", "error")}, want)
            self.assertFalse(r["ok"])

    def test_nobody_there_and_nobody_answering(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", 0))
        r = q.ask("127.0.0.1", s.getsockname()[1], t.BROWSER, "x.test", ("h3",), timeout=0.4)
        self.assertEqual((r["ok"], r["error"]), (False, "no answer over UDP"))
        port = s.getsockname()[1]                                # loopport: a UDP socket answers as long as it is open, and nobody is to be there
        s.close()
        r = q.ask("127.0.0.1", port, t.BROWSER, "x.test", ("h3",), timeout=1)
        self.assertEqual((r["ok"], r["error"].split(":")[0]), (False, "ConnectionRefusedError"))

    def test_another_version_of_quic(self):
        r = ask(Edge(self, lambda e, n: [b"\x80\0\0\0\0" + bytes([len(e.client)]) + e.client + b"\x00" + b"\x6b\x33\x43\xcf"]))
        self.assertEqual(r["error"], "the server does not speak QUIC version 1")

    def test_what_makes_no_sense_ends_the_question_and_nothing_else(self):
        r = ask(Edge(self, lambda e, n: [e.packet(b"\x1e")]))
        self.assertIn("unexpected frame", r["error"])
        self.assertIn("a piece longer than its packet", ask(Edge(self, lambda e, n: [e.packet(b"\x06\x00\x7f\xff\x02")]))["error"])
        for frames in (b"\x06\x00\x7f\xff\x02\x00\x00\x02\x03\x03", crypto(0, b"\x02\x00\x00\x02\x03\x03"), crypto(0, b"\x01\x00\x00\x02\x03\x03"), b"\x02\x00\x00\xff\xff"):
            r = ask(Edge(self, lambda e, n, frames=frames: [e.packet(frames)]))
            self.assertEqual((r["ok"], bool(r["error"])), (False, True), frames)


@unittest.skipUnless(CADDY, "needs the proxy binary: PAAS_TEST_CADDY=/path/to/caddy")
class RealProxy(unittest.TestCase):
    """The proxy this platform ships answers over QUIC: another program's own handshake (Go's TLS and quic-go)."""

    @classmethod
    def setUpClass(cls):
        cls.dir = Path(tempfile.mkdtemp())
        cls.port, plain = loopport.kept(cls.addClassCleanup), loopport.kept(cls.addClassCleanup)
        (cls.dir / "Caddyfile").write_text(
            "{\n\tlocal_certs\n\tskip_install_trust\n\tadmin off\n\thttp_port %d\n\thttps_port %d\n}\n"
            "probe.test {\n\ttls internal\n\trespond ok\n}\nold.test {\n\ttls internal {\n\t\tcurves x25519\n\t}\n\trespond ok\n}\n"
            "other.test {\n\ttls internal {\n\t\tcurves secp384r1\n\t}\n\trespond ok\n}\n" % (plain, cls.port))
        cls.log = (cls.dir / "log").open("wb")
        cls.proc = subprocess.Popen([CADDY, "run", "--config", str(cls.dir / "Caddyfile"), "--adapter", "caddyfile"], stdout=cls.log, stderr=cls.log,
                                    env={**os.environ, "HOME": str(cls.dir), "XDG_DATA_HOME": str(cls.dir), "XDG_CONFIG_HOME": str(cls.dir)})
        end = time.monotonic() + 30
        while time.monotonic() < end and not all(cls.ask(n, ("X25519MLKEM768", "X25519", "secp384r1"))["ok"] for n in ("probe.test", "old.test", "other.test")):
            time.sleep(0.2)

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        cls.proc.wait(20)
        cls.log.close()
        shutil.rmtree(cls.dir, True)

    @classmethod
    def ask(cls, name, groups, shares=None):
        shares = shares or tuple(g for g in groups if g in t.BROWSER)
        return q.ask("127.0.0.1", cls.port, groups, name, ("h3",), shares, timeout=2.0)

    def test_the_same_answers_as_over_tcp(self):
        for name in ("probe.test", "old.test", "other.test"):
            for groups, shares in ((t.BROWSER, t.BROWSER), (t.CLOUDFLARED, t.CLOUDFLARED[:1]), (("X25519MLKEM768",),) * 2,
                                   (("X25519", "X25519MLKEM768", "secp384r1"), ("X25519",))):
                udp = self.ask(name, groups, shares)
                tcp = t.probe("127.0.0.1", self.port, groups, shares, name, 3.0)
                self.assertEqual({k: udp.get(k) for k in ("ok", "group", "alert", "hrr")}, {k: tcp.get(k) for k in ("ok", "group", "alert", "hrr")}, (name, groups))

    def test_the_hybrid_and_the_classical_one(self):
        self.assertEqual(self.ask("probe.test", t.CLOUDFLARED, t.CLOUDFLARED[:1])["group"], "X25519MLKEM768")
        self.assertEqual(self.ask("old.test", t.BROWSER)["group"], "X25519")
        r = self.ask("other.test", ("X25519MLKEM768", "secp384r1"))
        self.assertEqual((r["group"], r["hrr"]), ("secp384r1", True))      # it has no share for it, and names it all the same


if __name__ == "__main__":
    unittest.main()
