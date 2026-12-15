"""tlsprobe: the ClientHello it sends, how it reads the answer, and what it measures against real TLS servers in
this process (Python's ssl on the local OpenSSL). The realistic run against the systems this platform runs on is
tests/realistic/pq_tls_e2e.py (release/evidence/review9/pq_tls_e2e.jsonl)."""
from __future__ import annotations

import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import tlsprobe  # noqa: E402


def extensions(hello: bytes) -> dict[int, bytes]:
    body = hello[9:]
    q = 2 + 32
    q += 1 + body[q]                                   # session id
    q += 2 + struct.unpack("!H", body[q:q + 2])[0]     # cipher suites
    q += 1 + body[q]                                   # compression
    end = q + 2 + struct.unpack("!H", body[q:q + 2])[0]
    q += 2
    out = {}
    while q < end:
        kind, n = struct.unpack("!HH", body[q:q + 4])
        out[kind] = body[q + 4:q + 4 + n]
        q += 4 + n
    return out


class Hello(unittest.TestCase):
    def test_the_hello_offers_tls13_and_a_well_formed_hybrid_share(self):
        h = tlsprobe.client_hello("bridge.example", [0x11EC, 0x001D])
        self.assertEqual((h[0], h[5]), (0x16, 0x01))                       # handshake record, ClientHello
        self.assertEqual(struct.unpack("!H", h[3:5])[0], len(h) - 5)
        ext = extensions(h)
        self.assertEqual(ext[0x002B], b"\x02\x03\x04")                     # TLS 1.3 only
        self.assertEqual(ext[0x000A], b"\x00\x04\x11\xec\x00\x1d")
        self.assertIn(b"bridge.example", ext[0x0000])
        ks = ext[0x0033]
        g, n = struct.unpack("!HH", ks[2:6])
        self.assertEqual((g, n), (0x11EC, 1216))                           # ML-KEM-768 ek (1184) || X25519 (32)
        share = ks[6:6 + n]
        self.assertEqual(share[:1152], bytes(1152))                        # t-hat = 0: a valid encoding (FIPS 203)
        g2, n2 = struct.unpack("!HH", ks[6 + n:10 + n])
        self.assertEqual((g2, n2), (0x001D, 32))

    def test_no_server_name_for_an_address(self):
        self.assertNotIn(0x0000, extensions(tlsprobe.client_hello("10.8.0.1", [0x001D])))


class Answers(unittest.TestCase):
    def server_hello(self, group: int, random: bytes | None = None, share: int = 1120) -> bytes:
        ks = struct.pack("!HH", group, share) + bytes(share)
        exts = struct.pack("!HH", 0x002B, 2) + b"\x03\x04" + struct.pack("!HH", 0x0033, len(ks)) + ks
        body = b"\x03\x03" + (random or bytes(32)) + b"\x00" + b"\x13\x01" + b"\x00" + struct.pack("!H", len(exts)) + exts
        return b"\x02" + struct.pack("!I", len(body))[1:] + body

    def test_a_server_hello_names_its_group(self):
        r = tlsprobe.parse_answer(0x16, self.server_hello(0x11EC))
        self.assertEqual((r["ok"], r["group"], r["version"], r["hrr"], r["share_bytes"]),
                         (True, "X25519MLKEM768", "1.3", False, 1120))

    def test_a_hello_retry_request_is_told_apart(self):
        r = tlsprobe.parse_answer(0x16, self.server_hello(0x11EC, tlsprobe.HRR_RANDOM, 0))
        self.assertTrue(r["hrr"])

    def test_an_alert_is_a_refusal(self):
        self.assertEqual(tlsprobe.parse_answer(0x15, b"\x02\x28"), {"ok": False, "alert": "handshake_failure"})

    def test_nothing_listening_is_an_error_not_an_exception(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        r = tlsprobe.probe("127.0.0.1", port, timeout=2)
        self.assertFalse(r["ok"])
        self.assertIn("error", r)


@unittest.skipUnless(shutil.which("openssl"), "needs the openssl command for a test certificate")
class Servers(unittest.TestCase):
    """Python's ssl as the server, the way Bridge's console builds its context."""
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                        "-days", "1", "-subj", "/CN=probe.test", "-keyout", str(cls.tmp / "tls.key"),
                        "-out", str(cls.tmp / "tls.crt")], check=True, capture_output=True)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, True)

    def serve(self, groups: str | None, n: int = 2) -> int:
        ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(str(self.tmp / "tls.crt"), str(self.tmp / "tls.key"))
        if groups:
            try:
                ctx.set_ecdh_curve(groups)
            except ssl.SSLError:
                # Older Pythons take only EC curve names here, and X25519 is not one: Debian 12's 3.11.2 says
                # "[EC: UNKNOWN_GROUP] unknown group" (release gate 0.22.0 r1; the same on 3.11.3). Before OpenSSL
                # 3.5 the defaults are classical with X25519 first, the very server asked for; else skip.
                if groups != "X25519" or ssl.OPENSSL_VERSION_INFO >= (3, 5, 0, 0, 0):
                    self.skipTest(f"this Python's ssl cannot limit a server to {groups}")
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(n)
        self.addCleanup(srv.close)

        def run():
            for _ in range(n):
                try:
                    c, _ = srv.accept()
                except OSError:
                    return
                try:
                    ctx.wrap_socket(c, server_side=True).close()
                except (OSError, ssl.SSLError):
                    c.close()
        threading.Thread(target=run, daemon=True).start()
        return srv.getsockname()[1]

    def test_a_classical_server_is_reported_as_classical(self):
        v = tlsprobe.browser_view("127.0.0.1", self.serve("X25519"))
        self.assertEqual(v["browser"].get("group"), "X25519")
        self.assertEqual(v["pq_only"].get("alert"), "handshake_failure")
        self.assertFalse(v["pq"] or v["pq_preferred"])

    @unittest.skipUnless(ssl.OPENSSL_VERSION_INFO >= (3, 5, 0, 0, 0), "OpenSSL before 3.5 has no ML-KEM")
    def test_openssl_35_defaults_agree_on_the_hybrid_with_a_browser(self):
        v = tlsprobe.browser_view("127.0.0.1", self.serve(None))
        self.assertEqual(v["browser"].get("group"), "X25519MLKEM768", v)
        self.assertEqual(v["browser"].get("share_bytes"), 1120)             # ML-KEM ciphertext 1088 || X25519 32
        self.assertTrue(v["pq"] and v["pq_preferred"])


if __name__ == "__main__":
    unittest.main()
