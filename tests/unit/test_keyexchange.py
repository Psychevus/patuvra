"""keyexchange and sshprobe: what the ends this server talks to agree on with it, and what `pctl crypto` says of it.

Up to 0.27.0 `pctl crypto` called the tunnel "not verified", said of a repository elsewhere that it "depends on the provider", and
named neither direct HTTPS nor the SSH connections to a standby, a build machine or another server at all."""
import contextlib
import json
import socket
import struct
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import backupstate  # noqa: E402
import cryptoposture as cp  # noqa: E402
import doors  # noqa: E402
import farends  # noqa: E402
import ingress  # noqa: E402
import keyexchange as kx  # noqa: E402
import pctl  # noqa: E402
import sshprobe  # noqa: E402
import tlsprobe  # noqa: E402

OURS = "mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256,ecdh-sha2-nistp256"


def served(case, answer) -> int:
    """A listener that gives each caller `answer` and keeps what the caller sent."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(8)
    case.addCleanup(s.close)
    case.heard = []

    def run():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            with c:
                c.settimeout(5)
                try:
                    c.sendall(answer)
                    got = b""
                    while part := c.recv(4096):
                        got += part
                except OSError:
                    pass
                case.heard.append(got)
    threading.Thread(target=run, daemon=True).start()
    return s.getsockname()[1]


def kexinit(kex: str, before: bytes = b"", kind: int = 20) -> bytes:
    lists = b"".join(struct.pack("!I", len(x)) + x for x in (kex.encode(), b"ssh-ed25519", b"aes256-ctr"))
    body = bytes([kind]) + bytes(16) + lists + b"\0" * 5
    pad = 8
    return before + b"SSH-2.0-OpenSSH_9.6p1 Ubuntu\r\n" + struct.pack("!IB", 1 + len(body) + pad, pad) + body + bytes(pad)


class Ssh(unittest.TestCase):
    def test_the_list_a_server_sends_first(self):
        port = served(self, kexinit("curve25519-sha256,sntrup761x25519-sha512", b"Welcome.\r\nBe kind.\r\n"))
        r = sshprobe.offers("127.0.0.1", port)
        self.assertEqual((r["ok"], r["version"], r["kex"]), (True, "2.0-OpenSSH_9.6p1 Ubuntu", ["curve25519-sha256", "sntrup761x25519-sha512"]))
        for _ in range(50):
            if self.heard:
                break
            time.sleep(0.02)
        self.assertEqual(self.heard, [b"SSH-2.0-key_exchange_question\r\n"])       # nothing else is said: no name, no key

    def test_the_client_s_order_decides(self):
        self.assertEqual(sshprobe.agreed(OURS.split(","), ["curve25519-sha256", "sntrup761x25519-sha512"]), "sntrup761x25519-sha512")
        self.assertEqual(sshprobe.agreed(["a"], ["b"]), "")
        self.assertEqual([sshprobe.hybrid(k) for k in OURS.split(",")], [True, True, False, False])

    def test_what_is_no_ssh_server(self):
        for said in (b"HTTP/1.1 400 Bad Request\r\n" * 400, b"SSH-2.0-x\r\n" + b"\xff" * 64, b"SSH-2.0-x\r\n", b"SSH-2.0-x\r\n" + struct.pack("!IB", 40, 4) + b"\x14" + b"\xff" * 60,
                     kexinit(OURS, kind=1)):
            r = sshprobe.offers("127.0.0.1", served(self, said), timeout=1)
            self.assertEqual((r["ok"], bool(r["error"])), (False, True), said[:30])

    def test_one_that_says_a_byte_now_and_then(self):
        """Each byte began the time anew: a Git host that drips held up the pass that asks it, up to eleven hours (R15-106)."""
        for ask in (lambda port: sshprobe.offers("127.0.0.1", port, timeout=0.4), lambda port: tlsprobe.probe("127.0.0.1", port, timeout=0.4)):
            s = socket.socket()
            self.addCleanup(s.close)
            s.bind(("127.0.0.1", 0))
            s.listen(1)

            def drip(s=s):
                c, _ = s.accept()
                with c, contextlib.suppress(OSError):
                    c.sendall(b"\x16\x03\x03\x40\x00")
                    for _ in range(40):
                        c.sendall(b"x")
                        time.sleep(0.1)
            threading.Thread(target=drip, daemon=True).start()
            t0 = time.monotonic()
            self.assertFalse(ask(s.getsockname()[1])["ok"])
            self.assertLess(time.monotonic() - t0, 3.5, "it drips for four seconds")

    def test_one_that_says_nothing(self):
        s = socket.socket()
        self.addCleanup(s.close)
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        t0 = time.monotonic()
        self.assertFalse(sshprobe.offers("127.0.0.1", s.getsockname()[1], timeout=0.3)["ok"])
        self.assertLess(time.monotonic() - t0, 5)


def ran(text: str):
    return lambda argv, **kw: types.SimpleNamespace(stdout=text, returncode=0)


class Questions(unittest.TestCase):
    def test_the_connector_is_asked_after_in_its_own_protocol(self):
        asked = []
        def quic(host, port, groups, server_name, alpn, shares, timeout):
            asked.append(("quic", host, port, groups, shares, server_name, alpn))
            return {"ok": True, "group": "X25519MLKEM768"}
        def tcp(host, port, groups, shares, server_name, timeout, alpn):
            asked.append(("tcp", host, port, groups, shares, server_name, alpn))
            return {"ok": False, "alert": "handshake_failure"}
        with mock.patch.object(kx.quicprobe, "ask", lambda h, p, g, **k: quic(h, p, g, **k)), mock.patch.object(kx.tlsprobe, "probe", lambda h, p, g, **k: tcp(h, p, g, **k)):
            rows = kx.tunnel([{"protocol": "quic", "address": "192.0.2.5"}, {"protocol": "http2", "address": "2001:db8::5"}])
        self.assertEqual(rows, [{"protocol": "quic", "address": "192.0.2.5", "group": "X25519MLKEM768"},
                                {"protocol": "http2", "address": "2001:db8::5", "error": "handshake_failure"}])
        offer = ("X25519MLKEM768", "secp256r1")
        self.assertEqual(asked, [("quic", "192.0.2.5", 7844, offer, ("X25519MLKEM768",), "quic.cftunnel.com", ("argotunnel",)),
                                 ("tcp", "2001:db8::5", 7844, offer, ("X25519MLKEM768",), "h2.cftunnel.com", ())])

    def test_ssh_as_it_will_be_started(self):
        seen = []
        p = types.SimpleNamespace(run=lambda argv, **kw: seen.append(argv) or types.SimpleNamespace(stdout=f"user root\nkexalgorithms {OURS}\n"))
        port = served(self, kexinit("curve25519-sha256,sntrup761x25519-sha512"))
        r = kx.over_ssh(p, "the standby", ["ssh", "-F", "/dev/null", "root@127.0.0.1"], "127.0.0.1", port)
        self.assertEqual(seen, [["ssh", "-G", "-F", "/dev/null", "root@127.0.0.1"]])
        self.assertEqual(r, {"what": "the standby", "host": "127.0.0.1", "kex": "sntrup761x25519-sha512", "server": "2.0-OpenSSH_9.6p1 Ubuntu"})
        r = kx.over_ssh(p, "x", ["ssh", "h"], "127.0.0.1", served(self, kexinit("diffie-hellman-group14-sha1")))
        self.assertIn("in common", r["error"])
        r = kx.over_ssh(types.SimpleNamespace(run=ran("")), "x", ["ssh", "h"], "127.0.0.1", port)
        self.assertIn("ssh -G", r["error"])

    def test_the_way_to_a_repository(self):
        asked = []
        def https(host, port, offer, name=None):
            asked.append((host, port, offer))
            return {"host": host, "group": "X25519"}
        with mock.patch.object(kx, "https", https):
            for repo, want in (("s3:https://s3.example.com/b/p", ("s3.example.com", 443)), ("rest:https://u:p@backup.example.com:8000/r", ("backup.example.com", 8000)),
                               ("b2:bucket:path", ("api.backblazeb2.com", 443)), ("gs:bucket:/x", ("storage.googleapis.com", 443)),
                               ("s3:https://[2001:db8::9]:9000/b", ("2001:db8::9", 9000))):
                asked.clear()
                self.assertEqual(kx.backup(None, backupstate.backup_target(repo), "/k")["group"], "X25519")
                self.assertEqual(asked, [(*want, kx.GO)], repo)
            asked.clear()
            for repo, word in (("s3:http://203.0.113.9:9000/b", "http://"), ("azure:account:/", "not asked"), ("rclone:remote:b", "not asked")):
                self.assertIn(word, kx.backup(None, backupstate.backup_target(repo), "/k")["error"])
            self.assertEqual(asked, [])
        with mock.patch.object(kx, "over_ssh", lambda p, what, argv, host, port: {"argv": argv, "to": (host, port)}):
            for repo, port in (("sftp:u@files.example.com:/srv/r", 22), ("sftp://u@files.example.com:2222//srv/r", 2222)):
                r = kx.backup(None, backupstate.backup_target(repo), "/nokeys")
                self.assertEqual(r, {"argv": ["ssh", "files.example.com"], "to": ("files.example.com", port)})

    def test_this_python_s_own_offer(self):
        offer = kx.own_offer()
        self.assertTrue({"X25519", "secp256r1"} & set(offer), offer)
        import ssl
        self.assertEqual("X25519MLKEM768" in offer, ssl.OPENSSL_VERSION_INFO >= (3, 5, 0, 0, 0))

    def test_a_share_only_for_what_we_can_make_one_for(self):
        seen = {}
        with mock.patch.object(kx.tlsprobe, "probe", lambda *a: seen.update(a=a) or {"ok": True, "group": "secp256r1"}):
            self.assertEqual(kx.https("192.0.2.9", 443, ("X25519MLKEM768", "0x7777", "secp256r1", "X25519"), "a.example"), {"host": "a.example", "group": "secp256r1"})
        self.assertEqual(seen["a"], ("192.0.2.9", 443, ("X25519MLKEM768", "secp256r1", "X25519"), ("X25519MLKEM768", "X25519"), "a.example", 5.0))


class Connector(unittest.TestCase):
    """cloudflared's own answer, in the form its source gives it (diagnostic/handlers.go, tunnelstate/conntracker.go of 2026.11.2): Go
    leaves out a field that is 0 or false."""

    def said(self, body) -> list:
        port = served(self, b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n" + body)
        # the stand-in answers before it is asked and closes when the caller does: HTTP/1.0 without a length ends with the connection
        with mock.patch.object(doors, "STATE_OF_IT", f"http://127.0.0.1:{port}/diag/tunnel"), \
                mock.patch("urllib.request.OpenerDirector.open", lambda s, url, timeout: __import__("io").BytesIO(body)):
            return doors.tunnel_connections()

    def test_each_address_once(self):
        body = json.dumps({"tunnelID": "x", "connections": [
            {"isConnected": True, "protocol": 1, "edgeAddress": "192.0.2.27"}, {"isConnected": True, "protocol": 1, "edgeAddress": "192.0.2.27", "index": 1},
            {"isConnected": True, "edgeAddress": "2001:db8::7", "index": 2}, {"protocol": 1, "edgeAddress": "192.0.2.99", "index": 3}], "icmp_sources": ["192.0.2.2"]}).encode()
        self.assertEqual(self.said(body), [{"protocol": "quic", "address": "192.0.2.27"}, {"protocol": "http2", "address": "2001:db8::7"}])

    def test_no_connection_and_no_sense(self):
        for body in (b'{"tunnelID":"x","icmp_sources":["192.0.2.2","::"]}\n', b"{}", b"[]", b"no", b'{"connections": 3}', b'{"connections": [3]}',
                     b'{"connections": [{"isConnected": true, "edgeAddress": "evil; name"}]}'):
            self.assertEqual(self.said(body), [], body)


class Everything(unittest.TestCase):
    """measure() asks what this server has, and one end that cannot be asked hides no other."""

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        etc = Path(t.name) / "etc"
        (etc / "keys").mkdir(parents=True)
        self.ctx = types.SimpleNamespace(state=Path(t.name) / "state", p={"age_identity": str(etc / "keys" / "host.agekey"), "direct_https": True})
        (self.ctx.state / "integrations").mkdir(parents=True)
        self.etc = etc
        for where, name, fake in ((doors, "tunnel_connections", lambda: [{"protocol": "quic", "address": "192.0.2.5"}]), (kx, "tunnel", lambda c: [{**c[0], "group": "X25519MLKEM768"}]),
                                  (kx, "https", lambda host, port, offer=(), name=None: {"host": name or host, "group": "X25519"}), (ingress, "routed_hosts", lambda p, c: ["new.example", "old.example"]),
                                  (kx, "own_offer", lambda: list(self.offer)), (kx, "over_ssh", self.ssh), (ingress, "STORE", str(etc / "store"))):
            m = mock.patch.object(where, name, fake)
            m.start()
            self.addCleanup(m.stop)
        (etc / "store" / "certificates" / "acme-v02" / "old.example").mkdir(parents=True)
        self.offer, self.broken = ["X25519", "secp256r1"], ""

    def ssh(self, p, what, argv, host, port):
        if what == self.broken:
            raise FileNotFoundError("ssh")
        return {"what": what, "host": host, "kex": "sntrup761x25519-sha512"}

    def test_a_server_with_everything(self):
        (self.etc / "standby.json").write_text(json.dumps({"host": "192.0.2.10", "port": 22}))
        (self.etc / "build-away.json").write_text(json.dumps({"host": "192.0.2.11", "port": 2222, "fingerprint": "SHA256:x"}))
        (self.etc / "servers.json").write_text(json.dumps({"servers": {"berlin": {"host": "192.0.2.12", "port": 22, "fingerprint": "SHA256:x"}}}))
        self.broken = "the build machine"
        r = farends.measure(pctl, self.ctx, backupstate.backup_target("s3:https://s3.example.com/b"))
        self.assertEqual(r["tunnel"], [{"protocol": "quic", "address": "192.0.2.5", "group": "X25519MLKEM768"}])
        self.assertEqual(r["https"]["host"], "old.example")               # the only one with a certificate: a question for the other would order one
        self.assertEqual(r["backup"], {"host": "s3.example.com", "group": "X25519"})
        self.assertEqual(r["outbound"], {"offer": self.offer, "answers": []})
        self.assertEqual([(x["what"], x.get("kex"), x.get("error")) for x in r["ssh"]],
                         [("the standby", "sntrup761x25519-sha512", None), ("the build machine", None, "FileNotFoundError: ssh"), ("server berlin", "sntrup761x25519-sha512", None)])

    def test_providers_are_asked_only_where_the_answer_matters(self):
        (self.ctx.state / "integrations" / "telegram.json").write_text("{}")
        self.assertEqual(farends.measure(pctl, self.ctx, None)["outbound"]["answers"], [])
        self.offer = ["X25519MLKEM768", "X25519"]
        self.assertEqual(farends.measure(pctl, self.ctx, None)["outbound"]["answers"], [{"host": "api.telegram.org", "group": "X25519"}])

    def test_settings_that_cannot_be_read_are_not_none(self):
        (self.etc / "servers.json").write_text("{")
        r = farends.measure(pctl, self.ctx, None)
        self.assertEqual([x["what"] for x in r["ssh"]], ["the settings"])
        self.assertIn("servers.json", r["ssh"][0]["error"])

    def test_the_record_is_made_once_a_day_and_grows_old(self):
        made = []
        with mock.patch.object(farends, "measure", lambda p, c, target: made.append(target) or {"t": time.time(), "ssh": []}), \
                mock.patch.object(pctl, "backup_facts", lambda c: {"target": {"where": "x"}}):
            self.assertEqual([farends.record(pctl, self.ctx), farends.record(pctl, self.ctx)], [True, False])
            self.assertEqual(made, [{"where": "x"}])
            f = self.ctx.state / kx.RECORD
            self.assertEqual(kx.recorded(self.ctx.state)["ssh"], [])
            f.write_text(json.dumps({"t": time.time() - 90000}))
            self.assertTrue(farends.record(pctl, self.ctx))
            for bad in ("{", "[]", '{"t": "x"}', json.dumps({"t": time.time() - 4 * 86400}), json.dumps({"t": time.time() + 4 * 86400})):
                f.write_text(bad)
                self.assertIsNone(kx.recorded(self.ctx.state), bad)


class Said(unittest.TestCase):
    """The items of `pctl crypto`."""
    R2 = {"provider": "Cloudflare R2", "where": "off-server", "transport": "tls"}

    def tunnel(self, asked, runs=True):
        with mock.patch.object(cp, "_process_named", lambda name: runs):
            return cp.tunnel_item(asked)

    def test_the_tunnel(self):
        row = {"protocol": "quic", "address": "192.0.2.5", "group": "X25519MLKEM768"}
        i = self.tunnel({"tunnel": [row, {**row, "address": "192.0.2.6"}]})
        self.assertEqual((i["class"], "QUIC, key exchange X25519MLKEM768" in i["mechanism"], "2 addresses" in i["evidence"]), ("pq-hybrid", True, True))
        self.assertIn("Cloudflare ends the visitor's own connection", i["note"])
        i = self.tunnel({"tunnel": [row, {**row, "protocol": "http2", "address": "192.0.2.6", "group": "secp256r1"}]})
        self.assertEqual((i["class"], "HTTP/2 and QUIC" in i["mechanism"]), ("harvest-risk", True))
        i = self.tunnel({"tunnel": [row, {"protocol": "quic", "address": "192.0.2.7", "error": "no answer over UDP"}]})
        self.assertEqual((i["class"], "192.0.2.7 did not say" in i["evidence"]), ("harvest-risk", True))       # one that did not say is not counted as good
        for asked, word in (({"tunnel": [{"protocol": "quic", "address": "192.0.2.7", "error": "no answer over UDP"}]}, "no answer over UDP"), ({}, "names no connection"), (None, "has not asked")):
            i = self.tunnel(asked)
            self.assertEqual((i["class"], i["note"], word in i["evidence"]), ("harvest-risk", "not measured", True), asked)
        self.assertEqual(self.tunnel(None, runs=False)["class"], "inactive")

    def test_direct_https(self):
        self.assertEqual(cp.https_item(None, False)["class"], "inactive")
        self.assertEqual(cp.https_item(None, True)["class"], "harvest-risk")
        self.assertEqual(cp.https_item({"https": {"host": "a.example", "group": "X25519MLKEM768"}}, True)["class"], "pq-hybrid")
        self.assertEqual(cp.https_item({"https": {"host": "a.example", "group": "X25519"}}, True)["class"], "harvest-risk")

    def test_the_backups_way(self):
        for target, asked, want in ((None, None, "inactive"), ({"where": "this host", "provider": "local directory"}, None, "inactive"), (self.R2, None, "harvest-risk"),
                                    (self.R2, {"backup": {"host": "h", "group": "X25519MLKEM768"}}, "pq-hybrid"), (self.R2, {"backup": {"host": "h", "group": "X25519"}}, "harvest-risk"),
                                    ({**self.R2, "transport": "ssh"}, {"backup": {"host": "h", "kex": "sntrup761x25519-sha512"}}, "pq-hybrid"),
                                    ({**self.R2, "transport": "plain"}, {"backup": {"host": "h", "error": "x"}}, "open")):
            self.assertEqual(cp.backup_way_item(target, asked)["class"], want, (target, asked))

    def test_calls_to_providers(self):
        old = {"outbound": {"offer": ["X25519", "secp256r1", "X448", "secp521r1"], "answers": []}}
        i = cp.outbound_item(old)
        self.assertEqual((i["class"], "offers X25519, secp256r1, X448: no post-quantum hybrid" in i["mechanism"]), ("harvest-risk", True))
        new = {"offer": ["X25519MLKEM768", "X25519"]}
        self.assertEqual(cp.outbound_item({"outbound": {**new, "answers": []}})["class"], "inactive")
        self.assertEqual(cp.outbound_item({"outbound": {**new, "answers": [{"host": "h", "group": "X25519MLKEM768"}]}})["class"], "pq-hybrid")
        self.assertEqual(cp.outbound_item({"outbound": {**new, "answers": [{"host": "h", "group": "X25519MLKEM768"}, {"host": "k", "error": "timeout"}]}})["class"], "harvest-risk")
        self.assertEqual(cp.outbound_item(None)["class"], "harvest-risk")

    def test_other_servers(self):
        self.assertEqual(cp.ssh_out_item({"ssh": []})["class"], "inactive")
        self.assertEqual(cp.ssh_out_item(None)["class"], "harvest-risk")
        good = {"what": "the standby", "kex": "sntrup761x25519-sha512@openssh.com"}
        self.assertEqual(cp.ssh_out_item({"ssh": [good]})["class"], "pq-hybrid")
        self.assertEqual(cp.ssh_out_item({"ssh": [good, {"what": "server b", "kex": "curve25519-sha256"}]})["class"], "harvest-risk")
        i = cp.ssh_out_item({"ssh": [good, {"what": "server b", "error": "TimeoutError"}]})
        self.assertEqual((i["class"], "server b: TimeoutError" in i["mechanism"]), ("harvest-risk", True))

    def test_the_verdict_names_what_is_open(self):
        ctx = types.SimpleNamespace(p={"allowed_signers": "/nonexistent"})
        vault = types.SimpleNamespace(load_conf=lambda: {})
        vr = types.SimpleNamespace(age_version=lambda: (1, 4, 0))
        wg = types.SimpleNamespace(IFACE="paas-none", load=lambda: {}, on=lambda: False)
        with mock.patch.object(cp, "_run", lambda *a, **k: ""):
            r = cp.posture(ctx, vault, vr, wg, {**self.R2, "transport": "plain"}, {"ssh": [], "outbound": {}})
        self.assertIn("1 is not encrypted on the way. This host is not quantum-resistant as a whole.", r["verdict"])
        self.assertEqual(r["items"][0]["class"], "open")
        self.assertFalse([i for i in r["items"] if i["id"] == "error"])
        self.assertEqual({"tunnel", "https", "restic-way", "outbound", "ssh-out"} - {i["id"] for i in r["items"]}, set())


class Offers(unittest.TestCase):
    def test_what_a_client_hello_offers(self):
        h = tlsprobe.hello("a.example", [0x11EC, 0x1234, 0x17], [0x11EC], ("argotunnel",), sid=b"")
        self.assertEqual(tlsprobe.offer_of(h), {"groups": ["X25519MLKEM768", "0x1234", "secp256r1"], "shares": ["X25519MLKEM768"], "server_name": "a.example", "alpn": ["argotunnel"]})
        for cut in (0, 3, 38, 60, len(h) - 1300):
            try:
                tlsprobe.offer_of(h[:cut])
            except ValueError:
                continue
        with self.assertRaises(ValueError):
            tlsprobe.offer_of(b"\x02" + h[1:])


if __name__ == "__main__":
    unittest.main()
