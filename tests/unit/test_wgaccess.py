"""Private access over WireGuard (docs/access.md): device registry, rendered configs, and the broker's
device identity on the WireGuard listener."""
import base64
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import wgaccess as wa  # noqa: E402

spec = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pctl)
import console  # noqa: E402


def key(i: int) -> str:
    return base64.b64encode(bytes([i]) * 32).decode()


def enabled() -> dict:
    return wa.configure({}, host="bridge.example.org", endpoint_v4="192.0.2.10", endpoint_v6="2001:db8::10")


def brief(r):
    """A /api/session reply without the parts that change on every run (its id and end time)."""
    return r[0], {k: v for k, v in r[1].items() if k not in ("id", "expires")}


class Registry(unittest.TestCase):
    def test_configure_validates_and_keeps_values(self):
        st = enabled()
        self.assertEqual((st["net"], st["host_ip"], st["port"], st["bridge_host"]),
                         ("10.147.83.0/24", "10.147.83.1", 51820, "bridge.example.org"))
        for bad in ({"host": "nodot"}, {"host": "bridge.example.org", "net": "100.64.0.0/24"},
                    {"host": "bridge.example.org", "net": "10.0.0.0/30"}, {"host": "bridge.example.org", "port": 80},
                    {"host": "bridge.example.org", "endpoint_v4": "127.0.0.1"}):
            with self.assertRaises(wa.AccessError, msg=bad):
                wa.configure({}, **bad)
        wa.add_device(st, "laptop", key(1), "admin", "t")
        with self.assertRaises(wa.AccessError):          # addresses would no longer match the devices
            wa.configure(st, host="bridge.example.org", net="10.9.9.0/24")
        self.assertEqual(wa.configure(st, host="")["bridge_host"], "bridge.example.org")

    def test_devices_get_own_addresses_and_unique_keys(self):
        st = enabled()
        a = wa.add_device(st, "laptop", key(1), "admin", "t")
        b = wa.add_device(st, "phone", key(2), "deploy", "t")
        self.assertEqual((a["ip"], b["ip"]), ("10.147.83.2", "10.147.83.3"))
        for name, k, role in (("laptop", key(3), "read"), ("tablet", key(1), "read"), ("tablet", "short", "read"),
                              ("Bad Name", key(4), "read"), ("tablet", key(4), "root")):
            with self.assertRaises(wa.AccessError, msg=(name, role)):
                wa.add_device(st, name, k, role, "t")
        wa.remove_device(st, "laptop")
        self.assertEqual(wa.add_device(st, "tablet", key(5), "read", "t")["ip"], "10.147.83.2")   # freed address reused
        with self.assertRaises(wa.AccessError):
            wa.add_device({}, "x", key(6), "read", "t")                                     # not enabled

    def test_peer_address_maps_to_device(self):
        st = enabled()
        wa.add_device(st, "phone", key(2), "deploy", "t")
        self.assertEqual(wa.device_for(st, "10.147.83.2")["name"], "phone")
        self.assertIsNone(wa.device_for(st, "10.147.83.9"))
        self.assertIsNone(wa.device_for(st, None))
        self.assertIsNone(wa.device_for({}, "10.147.83.2"))

    def test_server_conf_allows_each_device_only_its_address_and_forwards_nothing(self):
        st = enabled()
        wa.add_device(st, "phone", key(2), "deploy", "t")
        conf = wa.server_conf(st, "SERVERPRIVATE")
        self.assertIn("AllowedIPs = 10.147.83.2/32", conf)
        self.assertIn("ListenPort = 51820", conf)
        self.assertIn("PostUp = nft -f", conf)
        nft = wa.forward_nft()
        self.assertIn('iifname "paas-wg" counter drop', nft)
        self.assertIn("priority -10", nft)               # ahead of iptables-nft (Docker) at priority 0

    def test_client_conf_is_split_tunnel_and_never_carries_a_key_it_did_not_get(self):
        st = enabled()
        wa.add_device(st, "phone", key(2), "deploy", "t")
        tpl = wa.client_conf(st, key(9), "phone")
        self.assertIn("AllowedIPs = 10.147.83.1/32", tpl)     # only the host: other traffic and VPNs untouched
        self.assertNotIn("PrivateKey = ", tpl.replace("# PrivateKey = ", ""))
        self.assertNotIn("[Interface]", tpl)                  # pasted under the app's own [Interface]: no second header
        self.assertLess(tpl.index("Address = "), tpl.index("[Peer]"))
        self.assertIn("Endpoint = 192.0.2.10:51820", tpl)
        self.assertIn("[2001:db8::10]:51820", tpl)
        self.assertNotIn("DNS", tpl)                          # name resolution stays the device's own
        full = wa.client_conf(st, key(9), "phone", private_key="DEVICEPRIVATE")
        self.assertIn("PrivateKey = DEVICEPRIVATE", full)
        v6 = wa.configure({}, host="bridge.example.org", endpoint_v6="2001:db8::10")
        wa.add_device(v6, "x", key(3), "read", "t")
        self.assertIn("Endpoint = [2001:db8::10]:51820", wa.client_conf(v6, key(9), "x"))

    def test_preshared_key_goes_to_the_server_peer_and_a_root_only_file_never_the_template(self):
        st = enabled()
        wa.add_device(st, "laptop", key(1), "admin", "t")
        wa.add_device(st, "phone", key(2), "read", "t")
        with tempfile.TemporaryDirectory() as d:
            old = wa.PSK_DIR, wa.CLIENT_DIR, wa._run
            wa.PSK_DIR, wa.CLIENT_DIR = Path(d) / "psk", Path(d) / "out"
            wa._run = lambda cmd, inp=None, check=True: type("R", (), {"stdout": key(9) + "\n"})()
            try:
                path = wa.set_psk(st, "laptop", now=0)
                psks = wa.device_psks(st)
                self.assertEqual(psks, {"laptop": key(9)})
                self.assertEqual((path.stat().st_mode & 0o777, (wa.PSK_DIR / "laptop").stat().st_mode & 0o777), (0o600, 0o600))
                self.assertIn(f"PresharedKey = {key(9)}", path.read_text())
                with self.assertRaises(wa.AccessError):
                    wa.set_psk(st, "nobody")
            finally:
                wa.PSK_DIR, wa.CLIENT_DIR, wa._run = old
        conf = wa.server_conf(st, key(3), psks)
        laptop, phone = conf.split("# laptop")[1].split("# phone")[0], conf.split("# phone")[1]
        self.assertIn(f"PresharedKey = {key(9)}", laptop)
        self.assertNotIn("PresharedKey", phone)
        tmpl = wa.client_conf(st, key(4), "laptop")
        self.assertNotIn(key(9), tmpl)                            # the template is shown on screen: never the key
        self.assertIn("# PresharedKey = (the line pctl access psk wrote", tmpl)
        self.assertNotIn("PresharedKey", wa.client_conf(st, key(4), "phone"))

    def test_units_bind_the_listener_to_the_interface(self):
        st = enabled()
        u = wa.socket_unit(st)
        self.assertIn("ListenStream=10.147.83.1:443", u)
        self.assertIn("BindToDevice=paas-wg", u)
        self.assertIn("FileDescriptorName=wg", u)
        self.assertIn("BindsTo=paas-wg.service", u)
        self.assertIn("syncconf", wa.wg_unit())          # device changes without dropping connected devices
        self.assertIn("LoadCredential=tls.key:", wa.tls_dropin())

    def test_parse_dump_names_devices_without_keys(self):
        st = enabled()
        wa.add_device(st, "phone", key(2), "deploy", "t")
        dump = "PRIV\tPUB\t51820\toff\n" + "\t".join([key(2), "(none)", "203.0.113.5:4000", "10.147.83.2/32",
                                                        "1700000000", "10", "20", "25"]) + "\n" + \
               "\t".join([key(7), "(none)", "(none)", "10.147.83.9/32", "0", "0", "0", "off"])
        out = wa.parse_dump(dump, st)
        self.assertEqual(out, [{"device": "phone", "endpoint_seen": True, "last_handshake": 1700000000, "rx": 10, "tx": 20}])
        self.assertNotIn(key(2), json.dumps(out))


class BrokerOverWireGuard(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = self.tmp.name
        conf = Path(t) / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{t}/state"\nrun_dir = "{t}/run"\nmemory_budget = "1g"\ndomain = "poc.test"\n')
        os.environ["PAAS_CONFIG"] = str(conf)
        os.environ["PAAS_DOCKER_DAEMON_JSON"] = str(Path(t) / "nodaemon.json")
        (Path(t) / "state").mkdir()
        self.real_ctx = pctl.Ctx
        pctl.Ctx = lambda path=None: self.real_ctx(conf)
        self.st = enabled()
        wa.add_device(self.st, "laptop", key(1), "admin", "t")
        wa.add_device(self.st, "phone", key(2), "deploy", "t")
        self.b = console.Broker(pctl, None, set(), wg_state=lambda: self.st)

    def tearDown(self):
        pctl.Ctx = self.real_ctx
        os.environ.pop("PAAS_CONFIG", None)
        self.tmp.cleanup()

    def req(self, path, peer, host="bridge.example.org", method="GET", tok=None, via="wg"):
        h = {"Host": host, "Content-Type": "application/json", **({"Authorization": f"Bearer {tok}"} if tok else {})}
        code, out = self.b.handle({"method": method, "path": path, "query": {}, "headers": h, "body": "{}" if method == "POST" else "",
                                   "via": via, "peer": peer})
        return code, json.loads(out)

    def session(self, peer):
        code, out = self.req("/api/session/access", peer, method="POST")
        self.assertEqual(code, 200, out)
        return out

    def test_registered_device_gets_a_session_with_its_role(self):
        s = self.session("10.147.83.3")
        self.assertEqual(s["role"], "deploy")
        self.assertEqual(brief(self.req("/api/session", "10.147.83.3", tok=s["token"])), (200, {"role": "deploy", "via": "wireguard"}))
        self.assertEqual(console.list_tokens(self.b.run_dir)[0]["device"], "phone")
        self.assertEqual(self.session("10.147.83.2")["role"], "admin")

    def test_unknown_peer_wrong_host_and_plain_cli_tokens_are_refused(self):
        self.assertEqual(self.req("/api/session/access", "10.147.83.77", method="POST")[0], 403)
        self.assertEqual(self.req("/api/session/access", "10.147.83.3", host="127.0.0.1:7070", method="POST")[0], 421)
        self.assertEqual(self.req("/api/session/access", "10.147.83.3", host="evil.example", method="POST")[0], 421)
        cli = console.mint_token(self.b.run_dir, "admin", 600)          # an SSH session's token is loopback-only
        self.assertEqual(self.req("/api/session", "10.147.83.3", tok=cli)[0], 401)
        self.assertEqual(brief(self.req("/api/session", "127.0.0.1", host="127.0.0.1:7070", tok=cli, via="loopback")),
                         (200, {"role": "admin", "via": "ssh"}))

    def test_a_token_is_bound_to_its_device_and_its_current_role(self):
        phone = self.session("10.147.83.3")["token"]
        self.assertEqual(self.req("/api/session", "10.147.83.2", tok=phone)[0], 401)     # laptop cannot use phone's token
        laptop = self.session("10.147.83.2")["token"]
        self.st["devices"]["laptop"]["role"] = "read"                                     # downgrade: next request
        self.assertEqual(brief(self.req("/api/session", "10.147.83.2", tok=laptop)), (200, {"role": "read", "via": "wireguard"}))
        wa.remove_device(self.st, "laptop")                                               # removal: refused at once
        self.assertEqual(self.req("/api/session", "10.147.83.2", tok=laptop)[0], 403)

    def test_wireguard_hosts_are_allowed_for_static_files(self):
        self.assertIn("bridge.example.org", self.b.front_config()["allowed_hosts"])

    def test_tls_context_needs_both_credentials(self):
        self.assertIsNone(console.tls_context(None))
        self.assertIsNone(console.tls_context(self.tmp.name))


if __name__ == "__main__":
    unittest.main()


class AuditSockets(unittest.TestCase):
    """The security audit must not report the platform's own private-access sockets as exposed, and must
    still report everything else (a regression seen on production after the WireGuard rollout)."""
    KW = dict(allowed={22}, managed={("udp", 51820)}, private={("tcp", "10.147.83.1%paas-wg", 443)},
              ufw_deny=True, ufw_open={22, 51820}, fw_known=True)

    def f(self, proto, local, **kw):
        return pctl.socket_finding(proto, local, **{**self.KW, **kw})

    def test_interface_bound_bridge_listener_is_not_a_finding(self):
        self.assertIsNone(self.f("tcp", "10.147.83.1%paas-wg:443"))
        self.assertIsNone(self.f("udp", "0.0.0.0:51820"))
        self.assertIsNone(self.f("udp", "[::]:51820"))

    def test_same_port_elsewhere_is_still_reported(self):
        # the same address without the interface binding, the wildcard, or another interface: all findings
        for local in ("10.147.83.1:443", "0.0.0.0:443", "[::]:443", "10.147.83.1%eth0:443"):
            self.assertEqual(self.f("tcp", local)["kind"], "exposed_socket", local)
        self.assertIsNotNone(self.f("tcp", "0.0.0.0:51820"))          # 51820 is managed for UDP only

    def test_wording_and_severity(self):
        self.assertIn("bound on all interfaces, blocked by ufw", self.f("tcp", "0.0.0.0:9000")["detail"])
        self.assertEqual(self.f("tcp", "10.0.0.5:9000")["detail"], "tcp 10.0.0.5:9000 (blocked by ufw)")
        self.assertEqual(self.f("tcp", "0.0.0.0:9000")["severity"], "low")
        self.assertEqual(self.f("tcp", "0.0.0.0:9000", ufw_open={9000})["severity"], "high")
        self.assertEqual(self.f("tcp", "0.0.0.0:9000", fw_known=False, ufw_deny=False)["severity"], "medium")
        self.assertIsNone(self.f("tcp", "127.0.0.1:9000"))
        self.assertIsNone(self.f("tcp", "[::1]:9000"))
        self.assertIsNone(self.f("udp", "0.0.0.0:68"))
