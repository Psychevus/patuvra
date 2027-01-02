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
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import wgaccess as wa  # noqa: E402

spec = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pctl)
import exposure  # noqa: E402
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


class Host:
    """systemd, ufw and wg as wgaccess calls them. `enable --now` answers 0 for a unit it could not start, as systemd does."""
    def __init__(self, root: Path):
        self.root, self.up, self.rules, self.calls, self.broken, self.failed = root, set(), [], [], "", set()
        self.address = None
        self.wants = root / "units" / "multi-user.target.wants"
        self.wants.mkdir(parents=True)
        (root / "net").mkdir()

    def run(self, cmd, inp=None, check=True):
        self.calls.append(cmd)
        rc, out = self.answer(cmd)
        if check and rc:
            raise wa.AccessError(f"{cmd[0]} {cmd[1]} failed: {out}")
        return SimpleNamespace(returncode=rc, stdout=out, stderr="")

    def answer(self, cmd):
        c, a = cmd[0], cmd[1:]
        if c == "wg":
            return 0, key(8 if a[0] == "genkey" else 9) + "\n"
        if c == "ufw":
            if a == ["status"]:
                return 0, "Status: active\n" + "\n".join(self.rules)
            if a[0] == "--force":
                self.rules = [r for r in self.rules if not r.startswith(" ".join(a[2:]))]
            else:
                self.rules.append(" ".join(a))
            return 0, ""
        if c == "journalctl":
            return 0, (f"Starting paas-wg.service - old...\nError: an older one\nStarting paas-wg.service - PaaS private access...\n"
                       f"[#] ip link add paas-wg type wireguard\n{self.broken}\npaas-wg.service: Main process exited, code=exited\n"
                       "Failed to start paas-wg.service - PaaS private access.\n")
        if c != "systemctl":
            return 0, ""
        verb, units = a[0], [u for u in a[1:] if not u.startswith("-")]
        if verb == "is-active":
            return (0, "active") if units[0] in self.up else (3, "failed" if units[0] in self.failed else "inactive")
        if verb in ("enable", "disable"):
            for u in units:
                (self.wants / u).unlink(missing_ok=True)
                if verb == "enable":
                    (self.wants / u).symlink_to("/dev/null")
        if verb in ("start", "restart") or "--now" in a:
            for u in units:
                if verb == "disable":
                    self.up.discard(u)
                    (self.root / "net" / "paas-wg").unlink(missing_ok=True)
                elif self.broken and u.startswith("paas-wg"):
                    self.failed.add(u)
                    if verb != "enable":
                        return 1, "Job for paas-wg.service failed"
                else:
                    self.up.add(u)
                    if u == "paas-wg.service":
                        (self.root / "net" / "paas-wg").touch()
                        self.address = next(x for x in wa.WG_CONF.read_text().splitlines() if x.startswith("Address"))
        if verb == "reset-failed":
            self.failed -= set(units)
        return 0, ""


class SwitchedOnAndOff(unittest.TestCase):
    """What `pctl access` says is what is so: on a server without WireGuard in its kernel it said "paas-wg up"."""
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        root = Path(d.name)
        self.host = Host(root)
        units, keys = root / "units", root / "keys"
        for name, value in {"_run": self.host.run, "UNIT_DIR": units, "WG_UNIT": units / "paas-wg.service",
                            "SOCKET_UNIT": units / "paas-console-wg.socket", "NET": root / "net", "WANTED": self.host.wants / "paas-wg.service",
                            "KEY_DIR": keys, "WG_CONF": keys / "paas-wg.conf", "PSK_DIR": keys / "psk", "CLIENT_DIR": root / "out",
                            "STATE": root / "wireguard.json"}.items():
            patch = mock.patch.object(wa, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        exists = Path.exists
        for p in (mock.patch.object(Path, "exists", lambda s: str(s) == "/usr/bin/wg-quick" or exists(s)),
                  mock.patch.object(wa, "load", lambda path=None: json.loads((root / "wireguard.json").read_text())
                                    if exists(root / "wireguard.json") else {}),
                  mock.patch.object(wa, "save", lambda st, path=None: (root / "wireguard.json").write_text(json.dumps(st))),
                  mock.patch.object(wa, "public_endpoints", lambda: dict(self.public)),
                  mock.patch.object(pctl, "run", lambda *a, **k: SimpleNamespace(stdout="", returncode=0))):
            p.start()
            self.addCleanup(p.stop)
        self.public, self.root, self.events = {"endpoint_v4": "192.0.2.10"}, root, []
        self.ctx = SimpleNamespace(p={"edge_domain": "example.org"}, run=root / "run",
                                   event=lambda name, **k: self.events.append((name, k)))
        (root / "run").mkdir()

    def access(self, action, name=None, **kw):
        args = {"host": None, "net": None, "port": None, "endpoint_v4": None, "endpoint_v6": None, "pubkey": None, "role": None}
        return pctl.access_action(self.ctx, SimpleNamespace(action=action, name=name, **{**args, **kw}), "t")

    def open(self):
        return self.host.up & {"paas-wg.service", "paas-console-wg.socket"}, self.host.rules

    def test_one_that_does_not_start_is_said_with_its_reason_and_leaves_nothing_open(self):
        self.host.broken = "Error: Unknown device type.\nUnable to access interface: Protocol not supported"
        with self.assertRaises(pctl.PctlError) as e:
            self.access("enable")
        self.assertIn("Unknown device type", str(e.exception))
        self.assertIn("modprobe wireguard", str(e.exception))
        self.assertNotIn("an older one", str(e.exception))
        self.assertEqual(self.open(), (set(), []))
        self.assertFalse(self.host.failed)                 # nor a unit that the doctor would report from now on
        self.assertFalse(wa.on() or wa.load())
        self.assertNotIn("access.enabled", [n for n, _ in self.events])

    def test_enable_then_disable_and_status_says_each(self):
        r = self.access("enable")
        self.assertEqual(r["devices_connect_to"], "192.0.2.10, UDP 51820")
        self.assertNotIn("tell_the_devices", r)
        self.assertEqual(len(self.open()[0]), 2)
        self.assertEqual(len(self.host.rules), 2)
        self.assertTrue(wa.status(wa.load())["enabled"])
        self.assertIn(("udp", 51820), exposure.managed_public(self.ctx))
        self.access("disable")
        self.assertEqual(self.open(), (set(), []))
        self.assertFalse(wa.status(wa.load())["enabled"])
        self.assertEqual(exposure.managed_public(self.ctx), set())       # another program there is reported from now on
        self.assertEqual(exposure.managed_private(self.ctx), set())

    def test_removing_a_device_does_not_switch_it_on_again(self):
        self.access("enable")
        self.access("add", "laptop", pubkey=key(1))
        self.access("disable")
        r = self.access("remove", "laptop")
        self.assertEqual(self.open(), (set(), []))
        self.assertIn("off", r["done"][-1])
        self.assertNotIn(key(1), wa.WG_CONF.read_text())                 # and it is gone when it is switched on again
        with self.assertRaises(pctl.PctlError) as e:
            self.access("add", "phone")
        self.assertIn("off", str(e.exception))

    def test_the_address_is_asked_for_before_a_key_is_made(self):
        self.public = {}
        r = self.access("enable")
        self.assertIsNone(r["devices_connect_to"])
        self.assertIn("--endpoint-v4", r["next"])
        with self.assertRaises(pctl.PctlError) as e:
            self.access("add", "laptop")
        self.assertIn("51820", str(e.exception))
        self.assertEqual(wa.load()["devices"], {})                       # the name is free, no key was lost
        self.access("enable", endpoint_v4="198.51.100.7")
        r = self.access("add", "laptop")
        self.assertIn("Endpoint = 198.51.100.7:51820", Path(r["config_file"]).read_text())

    def test_a_device_whose_server_part_fails_is_not_lost(self):
        self.access("enable")
        self.host.up.clear()
        self.host.broken = "RTNETLINK answers: Address already in use"
        with self.assertRaises(pctl.PctlError) as e:
            self.access("add", "laptop")
        self.assertIn("registered", str(e.exception))
        self.assertIn("already in use", str(e.exception))
        self.assertTrue((self.root / "out" / "laptop.conf").is_file())
        self.assertTrue(wa.on())                                         # it stays meant to be on: the doctor names the unit

    def test_an_interface_that_somebody_deleted_is_made_again(self):
        self.access("enable")
        (self.root / "net" / "paas-wg").unlink()
        self.assertEqual(wa.status(wa.load())["interface"], "gone")      # its unit still says "active"
        self.assertEqual(self.access("enable")["done"], ["paas-wg up on 10.147.83.1, UDP 51820"])
        self.assertEqual(wa.status(wa.load())["interface"], "active")

    def test_another_port_moves_the_firewall_rule_and_the_listener(self):
        self.access("enable")
        self.access("add", "laptop", pubkey=key(1))
        r = self.access("enable", port=51999)
        self.assertEqual([x.split()[1] for x in self.host.rules if "udp" in x], ["51999/udp"])
        self.assertIn("192.0.2.10, UDP 51999", r["tell_the_devices"])

    def test_another_network_restarts_the_interface(self):
        self.access("enable")
        self.access("enable", net="10.9.0.0/24")
        self.assertEqual(self.host.address, "Address = 10.9.0.1/24")
        self.assertTrue(any("10.9.0.1" in r for r in self.host.rules))
        self.assertFalse(any("10.147.83.1" in r for r in self.host.rules))

    def test_a_port_that_does_not_work_leaves_the_old_one_working(self):
        self.access("enable")
        answer = self.host.answer

        def taken(cmd):                      # only the new port is held by another program
            self.host.broken = "RTNETLINK answers: Address already in use" if "51999" in wa.WG_CONF.read_text() else ""
            return answer(cmd)
        self.host.answer = taken
        with self.assertRaises(pctl.PctlError):
            self.access("enable", port=51999)
        self.assertEqual(len(self.open()[0]), 2)
        self.assertEqual([x.split()[1] for x in self.host.rules if "udp" in x], ["51820/udp"])
        self.assertEqual(wa.load()["port"], 51820)
        self.assertIn("ListenPort = 51820", wa.WG_CONF.read_text())


class FenceAgain(unittest.TestCase):
    def test_the_table_is_loaded_again_only_where_the_interface_is_up(self):
        """Without it a device of the private access reaches every container; wg-quick loads it once, when the interface comes up."""
        with tempfile.TemporaryDirectory() as d:
            up, ran = True, []
            exists = Path.exists
            with mock.patch.object(wa, "KEY_DIR", Path(d)), mock.patch.object(Path, "exists", lambda s: up if str(s).startswith("/sys/class/net/") else exists(s)):
                p = SimpleNamespace(run=lambda cmd, **k: ran.append(cmd))
                wa.fence_again(p)
                self.assertEqual(ran, [], "never set up")
                (Path(d) / "forward.nft").write_text(wa.forward_nft())
                wa.fence_again(p)
                self.assertEqual(ran, [["nft", "-f", f"{d}/forward.nft"]])
                up = False
                wa.fence_again(p)
                self.assertEqual(len(ran), 1, "the table names an interface that is not there")


class BrokerOverWireGuard(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = self.tmp.name
        conf = Path(t) / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{t}/state"\nrun_dir = "{t}/run"\nmemory_budget = "1g"\ndomain = "poc.test"\n')
        os.environ["PAAS_CONF"] = str(conf)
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
        os.environ.pop("PAAS_CONF", None)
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
              firewalled=True, fw_known=True)

    def f(self, proto, local, **kw):
        return exposure.socket_finding(proto, local, **{**self.KW, **kw})

    def test_interface_bound_bridge_listener_is_not_a_finding(self):
        self.assertIsNone(self.f("tcp", "10.147.83.1%paas-wg:443"))
        self.assertIsNone(self.f("udp", "0.0.0.0:51820"))
        self.assertIsNone(self.f("udp", "[::]:51820"))

    def test_same_port_elsewhere_is_still_reported(self):
        # the same address without the interface binding, the wildcard, or another interface: all findings
        for local in ("10.147.83.1:443", "0.0.0.0:443", "[::]:443", "10.147.83.1%eth0:443"):
            self.assertEqual(self.f("tcp", local)["kind"], "exposed_socket", local)
        self.assertIsNotNone(self.f("tcp", "0.0.0.0:51820"))          # 51820 is managed for UDP only

    def test_the_name_server_for_apps_with_a_list_is_the_platforms_own(self):
        for proto in ("tcp", "udp"):
            self.assertIsNone(self.f(proto, "169.254.53.53:15353", firewalled=False))      # the line in ufw for containers makes it "open"
            self.assertEqual(self.f(proto, "0.0.0.0:15353", firewalled=False)["severity"], "high")
            self.assertEqual(self.f(proto, "169.254.53.53:15354", firewalled=False)["severity"], "high")

    def test_wording_and_severity(self):
        self.assertIn("bound on all interfaces, blocked by ufw", self.f("tcp", "0.0.0.0:9000")["detail"])
        self.assertEqual(self.f("tcp", "10.0.0.5:9000")["detail"], "tcp 10.0.0.5:9000 (blocked by ufw)")
        self.assertEqual(self.f("tcp", "0.0.0.0:9000")["severity"], "low")
        self.assertEqual(self.f("tcp", "0.0.0.0:9000", firewalled=False)["severity"], "high")
        self.assertEqual(self.f("tcp", "0.0.0.0:9000", fw_known=False, firewalled=False)["severity"], "medium")
        self.assertIsNone(self.f("tcp", "127.0.0.1:9000"))
        self.assertIsNone(self.f("tcp", "[::1]:9000"))
        self.assertIsNone(self.f("udp", "0.0.0.0:68"))
