"""Supabase-compatible data plane: pure logic and key material (pctl/supabase.py)."""
import base64
import contextlib
import http.server
import json
import subprocess
import sys
import tempfile
import threading
import types
import unittest
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import making  # noqa: E402
from svcrec import full  # noqa: E402
import services as S  # noqa: E402
import supabase as SB  # noqa: E402


class LastWords(unittest.TestCase):
    def test_a_part_that_ended_is_quoted_with_its_reason(self):
        log = "".join(json.dumps({"level": "info", "msg": "> %s", "args": [f"migration_{i}"]}) + "\n" for i in range(90))
        end = json.dumps({"level": "fatal", "msg": "running db migrations: conn closed"}) + "\n"
        said = lambda err, out="": SB.last_words(types.SimpleNamespace(stderr=err, stdout=out))  # noqa: E731
        self.assertEqual(said(log + end), "running db migrations: conn closed")
        self.assertEqual((said("docker: no such image\n"), said("", "[1]"), said("", "")), ("docker: no such image", "[1]", ""))


class MoreMemory(unittest.TestCase):
    """A part that runs with less than this release gives it has the rest at the next start, without a new container (R14-250)."""

    def start(self, state: str, rc: int = 0) -> list[list[str]]:
        ran, svc = [], {"name": "p", "container": "paas-svc-p", "subnet": "172.30.9.0/24", "network": "n", "memory": "1536m", "components": ["storage"]}

        def run(cmd, **kw):
            ran.append(cmd)
            return subprocess.CompletedProcess(cmd, rc if cmd[1] == "inspect" else 0, state, "")
        p = types.SimpleNamespace(run=run, parse_size=FakeP.parse_size)
        with mock.patch.object(SB, "materialize"), mock.patch.object(SB, "wait_ready", return_value=True), \
                mock.patch.object(making, "started", return_value=True), mock.patch.object(SB, "component_args", lambda *a: ["docker", "run", str(a[-1] >> 20)]):
            SB.start_components(S, p, None, svc)
        return [c for c in ran if "inspect" not in c]

    def test_only_where_it_has_less(self):
        had, has, name = 192 << 20, 256 << 20, "paas-svc-p-storage"
        more = [["docker", "update", "--memory", str(has), "--memory-swap", str(has), name]]
        for state, want in ((f"true {had}\n", more), (f"false {had}\n", more), (f"true {has}\n", []), (f"true {has + 1}\n", []),
                            ("true 0\n", []), ("true\n", [])):              # no limit at all, and an answer without one
            self.assertEqual(self.start(state), want, state)
        self.assertEqual(self.start("", rc=1), [["docker", "run", "256"]])


class Addresses(unittest.TestCase):
    def test_each_part_that_starts_gets_its_own(self):
        """R14-258. The gateway has one in the network of the front door as well."""
        svc = {"name": "p", "container": "paas-svc-p", "subnet": "172.30.9.0/24", "network": "paas-svc-p", "ip": "172.30.9.10", "memory": "1536m",
               "components": ["rest", "gw", "auth"], "public": {"host": "api.x.test", "subnet": "172.30.8.0/24"}}
        p = types.SimpleNamespace(run=lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, "true 0" if cmd[-1].endswith("-auth") else "false 0", ""), parse_size=FakeP.parse_size)
        way = mock.Mock(return_value=contextlib.nullcontext())
        with mock.patch.object(SB, "materialize"), mock.patch.object(SB, "wait_ready", return_value=True), mock.patch.object(SB, "ensure_public_network"), \
                mock.patch.object(making, "started", return_value=True), mock.patch.object(making, "way", way):
            SB.start_components(S, p, None, svc)
        asked = {c.args[1]: {n: a for n, a in c.args[2].items() if a} for c in way.call_args_list}
        self.assertEqual(asked, {"paas-svc-p-rest": {"paas-svc-p": SB.component_ip(svc, "rest")},
                                 "paas-svc-p-gw": {"paas-svc-p": SB.component_ip(svc, "gw"), "paas-svc-p-pub": SB.public_gw_ip(svc)}}, "one that runs is left alone")


class DockersDirectories(unittest.TestCase):
    def test_they_go_before_the_first_file_is_written(self):
        """R15-87: Docker had started before the files were there, and what it makes in their place belongs to the root of its containers."""
        order = []
        with tempfile.TemporaryDirectory() as t, mock.patch.object(SB.safefs, "not_dockers", lambda x, uid: order.append((x.name, uid))), \
                mock.patch.object(SB, "write_engine_certs", lambda *a: order.append("written")), mock.patch.object(SB, "role_password", lambda *a: "pw"), \
                mock.patch.object(SB, "keys_of", lambda *a: dict.fromkeys(("jwt_secret", "jwt_keys", "jwks", "anon_key", "service_role_key"), "k")), \
                mock.patch.object(SB, "render_lds", lambda *a: ""), mock.patch.object(SB, "render_cds", lambda *a: ""), mock.patch.object(SB, "render_caddyfile", lambda *a: ""):
            ctx = types.SimpleNamespace(run=Path(t), host_uid=lambda u: 100_000 + u)
            svc = {"name": "p", "ip": "172.30.9.10", "subnet": "172.30.9.0/24", "memory": "1536m", "network": "paas-svc-p", "container": "paas-svc-p", "components": []}
            self.assertFalse(SB.fed(ctx, svc))
            SB.materialize(S, types.SimpleNamespace(ensure_dir=lambda *a, **k: None), ctx, svc)
            (Path(t) / "svc" / "p" / "rest").mkdir(parents=True)
            (Path(t) / "svc" / "p" / "rest" / "postgrest.conf").write_text("x")
            self.assertTrue(SB.fed(ctx, svc))
        self.assertEqual(order, [(n, 100_000) for n in ("auth", "rest", "gw", "tls", "engine-certs", "p", "svc")] + ["written"])


class AnotherAuthority(unittest.TestCase):
    def test_apps_that_trust_the_one_before_are_noted(self):
        """R14-242: an app reads the certificate of the authority when it starts."""
        with tempfile.TemporaryDirectory() as d:
            there, asked = "-----BEGIN CERTIFICATE-----\n1", []
            p = types.SimpleNamespace(run=lambda cmd, **k: subprocess.CompletedProcess(cmd, 0, there + "\n\n", ""), write_atomic=FakeP.write_atomic)
            f = Path(d) / "p" / "ca.crt"
            f.parent.mkdir()
            with mock.patch.object(S, "state_dir", lambda ctx: Path(d)), \
                    mock.patch("stale.ask", lambda p, ctx, service, why: asked.append((service, why, f.read_text()))):
                for n, want in (("1", 0), ("1", 0), ("2", 1), ("2", 1)):
                    there = there[:-1] + n
                    self.assertEqual(SB.record_ca(S, p, None, {"name": "p", "container": "paas-svc-p"}), there + "\n")
                    self.assertEqual((f.read_text(), len(asked)), (there + "\n", want))
            self.assertEqual(asked, [("p", "the certificate", there[:-1] + "1\n")], "noted before the new one is written")


class FakeP:
    """The few pctl helpers keygen() uses, with real subprocesses (OpenSSL)."""

    @staticmethod
    def run(cmd, input=None, binary=False, check=True, **kw):
        if isinstance(input, str):
            input = input.encode()
        r = subprocess.run(cmd, input=input, capture_output=True, check=check)
        if not binary:
            r.stdout, r.stderr = r.stdout.decode(), r.stderr.decode()
        return r

    @staticmethod
    def write_atomic(path, data, mode=0o600, uid=None):
        Path(path).write_text(data) if isinstance(data, str) else Path(path).write_bytes(data)
        Path(path).chmod(mode)

    @staticmethod
    def iso():
        return "2026-12-03T00:00:00Z"

    @staticmethod
    def parse_size(s):
        units = {"k": 1 << 10, "m": 1 << 20, "g": 1 << 30}
        s = str(s).lower()
        return int(float(s[:-1]) * units[s[-1]]) if s[-1] in units else int(s)


class Ctx:
    def __init__(self, d):
        self.run = Path(d)


def b64d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class Keys(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.keys = SB.keygen(FakeP, Ctx(cls.tmp.name))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_no_private_key_file_left_behind(self):
        self.assertEqual(list(Path(self.tmp.name).iterdir()), [])

    def test_opaque_keys_have_supabase_shape(self):
        for k, prefix in (("publishable_key", "sb_publishable_"), ("secret_key", "sb_secret_")):
            v = self.keys[k]
            self.assertTrue(v.startswith(prefix))
            rest = v[len(prefix):]          # the checksum is base64url too, so it may itself contain '_'
            body, sep, check = rest[:22], rest[22:23], rest[23:]
            self.assertEqual((len(body), sep, len(check)), (22, "_", 8))
            import hashlib
            want = SB.b64u(hashlib.sha256(f"supabase-self-hosted|{prefix}{body}".encode()).digest())[:8]
            self.assertEqual(check, want)

    def test_es256_tokens_verify_with_openssl_against_the_public_jwk(self):
        jwks = json.loads(self.keys["jwks"])
        ec = next(k for k in jwks["keys"] if k["kty"] == "EC")
        self.assertNotIn("d", ec)                       # the Data API gets the public key only
        x, y = b64d(ec["x"]), b64d(ec["y"])
        # SubjectPublicKeyInfo for P-256: fixed DER prefix + 04||x||y
        spki = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200") + b"\x04" + x + y
        pem = "-----BEGIN PUBLIC KEY-----\n" + base64.encodebytes(spki).decode() + "-----END PUBLIC KEY-----\n"
        for tok in (self.keys["anon_key_asymmetric"], self.keys["service_role_key_asymmetric"]):
            head, body, sig = tok.split(".")
            h = json.loads(b64d(head))
            self.assertEqual((h["alg"], h["kid"]), ("ES256", ec["kid"]))
            raw = b64d(sig)
            self.assertEqual(len(raw), 64)
            r, s = int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")

            def der_int(n):
                b = n.to_bytes((n.bit_length() + 8) // 8 or 1, "big")
                return b"\x02" + bytes([len(b)]) + b
            seq = der_int(r) + der_int(s)
            der = b"\x30" + bytes([len(seq)]) + seq
            with tempfile.TemporaryDirectory() as d:
                Path(d, "pub.pem").write_text(pem)
                Path(d, "sig").write_bytes(der)
                v = subprocess.run(["openssl", "dgst", "-sha256", "-verify", f"{d}/pub.pem", "-signature", f"{d}/sig"],
                                   input=f"{head}.{body}".encode(), capture_output=True)
            self.assertEqual(v.returncode, 0, v.stdout + v.stderr)

    def test_private_jwks_for_auth_carries_signing_key_and_legacy_secret(self):
        keys = json.loads(self.keys["jwt_keys"])
        ec = next(k for k in keys if k["kty"] == "EC")
        self.assertEqual(len(b64d(ec["d"])), 32)
        self.assertIn("sign", ec["key_ops"])
        oct_ = next(k for k in keys if k["kty"] == "oct")
        self.assertEqual(b64d(oct_["k"]).decode(), self.keys["jwt_secret"])

    def test_legacy_hs256_tokens_use_the_secret(self):
        import hashlib
        import hmac
        head, body, sig = self.keys["service_role_key"].split(".")
        want = hmac.new(self.keys["jwt_secret"].encode(), f"{head}.{body}".encode(), hashlib.sha256).digest()
        self.assertEqual(b64d(sig), want)
        self.assertEqual(json.loads(b64d(body))["role"], "service_role")


class Rendering(unittest.TestCase):
    svc = {"name": "cs", "subnet": "172.30.250.0/24", "ip": "172.30.250.10", "components": ["auth", "rest", "gw", "tls"]}
    keys = {"anon_key": "a.b.c", "anon_key_asymmetric": "d.e.f", "service_role_key": "g.h.i", "service_role_key_asymmetric": "j.k.l",
            "publishable_key": "sb_publishable_x", "secret_key": "sb_secret_y"}

    def test_clusters_point_at_fixed_addresses_never_dns(self):
        out = SB.render_cds(self.svc)
        self.assertIn("address: 172.30.250.11\n", out)
        self.assertIn("port_value: 9999", out)
        self.assertIn("address: 172.30.250.12\n", out)
        for name in ("realtime", "storage", "functions", "meta", "studio", "auth", "rest"):
            self.assertNotIn(f"address: {name}\n", out)

    def test_without_auth_the_auth_cluster_goes_nowhere(self):
        out = SB.render_cds({**self.svc, "components": ["rest", "gw", "tls"]})
        self.assertNotIn("172.30.250.11", out)

    def test_gateway_template_fully_rendered_and_refuses_odd_values(self):
        out = SB.render_lds(self.keys, "https://172.30.250.14")
        self.assertNotIn("${", out)
        self.assertIn("sb_secret_y", out)
        with self.assertRaises(SB.SupabaseError):
            SB.render_lds({**self.keys, "secret_key": "x|y"}, "https://h")

    def test_the_gateways_configuration_is_the_same_on_every_start(self):
        """Envoy makes a new listener of a changed file and keeps the old one for ten minutes: 1 to 12 MB for each `start`."""
        self.assertEqual(SB.render_lds(self.keys, "https://h"), SB.render_lds(self.keys, "https://h"))
        self.assertNotEqual(SB.render_lds(self.keys, "https://h"), SB.render_lds({**self.keys, "secret_key": "sb_secret_z"}, "https://h"))

    def test_envoy_has_two_workers_on_every_host_and_the_tls_end_waits_when_it_is_full(self):
        ctx = type("C", (), {"run": Path("/run/paas")})()
        svc = {**self.svc, "network": "paas-svc-cs", "container": "paas-svc-cs", "volume": "paas-svc-cs-data", "memory": "1g"}
        for part in ("gw", "egress"):
            a = SB.component_args(None, ctx, svc, part, 96 * 2**20)
            self.assertEqual(a[a.index("--concurrency") + 1], "2")          # not one for each core of the host
        a = SB.component_args(None, ctx, svc, "tls", 48 * 2**20)
        self.assertEqual(a[a.index("--ulimit") + 1], "nofile=288:288")
        self.assertIn("GOMEMLIMIT=36MiB", a[:a.index(SB.COMPONENTS["tls"]["image"])])
        self.assertLess(a.index("--ulimit"), a.index(SB.COMPONENTS["tls"]["image"]))

    def test_the_gateway_lets_in_no_more_than_its_memory_holds(self):
        import re
        from supabase_gateway import CDS_YAML, ENVOY_YAML
        self.assertEqual(re.findall(r"max_active_downstream_connections: (\d+)", SB.render_envoy()), ["400"])
        self.assertEqual(SB.render_envoy().replace("connections: 400", "connections: 30000"), ENVOY_YAML)        # and nothing else differs
        self.assertEqual(set(re.findall(r" max_connections: (\d+)", SB.render_cds(self.svc))), {"200"})
        self.assertEqual(len(re.findall(r" max_connections: ", SB.render_cds(self.svc))), CDS_YAML.count(" max_connections: "))

    def test_docker_looks_at_a_new_container_every_second_until_it_is_well(self):
        """R14-312: up to 0.26 for the first time after a whole interval. Each engine and each part that answered at once held up what is
        started after it: ten seconds, and five for each part."""
        ctx = type("C", (), {"run": Path("/run/paas"), "p": {}})()
        svc = {**self.svc, "network": "paas-svc-cs", "container": "paas-svc-cs", "volume": "paas-svc-cs-data", "memory": "1g", "cpus": 1, "ip": "172.30.240.10"}
        one = full({"name": "main", "kind": "postgres"})
        made = [SB.engine_args(FakeP, svc, 512 << 20), *(SB.component_args(None, ctx, svc, x, 96 << 20) for x in SB.COMPONENTS),
                S.run_args(FakeP, one), S.run_args(FakeP, full({"name": "cache", "kind": "valkey"}))]
        looked = [a for a in made if "--health-cmd" in a]
        self.assertEqual(len(looked), len(SB.COMPONENTS) + 2, "all but PostgREST, whose image has no shell")
        for a in looked:
            i = a.index("--health-start-period")
            self.assertEqual(a[i:i + 4], ["--health-start-period", "30s", "--health-start-interval", "1s"])
            self.assertLess(i, max(k for k, x in enumerate(a) if "@sha256:" in x), "before the image: after it these are the program's")

    def test_storage_knows_how_much_memory_it_has(self):
        """R14-250: Node counts on 262 MB for its own objects, however small its container is."""
        ctx = type("C", (), {"run": Path("/run/paas")})()
        svc = {**self.svc, "network": "paas-svc-cs", "container": "paas-svc-cs", "volume": "paas-svc-cs-data", "memory": "1g"}
        for mb, own in ((256, 112), (192, 84)):
            a = SB.component_args(None, ctx, svc, "storage", mb << 20)
            self.assertEqual(a[a.index("--memory") + 1], str(mb << 20))
            self.assertTrue(a[-1].endswith(f"; exec node --max-old-space-size={own} dist/start/server.js"), a[-1])

    def test_what_a_connection_holds_is_bounded_in_every_part_that_has_no_way_out(self):
        """R14-93: what waits in a connection is counted as the part's memory. Measured with these: 400 clients that read slowly or
        send what nobody takes need 82 MB of the gateway's 96, 144 at the HTTPS end about 43 of its 48."""
        import re
        from supabase_gateway import CDS_YAML
        ctx = type("C", (), {"run": Path("/run/paas")})()
        svc = {**self.svc, "network": "paas-svc-cs", "container": "paas-svc-cs", "volume": "paas-svc-cs-data", "memory": "1g"}
        for part in SB.COMPONENTS:
            a = SB.component_args(None, ctx, svc, part, 96 * 2**20)
            own = [x for x in a[:a.index(SB.COMPONENTS[part]["image"])] if x.startswith("net.ipv4.tcp_")]
            self.assertEqual(own, [] if part == "egress" else ["net.ipv4.tcp_rmem=4096 16384 32768", "net.ipv4.tcp_wmem=4096 16384 32768"], part)
        cds = SB.render_cds(self.svc)
        self.assertEqual(re.findall(r"per_connection_buffer_limit_bytes: (\d+)", cds), ["16384"] * CDS_YAML.count(" connect_timeout: "))
        self.assertEqual(re.sub(r"\n +per_connection_buffer_limit_bytes: \d+", "", cds).count("\n"), CDS_YAML.count("\n"))        # nothing else is added
        self.assertEqual(re.findall(r"per_connection_buffer_limit_bytes: (\d+)", SB.render_lds(self.keys, "https://h")), ["16384"])

    def test_every_key_a_binding_hands_out_is_one_the_gateway_accepts(self):
        import re
        lds = SB.render_lds(self.keys, "https://172.30.250.14")
        m = re.search(r"local function is_valid_apikey\(apikey\)(.*?)\n\s+function envoy_on_request", lds, re.S)
        accepted_names = set(re.findall(r"apikey == ([A-Z_]+)", m.group(1)))
        consts = dict(re.findall(r'local ([A-Z_]+) = "([^"]*)"', lds))
        accepted = {consts[n] for n in accepted_names}
        outputs = {o: o for o in ("publishable_key", "secret_key", "anon_key", "service_role_key")}
        with mock.patch.object(SB, "keys_of", return_value=self.keys), mock.patch.object(SB, "role_password", return_value="pw"):
            vals = SB.bind_outputs(None, None, None, {**self.svc, "public": None}, outputs)
        for o, v in vals.items():
            self.assertIn(v, accepted, f"binding output {o} is refused by the gateway as an apikey")

    def test_caddy_serves_the_ip_with_default_sni(self):
        c = SB.render_caddyfile(self.svc)
        self.assertIn("default_sni 172.30.250.14", c)
        self.assertIn("https://172.30.250.14 {", c)
        self.assertIn("reverse_proxy 172.30.250.13:8000", c)
        self.assertIn("admin off", c)
        c = SB.render_caddyfile({**self.svc, "public": {"host": "api.shop.test"}})
        self.assertEqual(c.count("\trequest_body /rest/v1/* {\n\t\tmax_size 5242880\n\t}\n\treverse_proxy"), 2)          # both names (R14-94)

    def test_postgrest_reads_credentials_from_files(self):
        c = SB.postgrest_conf()
        self.assertIn('db-uri = "@/run/secrets/db_uri"', c)
        self.assertIn('jwt-secret = "@/run/secrets/jwks"', c)

    def test_auth_signup_off_by_default_and_mfa_on(self):
        e = SB.auth_env(self.svc)
        self.assertEqual(e["GOTRUE_DISABLE_SIGNUP"], "true")
        self.assertEqual(e["GOTRUE_MFA_TOTP_VERIFY_ENABLED"], "true")
        self.assertEqual(e["GOTRUE_JWT_ISSUER"], "https://172.30.250.14/auth/v1")
        # credentials travel as tmpfs files only, never as container environment variables
        self.assertFalse({"GOTRUE_DB_DATABASE_URL", "GOTRUE_JWT_SECRET", "GOTRUE_JWT_KEYS"} & set(e))
        for v in e.values():
            self.assertNotRegex(v, r"postgres(ql)?://|sb_(secret|publishable)_|eyJ")


class Bindings(unittest.TestCase):
    def test_default_outputs(self):
        out, bad = SB.parse_outputs("CUSTOMER_SUPABASE", None)
        self.assertEqual(bad, [])
        self.assertEqual(out, {"url": "CUSTOMER_SUPABASE_URL", "publishable_key": "CUSTOMER_SUPABASE_PUBLISHABLE_KEY",
                               "secret_key": "CUSTOMER_SUPABASE_SECRET_KEY"})

    def test_renames_opt_ins_and_refusals(self):
        out, bad = SB.parse_outputs("LEADS_SUPABASE", {"secret_key": "LEADS_SUPABASE_SERVICE_ROLE_KEY", "publishable_key": False})
        self.assertEqual(bad, [])
        self.assertEqual(out, {"url": "LEADS_SUPABASE_URL", "secret_key": "LEADS_SUPABASE_SERVICE_ROLE_KEY"})
        _, bad = SB.parse_outputs("X", {"nope": True})
        self.assertTrue(bad)
        _, bad = SB.parse_outputs("X", {"url": "lower"})
        self.assertTrue(bad)
        _, bad = SB.parse_outputs("X", {"url": SB.CA_BUNDLE})
        self.assertTrue(bad)
        _, bad = SB.parse_outputs("X", {"url": "SAME", "secret_key": "SAME"})
        self.assertTrue(bad)

    def test_parse_bindings_keeps_outputs_for_supabase(self):
        out, bad = S.parse_bindings({"CUSTOMER_SUPABASE": {"service": "shop-staging", "kind": "supabase",
                                                           "outputs": {"secret_key": "CUSTOMER_SUPABASE_CONTROL_SECRET_KEY"}}},
                                    "shop", "staging", False)
        self.assertEqual(bad, [])
        self.assertEqual(out["CUSTOMER_SUPABASE"]["outputs"]["secret_key"], "CUSTOMER_SUPABASE_CONTROL_SECRET_KEY")

    def test_plain_postgres_bindings_unchanged(self):
        out, _ = S.parse_bindings({"DATABASE_URL": {"service": "main"}}, "app", "production", False)
        self.assertNotIn("outputs", out["DATABASE_URL"])        # existing release ids stay identical


class Restore(unittest.TestCase):
    def test_der_to_p1363_pads_and_strips(self):
        r, s = b"\x00" + b"\x80" + b"\x01" * 31, b"\x05"
        der = b"\x30" + bytes([4 + len(r) + len(s)]) + b"\x02" + bytes([len(r)]) + r + b"\x02\x01" + s
        out = SB.der_to_p1363(der)
        self.assertEqual(len(out), 64)
        self.assertEqual(out[:32], b"\x80" + b"\x01" * 31)
        self.assertEqual(out[32:], b"\x00" * 31 + b"\x05")

    def test_source_url_parsing_needs_password_and_defaults_to_tls(self):
        c = SB.parse_pg_url("postgresql://postgres.ref:p%40ss@aws-0-eu-west-1.pooler.supabase.com:5432/postgres")
        self.assertEqual((c["PGUSER"], c["PGPASSWORD"], c["PGSSLMODE"], c["PGPORT"]), ("postgres.ref", "p@ss", "require", "5432"))
        with self.assertRaises(SB.SupabaseError):
            SB.parse_pg_url("postgresql://postgres@host/postgres")

    def test_scope_excludes_internal_schemas_and_migration_tables(self):
        sql = SB.data_scope_sql()
        for x in ("'vault'", "'extensions'", "'supabase_migrations'", "('auth', 'schema_migrations')"):
            self.assertIn(x, sql)
        self.assertNotIn("'auth'", sql.split("NOT IN (('")[0])      # auth DATA is carried (users, factors)
        self.assertIn("'auth'", SB.schema_scope_sql())               # auth SCHEMA comes from Auth's own migrations
        self.assertTrue(SB._carried_schema("public"))
        self.assertFalse(SB._carried_schema("_timescaledb_internal"))

    def test_memory_split_leaves_room_for_the_engine(self):
        m = SB.memory_split(FakeP, "1200m", list(SB.ORDER))
        self.assertEqual(m["db"] + sum(m[c] for c in SB.ORDER), 1200 << 20)
        with self.assertRaises(SB.SupabaseError):
            SB.memory_split(FakeP, "400m", list(SB.ORDER))

    def test_a_plane_made_when_storage_had_less_goes_on(self):
        """R14-250: Storage has 256 MB. A plane of 0.25 whose engine had its least share keeps that, and Storage what is left, 192 MB at least."""
        def share(total, parts=SB.ORDER):
            m = SB.memory_split(FakeP, total, list(parts))
            self.assertEqual(sum(m.values()), FakeP.parse_size(total))
            return m["db"] >> 20, m.get("storage", 0) >> 20
        self.assertEqual([share(x) for x in ("1536m", "1152m", "1120m", "1088m")], [(640, 256), (256, 256), (256, 224), (256, 192)])
        without = [c for c in SB.ORDER if c != "storage"]
        self.assertEqual(share("896m", without), (256, 0))
        for total, parts in (("1087m", list(SB.ORDER)), ("895m", without)):
            with self.assertRaisesRegex(SB.SupabaseError, "leaves 255 MiB for the engine"):
                SB.memory_split(FakeP, total, parts)

    def test_dump_scripts_match_the_cli_exclusions(self):
        self.assertIn("--no-role-passwords", SB.DUMP_ROLES_SH)
        self.assertIn("session_replication_role = replica", SB.DUMP_DATA_SH)
        self.assertIn("CREATE EVENT TRIGGER", SB.DUMP_SCHEMA_SH)
        self.assertEqual(SB.dump_env_for("data")["EXCLUDED_SCHEMAS"].split("|"), SB.DATA_EXCLUDED_SCHEMAS)
        cmd = SB._dump_cmd("schema", ["docker", "exec", "-e", "PGUSER=supabase_admin", "c1"], "0000-1")
        self.assertEqual(cmd[:2], ["docker", "exec"])
        self.assertIn("SNAPSHOT=0000-1", cmd)
        self.assertNotIn("SNAPSHOT=0000-1", SB._dump_cmd("roles", ["docker", "exec", "c1"], "0000-1"))

    def test_reserved_uids_cover_every_component(self):
        import pctl as P
        self.assertTrue(SB.COMPONENT_UIDS <= P.RESERVED_UIDS)

    def test_migration_plan_orders_and_refuses_changed_files(self):
        import hashlib
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "002_b.sql").write_text("select 2;")
            (d / "001_a.sql").write_text("select 1;")
            (d / "20261022_c.sql").write_text("begin; select 3; commit;")
            files = list(d.iterdir())
            pending, problems = SB.migration_plan(files, {})
            self.assertEqual([f.name for f, _ in pending], ["001_a.sql", "002_b.sql", "20261022_c.sql"])
            self.assertEqual(problems, [])
            done = {"001_a.sql": hashlib.sha256(b"select 1;").hexdigest(), "002_b.sql": "0" * 64}
            pending, problems = SB.migration_plan(files, done)
            self.assertEqual([f.name for f, _ in pending], ["20261022_c.sql"])
            self.assertEqual(len(problems), 1)
            self.assertIn("002_b.sql: changed after it was applied", problems[0])
            self.assertTrue(SB.TXN_CONTROL_RE.search((d / "20261022_c.sql").read_text()))
            self.assertFalse(SB.TXN_CONTROL_RE.search("create table t(begin_at timestamptz);"))
            self.assertNotIn("GRANT", SB.LEDGER_SQL.upper().replace("REVOKE ALL", ""))

    def test_bindings_can_be_per_environment(self):
        import services as SV
        paas = {"bindings": {"CACHE": {"service": "c1"}, "DB": {"service": "shared"}},
                "env": {"staging": {"bindings": {"DB": {"service": "shop-staging", "kind": "supabase"}}}}}
        envc = dict(paas["env"]["staging"])
        raw, bad = SV.effective_bindings(paas, envc)
        self.assertEqual((raw["DB"]["service"], raw["CACHE"]["service"], bad), ("shop-staging", "c1", []))
        self.assertNotIn("bindings", envc)               # not part of the environment config (release ids)
        envc = {}
        raw, bad = SV.effective_bindings(paas, envc)
        self.assertEqual(raw["DB"]["service"], "shared")
        self.assertEqual(SV.effective_bindings({}, {"bindings": ["x"]})[1], ["env bindings must be a table of [env.<env>.bindings.NAME]"])

    def test_restore_creates_objects_without_default_privileges(self):
        self.assertIn("CREATE ROLE paas_restore SUPERUSER NOLOGIN", SB.RESTORE_PRELUDE)
        self.assertIn("defaclrole <> 'supabase_admin'::regrole", SB.RESTORE_PRELUDE)   # the dump never restores its lines
        self.assertTrue(SB.RESTORE_POSTLUDE.startswith("RESET ROLE;"))
        self.assertIn("DROP ROLE paas_restore", SB.RESTORE_POSTLUDE)
        self.assertEqual(SB.RESTORE_ORDER, ("roles", "own_functions", "schema", "data", "cron", "vault", "own"))
        privileges = SB.schema_sections()["privileges"]
        self.assertIn("pg_default_acl", privileges)                     # default privileges are part of the proof
        self.assertIn("regexp_replace(pg_get_constraintdef", SB.schema_sections()["constraints"])

    def test_cron_jobs_are_a_part_of_their_own(self):
        self.assertEqual([k for k, _ in SB.DUMPS], ["roles", "schema", "data", "cron", "vault", "own_functions", "own"])
        self.assertIn("COPY cron.job TO STDOUT", SB.DUMP_CRON_SH)
        self.assertIn("cron.jobid_seq", SB.DUMP_CRON_SH)
        self.assertIn("SET TRANSACTION SNAPSHOT", SB.DUMP_CRON_SH)
        self.assertIn("SNAPSHOT=0000-1", SB._dump_cmd("cron", ["docker", "exec", "c1"], "0000-1"))

    def test_the_secrets_of_the_vault_are_encrypted_where_nothing_else_is(self):
        """`pctl export` writes for whoever reads it without this platform; the Vault's dump is `vault.create_secret('the secret', ...)`."""
        kinds = [k for k, _ in SB.DUMPS]
        self.assertEqual([k for k in kinds if "sealed" in SB._store_cmd("plane", k, {"RESTIC_REPOSITORY": "export:/out"})], ["vault"])
        self.assertEqual([k for k in kinds if "sealed" in SB._store_cmd("plane", k, {"RESTIC_REPOSITORY": "s3:https://x/y"})], [], "restic encrypts all of it")
        a = {"cron_jobs": [{"name": "j", "command_md5": "1"}]}
        b = {"cron_jobs": [{"name": "j", "command_md5": "2"}]}
        self.assertFalse(SB.inventory_checks(a, b)["cron_jobs_equal"])  # same name, different command: not equal
        self.assertTrue(SB.inventory_checks(a, a)["cron_jobs_equal"])

    def test_held_jobs_read_right_on_a_plane_without_pg_cron(self):
        from types import SimpleNamespace as NS
        calls = []
        def fake_psql(p, container, sql, **kw):
            calls.append(sql)
            if "cron.job WHERE" in sql:
                raise AssertionError("must not name cron.job when it does not exist")
            return NS(stdout="off\tf\n")
        orig, SB.psql = SB.psql, fake_psql
        try:
            self.assertEqual(SB.jobs_state(None, {"container": "c"}), {"held": True, "active_jobs": 0})
        finally:
            SB.psql = orig
        self.assertNotIn("cron.job", calls[0].replace("'cron.job'", ""))     # the flag query never parses cron.job

    def test_storage_never_travels_in_the_data_part(self):
        # a hosted project always has a storage schema; no plane does (the first real import failed on storage.buckets)
        self.assertIn("storage", SB.DATA_EXCLUDED_SCHEMAS)
        self.assertIn("storage", SB.dump_env_for("data")["EXCLUDED_SCHEMAS"].split("|"))
        self.assertIn("storage.buckets", SB.inventory_sql())
        src = {"storage_objects": 0, "storage_buckets": 2, "auth_users": 1}
        dst = {"storage_objects": 0, "storage_buckets": 0, "auth_users": 1}
        self.assertFalse(SB.inventory_checks(src, dst)["counts_equal"])                 # buckets left behind are a difference
        ok = SB.inventory_checks(src, dst, not_carried=("storage_objects", "storage_buckets"))
        self.assertTrue(ok["counts_equal"])                                            # ...unless the operator said so
        self.assertEqual(ok["not_carried"], {"storage_objects": 0, "storage_buckets": 2})   # and the report says what

    def test_grants_to_reserved_roles_are_left_to_the_engine(self):
        import re as _re, subprocess
        rule = next(x for x in SB.DUMP_ROLES_SH.splitlines() if "GRANT" in x and "RESERVED_ROLES" in x)
        sed = _re.search(r'sed -E "(.*)"', rule).group(1).replace('\\"', '"')
        lines = ['GRANT SET ON PARAMETER "log_min_messages" TO "supabase_realtime_admin";',   # PG15+: failed a real import
                 'GRANT "anon" TO "authenticator" WITH INHERIT FALSE GRANTED BY "supabase_admin";',
                 'GRANT SET ON PARAMETER "work_mem" TO "app_ro";',                             # a custom role keeps its grant
                 'GRANT "authenticated" TO "app_ro" GRANTED BY "supabase_admin";',            # grantor reserved, grantee not
                 'GRANT "anon" TO "supabase_admin";']
        out = subprocess.run(["sed", "-E", sed.replace("$RESERVED_ROLES", "|".join(SB.RESERVED_ROLES))],
                             input="\n".join(lines) + "\n", capture_output=True, text=True, check=True).stdout.splitlines()
        self.assertEqual([x.startswith("-- ") for x in out], [True, True, False, False, True])

    def test_roles_are_proven_without_passwords(self):
        sql = SB.inventory_sql()
        self.assertIn("FROM pg_roles", sql)                   # a hosted project's postgres user can read it
        self.assertNotIn("pg_authid", sql)
        self.assertNotIn("rolpassword", sql)
        self.assertIn("supabase_.*", sql)                     # reserved roles are the engine's, never compared
        src = {"roles": {"roles": {"app_ro": "login=true", "etl": "login=false"}, "memberships": ["authenticated>app_ro admin=false"],
                         "settings": ["app_ro/* {statement_timeout=5s}"], "login_roles": ["app_ro"]}}
        same = SB.inventory_checks(src, src)
        self.assertIs(same["roles_equal"], True)
        self.assertEqual(same["login_roles_without_password"], ["app_ro"])   # told, not hidden: no password travels
        lost = {"roles": {**src["roles"], "roles": {"app_ro": "login=true"}}}
        self.assertEqual(SB.inventory_checks(src, lost)["missing_roles"], ["etl"])
        self.assertIs(SB.inventory_checks(src, lost)["roles_equal"], False)
        changed = {"roles": {**src["roles"], "memberships": []}}
        self.assertIs(SB.inventory_checks(src, changed)["roles_equal"], False)
        extra = {"roles": {**src["roles"], "roles": {**src["roles"]["roles"], "image_role": "x"}}}
        self.assertIs(SB.inventory_checks(src, extra)["roles_equal"], True)     # listed, not failed
        self.assertEqual(SB.inventory_checks(src, extra)["extra_roles"], ["image_role"])
        self.assertIsNone(SB.inventory_checks({}, src)["roles_equal"])          # an older backup recorded none

    def test_plane_fingerprint_definition_names_every_section(self):
        d = SB.fp_definition()
        self.assertEqual(set(d["schema"]), {*SB.schema_sections(), "additions"})
        self.assertEqual(d, SB.fp_definition())                                  # deterministic


class StorageEgressPublic(unittest.TestCase):
    svc = {"name": "mx", "container": "paas-svc-mx", "network": "paas-svc-mx", "subnet": "172.30.240.0/24", "ip": "172.30.240.10",
           "components": ["egress", "auth", "rest", "storage", "gw", "tls"], "egress_allow": ["www.example.com:443"],
           "public": {"host": "api.example.com", "paths": ["auth", "storage-signed"]}}

    def test_storage_rows_travel_only_with_a_storage_component(self):
        self.assertIn("storage", SB.dump_env_for("data")["EXCLUDED_SCHEMAS"].split("|"))
        self.assertNotIn("storage", SB.dump_env_for("data", storage=True)["EXCLUDED_SCHEMAS"].split("|"))
        self.assertIn("storage.migrations", SB.DATA_EXCLUDED_TABLES)            # Storage writes its own ledger
        self.assertIn("'storage'", SB.data_scope_sql().split("AND (n.nspname, c.relname)")[0])
        self.assertNotIn("'storage'", SB.data_scope_sql(storage=True).split("AND (n.nspname, c.relname)")[0])
        self.assertFalse(SB._carried_schema("storage"))
        self.assertTrue(SB._carried_schema("storage", storage=True))

    def test_storage_role_has_its_own_password_only_with_storage(self):
        self.assertNotIn("supabase_storage_admin", SB.role_secrets(comps=["auth", "rest", "gw", "tls"]))
        self.assertIn("supabase_storage_admin", SB.role_secrets(self.svc))

    def test_object_paths_follow_the_file_backend_and_never_escape(self):
        self.assertEqual(SB.object_relpath({"bucket": "docs", "name": "a/b c.pdf", "version": "v1"}), "stub/stub/docs/a/b c.pdf/v1")
        self.assertEqual(SB.object_relpath({"bucket": "docs", "name": "x.pdf", "version": None}), "stub/stub/docs/x.pdf")
        for name in ("../x", "a/../../x", "/abs", "a//b", "a/./b", "nul\x00"):
            with self.assertRaises(SB.SupabaseError, msg=name):
                SB.object_relpath({"bucket": "docs", "name": name, "version": "v"})

    def test_a_link_in_the_volume_takes_no_object_and_no_rights_outside(self):
        """Storage runs while an import fills its volume, and the volume is its own. Root looked for links first and wrote by name then: what was put in the
        place of its file meanwhile got 0644 and the container's account, whatever it pointed at on the host (R15-130)."""
        import io
        import os
        with tempfile.TemporaryDirectory() as d:
            root, outside, victim = Path(d, "volume"), Path(d, "etc"), Path(d, "etc", "host.key")
            outside.mkdir()
            (root / "stub/stub").mkdir(parents=True)
            victim.write_text("closed")
            os.chmod(victim, 0o600)

            class Swap(io.BytesIO):                                    # the component, at the moment the object arrives
                def read(self, n=-1):
                    for f in (root / "stub/stub/b").glob(".paas-*"):
                        if not f.is_symlink():
                            f.unlink()
                            f.symlink_to(victim)
                    return super().read(n)

            with contextlib.suppress(OSError):
                SB.write_object(root, "stub/stub/b/n.pdf", Swap(b"%PDF-1"), os.getuid(), {"mimetype": "application/pdf"})
            self.assertEqual((victim.read_text(), victim.stat().st_mode & 0o777, os.listxattr(victim)), ("closed", 0o600, []))
            (root / "stub/stub/c").symlink_to(outside)
            (root / "stub/stub/f").write_text("a file")
            for at in ("c", "c/below", "f"):
                with self.assertRaises(SB.SupabaseError, msg=at):
                    SB.write_object(root, f"stub/stub/{at}/n.pdf", io.BytesIO(b"x"), os.getuid(), {})
            for rel in ("../etc/x", "stub/../../etc/x", "/etc/x", "stub//x", "a\x00b"):
                with self.assertRaises(SB.SupabaseError, msg=rel):
                    SB.write_object(root, rel, io.BytesIO(b"x"), os.getuid(), {})
            self.assertEqual([x.name for x in outside.iterdir()], ["host.key"])

    def test_written_object_carries_storage_metadata(self):
        import io
        import os
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            sha, n = SB.write_object(root, "stub/stub/b/n.pdf/v1", io.BytesIO(b"%PDF-1"), os.getuid(),
                                     {"mimetype": "application/pdf", "cache_control": "max-age=3600"})
            f = root / "stub/stub/b/n.pdf/v1"
            self.assertEqual(f.read_bytes(), b"%PDF-1")
            self.assertEqual(n, 6)
            self.assertEqual(os.getxattr(f, "user.supabase.content-type"), b"application/pdf")
            self.assertEqual(os.getxattr(f, "user.supabase.cache-control"), b"max-age=3600")
            self.assertEqual([x.name for x in f.parent.iterdir()], ["v1"])                    # no temp file left
            ok = SB.check_files(root, [{"bucket": "b", "name": "n.pdf", "version": "v1", "size": 6, "mimetype": "application/pdf"}])
            self.assertTrue(ok["complete"])
            bad = SB.check_files(root, [{"bucket": "b", "name": "n.pdf", "version": "v1", "size": 7, "mimetype": "application/pdf"},
                                        {"bucket": "b", "name": "gone.pdf", "version": "v1", "size": 1}])
            self.assertFalse(bad["complete"])
            self.assertEqual(len(bad["problems"]), 2)

    def test_the_key_of_a_project_on_this_server_does_not_leave_through_a_proxy(self):
        """With http_proxy in root's environment the import asked both planes' Storage through that proxy: no file came, and the proxy read the service key of
        each (R15-132). A hosted project is asked as the environment says."""
        import os
        asked = {"here": [], "proxy": []}

        def server(name, code, body):
            class H(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    asked[name].append((self.path, self.headers.get("apikey") or self.headers.get("Authorization")))
                    self.send_response(code)
                    self.send_header("Content-Type", "application/pdf")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

                def log_message(self, *a):
                    pass
            s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
            t = threading.Thread(target=s.serve_forever, kwargs={"poll_interval": .02}, daemon=True)
            t.start()
            self.addCleanup(t.join)
            self.addCleanup(s.server_close)
            self.addCleanup(s.shutdown)
            return s.server_address[1]
        here, proxy = server("here", 200, b"%PDF-1"), f"http://127.0.0.1:{server('proxy', 405, b'')}"
        ctx, obj = types.SimpleNamespace(host_uid=lambda u: os.getuid()), {"bucket": "b", "name": "n.pdf", "version": "v1", "size": 6, "mimetype": "application/pdf"}
        env = {**{k: proxy for k in ("http_proxy", "HTTP_PROXY", "all_proxy")}, "no_proxy": "", "NO_PROXY": ""}
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, env), mock.patch.object(SB, "storage_root", lambda p, svc: Path(d)), \
                mock.patch.object(SB, "component_ip", lambda svc, comp: "127.0.0.1"), mock.patch.object(SB, "keys_of", lambda *a: {"service_role_key": "of-the-new"}), \
                mock.patch.dict(SB.COMPONENTS, {"storage": {**SB.COMPONENTS["storage"], "port": here}}):
            for at in ("127.0.0.1", "localhost"):
                got = SB.copy_objects(None, ctx, self.svc, {"url": f"http://{at}:{here}", "key": "of-the-old"}, [obj])
                self.assertEqual((got["copied"], got["problems"]), (1, []), at)
            self.assertTrue(SB.prove_objects(None, None, ctx, self.svc, [obj], got["_sha256"])["identical"])
            self.assertEqual((asked["proxy"], [k for _, k in asked["here"]]), ([], ["of-the-old"] * 2 + ["Bearer of-the-new"]))
            SB.copy_objects(None, ctx, self.svc, {"url": "http://abc.supabase.example", "key": "of-the-old"}, [obj])
            self.assertEqual(asked["proxy"], [("http://abc.supabase.example/storage/v1/object/authenticated/b/n.pdf", "of-the-old")])

    def test_egress_allows_only_the_list_and_refuses_the_rest(self):
        cfg = json.loads(SB.render_egress(self.svc))
        vh = cfg["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]["route_config"]["virtual_hosts"]
        self.assertEqual(vh[0]["domains"], ["www.example.com:443"])
        self.assertEqual(vh[-1]["domains"], ["*"])
        self.assertTrue(all("direct_response" in r and r["direct_response"]["status"] == 403 for r in vh[-1]["routes"]))
        empty = json.loads(SB.render_egress({**self.svc, "egress_allow": []}))
        vh = empty["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]["route_config"]["virtual_hosts"]
        self.assertEqual([v["name"] for v in vh], ["refused"])
        self.assertEqual(SB.egress_allow({"egress_allow": ["ok.example.com:443", "10.0.0.1:443", "x:22", "*.example.com:443"]}),
                         ["ok.example.com:443"])

    def test_engine_and_storage_go_out_only_through_the_proxy(self):
        env = SB.proxy_env(self.svc)
        self.assertEqual(env["https_proxy"], "http://172.30.240.16:3128")
        self.assertIn("172.30.240.0/24", env["no_proxy"])
        self.assertEqual(SB.proxy_env({**self.svc, "components": ["rest", "gw", "tls"]}), {})
        from types import SimpleNamespace as NS
        p = NS(parse_size=FakeP.parse_size)
        args = SB.engine_args(p, {**self.svc, "memory": "1g", "cpus": 1, "container": "c", "volume": "v"}, 512 << 20)
        self.assertIn("https_proxy=http://172.30.240.16:3128", args)
        drill = SB.engine_args(p, {**self.svc, "memory": "1g", "cpus": 1, "container": "c", "volume": "v"}, 512 << 20,
                               name="drill", network="none", vols={"data": "d", "config": "c"})
        self.assertFalse(any("proxy" in a for a in drill))               # a drill copy has no way out at all

    def test_public_name_reaches_auth_storage_and_the_gateway(self):
        self.assertEqual(SB.public_url(self.svc), "https://api.example.com")
        self.assertEqual(SB.auth_env(self.svc)["API_EXTERNAL_URL"], "https://api.example.com/auth/v1")
        self.assertEqual(SB.storage_env(self.svc)["STORAGE_PUBLIC_URL"], "https://api.example.com")
        c = SB.render_caddyfile(self.svc)
        self.assertIn("https://api.example.com {\n\ttls internal", c)
        self.assertEqual(SB.public_url({**self.svc, "public": {"host": "bad host"}}), "https://172.30.240.14")
        out = SB.render_cds(self.svc)
        self.assertIn("address: 172.30.240.15\n", out)                    # storage cluster now points at the part

    def test_plane_options_are_validated(self):
        o = S.supabase_options({"egress_allow": ["a.example.com:443"], "public": {"host": "api.example.com"}},
                               ["egress", "rest", "gw", "tls"])
        self.assertEqual(o["public"]["paths"], SB.PUBLIC_PATHS_DEFAULT)
        for bad in ({"egress_allow": ["a.example.com:443"]},                     # no egress component
                    {"public": {"host": "api.example.com", "paths": ["everything"]}},
                    {"public": {"host": "not a host"}}):
            with self.assertRaises(S.ServiceError):
                S.supabase_options(bad, ["rest", "gw", "tls"])

    def test_vault_travels_reencrypted_and_is_proven_by_digest(self):
        self.assertIn("vault.create_secret", SB.DUMP_VAULT_SH)
        self.assertIn("SET TRANSACTION SNAPSHOT", SB.DUMP_VAULT_SH)
        self.assertIn("cannot be decrypted", SB.DUMP_VAULT_SH)
        self.assertGreater(SB.RESTORE_ORDER.index("vault"), SB.RESTORE_ORDER.index("data"))
        self.assertIn("vault_digest", SB.inventory_sql(SB.INVENTORY_RELATIONS))
        a = {"vault_secrets": 2, "vault_digest": "x"}
        self.assertFalse(SB.inventory_checks(a, {"vault_secrets": 2, "vault_digest": "y"})["counts_equal"])
        self.assertTrue(SB.inventory_checks(a, dict(a))["counts_equal"])
        self.assertTrue(SB.inventory_checks({"vault_secrets": 0}, {"vault_secrets": 0})["counts_equal"])   # older records

    def test_source_api_url_comes_from_the_pooler_user(self):
        self.assertEqual(SB.source_api_url({"PGUSER": "postgres.ygweviitvzrgswmvztpy"}), "https://ygweviitvzrgswmvztpy.supabase.co")
        self.assertIsNone(SB.source_api_url({"PGUSER": "postgres"}))
        self.assertEqual(SB.source_api_url({"PGUSER": "paas_export_a1.abcdefghij0123456789"}), "https://abcdefghij0123456789.supabase.co")
        self.assertEqual(SB._key_headers("sb_secret_x"), {"apikey": "sb_secret_x"})

    def test_scram_verifier_matches_postgresql(self):
        # PostgreSQL 17 stored this for the password "pencil" (CREATE ROLE ... PASSWORD 'pencil', read from pg_authid)
        want = ("SCRAM-SHA-256$4096:rZA0w6gbg0Dd2AwfX6c5Cg==$8DWVhYd6CqSiYoma6OYPl4CFyNmcG/N69+3RUBLsLFc="
                ":0npKEPs/EkhSt0Q3JqKyi6HKprE9gZgFQskLTtz02pM=")
        import base64
        self.assertEqual(SB.scram_verifier("pencil", base64.b64decode("rZA0w6gbg0Dd2AwfX6c5Cg==")), want)
        self.assertNotEqual(SB.scram_verifier("pencil"), SB.scram_verifier("pencil"))     # a fresh salt each time

    def test_import_login_sql_is_read_only_and_carries_no_password(self):
        v = SB.scram_verifier("x" * 40)
        sql = SB.import_login_sql("paas_export_ab12", v, "2026-12-04T03:00:00Z")
        c, d = sql["create_sql"], sql["drop_sql"]
        self.assertIn("VALID UNTIL '2026-12-04T03:00:00Z'", c)
        self.assertIn("GRANT pg_read_all_data TO paas_export_ab12", c)
        self.assertIn("BYPASSRLS", c)
        self.assertNotIn("x" * 40, c)
        for forbidden in ("SUPERUSER", "CREATEROLE", "pg_write_all_data", "GRANT postgres", "REPLICATION"):
            self.assertNotIn(forbidden, c)
        self.assertIn("DROP ROLE paas_export_ab12", d)
        self.assertIn("REVOKE pg_read_all_data FROM paas_export_ab12", d)
        for bad in (("app", v, "2026-12-04T03:00:00Z"), ("paas_export_ab12", "md5abc", "2026-12-04T03:00:00Z"),
                    ("paas_export_ab12", v, "2026'; DROP")):
            with self.assertRaises(SB.SupabaseError):
                SB.import_login_sql(*bad)

    def test_import_login_writes_a_root_only_url_and_never_returns_the_password(self):
        import tempfile, stat
        from pathlib import Path
        events = []

        class Ctx:
            actor = "test"

            def event(self, *a, **k):
                events.append((a, k))
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "import"
            res = SB.import_login(None, Ctx(), "mx", "aws-1-eu-central-1.pooler.supabase.com", "abcdefghij0123456789",
                                  hours=2, out_dir=out)
            url = (out / "mx.url").read_text()
            self.assertEqual(stat.S_IMODE((out / "mx.url").stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o700)
            conn = SB.parse_pg_url(url)
            self.assertEqual(conn["PGUSER"], res["role"] + ".abcdefghij0123456789")
            self.assertEqual(conn["PGPORT"], "5432")
            self.assertNotIn(conn["PGPASSWORD"], json.dumps(res))
            self.assertNotIn(conn["PGPASSWORD"], json.dumps(events))
            self.assertIsNone(SB.source_dump_role(conn))
            self.assertEqual(SB.source_api_url(conn), "https://abcdefghij0123456789.supabase.co")
        for host, ref, hours in (("db.example.com", "abcdefghij0123456789", 2), ("aws-1-x.pooler.supabase.com", "short", 2),
                                 ("aws-1-x.pooler.supabase.com", "abcdefghij0123456789", 48)):
            with self.assertRaises(SB.SupabaseError):
                SB.import_login(None, Ctx(), "mx", host, ref, hours=hours, out_dir=Path("/nonexistent/never"))

    def test_a_read_only_export_role_dumps_as_itself_and_is_never_carried(self):
        self.assertEqual(SB.source_dump_role({"PGUSER": "postgres.abcdefghij0123456789"}), "postgres")
        self.assertEqual(SB.source_dump_role({"PGUSER": "postgres"}), "postgres")
        self.assertIsNone(SB.source_dump_role({"PGUSER": "paas_export_a1.abcdefghij0123456789"}))
        for bad in ("app_user.abcdefghij0123456789", "paas_export_", "Paas_export_x", "paas_export_x;drop"):
            with self.assertRaises(SB.SupabaseError):
                SB.source_dump_role({"PGUSER": bad})
        # the dump switches role only when it was asked to
        for script in (SB.DUMP_SCHEMA_SH, SB.DUMP_DATA_SH, SB.DUMP_ROLES_SH):
            self.assertIn('${DUMP_ROLE:+--role "$DUMP_ROLE"}', script)
            self.assertNotIn("--role postgres", script)
        self.assertIn("DUMP_ROLE=postgres", SB._dump_cmd("schema", ["docker", "exec", "c1"], None))
        self.assertNotIn("DUMP_ROLE=postgres", " ".join(SB._dump_cmd("schema", ["docker", "exec", "c1"], None, role=None)))
        # its CREATE ROLE, its grants and its pg_roles row are reserved: not in the roles dump, not in the comparison
        import re
        reserved = "^(" + "|".join(SB.RESERVED_ROLES) + ")$"
        self.assertRegex("paas_export_a1", reserved)
        self.assertNotRegex("paas_exporter", reserved)
        self.assertIn("paas_export_", SB.inventory_sql(SB.INVENTORY_RELATIONS))
        self.assertTrue(re.fullmatch(SB.EXPORT_ROLE_RE, "paas_export_a1"))
        self.assertIn("Authorization", SB._key_headers("a.b.c"))


class ImportScratchCleanup(unittest.TestCase):
    """The import's scratch volume holds plain-text dumps: it goes away even when the import fails."""

    def setUp(self):
        import test_making
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.ctx = types.SimpleNamespace(state=Path(d.name) / "paas", p={"ledger_dir": d.name + "/ledger"})
        self.p, self.seen = test_making.Engine(), []

    def run_import(self, act, **kw):
        def fake(S_, p, ctx, svc, url, dry_run, accept, network, scratch, source_api=None):
            self.seen.append((scratch, making.unfinished(self.ctx, "import", "x")["volumes"]))
            p.volumes.add(scratch)
            return act()
        with mock.patch.object(SB, "_import_hosted", fake):
            return SB.import_hosted(S, self.p, self.ctx, {"kind": "supabase", "name": "x"}, "postgresql://u@h/db", **kw)

    def test_removed_on_failure(self):
        def boom():
            raise SB.SupabaseError("restore failed")
        with self.assertRaises(SB.SupabaseError):
            self.run_import(boom)
        self.assertEqual((self.p.volumes, making.unfinished(self.ctx, "import", "x")), (set(), None))

    def test_the_dumps_go_into_that_volume(self):
        """0.26 made its name before the import and lost it again on the way: every import ended with "None"."""
        one = types.SimpleNamespace(q=lambda *a, **k: "0", close=lambda: None)

        def made(p, name):
            raise SB.SupabaseError(f"into {name}")
        import resticcmd
        with mock.patch.multiple(SB, Session=lambda *a, **k: one, local_session=lambda *a: one, inventory=lambda s: {}, scratch_volume=made), \
                mock.patch.object(resticcmd, "ensure_repository") as repository, \
                self.assertRaisesRegex(SB.SupabaseError, "into paas-import-x-[0-9a-f]{6}"):
            self.p.backup_env = lambda ctx: {"RESTIC_REPOSITORY": "r"}
            SB.import_hosted(S, self.p, self.ctx, {"kind": "supabase", "name": "x", "container": "c"}, "postgresql://postgres:p@h/db")
        # R14-59: on a new server, or on the first of a month, an import is what uses the repository first
        self.assertEqual(repository.call_args.args[1]["RESTIC_REPOSITORY"], "r")

    def test_written_down_before_it_is_there(self):
        """A kill leaves the note, and every reconcile reads it (test_making.Sweep)."""
        self.assertEqual(self.run_import(lambda: {"ok": True}, dry_run=True), {"ok": True})
        (scratch, noted), = self.seen
        self.assertEqual(noted, [scratch])
        self.assertRegex(scratch, r"paas-import-x-[0-9a-f]{6}")
        self.assertEqual(self.p.volumes, set())


if __name__ == "__main__":
    unittest.main()


class PublicNameOptions(unittest.TestCase):
    comps = ["auth", "rest", "storage", "gw", "tls"]

    def test_public_name_must_sit_under_an_allowed_domain(self):
        ok = S.supabase_options({"public": {"host": "api.shop.test"}}, self.comps, ["shop.test"])
        self.assertEqual(ok["public"], {"host": "api.shop.test", "paths": SB.PUBLIC_PATHS_DEFAULT})
        for host in ("shop.test", "api.other.test", "api.shop.test.evil.test"):
            with self.assertRaises(S.ServiceError):
                S.supabase_options({"public": {"host": host}}, self.comps, ["shop.test"])

    def test_public_name_needs_the_gateway_and_known_path_sets(self):
        with self.assertRaises(S.ServiceError):
            S.supabase_options({"public": {"host": "api.shop.test"}}, ["auth", "rest", "tls"], ["shop.test"])
        with self.assertRaises(S.ServiceError):
            S.supabase_options({"public": {"host": "api.shop.test", "paths": ["pg"]}}, self.comps, ["shop.test"])


class AuthLinks(unittest.TestCase):
    """Where Auth's e-mail links land: a plane defaulted to https://localhost with no way to change it, so an
    invitation from the app pointed to localhost."""
    def test_site_url_and_redirects_reach_auth(self):
        a = SB.auth_options("https://www.example.com/", ["https://www.example.com/**", "https://*.example.com"])
        env = SB.auth_env({"name": "x", "auth": a, "public": {"host": "api.example.com"}})
        self.assertEqual(env["GOTRUE_SITE_URL"], "https://www.example.com")
        self.assertEqual(env["GOTRUE_URI_ALLOW_LIST"], "https://www.example.com/**,https://*.example.com")

    def test_one_setting_keeps_the_other(self):
        a = SB.auth_options(None, ["https://a.example.com/**"], {"site_url": "https://example.com"})
        self.assertEqual(a, {"site_url": "https://example.com", "uri_allow_list": "https://a.example.com/**"})

    def test_refused(self):
        for bad in ("http://example.com", "https://user:pw@example.com", "https://example.com/?a=1", "https://example.com/#x",
                    "javascript:alert(1)"):
            with self.assertRaises(SB.SupabaseError, msg=bad):
                SB.auth_options(bad, None)
        for bad in (["http://example.com"], ["https://example.com/a,b"], ["https://example.com ok"]):
            with self.assertRaises(SB.SupabaseError, msg=str(bad)):
                SB.auth_options(None, bad)

    def test_default_stays_localhost(self):
        self.assertEqual(SB.auth_env({"name": "x", "public": {"host": "api.example.com"}})["GOTRUE_SITE_URL"], "https://localhost")


class DrillProofLevels(unittest.TestCase):
    def res(self, vault=("a", "a"), n=(2, 2), files=None):
        inv = {"counts": {"vault_secrets": list(n), "vault_digest": list(vault)}, "counts_equal": True,
               "cron_jobs_equal": True, "roles_equal": True}
        c = {"database": "postgres", "format": "supabase", "proof": "content", "inventory": inv}
        if files is not None:
            c["files"] = files
        return {"ok": True, "checks": [c]}

    def test_vault_and_files_are_named_only_when_proved(self):
        lv = S.proof_levels(self.res(files={"objects": 3, "complete": True}))
        self.assertIn("vault", lv)
        self.assertIn("files", lv)
        self.assertNotIn("vault", S.proof_levels(self.res(vault=("a", "b"))))
        self.assertNotIn("vault", S.proof_levels(self.res(n=(0, 0))))           # nothing to prove
        self.assertNotIn("files", S.proof_levels(self.res(files={"objects": 3, "complete": False})))
        self.assertNotIn("files", S.proof_levels(self.res(files={"objects": 0, "complete": True})))


class FunctionsPart(unittest.TestCase):
    svc = {"name": "x", "network": "paas-svc-x", "subnet": "172.30.240.0/24", "container": "paas-svc-x", "volume": "paas-svc-x-data",
           "components": ["egress", "auth", "rest", "storage", "functions", "gw", "tls"], "egress_allow": ["a.example.com:443"],
           "public": {"host": "api.shop.test", "paths": ["auth"], "subnet": "172.30.239.0/24"},
           "edge_functions": {"job": {"sha256": "ab" * 32, "entrypoint": "file:///src/f/job/index.ts", "verify_jwt": False,
                                      "env": {"JOB_SECRET": {"vault": "job_secret"}}},
                              "../bad": {"sha256": "x", "entrypoint": "file:///x.ts"}}}

    def test_router_config_lists_only_valid_functions_and_no_secrets(self):
        conf = SB.functions_conf(self.svc)["functions"]
        self.assertEqual(list(conf), ["job"])
        self.assertEqual(conf["job"]["verify_jwt"], False)
        self.assertNotIn("env", conf["job"])

    def test_functions_part_runs_read_only_with_bundles_mounted_read_only(self):
        a = SB.component_args(None, type("C", (), {"run": Path("/run/paas")})(), self.svc, "functions", 256 * 2**20)
        self.assertIn("--read-only", a)
        self.assertIn(f"paas-svc-x-functions:{SB.FUNCTIONS_DIR}:ro", a)
        self.assertIn("/run/paas/svc/x/functions:/etc/paas-functions:ro", a)
        self.assertEqual(a[a.index("--user") + 1], "10207:10207")
        env = [a[i + 1] for i, x in enumerate(a) if x == "-e"]
        no = next(e for e in env if e.startswith("NO_PROXY="))
        self.assertIn("172.30.240.13", no)          # the gateway is never reached through the egress proxy
        self.assertIn("api.shop.test", no)

    def test_gateway_dials_the_functions_part(self):
        self.assertIn("address: 172.30.240.17", SB.render_cds(self.svc))

    def test_engine_resolves_its_public_name_inside_and_trusts_the_plane_ca(self):
        a = SB.engine_args(FakeP, {**self.svc, "ip": "172.30.240.10", "volume": "v", "cpus": 1}, 512 * 2**20, certs="/run/paas/svc/x/engine-certs")
        self.assertEqual(a[a.index("--add-host") + 1], "api.shop.test:172.30.240.14")
        self.assertIn("/run/paas/svc/x/engine-certs:/etc/ssl/certs:ro", a)
        drill = SB.engine_args(FakeP, {**self.svc, "ip": "172.30.240.10", "volume": "v", "cpus": 1}, 512 * 2**20, name="d", network="none",
                               certs="/run/paas/svc/x/engine-certs")
        self.assertNotIn("--add-host", drill)       # drill copies have no way out at all

    def test_router_marks_its_own_answers_and_checks_digests(self):
        import supabase_functions as F
        self.assertIn('"x-paas-router": "1"', F.ROUTER_TS)
        self.assertIn('crypto.subtle.digest("SHA-256"', F.ROUTER_TS)
        self.assertNotRegex(F.ROUTER_TS, r"import\s.*https?://")      # the router never downloads code

    def test_a_function_that_asks_for_a_token_is_called_with_one(self):
        """R14-58: called without one, the answer was the router's 401, and every function with the default setting was
        reported as not started."""
        class Router(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                ok = self.headers.get("Authorization") == "Bearer the-anon-token"
                self.send_response(204 if ok else 401)
                if not ok:
                    self.send_header("x-paas-router", "1")
                self.end_headers()

            def log_message(self, *_a):
                pass
        srv = http.server.HTTPServer(("127.0.0.1", 0), Router)
        self.addCleanup(srv.server_close)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        port = {**SB.COMPONENTS["functions"], "port": srv.server_port}
        with mock.patch.object(SB, "component_ip", return_value="127.0.0.1"), mock.patch.dict(SB.COMPONENTS, {"functions": port}):
            self.assertEqual(SB.probe_function(self.svc, "job", "the-anon-token"), {"booted": True, "status": 204})
            self.assertEqual(SB.probe_function(self.svc, "job", "another")["booted"], False)


class AuthMailRelay(unittest.TestCase):
    """Auth ran the no-op mailer on every plane, so an app's admin invitation (auth.admin.inviteUserByEmail)
    "succeeded" while no e-mail ever left. A relay is reached only through the egress part, by its real name."""
    relay = {"host": "smtp.example.net", "port": 465, "user": "mailer", "from": "info@shop.test", "sender_name": "Shop"}
    svc = {"name": "x", "network": "paas-svc-x", "subnet": "172.30.240.0/24", "container": "paas-svc-x",
           "components": ["egress", "auth", "rest", "gw", "tls"], "egress_allow": [],
           "auth": {"site_url": "https://www.shop.test", "smtp": relay}}

    def test_egress_carries_one_fixed_tcp_route_to_the_relay(self):
        cfg = json.loads(SB.render_egress(self.svc))["static_resources"]
        smtp = next(x for x in cfg["listeners"] if x["name"] == "smtp")
        self.assertEqual(smtp["address"]["socket_address"]["port_value"], 465)
        tcp = smtp["filter_chains"][0]["filters"][0]
        self.assertEqual(tcp["name"], "envoy.filters.network.tcp_proxy")
        self.assertEqual(tcp["typed_config"]["cluster"], "smtp")
        c = next(x for x in cfg["clusters"] if x["name"] == "smtp")
        self.assertEqual(c["dns_lookup_family"], "V4_ONLY")
        self.assertEqual(c["load_assignment"]["endpoints"][0]["lb_endpoints"][0]["endpoint"]["address"]["socket_address"],
                         {"address": "smtp.example.net", "port_value": 465})
        plain = json.loads(SB.render_egress({**self.svc, "auth": {}}))["static_resources"]
        self.assertEqual([x["name"] for x in plain["listeners"]], ["egress"])
        self.assertEqual([x["name"] for x in plain["clusters"]], ["out"])

    def test_auth_gets_the_settings_and_resolves_the_relay_to_egress(self):
        env = SB.auth_env(self.svc)
        self.assertEqual((env["GOTRUE_SMTP_HOST"], env["GOTRUE_SMTP_PORT"], env["GOTRUE_SMTP_ADMIN_EMAIL"],
                          env["GOTRUE_SMTP_SENDER_NAME"]), ("smtp.example.net", "465", "info@shop.test", "Shop"))
        self.assertNotIn("GOTRUE_SMTP_PASS", env)                       # the password is a tmpfs file only
        a = SB.component_args(None, type("C", (), {"run": Path("/run/paas")})(), self.svc, "auth", 128 * 2**20)
        self.assertEqual(a[a.index("--add-host") + 1], "smtp.example.net:172.30.240.16")
        self.assertIn("GOTRUE_SMTP_PASS", a[-1])
        self.assertNotIn("--add-host", SB.component_args(None, type("C", (), {"run": Path("/run/paas")})(),
                                                         {**self.svc, "auth": {}}, "auth", 128 * 2**20))
        # without the egress part there is no way out: the no-op mailer stays
        self.assertFalse(any(k.startswith("GOTRUE_SMTP") for k in SB.auth_env({**self.svc, "components": ["auth", "rest"]})))

    def test_settings_are_validated_and_merged(self):
        cur = SB.smtp_options("SMTP.Example.net:587", "mailer", "info@shop.test", None)
        self.assertEqual(cur, {"host": "smtp.example.net", "port": 587, "user": "mailer", "from": "info@shop.test"})
        self.assertEqual(SB.smtp_options(None, None, None, "Shop", cur)["sender_name"], "Shop")
        for relay in ("smtp.example.net:25", "smtp.example.net:2465", "10.0.0.1:465", "localhost:465", "smtp.example.net"):
            with self.assertRaises(SB.SupabaseError, msg=relay):
                SB.smtp_options(relay, "mailer", "info@shop.test", None)
        for sender in ("info", "a b@shop.test", "x@shop.test\nBcc: y@evil.test"):
            with self.assertRaises(SB.SupabaseError, msg=sender):
                SB.smtp_options("smtp.example.net:465", "mailer", sender, None)
        for name in ('Shop" <x@evil.test>', "Shop\r\nBcc: y", "a,b"):
            with self.assertRaises(SB.SupabaseError, msg=name):
                SB.smtp_options("smtp.example.net:465", "mailer", "info@shop.test", name)
        with self.assertRaises(SB.SupabaseError):
            SB.smtp_options("smtp.example.net:465", None, None, None)      # user and sender missing

    def test_missing_sealed_password_is_named(self):
        with tempfile.TemporaryDirectory() as t:
            S_ = type("S", (), {"secret_dir": staticmethod(lambda ctx: Path(t))})
            with self.assertRaisesRegex(SB.SupabaseError, "sealed password is missing"):
                SB.smtp_password(S_, None, None, self.svc)


class ConfigureMailRelay(unittest.TestCase):
    PW = "re_test_not_a_real_key_0123456789"

    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.addCleanup(self.t.cleanup)
        root = Path(self.t.name)
        self.events, self.started = [], []
        svc = {"name": "x", "kind": "supabase", "network": "paas-svc-x", "subnet": "172.30.240.0/24", "container": "paas-svc-x",
               "components": ["egress", "auth", "rest", "gw", "tls"], "egress_allow": [], "auth": {"site_url": "https://www.shop.test"}}
        (root / "state" / "services" / "x").mkdir(parents=True)
        (root / "state" / "services" / "x" / "service.json").write_text(json.dumps(full(svc)))
        events = self.events

        class Ctx:
            state = root / "state"
            p = {"age_identity": str(root / "etc" / "keys" / "host.age"), "domain": "shop.test"}

            @staticmethod
            def event(kind, **kv):
                events.append((kind, kv))
        self.ctx = Ctx
        self.p = type("P", (), {"run": lambda self, a, check=True, **k: None, "flocked": staticmethod(__import__("pctl").flocked),
                                "write_atomic": lambda self, path, text, mode=0o600, **k: Path(path).write_text(text)})()
        self.sealed = root / "etc" / "services" / "x" / SB.SMTP_PASSWORD_FILE
        seal = lambda p, ctx, path, value: (path.parent.mkdir(parents=True, exist_ok=True), path.write_text("sealed:" + value))  # noqa: E731
        patches = [mock.patch.object(S, "_seal", seal), mock.patch.object(SB, "stop_components", lambda p, svc, comps: None),
                   mock.patch.object(SB, "start_components", lambda S_, p, ctx, svc, only=None: self.started.append(list(only)))]
        for m in patches:
            m.start()
            self.addCleanup(m.stop)

    def configure(self, **kw):
        return S.configure(self.p, self.ctx, "x", **kw)

    def saved(self):
        return (Path(self.ctx.state) / "services" / "x" / "service.json").read_text()

    def test_new_relay_needs_its_password_and_never_stores_it_in_the_record(self):
        smtp = {"relay": "smtp.example.net:465", "user": "mailer", "sender": "info@shop.test", "sender_name": "Shop"}
        with self.assertRaisesRegex(S.ServiceError, "needs its password"):
            self.configure(smtp=smtp)
        with mock.patch("hostclaims.owner", return_value="shop/production"), self.assertRaisesRegex(S.ServiceError, "already belongs to shop/production"):
            self.configure(public_host="api.shop.test")
        self.assertFalse(self.sealed.exists())
        out = self.configure(smtp=smtp, smtp_password=self.PW + "\n")
        self.assertEqual(out["recreated"], ["egress", "auth"])
        self.assertEqual(self.sealed.read_text(), "sealed:" + self.PW)
        self.assertEqual(json.loads(self.saved())["auth"]["smtp"]["from"], "info@shop.test")
        self.assertEqual(json.loads(self.saved())["auth"]["site_url"], "https://www.shop.test")     # kept
        self.assertNotIn(self.PW, self.saved())
        self.assertNotIn(self.PW, json.dumps(self.events))
        self.assertNotIn(self.PW, json.dumps(out))

    def test_password_rotation_alone_recreates_and_off_removes_everything(self):
        self.configure(smtp={"relay": "smtp.example.net:465", "user": "mailer", "sender": "info@shop.test"}, smtp_password=self.PW)
        out = self.configure(smtp_password="re_new_key_9876543210")
        self.assertEqual(out["recreated"], ["egress", "auth"])
        self.assertEqual(self.sealed.read_text(), "sealed:re_new_key_9876543210")
        self.assertEqual(self.configure(site_url="https://shop.test")["recreated"], ["auth"])   # relay untouched
        out = self.configure(smtp_off=True)
        self.assertEqual(out["recreated"], ["egress", "auth"])
        self.assertNotIn("smtp", json.loads(self.saved())["auth"])
        self.assertFalse(self.sealed.exists())
        self.assertEqual(self.configure(smtp_off=True)["recreated"], [])                         # nothing to remove

    def test_refused(self):
        with self.assertRaisesRegex(S.ServiceError, "cannot be combined"):
            self.configure(smtp_off=True, smtp_password=self.PW)
        with self.assertRaisesRegex(S.ServiceError, "printable"):
            self.configure(smtp={"relay": "smtp.example.net:465", "user": "mailer", "sender": "info@shop.test"},
                           smtp_password="two\nlines")
        svc = json.loads(self.saved())
        svc["components"] = ["auth", "rest", "gw", "tls"]
        (Path(self.ctx.state) / "services" / "x" / "service.json").write_text(json.dumps(full(svc)))
        with self.assertRaisesRegex(S.ServiceError, "auth and egress"):
            self.configure(smtp={"relay": "smtp.example.net:465", "user": "mailer", "sender": "info@shop.test"}, smtp_password=self.PW)
        self.assertFalse(self.sealed.exists())
