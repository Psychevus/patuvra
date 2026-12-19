"""Integration center against a local mock of GitHub, GHCR, Cloudflare, R2, Neon and Supabase.
Nothing leaves the machine: every provider base URL points at 127.0.0.1."""
import base64
import datetime as dt
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit, parse_qs

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
spec = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pctl)
import integrations as ig  # noqa: E402

STATE = {"r2_locked": True, "cf_can_unlock": False, "objects": {}, "locked_prefixes": None, "keys_seen": []}


def r2_locked(key: str) -> bool:
    """The bucket's lock rules: every object (r2_locked), or only those below locked_prefixes when it is set."""
    if STATE["locked_prefixes"] is not None:
        return any(key.startswith(p) for p in STATE["locked_prefixes"])
    return STATE["r2_locked"]


class Mock(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, code, obj=None, raw=None):
        body = raw if raw is not None else json.dumps(obj if obj is not None else {}).encode()
        self.send_response(code); self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)

    def auth(self):
        return self.headers.get("Authorization", "")

    def route(self, method):
        u = urlsplit(self.path); p = u.path; q = parse_qs(u.query)
        srv = self.server.kind
        if srv == "github":
            if p == "/app-manifests/goodcode123/conversions" and method == "POST":
                return self.reply(201, {"id": 42, "slug": "patuvra-test", "client_id": "Iv1.test", "pem": self.server.pem})
            if p.startswith("/app-manifests/"):
                return self.reply(404, {"message": "Not Found"})
            if p in ("/app", "/app/installations") or p.endswith("/access_tokens"):
                tok = self.auth().removeprefix("Bearer ")
                if not verify_jwt(tok, self.server.pub):
                    return self.reply(401, {"message": "bad jwt"})
                if p == "/app":
                    return self.reply(200, {"id": 42, "slug": "patuvra-test", "permissions": {"contents": "read", "metadata": "read", "actions": "read"}})
                if p == "/app/installations":
                    return self.reply(200, [{"id": 7, "account": {"login": "owner"}, "repository_selection": "selected",
                                             "permissions": {"contents": "read", "actions": "read", "metadata": "read"}}])
                return self.reply(201, {"token": "ghs_" + "x" * 40})
            if p == "/installation/repositories":
                return self.reply(200 if self.auth().startswith("Bearer ghs_") else 401, {"total_count": 3})
        if srv == "ghcr" and p == "/token":
            ok = self.auth() == "Basic " + base64.b64encode(b"bot:ghp_goodtoken").decode()
            return self.reply(200 if ok else 401, {"token": "registry-token"} if ok else {})
        if srv == "cloudflare":
            good = self.auth() == "Bearer cf-good-token"
            if p.endswith("/tokens/verify"):
                return self.reply(200 if good else 401, {"success": good, "result": {"status": "active"} if good else {}})
            if not good:
                return self.reply(403, {"success": False})
            if "/cfd_tunnel" in p or "/dns_records" in p:
                return self.reply(200, {"success": True, "result": []})
            if "/access/apps" in p:
                return self.reply(403, {"success": False})                  # token lacks Access
            if p.endswith("/lock"):
                return self.reply(200 if STATE["cf_can_unlock"] else 403, {"success": STATE["cf_can_unlock"]})
        if srv == "r2":
            if "Credential=r2key/" not in self.auth():
                return self.reply(403, raw=b"<Error>AccessDenied</Error>")
            key = p.split("/", 2)[2] if p.count("/") >= 2 else ""
            STATE["keys_seen"].append((method, p.split("/")[1], key))
            if method == "GET" and "list-type" in q:
                return self.reply(200, raw=b"<ListBucketResult/>")
            if method == "PUT":
                if key in STATE["objects"] and r2_locked(key):
                    return self.reply(409, raw=b"<Error>ObjectLockedByBucketPolicy</Error>")
                STATE["objects"][key] = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                return self.reply(200, raw=b"")
            if method == "DELETE":
                if r2_locked(key):
                    return self.reply(409, raw=b"<Error>ObjectLockedByBucketPolicy</Error>")
                STATE["objects"].pop(key, None)
                return self.reply(204, raw=b"")
            if method == "HEAD":
                return self.reply(200 if key in STATE["objects"] else 404, raw=b"")
        if srv == "neon":
            if self.auth() != "Bearer neon-good":
                return self.reply(401, {})
            if p == "/projects/proj-1":
                return self.reply(200, {"project": {"name": "shop", "region_id": "aws-eu-central-1", "pg_version": 17}})
            if p == "/projects/proj-1/branches":
                return self.reply(200, {"branches": [{"id": "br-main"}]})
        if srv == "supabase":
            if self.auth() != "Bearer sbp-good":
                return self.reply(401, {})
            if p.endswith("/health"):
                return self.reply(200, [{"name": "db", "status": "ACTIVE_HEALTHY"}, {"name": "pooler", "status": "ACTIVE_HEALTHY"}])
            if p.endswith("/pooler"):
                return self.reply(403, {"message": "forbidden", "missing_permissions": ["database_pooling_config_read"]})
        return self.reply(404, {"message": "not found"})

    def do_GET(self): self.route("GET")
    def do_POST(self): self.route("POST")
    def do_PUT(self): self.route("PUT")
    def do_DELETE(self): self.route("DELETE")
    def do_HEAD(self): self.route("HEAD")


def verify_jwt(tok: str, pub: str) -> bool:
    try:
        h, c, s = tok.split(".")
        claims = json.loads(base64.urlsafe_b64decode(c + "=="))
        if claims["exp"] - claims["iat"] > 660:
            return False
        with tempfile.NamedTemporaryFile("w") as pf, tempfile.NamedTemporaryFile("wb") as sf:
            pf.write(pub); pf.flush(); sf.write(base64.urlsafe_b64decode(s + "==")); sf.flush()
            return subprocess.run(["openssl", "dgst", "-sha256", "-verify", pf.name, "-signature", sf.name],
                                  input=f"{h}.{c}".encode(), capture_output=True).returncode == 0
    except Exception:
        return False


@unittest.skipUnless(shutil.which("age") and shutil.which("openssl"), "age and openssl required")
class TestIntegrations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        t = Path(cls.tmp.name)
        subprocess.run(["openssl", "genrsa", "-out", str(t / "app.pem"), "2048"], capture_output=True, check=True)
        pub = subprocess.run(["openssl", "rsa", "-in", str(t / "app.pem"), "-pubout"], capture_output=True, check=True).stdout.decode()
        cls.servers = []
        for kind in ("github", "ghcr", "cloudflare", "r2", "neon", "supabase"):
            srv = ThreadingHTTPServer(("127.0.0.1", 0), Mock); srv.kind = kind
            srv.pem, srv.pub = (t / "app.pem").read_text(), pub
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            cls.servers.append(srv)
            os.environ[f"PAAS_INTEGRATION_BASE_{kind.upper()}"] = f"http://127.0.0.1:{srv.server_address[1]}"
        cls.pem = (t / "app.pem").read_text()

    @classmethod
    def tearDownClass(cls):
        for s in cls.servers:
            s.shutdown()
            s.server_close()
        for k in list(os.environ):
            if k.startswith("PAAS_INTEGRATION_BASE_"):
                del os.environ[k]
        cls.tmp.cleanup()

    def setUp(self):
        self.t = Path(tempfile.mkdtemp(dir=self.tmp.name))
        keys = self.t / "keys"; keys.mkdir()
        subprocess.run(["age-keygen", "-o", str(keys / "host.agekey")], capture_output=True, check=True)
        rec = [l.split(": ")[1] for l in (keys / "host.agekey").read_text().splitlines() if l.startswith("# public key")][0]
        (keys / "host.recipient").write_text(rec + "\n")
        conf = self.t / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{self.t}/state"\nrun_dir = "{self.t}/run"\nage_identity = "{keys}/host.agekey"\n')
        self.ctx = pctl.Ctx(conf)
        ig.SECRET_DIR = self.t / "secrets"
        STATE.update(r2_locked=True, cf_can_unlock=False, objects={}, locked_prefixes=None, keys_seen=[])

    def feature(self, fid):
        return next(f for f in ig.overview(self.ctx)["features"] if f["id"] == fid)

    def test_github_manifest_exchange_and_jwt(self):
        m = ig.github_manifest("http://127.0.0.1:17070")
        self.assertEqual(m["default_permissions"], {"contents": "read", "metadata": "read", "actions": "read",
                                                   "deployments": "write"})
        self.assertEqual(m["redirect_url"], "http://127.0.0.1:17070/github-callback")
        with self.assertRaises(ValueError):
            ig.github_manifest("https://evil.example.com/x")
        with self.assertRaises(ig.ProbeError):
            ig.github_exchange("expiredcode9")
        res = ig.connect(pctl, self.ctx, "github", ig.github_exchange("goodcode123"), "test")
        self.assertTrue(res["saved"])
        self.assertEqual(res["caps"]["repo.read"]["state"], "granted")
        self.assertIn("3 repositories", res["caps"]["repo.read"]["detail"])
        self.assertTrue(self.feature("import")["ready"])
        stored = (ig.SECRET_DIR / "github.age").read_bytes()
        self.assertNotIn(b"PRIVATE KEY", stored)                               # encrypted at rest
        meta = json.loads((self.ctx.state / "integrations" / "github.json").read_text())
        self.assertEqual(set(meta["public"]["private_key"]), {"fingerprint", "set"})   # never the value
        self.assertNotIn("PRIVATE KEY", json.dumps(ig.overview(self.ctx)))

    def test_bad_credentials_are_never_stored(self):
        res = ig.connect(pctl, self.ctx, "ghcr", {"username": "bot", "token": "ghp_wrong"}, "t")
        self.assertFalse(res["saved"]); self.assertEqual(res["status"], "invalid")
        self.assertFalse((ig.SECRET_DIR / "ghcr.age").exists())
        res = ig.connect(pctl, self.ctx, "ghcr", {"username": "bot", "token": "ghp_goodtoken", "package": "owner/app"}, "t")
        self.assertEqual(res["caps"]["pull"]["state"], "granted")
        bad = ig.connect(pctl, self.ctx, "ghcr", {"username": "bot\nx", "token": "t"}, "t")
        self.assertEqual((bad["saved"], bad["status"]), (False, "invalid"))

    def test_cloudflare_partial_permissions_and_actions(self):
        res = ig.connect(pctl, self.ctx, "cloudflare", {"account_id": "acct1", "api_token": "cf-good-token", "zone_id": "z1"}, "t")
        self.assertTrue(res["saved"])
        self.assertEqual({k: v["state"] for k, v in res["caps"].items()},
                         {"token": "granted", "tunnel": "untested", "dns": "untested", "access": "missing"})
        self.assertEqual(res["status"], "needs attention")
        self.assertTrue(self.feature("domains")["ready"])
        self.assertEqual([m["cap"] for m in self.feature("protected")["missing"]], ["access"])

    def test_bridge_keeps_no_key_to_the_backups_bucket(self):
        """Up to 0.23 Bridge kept a bucket-scoped R2 key in the store the broker decrypts: it wrote and deleted every
        object no lock rule covered. Root has the backups' own key in backup.env and proves the lock with it (R11-37),
        so Bridge takes none any more and shows root's record (B-BACKUP)."""
        cfg = {"account_id": "0123456789abcdef0123456789abcdef", "bucket": "b", "access_key_id": "r2key",
               "secret_access_key": "r2secretvalue"}
        for call in (lambda: ig.connect(pctl, self.ctx, "r2", cfg, "t"), lambda: ig.check(pctl, self.ctx, "r2")):
            with self.assertRaises(ValueError) as e:
                call()
            self.assertIn("backup.env", str(e.exception))
        self.assertFalse((ig.SECRET_DIR / "r2.age").exists())
        self.assertIsNone(ig.load_secret(self.ctx, "r2"))
        self.assertEqual(STATE["keys_seen"], [])                                  # nothing reached the bucket
        r2 = next(p for p in ig.overview(self.ctx)["providers"] if p["id"] == "r2")
        self.assertEqual((r2["connected"], r2["fields"], r2["setup"], r2["legacy_key"]), (False, [], "root", False))
        self.assertFalse(self.feature("ransomware")["ready"])

    def test_a_key_kept_before_is_named_until_removed(self):
        ig.save_secret(self.ctx, "r2", {"account_id": "a" * 32, "bucket": "b", "access_key_id": "r2key",
                                        "secret_access_key": "r2secretvalue"})              # what 0.23's connect left
        self.assertTrue(ig.legacy_key(self.ctx))
        r2 = next(p for p in ig.overview(self.ctx)["providers"] if p["id"] == "r2")
        self.assertTrue(r2["legacy_key"] and r2["connected"])                    # so Bridge offers to remove it
        self.assertIn("Disconnect removes it", r2["status"]["notes"][0])
        ig.disconnect(self.ctx, "r2", "t")
        self.assertFalse(ig.legacy_key(self.ctx))

    def test_root_checks_the_lock_with_the_backups_own_key(self):
        """After each backup root probes this month's repository with backup.env's key, not with the integration
        store the broker writes, and keeps the answer in its own ledger (R11-37)."""
        t = self.t
        conf = t / "platform-root.toml"
        conf.write_text(f'[platform]\nstate_dir = "{t}/state"\nrun_dir = "{t}/run"\nage_identity = "{t}/keys/host.agekey"\n'
                        f'backup_env = "{t}/backup.env"\nledger_dir = "{t}/ledger"\n')
        ctx = pctl.Ctx(conf)
        acct = "0123456789abcdef0123456789abcdef"
        (t / "backup.env").write_text(f"RESTIC_REPOSITORY_BASE=s3:https://{acct}.r2.cloudflarestorage.com/backups\n"
                                      "RESTIC_EPOCH=monthly\nAWS_ACCESS_KEY_ID=r2key\nAWS_SECRET_ACCESS_KEY=r2secretvalue\n")
        STATE["locked_prefixes"] = [f"{pctl.backup_epoch()}/lockprobe"]
        rec = pctl.backup_lock_check(ctx)
        self.assertEqual((rec["state"], rec["epoch"], rec["bucket"]), ("granted", pctl.backup_epoch(), "backups"))
        self.assertIn(("DELETE", "backups", f"{pctl.backup_epoch()}/lockprobe"), STATE["keys_seen"])
        self.assertEqual(pctl.backup_ledger_data(ctx)["lock"]["state"], "granted")
        self.assertEqual(pctl.backup_status(ctx)["lock"]["epoch"], pctl.backup_epoch())
        STATE["locked_prefixes"] = ["lockprobe/"]                                 # rules for no month (R11-37)
        self.assertEqual(pctl.backup_lock_check(ctx)["state"], "missing")
        STATE["locked_prefixes"] = []
        self.assertEqual(pctl.backup_lock_check(ctx)["state"], "missing")
        (t / "backup.env").write_text("RESTIC_REPOSITORY=/srv/restic\n")             # nothing to prove for a local one
        self.assertIsNone(pctl.backup_lock_check(ctx))
        with mock.patch.dict(os.environ, {"PAAS_SANDBOXED": "1"}), self.assertRaises(pctl.PctlError):
            pctl.backup_lock_check(ctx)

    def test_host_token_that_could_remove_locks_is_flagged(self):
        """Bridge's Cloudflare token reaching the backups' bucket's lock rules lowers the claim, whatever root proved."""
        STATE["cf_can_unlock"] = True
        ig.connect(pctl, self.ctx, "cloudflare", {"account_id": "acct1", "api_token": "cf-good-token", "zone_id": "z1"}, "t")
        acct = "0123456789abcdef0123456789abcdef"
        target = {"provider": "Cloudflare R2", "endpoint": f"{acct}.r2.cloudflarestorage.com", "bucket": "b",
                  "epoch": pctl.backup_epoch(), "where": "off-server"}
        self.assertTrue(ig.unlock_check(pctl, self.ctx, target)["unlockable"])
        lock = {"state": "granted", "epoch": target["epoch"], "endpoint": target["endpoint"], "bucket": "b", "ts": "t",
                "detail": "refused"}
        prot = ig.protection(self.ctx, {"target": target, "lock": lock})
        self.assertFalse(prot["protected"])
        self.assertIn("can change the bucket's lock rules", prot["detail"])
        STATE["cf_can_unlock"] = False
        ig.unlock_check(pctl, self.ctx, target)
        self.assertTrue(ig.protection(self.ctx, {"target": target, "lock": lock})["protected"])

    def test_databases(self):
        res = ig.connect(pctl, self.ctx, "neon", {"project_id": "proj-1", "api_key": "neon-good"}, "t")
        self.assertEqual(res["identity"], "project shop (aws-eu-central-1)")
        self.assertTrue(self.feature("preview_db")["ready"])
        res = ig.connect(pctl, self.ctx, "supabase", {"project_ref": "abcd", "access_token": "sbp-good"}, "t")
        self.assertEqual(res["caps"]["health"]["state"], "granted")
        self.assertEqual(res["caps"]["pooler"]["state"], "missing")               # scoped token lacks pooler read
        self.assertEqual(ig.check(pctl, self.ctx, "neon")["status"], "connected")
        ig.disconnect(self.ctx, "neon", "t")
        self.assertFalse(self.feature("preview_db")["ready"])

    def test_secrets_are_redacted_from_logs(self):
        ig.connect(pctl, self.ctx, "neon", {"project_id": "proj-1", "api_key": "neon-good-but-long-enough"}, "t")
        self.assertNotIn("neon-good-but-long-enough", pctl.redact("leak: neon-good-but-long-enough"))

    def test_sigv4_matches_aws_reference_vector(self):
        cfg = {"access_key_id": "AKIAIOSFODNN7EXAMPLE", "secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}
        h = ig.sigv4("GET", "https://examplebucket.s3.amazonaws.com/?max-keys=2&prefix=J", cfg, b"",
                     dt.datetime(2013, 5, 24, tzinfo=dt.timezone.utc), region="us-east-1")
        self.assertTrue(h["Authorization"].endswith("Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"))


if __name__ == "__main__":
    unittest.main()
