"""The broker does not hold the host's age identity (A-BROKER-UID step 1).

The host's age identity (/etc/paas/keys/host.agekey) decrypts every app's secrets, every service's admin password and
the integration store. Up to 0.22.0 the console broker read it on three paths: the integration store (every event's
notification settings, a domain's DNS token, Ask, the vault), the redaction of an app's logs (it decrypted the active
release's secrets) and a Valkey service's health (it opened the admin password). Since 0.23:

* the integration store has its own identity, beside the host's; root moves an older store to it once (rekey) and then
  never opens anything there with the host's, because the broker writes that directory;
* the broker redacts logs with the values root materialized for the running release on tmpfs, read without following
  a link;
* the broker shows root's reading of a Valkey service, taken every minute, with its time;
* the broker's unit hides host.agekey, so a broker taken over reads an empty file (T35 checks it on the gate VM).

PAAS_REACH_TREE runs the static part on another tree (on 0.22.0 and aa89ac7 it fails:
release/evidence/apex3/broker_keys-*.txt).
"""
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
TREE = Path(os.environ.get("PAAS_REACH_TREE") or ROOT)
sys.path.insert(0, str(ROOT / "pctl"))
import asroot  # noqa: E402
spec = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pctl)
import appsecrets  # noqa: E402
import backupstate  # noqa: E402
import integrations as ig  # noqa: E402
import recoverykit  # noqa: E402
import services as S  # noqa: E402

rspec = importlib.util.spec_from_file_location("reach", ROOT / "tools" / "arch" / "reach.py")
reach = importlib.util.module_from_spec(rspec)
rspec.loader.exec_module(reach)

BROKER_MODULES = ("console", "teamapi", "mcpremote", "ask", "users", "weblogin", "wgaccess", "access", "appscope",
                  "oidc", "webauthn")                       # = test_arch_reach.BROKER_MODULES
UNIT = ROOT / "host" / "systemd" / "paas-console-broker.service"


def uses_host_key(key: str, src: str) -> bool:
    """A function that opens something with the host's identity, or reads the identity's bytes."""
    return ("age_identity" in src and ('"-d"' in src or "_decrypt(" in src or key.endswith(".identities"))) \
        or ("RECOVERY_KEYS" in src and "read_bytes" in src) or key == "recoverykit.pack"


class Static(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.full = reach.Index(TREE)
        cls.view = reach.Index(TREE, broker_view=True)
        cls.starts = [k for k in cls.view.funcs if k.split(".")[0] in BROKER_MODULES]
        cls.got = cls.view.reach(cls.starts)

    def test_the_host_key_readers_are_found_where_they_are_looked_for(self):
        readers = {k for k in self.full.funcs if uses_host_key(k, self.full.source(k))}
        for k in ("appsecrets.decrypt_secrets", "services._open", "recoverykit.key_digests", "recoverykit.pack"):
            self.assertIn(k, readers)                       # a rename would make the next test pass for nothing
        self.assertGreater(len(self.starts), 100)

    def test_nothing_the_broker_runs_opens_anything_with_the_host_key(self):
        bad = sorted(k for k in self.got if uses_host_key(k, self.view.source(k)))
        self.assertEqual(bad, [])

    def test_the_unit_hides_the_host_key_but_not_its_recipient(self):
        unit = UNIT.read_text() if TREE == ROOT else (TREE / "host/systemd/paas-console-broker.service").read_text()
        hidden = [ln.split("=", 1)[1] for ln in unit.splitlines() if ln.startswith("InaccessiblePaths=")]
        self.assertIn("-/etc/paas/keys/host.agekey", hidden)
        self.assertNotIn("-/etc/paas/keys/host.recipient", hidden)        # the broker encrypts to it (new secrets)
        self.assertNotIn("-/etc/paas/keys/integrations.agekey", hidden)   # the store's own: the broker needs it


def keygen(path: Path) -> str:
    subprocess.run(["age-keygen", "-o", str(path)], capture_output=True, check=True)
    os.chmod(path, 0o400)
    rec = subprocess.run(["age-keygen", "-y", str(path)], capture_output=True, check=True, text=True).stdout.strip()
    path.with_name(path.name.replace(".agekey", ".recipient")).write_text(rec + "\n")
    return rec


class Fixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.t = Path(self.tmp.name)
        self.keys = self.t / "keys"
        self.keys.mkdir()
        self.host_rec = keygen(self.keys / "host.agekey")
        conf = self.t / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{self.t}/state"\nrun_dir = "{self.t}/run"\n'
                        f'age_identity = "{self.keys}/host.agekey"\n')
        self.ctx = pctl.Ctx(conf)
        self.secret_dir = mock.patch.object(ig, "SECRET_DIR", self.t / "integrations")
        self.secret_dir.start()
        self.addCleanup(self.secret_dir.stop)
        self.addCleanup(self.tmp.cleanup)
        os.environ.pop("PAAS_SANDBOXED", None)
        self.addCleanup(os.environ.pop, "PAAS_SANDBOXED", None)

    def broker(self):
        return mock.patch.dict(os.environ, {"PAAS_SANDBOXED": "1"})

    def encrypt_to(self, recipient: str, obj, name: str) -> Path:
        ig.SECRET_DIR.mkdir(parents=True, exist_ok=True)
        out = ig.SECRET_DIR / name
        subprocess.run(["age", "-r", recipient, "-o", str(out)], input=json.dumps(obj).encode(), check=True)
        return out

    def opens_with(self, f: Path, ident: Path) -> bool:
        return subprocess.run(["age", "-d", "-i", str(ident), str(f)], capture_output=True).returncode == 0


@unittest.skipUnless(shutil.which("age") and shutil.which("age-keygen"), "age required")
class TheStore(Fixture):
    def test_a_new_credential_is_encrypted_to_the_stores_own_key(self):
        keygen(self.keys / "integrations.agekey")
        ig.save_secret(self.ctx, "github", {"token": "ghp_value_123"})
        f = ig.SECRET_DIR / "github.age"
        self.assertTrue(self.opens_with(f, self.keys / "integrations.agekey"))
        self.assertFalse(self.opens_with(f, self.keys / "host.agekey"))
        with self.broker():
            self.assertEqual(ig.load_secret(self.ctx, "github"), {"token": "ghp_value_123"})

    def test_before_bootstrap_gives_it_a_key_the_store_uses_the_hosts_as_before(self):
        ig.save_secret(self.ctx, "github", {"token": "ghp_value_123"})
        self.assertTrue(self.opens_with(ig.SECRET_DIR / "github.age", self.keys / "host.agekey"))
        self.assertEqual(ig.load_secret(self.ctx, "github"), {"token": "ghp_value_123"})
        self.assertEqual(ig.rekey(self.ctx)["skipped"].split()[0], "no")

    def test_the_broker_never_opens_the_store_with_the_hosts_key(self):
        keygen(self.keys / "integrations.agekey")
        self.encrypt_to(self.host_rec, {"token": "old"}, "cloudflare.age")       # saved before 0.23
        with self.broker():
            self.assertEqual(ig.identities(self.ctx), [str(self.keys / "integrations.agekey")])
            self.assertIsNone(ig.load_secret(self.ctx, "cloudflare"))
            with self.assertRaises(RuntimeError):
                ig.rekey(self.ctx)
        self.assertEqual(ig.load_secret(self.ctx, "cloudflare"), {"token": "old"})   # root, until the move

    def test_rekey_moves_an_older_store_once_and_then_the_host_key_is_never_used_there(self):
        keygen(self.keys / "integrations.agekey")
        old = self.encrypt_to(self.host_rec, {"token": "old"}, "cloudflare.age")
        self.encrypt_to((self.keys / "integrations.recipient").read_text().strip(), {"token": "new"}, "github.age")
        self.encrypt_to(self.host_rec, ["not", "a", "credential"], "list.age")
        (ig.SECRET_DIR / "garbage.age").write_bytes(b"not age at all")
        os.symlink(self.keys / "host.agekey", ig.SECRET_DIR / "link.age")
        r = ig.rekey(self.ctx)
        self.assertEqual((r["rekeyed"], r["kept"]), (["cloudflare.age"], ["github.age"]))
        self.assertEqual(sorted(r["unreadable"]), ["garbage.age", "link.age", "list.age"])
        self.assertTrue(self.opens_with(old, self.keys / "integrations.agekey"))
        self.assertFalse(self.opens_with(old, self.keys / "host.agekey"))
        self.assertTrue((self.keys / "integrations.moved").is_file())
        with self.broker():
            self.assertEqual(ig.load_secret(self.ctx, "cloudflare"), {"token": "old"})
        # after the move: what the broker plants there encrypted to the host is opened by nobody, root included
        planted = self.encrypt_to(self.host_rec, {"PASSWORD": "a host ciphertext"}, "planted.age")
        self.assertEqual(ig.identities(self.ctx), [str(self.keys / "integrations.agekey")])
        self.assertIsNone(ig.load_secret(self.ctx, "planted"))
        self.assertEqual(ig.rekey(self.ctx)["skipped"].split()[0], "no")
        self.assertFalse(self.opens_with(planted, self.keys / "integrations.agekey"))   # not re-encrypted for it

    def test_root_reads_a_credential_without_following_a_link(self):
        keygen(self.keys / "integrations.agekey")
        target = self.t / "elsewhere.age"
        subprocess.run(["age", "-r", self.host_rec, "-o", str(target)], input=b'{"x": "y"}', check=True)
        ig.SECRET_DIR.mkdir()
        os.symlink(target, ig.SECRET_DIR / "github.age")
        self.assertIsNone(ig.load_secret(self.ctx, "github"))

    def test_root_writes_the_store_without_following_a_link_the_broker_left_R11_2(self):
        victim = self.t / "victim"
        victim.write_text("root's file\n")
        os.chmod(victim, 0o644)
        ig.SECRET_DIR.mkdir()
        os.symlink(victim, ig.SECRET_DIR / "github.tmp")         # the name root wrote through up to 0.23
        ig.save_secret(self.ctx, "github", {"token": "ghp_value_123"})
        self.assertEqual(victim.read_bytes(), b"root's file\n")
        self.assertEqual(victim.stat().st_mode & 0o777, 0o644)
        f = ig.SECRET_DIR / "github.age"
        self.assertTrue(f.is_file() and not f.is_symlink())
        self.assertEqual(f.stat().st_mode & 0o777, 0o600)
        self.assertEqual(ig.load_secret(self.ctx, "github"), {"token": "ghp_value_123"})

    @asroot.needed("runs pctl itself, which answers 77 to a caller without a role")
    def test_the_cli_rekey_is_refused_in_the_broker(self):
        conf = self.ctx.conf_path
        env = {**{k: v for k, v in os.environ.items() if not k.startswith("SUDO_")},     # root itself, not through sudo
               "PAAS_CONF": str(conf), "PAAS_SANDBOXED": "1", "PAAS_INTEGRATION_SECRET_DIR": str(ig.SECRET_DIR)}
        p = subprocess.run([sys.executable, "-I", str(ROOT / "pctl" / "pctl.py"), "integrations", "rekey"],
                           capture_output=True, text=True, env=env, timeout=60)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("outside the broker", p.stderr + p.stdout)

    def test_the_recovery_kit_carries_the_stores_key_and_its_move(self):
        files = backupstate.kit_files(pctl, self.ctx)
        for n in ("keys/integrations.agekey", "keys/integrations.recipient", "keys/integrations.moved"):
            self.assertIn(n, files)
        self.assertIn("integrations.agekey", recoverykit.RECOVERY_KEYS)      # a new key: the kit is due again (doctor)


class Redactions(Fixture):
    RID = "0123456789abcdef0123"

    def setUp(self):
        super().setUp()
        env = self.ctx.env_dir("shop", "production")
        env.mkdir(parents=True)
        (env / "active.json").write_text(json.dumps({"release": self.RID}))
        self.d = self.ctx.run / "secrets" / f"shop-production-{self.RID[:12]}"
        self.d.mkdir(parents=True)
        (self.d / "STRIPE_KEY").write_text("sk_live_abcdefgh")
        (self.d / appsecrets.BINDING_ENV_FILE).write_text("DATABASE_URL='postgres://shop:pw-9f8e7d6c@db/shop'\nX=bare\n")
        (self.d / "SHORT").write_text("abc")
        (self.t / "outside").write_text("outside-value-123")
        os.symlink(self.t / "outside", self.d / "LINK")
        pctl._KNOWN_SECRETS.clear()
        self.addCleanup(pctl._KNOWN_SECRETS.clear)

    def test_the_broker_reads_no_secret_value_root_redacts_with_the_running_releases_files(self):
        # since A-BROKER-UID step 3b the broker's user cannot read the containers' files: it learns no value, and
        # root (host control's journal redactor) redacts with them, never following a link
        with self.broker(), mock.patch.object(pctl, "decrypt_secrets", side_effect=AssertionError("decrypted")), \
                mock.patch.object(pctl, "tmpfs_redactions", side_effect=AssertionError("read the tmpfs files")):
            pctl.load_redactions(self.ctx, "shop", "production")
        self.assertEqual(pctl._KNOWN_SECRETS, set())
        with mock.patch.object(pctl, "load_release", side_effect=pctl.PctlError("no release here")):
            pctl.load_redactions(self.ctx, "shop", "production")
        self.assertIn("sk_live_abcdefgh", pctl._KNOWN_SECRETS)
        self.assertIn("postgres://shop:pw-9f8e7d6c@db/shop", pctl._KNOWN_SECRETS)
        self.assertNotIn("outside-value-123", pctl._KNOWN_SECRETS)      # a link is not followed
        self.assertNotIn("abc", pctl._KNOWN_SECRETS)
        line = pctl.redact("charge with sk_live_abcdefgh via postgres://shop:pw-9f8e7d6c@db/shop")
        self.assertNotIn("sk_live_abcdefgh", line)
        self.assertNotIn("pw-9f8e7d6c", line)

    def test_root_also_decrypts_the_release(self):
        with mock.patch.object(pctl, "load_release", return_value={"_secrets_ct": b"ct"}) as lr, \
                mock.patch.object(pctl, "decrypt_secrets", return_value={}) as ds:
            pctl.load_redactions(self.ctx, "shop", "production")
        lr.assert_called_once()
        ds.assert_called_once()
        self.assertIn("sk_live_abcdefgh", pctl._KNOWN_SECRETS)

    def test_a_forged_release_id_reads_nothing(self):
        (self.ctx.env_dir("shop", "production") / "active.json").write_text(json.dumps({"release": "../../x"}))
        with self.broker():
            pctl.load_redactions(self.ctx, "shop", "production")
        self.assertEqual(pctl._KNOWN_SECRETS, set())


class Valkey(Fixture):
    SVC = {"name": "cache", "kind": "valkey", "container": "paas-svc-cache"}
    NUMS = {"used_memory": 1048576, "maxmemory": 4194304, "keys": 12, "evicted_keys": 0, "clients": 2,
            "rdb_last_bgsave_status": "ok", "aof_last_write_status": "ok", "version": "8.1.1"}

    def record(self, age: float):
        f = S.state_dir(self.ctx) / "cache" / S.VK_INFO
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(json.dumps({"ts": "2026-12-15T17:00:00Z", "t": time.time() - age, "numbers": self.NUMS}))

    def test_the_broker_shows_roots_fresh_reading(self):
        self.record(30)
        with self.broker(), mock.patch.object(S, "_vk", side_effect=AssertionError("opened the admin password")):
            h = S.valkey_info(pctl, self.ctx, self.SVC)
        self.assertEqual(h["keys"], 12)
        self.assertEqual(h["measured"], "2026-12-15T17:00:00Z")

    def test_a_stale_or_missing_reading_is_unknown_and_says_so(self):
        self.record(S.VK_FRESH + 60)
        with self.broker(), mock.patch.object(S, "_vk", side_effect=AssertionError("opened the admin password")):
            h = S.valkey_info(pctl, self.ctx, self.SVC)
            self.assertIsNone(h["measured"])
            (S.state_dir(self.ctx) / "cache" / S.VK_INFO).unlink()
            self.assertIsNone(S.valkey_info(pctl, self.ctx, self.SVC)["measured"])
        self.assertEqual(S.valkey_findings(h), [])        # unknown numbers raise no memory alarm

    def test_root_reads_live_and_records_for_bridge(self):
        with mock.patch.object(S, "all_services", return_value=[self.SVC, {**self.SVC, "name": "pg", "kind": "postgres"},
                                                                {**self.SVC, "name": "off", "stopped": True}]), \
                mock.patch.object(S, "valkey_numbers", return_value=self.NUMS) as vn:
            self.assertEqual(S.record_valkey_info(pctl, self.ctx), 1)
            self.assertEqual(S.valkey_info(pctl, self.ctx, self.SVC)["keys"], 12)
        self.assertEqual(vn.call_count, 2)
        rec = json.loads((S.state_dir(self.ctx) / "cache" / S.VK_INFO).read_text())
        self.assertEqual(rec["numbers"], self.NUMS)


if __name__ == "__main__":
    unittest.main()
