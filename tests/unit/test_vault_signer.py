"""A vault restore takes only the server's manifests, and the console broker cannot sign one (R10-8).

The manifest of a vault generation carries the recovery kit (the restic password, the host's keys, the steps a new
machine follows). Up to e6f8a59 a restore took a manifest signed by any key, or by none, unless --signer was given, and
the broker could read the key that signs the server's manifests. Each test here fails on that tree
(release/evidence/review10/vault_signer-0.22.0.txt); tests/realistic/vault_plant_e2e.py shows the whole plant with the
real age, restic and ssh-keygen.
"""
import contextlib
import importlib.util
import io
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
spec = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec)
sys.modules.setdefault("pctl", pctl)
spec.loader.exec_module(pctl)
import vault  # noqa: E402
import vault_restore as vr  # noqa: E402

UNIT = ROOT / "host" / "systemd" / "paas-console-broker.service"
HAVE = all(shutil.which(t) for t in ("age", "age-keygen", "ssh-keygen"))


def hidden(unit: Path) -> set[str]:
    out = set()
    for line in unit.read_text().splitlines():
        if line.startswith("InaccessiblePaths="):
            out |= {w.lstrip("-") for w in line.split("=", 1)[1].split()}
    return out


def sh(*a) -> str:
    return subprocess.run(a, capture_output=True, text=True, check=True).stdout


class TheBrokerCannotSign(unittest.TestCase):
    def test_the_signing_key_is_hidden_from_the_broker(self):
        self.assertIn("/etc/paas/keys/vault_sign", hidden(UNIT))
        src = (ROOT / "pctl" / "vault.py").read_text()                 # the path hidden is the one the vault signs with
        self.assertIn('SIGN_KEY = Path(os.environ.get("PAAS_VAULT_SIGN_KEY", "/etc/paas/keys/vault_sign"))', src)

    def test_its_public_half_stays_readable_for_bridge(self):
        self.assertNotIn("/etc/paas/keys/vault_sign.pub", hidden(UNIT))
        self.assertNotIn("/etc/paas/keys", hidden(UNIT))


@unittest.skipUnless(HAVE, "needs age and ssh-keygen")
class TheRestoreNamesItsSigner(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.t = Path(self.tmp.name)
        sh("age-keygen", "-o", str(self.t / "owner.key"))
        self.owner = sh("age-keygen", "-y", str(self.t / "owner.key")).strip()
        sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.t / "server"))
        self.fp = vr.fingerprint_of((self.t / "server.pub").read_text())
        self.man = {"v": 1, "vault": "v", "gen": 1, "n": 1, "ts": "t", "files": {}, "volumes": []}

    def tearDown(self):
        self.tmp.cleanup()

    def cipher(self, signed: bool) -> bytes:
        plain, body = vr.build_manifest(self.man)
        if signed:
            sig = subprocess.run(["ssh-keygen", "-Y", "sign", "-q", "-f", str(self.t / "server"), "-n", vr.NAMESPACE],
                                 input=body, capture_output=True, check=True).stdout
            plain, _ = vr.build_manifest(self.man, sig)
        return vr.age_encrypt(plain, [self.owner])

    def test_an_unsigned_manifest_is_refused_with_no_signer_named(self):
        with self.assertRaises(vr.VaultError) as e:
            vr.open_manifest(self.cipher(False), str(self.t / "owner.key"), None)
        self.assertIn("no signature", str(e.exception))

    def test_a_signed_manifest_needs_the_signer_named(self):
        with self.assertRaises(vr.VaultError) as e:
            vr.open_manifest(self.cipher(True), str(self.t / "owner.key"), None)
        self.assertIn("--signer SHA256:", str(e.exception))
        man, fp = vr.open_manifest(self.cipher(True), str(self.t / "owner.key"), self.fp)          # named: taken
        self.assertEqual((man["gen"], fp), (1, self.fp))

    def test_each_command_refuses_to_start_without_a_signer(self):
        (self.t / "folder").mkdir()
        for argv in (["folder", str(self.t / "folder"), "--out", str(self.t / "o1")],
                     ["fetch", "--chat", "-100123", "--api", "http://127.0.0.1:9", "--out", str(self.t / "o2")],
                     ["mirror", "--chat", "-100123", "--api", "http://127.0.0.1:9", "--dir", str(self.t / "o3")]):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
                code = vr.main([*argv, "--identity", str(self.t / "owner.key")])
            self.assertEqual(code, 1, argv)
            self.assertIn("--signer SHA256:", buf.getvalue(), argv)   # said first: no download, no bot token asked
            self.assertNotIn("Bot token", buf.getvalue())


class TheOwnerHasTheFingerprint(unittest.TestCase):
    """The offline recovery kit records the manifest signer, so a restore after the server is gone can name it."""

    def test_the_kits_readme_records_the_vault_signer(self):
        if not shutil.which("ssh-keygen"):
            self.skipTest("needs ssh-keygen")
        with tempfile.TemporaryDirectory() as d:
            t = Path(d)
            (t / "keys").mkdir()
            (t / "state").mkdir()
            (t / "keys" / "restic.pass").write_text("not-a-real-password\n")
            (t / "keys" / "host.agekey").write_text("AGE-SECRET-KEY-NOT-REAL\n")
            (t / "backup.env").write_text(f"RESTIC_REPOSITORY={t}/repo\n")
            conf = t / "platform.toml"
            conf.write_text(f'[platform]\nstate_dir = "{t}/state"\nrun_dir = "{t}/run"\nrepo_dir = "{t}/repo"\n'
                            f'memory_budget = "1g"\ndomain = "poc.test"\nbackup_env = "{t}/backup.env"\n'
                            f'age_identity = "{t}/keys/host.agekey"\n')
            real = vault.SIGN_KEY
            vault.SIGN_KEY = t / "keys" / "vault_sign"
            try:
                fp = vault.signer(create=True)["fingerprint"]
                raw, _ = pctl.kit_bytes(pctl.Ctx(conf))
            finally:
                vault.SIGN_KEY = real
            with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
                readme = tar.extractfile("RECOVERY.md").read().decode()
            self.assertIn(f"Vault manifest signer: {fp}", readme)
            self.assertIn(f"--signer {fp}", readme)


class TheWindowsScriptAsksForIt(unittest.TestCase):
    def test_restore_vault_ps1_never_runs_the_restore_unpinned(self):
        s = (ROOT / "pctl" / "Restore-Vault.ps1").read_text()
        self.assertIn("[switch]$AnySigner", s)
        self.assertIn('if (-not $KeyCheck -and -not $Signer -and -not $AnySigner)', s)
        self.assertIn('$cmd += "--any-signer"', s)                   # never the restore with neither flag
        self.assertNotIn("shown but not enforced", s)


if __name__ == "__main__":
    unittest.main()
