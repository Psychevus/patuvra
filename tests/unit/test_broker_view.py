"""What the console broker can read is a list, not whatever was not hidden (A-BROKER-UID step 2, R11-7).

Up to 0.23's step 1 the broker's unit hid named files and left it the rest, with CAP_DAC_READ_SEARCH and
CAP_DAC_OVERRIDE: every file root could read and nobody had thought to hide. Among them: the accounts' password hashes,
the SSH host keys, the Bridge certificate's and the direct-HTTPS proxy's private keys with its ACME account, the
registry login, WireGuard's keys, the standby's shipping key, and the build VM's SSH key and QEMU monitor socket
(whoever holds either runs the builds, and root deploys what they build). Since step 2:

* /etc/paas/keys is an empty directory in the broker's namespace (TemporaryFileSystem) with only the entries Bridge
  uses bound into it: a key added later stays out of reach unless someone names it here;
* the host's secrets outside the platform's keys are hidden by name (InaccessiblePaths);
* where Bridge only asked whether a private key exists, it looks at its public half (pctl.key_present, vault.signer),
  and the SSH posture, which needs the host keys, comes from root's reading (cryptoposture.record_sshd).

The list below and the code are checked against each other: every path below /etc/paas/keys that code the broker can
run names is in the list or here with the reason the broker does without it. T35 checks the real unit on the gate VM.
PAAS_REACH_TREE runs the static part on another tree (on 0.22.0 and 50de180 it fails:
release/evidence/apex3/broker_view-*.txt).
"""
import ast
import importlib.util
import json
import os
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
TREE = Path(os.environ.get("PAAS_REACH_TREE") or ROOT)
sys.path.insert(0, str(ROOT / "pctl"))
spec = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pctl)
import cryptoposture as cp  # noqa: E402
import vault  # noqa: E402

rspec = importlib.util.spec_from_file_location("reach", ROOT / "tools" / "arch" / "reach.py")
reach = importlib.util.module_from_spec(rspec)
rspec.loader.exec_module(reach)

BROKER_MODULES = ("console", "teamapi", "mcpremote", "ask", "users", "weblogin", "wgaccess", "access", "appscope",
                  "oidc", "webauthn")                       # = test_arch_reach.BROKER_MODULES
UNIT = TREE / "host" / "systemd" / "paas-console-broker.service"
KEYS = "/etc/paas/keys"

# what the broker sees of /etc/paas/keys, and why
SEEN = {
    "tunnel": ("rw", "Bridge sets the tunnel's token (pctl.domain_action, mcptools.through_tunnel)"),
    "deploy": ("rw", "an app's deploy key and the hosts it trusts (gitrepo.ensure_key, gitrepo.trust)"),
    "users": ("rw", "the accounts of people who sign in on the web (users.edit)"),
    "host.recipient": ("ro", "the host's public key: what Bridge encrypts to before the integration store has its own"),
    "integrations.agekey": ("ro", "the integration store's own identity: Bridge decrypts that store and nothing else"),
    "integrations.recipient": ("ro", "the store's public key"),
    "state-signing.pub": ("ro", "the state signer's public half, shown and checked (standalone.facts)"),
    "vault_sign.pub": ("ro", "the vault signer's public half, shown (vault.signer)"),
    "weblogin.json": ("ro", "the web sign-in's settings, which the broker checks every sign-in against (weblogin.load)"),
}
# what code the broker can run names below /etc/paas/keys without needing it there
UNSEEN = {
    "host.agekey": "named in the crypto posture's text only; the broker never opens it (test_broker_keys.py)",
    "state-signing": "compared as a path (intel.doctor), its presence read from the public half (pctl.key_present)",
    "vault_sign": "the broker shows the public half; signing and making the key run in root's units (vault.signer)",
    "restic.pass": "the backups run in root's units; Bridge shows root's record of them",
    "wg": "private access is set up by root (pctl access); Bridge reads its public state in /etc/paas/access",
    "tls": "the front gets the Bridge certificate as systemd credentials; certificates are installed by root",
    "standby": "the standby runs in root's units and timers",
}
# secrets of the host outside the platform's keys that nothing in Bridge reads
HIDDEN = {
    "/etc/shadow": "the accounts' password hashes: an offline guess at a password SSH accepts",
    "/etc/gshadow": "the groups' password hashes",
    "/etc/shadow-": "the previous copy",
    "/etc/gshadow-": "the previous copy",
    "/etc/ssh/ssh_host_ed25519_key": "an SSH host key: whoever holds it can pose as this server",
    "/etc/ssh/ssh_host_ecdsa_key": "an SSH host key",
    "/etc/ssh/ssh_host_rsa_key": "an SSH host key",
    "/etc/letsencrypt": "the Bridge certificate's private key and the ACME account",
    "/var/lib/paas-ingress": "the direct-HTTPS proxy's certificates' private keys and its ACME account",
    "/etc/paas/docker": "the registry login root pulls with",
    "/var/lib/paas-build/ssh": "the build VM's SSH key: whoever holds it runs the builds",
    "/var/lib/paas-build/run": "the build VM's QEMU monitor socket (and its disk): whoever reaches it runs the VM",
}


def directives(unit: Path) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for line in unit.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith(("#", "[")) and "=" in line:
            k, v = line.split("=", 1)
            out.setdefault(k, []).extend(v.split())
    return out


def paths(entries: list[str]) -> set[str]:
    return {e.lstrip("-").split(":")[0] for e in entries}


def below(base: str, entries: set[str]) -> set[str]:
    return {e[len(base) + 1:] for e in entries if e.startswith(base + "/")}


class TheUnit(unittest.TestCase):
    def setUp(self):
        self.d = directives(UNIT)

    def test_the_keys_directory_is_an_empty_one_with_a_list_bound_into_it(self):
        tfs = self.d.get("TemporaryFileSystem", [])
        self.assertIn(KEYS, paths(tfs), "the broker sees the real /etc/paas/keys")
        self.assertTrue(any(e.split(":")[0] == KEYS and "ro" in e.split(":", 1)[-1].split(",") for e in tfs))
        rw = below(KEYS, paths(self.d.get("BindPaths", [])))
        ro = below(KEYS, paths(self.d.get("BindReadOnlyPaths", [])))
        self.assertEqual(rw, {n for n, (m, _) in SEEN.items() if m == "rw"})
        self.assertEqual(ro, {n for n, (m, _) in SEEN.items() if m == "ro"})
        self.assertFalse(below(KEYS, paths(self.d.get("ReadWritePaths", []))), "keys/ entries are bound, not opened up")

    def test_the_hosts_own_secrets_are_hidden(self):
        hidden = paths(self.d.get("InaccessiblePaths", []))
        for p, why in HIDDEN.items():
            self.assertIn(p, hidden, f"{p}: {why}")

    def test_what_bootstrap_makes_for_the_broker_exists_before_it_starts(self):
        b = (TREE / "host" / "bootstrap.sh").read_text()
        for n, (mode, _) in SEEN.items():
            if mode == "rw":
                self.assertIn(f"{KEYS}/{n}", b, f"bootstrap does not make {KEYS}/{n} (a bind needs it)")


class TheCode(unittest.TestCase):
    """Every entry of /etc/paas/keys that code the broker can run names: seen, or here with the reason it is not."""

    @classmethod
    def setUpClass(cls):
        view = reach.Index(TREE, broker_view=True)
        got = view.reach([k for k in view.funcs if k.split(".")[0] in BROKER_MODULES])
        consts: dict[tuple[str, str], list[str]] = {}
        for f in (TREE / "pctl").glob("*.py"):
            for n in ast.parse(f.read_text()).body:
                if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
                    consts[(f.stem, n.targets[0].id)] = [c.value for c in ast.walk(n.value)
                                                         if isinstance(c, ast.Constant) and isinstance(c.value, str)]
        names: dict[str, str] = {}
        for k in got:
            mod = k.split(".")[0]
            for st in view.statements(k):
                for n in ast.walk(st):
                    vals = []
                    if isinstance(n, ast.Constant) and isinstance(n.value, str):
                        vals = [n.value]
                    elif isinstance(n, ast.Name):
                        vals = consts.get((mod, n.id), [])
                    elif isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name):
                        vals = [v for (m, c), vs in consts.items() if c == n.attr and m == n.value.id for v in vs]
                    for v in vals:
                        for m in re.finditer(r"/etc/paas/keys/([A-Za-z0-9_.-]+)", v):
                            names.setdefault(m.group(1), k)
                        if re.fullmatch(r"(host|integrations)\.(recipient|agekey|moved)", v):
                            names.setdefault(v, k)
        cls.names, cls.got = names, got

    def test_every_key_the_broker_names_is_seen_or_done_without(self):
        unknown = {n: k for n, k in self.names.items() if n not in SEEN and n not in UNSEEN}
        self.assertEqual(unknown, {}, "named by code the broker runs, neither in the unit's list nor explained here")

    def test_the_list_names_nothing_the_code_does_not_use(self):
        for n in SEEN:
            if n in ("tunnel", "users", "deploy"):         # directories named through their files or key_dir()
                continue
            if n.endswith(".pub") and n not in self.names:  # pctl.key_present names it as key.name + ".pub"
                self.assertTrue("pctl.key_present" in self.got, f"{n}: no pctl.key_present the broker runs")
                self.assertTrue(n[:-4] in self.names, f"{n}: nothing the broker runs names {n[:-4]}")
                continue
            self.assertTrue(n in self.names, f"{n}: bound into the broker's view, but nothing it runs names it")


class WithoutThePrivateKeys(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_the_broker_reads_a_keys_presence_from_its_public_half(self):
        key = self.d / "state-signing"
        (self.d / "state-signing.pub").write_text("ssh-ed25519 AAAA x\n")
        with mock.patch.dict(os.environ, {"PAAS_SANDBOXED": "1"}):
            self.assertTrue(pctl.key_present(key))
        with mock.patch.dict(os.environ, {"PAAS_SANDBOXED": "0"}):
            self.assertFalse(pctl.key_present(key), "root looks at the key itself")
            key.write_text("private")
            self.assertTrue(pctl.key_present(key))

    def test_the_vault_signer_shows_from_its_public_half_in_the_broker(self):
        key = self.d / "vault_sign"
        import subprocess
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
        key.unlink()                                          # what the broker sees: the public half only
        with mock.patch.object(vault, "SIGN_KEY", key):
            with mock.patch.dict(os.environ, {"PAAS_SANDBOXED": "1"}):
                s = vault.signer()
                self.assertTrue(s and s["fingerprint"].startswith("SHA256:"))
                (self.d / "vault_sign.pub").unlink()
                self.assertIsNone(vault.signer())
            with mock.patch.dict(os.environ, {"PAAS_SANDBOXED": "0"}):
                self.assertIsNone(vault.signer(), "root: no key, no signer")

    def test_the_ssh_posture_comes_from_roots_reading_in_the_broker(self):
        sshd = "kexalgorithms mlkem768x25519-sha256,curve25519-sha256\nhostkey /etc/ssh/ssh_host_ed25519_key\n" \
               "passwordauthentication no\nciphers aes256-gcm@openssh.com\n"
        written = {}
        with mock.patch.object(cp, "_run", side_effect=lambda c, timeout=10: sshd if c[0] == "sshd" else "OpenSSH_9.6"):
            self.assertTrue(cp.record_sshd(self.d, lambda p, d: (written.update({p: d}), Path(p).write_text(d)),
                                           time.time()))
            self.assertFalse(cp.record_sshd(self.d, lambda p, d: None, time.time()), "once an hour is enough")
        rec = json.loads((self.d / cp.SSHD_RECORD).read_text())
        self.assertNotIn("ciphers", rec["text"])               # only what the posture reads
        with mock.patch.object(cp, "_run", return_value="OpenSSH_9.6p1"), \
                mock.patch.dict(os.environ, {"PAAS_SANDBOXED": "1"}):
            it = cp.ssh_item(self.d)
            self.assertEqual(it["class"], "pq-hybrid", it)
            self.assertIn("ed25519", it["mechanism"])
            rec["t"] = time.time() - cp.SSHD_FRESH - 1
            (self.d / cp.SSHD_RECORD).write_text(json.dumps(rec))
            self.assertIn("unknown", cp.ssh_item(self.d)["mechanism"], "an old reading is not shown as now")

    def test_a_fifo_the_broker_leaves_for_the_record_does_not_stall_root(self):
        """The broker writes the state directory; root's collect reads the record's time before it reads sshd again."""
        path = self.d / cp.SSHD_RECORD
        path.parent.mkdir(parents=True)
        os.mkfifo(path)
        sshd = "kexalgorithms curve25519-sha256\nhostkey /etc/ssh/ssh_host_ed25519_key\n"
        done = []

        def write(p, d):
            os.unlink(p)
            Path(p).write_text(d)

        import threading
        t = threading.Thread(target=lambda: done.append(cp.record_sshd(self.d, write, time.time())), daemon=True)
        with mock.patch.object(cp, "_run", return_value=sshd):
            t.start()
            t.join(5)
        self.assertEqual(done, [True], "root's collect blocked on a FIFO")
        with mock.patch.dict(os.environ, {"PAAS_SANDBOXED": "1"}):
            os.unlink(path)
            os.mkfifo(path)
            got = []
            t = threading.Thread(target=lambda: got.append(cp._sshd_text(self.d)), daemon=True)
            t.start()
            t.join(5)
            self.assertEqual(got, [""])


if __name__ == "__main__":
    unittest.main()
