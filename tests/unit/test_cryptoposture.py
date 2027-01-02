"""Cryptographic posture (docs/crypto.md): every channel is classified from measurements, and one
post-quantum component never makes the verdict claim more than it is."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import cryptoposture as cp  # noqa: E402
import vault_restore as vr  # noqa: E402

PQ = ("age1pq1" + "q" * 1945 + "x")     # shape only; parse_recipient is faked below


class FakeVault:
    def __init__(self, keys):
        self.keys = keys

    def load_conf(self):
        return {"recipients": [{"key": k} for k in self.keys]}


class FakeVR:
    MODE_PQ, MODE_CLASSICAL = vr.MODE_PQ, vr.MODE_CLASSICAL

    def __init__(self, pq):
        self.pq = pq

    def age_version(self):
        return (1, 3, 2)

    def parse_recipient(self, k):
        return {"type": "mlkem768x25519" if self.pq else "x25519"}

    def recipient_mode(self, keys):
        return self.MODE_PQ if self.pq else self.MODE_CLASSICAL


class FakeWG:
    IFACE = "paas-wg"

    @staticmethod
    def load():
        return {}

    @staticmethod
    def on():
        return False


SSHD_PQ = "kexalgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256\nhostkey /etc/ssh/ssh_host_ed25519_key\npasswordauthentication yes\n"
SSHD_CLASSIC = "kexalgorithms curve25519-sha256,ecdh-sha2-nistp256\nhostkey /etc/ssh/ssh_host_ed25519_key\n"


class Posture(unittest.TestCase):
    def run_with(self, sshd, pq=True, keys=("k",), wg_peers=""):
        def fake(cmd, timeout=10):
            j = " ".join(cmd)
            return {"sshd -T": sshd, "ssh -V": "OpenSSH_9.6p1, OpenSSL 3.0.13", "openssl version": "OpenSSL 3.0.13 30 Jan 2024",
                    "restic version": "restic 0.20.0 compiled with go1.27.4 on linux/amd64",
                    "wg show interfaces": "paas-wg", "wg show paas-wg preshared-keys": wg_peers}.get(j, "")
        old = cp._run
        cp._run = fake
        try:
            ctx = type("C", (), {"p": {"allowed_signers": "/nonexistent"}})()
            return cp.posture(ctx, FakeVault(list(keys)), FakeVR(pq), FakeWG, {"provider": "Cloudflare R2", "where": "off-server"})
        finally:
            cp._run = old

    def by(self, r, id_):
        return next(i for i in r["items"] if i["id"] == id_)

    def test_pq_vault_and_ssh_are_hybrid_but_the_host_is_never_called_quantum_resistant(self):
        r = self.run_with(SSHD_PQ)
        self.assertEqual(self.by(r, "vault")["class"], "pq-hybrid")
        self.assertEqual(self.by(r, "ssh")["class"], "pq-hybrid")
        self.assertIn("ssh -v", self.by(r, "ssh")["note"])
        self.assertIn("password", self.by(r, "ssh")["note"])      # authentication stays classical, and says so
        self.assertEqual(self.by(r, "outbound")["class"], "harvest-risk")
        self.assertIn("not quantum-resistant as a whole", r["verdict"])

    def test_classical_recipient_and_ssh_are_harvest_risks(self):
        r = self.run_with(SSHD_CLASSIC, pq=False)
        self.assertEqual(self.by(r, "vault")["class"], "harvest-risk")
        self.assertIn("age1pq1", self.by(r, "vault")["note"])
        self.assertEqual(self.by(r, "ssh")["class"], "harvest-risk")

    def test_restic_is_symmetric_and_names_the_transport_honestly(self):
        r = self.run_with(SSHD_PQ)
        self.assertEqual(self.by(r, "restic")["class"], "symmetric")
        way = self.by(r, "restic-way")               # an item of its own since 0.28: asked at the provider (test_keyexchange), not guessed
        self.assertEqual((way["class"], way["note"]), ("harvest-risk", "not measured"))
        self.assertIn("has not asked", way["evidence"])

    def test_wireguard_needs_a_psk_on_every_peer_to_count(self):
        self.assertEqual(self.by(self.run_with(SSHD_PQ), "wireguard")["class"], "inactive")
        some = self.by(self.run_with(SSHD_PQ, wg_peers="A=\tB=\nC=\t(none)\n"), "wireguard")
        self.assertEqual((some["class"], "1 of 2" in some["mechanism"]), ("harvest-risk", True))
        allp = self.by(self.run_with(SSHD_PQ, wg_peers="A=\tB=\n"), "wireguard")
        self.assertEqual(allp["class"], "symmetric")

    def test_no_recipient_is_inactive_and_human_output_lists_every_item(self):
        r = self.run_with(SSHD_PQ, keys=())
        self.assertEqual(self.by(r, "vault")["class"], "inactive")
        text = cp.human(r)
        for i in r["items"]:
            self.assertIn(i["name"], text)


if __name__ == "__main__":
    unittest.main()
