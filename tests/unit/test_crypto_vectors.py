"""The signature verifiers (pctl/signatures.py) against Project Wycheproof and, where installed, a second
implementation (pyca/cryptography: tests only, never a runtime dependency).

Wycheproof's vectors are edge cases collected from real bugs: wrong curve points, s = 0, n or n+1, DER with extra or
missing zero bytes, long-form lengths, trailing bytes, truncated or padded RSA signatures, small-order Ed25519 keys,
non-canonical S. Every vector marked valid must verify and every one marked invalid must not; "acceptable" ones
(legacy encodings a strict verifier may refuse) are not counted either way. 0.19 audit: 1,732 vectors, 0 mismatches.
"""
import gzip
import hashlib
import json
import os
import random
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import signatures as s  # noqa: E402
import webauthn  # noqa: E402

VEC = ROOT / "tests" / "vectors" / "wycheproof"
PINNED = {
    "ecdsa_secp256r1_sha256_test.json": "182db4f3e230f6f9fa9f800d2a614dede30284b8e8438bbfe1171905402e9332",
    "ecdsa_secp256r1_sha256_p1363_test.json": "c60de693930e386c3a5472d08081623ef8504decc54b38ac01ec6b2a2575c986",
    "ed25519_test.json": "ea80ffebac085e21cb9d3e903e7fa2b448d96702da5b31f061d0b83b430b74b3",
    "rsa_signature_2048_sha256_test.json": "94a917b01ff50fb874cfc05bf29b4af44868d944a6558201cf18380da93fb393",
    "rsa_signature_3072_sha256_test.json": "0f5f18cabfaad3e2792e82f7e9882f8999049b456714de924b8a5e202f61ca43",
    "rsa_signature_4096_sha256_test.json": "957aca128e30bd02c8982f8ca482d6521d16683f4bbc3f193cdfd4c8f04bc667",
}


def load(name):
    raw = gzip.decompress((VEC / f"{name}.gz").read_bytes())
    assert hashlib.sha256(raw).hexdigest() == PINNED[name], f"{name}: not the pinned vectors"
    return json.loads(raw)


def ec(der):
    def check(g, t):
        u = bytes.fromhex(g["publicKey"]["uncompressed"])
        if len(u) != 65 or u[0] != 4:
            return False
        return s.es256_verify(u[1:33], u[33:], bytes.fromhex(t["msg"]), bytes.fromhex(t["sig"]), der=der)
    return check


def ed(g, t):
    return s.ed25519_verify(bytes.fromhex(g["publicKey"]["pk"]), bytes.fromhex(t["msg"]), bytes.fromhex(t["sig"]))


def rsa(g, t):
    pk = g["publicKey"]
    return s.rs256_verify(int(pk["modulus"], 16), int(pk["publicExponent"], 16), bytes.fromhex(t["msg"]),
                          bytes.fromhex(t["sig"]))


class Wycheproof(unittest.TestCase):
    def run_file(self, name, check):
        d = load(name)
        n, wrong = 0, []
        for g in d["testGroups"]:
            for t in g["tests"]:
                if t["result"] == "acceptable":
                    continue
                n += 1
                if check(g, t) != (t["result"] == "valid"):
                    wrong.append((t["tcId"], t["comment"], t["result"]))
        self.assertEqual(wrong, [], name)
        self.assertGreater(n, 100)
        return n

    def test_es256_der(self):
        self.run_file("ecdsa_secp256r1_sha256_test.json", ec(True))

    def test_es256_jose(self):
        self.run_file("ecdsa_secp256r1_sha256_p1363_test.json", ec(False))

    def test_ed25519(self):
        self.run_file("ed25519_test.json", ed)

    def test_rs256(self):
        for bits in (2048, 3072, 4096):
            self.run_file(f"rsa_signature_{bits}_sha256_test.json", rsa)


try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from cryptography.hazmat.primitives.asymmetric import ec as cec, ed25519 as ced, padding, rsa as crsa
    HAVE = True
except ImportError:
    HAVE = False


# The release gate sets PAAS_CRYPTO_DIFFERENTIAL=1 (poc/install-test-guest.sh): there the differential run is
# required, a missing pyca/cryptography is a failure and not a skip (0.20: a skip had been as quiet as a pass).
REQUIRED = os.environ.get("PAAS_CRYPTO_DIFFERENTIAL") == "1"


class DifferentialRequired(unittest.TestCase):
    @unittest.skipUnless(REQUIRED, "set PAAS_CRYPTO_DIFFERENTIAL=1 to require the differential run")
    def test_the_reference_implementation_is_present(self):
        self.assertTrue(HAVE, "the release gate requires pyca/cryptography for the differential signature tests")


@unittest.skipUnless(HAVE, "pyca/cryptography is not installed (tests only)")
class Differential(unittest.TestCase):
    """Fresh keys and messages, signed by pyca/cryptography, then mutated: both sides must agree every time."""

    def setUp(self):
        self.r = random.Random(int(os.environ.get("PAAS_TEST_SEED", "19")))

    def flips(self, sig):
        yield sig, True
        for _ in range(6):
            b = bytearray(sig)
            b[self.r.randrange(len(b))] ^= 1 << self.r.randrange(8)
            yield bytes(b), None                     # None: ask the second implementation

    def test_es256(self):
        for _ in range(25):
            k = cec.generate_private_key(cec.SECP256R1())
            nums = k.public_key().public_numbers()
            x, y = nums.x.to_bytes(32, "big"), nums.y.to_bytes(32, "big")
            msg = self.r.randbytes(self.r.randrange(0, 200))
            for sig, want in self.flips(k.sign(msg, cec.ECDSA(hashes.SHA256()))):
                if want is None:
                    try:
                        k.public_key().verify(sig, msg, cec.ECDSA(hashes.SHA256()))
                        want = True
                    except Exception:  # noqa: BLE001
                        want = False
                self.assertEqual(s.es256_verify(x, y, msg, sig), want)

    def test_ed25519(self):
        for _ in range(25):
            k = ced.Ed25519PrivateKey.generate()
            pub = k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)   # public_bytes_raw needs cryptography >= 40
            msg = self.r.randbytes(self.r.randrange(0, 200))
            for sig, want in self.flips(k.sign(msg)):
                if want is None:
                    try:
                        k.public_key().verify(sig, msg)
                        want = True
                    except Exception:  # noqa: BLE001
                        want = False
                self.assertEqual(s.ed25519_verify(pub, msg, sig), want)

    def test_rs256(self):
        k = crsa.generate_private_key(65537, 2048)
        n = k.public_key().public_numbers().n
        for _ in range(10):
            msg = self.r.randbytes(self.r.randrange(0, 200))
            for sig, want in self.flips(k.sign(msg, padding.PKCS1v15(), hashes.SHA256())):
                if want is None:
                    try:
                        k.public_key().verify(sig, msg, padding.PKCS1v15(), hashes.SHA256())
                        want = True
                    except Exception:  # noqa: BLE001
                        want = False
                self.assertEqual(s.rs256_verify(n, 65537, msg, sig), want)


class CborFuzz(unittest.TestCase):
    """Random and mutated CBOR never raises anything but WebAuthnError, and never takes long."""

    def test_random_and_mutated_input(self):
        r = random.Random(int(os.environ.get("PAAS_TEST_SEED", "19")))
        good = bytes.fromhex("a501020326200121582065eda5a12577c2bae829437fe338701a10aaa375e1bb5b5de108de439c08551d"
                             "2258201e52ed75701163f7f9e40ddf9f341b3dc9ba860af7e0ca7ca7e9eecd0084d19c")
        self.assertEqual(webauthn.cbor_one(good)[1], 2)
        for i in range(4000):
            if i % 2:
                data = r.randbytes(r.randrange(0, 64))
            else:
                b = bytearray(good)
                for _ in range(r.randrange(1, 4)):
                    b[r.randrange(len(b))] = r.randrange(256)
                data = bytes(b[:r.randrange(1, len(b) + 1)])
            try:
                webauthn.cbor_one(data)
            except webauthn.WebAuthnError:
                pass

    def test_deep_and_long_items_are_bounded(self):
        for data in (b"\x81" * 40 + b"\x00", b"\x9b" + b"\xff" * 8, b"\x5b" + b"\xff" * 8, b"\xbb" + b"\xff" * 8):
            with self.assertRaises(webauthn.WebAuthnError):
                webauthn.cbor_one(data)


if __name__ == "__main__":
    unittest.main()
